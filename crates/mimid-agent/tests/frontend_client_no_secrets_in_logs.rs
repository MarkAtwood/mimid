//! The canary of AGENTS.md's "secrets never reach logs" for the front
//! end's client (mimid-frontend-client; bead mimid-wmdj.1.4): the whole
//! `tracing` output, at TRACE for the client and the agent crates,
//! through a connection with the local token, one refused for a wrong
//! credential, a login right and wrong, a whole SCRAM-SHA-256 exchange,
//! and the agent stopped and started again under the client, holds none
//! of those secrets and no SCRAM value, and has the client's events.
//!
//! Its own test binary, because it installs the process's subscriber.

#![forbid(unsafe_code)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{ALICE, Running, b64, config_toml, scram_client, server};
use mimid_agent::Config;
use mimid_agent_store::api::Authenticator;
use mimid_frontend::flow;
use mimid_frontend_client::{Client, Config as ClientConfig, ConnectError, Status};

/// A `tracing` writer into a shared buffer.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn until_status(client: &Client, pick: impl Fn(&Status) -> bool) {
    let mut status = client.status();
    tokio::time::timeout(Duration::from_secs(60), status.wait_for(|s| pick(s)))
        .await
        .expect("the client's status changed")
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secret_of_the_frontend_client_reaches_the_log() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_env_filter(
            "mimid_frontend_client=trace,mimid_agent=trace,mimid_agent_core=trace,\
             mimid_agent_store=trace",
        )
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap();
    let path = config.state_dir.join(flow::SOCKET_NAME);
    let alice = Running::start(&config).await;
    let token = alice.token();
    let (_, password) = alice.credentials.add("canary", "test").await.unwrap();
    let password = password.shown().to_owned();
    let wrong = format!("{password}x");

    match Client::connect(
        ClientConfig::new(&path, "canary", "refused", wrong.as_bytes().to_vec()),
        None,
    )
    .await
    {
        Err(ConnectError::Refused { code, .. }) => assert_eq!(code, "unauthorized"),
        other => panic!("{other:?}"),
    }
    let client = Client::connect(
        ClientConfig::new(&path, "canary", "one", token.as_bytes().to_vec()),
        None,
    )
    .await
    .unwrap();

    assert!(
        client
            .check_plain(password.as_bytes(), None)
            .await
            .is_some()
    );
    assert!(client.check_plain(wrong.as_bytes(), None).await.is_none());

    let mut scram_parts = Vec::new();
    for (secret, ok) in [(&password, true), (&wrong, false)] {
        let bare = "n=alice,r=clientcanarynonce";
        let exchange = client
            .scram_start(format!("n,,{bare}").as_bytes())
            .await
            .unwrap();
        let server_first = exchange.message().to_owned();
        let nonce = server_first.split(',').next().unwrap().to_owned();
        let without_proof = format!("c=biws,{nonce}");
        let (proof, expected) = scram_client(secret, bare, &server_first, &without_proof);
        let client_final = format!("{without_proof},p={proof}");
        let finished = client
            .scram_finish(&exchange, client_final.as_bytes())
            .await;
        assert_eq!(finished.is_ok(), ok, "{finished:?}");
        scram_parts.extend([server_first, nonce, proof, expected, client_final]);
    }

    // Down and up again under the client.
    alice.stop().await;
    until_status(&client, |s| *s == Status::Down).await;
    let again = Running::start(&config).await;
    until_status(&client, |s| matches!(s, Status::Up { .. })).await;
    drop(client);
    again.stop().await;

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    for event in [
        "connected to the agent's front-end socket",
        "the connection to the agent ended",
        "connected to the agent's front-end socket again",
    ] {
        assert!(log.contains(event), "no {event:?} in {log}");
    }
    assert!(!log.contains(&token), "the local token is in the log");
    for secret in [&password, &wrong] {
        assert!(
            !log.contains(secret.as_str()),
            "an app password is in the log"
        );
        assert!(
            !log.contains(&secret.replace('-', "")),
            "an app password is in the log"
        );
        assert!(
            !log.contains(&b64(secret.as_bytes())),
            "an app password is in the log"
        );
    }
    for part in &scram_parts {
        assert!(
            !log.contains(part.as_str()),
            "a SCRAM value is in the log: {part}"
        );
    }
}
