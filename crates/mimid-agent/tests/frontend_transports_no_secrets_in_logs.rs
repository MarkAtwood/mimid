//! The canary of AGENTS.md's "secrets never reach logs" for the
//! front-end protocol's network transports (bead mimid-wmdj.1.10): a
//! daemon's whole `tracing` output, at TRACE for the agent crates and the
//! client, through hellos with the local token, an app password and a
//! wrong secret over plain TCP, TLS and the WebSocket (on its own
//! listener and on `[jmap] listen_tls`; bead mimid-wmdj.1.15), and a
//! `Login` right and wrong over each, holds none of those secrets, and
//! has the listeners' start, each transport's failed hello, and the
//! accepted hellos and `Login`s.
//!
//! Its own test binary, because it installs the process's subscriber.

#![forbid(unsafe_code)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use common::{ALICE, Running, b64, config_toml, fixture, server, tls_client_config};
use mimid_agent::Config;
use mimid_agent::frontend_socket::WEBSOCKET_PATH;
use mimid_frontend::{Op, Secret};
use mimid_frontend_client::{Client, Config as ClientConfig, ConnectError, Transport};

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secret_of_the_network_transports_reaches_the_log() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_env_filter(
            "mimid_agent=trace,mimid_agent_core=trace,mimid_agent_jmap=trace,\
             mimid_agent_store=trace,mimid_agent_irc=trace,mimid_frontend_client=trace",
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
        &format!(
            "allowed_origins = [\"https://fe.example\"]\n\
             [jmap]\nlisten_tls = \"127.0.0.1:0\"\n\
             [frontend]\nlisten = \"127.0.0.1:0\"\nlisten_tls = \"127.0.0.1:0\"\n\
             websocket = \"127.0.0.1:0\"\n\
             [tls]\nsource = \"files\"\nnames = [\"localhost\"]\n\
             [tls.files]\ncert = \"{}\"\nkey = \"{}\"\n",
            fixture("server.pem").display(),
            fixture("server.key").display()
        ),
    ))
    .unwrap();
    let alice = Running::start(&config).await;
    let token = alice.token();
    let (_, password) = alice.credentials.add("canary", "test").await.unwrap();
    let password = password.shown().to_owned();
    let wrong = format!("{password}x");

    let transports = [
        Transport::Tcp(alice.frontend_tcp.unwrap()),
        Transport::Tls {
            address: format!("localhost:{}", alice.frontend_tls.unwrap().port()),
            server_name: "localhost".try_into().unwrap(),
            config: tls_client_config(),
        },
        Transport::WebSocket {
            url: format!(
                "wss://localhost:{}{WEBSOCKET_PATH}",
                alice.frontend_ws.unwrap().port()
            ),
            tls: tls_client_config(),
            origin: "https://fe.example".to_owned(),
        },
        Transport::WebSocket {
            url: format!(
                "wss://localhost:{}{WEBSOCKET_PATH}",
                alice.https.unwrap().port()
            ),
            tls: tls_client_config(),
            origin: "https://fe.example".to_owned(),
        },
    ];
    for (n, transport) in transports.into_iter().enumerate() {
        let connect = |credential: &str, instance: String| {
            Client::connect(
                ClientConfig::over(
                    transport.clone(),
                    "canary",
                    instance,
                    credential.as_bytes().to_vec(),
                ),
                None,
            )
        };
        let by_token = connect(&token, format!("token-{n}")).await.unwrap();
        let by_password = connect(&password, format!("password-{n}")).await.unwrap();
        let refused = connect(&wrong, format!("wrong-{n}")).await;
        assert!(
            matches!(&refused, Err(ConnectError::Refused { code, .. }) if code == "unauthorized"),
            "{refused:?}"
        );
        let login = |secret: &str| Op::Login {
            secret: Secret::new(secret.as_bytes().to_vec()),
            source: Some("192.0.2.7:51000".to_owned()),
        };
        assert!(by_token.request(login(&password)).await.is_ok());
        assert!(by_token.request(login(&wrong)).await.is_err());
        drop((by_token, by_password));
    }
    alice.stop().await;

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("the front-end TCP listeners are listening"),
        "{log}"
    );
    assert!(
        log.contains("the front-end WebSocket listener is listening"),
        "{log}"
    );
    for transport in ["frontend-tcp", "frontend-tls"] {
        assert!(
            log.lines().any(
                |line| line.contains("a front end's hello credential failed")
                    && line.contains(transport)
            ),
            "no failed hello logged for {transport}: {log}"
        );
    }
    // One failed hello on each WebSocket mount.
    let websocket = log
        .lines()
        .filter(|line| {
            line.contains("a front end's hello credential failed")
                && line.contains("frontend-websocket")
        })
        .count();
    assert!(
        websocket >= 2,
        "{websocket} WebSocket hello failures logged: {log}"
    );
    // The accepted hellos and logins are in it too (§7.2; bead
    // mimid-hehk.186), at INFO over TLS and the WebSocket.
    for transport in ["frontend-tls", "frontend-websocket"] {
        assert!(
            log.lines().any(|line| line.contains(" INFO ")
                && line.contains("front-end connection admitted")
                && line.contains(transport)
                && line.contains("credential=canary")),
            "no accepted hello logged for {transport}: {log}"
        );
    }
    assert!(
        log.lines().any(|line| line.contains(" INFO ")
            && line.contains("front-end user login checked at the agent")
            && line.contains("credential=canary")),
        "no accepted Login logged: {log}"
    );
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
    assert!(
        !log.contains(&server.tokens[ALICE]),
        "the server token is in the log"
    );
}
