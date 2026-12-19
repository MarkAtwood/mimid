//! The canary of AGENTS.md's "secrets never reach logs" for the shared
//! hub-admin commands (bead mimid-49fe.4): a daemon's whole `tracing`
//! output while an operator runs `admin token`, `admin provider-key
//! --private`, `admin dump <key material> --to <file>` and `admin danger
//! sql` from IRC holds none of the issued token, the private key, the
//! dump's rows, the statement, or the answer `danger sql` can expose.
//! The audit events name who and what.
//!
//! Its own test binary, because the capture is a process-wide `tracing`
//! subscriber.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, server};
use mimid_agent::Config;
use mimid_server::httpsig::SigningKey;
use mimid_server::provider_auth::RequestSigner;
use multi::{Multi, enrol, table_config};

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

fn config(server: &common::Server, dir: &Path, admin: std::net::SocketAddr) -> Config {
    table_config(
        server,
        dir,
        &format!(
            "[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.test\"\n\
             [provider]\nadmin = \"{admin}\"\n"
        ),
    )
}

/// `server`'s admin API with a signing key, as `[provider] admin`.
async fn serve_admin(server: &common::Server) -> std::net::SocketAddr {
    let signer = Arc::new(RequestSigner::new(
        SigningKey::from_seed(&[0x0a; 32]),
        "test".to_owned(),
    ));
    let app = mimid_server::local::router_with_signer(
        Arc::clone(&server.hub),
        server.store.clone(),
        None,
        Some(signer),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn service_lines(lines: &[Msg]) -> Vec<String> {
    lines
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(|m| m.text().to_owned())
        .collect()
}

fn json_line<T: serde::de::DeserializeOwned>(lines: &[String]) -> T {
    let json = lines
        .iter()
        .find(|line| line.starts_with('{'))
        .unwrap_or_else(|| panic!("no JSON answer: {lines:#?}"));
    serde_json::from_str(json).unwrap_or_else(|error| panic!("{error}: {json}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_admin_secret_reaches_the_log_or_stored_notices() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_env_filter(
            "mimid_agent=trace,mimid_agent_core=trace,mimid_agent_jmap=trace,\
             mimid_agent_store=trace,mimid_agent_irc=trace,mimid_admin=trace,\
             mimid_server=trace,mimid_live=trace",
        )
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, _bob] =
        <[multi::Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
            .ok()
            .unwrap();
    let admin = serve_admin(&server).await;
    let config = config(&server, dir.path(), admin);
    let mut out = Vec::new();
    mimid_agent::users::users(
        &config,
        &["operator".to_owned(), "alice".to_owned()],
        &mut out,
    )
    .await
    .unwrap();
    let daemon = Multi::start(&config).await;
    let (mut irc, _) = Irc::register(daemon.irc.unwrap(), &alice.password, "alice", &[]).await;

    // The secret commands, where the answer is shown once.
    irc.send("MIMID admin token mimi://a.example/u/bob").await;
    let token_answer = service_lines(&irc.sync().await);
    let token: mimid_admin::TokenResponse = json_line(&token_answer);

    irc.send("MIMID admin provider-key --private").await;
    let key_answer = service_lines(&irc.sync().await);
    let key: mimid_admin::PrivateProviderKeyResponse = json_line(&key_answer);

    let dump = dir.path().join("key-material.json");
    irc.send(&format!("MIMID admin dump token --to {}", dump.display()))
        .await;
    let dump_answer = service_lines(&irc.sync().await);
    assert!(
        dump_answer
            .iter()
            .any(|line| line == &format!("written to {}", dump.display())),
        "{dump_answer:#?}"
    );
    let material = std::fs::read_to_string(&dump).unwrap();

    // A non-secret command, and the one whose statement is never logged.
    let statement = "DELETE FROM outbox WHERE domain = 'secret.example'";
    irc.send("MIMID admin rooms").await;
    assert!(
        service_lines(&irc.sync().await)
            .iter()
            .any(|l| l.starts_with('{'))
    );
    irc.send(&format!("MIMID admin danger sql {statement}"))
        .await;
    let danger = service_lines(&irc.sync().await);
    assert!(
        danger.iter().any(|line| line.contains("\"rows\"")),
        "{danger:#?}"
    );
    assert!(
        danger.iter().any(|line| line.contains("sent only")),
        "the secret answer warns: {danger:#?}"
    );

    // Nothing secret is in a record the front ends read, either.
    for store in [&daemon.alice, daemon.bob()] {
        let stored = store
            .state()
            .messages
            .values()
            .map(|message| message.body.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for (what, secret) in [
            ("the issued token", token.token.as_str()),
            ("the private provider key", key.private_key_hex.as_str()),
            ("the key-material dump", material.as_str()),
            ("the danger sql statement", statement),
        ] {
            assert!(!stored.contains(secret), "{what} is in stored notices");
        }
    }
    daemon.stop().await;

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("mimid-agent listening"), "{log}");
    assert!(log.contains("mimid-agent stopped"), "{log}");
    for event in [
        "command=\"admin.token\"",
        "command=\"admin.provider-key --private\"",
        "command=\"admin.dump\"",
        "command=\"admin.danger sql\"",
    ] {
        assert!(log.contains(event), "{event} is not audited: {log}");
    }
    for (what, secret) in [
        ("the issued token", token.token.as_str()),
        ("the private provider key", key.private_key_hex.as_str()),
        ("the key-material dump", material.as_str()),
        ("the danger sql statement", statement),
    ] {
        assert!(!log.contains(secret), "{what} is in the log");
    }
}
