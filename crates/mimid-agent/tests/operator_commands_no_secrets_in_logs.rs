//! The canary of AGENTS.md's "secrets never reach logs" for the inline
//! operator commands (bead mimid-9pkw): a daemon's whole `tracing` output
//! while an operator runs `users add` and `users password` from IRC holds
//! neither app password it showed, nor the new user's live-stream token,
//! and does hold the audit events naming who ran what.
//!
//! Its own test binary, because the capture is a process-wide `tracing`
//! subscriber.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, server};
use mimid_agent::Config;
use multi::{Multi, enrol, serve_admin, table_config};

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

fn service_lines(lines: &[Msg]) -> Vec<String> {
    lines
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(|m| m.text().to_owned())
        .collect()
}

fn shown(lines: &[String]) -> String {
    lines
        .iter()
        .find_map(|line| line.strip_prefix("    "))
        .unwrap_or_else(|| panic!("no password shown: {lines:#?}"))
        .to_owned()
}

fn config(server: &common::Server, dir: &std::path::Path, admin: std::net::SocketAddr) -> Config {
    table_config(
        server,
        dir,
        &format!(
            "[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.test\"\n\
             [provider]\nadmin = \"{admin}\"\n"
        ),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_password_or_live_token_of_an_inline_operator_command_reaches_the_log() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_env_filter(
            "mimid_agent=trace,mimid_agent_core=trace,mimid_agent_jmap=trace,\
             mimid_agent_store=trace,mimid_agent_irc=trace,mimid_live=trace",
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
    let admin = serve_admin(&server, None).await;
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

    irc.send("MIMID users add carol").await;
    let added = service_lines(&irc.sync().await);
    let carol_password = shown(&added);
    assert!(carol_password.starts_with("carol."), "{added:#?}");

    irc.send("MIMID users password bob").await;
    let renewed = service_lines(&irc.sync().await);
    let bob_password = shown(&renewed);
    assert!(bob_password.starts_with("bob."), "{renewed:#?}");
    daemon.stop().await;

    // The live-stream token `users add` put in carol's row, which the
    // daemon opened with: read after the command, exactly as the log
    // could have seen it.
    let carol_live = {
        let path = multi::database(dir.path());
        let (tenant, _) = mimid_agent_core::users::named_at(&path, "carol")
            .unwrap()
            .unwrap();
        mimid_agent_core::users::live_token_at(&path, &tenant).unwrap()
    };

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("mimid-agent listening"), "{log}");
    assert!(log.contains("mimid-agent stopped"), "{log}");
    assert!(
        log.contains("operator command")
            && log.contains(&format!(
                "operator command user={ALICE} command=\"users.add\" target=carol outcome=\"ok\""
            )),
        "the add is audited with who and what: {log}"
    );
    assert!(
        log.contains(&format!(
            "operator command user={ALICE} command=\"users.password\" target=bob outcome=\"ok\""
        )),
        "the password command is audited with who and what: {log}"
    );
    for (what, secret) in [
        ("carol's app password", carol_password),
        ("bob's new app password", bob_password),
        ("carol's live-stream token", carol_live),
    ] {
        assert!(!log.contains(&secret), "{what} is in the log");
        assert!(
            !log.contains(&secret.replace('-', "")),
            "{what} without dashes is in the log"
        );
    }
}
