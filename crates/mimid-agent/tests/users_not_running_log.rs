//! Every user the daemon does not run is logged as
//! `agent_user_not_started` at ERROR, naming the user, which `users list`
//! points the operator at for a `not-running` user (bead mimid-hehk.266):
//!
//! - at the start, bob, whose token the hub refuses;
//! - at a `users enable bob` on the running daemon whose start fails
//!   again;
//! - at a `users add` (`POST /mimid/users/add`, as the CLI sends it once
//!   the hub's account is made) whose new user's token the hub refuses.
//!
//! A user stopped while the daemon serves, because the hub says its
//! token is another user's, is logged as `agent_user_stopping_wrong_user`
//! at ERROR, naming the user (bead mimid-hehk.278).
//!
//! Its own test binary, because it installs the process's global
//! subscriber, once for both tests: the daemon logs from the runtime's
//! worker threads. Each test counts an event the other does not log for
//! its user, so they may share the process.
//!
//! Oracle: the JSON log's `event`, `level` and `user` members, as
//! mimid-telemetry's `logging` writes them.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use common::{ALICE, BOB, server};
use multi::{Enrolled, Multi, database, enrol, session_status, table_config};
use rusqlite::Connection;
use serde_json::Value;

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

impl Capture {
    /// The process's capture, installed as its global subscriber at the
    /// first call.
    fn installed() -> Self {
        static CAPTURE: OnceLock<Capture> = OnceLock::new();
        CAPTURE
            .get_or_init(|| {
                let capture = Capture::default();
                let writer = capture.clone();
                let subscriber = mimid_telemetry::logging::json_subscriber(
                    tracing_subscriber::EnvFilter::new("info"),
                    move || writer.clone(),
                );
                tracing::subscriber::set_global_default(subscriber).unwrap();
                capture
            })
            .clone()
    }

    /// How many `agent_user_not_started` events at ERROR name `user`.
    fn not_started(&self, user: &str) -> usize {
        self.count("agent_user_not_started", user)
    }

    /// How many `event` events at ERROR name `user`.
    fn count(&self, name: &str, user: &str) -> usize {
        let text = String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
            .into_owned();
        text.lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| {
                let field = |name: &str| {
                    event
                        .get(name)
                        .or_else(|| event.get("fields").and_then(|f| f.get(name)))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                };
                field("event").as_deref() == Some(name)
                    && field("level").as_deref() == Some("ERROR")
                    && field("user").as_deref() == Some(user)
            })
            .count()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_not_run_is_logged_at_start_at_enable_and_at_add() {
    let capture = Capture::installed();

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [_alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    Connection::open(database(dir.path()))
        .unwrap()
        .execute(
            "UPDATE users SET live_token = 'revoked-at-the-hub' WHERE id = ?1",
            [bob.tenant.user_id().get()],
        )
        .unwrap();
    let config = table_config(&server, dir.path(), "");
    let daemon = Multi::start(&config).await;
    assert_eq!(daemon.not_started, vec![BOB.to_owned()]);
    assert_eq!(capture.not_started(BOB), 1, "at the start");
    assert_eq!(capture.not_started(ALICE), 0);

    // An enable whose start fails: the handler logs before it answers.
    let mut live = config.clone();
    live.listen = Some(daemon.addr);
    let mut out = Vec::new();
    assert!(
        mimid_agent::users::users(&live, &["enable".to_owned(), "bob".to_owned()], &mut out)
            .await
            .is_err()
    );
    assert_eq!(capture.not_started(BOB), 2, "at the enable");
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 401);

    // An add whose new user's token the hub refuses.
    let carol = "mimi://a.example/u/carol";
    let status = reqwest::Client::new()
        .post(format!("{}/mimid/users/add", daemon.base()))
        .bearer_auth(daemon.token().trim())
        .header("content-type", "application/json")
        .body(
            serde_json::json!({
                "name": "carol",
                "user_uri": carol,
                "live_token": "no-such-token",
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 500);
    assert_eq!(capture.not_started(carol), 1, "at the add");
    assert_eq!(capture.not_started(ALICE), 0);
    daemon.stop().await;
}

/// bob opens from his saved hello with the hub down, his row holding
/// alice's token; the hub, back, names alice for it, and the daemon
/// stops bob, saying so at ERROR with his name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_stopped_for_another_users_token_is_logged() {
    let capture = Capture::installed();
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [_alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(&server, dir.path(), "");
    // A first start saves each user's hello.
    Multi::start(&config).await.stop().await;
    Connection::open(database(dir.path()))
        .unwrap()
        .execute(
            "UPDATE users SET live_token = ?1 WHERE id = ?2",
            rusqlite::params![server.tokens[ALICE], bob.tenant.user_id().get()],
        )
        .unwrap();
    server.push.refuse(true);
    let daemon = Multi::start(&config).await;
    // A hold on bob's store, as a connection of his takes: the daemon's
    // closing it is the event that it is letting him go, which it logs
    // before.
    let held = daemon.bob().connections().hold().unwrap();
    server.push.refuse(false);
    held.closed().await;
    drop(held);
    assert_eq!(capture.count("agent_user_stopping_wrong_user", BOB), 1);
    assert_eq!(capture.count("agent_user_stopping_wrong_user", ALICE), 0);
    daemon.stop().await;
}
