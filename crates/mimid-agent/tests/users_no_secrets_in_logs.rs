//! The canary of AGENTS.md's "secrets never reach logs" for the
//! operator's users endpoint (docs/design/multi-user-agent.md §6): a
//! daemon's whole `tracing` output, at TRACE for the agent crates,
//! through `users add` of the first user, `users add` of a second user
//! and `users password` for that user through the running daemon, holds
//! neither user's live-stream token nor any app password the commands
//! printed.
//!
//! Its own test binary, because the capture is a process-wide
//! `tracing` subscriber.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use common::BOB;
use mimid_agent::Config;
use mimid_agent::users::users;
use multi::Multi;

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

/// `users <words>`, as `main` runs it: what it printed.
async fn run(config: &Config, words: &[&str]) -> String {
    let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
    let mut out = Vec::new();
    users(config, &words, &mut out).await.unwrap();
    String::from_utf8(out).unwrap()
}

/// The app password an answer shows, on its own indented line.
fn shown(out: &str) -> String {
    out.lines()
        .find_map(|line| line.strip_prefix("    "))
        .unwrap_or_else(|| panic!("no password shown: {out}"))
        .to_owned()
}

/// The live-stream token `name`'s row holds. `users add` sent it to the
/// daemon in the `add` body, and the daemon stored it unchanged, so this
/// is the exact value the endpoint handled.
fn live_token(dir: &Path, name: &str) -> String {
    let path = multi::database(dir);
    let (tenant, _) = mimid_agent_core::users::named_at(&path, name)
        .unwrap()
        .unwrap();
    mimid_agent_core::users::live_token_at(&path, &tenant).unwrap()
}

/// Serves `server`'s loopback admin API like [`serve_admin`], recording
/// every token the token endpoint issues. That is the value `users add`
/// reads and sends on as `live_token`, so the recording is the exact
/// secret put into the `add` body.
async fn serve_admin_recording(
    server: &common::Server,
    issued: Arc<Mutex<Vec<String>>>,
) -> std::net::SocketAddr {
    async fn record(
        axum::extract::State(issued): axum::extract::State<Arc<Mutex<Vec<String>>>>,
        request: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        let response = next.run(request).await;
        let (parts, body) = response.into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        if let Ok(answer) = serde_json::from_slice::<serde_json::Value>(&bytes)
            && let Some(token) = answer["token"].as_str()
        {
            issued
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(token.to_owned());
        }
        axum::response::Response::from_parts(parts, axum::body::Body::from(bytes))
    }

    let app = mimid_server::local::router(Arc::clone(&server.hub), server.store.clone(), None)
        .layer(axum::middleware::from_fn_with_state(issued, record));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_live_token_or_app_password_of_the_users_endpoint_reaches_the_log() {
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
    let server = common::server(dir.path(), &[]).await;
    let issued = Arc::new(Mutex::new(Vec::new()));
    let admin = serve_admin_recording(&server, Arc::clone(&issued)).await;
    let config = Config::parse(&multi::table_toml(
        &server,
        dir.path(),
        "127.0.0.1:0",
        "never",
        &format!("[provider]\nadmin = \"{admin}\"\n"),
    ))
    .unwrap();

    // The first user, enrolled directly as an operator would before a
    // daemon of the table runs.
    let alice_password = shown(&run(&config, &["add", "alice"]).await);
    assert!(
        alice_password.starts_with("alice."),
        "the app password is for alice"
    );

    let daemon = Multi::start(&config).await;
    let mut live = config.clone();
    live.listen = Some(daemon.addr);

    // Through the running daemon's endpoint: add carries the new user's
    // live-stream token in and its app password out; password carries a
    // replacement app password out.
    let added = run(&live, &["add", "bob"]).await;
    assert!(added.contains(BOB), "the add answer names bob");
    assert!(
        added.contains("The running daemon runs the user now."),
        "the running daemon did not run bob"
    );
    let bob_password = shown(&added);
    assert!(
        bob_password.starts_with("bob."),
        "the app password is for bob"
    );
    server
        .push
        .until("both users' live streams", 2, |push| push.opened())
        .await;

    let renewed = run(&live, &["password", "bob"]).await;
    let bob_renewed = shown(&renewed);
    assert!(
        bob_renewed.starts_with("bob."),
        "the replacement app password is for bob"
    );
    assert_ne!(bob_renewed, bob_password);
    daemon.stop().await;

    // The exact tokens the admin issued and `users add` sent on; the
    // rows the daemon wrote hold those same values.
    let (alice_live, bob_live) = {
        let issued = issued.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(issued.len(), 2, "one live-stream token per users add");
        assert_eq!(issued[0], live_token(dir.path(), "alice"));
        assert_eq!(issued[1], live_token(dir.path(), "bob"));
        (issued[0].clone(), issued[1].clone())
    };

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("mimid-agent listening"), "{log}");
    assert!(log.contains("mimid-agent stopped"), "{log}");

    for (what, secret) in [
        ("alice's live-stream token", alice_live),
        ("bob's live-stream token", bob_live),
        ("alice's app password", alice_password),
        ("bob's added app password", bob_password),
        ("bob's replaced app password", bob_renewed),
    ] {
        assert!(!log.contains(&secret), "{what} is in the log");
        assert!(
            !log.contains(&secret.replace('-', "")),
            "{what} without dashes is in the log"
        );
    }
}
