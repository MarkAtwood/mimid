//! A failed Web Push leaves the endpoint's path out of the log (bead
//! mimid-hehk.75). A push endpoint is a capability: its path is the
//! secret, and both front ends log only the host. `reqwest::Error`'s
//! Display appends the URL it was given, which put the path back in the
//! `error` field at INFO and WARN, and into the OpenTelemetry log
//! export with it.
//!
//! Each push fails below HTTP, on a loopback port nothing listens on,
//! so the failure is deterministic and offline. The tests wait for the
//! event the failure logs, then read what the daemon wrote. There are
//! no sleeps.

#![forbid(unsafe_code)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use common::irc::Irc;
use common::webpush::ClientKeys;
use common::{ALICE, BOB, Running, config, server};
use serde_json::json;
use tokio::sync::Notify;

const CORE: &str = "urn:ietf:params:jmap:core";
const CHAT: &str = "urn:ietf:params:jmap:chat";
const PUSH: &str = "urn:ietf:params:jmap:chat:push";
const SENT_AT: &str = "2026-12-04T12:00:00Z";

/// A `tracing` writer into a shared buffer, with a wake-up for each
/// write so a test waits for the event rather than for time.
#[derive(Clone, Default)]
struct Capture {
    bytes: Arc<Mutex<Vec<u8>>>,
    written: Arc<Notify>,
}

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // A panic here would be a failed allocation; the bytes already
        // written stay readable, so take the lock either way.
        self.bytes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        self.written.notify_one();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn text(&self) -> String {
        String::from_utf8(
            self.bytes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
        .unwrap()
    }

    /// Waits until the log holds `needle`. The writer's notification is
    /// the event: a notification that arrives between the check and the
    /// wait leaves a permit, so it is not lost.
    async fn until(&self, needle: &str) {
        loop {
            if self.text().contains(needle) {
                return;
            }
            self.written.notified().await;
        }
    }
}

/// The one capture for this test binary. Each test has its own paths
/// and waits for its own event, so tests may run side by side under one
/// global subscriber.
static CAPTURE: OnceLock<Capture> = OnceLock::new();

fn capture() -> &'static Capture {
    CAPTURE.get_or_init(|| {
        let capture = Capture::default();
        let writer = capture.clone();
        tracing_subscriber::fmt()
            .with_env_filter(
                "mimid_agent=trace,mimid_agent_core=trace,mimid_agent_jmap=trace,\
                 mimid_agent_store=trace,mimid_agent_irc=trace",
            )
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .init();
        capture
    })
}

/// A loopback port with nothing listening on it.
async fn closed_port() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

fn with_irc(mut config: mimid_agent::Config) -> mimid_agent::Config {
    config.irc = Some(mimid_agent::config::IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..mimid_agent::config::IrcSetting::default()
    });
    config
}

/// One line of the log that carries `message`.
fn failure_line<'a>(log: &'a str, message: &str) -> &'a str {
    log.lines()
        .find(|line| line.contains(message))
        .unwrap_or_else(|| panic!("no log line {message:?}:\n{log}"))
}

/// The line logged for `message` names `host` and neither the endpoint's
/// secret `path` nor the whole `endpoint` URL.
fn assert_host_without_endpoint(log: &str, message: &str, path: &str, endpoint: &str) {
    let line = failure_line(log, message);
    assert!(line.contains("host=127.0.0.1"), "{line}");
    assert!(line.contains("error="), "{line}");
    assert!(
        !line.contains(path),
        "the endpoint path is in the log: {line}"
    );
    assert!(
        !line.contains(endpoint),
        "the endpoint URL is in the log: {line}"
    );
    assert!(
        !log.contains(path),
        "the endpoint path is in the log: {log}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_jmap_push_logs_the_host_without_the_endpoint() {
    let capture = capture();
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&server, BOB, dir.path(), "any")).await;

    let path = "/jmap/capability-canary-0c1f7e";
    let endpoint = format!("https://127.0.0.1:{}{path}", closed_port().await);
    let b = bob.client().await;
    let keys = ClientKeys::new();
    let (status, answer) = b
        .post(&json!({
            "using": [CORE, CHAT, PUSH],
            "methodCalls": [["PushSubscription/set", {"create": {"s": {
                "deviceClientId": "bob-phone",
                "url": endpoint,
                "keys": keys.jmap_keys(),
                "chatPush": {b.account.clone(): {}},
            }}}, "c0"]],
        }))
        .await;
    assert_eq!(status, 200, "{answer}");
    assert!(
        answer["methodResponses"][0][1]["created"]["s"]["id"].is_string(),
        "{answer}"
    );

    // A Chat to push about, once bob has it, and a message in it.
    let a = alice.client().await;
    let contact = a.create("ChatContact", json!({"identity": BOB})).await;
    let chat_a = a
        .create(
            "Chat",
            json!({"kind": "group", "name": "pushed", "memberIds": [contact["id"]]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    common::until_probe("bob's Chat of the room", &bob.store, || async {
        b.get("Chat", None)
            .await
            .into_iter()
            .find(|chat| chat["kind"] == json!("group"))
            .map(|chat| chat["id"].as_str().unwrap().to_owned())
    })
    .await;
    a.create(
        "Message",
        json!({"chatId": chat_a, "body": "wake", "sentAt": SENT_AT}),
    )
    .await;
    capture.until("a push service could not be reached").await;

    bob.stop().await;
    alice.stop().await;
    assert_host_without_endpoint(
        &capture.text(),
        "a push service could not be reached",
        path,
        &endpoint,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_irc_push_logs_the_host_without_the_endpoint() {
    let capture = capture();
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;

    let path = "/irc/capability-canary-71b4a2";
    let endpoint = format!("http://127.0.0.1:{}{path}", closed_port().await);
    let keys = ClientKeys::new();
    let (mut b_irc, _) = Irc::register(
        bob.irc.unwrap(),
        bob.token().trim(),
        "someone",
        &["message-tags", "server-time", "soju.im/webpush"],
    )
    .await;
    b_irc
        .send(&format!(
            "WEBPUSH REGISTER {endpoint} {}",
            keys.register_keys()
        ))
        .await;
    b_irc.until_command("WEBPUSH").await;
    drop(b_irc);

    let (mut a_irc, _) = Irc::register(
        alice.irc.unwrap(),
        alice.token().trim(),
        "someone",
        &["message-tags", "server-time", "echo-message"],
    )
    .await;
    a_irc.send("PRIVMSG bob@a.example :wake up").await;
    capture.until("a push did not reach its push service").await;

    bob.stop().await;
    alice.stop().await;
    assert_host_without_endpoint(
        &capture.text(),
        "a push did not reach its push service",
        path,
        &endpoint,
    );
}
