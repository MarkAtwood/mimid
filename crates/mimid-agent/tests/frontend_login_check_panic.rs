//! A failure of a credential check itself is not a wrong credential
//! (bead mimid-hehk.193): the check's `JoinError` is logged at ERROR
//! with its source, the failed login's reason is `check-failed`, and a
//! credential that really does not match is still `no-such-credential`.
//!
//! Its own test binary, because it installs the process's subscriber. A
//! `test-panics` build makes the check panic for one exact credential,
//! so the failure is a test's and not a production bug's. The log is
//! JSON, as mimid-telemetry's `logging` writes it.

#![forbid(unsafe_code)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use common::{ALICE, Running, config_toml, server};
use mimid_agent::Config;
use mimid_frontend::{
    AgentMessage, ErrorCode, FrontEndHello, FrontEndMessage, Op, Request, Secret, VERSION, flow,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// The credential a `test-panics` build's check panics on.
const PANIC: &str = "mimid-test-only: panic";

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
    fn clear(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }

    fn events(&self) -> Vec<serde_json::Value> {
        self.text()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }
}

/// One connection over the front-end socket.
struct Fe {
    stream: UnixStream,
    reader: mimid_frontend::frame::Reader,
    next_id: u64,
}

impl Fe {
    /// Connects, sending a hello with `credential`.
    async fn hello(path: &std::path::Path, credential: &str) -> (Self, AgentMessage) {
        let mut fe = Self {
            stream: UnixStream::connect(path).await.unwrap(),
            reader: mimid_frontend::frame::Reader::new(),
            next_id: 0,
        };
        fe.send(&FrontEndMessage::Hello(FrontEndHello {
            v: VERSION,
            front_end: "check-test".to_owned(),
            instance: "check-test".to_owned(),
            credential: Secret::new(credential.as_bytes().to_vec()),
            extra: Vec::new(),
        }))
        .await;
        let answer = fe.recv().await.expect("the agent answers the hello");
        (fe, answer)
    }

    async fn send(&mut self, message: &FrontEndMessage) {
        self.stream
            .write_all(&message.to_frame().unwrap())
            .await
            .unwrap();
    }

    /// The next message.
    async fn recv(&mut self) -> Option<AgentMessage> {
        loop {
            if let Some(body) = self.reader.next_frame().unwrap() {
                return Some(AgentMessage::decode(&body).unwrap());
            }
            let mut buffer = vec![0; 64 * 1024];
            let n = self.stream.read(&mut buffer).await.unwrap();
            if n == 0 {
                return None;
            }
            self.reader.push(&buffer[..n]);
        }
    }

    /// Sends `op`, and returns its `Answer` or `Error`.
    async fn request(&mut self, op: Op) -> AgentMessage {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&FrontEndMessage::Request(Request {
            id,
            op,
            extra: Vec::new(),
        }))
        .await;
        loop {
            match self.recv().await.expect("the agent answers") {
                AgentMessage::Answer(answer) if answer.id == id => {
                    return AgentMessage::Answer(answer);
                }
                AgentMessage::Error(error) if error.id == Some(id) => {
                    return AgentMessage::Error(error);
                }
                _ => {}
            }
        }
    }
}

/// The failed-login events, whether at INFO as `agent_login_failed` or
/// at DEBUG, where the event has no name.
fn login_failed(events: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    events
        .iter()
        .filter(|event| {
            event["event"] == "agent_login_failed"
                || event["message"] == "a front end's hello credential failed"
                || event["message"] == "login through the front-end socket failed"
        })
        .collect()
}

/// The `agent_login_check_failed` events.
fn check_failed(events: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    events
        .iter()
        .filter(|event| event["event"] == "agent_login_check_failed")
        .collect()
}

fn assert_unauthorized(answer: &AgentMessage) {
    assert!(
        matches!(answer, AgentMessage::Error(error) if error.code == ErrorCode::Unauthorized),
        "{answer:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_check_is_a_failure_and_a_wrong_credential_is_no_such_credential() {
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = mimid_telemetry::logging::json_subscriber(
        tracing_subscriber::EnvFilter::new("mimid_agent=debug,mimid_agent_store=trace"),
        move || writer.clone(),
    );
    tracing::subscriber::set_global_default(subscriber).unwrap();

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

    // The hello's check panics: the answer is unchanged, and the log
    // tells the failure of the check from a wrong credential.
    capture.clear();
    let (_fe, answer) = Fe::hello(&path, PANIC).await;
    assert_unauthorized(&answer);
    let events = capture.events();
    let failed = check_failed(&events);
    assert_eq!(failed.len(), 1, "{events:?}");
    assert_eq!(failed[0]["level"], "ERROR", "{events:?}");
    assert_eq!(failed[0]["fields"]["mechanism"], "hello", "{events:?}");
    assert!(
        failed[0]["fields"]["error"]
            .as_str()
            .is_some_and(|error| error.contains("panicked")),
        "{events:?}"
    );
    let failed = login_failed(&events);
    assert_eq!(failed.len(), 1, "{events:?}");
    assert_eq!(failed[0]["fields"]["reason"], "check-failed", "{events:?}");
    assert!(
        !capture.text().contains(PANIC),
        "the credential reached the log: {}",
        capture.text()
    );

    // A wrong credential: the same answer, the old reason, and no error.
    capture.clear();
    let (_fe, answer) = Fe::hello(&path, "not-the-token").await;
    assert_unauthorized(&answer);
    let events = capture.events();
    assert!(check_failed(&events).is_empty(), "{events:?}");
    let failed = login_failed(&events);
    assert_eq!(failed.len(), 1, "{events:?}");
    assert_eq!(
        failed[0]["fields"]["reason"], "no-such-credential",
        "{events:?}"
    );
    assert!(
        !capture.text().contains("not-the-token"),
        "the credential reached the log: {}",
        capture.text()
    );

    // A front end's own Login: the same two outcomes.
    let (mut fe, hello) = Fe::hello(&path, &alice.token()).await;
    assert!(matches!(hello, AgentMessage::Hello(_)), "{hello:?}");
    for (secret, source, reason) in [
        (PANIC, "192.0.2.1:51000", "check-failed"),
        (
            "mallory.not-the-secret",
            "192.0.2.2:51000",
            "no-such-credential",
        ),
    ] {
        capture.clear();
        let answer = fe
            .request(Op::Login {
                secret: Secret::new(secret.as_bytes().to_vec()),
                source: Some(source.to_owned()),
            })
            .await;
        assert_unauthorized(&answer);
        let events = capture.events();
        let failed = login_failed(&events);
        assert_eq!(failed.len(), 1, "{events:?}");
        assert_eq!(failed[0]["fields"]["reason"], reason, "{events:?}");
        assert_eq!(
            check_failed(&events).len(),
            usize::from(reason == "check-failed"),
            "{events:?}"
        );
        assert!(
            !capture.text().contains(secret),
            "the credential reached the log: {}",
            capture.text()
        );
    }
    drop(fe);
    alice.stop().await;
}
