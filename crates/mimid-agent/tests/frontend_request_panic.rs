//! A front-end request whose task panics (bead mimid-hehk.140): the
//! agent answers it `serverFail`, takes its id out of `outstanding`,
//! logs `agent_task_panicked`, and serves the connection afterwards.
//!
//! Its own test binary, because it installs the process's subscriber. A
//! `test-panics` build adds one `Service` command that panics, so the
//! panic is a test's and not a production bug's. The oracle is the
//! protocol's promise that every request is answered
//! (docs/design/agent-frontend-protocol.md §4.1), and the flow limit:
//! `MAX_OUTSTANDING` panicked requests that were not answered would
//! leave the next one `rateLimited`.

#![forbid(unsafe_code)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{ALICE, Running, config_toml, server};
use mimid_agent::Config;
use mimid_frontend::{
    AgentMessage, ErrorCode, FrontEndHello, FrontEndMessage, Op, Request, Secret, VERSION, flow,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Long enough for a slow machine, short enough that the bug this test
/// covers fails here rather than at nextest's ten minutes.
const WAIT: Duration = Duration::from_secs(10);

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

/// One connection: a hello, then requests, read one at a time.
struct Fe {
    stream: UnixStream,
    reader: mimid_frontend::frame::Reader,
    next_id: u64,
}

impl Fe {
    /// A connection whose hello presents `credential`.
    async fn hello(path: &std::path::Path, credential: &str) -> (Self, AgentMessage) {
        let mut fe = Self {
            stream: UnixStream::connect(path).await.unwrap(),
            reader: mimid_frontend::frame::Reader::new(),
            next_id: 0,
        };
        fe.send(&FrontEndMessage::Hello(FrontEndHello {
            v: VERSION,
            front_end: "panic-test".to_owned(),
            instance: "panic-test".to_owned(),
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

    /// Sends `op`, and returns its id.
    async fn request(&mut self, op: Op) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&FrontEndMessage::Request(Request {
            id,
            op,
            extra: Vec::new(),
        }))
        .await;
        id
    }

    /// The next `Error` with an id.
    async fn next_error(&mut self) -> (u64, ErrorCode) {
        loop {
            if let AgentMessage::Error(error) = self.recv().await.expect("the agent answers")
                && let Some(id) = error.id
            {
                return (id, error.code);
            }
        }
    }

    /// The `Answer` or `Error` of request `id`, skipping anything else.
    async fn answer(&mut self, id: u64) -> AgentMessage {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panicked_request_is_answered_server_fail_and_its_slot_freed() {
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = mimid_telemetry::logging::json_subscriber(
        tracing_subscriber::EnvFilter::new("mimid_agent=trace,mimid_agent_store=trace"),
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
    let (mut fe, hello) = Fe::hello(&path, &alice.token()).await;
    assert!(matches!(hello, AgentMessage::Hello(_)), "{hello:?}");

    // Fill every outstanding place with a request whose task panics.
    let mut ids = Vec::new();
    for _ in 0..flow::MAX_OUTSTANDING {
        ids.push(
            fe.request(Op::Service {
                text: "mimid-test-only: panic".to_owned(),
            })
            .await,
        );
    }
    // Each is answered serverFail: the id was in outstanding when the
    // task's JoinError was joined.
    let mut answered = Vec::new();
    for _ in 0..flow::MAX_OUTSTANDING {
        let (id, code) = tokio::time::timeout(WAIT, fe.next_error())
            .await
            .expect("a panicked request is answered");
        assert_eq!(code, ErrorCode::ServerFail, "request {id}");
        answered.push(id);
    }
    answered.sort_unstable();
    ids.sort_unstable();
    assert_eq!(answered, ids, "every panicked request is answered");

    // The connection is still usable, and no id is left outstanding: a
    // request past MAX_OUTSTANDING would be rateLimited.
    let ping = fe.request(Op::Ping).await;
    match tokio::time::timeout(WAIT, fe.answer(ping))
        .await
        .expect("the connection survives a panicked request")
    {
        AgentMessage::Answer(answer) => assert_eq!(answer.id, ping),
        other => panic!("the connection did not answer Ping: {other:?}"),
    }
    drop(fe);
    alice.stop().await;

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let panicked: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|line| line["event"] == "agent_task_panicked")
        .collect();
    assert_eq!(panicked.len(), flow::MAX_OUTSTANDING, "{log}");
    assert!(
        panicked
            .iter()
            .all(|line| line["fields"]["task"] == "Service"),
        "{log}"
    );
}
