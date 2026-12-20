//! The front end's client against older agents (decision
//! mimid-1wgh.382; bead mimid-hehk.255): it says version 3, is refused
//! `unsupportedVersion`, tries version 2 and then version 1 until one is
//! answered, and works as before. Against an agent of version 1
//! `Client::credential_active` answers `None` without a request, and the
//! fallback is logged once however often the client connects again.
//!
//! The agent is a fake on a Unix socket in a temporary directory that
//! speaks version 1 as its codec did before version 2: a hello of any
//! other `v` is refused `unsupportedVersion` and closed. Its frames are
//! built and read with mimid-frontend, whose own fixtures are
//! hand-encoded (its tests/fixtures/PROVENANCE).
//!
//! Every wait is on the fake's accept or a frame, or on the client's
//! status watch, bounded by a timeout that fails the test (bead
//! mimid-67e0).

#![forbid(unsafe_code)]

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use mimid_agent_store::action::{Outcome as StoreOutcome, RoomAccess};
use mimid_agent_store::credentials::CredentialId;
use mimid_frontend::cbor::Value;
use mimid_frontend::result::{ActionResult, AnswerResult};
use mimid_frontend::{
    AgentHello, AgentMessage, Answer, ErrorCode, ErrorMessage, FrontEndMessage, Loaded,
    OLDEST_VERSION, Op, Payload, RecordImage, VERSION, frame,
};
use mimid_frontend_client::{Client, Config as ClientConfig, Status};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// The longest any one wait here takes before the test fails.
const WAIT: Duration = Duration::from_secs(60);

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

/// One connection to the fake agent.
struct Conn {
    stream: UnixStream,
    reader: frame::Reader,
}

impl Conn {
    async fn accept(listener: &UnixListener) -> Self {
        let (stream, _) = tokio::time::timeout(WAIT, listener.accept())
            .await
            .expect("the client connects")
            .unwrap();
        Self {
            stream,
            reader: frame::Reader::new(),
        }
    }

    /// The next frame from the client, or `None` once it has closed.
    async fn recv(&mut self) -> Option<FrontEndMessage> {
        loop {
            if let Some(body) = self.reader.next_frame().unwrap() {
                return Some(FrontEndMessage::decode(&body).unwrap());
            }
            let mut buffer = vec![0; 64 * 1024];
            let n = tokio::time::timeout(WAIT, self.stream.read(&mut buffer))
                .await
                .expect("the client sends")
                .unwrap_or(0);
            if n == 0 {
                return None;
            }
            self.reader.push(&buffer[..n]);
        }
    }

    async fn send(&mut self, message: AgentMessage) {
        self.stream
            .write_all(&message.to_frame().unwrap())
            .await
            .unwrap();
    }

    /// The next request's id and op.
    async fn request(&mut self) -> (u64, Op) {
        match self.recv().await {
            Some(FrontEndMessage::Request(r)) => (r.id, r.op),
            other => panic!("not a request: {other:?}"),
        }
    }

    /// The hello's `v`.
    async fn hello(&mut self) -> u64 {
        match self.recv().await {
            Some(FrontEndMessage::Hello(hello)) => hello.v,
            other => panic!("not a hello: {other:?}"),
        }
    }
}

/// Accepts and refuses a connection whose hello says `version`, as an
/// agent that speaks an older one does.
async fn refuse_version(listener: &UnixListener, version: u64) {
    let mut refused = Conn::accept(listener).await;
    assert_eq!(refused.hello().await, version);
    let mut error = ErrorMessage::new(None, ErrorCode::UnsupportedVersion);
    error.text = Some("this agent speaks an older version".to_owned());
    refused.send(AgentMessage::Error(error)).await;
    drop(refused);
}

/// Accepts a connection saying `version` and answers its load and
/// subscription, with `boot` a run the client has not seen.
async fn serve_at_version(listener: &UnixListener, version: u64, boot: u8) -> Conn {
    let mut conn = Conn::accept(listener).await;
    assert_eq!(conn.hello().await, version);
    conn.send(AgentMessage::Hello(AgentHello {
        v: version,
        boot: [boot; 16],
        user: "mimi://a.example/u/alice".to_owned(),
        extra: Vec::new(),
    }))
    .await;
    let (id, op) = conn.request().await;
    assert_eq!(op, Op::Load);
    conn.send(AgentMessage::Loaded(Loaded {
        id,
        seq: 0,
        extra: Vec::new(),
    }))
    .await;
    let (id, op) = conn.request().await;
    assert_eq!(op, Op::Subscribe { from: 0 });
    conn.send(AgentMessage::Answer(Answer {
        id,
        result: None,
        extra: Vec::new(),
    }))
    .await;
    conn
}

/// Refuses each version above `version`, then serves one at it.
async fn serve_falling_back_to(listener: &UnixListener, version: u64, boot: u8) -> Conn {
    for newer in (version + 1..=VERSION).rev() {
        refuse_version(listener, newer).await;
    }
    serve_at_version(listener, version, boot).await
}

/// The client's attempt at an agent of version 1: versions 3 and 2
/// refused, then version 1 served, as such an agent would answer them.
async fn serve_as_version_1(listener: &UnixListener, boot: u8) -> Conn {
    serve_falling_back_to(listener, OLDEST_VERSION, boot).await
}

/// The next request that is not a keepalive `Ping`, which is answered as
/// an agent answers one.
async fn next_request(conn: &mut Conn) -> (u64, Op) {
    loop {
        let (id, op) = conn.request().await;
        if op == Op::Ping {
            conn.send(AgentMessage::Answer(Answer {
                id,
                result: None,
                extra: Vec::new(),
            }))
            .await;
            continue;
        }
        return (id, op);
    }
}

/// An action's answer with the made Room but no `outcome`, as an agent
/// that predates version 3 sends it.
async fn answer_without_outcome(conn: &mut Conn, expected: Op, room_key: &str) {
    let (id, op) = next_request(conn).await;
    assert_eq!(op, expected);
    let record = RecordImage::new(Value::Map(vec![
        (
            Value::Text("key".to_owned()),
            Value::Text(room_key.to_owned()),
        ),
        (
            Value::Text("uri".to_owned()),
            Value::Text(format!("mimi://a.example/r/{room_key}")),
        ),
        (
            Value::Text("status".to_owned()),
            Value::Text("active".to_owned()),
        ),
    ]))
    .unwrap();
    let result = ActionResult {
        record: Some(record),
        changed: Some(true),
        ..ActionResult::default()
    };
    conn.send(AgentMessage::Answer(Answer {
        id,
        result: Some(result.to_payload()),
        extra: Vec::new(),
    }))
    .await;
}

/// Sends a `Ping` through `client` and answers it on `conn`, which must
/// see it as the next request: nothing was sent in between.
async fn ping_is_next(client: &Client, conn: &mut Conn) {
    let request = client.request(Op::Ping);
    let answer = async {
        let (id, op) = conn.request().await;
        assert_eq!(op, Op::Ping, "the next request after the subscription");
        conn.send(AgentMessage::Answer(Answer {
            id,
            result: None,
            extra: Vec::new(),
        }))
        .await;
    };
    let (answered, ()) = tokio::join!(request, answer);
    assert_eq!(answered.unwrap(), None);
}

fn old_agent_lines(capture: &Capture) -> usize {
    String::from_utf8_lossy(&capture.0.lock().unwrap_or_else(PoisonError::into_inner))
        .matches("speaks an older version of the front-end protocol")
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_of_version_1_is_spoken_to_at_version_1_and_logged_once() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_env_filter("mimid_frontend_client=trace")
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("frontend.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let agent = tokio::spawn(async move {
        let conn = serve_as_version_1(&listener, 1).await;
        (listener, conn)
    });
    let client = Client::connect(config(&path), None).await.unwrap();
    let (listener, mut conn) = agent.await.unwrap();

    // The agent cannot be asked: no request goes out.
    assert_eq!(
        client.credential_active(CredentialId(3)).await.unwrap(),
        None
    );
    ping_is_next(&client, &mut conn).await;
    assert_eq!(old_agent_lines(&capture), 1);

    // The agent goes and comes back, still of version 1: the client
    // falls back again and says nothing more of it.
    drop(conn);
    let mut status = client.status();
    tokio::time::timeout(WAIT, status.wait_for(|s| *s == Status::Down))
        .await
        .expect("the client sees the agent gone")
        .unwrap();
    let mut conn = serve_as_version_1(&listener, 2).await;
    tokio::time::timeout(WAIT, status.wait_for(|s| matches!(s, Status::Up { .. })))
        .await
        .expect("the client is back")
        .unwrap();
    assert_eq!(
        client.credential_active(CredentialId(3)).await.unwrap(),
        None
    );
    ping_is_next(&client, &mut conn).await;
    assert_eq!(old_agent_lines(&capture), 1, "logged once per client");
}

fn config(path: &Path) -> ClientConfig {
    ClientConfig::new(path.to_owned(), "irc", "old-agent", b"token".to_vec())
}

/// Version 2 keeps `credential_active`, and the three actions that
/// gained a consent outcome still work against it: its answers carry no
/// `outcome` for them, which the client reads as `Accepted` as before
/// version 3 (decision mimid-1wgh.369).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_of_version_2_is_spoken_to_at_version_2() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("frontend.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let agent = tokio::spawn(async move { serve_falling_back_to(&listener, 2, 3).await });
    let client = Client::connect(config(&path), None).await.unwrap();
    let mut conn = agent.await.unwrap();

    let (active, ()) = tokio::join!(client.credential_active(CredentialId(3)), async {
        let (id, op) = next_request(&mut conn).await;
        assert_eq!(op, Op::CredentialActive { credential: 3 });
        conn.send(AgentMessage::Answer(Answer {
            id,
            result: Some(Payload::new(Value::Bool(true)).unwrap()),
            extra: Vec::new(),
        }))
        .await;
    });
    assert_eq!(active.unwrap(), Some(true));

    let invite = ["mimi://a.example/u/bob".to_owned()];
    let (created, ()) = tokio::join!(
        client.create_room_with_outcome("R1".to_owned(), "lobby", RoomAccess::default(), &invite,),
        answer_without_outcome(
            &mut conn,
            Op::CreateRoom {
                key: "R1".to_owned(),
                name: "lobby".to_owned(),
                invite: vec!["mimi://a.example/u/bob".to_owned()],
                discoverable: None,
                open_join: None,
            },
            "R1",
        )
    );
    let (room, outcome) = created.unwrap();
    assert_eq!(room.key, "R1");
    assert_eq!(outcome, StoreOutcome::Accepted);

    let (direct, ()) = tokio::join!(
        client.open_direct_with_outcome("R2".to_owned(), "mimi://a.example/u/bob"),
        answer_without_outcome(
            &mut conn,
            Op::OpenDirect {
                key: "R2".to_owned(),
                user: "mimi://a.example/u/bob".to_owned(),
            },
            "R2",
        )
    );
    let (room, made, outcome) = direct.unwrap();
    assert_eq!(room.key, "R2");
    assert!(made);
    assert_eq!(outcome, StoreOutcome::Accepted);

    let (call, ()) = tokio::join!(
        client.start_call_with_outcome("R3".to_owned(), "R1", Some(&invite)),
        answer_without_outcome(
            &mut conn,
            Op::StartCall {
                key: "R3".to_owned(),
                parent: "R1".to_owned(),
                among: Some(vec!["mimi://a.example/u/bob".to_owned()]),
            },
            "R3",
        )
    );
    let (room, outcome) = call.unwrap();
    assert_eq!(room.key, "R3");
    assert_eq!(outcome, StoreOutcome::Accepted);
}
