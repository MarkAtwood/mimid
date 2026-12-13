//! The front end's client against an agent of protocol version 1
//! (decision mimid-1wgh.382; bead mimid-hehk.255): it says version 2, is
//! refused `unsupportedVersion`, connects again saying version 1 and
//! works as before; `Client::credential_active` answers `None` without a
//! request, and the fallback is logged once however often the client
//! connects again.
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

use mimid_agent_store::credentials::CredentialId;
use mimid_frontend::{
    AgentHello, AgentMessage, Answer, ErrorCode, ErrorMessage, FrontEndMessage, Loaded,
    OLDEST_VERSION, Op, VERSION, frame,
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

/// Accepts the client's two connections of one attempt, as an agent of
/// version 1 would answer them: the first, saying version 2, refused
/// `unsupportedVersion` and closed; the second, saying version 1,
/// answered with `boot`, a run the client has not seen, so it loads (no
/// records) and subscribes. Returns the second.
async fn serve_as_version_1(listener: &UnixListener, boot: u8) -> Conn {
    let mut refused = Conn::accept(listener).await;
    assert_eq!(refused.hello().await, VERSION);
    let mut error = ErrorMessage::new(None, ErrorCode::UnsupportedVersion);
    error.text = Some("this agent speaks version 1".to_owned());
    refused.send(AgentMessage::Error(error)).await;
    drop(refused);

    let mut conn = Conn::accept(listener).await;
    assert_eq!(conn.hello().await, OLDEST_VERSION);
    conn.send(AgentMessage::Hello(AgentHello {
        v: OLDEST_VERSION,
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
