//! The front-end socket (docs/design/agent-frontend-protocol.md §4; bead
//! mimid-wmdj.1.3) over a real daemon on a temporary state directory:
//! how the socket is made and removed, who is let in, the flow limits,
//! the change feed and the self room.
//!
//! Oracles: the protocol's frames are built and read with mimid-frontend,
//! whose own fixtures are hand-encoded (its tests/fixtures/PROVENANCE);
//! the one hello the codec cannot build (no credential) is written as a
//! CBOR map by hand here. What the socket's file is comes from the file
//! system (`lstat`), not from the daemon. The self room's absence is
//! checked on the raw frame bytes, so no decoder can hide it.
//!
//! The wrong-uid refusal is driven in-crate on `admit` over
//! `tokio::io::duplex`, with a synthetic peer uid: a real Unix socket
//! cannot be connected to as another user without privileges the test
//! does not have. The accept loop passes the kernel's uid to `admit`,
//! whose peer check runs before anything is read; `peer_allowed` has its
//! own unit tests.

#![forbid(unsafe_code)]

mod common;

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use common::{ALICE, BOB, Outcome, Running, config_toml, server};
use mimid_agent::frontend_socket::{SUN_PATH_MAX, SocketError};
use mimid_agent::{Config, Daemon, StartError};
use mimid_frontend::cbor::{self, Value};
use mimid_frontend::frame;
use mimid_frontend::result::{ActionResult, AnswerResult, HistoryEntry, HistoryPage};
use mimid_frontend::{
    AgentHello, AgentMessage, Change, ErrorCode, FrontEndHello, FrontEndMessage, Op, RecordEntry,
    RecordType, Request, Secret, Topic, VERSION, flow,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// alice's configuration with the front-end socket on.
fn socket_config(server: &common::Server, dir: &Path) -> Config {
    Config::parse(&config_toml(
        server,
        ALICE,
        dir,
        "never",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap()
}

fn socket_path(config: &Config) -> PathBuf {
    config.state_dir.join(flow::SOCKET_NAME)
}

/// Makes `config`'s state directory 0700, as the agent would.
fn make_state_dir(config: &Config) {
    std::fs::create_dir_all(&config.state_dir).unwrap();
    std::fs::set_permissions(&config.state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// A front end's connection: frames in and out, and every frame body
/// received, raw, for a look at the bytes.
struct Fe {
    stream: UnixStream,
    reader: frame::Reader,
    received: Vec<Vec<u8>>,
    next_id: u64,
}

impl Fe {
    async fn connect(path: &Path) -> Self {
        Self {
            stream: UnixStream::connect(path).await.unwrap(),
            reader: frame::Reader::new(),
            received: Vec::new(),
            next_id: 0,
        }
    }

    async fn send_body(&mut self, body: &[u8]) {
        self.stream
            .write_all(&frame::encode(body).unwrap())
            .await
            .unwrap();
    }

    async fn send(&mut self, message: &FrontEndMessage) {
        self.send_body(&message.encode()).await;
    }

    /// The next message, or `None` once the agent has closed.
    async fn recv(&mut self) -> Option<AgentMessage> {
        loop {
            if let Some(body) = self.reader.next_frame().unwrap() {
                let message = AgentMessage::decode(&body).unwrap();
                self.received.push(body);
                return Some(message);
            }
            let mut buffer = vec![0; 64 * 1024];
            let n = self.stream.read(&mut buffer).await.unwrap_or(0);
            if n == 0 {
                return None;
            }
            self.reader.push(&buffer[..n]);
        }
    }

    /// Reads until the agent closes, which it must do next.
    async fn closed(&mut self) {
        assert_eq!(self.recv().await, None, "the agent closes the connection");
    }

    async fn hello_with(path: &Path, credential: &[u8], instance: &str) -> (Self, AgentMessage) {
        Self::hello_at(path, credential, instance, VERSION).await
    }

    /// [`Fe::hello_with`] saying version `v`.
    async fn hello_at(
        path: &Path,
        credential: &[u8],
        instance: &str,
        v: u64,
    ) -> (Self, AgentMessage) {
        let mut fe = Self::connect(path).await;
        fe.send(&FrontEndMessage::Hello(FrontEndHello {
            v,
            front_end: "test".to_owned(),
            instance: instance.to_owned(),
            credential: Secret::new(credential.to_vec()),
            extra: Vec::new(),
        }))
        .await;
        let answer = fe.recv().await.expect("the agent answers the hello");
        (fe, answer)
    }

    /// A connection past its hello.
    async fn hello(path: &Path, credential: &str, instance: &str) -> (Self, AgentHello) {
        match Self::hello_with(path, credential.as_bytes(), instance).await {
            (fe, AgentMessage::Hello(hello)) => (fe, hello),
            (_, other) => panic!("hello refused: {other:?}"),
        }
    }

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

    /// The `Answer` or `Error` of request `id`, skipping anything else.
    async fn answer(&mut self, id: u64) -> AgentMessage {
        loop {
            match self.recv().await.expect("the agent answers") {
                AgentMessage::Answer(a) if a.id == id => return AgentMessage::Answer(a),
                AgentMessage::Error(e) if e.id == Some(id) => return AgentMessage::Error(e),
                _ => {}
            }
        }
    }

    /// `op`'s `ActionResult`.
    async fn act(&mut self, op: Op) -> ActionResult {
        let id = self.request(op).await;
        match self.answer(id).await {
            AgentMessage::Answer(a) => ActionResult::from_payload(a.result.unwrap()).unwrap(),
            other => panic!("refused: {other:?}"),
        }
    }

    /// The code of `op`'s refusal.
    async fn refused(&mut self, op: Op) -> ErrorCode {
        let id = self.request(op).await;
        match self.answer(id).await {
            AgentMessage::Error(e) => e.code,
            other => panic!("answered: {other:?}"),
        }
    }

    /// `Load`: every record frame's images, and `Loaded`'s number.
    async fn load(&mut self) -> (Vec<RecordEntry>, u64) {
        let id = self.request(Op::Load).await;
        let mut records = Vec::new();
        loop {
            match self.recv().await.unwrap() {
                AgentMessage::Records(r) if r.id == id => records.extend(r.records),
                AgentMessage::Loaded(l) if l.id == id => return (records, l.seq),
                _ => {}
            }
        }
    }

    /// The next `Changed` that `pick` takes.
    async fn changed(
        &mut self,
        pick: impl Fn(&mimid_frontend::Changed) -> bool,
    ) -> mimid_frontend::Changed {
        loop {
            match self.recv().await.expect("the agent sends changes") {
                AgentMessage::Changed(c) if pick(&c) => return c,
                _ => {}
            }
        }
    }

    /// Whether any frame received holds `needle`.
    fn saw(&self, needle: &str) -> bool {
        self.received
            .iter()
            .any(|body| body.windows(needle.len()).any(|w| w == needle.as_bytes()))
    }
}

fn error_code(message: &AgentMessage) -> ErrorCode {
    match message {
        AgentMessage::Error(e) => e.code,
        other => panic!("not an error: {other:?}"),
    }
}

/// A stale socket from a killed daemon is replaced by a new one of mode
/// 0600 in the 0700 state directory, which a front end with the token
/// reaches; it is gone once the daemon stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_socket_is_replaced_and_removed_at_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    make_state_dir(&config);
    let path = socket_path(&config);
    // Bound and never listened on, not a dropped listener, whose
    // descriptor a process forked meanwhile would keep listening until
    // its exec (bead mimid-9kfv).
    let stale = tokio::net::UnixSocket::new_stream().unwrap();
    stale.bind(&path).unwrap();
    drop(stale);
    // Stale: a socket nobody listens on. (Its inode number is no oracle:
    // the file system may give the new socket the same one.)
    assert_eq!(
        std::os::unix::net::UnixStream::connect(&path)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::ConnectionRefused
    );

    let alice = Running::start(&config).await;
    let made = std::fs::symlink_metadata(&path).unwrap();
    assert!(made.file_type().is_socket());
    assert_eq!(made.permissions().mode() & 0o7777, 0o600);
    assert!(!config.state_dir.join("frontend.tmp").exists());

    let (_fe, hello) = Fe::hello(&path, &alice.token(), "one").await;
    assert_eq!(hello.v, VERSION);
    assert_eq!(hello.user, ALICE);
    assert_eq!(hello.boot, alice.store.boot());

    alice.stop().await;
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "removed at shutdown"
    );
}

/// A regular file or a directory at the socket's path is the user's, not
/// a socket the lock makes the agent's: the daemon refuses to start and
/// leaves it as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_regular_file_or_a_directory_at_the_path_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    make_state_dir(&config);
    let path = socket_path(&config);

    std::fs::write(&path, b"mine").unwrap();
    match Daemon::start(&config).await {
        Err(StartError::FrontendSocket(SocketError::NotASocket { kind, .. })) => {
            assert_eq!(kind, "regular file");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"mine");
    std::fs::remove_file(&path).unwrap();

    std::fs::create_dir(&path).unwrap();
    match Daemon::start(&config).await {
        Err(StartError::FrontendSocket(SocketError::NotASocket { kind, .. })) => {
            assert_eq!(kind, "directory");
        }
        other => panic!("{other:?}"),
    }
    assert!(std::fs::symlink_metadata(&path).unwrap().is_dir());
}

/// A second daemon on the same state directory is stopped by the state
/// lock before it looks at the socket's path: the first one's socket is
/// the same file and still serves (note §6 item 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_daemon_is_stopped_by_the_state_lock_before_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);
    let inode = std::fs::symlink_metadata(&path).unwrap().ino();

    match Daemon::start(&config).await {
        Err(StartError::Agent(mimid_agent_core::AgentError::Locked { .. })) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::symlink_metadata(&path).unwrap().ino(), inode);
    let (_fe, _) = Fe::hello(&path, &alice.token(), "one").await;
    alice.stop().await;
}

/// A socket path of `SUN_PATH_MAX` octets, one more than fits with its
/// NUL, is refused with an error that says so, and nothing is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_one_octet_too_long_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut config = socket_config(&server, dir.path());
    let fixed = dir.path().as_os_str().len() + 1 + 1 + flow::SOCKET_NAME.len();
    config.state_dir = dir.path().join("s".repeat(SUN_PATH_MAX - fixed));
    let path = socket_path(&config);
    assert_eq!(path.as_os_str().len(), SUN_PATH_MAX);
    match Daemon::start(&config).await {
        Err(StartError::FrontendSocket(error @ SocketError::PathTooLong { len, max, .. })) => {
            assert_eq!((len, max), (SUN_PATH_MAX, SUN_PATH_MAX));
            assert!(error.to_string().contains("shorter state_dir"), "{error}");
        }
        other => panic!("{other:?}"),
    }
    assert!(std::fs::symlink_metadata(&path).is_err());
}

/// From the agent's own uid, a hello with a wrong, empty or missing
/// credential is answered `unauthorized` and closed; the token and an
/// app password are let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_or_missing_credential_is_refused_from_the_same_uid() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);

    let (mut fe, answer) = Fe::hello_with(&path, b"not-the-token", "one").await;
    assert_eq!(error_code(&answer), ErrorCode::Unauthorized);
    fe.closed().await;

    // The codec builds no hello without a credential, so this one is
    // written by hand: {"t", "v", "frontEnd", "instance"}.
    let missing = cbor::encode(&Value::Map(vec![
        (Value::Text("t".into()), Value::Text("FrontEndHello".into())),
        (Value::Text("v".into()), Value::Uint(VERSION)),
        (Value::Text("frontEnd".into()), Value::Text("test".into())),
        (Value::Text("instance".into()), Value::Text("one".into())),
    ]));
    let mut fe = Fe::connect(&path).await;
    fe.send_body(&missing).await;
    assert_eq!(
        error_code(&fe.recv().await.unwrap()),
        ErrorCode::Unauthorized
    );
    fe.closed().await;

    let empty = cbor::encode(&Value::Map(vec![
        (Value::Text("t".into()), Value::Text("FrontEndHello".into())),
        (Value::Text("v".into()), Value::Uint(VERSION)),
        (Value::Text("frontEnd".into()), Value::Text("test".into())),
        (Value::Text("instance".into()), Value::Text("one".into())),
        (Value::Text("credential".into()), Value::Bytes(Vec::new())),
    ]));
    let mut fe = Fe::connect(&path).await;
    fe.send_body(&empty).await;
    assert_eq!(
        error_code(&fe.recv().await.unwrap()),
        ErrorCode::Unauthorized
    );
    fe.closed().await;

    // A request before the hello is no hello.
    let mut fe = Fe::connect(&path).await;
    fe.request(Op::Ping).await;
    assert_eq!(error_code(&fe.recv().await.unwrap()), ErrorCode::BadMessage);
    fe.closed().await;

    let (_, password) = alice.credentials.add("frontend", "test").await.unwrap();
    let (_a, _) = Fe::hello(&path, password.shown(), "one").await;
    let (_b, _) = Fe::hello(&path, &alice.token(), "two").await;
    alice.stop().await;
}

/// Beads mimid-hehk.11, mimid-hehk.277: a hello body past
/// `flow::MAX_HELLO_LEN`, 8 KiB, is refused `tooLarge` before it is
/// decoded, whatever its credential; one at the limit is decoded and let
/// in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hello_past_its_limit_is_too_large_and_at_it_let_in() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);
    let token = alice.token();
    let hello_of = |len: usize| {
        let padded = |n: usize| {
            FrontEndMessage::Hello(FrontEndHello {
                v: VERSION,
                front_end: "test".to_owned(),
                instance: "one".to_owned(),
                credential: Secret::new(token.as_bytes().to_vec()),
                extra: vec![(Value::Text("pad".into()), Value::Bytes(vec![0; n]))],
            })
            .encode()
        };
        // The bstr head grows from 1 to 3 octets for these lengths.
        let empty = padded(0).len();
        padded(len - empty - 2)
    };

    const LIMIT: usize = 8 * 1024;
    assert_eq!(flow::MAX_HELLO_LEN, LIMIT);
    let past = hello_of(LIMIT + 1);
    assert_eq!(past.len(), LIMIT + 1);
    let mut fe = Fe::connect(&path).await;
    fe.send_body(&past).await;
    assert_eq!(error_code(&fe.recv().await.unwrap()), ErrorCode::TooLarge);
    fe.closed().await;

    let at = hello_of(LIMIT);
    assert_eq!(at.len(), LIMIT);
    let mut fe = Fe::connect(&path).await;
    fe.send_body(&at).await;
    assert!(matches!(fe.recv().await, Some(AgentMessage::Hello(_))));
    alice.stop().await;
}

/// A second connection naming an `instance` that is connected is `busy`;
/// another instance is not, and the name is free again once its
/// connection has closed (decision mimid-1wgh.266).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_connection_of_the_same_instance_is_busy() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);
    let token = alice.token();

    let (mut first, _) = Fe::hello(&path, &token, "irc-1").await;
    let (mut again, answer) = Fe::hello_with(&path, token.as_bytes(), "irc-1").await;
    assert_eq!(error_code(&answer), ErrorCode::Busy);
    again.closed().await;
    let (_other, _) = Fe::hello(&path, &token, "irc-2").await;

    // A frame that is no message closes the first; once its close is
    // seen, the name is free.
    first.send_body(&[0xa0]).await;
    assert_eq!(
        error_code(&first.recv().await.unwrap()),
        ErrorCode::BadMessage
    );
    first.closed().await;
    let (_back, _) = Fe::hello(&path, &token, "irc-1").await;
    alice.stop().await;
}

/// `MAX_CONNECTIONS` past their hello at once; the next is answered
/// `rateLimited` after its hello, which passed, and closed, and a place
/// freed is taken again. A connection is given its place only once its
/// hello's credential has passed (decision mimid-1wgh.275 as amended by
/// bead mimid-hehk.295).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_connections_is_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);
    let token = alice.token();

    let mut open = Vec::new();
    for n in 0..flow::MAX_CONNECTIONS {
        open.push(Fe::hello(&path, &token, &format!("fe-{n}")).await.0);
    }
    let (mut over, answer) = Fe::hello_with(&path, token.as_bytes(), "fe-over").await;
    match answer {
        AgentMessage::Error(e) => {
            assert_eq!(e.code, ErrorCode::RateLimited);
            assert_eq!(e.id, None);
        }
        other => panic!("{other:?}"),
    }
    over.closed().await;

    let mut first = open.remove(0);
    first.send_body(&[0xa0]).await;
    first.recv().await;
    first.closed().await;
    let (_again, _) = Fe::hello(&path, &token, "fe-0").await;
    alice.stop().await;
}

/// `MAX_OUTSTANDING` requests at once: the next is answered
/// `rateLimited` at once and the connection stays; the others are
/// answered, in any order, once the agent is free (Ping waits for its
/// lock, decision mimid-1wgh.132). An id used twice while outstanding
/// closes the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_outstanding_is_enforced_and_an_outstanding_id_is_not_reused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);
    let (mut fe, _) = Fe::hello(&path, &alice.token(), "one").await;

    let held = alice.store.agent().lock().await;
    for _ in 0..flow::MAX_OUTSTANDING {
        fe.request(Op::Ping).await;
    }
    let over = fe.request(Op::Ping).await;
    match fe.recv().await.unwrap() {
        AgentMessage::Error(e) => {
            assert_eq!((e.id, e.code), (Some(over), ErrorCode::RateLimited));
        }
        other => panic!("{other:?}"),
    }
    drop(held);
    let mut answered = std::collections::BTreeSet::new();
    while answered.len() < flow::MAX_OUTSTANDING {
        match fe.recv().await.unwrap() {
            AgentMessage::Answer(a) => assert!(answered.insert(a.id)),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        answered,
        (1..=flow::MAX_OUTSTANDING as u64).collect::<std::collections::BTreeSet<_>>()
    );

    let held = alice.store.agent().lock().await;
    let ping = |id| {
        FrontEndMessage::Request(Request {
            id,
            op: Op::Ping,
            extra: Vec::new(),
        })
    };
    fe.send(&ping(100)).await;
    fe.send(&ping(100)).await;
    match fe.recv().await.unwrap() {
        AgentMessage::Error(e) => assert_eq!((e.id, e.code), (Some(100), ErrorCode::BadMessage)),
        other => panic!("{other:?}"),
    }
    drop(held);
    // The first Ping 100 may still be answered before the close.
    while fe.recv().await.is_some() {}
    alice.stop().await;
}

/// The whole path: Load, Subscribe from its number, then the front end
/// makes a room and sends in it, and sees its message as `Changed` with
/// the record, `ext` and all of the front end's own left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn load_subscribe_then_a_send_comes_back_as_changed() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);
    let (mut fe, _) = Fe::hello(&path, &alice.token(), "one").await;

    let (_, seq) = fe.load().await;
    let id = fe.request(Op::Subscribe { from: seq }).await;
    assert!(matches!(fe.answer(id).await, AgentMessage::Answer(_)));

    let room_key = alice.store.new_key();
    let room = fe
        .act(Op::CreateRoom {
            key: room_key.clone(),
            name: "lobby".to_owned(),
            invite: Vec::new(),
            discoverable: None,
            open_join: None,
        })
        .await;
    assert_eq!(room.record.unwrap().key(), Some(room_key.as_str()));

    let message_key = alice.store.new_key();
    let sent = fe
        .act(Op::Send {
            key: message_key.clone(),
            room: room_key.clone(),
            text: "hello over the socket".to_owned(),
            body_type: None,
            files: None,
            expiry: None,
            in_reply_to: None,
            in_reply_to_version: None,
            topic: Topic::OfReply,
        })
        .await;
    assert_eq!(sent.record.unwrap().key(), Some(message_key.as_str()));

    let changed = fe
        .changed(|c| c.change == Change::MessageAdded(message_key.clone()))
        .await;
    let record = changed.record.expect("the record as it is now");
    assert_eq!(record.key(), Some(message_key.as_str()));
    assert_eq!(
        record.get("body"),
        Some(&Value::Text("hello over the socket".to_owned()))
    );
    assert_eq!(record.get("room"), Some(&Value::Text(room_key.clone())));
    assert!(record.get("ext").is_none());

    // The same Send with a Markdown body type keeps it, for a front end
    // that writes GFM-MIMI mention links (mimi-content-10 §5.4).
    let markdown_key = alice.store.new_key();
    let sent = fe
        .act(Op::Send {
            key: markdown_key.clone(),
            room: room_key.clone(),
            text: "[@Alice](mimi://a.example/u/alice)".to_owned(),
            body_type: Some(mimid_frontend::BodyType::Markdown),
            files: None,
            expiry: None,
            in_reply_to: None,
            in_reply_to_version: None,
            topic: Topic::OfReply,
        })
        .await;
    let record = sent.record.expect("the markdown record");
    assert_eq!(record.key(), Some(markdown_key.as_str()));
    assert_eq!(
        record.get("bodyType"),
        Some(&Value::Text("text/markdown".to_owned()))
    );

    // A History page holds it too.
    let id = fe
        .request(Op::History {
            room: room_key,
            message: None,
            time: None,
            direction: mimid_frontend::Direction::Before,
            limit: 10,
        })
        .await;
    match fe.answer(id).await {
        AgentMessage::Answer(a) => {
            let page =
                mimid_frontend::result::HistoryPage::from_payload(a.result.unwrap()).unwrap();
            assert!(
                page.messages
                    .iter()
                    .any(|m| m.key() == Some(message_key.as_str()))
            );
        }
        other => panic!("{other:?}"),
    }
    alice.stop().await;
}

/// A record whose image does not fit in one frame is sent as its stub,
/// never left out (decision mimid-1wgh.275 item 4, as Mark changed it on
/// 2026-12-04): its `Changed` carries `stub` and no `record`, and `Load`
/// carries the stub in its place. Two are planted through the store's own
/// methods: a notice of the system Chat and a person's name, each one
/// frame long. A third, small change marks the end of the batch, so a
/// `Changed` that is never sent is seen missing rather than waited for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_too_large_for_a_frame_is_sent_as_its_stub() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    alice.store.tell_reachability(false).await;
    alice.store.save().await.unwrap();
    let chat = alice.store.system_chat().expect("a system Chat").key;
    let path = socket_path(&config);
    let (mut fe, _) = Fe::hello(&path, &alice.token(), "one").await;
    let (_, seq) = fe.load().await;
    let id = fe.request(Op::Subscribe { from: seq }).await;
    assert!(matches!(fe.answer(id).await, AgentMessage::Answer(_)));

    let huge = "x".repeat(mimid_frontend::MAX_FRAME_LEN);
    let message = alice
        .store
        .answer_in_system_chat(std::slice::from_ref(&huge))
        .expect("a system Chat");
    let person = alice.store.new_key();
    alice
        .store
        .add_person(person.clone(), "mimi://a.example/u/huge", Some(huge));
    let marker = alice.store.new_key();
    alice
        .store
        .add_person(marker.clone(), "mimi://a.example/u/marker", None);
    alice.store.save().await.unwrap();

    let mut changes = Vec::new();
    loop {
        match fe.recv().await.expect("the agent sends changes") {
            AgentMessage::Changed(c) if c.change == Change::PersonAdded(marker.clone()) => break,
            AgentMessage::Changed(c) => changes.push(c),
            _ => {}
        }
    }
    let stub_of = |change: &Change| {
        let changed = changes
            .iter()
            .find(|c| c.change == *change)
            .unwrap_or_else(|| panic!("no Changed for {change:?}"));
        assert!(changed.record.is_none(), "no image: {change:?}");
        changed
            .stub
            .clone()
            .unwrap_or_else(|| panic!("no stub: {change:?}"))
    };
    let at_least = mimid_frontend::MAX_FRAME_LEN as u64;
    let m = stub_of(&Change::MessageAdded(message.clone()));
    assert_eq!(m.record_type, RecordType::Message);
    assert_eq!(m.key, message);
    assert_eq!(m.room.as_deref(), Some(chat.as_str()), "the room it is in");
    assert!(m.size > at_least, "its size: {}", m.size);
    let p = stub_of(&Change::PersonAdded(person.clone()));
    assert_eq!(
        (p.record_type, p.key.as_str(), p.room.as_deref()),
        (RecordType::Person, person.as_str(), None)
    );
    assert!(p.size > at_least);

    let (records, _) = fe.load().await;
    let mut stubs: Vec<(String, RecordType)> = records
        .iter()
        .filter_map(|entry| match entry {
            RecordEntry::Stub(s) => Some((s.key.clone(), s.record_type)),
            _ => None,
        })
        .collect();
    stubs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut expected = vec![(message, RecordType::Message), (person, RecordType::Person)];
    expected.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(stubs, expected, "both are in Load, and only they are stubs");
    assert!(
        records.iter().any(|entry| matches!(
            entry,
            RecordEntry::Record(r) if r.record.key() == Some(marker.as_str())
        )),
        "a record that fits is whole"
    );
    alice.stop().await;
}

/// A message whose image does not fit in a frame is in a History page as
/// its stub, with its key, room and size, between the messages around it,
/// which are whole (decision mimid-1wgh.346).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_history_page_carries_a_message_too_large_for_a_frame_as_its_stub() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    alice.store.tell_reachability(false).await;
    alice.store.save().await.unwrap();
    let chat = alice.store.system_chat().expect("a system Chat").key;
    let huge = "x".repeat(mimid_frontend::MAX_FRAME_LEN);
    let note = |line: &str| {
        alice
            .store
            .answer_in_system_chat(&[line.to_owned()])
            .expect("a system Chat")
    };
    let before = note("before the large one");
    let large = note(&huge);
    let after = note("after the large one");
    alice.store.save().await.unwrap();

    let path = socket_path(&config);
    let (mut fe, _) = Fe::hello(&path, &alice.token(), "one").await;
    let id = fe
        .request(Op::History {
            room: chat.clone(),
            message: None,
            time: None,
            direction: mimid_frontend::Direction::Before,
            limit: 100,
        })
        .await;
    let page = match fe.answer(id).await {
        AgentMessage::Answer(a) => HistoryPage::from_payload(a.result.unwrap()).unwrap(),
        other => panic!("{other:?}"),
    };
    let keys: Vec<&str> = page.messages.iter().filter_map(HistoryEntry::key).collect();
    let at = keys
        .iter()
        .position(|k| *k == large)
        .unwrap_or_else(|| panic!("the large message is in the page: {keys:?}"));
    assert_eq!(
        &keys[at - 1..=at + 1],
        &[before.as_str(), large.as_str(), after.as_str()],
        "in its place among the others"
    );
    let HistoryEntry::Stub(stub) = &page.messages[at] else {
        panic!("not a stub: {:?}", page.messages[at]);
    };
    assert_eq!(stub.record_type, RecordType::Message);
    assert_eq!(
        stub.room.as_deref(),
        Some(chat.as_str()),
        "the room it is in"
    );
    assert!(
        stub.size > mimid_frontend::MAX_FRAME_LEN as u64,
        "its size: {}",
        stub.size
    );
    for (i, entry) in page.messages.iter().enumerate() {
        if i != at {
            assert!(
                matches!(entry, HistoryEntry::Message(_)),
                "every other message is whole: {entry:?}"
            );
        }
    }
    let HistoryEntry::Message(image) = &page.messages[at + 1] else {
        unreachable!("checked above");
    };
    assert_eq!(image.get("room"), Some(&Value::Text(chat)));
    assert!(!page.more, "the whole history fits");
    alice.stop().await;
}

/// `TooOld` three ways: a number this run never gave (another run's,
/// whose boot the hello no longer carries), a subscriber that falls
/// behind the log, and a number the log no longer reaches. After it the
/// front end loads and subscribes again on the same connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_old_and_a_new_boot() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);
    let (mut fe, first) = Fe::hello(&path, &alice.token(), "one").await;

    let ahead = alice.store.last_seq() + 1_000_000;
    let id = fe.request(Op::Subscribe { from: ahead }).await;
    match fe.recv().await.unwrap() {
        AgentMessage::TooOld(t) => assert_eq!(t.id, id),
        other => panic!("{other:?}"),
    }

    let (_, seq) = fe.load().await;
    let id = fe.request(Op::Subscribe { from: seq }).await;
    assert!(matches!(fe.answer(id).await, AgentMessage::Answer(_)));
    // More changes in one save than the log keeps. The agent's lock keeps
    // the sync, which saves under it, from publishing part of them first.
    {
        let _agent = alice.store.agent().lock().await;
        for n in 0..=mimid_agent_store::feed::MAX_LOGGED_CHANGES {
            alice.store.add_person(
                alice.store.new_key(),
                &format!("mimi://a.example/u/p{n}"),
                None,
            );
        }
        alice.store.save().await.unwrap();
    }
    loop {
        match fe.recv().await.unwrap() {
            AgentMessage::TooOld(t) => {
                assert_eq!(t.id, id);
                break;
            }
            AgentMessage::Changed(_) => {}
            other => panic!("{other:?}"),
        }
    }
    let id = fe.request(Op::Subscribe { from: seq }).await;
    match fe.recv().await.unwrap() {
        AgentMessage::TooOld(t) => assert_eq!(t.id, id),
        other => panic!("{other:?}"),
    }
    let (records, seq) = fe.load().await;
    assert!(records.len() > mimid_agent_store::feed::MAX_LOGGED_CHANGES);
    let id = fe.request(Op::Subscribe { from: seq }).await;
    assert!(matches!(fe.answer(id).await, AgentMessage::Answer(_)));
    drop(fe);

    alice.stop().await;
    let again = Running::start(&config).await;
    let (_fe, second) = Fe::hello(&path, &again.token(), "one").await;
    assert_ne!(second.boot, first.boot, "a new run of the store");
    again.stop().await;
}

/// The self room exists, and a Room record for it is even put in the
/// store with a read position: no frame carries its URI or keys, not
/// `Load`'s, not `Changed`'s, not an answer's, and a request naming it is
/// `notFound`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_self_room_appears_in_no_frame() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    assert!(config.self_room.enabled);
    let alice = Running::start(&config).await;
    let store = &alice.store;
    let self_room = server
        .look()
        .feed(store)
        .until("the sync to make the self room", async || {
            store.sync().await.unwrap();
            match store.agent().lock().await.self_room() {
                Some(room) => Outcome::Ready(room),
                None => Outcome::Waiting,
            }
        })
        .await;

    let path = socket_path(&config);
    let (mut fe, _) = Fe::hello(&path, &alice.token(), "one").await;
    let (_, seq) = fe.load().await;
    let id = fe.request(Op::Subscribe { from: seq }).await;
    assert!(matches!(fe.answer(id).await, AgentMessage::Answer(_)));

    // The second guard: a record the sync never makes.
    const ROOM_KEY: &str = "01SELFROOMKEYXXXXXXXXXXXXX";
    const POSITION_KEY: &str = "01SELFPOSITIONKEYXXXXXXXXX";
    store.state().rooms.insert(
        ROOM_KEY.to_owned(),
        mimid_agent_store::record::Room {
            key: ROOM_KEY.to_owned(),
            uri: self_room.clone(),
            name: Some("self".to_owned()),
            subject: None,
            subject_set: None,
            status: mimid_agent_store::record::RoomStatus::Active,
            participants: Vec::new(),
            role_names: Default::default(),
            role_capabilities: Default::default(),
            message_expiry_seconds: None,
            direct: false,
            pending_direct_peer: None,
            parent: None,
            call: false,
            discoverable: false,
            open_join: false,
            access_set: None,
            ext: Default::default(),
        },
    );
    store.set_read_position(POSITION_KEY.to_owned(), ROOM_KEY.to_owned(), None, Some(1));
    store.save().await.unwrap();
    // A change after it: once it is seen, the one before was passed over.
    let marker = store.new_key();
    fe.act(Op::AddPerson {
        key: marker.clone(),
        user: "mimi://a.example/u/marker".to_owned(),
        display_name: None,
    })
    .await;
    fe.changed(|c| c.change == Change::PersonAdded(marker.clone()))
        .await;

    assert_eq!(
        fe.refused(Op::SetSubject {
            room: ROOM_KEY.to_owned(),
            subject: "x".to_owned(),
        })
        .await,
        ErrorCode::NotFound
    );
    assert_eq!(
        fe.refused(Op::ForgetReadPosition {
            key: POSITION_KEY.to_owned(),
        })
        .await,
        ErrorCode::NotFound
    );
    // Moving the self room's read position to another room would hand
    // its record back in the answer.
    assert_eq!(
        fe.refused(Op::SetReadPosition {
            key: POSITION_KEY.to_owned(),
            room: marker.clone(),
            message: None,
            at: Some(2),
        })
        .await,
        ErrorCode::NotFound
    );
    assert_eq!(
        fe.refused(Op::History {
            room: ROOM_KEY.to_owned(),
            message: None,
            time: None,
            direction: mimid_frontend::Direction::Before,
            limit: 10,
        })
        .await,
        ErrorCode::NotFound
    );
    let (records, _) = fe.load().await;
    assert!(!records.is_empty(), "the load is not empty");

    for needle in [self_room.as_str(), ROOM_KEY, POSITION_KEY] {
        assert!(!fe.saw(needle), "{needle} reached the front end");
    }
    assert!(store.state().read_positions.contains_key(POSITION_KEY));
    alice.stop().await;
}

/// A credential the front end was told of by `Login` is pushed as
/// `CredentialRevoked` when revoked, and the connection stays; the
/// hello's own is pushed and the connection closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_credential_is_pushed_and_the_hellos_closes_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);
    let (front_end, front_password) = alice.credentials.add("frontend", "test").await.unwrap();
    let (user, user_password) = alice.credentials.add("user", "test").await.unwrap();
    let (mut fe, _) = Fe::hello(&path, front_password.shown(), "one").await;

    let id = fe
        .request(Op::Login {
            secret: Secret::new(user_password.shown().as_bytes().to_vec()),
            source: Some("192.0.2.1:6667".to_owned()),
        })
        .await;
    match fe.answer(id).await {
        AgentMessage::Answer(a) => {
            let credential =
                mimid_frontend::result::Credential::from_payload(a.result.unwrap()).unwrap();
            assert_eq!(
                (credential.id, credential.name.as_str()),
                (user.id.0, "user")
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        fe.refused(Op::Login {
            secret: Secret::new(b"wrong-password".to_vec()),
            source: Some("192.0.2.1".to_owned()),
        })
        .await,
        ErrorCode::Unauthorized
    );

    alice.credentials.revoke("user", "test").await.unwrap();
    match fe.recv().await.unwrap() {
        AgentMessage::CredentialRevoked(r) => assert_eq!(r.credential, user.id.0),
        other => panic!("{other:?}"),
    }
    let id = fe.request(Op::Ping).await;
    assert!(matches!(fe.answer(id).await, AgentMessage::Answer(_)));

    alice.credentials.revoke("frontend", "test").await.unwrap();
    match fe.recv().await.unwrap() {
        AgentMessage::CredentialRevoked(r) => assert_eq!(r.credential, front_end.id.0),
        other => panic!("{other:?}"),
    }
    fe.closed().await;
    alice.stop().await;
}

/// `CredentialActive`'s answer (decision mimid-1wgh.382).
async fn credential_active(fe: &mut Fe, id: i64) -> bool {
    let asked = fe.request(Op::CredentialActive { credential: id }).await;
    match fe.answer(asked).await {
        AgentMessage::Answer(a) => match a.result.as_ref().map(mimid_frontend::Payload::value) {
            Some(Value::Bool(active)) => *active,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// Decision mimid-1wgh.382 (bead mimid-hehk.255): on a version 2
/// connection `CredentialActive` answers `true` for an active app
/// password of the user's and for the agent token, `false` for a revoked
/// one and for an id never issued; one answered `true` is watched, so its
/// revocation is pushed though the connection never logged in with it.
/// A hello of version 1 is answered at version 1, and there
/// `CredentialActive` is no message of the version: `badMessage`, and
/// the connection closes. A hello of version 4 is `unsupportedVersion`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credential_active_answers_on_version_2_and_is_no_message_of_version_1() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);
    let (_, front_password) = alice.credentials.add("frontend", "test").await.unwrap();
    let (phone, _) = alice.credentials.add("phone", "test").await.unwrap();
    let (gone, _) = alice.credentials.add("gone", "test").await.unwrap();
    alice.credentials.revoke("gone", "test").await.unwrap();
    let token = alice.token();
    let operator = alice
        .credentials
        .logins()
        .check_hello(token.trim().as_bytes())
        .expect("the agent token")
        .id;

    let (mut fe, answer) = Fe::hello_at(&path, front_password.shown().as_bytes(), "two", 2).await;
    let AgentMessage::Hello(hello) = answer else {
        panic!("hello refused: {answer:?}");
    };
    assert_eq!(hello.v, 2);
    assert!(credential_active(&mut fe, phone.id.0).await);
    assert!(credential_active(&mut fe, operator.0).await);
    assert!(!credential_active(&mut fe, gone.id.0).await);
    assert!(!credential_active(&mut fe, 999_999).await);
    assert!(!credential_active(&mut fe, i64::MIN).await);

    alice.credentials.revoke("phone", "test").await.unwrap();
    match fe.recv().await.unwrap() {
        AgentMessage::CredentialRevoked(r) => assert_eq!(r.credential, phone.id.0),
        other => panic!("{other:?}"),
    }
    assert!(!credential_active(&mut fe, phone.id.0).await);
    drop(fe);

    let (mut old, answer) = Fe::hello_at(&path, front_password.shown().as_bytes(), "one", 1).await;
    match answer {
        AgentMessage::Hello(hello) => assert_eq!(hello.v, 1),
        other => panic!("{other:?}"),
    }
    let id = old.request(Op::Ping).await;
    assert!(matches!(old.answer(id).await, AgentMessage::Answer(_)));
    let id = old
        .request(Op::CredentialActive {
            credential: operator.0,
        })
        .await;
    match old.answer(id).await {
        AgentMessage::Error(e) => assert_eq!(e.code, ErrorCode::BadMessage),
        other => panic!("{other:?}"),
    }
    old.closed().await;

    let (mut newer, answer) =
        Fe::hello_at(&path, front_password.shown().as_bytes(), "four", 4).await;
    assert_eq!(error_code(&answer), ErrorCode::UnsupportedVersion);
    newer.closed().await;
    alice.stop().await;
}

/// `consentRequested` is a member of version 3's closed `outcome` set
/// (decision mimid-1wgh.369): a version 2 connection is refused with an
/// existing error rather than sent it, and a version 3 connection reads
/// it, for a room made by the action and for a direct room retried while
/// its invite waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consent_request_outcome_is_delivered_only_to_version_3() {
    use mimid_frontend::result::{ConsentRequest, Outcome as WireOutcome};
    use mimid_server::store::ConsentMode;

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    server
        .store
        .set_consent_mode(BOB, ConsentMode::Explicit)
        .await
        .unwrap();
    let _bob = key_package_user(&server, BOB, dir.path()).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);

    // A version 2 connection cannot be sent `consentRequested`.
    let (mut v2, answer) = Fe::hello_at(&path, alice.token().as_bytes(), "two", 2).await;
    match answer {
        AgentMessage::Hello(hello) => assert_eq!(hello.v, 2),
        other => panic!("hello refused: {other:?}"),
    }
    let id = v2
        .request(Op::CreateRoom {
            key: alice.store.new_key(),
            name: "waiting".to_owned(),
            invite: vec![BOB.to_owned()],
            discoverable: None,
            open_join: None,
        })
        .await;
    match v2.answer(id).await {
        AgentMessage::Error(error) => {
            assert_eq!(error.id, Some(id));
            assert_eq!(error.code, ErrorCode::NotAllowed);
        }
        other => panic!("a v2 connection was sent the v3 outcome: {other:?}"),
    }

    // Version 3 gets it, with the pending request and the made room.
    let (mut v3, _) = Fe::hello(&path, &alice.token(), "three").await;
    let made = v3
        .act(Op::CreateRoom {
            key: alice.store.new_key(),
            name: "waiting too".to_owned(),
            invite: vec![BOB.to_owned()],
            discoverable: None,
            open_join: None,
        })
        .await;
    assert_eq!(made.outcome, Some(WireOutcome::ConsentRequested));
    assert!(made.record.is_some(), "the room made is returned");
    let request = ConsentRequest::from_value(made.value.expect("a pending request").value())
        .expect("a consent request value");
    assert_eq!(request.user, BOB);
    assert!(!request.already_pending);

    // The same for a direct room, and a retry of it is still pending,
    // with `made` false and the same room.
    let direct = v3
        .act(Op::OpenDirect {
            key: alice.store.new_key(),
            user: BOB.to_owned(),
        })
        .await;
    assert_eq!(direct.outcome, Some(WireOutcome::ConsentRequested));
    assert_eq!(direct.changed, Some(true));
    let direct_room = direct.record.clone().expect("the direct room");
    let direct_key = direct
        .value
        .as_ref()
        .and_then(|value| match value.value() {
            Value::Map(entries) => entries.iter().find_map(|(key, value)| match (key, value) {
                (Value::Text(key), Value::Text(room)) if key == "room" => Some(room.clone()),
                _ => None,
            }),
            _ => None,
        })
        .expect("the direct room's URI");
    let again = v3
        .act(Op::OpenDirect {
            key: alice.store.new_key(),
            user: BOB.to_owned(),
        })
        .await;
    assert_eq!(again.outcome, Some(WireOutcome::ConsentRequested));
    assert_eq!(again.changed, Some(false), "no second room");
    assert_eq!(again.record, Some(direct_room));
    let pending = ConsentRequest::from_value(again.value.expect("a pending request").value())
        .expect("a consent request value");
    assert!(pending.already_pending, "the request was not duplicated");
    assert_eq!(pending.room, direct_key);

    // The older connection is refused on that direct retry too, rather
    // than sent the version 3 outcome.
    let id = v2
        .request(Op::OpenDirect {
            key: alice.store.new_key(),
            user: BOB.to_owned(),
        })
        .await;
    match v2.answer(id).await {
        AgentMessage::Error(error) => assert_eq!(error.code, ErrorCode::NotAllowed),
        other => panic!("a v2 connection was sent the v3 outcome: {other:?}"),
    }

    drop(v2);
    drop(v3);
    alice.stop().await;
}

/// A daemon for `user`, with the KeyPackages an invite fetches published.
async fn key_package_user(server: &common::Server, user: &'static str, dir: &Path) -> Running {
    let config = Config::parse(&config_toml(server, user, dir, "never", "")).unwrap();
    let running = Running::start(&config).await;
    running
        .store
        .agent()
        .lock()
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    running
}

/// A request that holds a guard of the user's until it is let go, which
/// is what it takes for a daemon's shutdown to finish: the user's stop
/// goes out before the connections are closed, because a long-lived
/// request may end at that stop rather than at `Connections::close` (bead
/// mimid-hehk.241).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_sends_the_user_stop_before_it_waits_for_connection_guards() {
    const WAIT: std::time::Duration = std::time::Duration::from_secs(60);

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let store = std::sync::Arc::clone(&alice.store);
    let guard = store.connections().hold().unwrap();
    let request = tokio::spawn(async move {
        // A request whose end waits for the user's stop learns of it at
        // the same time as the close. It ends only if the stop came first.
        guard.closed().await;
        let stopping = store.stopping();
        drop(guard);
        stopping
    });
    let stopping = tokio::spawn(alice.stop());
    tokio::time::timeout(WAIT, stopping)
        .await
        .expect("the daemon's shutdown deadlocked on a request's guard")
        .unwrap();
    assert!(
        request.await.unwrap(),
        "the user's stop was not sent before its connections were closed"
    );
}

/// A `CreateRoom` held between its two invites, and its connection closed
/// before it is let go: the action finishes both invites, saves and
/// publishes the room, and a user's stop waits for it (bead
/// mimid-hehk.241). The connection's place and instance are free while it
/// runs on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_action_outlives_its_connection_and_a_user_stop_waits_for_it() {
    const CAROL: &str = "mimi://a.example/u/carol";
    const WAIT: std::time::Duration = std::time::Duration::from_secs(60);

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let bob = key_package_user(&server, BOB, dir.path()).await;
    let carol = key_package_user(&server, CAROL, dir.path()).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let path = socket_path(&config);
    let (mut fe, _) = Fe::hello(&path, &alice.token(), "one").await;

    let handle = alice.store.agent().lock().await.provider_handle();
    let mut first_fetch = handle.hold_next(mimid_live::OpKind::FetchKeyMaterial);
    let room_key = alice.store.new_key();
    fe.request(Op::CreateRoom {
        key: room_key.clone(),
        name: "two invitees".to_owned(),
        invite: vec![BOB.to_owned(), CAROL.to_owned()],
        discoverable: None,
        open_join: None,
    })
    .await;
    // The room is hosted, and the first invite's KeyMaterial/fetch is
    // held before it is sent.
    tokio::time::timeout(WAIT, first_fetch.reached())
        .await
        .expect("the first invite's KeyMaterial/fetch was not held");
    // The first invite's Commit is the next Update once the fetch goes.
    let mut first_commit = handle.hold_next(mimid_live::OpKind::Update);

    // A second hello ends the connection, as a front end sending a bad
    // frame does; the close is what says the agent has let go of it.
    fe.send(&FrontEndMessage::Hello(FrontEndHello {
        v: VERSION,
        front_end: "test".to_owned(),
        instance: "one".to_owned(),
        credential: Secret::new(alice.token().into_bytes()),
        extra: Vec::new(),
    }))
    .await;
    tokio::time::timeout(WAIT, async { while fe.recv().await.is_some() {} })
        .await
        .expect("the agent did not close the connection");

    // The action goes on from where it was held: the first invite's
    // Commit is built, and held before it is sent.
    first_fetch.release();
    tokio::time::timeout(WAIT, first_commit.reached())
        .await
        .expect("the action did not go on to its first Commit after the close");
    // The second invite's KeyMaterial/fetch is the next one once the
    // first Commit goes.
    let mut second_fetch = handle.hold_next(mimid_live::OpKind::FetchKeyMaterial);
    first_commit.release();
    tokio::time::timeout(WAIT, second_fetch.reached())
        .await
        .expect("the action did not reach its second invite after the close");

    // Its connection's instance and place are free while it runs on.
    let (again, _) = tokio::time::timeout(WAIT, Fe::hello(&path, &alice.token(), "one"))
        .await
        .expect("the closed connection's instance was not given back");
    drop(again);

    // The daemon's shutdown waits for the action's guard. It sends the
    // user's stop first, then closes the connections; the close waits.
    let store = std::sync::Arc::clone(&alice.store);
    let stopping = tokio::spawn(alice.stop());
    tokio::time::timeout(WAIT, async {
        while !store.connections().is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the user's stop did not start");
    tokio::task::yield_now().await;
    assert!(
        !stopping.is_finished(),
        "the user's stop did not wait for the store action"
    );

    second_fetch.release();
    tokio::time::timeout(WAIT, stopping)
        .await
        .expect("the user's stop did not finish")
        .unwrap();

    // Both invites are in the room, and the action's own save published
    // RoomAdded: a room made whole, not one a later sync reconciled.
    tokio::time::timeout(
        WAIT,
        common::until_store("the room to be saved and published", &store, |store| {
            let has_room = store.state().rooms.contains_key(&room_key);
            has_room
                && store.changes_since(0).is_ok_and(|changes| {
                    changes.iter().any(|(_, change)| {
                        matches!(change, mimid_agent_store::Change::RoomAdded(key) if key == &room_key)
                    })
                })
        }),
    )
    .await
    .expect("the room was not made");
    let room = store
        .state()
        .rooms
        .get(&room_key)
        .cloned()
        .expect("the room is in the store");
    let participants: std::collections::BTreeSet<&str> = room
        .participants
        .iter()
        .map(|participant| participant.user.as_str())
        .collect();
    assert!(participants.contains(ALICE), "{participants:?}");
    assert!(participants.contains(BOB), "{participants:?}");
    assert!(participants.contains(CAROL), "{participants:?}");
    let changes = store.changes_since(0).unwrap();
    assert!(
        changes.iter().any(|(_, change)| matches!(
            change,
            mimid_agent_store::Change::RoomAdded(key) if key == &room_key
        )),
        "the action's save did not publish RoomAdded"
    );

    bob.stop().await;
    carol.stop().await;
}
