//! A front end that does not read is bounded by the agent's request
//! tasks, not only by `MAX_OUTSTANDING` (bead mimid-hehk.115).
//!
//! A request's id leaves `outstanding` before its answer is written, so
//! a reading front end may pipeline at once. A front end that stops
//! reading must not thereby let the agent accept requests without
//! limit: the request tasks and the answers held by them are what grow.
//! This test drives the real daemon over its socket with a `BlobGet`
//! answer of `BLOB_CHUNK_LEN` octets each, never reads, and checks that
//! the agent stops taking new requests at
//! `frontend_socket::testing::MAX_REQUEST_TASKS` with the queued answer
//! bytes bounded; then it reads, and every id is answered exactly once,
//! the connection is usable and no task is left.
//!
//! The `test-flow` build is what makes this deterministic: the agent
//! says how many request tasks it has, how many wait to write, the
//! octets of answers it holds and how many frames it has read. The
//! request that must not be read while the front end does not read is
//! sent only once all the bound's tasks are waiting on the writer, so no
//! delay stands in for "the agent has stopped".

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{ALICE, BOB, Running, config_toml, server};
use mimid_agent::Config;
use mimid_agent::frontend_socket::testing;
use mimid_agent::users::{UsersError, users};
use mimid_frontend::frame;
use mimid_frontend::{
    AgentMessage, BLOB_CHUNK_LEN, FrontEndHello, FrontEndMessage, Op, Request, Secret, VERSION,
    flow,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Long enough for a slow machine running the workspace's tests beside
/// this one, short enough to fail before nextest's ten minutes.
const WAIT: Duration = Duration::from_secs(60);
/// How long a state that must not change is given to change. The fix
/// makes it structural: no input arm is polled while the bound's tasks
/// are all waiting for a writer that cannot drain.
const NO_CHANGE: Duration = Duration::from_secs(2);
/// Requests in a paced batch: under `MAX_OUTSTANDING`, so a batch is
/// accepted even while the batch before it has not finished.
const BATCH: u64 = 8;
/// Requests sent before the one past the bound: more than the writer's
/// queue, the socket buffers and the bound's tasks, so an agent that
/// keeps reading holds more than the bound while an agent at its bound
/// leaves the last ones unread.
const BATCHES: u64 = 32;
const REQUESTS: u64 = BATCH * BATCHES;
/// Room for the CBOR around a `BlobChunk`'s 256 KiB.
const ANSWER_OVERHEAD: usize = 4096;

/// One front end's connection: frames out, frames in.
struct Fe {
    stream: UnixStream,
    reader: frame::Reader,
    next_id: u64,
}

impl Fe {
    async fn hello(path: &std::path::Path, credential: &str) -> Self {
        Self::hello_instance(path, credential, "flow-test").await
    }

    async fn hello_instance(path: &std::path::Path, credential: &str, instance: &str) -> Self {
        let stream = UnixStream::connect(path).await.unwrap();
        // The writer must block on this test's not reading, not on a
        // socket buffer the size of the answers. Linux honours the
        // receiver's buffer for a Unix stream.
        rustix::net::sockopt::set_socket_recv_buffer_size(&stream, 16 * 1024).unwrap();
        let mut fe = Self {
            stream,
            reader: frame::Reader::new(),
            next_id: 0,
        };
        fe.send(&FrontEndMessage::Hello(FrontEndHello {
            v: VERSION,
            front_end: "flow-test".to_owned(),
            instance: instance.to_owned(),
            credential: Secret::new(credential.as_bytes().to_vec()),
            extra: Vec::new(),
        }))
        .await;
        assert!(
            matches!(fe.recv().await, Some(AgentMessage::Hello(_))),
            "the agent answers the hello"
        );
        fe
    }

    async fn send_body(&mut self, body: &[u8]) {
        self.stream
            .write_all(&frame::encode(body).unwrap())
            .await
            .unwrap();
    }

    async fn send(&mut self, message: &FrontEndMessage) {
        self.stream
            .write_all(&message.to_frame().unwrap())
            .await
            .unwrap();
    }

    async fn request(&mut self, op: Op) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.request_with_id(id, op).await;
        id
    }

    async fn request_with_id(&mut self, id: u64, op: Op) {
        self.send(&FrontEndMessage::Request(Request {
            id,
            op,
            extra: Vec::new(),
        }))
        .await;
    }

    /// The answer to request `id`, skipping frames of other requests.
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

    /// The next message, or `None` once the agent has closed.
    async fn recv(&mut self) -> Option<AgentMessage> {
        loop {
            if let Some(body) = self.reader.next_frame().unwrap() {
                return Some(AgentMessage::decode(&body).unwrap());
            }
            let mut buffer = vec![0; 64 * 1024];
            let n = self.stream.read(&mut buffer).await.unwrap_or(0);
            if n == 0 {
                return None;
            }
            self.reader.push(&buffer[..n]);
        }
    }
}

/// Waits for `ready`, woken by the agent's own counters, until `WAIT`.
async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let waited = tokio::time::timeout(WAIT, async {
        loop {
            if ready() {
                return;
            }
            let changed = testing::changed();
            if ready() {
                return;
            }
            changed.await;
        }
    })
    .await;
    assert!(
        waited.is_ok(),
        "timed out waiting for {what}: {} request tasks, {} sending, {} answer octets, \
         {} frames read",
        testing::request_tasks(),
        testing::sending_tasks(),
        testing::queued_answer_bytes(),
        testing::input_frames(),
    );
}

/// Whether `ready` becomes true within `NO_CHANGE`. False is the
/// answer a bound that stops the input gives.
async fn changes_within(mut ready: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(NO_CHANGE, async {
        loop {
            if ready() {
                return;
            }
            let changed = testing::changed();
            if ready() {
                return;
            }
            changed.await;
        }
    })
    .await
    .is_ok()
}

/// Releases a held writer when the test ends, however it ends.
struct ReleaseWrites;

impl Drop for ReleaseWrites {
    fn drop(&mut self) {
        testing::release_writes();
    }
}

/// Fills the writer's queue with whole-blob answers and leaves one
/// request task waiting to send into it. The writer is held, so the
/// queue is exactly full and the request loop still reads: one task is
/// under `MAX_REQUEST_TASKS` (bead mimid-hehk.108). The returned guard
/// lets the writer go when the test ends.
async fn fill_writer_queue(fe: &mut Fe, store: &Arc<mimid_agent_store::Store>) -> ReleaseWrites {
    let content = vec![0x5a; BLOB_CHUNK_LEN];
    let blob = store.put_blob(&content).unwrap();
    let blob_id = blob.id.to_string();
    // A test may already have a store action of its own in flight; it
    // stays, and the queue-filling requests are the only others.
    let tasks = testing::request_tasks();
    testing::hold_writes();
    let release = ReleaseWrites;
    // The writer takes the first answer and waits: the queue behind it
    // is empty, and stays as full as the test makes it.
    fe.request(Op::BlobGet {
        blob_id: blob_id.clone(),
        offset: 0,
    })
    .await;
    wait_until("the writer to hold the first answer", || {
        testing::writers_waiting() >= 1
    })
    .await;
    // The queue's places, one request at a time so that the request
    // loop never reaches its task bound: each answer is queued by a
    // task that ends before the next is sent.
    for _ in 0..testing::OUT_QUEUE {
        let frames = testing::input_frames();
        let finished = testing::finished_requests() + 1;
        fe.request(Op::BlobGet {
            blob_id: blob_id.clone(),
            offset: 0,
        })
        .await;
        wait_until("the request to be read", || {
            testing::input_frames() > frames
        })
        .await;
        wait_until("the answer to be queued", || {
            testing::finished_requests() >= finished && testing::request_tasks() == tasks
        })
        .await;
    }
    // One more: its send waits for a place that cannot come free while
    // the writer is held.
    let frames = testing::input_frames();
    let finished = testing::finished_requests() + 1;
    fe.request(Op::BlobGet {
        blob_id: blob_id.clone(),
        offset: 0,
    })
    .await;
    wait_until("a sender to wait for a place in the full queue", || {
        testing::input_frames() > frames
            && testing::finished_requests() >= finished
            && testing::sending_tasks() == 1
            && testing::request_tasks() == tasks + 1
    })
    .await;
    release
}

/// A daemon of one enrolled user, alice, with the front-end socket on.
async fn multi_daemon(dir: &Path) -> (common::Server, multi::Multi, Config, Config) {
    let server = server(dir, &[ALICE]).await;
    let _ = multi::enrol(&server, dir, &[ALICE]).await;
    let config = multi::table_config(&server, dir, "[frontend]\nenabled = true\n");
    let daemon = multi::Multi::start(&config).await;
    let mut live = config.clone();
    live.listen = Some(daemon.addr);
    (server, daemon, config, live)
}

/// `users <words>`, as `main` runs it: what it printed.
async fn run_users(config: &Config, words: &[&str]) -> Result<String, UsersError> {
    let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
    let mut out = Vec::new();
    users(config, &words, &mut out).await?;
    Ok(String::from_utf8(out).unwrap())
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_front_end_that_does_not_read_is_bounded_and_then_resumes() {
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
    let alice = Running::start(&config).await;
    let path = config.state_dir.join(flow::SOCKET_NAME);
    let mut fe = Fe::hello(&path, &alice.token()).await;

    // One blob, and every request's answer is its whole 256 KiB chunk:
    // the costly case the bead names, so the octets held are exercised.
    let content = vec![0x5a; BLOB_CHUNK_LEN];
    let blob = alice.store.put_blob(&content).unwrap();
    let blob_id = blob.id.to_string();
    let mut sent = 0;
    for _ in 0..BATCHES {
        if testing::request_tasks() >= testing::MAX_REQUEST_TASKS {
            break;
        }
        for _ in 0..BATCH {
            fe.request(Op::BlobGet {
                blob_id: blob_id.clone(),
                offset: 0,
            })
            .await;
        }
        sent += BATCH;
        // Wait for the batch's answers to leave `outstanding`: never a
        // full outstanding set, and exactly the state the bug leaves
        // behind when the writer is stuck. Once the bound's tasks are
        // alive the agent reads no more batches.
        wait_until("the batch's answers to leave outstanding", || {
            testing::request_tasks() >= testing::MAX_REQUEST_TASKS
                || testing::finished_requests() >= sent as usize
        })
        .await;
    }
    // Send the rest without waiting: an agent at its bound leaves them
    // in the socket, and one that is not reads them.
    while sent < REQUESTS {
        fe.request(Op::BlobGet {
            blob_id: blob_id.clone(),
            offset: 0,
        })
        .await;
        sent += 1;
    }

    // The writer is stuck on the unread socket, its queue is full, and
    // every request task the bound allows is waiting to hand it an
    // answer. Nothing can finish until the front end reads.
    wait_until("the request tasks to reach their bound", || {
        testing::request_tasks() >= testing::MAX_REQUEST_TASKS
            && testing::sending_tasks() >= testing::MAX_REQUEST_TASKS
    })
    .await;
    let frames = testing::input_frames();
    let tasks = testing::request_tasks();
    let bytes = testing::queued_answer_bytes();

    // One more request. It must stay in the socket: the connection's
    // input arm is not polled while the bound's tasks are alive.
    let beyond = fe
        .request(Op::BlobPut {
            upload: None,
            size: None,
            data: b"past the bound".to_vec(),
            last: true,
        })
        .await;
    assert_eq!(beyond, REQUESTS + 1);
    assert!(
        !changes_within(|| testing::input_frames() > frames).await,
        "the agent read a request past the task bound while the front end did not read"
    );
    assert_eq!(
        testing::input_frames(),
        frames,
        "a request past the bound was consumed"
    );

    // The bound, not the number of requests sent, is what the agent
    // holds: at most the bound's tasks, and at most one answer of this
    // size per task, per place in the writer's queue and in the writer.
    assert!(
        tasks <= testing::MAX_REQUEST_TASKS,
        "{tasks} request tasks for a bound of {}",
        testing::MAX_REQUEST_TASKS
    );
    let answer_bound =
        (testing::MAX_REQUEST_TASKS + testing::OUT_QUEUE + 1) * (BLOB_CHUNK_LEN + ANSWER_OVERHEAD);
    assert!(
        bytes <= answer_bound,
        "{bytes} octets of answers held, over the bound of {answer_bound}"
    );

    // Read: the writer drains, the tasks finish, and the input arm opens
    // again. Every request, the one past the bound included, is answered
    // exactly once.
    let mut answered = BTreeSet::new();
    let mut answers = 0;
    while answered.len() < REQUESTS as usize + 1 {
        match tokio::time::timeout(WAIT, fe.recv())
            .await
            .expect("the agent answers once the front end reads")
        {
            Some(AgentMessage::Answer(answer)) => {
                assert!(
                    answered.insert(answer.id),
                    "id {} was answered twice",
                    answer.id
                );
                answers += 1;
            }
            Some(AgentMessage::Error(error)) => panic!("request refused: {error:?}"),
            Some(_) => {}
            None => panic!("the agent closed before every request was answered"),
        }
    }
    assert_eq!(answered, (1..=REQUESTS + 1).collect::<BTreeSet<_>>());
    assert_eq!(answers, REQUESTS as usize + 1);

    // No request task is left, and no answer is held.
    wait_until("the request tasks to drain", || {
        testing::request_tasks() == 0
    })
    .await;
    wait_until("the queued answers to drain", || {
        testing::queued_answer_bytes() == 0
    })
    .await;
    // No id is left outstanding either: every place is free for a new
    // request, with the agent's lock held so none can finish before all
    // are sent (decision mimid-1wgh.132).
    let held = alice.store.agent().lock().await;
    let mut pings = Vec::new();
    for _ in 0..flow::MAX_OUTSTANDING {
        pings.push(fe.request(Op::Ping).await);
    }
    drop(held);
    let mut answered_pings = BTreeSet::new();
    while answered_pings.len() < flow::MAX_OUTSTANDING {
        match tokio::time::timeout(WAIT, fe.recv())
            .await
            .expect("the agent answers the pings")
        {
            Some(AgentMessage::Answer(answer)) => {
                assert!(
                    answered_pings.insert(answer.id),
                    "a ping was answered twice"
                );
            }
            Some(AgentMessage::Error(error)) => {
                panic!("a request after the drain was refused: {error:?}")
            }
            Some(_) => {}
            None => panic!("the agent closed with pings unanswered"),
        }
    }
    assert_eq!(answered_pings, pings.into_iter().collect::<BTreeSet<_>>());
    wait_until("the ping tasks to drain", || testing::request_tasks() == 0).await;

    drop(fe);
    alice.stop().await;
}

/// A front end that stops reading fills the writer's queue, then sends a
/// malformed frame: the error's send waits for a place in the queue, and
/// must not keep the daemon's stop from being polled (bead
/// mimid-hehk.108).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_front_ends_bad_frame_does_not_hold_up_daemon_stop() {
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
    let alice = Running::start(&config).await;
    let path = config.state_dir.join(flow::SOCKET_NAME);
    let mut fe = Fe::hello(&path, &alice.token()).await;
    let _writes = fill_writer_queue(&mut fe, &alice.store).await;

    let frames = testing::input_frames();
    let sending = testing::sending_tasks();
    fe.send_body(b"this is no frame body").await;
    wait_until("the bad frame's error to wait for the writer", || {
        testing::input_frames() > frames && testing::sending_tasks() > sending
    })
    .await;

    let stopping = tokio::spawn(alice.stop());
    tokio::time::timeout(WAIT, stopping)
        .await
        .expect("the daemon's stop waited for a front end that does not read")
        .unwrap();
}

/// A second hello from a front end that does not read is answered by a
/// send into the full queue. `users disable` must still close the
/// connection, and with it the user (bead mimid-hehk.108).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_front_ends_second_hello_does_not_hold_up_users_disable() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, _config, live) = multi_daemon(dir.path()).await;
    let path = live.state_dir.join(flow::SOCKET_NAME);
    let mut fe = Fe::hello(&path, &daemon.token()).await;
    let _writes = fill_writer_queue(&mut fe, &daemon.alice).await;

    let frames = testing::input_frames();
    let sending = testing::sending_tasks();
    fe.send(&FrontEndMessage::Hello(FrontEndHello {
        v: VERSION,
        front_end: "flow-test".to_owned(),
        instance: "flow-test".to_owned(),
        credential: Secret::new(daemon.token().into_bytes()),
        extra: Vec::new(),
    }))
    .await;
    wait_until("the second hello's error to wait for the writer", || {
        testing::input_frames() > frames && testing::sending_tasks() > sending
    })
    .await;

    let out = tokio::time::timeout(WAIT, run_users(&live, &["disable", "alice"]))
        .await
        .expect("users disable waited for a front end that does not read")
        .unwrap();
    assert!(out.contains("Disabled alice"), "{out}");
    drop(fe);
    daemon.stop().await;
}

/// A request whose id is still outstanding is refused by a send into the
/// full queue: the same wait as a bad frame, through `dispatch` (bead
/// mimid-hehk.108).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_front_ends_duplicate_id_does_not_hold_up_users_disable() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, _config, live) = multi_daemon(dir.path()).await;
    let path = live.state_dir.join(flow::SOCKET_NAME);
    let mut fe = Fe::hello(&path, &daemon.token()).await;
    // One visible record, so Load has a Records frame to send and its id
    // stays outstanding while that frame waits for the writer.
    let made = fe
        .request(Op::CreateRoom {
            key: daemon.alice.new_key(),
            name: "a record for Load".to_owned(),
            invite: Vec::new(),
            discoverable: None,
            open_join: None,
        })
        .await;
    assert!(
        matches!(fe.answer(made).await, AgentMessage::Answer(_)),
        "the room was made"
    );
    let _writes = fill_writer_queue(&mut fe, &daemon.alice).await;

    let frames = testing::input_frames();
    let tasks = testing::request_tasks();
    let sending = testing::sending_tasks();
    let load = fe.request(Op::Load).await;
    wait_until("Load's records to wait for the writer", || {
        testing::input_frames() > frames
            && testing::sending_tasks() == sending + 1
            && testing::request_tasks() == tasks + 1
    })
    .await;
    let frames = testing::input_frames();
    let sending = testing::sending_tasks();
    fe.request_with_id(load, Op::Ping).await;
    wait_until("the duplicate id's refusal to wait for the writer", || {
        testing::input_frames() > frames && testing::sending_tasks() > sending
    })
    .await;

    let out = tokio::time::timeout(WAIT, run_users(&live, &["disable", "alice"]))
        .await
        .expect("users disable waited for a front end that does not read")
        .unwrap();
    assert!(out.contains("Disabled alice"), "{out}");
    drop(fe);
    daemon.stop().await;
}

/// The revocation push is a send of its own: with the queue full it must
/// not keep the user's stop from closing the connection (bead
/// mimid-hehk.108).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_front_ends_revocation_does_not_hold_up_users_disable() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let enrolled = multi::enrol(&server, dir.path(), &[ALICE]).await;
    let config = multi::table_config(&server, dir.path(), "[frontend]\nenabled = true\n");
    let daemon = multi::Multi::start(&config).await;
    let mut live = config.clone();
    live.listen = Some(daemon.addr);
    let path = live.state_dir.join(flow::SOCKET_NAME);
    // The hello credential is one the connection is told of, so its
    // revocation is pushed too.
    let mut fe = Fe::hello_instance(&path, &enrolled[0].password, "flow-test").await;
    let _writes = fill_writer_queue(&mut fe, &daemon.alice).await;

    let sending = testing::sending_tasks();
    let gate = mimid_agent_core::write_gate::WriteGate::of(&multi::database(dir.path()));
    let credentials = {
        let _turn = gate.turn().await;
        daemon
            .logins
            .credentials(&enrolled[0].tenant)
            .expect("alice's credentials")
    };
    credentials.revoke("phone", "test").await.unwrap();
    wait_until("the revocation to wait for the writer", || {
        testing::sending_tasks() > sending
    })
    .await;

    let out = tokio::time::timeout(WAIT, run_users(&live, &["disable", "alice"]))
        .await
        .expect("users disable waited for a front end that does not read")
        .unwrap();
    assert!(out.contains("Disabled alice"), "{out}");
    drop(fe);
    daemon.stop().await;
}

/// The connection's cleanup hands a store action to its reaper even when
/// the queue is full: a user's stop still waits for the action, which
/// finishes once it is let go (beads mimid-hehk.108, mimid-hehk.241).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_connections_store_action_finishes_after_daemon_stop() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = key_package_user(&server, BOB, dir.path()).await;
    let config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap();
    let alice = Running::start(&config).await;
    let path = config.state_dir.join(flow::SOCKET_NAME);
    let mut fe = Fe::hello(&path, &alice.token()).await;

    let handle = alice.store.agent().lock().await.provider_handle();
    let mut first_fetch = handle.hold_next(mimid_live::OpKind::FetchKeyMaterial);
    let room_key = alice.store.new_key();
    fe.request(Op::CreateRoom {
        key: room_key.clone(),
        name: "a stalled front end's action".to_owned(),
        invite: vec![BOB.to_owned()],
        discoverable: None,
        open_join: None,
    })
    .await;
    tokio::time::timeout(WAIT, first_fetch.reached())
        .await
        .expect("the invite's KeyMaterial/fetch was not held");
    let _writes = fill_writer_queue(&mut fe, &alice.store).await;

    let frames = testing::input_frames();
    let sending = testing::sending_tasks();
    fe.send_body(b"this is no frame body").await;
    wait_until("the bad frame's error to wait for the writer", || {
        testing::input_frames() > frames && testing::sending_tasks() > sending
    })
    .await;

    let store = Arc::clone(&alice.store);
    let stopping = tokio::spawn(alice.stop());
    tokio::time::timeout(WAIT, async {
        while !store.connections().is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the user's stop did not start");
    assert!(
        !stopping.is_finished(),
        "the user's stop did not wait for the store action"
    );

    first_fetch.release();
    tokio::time::timeout(WAIT, stopping)
        .await
        .expect("the daemon's stop did not finish")
        .unwrap();
    tokio::time::timeout(
        WAIT,
        common::until_store("the action's room to be saved", &store, |store| {
            store.state().rooms().contains_key(&room_key)
        }),
    )
    .await
    .expect("the store action did not finish after the connection closed");
    bob.stop().await;
}
