//! The front-end socket's peer-uid check at `admit`, over an in-memory
//! stream: a real Unix socket cannot be connected to as another user
//! without privileges, but the uid `SO_PEERCRED` would give is an input
//! to `admit` (AGENTS.md security table).

use std::sync::Arc;
use std::time::Duration;

use mimid_agent::Config;
use mimid_frontend::{AgentMessage, FrontEndHello, FrontEndMessage, Secret, VERSION, frame};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use super::{Input, Output, Peer, admit};
use crate::frontend_socket::Shared;

use crate::test_common as common;

use common::{ALICE, Running, config_toml, server};

/// One front end's hello to [`admit`] over an in-memory stream, as
/// `peer`. The client half-closes after the hello; the bytes the agent
/// writes back are collected to the end of the stream. A refused peer may
/// close before the hello is written, so only a peer that must be
/// admitted (`must_send`) fails the test on a broken pipe.
async fn hello_bytes(peer: Peer, token: &str, shared: Arc<Shared>, must_send: bool) -> Vec<u8> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server);
    let (mut client_read, mut client_write) = tokio::io::split(client);
    // Kept alive until `admit` has ended, so its stop never fires.
    let (_stop, stopped) = watch::channel(false);
    let task = tokio::spawn(admit(
        Input::stream(server_read),
        Output::stream(server_write),
        peer,
        shared,
        stopped,
    ));
    let hello = FrontEndMessage::Hello(FrontEndHello {
        v: VERSION,
        front_end: "uid-test".to_owned(),
        instance: "one".to_owned(),
        credential: Secret::new(token.as_bytes().to_vec()),
        extra: Vec::new(),
    });
    let sent = client_write
        .write_all(&frame::encode(&hello.encode()).unwrap())
        .await;
    let closed = client_write.shutdown().await;
    if must_send {
        sent.unwrap();
        closed.unwrap();
    }
    let mut received = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        client_read.read_to_end(&mut received),
    )
    .await
    .expect("admit did not close the connection after the hello")
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("admit did not finish")
        .unwrap();
    received
}

/// `shared` serves the user `running` started, checking the same
/// credential table as its daemon.
fn shared_of(running: &Running) -> Arc<Shared> {
    let shared = Shared::new(Arc::clone(running.credentials.logins()));
    shared.add_user(Arc::clone(&running.store), Arc::clone(&running.credentials));
    shared
}

/// A hello from a Unix peer of another uid is closed unanswered before
/// its credential is read; the agent's own uid passes to `AgentHello`.
/// The peer uid is the kernel's on a real socket (`SO_PEERCRED`), so it
/// is supplied here rather than a second user being needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unix_peer_of_another_uid_is_refused_before_its_hello() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = Config::parse(&config_toml(&server, ALICE, dir.path(), "never", "")).unwrap();
    let alice = Running::start(&config).await;
    let token = alice.token();
    let shared = shared_of(&alice);
    let agent = 1000;

    let refused = hello_bytes(
        Peer::Unix {
            uid: Some(agent + 1),
            agent_uid: agent,
        },
        &token,
        Arc::clone(&shared),
        false,
    )
    .await;
    assert!(refused.is_empty(), "no answer, not even AgentHello");

    let admitted = hello_bytes(
        Peer::Unix {
            uid: Some(agent),
            agent_uid: agent,
        },
        &token,
        shared,
        true,
    )
    .await;
    let mut reader = frame::Reader::new();
    reader.push(&admitted);
    let body = reader
        .next_frame()
        .unwrap()
        .expect("the agent answers the hello");
    assert!(reader.next_frame().unwrap().is_none(), "one answer");
    match AgentMessage::decode(&body).unwrap() {
        AgentMessage::Hello(hello) => {
            assert_eq!(hello.v, VERSION);
            assert_eq!(hello.user, ALICE);
        }
        other => panic!("not AgentHello: {other:?}"),
    }
    alice.stop().await;
}
