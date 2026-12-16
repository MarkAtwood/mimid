//! What a front end's client does when the agent says nothing (bead
//! mimid-hehk.189, and its duplicate mimid-hehk.139): an accepted
//! connection whose hello is never answered, a reconnect that must not
//! outlive the client, an established peer that goes silent, and a
//! request that is never answered.
//!
//! The peer is a small fake agent over TCP: the real [`Client`] path
//! (`Client::connect`, `status`, `request`, the reconnect task), with no
//! daemon. Every wait is on a status or a channel, bounded by a timeout
//! that fails the test; the timers under test run on tokio's paused
//! clock, so the tests take no wall time for them (bead mimid-67e0).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::time::Duration;

use mimid_agent_store::api::RemoteError;
use mimid_frontend::{AgentHello, AgentMessage, Answer, FrontEndMessage, Loaded, Op, frame};
use mimid_frontend_client::{Client, Config, Status, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// The bounds the fix is to use, stated here so this file also compiles
/// against the client before the fix (and its tests fail there).
const OPEN_WITHIN: Duration = Duration::from_secs(30);
const REQUEST_WITHIN: Duration = Duration::from_secs(5 * 60);
const IDLE_WITHIN: Duration = Duration::from_secs(30);
const PONG_WITHIN: Duration = Duration::from_secs(60);

/// The most a bounded wait takes before its test fails.
const WAIT: Duration = Duration::from_secs(10);

/// The same, where the wait includes a reconnect through an open
/// timeout and the client's backoff.
const WAIT_RECONNECT: Duration = Duration::from_secs(2 * OPEN_WITHIN.as_secs() + 10);

const USER: &str = "mimi://a.example/u/alice";

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn config(address: SocketAddr) -> Config {
    Config::over(Transport::Tcp(address), "test", "one", b"secret".to_vec())
}

/// The next frame from `stream`, or `None` at its end or a framing error.
async fn next_message(
    stream: &mut TcpStream,
    reader: &mut frame::Reader,
) -> Option<FrontEndMessage> {
    loop {
        if let Some(body) = reader.next_frame().ok()? {
            return FrontEndMessage::decode(&body).ok();
        }
        let mut buffer = [0u8; 4096];
        let read = stream.read(&mut buffer).await.ok()?;
        if read == 0 {
            return None;
        }
        reader.push(&buffer[..read]);
    }
}

async fn send(stream: &mut TcpStream, message: &AgentMessage) {
    stream
        .write_all(&message.to_frame().unwrap())
        .await
        .unwrap();
}

async fn answer_hello(stream: &mut TcpStream, reader: &mut frame::Reader) -> bool {
    let Some(FrontEndMessage::Hello(hello)) = next_message(stream, reader).await else {
        return false;
    };
    send(
        stream,
        &AgentMessage::Hello(AgentHello {
            v: hello.v,
            boot: [7; 16],
            user: USER.to_owned(),
            extra: Vec::new(),
        }),
    )
    .await;
    true
}

/// Answers the `Load` and then the `Subscribe` of a fresh connection.
async fn answer_setup(stream: &mut TcpStream, reader: &mut frame::Reader) {
    while let Some(FrontEndMessage::Request(request)) = next_message(stream, reader).await {
        match request.op {
            Op::Load => {
                send(
                    stream,
                    &AgentMessage::Loaded(Loaded {
                        id: request.id,
                        seq: 0,
                        extra: Vec::new(),
                    }),
                )
                .await;
            }
            Op::Subscribe { .. } => {
                send(
                    stream,
                    &AgentMessage::Answer(Answer {
                        id: request.id,
                        result: None,
                        extra: Vec::new(),
                    }),
                )
                .await;
                return;
            }
            _ => {}
        }
    }
}

/// Accepts and holds each connection, answering nothing at all.
fn silent_listener(listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let _agent_says_nothing = stream;
                std::future::pending::<()>().await;
            });
        }
    })
}

async fn wait_status(client: &Client, what: &str, pick: impl Fn(&Status) -> bool) -> Status {
    let mut status = client.status();
    match tokio::time::timeout(WAIT, status.wait_for(pick)).await {
        Ok(Ok(status)) => *status,
        _ => panic!("the client's status never became {what}"),
    }
}

/// `Client::connect` against an agent that accepts and then says
/// nothing returns, with an error, at the open timeout.
#[tokio::test(start_paused = true)]
async fn an_accepted_but_silent_connect_fails_at_the_open_timeout() {
    let (listener, address) = listener().await;
    let _silent = silent_listener(listener);
    let started = tokio::time::Instant::now();

    let result = tokio::time::timeout(
        OPEN_WITHIN * 2 + Duration::from_secs(1),
        Client::connect(config(address), None),
    )
    .await
    .expect("Client::connect never returned");

    assert!(result.is_err(), "a silent agent answered the hello");
    assert!(
        started.elapsed() >= OPEN_WITHIN,
        "it gave up after {:?}, before the open timeout",
        started.elapsed()
    );
}

/// A reconnect to a silent agent is given up at the open timeout, and
/// the attempt after it connects.
#[tokio::test(start_paused = true)]
async fn a_silent_reconnect_is_abandoned_and_the_client_reconnects() {
    let (listener, address) = listener().await;
    let (drop_first_tx, drop_first_rx) = oneshot::channel();
    let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
    let peer = tokio::spawn(async move {
        // The first connection: a whole session, then dropped when the
        // test says so.
        let (mut first, _) = listener.accept().await.unwrap();
        let mut reader = frame::Reader::new();
        assert!(answer_hello(&mut first, &mut reader).await);
        answer_setup(&mut first, &mut reader).await;
        let _ = drop_first_rx.await;
        drop(first);

        // The second: accepted, then silent.
        let (second, _) = listener.accept().await.unwrap();
        let _ = accepted_tx.send(2);
        tokio::spawn(async move {
            let _agent_says_nothing = second;
            std::future::pending::<()>().await;
        });

        // The third: a whole session.
        let (mut third, _) = listener.accept().await.unwrap();
        let mut reader = frame::Reader::new();
        assert!(answer_hello(&mut third, &mut reader).await);
        answer_setup(&mut third, &mut reader).await;
        let _ = accepted_tx.send(3);
        let _agent_answers_nothing_more = third;
        std::future::pending::<()>().await;
    });

    let client = Client::connect(config(address), None).await.unwrap();
    wait_status(&client, "Up", |s| matches!(s, Status::Up { .. })).await;
    drop_first_tx.send(()).unwrap();
    // Let the peer's task close its side before the clock is advanced
    // past the open timeout: the close is the event, not the clock.
    tokio::task::yield_now().await;
    wait_status(&client, "Down", |s| *s == Status::Down).await;

    let mut status_rx = client.status();
    let status = tokio::time::timeout(
        WAIT_RECONNECT,
        status_rx.wait_for(|s| matches!(s, Status::Up { .. })),
    )
    .await
    .expect("the client did not reconnect after the silent attempt")
    .expect("the status channel closed");
    assert!(matches!(*status, Status::Up { .. }));
    let mut seen = Vec::new();
    while let Ok(connection) = accepted_rx.try_recv() {
        seen.push(connection);
    }
    assert!(
        seen.contains(&2) && seen.contains(&3),
        "the client did not come back through the silent attempt: {seen:?}"
    );
    peer.abort();
}

/// Dropping the last `Client` while a reconnect is stuck on a silent
/// agent ends the reconnect: the agent sees the connection close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_client_stops_a_reconnect_on_a_silent_agent() {
    let (listener, address) = listener().await;
    let (drop_first_tx, drop_first_rx) = oneshot::channel();
    let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel();
    let peer = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let mut reader = frame::Reader::new();
        assert!(answer_hello(&mut first, &mut reader).await);
        answer_setup(&mut first, &mut reader).await;
        let _ = drop_first_rx.await;
        drop(first);

        let (mut second, _) = listener.accept().await.unwrap();
        let _ = accepted_tx.send(());
        let mut buffer = [0u8; 1024];
        loop {
            match second.read(&mut buffer).await {
                Ok(0) | Err(_) => {
                    let _ = closed_tx.send(());
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    let client = Client::connect(config(address), None).await.unwrap();
    wait_status(&client, "Up", |s| matches!(s, Status::Up { .. })).await;
    drop_first_tx.send(()).unwrap();
    wait_status(&client, "Down", |s| *s == Status::Down).await;
    match tokio::time::timeout(WAIT, accepted_rx.recv()).await {
        Ok(Some(())) => {}
        _ => panic!("the client did not try to connect again"),
    }

    drop(client);
    match tokio::time::timeout(WAIT, closed_rx.recv()).await {
        Ok(Some(())) => {}
        _ => panic!("the dropped client left its reconnect on the silent agent"),
    }
    peer.abort();
}

/// An established agent that says nothing, though the connection is
/// still open, is not left `Up`: the client probes it with `Ping`, and
/// reports `Down` when nothing answers.
#[tokio::test(start_paused = true)]
async fn a_silent_established_peer_is_no_longer_up() {
    let (listener, address) = listener().await;
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut reader = frame::Reader::new();
        assert!(answer_hello(&mut stream, &mut reader).await);
        answer_setup(&mut stream, &mut reader).await;
        let _agent_says_nothing = stream;
        std::future::pending::<()>().await;
    });

    let client = Client::connect(config(address), None).await.unwrap();
    wait_status(&client, "Up", |s| matches!(s, Status::Up { .. })).await;
    let mut status = client.status();
    let down = tokio::time::timeout(
        IDLE_WITHIN + PONG_WITHIN + Duration::from_secs(1),
        status.wait_for(|s| *s == Status::Down),
    )
    .await;
    assert!(
        down.is_ok(),
        "the silent established peer is still reported Up"
    );
    peer.abort();
}

/// A request the agent does not answer, while it still answers the
/// client's liveness `Ping`, is not left waiting for ever.
#[tokio::test(start_paused = true)]
async fn an_unanswered_request_does_not_hang_forever() {
    let (listener, address) = listener().await;
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut reader = frame::Reader::new();
        assert!(answer_hello(&mut stream, &mut reader).await);
        while let Some(FrontEndMessage::Request(request)) =
            next_message(&mut stream, &mut reader).await
        {
            match request.op {
                Op::Load => {
                    send(
                        &mut stream,
                        &AgentMessage::Loaded(Loaded {
                            id: request.id,
                            seq: 0,
                            extra: Vec::new(),
                        }),
                    )
                    .await;
                }
                Op::Subscribe { .. } | Op::Ping => {
                    send(
                        &mut stream,
                        &AgentMessage::Answer(Answer {
                            id: request.id,
                            result: None,
                            extra: Vec::new(),
                        }),
                    )
                    .await;
                }
                // `RecordCounts`, the request under test: no answer.
                _ => {}
            }
        }
    });

    let client = Client::connect(config(address), None).await.unwrap();
    let started = tokio::time::Instant::now();
    let answered = tokio::time::timeout(REQUEST_WITHIN * 2, client.request(Op::RecordCounts))
        .await
        .expect("the request never returned");
    assert!(
        matches!(answered, Err(RemoteError::Lost)),
        "the unanswered request ended as {answered:?}"
    );
    assert!(
        started.elapsed() >= REQUEST_WITHIN,
        "it gave up after {:?}, before the request timeout",
        started.elapsed()
    );
    peer.abort();
}
