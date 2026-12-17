//! The daemon is woken by its server's live stream
//! (docs/design/binary-live-stream.md): each `Deliver`, `Position` or
//! `Changed` wakes the sync loop, and so does each reconnection delay
//! while the connection is down. Daemons on one in-process mimid server,
//! driven over HTTP by JMAP Chat clients of their local endpoints.
//!
//! - With the poll interval an hour, a room's Welcome and each message
//!   still reach the other daemon: only the stream can have woken it.
//! - A connection the server loses is opened again by the sync the
//!   first reconnection delay wakes, and messages flow through the new
//!   one.
//! - With the poll interval an hour, a refused reconnection is tried
//!   again after delays that grow (`mimid_agent_core::RETRY_MIN`
//!   doubling), not at the poll; once let in, a later loss starts again
//!   from the shortest delay (bead mimid-1wgh.177.1.13).
//! - A reconnection the server refuses is tried again by the fallback
//!   poll (`sync_interval_ms`) too, and messages flow once it is let in.
//!
//! The server sits behind a test front ([`common::PushControl`]) that
//! refuses `/mimid/live` or cuts every open connection, and counts the
//! streams opened and refused.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, Client, Running, Server, config, server};
use mimid_agent_core::{RETRY_MIN, Reconnection};
use serde_json::json;
use std::time::Duration;
use tokio::time::Instant;

/// A poll interval no test waits out.
const HOUR_MS: u64 = 3_600_000;

/// A hang bound, not a latency assertion: a wait that should end on an
/// event fails after this long, while a loaded machine is not held to a
/// short deadline.
const HANG_BOUND: Duration = Duration::from_secs(60);

const SENT_AT: &str = "2026-11-20T12:00:00Z";

/// alice's and bob's daemons on `server`, polling every `interval_ms`;
/// bob joins every invite.
async fn daemons(server: &Server, dir: &std::path::Path, interval_ms: u64) -> (Running, Running) {
    let mut alice = config(server, ALICE, dir, "from-allowed");
    alice.sync_interval_ms = interval_ms;
    let mut bob = config(server, BOB, dir, "any");
    bob.sync_interval_ms = interval_ms;
    (Running::start(&alice).await, Running::start(&bob).await)
}

/// alice makes a group Chat with bob; returns its id on each side once
/// bob's daemon has joined.
async fn chat(a: &Client, b: &Client) -> (String, String) {
    let bob_contact = a.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let created = a
        .create(
            "Chat",
            json!({"kind": "group", "name": "push", "memberIds": [bob_contact]}),
        )
        .await;
    let chat_a = created["id"].as_str().unwrap().to_owned();
    let chat_b = {
        let mut events = b.events().await;
        loop {
            if let Some(chat) = b.get("Chat", None).await.first() {
                break chat["id"].as_str().unwrap().to_owned();
            }
            events.until_changed("Chat").await;
        }
    };
    (chat_a, chat_b)
}

async fn post(client: &Client, chat: &str, body: &str) {
    client
        .create(
            "Message",
            json!({"chatId": chat, "body": body, "sentAt": SENT_AT}),
        )
        .await;
}

async fn has(client: &Client, chat: &str, body: &str) -> bool {
    client
        .messages(chat)
        .await
        .iter()
        .any(|m| m["body"] == body)
}

/// Waits until `client` shows a Message `body` in `chat`.
///
/// Woken by the daemon's own StateChange for Message, so this asks
/// again when something moved rather than on a timer.
async fn arrives(client: &Client, chat: &str, body: &str) {
    let mut events = client.events().await;
    while !has(client, chat, body).await {
        events.until_changed("Message").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_arrive_by_the_stream_not_polling() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob) = daemons(&server, dir.path(), HOUR_MS).await;
    server.push.until("streams opened", 2, |p| p.opened()).await;
    let (a, b) = (alice.client().await, bob.client().await);

    // The Welcome reaches bob's daemon by the stream, and so does each
    // message.
    let (chat_a, chat_b) = chat(&a, &b).await;
    post(&a, &chat_a, "hello bob").await;
    arrives(&b, &chat_b, "hello bob").await;
    post(&b, &chat_b, "hi alice").await;
    arrives(&a, &chat_a, "hi alice").await;

    // Each daemon opened one stream and kept it.
    assert_eq!(server.push.opened(), 2);
    alice.stop().await;
    bob.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_stream_is_opened_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob) = daemons(&server, dir.path(), HOUR_MS).await;
    server.push.until("streams opened", 2, |p| p.opened()).await;
    let (a, b) = (alice.client().await, bob.client().await);
    let (chat_a, chat_b) = chat(&a, &b).await;

    // The server's connections go; the first reconnection delay wakes
    // each daemon's sync, which opens a new stream, and messages come
    // through those.
    let opened = server.push.opened();
    server.push.cut();
    server
        .push
        .until("streams reopened", opened + 2, |p| p.opened())
        .await;
    post(&a, &chat_a, "after the cut").await;
    arrives(&b, &chat_b, "after the cut").await;

    alice.stop().await;
    bob.stop().await;
}

/// The first loss the reconnection task saw at or after its step `from`:
/// its index among the steps, when it was seen and the delay drawn.
///
/// A delay that was running when a new connection opened still runs out
/// and wakes the sync, so a step before the loss may be such a wake.
async fn next_loss(
    provider: &mimid_agent_core::ProviderHandle,
    from: usize,
) -> (usize, Instant, Duration) {
    let mut count = from + 1;
    loop {
        let steps = provider.reconnections(count).await;
        let lost = steps
            .iter()
            .enumerate()
            .skip(from)
            .find_map(|(i, step)| match step {
                Reconnection::Lost { at, delay } => Some((i, *at, *delay)),
                Reconnection::Woke { .. } => None,
            });
        if let Some(lost) = lost {
            return lost;
        }
        eprintln!(
            "waiting for a loss from step {from}: {} steps so far",
            steps.len()
        );
        count = steps.len() + 1;
    }
}

/// Cuts every connection to `server` while a sync of `running`'s waits
/// for its agent, and lets the sync go once the agent has seen the
/// loss, so that the sync opens the stream at once, as any call does
/// while it is down. Returns the loss ([`next_loss`]).
///
/// This is how a loss looks when it comes in the middle of a sync, as
/// one does in a loaded test run, where the syncs that follow the first
/// connection are still going a second after it opened (bead
/// mimid-67e0.6).
async fn cut_during_a_sync(running: &Running, server: &Server) -> (usize, Instant, Duration) {
    let provider = running.store.provider();
    let from = provider.reconnections(0).await.len();
    let agent = running.store.agent().lock().await;
    running.store.sync_wanted().notify_one();
    server.push.cut();
    let lost = next_loss(provider, from).await;
    drop(agent);
    lost
}

/// With the poll an hour away, a lost stream that the server refuses is
/// tried again 1 s after the loss, then after delays that double (each
/// drawn from half to all of its value), and once it is let in and has
/// been spoken on, its next loss is tried again after the shortest
/// delay, not the grown one (bead mimid-1wgh.177.1.13).
///
/// A sync is in progress at the first loss ([`cut_during_a_sync`]) and
/// tries the stream at once; that does not move the delays. So they are
/// timed from the loss the agent's reconnection task saw
/// ([`Reconnection`]), not from the refusals, and each delay drawn is
/// checked against the schedule as well as the time it took.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_stream_is_tried_again_after_growing_delays() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = config(&server, ALICE, dir.path(), "from-allowed");
    alice.sync_interval_ms = HOUR_MS;
    let alice = Running::start(&alice).await;
    let provider = alice.store.provider();
    server.push.until("stream opened", 1, |p| p.opened()).await;

    server.push.refuse(true);
    let (lost, lost_at, delay) = cut_during_a_sync(&alice, &server).await;
    // Bounded, unlike the waits of the other tests: an agent that waits
    // for its poll would otherwise hang here for the hour. The bound is
    // only a hang bound, not part of the delay schedule asserted below.
    let steps = tokio::time::timeout(HANG_BOUND, provider.reconnections(lost + 4))
        .await
        .unwrap_or_else(|_| {
            panic!(
                "not woken three times in {HANG_BOUND:?} after the loss, with the poll an hour away"
            )
        });
    let woke: Vec<(Instant, Duration)> = steps[lost + 1..]
        .iter()
        .map(|step| match step {
            Reconnection::Woke { at, next } => (*at, *next),
            Reconnection::Lost { .. } => panic!("lost again with no connection open: {steps:?}"),
        })
        .collect();
    eprintln!(
        "delays drawn: {delay:?}, then {:?}",
        woke.iter().map(|w| w.1).collect::<Vec<_>>()
    );
    // 1 s, jittered to [0.5 s, 1 s]; then 2 s, 4 s, 8 s, likewise.
    let mut ceiling = RETRY_MIN;
    for drawn in std::iter::once(delay).chain(woke.iter().map(|w| w.1)) {
        assert!(
            drawn >= ceiling / 2 && drawn <= ceiling,
            "{drawn:?} of {ceiling:?}"
        );
        ceiling *= 2;
    }
    // Each wait is the one drawn, at least: not at once, and the
    // refusals of the sync in progress at the loss did not cut it short.
    let mut since = (lost_at, delay);
    for &(at, next) in &woke {
        assert!(
            at.duration_since(since.0) >= since.1,
            "{:?} for {:?}",
            at.duration_since(since.0),
            since.1
        );
        since = (at, next);
    }
    // The sync each delay woke tried the stream again: each wake's time
    // is read before it wakes the sync, so that sync's refusals come
    // after it (bead mimid-hehk.262).
    for (i, &(at, _)) in woke.iter().enumerate() {
        server
            .push
            .until(&format!("a refusal after wake {i}"), 1, |p| {
                p.refused_at()
                    .iter()
                    .filter(|&&refused| refused >= at)
                    .count()
            })
            .await;
    }

    // Let in at the next delay (8 s, jittered to [4 s, 8 s]), still
    // long before the poll.
    let opened = server.push.opened();
    server.push.refuse(false);
    tokio::time::timeout(
        HANG_BOUND,
        server
            .push
            .until("the stream let in", opened + 1, |p| p.opened()),
    )
    .await
    .expect("the next delay did not let the stream in");

    // The provider speaks on the new connection (the Ack of a request
    // of the test's own), which is then lost: the delay drawn is the
    // first, 1 s jittered to [0.5 s, 1 s], where without the reset it
    // would be 16 s, jittered to at least 8 s. Refused until the task
    // has seen the loss: a sync let in first would open a connection
    // before the task looked, and the task would see none (bead
    // mimid-hehk.262).
    provider.chats().await.unwrap();
    let from = provider.reconnections(0).await.len();
    let opened = server.push.opened();
    server.push.refuse(true);
    server.push.cut();
    let (_, _, delay) = next_loss(provider, from).await;
    assert!(delay >= RETRY_MIN / 2 && delay <= RETRY_MIN, "{delay:?}");
    server.push.refuse(false);
    server
        .push
        .until("the stream opened again", opened + 1, |p| p.opened())
        .await;
    alice.stop().await;
}

/// A reconnection the server refuses is not given up: the fallback poll
/// tries again, and once the server lets the stream in, messages flow.
/// With one protocol to the server there is nothing else to carry them
/// while it is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_stream_is_tried_again_by_the_fallback_poll() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    // The tests' usual 100 ms interval.
    let (alice, bob) = daemons(&server, dir.path(), 100).await;
    server.push.until("streams opened", 2, |p| p.opened()).await;
    let (a, b) = (alice.client().await, bob.client().await);
    let (chat_a, chat_b) = chat(&a, &b).await;

    server.push.refuse(true);
    server.push.cut();
    // Both daemons try again, and again: more refusals than daemons.
    server
        .push
        .until("reconnections refused", 4, |p| p.refused())
        .await;
    let opened = server.push.opened();
    server.push.refuse(false);
    server
        .push
        .until("streams let in again", opened + 2, |p| p.opened())
        .await;
    post(&a, &chat_a, "after the refusal").await;
    arrives(&b, &chat_b, "after the refusal").await;
    post(&b, &chat_b, "back to alice").await;
    arrives(&a, &chat_a, "back to alice").await;
    alice.stop().await;
    bob.stop().await;
}
