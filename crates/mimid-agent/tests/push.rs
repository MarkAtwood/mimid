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
use serde_json::json;
use std::time::Duration;
use tokio::time::Instant;

/// A poll interval no test waits out.
const HOUR_MS: u64 = 3_600_000;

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

/// Refusals closer together than this are one sync's: a sync that finds
/// the stream down opens it again for each request it makes.
const BURST: Duration = Duration::from_millis(300);

/// The start of each run of `times` (in order) closer together than
/// [`BURST`].
fn bursts(times: &[Instant]) -> Vec<Instant> {
    let mut starts: Vec<Instant> = Vec::new();
    let mut last: Option<Instant> = None;
    for &at in times {
        if last.is_none_or(|last| at.duration_since(last) > BURST) {
            starts.push(at);
        }
        last = Some(at);
    }
    starts
}

/// With the poll an hour away, a lost stream that the server refuses is
/// tried again 1 s after the loss, then after delays that double (each
/// drawn from half to all of its value), and once it is let in and has
/// been spoken on, its next loss is tried again after the shortest
/// delay, not the grown one (bead mimid-1wgh.177.1.13).
///
/// Real time, as the daemon's sockets need it; every bound leaves a
/// second or more of slack on a delay of its own, and the ones that
/// separate the cases are a factor of two apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_stream_is_tried_again_after_growing_delays() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = config(&server, ALICE, dir.path(), "from-allowed");
    alice.sync_interval_ms = HOUR_MS;
    let alice = Running::start(&alice).await;
    server.push.until("stream opened", 1, |p| p.opened()).await;
    // The first sync's Subscribe is answered at once; this leaves room
    // for it, so the connection lost below is one the server spoke on.
    tokio::time::sleep(Duration::from_secs(1)).await;

    server.push.refuse(true);
    let cut = Instant::now();
    server.push.cut();
    // Bounded, unlike the waits of the other tests: an agent that waits
    // for its poll would otherwise hang here for the hour, and the
    // bound, at least four times the sum of the three delays, is what
    // this test is about.
    let tried = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let tried = bursts(&server.push.refused_at());
            if tried.len() >= 3 {
                break tried;
            }
            let n = server.push.refused();
            server
                .push
                .until("another refusal", n + 1, |p| p.refused())
                .await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "tried again only {} times in 30 s, with the poll an hour away",
            bursts(&server.push.refused_at()).len()
        )
    });
    let first = tried[0].duration_since(cut);
    let second = tried[1].duration_since(tried[0]);
    let third = tried[2].duration_since(tried[1]);
    eprintln!("tried again after {first:?}, then {second:?}, then {third:?}");
    // 1 s, jittered to [0.5 s, 1 s]: not at once, and not at the poll.
    assert!(first >= Duration::from_millis(450), "{first:?}");
    assert!(first <= Duration::from_secs(3), "{first:?}");
    // 2 s, jittered to [1 s, 2 s].
    assert!(second >= Duration::from_millis(950), "{second:?}");
    // 4 s, jittered to [2 s, 4 s]: longer than the first in any draw.
    assert!(third >= Duration::from_millis(1950), "{third:?}");
    assert!(third > first, "{third:?} after {first:?}");
    assert!(third <= Duration::from_secs(6), "{third:?}");

    // Let in at the next delay (8 s, jittered to [4 s, 8 s]), still
    // long before the poll.
    let opened = server.push.opened();
    server.push.refuse(false);
    server
        .push
        .until("the stream let in", opened + 1, |p| p.opened())
        .await;
    assert!(
        cut.elapsed() < Duration::from_secs(30),
        "{:?}",
        cut.elapsed()
    );

    // The new connection is spoken on (the Subscribe of the sync that
    // opened it), then lost: tried again after 1 s, jittered to [0.5 s,
    // 1 s], where without the reset the delay would be 16 s, jittered
    // to at least 8 s.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let opened = server.push.opened();
    let cut = Instant::now();
    server.push.cut();
    server
        .push
        .until("the stream opened again", opened + 1, |p| p.opened())
        .await;
    let again = cut.elapsed();
    eprintln!("opened again after {again:?}");
    assert!(again >= Duration::from_millis(450), "{again:?}");
    assert!(again < Duration::from_secs(4), "{again:?}");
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
