//! The daemon is woken by its server's live stream
//! (docs/design/binary-live-stream.md): each `Deliver`, `Position` or
//! `Changed`, and the loss of the connection, wakes the sync loop. Two
//! daemons on one in-process mimid server, driven over HTTP by JMAP Chat
//! clients of their local endpoints.
//!
//! - With the poll interval an hour, a room's Welcome and each message
//!   still reach the other daemon: only the stream can have woken it.
//! - A connection the server loses is opened again by the sync its loss
//!   wakes, and messages flow through the new one.
//! - A reconnection the server refuses is tried again by the fallback
//!   poll (`sync_interval_ms`), and messages flow once it is let in.
//!
//! The server sits behind a test front ([`common::PushControl`]) that
//! refuses `/mimid/live` or cuts every open connection, and counts the
//! streams opened and refused.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, Client, Running, Server, config, server};
use serde_json::json;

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

    // The server's connections go; the loss wakes each daemon's sync,
    // which opens a new stream, and messages come through those.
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
