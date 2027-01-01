//! Several users writing at once through one daemon wait at the write
//! gate, never in SQLite's busy handler (bead mimid-vc8m.9;
//! `mimid_agent_core::write_gate`).
//!
//! alice and bob, enrolled in one database, each send messages over JMAP
//! one after another, the two users at once, with both users' sync loops
//! running: every send writes the outbox, the agent's state and the
//! records, and each sync writes the journal and the records beside them.
//!
//! Oracles: every send succeeds; no statement on any connection the
//! daemon keeps on the file found the database busy
//! (`write_gate::busy_waits`, counted by the busy handler the gate puts on
//! each watched connection); no write committed outside the gate
//! (`WriteGate::refused`, from SQLite's commit hook); and the gate saw
//! the writes (`WriteGate::commits`).
//!
//! The busy count is the process's, so this test is the only one in its
//! binary: a test running beside it on a file of its own could otherwise
//! move it.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::sync::Arc;

use common::{ALICE, BOB, Client, server};
use mimid_agent_core::write_gate::{self, WriteGate};
use multi::{Enrolled, Multi, database, enrol, table_config};
use serde_json::json;

/// Messages each user sends.
const EACH: usize = 16;

/// The id of the Chat named `name` in `client`'s account, once its JMAP
/// view has it; each miss waits for the next Chat state change.
async fn chat_named(client: &Client, name: &str) -> String {
    let mut events = client.events().await;
    loop {
        if let Some(chat) = client
            .get("Chat", None)
            .await
            .into_iter()
            .find(|chat| chat["name"] == name)
        {
            return chat["id"].as_str().unwrap().to_owned();
        }
        events.until_changed("Chat").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_writing_at_once_wait_at_the_gate_and_never_find_the_database_busy() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(&server, dir.path(), "");
    let daemon = Multi::start(&config).await;
    let gate = WriteGate::of(&database(dir.path()));
    let busy_before = write_gate::busy_waits();
    let commits_before = gate.commits();
    let base = daemon.base();
    let mut sides = Vec::new();
    for (store, password) in [
        (Arc::clone(&daemon.alice), alice.password),
        (Arc::clone(daemon.bob()), bob.password),
    ] {
        store
            .create_room(store.new_key(), "gated", &[])
            .await
            .unwrap();
        let client = Client::connect(&base, &password).await;
        let chat = chat_named(&client, "gated").await;
        sides.push((client, chat));
    }
    let sends = sides.into_iter().map(|(client, chat)| {
        tokio::spawn(async move {
            for n in 0..EACH {
                let answer = client
                    .call(
                        "Message/set",
                        json!({"create": {"k": {
                            "chatId": chat,
                            "body": format!("gated {n}"),
                            "sentAt": "2026-12-10T12:00:00Z",
                        }}}),
                    )
                    .await;
                assert!(
                    answer["created"]["k"]["id"].is_string(),
                    "send {n} failed: {answer}"
                );
            }
        })
    });
    for send in sends.collect::<Vec<_>>() {
        send.await.unwrap();
    }
    for store in [&daemon.alice, daemon.bob()] {
        let sent = store
            .state()
            .messages()
            .values()
            .filter(|m| m.body.starts_with("gated "))
            .count();
        assert_eq!(sent, EACH);
    }
    assert_eq!(write_gate::busy_waits() - busy_before, 0, "busy waits");
    assert_eq!(gate.refused(), 0, "writes outside the gate");
    let commits = gate.commits() - commits_before;
    assert!(
        commits >= u64::try_from(2 * EACH).unwrap(),
        "{commits} commits for {} sends",
        2 * EACH
    );
    daemon.stop().await;
}
