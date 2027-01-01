//! The daemon starts with its provider down (bead mimid-7n7n.18; Mark's
//! decision of 2026-12-02): from the `ProviderHello` the agent saved in
//! its state directory on its last start, read-only until the provider
//! can be reached. The front ends serve the local history, a send is
//! queued (pending, bead mimid-7n7n.19) and leaves once the provider is
//! back, what needs the provider is refused, and the user is told the
//! provider cannot be reached (bead mimid-7n7n.20).
//!
//! The provider is made unreachable through the test server's switch on
//! its live stream (`common::PushControl`): every upgrade is refused, as
//! by a provider that has gone away.
//!
//! Oracles: the decision itself (start from the saved hello; no send
//! leaves until the provider is reachable); docs/design/purple-mimi.md
//! §7.2 (the provider's `userUri` must be the configured user's, so a
//! token of another user must not run this user's state); IRCv3
//! `chathistory` (a `chathistory` batch of the channel's lines); JMAP
//! Chat's `deliveryState` (`pending`, then `delivered`). A first start
//! has no saved hello and still needs the provider; a saved hello of
//! another server URL is not used.

#![forbid(unsafe_code)]

mod common;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Client, Running, Server, config, server, until_store};
use mimid_agent::config::IrcSetting;
use mimid_agent::{Config, Daemon};
use mimid_agent_store::Store;
use mimid_agent_store::record::{Delivery, Sender};
use serde_json::{Value, json};

/// The client's `sentAt` for every Message it posts.
const SENT_AT: &str = "2026-12-02T12:00:00Z";

/// Words of the agent's notice that the provider cannot be reached (bead
/// mimid-7n7n.20).
const UNREACHABLE: &str = "your provider can't be reached";

/// The caps the IRC client asks for: history and echoes.
const CAPS: [&str; 5] = [
    "message-tags",
    "server-time",
    "batch",
    "echo-message",
    "draft/chathistory",
];

/// alice's configuration, with IRC on loopback.
fn alice_config(server: &Server, dir: &std::path::Path) -> Config {
    let mut alice = config(server, ALICE, dir, "from-allowed");
    alice.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    alice
}

/// The records of `store` whose text is `text`.
fn records(store: &Store, text: &str) -> Vec<mimid_agent_store::record::Message> {
    store
        .state()
        .messages()
        .values()
        .filter(|m| m.body == text)
        .cloned()
        .collect()
}

/// The JMAP Messages of `chat` whose body is `text`.
async fn messages_with(client: &Client, chat: &str, text: &str) -> Vec<Value> {
    client
        .messages(chat)
        .await
        .into_iter()
        .filter(|m| m["body"] == json!(text))
        .collect()
}

/// The lines of the next `kind` batch.
async fn batch(irc: &mut Irc, kind: &str) -> Vec<Msg> {
    let open = irc
        .until(&format!("a {kind} batch"), |m| {
            m.command == "BATCH" && m.params.get(1).map(String::as_str) == Some(kind)
        })
        .await;
    let id = open.params[0].strip_prefix('+').unwrap().to_owned();
    let mut inside = Vec::new();
    loop {
        let m = irc.line().await;
        if m.command == "BATCH" && m.params[0] == format!("-{id}") {
            return inside;
        }
        inside.push(m);
    }
}

/// alice's and bob's daemons, a group Chat of the two that bob has
/// joined, a message alice sent in it before the outage, then alice's
/// daemon stopped: her state directory holds a saved hello. Returns
/// bob's daemon and the Chat's id at alice's.
async fn history(server: &Server, dir: &std::path::Path, text: &str) -> (Running, String) {
    let alice = Running::start(&alice_config(server, dir)).await;
    let bob = Running::start(&config(server, BOB, dir, "any")).await;
    let a = alice.client().await;
    let b = bob.client().await;
    let mut b_events = b.events().await;
    let bob_contact = a.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat = a
        .create(
            "Chat",
            json!({"kind": "group", "name": "offline", "memberIds": [bob_contact]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    loop {
        if !b.get("Chat", None).await.is_empty() {
            break;
        }
        b_events.until_changed("Chat").await;
    }
    a.create(
        "Message",
        json!({"chatId": chat, "body": text, "sentAt": SENT_AT}),
    )
    .await;
    until_store("bob to receive the first message", &bob.store, |s| {
        !records(s, text).is_empty()
    })
    .await;
    alice.stop().await;
    (bob, chat)
}

/// Regression test for bead mimid-7n7n.18: with the provider down after a
/// previous run, the daemon starts; JMAP and IRC serve the history; the
/// user is told the provider cannot be reached; a send is pending and is
/// delivered once when the provider is back; making a room, which needs
/// the provider, is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_daemon_starts_with_the_provider_down_and_serves_local_history() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let before = "sent before the outage";
    let (bob, chat) = history(&server, dir.path(), before).await;

    server.push.refuse(true);
    let refused = server.push.refused();
    let alice = Running::start(&alice_config(&server, dir.path())).await;
    server
        .push
        .until(
            "the offline daemon's connection refused",
            refused + 1,
            |p| p.refused(),
        )
        .await;

    // JMAP: the history is there.
    let a = alice.client().await;
    assert_eq!(messages_with(&a, &chat, before).await.len(), 1);
    // IRC: so is the channel and its history.
    let (mut irc, _) =
        Irc::register(alice.irc.unwrap(), alice.token().trim(), "someone", &CAPS).await;
    let channel = irc.until_command("JOIN").await.params[0].clone();
    irc.send(&format!("CHATHISTORY LATEST {channel} * 10"))
        .await;
    let lines = batch(&mut irc, "chathistory").await;
    assert!(
        lines
            .iter()
            .any(|m| m.command == "PRIVMSG" && m.text() == before),
        "{lines:#?}"
    );

    // The user is told the provider cannot be reached.
    until_store("the unreachable notice", &alice.store, |s| {
        s.state()
            .messages()
            .values()
            .any(|m| m.sender == Sender::Agent && m.body.contains(UNREACHABLE))
    })
    .await;

    // A send is queued: pending, not failed.
    let queued = "sent while the provider is down at start";
    let answer = a
        .call(
            "Message/set",
            json!({"create": {"k": {"chatId": chat, "body": queued, "sentAt": SENT_AT}}}),
        )
        .await;
    let id = answer["created"]["k"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{answer}"))
        .to_owned();
    let made = a.get("Message", Some(vec![&id])).await;
    assert_eq!(made[0]["deliveryState"], json!("pending"), "{made:?}");

    // Making a room needs the provider: refused, and nothing is made.
    let contacts = a.get("ChatContact", None).await;
    let bob_contact = contacts
        .iter()
        .find(|c| c["identity"] == json!(BOB))
        .unwrap_or_else(|| panic!("{contacts:#?}"))["id"]
        .clone();
    let answer = a
        .call(
            "Chat/set",
            json!({"create": {"r": {"kind": "group", "name": "not now", "memberIds": [bob_contact]}}}),
        )
        .await;
    let refusal = answer["notCreated"]["r"]["description"]
        .as_str()
        .unwrap_or_else(|| panic!("{answer}"));
    assert!(refusal.contains("needs the provider"), "{answer}");
    // The room's Chat, beside the system Chat that holds the notice that
    // the provider can't be reached (bead mimid-7n7n.28, step 2).
    let rooms = a.get("Chat", None).await;
    assert_eq!(
        rooms
            .iter()
            .filter(|c| common::room_of_chat(&alice.store, c["id"].as_str().unwrap()).is_some())
            .count(),
        1,
        "{rooms:#?}"
    );

    server.push.refuse(false);

    until_store("the queued send delivered", &alice.store, |s| {
        let found = records(s, queued);
        found.len() == 1 && found[0].delivery == Delivery::Delivered
    })
    .await;
    // bob gets one copy, checked behind a later message.
    let after = "sent once the provider is back";
    a.create(
        "Message",
        json!({"chatId": chat, "body": after, "sentAt": SENT_AT}),
    )
    .await;
    until_store("bob to receive the later message", &bob.store, |s| {
        !records(s, after).is_empty()
    })
    .await;
    assert_eq!(records(&bob.store, queued).len(), 1);
    assert_eq!(records(&alice.store, queued).len(), 1);

    alice.stop().await;
    bob.stop().await;
}

/// The error chain of `error`, one string.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(next) = source {
        text.push_str(": ");
        text.push_str(&next.to_string());
        source = next.source();
    }
    text
}

/// A first start has no saved hello: with the provider down it fails, and
/// says that a first start needs the provider. Nothing is written to the
/// state directory but its lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_start_with_the_provider_down_fails_and_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    server.push.refuse(true);
    let config = alice_config(&server, dir.path());
    let error = Daemon::start(&config)
        .await
        .expect_err("a first start needs the provider");
    let text = chain(&error);
    assert!(text.contains("first start"), "{text}");
    assert!(
        !config
            .state_dir
            .join(mimid_agent_core::DATABASE_FILE)
            .exists()
    );
}

/// A saved hello is of the server URL it came from: configured for
/// another, with that one down, the daemon does not start from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saved_hello_of_another_provider_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (bob, _) = history(&server, dir.path(), "before the move").await;
    // A URL nothing listens on.
    let gone = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let mut moved = alice_config(&server, dir.path());
    moved.server_url = format!("http://{gone}");
    let error = Daemon::start(&moved)
        .await
        .expect_err("the saved hello is another provider's");
    let text = chain(&error);
    assert!(text.contains(&server.base), "{text}");
    assert!(text.contains(&moved.server_url), "{text}");
    bob.stop().await;
}

/// docs/design/purple-mimi.md §7.2 at an offline start: the saved hello
/// names alice, so the daemon starts; the provider, once reached, names
/// another user for the token, and the daemon stops with that error
/// rather than run bob's account under alice's state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offline_start_whose_provider_names_another_user_stops() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (bob, _) = history(&server, dir.path(), "before the token changed").await;
    let config = alice_config(&server, dir.path());
    std::fs::write(&config.token_file, format!("{}\n", server.tokens[BOB])).unwrap();
    server.push.refuse(true);
    let daemon = Daemon::start(&config)
        .await
        .expect("the saved hello names alice");
    let served = tokio::spawn(daemon.serve(std::future::pending()));
    server.push.refuse(false);
    let error = served
        .await
        .unwrap()
        .expect_err("the provider names bob for the token");
    let text = chain(&error);
    assert!(text.contains(BOB), "{text}");
    bob.stop().await;
}
