//! A send the provider cannot take is queued, not failed (bead
//! mimid-7n7n.19): the agent keeps the message in its outbox and sends the
//! same bytes when the provider is back, so the store records it as
//! pending under the caller's key and settles that record then. A user
//! told it failed would type it again, and the peers would get two
//! separately encrypted copies.
//!
//! The provider is made unreachable through the test server's switch on
//! its live stream (`common::PushControl`): every open connection is cut
//! and every new one refused, as a provider that has gone away is; then
//! connections are let through again.
//!
//! Oracles: the record and the JMAP Message keep the key and the id the
//! send gave them, `deliveryState` goes from `pending` to `delivered`
//! (draft-atwood-jmap-chat-00 §Message), and alice's store holds one
//! record of each text; IRC answers no 404 and a NOTICE that the message
//! is queued, then echoes it once; bob receives one copy of each, checked
//! after a later message sent normally has reached him, since the hub
//! delivers in order. A send refused before it leaves (text over the
//! limit) still fails while the provider is down.

#![forbid(unsafe_code)]

mod common;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Client, Running, Server, config, server, until_store};
use mimid_agent::config::IrcSetting;
use mimid_agent_store::Store;
use mimid_agent_store::action::SendOptions;
use mimid_agent_store::record::{Delivery, Sender};
use serde_json::{Value, json};

/// The client's `sentAt` for every Message it posts.
const SENT_AT: &str = "2026-12-02T12:00:00Z";

/// alice's IRC hostmask (`<local>-<label>`, docs/design/agent-frontends.md
/// §7.3).
const ALICE_MASK: &str = "alice-a!alice@a.example";

/// The caps the IRC client asks for; `echo-message` is what shows the
/// client its own message once it is sent.
const CAPS: [&str; 3] = ["message-tags", "server-time", "echo-message"];

/// alice's daemon (with IRC when `irc`) and bob's, a group Chat of the two
/// that bob's daemon has joined, and alice's JMAP client with the Chat's
/// id at hers and bob's.
struct Pair {
    alice: Running,
    bob: Running,
    a: Client,
    chat_a: String,
    chat_b: String,
}

async fn pair(server: &Server, dir: &std::path::Path, irc: bool) -> Pair {
    let mut alice_config = config(server, ALICE, dir, "from-allowed");
    if irc {
        alice_config.irc = Some(IrcSetting {
            listen: "127.0.0.1:0".parse().unwrap(),
            ..IrcSetting::default()
        });
    }
    let alice = Running::start(&alice_config).await;
    let bob = Running::start(&config(server, BOB, dir, "any")).await;
    let a = alice.client().await;
    let b = bob.client().await;
    let mut b_events = b.events().await;
    let bob_contact = a.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let created = a
        .create(
            "Chat",
            json!({"kind": "group", "name": "down", "memberIds": [bob_contact]}),
        )
        .await;
    let chat_a = created["id"].as_str().unwrap().to_owned();
    let chat_b = loop {
        if let Some(chat) = b.get("Chat", None).await.first() {
            break chat["id"].as_str().unwrap().to_owned();
        }
        b_events.until_changed("Chat").await;
    };
    Pair {
        alice,
        bob,
        a,
        chat_a,
        chat_b,
    }
}

/// Cuts every connection to the server and refuses new ones, and waits
/// until a daemon has been refused, so the provider is known to be out
/// of reach.
async fn provider_down(server: &Server) {
    let before = server.push.refused();
    server.push.refuse(true);
    server.push.cut();
    server
        .push
        .until("a reconnection refused", before + 1, |p| p.refused())
        .await;
}

/// The records of `store` whose text is `text`.
fn records(store: &Store, text: &str) -> Vec<mimid_agent_store::record::Message> {
    store
        .state()
        .messages
        .values()
        .filter(|m| m.body == text)
        .cloned()
        .collect()
}

/// Waits until bob's store holds `text`, then says how many records of
/// each of `texts` it holds.
async fn bob_counts(bob: &Running, text: &str, texts: &[&str]) -> Vec<usize> {
    until_store(&format!("bob to receive {text:?}"), &bob.store, |s| {
        !records(s, text).is_empty()
    })
    .await;
    texts.iter().map(|t| records(&bob.store, t).len()).collect()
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

/// Regression test for bead mimid-7n7n.19, at the store and over JMAP.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_with_the_provider_down_is_pending_then_delivered_once() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let Pair {
        alice,
        bob,
        a,
        chat_a,
        chat_b,
    } = pair(&server, dir.path(), false).await;

    provider_down(&server).await;

    // The store: the send is queued, recorded under its key as pending.
    let store_text = "sent through the store while the provider is down";
    let key = alice.store.new_key();
    let sent = alice
        .store
        .send_message(key.clone(), &chat_a, store_text, &[], &SendOptions::new())
        .await
        .expect("a queued send is not an error");
    assert_eq!(sent.key, key);
    assert_eq!(sent.delivery, Delivery::Pending);

    // JMAP: the Message is created, pending.
    let jmap_text = "sent over JMAP while the provider is down";
    let answer = a
        .call(
            "Message/set",
            json!({"create": {"k": {"chatId": chat_a, "body": jmap_text, "sentAt": SENT_AT}}}),
        )
        .await;
    assert!(
        answer["notCreated"]
            .as_object()
            .is_none_or(|m| m.is_empty()),
        "{answer}"
    );
    let id = answer["created"]["k"]["id"].as_str().unwrap().to_owned();
    let made = a.get("Message", Some(vec![&id])).await;
    assert_eq!(made[0]["deliveryState"], json!("pending"), "{made:?}");

    // A send refused before it leaves still fails.
    let long = "x".repeat(mimid_agent_core::MAX_TEXT_LEN + 1);
    let answer = a
        .call(
            "Message/set",
            json!({"create": {"k": {"chatId": chat_a, "body": long, "sentAt": SENT_AT}}}),
        )
        .await;
    assert!(answer["notCreated"]["k"].is_object(), "{answer}");

    server.push.refuse(false);

    // The next sync sends both; the records are the same ones, delivered.
    until_store("both queued sends delivered", &alice.store, |s| {
        [store_text, jmap_text].iter().all(|t| {
            let found = records(s, t);
            found.len() == 1 && found[0].delivery == Delivery::Delivered
        })
    })
    .await;
    assert_eq!(records(&alice.store, store_text)[0].key, key);
    let record = records(&alice.store, jmap_text).remove(0);
    assert_eq!(record.key, id);
    let shown = common::until_probe("the Message delivered", &alice.store, || async {
        let got = messages_with(&a, &chat_a, jmap_text).await;
        (got.len() == 1 && got[0]["deliveryState"] == json!("delivered")).then_some(got)
    })
    .await;
    assert_eq!(shown[0]["id"], json!(id));
    assert_eq!(shown[0]["senderMsgId"], json!(record.sender_msg_id));
    assert_eq!(messages_with(&a, &chat_a, store_text).await.len(), 1);

    // bob receives one copy of each.
    let after = "sent once the provider is back";
    a.create(
        "Message",
        json!({"chatId": chat_a, "body": after, "sentAt": SENT_AT}),
    )
    .await;
    assert_eq!(
        bob_counts(&bob, after, &[store_text, jmap_text]).await,
        [1, 1]
    );
    let b = bob.client().await;
    assert_eq!(messages_with(&b, &chat_b, jmap_text).await.len(), 1);

    alice.stop().await;
    bob.stop().await;
}

/// Regression test for bead mimid-7n7n.19 over IRC: no 404, a NOTICE
/// that the message is queued, and one echo once it is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_privmsg_with_the_provider_down_is_queued_then_shown_once() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let Pair { alice, bob, .. } = pair(&server, dir.path(), true).await;
    let (mut irc, _) =
        Irc::register(alice.irc.unwrap(), alice.token().trim(), "someone", &CAPS).await;
    // The room's channel, joined after registration.
    let channel = irc.until_command("JOIN").await.params[0].clone();

    provider_down(&server).await;

    let text = "sent over IRC while the provider is down";
    irc.send(&format!("PRIVMSG {channel} :{text}")).await;
    let answers = irc.sync().await;
    assert!(!answers.iter().any(|m| m.command == "404"), "{answers:#?}");
    assert!(
        answers
            .iter()
            .any(|m| m.command == "NOTICE" && m.text().contains("queued")),
        "{answers:#?}"
    );
    assert!(
        !answers.iter().any(|m| m.command == "PRIVMSG"),
        "not shown before it is sent: {answers:#?}"
    );

    server.push.refuse(false);

    let echo = irc
        .until("the queued message's echo", |m| {
            m.command == "PRIVMSG" && m.source == ALICE_MASK
        })
        .await;
    assert_eq!(echo.params, [channel.as_str(), text]);
    // Everything up to the echo of a later message: no second copy.
    let after = "sent over IRC once the provider is back";
    irc.send(&format!("PRIVMSG {channel} :{after}")).await;
    loop {
        let line = irc.line().await;
        if line.command != "PRIVMSG" {
            continue;
        }
        assert_ne!(line.text(), text, "shown once: {}", line.raw);
        if line.text() == after {
            break;
        }
    }
    assert_eq!(records(&alice.store, text).len(), 1);
    assert_eq!(bob_counts(&bob, after, &[text]).await, [1]);

    alice.stop().await;
    bob.stop().await;
}

/// Words of the agent's notice that the provider cannot be reached (bead
/// mimid-7n7n.20), as both front ends show them.
const UNREACHABLE: &str = "your provider can't be reached";

/// Words of its notice that the provider is back.
const REACHABLE: &str = "your provider is reachable again";

/// Runs `count` syncs of `alice`'s store while the provider refuses every
/// connection, each proven to have run by a refused reconnection.
async fn failed_syncs(server: &Server, alice: &Running, count: usize) {
    for _ in 0..count {
        let before = server.push.refused();
        alice.store.sync_wanted().notify_one();
        server
            .push
            .until("a sync's reconnection refused", before + 1, |p| p.refused())
            .await;
    }
}

/// How many of the agent's notices in `store` hold `text`.
fn notices(store: &Store, text: &str) -> usize {
    store
        .state()
        .messages
        .values()
        .filter(|m| m.sender == Sender::Agent && m.body.contains(text))
        .count()
}

/// How many of `seen` are NOTICEs holding `text`.
fn irc_notices(seen: &[Msg], text: &str) -> usize {
    seen.iter()
        .filter(|m| m.command == "NOTICE" && m.text().contains(text))
        .count()
}

/// Sends `text` over IRC to `channel` and reads up to its echo, so every
/// change the store published before it has been shown.
async fn irc_settle(irc: &mut Irc, channel: &str, text: &str) {
    irc.send(&format!("PRIVMSG {channel} :{text}")).await;
    irc.until("the echo", |m| m.command == "PRIVMSG" && m.text() == text)
        .await;
}

/// The JMAP Messages of `chat` whose body holds `text`.
async fn messages_with_text(client: &Client, chat: &str, text: &str) -> Vec<Value> {
    client
        .messages(chat)
        .await
        .into_iter()
        .filter(|m| m["body"].as_str().is_some_and(|b| b.contains(text)))
        .collect()
}

/// Regression test for bead mimid-7n7n.20: the user is told once, on IRC
/// and over JMAP, that the provider cannot be reached, however many syncs
/// fail, and once that it is back; cut again within
/// `REACHABILITY_NOTICE_INTERVAL` of the last such notice, nothing more
/// is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_user_is_told_once_that_the_provider_is_unreachable_and_once_that_it_is_back() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let Pair {
        alice,
        bob,
        a,
        chat_a,
        ..
    } = pair(&server, dir.path(), true).await;
    let (mut irc, _) =
        Irc::register(alice.irc.unwrap(), alice.token().trim(), "someone", &CAPS).await;
    let channel = irc.until_command("JOIN").await.params[0].clone();

    provider_down(&server).await;
    until_store("the unreachable notice", &alice.store, |s| {
        notices(s, UNREACHABLE) > 0
    })
    .await;
    // Each refusal shows the sync before it ended, its notice handled.
    failed_syncs(&server, &alice, 3).await;
    assert_eq!(notices(&alice.store, UNREACHABLE), 1);
    irc.until("the unreachable notice", |m| {
        m.command == "NOTICE" && m.text().contains(UNREACHABLE)
    })
    .await;
    irc.sync().await;
    assert_eq!(irc_notices(&irc.seen, UNREACHABLE), 1, "{:#?}", irc.seen);
    let shown = messages_with_text(&a, &chat_a, UNREACHABLE).await;
    assert_eq!(shown.len(), 1, "{shown:#?}");

    server.push.refuse(false);
    alice.store.sync_wanted().notify_one();
    irc.until("the reachable notice", |m| {
        m.command == "NOTICE" && m.text().contains(REACHABLE)
    })
    .await;
    // More syncs, with the provider up: nothing more is said.
    irc_settle(&mut irc, &channel, "once the provider is back").await;
    irc_settle(&mut irc, &channel, "and again").await;
    assert_eq!(notices(&alice.store, REACHABLE), 1);
    assert_eq!(irc_notices(&irc.seen, REACHABLE), 1, "{:#?}", irc.seen);
    assert_eq!(messages_with_text(&a, &chat_a, REACHABLE).await.len(), 1);

    // Cut again at once: a flapping provider is not reported again
    // within the interval.
    provider_down(&server).await;
    failed_syncs(&server, &alice, 3).await;
    server.push.refuse(false);
    irc_settle(&mut irc, &channel, "after the second cut").await;
    assert_eq!(notices(&alice.store, UNREACHABLE), 1);
    assert_eq!(irc_notices(&irc.seen, UNREACHABLE), 1, "{:#?}", irc.seen);
    assert_eq!(messages_with_text(&a, &chat_a, UNREACHABLE).await.len(), 1);
    assert_eq!(notices(&alice.store, REACHABLE), 1);

    alice.stop().await;
    bob.stop().await;
}
