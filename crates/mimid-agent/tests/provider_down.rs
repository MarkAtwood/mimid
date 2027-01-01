//! A send the provider cannot take is queued, not failed (bead
//! mimid-7n7n.19): the agent keeps the message in its outbox and sends the
//! same bytes when the provider is back, so the store records it as
//! pending under the caller's key and settles that record then. A user
//! told it failed would type it again, and the peers would get two
//! separately encrypted copies. The same holds for edits, reactions,
//! retractions and Commits (bead mimid-7n7n.26): each is answered as
//! made, said to be queued on IRC, and reaches the peer once.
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
use common::{
    ALICE, BOB, BOB_B, Client, Running, Server, config, server, two_providers, until_store,
};
use mimid_agent::config::IrcSetting;
use mimid_agent_core::Reconnection;
use mimid_agent_store::Store;
use mimid_agent_store::action::{Outcome, SendOptions};
use mimid_agent_store::content::BodyType;
use mimid_agent_store::record::{Delivery, Message, Sender};
use serde_json::{Value, json};

/// The client's `sentAt` for every Message it posts.
const SENT_AT: &str = "2026-12-02T12:00:00Z";

/// alice's IRC hostmask (`<local>-<label>`, docs/design/agent-frontends.md
/// §7.3).
const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";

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
        .messages()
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

/// Regression test for bead mimid-hehk.180: a message queued on one of
/// the user's IRC connections, then changed by another front end before
/// the provider takes it, is not shown on the user's other IRC
/// connections while it is queued, and is shown there once it is
/// delivered. A message already shown still shows a change at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_message_changed_before_delivery_is_shown_on_other_connections() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let Pair { alice, bob, a, .. } = pair(&server, dir.path(), true).await;
    let (mut sender, _) =
        Irc::register(alice.irc.unwrap(), alice.token().trim(), "sender", &CAPS).await;
    let channel = sender.until_command("JOIN").await.params[0].clone();
    let (mut other, _) =
        Irc::register(alice.irc.unwrap(), alice.token().trim(), "other", &CAPS).await;
    other
        .until("its JOIN", |m| {
            m.command == "JOIN" && m.params[0] == channel
        })
        .await;

    provider_down(&server).await;

    let text = "queued while the provider is away";
    sender.send(&format!("PRIVMSG {channel} :{text}")).await;
    let answers = sender.sync().await;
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
    until_store("the queued message", &alice.store, |s| {
        s.state()
            .messages()
            .values()
            .any(|m| m.body == text && m.delivery == Delivery::Pending)
    })
    .await;
    let key = alice
        .store
        .state()
        .messages()
        .values()
        .find(|m| m.body == text)
        .unwrap()
        .key
        .clone();
    let quiet = other.sync().await;
    assert!(
        !quiet
            .iter()
            .any(|m| m.command == "PRIVMSG" && m.text() == text),
        "not shown on another connection before it is sent: {quiet:#?}"
    );

    // Another front end reacts to the queued message.
    let reaction = "reactions/queued-reaction";
    let before = alice.store.last_seq();
    let answer = a
        .call(
            "Message/set",
            json!({"update": {&key: {reaction: {"emoji": "👍"}}}}),
        )
        .await;
    assert!(answer["updated"].get(&key).is_some(), "{answer}");
    until_store("the reaction on the queued message", &alice.store, |s| {
        s.last_seq() > before
            && s.state()
                .messages()
                .get(&key)
                .is_some_and(|m| m.reactions.iter().any(|r| r.key == "queued-reaction"))
    })
    .await;
    let quiet = other.sync().await;
    assert!(
        !quiet.iter().any(|m| m.command == "TAGMSG"),
        "a change of a message not shown is not shown: {quiet:#?}"
    );

    let before = alice.store.last_seq();
    provider_back(&server, &alice).await;
    until_store("the queued message delivered", &alice.store, |s| {
        s.state()
            .messages()
            .get(&key)
            .is_some_and(|m| m.delivery.is_delivered())
            && s.changes_since(before).is_ok_and(|changes| {
                changes.iter().any(|(_, change)| {
                    matches!(change, mimid_agent_store::Change::MessageChanged(k) if k == &key)
                })
            })
    })
    .await;
    let shown = other.sync().await;
    assert!(
        shown
            .iter()
            .any(|m| m.command == "PRIVMSG" && m.text() == text),
        "shown on the other connection once delivered: {shown:#?}"
    );

    // The message is shown there now, so a later change is shown at once.
    let answer = a
        .call(
            "Message/set",
            json!({"update": {&key: {"reactions/later-reaction": {"emoji": "🎉"}}}}),
        )
        .await;
    assert!(answer["updated"].get(&key).is_some(), "{answer}");
    let reaction = other
        .until("the later reaction", |m| {
            m.command == "TAGMSG" && m.tags.get("+draft/react").is_some_and(|r| r == "🎉")
        })
        .await;
    let msgid = alice.store.state().messages()[&key].sender_msg_id.clone();
    assert_eq!(reaction.tags.get("+draft/reply"), Some(&msgid));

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
        .messages()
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

/// The id of `running`'s system Chat, as a client fetching the Session
/// now reads it: the chat capability's `systemChatId`
/// (draft-atwood-jmap-chat-00 §Account-Level Capability Object; bead
/// mimid-7n7n.28).
async fn system_chat(running: &Running) -> String {
    let client = Client::connect(&running.base(), running.token().trim()).await;
    client.session["accounts"][&client.account]["accountCapabilities"]["urn:ietf:params:jmap:chat"]
        ["systemChatId"]
        .as_str()
        .expect("a systemChatId in the Session")
        .to_owned()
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
    let system = system_chat(&alice).await;
    let shown = messages_with_text(&a, &system, UNREACHABLE).await;
    assert_eq!(shown.len(), 1, "{shown:#?}");
    assert!(
        messages_with_text(&a, &chat_a, UNREACHABLE)
            .await
            .is_empty()
    );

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
    assert_eq!(messages_with_text(&a, &system, REACHABLE).await.len(), 1);

    // Cut again at once: a flapping provider is not reported again
    // within the interval.
    provider_down(&server).await;
    failed_syncs(&server, &alice, 3).await;
    server.push.refuse(false);
    irc_settle(&mut irc, &channel, "after the second cut").await;
    assert_eq!(notices(&alice.store, UNREACHABLE), 1);
    assert_eq!(irc_notices(&irc.seen, UNREACHABLE), 1, "{:#?}", irc.seen);
    assert_eq!(messages_with_text(&a, &system, UNREACHABLE).await.len(), 1);
    assert_eq!(notices(&alice.store, REACHABLE), 1);

    alice.stop().await;
    bob.stop().await;
}

/// alice's record of message `key` and bob's of the same message, found
/// by its first MIMI message ID.
fn both_of(alice: &Running, bob: &Running, key: &str) -> (Message, Option<Message>) {
    let mine = alice.store.state().messages()[key].clone();
    let theirs = bob
        .store
        .state()
        .messages()
        .values()
        .find(|m| m.mimi_id == mine.mimi_id)
        .cloned();
    (mine, theirs)
}

/// Lets connections through again once alice's store has said the
/// provider cannot be reached, and waits until a sync of hers has
/// reached it: the notice that it is reachable again (bead
/// mimid-7n7n.20), which follows a sync that succeeded. That sync need
/// not have sent what the agent's outbox kept: when connections are let
/// through between its send and its fetch, the send fails and holds the
/// room back (decision mimid-1wgh.349), the fetch succeeds, and a later
/// sync sends it (bead mimid-hehk.310). A test that needs the outbox
/// sent waits for that itself ([`until_round`]).
async fn provider_back(server: &Server, alice: &Running) {
    until_store("the unreachable notice", &alice.store, |s| {
        notices(s, UNREACHABLE) > 0
    })
    .await;
    server.push.refuse(false);
    alice.store.sync_wanted().notify_one();
    until_store("the reachable notice", &alice.store, |s| {
        notices(s, REACHABLE) > 0
    })
    .await;
}

/// Waits until `ready` holds of `store`, looked at now and again after
/// each round of its runner's sync loop (`Store::sync_rounds`), one each
/// sync interval or sooner when woken.
///
/// For a condition the change feed may not announce: the sync that reads
/// the hub's answer to a queued edit drops the queued change and records
/// nothing, the edit being recorded already, so [`until_store`] could
/// wait for good (bead mimid-hehk.310). Each look is after a round has
/// finished, so a condition that holds once a sync has applied what it
/// read is never seen half-applied.
async fn until_round(what: &str, store: &Store, ready: impl Fn(&Store) -> bool) {
    let mut rounds = store.sync_rounds();
    let mut woken = 0u64;
    while !ready(store) {
        if woken.is_multiple_of(32) {
            eprintln!("waiting for {what}: {woken} sync rounds so far");
        }
        woken += 1;
        rounds
            .changed()
            .await
            .unwrap_or_else(|_| panic!("the runner stopped before {what}"));
    }
}

/// Regression test for bead mimid-7n7n.26 at the store: an edit, a
/// reaction, the take-back of a reaction and a retraction made while the
/// provider is cut are not errors and are applied to alice's records at
/// once; once the provider is back, each reaches bob once. Once is
/// checked by the records' versions (one revision, one alias) and
/// reactions, after a later message has reached bob, since the hub
/// delivers in order. The later message is sent once alice's queued
/// changes have been taken, so the hub has them before it: the sync that
/// tells her the provider is back may not have sent them (bead
/// mimid-hehk.310; [`provider_back`]). Sent before, it would wait in her
/// outbox behind them (bead mimid-hehk.314), but her queue could still
/// hold a change whose answer her store has not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edits_reactions_and_retractions_with_the_provider_down_are_applied_once() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let Pair {
        alice, bob, chat_a, ..
    } = pair(&server, dir.path(), false).await;
    let options = SendOptions::new();
    let mut keys = Vec::new();
    for text in ["to edit", "to react to", "to retract"] {
        let key = alice.store.new_key();
        alice
            .store
            .send_message(key.clone(), &chat_a, text, &[], &options)
            .await
            .unwrap();
        keys.push(key);
    }
    let liked = alice.store.new_key();
    alice
        .store
        .react(liked.clone(), &keys[0], None, "👍")
        .await
        .unwrap();
    until_store("bob to have the reaction", &bob.store, |s| {
        records(s, "to edit")
            .first()
            .is_some_and(|m| m.reactions.len() == 1)
            && !records(s, "to react to").is_empty()
            && !records(s, "to retract").is_empty()
    })
    .await;

    provider_down(&server).await;
    alice
        .store
        .edit(&keys[0], "edited", BodyType::Plain)
        .await
        .expect("a queued edit is not an error");
    alice
        .store
        .unreact(&keys[0], &liked)
        .await
        .expect("a queued take-back of a reaction is not an error");
    alice
        .store
        .react(alice.store.new_key(), &keys[1], None, "🎉")
        .await
        .expect("a queued reaction is not an error");
    alice
        .store
        .retract(&keys[2])
        .await
        .expect("a queued retraction is not an error");
    // Applied to alice's records at once.
    {
        let state = alice.store.state();
        assert_eq!(state.messages()[&keys[0]].body, "edited");
        assert!(state.messages()[&keys[0]].reactions.is_empty());
        assert_eq!(state.messages()[&keys[1]].reactions.len(), 1);
        assert!(
            state.messages()[&keys[2]]
                .deleted
                .is_some_and(|d| d.for_all)
        );
    }

    provider_back(&server, &alice).await;
    // Nothing is kept for a change the hub took (bead mimid-7n7n.30).
    until_round("the queued changes taken", &alice.store, |s| {
        s.state().queued_changes.is_empty()
    })
    .await;
    let after = "sent once the provider is back";
    alice
        .store
        .send_message(alice.store.new_key(), &chat_a, after, &[], &options)
        .await
        .unwrap();
    until_store("bob to receive the later message", &bob.store, |s| {
        !records(s, after).is_empty()
    })
    .await;
    // Bob's later message does not order alice's reading of the hub's
    // answers. Wait on her store's rounds, not on his receipt, for the
    // queued change to be gone (bead mimid-m9zy).
    until_round("the queued changes removed", &alice.store, |s| {
        s.state().queued_changes.is_empty()
    })
    .await;
    let (mine, theirs) = both_of(&alice, &bob, &keys[0]);
    let theirs = theirs.expect("bob has the edited message");
    for record in [&mine, &theirs] {
        assert_eq!(record.body, "edited", "{record:#?}");
        assert_eq!(record.edit_history.len(), 1, "{record:#?}");
        assert_eq!(record.aliases.len(), 1, "{record:#?}");
        assert!(record.reactions.is_empty(), "{record:#?}");
    }
    let (mine, theirs) = both_of(&alice, &bob, &keys[1]);
    let theirs = theirs.expect("bob has the message reacted to");
    for record in [&mine, &theirs] {
        assert_eq!(record.reactions.len(), 1, "{record:#?}");
        assert_eq!(record.reactions[0].reaction, "🎉");
        assert_eq!(record.reactions[0].sender, ALICE);
    }
    let (mine, theirs) = both_of(&alice, &bob, &keys[2]);
    let theirs = theirs.expect("bob has the retracted message");
    for record in [&mine, &theirs] {
        assert!(record.deleted.is_some_and(|d| d.for_all), "{record:#?}");
        assert_eq!(record.aliases.len(), 1, "{record:#?}");
    }

    alice.stop().await;
    bob.stop().await;
}

/// Bead mimid-hehk.26: a retraction queued while the provider is out of
/// reach is the agent outbox's to send, not the store's queued change.
/// Deleting the message here drops the queued change and the content it
/// kept, but the outbox still sends the retraction, and no undo is made
/// for the message that is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_retraction_of_a_deleted_message_is_still_sent() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let Pair {
        alice, bob, chat_a, ..
    } = pair(&server, dir.path(), false).await;
    let key = alice.store.new_key();
    alice
        .store
        .send_message(
            key.clone(),
            &chat_a,
            "deleted, then retracted",
            &[],
            &SendOptions::new(),
        )
        .await
        .unwrap();
    until_store("bob to have the message", &bob.store, |s| {
        !records(s, "deleted, then retracted").is_empty()
    })
    .await;
    let mimi_id = alice.store.state().messages()[&key].mimi_id;

    provider_down(&server).await;
    let (_, outcome) = alice
        .store
        .retract(&key)
        .await
        .expect("a queued retraction is not an error");
    assert_eq!(outcome, Outcome::Queued);
    assert_eq!(alice.store.state().queued_changes.len(), 1);

    assert!(alice.store.delete_message(&key).is_some());
    alice.store.save().await.unwrap();
    assert!(alice.store.state().queued_changes.is_empty());

    provider_back(&server, &alice).await;
    until_store("bob to see the retraction", &bob.store, |s| {
        s.state()
            .messages()
            .values()
            .any(|m| m.mimi_id == mimi_id && m.deleted.is_some())
    })
    .await;
    assert!(!alice.store.state().messages().contains_key(&key));
    assert_eq!(notices(&alice.store, REFUSED), 0);

    alice.stop().await;
    bob.stop().await;
}

/// Bead mimid-hehk.26: a retraction the hub refuses after its message
/// was deleted here restores nothing and stores no notice: the queued
/// change that could have been undone went with the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_retraction_of_a_deleted_message_is_not_undone() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (chat_b, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE]).await;
    let key = alice.store.new_key();
    alice
        .store
        .send_message(
            key.clone(),
            &chat_a,
            "gone before the refusal",
            &[],
            &SendOptions::new(),
        )
        .await
        .unwrap();
    until_store("bob to have the message", &bob.store, |s| {
        !records(s, "gone before the refusal").is_empty()
    })
    .await;

    provider_down(&a).await;
    let (_, outcome) = alice
        .store
        .retract(&key)
        .await
        .expect("a queued retraction is not an error");
    assert_eq!(outcome, Outcome::Queued);
    assert!(alice.store.delete_message(&key).is_some());
    alice.store.save().await.unwrap();
    assert!(alice.store.state().queued_changes.is_empty());

    let sent = alice.store.provider().requests(mimid_live::OpKind::Send);
    refuse_on_resend(&a, &alice, &bob, &chat_b).await;
    until_round("the queued retraction sent again", &alice.store, |s| {
        s.provider().requests(mimid_live::OpKind::Send) > sent
    })
    .await;
    let after = "bob's message after the refusal";
    bob.store
        .send_message(
            bob.store.new_key(),
            &chat_b,
            after,
            &[],
            &SendOptions::new(),
        )
        .await
        .unwrap();
    until_store("alice to read bob's later message", &alice.store, |s| {
        !records(s, after).is_empty()
    })
    .await;

    assert!(!alice.store.state().messages().contains_key(&key));
    assert_eq!(
        notices(&alice.store, REFUSED),
        0,
        "no undo of a message deleted here"
    );

    alice.stop().await;
    bob.stop().await;
}

/// `Event::Unsent` end to end (beads mimid-7n7n.19, mimid-7n7n.26): a
/// message alice's agent queued while her provider was cut, which the
/// hub refuses when the agent sends it again, ends `Failed` under the
/// key it was queued under, and never reaches bob. The hub is bob's
/// (b.example), so his Commit moves the room on while alice's provider
/// is cut; her message, of the epoch before, is then `epochTooOld`
/// (protocol-07 §5.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_message_the_hub_refuses_when_sent_again_is_failed() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let bc = bob.client().await;
    let alice_contact = bc.create("ChatContact", json!({"identity": ALICE})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_b = bc
        .create(
            "Chat",
            json!({"kind": "group", "name": "refused", "memberIds": [alice_contact]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let uri = bob.store.state().rooms()[&chat_b].uri.clone();
    let room_of = |s: &Store| {
        s.state()
            .rooms()
            .values()
            .find(|r| r.uri == uri)
            .map(|r| r.key.clone())
    };
    until_store("alice in the room", &alice.store, |s| room_of(s).is_some()).await;
    let chat_a = room_of(&alice.store).unwrap();

    provider_down(&a).await;
    let text = "queued, then refused";
    let key = alice.store.new_key();
    let sent = alice
        .store
        .send_message(key.clone(), &chat_a, text, &[], &SendOptions::new())
        .await
        .expect("a queued send is not an error");
    assert_eq!(sent.delivery, Delivery::Pending);
    // bob's Commit, at his hub, which alice's provider being cut does not
    // stop.
    bob.store
        .set_subject(&chat_b, "moved on")
        .await
        .expect("bob's subject change");

    a.push.refuse(false);
    alice.store.sync_wanted().notify_one();
    until_store("the queued message failed", &alice.store, |s| {
        s.state()
            .messages()
            .get(&key)
            .is_some_and(|m| m.delivery == Delivery::Failed)
    })
    .await;
    assert_eq!(records(&alice.store, text).len(), 1);

    // A later message reaches bob; the refused one never did.
    let after = "sent after the refusal";
    alice
        .store
        .send_message(
            alice.store.new_key(),
            &chat_a,
            after,
            &[],
            &SendOptions::new(),
        )
        .await
        .unwrap();
    assert_eq!(bob_counts(&bob, after, &[text]).await, [0]);

    alice.stop().await;
    bob.stop().await;
}

/// The role bob holds in the record of room `chat` in `store`.
fn bob_role(store: &Store, chat: &str) -> Option<u32> {
    store.state().rooms()[chat]
        .participants
        .iter()
        .find(|p| p.user == BOB)
        .and_then(|p| p.role)
}

/// Regression test for bead mimid-7n7n.26 over JMAP: a role change made
/// while the provider is cut is answered as made, not as a failure; once
/// the provider is back bob holds the new role, by one Commit: the
/// group's epoch at both has moved by one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_with_the_provider_down_is_made_once() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let Pair {
        alice,
        bob,
        a,
        chat_a,
        chat_b,
    } = pair(&server, dir.path(), false).await;
    let bob_contact = a
        .get("ChatContact", None)
        .await
        .into_iter()
        .find(|c| c["identity"] == json!(BOB))
        .expect("bob's ChatContact")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let uri = alice.store.state().rooms()[&chat_a].uri.clone();
    let epoch = alice.store.agent().lock().await.epoch(&uri).unwrap();
    let before = bob_role(&alice.store, &chat_a);
    assert_eq!(bob_role(&bob.store, &chat_b), before);

    provider_down(&server).await;
    let answer = a
        .call(
            "Chat/set",
            json!({"update": {&chat_a: {"updateMemberRoles": [{"id": bob_contact, "role": "admin"}]}}}),
        )
        .await;
    assert!(answer["updated"].get(&chat_a).is_some(), "{answer}");

    provider_back(&server, &alice).await;
    until_store("bob's new role, at bob", &bob.store, |s| {
        bob_role(s, &chat_b).is_some_and(|role| Some(role) != before)
    })
    .await;
    until_store("bob's new role, at alice", &alice.store, |s| {
        bob_role(s, &chat_a) == bob_role(&bob.store, &chat_b)
    })
    .await;
    assert_eq!(
        alice.store.agent().lock().await.epoch(&uri).unwrap(),
        epoch + 1
    );
    assert_eq!(
        bob.store.agent().lock().await.epoch(&uri).unwrap(),
        epoch + 1
    );

    alice.stop().await;
    bob.stop().await;
}

/// Regression test for bead mimid-7n7n.26 over IRC: a reaction and a
/// REDACT sent while the provider is cut get no FAIL and no NOTICE that
/// they were not sent, but a NOTICE each that it is queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn irc_reactions_and_redactions_with_the_provider_down_are_queued() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let Pair { alice, bob, .. } = pair(&server, dir.path(), true).await;
    let caps = [
        "message-tags",
        "server-time",
        "echo-message",
        "draft/message-redaction",
    ];
    let (mut irc, _) =
        Irc::register(alice.irc.unwrap(), alice.token().trim(), "someone", &caps).await;
    let channel = irc.until_command("JOIN").await.params[0].clone();
    let text = "to react to and redact";
    irc.send(&format!("PRIVMSG {channel} :{text}")).await;
    let echo = irc
        .until("the echo", |m| m.command == "PRIVMSG" && m.text() == text)
        .await;
    let msgid = echo.tags["msgid"].clone();

    provider_down(&server).await;
    irc.send(&format!(
        "@+draft/react=👍;+draft/reply={msgid} TAGMSG {channel}"
    ))
    .await;
    irc.send(&format!("REDACT {channel} {msgid}")).await;
    let answers = irc.sync().await;
    assert!(!answers.iter().any(|m| m.command == "FAIL"), "{answers:#?}");
    assert!(
        !answers
            .iter()
            .any(|m| m.command == "NOTICE" && m.text().contains("not sent")),
        "{answers:#?}"
    );
    // Not the agent's notice that the provider cannot be reached, which
    // says that messages will be queued and may come in between.
    for what in ["your reaction", "your deletion"] {
        assert_eq!(
            answers
                .iter()
                .filter(|m| m.command == "NOTICE"
                    && m.text().contains(what)
                    && m.text().contains("queued"))
                .count(),
            1,
            "{what}: {answers:#?}"
        );
    }

    alice.stop().await;
    bob.stop().await;
}

/// The words of the store's notice that a queued change was refused (bead
/// mimid-7n7n.30).
const REFUSED: &str = "was refused by the room and was not delivered";

/// A room bob hosts at his hub (b.example) with `invite`, which alice's
/// daemon has joined: bob's store's key for it and alice's.
async fn room_at_bobs_hub(alice: &Running, bob: &Running, invite: &[&str]) -> (String, String) {
    let invite: Vec<String> = invite.iter().map(|u| (*u).to_owned()).collect();
    let room = bob
        .store
        .create_room(bob.store.new_key(), "refused", &invite)
        .await
        .expect("bob's room");
    let uri = room.uri.clone();
    let room_of = |s: &Store| {
        s.state()
            .rooms()
            .values()
            .find(|r| r.uri == uri)
            .map(|r| r.key.clone())
    };
    until_store("alice in the room", &alice.store, |s| room_of(s).is_some()).await;
    let chat_a = room_of(&alice.store).unwrap();
    (room.key, chat_a)
}

/// Lets alice's provider take connections again after bob's Commit has
/// moved his room on, so everything alice's agent queued meanwhile is
/// `epochTooOld` when sent again (protocol-07 §5.4).
async fn refuse_on_resend(a: &Server, alice: &Running, bob: &Running, chat_b: &str) {
    bob.store
        .set_subject(chat_b, "moved on")
        .await
        .expect("bob's subject change");
    a.push.refuse(false);
    alice.store.sync_wanted().notify_one();
}

/// Regression test for bead mimid-7n7n.30: an edit, the take-back of a
/// reaction, a reaction and a retraction that alice's agent queued while
/// her provider was cut, each refused by bob's hub when the agent sends
/// it again (`epochTooOld`), are undone on alice's records, each with a
/// notice that says so, and never reach bob. Never is checked after a
/// later message has reached him, since the hub delivers in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_edits_reactions_and_retractions_the_hub_refuses_are_undone() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (chat_b, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE]).await;
    let options = SendOptions::new();
    let mut keys = Vec::new();
    for text in ["to edit", "to react to", "to retract"] {
        let key = alice.store.new_key();
        alice
            .store
            .send_message(key.clone(), &chat_a, text, &[], &options)
            .await
            .unwrap();
        keys.push(key);
    }
    let liked = alice.store.new_key();
    alice
        .store
        .react(liked.clone(), &keys[0], None, "👍")
        .await
        .unwrap();
    until_store("bob to have the reaction", &bob.store, |s| {
        records(s, "to edit")
            .first()
            .is_some_and(|m| m.reactions.len() == 1)
            && !records(s, "to react to").is_empty()
            && !records(s, "to retract").is_empty()
    })
    .await;
    let liked_before = alice.store.state().messages()[&keys[0]].reactions.clone();

    provider_down(&a).await;
    alice
        .store
        .edit(&keys[0], "edited, then refused", BodyType::Plain)
        .await
        .expect("a queued edit is not an error");
    alice
        .store
        .unreact(&keys[0], &liked)
        .await
        .expect("a queued take-back of a reaction is not an error");
    alice
        .store
        .react(alice.store.new_key(), &keys[1], None, "🎉")
        .await
        .expect("a queued reaction is not an error");
    alice
        .store
        .retract(&keys[2])
        .await
        .expect("a queued retraction is not an error");

    refuse_on_resend(&a, &alice, &bob, &chat_b).await;
    until_store("the four refusals told", &alice.store, |s| {
        notices(s, REFUSED) == 4
    })
    .await;
    {
        let state = alice.store.state();
        let edited = &state.messages()[&keys[0]];
        assert_eq!(edited.body, "to edit", "{edited:#?}");
        assert!(edited.edit_history.is_empty(), "{edited:#?}");
        assert_eq!(edited.edited_at, None, "{edited:#?}");
        assert!(edited.aliases.is_empty(), "{edited:#?}");
        assert_eq!(edited.reactions, liked_before, "{edited:#?}");
        let reacted = &state.messages()[&keys[1]];
        assert!(reacted.reactions.is_empty(), "{reacted:#?}");
        let retracted = &state.messages()[&keys[2]];
        assert_eq!(retracted.body, "to retract", "{retracted:#?}");
        assert_eq!(retracted.deleted, None, "{retracted:#?}");
        assert!(retracted.aliases.is_empty(), "{retracted:#?}");
    }
    for what in [
        "your edit of",
        "taking back your reaction",
        "your reaction",
        "your retraction of",
    ] {
        assert!(
            alice
                .store
                .state()
                .messages()
                .values()
                .any(|m| m.sender == Sender::Agent
                    && m.body.contains(REFUSED)
                    && m.body.contains(what)),
            "no notice of {what}"
        );
    }

    // A later message reaches bob; none of the refused changes did.
    let after = "sent after the refusals";
    alice
        .store
        .send_message(alice.store.new_key(), &chat_a, after, &[], &options)
        .await
        .unwrap();
    until_store("bob to receive the later message", &bob.store, |s| {
        !records(s, after).is_empty()
    })
    .await;
    // Nothing is kept for a change the hub has answered.
    assert!(alice.store.state().queued_changes.is_empty());
    for key in &keys {
        let (mine, theirs) = both_of(&alice, &bob, key);
        let theirs = theirs.expect("bob has the message");
        assert_eq!(mine.body, theirs.body, "{mine:#?} {theirs:#?}");
        assert_eq!(mine.deleted, None, "{mine:#?}");
        assert_eq!(theirs.deleted, None, "{theirs:#?}");
        assert!(theirs.aliases.is_empty(), "{theirs:#?}");
        assert_eq!(
            mine.reactions.len(),
            theirs.reactions.len(),
            "{mine:#?} {theirs:#?}"
        );
    }

    alice.stop().await;
    bob.stop().await;
}

/// Regression test for bead mimid-oxwl: alice takes back her reaction
/// while her provider is cut, before her agent's sync has read the hub's
/// copy of the reaction itself, and the hub refuses the take-back when
/// the agent sends it again. Undoing the take-back leaves the one
/// reaction she made, under her key, as before, not that one and a copy
/// under the key a sync derives.
///
/// The copy is the agent's `Event::Sent` for the reaction, which the
/// first sync after it reads; in a loaded run that sync can come after
/// the take-back by itself. Here her syncs are held from before the
/// reaction until after the take-back, so it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_take_back_of_a_reaction_read_back_late_leaves_one_reaction() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (chat_b, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE]).await;
    let key = alice.store.new_key();
    alice
        .store
        .send_message(key.clone(), &chat_a, "to like", &[], &SendOptions::new())
        .await
        .unwrap();
    let held = alice.store.hold_syncs().await;
    let liked = alice.store.new_key();
    alice
        .store
        .react(liked.clone(), &key, None, "👍")
        .await
        .unwrap();
    until_store("bob to have the reaction", &bob.store, |s| {
        records(s, "to like")
            .first()
            .is_some_and(|m| m.reactions.len() == 1)
    })
    .await;
    let liked_before = alice.store.state().messages()[&key].reactions.clone();
    assert_eq!(liked_before.len(), 1, "{liked_before:#?}");
    assert_eq!(liked_before[0].key, liked, "{liked_before:#?}");

    provider_lost(&a, &alice).await;
    let (_, outcome) = alice
        .store
        .unreact(&key, &liked)
        .await
        .expect("a queued take-back of a reaction is not an error");
    assert_eq!(outcome, Outcome::Queued);
    drop(held);

    refuse_on_resend(&a, &alice, &bob, &chat_b).await;
    until_store("the refusal told", &alice.store, |s| {
        notices(s, REFUSED) == 1
    })
    .await;
    let liked_after = alice.store.state().messages()[&key].reactions.clone();
    assert_eq!(liked_after, liked_before);
    assert!(alice.store.state().queued_changes.is_empty());

    alice.stop().await;
    bob.stop().await;
}

/// Cuts every connection to `server` and refuses new ones, and waits
/// until `alice`'s agent's stream has seen its connection lost. No sync
/// of hers runs for it, as one is what reconnects, so a sync she holds
/// off stays held off.
async fn provider_lost(server: &Server, alice: &Running) {
    let provider = alice.store.provider();
    let from = provider.reconnections(0).await.len();
    server.push.refuse(true);
    server.push.cut();
    let mut count = from + 1;
    loop {
        let steps = provider.reconnections(count).await;
        if steps[from..]
            .iter()
            .any(|step| matches!(step, Reconnection::Lost { .. }))
        {
            break;
        }
        count = steps.len() + 1;
    }
}

/// The texts of the messages [`changes_read_back_late`] makes, in the
/// order of its keys.
const LATE: [&str; 4] = [
    "late, to edit",
    "late, to retract",
    "late, to react to",
    "late, liked, to retract",
];

/// The order of bead mimid-fl60, for each queued change of a message
/// that has an undo: alice's syncs are held while she sends the four
/// messages of [`LATE`] and likes the last (all accepted, and read by
/// bob), and stay held, so no sync of hers reads the agent's
/// `Event::Sent` for any of them, while the provider is cut and she
/// edits the first, retracts the second, reacts to the third and
/// retracts the fourth, all queued. Then her syncs are let go. Returns
/// the messages' keys and the reactions the fourth held before its
/// retraction.
async fn changes_read_back_late(
    a: &Server,
    alice: &Running,
    bob: &Running,
    chat_a: &str,
) -> (Vec<String>, Vec<mimid_agent_store::record::Reaction>) {
    let held = alice.store.hold_syncs().await;
    let options = SendOptions::new();
    let mut keys = Vec::new();
    for text in LATE {
        let key = alice.store.new_key();
        alice
            .store
            .send_message(key.clone(), chat_a, text, &[], &options)
            .await
            .unwrap();
        keys.push(key);
    }
    alice
        .store
        .react(alice.store.new_key(), &keys[3], None, "👍")
        .await
        .unwrap();
    until_store(
        "bob to have the messages and the reaction",
        &bob.store,
        |s| {
            LATE[..3].iter().all(|t| !records(s, t).is_empty())
                && records(s, LATE[3])
                    .first()
                    .is_some_and(|m| m.reactions.len() == 1)
        },
    )
    .await;
    let liked_before = alice.store.state().messages()[&keys[3]].reactions.clone();
    assert_eq!(liked_before.len(), 1, "{liked_before:#?}");

    provider_lost(a, alice).await;
    let queued = [
        alice
            .store
            .edit(&keys[0], "late, edited", BodyType::Plain)
            .await
            .expect("a queued edit is not an error")
            .1,
        alice
            .store
            .retract(&keys[1])
            .await
            .expect("a queued retraction is not an error")
            .1,
        alice
            .store
            .react(alice.store.new_key(), &keys[2], None, "🎉")
            .await
            .expect("a queued reaction is not an error")
            .1,
        alice
            .store
            .retract(&keys[3])
            .await
            .expect("a queued retraction is not an error")
            .1,
    ];
    assert_eq!(
        queued,
        [
            Outcome::Queued,
            Outcome::Queued,
            Outcome::Queued,
            Outcome::Queued
        ]
    );
    drop(held);
    (keys, liked_before)
}

/// Regression test for bead mimid-fl60: the order of
/// [`changes_read_back_late`], each change refused by bob's hub when the
/// agent sends it again. Each undo leaves one record of its message as
/// it was before the change, with the reactions it had, and no copy the
/// late `Event::Sent` added.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_changes_refused_after_a_late_read_back_are_undone_once() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (chat_b, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE]).await;
    let (keys, liked_before) = changes_read_back_late(&a, &alice, &bob, &chat_a).await;

    refuse_on_resend(&a, &alice, &bob, &chat_b).await;
    until_store("the four refusals told", &alice.store, |s| {
        notices(s, REFUSED) == 4
    })
    .await;
    for (key, text) in keys.iter().zip(LATE) {
        let all = records(&alice.store, text);
        assert_eq!(all.len(), 1, "{all:#?}");
        let record = &all[0];
        assert_eq!(&record.key, key, "{record:#?}");
        assert_eq!(record.deleted, None, "{record:#?}");
        assert!(record.aliases.is_empty(), "{record:#?}");
        assert!(record.edit_history.is_empty(), "{record:#?}");
        assert_eq!(record.edited_at, None, "{record:#?}");
    }
    {
        let state = alice.store.state();
        assert!(state.messages()[&keys[2]].reactions.is_empty());
        assert_eq!(state.messages()[&keys[3]].reactions, liked_before);
        assert!(state.queued_changes.is_empty());
    }

    alice.stop().await;
    bob.stop().await;
}

/// Bead mimid-fl60: the order of [`changes_read_back_late`], each change
/// taken by the hub. alice's records end as bob's: the late
/// `Event::Sent` of a message or of its reaction brings back nothing a
/// change took, so the retracted message that held a reaction holds
/// none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_changes_taken_after_a_late_read_back_are_applied_once() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (_, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE]).await;
    let (keys, _) = changes_read_back_late(&a, &alice, &bob, &chat_a).await;

    a.push.refuse(false);
    alice.store.sync_wanted().notify_one();
    until_store("the queued changes answered", &alice.store, |s| {
        s.state().queued_changes.is_empty()
    })
    .await;
    let after = "sent after the late read-back";
    alice
        .store
        .send_message(
            alice.store.new_key(),
            &chat_a,
            after,
            &[],
            &SendOptions::new(),
        )
        .await
        .unwrap();
    until_store("bob to receive the later message", &bob.store, |s| {
        !records(s, after).is_empty()
    })
    .await;
    for key in &keys {
        let (mine, theirs) = both_of(&alice, &bob, key);
        let theirs = theirs.expect("bob has the message");
        assert_eq!(mine.body, theirs.body, "{mine:#?} {theirs:#?}");
        assert_eq!(
            mine.deleted.is_some(),
            theirs.deleted.is_some(),
            "{mine:#?} {theirs:#?}"
        );
        assert_eq!(mine.aliases, theirs.aliases, "{mine:#?} {theirs:#?}");
        assert_eq!(
            mine.edit_history.len(),
            theirs.edit_history.len(),
            "{mine:#?} {theirs:#?}"
        );
        assert_eq!(
            mine.reactions.len(),
            theirs.reactions.len(),
            "{mine:#?} {theirs:#?}"
        );
    }
    for text in ["late, edited", LATE[2]] {
        let all = records(&alice.store, text);
        assert_eq!(all.len(), 1, "{all:#?}");
    }
    {
        let state = alice.store.state();
        assert_eq!(state.messages()[&keys[2]].reactions.len(), 1);
        assert!(state.messages()[&keys[3]].reactions.is_empty());
    }

    alice.stop().await;
    bob.stop().await;
}

/// The text of the message bob likes while alice retracts it
/// ([`liked_while_retracted`]).
const LIKED: &str = "liked by bob while alice retracts it";

/// The MIMI message IDs of the reactions of `message`, sorted: what two
/// stores agree on, whose keys differ (each keeps its own reaction under
/// the key the user gave it).
fn reaction_ids(message: &Message) -> Vec<[u8; 32]> {
    let mut ids: Vec<[u8; 32]> = message.reactions.iter().map(|r| r.mimi_id.0).collect();
    ids.sort_unstable();
    ids
}

/// alice sends [`LIKED`] and bob has it. With `queued`, alice's provider
/// is cut and her retraction of it is queued; without, her syncs are
/// held and her retraction is accepted at once. Before the retraction
/// bob likes the message, and his hub accepts the reaction first: in hub
/// order his reaction comes before her retraction, and alice's agent
/// reads it after the hub's answer to the retraction. Returns alice's
/// key for the message, and the guard holding her syncs.
async fn liked_while_retracted<'a>(
    a: &Server,
    alice: &'a Running,
    bob: &Running,
    chat_a: &str,
    queued: bool,
) -> (String, Option<tokio::sync::MutexGuard<'a, ()>>) {
    let key = alice.store.new_key();
    alice
        .store
        .send_message(key.clone(), chat_a, LIKED, &[], &SendOptions::new())
        .await
        .unwrap();
    until_store("bob to have the message", &bob.store, |s| {
        !records(s, LIKED).is_empty()
    })
    .await;
    let held = if queued {
        provider_lost(a, alice).await;
        None
    } else {
        Some(alice.store.hold_syncs().await)
    };
    let theirs = both_of(alice, bob, &key).1.expect("bob has the message");
    bob.store
        .react(bob.store.new_key(), &theirs.key, None, "👍")
        .await
        .expect("bob's reaction");
    let (_, outcome) = alice.store.retract(&key).await.expect("the retraction");
    let expected = if queued {
        Outcome::Queued
    } else {
        Outcome::Accepted
    };
    assert_eq!(outcome, expected);
    (key, held)
}

/// Waits until bob's later message has reached alice, so she has read
/// his reaction before it (the hub delivers in order), and until bob's
/// record of alice's message `key` is retracted or not as `retracted`
/// says the hub's answer to her retraction left it, and until her
/// agent has read that answer; then requires
/// alice's record to be bob's: retracted or not at the same time, with
/// the same text and the same reactions.
async fn alice_ends_as_bob(
    alice: &Running,
    bob: &Running,
    chat_b: &str,
    key: &str,
    retracted: bool,
) {
    let after = "sent by bob after his reaction";
    bob.store
        .send_message(bob.store.new_key(), chat_b, after, &[], &SendOptions::new())
        .await
        .unwrap();
    until_store("alice to receive bob's later message", &alice.store, |s| {
        !records(s, after).is_empty()
    })
    .await;
    let mimi_id = alice.store.state().messages()[key].mimi_id;
    until_store("bob's record as the hub left it", &bob.store, |s| {
        s.state()
            .messages()
            .values()
            .any(|m| m.mimi_id == mimi_id && m.deleted.is_some() == retracted)
    })
    .await;
    // The sync that reads the hub's answer to her retraction may come
    // after both (bead mimid-hehk.310).
    until_round("alice's queued retraction answered", &alice.store, |s| {
        s.state().queued_changes.is_empty()
    })
    .await;
    let (mine, theirs) = both_of(alice, bob, key);
    let theirs = theirs.expect("bob has the message");
    assert_eq!(mine.deleted, theirs.deleted, "{mine:#?} {theirs:#?}");
    assert_eq!(mine.body, theirs.body, "{mine:#?} {theirs:#?}");
    assert_eq!(
        reaction_ids(&mine),
        reaction_ids(&theirs),
        "{mine:#?} {theirs:#?}"
    );
}

/// Regression test for bead mimid-mvq7: bob likes alice's message while
/// her retraction of it is queued, and the hub takes the retraction
/// after his reaction. bob, who reads the two in hub order, keeps no
/// reaction on the retracted message (a retracted message holds none;
/// decisions mimid-1wgh.65, mimid-1wgh.347), and has it retracted at the
/// hub's time. alice's agent reads the hub's answer to her retraction
/// first and bob's reaction after it; her record ends as his.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_reaction_before_a_queued_retraction_the_hub_takes_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (chat_b, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE]).await;
    let (key, _) = liked_while_retracted(&a, &alice, &bob, &chat_a, true).await;

    a.push.refuse(false);
    alice.store.sync_wanted().notify_one();
    alice_ends_as_bob(&alice, &bob, &chat_b, &key, true).await;
    assert!(alice.store.state().messages()[&key].reactions.is_empty());

    alice.stop().await;
    bob.stop().await;
}

/// Bead mimid-mvq7: as
/// [`a_peers_reaction_before_a_queued_retraction_the_hub_takes_is_dropped`],
/// with the retraction refused by bob's hub when the agent sends it
/// again. alice's agent reads the refusal, then bob's reaction while her
/// record is still retracted, then undoes the retraction. Her record
/// ends as bob's: the message, with his reaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_reaction_before_a_queued_retraction_the_hub_refuses_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (chat_b, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE]).await;
    let (key, _) = liked_while_retracted(&a, &alice, &bob, &chat_a, true).await;

    refuse_on_resend(&a, &alice, &bob, &chat_b).await;
    until_store("the refusal told", &alice.store, |s| {
        notices(s, REFUSED) == 1
    })
    .await;
    alice_ends_as_bob(&alice, &bob, &chat_b, &key, false).await;
    let record = alice.store.state().messages()[&key].clone();
    assert_eq!(record.body, LIKED, "{record:#?}");
    assert_eq!(record.reactions.len(), 1, "{record:#?}");
    assert_eq!(record.reactions[0].sender, BOB_B, "{record:#?}");

    alice.stop().await;
    bob.stop().await;
}

/// Regression test for bead mimid-mvq7, with nothing queued: bob's hub
/// accepts his reaction, then alice's retraction, which her agent sends
/// at once while her syncs are held, so the sync that reads bob's
/// reaction comes after her record is retracted. Her record ends as
/// bob's, with no reaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_reaction_read_after_an_accepted_retraction_it_preceded_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (chat_b, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE]).await;
    let (key, held) = liked_while_retracted(&a, &alice, &bob, &chat_a, false).await;
    drop(held);

    alice_ends_as_bob(&alice, &bob, &chat_b, &key, true).await;
    assert!(alice.store.state().messages()[&key].reactions.is_empty());

    alice.stop().await;
    bob.stop().await;
}

/// Regression test for bead mimid-yp75 (decision mimid-1wgh.347: a
/// retracted message holds no reactions): bob's hub accepts alice's
/// retraction of her message, then bob's reaction to it, which his agent
/// sends from his record while his syncs are held, so he has not read
/// the retraction. In hub order the reaction comes after the
/// retraction. carol and alice read it after the retraction, bob his
/// reaction's own answer before it; once each has read bob's later
/// message, every record of the message is retracted, at the same time,
/// with no reaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reaction_the_hub_accepts_after_a_retraction_is_dropped_on_every_device() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE, CAROL], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let carol = Running::start(&config(&a, CAROL, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (chat_b, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE, CAROL]).await;
    // carol's joining moves the room on; alice's message waits for it.
    until_store("alice to see carol join", &alice.store, |s| {
        s.state().rooms()[&chat_a]
            .participants
            .iter()
            .any(|p| p.user == CAROL)
    })
    .await;
    let text = "retracted by alice, then liked by bob";
    let key = alice.store.new_key();
    alice
        .store
        .send_message(key.clone(), &chat_a, text, &[], &SendOptions::new())
        .await
        .unwrap();
    for (who, running) in [("bob", &bob), ("carol", &carol)] {
        until_store(&format!("{who} to have the message"), &running.store, |s| {
            !records(s, text).is_empty()
        })
        .await;
    }

    let held = bob.store.hold_syncs().await;
    let (_, outcome) = alice.store.retract(&key).await.expect("the retraction");
    assert_eq!(outcome, Outcome::Accepted);
    let theirs = both_of(&alice, &bob, &key).1.expect("bob has the message");
    assert_eq!(theirs.deleted, None, "{theirs:#?}");
    let (_, outcome) = bob
        .store
        .react(bob.store.new_key(), &theirs.key, None, "👍")
        .await
        .expect("bob's reaction");
    assert_eq!(outcome, Outcome::Accepted);
    drop(held);
    bob.store.sync_wanted().notify_one();

    let after = "sent by bob after his late reaction";
    bob.store
        .send_message(
            bob.store.new_key(),
            &chat_b,
            after,
            &[],
            &SendOptions::new(),
        )
        .await
        .unwrap();
    for (who, running) in [("alice", &alice), ("carol", &carol)] {
        until_store(
            &format!("{who} to receive bob's later message"),
            &running.store,
            |s| !records(s, after).is_empty(),
        )
        .await;
    }
    let mimi_id = alice.store.state().messages()[&key].mimi_id;
    let record_of = |store: &Store| {
        store
            .state()
            .messages()
            .values()
            .find(|m| m.mimi_id == mimi_id)
            .cloned()
    };
    until_store("bob to read the retraction", &bob.store, |s| {
        record_of(s).is_some_and(|m| m.deleted.is_some())
    })
    .await;
    let mine = record_of(&alice.store).expect("alice's record");
    for (who, running) in [("alice", &alice), ("bob", &bob), ("carol", &carol)] {
        let record = record_of(&running.store).unwrap_or_else(|| panic!("{who}'s record"));
        assert!(record.deleted.is_some(), "{who}: {record:#?}");
        assert_eq!(record.deleted, mine.deleted, "{who}: {record:#?}");
        assert!(record.reactions.is_empty(), "{who}: {record:#?}");
    }

    alice.stop().await;
    carol.stop().await;
    bob.stop().await;
}

/// Bead mimid-yp75 (decision mimid-1wgh.347): bob likes alice's message
/// after her retraction of it is queued, which bob's hub refuses when the
/// agent sends it again. alice's agent reads bob's reaction while the
/// retraction is still queued, or after its undo, and keeps it: her
/// record ends as bob's, the message with his reaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_queued_retraction_restores_a_reaction_made_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (chat_b, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE]).await;
    let key = alice.store.new_key();
    alice
        .store
        .send_message(key.clone(), &chat_a, LIKED, &[], &SendOptions::new())
        .await
        .unwrap();
    until_store("bob to have the message", &bob.store, |s| {
        !records(s, LIKED).is_empty()
    })
    .await;

    provider_lost(&a, &alice).await;
    let (_, outcome) = alice.store.retract(&key).await.expect("the retraction");
    assert_eq!(outcome, Outcome::Queued);
    let theirs = both_of(&alice, &bob, &key).1.expect("bob has the message");
    let (_, outcome) = bob
        .store
        .react(bob.store.new_key(), &theirs.key, None, "👍")
        .await
        .expect("bob's reaction");
    assert_eq!(outcome, Outcome::Accepted);

    refuse_on_resend(&a, &alice, &bob, &chat_b).await;
    until_store("the refusal told", &alice.store, |s| {
        notices(s, REFUSED) == 1
    })
    .await;
    alice_ends_as_bob(&alice, &bob, &chat_b, &key, false).await;
    let record = alice.store.state().messages()[&key].clone();
    assert_eq!(record.body, LIKED, "{record:#?}");
    assert_eq!(record.reactions.len(), 1, "{record:#?}");
    assert_eq!(record.reactions[0].sender, BOB_B, "{record:#?}");

    alice.stop().await;
    bob.stop().await;
}

/// carol, on alice's provider: whom alice bans in bob's room, or who
/// only watches it.
const CAROL: &str = "mimi://a.example/u/carol";

/// The role `user` holds in the record of room `chat` in `store`.
fn role_of(store: &Store, chat: &str, user: &str) -> Option<u32> {
    store.state().rooms()[chat]
        .participants
        .iter()
        .find(|p| p.user == user)
        .and_then(|p| p.role)
}

/// Regression test for bead mimid-7n7n.30: an unban alice's agent queued
/// while her provider was cut, refused by bob's hub when sent again,
/// brings the ban record back as it was, with its key and its reason,
/// not as a ban mirrored from the room without them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_unban_the_hub_refuses_keeps_its_reason() {
    queued_unban_refused(false).await;
}

/// Bead mimid-fl60: as [`a_queued_unban_the_hub_refuses_keeps_its_reason`],
/// with alice's syncs held from before her ban until her unban is
/// queued, so the sync that reads the ban back comes after the unban took
/// its record. One ban record comes back, hers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_unban_refused_after_the_ban_is_read_back_late_keeps_its_reason() {
    queued_unban_refused(true).await;
}

/// The two unban tests above; with `late`, alice's syncs are held from
/// before her ban until her unban is queued.
async fn queued_unban_refused(late: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE, CAROL], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let carol = Running::start(&config(&a, CAROL, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (chat_b, chat_a) = room_at_bobs_hub(&alice, &bob, &[ALICE, CAROL]).await;
    let member = role_of(&alice.store, &chat_a, ALICE);
    let mut admin = mimid_agent_store::action::MemberChanges::new();
    admin
        .roles
        .push((ALICE.to_owned(), mimid_agent_store::action::Role::Admin));
    bob.store
        .change_members(&chat_b, &admin)
        .await
        .expect("alice made an admin");
    until_store("alice an admin", &alice.store, |s| {
        role_of(s, &chat_a, ALICE) != member
    })
    .await;
    let held = if late {
        Some(alice.store.hold_syncs().await)
    } else {
        None
    };
    let (ban, _) = alice
        .store
        .ban(
            alice.store.new_key(),
            &chat_a,
            CAROL,
            Some("spam".to_owned()),
            None,
        )
        .await
        .expect("alice bans carol");
    until_store("bob to see the ban", &bob.store, |s| {
        s.state().bans().values().any(|b| b.user == CAROL)
    })
    .await;

    if late {
        provider_lost(&a, &alice).await;
    } else {
        provider_down(&a).await;
    }
    let (_, outcome) = alice
        .store
        .unban(&ban.key)
        .await
        .expect("a queued unban is not an error")
        .expect("the ban's record");
    assert_eq!(outcome, Outcome::Queued);
    assert!(!alice.store.state().bans().contains_key(&ban.key));
    drop(held);

    refuse_on_resend(&a, &alice, &bob, &chat_b).await;
    until_store("the ban back", &alice.store, |s| {
        let state = s.state();
        state.lifted_bans.is_empty() && state.bans().values().any(|b| b.user == CAROL)
    })
    .await;
    let bans: Vec<_> = alice.store.state().bans().values().cloned().collect();
    assert_eq!(bans.len(), 1, "{bans:#?}");
    assert_eq!(bans[0].key, ban.key, "{bans:#?}");
    assert_eq!(bans[0].reason.as_deref(), Some("spam"), "{bans:#?}");
    assert_eq!(bans[0].banned_by, ALICE, "{bans:#?}");
    assert!(alice.store.state().lifted_bans.is_empty());

    alice.stop().await;
    carol.stop().await;
    bob.stop().await;
}

/// Creates a group Chat named `name` of alice's with bob, over JMAP, and
/// returns its id.
async fn another_chat(a: &Client, name: &str) -> String {
    let bob_contact = a
        .get("ChatContact", None)
        .await
        .into_iter()
        .find(|c| c["identity"] == json!(BOB))
        .expect("bob's ChatContact")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    a.create(
        "Chat",
        json!({"kind": "group", "name": name, "memberIds": [bob_contact]}),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Regression test for bead mimid-7n7n.28 (decision mimid-1wgh.202,
/// Mark's B; step 2, Mark's 1A): with alice in three rooms, one episode
/// of the provider being out of reach is one notice in her store, one
/// NOTICE on IRC from the `*mimid` service addressed to her nick, and one
/// JMAP Message, in the system Chat the Session names and in none of the
/// rooms' Chats.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_provider_is_one_service_notice_and_one_message_in_the_system_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let Pair {
        alice,
        bob,
        a,
        chat_a,
        ..
    } = pair(&server, dir.path(), true).await;
    let two = another_chat(&a, "two").await;
    let three = another_chat(&a, "three").await;
    let latest = "the latest message, in the first chat";
    a.create(
        "Message",
        json!({"chatId": chat_a, "body": latest, "sentAt": SENT_AT}),
    )
    .await;
    until_store("the latest message delivered", &alice.store, |s| {
        records(s, latest)
            .first()
            .is_some_and(|m| m.delivery == Delivery::Delivered)
    })
    .await;
    let (mut irc, burst) =
        Irc::register(alice.irc.unwrap(), alice.token().trim(), "someone", &CAPS).await;
    let nick = burst
        .iter()
        .find(|m| m.command == "001")
        .expect("001")
        .params[0]
        .clone();
    let chats = [chat_a.as_str(), two.as_str(), three.as_str()];

    provider_down(&server).await;
    until_store("the unreachable notice", &alice.store, |s| {
        notices(s, UNREACHABLE) > 0
    })
    .await;
    failed_syncs(&server, &alice, 2).await;
    assert_eq!(notices(&alice.store, UNREACHABLE), 1);
    irc.until("the unreachable notice", |m| {
        m.command == "NOTICE" && m.text().contains(UNREACHABLE)
    })
    .await;
    irc.sync().await;
    let shown: Vec<&Msg> = irc
        .seen
        .iter()
        .filter(|m| m.command == "NOTICE" && m.text().contains(UNREACHABLE))
        .collect();
    assert_eq!(shown.len(), 1, "{shown:#?}");
    assert_eq!(shown[0].params[0], nick, "to the user: {}", shown[0].raw);
    assert!(
        shown[0].source.starts_with("*mimid!mimid@"),
        "from the service: {}",
        shown[0].raw
    );
    let mut per_chat = Vec::new();
    for chat in chats {
        per_chat.push(messages_with_text(&a, chat, UNREACHABLE).await.len());
    }
    assert_eq!(per_chat, [0, 0, 0]);
    let system = system_chat(&alice).await;
    assert_eq!(messages_with_text(&a, &system, UNREACHABLE).await.len(), 1);

    server.push.refuse(false);
    alice.store.sync_wanted().notify_one();
    irc.until("the reachable notice", |m| {
        m.command == "NOTICE" && m.text().contains(REACHABLE)
    })
    .await;
    irc.sync().await;
    assert_eq!(notices(&alice.store, REACHABLE), 1);
    let shown: Vec<&Msg> = irc
        .seen
        .iter()
        .filter(|m| m.command == "NOTICE" && m.text().contains(REACHABLE))
        .collect();
    assert_eq!(shown.len(), 1, "{shown:#?}");
    assert_eq!(shown[0].params[0], nick, "to the user: {}", shown[0].raw);
    assert!(
        shown[0].source.starts_with("*mimid!mimid@"),
        "{}",
        shown[0].raw
    );
    let mut per_chat = Vec::new();
    for chat in chats {
        per_chat.push(messages_with_text(&a, chat, REACHABLE).await.len());
    }
    assert_eq!(per_chat, [0, 0, 0]);
    assert_eq!(messages_with_text(&a, &system, REACHABLE).await.len(), 1);

    alice.stop().await;
    bob.stop().await;
}
