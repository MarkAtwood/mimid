//! MIMI topics through both front ends of two daemons on one in-process
//! mimid server: alice's JMAP client and IRC connection, and bob's IRC
//! connection (bead mimid-7n7n.14).
//!
//! Oracles, each written out here by hand: mimi-content-10 §4.1
//! (`topicId` {2}) and §5.11; draft-atwood-jmap-chat-00 §Message
//! `topicId` (sent as given; "a reply inherits neither topicId nor
//! subject"; "MUST be non-empty and MUST NOT exceed 255 bytes") and
//! draft-atwood-jmap-chat-mimi-00 §Topics (the MIMI `topicId` is the
//! UTF-8 of the JMAP one); decision mimid-1wgh.212 (a reply sent from a
//! front end without topics stays in its target's). What the other side
//! keeps is its record of the decoded mimi-content.

#![forbid(unsafe_code)]

mod common;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Running, config, server};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_store::Store;
use mimid_agent_store::record::Message;
use serde_json::{Value, json};

const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";
const BOB_MASK: &str = "bob-a-s5ov!bob@a.example";

/// The caps a full client asks for.
const ALL_CAPS: [&str; 3] = ["message-tags", "server-time", "echo-message"];

/// `config` with `[irc]` on a free loopback port.
fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

/// Waits for the JOIN of `channel` by `mask` and the burst after it.
async fn joined(irc: &mut Irc, mask: &str, channel: &str) {
    irc.until(&format!("JOIN {channel}"), |m| {
        m.command == "JOIN" && m.source == mask && m.params[0] == channel
    })
    .await;
    irc.until_command("366").await;
}

/// The first PRIVMSG from `mask` whose text is `text`.
async fn privmsg(irc: &mut Irc, mask: &str, text: &str) -> Msg {
    irc.until(text, |m| {
        m.command == "PRIVMSG" && m.source == mask && m.text() == text
    })
    .await
}

/// The record in `store` of the message whose body is `body`, waiting
/// for it.
async fn record(store: &Store, body: &str) -> Message {
    common::until_probe(&format!("the record {body:?}"), store, || async {
        store
            .state()
            .messages()
            .values()
            .find(|m| m.body == body)
            .cloned()
    })
    .await
}

/// The Message of `client`'s only Chat whose body is `body`, waiting for
/// it.
async fn message_with_body(client: &common::Client, store: &Store, body: &str) -> Value {
    common::until_probe(&format!("the message {body:?}"), store, || async {
        let chats = client.get("Chat", None).await;
        let chat = chats.first()?["id"].as_str()?.to_owned();
        client
            .messages(&chat)
            .await
            .into_iter()
            .find(|m| m["body"] == json!(body))
    })
    .await
}

/// A `Message/set` create of `object` that must be refused with
/// `invalidProperties` naming `topicId`.
async fn refused_topic(client: &common::Client, object: Value) {
    let answer = client
        .call("Message/set", json!({"create": {"k": object}}))
        .await;
    let error = &answer["notCreated"]["k"];
    assert_eq!(error["type"], "invalidProperties", "{answer}");
    assert_eq!(error["properties"], json!(["topicId"]), "{answer}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topics_through_jmap_and_irc() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &ALL_CAPS).await;
    let (mut b, _) = Irc::register(bob.irc.unwrap(), &bob.token(), "bob", &["message-tags"]).await;
    a.send("JOIN #lobby").await;
    joined(&mut a, ALICE_MASK, "#lobby").await;
    a.send(&format!("INVITE {BOB} #lobby")).await;
    a.until_command("341").await;
    joined(&mut b, BOB_MASK, "#lobby").await;

    // A plain IRC line is in no topic.
    b.send("PRIVMSG #lobby :hello").await;
    privmsg(&mut a, BOB_MASK, "hello").await;
    let jmap = alice.client().await;
    let hello = message_with_body(&jmap, &alice.store, "hello").await;
    assert!(hello.get("topicId").is_none_or(Value::is_null), "{hello}");
    let chat = hello["chatId"].clone();

    // A JMAP topicId goes out as the MIMI topicId, its UTF-8.
    let created = jmap
        .create(
            "Message",
            json!({"chatId": chat, "body": "in plans", "topicId": "plans",
                   "sentAt": "2026-12-02T12:00:00Z"}),
        )
        .await;
    assert_eq!(created["topicId"], "plans");
    assert_eq!(
        record(&bob.store, "in plans").await.topic_id.as_deref(),
        Some("plans")
    );
    let in_plans = privmsg(&mut b, ALICE_MASK, "in plans").await;

    // bob answers from IRC with +draft/reply: the answer stays in the
    // topic, though IRC never showed it.
    let msgid = in_plans.tags["msgid"].clone();
    b.send(&format!("@+draft/reply={msgid} PRIVMSG #lobby :sure"))
        .await;
    assert_eq!(
        record(&alice.store, "sure").await.topic_id.as_deref(),
        Some("plans")
    );
    let sure = message_with_body(&jmap, &alice.store, "sure").await;
    assert_eq!(sure["topicId"], "plans");
    assert_eq!(sure["replyTo"], created["id"]);

    // A JMAP reply without topicId inherits none.
    jmap.create(
        "Message",
        json!({"chatId": chat, "body": "outside", "replyTo": sure["id"],
               "sentAt": "2026-12-02T12:00:01Z"}),
    )
    .await;
    let outside = record(&bob.store, "outside").await;
    assert!(outside.in_reply_to.is_some());
    assert_eq!(outside.topic_id, None);

    // An empty topicId, and one over 255 bytes, are refused.
    for bad in [String::new(), "é".repeat(128)] {
        refused_topic(
            &jmap,
            json!({"chatId": chat, "body": "never", "topicId": bad,
                   "sentAt": "2026-12-02T12:00:02Z"}),
        )
        .await;
    }
    assert!(
        !alice
            .store
            .state()
            .messages()
            .values()
            .any(|m| m.body == "never"),
        "a refused create sent nothing"
    );

    drop((a, b));
    bob.stop().await;
    alice.stop().await;
}
