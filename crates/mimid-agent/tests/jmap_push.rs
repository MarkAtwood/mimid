//! Web Push from the JMAP endpoint (draft-atwood-jmap-chat-push-00; bead
//! mimid-7n7n.39): the capability in the Session, a `ChatMessagePush`
//! for a new inbound message, and a `StateChange` in its place when the
//! message is excluded or its entry does not fit.
//!
//! Two daemons, alice and bob, on one in-process server. bob's
//! subscription is made over JMAP, naming the push capability, with an
//! `https` URL as RFC 8620 §7.2 requires, then pointed at a fake push
//! service on loopback (tests/common/webpush.rs), which the test reads
//! and decrypts with the client's own keys. Nothing leaves the machine.
//!
//! Oracles:
//!
//! - §Capability: the Session carries `urn:ietf:params:jmap:chat:push`,
//!   `{}` at the session level and the account's limits below it.
//! - §ChatMessagePush `state`: "The `Message` state string for this
//!   account after all messages in the `messages` array have been
//!   applied". So it is a state `Message/changes` accepts as
//!   `sinceState`, and the changes since it do not include the message
//!   the push carried. The same holds for a `StateChange`'s state.
//! - §`PushSubscription` Extension: a message "excluded by
//!   `ChatPushConfig`, mute, or block" is "still announced by a standard
//!   `StateChange`"; §Batching and Retry: an entry that does not fit
//!   gets "a `StateChange` for the `Message` data type in place of a
//!   `ChatMessagePush` for that message".
//!
//! A server that sends nothing for the excluded message leaves the two
//! `StateChange` tests waiting on the fake service, which names what it
//! waits for; sending the next message without waiting would race the
//! delivery loop, which reads the mute and the contact when it gets to
//! the message. Each ends with an ordinary message, which must again be
//! a `ChatMessagePush`.

#![forbid(unsafe_code)]

mod common;

use common::webpush::{ClientKeys, FakePushService};
use common::{ALICE, BOB, Running, config, server};
use serde_json::{Value, json};

const CORE: &str = "urn:ietf:params:jmap:core";
const CHAT: &str = "urn:ietf:params:jmap:chat";
const PUSH: &str = "urn:ietf:params:jmap:chat:push";
const SENT_AT: &str = "2026-12-04T12:00:00Z";

/// alice and bob in one group Chat, bob subscribed for pushes of it.
struct Pushes {
    alice: Running,
    bob: Running,
    a: common::Client,
    b: common::Client,
    /// alice's id of the Chat.
    chat_a: String,
    /// bob's id of it.
    chat_b: String,
    service: FakePushService,
    keys: ClientKeys,
    _dir: tempfile::TempDir,
}

impl Pushes {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE, BOB]).await;
        let alice = Running::start(&config(&server, ALICE, dir.path(), "any")).await;
        let bob = Running::start(&config(&server, BOB, dir.path(), "any")).await;
        let a = alice.client().await;
        let b = bob.client().await;

        // bob subscribes through JMAP. The URL is loopback on a port
        // nothing listens on, so no push could leave the machine even
        // before the row is pointed at the fake service.
        let keys = ClientKeys::new();
        let (status, answer) = b
            .post(&json!({
                "using": [CORE, CHAT, PUSH],
                "methodCalls": [["PushSubscription/set", {"create": {"s": {
                    "deviceClientId": "bob-phone",
                    "url": "https://127.0.0.1:1/never",
                    "keys": keys.jmap_keys(),
                    "chatPush": {b.account.clone(): {}},
                }}}, "c0"]],
            }))
            .await;
        assert_eq!(status, 200, "{answer}");
        let created = &answer["methodResponses"][0][1]["created"]["s"];
        assert!(created["id"].is_string(), "{answer}");

        // The fake service speaks plain HTTP, which `url` may not name, so
        // the stored row is moved to it with everything else kept.
        let service = FakePushService::start(201).await;
        let pushes = bob.pushes.as_ref().expect("JMAP push is on by default");
        let row = pushes.list("jmap").unwrap().pop().expect("bob's row");
        pushes.unregister("jmap", &row.endpoint).await.unwrap();
        let mut row = row;
        row.endpoint = format!("http://{}/bob", service.addr);
        pushes.register(&row).await.unwrap();

        let contact = a.create("ChatContact", json!({"identity": BOB})).await;
        let chat_a = a
            .create(
                "Chat",
                json!({"kind": "group", "name": "pushed", "memberIds": [contact["id"]]}),
            )
            .await["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let chat_b = common::until_probe("bob's Chat of the room", &bob.store, || async {
            b.get("Chat", None)
                .await
                .into_iter()
                .find(|c| c["kind"] == json!("group"))
                .map(|c| c["id"].as_str().unwrap().to_owned())
        })
        .await;
        Self {
            alice,
            bob,
            a,
            b,
            chat_a,
            chat_b,
            service,
            keys,
            _dir: dir,
        }
    }

    /// alice sends `body` to the Chat.
    async fn send(&self, body: &str) {
        self.a
            .create(
                "Message",
                json!({"chatId": self.chat_a, "body": body, "sentAt": SENT_AT}),
            )
            .await;
    }

    /// The next push that concerns the Chat: a `ChatMessagePush` for it
    /// or a `StateChange`. A `ChatMessagePush` for another Chat (the
    /// system Chat's notices) is passed over.
    async fn next(&mut self) -> Value {
        loop {
            let pushed = self.service.next().await;
            let payload: Value = serde_json::from_slice(&self.keys.decrypt(&pushed.body)).unwrap();
            match payload["@type"].as_str() {
                Some("StateChange") => return payload,
                Some("ChatMessagePush")
                    if payload["messages"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|m| m["chatId"] == json!(self.chat_b)) =>
                {
                    return payload;
                }
                Some("ChatMessagePush") => {}
                _ => panic!("not a push of the draft's: {payload}"),
            }
        }
    }

    /// The next push, which must be a `ChatMessagePush` whose one entry
    /// has the snippet `body`.
    async fn message_push(&mut self, body: &str) -> Value {
        let push = self.next().await;
        assert_eq!(push["@type"], "ChatMessagePush", "{push}");
        assert_eq!(push["accountId"], json!(self.b.account), "{push}");
        let entries = push["messages"].as_array().unwrap();
        assert_eq!(entries.len(), 1, "{push}");
        assert_eq!(entries[0]["bodySnippet"], json!(body), "{push}");
        push
    }

    /// The next push, which must be a `StateChange` naming this account's
    /// `Message` state.
    async fn state_change(&mut self, what: &str) -> Value {
        let push = self.next().await;
        assert_eq!(
            push["@type"], "StateChange",
            "{what}: a StateChange, not {push}"
        );
        assert!(
            push["changed"][&self.b.account]["Message"].is_string(),
            "{push}"
        );
        push
    }

    async fn stop(self) {
        drop(self.service);
        self.bob.stop().await;
        self.alice.stop().await;
    }
}

/// §Capability: the Session advertises the capability a request must name
/// to read or write `chatPush`, and the account's limits.
#[tokio::test]
async fn the_session_advertises_chat_push() {
    let p = Pushes::start().await;
    assert_eq!(p.b.session["capabilities"][PUSH], json!({}));
    let account = &p.b.session["accounts"][&p.b.account]["accountCapabilities"][PUSH];
    let urgencies = account["supportedUrgencyValues"].as_array().unwrap();
    // "Servers MUST support at least "normal" and "high"."
    assert!(urgencies.contains(&json!("normal")), "{account}");
    assert!(urgencies.contains(&json!("high")), "{account}");
    assert!(account["maxSnippetBytes"].as_u64().is_some(), "{account}");
    p.stop().await;
}

/// §ChatMessagePush `state` is the account's Message state after the
/// message, not anything of the message's own.
#[tokio::test]
async fn a_chat_message_push_carries_the_message_state() {
    let mut p = Pushes::start().await;
    p.send("hello").await;
    let push = p.message_push("hello").await;
    let state = push["state"].as_str().unwrap();
    let message = push["messages"][0]["messageId"].as_str().unwrap();
    // `call` panics on a method-level error, which a sinceState the
    // server never issued is (`cannotCalculateChanges`).
    let changes =
        p.b.call("Message/changes", json!({"sinceState": state}))
            .await;
    for list in ["created", "updated"] {
        assert!(
            !changes[list].as_array().unwrap().contains(&json!(message)),
            "{list} since the push's state holds its own message: {changes}"
        );
    }
    p.stop().await;
}

/// §`PushSubscription` Extension: a message the mute keeps from a
/// `ChatMessagePush` is announced by a `StateChange`.
#[tokio::test]
async fn a_muted_message_is_a_state_change() {
    let mut p = Pushes::start().await;
    p.send("first").await;
    p.message_push("first").await;

    let answer =
        p.b.call("Chat/set", json!({"update": {&p.chat_b: {"muted": true}}}))
            .await;
    assert!(answer["updated"].get(&p.chat_b).is_some(), "{answer}");
    p.send("quiet").await;
    let push = p.state_change("the muted message").await;
    // The state it names is one `Message/changes` takes: `call` panics
    // on `cannotCalculateChanges` (bead mimid-hehk.119).
    let state = &push["changed"][&p.b.account]["Message"];
    p.b.call("Message/changes", json!({"sinceState": state}))
        .await;

    let answer =
        p.b.call("Chat/set", json!({"update": {&p.chat_b: {"muted": false}}}))
            .await;
    assert!(answer["updated"].get(&p.chat_b).is_some(), "{answer}");
    p.send("loud").await;
    p.message_push("loud").await;
    p.stop().await;
}

/// §Batching and Retry: an entry that does not fit even without its
/// snippet is announced by a `StateChange`. bob's name for alice, which
/// the entry carries as `senderDisplayName`, is longer than the agent's
/// push body.
#[tokio::test]
async fn an_entry_too_large_is_a_state_change() {
    let mut p = Pushes::start().await;
    p.send("first").await;
    let first = p.message_push("first").await;
    let alice = first["messages"][0]["senderId"]
        .as_str()
        .unwrap()
        .to_owned();

    let long = "A".repeat(8192);
    let answer =
        p.b.call(
            "ChatContact/set",
            json!({"update": {&alice: {"displayName": long}}}),
        )
        .await;
    assert!(answer["updated"].get(&alice).is_some(), "{answer}");
    p.send("big").await;
    p.state_change("the entry too large").await;

    let answer =
        p.b.call(
            "ChatContact/set",
            json!({"update": {&alice: {"displayName": "Alice"}}}),
        )
        .await;
    assert!(answer["updated"].get(&alice).is_some(), "{answer}");
    p.send("small").await;
    let small = p.message_push("small").await;
    assert_eq!(small["messages"][0]["senderDisplayName"], "Alice");
    p.stop().await;
}
