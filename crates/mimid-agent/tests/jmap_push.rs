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
use common::{ALICE, BOB, Running, config, config_toml, server, until_probe};
use mimid_agent::Config;
use serde_json::{Value, json};

const CORE: &str = "urn:ietf:params:jmap:core";
const CHAT: &str = "urn:ietf:params:jmap:chat";
const PUSH: &str = "urn:ietf:params:jmap:chat:push";
const SENT_AT: &str = "2026-12-04T12:00:00Z";
const CAROL: &str = "mimi://a.example/u/carol";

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
    /// Bob's other devices, each with its client and the id its own
    /// store gives the Chat.
    others: Vec<(Running, common::Client, String)>,
    /// carol's daemon, client and Chat id, when the test needs a second
    /// sender whose ChatContact bob keeps.
    carol: Option<(Running, common::Client, String)>,
    service: FakePushService,
    keys: ClientKeys,
    _dir: tempfile::TempDir,
}

impl Pushes {
    async fn start() -> Self {
        Self::start_with(0, false).await
    }

    /// [`Self::start`] with `other_devices` more of bob's daemons, each
    /// with a state directory of its own, started before the Chat is
    /// made so the invitation reaches them too.
    async fn start_with_other_devices(other_devices: usize) -> Self {
        Self::start_with(other_devices, false).await
    }

    /// [`Self::start`] with carol in the Chat as well: a second sender
    /// whose ChatContact bob keeps after alice's is destroyed.
    async fn start_with_carol() -> Self {
        Self::start_with(0, true).await
    }

    async fn start_with(other_devices: usize, with_carol: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let users: &[&str] = if with_carol {
            &[ALICE, BOB, CAROL]
        } else {
            &[ALICE, BOB]
        };
        let server = server(dir.path(), users).await;
        let alice = Running::start(&config(&server, ALICE, dir.path(), "any")).await;
        let bob = Running::start(&config(&server, BOB, dir.path(), "any")).await;
        let a = alice.client().await;
        let b = bob.client().await;
        let carol = if with_carol {
            let device = Running::start(&config(&server, CAROL, dir.path(), "any")).await;
            // The invitation names every KeyPackage the server holds for
            // its target: wait for carol's before alice makes the Chat.
            until_probe("carol's KeyPackages", &device.store, || async {
                (!server
                    .store
                    .key_packages_of_user(CAROL)
                    .await
                    .unwrap()
                    .is_empty())
                .then_some(())
            })
            .await;
            Some(device)
        } else {
            None
        };

        let mut others = Vec::new();
        for n in 0..other_devices {
            let device_dir = dir.path().join(format!("bob-device-{}", n + 2));
            std::fs::create_dir_all(&device_dir).unwrap();
            let device = Running::start(
                &Config::parse(&config_toml(&server, BOB, &device_dir, "any", "")).unwrap(),
            )
            .await;
            let client = device.client().await;
            others.push((device, client));
        }
        // The invitation names every KeyPackage the server holds for
        // bob: wait until each device has published one, or a device
        // started above would be left out of the room.
        if !others.is_empty() {
            let devices = others.len() + 1;
            for (device, _) in &others {
                until_probe(
                    "bob's devices to publish their KeyPackages",
                    &device.store,
                    || async {
                        (server.store.key_packages_of_user(BOB).await.unwrap().len() >= devices)
                            .then_some(())
                    },
                )
                .await;
            }
        }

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
        let mut member_ids = vec![contact["id"].clone()];
        if with_carol {
            let carol = a.create("ChatContact", json!({"identity": CAROL})).await;
            member_ids.push(carol["id"].clone());
        }
        let chat_a = a
            .create(
                "Chat",
                json!({"kind": "group", "name": "pushed", "memberIds": member_ids}),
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
        let mut other_chats = Vec::new();
        for (device, client) in others {
            let chat = until_probe(
                "the other device's Chat of the room",
                &device.store,
                || async {
                    client
                        .get("Chat", None)
                        .await
                        .into_iter()
                        .find(|c| c["kind"] == json!("group"))
                        .map(|c| c["id"].as_str().unwrap().to_owned())
                },
            )
            .await;
            other_chats.push((device, client, chat));
        }
        let carol = match carol {
            Some(device) => {
                let client = device.client().await;
                let chat = until_probe("carol's Chat of the room", &device.store, || async {
                    client
                        .get("Chat", None)
                        .await
                        .into_iter()
                        .find(|c| c["kind"] == json!("group"))
                        .map(|c| c["id"].as_str().unwrap().to_owned())
                })
                .await;
                Some((device, client, chat))
            }
            None => None,
        };
        Self {
            alice,
            bob,
            a,
            b,
            chat_a,
            chat_b,
            others: other_chats,
            carol,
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

    /// Adds a second subscription of bob's, with the same client keys,
    /// pointed at the fake service's `path`.
    async fn add_subscription(&self, device: &str, path: &str) {
        self.add_subscription_with_expiry(device, path, None).await;
    }

    /// [`Self::add_subscription`] with `expires` in the create, returning
    /// the endpoint the stored row was moved to.
    async fn add_subscription_with_expiry(
        &self,
        device: &str,
        path: &str,
        expires: Option<&str>,
    ) -> String {
        let never = format!("https://127.0.0.1:1{path}");
        let mut subscription = json!({
            "deviceClientId": device,
            "url": never,
            "keys": self.keys.jmap_keys(),
            "chatPush": {self.b.account.clone(): {}},
        });
        if let Some(expires) = expires {
            subscription["expires"] = json!(expires);
        }
        let (status, answer) = self
            .b
            .post(&json!({
                "using": [CORE, CHAT, PUSH],
                "methodCalls": [["PushSubscription/set", {"create": {"s": subscription}}, "c0"]],
            }))
            .await;
        assert_eq!(status, 200, "{answer}");
        assert!(
            answer["methodResponses"][0][1]["created"]["s"]["id"].is_string(),
            "{answer}"
        );
        let pushes = self.bob.pushes.as_ref().expect("JMAP push is on");
        let row = pushes
            .list("jmap")
            .unwrap()
            .into_iter()
            .find(|row| row.endpoint == never)
            .expect("the new row");
        pushes.unregister("jmap", &row.endpoint).await.unwrap();
        let mut row = row;
        row.endpoint = format!("http://{}{path}", self.service.addr);
        pushes.register(&row).await.unwrap();
        row.endpoint
    }

    /// Removes `expires` from the stored row at `endpoint`, as an older
    /// subscription that no server set one on would look.
    async fn without_stored_expires(&self, endpoint: &str) {
        let pushes = self.bob.pushes.as_ref().expect("JMAP push is on");
        let mut row = pushes
            .list("jmap")
            .unwrap()
            .into_iter()
            .find(|row| row.endpoint == endpoint)
            .expect("the subscription");
        pushes.unregister("jmap", endpoint).await.unwrap();
        row.ext
            .as_object_mut()
            .expect("JMAP's stored fields are an object")
            .remove("expires");
        pushes.register(&row).await.unwrap();
    }

    /// bob's other device `n` sends `body` to the Chat.
    async fn send_from_other(&self, n: usize, body: &str) {
        let (_, client, chat) = &self.others[n];
        client
            .create(
                "Message",
                json!({"chatId": chat, "body": body, "sentAt": SENT_AT}),
            )
            .await;
    }

    /// carol sends `body` to the Chat.
    async fn send_from_carol(&self, body: &str) {
        let (_, client, chat) = self.carol.as_ref().expect("carol is in this test");
        client
            .create(
                "Message",
                json!({"chatId": chat, "body": body, "sentAt": SENT_AT}),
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
        for (device, _, _) in self.others {
            device.stop().await;
        }
        if let Some((device, _, _)) = self.carol {
            device.stop().await;
        }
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

/// §`PushSubscription` Extension: the owner's own messages are "still
/// announced by a standard StateChange". One from another of the user's
/// devices has the accountId as sender, and no ChatContact has that id,
/// so the push loop returned before it reached the subscriptions (bead
/// mimid-hehk.135).
#[tokio::test]
async fn an_own_message_from_another_device_is_a_state_change() {
    let mut p = Pushes::start_with_other_devices(1).await;
    p.add_subscription("bob-tablet", "/tablet").await;
    p.send_from_other(0, "from my laptop").await;
    // The push loop reads the change feed in order: wait for bob's store
    // to hold the own message before alice's sentinel, so a dropped own
    // message leaves the sentinel's ChatMessagePush as the next push
    // rather than the test waiting for one that never comes.
    until_probe(
        "bob's own message from the other device",
        &p.bob.store,
        || async {
            p.b.messages(&p.chat_b)
                .await
                .iter()
                .any(|m| m["body"] == json!("from my laptop"))
                .then_some(())
        },
    )
    .await;
    p.send("after").await;

    let push = p.state_change("the own message from another device").await;
    // The state it names is one `Message/changes` takes (bead
    // mimid-hehk.119).
    let state = &push["changed"][&p.b.account]["Message"];
    p.b.call("Message/changes", json!({"sinceState": state}))
        .await;
    // Every subscription is told, not only the first.
    p.state_change("the own message, to the second subscription")
        .await;
    // The sentinel is an ordinary message from someone else, so it is
    // still a ChatMessagePush, to each subscription.
    p.message_push("after").await;
    p.message_push("after").await;
    p.stop().await;
}

/// §`PushSubscription` Extension: a message whose sender's ChatContact a
/// client destroyed has no ChatContact to build a ChatMessageEntry from,
/// but it moved the Message state, so it is announced by a StateChange
/// rather than dropped (bead mimid-hehk.135).
#[tokio::test]
async fn a_message_from_a_destroyed_contact_is_a_state_change() {
    let mut p = Pushes::start_with_carol().await;
    // Hold the answer to the first push, so the delivery loop is still
    // busy with it while the next message arrives and its sender's
    // ChatContact goes away; it then reads the next message with the
    // ChatContact already missing, which is the race this covers.
    p.service.hold();
    p.send("first").await;
    let first = p.message_push("first").await;
    let alice = first["messages"][0]["senderId"]
        .as_str()
        .unwrap()
        .to_owned();

    p.send("orphaned").await;
    until_probe(
        "bob's message from the destroyed contact",
        &p.bob.store,
        || async {
            p.b.messages(&p.chat_b)
                .await
                .iter()
                .any(|m| m["body"] == json!("orphaned"))
                .then_some(())
        },
    )
    .await;
    // ChatContact/set destroy is forbidden by the draft, so forget the
    // person through the store, as the `contact forget` service command
    // does; the projection drops the ChatContact.
    assert!(
        p.bob.store.forget_person(&alice).is_some(),
        "alice's person record"
    );
    until_probe(
        "bob's ChatContact of alice to be forgotten",
        &p.bob.store,
        || async {
            p.b.get("ChatContact", Some(vec![&alice]))
                .await
                .is_empty()
                .then_some(())
        },
    )
    .await;
    p.service.release();

    // carol still has a ChatContact, so her message is the sentinel: if
    // the message from the destroyed contact is dropped, her
    // ChatMessagePush is the next push and the assertion says so.
    p.send_from_carol("after").await;
    let push = p
        .state_change("the message from the destroyed contact")
        .await;
    let state = &push["changed"][&p.b.account]["Message"];
    p.b.call("Message/changes", json!({"sinceState": state}))
        .await;
    p.message_push("after").await;
    p.stop().await;
}

/// RFC 8620 §7.2 `expires`: after it, no request is made to the
/// subscription's URL, and the agent drops the row. Another subscription
/// is still pushed to.
#[tokio::test]
async fn a_subscription_past_expires_is_not_pushed_and_is_dropped() {
    let mut p = Pushes::start().await;
    let expired = p
        .add_subscription_with_expiry(
            "bob-expired",
            "/aardvark-expired",
            Some("2000-01-01T00:00:00Z"),
        )
        .await;
    p.send("after the expiry").await;

    // /aardvark-expired sorts before /bob: pushing to the expired row
    // would be seen first.
    assert_eq!(p.service.next().await.path, "/bob");
    let pushes = p.bob.pushes.as_ref().expect("JMAP push is on");
    assert!(
        pushes
            .list("jmap")
            .unwrap()
            .iter()
            .all(|row| row.endpoint != expired),
        "the expired subscription is dropped, not merely skipped"
    );

    // And nothing for it is sent for a later message either.
    p.send("still after the expiry").await;
    assert_eq!(p.service.next().await.path, "/bob");
    p.stop().await;
}

/// A stored row with no `expires` has no time at which it stops being
/// pushed to.
#[tokio::test]
async fn a_subscription_without_expires_keeps_getting_pushes() {
    let mut p = Pushes::start().await;
    let forever = p
        .add_subscription_with_expiry("bob-forever", "/forever", None)
        .await;
    p.without_stored_expires(&forever).await;

    for body in ["first", "second"] {
        p.send(body).await;
        // The endpoints are read in their stored order.
        assert_eq!(p.service.next().await.path, "/bob");
        assert_eq!(p.service.next().await.path, "/forever");
    }
    p.stop().await;
}

/// One endpoint that accepts a push and never answers must not hold the
/// delivery loop forever: the reqwest timeout ends that attempt and the
/// later subscriptions are still pushed to.
#[tokio::test]
async fn a_hanging_endpoint_times_out_without_blocking_later_subscriptions() {
    let mut p = Pushes::start().await;
    p.add_subscription_with_expiry("bob-hang", "/a-hang", None)
        .await;
    p.add_subscription_with_expiry("bob-later", "/c-later", None)
        .await;
    p.service.hang_next();
    p.send("one endpoint hangs").await;

    // The hanging endpoint is first in the stored order.
    assert_eq!(p.service.next().await.path, "/a-hang");
    // The production timeout is 30 s, as the IRC sender's. This bound
    // only turns a regression into a failure rather than a hang.
    let next = tokio::time::timeout(std::time::Duration::from_secs(45), p.service.next())
        .await
        .expect("the hanging push timed out and the loop moved on");
    assert_eq!(next.path, "/bob");
    let next = tokio::time::timeout(std::time::Duration::from_secs(45), p.service.next())
        .await
        .expect("the subscription after the hanging one is pushed");
    assert_eq!(next.path, "/c-later");
    p.stop().await;
}

/// A push endpoint cannot steer the POST to another URL. RFC 8620 §7.2
/// requires the registered URL to be https; following a redirect would
/// let a push service send the request to a plain-HTTP loopback address.
#[tokio::test]
async fn a_push_redirect_is_not_followed() {
    let mut p = Pushes::start().await;
    p.add_subscription_with_expiry("bob-redirect", "/a-redirect", None)
        .await;
    p.service
        .redirect_next_to(format!("http://{}/stolen", p.service.addr));
    p.send("do not follow").await;

    assert_eq!(p.service.next().await.path, "/a-redirect");
    // Following the 302 would put /stolen here before the other
    // subscription's push.
    assert_eq!(p.service.next().await.path, "/bob");
    p.stop().await;
}
