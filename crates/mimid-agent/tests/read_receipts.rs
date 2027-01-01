//! MIMI read receipts end to end (draft-mahy-mimi-message-status-02;
//! decision mimid-1wgh.11.11.4): two daemons, alice and bob, on one
//! provider. Bob reads alice's message over JMAP Chat; his daemon sends
//! a silent MIMI status report; alice's JMAP Message gains his
//! `deliveryReceipts`. Bob's own `readAt` and `readDisposition` are the
//! ones his client supplied.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;

use common::{ALICE, BOB, Client, Running, config, server};
use mimi_content::{
    Disposition, Extensions, MESSAGE_STATUS_CONTENT_TYPE, MessageId, MessageStatus,
    MessageStatusReport, MimiContent, NestedPart, Part, PerMessageStatus,
};
use mimid_agent_store::Store;
use mimid_agent_store::convert::utc_date;
use mimid_agent_store::sync::now_ms;
use serde_json::{Value, json};

const SENT_AT: &str = "2026-11-21T12:00:00Z";

/// alice's Chat with bob, as the disappearing-message tests make it:
/// alice creates a contact for bob and a group Chat; bob's daemon
/// joins it. The Chat ids at each side.
async fn chat(a: &Client, b: &Client, bob_store: &Store) -> (String, String) {
    let contact = a.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let created = a
        .create(
            "Chat",
            json!({"kind": "group", "name": "receipts", "memberIds": [contact]}),
        )
        .await;
    let chat_a = created["id"].as_str().unwrap().to_owned();
    let chat_b = common::until_probe("bob's Chat", bob_store, || async {
        b.get("Chat", None).await.first().map(|c| c["id"].clone())
    })
    .await;
    (chat_a, chat_b.as_str().unwrap().to_owned())
}

/// The Message with `body` in `chat`.
async fn message(client: &Client, store: &Store, chat: &str, body: &str) -> Value {
    common::until_probe(body, store, || async {
        client
            .messages(chat)
            .await
            .into_iter()
            .find(|m| m["body"] == json!(body))
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bob_reads_and_alice_sees_his_delivery_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&server, BOB, dir.path(), "any")).await;
    let (a, b) = (alice.client().await, bob.client().await);
    let (chat_a, chat_b) = chat(&a, &b, &bob.store).await;

    let sent = a
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "read me", "sentAt": SENT_AT}),
        )
        .await;
    let seen = message(&b, &bob.store, &chat_b, "read me").await;
    let read_at = utc_date(now_ms());
    let answer = b
        .call(
            "Message/set",
            json!({"update": {seen["id"].as_str().unwrap(): {
                "readAt": read_at,
                "readDisposition": "voice-listened",
            }}}),
        )
        .await;
    assert!(
        answer["notUpdated"]
            .as_object()
            .is_none_or(serde_json::Map::is_empty),
        "{answer}"
    );

    // Bob's own read state keeps the disposition his client supplied.
    let shown = common::until_probe("bob's read state", &bob.store, || async {
        let message = b
            .get("Message", Some(vec![seen["id"].as_str().unwrap()]))
            .await
            .into_iter()
            .next()?;
        (message["readAt"].is_string()).then_some(message)
    })
    .await;
    assert_eq!(shown["readDisposition"], json!("voice-listened"), "{shown}");

    // Alice's Message gains Bob's receipt, keyed by his ChatContact id
    // (draft-atwood-jmap-chat-mimi-00 §Message Status). The status
    // report says read, so the disposition on the wire is displayed.
    let bob_contact = a
        .get("ChatContact", None)
        .await
        .into_iter()
        .find(|contact| contact["identity"] == json!(BOB))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let shown = common::until_probe("alice's deliveryReceipts", &alice.store, || async {
        let message = a
            .get("Message", Some(vec![sent["id"].as_str().unwrap()]))
            .await
            .into_iter()
            .next()?;
        message["deliveryReceipts"]
            .get(&bob_contact)
            .filter(|receipt| receipt["readAt"].is_string())
            .cloned()
            .map(|_| message)
    })
    .await;
    let receipt = &shown["deliveryReceipts"][&bob_contact];
    assert!(receipt["deliveredAt"].is_string(), "{receipt}");
    assert!(receipt["readAt"].is_string(), "{receipt}");
    assert_eq!(receipt["readDisposition"], json!("displayed"), "{receipt}");
    assert!(
        receipt.get("deviceDeliveredAt").is_none(),
        "no device-delivery signal is invented: {receipt}"
    );
    assert_eq!(
        receipt.as_object().unwrap().len(),
        3,
        "only the MIMI-backed fields: {receipt}"
    );

    // ReadPosition is the other way a client marks a message read, and
    // it sends a receipt too (decision mimid-1wgh.11.11.4).
    let sent = a
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "read by position", "sentAt": SENT_AT}),
        )
        .await;
    let seen = message(&b, &bob.store, &chat_b, "read by position").await;
    // A ReadPosition is the server's record, made by a read and not by
    // a client create (draft-atwood-jmap-chat-00 §ReadPosition). Make
    // the first one through the store, then move it over JMAP.
    let first = bob
        .store
        .state()
        .messages()
        .values()
        .find(|message| message.body == "read me")
        .map(|message| message.key.clone())
        .unwrap();
    bob.store.set_read_position(
        bob.store.new_key(),
        chat_b.clone(),
        Some(first),
        Some(now_ms()),
    );
    bob.store.save().await.unwrap();
    let position = common::until_probe("bob's ReadPosition", &bob.store, || async {
        b.get("ReadPosition", None)
            .await
            .into_iter()
            .find(|position| position["chatId"] == json!(chat_b))
    })
    .await;
    let answer = b
        .call(
            "ReadPosition/set",
            json!({"update": {position["id"].as_str().unwrap(): {
                "lastReadMessageId": seen["id"],
            }}}),
        )
        .await;
    assert!(
        answer["notUpdated"]
            .as_object()
            .is_none_or(serde_json::Map::is_empty),
        "{answer}"
    );
    let bob_contact = bob_contact.clone();
    let shown = common::until_probe("the ReadPosition receipt", &alice.store, || async {
        let message = a
            .get("Message", Some(vec![sent["id"].as_str().unwrap()]))
            .await
            .into_iter()
            .next()?;
        message["deliveryReceipts"]
            .get(&bob_contact)
            .filter(|receipt| receipt["readAt"].is_string())
            .cloned()
            .map(|_| message)
    })
    .await;
    assert!(
        shown["deliveryReceipts"][&bob_contact]["readAt"].is_string(),
        "{shown}"
    );
}

/// A MIMI status report from another device of the same user: it is
/// the cross-device read signal, so it sets the owner's read state
/// even with `[self_room] share_reads` off (decision
/// mimid-1wgh.11.11.4 notes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_client_read_sets_jmap_read_at_with_share_reads_off() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&server, BOB, dir.path(), "any")).await;
    assert!(!bob.store.share_reads(), "off by default");
    let (a, b) = (alice.client().await, bob.client().await);
    let (chat_a, chat_b) = chat(&a, &b, &bob.store).await;
    let sent = a
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "read elsewhere", "sentAt": SENT_AT}),
        )
        .await;
    let seen = message(&b, &bob.store, &chat_b, "read elsewhere").await;
    let room_uri = bob.store.state().rooms()[&chat_b].uri.clone();
    let mimi_id = MessageId(
        bob.store.state().messages()[seen["id"].as_str().unwrap()]
            .mimi_id
            .unwrap()
            .0,
    );

    // A second daemon for Bob's account, with its own state directory.
    let mut second_config = config(&server, BOB, dir.path(), "any");
    second_config.state_dir = dir.path().join("bob-state-2");
    let second = Running::start(&second_config).await;
    common::until_probe("bob's second device joins", &second.store, || async {
        second
            .store
            .state()
            .room_of_uri(&room_uri)
            .is_some()
            .then_some(())
    })
    .await;
    let content = MimiContent {
        salt: [5; 16],
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: Extensions {
            sender_uri: Some(BOB.to_owned()),
            room_uri: Some(room_uri.clone()),
            other: BTreeMap::new(),
        },
        nested_part: NestedPart {
            disposition: Disposition::UNSPECIFIED,
            language: String::new(),
            part: Part::Single {
                content_type: MESSAGE_STATUS_CONTENT_TYPE.to_owned(),
                content: MessageStatusReport::new(vec![PerMessageStatus {
                    message_id: mimi_id,
                    status: MessageStatus::Read,
                }])
                .encode(),
            },
        },
    };
    second
        .store
        .agent()
        .lock()
        .await
        .send_content_with(&room_uri, &content, true)
        .await
        .unwrap();

    let shown = common::until_probe("bob's own-client readAt", &bob.store, || async {
        let message = b
            .get("Message", Some(vec![seen["id"].as_str().unwrap()]))
            .await
            .into_iter()
            .next()?;
        message["readAt"].is_string().then_some(message)
    })
    .await;
    assert_eq!(shown["readDisposition"], json!("displayed"), "{shown}");
    assert!(sent["id"].is_string());
}
