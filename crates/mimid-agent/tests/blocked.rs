//! Blocking a contact (bead mimid-1wgh.155): what
//! `ChatContact.blocked` does, over two providers.
//!
//! Oracle: draft-atwood-jmap-chat-00 §ChatContact, `blocked` (Boolean)
//! -- "When `true`, messages from this ChatContact are silently dropped
//! by this mailbox, including messages arriving in group chats" -- and
//! §ChatContact Methods, whose `update` supports `blocked` and
//! `displayName`.
//!
//! MIMI has nothing to carry this: the word "block" appears in none of
//! draft-ietf-mimi-protocol-07, -content-10, -room-policy-04 or -arch-03.
//! Its `consent` is the cross-provider gate on receiving at all and its
//! `ban` is room-scoped, so neither is "never deliver this user to me".
//! Blocking is therefore enforced here, on receive, and nothing about it
//! reaches the wire.
//!
//! The drop itself is proved in `mimid-agent-store`'s
//! `a_blocked_persons_message_is_dropped_on_receive`, which bounds the
//! absence on `SyncReport::blocked` from the sync that fetched the
//! message. A daemon test cannot bound it: a drop emits no change, so
//! there is nothing here to wait for, and an unblock raced against a
//! sync that has not run yet would record the message for a reason that
//! has nothing to do with the block. What this test carries is the
//! other half, which is bounded: `blocked` is a record of the user's
//! that `/set` writes, the render reads back, and a restart keeps.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, BOB_B, Client, Running, config, server, two_providers};
use serde_json::{Value, json};

/// The Chat bound to `room` at `client`'s, once it is there.
async fn chat_of(client: &Client, store: &mimid_agent_store::Store, room: &Value) -> Value {
    common::until_probe(&format!("the Chat for {room}"), store, || async {
        client
            .get("Chat", None)
            .await
            .into_iter()
            .find(|c| common::bound_to(store, c, room.as_str().unwrap()))
    })
    .await
}

/// alice's ChatContact for `user`, once her records hold one.
async fn contact_of(client: &Client, store: &mimid_agent_store::Store, user: &str) -> String {
    let found = common::until_probe(&format!("a ChatContact for {user}"), store, || async {
        client
            .get("ChatContact", None)
            .await
            .into_iter()
            .find(|c| c["identity"] == json!(user))
    })
    .await;
    found["id"].as_str().expect("an id").to_owned()
}

/// The block a client sets is the record the receive path reads, and it
/// is still there after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_is_a_record_that_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice_config = config(&a, ALICE, dir.path(), "any");
    let alice = Running::start(&alice_config).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let (ac, bc) = (alice.client().await, bob.client().await);

    // bob opens the DM and speaks first, so the room and alice's
    // ChatContact for him both exist before she blocks him.
    let alice_contact = bc.create("ChatContact", json!({"identity": ALICE})).await["id"].clone();
    let made = bc
        .create(
            "Chat",
            json!({"kind": "direct", "contactId": alice_contact}),
        )
        .await;
    let bob_chat = made["id"].as_str().unwrap().to_owned();
    let room = json!(common::room_of_chat(&bob.store, &bob_chat).unwrap());
    const BEFORE: &str = "before the block";
    bc.create(
        "Message",
        json!({"chatId": bob_chat, "body": BEFORE, "sentAt": "2026-11-28T00:00:00Z"}),
    )
    .await;
    let alice_chat = chat_of(&ac, &alice.store, &room).await;
    let alice_chat_id = alice_chat["id"].as_str().unwrap().to_owned();
    common::until_probe(
        "the message sent before the block",
        &alice.store,
        || async {
            ac.messages(&alice_chat_id)
                .await
                .into_iter()
                .find(|m| m["body"] == json!(BEFORE))
        },
    )
    .await;

    // alice blocks him.
    let bob_id = contact_of(&ac, &alice.store, BOB_B).await;
    let set = ac
        .call(
            "ChatContact/set",
            json!({"update": {&bob_id: {"blocked": true}}}),
        )
        .await;
    assert!(
        set["updated"].get(&bob_id).is_some(),
        "the block was accepted: {set:#?}"
    );
    let back = ac.get("ChatContact", Some(vec![&bob_id])).await;
    assert_eq!(back[0]["blocked"], json!(true), "{back:#?}");

    // The value the receive path reads is the record's, not the client's
    // own JSON laid over the rendered object.
    let person = alice
        .store
        .state()
        .people()
        .get(&bob_id)
        .map(|person| person.blocked);
    assert_eq!(person, Some(true), "the record carries the block");

    // A daemon with only the store to read answers the same.
    alice.stop().await;
    let again = Running::start(&alice_config).await;
    let ac2 = again.client().await;
    let after_restart = ac2.get("ChatContact", Some(vec![&bob_id])).await;
    assert_eq!(
        after_restart[0]["blocked"],
        json!(true),
        "the block survived the restart: {after_restart:#?}"
    );

    // Unblocking is a record change too, and the next message arrives.
    ac2.call(
        "ChatContact/set",
        json!({"update": {&bob_id: {"blocked": false}}}),
    )
    .await;
    const AFTER: &str = "after the unblock";
    bc.create(
        "Message",
        json!({"chatId": bob_chat, "body": AFTER, "sentAt": "2026-11-28T00:02:00Z"}),
    )
    .await;
    let alice_chat = chat_of(&ac2, &again.store, &room).await;
    let alice_chat_id = alice_chat["id"].as_str().unwrap().to_owned();
    common::until_probe(
        "the message sent after the unblock",
        &again.store,
        || async {
            ac2.messages(&alice_chat_id)
                .await
                .into_iter()
                .find(|m| m["body"] == json!(AFTER))
        },
    )
    .await;

    again.stop().await;
    bob.stop().await;
}

/// Decision mimid-1wgh.251: forgetting a blocked person, which only the
/// user's other devices do (through the self room; a client's
/// `ChatContact/set` destroy is `forbidden`), forgets the contact and
/// keeps the block. No ChatContact shows for the blocked user, after a
/// restart too; one created for them again is blocked, although the
/// create did not say so, because only an explicit unblock lifts a
/// block; and an update to `blocked: false` is that unblock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forgetting_a_blocked_contact_keeps_the_block() {
    let dir = tempfile::tempdir().unwrap();
    let a = server(dir.path(), &[ALICE, BOB]).await;
    let alice_config = config(&a, ALICE, dir.path(), "any");
    let alice = Running::start(&alice_config).await;
    let ac = alice.client().await;

    // `blocked` is set by update only (§ChatContact Methods).
    let made = ac.create("ChatContact", json!({"identity": BOB})).await;
    let bob_id = made["id"].as_str().unwrap().to_owned();
    ac.call(
        "ChatContact/set",
        json!({"update": {&bob_id: {"blocked": true}}}),
    )
    .await;
    common::until_store("the block", &alice.store, |s| s.state().is_blocked(BOB)).await;
    alice.store.forget_person(&bob_id).expect("forgotten");
    alice.store.save().await.unwrap();
    assert!(alice.store.state().is_blocked(BOB), "the block stays");
    common::until_probe("the ChatContact to go", &alice.store, || async {
        let contacts = ac.get("ChatContact", None).await;
        (!contacts.iter().any(|c| c["identity"] == json!(BOB))).then_some(())
    })
    .await;

    // No ChatContact shows for him, after a restart too.
    alice.stop().await;
    let again = Running::start(&alice_config).await;
    let ac = again.client().await;
    let shown = ac.get("ChatContact", None).await;
    assert!(
        !shown.iter().any(|c| c["identity"] == json!(BOB)),
        "no contact for the blocked user: {shown:#?}"
    );
    assert!(again.store.state().is_blocked(BOB), "the block survived");

    // Created again, the contact is blocked.
    let made = ac.create("ChatContact", json!({"identity": BOB})).await;
    let bob_id = made["id"].as_str().unwrap().to_owned();
    let back = common::until_probe("the contact made again, blocked", &again.store, || async {
        ac.get("ChatContact", Some(vec![&bob_id]))
            .await
            .into_iter()
            .find(|c| c["blocked"] == json!(true))
    })
    .await;
    assert_eq!(back["identity"], json!(BOB), "{back:#?}");
    assert!(again.store.state().is_blocked(BOB));

    // Unblocking it is the explicit unblock.
    ac.call(
        "ChatContact/set",
        json!({"update": {&bob_id: {"blocked": false}}}),
    )
    .await;
    common::until_store("the unblock", &again.store, |s| !s.state().is_blocked(BOB)).await;
    again.stop().await;
}
