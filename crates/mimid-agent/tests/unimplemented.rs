//! A property this server does not implement is refused, not stored and
//! echoed (bead mimid-1wgh.156).
//!
//! A record's `ext["jmap"]` holds what the record's rendering does not
//! give, and every read lays it back over the rendering. For a property
//! mimid stores on the client's behalf that is the implementation; for
//! one the specification gives behaviour to that mimid has not built it
//! is a report of success with nothing behind it, which is how
//! `ChatContact.blocked` read back `true` while dropping no message
//! (bead mimid-1wgh.155).
//!
//! The refusals below come from two layers, which a client cannot tell
//! apart and should not have to: crate-jmap refuses a create that
//! carries a server-set property (RFC 8620 §5.3), and mimid refuses the
//! client-settable ones it does not implement
//! (`mimid_agent_jmap`'s `writable`). Each type served is here, so the
//! claim is about the rule and not about one property.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, Client, Running, config, server};
use serde_json::{Value, json};

/// The `notCreated` entry of a `/set` create of one object `k`, which
/// must be `invalidProperties` naming `property`.
async fn refused_create(client: &Client, type_name: &str, object: Value, property: &str) {
    let answer = client
        .call(
            &format!("{type_name}/set"),
            json!({"create": {"k": object}}),
        )
        .await;
    let refusal = &answer["notCreated"]["k"];
    assert_eq!(
        refusal["type"],
        json!("invalidProperties"),
        "{type_name}.{property} was not refused: {answer:#}"
    );
    assert_eq!(
        refusal["properties"],
        json!([property]),
        "the refusal did not name {type_name}.{property}: {answer:#}"
    );
    assert_eq!(answer["created"], json!(null), "{answer:#}");
}

/// Every served type refuses a property it does not implement, naming
/// it, and nothing of the refused write is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unimplemented_property_is_refused_and_named() {
    let dir = tempfile::tempdir().unwrap();
    let a = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let ac = alice.client().await;

    // ChatContact: presence is server-set, and mimid has no source for
    // another user's availability. The same holds for lastActiveAt,
    // statusText, statusEmoji and endpoints.
    refused_create(
        &ac,
        "ChatContact",
        json!({"identity": BOB, "presence": "online"}),
        "presence",
    )
    .await;
    let bob = ac.create("ChatContact", json!({"identity": BOB})).await;
    let bob_id = bob["id"].as_str().expect("an id").to_owned();

    // Chat: a description is MLS group state the agent does not set, so
    // accepting it would show this client a description no other member
    // of the room can see.
    refused_create(
        &ac,
        "Chat",
        json!({"kind": "group", "name": "a room", "description": "nobody else sees this"}),
        "description",
    )
    .await;
    let chat = ac
        .create("Chat", json!({"kind": "group", "name": "a room"}))
        .await;
    let chat_id = chat["id"].as_str().expect("an id").to_owned();
    assert_eq!(chat["description"], json!(null), "{chat:#}");

    // The same property on an update, where the lie would have outlived
    // every restart.
    let answer = ac
        .call(
            "Chat/set",
            json!({"update": {&chat_id: {"description": "nor this"}}}),
        )
        .await;
    assert!(
        answer["notUpdated"][&chat_id].is_object(),
        "the update was not refused: {answer:#}"
    );
    assert_eq!(
        answer["notUpdated"][&chat_id]["properties"],
        json!(["description"]),
        "{answer:#}"
    );
    let back = ac.get("Chat", Some(vec![&chat_id])).await;
    assert_eq!(
        back[0]["description"],
        json!(null),
        "the refused description was kept: {back:#?}"
    );

    // Message: metadata is shared with the room's other members
    // (draft-ietf-jmap-metadata-05 §3.2), who would never receive it.
    refused_create(
        &ac,
        "Message",
        json!({"chatId": chat_id, "body": "hello", "sentAt": "2026-11-28T00:00:00Z",
               "metadata": {"seen-by-nobody": true}}),
        "metadata",
    )
    .await;

    // ReadPosition: no property of one reaches the mechanism at all,
    // because a client may not create one here. The record is the
    // server's, made and moved as messages are read, so there is nothing
    // for a client to write and have given back.
    let answer = ac
        .call(
            "ReadPosition/set",
            json!({"create": {"k": {"chatId": chat_id,
                   "lastReadAt": "2026-11-28T00:00:00Z"}}}),
        )
        .await;
    assert_eq!(
        answer["notCreated"]["k"]["type"],
        json!("forbidden"),
        "a client created a ReadPosition: {answer:#}"
    );

    // ChatBan: bannedBy is server-set, the moderator the server
    // authenticated.
    refused_create(
        &ac,
        "ChatBan",
        json!({"chatId": chat_id, "userId": bob_id, "bannedBy": bob_id}),
        "bannedBy",
    )
    .await;

    alice.stop().await;
}
