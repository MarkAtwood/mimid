//! MIMI read receipts and delivery receipts in the store
//! (draft-mahy-mimi-message-status-02; decision mimid-1wgh.11.11.4).
//!
//! Oracles: a report from another member fills the sent message's
//! `deliveryReceipts`; an own client's report sets `read_at`; a read
//! through `ReadPosition` queues a report that `Store::sync` sends
//! silently; `receiptSharing` and a forbidden
//! `status_notification_policy` suppress it; pending receipts survive
//! reopening the store's database.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimi_content::{
    Disposition, Extensions, MESSAGE_STATUS_CONTENT_TYPE, MessageId, MessageStatus,
    MessageStatusReport, MimiContent, NestedPart, Part, PerMessageStatus,
};
use mimi_room_policy::{Optionality, StatusNotificationPolicy};
use mimid_agent_core::{Agent, AgentConfig, HostOptions};
use mimid_agent_store::record::{Key, MessageExpiry, Octets};
use mimid_agent_store::sync::now_ms;
use mimid_agent_store::{InvitePolicy, Store};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::stream::{self, StreamOptions};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";

struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    changes: common::Changes,
}

async fn server(dir: &Path, users: &[&'static str]) -> Server {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = mimid_server::store::Store::open_without_fsync(&dir.join("mimid.sqlite"), &domain)
        .await
        .unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let peers = || PeerClient::new(&domain, BTreeMap::new()).unwrap();
    let key_packages = Arc::new(KeyPackages::new(
        store.clone(),
        domain.clone(),
        Arc::clone(&clock),
    ));
    let follower = Arc::new(
        Follower::new(domain.clone(), store.clone(), Arc::clone(&clock))
            .with_peers(peers())
            .with_key_packages(Arc::clone(&key_packages)),
    );
    let fanout = Fanout::new(
        store.clone(),
        domain.clone(),
        peers(),
        Arc::clone(&follower),
        Arc::clone(&clock),
    )
    .spawn();
    let hub = Arc::new(
        Hub::open(store.clone(), domain.clone(), Arc::clone(&clock))
            .await
            .unwrap()
            .with_fanout(fanout)
            .with_peers(peers())
            .with_local_key_material(Arc::clone(&key_packages) as _),
    );
    follower
        .set_relay(Relay::new(Arc::clone(&hub), peers()))
        .unwrap();
    let mut tokens = BTreeMap::new();
    for user in users {
        let account = store.create_account(&domain, user, 1).await.unwrap();
        // This test is not about the provider's consent policy
        // (decision mimid-1wgh.369): keep pre-0040 implicit behaviour
        // so its invitations need no consent exchange.
        store
            .set_consent_mode(user, mimid_server::store::ConsentMode::Implicit)
            .await
            .unwrap();
        let token = store.issue_token(&account, 2).await.unwrap();
        tokens.insert(*user, token.expose_secret());
    }
    let stream_routes = stream::router(
        &base,
        store,
        Arc::clone(&hub),
        Arc::clone(&follower),
        StreamOptions::default(),
    )
    .unwrap();
    let changes = common::Changes::of(&follower);
    let app = router(directory(&base), hub, follower).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        base: base_text,
        tokens,
        changes,
    }
}

async fn agent(server: &Server, user: &'static str, dir: &Path) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir: dir.join(user.rsplit('/').next().unwrap()),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

async fn open(server: &Server, user: &'static str, dir: &Path) -> Store {
    let name = user.rsplit('/').next().unwrap();
    let blobs =
        mimid_agent_store::blobs::BlobStore::open(dir.join(format!("{name}-blobs"))).unwrap();
    let store = Store::new(agent(server, user, dir).await, InvitePolicy::Any).with_blobs(blobs);
    store.open_database().await.unwrap();
    store
}

/// Another device of `user`, with its own state directory and no blob
/// store: enough to join a room and send a status report.
async fn second_device(server: &Server, user: &'static str, dir: &Path, name: &str) -> Store {
    let mut agent = Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap();
    agent.publish_key_packages(1).await.unwrap();
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store
}

/// `second_device` joined to `room_uri` through the user's own rooms.
async fn joined_second_device(
    server: &Server,
    user: &'static str,
    dir: &Path,
    name: &str,
    room_uri: &str,
    changes: &common::Changes,
) -> Store {
    let store = second_device(server, user, dir, name).await;
    sync_until(&store, changes, "the second device joins", |store| {
        store.state().room_of_uri(room_uri).is_some()
    })
    .await;
    store
}

struct Pair {
    alice: Store,
    bob: Store,
    room_a: Key,
    room_b: Key,
    room_uri: String,
    changes: common::Changes,
}

async fn pair(server: &Server, dir: &Path) -> Pair {
    {
        let mut bob_agent = agent(server, BOB, dir).await;
        bob_agent.publish_key_packages(2).await.unwrap();
    }
    let alice = open(server, ALICE, dir).await;
    let bob = open(server, BOB, dir).await;
    let room = alice
        .create_room(alice.new_key(), "receipts", &[BOB.to_owned()])
        .await
        .unwrap();
    alice.save().await.unwrap();
    let mut watch = server.changes.watch(&bob);
    while bob.state().room_of_uri(&room.uri).is_none() {
        bob.sync().await.unwrap();
        if bob.state().room_of_uri(&room.uri).is_some() {
            break;
        }
        watch.again("bob to join the room").await;
    }
    let room_b = bob.state().room_of_uri(&room.uri).cloned().unwrap();
    Pair {
        alice,
        bob,
        room_a: room.key,
        room_b,
        room_uri: room.uri,
        changes: server.changes.clone(),
    }
}

async fn sync_until(
    store: &Store,
    changes: &common::Changes,
    what: &str,
    done: impl Fn(&Store) -> bool,
) {
    let mut watch = changes.watch(store);
    loop {
        store.sync().await.unwrap();
        if done(store) {
            return;
        }
        watch.again(what).await;
    }
}

fn key_of(store: &Store, body: &str) -> Option<Key> {
    store
        .state()
        .messages()
        .values()
        .find(|m| m.body == body)
        .map(|m| m.key.clone())
}

async fn send(pair: &Pair, from_alice: bool, text: &str) -> Key {
    let (store, room) = if from_alice {
        (&pair.alice, &pair.room_a)
    } else {
        (&pair.bob, &pair.room_b)
    };
    let key = store.new_key();
    store
        .send_with(key.clone(), room, text, &[], MessageExpiry::default())
        .await
        .unwrap();
    store.save().await.unwrap();
    key
}

async fn send_with_expiry(pair: &Pair, from_alice: bool, text: &str, expiry: MessageExpiry) -> Key {
    let (store, room) = if from_alice {
        (&pair.alice, &pair.room_a)
    } else {
        (&pair.bob, &pair.room_b)
    };
    let key = store.new_key();
    store
        .send_with(key.clone(), room, text, &[], expiry)
        .await
        .unwrap();
    store.save().await.unwrap();
    key
}

fn status_content(
    sender: &str,
    room: &str,
    statuses: Vec<(MessageId, MessageStatus)>,
) -> MimiContent {
    MimiContent {
        salt: [9; 16],
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: Extensions {
            sender_uri: Some(sender.to_owned()),
            room_uri: Some(room.to_owned()),
            other: BTreeMap::new(),
        },
        nested_part: NestedPart {
            disposition: Disposition::UNSPECIFIED,
            language: String::new(),
            part: Part::Single {
                content_type: MESSAGE_STATUS_CONTENT_TYPE.to_owned(),
                content: MessageStatusReport::new(
                    statuses
                        .into_iter()
                        .map(|(message_id, status)| PerMessageStatus { message_id, status })
                        .collect(),
                )
                .encode(),
            },
        },
    }
}

/// Sends a status report from `store`'s user. The agent's own echo is
/// not what is under test here; the recipient's application of it is.
async fn send_status(
    store: &Store,
    sender: &str,
    room: &str,
    statuses: Vec<(MessageId, MessageStatus)>,
) {
    let content = status_content(sender, room, statuses);
    let mut agent = store.agent().lock().await;
    agent.send_content_with(room, &content, true).await.unwrap();
}

fn id_of(store: &Store, key: &str) -> MessageId {
    MessageId(store.state().messages()[key].mimi_id.unwrap().0)
}

#[tokio::test]
async fn another_members_report_fills_delivery_receipts_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let key = send(&pair, true, "hello").await;
    sync_until(&pair.bob, &pair.changes, "bob stores hello", |store| {
        key_of(store, "hello").is_some()
    })
    .await;
    let mimi_id = id_of(&pair.alice, &key);

    // Bob sends delivered, then read, then unread, each in its own
    // report, as separate reports arriving in MLS order.
    send_status(
        &pair.bob,
        BOB,
        &pair.room_uri,
        vec![(mimi_id, MessageStatus::Delivered)],
    )
    .await;
    sync_until(&pair.alice, &pair.changes, "delivered receipt", |store| {
        store.state().messages()[&key]
            .delivery_receipts
            .values()
            .any(|receipt| receipt.delivered_at.is_some())
    })
    .await;
    let bob_key = pair.alice.state().person_of_user(BOB).cloned().unwrap();
    let receipt = pair.alice.state().messages()[&key].delivery_receipts[&bob_key].clone();
    assert!(receipt.delivered_at.is_some());
    assert_eq!(receipt.read_at, None);
    assert_eq!(receipt.read_disposition, None);
    let first_delivered = receipt.delivered_at;

    // A later delivered report does not move the first delivery time.
    send_status(
        &pair.bob,
        BOB,
        &pair.room_uri,
        vec![(mimi_id, MessageStatus::Delivered)],
    )
    .await;
    send(&pair, false, "marker").await;
    pair.bob.sync().await.unwrap();
    sync_until(&pair.alice, &pair.changes, "the marker", |store| {
        key_of(store, "marker").is_some()
    })
    .await;
    assert_eq!(
        pair.alice.state().messages()[&key].delivery_receipts[&bob_key].delivered_at,
        first_delivered
    );

    send_status(
        &pair.bob,
        BOB,
        &pair.room_uri,
        vec![(mimi_id, MessageStatus::Read)],
    )
    .await;
    sync_until(&pair.alice, &pair.changes, "read receipt", |store| {
        store.state().messages()[&key].delivery_receipts[&bob_key]
            .read_at
            .is_some()
    })
    .await;
    let receipt = pair.alice.state().messages()[&key].delivery_receipts[&bob_key].clone();
    assert!(receipt.delivered_at.is_some(), "read implies delivered");
    assert_eq!(receipt.read_disposition.as_deref(), Some("displayed"));

    send_status(
        &pair.bob,
        BOB,
        &pair.room_uri,
        vec![(mimi_id, MessageStatus::Unread)],
    )
    .await;
    sync_until(&pair.alice, &pair.changes, "unread report", |store| {
        store.state().messages()[&key].delivery_receipts[&bob_key]
            .read_at
            .is_none()
    })
    .await;
    let receipt = pair.alice.state().messages()[&key].delivery_receipts[&bob_key].clone();
    assert!(receipt.delivered_at.is_some(), "unread keeps delivery");
    assert_eq!(receipt.read_at, None);
    assert_eq!(receipt.read_disposition, None);
}

#[tokio::test]
async fn receipt_sharing_false_keeps_delivery_but_hides_read_state() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let key = send(&pair, true, "hello").await;
    let mimi_id = id_of(&pair.alice, &key);
    {
        let mut state = pair.alice.state();
        let room = state.room_mut(&pair.room_a).unwrap();
        room.ext.insert(
            "jmap".to_owned(),
            serde_json::json!({"receiptSharing": false}),
        );
    }
    send_status(
        &pair.bob,
        BOB,
        &pair.room_uri,
        vec![(mimi_id, MessageStatus::Read)],
    )
    .await;
    // A marker after the report makes it observable before the check.
    send(&pair, false, "marker").await;
    pair.bob.sync().await.unwrap();
    sync_until(&pair.alice, &pair.changes, "the marker", |store| {
        key_of(store, "marker").is_some()
    })
    .await;
    let state = pair.alice.state();
    let receipts = &state.messages()[&key].delivery_receipts;
    assert_eq!(receipts.len(), 1, "{receipts:?}");
    let receipt = receipts.values().next().unwrap();
    assert!(
        receipt.delivered_at.is_some(),
        "delivered is a delivery acknowledgement, not a read receipt"
    );
    assert_eq!(receipt.read_at, None, "read state is not shared");
    assert_eq!(receipt.read_disposition, None);
}

#[tokio::test]
async fn an_unresolved_id_is_ignored_and_a_malformed_report_is_not_stored() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let key = send(&pair, true, "hello").await;
    let before = pair.alice.state().messages()[&key].clone();

    send_status(
        &pair.bob,
        BOB,
        &pair.room_uri,
        vec![(MessageId([0x5a; 32]), MessageStatus::Read)],
    )
    .await;
    // A malformed report: its part is a status media type but the CBOR
    // is not a report. It must not appear as a message.
    let bad = MimiContent {
        salt: [4; 16],
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: Extensions {
            sender_uri: Some(BOB.to_owned()),
            room_uri: Some(pair.room_uri.clone()),
            other: BTreeMap::new(),
        },
        nested_part: NestedPart {
            disposition: Disposition::UNSPECIFIED,
            language: String::new(),
            part: Part::Single {
                content_type: MESSAGE_STATUS_CONTENT_TYPE.to_owned(),
                content: vec![0x81, 0x82, 0x58, 0x20],
            },
        },
    };
    let bad_id = MessageId::compute(
        BOB,
        &pair.room_uri,
        &bad.encode().expect("bad content encodes"),
        &bad.salt,
    )
    .unwrap();
    pair.bob
        .agent()
        .lock()
        .await
        .send_content_with(&pair.room_uri, &bad, true)
        .await
        .unwrap();
    // A marker after both reports: once it is here, everything sent
    // before it has been delivered too.
    send(&pair, false, "marker").await;
    sync_until(&pair.alice, &pair.changes, "the marker", |store| {
        key_of(store, "marker").is_some()
    })
    .await;

    let state = pair.alice.state();
    assert_eq!(
        state.messages()[&key],
        before,
        "unresolved ID changed nothing"
    );
    assert_eq!(
        state
            .messages()
            .values()
            .filter(|m| m.body == "marker")
            .count(),
        1
    );
    assert!(
        !state
            .messages()
            .values()
            .any(|m| m.mimi_id == Some(Octets([0x5a; 32]))),
        "the unresolved status report itself was stored as a message"
    );
    assert!(
        !state
            .messages()
            .values()
            .any(|m| m.mimi_id == Some(Octets(bad_id.0))),
        "the malformed status report was stored as a message"
    );
}

#[tokio::test]
async fn read_position_queues_a_receipt_and_sync_sends_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let key = send(&pair, true, "read me").await;
    sync_until(&pair.bob, &pair.changes, "bob stores read me", |store| {
        key_of(store, "read me").is_some()
    })
    .await;
    let bob_key = key_of(&pair.bob, "read me").expect("bob stored it");
    let at = now_ms();
    pair.bob.set_read_position(
        pair.bob.new_key(),
        pair.room_b.clone(),
        Some(bob_key.clone()),
        Some(at),
    );
    let pending = pair.bob.state().pending_receipts.clone();
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert_eq!(
        pending[0].message,
        pair.bob.state().messages()[&bob_key].mimi_id.unwrap()
    );
    pair.bob.save().await.unwrap();

    pair.bob.sync().await.unwrap();
    assert!(pair.bob.state().pending_receipts.is_empty());

    sync_until(&pair.alice, &pair.changes, "bob's read receipt", |store| {
        store.state().messages()[&key]
            .delivery_receipts
            .values()
            .any(|receipt| receipt.read_at.is_some())
    })
    .await;
    let alice_bob = pair.alice.state().person_of_user(BOB).cloned().unwrap();
    assert!(
        pair.alice.state().messages()[&key].delivery_receipts[&alice_bob]
            .read_at
            .is_some()
    );
}

#[tokio::test]
async fn receipt_sharing_false_suppresses_the_outbound_report() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let key = send(&pair, true, "quietly read").await;
    sync_until(
        &pair.bob,
        &pair.changes,
        "bob stores quietly read",
        |store| key_of(store, "quietly read").is_some(),
    )
    .await;
    let bob_key = key_of(&pair.bob, "quietly read").unwrap();
    {
        let mut state = pair.bob.state();
        let room = state.room_mut(&pair.room_b).unwrap();
        room.ext.insert(
            "jmap".to_owned(),
            serde_json::json!({"receiptSharing": false}),
        );
    }
    pair.bob.mark_read(&bob_key, now_ms());
    assert!(pair.bob.state().pending_receipts.is_empty());
    pair.bob.sync().await.unwrap();
    // The marker makes any earlier report observable before the check.
    send(&pair, false, "marker").await;
    pair.bob.sync().await.unwrap();
    sync_until(&pair.alice, &pair.changes, "the marker", |store| {
        key_of(store, "marker").is_some()
    })
    .await;
    assert!(
        pair.alice.state().messages()[&key]
            .delivery_receipts
            .is_empty()
    );
}

#[tokio::test]
async fn a_forbidden_room_sends_no_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let policy = StatusNotificationPolicy {
        delivery_notifications: Optionality::Optional,
        read_receipts: Optionality::Forbidden,
    };
    let room_uri = pair
        .alice
        .agent()
        .lock()
        .await
        .host_room(&HostOptions {
            status_notifications: Some(policy),
            ..HostOptions::named("no receipts")
        })
        .await
        .unwrap();
    pair.alice.save().await.unwrap();
    sync_until(&pair.alice, &pair.changes, "the policy room", |store| {
        store.state().room_of_uri(&room_uri).is_some()
    })
    .await;
    let room_a = pair.alice.state().room_of_uri(&room_uri).cloned().unwrap();
    pair.alice
        .agent()
        .lock()
        .await
        .invite(&room_uri, BOB)
        .await
        .unwrap();
    {
        let mut watch = pair.changes.watch(&pair.bob);
        loop {
            pair.bob.sync().await.unwrap();
            if pair.bob.state().room_of_uri(&room_uri).is_some() {
                break;
            }
            watch.again("bob joins the policy room").await;
        }
    }
    assert_eq!(
        pair.bob
            .agent()
            .lock()
            .await
            .status_notification_policy(&room_uri)
            .unwrap()
            .read_receipts,
        Optionality::Forbidden
    );

    let key = pair.alice.new_key();
    pair.alice
        .send_with(
            key.clone(),
            &room_a,
            "no receipt for this",
            &[],
            MessageExpiry::default(),
        )
        .await
        .unwrap();
    pair.alice.save().await.unwrap();
    let bob_key = {
        let mut watch = pair.changes.watch(&pair.bob);
        loop {
            pair.bob.sync().await.unwrap();
            if let Some(key) = key_of(&pair.bob, "no receipt for this") {
                break key;
            }
            watch.again("bob stores the policy-room message").await;
        }
    };
    pair.bob.mark_read(&bob_key, now_ms());
    assert_eq!(pair.bob.state().pending_receipts.len(), 1);
    pair.bob.sync().await.unwrap();
    assert!(
        pair.bob.state().pending_receipts.is_empty(),
        "a forbidden room's queued receipt is dropped, not sent"
    );
    send(&pair, false, "marker").await;
    pair.bob.sync().await.unwrap();
    sync_until(&pair.alice, &pair.changes, "the marker", |store| {
        key_of(store, "marker").is_some()
    })
    .await;
    assert!(
        pair.alice.state().messages()[&key]
            .delivery_receipts
            .is_empty()
    );
}

#[tokio::test]
async fn pending_receipts_survive_reopening_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let key = send(&pair, true, "read before restart").await;
    sync_until(
        &pair.bob,
        &pair.changes,
        "bob stores read before restart",
        |store| key_of(store, "read before restart").is_some(),
    )
    .await;
    let bob_key = key_of(&pair.bob, "read before restart").unwrap();
    pair.bob.mark_read(&bob_key, now_ms());
    assert_eq!(pair.bob.state().pending_receipts.len(), 1);
    pair.bob.save().await.unwrap();
    let pending = pair.bob.state().pending_receipts.clone();

    drop(pair.bob);
    let bob = open(&server, BOB, dir.path()).await;
    assert_eq!(bob.state().pending_receipts, pending);
    let room_b = bob
        .state()
        .room_of_uri(&pair.room_uri)
        .cloned()
        .expect("bob's room survives too");
    assert!(bob.state().rooms().contains_key(&room_b));
    bob.sync().await.unwrap();
    assert!(bob.state().pending_receipts.is_empty());

    sync_until(
        &pair.alice,
        &pair.changes,
        "the restarted receipt",
        |store| {
            store.state().messages()[&key]
                .delivery_receipts
                .values()
                .any(|receipt| receipt.read_at.is_some())
        },
    )
    .await;
    let alice_bob = pair.alice.state().person_of_user(BOB).cloned().unwrap();
    assert!(
        pair.alice.state().messages()[&key].delivery_receipts[&alice_bob]
            .read_at
            .is_some()
    );
}

#[tokio::test]
async fn an_own_client_read_needs_no_share_reads_and_sends_no_duplicate() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let key = send(&pair, true, "read on another device").await;
    let mimi_id = id_of(&pair.alice, &key);
    let bob_key = {
        let mut watch = pair.changes.watch(&pair.bob);
        loop {
            pair.bob.sync().await.unwrap();
            if let Some(key) = key_of(&pair.bob, "read on another device") {
                break key;
            }
            watch.again("bob stores the message").await;
        }
    };
    assert!(!pair.bob.share_reads(), "off by default");

    let bob2 = joined_second_device(
        &server,
        BOB,
        dir.path(),
        "bob-second",
        &pair.room_uri,
        &pair.changes,
    )
    .await;
    send_status(
        &bob2,
        BOB,
        &pair.room_uri,
        vec![(mimi_id, MessageStatus::Read)],
    )
    .await;
    sync_until(&pair.bob, &pair.changes, "the own-client read", |store| {
        store.state().messages()[&bob_key].read_at.is_some()
    })
    .await;
    let state = pair.bob.state();
    let message = &state.messages()[&bob_key];
    assert_eq!(message.read_disposition.as_deref(), Some("displayed"));
    // The client that read it sent the report; this device sends none.
    assert!(state.pending_receipts.is_empty());
}

#[tokio::test]
async fn an_own_client_read_burns_a_burn_on_read_message() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let key = send_with_expiry(
        &pair,
        true,
        "burn from another device",
        MessageExpiry {
            burn_on_read: true,
            ..MessageExpiry::default()
        },
    )
    .await;
    let mimi_id = id_of(&pair.alice, &key);
    let bob_key = {
        let mut watch = pair.changes.watch(&pair.bob);
        loop {
            pair.bob.sync().await.unwrap();
            if let Some(key) = key_of(&pair.bob, "burn from another device") {
                break key;
            }
            watch.again("bob stores the burn-on-read message").await;
        }
    };
    let bob2 = joined_second_device(
        &server,
        BOB,
        dir.path(),
        "bob-second",
        &pair.room_uri,
        &pair.changes,
    )
    .await;
    send_status(
        &bob2,
        BOB,
        &pair.room_uri,
        vec![(mimi_id, MessageStatus::Read)],
    )
    .await;
    sync_until(&pair.bob, &pair.changes, "the own-client burn", |store| {
        !store.state().messages().contains_key(&bob_key)
    })
    .await;
    assert!(!pair.bob.state().messages().contains_key(&bob_key));
    assert!(pair.bob.state().pending_receipts.is_empty());
}

#[tokio::test]
async fn an_own_client_read_starts_an_expiry_after_reading() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let key = send_with_expiry(
        &pair,
        true,
        "expires after reading",
        MessageExpiry {
            expires_after_read_seconds: Some(60),
            ..MessageExpiry::default()
        },
    )
    .await;
    let mimi_id = id_of(&pair.alice, &key);
    let bob_key = {
        let mut watch = pair.changes.watch(&pair.bob);
        loop {
            pair.bob.sync().await.unwrap();
            if let Some(key) = key_of(&pair.bob, "expires after reading") {
                break key;
            }
            watch.again("bob stores the expiring message").await;
        }
    };
    let bob2 = joined_second_device(
        &server,
        BOB,
        dir.path(),
        "bob-second",
        &pair.room_uri,
        &pair.changes,
    )
    .await;
    send_status(
        &bob2,
        BOB,
        &pair.room_uri,
        vec![(mimi_id, MessageStatus::Read)],
    )
    .await;
    sync_until(&pair.bob, &pair.changes, "the own-client read", |store| {
        store.state().messages()[&bob_key].read_at.is_some()
    })
    .await;
    let state = pair.bob.state();
    let message = &state.messages()[&bob_key];
    let read_at = message.read_at.unwrap();
    assert_eq!(message.read_disposition.as_deref(), Some("displayed"));
    assert!(state.pending_receipts.is_empty());
    drop(state);
    assert_eq!(pair.bob.next_expiry(), Some(read_at + 60_000));
}
