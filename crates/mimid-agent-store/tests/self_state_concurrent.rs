//! Concurrent changes to one self-state register (docs/design/self-room.md
//! §5.2; bead mimid-esdx; decision mimid-1wgh.350), with two of alice's
//! devices, a laptop and a phone, on one in-process mimid server, each a
//! store over its own agent, synced by hand. The phone is "offline" while
//! it is not synced: what it does then is queued and goes when it next
//! syncs, stamped by the hub then.
//!
//! - The decision's case: the phone unblocks carol offline; meanwhile the
//!   laptop unblocks and blocks her again; the phone's unblock, made
//!   against the older block and stamped last, does not lift the
//!   laptop's block, on either device.
//! - An unblock made while this device's own block is still queued
//!   lifts it, though the block may leave in an earlier message than the
//!   unblock (bead mimid-c8du).
//! - A rename collision: the phone renames carol offline, the laptop
//!   renames her too; the phone's, stamped last, wins on both, and the
//!   laptop, which showed its own name, is told once which name replaced
//!   which. A rename made after seeing the other is a plain one.
//!
//! Oracles: the hub's order (each device's ops are sent only when it
//! syncs, so the phone's op is stamped after the laptop's); the rule of
//! decision mimid-1wgh.350, by which under last-writer-wins alone the
//! phone's unblock would have won.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_core::{Agent, AgentConfig};
use mimid_agent_store::record::NoticeKind;
use mimid_agent_store::self_state::codec::{Base, Op, SelfState, Version};
use mimid_agent_store::self_state::merge::{Key, SelfStateTable};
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
const CAROL: &str = "mimi://a.example/u/carol";

/// A running server: its base URL, its store and alice's token.
struct Server {
    base: String,
    store: mimid_server::store::Store,
    token: String,
    /// What a wait is woken by.
    changes: common::Changes,
}

/// a.example's stack as mimid-server's `main.rs` wires it, on
/// `127.0.0.1:0`, with an account for alice (as self_state_snapshot.rs).
async fn server(dir: &Path) -> Server {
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
    let account = store.create_account(&domain, ALICE, 1).await.unwrap();
    let token = store
        .issue_token(&account, 2)
        .await
        .unwrap()
        .expose_secret();
    let stream_routes = stream::router(
        &base,
        store.clone(),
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
        store,
        token,
        changes,
    }
}

/// alice's device whose state is under `dir/name`, with `[self_room]
/// enabled` and a snapshot for a new leaf sent at once.
async fn device(server: &Server, dir: &Path, name: &str) -> Store {
    let mut agent = Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.token.clone(),
        user_uri: ALICE.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap();
    agent.set_self_room_enabled(true);
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store.set_snapshot_jitter(Duration::ZERO);
    store
}

/// Whether the server records `room` as accepted by alice (decision
/// mimid-1wgh.63), so that her other devices find it.
async fn accepted(server: &Server, room: &str) -> bool {
    let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
    chats.into_iter().any(|chat| {
        chat.room_id == room
            && chat.private_metadata.as_deref().is_some_and(|text| {
                let value: serde_json::Value = serde_json::from_str(text).unwrap();
                value["mimid.reviewcommit.com"] == serde_json::json!({"accepted": true})
            })
    })
}

/// Syncs each of `stores` in turn until `ready` holds, woken by the
/// server, by what any of them wrote, and at the soonest snapshot one of
/// them has due (as self_state_snapshot.rs); every sync's report must be
/// free of problems.
async fn settle(
    server: &Server,
    what: &str,
    stores: &[&Store],
    mut ready: impl AsyncFnMut() -> bool,
) {
    let mut watch = server.changes.watch_all(stores);
    watch
        .until_due(what, stores, async || {
            for store in stores {
                let report = store.sync().await.unwrap();
                assert!(report.problems.is_empty(), "{what}: {:?}", report.problems);
            }
            if ready().await {
                common::Outcome::Ready(())
            } else {
                common::Outcome::Waiting
            }
        })
        .await;
}

async fn self_room(store: &Store) -> Option<String> {
    store.agent().lock().await.self_room()
}

/// Nothing of `store`'s own is queued or on its way through the self
/// room.
fn quiet(store: &Store) -> bool {
    let state = store.state();
    state.self_state_queue.is_empty() && state.unechoed_ops.is_empty()
}

/// `store`'s person record of `user`: (key, display name, blocked).
fn person(store: &Store, user: &str) -> Option<(String, Option<String>, bool)> {
    store
        .state()
        .people()
        .values()
        .find(|p| p.user == user)
        .map(|p| (p.key.clone(), p.display_name.clone(), p.blocked))
}

/// The entry `store`'s table holds for `key`: its version and op.
fn register(store: &Store, key: &Key) -> Option<(Version, Op)> {
    store
        .self_state()
        .get(key)
        .map(|e| (e.version(), e.entry.clone()))
}

/// The NameReplaced notices `store` holds: (replaced, by).
fn names_replaced(store: &Store) -> Vec<(String, String)> {
    store
        .state()
        .messages()
        .values()
        .filter_map(|m| match &m.notice {
            Some(NoticeKind::NameReplaced { replaced, by, .. }) => {
                Some((replaced.clone(), by.clone()))
            }
            _ => None,
        })
        .collect()
}

/// The laptop, which made the self room, and the phone, joined to it,
/// both holding carol as a contact named "Carol", nothing on its way.
async fn laptop_and_phone(server: &Server, dir: &Path) -> (Store, Store) {
    let laptop = device(server, dir, "laptop").await;
    let mut room = None;
    settle(
        server,
        "the laptop's self room, recorded accepted",
        &[&laptop],
        async || {
            room = self_room(&laptop).await;
            match &room {
                Some(room) => accepted(server, room).await,
                None => false,
            }
        },
    )
    .await;
    let room = room.unwrap();
    laptop.add_person(laptop.new_key(), CAROL, Some("Carol".to_owned()));
    let phone = device(server, dir, "phone").await;
    let contact = Key::Contact(CAROL.to_owned());
    settle(
        server,
        "the phone in the self room, carol named on both",
        &[&laptop, &phone],
        async || {
            self_room(&phone).await.as_deref() == Some(room.as_str())
                && quiet(&laptop)
                && quiet(&phone)
                && person(&phone, CAROL).and_then(|p| p.1).as_deref() == Some("Carol")
                && register(&phone, &contact) == register(&laptop, &contact)
        },
    )
    .await;
    (laptop, phone)
}

/// Syncs `store` alone until nothing of its own is on its way.
async fn sync_alone(server: &Server, what: &str, store: &Store) {
    settle(server, what, &[store], async || quiet(store)).await;
}

/// Decision mimid-1wgh.350's case: an unblock made offline, stamped
/// after a block made elsewhere since, does not lift it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unblock_made_offline_loses_to_a_block_made_since_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let (laptop, phone) = laptop_and_phone(&server, dir).await;
    let key = Key::Block(CAROL.to_owned());
    let (laptop_carol, _, _) = person(&laptop, CAROL).unwrap();
    let (phone_carol, _, _) = person(&phone, CAROL).unwrap();

    // Both see carol blocked.
    assert!(laptop.block_person(&laptop_carol, true));
    sync_alone(&server, "the laptop's block echoed", &laptop).await;
    let blocked_at = register(&laptop, &key).unwrap().0;
    settle(&server, "the phone has the block", &[&phone], async || {
        register(&phone, &key).is_some_and(|(v, _)| v == blocked_at)
            && person(&phone, CAROL).is_some_and(|p| p.2)
    })
    .await;

    // The phone, offline, unblocks: queued, made against the block.
    assert!(phone.block_person(&phone_carol, false));
    let queued = phone.state().self_state_queue.clone();
    assert_eq!(queued.len(), 1);
    // The laptop unblocks and blocks again, each sent and echoed.
    assert!(laptop.block_person(&laptop_carol, false));
    sync_alone(&server, "the laptop's unblock echoed", &laptop).await;
    assert!(laptop.block_person(&laptop_carol, true));
    sync_alone(&server, "the laptop's second block echoed", &laptop).await;
    let reblocked_at = register(&laptop, &key).unwrap().0;

    // The phone comes back: its unblock is stamped after the laptop's
    // block, which it did not see.
    sync_alone(&server, "the phone's unblock echoed", &phone).await;
    let (phone_version, phone_op) = register(&phone, &key).unwrap();
    assert!(phone_version > reblocked_at, "stamped last");
    let Op::Block(entry) = phone_op else {
        panic!("a block register")
    };
    assert!(entry.blocked, "the laptop's block holds on the phone");
    assert_eq!(entry.base, Some(Base::Held(reblocked_at)), "and decides");
    assert!(
        person(&phone, CAROL).unwrap().2,
        "the phone's record follows its register"
    );
    settle(
        &server,
        "the laptop has the phone's unblock",
        &[&laptop, &phone],
        async || register(&laptop, &key) == register(&phone, &key),
    )
    .await;
    assert!(person(&laptop, CAROL).unwrap().2, "blocked on the laptop");
    assert!(laptop.state().is_blocked(CAROL) && phone.state().is_blocked(CAROL));
}

/// A rename made offline without seeing the other device's wins as the
/// later, and the device that showed the replaced name is told once; a
/// rename made after seeing it raises nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rename_collision_is_noticed_once_where_the_name_changed() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let (laptop, phone) = laptop_and_phone(&server, dir).await;
    let key = Key::Contact(CAROL.to_owned());
    let (laptop_carol, _, _) = person(&laptop, CAROL).unwrap();
    let (phone_carol, _, _) = person(&phone, CAROL).unwrap();

    // The phone, offline, renames her; the laptop does too, and sends.
    assert!(phone.rename_person(&phone_carol, Some("Robin".to_owned())));
    assert!(laptop.rename_person(&laptop_carol, Some("Caz".to_owned())));
    sync_alone(&server, "the laptop's rename echoed", &laptop).await;
    // The phone comes back: its rename, stamped later, wins there; it
    // never showed "Caz", so it is told nothing.
    sync_alone(&server, "the phone's rename echoed", &phone).await;
    assert_eq!(person(&phone, CAROL).unwrap().1.as_deref(), Some("Robin"));
    assert!(names_replaced(&phone).is_empty());
    // The laptop, showing "Caz", gets "Robin" and the notice, once.
    settle(
        &server,
        "the laptop has the phone's rename",
        &[&laptop, &phone],
        async || register(&laptop, &key) == register(&phone, &key),
    )
    .await;
    assert_eq!(person(&laptop, CAROL).unwrap().1.as_deref(), Some("Robin"));
    let notice = vec![("Caz".to_owned(), "Robin".to_owned())];
    assert_eq!(names_replaced(&laptop), notice);
    laptop.sync().await.unwrap();
    phone.sync().await.unwrap();
    assert_eq!(names_replaced(&laptop), notice, "once");

    // A rename made after seeing "Robin" is a plain rename on the phone.
    assert!(laptop.rename_person(&laptop_carol, Some("Cee".to_owned())));
    sync_alone(&server, "the laptop's second rename echoed", &laptop).await;
    settle(
        &server,
        "the phone has the second rename",
        &[&phone],
        async || register(&phone, &key) == register(&laptop, &key),
    )
    .await;
    assert_eq!(person(&phone, CAROL).unwrap().1.as_deref(), Some("Cee"));
    assert!(names_replaced(&phone).is_empty());
    assert_eq!(names_replaced(&laptop), notice);
}

/// Bead mimid-c8du: an op made while this device's own earlier op for the
/// key is still in its queue, not yet sent, takes no base from the table,
/// which does not hold the queued op; with one it would be concurrent
/// with it. The sending loop keeps the queue's first message there until
/// the outbox has it, so an unblock made while that block is being sent
/// goes in a message of its own after it, and with a base every device
/// would merge the block as unseen by the unblock and keep carol blocked.
///
/// Oracle: decision mimid-1wgh.350, an unblock lifts every block it saw,
/// and the user saw their own block; the two queued ops are merged into
/// an empty table as two messages in the order made, as the hub would
/// stamp them, which is the order the race sends them in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unblock_made_while_this_devices_block_is_queued_lifts_it() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let laptop = device(&server, dir, "laptop").await;
    settle(&server, "the laptop's self room", &[&laptop], async || {
        self_room(&laptop).await.is_some()
    })
    .await;
    let carol = laptop.new_key();
    laptop.add_person(carol.clone(), CAROL, None);
    sync_alone(&server, "carol's contact echoed", &laptop).await;
    let key = Key::Block(CAROL.to_owned());
    assert_eq!(register(&laptop, &key), None, "no block register yet");

    // Blocked, and unblocked before the block has gone.
    assert!(laptop.block_person(&carol, true));
    assert!(laptop.block_person(&carol, false));
    let queued: Vec<Op> = laptop
        .state()
        .self_state_queue
        .iter()
        .flat_map(|message| {
            let body = mimid_agent_store::blobs::unhex(message.body()).unwrap();
            match SelfState::decode(&body).unwrap() {
                SelfState::Ops(ops) => ops,
                SelfState::Snapshot(_) => panic!("ops queued"),
            }
        })
        .collect();
    let [Op::Block(block), Op::Block(unblock)] = queued.as_slice() else {
        panic!("a block and an unblock queued: {queued:?}")
    };
    assert!(block.blocked && !unblock.blocked);

    // Sent apart, block first: the unblock lifts it.
    let version = |at: u64| Version {
        accepted_at: at,
        message_id: mimi_content::MessageId([u8::try_from(at).unwrap(); 32]),
    };
    let mut table = SelfStateTable::new();
    let _ = table.apply_ops(version(1), &queued[..1]);
    let _ = table.apply_ops(version(2), &queued[1..]);
    let Some(Op::Block(merged)) = table.get(&key).map(|e| e.entry.clone()) else {
        panic!("a block register")
    };
    assert!(
        !merged.blocked,
        "the unblock saw the block it follows: {unblock:?}"
    );
}
