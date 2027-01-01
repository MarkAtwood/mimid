//! Migration into the self room (docs/design/self-room.md §9, §10; bead
//! mimid-7n7n.23.11; decisions mimid-1wgh.238, mimid-1wgh.255,
//! mimid-1wgh.256), with alice's devices on one in-process mimid server,
//! each a store synced by hand. Each device holds its state from before
//! it had a self room, made by user actions before its first sync:
//!
//! - two devices with disjoint blocks end with the union;
//! - a user blocked and then forgotten on one device is blocked on both;
//! - two names for one contact converge on the last device's, and the
//!   device whose name lost is told once: not again after a restart, and
//!   not when a third device's join makes both send snapshots; neither
//!   the winner nor a device that only received the name is told;
//! - a device migrates once: restarted, it sends nothing more;
//! - with `[self_room] enabled` false nothing migrates.
//!
//! Oracles: each device's records as the user set them before its first
//! sync; the server's own record of the application messages sent into
//! the self room (`follower_events`); §9's rules (union of blocks, the
//! last device's name).

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_core::{Agent, AgentConfig};
use mimid_agent_store::record::{NoticeKind, Sender};
use mimid_agent_store::self_state::merge::Key;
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
use mimid_server::store::FanoutKind;
use mimid_server::stream::{self, StreamOptions};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";
const CAROL: &str = "mimi://a.example/u/carol";
const DAVE: &str = "mimi://a.example/u/dave";
const ERIN: &str = "mimi://a.example/u/erin";

/// A running server: its base URL, its store and alice's token.
struct Server {
    base: String,
    store: mimid_server::store::Store,
    token: String,
    /// What a wait is woken by.
    changes: common::Changes,
}

/// a.example's stack as mimid-server's `main.rs` wires it, on
/// `127.0.0.1:0`, with an account for alice (as self_state_reads.rs).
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
/// enabled` as `enabled`; a snapshot for a new leaf goes at once.
async fn device(server: &Server, dir: &Path, name: &str, enabled: bool) -> Store {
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
    agent.set_self_room_enabled(enabled);
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store.set_snapshot_jitter(Duration::ZERO);
    store
}

/// Syncs `stores` until `ready` holds, woken by the server or by what
/// `stores[0]` wrote ([`common::Watch::again`]).
async fn settle(
    server: &Server,
    what: &str,
    stores: &[&Store],
    mut ready: impl AsyncFnMut() -> bool,
) {
    let mut watch = server.changes.watch(stores[0]);
    watch
        .until(what, async || {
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

/// The rooms the server records as accepted by alice (decision
/// mimid-1wgh.63): what another device of hers finds and joins.
async fn accepted_rooms(server: &Server) -> Vec<String> {
    let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
    chats
        .into_iter()
        .filter(|chat| {
            chat.private_metadata.as_deref().is_some_and(|text| {
                let value: serde_json::Value = serde_json::from_str(text).unwrap();
                value["mimid.reviewcommit.com"] == serde_json::json!({"accepted": true})
            })
        })
        .map(|chat| chat.room_id)
        .collect()
}

/// How many application messages the server holds in `room`.
async fn sent_into(server: &Server, room: &str) -> usize {
    server
        .store
        .follower_events(ALICE, room, 0, 100_000)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == FanoutKind::Application)
        .count()
}

/// Brings `store` into a self room recorded accepted, and its migration
/// through: the self room's URI.
async fn into_self_room(server: &Server, store: &Store, what: &str) -> String {
    let mut room = None;
    let mut watch = server.changes.watch(store);
    watch
        .until(what, async || {
            let report = store.sync().await.unwrap();
            assert!(report.problems.is_empty(), "{what}: {:?}", report.problems);
            room = self_room(store).await;
            let Some(uri) = &room else {
                return common::Outcome::Waiting;
            };
            if !accepted_rooms(server).await.contains(uri) || !store.self_room_live() {
                return common::Outcome::Waiting;
            }
            // The sync round that saw the self room live migrates in it.
            let state = store.state();
            if !state.self_room_migration.done {
                return common::Outcome::Refuted("in the self room, not migrated".into());
            }
            if state.self_state_queue.is_empty() {
                common::Outcome::Ready(())
            } else {
                common::Outcome::Waiting
            }
        })
        .await;
    room.unwrap()
}

/// Adds `user` with `name` on `store`, as the user would: no self room
/// yet, so nothing is queued.
fn contact(store: &Store, user: &str, name: Option<&str>) -> String {
    let person = store.add_person(store.new_key(), user, name.map(str::to_owned));
    assert!(store.state().self_state_queue.is_empty(), "nothing queued");
    person.key
}

fn block(store: &Store, user: &str) {
    let key = contact(store, user, None);
    assert!(store.block_person(&key, true));
    assert!(store.state().self_state_queue.is_empty(), "nothing queued");
}

fn blocked(store: &Store, user: &str) -> bool {
    store.state().is_blocked(user)
}

fn name_of(store: &Store, user: &str) -> Option<String> {
    let state = store.state();
    let key = state.person_of_user(user)?;
    state.people().get(key)?.display_name.clone()
}

/// `store`'s name-replaced notices, each with its text; every one in the
/// system Chat.
fn name_notices(store: &Store) -> Vec<(NoticeKind, String)> {
    let state = store.state();
    state
        .messages()
        .values()
        .filter_map(|m| {
            let kind = m
                .notice
                .as_ref()
                .filter(|k| matches!(k, NoticeKind::NameReplaced { .. }))?;
            assert_eq!(m.sender, Sender::Agent);
            assert!(state.is_system_chat(&m.room), "account-level: {m:?}");
            Some((kind.clone(), m.body.clone()))
        })
        .collect()
}

/// §9, §10: A blocks carol, B blocks dave, each before it had a self
/// room. Both end with both blocked, and the blocks are registers of the
/// self room on both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disjoint_blocks_end_as_the_union() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = device(&server, dir, "a", true).await;
    block(&a, CAROL);
    let room = into_self_room(&server, &a, "A's self room and migration").await;
    let b = device(&server, dir, "b", true).await;
    block(&b, DAVE);
    assert!(!blocked(&b, CAROL), "B has not seen A's block yet");

    settle(
        &server,
        "both blocks on both devices",
        &[&b, &a],
        async || {
            [&a, &b]
                .iter()
                .all(|s| blocked(s, CAROL) && blocked(s, DAVE))
        },
    )
    .await;
    assert_eq!(self_room(&b).await.as_deref(), Some(room.as_str()));
    for s in [&a, &b] {
        for user in [CAROL, DAVE] {
            assert!(
                s.self_state().get(&Key::Block(user.to_owned())).is_some(),
                "a block/ register of {user}"
            );
        }
        assert!(!blocked(s, ERIN));
    }
}

/// §9 with decision mimid-1wgh.251: carol, blocked and then forgotten on
/// A, is no contact of A's but stays blocked; after migration she is
/// blocked on B too, and A still holds no record of her.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_and_forgotten_user_is_blocked_on_both() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = device(&server, dir, "a", true).await;
    let key = contact(&a, CAROL, Some("Carol"));
    assert!(a.block_person(&key, true));
    assert!(a.forget_person(&key).is_some());
    assert!(a.state().person_of_user(CAROL).is_none(), "forgotten");
    assert!(blocked(&a, CAROL), "the block outlived the forget");
    let b = device(&server, dir, "b", true).await;
    // B's own record of her, unblocked.
    contact(&b, CAROL, None);
    assert!(!blocked(&b, CAROL));

    into_self_room(&server, &a, "A's self room and migration").await;
    settle(&server, "carol blocked on B", &[&b, &a], async || {
        blocked(&b, CAROL) && b.state().self_room_migration.done
    })
    .await;
    // Both migrations through, B's included, and nothing undoes it.
    settle(
        &server,
        "B's migration echoed on A",
        &[&a, &b],
        async || {
            b.state().self_state_queue.is_empty()
                && a.self_state().get(&Key::Block(CAROL.to_owned())).is_some()
        },
    )
    .await;
    assert!(blocked(&a, CAROL));
    assert!(blocked(&b, CAROL));
    assert!(
        a.state().person_of_user(CAROL).is_none(),
        "still forgotten on A"
    );
}

/// §9, decision mimid-1wgh.256: A names bob "Robert", B names him
/// "Bobby"; B migrates last, so both show "Bobby", and A, whose name
/// lost, is told once. Not again after A restarts, nor when a third
/// device's join has both send snapshots; B, whose name won, and C, which
/// only received it, are not told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn differing_names_converge_and_the_loser_is_told_once() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = device(&server, dir, "a", true).await;
    contact(&a, BOB, Some("Robert"));
    // A contact named the same on both: no conflict, no notice.
    contact(&a, ERIN, Some("Erin"));
    let room = into_self_room(&server, &a, "A's self room and migration").await;
    let b = device(&server, dir, "b", true).await;
    contact(&b, BOB, Some("Bobby"));
    contact(&b, ERIN, Some("Erin"));

    let mut watch = server.changes.watch(&b);
    watch
        .until("both devices showing Bobby, A told", async || {
            for s in [&b, &a] {
                s.sync().await.unwrap();
            }
            let a_shows = name_of(&a, BOB).as_deref() == Some("Bobby");
            let b_shows = name_of(&b, BOB).as_deref() == Some("Bobby");
            match (a_shows, b_shows, name_notices(&a).is_empty()) {
                (true, true, false) => common::Outcome::Ready(()),
                // The sync that applied B's name to A's record is the one
                // that raises the notice.
                (true, _, true) => common::Outcome::Refuted("A was not told".into()),
                _ => common::Outcome::Waiting,
            }
        })
        .await;
    let told = name_notices(&a);
    assert_eq!(told.len(), 1, "{told:#?}");
    assert_eq!(
        told[0].0,
        NoticeKind::NameReplaced {
            user: BOB.to_owned(),
            replaced: "Robert".to_owned(),
            by: "Bobby".to_owned(),
        }
    );
    let text = &told[0].1;
    assert!(
        text.find("\"Robert\"").unwrap() < text.find("\"Bobby\"").unwrap(),
        "which replaced which: {text}"
    );
    assert!(name_notices(&b).is_empty(), "B's name won");
    assert_eq!(name_of(&a, ERIN).as_deref(), Some("Erin"));

    // A restarts, and syncs until its migrated names are settled.
    a.save().await.unwrap();
    drop(a);
    let a = device(&server, dir, "a", true).await;
    assert_eq!(name_notices(&a).len(), 1, "kept");
    assert!(
        !a.state().self_room_migration.names.contains_key(BOB),
        "bob's name settled"
    );

    // C joins: A and B each see a new leaf and send a snapshot, holding
    // the winning entry again.
    let c = device(&server, dir, "c", true).await;
    let before = sent_into(&server, &room).await;
    settle(&server, "C showing Bobby", &[&c, &a, &b], async || {
        name_of(&c, BOB).as_deref() == Some("Bobby")
    })
    .await;
    settle(
        &server,
        "A and B to send their snapshots",
        &[&a, &b, &c],
        async || {
            let watch = |s: &Store| s.state().self_room_watch.due.is_none();
            // One snapshot at least; the first may cancel the other's
            // (decision mimid-1wgh.250 item 2).
            watch(&a) && watch(&b) && sent_into(&server, &room).await > before
        },
    )
    .await;
    // Every snapshot read by A and B.
    let all = sent_into(&server, &room).await;
    for s in [&a, &b, &c] {
        s.sync().await.unwrap();
    }
    assert_eq!(sent_into(&server, &room).await, all, "nothing more sent");
    assert_eq!(name_notices(&a).len(), 1, "once, after the resync too");
    assert!(name_notices(&b).is_empty());
    assert!(name_notices(&c).is_empty(), "C had no name of its own");
    assert_eq!(name_of(&a, BOB).as_deref(), Some("Bobby"));
}

/// Migration is once per device: A, restarted after its migration, sends
/// nothing more into the self room, and its migration is still done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migration_runs_once() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = device(&server, dir, "a", true).await;
    block(&a, CAROL);
    contact(&a, BOB, Some("Bob"));
    let room = into_self_room(&server, &a, "A's self room and migration").await;
    settle(&server, "A's migration echoed", &[&a], async || {
        a.self_state().get(&Key::Block(CAROL.to_owned())).is_some()
            && a.self_state().get(&Key::Contact(BOB.to_owned())).is_some()
    })
    .await;
    let sent = sent_into(&server, &room).await;
    assert_eq!(sent, 1, "both entries in one message");

    // More syncs, a restart, and more syncs: nothing more.
    a.sync().await.unwrap();
    a.save().await.unwrap();
    drop(a);
    let a = device(&server, dir, "a", true).await;
    assert!(a.state().self_room_migration.done, "kept with the records");
    for _ in 0..3 {
        a.sync().await.unwrap();
    }
    assert!(a.state().self_state_queue.is_empty());
    assert_eq!(sent_into(&server, &room).await, sent, "migrated once");
}

/// §9: with `[self_room] enabled` false nothing changes: no self room is
/// made, nothing is queued, and no migration is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_switch_off_nothing_migrates() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = device(&server, dir, "a", false).await;
    block(&a, CAROL);
    contact(&a, BOB, Some("Bob"));
    for _ in 0..3 {
        let report = a.sync().await.unwrap();
        assert!(report.problems.is_empty(), "{:?}", report.problems);
    }
    assert_eq!(self_room(&a).await, None, "no self room made");
    assert!(accepted_rooms(&server).await.is_empty());
    assert!(!a.self_room_live());
    let state = a.state();
    assert_eq!(
        state.self_room_migration,
        mimid_agent_store::self_state::migrate::Migration::default()
    );
    assert!(state.self_state_queue.is_empty());
    assert!(state.is_blocked(CAROL));
}
