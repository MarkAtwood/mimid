//! Read positions over the self room (docs/design/self-room.md §2.4,
//! §7.2, §10; bead mimid-7n7n.23.9), with two of alice's devices and bob
//! on one in-process mimid server, each a store synced by hand:
//!
//! - by default (`[self_room] share_reads` off) no self-state read op is
//!   sent or applied (decision mimid-1wgh.226), though a MIMI read
//!   report still crosses devices and burns a burn-on-read message
//!   (decision mimid-1wgh.11.11.4);
//! - a self-state read op another device sends is ignored by a device
//!   with it off;
//! - with it on in both, a burn-on-read message read on A is deleted on B
//!   (decision mimid-1wgh.225), and a plain message under the shared
//!   mark is read on B;
//! - reads wait until `READ_SYNC_DELAY` after the last one and go as one
//!   message (decision mimid-1wgh.235), but no longer than
//!   `READ_SYNC_MAX_DELAY` after the first, a time a restart keeps
//!   (decision mimid-1wgh.254);
//! - a read of one room and a read of ten are messages of one size on the
//!   wire, padded to `SELF_STATE_PAD_BUCKET` (decision mimid-1wgh.236).
//!
//! Oracles: the server's own record of what alice's devices sent into
//! the self room (`follower_events`: how many messages, and each one's
//! FanoutMessage length, whose other fields are of fixed size); B's
//! records; for "nothing was sent before", a later op of A's that B has
//! taken, since the self room delivers A's messages to B in hub order;
//! for "one message", the hub version every register the reads set
//! carries, which is the version of the message that carried them.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_core::{Agent, AgentConfig};
use mimid_agent_store::record::{Key as RecordKey, MessageExpiry};
use mimid_agent_store::self_state::codec::{Op, Read, SelfState, Version, VersionedEntry};
use mimid_agent_store::self_state::merge::Key;
use mimid_agent_store::{Change, InvitePolicy, Store};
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

/// A running server: its base URL, its store, a token per user.
struct Server {
    base: String,
    store: mimid_server::store::Store,
    tokens: BTreeMap<&'static str, String>,
    /// What a wait is woken by.
    changes: common::Changes,
}

/// a.example's stack as mimid-server's `main.rs` wires it, on
/// `127.0.0.1:0`, with an account for each of `users` (as
/// self_state_apply.rs).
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
        tokens,
        changes,
    }
}

async fn agent(server: &Server, user: &'static str, dir: &Path, name: &str) -> Agent {
    Agent::open(AgentConfig {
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
    .unwrap()
}

/// alice's device `name`, with `[self_room] enabled` and `share_reads`
/// as `share`; held reads wait `delay`.
async fn device(server: &Server, dir: &Path, name: &str, share: bool, delay: Duration) -> Store {
    let mut agent = agent(server, ALICE, dir, name).await;
    agent.set_self_room_enabled(true);
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store.set_share_reads(share);
    store.set_read_sync_delay(delay);
    // A snapshot for a new leaf goes at the sync that sees it, not at
    // some later one between two counts of the self room's messages.
    store.set_snapshot_jitter(Duration::ZERO);
    store
}

/// bob's store, with KeyPackages for alice to invite him with.
async fn bob(server: &Server, dir: &Path) -> Store {
    agent(server, BOB, dir, "bob")
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    let store = Store::new(agent(server, BOB, dir, "bob").await, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store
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

async fn self_room(store: &Store) -> Option<String> {
    store.agent().lock().await.self_room()
}

/// The FanoutMessage length of each application message the server holds
/// in `room`, in hub order.
async fn sent_into(server: &Server, room: &str) -> Vec<usize> {
    server
        .store
        .follower_events(ALICE, room, 0, 100_000)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == FanoutKind::Application)
        .map(|e| e.bytes.len())
        .collect()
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

/// Device A with its self room recorded accepted, so B finds it.
async fn first_device(
    server: &Server,
    dir: &Path,
    share: bool,
    delay: Duration,
) -> (Store, String) {
    let a = device(server, dir, "a", share, delay).await;
    let mut room = None;
    settle(
        server,
        "A's self room, recorded accepted",
        &[&a],
        async || {
            room = self_room(&a).await;
            match &room {
                Some(room) => accepted_rooms(server).await.contains(room) && a.self_room_live(),
                None => false,
            }
        },
    )
    .await;
    (a, room.unwrap())
}

/// A room of alice's with bob in it, made on `a`: its URI.
async fn talk(server: &Server, a: &Store, bob: &Store) -> String {
    let uri = a
        .create_room(a.new_key(), "talk", &[BOB.to_owned()])
        .await
        .unwrap()
        .uri;
    a.save().await.unwrap();
    settle(
        server,
        "bob in the room, recorded accepted",
        &[bob, a],
        async || {
            bob.state().room_of_uri(&uri).is_some() && accepted_rooms(server).await.contains(&uri)
        },
    )
    .await;
    uri
}

/// Device B, in the self room and in `talk`.
async fn second_device(
    server: &Server,
    dir: &Path,
    self_room_uri: &str,
    talk: &str,
    share: bool,
) -> Store {
    let b = device(server, dir, "b", share, Duration::ZERO).await;
    settle(
        server,
        "B in the self room and the room",
        &[&b],
        async || {
            self_room(&b).await.as_deref() == Some(self_room_uri)
                && b.self_room_live()
                && b.state().room_of_uri(talk).is_some()
        },
    )
    .await;
    b
}

/// The key of the message with `text` in `store`, if stored.
fn key_of(store: &Store, text: &str) -> Option<RecordKey> {
    store
        .state()
        .messages()
        .values()
        .find(|m| m.body == text)
        .map(|m| m.key.clone())
}

/// bob sends `text`, burned on read, in `talk`; A and B both store it.
async fn bob_burns(server: &Server, bob: &Store, a: &Store, b: &Store, talk: &str, text: &str) {
    let room = bob.state().room_of_uri(talk).cloned().unwrap();
    let expiry = MessageExpiry {
        burn_on_read: true,
        ..MessageExpiry::default()
    };
    // B's join moved the room on: bob reads it before he can send there
    // (protocol-07 §5.4, epochTooOld).
    let mut watch = server.changes.watch(bob);
    watch
        .until("bob to send", async || {
            bob.sync().await.unwrap();
            match bob.send_with(bob.new_key(), &room, text, &[], expiry).await {
                Ok(_) => common::Outcome::Ready(()),
                Err(mimid_agent_store::ActionError::Agent(
                    mimid_agent_core::AgentError::Refused { code, .. },
                )) if code == "epochTooOld" => common::Outcome::Waiting,
                Err(error) => common::Outcome::Refuted(error.to_string()),
            }
        })
        .await;
    bob.save().await.unwrap();
    settle(server, "A and B to store bob's text", &[b, a], async || {
        key_of(a, text).is_some() && key_of(b, text).is_some()
    })
    .await;
}

/// The user reads `talk` on `store` up to `text`.
fn read_up_to(store: &Store, talk: &str, text: &str) {
    let room = store.state().room_of_uri(talk).cloned().unwrap();
    store.set_read_position(store.new_key(), room, key_of(store, text), None);
}

/// A adds carol, and B takes it: whatever A sent into the self room
/// before has reached B too (hub order).
async fn a_then_b_takes_carol(server: &Server, a: &Store, b: &Store) {
    a.add_person(a.new_key(), CAROL, Some("Carol".to_owned()));
    a.save().await.unwrap();
    settle(server, "B to take A's contact", &[b, a], async || {
        b.state().person_of_user(CAROL).is_some()
    })
    .await;
}

fn read_key(uri: &str) -> Key {
    Key::Read(uri.to_owned())
}

/// §10, decision mimid-1wgh.226: with `share_reads` off on both devices
/// (the default), a read on A queues no self-state read op, and B
/// applies none. The MIMI read report is a separate cross-device signal
/// (decision mimid-1wgh.11.11.4): B still receives it, so a burn-on-read
/// message read on A burns on B. Blocks and names still go.
#[tokio::test]
async fn by_default_no_self_state_read_is_sent_or_applied() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = bob(&server, dir.path()).await;
    let (a, self_room_uri) = first_device(&server, dir.path(), false, Duration::ZERO).await;
    assert!(!a.share_reads(), "off by default");
    let talk = talk(&server, &a, &bob).await;
    let b = second_device(&server, dir.path(), &self_room_uri, &talk, false).await;
    bob_burns(&server, &bob, &a, &b, &talk, "view once").await;

    let before = sent_into(&server, &self_room_uri).await.len();
    read_up_to(&a, &talk, "view once");
    assert_eq!(key_of(&a, "view once"), None, "burned on A");
    assert!(a.state().pending_reads.reads.is_empty(), "nothing held");
    assert!(a.state().self_state_queue.is_empty(), "nothing queued");
    assert_eq!(a.read_sync_wait(), None);
    a.save().await.unwrap();
    a.sync().await.unwrap();

    a_then_b_takes_carol(&server, &a, &b).await;
    assert_eq!(
        sent_into(&server, &self_room_uri).await.len(),
        before + 1,
        "the contact alone went"
    );
    assert_eq!(
        key_of(&b, "view once"),
        None,
        "the MIMI read report burned it on B"
    );
    assert!(b.self_state().get(&read_key(&talk)).is_none());
    assert!(a.self_state().get(&read_key(&talk)).is_none());
}

/// Decision mimid-1wgh.226: a device with `share_reads` off ignores the
/// self-state read op another device sends: neither merged nor applied.
/// The MIMI read report is separate (decision mimid-1wgh.11.11.4), so
/// the burn-on-read message it names still burns on this device.
#[tokio::test]
async fn a_device_with_reads_off_ignores_a_self_state_read_op() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = bob(&server, dir.path()).await;
    let (a, self_room_uri) = first_device(&server, dir.path(), true, Duration::ZERO).await;
    let talk = talk(&server, &a, &bob).await;
    let b = second_device(&server, dir.path(), &self_room_uri, &talk, false).await;
    bob_burns(&server, &bob, &a, &b, &talk, "view once").await;

    read_up_to(&a, &talk, "view once");
    a.save().await.unwrap();
    settle(&server, "A's read sent and echoed", &[&a], async || {
        a.self_state().get(&read_key(&talk)).is_some()
    })
    .await;
    a_then_b_takes_carol(&server, &a, &b).await;
    assert!(b.self_state().get(&read_key(&talk)).is_none(), "not merged");
    assert_eq!(
        key_of(&b, "view once"),
        None,
        "the MIMI read report burned it on B"
    );
}

/// §10, decision mimid-1wgh.225: with reads shared on both devices, a
/// burn-on-read message read on A is deleted on B, and B's front ends are
/// told it expired.
#[tokio::test]
async fn a_message_burned_on_one_device_is_burned_on_the_other() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = bob(&server, dir.path()).await;
    let (a, self_room_uri) = first_device(&server, dir.path(), true, Duration::ZERO).await;
    let talk = talk(&server, &a, &bob).await;
    let b = second_device(&server, dir.path(), &self_room_uri, &talk, true).await;
    bob_burns(&server, &bob, &a, &b, &talk, "view once").await;
    let on_b = key_of(&b, "view once").unwrap();
    let seq = b.last_seq();

    read_up_to(&a, &talk, "view once");
    assert_eq!(key_of(&a, "view once"), None, "burned on A");
    a.save().await.unwrap();
    settle(&server, "B to burn bob's text", &[&b, &a], async || {
        key_of(&b, "view once").is_none()
    })
    .await;
    let expired: Vec<Change> = b
        .changes_since(seq)
        .unwrap()
        .into_iter()
        .map(|(_, c)| c)
        .filter(|c| matches!(c, Change::MessageExpired(_)))
        .collect();
    assert_eq!(expired, [Change::MessageExpired(on_b)]);
    assert!(
        b.self_state().get(&read_key(&talk)).is_some(),
        "B holds the mark"
    );
}

/// Rooms of alice's alone, each with one text of hers: their URIs, the
/// texts "in 0", "in 1", ...
async fn note_rooms(a: &Store, count: usize) -> Vec<String> {
    let mut uris = Vec::new();
    for n in 0..count {
        let room = a
            .create_room(a.new_key(), &format!("notes {n}"), &[])
            .await
            .unwrap();
        a.send(a.new_key(), &room.key, &format!("in {n}"), &[])
            .await
            .unwrap();
        uris.push(room.uri);
    }
    a.save().await.unwrap();
    uris
}

/// The versions of the read registers of `rooms` in `store`.
fn read_versions(store: &Store, rooms: &[String]) -> Vec<Option<Version>> {
    let table = store.self_state();
    rooms
        .iter()
        .map(|uri| table.get(&read_key(uri)).map(VersionedEntry::version))
        .collect()
}

/// Decision mimid-1wgh.235: reads wait until the delay after the last
/// read, through syncs, and then go as one message for every room read;
/// a later read moves the deadline.
#[tokio::test]
async fn reads_within_the_delay_go_as_one_message() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let hour = Duration::from_secs(3_600);
    let (a, self_room_uri) = first_device(&server, dir.path(), true, hour).await;
    // The cap, set past the delay, plays no part (decision mimid-1wgh.254).
    a.set_read_sync_max_delay(2 * hour);
    let rooms = note_rooms(&a, 3).await;
    a.sync().await.unwrap();
    let before = sent_into(&server, &self_room_uri).await.len();

    for (n, uri) in rooms.iter().enumerate() {
        read_up_to(&a, uri, &format!("in {n}"));
        a.save().await.unwrap();
        a.sync().await.unwrap();
        assert_eq!(a.state().pending_reads.reads.len(), n + 1, "held");
        assert!(a.state().self_state_queue.is_empty(), "none queued");
    }
    let wait = a.read_sync_wait().expect("a deadline");
    assert!(wait > hour - Duration::from_secs(60), "{wait:?}");
    assert_eq!(sent_into(&server, &self_room_uri).await.len(), before);
    // Kept with the records (meta row pendingReads).
    let saved: String = rusqlite::Connection::open(a.database_path())
        .unwrap()
        .query_row(
            "SELECT record FROM meta WHERE key = 'pendingReads'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let saved: serde_json::Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(saved["reads"].as_object().unwrap().len(), 3, "{saved}");

    // The last read sets the deadline: now, with no delay.
    a.set_read_sync_delay(Duration::ZERO);
    read_up_to(&a, &rooms[0], "in 0");
    settle(&server, "A's reads sent and echoed", &[&a], async || {
        read_versions(&a, &rooms).iter().all(Option::is_some)
    })
    .await;
    assert_eq!(
        sent_into(&server, &self_room_uri).await.len(),
        before + 1,
        "one message"
    );
    let versions = read_versions(&a, &rooms);
    assert!(
        versions.iter().all(|v| *v == versions[0]),
        "every register from one message: {versions:?}"
    );
    assert!(a.state().pending_reads.reads.is_empty());
    assert_eq!(a.read_sync_wait(), None);
}

/// Decision mimid-1wgh.254: a user who goes on reading faster than the
/// delay does not hold the reads back for ever: they go once the cap
/// after the first held read has passed, as one message, though the
/// last read's delay has an hour to run.
#[tokio::test]
async fn reads_that_keep_coming_go_once_the_cap_passes() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let hour = Duration::from_secs(3_600);
    let cap = Duration::from_secs(3);
    let (a, self_room_uri) = first_device(&server, dir.path(), true, hour).await;
    a.set_read_sync_max_delay(cap);
    let rooms = note_rooms(&a, 3).await;
    a.sync().await.unwrap();
    let before = sent_into(&server, &self_room_uri).await.len();

    let started = std::time::Instant::now();
    for (n, uri) in rooms.iter().enumerate() {
        read_up_to(&a, uri, &format!("in {n}"));
        a.save().await.unwrap();
        // Each read is well within the hour of the one before, so the
        // delay alone would hold them all for an hour after the last.
        let wait = a.read_sync_wait().expect("a deadline");
        assert!(wait <= cap, "read {n}: due in {wait:?}, past the cap");
    }
    let mut watch = server.changes.watch(&a);
    watch
        .until_due("A's held reads sent and echoed", &[&a], async || {
            let report = a.sync().await.unwrap();
            assert!(report.problems.is_empty(), "{:?}", report.problems);
            if read_versions(&a, &rooms).iter().all(Option::is_some) {
                common::Outcome::Ready(())
            } else {
                common::Outcome::Waiting
            }
        })
        .await;
    assert!(
        started.elapsed() >= cap,
        "not before the cap: {:?}",
        started.elapsed()
    );
    assert_eq!(
        sent_into(&server, &self_room_uri).await.len(),
        before + 1,
        "one message"
    );
    let versions = read_versions(&a, &rooms);
    assert!(versions.iter().all(|v| *v == versions[0]), "{versions:?}");
    assert_eq!(a.state().pending_reads, Default::default(), "none held");
    assert_eq!(a.read_sync_wait(), None);
}

/// The `pendingReads` meta row of `store`'s database, as JSON.
fn pending_reads_row(store: &Store) -> serde_json::Value {
    pending_reads_row_at(store.database_path())
}

/// Decision mimid-1wgh.254: the time the first read was held is saved
/// with the reads, so a device restarted mid-wait keeps the cap's
/// deadline, and a read after the restart does not start it again.
#[tokio::test]
async fn a_restart_keeps_the_first_held_time() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let hour = Duration::from_secs(3_600);
    let cap = Duration::from_secs(1_800);
    let (a, _) = first_device(&server, dir.path(), true, hour).await;
    a.set_read_sync_max_delay(cap);
    let rooms = note_rooms(&a, 2).await;
    a.sync().await.unwrap();

    read_up_to(&a, &rooms[0], "in 0");
    a.save().await.unwrap();
    let held = a.state().pending_reads.clone();
    let first_held = held.first_held.expect("the first read's time");
    assert_eq!(
        held.due,
        Some(first_held + 1_800_000),
        "the cap comes before the delay"
    );
    assert_eq!(pending_reads_row(&a)["firstHeld"], first_held, "saved");
    drop(a);

    let a = device(&server, dir.path(), "a", true, hour).await;
    a.set_read_sync_max_delay(cap);
    assert_eq!(a.state().pending_reads, held, "loaded as saved");
    read_up_to(&a, &rooms[1], "in 1");
    let after = a.state().pending_reads.clone();
    assert_eq!(after.reads.len(), 2);
    assert_eq!(after.first_held, Some(first_held), "not started again");
    assert_eq!(after.due, held.due, "the cap's deadline kept");
}

/// A `pendingReads` row written before the cap (decision mimid-1wgh.254)
/// has no `firstHeld`: it still loads, its reads and deadline intact,
/// and the next read held starts the cap.
#[tokio::test]
async fn a_pending_reads_row_without_a_first_held_time_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let hour = Duration::from_secs(3_600);
    let (a, _) = first_device(&server, dir.path(), true, hour).await;
    // Past the delay, so the deadline is the delay's, as before the cap.
    a.set_read_sync_max_delay(2 * hour);
    let rooms = note_rooms(&a, 2).await;
    a.sync().await.unwrap();
    read_up_to(&a, &rooms[0], "in 0");
    a.save().await.unwrap();
    let held = a.state().pending_reads.clone();
    let database = a.database_path().to_owned();
    drop(a);

    // The row as the version before the cap wrote it: reads and due.
    let mut old = pending_reads_row_at(&database);
    old.as_object_mut().unwrap().remove("firstHeld").unwrap();
    assert_eq!(
        old.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["due", "reads"]
    );
    rusqlite::Connection::open(&database)
        .unwrap()
        .execute(
            "UPDATE meta SET record = ?1 WHERE key = 'pendingReads'",
            [old.to_string()],
        )
        .unwrap();

    let a = device(&server, dir.path(), "a", true, hour).await;
    let loaded = a.state().pending_reads.clone();
    assert_eq!(loaded.reads, held.reads);
    assert_eq!(loaded.due, held.due);
    assert_eq!(loaded.first_held, None);
    let wait = a.read_sync_wait().expect("still held");
    assert!(wait > hour - Duration::from_secs(60), "{wait:?}");

    a.set_read_sync_max_delay(Duration::from_secs(1_800));
    read_up_to(&a, &rooms[1], "in 1");
    let after = a.state().pending_reads.clone();
    let first_held = after.first_held.expect("started by this read");
    assert_eq!(after.due, Some(first_held + 1_800_000));
    assert_eq!(after.reads.len(), 2);
}

/// [`pending_reads_row`] of the database at `path`.
fn pending_reads_row_at(path: &Path) -> serde_json::Value {
    let saved: String = rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT record FROM meta WHERE key = 'pendingReads'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    serde_json::from_str(&saved).unwrap()
}

/// Decision mimid-1wgh.236: a read of one room, a read of ten and a
/// contact are messages of one size in the self room, though their
/// plaintexts differ by some 900 octets; a message into another
/// room is not padded to it.
#[tokio::test]
async fn one_room_and_ten_rooms_read_are_the_same_size_on_the_wire() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let (a, self_room_uri) = first_device(&server, dir.path(), true, Duration::ZERO).await;
    let rooms = note_rooms(&a, 10).await;
    a.sync().await.unwrap();
    let before = sent_into(&server, &self_room_uri).await.len();

    read_up_to(&a, &rooms[0], "in 0");
    settle(&server, "the one-room read echoed", &[&a], async || {
        read_versions(&a, &rooms[..1])[0].is_some()
    })
    .await;
    let one = read_versions(&a, &rooms[..1])[0];
    // A read mark only moves forward (§5.2): room 0 gets a later text, so
    // its mark moves too.
    let first = a.state().room_of_uri(&rooms[0]).cloned().unwrap();
    a.send(a.new_key(), &first, "again", &[]).await.unwrap();
    read_up_to(&a, &rooms[0], "again");
    for (n, uri) in rooms.iter().enumerate().skip(1) {
        read_up_to(&a, uri, &format!("in {n}"));
    }
    settle(&server, "the ten-room read echoed", &[&a], async || {
        let versions = read_versions(&a, &rooms);
        versions.iter().all(|v| v.is_some() && *v != one)
    })
    .await;
    let versions = read_versions(&a, &rooms);
    assert!(versions.iter().all(|v| *v == versions[0]), "{versions:?}");
    a.add_person(a.new_key(), DAVE, None);
    settle(&server, "the contact echoed", &[&a], async || {
        a.self_state().get(&Key::Contact(DAVE.to_owned())).is_some()
    })
    .await;

    let sizes = sent_into(&server, &self_room_uri).await[before..].to_vec();
    let plain = |count: usize| {
        let ops = rooms[..count]
            .iter()
            .map(|uri| {
                Op::Read(Read {
                    room: uri.clone(),
                    accepted_at: 1_800_000_000_000,
                    message_id: mimi_content::MessageId([7; 32]),
                    read_at: 1_800_000_000_000,
                })
            })
            .collect();
        SelfState::Ops(ops).encode().unwrap().len()
    };
    let note = sent_into(&server, &rooms[0]).await;
    eprintln!(
        "self-state plaintext: one room {} octets, ten rooms {}; \
         on the wire (FanoutMessage): {sizes:?}; a note room's texts: {note:?}",
        plain(1),
        plain(10)
    );
    assert!(plain(10) - plain(1) > 800, "the plaintexts differ");
    assert_eq!(sizes.len(), 3, "one-room read, ten-room read, contact");
    assert_eq!(sizes[0], sizes[1], "a read of one room and of ten");
    assert_eq!(sizes[0], sizes[2], "and a contact");
    assert!(sizes[0] > mimid_agent_core::self_room::SELF_STATE_PAD_BUCKET);
    // A note room's message is not padded: its text is a few octets.
    assert!(note[0] < sizes[0] - 1_000, "{note:?} against {sizes:?}");
}

/// A plain message is read state too (decision mimid-1wgh.11.11.4): a
/// message that arrives under a shared read mark gets `read_at` and a
/// `read_disposition`, and no MIMI read report is queued for it, since
/// the device that read it already sent one.
#[tokio::test]
async fn a_plain_message_under_a_shared_read_mark_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = bob(&server, dir.path()).await;
    let (a, self_room_uri) = first_device(&server, dir.path(), true, Duration::ZERO).await;
    let talk = talk(&server, &a, &bob).await;
    let b = second_device(&server, dir.path(), &self_room_uri, &talk, true).await;

    // A read mark covering every later message of the room, as one
    // merged from another device (decision mimid-1wgh.225).
    let _ = b.apply_self_state(
        Version {
            accepted_at: 1,
            message_id: mimi_content::MessageId([1; 32]),
        },
        &[Op::Read(Read {
            room: talk.clone(),
            accepted_at: u64::MAX,
            message_id: mimi_content::MessageId([0xff; 32]),
            read_at: 123,
        })],
    );

    let room = bob.state().room_of_uri(&talk).cloned().unwrap();
    // B's join moved the room on: bob reads it before he can send there
    // (protocol-07 §5.4, epochTooOld).
    bob.sync().await.unwrap();
    let mut watch = server.changes.watch(&bob);
    watch
        .until("bob to send", async || {
            bob.sync().await.unwrap();
            match bob
                .send_with(bob.new_key(), &room, "plain", &[], MessageExpiry::default())
                .await
            {
                Ok(_) => common::Outcome::Ready(()),
                Err(mimid_agent_store::ActionError::Agent(
                    mimid_agent_core::AgentError::Refused { code, .. },
                )) if code == "epochTooOld" => common::Outcome::Waiting,
                Err(error) => common::Outcome::Refuted(error.to_string()),
            }
        })
        .await;
    bob.save().await.unwrap();
    settle(
        &server,
        "B stores the plain message read",
        &[&b],
        async || {
            key_of(&b, "plain").is_some_and(|key| b.state().messages()[&key].read_at.is_some())
        },
    )
    .await;
    let key = key_of(&b, "plain").unwrap();
    let state = b.state();
    let message = &state.messages()[&key];
    assert_eq!(message.read_at, Some(123));
    assert_eq!(message.read_disposition.as_deref(), Some("displayed"));
    assert!(state.pending_receipts.is_empty(), "no duplicate receipt");
}
