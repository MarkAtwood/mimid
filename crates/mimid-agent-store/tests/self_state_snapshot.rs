//! Self-room snapshots, two self rooms and rejoins (docs/design/self-room.md
//! §4.3, §4.5, §5.4, §10; bead mimid-7n7n.23.8), with several of alice's
//! devices on one in-process mimid server, each a store over its own
//! agent, synced by hand.
//!
//! - A new device gets an online device's table, spanning several
//!   messages, with its unknown entry byte for byte and the watermark as
//!   the greater of the two.
//! - A new device that joins while every other device is away gets the
//!   table once one comes back.
//! - Two devices that each make a self room end in the octet-smaller one,
//!   with both their ops, and the other room's acceptance is withdrawn;
//!   neither room, the one left included, gets a room record.
//! - A laptop back after a gap past `messageRetention` drops its entries
//!   older than `TOMBSTONE_HORIZON`, so they do not spread, and takes the
//!   forget it missed from the snapshot.
//! - A device switched back on after `[self_room] enabled` was false asks
//!   for, and gets, a snapshot.
//! - A snapshot over several messages, of a table another device holds
//!   too, cancels that device's (decision mimid-1wgh.253 B); an
//!   incomplete series is tested in `self_state::snapshot::series`.
//!
//! Oracles: the sending device's own table, read before the receiver
//! joins (a received snapshot must reproduce it entry for entry); the
//! server's record of accepted rooms; decision mimid-1wgh.232's rule that
//! the octet-smaller room URI is kept; decision mimid-1wgh.233's horizon
//! (`messageRetention` plus 7 days) against the injected versions.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mimi_content::MessageId;
use mimid_agent_core::{Agent, AgentConfig, HostOptions};
use mimid_agent_store::self_state::codec::{
    Block, Contact, MAX_OPS_PER_MESSAGE, Op, UnknownOp, Version, VersionedEntry,
};
use mimid_agent_store::self_state::merge::{Key, SelfStateTable, TOMBSTONE_HORIZON_GRACE_MS};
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
    /// The hub, for [`common::drained`].
    hub: Arc<Hub>,
}

/// a.example's stack as mimid-server's `main.rs` wires it, on
/// `127.0.0.1:0`, with an account for alice, announcing
/// `message_retention` seconds in its hello.
async fn server(dir: &Path, message_retention: Option<u64>) -> Server {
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
    let mut options = StreamOptions::default();
    options.message_retention = message_retention;
    let stream_routes = stream::router(
        &base,
        store.clone(),
        Arc::clone(&hub),
        Arc::clone(&follower),
        options,
    )
    .unwrap();
    let changes = common::Changes::of(&follower);
    let app = router(directory(&base), Arc::clone(&hub), follower).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        base: base_text,
        store,
        token,
        changes,
        hub,
    }
}

/// alice's device whose state is under `dir/name`, with `[self_room]
/// enabled` as `enabled` and snapshots waiting at most `jitter`.
async fn device(server: &Server, dir: &Path, name: &str, enabled: bool, jitter: Duration) -> Store {
    let mut agent = agent(server, dir, name).await;
    agent.set_self_room_enabled(enabled);
    store_of(agent, jitter).await
}

async fn agent(server: &Server, dir: &Path, name: &str) -> Agent {
    Agent::open(AgentConfig {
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
    .unwrap()
}

async fn store_of(agent: Agent, jitter: Duration) -> Store {
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store.set_snapshot_jitter(jitter);
    store
}

/// The rooms the server records as accepted by alice (decision
/// mimid-1wgh.63).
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

/// Syncs each of `stores` in turn until `ready` holds (bead mimid-67e0).
///
/// Woken by the server, by what any of `stores` wrote or wants synced
/// ([`common::Changes::watch_all`]), and at the soonest snapshot one of
/// them has due ([`common::next_due`]): a snapshot waits out its jitter
/// with nothing else to announce that it is time. A sync's problems do
/// not fail the wait: a device rejoining past a Commit it missed has
/// some on the way.
async fn settle(
    server: &Server,
    what: &str,
    stores: &[&Store],
    mut ready: impl AsyncFnMut() -> bool,
) {
    settle_or(server, what, stores, async || ready_or_wait(ready().await)).await;
}

/// [`settle`] with a step that can refute what is waited for
/// ([`common::Outcome::Refuted`]), failing the test at once.
async fn settle_or(
    server: &Server,
    what: &str,
    stores: &[&Store],
    step: impl AsyncFnMut() -> common::Outcome<()>,
) {
    settle_with(server, what, stores, false, step).await;
}

/// [`settle`], failing on any problem a sync reports.
async fn settle_on(
    server: &Server,
    what: &str,
    stores: &[&Store],
    mut ready: impl AsyncFnMut() -> bool,
) {
    settle_with(server, what, stores, true, async || {
        ready_or_wait(ready().await)
    })
    .await;
}

fn ready_or_wait(ready: bool) -> common::Outcome<()> {
    if ready {
        common::Outcome::Ready(())
    } else {
        common::Outcome::Waiting
    }
}

async fn settle_with(
    server: &Server,
    what: &str,
    stores: &[&Store],
    strict: bool,
    mut step: impl AsyncFnMut() -> common::Outcome<()>,
) {
    let mut watch = server.changes.watch_all(stores);
    watch
        .until_due(what, stores, async || {
            for store in stores {
                let report = store.sync().await.unwrap();
                assert!(
                    !strict || report.problems.is_empty(),
                    "{what}: {:?}",
                    report.problems
                );
            }
            step().await
        })
        .await;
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

async fn self_room(store: &Store) -> Option<String> {
    store.agent().lock().await.self_room()
}

async fn self_rooms(store: &Store) -> Vec<String> {
    store.agent().lock().await.self_rooms()
}

/// `store`'s whole table, entry by entry.
fn table(store: &Store) -> Vec<VersionedEntry> {
    store
        .self_state()
        .entries()
        .map(|(_, e)| e.clone())
        .collect()
}

/// The person record of `user` in `store`: (display name, blocked).
fn person(store: &Store, user: &str) -> Option<(Option<String>, bool)> {
    store
        .state()
        .people()
        .values()
        .find(|p| p.user == user)
        .map(|p| (p.display_name.clone(), p.blocked))
}

fn v(accepted_at: u64, n: u8) -> Version {
    Version {
        accepted_at,
        message_id: MessageId([n; 32]),
    }
}

fn contact(user: &str, name: Option<&str>) -> Op {
    Op::Contact(Contact {
        user: user.to_owned(),
        present: true,
        name: name.map(str::to_owned),
        base: None,
    })
}

fn block(user: &str) -> Op {
    Op::Block(Block {
        user: user.to_owned(),
        blocked: true,
        base: None,
    })
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A device that has made the self room and recorded it accepted, so
/// the user's other devices find it.
async fn first_device(server: &Server, dir: &Path, jitter: Duration) -> (Store, String) {
    let a = device(server, dir, "a", true, jitter).await;
    let mut room = None;
    settle(
        server,
        "A's self room, recorded accepted",
        &[&a],
        async || {
            room = self_room(&a).await;
            match &room {
                Some(room) => accepted_rooms(server).await.contains(room),
                None => false,
            }
        },
    )
    .await;
    (a, room.unwrap())
}

/// §4.5, §10: C joins while A is online and gets A's table: more entries
/// than one message holds, so several messages; an unknown entry kept
/// byte for byte (§5.5); A's watermark, taken as the greater of C's and
/// A's after the whole snapshot (decisions mimid-1wgh.239, .241, .242
/// item 7). The records follow the table.
#[tokio::test]
async fn a_new_device_gets_the_table_of_one_online() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), None).await;
    let (a, room) = first_device(&server, dir.path(), Duration::from_millis(300)).await;

    // Through the actions, so through the self room.
    a.add_person(a.new_key(), CAROL, Some("Carol".to_owned()));
    let dave = a.new_key();
    a.add_person(dave.clone(), DAVE, None);
    assert!(a.block_person(&dave, true));
    settle(&server, "A's ops sent and merged", &[&a], async || {
        a.state().self_state_queue.is_empty()
            && a.self_state().get(&Key::Block(DAVE.to_owned())).is_some()
    })
    .await;
    // Enough entries for several messages, at a version below which the
    // watermarks below drop nothing.
    let many: Vec<Op> = (0..MAX_OPS_PER_MESSAGE + 100)
        .map(|n| block(&format!("mimi://a.example/u/many{n:05}")))
        .collect();
    let _ = a.apply_self_state(v(now_ms(), 5), &many);
    // An entry of a kind this version does not know.
    let raw = [0x83, 0x07, 0x01, 0x02];
    let _ = a.apply_self_state(
        v(now_ms(), 6),
        &[Op::Unknown(UnknownOp::new(&raw).unwrap())],
    );
    {
        let mut table = a.self_state();
        let entries: Vec<VersionedEntry> = table.entries().map(|(_, e)| e.clone()).collect();
        *table = SelfStateTable::from_stored(entries, Some(v(2, 2))).unwrap();
    }
    let want = table(&a);
    assert!(want.len() > MAX_OPS_PER_MESSAGE, "{}", want.len());

    let c = device(&server, dir.path(), "c", true, Duration::from_millis(300)).await;
    *c.self_state() = SelfStateTable::from_stored([], Some(v(1, 1))).unwrap();
    settle_or(&server, "C to hold A's table", &[&a, &c], async || {
        // Each message of the snapshot is part of A's table, so an entry
        // of C's that A's lacks was not copied byte for byte.
        let held = table(&c);
        if let Some(stray) = held.iter().find(|e| !want.contains(e)) {
            return common::Outcome::Refuted(format!("C holds {stray:?}, not A's"));
        }
        ready_or_wait(self_room(&c).await.as_ref() == Some(&room) && held == want)
    })
    .await;
    assert_eq!(c.self_state().watermark(), Some(v(2, 2)), "the greater");
    let unknown = table(&c)
        .into_iter()
        .find_map(|e| match e.entry {
            Op::Unknown(op) => Some(op.as_bytes().to_vec()),
            _ => None,
        })
        .unwrap();
    assert_eq!(unknown, raw);
    assert_eq!(person(&c, CAROL), Some((Some("Carol".to_owned()), false)));
    assert_eq!(person(&c, DAVE), Some((None, true)));
    assert_eq!(
        person(&c, "mimi://a.example/u/many00042"),
        Some((None, true))
    );
    assert!(c.state().self_room_watch.due.is_none());
    assert!(a.state().self_room_watch.due.is_none());
}

/// §4.5, §10: C joins while A is away; C has nothing until A is back, and
/// then A's table. A knows of C's leaf from the leaves it kept with its
/// records.
#[tokio::test]
async fn a_device_that_joins_while_the_others_are_away_gets_the_table_later() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), None).await;
    let (a, room) = first_device(&server, dir.path(), Duration::ZERO).await;
    a.add_person(a.new_key(), CAROL, Some("Carol".to_owned()));
    settle(&server, "A's op sent and merged", &[&a], async || {
        a.state().self_state_queue.is_empty()
            && a.self_state()
                .get(&Key::Contact(CAROL.to_owned()))
                .is_some()
    })
    .await;
    let want = table(&a);
    a.save().await.unwrap();
    drop(a);

    let c = device(&server, dir.path(), "c", true, Duration::ZERO).await;
    settle(&server, "C in the self room", &[&c], async || {
        self_room(&c).await.as_ref() == Some(&room)
    })
    .await;
    // A negative, so no event to wait for: with A away, no device can
    // send C a snapshot, and a few syncs with nothing between them are
    // where one would show if C made it up or took it from elsewhere.
    // Counted, not timed; no sleep.
    for _ in 0..5 {
        c.sync().await.unwrap();
    }
    assert!(table(&c).is_empty(), "no other device is online");
    assert_eq!(person(&c, CAROL), None);

    let a = device(&server, dir.path(), "a", true, Duration::ZERO).await;
    settle(&server, "C to hold A's table", &[&a, &c], async || {
        table(&c) == want
    })
    .await;
    assert_eq!(person(&c, CAROL), Some((Some("Carol".to_owned()), false)));
}

/// §4.3, §10: A and B each make a self room before seeing the other's,
/// and each changes something in its own. Both end in the room with the
/// octet-smaller URI, with both changes; the other room's acceptance is
/// withdrawn, so no new device joins it. Neither room has a room record
/// on either device: a self room is not a conversation (§4.1).
#[tokio::test]
async fn two_self_rooms_made_at_once_converge_on_one_losing_no_op() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), None).await;
    let mut rooms = Vec::new();
    let mut stores = Vec::new();
    for name in ["a", "b"] {
        let mut agent = agent(&server, dir.path(), name).await;
        agent.set_self_room_enabled(true);
        rooms.push(agent.host_room(&HostOptions::self_room()).await.unwrap());
        stores.push(store_of(agent, Duration::ZERO).await);
    }
    let (a, b) = (&stores[0], &stores[1]);
    assert!(a.self_room_live() && b.self_room_live());
    let dave = a.new_key();
    a.add_person(dave.clone(), DAVE, None);
    assert!(a.block_person(&dave, true));
    b.add_person(b.new_key(), CAROL, Some("Carol".to_owned()));
    let kept = rooms.iter().min().unwrap().clone();
    let lost = rooms.iter().max().unwrap().clone();
    // The device that made the kept room, which never has reason to leave
    // it.
    let (keeper, other) = if rooms[0] == kept { (a, b) } else { (b, a) };

    // The other device syncs first: it joins the kept room and leaves its
    // own, whose acceptance it withdraws only at its next sync. The
    // keeper, syncing next, still finds the other room accepted, joins it
    // by external Commit and leaves it in the same sync, which is how a
    // device comes to hold events of a self room it has left (bead
    // mimid-z4hm).
    settle_or(
        &server,
        "both in the kept room only, with both changes",
        &[other, keeper],
        async || {
            // Decision mimid-1wgh.232: a device in both rooms keeps the
            // octet-smaller one, and the kept room's maker never leaves
            // it; either broken, the devices fold the wrong way.
            for store in [a, b] {
                let held = self_rooms(store).await;
                let chosen = self_room(store).await;
                if held.contains(&lost) && held.contains(&kept) && chosen != Some(kept.clone()) {
                    return common::Outcome::Refuted(format!(
                        "a device in both rooms chose {chosen:?}, not {kept}"
                    ));
                }
            }
            if let Some(shown) = shown_self_room(&[a, b], &rooms) {
                return common::Outcome::Refuted(shown);
            }
            let held = self_rooms(keeper).await;
            if !held.contains(&kept) {
                return common::Outcome::Refuted(format!(
                    "the maker of {kept}, the octet-smaller room, left it for {held:?}"
                ));
            }
            let mut done = true;
            for store in [a, b] {
                done &= self_rooms(store).await == [kept.clone()]
                    && person(store, DAVE) == Some((None, true))
                    && person(store, CAROL) == Some((Some("Carol".to_owned()), false));
            }
            ready_or_wait(done && table(a) == table(b))
        },
    )
    .await;
    settle(
        &server,
        "the other room's acceptance withdrawn",
        &[a, b],
        async || {
            let accepted = accepted_rooms(&server).await;
            accepted.contains(&kept) && !accepted.contains(&lost)
        },
    )
    .await;
    // What each sends now goes to the kept room and reaches the other.
    let carol_on_a = a.state().person_of_user(CAROL).cloned().unwrap();
    assert!(a.rename_person(&carol_on_a, Some("C.".to_owned())));
    settle(&server, "B to take A's rename", &[a, b], async || {
        person(b, CAROL) == Some((Some("C.".to_owned()), false))
    })
    .await;
    // Neither self room is a conversation (§4.1), the one left included:
    // the device that joined it by external Commit and left it in the
    // same sync gets the join's event at the next, with the room's group
    // state gone (bead mimid-z4hm).
    assert_eq!(shown_self_room(&[a, b], &rooms), None);
}

/// A device of `stores` that has a room record, which a front end shows
/// as a Chat, for one of the self rooms `rooms`: which, and where.
fn shown_self_room(stores: &[&Store], rooms: &[String]) -> Option<String> {
    for (device, store) in stores.iter().enumerate() {
        for room in rooms {
            if store.state().room_of_uri(room).is_some() {
                return Some(format!("device {device} has a record of self room {room}"));
            }
        }
    }
    None
}

/// §5.4, §10 (decision mimid-1wgh.233): a laptop away past
/// `messageRetention` rejoins its self room. Its entries older than
/// `TOMBSTONE_HORIZON` are dropped, so an old block it holds (whose
/// unblock the others no longer keep) never reaches them; the forget made
/// while it was away comes to it in the snapshot, and the contact does
/// not come back anywhere.
#[tokio::test]
async fn a_forgotten_contact_does_not_come_back_from_an_old_laptop_past_the_horizon() {
    let dir = tempfile::tempdir().unwrap();
    let retention_s = 1;
    let server = server(dir.path(), Some(retention_s)).await;
    let (a, room) = first_device(&server, dir.path(), Duration::ZERO).await;
    let laptop = device(&server, dir.path(), "laptop", true, Duration::ZERO).await;
    settle(
        &server,
        "the laptop in the self room",
        &[&a, &laptop],
        async || self_room(&laptop).await.as_ref() == Some(&room),
    )
    .await;
    // Both know carol, from long ago; only the laptop holds an old block
    // of erin's.
    let old = now_ms() - TOMBSTONE_HORIZON_GRACE_MS - 1000 * retention_s - 60_000;
    for store in [&a, &laptop] {
        let _ = store.apply_self_state(v(old, 1), &[contact(CAROL, Some("Carol"))]);
    }
    let _ = laptop.apply_self_state(v(old, 2), &[block(ERIN)]);
    laptop.save().await.unwrap();
    drop(laptop);

    // While the laptop is away: a Commit it misses, deleted from the
    // server, then a forget of carol.
    let mut rekeyed = false;
    settle(&server, "A's Commit in the self room", &[&a], async || {
        rekeyed = rekeyed || a.agent().lock().await.rekey(&room).await.is_ok();
        rekeyed
    })
    .await;
    // The hub's own delivery of the Commit would put it back if it came
    // after the delete (bead mimid-hehk.316).
    common::drained(&server.hub, &server.store).await;
    let path = dir.path().join("mimid.sqlite");
    tokio::task::spawn_blocking(move || {
        let db = rusqlite::Connection::open(path).unwrap();
        db.busy_timeout(Duration::from_secs(10)).unwrap();
        db.execute("DELETE FROM follower_event WHERE kind = 'commit'", [])
            .unwrap()
    })
    .await
    .unwrap();
    let carol = a.state().person_of_user(CAROL).cloned().unwrap();
    a.forget_person(&carol).unwrap();
    settle(&server, "A's forget sent and merged", &[&a], async || {
        a.self_state()
            .get(&Key::Contact(CAROL.to_owned()))
            .is_some_and(|e| e.accepted_at > old)
    })
    .await;
    let forget = a
        .self_state()
        .get(&Key::Contact(CAROL.to_owned()))
        .cloned()
        .unwrap();
    assert!(matches!(&forget.entry, Op::Contact(c) if !c.present));

    let laptop = device(&server, dir.path(), "laptop", true, Duration::ZERO).await;
    assert!(
        laptop
            .self_state()
            .get(&Key::Block(ERIN.to_owned()))
            .is_some()
    );
    settle_or(
        &server,
        "the laptop to rejoin and take the forget",
        &[&a, &laptop],
        async || {
            // The laptop's block past the horizon spread, which is what
            // dropping it was for.
            if a.self_state().get(&Key::Block(ERIN.to_owned())).is_some() {
                return common::Outcome::Refuted("erin's old block reached A".to_owned());
            }
            ready_or_wait(
                person(&laptop, CAROL).is_none() && !laptop.state().self_room_watch.awaiting,
            )
        },
    )
    .await;
    assert_eq!(
        laptop.self_state().get(&Key::Block(ERIN.to_owned())),
        None,
        "dropped past the horizon"
    );
    assert_eq!(
        laptop.self_state().get(&Key::Contact(CAROL.to_owned())),
        Some(&forget)
    );
    // A negative, so no event to wait for: the laptop dropped erin's
    // block, and a few more rounds of both are where it would reach A if
    // the laptop still sent it. Counted, not timed; no sleep.
    for _ in 0..5 {
        a.sync().await.unwrap();
        laptop.sync().await.unwrap();
    }
    assert_eq!(a.self_state().get(&Key::Block(ERIN.to_owned())), None);
    assert_eq!(person(&a, ERIN), None);
    assert_eq!(
        a.self_state().get(&Key::Contact(CAROL.to_owned())),
        Some(&forget)
    );
    assert_eq!(person(&a, CAROL), None);
}

/// Decisions mimid-1wgh.245 and mimid-1wgh.250: B drops what comes while
/// `[self_room] enabled` is false; switched back on, it asks for a
/// snapshot with a Commit in the self room, and gets A's table.
#[tokio::test]
async fn a_device_switched_back_on_takes_a_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), None).await;
    let (a, room) = first_device(&server, dir.path(), Duration::ZERO).await;
    let b = device(&server, dir.path(), "b", true, Duration::ZERO).await;
    settle(&server, "B in the self room", &[&a, &b], async || {
        self_room(&b).await.as_ref() == Some(&room)
    })
    .await;
    b.save().await.unwrap();
    drop(b);

    let b = device(&server, dir.path(), "b", false, Duration::ZERO).await;
    a.add_person(a.new_key(), CAROL, Some("Carol".to_owned()));
    settle_or(&server, "B to drop A's op", &[&a, &b], async || {
        if person(&b, CAROL).is_some() {
            return common::Outcome::Refuted("B, switched off, took the op".to_owned());
        }
        ready_or_wait(b.state().self_room_watch.missed)
    })
    .await;
    assert_eq!(person(&b, CAROL), None);
    b.save().await.unwrap();
    drop(b);

    let b = device(&server, dir.path(), "b", true, Duration::ZERO).await;
    settle(&server, "B to take A's table", &[&a, &b], async || {
        person(&b, CAROL) == Some((Some("Carol".to_owned()), false))
    })
    .await;
    let watch = b.state().self_room_watch.clone();
    assert!(!watch.missed && !watch.awaiting, "{watch:?}");
    assert_eq!(table(&b), table(&a));
}

/// The octets of `SelfState` a snapshot message carries in the tests of
/// a table over one message: a few block entries each.
const SMALL_BUDGET: usize = 300;

/// A and B in the self room, holding the same table of `entries` block
/// entries, more than one snapshot message holds at [`SMALL_BUDGET`]; B
/// waits up to an hour before it sends a snapshot. Returns A, B, the
/// room and the table.
async fn two_devices_with_one_table(
    server: &Server,
    dir: &Path,
    entries: usize,
) -> (Store, Store, String, Vec<VersionedEntry>) {
    let a = device(server, dir, "a", true, Duration::ZERO).await;
    let mut room = None;
    settle_on(
        server,
        "A's self room, recorded accepted",
        &[&a],
        async || {
            room = self_room(&a).await;
            match &room {
                Some(room) => accepted_rooms(server).await.contains(room),
                None => false,
            }
        },
    )
    .await;
    let room = room.unwrap();
    let b = device(server, dir, "b", true, Duration::from_secs(3600)).await;
    settle_on(server, "B in the self room", &[&b, &a], async || {
        self_room(&b).await.as_ref() == Some(&room)
    })
    .await;
    let ops: Vec<Op> = (0..entries)
        .map(|n| block(&format!("mimi://a.example/u/many{n:05}")))
        .collect();
    let at = now_ms();
    for store in [&a, &b] {
        store.set_snapshot_budget(SMALL_BUDGET);
        let _ = store.apply_self_state(v(at, 5), &ops);
    }
    let want = table(&a);
    assert_eq!(table(&b), want);
    (a, b, room, want)
}

/// Decision mimid-1wgh.253 B (bead mimid-7n7n.23.17): A and B hold the
/// same table, too large for one snapshot message. C joins; A sends its
/// snapshot at once, in several messages, and B, whose snapshot would
/// wait up to an hour, has it cancelled by A's whole series. Exactly one
/// snapshot goes into the room.
///
/// Oracles: A's own table, taken before C joins, cut at the same budget
/// by `snapshot_messages`, for the number of messages A's series has; the
/// server's count of application messages in the room.
#[tokio::test]
async fn a_snapshot_over_several_messages_cancels_another_devices() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), None).await;
    let (a, b, room, want) = two_devices_with_one_table(&server, dir.path(), 12).await;
    let (series, _) = mimid_agent_store::self_state::snapshot::snapshot_messages(
        &SelfStateTable::from_stored(want.clone(), None).unwrap(),
        SMALL_BUDGET,
    );
    assert!(series.len() > 1, "{}", series.len());
    let before = sent_into(&server, &room).await;

    // C joins; A and B do not sync meanwhile.
    let c = device(&server, dir.path(), "c", true, Duration::from_secs(3600)).await;
    c.set_snapshot_budget(SMALL_BUDGET);
    settle_on(&server, "C in the self room", &[&c], async || {
        self_room(&c).await.as_ref() == Some(&room)
    })
    .await;
    // A sees C's leaf and sends its snapshot in the same round.
    settle_on(&server, "A's snapshot, every message", &[&a], async || {
        sent_into(&server, &room).await >= before + series.len()
    })
    .await;
    assert!(a.state().self_room_watch.due.is_none());
    // A marker after the series: once B holds it, B has processed every
    // message of A's series (hub order).
    a.add_person(a.new_key(), CAROL, Some("Carol".to_owned()));
    settle_on(
        &server,
        "B to take A's op after the series",
        &[&b, &a],
        async || person(&b, CAROL).is_some(),
    )
    .await;
    assert_eq!(
        b.state().self_room_watch.due,
        None,
        "A's whole series held B's table, so B's snapshot is cancelled"
    );
    settle_on(&server, "C to hold A's table", &[&c, &a, &b], async || {
        person(&c, CAROL).is_some()
    })
    .await;
    let mut held = table(&c);
    held.retain(|e| Key::of(&e.entry) != Key::Contact(CAROL.to_owned()));
    assert_eq!(held, want);
    assert_eq!(
        sent_into(&server, &room).await,
        before + series.len() + 1,
        "one snapshot and the op, nothing from B"
    );
    assert!(b.state().self_room_watch.due.is_none());
}
