//! Self-state ops applied to a store (docs/design/self-room.md §5.3;
//! bead mimid-7n7n.23.7), on one in-process mimid server: what a block, a
//! contact and a forget received from the self room do to the records;
//! that nothing received is queued to be sent back; that a user action
//! queues one op and the sync sends it into the self room, whose echo
//! records its version and is not queued again; that a full table raises
//! a notice (decision mimid-1wgh.242 item 6); and that with `[self_room]
//! enabled` off nothing is queued.
//!
//! Oracles: decision mimid-1wgh.232's registers (last writer wins by the
//! hub's version; forget is the "absent" tombstone, which an older
//! present does not undo); the queued message is decoded by the
//! self-state decoder and compared with the op written out here.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimi_content::MessageId;
use mimid_agent_core::{Agent, AgentConfig, HostOptions};
use mimid_agent_store::record::NoticeKind;
use mimid_agent_store::self_state::codec::{
    Base, Block, Contact, Op, SelfState, UnknownOp, Version, VersionedEntry,
};
use mimid_agent_store::self_state::merge::{Key, MAX_SELF_STATE_ENTRIES, SelfStateTable};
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
use mimid_server::stream::{self, StreamOptions};

const ALICE: &str = "mimi://a.example/u/alice";
const CAROL: &str = "mimi://a.example/u/carol";
const DAVE: &str = "mimi://a.example/u/dave";
const ERIN: &str = "mimi://a.example/u/erin";

/// A running server: its base URL and a token per user.
struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    /// What a wait is woken by.
    changes: common::Changes,
}

/// a.example's stack as mimid-server's `main.rs` wires it, on
/// `127.0.0.1:0`, with an account for each of `users` (as expiry.rs).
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

/// alice's store, the records in her agent's database; with
/// `self_room`, her agent has `[self_room] enabled` and is in a self
/// room before the store is made.
async fn open(server: &Server, dir: &Path, self_room: bool) -> Store {
    let mut agent = Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[ALICE].clone(),
        user_uri: ALICE.to_owned(),
        state_dir: dir.join("alice"),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap();
    if self_room {
        agent.set_self_room_enabled(true);
        agent.host_room(&HostOptions::self_room()).await.unwrap();
    }
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store
}

fn v(accepted_at: u64, n: u8) -> Version {
    Version {
        accepted_at,
        message_id: MessageId([n; 32]),
    }
}

fn block(user: &str, blocked: bool) -> Op {
    Op::Block(Block {
        user: user.to_owned(),
        blocked,
        base: None,
    })
}

fn contact(user: &str, name: Option<&str>) -> Op {
    Op::Contact(Contact {
        user: user.to_owned(),
        present: true,
        name: name.map(str::to_owned),
        base: None,
    })
}

fn forget(user: &str) -> Op {
    Op::Contact(Contact {
        user: user.to_owned(),
        present: false,
        name: None,
        base: None,
    })
}

/// The person record of `user`: (display name, blocked).
fn person(store: &Store, user: &str) -> Option<(Option<String>, bool)> {
    store
        .state()
        .people()
        .values()
        .find(|p| p.user == user)
        .map(|p| (p.display_name.clone(), p.blocked))
}

/// How many self-state messages wait to be sent.
fn queued(store: &Store) -> usize {
    store.state().self_state_queue.len()
}

/// The `i`th queued message, decoded.
/// `op` as this device queues it with no entry for its key in the table:
/// `base` null (decision mimid-1wgh.350).
fn made_against_nothing(mut op: Op) -> Op {
    match &mut op {
        Op::Block(b) => b.base = Some(Base::NoEntry),
        Op::Contact(c) => c.base = Some(Base::NoEntry),
        _ => unreachable!(),
    }
    op
}

fn queued_op(store: &Store, i: usize) -> SelfState {
    let body = store.state().self_state_queue[i].body().to_owned();
    let octets: Vec<u8> = (0..body.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&body[at..at + 2], 16).unwrap())
        .collect();
    SelfState::decode(&octets).unwrap()
}

/// How many entries `ops`, one Ops message of `version`, won in `store`.
fn applied(store: &Store, version: Version, ops: &[Op]) -> usize {
    store.apply_self_state(version, ops).applied.len()
}

/// The changes `store` published after `seq`.
fn published_since(store: &Store, seq: u64) -> Vec<Change> {
    store
        .changes_since(seq)
        .unwrap()
        .into_iter()
        .map(|(_, c)| c)
        .collect()
}

/// §5.3: received ops change the records as the user's own actions
/// would, and the feed says so; none is queued to go back (no echo). A
/// forget is a tombstone that an older "present" does not undo. A block
/// for a user with no record makes one. Ops naming the user change
/// nothing.
#[tokio::test]
async fn received_ops_apply_to_the_records_and_are_not_queued() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = open(&server, dir.path(), true).await;
    assert!(store.self_room_live(), "enabled, and in a self room");

    let seq = store.last_seq();
    assert_eq!(
        applied(&store, v(1_000, 1), &[contact(CAROL, Some("Carol"))]),
        1
    );
    assert_eq!(applied(&store, v(1_001, 1), &[block(CAROL, true)]), 1);
    assert_eq!(
        person(&store, CAROL),
        Some((Some("Carol".to_owned()), true))
    );
    let carol = store.state().person_of_user(CAROL).cloned().unwrap();
    store.save().await.unwrap();
    assert_eq!(
        published_since(&store, seq),
        [
            Change::PersonAdded(carol.clone()),
            Change::PersonChanged(carol.clone())
        ]
    );
    assert_eq!(queued(&store), 0, "nothing received is queued");

    // Forget, then an older "present" from a late snapshot or op.
    assert_eq!(applied(&store, v(2_000, 1), &[forget(CAROL)]), 1);
    assert_eq!(person(&store, CAROL), None);
    let merged = store.apply_self_state(v(1_500, 1), &[contact(CAROL, Some("Old"))]);
    assert_eq!((merged.applied.len(), merged.stale), (0, 1));
    assert_eq!(
        person(&store, CAROL),
        None,
        "the older true does not return"
    );

    // A block of someone with no record makes one, blocked.
    assert_eq!(applied(&store, v(3_000, 1), &[block(DAVE, true)]), 1);
    assert_eq!(person(&store, DAVE), Some((None, true)));
    // The user is no contact of their own: merged, not applied.
    let merged = applied(
        &store,
        v(3_001, 1),
        &[block(ALICE, true), contact(ALICE, Some("me"))],
    );
    assert_eq!(merged, 2);
    assert_eq!(person(&store, ALICE), None);
    assert_eq!(queued(&store), 0, "nothing received is queued");
}

/// Decision mimid-1wgh.251: a block survives forgetting the contact. A
/// forget made here queues the Contact op alone, never a Block op; one
/// received leaves the user blocked with no person record; only an
/// unblock received afterwards lifts it.
#[tokio::test]
async fn a_block_survives_forgetting_the_contact() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = open(&server, dir.path(), true).await;
    assert!(store.self_room_live());

    // Here: block, then forget.
    let dave = store.new_key();
    store.add_person(dave.clone(), DAVE, Some("Dave".to_owned()));
    assert!(store.block_person(&dave, true));
    store.save().await.unwrap();
    let before = queued(&store);
    let seq = store.last_seq();
    store.forget_person(&dave).unwrap();
    assert_eq!(queued(&store), before + 1, "the forget is one message");
    // Made while the add's Contact op is still queued: no base (bead
    // mimid-c8du; decision mimid-1wgh.350).
    assert_eq!(
        queued_op(&store, before),
        SelfState::Ops(vec![forget(DAVE)]),
        "holding the Contact op alone"
    );
    assert_eq!(person(&store, DAVE), None, "no contact");
    assert!(store.state().is_blocked(DAVE), "still blocked");
    store.save().await.unwrap();
    assert_eq!(
        published_since(&store, seq),
        [Change::PersonForgotten(dave)],
        "front ends are told the contact is gone"
    );

    // Received: a block, then a forget.
    assert_eq!(
        applied(&store, v(1_000, 1), &[contact(CAROL, Some("C"))]),
        1
    );
    assert_eq!(applied(&store, v(1_001, 1), &[block(CAROL, true)]), 1);
    assert_eq!(applied(&store, v(1_002, 1), &[forget(CAROL)]), 1);
    assert_eq!(person(&store, CAROL), None, "no contact");
    assert!(store.state().is_blocked(CAROL), "still blocked");
    // Then an unblock, which lifts it with no contact to carry it.
    assert_eq!(applied(&store, v(1_003, 1), &[block(CAROL, false)]), 1);
    assert!(!store.state().is_blocked(CAROL), "unblocked");
    assert_eq!(person(&store, CAROL), None, "and still no contact");
    assert_eq!(queued(&store), before + 1, "nothing received is queued");
}

/// §5.3: a user action queues one op per change; the sync sends them into
/// the self room; their echoes come back as this device's own messages,
/// record the hub's versions against the keys, and are not queued again.
#[tokio::test]
async fn an_action_queues_one_op_and_its_echo_is_not_queued_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = open(&server, dir.path(), true).await;
    let dave = store.new_key();
    store.add_person(dave.clone(), DAVE, None);
    assert_eq!(queued(&store), 1);
    assert_eq!(
        queued_op(&store, 0),
        SelfState::Ops(vec![made_against_nothing(contact(DAVE, None))])
    );
    // The same name again is no change, and sends nothing.
    assert!(store.rename_person(&dave, None));
    assert_eq!(queued(&store), 1);
    assert!(store.rename_person(&dave, Some("Dave".to_owned())));
    assert!(store.block_person(&dave, true));
    assert!(store.block_person(&dave, true), "unchanged");
    assert_eq!(queued(&store), 3, "one message per change");
    // The rename is made while the add is still queued: no base (bead
    // mimid-c8du); the block is the first op for its key.
    assert_eq!(
        queued_op(&store, 1),
        SelfState::Ops(vec![contact(DAVE, Some("Dave"))])
    );
    assert_eq!(
        queued_op(&store, 2),
        SelfState::Ops(vec![made_against_nothing(block(DAVE, true))])
    );
    // Kept with the records until sent.
    store.save().await.unwrap();

    // Sent, then each comes back and is merged at its hub version.
    let mut watch = server.changes.watch(&store);
    watch
        .until("the echo of the block", async || {
            store.sync().await.unwrap();
            let table = store.self_state();
            match table.get(&Key::of(&block(DAVE, true))) {
                Some(entry) => common::Outcome::Ready(entry.version()),
                None => common::Outcome::Waiting,
            }
        })
        .await;
    assert_eq!(queued(&store), 0, "sent, and the echoes queued nothing");
    assert!(
        store
            .self_state()
            .get(&Key::of(&contact(DAVE, None)))
            .is_some()
    );
    assert_eq!(person(&store, DAVE), Some((Some("Dave".to_owned()), true)));
    store.sync().await.unwrap();
    assert_eq!(queued(&store), 0);
    // The queue left the database too.
    let path = store.database_path().to_owned();
    store.close().await.unwrap();
    let database = rusqlite::Connection::open(path).unwrap();
    let rows: i64 = database
        .query_row(
            "SELECT count(*) FROM meta WHERE key = 'selfStateQueue'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0);
}

/// Decision mimid-1wgh.242 item 6: a table full of live entries refuses a
/// new key; the user is told, once while the notice is kept, and nothing
/// of the refused op reaches the records.
#[tokio::test]
async fn a_full_table_refusing_a_key_raises_a_notice() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = open(&server, dir.path(), true).await;
    let entries = (0..MAX_SELF_STATE_ENTRIES).map(|n| VersionedEntry {
        accepted_at: 10,
        message_id: MessageId([0; 32]),
        entry: Op::Unknown(UnknownOp::new(&unknown(n)).unwrap()),
    });
    *store.self_state() = SelfStateTable::from_stored(entries, None).unwrap();

    let merged = store.apply_self_state(v(1_000, 1), &[block(ERIN, true)]);
    assert_eq!(merged.refused_full, 1);
    assert_eq!(person(&store, ERIN), None);
    let merged = store.apply_self_state(v(1_001, 1), &[contact(ERIN, Some("E"))]);
    assert_eq!(merged.refused_full, 1);
    let notices: Vec<NoticeKind> = store
        .state()
        .messages()
        .values()
        .filter_map(|m| m.notice.clone())
        .collect();
    assert_eq!(notices, [NoticeKind::SelfStateFull], "one, kept");
    let chat = store.system_chat().expect("an account-level notice");
    let text = store
        .state()
        .messages()
        .values()
        .find(|m| m.room == chat.key)
        .map(|m| m.body.clone())
        .unwrap();
    assert!(text.contains("was not kept"), "{text}");
}

/// `[self_room] enabled` off (decision mimid-1wgh.245): the actions
/// change the records as they always did and queue nothing.
#[tokio::test]
async fn with_the_self_room_off_nothing_is_queued() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = open(&server, dir.path(), false).await;
    assert!(!store.self_room_live());
    let dave = store.new_key();
    store.add_person(dave.clone(), DAVE, Some("D".to_owned()));
    store.rename_person(&dave, Some("Dave".to_owned()));
    store.block_person(&dave, true);
    assert_eq!(person(&store, DAVE), Some((Some("Dave".to_owned()), true)));
    store.forget_person(&dave);
    assert_eq!(person(&store, DAVE), None);
    assert_eq!(queued(&store), 0);
    store.sync().await.unwrap();
    assert!(store.self_state().is_empty());
}

/// Decision mimid-1wgh.258: an entry merged from another device while
/// the user renames the contact here does not undo the rename, whichever
/// comes first (bead mimid-hehk.273). The merge read which keys this
/// device had ops pending for, and later wrote the record: a rename that
/// landed between the two was overwritten by the older entry, and the
/// record showed it until the rename's own echo came back.
///
/// Each trial starts the two together from a barrier on two threads; the
/// gap between the read and the write was wide enough that before the
/// fix every run failed, mostly at its first trial. A pass cannot prove
/// the race is gone, only that this many tries did not find it.
#[tokio::test]
async fn a_rename_made_while_an_entry_is_merged_is_kept() {
    const TRIALS: u64 = 5_000;
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = open(&server, dir.path(), true).await;
    let dave = store.new_key();
    store.add_person(dave.clone(), DAVE, None);
    let barrier = std::sync::Barrier::new(2);
    for trial in 0..TRIALS {
        // Nothing of this device's pending: the op of the trial before
        // has been sent and come back.
        store.state().self_state_queue.clear();
        let mine = format!("mine {trial}");
        let theirs = contact(DAVE, Some(&format!("theirs {trial}")));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                let _ = store.apply_self_state(v(10_000 + trial, 1), std::slice::from_ref(&theirs));
            });
            barrier.wait();
            assert!(store.rename_person(&dave, Some(mine.clone())));
        });
        assert_eq!(
            person(&store, DAVE).and_then(|(name, _)| name),
            Some(mine),
            "trial {trial}"
        );
    }
}

/// `[3, n]`: an UnknownOp of kind 3, deterministically encoded (RFC 8949
/// §4.2.1, the shortest form of `n`).
fn unknown(n: usize) -> Vec<u8> {
    let n = u32::try_from(n).unwrap();
    let mut raw = vec![0x82, 0x03];
    match n {
        0..=23 => raw.push(n as u8),
        24..=0xff => raw.extend([0x18, n as u8]),
        0x100..=0xffff => {
            raw.push(0x19);
            raw.extend((n as u16).to_be_bytes());
        }
        _ => {
            raw.push(0x1a);
            raw.extend(n.to_be_bytes());
        }
    }
    raw
}
