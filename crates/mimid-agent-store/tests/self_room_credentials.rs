//! Credentials in the self room (docs/design/self-room.md §8, §10; bead
//! mimid-7n7n.23.10; decision mimid-1wgh.249), through one in-process
//! mimid server:
//!
//! - did:webvh: a BasicCredential leaf naming the user in the self room
//!   has its operations ignored, while a leaf of the user's own SCID's
//!   are merged; the room stays the self room; the user is told once, in
//!   the system Chat, however often the leaves are read again.
//! - BasicCredential: each new own device raises one notice, with the
//!   device count, and a replay of the same leaves raises no second.
//!
//! Oracles: which devices exist, and which SCID each holds, is what the
//! test put in the room; which operation came from which device is which
//! store the test made the change on; the order of the two senders'
//! messages is fixed by waiting for the first to come back to its sender
//! (the hub accepted it) before the second is made, and the journal
//! delivers in hub order (binary-live-stream.md §6.3).

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimid_agent_core::fingerprint::client_id;
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig, RoomStatus};
use mimid_agent_store::record::{NoticeKind, Sender};
use mimid_agent_store::self_state::merge::Key as SelfKey;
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
const DAVE: &str = "mimi://a.example/u/dave";

struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    changes: common::Changes,
}

/// a.example's stack as in tests/clients.rs.
async fn server(dir: &Path, users: &[&'static str]) -> Server {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = mimid_server::store::Store::open(&dir.join("mimid.sqlite"), &domain)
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

/// alice's device whose state is in `dir/name`, with the self room on.
async fn device(server: &Server, dir: &Path, name: &str) -> Agent {
    let mut agent = Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[ALICE].clone(),
        user_uri: ALICE.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
    })
    .await
    .unwrap();
    agent.set_self_room_enabled(true);
    agent
}

/// A did:webvh log for alice listing `devices`.
fn log(devices: &[&Agent]) -> DidLog {
    let signer = UpdateKey::from_seed(&[0x11; 32]);
    let keys: Vec<PublicKey> = devices
        .iter()
        .map(|d| d.signature_public_key().try_into().unwrap())
        .collect();
    DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-12-03T12:00:00Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &keys,
        &[ALICE.to_owned()],
    )
    .unwrap()
}

/// The store over `agent`, with its database.
fn store_of(agent: Agent) -> Store {
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().unwrap();
    store
}

/// Syncs `store` until `done` holds.
async fn until_store(store: &Store, changes: &common::Changes, done: impl Fn(&Store) -> bool) {
    let mut watch = changes.watch(store);
    loop {
        store.sync().await.unwrap();
        if done(store) {
            return;
        }
        watch.again("the store to get there").await;
    }
}

/// `first` makes the self room in its own-rooms pass and records it
/// accepted in the next (self-room.md §4.1); returns the room.
async fn make_self_room(first: &mut Agent) -> String {
    let made = first.join_own_rooms().await.unwrap();
    let room = made.self_room_created.expect("a self room made");
    first.join_own_rooms().await.unwrap();
    room
}

/// Has `device` find the self room `room` and join it by external Commit
/// (self-room.md §4.2).
async fn join_self_room(device: &mut Agent, room: &str, changes: &common::Changes) {
    let mut watch = changes.watch_server();
    loop {
        device.join_own_rooms().await.unwrap();
        if device
            .rooms()
            .iter()
            .any(|r| r.uri == room && r.status == RoomStatus::Active)
        {
            return;
        }
        if !device.poll().await.unwrap().is_empty() {
            continue;
        }
        watch.next("the device to join the self room").await;
    }
}

/// How many leaves of the self room `room` `store`'s agent holds.
fn leaves(store: &Store, room: &str) -> usize {
    store
        .agent()
        .try_lock()
        .map_or(0, |agent| agent.clients(room).map_or(0, |c| c.len()))
}

/// `store`'s agent notices of `want`'s kind, each with its text; every one
/// in the system Chat.
fn notices(store: &Store, want: fn(&NoticeKind) -> bool) -> Vec<(NoticeKind, String)> {
    let state = store.state();
    state
        .messages
        .values()
        .filter_map(|m| {
            let kind = m.notice.as_ref().filter(|k| want(k))?;
            assert_eq!(m.sender, Sender::Agent);
            assert!(state.is_system_chat(&m.room), "account-level: {m:?}");
            Some((kind.clone(), m.body.clone()))
        })
        .collect()
}

fn own_identity(kind: &NoticeKind) -> bool {
    matches!(kind, NoticeKind::OwnIdentityChanged { .. })
}

fn new_device(kind: &NoticeKind) -> bool {
    matches!(kind, NoticeKind::NewDevice { .. })
}

/// Whether `store` holds a person record of `user`.
fn has_person(store: &Store, user: &str) -> bool {
    store.state().person_of_user(user).is_some()
}

/// Whether `store`'s self-state table holds a contact register of `user`.
fn has_contact_register(store: &Store, user: &str) -> bool {
    store
        .self_state()
        .get(&SelfKey::Contact(user.to_owned()))
        .is_some()
}

/// self-room.md §8.1, §10 (did:webvh, and the authorization test): alice's
/// devices A and B hold her did:webvh credential; a BasicCredential
/// device naming her joins the self room. A contact the Basic device
/// adds never reaches A, though the room is still A's self room and a
/// contact B adds afterwards does. A is told once, in the system Chat.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn did_webvh_a_basic_leaf_in_the_self_room_changes_nothing_and_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let changes = server.changes.clone();
    let mut a = device(&server, dir, "a").await;
    let mut b = device(&server, dir, "b").await;
    let log = log(&[&a, &b]);
    let scid = log.verified().scid().to_owned();
    for d in [&mut a, &mut b] {
        d.use_did_webvh_credential(log.credential().unwrap())
            .await
            .unwrap();
    }
    let room = make_self_room(&mut a).await;
    join_self_room(&mut b, &room, &changes).await;
    let mut ghost = device(&server, dir, "ghost").await;
    assert_eq!(ghost.did_webvh_scid(), None, "a BasicCredential device");
    join_self_room(&mut ghost, &room, &changes).await;
    let ghost_key = client_id(ghost.signature_public_key()).to_string();

    let a = store_of(a);
    until_store(&a, &changes, |s| leaves(s, &room) == 3).await;
    {
        let agent = a.agent().lock().await;
        assert_eq!(agent.self_room_check(&room).unwrap(), Ok(()));
        assert_eq!(agent.self_room(), Some(room.clone()), "still the self room");
    }
    assert_eq!(a.state().room_of_uri(&room), None, "hidden: no Room record");

    // The notice: once, naming the ghost device, presenting no SCID.
    let reported = notices(&a, own_identity);
    assert_eq!(reported.len(), 1, "{reported:#?}");
    let (kind, text) = &reported[0];
    assert_eq!(
        kind,
        &NoticeKind::OwnIdentityChanged {
            user: ALICE.to_owned(),
            client: ghost_key.clone(),
            scid: scid.clone(),
            presented: None,
        }
    );
    assert!(text.contains("presents no did:webvh credential"), "{text}");
    assert!(
        text.contains(&format!("not your own (SCID {scid})")),
        "{text}"
    );
    assert_eq!(a.state().person_of_user(ALICE), None, "names no one");

    // The ghost adds carol, and its message reaches the hub.
    let ghost = store_of(ghost);
    until_store(&ghost, &changes, |s| s.self_room_live()).await;
    ghost.add_person("ghost-carol".to_owned(), CAROL, Some("Carol".to_owned()));
    until_store(&ghost, &changes, |s| {
        s.state().self_state_queue.is_empty() && has_contact_register(s, CAROL)
    })
    .await;

    // B, a device of alice's SCID, then adds dave.
    let b = store_of(b);
    until_store(&b, &changes, |s| s.self_room_live()).await;
    b.add_person("b-dave".to_owned(), DAVE, Some("Dave".to_owned()));
    until_store(&b, &changes, |s| {
        s.state().self_state_queue.is_empty() && has_contact_register(s, DAVE)
    })
    .await;

    // A takes B's, which came after the ghost's, and not the ghost's.
    until_store(&a, &changes, |s| has_person(s, DAVE)).await;
    assert!(has_contact_register(&a, DAVE));
    assert!(!has_person(&a, CAROL), "the ghost's contact was applied");
    assert!(
        !has_contact_register(&a, CAROL),
        "the ghost's op was merged"
    );

    // Read again, after a restart, the leaves raise no second notice.
    a.sync().await.unwrap();
    a.save().await.unwrap();
    drop(a);
    let mut again = Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[ALICE].clone(),
        user_uri: ALICE.to_owned(),
        state_dir: dir.join("a"),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
    })
    .await
    .unwrap();
    again.set_self_room_enabled(true);
    let a = store_of(again);
    a.sync().await.unwrap();
    assert_eq!(notices(&a, own_identity).len(), 1, "after a restart");
}

/// self-room.md §8.2, §10 (BasicCredential: a new leaf in the self room
/// raises the notice): each new device of alice's raises one notice on
/// device A, with how many she has; reading the same leaves again, after
/// a restart included, raises no second one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn basic_each_new_own_device_raises_one_notice_with_the_count() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let changes = server.changes.clone();
    let mut a = device(&server, dir, "a").await;
    let room = make_self_room(&mut a).await;
    let a = store_of(a);
    until_store(&a, &changes, |s| leaves(s, &room) == 1).await;
    assert!(notices(&a, new_device).is_empty(), "this device");

    let mut b = device(&server, dir, "b").await;
    join_self_room(&mut b, &room, &changes).await;
    until_store(&a, &changes, |s| leaves(s, &room) == 2).await;
    let told = notices(&a, new_device);
    assert_eq!(told.len(), 1, "{told:#?}");
    let b_key = client_id(b.signature_public_key()).to_string();
    assert!(
        matches!(&told[0].0, NoticeKind::NewDevice { user, client, devices: Some(2), .. }
                 if user == ALICE && *client == b_key),
        "{:?}",
        told[0].0
    );
    assert!(
        told[0].1.ends_with("You now have 2 devices."),
        "{}",
        told[0].1
    );
    // A Basic device has no SCID: no own-identity notice.
    assert!(notices(&a, own_identity).is_empty());

    // Read again: no second notice.
    a.sync().await.unwrap();
    assert_eq!(notices(&a, new_device).len(), 1, "read again");

    let mut c = device(&server, dir, "c").await;
    join_self_room(&mut c, &room, &changes).await;
    until_store(&a, &changes, |s| leaves(s, &room) == 3).await;
    let c_key = client_id(c.signature_public_key()).to_string();
    let told = notices(&a, new_device);
    assert_eq!(told.len(), 2, "{told:#?}");
    let (_, text) = told
        .iter()
        .find(|(kind, _)| {
            matches!(kind, NoticeKind::NewDevice { client, devices: Some(3), .. }
                     if *client == c_key)
        })
        .expect("c's notice, with 3 devices");
    assert!(text.ends_with("You now have 3 devices."), "{text}");

    // A restart reads every leaf again: nothing more is announced.
    a.save().await.unwrap();
    drop(a);
    let a = store_of(device(&server, dir, "a").await);
    let read = a.leaves_read();
    a.sync().await.unwrap();
    assert!(a.leaves_read() > read, "the first sync read the leaves");
    assert_eq!(notices(&a, new_device).len(), 2, "after a restart");
}
