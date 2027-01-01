//! The people's DIDs and client counts read each room's leaves once per
//! epoch (bead mimid-7n7n.24; mimid-agent-store's `sync::leaves`): a
//! Commit in one room reads that room's leaves again and no other's, a
//! member leaving one of two shared rooms moves the count and keeps the
//! DID, and a room this device is out of leaves the cache.
//!
//! alice and carol have `did_webvh` credentials naming their user URIs;
//! bob is a store whose agent has a BasicCredential and supports
//! `did_webvh` (the default). alice hosts every room. carol never
//! polls: the leaf her KeyPackage gave each room is what bob reads.
//!
//! Oracles: the DIDs are the `head_did` of the logs the controllers
//! wrote, as their own verifier reads them (`mls_didwebvh::controller`,
//! checked against an independent did:webvh verifier in mls-didwebvh's
//! tests); the leaves a refresh should read are `Agent::clients` of the
//! room whose epoch moved, the MLS group as bob's agent holds it; a
//! client count is the devices the test put in the rooms.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig, HostOptions, RoomStatus};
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
const CAROL: &str = "mimi://a.example/u/carol";
const DAVE: &str = "mimi://a.example/u/dave";

/// The rooms of the regression test: enough that reading all of them
/// is far from reading one.
const ROOMS: usize = 20;

struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    changes: common::Changes,
}

/// a.example's stack as in tests/groundwork.rs.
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

/// `user`'s agent with a `did_webvh` credential whose log lists this
/// device and names `user`, with KeyPackages published; the log's head
/// DID.
async fn did_webvh_agent(
    server: &Server,
    user: &'static str,
    dir: &Path,
    seed: u8,
) -> (Agent, String) {
    did_webvh_agent_with_aliases(server, user, dir, seed, &[]).await
}

/// [`did_webvh_agent`] with `did_keys` appended to the log's
/// `alsoKnownAs` after `user`: the `did:key` names the person publishes
/// (decision mimid-1wgh.97).
async fn did_webvh_agent_with_aliases(
    server: &Server,
    user: &'static str,
    dir: &Path,
    seed: u8,
    did_keys: &[String],
) -> (Agent, String) {
    let mut agent = agent(server, user, dir).await;
    let signer = UpdateKey::from_seed(&[seed; 32]);
    let device: PublicKey = agent.signature_public_key().try_into().unwrap();
    let mut also_known_as = vec![user.to_owned()];
    also_known_as.extend_from_slice(did_keys);
    let log = DidLog::create_also_known_as(
        "a.example",
        user.rsplit('/').next().unwrap(),
        "2026-12-02T12:00:00Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[device],
        &also_known_as,
    )
    .unwrap();
    agent
        .use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    agent.publish_key_packages(4).await.unwrap();
    (agent, log.verified().head_did().to_owned())
}

/// bob's store, with its database and KeyPackages for `invites` rooms.
async fn bob(server: &Server, dir: &Path, invites: u32) -> Store {
    let bob = Store::new(agent(server, BOB, dir).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(invites)
        .await
        .unwrap();
    bob
}

/// Syncs `store` until `done` holds, as in tests/groundwork.rs.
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

/// Whether `store`'s agent is in every one of `rooms`.
fn in_rooms(store: &Store, rooms: &[String]) -> bool {
    let Ok(agent) = store.agent().try_lock() else {
        return false;
    };
    rooms.iter().all(|room| {
        agent
            .rooms()
            .iter()
            .any(|r| r.uri == *room && r.status == RoomStatus::Active)
    })
}

/// `room`'s epoch in `store`'s agent.
fn epoch_of(store: &Store, room: &str) -> Option<u64> {
    store.agent().try_lock().ok()?.epoch(room).ok()
}

fn person(store: &Store, user: &str) -> (Option<u32>, Option<String>) {
    let state = store.state();
    let Some(person) = state
        .person_of_user(user)
        .and_then(|k| state.people().get(k))
    else {
        return (None, None);
    };
    (person.clients, person.did.clone())
}

/// The regression test of bead mimid-7n7n.24: with [`ROOMS`] rooms of
/// `did_webvh` leaves, a Commit in one makes the sync read that room's
/// leaves and no other's. Before the cache each moved epoch read every
/// leaf of every room twice, once for the DIDs and once for the counts.
#[tokio::test]
async fn a_commit_in_one_room_reads_only_that_rooms_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let (mut alice, alice_did) = did_webvh_agent(&server, ALICE, dir.path(), 0x11).await;
    let (_carol, _) = did_webvh_agent(&server, CAROL, dir.path(), 0x22).await;
    let bob = bob(&server, dir.path(), u32::try_from(ROOMS).unwrap()).await;
    let mut rooms = Vec::new();
    for n in 0..ROOMS {
        let room = alice
            .host_room(&HostOptions::named(format!("r{n}")))
            .await
            .unwrap();
        alice.invite(&room, BOB).await.unwrap();
        rooms.push(room);
    }
    until_store(&bob, &server.changes, |s| in_rooms(s, &rooms)).await;
    // Every room was read once at least, and alice's DID is her log's.
    assert_eq!(person(&bob, ALICE), (Some(1), Some(alice_did.clone())));
    assert_eq!(bob.leaf_cache_rooms().len(), ROOMS);

    // A Commit in the first room only: carol's leaf added.
    let moved = &rooms[0];
    let before = epoch_of(&bob, moved).unwrap();
    let read = bob.leaves_read();
    alice.invite(moved, CAROL).await.unwrap();
    until_store(&bob, &server.changes, |s| {
        epoch_of(s, moved).is_some_and(|e| e > before)
    })
    .await;
    let leaves = bob.agent().lock().await.clients(moved).unwrap().len();
    assert_eq!(leaves, 3, "alice's, bob's and carol's");
    assert_eq!(
        bob.leaves_read() - read,
        u64::try_from(leaves).unwrap(),
        "the moved room's leaves, once"
    );
    assert_eq!(person(&bob, CAROL).0, Some(1));
    assert_eq!(person(&bob, ALICE), (Some(1), Some(alice_did)));
}

/// A member removed from one of two shared rooms is still a client, with
/// the same DID, while the other room holds her leaf; removed from both
/// she counts zero, and keeps the DID the record has
/// (`Store::refresh_dids`: a user absent from every room keeps it).
/// Each removal reads the leaves of its room only.
#[tokio::test]
async fn leaving_one_of_two_shared_rooms_keeps_the_count_and_the_did() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let (mut alice, _) = did_webvh_agent(&server, ALICE, dir.path(), 0x11).await;
    let (_carol, carol_did) = did_webvh_agent(&server, CAROL, dir.path(), 0x22).await;
    let bob = bob(&server, dir.path(), 2).await;
    let one = alice.host_room(&HostOptions::named("one")).await.unwrap();
    let two = alice.host_room(&HostOptions::named("two")).await.unwrap();
    for room in [&one, &two] {
        alice.invite(room, BOB).await.unwrap();
        alice.invite(room, CAROL).await.unwrap();
    }
    let both = [one.clone(), two.clone()];
    until_store(&bob, &server.changes, |s| in_rooms(s, &both)).await;
    assert_eq!(person(&bob, CAROL), (Some(1), Some(carol_did.clone())));

    for (room, count) in [(&one, 1), (&two, 0)] {
        let before = epoch_of(&bob, room).unwrap();
        let read = bob.leaves_read();
        alice.remove(room, CAROL).await.unwrap();
        until_store(&bob, &server.changes, |s| {
            epoch_of(s, room).is_some_and(|e| e > before)
        })
        .await;
        let leaves = bob.agent().lock().await.clients(room).unwrap().len();
        assert_eq!(leaves, 2, "alice's and bob's in {room}");
        assert_eq!(
            bob.leaves_read() - read,
            u64::try_from(leaves).unwrap(),
            "{room}'s leaves, once"
        );
        assert_eq!(
            person(&bob, CAROL),
            (Some(count), Some(carol_did.clone())),
            "after carol left {room}"
        );
    }
}

/// A room this device is out of leaves the cache, and its members no
/// longer count: dave, whose one leaf is in the room bob was removed
/// from, counts zero.
#[tokio::test]
async fn a_room_left_is_dropped_from_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, DAVE]).await;
    let (mut alice, alice_did) = did_webvh_agent(&server, ALICE, dir.path(), 0x11).await;
    let (_dave, _) = did_webvh_agent(&server, DAVE, dir.path(), 0x44).await;
    let bob = bob(&server, dir.path(), 2).await;
    let one = alice.host_room(&HostOptions::named("one")).await.unwrap();
    let two = alice.host_room(&HostOptions::named("two")).await.unwrap();
    alice.invite(&one, BOB).await.unwrap();
    alice.invite(&one, DAVE).await.unwrap();
    alice.invite(&two, BOB).await.unwrap();
    let both = [one.clone(), two.clone()];
    until_store(&bob, &server.changes, |s| in_rooms(s, &both)).await;
    assert_eq!(person(&bob, DAVE).0, Some(1));
    let mut cached = bob.leaf_cache_rooms();
    cached.sort();
    let mut expected = both.to_vec();
    expected.sort();
    assert_eq!(cached, expected);

    let read = bob.leaves_read();
    alice.remove(&one, BOB).await.unwrap();
    until_store(&bob, &server.changes, |s| {
        !in_rooms(s, std::slice::from_ref(&one))
    })
    .await;
    assert_eq!(bob.leaf_cache_rooms(), std::slice::from_ref(&two));
    assert_eq!(bob.leaves_read(), read, "room two is read from the cache");
    assert_eq!(
        person(&bob, DAVE).0,
        Some(0),
        "dave shares no room with bob"
    );
    assert_eq!(person(&bob, ALICE), (Some(1), Some(alice_did)));
}

/// Decision mimid-1wgh.97 and bead mimid-1wgh.4.81.38: the person
/// record keeps the `did:key` names the verified log publishes, in the
/// log's document order, so a front end can show them without verifying
/// the log again. A user whose log publishes none keeps an empty list.
#[tokio::test]
async fn a_person_keeps_the_did_key_entries_of_the_verified_log() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let keys = vec![
        "did:key:z6MkFirst".to_owned(),
        "did:key:z6MkSecond".to_owned(),
    ];
    let (mut alice, alice_did) =
        did_webvh_agent_with_aliases(&server, ALICE, dir.path(), 0x11, &keys).await;
    // Carol's log names no did:key.
    let (mut carol, carol_did) = did_webvh_agent(&server, CAROL, dir.path(), 0x22).await;
    let bob = bob(&server, dir.path(), 2).await;
    let one = alice.host_room(&HostOptions::named("one")).await.unwrap();
    let two = carol.host_room(&HostOptions::named("two")).await.unwrap();
    for room in [&one, &two] {
        let host = if room == &one { &mut alice } else { &mut carol };
        host.invite(room, BOB).await.unwrap();
    }
    until_store(&bob, &server.changes, |s| {
        in_rooms(s, &[one.clone(), two.clone()])
    })
    .await;
    until_store(&bob, &server.changes, |s| {
        let state = s.state();
        let has = |user: &str, did: &str, keys: &[String]| {
            state
                .person_of_user(user)
                .and_then(|key| state.people().get(key))
                .is_some_and(|person| {
                    person.did.as_deref() == Some(did) && person.did_keys.as_slice() == keys
                })
        };
        has(ALICE, &alice_did, &keys) && has(CAROL, &carol_did, &[])
    })
    .await;

    let state = bob.state();
    let person = |user: &str| {
        state
            .person_of_user(user)
            .and_then(|key| state.people().get(key))
            .cloned()
            .expect("a person record")
    };
    let alice_record = person(ALICE);
    assert_eq!(alice_record.did.as_deref(), Some(alice_did.as_str()));
    assert_eq!(alice_record.did_keys, keys);
    let carol_record = person(CAROL);
    assert_eq!(carol_record.did.as_deref(), Some(carol_did.as_str()));
    assert!(carol_record.did_keys.is_empty());
}
