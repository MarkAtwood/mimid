//! Client records and the new-device notice (bead mimid-7n7n.10.5;
//! docs/design/identity-trust.md §5.1, §5.4; decision mimid-1wgh.209).
//!
//! - Every leaf's key becomes a Client record, a contact's and the
//!   user's own alike.
//! - A contact's first device is not announced; a second BasicCredential
//!   device is, once per room, across a restart and a lost record.
//! - A contact's second `did_webvh` device that their pinned log lists is
//!   not announced; the user's own new `did_webvh` device is.
//! - An accepted identity, and a contact pinned in one room, change the
//!   clients' bindings in rooms with no Commit.
//!
//! Oracles: a Client's key, user and fingerprint are
//! `mimid_agent_core::fingerprint`'s over the agent's own signature key
//! (that module is checked against a Python reproduction of libsignal's
//! arithmetic, tests/fixtures/fingerprint in mimid-agent-core); which
//! devices exist is what the test put in the rooms; the bindings are
//! `Agent::clients` of the room as the store's own agent reads it.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimid_agent_core::fingerprint::{client_id, device_fingerprint};
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig, HostOptions, RoomStatus, SenderBinding};
use mimid_agent_store::record::{Client, NoticeKind, Sender};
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
const BOB: &str = "mimi://a.example/u/bob";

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

/// `user`'s device whose state is in `dir/name`.
async fn device(server: &Server, user: &'static str, dir: &Path, name: &str) -> Agent {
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

/// A did:webvh log for `user` listing `devices`, with one update key
/// from `seed`.
fn log(user: &str, seed: u8, devices: &[&Agent]) -> DidLog {
    let signer = UpdateKey::from_seed(&[seed; 32]);
    let keys: Vec<PublicKey> = devices
        .iter()
        .map(|d| d.signature_public_key().try_into().unwrap())
        .collect();
    DidLog::create_also_known_as(
        "a.example",
        user.rsplit('/').next().unwrap(),
        "2026-12-03T12:00:00Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &keys,
        &[user.to_owned()],
    )
    .unwrap()
}

/// The store over `user`'s device `name`, with its database.
async fn store(server: &Server, user: &'static str, dir: &Path, name: &str) -> Store {
    let store = Store::new(device(server, user, dir, name).await, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store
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

/// Whether `store`'s agent is active in `room`.
fn in_room(store: &Store, room: &str) -> bool {
    let Ok(agent) = store.agent().try_lock() else {
        return false;
    };
    agent
        .rooms()
        .iter()
        .any(|r| r.uri == room && r.status == RoomStatus::Active)
}

/// Has `second`, a device of a user whose first device recorded `room`
/// as accepted, join it by external Commit (decision mimid-1wgh.61), as
/// tests/groundwork.rs does.
async fn join_own_room(second: &mut Agent, room: &str, changes: &common::Changes) {
    let mut watch = changes.watch_server();
    loop {
        second.join_own_rooms().await.unwrap();
        if second
            .rooms()
            .iter()
            .any(|r| r.uri == room && r.status == RoomStatus::Active)
        {
            return;
        }
        if !second.poll().await.unwrap().is_empty() {
            continue;
        }
        watch.next("the second device to join").await;
    }
}

/// `store`'s Client records of `user`.
fn clients_of(store: &Store, user: &str) -> Vec<Client> {
    store
        .state()
        .clients()
        .values()
        .filter(|c| c.user == user)
        .cloned()
        .collect()
}

/// `store`'s Client record of `agent`'s key.
fn client_of(store: &Store, agent: &Agent) -> Option<Client> {
    let key = client_id(agent.signature_public_key()).to_string();
    store.state().clients().get(&key).cloned()
}

/// Where [`new_device_notices`] says a notice of the system Chat is.
const SYSTEM: &str = "the system Chat";

/// `store`'s new-device notices: (room URI, or [`SYSTEM`], the notice,
/// its text).
fn new_device_notices(store: &Store) -> Vec<(String, NoticeKind, String)> {
    let state = store.state();
    state
        .messages()
        .values()
        .filter_map(|m| match &m.notice {
            Some(kind @ NoticeKind::NewDevice { .. }) => {
                assert_eq!(m.sender, Sender::Agent);
                // An account-level notice is in the system Chat (bead
                // mimid-7n7n.28, step 2).
                let place = if state.is_system_chat(&m.room) {
                    SYSTEM.to_owned()
                } else {
                    state.rooms()[&m.room].uri.clone()
                };
                Some((place, kind.clone(), m.body.clone()))
            }
            _ => None,
        })
        .collect()
}

/// The fingerprint the record of `agent`'s key must hold for `user`.
fn fingerprint(agent: &Agent, user: &str) -> String {
    device_fingerprint(agent.signature_public_key(), user)
        .unwrap()
        .digits()
        .to_owned()
}

/// bob's store keeps a Client record of alice's one device and of his
/// own, and says nothing of either. A second BasicCredential device of
/// alice's is announced once in the room, and not again after a
/// restart, nor after its record is lost and made again.
#[tokio::test]
async fn a_second_basic_device_of_a_contact_is_announced_once_and_the_first_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let changes = server.changes.clone();
    let mut alice = device(&server, ALICE, dir.path(), "alice-1").await;
    let bob = store(&server, BOB, dir.path(), "bob").await;
    bob.agent()
        .lock()
        .await
        .publish_key_packages(1)
        .await
        .unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    until_store(&bob, &changes, |s| clients_of(s, ALICE).len() == 1).await;

    // A record of alice's device and one of bob's own, by their keys.
    let first = client_of(&bob, &alice).expect("alice's device");
    assert_eq!(first.user, ALICE);
    assert_eq!(first.binding, SenderBinding::Basic);
    assert_eq!(first.fingerprint, Some(fingerprint(&alice, ALICE)));
    assert_eq!(
        first.signature_key,
        hex::encode(alice.signature_public_key())
    );
    assert!(first.first_seen > 0 && first.last_seen >= first.first_seen);
    let own = {
        let agent = bob.agent().lock().await;
        let own = client_of(&bob, &agent).expect("bob's own device");
        assert_eq!(own.fingerprint, Some(fingerprint(&agent, BOB)));
        own
    };
    assert_eq!(own.user, BOB);
    assert_eq!(own.binding, SenderBinding::Basic);
    assert_eq!(bob.state().clients().len(), 2);
    assert!(new_device_notices(&bob).is_empty(), "first devices");

    // alice's second device joins by external Commit.
    let seq = bob.last_seq();
    alice.join_own_rooms().await.unwrap();
    let mut second = device(&server, ALICE, dir.path(), "alice-2").await;
    join_own_room(&mut second, &room, &changes).await;
    until_store(&bob, &changes, |s| clients_of(s, ALICE).len() == 2).await;
    let added = client_of(&bob, &second).expect("alice's second device");
    assert_eq!(added.fingerprint, Some(fingerprint(&second, ALICE)));
    let notices = new_device_notices(&bob);
    assert_eq!(notices.len(), 1, "{notices:#?}");
    let (in_room, kind, text) = &notices[0];
    assert_eq!(in_room, SYSTEM, "account-level: not {room}");
    assert_eq!(
        kind,
        &NoticeKind::NewDevice {
            user: ALICE.to_owned(),
            client: added.key.clone(),
            fingerprint: added.fingerprint.clone(),
            devices: None,
        }
    );
    let digits = added.fingerprint.clone().unwrap();
    assert!(
        text.contains(&format!(
            "has a device not seen before (fingerprint {} ...)",
            &digits[..5]
        )),
        "{text}"
    );
    let published: Vec<Change> = bob
        .changes_since(seq)
        .unwrap()
        .into_iter()
        .map(|(_, c)| c)
        .collect();
    assert!(
        published.contains(&Change::ClientAdded(added.key.clone())),
        "{published:?}"
    );
    bob.save().await.unwrap();

    // A restart reads every leaf again: nothing more is announced.
    drop(bob);
    let bob = Store::new(
        device(&server, BOB, dir.path(), "bob").await,
        InvitePolicy::Any,
    );
    bob.open_database().await.unwrap();
    assert_eq!(bob.state().clients().len(), 3, "the records were saved");
    let read = bob.leaves_read();
    bob.sync().await.unwrap();
    assert!(bob.leaves_read() > read, "the first sync read the leaves");
    assert_eq!(new_device_notices(&bob).len(), 1, "after a restart");

    // The second device's record lost, as by a crash between the notice
    // and a save that never came: made again, the notice is not.
    bob.state().remove_client(&added.key);
    bob.save().await.unwrap();
    drop(bob);
    let bob = Store::new(
        device(&server, BOB, dir.path(), "bob").await,
        InvitePolicy::Any,
    );
    bob.open_database().await.unwrap();
    bob.sync().await.unwrap();
    assert!(client_of(&bob, &second).is_some(), "made again");
    assert_eq!(new_device_notices(&bob).len(), 1, "the notice's key");
}

/// A second did_webvh device of a contact, listed by the log bob pinned,
/// is recorded and not announced (decision mimid-1wgh.209).
#[tokio::test]
async fn a_contacts_device_their_pinned_log_lists_is_not_announced() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let changes = server.changes.clone();
    let mut a1 = device(&server, ALICE, dir.path(), "alice-1").await;
    let mut a2 = device(&server, ALICE, dir.path(), "alice-2").await;
    let log = log(ALICE, 0x11, &[&a1, &a2]);
    let scid = log.verified().scid().to_owned();
    for d in [&mut a1, &mut a2] {
        d.use_did_webvh_credential(log.credential().unwrap())
            .await
            .unwrap();
    }
    let bob = store(&server, BOB, dir.path(), "bob").await;
    bob.agent()
        .lock()
        .await
        .publish_key_packages(1)
        .await
        .unwrap();
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();
    until_store(&bob, &changes, |s| clients_of(s, ALICE).len() == 1).await;
    assert_eq!(
        bob.agent().lock().await.pinned_scid(ALICE),
        Some(scid.as_str())
    );

    a1.join_own_rooms().await.unwrap();
    join_own_room(&mut a2, &room, &changes).await;
    until_store(&bob, &changes, |s| clients_of(s, ALICE).len() == 2).await;
    for d in [&a1, &a2] {
        let client = client_of(&bob, d).unwrap();
        assert!(
            matches!(&client.binding, SenderBinding::DidWebvh { scid: s, .. } if *s == scid),
            "{client:?}"
        );
    }
    assert!(
        new_device_notices(&bob).is_empty(),
        "{:#?}",
        new_device_notices(&bob)
    );
}

/// The owner is told of a new device of their own, did_webvh included
/// (decision mimid-1wgh.209, Mark's Q3 C), and the notice makes no person
/// record of them.
#[tokio::test]
async fn the_owner_is_told_of_their_own_new_did_webvh_device() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let changes = server.changes.clone();
    let mut a1 = device(&server, ALICE, dir.path(), "alice-1").await;
    let mut a2 = device(&server, ALICE, dir.path(), "alice-2").await;
    let log = log(ALICE, 0x11, &[&a1, &a2]);
    for d in [&mut a1, &mut a2] {
        d.use_did_webvh_credential(log.credential().unwrap())
            .await
            .unwrap();
    }
    let alice = Store::new(a1, InvitePolicy::Any);
    alice.open_database().await.unwrap();
    let room = {
        let mut agent = alice.agent().lock().await;
        let room = agent.host_room(&HostOptions::named("r")).await.unwrap();
        agent.join_own_rooms().await.unwrap();
        room
    };
    until_store(&alice, &changes, |s| {
        in_room(s, &room) && clients_of(s, ALICE).len() == 1
    })
    .await;
    assert!(new_device_notices(&alice).is_empty(), "this device");

    join_own_room(&mut a2, &room, &changes).await;
    until_store(&alice, &changes, |s| clients_of(s, ALICE).len() == 2).await;
    let added = client_of(&alice, &a2).unwrap();
    assert!(matches!(added.binding, SenderBinding::DidWebvh { .. }));
    let notices = new_device_notices(&alice);
    assert_eq!(notices.len(), 1, "{notices:#?}");
    let (in_room, kind, text) = &notices[0];
    assert_eq!(in_room, SYSTEM, "account-level: not {room}");
    assert!(
        matches!(kind, NoticeKind::NewDevice { user, client, .. }
                 if user == ALICE && *client == added.key),
        "{kind:?}"
    );
    assert!(
        text.contains("a new device was added to your identity"),
        "{text}"
    );
    assert!(
        text.contains("If this wasn't you, your identity key may be compromised"),
        "{text}"
    );
    assert_eq!(alice.state().person_of_user(ALICE), None);
}

/// Accepting a contact's changed identity rebinds their devices at the
/// next sync, though no epoch moved (bead mimid-7n7n.10.4's note): the
/// store's leaves are kept by epoch and by the agent's binding
/// generation.
#[tokio::test]
async fn an_accepted_identity_rebinds_the_clients_without_a_commit() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let changes = server.changes.clone();
    let mut a1 = device(&server, ALICE, dir.path(), "alice-1").await;
    let log = log(ALICE, 0x11, &[&a1]);
    let scid = log.verified().scid().to_owned();
    a1.use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    let bob = store(&server, BOB, dir.path(), "bob").await;
    bob.agent()
        .lock()
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    let one = a1.host_room(&HostOptions::named("one")).await.unwrap();
    a1.invite(&one, BOB).await.unwrap();
    until_store(&bob, &changes, |s| clients_of(s, ALICE).len() == 1).await;

    // A BasicCredential device of alice's, against bob's pin.
    let mut basic = device(&server, ALICE, dir.path(), "alice-basic").await;
    let two = basic.host_room(&HostOptions::named("two")).await.unwrap();
    basic.invite(&two, BOB).await.unwrap();
    until_store(&bob, &changes, |s| clients_of(s, ALICE).len() == 2).await;
    let changed = client_of(&bob, &basic).unwrap();
    assert_eq!(
        changed.binding,
        SenderBinding::DidWebvhChanged {
            scid: None,
            pinned: scid.clone()
        }
    );
    // Its identity notice says it; a new-device notice would say it twice.
    assert!(new_device_notices(&bob).is_empty());

    let seq = bob.last_seq();
    let epochs = {
        let mut agent = bob.agent().lock().await;
        agent.accept_identity(ALICE, None).await.unwrap();
        (agent.epoch(&one).unwrap(), agent.epoch(&two).unwrap())
    };
    bob.sync().await.unwrap();
    {
        let agent = bob.agent().lock().await;
        assert_eq!(
            (agent.epoch(&one).unwrap(), agent.epoch(&two).unwrap()),
            epochs,
            "no Commit"
        );
    }
    let rebound = client_of(&bob, &basic).unwrap();
    assert_eq!(rebound.binding, SenderBinding::Basic);
    assert_eq!(rebound.first_seen, changed.first_seen);
    assert!(
        bob.changes_since(seq)
            .unwrap()
            .iter()
            .any(|(_, c)| *c == Change::ClientChanged(rebound.key.clone())),
        "a ClientChanged"
    );
    assert!(new_device_notices(&bob).is_empty());
}

/// A contact first pinned in one room rebinds their BasicCredential
/// device in another, whose epoch did not move: bob first shares a room
/// with alice's BasicCredential device, then one with her did_webvh
/// device, which pins her.
#[tokio::test]
async fn a_new_pin_rebinds_a_device_in_another_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let changes = server.changes.clone();
    let bob = store(&server, BOB, dir.path(), "bob").await;
    bob.agent()
        .lock()
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    let mut basic = device(&server, ALICE, dir.path(), "alice-basic").await;
    let one = basic.host_room(&HostOptions::named("one")).await.unwrap();
    basic.invite(&one, BOB).await.unwrap();
    until_store(&bob, &changes, |s| clients_of(s, ALICE).len() == 1).await;
    assert_eq!(
        client_of(&bob, &basic).unwrap().binding,
        SenderBinding::Basic
    );
    let epoch = bob.agent().lock().await.epoch(&one).unwrap();

    let mut a1 = device(&server, ALICE, dir.path(), "alice-1").await;
    let log = log(ALICE, 0x11, &[&a1]);
    let scid = log.verified().scid().to_owned();
    a1.use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    let two = a1.host_room(&HostOptions::named("two")).await.unwrap();
    a1.invite(&two, BOB).await.unwrap();
    until_store(&bob, &changes, |s| clients_of(s, ALICE).len() == 2).await;
    assert_eq!(bob.agent().lock().await.epoch(&one).unwrap(), epoch);
    assert_eq!(
        client_of(&bob, &basic).unwrap().binding,
        SenderBinding::DidWebvhChanged {
            scid: None,
            pinned: scid
        }
    );
    // Her did_webvh device is a second device of hers, and its pinned
    // log vouches for it: no new-device notice.
    assert!(new_device_notices(&bob).is_empty());
}
