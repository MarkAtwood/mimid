//! What fills the room catalogue (docs/design/room-catalogue.md §3.1 to
//! §3.3; bead mimid-7n7n.41.4): a room URI in a stored message or edit
//! makes a `Message` sighting, and no deletion of the message takes it
//! back (decision mimid-1wgh.312); a blocked sender's link makes nothing;
//! a discoverable room the user is in makes one `Member` sighting and a
//! details row per epoch; a declined invite makes `Declined`, an invite
//! whose Welcome cannot be joined makes `Lapsed`, and an unreadable one
//! makes nothing. None of it asks the provider for a GroupInfo.
//!
//! Oracles: the note's §3 and §8 "Store" and decisions mimid-1wgh.312,
//! mimid-1wgh.331 and mimid-1wgh.335; the values sent (the room URIs in
//! the text, the room name and roles the host gave, the inviter); the
//! agent's stream counter of `FetchGroupInfo` requests (feature
//! `fail-points`), with the next such request armed to fail.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use common::Outcome;
use mimi_room_policy::{Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_agent_core::{Agent, AgentConfig, FailPoint, HostOptions};
use mimid_agent_store::catalogue::CatalogueEntry;
use mimid_agent_store::content::BodyType;
use mimid_agent_store::record::{
    DetailsRecord, DetailsSource, Key, MessageExpiry, RoomFacts, Sighting, SightingKind,
};
use mimid_agent_store::sync::now_ms;
use mimid_agent_store::{Change, InvitePolicy, Store};
use mimid_live::OpKind;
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

/// A running server: its base URL and a token per user.
struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    /// What a wait is woken by.
    changes: common::Changes,
}

/// a.example's stack as in tests/expiry.rs.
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

async fn agent(server: &Server, user: &'static str, dir: &Path) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir: dir.join(user.rsplit('/').next().unwrap()),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
    })
    .await
    .unwrap()
}

/// `user`'s store over their agent, with KeyPackages to be invited with.
async fn open(server: &Server, user: &'static str, dir: &Path, policy: InvitePolicy) -> Store {
    let store = Store::new(agent(server, user, dir).await, policy);
    store.open_database().unwrap();
    store
        .agent()
        .lock()
        .await
        .publish_key_packages(4)
        .await
        .unwrap();
    store
}

/// Syncs `store` until `done` gives a value, woken between syncs by
/// `changes` or by what the last sync wrote.
async fn sync_until<T>(
    store: &Store,
    changes: &common::Changes,
    what: &str,
    done: impl Fn(&Store) -> Option<T>,
) -> T {
    let mut watch = changes.watch(store);
    watch
        .until(what, async || {
            store.sync().await.unwrap();
            match done(store) {
                Some(value) => Outcome::Ready(value),
                None => Outcome::Waiting,
            }
        })
        .await
}

/// The key of the message in `store` whose body is `text`.
fn key_of(store: &Store, text: &str) -> Option<Key> {
    store
        .state()
        .messages
        .values()
        .find(|m| m.body == text)
        .map(|m| m.key.clone())
}

fn entry(store: &Store, uri: &str) -> Option<CatalogueEntry> {
    store.catalogue_room(uri)
}

fn sightings(store: &Store, uri: &str) -> Vec<Sighting> {
    entry(store, uri).map(|e| e.sightings).unwrap_or_default()
}

/// How many rows of `catalogue_sightings` in `store`'s database are of
/// room `uri`.
fn rows_of(store: &Store, uri: &str) -> i64 {
    let database = rusqlite::Connection::open(store.database_path()).unwrap();
    database
        .query_row(
            "SELECT count(*) FROM catalogue_sightings WHERE uri = ?1",
            [uri],
            |row| row.get(0),
        )
        .unwrap()
}

/// How many `FetchGroupInfo` requests `store`'s agent has sent.
fn group_info_requests(store: &Store) -> u64 {
    store.provider().requests(OpKind::FetchGroupInfo)
}

/// alice's and bob's stores in a room alice made, bob in it: the room's
/// URI and its key in each store.
struct Pair {
    alice: Store,
    bob: Store,
    room_a: Key,
    room_b: Key,
    changes: common::Changes,
}

async fn pair(server: &Server, dir: &Path) -> Pair {
    let alice = open(server, ALICE, dir, InvitePolicy::Any).await;
    let bob = open(server, BOB, dir, InvitePolicy::Any).await;
    let room = alice
        .create_room(alice.new_key(), "linking", &[BOB.to_owned()])
        .await
        .unwrap();
    alice.save().await.unwrap();
    let room_b = sync_until(&bob, &server.changes, "bob in the room", |s| {
        s.state().room_of_uri(&room.uri).cloned()
    })
    .await;
    Pair {
        alice,
        bob,
        room_a: room.key,
        room_b,
        changes: server.changes.clone(),
    }
}

impl Pair {
    /// alice sends `text` with `expiry`; its key in bob's store once he
    /// has it.
    async fn send(&self, text: &str, expiry: MessageExpiry) -> Key {
        self.alice
            .send_with(self.alice.new_key(), &self.room_a, text, &[], expiry)
            .await
            .unwrap();
        self.alice.save().await.unwrap();
        sync_until(&self.bob, &self.changes, text, |s| key_of(s, text)).await
    }
}

/// The one sighting bob has of `uri`, checked against the message `key`
/// alice sent; returned so the caller can compare it after a deletion.
fn linked(bob: &Store, uri: &str, key: &str) -> Sighting {
    let held = sightings(bob, uri);
    assert_eq!(held.len(), 1, "{uri}: {held:?}");
    let sighting = held[0].clone();
    let received_at = bob.state().messages[key].received_at;
    assert_eq!(sighting.kind, SightingKind::Message);
    assert_eq!(sighting.by.as_deref(), Some(ALICE));
    assert_eq!(sighting.message.as_deref(), Some(key));
    assert_eq!(sighting.at, received_at / 1000);
    assert_eq!(sighting.name, None);
    sighting
}

/// §3.2 and decision mimid-1wgh.312: a room URI in a message bob stores,
/// and one in an edit of it, each make one `Message` sighting with the
/// sender, the message's key and when it arrived; alice's own copy makes
/// hers. Each way a message goes (alice's retraction, expiry under her
/// time, burn-on-read, delete after read, a local delete or hide, the
/// room's policy, and the room deleted here) leaves bob's sighting
/// exactly as it was, in memory and in the database. None of it sends a
/// GroupInfo request, though the next one would fail and one of the rooms
/// linked is real.
#[tokio::test]
async fn links_make_sightings_and_no_deletion_takes_them_back() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let (alice, bob) = (&pair.alice, &pair.bob);
    // A real room, hosted by alice's provider, that bob is not in.
    let elsewhere = alice
        .create_room(alice.new_key(), "elsewhere", &[])
        .await
        .unwrap()
        .uri;
    bob.provider().fail_next_request(OpKind::FetchGroupInfo);
    let requests = group_info_requests(bob);

    // A plain link, then an edit that names a second room.
    let seq = bob.last_seq();
    let text = format!("come to {elsewhere}.");
    let plain = pair.send(&text, MessageExpiry::default()).await;
    let first = linked(bob, &elsewhere, &plain);
    assert!(
        bob.changes_since(seq)
            .unwrap()
            .iter()
            .any(|(_, c)| *c == Change::CatalogueChanged(elsewhere.clone())),
        "the feed says the catalogue changed"
    );
    let alice_key = key_of(alice, &text).unwrap();
    let edited = "or to <mimi://hub.example/r/edited>";
    alice
        .edit(&alice_key, edited, BodyType::Plain)
        .await
        .unwrap();
    alice.save().await.unwrap();
    sync_until(bob, &pair.changes, "the edit", |s| {
        (s.state().messages[&plain].body == edited).then_some(())
    })
    .await;
    let edit_sighting = sightings(bob, "mimi://hub.example/r/edited");
    assert_eq!(edit_sighting.len(), 1, "{edit_sighting:?}");
    assert_eq!(edit_sighting[0].kind, SightingKind::Message);
    assert_eq!(edit_sighting[0].by.as_deref(), Some(ALICE));
    assert_eq!(edit_sighting[0].message.as_deref(), Some(plain.as_str()));
    assert_eq!(
        sightings(bob, &elsewhere),
        std::slice::from_ref(&first),
        "kept"
    );

    // alice's own copy, from her message and her edit as the hub
    // accepted them.
    sync_until(alice, &pair.changes, "alice's own sightings", |s| {
        let both =
            entry(s, &elsewhere).is_some() && entry(s, "mimi://hub.example/r/edited").is_some();
        both.then_some(())
    })
    .await;
    for uri in [elsewhere.as_str(), "mimi://hub.example/r/edited"] {
        let own = sightings(alice, uri);
        assert_eq!(own.len(), 1, "{own:?}");
        assert_eq!(own[0].by.as_deref(), Some(ALICE));
        assert_eq!(own[0].message.as_deref(), Some(alice_key.as_str()));
    }

    // One room per deletion path, each with its sighting before and after.
    let mut kept: Vec<(String, Sighting)> = vec![(elsewhere.clone(), first)];
    let room_named = |name: &str| format!("mimi://hub.example/r/{name}");

    // The sender's retraction.
    let uri = room_named("retracted");
    let key = pair
        .send(&format!("see {uri}"), MessageExpiry::default())
        .await;
    let before = linked(bob, &uri, &key);
    let alice_key = key_of(alice, &format!("see {uri}")).unwrap();
    alice.retract(&alice_key).await.unwrap();
    alice.save().await.unwrap();
    sync_until(bob, &pair.changes, "the retraction", |s| {
        s.state().messages[&key].deleted.map(|_| ())
    })
    .await;
    kept.push((uri, before));

    // The sender's time.
    let uri = room_named("timed");
    let deadline = now_ms() + 3_600_000;
    let expiry = MessageExpiry {
        sender_expires_at: Some(deadline),
        ..MessageExpiry::default()
    };
    let key = pair.send(&format!("see {uri}"), expiry).await;
    let before = linked(bob, &uri, &key);
    assert!(bob.expire_due(deadline).contains(&key));
    assert!(!bob.state().messages.contains_key(&key));
    kept.push((uri, before));

    // Burn-on-read.
    let uri = room_named("burned");
    let burn = MessageExpiry {
        burn_on_read: true,
        ..MessageExpiry::default()
    };
    let key = pair.send(&format!("see {uri}"), burn).await;
    let before = linked(bob, &uri, &key);
    assert!(bob.mark_read(&key, now_ms()));
    assert!(!bob.state().messages.contains_key(&key));
    kept.push((uri, before));

    // Delete after read.
    let uri = room_named("read");
    let after = MessageExpiry {
        expires_after_read_seconds: Some(2),
        ..MessageExpiry::default()
    };
    let key = pair.send(&format!("see {uri}"), after).await;
    let before = linked(bob, &uri, &key);
    let read = now_ms();
    assert!(bob.mark_read(&key, read));
    assert_eq!(bob.expire_due(read + 2_000), std::slice::from_ref(&key));
    kept.push((uri, before));

    // A local delete, and a local hide.
    let uri = room_named("deleted");
    let key = pair
        .send(&format!("see {uri}"), MessageExpiry::default())
        .await;
    let before = linked(bob, &uri, &key);
    assert!(bob.delete_message(&key).is_some());
    kept.push((uri, before));
    let uri = room_named("hidden");
    let key = pair
        .send(&format!("see {uri}"), MessageExpiry::default())
        .await;
    let before = linked(bob, &uri, &key);
    assert!(bob.mark_deleted(&key, now_ms()));
    kept.push((uri, before));

    // The room's policy: every message older than ten seconds goes.
    let uri = room_named("policy");
    let key = pair
        .send(&format!("see {uri}"), MessageExpiry::default())
        .await;
    let before = linked(bob, &uri, &key);
    let arrived = bob.state().messages[&key].received_at;
    assert!(bob.set_message_expiry(&pair.room_b, Some(10)));
    assert!(bob.expire_due(arrived + 10_001).contains(&key));
    kept.push((uri, before));
    bob.save().await.unwrap();

    for (uri, before) in &kept {
        assert_eq!(sightings(bob, uri), std::slice::from_ref(before), "{uri}");
        assert_eq!(rows_of(bob, uri), 1, "{uri}");
    }

    // The room deleted here, with what is left of its messages.
    assert!(bob.forget_room(&pair.room_b).await.is_some());
    bob.save().await.unwrap();
    for (uri, before) in &kept {
        assert_eq!(sightings(bob, uri), std::slice::from_ref(before), "{uri}");
        assert_eq!(rows_of(bob, uri), 1, "{uri}");
    }
    assert_eq!(group_info_requests(bob), requests, "nothing was looked up");
    assert_eq!(group_info_requests(alice), 0, "nothing was looked up");
}

/// §3.2: a blocked sender's messages are dropped before they are stored
/// (bead mimid-1wgh.155), so their links make no sighting.
#[tokio::test]
async fn a_blocked_senders_link_makes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let person = pair.bob.state().person_of_user(ALICE).cloned().unwrap();
    assert!(pair.bob.block_person(&person, true));
    pair.alice
        .send(
            pair.alice.new_key(),
            &pair.room_a,
            "mimi://hub.example/r/blocked",
            &[],
        )
        .await
        .unwrap();
    pair.alice.save().await.unwrap();
    let mut watch = pair.changes.watch(&pair.bob);
    watch
        .until("the blocked message", async || {
            if pair.bob.sync().await.unwrap().blocked > 0 {
                Outcome::Ready(())
            } else {
                Outcome::Waiting
            }
        })
        .await;
    assert!(
        pair.bob.catalogue().is_empty(),
        "{:?}",
        pair.bob.catalogue()
    );
}

/// The member role alice's open room gives a user who joins it.
const MEMBER: u32 = 2;

/// A room's roles in which role 0 holds `canOpenJoin` with its entry from
/// 0 to [`MEMBER`] (room-policy-04 §8.1.1), as the open room of
/// mimid-server's tests/stream_two_providers.rs has them; the creator
/// (role 3) may add members and set the subject.
fn open_join_roles() -> RoleData {
    let change = |from: u32, to: &[u32]| SingleSourceRoleChangeTargets {
        from_role_index: from,
        target_role_indexes: to.to_vec(),
    };
    let role = |role_index: u32, name: &str, caps: Vec<Capability>, changes| Role {
        role_index,
        role_name: name.to_owned(),
        role_description: String::new(),
        role_capabilities: caps,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: changes,
    };
    let member = vec![
        Capability::CAN_REMOVE_SELF,
        Capability::CAN_SEND_MESSAGE,
        Capability::CAN_RECEIVE_MESSAGE,
    ];
    let mut admin = member.clone();
    admin.extend([
        Capability::CAN_ADD_PARTICIPANT,
        Capability::CAN_CHANGE_ROOM_SUBJECT,
    ]);
    RoleData {
        roles: vec![
            role(
                0,
                "no_role",
                vec![Capability::CAN_OPEN_JOIN],
                vec![change(0, &[MEMBER])],
            ),
            role(1, "banned", vec![], vec![]),
            role(MEMBER, "member", member, vec![change(MEMBER, &[0])]),
            role(3, "admin", admin, vec![change(0, &[MEMBER])]),
        ],
    }
}

/// §3.1 and decision mimid-1wgh.335 items 2 and 3: bob in a room alice
/// made discoverable has one `Member` sighting with its name and a
/// details row of the room's epoch with what alice set; a second sync
/// adds nothing; a subject change moves the epoch and the details, not
/// the sighting. A room that is not discoverable is not catalogued. No
/// GroupInfo is asked for.
#[tokio::test]
async fn a_discoverable_room_is_met_once_with_its_details() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = open(&server, BOB, dir.path(), InvitePolicy::Any).await;
    bob.provider().fail_next_request(OpKind::FetchGroupInfo);
    let lobby = alice
        .host_room(&HostOptions {
            discoverable: true,
            roles: Some(open_join_roles()),
            ..HostOptions::named("lobby")
        })
        .await
        .unwrap();
    alice.invite(&lobby, BOB).await.unwrap();
    let closed = alice
        .host_room(&HostOptions::named("closed"))
        .await
        .unwrap();
    alice.invite(&closed, BOB).await.unwrap();
    sync_until(&bob, &server.changes, "bob in both rooms", |s| {
        let state = s.state();
        (state.room_of_uri(&lobby).is_some() && state.room_of_uri(&closed).is_some()).then_some(())
    })
    .await;
    assert!(entry(&bob, &closed).is_none(), "not discoverable");

    let epoch = bob.agent().lock().await.epoch(&lobby).unwrap();
    let met = entry(&bob, &lobby).expect("catalogued");
    assert!(met.joined);
    assert_eq!(met.sightings.len(), 1, "{:?}", met.sightings);
    let sighting = met.sightings[0].clone();
    assert_eq!(sighting.kind, SightingKind::Member);
    assert_eq!(sighting.by, None);
    assert_eq!(sighting.message, None);
    assert_eq!(sighting.name.as_deref(), Some("lobby"));
    let details = met.details.expect("details");
    assert_eq!(details.source, DetailsSource::Member);
    assert_eq!(details.epoch, epoch);
    // What alice set: the name, no subject yet, no description, the
    // two of them on a device each, role 0 open to MEMBER.
    let expected = RoomFacts {
        room_name: Some("lobby".to_owned()),
        room_subject: Some(String::new()),
        description: None,
        users: 2,
        leaves: 2,
        discoverable: true,
        open_join: true,
        open_join_targets: vec![MEMBER],
        room_policy: true,
    };
    assert_eq!(details.record, DetailsRecord::Room(expected.clone()));

    bob.sync().await.unwrap();
    bob.sync().await.unwrap();
    assert_eq!(
        sightings(&bob, &lobby),
        std::slice::from_ref(&sighting),
        "once"
    );

    alice.set_room_subject(&lobby, "news").await.unwrap();
    sync_until(&bob, &server.changes, "the new subject", |s| {
        let state = s.state();
        let key = state.room_of_uri(&lobby)?;
        (state.rooms[key].subject.as_deref() == Some("news")).then_some(())
    })
    .await;
    let after = entry(&bob, &lobby).unwrap();
    assert_eq!(after.sightings, [sighting], "still once");
    let details = after.details.unwrap();
    assert!(details.epoch > epoch, "{} after {epoch}", details.epoch);
    assert_eq!(
        details.record,
        DetailsRecord::Room(RoomFacts {
            room_subject: Some("news".to_owned()),
            ..expected
        })
    );
    bob.save().await.unwrap();
    assert_eq!(rows_of(&bob, &lobby), 1);
    assert_eq!(group_info_requests(&bob), 0, "nothing was looked up");
}

/// §3.3 and decision mimid-1wgh.335 items 4 and 5: a declined invite
/// makes `Declined` with its inviter and name; an invite whose Welcome
/// cannot be joined makes `Lapsed`, once however often it is tried, and
/// stays pending; an invite whose Welcome could not be read makes
/// nothing when declined. No GroupInfo is asked for.
#[tokio::test]
async fn declined_and_lapsed_invites_are_met() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = open(&server, BOB, dir.path(), InvitePolicy::Never).await;
    bob.provider().fail_next_request(OpKind::FetchGroupInfo);
    let pending = |s: &Store| {
        s.state()
            .invites
            .first()
            .map(|i| (i.number, i.room.clone()))
    };

    // Declined.
    let declined = alice
        .host_room(&HostOptions::named("declined"))
        .await
        .unwrap();
    alice.invite(&declined, BOB).await.unwrap();
    let (number, room) = sync_until(&bob, &server.changes, "the first invite", pending).await;
    assert_eq!(room.as_deref(), Some(declined.as_str()));
    let seq = bob.last_seq();
    bob.decline_invite(number).await.unwrap();
    let held = sightings(&bob, &declined);
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].kind, SightingKind::Declined);
    assert_eq!(held[0].by.as_deref(), Some(ALICE));
    assert_eq!(held[0].name.as_deref(), Some("declined"));
    assert_eq!(held[0].message, None);
    bob.save().await.unwrap();
    assert!(
        bob.changes_since(seq)
            .unwrap()
            .iter()
            .any(|(_, c)| *c == Change::CatalogueChanged(declined.clone()))
    );
    assert_eq!(rows_of(&bob, &declined), 1);

    // Lapsed: the Welcome cannot be joined from, twice.
    let lapsed = alice
        .host_room(&HostOptions::named("lapsed"))
        .await
        .unwrap();
    alice.invite(&lapsed, BOB).await.unwrap();
    let (number, _) = sync_until(&bob, &server.changes, "the second invite", pending).await;
    for _ in 0..2 {
        bob.agent().lock().await.fail_next(FailPoint::JoinWelcome);
        assert!(bob.accept_invite(number).await.is_err());
        assert!(bob.state().invites.iter().any(|i| i.number == number));
    }
    let held = sightings(&bob, &lapsed);
    assert_eq!(held.len(), 1, "once: {held:?}");
    assert_eq!(held[0].kind, SightingKind::Lapsed);
    assert_eq!(held[0].by.as_deref(), Some(ALICE));
    assert_eq!(held[0].name.as_deref(), Some("lapsed"));
    // A failure that is not the Welcome's is not a lapse.
    assert!(bob.accept_invite(number + 1_000).await.is_err());
    // It can still be joined.
    assert_eq!(bob.accept_invite(number).await.unwrap(), lapsed);
    assert_eq!(sightings(&bob, &lapsed).len(), 1);

    // An unreadable Welcome: no room, so nothing.
    let unread = alice
        .host_room(&HostOptions::named("unread"))
        .await
        .unwrap();
    bob.agent().lock().await.fail_next(FailPoint::ReadInvite);
    alice.invite(&unread, BOB).await.unwrap();
    let (number, room) = sync_until(&bob, &server.changes, "the third invite", |s| {
        s.state()
            .invites
            .iter()
            .find(|i| i.room.as_deref() != Some(lapsed.as_str()))
            .map(|i| (i.number, i.room.clone()))
    })
    .await;
    assert_eq!(room, None, "its Welcome was not read");
    bob.decline_invite(number).await.unwrap();
    assert!(entry(&bob, &unread).is_none());
    let uris: Vec<String> = bob.catalogue().into_iter().map(|e| e.room.uri).collect();
    assert_eq!(uris.len(), 2, "{uris:?}");
    assert_eq!(group_info_requests(&bob), 0, "nothing was looked up");
}
