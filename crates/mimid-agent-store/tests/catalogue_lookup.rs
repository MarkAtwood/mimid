//! A catalogue room looked up on the user's request
//! (docs/design/room-catalogue.md §5 and §8 "Agent and protocol"; bead
//! mimid-7n7n.41.5), through a real hub: `Store::lookup_room` asks the
//! room's hub for its GroupInfo (protocol-07 §5.6) once per call, keeps
//! what it says, or the hub's refusal, as the room's details row, and
//! applies §5.1's rule 3: a room that refused, or said it is not open, is
//! not asked again without `again`. A room the catalogue does not hold
//! is looked up with nothing recorded, and is recorded with one
//! `Requested` sighting only when its details come back (beads
//! mimid-7n7n.41.17, mimid-7n7n.41.18; decision mimid-1wgh.338). Nothing
//! is asked for what is no room URI, nor when the catalogue is listed or
//! a sync runs.
//!
//! Oracles: what alice made each room with (its name, `discoverable`,
//! role 0's `canOpenJoin` and its target role, one participant and one
//! client); room-policy-04 §8.1.1 and the hub's room policy, which serve
//! a GroupInfo to a non-participant only when role 0 holds `canOpenJoin`
//! (mimid-server `hub::policy::authorize_group_info`); and the agent's
//! stream counter of `FetchGroupInfo` requests (feature `fail-points`).

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimid_agent_core::{Agent, AgentConfig, AgentError, HostOptions};
use mimid_agent_store::catalogue::{CatalogueEntry, NewSighting};
use mimid_agent_store::record::{
    DetailsRecord, DetailsSource, LookupRefusal, RoomFacts, SightingKind,
};
use mimid_agent_store::{ActionError, Change, InvitePolicy, Store};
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
/// The role an open joiner takes: role 0's one target in a
/// `HostOptions::open_join` room, the member role of the default roles.
const MEMBER: u32 = 2;

/// A running server: its base URL and a token per user.
struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
}

/// a.example's stack as in tests/catalogue_sources.rs.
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
    let app = router(directory(&base), hub, follower).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        base: base_text,
        tokens,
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

/// bob met `uri` in a message of alice's.
fn met(bob: &Store, uri: &str) {
    bob.record_sighting(NewSighting {
        uri: uri.to_owned(),
        kind: SightingKind::Message,
        at: 1_765_000_000,
        by: Some(ALICE.to_owned()),
        message: None,
        name: None,
    })
    .unwrap();
}

fn requests(bob: &Store) -> u64 {
    bob.provider().requests(OpKind::FetchGroupInfo)
}

fn details(entry: &CatalogueEntry) -> (u64, DetailsSource, DetailsRecord) {
    let d = entry.details.clone().expect("a details row");
    (d.epoch, d.source, d.record)
}

/// bob, not in either room, looks up alice's open-join room and her
/// closed one. The open one's row says what alice made it with; the
/// closed one is `notAuthorized`, kept as a refusal, and not asked again
/// without `again`. A room the hub does not have is `noSuchRoom`. Each
/// look-up is one GroupInfo request; a refused rule, a URI that names no
/// room, a listing and a sync are none. A failed request keeps nothing.
#[tokio::test]
async fn bob_looks_rooms_up_only_when_he_asks() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();

    let open = alice
        .host_room(&HostOptions {
            discoverable: true,
            open_join: true,
            ..HostOptions::named("Open house")
        })
        .await
        .unwrap();
    let closed = alice
        .host_room(&HostOptions::named("Back office"))
        .await
        .unwrap();
    let missing = "mimi://a.example/r/nosuchroom";
    for uri in [open.as_str(), closed.as_str(), missing] {
        met(&bob, uri);
    }

    // Recording, listing and syncing ask for nothing.
    bob.sync().await.unwrap();
    assert_eq!(bob.catalogue().len(), 3);
    assert_eq!(requests(&bob), 0, "nothing asked before bob asks");

    // The open room: one request; its row is what alice made.
    let seq = bob.last_seq();
    let entry = bob.lookup_room(&open, false).await.expect("the open room");
    assert_eq!(requests(&bob), 1);
    bob.save().await.unwrap();
    assert_eq!(
        details(&entry),
        (
            alice.epoch(&open).unwrap(),
            DetailsSource::Fetched,
            DetailsRecord::Room(RoomFacts {
                room_name: Some("Open house".to_owned()),
                room_subject: None,
                description: None,
                users: 1,
                leaves: 1,
                discoverable: true,
                open_join: true,
                open_join_targets: vec![MEMBER],
                room_policy: true,
            })
        )
    );
    assert!(
        bob.changes_since(seq)
            .unwrap()
            .iter()
            .any(|(_, c)| *c == Change::CatalogueChanged(open.clone())),
        "the feed says the catalogue changed"
    );
    // Open: asked again without `again`, at the same epoch, no change.
    let again = bob.lookup_room(&open, false).await.unwrap();
    assert_eq!(requests(&bob), 2);
    assert_eq!(again.details, entry.details);

    // The closed room: refused and kept so; not asked again without
    // `again`; asked with it.
    let entry = bob.lookup_room(&closed, false).await.expect("a refusal");
    assert_eq!(requests(&bob), 3);
    let refused = (
        0,
        DetailsSource::Fetched,
        DetailsRecord::Refused {
            refusal: LookupRefusal::NotAuthorized,
        },
    );
    assert_eq!(details(&entry), refused);
    assert!(matches!(
        bob.lookup_room(&closed, false).await,
        Err(ActionError::ClosedWhenLookedUp(uri)) if uri == closed
    ));
    assert_eq!(requests(&bob), 3, "rule 3: not asked again");
    let entry = bob.lookup_room(&closed, true).await.unwrap();
    assert_eq!(requests(&bob), 4, "asked again with `again`");
    assert_eq!(details(&entry), refused);

    // A room the hub does not have (decision mimid-1wgh.337).
    let entry = bob.lookup_room(missing, false).await.unwrap();
    assert_eq!(requests(&bob), 5);
    assert_eq!(
        entry.details.unwrap().record,
        DetailsRecord::Refused {
            refusal: LookupRefusal::NoSuchRoom
        }
    );

    // Not a room URI: nothing asked.
    assert!(matches!(
        bob.lookup_room("mimi://a.example/u/alice", false).await,
        Err(ActionError::NotARoomUri(_))
    ));
    assert_eq!(requests(&bob), 5);

    // A request that fails on the way keeps nothing, and is not a
    // refusal: the room may be asked again without `again`.
    let before = bob.catalogue_room(&open).unwrap().details;
    bob.provider().fail_next_request(OpKind::FetchGroupInfo);
    assert!(matches!(
        bob.lookup_room(&open, false).await,
        Err(ActionError::Agent(_))
    ));
    assert_eq!(requests(&bob), 6);
    assert_eq!(bob.catalogue_room(&open).unwrap().details, before);

    // The rows are saved: two refusals and one room, all fetched.
    bob.save().await.unwrap();
    let database = rusqlite::Connection::open(bob.database_path()).unwrap();
    let rows: Vec<(String, i64, i64)> = database
        .prepare("SELECT uri, epoch, source FROM catalogue_details ORDER BY uri")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut expected = vec![
        (
            open.clone(),
            i64::try_from(alice.epoch(&open).unwrap()).unwrap(),
            2,
        ),
        (closed.clone(), 0, 2),
        (missing.to_owned(), 0, 2),
    ];
    expected.sort();
    assert_eq!(rows, expected);
}

/// The kinds of `entry`'s sightings, earliest first.
fn kinds(entry: &CatalogueEntry) -> Vec<SightingKind> {
    entry.sightings.iter().map(|s| s.kind).collect()
}

/// bob types room URIs he never met (decision mimid-1wgh.338, item 3 as
/// Mark changed it). Alice's open room gives its details, and is recorded
/// with them and one `Requested` sighting, from no one; asking again adds
/// no sighting. A room the hub does not have is refused with nothing
/// kept, and a request that fails keeps nothing either, so each retry is
/// sent. A URI that names no room is refused with nothing recorded or
/// asked; listing and syncing ask for nothing; the rows are as loaded
/// after a restart.
#[tokio::test]
async fn bob_looks_up_rooms_he_typed() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();

    let typed = alice
        .host_room(&HostOptions {
            discoverable: true,
            open_join: true,
            ..HostOptions::named("Typed in")
        })
        .await
        .unwrap();
    let missing = "mimi://a.example/r/nosuchroom";
    let unanswered = "mimi://a.example/r/unanswered";
    bob.sync().await.unwrap();
    assert!(bob.catalogue().is_empty());

    // No room URI: nothing recorded, nothing asked.
    assert!(matches!(
        bob.lookup_room("mimi://a.example/u/alice", false).await,
        Err(ActionError::NotARoomUri(_))
    ));
    assert!(bob.catalogue().is_empty(), "nothing recorded");
    assert_eq!(requests(&bob), 0);

    // A room he typed, in another spelling: recorded, then looked up.
    let seq = bob.last_seq();
    let entry = bob
        .lookup_room(&typed.replacen("mimi://", "MIMI://", 1), false)
        .await
        .expect("the typed room");
    assert_eq!(requests(&bob), 1);
    bob.save().await.unwrap();
    assert_eq!(entry.room.uri, typed);
    assert_eq!(kinds(&entry), [SightingKind::Requested]);
    let sighting = entry.sightings[0].clone();
    assert_eq!(
        (&sighting.by, &sighting.message, &sighting.name),
        (&None, &None, &None),
        "the user asked; no one showed it"
    );
    assert_eq!(
        details(&entry),
        (
            alice.epoch(&typed).unwrap(),
            DetailsSource::Fetched,
            DetailsRecord::Room(RoomFacts {
                room_name: Some("Typed in".to_owned()),
                room_subject: None,
                description: None,
                users: 1,
                leaves: 1,
                discoverable: true,
                open_join: true,
                open_join_targets: vec![MEMBER],
                room_policy: true,
            })
        )
    );
    assert!(
        bob.changes_since(seq)
            .unwrap()
            .iter()
            .any(|(_, c)| *c == Change::CatalogueChanged(typed.clone())),
        "the feed says the catalogue changed"
    );
    // Asked again: asked again, and no second sighting.
    let again = bob.lookup_room(&typed, false).await.unwrap();
    assert_eq!(requests(&bob), 2);
    assert_eq!(again.sightings, [sighting]);

    // A room the hub does not have: refused, and nothing kept, so rule 3
    // does not hold back a retry, which is asked again.
    for asked in [3, 4] {
        let refused = bob.lookup_room(missing, false).await;
        assert!(
            matches!(
                &refused,
                Err(ActionError::LookupRefused { room, refusal: LookupRefusal::NoSuchRoom })
                    if room == missing
            ),
            "{refused:?}"
        );
        assert_eq!(requests(&bob), asked);
        assert_eq!(bob.catalogue_room(missing), None, "nothing kept");
    }

    // A request that fails on the way: nothing kept either; the retry is
    // sent, and the hub's refusal keeps nothing.
    bob.provider().fail_next_request(OpKind::FetchGroupInfo);
    assert!(matches!(
        bob.lookup_room(unanswered, false).await,
        Err(ActionError::Agent(_))
    ));
    assert_eq!(requests(&bob), 5);
    assert_eq!(bob.catalogue_room(unanswered), None, "nothing kept");
    assert!(matches!(
        bob.lookup_room(unanswered, false).await,
        Err(ActionError::LookupRefused {
            refusal: LookupRefusal::NoSuchRoom,
            ..
        })
    ));
    assert_eq!(requests(&bob), 6);
    assert_eq!(bob.catalogue_room(unanswered), None, "nothing kept");

    // Listing and syncing ask for nothing.
    assert_eq!(bob.catalogue().len(), 1);
    bob.sync().await.unwrap();
    assert_eq!(requests(&bob), 6);

    // One sighting, of kind 6, and one details row are saved, and loaded
    // so after a restart.
    bob.save().await.unwrap();
    let held = bob.catalogue();
    let database = rusqlite::Connection::open(bob.database_path()).unwrap();
    let rows: Vec<(String, i64)> = database
        .prepare("SELECT uri, kind FROM catalogue_sightings ORDER BY uri")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows, [(typed.clone(), 6)]);
    let rows: Vec<String> = database
        .prepare("SELECT uri FROM catalogue_details")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows, [typed]);
    drop(database);
    drop(bob);

    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    assert_eq!(bob.catalogue(), held, "loaded as saved");
}

/// alice's open-join room that is not discoverable, which no sync
/// records in bob's catalogue for being in it (§3.1), so only the join
/// can record it.
async fn hidden_open_room(alice: &mut Agent, name: &str) -> String {
    alice
        .host_room(&HostOptions {
            discoverable: false,
            open_join: true,
            ..HostOptions::named(name)
        })
        .await
        .unwrap()
}

/// bob joins `room`, never met, with the Room/update of the external
/// Commit failing on the way: the join ends `UpdateQueued` and records
/// nothing, and the Commit waits in the outbox.
async fn join_queued(bob: &Store, room: &str) {
    bob.provider().fail_next_request(OpKind::Update);
    let queued = bob.join_catalogue_room(room).await;
    assert!(
        matches!(
            &queued,
            Err(ActionError::Agent(AgentError::UpdateQueued { .. }))
        ),
        "{queued:?}"
    );
    assert_eq!(bob.catalogue_room(room), None, "nothing recorded yet");
    assert!(bob.agent().lock().await.epoch(room).is_err());
}

/// A join left queued (bead mimid-7n7n.41.20): bob joins alice's open
/// room, not discoverable, that he never met, and its external Commit
/// waits in the outbox. The next sync sends it again, the hub accepts
/// it, and the room is recorded with one `Requested` sighting, as a join
/// accepted at once records it (decision mimid-1wgh.339 item 3); later
/// syncs add none.
#[tokio::test]
async fn a_queued_join_records_the_room_when_it_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    let hidden = hidden_open_room(&mut alice, "Hidden house").await;
    bob.sync().await.unwrap();

    join_queued(&bob, &hidden).await;
    let report = bob.sync().await.unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert!(bob.agent().lock().await.epoch(&hidden).is_ok(), "joined");
    let entry = bob.catalogue_room(&hidden).expect("recorded");
    assert_eq!(kinds(&entry), [SightingKind::Requested]);
    assert!(entry.joined);
    assert_eq!(
        entry.details.map(|d| d.source),
        Some(DetailsSource::Member),
        "the room record's facts; a join is not a look-up"
    );

    bob.sync().await.unwrap();
    assert_eq!(
        kinds(&bob.catalogue_room(&hidden).unwrap()),
        [SightingKind::Requested],
        "no second sighting"
    );
}

/// A join left queued that the hub refuses when it is sent again: alice
/// changes the room's subject first, so bob's external Commit is of an
/// epoch past. The sync reports the refusal, bob is not in the room, and
/// nothing is recorded (decision mimid-1wgh.339 item 3, as Mark adjusted
/// it).
#[tokio::test]
async fn a_queued_join_refused_records_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    let hidden = hidden_open_room(&mut alice, "Moving house").await;
    bob.sync().await.unwrap();

    join_queued(&bob, &hidden).await;
    alice.set_room_subject(&hidden, "moved on").await.unwrap();
    let report = bob.sync().await.unwrap();
    assert!(
        report.problems.iter().any(|p| p.starts_with(&hidden)),
        "{:?}",
        report.problems
    );
    assert!(bob.agent().lock().await.epoch(&hidden).is_err());
    assert_eq!(bob.catalogue_room(&hidden), None, "nothing recorded");
    assert!(bob.catalogue().is_empty());
}

/// A join left queued, then a restart before the next sync: the outbox
/// entry keeps that the user asked for the join, so the sync after the
/// restart records the room as before, and a second restart loads the
/// one `Requested` sighting saved.
#[tokio::test]
async fn a_queued_join_accepted_after_a_restart_records_the_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    let hidden = hidden_open_room(&mut alice, "Restart house").await;
    bob.sync().await.unwrap();

    join_queued(&bob, &hidden).await;
    bob.save().await.unwrap();
    drop(bob);

    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    assert_eq!(bob.catalogue_room(&hidden), None);
    let report = bob.sync().await.unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert!(bob.agent().lock().await.epoch(&hidden).is_ok(), "joined");
    let entry = bob.catalogue_room(&hidden).expect("recorded");
    assert_eq!(kinds(&entry), [SightingKind::Requested]);
    let held = bob.catalogue();
    drop(bob);

    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    assert_eq!(bob.catalogue(), held, "loaded as saved");
}
