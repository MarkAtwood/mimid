//! A catalogue room looked up on the user's request
//! (docs/design/room-catalogue.md §5 and §8 "Agent and protocol"; bead
//! mimid-7n7n.41.5), through a real hub: `Store::lookup_room` asks the
//! room's hub for its GroupInfo (protocol-07 §5.6) once per call, keeps
//! what it says, or the hub's refusal, as the room's details row, and
//! applies §5.1's rule 3: a room that refused, or said it is not open, is
//! not asked again without `again`. A room the catalogue does not hold
//! is recorded with one `Requested` sighting and then looked up (bead
//! mimid-7n7n.41.17; decision mimid-1wgh.338). Nothing is asked for what
//! is no room URI, nor when the catalogue is listed or a sync runs.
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

use mimi_room_policy::{Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_agent_core::{Agent, AgentConfig, HostOptions};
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
/// The role an open joiner takes: role 0's (0 -> targets) entry.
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
    })
    .await
    .unwrap()
}

/// The roles of an open-join room as mimid-server's
/// tests/stream_two_providers.rs has them: role 0 holds `canOpenJoin`,
/// with a (0 -> [2]) entry; the creator is role 3.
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
    admin.push(Capability::CAN_ADD_PARTICIPANT);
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
    bob.open_database().unwrap();

    let open = alice
        .host_room(&HostOptions {
            discoverable: true,
            roles: Some(open_join_roles()),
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

/// bob types room URIs he never met (decision mimid-1wgh.338). Each is
/// recorded with one `Requested` sighting, from no one, before it is
/// asked for, and then looked up as a catalogue room is: alice's open
/// room gives its details, a room the hub does not have is kept as
/// `noSuchRoom`, and a request that fails keeps the sighting and no
/// details. Asking again adds no sighting. A URI that names no room is
/// refused with nothing recorded or asked; listing and syncing ask for
/// nothing; the rows are as loaded after a restart.
#[tokio::test]
async fn bob_looks_up_rooms_he_typed() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().unwrap();

    let typed = alice
        .host_room(&HostOptions {
            discoverable: true,
            roles: Some(open_join_roles()),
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

    // A room the hub does not have: recorded, and kept as refused.
    let entry = bob.lookup_room(missing, false).await.unwrap();
    assert_eq!(requests(&bob), 3);
    assert_eq!(kinds(&entry), [SightingKind::Requested]);
    assert_eq!(
        details(&entry).2,
        DetailsRecord::Refused {
            refusal: LookupRefusal::NoSuchRoom
        }
    );

    // A request that fails: the sighting stays, with no details.
    bob.provider().fail_next_request(OpKind::FetchGroupInfo);
    assert!(matches!(
        bob.lookup_room(unanswered, false).await,
        Err(ActionError::Agent(_))
    ));
    assert_eq!(requests(&bob), 4);
    let entry = bob.catalogue_room(unanswered).expect("recorded");
    assert_eq!(kinds(&entry), [SightingKind::Requested]);
    assert_eq!(entry.details, None);
    // Asked again, it is a catalogue room: no second sighting.
    let entry = bob.lookup_room(unanswered, false).await.unwrap();
    assert_eq!(requests(&bob), 5);
    assert_eq!(kinds(&entry), [SightingKind::Requested]);
    assert_eq!(
        details(&entry).2,
        DetailsRecord::Refused {
            refusal: LookupRefusal::NoSuchRoom
        }
    );

    // Listing and syncing ask for nothing.
    assert_eq!(bob.catalogue().len(), 3);
    bob.sync().await.unwrap();
    assert_eq!(requests(&bob), 5);

    // Saved as kind 6, and loaded so after a restart.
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
    let mut expected = vec![
        (typed.clone(), 6),
        (missing.to_owned(), 6),
        (unanswered.to_owned(), 6),
    ];
    expected.sort();
    assert_eq!(rows, expected);
    drop(database);
    drop(bob);

    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().unwrap();
    assert_eq!(bob.catalogue(), held, "loaded as saved");
}
