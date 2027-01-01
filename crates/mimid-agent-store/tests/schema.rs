//! The agent database's tables are per user (docs/design/multi-user-agent.md
//! §2.2; bead mimid-vc8m.3): every table of a fresh `mimid.sqlite`, as a
//! running agent leaves it with its store, credentials and push tables,
//! has `user_id` (`owner` in OpenMLS's tables, §2.1) as the first column
//! of its primary key or of a unique index, unless it is on [`GLOBAL`],
//! which says why it is not, or on [`ROW_ID_KEYED`], which says why an
//! index that is not unique serves. A table added later without a key of the
//! user's fails here until it gets one or a line in [`GLOBAL`].
//!
//! And two users' rows in the same tables are apart: the same room key,
//! each user's own feed sequence, each user's own blobs.
//!
//! Oracle: SQLite's own catalogue (`sqlite_master`, `PRAGMA table_info`,
//! `PRAGMA index_list`, `PRAGMA index_info`), read by a connection of its
//! own.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimid_agent_core::{Agent, AgentConfig, UserId};
use mimid_agent_store::credentials::Credentials;
use mimid_agent_store::db::Database;
use mimid_agent_store::push::PushSubscriptions;
use mimid_agent_store::record::{Room, RoomStatus};
use mimid_agent_store::{InvitePolicy, State, Store};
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
use rusqlite::Connection;

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";

/// The tables that are the database's and no user's, each with why.
const GLOBAL: &[(&str, &str)] = &[
    (
        "schema_version",
        "one row per part of the schema, whose layout every user's rows share",
    ),
    (
        "users",
        "the users themselves: the table every user_id refers to",
    ),
    (
        "edits",
        "the record of `danger` edits, the operator's to the whole file \
         (mimid-agent-store `edit`), not any user's action",
    ),
    (
        "operator_token",
        "the operator's agent token (its SHA-256), which admits a front end \
         as no user's and is no user's credential (docs/design/multi-user-agent.md \
         §4; bead mimid-vc8m.5)",
    ),
    (
        "credential_secrets",
        "the server secret the fake SCRAM salt of a name no user has is made \
         with: one for the database, since the name it answers for is no \
         user's (docs/design/multi-user-agent.md §4; bead mimid-vc8m.5)",
    ),
    (
        "push_server_keys",
        "keys that identify the agent and no user: the IRC front end's Web Push \
         application-server (VAPID) key, which identifies the server to a push \
         service and is advertised before a login picks the user \
         (docs/design/multi-user-agent.md §5; bead mimid-vc8m.6)",
    ),
    (
        "sqlite_sequence",
        "SQLite's own counter for AUTOINCREMENT columns",
    ),
    (
        "openmls_sqlite_storage_migrations",
        "OpenMLS's record of the schema migrations it ran on the file",
    ),
];

/// Tables that are per user but keyed by a row id unique across users,
/// found by an index that is not unique and starts with the user, each
/// with why. Only OpenMLS's, whose layout is the openmls fork's.
const ROW_ID_KEYED: &[(&str, &str)] = &[(
    "openmls_own_leaf_nodes",
    "its AUTOINCREMENT id orders a group's leaf nodes; rows are found by \
     the index (owner, group_id) (openmls fork, sqlite_storage \
     migrations/V7__owner.sql)",
)];

/// a.example's stack as mimid-server's `main.rs` wires it, on
/// `127.0.0.1:0`, with an account for `user`: its base URL and the
/// user's token.
async fn server(dir: &Path, user: &str) -> (String, String) {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = mimid_server::store::Store::open_without_fsync(&dir.join("server.sqlite"), &domain)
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
    let account = store.create_account(&domain, user, 1).await.unwrap();
    let token = store
        .issue_token(&account, 2)
        .await
        .unwrap()
        .expose_secret();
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
    (base_text, token)
}

/// A key of a table: its columns in order, what it is, and whether it
/// is unique.
#[derive(Debug)]
struct Key {
    what: String,
    columns: Vec<String>,
    unique: bool,
}

/// The primary key and indexes of every table in `connection`'s
/// database, by table name.
fn keys(connection: &Connection) -> BTreeMap<String, Vec<Key>> {
    let tables: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut all = BTreeMap::new();
    for table in tables {
        let mut found = Vec::new();
        // PRAGMA table_info: the `pk` column is the column's place in the
        // primary key, from 1; 0 for a column outside it.
        let mut primary: Vec<(i64, String)> = connection
            .prepare(&format!("PRAGMA table_info(\"{table}\")"))
            .unwrap()
            .query_map([], |row| Ok((row.get::<_, i64>(5)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .filter(|(pk, _)| *pk > 0)
            .collect();
        primary.sort();
        if !primary.is_empty() {
            found.push(Key {
                what: "primary key".to_owned(),
                columns: primary.into_iter().map(|(_, name)| name).collect(),
                unique: true,
            });
        }
        let indexes: Vec<(String, bool)> = connection
            .prepare(&format!("PRAGMA index_list(\"{table}\")"))
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(1)?, row.get::<_, bool>(2)?))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for (index, unique) in indexes {
            let mut columns: Vec<(i64, String)> = connection
                .prepare(&format!("PRAGMA index_info(\"{index}\")"))
                .unwrap()
                .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            columns.sort();
            found.push(Key {
                what: format!("index {index}"),
                columns: columns.into_iter().map(|(_, name)| name).collect(),
                unique,
            });
        }
        all.insert(table, found);
    }
    all
}

#[tokio::test]
async fn every_table_is_keyed_by_its_user_or_said_to_be_global() {
    let dir = tempfile::tempdir().unwrap();
    let (base, token) = server(dir.path(), BOB).await;
    let agent = Agent::open(AgentConfig {
        server_url: base,
        token,
        user_uri: BOB.to_owned(),
        state_dir: dir.path().join("bob"),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap();
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().await.unwrap();
    let path = store.database_path().to_owned();
    let user = store.tenant();
    drop(
        mimid_agent_core::write_gate::WriteGate::of(&path)
            .with_turn(|| Credentials::open(&path, user))
            .await
            .unwrap(),
    );
    drop(
        mimid_agent_core::write_gate::WriteGate::of(&path)
            .with_turn(|| PushSubscriptions::open(&path, user))
            .await
            .unwrap(),
    );

    let keys = keys(&Connection::open(&path).unwrap());
    let mut wrong = Vec::new();
    for (table, found) in &keys {
        if GLOBAL.iter().any(|(name, _)| name == table) {
            continue;
        }
        // The openmls fork's tables (`openmls_*` and the virtual-client
        // emulation's `vc_emulation_*`, `registered_vc_emulation_*`) name
        // their user `owner` (§2.1); mimid's own name it `user_id`.
        let first_is_user = |key: &Key| {
            matches!(
                key.columns.first().map(String::as_str),
                Some("user_id" | "owner")
            )
        };
        let row_id_keyed = ROW_ID_KEYED.iter().any(|(name, _)| name == table);
        if !found
            .iter()
            .any(|key| (key.unique || row_id_keyed) && first_is_user(key))
        {
            let said: Vec<String> = found
                .iter()
                .map(|key| format!("{} ({})", key.what, key.columns.join(", ")))
                .collect();
            wrong.push(format!("{table}: {}", said.join("; ")));
        }
    }
    assert!(
        wrong.is_empty(),
        "tables with no key that starts with their user, and not on GLOBAL:\n{}",
        wrong.join("\n")
    );
    // The test reads what it means to: the tables of each part are there.
    for table in [
        "users",
        "agent_state",
        "journal",
        "outbox",
        "peer_observation",
        "meta",
        "rooms",
        "messages",
        "blob_refs",
        "uploads",
        "credentials",
        "operator_token",
        "credential_secrets",
        "push_subscriptions",
        "push_keys",
        "openmls_signature_keys",
    ] {
        assert!(keys.contains_key(table), "no table {table}: {keys:?}");
    }
    // Every global table the list names is one the database has, so the
    // list holds no table that is gone (`edits` is made by the first
    // `danger` edit, not at open).
    for (name, _) in GLOBAL.iter().chain(ROW_ID_KEYED) {
        assert!(
            keys.contains_key(*name) || *name == "edits",
            "GLOBAL names {name}, which the database lacks: {:?}",
            keys.keys()
        );
    }
}

/// The rows of `user_uri` in the database at `path`, its `users` row
/// made first if missing.
fn open_for(path: &Path, user_uri: &str) -> (Database, UserId) {
    let user = mimid_agent_core::users::ensure(&Connection::open(path).unwrap(), user_uri, "token")
        .unwrap();
    (Database::open(path, &user).unwrap(), user.user_id())
}

/// `user_uri`'s records with room `R1` at `uri`, `next_seq` set to
/// `next_seq`.
fn state(user_uri: &str, uri: &str, next_seq: u64) -> State {
    let mut state = State::new(user_uri);
    state.insert_room(Room {
        key: "R1".to_owned(),
        uri: uri.to_owned(),
        name: None,
        subject: None,
        subject_set: None,
        status: RoomStatus::Active,
        participants: Vec::new(),
        role_names: BTreeMap::new(),
        role_capabilities: BTreeMap::new(),
        message_expiry_seconds: None,
        direct: false,
        pending_direct_peer: None,
        parent: None,
        call: false,
        discoverable: false,
        open_join: false,
        access_set: None,
        ext: BTreeMap::new(),
    });
    state.next_seq = next_seq;
    state
}

#[test]
fn two_users_rows_in_the_same_tables_are_apart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (mut alice, _) = open_for(&path, ALICE);
    let (mut bob, _) = open_for(&path, BOB);
    // The same room key in each, at different rooms; different feed
    // sequences.
    let alices = state(ALICE, "mimi://a.example/r/alices", 7);
    let bobs = state(BOB, "mimi://a.example/r/bobs", 40);
    alice.save(&alices).unwrap();
    bob.save(&bobs).unwrap();
    // A second save of alice's moves her sequence on and leaves bob's.
    let mut alices = alices;
    alices.next_seq = 8;
    alice.save(&alices).unwrap();
    drop((alice, bob));

    let (mut alice, _) = open_for(&path, ALICE);
    let (mut bob, _) = open_for(&path, BOB);
    let read_alice = alice.load(ALICE).unwrap().expect("alice's store");
    let read_bob = bob.load(BOB).unwrap().expect("bob's store");
    assert_eq!(read_alice.next_seq, 8);
    assert_eq!(read_bob.next_seq, 40);
    assert_eq!(read_alice.rooms()["R1"].uri, "mimi://a.example/r/alices");
    assert_eq!(read_bob.rooms()["R1"].uri, "mimi://a.example/r/bobs");
    let rows: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT count(*) FROM rooms WHERE key = 'R1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(rows, 2, "one R1 per user");
}

#[test]
fn a_blob_another_user_references_is_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (mut alice, _) = open_for(&path, ALICE);
    let (bob, _) = open_for(&path, BOB);
    let shared = format!("s{}", "ab".repeat(32));
    let hers = format!("s{}", "cd".repeat(32));
    alice.set_blob_refs([shared.clone(), hers.clone()].into_iter().collect());
    alice.save(&State::new(ALICE)).unwrap();
    // Bob holds neither, and sees both as alice's.
    let others = bob.blobs_of_others().unwrap();
    assert!(
        others.contains(&shared) && others.contains(&hers),
        "{others:?}"
    );
    // Alice lets one go: it is no longer anyone's.
    alice.set_blob_refs([shared.clone()].into_iter().collect());
    alice.save(&State::new(ALICE)).unwrap();
    let others = bob.blobs_of_others().unwrap();
    assert!(others.contains(&shared), "{others:?}");
    assert!(!others.contains(&hers), "{others:?}");
    // And her own are not "others'" to her.
    assert!(alice.blobs_of_others().unwrap().is_empty());
}
