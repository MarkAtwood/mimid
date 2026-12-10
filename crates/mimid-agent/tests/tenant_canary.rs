//! The two-user canary (docs/design/multi-user-agent.md §3; bead
//! mimid-vc8m.4): alice and bob, users of one agent database
//! (`mimid.sqlite` in one state directory) and of one blob store, each
//! with a room, a message with two attachments (one file both of them
//! sent, one their own), a contact, an app password, a push
//! subscription and a peer observation.
//!
//! Opened as alice, every read path reachable before the daemon runs
//! several users (bead mimid-vc8m.6) shows alice's and nothing of bob's:
//! the store's records, its change feed and its blob references; JMAP's
//! `Chat/get`, `Message/query`, `Message/get` and `ChatContact/get`
//! through `AgentChat` over the store; IRC's `LIST` and `CHATHISTORY`
//! through the IRC front end over the store; the credential table, the
//! push subscriptions and the peer table. A credential of one user's
//! yields that user's `Tenant` only, and the other's is no login.
//!
//! Then alice deletes: her message, her room (and its blobs, past the
//! upload age), her app password, her push subscription and her peer
//! rows, and her credentials are opened again, which purges old revoked
//! rows. Every row of bob's, in every table keyed by user (OpenMLS's by
//! owner), is as it was before, and both files bob's message names are
//! still in the blob store.
//!
//! Oracles: markers. Each user's data carries strings that are that
//! user's only; a read as alice must hold alice's markers (so it is not
//! empty by accident) and none of bob's. Bob's rows are compared with a
//! snapshot taken by SQL before alice's deletes.
//!
//! Each user's agent is opened in turn, not both at once: one state
//! directory has one lock, and running several users' agents in one
//! process is bead mimid-vc8m.6. Peer observations are written by SQL:
//! the agent makes one only from a message of another provider.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use common::irc::Irc;
use common::{ALICE, BOB, server};
use jmap_server::{Dispatcher, Id, JmapRequest, State};
use mimid_agent_core::{Agent, AgentConfig, Tenant};
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_jmap::{AgentChat, Options};
use mimid_agent_store::action::OutgoingFile;
use mimid_agent_store::blobs::BlobStore;
use mimid_agent_store::credentials::Credentials;
use mimid_agent_store::db::Database;
use mimid_agent_store::push::{PushSubscriptions, Subscription};
use mimid_agent_store::{InvitePolicy, Store};
use rusqlite::Connection;
use rusqlite::types::Value as Sql;
use serde_json::{Value, json};

/// The file both users send.
const SHARED_FILE: &[u8] = b"the same file, sent by both users";

/// What one user put in the database, and what marks it as theirs.
struct Written {
    tenant: Tenant,
    /// The app password, as shown.
    secret: String,
    /// The room's URI.
    room_uri: String,
    /// The blob of the user's own file.
    own_blob: String,
    /// The blob of the file both users sent.
    shared_blob: String,
    /// Strings only this user's data holds.
    markers: Vec<String>,
}

/// `name`'s marker strings: in the room's name, the message, the
/// contact, the credential's name, the push endpoint, the peer domain.
fn markers(name: &str) -> Vec<String> {
    vec![
        format!("{name}-room-name"),
        format!("{name}-secret-text"),
        format!("mimi://a.example/u/{name}-friend"),
        format!("{name}-phone"),
        format!("https://push.example/{name}-endpoint"),
        format!("{name}-peer.example"),
    ]
}

fn state_dir(dir: &Path) -> std::path::PathBuf {
    dir.join("state")
}

fn database(dir: &Path) -> std::path::PathBuf {
    state_dir(dir).join(mimid_agent_core::DATABASE_FILE)
}

/// `user`'s store over an agent opened for `tenant` in the one state
/// directory, its blobs in the one blob store.
async fn open(server: &common::Server, dir: &Path, user: &str, tenant: &Tenant) -> Arc<Store> {
    let agent = Agent::open_for(
        AgentConfig {
            server_url: server.base.clone(),
            token: server.tokens[user].clone(),
            user_uri: user.to_owned(),
            state_dir: state_dir(dir),
            full_tree_hubs: Vec::new(),
            did_webvh: Default::default(),
            world_access: Default::default(),
            server_roots: Vec::new(),
        },
        tenant,
    )
    .await
    .unwrap();
    let blobs = BlobStore::open(dir.join("blobs")).unwrap();
    let store = Store::new(agent, InvitePolicy::Any).with_blobs(blobs);
    store.open_database().unwrap();
    Arc::new(store)
}

/// Fills `user`'s rows through the store, the credential table and the
/// push table, then closes the agent so the next can take the
/// directory's lock.
async fn fill(server: &common::Server, dir: &Path, user: &str, tenant: Tenant) -> Written {
    let name = user.rsplit('/').next().unwrap();
    let marks = markers(name);
    let store = open(server, dir, user, &tenant).await;
    let blobs = store.blobs().unwrap();
    let shared = blobs.put(SHARED_FILE).unwrap().id.to_string();
    let own = blobs
        .put(format!("{name}'s own file").as_bytes())
        .unwrap()
        .id
        .to_string();
    let room = store
        .create_room(store.new_key(), &marks[0], &[])
        .await
        .unwrap();
    store
        .send(
            store.new_key(),
            &room.key,
            &marks[1],
            &[
                OutgoingFile::new(shared.clone(), "text/plain", "shared.txt"),
                OutgoingFile::new(own.clone(), "text/plain", "own.txt"),
            ],
        )
        .await
        .unwrap();
    store
        .send(store.new_key(), &room.key, &format!("{name}'s second"), &[])
        .await
        .unwrap();
    store.add_person(store.new_key(), &marks[2], Some(format!("{name}'s friend")));
    store.save().await.unwrap();

    let path = store.database_path().to_owned();
    let credentials = Credentials::open(&path, store.tenant()).unwrap();
    let (_, secret) = credentials.add(&marks[3], "canary").unwrap();
    // A revoked one too, which an open of the table purges once it is
    // old enough (the snapshot below backdates bob's).
    credentials.add("revoked", "canary").unwrap();
    credentials.revoke("revoked", "canary").unwrap();
    let push = PushSubscriptions::open(&path, store.tenant()).unwrap();
    push.register(&Subscription::new(
        "irc",
        marks[4].clone(),
        BTreeMap::from([("auth".to_owned(), format!("{name}-auth"))]),
        Value::Null,
    ))
    .unwrap();
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO peer_observation \
             (user_id, peer, kind, class, first_seen_ms, last_seen_ms, count) \
             VALUES (?1, ?2, 'unfranked_in_franked_room', 'surprising', 1, 2, 3)",
            rusqlite::params![tenant.user_id().get(), marks[5]],
        )
        .unwrap();

    store.close().await.unwrap();
    drop(store);
    Written {
        tenant,
        secret: secret.shown().to_owned(),
        room_uri: room.uri,
        own_blob: own,
        shared_blob: shared,
        markers: marks,
    }
}

/// Fails if `seen`, what a read path of alice's gave, lacks one of
/// `mine` or holds one of `theirs`.
fn only_mine(what: &str, seen: &str, mine: &[&str], theirs: &Written) {
    for marker in mine {
        assert!(
            seen.contains(marker),
            "{what} lacks alice's {marker}: {seen}"
        );
    }
    for marker in theirs
        .markers
        .iter()
        .map(String::as_str)
        .chain([theirs.room_uri.as_str(), theirs.own_blob.as_str()])
    {
        assert!(
            !seen.contains(marker),
            "{what} shows bob's {marker}: {seen}"
        );
    }
}

/// Every row of `tenant`'s, in every table keyed by `user_id` (and
/// OpenMLS's, keyed by `owner`), as text, sorted.
fn rows_of(path: &Path, tenant: &Tenant) -> BTreeMap<String, Vec<String>> {
    let connection = Connection::open(path).unwrap();
    let tables: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut all = BTreeMap::new();
    for table in tables {
        let columns: Vec<String> = connection
            .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let (column, key) = if columns.iter().any(|c| c == "user_id") {
            ("user_id", Sql::Integer(tenant.user_id().get()))
        } else if columns.iter().any(|c| c == "owner") {
            ("owner", Sql::Blob(tenant.user_id().mls_owner()))
        } else {
            continue;
        };
        let mut select = connection
            .prepare(&format!("SELECT * FROM \"{table}\" WHERE {column} = ?1"))
            .unwrap();
        let width = select.column_count();
        let mut rows: Vec<String> = select
            .query_map([key], |row| {
                (0..width)
                    .map(|i| row.get::<_, Sql>(i).map(|v| format!("{v:?}")))
                    .collect::<Result<Vec<_>, _>>()
                    .map(|v| v.join("|"))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        rows.sort();
        all.insert(table, rows);
    }
    all
}

/// One JMAP method call on `dispatcher` for account `account`; its
/// response arguments.
async fn call(dispatcher: &Dispatcher<Id>, account: &Id, method: &str, mut args: Value) -> Value {
    args["accountId"] = json!(account.as_ref());
    let request: JmapRequest = serde_json::from_value(json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:chat"],
        "methodCalls": [[method, args, "c0"]],
    }))
    .unwrap();
    let response = dispatcher
        .dispatch(request, account.clone(), State::from("0"))
        .await;
    let response = serde_json::to_value(response).unwrap();
    let [name, args, _] = &response["methodResponses"][0].as_array().unwrap()[..] else {
        panic!("{response}");
    };
    assert_eq!(name, method, "{args}");
    args.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_users_reads_and_deletes_never_reach_the_others_rows() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let path = database(dir.path());
    // The rows of both users, as enrolment will make them (bead
    // mimid-vc8m.7): the first as the daemon makes its one user, the
    // second added beside it.
    let alice =
        mimid_agent_core::users::single_user_at(&path, ALICE, &server.tokens[ALICE]).unwrap();
    let bob =
        mimid_agent_core::users::add(&Connection::open(&path).unwrap(), BOB, &server.tokens[BOB])
            .unwrap();
    assert_ne!(alice, bob);

    let alice = fill(&server, dir.path(), ALICE, alice).await;
    let bob = fill(&server, dir.path(), BOB, bob).await;
    // Bob's credential is bob's login, and alice's is alice's: the check
    // is across users, and the token names its user (bead
    // mimid-vc8m.5). Before the snapshot: an open of a user's table
    // purges that user's old revoked rows.
    let bobs_credentials = Arc::new(Credentials::open(&path, &bob.tenant).unwrap());
    assert_eq!(
        bobs_credentials
            .logins()
            .check_plain(alice.secret.as_bytes(), None)
            .unwrap()
            .tenant(),
        Some(&alice.tenant)
    );
    assert_eq!(
        bobs_credentials
            .logins()
            .check_plain(bob.secret.as_bytes(), None)
            .unwrap()
            .tenant(),
        Some(&bob.tenant)
    );
    // Bob's revoked credential is old enough to purge, so that alice's
    // open of her table, which purges hers, is seen not to purge his.
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE credentials SET revoked_at = 1 WHERE user_id = ?1 AND revoked_at IS NOT NULL",
            [bob.tenant.user_id().get()],
        )
        .unwrap();
    let bobs_rows = rows_of(&path, &bob.tenant);
    assert!(
        bobs_rows.values().map(Vec::len).sum::<usize>() > 10,
        "bob has rows to keep: {bobs_rows:#?}"
    );
    let mine: Vec<&str> = alice.markers.iter().map(String::as_str).collect();

    // ---- reads, as alice ----
    let store = open(&server, dir.path(), ALICE, &alice.tenant).await;
    assert_eq!(store.tenant(), &alice.tenant);
    {
        let state = store.state();
        let records = format!("{:?} {:?} {:?}", state.rooms, state.messages, state.people);
        only_mine("the store's records", &records, &mine[..3], &bob);
    }
    let referenced = format!("{:?}", store.referenced_blobs());
    only_mine(
        "the store's blob references",
        &referenced,
        &[alice.own_blob.as_str()],
        &bob,
    );

    // A credential is its own user's only.
    let credentials = Arc::new(Credentials::open(&path, store.tenant()).unwrap());
    let login = credentials
        .logins()
        .check_plain(alice.secret.as_bytes(), None)
        .expect("alice's password is alice's login");
    assert_eq!(login.tenant(), Some(&alice.tenant));
    for name in ["alice", "bob"] {
        let username = Some(name.as_bytes());
        let logins = credentials.logins();
        assert_eq!(
            logins
                .check_plain(bob.secret.as_bytes(), username)
                .map(|l| l.tenant().cloned()),
            (name == "bob").then(|| Some(bob.tenant.clone())),
            "bob's password is bob's login only, under bob's name only"
        );
        assert_eq!(
            logins
                .check_bearer(bob.secret.as_bytes(), username)
                .map(|l| l.tenant().cloned()),
            (name == "bob").then(|| Some(bob.tenant.clone()))
        );
    }
    let listed = format!("{:?}", credentials.list());
    only_mine("the credential list", &listed, &[mine[3]], &bob);

    let push = PushSubscriptions::open(&path, store.tenant()).unwrap();
    let endpoints = format!(
        "{:?}",
        push.list("irc")
            .unwrap()
            .into_iter()
            .map(|s| s.endpoint)
            .collect::<Vec<_>>()
    );
    only_mine("the push subscriptions", &endpoints, &[mine[4]], &bob);

    let peers = format!("{:?}", store.peers().await.unwrap());
    only_mine("the peer table", &peers, &[mine[5]], &bob);

    // JMAP, through the handlers over the store.
    let account = Id::from("alice");
    let chat =
        Arc::new(AgentChat::over(Arc::clone(&store), account.clone(), Options::default()).unwrap());
    let mut dispatcher = Dispatcher::new();
    AgentChat::register(&chat, &mut dispatcher);
    let chats = call(&dispatcher, &account, "Chat/get", json!({"ids": null})).await;
    let mut ids = Vec::new();
    for chat in chats["list"].as_array().unwrap() {
        let query = call(
            &dispatcher,
            &account,
            "Message/query",
            json!({"filter": {"chatId": chat["id"].clone()}}),
        )
        .await;
        ids.extend(query["ids"].as_array().unwrap().iter().cloned());
    }
    let messages = call(&dispatcher, &account, "Message/get", json!({"ids": ids})).await;
    let contacts = call(
        &dispatcher,
        &account,
        "ChatContact/get",
        json!({"ids": null}),
    )
    .await;
    only_mine("JMAP Chat/get", &chats.to_string(), &[mine[0]], &bob);
    only_mine("JMAP Message/get", &messages.to_string(), &[mine[1]], &bob);
    only_mine(
        "JMAP ChatContact/get",
        &contacts.to_string(),
        &[mine[2]],
        &bob,
    );

    // IRC, through the front end over the store, logged in with alice's
    // password; bob's is refused.
    let irc = IrcFrontEnd::bind(
        Arc::clone(&store),
        IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.canary"),
        Arc::clone(&credentials),
        None,
    )
    .await
    .unwrap();
    let irc_addr = irc.local_addr();
    let (stop_irc, stopped) = tokio::sync::watch::channel(false);
    let serving = tokio::spawn(irc.serve(stopped));
    let (mut client, _) = Irc::register(
        irc_addr,
        &alice.secret,
        "alice",
        &["batch", "message-tags", "server-time", "draft/chathistory"],
    )
    .await;
    client.send("LIST").await;
    let listed = client.sync().await;
    let channels: Vec<String> = listed
        .iter()
        .filter(|m| m.command == "322")
        .map(|m| m.params[1].clone())
        .collect();
    assert_eq!(channels.len(), 1, "alice's one room: {listed:#?}");
    client
        .send(&format!("CHATHISTORY LATEST {} * 50", channels[0]))
        .await;
    let history: Vec<String> = client.sync().await.into_iter().map(|m| m.raw).collect();
    only_mine("IRC CHATHISTORY", &history.join("\n"), &[mine[1]], &bob);
    let mut refused = Irc::connect(irc_addr).await;
    refused.send(&format!("PASS {}", bob.secret)).await;
    refused.send("NICK bob").await;
    refused.send("USER bob 0 * :bob").await;
    let answer = refused
        .until("a refusal", |m| m.command == "464" || m.command == "001")
        .await;
    assert_eq!(answer.command, "464", "bob's password is no login here");
    drop(refused);
    drop(client);
    stop_irc.send(true).unwrap();
    serving.await.unwrap();
    // A login is bound to its user: alice's store behind a front end
    // given bob's table, where bob's password matches, still refuses it.
    let crossed = IrcFrontEnd::bind(
        Arc::clone(&store),
        IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.canary"),
        Arc::clone(&bobs_credentials),
        None,
    )
    .await
    .unwrap();
    let crossed_addr = crossed.local_addr();
    let (stop_crossed, stopped) = tokio::sync::watch::channel(false);
    let serving = tokio::spawn(crossed.serve(stopped));
    let mut refused = Irc::connect(crossed_addr).await;
    refused.send(&format!("PASS {}", bob.secret)).await;
    refused.send("NICK bob").await;
    refused.send("USER bob 0 * :bob").await;
    let answer = refused
        .until("a refusal", |m| m.command == "464" || m.command == "001")
        .await;
    assert_eq!(answer.command, "464", "bob's login is not alice's store's");
    drop(refused);
    stop_crossed.send(true).unwrap();
    serving.await.unwrap();
    drop(bobs_credentials);

    // ---- deletes, as alice ----
    let message = store
        .state()
        .messages
        .values()
        .find(|m| m.body == "alice's second")
        .map(|m| m.key.clone())
        .unwrap();
    assert!(store.delete_message(&message).is_some());
    let room = store.state().room_of_uri(&alice.room_uri).cloned().unwrap();
    let mut forgotten = store.forget_room(&room).await.unwrap();
    store.save().await.unwrap();
    // Past the age an upload is kept unreferenced (RFC 8620 §6), the
    // blobs of the room are deleted unless something still names them:
    // alice's own goes, the file bob sent too stays.
    forgotten.at += 2 * mimid_agent_store::blobs::MIN_UNREFERENCED_AGE;
    let in_use = store.blobs_in_use().unwrap();
    store.delete_blobs(&forgotten, &in_use).unwrap();
    let blobs = store.blobs().unwrap();
    assert_eq!(
        blobs.get(&alice.own_blob).unwrap(),
        None,
        "alice's own file"
    );
    credentials.revoke(mine[3], "canary").unwrap();
    assert!(push.unregister("irc", mine[4]).unwrap());
    assert!(store.forget_peer(mine[5], None).await.unwrap() > 0);
    // The change feed of alice's session holds her deletes, none of bob's.
    let feed = format!("{:?}", store.changes_since(0).unwrap());
    only_mine("the change feed", &feed, &[], &bob);
    drop(chat);
    drop(dispatcher);
    drop(credentials);
    drop(push);
    // Opening alice's table again purges her old revoked rows, not his.
    drop(Credentials::open(&path, store.tenant()).unwrap());
    store.close().await.unwrap();
    drop(store);

    // ---- bob's rows and files are as they were ----
    let now = rows_of(&path, &bob.tenant);
    // The tables whose rows of bob's changed, with before and after.
    let changed: Vec<_> = bobs_rows
        .iter()
        .filter(|(table, rows)| now.get(*table) != Some(rows))
        .map(|(table, rows)| (table, rows, now.get(table)))
        .collect();
    assert!(changed.is_empty(), "bob's rows changed: {changed:#?}");
    assert_eq!(now, bobs_rows, "bob's tables");
    let blobs = BlobStore::open(dir.path().join("blobs")).unwrap();
    assert!(
        blobs.get(&bob.own_blob).unwrap().is_some(),
        "bob's own file"
    );
    assert!(
        blobs.get(&bob.shared_blob).unwrap().is_some(),
        "the file both sent, which bob's message still names"
    );
    let shared = bob.shared_blob.clone();
    let mut records = Database::open(&path, &bob.tenant).unwrap();
    let state = records.load(BOB).unwrap().unwrap();
    let names: Vec<&str> = state
        .messages
        .values()
        .flat_map(|m| m.attachments.iter().map(|a| a.blob_id.as_str()))
        .collect();
    assert!(names.contains(&shared.as_str()), "{names:?}");
    assert!(names.contains(&bob.own_blob.as_str()), "{names:?}");
    let bobs = format!("{:?} {:?}", state.rooms, state.messages);
    assert!(bobs.contains(&bob.markers[1]), "{bobs}");
}
