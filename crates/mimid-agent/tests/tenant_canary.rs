//! The two-user canary (docs/design/multi-user-agent.md §3, §5; beads
//! mimid-vc8m.4, mimid-vc8m.6): alice and bob, users of one agent
//! database (`mimid.sqlite` in one state directory) and of one blob
//! store, each with a room, a message with two attachments (one file both
//! of them sent, one their own), a contact, an app password, a push
//! subscription and a peer observation.
//!
//! Then one daemon runs both, with a configuration that names no user,
//! and alice's credential is used against it the way a client would: over
//! HTTP, JMAP's Session, `Chat/get`, `Message/query`, `Message/get` and
//! `ChatContact/get` show alice's and nothing of bob's, and a request
//! naming bob's account is refused as an unknown account; over IRC,
//! `LIST` and `CHATHISTORY` show alice's, and bob's credential is no
//! login under alice's nick. A blob of bob's own, by its id, is not found
//! for alice by JMAP's download, `BlobGet`, `BlobInfo`, a send or a JMAP
//! Message's attachment, while hers and her uploads are (bead
//! mimid-hehk.67). The store the daemon serves alice from shows
//! alice's records, blob references and peers only; the credential table
//! and the push subscriptions, opened as alice, show hers only. A
//! credential of one user's yields that user's `Tenant` only.
//!
//! Then alice deletes, through the store the daemon serves her from: her
//! message, her room (and its blobs, past the upload age), her app
//! password, her push subscription and her peer rows, and her credentials
//! are opened again, which purges old revoked rows. Every row of bob's,
//! in every table keyed by user (OpenMLS's by owner), is as it was before,
//! and both files bob's message names are still in the blob store. Bob is
//! disabled for this half, so that his own agent, which would write its
//! journal and KeyPackages while it ran, writes nothing: every row of his
//! that changes is one alice's deletes reached.
//!
//! Oracles: markers. Each user's data carries strings that are that
//! user's only; a read as alice must hold alice's markers (so it is not
//! empty by accident) and none of bob's. Bob's rows are compared with a
//! snapshot taken by SQL before alice's deletes.
//!
//! The rows are filled with each user's agent opened in turn, before any
//! daemon runs. Peer observations are written by SQL: the agent makes
//! one only from a message of another provider.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use common::irc::Irc;
use common::{ALICE, BOB, Client, server};
use mimid_agent_core::{Agent, AgentConfig, Tenant};
use mimid_agent_store::action::{ActionError, OutgoingFile};
use mimid_agent_store::api::StoreApi;
use mimid_agent_store::blobs::BlobStore;
use mimid_agent_store::credentials::Credentials;
use mimid_agent_store::db::Database;
use mimid_agent_store::push::{PushSubscriptions, Subscription};
use mimid_agent_store::{InvitePolicy, Store};
use multi::{Multi, database, irc_answer, state_dir, table_config};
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
    let blobs = BlobStore::open(state_dir(dir).join(mimid_agent::BLOBS_DIR)).unwrap();
    let store = Store::new(agent, InvitePolicy::Any).with_blobs(blobs);
    store.open_database().await.unwrap();
    Arc::new(store)
}

/// Fills `user`'s rows through the store, the credential table and the
/// push table, then closes the agent so the next can take the
/// directory's lock.
async fn fill(server: &common::Server, dir: &Path, user: &str, tenant: Tenant) -> Written {
    let name = user.rsplit('/').next().unwrap();
    let marks = markers(name);
    let store = open(server, dir, user, &tenant).await;
    let shared = store.put_blob(SHARED_FILE).unwrap().id.to_string();
    let own = store
        .put_blob(format!("{name}'s own file").as_bytes())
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
    let credentials = mimid_agent_core::write_gate::WriteGate::of(&path)
        .with_turn(|| Credentials::open(&path, store.tenant()))
        .await
        .unwrap();
    let (_, secret) = credentials.add(&marks[3], "canary").await.unwrap();
    // A revoked one too, which an open of the table purges once it is
    // old enough (the snapshot below backdates bob's).
    credentials.add("revoked", "canary").await.unwrap();
    credentials.revoke("revoked", "canary").await.unwrap();
    let push = mimid_agent_core::write_gate::WriteGate::of(&path)
        .with_turn(|| PushSubscriptions::open(&path, store.tenant()))
        .await
        .unwrap();
    push.register(&Subscription::new(
        "irc",
        marks[4].clone(),
        BTreeMap::from([("auth".to_owned(), format!("{name}-auth"))]),
        Value::Null,
        mimid_agent_store::credentials::CredentialId(1),
    ))
    .await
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

/// A JMAP call naming `account` on `client`'s API, with `client`'s
/// credential; the first method response, name and arguments.
async fn call_as(client: &Client, account: &str, method: &str, mut args: Value) -> (String, Value) {
    args["accountId"] = json!(account);
    let (status, response) = client
        .post(&json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:chat"],
            "methodCalls": [[method, args, "c0"]],
        }))
        .await;
    assert_eq!(status, 200, "{response}");
    let [name, args, _] = &response["methodResponses"][0].as_array().unwrap()[..] else {
        panic!("{response}");
    };
    (name.as_str().unwrap().to_owned(), args.clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_users_reads_and_deletes_never_reach_the_others_rows() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let path = database(dir.path());
    // The rows of both users, as enrolment will make them (bead
    // mimid-vc8m.7): the first as the daemon makes its one user, the
    // second added beside it.
    let alice = mimid_agent_core::write_gate::WriteGate::of(&path)
        .with_turn(|| mimid_agent_core::users::single_user_at(&path, ALICE, &server.tokens[ALICE]))
        .await
        .unwrap();
    let bob =
        mimid_agent_core::users::add(&Connection::open(&path).unwrap(), BOB, &server.tokens[BOB])
            .unwrap();
    assert_ne!(alice, bob);

    let alice = fill(&server, dir.path(), ALICE, alice).await;
    let bob = fill(&server, dir.path(), BOB, bob).await;
    let mine: Vec<&str> = alice.markers.iter().map(String::as_str).collect();

    // ---- reads, as alice, of a daemon of both ----
    let config = table_config(
        &server,
        dir.path(),
        "[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.canary\"\n",
    );
    let daemon = Multi::start(&config).await;
    assert_eq!(daemon.users, 2);
    let store = Arc::clone(&daemon.alice);
    assert_eq!(store.tenant(), &alice.tenant);
    assert_eq!(daemon.bob().tenant(), &bob.tenant);
    // Bead mimid-hehk.317: the daemon gives every user's store the one
    // lock of the shared blob directory, not a lock of its own; a store
    // of an unrelated directory is not serialized with them.
    let alice_blobs = store.blobs().unwrap();
    assert!(alice_blobs.shares_lock(daemon.bob().blobs().unwrap()));
    let elsewhere = BlobStore::open(dir.path().join("unrelated-blobs")).unwrap();
    assert!(!alice_blobs.shares_lock(&elsewhere));
    {
        let state = store.state();
        let records = format!(
            "{:?} {:?} {:?}",
            state.rooms(),
            state.messages(),
            state.people()
        );
        only_mine("the store's records", &records, &mine[..3], &bob);
    }
    let referenced = format!("{:?}", store.referenced_blobs());
    only_mine(
        "the store's blob references",
        &referenced,
        &[alice.own_blob.as_str()],
        &bob,
    );
    let peers = format!("{:?}", store.peers().await.unwrap());
    only_mine("the peer table", &peers, &[mine[5]], &bob);

    // A credential is its own user's only, under its own name only.
    let credentials = mimid_agent_core::write_gate::WriteGate::of(&path)
        .with_turn(|| Credentials::open(&path, &alice.tenant))
        .await
        .unwrap();
    let logins = credentials.logins();
    assert_eq!(
        logins
            .check_plain(alice.secret.as_bytes(), None)
            .unwrap()
            .tenant(),
        Some(&alice.tenant)
    );
    for name in ["alice", "bob"] {
        let username = Some(name.as_bytes());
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
    drop(credentials);
    let push = mimid_agent_core::write_gate::WriteGate::of(&path)
        .with_turn(|| PushSubscriptions::open(&path, &alice.tenant))
        .await
        .unwrap();
    let endpoints = format!(
        "{:?}",
        push.list("irc")
            .unwrap()
            .into_iter()
            .map(|s| s.endpoint)
            .collect::<Vec<_>>()
    );
    only_mine("the push subscriptions", &endpoints, &[mine[4]], &bob);
    drop(push);

    // JMAP over HTTP, with alice's password.
    let client = Client::connect(&daemon.base(), &alice.secret).await;
    let bobs_client = Client::connect(&daemon.base(), &bob.secret).await;
    only_mine(
        "the JMAP Session",
        &client.session.to_string(),
        &[ALICE],
        &bob,
    );
    assert!(
        !client.session.to_string().contains(BOB),
        "{}",
        client.session
    );
    let chats = client.call("Chat/get", json!({"ids": null})).await;
    let mut ids = Vec::new();
    for chat in chats["list"].as_array().unwrap() {
        let query = client
            .call(
                "Message/query",
                json!({"filter": {"chatId": chat["id"].clone()}}),
            )
            .await;
        ids.extend(query["ids"].as_array().unwrap().iter().cloned());
    }
    let messages = client.call("Message/get", json!({"ids": ids})).await;
    let contacts = client.call("ChatContact/get", json!({"ids": null})).await;
    only_mine("JMAP Chat/get", &chats.to_string(), &[mine[0]], &bob);
    only_mine("JMAP Message/get", &messages.to_string(), &[mine[1]], &bob);
    only_mine(
        "JMAP ChatContact/get",
        &contacts.to_string(),
        &[mine[2]],
        &bob,
    );
    // alice's credential naming bob's account: an unknown account, and
    // nothing of bob's in the answer.
    for method in ["Chat/get", "ChatContact/get"] {
        let (name, answer) =
            call_as(&client, &bobs_client.account, method, json!({"ids": null})).await;
        assert_eq!(name, "error", "{method}: {answer}");
        assert_eq!(answer["type"], "accountNotFound", "{method}: {answer}");
        only_mine(method, &answer.to_string(), &[], &bob);
    }

    // IRC, logged in with alice's password; bob's is refused under
    // alice's nick.
    let irc_addr = daemon.irc.unwrap();
    let (mut irc, _) = Irc::register(
        irc_addr,
        &alice.secret,
        "alice",
        &["batch", "message-tags", "server-time", "draft/chathistory"],
    )
    .await;
    irc.send("LIST").await;
    let listed = irc.sync().await;
    let channels: Vec<String> = listed
        .iter()
        .filter(|m| m.command == "322")
        .map(|m| m.params[1].clone())
        .collect();
    assert_eq!(channels.len(), 1, "alice's one room: {listed:#?}");
    irc.send(&format!("CHATHISTORY LATEST {} * 50", channels[0]))
        .await;
    let history: Vec<String> = irc.sync().await.into_iter().map(|m| m.raw).collect();
    only_mine("IRC CHATHISTORY", &history.join("\n"), &[mine[1]], &bob);
    let everything: Vec<&str> = irc.seen.iter().map(|m| m.raw.as_str()).collect();
    only_mine("IRC", &everything.join("\n"), &[mine[1]], &bob);
    drop(irc);
    assert_eq!(irc_answer(irc_addr, &bob.secret, "alice").await, "464");

    // A blob by its id, which is the SHA-256 of its content (bead
    // mimid-hehk.67): alice reads her own file and the one both sent, and
    // bob's own is not found by any path, so she can neither fetch it nor
    // learn that someone here holds that file. What she uploads is hers
    // to read, and not bob's.
    let download = |who: &Client, blob: &str| {
        let url = format!(
            "{}/jmap/download/{}/{blob}/f.txt",
            daemon.base(),
            who.account
        );
        let request = who.http.get(url).bearer_auth(&who.token);
        async move { request.send().await.unwrap().status().as_u16() }
    };
    assert_eq!(
        download(&client, &alice.own_blob).await,
        200,
        "her own file"
    );
    assert_eq!(
        download(&client, &alice.shared_blob).await,
        200,
        "the shared file"
    );
    assert_eq!(
        download(&client, &bob.own_blob).await,
        404,
        "bob's file by download"
    );
    for (blob, mine) in [(&alice.own_blob, true), (&bob.own_blob, false)] {
        let got = StoreApi::blob_get(&*store, blob).await.unwrap();
        let info = StoreApi::blob_info(&*store, blob).await.unwrap();
        assert_eq!(got.is_some(), mine, "BlobGet of {blob}");
        assert_eq!(info.is_some(), mine, "BlobInfo of {blob}");
    }
    let room = store.state().room_of_uri(&alice.room_uri).cloned().unwrap();
    let sent = store
        .send(
            store.new_key(),
            &room,
            "with bob's file",
            &[OutgoingFile::new(
                bob.own_blob.clone(),
                "text/plain",
                "x.txt",
            )],
        )
        .await;
    assert!(
        matches!(sent, Err(ActionError::NoSuchBlob(ref id)) if *id == bob.own_blob),
        "a send naming bob's file: {sent:?}"
    );
    let bobs_file = b"bob's own file";
    let created = client
        .call(
            "Message/set",
            json!({"create": {"m": {
                "chatId": chats["list"][0]["id"].clone(), "body": "with bob's file",
                "sentAt": "2026-12-12T00:00:00Z",
                "attachments": [{
                    "blobId": bob.own_blob, "filename": "x.txt", "contentType": "text/plain",
                    "size": bobs_file.len(), "sha256": &bob.own_blob[1..],
                }],
            }}}),
        )
        .await;
    assert_eq!(
        created["notCreated"]["m"]["type"], "invalidProperties",
        "a JMAP Message naming bob's file: {created}"
    );
    assert_eq!(
        created["notCreated"]["m"]["properties"],
        json!(["attachments"]),
        "{created}"
    );
    let uploaded = client
        .http
        .post(format!("{}/jmap/upload/{}/", daemon.base(), client.account))
        .bearer_auth(&client.token)
        .body(&b"alice's upload"[..])
        .send()
        .await
        .unwrap();
    assert_eq!(uploaded.status(), 201);
    let uploaded: Value = serde_json::from_slice(&uploaded.bytes().await.unwrap()).unwrap();
    let uploaded = uploaded["blobId"].as_str().unwrap();
    assert_eq!(download(&client, uploaded).await, 200, "her upload");
    assert_eq!(
        download(&bobs_client, uploaded).await,
        404,
        "her upload, as bob"
    );
    // An upload is the uploader's for RFC 8620 §6's hour, unless a message
    // names it; a blob no one uploaded or names is no one's.
    let aged = store.blobs().unwrap().put(b"an old upload").unwrap();
    let aged = aged.id.as_ref();
    assert!(!store.may_read_blob(aged), "a blob put by no one");
    let age = mimid_agent_store::blobs::MIN_UNREFERENCED_AGE;
    store.record_upload(aged, std::time::SystemTime::now() - age);
    assert!(!store.may_read_blob(aged), "an upload an hour old");
    store.record_upload(aged, std::time::SystemTime::now());
    assert!(store.may_read_blob(aged), "the same uploaded again");

    // What the JMAP front end keeps in `ext` grants a read past the
    // upload's hour, since each id was checked when it was written: a
    // thumbnail named with her upload stays hers. One of bob's, named as
    // a thumbnail or an avatar, is refused. (Free-form `metadata`, which
    // names nothing, the daemon does not take: it does not offer
    // urn:ietf:params:jmap:metadata.)
    let upload = |content: &'static [u8]| {
        let request = client
            .http
            .post(format!("{}/jmap/upload/{}/", daemon.base(), client.account))
            .bearer_auth(&client.token)
            .body(content);
        async move {
            let answer = request.send().await.unwrap();
            assert_eq!(answer.status(), 201);
            let answer: Value = serde_json::from_slice(&answer.bytes().await.unwrap()).unwrap();
            answer["blobId"].as_str().unwrap().to_owned()
        }
    };
    let file = upload(b"a picture").await;
    let thumbnail = upload(b"its thumbnail").await;
    let chat = chats["list"][0]["id"].clone();
    let with_thumbnail = |thumbnail: &str| {
        json!({"create": {"m": {
            "chatId": chat, "body": "a picture", "sentAt": "2026-12-12T00:00:00Z",
            "attachments": [{
                "blobId": file, "filename": "p.txt", "contentType": "text/plain",
                "size": 9, "sha256": &file[1..], "thumbnailBlobId": thumbnail,
            }],
        }}})
    };
    let created = client.call("Message/set", with_thumbnail(&thumbnail)).await;
    assert!(created["created"]["m"].is_object(), "{created}");
    let refused = client
        .call("Message/set", with_thumbnail(&bob.own_blob))
        .await;
    assert_eq!(
        refused["notCreated"]["m"]["type"], "invalidProperties",
        "bob's file as a thumbnail: {refused}"
    );
    assert_eq!(
        refused["notCreated"]["m"]["properties"],
        json!(["attachments"]),
        "{refused}"
    );
    let chat_id = chat.as_str().unwrap();
    let answer = client
        .call(
            "Chat/set",
            json!({"update": {chat_id: {"avatarBlobId": bob.own_blob}}}),
        )
        .await;
    assert!(
        answer["notUpdated"]
            .as_object()
            .is_some_and(|o| o.contains_key(chat_id)),
        "bob's file as an avatar: {answer}"
    );
    store.save().await.unwrap();
    store.record_upload(&thumbnail, std::time::SystemTime::now() - age);
    assert_eq!(
        download(&client, &thumbnail).await,
        200,
        "her thumbnail, past its upload's hour"
    );
    assert_eq!(
        download(&client, &bob.own_blob).await,
        404,
        "bob's file, after all that"
    );
    drop((client, bobs_client));
    drop(store);
    daemon.stop().await;

    // ---- deletes, as alice, through the daemon that serves her ----
    // Bob's revoked credential is old enough to purge, so that alice's
    // open of her table, which purges hers, is seen not to purge his.
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE credentials SET revoked_at = 1 WHERE user_id = ?1 AND revoked_at IS NOT NULL",
            [bob.tenant.user_id().get()],
        )
        .unwrap();
    // Bob is not run for this half, so his own agent writes nothing.
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE users SET disabled = 1 WHERE id = ?1",
            [bob.tenant.user_id().get()],
        )
        .unwrap();
    let bobs_rows = rows_of(&path, &bob.tenant);
    assert!(
        bobs_rows.values().map(Vec::len).sum::<usize>() > 10,
        "bob has rows to keep: {bobs_rows:#?}"
    );
    let daemon = Multi::start(&config).await;
    assert!(daemon.bob.is_none());
    let store = Arc::clone(&daemon.alice);
    let message = store
        .state()
        .messages()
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
    let credentials = mimid_agent_core::write_gate::WriteGate::of(&path)
        .with_turn(|| Credentials::open(&path, &alice.tenant))
        .await
        .unwrap();
    credentials.revoke(mine[3], "canary").await.unwrap();
    drop(credentials);
    let push = mimid_agent_core::write_gate::WriteGate::of(&path)
        .with_turn(|| PushSubscriptions::open(&path, &alice.tenant))
        .await
        .unwrap();
    assert!(push.unregister("irc", mine[4]).await.unwrap());
    drop(push);
    assert!(store.forget_peer(mine[5], None).await.unwrap() > 0);
    // The change feed of alice's session holds her deletes, none of bob's.
    let feed = format!("{:?}", store.changes_since(0).unwrap());
    only_mine("the change feed", &feed, &[], &bob);
    // Opening alice's table again purges her old revoked rows, not his.
    drop(
        mimid_agent_core::write_gate::WriteGate::of(&path)
            .with_turn(|| Credentials::open(&path, &alice.tenant))
            .await
            .unwrap(),
    );
    drop(store);
    daemon.stop().await;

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
    let blobs = BlobStore::open(state_dir(dir.path()).join(mimid_agent::BLOBS_DIR)).unwrap();
    assert!(
        blobs.get(&bob.own_blob).unwrap().is_some(),
        "bob's own file"
    );
    assert!(
        blobs.get(&bob.shared_blob).unwrap().is_some(),
        "the file both sent, which bob's message still names"
    );
    let shared = bob.shared_blob.clone();
    let mut records = mimid_agent_core::write_gate::WriteGate::of(&path)
        .with_turn(|| Database::open(&path, &bob.tenant))
        .await
        .unwrap();
    let state = records.load(BOB).unwrap().unwrap();
    let names: Vec<&str> = state
        .messages()
        .values()
        .flat_map(|m| m.attachments.iter().map(|a| a.blob_id.as_str()))
        .collect();
    assert!(names.contains(&shared.as_str()), "{names:?}");
    assert!(names.contains(&bob.own_blob.as_str()), "{names:?}");
    let bobs = format!("{:?} {:?}", state.rooms(), state.messages());
    assert!(bobs.contains(&bob.markers[1]), "{bobs}");
}
