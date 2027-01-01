//! The plaintext store across a restart and a failed save
//! (docs/design/agent-frontends.md §3 step 4): alice and bob, each an
//! agent behind an [`AgentChat`], on one in-process mimid server; bob's
//! records are kept in an SQLite database.
//!
//! Oracles:
//!
//! - A restart changes nothing a client reads: every object of every
//!   stored type is the same before and after, as `/get` returns it
//!   (compared by id: the order of a `/get` of all objects is not
//!   defined, RFC 8620 §5.1).
//! - A Message destroyed here stays destroyed when the agent delivers it
//!   again: a save failed (here, a front end's part in it failed), so
//!   the delivery was not acknowledged (bead mimid-s4b1), and the next
//!   sync, in the same run or after a restart, receives it again.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use jmap_server::{Dispatcher, Id, JmapRequest, State};
use mimid_agent_core::{Agent, AgentConfig};
use mimid_agent_jmap::{AgentChat, Options, SyncError};
use mimid_agent_store::record::Octets;
use mimid_agent_store::sync::MAX_ALIASES;
use mimid_agent_store::{Change, Frontend};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::store::Store;
use mimid_server::stream::{self, StreamOptions};
use serde_json::{Value, json};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";
const SENT_AT: &str = "2026-11-16T12:00:00Z";
/// The JMAP types the store keeps.
const TYPES: [&str; 5] = ["Chat", "ChatContact", "ChatBan", "Message", "ReadPosition"];

/// A running server: its base URL and a token per user.
struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    /// What a wait is woken by.
    changes: common::Changes,
}

/// Starts a.example's stack as `main.rs` wires it, with accounts for
/// `users` (as tests/two_accounts.rs does).
async fn server(dir: &Path, users: &[&'static str]) -> Server {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = Store::open_without_fsync(&dir.join("mimid.sqlite"), &domain)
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

/// One user's JMAP Chat account over their agent, and a dispatcher
/// serving it.
struct Client {
    chat: Arc<AgentChat>,
    dispatcher: Dispatcher<Id>,
    /// Set, every save fails.
    saves: Arc<FailingSaves>,
    /// The server's change signal, which wakes the waits below.
    changes: common::Changes,
}

impl Client {
    /// `user`'s account, its agent's state in `dir/<name>`, its records in
    /// the agent's database if `persisted`.
    async fn open(server: &Server, user: &'static str, dir: &Path, persisted: bool) -> Self {
        let name = user.rsplit('/').next().unwrap();
        let mut agent = Agent::open(AgentConfig {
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
        .unwrap();
        agent.publish_key_packages(2).await.unwrap();
        let mut chat = AgentChat::new(agent, Id::from(name), Options::default());
        if persisted {
            chat = chat.persisted().await.unwrap();
        }
        let saves = Arc::new(FailingSaves::default());
        chat.store()
            .add_frontend(Arc::clone(&saves) as Arc<dyn Frontend>);
        let chat = Arc::new(chat);
        let mut dispatcher = Dispatcher::new();
        AgentChat::register(&chat, &mut dispatcher);
        Self {
            chat,
            dispatcher,
            saves,
            changes: server.changes.clone(),
        }
    }

    async fn call(&self, method: &str, mut args: Value) -> Value {
        args["accountId"] = json!(self.chat.account_id().as_ref());
        let request: JmapRequest = serde_json::from_value(json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:chat"],
            "methodCalls": [[method, args, "c0"]],
        }))
        .unwrap();
        let response = self
            .dispatcher
            .dispatch(request, self.chat.account_id().clone(), State::from("0"))
            .await;
        let response = serde_json::to_value(response).unwrap();
        let [name, args, _] = &response["methodResponses"][0].as_array().unwrap()[..] else {
            panic!("{response}");
        };
        assert_eq!(name, method, "{args}");
        args.clone()
    }

    /// The id of the object a `/set` create of `object` made.
    async fn create(&self, type_name: &str, object: Value) -> String {
        let answer = self
            .call(
                &format!("{type_name}/set"),
                json!({"create": {"k": object}}),
            )
            .await;
        answer["created"]["k"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{answer}"))
            .to_owned()
    }

    async fn update(&self, type_name: &str, id: &str, patch: Value) {
        let answer = self
            .call(&format!("{type_name}/set"), json!({"update": {id: patch}}))
            .await;
        assert!(answer["updated"].get(id).is_some(), "{answer}");
    }

    async fn destroy(&self, type_name: &str, id: &str) {
        let answer = self
            .call(&format!("{type_name}/set"), json!({"destroy": [id]}))
            .await;
        assert_eq!(answer["destroyed"], json!([id]), "{answer}");
    }

    /// Every object of `type_name`.
    async fn all(&self, type_name: &str) -> Vec<Value> {
        let answer = self
            .call(&format!("{type_name}/get"), json!({"ids": null}))
            .await;
        answer["list"].as_array().unwrap().clone()
    }

    /// Every object of every stored type, by id. In id order: RFC 8620
    /// §5.1 does not define the order of a `/get` of all objects, and the
    /// backend's changes after a restart (it lists them in the order they
    /// were last written).
    async fn everything(&self) -> BTreeMap<&'static str, BTreeMap<String, Value>> {
        let mut out = BTreeMap::new();
        for t in TYPES {
            let by_id = self
                .all(t)
                .await
                .into_iter()
                .map(|o| (o["id"].as_str().unwrap().to_owned(), o))
                .collect();
            out.insert(t, by_id);
        }
        out
    }

    /// The bodies of the Messages, in id order.
    async fn bodies(&self) -> Vec<String> {
        let mut messages = self.all("Message").await;
        messages.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        messages
            .iter()
            .map(|m| m["body"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Syncs until the Messages hold `body`; the result of the sync
    /// that brought it.
    ///
    /// Woken between syncs by the server or by what the last sync
    /// wrote.
    async fn sync_until_body(&self, body: &str) -> Result<(), SyncError> {
        let mut watch = self.changes.watch(self.chat.store());
        let what = format!("the body {body:?}");
        loop {
            let result = self.chat.sync().await.map(|_| ());
            if self.bodies().await.iter().any(|b| b == body) {
                return result;
            }
            result.unwrap();
            watch.again(&what).await;
        }
    }
}

/// alice, and bob with his records in his agent's database, in one Chat:
/// alice's id of it.
async fn chat_of_two(server: &Server, dir: &Path) -> (Client, Client, String) {
    let alice = Client::open(server, ALICE, dir, false).await;
    let bob = Client::open(server, BOB, dir, true).await;
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    let contact = alice.create("ChatContact", json!({"identity": BOB})).await;
    let chat = alice
        .create(
            "Chat",
            json!({"kind": "group", "name": "kept", "memberIds": [contact]}),
        )
        .await;
    let mut watch = bob.changes.watch(bob.chat.store());
    loop {
        bob.chat.sync().await.unwrap();
        if !bob.all("Chat").await.is_empty() {
            return (alice, bob, chat);
        }
        watch.again("bob to join").await;
    }
}

async fn send(alice: &Client, chat: &str, body: &str) -> String {
    alice
        .create(
            "Message",
            json!({"chatId": chat, "body": body, "sentAt": SENT_AT}),
        )
        .await
}

/// `send` with more of the Message's properties.
async fn send_with(alice: &Client, chat: &str, body: &str, extra: Value) -> String {
    let mut object = json!({"chatId": chat, "body": body, "sentAt": SENT_AT});
    object
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    alice.create("Message", object).await
}

/// A front end whose part in a save that adds a message fails while it
/// is set, so the save writes nothing and the delivery it would
/// acknowledge is not. Only such a save: over the live stream a sync can
/// run before the message arrives and save a round that brought nothing.
/// It is the failed save the test needs, now that the records share the
/// agent's database (bead mimid-1vul.10) and an unwritable directory
/// would stop the agent too.
#[derive(Default)]
struct FailingSaves(AtomicBool);

impl Frontend for FailingSaves {
    fn before_save<'a>(
        &'a self,
        _store: &'a mimid_agent_store::Store,
        changes: &'a [Change],
    ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
    {
        let failing = self.0.load(Ordering::SeqCst)
            && changes.iter().any(|c| matches!(c, Change::MessageAdded(_)));
        Box::pin(async move {
            if failing {
                Err("this test fails the save".into())
            } else {
                Ok(())
            }
        })
    }
}

#[tokio::test]
async fn a_restart_shows_every_object_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob, chat) = chat_of_two(&server, dir.path()).await;
    let edited = send(&alice, &chat, "before").await;
    let retracted = send(&alice, &chat, "gone soon").await;
    send(&alice, &chat, "kept").await;
    bob.sync_until_body("kept").await.unwrap();
    alice
        .update("Message", &edited, json!({"body": "after"}))
        .await;
    alice
        .update("Message", &retracted, json!({"deletedForAll": true}))
        .await;
    let mut watch = bob.changes.watch(bob.chat.store());
    loop {
        bob.chat.sync().await.unwrap();
        let bodies = bob.bodies().await;
        if bodies.contains(&"after".to_owned()) && bodies.contains(&String::new()) {
            break;
        }
        watch.again("the edit and the retraction").await;
    }

    // bob's own writes, with dates written as a client may write them.
    let contact = bob
        .all("ChatContact")
        .await
        .into_iter()
        .find(|c| c["identity"] == json!(ALICE))
        .unwrap();
    bob.update(
        "ChatContact",
        contact["id"].as_str().unwrap(),
        json!({"displayName": "Alice A."}),
    )
    .await;
    let messages = bob.all("Message").await;
    let kept = messages
        .iter()
        .find(|m| m["body"] == json!("kept"))
        .unwrap();
    let kept = kept["id"].as_str().unwrap().to_owned();
    bob.update(
        "Message",
        &kept,
        json!({"readAt": "2026-11-20T01:02:03.456789Z"}),
    )
    .await;
    let after = messages
        .iter()
        .find(|m| m["body"] == json!("after"))
        .unwrap();
    bob.update(
        "Message",
        after["id"].as_str().unwrap(),
        json!({"deletedAt": "2026-11-20T01:02:04Z"}),
    )
    .await;
    bob.chat.sync().await.unwrap();
    let before = bob.everything().await;
    assert_eq!(before["Message"].len(), 3, "{before:?}");

    drop(bob);
    let bob = Client::open(&server, BOB, dir.path(), true).await;
    assert_eq!(bob.everything().await, before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let store = bob.chat.store().database_path();
        let mode = std::fs::metadata(store).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

/// draft-atwood-jmap-chat-00 §Message `readDisposition`: "A client
/// supplies it only in the same `Message/set` update that sets
/// `readAt`", and §ReadDisposition: "Unrecognized values MUST be stored
/// as-is". So one beside `readAt` is taken, an unrecognized one
/// included, and comes back across a restart; one without `readAt` is
/// `invalidProperties` naming it; and `readAt` alone stores
/// `"displayed"`.
#[tokio::test]
async fn a_read_disposition_beside_read_at_is_stored_as_given() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob, chat) = chat_of_two(&server, dir.path()).await;
    send(&alice, &chat, "heard").await;
    send(&alice, &chat, "seen").await;
    bob.sync_until_body("heard").await.unwrap();
    bob.sync_until_body("seen").await.unwrap();
    let messages = bob.all("Message").await;
    let id_of = |body: &str| {
        messages.iter().find(|m| m["body"] == json!(body)).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (heard, seen) = (id_of("heard"), id_of("seen"));

    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&heard: {"readDisposition": "voice-listened"}}}),
        )
        .await;
    assert_eq!(
        answer["notUpdated"][&heard]["type"], "invalidProperties",
        "{answer}"
    );
    assert_eq!(
        answer["notUpdated"][&heard]["properties"],
        json!(["readDisposition"]),
        "{answer}"
    );

    bob.update(
        "Message",
        &heard,
        json!({"readAt": "2026-12-04T10:00:00Z", "readDisposition": "voice-listened"}),
    )
    .await;
    bob.update("Message", &seen, json!({"readAt": "2026-12-04T10:00:01Z"}))
        .await;
    let read = |all: Vec<Value>, id: &str| {
        all.into_iter()
            .find(|m| m["id"] == json!(id))
            .unwrap_or_else(|| panic!("{id}"))
    };
    let all = bob.all("Message").await;
    assert_eq!(
        read(all.clone(), &heard)["readDisposition"],
        json!("voice-listened")
    );
    assert_eq!(read(all, &seen)["readDisposition"], json!("displayed"));

    drop(bob);
    let bob = Client::open(&server, BOB, dir.path(), true).await;
    let heard_again = read(bob.all("Message").await, &heard);
    assert_eq!(heard_again["readDisposition"], json!("voice-listened"));
    assert!(heard_again["readAt"].is_string(), "{heard_again}");
}

#[tokio::test]
async fn a_message_destroyed_here_stays_destroyed_when_delivered_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob, chat) = chat_of_two(&server, dir.path()).await;

    // In one run: the save fails, so the delivery is not acknowledged;
    // the client destroys the Message; the next sync receives it again.
    bob.saves.0.store(true, Ordering::SeqCst);
    send(&alice, &chat, "first").await;
    let failed = bob.sync_until_body("first").await;
    bob.saves.0.store(false, Ordering::SeqCst);
    assert!(matches!(failed, Err(SyncError::Persist(_))), "{failed:?}");
    let first = bob.all("Message").await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    bob.destroy("Message", &first).await;
    let report = bob.chat.sync().await.unwrap();
    assert_eq!(report.messages, 0, "{report:?}");
    assert!(bob.bodies().await.is_empty());

    // Across a restart: the same, with the restart before the next sync.
    bob.saves.0.store(true, Ordering::SeqCst);
    send(&alice, &chat, "second").await;
    let failed = bob.sync_until_body("second").await;
    bob.saves.0.store(false, Ordering::SeqCst);
    assert!(failed.is_err(), "{failed:?}");
    let second = bob.all("Message").await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    bob.destroy("Message", &second).await;
    drop(bob);
    let bob = Client::open(&server, BOB, dir.path(), true).await;
    let report = bob.chat.sync().await.unwrap();
    assert_eq!(report.messages, 0, "{report:?}");
    assert!(bob.bodies().await.is_empty());

    // The next message still comes.
    send(&alice, &chat, "third").await;
    bob.sync_until_body("third").await.unwrap();
    assert_eq!(bob.bodies().await, ["third"]);
}

/// A read beside a reaction in one `Message/set` update: the reaction
/// makes the patch a content write, but the read is local and must still
/// reach the store, with the delete-after-read deadline it starts
/// (bead mimid-hehk.163).
#[tokio::test]
async fn read_at_and_a_reaction_in_one_patch_reach_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob, chat) = chat_of_two(&server, dir.path()).await;
    send_with(
        &alice,
        &chat,
        "read me",
        json!({"expiresAfterReadSeconds": 3600}),
    )
    .await;
    bob.sync_until_body("read me").await.unwrap();
    let id = bob.all("Message").await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let read_at = "2026-12-04T10:00:00Z";
    let at = mimid_agent_store::convert::parse_utc_date(read_at).unwrap();

    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&id: {
                "readAt": read_at,
                "reactions/r1": {"emoji": "\u{1f44d}"},
            }}}),
        )
        .await;
    assert!(answer["updated"].get(&id).is_some(), "{answer}");

    let store = bob.chat.store();
    let record = store.state().messages()[&id].clone();
    assert_eq!(record.read_at, Some(at), "{record:?}");
    assert!(record.reactions.iter().any(|r| r.key == "r1"), "{record:?}");
    assert_eq!(store.next_expiry(), Some(at + 3_600_000));

    let shown = bob
        .all("Message")
        .await
        .into_iter()
        .find(|m| m["id"] == json!(id))
        .unwrap();
    assert!(shown["readAt"].is_string(), "{shown}");
    assert_eq!(shown["reactions"]["r1"]["emoji"], json!("\u{1f44d}"));
}

/// A local deletion beside a reaction in one `Message/set` update: the
/// reaction's content write must not lose the deletion (bead
/// mimid-hehk.163).
#[tokio::test]
async fn deleted_at_and_a_reaction_in_one_patch_reach_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob, chat) = chat_of_two(&server, dir.path()).await;
    send(&alice, &chat, "delete me").await;
    bob.sync_until_body("delete me").await.unwrap();
    let id = bob.all("Message").await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let deleted_at = "2026-12-04T10:00:00Z";
    let at = mimid_agent_store::convert::parse_utc_date(deleted_at).unwrap();

    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&id: {
                "deletedAt": deleted_at,
                "reactions/r1": {"emoji": "\u{1f44d}"},
            }}}),
        )
        .await;
    assert!(answer["updated"].get(&id).is_some(), "{answer}");

    let store = bob.chat.store();
    let record = store.state().messages()[&id].clone();
    let deletion = record.deleted.as_ref().expect("the deletion is recorded");
    assert_eq!(deletion.at, at, "{record:?}");
    assert!(!deletion.for_all, "{record:?}");
    assert!(record.reactions.iter().any(|r| r.key == "r1"), "{record:?}");

    let shown = bob
        .all("Message")
        .await
        .into_iter()
        .find(|m| m["id"] == json!(id))
        .unwrap();
    assert!(shown["deletedAt"].is_string(), "{shown}");
    assert_eq!(shown["body"], json!(""), "{shown}");
}

/// The same with an edit beside the local deletion: crate-jmap empties
/// the Message for `deletedAt`, and the store's record must hold the
/// deletion too (bead mimid-hehk.163).
#[tokio::test]
async fn deleted_at_beside_an_edit_and_a_reaction_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (_alice, bob, _chat) = chat_of_two(&server, dir.path()).await;
    let chat_b = bob.all("Chat").await[0]["id"].as_str().unwrap().to_owned();
    let id = bob
        .create(
            "Message",
            json!({"chatId": chat_b, "body": "mine", "sentAt": SENT_AT}),
        )
        .await;
    let deleted_at = "2026-12-04T10:00:00Z";
    let at = mimid_agent_store::convert::parse_utc_date(deleted_at).unwrap();

    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&id: {
                "deletedAt": deleted_at,
                "body": "edited",
                "reactions/r1": {"emoji": "\u{1f44d}"},
            }}}),
        )
        .await;
    assert!(answer["updated"].get(&id).is_some(), "{answer}");

    let store = bob.chat.store();
    let state = store.state();
    let record = &state.messages()[&id];
    let deletion = record.deleted.as_ref().expect("the deletion is recorded");
    assert_eq!(deletion.at, at, "{record:?}");
    assert!(!deletion.for_all, "{record:?}");
    assert!(record.reactions.iter().any(|r| r.key == "r1"), "{record:?}");
}

/// A patch that carries only content (a reaction) leaves the local read
/// and deletion state alone: the fix records local fields only when the
/// patch holds them (bead mimid-hehk.163).
#[tokio::test]
async fn a_content_only_patch_leaves_local_read_and_deletion_unset() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob, chat) = chat_of_two(&server, dir.path()).await;
    send_with(
        &alice,
        &chat,
        "content only",
        json!({"expiresAfterReadSeconds": 60}),
    )
    .await;
    bob.sync_until_body("content only").await.unwrap();
    let id = bob.all("Message").await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&id: {"reactions/r1": {"emoji": "\u{1f44d}"}}}}),
        )
        .await;
    assert!(answer["updated"].get(&id).is_some(), "{answer}");

    let store = bob.chat.store();
    let state = store.state();
    let record = &state.messages()[&id];
    assert_eq!(record.read_at, None, "{record:?}");
    assert!(record.deleted.is_none(), "{record:?}");
    assert!(record.reactions.iter().any(|r| r.key == "r1"), "{record:?}");
    drop(state);
    assert_eq!(store.next_expiry(), None);
}

/// `burnOnRead` keeps its own path (crate-jmap's
/// `read_and_burn_message`), which the mixed-patch fix must not disturb
/// (bead mimid-hehk.163).
#[tokio::test]
async fn read_at_on_a_burn_on_read_message_still_burns_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob, chat) = chat_of_two(&server, dir.path()).await;
    send_with(&alice, &chat, "burn", json!({"burnOnRead": true})).await;
    bob.sync_until_body("burn").await.unwrap();
    let id = bob.all("Message").await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&id: {"readAt": "2026-12-04T10:00:00Z"}}}),
        )
        .await;
    assert!(
        answer["notUpdated"]
            .as_object()
            .is_none_or(|m| m.is_empty()),
        "{answer}"
    );
    assert!(bob.all("Message").await.is_empty());
    assert!(!bob.chat.store().state().messages().contains_key(&id));
}

/// A reaction and an edit in one patch are two writes, in that order.
/// When the edit is refused the client gets `notUpdated` although the
/// reaction reached the room: there is no rollback (bead
/// mimid-hehk.163).
#[tokio::test]
async fn a_reaction_is_sent_before_a_refused_edit() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (_alice, bob, _chat) = chat_of_two(&server, dir.path()).await;
    let chat_b = bob.all("Chat").await[0]["id"].as_str().unwrap().to_owned();
    let id = bob
        .create(
            "Message",
            json!({"chatId": chat_b, "body": "mine", "sentAt": SENT_AT}),
        )
        .await;
    // The edit is refused by the store: the message has as many versions
    // as it may. The reaction before it is still sent.
    {
        let store = bob.chat.store();
        let mut state = store.state();
        state.message_mut(&id).unwrap().aliases =
            (0..MAX_ALIASES).map(|n| Octets([n as u8; 32])).collect();
    }

    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&id: {
                "reactions/r1": {"emoji": "\u{1f44d}"},
                "body": "edited",
            }}}),
        )
        .await;
    assert_eq!(answer["notUpdated"][&id]["type"], "forbidden", "{answer}");

    let store = bob.chat.store();
    let state = store.state();
    let record = &state.messages()[&id];
    assert!(record.reactions.iter().any(|r| r.key == "r1"), "{record:?}");
    assert_eq!(record.body, "mine", "the edit was not applied");
}

/// The same partial failure, and the local read beside the content
/// writes: the read must be recorded although the edit is refused. The
/// handler refuses an edit of a received Message before the backend
/// (crate-jmap `edit_forbidden`), so this calls the backend the handler
/// calls, with the patch the handler would pass (bead mimid-hehk.163).
#[tokio::test]
async fn local_read_state_is_recorded_when_a_combined_content_write_fails() {
    use jmap_chat_server::ChatStore;
    use jmap_chat_types::Message;

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob, chat) = chat_of_two(&server, dir.path()).await;
    send_with(
        &alice,
        &chat,
        "read and react",
        json!({"expiresAfterReadSeconds": 60}),
    )
    .await;
    bob.sync_until_body("read and react").await.unwrap();
    let id = bob.all("Message").await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The edit is refused by the store (too many versions); the reaction
    // before it is still sent.
    {
        let store = bob.chat.store();
        let mut state = store.state();
        state.message_mut(&id).unwrap().aliases =
            (0..MAX_ALIASES).map(|n| Octets([n as u8; 32])).collect();
    }
    let read_at = "2026-12-04T10:00:00Z";
    let at = mimid_agent_store::convert::parse_utc_date(read_at).unwrap();
    let account = bob.chat.account_id().clone();
    let patch: jmap_types::PatchObject = serde_json::from_value(json!({
        "readAt": read_at,
        "reactions/r1": {"emoji": "\u{1f44d}"},
        "body": "edited",
    }))
    .unwrap();

    let result = bob
        .chat
        .update_object::<Message>(&account, &account, &Id::from(id.as_str()), patch)
        .await;
    assert!(result.is_err(), "the edit is refused");

    let store = bob.chat.store();
    let state = store.state();
    let record = &state.messages()[&id];
    assert_eq!(record.read_at, Some(at), "{record:?}");
    assert!(record.reactions.iter().any(|r| r.key == "r1"), "{record:?}");
}

/// A failed delete-for-all leaves no local deletion. crate-jmap's
/// `augment_patch` replaces the client's `deletedAt` with its own time
/// whenever `deletedForAll` is true, so the backend cannot treat the
/// patch's `deletedAt` as a local deletion: a retraction is all or
/// nothing (draft-atwood-jmap-chat-00 §Deleting a Message; bead
/// mimid-hehk.163).
#[tokio::test]
async fn a_failed_retraction_leaves_the_message_undeleted_locally() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (_alice, bob, _chat) = chat_of_two(&server, dir.path()).await;
    let chat_b = bob.all("Chat").await[0]["id"].as_str().unwrap().to_owned();
    let id = bob
        .create(
            "Message",
            json!({"chatId": chat_b, "body": "mine", "sentAt": SENT_AT}),
        )
        .await;
    // The retraction is refused by the store: the message has as many
    // versions as it may. The reaction before it is still sent.
    {
        let store = bob.chat.store();
        let mut state = store.state();
        state.message_mut(&id).unwrap().aliases =
            (0..MAX_ALIASES).map(|n| Octets([n as u8; 32])).collect();
    }

    // Both fields, as a client sends them: crate-jmap replaces the
    // `deletedAt` with its own time for a delete-for-all.
    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&id: {
                "deletedAt": "2026-12-04T10:00:00Z",
                "deletedForAll": true,
                "reactions/r1": {"emoji": "\u{1f44d}"},
            }}}),
        )
        .await;
    assert_eq!(answer["notUpdated"][&id]["type"], "forbidden", "{answer}");

    let store = bob.chat.store();
    let record = store.state().messages()[&id].clone();
    assert!(record.deleted.is_none(), "{record:?}");
    assert_eq!(record.body, "mine", "{record:?}");
    assert!(record.reactions.iter().any(|r| r.key == "r1"), "{record:?}");

    let shown = bob
        .all("Message")
        .await
        .into_iter()
        .find(|m| m["id"] == json!(id))
        .unwrap();
    assert_eq!(shown["body"], json!("mine"), "{shown}");
    assert!(
        shown.get("deletedAt").is_none() || shown["deletedAt"].is_null(),
        "{shown}"
    );
}

/// A local deletion is still recorded when the content write of the
/// same patch fails: `deletedAt` without `deletedForAll` is the
/// client's own, and the store keeps it (bead mimid-hehk.163).
#[tokio::test]
async fn a_local_deletion_is_recorded_when_a_reaction_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (alice, bob, chat) = chat_of_two(&server, dir.path()).await;
    send(&alice, &chat, "delete me").await;
    bob.sync_until_body("delete me").await.unwrap();
    let id = bob.all("Message").await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let deleted_at = "2026-12-04T10:00:00Z";
    let at = mimid_agent_store::convert::parse_utc_date(deleted_at).unwrap();

    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&id: {
                "deletedAt": deleted_at,
                "reactions/r1": {"emoji": "\u{1f44d}", "customEmojiId": "x"},
            }}}),
        )
        .await;
    assert_eq!(
        answer["notUpdated"][&id]["type"], "invalidProperties",
        "{answer}"
    );

    let store = bob.chat.store();
    let state = store.state();
    let record = &state.messages()[&id];
    let deletion = record.deleted.as_ref().expect("the deletion is recorded");
    assert_eq!(deletion.at, at, "{record:?}");
    assert!(!deletion.for_all, "{record:?}");
    assert!(record.reactions.is_empty(), "{record:?}");
}
