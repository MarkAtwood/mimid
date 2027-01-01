//! The identity-trust notices in JMAP Chat (bead mimid-7n7n.10.8;
//! docs/design/identity-trust.md §6.2, the part buildable without spec
//! changes): each arrives as a notice Message in the account's system
//! Chat (bead mimid-7n7n.28, step 2), sent by its contact, the server,
//! its `body` the store's text and then a paragraph naming the line that
//! acts on it, to write in the system Chat (bead mimid-7n7n.33).
//!
//! - alice has two BasicCredential devices. bob verifies the first by its
//!   key (as IRC's `verify <nick> <digits>` does): a verification
//!   notice. Her second device joins the room: a new-device notice.
//! - alice is pinned to a did:webvh SCID; a BasicCredential device of
//!   hers invites bob: an identity notice naming the accept-basic line.
//!   bob accepts the downgrade: the warning notice.
//! - The system Chat itself (draft-atwood-jmap-chat-00 §The System Chat):
//!   each SHOULD of that section, and its destruction and return.
//!
//! Oracles: the notice texts are `mimid_agent_store::notice`'s, which the
//! store's own tests (tests/trust.rs) tie to the events; the system Chat
//! lines expected are written out here from mimid-agent-store's service
//! command table, with alice as `alice@a.example`, which those commands
//! take. A device's
//! key is its agent's own signature key. What a JMAP client reads is read
//! through bob's `Message/query` and `Message/get`.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use jmap_server::{Dispatcher, Id, JmapRequest, State};
use mimid_agent_core::fingerprint::client_id;
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig, HostOptions, RoomStatus};
use mimid_agent_jmap::{AgentChat, InvitePolicy, Options};
use mimid_agent_store::notice::{
    identity_accepted_notice, identity_notice, new_device_notice, verification_notice,
};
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

struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    /// What a wait is woken by.
    changes: common::Changes,
}

/// a.example's stack as `main.rs` wires it (as tests/didwebvh_contacts.rs
/// does).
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

async fn agent(server: &Server, user: &'static str, dir: &Path, name: &str) -> Agent {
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

/// `agent`'s Client key.
fn key_of(agent: &Agent) -> String {
    client_id(agent.signature_public_key()).to_string()
}

/// A did:webvh log for alice listing `device`.
fn log(device: &Agent) -> DidLog {
    let signer = UpdateKey::from_seed(&[0x11; 32]);
    let key: PublicKey = device.signature_public_key().try_into().unwrap();
    DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-12-03T12:00:00Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key],
        &[ALICE.to_owned()],
    )
    .unwrap()
}

/// Has `second`, a device of a user whose first device recorded `room`
/// as accepted, join it by external Commit (as mimid-agent-store's
/// tests/trust.rs does).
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

/// bob's JMAP account over his agent.
struct Bob {
    chat: Arc<AgentChat>,
    dispatcher: Dispatcher<Id>,
    changes: common::Changes,
}

impl Bob {
    async fn new(server: &Server, dir: &Path) -> Self {
        let mut agent = agent(server, BOB, dir, "bob").await;
        agent.publish_key_packages(2).await.unwrap();
        let chat = Arc::new(AgentChat::new(
            agent,
            Id::from("bob"),
            Options::default().with_invites(InvitePolicy::Any),
        ));
        let mut dispatcher = Dispatcher::new();
        AgentChat::register(&chat, &mut dispatcher);
        Self {
            chat,
            dispatcher,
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
        assert_eq!(response["methodResponses"][0][0], method, "{response}");
        response["methodResponses"][0][1].clone()
    }

    /// The Messages of the Chat of `room`, as a client reads them.
    async fn messages(&self, room: &str) -> Vec<Value> {
        let Some(chat) = self.chat.chat_of_room(room) else {
            return Vec::new();
        };
        let ids = self
            .call(
                "Message/query",
                json!({"filter": {"chatId": chat.as_ref()}}),
            )
            .await["ids"]
            .clone();
        self.call("Message/get", json!({"ids": ids})).await["list"]
            .as_array()
            .unwrap()
            .clone()
    }

    /// The notice Messages in the Chat of `room` whose body starts with
    /// `text`.
    async fn notices(&self, room: &str, text: &str) -> Vec<Value> {
        self.messages(room)
            .await
            .into_iter()
            .filter(|m| m["body"].as_str().is_some_and(|b| b.starts_with(text)))
            .collect()
    }

    /// The Messages of the system Chat, as a client reads them.
    async fn system_messages(&self) -> Vec<Value> {
        let Some(chat) = self.chat.system_chat_id() else {
            return Vec::new();
        };
        let ids = self
            .call(
                "Message/query",
                json!({"filter": {"chatId": chat.as_ref()}}),
            )
            .await["ids"]
            .clone();
        self.call("Message/get", json!({"ids": ids})).await["list"]
            .as_array()
            .unwrap()
            .clone()
    }

    /// Writes `text` in the system Chat, which must exist, and returns the
    /// body of the answer, the one new Message of the server's there
    /// (bead mimid-7n7n.31).
    async fn command(&self, text: &str) -> String {
        let chat = self.chat.system_chat_id().expect("a system Chat");
        let contact = self.system_contact();
        let before: Vec<Value> = self.system_messages().await;
        let answer = self
            .call(
                "Message/set",
                json!({"create": {"m": {"chatId": chat.as_ref(), "body": text,
                                        "sentAt": "2026-12-03T12:00:00Z"}}}),
            )
            .await;
        assert!(answer["created"]["m"]["id"].is_string(), "{answer}");
        let new: Vec<Value> = self
            .system_messages()
            .await
            .into_iter()
            .filter(|m| m["senderId"] == contact.as_str())
            .filter(|m| before.iter().all(|b| b["id"] != m["id"]))
            .collect();
        assert_eq!(new.len(), 1, "one answer: {new:#?}");
        new[0]["body"].as_str().unwrap().to_owned()
    }

    /// The notice Messages of the system Chat whose body starts with
    /// `text`.
    async fn system_notices(&self, text: &str) -> Vec<Value> {
        self.system_messages()
            .await
            .into_iter()
            .filter(|m| m["body"].as_str().is_some_and(|b| b.starts_with(text)))
            .collect()
    }

    /// The system Chat's contact, the server.
    fn system_contact(&self) -> String {
        self.chat.store().system_chat().unwrap().contact
    }

    /// Syncs until `done` holds, woken between syncs by the server or
    /// by what the last sync wrote.
    async fn sync_until(&self, done: impl AsyncFn(&Self) -> bool) {
        let mut watch = self.changes.watch(self.chat.store());
        loop {
            let report = self.chat.sync().await.unwrap();
            assert!(report.problems.is_empty(), "{report:?}");
            if done(self).await {
                return;
            }
            watch.again("bob: the expected state").await;
        }
    }
}

/// `notice`, a Message `bob` reads, is the server's, sent by `sender`,
/// the system Chat's contact, plain text, the store's `text` and then one
/// paragraph that names each of `lines` as what to write in the system
/// Chat, and no IRC `/msg` line (bead mimid-7n7n.33).
fn assert_notice(notice: &Value, sender: &str, text: &str, lines: &[String]) {
    assert_eq!(notice["senderId"], sender, "from the server: {notice}");
    assert_eq!(notice["bodyType"], "text/plain");
    let body = notice["body"].as_str().unwrap();
    let (first, hint) = body.split_once("\n\n").expect(body);
    assert_eq!(first, text);
    assert!(!hint.contains("/msg"), "{hint}");
    for line in lines {
        let line = format!("write in the system Chat: {line}");
        assert!(hint.contains(&line), "{line:?} not in {hint:?}");
    }
}

/// The verification notice and the new-device notice.
#[tokio::test]
async fn a_verification_and_a_new_device_are_notices_naming_the_system_chat_line() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = Bob::new(&server, dir.path()).await;
    let mut a1 = agent(&server, ALICE, dir.path(), "alice-1").await;
    a1.publish_key_packages(1).await.unwrap();
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();
    bob.sync_until(async |bob| bob.chat.chat_of_room(&room).is_some())
        .await;

    // A Chat with alice; bob verifies her first device by its key. The
    // notice goes into the system Chat, not this one (bead
    // mimid-7n7n.28, step 2).
    let store = bob.chat.store();
    let (direct, made) = store.open_direct(store.new_key(), ALICE).await.unwrap();
    assert!(made);
    bob.sync_until(async |bob| {
        bob.chat
            .store()
            .state()
            .clients()
            .contains_key(&key_of(&a1))
    })
    .await;
    assert!(store.verify_client(&key_of(&a1)).await.unwrap());
    store.save().await.unwrap();
    let group = store.state().clients()[&key_of(&a1)]
        .fingerprint
        .clone()
        .unwrap()[..5]
        .to_owned();
    let text = verification_notice(ALICE, Some(&group), true);
    assert!(bob.notices(&direct.uri, &text).await.is_empty());
    let verified = bob.system_notices(&text).await;
    assert_eq!(verified.len(), 1, "{verified:#?}");
    assert_notice(
        &verified[0],
        &bob.system_contact(),
        &text,
        &["identity alice@a.example".to_owned()],
    );

    // alice writes in the room; then her second device joins it.
    a1.send_text(&room, "hello").await.unwrap();
    bob.sync_until(async |bob| {
        bob.messages(&room)
            .await
            .iter()
            .any(|m| m["body"] == "hello")
    })
    .await;
    a1.join_own_rooms().await.unwrap();
    let mut a2 = agent(&server, ALICE, dir.path(), "alice-2").await;
    join_own_room(&mut a2, &room, &server.changes).await;
    bob.sync_until(async |bob| {
        bob.chat
            .store()
            .state()
            .clients()
            .get(&key_of(&a2))
            .is_some_and(|c| c.fingerprint.is_some())
    })
    .await;
    let fingerprint = store.state().clients()[&key_of(&a2)]
        .fingerprint
        .clone()
        .unwrap();
    let text = new_device_notice(ALICE, Some(&fingerprint), false);
    bob.sync_until(async |bob| !bob.system_notices(&text).await.is_empty())
        .await;
    let new = bob.system_notices(&text).await;
    assert_eq!(new.len(), 1, "{new:#?}");
    assert!(bob.notices(&room, &text).await.is_empty());
    assert!(
        text.contains(&format!("/msg *mimid identity {ALICE}")),
        "{text}"
    );
    assert_notice(
        &new[0],
        &bob.system_contact(),
        &text,
        &["devices alice@a.example".to_owned()],
    );
}

/// The identity notice for a BasicCredential device against a pin, and
/// the downgrade's warning.
#[tokio::test]
async fn a_changed_identity_and_an_accepted_downgrade_are_notices_naming_the_system_chat_line() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = Bob::new(&server, dir.path()).await;
    let mut a1 = agent(&server, ALICE, dir.path(), "alice-1").await;
    let log = log(&a1);
    let scid = log.verified().scid().to_owned();
    a1.use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    let one = a1.host_room(&HostOptions::named("one")).await.unwrap();
    a1.invite(&one, BOB).await.unwrap();
    bob.sync_until(async |bob| bob.chat.chat_of_room(&one).is_some())
        .await;
    assert_eq!(
        bob.chat.agent().lock().await.pinned_scid(ALICE),
        Some(scid.as_str())
    );

    // A BasicCredential device of alice's, against bob's pin.
    let mut basic = agent(&server, ALICE, dir.path(), "alice-basic").await;
    let two = basic.host_room(&HostOptions::named("two")).await.unwrap();
    basic.invite(&two, BOB).await.unwrap();
    let text = identity_notice(ALICE, &scid, None);
    bob.sync_until(async |bob| !bob.system_notices(&text).await.is_empty())
        .await;
    let changed = bob.system_notices(&text).await;
    assert_eq!(changed.len(), 1, "{changed:#?}");
    assert_notice(
        &changed[0],
        &bob.system_contact(),
        &text,
        &[
            "identity alice@a.example".to_owned(),
            "accept alice@a.example basic".to_owned(),
        ],
    );

    // The downgrade: the warning, in the system Chat too.
    let store = bob.chat.store();
    let accepted = store.accept_identity(ALICE, None).await.unwrap();
    assert!(accepted.is_downgrade());
    store.save().await.unwrap();
    let text = identity_accepted_notice(ALICE, None);
    assert!(text.starts_with("Security warning"), "{text}");
    let warned = bob.system_notices(&text).await;
    assert_eq!(warned.len(), 1, "{warned:#?}");
    assert_notice(
        &warned[0],
        &bob.system_contact(),
        &text,
        &["identity alice@a.example".to_owned()],
    );
}

/// Regression test for bead mimid-7n7n.28: a new device of a contact who
/// shares three rooms with bob, seen in all three at one sync, is one
/// notice, in the system Chat and in none of the rooms' Chats (step 2;
/// step 1 put it in the most recently active room).
#[tokio::test]
async fn a_new_device_in_three_shared_rooms_is_one_notice_in_the_system_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = Bob::new(&server, dir.path()).await;
    let mut a1 = agent(&server, ALICE, dir.path(), "alice-1").await;
    a1.publish_key_packages(1).await.unwrap();
    // One of bob's KeyPackages per invite.
    bob.chat
        .agent()
        .lock()
        .await
        .publish_key_packages(1)
        .await
        .unwrap();
    let mut rooms = Vec::new();
    for name in ["one", "two", "three"] {
        let room = a1.host_room(&HostOptions::named(name)).await.unwrap();
        a1.invite(&room, BOB).await.unwrap();
        rooms.push(room);
    }
    bob.sync_until(async |bob| rooms.iter().all(|r| bob.chat.chat_of_room(r).is_some()))
        .await;
    a1.send_text(&rooms[0], "the latest message").await.unwrap();
    bob.sync_until(async |bob| {
        bob.messages(&rooms[0])
            .await
            .iter()
            .any(|m| m["body"] == "the latest message")
    })
    .await;

    // alice's second device joins all three before bob syncs again.
    a1.join_own_rooms().await.unwrap();
    let mut a2 = agent(&server, ALICE, dir.path(), "alice-2").await;
    for room in &rooms {
        join_own_room(&mut a2, room, &server.changes).await;
    }
    bob.sync_until(async |bob| {
        bob.chat
            .store()
            .state()
            .clients()
            .get(&key_of(&a2))
            .is_some_and(|c| c.fingerprint.is_some())
    })
    .await;
    let store = bob.chat.store();
    let fingerprint = store.state().clients()[&key_of(&a2)]
        .fingerprint
        .clone()
        .unwrap();
    let text = new_device_notice(ALICE, Some(&fingerprint), false);
    let mut per_room = Vec::new();
    for room in &rooms {
        per_room.push(bob.notices(room, &text).await.len());
    }
    assert_eq!(per_room, [0, 0, 0]);
    assert_eq!(bob.system_notices(&text).await.len(), 1);
    let stored = store
        .state()
        .messages()
        .values()
        .filter(|m| m.body == text)
        .count();
    assert_eq!(stored, 1);
}

/// The `notCreated` or `notUpdated` entry `key` of a `Chat/set` answer.
fn refused(answer: &Value, key: &str) -> Value {
    let entry = &answer["notCreated"][key];
    if entry.is_null() {
        answer["notUpdated"][key].clone()
    } else {
        entry.clone()
    }
}

/// Regression test for bead mimid-7n7n.28, step 2: the system Chat as
/// draft-atwood-jmap-chat-00 §The System Chat has it. Its contact is the
/// server: `identity` the provider's URI, `reachable` false, no
/// `presence`; its notices are the contact's. Adding the contact to
/// another Chat is `forbidden`; a direct Chat with it is `alreadyExists`
/// naming the system Chat; a Message created in it is a command, kept as
/// the owner's and answered by a notice of the server's after it (bead
/// mimid-7n7n.31, which changed this test), and nothing is sent; a notice
/// takes only local changes. The owner destroys a notice, then the Chat,
/// with its contact; the next notice makes a new one under a new id.
#[tokio::test]
async fn the_system_chat_keeps_the_server_apart_and_comes_back_new() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = Bob::new(&server, dir.path()).await;
    let mut a1 = agent(&server, ALICE, dir.path(), "alice-1").await;
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();
    bob.sync_until(async |bob| bob.chat.chat_of_room(&room).is_some())
        .await;
    let group = bob.chat.chat_of_room(&room).unwrap();
    assert_eq!(bob.chat.system_chat_id(), None, "none before a notice");

    let store = bob.chat.store();
    store.tell_reachability(false).await;
    let system = bob.chat.system_chat_id().expect("made by the notice");
    let contact = bob.system_contact();

    // The Chat and its contact.
    let chat = &bob
        .call("Chat/get", json!({"ids": [system.as_ref()]}))
        .await["list"][0];
    assert_eq!(chat["kind"], "direct", "{chat}");
    assert_eq!(chat["contactId"], contact, "{chat}");
    assert!(chat.get("roomId").is_none_or(Value::is_null), "{chat}");
    let server_contact = &bob.call("ChatContact/get", json!({"ids": [contact]})).await["list"][0];
    assert_eq!(
        server_contact["identity"], "mimi://a.example",
        "{server_contact}"
    );
    assert_eq!(server_contact["reachable"], false, "{server_contact}");
    assert!(
        server_contact.get("presence").is_none_or(Value::is_null),
        "{server_contact}"
    );
    let notices = bob.system_messages().await;
    assert_eq!(notices.len(), 1, "{notices:#?}");
    assert_eq!(
        notices[0]["senderId"], contact,
        "the server's, not a person's"
    );
    assert!(
        bob.messages(&room).await.is_empty(),
        "no notice in the room"
    );

    // §The System Chat: "SHOULD answer a Chat/set create of a direct
    // Chat with that contact with alreadyExists and the system Chat's
    // id".
    let answer = bob
        .call(
            "Chat/set",
            json!({"create": {"d": {"kind": "direct", "contactId": contact}}}),
        )
        .await;
    let entry = refused(&answer, "d");
    assert_eq!(entry["type"], "alreadyExists", "{answer}");
    assert_eq!(entry["existingId"], system.as_ref(), "{answer}");

    // "SHOULD reject, with a forbidden SetError, an attempt to add the
    // system Chat's contact to another Chat": a new group, and the room's.
    let answer = bob
        .call(
            "Chat/set",
            json!({"create": {"g": {"kind": "group", "name": "g", "memberIds": [contact]}}}),
        )
        .await;
    assert_eq!(refused(&answer, "g")["type"], "forbidden", "{answer}");
    let answer = bob
        .call(
            "Chat/set",
            json!({"update": {group.as_ref(): {"addMembers": [{"id": contact}]}}}),
        )
        .await;
    assert_eq!(
        refused(&answer, group.as_ref())["type"],
        "forbidden",
        "{answer}"
    );
    assert_eq!(
        bob.chat.store().state().rooms().len(),
        1,
        "no room was made"
    );

    // A Message created there is a command (bead mimid-7n7n.31): it
    // stays as the owner's, its answer is a notice of the server's after
    // it, and nothing reaches alice (§The System Chat: "SHOULD NOT
    // forward it").
    while !a1.poll().await.unwrap().is_empty() {}
    let answer = bob
        .call(
            "Message/set",
            json!({"create": {"m": {"chatId": system.as_ref(), "body": "help",
                                    "sentAt": "2026-12-03T12:00:00Z"}}}),
        )
        .await;
    let request = answer["created"]["m"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("created: {answer}"))
        .to_owned();
    let all = bob.system_messages().await;
    assert_eq!(all.len(), 3, "{all:#?}");
    let asked = all.iter().find(|m| m["id"] == request.as_str()).unwrap();
    assert_eq!(asked["body"], "help");
    assert_eq!(asked["senderId"], "bob", "the owner's request");
    let answered = bob.system_notices("mimid service commands:").await;
    assert_eq!(answered.len(), 1, "{all:#?}");
    assert_eq!(answered[0]["senderId"], contact, "the server's answer");
    let help = answered[0]["body"].as_str().unwrap();
    assert!(help.contains("  identity <user>"), "{help}");
    assert!(!help.contains("burn #channel"), "IRC's alone: {help}");
    assert!(a1.poll().await.unwrap().is_empty(), "nothing was sent");
    let answer = bob
        .call(
            "Message/set",
            json!({"destroy": [request, answered[0]["id"]]}),
        )
        .await;
    assert_eq!(
        answer["destroyed"].as_array().map(Vec::len),
        Some(2),
        "{answer}"
    );
    let notices = bob.system_messages().await;
    assert_eq!(notices.len(), 1, "{notices:#?}");

    // A notice takes local changes only.
    let notice = notices[0]["id"].as_str().unwrap().to_owned();
    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&notice: {"reactions/r1": {"emoji": "\u{1f44d}",
                                                         "senderId": "bob",
                                                         "sentAt": "2026-12-03T12:00:00Z"}}}}),
        )
        .await;
    assert_eq!(
        answer["notUpdated"][&notice]["type"], "forbidden",
        "{answer}"
    );
    let answer = bob
        .call(
            "Message/set",
            json!({"update": {&notice: {"readAt": "2026-12-03T12:00:00Z",
                                        "readDisposition": "voice-listened"}}}),
        )
        .await;
    assert!(answer["updated"].get(&notice).is_some(), "{answer}");

    // The contact goes only with the Chat.
    let answer = bob
        .call("ChatContact/set", json!({"destroy": [contact]}))
        .await;
    assert_eq!(
        answer["notDestroyed"][&contact]["type"], "forbidden",
        "{answer}"
    );

    // The owner destroys the notice, then the Chat.
    store.tell_reachability(true).await;
    assert_eq!(bob.system_messages().await.len(), 2);
    let answer = bob.call("Message/set", json!({"destroy": [notice]})).await;
    assert_eq!(answer["destroyed"], json!([notice]), "{answer}");
    assert_eq!(bob.system_messages().await.len(), 1);
    let answer = bob
        .call("Chat/set", json!({"destroy": [system.as_ref()]}))
        .await;
    assert_eq!(answer["destroyed"], json!([system.as_ref()]), "{answer}");
    assert_eq!(bob.chat.system_chat_id(), None);
    assert!(
        store
            .state()
            .messages()
            .values()
            .all(|m| m.notice.is_none()),
        "its notices went with it"
    );
    let gone = bob.call("ChatContact/get", json!({"ids": [contact]})).await;
    assert_eq!(gone["notFound"], json!([contact]), "{gone}");
    assert!(
        bob.chat.chat_of_room(&room).is_some(),
        "the room's Chat stays"
    );

    // The next notice makes a new one.
    store.tell_reachability(false).await;
    let again = bob.chat.system_chat_id().expect("made again");
    assert_ne!(again, system);
    assert_ne!(bob.system_contact(), contact);
    assert_eq!(bob.system_messages().await.len(), 1);
}

/// Bead mimid-7n7n.31: the system Chat's commands, the IRC service's,
/// over JMAP. Oracles: the IRC service's texts for the shared commands
/// (crates/mimid-agent-store/src/service/identity.rs, moved from IRC),
/// decisions mimid-1wgh.220 (IRC's alone), mimid-1wgh.221 (password add)
/// and AGENTS.md's hostile-input list. Nothing any of them does reaches
/// alice: the system Chat is never an MLS room.
#[tokio::test]
async fn the_system_chat_takes_commands_and_never_sends_them() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = Bob::new(&server, dir.path()).await;
    let mut a1 = agent(&server, ALICE, dir.path(), "alice-1").await;
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();
    bob.sync_until(async |bob| bob.chat.chat_of_room(&room).is_some())
        .await;
    bob.chat.store().tell_reachability(false).await;
    while !a1.poll().await.unwrap().is_empty() {}

    // A shared command, its user named by address, answered as IRC would
    // with the address where IRC has a nick.
    let identity = bob.command("identity alice@a.example").await;
    assert!(
        identity.starts_with(&format!("{ALICE} (alice@a.example):")),
        "{identity}"
    );
    assert!(identity.contains("verify alice@a.example "), "{identity}");
    let version = bob.command("VERSION").await;
    assert!(version.starts_with("mimid-agent-jmap-"), "{version}");
    let usage = bob.command("allow").await;
    assert_eq!(usage, "usage: allow <user URI or name@domain> [<room URI>]");
    let unknown = bob.command("frob").await;
    assert_eq!(unknown, "unknown command \"frob\"; try help");

    // IRC's alone (decision mimid-1wgh.220; bead mimid-1wgh.138.14).
    for word in ["dcc r m1", "xdcc list"] {
        let answer = bob.command(word).await;
        assert!(
            answer.contains("is a command of the IRC front end"),
            "{word}: {answer}"
        );
    }
    // Refused, with nowhere to keep a secret (decision mimid-1wgh.221).
    let refused = bob.command("password add phone").await;
    assert!(
        refused.starts_with("password add is not taken here"),
        "{refused}"
    );
    let without = bob.command("passwords").await;
    assert_eq!(without, "this front end was given no credential table");

    // Hostile text: past the limit, control and bidi characters.
    let long = bob.command(&format!("identity {}", "x".repeat(1100))).await;
    assert!(
        long.starts_with("that is longer than any command"),
        "{long}"
    );
    let hostile = bob
        .command("identity \u{0}bob\u{1b}[2J\u{202e}@a.example")
        .await;
    assert!(
        !hostile.contains(['\0', '\u{1b}', '\r']),
        "control characters are data: {hostile:?}"
    );
    let hostile = bob.command("he\u{200b}lp \u{0}").await;
    assert!(hostile.starts_with("unknown command"), "{hostile:?}");
    assert!(!hostile.contains('\0'), "{hostile:?}");

    // Nothing was sent: alice receives nothing, and every record of the
    // system Chat is local.
    assert!(a1.poll().await.unwrap().is_empty(), "nothing was sent");
    let store = bob.chat.store();
    let state = store.state();
    let system = state.system_chat.as_ref().unwrap().key.clone();
    let records: Vec<_> = state
        .messages()
        .values()
        .filter(|m| m.room == system)
        .collect();
    assert!(records.len() > 20, "{}", records.len());
    assert!(
        records.iter().all(|m| m.mimi_id.is_none()),
        "no record of the system Chat has a MIMI message ID"
    );
    assert!(
        !state.rooms().contains_key(&system),
        "the system Chat is no room"
    );
}
