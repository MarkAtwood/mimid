//! The identity-trust notices in JMAP Chat (bead mimid-7n7n.10.8;
//! docs/design/identity-trust.md §6.2, the part buildable without spec
//! changes): each arrives as a notice Message in its Chat, sent by the
//! accountId like the notices before it, its `body` the store's text and
//! then a paragraph saying that this app cannot act on it yet and naming
//! the IRC line that does, at the user's mimid agent.
//!
//! - alice has two BasicCredential devices. bob verifies the first by its
//!   key (as IRC's `verify <nick> <digits>` does): a verification notice
//!   in his Chat with alice. Her second device joins the room: a
//!   new-device notice in that room's Chat.
//! - alice is pinned to a did:webvh SCID; a BasicCredential device of
//!   hers invites bob: an identity notice naming the accept-basic line.
//!   bob accepts the downgrade: the warning notice.
//!
//! Oracles: the notice texts are `mimid_agent_store::notice`'s, which the
//! store's own tests (tests/trust.rs) tie to the events; the IRC lines
//! expected are written out here from identity-trust.md §6.1's command
//! table, with alice's user URI, which those commands take. A device's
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
    let store = Store::open(&dir.join("mimid.sqlite"), &domain)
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

async fn agent(server: &Server, user: &'static str, dir: &Path, name: &str) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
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

/// `notice`, a Message `bob` reads, is the account's, plain text, the
/// store's `text` and then one paragraph that holds each of `lines`.
fn assert_notice(notice: &Value, text: &str, lines: &[String]) {
    assert_eq!(notice["senderId"], "bob", "from the account: {notice}");
    assert_eq!(notice["bodyType"], "text/plain");
    let body = notice["body"].as_str().unwrap();
    let (first, hint) = body.split_once("\n\n").expect(body);
    assert_eq!(first, text);
    assert!(hint.starts_with("This app "), "{hint}");
    for line in lines {
        assert!(hint.contains(line.as_str()), "{line:?} not in {hint:?}");
    }
}

/// The verification notice and the new-device notice.
#[tokio::test]
async fn a_verification_and_a_new_device_are_notices_naming_the_irc_line() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = Bob::new(&server, dir.path()).await;
    let mut a1 = agent(&server, ALICE, dir.path(), "alice-1").await;
    a1.publish_key_packages(1).await.unwrap();
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();
    bob.sync_until(async |bob| bob.chat.chat_of_room(&room).is_some())
        .await;

    // A Chat with alice, the newest room and with no message in either,
    // so the most recently active, where the verification notice goes
    // (bead mimid-7n7n.28); bob verifies her first device by its key.
    let store = bob.chat.store();
    let (direct, made) = store.open_direct(store.new_key(), ALICE).await.unwrap();
    assert!(made);
    bob.sync_until(async |bob| bob.chat.store().state().clients.contains_key(&key_of(&a1)))
        .await;
    assert!(store.verify_client(&key_of(&a1)).await.unwrap());
    store.save().await.unwrap();
    let group = store.state().clients[&key_of(&a1)]
        .fingerprint
        .clone()
        .unwrap()[..5]
        .to_owned();
    let text = verification_notice(ALICE, Some(&group), true);
    let verified = bob.notices(&direct.uri, &text).await;
    assert_eq!(verified.len(), 1, "{verified:#?}");
    assert_notice(
        &verified[0],
        &text,
        &[format!("/msg mimid identity {ALICE}")],
    );

    // alice writes in the room, now the most recently active, where the
    // new-device notice goes; then her second device joins it.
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
            .clients
            .get(&key_of(&a2))
            .is_some_and(|c| c.fingerprint.is_some())
    })
    .await;
    let fingerprint = store.state().clients[&key_of(&a2)]
        .fingerprint
        .clone()
        .unwrap();
    let text = new_device_notice(ALICE, Some(&fingerprint), false);
    bob.sync_until(async |bob| !bob.notices(&room, &text).await.is_empty())
        .await;
    let new = bob.notices(&room, &text).await;
    assert_eq!(new.len(), 1, "{new:#?}");
    assert!(
        text.contains(&format!("/msg mimid identity {ALICE}")),
        "{text}"
    );
    assert_notice(&new[0], &text, &["from IRC".to_owned()]);
}

/// The identity notice for a BasicCredential device against a pin, and
/// the downgrade's warning.
#[tokio::test]
async fn a_changed_identity_and_an_accepted_downgrade_are_notices_naming_the_irc_line() {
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
    bob.sync_until(async |bob| !bob.notices(&two, &text).await.is_empty())
        .await;
    let changed = bob.notices(&two, &text).await;
    assert_eq!(changed.len(), 1, "{changed:#?}");
    assert_notice(
        &changed[0],
        &text,
        &[
            format!("/msg mimid identity {ALICE}"),
            format!("/msg mimid accept {ALICE} basic"),
        ],
    );

    // The downgrade: the warning, in the room of the identity notice.
    let store = bob.chat.store();
    let accepted = store.accept_identity(ALICE, None).await.unwrap();
    assert!(accepted.is_downgrade());
    store.save().await.unwrap();
    let text = identity_accepted_notice(ALICE, None);
    assert!(text.starts_with("Security warning"), "{text}");
    let warned = bob.notices(&two, &text).await;
    assert_eq!(warned.len(), 1, "{warned:#?}");
    assert_notice(&warned[0], &text, &[format!("/msg mimid identity {ALICE}")]);
}

/// Regression test for bead mimid-7n7n.28 (step 1): a new device of a
/// contact who shares three rooms with bob, seen in all three at one
/// sync, is one notice, in the Chat of the most recently active room:
/// the oldest here, where alice last wrote, so a choice by the newest
/// room would be seen.
#[tokio::test]
async fn a_new_device_in_three_shared_rooms_is_one_notice_in_the_latest_chat() {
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
            .clients
            .get(&key_of(&a2))
            .is_some_and(|c| c.fingerprint.is_some())
    })
    .await;
    let store = bob.chat.store();
    let fingerprint = store.state().clients[&key_of(&a2)]
        .fingerprint
        .clone()
        .unwrap();
    let text = new_device_notice(ALICE, Some(&fingerprint), false);
    let mut per_room = Vec::new();
    for room in &rooms {
        per_room.push(bob.notices(room, &text).await.len());
    }
    assert_eq!(per_room, [1, 0, 0]);
    let stored = store
        .state()
        .messages
        .values()
        .filter(|m| m.body == text)
        .count();
    assert_eq!(stored, 1);
}
