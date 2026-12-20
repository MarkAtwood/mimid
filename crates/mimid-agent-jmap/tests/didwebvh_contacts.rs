//! draft-atwood-mls-didwebvh-credential-01 §Reference Identifiers in JMAP
//! Chat (bead mimid-1wgh.4.81.27): bob's JMAP account shows alice's
//! did:webvh DID on her ChatContact, none on carol's (BasicCredential), and
//! when alice turns up with another SCID, one notice Message in the Chat of
//! that room, however often the agent reports the change. And the
//! ChatContact's `reachable` (draft-atwood-jmap-chat-00 §ChatContact; bead
//! mimid-1wgh.148): `true` for a contact with a device in a shared room,
//! `false` for one with none, and never set by a client.
//!
//! Oracles:
//!
//! - The did:webvh logs come from `mls_didwebvh::controller`, whose output
//!   the mls-didwebvh tests check against an independent did:webvh
//!   verifier; each DID expected here is the `id` this test's controller
//!   wrote, read back from the controller's own log
//!   (`VerifiedLog::head_did`), not from the code under test.
//! - The SCIDs differ because the two controllers' first entries differ
//!   (the SCID is a hash of the first entry).
//! - The notice count: the change is reported again at every later Commit
//!   in the room (the pin is kept), so a second Commit must store nothing
//!   more.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use jmap_server::{Dispatcher, Id, JmapRequest, State};
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig, DidWebvhConfig, HostOptions};
use mimid_agent_jmap::{AgentChat, InvitePolicy, Options};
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
const CAROL: &str = "mimi://a.example/u/carol";

struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    /// What a wait is woken by.
    changes: common::Changes,
}

/// a.example's stack as `main.rs` wires it.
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
        did_webvh: DidWebvhConfig::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

fn key(agent: &Agent) -> PublicKey {
    agent.signature_public_key().try_into().unwrap()
}

/// A controller for alice: update key from `seed`, one device, alice's
/// URI in `alsoKnownAs`.
fn controller(seed: u8, device: &Agent) -> (DidLog, UpdateKey) {
    let signer = UpdateKey::from_seed(&[seed; 32]);
    let log = DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-11-20T12:00:01Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key(device)],
        &[ALICE.to_owned()],
    )
    .unwrap();
    (log, signer)
}

/// bob's JMAP account over his agent.
struct Bob {
    chat: Arc<AgentChat>,
    dispatcher: Dispatcher<Id>,
    /// The server's change signal, which wakes [`Bob::sync_until`].
    changes: common::Changes,
}

impl Bob {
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

    async fn contact(&self, user: &str) -> Value {
        let list = self.call("ChatContact/get", json!({"ids": null})).await["list"].clone();
        list.as_array()
            .unwrap()
            .iter()
            .find(|c| c["identity"] == user)
            .unwrap_or_else(|| panic!("no ChatContact for {user}: {list}"))
            .clone()
    }

    async fn messages(&self, chat: &Id) -> Vec<Value> {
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

    /// Syncs until `done` holds, woken between syncs by the server or
    /// by what the last sync wrote ([`common::Watch::again`]).
    async fn sync_until(&self, mut done: impl FnMut(&Self) -> bool) {
        let mut watch = self.changes.watch(self.chat.store());
        loop {
            let report = self.chat.sync().await.unwrap();
            assert!(report.problems.is_empty(), "{report:?}");
            if done(self) {
                return;
            }
            watch.again("bob: the expected state").await;
        }
    }
}

#[tokio::test]
async fn a_contact_s_did_is_shown_and_a_changed_scid_posts_one_notice() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;

    // alice's first device, with her first controller's log.
    let mut old = agent(&server, ALICE, dir.path(), "alice-old").await;
    let (first_log, _) = controller(0x11, &old);
    old.use_did_webvh_credential(first_log.credential().unwrap())
        .await
        .unwrap();
    old.publish_key_packages(1).await.unwrap();
    let mut carol = agent(&server, CAROL, dir.path(), "carol").await;
    carol.publish_key_packages(1).await.unwrap();

    let mut bob_agent = agent(&server, BOB, dir.path(), "bob").await;
    bob_agent.publish_key_packages(2).await.unwrap();
    let chat = Arc::new(AgentChat::new(
        bob_agent,
        Id::from("bob"),
        Options::default().with_invites(InvitePolicy::Any),
    ));
    let mut dispatcher = Dispatcher::new();
    AgentChat::register(&chat, &mut dispatcher);
    let bob = Bob {
        chat,
        dispatcher,
        changes: server.changes.clone(),
    };

    // bob's room with alice (did_webvh) and carol (BasicCredential).
    let first_room = {
        let mut agent = bob.chat.agent().lock().await;
        let room = agent.host_room(&HostOptions::named("one")).await.unwrap();
        agent.invite(&room, ALICE).await.unwrap();
        agent.invite(&room, CAROL).await.unwrap();
        room
    };
    bob.chat.sync().await.unwrap();
    let first_did = first_log.verified().head_did().to_owned();
    assert!(first_did.starts_with("did:webvh:"), "{first_did}");
    assert_eq!(bob.contact(ALICE).await["did"], json!(first_did));
    // A first binding is not a change (jmap-chat-did-00 §DID changes;
    // decision mimid-1wgh.289).
    let bound = bob.contact(ALICE).await;
    assert!(bound.get("didChangedAt").is_none(), "{bound}");
    assert!(
        bob.contact(CAROL).await.get("did").is_none(),
        "a BasicCredential contact has no did"
    );
    let first_chat = bob.chat.chat_of_room(&first_room).unwrap();
    assert!(bob.messages(&first_chat).await.is_empty());

    // A device of alice under another controller (another SCID), as her
    // provider could make one, hosts a room and invites bob. bob's sync
    // joins it and finds alice's leaf presenting the new SCID.
    let mut new = agent(&server, ALICE, dir.path(), "alice-new").await;
    let (mut second_log, second_signer) = controller(0x22, &new);
    assert_ne!(first_log.verified().scid(), second_log.verified().scid());
    new.use_did_webvh_credential(second_log.credential().unwrap())
        .await
        .unwrap();
    let second_room = new.host_room(&HostOptions::named("two")).await.unwrap();
    new.invite(&second_room, BOB).await.unwrap();
    bob.sync_until(|bob| bob.chat.chat_of_room(&second_room).is_some())
        .await;
    let second_chat = bob.chat.chat_of_room(&second_room).unwrap();
    // The notice is account-level: in the system Chat, from its contact,
    // the server (bead mimid-7n7n.28, step 2).
    assert!(bob.messages(&second_chat).await.is_empty());
    let system = bob.chat.system_chat_id().expect("the system Chat");
    let server_contact = bob.chat.store().system_chat().unwrap().contact;
    let notices = bob.messages(&system).await;
    assert_eq!(notices.len(), 1, "{notices:?}");
    let notice = &notices[0];
    assert_eq!(
        notice["senderId"], server_contact,
        "from the server, not alice"
    );
    assert_eq!(notice["bodyType"], "text/plain");
    let body = notice["body"].as_str().unwrap();
    assert!(body.contains(ALICE), "{body}");
    assert!(body.contains("identity"), "{body}");
    assert!(body.contains("Verify"), "{body}");
    assert!(body.contains(second_log.verified().scid()), "{body}");
    // The contact's DID follows the change.
    let contact = bob.contact(ALICE).await;
    assert_eq!(contact["did"], json!(second_log.verified().head_did()));
    // Replacing a bound DID sets didChangedAt (§DID changes).
    assert!(contact["didChangedAt"].is_string(), "{contact}");
    assert!(bob.contact(CAROL).await.get("didChangedAt").is_none());
    assert!(bob.messages(&first_chat).await.is_empty());

    // alice's new device takes a newer log: its Commit makes bob's agent
    // report the same mismatch again. No second notice.
    second_log
        .append(
            "2026-11-20T12:00:02Z",
            &Parameters::default(),
            &second_signer,
            &[key(&new)],
        )
        .unwrap();
    let epoch = new.epoch(&second_room).unwrap();
    new.use_did_webvh_credential(second_log.credential().unwrap())
        .await
        .unwrap();
    assert_eq!(new.epoch(&second_room).unwrap(), epoch + 1);
    let mut watch = server.changes.watch(bob.chat.store());
    loop {
        bob.chat.sync().await.unwrap();
        if bob.chat.agent().lock().await.epoch(&second_room).unwrap() == epoch + 1 {
            break;
        }
        watch.again("bob to reach the next epoch").await;
    }
    assert_eq!(
        bob.chat.agent().lock().await.epoch(&second_room).unwrap(),
        epoch + 1
    );
    bob.chat.sync().await.unwrap();
    assert_eq!(bob.messages(&system).await.len(), 1, "one notice");
}

/// draft-atwood-jmap-chat-did-00 §DID changes, as decision mimid-1wgh.289
/// reads it: a DID bound to a contact who had one before, then lost it,
/// is a change. alice's did:webvh device is removed from bob's room and a
/// BasicCredential device of hers invites bob to another, which clears
/// her `did` and sets `didChangedAt`; then a did:webvh device of hers
/// invites bob to a third room, which binds a DID again and sets
/// `didChangedAt` anew.
///
/// Oracle: the DID is the `id` this test's controller wrote
/// (`VerifiedLog::head_did`); which devices are in which room is this
/// test's own doing.
#[tokio::test]
async fn a_did_bound_again_after_it_was_cleared_sets_did_changed_at() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut bob_agent = agent(&server, BOB, dir.path(), "bob").await;
    bob_agent.publish_key_packages(2).await.unwrap();
    let chat = Arc::new(AgentChat::new(
        bob_agent,
        Id::from("bob"),
        Options::default().with_invites(InvitePolicy::Any),
    ));
    let mut dispatcher = Dispatcher::new();
    AgentChat::register(&chat, &mut dispatcher);
    let bob = Bob {
        chat,
        dispatcher,
        changes: server.changes.clone(),
    };

    // First binding: alice's did:webvh device in room one.
    let mut first = agent(&server, ALICE, dir.path(), "alice-first").await;
    let (first_log, _) = controller(0x11, &first);
    first
        .use_did_webvh_credential(first_log.credential().unwrap())
        .await
        .unwrap();
    first.publish_key_packages(1).await.unwrap();
    let one = {
        let mut agent = bob.chat.agent().lock().await;
        let room = agent.host_room(&HostOptions::named("one")).await.unwrap();
        agent.invite(&room, ALICE).await.unwrap();
        room
    };
    bob.chat.sync().await.unwrap();
    let bound = bob.contact(ALICE).await;
    assert_eq!(bound["did"], json!(first_log.verified().head_did()));
    assert!(bound.get("didChangedAt").is_none(), "{bound}");

    // Removed: alice leaves room one, and only a BasicCredential device
    // of hers is in a room bob has (room two).
    // bob's agent refuses to invite a BasicCredential device of a user
    // pinned to a SCID, so alice's device hosts the room and invites bob.
    bob.chat
        .agent()
        .lock()
        .await
        .remove(&one, ALICE)
        .await
        .unwrap();
    let mut basic = agent(&server, ALICE, dir.path(), "alice-basic").await;
    let two = basic.host_room(&HostOptions::named("two")).await.unwrap();
    basic.invite(&two, BOB).await.unwrap();
    bob.sync_until(|bob| bob.chat.chat_of_room(&two).is_some())
        .await;
    let cleared = bob.contact(ALICE).await;
    assert!(cleared.get("did").is_none(), "{cleared}");
    let cleared_at = cleared["didChangedAt"].clone();
    assert!(cleared_at.is_string(), "{cleared}");

    // Added again: a did:webvh device of alice's in room three. The
    // millisecond clock must move past the cleared time for the new time
    // to differ: one sleep to the next millisecond, from the value read.
    let cleared_ms =
        mimid_agent_store::convert::parse_utc_date(cleared_at.as_str().unwrap()).unwrap();
    let wait = (cleared_ms + 1).saturating_sub(mimid_agent_store::sync::now_ms());
    let wait = std::time::Duration::from_millis(wait);
    tokio::time::sleep(wait).await; // clock is the event: the millisecond after `didChangedAt`
    let mut again = agent(&server, ALICE, dir.path(), "alice-again").await;
    let (again_log, _) = controller(0x22, &again);
    again
        .use_did_webvh_credential(again_log.credential().unwrap())
        .await
        .unwrap();
    let three = again.host_room(&HostOptions::named("three")).await.unwrap();
    again.invite(&three, BOB).await.unwrap();
    bob.sync_until(|bob| bob.chat.chat_of_room(&three).is_some())
        .await;
    let rebound = bob.contact(ALICE).await;
    assert_eq!(rebound["did"], json!(again_log.verified().head_did()));
    assert!(rebound["didChangedAt"].is_string(), "{rebound}");
    assert_ne!(rebound["didChangedAt"], cleared_at, "{rebound}");
}

/// `ChatContact.reachable` (draft-atwood-jmap-chat-00 §ChatContact; bead
/// mimid-1wgh.148): alice, with a device in a room bob shares with her,
/// is `true`; dave, a contact bob made who shares no room with him, is
/// `false`; and no `ChatContact/set` changes either.
///
/// Oracle: the group's leaves as bob's own agent has them
/// (`Agent::clients`), not the store's count the property is rendered
/// from.
#[tokio::test]
async fn reachable_is_a_device_in_a_shared_room_and_no_client_sets_it() {
    const DAVE: &str = "mimi://a.example/u/dave";
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path(), "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    let mut bob_agent = agent(&server, BOB, dir.path(), "bob").await;
    bob_agent.publish_key_packages(1).await.unwrap();
    let chat = Arc::new(AgentChat::new(
        bob_agent,
        Id::from("bob"),
        Options::default().with_invites(InvitePolicy::Any),
    ));
    let mut dispatcher = Dispatcher::new();
    AgentChat::register(&chat, &mut dispatcher);
    let bob = Bob {
        chat,
        dispatcher,
        changes: server.changes.clone(),
    };

    let room = {
        let mut agent = bob.chat.agent().lock().await;
        let room = agent.host_room(&HostOptions::named("one")).await.unwrap();
        agent.invite(&room, ALICE).await.unwrap();
        room
    };
    let created = bob
        .call(
            "ChatContact/set",
            json!({"create": {"d": {"identity": DAVE}}}),
        )
        .await;
    let dave = created["created"]["d"]["id"].clone();
    assert!(dave.is_string(), "{created}");
    bob.chat.sync().await.unwrap();

    let leaves = bob.chat.agent().lock().await.clients(&room).unwrap();
    assert_eq!(leaves.iter().filter(|c| c.user == ALICE).count(), 1);
    assert!(!leaves.iter().any(|c| c.user == DAVE));
    let alice_contact = bob.contact(ALICE).await;
    assert_eq!(alice_contact["reachable"], json!(true), "{alice_contact}");
    let dave_contact = bob.contact(DAVE).await;
    assert_eq!(dave_contact["reachable"], json!(false), "{dave_contact}");
    let alice_id = alice_contact["id"].clone();

    // An update changing `reachable` is refused with `invalidProperties`
    // naming it (RFC 8620 §5.3: a server-set property different to the
    // current value).
    let refused = json!({"type": "invalidProperties", "properties": ["reachable"]});
    let answer = bob
        .call(
            "ChatContact/set",
            json!({"update": {
                alice_id.as_str().unwrap(): {"reachable": false},
                dave.as_str().unwrap(): {"reachable": true},
            }}),
        )
        .await;
    assert!(answer["updated"].is_null(), "{answer}");
    for id in [&alice_id, &dave] {
        assert_eq!(
            answer["notUpdated"][id.as_str().unwrap()],
            refused,
            "{answer}"
        );
    }
    // Beside a property a client may set, the whole update is refused.
    let answer = bob
        .call(
            "ChatContact/set",
            json!({"update": {
                alice_id.as_str().unwrap(): {"reachable": false, "displayName": "A."},
            }}),
        )
        .await;
    assert!(answer["updated"].is_null(), "{answer}");
    assert_eq!(
        answer["notUpdated"][alice_id.as_str().unwrap()],
        refused,
        "{answer}"
    );
    // A create carrying it is refused, naming it.
    let answer = bob
        .call(
            "ChatContact/set",
            json!({"create": {"e": {"identity": "mimi://a.example/u/erin",
                                     "reachable": true}}}),
        )
        .await;
    assert_eq!(
        answer["notCreated"]["e"],
        json!({"type": "invalidProperties", "properties": ["reachable"]}),
        "{answer}"
    );

    // A sync after the writes changes nothing either.
    bob.chat.sync().await.unwrap();
    let alice_contact = bob.contact(ALICE).await;
    assert!(alice_contact["displayName"].is_null(), "{alice_contact}");
    assert_eq!(alice_contact["reachable"], json!(true), "{alice_contact}");
    assert_eq!(bob.contact(DAVE).await["reachable"], json!(false));
    drop(alice);
}
