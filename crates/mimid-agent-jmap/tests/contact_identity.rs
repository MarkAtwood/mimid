//! `ChatContact/set` create refuses an `identity` that is not a MIMI user
//! URI (bead mimid-7n7n.16), with `invalidProperties` naming `identity`
//! (RFC 8620 §5.3), and makes no Person for it.
//!
//! Oracles: draft-atwood-jmap-chat-mimi-00 makes a ChatContact's
//! `identity` a MIMI user URI, whose shape protocol-07 §2.1 gives as
//! `mimi://<domain>/u/<id>`. The refused identities below are written by
//! hand from that shape, not produced by the code under test: a bare
//! number and an E.164 number (the Gadu-Gadu case of bead mimid-7n7n.6),
//! a `tel:` URI, the empty string, a URI of another scheme with a user
//! path, and a MIMI room URI (`/r/`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use jmap_server::{Dispatcher, Id, JmapRequest, State};
use mimid_agent_core::{Agent, AgentConfig};
use mimid_agent_jmap::{AgentChat, Options};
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

/// a.example's stack, as mimid-server's `main.rs` wires it.
async fn server(dir: &Path) -> (String, String) {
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
    let account = store.create_account(&domain, ALICE, 1).await.unwrap();
    let token = store.issue_token(&account, 2).await.unwrap();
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
    (base_text, token.expose_secret())
}

/// alice's JMAP endpoint.
struct Client {
    chat: Arc<AgentChat>,
    dispatcher: Dispatcher<Id>,
}

impl Client {
    async fn new(base: &str, token: &str, dir: &Path) -> Self {
        let agent = Agent::open(AgentConfig {
            server_url: base.to_owned(),
            token: token.to_owned(),
            user_uri: ALICE.to_owned(),
            state_dir: dir.join("alice"),
            full_tree_hubs: Vec::new(),
            did_webvh: Default::default(),
            world_access: Default::default(),
            server_roots: Vec::new(),
        })
        .await
        .unwrap();
        let chat = Arc::new(AgentChat::new(agent, Id::from("a0"), Options::default()));
        let mut dispatcher = Dispatcher::new();
        AgentChat::register(&chat, &mut dispatcher);
        Self { chat, dispatcher }
    }

    /// One method call's arguments.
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
        assert_eq!(name.as_str().unwrap(), method, "{args}");
        args.clone()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contact_whose_identity_is_not_a_mimi_user_uri_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (base, token) = server(dir.path()).await;
    let alice = Client::new(&base, &token, dir.path()).await;

    for identity in [
        "12345678",
        "+48123456789",
        "tel:+48123456789",
        "",
        "https://a.example/u/bob",
        "mimi://a.example/r/room",
    ] {
        let answer = alice
            .call(
                "ChatContact/set",
                json!({"create": {"k": {"identity": identity}}}),
            )
            .await;
        let refused = &answer["notCreated"]["k"];
        assert_eq!(
            refused["type"],
            json!("invalidProperties"),
            "{identity:?}: {answer}"
        );
        assert_eq!(
            refused["properties"],
            json!(["identity"]),
            "{identity:?}: {answer}"
        );
        assert!(
            answer["created"]["k"].is_null(),
            "{identity:?} made no contact: {answer}"
        );
    }
    assert!(
        alice.chat.store().state().people().is_empty(),
        "no refused identity made a Person"
    );
    let listed = alice.call("ChatContact/get", json!({"ids": null})).await;
    assert_eq!(listed["list"], json!([]), "{listed}");

    // A user URI is still a contact, with a Person behind it.
    let answer = alice
        .call(
            "ChatContact/set",
            json!({"create": {"k": {"identity": BOB}}}),
        )
        .await;
    let id = answer["created"]["k"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{BOB} is created: {answer}"))
        .to_owned();
    let listed = alice.call("ChatContact/get", json!({"ids": [id]})).await;
    assert_eq!(listed["list"][0]["identity"], json!(BOB), "{listed}");
    assert!(
        alice
            .chat
            .store()
            .state()
            .people()
            .values()
            .any(|p| p.user == BOB),
        "a Person for {BOB}"
    );
}
