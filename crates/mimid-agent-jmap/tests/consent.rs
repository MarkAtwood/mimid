//! No `Consent/*` on the agent's own JMAP endpoint: jmap-chat-spec
//! ff79fbd cut Consent, with the rest of the MIMI provider capability,
//! from draft-atwood-jmap-chat-mimi-00, and neither it nor
//! draft-atwood-jmap-chat-00 defines the methods now (bead
//! mimid-7n7n.39).
//!
//! alice asks to fetch bob's KeyPackages. bob's JMAP client finds no
//! `Consent/get`, `Consent/query` or `Consent/set`: each is
//! `unknownMethod` (RFC 8620 §3.6.2). The decision itself stays the
//! store's, which reads the record from the provider and decides it
//! (`Store::consents`, `Store::allow`), as the IRC service, the
//! front-end socket and the system Chat's `allow` and `deny` commands
//! do.
//!
//! Oracle: the provider's own record, put there by alice's agent, read
//! back through bob's store, and read again from the provider after
//! bob's decision.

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

struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
}

/// a.example's stack, as mimid-server's `main.rs` wires it.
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
    let app = router(directory(&base), hub, follower).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        base: base_text,
        tokens,
    }
}

async fn agent(server: &Server, user: &'static str, dir: &Path) -> Agent {
    let mut agent = Agent::open(AgentConfig {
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
    .unwrap();
    agent.publish_key_packages(2).await.unwrap();
    agent
}

/// One user's JMAP Chat account over their agent, and a dispatcher.
struct Client {
    chat: Arc<AgentChat>,
    dispatcher: Dispatcher<Id>,
}

impl Client {
    async fn new(server: &Server, user: &'static str, dir: &Path) -> Self {
        let agent = agent(server, user, dir).await;
        let chat = Arc::new(AgentChat::new(agent, Id::from("a0"), Options::default()));
        let mut dispatcher = Dispatcher::new();
        AgentChat::register(&chat, &mut dispatcher);
        Self { chat, dispatcher }
    }

    /// One method call: the response's name and arguments.
    async fn call(&self, method: &str, mut args: Value) -> (String, Value) {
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
        (name.as_str().unwrap().to_owned(), args.clone())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_is_not_served_over_jmap_and_stays_the_stores() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;

    // alice asks to fetch bob's KeyPackages, which makes the record.
    let mut alice = agent(&server, ALICE, dir.path()).await;
    alice.request_consent(BOB).await.unwrap();

    let bob = Client::new(&server, BOB, dir.path()).await;
    for (method, args) in [
        ("Consent/get", json!({})),
        ("Consent/query", json!({})),
        (
            "Consent/set",
            json!({"update": {"x": {"decision": "grant"}}}),
        ),
    ] {
        let (name, answer) = bob.call(method, args).await;
        assert_eq!(name, "error", "{method}: {answer}");
        assert_eq!(answer["type"], json!("unknownMethod"), "{method}: {answer}");
    }

    // The store still reads the record and decides it.
    let store = bob.chat.store();
    let records = store.consents().await.unwrap();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].requester, ALICE);
    assert_eq!(records[0].decision, None, "undecided at first");
    store.allow(ALICE).await.unwrap();
    let decided = bob.chat.agent().lock().await.consents().await.unwrap();
    assert!(
        decided
            .iter()
            .any(|r| r.requester == ALICE && r.decision.as_deref() == Some("grant")),
        "{decided:?}"
    );
}
