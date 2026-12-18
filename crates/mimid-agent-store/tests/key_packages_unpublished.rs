//! A KeyPackage whose publish fails leaves no private keys piling up
//! (bead mimid-hehk.176), through the runner's top-up
//! (`Store::top_up_key_packages`), the store's publish
//! (`Store::publish_key_packages`) and the agent's own
//! (`Agent::publish_key_packages`), over a real in-process server:
//!
//! - one the provider refused, or told to come back later, is not held
//!   there, and its private keys are deleted;
//! - one whose answer never came may be held there: its keys stay, its
//!   exact bytes are the next mint's first result, and the next publish
//!   sends it again rather than minting another;
//! - one refused when sent again keeps its keys, as the first send may
//!   have been taken;
//! - one the provider took is recorded as outstanding.
//!
//! The failures are the agent's fail points (feature `fail-points`):
//! `ProviderHandle::answer_requests` answers a `PublishKeyPackage` with
//! an `Error` in place of the provider, without sending it;
//! `ProviderHandle::fail_next_request` fails one as a lost connection
//! does.
//!
//! Oracles: how many KeyPackages' private keys the agent holds, counted
//! by deleting them all (`Agent::forget_expired_key_packages` with a time
//! past every lifetime), and how many the server holds for the account
//! (`Store::count_key_packages`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimid_agent_core::{Agent, AgentConfig, AgentError};
use mimid_agent_store::{InvitePolicy, Store};
use mimid_live::{OpKind, code};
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

/// a.example's stack as in tests/outbox_answers.rs, with alice's
/// account: its base URL and her token.
async fn server(dir: &Path) -> (String, String) {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = mimid_server::store::Store::open_without_fsync(&dir.join("mimid.sqlite"), &domain)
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

/// Alice's store over her agent, holding no KeyPackage's keys yet.
async fn alice(dir: &Path) -> Store {
    let (base, token) = server(dir).await;
    let mut agent = Agent::open(AgentConfig {
        server_url: base,
        token,
        user_uri: ALICE.to_owned(),
        state_dir: dir.join("alice"),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap();
    held(&mut agent).await;
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store
}

/// How many KeyPackages' private keys `store`'s agent holds, which it no
/// longer does after this.
async fn held(agent: &mut Agent) -> u32 {
    agent.forget_expired_key_packages(u64::MAX).await.unwrap()
}

/// A refused publish, and one told to come back later, leave no private
/// keys, however many times they are tried, by either path.
#[tokio::test]
async fn a_refused_key_package_leaves_no_keys() {
    let dir = tempfile::tempdir().unwrap();
    let alice = alice(dir.path()).await;
    alice
        .provider()
        .answer_requests(OpKind::PublishKeyPackage, None, code::FORBIDDEN, 6);
    // The runner's top-up, and the store's own publish.
    for _ in 0..2 {
        alice.top_up_key_packages(1).await;
    }
    let (published, result) = alice.publish_key_packages(1).await;
    assert_eq!(published, 0);
    assert!(
        matches!(&result, Err(AgentError::Method { kind, .. }) if kind == code::FORBIDDEN),
        "{result:?}"
    );
    let mut agent = alice.agent().lock().await;
    for _ in 0..3 {
        let result = agent.publish_key_packages(1).await;
        assert!(
            matches!(&result, Err(AgentError::Method { kind, .. }) if kind == code::FORBIDDEN),
            "{result:?}"
        );
    }
    assert_eq!(held(&mut agent).await, 0);
    drop(agent);
    assert_eq!(alice.count_key_packages().await.unwrap(), 0);
}

/// `rateLimited` is a "later", not an unknown outcome: the provider did
/// not take the KeyPackage, and its keys go too (decision mimid-1wgh.349).
#[tokio::test]
async fn a_rate_limited_key_package_leaves_no_keys() {
    let dir = tempfile::tempdir().unwrap();
    let alice = alice(dir.path()).await;
    alice
        .provider()
        .answer_requests(OpKind::PublishKeyPackage, None, code::RATE_LIMITED, 2);
    let (published, result) = alice.publish_key_packages(1).await;
    assert_eq!(published, 0);
    assert!(
        matches!(&result, Err(AgentError::Method { kind, .. }) if kind == code::RATE_LIMITED),
        "{result:?}"
    );
    let mut agent = alice.agent().lock().await;
    let result = agent.publish_key_packages(1).await;
    assert!(
        matches!(&result, Err(AgentError::Method { kind, .. }) if kind == code::RATE_LIMITED),
        "{result:?}"
    );
    assert_eq!(held(&mut agent).await, 0);
    drop(agent);
    assert_eq!(alice.count_key_packages().await.unwrap(), 0);
}

/// A successful publish is recorded as outstanding, and its private keys
/// are kept.
#[tokio::test]
async fn a_successful_publish_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let alice = alice(dir.path()).await;
    let (published, result) = alice.publish_key_packages(1).await;
    assert_eq!(published, 1, "{result:?}");
    result.unwrap();
    assert_eq!(alice.agent().lock().await.key_packages_outstanding(), 1);
    assert_eq!(alice.count_key_packages().await.unwrap(), 1);
    assert_eq!(held(&mut *alice.agent().lock().await).await, 1);
}

/// A publish whose answer never came is sent again rather than a new
/// KeyPackage minted, by either path: once through, the agent holds the
/// keys of the one KeyPackage the server holds.
#[tokio::test]
async fn an_unanswered_key_package_is_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let alice = alice(dir.path()).await;
    alice
        .provider()
        .fail_next_request(OpKind::PublishKeyPackage);
    let (published, result) = alice.publish_key_packages(1).await;
    assert_eq!(published, 0);
    assert!(
        matches!(&result, Err(AgentError::Stream { .. })),
        "{result:?}"
    );
    let (published, result) = alice.publish_key_packages(1).await;
    assert_eq!(published, 1, "{result:?}");
    assert_eq!(alice.count_key_packages().await.unwrap(), 1);
    assert_eq!(held(&mut *alice.agent().lock().await).await, 1);

    alice
        .provider()
        .fail_next_request(OpKind::PublishKeyPackage);
    let mut agent = alice.agent().lock().await;
    let result = agent.publish_key_packages(1).await;
    assert!(
        matches!(&result, Err(AgentError::Stream { .. })),
        "{result:?}"
    );
    agent.publish_key_packages(1).await.unwrap();
    drop(agent);
    assert_eq!(alice.count_key_packages().await.unwrap(), 2);
    assert_eq!(held(&mut *alice.agent().lock().await).await, 1);
}

/// The same through the runner's top-up: a failed publish leaves one set
/// of keys, and the next top-up sends that KeyPackage again.
#[tokio::test]
async fn a_top_up_sends_an_unanswered_key_package_again() {
    let dir = tempfile::tempdir().unwrap();
    let alice = alice(dir.path()).await;
    alice
        .provider()
        .fail_next_request(OpKind::PublishKeyPackage);
    alice.top_up_key_packages(1).await;
    assert_eq!(alice.count_key_packages().await.unwrap(), 0);
    alice.top_up_key_packages(1).await;
    assert_eq!(alice.count_key_packages().await.unwrap(), 1);
    assert_eq!(held(&mut *alice.agent().lock().await).await, 1);
}

/// The bytes kept for an unanswered publish are the ones minted: the
/// next mint gives the same KeyPackage back, and the agent still holds
/// only its one set of private keys.
#[tokio::test]
async fn an_unanswered_key_package_is_minted_once() {
    let dir = tempfile::tempdir().unwrap();
    let alice = alice(dir.path()).await;
    let mut agent = alice.agent().lock().await;
    let first = agent.mint_key_packages(1).await.unwrap().pop().unwrap();
    alice
        .provider()
        .fail_next_request(OpKind::PublishKeyPackage);
    let error = alice
        .provider()
        .publish_key_package(&first)
        .await
        .unwrap_err();
    assert!(matches!(&error, AgentError::Stream { .. }), "{error:?}");
    agent.key_package_not_published(first.clone(), &error).await;
    let again = agent.mint_key_packages(1).await.unwrap();
    assert_eq!(again, vec![first]);
    assert_eq!(held(&mut agent).await, 1);
}

/// More than one unanswered KeyPackage is kept: none is dropped, and the
/// next mint gives them all back before minting any new one.
#[tokio::test]
async fn every_unanswered_key_package_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let alice = alice(dir.path()).await;
    let mut agent = alice.agent().lock().await;
    let first = agent.mint_key_packages(1).await.unwrap().pop().unwrap();
    let second = agent.mint_key_packages(1).await.unwrap().pop().unwrap();
    for key in [&first, &second] {
        alice
            .provider()
            .fail_next_request(OpKind::PublishKeyPackage);
        let error = alice.provider().publish_key_package(key).await.unwrap_err();
        agent.key_package_not_published(key.clone(), &error).await;
    }
    let again = agent.mint_key_packages(2).await.unwrap();
    assert_eq!(again, vec![first, second]);
    assert_eq!(held(&mut agent).await, 2);
}

/// One refused when sent again keeps its keys: the provider may have
/// taken the first send, whose answer was lost. The next publish mints a
/// new one.
#[tokio::test]
async fn a_key_package_refused_when_sent_again_keeps_its_keys() {
    let dir = tempfile::tempdir().unwrap();
    let alice = alice(dir.path()).await;
    let provider = alice.provider();
    provider.fail_next_request(OpKind::PublishKeyPackage);
    assert_eq!(alice.publish_key_packages(1).await.0, 0);
    provider.answer_requests(OpKind::PublishKeyPackage, None, code::FORBIDDEN, 1);
    assert_eq!(alice.publish_key_packages(1).await.0, 0);
    assert_eq!(alice.publish_key_packages(1).await.0, 1);
    assert_eq!(alice.count_key_packages().await.unwrap(), 1);
    assert_eq!(held(&mut *alice.agent().lock().await).await, 2);
}
