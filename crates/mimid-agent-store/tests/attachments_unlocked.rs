//! Received attachments are fetched without the agent's lock (bead
//! mimid-1wgh.177.1.40, plan C; sub-issues S5, S6): a retry of an
//! attachment whose first fetch failed, and the first fetch of one a
//! sync receives, do not keep a user's send waiting.
//!
//! Oracles:
//!
//! - A `FetchAsset` parked before it is sent
//!   (`ProviderHandle::hold_next`) stands for a slow provider: a send
//!   that completes meanwhile did not wait for it.
//! - The records: the message, its attachments, the pending list.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::Outcome;
use mimid_agent_core::{Agent, AgentConfig, HostOptions};
use mimid_agent_store::blobs::BlobStore;
use mimid_agent_store::record::Key;
use mimid_agent_store::retry::PendingAttachment;
use mimid_agent_store::{InvitePolicy, Store};
use mimid_live::OpKind;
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
const BOB: &str = "mimi://a.example/u/bob";

/// Long enough for anything the in-process server answers; a send that
/// takes longer is waiting for something else.
const ANSWERS_WITHIN: Duration = Duration::from_secs(10);

struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    changes: common::Changes,
}

/// a.example's stack as in tests/provider_lists.rs.
async fn server(dir: &Path, users: &[&'static str]) -> Server {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = mimid_server::store::Store::open(&dir.join("mimid.sqlite"), &domain)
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

/// `user`'s agent, its state in `dir`/`name`.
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

/// bob's store over his agent, the records in the agent's database, the
/// blobs in `dir`/bob-blobs, joining every invite.
async fn open_bob(server: &Server, dir: &Path) -> Arc<Store> {
    let blobs = BlobStore::open(dir.join("bob-blobs")).unwrap();
    let bob = Store::new(agent(server, BOB, dir, "bob").await, InvitePolicy::Any).with_blobs(blobs);
    bob.open_database().unwrap();
    Arc::new(bob)
}

/// alice, in a room of hers that bob has joined: alice, the room's URI
/// and the key of bob's record of it.
async fn alice_with_bob(server: &Server, dir: &Path, bob: &Store) -> (Agent, String, Key) {
    bob.agent()
        .lock()
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    let mut alice = agent(server, ALICE, dir, "alice").await;
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let mut watch = server.changes.watch(bob);
    let key = watch
        .until("bob to join alice's room", async || {
            bob.sync().await.unwrap();
            match bob.state().room_of_uri(&room) {
                Some(key) => Outcome::Ready(key.clone()),
                None => Outcome::Waiting,
            }
        })
        .await;
    (alice, room, key)
}

/// The key of the message bob stored with `text`, if he has.
fn message_of(bob: &Store, text: &str) -> Option<Key> {
    bob.state()
        .messages
        .iter()
        .find(|(_, m)| m.body == text)
        .map(|(key, _)| key.clone())
}

/// Syncs bob until he has stored the message with `text`; its key.
async fn sync_until_stored(server: &Server, bob: &Store, text: &str) -> Key {
    let mut watch = server.changes.watch(bob);
    watch
        .until(&format!("bob to store {text:?}"), async || {
            bob.sync().await.unwrap();
            match message_of(bob, text) {
                Some(key) => Outcome::Ready(key),
                None => Outcome::Waiting,
            }
        })
        .await
}

/// Puts `content`, sealed, at the server, and an entry for it into bob's
/// pending list, due now, against `message` of room `uri`: what a first
/// fetch that failed in a way that may pass would have left.
async fn pending_for(bob: &Store, uri: &str, message: &Key, content: &[u8]) {
    let sealed = mimid_agent_core::asset::seal(content).unwrap();
    let url = bob.provider().upload(sealed.stored.clone()).await.unwrap();
    let part = sealed.part(
        url,
        "text/plain".to_owned(),
        "a.txt".to_owned(),
        String::new(),
        0,
    );
    let mut entry = PendingAttachment::new(message.clone(), uri.to_owned(), 1, &part);
    entry.next_try = 0;
    bob.state().pending_attachments.push(entry);
}

/// Bead mimid-1wgh.177.1.40.8 (regression): a user's send does not wait
/// for an attachment the sync is fetching again, because the retry runs
/// without the agent's lock. Before, the retry held it across the fetch.
#[tokio::test]
async fn a_send_completes_while_a_retry_fetch_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, room) = alice_with_bob(&server, dir.path(), &bob).await;

    alice.send_text(&uri, "for a file").await.unwrap();
    let message = sync_until_stored(&server, &bob, "for a file").await;
    pending_for(&bob, &uri, &message, b"a file").await;

    let mut held = bob.provider().hold_next(OpKind::FetchAsset);
    let syncing = tokio::spawn({
        let bob = Arc::clone(&bob);
        async move { bob.sync().await }
    });
    tokio::time::timeout(ANSWERS_WITHIN, held.reached())
        .await
        .expect("the sync to fetch the attachment again");
    tokio::time::timeout(ANSWERS_WITHIN, bob.send(bob.new_key(), &room, "now", &[]))
        .await
        .expect("the send waited for the held retry")
        .unwrap();
    held.release();
    let report = tokio::time::timeout(ANSWERS_WITHIN, syncing)
        .await
        .expect("the sync")
        .unwrap()
        .unwrap();
    assert_eq!(report.attachments_retried, 1, "{:?}", report.problems);
    assert_eq!(bob.pending_attachments(), 0);
    assert_eq!(bob.state().messages[&message].attachments.len(), 1);
}
