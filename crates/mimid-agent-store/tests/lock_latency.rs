//! How long a user's send waits for the agent behind a sync (bead
//! mimid-1wgh.177.1.14): a measurement, not a check, so it is
//! `#[ignore]`d and prints its numbers. Run it with
//!
//! ```text
//! cargo test -p mimid-agent-store --test lock_latency -- --ignored --nocapture
//! ```
//!
//! bob is a store over his agent, with its database; alice a plain agent
//! in a room with him. alice sends `pending` messages, bob's sync starts,
//! and once the sync holds bob's agent a send of bob's is timed. bob's
//! agent reaches the server through a proxy that holds each chunk the
//! server sends for `delay`, a provider that far away, so the share of a
//! sync that waits on the network shows against the share that is
//! decryption and SQLite.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mimid_agent_core::{Agent, AgentConfig, HostOptions};
use mimid_agent_store::action::SendOptions;
use mimid_agent_store::{InvitePolicy, Store};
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";

struct Server {
    base: String,
    addr: std::net::SocketAddr,
    tokens: BTreeMap<&'static str, String>,
    changes: common::Changes,
}

/// a.example's stack as in tests/messages_lost.rs.
async fn server(dir: &Path, users: &[&'static str]) -> Server {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_text = format!("http://{addr}");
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
        addr,
        tokens,
        changes,
    }
}

/// A TCP proxy to `target` that passes what the client sends at once and
/// what the server sends `delay` after it arrived, in order: `delay` of
/// latency on every answer, with no limit on how many are in flight.
/// Its base URL.
async fn slow_proxy(target: std::net::SocketAddr, delay: Duration) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let Ok(server) = tokio::net::TcpStream::connect(target).await else {
                return;
            };
            let (mut client_read, mut client_write) = client.into_split();
            let (mut server_read, mut server_write) = server.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut client_read, &mut server_write).await;
                let _ = server_write.shutdown().await;
            });
            let (send, mut receive) =
                tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 64 * 1024];
                loop {
                    match server_read.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            let due = tokio::time::Instant::now() + delay;
                            if send.send((due, buffer[..n].to_vec())).is_err() {
                                return;
                            }
                        }
                    }
                }
            });
            tokio::spawn(async move {
                while let Some((due, bytes)) = receive.recv().await {
                    tokio::time::sleep_until(due).await;
                    if client_write.write_all(&bytes).await.is_err() {
                        return;
                    }
                }
                let _ = client_write.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

async fn agent(server_url: &str, token: &str, user: &str, dir: &Path) -> Agent {
    Agent::open(AgentConfig {
        server_url: server_url.to_owned(),
        token: token.to_owned(),
        user_uri: user.to_owned(),
        state_dir: dir.join(user.rsplit('/').next().unwrap()),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
    })
    .await
    .unwrap()
}

async fn until_store(store: &Store, changes: &common::Changes, done: impl Fn(&Store) -> bool) {
    let mut watch = changes.watch(store);
    loop {
        store.sync().await.unwrap();
        if done(store) {
            return;
        }
        watch.again("the store to get there").await;
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// One scenario: `pending` messages from alice, bob's agent `delay` from
/// its server.
async fn scenario(delay: Duration, pending: usize) {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob_url = if delay.is_zero() {
        server.base.clone()
    } else {
        slow_proxy(server.addr, delay).await
    };
    let mut alice = agent(&server.base, &server.tokens[ALICE], ALICE, dir.path()).await;
    let bob = Store::new(
        agent(&bob_url, &server.tokens[BOB], BOB, dir.path()).await,
        InvitePolicy::Any,
    );
    bob.open_database().unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(4)
        .await
        .unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    until_store(&bob, &server.changes, |s| {
        s.state().room_of_uri(&room).is_some()
    })
    .await;
    let key = bob.state().room_of_uri(&room).cloned().unwrap();
    // Settle: a sync that brings nothing.
    bob.sync().await.unwrap();

    // A send with nothing in its way.
    let start = Instant::now();
    bob.send_message(bob.new_key(), &key, "alone", &[], &SendOptions::new())
        .await
        .unwrap();
    let alone = start.elapsed();

    // The network parts of a sync, one at a time, under the agent.
    let start = Instant::now();
    bob.agent().lock().await.join_own_rooms().await.unwrap();
    let own_rooms = start.elapsed();
    let start = Instant::now();
    mimid_agent_store::runner::top_up_key_packages(&mut *bob.agent().lock().await, 4).await;
    let top_up = start.elapsed();
    let start = Instant::now();
    bob.sync().await.unwrap();
    let idle_sync = start.elapsed();

    for i in 0..pending {
        alice.send_text(&room, &format!("m{i}")).await.unwrap();
    }
    // Every one of them delivered to bob's stream before the sync, so
    // the sync handles them all: bob's agent is on the same server, and
    // the stream's Deliver of the last comes after the earlier ones.
    tokio::time::sleep(Duration::from_millis(200) + delay * 2).await;

    let sync_bob = Arc::new(bob);
    let syncing = {
        let bob = Arc::clone(&sync_bob);
        tokio::spawn(async move {
            let start = Instant::now();
            let report = bob.sync().await.unwrap();
            (start.elapsed(), report.messages)
        })
    };
    // Once the sync holds the agent.
    while sync_bob.agent().try_lock().is_ok() {
        tokio::task::yield_now().await;
    }
    let start = Instant::now();
    sync_bob
        .send_message(
            sync_bob.new_key(),
            &key,
            "behind a sync",
            &[],
            &SendOptions::new(),
        )
        .await
        .unwrap();
    let behind = start.elapsed();
    let (sync_took, handled) = syncing.await.unwrap();
    println!(
        "delay {:>3} ms, pending {:>3}: send alone {:>7.1} ms | join_own_rooms {:>6.1} ms | \
         top-up {:>6.1} ms | idle sync {:>6.1} ms | sync of {:>3} messages {:>7.1} ms | \
         send behind it {:>7.1} ms",
        delay.as_millis(),
        pending,
        ms(alone),
        ms(own_rooms),
        ms(top_up),
        ms(idle_sync),
        handled,
        ms(sync_took),
        ms(behind),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run with --ignored --nocapture"]
async fn send_latency_behind_a_sync() {
    for delay in [Duration::ZERO, Duration::from_millis(50)] {
        for pending in [0, 20, 100] {
            scenario(delay, pending).await;
        }
    }
}
