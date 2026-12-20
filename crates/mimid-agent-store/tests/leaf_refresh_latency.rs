//! How long a sync holds the agent to apply one Commit when the user is
//! in many rooms of `did_webvh` leaves (bead mimid-7n7n.24): a
//! measurement, not a check, so it is `#[ignore]`d and prints its
//! numbers. Run it with
//!
//! ```text
//! cargo test -p mimid-agent-store --all-features --test leaf_refresh_latency -- --ignored --nocapture
//! ```
//!
//! alice and carol have `did_webvh` credentials whose logs have
//! [`LOG_ENTRIES`] entries each; alice hosts [`ROOMS`] rooms with bob (a
//! store) and carol in each. Each sample, alice rekeys one room (an
//! empty Commit) and bob's sync that applies it is timed. The sync holds
//! the agent throughout (no attachments), and the moved epoch makes it
//! refresh the people's DIDs and client counts, so a send behind it
//! waits for about this long. The numbers are in bead mimid-7n7n.24.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig, HostOptions, RoomStatus};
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
use mimid_server::store::ConsentMode;
use mimid_server::stream::{self, StreamOptions};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";
const CAROL: &str = "mimi://a.example/u/carol";

/// The rooms bob is in.
const ROOMS: usize = 50;

/// Entries in each `did_webvh` log, so each credential is a log of some
/// size, as a user's that has rotated keys or devices for a while.
const LOG_ENTRIES: u32 = 40;

/// Timed syncs.
const SAMPLES: usize = 15;

struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    changes: common::Changes,
}

/// a.example's stack as in tests/groundwork.rs.
async fn server(dir: &Path, users: &[&'static str]) -> Server {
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
    let mut tokens = BTreeMap::new();
    for user in users {
        let account = store.create_account(&domain, user, 1).await.unwrap();
        // This measurement is not about the provider's consent policy
        // (decision mimid-1wgh.369): keep pre-0040 implicit behaviour so
        // its invitations need no consent exchange.
        store
            .set_consent_mode(user, ConsentMode::Implicit)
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

async fn agent(server: &Server, user: &'static str, dir: &Path) -> Agent {
    Agent::open(AgentConfig {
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
    .unwrap()
}

/// `user`'s agent with a `did_webvh` credential of [`LOG_ENTRIES`]
/// entries, and `key_packages` KeyPackages published.
async fn did_webvh_agent(
    server: &Server,
    user: &'static str,
    dir: &Path,
    seed: u8,
    key_packages: u32,
) -> Agent {
    let mut agent = agent(server, user, dir).await;
    let signer = UpdateKey::from_seed(&[seed; 32]);
    let device: PublicKey = agent.signature_public_key().try_into().unwrap();
    let time = |n: u32| {
        format!(
            "2026-12-02T{:02}:{:02}:{:02}Z",
            n / 3600,
            n / 60 % 60,
            n % 60
        )
    };
    let mut log = DidLog::create_also_known_as(
        "a.example",
        user.rsplit('/').next().unwrap(),
        &time(0),
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[device],
        &[user.to_owned()],
    )
    .unwrap();
    for n in 1..LOG_ENTRIES {
        log.append(&time(n), &Parameters::default(), &signer, &[device])
            .unwrap();
    }
    let credential = log.credential().unwrap();
    eprintln!("{user}: a log of {} octets", credential.did_log().len());
    agent.use_did_webvh_credential(credential).await.unwrap();
    agent.publish_key_packages(key_packages).await.unwrap();
    agent
}

fn epoch_of(store: &Store, room: &str) -> Option<u64> {
    store.agent().try_lock().ok()?.epoch(room).ok()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement; run it with --ignored --nocapture"]
async fn a_commit_in_one_of_many_did_webvh_rooms() {
    let rooms_n = u32::try_from(ROOMS).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = did_webvh_agent(&server, ALICE, dir.path(), 0x11, 1).await;
    let _carol = did_webvh_agent(&server, CAROL, dir.path(), 0x22, rooms_n).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(rooms_n)
        .await
        .unwrap();
    let mut rooms = Vec::new();
    for n in 0..ROOMS {
        let room = alice
            .host_room(&HostOptions::named(format!("r{n}")))
            .await
            .unwrap();
        alice.invite(&room, BOB).await.unwrap();
        alice.invite(&room, CAROL).await.unwrap();
        rooms.push(room);
    }
    let mut watch = server.changes.watch(&bob);
    loop {
        bob.sync().await.unwrap();
        let joined = bob.agent().try_lock().is_ok_and(|agent| {
            rooms.iter().all(|room| {
                agent
                    .rooms()
                    .iter()
                    .any(|r| r.uri == *room && r.status == RoomStatus::Active)
            })
        });
        if joined {
            break;
        }
        watch.again("bob in every room").await;
    }

    let mut times = Vec::new();
    for sample in 0..SAMPLES {
        let room = &rooms[sample % ROOMS];
        let before = epoch_of(&bob, room).unwrap();
        alice.rekey(room).await.unwrap();
        let mut watch = server.changes.watch(&bob);
        loop {
            let start = Instant::now();
            bob.sync().await.unwrap();
            let took = start.elapsed();
            if epoch_of(&bob, room).is_some_and(|e| e > before) {
                times.push(took);
                break;
            }
            watch.again("the rekey").await;
        }
    }
    times.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    eprintln!(
        "{ROOMS} rooms, 3 leaves each (2 did_webvh, logs of {LOG_ENTRIES} entries): \
         the sync applying one Commit: min {:.1} ms, median {:.1} ms, max {:.1} ms",
        ms(times[0]),
        ms(times[times.len() / 2]),
        ms(times[times.len() - 1]),
    );
}
