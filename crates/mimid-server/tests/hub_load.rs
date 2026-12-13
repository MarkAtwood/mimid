//! The hub's load tool and its "survive contact" scenarios (bead
//! mimid-1wgh.6.85). Every test here is `#[ignore]`d: each takes seconds
//! to minutes and measures rather than asserts, apart from the checks
//! that name what surviving means (no panic, other rooms answered, the
//! outbox bounded, a flooding peer answered 429).
//!
//! An ignored test binary of this crate rather than a tool under `tools/`:
//! it drives the hub, its store, its fanout and the protocol router in
//! one process, with no TLS and no network between the load and the hub
//! but for the peers' fanout, and builds its rooms with the same helpers
//! the hub's other tests use (`common`), so it needs no second copy of
//! the room builders, and what it measures is the hub and its store and
//! not a client stack. The cost: TLS, provider authentication and the
//! live stream's framing are not measured.
//!
//! Run, release build, one test at a time:
//!
//! ```text
//! MIMID_LOAD_DIR=/data/tmp cargo test --release -p mimid-server \
//!     --test hub_load -- --ignored --nocapture --test-threads=1
//! MIMID_LOAD_DIR=/dev/shm  ... (the same on tmpfs: fsync is a no-op)
//! ```
//!
//! The store is opened with `Store::open`, `synchronous = FULL`, as the
//! `mimid` binary opens it. Knobs, all optional: `MIMID_LOAD_DIR` (where
//! the database goes; the system temporary directory by default),
//! `MIMID_LOAD_ROOMS`, `MIMID_LOAD_SENDERS` (per room),
//! `MIMID_LOAD_MESSAGES` (per room), `MIMID_LOAD_COMMITS` (per room),
//! `MIMID_LOAD_BIG` (members of the large room, 1024),
//! `MIMID_LOAD_FLOOD` and `MIMID_LOAD_FLOOD_SECS` (the flooding peer's
//! or local user's tasks and how long they flood),
//! `MIMID_LOAD_ACCOUNT_IN_FLIGHT` (the flooding local user's places; set
//! it very high to see the hub without the account's queue),
//! `MIMID_LOAD_BATCH` (0 sends the peer one message per request; batches
//! otherwise, bead mimid-1wgh.6.84).
//!
//! Each scenario prints one line per measurement: what ran, operations,
//! seconds, operations per second, and the latency of one request from
//! call to answer as p50, p95 and max in milliseconds.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/submit.rs"]
mod submit;

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/fanout.rs"]
mod common_fanout;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use common::*;
use mimi_mls::member::{ExternalSender, Member};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::{Identity, KeyPackageKind};
use mimi_protocol::component_id::FRANK_AAD;
use mimi_protocol::{
    FanoutEvent, FanoutMessage, SubmitMessageRequest, SubmitMessageResponse, SubmitResult,
    UpdateResult, franking_tag,
};
use mimid_server::admission::{Accounts, AdmissionLimits};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::http::router;
use mimid_server::hub::fanout::{BatchLimits, Batching, Fanout, FanoutHandle};
use mimid_server::hub::{Hub, HubError, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::store::{MIN_OUTBOX_MAX_BYTES, OutboxLimits, Store};
use tower::ServiceExt;

/// The peer whose users share the hub's rooms: alice is of the hub's
/// domain, bob of this one.
const PEER: &str = "b.example";
/// The large peer of the 1024-member room.
const BIG_PEER: &str = "w.example";

fn knob(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn load_dir() -> PathBuf {
    std::env::var_os("MIMID_LOAD_DIR").map_or_else(std::env::temp_dir, PathBuf::from)
}

/// `room_id` percent-encoded as one path segment (RFC 3986 §2.1).
fn encoded(room_id: &str) -> String {
    room_id.replace(':', "%3A").replace('/', "%2F")
}

fn peer_domain(name: &str) -> Domain {
    Domain::try_from(name.to_owned()).unwrap()
}

/// The process's resident set, in KiB, from `/proc/self/status`.
fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmRSS:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|kib| kib.parse().ok())
        })
        .unwrap_or(0)
}

/// Latencies of one kind of request, and the answers that were not a
/// success.
#[derive(Default)]
struct Stats {
    latencies: Vec<Duration>,
    accepted: u64,
    too_many: u64,
    other: u64,
}

impl Stats {
    fn merge(&mut self, other: Self) {
        self.latencies.extend(other.latencies);
        self.accepted += other.accepted;
        self.too_many += other.too_many;
        self.other += other.other;
    }

    fn percentile(sorted: &[Duration], p: usize) -> f64 {
        if sorted.is_empty() {
            return 0.0;
        }
        let at = (sorted.len() * p / 100).min(sorted.len() - 1);
        sorted[at].as_secs_f64() * 1000.0
    }

    /// Prints one line: `label`, counts, rate over `elapsed`, latency.
    fn report(&mut self, label: &str, elapsed: Duration) {
        self.latencies.sort();
        let ops = self.latencies.len();
        let secs = elapsed.as_secs_f64();
        let max = self
            .latencies
            .last()
            .map_or(0.0, |max| max.as_secs_f64() * 1000.0);
        println!(
            "LOAD {label:<44} ops {ops:>6} ok {:>6} 429 {:>5} other {:>4} | {secs:>7.2} s {:>8.1} ok/s | p50 {:>7.2} p95 {:>7.2} max {:>8.2} ms",
            self.accepted,
            self.too_many,
            self.other,
            self.accepted as f64 / secs,
            Self::percentile(&self.latencies, 50),
            Self::percentile(&self.latencies, 95),
            max,
        );
    }

    fn p95_ms(&mut self) -> f64 {
        self.latencies.sort();
        Self::percentile(&self.latencies, 95)
    }
}

/// One hub, its store on disk with `synchronous = FULL`, its follower as
/// the local delivery, its fanout running, and the protocol router.
struct Rig {
    _dir: tempfile::TempDir,
    store: Store,
    hub: Arc<Hub>,
    router: Router,
    follower: Arc<Follower>,
    peers: BTreeMap<Domain, BaseUrl>,
}

impl Rig {
    async fn start(peers: BTreeMap<Domain, BaseUrl>, outbox: Option<OutboxLimits>) -> Self {
        Self::start_with(peers, outbox, true).await
    }

    /// [`Rig::start`], with fanout running only if `fanout`: without it,
    /// every accepted message's rows stay queued until
    /// [`Rig::spawn_fanout`].
    async fn start_with(
        peers: BTreeMap<Domain, BaseUrl>,
        outbox: Option<OutboxLimits>,
        fanout: bool,
    ) -> Self {
        let dir = tempfile::tempdir_in(load_dir()).unwrap();
        let mut store = Store::open(&dir.path().join("hub.sqlite"), &domain())
            .await
            .unwrap();
        if let Some(limits) = outbox {
            store = store.with_outbox_limits(limits);
        }
        let clock = Arc::new(SystemClock);
        let follower = Arc::new(
            Follower::new(domain(), store.clone(), clock.clone())
                .with_peers(PeerClient::new(&domain(), peers.clone()).unwrap()),
        );
        let mut hub = Hub::open(store.clone(), domain(), clock)
            .await
            .unwrap()
            .with_peers(PeerClient::new(&domain(), peers.clone()).unwrap());
        if fanout {
            hub = hub.with_fanout(spawn_fanout(&store, &peers, &follower));
        }
        let hub = Arc::new(hub);
        let base = BaseUrl::try_from("https://a.example".to_owned()).unwrap();
        let router = router(directory(&base), Arc::clone(&hub), Arc::clone(&follower));
        Self {
            _dir: dir,
            store,
            hub,
            router,
            follower,
            peers,
        }
    }

    /// Starts fanout for a rig started without it.
    fn spawn_fanout(&self) -> FanoutHandle {
        spawn_fanout(&self.store, &self.peers, &self.follower)
    }

    /// Waits until no row for `domain` is queued, woken by each fanout
    /// pass; how long that took.
    async fn drained(&self, domain: &str) -> Duration {
        let start = Instant::now();
        let fanout = self.hub.fanout().unwrap();
        let passed = Arc::clone(fanout.passed());
        loop {
            let pass = passed.notified();
            tokio::pin!(pass);
            pass.as_mut().enable();
            if self.queued(domain).await.0 == 0 {
                return start.elapsed();
            }
            fanout.wake();
            pass.await;
        }
    }

    /// Rows and octets queued for `domain`.
    async fn queued(&self, domain: &str) -> (u64, u64) {
        self.store
            .outbox_depths()
            .await
            .unwrap()
            .iter()
            .filter(|depth| depth.domain == domain)
            .fold((0, 0), |(rows, bytes), depth| {
                (rows + depth.queued_rows, bytes + depth.queued_bytes)
            })
    }
}

/// The rig's fanout: its own domain to `follower`, the rest to `peers`,
/// in batches to every peer unless `MIMID_LOAD_BATCH` is 0, when only
/// the hub's own domain gets them (the `mimid` default for a peer not
/// named in `[fanout_batch]`).
fn spawn_fanout(
    store: &Store,
    peers: &BTreeMap<Domain, BaseUrl>,
    follower: &Arc<Follower>,
) -> FanoutHandle {
    let batching = if knob("MIMID_LOAD_BATCH", 1) == 0 {
        Batching::default()
    } else {
        Batching {
            limits: BatchLimits::default(),
            peers: peers.keys().cloned().collect(),
        }
    };
    Fanout::new(
        store.clone(),
        domain(),
        PeerClient::new(&domain(), peers.clone()).unwrap(),
        Arc::clone(follower),
        Arc::new(SystemClock),
    )
    .with_batching(batching)
    .spawn()
}

/// A healthy peer: answers every `/notify` 201 at once.
async fn healthy_peer(name: &str) -> (common_fanout::Follower, BTreeMap<Domain, BaseUrl>) {
    let peer = common_fanout::Follower::start(&[]).await;
    let peers = BTreeMap::from([(peer_domain(name), peer.base.clone())]);
    (peer, peers)
}

/// A room and the Members that send in it: alice (of the hub's domain)
/// always, bob (of [`PEER`]) in the rooms [`load_rooms`] makes.
struct LoadRoom {
    room_id: String,
    alice: Identity,
    alice_group: Member,
    bob: Option<(Identity, Member)>,
}

async fn load_rooms(hub: &Hub, count: usize, prefix: &str) -> Vec<LoadRoom> {
    let mut rooms = Vec::with_capacity(count);
    for index in 0..count {
        let room_id = format!("mimi://a.example/r/{prefix}{index}");
        let group_id = format!("{prefix}-{index}").into_bytes();
        let room = update::member_room(hub, &room_id, &group_id).await;
        rooms.push(LoadRoom {
            room_id,
            alice: room.alice,
            alice_group: room.alice_group,
            bob: Some((room.bob, room.bob_group)),
        });
    }
    rooms
}

/// `count` SubmitMessageRequests in `room`, franked, by alice or by bob.
fn messages(room: &mut LoadRoom, count: usize, by_bob: bool) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            let data = format!("load message {index} in {}", room.room_id);
            let tag = franking_tag(&[7; 16], data.as_bytes());
            let (identity, group, uri) = if by_bob {
                let (identity, group) = room.bob.as_mut().unwrap();
                (&*identity, group, BOB)
            } else {
                (&room.alice, &mut room.alice_group, ALICE)
            };
            let message = group
                .send(identity, data.as_bytes(), &[(FRANK_AAD, tag.to_vec())])
                .unwrap();
            submit::submit_request(&message, uri)
        })
        .collect()
}

/// `count` UpdateRequests of alice's, each an empty Commit of the epoch
/// the one before it leads to.
fn commits(room: &mut LoadRoom, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|_| {
            let bundle = room
                .alice_group
                .commit(&room.alice, &[], &[], &[], no_components)
                .unwrap();
            room.alice_group.merge_pending_commit(&room.alice).unwrap();
            let tree = room.alice_group.ratchet_tree().unwrap();
            update::commit_request(&bundle.commit, None, &bundle.group_info, &tree)
        })
        .collect()
}

/// `count` `/notify` bodies for a room of the peer's, each one
/// application FanoutMessage with a message of bob's.
fn notifies(room: &mut LoadRoom, count: usize) -> Vec<Vec<u8>> {
    let start = 1_700_000_000_000;
    messages(room, count, true)
        .into_iter()
        .zip(start..)
        .map(|(request, timestamp)| {
            let request = SubmitMessageRequest::tls_deserialize_exact(&request[..]).unwrap();
            FanoutMessage {
                timestamp,
                event: FanoutEvent::Application {
                    message: request.app_message,
                    frank: None,
                },
            }
            .tls_serialize_detached()
            .unwrap()
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Kind {
    Submit,
    Update,
    Notify,
}

fn tally(stats: &mut Stats, kind: Kind, body: &[u8]) {
    let accepted = match kind {
        Kind::Submit => matches!(
            SubmitMessageResponse::tls_deserialize_exact(body).map(|response| response.result),
            Ok(SubmitResult::Accepted { .. })
        ),
        Kind::Update => matches!(update::response(body).0, UpdateResult::Success { .. }),
        Kind::Notify => true,
    };
    if accepted {
        stats.accepted += 1;
    } else {
        stats.other += 1;
    }
}

/// Whether a hub error is the hub's own "busy, ask again later".
fn busy(error: &HubError) -> bool {
    error.to_string().contains("busy")
}

/// A local user's account, as the live stream admits its requests
/// (`Accounts`; bead mimid-1wgh.6.95).
#[derive(Clone)]
struct LocalAccount {
    accounts: Arc<Accounts>,
    account_id: String,
}

/// Sends `requests` in order through the in-process path a local user's
/// requests take (the follower's relay calls the hub directly), until
/// they run out or `stop` is set.
async fn send_local(
    hub: Arc<Hub>,
    room_id: String,
    requests: Vec<Vec<u8>>,
    kind: Kind,
    stop: Option<Arc<AtomicBool>>,
) -> Stats {
    send_local_as(hub, room_id, requests, kind, stop, None).await
}

/// [`send_local`], each request first through `account`'s queue, as the
/// live stream admits it, when one is given. A request the queue refuses
/// is not sent again: the next one goes at once, as from a client that
/// ignores `retryAfter`.
async fn send_local_as(
    hub: Arc<Hub>,
    room_id: String,
    requests: Vec<Vec<u8>>,
    kind: Kind,
    stop: Option<Arc<AtomicBool>>,
    account: Option<LocalAccount>,
) -> Stats {
    let mut stats = Stats::default();
    for request in requests {
        if stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::Relaxed))
        {
            break;
        }
        let start = Instant::now();
        let place = match &account {
            Some(account) => match account
                .accounts
                .enter(&account.account_id, std::str::from_utf8(ALICE).unwrap())
                .await
            {
                Ok(place) => Some(place),
                Err(_) => {
                    stats.latencies.push(start.elapsed());
                    stats.too_many += 1;
                    continue;
                }
            },
            None => None,
        };
        let answer = match kind {
            Kind::Submit => hub.submit_message(&room_id, &domain(), &request).await,
            Kind::Update | Kind::Notify => hub.update(&room_id, &domain(), &request).await,
        };
        drop(place);
        stats.latencies.push(start.elapsed());
        match answer {
            Ok(body) => tally(&mut stats, kind, &body),
            Err(error) if busy(&error) => stats.too_many += 1,
            Err(error) => {
                eprintln!("local {room_id}: {error}");
                stats.other += 1;
            }
        }
    }
    stats
}

/// Sends `requests` in order to `path` through the protocol router, from
/// the peer `from`, until they run out or `stop` is set.
async fn send_peer(
    router: Router,
    path: String,
    from: &'static str,
    requests: Vec<Vec<u8>>,
    kind: Kind,
    stop: Option<Arc<AtomicBool>>,
) -> Stats {
    let mut stats = Stats::default();
    for request in requests {
        if stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::Relaxed))
        {
            break;
        }
        let start = Instant::now();
        let response = router
            .clone()
            .oneshot(
                Request::post(&path)
                    .header(header::FROM, format!("mimi@{from}"))
                    .body(Body::from(request))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let retry_after = response.headers().contains_key(header::RETRY_AFTER);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        stats.latencies.push(start.elapsed());
        match status {
            StatusCode::OK => tally(&mut stats, kind, &body),
            StatusCode::CREATED => stats.accepted += 1,
            StatusCode::TOO_MANY_REQUESTS => {
                assert!(retry_after, "a 429 carries Retry-After");
                stats.too_many += 1;
            }
            _ => {
                if stats.other == 0 {
                    eprintln!(
                        "{path} from {from}: {status} {}",
                        String::from_utf8_lossy(&body)
                    );
                }
                stats.other += 1;
            }
        }
    }
    stats
}

/// Splits `requests` round robin into `parts` lists.
fn split(requests: Vec<Vec<u8>>, parts: usize) -> Vec<Vec<Vec<u8>>> {
    let parts = parts.max(1);
    let mut lists = vec![Vec::new(); parts];
    for (index, request) in requests.into_iter().enumerate() {
        lists[index % parts].push(request);
    }
    lists
}

async fn join_all(tasks: Vec<tokio::task::JoinHandle<Stats>>) -> Stats {
    let mut stats = Stats::default();
    for task in tasks {
        stats.merge(task.await.expect("a sender panicked"));
    }
    stats
}

fn header_line(scenario: &str) {
    println!(
        "LOAD == {scenario} on {} (rooms {}, senders {}, messages {}, commits {})",
        load_dir().display(),
        knob("MIMID_LOAD_ROOMS", 16),
        knob("MIMID_LOAD_SENDERS", 4),
        knob("MIMID_LOAD_MESSAGES", 200),
        knob("MIMID_LOAD_COMMITS", 20),
    );
}

/// Starts one task per entry of `work` sending its requests in order,
/// through the local path or, with `peer`, through the router from that
/// peer.
fn spawn_senders(
    rig: &Rig,
    work: Vec<(String, Vec<Vec<u8>>)>,
    kind: Kind,
    peer: Option<&'static str>,
    stop: Option<&Arc<AtomicBool>>,
) -> Vec<tokio::task::JoinHandle<Stats>> {
    work.into_iter()
        .map(|(target, list)| match peer {
            None => tokio::spawn(send_local(
                Arc::clone(&rig.hub),
                target,
                list,
                kind,
                stop.cloned(),
            )),
            Some(from) => tokio::spawn(send_peer(
                rig.router.clone(),
                target,
                from,
                list,
                kind,
                stop.cloned(),
            )),
        })
        .collect()
}

/// Quiet rooms: one local sender each, one message at a time.
const QUIET_ROOMS: usize = 8;
const QUIET_MESSAGES: usize = 50;

fn quiet_work(rooms: &mut [LoadRoom]) -> Vec<(String, Vec<Vec<u8>>)> {
    rooms
        .iter_mut()
        .map(|room| (room.room_id.clone(), messages(room, QUIET_MESSAGES, false)))
        .collect()
}

/// The quiet rooms' traffic, timed and reported as `label`.
async fn quiet_round(rig: &Rig, rooms: &mut [LoadRoom], label: &str) -> Stats {
    let work = quiet_work(rooms);
    let start = Instant::now();
    let mut stats = join_all(spawn_senders(rig, work, Kind::Submit, None, None)).await;
    stats.report(label, start.elapsed());
    assert_eq!(
        stats.accepted,
        (QUIET_ROOMS * QUIET_MESSAGES) as u64,
        "every quiet message is accepted"
    );
    stats
}

/// Baseline: rooms × senders, submitMessage by local users, as fast as
/// the hub answers; then how long fanout takes to drain.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load tool: run by hand, see the module documentation"]
async fn load_messages() {
    header_line("load_messages");
    let (_peer, peers) = healthy_peer(PEER).await;
    let rig = Rig::start(peers, None).await;
    let mut rooms = load_rooms(&rig.hub, knob("MIMID_LOAD_ROOMS", 16), "m").await;
    let per_room = knob("MIMID_LOAD_MESSAGES", 200);
    let senders = knob("MIMID_LOAD_SENDERS", 4);
    let mut work = Vec::new();
    for room in &mut rooms {
        for list in split(messages(room, per_room, false), senders) {
            work.push((room.room_id.clone(), list));
        }
    }
    let start = Instant::now();
    let mut stats = join_all(spawn_senders(&rig, work, Kind::Submit, None, None)).await;
    stats.report("submitMessage accepted (local users)", start.elapsed());
    let own = rig.drained(DOMAIN).await;
    let peer = rig.drained(PEER).await;
    println!(
        "LOAD fanout drained after the last accept: own {:.2} s, then peer {:.2} s; {:.2} s in all",
        own.as_secs_f64(),
        peer.as_secs_f64(),
        start.elapsed().as_secs_f64()
    );
    assert_eq!(stats.other, 0);
}

/// Catching up: a backlog of rooms × messages (3200 by default) queued
/// for a healthy peer while fanout is stopped, then fanout started; how
/// long the backlog takes to reach the peer, and in how many requests
/// (bead mimid-1wgh.6.84).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load tool: run by hand, see the module documentation"]
async fn drain_backlog() {
    header_line("drain_backlog");
    let (peer, peers) = healthy_peer(PEER).await;
    let rig = Rig::start_with(peers, None, false).await;
    let mut rooms = load_rooms(&rig.hub, knob("MIMID_LOAD_ROOMS", 16), "b").await;
    let per_room = knob("MIMID_LOAD_MESSAGES", 200);
    let work: Vec<_> = rooms
        .iter_mut()
        .map(|room| (room.room_id.clone(), messages(room, per_room, false)))
        .collect();
    let stats = join_all(spawn_senders(&rig, work, Kind::Submit, None, None)).await;
    assert_eq!(stats.other, 0);
    let (rows, bytes) = rig.queued(PEER).await;
    let fanout = rig.spawn_fanout();
    let start = Instant::now();
    let passed = Arc::clone(fanout.passed());
    loop {
        let pass = passed.notified();
        tokio::pin!(pass);
        pass.as_mut().enable();
        if rig.queued(PEER).await.0 == 0 {
            break;
        }
        pass.await;
    }
    let elapsed = start.elapsed();
    println!(
        "LOAD backlog of {rows} rows ({bytes} octets) reached the peer in {:.2} s, {:.0} rows/s, in {} requests",
        elapsed.as_secs_f64(),
        rows as f64 / elapsed.as_secs_f64(),
        peer.received().len()
    );
    fanout.stop().await;
}

/// Baseline: rooms each with one committer sending empty Commits in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load tool: run by hand, see the module documentation"]
async fn load_commits() {
    header_line("load_commits");
    let (_peer, peers) = healthy_peer(PEER).await;
    let rig = Rig::start(peers, None).await;
    let mut rooms = load_rooms(&rig.hub, knob("MIMID_LOAD_ROOMS", 16), "c").await;
    let count = knob("MIMID_LOAD_COMMITS", 20);
    let work: Vec<_> = rooms
        .iter_mut()
        .map(|room| (room.room_id.clone(), commits(room, count)))
        .collect();
    let start = Instant::now();
    let mut stats = join_all(spawn_senders(&rig, work, Kind::Update, None, None)).await;
    stats.report("Commits accepted (one committer a room)", start.elapsed());
    assert_eq!(stats.other, 0);
}

/// Survive contact: one room of the hub's own users as busy as 32
/// senders make it while quiet rooms send one message at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load tool: run by hand, see the module documentation"]
async fn survive_busy_room() {
    header_line("survive_busy_room");
    let (_peer, peers) = healthy_peer(PEER).await;
    let rig = Rig::start(peers, None).await;
    let mut quiet = load_rooms(&rig.hub, QUIET_ROOMS, "q").await;
    let mut busy_room = load_rooms(&rig.hub, 1, "busy").await;
    let mut alone = quiet_round(&rig, &mut quiet, "quiet rooms, alone").await;

    let senders = 32;
    let busy_id = busy_room[0].room_id.clone();
    let work = split(messages(&mut busy_room[0], senders * 300, false), senders)
        .into_iter()
        .map(|list| (busy_id.clone(), list))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    let busy_tasks = spawn_senders(&rig, work, Kind::Submit, None, Some(&stop));
    let mut with_busy = quiet_round(&rig, &mut quiet, "quiet rooms, one room busy").await;
    stop.store(true, Ordering::Relaxed);
    let mut busy = join_all(busy_tasks).await;
    busy.report("the busy room (32 local senders)", start.elapsed());
    println!(
        "LOAD quiet p95 alone {:.2} ms, with a busy room {:.2} ms; rss {} MiB",
        alone.p95_ms(),
        with_busy.p95_ms(),
        rss_kib() / 1024
    );
}

/// Survive contact: a peer floods submitMessage into one room and
/// `/notify` for a room of its own as fast as it can, while the hub's
/// quiet rooms send one message at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load tool: run by hand, see the module documentation"]
async fn survive_flooding_peer() {
    header_line("survive_flooding_peer");
    let (_peer, peers) = healthy_peer(PEER).await;
    let rig = Rig::start(peers, None).await;
    let mut quiet = load_rooms(&rig.hub, QUIET_ROOMS, "q").await;
    let mut flood_room = load_rooms(&rig.hub, 1, "flood").await;
    let mut alone = quiet_round(&rig, &mut quiet, "quiet rooms, alone").await;

    // Sustained: thousands of requests always in flight from the one
    // peer, each sent again as soon as it is answered, for as long as the
    // quiet rooms are measured.
    let submitters = knob("MIMID_LOAD_FLOOD", 2048);
    let notifiers = submitters / 8;
    let seconds = knob("MIMID_LOAD_FLOOD_SECS", 10);
    let submit_path = format!("/v1/submitMessage/{}", encoded(&flood_room[0].room_id));
    let notify_path = format!("/v1/notify/{}", encoded("mimi://b.example/r/flood"));
    let submits = split(
        messages(&mut flood_room[0], submitters * 40, true),
        submitters,
    )
    .into_iter()
    .map(|list| (submit_path.clone(), list))
    .collect();
    let notify_bodies = split(notifies(&mut flood_room[0], notifiers * 80), notifiers)
        .into_iter()
        .map(|list| (notify_path.clone(), list))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    let submit_tasks = spawn_senders(&rig, submits, Kind::Submit, Some(PEER), Some(&stop));
    let notify_tasks = spawn_senders(&rig, notify_bodies, Kind::Notify, Some(PEER), Some(&stop));
    let mut with_flood = Stats::default();
    let mut rounds = 0;
    while start.elapsed() < Duration::from_secs(seconds as u64) {
        with_flood.merge(quiet_round(&rig, &mut quiet, "quiet rooms, a peer flooding").await);
        rounds += 1;
    }
    let quiet_elapsed = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    let mut submits = join_all(submit_tasks).await;
    let mut notifies = join_all(notify_tasks).await;
    with_flood.report(
        &format!("quiet rooms, {rounds} rounds under the flood"),
        quiet_elapsed,
    );
    submits.report(
        &format!("flooding submitMessage ({submitters} tasks)"),
        start.elapsed(),
    );
    notifies.report(
        &format!("flooding /notify ({notifiers} tasks)"),
        start.elapsed(),
    );
    println!(
        "LOAD quiet p95 alone {:.2} ms, with a flooding peer {:.2} ms; rss {} MiB",
        alone.p95_ms(),
        with_flood.p95_ms(),
        rss_kib() / 1024
    );
}

/// Survive contact: the peer every room's bob belongs to stops answering
/// (takes the connection, never responds). Local users keep sending;
/// the outbox for the peer must stay at its cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load tool: run by hand, see the module documentation"]
async fn survive_dead_peer() {
    header_line("survive_dead_peer");
    let peer = common_fanout::Follower::start_held(&[]).await;
    let peers = BTreeMap::from([(peer_domain(PEER), peer.base.clone())]);
    let max_rows = 2_000;
    let limits = OutboxLimits {
        max_rows,
        max_bytes: MIN_OUTBOX_MAX_BYTES,
        ..OutboxLimits::default()
    };
    let rig = Rig::start(peers, Some(limits)).await;
    let mut rooms = load_rooms(&rig.hub, knob("MIMID_LOAD_ROOMS", 16), "d").await;
    let per_room = knob("MIMID_LOAD_MESSAGES", 200);
    let senders = knob("MIMID_LOAD_SENDERS", 4);
    let rss_before = rss_kib();
    let mut work = Vec::new();
    for room in &mut rooms {
        for list in split(messages(room, per_room, false), senders) {
            work.push((room.room_id.clone(), list));
        }
    }
    let start = Instant::now();
    let mut stats = join_all(spawn_senders(&rig, work, Kind::Submit, None, None)).await;
    stats.report("submitMessage, the peer not answering", start.elapsed());
    let own = rig.drained(DOMAIN).await;
    let (rows, bytes) = rig.queued(PEER).await;
    println!(
        "LOAD own fanout drained {:.2} s after; queued for the dead peer {rows} rows {bytes} octets (cap {max_rows}); rss {} -> {} MiB",
        own.as_secs_f64(),
        rss_before / 1024,
        rss_kib() / 1024
    );
    assert_eq!(stats.other, 0);
    assert!(rows <= max_rows, "the outbox stays at its cap");
}

/// The large peer's users of the 1024-member room, alice first: a
/// mimi-mls group with every one of them added in one Commit, at epoch 1.
/// Returns the room's sender (alice) with the GroupInfo and tree.
fn large_group(hub: &Hub, size: usize) -> (LoadRoom, Vec<u8>, Vec<u8>) {
    let users: Vec<Vec<u8>> = std::iter::once(ALICE.to_vec())
        .chain((1..size).map(|index| format!("mimi://{BIG_PEER}/u/w{index:05}").into_bytes()))
        .collect();
    let user_refs: Vec<&[u8]> = users.iter().map(Vec::as_slice).collect();
    let alice = Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let key_packages: Vec<Vec<u8>> = users[1..]
        .iter()
        .map(|user| {
            Identity::generate(user, mimi_mls::Store::open_in_memory().unwrap())
                .unwrap()
                .key_package(KeyPackageKind::OneTime)
                .unwrap()
        })
        .collect();
    let senders = [ExternalSender {
        signature_key: hub.signature_public_key().to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let components = update::components(hub, &update::members_list(&user_refs));
    let mut group = Member::create(&alice, b"big", &senders, &components).unwrap();
    let adds: Vec<&[u8]> = key_packages.iter().map(Vec::as_slice).collect();
    let bundle = group
        .commit(&alice, &adds, &[], &[], no_components)
        .unwrap();
    group.merge_pending_commit(&alice).unwrap();
    let tree = group.ratchet_tree().unwrap();
    let room = LoadRoom {
        room_id: "mimi://a.example/r/big".to_owned(),
        alice,
        alice_group: group,
        bob: None,
    };
    (room, bundle.group_info, tree)
}

/// Survive contact: a 1024-member room of a large peer's users hosted
/// here, busy with messages and Commits, and the same peer's own busy
/// room notifying this provider, while quiet rooms send one message at a
/// time.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load tool: run by hand, see the module documentation"]
async fn survive_large_room() {
    header_line("survive_large_room");
    let (_peer, mut peers) = healthy_peer(PEER).await;
    let (_big_peer, big_peers) = healthy_peer(BIG_PEER).await;
    peers.extend(big_peers);
    let rig = Rig::start(peers, None).await;
    let mut quiet = load_rooms(&rig.hub, QUIET_ROOMS, "q").await;

    let size = knob("MIMID_LOAD_BIG", 1024);
    let build = Instant::now();
    let (mut big, group_info, tree) = large_group(&rig.hub, size);
    println!(
        "LOAD built a {size}-member group in {:.2} s; tree {} octets",
        build.elapsed().as_secs_f64(),
        tree.len()
    );
    let create = Instant::now();
    rig.hub
        .create_room(&big.room_id, ALICE, &group_info, &tree)
        .await
        .unwrap();
    println!(
        "LOAD the hub took the {size}-member room in {:.2} ms",
        create.elapsed().as_secs_f64() * 1000.0
    );
    let mut alone = quiet_round(&rig, &mut quiet, "quiet rooms, alone").await;

    // The large peer's own room, which this provider's users are in,
    // notifies this provider all the while.
    let mut theirs = load_rooms(&rig.hub, 1, "theirs").await;
    let their_path = format!("/v1/notify/{}", encoded("mimi://w.example/r/big"));
    let their_notifies = split(notifies(&mut theirs[0], 8 * 400), 8)
        .into_iter()
        .map(|list| (their_path.clone(), list))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    let notify_tasks = spawn_senders(
        &rig,
        their_notifies,
        Kind::Notify,
        Some(BIG_PEER),
        Some(&stop),
    );

    // First messages, 8 senders, then Commits, one committer: alice's
    // messages are all of the room's first epoch, and would be answered
    // epochTooOld once a Commit closed it.
    let big_messages = split(messages(&mut big, 8 * 200, false), 8)
        .into_iter()
        .map(|list| (big.room_id.clone(), list))
        .collect();
    let messages_stop = Arc::new(AtomicBool::new(false));
    let phase = Instant::now();
    let message_tasks = spawn_senders(&rig, big_messages, Kind::Submit, None, Some(&messages_stop));
    let mut with_messages = quiet_round(&rig, &mut quiet, "quiet rooms, large room messages").await;
    messages_stop.store(true, Ordering::Relaxed);
    let mut big_messages = join_all(message_tasks).await;
    big_messages.report("large room submitMessage (8 senders)", phase.elapsed());

    let big_commits = vec![(
        big.room_id.clone(),
        commits(&mut big, knob("MIMID_LOAD_COMMITS", 20)),
    )];
    let phase = Instant::now();
    let commit_tasks = spawn_senders(&rig, big_commits, Kind::Update, None, None);
    let mut with_commits = quiet_round(&rig, &mut quiet, "quiet rooms, large room Commits").await;
    let mut big_commits = join_all(commit_tasks).await;
    big_commits.report("large room Commits (one committer)", phase.elapsed());
    stop.store(true, Ordering::Relaxed);
    let mut their_notifies = join_all(notify_tasks).await;
    their_notifies.report("large peer's /notify (8 tasks)", start.elapsed());
    println!(
        "LOAD quiet p95 alone {:.2} ms, with large room messages {:.2} ms, with its Commits {:.2} ms; rss {} MiB",
        alone.p95_ms(),
        with_messages.p95_ms(),
        with_commits.p95_ms(),
        rss_kib() / 1024
    );
    assert_eq!(
        big_messages.other, 0,
        "every message of the large room is accepted"
    );
    assert_eq!(
        big_commits.other, 0,
        "every Commit of the large room is accepted"
    );
}

/// Survive contact, the other half of delay-based admission (decision
/// mimid-1wgh.361): a short burst, however large, is queued and taken,
/// not refused. A peer sends 2048 messages into one room at once, 256
/// requests in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load tool: run by hand, see the module documentation"]
async fn survive_burst() {
    header_line("survive_burst");
    let (_peer, peers) = healthy_peer(PEER).await;
    let rig = Rig::start(peers, None).await;
    let mut burst_room = load_rooms(&rig.hub, 1, "burst").await;
    let tasks = 256;
    let path = format!("/v1/submitMessage/{}", encoded(&burst_room[0].room_id));
    let work = split(messages(&mut burst_room[0], tasks * 8, true), tasks)
        .into_iter()
        .map(|list| (path.clone(), list))
        .collect();
    let start = Instant::now();
    let mut burst = join_all(spawn_senders(&rig, work, Kind::Submit, Some(PEER), None)).await;
    burst.report("a peer's burst of 2048 into one room", start.elapsed());
    assert_eq!(burst.too_many, 0, "a burst is queued, not refused");
    assert_eq!(burst.accepted, (tasks * 8) as u64);
}

/// Survive contact, bead mimid-1wgh.6.95: one local account (a runaway
/// bot, a stolen token) in 16 rooms floods them as fast as the hub
/// answers, sending its next message at once whatever it was told, while
/// the quiet rooms, each another local account, send one message at a
/// time. Every request passes its account's queue as on the live stream.
/// `MIMID_LOAD_ACCOUNT_IN_FLIGHT` sets the flooder's places (8, the
/// default; very high for the hub without the account's queue).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "load tool: run by hand, see the module documentation"]
async fn survive_flooding_local_user() {
    header_line("survive_flooding_local_user");
    let (_peer, peers) = healthy_peer(PEER).await;
    let rig = Rig::start(peers, None).await;
    let accounts = Arc::new(Accounts::new(AdmissionLimits {
        account_in_flight: knob(
            "MIMID_LOAD_ACCOUNT_IN_FLIGHT",
            mimid_server::admission::DEFAULT_ACCOUNT_IN_FLIGHT,
        ),
        // The flooder's tasks all wait; the ceiling is not what is
        // measured.
        account_waiting: Some(1 << 20),
        ..AdmissionLimits::default()
    }));
    let mut quiet = load_rooms(&rig.hub, QUIET_ROOMS, "q").await;
    let mut flood_rooms = load_rooms(&rig.hub, 16, "lf").await;

    let quiet_accounts: Vec<LocalAccount> = (0..QUIET_ROOMS)
        .map(|index| LocalAccount {
            accounts: Arc::clone(&accounts),
            account_id: format!("quiet-{index}"),
        })
        .collect();
    let quiet_round = |quiet: &mut Vec<LoadRoom>| {
        let tasks: Vec<_> = quiet_work(quiet)
            .into_iter()
            .zip(&quiet_accounts)
            .map(|((room_id, list), account)| {
                tokio::spawn(send_local_as(
                    Arc::clone(&rig.hub),
                    room_id,
                    list,
                    Kind::Submit,
                    None,
                    Some(account.clone()),
                ))
            })
            .collect();
        join_all(tasks)
    };
    let start = Instant::now();
    let mut alone = quiet_round(&mut quiet).await;
    alone.report("quiet rooms, alone", start.elapsed());
    assert_eq!(alone.accepted, (QUIET_ROOMS * QUIET_MESSAGES) as u64);

    let tasks_per_room = knob("MIMID_LOAD_FLOOD", 256) / flood_rooms.len();
    let seconds = knob("MIMID_LOAD_FLOOD_SECS", 10);
    let flooder = LocalAccount {
        accounts: Arc::clone(&accounts),
        account_id: "flooder".to_owned(),
    };
    let stop = Arc::new(AtomicBool::new(false));
    let mut flood_tasks = Vec::new();
    for room in &mut flood_rooms {
        for list in split(messages(room, tasks_per_room * 200, false), tasks_per_room) {
            flood_tasks.push(tokio::spawn(send_local_as(
                Arc::clone(&rig.hub),
                room.room_id.clone(),
                list,
                Kind::Submit,
                Some(Arc::clone(&stop)),
                Some(flooder.clone()),
            )));
        }
    }
    let flood_count = flood_tasks.len();
    let start = Instant::now();
    let mut with_flood = Stats::default();
    let mut rounds = 0;
    while start.elapsed() < Duration::from_secs(seconds as u64) {
        let round = quiet_round(&mut quiet).await;
        assert_eq!(
            round.accepted,
            (QUIET_ROOMS * QUIET_MESSAGES) as u64,
            "every quiet message is accepted"
        );
        with_flood.merge(round);
        rounds += 1;
    }
    let quiet_elapsed = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    let mut flood = join_all(flood_tasks).await;
    with_flood.report(
        &format!("quiet rooms, {rounds} rounds, a user flooding"),
        quiet_elapsed,
    );
    flood.report(
        &format!("flooding user ({flood_count} tasks, 16 rooms)"),
        start.elapsed(),
    );
    println!(
        "LOAD quiet p95 alone {:.2} ms, with a flooding local user {:.2} ms; rss {} MiB",
        alone.p95_ms(),
        with_flood.p95_ms(),
        rss_kib() / 1024
    );
}
