//! How long a user's send waits for the agent behind the work that holds
//! it (beads mimid-1wgh.177.1.14, mimid-1wgh.177.1.40.1): a measurement,
//! not a check, so it is `#[ignore]`d and prints its numbers. Run it with
//!
//! ```text
//! cargo test -p mimid-agent-store --all-features --test lock_latency -- --ignored --nocapture
//! ```
//!
//! bob is a store over his agent, with its database and a blob store;
//! alice a plain agent in a room with him. bob's agent reaches the server
//! through a proxy that models a link: each chunk the server sends is
//! held for the link's latency, and with a bandwidth set, chunks in either
//! direction leave no faster than that many bytes a second. So the share
//! of the work that waits on the network shows against the share that is
//! decryption and SQLite.
//!
//! For each link, each case starts some work of bob's that takes his
//! agent, waits until it is seen holding the agent, and then times a send
//! of bob's ([`Store::send_message`], text only), [`SAMPLES`] times. Each
//! row gives min, median and max in milliseconds of two things:
//!
//! - **work**: the whole of the work, from its start to its end, whether
//!   it held the agent throughout or only for parts of it;
//! - **send**: the send, started at the first moment the work was seen
//!   holding the agent. Since bead mimid-1wgh.177.1.40 a sync and a
//!   top-up let go of the agent while they wait on the provider for
//!   anything that changes no MLS state, so a send waits only for the
//!   part of the work that holds the agent when it starts, plus its own
//!   round trip; before, it waited for the whole of the work.
//! - **missed**: tries at a sample whose work ended before it was seen
//!   holding the agent; such a try is made again, at most
//!   [`CATCH_TRIES`] times.
//!
//! The cases:
//!
//! - **send alone**: nothing in its way; the send's own cost on the link.
//! - **behind an idle sync**: nothing new arrived. The sync lists nothing
//!   (no notice is set), so it holds the agent only to read an empty
//!   delivery.
//! - **behind a KeyPackage top-up** ([`Store::top_up_key_packages`]) with
//!   [`MISSING_KEY_PACKAGES`] missing from its target. The top-up takes
//!   the agent only to mint each KeyPackage and record its publication
//!   (and the case itself only to read the count before and after); the
//!   publishes go without it, so the send waits for one of those brief
//!   holds.
//! - **behind a sync of [`PENDING`] text messages**: the decryption and
//!   the SQLite writes of the round, all under the agent, as before.
//! - **behind a sync that receives one message with an attachment of
//!   [`ATTACHMENT_LEN`] octets**: the send waits for the round's first
//!   phase; the `FetchAsset` between the phases runs without the agent,
//!   over the stream's connection for attachments (decision
//!   mimid-1wgh.184).
//! - **behind a sync that retries one attachment of [`ATTACHMENT_LEN`]
//!   octets**: an entry put straight into the store's pending list, due at
//!   once, for a blob put straight into the server's store, which is what
//!   a failed first fetch would have left. The send waits for the sync's
//!   rounds; the retry's `FetchAsset` after them runs without the agent.
//!
//! The numbers from before bead mimid-1wgh.177.1.40 are in the notes of
//! mimid-1wgh.177.1.40.1; those from after it, beside them, in the notes
//! of mimid-1wgh.177.1.40 and the close reason of mimid-1wgh.177.1.40.10.
//! Those historical tables were measured through a bare `axum::serve`
//! listener, which did not set `TCP_NODELAY`. They include the
//! Nagle/delayed-ACK mode (about 40 ms on Linux, scheduling-dependent)
//! and are kept exactly as recorded; the values are not a baseline for
//! this harness's production accept path (bead mimid-5yke). The server
//! here is `mimid_server::net::serve`, as in production.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mimid_agent_core::{Agent, AgentConfig, HostOptions, OutgoingAttachment};
use mimid_agent_store::action::SendOptions;
use mimid_agent_store::blobs::BlobStore;
use mimid_agent_store::record::Key;
use mimid_agent_store::retry::PendingAttachment;
use mimid_agent_store::{InvitePolicy, Store};
use mimid_server::budget::ConnectionBudget;
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::connections::{ConnectionHandle, Connections};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::store::{BlobQuota, ConsentMode};
use mimid_server::stream::{self, StreamOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";

/// Samples per case.
const SAMPLES: usize = 5;

/// The attachment received or retried: 4 MiB.
const ATTACHMENT_LEN: usize = 4 * 1024 * 1024;

/// Text messages waiting for the sync of that case.
const PENDING: usize = 20;

/// KeyPackages the top-up is short of its target.
const MISSING_KEY_PACKAGES: u32 = 4;

/// The most tries at catching the work while it holds the agent.
const CATCH_TRIES: usize = 50;

/// A request whose answer identifies the accept loop that served it.
/// `mimid_server::net::serve` adds `ConnectionHandle` to every request;
/// a bare `axum::serve` does not.
const ACCEPT_PROBE: &str = "/__lock-latency/accept-path";

/// The answer to [`ACCEPT_PROBE`]: 204 through `mimid_server::net::serve`,
/// 500 through a bare listener.
async fn accept_probe(request: axum::extract::Request) -> axum::http::StatusCode {
    if request.extensions().get::<ConnectionHandle>().is_some() {
        axum::http::StatusCode::NO_CONTENT
    } else {
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    }
}

/// Accepts one real connection on `listener` through production's accept
/// helper and requires Nagle's algorithm off on it. The same listener is
/// then handed to `mimid_server::net::serve`. The [`ACCEPT_PROBE`] request
/// checks that the server really uses that accept path.
async fn assert_nodelay_on_accepted(listener: &TcpListener) {
    let addr = listener.local_addr().unwrap();
    let ((stream, _), client) = tokio::time::timeout(Duration::from_secs(10), async {
        let accepted = mimid_server::net::accept(listener);
        let connected = TcpStream::connect(addr);
        tokio::join!(accepted, connected)
    })
    .await
    .expect("the loopback nodelay probe connects");
    let _client = client.unwrap();
    assert!(
        stream.nodelay().unwrap(),
        "accepted socket does not have TCP_NODELAY"
    );
}

/// What the proxy between bob's agent and the server models.
#[derive(Clone, Copy)]
struct Link {
    /// Added to everything the server sends.
    latency: Duration,
    /// Octets a second in each direction; `None` for no limit.
    bandwidth: Option<u64>,
}

impl Link {
    fn describe(self) -> String {
        let bandwidth = self.bandwidth.map_or_else(
            || "unlimited".to_owned(),
            |b| {
                #[allow(clippy::cast_precision_loss)]
                let mbit = b as f64 * 8.0 / 1e6;
                format!("{b} B/s ({mbit} Mbit/s) each way")
            },
        );
        format!(
            "latency {} ms (server to agent), bandwidth {bandwidth}",
            self.latency.as_millis()
        )
    }

    fn is_direct(self) -> bool {
        self.latency.is_zero() && self.bandwidth.is_none()
    }
}

struct Server {
    base: String,
    addr: std::net::SocketAddr,
    tokens: BTreeMap<&'static str, String>,
    accounts: BTreeMap<&'static str, String>,
    store: mimid_server::store::Store,
    changes: common::Changes,
    /// The hub, whose fanout worker announces each pass.
    hub: Arc<Hub>,
}

/// a.example's stack as in tests/messages_lost.rs.
async fn server(dir: &Path, users: &[&'static str]) -> Server {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert_nodelay_on_accepted(&listener).await;
    let addr = listener.local_addr().unwrap();
    let base_text = format!("http://{addr}");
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
    let mut accounts = BTreeMap::new();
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
        accounts.insert(*user, account);
    }
    let stream_routes = stream::router(
        &base,
        store.clone(),
        Arc::clone(&hub),
        Arc::clone(&follower),
        StreamOptions::default(),
    )
    .unwrap();
    let changes = common::Changes::of(&follower);
    let app = router(directory(&base), Arc::clone(&hub), follower)
        .merge(stream_routes)
        .route(ACCEPT_PROBE, axum::routing::get(accept_probe));
    // Bead mimid-5yke: bare axum::serve leaves Nagle on, which put a
    // scheduling-dependent ~40 ms delayed-ACK wait inside the measured
    // lock hold. Use production's accept path.
    tokio::spawn(mimid_server::net::serve(
        listener,
        None,
        app,
        Arc::new(Connections::default()),
        ConnectionBudget::with_limit(usize::MAX),
        std::future::pending(),
    ));
    Server {
        base: base_text,
        addr,
        tokens,
        accounts,
        store,
        changes,
        hub,
    }
}

/// Copies `from` to `to` as a link would: a chunk read at `t` starts out
/// once the chunks before it have gone, takes `len / bandwidth` to go,
/// and arrives `latency` after that, in order. Reads are not slowed, so
/// the sender never waits on the link: a queue that grows without bound,
/// which a measurement of the receiver's side does not mind.
fn shaped_pipe(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    latency: Duration,
    bandwidth: Option<u64>,
) {
    let (send, mut receive) =
        tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    tokio::spawn(async move {
        // Small enough that a short answer queued behind a long one waits
        // little more than the long one's own transfer.
        let mut buffer = vec![0u8; 16 * 1024];
        let mut link_free = tokio::time::Instant::now();
        loop {
            match from.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    let now = tokio::time::Instant::now();
                    let gone = match bandwidth {
                        None => now,
                        Some(rate) => {
                            #[allow(clippy::cast_precision_loss)]
                            let transfer = Duration::from_secs_f64(n as f64 / rate as f64);
                            link_free = link_free.max(now) + transfer;
                            link_free
                        }
                    };
                    if send.send((gone + latency, buffer[..n].to_vec())).is_err() {
                        return;
                    }
                }
            }
        }
    });
    tokio::spawn(async move {
        while let Some((due, bytes)) = receive.recv().await {
            tokio::time::sleep_until(due).await; // clock is the event: the link's modelled latency
            if to.write_all(&bytes).await.is_err() {
                return;
            }
        }
        let _ = to.shutdown().await;
    });
}

/// A TCP proxy to `target` that models `link`: the latency on what the
/// server sends, the bandwidth both ways. Its base URL.
async fn slow_proxy(target: std::net::SocketAddr, link: Link) -> String {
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
            let (client_read, client_write) = client.into_split();
            let (server_read, server_write) = server.into_split();
            shaped_pipe(client_read, server_write, Duration::ZERO, link.bandwidth);
            shaped_pipe(server_read, client_write, link.latency, link.bandwidth);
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
        world_access: Default::default(),
        server_roots: Vec::new(),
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

/// `len` octets that differ from those of another `seed`.
fn content(len: usize, seed: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    bytes[..8].copy_from_slice(&(seed as u64).to_be_bytes());
    bytes
}

/// min / median / max in milliseconds, or a dash for no samples.
fn spread(samples: &mut [Duration]) -> String {
    if samples.is_empty() {
        return format!("{:>26}", "-");
    }
    samples.sort();
    format!(
        "{:>8.1} {:>8.1} {:>8.1}",
        ms(samples[0]),
        ms(samples[samples.len() / 2]),
        ms(samples[samples.len() - 1])
    )
}

/// One HTTP/1.1 GET over a fresh connection, the whole response as text.
async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        stream.read_to_string(&mut response),
    )
    .await
    .expect("the harness server answered")
    .unwrap();
    response
}

/// One row of the table.
#[derive(Default)]
struct Row {
    work: Vec<Duration>,
    send: Vec<Duration>,
    /// Samples given up because the work never held the agent while
    /// looked at.
    missed: usize,
}

/// Everything a case needs.
struct Bench {
    bob: Arc<Store>,
    alice: Agent,
    room: String,
    key: Key,
    server: Server,
}

impl Bench {
    async fn new(dir: &Path, link: Link) -> Self {
        let server = server(dir, &[ALICE, BOB]).await;
        let bob_url = if link.is_direct() {
            server.base.clone()
        } else {
            slow_proxy(server.addr, link).await
        };
        let mut alice = agent(&server.base, &server.tokens[ALICE], ALICE, dir).await;
        let blobs = BlobStore::open(dir.join("bob-blobs")).unwrap();
        let bob = Store::new(
            agent(&bob_url, &server.tokens[BOB], BOB, dir).await,
            InvitePolicy::Any,
        )
        .with_blobs(blobs);
        bob.open_database().await.unwrap();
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
        bob.sync().await.unwrap();
        Self {
            bob: Arc::new(bob),
            alice,
            room,
            key,
            server,
        }
    }

    /// A sync that brings nothing new, so the next case starts clean.
    async fn settle(&self) {
        self.bob.sync().await.unwrap();
        self.bob.sync().await.unwrap();
    }

    /// Until what alice just sent is in bob's live stream, so the sync
    /// timed next receives it: the hub's fanout worker has delivered it
    /// to the follower (its outbox is empty after a pass), and then a
    /// `Barrier` on bob's stream, whose `Ack` comes after every `Deliver`
    /// of a Message stored before it (decision mimid-1wgh.183), over the
    /// same link.
    ///
    /// No refutation: a fanout row that never leaves hangs here, and the
    /// work's own check (`r.messages`) fails if the barrier let any
    /// message through late.
    async fn let_deliver(&self) {
        let passed = self
            .server
            .hub
            .fanout()
            .expect("the stack gave its hub the fanout worker")
            .passed()
            .clone();
        loop {
            let next_pass = passed.notified();
            if self.server.store.outbox_heads().await.unwrap().is_empty() {
                break;
            }
            next_pass.await;
        }
        self.bob.provider().barrier().await.unwrap();
    }

    async fn send(&self, text: &str) -> Duration {
        let start = Instant::now();
        self.bob
            .send_message(
                self.bob.new_key(),
                &self.key,
                text,
                &[],
                &SendOptions::new(),
            )
            .await
            .unwrap();
        start.elapsed()
    }

    /// Starts `work`, and once it holds bob's agent times a send; the
    /// work's duration and the send's, or `None` if the work ended before
    /// it was seen holding the agent.
    async fn behind<F>(&self, work: F) -> Option<(Duration, Duration)>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let task = tokio::spawn(async move {
            let start = Instant::now();
            work.await;
            start.elapsed()
        });
        loop {
            if self.bob.agent().try_lock().is_err() {
                break;
            }
            if task.is_finished() {
                task.await.unwrap();
                return None;
            }
            tokio::task::yield_now().await;
        }
        let send = self.send("behind").await;
        let work = task.await.unwrap();
        Some((work, send))
    }

    /// [`Bench::behind`] until it catches the work, preparing each try
    /// with `prepare` and building the work with `work`.
    async fn sample<P, W, F>(&mut self, row: &mut Row, mut prepare: P, work: W)
    where
        P: AsyncFnMut(&mut Self),
        W: Fn(&Self) -> F,
        F: Future<Output = ()> + Send + 'static,
    {
        for _ in 0..CATCH_TRIES {
            self.settle().await;
            prepare(self).await;
            if let Some((took, send)) = self.behind(work(self)).await {
                row.work.push(took);
                row.send.push(send);
                return;
            }
            row.missed += 1;
        }
    }

    fn sync_work(
        &self,
        check: fn(&mimid_agent_store::SyncReport),
    ) -> impl Future<Output = ()> + Send + 'static + use<> {
        let bob = Arc::clone(&self.bob);
        async move {
            let report = bob.sync().await.unwrap();
            check(&report);
        }
    }

    /// Puts a blob of [`ATTACHMENT_LEN`] octets, sealed, into alice's
    /// account at the server, and an entry for it into bob's pending
    /// list, due now, against a message of bob's that has an attachment.
    async fn pending_attachment(&mut self, seed: usize) {
        let sealed = mimid_agent_core::asset::seal(&content(ATTACHMENT_LEN, seed)).unwrap();
        let blob_id = self
            .server
            .store
            .insert_blob(
                &self.server.accounts[ALICE],
                "application/octet-stream",
                &sealed.stored,
                mimid_agent_store::sync::now_ms(),
                BlobQuota::default(),
            )
            .await
            .unwrap();
        let url = format!("{}/assets/{}", self.server.base, blob_id.as_str());
        let part = sealed.part(
            url,
            "application/octet-stream".to_owned(),
            "retried.bin".to_owned(),
            String::new(),
            0,
        );
        let mut state = self.bob.state();
        let message = state
            .messages()
            .iter()
            .find(|(_, m)| !m.attachments.is_empty())
            .map(|(k, _)| k.clone())
            .expect("a message with an attachment, from the case before");
        let mut entry = PendingAttachment::new(message, self.room.clone(), 1, &part);
        entry.next_try = 0;
        state.push_pending_attachment(entry);
    }
}

/// Every case on `link`, printed as a table.
async fn measure(link: Link) {
    let dir = tempfile::tempdir().unwrap();
    let mut bench = Bench::new(dir.path(), link).await;
    let mut rows: Vec<(String, Row)> = Vec::new();

    let mut row = Row::default();
    for _ in 0..SAMPLES {
        bench.settle().await;
        row.send.push(bench.send("alone").await);
    }
    rows.push(("send alone".to_owned(), row));

    let mut row = Row::default();
    for _ in 0..SAMPLES {
        bench
            .sample(
                &mut row,
                async |_| {},
                |b| {
                    b.sync_work(|r| {
                        assert_eq!(r.messages, 0, "an idle sync received {}", r.messages);
                    })
                },
            )
            .await;
    }
    rows.push(("behind an idle sync".to_owned(), row));

    let mut row = Row::default();
    for _ in 0..SAMPLES {
        bench
            .sample(
                &mut row,
                async |_| {},
                |b| {
                    let bob = Arc::clone(&b.bob);
                    async move {
                        let target = bob.agent().lock().await.key_packages_outstanding()
                            + MISSING_KEY_PACKAGES;
                        bob.top_up_key_packages(target).await;
                        assert_eq!(bob.agent().lock().await.key_packages_outstanding(), target);
                    }
                },
            )
            .await;
    }
    rows.push((
        format!("behind a top-up, {MISSING_KEY_PACKAGES} KeyPackages missing"),
        row,
    ));

    let mut row = Row::default();
    for _ in 0..SAMPLES {
        bench
            .sample(
                &mut row,
                async |b| {
                    for i in 0..PENDING {
                        b.alice.send_text(&b.room, &format!("m{i}")).await.unwrap();
                    }
                    b.let_deliver().await;
                },
                |b| {
                    b.sync_work(|r| {
                        assert_eq!(r.messages, PENDING, "problems: {:?}", r.problems);
                    })
                },
            )
            .await;
    }
    rows.push((format!("behind a sync of {PENDING} messages"), row));

    let mib = ATTACHMENT_LEN / (1024 * 1024);
    let mut row = Row::default();
    for i in 0..SAMPLES {
        bench
            .sample(
                &mut row,
                async |b| {
                    let file = OutgoingAttachment {
                        content: content(ATTACHMENT_LEN, i),
                        content_type: "application/octet-stream".to_owned(),
                        filename: "f.bin".to_owned(),
                    };
                    b.alice.send_message(&b.room, "", &[file]).await.unwrap();
                    b.let_deliver().await;
                },
                |b| {
                    b.sync_work(|r| {
                        assert_eq!(r.messages, 1);
                        assert!(r.problems.is_empty(), "problems: {:?}", r.problems);
                    })
                },
            )
            .await;
    }
    rows.push((
        format!("behind a sync receiving a {mib} MiB attachment"),
        row,
    ));

    let mut row = Row::default();
    for i in 0..SAMPLES {
        bench
            .sample(
                &mut row,
                async |b| b.pending_attachment(SAMPLES + i).await,
                |b| {
                    b.sync_work(|r| {
                        assert_eq!(r.attachments_retried, 1, "problems: {:?}", r.problems);
                    })
                },
            )
            .await;
    }
    assert_eq!(bench.bob.pending_attachments(), 0);
    rows.push((format!("behind a retry of a {mib} MiB attachment"), row));

    println!();
    println!("link: {}; {SAMPLES} samples", link.describe());
    println!(
        "{:<46} | {:^26} | {:^26} | missed",
        "case", "work ms min/med/max", "send ms min/med/max"
    );
    println!("{}", "-".repeat(46 + 3 + 26 + 3 + 26 + 9));
    for (name, mut row) in rows {
        println!(
            "{name:<46} | {} | {} | {}",
            spread(&mut row.work),
            spread(&mut row.send),
            row.missed
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harness_listener_sets_nodelay_and_uses_production_accept_path() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[]).await;
    let response = http_get(server.addr, ACCEPT_PROBE).await;
    assert!(
        response.starts_with("HTTP/1.1 204"),
        "the harness listener is not mimid_server::net::serve: {response:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run with --ignored --nocapture"]
async fn send_latency_behind_the_agent_lock() {
    for link in [
        Link {
            latency: Duration::ZERO,
            bandwidth: None,
        },
        Link {
            latency: Duration::from_millis(50),
            bandwidth: None,
        },
        // 20 Mbit/s.
        Link {
            latency: Duration::from_millis(50),
            bandwidth: Some(2_500_000),
        },
    ] {
        measure(link).await;
    }
}
