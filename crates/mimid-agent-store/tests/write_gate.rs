//! The write gate (bead mimid-vc8m.9; `mimid_agent_core::write_gate`):
//! one queue in front of every write to the agent's database, which a
//! user catching up a backlog applies in batches and leaves after the
//! delivery under way when another writer waits.
//!
//! Two users, bob and carol, in one database, as the multi-user daemon
//! runs them (docs/design/multi-user-agent.md §5); alice, in a directory
//! of her own, sends bob his backlog. The backlog is at the hub before
//! bob syncs: the test counts the server's announcements of the room's
//! new events (`Follower::subscribe`), one per message. The last few may
//! reach bob's account a moment later, so bob syncs until every message
//! is stored, and the counts are over all those syncs.
//!
//! What is checked:
//!
//! - **Batching**: bob applies a backlog of [`BACKLOG`] messages in
//!   fewer write transactions than deliveries. Oracle: SQLite's commit
//!   hook, which counts each write transaction that commits on the
//!   file's watched connections (`WriteGate::commits`), against the
//!   deliveries bob's agent reports applying (`Agent::after_each_delivery`).
//! - **Fairness, by commit order**: carol's write, queued while bob is
//!   in the middle of his backlog, commits before bob applies another
//!   delivery. Oracle: carol's thread reads, while it holds the turn its
//!   write commits under, how many deliveries bob has applied; no
//!   delivery can be applied while she holds it.
//! - **A crash mid-batch** (`FailPoint::BatchCrash`): nothing of the
//!   batch commits, the delivery acknowledged before stays, and after a
//!   restart every message of the backlog is stored once.
//! - **A failed delivery mid-batch** (`FailPoint::BatchFailure`): the
//!   deliveries before it commit to the journal, it does not, and the
//!   next sync stores every message once.
//! - **A save's walk of the history is outside the turn** (bead
//!   mimid-hehk.6): the blobs bob's records and front ends name are
//!   gathered while his task does not hold the turn (oracle: the gate's
//!   `held_here`, asked from inside `Frontend::named_blobs`), and the
//!   change is still written; a save with nothing to write takes no turn
//!   and completes at its first poll while another thread holds it.
//!
//! None of it waits on a clock: the server's announcements, the gate's
//! queue (`WriteGate::until_waiting`) and the threads' joins are the
//! events.

#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use mimid_agent_core::write_gate::{MAX_BATCH_DELIVERIES, WriteGate};
use mimid_agent_core::{
    Agent, AgentConfig, DATABASE_FILE, FailPoint, HostOptions, StateLock, Tenant, WorldAccess,
};
use mimid_agent_store::credentials::Credentials;
use mimid_agent_store::{Change, FileError, Frontend, InvitePolicy, State, Store, SyncError};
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
const CAROL: &str = "mimi://a.example/u/carol";

/// The messages of bob's backlog: fewer than a batch holds, so with no
/// other writer the whole backlog is one batch.
const BACKLOG: usize = 48;

/// A running server: its base URL, a token per user, and the follower
/// whose announcements say what is stored.
struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    follower: Arc<Follower>,
    changes: common::Changes,
}

/// a.example's stack as mimid-server's `main.rs` wires it, on
/// `127.0.0.1:0`, with an account for each of `users` (as `crash.rs`
/// wires it).
async fn server(dir: &Path, users: &[&'static str]) -> Server {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = mimid_server::store::Store::open_without_fsync(&dir.join("server.sqlite"), &domain)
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
    let app = router(directory(&base), hub, Arc::clone(&follower)).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        base: base_text,
        tokens,
        follower,
        changes,
    }
}

fn config(server: &Server, user: &'static str, state_dir: PathBuf) -> AgentConfig {
    AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir,
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    }
}

/// The one database bob and carol share, under one lock, as the daemon
/// holds it.
struct Shared {
    dir: PathBuf,
    lock: Arc<StateLock>,
    bob: Tenant,
    carol: Tenant,
}

impl Shared {
    async fn make(server: &Server, dir: &Path) -> Self {
        let dir = dir.join("shared");
        let lock = Arc::new(StateLock::take_dir(&dir, WorldAccess::default()).unwrap());
        let path = dir.join(DATABASE_FILE);
        let bob = mimid_agent_core::write_gate::WriteGate::of(&path)
            .with_turn(|| mimid_agent_core::users::single_user_at(&path, BOB, &server.tokens[BOB]))
            .await
            .unwrap();
        let carol = mimid_agent_core::users::add(
            &rusqlite::Connection::open(&path).unwrap(),
            CAROL,
            &server.tokens[CAROL],
        )
        .unwrap();
        Self {
            dir,
            lock,
            bob,
            carol,
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(DATABASE_FILE)
    }

    /// `user`'s store over an agent opened for `tenant` in the one
    /// directory, its records in the one database.
    async fn open(&self, server: &Server, user: &'static str, tenant: &Tenant) -> Store {
        let agent = Agent::open_for_held(
            config(server, user, self.dir.clone()),
            tenant,
            Arc::clone(&self.lock),
        )
        .await
        .unwrap();
        let store = Store::new(agent, InvitePolicy::Any);
        store.open_database().await.unwrap();
        store
    }
}

/// How many stored messages have `text`.
fn stored(store: &Store, text: &str) -> usize {
    store
        .state()
        .messages()
        .values()
        .filter(|m| m.body == text)
        .count()
}

/// bob's committed journal rows, read from a connection of the test's.
fn journal_rows(path: &Path, user: &Tenant) -> i64 {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM journal WHERE user_id = ?1",
            [user.user_id().get()],
            |row| row.get(0),
        )
        .unwrap()
}

/// alice's room with bob in it, joined and synced on bob's side.
async fn room_with_bob(server: &Server, alice: &mut Agent, bob: &Store) -> String {
    bob.agent()
        .lock()
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    let room = alice.host_room(&HostOptions::named("gate")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let mut watch = server.changes.watch(bob);
    loop {
        bob.sync().await.unwrap();
        if bob.state().room_of_uri(&room).is_some() {
            break;
        }
        watch.again("bob to join the room").await;
    }
    alice.send_text(&room, "before").await.unwrap();
    loop {
        bob.sync().await.unwrap();
        if stored(bob, "before") == 1 {
            break;
        }
        watch
            .again("bob to store the message before the backlog")
            .await;
    }
    room
}

/// alice sends `texts` to `room`, then waits until the server has stored
/// each one: one announcement of a new event of the room per message.
async fn backlog(server: &Server, alice: &mut Agent, room: &str, texts: &[String]) {
    let mut announced = server.follower.subscribe();
    for text in texts {
        alice.send_text(room, text).await.unwrap();
    }
    // The room's own events only: bob's self room has events of its own.
    let mut seen = 0;
    while seen < texts.len() {
        let (room_id, _seq) = announced.recv().await.unwrap();
        if room_id == room {
            seen += 1;
        }
    }
}

/// Syncs `bob` until every one of `texts` is stored; every sync must
/// succeed. Woken between syncs by the server or by bob's live stream.
async fn sync_until_stored(server: &Server, bob: &Store, texts: &[String]) {
    let mut watch = server.changes.watch(bob);
    loop {
        bob.sync().await.unwrap();
        if texts.iter().all(|text| stored(bob, text) > 0) {
            return;
        }
        watch.again("bob to store the backlog").await;
    }
}

/// Syncs until a sync fails, and returns its error.
async fn sync_until_failed(server: &Server, bob: &Store) -> SyncError {
    let mut watch = server.changes.watch(bob);
    loop {
        if let Err(error) = bob.sync().await {
            return error;
        }
        watch.again("a sync that fails").await;
    }
}

fn texts(prefix: &str) -> Vec<String> {
    texts_n(prefix, BACKLOG)
}

fn texts_n(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|n| format!("{prefix}-{n}")).collect()
}

/// Records how many messages each save that adds messages was handed.
struct BatchSizes(Mutex<Vec<usize>>);

impl Frontend for BatchSizes {
    fn before_save<'a>(
        &'a self,
        _store: &'a Store,
        changes: &'a [Change],
    ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
    {
        let messages = changes
            .iter()
            .filter(|change| matches!(change, Change::MessageAdded(_)))
            .count();
        if messages > 0 {
            self.0.lock().unwrap().push(messages);
        }
        Box::pin(async { Ok(()) })
    }
}

/// Fails the second save that adds messages, as a disk or front-end
/// failure after the first catch-up batch committed.
struct FailSecondBatch {
    saves: AtomicUsize,
    failed: AtomicBool,
}

impl Frontend for FailSecondBatch {
    fn before_save<'a>(
        &'a self,
        _store: &'a Store,
        changes: &'a [Change],
    ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
    {
        let messages = changes
            .iter()
            .filter(|change| matches!(change, Change::MessageAdded(_)))
            .count();
        if messages > 0 && self.saves.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
            self.failed.store(true, Ordering::SeqCst);
            return Box::pin(async { Err("the second catch-up batch's save".into()) });
        }
        Box::pin(async { Ok(()) })
    }
}

/// Counts the whole deliveries bob's agent applies from now on.
async fn count_deliveries(store: &Store) -> Arc<AtomicUsize> {
    let applied = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&applied);
    store
        .agent()
        .lock()
        .await
        .after_each_delivery(Some(Box::new(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        })));
    applied
}

#[tokio::test]
async fn a_backlog_is_applied_in_fewer_transactions_than_deliveries() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let shared = Shared::make(&server, dir.path()).await;
    let bob = shared.open(&server, BOB, &shared.bob).await;
    let mut alice = Agent::open(config(&server, ALICE, dir.path().join("alice")))
        .await
        .unwrap();
    let room = room_with_bob(&server, &mut alice, &bob).await;
    let sent = texts("batched");
    backlog(&server, &mut alice, &room, &sent).await;

    let gate = WriteGate::of(&shared.path());
    let applied = count_deliveries(&bob).await;
    let before = gate.commits();
    sync_until_stored(&server, &bob, &sent).await;
    let commits = gate.commits() - before;
    let applied = applied.load(Ordering::SeqCst);
    for text in &sent {
        assert_eq!(stored(&bob, text), 1, "{text}");
    }
    assert!(applied >= BACKLOG, "{applied} deliveries applied");
    // Without batches each delivery is a commit of its own, and each
    // round's other writes (the hello, the sent digests, the store's
    // records with the acknowledgement) come on top.
    assert!(
        commits * 3 <= u64::try_from(applied).unwrap(),
        "{commits} write transactions for {applied} deliveries"
    );
    assert_eq!(gate.refused(), 0);
    const { assert!(BACKLOG <= MAX_BATCH_DELIVERIES) };
}

/// A catch-up round larger than the agent's batch cap is saved in
/// several bounded store transactions, not one transaction for the whole
/// round: each save that adds messages has at most
/// [`MAX_BATCH_DELIVERIES`] of them (bead mimid-vc8m.14).
#[tokio::test]
async fn a_catch_up_round_is_saved_in_bounded_batches() {
    const LARGE: usize = 2 * MAX_BATCH_DELIVERIES + 17;
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let shared = Shared::make(&server, dir.path()).await;
    let bob = shared.open(&server, BOB, &shared.bob).await;
    let mut alice = Agent::open(config(&server, ALICE, dir.path().join("alice")))
        .await
        .unwrap();
    let room = room_with_bob(&server, &mut alice, &bob).await;
    let sizes = Arc::new(BatchSizes(Mutex::default()));
    bob.add_frontend(Arc::clone(&sizes) as Arc<dyn Frontend>);
    let sent = texts_n("bounded", LARGE);
    backlog(&server, &mut alice, &room, &sent).await;

    sync_until_stored(&server, &bob, &sent).await;

    let sizes = sizes.0.lock().unwrap().clone();
    assert!(
        sizes.len() >= LARGE.div_ceil(MAX_BATCH_DELIVERIES),
        "{sizes:?} saves for {LARGE} messages"
    );
    assert!(
        sizes.iter().all(|&n| n <= MAX_BATCH_DELIVERIES),
        "a store save held a whole round: {sizes:?}"
    );
    assert_eq!(sizes.iter().sum::<usize>(), LARGE, "{sizes:?}");
    for text in &sent {
        assert_eq!(stored(&bob, text), 1, "{text}");
    }
    assert_eq!(journal_rows(&shared.path(), &shared.bob), 0);
    assert_eq!(WriteGate::of(&shared.path()).refused(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_users_write_waits_for_one_delivery_not_the_backlog() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let shared = Shared::make(&server, dir.path()).await;
    let bob = shared.open(&server, BOB, &shared.bob).await;
    let carol = mimid_agent_core::write_gate::WriteGate::of(&shared.path())
        .with_turn(|| Credentials::open(&shared.path(), &shared.carol))
        .await
        .unwrap();
    let mut alice = Agent::open(config(&server, ALICE, dir.path().join("alice")))
        .await
        .unwrap();
    let room = room_with_bob(&server, &mut alice, &bob).await;
    let sent = texts_n("fair", 2 * MAX_BATCH_DELIVERIES + 1);
    backlog(&server, &mut alice, &room, &sent).await;

    // After the first delivery of the second batch, with his turn held:
    // carol's write is started on a thread of its own, and bob goes on
    // only once she is in the queue. She reads bob's count while she
    // holds the turn her write commits under.
    const QUEUED_AFTER: usize = MAX_BATCH_DELIVERIES + 1;
    let gate = WriteGate::of(&shared.path());
    let applied = Arc::new(AtomicUsize::new(0));
    let writer: Arc<Mutex<Option<std::thread::JoinHandle<usize>>>> = Arc::default();
    {
        let applied = Arc::clone(&applied);
        let writer = Arc::clone(&writer);
        let gate = Arc::clone(&gate);
        let mut carol = Some(carol);
        bob.agent()
            .lock()
            .await
            .after_each_delivery(Some(Box::new(move |_| {
                let n = applied.fetch_add(1, Ordering::SeqCst) + 1;
                if n != QUEUED_AFTER {
                    return;
                }
                let Some(carol) = carol.take() else {
                    return;
                };
                let seen = Arc::clone(&applied);
                let turns = Arc::clone(&gate);
                *writer.lock().unwrap() = Some(std::thread::spawn(move || {
                    let turn = turns.enter();
                    // Under the turn this thread holds: a turn within it.
                    tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap()
                        .block_on(carol.add("carols-phone", "the test"))
                        .unwrap();
                    let at = seen.load(Ordering::SeqCst);
                    drop(turn);
                    at
                }));
                gate.until_waiting(1);
            })));
    }
    sync_until_stored(&server, &bob, &sent).await;
    let carol_saw = writer
        .lock()
        .unwrap()
        .take()
        .expect("bob applied the second batch's first delivery")
        .join()
        .unwrap();
    let total = applied.load(Ordering::SeqCst);
    for text in &sent {
        assert_eq!(stored(&bob, text), 1, "{text}");
    }
    assert!(total >= sent.len(), "{total} deliveries applied");
    assert!(
        carol_saw <= QUEUED_AFTER + 1,
        "carol's write waited for {} of bob's deliveries after she queued, of {total}",
        carol_saw - QUEUED_AFTER
    );
    assert_eq!(gate.refused(), 0);
}

/// A save that fails after one catch-up batch committed leaves that
/// batch's records and acknowledgement together, and the next sync
/// delivers the rest once: no lost delivery, no duplicate (bead
/// mimid-vc8m.14).
#[tokio::test]
async fn a_failed_save_after_one_catch_up_batch_keeps_the_prefix_and_repeats_nothing() {
    const LARGE: usize = 2 * MAX_BATCH_DELIVERIES + 17;
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let shared = Shared::make(&server, dir.path()).await;
    let mut bob = shared.open(&server, BOB, &shared.bob).await;
    let mut alice = Agent::open(config(&server, ALICE, dir.path().join("alice")))
        .await
        .unwrap();
    let room = room_with_bob(&server, &mut alice, &bob).await;
    let fail = Arc::new(FailSecondBatch {
        saves: AtomicUsize::new(0),
        failed: AtomicBool::new(false),
    });
    bob.add_frontend(Arc::clone(&fail) as Arc<dyn Frontend>);
    let sent = texts_n("split-save", LARGE);
    backlog(&server, &mut alice, &room, &sent).await;

    let error = sync_until_failed(&server, &bob).await;
    assert!(matches!(error, SyncError::Save(_)), "{error:?}");
    assert!(fail.failed.load(Ordering::SeqCst));
    let journal = journal_rows(&shared.path(), &shared.bob);
    assert!(journal > 0 && journal < LARGE as i64, "journal {journal}");

    // The process dies with the failed save: what a new start reads is
    // what committed. The first batch is there, the rest is not.
    drop(bob);
    bob = shared.open(&server, BOB, &shared.bob).await;
    let kept = sent.iter().filter(|text| stored(&bob, text) == 1).count();
    assert!(kept > 0 && kept < LARGE, "{kept} of {LARGE} kept");
    for text in &sent {
        assert!(stored(&bob, text) <= 1, "{text}");
    }

    sync_until_stored(&server, &bob, &sent).await;
    for text in &sent {
        assert_eq!(stored(&bob, text), 1, "{text}");
    }
    assert_eq!(stored(&bob, "before"), 1);
    assert_eq!(journal_rows(&shared.path(), &shared.bob), 0);
    assert_eq!(WriteGate::of(&shared.path()).refused(), 0);
}

/// A failure of the acknowledgement of the second batch, after the
/// first batch's records and acknowledgement committed, rolls the
/// second batch's records back with its acknowledgement and leaves its
/// journal entries. A restart keeps the prefix and delivers the rest
/// once (bead mimid-vc8m.14).
#[tokio::test]
async fn a_failed_second_batch_acknowledgement_keeps_the_prefix_and_repeats_nothing() {
    const LARGE: usize = 2 * MAX_BATCH_DELIVERIES + 17;
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let shared = Shared::make(&server, dir.path()).await;
    let mut bob = shared.open(&server, BOB, &shared.bob).await;
    let mut alice = Agent::open(config(&server, ALICE, dir.path().join("alice")))
        .await
        .unwrap();
    let room = room_with_bob(&server, &mut alice, &bob).await;
    let sent = texts_n("ack-batch", LARGE);
    backlog(&server, &mut alice, &room, &sent).await;

    bob.agent().lock().await.fail_acknowledge_after(1);
    let error = bob.sync().await.unwrap_err();
    assert!(
        matches!(error, SyncError::Save(FileError::Acknowledge(_))),
        "{error:?}"
    );
    let journal = journal_rows(&shared.path(), &shared.bob);
    assert!(journal > 0 && journal < LARGE as i64, "journal {journal}");

    // The process dies: the first batch is committed with its
    // acknowledgement, the second's records rolled back with its.
    drop(bob);
    bob = shared.open(&server, BOB, &shared.bob).await;
    let kept = sent.iter().filter(|text| stored(&bob, text) == 1).count();
    assert_eq!(kept, MAX_BATCH_DELIVERIES, "{kept} of {LARGE} kept");
    for text in &sent {
        assert!(stored(&bob, text) <= 1, "{text}");
    }

    sync_until_stored(&server, &bob, &sent).await;
    for text in &sent {
        assert_eq!(stored(&bob, text), 1, "{text}");
    }
    assert_eq!(stored(&bob, "before"), 1);
    assert_eq!(journal_rows(&shared.path(), &shared.bob), 0);
    assert_eq!(WriteGate::of(&shared.path()).refused(), 0);
}

#[tokio::test]
async fn a_crash_mid_batch_loses_nothing_acknowledged_and_applies_nothing_twice() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let shared = Shared::make(&server, dir.path()).await;
    let mut bob = shared.open(&server, BOB, &shared.bob).await;
    let mut alice = Agent::open(config(&server, ALICE, dir.path().join("alice")))
        .await
        .unwrap();
    let room = room_with_bob(&server, &mut alice, &bob).await;
    let sent = texts("crash");
    backlog(&server, &mut alice, &room, &sent).await;

    bob.agent().lock().await.fail_next(FailPoint::BatchCrash(4));
    let error = bob.sync().await.unwrap_err();
    assert!(matches!(error, SyncError::Agent(_)), "{error:?}");
    assert_eq!(journal_rows(&shared.path(), &shared.bob), 0);
    // The process dies: the store and the agent go, and with them the
    // connections; a new start reads the database as committed.
    drop(bob);
    bob = shared.open(&server, BOB, &shared.bob).await;
    assert_eq!(stored(&bob, "before"), 1, "acknowledged before the crash");
    for text in &sent {
        assert_eq!(stored(&bob, text), 0, "{text}: nothing of the batch");
    }
    sync_until_stored(&server, &bob, &sent).await;
    assert_eq!(stored(&bob, "before"), 1);
    for text in &sent {
        assert_eq!(stored(&bob, text), 1, "{text}");
    }
    assert_eq!(journal_rows(&shared.path(), &shared.bob), 0);
}

#[tokio::test]
async fn a_failed_delivery_mid_batch_keeps_the_ones_before_it_and_repeats_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let shared = Shared::make(&server, dir.path()).await;
    let bob = shared.open(&server, BOB, &shared.bob).await;
    let mut alice = Agent::open(config(&server, ALICE, dir.path().join("alice")))
        .await
        .unwrap();
    let room = room_with_bob(&server, &mut alice, &bob).await;
    let sent = texts("failed");
    backlog(&server, &mut alice, &room, &sent).await;

    bob.agent()
        .lock()
        .await
        .fail_next(FailPoint::BatchFailure(4));
    let error = bob.sync().await.unwrap_err();
    assert!(matches!(error, SyncError::Agent(_)), "{error:?}");
    // The four before the failed one are journaled, and nothing else:
    // a message is one event.
    assert_eq!(journal_rows(&shared.path(), &shared.bob), 4);
    sync_until_stored(&server, &bob, &sent).await;
    for text in &sent {
        assert_eq!(stored(&bob, text), 1, "{text}");
    }
    assert_eq!(stored(&bob, "before"), 1);
    assert_eq!(journal_rows(&shared.path(), &shared.bob), 0);
}

/// A front end that records, each time a save asks which blobs it names
/// (`Frontend::named_blobs`), whether the asking task holds the file's
/// write turn.
struct TurnWatch {
    gate: Arc<WriteGate>,
    under_turn: Mutex<Vec<bool>>,
}

impl Frontend for TurnWatch {
    fn before_save<'a>(
        &'a self,
        _store: &'a Store,
        _changes: &'a [Change],
    ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn named_blobs(&self, _state: &State) -> BTreeSet<String> {
        self.under_turn.lock().unwrap().push(self.gate.held_here());
        BTreeSet::new()
    }
}

/// bob's records in the user's `meta` row `ext`, read from a connection
/// of the test's.
fn saved_ext(path: &Path, user: &Tenant) -> String {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT record FROM meta WHERE user_id = ?1 AND key = 'ext'",
            [user.user_id().get()],
            |row| row.get(0),
        )
        .unwrap()
}

/// A save walks bob's history (the blobs his records and front ends name,
/// and the rows it serializes) before it takes the file's write turn,
/// which every other user's write waits at, and still writes what
/// changed (bead mimid-hehk.6). Oracle: the gate's own record of who
/// holds the turn, asked from inside the walk.
#[tokio::test]
async fn a_save_walks_the_history_before_it_takes_the_turn() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB, CAROL]).await;
    let shared = Shared::make(&server, dir.path()).await;
    let bob = shared.open(&server, BOB, &shared.bob).await;
    let gate = WriteGate::of(&shared.path());
    let watch = Arc::new(TurnWatch {
        gate: Arc::clone(&gate),
        under_turn: Mutex::default(),
    });
    bob.add_frontend(Arc::clone(&watch) as Arc<dyn Frontend>);

    bob.state()
        .ext
        .insert("turn-test".to_owned(), serde_json::json!(1));
    let before = gate.commits();
    bob.save().await.unwrap();

    assert_eq!(*watch.under_turn.lock().unwrap(), [false]);
    assert_eq!(gate.commits() - before, 1, "the change is written");
    assert!(saved_ext(&shared.path(), &shared.bob).contains("turn-test"));
    assert_eq!(gate.refused(), 0);
}

/// A save with nothing to write (no record changed, no delivery to
/// acknowledge, no self-state register) takes no turn at all, so it does
/// not wait behind another user's write: with the turn held by another
/// thread, the save completes at its first poll. Before bead mimid-hehk.6
/// it queued for the turn, and every idle sync round of every user did.
#[tokio::test]
async fn a_save_with_nothing_to_write_does_not_wait_for_the_turn() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB, CAROL]).await;
    let shared = Shared::make(&server, dir.path()).await;
    let bob = shared.open(&server, BOB, &shared.bob).await;
    // Whatever opening left to write is written now.
    bob.save().await.unwrap();

    let gate = WriteGate::of(&shared.path());
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (held, holding) = std::sync::mpsc::channel::<()>();
    let other = {
        let gate = Arc::clone(&gate);
        std::thread::spawn(move || {
            let turn = gate.enter();
            held.send(()).unwrap();
            released.recv().unwrap();
            drop(turn);
        })
    };
    holding.recv().unwrap();
    let before = gate.commits();
    let polled = {
        let mut save = std::pin::pin!(bob.save());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        save.as_mut().poll(&mut cx)
    };
    release.send(()).unwrap();
    other.join().unwrap();
    assert!(
        matches!(polled, std::task::Poll::Ready(Ok(()))),
        "the idle save waited for the turn another writer held: {polled:?}"
    );
    assert_eq!(gate.commits(), before);

    // A change after it still waits its turn and is written.
    bob.state()
        .ext
        .insert("after-idle".to_owned(), serde_json::json!(1));
    bob.save().await.unwrap();
    assert!(saved_ext(&shared.path(), &shared.bob).contains("after-idle"));
    assert_eq!(gate.refused(), 0);
}
