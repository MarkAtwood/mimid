//! What the store asks its provider for outside the agent's lock, and
//! when (bead mimid-1wgh.177.1.40, plan B; sub-issues S3, S4, S4b): the
//! account's Chats, KeyPackages and Consent records are listed only when
//! the provider's `Changed` named their kind (docs/design/binary-live-
//! stream.md §7), or every notice was set by a new subscription, or the
//! last list failed (invariant I4); and a list, a KeyPackage publish or a
//! device list on its way does not keep a user's send waiting.
//!
//! Oracles:
//!
//! - The stream's request counters (feature `fail-points`): what was
//!   sent, by the agent and through the provider handle.
//! - A request parked before it is sent (`ProviderHandle::hold_next`)
//!   stands for a slow provider: a send that completes meanwhile did not
//!   wait for it.
//! - The rooms the agent is in, and the KeyPackages the server holds for
//!   the account, as the agent counts them after a list.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::Outcome;
use mimid_agent_core::{Agent, AgentConfig, HostOptions, Notice};
use mimid_agent_store::runner::{AfterSync, Runner, RunnerHooks, RunnerOptions};
use mimid_agent_store::{InvitePolicy, Store, SyncError, SyncReport};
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

/// Idle syncs whose requests are counted.
const IDLE: usize = 5;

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
        addr,
        tokens,
        changes,
    }
}

/// `user`'s device whose state directory is `name`, reaching the server
/// at `url`.
async fn device_at(
    server: &Server,
    url: &str,
    user: &'static str,
    dir: &Path,
    name: &str,
) -> Agent {
    Agent::open(AgentConfig {
        server_url: url.to_owned(),
        token: server.tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

async fn device(server: &Server, user: &'static str, dir: &Path, name: &str) -> Agent {
    device_at(server, &server.base, user, dir, name).await
}

/// A store over `agent`, its records in the agent's database.
async fn store_over(agent: Agent, invites: InvitePolicy) -> Store {
    let store = Store::new(agent, invites);
    store.open_database().await.unwrap();
    store
}

/// How many requests of `kind` `store`'s agent has sent.
fn sent(store: &Store, kind: OpKind) -> u64 {
    store.provider().requests(kind)
}

/// Syncs until a sync after a `Barrier` sends no `ListChats`: what the
/// setup changed has been announced and listed. A `Barrier`'s `Ack`
/// comes after the `Changed` of the provider's pass for it (decision
/// mimid-1wgh.183), so the notices then cover every change before it.
async fn settle(store: &Store) {
    for _ in 0..10 {
        store.provider().barrier().await.unwrap();
        let before = sent(store, OpKind::ListChats);
        let report = store.sync().await.unwrap();
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        if sent(store, OpKind::ListChats) == before {
            return;
        }
    }
    panic!("every sync listed the Chats");
}

/// A sync, with every problem it reports a failure.
async fn sync(store: &Store) {
    let report = store.sync().await.unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
}

/// Bead mimid-1wgh.177.1.40.5 (regression): a sync lists the account's
/// Chats only when a notice says they may have changed, so syncs with
/// nothing new send no `ListChats`. Before, every sync sent one, under
/// the agent's lock.
#[tokio::test]
async fn idle_syncs_list_no_chats() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB]).await;
    let bob = store_over(
        device(&server, BOB, dir.path(), "bob").await,
        InvitePolicy::Any,
    )
    .await;
    bob.create_room(bob.new_key(), "r", &[]).await.unwrap();
    // The first sync lists: every notice is set when the stream opens.
    let before = sent(&bob, OpKind::ListChats);
    sync(&bob).await;
    assert!(sent(&bob, OpKind::ListChats) > before);
    settle(&bob).await;
    let before = sent(&bob, OpKind::ListChats);
    let accepted = sent(&bob, OpKind::SetChatAccepted);
    for _ in 0..IDLE {
        bob.provider().barrier().await.unwrap();
        sync(&bob).await;
    }
    assert_eq!(sent(&bob, OpKind::ListChats), before, "idle syncs listed");
    assert_eq!(
        sent(&bob, OpKind::SetChatAccepted),
        accepted,
        "idle syncs recorded acceptance again"
    );
}

/// A room alice accepts on her first device while her second, a store,
/// is idle: the provider's `Changed` naming `Chat` makes the store's next
/// sync list the Chats, and it joins the room by external Commit
/// (decision mimid-1wgh.61).
#[tokio::test]
async fn a_room_accepted_on_another_device_is_joined_after_changed() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let a2 = store_over(
        device(&server, ALICE, dir.path(), "a2").await,
        InvitePolicy::Any,
    )
    .await;
    sync(&a2).await;
    settle(&a2).await;
    let listed = sent(&a2, OpKind::ListChats);

    let mut a1 = device(&server, ALICE, dir.path(), "a1").await;
    a1.publish_key_packages(1).await.unwrap();
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    // Records the room as accepted (decision mimid-1wgh.63).
    a1.join_own_rooms().await.unwrap();

    let mut watch = server.changes.watch(&a2);
    watch
        .until("a2 to join alice's room", async || {
            sync(&a2).await;
            let agent = a2.agent().lock().await;
            if agent.rooms().iter().any(|r| r.uri == room) {
                Outcome::Ready(())
            } else {
                Outcome::Waiting
            }
        })
        .await;
    assert!(sent(&a2, OpKind::ListChats) > listed);
    assert!(a2.state().room_of_uri(&room).is_some());
}

/// Invariant I4: a `ListChats` that fails sets the notice again, so the
/// next sync lists once more, and the failure is a problem of the sync,
/// not its error.
#[tokio::test]
async fn a_failed_chat_list_is_listed_again_at_the_next_sync() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB]).await;
    let bob = store_over(
        device(&server, BOB, dir.path(), "bob").await,
        InvitePolicy::Any,
    )
    .await;
    sync(&bob).await;
    settle(&bob).await;
    bob.provider().mark_changed(Notice::Chat);
    bob.provider().fail_next_request(OpKind::ListChats);
    let before = sent(&bob, OpKind::ListChats);
    let report = bob.sync().await.unwrap();
    assert_eq!(sent(&bob, OpKind::ListChats), before + 1);
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("listing this user's rooms")),
        "{:?}",
        report.problems
    );
    sync(&bob).await;
    assert_eq!(sent(&bob, OpKind::ListChats), before + 2);
    sync(&bob).await;
    assert_eq!(sent(&bob, OpKind::ListChats), before + 2);
}

/// A TCP proxy to `target` whose open connections a test can cut, so the
/// agent's stream has to open a new one. Its base URL.
async fn cuttable_proxy(
    target: std::net::SocketAddr,
) -> (String, Arc<Mutex<Vec<tokio::task::AbortHandle>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let open: Arc<Mutex<Vec<tokio::task::AbortHandle>>> = Arc::default();
    let tasks = Arc::clone(&open);
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut server) = tokio::net::TcpStream::connect(target).await else {
                return;
            };
            let task = tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
            tasks.lock().unwrap().push(task.abort_handle());
        }
    });
    (format!("http://{addr}"), open)
}

/// A connection opened again subscribes again, and every notice is set by
/// that `Subscribe`'s `Ack` (invariant I4), so the sync after a reconnect
/// lists the Chats: what changed while the stream was down is not
/// missed.
#[tokio::test]
async fn a_reconnect_lists_the_chats_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB]).await;
    let (url, connections) = cuttable_proxy(server.addr).await;
    let bob = store_over(
        device_at(&server, &url, BOB, dir.path(), "bob").await,
        InvitePolicy::Any,
    )
    .await;
    sync(&bob).await;
    settle(&bob).await;
    let before = sent(&bob, OpKind::ListChats);
    for connection in connections.lock().unwrap().drain(..) {
        connection.abort();
    }
    // A sync before the agent has seen the connection go reads the old
    // connection's feed and sends nothing; one that finds it lost may
    // fail. Either way the stream's wake comes once the reconnection
    // delay has run out (`Stream::wake`), and the sync then opens a new
    // connection and subscribes. The sync after that `Subscribe` takes
    // the notices its `Ack` set, so it lists: a sync that STARTED with
    // the new subscription in place and listed nothing is the failure,
    // decided then rather than waited on.
    let subscribed = sent(&bob, OpKind::Subscribe);
    let wake = bob.stream_wake();
    loop {
        let woken = wake.notified();
        let resubscribed = sent(&bob, OpKind::Subscribe) > subscribed;
        let synced = bob.sync().await;
        if synced.is_ok() && sent(&bob, OpKind::ListChats) > before {
            return;
        }
        assert!(
            !(synced.is_ok() && resubscribed),
            "a sync on the new subscription did not list the Chats"
        );
        // This sync subscribed again: the next one lists, with no
        // further wake to come.
        if sent(&bob, OpKind::Subscribe) > subscribed {
            continue;
        }
        woken.await;
    }
}

/// A hang bound, not a latency assertion: the in-process server answers
/// when it answers, and a wait that should end on an event fails after
/// this long, while a loaded machine is not held to a short deadline.
const HANG_BOUND: Duration = Duration::from_secs(60);

/// The runner turns whose top-ups are counted: those after the hook of
/// turn [`QUIET_FROM`], up to the hook of turn [`QUIET_FROM`] +
/// [`IDLE`].
const QUIET_FROM: usize = 3;

/// An [`AfterSync`] hook that, at each turn, waits for the provider's
/// `Changed` of everything before it (a `Barrier`) and notes how many
/// `ListKeyPackages` were sent so far: the top-ups of the turns before.
struct CountKeyPackageLists {
    counts: Arc<Mutex<Vec<u64>>>,
    done: Option<tokio::sync::oneshot::Sender<()>>,
}

impl AfterSync for CountKeyPackageLists {
    fn after_sync<'a>(
        &'a mut self,
        store: &'a Store,
        _outcome: Result<&'a SyncReport, &'a SyncError>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            store.provider().barrier().await.unwrap();
            let mut counts = self.counts.lock().unwrap();
            counts.push(sent(store, OpKind::ListKeyPackages));
            if counts.len() > QUIET_FROM + IDLE
                && let Some(done) = self.done.take()
            {
                let _ = done.send(());
            }
        })
    }
}

/// Bead mimid-1wgh.177.1.40.6 (regression): the runner's KeyPackage
/// top-up lists the account's KeyPackages only when the provider's
/// notice says they changed or the last count was short, so turns with
/// nothing new send no `ListKeyPackages`. Before, every turn sent one,
/// under the agent's lock.
#[tokio::test]
async fn idle_runner_turns_list_no_key_packages() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB]).await;
    let bob = Arc::new(
        store_over(
            device(&server, BOB, dir.path(), "bob").await,
            InvitePolicy::Any,
        )
        .await,
    );
    let counts = Arc::new(Mutex::new(Vec::new()));
    let (done, finished) = tokio::sync::oneshot::channel();
    let hooks = RunnerHooks::new().after(Box::new(CountKeyPackageLists {
        counts: Arc::clone(&counts),
        done: Some(done),
    }));
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &bob,
        RunnerOptions::new(Duration::from_millis(10), 2),
        &stopping,
        hooks,
    );
    tokio::time::timeout(HANG_BOUND, finished)
        .await
        .expect("the runner's turns")
        .unwrap();
    stop.send(true).unwrap();
    runner.join().await;
    let counts = counts.lock().unwrap().clone();
    assert!(counts[0] < counts[QUIET_FROM], "the first top-ups listed");
    assert_eq!(
        counts[QUIET_FROM],
        counts[QUIET_FROM + IDLE],
        "idle turns listed the KeyPackages: {counts:?}"
    );
    assert_eq!(bob.agent().lock().await.key_packages_outstanding(), 2);
}

/// Bead mimid-1wgh.177.1.40.6 (regression): a user's send does not wait
/// for a KeyPackage the runner's top-up is publishing, because the
/// top-up publishes without the agent's lock. Before, it held the lock
/// across every publish.
#[tokio::test]
async fn a_send_completes_while_a_key_package_publish_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB]).await;
    let bob = Arc::new(
        store_over(
            device(&server, BOB, dir.path(), "bob").await,
            InvitePolicy::Any,
        )
        .await,
    );
    let room = bob.new_key();
    bob.create_room(room.clone(), "r", &[]).await.unwrap();
    sync(&bob).await;
    let target = bob.agent().lock().await.key_packages_outstanding() + 2;
    let mut held = bob.provider().hold_next(OpKind::PublishKeyPackage);
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &bob,
        RunnerOptions::new(Duration::from_secs(3600), target),
        &stopping,
        RunnerHooks::new(),
    );
    tokio::time::timeout(HANG_BOUND, held.reached())
        .await
        .expect("the top-up to publish");
    tokio::time::timeout(HANG_BOUND, bob.send(bob.new_key(), &room, "now", &[]))
        .await
        .expect("the send waited for the held publish")
        .unwrap();
    held.release();
    stop.send(true).unwrap();
    runner.join().await;
}

/// Bead mimid-1wgh.177.1.40.11 (regression; decision mimid-1wgh.184): a
/// user's send does not wait for an attachment the same user is
/// uploading, because the store uploads before it takes the agent's
/// lock. Before, the upload ran under it, inside the agent's send.
#[tokio::test]
async fn a_send_completes_while_an_upload_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB]).await;
    let blobs = mimid_agent_store::blobs::BlobStore::open(dir.path().join("bob-blobs")).unwrap();
    let bob = Arc::new(
        Store::new(
            device(&server, BOB, dir.path(), "bob").await,
            InvitePolicy::Any,
        )
        .with_blobs(blobs),
    );
    bob.open_database().await.unwrap();
    let room = bob.new_key();
    bob.create_room(room.clone(), "r", &[]).await.unwrap();
    sync(&bob).await;
    let blob = bob.put_blob(b"a file").unwrap();
    let mut held = bob.provider().hold_next(OpKind::Upload);
    let uploading = tokio::spawn({
        let bob = Arc::clone(&bob);
        let room = room.clone();
        async move {
            let file = mimid_agent_store::action::OutgoingFile::new(
                blob.id.to_string(),
                "text/plain",
                "a.txt",
            );
            bob.send(bob.new_key(), &room, "", &[file]).await
        }
    });
    tokio::time::timeout(HANG_BOUND, held.reached())
        .await
        .expect("the send to upload");
    tokio::time::timeout(HANG_BOUND, bob.send(bob.new_key(), &room, "now", &[]))
        .await
        .expect("the send waited for the held upload")
        .unwrap();
    held.release();
    let sent = tokio::time::timeout(HANG_BOUND, uploading)
        .await
        .expect("the send with the file")
        .unwrap()
        .unwrap();
    assert_eq!(sent.attachments.len(), 1);
}

/// A KeyPackage of bob's handed out to alice's invite: the provider's
/// `Changed` naming `KeyPackage` makes bob's next top-up list, learn it
/// is gone, and publish one in its place (findings log F17); a top-up
/// before it, with nothing changed, lists nothing.
#[tokio::test]
async fn a_key_package_handed_out_is_topped_up_after_changed() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = store_over(
        device(&server, BOB, dir.path(), "bob").await,
        InvitePolicy::Never,
    )
    .await;
    sync(&bob).await;
    for _ in 0..2 {
        bob.top_up_key_packages(2).await;
        bob.provider().barrier().await.unwrap();
    }
    let lists = sent(&bob, OpKind::ListKeyPackages);
    let publishes = sent(&bob, OpKind::PublishKeyPackage);
    bob.top_up_key_packages(2).await;
    assert_eq!(
        sent(&bob, OpKind::ListKeyPackages),
        lists,
        "nothing changed"
    );
    assert_eq!(bob.agent().lock().await.key_packages_outstanding(), 2);

    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();

    bob.provider().barrier().await.unwrap();
    bob.top_up_key_packages(2).await;
    assert_eq!(sent(&bob, OpKind::ListKeyPackages), lists + 1);
    assert_eq!(sent(&bob, OpKind::PublishKeyPackage), publishes + 1);
    assert_eq!(bob.agent().lock().await.key_packages_outstanding(), 2);
}

/// KeyPackages that end within the renewal lead are destroyed at the
/// provider and replaced before their `not_after`, so a user whose set
/// was published at once is never left with none claimable until the
/// provider's sweep (bead mimid-hehk.320); fresh ones are not touched,
/// even with a lead longer than half their lifetime. Before the fix
/// nothing renewed them.
///
/// Oracles: the agent's own KeyPackage lifetime, OpenMLS's default of
/// 84 days (mimi-mls `# Limitations`), so ten minutes short of it is
/// within an hour's lead of the end; and the account's KeyPackages as
/// the provider lists them.
#[tokio::test]
async fn key_packages_near_their_end_are_replaced_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB]).await;
    let bob = store_over(
        device(&server, BOB, dir.path(), "bob").await,
        InvitePolicy::Never,
    )
    .await;
    bob.top_up_key_packages(2).await;
    let old = bob.provider().key_package_ids().await.unwrap();
    assert_eq!(old.ids().len(), 2);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let lead = Duration::from_secs(60 * 60);
    let a_year = Duration::from_secs(365 * 24 * 60 * 60);
    assert_eq!(bob.retire_expiring_key_packages(now, lead).await, 0);
    assert_eq!(
        bob.retire_expiring_key_packages(now, a_year).await,
        0,
        "a fresh KeyPackage was retired: the lead is not capped"
    );

    let near_the_end = now + 84 * 24 * 60 * 60 - 10 * 60;
    assert_eq!(
        bob.retire_expiring_key_packages(near_the_end, lead).await,
        2,
        "KeyPackages within the lead of their end were not retired"
    );
    assert_eq!(sent(&bob, OpKind::DestroyKeyPackage), 2);
    assert_eq!(bob.agent().lock().await.key_packages_outstanding(), 0);
    bob.top_up_key_packages(2).await;
    let new = bob.provider().key_package_ids().await.unwrap();
    assert_eq!(new.ids().len(), 2, "the provider holds old and new ones");
    assert!(
        new.ids().iter().all(|id| !old.ids().contains(id)),
        "an old KeyPackage is still at the provider"
    );
    assert_eq!(bob.agent().lock().await.key_packages_outstanding(), 2);
}

/// bob, a store that joins invites only from people he allowed
/// (`InvitePolicy::FromAllowed`), in a room of his own, and alice, with
/// alice's invite to another room left pending at bob. The key of bob's
/// own room and the invite's room URI.
async fn bob_and_alice_with_a_pending_invite(
    server: &Server,
    dir: &Path,
) -> (Arc<Store>, Agent, String, String) {
    let bob = Arc::new(
        store_over(
            device(server, BOB, dir, "bob").await,
            InvitePolicy::FromAllowed,
        )
        .await,
    );
    let own = bob.new_key();
    bob.create_room(own.clone(), "own", &[]).await.unwrap();
    bob.top_up_key_packages(2).await;
    let mut alice = device(server, ALICE, dir, "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let mut watch = server.changes.watch(&bob);
    watch
        .until("alice's invite to be pending at bob", async || {
            let report = bob.sync().await.unwrap();
            if report.pending_invites.is_empty() {
                Outcome::Waiting
            } else {
                Outcome::Ready(())
            }
        })
        .await;
    let invite_room = bob.state().invites[0]
        .room
        .clone()
        .expect("the invite's room");
    (bob, alice, own, invite_room)
}

/// [`bob_and_alice_with_a_pending_invite`] without the alice and room
/// the tests that only answer or weigh the invite do not need.
async fn bob_with_a_pending_invite(server: &Server, dir: &Path) -> (Arc<Store>, String) {
    let (bob, _alice, own, _room) = bob_and_alice_with_a_pending_invite(server, dir).await;
    (bob, own)
}

/// Bead mimid-1wgh.177.1.40.7 (regression): the sync reads the Consent
/// records it weighs a pending invite against from a cache, listed
/// before it takes the agent and only on the Consent notice, so a slow
/// `ListConsent` does not keep a user's send waiting, and syncs with
/// nothing new send none. Before, every sync with an invite pending
/// listed them under the agent's lock.
#[tokio::test]
async fn a_send_completes_while_a_consent_list_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (bob, own) = bob_with_a_pending_invite(&server, dir.path()).await;

    bob.provider().barrier().await.unwrap();
    sync(&bob).await;
    let listed = sent(&bob, OpKind::ListConsent);
    for _ in 0..IDLE {
        bob.provider().barrier().await.unwrap();
        sync(&bob).await;
    }
    assert_eq!(sent(&bob, OpKind::ListConsent), listed, "idle syncs listed");
    assert_eq!(bob.state().invites.len(), 1, "the invite stays pending");

    bob.provider().mark_changed(Notice::Consent);
    let mut held = bob.provider().hold_next(OpKind::ListConsent);
    let syncing = tokio::spawn({
        let bob = Arc::clone(&bob);
        async move { bob.sync().await.map(drop) }
    });
    tokio::time::timeout(HANG_BOUND, held.reached())
        .await
        .expect("the sync to list the Consent records");
    tokio::time::timeout(HANG_BOUND, bob.send(bob.new_key(), &own, "now", &[]))
        .await
        .expect("the send waited for the held ListConsent")
        .unwrap();
    held.release();
    syncing.await.unwrap().unwrap();
    assert_eq!(sent(&bob, OpKind::ListConsent), listed + 1);
}

/// The decisions FromAllowed weighs an invite against, by scope
/// (decision mimid-1wgh.369).
#[derive(Debug, Clone, Copy)]
enum Decision {
    AnyGrant,
    ThisGrant,
    OtherGrant,
    AnyGrantThenThisRevoke,
    AnyGrantThenOtherRevoke,
    AnyRevokeThenThisGrant,
}

async fn invite_is_joined_with(decision: Decision) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (bob, _own) = bob_with_a_pending_invite(&server, dir.path()).await;
    let invite = bob.state().invites[0].clone();
    let room = invite.room.clone().expect("the invite's room");
    match decision {
        Decision::AnyGrant => bob.allow(ALICE).await.unwrap(),
        Decision::ThisGrant => bob.allow_in_room(ALICE, &room).await.unwrap(),
        Decision::OtherGrant => {
            bob.allow_in_room(ALICE, &format!("{room}-other"))
                .await
                .unwrap();
        }
        Decision::AnyGrantThenThisRevoke => {
            bob.allow(ALICE).await.unwrap();
            bob.deny_in_room(ALICE, &room).await.unwrap();
        }
        Decision::AnyGrantThenOtherRevoke => {
            bob.allow(ALICE).await.unwrap();
            bob.deny_in_room(ALICE, &format!("{room}-other"))
                .await
                .unwrap();
        }
        Decision::AnyRevokeThenThisGrant => {
            bob.deny(ALICE).await.unwrap();
            bob.allow_in_room(ALICE, &room).await.unwrap();
        }
    }
    sync(&bob).await;
    bob.state().invites.is_empty()
}

#[tokio::test]
async fn from_allowed_matches_the_invites_effective_decision() {
    assert!(invite_is_joined_with(Decision::AnyGrant).await);
    assert!(invite_is_joined_with(Decision::ThisGrant).await);
    assert!(!invite_is_joined_with(Decision::OtherGrant).await);
    assert!(!invite_is_joined_with(Decision::AnyGrantThenThisRevoke).await);
    assert!(invite_is_joined_with(Decision::AnyGrantThenOtherRevoke).await);
    assert!(invite_is_joined_with(Decision::AnyRevokeThenThisGrant).await);
}

/// Answering a room request with the one-argument `deny` writes that
/// room's revoke, which beats an older any-room grant: the invite stays
/// pending even though the any-room grant remains (decision
/// mimid-1wgh.369).
#[tokio::test]
async fn deny_answers_a_room_request_over_an_older_any_room_grant() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (bob, mut alice, _own, room) =
        bob_and_alice_with_a_pending_invite(&server, dir.path()).await;
    // Alice's automatic first-invite request is outstanding. Clear it,
    // then make the older any-room grant this test needs, then ask at
    // the room's scope again.
    bob.deny_in_room(ALICE, &room).await.unwrap();
    bob.allow(ALICE).await.unwrap();
    alice.request_consent_in_room(BOB, &room).await.unwrap();
    bob.provider().barrier().await.unwrap();
    bob.provider().mark_changed(Notice::Consent);

    let records = bob.consents_now().await.unwrap();
    assert!(
        records.iter().any(|record| {
            record.requester == ALICE
                && record.target == BOB
                && record.room.is_none()
                && record.decision.as_deref() == Some("grant")
        }),
        "{records:#?}"
    );
    assert!(
        records.iter().any(|record| {
            record.requester == ALICE
                && record.target == BOB
                && record.room.as_deref() == Some(room.as_str())
                && record.requested
        }),
        "{records:#?}"
    );

    bob.deny(ALICE).await.unwrap();
    let records = bob.consents_now().await.unwrap();
    assert!(
        records.iter().any(|record| {
            record.requester == ALICE
                && record.target == BOB
                && record.room.is_none()
                && record.decision.as_deref() == Some("grant")
        }),
        "the any-room grant stays: {records:#?}"
    );
    assert!(
        records.iter().any(|record| {
            record.requester == ALICE
                && record.target == BOB
                && record.room.as_deref() == Some(room.as_str())
                && !record.requested
                && record.decision.as_deref() == Some("revoke")
        }),
        "the room request was answered at its scope: {records:#?}"
    );

    sync(&bob).await;
    assert_eq!(bob.state().invites.len(), 1);
    assert_eq!(
        bob.state().invites[0].room.as_deref(),
        Some(room.as_str()),
        "the room revoke beats the any-room grant"
    );
}

/// Bead mimid-1wgh.177.1.40.7: `Store::consents` and `Store::devices`
/// ask the provider without the agent's lock, so a send completes while
/// either is on its way; and a decision the user makes is listed at the
/// next read, not served from the cache.
#[tokio::test]
async fn consents_and_devices_do_not_hold_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (bob, own) = bob_with_a_pending_invite(&server, dir.path()).await;

    for (kind, call) in [
        (OpKind::ListConsent, "consents"),
        (OpKind::ListClients, "devices"),
    ] {
        bob.provider().mark_changed(Notice::Consent);
        let mut held = bob.provider().hold_next(kind);
        let reading = tokio::spawn({
            let bob = Arc::clone(&bob);
            async move {
                if call == "consents" {
                    bob.consents().await.map(drop)
                } else {
                    bob.devices().await.map(drop)
                }
            }
        });
        tokio::time::timeout(HANG_BOUND, held.reached())
            .await
            .unwrap_or_else(|_| panic!("{call} to ask the provider"));
        tokio::time::timeout(HANG_BOUND, bob.send(bob.new_key(), &own, call, &[]))
            .await
            .unwrap_or_else(|_| panic!("the send waited for {call}"))
            .unwrap();
        held.release();
        reading.await.unwrap().unwrap();
    }

    let granted = |records: &[mimid_agent_core::ConsentRecord]| {
        records
            .iter()
            .any(|r| r.requester == ALICE && r.decision.as_deref() == Some("grant"))
    };
    assert!(!granted(&bob.consents().await.unwrap()));
    bob.allow(ALICE).await.unwrap();
    assert!(granted(&bob.consents().await.unwrap()));
}
