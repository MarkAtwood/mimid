//! A block of this device's that has not come back from the self room
//! yet is not lifted by an older unblock from another device
//! (docs/design/self-room.md §9; bead mimid-7n7n.23.18; decision
//! mimid-1wgh.258), on one in-process mimid server with accounts for
//! alice and bob:
//!
//! - device A migrates its block of bob while B's snapshot, holding an
//!   unblock of bob that the hub took before A's migration message,
//!   reaches A first; a message bob sent in between is dropped on A;
//! - the same for a block made on A as an ordinary action, queued just
//!   before B's unblock op reaches A;
//! - once A's own message comes back, A's register and record agree:
//!   bob is blocked, and nothing waits for an echo;
//! - the queue, coalesced per sync round (bug mimid-pdcx): a bulk change
//!   goes in as few messages as `MAX_OPS_PER_MESSAGE` allows, and an op
//!   superseded in the same round is not sent, the holds waiting for the
//!   message that carries each key's last op.
//!
//! Oracles: the hub's order (B's unblock and bob's message are taken
//! before A sends its block, so under last-writer-wins A's block wins:
//! decision mimid-1wgh.232); the store's report of messages dropped
//! from a blocked sender; bob's message text, which A must not hold;
//! the count of application messages the server holds in the self room.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_core::{Agent, AgentConfig, HostOptions};
use mimid_agent_store::record::Sender;
use mimid_agent_store::self_state::codec::{Block, Contact, MAX_OPS_PER_MESSAGE, Op, Version};
use mimid_agent_store::self_state::merge::Key;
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
use mimid_server::store::FanoutKind;
use mimid_server::stream::{self, StreamOptions};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";

/// What bob sends while A's block is on its way.
const IN_THE_WINDOW: &str = "sent in the window";

/// A running server: its base URL, its store and a token per user.
struct Server {
    base: String,
    store: mimid_server::store::Store,
    tokens: BTreeMap<&'static str, String>,
    /// What a wait is woken by.
    changes: common::Changes,
}

/// a.example's stack as mimid-server's `main.rs` wires it, on
/// `127.0.0.1:0`, with accounts for alice and bob (as
/// self_state_apply.rs).
async fn server(dir: &Path) -> Server {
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
    for user in [ALICE, BOB] {
        let account = store.create_account(&domain, user, 1).await.unwrap();
        // This test is not about the provider's consent policy
        // (decision mimid-1wgh.369): keep pre-0040 implicit behaviour
        // so its invitations need no consent exchange.
        store
            .set_consent_mode(user, mimid_server::store::ConsentMode::Implicit)
            .await
            .unwrap();
        let token = store.issue_token(&account, 2).await.unwrap();
        tokens.insert(user, token.expose_secret());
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
    let app = router(directory(&base), hub, follower).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        base: base_text,
        store,
        tokens,
        changes,
    }
}

async fn agent(server: &Server, user: &'static str, dir: &Path, name: &str) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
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

/// alice's device `name`, with `[self_room] enabled` as `enabled`; a
/// snapshot for a new leaf goes at once.
async fn device(server: &Server, dir: &Path, name: &str, enabled: bool) -> Store {
    let mut agent = agent(server, ALICE, dir, name).await;
    agent.set_self_room_enabled(enabled);
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store.set_snapshot_jitter(Duration::ZERO);
    store
}

/// Syncs `store` until `ready` holds, woken by the server or by what it
/// wrote; every sync's report must be free of problems.
async fn settle(
    server: &Server,
    what: &str,
    store: &Store,
    mut ready: impl AsyncFnMut() -> common::Outcome<()>,
) {
    let mut watch = server.changes.watch(store);
    watch
        .until(what, async || {
            let report = store.sync().await.unwrap();
            assert!(report.problems.is_empty(), "{what}: {:?}", report.problems);
            ready().await
        })
        .await;
}

/// How many application messages the server holds in `room`.
async fn sent_into(server: &Server, room: &str) -> usize {
    server
        .store
        .follower_events(ALICE, room, 0, 100_000)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == FanoutKind::Application)
        .count()
}

/// bob, as a plain agent, in a room he hosts with alice's device `a`,
/// which joins it from his invite: bob and the room's URI.
async fn bob_and_a_room(server: &Server, dir: &Path, a: &Store) -> (Agent, String) {
    a.agent()
        .lock()
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    let mut bob = agent(server, BOB, dir, "bob").await;
    let room = bob.host_room(&HostOptions::named("r")).await.unwrap();
    bob.invite(&room, ALICE).await.unwrap();
    settle(server, "A in bob's room", a, async || {
        if a.state().room_of_uri(&room).is_some() {
            common::Outcome::Ready(())
        } else {
            common::Outcome::Waiting
        }
    })
    .await;
    (bob, room)
}

/// The key of `store`'s person record of `user`, made if there is none.
fn person(store: &Store, user: &str) -> String {
    let found = store.state().person_of_user(user).cloned();
    found.unwrap_or_else(|| store.add_person(store.new_key(), user, None).key)
}

/// Whether `store` holds a message from bob with `body`.
fn holds_from_bob(store: &Store, body: &str) -> bool {
    store
        .state()
        .messages
        .values()
        .any(|m| m.sender == Sender::User(BOB.to_owned()) && m.body == body)
}

/// The block/ register of `user` in `store`'s self-state table.
fn block_register(store: &Store, user: &str) -> Option<bool> {
    let table = store.self_state();
    match &table.get(&Key::Block(user.to_owned()))?.entry {
        Op::Block(block) => Some(block.blocked),
        _ => None,
    }
}

/// B blocks bob and then lifts it, both sent into the self room, and
/// syncs until both have come back to it.
async fn b_blocks_and_unblocks_bob(server: &Server, b: &Store) {
    let key = person(b, BOB);
    assert!(b.block_person(&key, true));
    assert!(b.block_person(&key, false));
    settle(server, "B's unblock of bob echoed on B", b, async || {
        if b.state().self_state_queue.is_empty() && block_register(b, BOB) == Some(false) {
            common::Outcome::Ready(())
        } else {
            common::Outcome::Waiting
        }
    })
    .await;
}

/// bob's message in `room` is at the server, after everything B sent.
/// bob first reads what came, B's join of the room among it, so that he
/// sends in the room's current epoch.
async fn bob_sends(server: &Server, bob: &mut Agent, room: &str) {
    let before = sent_into(server, room).await;
    loop {
        while !bob.poll().await.unwrap().is_empty() {}
        match bob.send_text(room, IN_THE_WINDOW).await {
            Ok(_) => break,
            // A Commit bob had not read yet: read it and send again.
            Err(mimid_agent_core::AgentError::Refused { reason, .. })
                if reason == "epochTooOld" => {}
            Err(error) => panic!("bob's message: {error}"),
        }
    }
    assert!(sent_into(server, room).await > before, "taken by the hub");
}

/// Syncs A until its own block of bob has come back and settled its
/// register, checking at every sync that bob's message was not kept;
/// how many messages from blocked senders the syncs dropped.
async fn until_echoed(server: &Server, a: &Store) -> usize {
    let mut dropped = 0;
    let mut watch = server.changes.watch(a);
    watch
        .until("A's block of bob echoed on A", async || {
            let report = a.sync().await.unwrap();
            assert!(report.problems.is_empty(), "{:?}", report.problems);
            dropped += report.blocked;
            if holds_from_bob(a, IN_THE_WINDOW) {
                return common::Outcome::Refuted("bob's message was kept on A".into());
            }
            if !a.state().is_blocked(BOB) {
                return common::Outcome::Refuted("bob is unblocked on A".into());
            }
            if block_register(a, BOB) == Some(true) && a.state().unechoed_ops.is_empty() {
                common::Outcome::Ready(())
            } else {
                common::Outcome::Waiting
            }
        })
        .await;
    dropped
}

/// §9 (bead mimid-7n7n.23.18): A blocked bob before it had a self room.
/// B, in the self room first, blocked bob and lifted it. A joins B's
/// self room; B sees A's new leaf and sends a snapshot holding the
/// unblock; then bob writes to alice. A's first sync migrates its block
/// and, before the migration message's echo, merges B's snapshot: bob's
/// message is dropped, and bob stays blocked throughout. After the echo
/// the register holds A's block and agrees with the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_migrated_block_holds_against_an_older_snapshot_before_its_echo() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    // A, off: in bob's room, no self room, bob blocked here only.
    let a = device(&server, dir, "a", false).await;
    let (mut bob, room) = bob_and_a_room(&server, dir, &a).await;
    assert!(a.block_person(&person(&a, BOB), true));
    assert!(a.state().self_state_queue.is_empty(), "nothing queued");

    // B makes the self room and lifts a block of bob there.
    let b = device(&server, dir, "b", true).await;
    let mut self_room = None;
    settle(&server, "B in its self room, recorded", &b, async || {
        self_room = b.agent().lock().await.self_room();
        let Some(uri) = &self_room else {
            return common::Outcome::Waiting;
        };
        let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
        let recorded = chats.iter().any(|chat| &chat.room_id == uri);
        if recorded && b.state().self_room_migration.done && b.self_room_live() {
            common::Outcome::Ready(())
        } else {
            common::Outcome::Waiting
        }
    })
    .await;
    let self_room = self_room.unwrap();
    b_blocks_and_unblocks_bob(&server, &b).await;

    // A's agent joins the self room, its store not told yet: A has not
    // migrated, and sees only what comes after its join.
    {
        let mut agent = a.agent().lock().await;
        agent.set_self_room_enabled(true);
        let joined = agent.join_own_rooms().await.unwrap();
        assert!(joined.failed.is_empty(), "{:?}", joined.failed);
        assert_eq!(agent.self_room().as_deref(), Some(self_room.as_str()));
    }
    assert!(!a.state().self_room_migration.done);

    // B sees A's leaf and sends its snapshot, unblock of bob included.
    let before = sent_into(&server, &self_room).await;
    settle(&server, "B's snapshot for A's leaf", &b, async || {
        let sent = sent_into(&server, &self_room).await > before;
        if sent && b.state().self_room_watch.due.is_none() {
            common::Outcome::Ready(())
        } else {
            common::Outcome::Waiting
        }
    })
    .await;
    bob_sends(&server, &mut bob, &room).await;

    let dropped = until_echoed(&server, &a).await;
    assert!(a.state().self_room_migration.done);
    assert!(
        dropped >= 1,
        "bob's message was dropped as from a blocked sender"
    );
    assert!(!holds_from_bob(&a, IN_THE_WINDOW));
    // Register and record agree, and stay so.
    a.sync().await.unwrap();
    assert_eq!(block_register(&a, BOB), Some(true));
    assert!(a.state().is_blocked(BOB));
}

/// The same window for an ordinary block (decision mimid-1wgh.258): A,
/// in the self room, blocks bob just as B lifts a block of bob; B's
/// unblock and then bob's message reach the hub before A's block is
/// sent. A's next sync merges B's unblock before its own block's echo:
/// bob's message is dropped and bob stays blocked; after the echo the
/// register and the record agree.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_block_holds_against_an_older_unblock_before_its_echo() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = device(&server, dir, "a", true).await;
    let (mut bob, room) = bob_and_a_room(&server, dir, &a).await;
    settle(&server, "A in its self room, migrated", &a, async || {
        let in_one = a.agent().lock().await.self_room().is_some();
        if in_one && a.self_room_live() && a.state().self_state_queue.is_empty() {
            common::Outcome::Ready(())
        } else {
            common::Outcome::Waiting
        }
    })
    .await;
    let self_room = a.agent().lock().await.self_room().unwrap();
    let b = device(&server, dir, "b", true).await;
    settle(&server, "B in A's self room, migrated", &b, async || {
        let joined = b.agent().lock().await.self_room();
        if joined.as_deref() == Some(self_room.as_str())
            && b.state().self_room_migration.done
            && b.state().self_state_queue.is_empty()
        {
            common::Outcome::Ready(())
        } else {
            common::Outcome::Waiting
        }
    })
    .await;

    // B's block and unblock reach the hub; A, not synced since, blocks
    // bob, and its block waits in the queue.
    b_blocks_and_unblocks_bob(&server, &b).await;
    let key = person(&a, BOB);
    assert!(!a.state().is_blocked(BOB));
    assert!(a.block_person(&key, true));
    assert_eq!(a.state().self_state_queue.len(), 1, "A's block, queued");
    bob_sends(&server, &mut bob, &room).await;

    let dropped = until_echoed(&server, &a).await;
    assert!(
        dropped >= 1,
        "bob's message was dropped as from a blocked sender"
    );
    assert!(!holds_from_bob(&a, IN_THE_WINDOW));
    a.sync().await.unwrap();
    assert_eq!(block_register(&a, BOB), Some(true));
    assert!(a.state().is_blocked(BOB));
}

// Bead mimid-7n7n.23.19 (decision mimid-1wgh.259): the rule above for
// every register. While this device has an op for a key queued or not
// yet echoed, a merged entry for that key, this device's own older echo
// among them, goes into the table and is not applied to the records.

const CAROL: &str = "mimi://a.example/u/carol";

/// Device A of alice's, in its self room, its migration sent.
async fn a_in_its_self_room(server: &Server, dir: &Path) -> Store {
    let a = device(server, dir, "a", true).await;
    settle(server, "A in its self room, migrated", &a, async || {
        let in_one = a.agent().lock().await.self_room().is_some();
        if in_one
            && a.self_room_live()
            && a.state().self_room_migration.done
            && a.state().self_state_queue.is_empty()
        {
            common::Outcome::Ready(())
        } else {
            common::Outcome::Waiting
        }
    })
    .await;
    a
}

/// Syncs A once, which sends what it queued, and waits, without syncing
/// again, until alice's view of her self room at the server holds it:
/// the next sync's delivery then carries its echo.
async fn send_and_wait_at_server(server: &Server, a: &Store) {
    let self_room = a.agent().lock().await.self_room().unwrap();
    let before = sent_into(server, &self_room).await;
    assert!(!a.state().self_state_queue.is_empty(), "something to send");
    let report = a.sync().await.unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert!(a.state().self_state_queue.is_empty(), "sent");
    let mut watch = server.changes.watch_server();
    watch
        .until("A's message at the server", async || {
            if sent_into(server, &self_room).await > before {
                common::Outcome::Ready(())
            } else {
                common::Outcome::Waiting
            }
        })
        .await;
}

/// The contact/ register of `user` in `store`'s table: present, and the
/// name.
fn contact_register(store: &Store, user: &str) -> Option<(bool, Option<String>)> {
    let table = store.self_state();
    match &table.get(&Key::Contact(user.to_owned()))?.entry {
        Op::Contact(contact) => Some((contact.present, contact.name.clone())),
        _ => None,
    }
}

/// The display name of `store`'s person record of `user`; `None` with no
/// record.
fn shown_name(store: &Store, user: &str) -> Option<Option<String>> {
    let state = store.state();
    let key = state.person_of_user(user)?;
    Some(state.people.get(key)?.display_name.clone())
}

/// Syncs A until `settled` holds and nothing of A's is queued, checking
/// at every sync that `kept` holds.
async fn until_settled(
    server: &Server,
    a: &Store,
    what: &str,
    settled: impl Fn(&Store) -> bool,
    kept: impl Fn(&Store) -> Result<(), String>,
) {
    let mut watch = server.changes.watch(a);
    watch
        .until(what, async || {
            let report = a.sync().await.unwrap();
            assert!(report.problems.is_empty(), "{:?}", report.problems);
            if let Err(why) = kept(a) {
                return common::Outcome::Refuted(why);
            }
            if settled(a) && a.state().self_state_queue.is_empty() {
                common::Outcome::Ready(())
            } else {
                common::Outcome::Waiting
            }
        })
        .await;
}

/// Two renames on A, the second made after the first was sent and
/// before its echo: the sync that merges the first echo leaves the
/// record at the second name, and it never shows the first again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_rename_holds_against_the_first_ones_echo() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = a_in_its_self_room(&server, dir).await;
    let key = a.add_person(a.new_key(), CAROL, None).key;
    until_settled(
        &server,
        &a,
        "A's add of carol echoed",
        |a| contact_register(a, CAROL).is_some(),
        |_| Ok(()),
    )
    .await;

    assert!(a.rename_person(&key, Some("X".into())));
    send_and_wait_at_server(&server, &a).await;
    assert!(a.rename_person(&key, Some("Y".into())));
    // Merges X's echo, then sends Y.
    let report = a.sync().await.unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert_eq!(
        contact_register(&a, CAROL),
        Some((true, Some("X".into()))),
        "X's echo was merged"
    );
    assert_eq!(shown_name(&a, CAROL), Some(Some("Y".into())));

    let y = |a: &Store| {
        let shown = shown_name(a, CAROL);
        if shown == Some(Some("Y".into())) {
            Ok(())
        } else {
            Err(format!("carol shows {shown:?} after Y"))
        }
    };
    until_settled(
        &server,
        &a,
        "A's rename to Y echoed",
        |a| contact_register(a, CAROL) == Some((true, Some("Y".into()))),
        y,
    )
    .await;
    a.sync().await.unwrap();
    assert_eq!(shown_name(&a, CAROL), Some(Some("Y".into())));
}

/// An add and then a forget on A, the forget made after the add was
/// sent and before its echo: the add's echo does not bring the contact
/// back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forget_holds_against_the_adds_echo() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = a_in_its_self_room(&server, dir).await;
    let key = a.add_person(a.new_key(), CAROL, Some("Carol".into())).key;
    send_and_wait_at_server(&server, &a).await;
    assert!(a.forget_person(&key).is_some());
    let report = a.sync().await.unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert_eq!(
        contact_register(&a, CAROL),
        Some((true, Some("Carol".into()))),
        "the add's echo was merged"
    );
    assert_eq!(shown_name(&a, CAROL), None, "carol stays forgotten");

    let gone = |a: &Store| match shown_name(a, CAROL) {
        None => Ok(()),
        Some(name) => Err(format!("carol is back, as {name:?}")),
    };
    until_settled(
        &server,
        &a,
        "A's forget of carol echoed",
        |a| contact_register(a, CAROL) == Some((false, None)),
        gone,
    )
    .await;
    a.sync().await.unwrap();
    assert_eq!(shown_name(&a, CAROL), None);
}

/// Entries from another device, older than A's queued ops for the same
/// keys, are merged and not applied, for a name and for a block alike:
/// A's rename is not undone by an older name, and A's unblock is not
/// undone by an older block while it is on its way (decision
/// mimid-1wgh.258 held only unblocks). Once A's own ops come back, record
/// and register agree: on A's name, which is newer, and on the other
/// device's block, which A's unblock was made without seeing and so does
/// not lift (decision mimid-1wgh.350).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_entry_from_another_device_waits_for_this_devices_op() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = a_in_its_self_room(&server, dir).await;
    let key = a.add_person(a.new_key(), CAROL, None).key;
    assert!(a.block_person(&key, true));
    until_settled(
        &server,
        &a,
        "A's add and block of carol echoed",
        |a| block_register(a, CAROL) == Some(true) && contact_register(a, CAROL).is_some(),
        |_| Ok(()),
    )
    .await;

    assert!(a.rename_person(&key, Some("Mine".into())));
    assert!(a.block_person(&key, false));
    // Another device's entries, which the hub took after A's earlier
    // ops and before these.
    let held = {
        let table = a.self_state();
        [Key::Contact(CAROL.into()), Key::Block(CAROL.into())]
            .iter()
            .map(|key| table.get(key).unwrap().version().accepted_at)
            .max()
            .unwrap()
    };
    let older = Version {
        accepted_at: held + 1,
        message_id: mimi_content::MessageId([0xb0; 32]),
    };
    let _ = a.apply_self_state(
        older,
        &[
            Op::Contact(Contact {
                user: CAROL.into(),
                present: true,
                name: Some("Theirs".into()),
                base: None,
            }),
            Op::Block(Block {
                user: CAROL.into(),
                blocked: true,
                base: None,
            }),
        ],
    );
    assert_eq!(shown_name(&a, CAROL), Some(Some("Mine".into())));
    assert!(!a.state().is_blocked(CAROL), "A's unblock holds");

    let mine = |a: &Store| {
        let shown = shown_name(a, CAROL);
        if shown != Some(Some("Mine".into())) {
            return Err(format!("carol shows {shown:?}"));
        }
        let pending = a.state().op_pending(&Key::Block(CAROL.into()));
        if pending && a.state().is_blocked(CAROL) {
            return Err("carol is blocked before A's unblock came back".into());
        }
        Ok(())
    };
    until_settled(
        &server,
        &a,
        "A's rename and unblock of carol echoed",
        |a| {
            contact_register(a, CAROL) == Some((true, Some("Mine".into())))
                && !a.state().op_pending(&Key::Block(CAROL.into()))
        },
        mine,
    )
    .await;
    assert_eq!(block_register(&a, CAROL), Some(true), "the block wins");
    assert!(a.state().is_blocked(CAROL), "and the record agrees");
}

// Bug mimid-pdcx: the queue is coalesced per sync round. Each key's
// last op goes, packed into as few Ops messages as MAX_OPS_PER_MESSAGE
// and the snapshot budget allow, and the holds of decision
// mimid-1wgh.259 wait for the message carrying that last op.

/// How many contacts the bulk test adds: past two full messages.
const BULK: usize = 2 * MAX_OPS_PER_MESSAGE + 10;

/// A bulk change (BULK adds, as a contact import makes) goes into the
/// self room in ceil(BULK / MAX_OPS_PER_MESSAGE) messages, not one per
/// add, and every add settles.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bulk_change_goes_in_few_messages() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = a_in_its_self_room(&server, dir).await;
    let self_room = a.agent().lock().await.self_room().unwrap();
    let before = sent_into(&server, &self_room).await;
    for i in 0..BULK {
        a.add_person(
            a.new_key(),
            &format!("mimi://flood.example/u/p{i}"),
            Some(format!("Person {i}")),
        );
    }
    assert_eq!(a.state().self_state_queue.len(), BULK, "one entry per add");
    until_settled(
        &server,
        &a,
        "every add echoed",
        |a| a.state().unechoed_ops.is_empty(),
        |_| Ok(()),
    )
    .await;
    let sent = sent_into(&server, &self_room).await - before;
    assert_eq!(sent, BULK.div_ceil(MAX_OPS_PER_MESSAGE), "messages sent");
    let table = a.self_state();
    for i in [0, BULK / 2, BULK - 1] {
        let user = format!("mimi://flood.example/u/p{i}");
        assert!(table.get(&Key::Contact(user)).is_some(), "p{i} merged");
    }
}

/// A block, a rename and an unblock of carol on A in one round go as
/// one message holding the rename and the unblock: the block is
/// superseded and not sent. Both keys wait for that one message; the
/// record shows the unblock and the name throughout, and register and
/// record agree once it comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_superseded_in_one_round_are_not_sent() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir).await;
    let a = a_in_its_self_room(&server, dir).await;
    let key = a.add_person(a.new_key(), CAROL, None).key;
    until_settled(
        &server,
        &a,
        "A's add of carol echoed",
        |a| contact_register(a, CAROL).is_some() && a.state().unechoed_ops.is_empty(),
        |_| Ok(()),
    )
    .await;
    let self_room = a.agent().lock().await.self_room().unwrap();
    let before = sent_into(&server, &self_room).await;

    assert!(a.block_person(&key, true));
    assert!(a.rename_person(&key, Some("X".into())));
    assert!(a.block_person(&key, false));
    send_and_wait_at_server(&server, &a).await;
    assert_eq!(
        sent_into(&server, &self_room).await - before,
        1,
        "one message"
    );
    {
        let state = a.state();
        let block = state.unechoed_ops.get(&format!("block/{CAROL}"));
        let contact = state.unechoed_ops.get(&format!("contact/{CAROL}"));
        assert!(block.is_some(), "the unblock waits for its echo");
        assert_eq!(block, contact, "both wait for the one message");
        assert_eq!(state.unechoed_ops.len(), 2);
    }
    let shown = |a: &Store| {
        if a.state().is_blocked(CAROL) {
            return Err("carol is blocked".to_owned());
        }
        match shown_name(a, CAROL) {
            Some(Some(name)) if name == "X" => Ok(()),
            other => Err(format!("carol shows {other:?}")),
        }
    };
    until_settled(
        &server,
        &a,
        "A's rename and unblock of carol echoed",
        |a| {
            block_register(a, CAROL) == Some(false)
                && contact_register(a, CAROL) == Some((true, Some("X".into())))
                && a.state().unechoed_ops.is_empty()
        },
        shown,
    )
    .await;
    // One message carried both: the registers hold its version.
    {
        let table = a.self_state();
        let block = table.get(&Key::Block(CAROL.into())).unwrap().version();
        let contact = table.get(&Key::Contact(CAROL.into())).unwrap().version();
        assert_eq!(block, contact, "carried by one message");
    }
    assert_eq!(sent_into(&server, &self_room).await - before, 1);
}
