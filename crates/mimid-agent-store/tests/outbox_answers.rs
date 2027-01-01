//! What the outbox does with each kind of answer to an entry it sends
//! again (decision mimid-1wgh.349; bead mimid-xnj3), through bob's store
//! over his agent and a real in-process hub:
//!
//! - a method error the provider gives for good (`invalidArguments`, as
//!   for an external Commit into a room whose Chat was unbound): the entry
//!   is dropped, the group the external Commit made is deleted, the user
//!   is told (an `Event::Problem`, in the sync's report), and the next
//!   sync succeeds without sending it again;
//! - `serverUnavailable`: the entry stays, and is sent again with the
//!   same bytes once its room's backoff has passed (bead
//!   mimid-hehk.286), which the test moves the agent's clock to;
//! - no answer (the connection lost): the same bytes at the next sync;
//! - `unauthorized` (the credential failed, not the request; bead
//!   mimid-xqh1): the entry stays and is sent again once the backoff has
//!   passed;
//! - `rateLimited` with a `retryAfter` longer than the stream waits out
//!   (bead mimid-xqh1): the entry stays, and its room is not sent to
//!   again until the agent's clock passes the `retryAfter`, which the test
//!   moves forward (`Agent::advance_clock`) rather than waits out;
//! - an entry that cannot be sent holds back its own room only: another
//!   room's entry and an invite go on in the same sync, and the held
//!   room's Messages wait until its entry is through, so a Message in the
//!   epoch its Commit made is read in that epoch;
//! - a Commit whose answer was lost holds back the room's next Commit
//!   (bead mimid-hehk.90): the agent refuses to build one while an entry
//!   of the room waits, so the first stays pending and is the one merged,
//!   and `Store::change_members` stops at its first queued change; an
//!   invite is refused before it fetches the invitee's KeyPackage;
//! - a Commit the hub accepted that the group cannot merge (it is out of
//!   sync) is given up without a problem, holds back no other room, and
//!   is resynced automatically once its backoff has run out (beads
//!   mimid-hehk.130, mimid-hehk.272);
//! - a room whose first invite's answer was lost is made, once (bead
//!   mimid-hehk.65): it is recorded, a second `Store::open_direct` finds
//!   the one-to-one room, and `Store::create_room` invites no one after
//!   the queued invite and says so.
//!
//! The answers are the agent's fail points (feature `fail-points`):
//! `ProviderHandle::answer_requests` answers an `Update` for one room with
//! an `Error` in place of the provider, without sending it, as a provider
//! that refused it would (`answer_requests_after` with a `retryAfter`); `ProviderHandle::fail_next_request` fails one as
//! a lost connection does; `ProviderHandle::update_requests` lists the
//! bytes each `Update` carried.
//!
//! Oracles: RFC 8620 §3.6.2 (a method-level error leaves the server's
//! state unchanged) and docs/design/binary-live-stream.md §5.4 and §5.7
//! (`serverUnavailable` is another provider or the hub out of reach; a
//! request with no answer may be sent again), as decision mimid-1wgh.349
//! reads them; the hub's acceptance of the external Commit (bob in the
//! group, at the epoch alice's agent is at) and MLS's (a Message in an
//! epoch is read in that epoch).

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimid_agent_core::{Agent, AgentConfig, AgentError, Event, FailPoint, HostOptions};
use mimid_agent_store::action::MemberChanges;
use mimid_agent_store::record::RoomStatus;
use mimid_agent_store::{ActionError, InvitePolicy, Store, SyncReport};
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
const BOB: &str = "mimi://a.example/u/bob";
const CAROL: &str = "mimi://a.example/u/carol";
const DAVE: &str = "mimi://a.example/u/dave";

/// A running server: its base URL, a token per user, and what a wait is
/// woken by.
struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    changes: common::Changes,
}

/// a.example's stack as in tests/send_crash.rs.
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

/// bob: his store over his agent, the records in the agent's database.
async fn open_bob(server: &Server, dir: &Path) -> Store {
    let store = Store::new(agent(server, BOB, dir).await, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store
}

/// alice's room that anyone may join by external Commit.
async fn open_room(alice: &mut Agent, name: &str) -> String {
    alice
        .host_room(&HostOptions {
            open_join: true,
            ..HostOptions::named(name)
        })
        .await
        .unwrap()
}

/// bob joins `room` by external Commit, with its Room/update lost on the
/// way: the join is queued, and the Commit waits in the outbox.
async fn join_queued(bob: &Store, room: &str) {
    bob.provider().fail_next_request(OpKind::Update);
    let queued = bob.agent().lock().await.join_open(room).await;
    assert!(
        matches!(&queued, Err(AgentError::UpdateQueued { .. })),
        "{queued:?}"
    );
    assert!(!joined(bob, room).await, "not joined yet");
}

/// Whether bob's agent is in `room`'s group.
async fn joined(bob: &Store, room: &str) -> bool {
    bob.agent().lock().await.epoch(room).is_ok()
}

/// The bytes of each `Update` bob's agent was asked to send for `room`.
fn updates(bob: &Store, room: &str) -> Vec<Vec<u8>> {
    bob.provider()
        .update_requests()
        .into_iter()
        .filter(|(r, _)| r == room)
        .map(|(_, bytes)| bytes)
        .collect()
}

/// Whether bob's store holds a message with `text`.
fn stored(bob: &Store, text: &str) -> bool {
    bob.state().messages().values().any(|m| m.body == text)
}

/// A sync of bob's that must succeed and report no problem.
async fn quiet_sync(bob: &Store) -> SyncReport {
    let report = bob.sync().await.unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    report
}

/// Polls `agent` until it has an invite, then joins it.
async fn join_invite(agent: &mut Agent, server: &Server) -> String {
    let mut watch = server.changes.watch_agent(agent);
    loop {
        let events = agent.poll().await.unwrap();
        if let Some(invite) = agent.invites().first() {
            return agent.join(invite.number).await.unwrap();
        }
        if events.is_empty() {
            watch.next("an invite").await;
        }
    }
}

/// Polls `agent` until it is at `epoch` in `room`.
async fn until_epoch(agent: &mut Agent, server: &Server, room: &str, epoch: u64) {
    let mut watch = server.changes.watch_agent(agent);
    loop {
        let events = agent.poll().await.unwrap();
        for event in &events {
            if let Event::Problem { description, .. } = event {
                panic!("{description}");
            }
        }
        if agent.epoch(room).ok() == Some(epoch) {
            return;
        }
        if events.is_empty() {
            watch.next(&format!("epoch {epoch} of {room}")).await;
        }
    }
}

/// Regression test for bead mimid-xnj3: the provider refuses the
/// external Commit that bob's outbox sends again with `invalidArguments`.
/// The entry is given up with a problem the sync reports, not sent again,
/// and later syncs succeed; the group it made is gone, so joining again
/// works.
#[tokio::test]
async fn a_refusal_drops_the_entry_and_its_group() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = open_bob(&server, dir.path()).await;
    let room = open_room(&mut alice, "Refused").await;
    quiet_sync(&bob).await;
    join_queued(&bob, &room).await;

    bob.provider()
        .answer_requests(OpKind::Update, Some(&room), code::INVALID_ARGUMENTS, 1);
    let report = bob.sync().await.expect("the sync goes on past the refusal");
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains(&room) && p.contains(code::INVALID_ARGUMENTS)),
        "the user is told: {:?}",
        report.problems
    );
    assert_eq!(updates(&bob, &room).len(), 2, "sent once again");
    assert!(!joined(&bob, &room).await);

    quiet_sync(&bob).await;
    assert_eq!(updates(&bob, &room).len(), 2, "given up, not sent again");

    // The external Commit's group was deleted with the entry: a new join
    // makes its own, and the hub takes it.
    bob.agent().lock().await.join_open(&room).await.unwrap();
    assert_eq!(
        bob.agent().lock().await.epoch(&room).unwrap(),
        alice.epoch(&room).unwrap() + 1
    );
}

/// `serverUnavailable` for the entry sent again: it stays, the sync
/// succeeds, and the next sync sends the same bytes, which the hub takes.
#[tokio::test]
async fn server_unavailable_keeps_the_entry_for_the_next_sync() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = open_bob(&server, dir.path()).await;
    let room = open_room(&mut alice, "Unavailable").await;
    quiet_sync(&bob).await;
    join_queued(&bob, &room).await;

    bob.provider()
        .answer_requests(OpKind::Update, Some(&room), code::SERVER_UNAVAILABLE, 1);
    quiet_sync(&bob).await;
    assert_eq!(updates(&bob, &room).len(), 2);
    assert!(!joined(&bob, &room).await, "kept, not applied");

    // The retry is backed off per room (bead mimid-hehk.286); the
    // agent's clock moves to the end of the first wait.
    bob.agent()
        .lock()
        .await
        .advance_clock(std::time::Duration::from_secs(3600));
    quiet_sync(&bob).await;
    let sent = updates(&bob, &room);
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|bytes| *bytes == sent[0]), "the same bytes");
    assert!(joined(&bob, &room).await, "the hub took it");
}

/// Regression test for bead mimid-xqh1 (Mark, 2026-12-06): `unauthorized`
/// for the entry sent again says the credential failed, not the request.
/// The entry stays, the sync succeeds with no problem, and the next sync,
/// whose credential works, sends the same bytes, which the hub takes.
#[tokio::test]
async fn unauthorized_keeps_the_entry_for_a_sync_with_a_working_credential() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = open_bob(&server, dir.path()).await;
    let room = open_room(&mut alice, "Unauthorized").await;
    quiet_sync(&bob).await;
    join_queued(&bob, &room).await;

    bob.provider()
        .answer_requests(OpKind::Update, Some(&room), code::UNAUTHORIZED, 1);
    quiet_sync(&bob).await;
    assert_eq!(updates(&bob, &room).len(), 2);
    assert!(!joined(&bob, &room).await, "kept, not applied");

    // The retry is backed off per room (bead mimid-hehk.286); the
    // agent's clock moves to the end of the first wait.
    bob.agent()
        .lock()
        .await
        .advance_clock(std::time::Duration::from_secs(3600));
    quiet_sync(&bob).await;
    let sent = updates(&bob, &room);
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|bytes| *bytes == sent[0]), "the same bytes");
    assert!(joined(&bob, &room).await, "the hub took it");
}

/// Regression test for bead mimid-xqh1 (binary-live-stream.md §5.6: a
/// client waits "at least `retryAfter` seconds"): room A's entry is
/// answered `rateLimited` with a `retryAfter` of 120 s, longer than the
/// stream waits out itself. The agent records a not-before 120 s on, by
/// its clock; room B's entry goes through in the same sync. A sync before
/// the not-before does not send A's entry again, though the provider
/// would now take it; once the agent's clock (moved forward, not waited
/// out) passes it, the next sync sends the same bytes and joins A.
#[tokio::test]
async fn retry_after_holds_the_room_until_it_has_passed() {
    const RETRY_AFTER: u64 = 120;
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = open_bob(&server, dir.path()).await;
    let room_a = open_room(&mut alice, "A").await;
    let room_b = open_room(&mut alice, "B").await;
    quiet_sync(&bob).await;
    join_queued(&bob, &room_a).await;
    join_queued(&bob, &room_b).await;

    bob.provider().answer_requests_after(
        OpKind::Update,
        Some(&room_a),
        code::RATE_LIMITED,
        Some(RETRY_AFTER),
        1,
    );
    let before = bob.agent().lock().await.clock_now();
    quiet_sync(&bob).await;
    let after = bob.agent().lock().await.clock_now();
    let wait = std::time::Duration::from_secs(RETRY_AFTER);
    let not_before = bob
        .agent()
        .lock()
        .await
        .outbox_not_before(&room_a)
        .expect("a not-before for A");
    assert!(
        not_before >= before + wait && not_before <= after + wait,
        "retryAfter from the answer"
    );
    assert_eq!(updates(&bob, &room_a).len(), 2);
    assert!(!joined(&bob, &room_a).await, "A held");
    assert!(joined(&bob, &room_b).await, "B went on");

    quiet_sync(&bob).await;
    assert_eq!(
        updates(&bob, &room_a).len(),
        2,
        "not sent before retryAfter"
    );
    assert!(!joined(&bob, &room_a).await);

    bob.agent().lock().await.advance_clock(wait);
    quiet_sync(&bob).await;
    let sent = updates(&bob, &room_a);
    assert_eq!(sent.len(), 3, "sent once retryAfter has passed");
    assert!(sent.iter().all(|bytes| *bytes == sent[0]), "the same bytes");
    assert!(joined(&bob, &room_a).await, "the hub took it");
    assert_eq!(bob.agent().lock().await.outbox_not_before(&room_a), None);
}

/// No answer for the entry sent again (the connection lost): it stays,
/// the sync succeeds, and the next sync sends the same bytes.
#[tokio::test]
async fn no_answer_keeps_the_entry_for_the_next_sync() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = open_bob(&server, dir.path()).await;
    let room = open_room(&mut alice, "Lost").await;
    quiet_sync(&bob).await;
    join_queued(&bob, &room).await;

    bob.provider().fail_next_request(OpKind::Update);
    quiet_sync(&bob).await;
    assert_eq!(updates(&bob, &room).len(), 2);
    assert!(!joined(&bob, &room).await);

    quiet_sync(&bob).await;
    let sent = updates(&bob, &room);
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|bytes| *bytes == sent[0]), "the same bytes");
    assert!(joined(&bob, &room).await);
}

/// An entry that cannot be sent holds back its own room only: bob's
/// external Commit into room A is answered `serverUnavailable` at every
/// sync, and in the same syncs his external Commit into room B, queued
/// after it, goes through, and so does alice's invite to room C. Once the
/// provider takes A's, the next sync joins A.
#[tokio::test]
async fn a_held_room_does_not_hold_up_other_rooms_or_invites() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = open_bob(&server, dir.path()).await;
    bob.agent()
        .lock()
        .await
        .publish_key_packages(1)
        .await
        .unwrap();
    let room_a = open_room(&mut alice, "A").await;
    let room_b = open_room(&mut alice, "B").await;
    let room_c = alice.host_room(&HostOptions::named("C")).await.unwrap();
    quiet_sync(&bob).await;
    join_queued(&bob, &room_a).await;
    join_queued(&bob, &room_b).await;

    bob.provider().answer_requests(
        OpKind::Update,
        Some(&room_a),
        code::SERVER_UNAVAILABLE,
        u32::MAX,
    );
    alice.invite(&room_c, BOB).await.unwrap();
    let mut watch = server.changes.watch(&bob);
    loop {
        quiet_sync(&bob).await;
        if joined(&bob, &room_b).await && joined(&bob, &room_c).await {
            break;
        }
        watch.again("bob in rooms B and C").await;
    }
    assert!(!joined(&bob, &room_a).await, "A is still held");
    assert!(updates(&bob, &room_a).len() >= 2, "A was sent again");

    bob.provider()
        .answer_requests(OpKind::Update, Some(&room_a), code::SERVER_UNAVAILABLE, 0);
    bob.agent()
        .lock()
        .await
        .advance_clock(std::time::Duration::from_secs(3600));
    quiet_sync(&bob).await;
    assert!(joined(&bob, &room_a).await, "A is through");
    let sent = updates(&bob, &room_a);
    assert!(sent.iter().all(|bytes| *bytes == sent[0]), "the same bytes");
}

/// The Messages of a held room wait for its entry: bob's Commit in room D
/// (an invite of carol) is accepted by the hub but its answer lost, and
/// the provider answers each sending again with `serverFail`, which
/// leaves the outcome unknown. alice reads the Commit and writes in D's
/// new epoch, then in room E. bob's syncs store E's message and not D's;
/// once the provider takes the Commit again (the hub answers the repeat
/// from its record), bob merges it and reads D's message in its epoch,
/// with no problem on the way.
#[tokio::test]
async fn a_held_rooms_messages_wait_for_its_entry() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    alice.publish_key_packages(2).await.unwrap();
    {
        let mut carol = agent(&server, CAROL, dir.path()).await;
        carol.publish_key_packages(1).await.unwrap();
    }
    let bob = open_bob(&server, dir.path()).await;
    let (room_d, room_e) = {
        let mut agent = bob.agent().lock().await;
        let room_d = agent.host_room(&HostOptions::named("D")).await.unwrap();
        let room_e = agent.host_room(&HostOptions::named("E")).await.unwrap();
        agent.invite(&room_d, ALICE).await.unwrap();
        agent.invite(&room_e, ALICE).await.unwrap();
        (room_d, room_e)
    };
    let mut alice_in = vec![
        join_invite(&mut alice, &server).await,
        join_invite(&mut alice, &server).await,
    ];
    alice_in.sort();
    let mut expected = vec![room_d.clone(), room_e.clone()];
    expected.sort();
    assert_eq!(alice_in, expected);
    quiet_sync(&bob).await;

    let before = bob.agent().lock().await.epoch(&room_d).unwrap();
    // alice's invite was an Update of D's too.
    let earlier = updates(&bob, &room_d).len();
    {
        let mut agent = bob.agent().lock().await;
        agent.fail_next(FailPoint::AfterAccepted);
        assert!(agent.invite(&room_d, CAROL).await.is_err());
    }
    bob.provider()
        .answer_requests(OpKind::Update, Some(&room_d), code::SERVER_FAIL, u32::MAX);
    until_epoch(&mut alice, &server, &room_d, before + 1).await;
    alice.send_text(&room_d, "in the new epoch").await.unwrap();
    alice.send_text(&room_e, "elsewhere").await.unwrap();

    let mut watch = server.changes.watch(&bob);
    loop {
        quiet_sync(&bob).await;
        assert!(!stored(&bob, "in the new epoch"), "D's Messages wait");
        if stored(&bob, "elsewhere") {
            break;
        }
        watch.again("alice's message in E").await;
    }
    assert_eq!(bob.agent().lock().await.epoch(&room_d).unwrap(), before);

    bob.provider()
        .answer_requests(OpKind::Update, Some(&room_d), code::SERVER_FAIL, 0);
    // D's message reached bob before E's (the hub's fanout delivers one
    // row at a time, in order), so the sync that sends the Commit again
    // reads it from the position kept before it. The retry is backed off
    // per room (bead mimid-hehk.286); the agent's clock moves to the end
    // of the wait.
    bob.agent()
        .lock()
        .await
        .advance_clock(std::time::Duration::from_secs(3600));
    quiet_sync(&bob).await;
    assert!(
        stored(&bob, "in the new epoch"),
        "D's message, read in its epoch"
    );
    assert_eq!(
        bob.agent().lock().await.epoch(&room_d).unwrap(),
        before + 1,
        "the Commit merged once"
    );
    let sent = &updates(&bob, &room_d)[earlier..];
    assert!(sent.len() >= 3, "{}", sent.len());
    assert!(sent.iter().all(|bytes| *bytes == sent[0]), "the same bytes");
}

/// bob hosts a room and invites alice, who joins; bob's store has the
/// room. Returns the room.
async fn bobs_room_with_alice(bob: &Store, alice: &mut Agent, server: &Server) -> String {
    alice.publish_key_packages(1).await.unwrap();
    let room = {
        let mut agent = bob.agent().lock().await;
        let room = agent.host_room(&HostOptions::named("F")).await.unwrap();
        agent.invite(&room, ALICE).await.unwrap();
        room
    };
    assert_eq!(join_invite(alice, server).await, room);
    quiet_sync(bob).await;
    room
}

/// Asserts that bob and alice share `room`'s epoch (RFC 9420 §8.7: the
/// epoch authenticator), alice first reading up to bob's epoch.
async fn same_epoch(bob: &Store, alice: &mut Agent, server: &Server, room: &str) {
    let (epoch, authenticator) = {
        let agent = bob.agent().lock().await;
        (
            agent.epoch(room).unwrap(),
            agent.epoch_authenticator(room).unwrap(),
        )
    };
    until_epoch(alice, server, room, epoch).await;
    assert_eq!(
        alice.epoch_authenticator(room).unwrap(),
        authenticator,
        "bob and alice in the same epoch {epoch}"
    );
}

/// Regression test for bead mimid-hehk.90: the hub accepts bob's Commit
/// but its answer is lost, and bob commits again in the same room before
/// the sync sends the first again. The second Commit used to replace the
/// first in the group; refused by the hub (`wrongEpoch`), it was cleared,
/// and the first, accepted again from the hub's record, merged nothing:
/// bob stayed in the old epoch while the room went on. Now the second is
/// refused before it is built, and the sync merges the first.
#[tokio::test]
async fn a_commit_waits_for_one_whose_answer_was_lost() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = open_bob(&server, dir.path()).await;
    let room = bobs_room_with_alice(&bob, &mut alice, &server).await;
    let before = bob.agent().lock().await.epoch(&room).unwrap();
    let earlier = updates(&bob, &room).len();
    {
        let mut agent = bob.agent().lock().await;
        agent.fail_next(FailPoint::AfterAccepted);
        assert!(agent.rekey(&room).await.is_err(), "the answer is lost");
        let second = agent.rekey(&room).await;
        assert!(
            matches!(&second, Err(AgentError::Invalid(why)) if why.contains("outbox")),
            "{second:?}"
        );
    }
    assert_eq!(
        updates(&bob, &room).len(),
        earlier + 1,
        "only the first sent"
    );

    quiet_sync(&bob).await;
    assert_eq!(
        bob.agent().lock().await.epoch(&room).unwrap(),
        before + 1,
        "the first Commit merged"
    );
    same_epoch(&bob, &mut alice, &server, &room).await;
}

/// Regression test for bead mimid-hehk.130: the hub accepts bob's Commit
/// in room F but its answer is lost, and F's group is then marked out of
/// sync (the operator's `danger out-of-sync`, as a Commit that failed in
/// the group would), so the group refuses to merge the Commit when the
/// sync sends it again and the hub answers with success. That failure
/// used to fail the whole sync, at its first step, at every sync: room G
/// received nothing either. Now the entry is given up without a Problem,
/// F stays out of sync with its group kept (AGENTS.md: mark it and wait),
/// and G receives, in that sync and the next. F resyncs itself once its
/// backoff has run out, with no Problem then either (bead
/// mimid-hehk.272).
///
/// Oracles: decision mimid-1wgh.349 (an entry that cannot finish holds
/// back only its own room), and alice's messages as she sent them.
#[tokio::test]
async fn an_accepted_commit_that_cannot_merge_holds_back_only_its_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = open_bob(&server, dir.path()).await;
    let room_f = bobs_room_with_alice(&bob, &mut alice, &server).await;
    let room_g = bobs_room_with_alice(&bob, &mut alice, &server).await;
    let before = bob.agent().lock().await.epoch(&room_f).unwrap();
    {
        let mut agent = bob.agent().lock().await;
        agent.fail_next(FailPoint::AfterAccepted);
        assert!(agent.rekey(&room_f).await.is_err(), "the answer is lost");
    }
    bob.close().await.unwrap();
    drop(bob);
    let state = dir.path().join("bob");
    let words: Vec<String> = [
        "out-of-sync",
        room_f.as_str(),
        &before.to_string(),
        "a Commit failed",
    ]
    .iter()
    .map(|w| (*w).to_owned())
    .collect();
    mimid_agent_store::edit::edit(
        &state,
        &state.join("blobs"),
        Default::default(),
        &words,
        &mut Vec::new(),
    )
    .unwrap();

    let bob = open_bob(&server, dir.path()).await;
    alice.send_text(&room_g, "in G").await.unwrap();
    let report = bob.sync().await.unwrap();
    assert!(
        report.problems.is_empty(),
        "the accepted Commit waits for its automatic resync: {:?}",
        report.problems
    );
    assert!(stored(&bob, "in G"), "G receives");
    let backlog = bob.backlog().unwrap();
    assert!(
        backlog.outbox.is_empty(),
        "the entry is given up: {backlog:?}"
    );
    assert_eq!(backlog.out_of_sync.len(), 1, "{backlog:?}");
    assert_eq!(backlog.out_of_sync[0].room, room_f);
    assert_eq!(
        bob.agent().lock().await.epoch(&room_f).unwrap(),
        before,
        "F's group is kept, in its epoch"
    );

    alice.send_text(&room_g, "in G again").await.unwrap();
    let mut watch = server.changes.watch(&bob);
    loop {
        quiet_sync(&bob).await;
        if stored(&bob, "in G again") {
            break;
        }
        watch.again("alice's second message in G").await;
    }

    // One minute on, F's automatic resync rejoins it, silently.
    bob.agent()
        .lock()
        .await
        .advance_clock(std::time::Duration::from_secs(61));
    let report = quiet_sync(&bob).await;
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    let backlog = bob.backlog().unwrap();
    assert!(backlog.outbox.is_empty(), "{backlog:?}");
    assert!(backlog.out_of_sync.is_empty(), "{backlog:?}");
    assert!(bob.agent().lock().await.epoch(&room_f).unwrap() > before);
}

/// Regression test for bead mimid-hehk.90: `Store::change_members` with
/// two invites, the first Commit's answer lost. It used to go on to the
/// second, whose Commit replaced the first in the group, and report both
/// queued; the sync then sent the first again, which the hub refused.
/// Now it stops at the queued change, before fetching dave's KeyPackage,
/// and the sync finishes the first: carol is in, dave is not.
#[tokio::test]
async fn change_members_stops_at_a_queued_change() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL, DAVE]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    for user in [CAROL, DAVE] {
        agent(&server, user, dir.path())
            .await
            .publish_key_packages(1)
            .await
            .unwrap();
    }
    let bob = open_bob(&server, dir.path()).await;
    let room = bobs_room_with_alice(&bob, &mut alice, &server).await;
    let key = bob.state().room_of_uri(&room).cloned().unwrap();
    let earlier = updates(&bob, &room).len();
    let fetched = bob.provider().requests(OpKind::FetchKeyMaterial);

    bob.provider().fail_next_request(OpKind::Update);
    let mut changes = MemberChanges::new();
    changes.invite = vec![CAROL.to_owned(), DAVE.to_owned()];
    let changed = bob.change_members(&key, &changes).await;
    assert!(
        matches!(&changed, Err(ActionError::Agent(AgentError::Invalid(why))) if why.contains("queued")),
        "{changed:?}"
    );
    assert_eq!(
        updates(&bob, &room).len(),
        earlier + 1,
        "carol's Commit only"
    );
    assert_eq!(
        bob.provider().requests(OpKind::FetchKeyMaterial),
        fetched + 1,
        "dave's KeyPackage not fetched"
    );

    quiet_sync(&bob).await;
    let participants = bob.agent().lock().await.participants(&room).unwrap();
    assert!(participants.iter().any(|u| u == CAROL), "{participants:?}");
    assert!(!participants.iter().any(|u| u == DAVE), "{participants:?}");
    same_epoch(&bob, &mut alice, &server, &room).await;
}

/// Regression test for bead mimid-hehk.90: an invite into a room whose
/// Commit waits in the outbox is refused before the invitee's KeyPackage
/// is fetched, so a refused invite uses up none; the sync then finishes
/// the waiting Commit and the invite goes through.
#[tokio::test]
async fn an_invite_behind_a_waiting_commit_fetches_no_key_package() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    agent(&server, CAROL, dir.path())
        .await
        .publish_key_packages(1)
        .await
        .unwrap();
    let bob = open_bob(&server, dir.path()).await;
    let room = bobs_room_with_alice(&bob, &mut alice, &server).await;
    {
        let mut agent = bob.agent().lock().await;
        agent.fail_next(FailPoint::AfterAccepted);
        assert!(agent.rekey(&room).await.is_err(), "the answer is lost");
    }
    let fetched = bob.provider().requests(OpKind::FetchKeyMaterial);
    let invited = bob.agent().lock().await.invite(&room, CAROL).await;
    assert!(
        matches!(&invited, Err(AgentError::Invalid(why)) if why.contains("outbox")),
        "{invited:?}"
    );
    assert_eq!(
        bob.provider().requests(OpKind::FetchKeyMaterial),
        fetched,
        "no KeyPackage fetched"
    );

    quiet_sync(&bob).await;
    bob.agent().lock().await.invite(&room, CAROL).await.unwrap();
    same_epoch(&bob, &mut alice, &server, &room).await;
}

/// The active one-to-one rooms bob's records have, by URI.
fn direct_rooms(bob: &Store) -> Vec<String> {
    bob.state()
        .rooms()
        .values()
        .filter(|room| room.direct && room.status == RoomStatus::Active)
        .map(|room| room.uri.clone())
        .collect()
}

/// Regression test for bead mimid-hehk.65: the answer to the Commit that
/// invites alice into bob's new one-to-one room is lost. `Store::host`
/// used to take the queued invite for a failure, try to leave (which the
/// pending Commit refuses) and report an error, and the room appeared
/// after the sync anyway; a second `open_direct` hosted a second room for
/// the pair. Now the first is made and recorded, the second finds it, and
/// the sync adds alice to that one room.
#[tokio::test]
async fn a_direct_room_whose_invite_is_queued_is_made_once() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    alice.publish_key_packages(2).await.unwrap();
    let bob = open_bob(&server, dir.path()).await;

    bob.provider().fail_next_request(OpKind::Update);
    let (room, new) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    assert!(new);
    assert_eq!(updates(&bob, &room.uri).len(), 1, "the invite was sent");
    let (again, new) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    assert!(!new, "the room whose invite is queued is found");
    assert_eq!(again.key, room.key);

    quiet_sync(&bob).await;
    assert_eq!(join_invite(&mut alice, &server).await, room.uri);
    quiet_sync(&bob).await;
    assert_eq!(direct_rooms(&bob), std::slice::from_ref(&room.uri));
    assert_eq!(bob.direct_room(ALICE), Some(room.key));
    same_epoch(&bob, &mut alice, &server, &room.uri).await;
}

/// Regression test for bead mimid-hehk.257: the answer to the Commit that
/// invites alice into bob's new one-to-one room is lost, then bob's store
/// and agent restart before the sync sends it again. `Store::open_direct`
/// finds its room from the users that Commit adds, not from the
/// in-memory list of the run that hosted it (bead mimid-hehk.65), so a
/// second room is not hosted.
///
/// Those users come from the Commit's outbox entry, not from a pending
/// Commit in the group's store: a backend need not keep one across a
/// reload (decision mimid-1wgh.391).
#[tokio::test]
async fn a_queued_direct_room_is_found_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    alice.publish_key_packages(2).await.unwrap();
    let bob = open_bob(&server, dir.path()).await;

    bob.provider().fail_next_request(OpKind::Update);
    let (room, new) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    assert!(new);
    assert_eq!(updates(&bob, &room.uri).len(), 1, "the invite was sent");
    assert_eq!(
        direct_rooms(&bob),
        std::slice::from_ref(&room.uri),
        "the queued invite's room is recorded"
    );
    // As a front end does after the write: what the restart sees is what
    // was saved.
    bob.save().await.unwrap();

    // A restart: a new store and agent over the same state directory.
    // The in-memory queue of the run that hosted the room is gone.
    drop(bob);
    let bob = open_bob(&server, dir.path()).await;

    let (again, new) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    assert!(
        !new,
        "the room whose invite waits is found, not hosted again"
    );
    assert_eq!(again.uri, room.uri);
    assert_eq!(again.key, room.key);
    assert_eq!(
        direct_rooms(&bob),
        std::slice::from_ref(&room.uri),
        "one room for the pair"
    );

    quiet_sync(&bob).await;
    assert_eq!(join_invite(&mut alice, &server).await, room.uri);
    quiet_sync(&bob).await;
    assert_eq!(direct_rooms(&bob), std::slice::from_ref(&room.uri));
    assert_eq!(bob.direct_room(ALICE), Some(room.key));
    same_epoch(&bob, &mut alice, &server, &room.uri).await;
}

/// Decision mimid-1wgh.391: the users a waiting Commit adds are named
/// from its outbox entry, which outlives a restart, and not from a
/// pending Commit in the group, which a backend need not keep across
/// one. Bob's invite of alice is accepted by nobody yet; its users are
/// named before and after a restart, and are gone once the Commit has
/// merged and its entry is done.
#[tokio::test]
async fn a_queued_commits_added_users_outlive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    alice.publish_key_packages(2).await.unwrap();
    let bob = open_bob(&server, dir.path()).await;

    bob.provider().fail_next_request(OpKind::Update);
    let (room, new) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    assert!(new);
    let before = bob
        .agent()
        .lock()
        .await
        .pending_commit_users(&room.uri)
        .unwrap();
    assert_eq!(before, vec![ALICE.to_owned()], "the invite names alice");
    bob.save().await.unwrap();

    drop(bob);
    let bob = open_bob(&server, dir.path()).await;
    assert_eq!(
        bob.agent()
            .lock()
            .await
            .pending_commit_users(&room.uri)
            .unwrap(),
        before,
        "named from the outbox entry, which the restart kept"
    );

    // Once the hub has the Commit and the entry is done, nobody waits.
    quiet_sync(&bob).await;
    assert_eq!(join_invite(&mut alice, &server).await, room.uri);
    assert!(
        bob.agent()
            .lock()
            .await
            .pending_commit_users(&room.uri)
            .unwrap()
            .is_empty(),
        "the entry is done, so no Commit of this device waits"
    );
    same_epoch(&bob, &mut alice, &server, &room.uri).await;
}

/// Regression test for bead mimid-hehk.65: `Store::create_room` with two
/// invitees, the first invite's answer lost. The room is made and
/// recorded; as in `Store::change_members`, the invite after the queued
/// one is not tried (bead mimid-hehk.90), and the error says who was not
/// invited. The sync then adds alice, and carol is not in the room.
#[tokio::test]
async fn create_room_stops_at_a_queued_invite() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    alice.publish_key_packages(1).await.unwrap();
    agent(&server, CAROL, dir.path())
        .await
        .publish_key_packages(1)
        .await
        .unwrap();
    let bob = open_bob(&server, dir.path()).await;
    let fetched = bob.provider().requests(OpKind::FetchKeyMaterial);

    bob.provider().fail_next_request(OpKind::Update);
    let created = bob
        .create_room(bob.new_key(), "G", &[ALICE.to_owned(), CAROL.to_owned()])
        .await;
    assert!(
        matches!(&created, Err(ActionError::Agent(AgentError::Invalid(why)))
            if why.ends_with(&format!("not invited: {CAROL}"))),
        "{created:?}"
    );
    assert_eq!(
        bob.provider().requests(OpKind::FetchKeyMaterial),
        fetched + 1,
        "carol's KeyPackage not fetched"
    );
    let rooms: Vec<_> = bob.state().rooms().values().cloned().collect();
    assert_eq!(rooms.len(), 1, "the room is recorded: {rooms:?}");
    let room = rooms[0].uri.clone();
    assert_eq!(rooms[0].name.as_deref(), Some("G"));

    quiet_sync(&bob).await;
    assert_eq!(join_invite(&mut alice, &server).await, room);
    let participants = bob.agent().lock().await.participants(&room).unwrap();
    assert!(participants.iter().any(|u| u == ALICE), "{participants:?}");
    assert!(!participants.iter().any(|u| u == CAROL), "{participants:?}");
    assert_eq!(bob.state().rooms().len(), 1);
    same_epoch(&bob, &mut alice, &server, &room).await;
}

/// `status`'s last line: the KeyPackage stock `Store::backlog` reads
/// (bead mimid-1wgh.138.11).
fn stock(bob: &Store) -> String {
    format!(
        "key packages: {} of this device's at the provider, as last counted; key-packages \
         counts again",
        bob.backlog().unwrap().key_packages
    )
}

/// `status` over the socket, as `mimid-irc` and the system Chat reach it.
async fn status(bob: &Arc<Store>) -> Vec<String> {
    mimid_agent_store::service::run_for_socket(Arc::clone(bob), None, "test", "test 1", "status")
        .await
}

/// Bead mimid-1wgh.138.6: with nothing in the outbox and no group out of
/// sync, `status` says so, part by part.
#[tokio::test]
async fn status_says_when_nothing_waits() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB]).await;
    let bob = Arc::new(open_bob(&server, dir.path()).await);
    quiet_sync(&bob).await;
    assert!(bob.backlog().unwrap().is_empty());
    assert_eq!(
        status(&bob).await,
        [
            "outbox: empty, nothing waits to be sent".to_owned(),
            "out of sync: none".to_owned(),
            "behind a gap: none".to_owned(),
            stock(&bob),
        ]
    );
}

/// Bead mimid-1wgh.138.6: bob's external Commit into a room, answered
/// `rateLimited` with a `retryAfter` the stream does not wait out, stays
/// in the outbox; `Store::backlog` names the room with one external
/// Commit, sent again once and held for the `retryAfter`, and reads it
/// while the agent's lock is held, as a sync holds it. `status` says the
/// same with the room's URI. Once the entry is through, the outbox is
/// empty again.
///
/// Oracles: the outbox as the test filled it (one external Commit, sent
/// once by the join and once again by the sync), and the `retryAfter`
/// the test's answer carried.
#[tokio::test]
async fn status_names_a_room_the_outbox_holds() {
    const RETRY_AFTER: u64 = 120;
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Arc::new(open_bob(&server, dir.path()).await);
    let room = open_room(&mut alice, "Waiting").await;
    quiet_sync(&bob).await;
    join_queued(&bob, &room).await;
    bob.provider().answer_requests_after(
        OpKind::Update,
        Some(&room),
        code::RATE_LIMITED,
        Some(RETRY_AFTER),
        1,
    );
    quiet_sync(&bob).await;

    let backlog = {
        let held = bob.agent().lock().await;
        let read = bob.backlog().expect("read without the agent's lock");
        let under = held.backlog().unwrap();
        assert_eq!(under.outbox.len(), 1);
        assert_eq!(under.outbox[0].room, read.outbox[0].room);
        read
    };
    assert_eq!(backlog.outbox.len(), 1, "{backlog:?}");
    let waiting = &backlog.outbox[0];
    assert_eq!(waiting.room, room);
    assert_eq!(
        (
            waiting.messages,
            waiting.commits,
            waiting.proposals,
            waiting.external_commits
        ),
        (0, 0, 0, 1)
    );
    assert_eq!(waiting.sent_again, 1);
    let left = waiting.not_before.expect("held for the retryAfter");
    assert!(
        left <= std::time::Duration::from_secs(2 * RETRY_AFTER) && !left.is_zero(),
        "{left:?}"
    );
    assert!(backlog.out_of_sync.is_empty() && backlog.gaps.is_empty());

    let lines = status(&bob).await;
    assert_eq!(lines[0], "outbox: 1 entry waiting in 1 room", "{lines:?}");
    assert!(
        lines[1].starts_with(&format!(
            "  {room}: 1 external Commit; the oldest sent again 1 time"
        )),
        "{lines:?}"
    );
    assert!(
        lines[1].contains("the provider asked for nothing before"),
        "{lines:?}"
    );
    assert_eq!(
        lines[2..],
        [
            "out of sync: none".to_owned(),
            "behind a gap: none".to_owned(),
            stock(&bob)
        ]
    );

    bob.agent()
        .lock()
        .await
        .advance_clock(std::time::Duration::from_secs(2 * RETRY_AFTER));
    quiet_sync(&bob).await;
    assert!(joined(&bob, &room).await);
    assert!(bob.backlog().unwrap().is_empty(), "the entry is through");
}

/// Bead mimid-1wgh.138.6: a group marked out of sync (AGENTS.md: mark it
/// and wait), here with the operator's `danger out-of-sync`, shows in
/// `Store::backlog` and in `status` with its room, epoch and reason once
/// the agent has started again.
///
/// Oracle: the mark as the test wrote it.
#[tokio::test]
async fn status_names_a_group_out_of_sync() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[BOB]).await;
    let room = {
        let mut bob = agent(&server, BOB, dir.path()).await;
        let room = open_room(&mut bob, "Broken").await;
        bob.close().await;
        room
    };
    let state = dir.path().join("bob");
    let words: Vec<String> = ["out-of-sync", room.as_str(), "1", "a Commit failed"]
        .iter()
        .map(|w| (*w).to_owned())
        .collect();
    mimid_agent_store::edit::edit(
        &state,
        &state.join("blobs"),
        Default::default(),
        &words,
        &mut Vec::new(),
    )
    .unwrap();

    let bob = Arc::new(open_bob(&server, dir.path()).await);
    let backlog = bob.backlog().unwrap();
    assert!(backlog.outbox.is_empty(), "{backlog:?}");
    assert_eq!(backlog.out_of_sync.len(), 1, "{backlog:?}");
    let held = &backlog.out_of_sync[0];
    assert_eq!(
        (held.room.as_str(), held.epoch, held.reason.as_str()),
        (room.as_str(), 1, "a Commit failed")
    );
    assert_eq!(
        status(&bob).await,
        [
            "outbox: empty, nothing waits to be sent".to_owned(),
            "out of sync: 1 group, waiting as they are".to_owned(),
            format!("  {room}: at epoch 1: \"a Commit failed\""),
            "behind a gap: none".to_owned(),
            stock(&bob),
        ]
    );
}
