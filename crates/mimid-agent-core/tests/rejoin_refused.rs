//! A rejoin by external Commit that the hub refuses (bead
//! mimid-1wgh.138.23): the room is left out of sync, with no group, so
//! that `Agent::resync`, and for a room behind a gap the next sync, can
//! rejoin it from the room's GroupInfo as it is then. A rejoin refused
//! because the device was removed in the meantime still leaves the room
//! (decision mimid-1wgh.364).
//!
//! The refusal is a lost race, made without timing: the device's
//! external Commit is held back by `Agent::fail_next` (as a crash before
//! sending), another member commits, and the Commit, sent again by the
//! next sync, is for an epoch the room has left (protocol-07 §5.3
//! `wrongEpoch`).
//!
//! Oracles: the hub's acceptance of the second rejoin (alice's agent
//! reaching the epoch bob's is at, with the same epoch authenticator,
//! RFC 9420 §8.7); the room subject alice set, read from bob's new
//! group; the plaintexts sent both ways; alice's tree for the kick.

// The held-back Commit is `Agent::fail_next`, so this needs the crate's
// own `fail-points` feature, which `--all-features` turns on.
#![cfg(feature = "fail-points")]

mod common;

use std::path::Path;

use common::{ALICE, BOB, Server, assert_agreement, catch_up, poll_until, server_with};
use mimid_agent_core::{
    Agent, DATABASE_FILE, Event, FailPoint, HostOptions, RoomStatus, mark_out_of_sync,
};
use mimid_server::stream::StreamOptions;

/// alice hosts a room with bob in it, and bob has read a message of it.
async fn room_with_bob(server: &Server, dir: &Path) -> (Agent, Agent, String) {
    let mut alice = common::device(server, ALICE, dir, "alice").await;
    let mut bob = common::device(server, BOB, dir, "bob").await;
    bob.publish_key_packages(1).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    bob.join(number).await.unwrap();
    common::sends(&mut alice, server, &room, "before", ALICE, &mut [&mut bob]).await;
    (alice, bob, room)
}

/// Marks `room` out of sync in the stopped agent's state at `dir`, as
/// the operator's `danger out-of-sync` does.
fn mark(dir: &Path, room: &str, epoch: u64) {
    let db = rusqlite::Connection::open(dir.join(DATABASE_FILE)).unwrap();
    let record: String = db
        .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
        .unwrap();
    let amended = mark_out_of_sync(&record, room, epoch, "test").unwrap();
    db.execute(
        "UPDATE agent_state SET record = ?1",
        rusqlite::params![amended],
    )
    .unwrap();
}

/// bob's group of `room` is out of sync; his resync's external Commit is
/// made and queued but not sent, and then `commit` has alice win the
/// epoch it was made for. bob's next poll sends it, and the hub refuses
/// it. Returns bob and the problems that poll reported.
async fn resync_loses_the_race(
    server: &Server,
    dir: &Path,
    alice: &mut Agent,
    bob: Agent,
    room: &str,
    commit: impl AsyncFnOnce(&mut Agent),
) -> (Agent, Vec<String>) {
    let epoch = bob.epoch(room).unwrap();
    drop(bob);
    mark(&dir.join("bob"), room, epoch);
    let mut bob = common::device(server, BOB, dir, "bob").await;
    let backlog = bob.backlog().unwrap();
    assert_eq!(backlog.out_of_sync.len(), 1, "{backlog:?}");

    bob.fail_next(FailPoint::BeforeSend);
    let held = bob.resync(room).await.unwrap_err();
    assert!(held.to_string().contains("fail point"), "{held}");
    let backlog = bob.backlog().unwrap();
    assert_eq!(backlog.outbox.len(), 1, "{backlog:?}");
    assert_eq!(backlog.outbox[0].external_commits, 1, "{backlog:?}");

    commit(alice).await;

    // The queued Commit is sent again, and refused, in this poll.
    let problems: Vec<String> = bob
        .poll()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|event| match event {
            Event::Problem { description, .. } => Some(description),
            _ => None,
        })
        .collect();
    assert!(bob.backlog().unwrap().outbox.is_empty());
    (bob, problems)
}

/// A rejoin that loses the race for its epoch leaves the room out of
/// sync, not without a group: the next `resync` rejoins it from fresh
/// GroupInfo, the hub accepts it, and messages flow both ways.
#[tokio::test]
async fn a_resync_refused_for_its_epoch_can_be_made_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = server_with(dir.path(), &[ALICE, BOB], StreamOptions::default()).await;
    let (mut alice, bob, room) = room_with_bob(&server, dir.path()).await;

    let (mut bob, problems) =
        resync_loses_the_race(&server, dir.path(), &mut alice, bob, &room, async |alice| {
            alice.set_room_subject(&room, "moved on").await.unwrap();
        })
        .await;
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("out of sync") && problems[0].contains("resync"),
        "{problems:?}"
    );
    let status = bob.rooms().into_iter().find(|r| r.uri == room).unwrap();
    assert_eq!(status.status, RoomStatus::Active);
    let backlog = bob.backlog().unwrap();
    assert_eq!(backlog.out_of_sync.len(), 1, "{backlog:?}");
    assert_eq!(backlog.out_of_sync[0].room, room);

    // Again, from the room as it is now.
    bob.resync(&room).await.unwrap();
    assert!(bob.backlog().unwrap().is_empty(), "{:?}", bob.backlog());
    assert_eq!(
        bob.room_subject(&room).unwrap().as_deref(),
        Some("moved on"),
        "the new group is the room as it is now"
    );
    catch_up(&mut alice, &bob, &server, &room).await;
    assert_agreement(&room, &alice, &bob);
    common::sends(
        &mut alice,
        &server,
        &room,
        "welcome back",
        ALICE,
        &mut [&mut bob],
    )
    .await;
    common::sends(
        &mut bob,
        &server,
        &room,
        "glad to be",
        BOB,
        &mut [&mut alice],
    )
    .await;
}

/// The Commit that wins bob's epoch is alice's kick of him: his refused
/// rejoin leaves the room out of sync, and the resync that follows finds
/// no leaf of his device in the room's tree, so it leaves the room
/// instead of undoing the kick (decision mimid-1wgh.364).
#[tokio::test]
async fn a_kicked_device_whose_rejoin_was_refused_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let server = server_with(dir.path(), &[ALICE, BOB], StreamOptions::default()).await;
    let (mut alice, bob, room) = room_with_bob(&server, dir.path()).await;

    let (mut bob, problems) =
        resync_loses_the_race(&server, dir.path(), &mut alice, bob, &room, async |alice| {
            alice.kick(&room, BOB).await.unwrap();
        })
        .await;
    assert_eq!(problems.len(), 1, "{problems:?}");

    let error = bob.resync(&room).await.unwrap_err();
    assert!(error.to_string().contains("removed"), "{error}");
    let events = bob.poll().await.unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Left { room: r } if *r == room)),
        "{events:?}"
    );
    let status = bob.rooms().into_iter().find(|r| r.uri == room).unwrap();
    assert_eq!(status.status, RoomStatus::Left);
    assert!(bob.backlog().unwrap().is_empty(), "{:?}", bob.backlog());
    // The kick stands, and bob is still a participant.
    alice.poll().await.unwrap();
    assert_eq!(common::leaves(&alice, &room), [(ALICE.to_owned(), None)]);
    assert_eq!(alice.participants(&room).unwrap(), [ALICE, BOB]);
}

/// Runs `statement` on the server's database at `path` as an operator
/// with the sqlite3 CLI would, on a thread of its own so the server goes
/// on meanwhile.
///
/// First waits for the hub's fanout to drain ([`Server::drained`]): a
/// delivery still queued would store again what the statement deletes
/// (bead mimid-hehk.281).
async fn by_hand(server: &Server, path: &Path, statement: &'static str) {
    server.drained().await;
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let db = rusqlite::Connection::open(path).unwrap();
        db.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
        db.execute(statement, []).unwrap();
    })
    .await
    .unwrap();
}

/// Polls bob until `done` says so of what he reported, waking on the
/// server or his stream; a problem or a leave of `room` fails the test.
async fn poll_bob(
    bob: &mut Agent,
    server: &Server,
    room: &str,
    what: &str,
    mut done: impl FnMut(&Agent, &[Event]) -> bool,
) {
    let mut changed = server.changed();
    loop {
        let events = bob.poll().await.unwrap();
        for event in &events {
            match event {
                Event::Problem { description, .. } => panic!("problem: {description}"),
                Event::Left { room: r } if r == room => panic!("bob left {room}"),
                _ => {}
            }
        }
        if done(bob, &events) {
            return;
        }
        if !events.is_empty() {
            continue;
        }
        let stream = bob.stream_wake();
        common::look_again(what, &mut changed, Some(&stream)).await;
    }
}

/// bob comes back to a room whose Commits he missed are gone from the
/// server, so his group is behind a gap and the sync rejoins it
/// (decision mimid-1wgh.83). That rejoin loses the race for its epoch
/// to alice's next Commit: the gap stays, the next sync rejoins from
/// fresh GroupInfo without bob asking, and there is nothing to report
/// but the lost messages, once.
#[tokio::test]
async fn a_gap_rejoin_refused_for_its_epoch_is_made_again_by_the_next_sync() {
    let dir = tempfile::tempdir().unwrap();
    let server = server_with(dir.path(), &[ALICE, BOB], StreamOptions::default()).await;
    let (mut alice, bob, room) = room_with_bob(&server, dir.path()).await;
    drop(bob);
    alice
        .set_room_subject(&room, "while bob was away")
        .await
        .unwrap();
    by_hand(
        &server,
        &dir.path().join("mimid.sqlite"),
        "DELETE FROM follower_event WHERE kind = 'commit'",
    )
    .await;
    alice.send_text(&room, "after the gap").await.unwrap();

    let mut bob = common::device(&server, BOB, dir.path(), "bob").await;
    bob.fail_next(FailPoint::BeforeSend);
    poll_bob(
        &mut bob,
        &server,
        &room,
        "bob's rejoin to be queued",
        |bob, _| {
            bob.backlog()
                .unwrap()
                .outbox
                .iter()
                .any(|r| r.room == room && r.external_commits == 1)
        },
    )
    .await;
    alice.set_room_subject(&room, "moved on").await.unwrap();

    let mut lost = 0;
    poll_bob(
        &mut bob,
        &server,
        &room,
        "bob to rejoin after the refusal",
        |_, events| {
            lost += events
                .iter()
                .filter(|e| matches!(e, Event::MessagesLost { .. }))
                .count();
            lost > 0
        },
    )
    .await;
    assert_eq!(lost, 1);
    assert!(bob.backlog().unwrap().is_empty(), "{:?}", bob.backlog());
    assert_eq!(
        bob.room_subject(&room).unwrap().as_deref(),
        Some("moved on")
    );
    catch_up(&mut alice, &bob, &server, &room).await;
    common::sends(
        &mut alice,
        &server,
        &room,
        "welcome back",
        ALICE,
        &mut [&mut bob],
    )
    .await;
    common::sends(
        &mut bob,
        &server,
        &room,
        "glad to be",
        BOB,
        &mut [&mut alice],
    )
    .await;
}
