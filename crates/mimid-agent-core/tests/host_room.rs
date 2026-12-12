//! `Agent::host_room` builds a new room's MLS group, its first Commit
//! and the merge in one transaction of the agent's database (beads
//! mimid-604m.2, mimid-604m.6).
//!
//! OpenMLS writes each piece of a group to the store as it goes, and a
//! write with no transaction open is a transaction of its own: 28 of
//! them, four fsyncs each, with the caller holding the agent mutex
//! across all of them.
//!
//! Oracle: SQLite's own atomicity. Rows written in one transaction either
//! all survive a failure inside it or none do, so a failure between the
//! group and its first Commit that leaves no row behind is a failure
//! inside one transaction; 28 of them could not roll back together. The
//! count of rows the agent's database holds is the observation, read on a
//! second connection as a front end reads it; the failure is
//! `FailPoint::FirstCommit`.

#![forbid(unsafe_code)]
// The failure is `Agent::fail_next`, so this needs the crate's own
// `fail-points` feature, which `--all-features` turns on.
#![cfg(feature = "fail-points")]

mod common;

use std::time::Duration;

use common::{ALICE, BOB, device, poll_until, server};
use mimid_agent_core::{Agent, AgentError, DATABASE_FILE, Event, FailPoint, HostOptions};

/// How many rows the agent's database holds, over every table: what a
/// rolled-back transaction must leave unchanged. Read on a second
/// connection, as a front end reads the agent's database.
fn rows(agent: &Agent) -> i64 {
    let database = rusqlite::Connection::open(agent.database_path()).unwrap();
    let tables: Vec<String> = database
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(
        tables.iter().any(|name| name == "openmls_group_data"),
        "the agent's database holds OpenMLS's tables: {tables:?}"
    );
    tables
        .iter()
        .map(|name| {
            database
                .query_row(&format!("SELECT count(*) FROM \"{name}\""), [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap()
        })
        .sum()
}

/// A failure between the new group and its first Commit leaves nothing of
/// the group in the agent's database, and the next attempt makes a room
/// that works: alice hosts a one-to-one room and invites bob.
#[tokio::test(flavor = "multi_thread")]
async fn a_half_built_group_leaves_no_row_behind() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    bob.allow(ALICE).await.unwrap();
    // So that hosting does not publish alice's first KeyPackage, which
    // writes rows of its own.
    alice.publish_key_packages(1).await.unwrap();

    let before = rows(&alice);
    alice.fail_next(FailPoint::FirstCommit);
    let error = alice
        .host_room(&HostOptions::direct())
        .await
        .expect_err("the fail point makes the first Commit fail");
    assert!(format!("{error}").contains("FirstCommit"), "{error:?}");
    assert_eq!(
        rows(&alice),
        before,
        "the group rolled back with its first Commit"
    );
    assert!(alice.rooms().is_empty(), "no room was made");

    // The agent is usable afterwards: the rollback read its state and
    // groups back from the database, and the next room is a whole one.
    let room = alice.host_room(&HostOptions::direct()).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    assert!(rows(&alice) > before, "the second room was written");
    assert_eq!(
        alice.participants(&room).unwrap(),
        vec![ALICE.to_owned(), BOB.to_owned()]
    );
}

/// How many MLS groups the agent's database holds state for, read on a
/// second connection from OpenMLS's own table: a group leaked by a failed
/// Room/create is one more here, whatever the agent's state says.
fn groups(agent: &Agent) -> i64 {
    rusqlite::Connection::open(agent.database_path())
        .unwrap()
        .query_row(
            "SELECT count(DISTINCT group_id) FROM openmls_group_data",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// a1, a device of alice whose signature key the server no longer binds
/// to the account: a2, her other device, forgot it after a1 published.
/// a1 still believes the key bound, so it sends Room/create without
/// publishing first, and the server refuses it with `invalidArguments`
/// (docs/design/binary-live-stream.md §8.4 condition 2), as it refused
/// every self room of the host behind bead mimid-1gaw.
async fn refused_device(server: &common::Server, dir: &std::path::Path) -> Agent {
    let mut a1 = device(server, ALICE, dir, "a1").await;
    a1.publish_key_packages(1).await.unwrap();
    let mut a2 = device(server, ALICE, dir, "a2").await;
    let a1_id = a2
        .devices()
        .await
        .unwrap()
        .into_iter()
        .find(|d| !d.this_device)
        .expect("a1 listed")
        .id;
    a2.forget_device(&a1_id).await.unwrap();
    a1
}

/// Bead mimid-hehk.107: a self room the server refuses leaves no MLS
/// group behind, however often it is tried, and is not tried again at
/// the next pass but after a wait that grows with each refusal.
#[tokio::test]
async fn a_refused_self_room_leaks_no_group_and_waits_to_try_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut a1 = refused_device(&server, dir.path()).await;
    let refused = a1.host_room(&HostOptions::self_room()).await;
    assert!(
        matches!(&refused, Err(AgentError::Method { kind, .. }) if kind == "invalidArguments"),
        "{refused:?}"
    );
    a1.set_self_room_enabled(true);
    let before = groups(&a1);

    let first = a1.join_own_rooms().await.unwrap();
    assert_eq!(first.self_room_created, None, "{first:?}");
    assert_eq!(groups(&a1), before, "the refused room's group was kept");
    let first_wait = a1.self_room_not_before().expect("a wait") - a1.clock_now();
    // One failure: a minute's ceiling, at least half of it (equal jitter).
    assert!(
        first_wait >= Duration::from_secs(30) && first_wait <= Duration::from_secs(60),
        "{first_wait:?}"
    );

    // The next pass, before the wait is out, does not ask: an attempt
    // would be refused again and draw a new wait.
    let held = a1.self_room_not_before();
    let early = a1.join_own_rooms().await.unwrap();
    assert_eq!(early.self_room_created, None, "{early:?}");
    assert_eq!(
        a1.self_room_not_before(),
        held,
        "tried again before the wait"
    );

    // After it, it asks again, is refused, keeps no group, and waits
    // longer: two failures, a ceiling of two minutes.
    a1.advance_clock(first_wait);
    let second = a1.join_own_rooms().await.unwrap();
    assert_eq!(second.self_room_created, None, "{second:?}");
    assert_eq!(groups(&a1), before, "the refused room's group was kept");
    let second_wait = a1.self_room_not_before().expect("a wait") - a1.clock_now();
    assert!(
        second_wait >= Duration::from_secs(60) && second_wait <= Duration::from_secs(120),
        "{second_wait:?}"
    );
}

/// Bead mimid-hehk.107: a Room/create whose answer is lost keeps its
/// group, across a restart and its sweep, since the hub may host the
/// room; once the account's Chats list the room it is taken up, not made
/// again, and works.
#[tokio::test]
async fn a_lost_room_create_answer_keeps_the_group_and_the_room_is_taken_up() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    let before = groups(&alice);

    alice.fail_next(FailPoint::AfterAccepted);
    let lost = alice.host_room(&HostOptions::named("lost")).await;
    assert!(format!("{lost:?}").contains("AfterAccepted"), "{lost:?}");
    assert!(alice.rooms().is_empty(), "taken up without an answer");
    assert_eq!(groups(&alice), before + 1, "the group was not kept");
    drop(alice);
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    assert_eq!(groups(&alice), before + 1, "the sweep deleted the group");

    let own = alice.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty() && own.failed.is_empty(), "{own:?}");
    let rooms: Vec<String> = alice.rooms().into_iter().map(|r| r.uri).collect();
    let [room] = &rooms[..] else {
        panic!("one room taken up: {rooms:?}");
    };
    assert_eq!(alice.room_name(room).unwrap().as_deref(), Some("lost"));
    assert_eq!(groups(&alice), before + 1);
    alice.send_text(room, "still here").await.unwrap();
}

/// Bead mimid-hehk.107: the sweep at open deletes a group nothing names,
/// as a failed Room/create left before, and keeps one named by each
/// record that can name one: a room (`group_rooms`), a Room/create
/// waiting for its answer (`creating`), and an external Commit waiting in
/// the outbox; a pending invite, which holds no group, can still be
/// joined after it.
#[tokio::test]
async fn the_sweep_at_open_deletes_only_groups_nothing_names() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    alice.publish_key_packages(2).await.unwrap();
    alice.allow(BOB).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();

    // An orphan: a lost answer whose record is then removed, as an
    // earlier version kept no record of a failed Room/create.
    alice.fail_next(FailPoint::AfterAccepted);
    alice
        .host_room(&HostOptions::named("orphan"))
        .await
        .unwrap_err();
    let with_orphan = groups(&alice);
    drop(alice);
    let db = rusqlite::Connection::open(dir.path().join("alice").join(DATABASE_FILE)).unwrap();
    let removed = db
        .execute(
            "UPDATE agent_state SET record = json_remove(record, '$.creating') \
             WHERE json_extract(record, '$.creating') IS NOT NULL",
            [],
        )
        .unwrap();
    assert_eq!(removed, 1, "the record of the lost Room/create");
    drop(db);
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    assert_eq!(groups(&alice), with_orphan - 1, "the orphan was kept");

    // One group per record that names one, and an invite. The invite
    // first: a poll would send the external Commit.
    let invited = bob.host_room(&HostOptions::named("invited")).await.unwrap();
    bob.invite(&invited, ALICE).await.unwrap();
    let number = poll_until(&mut alice, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    let held = alice.host_room(&HostOptions::named("held")).await.unwrap();
    alice.fail_next(FailPoint::AfterAccepted);
    alice
        .host_room(&HostOptions::named("waiting"))
        .await
        .unwrap_err();
    let open = bob.host_room(&HostOptions::named("open")).await.unwrap();
    bob.set_room_access(&open, None, Some(true)).await.unwrap();
    alice.fail_next(FailPoint::BeforeSend);
    alice.join_open(&open).await.unwrap_err();
    let named = groups(&alice);
    assert_eq!(named, with_orphan - 1 + 3);

    drop(alice);
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    assert_eq!(groups(&alice), named, "the sweep deleted a named group");
    assert_eq!(alice.backlog().unwrap().outbox.len(), 1);
    alice.send_text(&held, "kept").await.unwrap();
    alice.join(number).await.unwrap();
    assert_eq!(groups(&alice), named + 1);
}
