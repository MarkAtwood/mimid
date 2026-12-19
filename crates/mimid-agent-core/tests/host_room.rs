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
use mimid_agent_core::{Agent, AgentError, ChatList, DATABASE_FILE, Event, FailPoint, HostOptions};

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

/// The room URIs in `agent`'s state that are still being created.
fn creating_rooms(agent: &Agent) -> Vec<String> {
    let db = rusqlite::Connection::open(agent.database_path()).unwrap();
    let record: String = db
        .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
        .unwrap();
    let record: serde_json::Value = serde_json::from_str(&record).unwrap();
    record
        .get("creating")
        .and_then(serde_json::Value::as_object)
        .map(|creating| creating.keys().cloned().collect())
        .unwrap_or_default()
}

/// The one room URI in `agent`'s state that is still being created.
fn creating_room(agent: &Agent) -> String {
    let rooms = creating_rooms(agent);
    assert_eq!(rooms.len(), 1, "one creating room: {rooms:?}");
    rooms.into_iter().next().unwrap()
}

/// Rewrites `agent`'s state while it is closed: `creating_at` is set to
/// `at` for `room`, or removed when it is `None` (a state saved before
/// bead mimid-hehk.269).
fn set_creating_at(agent: &Agent, room: &str, at: Option<u64>) {
    let db = rusqlite::Connection::open(agent.database_path()).unwrap();
    let record: String = db
        .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
        .unwrap();
    let mut record: serde_json::Value = serde_json::from_str(&record).unwrap();
    match at {
        Some(at) => record["creating_at"] = serde_json::json!({ room: at }),
        None => {
            record.as_object_mut().unwrap().remove("creating_at");
        }
    }
    db.execute(
        "UPDATE agent_state SET record = ?1",
        [serde_json::to_string(&record).unwrap()],
    )
    .unwrap();
}

/// Removes `agent`'s Room/create outbox entry, making its creating
/// record a legacy one that no retry resolves.
fn remove_create_entry(agent: &Agent) {
    let db = rusqlite::Connection::open(agent.database_path()).unwrap();
    let removed = db
        .execute("DELETE FROM outbox WHERE kind = 'create_room'", [])
        .unwrap();
    assert_eq!(removed, 1, "one Room/create outbox entry");
}

/// An agent whose Room/create was accepted but whose answer was lost,
/// with the server's Chat then removed so the account's Chats do not
/// list the room: what the agent sees when the hub never got the
/// request. Returns the agent and the room URI.
async fn lost_create_without_chat(
    server: &common::Server,
    dir: &std::path::Path,
) -> (Agent, String) {
    let mut alice = device(server, ALICE, dir, "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    alice.fail_next(FailPoint::AfterAccepted);
    let lost = alice.host_room(&HostOptions::named("lost")).await;
    assert!(format!("{lost:?}").contains("AfterAccepted"), "{lost:?}");
    let room = creating_room(&alice);
    // The Chat is the only sign of the room the agent's Chats can
    // show; take it away, as a hub that never got Room/create would.
    let db = rusqlite::Connection::open(dir.join("mimid.sqlite")).unwrap();
    let removed = db
        .execute(
            "DELETE FROM follower_chat WHERE user_uri = ?1 AND room_id = ?2",
            rusqlite::params![ALICE, room],
        )
        .unwrap();
    assert_eq!(removed, 1, "the Chat of the lost room");
    (alice, room)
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
    assert!(
        alice.backlog().unwrap().outbox.is_empty(),
        "taking the room up ended its create entry"
    );
    alice.send_text(room, "still here").await.unwrap();
}

/// Bead mimid-hehk.269: a lost Room/create answer leaves exactly one
/// entry in the outbox; the next sync sends those same bytes again, the
/// server answers from its accepted-request record, and the room is
/// taken up without a second room or Chat.
#[tokio::test]
async fn a_lost_room_create_answer_is_retried_from_the_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    let before = groups(&alice);

    alice.fail_next(FailPoint::AfterAccepted);
    let lost = alice.host_room(&HostOptions::named("lost")).await;
    assert!(format!("{lost:?}").contains("AfterAccepted"), "{lost:?}");
    let db = rusqlite::Connection::open(alice.database_path()).unwrap();
    let kinds: Vec<String> = db
        .prepare("SELECT kind FROM outbox")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(kinds, ["create_room"], "one create entry");
    drop(db);
    drop(alice);

    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let _ = alice.poll().await.unwrap();
    let rooms: Vec<String> = alice.rooms().into_iter().map(|r| r.uri).collect();
    let [room] = &rooms[..] else {
        panic!("one room taken up: {rooms:?}");
    };
    assert_eq!(alice.room_name(room).unwrap().as_deref(), Some("lost"));
    assert_eq!(groups(&alice), before + 1, "no second group");
    assert!(alice.backlog().unwrap().outbox.is_empty(), "entry ended");
    assert_eq!(server.store.rooms().await.unwrap().len(), 1, "one room");
    let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
    assert_eq!(chats.len(), 1, "one Chat: {chats:?}");
    assert_eq!(chats[0].room_id, *room);
    alice.send_text(room, "still here").await.unwrap();
}

/// Bead mimid-hehk.269: an unbound Chat left by the creator's leave is
/// not evidence of a live room. A lost Room/create is not taken up from
/// it; the retry reaches the server, which refuses the ended membership,
/// and the agent removes the group, the creating record and the entry.
#[tokio::test]
async fn an_unbound_chat_does_not_take_up_a_lost_create() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    alice.fail_next(FailPoint::AfterAccepted);
    let lost = alice.host_room(&HostOptions::named("lost")).await;
    assert!(format!("{lost:?}").contains("AfterAccepted"), "{lost:?}");
    let room = creating_room(&alice);
    let before = groups(&alice);

    // Keep the Chat, end the membership: what a leave or removal does.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let now = u64::try_from(now).unwrap().saturating_add(1);
    assert!(
        server
            .store
            .leave_follower_room(&room, ALICE, now)
            .await
            .unwrap()
    );
    let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
    let chat = chats
        .iter()
        .find(|chat| chat.room_id == room)
        .expect("the Chat is kept");
    assert!(!chat.bound, "the Chat is unbound");

    // The fresh list has the unbound Chat. It must not take the room up,
    // remove the create entry, or count as an external-join candidate.
    let own = alice.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty() && own.failed.is_empty(), "{own:?}");
    assert!(alice.rooms().is_empty(), "the room was taken up");
    assert_eq!(groups(&alice), before, "the group was removed");
    assert_eq!(creating_room(&alice), room);
    assert_eq!(
        alice
            .backlog()
            .unwrap()
            .outbox
            .iter()
            .map(|entry| entry.creates)
            .sum::<usize>(),
        1,
        "the create entry is still there"
    );

    // The retry is sent, the server refuses the ended membership, and
    // create_refused cleans the local records up.
    let _ = alice.poll().await.unwrap();
    assert!(alice.rooms().is_empty(), "the room was taken up");
    assert!(creating_rooms(&alice).is_empty(), "the record was kept");
    assert!(alice.backlog().unwrap().outbox.is_empty(), "entry kept");
    assert_eq!(groups(&alice), before - 1, "the group was kept");
}

/// Bead mimid-hehk.269: an operator-closed room's Chat is unbound. A
/// lost Room/create is not taken up from it, and it is not an
/// external-join candidate; the retry is refused and cleans up.
#[tokio::test]
async fn a_closed_rooms_chat_does_not_take_up_a_lost_create() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    alice.fail_next(FailPoint::AfterAccepted);
    let lost = alice.host_room(&HostOptions::named("lost")).await;
    assert!(format!("{lost:?}").contains("AfterAccepted"), "{lost:?}");
    let room = creating_room(&alice);
    let before = groups(&alice);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let now = u64::try_from(now).unwrap().saturating_add(1);
    assert!(server.store.close_room(&room, now).await.unwrap());
    let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
    let chat = chats
        .iter()
        .find(|chat| chat.room_id == room)
        .expect("the Chat is kept");
    assert!(!chat.bound, "a closed room's Chat is unbound");

    // A fresh list has the unbound Chat: no take-up and no external
    // join attempt.
    let own = alice.join_own_rooms().await.unwrap();
    assert!(
        own.joined.is_empty()
            && own.failed.is_empty()
            && own.skipped.is_empty()
            && own.self_room_created.is_none(),
        "{own:?}"
    );
    assert!(alice.rooms().is_empty(), "the room was taken up");
    assert_eq!(groups(&alice), before, "the group was removed");
    assert_eq!(creating_room(&alice), room);
    assert_eq!(
        alice
            .backlog()
            .unwrap()
            .outbox
            .iter()
            .map(|entry| entry.creates)
            .sum::<usize>(),
        1,
        "the create entry was dropped"
    );

    // The retry is sent, the server refuses the closed room, and
    // create_refused cleans the local records up.
    let _ = alice.poll().await.unwrap();
    assert!(alice.rooms().is_empty(), "the room was taken up");
    assert!(creating_rooms(&alice).is_empty(), "the record was kept");
    assert!(alice.backlog().unwrap().outbox.is_empty(), "entry kept");
    assert_eq!(groups(&alice), before - 1, "the group was kept");
}

/// Bead mimid-hehk.269: a bound Chat list cached by an earlier sync
/// does not resolve a lost Room/create after the membership ends. It
/// is not used to take the room up, drop the create entry or expire
/// it; only a fresh list (or the server's answer to the retry) can do
/// that. The cached list may still be considered for an external join,
/// as any cached list is.
#[tokio::test]
async fn a_cached_bound_chat_list_does_not_resolve_a_lost_create() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    alice.fail_next(FailPoint::AfterAccepted);
    let lost = alice.host_room(&HostOptions::named("lost")).await;
    assert!(format!("{lost:?}").contains("AfterAccepted"), "{lost:?}");
    let room = creating_room(&alice);
    let before = groups(&alice);

    // The Chat is bound now: take a snapshot of the account's Chats.
    let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
    let chat = chats
        .iter()
        .find(|chat| chat.room_id == room)
        .expect("the Chat is there");
    assert!(chat.bound);
    let cached = alice.provider_handle().chats().await.unwrap();
    assert_eq!(cached.len(), 1);

    // End the membership after the snapshot, then treat the snapshot as
    // a list cached by an earlier sync: set_chats and invalidate, as the
    // store's next sync does before it conditionally supplies a new one.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let now = u64::try_from(now).unwrap().saturating_add(1);
    assert!(
        server
            .store
            .leave_follower_room(&room, ALICE, now)
            .await
            .unwrap()
    );
    alice.set_chats(cached);
    alice.invalidate_chats();

    let own = alice.join_known_own_rooms().await.unwrap();
    assert!(
        own.joined.is_empty() && own.failed.is_empty() && own.self_room_created.is_none(),
        "{own:?}"
    );
    assert!(alice.rooms().is_empty(), "the cached list took the room up");
    assert_eq!(groups(&alice), before, "the cached list removed the group");
    assert_eq!(creating_room(&alice), room);
    assert_eq!(
        alice
            .backlog()
            .unwrap()
            .outbox
            .iter()
            .map(|entry| entry.creates)
            .sum::<usize>(),
        1,
        "the cached list dropped the create entry"
    );
    let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
    let chat = chats
        .iter()
        .find(|chat| chat.room_id == room)
        .expect("the Chat is kept");
    assert!(
        chat.private_metadata.is_none(),
        "the cached list wrote acceptance: {:?}",
        chat.private_metadata
    );

    // A fresh list shows the Chat unbound, so it still does not take the
    // room up. The poll sends the retry; the server refuses the ended
    // membership; create_refused cleans up.
    let own = alice.join_own_rooms().await.unwrap();
    assert!(
        own.joined.is_empty()
            && own.failed.is_empty()
            && own.skipped.is_empty()
            && own.self_room_created.is_none(),
        "{own:?}"
    );
    assert!(alice.rooms().is_empty(), "the fresh list took the room up");
    assert_eq!(groups(&alice), before, "the fresh list removed the group");
    assert_eq!(
        alice
            .backlog()
            .unwrap()
            .outbox
            .iter()
            .map(|entry| entry.creates)
            .sum::<usize>(),
        1,
        "the fresh list dropped the create entry"
    );

    let _ = alice.poll().await.unwrap();
    assert!(alice.rooms().is_empty(), "the retry took the room up");
    assert!(creating_rooms(&alice).is_empty(), "the record was kept");
    assert!(alice.backlog().unwrap().outbox.is_empty(), "entry kept");
    assert_eq!(groups(&alice), before - 1, "the group was kept");
}

/// Bead mimid-hehk.269: freshness gates only creating-room take-up and
/// expiry. A cached Chat list still drives an external join, so a
/// failed join is retried even when the Chat list itself did not
/// change.
#[tokio::test]
async fn a_cached_chat_list_still_joins_a_bound_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(&HostOptions::named("room")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |event| match event {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(bob.join(number).await.unwrap(), room);
    // A fresh pass records the account's acceptance of the room.
    bob.join_own_rooms().await.unwrap();
    let cached = bob.provider_handle().chats().await.unwrap();
    assert_eq!(cached.len(), 1);

    // bob's second device sees the same list as a cached snapshot: the
    // marker is cleared, but the bound, accepted Chat is still a join
    // candidate.
    let mut bob2 = device(&server, BOB, dir.path(), "bob2").await;
    bob2.set_chats(cached);
    bob2.invalidate_chats();
    let own = bob2.join_known_own_rooms().await.unwrap();
    assert_eq!(own.joined, std::slice::from_ref(&room), "{own:?}");
    assert!(own.failed.is_empty(), "{own:?}");
}

/// Bead mimid-hehk.269: a legacy creating room (its Room/create outbox
/// entry is gone) that the account's Chats never list, with no messages
/// and no other outbox entry, is removed with its group once it is older
/// than `creating_expiry`.
#[tokio::test]
async fn an_empty_creating_room_expires_with_its_group() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let (alice, room) = lost_create_without_chat(&server, dir.path()).await;
    remove_create_entry(&alice);
    let before = groups(&alice);
    drop(alice);
    set_creating_at(
        &device(&server, ALICE, dir.path(), "alice").await,
        &room,
        Some(0),
    );
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.set_creating_expiry(Duration::from_secs(1));
    let own = alice.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty() && own.failed.is_empty(), "{own:?}");
    assert!(alice.rooms().is_empty(), "the room was not taken up");
    assert_eq!(groups(&alice), before - 1, "the group was removed");
    assert!(alice.backlog().unwrap().outbox.is_empty(), "entry removed");
    let db = rusqlite::Connection::open(alice.database_path()).unwrap();
    let record: String = db
        .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
        .unwrap();
    let record: serde_json::Value = serde_json::from_str(&record).unwrap();
    assert!(
        record
            .get("creating")
            .and_then(serde_json::Value::as_object)
            .is_none_or(serde_json::Map::is_empty)
    );
    assert!(
        record
            .get("creating_at")
            .and_then(serde_json::Value::as_object)
            .is_none_or(serde_json::Map::is_empty)
    );
}

/// Bead mimid-hehk.269: a legacy creating room with other activity is
/// kept past the expiry: here a message queued after its Room/create
/// entry was removed.
#[tokio::test]
async fn a_creating_room_with_activity_is_not_expired() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let (alice, room) = lost_create_without_chat(&server, dir.path()).await;
    remove_create_entry(&alice);
    let before = groups(&alice);
    let db = rusqlite::Connection::open(alice.database_path()).unwrap();
    let user: i64 = db
        .query_row("SELECT user_id FROM agent_state", [], |row| row.get(0))
        .unwrap();
    db.execute(
        "INSERT INTO outbox (user_id, room, kind, wire, removed, queued_at)
         VALUES (?1, ?2, 'message', x'00', '[]', 0)",
        rusqlite::params![user, room],
    )
    .unwrap();
    drop(db);
    drop(alice);
    set_creating_at(
        &device(&server, ALICE, dir.path(), "alice").await,
        &room,
        Some(0),
    );
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.set_creating_expiry(Duration::from_secs(1));
    alice.join_own_rooms().await.unwrap();
    assert_eq!(groups(&alice), before, "the active room's group is kept");
    let backlog = alice.backlog().unwrap();
    assert_eq!(backlog.outbox.len(), 1, "{backlog:?}");
    assert_eq!(backlog.outbox[0].creates, 0, "{backlog:?}");
    assert_eq!(backlog.outbox[0].messages, 1, "{backlog:?}");
}

/// Bead mimid-hehk.269: a legacy creating room saved before
/// `creating_at` existed starts its expiry clock when this version first
/// sees it, so the upgrade does not expire it at once, even with a zero
/// expiry.
#[tokio::test]
async fn an_old_creating_room_starts_its_expiry_clock_when_first_seen() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let (alice, room) = lost_create_without_chat(&server, dir.path()).await;
    remove_create_entry(&alice);
    let before = groups(&alice);
    drop(alice);
    set_creating_at(
        &device(&server, ALICE, dir.path(), "alice").await,
        &room,
        None,
    );
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.set_creating_expiry(Duration::ZERO);
    alice.join_own_rooms().await.unwrap();
    assert_eq!(
        groups(&alice),
        before,
        "the first pass only starts the clock"
    );
    assert_eq!(creating_room(&alice), room);
    // The next pass sees a timestamp and the zero expiry passes.
    alice.join_own_rooms().await.unwrap();
    assert_eq!(groups(&alice), before - 1, "the second pass expires it");
    assert!(alice.backlog().unwrap().outbox.is_empty());
}

/// Bead mimid-hehk.269: a legacy creating room whose cached Chat list has
/// been consumed is expired only after its deadline, when
/// `join_known_own_rooms` fetches a fresh list itself. The cached empty
/// list is not proof of absence.
#[tokio::test]
async fn a_due_legacy_creating_room_fetches_a_fresh_chat_list() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let (mut alice, room) = lost_create_without_chat(&server, dir.path()).await;
    remove_create_entry(&alice);
    let before = groups(&alice);
    alice.set_creating_expiry(Duration::from_secs(1));

    // Consume the cached empty list while the room is too new to expire.
    alice.set_chats(ChatList::default());
    alice.join_known_own_rooms().await.unwrap();
    assert_eq!(groups(&alice), before, "the cached list expired a room");
    assert_eq!(creating_room(&alice), room);

    // Past the deadline, the same call fetches a fresh list in this pass
    // and expires the legacy record against it.
    alice.advance_clock(Duration::from_secs(2));
    alice.join_known_own_rooms().await.unwrap();
    assert_eq!(groups(&alice), before - 1, "the fresh list expired it");
    assert!(alice.backlog().unwrap().outbox.is_empty());
}

/// Bead mimid-hehk.269: a creating room that still has its Room/create
/// outbox entry is retryable, so even a fresh empty Chat list and a zero
/// expiry do not remove its group. The next poll sends the same request
/// and takes the room up.
#[tokio::test]
async fn a_create_entry_is_not_expired_by_a_fresh_empty_chat_list() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let (mut alice, room) = lost_create_without_chat(&server, dir.path()).await;
    let before = groups(&alice);
    // Recovery must come from the stored room, not the accepted row for
    // the Chat this fixture removed.
    let db = rusqlite::Connection::open(dir.path().join("mimid.sqlite")).unwrap();
    db.execute("DELETE FROM accepted_request", []).unwrap();
    drop(db);
    alice.set_creating_expiry(Duration::ZERO);

    // join_own_rooms fetches an empty list in this pass, so expiry runs,
    // but the create entry makes it skip this room.
    alice.join_own_rooms().await.unwrap();
    assert_eq!(groups(&alice), before, "the retryable room was expired");
    assert_eq!(creating_room(&alice), room);
    let creates = |alice: &Agent| {
        alice
            .backlog()
            .unwrap()
            .outbox
            .iter()
            .map(|entry| entry.creates)
            .sum::<usize>()
    };
    assert_eq!(creates(&alice), 1, "the create entry is still there");

    let _ = alice.poll().await.unwrap();
    let rooms: Vec<String> = alice.rooms().into_iter().map(|room| room.uri).collect();
    assert!(rooms.contains(&room), "{rooms:?}");
    assert_eq!(groups(&alice), before, "the retry kept the group");
    assert_eq!(creates(&alice), 0, "the retry took the room up");
    let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
    assert_eq!(chats.iter().filter(|chat| chat.room_id == room).count(), 1);
}

/// Bead mimid-hehk.269: a Room/create entry older than the server's
/// accepted-request retention is still retried. The hub's room and
/// creator identify it, so the retry recovers the room instead of
/// deleting the group. The timer does not remove a room whose
/// Room/create entry still exists, however old it is.
#[tokio::test]
async fn a_create_entry_older_than_thirty_days_is_still_retried() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let (alice, room) = lost_create_without_chat(&server, dir.path()).await;
    let before = groups(&alice);
    // The accepted row is gone too, as after its retention; the room
    // row is what recovery uses.
    let db = rusqlite::Connection::open(dir.path().join("mimid.sqlite")).unwrap();
    db.execute("DELETE FROM accepted_request", []).unwrap();
    drop(db);
    let db = rusqlite::Connection::open(alice.database_path()).unwrap();
    db.execute(
        "UPDATE outbox SET queued_at = 0 WHERE kind = 'create_room'",
        [],
    )
    .unwrap();
    drop(db);
    drop(alice);

    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.advance_clock(Duration::from_secs(31 * 24 * 60 * 60));
    let _ = alice.poll().await.unwrap();

    let rooms: Vec<String> = alice.rooms().into_iter().map(|r| r.uri).collect();
    assert!(rooms.contains(&room), "{rooms:?}");
    assert_eq!(groups(&alice), before, "the retry kept the group");
    let backlog = alice.backlog().unwrap();
    assert!(backlog.out_of_sync.is_empty(), "{backlog:?}");
    assert_eq!(
        backlog
            .outbox
            .iter()
            .map(|entry| entry.creates)
            .sum::<usize>(),
        0,
        "the create entry was taken up: {backlog:?}"
    );
    let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
    assert_eq!(chats.iter().filter(|c| c.room_id == room).count(), 1);
    let db = rusqlite::Connection::open(dir.path().join("mimid.sqlite")).unwrap();
    let accepted: i64 = db
        .query_row(
            "SELECT count(*) FROM accepted_request WHERE kind = 'create_room'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(accepted, 1, "the recovery recorded the answer");
}

/// Bead mimid-hehk.269: the local creating expiry of a legacy record is
/// not capped at the server's 30-day accepted-request retention.
#[tokio::test]
async fn a_creating_expiry_longer_than_thirty_days_is_not_capped() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let (mut alice, room) = lost_create_without_chat(&server, dir.path()).await;
    remove_create_entry(&alice);
    let before = groups(&alice);
    alice.set_creating_expiry(Duration::from_secs(60 * 24 * 60 * 60));

    alice.advance_clock(Duration::from_secs(31 * 24 * 60 * 60));
    alice.join_own_rooms().await.unwrap();
    assert_eq!(groups(&alice), before, "31 days is inside 60");
    assert_eq!(creating_room(&alice), room);
    assert!(alice.backlog().unwrap().outbox.is_empty());

    alice.advance_clock(Duration::from_secs(30 * 24 * 60 * 60));
    alice.join_own_rooms().await.unwrap();
    assert_eq!(groups(&alice), before - 1, "61 days is past 60");
    assert!(alice.backlog().unwrap().outbox.is_empty());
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
    // Before bead mimid-hehk.269 there was no Room/create outbox
    // entry; remove it too, so this is the old state it simulates.
    let removed = db.execute("DELETE FROM outbox", []).unwrap();
    assert_eq!(removed, 1, "the Room/create entry of the lost request");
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
    let backlog = alice.backlog().unwrap();
    assert_eq!(backlog.outbox.len(), 2, "{backlog:?}");
    assert_eq!(
        backlog
            .outbox
            .iter()
            .map(|room| room.creates)
            .sum::<usize>(),
        1,
        "the lost Room/create: {backlog:?}"
    );
    assert_eq!(
        backlog
            .outbox
            .iter()
            .map(|room| room.external_commits)
            .sum::<usize>(),
        1,
        "the join: {backlog:?}"
    );
    alice.send_text(&held, "kept").await.unwrap();
    alice.join(number).await.unwrap();
    assert_eq!(groups(&alice), named + 1);
}
