//! Regression tests for bead mimid-hehk.272: what an outbox entry of a
//! room being left does, what a room does while its own Commit is queued
//! in receive's paused path, and the automatic resync of a room whose
//! accepted Commit could not be merged.
//!
//! Oracles: the events receive reports and the agent's backlog, with the
//! same bytes sent again rather than a second encryption.

#![forbid(unsafe_code)]
// The fail points and the test clock are behind the crate's `fail-points`
// feature, which `--all-features` turns on.
#![cfg(feature = "fail-points")]

mod common;

use std::time::Duration;

use common::{ALICE, BOB, CAROL, device, server};
use mimid_agent_core::{
    Agent, AgentError, DATABASE_FILE, Event, FailPoint, HostOptions, mark_out_of_sync,
};
use mimid_live::OpKind;

/// `guest` joins `room` of `host`'s.
async fn join(host: &mut Agent, guest: &mut Agent, server: &common::Server, room: &str) {
    guest.publish_key_packages(2).await.unwrap();
    host.invite(room, guest.user()).await.unwrap();
    let number = common::poll_until(guest, server, |event| match event {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    guest.join(number).await.unwrap();
}

/// A room Alice, Bob and Carol are in, all caught up.
async fn three_member_room(
    host: &mut Agent,
    bob: &mut Agent,
    carol: &mut Agent,
    server: &common::Server,
) -> String {
    let room = host
        .host_room(&HostOptions::named("cleanup"))
        .await
        .unwrap();
    join(host, bob, server, &room).await;
    join(host, carol, server, &room).await;
    common::catch_up(bob, host, server, &room).await;
    common::catch_up(carol, host, server, &room).await;
    room
}

/// Bead mimid-hehk.272 (1): a room left while a message is queued behind
/// its leave proposals leaves no entry in the outbox. Before the fix the
/// entry survived finish_leaving and was given up later as its room gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_left_rooms_queued_entries_are_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room = alice.host_room(&HostOptions::named("solo")).await.unwrap();

    // The leave proposals wait in the outbox, unsent, and a message queues
    // behind them. The next leave sends the proposals; the hub accepts
    // them, the user is the last participant, and the room is left.
    alice.fail_next(FailPoint::BeforeSend);
    assert!(alice.leave(&room).await.is_err());
    let after = match alice.send_text(&room, "after the leave").await {
        Err(AgentError::Queued { message_id, .. }) => message_id,
        sent => panic!("the message after the leave did not queue: {sent:?}"),
    };
    alice.leave(&room).await.unwrap();

    assert_eq!(alice.rooms()[0].status, mimid_agent_core::RoomStatus::Left);
    let backlog = alice.backlog().unwrap();
    assert!(
        backlog.outbox.is_empty(),
        "the left room's queued entry survived: {backlog:?}"
    );
    let events = alice.poll().await.unwrap();
    assert!(
        !events.iter().any(|event| matches!(
            event,
            Event::Unsent { message_id, .. } if *message_id == after
        ) || matches!(event, Event::Problem { .. })),
        "the left room's queued entry was given up: {events:#?}"
    );
}

/// Bead mimid-hehk.272 (2): a Commit that receive's paused path leaves
/// queued holds its room, so a later removal Commit of the same fetch
/// waits instead of removing the device before its own Commit is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_commit_holds_its_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let mut carol = device(&server, CAROL, dir.path(), "carol").await;
    let room = three_member_room(&mut alice, &mut bob, &mut carol, &server).await;

    // Carol is an admin, so she can remove Bob after Alice's leave.
    alice.change_role(&room, CAROL, 3).await.unwrap();
    common::catch_up(&mut bob, &alice, &server, &room).await;
    common::catch_up(&mut carol, &alice, &server, &room).await;

    // Alice's leave proposals make Bob the first eligible committer.
    // Carol's kick of Bob follows them in the same fetch.
    alice.leave(&room).await.unwrap();
    // Carol stores Alice's proposals so her Commit can include them, as
    // the hub requires; Bob has not read them yet. Her leave is two
    // proposals (the Remove and the participant-list update), and one
    // poll may deliver only the first: wait for both, not for a poll.
    let mut proposals = 0;
    common::poll_until(&mut carol, &server, |event| {
        if matches!(
            event,
            Event::Proposal { room: r, sender }
                if *r == room && sender.as_deref() == Some(ALICE)
        ) {
            proposals += 1;
        }
        (proposals == 2).then_some(())
    })
    .await;
    carol.kick(&room, BOB).await.unwrap();
    server.drained().await;
    bob.provider_handle().fail_next_request(OpKind::Update);
    let events = bob.poll().await.unwrap();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::Left { room: r } if *r == room)),
        "the removal went past the queued Commit: {events:#?}"
    );
    assert_eq!(bob.rooms()[0].status, mimid_agent_core::RoomStatus::Active);
    let backlog = bob.backlog().unwrap();
    assert_eq!(backlog.outbox.len(), 1, "{backlog:?}");
    assert_eq!(backlog.outbox[0].commits, 1, "{backlog:?}");
}

/// Puts `bob`'s accepted-but-unmergeable Commit and its mark in place:
/// his answer to a rekey is lost, and the group is marked out of sync as
/// the fail point's merge failure would mark it.
async fn bob_with_an_unmergeable_commit(
    server: &common::Server,
    dir: &std::path::Path,
) -> (Agent, String, u64) {
    let mut bob = device(server, BOB, dir, "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let mut alice = device(server, ALICE, dir, "alice").await;
    let room = alice
        .host_room(&HostOptions::named("resync"))
        .await
        .unwrap();
    join(&mut alice, &mut bob, server, &room).await;
    common::catch_up(&mut bob, &alice, server, &room).await;
    let before = bob.epoch(&room).unwrap();

    bob.fail_next(FailPoint::AfterAccepted);
    assert!(bob.rekey(&room).await.is_err());
    drop(bob);
    let path = dir.join("bob").join(DATABASE_FILE);
    let db = rusqlite::Connection::open(&path).unwrap();
    let record: String = db
        .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
        .unwrap();
    let record = mark_out_of_sync(&record, &room, before, "a Commit failed").unwrap();
    db.execute("UPDATE agent_state SET record = ?1", [&record])
        .unwrap();
    drop(db);
    (device(server, BOB, dir, "bob").await, room, before)
}

/// Bead mimid-hehk.272 (3): a room whose accepted Commit cannot be merged
/// is not reported at once; after the first backoff it resyncs itself,
/// with no Problem when that succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_commit_that_cannot_merge_resyncs_itself() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (mut bob, room, before) = bob_with_an_unmergeable_commit(&server, dir.path()).await;

    let events = bob.poll().await.unwrap();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::Problem { .. })),
        "the room did not resync by itself: {events:#?}"
    );
    let marked = bob.backlog().unwrap().out_of_sync;
    assert_eq!(marked.len(), 1, "{marked:?}");
    assert_eq!(marked[0].room, room);
    assert!(bob.backlog().unwrap().outbox.is_empty());

    // The mark and its automatic retry survive a restart (bead
    // mimid-hehk.272); the backoff restarts at one minute.
    drop(bob);
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let wait = bob.automatic_resync_not_before(&room).unwrap() - bob.clock_now();
    assert!(
        wait >= Duration::from_secs(30) && wait <= Duration::from_secs(60),
        "the first wait is a minute's ceiling: {wait:?}"
    );
    bob.advance_clock(wait);
    let events = bob.poll().await.unwrap();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::Problem { .. })),
        "the resync was reported: {events:#?}"
    );
    assert!(bob.backlog().unwrap().out_of_sync.is_empty());
    assert!(bob.epoch(&room).unwrap() > before);
}

/// The automatic resync retries a failure with the backoff, and reports
/// once, not once per retry.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_automatic_resync_reports_once_and_backs_off() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (mut bob, room, _) = bob_with_an_unmergeable_commit(&server, dir.path()).await;
    assert!(
        !bob.poll()
            .await
            .unwrap()
            .iter()
            .any(|event| matches!(event, Event::Problem { .. })),
        "the accepted Commit was reported before the automatic resync"
    );

    bob.provider_handle()
        .fail_next_request(OpKind::FetchGroupInfo);
    let first = bob.automatic_resync_not_before(&room).unwrap() - bob.clock_now();
    assert!(
        first >= Duration::from_secs(30) && first <= Duration::from_secs(60),
        "{first:?}"
    );
    bob.advance_clock(first);
    let events = bob.poll().await.unwrap();
    let problems: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Event::Problem { description, .. } => Some(description.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(problems.len(), 1, "{events:#?}");
    assert!(problems[0].contains("resync"), "{problems:?}");
    assert!(!bob.backlog().unwrap().out_of_sync.is_empty());

    // The second wait is a two-minute ceiling: a second short of it is
    // not enough, and no second Problem is made while it keeps failing.
    let second = bob.automatic_resync_not_before(&room).unwrap() - bob.clock_now();
    assert!(
        second >= Duration::from_secs(60) && second <= Duration::from_secs(120),
        "{second:?}"
    );
    let fetched = bob.provider_handle().requests(OpKind::FetchGroupInfo);
    bob.advance_clock(second - Duration::from_secs(1));
    let events = bob.poll().await.unwrap();
    assert_eq!(
        bob.provider_handle().requests(OpKind::FetchGroupInfo),
        fetched,
        "retried before the backoff"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::Problem { .. })),
        "{events:#?}"
    );

    // At the second wait it tries again, and succeeds silently.
    bob.advance_clock(Duration::from_secs(1));
    let events = bob.poll().await.unwrap();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::Problem { .. })),
        "{events:#?}"
    );
    assert!(bob.backlog().unwrap().out_of_sync.is_empty(), "{room}");
}
