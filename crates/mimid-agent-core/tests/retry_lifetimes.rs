//! Regression tests for bead mimid-hehk.286: what the agent does with a
//! Welcome whose ratchet tree cannot be fetched, and with an outbox entry
//! the provider keeps answering `serverFail`, `serverUnavailable` or
//! `unauthorized`.
//!
//! Oracles: the provider's request counts, the rows of the agent's own
//! `awaiting_tree` and `outbox` tables, and the events receive reports.
//! Every wait is the agent's test clock, never a sleep.

#![forbid(unsafe_code)]
// The test clock and the provider's answers are behind the crate's
// `fail-points` feature, which `--all-features` turns on.
#![cfg(feature = "fail-points")]

mod common;

use std::time::Duration;

use common::{ALICE, device, server, server_with};
use mimid_agent_core::{Agent, AgentError, DATABASE_FILE, Event, HostOptions};
use mimid_live::{OpKind, code};
use mimid_server::stream::StreamOptions;

/// Alice alone in a room of her own.
async fn own_room(agent: &mut Agent, name: &str) -> String {
    agent.host_room(&HostOptions::named(name)).await.unwrap()
}

/// Makes Alice's send fail with `code`, and returns the queued message's
/// ID. The entry stays in the outbox.
async fn queue_a_message(agent: &mut Agent, room: &str, code: &str) -> mimi_content::MessageId {
    agent
        .provider_handle()
        .answer_requests(OpKind::Send, Some(room), code, u32::MAX);
    match agent.send_text(room, "held by the provider").await {
        Err(AgentError::Queued { message_id, .. }) => message_id,
        sent => panic!("the send was not queued: {sent:?}"),
    }
}

/// The `outbox` row of `agent`'s database, by room.
fn outbox_row(dir: &std::path::Path, name: &str, room: &str) -> (i64, i64, i64) {
    let db = rusqlite::Connection::open(dir.join(name).join(DATABASE_FILE)).unwrap();
    db.query_row(
        "SELECT queued_at, retry_at, failures FROM outbox WHERE room = ?1",
        [room],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .unwrap()
}

/// `serverFail`, `serverUnavailable` and `unauthorized` all leave the
/// entry queued, but a failure is not asked again at the very next
/// receive: the room backs off (bead mimid-hehk.286). Before the fix
/// each of these sent the same bytes at every receive.
#[tokio::test]
async fn transient_failures_back_off_before_the_next_send() {
    for (code, name) in [
        (code::SERVER_FAIL, "server-fail"),
        (code::SERVER_UNAVAILABLE, "server-unavailable"),
        (code::UNAUTHORIZED, "unauthorized"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let mut alice = device(&server, ALICE, dir.path(), "alice").await;
        let room = own_room(&mut alice, name).await;
        queue_a_message(&mut alice, &room, code).await;
        let sent = alice.provider_handle().requests(OpKind::Send);
        assert_eq!(sent, 1, "{code}: the first send");
        // The next receive is too soon.
        let events = alice.poll().await.unwrap();
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Unsent { .. } | Event::Problem { .. })),
            "{code}: a transient failure is not a refusal: {events:#?}"
        );
        assert_eq!(
            alice.provider_handle().requests(OpKind::Send),
            sent,
            "{code}: sent again at once"
        );
        assert_eq!(alice.backlog().unwrap().outbox.len(), 1, "{code}");

        // At the end of the first backoff it goes again, with the same
        // bytes, and is still not given up.
        alice.advance_clock(Duration::from_secs(60));
        let events = alice.poll().await.unwrap();
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Unsent { .. } | Event::Problem { .. })),
            "{code}: {events:#?}"
        );
        assert_eq!(
            alice.provider_handle().requests(OpKind::Send),
            sent + 1,
            "{code}: not sent at the backoff's end"
        );
        assert_eq!(alice.backlog().unwrap().outbox.len(), 1, "{code}");
    }
}

/// One room's backoff does not hold another room's entry: B goes while
/// A's retry time is still to come.
#[tokio::test]
async fn one_rooms_backoff_does_not_hold_another() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room_a = own_room(&mut alice, "A").await;
    let room_b = own_room(&mut alice, "B").await;

    queue_a_message(&mut alice, &room_a, code::SERVER_UNAVAILABLE).await;
    // B's send fails without leaving the agent, so it has an entry and
    // no failure the provider's breaker sees.
    alice.provider_handle().fail_next_request(OpKind::Send);
    assert!(matches!(
        alice.send_text(&room_b, "held too").await,
        Err(AgentError::Queued { .. })
    ));

    // Put the two rooms' retry times apart by hand: A's an hour on, B's
    // due now. A's answer is taken away so its retry would succeed.
    let future = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 3_600_000;
    let db = rusqlite::Connection::open(dir.path().join("alice").join(DATABASE_FILE)).unwrap();
    db.execute(
        "UPDATE outbox SET retry_at = ?1, failures = 1 WHERE room = ?2",
        rusqlite::params![i64::try_from(future).unwrap(), room_a],
    )
    .unwrap();
    db.execute("UPDATE outbox SET retry_at = 0 WHERE room = ?1", [&room_b])
        .unwrap();
    drop(db);
    alice.provider_handle().answer_requests(
        OpKind::Send,
        Some(&room_a),
        code::SERVER_UNAVAILABLE,
        0,
    );

    let sent = alice.provider_handle().requests(OpKind::Send);
    alice.poll().await.unwrap();
    assert_eq!(
        alice.provider_handle().requests(OpKind::Send),
        sent + 1,
        "B's send was held back by A's backoff"
    );
    let rows = alice.backlog().unwrap().outbox;
    let waiting: Vec<_> = rows.iter().map(|room| room.room.as_str()).collect();
    assert_eq!(waiting, [room_a.as_str()], "A's entry left the outbox");
    assert!(!waiting.contains(&room_b.as_str()), "{waiting:?}");
}

/// `queued_at` is written with the entry and survives a restart; once the
/// entry is older than the provider's retention it is given up with the
/// queued message's `Unsent` and a Problem, and its room is marked out of
/// sync, without another request.
#[tokio::test]
async fn queued_at_survives_a_restart_and_retention_expiry_marks_the_room() {
    let dir = tempfile::tempdir().unwrap();
    let mut options = StreamOptions::default();
    options.message_retention = Some(60);
    let server = server_with(dir.path(), &[ALICE], options).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room = own_room(&mut alice, "retention").await;
    let message_id = queue_a_message(&mut alice, &room, code::SERVER_UNAVAILABLE).await;

    let (queued_at, _, _) = outbox_row(dir.path(), "alice", &room);
    assert!(queued_at > 0, "queued_at was not written");
    drop(alice);
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let (after_restart, _, _) = outbox_row(dir.path(), "alice", &room);
    assert_eq!(after_restart, queued_at, "queued_at changed at restart");

    alice.provider_handle().answer_requests(
        OpKind::Send,
        Some(&room),
        code::SERVER_UNAVAILABLE,
        u32::MAX,
    );
    let sent = alice.provider_handle().requests(OpKind::Send);
    alice.advance_clock(Duration::from_secs(61));
    let events = alice.poll().await.unwrap();
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Unsent { message_id: id, .. } if *id == message_id
        )),
        "no Unsent for the queued message: {events:#?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Problem { room: Some(r), description } if *r == room
                && description.contains("retention")
        )),
        "no Problem naming the retention: {events:#?}"
    );
    assert_eq!(
        alice.provider_handle().requests(OpKind::Send),
        sent,
        "an expired entry was sent again"
    );
    assert!(alice.backlog().unwrap().outbox.is_empty());
    let out_of_sync = alice.backlog().unwrap().out_of_sync;
    assert!(
        out_of_sync.iter().any(|stuck| stuck.room == room),
        "the room was not marked: {out_of_sync:?}"
    );
}

/// A provider that keeps nothing (a zero retention) gives the entry up at
/// the next receive rather than sending it again.
#[tokio::test]
async fn zero_retention_gives_up_the_entry_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut options = StreamOptions::default();
    options.message_retention = Some(0);
    let server = server_with(dir.path(), &[ALICE], options).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room = own_room(&mut alice, "nothing-kept").await;
    let message_id = queue_a_message(&mut alice, &room, code::SERVER_FAIL).await;
    let sent = alice.provider_handle().requests(OpKind::Send);

    let events = alice.poll().await.unwrap();
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Unsent { message_id: id, .. } if *id == message_id
        )),
        "{events:#?}"
    );
    assert_eq!(alice.provider_handle().requests(OpKind::Send), sent);
    assert!(alice.backlog().unwrap().outbox.is_empty());
}

/// A clock that went backwards leaves an entry with a future `queued_at`
/// alone: no panic, no expiry, and it waits for its retry time.
#[tokio::test]
async fn a_clock_going_backwards_does_not_expire_the_entry() {
    let dir = tempfile::tempdir().unwrap();
    let mut options = StreamOptions::default();
    options.message_retention = Some(60);
    let server = server_with(dir.path(), &[ALICE], options).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room = own_room(&mut alice, "backwards").await;
    queue_a_message(&mut alice, &room, code::SERVER_UNAVAILABLE).await;
    let future = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 3_600_000;
    let db = rusqlite::Connection::open(dir.path().join("alice").join(DATABASE_FILE)).unwrap();
    db.execute(
        "UPDATE outbox SET queued_at = ?1 WHERE room = ?2",
        rusqlite::params![i64::try_from(future).unwrap(), room],
    )
    .unwrap();
    drop(db);

    let events = alice.poll().await.unwrap();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::Unsent { .. } | Event::Problem { .. })),
        "{events:#?}"
    );
    assert_eq!(alice.backlog().unwrap().outbox.len(), 1);
}

/// A restart in the middle of a backoff keeps the retry time: the entry
/// is not sent at once on opening, and goes once the backoff has passed.
#[tokio::test]
async fn a_restart_keeps_the_outbox_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room = own_room(&mut alice, "restart").await;
    queue_a_message(&mut alice, &room, code::SERVER_UNAVAILABLE).await;
    let (_, retry_at, failures) = outbox_row(dir.path(), "alice", &room);
    assert!(retry_at > 0, "no retry time was kept");
    assert_eq!(failures, 1);

    drop(alice);
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let (_, after_restart, failures_after) = outbox_row(dir.path(), "alice", &room);
    assert_eq!(after_restart, retry_at, "the retry time changed");
    assert_eq!(failures_after, failures, "the failure count changed");
    alice.provider_handle().answer_requests(
        OpKind::Send,
        Some(&room),
        code::SERVER_UNAVAILABLE,
        u32::MAX,
    );
    let sent = alice.provider_handle().requests(OpKind::Send);
    alice.poll().await.unwrap();
    assert_eq!(
        alice.provider_handle().requests(OpKind::Send),
        sent,
        "the entry was sent again on opening, before its backoff"
    );

    alice.advance_clock(Duration::from_secs(60));
    alice.poll().await.unwrap();
    assert_eq!(
        alice.provider_handle().requests(OpKind::Send),
        sent + 1,
        "the entry was not sent when its backoff passed"
    );
}
