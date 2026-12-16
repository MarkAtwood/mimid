//! A fresh send in a room queues behind that room's held outbox entries,
//! so peers see the user's actions in the order made; another room's
//! send goes at once (decision mimid-1wgh.349 as amended for bead
//! mimid-hehk.314), and a message made while an accepted Commit of its
//! room waits is not encrypted in the epoch before that Commit (bead
//! mimid-hehk.185).
//!
//! The held entry is a retraction left in the outbox by
//! `FailPoint::BeforeSend`: as a send whose provider could not be
//! reached, it is kept and sent by the next poll. Oracles: the fresh
//! send's own answer (queued, not accepted), the outbox's entries, and
//! the order in which bob, a peer, receives the room's messages; the hub
//! delivers a room's messages in the order it accepted them.

#![forbid(unsafe_code)]
// The held entry is made with `Agent::fail_next`, so this needs the
// crate's own `fail-points` feature, which `--all-features` turns on.
#![cfg(feature = "fail-points")]

mod common;

use common::{ALICE, BOB, device, poll_until, sends, server};
use mimid_agent_core::{AgentError, DATABASE_FILE, Event, FailPoint, HostOptions};
use mimid_live::{OpKind, code};

/// The `wire` of alice's message entries, oldest first: empty for a
/// message waiting to be encrypted at its turn (bead mimid-hehk.185).
fn message_wires(dir: &std::path::Path) -> Vec<Vec<u8>> {
    let db = rusqlite::Connection::open(dir.join("alice").join(DATABASE_FILE)).unwrap();
    let mut select = db
        .prepare("SELECT wire FROM outbox WHERE kind = 'message' ORDER BY id")
        .unwrap();
    let rows = select
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

/// Regression test for bead mimid-hehk.314: with alice's retraction held
/// in room `held`, her next message there is queued behind it and
/// reaches bob only after it, while a message in room `other` is
/// accepted at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_send_waits_behind_its_rooms_held_entries() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let mut rooms = Vec::new();
    for name in ["held", "other"] {
        let room = alice.host_room(&HostOptions::named(name)).await.unwrap();
        alice.invite(&room, BOB).await.unwrap();
        let number = poll_until(&mut bob, &server, |e| match e {
            Event::InviteArrived { number } => Some(*number),
            _ => None,
        })
        .await;
        bob.join(number).await.unwrap();
        rooms.push(room);
    }
    let [held, other] = &rooms[..] else {
        unreachable!()
    };
    sends(
        &mut alice,
        &server,
        held,
        "to be retracted",
        ALICE,
        &mut [&mut bob],
    )
    .await;
    let first = alice.send_text(held, "retracted").await.unwrap();
    poll_until(&mut bob, &server, |e| match e {
        Event::Message(m) if m.message_id == first.message_id => Some(()),
        _ => None,
    })
    .await;

    // The retraction is kept in the outbox, unsent.
    alice.fail_next(FailPoint::BeforeSend);
    let failed = alice
        .send_retraction(held, &first.message_id, false)
        .await
        .unwrap_err();
    assert!(failed.to_string().contains("fail point"), "{failed}");

    // The provider is reachable, but the message waits behind it.
    let after = match alice.send_text(held, "after the retraction").await {
        Err(AgentError::Queued { message_id, cause }) => {
            assert!(
                matches!(*cause, AgentError::HeldBehind { ref room } if room == held),
                "{cause}"
            );
            message_id
        }
        sent => panic!("the message went ahead of the held retraction: {sent:?}"),
    };
    let backlog = alice.backlog().unwrap();
    assert_eq!(backlog.outbox.len(), 1, "{backlog:?}");
    assert_eq!(backlog.outbox[0].messages, 2, "{backlog:?}");
    let wires = message_wires(dir.path());
    assert!(!wires[0].is_empty(), "the retraction was encrypted");
    assert!(
        wires[1].is_empty(),
        "the queued message waits unencrypted, not sent"
    );

    // Another room is not held back.
    alice.send_text(other, "elsewhere").await.unwrap();
    poll_until(&mut bob, &server, |e| match e {
        Event::Message(m) if m.room == *other => Some(()),
        _ => None,
    })
    .await;

    // alice's next poll sends both, in the order made.
    alice.poll().await.unwrap();
    assert!(alice.backlog().unwrap().outbox.is_empty());
    let mut seen = Vec::new();
    poll_until(&mut bob, &server, |e| match e {
        Event::Message(m) if m.room == *held => {
            seen.push((m.message_id, m.content.replaces));
            (m.message_id == after).then_some(())
        }
        _ => None,
    })
    .await;
    let [(_, replaces), (last, _)] = seen[..] else {
        panic!("bob received {seen:?}");
    };
    assert_eq!(
        replaces,
        Some(first.message_id),
        "the retraction came first"
    );
    assert_eq!(last, after);
}

/// Bead mimid-hehk.185: a message sent while a Commit the hub accepted
/// waits for its answer must not go out in the epoch before that Commit.
/// The Commit is left in the outbox by `FailPoint::AfterAccepted`, as a
/// lost answer. The message queues behind it; the next poll sends the
/// Commit, and only then the message, in the new epoch, so bob gets it.
#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_send_behind_an_accepted_commit_uses_its_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("ordered"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    bob.join(number).await.unwrap();

    // The hub takes the Commit, and its answer is lost.
    alice.fail_next(FailPoint::AfterAccepted);
    let lost = alice.rekey(&room).await.unwrap_err();
    assert!(format!("{lost:?}").contains("AfterAccepted"), "{lost:?}");
    let backlog = alice.backlog().unwrap();
    assert_eq!(backlog.outbox.len(), 1, "{backlog:?}");
    assert_eq!(backlog.outbox[0].commits, 1, "{backlog:?}");

    // The message waits for the Commit's epoch.
    let queued = match alice.send_text(&room, "after the rekey").await {
        Err(AgentError::Queued { message_id, cause }) => {
            assert!(
                matches!(*cause, AgentError::HeldBehind { room: ref held } if *held == room),
                "{cause}"
            );
            message_id
        }
        sent => panic!("the message went before the accepted Commit: {sent:?}"),
    };
    let backlog = alice.backlog().unwrap();
    assert_eq!(backlog.outbox.len(), 1, "{backlog:?}");
    assert_eq!(
        (backlog.outbox[0].commits, backlog.outbox[0].messages),
        (1, 1),
        "{backlog:?}"
    );
    let wires = message_wires(dir.path());
    assert_eq!(wires.len(), 1, "{wires:?}");
    assert!(
        wires[0].is_empty(),
        "the message was not encrypted in the Commit's old epoch"
    );

    // Across a restart, the queued message is still only plaintext: the
    // Commit is what tells the next sync the epoch to encrypt it in.
    drop(alice);
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;

    // One poll sends the Commit, then the message in the epoch it made.
    let events = alice.poll().await.unwrap();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::Unsent { .. } | Event::Problem { .. })),
        "{events:?}"
    );
    assert!(alice.backlog().unwrap().outbox.is_empty());
    let received = poll_until(&mut bob, &server, |e| match e {
        Event::Message(m) if m.message_id == queued => Some(m.clone()),
        _ => None,
    })
    .await;
    assert_eq!(received.text.as_deref(), Some("after the rekey"));
}

/// Bead mimid-hehk.185: a room whose requests the provider answered
/// `rateLimited` with a `retryAfter` is not sent to before that has
/// passed, even when the outbox entry that drew the answer is gone. The
/// not-before is what holds the next message then; it is queued, not
/// sent, and goes once the clock reaches it.
#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_send_waits_for_the_rooms_retry_after() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room = alice
        .host_room(&HostOptions::named("limited"))
        .await
        .unwrap();

    // The first send draws a retryAfter the stream does not wait out.
    alice.provider_handle().answer_requests_after(
        OpKind::Send,
        Some(&room),
        code::RATE_LIMITED,
        Some(120),
        1,
    );
    let _first = match alice.send_text(&room, "first").await {
        Err(AgentError::Queued { message_id, .. }) => message_id,
        sent => panic!("the rate-limited send was not queued: {sent:?}"),
    };
    assert!(
        alice.outbox_not_before(&room).is_some(),
        "a retryAfter holds the room"
    );

    // Take the entry that drew the answer out of the way, leaving the
    // not-before as the only thing holding the room.
    let db = rusqlite::Connection::open(dir.path().join("alice").join(DATABASE_FILE)).unwrap();
    db.execute("DELETE FROM outbox", []).unwrap();
    drop(db);
    assert!(alice.backlog().unwrap().outbox.is_empty());
    let requests = alice.provider_handle().requests(OpKind::Send);

    // The message is kept, not sent, until the not-before has passed.
    let second = match alice.send_text(&room, "second").await {
        Err(AgentError::Queued { message_id, cause }) => {
            assert!(
                matches!(*cause, AgentError::HeldBehind { room: ref held } if *held == room),
                "{cause}"
            );
            message_id
        }
        sent => panic!("the message went before the room's retryAfter: {sent:?}"),
    };
    assert_eq!(
        alice.provider_handle().requests(OpKind::Send),
        requests,
        "no request was made"
    );
    let backlog = alice.backlog().unwrap();
    assert_eq!(backlog.outbox.len(), 1, "{backlog:?}");
    assert_eq!(backlog.outbox[0].messages, 1, "{backlog:?}");

    alice.advance_clock(std::time::Duration::from_secs(120));
    let events = alice.poll().await.unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Sent(m) if m.message_id == second)),
        "{events:?}"
    );
    assert!(alice.backlog().unwrap().outbox.is_empty());
}

/// Bead mimid-hehk.185: a message made while a leave's proposals wait in
/// the outbox is queued behind them, not refused because the group has
/// them pending. The proposals are left unsent by `FailPoint::BeforeSend`.
#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_send_behind_held_proposals_is_queued() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("leaving"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    bob.join(number).await.unwrap();

    alice.fail_next(FailPoint::BeforeSend);
    let failed = alice.leave(&room).await.unwrap_err();
    assert!(format!("{failed:?}").contains("BeforeSend"), "{failed:?}");

    let _queued = match alice.send_text(&room, "after the leave").await {
        Err(AgentError::Queued { message_id, cause }) => {
            assert!(
                matches!(*cause, AgentError::HeldBehind { room: ref held } if *held == room),
                "{cause}"
            );
            message_id
        }
        sent => panic!("the message went ahead of the held proposals: {sent:?}"),
    };
    let backlog = alice.backlog().unwrap();
    assert_eq!(backlog.outbox.len(), 1, "{backlog:?}");
    assert_eq!(
        (backlog.outbox[0].proposals, backlog.outbox[0].messages),
        (1, 1),
        "{backlog:?}"
    );
    let wires = message_wires(dir.path());
    assert_eq!(wires.len(), 1, "{wires:?}");
    assert!(
        wires[0].is_empty(),
        "the message waits unencrypted behind the proposals"
    );
}
