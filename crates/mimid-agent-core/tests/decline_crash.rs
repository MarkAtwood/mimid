//! Declining an invite joins the room silently and queues the leave. A
//! crash after the join's transaction must leave the leave's proposals
//! durable in the outbox, so the next sync sends them, rather than an
//! Active room this device stays in but no front end shows (bead
//! mimid-hehk.157).
//!
//! Oracles: the outbox after reopening, the other member's participant
//! list and leaves after the leave is committed, and the declining
//! agent's own loss of the group.

// `FailPoint` needs the crate's own `fail-points` feature, which
// `--all-features` turns on.
#![cfg(feature = "fail-points")]

mod common;

use common::{ALICE, BOB, device, look_again, poll_until, server};
use mimid_agent_core::{AgentError, Declined, Event, FailPoint, HostOptions};

/// `bob` has pending invite `number` to `room`.
async fn invited(
    dir: &std::path::Path,
) -> (
    common::Server,
    mimid_agent_core::Agent,
    mimid_agent_core::Agent,
    String,
    u64,
) {
    let server = server(dir, &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir, "alice").await;
    let mut bob = device(&server, BOB, dir, "bob").await;
    bob.publish_key_packages(1).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("declined"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |event| match event {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    (server, alice, bob, room, number)
}

/// A crash after the join, before the leave is sent: reopening sends the
/// leave the same transaction made durable, the other member sees the
/// user leave, and this device holds no group to decrypt with.
#[tokio::test]
async fn a_crash_after_the_join_still_leaves_the_declined_room() {
    let dir = tempfile::tempdir().unwrap();
    let (server, mut alice, mut bob, room, number) = invited(dir.path()).await;

    bob.fail_next(FailPoint::DeclineJoined);
    let failed = bob.decline_invite(number).await.unwrap_err();
    assert!(failed.to_string().contains("fail point"), "{failed}");
    assert!(bob.invites().is_empty());
    assert!(bob.rooms().is_empty(), "the declined room is not shown");
    drop(bob);

    // The join is durable. With it, so is exactly one leave.
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let backlog = bob.backlog().unwrap();
    let entries: Vec<_> = backlog
        .outbox
        .iter()
        .filter(|entry| entry.room == room)
        .collect();
    assert_eq!(entries.len(), 1, "{backlog:?}");
    assert_eq!(entries[0].proposals, 1, "{backlog:?}");
    assert_eq!(entries[0].total(), 1, "{backlog:?}");

    // The sync sends that leave, and nothing of the room comes out.
    let events = bob.poll().await.unwrap();
    assert!(
        events
            .iter()
            .all(|event| !format!("{event:?}").contains(&room)),
        "{events:?}"
    );
    assert!(
        bob.backlog()
            .unwrap()
            .outbox
            .iter()
            .all(|entry| entry.room != room),
        "the leave was sent"
    );

    // The other member commits the leave: the user is off the
    // participant list and their device is out of the group.
    let participants = poll_until(&mut alice, &server, |event| match event {
        Event::MembersChanged {
            room: r,
            participants,
            ..
        } if *r == room => Some(participants.clone()),
        _ => None,
    })
    .await;
    assert_eq!(participants, [ALICE]);
    assert_eq!(common::leaves(&alice, &room), [(ALICE.to_owned(), None)]);

    // Bob's agent reads that Commit and drops the group; it cannot
    // decrypt the room as active, and no front end shows it joined.
    let mut changed = server.changed();
    loop {
        if matches!(bob.clients(&room), Err(AgentError::NoSuchRoom(_))) {
            break;
        }
        let events = bob.poll().await.unwrap();
        assert!(
            events
                .iter()
                .all(|event| !format!("{event:?}").contains(&room)),
            "{events:?}"
        );
        let stream = bob.stream_wake();
        look_again("the declined room's removal", &mut changed, Some(&stream)).await;
    }
    assert!(matches!(bob.clients(&room), Err(AgentError::NoSuchRoom(_))));
    assert!(bob.rooms().is_empty(), "{:?}", bob.rooms());
    assert!(bob.invites().is_empty());
    assert!(bob.backlog().unwrap().outbox.is_empty());
}

/// The ordinary path queues and sends one leave, and leaves nothing
/// behind that could send a second.
#[tokio::test]
async fn an_ordinary_decline_queues_one_leave_only() {
    let dir = tempfile::tempdir().unwrap();
    let (server, mut alice, mut bob, room, number) = invited(dir.path()).await;

    assert_eq!(
        bob.decline_invite(number).await.unwrap(),
        Declined::Leaving {
            room: room.clone(),
            queued: false
        }
    );
    assert!(bob.backlog().unwrap().outbox.is_empty());
    assert!(matches!(
        bob.decline_invite(number).await,
        Err(AgentError::NoSuchInvite(n)) if n == number
    ));
    let participants = poll_until(&mut alice, &server, |event| match event {
        Event::MembersChanged {
            room: r,
            participants,
            ..
        } if *r == room => Some(participants.clone()),
        _ => None,
    })
    .await;
    assert_eq!(participants, [ALICE]);
    assert!(bob.backlog().unwrap().outbox.is_empty());
}
