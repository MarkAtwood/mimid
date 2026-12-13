//! A fresh send in a room queues behind that room's held outbox entries,
//! so peers see the user's actions in the order made; another room's
//! send goes at once (decision mimid-1wgh.349 as amended for bead
//! mimid-hehk.314).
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
use mimid_agent_core::{AgentError, Event, FailPoint, HostOptions};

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
