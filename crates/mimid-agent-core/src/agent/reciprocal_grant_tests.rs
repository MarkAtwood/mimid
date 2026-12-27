//! The reciprocal-grant transitions that need the agent's own state
//! (decision mimid-1wgh.369): the `merged_already` acceptance path and
//! an accepted entry that cannot be applied.

use super::*;

#[path = "../../tests/common/mod.rs"]
mod common;

use common::{ALICE, BOB, device, server};

/// Puts an `AwaitingAcceptance` reciprocal grant and its outbox entry
/// in `alice`'s state, with the entry marked sent or definitely unsent.
fn owe_invite(alice: &mut Agent, room: &str, sent: bool) -> i64 {
    let finish = outbox::Finish::ReciprocalGrant {
        invitee: BOB.to_owned(),
    };
    let id = outbox::insert(
        alice.db(),
        room,
        outbox::Kind::Commit,
        b"an invite Commit",
        None,
        &[],
        &[],
        Some(&finish),
        1,
    )
    .unwrap();
    if sent {
        outbox::mark_sent(alice.db(), id).unwrap();
    }
    alice.state.reciprocal_grants.insert(
        id,
        ReciprocalGrant {
            invitee: BOB.to_owned(),
            room: room.to_owned(),
            state: ReciprocalGrantState::AwaitingAcceptance,
            created_ms: 1,
            ready_ms: None,
            retry_at: 0,
            failures: 0,
            last_error: None,
        },
    );
    id
}

/// The `merged_already` acceptance path also marks the obligation
/// ready, in the transaction that ends the outbox entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_already_merged_marks_its_reciprocal_grant_ready() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    let _turn = alice.turn().await;
    let entry = alice
        .build_commit(&room, &[], &[], &[], "test", None)
        .unwrap();
    {
        let member = alice.members.get_mut(&room).unwrap();
        member.merge_pending_commit(&alice.identity).unwrap();
    }
    alice.state.reciprocal_grants.insert(
        entry.id,
        ReciprocalGrant {
            invitee: BOB.to_owned(),
            room: room.clone(),
            state: ReciprocalGrantState::AwaitingAcceptance,
            created_ms: 1,
            ready_ms: None,
            retry_at: 0,
            failures: 0,
            last_error: None,
        },
    );

    alice.commit_accepted(entry.id, &[], false, 1).unwrap();
    assert_eq!(
        alice.state.reciprocal_grants[&entry.id].state,
        ReciprocalGrantState::ReadyToGrant
    );
    assert!(alice.state.reciprocal_grants[&entry.id].ready_ms.is_some());
    assert!(outbox::get(alice.db(), entry.id).unwrap().is_none());
}

/// An accepted invite whose ending fails is given up, but its
/// reciprocal grant stays ready and is not lost with the entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accepted_invite_given_up_keeps_its_reciprocal_grant() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    let id = 999_999;
    alice.state.reciprocal_grants.insert(
        id,
        ReciprocalGrant {
            invitee: BOB.to_owned(),
            room: room.clone(),
            state: ReciprocalGrantState::AwaitingAcceptance,
            created_ms: 1,
            ready_ms: None,
            retry_at: 0,
            failures: 0,
            last_error: None,
        },
    );
    let entry = outbox::Pending {
        id,
        room: room.clone(),
        kind: outbox::Kind::Commit,
        wire: Vec::new(),
        content: None,
        removed: Vec::new(),
        added: Vec::new(),
        finish: Some(outbox::Finish::ReciprocalGrant {
            invitee: BOB.to_owned(),
        }),
        queued_at: 1,
        retry_at: 0,
        failures: 0,
        sent: false,
    };

    let _turn = alice.turn().await;
    alice
        .accepted_unfinished(&entry, &AgentError::Invalid("cannot apply".to_owned()))
        .unwrap();
    assert_eq!(
        alice.state.reciprocal_grants[&id].state,
        ReciprocalGrantState::ReadyToGrant
    );
}

/// Leaving a room keeps an obligation whose invite bytes may have
/// reached the hub, but drops one that was definitely never sent
/// (decision mimid-1wgh.369).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_keeps_only_a_sent_invites_reciprocal_grant() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    let _turn = alice.turn().await;
    let sent = owe_invite(&mut alice, &room, true);
    let unsent = owe_invite(&mut alice, &room, false);

    alice.finish_leaving(&room).unwrap();
    let sent_grant = &alice.state.reciprocal_grants[&sent];
    assert_eq!(sent_grant.state, ReciprocalGrantState::ReadyToGrant);
    assert!(sent_grant.ready_ms.is_some());
    assert!(!alice.state.reciprocal_grants.contains_key(&unsent));
}
