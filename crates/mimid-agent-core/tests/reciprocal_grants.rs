//! Durable, idempotent room-scoped reciprocal consent grants for
//! invitations (decision mimid-1wgh.369).

#![forbid(unsafe_code)]
#![cfg(feature = "fail-points")]

mod common;

use std::time::Duration;

use common::{ALICE, BOB, device, server};
use mimid_agent_core::{
    Agent, AgentError, DATABASE_FILE, Event, FailPoint, HostOptions, InviteOutcome,
};
use mimid_live::OpKind;
use mimid_server::store::ConsentDecision;
use serde_json::{Value, json};

fn state(agent: &Agent) -> Value {
    let db = rusqlite::Connection::open(agent.database_path()).unwrap();
    let record: String = db
        .query_row("SELECT record FROM agent_state LIMIT 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    serde_json::from_str(&record).unwrap()
}

fn grant_map(agent: &Agent) -> serde_json::Map<String, Value> {
    state(agent)["reciprocal_grants"]
        .as_object()
        .cloned()
        .unwrap_or_default()
}

fn outbox(agent: &Agent) -> Vec<(i64, String, Option<String>, bool)> {
    let db = rusqlite::Connection::open(agent.database_path()).unwrap();
    let mut statement = db
        .prepare("SELECT id, kind, finish, sent != 0 FROM outbox ORDER BY id")
        .unwrap();
    statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Whether a Consent request from `requester` to `target` at `room` is
/// outstanding on the server.
async fn consent_requested(
    server: &common::Server,
    requester: &str,
    target: &str,
    room: &str,
) -> bool {
    server
        .store
        .consent_records(target)
        .await
        .unwrap()
        .iter()
        .any(|record| {
            record.requester_uri == requester
                && record.target_uri == target
                && record.room_id.as_deref() == Some(room)
                && record.requested
        })
}

fn grant_from_to<'a>(
    records: &'a [mimid_agent_core::ConsentRecord],
    requester: &str,
    target: &str,
    room: &str,
) -> Option<&'a mimid_agent_core::ConsentRecord> {
    records.iter().find(|record| {
        record.requester == requester
            && record.target == target
            && record.room.as_deref() == Some(room)
    })
}

/// An accepted invite makes one room-scoped reciprocal grant, and only
/// for its room (decision mimid-1wgh.369).
#[tokio::test]
async fn an_accepted_invite_makes_one_room_scoped_reciprocal_grant() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    let outcome = alice.invite(&room, BOB).await.unwrap();
    assert_eq!(outcome, InviteOutcome::Invited);
    assert_eq!(outcome.warning(), None);

    let records = bob.consents().await.unwrap();
    let granted = grant_from_to(&records, BOB, ALICE, &room).expect("the reciprocal grant");
    assert_eq!(granted.decision.as_deref(), Some("grant"));
    assert!(!granted.requested);
    assert_eq!(
        records
            .iter()
            .filter(|record| {
                record.requester == BOB
                    && record.target == ALICE
                    && record.room.as_deref() == Some(&room)
            })
            .count(),
        1,
        "one grant, not one per KeyPackage"
    );
    assert_eq!(
        server
            .store
            .consent_decision(ALICE, BOB, &room)
            .await
            .unwrap(),
        Some((ConsentDecision::Grant, true))
    );
    assert_eq!(
        server
            .store
            .consent_decision(ALICE, BOB, "mimi://a.example/r/another")
            .await
            .unwrap(),
        None,
        "the grant is room-scoped"
    );
    assert!(grant_map(&alice).is_empty());
}

/// The invite's outbox row and its reciprocal obligation commit together
/// before anything is sent. A restart sends the same Commit and only
/// then makes the grant.
#[tokio::test]
async fn an_unsent_invite_writes_its_outbox_and_obligation_together() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    alice.fail_next(FailPoint::BeforeSend);
    let queued = alice.invite(&room, BOB).await.unwrap_err();
    assert!(
        matches!(queued, AgentError::Invalid(ref why) if why.contains("BeforeSend")),
        "{queued:?}"
    );
    let rows = outbox(&alice);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].1, "commit");
    let finish = rows[0].2.as_deref().expect("the finish");
    assert!(finish.contains("reciprocal_grant"), "{finish}");
    assert!(finish.contains(BOB), "{finish}");
    let grants = grant_map(&alice);
    assert_eq!(grants.len(), 1, "{grants:?}");
    let (id, grant) = grants.iter().next().unwrap();
    assert_eq!(id.parse::<i64>().unwrap(), rows[0].0);
    assert_eq!(grant["invitee"], BOB);
    assert_eq!(grant["room"], room.as_str());
    assert_eq!(grant["state"], "awaiting_acceptance");
    assert!(grant["created_ms"].as_u64().unwrap() > 0);
    assert!(!rows[0].3, "the Commit was never handed to the provider");

    drop(alice);
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    assert_eq!(outbox(&alice).len(), 1, "the outbox survived the restart");
    assert_eq!(grant_map(&alice).len(), 1, "the obligation survived");
    alice.poll().await.unwrap();
    assert!(outbox(&alice).is_empty());
    assert!(grant_map(&alice).is_empty());
    let records = bob.consents().await.unwrap();
    assert_eq!(
        grant_from_to(&records, BOB, ALICE, &room).and_then(|record| record.decision.as_deref()),
        Some("grant")
    );
}

/// An invite Commit that was never handed to the provider is not an
/// ambiguous invitation: when its outbox entry expires, its obligation
/// goes with it and no reciprocal grant is made (decision
/// mimid-1wgh.369).
#[tokio::test]
async fn an_unsent_expired_invite_makes_no_reciprocal_grant() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    alice.fail_next(FailPoint::BeforeSend);
    let queued = alice.invite(&room, BOB).await.unwrap_err();
    assert!(
        matches!(queued, AgentError::Invalid(ref why) if why.contains("BeforeSend")),
        "{queued:?}"
    );
    let rows = outbox(&alice);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(!rows[0].3, "the Commit was never sent");

    alice.advance_clock(Duration::from_secs(31 * 24 * 60 * 60));
    let events = alice.poll().await.unwrap();
    assert!(outbox(&alice).is_empty(), "the entry expired");
    assert!(grant_map(&alice).is_empty(), "the obligation went with it");
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Problem { room: Some(r), description }
                if r == &room && description.contains("retention")
        )),
        "{events:#?}"
    );
    let records = bob.consents().await.unwrap();
    assert!(
        grant_from_to(&records, BOB, ALICE, &room).is_none(),
        "an invite the provider never received earns no reciprocal grant"
    );
}

/// An invite whose Update is refused definitely loses its obligation.
#[tokio::test]
async fn a_definite_refusal_removes_the_obligation() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice
        .provider_handle()
        .answer_requests(OpKind::Update, None, "notAuthorized", 1);

    let refused = alice.invite(&room, BOB).await.unwrap_err();
    assert!(
        matches!(&refused, AgentError::Method { kind, .. } if kind == "notAuthorized"),
        "{refused:?}"
    );
    assert!(outbox(&alice).is_empty());
    assert!(grant_map(&alice).is_empty());
    let records = bob.consents().await.unwrap();
    assert!(grant_from_to(&records, BOB, ALICE, &room).is_none());
}

/// An invite the provider did not take yet leaves its obligation
/// waiting, and grants only once the Commit is accepted.
#[tokio::test]
async fn a_queued_invite_grants_only_after_acceptance() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice.provider_handle().fail_next_request(OpKind::Update);

    let queued = alice.invite(&room, BOB).await.unwrap_err();
    assert!(
        matches!(queued, AgentError::UpdateQueued { .. }),
        "{queued:?}"
    );
    assert_eq!(grant_map(&alice).len(), 1);
    assert_eq!(
        grant_map(&alice).values().next().unwrap()["state"],
        "awaiting_acceptance"
    );
    assert!(
        outbox(&alice)[0].3,
        "a Commit the provider was sent is ambiguous, not unsent"
    );
    let records = bob.consents().await.unwrap();
    assert!(grant_from_to(&records, BOB, ALICE, &room).is_none());

    alice.poll().await.unwrap();
    assert!(grant_map(&alice).is_empty());
    let records = bob.consents().await.unwrap();
    assert_eq!(
        grant_from_to(&records, BOB, ALICE, &room).and_then(|record| record.decision.as_deref()),
        Some("grant")
    );
}

/// The retry deadline runs from the acceptance that made the grant
/// ready, not from when the invite was queued: a Commit that waited over
/// a week in the outbox still gets its full retry window (decision
/// mimid-1wgh.369).
#[tokio::test]
async fn a_queued_invite_gets_its_full_retry_window_after_acceptance() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    alice.fail_next(FailPoint::BeforeSend);
    assert!(alice.invite(&room, BOB).await.is_err());
    let queued_at = grant_map(&alice).values().next().unwrap()["created_ms"]
        .as_u64()
        .unwrap();

    alice.advance_clock(Duration::from_secs(8 * 24 * 60 * 60));
    let handle = alice.provider_handle();
    handle.fail_next_request(OpKind::CreateConsent);
    let events = alice.poll().await.unwrap();
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Problem { description, .. } if description.contains("pending")
        )),
        "{events:#?}"
    );
    let grants = grant_map(&alice);
    let grant = grants.values().next().expect("the grant is still owed");
    let ready_at = grant["ready_ms"].as_u64().expect("the ready time");
    assert!(
        ready_at >= queued_at + 8 * 24 * 60 * 60 * 1000,
        "the deadline starts on acceptance, not on the queued invite"
    );

    // More than a week after the invite was queued, but less than a week
    // after it was accepted: the retry still goes out and is
    // acknowledged, rather than the obligation expiring.
    alice.advance_clock(Duration::from_secs(6 * 24 * 60 * 60));
    let events = alice.poll().await.unwrap();
    assert!(
        !events.iter().any(|event| matches!(
            event,
            Event::Problem { description, .. } if description.contains("retry deadline")
        )),
        "{events:#?}"
    );
    assert!(grant_map(&alice).is_empty());
    let records = bob.consents().await.unwrap();
    assert_eq!(
        grant_from_to(&records, BOB, ALICE, &room).and_then(|record| record.decision.as_deref()),
        Some("grant")
    );
}

/// An existing exact grant is left alone: no second record and no
/// rewrite.
#[tokio::test]
async fn an_existing_grant_is_not_written_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice.allow_in_room(BOB, &room).await.unwrap();
    let before = grant_from_to(&alice.consents().await.unwrap(), BOB, ALICE, &room)
        .unwrap()
        .id
        .clone();

    let outcome = alice.invite(&room, BOB).await.unwrap();
    assert_eq!(outcome.warning(), None);
    let records = alice.consents().await.unwrap();
    let after = grant_from_to(&records, BOB, ALICE, &room).unwrap();
    assert_eq!(after.id, before, "the existing record was not recreated");
    assert_eq!(after.decision.as_deref(), Some("grant"));
    assert!(grant_map(&alice).is_empty());
}

/// An explicit revoke blocks the automatic grant and is not overwritten.
#[tokio::test]
async fn an_explicit_revoke_blocks_the_automatic_grant() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice.deny_in_room(BOB, &room).await.unwrap();

    let outcome = alice.invite(&room, BOB).await.unwrap();
    let warning = outcome.warning().expect("the revoke is reported");
    assert!(warning.contains("revoked"), "{warning}");
    assert!(grant_map(&alice).is_empty());
    let records = alice.consents().await.unwrap();
    let revoked = grant_from_to(&records, BOB, ALICE, &room).unwrap();
    assert_eq!(revoked.decision.as_deref(), Some("revoke"));
    assert!(!revoked.requested);
}

/// A grant that becomes pending during the background flush is
/// reported as an `Event::Problem` naming the room and user.
#[tokio::test]
async fn a_background_grant_failure_warns_with_room_and_user() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice.fail_next(FailPoint::AfterAccepted);
    assert!(alice.invite(&room, BOB).await.is_err());
    drop(alice);

    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice
        .provider_handle()
        .fail_next_request(OpKind::CreateConsent);
    let events = alice.poll().await.unwrap();
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Problem { room: Some(r), description }
                if r == &room && description.contains(BOB) && description.contains("pending")
        )),
        "{events:#?}"
    );
    let grants = grant_map(&alice);
    assert_eq!(grants.len(), 1, "{grants:?}");
    assert_eq!(grants.values().next().unwrap()["state"], "ready_to_grant");
}

/// A grant whose CreateConsent answer is lost is retried with the same
/// idempotent operation, and only one grant results.
#[tokio::test]
async fn a_lost_grant_answer_is_retried_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    let handle = alice.provider_handle();
    let mut hold = handle.hold_next(OpKind::Update);
    let (outcome, ()) = tokio::join!(alice.invite(&room, BOB), async {
        hold.reached().await;
        handle.fail_next_request(OpKind::CreateConsent);
        hold.release();
    });
    let outcome = outcome.unwrap();
    assert!(outcome.warning().is_some(), "{outcome:?}");
    let grants = grant_map(&alice);
    assert_eq!(grants.len(), 1, "{grants:?}");
    let pending = grants.values().next().unwrap();
    assert_eq!(pending["state"], "ready_to_grant");
    assert_eq!(pending["failures"], 1);
    assert!(pending["retry_at"].as_u64().unwrap() > 0);
    assert!(pending["last_error"].is_string());
    assert!(
        grant_from_to(&bob.consents().await.unwrap(), BOB, ALICE, &room).is_none(),
        "the failed grant was not made"
    );

    alice.advance_clock(Duration::from_secs(2 * 60 * 60));
    alice.poll().await.unwrap();
    assert!(grant_map(&alice).is_empty());
    let records = bob.consents().await.unwrap();
    assert_eq!(
        records
            .iter()
            .filter(|record| {
                record.requester == BOB
                    && record.target == ALICE
                    && record.room.as_deref() == Some(&room)
                    && record.decision.as_deref() == Some("grant")
            })
            .count(),
        1
    );
}

/// A permanent refusal of the grant ends the obligation with a warning.
#[tokio::test]
async fn a_permanent_grant_failure_warns_and_ends() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    let handle = alice.provider_handle();
    let mut hold = handle.hold_next(OpKind::Update);
    let (outcome, ()) = tokio::join!(alice.invite(&room, BOB), async {
        hold.reached().await;
        handle.answer_requests(OpKind::CreateConsent, None, "notAuthorized", 1);
        hold.release();
    });
    let outcome = outcome.unwrap();
    let warning = outcome.warning().expect("the failure is reported");
    assert!(warning.contains("notAuthorized"), "{warning}");
    assert!(grant_map(&alice).is_empty());
    assert!(
        grant_from_to(&bob.consents().await.unwrap(), BOB, ALICE, &room).is_none(),
        "no grant was made"
    );
}

/// A grant still unacknowledged at the retry deadline is dropped with a
/// warning.
#[tokio::test]
async fn the_retry_deadline_ends_a_pending_grant_with_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    let handle = alice.provider_handle();
    let mut hold = handle.hold_next(OpKind::Update);
    let (outcome, ()) = tokio::join!(alice.invite(&room, BOB), async {
        hold.reached().await;
        handle.fail_next_request(OpKind::CreateConsent);
        hold.release();
    });
    assert!(outcome.unwrap().warning().is_some());
    assert_eq!(grant_map(&alice).len(), 1);

    alice.advance_clock(Duration::from_secs(8 * 24 * 60 * 60));
    let create_writes = handle.requests(OpKind::CreateConsent);
    let update_writes = handle.requests(OpKind::UpdateConsent);
    handle.fail_next_request(OpKind::CreateConsent);
    let events = alice.poll().await.unwrap();
    assert_eq!(
        handle.requests(OpKind::CreateConsent),
        create_writes,
        "the deadline is checked before the grant's write"
    );
    assert_eq!(
        handle.requests(OpKind::UpdateConsent),
        update_writes,
        "the deadline is checked before the grant's write"
    );
    assert!(grant_map(&alice).is_empty());
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Problem { room: Some(r), description }
                if r == &room && description.contains("retry deadline")
        )),
        "{events:#?}"
    );
    assert!(
        grant_from_to(&bob.consents().await.unwrap(), BOB, ALICE, &room).is_none(),
        "no grant was made"
    );
}

/// `wrongEpoch` after the hub may have taken the invite is ambiguous:
/// the obligation stays ready and the grant is still made (decision
/// mimid-1wgh.369).
#[tokio::test]
async fn wrong_epoch_keeps_the_obligation_and_grants() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice
        .provider_handle()
        .answer_requests(OpKind::Update, None, "wrongEpoch", 1);

    let refused = alice.invite(&room, BOB).await.unwrap_err();
    assert!(matches!(refused, AgentError::Refused { .. }), "{refused:?}");
    assert!(outbox(&alice).is_empty());
    let grants = grant_map(&alice);
    assert_eq!(grants.len(), 1, "{grants:?}");
    assert_eq!(grants.values().next().unwrap()["state"], "ready_to_grant");

    alice.poll().await.unwrap();
    assert!(grant_map(&alice).is_empty());
    let records = bob.consents().await.unwrap();
    assert_eq!(
        grant_from_to(&records, BOB, ALICE, &room).and_then(|record| record.decision.as_deref()),
        Some("grant")
    );
}

/// The obligation is cleared from memory only after the server Ack.
/// If the state write that records that clearing fails, the durable
/// entry is still there and the next run repeats the idempotent grant.
#[tokio::test]
async fn a_failed_local_write_does_not_lose_the_obligation() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    alice.fail_next(FailPoint::Save(0));
    let outcome = alice.invite(&room, BOB).await.unwrap();
    assert_eq!(outcome.warning(), None, "the server acknowledged the grant");
    let stored = grant_map(&alice);
    assert_eq!(stored.len(), 1, "the failed save left the durable entry");
    assert_eq!(stored.values().next().unwrap()["state"], "ready_to_grant");

    drop(alice);
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    assert_eq!(
        grant_map(&alice).len(),
        1,
        "it was still there after restart"
    );
    alice.poll().await.unwrap();
    assert!(grant_map(&alice).is_empty());
    let records = bob.consents().await.unwrap();
    assert_eq!(
        records
            .iter()
            .filter(|record| {
                record.requester == BOB
                    && record.target == ALICE
                    && record.room.as_deref() == Some(&room)
                    && record.decision.as_deref() == Some("grant")
            })
            .count(),
        1
    );
}

/// A grant that appears between the look at the records and the create is
/// found through `alreadyExists` and left as it is: one grant, no error
/// (decision mimid-1wgh.369).
#[tokio::test]
async fn already_exists_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    let handle = alice.provider_handle();
    let mut hold_update = handle.hold_next(OpKind::Update);
    let store = server.store.clone();
    let room_for_race = room.clone();
    let (outcome, ()) = tokio::join!(alice.invite(&room, BOB), async move {
        hold_update.reached().await;
        let mut hold_create = handle.hold_next(OpKind::CreateConsent);
        hold_update.release();
        hold_create.reached().await;
        // The grant arrives by another path while the create is held.
        store
            .create_consent_decision(BOB, ALICE, Some(&room_for_race), ConsentDecision::Grant, 1)
            .await
            .unwrap()
            .unwrap();
        hold_create.release();
    });
    let outcome = outcome.unwrap();
    assert_eq!(outcome.warning(), None);
    assert!(grant_map(&alice).is_empty());
    let records = alice.consents().await.unwrap();
    assert_eq!(
        records
            .iter()
            .filter(|record| {
                record.requester == BOB
                    && record.target == ALICE
                    && record.room.as_deref() == Some(&room)
            })
            .count(),
        1,
        "alreadyExists did not make a second record"
    );
}

/// The map is bounded by MAX_RECIPROCAL_GRANTS: a new automatic
/// invitation is refused instead of evicting an obligation.
#[tokio::test]
async fn the_cap_refuses_a_new_automatic_invitation() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    drop(alice);

    let path = dir.path().join("alice").join(DATABASE_FILE);
    let db = rusqlite::Connection::open(&path).unwrap();
    let record: String = db
        .query_row("SELECT record FROM agent_state LIMIT 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    let mut state: Value = serde_json::from_str(&record).unwrap();
    let entries: serde_json::Map<String, Value> = (1..=mimid_agent_core::MAX_RECIPROCAL_GRANTS)
        .map(|n| {
            (
                n.to_string(),
                json!({
                    "invitee": BOB,
                    "room": room,
                    "state": "ready_to_grant",
                    "created_ms": 1,
                    "retry_at": 0,
                    "failures": 0
                }),
            )
        })
        .collect();
    state["reciprocal_grants"] = Value::Object(entries);
    db.execute(
        "UPDATE agent_state SET record = ?1",
        [serde_json::to_string(&state).unwrap()],
    )
    .unwrap();
    drop(db);

    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let handle = alice.provider_handle();
    let requests_before = [
        handle.requests(OpKind::ListConsent),
        handle.requests(OpKind::CreateConsent),
        handle.requests(OpKind::UpdateConsent),
        handle.requests(OpKind::FetchKeyMaterial),
    ];
    let key_packages_before = server.store.key_packages_of_user(BOB).await.unwrap().len();
    assert!(!consent_requested(&server, ALICE, BOB, &room).await);

    let refused = alice.invite(&room, BOB).await.unwrap_err();
    assert!(
        matches!(&refused, AgentError::Invalid(why) if why.contains("reciprocal")),
        "{refused:?}"
    );
    assert!(outbox(&alice).is_empty(), "no Commit was built");
    assert_eq!(
        grant_map(&alice).len(),
        mimid_agent_core::MAX_RECIPROCAL_GRANTS
    );
    assert_eq!(
        [
            handle.requests(OpKind::ListConsent),
            handle.requests(OpKind::CreateConsent),
            handle.requests(OpKind::UpdateConsent),
            handle.requests(OpKind::FetchKeyMaterial),
        ],
        requests_before,
        "the cap is checked before consent or KeyMaterial/fetch"
    );
    assert_eq!(
        server.store.key_packages_of_user(BOB).await.unwrap().len(),
        key_packages_before,
        "the refused invite consumed no KeyPackage"
    );
    assert!(
        !consent_requested(&server, ALICE, BOB, &room).await,
        "the refused invite made no consent request"
    );
}

/// A state saved before reciprocal grants were added decodes with an
/// empty map.
#[tokio::test]
async fn old_agent_state_decodes_without_the_map() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    drop(alice);

    let path = dir.path().join("alice").join(DATABASE_FILE);
    let db = rusqlite::Connection::open(&path).unwrap();
    let record: String = db
        .query_row("SELECT record FROM agent_state LIMIT 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    let mut state: Value = serde_json::from_str(&record).unwrap();
    state.as_object_mut().unwrap().remove("reciprocal_grants");
    db.execute(
        "UPDATE agent_state SET record = ?1",
        [serde_json::to_string(&state).unwrap()],
    )
    .unwrap();
    drop(db);

    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let outcome = alice.invite(&room, BOB).await.unwrap();
    assert_eq!(outcome, InviteOutcome::Invited);
    assert!(grant_map(&alice).is_empty(), "the flush acknowledged it");
}

/// A grant already made is an ordinary Consent record: leaving the room
/// does not revoke it (decision mimid-1wgh.369, recommendation F).
#[tokio::test]
async fn leaving_the_room_does_not_revoke_the_grant() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    assert_eq!(
        server
            .store
            .consent_decision(ALICE, BOB, &room)
            .await
            .unwrap(),
        Some((ConsentDecision::Grant, true))
    );

    alice.leave(&room).await.unwrap();
    assert_eq!(
        server
            .store
            .consent_decision(ALICE, BOB, &room)
            .await
            .unwrap(),
        Some((ConsentDecision::Grant, true)),
        "leaving is not a consent revocation"
    );
}

/// A crash after the hub accepted the invite but before its answer was
/// handled leaves both records. The next run ends the outbox entry and
/// makes the grant, once.
#[tokio::test]
async fn a_crash_after_hub_acceptance_keeps_the_grant() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice.fail_next(FailPoint::AfterAccepted);
    let lost = alice.invite(&room, BOB).await.unwrap_err();
    assert!(
        matches!(lost, AgentError::Invalid(ref why) if why.contains("AfterAccepted")),
        "{lost:?}"
    );
    assert_eq!(outbox(&alice).len(), 1);
    let grants = grant_map(&alice);
    assert_eq!(grants.len(), 1);
    assert_eq!(
        grants.values().next().unwrap()["state"],
        "awaiting_acceptance"
    );

    drop(alice);
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let events = alice.poll().await.unwrap();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::Problem { .. })),
        "{events:#?}"
    );
    assert!(outbox(&alice).is_empty());
    assert!(grant_map(&alice).is_empty());
    let records = bob.consents().await.unwrap();
    assert_eq!(
        records
            .iter()
            .filter(|record| {
                record.requester == BOB
                    && record.target == ALICE
                    && record.room.as_deref() == Some(&room)
                    && record.decision.as_deref() == Some("grant")
            })
            .count(),
        1
    );
}
