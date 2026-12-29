//! The first-invite consent state machine (decision mimid-1wgh.369):
//! a room-scoped request is made before keyMaterial, an explicit
//! refusal is not re-asked, and keyMaterial is still tried once.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, device, server};
use mimid_agent_core::{AgentError, HostOptions, InviteOutcome};
use mimid_live::OpKind;
use mimid_server::store::ConsentMode;

const OTHER: &str = "mimi://a.example/r/other";

fn record<'a>(
    records: &'a [mimid_agent_core::ConsentRecord],
    requester: &str,
    target: &str,
    room: Option<&str>,
) -> Option<&'a mimid_agent_core::ConsentRecord> {
    records.iter().find(|record| {
        record.requester == requester && record.target == target && record.room.as_deref() == room
    })
}

/// A same-provider first invite asks once at the room's scope; the
/// target's pending request is visible, a retry finds it rather than
/// duplicating it, and a grant is not replaced by another request.
#[tokio::test]
async fn a_first_invite_asks_once_at_the_rooms_scope() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    server
        .store
        .set_consent_mode(BOB, ConsentMode::Explicit)
        .await
        .unwrap();
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    let first = alice.invite(&room, BOB).await.unwrap();
    assert!(matches!(
        first,
        InviteOutcome::ConsentRequested {
            ref user,
            room: ref asked,
            already_pending: false,
        } if user == BOB && asked == &room
    ));
    assert_eq!(bob.key_packages_outstanding(), 2, "no KeyPackage claimed");

    let bob_records = bob.consents().await.unwrap();
    let request = record(&bob_records, ALICE, BOB, Some(&room)).expect("bob's request");
    assert!(request.requested);
    assert_eq!(request.decision, None);
    let alice_records = alice.consents().await.unwrap();
    let request = record(&alice_records, ALICE, BOB, Some(&room)).expect("alice's request");
    assert!(request.requested);
    assert_eq!(request.decision, None);

    let second = alice.invite(&room, BOB).await.unwrap();
    assert!(matches!(
        second,
        InviteOutcome::ConsentRequested {
            already_pending: true,
            ..
        }
    ));
    let bob_records = bob.consents().await.unwrap();
    assert_eq!(
        bob_records
            .iter()
            .filter(|record| {
                record.requester == ALICE
                    && record.target == BOB
                    && record.room.as_deref() == Some(&room)
            })
            .count(),
        1,
        "a pending request is not duplicated"
    );

    bob.allow_in_room(ALICE, &room).await.unwrap();
    assert_eq!(
        alice.invite(&room, BOB).await.unwrap(),
        InviteOutcome::Invited
    );
    assert_eq!(alice.participants(&room).unwrap(), [ALICE, BOB]);
    let bob_records = bob.consents().await.unwrap();
    let granted = record(&bob_records, ALICE, BOB, Some(&room)).expect("bob's grant");
    assert_eq!(granted.decision.as_deref(), Some("grant"));
    assert!(
        !granted.requested,
        "the grant was not replaced by a request"
    );
}

/// An explicit room revoke sends no request and no KeyMaterial/fetch,
/// and an any-room revoke does the same with its own code.
#[tokio::test]
async fn an_explicit_revoke_sends_no_request_or_key_material() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    server
        .store
        .set_consent_mode(BOB, ConsentMode::Explicit)
        .await
        .unwrap();
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    bob.deny_in_room(ALICE, &room).await.unwrap();

    let before = alice.provider_handle().requests(OpKind::FetchKeyMaterial);
    let refused = alice.invite(&room, BOB).await.unwrap_err();
    assert!(matches!(
        refused,
        AgentError::NoKeyMaterial { ref code, request_error: None, .. }
            if code == "noConsentForThisRoom"
    ));
    assert_eq!(
        alice.provider_handle().requests(OpKind::FetchKeyMaterial),
        before,
        "a room revoke makes no KeyMaterial call"
    );
    let records = bob.consents().await.unwrap();
    let revoked = record(&records, ALICE, BOB, Some(&room)).expect("bob's revoke");
    assert_eq!(revoked.decision.as_deref(), Some("revoke"));
    assert!(!revoked.requested);

    let other = alice.host_room(&HostOptions::named("other")).await.unwrap();
    bob.deny(ALICE).await.unwrap();
    let before = alice.provider_handle().requests(OpKind::FetchKeyMaterial);
    let refused = alice.invite(&other, BOB).await.unwrap_err();
    assert!(matches!(
        refused,
        AgentError::NoKeyMaterial { ref code, request_error: None, .. }
            if code == "noConsent"
    ));
    assert_eq!(
        alice.provider_handle().requests(OpKind::FetchKeyMaterial),
        before,
        "an any-room revoke makes no KeyMaterial call"
    );
}

/// Decisions for another room neither satisfy the invite nor suppress
/// its own request.
#[tokio::test]
async fn other_room_decisions_do_not_suppress_a_request() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    server
        .store
        .set_consent_mode(BOB, ConsentMode::Explicit)
        .await
        .unwrap();
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    bob.allow_in_room(ALICE, OTHER).await.unwrap();

    assert!(matches!(
        alice.invite(&room, BOB).await.unwrap(),
        InviteOutcome::ConsentRequested { .. }
    ));
    let records = bob.consents().await.unwrap();
    assert!(
        record(&records, ALICE, BOB, Some(&room)).is_some_and(|record| record.requested),
        "the other-room grant did not suppress this room's request"
    );

    let other = alice.host_room(&HostOptions::named("other")).await.unwrap();
    bob.deny_in_room(ALICE, OTHER).await.unwrap();
    assert!(matches!(
        alice.invite(&other, BOB).await.unwrap(),
        InviteOutcome::ConsentRequested { .. }
    ));
    let records = bob.consents().await.unwrap();
    assert!(
        record(&records, ALICE, BOB, Some(&other)).is_some_and(|record| record.requested),
        "the other-room revoke did not suppress this room's request"
    );
}

/// An implicit account needs no decision: the first invite's request is
/// made, keyMaterial is still asked once, and it succeeds.
#[tokio::test]
async fn an_implicit_targets_first_invite_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();

    assert_eq!(
        alice.invite(&room, BOB).await.unwrap(),
        InviteOutcome::Invited
    );
    assert_eq!(alice.participants(&room).unwrap(), [ALICE, BOB]);
    let records = bob.consents().await.unwrap();
    assert!(
        record(&records, ALICE, BOB, Some(&room)).is_some_and(|record| record.requested),
        "the implicit target was still asked"
    );
}
