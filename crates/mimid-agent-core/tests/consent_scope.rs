//! Room-scoped consent primitives (decision mimid-1wgh.369): the
//! requester's and target's records keep the scope of a request, an
//! answer to it does not become an any-room grant, and the one-argument
//! forms still mean any room when no request is outstanding.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, device, server};
use mimid_agent_core::ConsentRecord;

const ROOM_A: &str = "mimi://a.example/r/consent-a";
const ROOM_B: &str = "mimi://a.example/r/consent-b";

fn scope<'a>(
    records: &'a [ConsentRecord],
    requester: &str,
    target: &str,
    room: Option<&str>,
) -> Option<&'a ConsentRecord> {
    records.iter().find(|record| {
        record.requester == requester && record.target == target && record.room.as_deref() == room
    })
}

/// A room request reaches the target at that scope; repeated requests and
/// decisions update the same record, never an any-room one.
#[tokio::test]
async fn room_scoped_requests_and_answers_keep_their_scope() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;

    alice.request_consent_in_room(BOB, ROOM_A).await.unwrap();
    let bob_records = bob.consents().await.unwrap();
    let request = scope(&bob_records, ALICE, BOB, Some(ROOM_A)).expect("bob's request");
    assert!(request.requested);
    assert_eq!(request.decision, None);
    assert!(scope(&bob_records, ALICE, BOB, None).is_none());
    assert!(scope(&bob_records, ALICE, BOB, Some(ROOM_B)).is_none());

    // The same scope is updated, not created again.
    alice.request_consent_in_room(BOB, ROOM_A).await.unwrap();
    assert_eq!(
        bob.consents()
            .await
            .unwrap()
            .iter()
            .filter(|record| record.room.as_deref() == Some(ROOM_A))
            .count(),
        1
    );

    bob.allow_in_room(ALICE, ROOM_A).await.unwrap();
    let bob_records = bob.consents().await.unwrap();
    let granted = scope(&bob_records, ALICE, BOB, Some(ROOM_A)).expect("bob's grant");
    assert!(!granted.requested);
    assert_eq!(granted.decision.as_deref(), Some("grant"));
    assert!(scope(&bob_records, ALICE, BOB, None).is_none());
    assert!(scope(&bob_records, ALICE, BOB, Some(ROOM_B)).is_none());

    // The requester's own record has the same scope and answer.
    let alice_records = alice.consents().await.unwrap();
    let answer = scope(&alice_records, ALICE, BOB, Some(ROOM_A)).expect("alice's answer");
    assert_eq!(answer.decision.as_deref(), Some("grant"));

    // Updating the same scope changes it in place, and deny does the
    // same rather than adding an any-room record.
    bob.allow_in_room(ALICE, ROOM_A).await.unwrap();
    bob.deny_in_room(ALICE, ROOM_A).await.unwrap();
    let bob_records = bob.consents().await.unwrap();
    let refused = scope(&bob_records, ALICE, BOB, Some(ROOM_A)).expect("bob's refusal");
    assert_eq!(refused.decision.as_deref(), Some("revoke"));
    assert_eq!(
        bob_records
            .iter()
            .filter(|record| record.room.as_deref() == Some(ROOM_A))
            .count(),
        1
    );
    assert!(scope(&bob_records, ALICE, BOB, None).is_none());
}

/// `allow`/`deny` with no room answer every outstanding request at its
/// own scope; only when none is outstanding do they keep the any-room
/// behaviour.
#[tokio::test]
async fn allow_answers_each_outstanding_request_at_its_scope() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;

    alice.request_consent_in_room(BOB, ROOM_A).await.unwrap();
    alice.request_consent_in_room(BOB, ROOM_B).await.unwrap();
    bob.allow(ALICE).await.unwrap();

    let bob_records = bob.consents().await.unwrap();
    for room in [ROOM_A, ROOM_B] {
        let record = scope(&bob_records, ALICE, BOB, Some(room)).expect("room record");
        assert!(!record.requested);
        assert_eq!(record.decision.as_deref(), Some("grant"));
    }
    assert!(
        scope(&bob_records, ALICE, BOB, None).is_none(),
        "answering room requests did not create an any-room grant"
    );
    let alice_records = alice.consents().await.unwrap();
    for room in [ROOM_A, ROOM_B] {
        assert_eq!(
            scope(&alice_records, ALICE, BOB, Some(room))
                .expect("alice's room record")
                .decision
                .as_deref(),
            Some("grant")
        );
    }

    // Nothing is outstanding now, so the one-argument form is any-room.
    bob.deny(ALICE).await.unwrap();
    let bob_records = bob.consents().await.unwrap();
    let any = scope(&bob_records, ALICE, BOB, None).expect("any-room refusal");
    assert_eq!(any.decision.as_deref(), Some("revoke"));
    for room in [ROOM_A, ROOM_B] {
        assert_eq!(
            scope(&bob_records, ALICE, BOB, Some(room))
                .expect("room grant stays")
                .decision
                .as_deref(),
            Some("grant")
        );
    }

    bob.allow(ALICE).await.unwrap();
    let bob_records = bob.consents().await.unwrap();
    assert_eq!(
        scope(&bob_records, ALICE, BOB, None)
            .expect("one any-room record")
            .decision
            .as_deref(),
        Some("grant")
    );
    assert_eq!(
        bob_records
            .iter()
            .filter(|record| record.room.is_none())
            .count(),
        1
    );
}

/// The one-argument request form remains an any-room request.
#[tokio::test]
async fn an_any_room_request_and_answer_keep_their_scope() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;

    alice.request_consent(BOB).await.unwrap();
    let bob_records = bob.consents().await.unwrap();
    let request = scope(&bob_records, ALICE, BOB, None).expect("any-room request");
    assert!(request.requested);

    bob.allow(ALICE).await.unwrap();
    let bob_records = bob.consents().await.unwrap();
    let granted = scope(&bob_records, ALICE, BOB, None).expect("any-room grant");
    assert_eq!(granted.decision.as_deref(), Some("grant"));
    assert_eq!(bob_records.len(), 1);
}

/// Scopes compare in RFC 3986 normal form, so another spelling of the
/// same room updates the record rather than creating a second one.
#[tokio::test]
async fn consent_scopes_compare_uris_in_normal_form() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let bob = device(&server, BOB, dir.path(), "bob").await;

    alice.request_consent_in_room(BOB, ROOM_A).await.unwrap();
    assert_eq!(
        mimid_agent_core::uri::normalized_uri("MIMI://A.EXAMPLE/u/%62ob"),
        BOB
    );
    assert_eq!(
        mimid_agent_core::uri::normalized_uri("MIMI://A.EXAMPLE/r/%63onsent-a"),
        ROOM_A
    );
    alice
        .request_consent_in_room("MIMI://A.EXAMPLE/u/%62ob", "MIMI://A.EXAMPLE/r/%63onsent-a")
        .await
        .unwrap();

    let records = bob.consents().await.unwrap();
    assert_eq!(
        records
            .iter()
            .filter(|record| record.requester == ALICE && record.target == BOB)
            .count(),
        1
    );
    let request = scope(&records, ALICE, BOB, Some(ROOM_A)).expect("one normal-form request");
    assert!(request.requested);
}
