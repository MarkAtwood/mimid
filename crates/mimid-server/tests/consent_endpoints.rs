//! The protocol-07 §5.7 consent endpoints, received:
//! `POST /v1/requestConsent/{targetDomain}` and
//! `POST /v1/updateConsent/{requesterDomain}` (decision mimid-1wgh.5.16).
//!
//! Oracles: ConsentEntry bodies encoded by Haven's mimi-core (fixtures
//! `consent_request.bin` and `consent_grant.bin` from
//! `crates/mimi-protocol/tests/fixtures/haven`, see its PROVENANCE), and
//! copies of them with the `consentOperation` byte (offset 0) edited by
//! hand. Both fixtures name requester `mimi://a.example/u/alice` and target
//! `mimi://b.example/u/bob`; `consent_request.bin` is scoped to room
//! `mimi://a.example/r/room1`, `consent_grant.bin` to any room.
//!
//! A requestConsent goes to the target's provider (b.example) from the
//! requester's (a.example); an updateConsent goes the other way (§5.7).
//! An accepted entry is `202` (§5.7; decision mimid-1wgh.7.42). Entries are
//! stored, not enforced (decision mimid-1wgh.7.35); an unknown local user is
//! `404` (decision mimid-1wgh.7.36); an operation the endpoint does not take
//! is `422` (§5.7; decision mimid-1wgh.7.42), and a domain violation `400`
//! (decision mimid-1wgh.7.37).

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::FixedClock;
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::http::router;
use mimid_server::hub::Hub;
use mimid_server::peer::PeerClient;
use mimid_server::store::{ConsentDecision, ConsentKey, NewKeyPackage, Store};
use tempfile::TempDir;
use tower::ServiceExt;

/// `request`, requester alice@a.example, target bob@b.example, room
/// `mimi://a.example/r/room1`, no extensions.
const REQUEST: &[u8] =
    include_bytes!("../../mimi-protocol/tests/fixtures/haven/consent_request.bin");
/// `grant`, requester alice@a.example, target bob@b.example, any room, one
/// KeyPackage, one extension.
const GRANT: &[u8] = include_bytes!("../../mimi-protocol/tests/fixtures/haven/consent_grant.bin");

/// protocol-07 §5.7 `ConsentOperation` values.
const CANCEL: u8 = 0;
const REVOKE: u8 = 3;

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://b.example/u/bob";
const ROOM1: &str = "mimi://a.example/r/room1";

/// `entry` with its `consentOperation` (offset 0) replaced by `operation`.
/// `REQUEST` has no `select (consentOperation)` arm, so turning it into
/// `cancel` or `revoke` leaves the rest of the encoding valid.
fn with_operation(entry: &[u8], operation: u8) -> Vec<u8> {
    let mut edited = entry.to_vec();
    edited[0] = operation;
    edited
}

struct Provider {
    _dir: TempDir,
    store: Store,
    follower: Arc<Follower>,
    app: Router,
}

/// A provider for `domain`, with a client for each of `local_users`.
/// A provider for `domain` whose configured peers are `peers`: consent
/// entries are accepted only from them (decision mimid-1wgh.7.41).
async fn provider(domain: &str, local_users: &[&str], peers: &[&str]) -> Provider {
    let dir = tempfile::tempdir().unwrap();
    let domain = Domain::try_from(domain.to_owned()).unwrap();
    let store = Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &domain)
        .await
        .unwrap();
    for (n, user) in local_users.iter().enumerate() {
        // Creates the user's client; the store does not inspect the bytes.
        store
            .insert_key_package(&NewKeyPackage {
                client_id: &format!("{user}/client"),
                user_uri: user,
                signature_key: b"signature key",
                reference: &[u8::try_from(n).unwrap(); 32],
                bytes: b"key package",
                last_resort: true,
                not_after: 4_000_000_000,
            })
            .await
            .unwrap();
    }
    let clock = Arc::new(FixedClock(1_700_000_000_000));
    let hub = Hub::open(store.clone(), domain.clone(), clock.clone())
        .await
        .unwrap();
    let peers = peers
        .iter()
        .map(|peer| {
            (
                Domain::try_from((*peer).to_owned()).unwrap(),
                BaseUrl::try_from(format!("https://mimi.{peer}")).unwrap(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let follower = Arc::new(
        Follower::new(domain.clone(), store.clone(), clock)
            .with_peers(PeerClient::new(&domain, peers).unwrap()),
    );
    let base = BaseUrl::try_from(format!("https://mimi.{domain}")).unwrap();
    let app = router(directory(&base), Arc::new(hub), Arc::clone(&follower));
    Provider {
        _dir: dir,
        store,
        follower,
        app,
    }
}

async fn post(app: &Router, path: &str, from: Option<&str>, body: &[u8]) -> StatusCode {
    let mut request = Request::post(path);
    if let Some(from) = from {
        request = request.header(header::FROM, from);
    }
    app.clone()
        .oneshot(request.body(Body::from(body.to_vec())).unwrap())
        .await
        .unwrap()
        .status()
}

/// The scope of `REQUEST` (and of its cancel and revoke copies).
const ROOM1_SCOPE: ConsentKey<'static> = ConsentKey {
    requester_uri: ALICE,
    target_uri: BOB,
    room_id: Some(ROOM1),
};
/// The scope of `GRANT`.
const ANY_ROOM_SCOPE: ConsentKey<'static> = ConsentKey {
    requester_uri: ALICE,
    target_uri: BOB,
    room_id: None,
};

const REQUEST_CONSENT: &str = "/v1/requestConsent/b.example";
const UPDATE_CONSENT: &str = "/v1/updateConsent/a.example";
const FROM_A: Option<&str> = Some("mimi@a.example");
const FROM_B: Option<&str> = Some("mimi@b.example");

#[tokio::test]
async fn request_is_accepted_and_cancel_is_accepted_with_or_without_a_match() {
    let b = provider("b.example", &[BOB], &["a.example"]).await;
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, REQUEST).await,
        StatusCode::ACCEPTED
    );
    // Decision mimid-1wgh.7.35: stored as received.
    let stored = b
        .store
        .consent_request(&ROOM1_SCOPE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.entry, REQUEST);
    assert_eq!(stored.from_domain, "a.example");
    assert_eq!(stored.received_at, 1_700_000_000_000);
    // Another scope is untouched.
    assert_eq!(
        b.store.consent_request(&ANY_ROOM_SCOPE).await.unwrap(),
        None
    );
    // bob's Consent record shows the request (bead mimid-1wgh.12.43).
    let records = b.store.consent_records(BOB).await.unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].owner_is_target() && records[0].requested);
    assert_eq!(records[0].requester_uri, ALICE);
    assert_eq!(records[0].room_id.as_deref(), Some(ROOM1));
    assert_eq!(records[0].decision, None);

    let cancel = with_operation(REQUEST, CANCEL);
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, &cancel).await,
        StatusCode::ACCEPTED
    );
    assert_eq!(b.store.consent_request(&ROOM1_SCOPE).await.unwrap(), None);
    // The record held only the request, so the cancel removes it.
    assert!(b.store.consent_records(BOB).await.unwrap().is_empty());
    // §5.7: a cancel with no matching request is still 202.
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, &cancel).await,
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn grant_and_revoke_are_accepted() {
    let a = provider("a.example", &[ALICE], &["b.example"]).await;
    assert_eq!(
        post(&a.app, UPDATE_CONSENT, FROM_B, GRANT).await,
        StatusCode::ACCEPTED
    );
    let (decision, stored) = a
        .store
        .consent_update(&ANY_ROOM_SCOPE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decision, ConsentDecision::Grant);
    assert_eq!(stored.entry, GRANT);
    assert_eq!(stored.from_domain, "b.example");
    // alice's Consent record shows bob's grant (bead mimid-1wgh.12.43).
    let records = a.store.consent_records(ALICE).await.unwrap();
    assert_eq!(records.len(), 1);
    assert!(!records[0].owner_is_target() && !records[0].requested);
    assert_eq!(records[0].target_uri, BOB);
    assert_eq!(records[0].room_id, None);
    assert_eq!(records[0].decision, Some(ConsentDecision::Grant));

    let revoke = with_operation(REQUEST, REVOKE);
    assert_eq!(
        post(&a.app, UPDATE_CONSENT, FROM_B, &revoke).await,
        StatusCode::ACCEPTED
    );
    let (decision, stored) = a.store.consent_update(&ROOM1_SCOPE).await.unwrap().unwrap();
    assert_eq!(decision, ConsentDecision::Revoke);
    assert_eq!(stored.entry, revoke);
    // The grant for any room is a different scope and stays.
    let (decision, _) = a
        .store
        .consent_update(&ANY_ROOM_SCOPE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decision, ConsentDecision::Grant);

    // A later grant for the room scope replaces the revoke.
    let regrant = with_operation(&revoke, 2);
    // `grant` has a `clientKeyPackages<V>` arm (§5.7): insert an empty
    // vector (length 0x00) before the trailing `consent_extensions`.
    let regrant = [
        &regrant[..regrant.len() - 1],
        &[0x00],
        &regrant[regrant.len() - 1..],
    ]
    .concat();
    assert_eq!(
        post(&a.app, UPDATE_CONSENT, FROM_B, &regrant).await,
        StatusCode::ACCEPTED
    );
    let (decision, stored) = a.store.consent_update(&ROOM1_SCOPE).await.unwrap().unwrap();
    assert_eq!(decision, ConsentDecision::Grant);
    assert_eq!(stored.entry, regrant);
}

#[tokio::test]
async fn operation_for_the_other_endpoint_is_refused() {
    // protocol-07 §5.7: requestConsent carries request or cancel,
    // updateConsent grant or revoke; any other operation gets 422
    // Unprocessable Content (decision mimid-1wgh.7.42).
    let b = provider("b.example", &[BOB], &["a.example"]).await;
    let revoke = with_operation(REQUEST, REVOKE);
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, &revoke).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, GRANT).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let a = provider("a.example", &[ALICE], &["b.example"]).await;
    assert_eq!(
        post(&a.app, UPDATE_CONSENT, FROM_B, REQUEST).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let cancel = with_operation(REQUEST, CANCEL);
    assert_eq!(
        post(&a.app, UPDATE_CONSENT, FROM_B, &cancel).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(b.store.consent_request(&ROOM1_SCOPE).await.unwrap(), None);
    assert_eq!(a.store.consent_update(&ROOM1_SCOPE).await.unwrap(), None);
    assert_eq!(a.store.consent_update(&ANY_ROOM_SCOPE).await.unwrap(), None);
}

#[tokio::test]
async fn uri_and_path_domains_must_match_the_providers() {
    // §5.7: for requestConsent the targetUri is in the receiving provider's
    // domain and the requesterUri in the sending provider's; reversed for
    // updateConsent. Decision mimid-1wgh.7.37.
    // c.example is a configured peer, so these reach the §5.7 checks.
    let b = provider("b.example", &[BOB], &["a.example", "c.example"]).await;
    let refused = [
        // The From domain is not the requester's.
        (REQUEST_CONSENT, Some("mimi@c.example"), REQUEST),
        // No From header, or a malformed one.
        (REQUEST_CONSENT, None, REQUEST),
        (REQUEST_CONSENT, Some("a.example"), REQUEST),
        // The path names another provider.
        ("/v1/requestConsent/c.example", FROM_A, REQUEST),
        // The path is not a domain at all.
        ("/v1/requestConsent/B.EXAMPLE", FROM_A, REQUEST),
    ];
    for (path, from, body) in refused {
        assert_eq!(
            post(&b.app, path, from, body).await,
            StatusCode::BAD_REQUEST,
            "{path} {from:?}"
        );
    }
    assert_eq!(b.store.consent_request(&ROOM1_SCOPE).await.unwrap(), None);
    // a.example receiving a requestConsent from a peer: the target is not
    // its user.
    let a = provider("a.example", &[ALICE], &["b.example", "c.example"]).await;
    assert_eq!(
        post(&a.app, "/v1/requestConsent/a.example", FROM_B, REQUEST).await,
        StatusCode::BAD_REQUEST
    );
    // b.example receiving an updateConsent from a peer: the requester is
    // not its user.
    assert_eq!(
        post(&b.app, "/v1/updateConsent/b.example", FROM_A, GRANT).await,
        StatusCode::BAD_REQUEST
    );
    // updateConsent whose From (a peer) is not the target's domain.
    assert_eq!(
        post(&a.app, UPDATE_CONSENT, Some("mimi@c.example"), GRANT).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn unknown_local_user_is_not_found() {
    // Decision mimid-1wgh.7.36: a user with no client is unknown, even if
    // another user of the provider has one.
    let b = provider("b.example", &["mimi://b.example/u/carol"], &["a.example"]).await;
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, REQUEST).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(b.store.consent_request(&ROOM1_SCOPE).await.unwrap(), None);
    let a = provider("a.example", &[], &["b.example"]).await;
    assert_eq!(
        post(&a.app, UPDATE_CONSENT, FROM_B, GRANT).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(a.store.consent_update(&ANY_ROOM_SCOPE).await.unwrap(), None);
}

/// `entry` with the IdentifierUri `from` replaced by `to`, both under 64
/// bytes so each has a one-byte varint length (RFC 9420 §2.1.2). `from`
/// must occur exactly once.
fn with_uri(entry: &[u8], from: &str, to: &str) -> Vec<u8> {
    let from = [&[u8::try_from(from.len()).unwrap()][..], from.as_bytes()].concat();
    let to = [&[u8::try_from(to.len()).unwrap()][..], to.as_bytes()].concat();
    let at = entry
        .windows(from.len())
        .position(|window| window == from)
        .unwrap();
    assert!(
        !entry[at + 1..]
            .windows(from.len())
            .any(|window| window == from)
    );
    [&entry[..at], &to, &entry[at + from.len()..]].concat()
}

#[tokio::test]
async fn local_uri_that_is_not_a_user_uri_is_not_found() {
    // protocol-07 §2.1; decision mimid-1wgh.6.76: only mimi://<domain>/u/<id>
    // names a user. A client row under another URI type (one written before
    // that decision) does not make it a known user; §5.7 404 (decision
    // mimid-1wgh.7.36).
    for target in ["mimi://b.example", "mimi://b.example/r/bob"] {
        let b = provider("b.example", &[target], &["a.example"]).await;
        let request = with_uri(REQUEST, BOB, target);
        assert_eq!(
            post(&b.app, REQUEST_CONSENT, FROM_A, &request).await,
            StatusCode::NOT_FOUND,
            "{target}"
        );
        let scope = ConsentKey {
            target_uri: target,
            ..ROOM1_SCOPE
        };
        assert_eq!(b.store.consent_request(&scope).await.unwrap(), None);
    }
    for requester in ["mimi://a.example", "mimi://a.example/r/alice"] {
        let a = provider("a.example", &[requester], &["b.example"]).await;
        let grant = with_uri(GRANT, ALICE, requester);
        assert_eq!(
            post(&a.app, UPDATE_CONSENT, FROM_B, &grant).await,
            StatusCode::NOT_FOUND,
            "{requester}"
        );
        let scope = ConsentKey {
            requester_uri: requester,
            ..ANY_ROOM_SCOPE
        };
        assert_eq!(a.store.consent_update(&scope).await.unwrap(), None);
    }
}

#[tokio::test]
async fn undecodable_body_is_refused() {
    let b = provider("b.example", &[BOB], &["a.example"]).await;
    for body in [
        &REQUEST[..REQUEST.len() - 1],
        &[REQUEST, &[0]].concat()[..],
        b"",
    ] {
        assert_eq!(
            post(&b.app, REQUEST_CONSENT, FROM_A, body).await,
            StatusCode::BAD_REQUEST
        );
    }
}

#[tokio::test]
async fn entries_from_a_non_peer_or_this_provider_are_forbidden() {
    // Decision mimid-1wgh.7.41: consent entries are accepted only from
    // configured peers, as /notify is (decision mimid-1wgh.7.4).
    let b = provider("b.example", &[BOB], &["c.example"]).await;
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, REQUEST).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_B, REQUEST).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(b.store.consent_request(&ROOM1_SCOPE).await.unwrap(), None);
}

#[tokio::test]
async fn an_entry_with_an_over_long_uri_is_refused_and_not_stored() {
    // Bead mimid-1wgh.52.2: the entry is stored, so its URIs are bounded
    // (default 2048 octets). alice's URI swapped for one of 2119 octets,
    // which takes a two-byte varint length (RFC 9420 §2.1.2).
    let b = provider("b.example", &[BOB], &["a.example"]).await;
    let long = format!("mimi://a.example/u/{}", "x".repeat(2100));
    let from = [&[u8::try_from(ALICE.len()).unwrap()][..], ALICE.as_bytes()].concat();
    let to = [
        &(u16::try_from(long.len()).unwrap() | 0x4000).to_be_bytes()[..],
        long.as_bytes(),
    ]
    .concat();
    let at = REQUEST
        .windows(from.len())
        .position(|window| window == from)
        .unwrap();
    let entry = [&REQUEST[..at], &to, &REQUEST[at + from.len()..]].concat();
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, &entry).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(b.store.consent_request(&ROOM1_SCOPE).await.unwrap(), None);
    // The same entry with alice's own URI is stored.
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, REQUEST).await,
        StatusCode::ACCEPTED
    );
}

/// Bead mimid-hehk.301: a peer holds at most its bound of open requests
/// per local user (the peer's users sharing a room with the user, none
/// here, plus `CONSENT_REQUEST_SLACK`); one more evicts that peer's
/// oldest, and another peer's request for the same user stays.
#[tokio::test]
async fn a_peer_past_its_bound_evicts_its_own_oldest_request_only() {
    let slack = mimid_server::follower::consent::CONSENT_REQUEST_SLACK;
    let b = provider("b.example", &[BOB], &["a.example", "c.example"]).await;
    // carol@c.example asks first, so hers is the oldest request bob has.
    const CAROL: &str = "mimi://c.example/u/carol";
    let carol = with_uri(REQUEST, ALICE, CAROL);
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, Some("mimi@c.example"), &carol).await,
        StatusCode::ACCEPTED
    );
    // alice@a.example asks once per room, one more time than her bound.
    let rooms: Vec<String> = (0..=slack)
        .map(|n| format!("mimi://a.example/r/room-{n:03}"))
        .collect();
    for room in &rooms {
        let request = with_uri(REQUEST, ROOM1, room);
        assert_eq!(
            post(&b.app, REQUEST_CONSENT, FROM_A, &request).await,
            StatusCode::ACCEPTED,
            "{room}"
        );
    }
    let scope = |requester, room| ConsentKey {
        requester_uri: requester,
        target_uri: BOB,
        room_id: Some(room),
    };
    // a.example's oldest went, with bob's record of it.
    assert_eq!(
        b.store
            .consent_request(&scope(ALICE, &rooms[0]))
            .await
            .unwrap(),
        None
    );
    for room in &rooms[1..] {
        assert!(
            b.store
                .consent_request(&scope(ALICE, room))
                .await
                .unwrap()
                .is_some(),
            "{room}"
        );
    }
    // c.example's request is untouched.
    assert!(
        b.store
            .consent_request(&scope(CAROL, ROOM1))
            .await
            .unwrap()
            .is_some()
    );
    let records = b.store.consent_records(BOB).await.unwrap();
    assert_eq!(records.len(), slack + 1);
    assert!(
        !records
            .iter()
            .any(|r| r.room_id.as_deref() == Some(rooms[0].as_str()))
    );
    // Asking again for a scope already held replaces it and evicts nothing.
    let again = with_uri(REQUEST, ROOM1, &rooms[slack]);
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, &again).await,
        StatusCode::ACCEPTED
    );
    assert!(
        b.store
            .consent_request(&scope(ALICE, &rooms[1]))
            .await
            .unwrap()
            .is_some()
    );
}

/// Bead mimid-hehk.301: an unanswered request ends with the message
/// retention window, with the target's record of it and, past the same
/// window, the record's tombstone.
#[tokio::test]
async fn an_unanswered_request_expires_with_the_retention_window() {
    use mimid_server::follower::consent::ConsentSwept;
    use std::time::Duration;
    let b = provider("b.example", &[BOB], &["a.example"]).await;
    assert_eq!(
        post(&b.app, REQUEST_CONSENT, FROM_A, REQUEST).await,
        StatusCode::ACCEPTED
    );
    let mut told = b.follower.subscribe_consent();
    // Received now: inside an hour's window, nothing ends.
    let swept = b
        .follower
        .sweep_consent(Duration::from_secs(3600))
        .await
        .unwrap();
    assert_eq!(swept, ConsentSwept::default());
    assert!(
        b.store
            .consent_request(&ROOM1_SCOPE)
            .await
            .unwrap()
            .is_some()
    );
    // A window of nothing: everything received is past it.
    let swept = b.follower.sweep_consent(Duration::ZERO).await.unwrap();
    assert_eq!((swept.requests, swept.accounts, swept.destroyed), (1, 1, 1));
    assert_eq!(b.store.consent_request(&ROOM1_SCOPE).await.unwrap(), None);
    assert!(b.store.consent_records(BOB).await.unwrap().is_empty());
    assert_eq!(told.try_recv().unwrap(), BOB);
}
