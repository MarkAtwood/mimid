//! KeyPackage upload and the target-provider side of protocol-07 §5.2
//! keyMaterial (bead mimid-1wgh.7.22), and the hub serving users of its own
//! provider in-process (decision mimid-1wgh.7.11).
//!
//! The oracle is mls-rs: it builds every KeyPackage and computes the
//! KeyPackageRefs the claims are checked against. Responses are decoded
//! with mimi-protocol and their KeyPackages compared byte for byte with the
//! uploads. Refusals are compared with a hand-encoded `noConsent` response.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use common::{
    ALICE, APP_COMPONENTS, BOB, FRANK_AAD_ONLY, FixedClock, HUB_IDENTITY, ROOM_APP_COMPONENTS,
    ROOM_ID, SAFE_AAD, franking_agent, no_components, set_consent_decision,
};
use key_packages::*;
use mimi_mls::KeyPackageKind;
use mimi_mls::member::{AppDataUpdate, ComponentOp, ExternalSender, Member};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::{AppDataDictionary, KeyPackageError, MAX_KEY_PACKAGE_LIFETIME_SECONDS};
use mimi_protocol::component_id::{FRANKING_AGENT, PARTICIPANT_LIST};
use mimi_protocol::{
    ClientKeyMaterial, KeyMaterialRequest, KeyMaterialResponse, KeyMaterialUserCode,
    MAX_REQUIRED_COMPONENTS, ParticipantListData, ParticipantListUpdate, REQUIRED_COMPONENTS,
    UpdateResult, UserRolePair, WireProfile,
};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};
use mimi_room_policy::{Capability, Role, RoleData};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::key_packages::{
    InboundKeyMaterialLimits, KeyMaterialError, KeyPackages, RateLimit, UploadError,
};
use mimid_server::follower::relay::LocalUser;
use mimid_server::follower::{Follower, FollowerError};
use mimid_server::http::router;
use mimid_server::hub::Hub;
use mimid_server::store::{ConsentDecision, ConsentMode, KeyPackageInsert, NewKeyPackage, Store};
use tower::ServiceExt;

/// The target user, at this provider (b.example).
const TARGET: &str = "mimi://b.example/u/bob";
/// The requester, at the room's hub provider.
const REQUESTER: &str = "mimi://a.example/u/alice";
/// The room, hosted by a.example.
const ROOM: &str = "mimi://a.example/r/one";
/// Another target user of b.example.
const OTHER_TARGET: &str = "mimi://b.example/u/erin";
/// Another room, also hosted by a.example.
const OTHER_ROOM: &str = "mimi://a.example/r/two";
/// A room hosted by a different provider, c.example.
const OTHER_HUB_ROOM: &str = "mimi://c.example/r/one";

/// A b.example user, as the JMAP layer would authenticate them.
fn local(uri: &str) -> LocalUser {
    LocalUser::authenticated(&domain("b.example"), uri).unwrap()
}

fn domain(name: &str) -> Domain {
    Domain::try_from(name.to_owned()).unwrap()
}

/// The `From` of a request sent by the room's hub.
fn hub_domain() -> Domain {
    domain("a.example")
}

/// The hand-encoded `noConsent` response for `user` (protocol-07 §5.2):
/// protocol mls10 (1), userStatus noConsent (5), userUri, empty clients.
fn no_consent(user: &str) -> Vec<u8> {
    [&[0x01, 0x05][..], &opaque(user.as_bytes()), &[0x00]].concat()
}

/// The hand-encoded `noConsentForThisRoom` response for `user`
/// (protocol-07 §5.2): protocol mls10 (1), userStatus 6, userUri, empty
/// clients.
fn no_consent_for_this_room(user: &str) -> Vec<u8> {
    [&[0x01, 0x06][..], &opaque(user.as_bytes()), &[0x00]].concat()
}

fn ask() -> Ask<'static> {
    Ask {
        requesting_user: REQUESTER,
        credential_identity: REQUESTER,
        target_user: TARGET,
        room_id: ROOM,
        required_capabilities: NO_REQUIREMENTS,
    }
}

/// A b.example provider's store and KeyPackages, at the real time.
struct Provider {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    key_packages: Arc<KeyPackages>,
}

impl Provider {
    /// With no inbound keyMaterial rate limit, so a test can make as
    /// many requests as its scenario needs, and with KeyPackages'
    /// defaults otherwise: a last-resort KeyPackage is served once
    /// (protocol-07 §5.2; bead mimid-gunw).
    async fn open() -> Self {
        Self::open_with(None).await
    }

    /// With `reuse`, a last-resort KeyPackage is served in more than one
    /// response (mls-extensions-11 §6.4); without, once (protocol-07
    /// §5.2, the default; bead mimid-gunw).
    async fn open_with_reuse(reuse: bool) -> Self {
        Self::open_with(Some(reuse)).await
    }

    /// With `limits` on inbound keyMaterial and KeyPackages' defaults
    /// otherwise.
    async fn open_limited(limits: InboundKeyMaterialLimits) -> Self {
        Self::open_configured(None, limits).await
    }

    async fn open_with(reuse: Option<bool>) -> Self {
        Self::open_configured(reuse, InboundKeyMaterialLimits::UNLIMITED).await
    }

    async fn open_configured(reuse: Option<bool>, limits: InboundKeyMaterialLimits) -> Self {
        let provider = Self::open_unconsented(reuse, limits).await;
        // These tests are about KeyPackages, not consent (decision
        // mimid-1wgh.369). Give their targets explicit accounts and an
        // explicit any-room grant, rather than relying on the old
        // implicit allow.
        for target in [TARGET, OTHER_TARGET] {
            set_consent_decision(
                &provider.store,
                &domain("b.example"),
                target,
                REQUESTER,
                None,
                ConsentDecision::Grant,
                now_ms(),
            )
            .await;
        }
        provider
    }

    /// A provider whose targets have no account and no consent records,
    /// for the consent tests.
    async fn open_unconsented(reuse: Option<bool>, limits: InboundKeyMaterialLimits) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let store = Store::open_without_fsync(&path, &domain("b.example"))
            .await
            .unwrap();
        let mut key_packages = KeyPackages::new(
            store.clone(),
            domain("b.example"),
            Arc::new(FixedClock(now_ms())),
        )
        .with_inbound_key_material_limits(limits);
        if let Some(reuse) = reuse {
            key_packages = key_packages.with_last_resort_reuse(reuse);
        }
        let key_packages = Arc::new(key_packages);
        Self {
            _dir: dir,
            path,
            store,
            key_packages,
        }
    }

    /// The same provider with its clock at `ms`.
    fn at(&self, ms: u64) -> KeyPackages {
        KeyPackages::new(
            self.store.clone(),
            domain("b.example"),
            Arc::new(FixedClock(ms)),
        )
    }

    async fn upload(&self, user: &str, key_package: &[u8]) {
        self.key_packages
            .upload_key_package(&local(user), key_package)
            .await
            .unwrap();
    }

    async fn serve(&self, request: &[u8]) -> Vec<u8> {
        self.key_packages
            .serve_key_material(&hub_domain(), TARGET, request)
            .await
            .unwrap()
    }

    async fn listed(&self) -> BTreeSet<Vec<u8>> {
        self.key_packages
            .list_key_packages(&local(TARGET))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.reference)
            .collect()
    }

    /// Every `key_package_claim` row's (ref, requester, room_id), read with
    /// a separate connection.
    async fn claims(&self) -> Vec<(Vec<u8>, String, String)> {
        claims_in(&self.path).await
    }
}

async fn claims_in(path: &Path) -> Vec<(Vec<u8>, String, String)> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let rows =
        sqlx::query_as("SELECT ref, requester, room_id FROM key_package_claim ORDER BY rowid")
            .fetch_all(&pool)
            .await
            .unwrap();
    pool.close().await;
    rows
}

fn decode(response: &[u8]) -> KeyMaterialResponse {
    KeyMaterialResponse::tls_deserialize_exact(response).unwrap()
}

/// The KeyPackage bytes of every `success` client, in order.
fn served(response: &KeyMaterialResponse) -> Vec<Vec<u8>> {
    response
        .clients
        .iter()
        .filter_map(|client| match client {
            ClientKeyMaterial::Success { key_package, .. } => Some(key_package.as_bytes().to_vec()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn uploaded_key_packages_are_served_verbatim_once_per_client() {
    let p = Provider::open().await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let laptop = client(TARGET, 30 * DAY, &[]);
    let phone_kps = [key_package(&phone, false), key_package(&phone, false)];
    let laptop_kp = key_package(&laptop, false);
    for kp in phone_kps.iter().chain([&laptop_kp]) {
        p.upload(TARGET, kp).await;
    }

    let first = decode(&p.serve(&request(&ask())).await);
    assert_eq!(first.user_status, KeyMaterialUserCode::Success);
    assert_eq!(first.user_uri.as_str(), TARGET);
    assert_eq!(first.clients.len(), 2);
    let uris: BTreeSet<_> = first
        .clients
        .iter()
        .map(|c| c.client_uri().as_str())
        .collect();
    assert_eq!(uris.len(), 2, "one client URI per signature key");
    assert!(
        uris.iter()
            .all(|uri| uri.starts_with("mimi://b.example/d/"))
    );
    let first_served = served(&first);
    assert!(first_served.contains(&laptop_kp));
    assert!(phone_kps.iter().any(|kp| first_served.contains(kp)));

    let second = decode(&p.serve(&request(&ask())).await);
    assert_eq!(second.user_status, KeyMaterialUserCode::PartialSuccess);
    let second_served = served(&second);
    assert_eq!(second_served.len(), 1);
    assert!(phone_kps.contains(&second_served[0]));
    assert!(!first_served.contains(&second_served[0]), "served twice");
    assert!(
        second
            .clients
            .iter()
            .any(|c| matches!(c, ClientKeyMaterial::KeyMaterialExhausted { .. }))
    );

    let third = decode(&p.serve(&request(&ask())).await);
    assert_eq!(third.user_status, KeyMaterialUserCode::NoCompatibleMaterial);
    assert_eq!(third.clients.len(), 2);
    assert!(
        third
            .clients
            .iter()
            .all(|c| matches!(c, ClientKeyMaterial::KeyMaterialExhausted { .. }))
    );
    assert!(p.listed().await.is_empty());

    // §5.2: every served KeyPackageRef is recorded with the request.
    let claimed: Vec<_> = p.claims().await;
    let expected: Vec<_> = first_served
        .iter()
        .chain(&second_served)
        .map(|kp| (reference(kp), REQUESTER.to_owned(), ROOM.to_owned()))
        .collect();
    assert_eq!(
        claimed.iter().cloned().collect::<BTreeSet<_>>(),
        expected.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(claimed.len(), 3);
}

#[tokio::test]
async fn upload_reports_the_mls_rs_reference_and_lists_it() {
    let p = Provider::open().await;
    let kp = key_package(&client(TARGET, 30 * DAY, &[]), true);
    let entry = p
        .key_packages
        .upload_key_package(&local(TARGET), &kp)
        .await
        .unwrap();
    assert_eq!(entry.reference, reference(&kp));
    assert!(entry.last_resort);
    assert!(entry.client_uri.starts_with("mimi://b.example/d/"));
    assert_eq!(p.listed().await, BTreeSet::from([reference(&kp)]));
    let user = local(TARGET);
    assert!(
        !p.key_packages
            .delete_key_package(&local("mimi://b.example/u/eve"), &entry.reference)
            .await
            .unwrap()
    );
    assert!(
        p.key_packages
            .delete_key_package(&user, &entry.reference)
            .await
            .unwrap()
    );
    assert!(p.listed().await.is_empty());
}

#[tokio::test]
async fn refused_requests_get_no_consent_and_claim_nothing() {
    let p = Provider::open().await;
    p.upload(TARGET, &key_package(&client(TARGET, 30 * DAY, &[]), false))
        .await;
    let before = p.listed().await;

    let cases: Vec<(&str, Vec<u8>, Domain)> = vec![
        (
            "requestingUser is not the credential identity",
            request(&Ask {
                credential_identity: "mimi://a.example/u/mallory",
                ..ask()
            }),
            hub_domain(),
        ),
        (
            "From is not the roomId authority",
            request(&ask()),
            domain("c.example"),
        ),
        (
            "roomId absent",
            request(&Ask {
                room_id: "",
                ..ask()
            }),
            hub_domain(),
        ),
        (
            "targetUser is not the path's",
            request(&Ask {
                target_user: "mimi://b.example/u/eve",
                ..ask()
            }),
            hub_domain(),
        ),
        (
            "signature does not verify",
            {
                let mut body = request(&ask());
                *body.last_mut().unwrap() ^= 0x01;
                body
            },
            hub_domain(),
        ),
    ];
    for (case, body, from) in cases {
        let response = p
            .key_packages
            .serve_key_material(&from, TARGET, &body)
            .await
            .unwrap();
        assert_eq!(response, no_consent(TARGET), "{case}");
    }
    assert_eq!(p.listed().await, before);
    assert!(p.claims().await.is_empty());
}

#[tokio::test]
async fn unknown_and_foreign_users_get_no_consent() {
    let p = Provider::open().await;
    let eve = "mimi://b.example/u/eve";
    let body = request(&Ask {
        target_user: eve,
        ..ask()
    });
    let response = p
        .key_packages
        .serve_key_material(&hub_domain(), eve, &body)
        .await
        .unwrap();
    assert_eq!(response, no_consent(eve));

    let cathy = "mimi://c.example/u/cathy";
    let body = request(&Ask {
        target_user: cathy,
        ..ask()
    });
    let response = p
        .key_packages
        .serve_key_material(&hub_domain(), cathy, &body)
        .await
        .unwrap();
    assert_eq!(response, no_consent(cathy));
}

/// Explicit is the default: a client without an account and an account
/// without a decision are both refused, and the room/any-room/other-room
/// precedence is the one decision mimid-1wgh.369 fixes.
#[tokio::test]
async fn explicit_key_material_consent_applies_its_scope_order() {
    let p = Provider::open_unconsented(None, InboundKeyMaterialLimits::UNLIMITED).await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let kp = || key_package(&phone, false);

    // A client with no account is not an implicit account.
    p.upload(TARGET, &kp()).await;
    assert_eq!(p.serve(&request(&ask())).await, no_consent(TARGET));
    assert!(p.claims().await.is_empty());
    assert_eq!(p.listed().await.len(), 1);

    // An account defaults to explicit, so no decision is noConsent.
    p.store
        .create_account(&domain("b.example"), TARGET, now_ms())
        .await
        .unwrap();
    assert_eq!(
        p.store.consent_mode(TARGET).await.unwrap(),
        Some(mimid_server::store::ConsentMode::Explicit)
    );
    p.upload(TARGET, &kp()).await;
    assert_eq!(p.serve(&request(&ask())).await, no_consent(TARGET));
    assert!(p.claims().await.is_empty());
    assert_eq!(p.listed().await.len(), 2);

    // A grant only for another room is the protocol's
    // noConsentForThisRoom distinction.
    set_consent_decision(
        &p.store,
        &domain("b.example"),
        TARGET,
        REQUESTER,
        Some(OTHER_ROOM),
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    p.upload(TARGET, &kp()).await;
    assert_eq!(
        p.serve(&request(&ask())).await,
        no_consent_for_this_room(TARGET)
    );
    assert!(p.claims().await.is_empty());

    // An any-room revoke comes before the other-room grant; a room grant
    // then overrides the any-room revoke.
    set_consent_decision(
        &p.store,
        &domain("b.example"),
        TARGET,
        REQUESTER,
        None,
        ConsentDecision::Revoke,
        now_ms(),
    )
    .await;
    p.upload(TARGET, &kp()).await;
    assert_eq!(p.serve(&request(&ask())).await, no_consent(TARGET));
    assert!(p.claims().await.is_empty());

    set_consent_decision(
        &p.store,
        &domain("b.example"),
        TARGET,
        REQUESTER,
        Some(ROOM),
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    let granted = kp();
    p.upload(TARGET, &granted).await;
    let response = decode(&p.serve(&request(&ask())).await);
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response).len(), 1);
    assert_eq!(p.claims().await.len(), 1);

    // A room revoke beats an any-room grant and answers with the
    // room-scoped code; nothing more is claimed.
    set_consent_decision(
        &p.store,
        &domain("b.example"),
        TARGET,
        REQUESTER,
        None,
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    set_consent_decision(
        &p.store,
        &domain("b.example"),
        TARGET,
        REQUESTER,
        Some(ROOM),
        ConsentDecision::Revoke,
        now_ms(),
    )
    .await;
    p.upload(TARGET, &kp()).await;
    assert_eq!(
        p.serve(&request(&ask())).await,
        no_consent_for_this_room(TARGET)
    );
    assert_eq!(p.claims().await.len(), 1);
}

/// Implicit is opt-in: no decision allows, a matching revoke refuses,
/// and a room grant or revoke takes precedence over the any-room row.
#[tokio::test]
async fn implicit_key_material_consent_allows_until_a_matching_revoke() {
    let p = Provider::open_unconsented(None, InboundKeyMaterialLimits::UNLIMITED).await;
    let account = p
        .store
        .create_account(&domain("b.example"), TARGET, now_ms())
        .await
        .unwrap();
    assert!(!account.is_empty());
    assert!(
        p.store
            .set_consent_mode(TARGET, mimid_server::store::ConsentMode::Implicit)
            .await
            .unwrap()
    );

    let phone = client(TARGET, 30 * DAY, &[]);
    let first = key_package(&phone, false);
    p.upload(TARGET, &first).await;
    let response = decode(&p.serve(&request(&ask())).await);
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response), [first]);

    set_consent_decision(
        &p.store,
        &domain("b.example"),
        TARGET,
        REQUESTER,
        None,
        ConsentDecision::Revoke,
        now_ms(),
    )
    .await;
    p.upload(TARGET, &key_package(&phone, false)).await;
    assert_eq!(p.serve(&request(&ask())).await, no_consent(TARGET));

    // The room row wins over the any-room row in either mode.
    set_consent_decision(
        &p.store,
        &domain("b.example"),
        TARGET,
        REQUESTER,
        Some(ROOM),
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    let granted = key_package(&phone, false);
    p.upload(TARGET, &granted).await;
    let response = decode(&p.serve(&request(&ask())).await);
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response).len(), 1);

    set_consent_decision(
        &p.store,
        &domain("b.example"),
        TARGET,
        REQUESTER,
        Some(ROOM),
        ConsentDecision::Revoke,
        now_ms(),
    )
    .await;
    p.upload(TARGET, &key_package(&phone, false)).await;
    assert_eq!(
        p.serve(&request(&ask())).await,
        no_consent_for_this_room(TARGET)
    );
    assert_eq!(p.claims().await.len(), 2);
}

/// A revoke only for another room says nothing about this room, so the
/// catch-all is noConsent, not noConsentForThisRoom.
#[tokio::test]
async fn an_other_room_revoke_is_no_consent() {
    let p = Provider::open_unconsented(None, InboundKeyMaterialLimits::UNLIMITED).await;
    p.upload(TARGET, &key_package(&client(TARGET, 30 * DAY, &[]), false))
        .await;
    set_consent_decision(
        &p.store,
        &domain("b.example"),
        TARGET,
        REQUESTER,
        Some(OTHER_ROOM),
        ConsentDecision::Revoke,
        now_ms(),
    )
    .await;
    assert_eq!(p.serve(&request(&ask())).await, no_consent(TARGET));
    assert!(p.claims().await.is_empty());
    assert_eq!(p.listed().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_claims_never_serve_a_key_package_twice() {
    const REQUESTS: usize = 16;
    let p = Provider::open().await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let uploaded: BTreeSet<Vec<u8>> = (0..5).map(|_| key_package(&phone, false)).collect();
    for kp in &uploaded {
        p.upload(TARGET, kp).await;
    }
    let tasks: Vec<_> = (0..REQUESTS)
        .map(|_| {
            let key_packages = Arc::clone(&p.key_packages);
            let body = request(&ask());
            tokio::spawn(async move {
                key_packages
                    .serve_key_material(&hub_domain(), TARGET, &body)
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut all_served = Vec::new();
    let mut exhausted = 0;
    for task in tasks {
        let response = decode(&task.await.unwrap());
        match response.user_status {
            KeyMaterialUserCode::Success => all_served.extend(served(&response)),
            KeyMaterialUserCode::NoCompatibleMaterial => {
                assert!(matches!(
                    response.clients[..],
                    [ClientKeyMaterial::KeyMaterialExhausted { .. }]
                ));
                exhausted += 1;
            }
            other => panic!("unexpected userStatus {other:?}"),
        }
    }
    let distinct: BTreeSet<_> = all_served.iter().cloned().collect();
    assert_eq!(
        distinct.len(),
        all_served.len(),
        "a KeyPackage was served twice"
    );
    assert_eq!(distinct, uploaded);
    assert_eq!(exhausted, REQUESTS - uploaded.len());
    assert_eq!(p.claims().await.len(), uploaded.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_claims_fall_back_to_the_last_resort_only_when_one_time_ones_are_gone() {
    for reuse in [false, true] {
        concurrent_claims(reuse).await;
    }
}

/// Twelve concurrent requests for three one-time KeyPackages and one
/// last-resort one: each one-time KeyPackage is served exactly once; the
/// last-resort one fills the rest with `reuse`, and serves one request
/// only without it, the others answered keyMaterialExhausted.
async fn concurrent_claims(reuse: bool) {
    const REQUESTS: usize = 12;
    let p = Provider::open_with_reuse(reuse).await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let one_time: BTreeSet<Vec<u8>> = (0..3).map(|_| key_package(&phone, false)).collect();
    let last_resort = key_package(&phone, true);
    for kp in one_time.iter().chain([&last_resort]) {
        p.upload(TARGET, kp).await;
    }
    let tasks: Vec<_> = (0..REQUESTS)
        .map(|_| {
            let key_packages = Arc::clone(&p.key_packages);
            let body = request(&ask());
            tokio::spawn(async move {
                key_packages
                    .serve_key_material(&hub_domain(), TARGET, &body)
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut served_one_time = Vec::new();
    let mut served_last_resort = 0;
    let mut exhausted = 0;
    for task in tasks {
        let response = decode(&task.await.unwrap());
        if response.user_status == KeyMaterialUserCode::NoCompatibleMaterial {
            assert!(!reuse, "with reuse every request is served");
            assert!(matches!(
                response.clients[..],
                [ClientKeyMaterial::KeyMaterialExhausted { .. }]
            ));
            exhausted += 1;
            continue;
        }
        assert_eq!(response.user_status, KeyMaterialUserCode::Success);
        for kp in served(&response) {
            if kp == last_resort {
                served_last_resort += 1;
            } else {
                served_one_time.push(kp);
            }
        }
    }
    let distinct: BTreeSet<_> = served_one_time.iter().cloned().collect();
    assert_eq!(
        distinct.len(),
        served_one_time.len(),
        "a KeyPackage was served twice"
    );
    assert_eq!(distinct, one_time);
    if reuse {
        assert_eq!(served_last_resort, REQUESTS - one_time.len());
    } else {
        assert_eq!(served_last_resort, 1);
        assert_eq!(exhausted, REQUESTS - one_time.len() - 1);
    }
    assert_eq!(p.listed().await, BTreeSet::from([reference(&last_resort)]));
}

/// With reuse off (protocol-07 §5.2) the last-resort KeyPackage, after
/// the one-time ones, is served once; it stays stored, and the next
/// request is keyMaterialExhausted.
#[tokio::test]
async fn without_reuse_last_resort_is_served_after_one_time_ones_and_once() {
    let p = Provider::open_with_reuse(false).await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let last_resort = key_package(&phone, true);
    let one_time = key_package(&phone, false);
    p.upload(TARGET, &last_resort).await;
    p.upload(TARGET, &one_time).await;
    assert_eq!(
        served(&decode(&p.serve(&request(&ask())).await)),
        [one_time]
    );
    assert_eq!(
        served(&decode(&p.serve(&request(&ask())).await)),
        std::slice::from_ref(&last_resort)
    );
    for _ in 0..2 {
        let response = decode(&p.serve(&request(&ask())).await);
        assert_eq!(
            response.user_status,
            KeyMaterialUserCode::NoCompatibleMaterial
        );
        assert!(matches!(
            response.clients[..],
            [ClientKeyMaterial::KeyMaterialExhausted { .. }]
        ));
    }
    assert_eq!(p.listed().await, BTreeSet::from([reference(&last_resort)]));
    assert_eq!(p.claims().await.len(), 2);
}

/// Bead mimid-7yn7.10: a burst from one provider past the per-target
/// limit is refused before any KeyPackage is claimed, so it cannot
/// exhaust the target's key material.
#[tokio::test]
async fn an_inbound_key_material_burst_is_refused_before_it_exhausts_the_target() {
    let p = Provider::open_limited(InboundKeyMaterialLimits {
        per_target: Some(RateLimit {
            burst: 2,
            refill_ms: 60_000,
        }),
        per_from: Some(RateLimit {
            burst: 100,
            refill_ms: 1,
        }),
    })
    .await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let uploaded: Vec<_> = (0..5).map(|_| key_package(&phone, false)).collect();
    for kp in &uploaded {
        p.upload(TARGET, kp).await;
    }
    let body = request(&ask());

    for _ in 0..2 {
        let response = p
            .key_packages
            .serve_key_material(&hub_domain(), TARGET, &body)
            .await
            .unwrap();
        assert_eq!(decode(&response).user_status, KeyMaterialUserCode::Success);
    }
    for _ in 0..3 {
        let error = p
            .key_packages
            .serve_key_material(&hub_domain(), TARGET, &body)
            .await
            .unwrap_err();
        assert!(
            matches!(error, KeyMaterialError::RateLimited { retry_after_s } if retry_after_s > 0),
            "{error:?}"
        );
    }
    assert_eq!(p.claims().await.len(), 2, "only the first two were claimed");
    assert_eq!(
        p.listed().await.len(),
        3,
        "the burst did not take the remaining KeyPackages"
    );
}

/// Bead mimid-7yn7.10: the per-target buckets are independent, including
/// for another provider, and a request refused by the per-From bucket
/// does not consume the target's.
#[tokio::test]
async fn inbound_key_material_target_limits_are_independent_per_target_and_provider() {
    let p = Provider::open_limited(InboundKeyMaterialLimits {
        per_target: Some(RateLimit {
            burst: 1,
            refill_ms: 60_000,
        }),
        per_from: None,
    })
    .await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let other = client(OTHER_TARGET, 30 * DAY, &[]);
    for (target, kp) in [
        (TARGET, key_package(&phone, false)),
        (TARGET, key_package(&phone, false)),
        (OTHER_TARGET, key_package(&other, false)),
    ] {
        p.upload(target, &kp).await;
    }

    let target_body = request(&ask());
    assert_eq!(
        decode(
            &p.key_packages
                .serve_key_material(&hub_domain(), TARGET, &target_body)
                .await
                .unwrap()
        )
        .user_status,
        KeyMaterialUserCode::Success
    );
    assert!(matches!(
        p.key_packages
            .serve_key_material(&hub_domain(), TARGET, &target_body)
            .await
            .unwrap_err(),
        KeyMaterialError::RateLimited { .. }
    ));

    // The same From domain, another target: its own bucket.
    let other_body = request(&Ask {
        target_user: OTHER_TARGET,
        room_id: OTHER_ROOM,
        ..ask()
    });
    assert_eq!(
        decode(
            &p.key_packages
                .serve_key_material(&hub_domain(), OTHER_TARGET, &other_body)
                .await
                .unwrap()
        )
        .user_status,
        KeyMaterialUserCode::Success,
        "the other target has its own per-target bucket"
    );

    // Another provider, the same target: its From domain is a different
    // key, so it is unaffected by a.example's bucket.
    let other_provider_body = request(&Ask {
        target_user: TARGET,
        room_id: OTHER_HUB_ROOM,
        ..ask()
    });
    assert_eq!(
        decode(
            &p.key_packages
                .serve_key_material(&domain("c.example"), TARGET, &other_provider_body,)
                .await
                .unwrap()
        )
        .user_status,
        KeyMaterialUserCode::Success,
        "a second provider is unaffected"
    );
    assert_eq!(p.claims().await.len(), 3);
    assert!(
        p.listed().await.is_empty(),
        "both targets' KeyPackages served"
    );
}

/// Bead mimid-7yn7.10.1: the provider's own domain is not charged to the
/// inbound limit: its users already have the live-stream per-account
/// KeyMaterial/fetch limit. Another provider is still limited.
#[tokio::test]
async fn inbound_key_material_does_not_charge_the_providers_own_domain() {
    let p = Provider::open_configured(
        Some(true),
        InboundKeyMaterialLimits {
            per_target: Some(RateLimit {
                burst: 1,
                refill_ms: 60_000,
            }),
            per_from: Some(RateLimit {
                burst: 1,
                refill_ms: 60_000,
            }),
        },
    )
    .await;
    let last_resort = key_package(&client(TARGET, 30 * DAY, &[]), true);
    p.upload(TARGET, &last_resort).await;
    let local = request(&Ask {
        room_id: "mimi://b.example/r/local",
        ..ask()
    });

    for _ in 0..3 {
        let response = p
            .key_packages
            .serve_key_material(&domain("b.example"), TARGET, &local)
            .await
            .unwrap();
        assert_eq!(
            decode(&response).user_status,
            KeyMaterialUserCode::Success,
            "the provider's own domain is not charged"
        );
    }

    let external = request(&ask());
    let response = p
        .key_packages
        .serve_key_material(&hub_domain(), TARGET, &external)
        .await
        .unwrap();
    assert_eq!(
        decode(&response).user_status,
        KeyMaterialUserCode::Success,
        "another provider's first request has its own buckets"
    );
    let error = p
        .key_packages
        .serve_key_material(&hub_domain(), TARGET, &external)
        .await
        .unwrap_err();
    assert!(
        matches!(error, KeyMaterialError::RateLimited { retry_after_s } if retry_after_s == 60),
        "{error:?}"
    );
    assert_eq!(p.claims().await.len(), 4);
}

/// Bead mimid-7yn7.10: the per-From-domain limit bounds target rotation,
/// and another provider has its own bucket.
#[tokio::test]
async fn inbound_key_material_from_limit_bounds_target_rotation() {
    let p = Provider::open_limited(InboundKeyMaterialLimits {
        per_target: None,
        per_from: Some(RateLimit {
            burst: 1,
            refill_ms: 60_000,
        }),
    })
    .await;
    let target = client(TARGET, 30 * DAY, &[]);
    let other = client(OTHER_TARGET, 30 * DAY, &[]);
    p.upload(TARGET, &key_package(&target, false)).await;
    p.upload(OTHER_TARGET, &key_package(&other, false)).await;

    assert_eq!(
        decode(
            &p.key_packages
                .serve_key_material(&hub_domain(), TARGET, &request(&ask()))
                .await
                .unwrap()
        )
        .user_status,
        KeyMaterialUserCode::Success
    );
    let other_body = request(&Ask {
        target_user: OTHER_TARGET,
        room_id: OTHER_ROOM,
        ..ask()
    });
    let error = p
        .key_packages
        .serve_key_material(&hub_domain(), OTHER_TARGET, &other_body)
        .await
        .unwrap_err();
    assert!(
        matches!(error, KeyMaterialError::RateLimited { retry_after_s } if retry_after_s == 60),
        "{error:?}"
    );
    assert_eq!(
        p.key_packages
            .list_key_packages(&local(OTHER_TARGET))
            .await
            .unwrap()
            .len(),
        1,
        "the refused request claimed nothing"
    );

    let other_provider_body = request(&Ask {
        target_user: OTHER_TARGET,
        room_id: OTHER_HUB_ROOM,
        ..ask()
    });
    assert_eq!(
        decode(
            &p.key_packages
                .serve_key_material(&domain("c.example"), OTHER_TARGET, &other_provider_body,)
                .await
                .unwrap()
        )
        .user_status,
        KeyMaterialUserCode::Success,
        "a second provider has its own per-From bucket"
    );
    assert_eq!(p.claims().await.len(), 2);
}

/// Bead mimid-7yn7.10: the HTTP answer is 429 with Retry-After, as
/// PeerClient expects, and the limited request claims nothing.
#[tokio::test]
async fn an_inbound_key_material_429_carries_retry_after() {
    let p = Provider::open_limited(InboundKeyMaterialLimits {
        per_target: Some(RateLimit {
            burst: 1,
            refill_ms: 60_000,
        }),
        per_from: None,
    })
    .await;
    p.upload(TARGET, &key_package(&client(TARGET, 30 * DAY, &[]), false))
        .await;
    let clock = Arc::new(FixedClock(now_ms()));
    let hub = Hub::open(p.store.clone(), domain("b.example"), clock.clone())
        .await
        .unwrap();
    let follower = Follower::new(domain("b.example"), p.store.clone(), clock)
        .with_key_packages(Arc::clone(&p.key_packages));
    let base = BaseUrl::try_from("https://mimi.b.example".to_owned()).unwrap();
    let app = router(directory(&base), Arc::new(hub), Arc::new(follower));
    let body = request(&ask());
    let post = || {
        Request::post("/v1/keyMaterial/mimi%3A%2F%2Fb.example%2Fu%2Fbob")
            .header(header::FROM, "mimi@a.example")
            .body(Body::from(body.clone()))
            .unwrap()
    };

    let response = app.clone().oneshot(post()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = app.oneshot(post()).await.unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .expect("a 429 carries Retry-After")
            .to_str()
            .unwrap(),
        "60"
    );
    assert_eq!(
        p.claims().await.len(),
        1,
        "the refused request claimed nothing"
    );
}

/// With reuse on (mls-extensions-11 §6.4), the last-resort KeyPackage is
/// served after the one-time ones and in every later response, never
/// consumed.
#[tokio::test]
async fn with_reuse_last_resort_is_served_again_and_never_consumed() {
    let p = Provider::open_with_reuse(true).await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let last_resort = key_package(&phone, true);
    let one_time = key_package(&phone, false);
    // Uploaded first, the last-resort KeyPackage must still wait its turn.
    p.upload(TARGET, &last_resort).await;
    p.upload(TARGET, &one_time).await;

    assert_eq!(
        served(&decode(&p.serve(&request(&ask())).await)),
        [one_time]
    );
    for _ in 0..3 {
        let response = decode(&p.serve(&request(&ask())).await);
        assert_eq!(response.user_status, KeyMaterialUserCode::Success);
        assert_eq!(served(&response), std::slice::from_ref(&last_resort));
    }
    assert_eq!(p.listed().await, BTreeSet::from([reference(&last_resort)]));
    assert_eq!(p.claims().await.len(), 4);
}

/// By default (protocol-07 §5.2; bead mimid-gunw): a client that
/// published only a last-resort KeyPackage gets it handed out once; it
/// stays stored, and every later request finds the client
/// keyMaterialExhausted.
#[tokio::test]
async fn by_default_a_lone_last_resort_key_package_is_handed_out_once() {
    let p = Provider::open().await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let last_resort = key_package(&phone, true);
    p.upload(TARGET, &last_resort).await;
    let first = decode(&p.serve(&request(&ask())).await);
    assert_eq!(first.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&first), std::slice::from_ref(&last_resort));
    for _ in 0..2 {
        let response = decode(&p.serve(&request(&ask())).await);
        assert_eq!(
            response.user_status,
            KeyMaterialUserCode::NoCompatibleMaterial
        );
        assert!(matches!(
            response.clients[..],
            [ClientKeyMaterial::KeyMaterialExhausted { .. }]
        ));
    }
    assert_eq!(p.listed().await, BTreeSet::from([reference(&last_resort)]));
    assert_eq!(p.claims().await.len(), 1);
}

/// With reuse on (mls-extensions-11 §6.4; docs/design/binary-live-stream.md
/// §9.4 rule 4; clean-room finding C7, scenario s6): a client
/// that published only a last-resort KeyPackage gets it handed out in
/// every response, and it stays stored.
#[tokio::test]
async fn with_reuse_a_lone_last_resort_key_package_is_handed_out_and_kept() {
    let p = Provider::open_with_reuse(true).await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let last_resort = key_package(&phone, true);
    p.upload(TARGET, &last_resort).await;
    for _ in 0..3 {
        let response = decode(&p.serve(&request(&ask())).await);
        assert_eq!(response.user_status, KeyMaterialUserCode::Success);
        assert_eq!(served(&response), std::slice::from_ref(&last_resort));
    }
    assert_eq!(p.listed().await, BTreeSet::from([reference(&last_resort)]));
}

/// docs/design/binary-live-stream.md §9.4 rule 5 (clean-room finding
/// C7): when every client is exhausted, which
/// happens only when none has a last-resort KeyPackage, userStatus is
/// noCompatibleMaterial and each client is listed as
/// keyMaterialExhausted; with one client served it is partialSuccess.
#[tokio::test]
async fn when_every_client_is_exhausted_each_is_listed_as_such() {
    let p = Provider::open().await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let laptop = client(TARGET, 30 * DAY, &[]);
    p.upload(TARGET, &key_package(&phone, false)).await;
    p.upload(TARGET, &key_package(&laptop, false)).await;
    p.upload(TARGET, &key_package(&laptop, false)).await;

    let first = decode(&p.serve(&request(&ask())).await);
    assert_eq!(first.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&first).len(), 2);

    let second = decode(&p.serve(&request(&ask())).await);
    assert_eq!(second.user_status, KeyMaterialUserCode::PartialSuccess);
    assert_eq!(served(&second).len(), 1);

    let third = decode(&p.serve(&request(&ask())).await);
    assert_eq!(third.user_status, KeyMaterialUserCode::NoCompatibleMaterial);
    assert_eq!(third.clients.len(), 2);
    assert!(
        third
            .clients
            .iter()
            .all(|c| matches!(c, ClientKeyMaterial::KeyMaterialExhausted { .. })),
        "{:?}",
        third.clients
    );
}

#[tokio::test]
async fn expired_key_packages_are_never_served() {
    let p = Provider::open().await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let one_time = key_package(&phone, false);
    let last_resort = key_package(&phone, true);
    p.upload(TARGET, &one_time).await;
    p.upload(TARGET, &last_resort).await;

    // 31 days on, both lifetimes (30 days from a minute ago) have ended.
    let later = p.at(now_ms() + 31 * DAY * 1_000);
    let response = later
        .serve_key_material(&hub_domain(), TARGET, &request(&ask()))
        .await
        .unwrap();
    let response = decode(&response);
    assert_eq!(
        response.user_status,
        KeyMaterialUserCode::NoCompatibleMaterial
    );
    assert!(matches!(
        response.clients[..],
        [ClientKeyMaterial::KeyMaterialExhausted { .. }]
    ));
    assert_eq!(p.listed().await.len(), 2, "expiry does not consume");
    assert!(p.claims().await.is_empty());
}

#[tokio::test]
async fn unsuitable_key_packages_are_nothing_compatible_and_kept() {
    let p = Provider::open().await;
    let plain = key_package(&client(TARGET, 30 * DAY, &[]), false);
    p.upload(TARGET, &plain).await;
    let requiring = Ask {
        required_capabilities: REQUIRE_PRIVATE_EXTENSION,
        ..ask()
    };

    let response = decode(&p.serve(&request(&requiring)).await);
    assert_eq!(
        response.user_status,
        KeyMaterialUserCode::NoCompatibleMaterial
    );
    assert!(matches!(
        response.clients[..],
        [ClientKeyMaterial::NothingCompatible {
            client_capabilities: None,
            ..
        }]
    ));
    assert_eq!(p.listed().await, BTreeSet::from([reference(&plain)]));

    let capable = key_package(&client(TARGET, 30 * DAY, &[PRIVATE_EXTENSION]), false);
    p.upload(TARGET, &capable).await;
    let response = decode(&p.serve(&request(&requiring)).await);
    assert_eq!(response.user_status, KeyMaterialUserCode::PartialSuccess);
    assert_eq!(served(&response), [capable]);
    assert_eq!(p.listed().await, BTreeSet::from([reference(&plain)]));
}

/// A request's required components (decision mimid-1wgh.355) are checked
/// against each KeyPackage's LeafNode `app_components`, as a group checks
/// a joining leaf (mls-extensions-11 §5): GREASE ids and the implied
/// app_components and safe_aad are not looked for.
#[tokio::test]
async fn key_packages_lacking_a_required_component_are_nothing_compatible_and_kept() {
    let p = Provider::open().await;
    let plain = key_package(&client(TARGET, 30 * DAY, &[]), false);
    p.upload(TARGET, &plain).await;
    let serve = |required: &'static [u16]| {
        let key_packages = Arc::clone(&p.key_packages);
        async move {
            decode(
                &key_packages
                    .serve_key_material_requiring(&hub_domain(), TARGET, &request(&ask()), required)
                    .await
                    .unwrap(),
            )
        }
    };

    let response = serve(&[0xf021]).await;
    assert_eq!(
        response.user_status,
        KeyMaterialUserCode::NoCompatibleMaterial
    );
    assert!(matches!(
        response.clients[..],
        [ClientKeyMaterial::NothingCompatible {
            client_capabilities: None,
            ..
        }]
    ));
    assert_eq!(p.listed().await, BTreeSet::from([reference(&plain)]));
    assert!(p.claims().await.is_empty());

    let listing = key_package_listing(&client(TARGET, 30 * DAY, &[]), &[0x0003, 0xf021]);
    p.upload(TARGET, &listing).await;
    let response = serve(&[0x0003, 0xf021]).await;
    assert_eq!(response.user_status, KeyMaterialUserCode::PartialSuccess);
    assert_eq!(served(&response), [listing]);
    assert_eq!(p.listed().await, BTreeSet::from([reference(&plain)]));

    // Only GREASE (mls-extensions-11 §5.2) and the implied ids: nothing
    // to look for, so the plain KeyPackage qualifies.
    let response = serve(&[0x0001, 0x0002, 0x0a0a, 0x7a7a]).await;
    assert_eq!(response.user_status, KeyMaterialUserCode::PartialSuccess);
    assert_eq!(served(&response), [plain]);
}

#[tokio::test]
async fn uploads_that_fail_a_check_are_refused() {
    let p = Provider::open().await;
    let user = local(TARGET);
    let upload = |bytes: Vec<u8>| {
        let key_packages = Arc::clone(&p.key_packages);
        let user = user.clone();
        async move { key_packages.upload_key_package(&user, &bytes).await }
    };

    let alices = key_package(&client(REQUESTER, 30 * DAY, &[]), false);
    assert!(matches!(
        upload(alices).await,
        Err(UploadError::IdentityMismatch)
    ));

    let mut tampered = key_package(&client(TARGET, 30 * DAY, &[]), false);
    // RFC 9420 §10: the KeyPackage ends with `opaque signature<V>`.
    *tampered.last_mut().unwrap() ^= 0x01;
    assert!(matches!(
        upload(tampered).await,
        Err(UploadError::Invalid(KeyPackageError::InvalidSignature))
    ));

    let too_long = key_package(
        &client(TARGET, MAX_KEY_PACKAGE_LIFETIME_SECONDS + 1, &[]),
        false,
    );
    assert!(matches!(
        upload(too_long).await,
        Err(UploadError::Invalid(KeyPackageError::LifetimeTooLong))
    ));
    let longest = key_package(
        &client(TARGET, MAX_KEY_PACKAGE_LIFETIME_SECONDS, &[]),
        false,
    );
    upload(longest).await.unwrap();

    let phone = client(TARGET, 30 * DAY, &[]);
    upload(key_package(&phone, true)).await.unwrap();
    assert!(matches!(
        upload(key_package(&phone, true)).await,
        Err(UploadError::SecondLastResort)
    ));
    // Another client may have its own last-resort KeyPackage.
    upload(key_package(&client(TARGET, 30 * DAY, &[]), true))
        .await
        .unwrap();

    let once = key_package(&phone, false);
    upload(once.clone()).await.unwrap();
    assert!(matches!(
        upload(once.clone()).await,
        Err(UploadError::Duplicate)
    ));
    assert!(matches!(
        upload([once.clone(), vec![0x00]].concat()).await,
        Err(UploadError::Undecodable(_))
    ));

    // A served one-time KeyPackage cannot be uploaded again to be served
    // twice.
    let fresh = Provider::open().await;
    fresh.upload(TARGET, &once).await;
    assert_eq!(
        served(&decode(&fresh.serve(&request(&ask())).await)),
        std::slice::from_ref(&once)
    );
    assert!(matches!(
        fresh.key_packages.upload_key_package(&user, &once).await,
        Err(UploadError::Duplicate)
    ));
}

#[tokio::test]
async fn follower_serves_through_its_key_packages() {
    let p = Provider::open().await;
    let kp = key_package(&client(TARGET, 30 * DAY, &[]), false);
    p.upload(TARGET, &kp).await;
    let follower = Follower::new(
        domain("b.example"),
        p.store.clone(),
        Arc::new(FixedClock(now_ms())),
    )
    .with_key_packages(Arc::clone(&p.key_packages));

    let response = follower
        .key_material(TARGET, &hub_domain(), &request(&ask()))
        .await
        .unwrap();
    assert_eq!(served(&decode(&response)), [kp]);

    let mut body = request(&ask());
    body.push(0x00);
    assert!(matches!(
        follower.key_material(TARGET, &hub_domain(), &body).await,
        Err(FollowerError::InvalidRequest(_))
    ));
}

/// A user at the hub's own provider (a.example).
const ZOE: &str = "mimi://a.example/u/zoe";
/// A listed user whose role holds `canAddParticipant`.
const ADDER: &[u8] = BOB;
/// A user not in the participant list.
const STRANGER: &str = "mimi://b.example/u/mallory";

fn role(role_index: u32, role_name: &str, role_capabilities: Vec<Capability>) -> Role {
    Role {
        role_index,
        role_name: role_name.to_owned(),
        role_description: String::new(),
        role_capabilities,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: vec![],
    }
}

/// alice creates [`ROOM_ID`] listing alice and bob with `canAddParticipant`,
/// adds bob, and hosts it on `hub`.
async fn create_room(hub: &Hub) {
    let key = *hub.signature_public_key();
    let alice =
        mimi_mls::Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let bob =
        mimi_mls::Identity::generate(BOB, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let roles = RoleData {
        roles: vec![
            role(1, "banned", vec![]),
            role(2, "adder", vec![Capability::CAN_ADD_PARTICIPANT]),
        ],
    };
    let participants = ParticipantListData {
        participants: [ALICE, ADDER]
            .iter()
            .map(|user| UserRolePair {
                user: user.to_vec(),
                role_index: 2,
            })
            .collect(),
    };
    let components = [
        (APP_COMPONENTS, ROOM_APP_COMPONENTS.to_vec()),
        // The hub requires frank_aad as a Safe AAD component (bead
        // mimid-1wgh.6.74).
        (SAFE_AAD, FRANK_AAD_ONLY.to_vec()),
        (FRANKING_AGENT, franking_agent(&key, HUB_IDENTITY)),
        (
            PARTICIPANT_LIST,
            participants.tls_serialize_detached().unwrap(),
        ),
        (ROLES_LIST, roles.tls_serialize_detached().unwrap()),
        (BASE_ROOM_POLICY, common::base_room_policy()),
    ];
    let senders = [ExternalSender {
        signature_key: key.to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let mut member =
        Member::create(&alice, b"group-local-key-material", &senders, &components).unwrap();
    let key_package = bob.key_package(KeyPackageKind::OneTime).unwrap();
    let bundle = member
        .commit(&alice, &[&key_package], &[], &[], no_components)
        .unwrap();
    member.merge_pending_commit(&alice).unwrap();
    hub.create_room(
        ROOM_ID,
        ALICE,
        &bundle.group_info,
        &member.ratchet_tree().unwrap(),
    )
    .await
    .unwrap();
}

/// A user of the hub's provider listed in a contact room but with no
/// account: contact must not make key material available.
const GHOST: &str = "mimi://a.example/u/ghost";

/// The roles of a contact room: ADDER may add and remove participants.
fn contact_roles() -> Vec<u8> {
    let mut adder = role(
        2,
        "adder",
        vec![
            Capability::CAN_ADD_PARTICIPANT,
            Capability::CAN_REMOVE_PARTICIPANT,
            Capability::CAN_SEND_MESSAGE,
        ],
    );
    adder.authorized_role_changes = vec![
        mimi_room_policy::SingleSourceRoleChangeTargets {
            from_role_index: 0,
            target_role_indexes: vec![2],
        },
        mimi_room_policy::SingleSourceRoleChangeTargets {
            from_role_index: 2,
            target_role_indexes: vec![0],
        },
    ];
    RoleData {
        roles: vec![role(1, "banned", vec![]), adder],
    }
    .tls_serialize_detached()
    .unwrap()
}

/// A hosted room whose participant list is `participants`, with the
/// members [`update::member_group`] makes.
async fn host_room_with(
    hub: &Hub,
    room_id: &str,
    group_id: &[u8],
    participants: &[&[u8]],
) -> update::MemberRoom {
    let participants = update::members_list(participants);
    let (room, group_info, tree) = update::member_group_with(
        hub,
        group_id,
        &participants,
        contact_roles(),
        common::base_room_policy(),
    );
    hub.create_room(room_id, ALICE, &group_info, &tree)
        .await
        .unwrap();
    room
}

/// A hub of a.example whose local KeyPackages optionally has the
/// production contact oracle, and a room listing ZOE, GHOST and the
/// requester ADDER (BOB). ZOE has an explicit account and no consent
/// records, so contact is the only thing that can allow a fetch.
struct ContactFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    hub: Arc<Hub>,
    own: Arc<KeyPackages>,
    room: update::MemberRoom,
}

async fn contact_fixture(oracle: bool) -> ContactFixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = common::open_hub(&path).await;
    let own = Arc::new(KeyPackages::new(
        store.clone(),
        common::domain(),
        Arc::new(FixedClock(now_ms())),
    ));
    let hub = Arc::new(hub.with_local_key_material(Arc::clone(&own) as _));
    if oracle {
        own.set_contact_oracle(&hub);
    }
    let room = host_room_with(
        &hub,
        ROOM_ID,
        b"contact-room",
        &[ALICE, ADDER, ZOE.as_bytes(), GHOST.as_bytes()],
    )
    .await;
    store
        .create_account(&common::domain(), ZOE, now_ms())
        .await
        .unwrap();
    ContactFixture {
        _dir: dir,
        path,
        store,
        hub,
        own,
        room,
    }
}

impl ContactFixture {
    fn request_for(&self, room_id: &str) -> Vec<u8> {
        let adder = std::str::from_utf8(ADDER).unwrap();
        request(&Ask {
            requesting_user: adder,
            credential_identity: adder,
            target_user: ZOE,
            room_id,
            required_capabilities: NO_REQUIREMENTS,
        })
    }

    async fn upload_target_key_package(&self) -> Vec<u8> {
        let zoe = LocalUser::authenticated(&common::domain(), ZOE).unwrap();
        let key_package = key_package_listing(&client(ZOE, 30 * DAY, &[]), &ROOM_REQUIRES);
        self.own
            .upload_key_package(&zoe, &key_package)
            .await
            .unwrap();
        key_package
    }

    async fn via_hub(&self, request: &[u8]) -> Vec<u8> {
        self.hub
            .key_material(ZOE, &domain("b.example"), request)
            .await
            .unwrap()
    }
}

/// Contact is the current participant list of the request's own room:
/// it allows that room without writing a consent record, and a hosted
/// room that does not list the target does not inherit it.
#[tokio::test]
async fn hosted_room_contact_allows_the_request_room_only() {
    let f = contact_fixture(true).await;
    let other = host_room_with(&f.hub, OTHER_ROOM, b"other-room", &[ALICE, ADDER]).await;
    assert_ne!(other.alice_group.group_id(), f.room.alice_group.group_id());
    let key_package = f.upload_target_key_package().await;

    // The same provider hosts this room and ADDER may add in it, but ZOE
    // is not in its participant list: contact does not follow her.
    assert_eq!(f.via_hub(&f.request_for(OTHER_ROOM)).await, no_consent(ZOE));
    assert!(claims_in(&f.path).await.is_empty());

    let response = decode(&f.via_hub(&f.request_for(ROOM_ID)).await);
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response), [key_package]);
    assert_eq!(f.store.consent_records(ZOE).await.unwrap(), Vec::new());
    assert_eq!(f.store.consent_state(ZOE).await.unwrap(), 0);
}

/// A room this provider does not host is never a contact source, even if
/// the requester names it.
#[tokio::test]
async fn a_followed_room_is_not_a_contact() {
    let f = contact_fixture(true).await;
    let followed = "mimi://c.example/r/followed";
    let adder = std::str::from_utf8(ADDER).unwrap();
    let request = request(&Ask {
        requesting_user: adder,
        credential_identity: adder,
        target_user: ZOE,
        room_id: followed,
        required_capabilities: NO_REQUIREMENTS,
    });
    f.upload_target_key_package().await;
    let response = f
        .own
        .serve_key_material(&domain("c.example"), ZOE, &request)
        .await
        .unwrap();
    assert_eq!(response, no_consent(ZOE));
    assert!(claims_in(&f.path).await.is_empty());
}

/// Removing the target from the room's participant list ends contact for
/// the next request, without any stored consent record.
#[tokio::test]
async fn leaving_the_room_ends_contact() {
    let mut f = contact_fixture(true).await;
    let first = f.upload_target_key_package().await;
    let response = decode(&f.via_hub(&f.request_for(ROOM_ID)).await);
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response), [first]);

    let removal = ParticipantListUpdate {
        changed_role_participants: vec![],
        removed_indices: vec![2],
        added_participants: vec![],
    };
    let app_update = AppDataUpdate::Update {
        component_id: PARTICIPANT_LIST,
        update: removal.tls_serialize_detached().unwrap(),
    };
    let apply = |component_id: u16,
                 _current: Option<&[u8]>,
                 op: ComponentOp<'_>|
     -> Result<Option<Vec<u8>>, mimi_mls::ErrorSource> {
        match (component_id, op) {
            (PARTICIPANT_LIST, ComponentOp::Update(_)) => Ok(Some(
                update::members_list(&[ALICE, ADDER, GHOST.as_bytes()])
                    .tls_serialize_detached()
                    .unwrap(),
            )),
            _ => Err("unexpected AppDataUpdate".into()),
        }
    };
    let bundle = f
        .room
        .alice_group
        .commit(&f.room.alice, &[], &[], &[app_update], apply)
        .unwrap();
    f.room
        .alice_group
        .merge_pending_commit(&f.room.alice)
        .unwrap();
    let update_request = update::commit_request(
        &bundle.commit,
        bundle.welcome.as_deref(),
        &bundle.group_info,
        &f.room.alice_group.ratchet_tree().unwrap(),
    );
    let response = f
        .hub
        .update(ROOM_ID, &common::domain(), &update_request)
        .await
        .unwrap();
    let update_result = update::response(&response);
    assert!(
        matches!(update_result.0, UpdateResult::Success { .. }),
        "{update_result:?}"
    );

    f.upload_target_key_package().await;
    assert_eq!(f.via_hub(&f.request_for(ROOM_ID)).await, no_consent(ZOE));
    assert_eq!(f.store.consent_records(ZOE).await.unwrap(), Vec::new());
}

/// The claim re-reads the account's mode. A request whose early
/// snapshot saw implicit must still get its contact check, so changing
/// to explicit in the claim window is answered by contact, not by the
/// stale early answer (decision mimid-1wgh.369).
#[tokio::test]
async fn contact_is_checked_when_implicit_becomes_explicit_before_the_claim() {
    let f = contact_fixture(true).await;
    assert!(
        f.store
            .set_consent_mode(ZOE, ConsentMode::Implicit)
            .await
            .unwrap()
    );
    let key_package = f.upload_target_key_package().await;
    let store = f.store.clone();
    f.own.set_before_claim_hook(move || {
        let store = store.clone();
        async move {
            assert!(
                store
                    .set_consent_mode(ZOE, ConsentMode::Explicit)
                    .await
                    .unwrap()
            );
        }
    });
    let response = decode(&f.via_hub(&f.request_for(ROOM_ID)).await);
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response), [key_package]);
    assert!(claims_in(&f.path).await.len() == 1);
}

/// The claim re-reads the decisions. A grant destroyed after the early
/// check leaves an explicit account with no decision, which is exactly
/// when contact must still be consulted.
#[tokio::test]
async fn contact_is_checked_when_an_explicit_grant_is_destroyed_before_the_claim() {
    let f = contact_fixture(true).await;
    let adder = std::str::from_utf8(ADDER).unwrap();
    let grant = f
        .store
        .create_consent_decision(adder, ZOE, Some(ROOM_ID), ConsentDecision::Grant, now_ms())
        .await
        .unwrap()
        .unwrap();
    let key_package = f.upload_target_key_package().await;
    let store = f.store.clone();
    let id = grant.id.clone();
    f.own.set_before_claim_hook(move || {
        let store = store.clone();
        let id = id.clone();
        async move {
            assert!(
                store
                    .destroy_consent_record(ZOE, &id, now_ms())
                    .await
                    .unwrap()
            );
        }
    });
    let response = decode(&f.via_hub(&f.request_for(ROOM_ID)).await);
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response), [key_package]);
}

/// Without an oracle the same mode change is refused: there is no
/// contact source, and the claim must not invent one.
#[tokio::test]
async fn a_mode_change_to_explicit_without_an_oracle_is_refused() {
    let f = contact_fixture(false).await;
    assert!(
        f.store
            .set_consent_mode(ZOE, ConsentMode::Implicit)
            .await
            .unwrap()
    );
    f.upload_target_key_package().await;
    let store = f.store.clone();
    f.own.set_before_claim_hook(move || {
        let store = store.clone();
        async move {
            assert!(
                store
                    .set_consent_mode(ZOE, ConsentMode::Explicit)
                    .await
                    .unwrap()
            );
        }
    });
    assert_eq!(f.via_hub(&f.request_for(ROOM_ID)).await, no_consent(ZOE));
    assert!(claims_in(&f.path).await.is_empty());
}

/// A stored revoke wins over contact.
#[tokio::test]
async fn a_revoke_beats_hosted_room_contact() {
    let f = contact_fixture(true).await;
    let adder = std::str::from_utf8(ADDER).unwrap();
    set_consent_decision(
        &f.store,
        &common::domain(),
        ZOE,
        adder,
        Some(ROOM_ID),
        ConsentDecision::Revoke,
        now_ms(),
    )
    .await;
    f.upload_target_key_package().await;
    assert_eq!(
        f.via_hub(&f.request_for(ROOM_ID)).await,
        no_consent_for_this_room(ZOE)
    );
    assert!(claims_in(&f.path).await.is_empty());
}

/// Without the oracle an explicit account has no contact source, so it
/// needs a stored grant. A missing account is never allowed, even though
/// the participant list names it.
#[tokio::test]
async fn explicit_accounts_need_an_oracle_or_a_grant_and_never_a_missing_account() {
    let f = contact_fixture(false).await;
    f.upload_target_key_package().await;
    assert_eq!(f.via_hub(&f.request_for(ROOM_ID)).await, no_consent(ZOE));
    assert!(claims_in(&f.path).await.is_empty());

    let adder = std::str::from_utf8(ADDER).unwrap();
    set_consent_decision(
        &f.store,
        &common::domain(),
        ZOE,
        adder,
        Some(ROOM_ID),
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    f.upload_target_key_package().await;
    let response = decode(&f.via_hub(&f.request_for(ROOM_ID)).await);
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);

    // GHOST is in the same participant list, so contact is true, but the
    // account is absent: the missing-account refusal wins.
    let ghost = LocalUser::authenticated(&common::domain(), GHOST).unwrap();
    let ghost_key_package = key_package_listing(&client(GHOST, 30 * DAY, &[]), &ROOM_REQUIRES);
    f.own
        .upload_key_package(&ghost, &ghost_key_package)
        .await
        .unwrap();
    let ghost_request = request(&Ask {
        requesting_user: adder,
        credential_identity: adder,
        target_user: GHOST,
        room_id: ROOM_ID,
        required_capabilities: NO_REQUIREMENTS,
    });
    assert_eq!(
        f.own
            .serve_key_material(&hub_domain(), GHOST, &ghost_request)
            .await
            .unwrap(),
        no_consent(GHOST)
    );
}

/// The hub asks its own provider for KeyPackages listing the components
/// its room requires (decision mimid-1wgh.355): a client without them is
/// `nothingCompatible` and keeps its KeyPackage; one with them is served.
#[tokio::test]
async fn hub_asks_its_own_provider_for_the_components_the_room_requires() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = common::open_hub(&path).await;
    let own = Arc::new(KeyPackages::new(
        store.clone(),
        common::domain(),
        Arc::new(FixedClock(now_ms())),
    ));
    let hub = hub.with_local_key_material(Arc::clone(&own) as _);
    create_room(&hub).await;
    let zoe = LocalUser::authenticated(&common::domain(), ZOE).unwrap();
    // All but the last component the room requires.
    let lacking = key_package_listing(&client(ZOE, 30 * DAY, &[]), &ROOM_REQUIRES[..8]);
    own.upload_key_package(&zoe, &lacking).await.unwrap();
    let adder = std::str::from_utf8(ADDER).unwrap();
    set_consent_decision(
        &store,
        &common::domain(),
        ZOE,
        adder,
        None,
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    let body = || {
        request(&Ask {
            requesting_user: adder,
            credential_identity: adder,
            target_user: ZOE,
            room_id: ROOM_ID,
            required_capabilities: NO_REQUIREMENTS,
        })
    };

    let response = decode(
        &hub.key_material(ZOE, &domain("b.example"), &body())
            .await
            .unwrap(),
    );
    assert_eq!(
        response.user_status,
        KeyMaterialUserCode::NoCompatibleMaterial
    );
    assert!(matches!(
        response.clients[..],
        [ClientKeyMaterial::NothingCompatible { .. }]
    ));
    assert_eq!(own.list_key_packages(&zoe).await.unwrap().len(), 1);
    assert!(claims_in(&path).await.is_empty());

    // A second client whose KeyPackage lists them all, and a component
    // the request itself names, which a GREASE id and the implied
    // app_components do not change.
    let listing = key_package_listing(
        &client(ZOE, 30 * DAY, &[]),
        &[ROOM_REQUIRES.as_slice(), &[0xf021]].concat(),
    );
    own.upload_key_package(&zoe, &listing).await.unwrap();
    let response = decode(
        &hub.key_material_requiring(
            ZOE,
            &domain("b.example"),
            &body(),
            &[0x0001, 0x0a0a, 0xf021],
        )
        .await
        .unwrap(),
    );
    assert_eq!(response.user_status, KeyMaterialUserCode::PartialSuccess);
    assert_eq!(served(&response), std::slice::from_ref(&listing));
    assert_eq!(
        claims_in(&path).await,
        [(reference(&listing), adder.to_owned(), ROOM_ID.to_owned())]
    );

    // A component neither KeyPackage lists: nothing left that qualifies.
    let response = decode(
        &hub.key_material_requiring(ZOE, &domain("b.example"), &body(), &[0xf022])
            .await
            .unwrap(),
    );
    assert_eq!(
        response.user_status,
        KeyMaterialUserCode::NoCompatibleMaterial
    );
}

/// When the room's components and the request's come to more than
/// [`MAX_REQUIRED_COMPONENTS`], the hub asks for none (decision
/// mimid-1wgh.355): a KeyPackage listing none of them is served. At the
/// cap the union is asked for.
#[tokio::test]
async fn hub_asks_for_no_components_past_the_cap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = common::open_hub(&path).await;
    let own = Arc::new(KeyPackages::new(
        store.clone(),
        common::domain(),
        Arc::new(FixedClock(now_ms())),
    ));
    let hub = hub.with_local_key_material(Arc::clone(&own) as _);
    create_room(&hub).await;
    let zoe = LocalUser::authenticated(&common::domain(), ZOE).unwrap();
    let plain = key_package(&client(ZOE, 30 * DAY, &[]), false);
    own.upload_key_package(&zoe, &plain).await.unwrap();
    let adder = std::str::from_utf8(ADDER).unwrap();
    set_consent_decision(
        &store,
        &common::domain(),
        ZOE,
        adder,
        None,
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    let body = || {
        request(&Ask {
            requesting_user: adder,
            credential_identity: adder,
            target_user: ZOE,
            room_id: ROOM_ID,
            required_capabilities: NO_REQUIREMENTS,
        })
    };
    let room = ROOM_REQUIRES.len();
    let ids = |count: usize| (0x8000..).take(count).collect::<Vec<u16>>();

    // The room's nine and 55 more: 64, the cap, all asked for.
    let at_cap = ids(MAX_REQUIRED_COMPONENTS - room);
    let response = decode(
        &hub.key_material_requiring(ZOE, &domain("b.example"), &body(), &at_cap)
            .await
            .unwrap(),
    );
    assert_eq!(
        response.user_status,
        KeyMaterialUserCode::NoCompatibleMaterial
    );

    // One more: none asked for, so the plain KeyPackage is served.
    let past_cap = ids(MAX_REQUIRED_COMPONENTS - room + 1);
    let response = decode(
        &hub.key_material_requiring(ZOE, &domain("b.example"), &body(), &past_cap)
            .await
            .unwrap(),
    );
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response), [plain]);
}

#[tokio::test]
async fn hub_serves_its_own_users_in_process_after_its_policy_check() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = common::open_hub(&path).await;
    let own = Arc::new(KeyPackages::new(
        store.clone(),
        common::domain(),
        Arc::new(FixedClock(now_ms())),
    ));
    let hub = hub.with_local_key_material(Arc::clone(&own) as _);
    create_room(&hub).await;
    let zoe = LocalUser::authenticated(&common::domain(), ZOE).unwrap();
    let kp = key_package_listing(&client(ZOE, 30 * DAY, &[]), &ROOM_REQUIRES);
    own.upload_key_package(&zoe, &kp).await.unwrap();
    let adder = std::str::from_utf8(ADDER).unwrap();
    set_consent_decision(
        &store,
        &common::domain(),
        ZOE,
        adder,
        None,
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    let asking = |requester: &'static str| Ask {
        requesting_user: requester,
        credential_identity: requester,
        target_user: ZOE,
        room_id: ROOM_ID,
        required_capabilities: NO_REQUIREMENTS,
    };

    // Room policy refuses a requester who is not a participant; the local
    // KeyPackage is untouched.
    let refused = hub
        .key_material(ZOE, &domain("b.example"), &request(&asking(STRANGER)))
        .await
        .unwrap();
    assert_eq!(refused, no_consent(ZOE));
    assert_eq!(own.list_key_packages(&zoe).await.unwrap().len(), 1);

    let response = hub
        .key_material(ZOE, &domain("b.example"), &request(&asking(adder)))
        .await
        .unwrap();
    let response = decode(&response);
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response), std::slice::from_ref(&kp));
    assert!(own.list_key_packages(&zoe).await.unwrap().is_empty());
    assert_eq!(
        claims_in(&path).await,
        [(reference(&kp), adder.to_owned(), ROOM_ID.to_owned())]
    );
}

/// [`ZOE`] percent-encoded by hand (RFC 3986 §2.1; decision
/// mimid-1wgh.5.18).
const ZOE_ENCODED: &str = "mimi%3A%2F%2Fa.example%2Fu%2Fzoe";

#[tokio::test]
async fn remote_requester_gets_our_users_key_package_for_a_room_we_host_over_http() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = common::open_hub(&path).await;
    let own = Arc::new(KeyPackages::new(
        store.clone(),
        common::domain(),
        Arc::new(FixedClock(now_ms())),
    ));
    let hub = hub.with_local_key_material(Arc::clone(&own) as _);
    create_room(&hub).await;
    let kp = key_package_listing(&client(ZOE, 30 * DAY, &[]), &ROOM_REQUIRES);
    own.upload_key_package(
        &LocalUser::authenticated(&common::domain(), ZOE).unwrap(),
        &kp,
    )
    .await
    .unwrap();
    let adder = std::str::from_utf8(ADDER).unwrap();
    set_consent_decision(
        &store,
        &common::domain(),
        ZOE,
        adder,
        None,
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    let body = request(&Ask {
        requesting_user: adder,
        credential_identity: adder,
        target_user: ZOE,
        room_id: ROOM_ID,
        required_capabilities: NO_REQUIREMENTS,
    });

    // Decision mimid-1wgh.7.27: our user in a room we host, so the hub's
    // policy check runs and the hub serves the KeyPackage in-process.
    let base = BaseUrl::try_from("https://mimi.a.example".to_owned()).unwrap();
    let follower = Follower::new(common::domain(), store, Arc::new(FixedClock(now_ms())));
    let response = router(directory(&base), Arc::new(hub), Arc::new(follower))
        .oneshot(
            Request::post(format!("/v1/keyMaterial/{ZOE_ENCODED}"))
                .header(header::FROM, "mimi@b.example")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let decoded = decode(&bytes);
    assert_eq!(decoded.user_status, KeyMaterialUserCode::Success);
    assert_eq!(decoded.user_uri.as_str(), ZOE);
    assert_eq!(served(&decoded), std::slice::from_ref(&kp));
    assert_eq!(
        claims_in(&path).await,
        [(reference(&kp), adder.to_owned(), ROOM_ID.to_owned())]
    );
}

/// The request [`ask`] under the #190 profile, its extensions holding
/// one required components entry whose data is `data` as given (decision
/// mimid-1wgh.355): the length of `components<V>`, then the IDs.
fn requiring(data: &[u8]) -> Vec<u8> {
    let entry = AppDataDictionary::new(&[(REQUIRED_COMPONENTS, data)]).unwrap();
    KeyMaterialRequest::tls_deserialize_exact(request(&ask()).as_slice())
        .unwrap()
        .encode(WireProfile::Extensions190, &entry)
        .unwrap()
}

/// `components<V>` of `ids`, encoded by hand (RFC 9420 §2.1.2 length).
fn components(ids: &[u16]) -> Vec<u8> {
    let list: Vec<u8> = ids.iter().flat_map(|id| id.to_be_bytes()).collect();
    let len = u16::try_from(list.len()).unwrap();
    let prefix = if len < 64 {
        vec![u8::try_from(len).unwrap()]
    } else {
        (len | 0x4000).to_be_bytes().to_vec()
    };
    [prefix, list].concat()
}

/// Posts `body` to `/v1/keyMaterial/{TARGET}` of `p`'s provider
/// (b.example) as the room's hub, a.example, which speaks the #190
/// profile to it, and decodes the answer in that profile.
async fn post_from_extensions190_hub(p: &Provider, body: Vec<u8>) -> KeyMaterialResponse {
    let clock = Arc::new(FixedClock(now_ms()));
    let hub = Hub::open(p.store.clone(), domain("b.example"), clock.clone())
        .await
        .unwrap()
        .with_wire_profiles(BTreeMap::from([(hub_domain(), WireProfile::Extensions190)]));
    let follower = Follower::new(domain("b.example"), p.store.clone(), clock)
        .with_key_packages(Arc::clone(&p.key_packages));
    let base = BaseUrl::try_from("https://mimi.b.example".to_owned()).unwrap();
    let response = router(directory(&base), Arc::new(hub), Arc::new(follower))
        .oneshot(
            Request::post("/v1/keyMaterial/mimi%3A%2F%2Fb.example%2Fu%2Fbob")
                .header(header::FROM, "mimi@a.example")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let (response, extensions) =
        KeyMaterialResponse::decode(WireProfile::Extensions190, &bytes).unwrap();
    assert!(extensions.iter().all(|client| client.is_empty()));
    response
}

/// The target provider reads the required components entry from a #190
/// hub's request and checks each KeyPackage against it (decision
/// mimid-1wgh.355); a malformed entry is ignored, and the request served
/// as protocol-07 would.
#[tokio::test]
async fn a_target_provider_honours_a_hubs_required_components_over_http() {
    let p = Provider::open().await;
    let plain = key_package(&client(TARGET, 30 * DAY, &[]), false);
    p.upload(TARGET, &plain).await;

    let response = post_from_extensions190_hub(&p, requiring(&components(&[0xf021]))).await;
    assert_eq!(
        response.user_status,
        KeyMaterialUserCode::NoCompatibleMaterial
    );
    assert!(matches!(
        response.clients[..],
        [ClientKeyMaterial::NothingCompatible { .. }]
    ));
    assert!(p.claims().await.is_empty());

    // Out of order: malformed, so ignored.
    let response = post_from_extensions190_hub(&p, requiring(&components(&[0xf021, 0x0003]))).await;
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response), [plain]);
}

/// At [`MAX_REQUIRED_COMPONENTS`] the entry is honoured; one past it, it
/// is ignored (decision mimid-1wgh.355).
#[tokio::test]
async fn required_components_at_and_past_the_cap() {
    let p = Provider::open().await;
    let plain = key_package(&client(TARGET, 30 * DAY, &[]), false);
    p.upload(TARGET, &plain).await;
    let ids = |count: u16| (0x8000..0x8000 + count).collect::<Vec<u16>>();
    let cap = u16::try_from(MAX_REQUIRED_COMPONENTS).unwrap();

    let response = post_from_extensions190_hub(&p, requiring(&components(&ids(cap)))).await;
    assert_eq!(
        response.user_status,
        KeyMaterialUserCode::NoCompatibleMaterial
    );
    assert!(p.claims().await.is_empty());

    let response = post_from_extensions190_hub(&p, requiring(&components(&ids(cap + 1)))).await;
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert_eq!(served(&response), [plain]);
}

/// Stores `key_package` for `user` without the upload checks, as a row
/// written before decision mimid-1wgh.6.76 could be: uploads now refuse a
/// URI that is not `mimi://<domain>/u/<id>`.
async fn store_unchecked(store: &Store, user: &str, key_package: &[u8]) {
    let inserted = store
        .insert_key_package(&NewKeyPackage {
            client_id: &format!("{user}/client"),
            user_uri: user,
            signature_key: b"signature key",
            reference: &reference(key_package),
            bytes: key_package,
            last_resort: false,
            not_after: now_seconds() + 30 * DAY,
        })
        .await
        .unwrap();
    assert_eq!(inserted, KeyPackageInsert::Inserted);
}

#[tokio::test]
async fn local_uris_that_are_not_user_uris_get_no_consent() {
    // protocol-07 §2.1; decision mimid-1wgh.6.76: only mimi://<domain>/u/<id>
    // names a user, so the provider URI and a room URI are no target user.
    // §5.2 noConsent is the catch-all refusal (decision mimid-1wgh.7.9).
    let p = Provider::open().await;
    for uri in ["mimi://b.example", "mimi://b.example/r/bob"] {
        let kp = key_package(&client(uri, 30 * DAY, &[]), false);
        store_unchecked(&p.store, uri, &kp).await;
        let body = request(&Ask {
            target_user: uri,
            ..ask()
        });
        let response = p
            .key_packages
            .serve_key_material(&hub_domain(), uri, &body)
            .await
            .unwrap();
        assert_eq!(response, no_consent(uri), "{uri}");
    }
    assert!(p.claims().await.is_empty());
}

#[tokio::test]
async fn local_uris_that_are_not_user_uris_get_no_consent_on_either_route() {
    // http.rs routes a keyMaterial request by the target's domain (decision
    // mimid-1wgh.7.27): a room we host goes to the hub, which serves in
    // process, any other room to the follower. Both reach
    // KeyPackages::serve_key_material, which refuses a non-user URI
    // (decision mimid-1wgh.6.76).
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = common::open_hub(&path).await;
    let own = Arc::new(KeyPackages::new(
        store.clone(),
        common::domain(),
        Arc::new(FixedClock(now_ms())),
    ));
    let hub = hub.with_local_key_material(Arc::clone(&own) as _);
    create_room(&hub).await;
    let follower = Follower::new(
        common::domain(),
        store.clone(),
        Arc::new(FixedClock(now_ms())),
    )
    .with_key_packages(Arc::clone(&own));
    let base = BaseUrl::try_from("https://mimi.a.example".to_owned()).unwrap();
    let app = router(directory(&base), Arc::new(hub), Arc::new(follower));
    let adder = std::str::from_utf8(ADDER).unwrap();
    // Each URI with its percent-encoding (RFC 3986 §2.1; decision
    // mimid-1wgh.5.18), done by hand.
    let targets = [
        ("mimi://a.example", "mimi%3A%2F%2Fa.example"),
        (
            "mimi://a.example/r/hall",
            "mimi%3A%2F%2Fa.example%2Fr%2Fhall",
        ),
    ];
    // (roomId, From): a room we host goes to the hub; a room hosted by
    // c.example, asked by its hub, goes to the follower.
    let routes = [
        (ROOM_ID, "mimi@b.example"),
        ("mimi://c.example/r/elsewhere", "mimi@c.example"),
    ];
    for (target, encoded) in targets {
        let kp = key_package(&client(target, 30 * DAY, &[]), false);
        store_unchecked(&store, target, &kp).await;
        for (room_id, from) in routes {
            let body = request(&Ask {
                requesting_user: adder,
                credential_identity: adder,
                target_user: target,
                room_id,
                required_capabilities: NO_REQUIREMENTS,
            });
            let response = app
                .clone()
                .oneshot(
                    Request::post(format!("/v1/keyMaterial/{encoded}"))
                        .header(header::FROM, from)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{target} {room_id}");
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert_eq!(bytes, no_consent(target), "{target} {room_id}");
        }
    }
    assert!(claims_in(&path).await.is_empty());
}

/// Posts `body` to `/v1/keyMaterial/{TARGET}` of `p`'s provider
/// (b.example) as the room's hub, a.example, speaking `profile` to it,
/// and returns the answer's bytes.
async fn post_from_hub_speaking(p: &Provider, profile: WireProfile, body: Vec<u8>) -> Vec<u8> {
    let clock = Arc::new(FixedClock(now_ms()));
    let hub = Hub::open(p.store.clone(), domain("b.example"), clock.clone())
        .await
        .unwrap()
        .with_wire_profiles(BTreeMap::from([(hub_domain(), profile)]));
    let follower = Follower::new(domain("b.example"), p.store.clone(), clock)
        .with_key_packages(Arc::clone(&p.key_packages));
    let base = BaseUrl::try_from("https://mimi.b.example".to_owned()).unwrap();
    let response = router(directory(&base), Arc::new(hub), Arc::new(follower))
        .oneshot(
            Request::post("/v1/keyMaterial/mimi%3A%2F%2Fb.example%2Fu%2Fbob")
                .header(header::FROM, "mimi@a.example")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

/// A #190 hub is told when to ask again for an exhausted client: a
/// retry hint of 60 s on each (decision mimid-1wgh.356), hand-encoded
/// here; a draft07 hub gets the protocol-07 bytes, and a client that is
/// served carries none.
#[tokio::test]
async fn an_exhausted_client_carries_a_retry_hint_to_a_190_hub_only() {
    let p = Provider::open().await;
    let phone = client(TARGET, 30 * DAY, &[]);
    let laptop = client(TARGET, 30 * DAY, &[]);
    p.upload(TARGET, &key_package(&phone, false)).await;
    p.upload(TARGET, &key_package(&laptop, false)).await;
    p.upload(TARGET, &key_package(&laptop, false)).await;
    let ext = |body: Vec<u8>| {
        KeyMaterialRequest::tls_deserialize_exact(body.as_slice())
            .unwrap()
            .encode(WireProfile::Extensions190, &AppDataDictionary::default())
            .unwrap()
    };
    // The 7 bytes of the dictionary: component_data<V> length 7,
    // component_id 0xf026, data<V> length 4, retry_after = 60.
    let hint = [0x07, 0xf0, 0x26, 0x04, 0x00, 0x00, 0x00, 0x3c];

    // Both served: success, no hints, each client's dictionary empty.
    let first = post_from_hub_speaking(&p, WireProfile::Extensions190, ext(request(&ask()))).await;
    let (response, extensions) =
        KeyMaterialResponse::decode(WireProfile::Extensions190, &first).unwrap();
    assert_eq!(response.user_status, KeyMaterialUserCode::Success);
    assert!(extensions.iter().all(|client| client.is_empty()));

    // The phone exhausted: partialSuccess, the hint on the phone only.
    let second = post_from_hub_speaking(&p, WireProfile::Extensions190, ext(request(&ask()))).await;
    let (response, extensions) =
        KeyMaterialResponse::decode(WireProfile::Extensions190, &second).unwrap();
    assert_eq!(response.user_status, KeyMaterialUserCode::PartialSuccess);
    for (client, received) in response.clients.iter().zip(&extensions) {
        let exhausted = matches!(client, ClientKeyMaterial::KeyMaterialExhausted { .. });
        let ids: Vec<u16> = received.dictionary().entries().map(|(id, _)| id).collect();
        assert_eq!(ids, if exhausted { vec![0xf026] } else { vec![] });
    }

    // Both exhausted: each client is its protocol-07 bytes with the hint
    // after clientUri.
    let third = post_from_hub_speaking(&p, WireProfile::Extensions190, ext(request(&ask()))).await;
    let (response, _) = KeyMaterialResponse::decode(WireProfile::Extensions190, &third).unwrap();
    assert_eq!(
        response.user_status,
        KeyMaterialUserCode::NoCompatibleMaterial
    );
    let clients: Vec<u8> = response
        .clients
        .iter()
        .flat_map(|client| {
            assert!(matches!(
                client,
                ClientKeyMaterial::KeyMaterialExhausted { .. }
            ));
            [
                vec![0x01], // clientStatus keyMaterialExhausted
                vector(client.client_uri().as_str().as_bytes()),
                hint.to_vec(),
            ]
            .concat()
        })
        .collect();
    let expected = [
        &[0x01, 0x03][..], // protocol mls10, userStatus noCompatibleMaterial
        &opaque(TARGET.as_bytes()),
        &vector(&clients),
    ]
    .concat();
    assert_eq!(third, expected);

    // A draft07 hub: protocol-07, byte for byte, no hint.
    let plain = post_from_hub_speaking(&p, WireProfile::Draft07, request(&ask())).await;
    assert_eq!(
        plain,
        response.encode(WireProfile::Draft07, &[]).unwrap(),
        "protocol-07 bytes"
    );
    assert_eq!(decode(&plain), response);
}

/// `opaque<V>` holding `bytes` (RFC 9420 §2.1.2), for fewer than 2^14
/// bytes: a one- or two-byte length.
fn vector(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).unwrap();
    let prefix = if len < 0x40 {
        vec![u8::try_from(len).unwrap()]
    } else {
        (len | 0x4000).to_be_bytes().to_vec()
    };
    [prefix, bytes.to_vec()].concat()
}
