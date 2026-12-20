//! `FetchKeyMaterial` (docs/design/binary-live-stream.md §9.5; bead
//! mimid-1wgh.12.5), over the live stream, for a room this server
//! hosts: a local target is served from the KeyPackage store, an
//! unreachable target provider is `serverUnavailable`, and requests that
//! do not fit the operation are `invalidArguments`.

#![allow(
    clippy::result_large_err,
    reason = "a refused request is the live stream's ErrorMessage, read at once"
)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/live.rs"]
mod live;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/relay.rs"]
mod relay;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::{ROOM_ID, domain, set_consent_decision};
use live::{Listener, Live, Op};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_protocol::{ClientKeyMaterial, KeyMaterialResponse, KeyMaterialUserCode, Protocol};
use mimid_live::{AckResult, ErrorMessage, code};

use mimid_server::config::{BaseUrl, Domain};
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::{LocalUser, Relay};
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::store::{BearerToken, ConsentDecision, Store};
use mimid_server::stream::{self, StreamOptions};

use key_packages::{
    Ask, DAY, NO_REQUIREMENTS, ROOM_REQUIRES, client, key_package_listing, request,
};

const ALICE: &str = "mimi://a.example/u/alice";
/// A local user with a published KeyPackage.
const ZED: &str = "mimi://a.example/u/zed";
/// A user of a provider this server cannot reach.
const CAROL: &str = "mimi://c.example/u/carol";

struct Fixture {
    _dir: tempfile::TempDir,
    base: String,
    token: BearerToken,
    zed_key_package: Vec<u8>,
}

async fn fixture() -> Fixture {
    fixture_with_peers(BTreeMap::new()).await
}

/// As [`fixture`], with `peers` as the configuration's peer map.
async fn fixture_with_peers(peers: BTreeMap<Domain, BaseUrl>) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &domain())
        .await
        .unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let peers = || PeerClient::new(&domain(), peers.clone()).unwrap();
    let key_packages = Arc::new(KeyPackages::new(
        store.clone(),
        domain(),
        Arc::clone(&clock),
    ));
    let follower = Arc::new(
        Follower::new(domain(), store.clone(), Arc::clone(&clock))
            .with_peers(peers())
            .with_key_packages(Arc::clone(&key_packages)),
    );
    let hub = Arc::new(
        Hub::open(store.clone(), domain(), Arc::clone(&clock))
            .await
            .unwrap()
            .with_peers(peers())
            .with_local_key_material(Arc::clone(&key_packages) as _),
    );
    follower
        .set_relay(Relay::new(Arc::clone(&hub), peers()))
        .unwrap();

    // alice's room, hosted here, and her bound Chat for it.
    let _room = update::member_room(&hub, ROOM_ID, b"key-material-group").await;
    let since = store.follower_next_seq().await.unwrap();
    assert!(
        store
            .add_follower_member(ROOM_ID, &domain(), ALICE, since, 1)
            .await
            .unwrap()
    );
    let account = store.create_account(&domain(), ALICE, 1).await.unwrap();
    let token = store.issue_token(&account, 2).await.unwrap();
    // Key material is explicit by default (decision mimid-1wgh.369):
    // zed consents to alice, the requester these tests use.
    set_consent_decision(
        &store,
        &domain(),
        ZED,
        ALICE,
        None,
        ConsentDecision::Grant,
        3,
    )
    .await;

    let zed_key_package = key_package_listing(&client(ZED, DAY, &[]), &ROOM_REQUIRES);
    key_packages
        .upload_key_package(
            &LocalUser::authenticated(&domain(), ZED).unwrap(),
            &zed_key_package,
        )
        .await
        .unwrap();

    let listener = Listener::bind().await;
    let app = stream::router(
        &BaseUrl::try_from(listener.base.clone()).unwrap(),
        store,
        hub,
        follower,
        StreamOptions::default(),
    )
    .unwrap();
    Fixture {
        _dir: dir,
        base: listener.serve(app),
        token,
        zed_key_package,
    }
}

fn ask<'a>(target_user: &'a str, room_id: &'a str) -> Ask<'a> {
    Ask {
        requesting_user: ALICE,
        credential_identity: ALICE,
        target_user,
        room_id,
        required_capabilities: NO_REQUIREMENTS,
    }
}

impl Fixture {
    /// `FetchKeyMaterial` of `request_bytes` for `room_id`: the
    /// KeyMaterialResponse as the provider answered it, or the `Error`.
    async fn fetch(&self, room_id: &str, request_bytes: &[u8]) -> Result<Vec<u8>, ErrorMessage> {
        let mut live = Live::open(&self.base, &self.token.expose_secret()).await;
        match live
            .call(Op::FetchKeyMaterial {
                room: room_id.to_owned(),
                request: request_bytes.to_vec(),
            })
            .await?
        {
            AckResult::FetchKeyMaterial { response } => Ok(response),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn a_local_target_is_served_from_the_key_package_store() {
    let f = fixture().await;
    let whole = f
        .fetch(ROOM_ID, &request(&ask(ZED, ROOM_ID)))
        .await
        .unwrap();
    // findings log F5: the whole KeyMaterialResponse, protocol included.
    let decoded = KeyMaterialResponse::tls_deserialize_exact(&whole[..]).unwrap();
    assert_eq!(decoded.protocol, Protocol::Mls10);
    assert_eq!(decoded.user_status, KeyMaterialUserCode::Success);
    assert_eq!(decoded.user_uri.as_str(), ZED);
    let [
        ClientKeyMaterial::Success {
            client_uri,
            key_package,
        },
    ] = &decoded.clients[..]
    else {
        panic!("{decoded:?}");
    };
    assert!(client_uri.as_str().starts_with("mimi://a.example/d/"));
    assert_eq!(
        key_package.tls_serialize_detached().unwrap(),
        f.zed_key_package
    );

    // The one-time KeyPackage was handed out: zed is now exhausted.
    let again = f
        .fetch(ROOM_ID, &request(&ask(ZED, ROOM_ID)))
        .await
        .unwrap();
    let again = KeyMaterialResponse::tls_deserialize_exact(&again[..]).unwrap();
    assert_eq!(again.user_status, KeyMaterialUserCode::NoCompatibleMaterial);
    assert!(
        matches!(
            &again.clients[..],
            [ClientKeyMaterial::KeyMaterialExhausted { .. }]
        ),
        "{again:?}"
    );
}

/// Bead mimid-7yn7.10.1: the hub serves a local target in process with
/// its own domain as `From`, so the inbound keyMaterial limit does not
/// charge the request; the live-stream per-account limit governs it.
#[tokio::test]
async fn a_local_target_is_not_charged_to_the_inbound_limit() {
    let f = fixture().await;
    let body = request(&ask(ZED, ROOM_ID));
    let fetch = || f.fetch(ROOM_ID, &body);
    let first = KeyMaterialResponse::tls_deserialize_exact(&fetch().await.unwrap()[..]).unwrap();
    assert_eq!(first.user_status, KeyMaterialUserCode::Success);
    // The one-time KeyPackage is gone; these are answered exhausted, not
    // refused by the inbound limit.
    for _ in 0..4 {
        let response =
            KeyMaterialResponse::tls_deserialize_exact(&fetch().await.unwrap()[..]).unwrap();
        assert_eq!(
            response.user_status,
            KeyMaterialUserCode::NoCompatibleMaterial
        );
    }
    // A sixth request is not over an inbound limit: the hub's in-process
    // call names its own domain as From (bead mimid-7yn7.10.1).
    let response = KeyMaterialResponse::tls_deserialize_exact(&fetch().await.unwrap()[..]).unwrap();
    assert_eq!(
        response.user_status,
        KeyMaterialUserCode::NoCompatibleMaterial
    );
}

#[tokio::test]
async fn an_unreachable_target_provider_is_server_unavailable() {
    let f = fixture().await;
    let error = f
        .fetch(ROOM_ID, &request(&ask(CAROL, ROOM_ID)))
        .await
        .unwrap_err();
    assert_eq!(error.code, code::SERVER_UNAVAILABLE, "{error:?}");
    // Clean-room finding C5: the description says the provider could not
    // be reached, without the transport error.
    assert_eq!(
        error.detail.as_deref(),
        Some("the provider asked could not be reached")
    );
}

/// Interop 2026-12-09 test 6 (bead mimid-1014): Haven answered its
/// limit's sixth keyMaterial with 429 and a problem body, no
/// Retry-After. The account must be told to wait, not that its request
/// was wrong.
#[tokio::test]
async fn a_target_provider_over_its_limit_is_rate_limited() {
    let provider = relay::MockHub::start(
        429,
        br#"{"type":"about:blank","title":"Too many keyMaterial requests for this target","status":429}"#
            .to_vec(),
    )
    .await;
    let peers = BTreeMap::from([(
        Domain::try_from("c.example".to_owned()).unwrap(),
        provider.base.clone(),
    )]);
    let f = fixture_with_peers(peers).await;
    let error = f
        .fetch(ROOM_ID, &request(&ask(CAROL, ROOM_ID)))
        .await
        .unwrap_err();
    assert_eq!(provider.received().len(), 1, "the provider was asked");
    assert_eq!(error.code, code::RATE_LIMITED, "{error:?}");
    assert_eq!(
        error.retry_after,
        Some(mimid_server::admission::DEFAULT_RETRY_AFTER_S),
        "no Retry-After: the default wait"
    );
}

#[tokio::test]
async fn requests_that_do_not_fit_the_operation_are_invalid_arguments() {
    let f = fixture().await;
    let other_room = "mimi://a.example/r/elsewhere";
    let not_alice = Ask {
        requesting_user: "mimi://a.example/u/mallory",
        credential_identity: "mimi://a.example/u/mallory",
        ..ask(ZED, ROOM_ID)
    };
    for (why, room_id, body, detail) in [
        (
            "not a KeyMaterialRequest",
            ROOM_ID,
            b"junk".to_vec(),
            "request is not a KeyMaterialRequest",
        ),
        (
            "requestingUser is not the account's user",
            ROOM_ID,
            request(&not_alice),
            "requestingUser is not this account's user",
        ),
        (
            "the request names another room",
            ROOM_ID,
            request(&ask(ZED, other_room)),
            "the request's roomId is not roomId",
        ),
        (
            "no Chat is bound to the room",
            other_room,
            request(&ask(ZED, other_room)),
            "no Chat of this account is bound to roomId",
        ),
    ] {
        let error = f.fetch(room_id, &body).await.unwrap_err();
        assert_eq!(error.code, code::INVALID_ARGUMENTS, "{why}: {error:?}");
        assert_eq!(error.detail.as_deref(), Some(detail), "{why}");
    }
}
