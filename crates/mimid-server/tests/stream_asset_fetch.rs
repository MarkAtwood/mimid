//! The live stream's `FetchAsset` (bead mimid-1wgh.14;
//! docs/design/binary-live-stream.md §12.2): a user's fetch of an
//! attachment from any provider.
//! The attachments are uploaded with `Upload` and served at the
//! unauthenticated `/assets/{blobId}`.
//!
//! - Two providers on loopback: the asset is uploaded at a.example, which
//!   hosts the room; bob at b.example, a member of the room, fetches it
//!   through his own provider, which asks a.example's hub with a signed
//!   protocol-07 §5.10.2 proxyDownload. a.example enforces provider
//!   authentication with b.example's key.
//! - One provider that is the room's hub, fetching a peer-hosted asset
//!   from an HTTPS asset server (fixtures/tls `assets.pem`) itself.
//! - This server's own asset URL, served from its store for a room the
//!   user is in, and refused for any other room (the draft: "The server
//!   MUST refuse a `roomId` that no Chat of the account has").
//!
//! Oracles: the bytes fetched equal the bytes uploaded or served, octet
//! for octet; refusals carry the code that the status of the hub's
//! proxyDownload route (`crate::http`) maps to (`stream::blobs`: 403
//! `forbidden`, 404 `notFound`, 502 `serverUnavailable`), with that
//! route's problem type, or the check that failed, as `detail`.

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/live.rs"]
mod live;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::http::header;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::FixedClock;
use mimid_live::{AckResult, ErrorMessage, code};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::http::router;
use mimid_server::httpsig::SigningKey;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::provider_auth::{self, ProviderAuth, ProviderAuthConfig, RequestSigner};
use mimid_server::store::{BearerToken, Store};
use mimid_server::stream::blobs::MAX_FETCH_ASSET_LEN;
use mimid_server::stream::{self, StreamOptions};

use live::{Live, Op};
use mimid_server::tls::{self, TlsConfig};
use tempfile::TempDir;

const ROOM: &str = "mimi://a.example/r/one";
const OTHER_ROOM: &str = "mimi://a.example/r/two";
const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://b.example/u/bob";
const CAROL: &str = "mimi://b.example/u/carol";
const NOW: u64 = 1_700_000_000_000;
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");
/// What the HTTPS asset server at assets.b.example serves at `/a/1`.
const PEER_ASSET: &[u8] = b"\x00\x01peer-hosted ciphertext\xff";

fn domain(name: &str) -> Domain {
    Domain::try_from(name.to_owned()).unwrap()
}

/// An opaque "ciphertext": every octet value.
fn ciphertext() -> Vec<u8> {
    (0..=255u8).collect()
}

/// b.example's request-signing key, seed 0x0b * 32, selector "b1".
fn b_signer() -> Arc<RequestSigner> {
    Arc::new(RequestSigner::new(
        SigningKey::from_seed(&[0x0b; 32]),
        "b1".to_owned(),
    ))
}

/// A provider on a loopback port: its store, base URL and one user.
struct Provider {
    _dir: TempDir,
    store: Store,
    base: String,
    token: BearerToken,
}

/// Binds a loopback listener and returns it with its `http://` base URL.
async fn bind() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    (listener, base)
}

/// Starts the provider `own` on `listener` at `base`, as `main.rs` wires
/// it: the protocol routes (behind provider authentication with
/// `auth`, if given) and the live stream, with `peers` as its peer map,
/// `signer` signing its peer requests, and `user` as an account. The
/// hub fetches assets with `asset_client`, if given.
async fn start(
    own: &str,
    (listener, base): (tokio::net::TcpListener, String),
    peers: BTreeMap<Domain, BaseUrl>,
    signer: Option<Arc<RequestSigner>>,
    auth: Option<&str>,
    user: &str,
    asset_client: Option<reqwest::Client>,
) -> Provider {
    let dir = tempfile::tempdir().unwrap();
    let own = domain(own);
    let store = Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &own)
        .await
        .unwrap();
    let base_url = BaseUrl::try_from(base.clone()).unwrap();
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(NOW));
    let peer_client = || {
        let client = PeerClient::new(&own, peers.clone()).unwrap();
        match &signer {
            Some(signer) => client.with_signer(Arc::clone(signer)),
            None => client,
        }
    };
    let mut hub = Hub::open(store.clone(), own.clone(), Arc::clone(&clock))
        .await
        .unwrap()
        .with_peers(peer_client())
        .with_base_url(base_url.clone());
    if let Some(client) = asset_client {
        hub = hub.with_asset_client(client);
    }
    let hub = Arc::new(hub);
    let follower =
        Arc::new(Follower::new(own.clone(), store.clone(), clock).with_peers(peer_client()));
    let mut protocol = router(
        directory(&base_url),
        Arc::clone(&hub),
        Arc::clone(&follower),
    );
    if let Some(auth) = auth {
        let config: ProviderAuthConfig = toml::from_str(auth).unwrap();
        // Signatures carry real time, so the check uses the system clock.
        let check = Arc::new(ProviderAuth::new(&config, &base_url, Arc::new(SystemClock)));
        protocol = protocol.layer(axum::middleware::from_fn_with_state(
            check,
            provider_auth::check,
        ));
    }
    let stream = stream::router(
        &base_url,
        store.clone(),
        hub,
        follower,
        StreamOptions::default(),
    )
    .unwrap();
    let app = protocol.merge(stream);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let account_id = store.create_account(&own, user, 1).await.unwrap();
    let token = store.issue_token(&account_id, 2).await.unwrap();
    Provider {
        _dir: dir,
        store,
        base,
        token,
    }
}

/// The `FetchAsset` of `url` for `room` by the holder of `token` at
/// `provider`.
#[allow(clippy::result_large_err, reason = "a test reads each Error at once")]
async fn fetch(
    provider: &Provider,
    token: &BearerToken,
    room: &str,
    url: &str,
) -> Result<Vec<u8>, ErrorMessage> {
    let mut live = Live::open(&provider.base, &token.expose_secret()).await;
    let op = Op::FetchAsset {
        room: room.to_owned(),
        url: url.to_owned(),
    };
    live.call(op).await.map(|result| match result {
        AckResult::FetchAsset { data } => data,
        other => panic!("{other:?}"),
    })
}

/// Uploads `bytes` as `provider`'s user: the blob id and its URL, which
/// is the asset server's.
async fn upload(provider: &Provider, bytes: Vec<u8>) -> (String, String) {
    let mut live = Live::open(&provider.base, &provider.token.expose_secret()).await;
    let size = bytes.len() as u64;
    match live
        .ok(Op::Upload {
            data: bytes,
            media_type: Some("application/octet-stream".to_owned()),
        })
        .await
    {
        AckResult::Upload {
            blob_id,
            url,
            size: stored,
        } => {
            assert_eq!(stored, size);
            assert_eq!(url, format!("{}/assets/{blob_id}", provider.base));
            (blob_id, url)
        }
        other => panic!("{other:?}"),
    }
}

/// Asserts a refusal of `code` whose detail is `detail`.
fn assert_refused(fetched: Result<Vec<u8>, ErrorMessage>, want: &str, detail: &str) {
    match fetched {
        Err(error) => {
            assert_eq!(error.code, want, "{error:?}");
            assert_eq!(error.detail.as_deref(), Some(detail), "{error:?}");
        }
        Ok(data) => panic!("fetched {} octets", data.len()),
    }
}

fn assert_octets(fetched: Result<Vec<u8>, ErrorMessage>, want: &[u8]) {
    assert_eq!(fetched.unwrap(), want);
}

/// a.example (the hub, enforcing provider authentication with b's key)
/// and b.example, signing with `b_signer` if `signed`.
async fn two_providers(signed: bool) -> (Provider, Provider) {
    let (a_listener, a_base) = bind().await;
    let (b_listener, b_base) = bind().await;
    let trusting_b = format!(
        "[peers.\"b.example\"]\nkeys = {{ \"b1\" = \"{}\" }}\n",
        STANDARD.encode(b_signer().public_key().to_bytes())
    );
    let a = start(
        "a.example",
        (a_listener, a_base),
        BTreeMap::from([(
            domain("b.example"),
            BaseUrl::try_from(b_base.clone()).unwrap(),
        )]),
        None,
        Some(&trusting_b),
        ALICE,
        None,
    )
    .await;
    let b = start(
        "b.example",
        (b_listener, b_base),
        BTreeMap::from([(
            domain("a.example"),
            BaseUrl::try_from(a.base.clone()).unwrap(),
        )]),
        signed.then(b_signer),
        None,
        BOB,
        None,
    )
    .await;
    // bob is a member of a.example's room, as b.example's follower
    // records it.
    b.store
        .add_follower_member(ROOM, &domain("a.example"), BOB, 0, NOW)
        .await
        .unwrap();
    (a, b)
}

/// a.example hosting the room, fetching assets of b.example from the
/// HTTPS asset server at `addr`, and b.example following it, signed as
/// [`two_providers`] does.
async fn two_providers_with_asset_server(addr: SocketAddr) -> (Provider, Provider) {
    let (a_listener, a_base) = bind().await;
    let (b_listener, b_base) = bind().await;
    let trusting_b = format!(
        "[peers.\"b.example\"]\nkeys = {{ \"b1\" = \"{}\" }}\n",
        STANDARD.encode(b_signer().public_key().to_bytes())
    );
    let ca = std::fs::read(format!("{FIXTURES}/ca.pem")).unwrap();
    let roots = [reqwest::Certificate::from_pem(&ca).unwrap()];
    let asset_client = mimid_server::hub::assets::client_builder(&roots)
        .resolve("assets.b.example", addr)
        .build()
        .unwrap();
    let a = start(
        "a.example",
        (a_listener, a_base),
        BTreeMap::from([(
            domain("b.example"),
            BaseUrl::try_from(b_base.clone()).unwrap(),
        )]),
        None,
        Some(&trusting_b),
        ALICE,
        Some(asset_client),
    )
    .await;
    let b = start(
        "b.example",
        (b_listener, b_base),
        BTreeMap::from([(
            domain("a.example"),
            BaseUrl::try_from(a.base.clone()).unwrap(),
        )]),
        Some(b_signer()),
        None,
        BOB,
        None,
    )
    .await;
    b.store
        .add_follower_member(ROOM, &domain("a.example"), BOB, 0, NOW)
        .await
        .unwrap();
    (a, b)
}

#[tokio::test]
async fn a_member_fetches_an_asset_through_the_peer_hub() {
    let (a, b) = two_providers(true).await;
    let (_, url) = upload(&a, ciphertext()).await;
    assert_octets(fetch(&b, &b.token, ROOM, &url).await, &ciphertext());

    // a.example's own asset URL naming no blob: its 404 passes through.
    let missing = format!("{}/assets/AAECAwQFBgcICQoLDA0ODw", a.base);
    assert_refused(
        fetch(&b, &b.token, ROOM, &missing).await,
        code::NOT_FOUND,
        "no-such-asset",
    );
    // Not a peer's asset host: the hub refuses, not an open proxy.
    assert_refused(
        fetch(&b, &b.token, ROOM, "https://c.example/x").await,
        code::FORBIDDEN,
        "asset-refused",
    );
    // A room b.example does not follow, and a user who is not a member:
    // nothing is asked of the hub.
    assert_refused(
        fetch(&b, &b.token, OTHER_ROOM, &url).await,
        code::NOT_FOUND,
        "not a member of a followed room",
    );
    let carol_id = b
        .store
        .create_account(&domain("b.example"), CAROL, 3)
        .await
        .unwrap();
    let carol_token = b.store.issue_token(&carol_id, 4).await.unwrap();
    assert_refused(
        fetch(&b, &carol_token, ROOM, &url).await,
        code::NOT_FOUND,
        "not a member of a followed room",
    );
}

#[tokio::test]
async fn the_peer_hub_refuses_an_unsigned_proxy_download() {
    // b.example does not sign, and a.example enforces: the proxyDownload
    // never reaches a.example's hub.
    let (a, b) = two_providers(false).await;
    let (_, url) = upload(&a, ciphertext()).await;
    let refused = fetch(&b, &b.token, ROOM, &url).await.unwrap_err();
    assert_eq!(refused.code, code::FORBIDDEN, "{refused:?}");
}

/// An HTTPS asset server for assets.b.example on loopback: `/a/1` is
/// `body`.
async fn asset_server(body: Vec<u8>) -> SocketAddr {
    let config = tls::server_config(&TlsConfig {
        cert: format!("{FIXTURES}/assets.pem").into(),
        key: format!("{FIXTURES}/assets.key").into(),
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/a/1",
        get(move || {
            let body = body.clone();
            async move { ([(header::CONTENT_TYPE, "application/octet-stream")], body) }
        }),
    );
    tokio::spawn(tls::serve(listener, config, app, std::future::pending()));
    addr
}

/// a.example hosting [`ROOM`] and fetching assets of b.example from the
/// HTTPS asset server at `addr`.
async fn hub_fetching_peer_assets(addr: SocketAddr) -> Provider {
    let ca = std::fs::read(format!("{FIXTURES}/ca.pem")).unwrap();
    let roots = [reqwest::Certificate::from_pem(&ca).unwrap()];
    let client = mimid_server::hub::assets::client_builder(&roots)
        .resolve("assets.b.example", addr)
        .build()
        .unwrap();
    let a = start(
        "a.example",
        bind().await,
        BTreeMap::from([(
            domain("b.example"),
            BaseUrl::try_from("https://mimi.b.example".to_owned()).unwrap(),
        )]),
        None,
        None,
        ALICE,
        Some(client),
    )
    .await;
    a.store
        .add_follower_member(ROOM, &domain("a.example"), ALICE, 0, NOW)
        .await
        .unwrap();
    a
}

#[tokio::test]
async fn the_hub_fetches_a_peer_hosted_asset_for_its_own_member() {
    let addr = asset_server(PEER_ASSET.to_vec()).await;
    let a = hub_fetching_peer_assets(addr).await;
    let url = format!("https://assets.b.example:{}/a/1", addr.port());
    // The octets, whatever type the asset server claimed.
    assert_octets(fetch(&a, &a.token, ROOM, &url).await, PEER_ASSET);
    // hub::assets::check_url's refusals.
    for url in [
        format!("http://assets.b.example:{}/a/1", addr.port()),
        format!("https://127.0.0.1:{}/a/1", addr.port()),
        "https://c.example/a/1".to_owned(),
    ] {
        assert_refused(
            fetch(&a, &a.token, ROOM, &url).await,
            code::FORBIDDEN,
            "asset-refused",
        );
    }
    // The asset provider answers 404: it failed.
    assert_refused(
        fetch(
            &a,
            &a.token,
            ROOM,
            &format!("https://assets.b.example:{}/missing", addr.port()),
        )
        .await,
        code::SERVER_UNAVAILABLE,
        "asset-provider-failed",
    );
}

#[tokio::test]
async fn a_fetch_asset_at_the_limit_fits_the_stream() {
    let body = vec![0x5a; MAX_FETCH_ASSET_LEN];
    let addr = asset_server(body.clone()).await;
    let a = hub_fetching_peer_assets(addr).await;
    let url = format!("https://assets.b.example:{}/a/1", addr.port());
    assert_octets(fetch(&a, &a.token, ROOM, &url).await, &body);
}

#[tokio::test]
async fn a_fetch_asset_past_the_limit_is_too_large_and_the_stream_stays_up() {
    let addr = asset_server(vec![0x5a; MAX_FETCH_ASSET_LEN + 1]).await;
    let a = hub_fetching_peer_assets(addr).await;
    let url = format!("https://assets.b.example:{}/a/1", addr.port());
    let mut live = Live::open(&a.base, &a.token.expose_secret()).await;
    match live
        .call(Op::FetchAsset {
            room: ROOM.to_owned(),
            url,
        })
        .await
    {
        Err(error) => assert_eq!(error.code, code::TOO_LARGE, "{error:?}"),
        Ok(answer) => panic!("answered {answer:?}"),
    }
    // The refusal is the answer; the connection is still usable.
    assert!(matches!(
        live.ok(Op::ListChats).await,
        AckResult::ListChats { .. }
    ));
}

#[tokio::test]
async fn a_peer_proxied_asset_at_the_limit_is_fetched() {
    let body = vec![0x5a; MAX_FETCH_ASSET_LEN];
    let addr = asset_server(body.clone()).await;
    let (_a, b) = two_providers_with_asset_server(addr).await;
    let url = format!("https://assets.b.example:{}/a/1", addr.port());
    assert_octets(fetch(&b, &b.token, ROOM, &url).await, &body);
}

#[tokio::test]
async fn a_peer_proxied_asset_past_the_limit_is_too_large_and_the_stream_stays_up() {
    let addr = asset_server(vec![0x5a; MAX_FETCH_ASSET_LEN + 1]).await;
    let (_a, b) = two_providers_with_asset_server(addr).await;
    let url = format!("https://assets.b.example:{}/a/1", addr.port());
    let mut live = Live::open(&b.base, &b.token.expose_secret()).await;
    match live
        .call(Op::FetchAsset {
            room: ROOM.to_owned(),
            url,
        })
        .await
    {
        Err(error) => assert_eq!(error.code, code::TOO_LARGE, "{error:?}"),
        Ok(answer) => panic!("answered {answer:?}"),
    }
    assert!(matches!(
        live.ok(Op::ListChats).await,
        AckResult::ListChats { .. }
    ));
}

#[tokio::test]
async fn an_own_asset_url_is_served_from_the_store_only_for_the_users_room() {
    let a = start(
        "a.example",
        bind().await,
        BTreeMap::new(),
        None,
        None,
        ALICE,
        None,
    )
    .await;
    a.store
        .add_follower_member(ROOM, &domain("a.example"), ALICE, 0, NOW)
        .await
        .unwrap();
    let (_, url) = upload(&a, ciphertext()).await;
    assert_octets(fetch(&a, &a.token, ROOM, &url).await, &ciphertext());
    // The asset server serves it to anyone, as octets, unsniffed.
    let served = reqwest::get(&url).await.unwrap();
    assert_eq!(served.status().as_u16(), 200);
    assert_eq!(
        served.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(
        served.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        served.bytes().await.unwrap().as_ref(),
        ciphertext().as_slice()
    );
    // A room alice is not in, even for this server's own asset.
    assert_refused(
        fetch(&a, &a.token, OTHER_ROOM, &url).await,
        code::NOT_FOUND,
        "not a member of a followed room",
    );
    assert_refused(
        fetch(
            &a,
            &a.token,
            ROOM,
            &format!("{}/assets/AAECAwQFBgcICQoLDA0ODw", a.base),
        )
        .await,
        code::NOT_FOUND,
        "no such asset",
    );
}
