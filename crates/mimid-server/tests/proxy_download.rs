//! protocol-07 §5.10.2 proxyDownload (bead mimid-1wgh.8): the hub fetches
//! an asset at a peer's asset host for a peer, and refuses everything that
//! would make it an open proxy.
//!
//! Oracle: an HTTPS asset server at assets.b.example (fixtures/tls
//! `assets.pem`, issued by the fixture CA) serving known bytes; the
//! directory and status codes §5.10.2 and mimid's mapping give
//! (crate::http proxy_download).

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use common::*;
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::http::router;
use mimid_server::peer::PeerClient;
use mimid_server::stream::blobs::MAX_FETCH_ASSET_LEN;
use mimid_server::tls::{self, TlsConfig};
use tower::ServiceExt;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");
const ASSET: &[u8] = b"\x89PNG not really, but bytes";
/// Larger than a `FetchAsset` answer may be, and far below
/// `MAX_ASSET_LEN`, which proxyDownload keeps.
const LARGE_ASSET_LEN: usize = MAX_FETCH_ASSET_LEN + 1;

fn b_example() -> Domain {
    Domain::try_from("b.example".to_owned()).unwrap()
}

/// An HTTPS asset server for assets.b.example on loopback: `/a/1` is the
/// asset, `/missing` answers 404, and `/redirect` answers 302 to
/// `/redirect-target`, whose request count is returned. `/a/1` and
/// `/missing` are the only direct asset paths the tests use.
async fn asset_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let config = tls::server_config(&TlsConfig {
        cert: format!("{FIXTURES}/assets.pem").into(),
        key: format!("{FIXTURES}/assets.key").into(),
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target_hits = Arc::new(AtomicUsize::new(0));
    let location = format!("https://assets.b.example:{}/redirect-target", addr.port());
    let app = Router::new()
        .route(
            "/a/1",
            get(|| async { ([(header::CONTENT_TYPE, "image/png")], ASSET) }),
        )
        .route("/missing", get(|| async { StatusCode::NOT_FOUND }))
        .route("/large", get(|| async { vec![0x5a_u8; LARGE_ASSET_LEN] }))
        .route(
            "/redirect",
            get(move || {
                let location = location.clone();
                async move { (StatusCode::FOUND, [(header::LOCATION, location)]) }
            }),
        )
        .route(
            "/redirect-target",
            get({
                let target_hits = Arc::clone(&target_hits);
                move || {
                    let target_hits = Arc::clone(&target_hits);
                    async move {
                        target_hits.fetch_add(1, Ordering::SeqCst);
                        "the redirect target"
                    }
                }
            }),
        );
    tokio::spawn(tls::serve(listener, config, app, std::future::pending()));
    (addr, target_hits)
}

/// The router of a.example's hub with b.example as its peer, fetching with
/// the shipped asset client ([`mimid_server::hub::assets::client_builder`])
/// that trusts the fixture CA and finds assets.b.example at `addr`.
async fn hub_router(addr: SocketAddr) -> (Router, tempfile::TempDir) {
    let ca = std::fs::read(format!("{FIXTURES}/ca.pem")).unwrap();
    let roots = [reqwest::Certificate::from_pem(&ca).unwrap()];
    let client = mimid_server::hub::assets::client_builder(&roots)
        .resolve("assets.b.example", addr)
        .build()
        .unwrap();
    hub_router_with(client).await
}

/// The router of a.example's hub with b.example as its peer, fetching
/// with `client`.
async fn hub_router_with(client: reqwest::Client) -> (Router, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let peers = PeerClient::new(
        &domain(),
        BTreeMap::from([(
            b_example(),
            BaseUrl::try_from("https://mimi.b.example".to_owned()).unwrap(),
        )]),
    )
    .unwrap();
    let hub = hub.with_peers(peers).with_asset_client(client);
    let base = BaseUrl::try_from("https://mimi.a.example".to_owned()).unwrap();
    let follower = Follower::new(domain(), store, Arc::new(FixedClock(0)));
    (
        router(directory(&base), Arc::new(hub), Arc::new(follower)),
        dir,
    )
}

/// `GET /v1/proxyDownload/{downloadUrl}` from `from`, the URL
/// percent-encoded as the level-1 template expands it.
async fn get_asset(app: &Router, from: &str, url: &str) -> (StatusCode, Option<String>, Vec<u8>) {
    let encoded: String = url
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/proxyDownload/{encoded}"))
                .header(header::FROM, from)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|v| v.to_str().unwrap().to_owned());
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, content_type, body.to_vec())
}

#[tokio::test]
async fn a_peer_gets_a_peer_hosted_asset_through_the_hub() {
    let (addr, _) = asset_server().await;
    let (app, _dir) = hub_router(addr).await;
    let url = format!("https://assets.b.example:{}/a/1", addr.port());
    let (status, content_type, body) = get_asset(&app, "mimi@b.example", &url).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("image/png"));
    assert_eq!(body, ASSET);
}

/// proxyDownload keeps `MAX_ASSET_LEN` (64 MiB), not the smaller limit
/// one `FetchAsset` answer has to fit in a live-stream frame (bead
/// mimid-hehk.305).
#[tokio::test]
async fn proxy_download_still_accepts_more_than_a_stream_frame_of_data() {
    assert_eq!(mimid_server::hub::assets::MAX_ASSET_LEN, 64 * 1024 * 1024);
    let (addr, _) = asset_server().await;
    let (app, _dir) = hub_router(addr).await;
    let url = format!("https://assets.b.example:{}/large", addr.port());
    let (status, _, body) = get_asset(&app, "mimi@b.example", &url).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), LARGE_ASSET_LEN);
}

/// The asset client the binary builds trusts `[peer_tls] roots` (bead
/// mimid-9ebz): a peer's asset host whose certificate the fixture CA
/// issued is fetched with that CA as a root, and refused at the TLS
/// layer without it (the fixture CA is in no system store).
#[tokio::test]
async fn the_asset_client_trusts_the_peer_roots() {
    let (addr, _) = asset_server().await;
    let url = format!("https://assets.b.example:{}/a/1", addr.port());
    let tls: mimid_server::tls::PeerTlsConfig =
        toml::from_str(&format!("roots = [\"{FIXTURES}/ca.pem\"]")).unwrap();
    let roots = mimid_server::peer::read_roots(&tls).unwrap();
    assert_eq!(roots.len(), 1);
    for (roots, fetched) in [(&[][..], false), (&roots[..], true)] {
        let client = mimid_server::hub::assets::client_builder(roots)
            .resolve("assets.b.example", addr)
            .build()
            .unwrap();
        let (app, _dir) = hub_router_with(client).await;
        let (status, _, body) = get_asset(&app, "mimi@b.example", &url).await;
        if fetched {
            assert_eq!((status, body.as_slice()), (StatusCode::OK, ASSET));
        } else {
            assert_ne!(status, StatusCode::OK);
        }
    }
}

/// The hub's asset fetch follows no redirect: the peer's 302 is an asset
/// provider failure, and the second endpoint is never asked.
#[tokio::test]
async fn an_asset_redirect_is_refused_with_bad_gateway() {
    let (addr, target_hits) = asset_server().await;
    let (app, _dir) = hub_router(addr).await;
    let url = format!("https://assets.b.example:{}/redirect", addr.port());
    let (status, _, _) = get_asset(&app, "mimi@b.example", &url).await;
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    assert_eq!(status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn the_hub_is_not_an_open_proxy() {
    let (addr, _) = asset_server().await;
    let (app, _dir) = hub_router(addr).await;
    let port = addr.port();
    for (from, url, want) in [
        // Not a peer.
        (
            "mimi@c.example",
            format!("https://assets.b.example:{port}/a/1"),
            StatusCode::FORBIDDEN,
        ),
        // Not https, an IP literal, not a peer's host.
        (
            "mimi@b.example",
            format!("http://assets.b.example:{port}/a/1"),
            StatusCode::FORBIDDEN,
        ),
        (
            "mimi@b.example",
            format!("https://127.0.0.1:{port}/a/1"),
            StatusCode::FORBIDDEN,
        ),
        (
            "mimi@b.example",
            "https://c.example/a/1".to_owned(),
            StatusCode::FORBIDDEN,
        ),
        // A peer's host whose asset is missing: the asset provider failed.
        (
            "mimi@b.example",
            format!("https://assets.b.example:{port}/missing"),
            StatusCode::BAD_GATEWAY,
        ),
    ] {
        let (status, _, _) = get_asset(&app, from, &url).await;
        assert_eq!(status, want, "{from} {url}");
    }
}

#[tokio::test]
async fn the_directory_lists_proxy_download() {
    let base = BaseUrl::try_from("https://mimi.a.example".to_owned()).unwrap();
    let directory = directory(&base);
    assert_eq!(
        directory.proxy_download.unwrap().to_string(),
        "https://mimi.a.example/v1/proxyDownload/{downloadUrl}"
    );
}
