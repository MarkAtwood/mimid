//! The observe-mode observation set (bead mimid-hehk.60): a first
//! unauthenticated provider is one INFO line, a repeat is DEBUG, and a
//! sender inventing `From` domains can grow neither the set nor the INFO
//! log past [`MAX_OBSERVED_PROVIDERS`].
//!
//! Offline: the middleware is called directly, with no listener.

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/logging.rs"]
mod logging;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use logging::JsonCapture;
use mimid_server::config::BaseUrl;
use mimid_server::httpsig::SigningKey;
use mimid_server::hub::SystemClock;
use mimid_server::provider_auth::{
    self, MAX_OBSERVED_PROVIDERS, ProviderAuth, ProviderAuthConfig, RequestSigner,
};
use tower::ServiceExt;

const BASE: &str = "http://b.example";
const PATH: &str = "/v1/identifierQuery/a.example";
const BODY: &[u8] = b"an identifierQuery body";

/// A server whose default mode is observe, unless `auth` says otherwise.
fn app(auth: &str) -> axum::Router {
    let base = BaseUrl::try_from(BASE.to_owned()).unwrap();
    let config: ProviderAuthConfig = toml::from_str(auth).unwrap();
    let check = Arc::new(ProviderAuth::new(&config, &base, Arc::new(SystemClock)));
    axum::Router::new()
        .route(PATH, post(|| async { StatusCode::OK }))
        .layer(axum::middleware::from_fn_with_state(
            check,
            provider_auth::check,
        ))
}

/// One unauthenticated POST from `from`.
async fn send(app: &axum::Router, from: &str) -> StatusCode {
    let mut request = Request::post(PATH).body(Body::from(BODY)).unwrap();
    request.headers_mut().insert(
        header::FROM,
        HeaderValue::from_str(&format!("mimi@{from}")).unwrap(),
    );
    app.clone().oneshot(request).await.unwrap().status()
}

/// a.example's key, seed 0x0a * 32, selector "a1".
fn a_signer() -> RequestSigner {
    RequestSigner::new(SigningKey::from_seed(&[0x0a; 32]), "a1".to_owned())
}

/// Observe everything, and trust a.example's key.
fn trusting_a_in_observe_mode() -> String {
    format!(
        "dns_keys = false\ndane = false\nmode = \"observe\"\n\
         [peers.\"a.example\"]\nkeys = {{ \"a1\" = \"{}\" }}\n",
        STANDARD.encode(a_signer().public_key().to_bytes())
    )
}

/// One POST signed by a.example.
async fn send_signed(app: &axum::Router) -> StatusCode {
    let mut headers = HeaderMap::new();
    headers.insert(header::FROM, HeaderValue::from_static("mimi@a.example"));
    let uri: Uri = format!("{BASE}{PATH}").parse().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    a_signer()
        .sign(
            &Method::POST,
            &uri,
            &mut headers,
            BODY,
            i64::try_from(now).unwrap(),
        )
        .unwrap();
    let mut request = Request::post(PATH).body(Body::from(BODY)).unwrap();
    *request.headers_mut() = headers;
    app.clone().oneshot(request).await.unwrap().status()
}

/// The named INFO events of the observation set.
fn observed_events(capture: &JsonCapture) -> Vec<serde_json::Value> {
    capture
        .lines()
        .into_iter()
        .filter(|line| line["event"] == "provider_auth_observed")
        .collect()
}

/// The first failure of a provider in observe mode is one INFO line, and
/// every later one is DEBUG, so an operator sees the provider without a
/// line per request.
#[tokio::test]
async fn the_first_observation_is_info_and_repeats_stay_quiet() {
    let capture = JsonCapture::start();
    let app = app("dns_keys = false\ndane = false\nmode = \"observe\"\n");

    assert_eq!(send(&app, "a.example").await, StatusCode::OK);
    assert_eq!(send(&app, "a.example").await, StatusCode::OK);
    assert_eq!(send(&app, "a.example").await, StatusCode::OK);

    let events = observed_events(&capture);
    assert_eq!(events.len(), 1, "{events:#?}");
    assert_eq!(events[0]["level"], "INFO");
    assert_eq!(events[0]["fields"]["peer"], "a.example");
    assert_eq!(capture.above_debug(), events, "repeats stay below INFO");
}

/// A sender that invents a domain per request gets one INFO line per
/// distinct domain only until the set is full: then the set stays at
/// [`MAX_OBSERVED_PROVIDERS`] and the INFO log stops growing.
#[tokio::test]
async fn invented_domains_are_bounded_in_the_set_and_the_info_log() {
    let capture = JsonCapture::start();
    let app = app("dns_keys = false\ndane = false\nmode = \"observe\"\n");

    for i in 0..MAX_OBSERVED_PROVIDERS + 64 {
        assert_eq!(
            send(&app, &format!("d{i}.example")).await,
            StatusCode::OK,
            "{i}"
        );
    }

    let events = observed_events(&capture);
    assert_eq!(events.len(), MAX_OBSERVED_PROVIDERS);
    assert!(
        events.iter().all(|event| event["level"] == "INFO"),
        "every observation the set kept is one INFO line"
    );
    assert_eq!(
        capture.above_debug().len(),
        MAX_OBSERVED_PROVIDERS,
        "no other INFO line rides along"
    );
}

/// Filling the observation set does not touch authentication: a provider
/// that signs correctly is still authenticated and is not observed.
#[tokio::test]
async fn an_authenticated_provider_is_unaffected_by_the_cap() {
    let capture = JsonCapture::start();
    let app = app(&trusting_a_in_observe_mode());

    for i in 0..MAX_OBSERVED_PROVIDERS {
        assert_eq!(
            send(&app, &format!("d{i}.example")).await,
            StatusCode::OK,
            "{i}"
        );
    }
    assert_eq!(send_signed(&app).await, StatusCode::OK);

    let events = observed_events(&capture);
    assert_eq!(events.len(), MAX_OBSERVED_PROVIDERS);
    assert!(
        events
            .iter()
            .all(|event| event["fields"]["peer"] != "a.example"),
        "the authenticated provider is not observed"
    );
    let authenticated = capture
        .lines()
        .into_iter()
        .filter(|line| {
            line["spans"].as_array().is_some_and(|spans| {
                spans.iter().any(|span| {
                    span["name"] == "provider_auth" && span["fields"]["outcome"] == "authenticated"
                })
            })
        })
        .count();
    assert_eq!(authenticated, 1, "the signed request authenticated");
}
