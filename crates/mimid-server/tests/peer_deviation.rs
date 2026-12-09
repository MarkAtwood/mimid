//! What a peer's refusals show of it (docs/design/peer-posture.md §6;
//! decision mimid-1wgh.371): a fake peer answering keyMaterial and
//! requestConsent as the test says, called through a real `PeerClient`
//! with a posture, whose table is read back.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{any, get};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::hub::SystemClock;
use mimid_server::peer::PeerClient;
use mimid_server::peer_posture::{FrankingConfig, PeerPosture};
use mimid_server::store::Store;

fn domain(name: &str) -> Domain {
    Domain::try_from(name.to_owned()).unwrap()
}

/// A peer answering every protocol request with `status`, the headers
/// `headers` and `body`.
async fn peer(
    status: StatusCode,
    headers: Vec<(&'static str, String)>,
    body: &'static str,
) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let directory = format!(
        "{{\"keyMaterial\": \"{base}/v1/keyMaterial/{{targetUser}}\", \
         \"requestConsent\": \"{base}/v1/requestConsent/{{targetDomain}}\"}}"
    );
    let app = Router::new()
        .route(
            "/.well-known/mimi-protocol-directory",
            get(move || async move { directory }),
        )
        .fallback(any(move || {
            let headers = headers.clone();
            async move {
                let mut response = (status, body).into_response();
                for (name, value) in headers {
                    response.headers_mut().insert(name, value.parse().unwrap());
                }
                response
            }
        }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

async fn peer_client(base: String) -> (tempfile::TempDir, Arc<PeerPosture>, PeerClient) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("mimid.sqlite"), &domain("a.example"))
        .await
        .unwrap();
    let posture = Arc::new(
        PeerPosture::open(
            store,
            domain("a.example"),
            Arc::new(SystemClock),
            &FrankingConfig::default(),
            &[],
            BTreeSet::from(["b.example".to_owned()]),
        )
        .await
        .unwrap(),
    );
    let client = PeerClient::new(
        &domain("a.example"),
        BTreeMap::from([(domain("b.example"), BaseUrl::try_from(base).unwrap())]),
    )
    .unwrap()
    .with_posture(Arc::clone(&posture));
    (dir, posture, client)
}

/// The kinds and classes of b.example's rows.
async fn rows(posture: &PeerPosture) -> Vec<(String, String)> {
    posture
        .view()
        .await
        .unwrap()
        .into_iter()
        .flat_map(|view| view.rows)
        .map(|row| (row.kind, row.class))
        .collect()
}

/// A keyMaterial `429` with no `Retry-After` is *surprising*; with one it
/// is nothing.
#[tokio::test]
async fn a_key_material_429_without_retry_after_is_observed() {
    let (_dir, posture, client) =
        peer_client(peer(StatusCode::TOO_MANY_REQUESTS, vec![], "").await).await;
    let b = domain("b.example");
    assert!(
        client
            .key_material(&b, "mimi://b.example/u/bob", b"request".to_vec(), &[])
            .await
            .is_err()
    );
    assert_eq!(
        rows(&posture).await,
        [(
            "rate_limited_without_retry_after".to_owned(),
            "surprising".to_owned()
        )]
    );

    let (_dir, posture, client) = peer_client(
        peer(
            StatusCode::TOO_MANY_REQUESTS,
            vec![(header::RETRY_AFTER.as_str(), "5".to_owned())],
            "",
        )
        .await,
    )
    .await;
    assert!(
        client
            .key_material(&b, "mimi://b.example/u/bob", b"request".to_vec(), &[])
            .await
            .is_err()
    );
    assert!(rows(&posture).await.is_empty());
}

/// A problem body whose `status` is not the response's is *wrong*
/// (RFC 9457 §3.1.2); one that agrees, or a body that is not a problem,
/// is nothing.
#[tokio::test]
async fn a_problem_status_that_is_not_the_response_status_is_observed() {
    let problem = vec![(
        header::CONTENT_TYPE.as_str(),
        "application/problem+json; charset=utf-8".to_owned(),
    )];
    let b = domain("b.example");
    for (status, body, expected) in [
        (StatusCode::BAD_REQUEST, r#"{"status":404}"#, true),
        (StatusCode::BAD_REQUEST, r#"{"status":400}"#, false),
        (StatusCode::BAD_REQUEST, r#"{"title":"no status"}"#, false),
        (StatusCode::BAD_REQUEST, "not json", false),
    ] {
        let (_dir, posture, client) = peer_client(peer(status, problem.clone(), body).await).await;
        assert!(client.request_consent(&b, b"entry".to_vec()).await.is_err());
        let rows = rows(&posture).await;
        assert_eq!(
            rows == [("problem_status_mismatch".to_owned(), "wrong".to_owned())],
            expected,
            "{body}: {rows:?}"
        );
    }
    let (_dir, posture, client) =
        peer_client(peer(StatusCode::BAD_REQUEST, vec![], r#"{"status":404}"#).await).await;
    assert!(client.request_consent(&b, b"entry".to_vec()).await.is_err());
    assert!(rows(&posture).await.is_empty(), "not a problem body");
}
