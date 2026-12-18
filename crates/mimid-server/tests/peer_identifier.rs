//! Outbound protocol-07 §5.8 identifierQuery from [`PeerClient`].
//!
//! Oracle: a local HTTP server with a hand-written directory, which records
//! each request's method, path, `From` header and body and answers a fixed
//! status and body. The request body is the Haven-encoded fixture
//! `identifier_request.bin`, the response body Haven's
//! `identifier_response_success.bin`, both sent and returned byte for byte.

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/logging.rs"]
mod logging;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::routing::{any, get};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::peer::{PeerClient, PeerError};
use mimid_telemetry::refusals::Refusal;

const REQUEST: &[u8] =
    include_bytes!("../../mimi-protocol/tests/fixtures/haven/identifier_request.bin");
const RESPONSE: &[u8] =
    include_bytes!("../../mimi-protocol/tests/fixtures/haven/identifier_response_success.bin");

/// One request the server saw: method, path, `From` values, body.
type Seen = (Method, String, Vec<String>, Vec<u8>);

#[derive(Clone)]
struct Peer {
    seen: Arc<Mutex<Vec<Seen>>>,
    status: StatusCode,
    body: &'static [u8],
}

/// An IdentifierResponse with notFound and nothing else, as Haven's hub
/// sends it with a 404 (IETF 127 table): responseCode 1, no URIs, no
/// profiles, no extensions.
const NOT_FOUND: &[u8] = &[0x01, 0x00, 0x00, 0x00];

async fn record(
    State(peer): State<Peer>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, &'static [u8]) {
    let from = headers
        .get_all(header::FROM)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    peer.seen
        .lock()
        .unwrap()
        .push((method, uri.path().to_owned(), from, body.to_vec()));
    (peer.status, peer.body)
}

/// Starts a peer whose directory lists `keys`, answering `status` and
/// [`RESPONSE`] to every other request. Returns its base URL and request
/// log.
async fn start(status: StatusCode, keys: &[(&str, &str)]) -> (String, Arc<Mutex<Vec<Seen>>>) {
    start_with(status, RESPONSE, keys).await
}

/// As [`start`], answering `body` instead of [`RESPONSE`].
async fn start_with(
    status: StatusCode,
    body: &'static [u8],
    keys: &[(&str, &str)],
) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let fields: Vec<String> = keys
        .iter()
        .map(|(name, path)| format!("\"{name}\": \"{base}/v1/{path}\""))
        .collect();
    let directory = format!("{{{}}}", fields.join(", "));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/.well-known/mimi-protocol-directory",
            get(move || async move { directory }),
        )
        .fallback(any(record))
        .with_state(Peer {
            seen: Arc::clone(&seen),
            status,
            body,
        });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, seen)
}

const IDENTIFIER_KEY: &[(&str, &str)] = &[("identifierQuery", "identifierQuery/{domain}")];

fn client(peer: &Domain, base: String) -> PeerClient {
    PeerClient::new(
        &Domain::try_from("a.example".to_owned()).unwrap(),
        BTreeMap::from([(peer.clone(), BaseUrl::try_from(base).unwrap())]),
    )
    .unwrap()
}

#[tokio::test]
async fn query_goes_to_the_peer_domain_path_and_returns_the_body() {
    let (base, seen) = start(StatusCode::OK, IDENTIFIER_KEY).await;
    let peer = Domain::try_from("b.example".to_owned()).unwrap();
    let client = client(&peer, base);

    let response = client
        .identifier_query(&peer, REQUEST.to_vec())
        .await
        .unwrap();
    assert_eq!(response, RESPONSE);
    assert_eq!(
        *seen.lock().unwrap(),
        [(
            Method::POST,
            "/v1/identifierQuery/b.example".to_owned(),
            vec!["mimi@a.example".to_owned()],
            REQUEST.to_vec()
        )]
    );
}

#[tokio::test]
async fn a_404_carrying_not_found_is_read_as_that_answer() {
    // decision mimid-1wgh.52 point 3: the meaning is clear, so it is read.
    let (base, _) = start_with(StatusCode::NOT_FOUND, NOT_FOUND, IDENTIFIER_KEY).await;
    let peer = Domain::try_from("b.example".to_owned()).unwrap();
    let client = client(&peer, base);
    let body = client
        .identifier_query(&peer, REQUEST.to_vec())
        .await
        .expect("read as notFound");
    assert_eq!(body, NOT_FOUND);
    // A bare 404 still fails.
    let (base, _) = start_with(StatusCode::NOT_FOUND, &[], IDENTIFIER_KEY).await;
    let client = self::client(&peer, base);
    assert!(matches!(
        client.identifier_query(&peer, REQUEST.to_vec()).await,
        Err(PeerError::Rejected { status: 404, .. })
    ));
}

/// A peer answering `notFound` with HTTP 404 is read as that answer,
/// but a burst of such answers writes one line, the first, and counts
/// every one (bead mimid-hehk.199). The window is process-global, so
/// this is the only test in this binary that provokes it, as nextest
/// runs it.
#[tokio::test]
async fn not_found_as_404_is_one_line_per_window() {
    let (base, _) = start_with(StatusCode::NOT_FOUND, NOT_FOUND, IDENTIFIER_KEY).await;
    let peer = Domain::try_from("b.example".to_owned()).unwrap();
    let client = client(&peer, base);
    let before = Refusal::IdentifierQueryNotFoundAs404.total();
    mimid_telemetry::refusals::reset_test_clock();
    let capture = logging::JsonCapture::start();
    for _ in 0..100 {
        assert_eq!(
            client
                .identifier_query(&peer, REQUEST.to_vec())
                .await
                .unwrap(),
            NOT_FOUND
        );
    }
    mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
    assert_eq!(
        client
            .identifier_query(&peer, REQUEST.to_vec())
            .await
            .unwrap(),
        NOT_FOUND
    );
    mimid_telemetry::refusals::reset_test_clock();
    let lines: Vec<_> = capture
        .lines()
        .into_iter()
        .filter(|line| line["event"] == "identifier_query_not_found_as_404")
        .collect();
    assert_eq!(Refusal::IdentifierQueryNotFoundAs404.total() - before, 101);
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_eq!(lines[0]["level"], "WARN");
    assert_eq!(lines[0]["fields"]["suppressed"], 0);
    assert_eq!(lines[1]["fields"]["suppressed"], 99);
}

#[tokio::test]
async fn any_status_but_200_is_rejected() {
    // A 404 carrying a success answer is not read as one.
    for status in [
        StatusCode::CREATED,
        StatusCode::NOT_FOUND,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let (base, _) = start(status, IDENTIFIER_KEY).await;
        let peer = Domain::try_from("b.example".to_owned()).unwrap();
        let client = client(&peer, base);
        let result = client.identifier_query(&peer, REQUEST.to_vec()).await;
        assert!(
            matches!(result, Err(PeerError::Rejected { status: s, .. }) if s == status.as_u16()),
            "{status}: {result:?}"
        );
    }
}

#[tokio::test]
async fn identifier_query_absent_from_the_directory_is_not_offered() {
    let (base, seen) = start(StatusCode::OK, &[("notify", "notify/{roomId}")]).await;
    let peer = Domain::try_from("b.example".to_owned()).unwrap();
    let client = client(&peer, base);
    let result = client.identifier_query(&peer, REQUEST.to_vec()).await;
    assert!(
        matches!(
            result,
            Err(PeerError::NotOffered {
                endpoint: "identifierQuery"
            })
        ),
        "{result:?}"
    );
    assert!(seen.lock().unwrap().is_empty());
}
