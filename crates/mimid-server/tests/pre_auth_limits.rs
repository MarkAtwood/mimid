//! Limits before authentication and the escalation for boxed peers (bead
//! mimid-1wgh.6.92; decision mimid-1wgh.365), over real TCP through
//! [`mimid_server::net::serve`]:
//!
//! - a source address over its connection limit has its connection closed
//!   at accept, while another address is served;
//! - a request claiming a peer's `From` is limited by the address it comes
//!   from, never by the peer it names, which neither lands in the penalty
//!   box nor loses a place;
//! - an authenticated peer that keeps coming back during its penalty has
//!   the connection of each violation closed, and with violations on
//!   record may hold only `boxed_peer_connections` connections;
//! - `GET /local/v1/views/peers` reports the peer and the sources.
//!
//! Two source addresses on one host: Linux answers on all of 127.0.0.0/8,
//! so a client socket bound to 127.0.0.2 is a second source.
//!
//! Provider authentication is the real `provider_auth::check` where the
//! test is about a claim that does not authenticate, and a stand-in layer
//! (as in `hub_admission.rs`) where it is about an authenticated peer. The
//! penalty box's clock is the test's, moved on rather than waited for.
//!
//! Oracles: the status line of each answer, whether the server closed the
//! connection (no answer to the next request: end of stream or reset), `Peers::penalties` and
//! the view's JSON.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::header;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};
use common::*;
use mimid_server::admission::{AdmissionLimits, Peers, Source};
use mimid_server::budget::ConnectionBudget;
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::connections::{ConnectionLimits, Connections};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::http::router_with_admission;
use mimid_server::hub::SystemClock;
use mimid_server::provider_auth::{
    self, AuthenticatedProvider, Mechanism, ProviderAuth, ProviderAuthConfig,
};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tower::ServiceExt;

/// The peer the tests box, and claim to be.
const PEER: &str = "b.example";
/// The header the stand-in authentication layer reads.
const AUTHENTICATED: &str = "x-test-authenticated";
const VICTIM: &str = "127.0.0.1";
const OTHER: &str = "127.0.0.2";

/// `app` served by `net::serve` under `connections`, on a loopback port.
async fn serve(app: Router, connections: Arc<Connections>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(mimid_server::net::serve(
        listener,
        None,
        app,
        connections,
        // Fixed high: these tests are about the per-source limits, not
        // the process's RLIMIT_NOFILE.
        ConnectionBudget::with_limit(usize::MAX),
        std::future::pending(),
    ));
    addr
}

/// An HTTP/1.1 connection from the source address `from`.
struct Conn(BufReader<TcpStream>);

/// An answer: the status and the `Retry-After`, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Answer {
    status: u16,
    retry_after: Option<u64>,
}

impl Conn {
    async fn open(from: &str, to: SocketAddr) -> Self {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
        Self(BufReader::new(socket.connect(to).await.unwrap()))
    }

    async fn send(&mut self, text: &str) {
        // A refused connection may be reset under the write.
        let _ = self.0.get_mut().write_all(text.as_bytes()).await;
    }

    /// The next answer's head and body, or `None` if the server closed
    /// the connection instead.
    async fn answer(&mut self) -> Option<Answer> {
        let mut line = String::new();
        if !matches!(self.0.read_line(&mut line).await, Ok(n) if n > 0) {
            return None;
        }
        let status = line.split(' ').nth(1).unwrap().parse().unwrap();
        let mut length = 0;
        let mut retry_after = None;
        loop {
            line.clear();
            self.0.read_line(&mut line).await.unwrap();
            let header = line.trim_end();
            if header.is_empty() {
                break;
            }
            let (name, value) = header.split_once(':').unwrap();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.trim().parse().unwrap(),
                "retry-after" => retry_after = Some(value.trim().parse().unwrap()),
                _ => {}
            }
        }
        let mut body = vec![0; length];
        self.0.read_exact(&mut body).await.unwrap();
        Some(Answer {
            status,
            retry_after,
        })
    }

    /// Sends `text` and reads the answer.
    async fn exchange(&mut self, text: &str) -> Option<Answer> {
        self.send(text).await;
        self.answer().await
    }
}

/// A POST to `path` claiming `from`, with `body`, marked authenticated
/// for the stand-in layer if `authenticated`.
fn post_request(path: &str, from: &str, authenticated: bool, body: &str) -> String {
    let mark = if authenticated {
        format!("{AUTHENTICATED}: yes\r\n")
    } else {
        String::new()
    };
    format!(
        "POST {path} HTTP/1.1\r\nHost: a.example\r\nFrom: mimi@{from}\r\n{mark}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The peers view, as `mimid admin views peers` gets it.
async fn view(peers: &Arc<Peers>) -> Value {
    let response = mimid_server::local::peers_router(Arc::clone(peers), None)
        .oneshot(
            Request::get("/local/v1/views/peers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap()
}

/// The view's entry for `source`.
fn source_of<'a>(view: &'a Value, source: &str) -> Option<&'a Value> {
    view["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["source"] == source)
}

/// The view's entry for `domain`.
fn peer_of<'a>(view: &'a Value, domain: &str) -> Option<&'a Value> {
    view["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["domain"] == domain)
}

#[tokio::test]
async fn one_source_over_its_connection_limit_is_closed_and_another_is_served() {
    let connections = Arc::new(Connections::new(ConnectionLimits {
        source_connections: 2,
        ..ConnectionLimits::default()
    }));
    let app = Router::new().route("/", get(|| async { "ok" }));
    let addr = serve(app, Arc::clone(&connections)).await;
    let get = "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";

    // Two connections of one source, each answered and kept open.
    let mut first = Conn::open(VICTIM, addr).await;
    let mut second = Conn::open(VICTIM, addr).await;
    assert_eq!(first.exchange(get).await.unwrap().status, 200);
    assert_eq!(second.exchange(get).await.unwrap().status, 200);

    // A third of the same source is closed without an answer.
    let mut third = Conn::open(VICTIM, addr).await;
    assert_eq!(third.exchange(get).await, None, "over its source's limit");

    // Another source is served meanwhile.
    let mut other = Conn::open(OTHER, addr).await;
    assert_eq!(other.exchange(get).await.unwrap().status, 200);
    assert_eq!(first.exchange(get).await.unwrap().status, 200);

    let sources = connections.sources();
    let victim = sources.iter().find(|s| s.source == VICTIM).unwrap();
    assert_eq!((victim.connections, victim.refusals), (2, 1));
    let other = sources.iter().find(|s| s.source == OTHER).unwrap();
    assert_eq!((other.connections, other.refusals), (1, 0));
}

#[tokio::test]
async fn a_spoofed_from_is_limited_by_its_source_not_by_the_peer_it_names() {
    let connections = Arc::new(Connections::new(ConnectionLimits {
        source_bodies: 1,
        ..ConnectionLimits::default()
    }));
    let peers =
        Arc::new(Peers::new(AdmissionLimits::default()).with_connections(Arc::clone(&connections)));
    // No key, no DNS, no certificate: nothing authenticates, as for a
    // spoofer, and the peer's own requests here are refused 403 by the
    // check, not by any limit.
    let config: ProviderAuthConfig = toml::from_str("dns_keys = false\ndane = false").unwrap();
    let base = BaseUrl::try_from("https://a.example".to_owned()).unwrap();
    let auth =
        ProviderAuth::new(&config, &base, Arc::new(SystemClock)).with_admission(Arc::clone(&peers));
    let app = Router::new()
        .route("/v1/notify/{room}", post(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(auth),
            provider_auth::check,
        ));
    let addr = serve(app, connections).await;
    let path = "/v1/notify/x";

    // The spoofer, claiming the peer, holds its one body being read: the
    // server asked for the body (100 Continue), so it is reading it.
    let mut holding = Conn::open(OTHER, addr).await;
    holding
        .send(&format!(
            "POST {path} HTTP/1.1\r\nHost: a.example\r\nFrom: mimi@{PEER}\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n"
        ))
        .await;
    assert_eq!(holding.answer().await.unwrap().status, 100);

    // Its next is refused 429 before its body is read...
    let mut spoof = Conn::open(OTHER, addr).await;
    let refused = spoof
        .exchange(&post_request(path, PEER, false, "{}"))
        .await
        .unwrap();
    assert_eq!(refused.status, 429);
    assert!((2..4).contains(&refused.retry_after.unwrap()));

    // ...while the same claim from another source reaches provider
    // authentication.
    let mut peer = Conn::open(VICTIM, addr).await;
    let answer = peer
        .exchange(&post_request(path, PEER, false, "{}"))
        .await
        .unwrap();
    assert_eq!(answer.status, 403, "authenticated, not limited");

    // The peer it named is not in the penalty box, and the view counts
    // the refusal against the spoofer's address, not the peer.
    assert!(peers.penalties().is_empty());
    let view = view(&peers).await;
    assert!(peer_of(&view, PEER).is_none(), "{view}");
    let spoofer = source_of(&view, OTHER).unwrap();
    assert_eq!(
        (&spoofer["refusals"], &spoofer["bodies"]),
        (&1.into(), &1.into())
    );
    assert_eq!(source_of(&view, VICTIM).unwrap()["refusals"], 0);

    // The held body arrives and is answered as any other.
    holding.send("{}").await;
    assert_eq!(holding.answer().await.unwrap().status, 403);
}

/// A request whose authentication has answered gives back its source's
/// body slot before its handler runs: with `source_bodies = 1`, a request
/// held in its handler does not refuse the next from the same source
/// (bead mimid-hehk.53). Observe mode lets the unsigned requests through
/// the real check once it has answered, as an authenticated one would be.
#[tokio::test]
async fn a_request_in_its_handler_does_not_hold_its_sources_body_slot() {
    let connections = Arc::new(Connections::new(ConnectionLimits {
        source_bodies: 1,
        ..ConnectionLimits::default()
    }));
    let peers =
        Arc::new(Peers::new(AdmissionLimits::default()).with_connections(Arc::clone(&connections)));
    let config: ProviderAuthConfig =
        toml::from_str("mode = \"observe\"\ndns_keys = false\ndane = false").unwrap();
    let base = BaseUrl::try_from("https://a.example".to_owned()).unwrap();
    let auth =
        ProviderAuth::new(&config, &base, Arc::new(SystemClock)).with_admission(Arc::clone(&peers));
    // `hold` tells the test it has reached its handler, then waits there
    // until the test releases it; any other room is answered at once.
    let (entered_tx, mut entered) = tokio::sync::mpsc::unbounded_channel::<()>();
    let release = Arc::new(tokio::sync::Notify::new());
    let handler_release = Arc::clone(&release);
    let app = Router::new()
        .route(
            "/v1/notify/{room}",
            post(
                move |axum::extract::Path(room): axum::extract::Path<String>| {
                    let entered = entered_tx.clone();
                    let release = Arc::clone(&handler_release);
                    async move {
                        if room == "hold" {
                            let released = release.notified();
                            entered.send(()).unwrap();
                            released.await;
                        }
                        "ok"
                    }
                },
            ),
        )
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(auth),
            provider_auth::check,
        ));
    let addr = serve(app, connections).await;

    let mut held = Conn::open(VICTIM, addr).await;
    held.send(&post_request("/v1/notify/hold", PEER, false, "{}"))
        .await;
    entered.recv().await.unwrap();

    // The same source's next request is served, not refused 429.
    let mut next = Conn::open(VICTIM, addr).await;
    let answer = next
        .exchange(&post_request("/v1/notify/x", PEER, false, "{}"))
        .await
        .unwrap();
    assert_eq!(answer.status, 200, "{answer:?}");
    let view = view(&peers).await;
    assert_eq!(source_of(&view, VICTIM).unwrap()["refusals"], 0, "{view}");

    release.notify_one();
    assert_eq!(held.answer().await.unwrap().status, 200);
}

/// What `provider_auth::check` does for a request that authenticated.
async fn stand_in_authentication(mut request: Request, next: Next) -> Response {
    let from = request
        .headers()
        .get(header::FROM)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("mimi@"))
        .map(str::to_owned);
    if request.headers().contains_key(AUTHENTICATED)
        && let Some(from) = from
    {
        request.extensions_mut().insert(AuthenticatedProvider {
            domain: Domain::try_from(from).unwrap(),
            mechanism: Mechanism::TrustList,
            key_id: "b1".to_owned(),
            dnssec: None,
        });
    }
    next.run(request).await
}

/// Polls `future` once, leaving it waiting where it first waits.
async fn start<F: Future>(future: &mut Pin<Box<F>>) {
    std::future::poll_fn(|context| {
        assert!(future.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn a_boxed_peer_that_keeps_violating_has_its_connections_closed_and_capped() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("hub.sqlite")).await;
    let limits = AdmissionLimits {
        peer_in_flight: 1,
        peer_waiting: 1,
        retry_after_s: 2,
        ..AdmissionLimits::default()
    };
    let start_at = Instant::now();
    let offset_ms = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&offset_ms);
    let connections = Arc::new(Connections::new(ConnectionLimits {
        boxed_peer_connections: 1,
        ..ConnectionLimits::default()
    }));
    let peers = Arc::new(
        Peers::new(limits)
            .with_clock(Arc::new(move || {
                start_at + Duration::from_millis(clock.load(Ordering::SeqCst))
            }))
            .with_connections(Arc::clone(&connections)),
    );
    let follower = Follower::new(domain(), store, Arc::new(FixedClock(1)))
        .with_peers(mimid_server::peer::PeerClient::new(&domain(), BTreeMap::new()).unwrap());
    let app = router_with_admission(
        directory(&BaseUrl::try_from("https://a.example".to_owned()).unwrap()),
        Arc::new(hub),
        Arc::new(follower),
        Arc::clone(&peers),
    )
    .layer(axum::middleware::from_fn(stand_in_authentication));
    let addr = serve(app, connections).await;
    // A request any handler answers without the hub's work: a catch-up
    // for a room not hosted here.
    let path = "/v1/catchUp/mimi%3A%2F%2Fa.example%2Fr%2Fnone";
    let request = post_request(path, PEER, true, "");
    let served = |answer: Option<Answer>| answer.is_some_and(|a| a.status != 429);

    // The peer is refused once (its one place is held and one request
    // waits): told when to come back. Not a violation, so its connection
    // stays open.
    let source = Source::Authenticated {
        domain: PEER,
        certificate: None,
    };
    let place = peers.enter(source).await.unwrap();
    let mut waiting = Box::pin(peers.enter(source));
    start(&mut waiting).await;
    let mut first = Conn::open(VICTIM, addr).await;
    assert_eq!(first.exchange(&request).await.unwrap().status, 429);
    drop(waiting);
    drop(place);

    // Back before then, past the grace: a violation, refused, and the
    // connection it came on closed after the answer.
    offset_ms.fetch_add(1_001, Ordering::SeqCst);
    let answer = first.exchange(&request).await.unwrap();
    assert_eq!(answer.status, 429);
    assert_eq!(
        first.exchange(&request).await,
        None,
        "a violation closes its connection"
    );
    assert_eq!(peers.penalties()[0].violations, 1);

    // After its penalty, with the violation on record, it may hold one
    // connection: the first is served and kept...
    offset_ms.fetch_add(answer.retry_after.unwrap() * 1_000, Ordering::SeqCst);
    let mut kept = Conn::open(VICTIM, addr).await;
    assert!(served(kept.exchange(&request).await));
    // ...a second is refused and closed...
    let mut extra = Conn::open(VICTIM, addr).await;
    assert_eq!(extra.exchange(&request).await.unwrap().status, 429);
    assert_eq!(
        extra.exchange(&request).await,
        None,
        "over the boxed peer's connections"
    );
    // ...a claim of the peer that did not authenticate is not the peer,
    // and is served on a connection of its own...
    let mut claim = Conn::open(OTHER, addr).await;
    assert!(served(
        claim.exchange(&post_request(path, PEER, false, "")).await
    ));
    // ...and the one it holds still works.
    assert!(served(kept.exchange(&request).await));

    let view = view(&peers).await;
    let peer = peer_of(&view, PEER).unwrap();
    assert_eq!(peer["violations"], 1, "{view}");
    assert_eq!(peer["connections"], 1, "{view}");
    assert_eq!(peer["connectionCap"], 1, "{view}");
    assert_eq!(peer["inPenalty"], false, "{view}");
    assert_eq!(peer["blocked"], false, "{view}");
    // Refused at its place, for its violation and for its extra
    // connection.
    assert_eq!(peer["refusals"], 3, "{view}");
    assert!(
        source_of(&view, VICTIM).unwrap()["connections"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert_eq!(source_of(&view, OTHER).unwrap()["connections"], 1);
    assert_eq!(view["limits"]["boxedPeerConnections"], 1);
}
