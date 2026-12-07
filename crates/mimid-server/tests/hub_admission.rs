//! Inbound admission (bead mimid-1wgh.6.85; decision mimid-1wgh.361): a
//! peer over its limit is refused `429` with a jittered `Retry-After`
//! before its request is decoded or written; a peer that comes back
//! before it was told is refused for longer each time and recovers once
//! it waits; a `From` claim that did not authenticate never touches an
//! authenticated peer's penalty; other peers and other rooms are not
//! affected.
//!
//! Provider authentication is stood in for by a layer that puts an
//! `AuthenticatedProvider` in the request when the test says the request
//! authenticated, as `provider_auth::check` does when a signature or
//! certificate verifies; a request without it is what a failed check lets
//! through in observe mode, a claim. The penalty box's clock is the
//! test's, moved on rather than waited for.
//!
//! Oracles: the status and `Retry-After` of each answer, the
//! `room_event` rows (a refused request writes none), and
//! `Peers::penalties`.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/submit.rs"]
mod submit;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use common::*;
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_protocol::component_id::FRANK_AAD;
use mimi_protocol::{FanoutEvent, FanoutMessage, SubmitMessageRequest, franking_tag};
use mimid_server::admission::{AdmissionLimits, Peers, Source};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::http::router_with_admission;
use mimid_server::hub::Hub;
use mimid_server::peer::PeerClient;
use mimid_server::provider_auth::{AuthenticatedProvider, Mechanism};
use mimid_server::store::Store;
use tower::ServiceExt;

const ROOM: &str = "mimi://a.example/r/one";
const OTHER_ROOM: &str = "mimi://a.example/r/two";
/// bob's provider, the peer the tests put over its limit.
const PEER: &str = "b.example";
/// A peer that only notifies, for a room of its own.
const OTHER_PEER: &str = "c.example";
/// The header the stand-in authentication layer reads.
const AUTHENTICATED: &str = "x-test-authenticated";

fn domain_of(name: &str) -> Domain {
    Domain::try_from(name.to_owned()).unwrap()
}

/// What `provider_auth::check` does for a request that authenticated:
/// the provider goes into the request.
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
            domain: domain_of(&from),
            mechanism: Mechanism::TrustList,
            key_id: "b1".to_owned(),
            dnssec: None,
        });
    }
    next.run(request).await
}

/// The penalty box's clock: an instant moved on by hand.
#[derive(Clone)]
struct TestClock {
    start: Instant,
    offset_ms: Arc<AtomicU64>,
}

impl TestClock {
    fn advance(&self, ms: u64) {
        self.offset_ms.fetch_add(ms, Ordering::SeqCst);
    }
}

struct Provider {
    _dir: tempfile::TempDir,
    db: sqlx::SqlitePool,
    store: Store,
    hub: Arc<Hub>,
    peers: Arc<Peers>,
    clock: TestClock,
    router: Router,
}

async fn provider(dir: tempfile::TempDir, limits: AdmissionLimits) -> Provider {
    let path = dir.path().join("hub.sqlite");
    let (store, hub) = open_hub(&path).await;
    let hub = Arc::new(hub.with_admission(limits));
    let clock = TestClock {
        start: Instant::now(),
        offset_ms: Arc::default(),
    };
    let now = {
        let clock = clock.clone();
        Arc::new(move || {
            clock.start + Duration::from_millis(clock.offset_ms.load(Ordering::SeqCst))
        })
    };
    let peers = Arc::new(Peers::new(limits).with_clock(now));
    let peer_map = BTreeMap::from([
        (
            domain_of(PEER),
            BaseUrl::try_from("http://127.0.0.1:9".to_owned()).unwrap(),
        ),
        (
            domain_of(OTHER_PEER),
            BaseUrl::try_from("http://127.0.0.1:9".to_owned()).unwrap(),
        ),
    ]);
    let follower = Follower::new(domain(), store.clone(), Arc::new(FixedClock(1)))
        .with_peers(PeerClient::new(&domain(), peer_map).unwrap());
    let base = BaseUrl::try_from("https://a.example".to_owned()).unwrap();
    let router = router_with_admission(
        directory(&base),
        Arc::clone(&hub),
        Arc::new(follower),
        Arc::clone(&peers),
    )
    .layer(axum::middleware::from_fn(stand_in_authentication));
    Provider {
        db: submit::inspect(&path).await,
        _dir: dir,
        store,
        hub,
        peers,
        clock,
        router,
    }
}

impl Provider {
    /// POSTs `body` to `path` from `from`, authenticated or only claimed;
    /// the status and the `Retry-After`, if any.
    async fn post(
        &self,
        path: &str,
        from: &str,
        authenticated: bool,
        body: Vec<u8>,
    ) -> (StatusCode, Option<u64>) {
        let (status, retry_after, _) = self.post_full(path, from, authenticated, body).await;
        (status, retry_after)
    }

    /// As [`Provider::post`], with the response body.
    async fn post_full(
        &self,
        path: &str,
        from: &str,
        authenticated: bool,
        body: Vec<u8>,
    ) -> (StatusCode, Option<u64>, Vec<u8>) {
        let mut request = Request::post(path).header(header::FROM, format!("mimi@{from}"));
        if authenticated {
            request = request.header(AUTHENTICATED, "yes");
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .map(|value| value.to_str().unwrap().parse().unwrap());
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, retry_after, body.to_vec())
    }

    async fn events(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM room_event")
            .fetch_one(&self.db)
            .await
            .unwrap()
    }

    fn violations(&self, domain: &str) -> (u32, u64) {
        self.peers
            .penalties()
            .into_iter()
            .find(|penalty| penalty.domain == domain)
            .map_or((0, 0), |penalty| (penalty.violations, penalty.remaining_ms))
    }
}

/// `count` submitMessage requests of bob's in `room`.
fn bob_messages(room: &mut update::MemberRoom, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            let text = format!("bob {index}");
            let tag = franking_tag(&[2; 16], text.as_bytes());
            let sent = room
                .bob_group
                .send(&room.bob, text.as_bytes(), &[(FRANK_AAD, tag.to_vec())])
                .unwrap();
            submit::submit_request(&sent, BOB)
        })
        .collect()
}

/// A `/notify` body of the other peer's for a room of its own.
fn notify_body(room: &mut update::MemberRoom, timestamp: u64) -> Vec<u8> {
    let request = bob_messages(room, 1).remove(0);
    let request = SubmitMessageRequest::tls_deserialize_exact(&request[..]).unwrap();
    FanoutMessage {
        timestamp,
        event: FanoutEvent::Application {
            message: request.app_message,
            frank: None,
        },
    }
    .tls_serialize_detached()
    .unwrap()
}

fn path(endpoint: &str, room_id: &str) -> String {
    format!(
        "/v1/{endpoint}/{}",
        room_id.replace(':', "%3A").replace('/', "%2F")
    )
}

/// Polls `future` once: its synchronous start runs, and it is left
/// waiting where it first waits.
async fn start<F: Future>(future: &mut Pin<Box<F>>) {
    std::future::poll_fn(|context| {
        assert!(
            future.as_mut().poll(context).is_pending(),
            "the future was to wait"
        );
        Poll::Ready(())
    })
    .await;
}

/// One place in the hub for each peer and one waiting: the next request
/// over that is refused at once.
fn tight() -> AdmissionLimits {
    AdmissionLimits {
        peer_in_flight: 1,
        peer_waiting: 1,
        retry_after_s: 2,
        ..AdmissionLimits::default()
    }
}

#[tokio::test]
async fn a_peer_over_its_limit_is_refused_429_and_another_peer_is_not() {
    let provider = provider(tempfile::tempdir().unwrap(), tight()).await;
    let mut room = update::member_room(&provider.hub, ROOM, b"one").await;
    let messages = bob_messages(&mut room, 3);
    let submit = path("submitMessage", ROOM);

    // The peer's one place is taken and one request waits for it.
    let source = Source::Authenticated {
        domain: PEER,
        certificate: None,
    };
    let place = provider.peers.enter(source).await.unwrap();
    let mut waiting = Box::pin(provider.peers.enter(source));
    start(&mut waiting).await;
    let before = provider.events().await;

    let (status, retry_after) = provider
        .post(&submit, PEER, true, messages[0].clone())
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let retry_after = retry_after.expect("a 429 carries Retry-After");
    assert!((2..4).contains(&retry_after), "{retry_after}");
    assert_eq!(provider.events().await, before, "a refusal writes nothing");

    // Another peer is let in meanwhile.
    let mut theirs = update::member_room(&provider.hub, OTHER_ROOM, b"two").await;
    let (status, _) = provider
        .post(
            &path("notify", "mimi://c.example/r/theirs"),
            OTHER_PEER,
            true,
            notify_body(&mut theirs, 1_700_000_000_000),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    // Once the peer waits as told, it is let in.
    drop(waiting);
    drop(place);
    provider.clock.advance(4_000);
    let (status, _) = provider
        .post(&submit, PEER, true, messages[1].clone())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(provider.events().await, before + 1);
    assert_eq!(provider.violations(PEER).0, 0, "it never came back early");
}

#[tokio::test]
async fn a_peer_that_comes_back_early_waits_longer_each_time_then_recovers() {
    let provider = provider(tempfile::tempdir().unwrap(), tight()).await;
    let mut room = update::member_room(&provider.hub, ROOM, b"one").await;
    let messages = bob_messages(&mut room, 2);
    let submit = path("submitMessage", ROOM);
    let source = Source::Authenticated {
        domain: PEER,
        certificate: None,
    };
    let place = provider.peers.enter(source).await.unwrap();
    let mut waiting = Box::pin(provider.peers.enter(source));
    start(&mut waiting).await;
    let (status, first) = provider
        .post(&submit, PEER, true, messages[0].clone())
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let first = first.unwrap();
    drop(waiting);
    drop(place);
    let before = provider.events().await;

    // Within the grace after a refusal: refused, not a violation (the
    // request may have been sent before the refusal arrived).
    provider.clock.advance(500);
    let (status, _) = provider
        .post(&submit, PEER, true, messages[0].clone())
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(provider.violations(PEER).0, 0);

    // Each early return: refused, with a longer Retry-After each time.
    let mut last = first;
    for violation in 1..=4_u32 {
        provider.clock.advance(1_000);
        let (status, retry_after) = provider
            .post(&submit, PEER, true, messages[0].clone())
            .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let retry_after = retry_after.unwrap();
        let base = 2_u64 << violation;
        assert!(
            (base..2 * base).contains(&retry_after) && retry_after > last,
            "violation {violation}: {retry_after} after {last}"
        );
        assert_eq!(provider.violations(PEER).0, violation);
        last = retry_after;
    }
    assert_eq!(provider.events().await, before, "refusals write nothing");

    // A claim of the boxed peer's domain that did not authenticate is not
    // the peer: it is let in on its own queue, and the peer's penalty is
    // as it was.
    let penalty = provider.violations(PEER);
    let (status, _) = provider
        .post(&submit, PEER, false, messages[1].clone())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(provider.violations(PEER), penalty);

    // Waiting as told ends it.
    provider.clock.advance(last * 1_000);
    let (status, _) = provider
        .post(&submit, PEER, true, messages[0].clone())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(provider.violations(PEER).1, 0);
    // And a clean stretch forgets the violations.
    provider
        .clock
        .advance(mimid_server::admission::PENALTY_DECAY_MS);
    let (status, _) = provider
        .post(&submit, PEER, true, bob_messages(&mut room, 1).remove(0))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(provider.violations(PEER).0, 0);
}

#[tokio::test]
async fn a_busy_room_refuses_its_writes_and_another_room_takes_them() {
    let limits = AdmissionLimits {
        room_waiting: 1,
        ..AdmissionLimits::default()
    };
    let provider = provider(tempfile::tempdir().unwrap(), limits).await;
    let mut room = update::member_room(&provider.hub, ROOM, b"one").await;
    let mut other = update::member_room(&provider.hub, OTHER_ROOM, b"two").await;
    let messages = bob_messages(&mut room, 2);
    let other_message = bob_messages(&mut other, 1).remove(0);

    // The room is held, as by a request mid-update, and one write waits
    // for it.
    let peer_domain = domain_of(PEER);
    let hold = provider.hub.hold_room_for_test(ROOM).await.unwrap();
    let mut waiting = Box::pin(
        provider
            .hub
            .submit_message(ROOM, &peer_domain, &messages[0]),
    );
    start(&mut waiting).await;
    let before = provider.events().await;

    let (status, retry_after) = provider
        .post(
            &path("submitMessage", ROOM),
            PEER,
            true,
            messages[1].clone(),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!((2..4).contains(&retry_after.unwrap()));
    assert_eq!(provider.events().await, before, "a refusal writes nothing");
    // A room's refusal is not the peer's: it is not told to stay away.
    assert_eq!(provider.violations(PEER), (0, 0));

    let (status, _) = provider
        .post(
            &path("submitMessage", OTHER_ROOM),
            PEER,
            true,
            other_message,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    drop(hold);
    waiting.await.unwrap();
    assert_eq!(provider.events().await, before + 2);
}

/// Bead mimid-1wgh.6.94: a retry of a submitMessage that arrives while
/// the first copy's write is queued but not yet committed is answered
/// `429` with a short `Retry-After` (1 or 2 seconds), not `500`, and
/// writes nothing; once the first copy commits, the next retry gets the
/// first copy's answer, byte for byte.
///
/// The events: the room held, the first copy waits for its lock; the
/// store's committer held, the first copy queues its write and lets go of
/// the room, and the retry, behind it at the room's lock, gets the room
/// while the write is still uncommitted.
#[tokio::test]
async fn a_retry_while_the_first_copy_awaits_its_commit_is_refused_429() {
    let provider = provider(tempfile::tempdir().unwrap(), AdmissionLimits::default()).await;
    let mut room = update::member_room(&provider.hub, ROOM, b"one").await;
    let message = bob_messages(&mut room, 1).remove(0);
    let submit = path("submitMessage", ROOM);
    let peer_domain = domain_of(PEER);
    let before = provider.events().await;

    let hold = provider.hub.hold_room_for_test(ROOM).await.unwrap();
    let mut first = Box::pin(provider.hub.submit_message(ROOM, &peer_domain, &message));
    start(&mut first).await;
    let writes = provider.store.hold_writes_for_test().await.unwrap();
    drop(hold);

    let (status, retry_after, _) = tokio::select! {
        biased;
        answer = provider.post_full(&submit, PEER, true, message.clone()) => answer,
        _ = &mut first => panic!("the first copy was answered while no write could commit"),
    };
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let retry_after = retry_after.expect("a 429 carries Retry-After");
    assert!((1..=2).contains(&retry_after), "{retry_after}");
    assert_eq!(provider.events().await, before, "nothing is committed yet");
    // The refusal of a retry is not the peer's: it is not told to stay
    // away.
    assert_eq!(provider.violations(PEER), (0, 0));

    drop(writes);
    let answer = first.await.unwrap();
    assert_eq!(provider.events().await, before + 1);
    let (status, _, again) = provider
        .post_full(&submit, PEER, true, message.clone())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again, answer, "the retry gets the first copy's answer");
    assert_eq!(provider.events().await, before + 1, "and writes nothing");
}
