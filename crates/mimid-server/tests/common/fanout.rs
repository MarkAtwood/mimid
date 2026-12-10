//! Helpers for the fanout tests: a mock follower provider served by axum
//! in-process, a manual clock, a recording `LocalDelivery`, and `/notify`
//! bodies built from a real Commit.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use mimi_mls::tls_codec::Deserialize;
use mimi_mls::wire::MLSMessage;
use mimi_mls::{Identity, KeyPackageKind, member::Member};
use mimi_protocol::{FanoutEvent, FanoutMessage, IdentifierUri, NotifyRequest};
use mimid_server::config::BaseUrl;
use mimid_server::fanout_sequence::Sequences;
use mimid_server::hub::Clock;
use mimid_server::hub::fanout::LocalDelivery;
use tokio::sync::Notify;

use crate::common::{ALICE, BOB, no_components};

/// A clock the test sets by hand.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    pub fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(now_ms)))
    }

    pub fn set(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A Commit PublicMessage from a fresh group (alice adds bob), built by
/// mimi-mls Members.
pub fn commit_message() -> MLSMessage {
    let alice = Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let bob = Identity::generate(BOB, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let mut group = Member::create(&alice, b"fanout-body", &[], &[]).unwrap();
    let key_package = bob.key_package(KeyPackageKind::OneTime).unwrap();
    let bundle = group
        .commit(&alice, &[&key_package], &[], &[], no_components)
        .unwrap();
    MLSMessage::tls_deserialize_exact(bundle.commit).unwrap()
}

/// A `/notify` request for `room_id` with one Commit FanoutMessage stamped
/// `timestamp`, and its body.
pub fn notify_body(room_id: &str, timestamp: u64, commit: &MLSMessage) -> (NotifyRequest, Vec<u8>) {
    let request = NotifyRequest {
        room_id: IdentifierUri::new(room_id).unwrap(),
        fanout_messages: vec![FanoutMessage {
            timestamp,
            event: FanoutEvent::Commit {
                message: commit.clone(),
                external_proposals: vec![],
            },
        }],
    };
    let body = request.to_body().unwrap();
    (request, body)
}

/// A reply the mock follower gives to one `/notify` request.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: StatusCode,
    pub retry_after: Option<&'static str>,
}

impl Reply {
    pub fn status(status: u16) -> Self {
        Self {
            status: StatusCode::from_u16(status).unwrap(),
            retry_after: None,
        }
    }

    pub fn retry_after(status: u16, value: &'static str) -> Self {
        Self {
            retry_after: Some(value),
            ..Self::status(status)
        }
    }
}

/// One request the mock follower received.
#[derive(Debug, Clone)]
pub struct Received {
    /// The request path exactly as sent, before percent-decoding.
    pub raw_path: String,
    /// The `roomId` path segment after percent-decoding.
    pub room_id: String,
    pub from: Vec<String>,
    pub host: Vec<String>,
    pub content_type: Vec<String>,
    pub body: Vec<u8>,
    /// The fanout sequence beside the message
    /// (`mimid_server::peer::FANOUT_SEQUENCE_HEADER`; bead
    /// mimid-1wgh.37.104.1). Empty when the request carried none.
    pub fanout_sequence: Vec<String>,
}

#[derive(Clone)]
struct FollowerState {
    directory: Arc<String>,
    script: Arc<Mutex<VecDeque<Reply>>>,
    received: Arc<Mutex<Vec<Received>>>,
    directory_gets: Arc<AtomicUsize>,
    /// While set, the directory answers `503`, and so does every
    /// `/notify`, recorded as usual but not taken from the script.
    down: Arc<AtomicBool>,
    arrived: Arc<Notify>,
    /// Holds every `/notify` answer until [`Follower::release`] gives it
    /// a permit; `None` answers at once.
    gate: Option<Arc<tokio::sync::Semaphore>>,
}

/// A follower provider on a local port. It serves a directory and records
/// every `/notify` request, answering from its script and then `201`.
pub struct Follower {
    pub base: BaseUrl,
    state: FollowerState,
}

/// The protocol-07 §5.1 directory, written by hand, with `BASE` for the
/// follower's base URL.
const DIRECTORY: &str = r#"{
  "keyMaterial": "BASE/v1/keyMaterial/{targetUser}",
  "update": "BASE/v1/update/{roomId}",
  "notify": "BASE/v1/notify/{roomId}",
  "submitMessage": "BASE/v1/submitMessage/{roomId}",
  "groupInfo": "BASE/v1/groupInfo/{roomId}",
  "requestConsent": "BASE/v1/requestConsent/{targetDomain}",
  "updateConsent": "BASE/v1/updateConsent/{requesterDomain}",
  "identifierQuery": "BASE/v1/identifierQuery/{domain}",
  "reportAbuse": "BASE/v1/reportAbuse/{roomId}",
  "proxyDownload": "BASE/v1/proxyDownload/{downloadUrl}"
}"#;

impl Follower {
    /// Starts a follower serving the hand-written directory.
    pub async fn start(script: &[Reply]) -> Self {
        Self::start_with_directory(script, |base| DIRECTORY.replace("BASE", base)).await
    }

    /// Starts a follower serving `directory(base URL)` as its directory.
    pub async fn start_with_directory(
        script: &[Reply],
        directory: impl FnOnce(&str) -> String,
    ) -> Self {
        Self::start_gated(script, directory, None).await
    }

    /// Starts a follower that records each `/notify` request as it
    /// arrives and then holds it, unanswered, until
    /// [`Follower::release`]: a peer that does not answer, for as long as
    /// the test says.
    pub async fn start_held(script: &[Reply]) -> Self {
        Self::start_gated(
            script,
            |base| DIRECTORY.replace("BASE", base),
            Some(Arc::new(tokio::sync::Semaphore::new(0))),
        )
        .await
    }

    async fn start_gated(
        script: &[Reply],
        directory: impl FnOnce(&str) -> String,
        gate: Option<Arc<tokio::sync::Semaphore>>,
    ) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = FollowerState {
            directory: Arc::new(directory(&base)),
            script: Arc::new(Mutex::new(script.iter().cloned().collect())),
            received: Arc::default(),
            directory_gets: Arc::default(),
            down: Arc::default(),
            arrived: Arc::default(),
            gate,
        };
        let app = Router::new()
            .route("/.well-known/mimi-protocol-directory", get(serve_directory))
            .route("/v1/notify/{roomId}", post(notify))
            .with_state(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            base: BaseUrl::try_from(base).unwrap(),
            state,
        }
    }

    /// Lets `count` held `/notify` requests answer. Does nothing for a
    /// follower not started by [`Follower::start_held`].
    pub fn release(&self, count: usize) {
        if let Some(gate) = &self.state.gate {
            gate.add_permits(count);
        }
    }

    pub fn received(&self) -> Vec<Received> {
        self.state.received.lock().unwrap().clone()
    }

    /// Takes the follower down (`503` to everything; its `/notify`
    /// requests still recorded) or brings it back.
    pub fn set_down(&self, down: bool) {
        self.state.down.store(down, Ordering::SeqCst);
    }

    pub fn directory_gets(&self) -> usize {
        self.state.directory_gets.load(Ordering::SeqCst)
    }

    /// Notified as each request arrives, for a caller waiting on
    /// several followers at once.
    ///
    /// `Notify::notified` only hears a notification made after it is
    /// registered, so register the waiter, then look, then await it.
    #[must_use]
    pub fn arrived(&self) -> &Arc<Notify> {
        &self.state.arrived
    }

    /// Waits until at least `count` requests arrived.
    ///
    /// Woken by the handler, which notifies as each request arrives. No
    /// deadline: a request that never comes hangs the test, where a
    /// guessed one could not tell that from a loaded machine.
    pub async fn wait_for(&self, count: usize) {
        eprintln!("waiting for {count} follower requests");
        loop {
            let arrived = self.state.arrived.notified();
            if self.state.received.lock().unwrap().len() >= count {
                return;
            }
            arrived.await;
        }
    }
}

async fn serve_directory(State(state): State<FollowerState>) -> Response {
    state.directory_gets.fetch_add(1, Ordering::SeqCst);
    if state.down.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    (
        [(header::CONTENT_TYPE, "application/json")],
        state.directory.as_str().to_owned(),
    )
        .into_response()
}

fn values(headers: &HeaderMap, name: HeaderName) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

async fn notify(
    State(state): State<FollowerState>,
    Path(room_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state.received.lock().unwrap().push(Received {
        raw_path: uri.path().to_owned(),
        room_id,
        from: values(&headers, header::FROM),
        host: values(&headers, header::HOST),
        fanout_sequence: values(
            &headers,
            header::HeaderName::from_static(mimid_server::peer::FANOUT_SEQUENCE_HEADER),
        ),
        content_type: values(&headers, header::CONTENT_TYPE),
        body: body.to_vec(),
    });
    state.arrived.notify_waiters();
    if let Some(gate) = &state.gate {
        gate.acquire().await.unwrap().forget();
    }
    if state.down.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let reply = state
        .script
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or(Reply::status(201));
    match reply.retry_after {
        Some(value) => (reply.status, [(header::RETRY_AFTER, value)]).into_response(),
        None => reply.status.into_response(),
    }
}

/// A local delivery attempt: (room ID, body).
pub type Attempt = (String, Vec<u8>);

/// A `LocalDelivery` that records every attempt and fails the first
/// `failures` of them.
#[derive(Clone, Default)]
pub struct RecordingLocal {
    attempts: Arc<Mutex<Vec<Attempt>>>,
    /// The fanout sequence of each delivery, in order
    /// (docs/design/mimi-catchup.md §4).
    sequences: Arc<Mutex<Vec<u64>>>,
    /// The fanout sequences of each delivery, first and last, in order
    /// (decision mimid-1wgh.363).
    ranges: Arc<Mutex<Vec<Sequences>>>,
    failures: Arc<AtomicUsize>,
    /// Notified after each attempt is recorded, so a test waits for one
    /// instead of looking again every so often.
    attempted: Arc<tokio::sync::Notify>,
}

impl RecordingLocal {
    pub fn failing(failures: usize) -> Self {
        Self {
            failures: Arc::new(AtomicUsize::new(failures)),
            ..Self::default()
        }
    }

    /// Every attempt so far, as (room ID, body).
    pub fn attempts(&self) -> Vec<Attempt> {
        self.attempts.lock().unwrap().clone()
    }

    /// The fanout sequence of each delivery, in order: the first of a
    /// batch.
    pub fn sequences(&self) -> Vec<u64> {
        self.sequences.lock().unwrap().clone()
    }

    /// The fanout sequences of each delivery, first and last, in order.
    pub fn ranges(&self) -> Vec<Sequences> {
        self.ranges.lock().unwrap().clone()
    }

    /// Notified as each attempt is recorded, for a caller waiting on
    /// several sources at once ([`Follower::arrived`]).
    #[must_use]
    pub fn attempted(&self) -> &Arc<tokio::sync::Notify> {
        &self.attempted
    }

    /// Waits until at least `count` attempts have been recorded.
    ///
    /// `Notify::notified` only hears a notification made after it is
    /// registered, so the waiter is taken before the look: an attempt
    /// recorded in between is then waiting rather than missed.
    pub async fn wait_for(&self, count: usize) {
        eprintln!("waiting for {count} local delivery attempts");
        loop {
            let attempted = self.attempted.notified();
            if self.attempts.lock().unwrap().len() >= count {
                return;
            }
            attempted.await;
        }
    }
}

impl LocalDelivery for RecordingLocal {
    type Error = std::io::Error;

    async fn deliver(
        &self,
        room_id: &str,
        body: &[u8],
        sequences: Sequences,
    ) -> Result<(), Self::Error> {
        self.attempts
            .lock()
            .unwrap()
            .push((room_id.to_owned(), body.to_vec()));
        // Recorded separately so the existing attempts assertions do
        // not change shape: the sequence the hub passed its own
        // follower (docs/design/mimi-catchup.md §4).
        self.sequences.lock().unwrap().push(sequences.first);
        self.ranges.lock().unwrap().push(sequences);
        self.attempted.notify_waiters();
        let failed = self
            .failures
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if failed {
            Err(std::io::Error::other("local delivery refused"))
        } else {
            Ok(())
        }
    }
}
