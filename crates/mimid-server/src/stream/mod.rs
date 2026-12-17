//! The provider's endpoint for its users' agents: the live stream
//! (docs/design/binary-live-stream.md; decision mimid-1wgh.177), CBOR
//! messages of crate `mimid_live` over one WebSocket, and the asset
//! server.
//!
//! [`router`] serves, on the protocol listener (decision
//! mimid-1wgh.12.28):
//!
//! - `GET /mimid/live`: the live stream (`connection`);
//! - `GET /assets/{blobId}`: the asset server, unauthenticated, where an
//!   uploaded attachment is fetched from by anyone holding its URL, other
//!   providers' hubs included ([`blobs`]).
//!
//! [`auth`] checks the token of each `ClientHello` and is the stream's
//! only authorization point (AGENTS.md, security invariants). The
//! operations' bodies are in `ops`, one file per operation family;
//! [`projection`] turns the follower log into the positions and
//! Messages a subscription delivers, and [`bus`] carries the changes that
//! move them.
//!
//! # Limitations
//!
//! - A blob is deleted a fixed lifetime after upload, whether or not a
//!   message still names it: the server cannot read messages
//!   ([`blobs::BlobSweeper`]; decision mimid-1wgh.67).
//! - The operations' refusals keep the names and the shapes the
//!   draft-atwood-jmap-chat-mimi-00 methods gave them (an operation
//!   error's code is a method-level error type, a record operation's
//!   refusal a SetError's `type`, `properties` and `description`;
//!   decision mimid-1wgh.79), since the stream's codes were defined as
//!   those.
//! - A `Subscribe`'s replay is read in one query, and all its Messages,
//!   bodies included, are in memory before the first `Deliver` goes out.
//!   Only what the client lacks is read (past `since`, or past each
//!   Chat's id in `after`; bead mimid-hehk.4), but a long-offline client,
//!   or one subscribing with neither, costs memory in proportion to that.

pub mod auth;
pub mod blobs;
pub mod bus;
mod connection;
mod ops;
pub mod projection;
pub mod rate;
mod states;
mod upgrade;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::routing::get;
use mimid_live::Keepalive;

use crate::config::BaseUrl;
use crate::follower::Follower;
use crate::hub::{Clock, Hub, HubError, SystemClock};
use crate::store::{BlobQuota, Store};
use auth::Authenticator;
use bus::ChangeBus;

/// `error` and each of its sources, joined by `": "`: the `detail` of a
/// refusal, saying which check failed (docs/design/binary-live-stream.md
/// §5.3; clean-room finding C5). Only for errors that carry no
/// secret and no store detail.
pub(crate) fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        // Some errors repeat their source's text in their own.
        if !text.ends_with(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

/// Whether `error` or one of its causes writes its own source's text in
/// its message, which a reader of [`error_chain`] or of the log's
/// `error.sources` would see twice (bead mimid-hehk.128).
#[cfg(test)]
pub(crate) fn repeats_source(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = error;
    while let Some(cause) = current.source() {
        if current.to_string().contains(&cause.to_string()) {
            return true;
        }
        current = cause;
    }
    false
}

/// The part of a protocol body ([`crate::http::MAX_BODY_LEN`]) kept for
/// the envelope around an MLS object on its way to and from the hub, so
/// that an object of [`MAX_MLS_OBJECT_SIZE`] still fits once wrapped
/// (bead mimid-e64f.18). INVENTED, NOT FROM SPEC.
///
/// The envelopes, in protocol-07 octets beyond the object:
///
/// - `SubmitMessageRequest` (`Send`): 1 (`protocol`) + up to 4 (length
///   of `sendingUri`) + the user URI.
/// - `UpdateRequest` (`Update`): 0; the argument is the whole request.
/// - `FanoutMessage`: 8 (`timestamp`) + 1 (an empty `external_proposals`)
///   for a Commit; 8 for a Proposal and its `more_proposals`, all from
///   the request; 8 + 1 + 99 (`Frank`: 32 + 2 + 1 + a 64-octet Ed25519
///   signature, the hub's only scheme) = 108 for an application message.
///
/// The largest, a `Send`'s, is 5 octets plus the user URI, so 64 KiB
/// covers any user URI shorter than 65 531 octets.
pub const MLS_OBJECT_ENVELOPE_ALLOWANCE: usize = 64 * 1024;

/// `maxMlsObjectSize` (findings log F10): the largest MLS or MIMI
/// structure, in octets, that any operation may carry (decision
/// mimid-1wgh.78, as updated for F10). The protocol routes' body cap
/// ([`crate::http::MAX_BODY_LEN`], 4 MiB) less
/// [`MLS_OBJECT_ENVELOPE_ALLOWANCE`] (64 KiB), 4 128 768 octets, so that
/// an object at the limit passes the relay and its fanout passes
/// `/notify` (bead mimid-e64f.18). INVENTED, NOT FROM SPEC.
pub const MAX_MLS_OBJECT_SIZE: usize = crate::http::MAX_BODY_LEN - MLS_OBJECT_ENVELOPE_ALLOWANCE;

/// The most MLS or MIMI structures one operation carries: `CreateRoom`'s
/// `groupInfo` and `ratchetTree`. The stream's request limit
/// ([`mimid_live::MAX_REQUEST_BYTES`]) fits that many objects of
/// [`MAX_MLS_OBJECT_SIZE`], so the per-object limit is the one a client
/// meets.
pub const MAX_MLS_OBJECTS_PER_CALL: usize = 2;

const _: () =
    assert!(mimid_live::MAX_REQUEST_BYTES >= MAX_MLS_OBJECTS_PER_CALL * MAX_MLS_OBJECT_SIZE);

/// The path of the asset server after the base URL: where an upload is
/// served ([`blobs`]), `{blobId}` its id. The path is mimid's own.
pub const ASSET_URL_TEMPLATE: &str = "/assets/{blobId}";

/// The MLS cipher suites accepted in KeyPackages and new rooms: suite 1
/// only (decision mimid-1wgh.23).
pub const CIPHER_SUITES: [u16; 1] = [1];

/// `maxKeyPackageLifetime` (docs/design/binary-live-stream.md §4.2;
/// clean-room finding C4): the longest leaf node lifetime, in seconds,
/// that `PublishKeyPackage` accepts, which is
/// [`mimi_mls::wire::MAX_KEY_PACKAGE_LIFETIME_SECONDS`] (365 days and one
/// hour; decision mimid-1wgh.7.25).
pub const MAX_KEY_PACKAGE_LIFETIME: u64 = mimi_mls::wire::MAX_KEY_PACKAGE_LIFETIME_SECONDS;

/// The default `maxKeyPackages`, used when the config file sets none.
/// INVENTED VALUE, NOT FROM SPEC: docs/design/binary-live-stream.md §4.2
/// leaves the number to the provider. Mark chose 97, the largest prime below
/// 100 (mimid-1wgh.11.2).
pub const DEFAULT_MAX_KEY_PACKAGES: u64 = 97;

/// How many uploads one account may have in flight at once. RFC 8620
/// §2's suggested minimum for `maxConcurrentUpload`, which the limit was
/// when uploads were also JMAP's.
pub const MAX_CONCURRENT_UPLOAD: usize = 4;

/// The `retryAfter`, in seconds, of the `rateLimited` that refuses an
/// upload over [`MAX_CONCURRENT_UPLOAD`]. INVENTED VALUE, NOT FROM SPEC:
/// docs/design/binary-live-stream.md §5.6 says the refusal SHOULD carry
/// one and leaves its value to the provider. One second is the wait
/// mimid's agent chooses when none is given, so the value changes
/// nothing for it (bead mimid-1wgh.177.1.27).
pub const UPLOAD_RETRY_AFTER: u64 = 1;

/// A refused operation: its code (a `mimid_live::code`, the name of the
/// draft-atwood-jmap-chat-mimi-00 method-level error it was defined as;
/// decision mimid-1wgh.79), a description saying which check failed
/// (clean-room finding C5), and for `rateLimited` the seconds to wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpError {
    pub(crate) code: &'static str,
    pub(crate) description: Option<String>,
    pub(crate) retry_after: Option<u64>,
}

impl OpError {
    fn new(code: &'static str, description: Option<String>) -> Self {
        Self {
            code,
            description,
            retry_after: None,
        }
    }

    /// `invalidArguments`, saying why.
    pub(crate) fn invalid_arguments(why: impl Into<String>) -> Self {
        Self::new(mimid_live::code::INVALID_ARGUMENTS, Some(why.into()))
    }

    /// `serverFail`, with a description that carries no store detail.
    pub(crate) fn server_fail(description: impl Into<String>) -> Self {
        Self::new(mimid_live::code::SERVER_FAIL, Some(description.into()))
    }

    /// `serverUnavailable`, with a description.
    pub(crate) fn server_unavailable(description: impl Into<String>) -> Self {
        Self::new(
            mimid_live::code::SERVER_UNAVAILABLE,
            Some(description.into()),
        )
    }

    /// `tooLarge` with `id`, saying what was too large (a GroupInfo too
    /// large to send, decision mimid-1wgh.81).
    pub(crate) fn too_large(description: impl Into<String>) -> Self {
        Self::new(mimid_live::code::TOO_LARGE, Some(description.into()))
    }

    /// `overQuota`, saying which limit of the account is reached.
    pub(crate) fn over_quota(description: impl Into<String>) -> Self {
        Self::new("overQuota", Some(description.into()))
    }

    /// `forbidden`.
    pub(crate) fn forbidden() -> Self {
        Self::new(mimid_live::code::FORBIDDEN, None)
    }

    /// `rateLimited`, to be tried again after `retry_after` seconds.
    pub(crate) fn rate_limited(retry_after: u64) -> Self {
        Self {
            retry_after: Some(retry_after),
            ..Self::new(mimid_live::code::RATE_LIMITED, None)
        }
    }
}

/// A refused record operation (`PublishKeyPackage`, the Consent
/// operations, `SetChatAccepted`): its code and, where they say more,
/// the properties it refused, the record it collides with and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) code: String,
    pub(crate) properties: Option<Vec<String>>,
    pub(crate) existing_id: Option<String>,
    pub(crate) description: Option<String>,
}

impl Refusal {
    /// A refusal of `code` with nothing more.
    pub(crate) fn new(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            properties: None,
            existing_id: None,
            description: None,
        }
    }

    /// This refusal, naming `properties`.
    #[must_use]
    pub(crate) fn with_properties(mut self, properties: &[&str]) -> Self {
        self.properties = Some(properties.iter().map(|p| (*p).to_owned()).collect());
        self
    }

    /// This refusal, saying `description`.
    #[must_use]
    pub(crate) fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// Settings of the stream endpoint.
#[derive(Clone)]
#[non_exhaustive]
pub struct StreamOptions {
    /// `maxKeyPackages` (docs/design/binary-live-stream.md §4.2), stated in
    /// `ProviderHello`.
    pub max_key_packages: u64,
    /// Becomes `true` when the server starts shutting down: open
    /// connections then end, so a graceful shutdown does not wait on them
    /// forever. `None`: they end only when their clients leave.
    pub stop: Option<tokio::sync::watch::Receiver<bool>>,
    /// The clock that stamps uploads with their time (and so their
    /// expiry, [`blobs::BlobSweeper`]) and tokens with their last use.
    /// The system clock by default.
    pub clock: Arc<dyn Clock>,
    /// The configured limits every upload is checked against;
    /// [`BlobQuota::default`] by default. The live stream holds each
    /// account to the smaller of `max_bytes` and its share of the free
    /// disk space, as the blob sweep last rechecked it
    /// ([`Store::effective_blob_quota`]; bead mimid-hehk.306);
    /// `max_len` and `max_count` apply as configured.
    pub blob_quota: BlobQuota,
    /// How long, in seconds, a blob stays at the asset server after its
    /// upload, stated as `ProviderHello`'s `assetLifetime`. It states
    /// what a [`blobs::BlobSweeper`] enforces, so whoever runs the
    /// sweeper sets it to the sweeper's lifetime; the router does not
    /// sweep. `None` (the default): left out, as for a server that
    /// deletes nothing.
    pub asset_lifetime: Option<u64>,
    /// How long, in seconds, the server keeps a Message after storing it,
    /// stated as `ProviderHello`'s `messageRetention` (decision
    /// mimid-1wgh.82). It states what a
    /// [`crate::retention::MessageSweeper`] enforces, so whoever runs the
    /// sweeper sets it to the sweeper's retention; the router does not
    /// sweep. `None` (the default): left out, as for a server that keeps
    /// Messages forever.
    pub message_retention: Option<u64>,
    /// The per-account limit on `FetchKeyMaterial` ([`rate`]; bead
    /// mimid-e64f.21), or `None` for none.
    /// [`rate::DEFAULT_KEY_MATERIAL_LIMIT`] by default.
    pub key_material_limit: Option<rate::RateLimit>,
    /// The keepalive pair the provider offers in its `ProviderHello`:
    /// the shortest probe interval it answers and the longest idle it
    /// tolerates (draft-atwood-mimi-keepalive-00 §4.1; decision
    /// mimid-1wgh.137). What the provider offers, not what it enforces:
    /// it probes a connection on the pair that connection's `ClientHello`
    /// stated, and falls back to this one for a client that stated
    /// neither. [`mimid_live::Keepalive::default`] by default; a test
    /// sets it short.
    pub live_keepalive: Keepalive,
    /// The local accounts' admission queues (`crate::admission::Accounts`;
    /// bead mimid-1wgh.6.95): every request but `Subscribe`, `Barrier`
    /// and `Upload` waits for one of its account's places, and is refused
    /// `rateLimited` with `retryAfter` when the account's queue is over
    /// its delay target or its ceiling. Under
    /// [`crate::admission::AdmissionLimits::default`] by default; shared,
    /// so that a test can take an account's places.
    pub admission: Arc<crate::admission::Accounts>,
}

impl std::fmt::Debug for StreamOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamOptions")
            .field("max_key_packages", &self.max_key_packages)
            .field("stop", &self.stop)
            .field("blob_quota", &self.blob_quota)
            .field("asset_lifetime", &self.asset_lifetime)
            .field("message_retention", &self.message_retention)
            .field("key_material_limit", &self.key_material_limit)
            .field("live_keepalive", &self.live_keepalive)
            .field("admission", &self.admission)
            .finish_non_exhaustive()
    }
}

impl Default for StreamOptions {
    fn default() -> Self {
        Self {
            max_key_packages: DEFAULT_MAX_KEY_PACKAGES,
            stop: None,
            clock: Arc::new(SystemClock),
            blob_quota: BlobQuota::default(),
            asset_lifetime: None,
            message_retention: None,
            key_material_limit: Some(rate::DEFAULT_KEY_MATERIAL_LIMIT),
            live_keepalive: Keepalive::default(),
            admission: Arc::new(crate::admission::Accounts::new(
                crate::admission::AdmissionLimits::default(),
            )),
        }
    }
}

/// Counts each account's requests in flight of one kind.
#[derive(Debug, Clone)]
pub(crate) struct InFlight {
    counts: Arc<Mutex<HashMap<String, usize>>>,
    limit: usize,
}

impl InFlight {
    /// A counter admitting at most `limit` requests per account.
    pub(crate) fn with_limit(limit: usize) -> Self {
        Self {
            counts: Arc::default(),
            limit,
        }
    }

    /// Admits one more request for `account_id`, or `None` if it already
    /// has the limit in flight. The request stays counted until the guard
    /// is dropped.
    pub(crate) fn admit(&self, account_id: &str) -> Option<InFlightGuard> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(account_id.to_owned()).or_default();
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        Some(InFlightGuard {
            in_flight: self.clone(),
            account_id: account_id.to_owned(),
        })
    }
}

/// One admitted request; see [`InFlight::admit`].
pub(crate) struct InFlightGuard {
    in_flight: InFlight,
    account_id: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut counts = self
            .in_flight
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.account_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.account_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bead mimid-hehk.236: an account may hold
    /// [`MAX_CONCURRENT_UPLOAD`] uploads at once, the next one is refused,
    /// and each place comes back when its guard drops, whether the upload
    /// finished or failed. One account's full count does not touch
    /// another's.
    #[test]
    fn upload_places_are_limited_per_account_and_come_back_when_guards_drop() {
        let uploads = InFlight::with_limit(MAX_CONCURRENT_UPLOAD);
        let mut alice = Vec::new();
        for _ in 0..MAX_CONCURRENT_UPLOAD {
            alice.push(uploads.admit("alice").expect("within the limit"));
        }
        assert!(uploads.admit("alice").is_none(), "at the limit");
        assert!(uploads.admit("bob").is_some(), "another account");

        drop(alice.pop());
        assert!(
            uploads.admit("alice").is_some(),
            "a finished upload's guard released its place"
        );

        let failed = uploads.admit("alice").expect("one place free");
        drop(failed);
        assert!(
            uploads.admit("alice").is_some(),
            "a failed upload's guard released its place"
        );
    }
}

/// Tests only: where the requests of one connection have got to, so that
/// a test can wait for the server's progress instead of a clock (bead
/// mimid-hehk.54).
#[cfg(test)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RequestProgress {
    /// Requests that reached the outstanding-limit check.
    pub(crate) read: usize,
    /// Request tasks that began handing their answer to the writer.
    pub(crate) sending: usize,
    /// Answers the writer's queue accepted, after the request's
    /// outstanding place was released.
    pub(crate) queued: usize,
    /// Requests refused by the outstanding limit.
    pub(crate) refused: usize,
}

/// The state the stream routes share.
#[derive(Clone)]
struct StreamState(Arc<Inner>);

struct Inner {
    authenticator: Authenticator,
    projection: Arc<projection::Projection>,
    bus: ChangeBus,
    key_packages: Option<Arc<crate::follower::key_packages::KeyPackages>>,
    store: Store,
    stop: Option<tokio::sync::watch::Receiver<bool>>,
    /// This server's base URL, for its own asset URLs.
    base_url: BaseUrl,
    /// The hub, for attachment fetches ([`blobs`]).
    hub: Arc<Hub>,
    /// Uploads in flight per account ([`MAX_CONCURRENT_UPLOAD`]).
    uploads: InFlight,
    /// Stamps uploads.
    clock: Arc<dyn Clock>,
    /// Limits uploads.
    blob_quota: BlobQuota,
    /// The follower, for the operations.
    follower: Arc<Follower>,
    /// `maxKeyPackages`.
    max_key_packages: u64,
    /// The hub's ExternalSender, TLS-encoded (`hubSender`).
    hub_sender: Vec<u8>,
    /// `assetLifetime`.
    asset_lifetime: Option<u64>,
    /// `messageRetention`.
    message_retention: Option<u64>,
    /// The `FetchKeyMaterial` limit.
    key_material_limiter: Option<rate::RateLimiter>,
    /// The keepalive pair the stream offers
    /// ([`StreamOptions::live_keepalive`]).
    live_keepalive: Keepalive,
    /// The local accounts' admission ([`StreamOptions::admission`]).
    admission: Arc<crate::admission::Accounts>,
    /// Tests only: for each change-bus wake-up of a subscribed connection,
    /// in order, whether it ran the delivery step.
    #[cfg(test)]
    woken: tokio::sync::watch::Sender<Vec<bool>>,
    /// Tests only: the progress of requests on each connection.
    #[cfg(test)]
    requests: tokio::sync::watch::Sender<RequestProgress>,
}

/// Builds the stream router for a server reachable at `base_url`, to be
/// merged into the protocol router. It authenticates against `store` for
/// users of the hub's domain, and starts forwarding the follower's stored
/// events to the change bus.
///
/// # Errors
///
/// Returns the error of [`Hub::hub_sender`].
///
/// # Panics
///
/// Panics if called outside a Tokio runtime, since it spawns the
/// forwarding task.
pub fn router(
    base_url: &BaseUrl,
    store: Store,
    hub: Arc<Hub>,
    follower: Arc<Follower>,
    options: StreamOptions,
) -> Result<Router, HubError> {
    Ok(routes(state(base_url, store, hub, follower, options)?))
}

/// The routes of [`router`] over `state`.
fn routes(state: StreamState) -> Router {
    Router::new()
        .route(mimid_live::PATH, get(connection::get_live))
        .route("/assets/{blobId}", get(blobs::asset))
        .with_state(state)
}

/// The state of [`router`], which starts the forwarding tasks.
fn state(
    base_url: &BaseUrl,
    store: Store,
    hub: Arc<Hub>,
    follower: Arc<Follower>,
    options: StreamOptions,
) -> Result<StreamState, HubError> {
    let hub_sender = hub.hub_sender()?;
    let bus = ChangeBus::new();
    bus.forward(follower.subscribe());
    bus.forward_membership(follower.subscribe_membership());
    bus.forward_consent(follower.subscribe_consent());
    let key_packages = follower.key_packages().cloned();
    if let Some(key_packages) = &key_packages {
        bus.forward_key_packages(key_packages.subscribe_changes());
    }
    let authenticator = Authenticator::new(store.clone(), hub.domain().clone())
        .with_clock(Arc::clone(&options.clock));
    let projection = Arc::new(projection::Projection::new(store.clone(), Arc::clone(&hub)));
    let key_material_limiter = options
        .key_material_limit
        .filter(|limit| limit.burst > 0)
        .map(|limit| rate::RateLimiter::new(limit, Arc::clone(&options.clock)));
    Ok(StreamState(Arc::new(Inner {
        authenticator,
        projection,
        bus,
        key_packages,
        store,
        stop: options.stop,
        base_url: base_url.clone(),
        hub: Arc::clone(&hub),
        uploads: InFlight::with_limit(MAX_CONCURRENT_UPLOAD),
        clock: options.clock,
        blob_quota: options.blob_quota,
        follower,
        max_key_packages: options.max_key_packages,
        hub_sender,
        asset_lifetime: options.asset_lifetime,
        message_retention: options.message_retention,
        key_material_limiter,
        live_keepalive: options.live_keepalive,
        admission: options.admission,
        #[cfg(test)]
        woken: tokio::sync::watch::Sender::new(Vec::new()),
        #[cfg(test)]
        requests: tokio::sync::watch::Sender::new(RequestProgress::default()),
    })))
}
