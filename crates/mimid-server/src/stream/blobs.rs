//! Uploads, the asset server and attachment fetches (bead mimid-1wgh.14).
//!
//! - `Upload` (`upload_core`): stores the octets as a blob of the
//!   account, with the given media type (`application/octet-stream` when
//!   there is none), and answers its id and its URL at the asset server.
//! - `GET /assets/{blobId}`: the asset server (the path is mimid's own;
//!   [`super::ASSET_URL_TEMPLATE`]). No authentication: the blob id, 128
//!   random bits, is the capability, and the content is ciphertext the
//!   client encrypted. Served as `application/octet-stream` with
//!   `X-Content-Type-Options: nosniff` and no CORS headers. An unknown or
//!   deleted id is `404` with an RFC 7807 `about:blank` problem body.
//! - `FetchAsset` (`fetch_asset_core`): a user's fetch of an attachment,
//!   which may live at any provider. Only for a current member of a room
//!   this provider follows (else `notFound`, as for an unknown room;
//!   docs/design/binary-live-stream.md §12.2: "The provider MUST refuse a
//!   `room` for which the account has no Chat, or whose Chat is
//!   unbound"). This server's own asset URL
//!   (`{base}/assets/{blobId}`) is served from the store. Any other URL
//!   goes through the room's hub: when this server is the hub, after
//!   [`crate::hub::assets::check_url`], as for a peer's proxyDownload;
//!   when a peer is, by a provider-authenticated protocol-07 §5.10.2
//!   proxyDownload to it ([`crate::peer::PeerClient::proxy_download`]).
//!   At most [`MAX_FETCH_ASSET_LEN`] octets, so the answer is one
//!   live-stream frame; proxyDownload keeps
//!   [`crate::hub::assets::MAX_ASSET_LEN`].
//!
//! The asset server streams the blob's file (`crate::store::Store::open_asset`);
//! `FetchAsset` reads it whole, since its answer is one stream message.
//! A blob whose row or file is gone is `404`, never `500`.
//!
//! [`BlobSweeper`] deletes every blob a lifetime after its upload, by its
//! file's mtime (decision mimid-1wgh.67; bead mimid-1wgh.14.8), every
//! [`BLOB_SWEEP_INTERVAL`]; then the asset server and `FetchAsset` answer
//! as for an id never issued.
//!
//! A refusal's code (decision mimid-1wgh.79):
//!
//! | Refusal | Code |
//! |---|---|
//! | upload over [`MAX_BLOB_LEN`] | `tooLarge` |
//! | more than [`super::MAX_CONCURRENT_UPLOAD`] uploads in flight | `rateLimited`, `retryAfter` [`super::UPLOAD_RETRY_AFTER`] |
//! | account quota ([`crate::store::BlobQuota`], `StreamOptions::blob_quota`) | `overQuota` |
//! | media type too long | `invalidArguments` |
//! | not a member, no such asset | `notFound` |
//! | the asset is larger than [`MAX_FETCH_ASSET_LEN`] | `tooLarge` |
//! | the asset's hub refused it | `forbidden` |
//! | the asset's provider or the peer hub failed | `serverUnavailable` |
//!
//! # Limitations
//!
//! - A blob is deleted a fixed lifetime after upload ([`BlobSweeper`];
//!   decision mimid-1wgh.67), whether or not a message still names it. An
//!   expired blob may be served for up to [`BLOB_SWEEP_INTERVAL`] longer,
//!   and counts against the quota until then.
//! - `/assets` sets no caching headers and has no rate limit; anyone who
//!   learns an asset URL can fetch it.
//! - `FetchAsset` checks room membership from the follower's records only,
//!   not the room's participant list, and caches nothing. A peer hub's
//!   `Content-Type` is not passed on.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tokio_util::io::ReaderStream;

use super::StreamState;
use super::auth::Account;
use crate::config::Domain;
use crate::hub::assets::local_asset_id;
use crate::hub::{Clock, HubError};
use crate::peer::{PeerError, RejectionFields};
use crate::store::{BlobError, BlobId};

pub use crate::store::MAX_BLOB_LEN;

/// The largest `data` a `FetchAsset` answer may carry: the live stream's
/// frame limit ([`mimid_live::MAX_MESSAGE_BYTES`]) less the largest
/// CBOR envelope around it ([`FETCH_ASSET_ENVELOPE_BYTES`]), so the
/// answer is one frame the agent accepts. INVENTED, NOT FROM SPEC (bead
/// mimid-hehk.305).
pub const MAX_FETCH_ASSET_LEN: usize = mimid_live::MAX_MESSAGE_BYTES - FETCH_ASSET_ENVELOPE_BYTES;

/// The largest CBOR envelope of a `FetchAsset` `Ack` around its `data`
/// byte string, in octets: a four-member map (1), `"v": 2` (3),
/// `"t": "Ack"` (6), `"id": u64::MAX` (3 + 9), and `"data"` with a
/// four-octet byte-string length (5 + 5). A `data` at
/// [`MAX_FETCH_ASSET_LEN`] is far below 2^32 and above 65 535, so its
/// length takes exactly four octets.
pub const FETCH_ASSET_ENVELOPE_BYTES: usize = 1 + 3 + 6 + 12 + 10;

/// How often [`BlobSweeper::spawn`] deletes expired blobs. INVENTED,
/// NOT FROM SPEC (decision mimid-1wgh.67).
pub const BLOB_SWEEP_INTERVAL: Duration = Duration::from_secs(600);

/// How much of a blob's file the asset server reads at a time, in
/// octets. INVENTED, NOT FROM SPEC.
const ASSET_CHUNK: usize = 64 * 1024;

/// The type the asset server serves everything as.
const OCTET_STREAM: &str = "application/octet-stream";

const NOSNIFF: (HeaderName, HeaderValue) = (
    HeaderName::from_static("x-content-type-options"),
    HeaderValue::from_static("nosniff"),
);

/// An RFC 7807 §4.2 `about:blank` problem response.
fn blank_problem(status: StatusCode) -> Response {
    tracing::debug!(status = status.as_u16(), "asset request refused");
    let mut body = serde_json::Map::new();
    body.insert("type".to_owned(), "about:blank".into());
    body.insert(
        "title".to_owned(),
        status.canonical_reason().unwrap_or_default().into(),
    );
    body.insert("status".to_owned(), status.as_u16().into());
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        )],
        serde_json::Value::Object(body).to_string(),
    )
        .into_response()
}

/// Logs a store failure once, here.
fn log_store_failed(error: &(dyn std::error::Error + 'static)) {
    tracing::error!(
        name: "blob_store_failed",
        error,
        "blob request failed: store error"
    );
}

/// A refused upload or fetch: its code (decision mimid-1wgh.79) and which
/// check failed (clean-room finding C5).
pub(super) struct Refused {
    /// The stream's code.
    pub(super) code: &'static str,
    /// Which check failed, for the `Error`'s `detail`.
    pub(super) detail: Option<String>,
}

impl Refused {
    fn new(code: &'static str) -> Self {
        Self { code, detail: None }
    }

    fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    fn store(error: &(dyn std::error::Error + 'static)) -> Self {
        log_store_failed(error);
        Self::new("serverFail")
    }
}

/// Stores the upload `body` of type `media_type` for `account`: the
/// blob's id. The caller has admitted the upload against
/// [`super::MAX_CONCURRENT_UPLOAD`].
pub(super) async fn upload_core(
    state: &StreamState,
    account: &Account,
    media_type: &str,
    body: &[u8],
) -> Result<String, Refused> {
    let stored = state
        .0
        .store
        .insert_blob(
            account.account_id(),
            media_type,
            body,
            state.0.clock.now_ms(),
            // The configured quota, lowered to this account's share of
            // the free disk space as the blob sweep last found it
            // (bead mimid-hehk.306).
            state.0.store.effective_blob_quota(state.0.blob_quota),
        )
        .await;
    let blob_id = match stored {
        Ok(blob_id) => blob_id,
        Err(BlobError::TooLarge { .. }) => {
            return Err(
                Refused::new("tooLarge").with_detail("the blob is larger than maxSizeUpload")
            );
        }
        Err(BlobError::OverQuota) => {
            return Err(Refused::new("overQuota").with_detail("the account's blob quota is full"));
        }
        Err(BlobError::MediaTypeTooLong) => {
            return Err(Refused::new("invalidArguments").with_detail("the media type is too long"));
        }
        Err(error) => return Err(Refused::store(&error)),
    };
    tracing::debug!(
        account_id = account.account_id(),
        blob_id = %blob_id,
        size = body.len(),
        "blob uploaded"
    );
    Ok(blob_id.to_string())
}

/// `GET /assets/{blobId}`: the asset server (see the module
/// documentation).
pub(super) async fn asset(
    State(state): State<StreamState>,
    Path(blob_id): Path<String>,
) -> Response {
    let Ok(blob_id) = BlobId::parse(&blob_id) else {
        return blank_problem(StatusCode::NOT_FOUND);
    };
    match state.0.store.open_asset(&blob_id).await {
        // Streamed from the file, in ASSET_CHUNK pieces; the length is
        // the file's, so the response carries Content-Length as when the
        // body was read whole.
        Ok(Some(file)) => (
            [
                (header::CONTENT_TYPE, HeaderValue::from_static(OCTET_STREAM)),
                (header::CONTENT_LENGTH, HeaderValue::from(file.len())),
                NOSNIFF,
            ],
            Body::from_stream(ReaderStream::with_capacity(file.into_file(), ASSET_CHUNK)),
        )
            .into_response(),
        Ok(None) => blank_problem(StatusCode::NOT_FOUND),
        Err(error) => {
            log_store_failed(&error);
            blank_problem(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// Fetches the attachment at `url` for a message of `room` for
/// `account`: this server's own asset from the store, anything else
/// through the room's hub.
#[tracing::instrument(name = "asset_fetch", skip_all, fields(room_id = room))]
pub(super) async fn fetch_asset_core(
    state: &StreamState,
    account: &Account,
    room: &str,
    url: &str,
) -> Result<Vec<u8>, Refused> {
    let inner = &state.0;
    // Only for a member of a room this provider follows
    // (docs/design/binary-live-stream.md §12.2: "The provider MUST refuse
    // a `room` for which the account has no Chat, or whose Chat is
    // unbound"). A room the user is not in looks like one this provider does
    // not know.
    let access = match inner
        .store
        .follower_room_access(room, account.user().as_str())
        .await
    {
        Ok(Some(access)) if access.member => access,
        Ok(_) => {
            return Err(refused(
                StatusCode::NOT_FOUND,
                "no-such-room",
                "not a member of a followed room",
            ));
        }
        Err(error) => return Err(Refused::store(&error)),
    };
    // This server's own asset is read from the store; anything else goes
    // through the room's hub.
    if let Some(blob_id) = local_asset_id(&inner.base_url, url) {
        return match inner.store.asset(&blob_id).await {
            Ok(Some(bytes)) if bytes.len() > MAX_FETCH_ASSET_LEN => Err(too_large()),
            Ok(Some(bytes)) => Ok(bytes),
            Ok(None) => Err(refused(
                StatusCode::NOT_FOUND,
                "no-such-asset",
                "no such asset",
            )),
            Err(error) => Err(Refused::store(&error)),
        };
    }
    let Ok(hub_domain) = Domain::try_from(access.hub_domain) else {
        tracing::error!(
            name: "asset_bad_hub_domain",
            "stored hub domain of a followed room is not a domain"
        );
        return Err(Refused::new("serverFail"));
    };
    let fetched = if &hub_domain == inner.hub.domain() {
        inner
            .hub
            .fetch_asset_up_to(url, MAX_FETCH_ASSET_LEN)
            .await
            .map(|asset| asset.body)
    } else {
        let Some(peers) = inner.hub.peers() else {
            return Err(refused(
                StatusCode::NOT_IMPLEMENTED,
                "not-implemented",
                "no peer client",
            ));
        };
        match peers
            .proxy_download_up_to(&hub_domain, url, MAX_FETCH_ASSET_LEN)
            .await
        {
            Ok(body) => Ok(body),
            Err(PeerError::ResponseTooLarge) => return Err(too_large()),
            Err(error) => return Err(peer_failed(&hub_domain, &error)),
        }
    };
    fetched.map_err(|error| hub_failed(&error))
}

/// The stream code of a refusal with `status`.
fn code_of(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 => "invalidArguments",
        403 => "forbidden",
        404 => "notFound",
        502 => "serverUnavailable",
        _ => "serverFail",
    }
}

/// A refusal of `FetchAsset`, logged at DEBUG with the status the
/// protocol routes would give it and `why`.
fn refused(status: StatusCode, kind: &str, why: &str) -> Refused {
    tracing::debug!(
        status = status.as_u16(),
        kind,
        reason = why,
        "asset fetch refused"
    );
    Refused::new(code_of(status)).with_detail(why)
}

/// The asset would not fit the `FetchAsset` answer's live-stream frame
/// (bead mimid-hehk.305). The stream stays up; only this request fails.
fn too_large() -> Refused {
    tracing::debug!(
        limit = MAX_FETCH_ASSET_LEN,
        "asset fetch refused: larger than maxMessageBytes"
    );
    Refused::new(mimid_live::code::TOO_LARGE)
        .with_detail("the asset is larger than maxMessageBytes")
}

/// Maps this hub's own fetch failure as the proxyDownload route does
/// (`crate::http`): `403` refused, `404` no such own asset, `502` the
/// asset provider failed.
fn hub_failed(error: &HubError) -> Refused {
    let (status, kind) = match error {
        HubError::AssetRefused(_) => (StatusCode::FORBIDDEN, "asset-refused"),
        HubError::NoSuchAsset => (StatusCode::NOT_FOUND, "no-such-asset"),
        HubError::AssetTooLarge => return too_large(),
        HubError::AssetFetch(_) | HubError::AssetStatus(_) => {
            (StatusCode::BAD_GATEWAY, "asset-provider-failed")
        }
        HubError::NotImplemented(_) => (StatusCode::NOT_IMPLEMENTED, "not-implemented"),
        _ => {
            tracing::error!(
                name: "asset_fetch_failed",
                error = error as &dyn std::error::Error,
                "asset fetch failed"
            );
            return Refused::new("serverFail");
        }
    };
    // The user chose the URL: a refusal or a failing asset provider is
    // the request's outcome, not this server's failure.
    tracing::debug!(
        status = status.as_u16(),
        error = error as &dyn std::error::Error,
        "asset fetch refused"
    );
    Refused::new(code_of(status)).with_detail(kind)
}

/// Maps a failed proxyDownload at the peer hub `hub`: its `403` and
/// `404` pass through, anything else is `502`.
fn peer_failed(hub: &Domain, error: &PeerError) -> Refused {
    let (status, kind) = match error {
        PeerError::Rejected { status: 403, .. } => (StatusCode::FORBIDDEN, "asset-refused"),
        PeerError::Rejected { status: 404, .. } => (StatusCode::NOT_FOUND, "no-such-asset"),
        PeerError::Rejected { .. } | PeerError::ResponseTooLarge => {
            (StatusCode::BAD_GATEWAY, "peer-provider-failed")
        }
        _ => {
            let rejection = RejectionFields::of(error);
            tracing::error!(
                name: "asset_peer_failed",
                peer = %hub,
                error = error as &dyn std::error::Error,
                status = rejection.status,
                "proxyDownload at the room's hub failed"
            );
            return Refused::new("serverUnavailable");
        }
    };
    tracing::debug!(
        peer = %hub,
        status = status.as_u16(),
        error = error as &dyn std::error::Error,
        "proxyDownload at the room's hub refused"
    );
    Refused::new(code_of(status)).with_detail(kind)
}

/// Deletes blobs a lifetime after their upload (decision mimid-1wgh.67;
/// see the module documentation).
pub struct BlobSweeper {
    store: crate::store::Store,
    clock: Arc<dyn Clock>,
    lifetime: Duration,
}

impl std::fmt::Debug for BlobSweeper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobSweeper")
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

impl BlobSweeper {
    /// A sweeper of `store`'s blobs, which deletes each `lifetime` after
    /// its upload by `clock`.
    #[must_use]
    pub fn new(store: crate::store::Store, clock: Arc<dyn Clock>, lifetime: Duration) -> Self {
        Self {
            store,
            clock,
            lifetime,
        }
    }

    /// Deletes every blob whose file's mtime, its upload time, is
    /// `lifetime` or longer ago, and logs how many: one event per sweep,
    /// never one per blob. Rechecks each account's share of the free
    /// disk space ([`crate::store::Store::recheck_blob_quota`]) before
    /// and after, so the upload quota follows the space the deletions
    /// and everything else on the filesystem leave.
    ///
    /// # Errors
    ///
    /// Returns the store's error, already logged; what was deleted before
    /// it stays deleted, and the next sweep tries again. A failed
    /// recheck is logged and leaves the previous share in force.
    pub async fn sweep(&self) -> Result<crate::store::ExpiredBlobs, crate::store::StoreError> {
        let lifetime_ms = u64::try_from(self.lifetime.as_millis()).unwrap_or(u64::MAX);
        // Uploaded at or before now - lifetime: expired. A lifetime longer
        // than the clock's reading expires nothing.
        let cutoff_ms = self
            .clock
            .now_ms()
            .checked_sub(lifetime_ms)
            .map_or(0, |oldest_kept| oldest_kept.saturating_add(1));
        // Before, so a long pass does not leave the configured cap in
        // force meanwhile; after, so the space it frees counts at once.
        self.recheck_quota().await;
        let expired = self.store.expire_blobs(cutoff_ms).await;
        self.recheck_quota().await;
        match expired {
            Ok(expired) if expired.count > 0 => {
                tracing::info!(
                    name: "blob_sweep",
                    count = expired.count,
                    octets = expired.octets,
                    "expired blobs deleted"
                );
                Ok(expired)
            }
            Ok(expired) => {
                tracing::debug!(name: "blob_sweep", count = 0, "no expired blobs");
                Ok(expired)
            }
            Err(error) => {
                tracing::warn!(
                    name: "blob_sweep_failed",
                    error = &error as &dyn std::error::Error,
                    "expired blobs not deleted; the next sweep retries"
                );
                Err(error)
            }
        }
    }

    /// Sweeps now and then every [`BLOB_SWEEP_INTERVAL`], until the task
    /// is aborted.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio runtime.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(BLOB_SWEEP_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                // A failure is logged in sweep and retried next tick.
                let _ = self.sweep().await;
            }
        })
    }

    /// Rechecks the accounts' share of the free space, logging a
    /// failure: the previous share stays in force until the next one.
    async fn recheck_quota(&self) {
        if let Err(error) = self.store.recheck_blob_quota().await {
            tracing::warn!(
                name: "blob_quota_recheck_failed",
                error = &error as &dyn std::error::Error,
                "the blob byte quota keeps its previous share; the next sweep retries"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use mimid_live::{Ack, AckResult, ProviderMessage, VERSION};

    use super::{FETCH_ASSET_ENVELOPE_BYTES, MAX_FETCH_ASSET_LEN};

    fn answer(data: Vec<u8>) -> ProviderMessage {
        ProviderMessage::Ack(Ack {
            v: VERSION,
            id: u64::MAX,
            result: AckResult::FetchAsset { data },
            extra: Vec::new(),
        })
    }

    /// The limit is the frame limit less the answer's envelope, with the
    /// largest request id: an answer at it is exactly one allowed frame,
    /// and one octet more does not fit.
    #[test]
    fn a_fetch_asset_answer_at_the_limit_fills_one_frame() {
        let at = answer(vec![0; MAX_FETCH_ASSET_LEN]).encode();
        assert_eq!(at.len(), mimid_live::MAX_MESSAGE_BYTES);
        assert_eq!(at.len() - MAX_FETCH_ASSET_LEN, FETCH_ASSET_ENVELOPE_BYTES);
        let past = answer(vec![0; MAX_FETCH_ASSET_LEN + 1]).encode();
        assert_eq!(past.len(), mimid_live::MAX_MESSAGE_BYTES + 1);
    }
}
