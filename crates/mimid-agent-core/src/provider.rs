//! The agent's provider client: the operations the agent asks of its own
//! mimid server, over the live stream ([`crate::stream::Stream`]; CBOR
//! over one WebSocket at `<server_url>/mimid/live`;
//! docs/design/binary-live-stream.md), the only protocol between agent
//! and server (decision mimid-1wgh.177). It turns the stream's answers
//! back into protocol-07 terms (a KeyMaterialResponse, an
//! UpdateRoomResponse), so the engine reasons in those, and recognises
//! among the Messages the server stored for the user the ones this agent
//! sent itself ([`Provider::is_own`]), so they are skipped.
//!
//! [`ProviderHandle`] is the part of it that needs no agent: the requests
//! that change no MLS state, outbox or journal, over the same stream, so
//! a caller can make them without the agent's lock (bead
//! mimid-1wgh.177.1.40, invariant I1). The requests that do (`Send`,
//! `Update`, `Unbind`, `SetChatAccepted`, `CreateRoom` and the rest) are
//! [`Provider`]'s only, so the type keeps them under the lock.
//!
//! Attachments, `Upload` and `FetchAsset`, go through the handle only,
//! over the stream's second connection ([`Stream::transfer`]; decision
//! mimid-1wgh.184), so that an answer the agent waits for under its lock
//! does not queue behind a large one.
//!
//! # Limitations
//!
//! - An attachment's transfer is one frame either way: a second
//!   attachment waits behind the first on the connection for
//!   attachments.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mimi_mls::tls_codec::{Deserialize, Serialize, VLBytes};
use mimi_mls::wire::ProposalRef;
use mimi_protocol::{
    FanoutEvent, FanoutMessage, KeyMaterialResponse, UpdateRequest, UpdateResult,
    UpdateRoomResponse, Utf8String,
};
use mimid_live::{AckResult, Op, code};

use crate::AgentError;
use crate::ServerTls;
use crate::agent::ReportOutcome;
use crate::backoff::Backoff;
use crate::hello::SavedHello;
use crate::stream::{Stream, method_error};

/// The `privateMetadata` namespace in which a device records that the
/// user accepted a room (decision mimid-1wgh.63 item 5). INVENTED, NOT
/// FROM SPEC.
pub const ACCEPTED_NAMESPACE: &str = "mimid.reviewcommit.com";

/// How many sent-message digests are kept.
pub(crate) const MAX_SENT: usize = 1024;

/// The largest attachment fetched, in stored octets. INVENTED, NOT FROM
/// SPEC; mimid-server stores blobs up to 16 MiB.
pub const MAX_ASSET_LEN: usize = 16 * 1024 * 1024;

/// How often a request answered `rateLimited` is made again before the
/// error is the caller's (docs/design/binary-live-stream.md §5.6: "A
/// client that receives `rateLimited` waits before it sends the request
/// again: at least `retryAfter` seconds when present"; bead
/// mimid-e64f.21).
/// INVENTED, NOT FROM SPEC, as the two bounds below.
pub(crate) const RATE_LIMITED_RETRIES: u32 = 3;

/// The ceiling of the wait before calling again after a first
/// `rateLimited`; it doubles with each answer in a row.
pub(crate) const RATE_LIMITED_FIRST_WAIT: Duration = Duration::from_secs(1);

/// The longest wait after a `rateLimited`: a longer `retryAfter` is the
/// caller's error at once, not a wait.
pub(crate) const RATE_LIMITED_MAX_WAIT: Duration = Duration::from_secs(30);

/// The schedule of waits after `rateLimited` answers in a row.
const RATE_LIMITED: Backoff = Backoff::new(RATE_LIMITED_FIRST_WAIT, RATE_LIMITED_MAX_WAIT);

/// How long to wait after the `rateLimited` answer number `attempt`
/// (from 0) with `retry_after`, or `None` to give up: the backoff delay
/// ([`crate::backoff`]), or the `retryAfter` if longer.
pub(crate) fn rate_limited_wait(attempt: u32, retry_after: Option<u64>) -> Option<Duration> {
    if attempt >= RATE_LIMITED_RETRIES {
        return None;
    }
    let retry_after = retry_after.map(Duration::from_secs);
    if retry_after.is_some_and(|wait| wait > RATE_LIMITED_MAX_WAIT) {
        return None;
    }
    Some(RATE_LIMITED.delay(attempt.saturating_add(1), retry_after))
}

/// How long the outbox holds back a room whose entry the provider
/// answered `rateLimited` with `retry_after` seconds that the stream did
/// not wait out itself ([`rate_limited_wait`] gave up): the first wait of
/// the `rateLimited` schedule ([`crate::backoff`]), or `retry_after` if
/// longer, so at least `retryAfter` (docs/design/binary-live-stream.md
/// §5.6; bead mimid-xqh1).
pub(crate) fn held_wait(retry_after: u64) -> Duration {
    RATE_LIMITED.delay(1, Some(Duration::from_secs(retry_after)))
}

/// A deterministic 64-bit digest of an MLSMessage's bytes: SipHash with
/// fixed keys, the same in every run. Enough to recognise one's own
/// messages among a room's.
pub(crate) fn digest(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    #[allow(deprecated, reason = "SipHasher's fixed keys are what is wanted")]
    let mut hasher = std::hash::SipHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// The hub's ExternalSender (RFC 9420 §12.1.8.1): an Ed25519 key and a
/// BasicCredential identity, the provider URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HubSender {
    pub signature_key: [u8; 32],
    pub identity: String,
}

/// One Chat of the account with a room (docs/design/binary-live-stream.md
/// §8.1), and whether a device of the user recorded the room as
/// accepted (decision mimid-1wgh.63).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnChat {
    /// The Chat's id.
    pub id: String,
    /// The room.
    pub room: String,
    /// Whether this user is a current member of the room (`bound` in
    /// `ChatEntry`): an unbound Chat is left behind after a leave or
    /// removal and is no evidence of a live room.
    pub bound: bool,
    /// `{"accepted": true}` in [`ACCEPTED_NAMESPACE`].
    pub accepted: bool,
}

/// An account's keyMaterial consent policy (decision mimid-1wgh.369).
/// INVENTED, NOT FROM SPEC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConsentMode {
    /// Only an explicit grant lets a requester fetch the account's
    /// KeyPackages. The default.
    #[default]
    Explicit,
    /// A requester may fetch them unless a matching revoke exists.
    Implicit,
}

impl ConsentMode {
    /// The value on the live stream and in the service command.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Implicit => "implicit",
        }
    }

    /// Parses a mode name; anything else is `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "explicit" => Some(Self::Explicit),
            "implicit" => Some(Self::Implicit),
            _ => None,
        }
    }
}

impl std::fmt::Display for ConsentMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One Consent record of the account (docs/design/binary-live-stream.md
/// §11.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRecord {
    /// The record's id.
    pub id: String,
    /// The user asking to fetch KeyPackages.
    pub requester: String,
    /// The user whose KeyPackages they are.
    pub target: String,
    /// The room the consent is for, or `None` for any room.
    pub room: Option<String>,
    /// `grant`, `revoke`, or `None` before a decision.
    pub decision: Option<String>,
    /// Whether a request is pending.
    pub requested: bool,
}

/// What the provider answered for a message the hub accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Accepted {
    /// The hub's acceptance time, milliseconds.
    pub accepted_at: u64,
    /// The ids of the Messages the server stored for it in the account
    /// (findings log F18); empty when it names none.
    pub message_ids: Vec<String>,
}

/// One stored Message as the agent reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fetched {
    /// The Message id.
    pub id: String,
    /// The id of its Chat.
    pub chat: String,
    /// The FanoutMessage.
    pub body: Vec<u8>,
}

/// The octets of a TLS-encoded SignaturePublicKey (RFC 9420 §5.1.1), as a
/// Client record carries it.
fn signature_key_octets(what: &str, encoded: &[u8]) -> Result<Vec<u8>, AgentError> {
    VLBytes::tls_deserialize_exact(encoded)
        .map(|key| key.as_slice().to_vec())
        .map_err(|e| AgentError::malformed(what, format!("signatureKey: {e:?}")))
}

/// The hub's ExternalSender from its TLS encoding, as `ProviderHello`
/// carries it.
pub(crate) fn parse_hub_sender_bytes(bytes: &[u8]) -> Result<HubSender, String> {
    let mut reader = bytes;
    let key = VLBytes::tls_deserialize(&mut reader)
        .map_err(|e| format!("hubSender signature key: {e:?}"))?;
    let signature_key = <[u8; 32]>::try_from(key.as_slice())
        .map_err(|_| "hubSender signature key is not 32 octets".to_owned())?;
    let mut reader = reader
        .strip_prefix(&[0x00, 0x01][..])
        .ok_or_else(|| "hubSender credential is not a BasicCredential".to_owned())?;
    let identity =
        VLBytes::tls_deserialize(&mut reader).map_err(|e| format!("hubSender identity: {e:?}"))?;
    Ok(HubSender {
        signature_key,
        identity: String::from_utf8(identity.as_slice().to_vec())
            .map_err(|_| "hubSender identity is not UTF-8".to_owned())?,
    })
}

/// The digests of the MLSMessages this agent sent, so its own come back
/// recognised.
#[derive(Default)]
struct Sent(Mutex<Vec<u64>>);

impl Sent {
    fn remember(&self, message: &impl Serialize) {
        if let Ok(bytes) = message.tls_serialize_detached() {
            let mut sent = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            sent.push(digest(&bytes));
            let excess = sent.len().saturating_sub(MAX_SENT);
            sent.drain(..excess);
        }
    }

    fn digests(&self) -> Vec<u64> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn restore(&self, digests: &[u64]) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = digests.to_vec();
    }

    fn is_own(&self, body: &[u8]) -> bool {
        let Ok(fanouts) = FanoutMessage::decode_all(body) else {
            return false;
        };
        let sent = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        fanouts.iter().any(|fanout| {
            let message = match &fanout.event {
                FanoutEvent::Application { message, .. }
                | FanoutEvent::Commit { message, .. }
                | FanoutEvent::Proposal { message, .. } => message,
                FanoutEvent::Welcome { .. } => return false,
            };
            message
                .tls_serialize_detached()
                .is_ok_and(|bytes| sent.contains(&digest(&bytes)))
        })
    }
}

/// The provider client: the stream and what it keeps beside it.
pub(crate) struct Provider {
    handle: ProviderHandle,
    sent: Sent,
}

/// The requests to the agent's provider that change no MLS state, no
/// outbox and no journal, which a caller may make without holding the
/// agent ([`crate::Agent::provider_handle`]; bead mimid-1wgh.177.1.40,
/// invariant I1). A clone shares the agent's live stream: its answers are
/// matched to their requests by id, so a call through the handle and one
/// the agent makes at the same time each get their own. Once the agent is
/// closed ([`crate::Agent::close`]) every call fails.
///
/// What a call returns is a snapshot of the provider's state when it
/// answered; the agent applies it against its own state under its lock
/// ([`crate::Agent::set_chats`], [`crate::Agent::apply_key_package_list`],
/// [`crate::Agent::record_published`]).
#[derive(Clone)]
pub struct ProviderHandle {
    inner: Arc<HandleInner>,
}

/// What the clones of a [`ProviderHandle`] share: the stream, whose
/// second connection carries attachments (decision mimid-1wgh.184).
struct HandleInner {
    stream: Stream,
    /// How many KeyPackages were published through this handle and
    /// answered: each one's [`PublishedKeyPackage::sequence`], and the
    /// value a [`KeyPackageList`] notes before it is asked for.
    published: AtomicU64,
}

impl std::fmt::Debug for ProviderHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderHandle")
            .field("user_uri", &self.inner.stream.hello().user_uri)
            .finish_non_exhaustive()
    }
}

/// The account's Chats as `ListChats` gave them
/// ([`ProviderHandle::chats`]), for [`crate::Agent::set_chats`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChatList {
    chats: Vec<OwnChat>,
}

impl ChatList {
    /// The Chats, one per room: of a room's Chats, a bound one (a
    /// current membership) first, then one whose room is recorded as
    /// accepted if there is one.
    pub(crate) fn own(&self) -> Vec<OwnChat> {
        let mut chats = self.chats.clone();
        chats.sort_by(|a, b| {
            a.room
                .cmp(&b.room)
                .then(b.bound.cmp(&a.bound))
                .then(b.accepted.cmp(&a.accepted))
        });
        chats.dedup_by(|later, first| later.room == first.room);
        chats
    }

    /// Every Chat, as listed.
    pub(crate) fn all(&self) -> &[OwnChat] {
        &self.chats
    }

    /// Notes that Chat `id`'s room is now recorded as `accepted`, as
    /// this agent just recorded it, so a list kept until the next
    /// `Changed` does not have it recorded again.
    pub(crate) fn set_accepted(&mut self, id: &str, accepted: bool) {
        for chat in self.chats.iter_mut().filter(|chat| chat.id == id) {
            chat.accepted = accepted;
        }
    }

    /// How many Chats the account has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.chats.len()
    }

    /// Whether the account has no Chat.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.chats.is_empty()
    }
}

/// The account's KeyPackages as `ListKeyPackages` gave them
/// ([`ProviderHandle::key_package_ids`]), for
/// [`crate::Agent::apply_key_package_list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPackageList {
    /// The KeyPackage state.
    pub(crate) state: String,
    /// The id of each KeyPackage, the unpadded base64url of its
    /// KeyPackageRef.
    pub(crate) ids: Vec<String>,
    /// How many publishes through the handle had been answered before
    /// the list was asked for: a KeyPackage recorded with a
    /// [`PublishedKeyPackage::sequence`] above this may be missing from
    /// the list only because the provider answered the list first
    /// (invariant I3).
    pub(crate) published_before: u64,
}

impl KeyPackageList {
    /// The KeyPackage ids listed.
    #[must_use]
    pub fn ids(&self) -> &[String] {
        &self.ids
    }
}

/// A KeyPackage the provider took ([`ProviderHandle::publish_key_package`]),
/// for [`crate::Agent::record_published`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublishedKeyPackage {
    /// Its id, the unpadded base64url of its KeyPackageRef.
    pub id: String,
    /// Its place among the handle's answered publishes, from 1.
    pub sequence: u64,
}

impl ProviderHandle {
    fn stream(&self) -> &Stream {
        &self.inner.stream
    }

    /// The account's Chats (`ListChats`).
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn chats(&self) -> Result<ChatList, AgentError> {
        match self.stream().ok("Chat/get", Op::ListChats).await? {
            AckResult::ListChats { chats, .. } => Ok(ChatList {
                chats: chats
                    .into_iter()
                    .map(|chat| OwnChat {
                        id: chat.chat_id,
                        room: chat.room,
                        bound: chat.bound,
                        accepted: chat.accepted,
                    })
                    .collect(),
            }),
            other => Err(unexpected("Chat/get", &other)),
        }
    }

    /// The KeyPackage state and the ids of the account's KeyPackages
    /// (`ListKeyPackages`), noting how many publishes through this handle
    /// were answered before it was asked.
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn key_package_ids(&self) -> Result<KeyPackageList, AgentError> {
        let published_before = self.inner.published.load(Ordering::SeqCst);
        match self
            .stream()
            .ok("KeyPackage/get", Op::ListKeyPackages)
            .await?
        {
            AckResult::ListKeyPackages {
                state,
                key_packages,
            } => Ok(KeyPackageList {
                state,
                ids: key_packages
                    .iter()
                    .map(|k| URL_SAFE_NO_PAD.encode(&k.key_package_ref))
                    .collect(),
                published_before,
            }),
            other => Err(unexpected("KeyPackage/get", &other)),
        }
    }

    /// Publishes `key_package` (`PublishKeyPackage`), minted by
    /// [`crate::Agent::mint_key_packages`].
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn publish_key_package(
        &self,
        key_package: &[u8],
    ) -> Result<PublishedKeyPackage, AgentError> {
        let op = Op::PublishKeyPackage {
            key_package: key_package.to_vec(),
            last_resort: None,
        };
        match self.stream().ok("KeyPackage/set", op).await? {
            AckResult::PublishKeyPackage {
                key_package_ref, ..
            } => Ok(PublishedKeyPackage {
                id: URL_SAFE_NO_PAD.encode(key_package_ref),
                sequence: self.inner.published.fetch_add(1, Ordering::SeqCst) + 1,
            }),
            other => Err(unexpected("KeyPackage/set", &other)),
        }
    }

    /// Destroys the account's KeyPackage `id`, the unpadded base64url of
    /// its KeyPackageRef (`DestroyKeyPackage`,
    /// docs/design/binary-live-stream.md §9.3), as
    /// [`crate::Agent::key_packages_expiring`] names it.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for an `id` that is not base64url, and the
    /// errors of reaching the server, and its refusal: `notFound` when the
    /// account no longer has it (handed out, or expired and destroyed).
    pub async fn destroy_key_package(&self, id: &str) -> Result<(), AgentError> {
        let key_package_ref = URL_SAFE_NO_PAD
            .decode(id)
            .map_err(|_| AgentError::Invalid(format!("not a KeyPackage id: {id}")))?;
        let op = Op::DestroyKeyPackage { key_package_ref };
        self.stream().ok("KeyPackage/set", op).await.map(drop)
    }

    /// Fetches the stored octets of the attachment at `url` of a message
    /// of `room` (`FetchAsset`), through the server. They are opened with
    /// [`crate::asset::open`].
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] if the server does not fetch attachments,
    /// [`AgentError::Malformed`] for one over 16 MiB (`MAX_ASSET_LEN`),
    /// and the errors of reaching the server, and its refusal.
    pub async fn fetch_attachment(&self, room: &str, url: &str) -> Result<Vec<u8>, AgentError> {
        const WHAT: &str = "FetchAsset";
        if !self.stream().hello().fetches_assets {
            return Err(AgentError::Invalid(
                "the server does not fetch attachments".to_owned(),
            ));
        }
        let op = Op::FetchAsset {
            room: room.to_owned(),
            url: url.to_owned(),
        };
        let answer = self
            .stream()
            .transfer(WHAT, op)
            .await?
            .map_err(|error| method_error(WHAT, &error))?;
        match answer {
            AckResult::FetchAsset { data } if data.len() > MAX_ASSET_LEN => {
                Err(malformed(WHAT, "the attachment is too large"))
            }
            AckResult::FetchAsset { data } => Ok(data),
            other => Err(unexpected(WHAT, &other)),
        }
    }

    /// Fetches attachment `part` of a message in `room` through the
    /// server, checks it against its contentHash, and decrypts it
    /// ([`crate::asset::open`]). An expired part (mimi-content-10 §4.5
    /// `expires`) is not fetched. What [`crate::Agent::fetch_attachment`]
    /// does, without the agent.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for an expired part, the errors of
    /// [`ProviderHandle::fetch_attachment`], and [`AgentError::Asset`] if
    /// the content does not open.
    pub async fn fetch_part(
        &self,
        room: &str,
        part: &mimi_content::ExternalPart,
    ) -> Result<Vec<u8>, AgentError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if part.expires != 0 && u64::from(part.expires) < now {
            return Err(AgentError::Invalid("the attachment has expired".to_owned()));
        }
        let stored = self.fetch_attachment(room, &part.url).await?;
        Ok(crate::asset::open(part, &stored)?)
    }

    /// Uploads `bytes` (`Upload`): the attachment's URL.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] if the server does not store attachments,
    /// and the errors of reaching the server, and its refusal.
    pub async fn upload(&self, bytes: Vec<u8>) -> Result<String, AgentError> {
        const WHAT: &str = "upload";
        if !self.stream().hello().stores_assets {
            return Err(AgentError::Invalid(
                "the server does not store attachments".to_owned(),
            ));
        }
        let op = Op::Upload {
            data: bytes,
            media_type: Some("application/octet-stream".to_owned()),
        };
        match self
            .stream()
            .transfer(WHAT, op)
            .await?
            .map_err(|error| method_error(WHAT, &error))?
        {
            AckResult::Upload { url, .. } => Ok(url),
            other => Err(unexpected(WHAT, &other)),
        }
    }

    /// Encrypts `attachment` under a key of its own
    /// ([`crate::asset::seal`]) and uploads it ([`ProviderHandle::upload`]),
    /// for [`crate::Agent::send_uploaded_with`]. Its `expires` is the
    /// upload time plus the server's `assetLifetime`, or 0 (never) if the
    /// server states none ([`crate::asset::expiry`]).
    ///
    /// # Errors
    ///
    /// As [`ProviderHandle::upload`], and [`AgentError::Asset`] if it
    /// cannot be sealed.
    pub async fn upload_attachment(
        &self,
        attachment: &crate::OutgoingAttachment,
    ) -> Result<crate::UploadedAttachment, AgentError> {
        let sealed = crate::asset::seal(&attachment.content)?;
        // The upload's answer has no time: the clock before the upload
        // stands for the server's (asset.rs).
        let uploaded_at = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let url = self.upload(sealed.stored.clone()).await?;
        Ok(crate::UploadedAttachment {
            part: sealed.part(
                url,
                attachment.content_type.clone(),
                attachment.filename.clone(),
                String::new(),
                crate::asset::expiry(uploaded_at, self.stream().hello().asset_lifetime),
            ),
        })
    }

    /// The account's Consent records (`ListConsent`).
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn consents(&self) -> Result<Vec<ConsentRecord>, AgentError> {
        match self.stream().ok("Consent/get", Op::ListConsent).await? {
            AckResult::ListConsent { records, .. } => Ok(records
                .into_iter()
                .map(|r| ConsentRecord {
                    id: r.consent_id,
                    requester: r.requester_uri,
                    target: r.target_uri,
                    room: r.room,
                    decision: r.decision,
                    requested: r.requested,
                })
                .collect()),
            other => Err(unexpected("Consent/get", &other)),
        }
    }

    /// The account's keyMaterial consent policy (`GetConsentPolicy`),
    /// bound by the provider to the authenticated account (decision
    /// mimid-1wgh.369).
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal or a mode
    /// outside the protocol's two.
    pub async fn consent_policy(&self) -> Result<ConsentMode, AgentError> {
        const WHAT: &str = "GetConsentPolicy";
        match self.stream().ok(WHAT, Op::GetConsentPolicy).await? {
            AckResult::GetConsentPolicy { consent_mode } => ConsentMode::parse(&consent_mode)
                .ok_or_else(|| malformed(WHAT, format!("unknown consentMode {consent_mode:?}"))),
            other => Err(unexpected(WHAT, &other)),
        }
    }

    /// Sets the account's keyMaterial consent policy
    /// (`SetConsentPolicy`), bound by the provider to the authenticated
    /// account (decision mimid-1wgh.369).
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn set_consent_policy(&self, mode: ConsentMode) -> Result<(), AgentError> {
        const WHAT: &str = "SetConsentPolicy";
        let op = Op::SetConsentPolicy {
            consent_mode: mode.as_str().to_owned(),
        };
        let done = self.stream().ok(WHAT, op).await.map(drop);
        // The next `consents` lists the records again; a mode line is
        // read live, but the notice keeps a front end's view current.
        self.mark_changed(crate::Notice::Consent);
        done
    }

    /// The account's Client records (`ListClients`): id and signature key
    /// octets.
    ///
    /// # Errors
    ///
    /// [`AgentError::Malformed`] for a signature key that does not decode,
    /// and the errors of reaching the server, and its refusal.
    pub async fn clients(&self) -> Result<Vec<(String, Vec<u8>)>, AgentError> {
        const WHAT: &str = "Client/get";
        match self.stream().ok(WHAT, Op::ListClients).await? {
            AckResult::ListClients { clients, .. } => clients
                .into_iter()
                .map(|c| Ok((c.client_id, signature_key_octets(WHAT, &c.signature_key)?)))
                .collect(),
            other => Err(unexpected(WHAT, &other)),
        }
    }

    /// The user's clients as the provider lists them (`ListClients`),
    /// the one whose signature key is `own_signature_key`
    /// ([`crate::Agent::signature_public_key`]) marked as this device
    /// ([`crate::Agent::devices`]).
    ///
    /// # Errors
    ///
    /// As [`ProviderHandle::clients`].
    pub async fn devices(
        &self,
        own_signature_key: &[u8],
    ) -> Result<Vec<crate::Device>, AgentError> {
        Ok(self
            .clients()
            .await?
            .into_iter()
            .map(|(id, signature_key)| crate::Device {
                this_device: signature_key == own_signature_key,
                id,
                signature_key,
            })
            .collect())
    }

    /// Waits until every Message the provider stored before this call is
    /// on its way to the agent's next receive (a `Barrier` on the
    /// subscribed connection, docs/design/binary-live-stream.md §6.8).
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn barrier(&self) -> Result<(), AgentError> {
        self.stream().barrier().await
    }

    /// Whether the provider announced a change to records of `notice`'s
    /// kind since the notice was last taken, clearing it. Every notice is
    /// set when the stream opens and again at each subscription; after
    /// that, by each `Changed` that names the kind
    /// (docs/design/binary-live-stream.md §7). Take it before listing the
    /// kind, and if the list fails, set it again with
    /// [`ProviderHandle::mark_changed`] (bead mimid-1wgh.177.1.40,
    /// invariant I4): a change announced while the list is on its way
    /// sets it again, so the next look lists once more.
    #[must_use]
    pub fn take_changed(&self, notice: crate::Notice) -> bool {
        self.stream().take_changed(notice)
    }

    /// Sets the notice of `notice`'s kind, as for a list that failed
    /// ([`ProviderHandle::take_changed`]).
    pub fn mark_changed(&self, notice: crate::Notice) {
        self.stream().mark_changed(notice);
    }

    /// Test only (feature `fail-points`): how many requests of `kind` the
    /// agent's stream has sent, by the agent and through every handle.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn requests(&self, kind: mimid_live::OpKind) -> u64 {
        self.stream().requests(kind)
    }

    /// Test only (feature `fail-points`): the most requests in flight
    /// to the provider now (slow start; module `recovery`).
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn recovery_window(&self) -> usize {
        self.stream().recovery_window()
    }

    /// Test only (feature `fail-points`): whether the provider's
    /// breaker is open or probing.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn recovery_paused(&self) -> bool {
        self.stream().recovery_paused()
    }

    /// Test only (feature `fail-points`): the steps of the stream's
    /// reconnection task so far, once there are at least `count`: each
    /// loss it saw with the delay it drew, and each delay that ran out
    /// and woke the sync.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    pub async fn reconnections(&self, count: usize) -> Vec<crate::stream::Reconnection> {
        self.stream().reconnections(count).await
    }

    /// Test only (feature `fail-points`): parks the next request of
    /// `kind`, the agent's or a handle's, before it is sent, until the
    /// returned hold is released or dropped.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn hold_next(&self, kind: mimid_live::OpKind) -> crate::stream::HeldRequest {
        self.stream().hold_next(kind)
    }

    /// Test only (feature `fail-points`): makes the next request of
    /// `kind`, the agent's or a handle's, fail without being sent, with
    /// the [`AgentError::Stream`] a lost connection gives, which the
    /// attachment retry policy counts as transient.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    pub fn fail_next_request(&self, kind: mimid_live::OpKind) {
        self.stream().fail_next_request(kind);
    }

    /// Test only (feature `fail-points`): each `Update` the agent's stream
    /// was asked to send, oldest first, by its room, with its
    /// UpdateRequest's bytes.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn update_requests(&self) -> Vec<(String, Vec<u8>)> {
        self.stream().update_requests()
    }

    /// Test only (feature `fail-points`): answers the next `times`
    /// requests of `kind`, the agent's or a handle's, those for `room`
    /// only if given, with an `Error` of `code` in place of the provider,
    /// without sending them; `times` 0 ends the answers set for that
    /// `kind` and `room`.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    pub fn answer_requests(
        &self,
        kind: mimid_live::OpKind,
        room: Option<&str>,
        code: &str,
        times: u32,
    ) {
        self.stream().answer_requests(kind, room, code, times);
    }

    /// Test only (feature `fail-points`): [`ProviderHandle::answer_requests`],
    /// the `Error` carrying `retry_after` as its `retryAfter`, in seconds.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    pub fn answer_requests_after(
        &self,
        kind: mimid_live::OpKind,
        room: Option<&str>,
        code: &str,
        retry_after: Option<u64>,
        times: u32,
    ) {
        self.stream()
            .answer_requests_after(kind, room, code, retry_after, times);
    }
}

/// A malformed answer of `what`.
fn malformed(what: &str, detail: impl Into<String>) -> AgentError {
    AgentError::malformed(what, detail)
}

fn unexpected(what: &str, result: &AckResult) -> AgentError {
    malformed(what, format!("an Ack of another shape: {result:?}"))
}

impl Provider {
    /// Opens the live stream to the server at `server_url` with `token`,
    /// over TLS accepting the certificates `tls` does.
    pub async fn open(server_url: &str, token: &str, tls: &ServerTls) -> Result<Self, AgentError> {
        let stream = Stream::open(server_url, token, tls).await?;
        if let Err(detail) = parse_hub_sender_bytes(&stream.hello().hub_sender) {
            stream.close().await;
            return Err(malformed("ProviderHello", detail));
        }
        Ok(Self::over(stream))
    }

    /// The provider client of an agent that starts with its provider out
    /// of reach, from the hello it saved (bead mimid-7n7n.18;
    /// [`Stream::offline`]): no connection yet, and every call tries to
    /// open one.
    pub fn offline(
        server_url: &str,
        token: &str,
        saved: &SavedHello,
        tls: &ServerTls,
    ) -> Result<Self, AgentError> {
        let hello = saved.to_hello();
        parse_hub_sender_bytes(&hello.hub_sender)
            .map_err(|detail| malformed("the saved ProviderHello", detail))?;
        Ok(Self::over(Stream::offline(server_url, token, hello, tls)?))
    }

    fn over(stream: Stream) -> Self {
        Self {
            handle: ProviderHandle {
                inner: Arc::new(HandleInner {
                    stream,
                    published: AtomicU64::new(0),
                }),
            },
            sent: Sent::default(),
        }
    }

    /// Whether the provider has been reached since the agent opened
    /// ([`Stream::reached`]): not yet when it opened from its saved hello
    /// and no connection has been opened since.
    pub fn reached(&self) -> bool {
        self.stream().reached()
    }

    /// What the agent keeps of the provider's hello, as it is now, for
    /// the server at `server_url` ([`crate::hello`]).
    pub fn saved_hello(&self, server_url: &str) -> SavedHello {
        SavedHello::of(server_url, &self.stream().hello())
    }

    /// The requests that need no agent ([`ProviderHandle`]), over the
    /// same stream.
    pub fn handle(&self) -> &ProviderHandle {
        &self.handle
    }

    fn stream(&self) -> &Stream {
        self.handle.stream()
    }

    /// The stream's wake-up: notified when the stream has something for
    /// the agent.
    pub fn wake(&self) -> Arc<tokio::sync::Notify> {
        self.stream().wake()
    }

    /// The hub's ExternalSender, as the provider's last hello states it.
    pub fn hub_sender(&self) -> Result<HubSender, AgentError> {
        parse_hub_sender_bytes(&self.stream().hello().hub_sender)
            .map_err(|detail| malformed("ProviderHello", detail))
    }

    /// The account owner the provider names: `userUri` of
    /// `ProviderHello`.
    pub fn user_uri(&self) -> String {
        self.stream().hello().user_uri
    }

    /// Closes the stream and waits for its tasks ([`Stream::close`]).
    pub async fn close(&self) {
        self.stream().close().await;
    }

    /// `roomIdPrefix`.
    pub fn room_id_prefix(&self) -> String {
        self.stream().hello().room_id_prefix
    }

    /// `credentialTypes`: the credential types the provider accepts in a
    /// KeyPackage, or `None` if its hello did not say.
    pub fn credential_types(&self) -> Option<Vec<u16>> {
        self.stream().hello().credential_types
    }

    /// Whether the account can record accepted rooms.
    pub fn chat_metadata(&self) -> bool {
        self.stream().hello().accepted_rooms
    }

    /// `messageRetention`, seconds (binary-live-stream.md §4.2), or `None`
    /// if the provider's hello did not say (it keeps every message) or no
    /// connection has been made in this run (a saved hello keeps none).
    pub fn message_retention(&self) -> Option<u64> {
        self.stream().hello().message_retention
    }

    /// `maxMlsObjectSize`, octets (binary-live-stream.md §3.5), or `None`
    /// as [`Provider::message_retention`].
    pub fn max_mls_object_size(&self) -> Option<u64> {
        self.stream().hello().max_mls_object_size
    }

    /// The digests of the MLSMessages this agent sent, most recent last,
    /// for the state to keep across restarts.
    pub fn sent_digests(&self) -> Vec<u64> {
        self.sent.digests()
    }

    /// Restores the digests [`Provider::sent_digests`] gave.
    pub fn restore_sent(&self, digests: &[u64]) {
        self.sent.restore(digests);
    }

    /// Remembers `message` as sent by this agent, keeping the last
    /// [`MAX_SENT`].
    pub fn remember_sent(&self, message: &impl Serialize) {
        self.sent.remember(message);
    }

    /// Whether the FanoutMessage `body` carries a message this agent sent.
    pub fn is_own(&self, body: &[u8]) -> bool {
        self.sent.is_own(body)
    }

    /// Creates the any-room Consent record from `requester` to `target`,
    /// with `decision` when the user is the target.
    pub async fn create_consent(
        &self,
        requester: &str,
        target: &str,
        decision: Option<&str>,
    ) -> Result<(), AgentError> {
        self.create_consent_at(requester, target, None, decision)
            .await
    }

    /// Creates the Consent record from `requester` to `target` for
    /// `room` only (decision mimid-1wgh.369), with `decision` when the
    /// user is the target. The server stores the scope in RFC 3986
    /// normal form; a later create of the same scope is `alreadyExists`.
    pub async fn create_consent_in_room(
        &self,
        requester: &str,
        target: &str,
        room: &str,
        decision: Option<&str>,
    ) -> Result<(), AgentError> {
        self.create_consent_at(requester, target, Some(room), decision)
            .await
    }

    /// [`Provider::create_consent`] and
    /// [`Provider::create_consent_in_room`] over one scope.
    async fn create_consent_at(
        &self,
        requester: &str,
        target: &str,
        room: Option<&str>,
        decision: Option<&str>,
    ) -> Result<(), AgentError> {
        let op = Op::CreateConsent {
            requester_uri: requester.to_owned(),
            target_uri: target.to_owned(),
            room: room.map(str::to_owned),
            requested: None,
            decision: decision.map(str::to_owned),
        };
        let done = self.stream().ok("Consent/set", op).await.map(drop);
        // The next look at the records lists them again, before the
        // provider's Changed for this write comes (invariant I4).
        self.handle.mark_changed(crate::Notice::Consent);
        done
    }

    /// Changes `requested` or `decision` of the Consent record `id`.
    pub async fn update_consent(
        &self,
        id: &str,
        requested: Option<bool>,
        decision: Option<&str>,
    ) -> Result<(), AgentError> {
        let op = Op::UpdateConsent {
            consent_id: id.to_owned(),
            requested,
            decision: decision.map(|d| Some(d.to_owned())),
        };
        let done = self.stream().ok("Consent/set", op).await.map(drop);
        self.handle.mark_changed(crate::Notice::Consent);
        done
    }

    /// Destroys the Client record `id`, unbinding its key.
    pub async fn destroy_client(&self, id: &str) -> Result<(), AgentError> {
        let op = Op::DestroyClient {
            client_id: id.to_owned(),
        };
        self.stream().ok("Client/set", op).await.map(drop)
    }

    /// Has the server host `room_id` from `group_info` and `tree`. The
    /// answer carries no room ID (docs/design/binary-live-stream.md
    /// §8.4): the room is the one asked for.
    pub async fn create_room(
        &self,
        room_id: &str,
        group_info: &[u8],
        tree: &[u8],
    ) -> Result<(), AgentError> {
        let op = Op::CreateRoom {
            room: room_id.to_owned(),
            group_info: group_info.to_vec(),
            ratchet_tree: tree.to_vec(),
        };
        self.stream().ok("Room/create", op).await.map(drop)
    }

    /// Unbinds the account's Chat for `room`: the account has left the
    /// room's MLS group (binary-live-stream.md Sections 8.1, 8.7). An
    /// unbound Chat is answered the same way, so this is safe to repeat.
    pub async fn unbind(&self, room: &str) -> Result<(), AgentError> {
        let op = Op::Unbind {
            room: room.to_owned(),
        };
        self.stream().ok("Room/unbind", op).await.map(drop)
    }

    /// Records (or clears) Chat `chat_id`'s room as accepted.
    pub async fn set_accepted(&self, chat_id: &str, accepted: bool) -> Result<(), AgentError> {
        let op = Op::SetChatAccepted {
            chat_id: chat_id.to_owned(),
            accepted,
        };
        self.stream().ok("Chat/set", op).await.map(drop)
    }

    /// Asks `room`'s hub for its GroupInfo with the signed
    /// GroupInfoRequest `request`: the whole GroupInfoResponse.
    pub async fn group_info(&self, room: &str, request: &[u8]) -> Result<Vec<u8>, AgentError> {
        let op = Op::FetchGroupInfo {
            room: room.to_owned(),
            request: request.to_vec(),
        };
        match self.stream().ok("GroupInfo/fetch", op).await? {
            AckResult::FetchGroupInfo { response, .. } => Ok(response),
            other => Err(unexpected("GroupInfo/fetch", &other)),
        }
    }

    /// Asks for key material with the signed KeyMaterialRequest
    /// `request`.
    pub async fn key_material(&self, request: &[u8]) -> Result<KeyMaterialResponse, AgentError> {
        const WHAT: &str = "KeyMaterial/fetch";
        let decoded = mimi_protocol::KeyMaterialRequest::tls_deserialize_exact(request)
            .map_err(|e| AgentError::encoding("own KeyMaterialRequest", e))?;
        let op = Op::FetchKeyMaterial {
            room: decoded.tbs().room_id.as_str().to_owned(),
            request: request.to_vec(),
        };
        match self.stream().ok(WHAT, op).await? {
            // The response as the hub sent it (findings log F5).
            AckResult::FetchKeyMaterial { response } => {
                KeyMaterialResponse::tls_deserialize_exact(&response[..])
                    .map_err(|e| malformed(WHAT, format!("{e:?}")))
            }
            other => Err(unexpected(WHAT, &other)),
        }
    }

    /// The Messages stored since the state `since` (every one when
    /// `None`, after the per-Chat positions `after`; none when `None` and
    /// `from_now`), and the new state.
    pub async fn messages_since(
        &self,
        since: Option<&str>,
        after: &std::collections::BTreeMap<String, String>,
        from_now: bool,
    ) -> Result<(String, Vec<Fetched>), AgentError> {
        self.stream().messages_since(since, after, from_now).await
    }

    /// Sends the UpdateRequest `request` for `room`: the hub's
    /// UpdateRoomResponse and the ids of the Messages stored for it.
    pub async fn update(
        &self,
        room: &str,
        request: &UpdateRequest,
    ) -> Result<(UpdateRoomResponse, Vec<String>), AgentError> {
        const WHAT: &str = "Room/update";
        let bytes = request
            .tls_serialize_detached()
            .map_err(|e| AgentError::encoding("own UpdateRequest", e))?;
        let op = Op::Update {
            room: room.to_owned(),
            request: bytes,
        };
        let description = |text: Option<String>| {
            Utf8String::new(text.unwrap_or_default())
                .map_err(|e| malformed(WHAT, format!("errorDescription: {e:?}")))
        };
        let mut ids = Vec::new();
        let (result, text) = match self.stream().call(WHAT, op).await? {
            Ok(AckResult::Update {
                accepted_at,
                error_description,
                message_ids,
            }) => {
                ids = message_ids.unwrap_or_default();
                (
                    UpdateResult::Success {
                        accepted_timestamp: accepted_at,
                    },
                    error_description,
                )
            }
            Ok(other) => return Err(unexpected(WHAT, &other)),
            Err(error) => {
                let result = match error.code.as_str() {
                    code::WRONG_EPOCH => UpdateResult::WrongEpoch {
                        current_epoch: error.current_epoch.unwrap_or(0),
                    },
                    code::NOT_ALLOWED => UpdateResult::NotAllowed,
                    code::INVALID_PROPOSAL => UpdateResult::InvalidProposal {
                        invalid_proposals: error
                            .invalid_proposals
                            .iter()
                            .flatten()
                            .filter_map(|b| ProposalRef::tls_deserialize_exact(&b[..]).ok())
                            .collect(),
                    },
                    _ => return Err(method_error(WHAT, &error)),
                };
                (result, error.error_description)
            }
        };
        Ok((
            UpdateRoomResponse {
                error_description: description(text)?,
                result,
            },
            ids,
        ))
    }

    /// Sends the AbuseReport `report` of `room` to its hub.
    pub async fn report_abuse(
        &self,
        room: &str,
        report: &[u8],
    ) -> Result<ReportOutcome, AgentError> {
        const WHAT: &str = "Room/reportAbuse";
        let op = Op::ReportAbuse {
            room: room.to_owned(),
            report: report.to_vec(),
        };
        match self.stream().call(WHAT, op).await? {
            Ok(_) => Ok(ReportOutcome::Accepted),
            Err(error) => match error.code.as_str() {
                code::NOT_ALLOWED => Ok(ReportOutcome::NotAllowed),
                code::UNVERIFIED_MESSAGE => Ok(ReportOutcome::UnverifiedMessage),
                // findings log F8: `status` is optional.
                code::REFUSED => Ok(ReportOutcome::Refused {
                    status: error.status.and_then(|status| u16::try_from(status).ok()),
                }),
                _ => Err(method_error(WHAT, &error)),
            },
        }
    }

    /// Sends the PrivateMessage `message` to `room`.
    pub async fn send(
        &self,
        room: &str,
        message: &mimi_mls::wire::MLSMessage,
        silent: bool,
    ) -> Result<Accepted, AgentError> {
        const WHAT: &str = "Room/send";
        let bytes = message
            .tls_serialize_detached()
            .map_err(|e| AgentError::encoding("own message", e))?;
        let op = Op::Send {
            room: room.to_owned(),
            message: bytes,
            silent: silent.then_some(true),
        };
        match self.stream().call(WHAT, op).await? {
            Ok(AckResult::Send {
                accepted_at,
                message_ids,
                ..
            }) => Ok(Accepted {
                accepted_at,
                message_ids: message_ids.unwrap_or_default(),
            }),
            Ok(other) => Err(unexpected(WHAT, &other)),
            // The hub's refusal is Refused, named by its responseCode.
            Err(error) if error.code == code::NOT_ALLOWED || error.code == code::EPOCH_TOO_OLD => {
                Err(AgentError::Refused {
                    what: WHAT.to_owned(),
                    code: error.code,
                    description: error.detail,
                })
            }
            Err(error) => Err(method_error(WHAT, &error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::tests::{Socket, ack, fake_provider, next_request, send};
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::AsyncWriteExt;
    use tokio_tungstenite::tungstenite::Message;

    /// How long a test waits for an answer that should come at once.
    const PROMPTLY: Duration = Duration::from_secs(5);

    /// The room the tests' requests name.
    const ROOM: &str = "mimi://a.example/r/x";

    /// ChatList::own keeps one Chat per room, preferring a bound one (a
    /// current membership) and then an accepted one (bead mimid-hehk.269).
    #[test]
    fn a_rooms_chats_prefer_bound_then_accepted() {
        let chat = |id: &str, bound: bool, accepted: bool| OwnChat {
            id: id.to_owned(),
            room: ROOM.to_owned(),
            bound,
            accepted,
        };
        let list = ChatList {
            chats: vec![
                chat("unbound-accepted", false, true),
                chat("bound-unaccepted", true, false),
            ],
        };
        let own = list.own();
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].id, "bound-unaccepted");

        let list = ChatList {
            chats: vec![
                chat("bound-unaccepted", true, false),
                chat("bound-accepted", true, true),
                chat("unbound-accepted", false, true),
            ],
        };
        let own = list.own();
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].id, "bound-accepted");
    }

    /// Serves one connection of a fake provider: a `Send` is answered at
    /// once; a `FetchAsset` is answered with the start of a 1 MiB binary
    /// frame that never ends, written raw onto the socket (RFC 6455
    /// §5.2: FIN and opcode 0x2, payload length 127 and a 64-bit length,
    /// unmasked from a server), standing for a large `Ack` on its way
    /// over a slow link. Whatever is written after it on this socket
    /// arrives as part of that frame's payload. Each `FetchAsset` stalled
    /// is reported on `stalled`.
    async fn serve_stalling(mut socket: Socket, stalled: tokio::sync::mpsc::UnboundedSender<()>) {
        loop {
            let request = match socket.next().await {
                Some(Ok(Message::Binary(bytes))) => {
                    match mimid_live::ClientMessage::decode(&bytes) {
                        Ok(mimid_live::ClientMessage::Request(request)) => request,
                        _ => return,
                    }
                }
                Some(Ok(_)) => continue,
                _ => return,
            };
            match request.op {
                Op::Send { .. } => {
                    let result = AckResult::Send {
                        accepted_at: 1,
                        frank: None,
                        message_ids: None,
                    };
                    let frame = ack(request.id, result).encode();
                    if socket.send(Message::Binary(frame.into())).await.is_err() {
                        return;
                    }
                }
                Op::FetchAsset { .. } => {
                    let mut head = vec![0x82, 127];
                    head.extend((1u64 << 20).to_be_bytes());
                    head.extend([0u8; 16]);
                    if socket.get_mut().write_all(&head).await.is_err() {
                        return;
                    }
                    let _ = stalled.send(());
                }
                _ => {}
            }
        }
    }

    /// A `Send` as the agent sends it under its lock.
    fn send_op() -> Op {
        Op::Send {
            room: ROOM.to_owned(),
            message: vec![1, 2, 3],
            silent: None,
        }
    }

    /// A handle's fetch of `url`, spawned.
    fn spawn_fetch(
        handle: &ProviderHandle,
        url: &str,
    ) -> tokio::task::JoinHandle<Result<Vec<u8>, AgentError>> {
        let handle = handle.clone();
        let url = url.to_owned();
        tokio::spawn(async move { handle.fetch_attachment(ROOM, &url).await })
    }

    /// Decision mimid-1wgh.184 (regression, bead
    /// mimid-1wgh.177.1.40.11): a `Send`'s `Ack` is not held behind a
    /// large `FetchAsset` answer still on its way. Oracle: the fake
    /// provider stalls each `FetchAsset` answer partway through its frame
    /// on whichever connection the request came on, and answers each
    /// `Send` at once; on one shared connection the `Send`'s `Ack` would
    /// be read as part of the stalled frame and never arrive.
    #[tokio::test]
    async fn a_send_is_answered_while_a_large_fetch_is_stalled() {
        let (base, mut accepted) = fake_provider().await;
        let (stalled, mut stalls) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(socket) = accepted.recv().await {
                tokio::spawn(serve_stalling(socket, stalled.clone()));
            }
        });
        let provider = Provider::open(&base, "token", &ServerTls::new(&[]).unwrap())
            .await
            .unwrap();
        let fetch = spawn_fetch(provider.handle(), "https://a.example/assets/big");
        tokio::time::timeout(PROMPTLY, stalls.recv())
            .await
            .expect("the fetch to reach the provider");
        let answer = tokio::time::timeout(PROMPTLY, provider.stream().ok("Room/send", send_op()))
            .await
            .expect("the Send's Ack waited behind the stalled fetch");
        assert!(matches!(answer, Ok(AckResult::Send { .. })), "{answer:?}");
        assert!(!fetch.is_finished(), "the fetch is still stalled");
        fetch.abort();
        provider.close().await;
    }

    /// Answers the next request on `socket`, a `FetchAsset`, with its
    /// own `url` as the data.
    async fn answer_fetch(socket: &mut Socket) {
        let request = next_request(socket).await;
        let Op::FetchAsset { url, .. } = request.op else {
            panic!("not a FetchAsset: {:?}", request.op)
        };
        let result = AckResult::FetchAsset {
            data: url.into_bytes(),
        };
        send(socket, ack(request.id, result)).await;
    }

    /// Fetches `url` through `handle`, answered by the fake provider on
    /// a connection it accepts for the fetch, trying again while the
    /// fetch fails on a connection the agent has not yet seen go (as any
    /// request on a lost connection does). The connection it was
    /// answered on.
    async fn fetch_on_new_connection(
        handle: &ProviderHandle,
        accepted: &mut tokio::sync::mpsc::UnboundedReceiver<Socket>,
        url: &str,
    ) -> Socket {
        // A fetch that fails on the old connection is what makes the
        // agent see it go, so the next one opens a new connection at
        // once: no pause between them. PROMPTLY bounds the whole, as a
        // liveness bound, not a latency.
        tokio::time::timeout(PROMPTLY, async {
            loop {
                let mut fetch = spawn_fetch(handle, url);
                tokio::select! {
                    socket = accepted.recv() => {
                        let mut socket = socket.unwrap();
                        answer_fetch(&mut socket).await;
                        assert_eq!(fetch.await.unwrap().unwrap(), url.as_bytes());
                        return socket;
                    }
                    done = &mut fetch => {
                        assert!(done.unwrap().is_err(), "answered on no new connection");
                    }
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the fetch for {url} opened no connection of its own"))
    }

    /// Decision mimid-1wgh.184: the connection for attachments is opened
    /// by the first transfer, not by the stream or by another request;
    /// carries the transfers and nothing else (no `Subscribe`); serves a
    /// second transfer while it is open; and is closed once it has been
    /// idle for its period. Oracle: the frames the fake provider receives
    /// on each connection, and when it sees the close.
    #[tokio::test]
    async fn the_bulk_connection_opens_at_the_first_transfer_and_closes_when_idle() {
        const IDLE: Duration = Duration::from_millis(300);
        let (base, mut accepted) = fake_provider().await;
        let provider = Provider::open(&base, "token", &ServerTls::new(&[]).unwrap())
            .await
            .unwrap();
        provider.stream().set_bulk_idle(IDLE);
        let handle = provider.handle().clone();
        let mut main = accepted.recv().await.unwrap();
        let chats = tokio::spawn({
            let handle = handle.clone();
            async move { handle.chats().await }
        });
        let request = next_request(&mut main).await;
        let result = AckResult::ListChats {
            state: "s".to_owned(),
            chats: Vec::new(),
        };
        send(&mut main, ack(request.id, result)).await;
        chats.await.unwrap().unwrap();
        assert!(
            accepted.try_recv().is_err(),
            "a connection opened before any transfer"
        );

        let mut bulk =
            fetch_on_new_connection(&handle, &mut accepted, "https://a.example/assets/1").await;
        let fetch = spawn_fetch(&handle, "https://a.example/assets/2");
        answer_fetch(&mut bulk).await;
        assert_eq!(fetch.await.unwrap().unwrap(), b"https://a.example/assets/2");
        let answered = tokio::time::Instant::now();
        tokio::time::timeout(PROMPTLY, async {
            loop {
                match bulk.next().await {
                    Some(Ok(Message::Binary(bytes))) => {
                        panic!(
                            "more on the bulk connection: {:?}",
                            mimid_live::ClientMessage::decode(&bytes)
                        )
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                    Some(Ok(_)) => {}
                }
            }
        })
        .await
        .expect("the idle bulk connection to be closed");
        assert!(answered.elapsed() >= IDLE, "closed before its idle period");
        assert!(accepted.try_recv().is_err(), "a third connection");
        provider.close().await;
    }

    /// Decision mimid-1wgh.184: a transfer goes over a connection of its
    /// own, not the agent's; when the provider drops it, the next
    /// transfer opens another and is answered on it.
    #[tokio::test]
    async fn a_dropped_bulk_connection_is_opened_again_for_the_next_transfer() {
        let (base, mut accepted) = fake_provider().await;
        let provider = Provider::open(&base, "token", &ServerTls::new(&[]).unwrap())
            .await
            .unwrap();
        let _main = accepted.recv().await.unwrap();
        let handle = provider.handle().clone();
        let bulk =
            fetch_on_new_connection(&handle, &mut accepted, "https://a.example/assets/1").await;
        drop(bulk);
        let _bulk =
            fetch_on_new_connection(&handle, &mut accepted, "https://a.example/assets/2").await;
        provider.close().await;
    }

    /// Beads mimid-e64f.21, mimid-1wgh.177.1.40.8: without `retryAfter`
    /// the wait is drawn from `[ceiling / 2, ceiling]`, the ceiling
    /// doubling from 1 s with each answer; a `retryAfter` longer than that
    /// is the wait; bounded in length and in number of retries.
    #[test]
    fn rate_limited_waits_are_jittered_and_bounded() {
        for (attempt, ceiling) in (0..).zip([1, 2, 4]) {
            let ceiling = Duration::from_secs(ceiling);
            let waits: Vec<Duration> = (0..64)
                .map(|_| rate_limited_wait(attempt, None).unwrap())
                .collect();
            for wait in &waits {
                assert!(
                    *wait >= ceiling / 2 && *wait <= ceiling,
                    "attempt {attempt}: {wait:?}"
                );
            }
            assert!(waits.iter().any(|w| *w != waits[0]), "attempt {attempt}");
        }
        assert_eq!(rate_limited_wait(0, Some(2)), Some(Duration::from_secs(2)));
        assert_eq!(
            rate_limited_wait(2, Some(30)),
            Some(Duration::from_secs(30))
        );
        assert_eq!(rate_limited_wait(0, Some(31)), None);
        assert_eq!(rate_limited_wait(RATE_LIMITED_RETRIES, Some(1)), None);
    }

    /// Bead mimid-xqh1 (binary-live-stream.md §5.6, "at least
    /// `retryAfter` seconds"): the outbox's hold after a `retryAfter` the
    /// stream gave up on is that `retryAfter`, however long; a zero one
    /// is the schedule's first wait, from `[0.5 s, 1 s]`.
    #[test]
    fn the_outbox_holds_a_room_for_at_least_retry_after() {
        for seconds in [1, 31, 120, 86_400] {
            assert_eq!(held_wait(seconds), Duration::from_secs(seconds));
        }
        let zero = held_wait(0);
        assert!(
            zero >= Duration::from_millis(500) && zero <= Duration::from_secs(1),
            "{zero:?}"
        );
    }

    /// The room-scoped create carries that scope and no request flag,
    /// and a record that already holds it is the server's
    /// `alreadyExists` (decision mimid-1wgh.369).
    #[tokio::test]
    async fn a_room_consent_create_sends_its_scope_and_reports_a_duplicate() {
        let (base, mut accepted) = fake_provider().await;
        let provider = Provider::open(&base, "token", &ServerTls::new(&[]).unwrap())
            .await
            .unwrap();
        let mut socket = accepted.recv().await.unwrap();
        let create = provider.create_consent_in_room(
            "mimi://a.example/u/alice",
            "mimi://a.example/u/bob",
            ROOM,
            Some("grant"),
        );
        tokio::pin!(create);
        let request = tokio::select! {
            result = &mut create => panic!("the create finished before its answer: {result:?}"),
            request = next_request(&mut socket) => request,
        };
        let Op::CreateConsent {
            requester_uri,
            target_uri,
            room,
            requested,
            decision,
        } = &request.op
        else {
            panic!("not a CreateConsent: {:?}", request.op);
        };
        assert_eq!(requester_uri, "mimi://a.example/u/alice");
        assert_eq!(target_uri, "mimi://a.example/u/bob");
        assert_eq!(room.as_deref(), Some(ROOM));
        assert_eq!(*requested, None);
        assert_eq!(decision.as_deref(), Some("grant"));

        let mut error = mimid_live::ErrorMessage::new(Some(request.id), "alreadyExists");
        error.existing_id = Some("the existing record".to_owned());
        send(&mut socket, mimid_live::ProviderMessage::Error(error)).await;
        match create.await {
            Err(AgentError::Method { method, kind, .. }) => {
                assert_eq!(method, "Consent/set");
                assert_eq!(kind, "alreadyExists");
            }
            other => panic!("not alreadyExists: {other:?}"),
        }
        provider.close().await;
    }

    /// RFC 9420 §12.1.8.1 ExternalSender, encoded by hand: a 32-octet
    /// key, BasicCredential (0x0001), the identity.
    #[test]
    fn the_hub_sender_parses() {
        let mut bytes = vec![0x20];
        bytes.extend([7u8; 32]);
        bytes.extend([0x00, 0x01, 0x10]);
        bytes.extend(b"mimi://a.example");
        let sender = parse_hub_sender_bytes(&bytes).unwrap();
        assert_eq!(sender.signature_key, [7; 32]);
        assert_eq!(sender.identity, "mimi://a.example");
        assert!(parse_hub_sender_bytes(&[0x01]).is_err());
        bytes[33] = 0x02;
        assert!(parse_hub_sender_bytes(&bytes).is_err());
    }
    /// The policy operations go on the live stream with no user field,
    /// and a Set carries only the requested mode (decision
    /// mimid-1wgh.369).
    #[tokio::test]
    async fn consent_policy_operations_use_their_live_shapes() {
        let (base, mut accepted) = fake_provider().await;
        let provider = Provider::open(&base, "token", &ServerTls::new(&[]).unwrap())
            .await
            .unwrap();
        let mut socket = accepted.recv().await.unwrap();

        let get = provider.handle().consent_policy();
        tokio::pin!(get);
        let request = tokio::select! {
            result = &mut get => panic!("the get finished before its answer: {result:?}"),
            request = next_request(&mut socket) => request,
        };
        assert!(
            matches!(request.op, Op::GetConsentPolicy),
            "{:?}",
            request.op
        );
        send(
            &mut socket,
            mimid_live::ProviderMessage::Ack(mimid_live::Ack {
                v: mimid_live::VERSION,
                id: request.id,
                result: AckResult::GetConsentPolicy {
                    consent_mode: "implicit".to_owned(),
                },
                extra: Vec::new(),
            }),
        )
        .await;
        assert_eq!(get.await.unwrap(), ConsentMode::Implicit);

        let set = provider.handle().set_consent_policy(ConsentMode::Explicit);
        tokio::pin!(set);
        let request = tokio::select! {
            result = &mut set => panic!("the set finished before its answer: {result:?}"),
            request = next_request(&mut socket) => request,
        };
        assert!(
            matches!(
                &request.op,
                Op::SetConsentPolicy { consent_mode } if consent_mode == "explicit"
            ),
            "{:?}",
            request.op
        );
        send(
            &mut socket,
            mimid_live::ProviderMessage::Ack(mimid_live::Ack {
                v: mimid_live::VERSION,
                id: request.id,
                result: AckResult::Done,
                extra: Vec::new(),
            }),
        )
        .await;
        set.await.unwrap();
        provider.close().await;
    }
}
