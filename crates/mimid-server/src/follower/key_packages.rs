//! Local users' KeyPackages: upload validation and the target-provider side
//! of protocol-07 §5.2 keyMaterial (plan of mimid-1wgh.7).
//!
//! An upload ([`KeyPackages::upload_key_package`]) must decode as exactly
//! one KeyPackage that passes [`KeyPackage::verify`] at the current time
//! (signatures, suite 1, lifetime within
//! [`mimi_mls::wire::MAX_KEY_PACKAGE_LIFETIME_SECONDS`]), whose
//! BasicCredential identity is the uploading user's URI (decision
//! mimid-1wgh.6.1), or whose `did_webvh` credential (under the configured
//! code points, [`KeyPackages::with_did_webvh`]) verifies and names that URI
//! in its log's `alsoKnownAs` (decision mimid-1wgh.4.81.21). Its client is named by its leaf signature key
//! ([`client_uri`]; decision mimid-1wgh.7.8). A KeyPackageRef already
//! stored or already claimed is refused, and a client keeps at most one
//! last-resort KeyPackage (decision mimid-1wgh.12.16).
//!
//! Serving ([`KeyPackages::serve_key_material`]) takes these steps:
//!
//! 1. Decode the [`KeyMaterialRequest`].
//! 2. `targetUser` must equal the path value and be a user URI
//!    (`mimi://<domain>/u/<id>`, protocol-07 §2.1; decision
//!    mimid-1wgh.6.76) of this provider.
//! 3. The signature must verify, and `requestingUser` must equal the
//!    BasicCredential identity of `requesterCredential`.
//! 4. `roomId` must be present, and the `From` domain must be its
//!    authority (decision mimid-1wgh.7.10): KeyPackages are fetched through
//!    the room's hub (§5.2), which is the room URI's authority (decision
//!    mimid-1wgh.7.5).
//! 5. The target account's consent policy must allow the requester
//!    ([`consent::refusal`]; decision mimid-1wgh.369): an `explicit`
//!    account needs a room or any-room grant, or hosted-room contact
//!    (decision mimid-1wgh.369), while an `implicit` one refuses only a
//!    matching revoke.
//!    A missing account is refused. The claim re-reads the policy in
//!    its transaction, so a change between this check and the claim
//!    still refuses.
//! 6. The target user must have a client; an unknown user gets
//!    `noConsent` (decision mimid-1wgh.7.9).
//! 7. A request whose `From` domain is another provider's is charged to
//!    that From domain's bucket and to the (From domain, `targetUser`)
//!    bucket ([`KeyPackages::with_inbound_key_material_limits`]). A request
//!    from this provider's own domain is not charged: its users already
//!    have the per-account `KeyMaterial/fetch` limit on the live stream
//!    (bead mimid-7yn7.10.1). A request over either limit is refused with
//!    `429` and `Retry-After` before any KeyPackage is claimed; only an
//!    uncharged request from this provider's own domain, or an external
//!    request under both limits, can claim key material.
//! 8. For each client, the stored KeyPackages that are unexpired, still
//!    verify, and suit the request
//!    ([`mimi_mls::wire::VerifiedKeyPackageInfo::satisfies`], and, when it
//!    requires `did_webvh`, [`mimi_didwebvh::key_package_lists_record`];
//!    decision mimid-1wgh.4.81.36; and, for a request from a #190 peer or
//!    this server's hub that names required components,
//!    [`mimi_mls::wire::VerifiedKeyPackageInfo::lists_components`],
//!    INVENTED, NOT FROM SPEC, decision mimid-1wgh.355) are the candidates: one-time ones first, soonest `not_after` first, then the
//!    last-resort one. The first candidate still stored is claimed, all
//!    clients in one transaction ([`Store::claim_key_packages`]): a
//!    one-time KeyPackage is removed, so it is never served twice; a
//!    last-resort one stays stored but, by default, is served only once
//!    (protocol-07 §5.2, bead mimid-gunw); with reuse on, whenever its
//!    client has no other ([`KeyPackages::with_last_resort_reuse`]). Every
//!    claim is recorded (decision mimid-1wgh.7.15).
//! 9. A client with usable KeyPackages but no suitable one is
//!    `nothingCompatible`; a client that got none otherwise, including one
//!    whose candidates concurrent requests claimed first, is
//!    `keyMaterialExhausted`. `userStatus` is
//!    `success` if every client got a KeyPackage, `partialSuccess` if some
//!    did, and `noCompatibleMaterial`, with the clients listed, if none did,
//!    including when every client is `keyMaterialExhausted`, for which
//!    protocol-07 §5.2 has no code (docs/design/binary-live-stream.md
//!    §9.4 rule 5).
//!
//! A request refused at steps 2 to 6 gets `noConsent` with no clients,
//! §5.2's catch-all, and nothing is written.
//!
//! # Limitations
//!
//! - By default a last-resort KeyPackage is served once, as protocol-07
//!   §5.2 requires ("MUST NOT be provided in any other response"; bead
//!   mimid-gunw); a client whose last-resort KeyPackage was served is then
//!   `keyMaterialExhausted` until it publishes more. With
//!   `reuse_last_resort_key_packages` on, it is served again in later
//!   responses, as mls-extensions-11 §6.4 allows and
//!   docs/design/binary-live-stream.md §9.4 rule 4 permits, but
//!   against §5.2 (bead mimid-fl1i; wg item mimid-1dzo).
//! - The target side takes the requester on the room's hub's word. `From`
//!   is authenticated in the `mimid` binary ([`crate::provider_auth`]),
//!   but here `From` is the hub (decision mimid-1wgh.7.10), not the
//!   requester's provider, and the requester's credential is a
//!   BasicCredential that nothing binds to its key or its domain. So any
//!   provider hosting a room can name any user of any provider as
//!   `requestingUser`: it can get past a consent refusal aimed at one
//!   requester (step 5) by naming another, and the claim it leaves names a
//!   user who asked for nothing. protocol-07 §5.2 gives the target no way to check; at the
//!   hub, where `From` is the requester's own provider, only that provider
//!   can claim its users (decision mimid-1wgh.6.9, as revised
//!   2026-12-06).
//! - Consent is `explicit` unless the account's operator chose
//!   `implicit` (decision mimid-1wgh.369). Contact v1 is dynamic and
//!   room-scoped: the target's provider must host the request's room and
//!   its current participant list must name both users. It is checked
//!   once per request through the optional [`KeyPackages`] oracle, a
//!   weak reference to the hub; follower-only setups have none, so their
//!   explicit accounts need a stored grant. When an oracle is wired it
//!   is consulted once, immediately before the claim, whatever the
//!   early snapshot said: the claim re-reads the mode and decisions, so
//!   a mode change or a destroyed grant in between still gets its
//!   contact check. No consent record is written, the contact ends when
//!   the participant list changes, and a leave after the check does not
//!   retract an already-authorized request. Rooms the target's provider
//!   does not host never grant contact, because this provider cannot see
//!   their participant lists.
//! - Inbound keyMaterial rate limits (step 7) are token buckets held in
//!   memory: a restart fills them, and no record survives it. They charge
//!   only requests from other providers; a request whose `From` domain is
//!   this provider's is governed by the live-stream per-account limit
//!   instead. A bucket is keyed by the `From` domain, which is the room's
//!   hub (decision mimid-1wgh.7.10), so users of one hub share that hub's
//!   bucket, not their provider's. At most
//!   [`MAX_INBOUND_KEY_MATERIAL_RATE_ENTRIES`] buckets are kept per key
//!   space; a new key past that is refused until a full bucket can be
//!   dropped. The limits are on by default
//!   ([`DEFAULT_INBOUND_KEY_MATERIAL_TARGET_LIMIT`],
//!   [`DEFAULT_INBOUND_KEY_MATERIAL_FROM_LIMIT`]).
//! - `nothingCompatible` never carries the client's capabilities.
//! - Since KeyPackages must use suite 1 and requests must accept suite 1
//!   (decision mimid-1wgh.5.61), only `requiredCapabilities` and the
//!   required components can make a KeyPackage unsuitable.
//! - ponytail: expired KeyPackages and claims are never deleted, only
//!   skipped; the ceiling is storage growth. Upgrade path: a periodic sweep
//!   of rows past `not_after`, and of claims once a Welcome matches
//!   (decision mimid-1wgh.7.15). A Welcome is shown only while its claim
//!   exists, so the sweep must never delete a claim whose `ref` a stored
//!   `welcome_ref.key_package_ref` names.
//! - ponytail: every stored KeyPackage of the target user is verified again
//!   on each request; the ceiling is two signature checks per KeyPackage
//!   per request. Upgrade path: store the capabilities at upload.

use mimi_mls::didwebvh as mimi_didwebvh;
use mimi_mls::mls_didwebvh::CodePoints;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::{KeyPackage, KeyPackageError};
use mimi_protocol::{
    ClientKeyMaterial, IdentifierUri, KeyMaterialRequest, KeyMaterialRequestTbs,
    KeyMaterialResponse, KeyMaterialUserCode, Protocol,
};
use sha2::{Digest, Sha256};

use super::consent;
use super::relay::LocalUser;
use crate::config::Domain;
use crate::http::MAX_BODY_LEN;
use crate::hub::{
    Clock, Hub, LocalKeyMaterial, LocalKeyMaterialFuture, identity_domain, normalized_for_lookup,
    user_uri_domain,
};
use crate::store::{
    ClaimCandidate, ClaimError, ClientBinding, ClientRow, InsertOptions, KeyPackageClaim,
    KeyPackageInsert, NewKeyPackage, Store, StoreError, StoredKeyPackage,
};

/// The token-bucket shape of the inbound keyMaterial limits, shared with
/// the live stream's per-account limit ([`crate::stream::rate::RateLimit`]).
pub use crate::stream::rate::RateLimit;

/// A stored KeyPackage, as its owner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyPackageEntry {
    /// The TLS-encoded KeyPackageRef (RFC 9420 §5.2).
    pub reference: Vec<u8>,
    /// The client the KeyPackage belongs to ([`client_uri`]).
    pub client_uri: String,
    /// Whether the KeyPackage is a last-resort one.
    pub last_resort: bool,
    /// The lifetime's `not_after`, seconds since the UNIX epoch.
    pub not_after: u64,
}

impl From<StoredKeyPackage> for KeyPackageEntry {
    fn from(stored: StoredKeyPackage) -> Self {
        Self {
            reference: stored.reference,
            client_uri: stored.client_id,
            last_resort: stored.last_resort,
            not_after: stored.not_after,
        }
    }
}

/// The URI of the client of provider `domain` whose leaf signature key is
/// `signature_key`, given without its length prefix: `mimi://<domain>/d/`
/// followed by the SHA-256 of the SignaturePublicKey's exact octets
/// ([`signature_public_key_octets`]: the length prefix, then the key) in
/// lowercase, unpadded RFC 4648 §6 base32. The octets hashed are those
/// `ListClients` carries as `signatureKey`
/// (docs/design/binary-live-stream.md §10.1). INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.7.8, amended by bead mimid-1wgh.177.1.26).
pub fn client_uri(domain: &Domain, signature_key: &[u8]) -> String {
    format!(
        "mimi://{domain}/d/{}",
        base32(Sha256::digest(signature_public_key_octets(signature_key)).as_slice())
    )
}

/// The URI [`client_uri`] gave before commit 90849d97: the SHA-256 of
/// the bare `signature_key`, without its length prefix. A hub keeps
/// nothing under it; [`crate::store::Store::open`] finds rows a hub made
/// then and moves them to their [`client_uri`] (bead mimid-1gaw).
pub(crate) fn legacy_client_uri(domain: &Domain, signature_key: &[u8]) -> String {
    format!(
        "mimi://{domain}/d/{}",
        base32(Sha256::digest(signature_key).as_slice())
    )
}

/// The exact octets of the SignaturePublicKey (RFC 9420 §5.1.1,
/// `opaque signature_key<V>`) whose key is `key`: the variable-length
/// prefix of RFC 9420 §2.1.2, then the key.
///
/// A key of 2^30 octets or more has no such prefix; no decoded MLS
/// structure holds one. It is given the 8-octet form, which RFC 9420
/// §2.1.2 refuses, so that every key still has distinct octets and the
/// function cannot fail.
#[must_use]
pub fn signature_public_key_octets(key: &[u8]) -> Vec<u8> {
    let len = key.len() as u64;
    let mut out = Vec::with_capacity(key.len() + 8);
    match len {
        0..0x40 => out.push(len as u8),
        0x40..0x4000 => out.extend((0x4000 | len as u16).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend((0x8000_0000 | len as u32).to_be_bytes()),
        _ => out.extend((0xc000_0000_0000_0000 | len).to_be_bytes()),
    }
    out.extend_from_slice(key);
    out
}

/// RFC 4648 §6 base32, lowercase, without padding.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let symbol = |index: u32| char::from(ALPHABET[(index & 31) as usize]);
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8 | u32::from(byte)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(symbol(buffer >> bits));
        }
    }
    if bits > 0 {
        out.push(symbol(buffer << (5 - bits)));
    }
    out
}

/// The default `maxClients`: signature keys one account may bind
/// (docs/design/binary-live-stream.md §4.2, §10; bead
/// mimid-e64f.22). INVENTED VALUE, NOT FROM SPEC: the note leaves it to
/// the provider; ten devices of one person.
pub const DEFAULT_MAX_CLIENTS: u64 = 10;

/// The burst of the default per-(From domain, target user) inbound
/// keyMaterial limit for requests from other providers. INVENTED, NOT FROM
/// SPEC: protocol-07 §5.2 leaves the limit to the target provider. Haven
/// allows five requests an hour per provider and target user; that is the
/// evidence for the size, not a conformance requirement. Five lets one
/// inviter fetch the target's devices for a few rooms or retry a failed
/// join, while one request every
/// [`DEFAULT_INBOUND_KEY_MATERIAL_TARGET_REFILL_MS`] keeps a hostile
/// provider from taking a whole account's KeyPackages in one burst.
pub const DEFAULT_INBOUND_KEY_MATERIAL_TARGET_BURST: u32 = 5;

/// The refill of the default per-(From domain, target user) inbound
/// keyMaterial limit for requests from other providers: one request every
/// twelve minutes, five an hour sustained. INVENTED, NOT FROM SPEC. The
/// target's agent is told about each hand-out and can publish replacements;
/// a steady five an hour leaves it time to do so, where a tight per-second
/// limit would not.
pub const DEFAULT_INBOUND_KEY_MATERIAL_TARGET_REFILL_MS: u64 = 12 * 60 * 1_000;

/// The burst of the default per-From-domain inbound keyMaterial limit for
/// requests from other providers. INVENTED, NOT FROM SPEC. A provider is
/// the `From` of every request through rooms it hosts, so it needs more
/// than one target's allowance: sixty at once lets it serve a batch of
/// users, and [`DEFAULT_INBOUND_KEY_MATERIAL_FROM_REFILL_MS`] then gives
/// one more a minute (sixty an hour), twelve times the per-target
/// sustained rate. The total is what stops a provider from rotating target
/// users to get around the per-target limit. Operators serving a larger
/// population raise it.
pub const DEFAULT_INBOUND_KEY_MATERIAL_FROM_BURST: u32 = 60;

/// The refill of the default per-From-domain inbound keyMaterial limit for
/// requests from other providers: one request a minute. INVENTED, NOT FROM
/// SPEC.
pub const DEFAULT_INBOUND_KEY_MATERIAL_FROM_REFILL_MS: u64 = 60 * 1_000;

/// The default limit on keyMaterial requests for one target user from one
/// external `From` domain. INVENTED, NOT FROM SPEC.
pub const DEFAULT_INBOUND_KEY_MATERIAL_TARGET_LIMIT: RateLimit = RateLimit {
    burst: DEFAULT_INBOUND_KEY_MATERIAL_TARGET_BURST,
    refill_ms: DEFAULT_INBOUND_KEY_MATERIAL_TARGET_REFILL_MS,
};

/// The default limit on all keyMaterial requests from one external `From`
/// domain. INVENTED, NOT FROM SPEC.
pub const DEFAULT_INBOUND_KEY_MATERIAL_FROM_LIMIT: RateLimit = RateLimit {
    burst: DEFAULT_INBOUND_KEY_MATERIAL_FROM_BURST,
    refill_ms: DEFAULT_INBOUND_KEY_MATERIAL_FROM_REFILL_MS,
};

/// The most token buckets kept in either inbound keyMaterial rate-limit
/// map. INVENTED, NOT FROM SPEC. A bucket is dropped once it has
/// refilled; at the cap, a new key is refused until one can be dropped,
/// so the maps cannot grow without bound (mimid-7yn7.10).
pub const MAX_INBOUND_KEY_MATERIAL_RATE_ENTRIES: usize = 10_000;

/// The two inbound keyMaterial rate limits for requests from other
/// providers: per (From domain, `targetUser`), and per From domain alone
/// (bead mimid-7yn7.10). `None` turns that limit off; the default is
/// [`DEFAULT_INBOUND_KEY_MATERIAL_TARGET_LIMIT`] and
/// [`DEFAULT_INBOUND_KEY_MATERIAL_FROM_LIMIT`]. Requests from this
/// provider's own domain are not charged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundKeyMaterialLimits {
    /// The bucket shared by each (external From domain, `targetUser`) pair.
    pub per_target: Option<RateLimit>,
    /// The bucket shared by every target user of one external From domain.
    pub per_from: Option<RateLimit>,
}

impl InboundKeyMaterialLimits {
    /// No inbound keyMaterial rate limit.
    pub const UNLIMITED: Self = Self {
        per_target: None,
        per_from: None,
    };

    /// `self` with a zero-burst bucket treated as off, as
    /// [`crate::config::KeyMaterialRate::limit`] treats one.
    fn enabled(self) -> Self {
        let enabled = |limit: Option<RateLimit>| limit.filter(|limit| limit.burst > 0);
        Self {
            per_target: enabled(self.per_target),
            per_from: enabled(self.per_from),
        }
    }
}

impl Default for InboundKeyMaterialLimits {
    fn default() -> Self {
        Self {
            per_target: Some(DEFAULT_INBOUND_KEY_MATERIAL_TARGET_LIMIT),
            per_from: Some(DEFAULT_INBOUND_KEY_MATERIAL_FROM_LIMIT),
        }
    }
}

/// The token buckets of the inbound keyMaterial limits, one set per
/// [`KeyPackages`] (bead mimid-7yn7.10).
struct InboundKeyMaterialRateLimiter {
    limits: InboundKeyMaterialLimits,
    clock: Arc<dyn Clock>,
    buckets: Mutex<InboundKeyMaterialBuckets>,
}

#[derive(Debug, Default)]
struct InboundKeyMaterialBuckets {
    /// By (From domain, target user URI).
    targets: HashMap<(Domain, String), Bucket>,
    /// By From domain.
    from: HashMap<Domain, Bucket>,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: u32,
    /// When `tokens` was last set.
    at_ms: u64,
}

impl std::fmt::Debug for InboundKeyMaterialRateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundKeyMaterialRateLimiter")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl InboundKeyMaterialRateLimiter {
    fn new(limits: InboundKeyMaterialLimits, clock: Arc<dyn Clock>) -> Self {
        Self {
            limits,
            clock,
            buckets: Mutex::new(InboundKeyMaterialBuckets::default()),
        }
    }

    /// Takes one token from each configured bucket for `from` and
    /// `target_user`, or answers the whole seconds until both have one.
    /// Both are checked before either is changed, so a refusal by the
    /// per-From bucket does not consume the target's token.
    fn take(&self, from: &Domain, target_user: &str) -> Result<(), u64> {
        let now = self.clock.now_ms();
        // A panic cannot leave a bucket half updated: each update is one
        // assignment under this lock, and every map stays a valid map.
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let target_key = (from.clone(), target_user.to_owned());
        let target_wait = self.limits.per_target.map_or(0, |limit| {
            wait_for_token(buckets.targets.get(&target_key), limit, now)
        });
        let from_wait = self.limits.per_from.map_or(0, |limit| {
            wait_for_token(buckets.from.get(from), limit, now)
        });
        let wait = target_wait.max(from_wait);
        if wait > 0 {
            return Err(wait);
        }
        // Both buckets have a token. Make room for any new key before
        // changing either, so a map at its cap cannot leave one bucket
        // charged and the other not.
        if let Some(limit) = self.limits.per_target
            && !buckets.targets.contains_key(&target_key)
            && buckets.targets.len() >= MAX_INBOUND_KEY_MATERIAL_RATE_ENTRIES
        {
            drop_full_buckets(&mut buckets.targets, limit, now);
            if buckets.targets.len() >= MAX_INBOUND_KEY_MATERIAL_RATE_ENTRIES {
                return Err(refill_seconds(limit));
            }
        }
        if let Some(limit) = self.limits.per_from
            && !buckets.from.contains_key(from)
            && buckets.from.len() >= MAX_INBOUND_KEY_MATERIAL_RATE_ENTRIES
        {
            drop_full_buckets(&mut buckets.from, limit, now);
            if buckets.from.len() >= MAX_INBOUND_KEY_MATERIAL_RATE_ENTRIES {
                return Err(refill_seconds(limit));
            }
        }
        if let Some(limit) = self.limits.per_target {
            let bucket = buckets.targets.entry(target_key).or_insert(Bucket {
                tokens: limit.burst,
                at_ms: now,
            });
            take_token(bucket, limit, now);
        }
        if let Some(limit) = self.limits.per_from {
            let bucket = buckets.from.entry(from.clone()).or_insert(Bucket {
                tokens: limit.burst,
                at_ms: now,
            });
            take_token(bucket, limit, now);
        }
        Ok(())
    }
}

/// `bucket` refilled to `now`: its tokens, and when they were last set.
fn refill(bucket: &Bucket, limit: RateLimit, now: u64) -> (u32, u64) {
    let refill = limit.refill_ms.max(1);
    let elapsed = now.saturating_sub(bucket.at_ms);
    let earned = elapsed / refill;
    if earned == 0 {
        return (bucket.tokens, bucket.at_ms);
    }
    let tokens = u64::from(bucket.tokens)
        .saturating_add(earned)
        .min(u64::from(limit.burst));
    let mut at_ms = bucket.at_ms.saturating_add(earned.saturating_mul(refill));
    if tokens == u64::from(limit.burst) {
        at_ms = now;
    }
    (u32::try_from(tokens).unwrap_or(limit.burst), at_ms)
}

/// Whole seconds until `bucket` has a token, or 0 if it has one now (or
/// would be created full).
fn wait_for_token(bucket: Option<&Bucket>, limit: RateLimit, now: u64) -> u64 {
    if limit.burst == 0 {
        return 0;
    }
    let Some(bucket) = bucket else {
        return 0;
    };
    let (tokens, at_ms) = refill(bucket, limit, now);
    if tokens > 0 {
        return 0;
    }
    let refill = limit.refill_ms.max(1);
    refill
        .saturating_sub(now.saturating_sub(at_ms))
        .div_ceil(1_000)
        .max(1)
}

/// Takes a token `wait_for_token` promised.
fn take_token(bucket: &mut Bucket, limit: RateLimit, now: u64) {
    let (tokens, at_ms) = refill(bucket, limit, now);
    bucket.tokens = tokens.saturating_sub(1);
    bucket.at_ms = at_ms;
}

/// Drops buckets that are full again: they are indistinguishable from a
/// key never seen, so keeping them only costs memory.
fn drop_full_buckets<K>(buckets: &mut HashMap<K, Bucket>, limit: RateLimit, now: u64) {
    buckets.retain(|_, bucket| refill(bucket, limit, now).0 < limit.burst);
}

/// The `Retry-After` of a refusal caused by a rate-limit map being full.
fn refill_seconds(limit: RateLimit) -> u64 {
    limit.refill_ms.max(1).div_ceil(1_000).max(1)
}

/// RFC 9420 §17.5: the `basic` credential type, which an upload accepts
/// when its identity is the user's URI (decision mimid-1wgh.6.1).
pub const BASIC_CREDENTIAL_TYPE: u16 = 0x0001;

/// The JMAP id of the Client record of the client `client_uri`
/// ([`client_uri`]): its last path segment, the base32 of the SHA-256 of
/// its SignaturePublicKey's exact octets, which uses only JMAP Id
/// characters (RFC 8620 §1.2).
#[must_use]
pub fn client_record_id(client_uri: &str) -> &str {
    client_uri.rsplit('/').next().unwrap_or(client_uri)
}

/// Test only: a hook that runs immediately before the contact check and
/// claim.
#[cfg(any(test, feature = "test-no-fsync"))]
type BeforeClaimHook =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

/// Local users' KeyPackages, and the keyMaterial endpoint that serves them.
pub struct KeyPackages {
    store: Store,
    domain: Domain,
    clock: Arc<dyn Clock>,
    /// The code points of `did_webvh` KeyPackages accepted on upload and
    /// required by keyMaterial requests.
    did_webvh: CodePoints,
    /// Serve a last-resort KeyPackage in more than one response
    /// ([`KeyPackages::with_last_resort_reuse`]).
    reuse_last_resort: bool,
    /// `maxClients` ([`KeyPackages::with_max_clients`]).
    max_clients: Option<u64>,
    /// The inbound keyMaterial token buckets for other providers, if any
    /// limit is on ([`KeyPackages::with_inbound_key_material_limits`]).
    inbound_key_material: Option<InboundKeyMaterialRateLimiter>,
    /// Announces the user whose stored KeyPackages may have changed.
    changes: tokio::sync::broadcast::Sender<String>,
    /// The hub whose current room participant lists can make the
    /// requester a contact (decision mimid-1wgh.369). Weak because the
    /// hub owns this KeyPackages through its local key material.
    contact_oracle: OnceLock<Weak<Hub>>,
    /// Test only: runs immediately before the contact check and claim,
    /// so a test can change the account's mode or records in that window.
    #[cfg(any(test, feature = "test-no-fsync"))]
    before_claim: OnceLock<BeforeClaimHook>,
}

/// How many KeyPackage change announcements a slow subscriber may fall
/// behind. INVENTED, NOT FROM SPEC.
pub const KEY_PACKAGE_CHANGES_CAPACITY: usize = 256;

impl std::fmt::Debug for KeyPackages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPackages")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

/// One client's candidates while a request is served.
struct ClientPlan<'a> {
    client_id: &'a str,
    /// Whether any stored KeyPackage of the client is unexpired and
    /// verifies.
    usable: bool,
    /// The suitable KeyPackages, in order of preference.
    candidates: Vec<(&'a StoredKeyPackage, KeyPackage)>,
}

impl KeyPackages {
    /// KeyPackages of the users of provider `domain`, kept in `store`.
    pub fn new(store: Store, domain: Domain, clock: Arc<dyn Clock>) -> Self {
        let inbound_key_material = InboundKeyMaterialRateLimiter::new(
            InboundKeyMaterialLimits::default(),
            Arc::clone(&clock),
        );
        Self {
            store,
            domain,
            clock,
            did_webvh: CodePoints::DEFAULT,
            reuse_last_resort: false,
            max_clients: Some(DEFAULT_MAX_CLIENTS),
            inbound_key_material: Some(inbound_key_material),
            changes: tokio::sync::broadcast::channel(KEY_PACKAGE_CHANGES_CAPACITY).0,
            contact_oracle: OnceLock::new(),
            #[cfg(any(test, feature = "test-no-fsync"))]
            before_claim: OnceLock::new(),
        }
    }

    /// Sets the hub whose current room participant lists can make a
    /// requester a contact for a target of this provider (decision
    /// mimid-1wgh.369). It is a `Weak` reference: the hub owns this
    /// KeyPackages, so a strong one would be a cycle. Call once, after
    /// the hub is built; later calls leave the first in place.
    pub fn set_contact_oracle(&self, hub: &Arc<Hub>) {
        let _ = self.contact_oracle.set(Arc::downgrade(hub));
    }

    /// As [`KeyPackages::set_contact_oracle`], for a builder chain.
    #[must_use]
    pub fn with_contact_oracle(self, hub: &Arc<Hub>) -> Self {
        self.set_contact_oracle(hub);
        self
    }

    /// Sets a test hook run immediately before the contact check and
    /// claim (feature `test-no-fsync`), so a test can change the
    /// account's mode or consent records in that window.
    #[cfg(any(test, feature = "test-no-fsync"))]
    #[doc(hidden)]
    pub fn set_before_claim_hook<F, Fut>(&self, hook: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let hook: BeforeClaimHook = Arc::new(move || Box::pin(hook()));
        let _ = self.before_claim.set(hook);
    }

    /// Whether a contact oracle is wired, even if its hub has since gone.
    fn has_contact_oracle(&self) -> bool {
        self.contact_oracle.get().is_some()
    }

    /// Whether the request's own room is hosted by this provider and its
    /// current participant list names both users (decision
    /// mimid-1wgh.369). Without an oracle, or after the hub is gone, this
    /// is false.
    async fn contact_allowed(&self, request: &KeyMaterialRequestTbs) -> bool {
        let Some(hub) = self.contact_oracle.get().and_then(Weak::upgrade) else {
            return false;
        };
        hub.contact_allowed(
            request.target_user.as_str(),
            request.requesting_user.as_str(),
            request.room_id.as_str(),
        )
        .await
    }

    /// Sets the inbound keyMaterial limits per (From domain, `targetUser`)
    /// and per From domain alone (bead mimid-7yn7.10), replacing
    /// [`InboundKeyMaterialLimits::default`]. [`InboundKeyMaterialLimits::UNLIMITED`]
    /// turns both off. Only requests from other providers are charged; the
    /// provider's own domain is governed by the live-stream per-account
    /// `KeyMaterial/fetch` limit (bead mimid-7yn7.10.1).
    #[must_use]
    pub fn with_inbound_key_material_limits(mut self, limits: InboundKeyMaterialLimits) -> Self {
        let limits = limits.enabled();
        self.inbound_key_material = (limits.per_target.is_some() || limits.per_from.is_some())
            .then(|| InboundKeyMaterialRateLimiter::new(limits, Arc::clone(&self.clock)));
        self
    }

    /// The inbound keyMaterial limits in force.
    #[must_use]
    pub fn inbound_key_material_limits(&self) -> InboundKeyMaterialLimits {
        self.inbound_key_material
            .as_ref()
            .map_or(InboundKeyMaterialLimits::UNLIMITED, |limiter| {
                limiter.limits
            })
    }

    /// Sets `maxClients`, the most signature keys one user may bind
    /// (docs/design/binary-live-stream.md §4.2, §10), or `None` for no limit.
    /// Without this, [`DEFAULT_MAX_CLIENTS`].
    #[must_use]
    pub fn with_max_clients(mut self, max_clients: Option<u64>) -> Self {
        self.max_clients = max_clients;
        self
    }

    /// `maxClients`, if limited.
    #[must_use]
    pub fn max_clients(&self) -> Option<u64> {
        self.max_clients
    }

    /// The credential types (RFC 9420 §17.5) an upload accepts, in
    /// ascending order: [`BASIC_CREDENTIAL_TYPE`] and `did_webvh` under
    /// the configured code points ([`KeyPackages::with_did_webvh`]). Any
    /// other type fails [`KeyPackages::upload_key_package_with`]'s
    /// identity check. Stated as `ProviderHello`'s `credentialTypes`
    /// (docs/design/binary-live-stream.md §4.2; §9.1 says a provider
    /// SHOULD list them; bead mimid-1wgh.177.1.6).
    #[must_use]
    pub fn credential_types(&self) -> Vec<u16> {
        let mut types = vec![BASIC_CREDENTIAL_TYPE, self.did_webvh.credential_type()];
        types.sort_unstable();
        types.dedup();
        types
    }

    /// The client URI of the client whose leaf signature key is
    /// `signature_key` ([`client_uri`]).
    #[must_use]
    pub fn client_uri_of(&self, signature_key: &[u8]) -> String {
        client_uri(&self.domain, signature_key)
    }

    /// The client URI of the Client record `id` ([`client_record_id`]).
    #[must_use]
    pub fn client_uri_of_record(&self, id: &str) -> String {
        format!("mimi://{}/d/{id}", self.domain)
    }

    /// `user`'s Client records: its bound signature keys.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store fails.
    pub async fn clients(&self, user: &LocalUser) -> Result<Vec<ClientRow>, StoreError> {
        self.store.clients_with_keys(user.as_str()).await
    }

    /// Unbinds `user`'s client `client_uri`: its KeyPackages are destroyed
    /// and it no longer counts toward `maxClients`
    /// (docs/design/binary-live-stream.md §10.2). Returns
    /// whether there was one.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store fails.
    pub async fn unbind_client(
        &self,
        user: &LocalUser,
        client_uri: &str,
    ) -> Result<bool, StoreError> {
        let unbound = self.store.unbind_client(user.as_str(), client_uri).await?;
        if unbound {
            self.announce(user.as_str());
            tracing::info!(
                name: "client_unbound",
                client_uri,
                "a signature key was unbound from its account"
            );
        }
        Ok(unbound)
    }

    /// Records that `user`'s client with the leaf signature key
    /// `signature_key` acted through the mimi capability now, if it is
    /// bound to `user` (clean-room finding C6; [`crate::client_idle`]).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store fails.
    pub async fn record_activity(
        &self,
        user: &LocalUser,
        signature_key: &[u8],
    ) -> Result<(), StoreError> {
        self.store
            .touch_client(user.as_str(), signature_key, self.now_ms())
            .await
            .map(drop)
    }

    /// Unbinds the clients idle for `period` by this KeyPackages' clock,
    /// as a Client/set destroy does, [`crate::client_idle::IDLE_SWEEP_BATCH`]
    /// at a time, and returns how many (clean-room finding C6; the rule is
    /// [`Store::unbind_idle_clients`]'s).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store fails; what earlier batches
    /// unbound stays unbound.
    pub async fn unbind_idle_clients(
        &self,
        period: std::time::Duration,
    ) -> Result<u64, StoreError> {
        let period_ms = u64::try_from(period.as_millis()).unwrap_or(u64::MAX);
        // Idle since before now - period. A period longer than the clock's
        // reading unbinds nothing.
        let Some(cutoff_ms) = self.now_ms().checked_sub(period_ms) else {
            return Ok(0);
        };
        let mut total = 0;
        loop {
            let unbound = self
                .store
                .unbind_idle_clients(cutoff_ms, crate::client_idle::IDLE_SWEEP_BATCH)
                .await?;
            for (user_uri, client_uri) in &unbound {
                self.announce(user_uri);
                tracing::info!(
                    name: "client_unbound_idle",
                    client_uri,
                    "an idle signature key was unbound from its account"
                );
            }
            let count = unbound.len() as u64;
            total += count;
            if count < crate::client_idle::IDLE_SWEEP_BATCH {
                return Ok(total);
            }
            tokio::task::yield_now().await;
        }
    }

    /// Whether an external Commit of `user` with the leaf signature key
    /// `signature_key` may go to the hub (docs/design/binary-live-stream.md
    /// §8.5): `Ok` when the key
    /// is bound to `user` or can be, else why not ([`ClientBinding`]).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store fails.
    pub async fn check_external_join(
        &self,
        user: &LocalUser,
        signature_key: &[u8],
    ) -> Result<Result<(), ClientBinding>, StoreError> {
        let client = self.client_uri_of(signature_key);
        match self.store.client_owner(&client).await? {
            Some(owner) if owner == user.as_str() => return Ok(Ok(())),
            Some(_) => return Ok(Err(ClientBinding::OtherUser)),
            None => {}
        }
        if let Some(maximum) = self.max_clients
            && self.store.client_count(user.as_str()).await? >= maximum
        {
            return Ok(Err(ClientBinding::OverQuota));
        }
        Ok(Ok(()))
    }

    /// Binds `signature_key` to `user`, after the hub accepted an external
    /// Commit with it (docs/design/binary-live-stream.md §8.5), and makes
    /// its Client record.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store fails.
    pub async fn bind_external(
        &self,
        user: &LocalUser,
        signature_key: &[u8],
    ) -> Result<ClientBinding, StoreError> {
        let client = self.client_uri_of(signature_key);
        let bound = self
            .store
            .bind_client(user.as_str(), &client, signature_key, self.max_clients)
            .await?;
        if bound == ClientBinding::Bound {
            self.announce(user.as_str());
            tracing::info!(
                name: "client_bound",
                client_uri = client,
                "an external Commit bound a signature key to its account"
            );
        }
        Ok(bound)
    }

    /// Sets the `did_webvh` code points of accepted KeyPackages. Without
    /// this, [`CodePoints::DEFAULT`] is used.
    #[must_use]
    pub fn with_did_webvh(mut self, code_points: CodePoints) -> Self {
        self.did_webvh = code_points;
        self
    }

    /// Whether a last-resort KeyPackage may be served in more than one
    /// response. Off by default: it is served once, as protocol-07 §5.2
    /// requires ("MUST NOT be provided in any other response"; bead
    /// mimid-gunw). On, it is served whenever its client has no other, as
    /// mls-extensions-11 §6.4 allows ("used more than once") and
    /// docs/design/binary-live-stream.md §9.4 rule 4 permits (a provider
    /// MAY return it again; bead mimid-fl1i). The
    /// conflict is wg item mimid-1dzo.
    #[must_use]
    pub fn with_last_resort_reuse(mut self, reuse: bool) -> Self {
        self.reuse_last_resort = reuse;
        self
    }

    /// Receives the URI of each user whose stored KeyPackages may have
    /// changed: after an upload, a delete, or a keyMaterial hand-out
    /// (bead mimid-1wgh.12.40). A receiver more than
    /// [`KEY_PACKAGE_CHANGES_CAPACITY`] announcements behind gets `Lagged`.
    pub fn subscribe_changes(&self) -> tokio::sync::broadcast::Receiver<String> {
        self.changes.subscribe()
    }

    fn announce(&self, user_uri: &str) {
        // An error only means nobody is subscribed.
        let _ = self.changes.send(user_uri.to_owned());
    }

    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Validates and stores `bytes`, one TLS-encoded KeyPackage (RFC 9420
    /// §10) that `user` uploaded. The checks are listed in the module
    /// documentation.
    ///
    /// # Errors
    ///
    /// Returns [`UploadError::TooLarge`], [`UploadError::Undecodable`],
    /// [`UploadError::Invalid`] or [`UploadError::IdentityMismatch`] for a
    /// KeyPackage that fails a check, [`UploadError::Duplicate`],
    /// [`UploadError::SecondLastResort`] or
    /// [`UploadError::ClientOfAnotherUser`] for one that conflicts with
    /// stored state, and [`UploadError::Store`] if the store fails. Nothing
    /// is stored on error.
    pub async fn upload_key_package(
        &self,
        user: &LocalUser,
        bytes: &[u8],
    ) -> Result<KeyPackageEntry, UploadError> {
        self.upload_key_package_with(user, bytes, InsertOptions::default())
            .await
    }

    /// As [`KeyPackages::upload_key_package`], with the store's `options`:
    /// a last-resort KeyPackage can replace the client's previous one, and
    /// the user's KeyPackage count can be limited
    /// (docs/design/binary-live-stream.md §9.1).
    ///
    /// # Errors
    ///
    /// As [`KeyPackages::upload_key_package`], and
    /// [`UploadError::OverQuota`] past `options.max_key_packages`.
    pub async fn upload_key_package_with(
        &self,
        user: &LocalUser,
        bytes: &[u8],
        options: InsertOptions,
    ) -> Result<KeyPackageEntry, UploadError> {
        if bytes.len() > MAX_BODY_LEN {
            return Err(UploadError::TooLarge);
        }
        let key_package =
            KeyPackage::tls_deserialize_exact(bytes).map_err(UploadError::Undecodable)?;
        let info = key_package
            .verify(at(self.now_ms()))
            .map_err(UploadError::Invalid)?;
        // Decision mimid-1wgh.6.1; for did_webvh, decision
        // mimid-1wgh.4.81.21: the log, verified and bound to the leaf, names
        // the user.
        let names_user = match info.did_webvh(self.did_webvh) {
            Ok(Some(log)) => mimi_didwebvh::mimi_user_uri(&log) == Some(user.as_str()),
            Ok(None) => info.identity() == Some(user.as_str().as_bytes()),
            Err(_) => false,
        };
        if !names_user {
            return Err(UploadError::IdentityMismatch);
        }
        let entry = KeyPackageEntry {
            reference: info.reference().as_bytes().to_vec(),
            client_uri: client_uri(&self.domain, info.signature_key()),
            last_resort: info.is_last_resort(),
            not_after: info.not_after(),
        };
        let outcome = self
            .store
            .insert_key_package_with(
                &NewKeyPackage {
                    client_id: &entry.client_uri,
                    user_uri: user.as_str(),
                    signature_key: info.signature_key(),
                    reference: &entry.reference,
                    bytes,
                    last_resort: entry.last_resort,
                    not_after: entry.not_after,
                },
                InsertOptions {
                    expired_before: Some(self.now_ms() / 1_000),
                    ..options
                },
            )
            .await?;
        match outcome {
            KeyPackageInsert::Inserted => {
                // Clean-room finding C6: an upload is activity.
                self.record_activity(user, info.signature_key()).await?;
                self.announce(user.as_str());
                tracing::info!(
                    name: "key_package_uploaded",
                    client_uri = entry.client_uri,
                    last_resort = entry.last_resort,
                    "KeyPackage uploaded"
                );
                Ok(entry)
            }
            KeyPackageInsert::Duplicate => Err(UploadError::Duplicate),
            KeyPackageInsert::SecondLastResort => Err(UploadError::SecondLastResort),
            KeyPackageInsert::ClientOfAnotherUser => Err(UploadError::ClientOfAnotherUser),
            KeyPackageInsert::OverQuota => Err(UploadError::OverQuota),
            KeyPackageInsert::TooManyClients => Err(UploadError::TooManyClients),
        }
    }

    /// `user`'s stored KeyPackages that have not expired by the clock:
    /// those a keyMaterial request may still be given (bead
    /// mimid-hehk.312).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store fails.
    pub async fn list_key_packages(
        &self,
        user: &LocalUser,
    ) -> Result<Vec<KeyPackageEntry>, StoreError> {
        Ok(self
            .unexpired_key_packages(user)
            .await?
            .into_iter()
            .map(KeyPackageEntry::from)
            .collect())
    }

    /// `user`'s stored KeyPackages whose lifetime, which includes its
    /// `not_after` second (RFC 9420 §7.2), has not ended by the clock.
    async fn unexpired_key_packages(
        &self,
        user: &LocalUser,
    ) -> Result<Vec<StoredKeyPackage>, StoreError> {
        let now = self.now_ms() / 1_000;
        let mut stored = self.store.key_packages_of_user(user.as_str()).await?;
        stored.retain(|kp| kp.not_after >= now);
        Ok(stored)
    }

    /// Deletes every stored KeyPackage expired by the clock, a batch of
    /// [`crate::client_idle::IDLE_SWEEP_BATCH`] per transaction, and
    /// announces each user who lost one (bead mimid-hehk.312). Returns
    /// how many users were announced, counting a user once per batch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store fails; what earlier batches
    /// deleted stays deleted.
    pub async fn delete_expired_key_packages(&self) -> Result<u64, StoreError> {
        let before = self.now_ms() / 1_000;
        let mut total = 0;
        loop {
            let users = self
                .store
                .delete_expired_key_packages(before, crate::client_idle::IDLE_SWEEP_BATCH)
                .await?;
            for user_uri in &users {
                self.announce(user_uri);
            }
            total += users.len() as u64;
            if users.is_empty() {
                return Ok(total);
            }
            tokio::task::yield_now().await;
        }
    }

    /// As [`KeyPackages::list_key_packages`], with each KeyPackage's bytes
    /// as uploaded.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store fails.
    pub async fn list_key_packages_with_bytes(
        &self,
        user: &LocalUser,
    ) -> Result<Vec<(KeyPackageEntry, Vec<u8>)>, StoreError> {
        Ok(self
            .unexpired_key_packages(user)
            .await?
            .into_iter()
            .map(|stored| {
                let bytes = stored.bytes.clone();
                (KeyPackageEntry::from(stored), bytes)
            })
            .collect())
    }

    /// Deletes `user`'s KeyPackage whose TLS-encoded KeyPackageRef is
    /// `reference`. Returns whether one was deleted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store fails.
    pub async fn delete_key_package(
        &self,
        user: &LocalUser,
        reference: &[u8],
    ) -> Result<bool, StoreError> {
        let deleted = self
            .store
            .delete_key_package(user.as_str(), reference)
            .await?;
        if deleted {
            self.announce(user.as_str());
        }
        Ok(deleted)
    }

    /// Handles protocol-07 §5.2 `POST /keyMaterial/{targetUser}` for a user
    /// of this provider: `request` is the body and `from` the domain of the
    /// request's `From` header. Returns the TLS-encoded
    /// [`KeyMaterialResponse`]. The steps are listed in the module
    /// documentation.
    ///
    /// # Errors
    ///
    /// Returns [`KeyMaterialError::InvalidRequest`] if `request` is not
    /// exactly one [`KeyMaterialRequest`], and [`KeyMaterialError::Store`]
    /// or [`KeyMaterialError::Encode`] for internal failures; nothing is
    /// claimed then.
    pub async fn serve_key_material(
        &self,
        from: &Domain,
        target_user: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, KeyMaterialError> {
        self.serve_key_material_requiring(from, target_user, request, &[])
            .await
    }

    /// As [`KeyPackages::serve_key_material`], where a KeyPackage suits the
    /// request only if its LeafNode's `app_components` lists every
    /// component in `required_components` (mls-extensions-11 §5), the
    /// request's required components entry (INVENTED, NOT FROM SPEC;
    /// decision mimid-1wgh.355). A client with usable KeyPackages none of
    /// which lists them is `nothingCompatible`, and none is claimed.
    ///
    /// # Errors
    ///
    /// As for [`KeyPackages::serve_key_material`].
    pub async fn serve_key_material_requiring(
        &self,
        from: &Domain,
        target_user: &str,
        request: &[u8],
        required_components: &[u16],
    ) -> Result<Vec<u8>, KeyMaterialError> {
        let decoded = KeyMaterialRequest::tls_deserialize_exact(request)
            .map_err(KeyMaterialError::InvalidRequest)?;
        let tbs = decoded.tbs();
        if tbs.target_user.as_str() != target_user {
            return refuse(target_user, "targetUser is not the request path's");
        }
        // The signed targetUser and the path agree byte for byte above; the
        // user is looked up by the RFC 3986 §6.2.2 normal form (decision
        // mimid-1wgh.52).
        let user = normalized_for_lookup(target_user, "targetUser");
        // protocol-07 §2.1; decision mimid-1wgh.6.76
        if user_uri_domain(&user).as_ref() != Some(&self.domain) {
            return refuse(target_user, "targetUser is not a user of this provider");
        }
        if decoded.verify().is_err() {
            return refuse(target_user, "signature does not verify");
        }
        // Decision mimid-1wgh.7.10.
        if tbs.requester_credential.identity() != Some(tbs.requesting_user.as_str().as_bytes()) {
            return refuse(target_user, "requestingUser is not the credential identity");
        }
        if tbs.room_id.is_empty() {
            return refuse(target_user, "no roomId");
        }
        if identity_domain(tbs.room_id.as_str().as_bytes()).as_ref() != Some(from) {
            return refuse(target_user, "From domain is not the roomId authority");
        }
        // docs/design/binary-live-stream.md §11.7 (bead mimid-1wgh.12.43),
        // with the account's explicit/implicit policy (decision
        // mimid-1wgh.369). Decisions and revokes are settled now. An
        // explicit account with no decision can still be allowed by
        // contact; without an oracle it is settled now rather than doing
        // the work below.
        let consent_check = consent::check(&self.store, tbs).await?;
        if let Some(code) = consent_check.refusal {
            return refuse_with(target_user, code, "the target user refused consent");
        }
        if consent_check.contact_needed && !self.has_contact_oracle() {
            let refusal = consent_check
                .snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.evaluate(false))
                .map(consent::user_code);
            if let Some(code) = refusal {
                return refuse_with(target_user, code, "the target user refused consent");
            }
        }
        let clients = self.store.clients_of_user(&user).await?;
        if clients.is_empty() {
            // Decision mimid-1wgh.7.9.
            return refuse(target_user, "unknown user");
        }
        // Charge the request before anything is claimed: a request over
        // either limit must not exhaust the target's KeyPackages
        // (bead mimid-7yn7.10). The provider's own domain is not charged:
        // its accounts already have the live-stream KeyMaterial/fetch
        // limit (bead mimid-7yn7.10.1).
        if from != &self.domain
            && let Some(limiter) = &self.inbound_key_material
            && let Err(retry_after_s) = limiter.take(from, target_user)
        {
            tracing::debug!(
                peer = %from,
                target_user,
                retry_after_s,
                "inbound keyMaterial rate limited"
            );
            return Err(KeyMaterialError::RateLimited { retry_after_s });
        }

        let now_ms = self.now_ms();
        let now = at(now_ms);
        let now_seconds = now_ms / 1_000;
        let stored = self.store.key_packages_of_user(&user).await?;
        let mut plans: Vec<ClientPlan<'_>> = clients
            .iter()
            .map(|client_id| ClientPlan {
                client_id,
                usable: false,
                candidates: Vec::new(),
            })
            .collect();
        // `stored` is ordered by client, one-time before last-resort, then
        // soonest not_after: the order of preference.
        for kp in &stored {
            let Some(plan) = plans.iter_mut().find(|plan| plan.client_id == kp.client_id) else {
                continue;
            };
            // §5.2: expired key material MUST NOT be provided.
            if kp.not_after < now_seconds {
                continue;
            }
            let key_package = match KeyPackage::tls_deserialize_exact(kp.bytes.as_slice()) {
                Ok(key_package) => key_package,
                Err(error) => {
                    tracing::warn!(
                        name: "stored_key_package_undecodable",
                        client_uri = kp.client_id,
                        error = &error as &dyn std::error::Error,
                        "stored KeyPackage does not decode; not served"
                    );
                    continue;
                }
            };
            let info = match key_package.verify(now) {
                Ok(info) => info,
                Err(error) => {
                    tracing::debug!(
                        client_uri = kp.client_id,
                        error = &error as &dyn std::error::Error,
                        "stored KeyPackage does not verify now; not served"
                    );
                    continue;
                }
            };
            plan.usable = true;
            // A request that requires did_webvh also needs the record
            // component, which RequiredCapabilities cannot name (decision
            // mimid-1wgh.4.81.36); the required components entry names
            // the room's (decision mimid-1wgh.355).
            if info.satisfies(&tbs.required_capabilities, &tbs.acceptable_ciphersuites)
                && info.lists_components(required_components)
                && mimi_didwebvh::key_package_lists_record(
                    &info,
                    &tbs.required_capabilities,
                    self.did_webvh,
                )
            {
                plan.candidates.push((kp, key_package));
            }
        }

        let candidates: Vec<Vec<ClaimCandidate<'_>>> = plans
            .iter()
            .map(|plan| {
                plan.candidates
                    .iter()
                    .map(|(kp, _)| ClaimCandidate {
                        reference: &kp.reference,
                        client_id: &kp.client_id,
                        last_resort: kp.last_resort,
                    })
                    .collect()
            })
            .collect();
        // Consent records are keyed by RFC 3986 normal form (decision
        // mimid-1wgh.52), as the pre-check above used; the claim's
        // transaction must read the same rows.
        let requester = normalized_for_lookup(tbs.requesting_user.as_str(), "requestingUser");
        let room = normalized_for_lookup(tbs.room_id.as_str(), "roomId");
        let claim = KeyPackageClaim {
            user_uri: &user,
            requester: &requester,
            room_id: &room,
            claimed_at: now_ms,
            reuse_last_resort: self.reuse_last_resort,
        };
        // Contact is linearized here, immediately before the claim:
        // whatever the early snapshot said, the account may have changed
        // since, and the claim re-reads its mode and decisions. When an
        // oracle is wired it is consulted even if the early snapshot was
        // implicit or had a grant, so a change to explicit or a destroyed
        // grant cannot lose the contact it should have. A leave after
        // this check does not retract an authorized request; the next
        // request sees the new participant list (decision
        // mimid-1wgh.369).
        #[cfg(any(test, feature = "test-no-fsync"))]
        if let Some(hook) = self.before_claim.get() {
            hook().await;
        }
        let contact_allowed = self.contact_allowed(tbs).await;
        let chosen = match self
            .store
            .claim_key_packages(&claim, &candidates, contact_allowed)
            .await
        {
            Ok(chosen) => chosen,
            // The policy moved between the first check and the claim:
            // answer the matching §5.2 code, not a 500 (decision
            // mimid-1wgh.369).
            Err(ClaimError::Consent(refusal)) => {
                return refuse_with(
                    target_user,
                    consent::user_code(refusal),
                    "the target user's consent changed before the claim",
                );
            }
            Err(ClaimError::Store(error)) => return Err(error.into()),
        };

        let mut served = 0;
        let mut response_clients = Vec::with_capacity(plans.len());
        for (plan, pick) in plans.into_iter().zip(chosen) {
            let client_uri = IdentifierUri::new(plan.client_id)
                .map_err(|_| StoreError::Corrupt("client.client_id is not a URI"))?;
            // A client whose candidates were all claimed meanwhile is
            // exhausted, not incompatible.
            let incompatible = plan.usable && plan.candidates.is_empty();
            let picked = pick.and_then(|index| plan.candidates.into_iter().nth(index));
            response_clients.push(match picked {
                Some((_, key_package)) => {
                    served += 1;
                    ClientKeyMaterial::Success {
                        client_uri,
                        key_package,
                    }
                }
                None if incompatible => ClientKeyMaterial::NothingCompatible {
                    client_uri,
                    client_capabilities: None,
                },
                None => ClientKeyMaterial::KeyMaterialExhausted { client_uri },
            });
        }
        if served > 0 {
            self.announce(&user);
        }
        let user_status = if served == response_clients.len() {
            KeyMaterialUserCode::Success
        } else if served > 0 {
            KeyMaterialUserCode::PartialSuccess
        } else {
            KeyMaterialUserCode::NoCompatibleMaterial
        };
        tracing::info!(
            name: "key_material_served",
            room_id = tbs.room_id.as_str(),
            user_status = ?user_status,
            clients = response_clients.len(),
            served,
            required_components = ?required_components,
            "keyMaterial served"
        );
        KeyMaterialResponse {
            protocol: Protocol::Mls10,
            user_status,
            user_uri: tbs.target_user.clone(),
            clients: response_clients,
        }
        .tls_serialize_detached()
        .map_err(KeyMaterialError::Encode)
    }
}

impl LocalKeyMaterial for KeyPackages {
    fn key_material<'a>(
        &'a self,
        target_user: &'a str,
        from: &'a Domain,
        request: &'a [u8],
        required_components: &'a [u16],
    ) -> LocalKeyMaterialFuture<'a> {
        Box::pin(async move {
            self.serve_key_material_requiring(from, target_user, request, required_components)
                .await
                .map_err(Into::into)
        })
    }
}

/// `ms` milliseconds after the UNIX epoch.
fn at(ms: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(ms)
}

/// Logs why a request is refused and answers `noConsent`.
fn refuse(target_user: &str, reason: &str) -> Result<Vec<u8>, KeyMaterialError> {
    refuse_with(target_user, KeyMaterialUserCode::NoConsent, reason)
}

/// Logs why a request is refused and answers `code`, with no clients.
fn refuse_with(
    target_user: &str,
    code: KeyMaterialUserCode,
    reason: &str,
) -> Result<Vec<u8>, KeyMaterialError> {
    tracing::debug!(reason, ?code, "keyMaterial refused");
    // An unparsable path value is answered with an empty userUri.
    KeyMaterialResponse {
        protocol: Protocol::Mls10,
        user_status: code,
        user_uri: IdentifierUri::new(target_user).unwrap_or_default(),
        clients: Vec::new(),
    }
    .tls_serialize_detached()
    .map_err(KeyMaterialError::Encode)
}

/// Why a KeyPackage upload was refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UploadError {
    /// The upload is longer than [`MAX_BODY_LEN`].
    #[error("KeyPackage too large")]
    TooLarge,
    /// The upload is not exactly one KeyPackage.
    #[error("undecodable KeyPackage")]
    Undecodable(#[source] mimi_mls::tls_codec::Error),
    /// The KeyPackage fails [`KeyPackage::verify`].
    #[error("invalid KeyPackage")]
    Invalid(#[source] KeyPackageError),
    /// The KeyPackage's credential is not a BasicCredential naming the
    /// uploading user (decision mimid-1wgh.6.1), nor a `did_webvh`
    /// credential whose verified log names the user (decision
    /// mimid-1wgh.4.81.21).
    #[error("the KeyPackage credential does not name the user")]
    IdentityMismatch,
    /// The KeyPackage is already stored, or was already served.
    #[error("duplicate KeyPackage")]
    Duplicate,
    /// The client already has a last-resort KeyPackage (decision
    /// mimid-1wgh.12.16).
    #[error("the client already has a last-resort KeyPackage")]
    SecondLastResort,
    /// The KeyPackage's signature key names a client of another user.
    #[error("the client belongs to another user")]
    ClientOfAnotherUser,
    /// The user would have more KeyPackages than allowed.
    #[error("too many KeyPackages")]
    OverQuota,
    /// The KeyPackage's signature key is new and the user has `maxClients`
    /// clients already.
    #[error("too many clients")]
    TooManyClients,
    /// The store failed.
    #[error("database error")]
    Store(#[from] StoreError),
}

/// An error serving a keyMaterial request.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyMaterialError {
    /// The request body does not decode.
    #[error("undecodable request")]
    InvalidRequest(#[source] mimi_mls::tls_codec::Error),
    /// The request is over the external From domain's or the (external
    /// From domain, `targetUser`)'s rate limit (bead mimid-7yn7.10).
    /// Nothing was claimed.
    #[error("keyMaterial rate limit exceeded; retry after {retry_after_s} s")]
    RateLimited {
        /// Whole seconds until a token is available.
        retry_after_s: u64,
    },
    /// The store failed.
    #[error("database error")]
    Store(#[from] StoreError),
    /// The response could not be encoded.
    #[error("cannot encode the response")]
    Encode(#[source] mimi_mls::tls_codec::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ManualClock(Mutex<u64>);

    impl Clock for ManualClock {
        fn now_ms(&self) -> u64 {
            *self.0.lock().unwrap()
        }
    }

    /// The per-target buckets are independent, and so is another
    /// provider's; a refusal by the per-From bucket does not consume the
    /// target's token; both refill.
    #[test]
    fn inbound_key_material_buckets_are_keyed_and_refill() {
        let clock = Arc::new(ManualClock(Mutex::new(10_000)));
        let limiter = InboundKeyMaterialRateLimiter::new(
            InboundKeyMaterialLimits {
                per_target: Some(RateLimit {
                    burst: 2,
                    refill_ms: 1_500,
                }),
                per_from: Some(RateLimit {
                    burst: 3,
                    refill_ms: 500,
                }),
            },
            clock.clone(),
        );
        let a = Domain::try_from("a.example".to_owned()).unwrap();
        let c = Domain::try_from("c.example".to_owned()).unwrap();

        assert_eq!(limiter.take(&a, "t1"), Ok(()));
        assert_eq!(limiter.take(&a, "t1"), Ok(()));
        assert_eq!(limiter.take(&a, "t1"), Err(2));
        // Another target of the same provider: its own bucket.
        assert_eq!(limiter.take(&a, "t2"), Ok(()));
        // The provider's bucket is now empty; another target is refused
        // by it, without taking a token from that target's bucket.
        assert_eq!(limiter.take(&a, "t3"), Err(1));
        // Another provider has its own buckets.
        assert_eq!(limiter.take(&c, "t3"), Ok(()));

        *clock.0.lock().unwrap() = 11_500;
        // The target bucket has one token again, and the provider's has
        // refilled to its burst.
        assert_eq!(limiter.take(&a, "t1"), Ok(()));
        assert_eq!(limiter.take(&a, "t3"), Ok(()));
    }

    #[test]
    fn a_from_refusal_does_not_spend_the_targets_token() {
        let clock = Arc::new(ManualClock(Mutex::new(0)));
        let limiter = InboundKeyMaterialRateLimiter::new(
            InboundKeyMaterialLimits {
                per_target: Some(RateLimit {
                    burst: 1,
                    refill_ms: 10_000,
                }),
                per_from: Some(RateLimit {
                    burst: 1,
                    refill_ms: 500,
                }),
            },
            clock.clone(),
        );
        let a = Domain::try_from("a.example".to_owned()).unwrap();
        assert_eq!(limiter.take(&a, "t1"), Ok(()));
        // t2 is refused by the From bucket alone.
        assert_eq!(limiter.take(&a, "t2"), Err(1));
        // The From bucket has a token again; t2's bucket was not touched
        // by the refusal, so t2 is allowed at once.
        *clock.0.lock().unwrap() = 500;
        assert_eq!(limiter.take(&a, "t2"), Ok(()));
    }

    #[test]
    fn unlimited_inbound_key_material_limits_take_nothing() {
        let clock = Arc::new(ManualClock(Mutex::new(0)));
        let limiter =
            InboundKeyMaterialRateLimiter::new(InboundKeyMaterialLimits::UNLIMITED, clock);
        let from = Domain::try_from("a.example".to_owned()).unwrap();
        for _ in 0..10 {
            assert_eq!(limiter.take(&from, "target"), Ok(()));
        }
    }

    #[test]
    fn base32_matches_rfc_4648_test_vectors() {
        // RFC 4648 §10: the encodings of the first 0 to 6 bytes of
        // "foobar", lowercased and with the padding removed.
        for (len, expected) in [
            (0, ""),
            (1, "my"),
            (2, "mzxq"),
            (3, "mzxw6"),
            (4, "mzxw6yq"),
            (5, "mzxw6ytb"),
            (6, "mzxw6ytboi"),
        ] {
            assert_eq!(base32(&b"foobar"[..len]), expected, "{len}");
        }
    }

    /// Decision mimid-1wgh.7.8, amended (bead mimid-1wgh.177.1.26,
    /// clean-room finding S4): the hash covers the SignaturePublicKey's
    /// exact octets, its one-octet length prefix 0x20 included, the bytes
    /// `ListClients` carries as `signatureKey`.
    #[test]
    fn client_uri_hashes_the_signature_public_key_with_its_length_prefix() {
        // Oracle: Python 3,
        // 'mimi://b.example/d/' + base64.b32encode(
        //     hashlib.sha256(bytes([0x20]) + bytes(range(32))).digest()
        // ).decode().lower().rstrip('=')
        let key: Vec<u8> = (0..32).collect();
        assert_eq!(
            client_uri(&Domain::try_from("b.example".to_owned()).unwrap(), &key),
            "mimi://b.example/d/enx3tfyhyo7uea4jc27gemlqqqhaqymurefppvkjraabp3ixwygq"
        );
    }

    /// RFC 9420 §2.1.2: the length prefix of a vector of 63, 64, 16383
    /// and 16384 octets, at each width's edge. Oracle: the RFC's table.
    #[test]
    fn signature_public_key_octets_carry_the_rfc_9420_length_prefix() {
        for (len, prefix) in [
            (0_usize, &[0x00][..]),
            (63, &[0x3f]),
            (64, &[0x40, 0x40]),
            (16_383, &[0x7f, 0xff]),
            (16_384, &[0x80, 0x00, 0x40, 0x00]),
        ] {
            let octets = signature_public_key_octets(&vec![7; len]);
            assert_eq!(&octets[..prefix.len()], prefix, "{len}");
            assert_eq!(octets.len(), prefix.len() + len, "{len}");
        }
    }
}
