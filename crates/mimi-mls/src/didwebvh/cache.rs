//! The verified `did_webvh` logs this process holds (bead
//! mimid-1wgh.4.81.41), and the prefixes it resumes from when a log grows
//! (bead mimid-1wgh.4.81.40).
//!
//! draft-atwood-mls-didwebvh-credential-00 §Resource Use:
//! "Implementations SHOULD verify a log shared by several leaves once."
//! One cache serves every [`Member`](crate::member::Member) and
//! [`Observer`](crate::observer::Observer) in the process, so a contact's
//! log is verified once however many rooms it appears in, and joining a
//! room by Welcome or external Commit finds the logs other rooms verified.
//!
//! The key of a verified log is the SHA-256 of the credential content
//! exactly as received (`Credential::serialized_content`). Verification is
//! a pure function of those octets, so an entry is never stale: the cache
//! needs a bound, never an invalidation (Mark 2026-12-02: cache immutable
//! or append-only state). Refusals are not cached; a refused log is
//! verified again each time.
//!
//! A did:webvh log only grows, so beside each verified log the cache keeps
//! its [`LogPrefix`], keyed by (SCID, entry count, SHA-256 of the last
//! entry's line). A credential that misses is looked up by its own lines,
//! from the last down; on a hit only the entries after the prefix are
//! verified ([`mls_didwebvh::verify_credential_from`], which falls back
//! to verifying every entry on any failure, so the answer is always the
//! full verification's). The SCID and not the head DID is in the key,
//! since a portable DID's head DID changes on a move. A hit whose earlier
//! entries turn out to differ is a log rewritten under the same SCID, and
//! is logged as `did_webvh_log_rewritten`, rate limited (mimid-telemetry
//! `Refusal`).
//!
//! The bounds are [`LOG_CACHE_CAPACITY`] logs and [`PREFIX_CACHE_CAPACITY`]
//! prefixes, least recently used evicted first. INVENTED, NOT FROM SPEC
//! (decisions mimid-1wgh.227, mimid-1wgh.228).
//!
//! # Limitations
//!
//! - Eviction scans every entry for the least recently used: up to
//!   [`LOG_CACHE_CAPACITY`] comparisons on a miss, against a log
//!   verification the miss costs anyway.
//! - The bounds count entries, not octets. A verified log can take a few
//!   times its credential's [`MAX_DID_LOG_LENGTH`](mls_didwebvh::MAX_DID_LOG_LENGTH)
//!   in memory (chiefly its head document, held as a `serde_json::Value`),
//!   and a prefix holds every version's document, so a hostile peer can
//!   make the cache hold about 1 GiB of logs and as much again of
//!   prefixes; a real log's entry is a few KiB.
//! - Looking up a prefix hashes the new log's lines from the last down
//!   until one matches: on a miss, every line, about the cost of one
//!   SHA-256 over the log.
//! - Two threads that miss on the same credential at once both verify it;
//!   the second insert finds the first's and keeps it. Equal octets give
//!   equal logs, so nothing is lost but the time.
//! - Two credentials whose contents have the same SHA-256 would share an
//!   entry; finding such a pair is a SHA-256 collision.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use mimid_telemetry::refusals::Refusal;
use mls_didwebvh::{
    CodePoints, DidWebvhCredential, LogPrefix, Resumption, VerifiedLog, verify_credential_from,
};
use openmls::prelude::{Credential, CredentialType};
use sha2::{Digest, Sha256};

use super::DidWebvhError;

/// Verified logs the process-wide cache keeps: room for the current logs
/// of a few hundred contacts, across every room.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.227).
pub(crate) const LOG_CACHE_CAPACITY: usize = 256;

/// Prefixes the process-wide cache keeps to resume from: a log grows
/// rarely, and a miss costs one full verification. Lower than
/// [`LOG_CACHE_CAPACITY`] because a prefix holds every version's DID
/// document. INVENTED, NOT FROM SPEC (decision mimid-1wgh.228).
pub(crate) const PREFIX_CACHE_CAPACITY: usize = 64;

/// The cache every group in the process shares.
static SHARED: LazyLock<LogCache> =
    LazyLock::new(|| LogCache::new(LOG_CACHE_CAPACITY, PREFIX_CACHE_CAPACITY));

/// The cache every group in the process shares.
pub(crate) fn shared() -> &'static LogCache {
    &SHARED
}

/// SHA-256 of a credential's content as received.
type Key = [u8; 32];

/// A prefix's SCID, entry count and SHA-256 of its last entry's line.
type PrefixKey = (String, usize, [u8; 32]);

/// Verified logs and prefixes, each bounded.
pub(crate) struct LogCache {
    inner: Mutex<Inner>,
}

struct Inner {
    logs: Lru<Key, Arc<VerifiedLog>>,
    prefixes: Lru<PrefixKey, Arc<LogPrefix>>,
    /// Advanced on every lookup; an entry's `used` is the tick of its
    /// last lookup.
    tick: u64,
}

/// A map that evicts its least recently used entry when full.
struct Lru<K, V> {
    capacity: usize,
    entries: HashMap<K, (V, u64)>,
}

impl<K: Eq + Hash + Clone, V: Clone> Lru<K, V> {
    fn new(capacity: usize) -> Self {
        Lru {
            capacity,
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, key: &K, tick: u64) -> Option<V> {
        let (value, used) = self.entries.get_mut(key)?;
        *used = tick;
        Some(value.clone())
    }

    /// Inserts `value` unless `key` is already there, and returns what
    /// the map holds for `key` (with a capacity of zero, `value`).
    fn insert(&mut self, key: K, value: V, tick: u64) -> V {
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        if self.capacity == 0 {
            return value;
        }
        let (held, used) = self.entries.entry(key).or_insert((value, tick));
        *used = tick;
        held.clone()
    }
}

/// The first entry's `scid` parameter, read without verifying.
fn first_scid(lines: &[&[u8]]) -> Option<String> {
    let entry: serde_json::Value = serde_json::from_slice(lines.first()?).ok()?;
    entry["parameters"]["scid"].as_str().map(str::to_owned)
}

impl LogCache {
    pub(crate) fn new(log_capacity: usize, prefix_capacity: usize) -> Self {
        LogCache {
            inner: Mutex::new(Inner {
                logs: Lru::new(log_capacity),
                prefixes: Lru::new(prefix_capacity),
                tick: 0,
            }),
        }
    }

    /// The verified log of `credential`, or `None` if it is not a
    /// `did_webvh` credential under `code_points`. The log is verified
    /// without the lock held.
    pub(crate) fn verify(
        &self,
        code_points: CodePoints,
        credential: &Credential,
    ) -> Result<Option<Arc<VerifiedLog>>, DidWebvhError> {
        if credential.credential_type() != CredentialType::from(code_points.credential_type()) {
            return Ok(None);
        }
        let content = credential.serialized_content();
        let key: Key = Sha256::digest(content).into();
        {
            let mut inner = self.lock();
            inner.tick += 1;
            let tick = inner.tick;
            if let Some(log) = inner.logs.get(&key, tick) {
                return Ok(Some(log));
            }
        }
        let decoded = DidWebvhCredential::decode(content).map_err(DidWebvhError::Credential)?;
        let lines: Vec<&[u8]> = decoded
            .did_log()
            .split_inclusive(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\n").unwrap_or(line))
            .collect();
        let scid = first_scid(&lines);
        let prefix = scid
            .as_ref()
            .and_then(|scid| self.find_prefix(scid, &lines));
        let verification = verify_credential_from(prefix.as_deref(), &decoded);
        #[cfg(test)]
        super::verifications::record(content, verification.resumption);
        if verification.resumption == Resumption::PrefixMismatch
            && let Some(suppressed) = Refusal::DidWebvhLogRewritten.count()
        {
            tracing::warn!(
                name: "did_webvh_log_rewritten",
                scid = scid.as_deref().unwrap_or(""),
                entries = prefix.as_ref().map_or(0, |p| p.entry_count()),
                suppressed,
                "a did:webvh log differs in an earlier entry from one already verified for its SCID"
            );
        }
        let log = Arc::new(verification.result.map_err(DidWebvhError::Log)?);
        let mut inner = self.lock();
        inner.tick += 1;
        let tick = inner.tick;
        if let (Some(scid), Some(next), Some(last)) = (scid, verification.prefix, lines.last()) {
            let key = (scid, next.entry_count(), Sha256::digest(last).into());
            inner.prefixes.insert(key, Arc::new(next), tick);
        }
        Ok(Some(inner.logs.insert(key, log, tick)))
    }

    /// The longest cached prefix of `lines` under `scid`: the one whose
    /// last entry's line is byte-identical to the log's line at the same
    /// position. That its earlier lines match too is checked when it is
    /// used.
    fn find_prefix(&self, scid: &str, lines: &[&[u8]]) -> Option<Arc<LogPrefix>> {
        let mut inner = self.lock();
        if inner.prefixes.entries.is_empty() {
            return None;
        }
        inner.tick += 1;
        let tick = inner.tick;
        (1..=lines.len()).rev().find_map(|count| {
            let key = (
                scid.to_owned(),
                count,
                Sha256::digest(lines[count - 1]).into(),
            );
            inner.prefixes.get(&key, tick)
        })
    }

    /// Verifies `leaf`'s credential and its binding to the leaf's
    /// `signature_key`. Returns the log, or `None` for another credential
    /// type.
    pub(crate) fn verify_leaf(
        &self,
        code_points: CodePoints,
        leaf: &openmls::prelude::LeafNode,
    ) -> Result<Option<Arc<VerifiedLog>>, DidWebvhError> {
        let Some(log) = self.verify(code_points, leaf.credential())? else {
            return Ok(None);
        };
        mls_didwebvh::rules::check_binding(leaf.signature_key().as_slice(), &log)
            .map_err(DidWebvhError::Rule)?;
        Ok(Some(log))
    }

    /// A panic while the lock was held leaves the maps whole (every
    /// mutation is a single map call), so a poisoned lock is used as is.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().logs.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn prefixes(&self) -> usize {
        self.lock().prefixes.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, content: &[u8]) -> bool {
        self.lock()
            .logs
            .entries
            .contains_key(&<Key>::from(Sha256::digest(content)))
    }
}
