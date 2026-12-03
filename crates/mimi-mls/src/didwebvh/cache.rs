//! The verified `did_webvh` logs this process holds (bead
//! mimid-1wgh.4.81.41).
//!
//! draft-atwood-mls-didwebvh-credential-00 §Resource Use:
//! "Implementations SHOULD verify a log shared by several leaves once."
//! One cache serves every [`Member`](crate::member::Member) and
//! [`Observer`](crate::observer::Observer) in the process, so a contact's
//! log is verified once however many rooms it appears in, and joining a
//! room by Welcome or external Commit finds the logs other rooms verified.
//!
//! The key is the SHA-256 of the credential content exactly as received
//! (`Credential::serialized_content`). Verification is a pure function of
//! those octets, so an entry is never stale: the cache needs a bound, never
//! an invalidation (Mark 2026-12-02: cache immutable or append-only state).
//! Refusals are not cached; a refused log is verified again each time.
//!
//! The bound is [`LOG_CACHE_CAPACITY`] entries, least recently used evicted
//! first. INVENTED, NOT FROM SPEC (decision mimid-1wgh.227).
//!
//! # Limitations
//!
//! - Eviction scans every entry for the least recently used: up to
//!   [`LOG_CACHE_CAPACITY`] comparisons on a miss, against a full log
//!   verification the miss costs anyway.
//! - The bound counts entries, not octets. A verified log can take a few
//!   times its credential's [`MAX_DID_LOG_LENGTH`](mls_didwebvh::MAX_DID_LOG_LENGTH)
//!   in memory (chiefly its head document, held as a `serde_json::Value`),
//!   so a hostile peer can make the cache hold about 1 GiB; a real log's
//!   entry is a few KiB.
//! - Two threads that miss on the same credential at once both verify it;
//!   the second insert finds the first's and keeps it. Equal octets give
//!   equal logs, so nothing is lost but the time.
//! - Two credentials whose contents have the same SHA-256 would share an
//!   entry; finding such a pair is a SHA-256 collision.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use mls_didwebvh::{CodePoints, DidWebvhCredential, VerifiedLog, verify_credential};
use openmls::prelude::{Credential, CredentialType};
use sha2::{Digest, Sha256};

use super::DidWebvhError;

/// Verified logs the process-wide cache keeps: room for the current logs
/// of a few hundred contacts, across every room.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.227).
pub(crate) const LOG_CACHE_CAPACITY: usize = 256;

/// The cache every group in the process shares.
static SHARED: LazyLock<LogCache> = LazyLock::new(|| LogCache::new(LOG_CACHE_CAPACITY));

/// The cache every group in the process shares.
pub(crate) fn shared() -> &'static LogCache {
    &SHARED
}

/// SHA-256 of a credential's content as received.
type Key = [u8; 32];

/// A bounded map from credential content to its verified log.
pub(crate) struct LogCache {
    capacity: usize,
    inner: Mutex<Inner>,
}

struct Inner {
    logs: HashMap<Key, Entry>,
    /// Advanced on every lookup; an entry's `used` is the tick of its
    /// last lookup.
    tick: u64,
}

struct Entry {
    log: Arc<VerifiedLog>,
    used: u64,
}

impl LogCache {
    pub(crate) fn new(capacity: usize) -> Self {
        LogCache {
            capacity,
            inner: Mutex::new(Inner {
                logs: HashMap::new(),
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
            if let Some(entry) = inner.logs.get_mut(&key) {
                entry.used = tick;
                return Ok(Some(Arc::clone(&entry.log)));
            }
        }
        let decoded = DidWebvhCredential::decode(content).map_err(DidWebvhError::Credential)?;
        #[cfg(test)]
        super::verifications::record(content);
        let log = Arc::new(verify_credential(&decoded).map_err(DidWebvhError::Log)?);
        let mut inner = self.lock();
        inner.tick += 1;
        let tick = inner.tick;
        if !inner.logs.contains_key(&key) && inner.logs.len() >= self.capacity {
            let oldest = inner
                .logs
                .iter()
                .min_by_key(|(_, entry)| entry.used)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                inner.logs.remove(&oldest);
            }
        }
        if self.capacity > 0 {
            let entry = inner.logs.entry(key).or_insert(Entry {
                log: Arc::clone(&log),
                used: tick,
            });
            entry.used = tick;
            return Ok(Some(Arc::clone(&entry.log)));
        }
        Ok(Some(log))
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

    /// A panic while the lock was held leaves the map whole (every
    /// mutation is a single map call), so a poisoned lock is used as is.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().logs.len()
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, content: &[u8]) -> bool {
        self.lock()
            .logs
            .contains_key(&<Key>::from(Sha256::digest(content)))
    }
}
