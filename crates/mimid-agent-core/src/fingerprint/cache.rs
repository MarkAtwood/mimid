//! The halves already computed in this process, keyed by exactly the
//! octets hashed (bead mimid-7n7n.25).
//!
//! A half is a pure function of (version, key, id), so an entry is
//! never stale: the cache needs a bound, never an invalidation (Mark
//! 2026-12-02: cache immutable or append-only state). The key is the
//! whole tuple a half hashes: the version octets, `key`
//! as hashed (the SCID's ASCII octets, or the SignaturePublicKey with
//! its TLS length prefix) and `id` as hashed (the normalized user URI).
//! Nothing derived from them, a digest included, stands in for them.
//!
//! The bound is [`CAPACITY`] entries, least recently used evicted
//! first. INVENTED, NOT FROM SPEC (decision mimid-1wgh.219).
//!
//! # Limitations
//!
//! - Eviction scans every entry for the least recently used: up to
//!   [`CAPACITY`] comparisons on a miss, against the [`super::ITERATIONS`]
//!   SHA-512 rounds the miss costs anyway.
//! - The bound counts entries, not octets. An entry holds its inputs, at
//!   most about 12 KiB ([`super::MAX_SIGNATURE_KEY_LEN`] plus
//!   [`super::MAX_USER_URI_LEN`]), so the cache holds at most about
//!   12 MiB; an entry for a real SCID or key and URI is under 200 octets.
//! - Two threads that miss on the same inputs at once both compute the
//!   half; the second insert finds the first's and keeps it. Equal inputs
//!   give equal halves, so nothing is lost but the time.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use super::Half;

/// Entries the process-wide cache keeps: room for a few hundred
/// contacts' halves and their devices' fingerprints. INVENTED, NOT FROM
/// SPEC (decision mimid-1wgh.219).
pub const CAPACITY: usize = 1024;

/// The octets one half is computed over.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct Inputs {
    version: [u8; 2],
    key: Box<[u8]>,
    id: Box<[u8]>,
}

impl Inputs {
    pub(super) fn new(version: [u8; 2], key: &[u8], id: &[u8]) -> Self {
        Inputs {
            version,
            key: key.into(),
            id: id.into(),
        }
    }
}

/// A bounded map from [`Inputs`] to the half computed over them.
pub(super) struct HalfCache {
    capacity: usize,
    inner: Mutex<Inner>,
}

struct Inner {
    entries: HashMap<Inputs, Entry>,
    /// Advanced on every lookup; an entry's `used` is the tick of its
    /// last lookup.
    tick: u64,
}

struct Entry {
    half: Half,
    used: u64,
}

impl HalfCache {
    pub(super) fn new(capacity: usize) -> Self {
        HalfCache {
            capacity,
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                tick: 0,
            }),
        }
    }

    /// The half for `inputs`: the cached one, or `compute()`'s, which is
    /// then cached. `compute` runs without the lock held.
    pub(super) fn get_or_compute(&self, inputs: Inputs, compute: impl FnOnce() -> Half) -> Half {
        {
            let mut inner = self.lock();
            inner.tick += 1;
            let tick = inner.tick;
            if let Some(entry) = inner.entries.get_mut(&inputs) {
                entry.used = tick;
                return entry.half;
            }
        }
        let half = compute();
        let mut inner = self.lock();
        inner.tick += 1;
        let tick = inner.tick;
        if !inner.entries.contains_key(&inputs) && inner.entries.len() >= self.capacity {
            let oldest = inner
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.used)
                .map(|(inputs, _)| inputs.clone());
            if let Some(oldest) = oldest {
                inner.entries.remove(&oldest);
            }
        }
        if self.capacity > 0 {
            inner
                .entries
                .entry(inputs)
                .or_insert(Entry { half, used: tick })
                .used = tick;
        }
        half
    }

    /// A panic while the lock was held leaves the map whole (every
    /// mutation is a single map call), so a poisoned lock is used as is.
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.lock().entries.len()
    }

    #[cfg(test)]
    pub(super) fn contains(&self, inputs: &Inputs) -> bool {
        self.lock().entries.contains_key(inputs)
    }
}
