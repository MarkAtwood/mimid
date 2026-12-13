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
//! The logs are bounded by what they guard (bead mimid-hehk.289): the
//! distinct `did_webvh` credentials in the leaves of the groups this
//! process holds, counted by each group's [`Holding`] as its tree
//! changes, plus a headroom of [`LOG_CACHE_FLOOR`] for logs no group holds
//! yet; never fewer than [`LOG_CACHE_FLOOR`], never more than the ceiling
//! the binary computes from the host's available memory
//! ([`set_log_cache_memory`]: a quarter of it, divided by
//! [`LOG_MEMORY_BOUND`]). When full, the least recently used log that no
//! group holds is evicted first, so a burst of logs no group holds (a
//! flood of KeyPackages) does not evict a room's members, and a Commit's
//! walk over a room's leaves finds them all. Prefixes are bounded by
//! [`PREFIX_CACHE_CAPACITY`], least recently used evicted first.
//! INVENTED, NOT FROM SPEC (decisions mimid-1wgh.227, mimid-1wgh.228).
//!
//! # Limitations
//!
//! - Eviction scans every entry for the victim: up to the capacity in
//!   comparisons on a miss, against a log verification the miss costs
//!   anyway; resizing down scans once for each entry evicted.
//! - A group's [`Holding`] hashes every `did_webvh` credential of its
//!   tree each time the tree changes (each merged Commit), as the
//!   Commit's checks already do.
//! - Only groups loaded in memory count: a group the agent has stored but
//!   not loaded holds nothing, and its logs compete with the headroom.
//! - The ceiling is computed once, from the memory available when the
//!   binary starts; until a binary sets it (and in a process that never
//!   does, such as a test or another embedder) it is [`LOG_CACHE_FLOOR`].
//!   When the groups hold more distinct logs than the ceiling, they evict
//!   one another and a Commit over them verifies some again.
//! - The bounds count entries, not octets. A verified log can take up to
//!   [`LOG_MEMORY_BOUND`] in memory (chiefly its head document, held as a
//!   `serde_json::Value`), which the ceiling assumes of every entry; a
//!   prefix holds every version's document, so a hostile peer can make the
//!   prefixes hold about 1 GiB as well. A real log's entry is a few KiB.
//! - Looking up a prefix hashes the new log's lines from the last down
//!   until one matches: on a miss, every line, about the cost of one
//!   SHA-256 over the log.
//! - Two threads that miss on the same credential at once both verify it;
//!   the second insert finds the first's and keeps it. Equal octets give
//!   equal logs, so nothing is lost but the time.
//! - Two credentials whose contents have the same SHA-256 would share an
//!   entry; finding such a pair is a SHA-256 collision.

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use mimid_telemetry::refusals::Refusal;
use mls_didwebvh::{
    CodePoints, DidWebvhCredential, LogPrefix, MAX_DID_LOG_LENGTH, Resumption, VerifiedLog,
    verify_credential_from,
};
use openmls::prelude::{Credential, CredentialType};
use sha2::{Digest, Sha256};

use super::DidWebvhError;

/// The fewest verified logs the process-wide cache keeps, and its
/// headroom past the logs the process's groups hold: room for the logs
/// no group holds yet (KeyPackages, joins, the leaf an Update replaces)
/// and for the current logs of a few hundred contacts.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.227).
pub const LOG_CACHE_FLOOR: usize = 256;

/// A bound on the memory one cached log takes: 16 times
/// [`MAX_DID_LOG_LENGTH`], since its head document is held as a
/// `serde_json::Value` of 32 octets for each JSON value, and the
/// smallest JSON value in an array takes two octets (`0,`).
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.227).
pub const LOG_MEMORY_BOUND: usize = 16 * MAX_DID_LOG_LENGTH;

/// The share of the host's available memory that cached logs of
/// [`LOG_MEMORY_BOUND`] each may fill: one quarter, so a hostile peer
/// that fills the cache with the largest logs leaves the rest of the
/// process, and the host, three quarters. INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.227).
const MEMORY_SHARE_DIVISOR: u64 = 4;

/// The ceiling of the process-wide cache for a host with
/// `available_octets` of memory available: its share divided by
/// [`LOG_MEMORY_BOUND`], never below [`LOG_CACHE_FLOOR`].
pub fn log_cache_ceiling(available_octets: u64) -> usize {
    let entries = available_octets / MEMORY_SHARE_DIVISOR / LOG_MEMORY_BOUND as u64;
    usize::try_from(entries)
        .unwrap_or(usize::MAX)
        .max(LOG_CACHE_FLOOR)
}

/// Sizes the process-wide cache's ceiling for a host with
/// `available_octets` of memory available ([`log_cache_ceiling`]). Until
/// it is called the ceiling is [`LOG_CACHE_FLOOR`]. mimi-mls does no I/O:
/// the binary reads the host's memory, for example with
/// [`mem_available`], and calls this once at start.
pub fn set_log_cache_memory(available_octets: u64) {
    shared().set_ceiling(log_cache_ceiling(available_octets));
}

/// The `MemAvailable` line of Linux's `/proc/meminfo`, in octets, or
/// `None` if `meminfo` has none that parses.
pub fn mem_available(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let kib = line.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?;
    kib.checked_mul(1024)
}

/// Prefixes the process-wide cache keeps to resume from: a log grows
/// rarely, and a miss costs one full verification. Lower than
/// [`LOG_CACHE_FLOOR`] because a prefix holds every version's DID
/// document. INVENTED, NOT FROM SPEC (decision mimid-1wgh.228).
pub(crate) const PREFIX_CACHE_CAPACITY: usize = 64;

/// The cache every group in the process shares.
static SHARED: LazyLock<LogCache> =
    LazyLock::new(|| LogCache::new(LOG_CACHE_FLOOR, PREFIX_CACHE_CAPACITY));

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
    /// For each `did_webvh` credential some group holds, how many groups
    /// hold it ([`Holding`]).
    held: HashMap<Key, usize>,
    /// `logs`' capacity with no group holding anything, and its headroom
    /// past what they hold.
    floor: usize,
    /// The most `logs` may hold, whatever the groups hold.
    ceiling: usize,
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

    /// Removes the least recently used entry, one for which `keep` is
    /// false if there is one.
    fn evict(&mut self, keep: impl Fn(&K) -> bool) {
        let victim = self
            .entries
            .iter()
            .min_by_key(|(key, (_, used))| (keep(key), *used))
            .map(|(key, _)| key.clone());
        if let Some(victim) = victim {
            self.entries.remove(&victim);
        }
    }

    /// Sets the capacity, evicting down to it.
    fn resize(&mut self, capacity: usize, keep: impl Fn(&K) -> bool) {
        self.capacity = capacity;
        while self.entries.len() > capacity {
            self.evict(&keep);
        }
    }

    /// Inserts `value` unless `key` is already there, evicting first as
    /// [`Lru::evict`] does, and returns what the map holds for `key` (with
    /// a capacity of zero, `value`).
    fn insert(&mut self, key: K, value: V, tick: u64, keep: impl Fn(&K) -> bool) -> V {
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            self.evict(keep);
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
    /// A cache of at least `floor` logs, whose ceiling is `floor` until
    /// [`LogCache::set_ceiling`], and of `prefix_capacity` prefixes.
    pub(crate) fn new(floor: usize, prefix_capacity: usize) -> Self {
        LogCache {
            inner: Mutex::new(Inner {
                logs: Lru::new(floor),
                prefixes: Lru::new(prefix_capacity),
                held: HashMap::new(),
                floor,
                ceiling: floor,
                tick: 0,
            }),
        }
    }

    /// Sets the most logs the cache may hold, never below its floor.
    pub(crate) fn set_ceiling(&self, ceiling: usize) {
        let mut inner = self.lock();
        inner.ceiling = ceiling.max(inner.floor);
        inner.resize();
    }

    /// Counts `added` as held by one more group and `removed` by one
    /// fewer, and resizes.
    fn hold(&self, added: impl Iterator<Item = Key>, removed: impl Iterator<Item = Key>) {
        let mut inner = self.lock();
        for key in added {
            *inner.held.entry(key).or_default() += 1;
        }
        for key in removed {
            if let Some(count) = inner.held.get_mut(&key) {
                *count -= 1;
                if *count == 0 {
                    inner.held.remove(&key);
                }
            }
        }
        inner.resize();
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
            inner.prefixes.insert(key, Arc::new(next), tick, |_| false);
        }
        let Inner { logs, held, .. } = &mut *inner;
        Ok(Some(
            logs.insert(key, log, tick, |key| held.contains_key(key)),
        ))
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
    pub(crate) fn is_held(&self, content: &[u8]) -> bool {
        self.lock()
            .held
            .contains_key(&<Key>::from(Sha256::digest(content)))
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

impl Inner {
    /// Resizes `logs` to the logs the groups hold plus the floor, within
    /// the ceiling, evicting logs no group holds first.
    fn resize(&mut self) {
        let capacity = self.held.len().saturating_add(self.floor).min(self.ceiling);
        let held = &self.held;
        self.logs.resize(capacity, |key| held.contains_key(key));
    }
}

/// The `did_webvh` credentials of one group's leaves, counted toward the
/// cache's capacity while the group lives (decision mimid-1wgh.227).
/// A [`Member`](crate::member::Member) or
/// [`Observer`](crate::observer::Observer) that enforces the rules sets
/// it whenever its tree changes; dropping it stops the count.
pub(crate) struct Holding {
    cache: &'static LogCache,
    keys: HashSet<Key>,
}

impl Holding {
    pub(crate) fn new(cache: &'static LogCache) -> Self {
        Holding {
            cache,
            keys: HashSet::new(),
        }
    }

    /// Holds the `did_webvh` credentials under `code_points` among
    /// `credentials`, and stops holding the ones held before that are not
    /// among them.
    pub(crate) fn set<C: Borrow<Credential>>(
        &mut self,
        code_points: CodePoints,
        credentials: impl IntoIterator<Item = C>,
    ) {
        let did = CredentialType::from(code_points.credential_type());
        let keys: HashSet<Key> = credentials
            .into_iter()
            .filter(|c| c.borrow().credential_type() == did)
            .map(|c| Sha256::digest(c.borrow().serialized_content()).into())
            .collect();
        self.cache.hold(
            keys.difference(&self.keys).copied(),
            self.keys.difference(&keys).copied(),
        );
        self.keys = keys;
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        self.cache.hold(
            std::iter::empty(),
            std::mem::take(&mut self.keys).into_iter(),
        );
    }
}
