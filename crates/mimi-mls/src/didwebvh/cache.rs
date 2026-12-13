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
//! The logs are bounded by the memory they take (beads mimid-hehk.289,
//! mimid-hehk.321): each counts as its credential's length times
//! [`LOG_MEMORY_FACTOR`], and together they stay within a quarter of the
//! memory the host has available, which the binary reads while running
//! and passes in ([`set_log_cache_memory`]); never fewer than
//! [`LOG_CACHE_FLOOR`] logs are kept, whatever the memory. Past the
//! share, the least recently used log that no group holds is evicted
//! first (each group counts the distinct `did_webvh` credentials of its
//! leaves in a [`Holding`] as its tree changes), so a burst of logs no
//! group holds (a flood of KeyPackages) does not evict a room's members,
//! and a Commit's walk over a room's leaves finds them all. Prefixes are
//! bounded by [`PREFIX_CACHE_CAPACITY`], least recently used evicted
//! first. INVENTED, NOT FROM SPEC (decisions mimid-1wgh.227,
//! mimid-1wgh.228).
//!
//! # Limitations
//!
//! - Eviction scans every entry for the victim: one comparison per cached
//!   log on a miss past the share, against a log verification the miss
//!   costs anyway; less memory available scans once for each entry
//!   evicted.
//! - A group's [`Holding`] hashes every `did_webvh` credential of its
//!   tree each time the tree changes (each merged Commit), as the
//!   Commit's checks already do.
//! - Only groups loaded in memory count: a group the agent has stored but
//!   not loaded holds nothing, and its logs are evicted as soon as any
//!   that no group holds.
//! - A log's size is its credential's length times [`LOG_MEMORY_FACTOR`],
//!   the most a log of that length can take, not what it takes: a real
//!   log's head document takes about four times its JSON, so the share
//!   holds a few tens of times fewer real logs than would fit it.
//! - The share follows the memory available only as often as the binary
//!   reads it (once a minute in mimid and mimid-agent), and counts the
//!   cache's own memory as used: as the cache fills, the memory available
//!   and so its share fall by up to a fifth. Until a binary sets it (and in
//!   a process that never does, such as a test or another embedder) the
//!   share is zero, and the cache keeps [`LOG_CACHE_FLOOR`] logs. When the
//!   groups hold more than the share, they evict one another and a Commit
//!   over them verifies some again.
//! - The floor is kept whatever the memory: [`LOG_CACHE_FLOOR`] logs of
//!   the largest kind, a hostile peer's, can take 32 GiB, 128 MiB each.
//!   Prefixes are counted, not sized: a prefix holds every version's
//!   document, up to 128 MiB for a log of
//!   [`MAX_DID_LOG_LENGTH`](mls_didwebvh::MAX_DID_LOG_LENGTH), so a hostile
//!   peer can make the [`PREFIX_CACHE_CAPACITY`] prefixes hold 8 GiB.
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
    CodePoints, DidWebvhCredential, LogPrefix, Resumption, VerifiedLog, verify_credential_from,
};
use openmls::prelude::{Credential, CredentialType};
use sha2::{Digest, Sha256};

use super::DidWebvhError;

/// The fewest verified logs the process-wide cache keeps, whatever the
/// memory available: the current logs of a few hundred contacts.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.227).
pub const LOG_CACHE_FLOOR: usize = 256;

/// The most memory a verified log takes per octet of its credential,
/// measured (bead mimid-hehk.321): its head document is held as a
/// `serde_json::Value`, and the worst JSON for that is an array of
/// nested one-member objects, `{"":{"":0}}`, each five octets of
/// `{"":` and `}` costing a B-tree leaf node of 632 octets, about 126
/// times the text. Flat arrays such as `[0,0,…]` reach 32 times
/// (32 octets a value, in a vector up to twice its length); a real DID
/// document about 4 times. Measured with a counting allocator against
/// serde_json 1.0.157 on x86-64.
pub const LOG_MEMORY_FACTOR: usize = 128;

/// The share of the host's available memory that cached logs may fill:
/// one quarter, so a hostile peer that fills the cache with the largest
/// logs leaves the rest of the process, and the host, three quarters.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.227).
const MEMORY_SHARE_DIVISOR: u64 = 4;

/// Sizes the process-wide cache for a host with `available_octets` of
/// memory available: its logs stay within a quarter of it, the least
/// recently used that no group holds evicted first, never fewer than
/// [`LOG_CACHE_FLOOR`]. Returns that share in octets. Until it is called
/// the share is zero and the cache keeps [`LOG_CACHE_FLOOR`] logs.
/// mimi-mls does no I/O: the binary reads the host's memory, for example
/// with [`mem_available`], and calls this again while running, so the
/// share follows the memory available.
pub fn set_log_cache_memory(available_octets: u64) -> u64 {
    shared().set_memory(available_octets) as u64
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
    /// Weighed in octets ([`LOG_MEMORY_FACTOR`]).
    logs: Lru<Key, Arc<VerifiedLog>>,
    /// Weighed one each.
    prefixes: Lru<PrefixKey, Arc<LogPrefix>>,
    /// For each `did_webvh` credential some group holds, how many groups
    /// hold it ([`Holding`]).
    held: HashMap<Key, usize>,
    /// Advanced on every lookup; an entry's `used` is the tick of its
    /// last lookup.
    tick: u64,
}

/// A map whose entries each have a weight, that evicts its least
/// recently used entries while their weights sum past its budget and it
/// holds more than its floor of entries.
struct Lru<K, V> {
    budget: usize,
    floor: usize,
    /// The sum of the entries' weights.
    weight: usize,
    /// Each entry's value, tick of last use and weight.
    entries: HashMap<K, (V, u64, usize)>,
}

impl<K: Eq + Hash + Clone, V: Clone> Lru<K, V> {
    fn new(budget: usize, floor: usize) -> Self {
        Lru {
            budget,
            floor,
            weight: 0,
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, key: &K, tick: u64) -> Option<V> {
        let (value, used, _) = self.entries.get_mut(key)?;
        *used = tick;
        Some(value.clone())
    }

    /// Evicts the least recently used entries, those for which `keep` is
    /// false first, until the weights fit the budget or the floor is
    /// reached.
    fn trim(&mut self, keep: impl Fn(&K) -> bool) {
        while self.weight > self.budget && self.entries.len() > self.floor {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(key, (_, used, _))| (keep(key), *used))
                .map(|(key, _)| key.clone());
            let Some((_, _, weight)) = victim.and_then(|victim| self.entries.remove(&victim))
            else {
                return;
            };
            self.weight -= weight;
        }
    }

    /// Sets the budget, evicting down to it as [`Lru::trim`] does.
    fn set_budget(&mut self, budget: usize, keep: impl Fn(&K) -> bool) {
        self.budget = budget;
        self.trim(keep);
    }

    /// Inserts `value` of `weight` unless `key` is already there, evicts
    /// as [`Lru::trim`] does, and returns what the map held for `key` (or
    /// `value`, even if it was evicted at once).
    fn insert(
        &mut self,
        key: K,
        value: V,
        weight: usize,
        tick: u64,
        keep: impl Fn(&K) -> bool,
    ) -> V {
        let Lru {
            entries,
            weight: total,
            ..
        } = self;
        let entry = entries.entry(key).or_insert_with(|| {
            *total = total.saturating_add(weight);
            (value, tick, weight)
        });
        entry.1 = tick;
        let value = entry.0.clone();
        self.trim(keep);
        value
    }
}

/// The first entry's `scid` parameter, read without verifying.
fn first_scid(lines: &[&[u8]]) -> Option<String> {
    let entry: serde_json::Value = serde_json::from_slice(lines.first()?).ok()?;
    entry["parameters"]["scid"].as_str().map(str::to_owned)
}

impl LogCache {
    /// A cache of at least `floor` logs, whose memory share is zero
    /// until [`LogCache::set_memory`], and of `prefix_capacity` prefixes.
    pub(crate) fn new(floor: usize, prefix_capacity: usize) -> Self {
        LogCache {
            inner: Mutex::new(Inner {
                logs: Lru::new(0, floor),
                prefixes: Lru::new(prefix_capacity, 0),
                held: HashMap::new(),
                tick: 0,
            }),
        }
    }

    /// Keeps the logs within a quarter of `available_octets`, evicting
    /// those no group holds first, and returns that share.
    pub(crate) fn set_memory(&self, available_octets: u64) -> usize {
        let share = usize::try_from(available_octets / MEMORY_SHARE_DIVISOR).unwrap_or(usize::MAX);
        let Inner { logs, held, .. } = &mut *self.lock();
        logs.set_budget(share, |key| held.contains_key(key));
        share
    }

    /// Counts `added` as held by one more group and `removed` by one
    /// fewer. Only which logs are held changes, never the bound, so
    /// nothing is evicted here.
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
            inner
                .prefixes
                .insert(key, Arc::new(next), 1, tick, |_| false);
        }
        // ponytail: the most a log of this length can take, not what it
        // takes; ceiling: real logs fill the share some 30 times sooner
        // than their memory would. Upgrade: weigh the VerifiedLog itself.
        let weight = content.len().saturating_mul(LOG_MEMORY_FACTOR);
        let Inner { logs, held, .. } = &mut *inner;
        Ok(Some(logs.insert(key, log, weight, tick, |key| {
            held.contains_key(key)
        })))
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
    pub(crate) fn octets(&self) -> usize {
        self.lock().logs.weight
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

/// The `did_webvh` credentials of one group's leaves, evicted after the
/// logs no group holds while the group lives (decision mimid-1wgh.227).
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
