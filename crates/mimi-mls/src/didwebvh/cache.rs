//! The verified `did_webvh` logs this process holds (bead
//! mimid-1wgh.4.81.41), and the prefixes it resumes from when a log grows
//! (bead mimid-1wgh.4.81.40).
//!
//! draft-atwood-mls-didwebvh-credential-01 §Resource Use:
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
//! The logs and prefixes are bounded by the memory they take (beads
//! mimid-hehk.289, mimid-hehk.321, mimid-hehk.328): each weighs what
//! mls-didwebvh counts its verification built
//! ([`VerifiedLog::memory_size`], [`LogPrefix::memory_size`]), and
//! together they stay within a quarter of the memory the host has
//! available. The binary gives the cache a way to read that
//! ([`set_log_cache_memory_source`]), which it calls at start and again
//! whenever it is about to add a log or a prefix, at most once a second.
//! Past the share, the least recently used log or prefix goes first,
//! except that a log some group holds goes only after every other (each
//! group counts the distinct `did_webvh` credentials of its leaves in a
//! [`Holding`] as its tree changes), so a burst of logs no group holds
//! (a flood of KeyPackages) does not evict a room's members, and a
//! Commit's walk over a room's leaves finds them all. The share wins
//! over every count: a flood of the largest logs costs verifications,
//! never more memory than the share. Until the cache has read a figure
//! for the memory available, its share is [`LOG_CACHE_FALLBACK_SHARE`]
//! (bead mimid-hehk.331). Prefixes are also bounded by
//! [`PREFIX_CACHE_CAPACITY`], which keeps most of the share for logs.
//! INVENTED, NOT FROM SPEC (decisions mimid-1wgh.227, mimid-1wgh.228).
//!
//! # Limitations
//!
//! - Eviction scans every entry for the victim: one comparison per cached
//!   log and prefix on a miss past the share, against a log verification
//!   the miss costs anyway; less memory available scans once for each
//!   entry evicted.
//! - A group's [`Holding`] hashes every `did_webvh` credential of its
//!   tree each time the tree changes (each merged Commit), as the
//!   Commit's checks already do.
//! - Only groups loaded in memory count: a group the agent has stored but
//!   not loaded holds nothing, and its logs are evicted as soon as any
//!   that no group holds.
//! - A log's and a prefix's weights are mls-didwebvh's count of what
//!   their values take, from the layout of std's collections and
//!   serde_json's `Value`: exact for strings and arrays, up to half again
//!   over for a JSON object of more than eleven members; the hash maps'
//!   spare slots are not counted.
//! - The share follows the memory available only when the cache is about
//!   to grow, and at most once a second: an idle cache does not shrink
//!   when other programs take memory, and gives memory back only when a
//!   new log arrives. It counts the cache's own memory as used: as the
//!   cache fills, the memory available and so its share fall by up to a
//!   fifth. When the groups hold more than the share, they evict one
//!   another and a Commit over them verifies some again.
//! - Until the cache has read a figure for the memory available (a
//!   process that sets no source, such as a test or another embedder, a
//!   first read that gave nothing, or a host without `/proc/meminfo`,
//!   which is not Linux), its share is the fixed
//!   [`LOG_CACHE_FALLBACK_SHARE`], whatever the host has: too much for a
//!   host with under 1 GiB available, and on a large host it keeps fewer
//!   logs than the host could hold. A hostile peer's largest logs, about
//!   128 MiB each counted with their prefixes, fill it with one or two.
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
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use mimid_telemetry::refusals::Refusal;
use mls_didwebvh::{
    CodePoints, DidWebvhCredential, LogPrefix, Resumption, VerifiedLog, verify_credential_from,
};
use openmls::prelude::{Credential, CredentialType};
use sha2::{Digest, Sha256};

use super::DidWebvhError;

/// What the process-wide cache's logs and prefixes may weigh together,
/// in octets, until it has read a figure for the memory available (no
/// source set, a first read that gave nothing, no `/proc/meminfo`):
/// 256 MiB, the share a host with 1 GiB available would give, so a small
/// host survives a hostile peer's largest logs, while thousands of real
/// logs, each a few times its credential, still fit (Mark 2026-12-13,
/// bead mimid-hehk.331). It replaces the count of 256 logs and 64
/// prefixes kept before, which those logs could make tens of GiB.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.227).
pub const LOG_CACHE_FALLBACK_SHARE: usize = 256 << 20;

/// The share of the host's available memory that cached logs and
/// prefixes may fill together: one quarter, so a hostile peer that fills
/// the cache with the largest logs leaves the rest of the process, and
/// the host, three quarters. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.227).
const MEMORY_SHARE_DIVISOR: u64 = 4;

/// The least time between two reads of the memory available, each made
/// as the cache is about to grow: often enough to follow the host while
/// logs arrive, and a burst of new logs reads it once (Mark 2026-12-13:
/// at most once a second). INVENTED, NOT FROM SPEC (bead
/// mimid-hehk.328).
const MEMORY_REREAD: Duration = Duration::from_secs(1);

/// Gives the process-wide cache a way to read the memory the host has
/// available, in octets, and reads it now: the cached logs and prefixes
/// then stay within a quarter of it, the least recently used that no
/// group holds evicted first. Returns the memory available it read and
/// that share, in octets, or `None` if `read` gave nothing (the share
/// then stays [`LOG_CACHE_FALLBACK_SHARE`] until a later read gives
/// one).
///
/// mimi-mls does no I/O: the binary passes a function that reads the
/// host's memory, for example [`mem_available`] over `/proc/meminfo`.
/// The cache calls it again when it is about to add a log or a prefix,
/// at most once a second, without its lock held; `read` must not use the
/// cache. Only the first source set is kept: a later call reads the
/// first source again.
pub fn set_log_cache_memory_source(
    read: impl Fn() -> Option<u64> + Send + Sync + 'static,
) -> Option<(u64, u64)> {
    shared()
        .set_memory_source(Box::new(read), Box::new(Instant::now))
        .map(|(available, share)| (available, share as u64))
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

/// Prefixes the process-wide cache keeps to resume from, at most, within
/// the memory share it shares with the logs: a log grows rarely, and a
/// miss costs one full verification. A prefix holds every version's DID
/// document, several times its log, and one is cached beside nearly
/// every log verified, so without this count prefixes would take most
/// of the share and evict the logs every Commit's walk needs several
/// times sooner (bead mimid-hehk.331). INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.228).
pub(crate) const PREFIX_CACHE_CAPACITY: usize = 64;

/// The cache every group in the process shares.
static SHARED: LazyLock<LogCache> =
    LazyLock::new(|| LogCache::new(LOG_CACHE_FALLBACK_SHARE, PREFIX_CACHE_CAPACITY));

/// The cache every group in the process shares.
pub(crate) fn shared() -> &'static LogCache {
    &SHARED
}

/// SHA-256 of a credential's content as received.
type Key = [u8; 32];

/// A prefix's SCID, entry count and SHA-256 of its last entry's line.
type PrefixKey = (String, usize, [u8; 32]);

/// Reads the memory available, in octets.
type ReadMemory = Box<dyn Fn() -> Option<u64> + Send + Sync>;

/// The time now; [`Instant::now`] but in tests.
type Clock = Box<dyn Fn() -> Instant + Send + Sync>;

/// Verified logs and prefixes, within a share of the memory available.
pub(crate) struct LogCache {
    inner: Mutex<Inner>,
    source: OnceLock<MemorySource>,
}

/// Where the memory available comes from, and when it was last read.
struct MemorySource {
    read: ReadMemory,
    clock: Clock,
    last: Mutex<Option<Instant>>,
}

struct Inner {
    /// Each weighed by [`VerifiedLog::memory_size`] and its entry.
    logs: Lru<Key, Arc<VerifiedLog>>,
    /// Each weighed by [`LogPrefix::memory_size`] and its entry.
    prefixes: Lru<PrefixKey, Arc<LogPrefix>>,
    /// The most prefixes kept.
    prefix_capacity: usize,
    /// What the logs and prefixes may weigh together: the fallback given
    /// to [`LogCache::new`] until a figure for the memory available is
    /// read.
    share: usize,
    /// For each `did_webvh` credential some group holds, how many groups
    /// hold it ([`Holding`]).
    held: HashMap<Key, usize>,
    /// Advanced on every lookup; an entry's `used` is the tick of its
    /// last lookup.
    tick: u64,
}

/// A map whose entries each have a weight and the tick of their last
/// use.
struct Lru<K, V> {
    /// The sum of the entries' weights.
    weight: usize,
    /// Each entry's value, tick of last use and weight.
    entries: HashMap<K, (V, u64, usize)>,
}

impl<K: Eq + Hash + Clone, V: Clone> Lru<K, V> {
    fn new() -> Self {
        Lru {
            weight: 0,
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, key: &K, tick: u64) -> Option<V> {
        let (value, used, _) = self.entries.get_mut(key)?;
        *used = tick;
        Some(value.clone())
    }

    /// The entry to evict first, by whether `keep` holds for it and then
    /// by its last use, with that order.
    fn oldest(&self, keep: impl Fn(&K) -> bool) -> Option<((bool, u64), K)> {
        self.entries
            .iter()
            .map(|(key, (_, used, _))| ((keep(key), *used), key))
            .min_by_key(|(order, _)| *order)
            .map(|(order, key)| (order, key.clone()))
    }

    fn remove(&mut self, key: &K) {
        if let Some((_, _, weight)) = self.entries.remove(key) {
            self.weight -= weight;
        }
    }

    /// Inserts `value` of `weight` unless `key` is already there, and
    /// returns what the map holds for `key`.
    fn insert(&mut self, key: K, value: V, weight: usize, tick: u64) -> V {
        let Lru {
            entries,
            weight: total,
        } = self;
        let entry = entries.entry(key).or_insert_with(|| {
            *total = total.saturating_add(weight);
            (value, tick, weight)
        });
        entry.1 = tick;
        entry.0.clone()
    }
}

impl Inner {
    /// Evicts down to the bounds: at most `prefix_capacity` prefixes;
    /// then the least recently used log or prefix while they weigh more
    /// than the share, logs some group holds last.
    fn trim(&mut self) {
        let Inner {
            logs,
            prefixes,
            held,
            ..
        } = self;
        let held = |key: &Key| held.contains_key(key);
        while prefixes.entries.len() > self.prefix_capacity {
            let Some((_, key)) = prefixes.oldest(|_| false) else {
                break;
            };
            prefixes.remove(&key);
        }
        // Beads mimid-hehk.328, mimid-hehk.331: the prefixes weigh
        // against the share with the logs, and there is always a share.
        while logs.weight.saturating_add(prefixes.weight) > self.share {
            match (logs.oldest(held), prefixes.oldest(|_| false)) {
                // A tie evicts the prefix: losing it costs a
                // verification only when its log grows.
                (Some((log, key)), Some((prefix, _))) if log < prefix => {
                    logs.remove(&key);
                }
                (_, Some((_, key))) => prefixes.remove(&key),
                (Some((_, key)), None) => logs.remove(&key),
                (None, None) => break,
            }
        }
    }
}

/// The first entry's `scid` parameter, read without verifying.
fn first_scid(lines: &[&[u8]]) -> Option<String> {
    let entry: serde_json::Value = serde_json::from_slice(lines.first()?).ok()?;
    entry["parameters"]["scid"].as_str().map(str::to_owned)
}

/// What one entry of a map from `K` to `V` takes besides what `V`
/// points to: the key, the value, its tick and weight, and an `Arc`'s
/// two counts.
const fn entry_size<K, V>() -> usize {
    size_of::<(K, (Arc<V>, u64, usize))>() + 2 * size_of::<usize>()
}

impl LogCache {
    /// A cache of at most `prefix_capacity` prefixes, whose logs and
    /// prefixes weigh at most `fallback_share` octets until it is given
    /// the memory available ([`LogCache::set_memory`]).
    pub(crate) fn new(fallback_share: usize, prefix_capacity: usize) -> Self {
        LogCache {
            inner: Mutex::new(Inner {
                logs: Lru::new(),
                prefixes: Lru::new(),
                prefix_capacity,
                share: fallback_share,
                held: HashMap::new(),
                tick: 0,
            }),
            source: OnceLock::new(),
        }
    }

    /// Keeps the logs and prefixes within a quarter of
    /// `available_octets`, evicting the least recently used first and
    /// logs some group holds last, and returns that share.
    pub(crate) fn set_memory(&self, available_octets: u64) -> usize {
        let share = usize::try_from(available_octets / MEMORY_SHARE_DIVISOR).unwrap_or(usize::MAX);
        let mut inner = self.lock();
        inner.share = share;
        inner.trim();
        share
    }

    /// Keeps `read` and `clock` (only the first given), reads the memory
    /// available now, and returns it with the share it gives.
    pub(crate) fn set_memory_source(&self, read: ReadMemory, clock: Clock) -> Option<(u64, usize)> {
        let source = self.source.get_or_init(|| MemorySource {
            read,
            clock,
            last: Mutex::new(None),
        });
        *source.last.lock().unwrap_or_else(PoisonError::into_inner) = Some((source.clock)());
        (source.read)().map(|available| (available, self.set_memory(available)))
    }

    /// Reads the memory available again, if a source is set and the last
    /// read was [`MEMORY_REREAD`] ago or more. A read that gives nothing
    /// keeps the share.
    fn reread_memory(&self) {
        let Some(source) = self.source.get() else {
            return;
        };
        let now = (source.clock)();
        {
            // An `Option<Instant>` is never left half written.
            let mut last = source.last.lock().unwrap_or_else(PoisonError::into_inner);
            if last.is_some_and(|last| now.saturating_duration_since(last) < MEMORY_REREAD) {
                return;
            }
            *last = Some(now);
        }
        if let Some(available) = (source.read)() {
            self.set_memory(available);
        }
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
        // About to grow: follow the memory available first (bead
        // mimid-hehk.328).
        self.reread_memory();
        let mut inner = self.lock();
        inner.tick += 1;
        let tick = inner.tick;
        if let (Some(scid), Some(next), Some(last)) = (scid, verification.prefix, lines.last()) {
            let key = (scid, next.entry_count(), Sha256::digest(last).into());
            let weight = next
                .memory_size()
                .saturating_add(entry_size::<PrefixKey, LogPrefix>());
            inner.prefixes.insert(key, Arc::new(next), weight, tick);
        }
        let weight = log
            .memory_size()
            .saturating_add(entry_size::<Key, VerifiedLog>());
        let log = inner.logs.insert(key, log, weight, tick);
        inner.trim();
        Ok(Some(log))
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

    /// What the logs and the prefixes weigh together.
    #[cfg(test)]
    pub(crate) fn octets(&self) -> usize {
        let inner = self.lock();
        inner.logs.weight + inner.prefixes.weight
    }

    #[cfg(test)]
    pub(crate) fn prefixes(&self) -> usize {
        self.lock().prefixes.entries.len()
    }

    /// What the log of `content` weighs, if it is cached.
    #[cfg(test)]
    pub(crate) fn weight(&self, content: &[u8]) -> Option<usize> {
        self.lock()
            .logs
            .entries
            .get(&<Key>::from(Sha256::digest(content)))
            .map(|(_, _, weight)| *weight)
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
