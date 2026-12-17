//! The halves already computed in this process, one cache per user, keyed
//! by exactly the octets hashed (beads mimid-7n7n.25, mimid-hehk.290).
//!
//! A half is a pure function of (version, key, id), so an entry is
//! never stale: the cache needs a bound, never an invalidation (Mark
//! 2026-12-02: cache immutable or append-only state). The key is the
//! whole tuple a half hashes: the version octets, `key`
//! as hashed (the SCID's ASCII octets, or the SignaturePublicKey with
//! its TLS length prefix) and `id` as hashed (the normalized user URI).
//! Nothing derived from them, a digest included, stands in for them.
//!
//! Each user has a cache of their own, selected by `id`, the normalized
//! URI of the user the half is over. It holds that user's SCIDs' halves
//! and their devices' fingerprints, so filling one user's cache evicts
//! only that user's entries (bead mimid-hehk.290). Everyone who computes
//! the same user's half shares that user's cache; equal inputs give
//! equal halves.
//!
//! Each user's cache is bounded by [`PER_USER_CAPACITY`] entries, least
//! recently used evicted first. The process keeps user caches for the
//! users the running users know: [`max_cached_users`] is the running
//! users times [`CACHED_USERS_PER_RUNNING_USER`], and past it the least
//! recently used user's cache is dropped whole (bead mimid-hehk.290).
//! INVENTED, NOT FROM SPEC (decision mimid-1wgh.219).
//!
//! # Limitations
//!
//! - Eviction scans one user's cache for its least recently used entry:
//!   up to [`PER_USER_CAPACITY`] comparisons on a miss, against the
//!   [`super::ITERATIONS`] SHA-512 rounds the miss costs anyway.
//! - The bound counts entries, not octets. An entry holds its inputs, at
//!   most about 12 KiB ([`super::MAX_SIGNATURE_KEY_LEN`] plus
//!   [`super::MAX_USER_URI_LEN`]), so one user's cache holds at most
//!   about 12 MiB; an entry for a real SCID or key and URI is under 200
//!   octets. With the users' caches [`max_cached_users`] allows, the
//!   worst case is that many times larger; a user's real cache holds
//!   only their devices and SCIDs.
//! - Two threads that miss on the same inputs at once both compute the
//!   half; the second insert finds the first's and keeps it. Equal inputs
//!   give equal halves, so nothing is lost but the time.
//! - A user's cache can be dropped while a thread holds it, when another
//!   user's activity passes [`max_cached_users`] for the users running;
//!   the thread's insert goes into the dropped cache and the next lookup
//!   computes again. Results are unchanged.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use super::Half;

/// Entries one user's cache keeps: a user's devices and the SCIDs they
/// have presented, with room for a few hundred of each. INVENTED, NOT
/// FROM SPEC (decision mimid-1wgh.219; bead mimid-hehk.290).
pub const PER_USER_CAPACITY: usize = 1024;

/// User caches one running user's contacts may hold: the same few
/// hundred contacts the per-user capacity budgets. INVENTED, NOT FROM
/// SPEC (decision mimid-1wgh.219; bead mimid-hehk.290).
pub const CACHED_USERS_PER_RUNNING_USER: usize = PER_USER_CAPACITY;

/// How many users' caches the process keeps for `running_users` running
/// users: one running user's contacts in a single-user agent, and each
/// running user's in a multi-user one (bead mimid-hehk.290). At least one
/// running user's share is kept, so an embedder that runs no daemon still
/// caches.
#[must_use]
pub fn max_cached_users(running_users: usize) -> usize {
    running_users
        .max(1)
        .saturating_mul(CACHED_USERS_PER_RUNNING_USER)
}

/// Tells the process-wide caches how many users run now (the daemon's
/// count, as it starts and stops users), resizing the user-cache bound
/// ([`max_cached_users`]) to match. An embedder that never calls this
/// keeps one running user's share.
pub fn set_running_users(running_users: usize) {
    super::CACHE.set_max_users(max_cached_users(running_users));
}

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

/// One bounded map per user, from [`Inputs`] to the half computed over
/// them. The user is `Inputs::id`, the normalized user URI.
pub(super) struct UserCaches {
    per_user_capacity: usize,
    inner: Mutex<UserInner>,
}

struct UserInner {
    caches: HashMap<Box<[u8]>, UserCache>,
    /// How many users' caches are kept ([`max_cached_users`] for the
    /// running users).
    max_users: usize,
    /// Advanced on every lookup; a user cache's `used` is the tick of
    /// its last lookup.
    tick: u64,
}

struct UserCache {
    cache: Arc<HalfCache>,
    used: u64,
}

impl UserCaches {
    pub(super) fn new(max_users: usize, per_user_capacity: usize) -> Self {
        UserCaches {
            per_user_capacity,
            inner: Mutex::new(UserInner {
                caches: HashMap::new(),
                max_users,
                tick: 0,
            }),
        }
    }

    /// Changes how many users' caches are kept, dropping the least
    /// recently used users' caches at once if there are now too many.
    pub(super) fn set_max_users(&self, max_users: usize) {
        let mut inner = self.lock();
        inner.max_users = max_users;
        while inner.caches.len() > max_users {
            let oldest = inner
                .caches
                .iter()
                .min_by_key(|(_, cache)| cache.used)
                .map(|(user, _)| user.clone());
            match oldest {
                Some(oldest) => inner.caches.remove(&oldest),
                None => break,
            };
        }
    }

    /// The half for `inputs`: the one in its user's cache, or
    /// `compute()`'s, which is then cached there. `compute` runs without
    /// either lock held.
    pub(super) fn get_or_compute(&self, inputs: Inputs, compute: impl FnOnce() -> Half) -> Half {
        let Some(cache) = self.cache_for(&inputs.id) else {
            return compute();
        };
        cache.get_or_compute(inputs, compute)
    }

    /// The cache of the user `user` names, made if absent, and marked
    /// used. `None` when no user caches are kept.
    fn cache_for(&self, user: &[u8]) -> Option<Arc<HalfCache>> {
        let mut inner = self.lock();
        if inner.max_users == 0 {
            return None;
        }
        inner.tick += 1;
        let tick = inner.tick;
        if !inner.caches.contains_key(user) {
            if inner.caches.len() >= inner.max_users {
                let oldest = inner
                    .caches
                    .iter()
                    .min_by_key(|(_, cache)| cache.used)
                    .map(|(user, _)| user.clone());
                if let Some(oldest) = oldest {
                    inner.caches.remove(&oldest);
                }
            }
            inner.caches.insert(
                user.into(),
                UserCache {
                    cache: Arc::new(HalfCache::new(self.per_user_capacity)),
                    used: tick,
                },
            );
        }
        let cache = inner.caches.get_mut(user)?;
        cache.used = tick;
        Some(Arc::clone(&cache.cache))
    }

    /// A panic while the lock was held leaves the map whole (every
    /// mutation is a map call), so a poisoned lock is used as is.
    fn lock(&self) -> std::sync::MutexGuard<'_, UserInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Entries in the cache of user `user`.
    #[cfg(test)]
    pub(super) fn user_len(&self, user: &[u8]) -> usize {
        self.lock()
            .caches
            .get(user)
            .map_or(0, |cache| cache.cache.len())
    }

    /// Whether the cache of user `user` holds `inputs`.
    #[cfg(test)]
    pub(super) fn user_contains(&self, user: &[u8], inputs: &Inputs) -> bool {
        self.lock()
            .caches
            .get(user)
            .is_some_and(|cache| cache.cache.contains(inputs))
    }

    /// How many users have a cache.
    #[cfg(test)]
    pub(super) fn user_count(&self) -> usize {
        self.lock().caches.len()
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
