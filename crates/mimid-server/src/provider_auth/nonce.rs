//! Replay protection by RFC 9421 `nonce` (bead mimid-75nk.9).
//!
//! draft-atwood-mimi-provider-auth -01 §13.2: some MIMI requests are not
//! harmless to replay. A keyMaterial answer hands out a KeyPackage, so a
//! replayed signed request within the `created` window consumes another.
//! Signers SHOULD put a `nonce` on such requests and verifiers SHOULD
//! refuse a nonce the same key has already used within the window.
//!
//! [`NonceCache`] remembers each `(provider, keyid, nonce)` seen on a
//! signature that verified, until its `created` time leaves the window, and
//! refuses a second use. A signature without a nonce is not refused here
//! (the draft's SHOULD is on the signer). Only signatures that verified are
//! recorded. A provider with a DNS key can be anyone, so one provider can
//! hold most of the cache; the cache is bounded ([`MAX_NONCES`]) and, when
//! full, evicts an entry of the provider holding the most, so one provider
//! cannot push another's entries out. Eviction can only let an old replay
//! through, never refuse a fresh request.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};

use crate::config::Domain;

/// The most nonces remembered at once. INVENTED, NOT FROM SPEC: a few
/// minutes of traffic from all providers. A provider with a DNS key can
/// be anyone (see the module documentation), so the bound is on the
/// total, with eviction from the provider holding the most.
pub const MAX_NONCES: usize = 65_536;

/// The longest nonce kept. INVENTED, NOT FROM SPEC: mimid's own are 22
/// characters; a longer one is refused rather than stored.
pub const MAX_NONCE_LEN: usize = 128;

/// Why a nonce is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NonceRefusal {
    /// The same key already used this nonce within the window.
    #[error("the signature's nonce was already used")]
    Replayed,
    /// The nonce is longer than [`MAX_NONCE_LEN`].
    #[error("the signature's nonce is too long")]
    TooLong,
}

type Entry = (Domain, String, String);

/// The nonces seen, each until the `created` window around it closes.
#[derive(Debug)]
pub struct NonceCache {
    /// Seconds after `created` that a signature stays acceptable: the
    /// verifier's maximum age plus its allowed clock skew.
    window: i64,
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    /// Entry to the time its window closes (seconds since the epoch).
    seen: HashMap<Entry, i64>,
    /// The same entries by closing time, for expiry.
    by_close: BTreeSet<(i64, Entry)>,
    /// Each provider's entries by closing time, for eviction.
    by_provider: HashMap<Domain, BTreeSet<(i64, String, String)>>,
    /// Providers by how many entries they hold, so the largest holder is
    /// found without a scan. Kept in step with `by_provider`.
    holders: BTreeSet<(usize, Domain)>,
}

impl NonceCache {
    /// A cache for signatures acceptable until `window` seconds after
    /// their `created` time.
    pub fn new(window: i64) -> Self {
        Self {
            window,
            inner: Mutex::default(),
        }
    }

    /// Records `nonce` from `keyid` of `provider`, on a signature `created`
    /// at that time, at `now`.
    ///
    /// # Errors
    ///
    /// [`NonceRefusal::Replayed`] if it is already recorded and its window
    /// is open; [`NonceRefusal::TooLong`] if it exceeds [`MAX_NONCE_LEN`].
    pub fn check_and_record(
        &self,
        provider: &Domain,
        keyid: &str,
        nonce: &str,
        created: i64,
        now: i64,
    ) -> Result<(), NonceRefusal> {
        if nonce.len() > MAX_NONCE_LEN {
            return Err(NonceRefusal::TooLong);
        }
        // A replay is acceptable to the signature check until the window
        // closes, so the nonce is kept until then.
        let closes = created.saturating_add(self.window);
        // The map is valid after any panic: each update leaves both
        // collections consistent before it can panic.
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.expire(now);
        let entry = (provider.clone(), keyid.to_owned(), nonce.to_owned());
        if inner.seen.contains_key(&entry) {
            return Err(NonceRefusal::Replayed);
        }
        while inner.seen.len() >= MAX_NONCES {
            if !inner.evict_largest_holder() {
                break;
            }
        }
        inner.insert(entry, closes);
        Ok(())
    }

    /// How many nonces are remembered.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .seen
            .len()
    }

    /// Whether none are.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Inner {
    /// Forgets every entry whose window closed before `now`.
    fn expire(&mut self, now: i64) {
        while let Some((closes, _)) = self.by_close.first() {
            if *closes >= now {
                break;
            }
            if let Some((_, entry)) = self.by_close.pop_first() {
                self.remove(&entry);
            }
        }
    }

    /// Adds `entry`, closing at `closes`, to every index.
    fn insert(&mut self, entry: Entry, closes: i64) {
        let provider = entry.0.clone();
        let count = self.by_provider.get(&provider).map_or(0, BTreeSet::len);
        self.seen.insert(entry.clone(), closes);
        self.by_close.insert((closes, entry.clone()));
        self.by_provider
            .entry(provider.clone())
            .or_default()
            .insert((closes, entry.1, entry.2));
        self.holders.remove(&(count, provider.clone()));
        self.holders.insert((count + 1, provider));
    }

    /// Removes `entry` from every index, if it is there.
    fn remove(&mut self, entry: &Entry) {
        let Some(closes) = self.seen.remove(entry) else {
            return;
        };
        self.by_close.remove(&(closes, entry.clone()));
        let (provider, keyid, nonce) = entry;
        let count = self.by_provider.get(provider).map_or(0, BTreeSet::len);
        if let Some(entries) = self.by_provider.get_mut(provider) {
            entries.remove(&(closes, keyid.clone(), nonce.clone()));
            if entries.is_empty() {
                self.by_provider.remove(provider);
            }
        }
        self.holders.remove(&(count, provider.clone()));
        if count > 1 {
            self.holders.insert((count - 1, provider.clone()));
        }
    }

    /// Drops the oldest entry of the provider holding the most entries,
    /// so no provider can push another's entries out. Returns whether
    /// there was an entry to drop.
    fn evict_largest_holder(&mut self) -> bool {
        let Some((count, provider)) = self.holders.pop_last() else {
            return false;
        };
        let Some(entries) = self.by_provider.get_mut(&provider) else {
            // A listed holder with no entries: drop the stale index
            // entry and let the caller look again.
            return true;
        };
        let Some((closes, keyid, nonce)) = entries.pop_first() else {
            self.by_provider.remove(&provider);
            return true;
        };
        if entries.is_empty() {
            self.by_provider.remove(&provider);
        } else {
            self.holders.insert((count - 1, provider.clone()));
        }
        let entry = (provider, keyid, nonce);
        self.seen.remove(&entry);
        self.by_close.remove(&(closes, entry));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str) -> Domain {
        Domain::try_from(name.to_owned()).unwrap()
    }

    const T: i64 = 1_700_000_000;

    #[test]
    fn a_nonce_is_refused_the_second_time_within_the_window() {
        let cache = NonceCache::new(360);
        let b = domain("b.example");
        assert_eq!(cache.check_and_record(&b, "k1", "n1", T, T), Ok(()));
        assert_eq!(
            cache.check_and_record(&b, "k1", "n1", T, T + 299),
            Err(NonceRefusal::Replayed)
        );
        // Another key, provider or nonce is a different entry.
        assert_eq!(cache.check_and_record(&b, "k2", "n1", T, T), Ok(()));
        assert_eq!(
            cache.check_and_record(&domain("c.example"), "k1", "n1", T, T),
            Ok(())
        );
        assert_eq!(cache.check_and_record(&b, "k1", "n2", T, T), Ok(()));
    }

    #[test]
    fn a_nonce_is_forgotten_when_its_window_closes() {
        let cache = NonceCache::new(360);
        let b = domain("b.example");
        cache.check_and_record(&b, "k1", "n1", T, T).unwrap();
        // Window closes at T + 360; at T + 361 the entry is gone (the
        // signature itself would now fail the created check).
        assert_eq!(
            cache.check_and_record(&b, "k1", "n1", T, T + 360),
            Err(NonceRefusal::Replayed)
        );
        cache
            .check_and_record(&b, "k1", "other", T + 361, T + 361)
            .unwrap();
        assert_eq!(cache.len(), 1, "n1 expired");
        assert_consistent(&cache);
    }

    #[test]
    fn long_nonces_are_refused_and_not_stored() {
        let cache = NonceCache::new(360);
        let long = "x".repeat(MAX_NONCE_LEN + 1);
        assert_eq!(
            cache.check_and_record(&domain("b.example"), "k1", &long, T, T),
            Err(NonceRefusal::TooLong)
        );
        assert!(cache.is_empty());
    }

    #[test]
    fn a_nonce_at_the_length_limit_is_kept() {
        let cache = NonceCache::new(360);
        let nonce = "x".repeat(MAX_NONCE_LEN);
        assert_eq!(
            cache.check_and_record(&domain("b.example"), "k1", &nonce, T, T),
            Ok(())
        );
        assert_eq!(
            cache.check_and_record(&domain("b.example"), "k1", &nonce, T, T),
            Err(NonceRefusal::Replayed)
        );
        assert_eq!(cache.len(), 1);
    }

    /// Records `count` distinct nonces from `provider`, created at
    /// `created` and seen at `now`.
    fn fill(cache: &NonceCache, provider: &Domain, count: usize, created: i64, now: i64) {
        for i in 0..count {
            cache
                .check_and_record(provider, "k", &format!("n{i}"), created, now)
                .unwrap();
        }
    }

    /// A provider that fills the cache must not push another provider's
    /// nonce out: eviction comes from the provider holding the most.
    #[test]
    fn one_provider_filling_the_cache_does_not_evict_another_providers_nonce() {
        let cache = NonceCache::new(360);
        let honest = domain("honest.example");
        let noisy = domain("noisy.example");
        // The honest nonce's window closes first, so evicting the global
        // oldest would take it.
        assert_eq!(
            cache.check_and_record(&honest, "k", "honest-nonce", T, T),
            Ok(())
        );
        fill(&cache, &noisy, MAX_NONCES - 1, T + 100, T + 100);
        assert_eq!(cache.len(), MAX_NONCES);
        assert_eq!(
            cache.check_and_record(&noisy, "k", "one-more", T + 100, T + 100),
            Ok(())
        );
        assert_eq!(cache.len(), MAX_NONCES, "the total stays bounded");
        assert_eq!(
            cache.check_and_record(&honest, "k", "honest-nonce", T, T + 100),
            Err(NonceRefusal::Replayed),
            "the honest provider's nonce is still remembered"
        );
        assert_consistent(&cache);
    }

    /// The provider holding the most entries pays for a new entry, even
    /// when another provider's entry is the oldest in the cache.
    #[test]
    fn eviction_comes_from_the_provider_holding_the_most() {
        let cache = NonceCache::new(360);
        let big = domain("big.example");
        let small = domain("small.example");
        let other = domain("other.example");
        // The small holder's entry is the oldest in the cache.
        cache.check_and_record(&small, "k", "small", T, T).unwrap();
        fill(&cache, &big, MAX_NONCES - 1, T + 100, T + 100);
        // A third provider's entry evicts from the largest holder, not
        // the oldest entry.
        cache
            .check_and_record(&other, "k", "other", T + 100, T + 100)
            .unwrap();
        assert_eq!(cache.len(), MAX_NONCES, "the total stays bounded");
        assert_eq!(
            cache.check_and_record(&small, "k", "small", T, T + 100),
            Err(NonceRefusal::Replayed),
            "the smaller holder is not evicted"
        );
        assert_eq!(
            cache.check_and_record(&big, "k", "n0", T + 100, T + 100),
            Ok(()),
            "the largest holder's oldest nonce was evicted"
        );
        assert_consistent(&cache);
    }

    /// Every index agrees: the same entries, the same per-provider
    /// counts, and the same largest-holder ordering.
    fn assert_consistent(cache: &NonceCache) {
        let inner = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(inner.seen.len(), inner.by_close.len());
        let mut counts: HashMap<&Domain, usize> = HashMap::new();
        for (provider, _, _) in inner.seen.keys() {
            *counts.entry(provider).or_default() += 1;
        }
        assert_eq!(counts.len(), inner.by_provider.len());
        for (provider, entries) in &inner.by_provider {
            assert_eq!(counts.get(provider), Some(&entries.len()));
            for (closes, keyid, nonce) in entries {
                let entry = (provider.clone(), keyid.clone(), nonce.clone());
                assert_eq!(inner.seen.get(&entry), Some(closes));
                assert!(inner.by_close.contains(&(*closes, entry)));
            }
        }
        let holders: BTreeSet<(usize, Domain)> = inner
            .by_provider
            .iter()
            .map(|(provider, entries)| (entries.len(), provider.clone()))
            .collect();
        assert_eq!(inner.holders, holders);
    }
}
