//! Per-account rate limits on the stream's operations, as
//! docs/design/binary-live-stream.md §5.6 puts them ("A provider MAY limit
//! how often an account makes a request. It answers a request over its
//! limit with `Error` `rateLimited`, and SHOULD include `retryAfter`";
//! bead mimid-e64f.21).
//!
//! mimid limits `FetchKeyMaterial`, which the note's Security
//! Considerations (§15) ask for ("A provider SHOULD rate-limit key material
//! requests per requester"): every request hands out one of each target
//! client's KeyPackages, and so brings them closer to their last-resort
//! ones. Each account has a token bucket of [`RateLimit::burst`] tokens,
//! refilled one per [`RateLimit::refill_ms`]; a call that finds it empty
//! is `rateLimited`, with `retryAfter` the whole seconds until a token is
//! back (at least 1).
//!
//! # Limitations
//!
//! - The buckets live in memory: a restart fills them again.
//! - An account's bucket is kept once made; there is one per account that
//!   ever fetched key material, a few dozen octets each.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use mimid_telemetry::refusals::Refusal;

use crate::hub::Clock;
use crate::stream::OpError;

/// The default `KeyMaterial/fetch` limit: a burst of 30, then one a
/// second. INVENTED, NOT FROM SPEC: the note leaves the limit to the
/// provider; room for adding thirty users at once, and for a client that
/// retries.
pub const DEFAULT_KEY_MATERIAL_LIMIT: RateLimit = RateLimit {
    burst: 30,
    refill_ms: 1000,
};

/// A token bucket's size and refill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// Calls an account may make at once.
    pub burst: u32,
    /// Milliseconds after which one more call is allowed.
    pub refill_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: u32,
    /// When the bucket was last filled to `tokens`.
    at_ms: u64,
}

/// Token buckets, one per account.
#[derive(Clone)]
pub struct RateLimiter {
    limit: RateLimit,
    clock: Arc<dyn Clock>,
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    pub(crate) fn new(limit: RateLimit, clock: Arc<dyn Clock>) -> Self {
        Self {
            limit,
            clock,
            buckets: Arc::default(),
        }
    }

    /// Takes a token from `account_id`'s bucket, or answers how many
    /// seconds until one is back.
    pub(crate) fn take(&self, account_id: &str) -> Result<(), u64> {
        let now = self.clock.now_ms();
        let refill = self.limit.refill_ms.max(1);
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let bucket = buckets.entry(account_id.to_owned()).or_insert(Bucket {
            tokens: self.limit.burst,
            at_ms: now,
        });
        let elapsed = now.saturating_sub(bucket.at_ms);
        let earned = elapsed / refill;
        if earned > 0 {
            let tokens = u64::from(bucket.tokens).saturating_add(earned);
            bucket.tokens =
                u32::try_from(tokens.min(u64::from(self.limit.burst))).unwrap_or(self.limit.burst);
            bucket.at_ms = bucket.at_ms.saturating_add(earned.saturating_mul(refill));
            if bucket.tokens == self.limit.burst {
                bucket.at_ms = now;
            }
        }
        if bucket.tokens > 0 {
            bucket.tokens -= 1;
            return Ok(());
        }
        let wait_ms = refill.saturating_sub(now.saturating_sub(bucket.at_ms));
        Err(wait_ms.div_ceil(1000).max(1))
    }

    /// [`RateLimiter::take`] as the operation error.
    pub(crate) fn check(&self, method: &'static str, account_id: &str) -> Result<(), OpError> {
        self.take(account_id).map_err(|retry_after| {
            // One line per window: an account over its limit would
            // otherwise write one per call, and the limiter spared the
            // database, not the log (bead mimid-hehk.199).
            if let Some(suppressed) = Refusal::RateLimited.count() {
                tracing::info!(
                    name: "rate_limited",
                    method,
                    retry_after_s = retry_after,
                    suppressed,
                    "a call over the account's rate limit"
                );
            }
            OpError::rate_limited(retry_after)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Manual(Mutex<u64>);

    impl Clock for Manual {
        fn now_ms(&self) -> u64 {
            *self.0.lock().unwrap()
        }
    }

    /// A burst, then one per refill; another account has its own bucket;
    /// `retryAfter` rounds up to whole seconds.
    #[test]
    fn buckets_refill_per_account() {
        let clock = Arc::new(Manual(Mutex::new(10_000)));
        let limiter = RateLimiter::new(
            RateLimit {
                burst: 2,
                refill_ms: 1500,
            },
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        assert_eq!(limiter.take("A"), Ok(()));
        assert_eq!(limiter.take("A"), Ok(()));
        assert_eq!(limiter.take("A"), Err(2));
        assert_eq!(limiter.take("B"), Ok(()));
        *clock.0.lock().unwrap() = 11_000;
        assert_eq!(limiter.take("A"), Err(1));
        *clock.0.lock().unwrap() = 11_500;
        assert_eq!(limiter.take("A"), Ok(()));
        assert_eq!(limiter.take("A"), Err(2));
        // A long pause fills the bucket only to its burst.
        *clock.0.lock().unwrap() = 1_000_000;
        assert_eq!(limiter.take("A"), Ok(()));
        assert_eq!(limiter.take("A"), Ok(()));
        assert_eq!(limiter.take("A"), Err(2));
        let error = limiter.check("KeyMaterial/fetch", "A").unwrap_err();
        assert_eq!(error, OpError::rate_limited(2));
        assert_eq!(
            (error.code, error.retry_after),
            (mimid_live::code::RATE_LIMITED, Some(2))
        );
    }

    /// A burst of calls over an account's limit writes one line, the
    /// first, and counts every one (bead mimid-hehk.199). The window is
    /// process-global, so this is the only test in this binary that
    /// provokes it.
    #[test]
    fn rate_limited_is_one_line_per_window() {
        let clock = Arc::new(Manual(Mutex::new(10_000)));
        let limiter = RateLimiter::new(
            RateLimit {
                burst: 0,
                refill_ms: 1000,
            },
            clock as Arc<dyn Clock>,
        );
        let before = Refusal::RateLimited.total();
        mimid_telemetry::refusals::reset_test_clock();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            for _ in 0..1_000 {
                assert!(limiter.check("KeyMaterial/fetch", "A").is_err());
            }
            mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
            assert!(limiter.check("KeyMaterial/fetch", "A").is_err());
        });
        mimid_telemetry::refusals::reset_test_clock();
        assert_eq!(Refusal::RateLimited.total() - before, 1_001);
        assert_eq!(captured.len(), 2, "{captured:#?}");
        assert_eq!(captured[0]["level"], "INFO");
        assert_eq!(captured[0]["event"], "rate_limited");
        assert_eq!(captured[0]["fields"]["method"], "KeyMaterial/fetch");
        assert_eq!(captured[0]["fields"]["suppressed"], 0);
        assert_eq!(
            captured[1]["fields"]["suppressed"], 999,
            "the line after the window carries the 999 suppressed"
        );
    }
}
