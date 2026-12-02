//! Exponential backoff with equal jitter, for everything the agent tries
//! again after a failure: the live stream's reconnection, the connection
//! for attachments after a failed open, a request answered
//! `rateLimited`, and the store's attachment retries (bead
//! mimid-1wgh.177.1.40.8).
//!
//! After `n` failures in a row the ceiling is the first delay doubled
//! `n - 1` times, at most the longest; the wait is drawn uniformly from
//! `[ceiling / 2, ceiling]` (equal jitter), so the agents of a provider
//! that comes back do not all return at once. A server's `retryAfter`
//! longer than the drawn wait is the wait.
//!
//! # Limitations
//!
//! - The randomness is the MLS provider's; if it fails, the wait is the
//!   whole ceiling.

use std::time::Duration;

/// A backoff schedule: the ceiling of the first wait and the longest
/// ceiling. Each user names its own pair as constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    first: Duration,
    max: Duration,
}

impl Backoff {
    /// The schedule from `first` up to `max`.
    #[must_use]
    pub const fn new(first: Duration, max: Duration) -> Self {
        Self { first, max }
    }

    /// The ceiling of the wait after `failures` failures in a row (0 is
    /// taken as 1): the first delay doubled `failures - 1` times, at most
    /// the longest.
    #[must_use]
    pub fn ceiling(&self, failures: u32) -> Duration {
        let doublings = failures.saturating_sub(1).min(32);
        self.first
            .saturating_mul(1u32 << doublings.min(31))
            .min(self.max)
    }

    /// The wait after `failures` failures in a row: drawn from
    /// `[ceiling / 2, ceiling]` ([`jitter`]), and at least `retry_after`,
    /// a server's `retryAfter`, when given.
    #[must_use]
    pub fn delay(&self, failures: u32, retry_after: Option<Duration>) -> Duration {
        jitter(self.ceiling(failures)).max(retry_after.unwrap_or_default())
    }
}

/// A delay drawn uniformly from `[delay / 2, delay]` (equal jitter).
/// Without randomness, the whole delay.
#[must_use]
pub fn jitter(delay: Duration) -> Duration {
    let Ok(bytes) = mimi_mls::label::random_array::<4>() else {
        return delay;
    };
    let half = delay / 2;
    half + half.mul_f64(f64::from(u32::from_le_bytes(bytes)) / f64::from(u32::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEDULE: Backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));

    #[test]
    fn jitter_stays_between_half_and_whole() {
        for delay in [Duration::from_secs(1), Duration::from_secs(60)] {
            for _ in 0..100 {
                let got = jitter(delay);
                assert!(got >= delay / 2 && got <= delay, "{got:?}");
            }
        }
    }

    #[test]
    fn the_ceiling_doubles_up_to_the_cap() {
        let ceilings: Vec<u64> = (0..=8).map(|n| SCHEDULE.ceiling(n).as_secs()).collect();
        assert_eq!(ceilings, [1, 1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(SCHEDULE.ceiling(u32::MAX), Duration::from_secs(60));
    }

    #[test]
    fn delays_are_jittered_within_the_ceiling_and_vary() {
        for failures in 1..=8 {
            let ceiling = SCHEDULE.ceiling(failures);
            let delays: Vec<Duration> = (0..64).map(|_| SCHEDULE.delay(failures, None)).collect();
            for delay in &delays {
                assert!(*delay >= ceiling / 2 && *delay <= ceiling, "{delay:?}");
            }
            assert!(delays.iter().any(|d| *d != delays[0]));
        }
    }

    #[test]
    fn a_longer_retry_after_is_the_wait() {
        let long = Duration::from_secs(600);
        assert_eq!(SCHEDULE.delay(1, Some(long)), long);
        let short = Duration::from_millis(1);
        assert!(SCHEDULE.delay(1, Some(short)) >= Duration::from_millis(500));
    }
}
