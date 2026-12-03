//! How long an operation took, over the last 1, 5 and 15 minutes, kept in
//! the process so that it can be answered with no collector configured
//! (bead mimid-604m.11).
//!
//! An [`Instrument`] is one operation's latencies: a ring of
//! [`RING_MINUTES`] one-minute histograms with the same fixed buckets,
//! read like a load average ([`Instrument::report`]: a count and p50, p95
//! and p99 for each of [`WINDOWS_MINUTES`]), and, once
//! [`Instrument::install`] has run, an OpenTelemetry histogram with the
//! same bucket bounds, so a collector gets the distribution rather than
//! three numbers computed here.
//!
//! This module holds the type and no instrument: the names and the call
//! sites are the binary's, since the vocabulary is its own (the crate's
//! Limitations).
//!
//! # Buckets
//!
//! [`BUCKETS`] buckets: one under [`LOWEST`], one at or over [`HIGHEST`],
//! and between them [`BOUND_COUNT`]` - 1` whose bounds grow by
//! `2^(1/`[`STEPS_PER_DOUBLING`]`)`, about 14.9% a step, from 100 µs; the
//! last finite bucket ends at [`HIGHEST`] instead, a step of about 14.4%.
//! The bounds are [`BOUNDS_NS`], in integer nanoseconds, so a value's
//! bucket does not depend on floating-point rounding.
//!
//! # Precision
//!
//! A percentile is found by nearest rank (the `ceil(n * p)`th smallest
//! sample) and placed by linear interpolation within the bucket that rank
//! falls in. The true sample and the reported value are both in that
//! bucket, so the error is less than the bucket's width: under 14.9% of
//! the value between [`LOWEST`] and [`HIGHEST`], and under 100 µs below
//! [`LOWEST`]. A percentile in the overflow bucket has no upper bound to
//! interpolate to and is reported as [`Percentile::Over`] [`HIGHEST`].
//!
//! # Limitations
//!
//! - The windows are whole minutes of a process clock, not sliding: the
//!   window of `N` minutes is the current minute so far and the `N - 1`
//!   before it, so it holds between `N - 1` and `N` minutes of samples,
//!   and the 1-minute window is nearly empty just after a minute turns.
//! - The minutes are counted from the first time any instrument is read
//!   or written in the process, not from the wall clock's minutes.
//! - A sample that reaches the ring after a later minute has taken its
//!   slot (a thread preempted across a minute and a half of recording)
//!   is dropped from the ring. It is still in the OpenTelemetry
//!   histogram.
//! - Counts are per process, from its start; nothing is persisted.
//! - The ring's buckets include their lower bound and OpenTelemetry's
//!   their upper, so a sample exactly on a bound is one bucket apart in
//!   the two. The bounds themselves are the same.

use std::fmt;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use opentelemetry::metrics::Histogram;

/// The lowest finite bucket bound: a sample under it is in the underflow
/// bucket. INVENTED, NOT FROM SPEC (Mark 2026-12-02: 100 µs to 60 s).
pub const LOWEST: Duration = Duration::from_micros(100);

/// The highest bucket bound: a sample at or over it is in the overflow
/// bucket. INVENTED, NOT FROM SPEC (Mark 2026-12-02).
pub const HIGHEST: Duration = Duration::from_secs(60);

/// Buckets per doubling of the bound, which sets the relative width of a
/// bucket at `2^(1/5) - 1`, about 14.9% (Mark 2026-12-02: 10–20%).
pub const STEPS_PER_DOUBLING: usize = 5;

/// `2^(k/5)` for `k` in `0..5`, in millionths, rounded to the nearest:
/// the bound within one doubling. Integers, so [`BOUNDS_NS`] is a
/// constant.
const STEP_MILLIONTHS: [u64; STEPS_PER_DOUBLING] =
    [1_000_000, 1_148_698, 1_319_508, 1_515_717, 1_741_101];

/// How many bounds: [`LOWEST`] times `2^(k/5)` for `k` in `0..96`, the
/// last of which is 52.4288 s, then [`HIGHEST`]. 96 steps of 2^(1/5) from
/// 100 µs would end at 60.2 s; the last finite bucket is cut to end at
/// [`HIGHEST`] instead.
pub const BOUND_COUNT: usize = 97;

/// Every bucket: the underflow bucket, one between each two bounds, and
/// the overflow bucket.
pub const BUCKETS: usize = BOUND_COUNT + 1;

/// The bucket bounds in nanoseconds, increasing. Bucket `0` is
/// `[0, BOUNDS_NS[0])`, bucket `k` for `k` in `1..BOUND_COUNT` is
/// `[BOUNDS_NS[k - 1], BOUNDS_NS[k])`, and bucket `BOUND_COUNT` is
/// `[BOUNDS_NS[BOUND_COUNT - 1], ∞)`.
pub const BOUNDS_NS: [u64; BOUND_COUNT] = bounds_ns();

const fn bounds_ns() -> [u64; BOUND_COUNT] {
    let lowest = LOWEST.as_nanos() as u64;
    let mut bounds = [0; BOUND_COUNT];
    let mut k = 0;
    while k < BOUND_COUNT - 1 {
        bounds[k] = ((lowest * STEP_MILLIONTHS[k % STEPS_PER_DOUBLING])
            << (k / STEPS_PER_DOUBLING))
            / 1_000_000;
        k += 1;
    }
    bounds[BOUND_COUNT - 1] = HIGHEST.as_nanos() as u64;
    bounds
}

/// How long one histogram of the ring covers.
pub const MINUTE: Duration = Duration::from_secs(60);

/// How many one-minute histograms the ring keeps: the longest window.
pub const RING_MINUTES: usize = 15;

/// The windows a report covers, in minutes, like a load average.
pub const WINDOWS_MINUTES: [u64; 3] = [1, 5, 15];

/// The percentiles a report gives, in hundredths.
pub const PERCENTILES: [u64; 3] = [50, 95, 99];

/// The bucket of a sample of `ns` nanoseconds: how many bounds are at or
/// under it.
#[must_use]
pub fn bucket_of(ns: u64) -> usize {
    BOUNDS_NS.partition_point(|&bound| bound <= ns)
}

/// One minute's histogram.
#[derive(Clone, Copy)]
struct Minute {
    /// The minute of [`now_ms`] it counts, or [`Minute::EMPTY`].
    minute: u64,
    counts: [u64; BUCKETS],
}

impl Minute {
    const EMPTY: u64 = u64::MAX;

    const fn new() -> Self {
        Self {
            minute: Self::EMPTY,
            counts: [0; BUCKETS],
        }
    }
}

/// A ring of [`RING_MINUTES`] one-minute histograms.
///
/// Behind a mutex of its own, held for one increment (and, once a minute,
/// for clearing one slot) or for one copy of the ring by a reader. It is
/// not the agent's lock or any other: a writer never waits for anything
/// but another writer of the same operation, or a reader copying 12 KiB.
/// Atomics alone would let a sample land in a slot while another thread
/// clears it for the next minute, losing it; the mutex keeps that exact
/// for the price of an uncontended lock.
pub struct Window {
    ring: Mutex<[Minute; RING_MINUTES]>,
}

impl Default for Window {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Window {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Window").finish_non_exhaustive()
    }
}

impl Window {
    /// An empty ring.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ring: Mutex::new([const { Minute::new() }; RING_MINUTES]),
        }
    }

    /// Counts a sample of `elapsed` in the minute that holds `now_ms`,
    /// milliseconds of any monotonic clock the reads use too.
    pub fn record_at(&self, now_ms: u64, elapsed: Duration) {
        let minute = now_ms / minute_ms();
        let bucket = bucket_of(u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX));
        let mut ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        // `as usize` of a value under RING_MINUTES.
        let slot = &mut ring[(minute % RING_MINUTES as u64) as usize];
        if slot.minute != minute {
            if slot.minute != Minute::EMPTY && slot.minute > minute {
                // A later minute has the slot already: this sample is
                // older than the ring (the module's Limitations).
                return;
            }
            *slot = Minute {
                minute,
                counts: [0; BUCKETS],
            };
        }
        slot.counts[bucket] = slot.counts[bucket].saturating_add(1);
    }

    /// The report at `now_ms`, on the clock of [`Window::record_at`].
    #[must_use]
    pub fn report_at(&self, now_ms: u64) -> Report {
        let ring = *self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        let now = now_ms / minute_ms();
        Report {
            windows: WINDOWS_MINUTES.map(|minutes| {
                let mut counts = [0u64; BUCKETS];
                for slot in &ring {
                    if slot.minute != Minute::EMPTY
                        && slot.minute <= now
                        && now - slot.minute < minutes
                    {
                        for (sum, count) in counts.iter_mut().zip(slot.counts) {
                            *sum = sum.saturating_add(count);
                        }
                    }
                }
                Summary::of(minutes, &counts)
            }),
        }
    }
}

/// A percentile, placed within its bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Percentile {
    /// Interpolated within a finite bucket.
    At(Duration),
    /// In the overflow bucket: at least this, with no upper bound.
    Over(Duration),
}

impl fmt::Display for Percentile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::At(d) => write!(f, "{}", Short(*d)),
            Self::Over(d) => write!(f, ">={}", Short(*d)),
        }
    }
}

/// A duration to three significant figures or so, which is all a bucket
/// of 14.9% can claim.
struct Short(Duration);

impl fmt::Display for Short {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ns = self.0.as_nanos();
        if ns < 1_000_000 {
            write!(f, "{}us", ns / 1_000)
        } else if ns < 1_000_000_000 {
            write!(f, "{:.1}ms", self.0.as_secs_f64() * 1_000.0)
        } else {
            write!(f, "{:.2}s", self.0.as_secs_f64())
        }
    }
}

/// One window's count and percentiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// The window, in minutes.
    pub minutes: u64,
    /// How many samples it holds.
    pub count: u64,
    /// p50, p95 and p99 ([`PERCENTILES`]); `None` when `count` is 0.
    pub percentiles: [Option<Percentile>; 3],
}

impl Summary {
    fn of(minutes: u64, counts: &[u64; BUCKETS]) -> Self {
        let count = counts.iter().fold(0u64, |sum, c| sum.saturating_add(*c));
        Self {
            minutes,
            count,
            percentiles: PERCENTILES.map(|p| percentile(counts, count, p)),
        }
    }
}

/// The `p`th percentile (in hundredths) of `counts`, which hold `total`
/// samples: see the module's Precision.
fn percentile(counts: &[u64; BUCKETS], total: u64, p: u64) -> Option<Percentile> {
    if total == 0 {
        return None;
    }
    // The nearest rank, 1-based: ceil(total * p / 100), at least 1.
    let rank = (u128::from(total) * u128::from(p)).div_ceil(100).max(1);
    let mut before: u128 = 0;
    for (bucket, &count) in counts.iter().enumerate() {
        let count = u128::from(count);
        if count == 0 || before + count < rank {
            before += count;
            continue;
        }
        if bucket == BOUND_COUNT {
            return Some(Percentile::Over(HIGHEST));
        }
        let lower = if bucket == 0 {
            0
        } else {
            u128::from(BOUNDS_NS[bucket - 1])
        };
        let upper = u128::from(BOUNDS_NS[bucket]);
        // The rank's place among the bucket's samples, as if they were
        // spread evenly across it: the last of them at the upper bound.
        let ns = lower + (upper - lower) * (rank - before) / count;
        return Some(Percentile::At(Duration::from_nanos(
            u64::try_from(ns).unwrap_or(u64::MAX),
        )));
    }
    None
}

/// The windows of [`WINDOWS_MINUTES`], each a [`Summary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// One per window, in the order of [`WINDOWS_MINUTES`].
    pub windows: [Summary; 3],
}

/// `1m 3 p50 1.2ms p95 4.0ms p99 4.0ms, 5m 12 ..., 15m 0`: each window,
/// its count, and its percentiles when it has any.
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, window) in self.windows.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{}m {}", window.minutes, window.count)?;
            for (p, value) in PERCENTILES.iter().zip(window.percentiles) {
                if let Some(value) = value {
                    write!(f, " p{p} {value}")?;
                }
            }
        }
        Ok(())
    }
}

/// One operation's latencies: a [`Window`] for reports in the process,
/// and an OpenTelemetry histogram once [`Instrument::install`] has run.
pub struct Instrument {
    name: &'static str,
    description: &'static str,
    window: Window,
    exported: OnceLock<Histogram<f64>>,
}

impl fmt::Debug for Instrument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Instrument")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Instrument {
    /// An instrument named `name` (the OpenTelemetry name, and what a
    /// report line is labelled with), described by `description`.
    #[must_use]
    pub const fn new(name: &'static str, description: &'static str) -> Self {
        Self {
            name,
            description,
            window: Window::new(),
            exported: OnceLock::new(),
        }
    }

    /// The instrument's name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Counts one operation that took `elapsed`.
    pub fn record(&self, elapsed: Duration) {
        self.window.record_at(now_ms(), elapsed);
        if let Some(histogram) = self.exported.get() {
            histogram.record(elapsed.as_secs_f64(), &[]);
        }
    }

    /// Starts timing one operation: the [`Timed`] counts it when dropped,
    /// on every path out of the operation, an error's and a cancelled
    /// future's included.
    #[must_use = "dropping the guard at once times nothing"]
    pub fn start(&self) -> Timed<'_> {
        Timed {
            instrument: self,
            started: Instant::now(),
        }
    }

    /// Count and percentiles over the last 1, 5 and 15 minutes.
    #[must_use]
    pub fn report(&self) -> Report {
        self.window.report_at(now_ms())
    }

    /// The ring, for a test that drives its clock.
    #[doc(hidden)]
    #[must_use]
    pub fn window(&self) -> &Window {
        &self.window
    }

    /// Registers the OpenTelemetry histogram, in seconds, with the
    /// bucket bounds of [`BOUNDS_NS`]. Call it once the global meter
    /// provider is set, or the histogram is a no-op; a second call does
    /// nothing.
    pub fn install(&self) {
        self.exported.get_or_init(|| {
            opentelemetry::global::meter("mimid")
                .f64_histogram(self.name)
                .with_description(self.description)
                .with_unit("s")
                .with_boundaries(
                    BOUNDS_NS
                        .iter()
                        .map(|&ns| Duration::from_nanos(ns).as_secs_f64())
                        .collect(),
                )
                .build()
        });
    }
}

/// The guard of [`Instrument::start`].
#[derive(Debug)]
pub struct Timed<'a> {
    instrument: &'a Instrument,
    started: Instant,
}

impl Drop for Timed<'_> {
    fn drop(&mut self) {
        self.instrument.record(self.started.elapsed());
    }
}

fn minute_ms() -> u64 {
    u64::try_from(MINUTE.as_millis()).unwrap_or(u64::MAX)
}

/// Milliseconds since this function was first called. Monotonic, so a
/// clock the operator moves cannot reorder the ring.
fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60_000;

    fn us(n: u64) -> Duration {
        Duration::from_micros(n)
    }

    /// The bounds: 100 µs, then 2^(1/5) a step, the doubling exact every
    /// fifth bound, and 60 s last. Oracle: 2^(k/5) by hand.
    #[test]
    fn bounds_are_exponential_from_100us_to_60s() {
        assert_eq!(BOUNDS_NS[0], 100_000);
        assert_eq!(BOUNDS_NS[1], 114_869, "100 µs × 1.148698");
        assert_eq!(BOUNDS_NS[5], 200_000, "one doubling");
        assert_eq!(BOUNDS_NS[10], 400_000);
        assert_eq!(BOUNDS_NS[95], 52_428_800_000, "100 µs × 2^19");
        assert_eq!(BOUNDS_NS[BOUND_COUNT - 1], 60_000_000_000);
        for pair in BOUNDS_NS.windows(2) {
            let ratio = pair[1] as f64 / pair[0] as f64;
            assert!(
                (1.10..=1.20).contains(&ratio),
                "{} to {}: {ratio}",
                pair[0],
                pair[1]
            );
        }
    }

    /// A sample at a bound is in the bucket that bound opens; one a
    /// nanosecond under it is in the bucket before.
    #[test]
    fn a_bound_opens_its_bucket() {
        assert_eq!(bucket_of(0), 0, "underflow");
        assert_eq!(bucket_of(99_999), 0, "just under 100 µs");
        assert_eq!(bucket_of(100_000), 1, "at 100 µs");
        assert_eq!(bucket_of(114_868), 1);
        assert_eq!(bucket_of(114_869), 2);
        assert_eq!(bucket_of(59_999_999_999), BOUND_COUNT - 1, "last finite");
        assert_eq!(bucket_of(60_000_000_000), BOUND_COUNT, "at 60 s: overflow");
        assert_eq!(bucket_of(u64::MAX), BOUND_COUNT, "far past");
        for (k, &bound) in BOUNDS_NS.iter().enumerate() {
            assert_eq!(bucket_of(bound), k + 1, "at bound {k}");
            assert_eq!(bucket_of(bound - 1), k, "under bound {k}");
        }
    }

    /// Percentiles by nearest rank, interpolated within the bucket.
    /// Oracle: the ranks and the bucket arithmetic worked by hand.
    #[test]
    fn percentiles_interpolate_within_the_bucket() {
        let window = Window::new();
        // 100 samples in [200 µs, 229.739 µs): bucket 6.
        for _ in 0..100 {
            window.record_at(0, us(210));
        }
        let report = window.report_at(0);
        let one = report.windows[0];
        assert_eq!(one.count, 100);
        let (lower, upper) = (BOUNDS_NS[5], BOUNDS_NS[6]);
        let at = |rank: u64| {
            Some(Percentile::At(Duration::from_nanos(
                lower + (upper - lower) * rank / 100,
            )))
        };
        assert_eq!(one.percentiles, [at(50), at(95), at(99)]);

        // 98 fast, 2 slow: p50 and p95 in the fast bucket, p99 (the 99th)
        // in the slow.
        let window = Window::new();
        for _ in 0..98 {
            window.record_at(0, us(150));
        }
        window.record_at(0, Duration::from_millis(10));
        window.record_at(0, Duration::from_millis(10));
        let s = window.report_at(0).windows[0];
        let fast = (BOUNDS_NS[2], BOUNDS_NS[3]);
        assert_eq!(bucket_of(150_000), 3);
        assert_eq!(
            s.percentiles[0],
            Some(Percentile::At(Duration::from_nanos(
                fast.0 + (fast.1 - fast.0) * 50 / 98
            )))
        );
        assert_eq!(
            s.percentiles[1],
            Some(Percentile::At(Duration::from_nanos(
                fast.0 + (fast.1 - fast.0) * 95 / 98
            )))
        );
        let slow = bucket_of(10_000_000);
        let (lo, hi) = (BOUNDS_NS[slow - 1], BOUNDS_NS[slow]);
        assert_eq!(
            s.percentiles[2],
            Some(Percentile::At(Duration::from_nanos(lo + (hi - lo) / 2))),
            "the 99th is the first of two in its bucket"
        );
        let Some(Percentile::At(p99)) = s.percentiles[2] else {
            unreachable!()
        };
        let error = (p99.as_nanos() as f64 - 10_000_000.0).abs() / 10_000_000.0;
        assert!(error < 0.149, "within a bucket's width: {error}");
    }

    /// Under 100 µs interpolates from zero; at or past 60 s is reported
    /// as at least 60 s.
    #[test]
    fn underflow_and_overflow() {
        let window = Window::new();
        window.record_at(0, us(10));
        assert_eq!(
            window.report_at(0).windows[0].percentiles[0],
            Some(Percentile::At(LOWEST)),
            "one sample: the bucket's upper bound"
        );
        let window = Window::new();
        window.record_at(0, Duration::from_secs(600));
        let s = window.report_at(0).windows[0];
        assert_eq!(s.percentiles, [Some(Percentile::Over(HIGHEST)); 3]);
        assert_eq!(Percentile::Over(HIGHEST).to_string(), ">=60.00s");
    }

    /// An empty window has a count of zero and no percentiles.
    #[test]
    fn empty_window() {
        let report = Window::new().report_at(0);
        for (summary, minutes) in report.windows.iter().zip(WINDOWS_MINUTES) {
            assert_eq!(summary.minutes, minutes);
            assert_eq!(summary.count, 0);
            assert_eq!(summary.percentiles, [None; 3]);
        }
        assert_eq!(report.to_string(), "1m 0, 5m 0, 15m 0");
    }

    /// The windows on an injected clock: a sample leaves the 1-minute
    /// window when the minute turns, the 5-minute window five minutes
    /// later, and the ring after fifteen; a slot reused for a later
    /// minute starts empty.
    #[test]
    fn windows_rotate_with_the_clock() {
        let window = Window::new();
        window.record_at(0, us(500));
        window.record_at(MIN - 1, us(500));
        let counts = |now: u64| window.report_at(now).windows.map(|s| s.count);
        assert_eq!(counts(MIN - 1), [2, 2, 2]);
        assert_eq!(counts(MIN), [0, 2, 2], "the next minute");
        window.record_at(3 * MIN + 5, us(500));
        assert_eq!(counts(3 * MIN + 5), [1, 3, 3]);
        assert_eq!(
            counts(5 * MIN),
            [0, 1, 3],
            "minute 0 left the 5-minute window"
        );
        assert_eq!(counts(14 * MIN), [0, 0, 3]);
        assert_eq!(counts(15 * MIN), [0, 0, 1], "minute 0 left the ring");
        // Minute 15 takes minute 0's slot, which starts empty.
        window.record_at(15 * MIN, us(500));
        assert_eq!(counts(15 * MIN), [1, 1, 2]);
        assert_eq!(counts(40 * MIN), [0, 0, 0], "long idle");
        // A sample older than the slot's minute is dropped, not mixed in.
        window.record_at(0, us(500));
        assert_eq!(counts(15 * MIN), [1, 1, 2]);
    }

    /// The line STATS a carries: each window, its count, and its
    /// percentiles.
    #[test]
    fn report_line() {
        let window = Window::new();
        for _ in 0..4 {
            window.record_at(0, Duration::from_millis(3));
        }
        let line = window.report_at(0).to_string();
        assert!(line.starts_with("1m 4 p50 "), "{line}");
        assert!(line.contains(", 5m 4 p50 "), "{line}");
        assert!(line.contains(", 15m 4 p50 "), "{line}");
        assert!(line.contains("ms"), "{line}");
        assert_eq!(Short(us(250)).to_string(), "250us");
        assert_eq!(Short(Duration::from_millis(12)).to_string(), "12.0ms");
        assert_eq!(Short(Duration::from_millis(1520)).to_string(), "1.52s");
    }

    /// The guard records into its own instrument and no other.
    #[test]
    fn a_guard_records_once_into_its_instrument() {
        static A: Instrument = Instrument::new("test.a", "a");
        static B: Instrument = Instrument::new("test.b", "b");
        drop(A.start());
        drop(A.start());
        assert_eq!(A.report().windows[2].count, 2);
        assert_eq!(B.report().windows[2].count, 0);
    }
}
