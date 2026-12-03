//! How long an operation took, over the last 1, 5 and 15 minutes, kept in
//! the process so that it can be answered with no collector configured
//! (bead mimid-604m.11).
//!
//! An [`Instrument`] is one operation's latencies: a ring of
//! [`RING_SLOTS`] histograms of one [`SLOT`] each, with the same fixed
//! buckets, read like a load average ([`Instrument::report`]: a count and
//! p50, p95 and p99 for each of [`WINDOWS_MINUTES`], sliding windows of
//! about the last 1, 5 and 15 minutes), and, once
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
//! # Windows
//!
//! The clock is cut into slots of [`SLOT`], 5 seconds, numbered
//! `floor(t / SLOT)`. The window of `N` minutes at time `now` is the
//! [`SLOTS_PER_MINUTE`]` * N` most recent slots, the current one included
//! though it is not over: it holds every sample recorded at a time `t`
//! with `floor(t / SLOT) > floor(now / SLOT) - 12 * N`. Its oldest edge is
//! the start of a slot, between `N * 60 - 5` seconds (as a slot begins)
//! and `N * 60` seconds (as one ends: `N * 60 s - 1 ms` on the
//! millisecond clock) before `now`. A sample under `N * 60 - 5` seconds
//! old is always in the window, one `N * 60` seconds old or older never,
//! and one in between according to where in its slot `now` falls. The
//! 1-minute window thus covers between 55 and 60 seconds, the 5-minute
//! between 295 and 300, the 15-minute between 895 and 900.
//!
//! # Memory
//!
//! A slot is its number and [`BUCKETS`] counts, 8 bytes each: 792 bytes.
//! The ring of [`RING_SLOTS`] is 142,560 bytes (about 139 KiB) per
//! instrument, twelve times the 11,880 bytes of a ring of fifteen
//! one-minute histograms. An instrument is normally a `static`, so the
//! ring is in the binary's zeroed data, not the heap. A report sums the
//! ring under the lock into one array of [`BUCKETS`] counts per window
//! (2,352 bytes for three) rather than copying it out.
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
//! - A window slides by whole slots: its oldest edge moves 5 seconds at
//!   a time, so it is up to [`SLOT`] short of its nominal length (the
//!   module's Windows), and a sample leaves it at a slot boundary, not
//!   the moment it turns `N` minutes old.
//! - The slots are counted from the first time any instrument is read or
//!   written in the process, not from the wall clock.
//! - A sample that reaches the ring after a later slot has taken its
//!   place (a thread preempted for fifteen minutes between reading the
//!   clock and taking the lock) is dropped from the ring. It is still in
//!   the OpenTelemetry histogram.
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

/// A minute, the unit of [`WINDOWS_MINUTES`].
pub const MINUTE: Duration = Duration::from_secs(60);

/// How long one histogram of the ring covers, and so the step by which a
/// window slides. INVENTED, NOT FROM SPEC (Mark 2026-12-02: true sliding
/// windows over 5-second slots).
pub const SLOT: Duration = Duration::from_secs(5);

/// Slots in a [`MINUTE`]: 12.
pub const SLOTS_PER_MINUTE: u64 = MINUTE.as_secs() / SLOT.as_secs();

/// The minutes the ring covers: the longest window.
pub const RING_MINUTES: u64 = 15;

/// How many slots the ring keeps: [`RING_MINUTES`] of them, 180.
pub const RING_SLOTS: usize = (RING_MINUTES * SLOTS_PER_MINUTE) as usize;

/// The windows a report covers, in minutes, like a load average.
pub const WINDOWS_MINUTES: [u64; 3] = [1, 5, 15];

// A slot is whole seconds and divides a minute, and the ring holds the
// longest window.
const _: () = assert!(SLOT.subsec_nanos() == 0);
const _: () = assert!(MINUTE.as_secs().is_multiple_of(SLOT.as_secs()));
const _: () = {
    let mut i = 0;
    while i < WINDOWS_MINUTES.len() {
        assert!(WINDOWS_MINUTES[i] <= RING_MINUTES);
        i += 1;
    }
};

/// The percentiles a report gives, in hundredths.
pub const PERCENTILES: [u64; 3] = [50, 95, 99];

/// The bucket of a sample of `ns` nanoseconds: how many bounds are at or
/// under it.
#[must_use]
pub fn bucket_of(ns: u64) -> usize {
    BOUNDS_NS.partition_point(|&bound| bound <= ns)
}

/// One [`SLOT`]'s histogram.
#[derive(Clone, Copy)]
struct Slot {
    /// The slot of [`now_ms`] it counts, or [`Slot::EMPTY`].
    slot: u64,
    counts: [u64; BUCKETS],
}

impl Slot {
    const EMPTY: u64 = u64::MAX;

    const fn new() -> Self {
        Self {
            slot: Self::EMPTY,
            counts: [0; BUCKETS],
        }
    }
}

/// A ring of [`RING_SLOTS`] histograms of one [`SLOT`] each (the
/// module's Windows and Memory).
///
/// Behind a mutex of its own, held for one increment (and, at most once a
/// slot, for clearing one) or for one reader summing the ring. It is not
/// the agent's lock or any other: a writer never waits for anything but
/// another writer of the same operation, or a reader's pass over 139 KiB.
/// Atomics alone would let a sample land in a slot while another thread
/// clears it for a later one, losing it; the mutex keeps that exact for
/// the price of an uncontended lock.
pub struct Window {
    ring: Mutex<[Slot; RING_SLOTS]>,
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
            ring: Mutex::new([const { Slot::new() }; RING_SLOTS]),
        }
    }

    /// Counts a sample of `elapsed` in the slot that holds `now_ms`,
    /// milliseconds of any monotonic clock the reads use too.
    pub fn record_at(&self, now_ms: u64, elapsed: Duration) {
        let slot = now_ms / slot_ms();
        let bucket = bucket_of(u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX));
        let mut ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        // `as usize` of a value under RING_SLOTS.
        let held = &mut ring[(slot % RING_SLOTS as u64) as usize];
        if held.slot != slot {
            if held.slot != Slot::EMPTY && held.slot > slot {
                // A later slot has the place already: this sample is
                // older than the ring (the module's Limitations).
                return;
            }
            // Cleared and claimed under the lock the increment holds, so
            // no sample of the new slot lands before the clear.
            *held = Slot {
                slot,
                counts: [0; BUCKETS],
            };
        }
        held.counts[bucket] = held.counts[bucket].saturating_add(1);
    }

    /// The report at `now_ms`, on the clock of [`Window::record_at`]:
    /// the window of `N` minutes is the most recent
    /// [`SLOTS_PER_MINUTE`]` * N` slots, the current one included (the
    /// module's Windows).
    #[must_use]
    pub fn report_at(&self, now_ms: u64) -> Report {
        let now = now_ms / slot_ms();
        let mut sums = [[0u64; BUCKETS]; WINDOWS_MINUTES.len()];
        {
            let ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
            for held in ring.iter() {
                if held.slot == Slot::EMPTY || held.slot > now {
                    continue;
                }
                let age = now - held.slot;
                for (counts, minutes) in sums.iter_mut().zip(WINDOWS_MINUTES) {
                    if age < minutes * SLOTS_PER_MINUTE {
                        for (sum, count) in counts.iter_mut().zip(held.counts) {
                            *sum = sum.saturating_add(count);
                        }
                    }
                }
            }
        }
        Report {
            windows: std::array::from_fn(|i| Summary::of(WINDOWS_MINUTES[i], &sums[i])),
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

    /// Count and percentiles over about the last 1, 5 and 15 minutes
    /// (the module's Windows).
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

fn slot_ms() -> u64 {
    u64::try_from(SLOT.as_millis()).unwrap_or(u64::MAX)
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
    /// One [`SLOT`] in milliseconds.
    const SEC_5: u64 = 5_000;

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

    /// The constants agree with the module's Windows and Memory: 5-second
    /// slots, 12 a minute, 180 in the ring, 792 bytes a slot and 142,560
    /// for the ring, twelve times fifteen one-minute histograms.
    #[test]
    fn slots_and_memory() {
        assert_eq!(SLOT, Duration::from_secs(5));
        assert_eq!(SLOTS_PER_MINUTE, 12);
        assert_eq!(RING_SLOTS, 180);
        assert_eq!(std::mem::size_of::<Slot>(), 792);
        assert_eq!(std::mem::size_of::<[Slot; RING_SLOTS]>(), 142_560);
        assert_eq!(142_560 / (15 * 792), 12);
    }

    /// Each window's count at `now`.
    fn counts(window: &Window, now: u64) -> [u64; 3] {
        window.report_at(now).windows.map(|s| s.count)
    }

    /// The 1-minute window slides: a sample 61 s old is out of it
    /// wherever in its slot the reading falls; one 59 s old is in it when
    /// the reading falls in the last second of a slot (the window then
    /// reaches back between 59 and 60 s) and out earlier in the slot,
    /// where the window reaches back only 55 to 59 s.
    #[test]
    fn one_minute_is_the_last_sixty_seconds() {
        for at in (0..2 * SEC_5).step_by(250).chain([SEC_5 - 1, SEC_5]) {
            let window = Window::new();
            window.record_at(at, us(500));
            assert_eq!(counts(&window, at + 61_000)[0], 0, "61 s old, at {at}");
            assert_eq!(counts(&window, at + 61_000)[1], 1, "in 5m, at {at}");
            let now = at + 59_000;
            let late_in_slot = now % SEC_5 >= SEC_5 - 1_000;
            assert_eq!(
                counts(&window, now)[0],
                u64::from(late_in_slot),
                "59 s old, at {at}, read {} ms into a slot",
                now % SEC_5
            );
        }
        // Read 4.5 s into a slot: 59 s in, 61 s out.
        let now = 20 * SEC_5 + 4_500;
        let window = Window::new();
        window.record_at(now - 59_000, us(500));
        window.record_at(now - 61_000, us(500));
        assert_eq!(counts(&window, now), [1, 2, 2]);
    }

    /// The edge at slot granularity: every sample under 55 s old is in
    /// the 1-minute window, none 60 s old or older, and between them the
    /// window's oldest edge is the start of the slot 11 before the
    /// current one.
    #[test]
    fn the_window_edge_is_a_slot_boundary() {
        for at in (0..3 * SEC_5).step_by(100).chain([SEC_5 - 1]) {
            let window = Window::new();
            window.record_at(at, us(500));
            assert_eq!(counts(&window, at + 54_999)[0], 1, "under 55 s, at {at}");
            assert_eq!(counts(&window, at + 60_000)[0], 0, "60 s, at {at}");
            // The last instant it is in: the end of the slot 11 after its own.
            let leaves = (at / SEC_5 + 12) * SEC_5;
            assert_eq!(counts(&window, leaves - 1)[0], 1, "at {at}");
            assert_eq!(counts(&window, leaves)[0], 0, "at {at}");
        }
        // The span itself: as a slot begins the window reaches back 55 s;
        // as it ends, 60 s less a millisecond.
        let window = Window::new();
        window.record_at(SEC_5 - 1, us(500));
        window.record_at(SEC_5, us(500));
        assert_eq!(
            counts(&window, 12 * SEC_5)[0],
            1,
            "slot 12 begins: 55 s old in, 55.001 s old out"
        );
        assert_eq!(
            counts(&window, 13 * SEC_5 - 1)[0],
            1,
            "slot 12 ends: 59.999 s old still in"
        );
        assert_eq!(counts(&window, 13 * SEC_5)[0], 0, "slot 13: 60 s old out");
    }

    /// The longer windows and the ring on an injected clock: a sample
    /// leaves the 5-minute window after 60 slots and the ring after 180;
    /// a place reused for a later slot starts empty, and a sample older
    /// than the slot holding its place is dropped, not mixed in.
    #[test]
    fn windows_rotate_with_the_clock() {
        let window = Window::new();
        window.record_at(0, us(500));
        window.record_at(SEC_5 - 1, us(500));
        assert_eq!(counts(&window, SEC_5 - 1), [2, 2, 2]);
        assert_eq!(counts(&window, 12 * SEC_5 - 1), [2, 2, 2]);
        assert_eq!(counts(&window, 12 * SEC_5), [0, 2, 2], "left 1m");
        window.record_at(3 * MIN + 5, us(500));
        assert_eq!(counts(&window, 3 * MIN + 5), [1, 3, 3]);
        assert_eq!(counts(&window, 5 * MIN - 1), [0, 3, 3]);
        assert_eq!(counts(&window, 5 * MIN), [0, 1, 3], "slot 0 left 5m");
        assert_eq!(counts(&window, 15 * MIN - 1), [0, 0, 3]);
        assert_eq!(counts(&window, 15 * MIN), [0, 0, 1], "slot 0 left the ring");
        // Slot 180 takes slot 0's place, which starts empty.
        window.record_at(15 * MIN, us(500));
        assert_eq!(counts(&window, 15 * MIN), [1, 1, 2]);
        assert_eq!(counts(&window, 40 * MIN), [0, 0, 0], "long idle");
        // A sample older than the slot in its place is dropped.
        window.record_at(0, us(500));
        assert_eq!(counts(&window, 15 * MIN), [1, 1, 2]);
        // One in its own slot, still in the ring, is counted there.
        window.record_at(14 * MIN, us(500));
        assert_eq!(counts(&window, 15 * MIN), [1, 2, 3]);
    }

    /// Writers racing the rotation of one place in the ring: threads
    /// record alternately into slot 0 and slot 180, which share a place.
    /// Every slot-180 sample is counted, whatever the interleaving, and no
    /// slot-0 sample is mixed into it.
    #[test]
    fn rotation_loses_no_sample_of_the_new_slot() {
        const THREADS: u64 = 8;
        const EACH: u64 = 2_000;
        let window = Window::new();
        let late = RING_SLOTS as u64 * SEC_5;
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    for _ in 0..EACH {
                        window.record_at(1, us(500));
                        window.record_at(late + 1, us(500));
                    }
                });
            }
        });
        assert_eq!(counts(&window, late + 1), [THREADS * EACH; 3]);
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
