//! Pushes that did not reach their subscriber: the counter
//! `mimid.push_failures`, by front end and cause.
//!
//! The log says one of these happened and the counter says how often.
//! They are separate because of what a push failure is: a subscriber
//! controls its own endpoint, so failures are unbounded and routine --
//! a flat phone makes them -- and the line is INFO for that reason
//! (decision mimid-1wgh.408). What an operator actually watches is the
//! rate, by cause, and a rate is a metric's job and not a level's.
//!
//! [`crate::refusals::Refusal::AgentPushFailed`] also counts every
//! failure, but under one label for all of them, because a refusal's
//! label is its event name. This counter is what keeps the causes
//! apart: one event name in the log, one series per (front end, cause)
//! in the metric. It matters most in the case the shared rate-limit
//! window hides, where a storm of one cause suppresses the lines of
//! another -- the lines are gone and these counts are not.
//!
//! The binaries hold the call sites; this crate holds none.
//!
//! # Limitations
//!
//! - The counts are process-global (one table of totals), so a test
//!   that asserts on a total reads it before and after.
//! - `front_end` and `cause` are `&'static str` from the call site, so
//!   no peer-supplied value can become a label and multiply the series.
//! - Nothing here is persisted: a restart starts the totals at zero,
//!   as an OpenTelemetry counter's consumer expects of a process.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use opentelemetry::KeyValue;
use opentelemetry::metrics::ObservableCounter;

/// The totals by (front end, cause), which the counter reports.
type Totals = BTreeMap<(&'static str, &'static str), u64>;

fn totals() -> &'static Mutex<Totals> {
    static TOTALS: Mutex<Totals> = Mutex::new(BTreeMap::new());
    &TOTALS
}

/// The totals are replaced whole under this lock and never left half
/// written, so a panicking reader cannot leave them inconsistent.
fn lock(mutex: &Mutex<Totals>) -> MutexGuard<'_, Totals> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counts one push that did not reach its subscriber.
///
/// Call it for every failure, including the ones whose log line the
/// rate-limit window suppresses: the count is what survives a storm.
pub fn failed(front_end: &'static str, cause: &'static str) {
    let mut totals = lock(totals());
    let total = totals.entry((front_end, cause)).or_insert(0);
    *total = total.saturating_add(1);
}

/// How many failures of `front_end` and `cause` the process has
/// counted, for a test.
#[doc(hidden)]
#[must_use]
pub fn total(front_end: &str, cause: &str) -> u64 {
    lock(totals())
        .iter()
        .find(|((f, c), _)| *f == front_end && *c == cause)
        .map_or(0, |(_, total)| *total)
}

/// Registers `mimid.push_failures`, a counter of every push failure by
/// `front_end` and `cause`, read from the totals at each collection.
/// [`crate::Telemetry::new`] calls this when metrics are configured.
pub fn install() {
    let _counter: ObservableCounter<u64> = opentelemetry::global::meter("mimid")
        .u64_observable_counter("mimid.push_failures")
        .with_description("Pushes that did not reach their subscriber, by front end and cause")
        .with_callback(|observer| {
            let totals = lock(totals()).clone();
            for ((front_end, cause), total) in totals {
                observer.observe(
                    total,
                    &[
                        KeyValue::new("front_end", front_end),
                        KeyValue::new("cause", cause),
                    ],
                );
            }
        })
        .build();
}
