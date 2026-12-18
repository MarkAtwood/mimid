//! Recovery of one provider: a retry budget, a circuit breaker with one
//! probe, and a slow start of in-flight requests (bead
//! mimid-1wgh.6.98; decision mimid-1wgh.6.98.1; INVENTED, NOT FROM
//! SPEC). The agent's provider is the user's mimid server, so there is
//! one of these per [`Agent`](crate::Agent).
//!
//! A provider that fails is not sent a request per room at every sync,
//! nor all the work that built up while it was down the moment it comes
//! back. Each logical provider request ([`Stream`](crate::stream) calls
//! it) passes through [`Recovery::admission`], which admits it, waits
//! for a place, refuses it while the breaker is open, or makes it the
//! one probe; its [`Pass`] reports how it ended.
//!
//! - **Retry budget.** In fixed windows of
//!   [`RETRY_BUDGET_WINDOW`], every admitted request is counted, and
//!   every one that failed for now. A failure that takes the failures
//!   past `max(RETRY_BUDGET_MIN_RETRIES, requests *
//!   RETRY_BUDGET_PERCENT / 100)` opens the breaker. A failure is a
//!   retry to come (decision mimid-1wgh.366's model), so work held
//!   through an outage and sent once after it is not a failure.
//! - **Circuit breaker.** [`BREAKER_FAILURES`] failures in a row open
//!   it, as does the budget, as does a failed probe. While it is open
//!   nothing is admitted until an equal-jittered delay of
//!   [`PAUSED_BACKOFF`] has passed; the first request after that is the
//!   single probe, and every other waits for it. A probe answered, even
//!   with a definite refusal, closes the breaker; one that fails opens
//!   it again for a longer delay. A definite refusal (a method error
//!   other than `serverFail`, `serverUnavailable`, `rateLimited` and
//!   `unauthorized`) shows the provider is up and is otherwise a
//!   success (decision mimid-1wgh.349).
//! - **Slow start.** [`MAX_IN_FLIGHT`] requests may be in flight, and
//!   the window halves on each failure, drops to one when the breaker
//!   opens, and doubles on each success, so a recovered provider gets
//!   one probe, then 1, 2, 4, 8, 16 concurrent requests rather than its
//!   whole backlog at once. A request over the window waits for a
//!   request in flight to end, then goes: slow start paces work rather
//!   than shedding it, and the waiter is bounded by the in-flight
//!   request's own timeout.
//!
//! A wait is registered with [`Notify`] before admission is checked
//! ([`Recovery::admit`] enables its `Notified` first), so a request that
//! ends between admission returning [`Admission::Wait`] and the await
//! cannot be lost.
//!
//! Reconnects are the stream's, and already equal-jittered
//! ([`crate::backoff`]); a new connection after a loss starts the window
//! at one ([`Recovery::reconnected`]), so the first sync after a server
//! restart is paced too. Its `Subscribe` still resumes from the saved
//! message state, or from the per-Chat last-handled ids when the server
//! cannot resume (binary-live-stream.md §6.5), so it does not pull the
//! account's history.
//!
//! # Limitations
//!
//! - The state is in memory: a restart starts closed, at the full
//!   window, with a fresh budget.
//! - The budget window is fixed, not sliding: up to twice the budget
//!   can fail across a boundary.
//! - One `Recovery` belongs to one `Agent`, hence to one provider
//!   account. Several users of a multi-user agent that name the same
//!   server have one each.
//! - A request whose future is dropped (its caller went away) counts
//!   as a failure: it may have been sent.
//! - A request refused by an open breaker is not retried by the agent
//!   itself; the outbox, the journal or the caller keeps it for the
//!   next sync or action. A request waiting for the probe or for a
//!   place in the window is bounded by that request's own timeout.

#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use mimid_live::MAX_OUTSTANDING;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::backoff::Backoff;
use crate::error::{AgentError, RequestOutcome};

/// Consecutive failures that open a provider's breaker. INVENTED, NOT
/// FROM SPEC; decision mimid-1wgh.6.98.1, reusing decision
/// mimid-1wgh.366's value: one lost connection or one `503` does not
/// pause a provider, and a dead one is not sent a request per room at
/// every sync.
pub(crate) const BREAKER_FAILURES: u32 = 3;

/// The share of a provider's requests in a budget window, in percent,
/// that may fail for now before a further failure opens the breaker.
/// INVENTED, NOT FROM SPEC; decision mimid-1wgh.6.98.1, reusing
/// decision mimid-1wgh.366's value.
pub(crate) const RETRY_BUDGET_PERCENT: u64 = 10;

/// The failures a provider may have in a budget window whatever its
/// traffic, so a quiet provider can still retry. INVENTED, NOT FROM
/// SPEC; decision mimid-1wgh.6.98.1, reusing decision mimid-1wgh.366's
/// value.
pub(crate) const RETRY_BUDGET_MIN_RETRIES: u64 = 10;

/// The length of a retry budget window. INVENTED, NOT FROM SPEC;
/// decision mimid-1wgh.6.98.1, reusing decision mimid-1wgh.366's value.
pub(crate) const RETRY_BUDGET_WINDOW: Duration = Duration::from_secs(60);

/// The schedule of waits while a provider's breaker is open: the first
/// ceiling and the longest, with equal jitter ([`Backoff`]).
/// INVENTED, NOT FROM SPEC; decision mimid-1wgh.6.98.1, reusing the
/// server's `BASE_BACKOFF_MS` (1 s) and `PAUSED_PROBE_MAX_BACKOFF_MS`
/// (30 s, decision mimid-1wgh.372).
pub(crate) const PAUSED_BACKOFF: Backoff =
    Backoff::new(Duration::from_secs(1), Duration::from_secs(30));

/// The most requests an agent has in flight to one provider at full
/// speed: the live stream's own per-connection outstanding limit
/// ([`MAX_OUTSTANDING`]), so slow start never asks more of a provider
/// than the protocol already lets one connection carry. INVENTED, NOT
/// FROM SPEC; decision mimid-1wgh.6.98.1.
pub(crate) const MAX_IN_FLIGHT: usize = MAX_OUTSTANDING;

/// What became of a request, as the provider's health sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The provider answered, including with a definite refusal.
    Answered,
    /// The request failed for now and is a retry to come, with the
    /// provider's `retryAfter` if it gave one.
    Failed { retry_after: Option<Duration> },
}

impl Outcome {
    /// The health outcome of `error` (decision mimid-1wgh.349): a
    /// definite refusal is an answer; everything else is a failure for
    /// now.
    #[must_use]
    pub(crate) fn of_error(error: &AgentError) -> Self {
        // The provider answered: the token is another user's, or it
        // does not serve the stream. Neither is a failure that a
        // backoff or a probe can mend, and treating one as such would
        // let the breaker hide the error from the sync that acts on it
        // (the daemon stops a user whose token is another user's; bead
        // mimid-hehk.278).
        if matches!(
            error,
            AgentError::WrongUser { .. } | AgentError::StreamOff { .. }
        ) {
            return Self::Answered;
        }
        match error.request_outcome() {
            RequestOutcome::Refused => Self::Answered,
            RequestOutcome::Unknown | RequestOutcome::RetryLater => {
                let retry_after = match error {
                    AgentError::Method {
                        retry_after: Some(seconds),
                        ..
                    } => Some(Duration::from_secs(*seconds)),
                    _ => None,
                };
                Self::Failed { retry_after }
            }
        }
    }
}

/// One provider's recovery state, shared by its stream's requests.
pub(crate) struct Recovery {
    state: Mutex<State>,
    /// Woken whenever a request ends, so a caller that found the probe
    /// in flight can try again.
    changed: Notify,
    /// Test only: run between admission returning [`Admission::Wait`]
    /// and the wait being polled, to force the race a lost wakeup needs.
    #[cfg(test)]
    test_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Test only: whether `admit` registered its wait before checking
    /// admission.
    #[cfg(test)]
    wait_registered: AtomicBool,
}

impl std::fmt::Debug for Recovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recovery")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// What [`Recovery::admission`] decided for one request.
#[derive(Debug)]
pub(crate) enum Admission {
    /// The request may go, under this pass.
    Admitted(Pass),
    /// The probe is in flight, or the slow-start window is full: wait
    /// for a request to end, then try again.
    Wait,
    /// The request is not sent: the breaker is open.
    Refused(AgentError),
}

/// The state [`Recovery`] guards. Every field changes under the one
/// lock and nothing is awaited while it is held, so a panic cannot
/// leave it half changed; a poisoned lock is therefore taken back.
#[derive(Debug)]
struct State {
    /// Transient failures since the provider last answered while the
    /// breaker was closed.
    failures: u32,
    breaker: Breaker,
    /// The most requests in flight now (slow start).
    window: usize,
    /// Requests admitted and not yet finished.
    in_flight: usize,
    budget: Budget,
}

/// A provider's circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Breaker {
    /// Requests go as the window allows.
    Closed,
    /// Nothing goes before `until`; the first request after it is the
    /// probe.
    Open { until: Instant },
    /// The probe is in flight.
    Probing,
}

/// A provider's requests and failures in the current budget window.
#[derive(Debug, Clone, Copy)]
struct Budget {
    start: Instant,
    requests: u64,
    failures: u64,
}

impl Budget {
    /// Starts a new window if `now` is past the current one, or before
    /// it (the clock went back).
    fn roll(&mut self, now: Instant) {
        if now < self.start || now >= self.start + RETRY_BUDGET_WINDOW {
            *self = Self {
                start: now,
                requests: 0,
                failures: 0,
            };
        }
    }

    /// Whether the window's failures are past what the budget allows
    /// for its requests.
    fn spent(&self) -> bool {
        let share = self.requests.saturating_mul(RETRY_BUDGET_PERCENT) / 100;
        self.failures > share.max(RETRY_BUDGET_MIN_RETRIES)
    }
}

/// Why the breaker opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opened {
    /// [`BREAKER_FAILURES`] failures in a row.
    Failures,
    /// The budget window's failures went past the budget.
    Budget,
    /// The probe failed.
    Probe,
}

impl Opened {
    fn as_str(self) -> &'static str {
        match self {
            Self::Failures => "failures",
            Self::Budget => "budget",
            Self::Probe => "probe",
        }
    }
}

/// An admitted request, until it reports its outcome.
///
/// Dropping it without [`Pass::finish`] counts as a failure: the request
/// may have been sent, and its answer is not known.
#[derive(Debug)]
#[must_use = "the provider's health needs the request's outcome"]
pub(crate) struct Pass {
    recovery: Arc<Recovery>,
    probe: bool,
    finished: bool,
}

impl Pass {
    /// Records `outcome` for the request.
    pub(crate) fn finish(mut self, outcome: Outcome) {
        self.record(outcome);
    }

    /// Records `outcome` before the request's caller returns it
    /// itself, as when it turns the provider's refusal into its own
    /// error. Dropping the pass afterwards records nothing.
    pub(crate) fn record(&mut self, outcome: Outcome) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.recovery.finished(self.probe, outcome);
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        if !self.finished {
            self.recovery
                .finished(self.probe, Outcome::Failed { retry_after: None });
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // The state is changed only by short, synchronous updates, never
    // left half changed by a panic.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The error a request refused without being sent carries: a stream
/// failure, which every caller already treats as transient, so its work
/// stays queued.
fn refused(what: &str, why: &str, retry_in: Duration) -> AgentError {
    AgentError::Stream {
        what: what.to_owned(),
        detail: format!(
            "provider recovery: {why}; retry in {} ms",
            retry_in.as_millis()
        ),
    }
}

/// Records the error of `result`, if any, on `pass`, so a caller that
/// returns it with `?` does not drop the pass as an unknown failure.
pub(crate) fn record<T>(pass: &mut Pass, result: &Result<T, AgentError>) {
    if let Err(error) = result {
        pass.record(Outcome::of_error(error));
    }
}

/// [`record`] for a request that may be exempt from recovery (the
/// attachment connection's): nothing to record without a pass.
pub(crate) fn record_opt<T>(pass: &mut Option<Pass>, result: &Result<T, AgentError>) {
    if let (Some(pass), Err(error)) = (pass.as_mut(), result) {
        pass.record(Outcome::of_error(error));
    }
}

impl Recovery {
    /// A provider that has not failed: closed, at full window, with an
    /// empty budget window starting now.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(State {
                failures: 0,
                breaker: Breaker::Closed,
                window: MAX_IN_FLIGHT,
                in_flight: 0,
                budget: Budget {
                    start: Instant::now(),
                    requests: 0,
                    failures: 0,
                },
            }),
            changed: Notify::new(),
            #[cfg(test)]
            test_hook: Mutex::new(None),
            #[cfg(test)]
            wait_registered: AtomicBool::new(false),
        }
    }

    /// Admits one request to the provider, refuses it for now, or says
    /// to wait for the probe in flight.
    ///
    /// While the breaker is open nothing is admitted until its delay
    /// has passed; the first request after it is the single probe. A
    /// request that finds the probe still out is [`Admission::Wait`]: it
    /// waits, then tries again, so only the probe is in flight. While the
    /// breaker is closed, a request past the in-flight window waits the
    /// same way, so slow start paces work rather than shedding it. Each
    /// admitted request counts in the budget window.
    pub(crate) fn admission(self: &Arc<Self>, what: &str) -> Admission {
        let now = Instant::now();
        let mut state = lock(&self.state);
        state.budget.roll(now);
        let probe = match state.breaker {
            Breaker::Open { until } if now < until => {
                return Admission::Refused(refused(what, "the circuit is open", until - now));
            }
            Breaker::Open { .. } => {
                state.breaker = Breaker::Probing;
                true
            }
            Breaker::Probing => return Admission::Wait,
            Breaker::Closed => {
                if state.in_flight >= state.window {
                    return Admission::Wait;
                }
                false
            }
        };
        state.in_flight = state.in_flight.saturating_add(1);
        state.budget.requests = state.budget.requests.saturating_add(1);
        Admission::Admitted(Pass {
            recovery: Arc::clone(self),
            probe,
            finished: false,
        })
    }

    /// Admits one request, or refuses it. [`Recovery::admission`] for
    /// the caller that waits for a probe.
    #[cfg(test)]
    pub(crate) fn enter(self: &Arc<Self>, what: &str) -> Result<Pass, AgentError> {
        match self.admission(what) {
            Admission::Admitted(pass) => Ok(pass),
            Admission::Wait => Err(refused(
                what,
                "a probe is already in flight",
                Duration::ZERO,
            )),
            Admission::Refused(error) => Err(error),
        }
    }

    /// Registers `notified` to receive the next wakeup.
    #[cfg(not(test))]
    fn enable_wait(&self, notified: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>) {
        let _ = notified.enable();
    }

    /// [`Recovery::enable_wait`], recording that it ran before
    /// admission for the regression test.
    #[cfg(test)]
    fn enable_wait(&self, notified: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>) {
        let _ = notified.enable();
        self.wait_registered.store(true, Ordering::SeqCst);
    }

    /// Admits one request, waiting for the probe or for a place in the
    /// slow-start window, and returns its pass. The wait is registered
    /// with [`Notify`] before admission is checked, so a request that
    /// ends between admission returning [`Admission::Wait`] and the
    /// await is not lost.
    pub(crate) async fn admit(self: &Arc<Self>, what: &str) -> Result<Pass, AgentError> {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            // Register before the check, so a request that ends between
            // admission returning Wait and the await below is not lost.
            self.enable_wait(notified.as_mut());
            match self.admission(what) {
                Admission::Admitted(pass) => return Ok(pass),
                Admission::Wait => {
                    #[cfg(test)]
                    if let Some(hook) = lock(&self.test_hook).take() {
                        hook();
                    }
                    notified.await;
                }
                Admission::Refused(error) => return Err(error),
            }
        }
    }

    /// A connection was opened after the one before it was lost. The
    /// provider may just have come back, so the next work starts at one
    /// in flight and ramps from there. A breaker already open or
    /// probing keeps its window of one.
    pub(crate) fn reconnected(&self) {
        let mut state = lock(&self.state);
        if state.breaker == Breaker::Closed {
            state.window = 1;
        }
    }

    /// Records the end of the request admitted as `probe`.
    fn finished(&self, probe: bool, outcome: Outcome) {
        let now = Instant::now();
        let mut state = lock(&self.state);
        state.in_flight = state.in_flight.saturating_sub(1);
        state.budget.roll(now);
        match outcome {
            Outcome::Answered => {
                if probe {
                    // Only the probe closes the breaker. A request that
                    // was already in flight when it opened may answer
                    // while it is open or probing; that says the
                    // provider is up, but the probe is the one request
                    // the breaker let through.
                    state.failures = 0;
                    state.breaker = Breaker::Closed;
                    state.window = 1;
                    tracing::info!(
                        name: "agent_provider_resumed",
                        window = 1,
                        "the provider answered the probe; requests resume at one in flight"
                    );
                } else if state.breaker == Breaker::Closed {
                    state.failures = 0;
                    state.window = state.window.saturating_mul(2).min(MAX_IN_FLIGHT);
                }
            }
            Outcome::Failed { retry_after } => {
                state.failures = state.failures.saturating_add(1);
                state.window = (state.window / 2).max(1);
                state.budget.failures = state.budget.failures.saturating_add(1);
                let opened = if probe {
                    Some(Opened::Probe)
                } else if state.breaker != Breaker::Closed {
                    // An old request failed while the breaker was open
                    // or its probe was out: the probe decides.
                    None
                } else if state.failures >= BREAKER_FAILURES {
                    Some(Opened::Failures)
                } else if state.budget.spent() {
                    Some(Opened::Budget)
                } else {
                    None
                };
                let Some(opened) = opened else {
                    self.changed.notify_waiters();
                    return;
                };
                let delay = PAUSED_BACKOFF.delay(state.failures, retry_after);
                state.breaker = Breaker::Open { until: now + delay };
                state.window = 1;
                tracing::warn!(
                    name: "agent_provider_paused",
                    reason = opened.as_str(),
                    retry_in_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                    failures = state.failures,
                    "the provider is failing; requests wait for the circuit to reopen"
                );
            }
        }
        self.changed.notify_waiters();
    }
}

impl Default for Recovery {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "fail-points")]
impl Recovery {
    /// Test only: the most requests in flight now (slow start).
    #[doc(hidden)]
    #[must_use]
    pub(crate) fn window(&self) -> usize {
        lock(&self.state).window
    }

    /// Test only: whether the breaker is open or probing.
    #[doc(hidden)]
    #[must_use]
    pub(crate) fn paused(&self) -> bool {
        !matches!(lock(&self.state).breaker, Breaker::Closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `now`, advanced by `duration`, as a paused runtime sees it.
    async fn advance(duration: Duration) {
        tokio::time::advance(duration).await;
    }

    fn failure() -> Outcome {
        Outcome::Failed { retry_after: None }
    }

    /// Decision mimid-1wgh.6.98.1: the budget is a share of requests with
    /// a floor, in fixed windows.
    #[tokio::test(start_paused = true)]
    async fn the_budget_arithmetic_has_a_floor_and_a_share() {
        let budget = |requests, failures| Budget {
            start: Instant::now(),
            requests,
            failures,
        };
        // The floor is 10 however quiet the provider is.
        assert!(!budget(0, 10).spent());
        assert!(budget(0, 11).spent());
        // Past the floor, 10% of the requests, rounded down.
        assert!(!budget(100, 10).spent(), "10 is 10% of 100");
        assert!(budget(100, 11).spent());
        assert!(!budget(109, 10).spent(), "10.9 rounds down to 10");
        assert!(budget(109, 11).spent());
    }

    /// Failures that never come three in a row still open the breaker
    /// once they pass the budget, and not before.
    #[tokio::test(start_paused = true)]
    async fn failures_spread_out_open_the_breaker_through_the_budget() {
        let recovery = Arc::new(Recovery::new());
        // Ten failures, each followed by a success: the budget's floor
        // allows ten, and no three failures come in a row.
        for _ in 0..10 {
            recovery.enter("test").unwrap().finish(failure());
            recovery.enter("test").unwrap().finish(Outcome::Answered);
        }
        assert!(matches!(recovery.state().breaker, Breaker::Closed));
        recovery.enter("test").unwrap().finish(failure());
        let state = recovery.state();
        assert!(matches!(state.breaker, Breaker::Open { .. }));
        assert_eq!(state.failures, 1, "the successes broke the runs");
        assert_eq!((state.budget.requests, state.budget.failures), (21, 11));
        assert_eq!(state.window, 1);
    }

    /// The window's counters start over after the budget window.
    #[tokio::test(start_paused = true)]
    async fn the_budget_window_rolls() {
        let recovery = Arc::new(Recovery::new());
        for _ in 0..10 {
            recovery.enter("test").unwrap().finish(failure());
            recovery.enter("test").unwrap().finish(Outcome::Answered);
        }
        recovery.enter("test").unwrap().finish(failure());
        assert!(matches!(recovery.state().breaker, Breaker::Open { .. }));
        assert_eq!(recovery.state().budget.requests, 21);
        advance(RETRY_BUDGET_WINDOW + Duration::from_secs(1)).await;
        let probe = recovery.enter("test").unwrap();
        probe.finish(Outcome::Answered);
        let state = recovery.state();
        // The probe after the open breaker is the next request, and the
        // window it starts is counted in a fresh budget window.
        assert_eq!((state.budget.requests, state.budget.failures), (1, 0));
    }

    /// Three failures in a row open the breaker; while it is open
    /// nothing is admitted; after the backoff exactly one request is
    /// admitted, the probe, and every other one is refused.
    #[tokio::test(start_paused = true)]
    async fn the_breaker_opens_and_lets_one_probe_through() {
        let recovery = Arc::new(Recovery::new());
        for _ in 0..BREAKER_FAILURES {
            recovery.enter("test").unwrap().finish(failure());
        }
        let state = recovery.state();
        assert!(matches!(state.breaker, Breaker::Open { .. }));
        assert_eq!(state.window, 1);
        assert!(recovery.enter("test").is_err(), "open: refused");
        assert_eq!(recovery.state().budget.requests, 3, "not sent");

        advance(Duration::from_secs(31)).await;
        let probe = recovery.enter("probe").unwrap();
        assert!(probe.probe);
        assert!(recovery.enter("other").is_err(), "one probe at a time");
        probe.finish(Outcome::Answered);
        let state = recovery.state();
        assert!(matches!(state.breaker, Breaker::Closed));
        assert_eq!(state.window, 1, "slow start begins at one");
        assert_eq!(state.failures, 0);
    }

    /// A failed probe opens the breaker again, and a definite refusal
    /// counts as the provider answering.
    #[tokio::test(start_paused = true)]
    async fn a_failed_probe_reopens_and_a_refusal_is_an_answer() {
        let recovery = Arc::new(Recovery::new());
        for _ in 0..BREAKER_FAILURES {
            recovery.enter("test").unwrap().finish(failure());
        }
        advance(Duration::from_secs(31)).await;
        recovery.enter("probe").unwrap().finish(failure());
        assert!(matches!(recovery.state().breaker, Breaker::Open { .. }));
        assert_eq!(recovery.state().window, 1);

        advance(Duration::from_secs(31)).await;
        let error = AgentError::Method {
            method: "Room/send".to_owned(),
            kind: mimid_live::code::INVALID_ARGUMENTS.to_owned(),
            description: String::new(),
            retry_after: None,
        };
        let probe = recovery.enter("probe").unwrap();
        probe.finish(Outcome::of_error(&error));
        let state = recovery.state();
        assert!(matches!(state.breaker, Breaker::Closed));
        assert_eq!(state.failures, 0);
    }

    /// Slow start: a failure halves the window, a success doubles it,
    /// and a reconnect starts again at one.
    #[tokio::test(start_paused = true)]
    async fn slow_start_ramps_in_flight_work() {
        let recovery = Arc::new(Recovery::new());
        assert_eq!(recovery.state().window, MAX_IN_FLIGHT);
        recovery.reconnected();
        assert_eq!(recovery.state().window, 1);
        let mut expected = 1;
        for _ in 0..6 {
            recovery.enter("test").unwrap().finish(Outcome::Answered);
            expected = (expected * 2).min(MAX_IN_FLIGHT);
            assert_eq!(recovery.state().window, expected);
        }
        recovery.enter("test").unwrap().finish(failure());
        assert_eq!(recovery.state().window, MAX_IN_FLIGHT / 2);
        recovery.reconnected();
        assert_eq!(recovery.state().window, 1);
    }

    /// A completion between admission returning Wait and the wait being
    /// polled is not lost: the wait is registered first (bead
    /// mimid-1wgh.6.98). The hook runs in exactly that window, so this
    /// fails if `admit` checks admission before enabling its `Notified`.
    #[tokio::test(start_paused = true)]
    async fn a_completion_between_admission_and_the_wait_is_not_lost() {
        let recovery = Arc::new(Recovery::new());
        recovery.reconnected();
        let first = recovery.enter("first").unwrap();
        let in_hook = Arc::clone(&recovery);
        *lock(&recovery.test_hook) = Some(Box::new(move || {
            assert!(
                in_hook.wait_registered.load(Ordering::SeqCst),
                "the wait was not registered before admission returned Wait"
            );
            first.finish(Outcome::Answered);
        }));
        let second = tokio::time::timeout(Duration::from_secs(1), recovery.admit("second"))
            .await
            .expect("the completion between admission and the wait was lost")
            .unwrap();
        second.finish(Outcome::Answered);
    }

    /// A request over the window is refused without being sent, and
    /// gives its place back when it ends.
    #[tokio::test(start_paused = true)]
    async fn the_window_bounds_in_flight_requests() {
        let recovery = Arc::new(Recovery::new());
        recovery.reconnected();
        let first = recovery.enter("first").unwrap();
        assert_eq!(recovery.state().in_flight, 1);
        assert!(recovery.enter("second").is_err(), "window of one");
        assert_eq!(recovery.state().budget.requests, 1, "not sent");
        first.finish(Outcome::Answered);
        assert_eq!(recovery.state().in_flight, 0);
        assert!(recovery.enter("next").is_ok(), "window of two");
    }

    /// A request cancelled by its caller counts as a failure.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_request_is_a_failure() {
        let recovery = Arc::new(Recovery::new());
        let pass = recovery.enter("test").unwrap();
        drop(pass);
        assert_eq!(recovery.state().failures, 1);
        assert_eq!(recovery.state().in_flight, 0);
    }

    /// A token that names another user, or a provider without the stream,
    /// is the provider's answer, not a failure: the breaker must not
    /// hide it from the caller that acts on it.
    #[test]
    fn a_permanent_stream_error_is_an_answer() {
        let wrong_user = AgentError::WrongUser {
            configured: "mimi://a.example/u/alice".to_owned(),
            provider: "mimi://a.example/u/bob".to_owned(),
        };
        assert_eq!(Outcome::of_error(&wrong_user), Outcome::Answered);
        let off = AgentError::StreamOff {
            url: "wss://a.example/mimid/live".to_owned(),
        };
        assert_eq!(Outcome::of_error(&off), Outcome::Answered);
    }

    impl Recovery {
        /// A copy of the state, for the assertions above.
        fn state(&self) -> State {
            let state = lock(&self.state);
            State {
                failures: state.failures,
                breaker: state.breaker,
                window: state.window,
                in_flight: state.in_flight,
                budget: state.budget,
            }
        }
    }
}
