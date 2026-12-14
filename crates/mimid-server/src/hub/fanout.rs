//! Fanout delivery (protocol-07 §5.5): sends the outbox's `/notify` bodies
//! to each destination provider, in order.
//!
//! Each (room, domain) pair is a FIFO queue. Only its head row is ever
//! attempted, alone or as the first of a batch (see Batches below). It
//! is retried until accepted, unless the peer refuses it for good: a
//! `4xx` other than `408` and `429` drops the row, so one
//! message a peer will not take does not hold up every later Commit and
//! Welcome of the room (decision mimid-1wgh.6.19, amended 2026-11-15 after
//! Haven said it would refuse messages it cannot deliver). Network
//! failures, `5xx`, `408` and `429` are retried. The delay before the
//! next attempt is a capped exponential backoff with equal jitter, drawn
//! from `[ceiling / 2, ceiling]` so that destinations that failed
//! together do not retry together (bead mimid-1wgh.6.90), and lengthened
//! to honour a `Retry-After` header (§5.5 SHOULD). Rows for the hub's own domain go to a
//! [`LocalDelivery`] hook instead of over HTTP (decision mimid-1wgh.6.17).
//! A row whose domain is neither the hub's own nor a configured peer is
//! parked: left in the outbox untried, and logged once per process.
//!
//! # Workers
//!
//! [`Fanout::spawn`] runs one worker per destination domain, the hub's own
//! included, so a slow or dead peer delays only its own queues (decision
//! mimid-1wgh.359; INVENTED, NOT FROM SPEC: the draft fixes only the order
//! within a queue). A dispatcher task looks at which domains have rows
//! each time it is woken ([`FanoutHandle::wake`]): it starts a worker for
//! a domain that has none, wakes the one it has, and parks the rows of a
//! domain that is not a peer. Each worker attempts only its own domain's
//! queue heads, a peer's one request at a time, so each (room, domain)
//! queue keeps its order. The hub's own domain, delivered in process, has
//! every due head attempted at once, one per room, so that their writes
//! share the store's grouped transactions (bead mimid-1wgh.6.85). A
//! worker's backoff and `Retry-After` delays are those of its own
//! rows, and hold nothing else up. A worker that has run out of rows
//! stays, waiting to be woken, rather than exit: one idle task per
//! destination, where exiting would race a row enqueued as it left. Only
//! the hub's own domain and the configured peers get a worker, so there
//! are at most one more than there are peers. All workers write through
//! the one [`Store`], whose single writer orders their writes.
//!
//! The outbox lives in SQLite, so delivery resumes after a restart.
//!
//! # Batches
//!
//! protocol-07 §5.5 lets the hub "include multiple concatenated
//! FanoutMessage objects relevant to the same room" in one `/notify`, and
//! answers the request with one status. A destination that takes them
//! gets a queue's rows from its head, in queue order, as one request:
//! at most [`BatchLimits::max_messages`] rows and
//! [`BatchLimits::max_bytes`] octets of body (a head larger than that
//! goes alone), and only rows whose fanout sequences are consecutive, so
//! that the request's `mimi-fanout-sequence` can name them as `first;last=N`
//! and a hole still shows the follower a gap ([`Sequences`]). A `201`
//! deletes every row of the batch. A refusal for good says nothing about
//! which message was refused, so the batch's rows are sent again at once,
//! one per request, and the drop-on-`4xx` rule applies to each. Any other
//! failure backs off as for one row, and the batch is pinned: the next
//! attempt sends the same rows, so the retry is the same request, byte
//! for byte, as §5.5's deduplication expects, unless the peer's window
//! has shrunk below it or its breaker opened (see Recovery; decision
//! mimid-1wgh.363; INVENTED, NOT FROM SPEC).
//!
//! Which destinations take batches is configured ([`Batching`]): the
//! hub's own domain, delivered in process, always does; a peer only when
//! named, because a peer that reads only the first FanoutMessage of a
//! body and answers `201` would lose the rest without a sign (Haven's
//! `mimihubd` does). Every other peer gets one row per request, exactly
//! as before. The limits are looked up per destination at each attempt
//! ([`Fanout::with_batching`]), cut to the peer's window (see Recovery).
//!
//! # Recovery
//!
//! A peer that fails is held back from, so that it is not sent a request
//! per room each round while it is down, nor its whole backlog at full
//! speed the moment it comes back (bead mimid-1wgh.6.91; decision
//! mimid-1wgh.366; INVENTED, NOT FROM SPEC: §5.5 says only that the hub
//! SHOULD retry). Each peer has, in memory ([`RetryPolicy`],
//! `[fanout_retry]`):
//!
//! - A circuit breaker. It opens when [`RetryPolicy::breaker_failures`]
//!   requests in a row have failed for now (network, `5xx`, `408`,
//!   `429`), or when a failure takes the peer past its retry budget.
//!   While it is open nothing is sent to the peer, from any room, for
//!   the backoff of its failures in a row (the delay a row with that
//!   many attempts would wait, `Retry-After` included), its ceiling
//!   capped at [`PAUSED_PROBE_MAX_BACKOFF_MS`], not
//!   [`MAX_BACKOFF_MS`]. The first attempt after that is a probe: one
//!   row, the head of whichever queue is due first, alone in one
//!   request, never a batch. If the peer answers (a `201`, or a refusal
//!   for good) the breaker closes and the peer's other queues go on; if
//!   the probe fails, the breaker opens again for the next, longer
//!   backoff, up to the same cap. Each row keeps its own backoff too, so
//!   a row is sent at the later of the two; a row whose failure opened
//!   the breaker draws its own under the same cap, so a peer down for
//!   long is probed every 15 to 30 seconds (decision mimid-1wgh.372).
//!   A failure that leaves the breaker closed keeps the full backoff.
//! - A reachability check, while the breaker is open (decision
//!   mimid-1wgh.372; INVENTED, NOT FROM SPEC). Every
//!   [`REACHABILITY_CHECK_INTERVAL_MS`] from its opening, the peer's
//!   worker asks whether it answers: one `GET` of its directory, unsigned
//!   and uncached ([`PeerClient::reachable`]), within
//!   [`crate::peer::REACHABILITY_TIMEOUT`]. A check that finds it
//!   reachable, after an earlier one found it not, makes the probe due
//!   at once: the breaker becomes probing, and the head that would have
//!   been due first is due now. A peer every check finds reachable
//!   answers but fails, and its probe waits for its backoff, so a check
//!   brings forward one probe per recovery it sees, not one per check.
//!   The check is awaited in the peer's worker, which sends nothing while
//!   the peer is paused, so at most one is in flight per peer. There is
//!   none while the breaker is closed or probing, none for a peer
//!   without rows, and none in a pause whose failure carried a
//!   `Retry-After`, which a check would otherwise cut short. Each check
//!   is logged at DEBUG (`fanout_reachability_checked`), and one that
//!   brings the probe forward at INFO (`fanout_destination_reachable`).
//! - A window: the most rows one request to a peer named in
//!   [`Batching::peers`] may carry, within [`BatchLimits::max_messages`].
//!   It starts at the limit, halves (to at least one) on each failure,
//!   `429` included, drops to one when the breaker opens, and doubles
//!   on each `201` up to the limit: after an outage a peer gets 1, 2, 4,
//!   ... rows a request, not its backlog at once. A batch pinned for
//!   its retry is cut to the window, so a retry of a batch larger than
//!   half the window carries only its first rows. A peer that
//!   takes one row a request is paced by its breaker only.
//! - A retry budget: within each window of
//!   [`RetryPolicy::budget_window_ms`], the requests sent to the peer
//!   (first attempts, retries and probes alike; a batch is one) and the
//!   ones that failed for now, each of which is a retry to come, are
//!   counted. A failure that takes the failures past
//!   [`RetryPolicy::budget_percent`] of the requests, or past
//!   [`RetryPolicy::budget_min_retries`] if that is more, opens the
//!   breaker, so a peer failing part of its requests is not sent a
//!   retry for each on top of its traffic. Rows held during an outage
//!   and delivered after it are not failures, so they spend none of it.
//!
//! The hub's own domain, delivered in process, has none of these: a
//! failure there is the database's, and the outbox's backoff serves.
//!
//! # Near full
//!
//! Each time the dispatcher looks, it also reads each destination's
//! depth ([`Store::outbox_depths`]) and warns of one that has become
//! near full, at `[fanout_outbox] warn_percent` of its cap
//! ([`crate::store::OutboxLimits::near_full`]): WARN
//! `fanout_outbox_near_full`, once per crossing, so an operator can act
//! before anything is shed (bead mimid-1wgh.6.93). A destination warned
//! of is not warned of again until it has fallen
//! [`crate::store::OUTBOX_WARN_HYSTERESIS_PERCENT`] points below the
//! threshold, so a queue that hovers there does not flap. INVENTED, NOT
//! FROM SPEC.
//!
//! # Limitations
//!
//! - The breakers, windows and budgets are kept in memory: after a
//!   restart each peer starts closed, at its full batch limit, with a
//!   fresh budget, so a peer that came back while the hub was down is
//!   sent full batches at once, and one still down is sent up to
//!   `breaker_failures` requests before its breaker opens again.
//! - The budget's window is fixed, not sliding: failures just before a
//!   window ends and just after it starts are counted apart, so up to
//!   twice the budget can fail within one window's length.
//! - A peer down for long costs a directory `GET` every ten seconds and
//!   a probe every 15 to 30 seconds while it is down. A peer that comes
//!   back within one check interval of its breaker opening, before any
//!   check found it down, waits for its probe's backoff, at most
//!   [`PAUSED_PROBE_MAX_BACKOFF_MS`]. A check proves only that the
//!   peer's server answers its directory, not that its `/notify` works;
//!   a peer behind a proxy that serves the directory itself is never
//!   seen down by a check, and is paced by its probes alone.
//! - A check whose peer drops packets holds the peer's worker for up to
//!   [`crate::peer::REACHABILITY_TIMEOUT`]; rows enqueued for it
//!   meanwhile wait, though a paused peer is sent nothing anyway.
//! - A probe is the head of whichever of the peer's queues is due first;
//!   a room whose head the peer keeps failing on can be that probe each
//!   time it is due, and pause the peer's other rooms for a backoff each
//!   time.
//! - A pinned batch cut to the window is a different body from the
//!   request that failed, with the same first rows, so a follower that
//!   deduplicates by the whole body only would process them twice. A
//!   batching peer must deduplicate per FanoutMessage, as for the pin
//!   after a restart.
//! - Delivery is at least once. A crash or store failure between a
//!   follower's `201` and the row's removal sends the row again, so
//!   followers must deduplicate, as §5.5 requires of them.
//! - One request at a time to each destination, and a batch holds one
//!   room's rows only; the ceiling is throughput to a busy peer across
//!   many rooms, where each room's request waits for the one before it.
//!   A peer not named in [`Batching::peers`] gets one row per request,
//!   so for it the ceiling is one round trip per message.
//! - A batch's pin is kept in memory: after a restart the first attempt
//!   may send a longer batch than the one that failed, a different body
//!   with the same first rows, which a follower that deduplicates by the
//!   whole body only (§5.5's byte-exact rule) would process twice. mimid
//!   deduplicates per FanoutMessage. A batching peer must too.
//! - Only the first refusal of a batch by each peer is logged
//!   (`fanout_batch_refused`), once per process; the rows sent singly
//!   after it are logged as any row is.
//! - The backoff's randomness is the MLS provider's, drawn through
//!   [`crate::admission::retry_after`]; if it fails, the delay is half
//!   the ceiling, the same for every destination that failed together.
//! - A destination's rooms share its worker, so one room's head waiting
//!   on a slow answer delays that destination's other rooms, though not
//!   other destinations.
//! - Rows are kept until delivered, refused, or a message retention old,
//!   when the message sweep drops them ([`crate::retention`]; decision
//!   mimid-1wgh.6.19 as amended 2026-12-12), and each destination other
//!   than the hub's own holds at most its share of the free disk space,
//!   under any `[fanout_outbox]` ceilings
//!   ([`crate::store::OutboxLimits`]). Past that, fanout for it is shed:
//!   accepted, kept for catch-up, not queued, logged as
//!   `fanout_outbox_full` (decision mimid-1wgh.360). A peer without
//!   mimid's `catchUp` loses what was shed for it, and so does a
//!   provider shed a Welcome for a room it does not follow yet, which
//!   has no gap to notice. The queues together stop at about half of
//!   the free space, and `mimid admin views outbox` shows where each
//!   stands. With unlimited retention a row is never dropped for age.
//! - Which destinations were warned of as near full is kept in memory: a
//!   restart warns again of each that is still near full. The
//!   dispatcher sees depths only when it looks, which is after an
//!   enqueue, so a queue that falls below the re-arming level and climbs
//!   back between two looks is one crossing, not two. The warnings share
//!   one rate-limit window ([`Refusal::FanoutOutboxNearFull`]), so of
//!   several destinations crossing within a minute only the first is
//!   logged; every crossing is counted in `mimid.refusals`, and
//!   `mimid admin views outbox` shows each destination's `nearFull`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use mimid_telemetry::refusals::Refusal;
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};

use super::Clock;
use crate::config::Domain;
use crate::fanout_sequence::Sequences;
use crate::peer::{PeerClient, PeerError, RejectionFields, RetryAfter};
use crate::store::{OutboxDepth, OutboxLimits, OutboxRow, Store, StoreError};

/// The ceiling of the delay after a first failed attempt, in
/// milliseconds; each further failure doubles it, and the delay is drawn
/// from the ceiling's upper half. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.6.19; jitter, bead mimid-1wgh.6.90).
pub const BASE_BACKOFF_MS: u64 = 1_000;

/// The highest backoff ceiling, and so the longest backoff delay, in
/// milliseconds; only a `Retry-After` waits longer. INVENTED, NOT FROM
/// SPEC (decision mimid-1wgh.6.19).
pub const MAX_BACKOFF_MS: u64 = 5 * 60 * 1_000;

/// The highest backoff ceiling of a failure that pauses a destination
/// (opens its breaker, the probe's own failure included), in
/// milliseconds: both the pause and the failed row's next attempt are
/// drawn under it instead of [`MAX_BACKOFF_MS`], so a peer down for long
/// is probed every 15 to 30 seconds, not every few minutes. Only a
/// `Retry-After` waits longer. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.372).
pub const PAUSED_PROBE_MAX_BACKOFF_MS: u64 = 30 * 1_000;

/// How often a paused destination is checked for being reachable
/// between probes, in milliseconds (see the module's Recovery section).
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.372): a third of
/// [`PAUSED_PROBE_MAX_BACKOFF_MS`], so a peer that comes back is found
/// within ten seconds, for one directory `GET` each time.
pub const REACHABILITY_CHECK_INTERVAL_MS: u64 = 10 * 1_000;

/// The longest `Retry-After` delay honoured, in milliseconds; longer
/// guidance is cut to this. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.6.49).
pub const MAX_RETRY_AFTER_MS: u64 = 24 * 60 * 60 * 1_000;

/// How long the worker waits after a store failure before trying again,
/// in milliseconds. INVENTED, NOT FROM SPEC.
pub const STORE_RETRY_MS: u64 = 5_000;

/// The most FanoutMessages one batched `/notify` carries by default
/// (decision mimid-1wgh.363). INVENTED, NOT FROM SPEC: enough that a
/// backlog of thousands goes in tens of requests.
pub const DEFAULT_BATCH_MAX_MESSAGES: usize = 64;

/// The most body octets of one batched `/notify` by default: 1 MiB, a
/// quarter of what a mimid peer takes ([`crate::http::MAX_BODY_LEN`])
/// (decision mimid-1wgh.363). INVENTED, NOT FROM SPEC.
pub const DEFAULT_BATCH_MAX_BYTES: u64 = 1 << 20;

/// How many requests to one destination in a row may fail for now
/// before its breaker opens (see the module's Recovery section).
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.366): enough that one
/// lost connection or one `503` during a peer's restart does not pause
/// it, few enough that a dead peer with many rooms is not sent one
/// request per room each round.
pub const DEFAULT_BREAKER_FAILURES: u32 = 3;

/// The share of a destination's requests in a budget window, in
/// percent, that may fail for now and be retried before a further
/// failure opens its breaker (see the module's Recovery section).
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.366): about 10%, as
/// bead mimid-1wgh.6.91 asks.
pub const DEFAULT_RETRY_BUDGET_PERCENT: u32 = 10;

/// The failures a destination may have in a budget window whatever its
/// traffic, so a quiet destination can still retry. INVENTED, NOT FROM
/// SPEC (decision mimid-1wgh.366).
pub const DEFAULT_RETRY_BUDGET_MIN_RETRIES: u32 = 10;

/// The length of a retry budget window, in milliseconds. INVENTED, NOT
/// FROM SPEC (decision mimid-1wgh.366).
pub const DEFAULT_RETRY_BUDGET_WINDOW_MS: u64 = 60_000;

/// How fanout holds back from a destination that fails (see the
/// module's Recovery section; the `[fanout_retry]` table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Failures in a row that open a destination's breaker, at least 1.
    pub breaker_failures: u32,
    /// The share of a window's requests, in percent, that may fail
    /// before a further failure opens the breaker.
    pub budget_percent: u32,
    /// The failures allowed in a window whatever the share.
    pub budget_min_retries: u32,
    /// The budget window, in milliseconds, at least 1.
    pub budget_window_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            breaker_failures: DEFAULT_BREAKER_FAILURES,
            budget_percent: DEFAULT_RETRY_BUDGET_PERCENT,
            budget_min_retries: DEFAULT_RETRY_BUDGET_MIN_RETRIES,
            budget_window_ms: DEFAULT_RETRY_BUDGET_WINDOW_MS,
        }
    }
}

/// How much one `/notify` to a destination carries (see the module's
/// Batches section).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchLimits {
    /// The most FanoutMessages, at least 1; 1 is no batching.
    pub max_messages: usize,
    /// The most body octets, which a single row may exceed.
    pub max_bytes: u64,
}

impl BatchLimits {
    /// One FanoutMessage per request: no batching.
    pub const ONE: Self = Self {
        max_messages: 1,
        max_bytes: 0,
    };
}

impl Default for BatchLimits {
    fn default() -> Self {
        Self {
            max_messages: DEFAULT_BATCH_MAX_MESSAGES,
            max_bytes: DEFAULT_BATCH_MAX_BYTES,
        }
    }
}

/// Which destinations take batches, and how large (decision
/// mimid-1wgh.363; the `[fanout_batch]` table).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Batching {
    /// The limits for the hub's own domain and for each peer in
    /// [`Batching::peers`].
    pub limits: BatchLimits,
    /// The peers whose `/notify` takes several FanoutMessages. Every
    /// other peer gets one per request.
    pub peers: BTreeSet<Domain>,
}

/// Delivers fanout to the hub's own provider: the follower side of the same
/// server (decision mimid-1wgh.6.17).
pub trait LocalDelivery: Send + Sync + 'static {
    /// Why a delivery failed. A failed delivery is retried.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Accepts `body`, the concatenated FanoutMessages of a `/notify`
    /// request (protocol-07 §5.5), for the room `room_id`, at the room's
    /// fanout `sequences` (docs/design/mimi-catchup.md §4): one per
    /// FanoutMessage, first to last, or [`Sequences::NONE`] when the
    /// fanout has none. Returning `Ok` has the meaning of a `201`
    /// response, for every FanoutMessage of the body. The same
    /// FanoutMessage may be delivered more than once, alone or in
    /// another body.
    fn deliver(
        &self,
        room_id: &str,
        body: &[u8],
        sequences: Sequences,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// The fanout delivery state: the outbox and where its rows go.
pub struct Fanout<L> {
    shared: Arc<Shared<L>>,
    /// Parked (room, domain) queues already logged.
    parked: BTreeSet<(String, Domain)>,
    /// Destinations already warned of as near full.
    near_full: NearFullWatch,
}

/// The kind of the first FanoutMessage of a row's body, as far as
/// `commit_refused_before_welcome` needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstEvent {
    Commit,
    Welcome,
    Other,
}

/// The kind of the first FanoutMessage of `body`, or `None` if it does
/// not decode.
fn first_event(body: &[u8]) -> Option<FirstEvent> {
    use mimi_mls::tls_codec::Deserialize;
    use mimi_protocol::{FanoutEvent, FanoutMessage};
    let message = FanoutMessage::tls_deserialize(&mut &body[..]).ok()?;
    Some(match message.event {
        FanoutEvent::Commit { .. } => FirstEvent::Commit,
        FanoutEvent::Welcome { .. } => FirstEvent::Welcome,
        _ => FirstEvent::Other,
    })
}

/// What every destination's worker shares.
struct Shared<L> {
    store: Store,
    own_domain: Domain,
    peers: PeerClient,
    local: L,
    clock: Arc<dyn Clock>,
    batching: Batching,
    /// The batch each (room, domain) queue last failed to deliver, sent
    /// again as it was (see the module's Batches section).
    pins: Mutex<BTreeMap<(String, Domain), Pin>>,
    /// Peers already logged as refusing a batch.
    batch_refused: Mutex<BTreeSet<Domain>>,
    retry: RetryPolicy,
    /// Each peer's breaker, slow start and retry budget (see the
    /// module's Recovery section). The hub's own domain has none.
    health: Mutex<BTreeMap<Domain, Health>>,
    /// Where what peers do is recorded ([`Fanout::with_posture`]).
    posture: Option<Arc<crate::peer_posture::PeerPosture>>,
    /// The (room, domain) queues whose Commit the peer refused `404` for
    /// good, until a Welcome to the same queue is delivered
    /// (`commit_refused_before_welcome`). At most one entry per queue.
    commit_refused: Mutex<BTreeSet<(String, Domain)>>,
}

/// A peer's breaker, batch window and retry budget, in memory.
#[derive(Debug, Clone)]
struct Health {
    /// Requests failed for now in a row, since the peer last answered.
    failures: u32,
    breaker: Breaker,
    /// The most rows a request may carry (slow start); `usize::MAX` for
    /// the configured limit.
    window: usize,
    budget: Budget,
    /// While the breaker is open, when the peer is next checked for
    /// being reachable (decision mimid-1wgh.372).
    next_check: u64,
    /// Whether a reachability check is in flight.
    checking: bool,
    /// Whether a check found the peer unreachable since it last answered
    /// or a check last brought its probe forward, so that a check
    /// finding it reachable is news: one early probe per recovery seen,
    /// not one per check of a peer that answers but fails.
    seen_down: bool,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            failures: 0,
            breaker: Breaker::Closed,
            window: usize::MAX,
            budget: Budget::default(),
            next_check: 0,
            checking: false,
            seen_down: false,
        }
    }
}

impl Health {
    /// The breaker opened at `now`: if `checked`, the first reachability
    /// check is one interval later, else there is none in this pause.
    fn schedule_checks(&mut self, now: u64, checked: bool) {
        self.next_check = if checked {
            now.saturating_add(REACHABILITY_CHECK_INTERVAL_MS)
        } else {
            u64::MAX
        };
    }

    /// Whether the breaker is open at `now`, its time not yet up.
    fn paused(&self, now: u64) -> bool {
        matches!(self.breaker, Breaker::Open { until } if now < until)
    }

    /// Starts a reachability check at `now` if one is due: the breaker
    /// is open, its check time has come and none is in flight. Returns
    /// whether it did.
    fn begin_check(&mut self, now: u64) -> bool {
        if !self.paused(now) || self.checking || now < self.next_check {
            return false;
        }
        self.checking = true;
        true
    }

    /// Ends the check in flight, which found the peer `reachable` at
    /// `now`, and returns whether the probe is to be sent now: the
    /// breaker is still open, the peer is reachable, and an earlier check
    /// found it unreachable ([`Health::seen_down`]). The breaker is then
    /// [`Breaker::Probing`]; otherwise the next check is an interval on.
    fn end_check(&mut self, now: u64, reachable: bool) -> bool {
        self.checking = false;
        if !self.paused(now) {
            return false;
        }
        if reachable && self.seen_down {
            self.breaker = Breaker::Probing;
            self.seen_down = false;
            return true;
        }
        self.seen_down |= !reachable;
        self.next_check = now.saturating_add(REACHABILITY_CHECK_INTERVAL_MS);
        false
    }

    /// When the next reachability check falls due, if the breaker is open
    /// at `now` and it falls due before the breaker's time is up.
    fn check_due_at(&self, now: u64) -> Option<u64> {
        match self.breaker {
            Breaker::Open { until } if now < until && !self.checking => {
                Some(self.next_check.max(now)).filter(|at| *at < until)
            }
            _ => None,
        }
    }
}

/// A destination's circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Breaker {
    /// Requests go as the queues and their backoffs allow.
    Closed,
    /// Nothing is sent before `until`; the first attempt after it is
    /// the probe.
    Open { until: u64 },
    /// The probe is due or in flight: one row, one request.
    Probing,
}

/// A destination's requests and failures in the current budget window.
#[derive(Debug, Clone, Copy, Default)]
struct Budget {
    start: u64,
    requests: u64,
    failures: u64,
}

impl Budget {
    /// Starts a new window if `now` is past the current one (or before
    /// it: the clock went back).
    fn roll(&mut self, now: u64, window_ms: u64) {
        if now < self.start || now >= self.start.saturating_add(window_ms) {
            *self = Self {
                start: now,
                requests: 0,
                failures: 0,
            };
        }
    }

    /// Whether the window's failures are past what `policy` allows for
    /// its requests.
    fn spent(&self, policy: RetryPolicy) -> bool {
        let share = self
            .requests
            .saturating_mul(u64::from(policy.budget_percent))
            / 100;
        self.failures > share.max(u64::from(policy.budget_min_retries))
    }
}

/// Why a destination's breaker opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opened {
    /// `breaker_failures` requests in a row failed.
    Failures,
    /// The window's failures went past the retry budget.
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

/// A batch that failed and is to be sent again as it was: its head row
/// and how many rows it had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pin {
    head: u64,
    rows: usize,
}

/// What became of an attempt's rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Accepted, and removed.
    Delivered,
    /// One row refused for good, and dropped.
    Dropped,
    /// A batch refused for good: its rows are to be sent one by one.
    Split,
    /// Not delivered; the head's next attempt is recorded.
    Retry,
}

impl<L> std::fmt::Debug for Fanout<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fanout")
            .field("own_domain", &self.shared.own_domain)
            .field("peers", &self.shared.peers)
            .finish_non_exhaustive()
    }
}

impl<L: LocalDelivery> Fanout<L> {
    /// Fanout delivering `store`'s outbox: rows for `own_domain` to
    /// `local`, and the rest through `peers`.
    pub fn new(
        store: Store,
        own_domain: Domain,
        peers: PeerClient,
        local: L,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                store,
                own_domain,
                peers,
                local,
                clock,
                batching: Batching::default(),
                pins: Mutex::default(),
                batch_refused: Mutex::default(),
                retry: RetryPolicy::default(),
                health: Mutex::default(),
                posture: None,
                commit_refused: Mutex::default(),
            }),
            parked: BTreeSet::new(),
            near_full: NearFullWatch::default(),
        }
    }

    /// Sends batches as `batching` says (see the module's Batches
    /// section); without it, only the hub's own domain gets them, with
    /// [`BatchLimits::default`].
    ///
    /// # Panics
    ///
    /// If called after [`Fanout::spawn`] or with a clone of the state
    /// shared, which cannot happen: `spawn` consumes the value.
    #[must_use]
    pub fn with_batching(mut self, batching: Batching) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("the shared state is not yet shared before spawn")
            .batching = batching;
        self
    }

    /// Holds back from failing peers as `retry` says (see the module's
    /// Recovery section); without it, [`RetryPolicy::default`].
    ///
    /// # Panics
    ///
    /// As [`Fanout::with_batching`], which cannot happen.
    #[must_use]
    pub fn with_retry_policy(mut self, retry: RetryPolicy) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("the shared state is not yet shared before spawn")
            .retry = retry;
        self
    }

    /// Records in `posture` a peer that refuses a room's Commit with
    /// `404` and then takes its Welcome (docs/design/peer-posture.md §6,
    /// `commit_refused_before_welcome`; decision mimid-1wgh.371).
    ///
    /// # Panics
    ///
    /// As [`Fanout::with_batching`].
    #[must_use]
    pub fn with_posture(mut self, posture: Arc<crate::peer_posture::PeerPosture>) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("the shared state is not yet shared before spawn")
            .posture = Some(posture);
        self
    }

    /// Attempts every queue head that is due, of every destination in
    /// turn, in this task, repeating until no head is due, and returns the
    /// earliest time a waiting head becomes due, or `None` if no
    /// deliverable row is left. Parked rows are not attempted and do not
    /// count.
    ///
    /// For a caller stepping delivery by hand; [`Fanout::spawn`] instead
    /// serves each destination from a worker of its own.
    ///
    /// # Errors
    ///
    /// Returns [`FanoutError::Store`] if the store fails. Rows are left as
    /// they were, apart from attempts already recorded.
    pub async fn deliver_due(&mut self) -> Result<Option<u64>, FanoutError> {
        loop {
            let mut checks: BTreeSet<Domain> = BTreeSet::new();
            for domain in self.shared.store.outbox_domains().await? {
                if self.shared.serves(&domain) {
                    self.shared.check_reachability(&domain).await?;
                    checks.insert(domain);
                }
            }
            let now = self.shared.clock.now_ms();
            let mut attempted = false;
            let mut next_due: Option<u64> = checks
                .iter()
                .filter_map(|domain| self.shared.check_due_at(domain))
                .min();
            for row in self.shared.store.outbox_heads().await? {
                if !self.shared.serves(&row.domain) {
                    self.park(&row);
                } else if row.next_attempt_at > now {
                    next_due = Some(
                        next_due.map_or(row.next_attempt_at, |next| next.min(row.next_attempt_at)),
                    );
                } else if let Some(until) = self.shared.held_until(&row.domain) {
                    next_due = Some(next_due.map_or(until, |next| next.min(until)));
                } else {
                    attempted = true;
                    self.shared.attempt(row).await?;
                }
            }
            if !attempted {
                return Ok(next_due);
            }
        }
    }

    /// Runs delivery as tokio tasks, one per destination domain, until the
    /// handle stops them (see the module's Workers section).
    pub fn spawn(self) -> FanoutHandle {
        let wake = Arc::new(Notify::new());
        let passed = Arc::new(Notify::new());
        let stop = Arc::new(Notify::new());
        let task =
            tokio::spawn(self.dispatch(Arc::clone(&wake), Arc::clone(&passed), Arc::clone(&stop)));
        FanoutHandle {
            wake,
            task,
            passed,
            stop,
        }
    }

    /// The dispatcher: on each wake, starts or wakes the worker of every
    /// destination with rows, until `stop`, when it stops them all.
    async fn dispatch(mut self, wake: Arc<Notify>, passed: Arc<Notify>, stop: Arc<Notify>) {
        let mut workers: BTreeMap<Domain, Worker> = BTreeMap::new();
        let mut tasks: JoinSet<()> = JoinSet::new();
        let run = async {
            loop {
                let wait_ms = match self.start_workers(&mut workers, &mut tasks, &passed).await {
                    Ok(()) => None,
                    Err(error) => {
                        tracing::error!(
                            name: "fanout_pass_failed",
                            error = &error as &dyn Error,
                            retry_in_ms = STORE_RETRY_MS,
                            "fanout pass failed"
                        );
                        Some(STORE_RETRY_MS)
                    }
                };
                // The dispatcher's look is a pass too: a row it parked, or
                // a store failure, is worth looking at now.
                passed.notify_waiters();
                tokio::select! {
                    () = wake.notified() => {}
                    () = tokio::time::sleep(Duration::from_millis(wait_ms.unwrap_or(0))),
                        if wait_ms.is_some() => {}
                    Some(ended) = tasks.join_next_with_id() => {
                        // A worker loops until it is stopped, so one that
                        // ended here panicked. It is started again on the
                        // next look, after a pause so a worker that panics
                        // every time does not spin.
                        let id = match &ended {
                            Ok((id, ())) => *id,
                            Err(error) => error.id(),
                        };
                        workers.retain(|domain, worker| {
                            let ended_here = worker.task == id;
                            if ended_here {
                                tracing::error!(
                                    name: "fanout_worker_panicked",
                                    %domain,
                                    error = ended.as_ref().err().map(|error| error as &dyn Error),
                                    retry_in_ms = STORE_RETRY_MS,
                                    "fanout worker panicked"
                                );
                            }
                            !ended_here
                        });
                        tokio::time::sleep(Duration::from_millis(STORE_RETRY_MS)).await;
                    }
                }
            }
        };
        tokio::select! {
            () = stop.notified() => {}
            () = run => {}
        }
        // Each worker is abandoned where it is; a request in flight is
        // sent again when a worker next runs.
        tasks.shutdown().await;
    }

    /// Starts a worker for each destination with rows that has none, and
    /// wakes each that has; logs the rows of a domain no worker serves as
    /// parked.
    async fn start_workers(
        &mut self,
        workers: &mut BTreeMap<Domain, Worker>,
        tasks: &mut JoinSet<()>,
        passed: &Arc<Notify>,
    ) -> Result<(), FanoutError> {
        self.watch_near_full().await?;
        for domain in self.shared.store.outbox_domains().await? {
            if !self.shared.serves(&domain) {
                for row in self.shared.store.outbox_heads_to(&domain).await? {
                    self.park(&row);
                }
            } else if let Some(worker) = workers.get(&domain) {
                worker.wake.notify_one();
            } else {
                let wake = Arc::new(Notify::new());
                let task = tasks
                    .spawn(Arc::clone(&self.shared).serve(
                        domain.clone(),
                        Arc::clone(&wake),
                        Arc::clone(passed),
                    ))
                    .id();
                tracing::debug!(%domain, "fanout worker started");
                workers.insert(domain, Worker { wake, task });
            }
        }
        Ok(())
    }

    /// Warns of each destination that has become near full since the
    /// last look (see the module's Near full section).
    async fn watch_near_full(&mut self) -> Result<(), FanoutError> {
        let depths = self.shared.store.outbox_depths().await?;
        let limits = self.shared.store.outbox_limits().await?;
        let now = self.shared.clock.now_ms();
        for depth in self.near_full.look(&depths, limits) {
            report_near_full(depth, limits, now);
        }
        Ok(())
    }

    fn park(&mut self, row: &OutboxRow) {
        if self
            .parked
            .insert((row.room_id.clone(), row.domain.clone()))
        {
            tracing::warn!(
                name: "fanout_queue_parked",
                room_id = %row.room_id,
                domain = %row.domain,
                "fanout destination is not a configured peer; its queue is parked"
            );
        }
    }
}

/// One destination's running worker, as the dispatcher keeps it.
struct Worker {
    wake: Arc<Notify>,
    task: tokio::task::Id,
}

impl<L: LocalDelivery> Shared<L> {
    /// Whether rows for `domain` are delivered: it is the hub's own domain
    /// or a configured peer. Rows for any other are parked.
    fn serves(&self, domain: &Domain) -> bool {
        *domain == self.own_domain || self.peers.knows(domain)
    }

    /// `domain`'s worker: delivers what is due of `domain`'s queues, then
    /// waits for `wake` or the next head to come due, forever, notifying
    /// `passed` after each pass.
    async fn serve(self: Arc<Self>, domain: Domain, wake: Arc<Notify>, passed: Arc<Notify>) {
        loop {
            let wait_ms = match self.deliver_due_to(&domain).await {
                Ok(Some(next)) => Some(next.saturating_sub(self.clock.now_ms())),
                Ok(None) => None,
                Err(error) => {
                    tracing::error!(
                        name: "fanout_pass_failed",
                        %domain,
                        error = &error as &dyn Error,
                        retry_in_ms = STORE_RETRY_MS,
                        "fanout pass failed"
                    );
                    Some(STORE_RETRY_MS)
                }
            };
            // The pass is over, whatever it did: a caller following
            // delivery can look at the outbox now.
            passed.notify_waiters();
            match wait_ms {
                // Never sleep longer than MAX_BACKOFF_MS, so a clock
                // change is noticed.
                Some(ms) => {
                    let sleep = Duration::from_millis(ms.min(MAX_BACKOFF_MS));
                    tokio::select! {
                        () = wake.notified() => {}
                        () = tokio::time::sleep(sleep) => {}
                    }
                }
                None => wake.notified().await,
            }
        }
    }

    /// [`Fanout::deliver_due`] for `domain`'s queues only, which this
    /// destination's worker alone attempts.
    async fn deliver_due_to(self: &Arc<Self>, domain: &Domain) -> Result<Option<u64>, FanoutError> {
        loop {
            self.check_reachability(domain).await?;
            let now = self.clock.now_ms();
            let heads = self.store.outbox_heads_to(domain).await?;
            // A paused peer with rows is checked between probes; one
            // with none is left alone.
            let mut next_due: Option<u64> = if heads.is_empty() {
                None
            } else {
                self.check_due_at(domain)
            };
            let mut due = Vec::new();
            for row in heads {
                if row.next_attempt_at > now {
                    next_due = Some(
                        next_due.map_or(row.next_attempt_at, |next| next.min(row.next_attempt_at)),
                    );
                } else {
                    due.push(row);
                }
            }
            if due.is_empty() {
                return Ok(next_due);
            }
            if *domain == self.own_domain {
                // The hub's own domain is delivered in process: its
                // rooms' heads at once, each the head of its own queue,
                // so their writes share the store's groups (bead
                // mimid-1wgh.6.85) rather than taking an fsync each in
                // turn. A peer's heads stay one request at a time
                // (decision mimid-1wgh.359).
                let mut attempts = JoinSet::new();
                for row in due {
                    let shared = Arc::clone(self);
                    attempts.spawn(async move { shared.attempt(row).await });
                }
                let mut failed = None;
                while let Some(done) = attempts.join_next().await {
                    match done {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => failed = Some(error),
                        Err(panicked) => std::panic::resume_unwind(panicked.into_panic()),
                    }
                }
                if let Some(error) = failed {
                    return Err(error);
                }
            } else {
                // Each head is admitted as its turn comes: an attempt
                // before it may have opened the destination's breaker.
                let mut attempted = false;
                for row in due {
                    if let Some(until) = self.held_until(domain) {
                        next_due = Some(next_due.map_or(until, |next| next.min(until)));
                    } else {
                        attempted = true;
                        self.attempt(row).await?;
                    }
                }
                if !attempted {
                    return Ok(next_due);
                }
            }
        }
    }

    /// Whether `domain` takes batches at all: the hub's own domain and
    /// the peers named in [`Batching::peers`].
    fn batches(&self, domain: &Domain) -> bool {
        *domain == self.own_domain || self.batching.peers.contains(domain)
    }

    /// The limits of one request to `domain` (see the module's Batches
    /// section): the configured ones for the hub's own domain, the
    /// configured ones cut to the peer's window for the peers that take
    /// batches (see the module's Recovery section), and one row for any
    /// other.
    fn batch_limits(&self, domain: &Domain) -> BatchLimits {
        if !self.batches(domain) {
            return BatchLimits::ONE;
        }
        let mut limits = self.batching.limits;
        if *domain != self.own_domain
            && let Some(health) = lock(&self.health).get(domain)
        {
            limits.max_messages = limits.max_messages.min(health.window);
        }
        limits
    }

    /// When a head due now for `domain` may be attempted: `None` now,
    /// or the time its breaker opens until. A breaker whose time is up
    /// becomes [`Breaker::Probing`], so the attempt this admits is the
    /// probe. The hub's own domain is never held.
    fn held_until(&self, domain: &Domain) -> Option<u64> {
        if *domain == self.own_domain {
            return None;
        }
        let now = self.clock.now_ms();
        let mut health = lock(&self.health);
        let health = health.get_mut(domain)?;
        match health.breaker {
            Breaker::Open { until } if now < until => Some(until),
            Breaker::Open { .. } => {
                health.breaker = Breaker::Probing;
                None
            }
            Breaker::Closed | Breaker::Probing => None,
        }
    }

    /// Checks whether the paused peer `domain` is reachable, if a check
    /// is due (see the module's Recovery section; decision
    /// mimid-1wgh.372), and, if it has come back, makes its probe due
    /// now: the head that would have been due first. Does nothing for
    /// the hub's own domain, a peer whose breaker is not open, or one
    /// whose check is in flight.
    ///
    /// The check is awaited here, in the destination's worker, which has
    /// nothing to send while the peer is paused; it takes at most
    /// [`crate::peer::REACHABILITY_TIMEOUT`].
    async fn check_reachability(&self, domain: &Domain) -> Result<(), FanoutError> {
        if *domain == self.own_domain {
            return Ok(());
        }
        let begun = lock(&self.health)
            .get_mut(domain)
            .is_some_and(|health| health.begin_check(self.clock.now_ms()));
        if !begun {
            return Ok(());
        }
        let result = self.peers.reachable(domain).await;
        let now = self.clock.now_ms();
        let probe_now = lock(&self.health)
            .get_mut(domain)
            .is_some_and(|health| health.end_check(now, result.is_ok()));
        tracing::debug!(
            name: "fanout_reachability_checked",
            %domain,
            reachable = result.is_ok(),
            error = result.as_ref().err().map(|error| error as &dyn Error),
            "fanout checked a paused destination for being reachable"
        );
        if probe_now {
            tracing::info!(
                name: "fanout_destination_reachable",
                %domain,
                "paused fanout destination is reachable again; its probe is sent now"
            );
            let heads = self.store.outbox_heads_to(domain).await?;
            if let Some(head) = heads.iter().min_by_key(|row| (row.next_attempt_at, row.id)) {
                self.store.advance_attempt(head.id, now).await?;
            }
        }
        Ok(())
    }

    /// When `domain`'s next reachability check falls due, if it is
    /// paused and the check falls due before its pause ends.
    fn check_due_at(&self, domain: &Domain) -> Option<u64> {
        let now = self.clock.now_ms();
        lock(&self.health)
            .get(domain)
            .and_then(|health| health.check_due_at(now))
    }

    /// Whether `domain`'s next request is its breaker's probe.
    fn probing(&self, domain: &Domain) -> bool {
        lock(&self.health)
            .get(domain)
            .is_some_and(|health| health.breaker == Breaker::Probing)
    }

    /// Counts a request to the peer `domain` in its retry budget.
    fn count_request(&self, domain: &Domain) {
        if *domain == self.own_domain {
            return;
        }
        let now = self.clock.now_ms();
        let mut health = lock(&self.health);
        let budget = &mut health.entry(domain.clone()).or_default().budget;
        budget.roll(now, self.retry.budget_window_ms);
        budget.requests = budget.requests.saturating_add(1);
    }

    /// `rows` were delivered to the queue `key`: if its Commit was refused
    /// `404` and one of them is a Welcome, the peer took the Welcome of a
    /// room whose Commit it had refused (docs/design/peer-posture.md §6,
    /// `commit_refused_before_welcome`, protocol-07 §5.5).
    async fn welcome_after_refused_commit(&self, key: &(String, Domain), rows: &[OutboxRow]) {
        let Some(posture) = &self.posture else {
            return;
        };
        if !lock(&self.commit_refused).contains(key)
            || !rows
                .iter()
                .any(|row| first_event(&row.body) == Some(FirstEvent::Welcome))
        {
            return;
        }
        lock(&self.commit_refused).remove(key);
        let kind = mimid_telemetry::peer_deviation::Kind::CommitRefusedBeforeWelcome;
        posture
            .observe(&key.1, kind, kind.class(), Some(&key.0))
            .await;
    }

    /// The peer `domain` answered, accepting the request if `accepted`
    /// or refusing it for good: its breaker closes, and an acceptance
    /// doubles its window, up to the configured limit.
    fn answered(&self, domain: &Domain, accepted: bool) {
        if *domain == self.own_domain {
            return;
        }
        let limit = self.batching.limits.max_messages;
        let mut health = lock(&self.health);
        let health = health.entry(domain.clone()).or_default();
        let was = health.breaker;
        health.failures = 0;
        health.breaker = Breaker::Closed;
        health.seen_down = false;
        if accepted {
            health.window = health.window.min(limit).saturating_mul(2).min(limit);
        }
        if was != Breaker::Closed {
            tracing::info!(
                name: "fanout_destination_resumed",
                %domain,
                window = health.window.min(limit),
                "fanout destination answered its probe; delivery to it resumes"
            );
        }
    }

    /// A request to the peer `domain` failed for now, with the peer's
    /// `retry_after_ms` if it gave one: its window halves, and its
    /// breaker opens if the failure was the probe's, was the
    /// `breaker_failures`th in a row, or takes the window past the retry
    /// budget, for a delay under [`PAUSED_PROBE_MAX_BACKOFF_MS`], with
    /// its reachability checks starting an interval on. Returns the delay
    /// the breaker opened for, if it did.
    fn failed(&self, domain: &Domain, retry_after_ms: Option<u64>) -> Option<(Opened, u64)> {
        if *domain == self.own_domain {
            return None;
        }
        let now = self.clock.now_ms();
        let limit = self.batching.limits.max_messages;
        let mut health = lock(&self.health);
        let health = health.entry(domain.clone()).or_default();
        health.failures = health.failures.saturating_add(1);
        health.window = (health.window.min(limit) / 2).max(1);
        health.budget.roll(now, self.retry.budget_window_ms);
        health.budget.failures = health.budget.failures.saturating_add(1);
        let opened = if health.breaker == Breaker::Probing {
            Opened::Probe
        } else if health.failures >= self.retry.breaker_failures {
            Opened::Failures
        } else if health.budget.spent(self.retry) {
            Opened::Budget
        } else {
            return None;
        };
        let delay = paused_delay_ms(u64::from(health.failures), retry_after_ms);
        health.breaker = Breaker::Open {
            until: now.saturating_add(delay),
        };
        // A peer that said when to come back is not checked before
        // then: a check could bring its probe forward (§5.5 SHOULD).
        health.schedule_checks(now, retry_after_ms.is_none());
        health.window = 1;
        Some((opened, delay))
    }

    /// Attempts the queue whose head is `head`: its head alone or the
    /// first rows from it as one batch, then, if the batch was refused
    /// for good, each of those rows alone until one is not delivered.
    ///
    /// Its own span: this is the hop between two providers, and a
    /// message that took a long time to arrive took it here or in the
    /// peer (bead mimid-604m). The fields are the head row's, so a trace
    /// names the room, the peer and the sequence, and `rows` says how
    /// many went with it; the message's own id is not here and cannot
    /// be, since the hub does not decrypt.
    #[tracing::instrument(
        level = "debug",
        name = "fanout_attempt",
        skip_all,
        fields(
            room_id = %head.room_id,
            domain = %head.domain,
            id = head.id,
            fanout_seq = head.fanout_seq,
            attempts = head.attempts,
            rows = tracing::field::Empty
        )
    )]
    async fn attempt(&self, head: OutboxRow) -> Result<(), FanoutError> {
        let rows = self.batch(head).await?;
        tracing::Span::current().record("rows", rows.len());
        if self.send(&rows).await? == Outcome::Split {
            for row in rows {
                if self.send(std::slice::from_ref(&row)).await? == Outcome::Retry {
                    break;
                }
            }
        }
        Ok(())
    }

    /// The rows to send for the queue whose head is `head`: the batch
    /// pinned for it after a failure, cut to the destination's window,
    /// or as many rows from it as the destination's limits take whose
    /// sequences follow on one from another; `head` alone for the
    /// breaker's probe, a destination that takes no batch, or a head
    /// with no sequence.
    async fn batch(&self, head: OutboxRow) -> Result<Vec<OutboxRow>, FanoutError> {
        let limits = self.batch_limits(&head.domain);
        let key = (head.room_id.clone(), head.domain.clone());
        let pinned = lock(&self.pins)
            .get(&key)
            .filter(|pin| pin.head == head.id)
            .map(|pin| pin.rows);
        // The probe is one row; a pinned batch is cut to the window,
        // which a failure has halved since it was sent (decision
        // mimid-1wgh.366).
        let max_rows = if self.probing(&head.domain) {
            1
        } else {
            pinned.map_or(limits.max_messages, |rows| rows.min(limits.max_messages))
        };
        if max_rows <= 1 || head.fanout_seq == 0 {
            return Ok(vec![head]);
        }
        let candidates = self
            .store
            .outbox_batch(&head.room_id, &head.domain, max_rows, limits.max_bytes)
            .await?;
        if candidates.first().map(|row| row.id) != Some(head.id) {
            // The head moved since it was read; only this worker removes
            // rows of its queues, so this is a row the admin CLI deleted.
            return Ok(vec![head]);
        }
        let mut rows: Vec<OutboxRow> = Vec::with_capacity(candidates.len());
        for row in candidates {
            if let Some(previous) = rows.last()
                && previous.fanout_seq.checked_add(1) != Some(row.fanout_seq)
            {
                break;
            }
            rows.push(row);
        }
        Ok(rows)
    }

    /// Sends `rows`, consecutive rows of one queue from its head, as one
    /// request, and settles them by its answer: removes them all on
    /// success, drops a single row refused for good, or records the
    /// next attempt on the head and pins a batch to be sent again.
    /// [`Outcome::Split`] leaves the rows of a batch refused for good
    /// for the caller to send one by one.
    async fn send(&self, rows: &[OutboxRow]) -> Result<Outcome, FanoutError> {
        let (Some(head), Some(tail)) = (rows.first(), rows.last()) else {
            return Ok(Outcome::Delivered);
        };
        let sequences = Sequences {
            first: head.fanout_seq,
            last: tail.fanout_seq,
        };
        let body: Vec<u8> = rows
            .iter()
            .flat_map(|row| row.body.iter().copied())
            .collect();
        let (room_id, domain) = (&head.room_id, &head.domain);
        self.count_request(domain);
        let result: Result<(), Failure> = if *domain == self.own_domain {
            self.local
                .deliver(room_id, &body, sequences)
                .await
                .map_err(|error| (Box::new(error) as _, None, false))
        } else {
            self.peers
                .notify(domain, room_id, body, sequences)
                .await
                .map_err(|error| {
                    let (retry_after, refused) = match &error {
                        PeerError::Rejected {
                            status,
                            retry_after,
                            ..
                        } => (*retry_after, refused_for_good(*status)),
                        _ => (None, false),
                    };
                    (Box::new(error) as _, retry_after, refused)
                })
        };
        let key = (room_id.clone(), domain.clone());
        match result {
            Ok(()) => {
                let ids: Vec<u64> = rows.iter().map(|row| row.id).collect();
                self.store.mark_all_delivered(&ids).await?;
                lock(&self.pins).remove(&key);
                self.welcome_after_refused_commit(&key, rows).await;
                self.answered(domain, true);
                tracing::debug!(%room_id, %domain, id = head.id, rows = rows.len(), "fanout delivered");
                Ok(Outcome::Delivered)
            }
            Err((error, _, true)) if rows.len() > 1 => {
                lock(&self.pins).remove(&key);
                self.answered(domain, false);
                if lock(&self.batch_refused).insert(domain.clone()) {
                    let error: &(dyn Error + 'static) = &*error;
                    let rejection = RejectionFields::of(error);
                    tracing::warn!(
                        name: "fanout_batch_refused",
                        %room_id,
                        %domain,
                        id = head.id,
                        rows = rows.len(),
                        error,
                        status = rejection.status,
                        response_len = rejection.response_len,
                        "a peer named in [fanout_batch] peers refused a batch; its rows \
                         are sent again one per request"
                    );
                }
                Ok(Outcome::Split)
            }
            Err((error, _, true)) => {
                self.store.drop_refused(head.id).await?;
                lock(&self.pins).remove(&key);
                self.answered(domain, false);
                let error: &(dyn Error + 'static) = &*error;
                let rejection = RejectionFields::of(error);
                if self.posture.is_some()
                    && rejection.status == Some(404)
                    && first_event(&head.body) == Some(FirstEvent::Commit)
                {
                    lock(&self.commit_refused).insert(key.clone());
                }
                crate::metrics::instruments().fanout_dropped.add(
                    1,
                    &[
                        opentelemetry::KeyValue::new("peer", domain.as_str().to_owned()),
                        opentelemetry::KeyValue::new(
                            "status",
                            i64::from(rejection.status.unwrap_or_default()),
                        ),
                    ],
                );
                // The peer decided; this layer disposes of the row, and the
                // room's later rows go on. One line per window, since a
                // peer that refuses everything would otherwise write one
                // per row (bead mimid-sami); `mimid.fanout.dropped` above
                // counts them by peer and status either way.
                if let Some(suppressed) = Refusal::FanoutDeliveryRefused.count() {
                    tracing::warn!(
                        name: "fanout_delivery_refused",
                        %room_id,
                        %domain,
                        id = head.id,
                        attempts = head.attempts.saturating_add(1),
                        error,
                        status = rejection.status,
                        response_len = rejection.response_len,
                        response_code = rejection.response_code,
                        error_description = rejection.error_description,
                        suppressed,
                        "fanout delivery refused by the peer; dropped"
                    );
                }
                Ok(Outcome::Dropped)
            }
            Err((error, retry_after, false)) => {
                let now = self.clock.now_ms();
                let attempts = head.attempts.saturating_add(1);
                let retry_after = retry_after.map(|guidance| retry_after_ms(guidance, now));
                let paused = self.failed(domain, retry_after);
                // A row whose failure paused its destination is the next
                // probe, or may be: its own backoff is capped as the
                // pause is (decision mimid-1wgh.372).
                let delay = if paused.is_some() {
                    paused_delay_ms(attempts, retry_after)
                } else {
                    retry_delay_ms(attempts, retry_after)
                };
                self.store
                    .record_attempt(head.id, now.saturating_add(delay))
                    .await?;
                if let Some((opened, paused_ms)) = paused {
                    tracing::warn!(
                        name: "fanout_destination_paused",
                        %domain,
                        reason = opened.as_str(),
                        retry_in_ms = paused_ms,
                        "fanout destination keeps failing; nothing is sent to it until \
                         then, and then one row as a probe"
                    );
                }
                // A single row too, where batches are sent: its retry is
                // that row alone, even if rows that could join it arrive
                // meanwhile.
                if self.batches(domain) {
                    lock(&self.pins).insert(
                        key,
                        Pin {
                            head: head.id,
                            rows: rows.len(),
                        },
                    );
                }
                let error: &(dyn Error + 'static) = &*error;
                let rejection = RejectionFields::of(error);
                // The attempt failed but the rows stay queued, so the
                // delivery itself has not failed yet: warn, not error.
                tracing::warn!(
                    name: "fanout_delivery_failed",
                    %room_id,
                    %domain,
                    id = head.id,
                    rows = rows.len(),
                    attempts,
                    retry_in_ms = delay,
                    error,
                    status = rejection.status,
                    response_len = rejection.response_len,
                    "fanout delivery failed; will retry"
                );
                Ok(Outcome::Retry)
            }
        }
    }
}

/// `mutex`'s guard, poisoned or not: the maps it guards hold no
/// invariant a panic elsewhere could break halfway.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Logs the fanouts of an accepted message in `room_id` that were shed
/// for destinations at their outbox cap (decision mimid-1wgh.360; see
/// `store::outbox`).
///
/// WARN, `fanout_outbox_full`, at most one line a minute
/// ([`Refusal::FanoutOutboxFull`]): a peer that is down sheds one per
/// message of every room it is in. Every one is counted in
/// `mimid.refusals` either way, and `mimid admin views outbox` gives each
/// destination's own count. No metric by destination: a destination is
/// any domain a room's members name, not a configured peer, and a
/// metric label must not be one a sender chooses.
pub(crate) fn report_shed(room_id: &str, shed: &[crate::store::ShedFanout]) {
    for fanout in shed {
        if let Some(suppressed) = Refusal::FanoutOutboxFull.count() {
            tracing::warn!(
                name: "fanout_outbox_full",
                room_id,
                domain = %fanout.domain,
                fanout_seq = fanout.fanout_seq,
                queued_rows = fanout.queued_rows,
                queued_bytes = fanout.queued_bytes,
                suppressed,
                "fanout destination is at its outbox cap; this fanout is kept for \
                 catch-up but not queued for it"
            );
        }
    }
}

/// Logs that `depth`'s destination has become near full under `limits`,
/// its oldest row's age taken at `now_ms`.
///
/// WARN, `fanout_outbox_near_full`, at most one line a minute
/// ([`Refusal::FanoutOutboxNearFull`]); every crossing is counted in
/// `mimid.refusals`. No metric by destination, for the reason
/// [`report_shed`] gives.
fn report_near_full(depth: &OutboxDepth, limits: OutboxLimits, now_ms: u64) {
    if let Some(suppressed) = Refusal::FanoutOutboxNearFull.count() {
        tracing::warn!(
            name: "fanout_outbox_near_full",
            domain = %depth.domain,
            queued_rows = depth.queued_rows,
            queued_bytes = depth.queued_bytes,
            oldest_age_ms = depth.oldest_enqueued_at.map(|at| now_ms.saturating_sub(at)),
            max_rows = limits.max_rows,
            max_bytes = limits.max_bytes,
            warn_percent = limits.warn_percent,
            suppressed,
            "fanout destination is nearing its outbox cap; fanout for it \
             will be shed at the cap"
        );
    }
}

/// Which destinations have been warned of as near full, each until it
/// falls far enough below the threshold to be warned of again (bead
/// mimid-1wgh.6.93).
#[derive(Debug, Default)]
struct NearFullWatch {
    warned: BTreeSet<String>,
}

impl NearFullWatch {
    /// Takes the outbox's `depths` now, under `limits`, and returns those
    /// that have crossed into near full since the last look. A
    /// destination warned of stays so while it is near full or above the
    /// re-arming level ([`OutboxLimits::rearms`]), and is forgotten
    /// once below it or gone from `depths` (an empty queue).
    fn look<'a>(
        &mut self,
        depths: &'a [OutboxDepth],
        limits: OutboxLimits,
    ) -> Vec<&'a OutboxDepth> {
        let mut crossed = Vec::new();
        let mut warned = BTreeSet::new();
        for depth in depths {
            let was_warned = self.warned.contains(&depth.domain);
            if depth.near_full {
                if !was_warned {
                    crossed.push(depth);
                }
                warned.insert(depth.domain.clone());
            } else if was_warned && !limits.rearms(depth.queued_rows, depth.queued_bytes) {
                warned.insert(depth.domain.clone());
            }
        }
        self.warned = warned;
        crossed
    }
}

/// Running fanout: the dispatcher and its per-destination workers.
/// Dropping the handle leaves them running.
#[derive(Debug)]
pub struct FanoutHandle {
    wake: Arc<Notify>,
    task: JoinHandle<()>,
    passed: Arc<Notify>,
    stop: Arc<Notify>,
}

impl FanoutHandle {
    /// Makes fanout look at the outbox now, e.g. after rows were
    /// enqueued: a destination with no worker gets one, and each that has
    /// one wakes it. A wake while the dispatcher or a worker is busy is
    /// kept, not lost.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// Notified after each pass over the outbox by any destination's
    /// worker, and after each look the dispatcher takes, whatever that
    /// pass did.
    ///
    /// For a caller following delivery rather than asking about it: the
    /// outbox is worth looking at once a pass has ended, and not before.
    /// `Notify::notified` only hears a notification made after it is
    /// registered, so register the waiter, then look, then await it; a
    /// pass that ends in between is then waiting rather than missed.
    #[must_use]
    pub fn passed(&self) -> &Arc<Notify> {
        &self.passed
    }

    /// Stops the dispatcher and every worker. A request in flight is
    /// abandoned, and its row is sent again when a worker next runs.
    pub async fn stop(self) {
        self.stop.notify_one();
        if let Err(error) = self.task.await
            && error.is_panic()
        {
            tracing::error!(
                name: "fanout_worker_panicked",
                error = &error as &dyn Error,
                "fanout worker panicked"
            );
        }
    }
}

/// A failed attempt: the error, the peer's `Retry-After`, and whether the
/// peer refused the row for good.
type Failure = (Box<dyn Error + Send + Sync>, Option<RetryAfter>, bool);

/// Whether a peer's `status` refuses a delivery for good: any `4xx` but
/// `408 Request Timeout` and `429 Too Many Requests`, which ask for a retry.
fn refused_for_good(status: u16) -> bool {
    (400..500).contains(&status) && status != 408 && status != 429
}

/// The delay before the next attempt after `attempts` failures: drawn
/// from `[ceiling / 2, ceiling]` of [`backoff_ceiling_ms`] (equal
/// jitter), or the `Retry-After` delay, at most [`MAX_RETRY_AFTER_MS`],
/// if that is longer.
fn retry_delay_ms(attempts: u64, retry_after_ms: Option<u64>) -> u64 {
    delay_under_ms(backoff_ceiling_ms(attempts), retry_after_ms)
}

/// [`retry_delay_ms`] for a failure that pauses its destination: the
/// ceiling is at most [`PAUSED_PROBE_MAX_BACKOFF_MS`] (decision
/// mimid-1wgh.372). A longer `Retry-After` is still honoured.
fn paused_delay_ms(attempts: u64, retry_after_ms: Option<u64>) -> u64 {
    delay_under_ms(
        backoff_ceiling_ms(attempts).min(PAUSED_PROBE_MAX_BACKOFF_MS),
        retry_after_ms,
    )
}

/// A delay drawn under `ceiling` with equal jitter, or the `Retry-After`
/// delay, at most [`MAX_RETRY_AFTER_MS`], if that is longer.
fn delay_under_ms(ceiling: u64, retry_after_ms: Option<u64>) -> u64 {
    equal_jitter_ms(ceiling).max(retry_after_ms.unwrap_or(0).min(MAX_RETRY_AFTER_MS))
}

/// The ceiling of the backoff after `attempts` failures (0 is taken as
/// 1): [`BASE_BACKOFF_MS`] doubled `attempts - 1` times, at most
/// [`MAX_BACKOFF_MS`].
fn backoff_ceiling_ms(attempts: u64) -> u64 {
    let doublings = u32::try_from(attempts.saturating_sub(1)).unwrap_or(u32::MAX);
    BASE_BACKOFF_MS
        .saturating_mul(2_u64.saturating_pow(doublings))
        .min(MAX_BACKOFF_MS)
}

/// A delay drawn uniformly from `[ceiling / 2, ceiling]` (equal jitter,
/// as mimid-agent-core's `backoff` draws the agent's). Without
/// randomness, half the ceiling, rounded up.
///
/// The draw is [`crate::admission::retry_after`]'s, which works in any
/// unit and draws from `[base, 2 × base)`: with half the ceiling, rounded
/// up, as the base, that is the ceiling's upper half.
fn equal_jitter_ms(ceiling: u64) -> u64 {
    crate::admission::retry_after(ceiling.div_ceil(2)).min(ceiling)
}

/// A `Retry-After` delay in milliseconds from `now_ms`. A date in the past
/// gives 0.
fn retry_after_ms(guidance: RetryAfter, now_ms: u64) -> u64 {
    let millis = |duration: Duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    match guidance {
        RetryAfter::Delay(delay) => millis(delay),
        RetryAfter::At(at) => at
            .duration_since(UNIX_EPOCH)
            .map_or(0, millis)
            .saturating_sub(now_ms),
    }
}

/// An error from the fanout worker.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FanoutError {
    /// The database failed.
    #[error("database error")]
    Store(#[from] StoreError),
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;

    /// Decision mimid-1wgh.366: the failures allowed are the larger of
    /// `budget_percent` of the window's requests (rounded down) and the
    /// floor; a new window starts empty, and so does a clock gone back.
    #[test]
    fn the_retry_budget_is_a_share_of_requests_with_a_floor_per_window() {
        let policy = RetryPolicy {
            budget_min_retries: 2,
            ..RetryPolicy::default()
        };
        let mut budget = Budget {
            start: 1_000,
            ..Budget::default()
        };
        budget.requests = 39;
        budget.failures = 4;
        assert!(budget.spent(policy), "4 > max(2, 3.9 rounded down)");
        budget.requests = 40;
        assert!(!budget.spent(policy), "4 <= 4");
        budget.requests = 0;
        budget.failures = 2;
        assert!(!budget.spent(policy), "the floor");
        budget.failures = 3;
        assert!(budget.spent(policy));
        budget.roll(60_999, 60_000);
        assert_eq!((budget.requests, budget.failures), (0, 3), "same window");
        budget.roll(61_000, 60_000);
        assert_eq!((budget.start, budget.failures), (61_000, 0), "next window");
        budget.failures = 5;
        budget.roll(60_000, 60_000);
        assert_eq!(
            (budget.start, budget.failures),
            (60_000, 0),
            "clock went back"
        );
    }

    #[test]
    fn the_ceiling_doubles_from_one_second_up_to_five_minutes() {
        // 1 s, 2 s, 4 s, ... 256 s, then capped at 300 s.
        let expected = [
            1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000, 256_000, 300_000, 300_000,
        ];
        for (attempts, want) in (1..).zip(expected) {
            assert_eq!(backoff_ceiling_ms(attempts), want, "attempts {attempts}");
        }
        assert_eq!(backoff_ceiling_ms(0), 1_000);
        assert_eq!(backoff_ceiling_ms(u64::MAX), 300_000);
    }

    /// Bead mimid-1wgh.6.90: destinations that failed at the same moment
    /// draw different delays, each in the ceiling's upper half and never
    /// past [`MAX_BACKOFF_MS`]. Oracle: the bounds, from the ceilings
    /// above; 200 draws from a range of at least 500 values that were
    /// all equal would mean there is no jitter.
    #[test]
    fn delays_are_jittered_within_the_upper_half_and_vary() {
        for attempts in [1, 2, 5, 9, 10, 64, u64::MAX] {
            let ceiling = backoff_ceiling_ms(attempts);
            let draws: Vec<u64> = (0..200).map(|_| retry_delay_ms(attempts, None)).collect();
            for draw in &draws {
                assert!(
                    (ceiling / 2..=ceiling).contains(draw),
                    "attempts {attempts}: {draw} outside [{}, {ceiling}]",
                    ceiling / 2
                );
                assert!(*draw <= MAX_BACKOFF_MS);
            }
            assert!(
                draws.iter().any(|draw| *draw != draws[0]),
                "attempts {attempts}: every draw was {}",
                draws[0]
            );
        }
    }

    /// Decision mimid-1wgh.372: a failure that pauses its destination
    /// draws under a ceiling of at most 30 s, however many attempts came
    /// before; a longer `Retry-After` still wins. Oracle: the ceilings
    /// of the test above, cut to 30 s by hand.
    #[test]
    fn a_pausing_failure_draws_under_the_paused_cap() {
        for (attempts, ceiling) in [
            (1, 1_000),
            (5, 16_000),
            (6, 30_000),
            (7, 30_000),
            (10, 30_000),
            (u64::MAX, 30_000),
        ] {
            for _ in 0..100 {
                let draw = paused_delay_ms(attempts, None);
                assert!(
                    (ceiling / 2..=ceiling).contains(&draw),
                    "attempts {attempts}: {draw} outside [{}, {ceiling}]",
                    ceiling / 2
                );
            }
        }
        assert_eq!(paused_delay_ms(10, Some(120_000)), 120_000);
        assert_eq!(paused_delay_ms(1, Some(u64::MAX)), MAX_RETRY_AFTER_MS);
    }

    /// 2023-11-14T22:13:20Z.
    const T: u64 = 1_700_000_000_000;

    /// A destination whose breaker opened at [`T`] for 30 s, checked
    /// between probes if `checked`.
    fn paused(checked: bool) -> Health {
        let mut health = Health {
            breaker: Breaker::Open { until: T + 30_000 },
            ..Health::default()
        };
        health.schedule_checks(T, checked);
        health
    }

    /// Decision mimid-1wgh.372: no check while the breaker is closed or
    /// probing; while it is open, the first an interval after it opened,
    /// one at a time, the next an interval after one ends; a reachable
    /// peer that a check had found unreachable makes the probe due.
    /// Oracle: the times, worked out by hand from the 10 s interval.
    #[test]
    fn reachability_checks_run_only_while_paused_and_one_at_a_time() {
        for breaker in [Breaker::Closed, Breaker::Probing] {
            let mut health = Health {
                breaker,
                ..Health::default()
            };
            for now in [0, T, T + 10_000, u64::MAX] {
                assert!(!health.begin_check(now), "{breaker:?} at {now}");
                assert_eq!(health.check_due_at(now), None);
            }
        }

        let mut health = paused(true);
        assert_eq!(health.check_due_at(T), Some(T + 10_000));
        assert!(!health.begin_check(T + 9_999), "not due yet");
        assert!(health.begin_check(T + 10_000));
        // In flight: no second check, however late.
        assert!(!health.begin_check(T + 10_000));
        assert!(!health.begin_check(T + 29_999));
        assert_eq!(health.check_due_at(T + 10_000), None);
        // Unreachable: no probe; the next check an interval on.
        assert!(!health.end_check(T + 10_500, false));
        assert_eq!(health.check_due_at(T + 10_500), Some(T + 20_500));
        assert!(health.begin_check(T + 20_500));
        // Reachable, having been found unreachable: the probe is due.
        assert!(health.end_check(T + 21_000, true));
        assert_eq!(health.breaker, Breaker::Probing);
        assert!(!health.begin_check(T + 31_000));
    }

    /// Decision mimid-1wgh.372: a peer every check finds reachable (it
    /// answers, but its `/notify` fails) is not probed early; a check
    /// that ends after the pause is over changes nothing; a peer that
    /// gave a `Retry-After` is not checked at all; none is due once the
    /// pause is over.
    #[test]
    fn a_peer_reachable_all_along_is_not_probed_early() {
        let mut health = paused(true);
        assert!(health.begin_check(T + 10_000));
        assert!(!health.end_check(T + 10_001, true));
        assert_eq!(health.breaker, Breaker::Open { until: T + 30_000 });
        assert_eq!(health.check_due_at(T + 10_001), Some(T + 20_001));
        assert_eq!(health.check_due_at(T + 25_000), Some(T + 25_000));
        assert_eq!(health.check_due_at(T + 30_000), None, "pause over");
        assert!(!health.begin_check(T + 30_000));

        let mut health = paused(true);
        health.seen_down = true;
        assert!(health.begin_check(T + 10_000));
        assert!(!health.end_check(T + 30_000, true), "ended after the pause");
        assert_eq!(health.breaker, Breaker::Open { until: T + 30_000 });

        let mut health = paused(false);
        assert_eq!(health.check_due_at(T), None, "Retry-After: no checks");
        assert!(!health.begin_check(T + 10_000));
        assert!(!health.begin_check(T + 29_999));
    }

    #[test]
    fn equal_jitter_keeps_tiny_ceilings_in_range() {
        assert_eq!(equal_jitter_ms(0), 0);
        assert_eq!(equal_jitter_ms(1), 1);
        for _ in 0..50 {
            assert!((2..=3).contains(&equal_jitter_ms(3)));
        }
    }

    #[test]
    fn retry_after_lengthens_but_never_shortens_backoff() {
        for _ in 0..50 {
            // Longer than the 1 s ceiling: the Retry-After is the delay.
            assert_eq!(retry_delay_ms(1, Some(120_000)), 120_000);
            // Past MAX_BACKOFF_MS: still honoured, up to a day.
            assert_eq!(retry_delay_ms(10, Some(600_000)), 600_000);
            assert_eq!(retry_delay_ms(1, Some(u64::MAX)), 86_400_000);
            // Shorter than any draw: the drawn delay.
            assert!((500..=1_000).contains(&retry_delay_ms(1, Some(0))));
            assert!((8_000..=16_000).contains(&retry_delay_ms(5, Some(1_000))));
            // Inside the drawn range: never below it.
            assert!((900..=1_000).contains(&retry_delay_ms(1, Some(900))));
        }
    }

    /// A destination's depth as `Store::outbox_depths` gives it, near
    /// full as `limits` says.
    fn depth(domain: &str, rows: u64, limits: OutboxLimits) -> OutboxDepth {
        OutboxDepth {
            domain: domain.to_owned(),
            queued_rows: rows,
            queued_bytes: rows,
            oldest_enqueued_at: Some(0),
            shed_rows: 0,
            last_shed_at: None,
            at_cap: limits.at_cap(rows, rows),
            near_full: limits.near_full(rows, rows),
        }
    }

    /// The domains of `rows` per domain that cross on this look.
    fn crossed(watch: &mut NearFullWatch, rows: &[(&str, u64)]) -> Vec<String> {
        let limits = OutboxLimits {
            max_rows: 10,
            max_bytes: 1_000,
            warn_percent: 80,
        };
        let depths: Vec<OutboxDepth> = rows
            .iter()
            .filter(|(_, rows)| *rows > 0)
            .map(|(domain, rows)| depth(domain, *rows, limits))
            .collect();
        watch
            .look(&depths, limits)
            .into_iter()
            .map(|depth| depth.domain.clone())
            .collect()
    }

    /// Bead mimid-1wgh.6.93: crossing 80% warns once; staying above, or
    /// falling back only to 70%, does not warn again; falling under 70%
    /// and crossing again does. Oracle: rows counted by hand against a
    /// cap of 10.
    #[test]
    fn near_full_warns_once_per_crossing_with_hysteresis() {
        let mut watch = NearFullWatch::default();
        let none: Vec<String> = Vec::new();
        assert_eq!(crossed(&mut watch, &[("b", 7)]), none, "70% is below");
        assert_eq!(crossed(&mut watch, &[("b", 8)]), ["b"], "80% crosses");
        assert_eq!(crossed(&mut watch, &[("b", 9)]), none, "still above");
        assert_eq!(crossed(&mut watch, &[("b", 10)]), none, "at the cap");
        assert_eq!(crossed(&mut watch, &[("b", 7)]), none, "70%: not re-armed");
        assert_eq!(crossed(&mut watch, &[("b", 8)]), none, "so no flap");
        assert_eq!(crossed(&mut watch, &[("b", 6)]), none, "60%: re-armed");
        assert_eq!(crossed(&mut watch, &[("b", 8)]), ["b"], "crosses again");
        assert_eq!(crossed(&mut watch, &[("b", 0)]), none, "drained");
        assert_eq!(crossed(&mut watch, &[("b", 9)]), ["b"], "and again");
    }

    /// Each destination crosses on its own.
    #[test]
    fn near_full_is_per_destination() {
        let mut watch = NearFullWatch::default();
        assert_eq!(crossed(&mut watch, &[("b", 8), ("c", 1)]), ["b"]);
        assert_eq!(crossed(&mut watch, &[("b", 9), ("c", 8)]), ["c"]);
        assert_eq!(crossed(&mut watch, &[("b", 1), ("c", 9), ("d", 10)]), ["d"]);
        assert_eq!(crossed(&mut watch, &[("b", 8), ("c", 9)]), ["b"]);
    }

    #[test]
    fn retry_after_date_is_relative_to_now() {
        let now = 1_700_000_000_000;
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_090);
        assert_eq!(retry_after_ms(RetryAfter::At(at), now), 90_000);
        let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        assert_eq!(retry_after_ms(RetryAfter::At(past), now), 0);
        assert_eq!(
            retry_after_ms(RetryAfter::Delay(Duration::from_secs(u64::MAX)), now),
            u64::MAX
        );
    }
}
