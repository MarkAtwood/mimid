//! Admission control on the hub's work (bead mimid-1wgh.6.85; decision
//! mimid-1wgh.361, INVENTED, NOT FROM SPEC): per peer on the protocol
//! endpoints, per local account on the live stream (bead
//! mimid-1wgh.6.95) and per room on every write, a request over the limit is
//! answered `429 Too Many Requests` with a jittered `Retry-After`
//! (RFC 6585 §4; RFC 9110 §10.2.3), or on the live stream `rateLimited`
//! with `retryAfter` (docs/design/binary-live-stream.md §5.6), before its
//! body is decoded, validated or written.
//!
//! The limit is on delay, not on size (CoDel: Nichols and Jacobson,
//! "Controlling Queue Delay", 2012): requests may queue during a burst,
//! however large, and are refused only when the time they spend waiting
//! for admission has stayed above [`AdmissionLimits::target`] for a whole
//! [`AdmissionLimits::interval`]. A burst that drains within the interval
//! is never refused. Counts are only a ceiling against memory
//! exhaustion, set well above what a delay target lets queue.
//!
//! A [`Queue`] is one such waiting place: a peer's queue for one of its
//! [`AdmissionLimits::peer_in_flight`] places in the hub, a local
//! account's queue for one of its [`AdmissionLimits::account_in_flight`]
//! ([`Accounts`]), or a room's queue for its lock. Each tracks, as CoDel does, whether the waits it
//! has seen were all above the target since a time; once that has lasted
//! an interval the queue is over target, and refuses
//!
//! - each arriving request, at once, while any request is still waiting;
//! - each waiting request whose own wait was above the target, when its
//!   turn comes, without doing its work.
//!
//! A wait under the target, or an arrival at an empty queue, ends it.
//! CoDel proper drops at a rate that rises with the time spent over
//! target; this refuses everything until the standing queue is gone,
//! which bounds the delay of the requests it does take to about the
//! target and the interval.
//!
//! The `Retry-After` given is drawn uniformly from the whole seconds of
//! `[retry_after_s, 2 × retry_after_s)` ([`retry_after`]), so the peers
//! refused in one second do not all come back in one.
//!
//! # Local accounts
//!
//! A user of this provider reaches the hub over the live stream, not as
//! a peer. Its account has the per-peer queue's shape ([`Accounts`]):
//! [`AdmissionLimits::account_in_flight`] requests worked on at once, or
//! the number `[admission.accounts]` gives its user, the rest waiting,
//! under the same delay rule, refused `rateLimited` with a jittered
//! `retryAfter`. So one account (a buggy client, a runaway bot, a stolen
//! token) cannot fill the queues of every room it is in. There is no
//! penalty box for accounts: mimid's agents back off with jitter, and a
//! client that does not is held to its few places anyway.
//!
//! An account also holds at most [`account_connection_cap`] live
//! connections, computed at each hello from the clients bound to its
//! user ([`Accounts::open_connection`]; bead mimid-hehk.299): past it
//! the account's oldest connection is told to close, never the new one,
//! so a device reconnecting from a new network is not locked out by its
//! stale connection on the old. Its waiting requests are capped at that
//! number of connections' worth ([`Accounts::account_waiting`]), which
//! is all its connections could have outstanding.
//!
//! # The penalty box
//!
//! A peer told to come back after a time and coming back sooner is in
//! violation. Only an authenticated peer is tracked (the
//! [`crate::provider_auth::AuthenticatedProvider`] of its request, never
//! its `From` claim, which anyone can write): each request it sends
//! before the time it was given is refused at once, with a `Retry-After`
//! whose base is doubled for each violation ([`penalty_retry_after`],
//! at most [`MAX_PENALTY_RETRY_AFTER_S`]), and the new time replaces the
//! old. A peer that waits as told sees ordinary refusals only; its
//! violations are forgotten after [`PENALTY_DECAY_MS`] without one. The
//! requests a peer had already sent when it was refused cannot have
//! heeded the refusal, so those arriving within [`VIOLATION_GRACE_MS`] of
//! it are refused without counting as violations.
//!
//! A peer authenticated by a client certificate that is in the box is
//! refused before its body is read: [`Peers::boxed_certificate`], from
//! `crate::provider_auth::check`, recognises the certificate it last
//! authenticated with. One authenticated by a signature has its body read
//! to check the digest, and is refused right after.
//!
//! A violation also closes the connection it came on, once the refusal
//! is written, and a peer with violations on record may hold at most
//! [`crate::connections::ConnectionLimits::boxed_peer_connections`]
//! connections until they are forgotten ([`Peers::connection_cap`];
//! bead mimid-1wgh.6.92, decision mimid-1wgh.365). Before a request
//! authenticates it is limited by its source address only
//! ([`crate::connections`]). Blocking a provider
//! ([`Peers::with_blocked`]) is the operator's decision in the
//! configuration; nothing here blocks one by itself. [`Peers::penalties`]
//! is what `mimid admin views peers` reads.
//!
//! # Limitations
//!
//! - An account's connection cap is computed at each hello: a client
//!   unbound meanwhile lowers it only at the next one, which then closes
//!   as many of the oldest as it takes.
//! - The state lives in memory: a restart forgets it.
//! - A peer's queue is per authenticated `From` domain. A request whose
//!   `From` header is missing or malformed is not counted; it is refused
//!   `400` before any work.
//! - The table of peers' queues keeps one entry per domain that sent a
//!   request, removed when it is idle and the table is over
//!   [`MAX_TRACKED_PEERS`]; so does the penalty box, for authenticated
//!   domains only.
//! - A request not authenticated (observe mode, or a router with no
//!   provider authentication in front) waits in a queue of its own per
//!   claimed domain, apart from the authenticated peer's, and is never
//!   put in the penalty box.
//! - A room's refusal ([`crate::hub::HubError::Busy`]) does not set the
//!   time a peer must wait: it is about the room, and the peer's requests
//!   for other rooms are welcome.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

/// The delay target: how long a request may wait for admission before
/// the wait counts as standing queue. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.361).
pub const DEFAULT_TARGET_MS: u64 = 500;

/// How long every wait must have stayed above the target before a queue
/// refuses. INVENTED, NOT FROM SPEC (decision mimid-1wgh.361).
pub const DEFAULT_INTERVAL_MS: u64 = 2_000;

/// The requests of one peer the hub works on at once; the rest wait.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.361).
pub const DEFAULT_PEER_IN_FLIGHT: usize = 32;

/// The most requests of one peer waiting at once, past which one is
/// refused whatever the delay: a ceiling against memory exhaustion.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.361).
pub const DEFAULT_PEER_WAITING: usize = 4_096;

/// The most write requests holding or waiting for one room at once, past
/// which one is refused whatever the delay. Each holds its body, at most
/// [`crate::http::MAX_BODY_LEN`]. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.361).
pub const DEFAULT_ROOM_WAITING: usize = 1_024;

/// The requests of one local account the hub works on at once over the
/// live stream; the rest wait. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.361, notes; bead mimid-1wgh.6.95): a person's client sends
/// one or two at a time, a few more while it catches up after being
/// offline; eight leaves that room and keeps one account to a small share
/// of the store writer.
pub const DEFAULT_ACCOUNT_IN_FLIGHT: usize = 8;

/// The live connections one local account may hold beyond two per
/// bound client ([`account_connection_cap`]; bead mimid-hehk.299).
/// INVENTED, NOT FROM SPEC: one more device's pair, so that a device not
/// yet bound (it binds at its first `PublishKeyPackage`) can open its
/// subscribed and its bulk connection, an account with no bound client
/// among them.
pub const ACCOUNT_CONNECTION_SLACK: usize = 2;

/// The most live connections a local account with `bound_clients` bound
/// clients may hold at once: a subscribed and a bulk connection per
/// client (decision mimid-1wgh.184), plus [`ACCOUNT_CONNECTION_SLACK`].
/// Computed at each hello from the clients bound then (bead
/// mimid-hehk.299).
#[must_use]
pub fn account_connection_cap(bound_clients: u64) -> usize {
    usize::try_from(bound_clients)
        .unwrap_or(usize::MAX)
        .saturating_mul(2)
        .saturating_add(ACCOUNT_CONNECTION_SLACK)
}

/// The least `Retry-After` given, in seconds; the one given is drawn from
/// `[retry_after_s, 2 × retry_after_s]`. INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.361).
pub const DEFAULT_RETRY_AFTER_S: u64 = 2;

/// The most peers, and the most local accounts, whose queues are kept
/// while idle. INVENTED, NOT FROM SPEC.
pub const MAX_TRACKED_PEERS: usize = 10_000;

/// The longest `Retry-After` the penalty box gives, in seconds. INVENTED,
/// NOT FROM SPEC (decision mimid-1wgh.361).
pub const MAX_PENALTY_RETRY_AFTER_S: u64 = 600;

/// How long a peer must go without a violation for its violations to be
/// forgotten, in milliseconds. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.361).
pub const PENALTY_DECAY_MS: u64 = 10 * 60 * 1000;

/// How long after a refusal a peer's requests are refused without
/// counting as violations, in milliseconds: they may have been sent
/// before the refusal reached the peer. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.361).
pub const VIOLATION_GRACE_MS: u64 = 1_000;

/// The admission limits, every one of them overridable in `[admission]`
/// (`crate::config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionLimits {
    /// [`DEFAULT_TARGET_MS`].
    pub target: Duration,
    /// [`DEFAULT_INTERVAL_MS`].
    pub interval: Duration,
    /// [`DEFAULT_PEER_IN_FLIGHT`].
    pub peer_in_flight: usize,
    /// [`DEFAULT_PEER_WAITING`].
    pub peer_waiting: usize,
    /// [`DEFAULT_ROOM_WAITING`].
    pub room_waiting: usize,
    /// [`DEFAULT_ACCOUNT_IN_FLIGHT`].
    pub account_in_flight: usize,
    /// The most requests of one local account waiting at once, past
    /// which one is refused whatever the delay; `None` (the default) for
    /// [`Accounts::account_waiting`]'s computed ceiling (bead
    /// mimid-hehk.299).
    pub account_waiting: Option<usize>,
    /// [`DEFAULT_RETRY_AFTER_S`].
    pub retry_after_s: u64,
}

impl Default for AdmissionLimits {
    fn default() -> Self {
        Self {
            target: Duration::from_millis(DEFAULT_TARGET_MS),
            interval: Duration::from_millis(DEFAULT_INTERVAL_MS),
            peer_in_flight: DEFAULT_PEER_IN_FLIGHT,
            peer_waiting: DEFAULT_PEER_WAITING,
            room_waiting: DEFAULT_ROOM_WAITING,
            account_in_flight: DEFAULT_ACCOUNT_IN_FLIGHT,
            account_waiting: None,
            retry_after_s: DEFAULT_RETRY_AFTER_S,
        }
    }
}

/// A refusal: how many seconds the requester is told to wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    /// The `Retry-After` delay, in whole seconds.
    pub retry_after_s: u64,
    /// The request was a violation of the penalty box: an authenticated
    /// peer came back before it was told to. Its connection is closed
    /// (`crate::connections`; decision mimid-1wgh.365).
    pub violation: bool,
}

impl Refused {
    /// A refusal with a `Retry-After` of `retry_after_s`, not a
    /// violation.
    #[must_use]
    pub fn after(retry_after_s: u64) -> Self {
        Self {
            retry_after_s,
            violation: false,
        }
    }
}

/// A `Retry-After` in whole seconds drawn uniformly from
/// `[base, 2 × base)` (at least 1): jitter over one base, so that
/// requesters refused at once do not return at once. Without randomness,
/// `base`.
///
/// The draw is the jitter of mimid-agent-core's `backoff::jitter`, copied
/// rather than shared: mimid-server does not depend on the agent's
/// crates, and the function is a few lines. That one draws from
/// `[delay / 2, delay]`; this one from `[base, 2 × base)`, so that a
/// refusal is never shorter than the base and the penalty box's doubled
/// bases give strictly longer waits.
#[must_use]
pub fn retry_after(base: u64) -> u64 {
    let base = base.max(1);
    let Ok(bytes) = mimi_mls::label::random_array::<4>() else {
        return base;
    };
    base.saturating_add(u64::from(u32::from_le_bytes(bytes)) % base)
}

/// The least `Retry-After`, in seconds, given to a submitMessage retry
/// that arrives while its first copy's write is queued and not yet
/// committed (bead mimid-1wgh.6.94): a group commit takes milliseconds,
/// so one second finds the logged answer. INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.361, notes). Not overridable: it is about the
/// store's commit, not a limit.
pub const IN_FLIGHT_RETRY_AFTER_S: u64 = 1;

/// The `Retry-After` of a retry refused because its first copy is not
/// yet committed: drawn uniformly from the whole seconds of
/// `[IN_FLIGHT_RETRY_AFTER_S, 2 × IN_FLIGHT_RETRY_AFTER_S]`, 1 or 2.
/// Both ends are included, unlike [`retry_after`]'s draw: with whole
/// seconds and a base of 1, `[1, 2)` would hold one value and no jitter.
#[must_use]
pub fn in_flight_retry_after() -> u64 {
    let base = IN_FLIGHT_RETRY_AFTER_S.max(1);
    let Ok(bytes) = mimi_mls::label::random_array::<4>() else {
        return base;
    };
    base.saturating_add(u64::from(u32::from_le_bytes(bytes)) % (base + 1))
}

/// The `Retry-After` of a peer's `violations`-th violation: the base
/// `retry_after_s` doubled once per violation, jittered as
/// [`retry_after`], at most [`MAX_PENALTY_RETRY_AFTER_S`].
#[must_use]
pub fn penalty_retry_after(retry_after_s: u64, violations: u32) -> u64 {
    let base = retry_after_s
        .max(1)
        .saturating_mul(1_u64 << violations.min(32))
        .min(MAX_PENALTY_RETRY_AFTER_S);
    retry_after(base).min(MAX_PENALTY_RETRY_AFTER_S)
}

/// CoDel's state for one queue.
#[derive(Debug, Default)]
struct Delay {
    /// When the waits seen will have been above the target for an
    /// interval, if they are now.
    above_until: Option<Instant>,
    /// The waits have been above the target for an interval.
    over_target: bool,
}

/// One waiting place: its count of waiting requests and its delay state.
#[derive(Debug, Default)]
pub struct Queue {
    waiting: AtomicUsize,
    delay: Mutex<Delay>,
}

/// A request's place in a [`Queue`] while it waits.
#[derive(Debug)]
pub struct Waiting<'a> {
    queue: &'a Queue,
    since: Instant,
}

impl Queue {
    fn delay(&self) -> std::sync::MutexGuard<'_, Delay> {
        self.delay.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A request arrives: its place in the queue, or the refusal if the
    /// queue is over its target or its `ceiling`. Costs no I/O.
    pub fn arrive(&self, ceiling: usize, limits: &AdmissionLimits) -> Result<Waiting<'_>, Refused> {
        let refused = Refused::after(retry_after(limits.retry_after_s));
        let waiting = self.waiting.load(Ordering::Acquire);
        {
            let mut delay = self.delay();
            if waiting == 0 {
                // An empty queue has no standing delay.
                *delay = Delay::default();
            } else if delay.over_target {
                return Err(refused);
            }
        }
        self.waiting
            .try_update(Ordering::AcqRel, Ordering::Acquire, |waiting| {
                (waiting < ceiling).then_some(waiting + 1)
            })
            .map_err(|_| refused)?;
        Ok(Waiting {
            queue: self,
            since: Instant::now(),
        })
    }
}

impl Waiting<'_> {
    /// The request's turn has come: it may do its work, or, if the queue
    /// is over its target and this request waited longer than the
    /// target, it is refused instead.
    pub fn admitted(self, limits: &AdmissionLimits) -> Result<(), Refused> {
        let now = Instant::now();
        let waited = now.saturating_duration_since(self.since);
        let mut delay = self.queue.delay();
        if waited < limits.target {
            *delay = Delay::default();
            return Ok(());
        }
        match delay.above_until {
            None => delay.above_until = Some(now + limits.interval),
            Some(until) if now >= until => delay.over_target = true,
            Some(_) => {}
        }
        if delay.over_target {
            Err(Refused::after(retry_after(limits.retry_after_s)))
        } else {
            Ok(())
        }
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.queue.waiting.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One peer's or one account's admission: its places in the hub and the
/// queue for them.
#[derive(Debug)]
struct Gate {
    places: Arc<Semaphore>,
    queue: Queue,
}

impl Gate {
    fn new(places: usize) -> Self {
        Self {
            places: Arc::new(Semaphore::new(places)),
            queue: Queue::default(),
        }
    }

    /// Waits for one of the gate's places: the place, or the refusal if
    /// the queue is over its target or holds `ceiling` already.
    async fn enter(&self, ceiling: usize, limits: &AdmissionLimits) -> Result<Place, Refused> {
        let waiting = self.queue.arrive(ceiling, limits)?;
        let permit = Arc::clone(&self.places)
            .acquire_owned()
            .await
            .map_err(|_| Refused::after(retry_after(limits.retry_after_s)))?;
        waiting.admitted(limits)?;
        Ok(Place(permit))
    }
}

/// Keeps the gate of `key` in `gates`, made with `places` if new, first
/// dropping the idle ones when there are [`MAX_TRACKED_PEERS`].
fn gate_of<K: std::hash::Hash + Eq>(
    gates: &Mutex<HashMap<K, Arc<Gate>>>,
    key: K,
    places: impl FnOnce() -> usize,
) -> Arc<Gate> {
    let mut gates = gates.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(gate) = gates.get(&key) {
        return Arc::clone(gate);
    }
    if gates.len() >= MAX_TRACKED_PEERS {
        // Only idle gates: none is waiting or holding a place.
        gates.retain(|_, gate| Arc::strong_count(gate) > 1);
    }
    let gate = Arc::new(Gate::new(places()));
    gates.insert(key, Arc::clone(&gate));
    gate
}

/// An authenticated peer's standing in the penalty box.
#[derive(Debug, Clone, Default)]
struct Standing {
    /// When the peer was last told to come back, and when to.
    refused_at: Option<Instant>,
    come_back_at: Option<Instant>,
    /// Violations since the last [`PENALTY_DECAY_MS`] without one.
    violations: u32,
    last_violation: Option<Instant>,
    /// The client certificate's key id it last authenticated with, if it
    /// used one.
    certificate: Option<String>,
    /// Its refusals in the last [`crate::connections::REFUSAL_WINDOW_S`]
    /// seconds, for the admin view.
    refusals: crate::connections::Recent,
}

/// What the admin view (`views peers`, bead mimid-1wgh.6.92) reads of an
/// authenticated peer the penalty box knows: one refused at least once.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerPenalty {
    /// The authenticated domain.
    pub domain: String,
    /// Violations since the last [`PENALTY_DECAY_MS`] without one.
    pub violations: u32,
    /// How long until the peer may come back, in milliseconds; 0 if it
    /// may now.
    pub remaining_ms: u64,
    /// Its refusals in the last [`crate::connections::REFUSAL_WINDOW_S`]
    /// seconds.
    pub refusals: u32,
}

/// Who a request is from, as far as admission is concerned.
#[derive(Debug, Clone, Copy)]
pub enum Source<'a> {
    /// Authenticated by `crate::provider_auth`: the domain, and the key
    /// id of the client certificate when one authenticated it.
    Authenticated {
        /// The authenticated domain.
        domain: &'a str,
        /// The certificate's key id, for a certificate mechanism.
        certificate: Option<&'a str>,
    },
    /// Only the `From` header's claim.
    Claimed(&'a str),
}

/// A monotonic clock for the penalty box, injectable for tests.
pub type Now = Arc<dyn Fn() -> Instant + Send + Sync>;

/// The peers' admission, shared by every protocol request.
pub struct Peers {
    limits: AdmissionLimits,
    gates: Mutex<HashMap<(bool, String), Arc<Gate>>>,
    standings: Mutex<HashMap<String, Standing>>,
    now: Now,
    epoch: Instant,
    connections: Arc<crate::connections::Connections>,
    /// `[admission] blocked_peers`.
    blocked: std::collections::BTreeSet<String>,
}

impl std::fmt::Debug for Peers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peers")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// A peer's or an account's place in the hub, held while its request is
/// worked on.
#[derive(Debug)]
pub struct Place(#[allow(dead_code, reason = "held for its drop")] OwnedSemaphorePermit);

impl Peers {
    /// Admission under `limits`.
    #[must_use]
    pub fn new(limits: AdmissionLimits) -> Self {
        Self {
            limits,
            gates: Mutex::new(HashMap::new()),
            standings: Mutex::new(HashMap::new()),
            now: Arc::new(Instant::now),
            epoch: Instant::now(),
            connections: Arc::new(crate::connections::Connections::new(
                crate::connections::ConnectionLimits {
                    retry_after_s: limits.retry_after_s,
                    ..crate::connections::ConnectionLimits::default()
                },
            )),
            blocked: std::collections::BTreeSet::new(),
        }
    }

    /// The same, refusing every request whose `From` names a domain in
    /// `blocked` (`[admission] blocked_peers`; decision mimid-1wgh.365).
    /// Blocking is the operator's decision only: nothing here blocks a
    /// peer by itself.
    #[must_use]
    pub fn with_blocked(mut self, blocked: std::collections::BTreeSet<String>) -> Self {
        self.blocked = blocked;
        self
    }

    /// Whether the operator blocked `domain`.
    #[must_use]
    pub fn is_blocked(&self, domain: &str) -> bool {
        self.blocked.contains(domain)
    }

    /// The domains the operator blocked, in order.
    #[must_use]
    pub fn blocked(&self) -> &std::collections::BTreeSet<String> {
        &self.blocked
    }

    /// The same, with the penalty box reading `now` for the time: for a
    /// test that moves it on rather than waits.
    #[must_use]
    pub fn with_clock(mut self, now: Now) -> Self {
        self.epoch = now();
        self.now = now;
        self
    }

    /// The same, with `connections` the protocol listener's: the
    /// connections a boxed peer's violations close and whose number its
    /// record caps (decision mimid-1wgh.365). Without it, a set of its own
    /// under [`crate::connections::ConnectionLimits::default`].
    #[must_use]
    pub fn with_connections(mut self, connections: Arc<crate::connections::Connections>) -> Self {
        self.connections = connections;
        self
    }

    /// The protocol listener's connections.
    #[must_use]
    pub fn connections(&self) -> &Arc<crate::connections::Connections> {
        &self.connections
    }

    fn second(&self) -> u64 {
        (self.now)().saturating_duration_since(self.epoch).as_secs()
    }

    /// The most connections the authenticated peer `domain` may hold, if
    /// it has violations on record: [`crate::connections::ConnectionLimits::boxed_peer_connections`]
    /// until they are forgotten, else no cap.
    #[must_use]
    pub fn connection_cap(&self, domain: &str) -> Option<usize> {
        let now = (self.now)();
        let standings = self.standings();
        let standing = standings.get(domain)?;
        let recent = standing.last_violation.is_some_and(|last| {
            now.saturating_duration_since(last) < Duration::from_millis(PENALTY_DECAY_MS)
        });
        (standing.violations > 0 && recent)
            .then_some(self.connections.limits().boxed_peer_connections)
    }

    /// Counts a refusal of the authenticated peer `domain` that admission
    /// did not make (its connection cap), for the admin view.
    pub fn note_refusal(&self, domain: &str) {
        let second = self.second();
        if let Some(standing) = self.standings().get_mut(domain) {
            standing.refusals.record(second);
        }
    }

    /// The limits in force.
    #[must_use]
    pub fn limits(&self) -> &AdmissionLimits {
        &self.limits
    }

    fn gate(&self, authenticated: bool, domain: &str) -> Arc<Gate> {
        gate_of(&self.gates, (authenticated, domain.to_owned()), || {
            self.limits.peer_in_flight
        })
    }

    fn standings(&self) -> std::sync::MutexGuard<'_, HashMap<String, Standing>> {
        self.standings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for one of the source's places in the hub: the place, or the
    /// refusal. A refusal costs no I/O. An authenticated peer in the
    /// penalty box is refused before it waits.
    pub async fn enter(&self, source: Source<'_>) -> Result<Place, Refused> {
        let (authenticated, domain, certificate) = match source {
            Source::Authenticated {
                domain,
                certificate,
            } => {
                self.check_box(domain, certificate)?;
                (true, domain, certificate)
            }
            Source::Claimed(domain) => (false, domain, None),
        };
        let gate = self.gate(authenticated, domain);
        let admitted = gate.enter(self.limits.peer_waiting, &self.limits).await;
        if let (Err(refused), true) = (&admitted, authenticated) {
            self.told(domain, *refused, certificate);
        }
        admitted
    }

    /// The penalty box's verdict on an authenticated request from
    /// `domain`: a refusal if it came back before it was told to.
    fn check_box(&self, domain: &str, certificate: Option<&str>) -> Result<(), Refused> {
        let now = (self.now)();
        let mut standings = self.standings();
        let Some(standing) = standings.get_mut(domain) else {
            return Ok(());
        };
        if let Some(certificate) = certificate {
            standing.certificate = Some(certificate.to_owned());
        }
        if standing.last_violation.is_some_and(|last| {
            now.saturating_duration_since(last) >= Duration::from_millis(PENALTY_DECAY_MS)
        }) {
            standing.violations = 0;
            standing.last_violation = None;
        }
        let Some(come_back_at) = standing.come_back_at.filter(|at| now < *at) else {
            return Ok(());
        };
        let in_grace = standing.refused_at.is_some_and(|at| {
            now.saturating_duration_since(at) < Duration::from_millis(VIOLATION_GRACE_MS)
        });
        standing.refusals.record(self.second());
        if in_grace {
            let remaining = come_back_at.saturating_duration_since(now);
            return Err(Refused::after(remaining.as_secs().max(1)));
        }
        standing.violations = standing.violations.saturating_add(1);
        standing.last_violation = Some(now);
        let retry_after_s = penalty_retry_after(self.limits.retry_after_s, standing.violations);
        standing.come_back_at = Some(now + Duration::from_secs(retry_after_s));
        tracing::debug!(
            peer = domain,
            violations = standing.violations,
            retry_after_s,
            "peer came back before its Retry-After; refused with a longer one"
        );
        Err(Refused {
            retry_after_s,
            violation: true,
        })
    }

    /// Records that the authenticated peer `domain` was refused with
    /// `refused`, and the certificate it authenticated with: a request
    /// before then is a violation.
    fn told(&self, domain: &str, refused: Refused, certificate: Option<&str>) {
        let now = (self.now)();
        let mut standings = self.standings();
        if standings.len() >= MAX_TRACKED_PEERS && !standings.contains_key(domain) {
            standings.retain(|_, standing| {
                standing.violations > 0 || standing.come_back_at.is_some_and(|at| now < at)
            });
        }
        let second = self.second();
        let standing = standings.entry(domain.to_owned()).or_default();
        standing.refusals.record(second);
        standing.refused_at = Some(now);
        if let Some(certificate) = certificate {
            standing.certificate = Some(certificate.to_owned());
        }
        standing.come_back_at = Some(now + Duration::from_secs(refused.retry_after_s));
    }

    /// The refusal for a request from `domain` presenting the client
    /// certificate whose key id is `certificate`, if that domain is in
    /// the penalty box and last authenticated with that certificate: for
    /// `crate::provider_auth::check` to answer before it reads the body.
    /// Presenting the certificate in the TLS handshake proves its key, so
    /// this cannot be had by claiming the domain. Counts as a violation.
    pub fn boxed_certificate(&self, domain: &str, certificate: &str) -> Option<Refused> {
        let known = self
            .standings()
            .get(domain)
            .is_some_and(|standing| standing.certificate.as_deref() == Some(certificate));
        if !known {
            return None;
        }
        self.check_box(domain, Some(certificate)).err()
    }

    /// Every peer in the penalty box: violations and the time until it
    /// may come back, by domain.
    #[must_use]
    pub fn penalties(&self) -> Vec<PeerPenalty> {
        let now = (self.now)();
        let second = self.second();
        let mut penalties: Vec<PeerPenalty> = self
            .standings()
            .iter()
            .map(|(domain, standing)| PeerPenalty {
                domain: domain.clone(),
                violations: standing.violations,
                remaining_ms: standing.come_back_at.map_or(0, |at| {
                    u64::try_from(at.saturating_duration_since(now).as_millis()).unwrap_or(u64::MAX)
                }),
                refusals: standing.refusals.count(second),
            })
            .collect();
        penalties.sort_by(|a, b| a.domain.cmp(&b.domain));
        penalties
    }
}

/// The local accounts' admission on the live stream (bead
/// mimid-1wgh.6.95; see the module documentation): a queue per account,
/// no penalty box, and the account's live connections.
pub struct Accounts {
    limits: AdmissionLimits,
    /// `[admission.accounts]`: places by user URI, for an account that
    /// needs more (or fewer) than [`AdmissionLimits::account_in_flight`].
    places_by_user: BTreeMap<String, usize>,
    gates: Mutex<HashMap<String, Arc<Gate>>>,
    /// The open live connections, by account id; an account's entry goes
    /// when its last connection does.
    live: Mutex<HashMap<String, Live>>,
}

/// One account's open live connections.
#[derive(Debug, Default)]
struct Live {
    /// The id the next connection gets: ids rise, so the smallest open is
    /// the oldest.
    next: u64,
    /// The cap computed at the latest hello.
    cap: usize,
    /// Each open connection's signal to close, by id.
    open: BTreeMap<u64, oneshot::Sender<()>>,
}

/// A live connection counted in its account's cap
/// ([`Accounts::open_connection`]); dropping it uncounts it.
#[derive(Debug)]
pub struct LiveConnection {
    accounts: Arc<Accounts>,
    account_id: String,
    id: u64,
    closed: oneshot::Receiver<()>,
}

impl LiveConnection {
    /// Resolves once a newer connection of the account, past its cap,
    /// took this one's place: the connection is then to close. Not to be
    /// awaited again once it has resolved.
    pub async fn superseded(&mut self) {
        // The sender goes only by being sent on, or with `Accounts`.
        let _ = (&mut self.closed).await;
    }
}

impl Drop for LiveConnection {
    fn drop(&mut self) {
        let mut live = self.accounts.live();
        if let Some(account) = live.get_mut(&self.account_id) {
            account.open.remove(&self.id);
            if account.open.is_empty() {
                live.remove(&self.account_id);
            }
        }
    }
}

impl std::fmt::Debug for Accounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Accounts")
            .field("limits", &self.limits)
            .field("places_by_user", &self.places_by_user)
            .finish_non_exhaustive()
    }
}

impl Accounts {
    /// Admission under `limits`.
    #[must_use]
    pub fn new(limits: AdmissionLimits) -> Self {
        Self {
            limits,
            places_by_user: BTreeMap::new(),
            gates: Mutex::new(HashMap::new()),
            live: Mutex::new(HashMap::new()),
        }
    }

    fn live(&self) -> std::sync::MutexGuard<'_, HashMap<String, Live>> {
        // Each change under the lock is one insert or remove.
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts a new live connection of the account `account_id`, whose
    /// user has `bound_clients` clients bound, and, while the account
    /// then holds more than [`account_connection_cap`] of
    /// `bound_clients`, tells its oldest to close
    /// ([`LiveConnection::superseded`]): never the new one, since the cap
    /// is at least [`ACCOUNT_CONNECTION_SLACK`]. Returns how many it told.
    pub fn open_connection(
        self: &Arc<Self>,
        account_id: &str,
        bound_clients: u64,
    ) -> (LiveConnection, usize) {
        let cap = account_connection_cap(bound_clients);
        let (close, closed) = oneshot::channel();
        let mut live = self.live();
        let account = live.entry(account_id.to_owned()).or_default();
        account.cap = cap;
        let id = account.next;
        account.next += 1;
        account.open.insert(id, close);
        let mut superseded = 0;
        while account.open.len() > cap {
            if let Some((_, oldest)) = account.open.pop_first() {
                // Gone already if that connection is closing anyway.
                let _ = oldest.send(());
                superseded += 1;
            }
        }
        drop(live);
        (
            LiveConnection {
                accounts: Arc::clone(self),
                account_id: account_id.to_owned(),
                id,
                closed,
            },
            superseded,
        )
    }

    /// The most requests of `account_id` waiting at once:
    /// [`AdmissionLimits::account_waiting`] if set, else the account's
    /// connection cap at its latest hello times
    /// `mimid_live::MAX_OUTSTANDING`, the requests each of its
    /// connections may have outstanding (bead mimid-hehk.299).
    #[must_use]
    pub fn account_waiting(&self, account_id: &str) -> usize {
        self.limits.account_waiting.unwrap_or_else(|| {
            self.live()
                .get(account_id)
                .map_or(ACCOUNT_CONNECTION_SLACK, |live| live.cap)
                .saturating_mul(mimid_live::MAX_OUTSTANDING)
        })
    }

    /// The same, giving the account of each user URI in `places` that
    /// many places instead of [`AdmissionLimits::account_in_flight`]: a
    /// bot that posts to many rooms at once, say. A count of 0 is taken
    /// as 1.
    #[must_use]
    pub fn with_places_by_user(mut self, places: BTreeMap<String, usize>) -> Self {
        self.places_by_user = places;
        self
    }

    /// The limits in force.
    #[must_use]
    pub fn limits(&self) -> &AdmissionLimits {
        &self.limits
    }

    /// Waits for one of the places of the account `account_id`, whose
    /// user is `user`: the place, or the refusal. A refusal costs no
    /// I/O.
    pub async fn enter(&self, account_id: &str, user: &str) -> Result<Place, Refused> {
        let gate = gate_of(&self.gates, account_id.to_owned(), || {
            self.places_by_user
                .get(user)
                .copied()
                .unwrap_or(self.limits.account_in_flight)
                .max(1)
        });
        gate.enter(self.account_waiting(account_id), &self.limits)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_stays_within_its_bounds_and_varies() {
        let draws: Vec<u64> = (0..200).map(|_| retry_after(4)).collect();
        assert!(draws.iter().all(|draw| (4..8).contains(draw)), "{draws:?}");
        assert!(draws.iter().any(|draw| *draw != draws[0]));
        assert_eq!(retry_after(0), 1);
    }

    /// Bead mimid-1wgh.6.94: 1 or 2 seconds, both drawn.
    #[test]
    fn an_in_flight_retry_is_told_one_or_two_seconds() {
        let draws: Vec<u64> = (0..200).map(|_| in_flight_retry_after()).collect();
        assert!(draws.iter().all(|draw| (1..=2).contains(draw)), "{draws:?}");
        assert!(draws.contains(&1) && draws.contains(&2), "{draws:?}");
    }

    #[test]
    fn penalties_double_and_stop_at_the_cap() {
        for violations in 1..=6 {
            let base = 2 << violations;
            let got = penalty_retry_after(2, violations);
            assert!((base..2 * base).contains(&got), "{violations}: {got}");
        }
        assert_eq!(penalty_retry_after(2, 40), MAX_PENALTY_RETRY_AFTER_S);
    }

    fn limits(target_ms: u64, interval_ms: u64) -> AdmissionLimits {
        AdmissionLimits {
            target: Duration::from_millis(target_ms),
            interval: Duration::from_millis(interval_ms),
            ..AdmissionLimits::default()
        }
    }

    /// The certificate a boxed peer authenticated with is recognised
    /// before its body is read; any other certificate, or the same one
    /// claiming another domain, is not.
    #[tokio::test]
    async fn a_boxed_peer_is_known_by_its_certificate_only() {
        let peers = Peers::new(AdmissionLimits {
            peer_waiting: 0,
            ..AdmissionLimits::default()
        });
        let source = Source::Authenticated {
            domain: "b.example",
            certificate: Some("sha256:aa"),
        };
        assert!(peers.enter(source).await.is_err(), "no room to wait");
        assert!(peers.boxed_certificate("b.example", "sha256:aa").is_some());
        assert!(peers.boxed_certificate("b.example", "sha256:bb").is_none());
        assert!(peers.boxed_certificate("c.example", "sha256:aa").is_none());
    }

    /// Bead mimid-1wgh.6.95: an account with its places taken and its
    /// waiting ceiling reached is refused; another account is let in, and
    /// a user given more places has them.
    #[tokio::test]
    async fn an_account_over_its_limit_is_refused_and_another_is_not() {
        use std::future::Future;

        let accounts = Accounts::new(AdmissionLimits {
            account_in_flight: 1,
            account_waiting: Some(1),
            ..AdmissionLimits::default()
        })
        .with_places_by_user(BTreeMap::from([("mimi://a.example/u/bot".to_owned(), 3)]));
        let place = accounts
            .enter("A", "mimi://a.example/u/alice")
            .await
            .unwrap();
        let waiting = accounts.enter("A", "mimi://a.example/u/alice");
        tokio::pin!(waiting);
        std::future::poll_fn(|context| {
            assert!(waiting.as_mut().poll(context).is_pending(), "it waits");
            std::task::Poll::Ready(())
        })
        .await;
        let refused = accounts
            .enter("A", "mimi://a.example/u/alice")
            .await
            .unwrap_err();
        assert!((2..4).contains(&refused.retry_after_s));
        let _other = accounts
            .enter("B", "mimi://a.example/u/carol")
            .await
            .unwrap();
        let mut bot = Vec::new();
        for _ in 0..3 {
            bot.push(accounts.enter("C", "mimi://a.example/u/bot").await.unwrap());
        }
        drop(place);
        waiting.await.unwrap();
    }

    /// Bead mimid-hehk.299: an account's connections past its cap tell
    /// the oldest to close, never the newest; another account's are not
    /// touched; the cap follows the bound clients at each hello; a closed
    /// connection is uncounted, and the account forgotten with its last.
    #[tokio::test]
    async fn past_its_connection_cap_an_account_closes_its_oldest() {
        let accounts = Arc::new(Accounts::new(AdmissionLimits::default()));
        let cap = account_connection_cap(1);
        assert_eq!(cap, 2 + ACCOUNT_CONNECTION_SLACK);
        let mut open: Vec<LiveConnection> = (0..cap)
            .map(|_| {
                let (connection, superseded) = accounts.open_connection("A", 1);
                assert_eq!(superseded, 0);
                connection
            })
            .collect();
        let (other, superseded) = accounts.open_connection("B", 0);
        assert_eq!(superseded, 0);
        let (newest, superseded) = accounts.open_connection("A", 1);
        assert_eq!(superseded, 1);
        open[0].superseded().await;
        let told = |connection: &mut LiveConnection| connection.closed.try_recv().is_ok();
        assert!(open[1..].iter_mut().all(|c| !told(c)), "only the oldest");
        let mut newest = newest;
        let mut other = other;
        assert!(!told(&mut newest) && !told(&mut other));
        // A second bound client: two more fit.
        drop(open.remove(0));
        open.push(newest);
        for _ in 0..2 {
            let (connection, superseded) = accounts.open_connection("A", 2);
            assert_eq!(superseded, 0);
            open.push(connection);
        }
        // Back to none bound: the next hello leaves the newest
        // `account_connection_cap(0)`, telling the rest.
        let (last, superseded) = accounts.open_connection("A", 0);
        assert_eq!(superseded, open.len() + 1 - account_connection_cap(0));
        drop((open, last, other));
        assert!(accounts.live().is_empty(), "nothing left behind");
    }

    /// Bead mimid-hehk.299: the waiting ceiling is the account's
    /// connection cap at its latest hello times `MAX_OUTSTANDING`, unless
    /// `account_waiting` sets one.
    #[test]
    fn the_waiting_ceiling_follows_the_connection_cap() {
        let accounts = Arc::new(Accounts::new(AdmissionLimits::default()));
        let outstanding = mimid_live::MAX_OUTSTANDING;
        assert_eq!(
            accounts.account_waiting("A"),
            ACCOUNT_CONNECTION_SLACK * outstanding
        );
        let (_first, _) = accounts.open_connection("A", 3);
        assert_eq!(accounts.account_waiting("A"), (3 * 2 + 2) * outstanding);
        let (_second, _) = accounts.open_connection("A", 5);
        assert_eq!(accounts.account_waiting("A"), (5 * 2 + 2) * outstanding);
        assert_eq!(
            accounts.account_waiting("B"),
            ACCOUNT_CONNECTION_SLACK * outstanding
        );
        let set = Accounts::new(AdmissionLimits {
            account_waiting: Some(7),
            ..AdmissionLimits::default()
        });
        assert_eq!(set.account_waiting("A"), 7);
    }

    /// Bead mimid-1wgh.6.95: a burst of one account's requests, many more
    /// than its places, queues and is taken as places free up.
    #[tokio::test]
    async fn an_accounts_draining_burst_is_not_refused() {
        let accounts = Arc::new(Accounts::new(AdmissionLimits {
            account_in_flight: 2,
            ..AdmissionLimits::default()
        }));
        // One bound client: 4 connections' worth of waiting, the 64.
        let (_live, _) = accounts.open_connection("A", 1);
        let tasks: Vec<_> = (0..64)
            .map(|_| {
                let accounts = Arc::clone(&accounts);
                tokio::spawn(async move {
                    let place = accounts.enter("A", "mimi://a.example/u/alice").await?;
                    tokio::task::yield_now().await;
                    drop(place);
                    Ok::<(), Refused>(())
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    }

    #[test]
    fn a_burst_under_the_ceiling_is_queued_not_refused() {
        let queue = Queue::default();
        let limits = limits(500, 2_000);
        let places: Vec<_> = (0..100)
            .map(|_| queue.arrive(1_000, &limits).unwrap())
            .collect();
        assert_eq!(queue.waiting.load(Ordering::Acquire), 100);
        for place in places {
            place.admitted(&limits).unwrap();
        }
        assert_eq!(queue.waiting.load(Ordering::Acquire), 0);
    }

    #[test]
    fn the_ceiling_refuses_whatever_the_delay() {
        let queue = Queue::default();
        let limits = limits(500, 2_000);
        let _held: Vec<_> = (0..3).map(|_| queue.arrive(3, &limits).unwrap()).collect();
        let refused = queue.arrive(3, &limits).unwrap_err();
        assert!((2..4).contains(&refused.retry_after_s));
    }

    #[test]
    fn waits_over_target_for_an_interval_refuse_until_the_queue_empties() {
        // A target and an interval of zero: every wait is over the
        // target, and the first such wait starts the interval, the
        // second ends it.
        let queue = Queue::default();
        let limits = limits(0, 0);
        let first = queue.arrive(100, &limits).unwrap();
        let second = queue.arrive(100, &limits).unwrap();
        let third = queue.arrive(100, &limits).unwrap();
        first.admitted(&limits).unwrap();
        assert!(second.admitted(&limits).is_err(), "over target now");
        // One still waits: an arrival is refused at once.
        assert!(queue.arrive(100, &limits).is_err());
        assert!(third.admitted(&limits).is_err());
        // The queue is empty: the next arrival starts afresh.
        let fresh = queue.arrive(100, &limits).unwrap();
        fresh.admitted(&limits).unwrap();
    }

    /// At MAX_TRACKED_PEERS, gate_of drops the idle gates and keeps one
    /// a caller still holds.
    #[test]
    fn the_gate_table_evicts_an_idle_entry_at_the_limit() {
        let cap = u32::try_from(MAX_TRACKED_PEERS).unwrap();
        let gates: Mutex<HashMap<u32, Arc<Gate>>> = Mutex::new(HashMap::new());
        let active = gate_of(&gates, 0, || 1);
        for i in 1..cap {
            drop(gate_of(&gates, i, || 1));
        }
        assert_eq!(gates.lock().unwrap().len(), MAX_TRACKED_PEERS);

        let new = gate_of(&gates, cap, || 1);
        let held = gates.lock().unwrap();
        assert_eq!(held.len(), 2);
        assert!(held.contains_key(&0), "the active gate is kept");
        assert!(held.contains_key(&cap), "the new gate is inserted");
        assert!(!held.contains_key(&1), "an idle gate is dropped");
        drop(held);
        drop((active, new));
    }

    /// At MAX_TRACKED_PEERS, the penalty box drops the idle standings
    /// for a newly refused peer and keeps one with a violation.
    #[test]
    fn the_penalty_box_evicts_an_idle_entry_at_the_limit() {
        let peers = Peers::new(AdmissionLimits::default());
        {
            let mut standings = peers.standings();
            for i in 0..MAX_TRACKED_PEERS - 1 {
                standings.insert(format!("idle{i}.example"), Standing::default());
            }
            standings.insert(
                "active.example".to_owned(),
                Standing {
                    violations: 1,
                    ..Standing::default()
                },
            );
        }
        assert_eq!(peers.standings().len(), MAX_TRACKED_PEERS);

        peers.told("new.example", Refused::after(2), None);
        let standings = peers.standings();
        assert_eq!(standings.len(), 2);
        assert!(standings.contains_key("active.example"));
        assert!(standings.contains_key("new.example"));
        assert!(!standings.contains_key("idle0.example"));
    }
}
