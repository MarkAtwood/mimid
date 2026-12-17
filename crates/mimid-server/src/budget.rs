//! One process-wide budget for accepted connections, computed from
//! `RLIMIT_NOFILE` (bead mimid-hehk.339).
//!
//! Every listener shares one [`ConnectionBudget`]: the protocol listener
//! (plain HTTP or TLS, including its `/mimid/live` WebSocket upgrades and
//! its asset server at `/assets/{blobId}`) and the local control listener.
//! A listener waits for room in the budget before it accepts, so the
//! connections it has accepted can never use every descriptor and leave
//! the process's own files and sockets without one.
//!
//! # The budget
//!
//! The soft `RLIMIT_NOFILE` is what the process may hold open. The budget
//! is that limit less the reserved descriptors:
//!
//! ```text
//! budget = soft_RLIMIT_NOFILE - reserved
//! reserved = max(64, soft_RLIMIT_NOFILE / 8) + one per configured peer
//! ```
//!
//! Both formulas are INVENTED, NOT FROM SPEC. The reserve keeps
//! descriptors for what the process opens for itself, which the budget
//! does not meter:
//!
//! - SQLite's five connections (one writer and four readers), each with
//!   the database, its `-wal` and its `-shm` file: 15 descriptors;
//! - blob files, one per upload or asset response in flight, and the
//!   temporary files and directory sync of an upload;
//! - outgoing peer connections: one fanout worker per configured peer,
//!   directory, key-material and `proxyDownload` requests, and the DNS
//!   resolver; one descriptor per configured peer is added to the
//!   reserve for these;
//! - the runtime's own descriptors (epoll, eventfd, signalfd), standard
//!   streams, telemetry export, and room for a burst of the above.
//!
//! The eighth of the limit scales the reserve with the number of
//! connections admitted: a connection may fetch an asset or ask a peer,
//! so more connections can mean more of these files at once. The fixed
//! minimum covers a small server, whose own files do not shrink with
//! its limit.
//!
//! A limit that is infinite (`RLIM_INFINITY`) has no number to compute
//! from, so the budget is [`INFINITE_RLIMIT_CONNECTION_BUDGET`] (4096),
//! INVENTED, NOT FROM SPEC: a bound is still needed, since a flood of
//! connections costs memory and peer work even when descriptors do not
//! run out, and 4096 is a common server default. An operator who wants
//! another number sets a finite `RLIMIT_NOFILE`.
//!
//! The budget is recomputed when a connection is admitted and at least
//! once a second while a listener waits for room, so a `prlimit` from
//! outside takes effect while the process runs. Lowering it below the
//! number of open connections refuses new ones until enough close; it
//! never closes an existing one.
//!
//! # Refusing and pausing
//!
//! At the budget a listener stops calling `accept`: the pending
//! connection stays in the kernel's queue, and the listener waits on a
//! notification that a connection ended. It does not close the
//! connection, and it does not spin. The existing pause after an
//! `EMFILE`/`ENFILE` accept failure ([`crate::net::accept`]) is unchanged
//! and still covers descriptors the budget cannot see.
//!
//! # Fairness
//!
//! The budget is shared, and no one source may take all of it. A source
//! may hold at most all but one of the general slots; the last is for
//! another source. The per-source limits of [`crate::connections`] apply
//! as well, normally much lower. This is not a fair-share guarantee
//! among many sources: two sources can still fill the budget between
//! them.
//!
//! The local control listener has up to two slots of its own, so a
//! flood of protocol connections cannot lock the operator out of
//! `mimid admin`. Local connections may use the rest of the budget
//! when it is free, and are not limited per source: their boundary is
//! loopback.
//!
//! # Limitations
//!
//! - The reserve is a heuristic, not a measurement. Enough simultaneous
//!   asset streams, uploads or proxy downloads can still exhaust the
//!   descriptors; the budget only guarantees that accepted connections
//!   themselves leave the reserve alone.
//! - Outgoing peer connections, SQLite and blob files are reserved for,
//!   not admitted by, this budget. An operator with many peers should
//!   raise `RLIMIT_NOFILE`; the reserve grows by one per configured
//!   peer.
//! - An `RLIMIT_NOFILE` at or below the reserve leaves a budget of
//!   zero, and the listeners accept nothing: the process's own files
//!   come first.
//! - The one-slot-per-other-source rule leaves one slot, not a share: a
//!   source that reconnects quickly can take it again.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustix::process::{Resource, Rlimit, getrlimit};
use tokio::sync::Notify;

use crate::connections::SourceAddr;

/// The least the reserve is, whatever the limit. INVENTED, NOT FROM
/// SPEC: see the [module documentation](self) for what it covers.
pub const MIN_RESERVED_DESCRIPTORS: usize = 64;

/// The budget when `RLIMIT_NOFILE` is infinite. INVENTED, NOT FROM SPEC:
/// a bound is still needed without a descriptor limit, and 4096 is a
/// common server default.
pub const INFINITE_RLIMIT_CONNECTION_BUDGET: usize = 4096;

/// How often a listener waiting at the budget re-reads `RLIMIT_NOFILE`,
/// so a change made with `prlimit` takes effect without a connection
/// ending. INVENTED, NOT FROM SPEC.
pub const RLIMIT_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// The share of a finite limit reserved for the process's own files:
/// one eighth. INVENTED, NOT FROM SPEC.
const RESERVED_DIVISOR: usize = 8;

/// The most slots the local control listener keeps for itself. INVENTED,
/// NOT FROM SPEC: enough for `mimid admin` and a second look, without
/// taking a meaningful share of a small budget.
const LOCAL_RESERVED: usize = 2;

/// A process's `RLIMIT_NOFILE`, read when the budget needs it.
type RlimitSource = Arc<dyn Fn() -> Rlimit + Send + Sync>;

/// Which listener a connection was accepted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionKind {
    /// The protocol listener: the source limits of
    /// [`crate::connections`] and the general budget.
    General,
    /// The local control listener: the budget's reserved slots and, when
    /// free, the rest.
    Local,
}

#[derive(Debug)]
struct BudgetState {
    /// The most accepted connections, all listeners together.
    limit: usize,
    /// What [`ConnectionBudget::reserved`] reports.
    reserved: usize,
    /// Accepted connections holding a permit, both kinds.
    used: usize,
    /// Of `used`, those on the protocol listener.
    general_used: usize,
    /// General connections by source, for the one-slot-for-others rule.
    sources: HashMap<SourceAddr, usize>,
}

impl BudgetState {
    fn new(limit: usize, reserved: usize) -> Self {
        Self {
            limit,
            reserved,
            used: 0,
            general_used: 0,
            sources: HashMap::new(),
        }
    }
}

/// The process's accepted-connection budget, shared by every listener.
///
/// Make one with [`ConnectionBudget::from_rlimit`] and pass it to
/// [`crate::net::serve`] and [`crate::net::serve_local`].
pub struct ConnectionBudget {
    state: Mutex<BudgetState>,
    changed: Notify,
    /// `None` for a fixed budget made by [`ConnectionBudget::with_limit`].
    rlimit: Option<RlimitSource>,
    /// One per configured peer, added to the reserve.
    extra_reserve: usize,
}

impl std::fmt::Debug for ConnectionBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state();
        f.debug_struct("ConnectionBudget")
            .field("limit", &state.limit)
            .field("reserved", &state.reserved)
            .field("used", &state.used)
            .field("general_used", &state.general_used)
            .finish_non_exhaustive()
    }
}

impl ConnectionBudget {
    /// The budget for this process, from its soft `RLIMIT_NOFILE`, with
    /// no extra reserve for configured peers.
    #[must_use]
    pub fn from_rlimit() -> Arc<Self> {
        Self::from_rlimit_with_reserved(0)
    }

    /// [`ConnectionBudget::from_rlimit`], reserving one more descriptor
    /// per configured peer for its outgoing connection.
    #[must_use]
    pub fn from_rlimit_with_reserved(peers: usize) -> Arc<Self> {
        let source: RlimitSource = Arc::new(|| getrlimit(Resource::Nofile));
        let rlimit = source();
        let (limit, reserved) = Self::limits_for(rlimit, peers);
        log_budget(false, rlimit, limit, reserved, peers);
        Arc::new(Self {
            state: Mutex::new(BudgetState::new(limit, reserved)),
            changed: Notify::new(),
            rlimit: Some(source),
            extra_reserve: peers,
        })
    }

    /// A fixed budget of `limit` connections, for a test that must not
    /// depend on the test process's own `RLIMIT_NOFILE`.
    #[must_use]
    pub fn with_limit(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(BudgetState::new(limit, 0)),
            changed: Notify::new(),
            rlimit: None,
            extra_reserve: 0,
        })
    }

    /// A budget reading `rlimit` whenever it is used, for a test that
    /// changes the limit without `setrlimit`, which would change it for
    /// every test in the process.
    #[cfg(test)]
    fn with_rlimit_source(rlimit: RlimitSource) -> Arc<Self> {
        let (limit, reserved) = Self::limits_for(rlimit(), 0);
        Arc::new(Self {
            state: Mutex::new(BudgetState::new(limit, reserved)),
            changed: Notify::new(),
            rlimit: Some(rlimit),
            extra_reserve: 0,
        })
    }

    /// `(budget, reserved)` for `rlimit` and `extra` configured peers.
    fn limits_for(rlimit: Rlimit, extra: usize) -> (usize, usize) {
        match rlimit.current {
            // RLIM_INFINITY: no number to compute from.
            None => (INFINITE_RLIMIT_CONNECTION_BUDGET, 0),
            Some(soft) => {
                let soft = usize::try_from(soft).unwrap_or(usize::MAX);
                let reserved = (soft / RESERVED_DIVISOR)
                    .max(MIN_RESERVED_DESCRIPTORS)
                    .saturating_add(extra);
                (soft.saturating_sub(reserved), reserved)
            }
        }
    }

    /// The most general-listener connections when the local listener
    /// keeps its reserved slots.
    fn general_limit_for(limit: usize) -> usize {
        limit - Self::local_reserved_for(limit)
    }

    /// The local listener's reserved slots for a budget of `limit`.
    fn local_reserved_for(limit: usize) -> usize {
        (limit / RESERVED_DIVISOR).min(LOCAL_RESERVED)
    }

    /// The most one general source may hold: every general slot but
    /// one, so that one source cannot exhaust the budget. With one
    /// general slot there is no slot to leave.
    fn source_cap(general_limit: usize) -> usize {
        match general_limit {
            0 => 0,
            1 => 1,
            n => n - 1,
        }
    }

    fn state(&self) -> MutexGuard<'_, BudgetState> {
        // The state is only ever changed under this lock and never left
        // half changed: every field is updated in one critical section.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Re-reads `RLIMIT_NOFILE`, if this budget has one, and updates the
    /// limit and reserve.
    fn refresh_locked(&self, state: &mut BudgetState) {
        let Some(source) = &self.rlimit else {
            return;
        };
        let rlimit = source();
        let (limit, reserved) = Self::limits_for(rlimit, self.extra_reserve);
        if (state.limit, state.reserved) != (limit, reserved) {
            log_budget(true, rlimit, limit, reserved, self.extra_reserve);
            state.limit = limit;
            state.reserved = reserved;
        }
    }

    /// Re-reads `RLIMIT_NOFILE` now.
    pub fn refresh(&self) {
        let mut state = self.state();
        self.refresh_locked(&mut state);
    }

    /// Whether `kind` may take a connection now, ignoring which source
    /// it would be from.
    fn has_capacity(state: &BudgetState, kind: ConnectionKind) -> bool {
        match kind {
            ConnectionKind::General => state.general_used < Self::general_limit_for(state.limit),
            ConnectionKind::Local => state.used < state.limit,
        }
    }

    /// Waits until `kind` has room in the budget. Cancel safe.
    ///
    /// It wakes when a connection ends, and at least once a
    /// [`RLIMIT_REFRESH_INTERVAL`] while the limit is read from the
    /// process, so a raised limit is noticed even when nothing closes.
    pub async fn wait_for_capacity(&self, kind: ConnectionKind) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            // Registered before the state is checked: a release between
            // the check and the wait wakes this future.
            notified.as_mut().enable();
            {
                let mut state = self.state();
                self.refresh_locked(&mut state);
                if Self::has_capacity(&state, kind) {
                    return;
                }
            }
            if self.rlimit.is_some() {
                let _ = tokio::time::timeout(RLIMIT_REFRESH_INTERVAL, notified).await;
            } else {
                notified.await;
            }
        }
    }

    /// Takes a place in the budget for a connection from `source` on a
    /// `kind` listener, or `None` if the budget or the source's share is
    /// full.
    ///
    /// The caller closes the connection on `None`. The returned permit
    /// gives the place back when it is dropped, which is when the
    /// connection's socket is dropped.
    #[must_use]
    pub fn try_acquire(
        self: &Arc<Self>,
        source: IpAddr,
        kind: ConnectionKind,
    ) -> Option<ConnectionPermit> {
        let mut state = self.state();
        self.refresh_locked(&mut state);
        if !Self::has_capacity(&state, kind) {
            return None;
        }
        let source = match kind {
            ConnectionKind::General => {
                let source = SourceAddr::of(source);
                let cap = Self::source_cap(Self::general_limit_for(state.limit));
                let used = state.sources.get(&source).copied().unwrap_or(0);
                if used >= cap {
                    return None;
                }
                state.sources.insert(source, used + 1);
                state.general_used += 1;
                Some(source)
            }
            ConnectionKind::Local => None,
        };
        state.used += 1;
        drop(state);
        self.changed.notify_waiters();
        Some(ConnectionPermit {
            budget: Arc::clone(self),
            kind,
            source,
        })
    }

    /// The most accepted connections the budget allows now.
    #[must_use]
    pub fn limit(&self) -> usize {
        self.state().limit
    }

    /// The descriptors reserved for the process's own files, or 0 for an
    /// infinite `RLIMIT_NOFILE`, where the budget is a fixed fallback.
    #[must_use]
    pub fn reserved(&self) -> usize {
        self.state().reserved
    }

    /// The general listener's share: the limit less the local
    /// listener's reserved slots.
    #[must_use]
    pub fn general_limit(&self) -> usize {
        let state = self.state();
        Self::general_limit_for(state.limit)
    }

    /// The local listener's reserved slots.
    #[must_use]
    pub fn local_reserved(&self) -> usize {
        let state = self.state();
        Self::local_reserved_for(state.limit)
    }

    /// The accepted connections holding a permit now.
    #[must_use]
    pub fn used(&self) -> usize {
        self.state().used
    }

    /// Waits until [`ConnectionBudget::used`] is `target`: for a test
    /// that must observe the accept loop's bookkeeping, not guess it
    /// with a delay.
    #[cfg(test)]
    pub(crate) async fn wait_for_used(&self, target: usize) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.used() == target {
                return;
            }
            notified.await;
        }
    }
}

/// One accepted connection's place in the [`ConnectionBudget`], given
/// back on drop.
#[derive(Debug)]
pub struct ConnectionPermit {
    budget: Arc<ConnectionBudget>,
    kind: ConnectionKind,
    /// The general connection's source, counted for the
    /// one-slot-for-others rule.
    source: Option<SourceAddr>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut state = self.budget.state();
        state.used = state.used.saturating_sub(1);
        if self.kind == ConnectionKind::General {
            state.general_used = state.general_used.saturating_sub(1);
            if let Some(source) = self.source {
                if let Some(used) = state.sources.get_mut(&source) {
                    *used = used.saturating_sub(1);
                }
                if state.sources.get(&source) == Some(&0) {
                    state.sources.remove(&source);
                }
            }
        }
        drop(state);
        self.budget.changed.notify_waiters();
    }
}

/// Logs the budget at startup (`changed` false) or after a change.
fn log_budget(changed: bool, rlimit: Rlimit, limit: usize, reserved: usize, peers: usize) {
    let limit_text = rlimit
        .current
        .map_or_else(|| "infinity".to_owned(), |soft| soft.to_string());
    macro_rules! log {
        ($event:literal) => {
            tracing::info!(
                name: $event,
                name = $event,
                rlimit = limit_text,
                reserved,
                connections = limit,
                local_reserved = ConnectionBudget::local_reserved_for(limit),
                peers,
                "accepted connection budget computed from RLIMIT_NOFILE"
            )
        };
    }
    if changed {
        log!("connection_budget_changed");
    } else {
        log!("connection_budget");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn rlimit(soft: u64) -> Rlimit {
        Rlimit {
            current: Some(soft),
            maximum: Some(soft),
        }
    }

    #[test]
    fn the_budget_is_computed_from_the_limit_and_the_reserve() {
        assert_eq!(ConnectionBudget::limits_for(rlimit(1024), 0), (896, 128));
        assert_eq!(ConnectionBudget::limits_for(rlimit(256), 0), (192, 64));
        // The eighth is below the fixed minimum.
        assert_eq!(ConnectionBudget::limits_for(rlimit(128), 0), (64, 64));
        // At or below the reserve the process's own files come first.
        assert_eq!(ConnectionBudget::limits_for(rlimit(64), 0), (0, 64));
        assert_eq!(ConnectionBudget::limits_for(rlimit(8), 0), (0, 64));
        // One descriptor per configured peer joins the reserve.
        assert_eq!(ConnectionBudget::limits_for(rlimit(256), 10), (182, 74));
        // RLIM_INFINITY: the fixed fallback, with no reserve to report.
        assert_eq!(
            ConnectionBudget::limits_for(
                Rlimit {
                    current: None,
                    maximum: None
                },
                0
            ),
            (INFINITE_RLIMIT_CONNECTION_BUDGET, 0)
        );
    }

    #[test]
    fn the_limit_is_recomputed_when_rlimit_changes() {
        let soft = Arc::new(AtomicU64::new(1024));
        let source = Arc::clone(&soft);
        let budget = ConnectionBudget::with_rlimit_source(Arc::new(move || Rlimit {
            current: Some(source.load(Ordering::SeqCst)),
            maximum: None,
        }));
        assert_eq!((budget.limit(), budget.reserved()), (896, 128));

        soft.store(512, Ordering::SeqCst);
        budget.refresh();
        assert_eq!((budget.limit(), budget.reserved()), (448, 64));

        soft.store(256, Ordering::SeqCst);
        budget.refresh();
        assert_eq!((budget.limit(), budget.reserved()), (192, 64));
    }

    #[test]
    fn a_connection_holds_a_place_until_it_is_dropped() {
        let budget = ConnectionBudget::with_limit(3);
        let first = budget
            .try_acquire("192.0.2.1".parse().unwrap(), ConnectionKind::General)
            .unwrap();
        let _second = budget
            .try_acquire("192.0.2.2".parse().unwrap(), ConnectionKind::General)
            .unwrap();
        let third = budget
            .try_acquire("192.0.2.3".parse().unwrap(), ConnectionKind::General)
            .unwrap();
        assert_eq!(budget.used(), 3);
        assert!(
            budget
                .try_acquire("192.0.2.4".parse().unwrap(), ConnectionKind::General)
                .is_none()
        );
        drop(first);
        assert_eq!(budget.used(), 2);
        let _fourth = budget
            .try_acquire("192.0.2.4".parse().unwrap(), ConnectionKind::General)
            .unwrap();
        assert_eq!(budget.used(), 3);
        drop(third);
        assert_eq!(budget.used(), 2);
    }

    #[test]
    fn one_source_cannot_take_the_last_general_slot() {
        let budget = ConnectionBudget::with_limit(4);
        let source = "192.0.2.1".parse().unwrap();
        let held: Vec<_> = (0..3)
            .map(|_| budget.try_acquire(source, ConnectionKind::General).unwrap())
            .collect();
        // All but one of the four: the last stays for another source.
        assert!(
            budget
                .try_acquire(source, ConnectionKind::General)
                .is_none()
        );
        let _other = budget
            .try_acquire("192.0.2.2".parse().unwrap(), ConnectionKind::General)
            .unwrap();
        assert_eq!(budget.used(), 4);
        drop(held);
        assert_eq!(budget.used(), 1);
    }

    #[test]
    fn the_local_listener_keeps_its_reserved_slots() {
        let budget = ConnectionBudget::with_limit(16);
        assert_eq!(budget.local_reserved(), 2);
        assert_eq!(budget.general_limit(), 14);
        let held: Vec<_> = (0..14)
            .map(|n| {
                budget
                    .try_acquire(
                        format!("192.0.2.{n}").parse().unwrap(),
                        ConnectionKind::General,
                    )
                    .unwrap()
            })
            .collect();
        assert!(
            budget
                .try_acquire("198.51.100.1".parse().unwrap(), ConnectionKind::General)
                .is_none()
        );
        let local: Vec<_> = (0..2)
            .map(|_| {
                budget
                    .try_acquire("127.0.0.1".parse().unwrap(), ConnectionKind::Local)
                    .unwrap()
            })
            .collect();
        assert_eq!(budget.used(), 16);
        assert!(
            budget
                .try_acquire("127.0.0.1".parse().unwrap(), ConnectionKind::Local)
                .is_none()
        );
        drop(local);
        assert_eq!(budget.used(), 14);
        drop(held);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn waiting_for_capacity_ends_when_a_connection_ends() {
        let budget = ConnectionBudget::with_limit(1);
        let permit = budget
            .try_acquire("192.0.2.1".parse().unwrap(), ConnectionKind::General)
            .unwrap();
        let waiter = {
            let budget = Arc::clone(&budget);
            tokio::spawn(async move {
                budget.wait_for_capacity(ConnectionKind::General).await;
                budget
                    .try_acquire("192.0.2.2".parse().unwrap(), ConnectionKind::General)
                    .unwrap()
            })
        };
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "the waiter ran with no room");
        drop(permit);
        let permit = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("the waiter was not woken")
            .unwrap();
        assert_eq!(budget.used(), 1);
        drop(permit);
        assert_eq!(budget.used(), 0);
    }
}
