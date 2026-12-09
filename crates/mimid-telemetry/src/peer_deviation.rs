//! What a peer does that is surprising or wrong (docs/design/peer-posture.md
//! §5, §6; decision mimid-1wgh.371): the catalogue of kinds, their window
//! in the log, and the counter `mimid.peer_deviations`.
//!
//! Each binary writes one event, `peer_deviation`, from one function of
//! its own: INFO for [`Class::Surprising`], WARN for [`Class::Wrong`] and
//! [`Class::Downgrade`]. This module decides whether that line is due and
//! counts every observation whether or not it is; the line itself, and
//! the table that remembers each (peer, kind) across restarts, are the
//! binary's (this crate holds no call sites).
//!
//! - **The catalogue.** [`Kind`] is the registry: a new kind is a variant
//!   with its name, its usual class and the section it concerns. A kind
//!   needs a sighting or a draft's MUST behind it (§6).
//! - **The window.** [`Deviations::observe`] says whether to log. The
//!   first observation of a (peer, kind) in the process is logged; the
//!   next line of that pair comes no sooner than [`WINDOW`] later and
//!   carries `suppressed`, as [`crate::refusals`] does, but keyed per
//!   (peer, kind) rather than per kind, so one noisy peer does not hide
//!   another (§5.2).
//! - **The count.** `mimid.peer_deviations`, by `kind` and `class`, and by
//!   `peer` where the binary says a peer is a value the operator chose
//!   ([`PeerLabel`]; §5.3). [`install`] registers it, and
//!   [`crate::Telemetry::new`] calls that when metrics are configured.
//!
//! # Limitations
//!
//! - The windows are in memory: after a restart the first observation of
//!   each (peer, kind) is logged again, with `new` false if the binary's
//!   table remembers the pair.
//! - At most [`Deviations::new`]'s `max_keys` (peer, kind) windows are
//!   kept; past it the window logged longest ago is dropped, and that
//!   pair's next observation is logged at once.
//! - The counts are process-global (one table of totals), so a test that
//!   asserts on a total reads it before and after.
//! - With [`PeerLabel::Configured`], a peer not in the set is counted
//!   under the `peer` value [`OTHER_PEER`], so a sender that is not one of
//!   the operator's peers cannot add a label value.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};

use opentelemetry::KeyValue;
use opentelemetry::metrics::ObservableCounter;

pub use crate::refusals::WINDOW;

/// The `peer` label of an observation of a peer the operator did not
/// name, under [`PeerLabel::Configured`].
pub const OTHER_PEER: &str = "other";

/// What an observation means (docs/design/peer-posture.md §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Class {
    /// The drafts allow it, other implementations seen so far do not do
    /// it, or mimid had assumed they would not. INFO.
    Surprising,
    /// It breaks a MUST of a draft mimid implements, or a wire rule.
    /// WARN.
    Wrong,
    /// The peer stopped doing something it had been seen doing, where
    /// doing it is what the posture pins. WARN.
    Downgrade,
}

impl Class {
    /// Every class.
    pub const ALL: [Self; 3] = [Self::Surprising, Self::Wrong, Self::Downgrade];

    /// The `class` field of the line and the counter's label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Surprising => "surprising",
            Self::Wrong => "wrong",
            Self::Downgrade => "downgrade",
        }
    }

    /// The class named `name`, as [`Class::as_str`] spells it.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|class| class.as_str() == name)
    }

    /// Whether the line is a warning: every class but
    /// [`Class::Surprising`], which is INFO so that what the drafts allow
    /// does not teach an operator to stop reading warnings (§5.1).
    #[must_use]
    pub const fn is_warning(self) -> bool {
        !matches!(self, Self::Surprising)
    }
}

/// A kind of observation: the catalogue of docs/design/peer-posture.md
/// §6. The name is a constant, never peer text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// An unfranked message in a room that requires `frank_aad`: *wrong*
    /// (mimi-protocol #166), or a *downgrade* from a peer pinned as one
    /// that franks. Seen at the hub's submitMessage and the agent's
    /// receive.
    UnfrankedInFrankedRoom,
    /// A peer's `429` to keyMaterial with no `Retry-After`.
    RateLimitedWithoutRetryAfter,
    /// A peer answered keyMaterial with KeyPackages for a target this
    /// provider's user had asked consent of, with no updateConsent grant
    /// before it.
    ConsentGrantedWithoutUpdate,
    /// A peer refused an Add Commit's fanout with `404` and then took the
    /// Welcome of the same room.
    CommitRefusedBeforeWelcome,
    /// A peer's problem body (RFC 9457) whose `status` is not the
    /// response's HTTP status.
    ProblemStatusMismatch,
    /// A peer's malformed input, refused where it already is; recorded in
    /// the table and the counter, never logged twice.
    RefusedMalformed,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 6] = [
        Self::UnfrankedInFrankedRoom,
        Self::RateLimitedWithoutRetryAfter,
        Self::ConsentGrantedWithoutUpdate,
        Self::CommitRefusedBeforeWelcome,
        Self::ProblemStatusMismatch,
        Self::RefusedMalformed,
    ];

    /// The `kind` field of the line, the table's `kind` column and the
    /// counter's label.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnfrankedInFrankedRoom => "unfranked_in_franked_room",
            Self::RateLimitedWithoutRetryAfter => "rate_limited_without_retry_after",
            Self::ConsentGrantedWithoutUpdate => "consent_granted_without_update",
            Self::CommitRefusedBeforeWelcome => "commit_refused_before_welcome",
            Self::ProblemStatusMismatch => "problem_status_mismatch",
            Self::RefusedMalformed => "refused_malformed",
        }
    }

    /// The kind named `name`, as [`Kind::name`] spells it.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// The class an observation of this kind has unless its call site
    /// knows better ([`Kind::UnfrankedInFrankedRoom`] from a pinned peer
    /// is a [`Class::Downgrade`]).
    #[must_use]
    pub const fn class(self) -> Class {
        match self {
            Self::UnfrankedInFrankedRoom | Self::ProblemStatusMismatch | Self::RefusedMalformed => {
                Class::Wrong
            }
            Self::RateLimitedWithoutRetryAfter
            | Self::ConsentGrantedWithoutUpdate
            | Self::CommitRefusedBeforeWelcome => Class::Surprising,
        }
    }

    /// The draft or RFC and section the kind concerns: the line's `spec`
    /// field (docs/design/peer-posture.md §6, as checked against the
    /// texts).
    #[must_use]
    pub const fn spec(self) -> &'static str {
        match self {
            Self::UnfrankedInFrankedRoom => "protocol-07 §5.4.1; mimi-protocol #166, #169",
            Self::RateLimitedWithoutRetryAfter => "RFC 6585 §4",
            Self::ConsentGrantedWithoutUpdate => "protocol-07 §5.7, §8",
            Self::CommitRefusedBeforeWelcome => "protocol-07 §5.5",
            Self::ProblemStatusMismatch => "RFC 9457 §3.1.2",
            Self::RefusedMalformed => "the refusal's own section",
        }
    }

    /// Whether an observation of this kind is logged by
    /// [`Deviations::observe`]'s caller. [`Kind::RefusedMalformed`] is
    /// not: the refusal it records already wrote its own line (§6).
    #[must_use]
    pub const fn is_logged(self) -> bool {
        !matches!(self, Self::RefusedMalformed)
    }
}

/// Whether `mimid.peer_deviations` carries a `peer` label (§5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerLabel {
    /// No `peer` label: the agent's peers are senders' domains, which
    /// whoever is in a room chooses.
    Omitted,
    /// A `peer` label, the peer's domain for those in the set (the
    /// operator's configured peers) and [`OTHER_PEER`] for any other.
    Configured(BTreeSet<String>),
}

/// One (peer, kind)'s window.
#[derive(Debug, Clone, Copy)]
struct Window {
    /// When its last line was logged, in the caller's milliseconds.
    last_ms: u64,
    /// Observations not logged since.
    suppressed: u64,
}

/// The windows of one binary's observations, and their count.
#[derive(Debug)]
pub struct Deviations {
    label: PeerLabel,
    max_keys: usize,
    windows: Mutex<HashMap<(String, Kind), Window>>,
}

impl Deviations {
    /// Windows for at most `max_keys` (peer, kind) pairs, counted with the
    /// `peer` label `label` says.
    #[must_use]
    pub fn new(label: PeerLabel, max_keys: usize) -> Self {
        Self {
            label,
            max_keys: max_keys.max(1),
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// Counts an observation of `kind`, of class `class`, by `peer`, and
    /// says whether to log it: `Some(n)` to log it, `n` being how many of
    /// this (peer, kind) were not logged since its last line, and `None`
    /// when one was logged less than [`WINDOW`] ago.
    ///
    /// The count is kept either way, so `None` loses the observation from
    /// the log and not from `mimid.peer_deviations`. A caller that keeps
    /// a table writes `n + 1` observations to it when it logs.
    #[must_use]
    pub fn observe(&self, peer: &str, kind: Kind, class: Class) -> Option<u64> {
        self.observe_at(peer, kind, class, crate::refusals::now_ms())
    }

    /// [`Deviations::observe`] at `now`, in the same milliseconds.
    fn observe_at(&self, peer: &str, kind: Kind, class: Class, now: u64) -> Option<u64> {
        count(kind, class, self.label_of(peer));
        let mut windows = lock(&self.windows);
        let key = (peer.to_owned(), kind);
        if let Some(window) = windows.get_mut(&key) {
            if now.saturating_sub(window.last_ms) >= crate::refusals::window_ms() {
                let suppressed = window.suppressed;
                *window = Window {
                    last_ms: now,
                    suppressed: 0,
                };
                return Some(suppressed);
            }
            window.suppressed = window.suppressed.saturating_add(1);
            return None;
        }
        if windows.len() >= self.max_keys
            && let Some(oldest) = windows
                .iter()
                .min_by_key(|(_, window)| window.last_ms)
                .map(|(key, _)| key.clone())
        {
            windows.remove(&oldest);
        }
        windows.insert(
            key,
            Window {
                last_ms: now,
                suppressed: 0,
            },
        );
        Some(0)
    }

    /// Forgets the windows of `peer`, of `kind` only or of every kind, so
    /// that its next observation is logged at once: for a caller whose
    /// table forgot the pair, whose next sighting is `new` again.
    pub fn forget(&self, peer: &str, kind: Option<Kind>) {
        lock(&self.windows).retain(|(p, k), _| p != peer || kind.is_some_and(|kind| *k != kind));
    }

    fn label_of(&self, peer: &str) -> Option<String> {
        match &self.label {
            PeerLabel::Omitted => None,
            PeerLabel::Configured(peers) if peers.contains(peer) => Some(peer.to_owned()),
            PeerLabel::Configured(_) => Some(OTHER_PEER.to_owned()),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic elsewhere leaves the counts usable: each update is one
    // assignment.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The totals by (kind, class, peer label), which the counter reports.
type Totals = BTreeMap<(Kind, Class, Option<String>), u64>;

fn totals() -> &'static Mutex<Totals> {
    static TOTALS: Mutex<Totals> = Mutex::new(BTreeMap::new());
    &TOTALS
}

fn count(kind: Kind, class: Class, peer: Option<String>) {
    let mut totals = lock(totals());
    let total = totals.entry((kind, class, peer)).or_insert(0);
    *total = total.saturating_add(1);
}

/// How many observations of `kind` and `class` the process has counted
/// under the `peer` label `peer` (`None` for none), for a test.
#[doc(hidden)]
#[must_use]
pub fn total(kind: Kind, class: Class, peer: Option<&str>) -> u64 {
    lock(totals())
        .get(&(kind, class, peer.map(str::to_owned)))
        .copied()
        .unwrap_or(0)
}

/// Registers `mimid.peer_deviations`, a counter of every observation by
/// `kind` and `class`, and by `peer` where the binary labels it, read
/// from the totals at each collection.
pub fn install() {
    let _counter: ObservableCounter<u64> = opentelemetry::global::meter("mimid")
        .u64_observable_counter("mimid.peer_deviations")
        .with_description("What peers did that was surprising or wrong, by kind and class")
        .with_callback(|observer| {
            let totals = lock(totals()).clone();
            for ((kind, class, peer), total) in totals {
                let mut labels = vec![
                    KeyValue::new("kind", kind.name()),
                    KeyValue::new("class", class.as_str()),
                ];
                if let Some(peer) = peer {
                    labels.push(KeyValue::new("peer", peer));
                }
                observer.observe(total, &labels);
            }
        })
        .build();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first observation of a (peer, kind) is logged, the rest in the
    /// window are not, and the line after the window carries how many
    /// were left out; another peer's same kind is logged at once, and so
    /// is the same peer's other kind.
    #[test]
    fn the_window_is_per_peer_and_kind() {
        let d = Deviations::new(PeerLabel::Omitted, 16);
        let kind = Kind::UnfrankedInFrankedRoom;
        let class = Class::Wrong;
        assert_eq!(d.observe_at("a.example", kind, class, 0), Some(0));
        for at in [1, 500, 59_999] {
            assert_eq!(d.observe_at("a.example", kind, class, at), None, "{at}");
        }
        assert_eq!(
            d.observe_at("b.example", kind, class, 2),
            Some(0),
            "another peer's same kind is logged at once"
        );
        assert_eq!(
            d.observe_at("a.example", Kind::ProblemStatusMismatch, class, 3),
            Some(0),
            "the same peer's other kind is logged at once"
        );
        assert_eq!(
            d.observe_at("a.example", kind, class, 60_000),
            Some(3),
            "the window is over, and the three left out are reported"
        );
        assert_eq!(d.observe_at("a.example", kind, class, 60_001), None);
    }

    /// Ten thousand observations of one (peer, kind) inside a window are
    /// one line; every one is counted.
    #[test]
    fn ten_thousand_from_one_peer_are_one_line_and_all_counted() {
        let d = Deviations::new(PeerLabel::Configured(["hostile.example".into()].into()), 16);
        let kind = Kind::RateLimitedWithoutRetryAfter;
        let class = Class::Surprising;
        let before = total(kind, class, Some("hostile.example"));
        let logged = (0..10_000)
            .filter(|at| {
                d.observe_at("hostile.example", kind, class, *at / 1_000)
                    .is_some()
            })
            .count();
        assert_eq!(logged, 1);
        assert_eq!(total(kind, class, Some("hostile.example")), before + 10_000);
    }

    /// A peer not in the configured set is counted as [`OTHER_PEER`], and
    /// without a peer label none is added.
    #[test]
    fn an_unconfigured_peer_adds_no_label_value() {
        let configured = Deviations::new(PeerLabel::Configured(BTreeSet::new()), 4);
        let kind = Kind::CommitRefusedBeforeWelcome;
        let class = Class::Surprising;
        let before = total(kind, class, Some(OTHER_PEER));
        let _ = configured.observe("stranger.example", kind, class);
        assert_eq!(total(kind, class, Some(OTHER_PEER)), before + 1);
        assert_eq!(total(kind, class, Some("stranger.example")), 0);
        let omitted = Deviations::new(PeerLabel::Omitted, 4);
        let before = total(kind, class, None);
        let _ = omitted.observe("stranger.example", kind, class);
        assert_eq!(total(kind, class, None), before + 1);
    }

    /// Forgetting a pair opens its window again; the bound drops the
    /// window logged longest ago.
    #[test]
    fn forget_and_the_bound_reopen_a_window() {
        let d = Deviations::new(PeerLabel::Omitted, 2);
        let kind = Kind::UnfrankedInFrankedRoom;
        let class = Class::Downgrade;
        assert!(d.observe_at("a.example", kind, class, 0).is_some());
        assert!(d.observe_at("a.example", kind, class, 1).is_none());
        d.forget("a.example", Some(Kind::ProblemStatusMismatch));
        assert!(
            d.observe_at("a.example", kind, class, 2).is_none(),
            "another kind's forget leaves it"
        );
        d.forget("a.example", Some(kind));
        assert_eq!(d.observe_at("a.example", kind, class, 3), Some(0));
        assert!(d.observe_at("b.example", kind, class, 4).is_some());
        assert!(
            d.observe_at("c.example", kind, class, 5).is_some(),
            "a third pair drops a.example's window, the oldest"
        );
        assert_eq!(d.observe_at("a.example", kind, class, 6), Some(0));
    }

    /// The names are the registry: all distinct, lower snake case, and
    /// read back.
    #[test]
    fn every_kind_and_class_name_is_distinct_and_read_back() {
        let names: BTreeSet<&str> = Kind::ALL.iter().map(|k| k.name()).collect();
        assert_eq!(names.len(), Kind::ALL.len());
        for kind in Kind::ALL {
            assert_eq!(Kind::from_name(kind.name()), Some(kind));
            assert!(
                kind.name()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_'),
                "{}",
                kind.name()
            );
        }
        for class in Class::ALL {
            assert_eq!(Class::from_name(class.as_str()), Some(class));
        }
        assert_eq!(Kind::from_name("franks"), None);
    }
}
