//! Refusals a sender could otherwise write the log with (bead
//! mimid-sami): a counter for every one, and a line for the first of
//! each kind in a window.
//!
//! The events here fire once per item on a path whose volume someone else
//! decides. A peer that refuses every delivery, a sender that submits
//! ten thousand messages whose expiry has passed, or a client that sends
//! REHASH in a loop against a configuration file that does not parse,
//! would write a line each, at the level an operator watches.
//!
//! Each kept its name and its level, since they are what an operator
//! alerts on (`welcome_too_large` is docs/operating.md's own example),
//! and gained:
//!
//! - **a window.** [`Refusal::count`] says whether to log. The first
//!   refusal of a kind is logged in full; the next line of that kind
//!   comes no sooner than [`WINDOW`] later and carries `suppressed`,
//!   how many went uncounted in the log in between. A refusal of
//!   another kind is logged at once: the window is per kind.
//! - **a count.** `mimid.refusals`, by `event`, which every refusal
//!   bumps whether or not it is logged. [`install`] registers it, and
//!   [`crate::Telemetry::new`] calls that when metrics are configured.
//!   Without a collector the counts are kept and read by nobody.
//!
//! The count is by event and not by reason: at some of these sites the
//! reason is free text, and a metric label chosen by an unauthenticated
//! sender is what this crate's Limitations forbid. The reason stays a
//! field of the line, so the line that is logged still says which it
//! was.
//!
//! # Limitations
//!
//! - `suppressed` reaches the log on the next line of that kind. When
//!   the refusals stop, the count of the last window is in the metric
//!   only, so an operator who reads the log alone sees that it was
//!   happening but not the total.
//! - The window is per event, not per room, per sender or per reason: a
//!   peer refusing everything hides, for [`WINDOW`], another peer's
//!   refusal of the same kind. The metric still counts both.
//! - A process that lives less than [`WINDOW`] logs the first of each
//!   kind and nothing more.
//! - The counts and the windows are process-global. A test that
//!   asserts on one of these lines is the first thing in its process to
//!   provoke that kind (nextest runs one test per process), or makes
//!   itself so with [`Refusal::reset_for_test`] in a `testing` build.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use opentelemetry::KeyValue;
use opentelemetry::metrics::ObservableCounter;

/// How long after a refusal is logged the next line of that kind waits.
/// INVENTED, NOT FROM SPEC: short enough that an operator sees a problem
/// start, long enough that ten thousand refusals are not ten thousand
/// lines.
pub const WINDOW: Duration = Duration::from_secs(60);

/// A refusal that fires once per item on a path whose volume a sender,
/// a peer or a server decides.
///
/// The set is the registry: a new such event becomes a variant here, and
/// its `event` name is what the call site passes to `name:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// mimid-agent-store: a received message the agent will not show the
    /// user, once per message (`sync`). The sender chooses how many.
    AgentMessageDiscarded,
    /// mimid-agent-store: a problem a sync reported, once per problem
    /// (`runner`; bead mimid-hehk.158). A room member decides how many,
    /// by sending what the agent refuses or cannot read.
    AgentSyncProblem,
    /// mimid-agent-jmap: a push entry that does not fit a push body,
    /// once per entry (`push_deliver`).
    AgentJmapPushTooLarge,
    /// mimid-agent: a front-end request the agent could not serve,
    /// once per request (`frontend_socket::request`). The failure is the
    /// agent's own, a failing database above all, and a front end that
    /// retries decides how many (bead mimid-hehk.224).
    FrontendRequestFailed,
    /// mimid-agent-core: a live-stream frame that does not decode, once
    /// per frame (`stream`). An unknown type does not end the
    /// connection, so a server can send any number.
    LiveStreamFrameRefused,
    /// mimid-server: a fanout row a peer refused for good, once per row
    /// (`hub::fanout`).
    FanoutDeliveryRefused,
    /// mimid-server: a hub's refusal of a catch-up request, once per
    /// attempt per room (`follower::notify`).
    CatchUpRefused,
    /// mimid-server: a GroupInfo answer too large for one body, once per
    /// request (`hub::group_info`).
    GroupInfoTooLarge,
    /// mimid-server: a Commit whose Welcome cannot reach the new
    /// members, once per Commit (`hub::update`).
    WelcomeTooLarge,
    /// mimid-agent: a configuration file that could not be read or
    /// parsed again, once per attempt (`reload`). A registered IRC
    /// client decides how many by sending REHASH.
    AgentConfigReloadRefused,
    /// mimid-irc: its own configuration file that could not be read or
    /// parsed again, once per attempt (`reload`). A registered IRC
    /// client decides how many by sending REHASH.
    IrcConfigReloadRefused,
    /// mimi-mls: a `did_webvh` log whose earlier entries differ from those
    /// of a log already verified for the same SCID and ending in the same
    /// entry, once per verification (`didwebvh::cache`; bead
    /// mimid-1wgh.4.81.40). A peer decides how many.
    DidWebvhLogRewritten,
    /// mimid-server: a `mimi-fanout-sequence` header that fails to parse,
    /// ignored as if absent, once per delivery (`http`;
    /// draft-atwood-mimi-catchup; decision mimid-1wgh.37.104.19). The
    /// peer hub decides how many.
    FanoutSequenceIgnored,
    /// mimid-server: a fanout not queued for a destination at its outbox
    /// cap, once per destination per accepted message (`hub::fanout`;
    /// decision mimid-1wgh.360). A peer that stops answering decides how
    /// many.
    FanoutOutboxFull,
    /// mimid-server: a fanout destination whose queue has crossed the
    /// warning threshold of its outbox cap, once per crossing
    /// (`hub::fanout`; bead mimid-1wgh.6.93). Not a refusal but its
    /// forerunner: peers that stop answering together cross together,
    /// and the window keeps that to one line.
    FanoutOutboxNearFull,
    /// mimid-agent-store: a connection refused because its user has the
    /// most long-lived connections open at once, once per connection
    /// (`connections`; bead mimid-vc8m.10). The user's clients decide how
    /// many, by reconnecting.
    AgentConnectionCapReached,
    /// mimid-server: the protocol listener's accept failing for a reason
    /// not one connection's, out of file descriptors most often, once per
    /// attempt (`net`; bead mimid-hehk.29). Anyone who can open
    /// connections decides when, by holding enough of them open.
    AcceptFailed,
    /// mimid-agent: the HTTPS listener's accept failing for a reason not
    /// one connection's, out of file descriptors most often, once per
    /// attempt (`https`; bead mimid-hehk.338). Anyone who can reach the
    /// listener decides when, by holding enough connections open.
    AgentHttpsAcceptFailed,
    /// mimid-agent-irc: an IRC listener's accept failing for a reason not
    /// one connection's, out of file descriptors most often, once per
    /// attempt, on the plain and TLS listeners alike (`listen`; bead
    /// mimid-hehk.338). Anyone who can reach a listener decides when, by
    /// holding enough connections open.
    AgentIrcAcceptFailed,
    /// mimid-agent: the front-end TCP listener's accept failing for a
    /// reason not one connection's, out of file descriptors most often,
    /// once per attempt (`frontend_socket::net`; bead mimid-hehk.338).
    /// Anyone who can reach the listener decides when, by holding enough
    /// connections open.
    FrontendNetAcceptFailed,
    /// mimid-agent: the front-end Unix socket's accept failing for a
    /// reason not one connection's, out of file descriptors most often,
    /// once per attempt (`frontend_socket`; bead mimid-hehk.338). A
    /// process of the agent's own user decides when, by holding enough
    /// connections open.
    FrontendSocketAcceptFailed,
    /// mimid-server: a stream operation refused over its account's rate
    /// limit, once per call (`stream::rate`). The account decides how
    /// many (bead mimid-hehk.199).
    RateLimited,
    /// mimid-server: a fanout that names an MLS group other than the
    /// room's, once per delivery (`follower::notify`). The sending hub
    /// decides how many (bead mimid-hehk.199).
    FanoutGroupMismatch,
    /// mimid-server: a catch-up answer that does not pass what was
    /// asked for, once per answer (`follower::notify`). The room's hub
    /// decides how many (bead mimid-hehk.199).
    CatchUpDidNotAdvance,
    /// mimid-server: a catch-up that failed, once per attempt
    /// (`follower::notify`). The room's hub decides how many (bead
    /// mimid-hehk.199).
    CatchUpFailed,
    /// mimid-server: a catch-up refused as older than the hub holds,
    /// once per request (`hub::catchup`). The requester decides how many
    /// (bead mimid-hehk.199).
    CatchUpOutOfWindow,
    /// mimid-server: an abuse report refused because the reporter may
    /// not report, or a reported message does not verify, once per
    /// report (`hub::abuse`). The reporter decides how many (bead
    /// mimid-hehk.199).
    AbuseReportRefused,
    /// mimid-server: an abuse report arrived for a room whose policy
    /// state will not load, once per report (`hub::abuse`). The
    /// condition is the room's, not the report's, so the same broken
    /// state would otherwise be written again by every report a
    /// reporter sends (bead mimid-hehk.355).
    AbuseReportPolicyUnusable,
    /// mimid-server: an abuse report's unverified-messages component
    /// dropped as malformed, once per report (`hub::abuse`). The
    /// reporter decides how many (bead mimid-hehk.199).
    AbuseReportExtensionDropped,
    /// mimid-server: an abuse report accepted, once per report
    /// (`hub::abuse`). The reporter decides how many (bead
    /// mimid-hehk.199).
    AbuseReportAccepted,
    /// mimid-server: a peer's `notFound` answer to an identifier query
    /// that arrived as HTTP 404, once per query (`peer`). The peer
    /// decides how many (bead mimid-hehk.199).
    IdentifierQueryNotFoundAs404,
    /// mimid-server: a keyMaterial answer that departs from
    /// protocol-07 §5.2, relayed as sent, once per answer
    /// (`hub::key_material`, `follower::relay`). The target provider
    /// decides how many (bead mimid-hehk.199).
    KeyMaterialPeerDivergence,
    /// mimid-server: a request the hub proxied that its peer could not
    /// complete, once per request (`http`). The peer decides how many
    /// (bead mimid-hehk.199).
    PeerProviderFailed,
    /// mimid-agent: a front-end connection refused before or at its
    /// hello, once per connection (`frontend_socket::connection`). On a
    /// TLS listener anyone who can reach it decides how many (bead
    /// mimid-hehk.199).
    FrontendSocketRefused,
    /// mimid-agent-core: a message for a later epoch than the group's,
    /// once per message (`agent`). A room member decides how many (bead
    /// mimid-hehk.199).
    RoomGapFound,
    /// mimid-agent-core: a member's X.509 certificate that does not
    /// validate, once per leaf checked (`x509`). A room member decides
    /// how many (bead mimid-hehk.199).
    X509CertificateUnverified,
    /// mimid-agent-jmap: a push service's refusal of a push, once per
    /// push (`push_deliver`). The push service decides how many (bead
    /// mimid-hehk.199).
    AgentJmapPushRefused,
    /// mimid-agent-jmap: a push service that could not be reached, once
    /// per push (`push_deliver`). The push service decides how many
    /// (bead mimid-hehk.199).
    AgentJmapPushUnreachable,
    /// mimid-agent-irc: a push that failed, once per failure
    /// (`webpush`). The push service, and the subscriptions' state,
    /// decide how many (bead mimid-hehk.199).
    AgentIrcPushFailed,
    /// mimid-agent-irc: a push subscription gone, once per push
    /// (`webpush`). The push service decides how many (bead
    /// mimid-hehk.199).
    AgentIrcPushGone,
    /// mimid-agent-irc: a push service's refusal of a push, once per
    /// push (`webpush`). The push service decides how many (bead
    /// mimid-hehk.199).
    AgentIrcPushRefused,
    /// mimid-agent: a record left out of a front-end answer, or sent as
    /// its stub, because its image fits no frame, once per record
    /// (`frontend_socket::request`). A peer decides how many (bead
    /// mimid-hehk.199).
    FrontendRecordTooLarge,
}

impl Refusal {
    /// Every refusal, in the order their counts are observed.
    pub const ALL: [Self; 42] = [
        Self::AgentMessageDiscarded,
        Self::AgentSyncProblem,
        Self::AgentJmapPushTooLarge,
        Self::FrontendRequestFailed,
        Self::LiveStreamFrameRefused,
        Self::FanoutDeliveryRefused,
        Self::CatchUpRefused,
        Self::GroupInfoTooLarge,
        Self::WelcomeTooLarge,
        Self::AgentConfigReloadRefused,
        Self::IrcConfigReloadRefused,
        Self::DidWebvhLogRewritten,
        Self::FanoutSequenceIgnored,
        Self::FanoutOutboxFull,
        Self::FanoutOutboxNearFull,
        Self::AgentConnectionCapReached,
        Self::AcceptFailed,
        Self::AgentHttpsAcceptFailed,
        Self::AgentIrcAcceptFailed,
        Self::FrontendNetAcceptFailed,
        Self::FrontendSocketAcceptFailed,
        Self::RateLimited,
        Self::FanoutGroupMismatch,
        Self::CatchUpDidNotAdvance,
        Self::CatchUpFailed,
        Self::CatchUpOutOfWindow,
        Self::AbuseReportRefused,
        Self::AbuseReportPolicyUnusable,
        Self::AbuseReportExtensionDropped,
        Self::AbuseReportAccepted,
        Self::IdentifierQueryNotFoundAs404,
        Self::KeyMaterialPeerDivergence,
        Self::PeerProviderFailed,
        Self::FrontendSocketRefused,
        Self::RoomGapFound,
        Self::X509CertificateUnverified,
        Self::AgentJmapPushRefused,
        Self::AgentJmapPushUnreachable,
        Self::AgentIrcPushFailed,
        Self::AgentIrcPushGone,
        Self::AgentIrcPushRefused,
        Self::FrontendRecordTooLarge,
    ];

    /// The stable event name of the line this refusal logs, and the
    /// value of the counter's `event` label.
    #[must_use]
    pub const fn event(self) -> &'static str {
        match self {
            Self::AgentMessageDiscarded => "agent_message_discarded",
            Self::AgentSyncProblem => "agent_sync_problem",
            Self::AgentJmapPushTooLarge => "agent_jmap_push_too_large",
            Self::FrontendRequestFailed => "frontend_request_failed",
            Self::LiveStreamFrameRefused => "live_stream_frame_refused",
            Self::FanoutDeliveryRefused => "fanout_delivery_refused",
            Self::CatchUpRefused => "catch_up_refused",
            Self::GroupInfoTooLarge => "group_info_too_large",
            Self::WelcomeTooLarge => "welcome_too_large",
            Self::AgentConfigReloadRefused => "agent_config_reload_refused",
            Self::IrcConfigReloadRefused => "irc_config_reload_refused",
            Self::DidWebvhLogRewritten => "did_webvh_log_rewritten",
            Self::FanoutSequenceIgnored => "fanout_sequence_ignored",
            Self::FanoutOutboxFull => "fanout_outbox_full",
            Self::FanoutOutboxNearFull => "fanout_outbox_near_full",
            Self::AgentConnectionCapReached => "agent_connection_cap_reached",
            Self::AcceptFailed => "accept_failed",
            Self::AgentHttpsAcceptFailed => "agent_https_accept_failed",
            Self::AgentIrcAcceptFailed => "agent_irc_accept_failed",
            Self::FrontendNetAcceptFailed => "frontend_net_accept_failed",
            Self::FrontendSocketAcceptFailed => "frontend_socket_accept_failed",
            Self::RateLimited => "rate_limited",
            Self::FanoutGroupMismatch => "fanout_group_mismatch",
            Self::CatchUpDidNotAdvance => "catch_up_did_not_advance",
            Self::CatchUpFailed => "catch_up_failed",
            Self::CatchUpOutOfWindow => "catch_up_out_of_window",
            Self::AbuseReportRefused => "abuse_report_refused",
            Self::AbuseReportPolicyUnusable => "abuse_report_policy_unusable",
            Self::AbuseReportExtensionDropped => "abuse_report_extension_dropped",
            Self::AbuseReportAccepted => "abuse_report_accepted",
            Self::IdentifierQueryNotFoundAs404 => "identifier_query_not_found_as_404",
            Self::KeyMaterialPeerDivergence => "key_material_peer_divergence",
            Self::PeerProviderFailed => "peer_provider_failed",
            Self::FrontendSocketRefused => "frontend_socket_refused",
            Self::RoomGapFound => "room_gap_found",
            Self::X509CertificateUnverified => "x509_certificate_unverified",
            Self::AgentJmapPushRefused => "agent_jmap_push_refused",
            Self::AgentJmapPushUnreachable => "agent_jmap_push_unreachable",
            Self::AgentIrcPushFailed => "agent_irc_push_failed",
            Self::AgentIrcPushGone => "agent_irc_push_gone",
            Self::AgentIrcPushRefused => "agent_irc_push_refused",
            Self::FrontendRecordTooLarge => "frontend_record_too_large",
        }
    }

    /// Counts this refusal and says whether to log it: `Some(n)` to log
    /// it, with `n` the number suppressed since the last line of this
    /// kind, and `None` when one was logged less than [`WINDOW`] ago.
    ///
    /// The count is kept either way, so `None` loses the item from the
    /// log and not from `mimid.refusals`.
    #[must_use]
    pub fn count(self) -> Option<u64> {
        self.counted().count_at(now_ms())
    }

    /// How many of this refusal the process has counted, for a test.
    #[doc(hidden)]
    #[must_use]
    pub fn total(self) -> u64 {
        self.counted().total.load(Ordering::Relaxed)
    }

    fn counted(self) -> &'static Counted {
        static TABLE: [Counted; Refusal::ALL.len()] =
            [const { Counted::new() }; Refusal::ALL.len()];
        // `as usize` is the discriminant, and the table has one entry
        // per variant.
        &TABLE[self as usize]
    }

    /// Makes this refusal the first of its process again, count and
    /// window, for a test that needs its own first line (`testing`
    /// builds only). A test uses it instead of depending on being the
    /// first test of its binary to provoke the kind.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn reset_for_test(self) {
        let counted = self.counted();
        counted.total.store(0, Ordering::Relaxed);
        counted.suppressed.store(0, Ordering::Relaxed);
        counted.last_ms.store(Counted::NEVER, Ordering::Relaxed);
    }
}

/// One refusal's count and window.
struct Counted {
    /// Every refusal counted, which is what the metric reports.
    total: AtomicU64,
    /// Counted but not logged since the last line, which the next line
    /// carries.
    suppressed: AtomicU64,
    /// When the last line was written, in milliseconds since the first
    /// call to [`now_ms`], or [`Counted::NEVER`].
    last_ms: AtomicU64,
}

impl Counted {
    /// `last_ms` before any line of this kind. Not zero: at zero the
    /// first refusal of a process's first minute would be suppressed.
    const NEVER: u64 = u64::MAX;

    const fn new() -> Self {
        Self {
            total: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
            last_ms: AtomicU64::new(Self::NEVER),
        }
    }

    /// [`Refusal::count`] at `now`, in the same milliseconds.
    fn count_at(&self, now: u64) -> Option<u64> {
        self.total.fetch_add(1, Ordering::Relaxed);
        let last = self.last_ms.load(Ordering::Relaxed);
        let due = last == Self::NEVER || now.saturating_sub(last) >= window_ms();
        // The exchange, not the load, decides: of two threads that both
        // find the window open, one takes the line and the other is
        // suppressed, rather than both logging.
        if due
            && self
                .last_ms
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            return Some(self.suppressed.swap(0, Ordering::Relaxed));
        }
        self.suppressed.fetch_add(1, Ordering::Relaxed);
        None
    }
}

pub(crate) fn window_ms() -> u64 {
    u64::try_from(WINDOW.as_millis()).unwrap_or(u64::MAX)
}

// Milliseconds this thread's test clock is ahead of the real one, so a
// test can cross a window without waiting (`testing` builds only).
#[cfg(feature = "testing")]
thread_local! {
    static TEST_CLOCK_OFFSET_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Moves this thread's window clock forward by `by`, so a test can read
/// the line after a window and the `suppressed` it carries. Each thread
/// has its own offset; a test resets it with [`reset_test_clock`].
#[cfg(feature = "testing")]
#[doc(hidden)]
pub fn advance_test_clock(by: Duration) {
    let by = u64::try_from(by.as_millis()).unwrap_or(u64::MAX);
    TEST_CLOCK_OFFSET_MS.with(|offset| offset.set(offset.get().saturating_add(by)));
}

/// Puts this thread's window clock back on the real one.
#[cfg(feature = "testing")]
#[doc(hidden)]
pub fn reset_test_clock() {
    TEST_CLOCK_OFFSET_MS.with(|offset| offset.set(0));
}

/// Milliseconds since this function was first called. Monotonic, so a
/// clock the operator moves cannot close or reopen a window.
pub(crate) fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let now =
        u64::try_from(START.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX);
    #[cfg(feature = "testing")]
    let now = now.saturating_add(TEST_CLOCK_OFFSET_MS.with(std::cell::Cell::get));
    now
}

/// Registers `mimid.refusals`, a counter of every refusal by `event`,
/// read from the counts at each collection. Nothing is returned: the
/// callback lives in the meter provider, and the instrument handle is a
/// marker with no state of its own.
///
/// It is not `mimid.hub.update.refusals`, which counts the hub's refused
/// update requests by reason. This counts the events of [`Refusal`],
/// whose lines are rate limited, so that a refusal left out of the log
/// is still in a number.
pub fn install() {
    let _counter: ObservableCounter<u64> = opentelemetry::global::meter("mimid")
        .u64_observable_counter("mimid.refusals")
        .with_description("Refusals, by the event that logs them")
        .with_callback(|observer| {
            for refusal in Refusal::ALL {
                observer.observe(refusal.total(), &[KeyValue::new("event", refusal.event())]);
            }
        })
        .build();
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The window on its own clock: the first is logged, the rest are
    /// counted, and the line after the window carries how many.
    #[test]
    fn one_line_per_window_carries_what_it_left_out() {
        let counted = Counted::new();
        assert_eq!(counted.count_at(0), Some(0), "the first is always logged");
        for at in [1, 2, 500, 59_999] {
            assert_eq!(counted.count_at(at), None, "within the window at {at}");
        }
        assert_eq!(
            counted.count_at(60_000),
            Some(4),
            "the window is over, and the four suppressed are reported"
        );
        assert_eq!(counted.count_at(60_001), None);
        assert_eq!(
            counted.count_at(240_000),
            Some(1),
            "a later window reports only what it suppressed"
        );
        assert_eq!(
            counted.total.load(Ordering::Relaxed),
            8,
            "every one counted"
        );
    }

    /// A refusal of one kind does not close another kind's window, and
    /// each counts for itself.
    #[test]
    fn each_kind_has_its_own_window_and_count() {
        let first = Refusal::GroupInfoTooLarge;
        let second = Refusal::WelcomeTooLarge;
        let before = (first.total(), second.total());
        assert!(first.count().is_some(), "the first of this kind");
        assert_eq!(
            second.count(),
            Some(0),
            "another kind is logged at once, not suppressed"
        );
        assert_eq!(first.count(), None, "the kind's own window is now closed");
        assert_eq!(first.total(), before.0 + 2);
        assert_eq!(second.total(), before.1 + 1);
    }

    /// The names are the registry: all distinct, and spelled as the
    /// `name:` of an event (lower snake case).
    #[test]
    fn every_event_name_is_distinct_and_snake_case() {
        let names: BTreeSet<&str> = Refusal::ALL.iter().map(|r| r.event()).collect();
        assert_eq!(names.len(), Refusal::ALL.len());
        for name in names {
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{name}"
            );
        }
    }

    /// The accept-failure events keep the names the listeners' call sites
    /// pass (beads mimid-hehk.29 and mimid-hehk.338).
    #[test]
    fn accept_failure_events_keep_their_names() {
        assert_eq!(Refusal::AcceptFailed.event(), "accept_failed");
        assert_eq!(
            Refusal::AgentHttpsAcceptFailed.event(),
            "agent_https_accept_failed"
        );
        assert_eq!(
            Refusal::AgentIrcAcceptFailed.event(),
            "agent_irc_accept_failed"
        );
        assert_eq!(
            Refusal::FrontendNetAcceptFailed.event(),
            "frontend_net_accept_failed"
        );
        assert_eq!(
            Refusal::FrontendSocketAcceptFailed.event(),
            "frontend_socket_accept_failed"
        );
    }

    /// The events bead mimid-hehk.199 brought under the window keep
    /// their names, which is what the call sites pass.
    #[test]
    fn hehk_199_events_keep_their_names() {
        for (refusal, name) in [
            (Refusal::RateLimited, "rate_limited"),
            (Refusal::FanoutGroupMismatch, "fanout_group_mismatch"),
            (Refusal::CatchUpDidNotAdvance, "catch_up_did_not_advance"),
            (Refusal::CatchUpFailed, "catch_up_failed"),
            (Refusal::CatchUpOutOfWindow, "catch_up_out_of_window"),
            (Refusal::AbuseReportRefused, "abuse_report_refused"),
            (
                Refusal::AbuseReportExtensionDropped,
                "abuse_report_extension_dropped",
            ),
            (Refusal::AbuseReportAccepted, "abuse_report_accepted"),
            (
                Refusal::IdentifierQueryNotFoundAs404,
                "identifier_query_not_found_as_404",
            ),
            (
                Refusal::KeyMaterialPeerDivergence,
                "key_material_peer_divergence",
            ),
            (Refusal::PeerProviderFailed, "peer_provider_failed"),
            (Refusal::FrontendSocketRefused, "frontend_socket_refused"),
            (Refusal::RoomGapFound, "room_gap_found"),
            (
                Refusal::X509CertificateUnverified,
                "x509_certificate_unverified",
            ),
            (Refusal::AgentJmapPushRefused, "agent_jmap_push_refused"),
            (
                Refusal::AgentJmapPushUnreachable,
                "agent_jmap_push_unreachable",
            ),
            (Refusal::AgentIrcPushFailed, "agent_irc_push_failed"),
            (Refusal::AgentIrcPushGone, "agent_irc_push_gone"),
            (Refusal::AgentIrcPushRefused, "agent_irc_push_refused"),
            (Refusal::FrontendRecordTooLarge, "frontend_record_too_large"),
        ] {
            assert_eq!(refusal.event(), name);
        }
    }

    /// A burst of one of the bead's kinds logs its first, counts the
    /// rest, and gives the next line after the window the count.
    #[test]
    fn a_burst_logs_the_first_and_carries_the_suppressed() {
        for refusal in [
            Refusal::RateLimited,
            Refusal::FanoutGroupMismatch,
            Refusal::CatchUpDidNotAdvance,
            Refusal::CatchUpFailed,
            Refusal::CatchUpOutOfWindow,
            Refusal::AbuseReportRefused,
            Refusal::AbuseReportExtensionDropped,
            Refusal::AbuseReportAccepted,
            Refusal::IdentifierQueryNotFoundAs404,
            Refusal::KeyMaterialPeerDivergence,
            Refusal::PeerProviderFailed,
            Refusal::FrontendSocketRefused,
            Refusal::RoomGapFound,
            Refusal::X509CertificateUnverified,
            Refusal::AgentJmapPushRefused,
            Refusal::AgentJmapPushUnreachable,
            Refusal::AgentIrcPushFailed,
            Refusal::AgentIrcPushGone,
            Refusal::AgentIrcPushRefused,
            Refusal::FrontendRecordTooLarge,
        ] {
            let counted = refusal.counted();
            assert_eq!(
                counted.count_at(1_000_000),
                Some(0),
                "{}: the first is logged",
                refusal.event()
            );
            for _ in 1..1_000 {
                assert_eq!(
                    counted.count_at(1_000_001),
                    None,
                    "{}: within the window",
                    refusal.event()
                );
            }
            assert_eq!(
                counted.count_at(1_060_000),
                Some(999),
                "{}: the next line carries the 999 suppressed",
                refusal.event()
            );
        }
    }
}
