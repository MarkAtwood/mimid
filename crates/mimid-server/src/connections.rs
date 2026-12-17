//! Limits before authentication, by what a connection proves: its source
//! address (bead mimid-1wgh.6.92; decision mimid-1wgh.365, INVENTED, NOT
//! FROM SPEC).
//!
//! Until `crate::provider_auth::check` has verified a request, its `From`
//! header is only a claim, and a limit keyed on a claim would let anyone
//! get an innocent peer limited by writing its name (Mark, 2026-12-06).
//! So before authentication the protocol listener limits each source
//! address, which the TCP handshake does prove:
//!
//! - its open connections, at most [`ConnectionLimits::source_connections`]:
//!   one over is closed as it is accepted ([`Connections::open`]), before
//!   any TLS or HTTP byte;
//! - its TLS handshakes, at most [`ConnectionLimits::source_handshakes`] in
//!   each [`ConnectionLimits::handshake_window`]: one over is closed as it
//!   is accepted, before the handshake ([`Connections::handshake`]);
//! - its request bodies read before authentication, at most
//!   [`ConnectionLimits::source_bodies`] at once: one over is answered
//!   `429` with a jittered `Retry-After` before its body is read
//!   ([`Connections::read_body`]). [`crate::http::MAX_BODY_LEN`] already
//!   bounds each in size, and [`crate::net::REQUEST_DEADLINE`] in time.
//!
//! An IPv6 source is its /64 ([`IPV6_SOURCE_PREFIX`]), which is what one
//! subscriber or one host is normally given; an IPv4-mapped IPv6 address
//! is its IPv4 address.
//!
//! Behind a trusted proxy (`[trusted_proxy]`, [`crate::tls`]) every
//! connection comes from the proxy. Its exact addresses (an
//! IPv4-mapped IPv6 address is its IPv4 address) are exempt from the
//! limits at accept, which would otherwise shut out everyone behind it
//! when one client misbehaved. The /64 groups source counts only; it does
//! not extend a proxy's exemption to other hosts (decision
//! mimid-1wgh.365; bead mimid-hehk.62). The body limit applies to the
//! client address the proxy forwards, only if the operator names the
//! header it forwards it in (`client_address_header`); otherwise requests
//! through the proxy are not limited by source, and the proxy is
//! expected to.
//!
//! # Escalation for an authenticated peer
//!
//! Once a request has authenticated, its connection is the peer's
//! ([`Connections::attach`]). A peer in the penalty box of
//! [`crate::admission`] whose request is a violation has that connection
//! closed after the refusal is written ([`ConnectionHandle::close`]), and
//! a peer with violations on record may hold at most
//! [`ConnectionLimits::boxed_peer_connections`] connections: a request on
//! another is refused `429` and its connection closed.
//!
//! # Limitations
//!
//! - The state lives in memory: a restart forgets it.
//! - Behind a trusted proxy, a peer's connections are the proxy's: they
//!   are not closed or capped for the peer, whose requests are refused
//!   `429` as the penalty box says.
//! - A connection is the peer's whose request first authenticated on it;
//!   a connection carrying requests of several peers counts for the first
//!   only.
//! - The table of sources keeps one entry per source with a connection
//!   open, a body being read, or a refusal or handshake in its window; idle
//!   ones are dropped when it reaches [`MAX_TRACKED_SOURCES`].

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::admission::{Now, Refused, retry_after};

/// The open connections one source address may hold. INVENTED, NOT FROM
/// SPEC (decision mimid-1wgh.365).
pub const DEFAULT_SOURCE_CONNECTIONS: usize = 256;

/// The TLS handshakes one source address may start in a
/// [`DEFAULT_HANDSHAKE_WINDOW_MS`]. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.365).
pub const DEFAULT_SOURCE_HANDSHAKES: usize = 128;

/// The window [`DEFAULT_SOURCE_HANDSHAKES`] counts over, in milliseconds.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.365).
pub const DEFAULT_HANDSHAKE_WINDOW_MS: u64 = 10_000;

/// The request bodies one source address may have read at once before
/// they authenticate. INVENTED, NOT FROM SPEC (decision mimid-1wgh.365).
pub const DEFAULT_SOURCE_BODIES: usize = 64;

/// The connections a peer with violations on record may hold. INVENTED,
/// NOT FROM SPEC (decision mimid-1wgh.365).
pub const DEFAULT_BOXED_PEER_CONNECTIONS: usize = 2;

/// The window the admin view counts refusals over, in seconds. INVENTED,
/// NOT FROM SPEC (decision mimid-1wgh.365).
pub const REFUSAL_WINDOW_S: u64 = 60;

/// The prefix length an IPv6 source is grouped by. INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.365).
pub const IPV6_SOURCE_PREFIX: u8 = 64;

/// The most sources kept while idle. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.365).
pub const MAX_TRACKED_SOURCES: usize = 100_000;

/// The limits by source and on boxed peers' connections, each overridable
/// in `[admission]` (`crate::config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// [`DEFAULT_SOURCE_CONNECTIONS`].
    pub source_connections: usize,
    /// [`DEFAULT_SOURCE_HANDSHAKES`].
    pub source_handshakes: usize,
    /// [`DEFAULT_HANDSHAKE_WINDOW_MS`].
    pub handshake_window: Duration,
    /// [`DEFAULT_SOURCE_BODIES`].
    pub source_bodies: usize,
    /// [`DEFAULT_BOXED_PEER_CONNECTIONS`].
    pub boxed_peer_connections: usize,
    /// The base of the `Retry-After` of a body refused by source,
    /// [`crate::admission::AdmissionLimits::retry_after_s`].
    pub retry_after_s: u64,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            source_connections: DEFAULT_SOURCE_CONNECTIONS,
            source_handshakes: DEFAULT_SOURCE_HANDSHAKES,
            handshake_window: Duration::from_millis(DEFAULT_HANDSHAKE_WINDOW_MS),
            source_bodies: DEFAULT_SOURCE_BODIES,
            boxed_peer_connections: DEFAULT_BOXED_PEER_CONNECTIONS,
            retry_after_s: crate::admission::DEFAULT_RETRY_AFTER_S,
        }
    }
}

/// An exact IP address, normalizing an IPv4-mapped IPv6 address to its
/// IPv4 form: proxy exemptions are by exact address (decision
/// mimid-1wgh.365; bead mimid-hehk.62). An IPv4 peer may show up this way.
fn exact_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// A source address as limits count it: an IPv4 address, or an IPv6
/// address's /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SourceAddr(IpAddr);

impl SourceAddr {
    /// The source `ip` counts under.
    #[must_use]
    pub fn of(ip: IpAddr) -> Self {
        match exact_ip(ip) {
            IpAddr::V4(v4) => Self(IpAddr::V4(v4)),
            IpAddr::V6(v6) => {
                let mask = u128::MAX << (128 - u32::from(IPV6_SOURCE_PREFIX));
                Self(IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & mask)))
            }
        }
    }
}

impl fmt::Display for SourceAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            IpAddr::V4(v4) => write!(f, "{v4}"),
            IpAddr::V6(v6) => write!(f, "{v6}/{IPV6_SOURCE_PREFIX}"),
        }
    }
}

/// Events in the last [`REFUSAL_WINDOW_S`] seconds, by second.
#[derive(Debug, Clone, Default)]
pub(crate) struct Recent(VecDeque<(u64, u32)>);

impl Recent {
    fn forget(&mut self, second: u64) {
        while self
            .0
            .front()
            .is_some_and(|(at, _)| at + REFUSAL_WINDOW_S <= second)
        {
            self.0.pop_front();
        }
    }

    pub(crate) fn record(&mut self, second: u64) {
        self.forget(second);
        match self.0.back_mut() {
            Some((at, count)) if *at == second => *count = count.saturating_add(1),
            _ => self.0.push_back((second, 1)),
        }
    }

    pub(crate) fn count(&self, second: u64) -> u32 {
        self.0
            .iter()
            .filter(|(at, _)| at + REFUSAL_WINDOW_S > second)
            .map(|(_, count)| *count)
            .sum()
    }
}

/// One source's state.
#[derive(Debug, Default)]
struct Source {
    open: usize,
    bodies: usize,
    /// The start of the current handshake window and the handshakes in it.
    handshakes: Option<(Instant, usize)>,
    refusals: Recent,
}

/// What [`Connections`] keeps under its lock.
#[derive(Debug, Default)]
struct State {
    next_id: u64,
    sources: HashMap<SourceAddr, Source>,
    /// The connections attached to each authenticated peer.
    peers: HashMap<String, BTreeSet<u64>>,
    /// The peer each attached connection is attached to.
    attached: HashMap<u64, String>,
}

/// Why a source was refused, for the log and the metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceRefusal {
    /// Over [`ConnectionLimits::source_connections`].
    Connections,
    /// Over [`ConnectionLimits::source_handshakes`].
    Handshakes,
    /// Over [`ConnectionLimits::source_bodies`].
    Bodies,
}

impl SourceRefusal {
    /// The `queue` label of `mimid.admission.refusals`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Connections => "source_connections",
            Self::Handshakes => "source_handshakes",
            Self::Bodies => "source_bodies",
        }
    }
}

/// The protocol listener's connections, by source and by authenticated
/// peer, shared by the accept loop ([`crate::net::serve`]), provider
/// authentication and admission.
pub struct Connections {
    limits: ConnectionLimits,
    /// Trusted proxy addresses, exact (IPv4-mapped ones normalized),
    /// exempt at accept.
    proxies: Vec<IpAddr>,
    now: Now,
    epoch: Instant,
    state: Mutex<State>,
}

impl fmt::Debug for Connections {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connections")
            .field("limits", &self.limits)
            .field("proxies", &self.proxies)
            .finish_non_exhaustive()
    }
}

impl Default for Connections {
    fn default() -> Self {
        Self::new(ConnectionLimits::default())
    }
}

/// A connection's place in its source's count, released when dropped.
/// Lives with the connection's I/O, so an upgraded connection (the live
/// stream's WebSocket) keeps it.
#[derive(Debug)]
pub struct Admitted {
    connections: Arc<Connections>,
    handle: ConnectionHandle,
}

impl Admitted {
    /// The handle requests on this connection carry.
    #[must_use]
    pub fn handle(&self) -> &ConnectionHandle {
        &self.handle
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        let mut state = self.connections.state();
        if let Some(source) = self.handle.source
            && let Some(entry) = state.sources.get_mut(&source)
        {
            entry.open = entry.open.saturating_sub(1);
        }
        if let Some(domain) = state.attached.remove(&self.handle.id)
            && let Some(set) = state.peers.get_mut(&domain)
        {
            set.remove(&self.handle.id);
            if set.is_empty() {
                state.peers.remove(&domain);
            }
        }
    }
}

/// A request extension naming the connection it came on, for
/// [`Connections::attach`] and for closing it.
#[derive(Debug, Clone)]
pub struct ConnectionHandle {
    id: u64,
    /// The connection's source, or `None` for a trusted proxy's.
    source: Option<SourceAddr>,
    close: Arc<Notify>,
}

impl ConnectionHandle {
    /// The source address the connection counts under, or `None` if it
    /// came from a trusted proxy.
    #[must_use]
    pub fn source(&self) -> Option<SourceAddr> {
        self.source
    }

    /// Asks the accept loop to close the connection once the responses in
    /// flight are written: HTTP/1.1 closes after the current response,
    /// HTTP/2 sends `GOAWAY`. A trusted proxy's connection is not closed:
    /// it carries others' requests. [`Connections::close`] also stops
    /// counting it for its peer at once.
    pub fn close(&self) {
        if self.source.is_some() {
            self.close.notify_one();
        }
    }

    /// Resolves once [`ConnectionHandle::close`] was called.
    pub async fn closed(&self) {
        self.close.notified().await;
    }
}

/// A request extension: the client address a trusted proxy forwarded for
/// a request, which `crate::tls::forwarded_client` puts in only when the
/// proxy is trusted for it (`[trusted_proxy] client_address_header`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardedSource(pub SourceAddr);

/// The source a request counts under before it authenticates: the
/// address a trusted proxy forwarded ([`ForwardedSource`]), else its
/// connection's ([`ConnectionHandle::source`]), else none (a trusted
/// proxy's connection that forwarded none, or a router served without
/// [`crate::net::serve`]).
#[must_use]
pub fn request_source(extensions: &axum::http::Extensions) -> Option<SourceAddr> {
    extensions
        .get::<ForwardedSource>()
        .map(|ForwardedSource(source)| *source)
        .or_else(|| {
            extensions
                .get::<ConnectionHandle>()
                .and_then(ConnectionHandle::source)
        })
}

/// A body being read, counted against its source until dropped.
#[derive(Debug)]
pub struct BodySlot {
    connections: Arc<Connections>,
    source: SourceAddr,
}

impl Drop for BodySlot {
    fn drop(&mut self) {
        if let Some(entry) = self.connections.state().sources.get_mut(&self.source) {
            entry.bodies = entry.bodies.saturating_sub(1);
        }
    }
}

/// What the admin view reads of one source.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourceView {
    /// The address, or the IPv6 /64.
    pub source: String,
    /// Its open connections.
    pub connections: usize,
    /// Its bodies being read before authentication.
    pub bodies: usize,
    /// Its refusals in the last [`REFUSAL_WINDOW_S`] seconds.
    pub refusals: u32,
}

impl Connections {
    /// Connections under `limits`, with no trusted proxy.
    #[must_use]
    pub fn new(limits: ConnectionLimits) -> Self {
        Self {
            limits,
            proxies: Vec::new(),
            now: Arc::new(Instant::now),
            epoch: Instant::now(),
            state: Mutex::new(State::default()),
        }
    }

    /// The same, with `proxies` exempt at accept by exact address
    /// (`[trusted_proxy] addresses`), never by their /64.
    #[must_use]
    pub fn with_proxies(mut self, proxies: &[IpAddr]) -> Self {
        self.proxies = proxies.iter().copied().map(exact_ip).collect();
        self
    }

    /// The same, reading `now` for the handshake window and the refusals'
    /// window: for a test that moves it on rather than waits.
    #[must_use]
    pub fn with_clock(mut self, now: Now) -> Self {
        self.epoch = now();
        self.now = now;
        self
    }

    /// The limits in force.
    #[must_use]
    pub fn limits(&self) -> &ConnectionLimits {
        &self.limits
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn second(&self) -> u64 {
        (self.now)().saturating_duration_since(self.epoch).as_secs()
    }

    /// The entry of `source`, made if new, first dropping idle entries
    /// when there are [`MAX_TRACKED_SOURCES`].
    fn source(state: &mut State, source: SourceAddr) -> &mut Source {
        if state.sources.len() >= MAX_TRACKED_SOURCES && !state.sources.contains_key(&source) {
            state
                .sources
                .retain(|_, entry| entry.open > 0 || entry.bodies > 0);
        }
        state.sources.entry(source).or_default()
    }

    fn refused(&self, state: &mut State, source: SourceAddr, why: SourceRefusal) {
        let second = self.second();
        Self::source(state, source).refusals.record(second);
        crate::metrics::instruments()
            .admission_refusals
            .add(1, &[opentelemetry::KeyValue::new("queue", why.name())]);
        tracing::debug!(
            source = %source,
            queue = why.name(),
            "refused by source address before authentication"
        );
    }

    /// A connection from `ip` is accepted: its place, or `Err` if its
    /// source holds [`ConnectionLimits::source_connections`] already, for
    /// the caller to close it. A trusted proxy's connection is let in
    /// uncounted.
    ///
    /// # Errors
    ///
    /// [`SourceRefusal::Connections`].
    pub fn open(self: &Arc<Self>, ip: IpAddr) -> Result<Admitted, SourceRefusal> {
        let exact = exact_ip(ip);
        let source = SourceAddr::of(exact);
        let mut state = self.state();
        let id = state.next_id;
        state.next_id += 1;
        let counted = if self.proxies.contains(&exact) {
            None
        } else {
            let entry = Self::source(&mut state, source);
            if entry.open >= self.limits.source_connections {
                self.refused(&mut state, source, SourceRefusal::Connections);
                return Err(SourceRefusal::Connections);
            }
            entry.open += 1;
            Some(source)
        };
        Ok(Admitted {
            connections: Arc::clone(self),
            handle: ConnectionHandle {
                id,
                source: counted,
                close: Arc::new(Notify::new()),
            },
        })
    }

    /// The connection `admitted` is about to start its TLS handshake:
    /// `Ok`, or `Err` if its source has started
    /// [`ConnectionLimits::source_handshakes`] in the current window, for
    /// the caller to close it. A trusted proxy's is not counted.
    ///
    /// # Errors
    ///
    /// [`SourceRefusal::Handshakes`].
    pub fn handshake(&self, admitted: &Admitted) -> Result<(), SourceRefusal> {
        let Some(source) = admitted.handle.source else {
            return Ok(());
        };
        let now = (self.now)();
        let mut state = self.state();
        let entry = Self::source(&mut state, source);
        let (start, count) = match entry.handshakes {
            Some((start, count))
                if now.saturating_duration_since(start) < self.limits.handshake_window =>
            {
                (start, count)
            }
            _ => (now, 0),
        };
        if count >= self.limits.source_handshakes {
            entry.handshakes = Some((start, count));
            self.refused(&mut state, source, SourceRefusal::Handshakes);
            return Err(SourceRefusal::Handshakes);
        }
        entry.handshakes = Some((start, count + 1));
        Ok(())
    }

    /// A request body from `source` is about to be read before its
    /// request authenticates: its slot, or the refusal to answer `429`
    /// with, before the body is read.
    ///
    /// # Errors
    ///
    /// [`Refused`], with a jittered `Retry-After`, when the source has
    /// [`ConnectionLimits::source_bodies`] being read already.
    pub fn read_body(self: &Arc<Self>, source: SourceAddr) -> Result<BodySlot, Refused> {
        let mut state = self.state();
        let entry = Self::source(&mut state, source);
        if entry.bodies >= self.limits.source_bodies {
            self.refused(&mut state, source, SourceRefusal::Bodies);
            return Err(Refused::after(retry_after(self.limits.retry_after_s)));
        }
        entry.bodies += 1;
        Ok(BodySlot {
            connections: Arc::clone(self),
            source,
        })
    }

    /// Attaches the connection of `handle` to the authenticated peer
    /// `domain`, unless `cap` is given and the peer holds that many other
    /// connections already: `true` if the connection is the peer's. A
    /// trusted proxy's connection is never attached, and always `true`.
    pub fn attach(&self, handle: &ConnectionHandle, domain: &str, cap: Option<usize>) -> bool {
        if handle.source.is_none() {
            return true;
        }
        let mut state = self.state();
        let held = state.peers.get(domain).map_or(0, BTreeSet::len);
        match state.attached.get(&handle.id) {
            Some(attached) if attached == domain => return true,
            // Another peer's connection: counted for that one only.
            Some(_) => return cap.is_none_or(|cap| held < cap),
            None => {}
        }
        if cap.is_some_and(|cap| held >= cap) {
            return false;
        }
        state.attached.insert(handle.id, domain.to_owned());
        state
            .peers
            .entry(domain.to_owned())
            .or_default()
            .insert(handle.id);
        true
    }

    /// Closes the connection of `handle` once its responses in flight are
    /// written ([`ConnectionHandle::close`]), and stops counting it for
    /// the peer it was attached to now, not when it has closed: so the
    /// peer may open another in its place.
    pub fn close(&self, handle: &ConnectionHandle) {
        if handle.source.is_none() {
            return;
        }
        {
            let mut state = self.state();
            if let Some(domain) = state.attached.remove(&handle.id)
                && let Some(set) = state.peers.get_mut(&domain)
            {
                set.remove(&handle.id);
                if set.is_empty() {
                    state.peers.remove(&domain);
                }
            }
        }
        handle.close();
    }

    /// The connections attached to each peer that has one, by domain.
    #[must_use]
    pub fn peer_connections(&self) -> HashMap<String, usize> {
        self.state()
            .peers
            .iter()
            .map(|(domain, set)| (domain.clone(), set.len()))
            .collect()
    }

    /// Every source with a connection open, a body being read or a
    /// refusal in the window, ordered by address.
    #[must_use]
    pub fn sources(&self) -> Vec<SourceView> {
        let second = self.second();
        let state = self.state();
        let mut sources: Vec<(SourceAddr, SourceView)> = state
            .sources
            .iter()
            .map(|(source, entry)| {
                (
                    *source,
                    SourceView {
                        source: source.to_string(),
                        connections: entry.open,
                        bodies: entry.bodies,
                        refusals: entry.refusals.count(second),
                    },
                )
            })
            .filter(|(_, view)| view.connections > 0 || view.bodies > 0 || view.refusals > 0)
            .collect();
        sources.sort_by_key(|(source, _)| *source);
        sources.into_iter().map(|(_, view)| view).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_ipv6_source_is_its_slash_64_and_a_mapped_one_its_ipv4() {
        assert_eq!(
            SourceAddr::of(ip("2001:db8:1:2:3:4:5:6")),
            SourceAddr::of(ip("2001:db8:1:2:ffff::1"))
        );
        assert_ne!(
            SourceAddr::of(ip("2001:db8:1:2::1")),
            SourceAddr::of(ip("2001:db8:1:3::1"))
        );
        assert_eq!(
            SourceAddr::of(ip("2001:db8:1:2:3:4:5:6")).to_string(),
            "2001:db8:1:2::/64"
        );
        assert_eq!(
            SourceAddr::of(ip("::ffff:192.0.2.1")),
            SourceAddr::of(ip("192.0.2.1"))
        );
    }

    #[test]
    fn connections_are_counted_per_source_and_released_on_drop() {
        let connections = Arc::new(Connections::new(ConnectionLimits {
            source_connections: 2,
            ..ConnectionLimits::default()
        }));
        let first = connections.open(ip("192.0.2.1")).unwrap();
        let _second = connections.open(ip("192.0.2.1")).unwrap();
        assert_eq!(
            connections.open(ip("192.0.2.1")).unwrap_err(),
            SourceRefusal::Connections
        );
        let _other = connections.open(ip("192.0.2.2")).unwrap();
        drop(first);
        let _again = connections.open(ip("192.0.2.1")).unwrap();
        let view = connections.sources();
        assert_eq!(view[0].source, "192.0.2.1");
        assert_eq!((view[0].connections, view[0].refusals), (2, 1));
        assert_eq!((view[1].connections, view[1].refusals), (1, 0));
    }

    #[test]
    fn a_trusted_proxy_is_not_counted() {
        let connections = Arc::new(
            Connections::new(ConnectionLimits {
                source_connections: 1,
                source_handshakes: 1,
                ..ConnectionLimits::default()
            })
            .with_proxies(&[ip("192.0.2.9")]),
        );
        let held: Vec<_> = (0..3)
            .map(|_| connections.open(ip("::ffff:192.0.2.9")).unwrap())
            .collect();
        for admitted in &held {
            connections.handshake(admitted).unwrap();
            assert!(connections.attach(admitted.handle(), "b.example", Some(0)));
        }
        assert!(connections.sources().is_empty());
    }

    #[test]
    fn only_the_exact_ipv6_proxy_address_is_exempt_at_accept() {
        let connections = Arc::new(
            Connections::new(ConnectionLimits {
                source_connections: 1,
                ..ConnectionLimits::default()
            })
            .with_proxies(&[ip("2001:db8:1:2::9")]),
        );
        // The proxy itself may hold any number of connections.
        let _one = connections.open(ip("2001:db8:1:2::9")).unwrap();
        let _two = connections.open(ip("2001:db8:1:2::9")).unwrap();

        // Another host in its /64 is counted like any other source: the
        // proxy's exemption is its address, not its network (decision
        // mimid-1wgh.365; bead mimid-hehk.62).
        let first = connections.open(ip("2001:db8:1:2::1")).unwrap();
        assert_eq!(
            connections.open(ip("2001:db8:1:2:ffff::2")).unwrap_err(),
            SourceRefusal::Connections
        );
        let view = connections.sources();
        assert_eq!(view.len(), 1);
        assert_eq!(view[0].source, "2001:db8:1:2::/64");
        assert_eq!((view[0].connections, view[0].refusals), (1, 1));
        drop(first);
        assert_eq!(connections.sources()[0].connections, 0);
    }

    #[test]
    fn only_the_exact_ipv6_proxy_address_is_exempt_from_handshake_limits() {
        let connections = Arc::new(
            Connections::new(ConnectionLimits {
                source_handshakes: 1,
                ..ConnectionLimits::default()
            })
            .with_proxies(&[ip("2001:db8:1:2::9")]),
        );
        for _ in 0..2 {
            let admitted = connections.open(ip("2001:db8:1:2::9")).unwrap();
            connections.handshake(&admitted).unwrap();
        }

        let first = connections.open(ip("2001:db8:1:2::1")).unwrap();
        connections.handshake(&first).unwrap();
        let second = connections.open(ip("2001:db8:1:2:ffff::2")).unwrap();
        assert_eq!(
            connections.handshake(&second).unwrap_err(),
            SourceRefusal::Handshakes
        );
    }

    #[test]
    fn an_ipv4_mapped_trusted_proxy_is_normalized_for_the_exemption() {
        for proxy in ["192.0.2.9", "::ffff:192.0.2.9"] {
            let connections = Arc::new(
                Connections::new(ConnectionLimits {
                    source_connections: 1,
                    ..ConnectionLimits::default()
                })
                .with_proxies(&[ip(proxy)]),
            );
            for peer in ["192.0.2.9", "::ffff:192.0.2.9"] {
                let admitted = connections.open(ip(peer)).unwrap();
                assert!(admitted.handle().source().is_none());
            }

            let first = connections.open(ip("192.0.2.10")).unwrap();
            assert_eq!(
                connections.open(ip("::ffff:192.0.2.10")).unwrap_err(),
                SourceRefusal::Connections
            );
            assert_eq!(connections.sources()[0].source, "192.0.2.10");
            drop(first);
        }
    }

    #[test]
    fn handshakes_are_counted_per_window() {
        let offset = Arc::new(AtomicU64::new(0));
        let start = Instant::now();
        let clock = Arc::clone(&offset);
        let connections = Arc::new(
            Connections::new(ConnectionLimits {
                source_handshakes: 2,
                handshake_window: Duration::from_millis(1_000),
                ..ConnectionLimits::default()
            })
            .with_clock(Arc::new(move || {
                start + Duration::from_millis(clock.load(Ordering::SeqCst))
            })),
        );
        let admitted = connections.open(ip("192.0.2.1")).unwrap();
        connections.handshake(&admitted).unwrap();
        connections.handshake(&admitted).unwrap();
        assert_eq!(
            connections.handshake(&admitted).unwrap_err(),
            SourceRefusal::Handshakes
        );
        offset.store(1_000, Ordering::SeqCst);
        connections.handshake(&admitted).unwrap();
        // The refusal is still in the view's window; it leaves after it.
        assert_eq!(connections.sources()[0].refusals, 1);
        offset.store(1_000 * (REFUSAL_WINDOW_S + 1), Ordering::SeqCst);
        assert_eq!(connections.sources()[0].refusals, 0);
    }

    #[test]
    fn bodies_are_counted_per_source() {
        let connections = Arc::new(Connections::new(ConnectionLimits {
            source_bodies: 1,
            ..ConnectionLimits::default()
        }));
        let a = SourceAddr::of(ip("192.0.2.1"));
        let slot = connections.read_body(a).unwrap();
        let refused = connections.read_body(a).unwrap_err();
        assert!((2..4).contains(&refused.retry_after_s));
        let _b = connections
            .read_body(SourceAddr::of(ip("192.0.2.2")))
            .unwrap();
        drop(slot);
        let _again = connections.read_body(a).unwrap();
    }

    #[test]
    fn a_capped_peer_keeps_the_connections_it_has() {
        let connections = Arc::new(Connections::default());
        let one = connections.open(ip("192.0.2.1")).unwrap();
        let two = connections.open(ip("192.0.2.1")).unwrap();
        assert!(connections.attach(one.handle(), "b.example", Some(1)));
        assert!(connections.attach(one.handle(), "b.example", Some(1)));
        assert!(!connections.attach(two.handle(), "b.example", Some(1)));
        assert!(connections.attach(two.handle(), "c.example", Some(1)));
        assert_eq!(connections.peer_connections()["b.example"], 1);
        drop(one);
        assert!(!connections.peer_connections().contains_key("b.example"));
    }

    /// At MAX_TRACKED_SOURCES an idle source is dropped for a new one;
    /// a source with a connection open is not.
    #[test]
    fn the_source_table_evicts_an_idle_entry_at_the_limit() {
        let connections = Arc::new(Connections::new(ConnectionLimits::default()));
        let active_ip = ip("192.0.2.1");
        let active = connections.open(active_ip).unwrap();
        let mut first_idle = None;
        for i in 0..MAX_TRACKED_SOURCES - 1 {
            let source = IpAddr::V4(std::net::Ipv4Addr::from(u32::try_from(i).unwrap() + 2));
            first_idle.get_or_insert(SourceAddr::of(source));
            drop(connections.open(source).unwrap());
        }
        assert_eq!(connections.state().sources.len(), MAX_TRACKED_SOURCES);

        let new_ip = ip("198.51.100.1");
        let new = connections.open(new_ip).unwrap();
        let state = connections.state();
        assert_eq!(state.sources.len(), 2);
        assert!(state.sources.contains_key(&SourceAddr::of(active_ip)));
        assert!(state.sources.contains_key(&SourceAddr::of(new_ip)));
        assert!(!state.sources.contains_key(&first_idle.unwrap()));
        assert!(state.sources.values().all(|entry| entry.open > 0));
        drop(state);
        drop((active, new));
    }
}
