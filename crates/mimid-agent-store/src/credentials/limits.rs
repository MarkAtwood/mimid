//! Failed logins and unauthenticated connections, per source address
//! (docs/design/frontend-auth.md §7.1). Every value here is INVENTED, NOT
//! FROM SPEC.
//!
//! - **No lockout.** A credential is never disabled for failed logins.
//! - **A slowdown per source.** After [`FAILURES_BEFORE_SLOWING`] failed
//!   logins from one source in [`FAILURE_WINDOW`] ([`LOOPBACK_FAILURES`]
//!   from loopback), each further failure is answered after a delay,
//!   [`FIRST_DELAY`] doubling up to [`MAX_DELAY`]; a success from the
//!   source forgets its failures. IPv6 sources are counted per /64.
//! - **A slowdown per name** (docs/design/multi-user-agent.md §4; bead
//!   mimid-vc8m.5), so spreading the sources does not guess one account
//!   faster: after [`NAME_FAILURES_BEFORE_SLOWING`] failed logins naming
//!   one user in [`FAILURE_WINDOW`], from any sources, each further
//!   failure naming it waits the same doubling delay. A failure is
//!   answered after the longer of its two delays. A success does not
//!   forget a name's failures: the user's own clients log in all the time
//!   (a JMAP client on every request), which would otherwise clear the
//!   count an attacker is building. The name is the one the login named
//!   (the `<name>` of `<name>.<secret>`, or the SCRAM username), known
//!   user or not, and is never logged.
//! - **The delay comes before the work over HTTP.** A login attempt
//!   reserves its place in the slowdown ([`Limiter::reserve`]) before
//!   its credential check, so a parallel burst cannot do all its PBKDF2
//!   derivations first and be answered later: the attempt past the
//!   threshold waits before deriving. A reservation is not a failure,
//!   and goes when the attempt's check ends (bead mimid-hehk.74).
//! - **Unauthenticated connections are capped**:
//!   [`MAX_UNAUTHENTICATED_PER_SOURCE`] per source, IPv6 counted per /56
//!   here, each to log in within [`LOGIN_WITHIN`]. The total is computed
//!   (bead mimid-hehk.294): the pool ([`Limiter::set_pool`]) is the users
//!   running times `connections_per_user`, and each of three classes of
//!   source has a pool of that size to itself, so no class takes
//!   another's places: loopback; sources a login has succeeded from
//!   ([`Limiter::succeeded`]); and strangers, every other source. The
//!   agent's HTTP listeners count each connection here from when it is
//!   accepted until a request on it logs in, and close it at
//!   [`LOGIN_WITHIN`] whether or not it keeps sending requests
//!   (`serve::serve_limited`, bead mimid-hehk.74); the CA bootstrap
//!   listener, which has no login, counts each connection until it
//!   closes and is closed at [`LOGIN_WITHIN`] too: it has no
//!   authorization that could release the place. IRC and the front-end
//!   network transports count their own connections here before their
//!   login or hello.
//!
//! # Limitations
//!
//! - Counts are in memory: a restart forgets them, and with them which
//!   sources have logged in before.
//! - A client from an address no login has succeeded from shares the
//!   strangers' pool, which a flood from many sources can fill until its
//!   connections time out.
//! - An HTTP connection on loopback counts against the loopback pool and
//!   its source's 8 places like any other listener's, so a local burst of
//!   clients that have not logged in yet can be refused. A successful
//!   login frees its connection's place at once.
//! - A reservation spaces attempts, not CPU: the attempts past a
//!   threshold wait their turn before their derivation, while those the
//!   thresholds let through still run together, as many as the
//!   connection caps allow.
//! - At most [`MAX_SOURCES`] sources that logged in are remembered; past
//!   that the one whose last login is oldest is forgotten first.
//! - At most [`MAX_SOURCES`] sources and [`MAX_NAMES`] names are
//!   tracked; past that the oldest window is dropped first, so a spray of
//!   made-up names can push a real one's count out early.
//! - A name is counted by its first [`crate::credentials::MAX_LOGIN_NAME_LEN`]
//!   octets.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The window failures are counted in.
pub const FAILURE_WINDOW: Duration = Duration::from_secs(10 * 60);

/// Failures from one source in [`FAILURE_WINDOW`] before it is slowed.
pub const FAILURES_BEFORE_SLOWING: u32 = 5;

/// The same, from a loopback address, so a local script in a loop does
/// not slow the user's own clients for long.
pub const LOOPBACK_FAILURES: u32 = 20;

/// The delay of the first failure answered slowly.
pub const FIRST_DELAY: Duration = Duration::from_secs(1);

/// The longest delay.
pub const MAX_DELAY: Duration = Duration::from_secs(30);

/// Connections not yet logged in, per source: an IPv4 address or an
/// IPv6 /56 (INVENTED: a /56 is what an ISP commonly hands one
/// subscriber, who per /64 would hold 256 allowances).
pub const MAX_UNAUTHENTICATED_PER_SOURCE: usize = 8;

/// How long a connection has to log in. Over HTTP the deadline runs
/// from accept and is not renewed by requests; IRC and the front-end
/// network transports have their own login/hello timers.
pub const LOGIN_WITHIN: Duration = Duration::from_secs(30);

/// The most sources whose failures are tracked, and the most sources
/// remembered as having logged in.
pub const MAX_SOURCES: usize = 4096;

/// Failures naming one user in [`FAILURE_WINDOW`], from any sources,
/// before that name is slowed (bead mimid-vc8m.5). Above the per-source
/// threshold, so one mistyping user is slowed by source first, and below
/// what a spread of sources would get through unslowed.
pub const NAME_FAILURES_BEFORE_SLOWING: u32 = 10;

/// The most names whose failures are tracked.
pub const MAX_NAMES: usize = 4096;

/// A source: an IPv4 address, or an IPv6 /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Source(u128);

impl Source {
    /// The IPv4 address, or the IPv6 /64.
    fn of(ip: IpAddr) -> Self {
        Self::within(ip, 64)
    }

    /// The IPv4 address, or the IPv6 /56: what unauthenticated
    /// connections are counted by.
    fn block(ip: IpAddr) -> Self {
        Self::within(ip, 56)
    }

    /// The IPv4 address, or the IPv6 prefix of `bits` (at most 64),
    /// tagged with bit 0, which no IPv4 key, shifted clear of it, has.
    fn within(ip: IpAddr, bits: u32) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self(u128::from(u32::from(v4)) << 1),
            IpAddr::V6(v6) => Self((u128::from(v6) & !(u128::MAX >> bits)) | 1),
        }
    }
}

/// Which pool an unauthenticated connection takes its place in
/// (bead mimid-hehk.294).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Loopback,
    /// A source a login has succeeded from.
    Known,
    Stranger,
}

impl Class {
    fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy)]
struct Failures {
    since: Instant,
    count: u32,
}

#[derive(Debug)]
struct Inner {
    failures: HashMap<Source, Failures>,
    /// By the name's first [`crate::credentials::MAX_LOGIN_NAME_LEN`]
    /// octets.
    names: HashMap<Vec<u8>, Failures>,
    /// Attempts between reserving their slowdown and finishing their
    /// check, by [`Source::of`] and by name. They space a parallel burst
    /// out before its PBKDF2 work (docs/design/frontend-auth.md §7.1),
    /// and are not failures.
    pending: HashMap<Source, u32>,
    pending_names: HashMap<Vec<u8>, u32>,
    /// By [`Source::block`].
    unauthenticated: HashMap<Source, usize>,
    /// Connections not logged in, by [`Class::index`].
    by_class: [usize; 3],
    /// The sources ([`Source::of`]) a login has succeeded from, and
    /// when the last did.
    known: HashMap<Source, Instant>,
    /// Each class's pool ([`Limiter::set_pool`]).
    pool: usize,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            failures: HashMap::new(),
            names: HashMap::new(),
            pending: HashMap::new(),
            pending_names: HashMap::new(),
            unauthenticated: HashMap::new(),
            by_class: [0; 3],
            known: HashMap::new(),
            // One user's, until the daemon says how many run.
            pool: crate::connections::MAX_CONNECTIONS_PER_USER,
        }
    }
}

/// What a failed login is to be answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Failure {
    /// How long to wait before the answer.
    pub delay: Duration,
    /// Whether this is the source's first failure in the window: log it
    /// at INFO, later ones at DEBUG.
    pub first: bool,
    /// How many failures from this source are in the window, including
    /// this one (docs/design/frontend-auth.md §7.2's "failures counted").
    pub failures: u32,
    /// Whether the source starts being slowed with this failure: log a
    /// WARN.
    pub slowing_starts: bool,
    /// Whether the name the login named starts being slowed with this
    /// failure (the limiter logs it, without the name).
    pub name_slowing_starts: bool,
}

/// A login attempt between [`Limiter::reserve`] and its check. It counts
/// toward the slowdown of attempts that arrive while it runs, so a
/// parallel burst waits before its PBKDF2 work instead of doing it all
/// first (docs/design/frontend-auth.md §7.1). Dropping it, whether the
/// check succeeded or failed, takes it out of the in-flight counts; a
/// failure is then counted by [`Limiter::failed`].
#[must_use]
pub struct Pending {
    limiter: Arc<Limiter>,
    source: Source,
    source_counted: bool,
    name: Option<Vec<u8>>,
    name_counted: bool,
    delay: Duration,
}

impl Pending {
    /// How long the caller waits before doing the credential check.
    #[must_use]
    pub fn delay(&self) -> Duration {
        self.delay
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let mut inner = self.limiter.inner();
        if self.source_counted {
            unpending(&mut inner.pending, &self.source);
        }
        if self.name_counted
            && let Some(name) = &self.name
        {
            unpending(&mut inner.pending_names, name);
        }
    }
}

/// Counts one failure in `map` at `key` at `now`, dropping the oldest
/// window first if `map` is at `cap`, and returns the count in the
/// window.
fn count<K: std::hash::Hash + Eq + Clone>(
    map: &mut HashMap<K, Failures>,
    key: &K,
    cap: usize,
    now: Instant,
) -> u32 {
    if map.len() >= cap
        && !map.contains_key(key)
        && let Some(oldest) = map
            .iter()
            .min_by_key(|(_, f)| f.since)
            .map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
    let entry = map.entry(key.clone()).or_insert(Failures {
        since: now,
        count: 0,
    });
    if now.duration_since(entry.since) > FAILURE_WINDOW {
        *entry = Failures {
            since: now,
            count: 0,
        };
    }
    entry.count = entry.count.saturating_add(1);
    entry.count
}

/// The count of `key` in `map` at `now`, without changing it.
fn count_in<K: std::hash::Hash + Eq>(map: &HashMap<K, Failures>, key: &K, now: Instant) -> u32 {
    map.get(key)
        .filter(|failures| now.duration_since(failures.since) <= FAILURE_WINDOW)
        .map_or(0, |failures| failures.count)
}

/// Counts one attempt in flight in `map` at `key`, if `map` has room,
/// and returns whether it was counted.
fn pending<K: std::hash::Hash + Eq>(map: &mut HashMap<K, u32>, key: K, cap: usize) -> bool {
    if !map.contains_key(&key) && map.len() >= cap {
        return false;
    }
    let count = map.entry(key).or_insert(0);
    *count = count.saturating_add(1);
    true
}

/// Undoes [`pending`].
fn unpending<K: std::hash::Hash + Eq>(map: &mut HashMap<K, u32>, key: &K) {
    if let Some(count) = map.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(key);
        }
    }
}
/// The delay of a failure `over` past its threshold: none at 0, then
/// [`FIRST_DELAY`] doubling up to [`MAX_DELAY`].
fn delay(over: u32) -> Duration {
    if over == 0 {
        Duration::ZERO
    } else {
        FIRST_DELAY
            .saturating_mul(1u32 << (over - 1).min(16))
            .min(MAX_DELAY)
    }
}

/// The counts of one agent, shared by its front ends.
#[derive(Debug, Default)]
pub struct Limiter {
    inner: Mutex<Inner>,
    /// Woken each time a connection stops being counted
    /// ([`Limiter::until_unauthenticated_at_most`]).
    released: tokio::sync::Notify,
}

impl Limiter {
    /// A limiter with nothing counted.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserves this attempt's place in the slowdown before its credential
    /// check, so parallel attempts do not all do their PBKDF2 work before
    /// any delay: after the source's (or name's) threshold, each attempt in
    /// flight gets the next doubling delay
    /// (docs/design/frontend-auth.md §7.1). The caller waits
    /// [`Pending::delay`], then checks; a failure is still counted by
    /// [`Limiter::failed`], whose delay is reduced by what was already
    /// waited. A success leaves no failure, and the pending count goes with
    /// the [`Pending`].
    pub fn reserve(self: &Arc<Self>, ip: IpAddr, name: Option<&str>) -> Pending {
        let now = Instant::now();
        let source = Source::of(ip);
        let threshold = if ip.is_loopback() {
            LOOPBACK_FAILURES
        } else {
            FAILURES_BEFORE_SLOWING
        };
        let name = name.map(|name| {
            name.as_bytes()[..name.len().min(crate::credentials::MAX_LOGIN_NAME_LEN)].to_vec()
        });
        let mut inner = self.inner();
        let source_counted = pending(&mut inner.pending, source, MAX_SOURCES);
        let name_counted = name
            .as_ref()
            .is_some_and(|name| pending(&mut inner.pending_names, name.clone(), MAX_NAMES));
        let over = (count_in(&inner.failures, &source, now)
            .saturating_add(inner.pending.get(&source).copied().unwrap_or(0)))
        .saturating_sub(threshold);
        let over_by_name = name.as_ref().map_or(0, |name| {
            (count_in(&inner.names, name, now)
                .saturating_add(inner.pending_names.get(name).copied().unwrap_or(0)))
            .saturating_sub(NAME_FAILURES_BEFORE_SLOWING)
        });
        drop(inner);
        Pending {
            limiter: Arc::clone(self),
            source,
            source_counted,
            name,
            name_counted,
            delay: delay(over).max(delay(over_by_name)),
        }
    }

    /// Counts a failed login from `ip` naming `name` (the user the login
    /// named, if it named one) and says how to answer it: after the
    /// longer of the source's delay and the name's.
    #[must_use]
    pub fn failed(&self, ip: IpAddr, name: Option<&str>) -> Failure {
        let now = Instant::now();
        let mut inner = self.inner();
        let count_by_source = count(&mut inner.failures, &Source::of(ip), MAX_SOURCES, now);
        let threshold = if ip.is_loopback() {
            LOOPBACK_FAILURES
        } else {
            FAILURES_BEFORE_SLOWING
        };
        let over = count_by_source.saturating_sub(threshold);
        let over_by_name = name.map_or(0, |name| {
            let key =
                name.as_bytes()[..name.len().min(crate::credentials::MAX_LOGIN_NAME_LEN)].to_vec();
            count(&mut inner.names, &key, MAX_NAMES, now)
                .saturating_sub(NAME_FAILURES_BEFORE_SLOWING)
        });
        drop(inner);
        if over_by_name == 1 {
            tracing::warn!(
                name: "agent_login_slowed_for_name",
                "failed logins naming one user are now answered slowly, from every source"
            );
        }
        Failure {
            delay: delay(over).max(delay(over_by_name)),
            first: count_by_source == 1,
            failures: count_by_source,
            slowing_starts: over == 1,
            name_slowing_starts: over_by_name == 1,
        }
    }

    /// Forgets the failures from `ip` after a successful login, and
    /// remembers its source as one that has logged in, whose
    /// connections take their places in a pool strangers cannot fill.
    pub fn succeeded(&self, ip: IpAddr) {
        let source = Source::of(ip);
        let mut inner = self.inner();
        inner.failures.remove(&source);
        if inner.known.len() >= MAX_SOURCES
            && !inner.known.contains_key(&source)
            && let Some(oldest) = inner
                .known
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| *k)
        {
            inner.known.remove(&oldest);
        }
        inner.known.insert(source, Instant::now());
    }

    /// Sizes each class's pool of connections not logged in to `users`
    /// running times `connections_per_user`, the most connections they
    /// could log in on (at least one user's and one connection's).
    /// Connections already admitted stay; a smaller pool admits no more
    /// until enough have gone.
    pub fn set_pool(&self, users: usize, connections_per_user: usize) {
        self.inner().pool = users.max(1).saturating_mul(connections_per_user.max(1));
    }

    /// Each class's pool ([`Limiter::set_pool`]).
    #[must_use]
    pub fn pool(&self) -> usize {
        self.inner().pool
    }

    /// Admits a new connection from `ip` that has not logged in, if its
    /// source and its class's pool have room; the guard counts it until
    /// dropped (at login or close).
    #[must_use]
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Unauthenticated> {
        let source = Source::block(ip);
        let mut inner = self.inner();
        let class = if ip.to_canonical().is_loopback() {
            Class::Loopback
        } else if inner.known.contains_key(&Source::of(ip)) {
            Class::Known
        } else {
            Class::Stranger
        };
        let count = inner.unauthenticated.get(&source).copied().unwrap_or(0);
        if inner.by_class[class.index()] >= inner.pool || count >= MAX_UNAUTHENTICATED_PER_SOURCE {
            return None;
        }
        inner.unauthenticated.insert(source, count + 1);
        inner.by_class[class.index()] += 1;
        Some(Unauthenticated {
            limiter: Arc::clone(self),
            source,
            class,
        })
    }

    /// How many connections [`Limiter::admit`] let in that have not
    /// logged in or closed, in every class, over every boundary that
    /// admits a connection, since one limiter serves the whole agent.
    #[must_use]
    pub fn unauthenticated(&self) -> usize {
        self.inner().by_class.iter().sum()
    }

    /// Waits until at most `count` connections are counted as not logged
    /// in ([`Limiter::unauthenticated`]), woken each time one logs in or
    /// closes rather than looking again on a clock.
    ///
    /// For a caller that must know a closed connection's place is free
    /// before it opens the next: a front end notices a close only when
    /// its read fails, and the client that closed has no way to see
    /// that moment.
    pub async fn until_unauthenticated_at_most(&self, count: usize) {
        loop {
            // Made before the look: `notify_waiters` wakes a `Notified`
            // from its creation, so a release in between is not missed.
            let released = self.released.notified();
            if self.unauthenticated() <= count {
                return;
            }
            released.await;
        }
    }
}

/// A connection counted against the caps until it logs in or closes.
#[derive(Debug)]
pub struct Unauthenticated {
    limiter: Arc<Limiter>,
    source: Source,
    class: Class,
}

impl Drop for Unauthenticated {
    fn drop(&mut self) {
        {
            let mut inner = self.limiter.inner();
            let class = &mut inner.by_class[self.class.index()];
            *class = class.saturating_sub(1);
            if let Some(count) = inner.unauthenticated.get_mut(&self.source) {
                *count -= 1;
                if *count == 0 {
                    inner.unauthenticated.remove(&self.source);
                }
            }
        }
        self.limiter.released.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_slowed_after_five_failures_and_forgiven_on_success() {
        let limiter = Limiter::new();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let first = limiter.failed(ip, None);
        assert!(first.first && first.delay.is_zero());
        for _ in 2..=5 {
            let f = limiter.failed(ip, None);
            assert!(!f.first && f.delay.is_zero() && !f.slowing_starts);
        }
        let sixth = limiter.failed(ip, None);
        assert!(sixth.slowing_starts);
        assert_eq!(sixth.delay, FIRST_DELAY);
        assert_eq!(limiter.failed(ip, None).delay, FIRST_DELAY * 2);
        for _ in 0..10 {
            let _ = limiter.failed(ip, None);
        }
        assert_eq!(limiter.failed(ip, None).delay, MAX_DELAY);
        // Another source is not slowed.
        assert!(
            limiter
                .failed("192.0.2.2".parse().unwrap(), None)
                .delay
                .is_zero()
        );
        limiter.succeeded(ip);
        assert!(limiter.failed(ip, None).first);
    }

    /// Bead mimid-vc8m.5 (docs/design/multi-user-agent.md §4): failures
    /// naming one user from many sources, none of them slowed on its own,
    /// are slowed by the name; another name is not, and a success from a
    /// source does not forget the name's count.
    #[test]
    fn a_name_is_slowed_whatever_the_sources() {
        let limiter = Limiter::new();
        let source = |i: u32| -> IpAddr { format!("192.0.2.{i}").parse().unwrap() };
        for i in 0..NAME_FAILURES_BEFORE_SLOWING {
            let f = limiter.failed(source(i), Some("alice"));
            assert!(f.first && f.delay.is_zero() && !f.name_slowing_starts);
        }
        limiter.succeeded(source(0));
        let next = limiter.failed(source(200), Some("alice"));
        assert!(next.first, "a new source");
        assert!(next.name_slowing_starts && !next.slowing_starts);
        assert_eq!(next.delay, FIRST_DELAY);
        assert_eq!(
            limiter.failed(source(201), Some("alice")).delay,
            FIRST_DELAY * 2
        );
        assert!(limiter.failed(source(202), Some("bob")).delay.is_zero());
        assert!(limiter.failed(source(203), None).delay.is_zero());
        // Counted by the first MAX_LOGIN_NAME_LEN octets: a long name
        // costs no more memory than that.
        let long = "x".repeat(crate::credentials::MAX_LOGIN_NAME_LEN * 4);
        for i in 0..NAME_FAILURES_BEFORE_SLOWING {
            let _ = limiter.failed(source(100 + i), Some(&long));
        }
        assert_eq!(
            limiter
                .failed(
                    source(150),
                    Some(&long[..crate::credentials::MAX_LOGIN_NAME_LEN])
                )
                .delay,
            FIRST_DELAY
        );
    }

    /// Bead mimid-hehk.74: attempts that arrive while others are being
    /// checked each take the next delay before their own check, so a
    /// parallel burst cannot do all its PBKDF2 work first. A reservation
    /// is not a failure: once dropped, the source is as it was.
    #[test]
    fn parallel_attempts_are_delayed_before_their_checks() {
        let limiter = Arc::new(Limiter::new());
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let expected = [
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            FIRST_DELAY,
            FIRST_DELAY * 2,
            FIRST_DELAY * 4,
        ];
        let held: Vec<_> = expected
            .iter()
            .map(|expected| {
                let pending = limiter.reserve(ip, None);
                assert_eq!(pending.delay(), *expected);
                pending
            })
            .collect();
        // Reservations are not failures.
        assert!(limiter.failed(ip, None).first);
        drop(held);
        assert_eq!(limiter.reserve(ip, None).delay(), Duration::ZERO);
    }

    /// The same per name, from distinct sources so only the name's
    /// threshold is reached.
    #[test]
    fn parallel_attempts_naming_one_user_are_delayed_before_their_checks() {
        let limiter = Arc::new(Limiter::new());
        let held: Vec<_> = (0..=NAME_FAILURES_BEFORE_SLOWING + 1)
            .map(|i| {
                let ip: IpAddr = format!("192.0.2.{}", i + 1).parse().unwrap();
                limiter.reserve(ip, Some("alice"))
            })
            .collect();
        assert_eq!(
            held[NAME_FAILURES_BEFORE_SLOWING as usize].delay(),
            FIRST_DELAY
        );
        assert_eq!(
            held[NAME_FAILURES_BEFORE_SLOWING as usize + 1].delay(),
            FIRST_DELAY * 2
        );
        drop(held);
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(limiter.reserve(ip, Some("alice")).delay(), Duration::ZERO);
    }

    /// The count in a window is still there at its far edge and starts
    /// again only once the window has passed.
    #[test]
    fn a_failure_count_expires_only_past_the_window() {
        let window = Duration::from_secs(10 * 60);
        let start = Instant::now();
        let key = Source::of("192.0.2.1".parse().unwrap());
        let mut map = HashMap::new();
        assert_eq!(count(&mut map, &key, MAX_SOURCES, start), 1);
        assert_eq!(
            count(
                &mut map,
                &key,
                MAX_SOURCES,
                start + window - Duration::from_millis(1)
            ),
            2
        );
        assert_eq!(
            count(&mut map, &key, MAX_SOURCES, start + window),
            3,
            "an entry exactly one window old is still counted"
        );
        assert_eq!(count_in(&map, &key, start + window), 3);
        assert_eq!(
            count(
                &mut map,
                &key,
                MAX_SOURCES,
                start + window + Duration::from_millis(1)
            ),
            1,
            "past the window the count starts again"
        );
        assert_eq!(
            count_in(&map, &key, start + window + Duration::from_millis(1)),
            1
        );
    }

    /// At either cap a new key makes room by dropping the oldest window;
    /// a key already tracked does not.
    #[test]
    fn full_failure_maps_evict_the_oldest_window() {
        const CAP: usize = 4096;
        assert_eq!(MAX_SOURCES, CAP);
        assert_eq!(MAX_NAMES, CAP);
        for cap in [MAX_SOURCES, MAX_NAMES] {
            let start = Instant::now();
            let mut map = HashMap::new();
            for i in 0..cap {
                count(
                    &mut map,
                    &i,
                    cap,
                    start + Duration::from_millis(u64::try_from(i).unwrap()),
                );
            }
            assert_eq!(map.len(), cap);
            let existing = cap - 1;
            count(
                &mut map,
                &existing,
                cap,
                start + Duration::from_millis(u64::try_from(cap).unwrap()),
            );
            assert!(map.contains_key(&0), "a key already tracked is not new");
            assert_eq!(map.len(), cap);
            let added = cap;
            count(
                &mut map,
                &added,
                cap,
                start + Duration::from_millis(u64::try_from(cap).unwrap() + 1),
            );
            assert_eq!(map.len(), cap);
            assert!(!map.contains_key(&0), "the oldest window is evicted first");
            assert!(map.contains_key(&existing));
            assert!(map.contains_key(&added));
        }
    }

    #[test]
    fn loopback_gets_twenty_and_ipv6_counts_per_slash_64() {
        let limiter = Limiter::new();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        for _ in 0..LOOPBACK_FAILURES {
            assert!(limiter.failed(loopback, None).delay.is_zero());
        }
        assert_eq!(limiter.failed(loopback, None).delay, FIRST_DELAY);
        for i in 0..FAILURES_BEFORE_SLOWING {
            let ip: IpAddr = format!("2001:db8:1:2::{i}").parse().unwrap();
            assert!(limiter.failed(ip, None).delay.is_zero());
        }
        assert_eq!(
            limiter
                .failed("2001:db8:1:2:ffff::1".parse().unwrap(), None)
                .delay,
            FIRST_DELAY
        );
        assert!(
            limiter
                .failed("2001:db8:1:3::1".parse().unwrap(), None)
                .delay
                .is_zero()
        );
    }

    #[test]
    fn unauthenticated_connections_are_capped() {
        let limiter = Arc::new(Limiter::new());
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let held: Vec<_> = (0..MAX_UNAUTHENTICATED_PER_SOURCE)
            .map(|_| limiter.admit(ip).unwrap())
            .collect();
        assert!(limiter.admit(ip).is_none());
        drop(held);
        let mut held = Vec::new();
        for i in 0..limiter.pool() {
            let ip: IpAddr = format!("192.0.2.{}", i / 4 + 10).parse().unwrap();
            held.push(limiter.admit(ip).unwrap());
        }
        assert!(limiter.admit("198.51.100.1".parse().unwrap()).is_none());
        held.pop();
        assert!(limiter.admit("198.51.100.1".parse().unwrap()).is_some());
    }

    /// Bead mimid-hehk.294: the pool is the users running times
    /// `connections_per_user`, so a second user doubles what strangers
    /// may hold, and a user stopping halves it again without dropping
    /// the connections already let in.
    #[test]
    fn the_pool_grows_and_shrinks_with_the_users_running() {
        let limiter = Arc::new(Limiter::new());
        assert_eq!(limiter.pool(), crate::connections::MAX_CONNECTIONS_PER_USER);
        limiter.set_pool(1, 4);
        let stranger = |i: usize| -> IpAddr { format!("192.0.2.{}", i + 10).parse().unwrap() };
        let mut held: Vec<_> = (0..4)
            .map(|i| limiter.admit(stranger(i)).unwrap())
            .collect();
        assert!(limiter.admit(stranger(4)).is_none());
        limiter.set_pool(2, 4);
        assert_eq!(limiter.pool(), 8);
        held.extend((4..8).map(|i| limiter.admit(stranger(i)).unwrap()));
        assert!(limiter.admit(stranger(8)).is_none());
        limiter.set_pool(1, 4);
        assert_eq!(limiter.unauthenticated(), 8);
        held.truncate(4);
        assert!(limiter.admit(stranger(9)).is_none(), "4 of a pool of 4");
        held.pop();
        assert!(limiter.admit(stranger(9)).is_some());
        // No running user still leaves one user's worth of one place.
        limiter.set_pool(0, 0);
        assert_eq!(limiter.pool(), 1);
    }

    /// Bead mimid-hehk.294: four sources off loopback, each holding its
    /// whole allowance, leave room for a loopback login and for a source
    /// that has logged in before; a third stranger source past the pool
    /// is refused.
    #[test]
    fn strangers_filling_their_share_lock_out_neither_loopback_nor_known_sources() {
        let limiter = Arc::new(Limiter::new());
        let known: IpAddr = "198.51.100.7".parse().unwrap();
        limiter.succeeded(known);
        let mut held = Vec::new();
        for source in 1..=4 {
            let ip: IpAddr = format!("192.0.2.{source}").parse().unwrap();
            while let Some(guard) = limiter.admit(ip) {
                held.push(guard);
                assert!(held.len() <= 4 * MAX_UNAUTHENTICATED_PER_SOURCE);
            }
        }
        assert!(
            limiter.admit("203.0.113.1".parse().unwrap()).is_none(),
            "a further stranger is refused once strangers fill their share"
        );
        assert!(limiter.admit("127.0.0.1".parse().unwrap()).is_some());
        assert!(limiter.admit("::1".parse().unwrap()).is_some());
        assert!(limiter.admit(known).is_some());
    }

    /// Bead mimid-hehk.294: unauthenticated connections from IPv6 are
    /// counted per /56, so the /64s of one /56 share one allowance, and
    /// the next /56 has its own.
    #[test]
    fn ipv6_unauthenticated_connections_are_counted_per_slash_56() {
        let limiter = Arc::new(Limiter::new());
        let held: Vec<_> = (0..MAX_UNAUTHENTICATED_PER_SOURCE)
            .map(|_| limiter.admit("2001:db8:0:1::1".parse().unwrap()).unwrap())
            .collect();
        assert!(limiter.admit("2001:db8:0:ff::1".parse().unwrap()).is_none());
        assert!(
            limiter
                .admit("2001:db8:0:100::1".parse().unwrap())
                .is_some()
        );
        drop(held);
    }

    /// The count of connections not logged in falls as each one logs in
    /// or closes: a count that only climbed would report half-open
    /// connections that are gone for the life of the daemon.
    #[test]
    fn the_unauthenticated_count_falls_when_a_connection_goes() {
        let limiter = Arc::new(Limiter::new());
        assert_eq!(limiter.unauthenticated(), 0);
        let one = limiter.admit("192.0.2.1".parse().unwrap()).unwrap();
        let two = limiter.admit("192.0.2.1".parse().unwrap()).unwrap();
        let three = limiter.admit("198.51.100.1".parse().unwrap()).unwrap();
        assert_eq!(limiter.unauthenticated(), 3);
        drop(two);
        assert_eq!(limiter.unauthenticated(), 2);
        drop((one, three));
        assert_eq!(limiter.unauthenticated(), 0);
    }

    /// A waiter for the count is woken by the connection that goes,
    /// from another task, and returns at once when the count is already
    /// low enough.
    #[tokio::test]
    async fn a_waiter_for_the_count_is_woken_when_a_connection_goes() {
        let limiter = Arc::new(Limiter::new());
        limiter.until_unauthenticated_at_most(0).await;
        let one = limiter.admit("192.0.2.1".parse().unwrap()).unwrap();
        let two = limiter.admit("192.0.2.1".parse().unwrap()).unwrap();
        let waiter = tokio::spawn({
            let limiter = Arc::clone(&limiter);
            async move { limiter.until_unauthenticated_at_most(1).await }
        });
        let closer = tokio::spawn(async move { drop(one) });
        closer.await.unwrap();
        waiter.await.unwrap();
        assert_eq!(limiter.unauthenticated(), 1);
        drop(two);
    }
}
