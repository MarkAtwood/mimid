//! The cap on one user's long-lived connections
//! (docs/design/multi-user-agent.md §7; bead mimid-vc8m.10).
//!
//! Every connection of one user is served by that user's one
//! [`crate::Store`], so the count is the store's ([`crate::Store::connections`])
//! and is shared by every front end in the agent's process. What is
//! counted, from the moment a login bound the connection to its user
//! until the connection ends:
//!
//! - an IRC connection, from the end of its registration
//!   ([`Kind::Irc`]);
//! - a JMAP WebSocket (`/jmap/ws`, RFC 8887), from before its upgrade is
//!   answered ([`Kind::JmapWebSocket`]);
//! - a JMAP EventSource stream (`/jmap/eventsource`, RFC 8620 §7.3),
//!   from before its response is sent ([`Kind::JmapEventSource`]).
//!
//! Not counted: a JMAP request and its response, an upload or a
//! download, which end on their own and are bounded by the listener's
//! requests in flight; a connection that has not logged in, which the
//! credential limiter caps (`crate::credentials::limits`); and the
//! front-end socket's connections, which are a front end's and not a
//! user's client.
//!
//! [`Connections::admit`] is the one check. Each front end calls it at
//! the place its login binds a connection to the user, and holds the
//! [`ConnectionGuard`] it returns for the connection's life, so a place
//! is given back when the connection's task ends however it ends.
//!
//! The same guards are how the daemon lets go of a user it stops
//! (docs/design/multi-user-agent.md §6; bead mimid-vc8m.7.2): whatever
//! else works on the user's store for a while (a JMAP request, a
//! front-end socket connection) holds an uncounted guard
//! ([`Connections::hold`]), and [`Connections::close`] tells every
//! holder to end ([`ConnectionGuard::closed`]), refuses new ones, and
//! waits until the last guard is dropped.
//!
//! # Limitations
//!
//! - The connections of an IRC front end outside the agent's process
//!   (`mimid-irc`) are not counted: the agent sees that front end's one
//!   socket and not its clients.
//! - The cap is the same for every user: the agent's
//!   `connections_per_user` setting, [`MAX_CONNECTIONS_PER_USER`] when
//!   it is left out (bead mimid-vc8m.13).
//! - A refusal is logged at WARN once per
//!   [`mimid_telemetry::refusals::WINDOW`] for the whole process, not
//!   per user (`mimid.refusals` counts every one).

use std::sync::Arc;

use mimid_telemetry::refusals::Refusal;
use tokio::sync::watch;

/// The most long-lived connections one user may have open at once,
/// across IRC and JMAP, unless the agent's `connections_per_user` sets
/// another ([`Connections::with_max`]; bead mimid-vc8m.13). INVENTED,
/// NOT FROM SPEC (docs/design/multi-user-agent.md §7).
///
/// A person runs a client or two on each of a few devices: a phone, a
/// laptop and a desktop, each with an IRC client and a JMAP client that
/// holds a WebSocket or an EventSource, is about six; browser tabs and a
/// reconnect that overlaps the old connection for a moment add a few
/// more. Sixteen is above that with room to spare, and low enough that
/// one user's runaway client, reconnecting in a loop without closing,
/// cannot hold more than a small share of the agent's tasks, sockets and
/// change-feed subscribers while the users are tens.
pub const MAX_CONNECTIONS_PER_USER: usize = 16;

/// Which kind of connection took a place, for the refusal's line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// A registered IRC connection.
    Irc,
    /// A JMAP WebSocket.
    JmapWebSocket,
    /// A JMAP EventSource stream.
    JmapEventSource,
}

impl Kind {
    /// Which front end it belongs to, for the refusal's `front_end`
    /// field. Several kinds share one front end, which is why this and
    /// [`Self::transport`] are two fields and not one: an operator
    /// filtering `front_end="jmap"` must see the WebSocket and the
    /// EventSource alike (bead mimid-hehk.211.1).
    #[must_use]
    pub const fn front_end(self) -> &'static str {
        match self {
            Self::Irc => "irc",
            Self::JmapWebSocket | Self::JmapEventSource => "jmap",
        }
    }

    /// How it connected, for the refusal's `transport` field.
    #[must_use]
    pub const fn transport(self) -> &'static str {
        match self {
            Self::Irc => "irc",
            Self::JmapWebSocket => "websocket",
            Self::JmapEventSource => "eventsource",
        }
    }
}

/// A test's hook into [`Connections::guard_unless_closed`], run after a
/// guard's count is taken and before `closing` is checked (bead
/// mimid-hehk.70).
#[cfg(test)]
struct TestHook(Arc<dyn Fn() + Send + Sync + 'static>);

#[cfg(test)]
impl std::fmt::Debug for TestHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestHook(..)")
    }
}

/// One user's open long-lived connections.
#[derive(Debug)]
pub struct Connections {
    /// How many are open; a watch so a caller can wait for a change.
    open: Arc<watch::Sender<usize>>,
    /// How many guards of either kind are held.
    held: Arc<watch::Sender<usize>>,
    /// Becomes true at [`Connections::close`].
    closing: watch::Sender<bool>,
    /// The most that may be.
    max: usize,
    /// Runs after a guard's count is taken and before `closing` is
    /// checked, so a test can hold a caller in that window (bead
    /// mimid-hehk.70).
    #[cfg(test)]
    hook: Option<TestHook>,
}

impl Default for Connections {
    fn default() -> Self {
        Self::new()
    }
}

impl Connections {
    /// None open, at most [`MAX_CONNECTIONS_PER_USER`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max(MAX_CONNECTIONS_PER_USER)
    }

    /// None open, at most `max`. A `max` of 0 refuses every connection;
    /// the agent's configuration refuses that value before it gets here.
    #[must_use]
    pub fn with_max(max: usize) -> Self {
        Self {
            open: Arc::new(watch::Sender::new(0)),
            held: Arc::new(watch::Sender::new(0)),
            closing: watch::Sender::new(false),
            max,
            #[cfg(test)]
            hook: None,
        }
    }

    /// A [`Connections::with_max`] whose guard calls `hook` after its
    /// count is taken and before `closing` is checked (bead
    /// mimid-hehk.70).
    #[cfg(test)]
    fn with_hook(max: usize, hook: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            hook: Some(TestHook(Arc::new(hook))),
            ..Self::with_max(max)
        }
    }

    /// The most that may be open at once.
    #[must_use]
    pub fn max(&self) -> usize {
        self.max
    }

    /// Takes a place for a connection of `kind` of `user`'s, held until
    /// the guard drops; `None`, with a rate-limited WARN, when `user`
    /// already has [`Connections::max`] open, and `None` without one once
    /// [`Connections::close`] was called. `user` is the user URI, which
    /// the line names; nothing secret is logged.
    pub fn admit(&self, kind: Kind, user: &str) -> Option<ConnectionGuard> {
        let mut guard = self.guard_unless_closed()?;
        let admitted = self.open.send_if_modified(|open| {
            if *open < self.max {
                *open += 1;
                true
            } else {
                false
            }
        });
        if !admitted {
            drop(guard);
            if let Some(suppressed) = Refusal::AgentConnectionCapReached.count() {
                tracing::warn!(
                    name: "agent_connection_cap_reached",
                    front_end = kind.front_end(),
                    transport = kind.transport(),
                    user,
                    max = self.max,
                    suppressed,
                    "a connection was refused: its user has the most connections open at once"
                );
            }
            return None;
        }
        // The place is the guard's from now on: dropping it gives the
        // place back with the count.
        guard.open = Some(Arc::clone(&self.open));
        Some(guard)
    }

    /// A guard that is not counted under [`Connections::max`], for work
    /// on the user's store that [`Connections::close`] must wait for (a
    /// request in flight, a front end's connection); `None` once closed.
    #[must_use]
    pub fn hold(&self) -> Option<ConnectionGuard> {
        self.guard_unless_closed()
    }

    /// A guard whose count is taken before `closing` is checked.
    ///
    /// [`Connections::close`] writes `closing` before it reads the
    /// count, and this writes the count before it reads `closing`. Each
    /// is one watch operation, atomic under its channel's lock, so the
    /// two cannot both miss: if this reads `closing` false, that read
    /// comes before close's write, and close's later read of the count
    /// sees this guard; if close reads zero, its write comes before this
    /// read, and this sees closing. A guard is therefore never handed
    /// out after close returned, and close always waits for a count
    /// taken before it (bead mimid-hehk.70).
    fn guard_unless_closed(&self) -> Option<ConnectionGuard> {
        let guard = self.guard();
        #[cfg(test)]
        if let Some(hook) = &self.hook {
            (hook.0)();
        }
        if self.is_closed() {
            return None;
        }
        Some(guard)
    }

    fn guard(&self) -> ConnectionGuard {
        self.held.send_modify(|held| *held += 1);
        ConnectionGuard {
            open: None,
            held: Arc::clone(&self.held),
            closing: self.closing.subscribe(),
        }
    }

    /// Whether [`Connections::close`] was called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        *self.closing.borrow()
    }

    /// Tells every guard's holder to end ([`ConnectionGuard::closed`]),
    /// refuses every guard from now on, and returns once the last guard
    /// held is dropped: the user's connections are closed and its
    /// requests in flight have finished. The wait has no bound of its
    /// own: each holder must end at [`ConnectionGuard::closed`] or end on
    /// its own soon (the agent's HTTP requests have a body read still
    /// under way fail; bead mimid-hehk.102). For good: a user started
    /// again gets a new store.
    pub async fn close(&self) {
        self.closing.send_replace(true);
        let mut held = self.held.subscribe();
        // The sender is ours, so the wait ends only at zero.
        let _ = held.wait_for(|held| *held == 0).await;
    }

    /// How many are open now.
    #[must_use]
    pub fn open(&self) -> usize {
        *self.open.borrow()
    }

    /// Follows the number open: changes whenever a place is taken or
    /// given back.
    #[must_use]
    pub fn changes(&self) -> watch::Receiver<usize> {
        self.open.subscribe()
    }
}

/// One connection's place under [`Connections::max`] (or, from
/// [`Connections::hold`], an uncounted one), given back when dropped.
/// Drop it last, after whatever else of the user's the holder keeps:
/// [`Connections::close`] returns when it is gone.
#[derive(Debug)]
#[must_use = "the place is given back when the guard drops"]
pub struct ConnectionGuard {
    open: Option<Arc<watch::Sender<usize>>>,
    held: Arc<watch::Sender<usize>>,
    closing: watch::Receiver<bool>,
}

impl ConnectionGuard {
    /// What [`ConnectionGuard::closed`] waits on, for a holder that
    /// selects on it without borrowing the guard: it becomes true at
    /// [`Connections::close`].
    #[must_use]
    pub fn closing(&self) -> watch::Receiver<bool> {
        self.closing.clone()
    }

    /// Resolves once [`Connections::close`] was called: the holder is to
    /// end what it serves and drop the guard. At once if it was already.
    pub async fn closed(&self) {
        let mut closing = self.closing.clone();
        // An error means the Connections is gone, which is a close too.
        let _ = closing.wait_for(|closing| *closing).await;
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Some(open) = &self.open {
            open.send_modify(|open| *open = open.saturating_sub(1));
        }
        self.held.send_modify(|held| *held = held.saturating_sub(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cap is reached at [`MAX_CONNECTIONS_PER_USER`], one more is
    /// refused, and a dropped guard gives its place back.
    #[test]
    fn the_cap_holds_and_a_drop_frees_a_place() {
        let connections = Connections::new();
        let mut held: Vec<ConnectionGuard> = (0..MAX_CONNECTIONS_PER_USER)
            .map(|_| {
                connections
                    .admit(Kind::Irc, "mimi://a.example/u/alice")
                    .unwrap()
            })
            .collect();
        assert_eq!(connections.open(), MAX_CONNECTIONS_PER_USER);
        assert!(
            connections
                .admit(Kind::JmapWebSocket, "mimi://a.example/u/alice")
                .is_none()
        );
        assert_eq!(connections.open(), MAX_CONNECTIONS_PER_USER);
        held.pop();
        assert_eq!(connections.open(), MAX_CONNECTIONS_PER_USER - 1);
        let again = connections.admit(Kind::JmapEventSource, "mimi://a.example/u/alice");
        assert!(again.is_some());
        drop(held);
        drop(again);
        assert_eq!(connections.open(), 0);
    }

    /// Two users' counts are their own: one at the cap does not refuse
    /// the other.
    #[test]
    fn a_cap_is_per_user() {
        let alice = Connections::new();
        let bob = Connections::new();
        let _held: Vec<ConnectionGuard> = (0..MAX_CONNECTIONS_PER_USER)
            .map(|_| alice.admit(Kind::Irc, "mimi://a.example/u/alice").unwrap())
            .collect();
        assert!(alice.admit(Kind::Irc, "mimi://a.example/u/alice").is_none());
        assert!(bob.admit(Kind::Irc, "mimi://a.example/u/bob").is_some());
    }

    /// A close tells every holder, refuses new guards of either kind,
    /// and returns only once the last guard is dropped; an uncounted
    /// guard takes no place under the cap.
    #[tokio::test]
    async fn a_close_ends_every_guard_and_waits_for_them() {
        let connections = Arc::new(Connections::with_max(1));
        let place = connections
            .admit(Kind::Irc, "mimi://a.example/u/alice")
            .unwrap();
        let request = connections.hold().unwrap();
        assert_eq!(connections.open(), 1, "a hold is not counted");
        let closing = tokio::spawn({
            let connections = Arc::clone(&connections);
            async move { connections.close().await }
        });
        // Each holder is told, and the close waits for both.
        place.closed().await;
        request.closed().await;
        assert!(connections.is_closed());
        assert!(connections.hold().is_none());
        assert!(
            connections
                .admit(Kind::Irc, "mimi://a.example/u/alice")
                .is_none()
        );
        drop(place);
        // One guard is still held, so the close cannot have returned.
        assert!(!closing.is_finished());
        drop(request);
        closing.await.unwrap();
        assert_eq!(connections.open(), 0);
        // Closed with nothing held: at once.
        Connections::new().close().await;
    }

    /// A configured maximum replaces the default: two are let in, the
    /// third is refused.
    #[test]
    fn a_configured_max_holds() {
        let connections = Connections::with_max(2);
        assert_eq!(connections.max(), 2);
        assert_eq!(Connections::new().max(), MAX_CONNECTIONS_PER_USER);
        let _a = connections
            .admit(Kind::Irc, "mimi://a.example/u/alice")
            .unwrap();
        let _b = connections
            .admit(Kind::Irc, "mimi://a.example/u/alice")
            .unwrap();
        assert!(
            connections
                .admit(Kind::Irc, "mimi://a.example/u/alice")
                .is_none()
        );
    }

    /// Runs [`Connections::close`] on a thread of its own, so a test
    /// can hold a caller in its count-to-check window while the close
    /// runs.
    fn close_in_a_thread(connections: &Arc<Connections>) -> std::thread::JoinHandle<()> {
        let connections = Arc::clone(connections);
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(connections.close());
        })
    }

    /// Waits until [`Connections::close`] has set `closing`.
    fn closing_started(connections: &Connections) {
        let mut closing = connections.closing.subscribe();
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let _ = closing.wait_for(|closing| *closing).await;
            });
    }

    /// A holder between its count and its closing check already counts
    /// for `close`: the close sees the count, waits for it, and the
    /// holder is refused (bead mimid-hehk.70). On the old order the
    /// count was still zero here, so the close returned and the holder
    /// was handed a guard after it.
    #[test]
    fn a_hold_is_counted_before_close_can_refuse_it() {
        let at_check = Arc::new(std::sync::Barrier::new(2));
        let resume = Arc::new(std::sync::Barrier::new(2));
        let connections = Arc::new(Connections::with_hook(1, {
            let at_check = Arc::clone(&at_check);
            let resume = Arc::clone(&resume);
            move || {
                at_check.wait();
                resume.wait();
            }
        }));
        let holder = {
            let connections = Arc::clone(&connections);
            std::thread::spawn(move || connections.hold())
        };
        at_check.wait();
        assert_eq!(
            *connections.held.borrow(),
            1,
            "a holder counts before it checks closing"
        );
        let closer = close_in_a_thread(&connections);
        closing_started(&connections);
        // The count was taken before closing, so the close cannot have
        // returned while it is held.
        assert!(
            !closer.is_finished(),
            "close returned while a counted guard was held"
        );
        resume.wait();
        assert!(
            holder.join().unwrap().is_none(),
            "close began before the holder checked, so the holder is refused"
        );
        closer.join().unwrap();
        assert_eq!(*connections.held.borrow(), 0);
    }

    /// The same for the counted place: `admit` takes its guard's count
    /// before it checks closing, and a close begun in that window
    /// refuses the admission without taking a place (bead
    /// mimid-hehk.70).
    #[test]
    fn an_admission_is_counted_before_close_can_refuse_it() {
        let at_check = Arc::new(std::sync::Barrier::new(2));
        let resume = Arc::new(std::sync::Barrier::new(2));
        let connections = Arc::new(Connections::with_hook(1, {
            let at_check = Arc::clone(&at_check);
            let resume = Arc::clone(&resume);
            move || {
                at_check.wait();
                resume.wait();
            }
        }));
        let holder = {
            let connections = Arc::clone(&connections);
            std::thread::spawn(move || connections.admit(Kind::Irc, "mimi://a.example/u/alice"))
        };
        at_check.wait();
        assert_eq!(
            *connections.held.borrow(),
            1,
            "an admission counts before it checks closing"
        );
        assert_eq!(connections.open(), 0, "no place is taken before the check");
        let closer = close_in_a_thread(&connections);
        closing_started(&connections);
        // The count was taken before closing, so the close cannot have
        // returned while it is held.
        assert!(
            !closer.is_finished(),
            "close returned while a counted guard was held"
        );
        resume.wait();
        assert!(
            holder.join().unwrap().is_none(),
            "close began before the admission checked, so it is refused"
        );
        closer.join().unwrap();
        assert_eq!(connections.open(), 0, "a refused admission takes no place");
        assert_eq!(*connections.held.borrow(), 0);
    }
}
