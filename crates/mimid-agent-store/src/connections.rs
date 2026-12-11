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
    /// The name the refusal's line gives it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Irc => "irc",
            Self::JmapWebSocket => "jmap-websocket",
            Self::JmapEventSource => "jmap-eventsource",
        }
    }
}

/// One user's open long-lived connections.
#[derive(Debug)]
pub struct Connections {
    /// How many are open; a watch so a caller can wait for a change.
    open: Arc<watch::Sender<usize>>,
    /// The most that may be.
    max: usize,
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
            max,
        }
    }

    /// The most that may be open at once.
    #[must_use]
    pub fn max(&self) -> usize {
        self.max
    }

    /// Takes a place for a connection of `kind` of `user`'s, held until
    /// the guard drops; `None`, with a rate-limited WARN, when `user`
    /// already has [`Connections::max`] open. `user` is the user
    /// URI, which the line names; nothing secret is logged.
    pub fn admit(&self, kind: Kind, user: &str) -> Option<ConnectionGuard> {
        let admitted = self.open.send_if_modified(|open| {
            if *open < self.max {
                *open += 1;
                true
            } else {
                false
            }
        });
        if admitted {
            return Some(ConnectionGuard {
                open: Arc::clone(&self.open),
            });
        }
        if let Some(suppressed) = Refusal::AgentConnectionCapReached.count() {
            tracing::warn!(
                name: "agent_connection_cap_reached",
                front_end = kind.as_str(),
                user,
                max = self.max,
                suppressed,
                "a connection was refused: its user has the most connections open at once"
            );
        }
        None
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

/// One connection's place under [`Connections::max`], given back
/// when dropped.
#[derive(Debug)]
#[must_use = "the place is given back when the guard drops"]
pub struct ConnectionGuard {
    open: Arc<watch::Sender<usize>>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.open.send_modify(|open| *open = open.saturating_sub(1));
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
}
