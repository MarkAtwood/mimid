//! Where a connection waits before a login picks its user
//! (docs/design/multi-user-agent.md §5; beads mimid-vc8m.6,
//! mimid-vc8m.11).
//!
//! A connection that has not logged in is served by the [`Lobby`], which
//! holds what registration needs and nothing of any user's: the server
//! name, the credential checks (the database's, across users, behind
//! [`Authenticator`], which has no read of a record), the keepalive,
//! tailnet identity, whether Web Push is on and the process's VAPID key,
//! and outside the agent's process whether the agent is up. It holds no
//! [`crate::conn::Shared`], no store and no names, so code that runs
//! before a login cannot read one user's records, by construction rather
//! than by convention.
//!
//! The one way from here to a user's [`Shared`] is [`Routes::route`],
//! with a [`Login`] the credential checks gave, or [`Routes::only`] with a
//! matched tailnet node, while one user is served.
//!
//! # Limitations
//!
//! - The lobby's facts are the front end's, not a user's, so what it
//!   tells an unregistered client is the same for every user: the
//!   capability list, `soju.im/webpush` offered when push is on for any
//!   user (the daemon switches it on for all or none), and the server
//!   name.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use mimid_agent_store::api::Authenticator;
use mimid_agent_store::credentials::Login;
use tokio::sync::watch;

use crate::conn::Shared;

/// What a connection needs before it has logged in, and nothing of any
/// user's.
pub(crate) struct Lobby {
    /// The name the server gives itself.
    pub(crate) server: String,
    /// The credential checks, across users: the agent's
    /// [`mimid_agent_store::credentials::Logins`] in process, the agent's
    /// answers over the socket outside it.
    pub(crate) credentials: Arc<dyn Authenticator>,
    /// See [`crate::IrcOptions::ping_after`].
    pub(crate) ping_after: Duration,
    /// See [`crate::IrcOptions::pong_within`].
    pub(crate) pong_within: Duration,
    /// The VAPID public key once Web Push is switched on: one for the
    /// process (docs/design/multi-user-agent.md §5), so CAP LS offers
    /// `soju.im/webpush` the same to every connection.
    vapid_public: OnceLock<String>,
    /// Tailnet identity, once switched on (docs/design/frontend-auth.md
    /// §4.6).
    peer_identity: OnceLock<Arc<dyn crate::PeerIdentity>>,
    /// REHASH, once switched on, for a user added later
    /// ([`crate::IrcRoster::add`]).
    reload: OnceLock<Arc<dyn crate::Reload>>,
    /// Outside the agent's process, the connection to the agent's status
    /// (decision mimid-1wgh.301); `None` in process.
    agent_status: Option<watch::Receiver<mimid_frontend_client::Status>>,
}

impl Lobby {
    pub(crate) fn new(
        options: &crate::IrcOptions,
        credentials: Arc<dyn Authenticator>,
        agent_status: Option<watch::Receiver<mimid_frontend_client::Status>>,
    ) -> Self {
        Self {
            server: options.server_name.clone(),
            credentials,
            ping_after: options.ping_after,
            pong_within: options.pong_within,
            vapid_public: OnceLock::new(),
            peer_identity: OnceLock::new(),
            reload: OnceLock::new(),
            agent_status,
        }
    }

    /// Whether Web Push is on.
    pub(crate) fn web_push(&self) -> bool {
        self.vapid_public.get().is_some()
    }

    /// Switches Web Push on with the process's VAPID public key; a
    /// second call changes nothing.
    pub(crate) fn enable_web_push(&self, vapid_public: &str) {
        let _ = self.vapid_public.set(vapid_public.to_owned());
    }

    /// Tailnet identity, if the daemon switched it on.
    pub(crate) fn peer_identity(&self) -> Option<Arc<dyn crate::PeerIdentity>> {
        self.peer_identity.get().cloned()
    }

    /// Switches tailnet identity on; a second call changes nothing.
    pub(crate) fn enable_peer_identity(&self, identity: Arc<dyn crate::PeerIdentity>) {
        let _ = self.peer_identity.set(identity);
    }

    /// REHASH, if the daemon switched it on.
    pub(crate) fn reload(&self) -> Option<Arc<dyn crate::Reload>> {
        self.reload.get().cloned()
    }

    /// Switches REHASH on; a second call changes nothing.
    pub(crate) fn enable_rehash(&self, reload: Arc<dyn crate::Reload>) {
        let _ = self.reload.set(reload);
    }

    /// Outside the agent's process, the agent's status, to follow.
    pub(crate) fn agent_status(&self) -> Option<watch::Receiver<mimid_frontend_client::Status>> {
        self.agent_status.clone()
    }

    /// Whether the front end runs outside the agent and cannot reach it
    /// now: what a failed login is then told by (decision
    /// mimid-1wgh.301).
    pub(crate) fn agent_is_down(&self) -> bool {
        self.agent_status
            .as_ref()
            .is_some_and(|status| matches!(*status.borrow(), mimid_frontend_client::Status::Down))
    }
}

/// The lobby and the users one front end serves, each with its
/// [`Shared`] over that user's one store.
///
/// The users are private to this module: a connection reaches one only
/// through a login ([`Routes::route`], [`Routes::only`]). Once it has,
/// it is served by that user's `Shared` for its life, so every
/// connection of one user is served by the same store and sees the same
/// change feed, as with a bouncer.
///
/// The users change while the front end serves: the daemon adds a user
/// it starts and removes one it stops ([`crate::IrcRoster`]; bead
/// mimid-vc8m.7.2). A connection already bound keeps its `Shared`; the
/// daemon closes those of a user it stops through the user's
/// connection guards.
pub(crate) struct Routes {
    lobby: Arc<Lobby>,
    users: std::sync::RwLock<Vec<Arc<Shared>>>,
}

impl Routes {
    /// `lobby` in front of `users`, which may be none yet.
    pub(crate) fn new(lobby: Arc<Lobby>, users: Vec<Arc<Shared>>) -> Self {
        Self {
            lobby,
            users: std::sync::RwLock::new(users),
        }
    }

    fn users(&self) -> std::sync::RwLockReadGuard<'_, Vec<Arc<Shared>>> {
        self.users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn users_mut(&self) -> std::sync::RwLockWriteGuard<'_, Vec<Arc<Shared>>> {
        self.users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Serves `shared`'s user from now on.
    pub(crate) fn add(&self, shared: Arc<Shared>) {
        self.users_mut().push(shared);
    }

    /// Serves the user `is_it` picks no longer: a login of theirs binds
    /// nothing from now on. Whether there was one.
    pub(crate) fn remove(&self, is_it: impl Fn(&Shared) -> bool) -> bool {
        let mut users = self.users_mut();
        let before = users.len();
        users.retain(|shared| !is_it(shared));
        users.len() != before
    }

    /// Where a connection starts.
    pub(crate) fn lobby(&self) -> &Arc<Lobby> {
        &self.lobby
    }

    /// The `Shared` of `login`'s user, if this front end serves it: the
    /// one place a connection is bound to its user. A login of a user
    /// this front end does not run (a user disabled since the start, or
    /// none) is no login here.
    pub(crate) fn route(&self, login: &Login) -> Option<Arc<Shared>> {
        self.users()
            .iter()
            .find(|shared| shared.serves(login))
            .cloned()
    }

    /// The one user's `Shared`, for a connection `matched` lets in with
    /// no credential (a tailnet node, docs/design/frontend-auth.md §4.6):
    /// `None` when this front end serves several users, since nothing
    /// then says whose the connection is.
    pub(crate) fn only(&self, matched: &crate::PeerName) -> Option<Arc<Shared>> {
        let _ = matched;
        match self.users().as_slice() {
            [only] => Some(Arc::clone(only)),
            _ => None,
        }
    }

    /// Whether this front end serves exactly one user, so a matched
    /// tailnet node could be let in ([`Routes::only`]).
    pub(crate) fn serves_one(&self) -> bool {
        self.users().len() == 1
    }
}
