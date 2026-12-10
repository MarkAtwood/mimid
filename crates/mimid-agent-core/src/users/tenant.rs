//! [`Tenant`]: the handle every per-user query of the agent's database is
//! made through (docs/design/multi-user-agent.md §3; bead mimid-vc8m.4).
//! INVENTED, NOT FROM SPEC: MIMI says nothing about how many users one
//! client process serves.
//!
//! A `Tenant` is made only in [`crate::users`], from a `users` row it has
//! just read or written, by:
//!
//! - [`crate::users::single_user`] and [`crate::users::single_user_at`],
//!   the daemon's one user (and the CLI's) as it starts that user's loops;
//! - [`crate::users::add`] and [`crate::users::ensure`], enrolment, which
//!   makes the row;
//! - [`crate::users::enabled_users`] and [`crate::users::enabled_at`],
//!   the daemon that runs every enabled user of the table as it starts
//!   each one's loops (bead mimid-vc8m.6);
//! - [`crate::users::only_user`] and [`crate::users::named`], the
//!   operator's tools that read a database file without a configuration
//!   (`dump`, `danger`);
//! - [`crate::users::accounts`], every user's row for mimid-agent-store's
//!   credential checks, which hand on one user's `Tenant` only when a
//!   credential of that user's matched (docs/design/multi-user-agent.md
//!   §4; bead mimid-vc8m.5).
//!
//! Everything else gets one from something that was built for it: an
//! [`crate::Agent`] keeps the `Tenant` it was opened for
//! ([`crate::Agent::tenant`]), and mimid-agent-store's credential checks
//! answer with the `Tenant` of the user whose credential matched. There is
//! no constructor from a bare id outside this module, and a [`UserId`]
//! alone opens nothing.

use std::fmt;

use rusqlite::Connection;

use super::UserId;

/// One user of the agent's database, as a credential check or the daemon
/// established it (see the module documentation). Cloned, not copied, so
/// that handing one on is a visible act.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Tenant {
    user: UserId,
}

impl Tenant {
    /// The `Tenant` of the `users` row whose `id` is `user`, which the
    /// caller in [`crate::users`] has just read or written.
    pub(super) fn of_row(user: UserId) -> Self {
        Self { user }
    }

    /// The user's `users.id`, the value every per-user row is keyed by.
    #[must_use]
    pub fn user_id(&self) -> UserId {
        self.user
    }

    /// `connection` scoped to this user: the only way this crate's
    /// per-user queries get their user.
    pub(crate) fn on<'c>(&self, connection: &'c Connection) -> Db<'c> {
        Db {
            connection,
            user: self.user,
        }
    }
}

impl fmt::Debug for Tenant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Tenant").field(&self.user.get()).finish()
    }
}

/// A connection to the agent's database for one user's rows
/// ([`Tenant::on`]): each of this crate's per-user queries takes one in
/// place of a connection and a user, so a query cannot be handed the one
/// without the other.
#[derive(Clone, Copy)]
pub(crate) struct Db<'c> {
    connection: &'c Connection,
    user: UserId,
}

impl<'c> Db<'c> {
    /// The connection.
    pub(crate) fn connection(self) -> &'c Connection {
        self.connection
    }

    /// Whose rows a query names.
    pub(crate) fn user(self) -> UserId {
        self.user
    }
}

impl fmt::Debug for Db<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db")
            .field("user", &self.user.get())
            .finish_non_exhaustive()
    }
}
