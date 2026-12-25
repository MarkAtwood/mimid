//! The operator's commands, run from a front end (bead mimid-9pkw;
//! docs/design/multi-user-agent.md §6). INVENTED, NOT FROM SPEC.
//!
//! The operator enrols and tends the users of an agent of its users
//! table. The CLI does it from the host; the same commands are taken by
//! `*mimid` (IRC, and the raw `MIMID` verb) and by JMAP's system Chat,
//! through [`crate::service`]'s parser and one handler. This module is the
//! seam between that front-end-neutral handler and the daemon, which
//! alone can start and stop a user's loops, read `[provider]` and reach
//! the hub's loopback admin API.
//!
//! One user is an operator by a flag on their row of `users`, set only by
//! the CLI's `users operator` (`mimid_agent_core::users::set_operator_at`).
//! The [`Operator`] a store carries is built for that store's user; the
//! service asks [`Operator::is_operator`] once, in one place, before any
//! command of this module runs. A front end never decides who is an
//! operator.
//!
//! # Limitations
//!
//! - English only.
//! - The daemon builds an [`Operator`] for each running user's store.
//!   A store not built by the daemon (an embedder's) has none: there the
//!   service says the commands are unavailable.
//! - A command that makes an app password (`users add`, `users password`),
//!   whose shared admin answer is secret (`admin token`,
//!   `admin provider-key --private`, a key-material `admin dump`), or
//!   `admin danger sql`, whose arbitrary SQL can change or destroy the
//!   hub's database with no undo, is run only where its answer reaches
//!   just the operator and is kept nowhere: IRC's service notices and
//!   the front-end protocol's answer. JMAP's system Chat stores its
//!   answer as a notice for every client of the account, so there the
//!   service refuses it before it runs (decisions mimid-1wgh.221 and
//!   mimid-1wgh.386).

use std::error::Error;
use std::future::Future;
use std::pin::Pin;

/// What an operator command answers: the lines the CLI would print, or
/// the failure with its sources (the library's open-ended error at this
/// extension point; AGENTS.md).
pub type Answer = Result<Vec<String>, Box<dyn Error + Send + Sync>>;

/// What one shared hub-admin command answers: the shared handler's
/// output, whose secret flag is the fail-closed
/// [`mimid_admin::CommandOutput::is_secret`], or the failure.
pub type AdminAnswer = Result<mimid_admin::CommandOutput, Box<dyn Error + Send + Sync>>;

/// One `users` command, as [`crate::service::parse`] read it (bead
/// mimid-9pkw): the CLI's `users` commands that mean the same from a
/// front end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UsersCommand<'a> {
    /// `users add <name>`.
    Add(&'a str),
    /// `users list`.
    List,
    /// `users disable <name>`.
    Disable(&'a str),
    /// `users enable <name>`.
    Enable(&'a str),
    /// `users remove <name> [--abandon]`.
    Remove {
        /// The user's name.
        name: &'a str,
        /// Whether `--abandon` was given: delete without leaving rooms.
        abandon: bool,
    },
    /// `users password <name>`.
    Password(&'a str),
}

impl<'a> UsersCommand<'a> {
    /// The command's name in an audit event.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Add(_) => "users.add",
            Self::List => "users.list",
            Self::Disable(_) => "users.disable",
            Self::Enable(_) => "users.enable",
            Self::Remove { .. } => "users.remove",
            Self::Password(_) => "users.password",
        }
    }

    /// The user the command names, for an audit event; none for `list`.
    #[must_use]
    pub const fn target(self) -> Option<&'a str> {
        match self {
            Self::Add(name) | Self::Disable(name) | Self::Enable(name) | Self::Password(name) => {
                Some(name)
            }
            Self::Remove { name, .. } => Some(name),
            Self::List => None,
        }
    }

    /// Whether the answer carries a newly made app password, which may be
    /// shown only where the answer is kept nowhere (decision
    /// mimid-1wgh.221).
    #[must_use]
    pub const fn makes_password(self) -> bool {
        matches!(self, Self::Add(_) | Self::Password(_))
    }
}

/// The daemon's half of the operator commands: what the service asks of
/// the process that runs the users.
///
/// An implementation is made for one user of one agent's database. It
/// must not decide the front end: [`crate::service`] checks
/// [`Operator::is_operator`] once for every operator command and passes
/// [`UsersCommand`] on. Its answer is the lines the CLI prints, each as
/// its own line, or the error as the CLI would print it.
pub trait Operator: Send + Sync {
    /// Whether this user's row carries the operator flag. The one
    /// authorization check (AGENTS.md: one place per boundary); called by
    /// [`crate::service`] only.
    fn is_operator(&self) -> bool;

    /// Runs `command`, answering with the lines the CLI would print.
    /// A newly made app password is in those lines, so the caller decides
    /// first whether its answer is a place one may be shown.
    fn run<'a>(
        &'a self,
        command: UsersCommand<'a>,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>>;

    /// Runs one shared hub-admin command through `mimid_admin::handle`,
    /// answering with the handler's output.
    ///
    /// The caller has checked [`Operator::is_operator`] and, where its
    /// answer is stored, [`mimid_admin::Command::allowed_in_system_chat`]
    /// (which is false for secret output and for `danger sql`). For an
    /// answer shown once, it has checked
    /// [`mimid_admin::Command::output_is_secret`] before this method: the
    /// command's side effect (a token issued, a dump file written) has
    /// then happened. The returned output's
    /// [`mimid_admin::CommandOutput::is_secret`] is the fail-closed
    /// result the caller checks before showing or storing it.
    fn run_admin<'a>(
        &'a self,
        command: &'a mimid_admin::Command,
    ) -> Pin<Box<dyn Future<Output = AdminAnswer> + Send + 'a>> {
        let _ = command;
        Box::pin(async { Err(Box::new(std::io::Error::other(NO_ADMIN)) as _) })
    }
}

/// The answer to an operator command where no [`Operator`] is installed
/// (an embedder's store).
pub const NO_OPERATOR: &str =
    "operator commands are not available in this agent: no users table runs them";

/// The answer to a user whose row carries no operator flag.
pub const NOT_OPERATOR: &str = "only an operator may run this command; the operator flag is set from the CLI with \
     `mimid-agent <config> users operator <name>`";

/// The answer to a command that may not run where the answer would be
/// stored (JMAP's system Chat): a secret answer may be shown once only,
/// and `danger sql` has irreversible side effects even though its answer
/// is only counts.
pub const NO_STORED_SECRET: &str = "this command is not run in the system Chat: either its answer is secret (a new app password, an issued token, a private \
     provider key or a key-material dump), which may be shown only once and only to the operator, or it is `danger sql`, whose \
     statement can change or destroy the hub's database with no undo; run it from IRC (`/msg *mimid users add <name>`, \
     `users password <name>`, or the `admin` command), or with the CLI on the host. An answer in the system Chat is a stored \
     notice read by every client of this account, so it is not used for a secret or an irreversible statement";

/// The answer to a shared hub-admin command where the daemon has no
/// `[provider] admin` to run it.
pub const NO_ADMIN: &str = "the hub's admin commands are not available in this agent: \
     [provider] admin names no loopback admin API";

/// The answer to `users disable` and `users remove` of the user whose own
/// session the command came from: stopping that user would stop the
/// command itself.
pub const NOT_YOURSELF: &str = "not run from your own session: it would stop this session while the command runs. \
     Use `mimid-agent <config> users ...` on the host, or another operator's session";
