//! `mimid-agent <config> users ...`: the operator enrols the users of an
//! agent of several (docs/design/multi-user-agent.md §6; bead
//! mimid-vc8m.7.1). INVENTED, NOT FROM SPEC.
//!
//! | Command | Does |
//! |---|---|
//! | `users add <name>` | makes `mimi://<domain>/u/<name>`'s account and live-stream token on the hub through `[provider] admin`, its row in `users`, its MLS identity and first KeyPackages, and prints an app password `<name>.<secret>`, once |
//! | `users list` | each user: name, enabled or disabled (or, asked of a running daemon, not-running: enabled, but not run), messages, rooms not left, octets of the blobs its records name |
//! | `users disable <name>` | sets `users.disabled`: its logins are refused and the daemon does not run it; its rows are kept |
//! | `users enable <name>` | clears it; through a running daemon, a start that fails leaves the row as it was |
//! | `users remove <name>` | takes the user out of every room, then deletes the hub's account and every row of the user's ([`remove`]); resumable |
//! | `users remove <name> --abandon` | deletes them without leaving the rooms, and prints what that leaves behind |
//! | `users password <name>` | replaces the user's app password named [`ENROLMENT_CREDENTIAL`] (or makes it) in one transaction, and prints the new one, once |
//! | `users operator <name> [on\|off]` | sets `users.operator` (bead mimid-9pkw): that user's IRC and JMAP sessions may run the operator's `users` commands; off by default, and set here only |
//!
//! Every command but `list` writes the database. With no daemon it takes
//! the state directory's lock and writes itself
//! ([`mimid_agent_core::StateLock`]). While a daemon holds the lock, the
//! command asks that daemon instead (note §6, "A running daemon"; bead
//! mimid-vc8m.7.2), at `POST /mimid/users/<command>` on the configuration's
//! `listen` address with the agent token, and the daemon makes the change
//! and starts or stops the user before it answers. `add` makes the hub's
//! account itself first either way: the daemon's own users endpoint does
//! not read `[provider]`, but the inline operator command does (bead
//! mimid-9pkw). A configuration with no `listen`, or with port 0, gives
//! no address to ask at, and the command is refused with
//! [`UsersError::DaemonRunning`]. `list` only reads, as `dump` does, and
//! runs beside a daemon; with an address in `listen` it asks the daemon
//! there which enabled users it does not run (`GET
//! /mimid/users/status`; bead mimid-hehk.266), and shows each as
//! `not-running`. With nothing answering there, or no token file yet,
//! it shows the rows as they are. `remove` (bead mimid-vc8m.7.3) has the daemon
//! disable the user, and does the rest itself, beside it.
//! `operator` (bead mimid-9pkw) is the exception: it writes only the
//! user's `users.operator` flag, which the daemon reads for each inline
//! command, so it writes the row directly under the file's write gate
//! whether or not the daemon runs.
//!
//! The daemon's side is `operator_router`: the endpoint is the
//! operator's, authorized by the agent token alone (an app password is
//! refused, even its user's own), and served on the plain loopback
//! listener only (`listen`), never on `[jmap] listen_tls`. Its handlers
//! call the same functions of mimid-agent-core and mimid-agent-store the
//! commands do, through the daemon's roster of running users.
//!
//! | Path | Body | Answer |
//! |---|---|---|
//! | `POST /mimid/users/add` | `{"name", "user_uri", "live_token"}` | `{"password"}` |
//! | `POST /mimid/users/disable` | `{"name"}` | `{}` |
//! | `POST /mimid/users/enable` | `{"name"}` | `{}` |
//! | `POST /mimid/users/password` | `{"name"}` | `{"password"}` |
//! | `GET /mimid/users/status` | none | `{"not_running": [<name>]}`: the enabled users the daemon does not run |
//! | `GET /mimid/users/state[?user=<name>]` | none | the selected running user's live state |
//! | `POST /mimid/users/sync[?user=<name>]` | none | the selected running user's sync report |
//! | `POST /mimid/users/do[?user=<name>]` | a `do` command, as JSON | its answer, as `/mimid/do` gives it |
//!
//! The last three are the operator's routes for the CLI's `do`,
//! `dump live` and `dump sync` (bead mimid-hehk.192): the `user` query
//! names the running user the command acts as, and is needed when several
//! run; without it the only running user is selected. They use the same
//! `http::operator_guard` as the rest of the endpoint, so an app
//! password is refused, and they are on the plain loopback listener only.
//!
//! A refusal is `400` (a malformed body or name), `404` (no such user),
//! `409` (a name taken, an enable while a user is being removed, or a
//! daemon of a configured user) or `500`, with
//! `{"error": <why>}`.
//!
//! The commands are for an agent of its users table (a configuration with
//! no `user_uri`; [`Config::serves_table`]): an agent of one configured
//! user refuses a database of two.
//!
//! # Limitations
//!
//! - `add` is not one transaction: the hub's account and token are made
//!   first, then the row. If the row cannot be written, the account is
//!   left on the hub and the error says so; `mimid admin <config>
//!   delete-user <uri>` removes it before the name is added again. Once
//!   the row is written the user is enrolled: a failure to make the MLS
//!   identity or publish KeyPackages is reported, and the daemon makes
//!   both at its next start; if it cannot then either, it logs the user
//!   as `agent_user_not_started` and serves the others (bead
//!   mimid-hehk.101), and `users enable <name>` tries again.
//! - `password` replaces the enrolment password only: the user's own app
//!   passwords (made through the system Chat or `*mimid`) are kept.
//! - Through a daemon, the command asks the address in `listen`; a
//!   daemon started with another configuration, or `listen` changed
//!   since, is not found there.
//! - A daemon answers once the user is started or stopped; one of the
//!   user's IRC connections that a login bound before the stop but that
//!   had not registered yet is refused at registration, not counted
//!   before.
//! - `list`'s blob octets count a blob once per user who names it, as of
//!   that user's last save; an upload no record names is in the user's
//!   `uploads` rows but not in this count
//!   (`mimid_agent_store::dump::usage`).

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_core::write_gate::WriteGate;
use mimid_agent_core::{Agent, AgentError, StateLock, Tenant, with_causes};
use mimid_agent_store::credentials::{AppPassword, CredentialError, Credentials};
use mimid_agent_store::operator::{NOT_YOURSELF, UsersCommand};

use mimid_admin::{AdminClient, AdminError, AdminToken, Answer, Command, Opaque};

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::config::Config;

pub mod remove;

/// The name of the app password `users add` and `users password` make,
/// as the user's `app-password list` shows it. INVENTED, NOT FROM SPEC.
pub const ENROLMENT_CREDENTIAL: &str = "enrolment";

/// The name of the live-stream token `users add` asks the hub for, as
/// `mimid admin <config> tokens <uri>` shows it. INVENTED, NOT FROM SPEC.
pub const HUB_TOKEN_NAME: &str = "mimid-agent";

/// Where the daemon serves the operator's `users` commands, on its
/// loopback listener: `POST <USERS_PATH>/<command>` (bead mimid-vc8m.7.2).
/// INVENTED, NOT FROM SPEC.
pub const USERS_PATH: &str = "/mimid/users";

/// How long a call to the hub's admin API may take, connecting included.
/// INVENTED, NOT FROM SPEC: the hub is on the same host.
pub const ADMIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Why a `users` command failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UsersError {
    /// The arguments are not a command.
    #[error(
        "usage: mimid-agent <config.toml> users add <name> | list | disable <name> | \
         enable <name> | password <name> | operator <name> [on|off] | remove <name> \
         [--abandon]"
    )]
    Usage,
    /// The configuration names its one user, so it has no users table to
    /// enrol into.
    #[error(
        "this configuration names user_uri: the users commands are for an agent of its \
         users table, whose configuration leaves out user_uri and token_file"
    )]
    ConfiguredUser,
    /// A daemon holds the state directory, and the configuration gives no
    /// address to ask it at.
    #[error(
        "{}: a running mimid-agent holds the state directory, and the configuration's \
         listen gives no address to ask it at (none, or port 0); set listen to the \
         address it serves, or stop it first",
        .0.display()
    )]
    DaemonRunning(PathBuf),
    /// The running daemon could not be asked, or refused.
    #[error("asking the running mimid-agent")]
    Daemon(#[from] crate::control::ControlError),
    /// `users add` or `users remove` with no `[provider] admin`.
    #[error(
        "no [provider] admin in the configuration: users add makes the account, and users \
         remove deletes it, through the hub's loopback admin API, its local_listen"
    )]
    NoAdmin,
    /// `[provider] admin` is not a loopback address.
    #[error("the hub's admin API at {addr} is not a loopback address")]
    AdminNotLoopback {
        /// `[provider] admin`.
        addr: SocketAddr,
    },
    /// Another process holds [`mimid_agent_core::REMOVAL_LOCK_FILE`].
    #[error(
        "{}: a users remove, or a users enable, is under way; try again when it has ended",
        .0.display()
    )]
    Removing(PathBuf),
    /// `users remove` stopped before the user's rows were deleted.
    #[error(
        "{name:?} is not removed: it stays disabled with every row kept, and `users remove \
         {name}` again goes on from here; stopped at {at}"
    )]
    NotRemoved {
        /// The user's name.
        name: String,
        /// The step, and its room.
        at: String,
        /// Why.
        #[source]
        source: Box<UsersError>,
    },
    /// The user has left a room of another provider's hub that no member
    /// is left in: the hub keeps it until its own operator closes it.
    #[error(
        "the user has left it, and no member is left in it; its hub is {hub}'s, which alone \
         can close it (there: mimid admin <config> close-room {room}). Tell its operator"
    )]
    HeldElsewhere {
        /// The room.
        room: String,
        /// Its hub's domain.
        hub: String,
    },
    /// The hub has no account for a user who has rooms left to leave, so
    /// nothing can be sent for them.
    #[error(
        "the hub has no account for the user any more, so it cannot leave {}; `--abandon` \
         deletes the user's rows without leaving",
        rooms.join(", ")
    )]
    NoAccount {
        /// The rooms.
        rooms: Vec<String>,
    },
    /// A Welcome's ratchet tree could not be had from the room's hub, so
    /// the group the user was added to cannot be joined, and so not left.
    #[error("the room's hub does not give the ratchet tree of an invite now")]
    NoRatchetTree,
    /// The user's blob files or rows could not be deleted.
    #[error(transparent)]
    Remove(#[from] mimid_agent_store::remove::RemoveError),
    /// The blob store could not be opened.
    #[error(transparent)]
    Blobs(#[from] mimid_agent_store::blobs::BlobError),
    /// The name cannot be a user's.
    #[error(
        "{0:?} is not a user name: 1 to {max} octets, no control characters, no '/'",
        max = mimid_agent_core::users::MAX_NAME_LEN
    )]
    Name(String),
    /// A user of the table has the name already.
    #[error("the users table has a user named {0:?} already")]
    Exists(String),
    /// No user of the table has the name.
    #[error("the users table has no user named {0:?}")]
    NoSuchUser(String),
    /// `[provider] admin_token_file` cannot be read, or is empty.
    #[error("[provider] admin_token_file {}: cannot be read, or is empty", path.display())]
    AdminToken {
        /// The file.
        path: PathBuf,
        /// What the system said, if it said anything.
        #[source]
        source: Option<std::io::Error>,
    },
    /// Nothing answered at `[provider] admin`, or not in time.
    #[error("the hub's admin API at {addr}: {what}: no answer")]
    AdminUnreachable {
        /// `[provider] admin`.
        addr: SocketAddr,
        /// The call.
        what: &'static str,
        /// What the HTTP client said.
        #[source]
        source: reqwest::Error,
    },
    /// The hub's admin API refused the call.
    #[error("the hub's admin API at {addr}: {what}: refused with {status} {problem}")]
    AdminRefused {
        /// `[provider] admin`.
        addr: SocketAddr,
        /// The call.
        what: &'static str,
        /// The HTTP status.
        status: u16,
        /// The problem body's `type`, or empty.
        problem: String,
    },
    /// The hub's answer is not what its admin API answers.
    #[error("the hub's admin API at {addr}: {what}: the answer is malformed")]
    AdminMalformed {
        /// `[provider] admin`.
        addr: SocketAddr,
        /// The call.
        what: &'static str,
    },
    /// The shared admin client failed before it had an answer.
    #[error("the hub's admin API at {addr}: {what}: {source}")]
    AdminClient {
        /// `[provider] admin`.
        addr: SocketAddr,
        /// The call.
        what: &'static str,
        /// Why.
        #[source]
        source: AdminError,
    },
    /// The hub's account was made, and the row was not: the account is
    /// left on the hub.
    #[error(
        "the hub has an account for {user_uri} now, and this agent has no row for it; \
         delete the account (mimid admin <hub config> delete-user {user_uri}) before \
         adding the name again"
    )]
    HubAccountLeft {
        /// The user.
        user_uri: String,
        /// Why enrolment stopped.
        #[source]
        source: Box<UsersError>,
    },
    /// The row is written and a later step failed: the user is enrolled,
    /// and the daemon finishes the identity and KeyPackages at its start.
    #[error(
        "{name:?} is enrolled, but {step} failed: the daemon makes the MLS identity and \
         KeyPackages at its next start, and `users password {name}` makes a login"
    )]
    Unfinished {
        /// The user's name.
        name: String,
        /// What failed.
        step: &'static str,
        /// Why.
        #[source]
        source: Box<UsersError>,
    },
    /// The agent's state could not be had.
    #[error(transparent)]
    Agent(#[from] AgentError),
    /// The configuration could not make the agent's.
    #[error(transparent)]
    Start(#[from] crate::StartError),
    /// The credential table refused or failed.
    #[error(transparent)]
    Credentials(#[from] CredentialError),
    /// The usage could not be read.
    #[error(transparent)]
    Read(#[from] mimid_agent_store::dump::DumpError),
    /// The output could not be written.
    #[error("writing the output")]
    Output(#[from] std::io::Error),
}

/// Runs `users <args>` for `config`, writing to `out`.
///
/// # Errors
///
/// [`UsersError::ConfiguredUser`] if the configuration names its own
/// user, so there is no table of users to act on, and
/// [`UsersError::Usage`] if `args` is no `users` command. Then, per
/// command: [`UsersError::DaemonRunning`] for the ones that must have
/// the state to themselves, [`UsersError::NoAdmin`] and
/// [`UsersError::AdminNotLoopback`] for those that need the hub's
/// admin endpoint, [`UsersError::Daemon`] for those asked of the
/// running daemon, and [`UsersError::Output`] if `out` cannot be
/// written.
pub async fn users(
    config: &Config,
    args: &[String],
    out: &mut dyn Write,
) -> Result<(), UsersError> {
    if !config.serves_table() {
        return Err(UsersError::ConfiguredUser);
    }
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["add", name] => {
            let (user_uri, password, applied) = add(config, name).await?;
            for line in enrolled_lines(name, &user_uri, config.key_packages, &password, applied) {
                writeln!(out, "{line}")?;
            }
        }
        ["list"] => list(config, out).await?,
        ["disable", name] => {
            let applied = set_disabled(config, name, true).await?;
            for line in disabled_lines(name, applied) {
                writeln!(out, "{line}")?;
            }
        }
        ["enable", name] => {
            let applied = set_disabled(config, name, false).await?;
            for line in enabled_lines(name, applied) {
                writeln!(out, "{line}")?;
            }
        }
        ["remove", name] => remove::remove(config, name, out).await?,
        ["remove", name, "--abandon"] | ["remove", "--abandon", name] => {
            remove::abandon(config, name, out).await?;
        }
        ["password", name] => {
            let password = password(config, name).await?;
            for line in new_password_lines(name, &password) {
                writeln!(out, "{line}")?;
            }
        }
        ["operator", name] => {
            set_operator_flag(config, name, true).await?;
            writeln!(
                out,
                "{name} is an operator: the users commands work from their IRC and JMAP \\
                 sessions."
            )?;
        }
        ["operator", name, state] if state.eq_ignore_ascii_case("on") => {
            set_operator_flag(config, name, true).await?;
            writeln!(
                out,
                "{name} is an operator: the users commands work from their IRC and JMAP \\
                 sessions."
            )?;
        }
        ["operator", name, state]
            if state.eq_ignore_ascii_case("off") || state.eq_ignore_ascii_case("--off") =>
        {
            set_operator_flag(config, name, false).await?;
            writeln!(
                out,
                "{name} is no longer an operator; their open sessions lose the commands at \\
                 their next use."
            )?;
        }
        _ => return Err(UsersError::Usage),
    }
    Ok(())
}

/// The lines `users disable` prints, shared with the inline operator
/// command.
/// Who carried a `users` change out, which is what its lines tell the
/// operator (bead mimid-hehk.238): elsewhere in the agent a setter's
/// `bool` means changed or found, and this one meant neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppliedBy {
    /// A running daemon did it, so the user is already enrolled,
    /// stopped or started, and its connections are already closed.
    Daemon,
    /// Written to the database only. No daemon runs, so it takes effect
    /// when one next starts.
    Database,
}

fn disabled_lines(name: &str, applied: AppliedBy) -> Vec<String> {
    vec![if applied == AppliedBy::Daemon {
        format!(
            "Disabled {name}: its logins are refused, and the running daemon has stopped it \
             and closed its connections. Its rows are kept."
        )
    } else {
        format!(
            "Disabled {name}: its logins are refused, and the daemon does not run it from its \
             next start. Its rows are kept."
        )
    }]
}

/// The lines `users enable` prints, shared with the inline operator
/// command.
fn enabled_lines(name: &str, applied: AppliedBy) -> Vec<String> {
    vec![if applied == AppliedBy::Daemon {
        format!("Enabled {name}: its logins work again, and the running daemon runs it.")
    } else {
        format!(
            "Enabled {name}: its logins work again, and the daemon runs it from its next start."
        )
    }]
}

/// The lines `users add` prints (bead mimid-vc8m.7.1), shared with the
/// inline operator command so both say the same (bead mimid-9pkw).
fn enrolled_lines(
    name: &str,
    user_uri: &str,
    key_packages: u32,
    password: &str,
    applied: AppliedBy,
) -> Vec<String> {
    let mut lines = vec![format!(
        "Enrolled {name} ({user_uri}): its account on the hub, its MLS identity and \
         {key_packages} KeyPackages."
    )];
    lines.extend(password_lines(password));
    lines.push(if applied == AppliedBy::Daemon {
        "The running daemon runs the user now.".to_owned()
    } else {
        "Start or restart the daemon to run the user.".to_owned()
    });
    lines
}

/// The lines `users password` prints, shared with the inline operator
/// command.
fn new_password_lines(name: &str, password: &str) -> Vec<String> {
    let mut lines = vec![format!(
        "A new app password for {name}; its {ENROLMENT_CREDENTIAL:?} one before is revoked."
    )];
    lines.extend(password_lines(password));
    lines
}

/// The app password shown once, as the CLI prints it.
fn password_lines(password: &str) -> Vec<String> {
    vec![
        "Its app password, for IRC and JMAP logins, is shown once:".to_owned(),
        String::new(),
        format!("    {password}"),
        String::new(),
    ]
}

/// Who writes: this process, holding the state directory's lock, or the
/// daemon that holds it, asked at its loopback address.
enum Writer {
    Here(Arc<StateLock>),
    Daemon(SocketAddr),
}

/// The state directory's lock, for a write, or, while a daemon holds it,
/// the configuration's `listen` to ask that daemon at.
fn writer(config: &Config) -> Result<Writer, UsersError> {
    match StateLock::take_dir(&config.state_dir, config.world_access()) {
        Ok(lock) => Ok(Writer::Here(Arc::new(lock))),
        Err(AgentError::Locked { path }) => match config.listen {
            Some(listen) if listen.port() != 0 => Ok(Writer::Daemon(listen)),
            _ => Err(UsersError::DaemonRunning(path)),
        },
        Err(other) => Err(other.into()),
    }
}

/// The state directory's removal lock
/// ([`mimid_agent_core::StateLock::take_removal`]): held by a removal from
/// before it disables its user until the rows are gone, and by whoever
/// enables a user (note §6.1).
pub(crate) fn take_removal(config: &Config) -> Result<StateLock, UsersError> {
    StateLock::take_removal(&config.state_dir, config.world_access()).map_err(|e| match e {
        AgentError::Locked { path } => UsersError::Removing(path),
        other => other.into(),
    })
}

/// `POST /mimid/users/<command>` with `body` to the daemon at `at`.
async fn ask(
    config: &Config,
    at: SocketAddr,
    command: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, UsersError> {
    Ok(crate::control::post_json(
        at,
        &config.state_dir,
        &format!("{USERS_PATH}/{command}"),
        body,
    )
    .await?)
}

/// The `password` member of a daemon's answer.
fn password_of(answer: &serde_json::Value) -> Result<String, UsersError> {
    answer["password"]
        .as_str()
        .map(str::to_owned)
        .ok_or(UsersError::Daemon(crate::control::ControlError::Malformed))
}

fn database(config: &Config) -> PathBuf {
    config.state_dir.join(mimid_agent_core::DATABASE_FILE)
}

/// `users add <name>` (note §6): the hub's account and live-stream token,
/// the row, the MLS identity and `key_packages` KeyPackages, and an app
/// password; through a running daemon (bead mimid-vc8m.7.2) everything
/// after the hub's is the daemon's, which also starts the user. Returns
/// the user URI, the password as shown, and whether a daemon runs the
/// user now.
///
/// # Errors
///
/// [`UsersError::DaemonRunning`], [`UsersError::NoAdmin`],
/// [`UsersError::Name`], [`UsersError::Exists`] (checked before the hub is
/// asked), the admin API's errors, [`UsersError::HubAccountLeft`] if the
/// row could not be written after the hub's account was made, and
/// [`UsersError::Unfinished`] for a failure after the row.
pub async fn add(config: &Config, name: &str) -> Result<(String, String, AppliedBy), UsersError> {
    let admin = Admin::of(config)?;
    if !mimid_agent_core::users::is_user_name(name) || name.contains('/') {
        return Err(UsersError::Name(name.to_owned()));
    }
    let writer = writer(config)?;
    let (user_uri, live_token) = hub_account(config, &admin, name).await?;
    let path = database(config);
    let left = |source: UsersError| UsersError::HubAccountLeft {
        user_uri: user_uri.clone(),
        source: Box::new(source),
    };
    let lock = match writer {
        Writer::Here(lock) => lock,
        Writer::Daemon(at) => {
            let body = serde_json::json!({
                "name": name,
                "user_uri": user_uri,
                "live_token": live_token,
            });
            return match ask(config, at, "add", &body).await {
                Ok(answer) => Ok((user_uri, password_of(&answer)?, AppliedBy::Daemon)),
                // The daemon wrote no row: the hub's account is left.
                Err(error) if mimid_agent_core::users::named_at(&path, name)?.is_none() => {
                    Err(left(error))
                }
                Err(error) => Err(error),
            };
        }
    };
    let gate = WriteGate::of(&path);
    let tenant = gate
        .with_turn(|| mimid_agent_core::users::add_at(&path, &user_uri, &live_token))
        .await
        .map_err(|e| left(e.into()))?;
    let unfinished = |step: &'static str| {
        move |source: UsersError| UsersError::Unfinished {
            name: name.to_owned(),
            step,
            source: Box::new(source),
        }
    };
    first_key_packages(config, &user_uri, live_token, &tenant, lock)
        .await
        .map_err(unfinished("making its MLS identity and KeyPackages"))?;
    let password = new_password(&path, &tenant)
        .await
        .map_err(unfinished("making its app password"))?;
    Ok((user_uri, password.shown().to_owned(), AppliedBy::Database))
}

/// The hub's half of `users add`: the name checked, then the account
/// and its live-stream token. The same whether the CLI or an inline
/// operator command asked (bead mimid-9pkw), so one enrolment path.
async fn hub_account(
    config: &Config,
    admin: &Admin,
    name: &str,
) -> Result<(String, String), UsersError> {
    if !mimid_agent_core::users::is_user_name(name) || name.contains('/') {
        return Err(UsersError::Name(name.to_owned()));
    }
    let path = database(config);
    if mimid_agent_core::users::named_at(&path, name)?.is_some() {
        return Err(UsersError::Exists(name.to_owned()));
    }
    let domain = admin.domain().await?;
    let user_uri = format!("mimi://{domain}/u/{name}");
    if mimid_agent_core::users::name_of(&user_uri) != Some(name) {
        return Err(UsersError::Name(name.to_owned()));
    }
    admin.create_user(&user_uri).await?;
    let left = |source: UsersError| UsersError::HubAccountLeft {
        user_uri: user_uri.clone(),
        source: Box::new(source),
    };
    let live_token = admin.issue_token(&user_uri).await.map_err(left)?;
    Ok((user_uri, live_token))
}

/// `users add <name>` from an operator's session on the running daemon
/// (bead mimid-9pkw): the CLI's [`hub_account`], then the daemon's
/// existing `Roster::add_user`, which writes the row, makes the identity
/// and KeyPackages, makes the app password and starts the user. Returns
/// the user URI, the password as shown, and that the daemon runs it.
pub(crate) async fn add_from_operator(
    config: &Config,
    roster: &crate::daemon::Roster,
    name: &str,
) -> Result<(String, String, AppliedBy), UsersError> {
    let admin = Admin::of(config)?;
    let (user_uri, live_token) = hub_account(config, &admin, name).await?;
    let password = roster.add_user(name, &user_uri, &live_token).await?;
    Ok((user_uri, password.shown().to_owned(), AppliedBy::Daemon))
}

/// Opens the new user's agent under `lock`, as the daemon opens it, which
/// makes the user's MLS identity, and publishes `key_packages`
/// KeyPackages; then closes it.
async fn first_key_packages(
    config: &Config,
    user_uri: &str,
    live_token: String,
    tenant: &Tenant,
    lock: Arc<StateLock>,
) -> Result<(), UsersError> {
    let agent_config = crate::daemon::agent_config(config, user_uri.to_owned(), live_token)?;
    let mut agent = Agent::open_for_held(agent_config, tenant, lock).await?;
    // Before any KeyPackage, as the daemon does, so that each lists x509
    // (bead mimid-7yn7.4.1.3).
    if let Some(trust) = config
        .x509
        .to_trust_store()
        .map_err(|e| AgentError::Invalid(format!("[x509]: {e}")))?
    {
        agent.support_x509(trust);
    }
    let published = agent.publish_key_packages(config.key_packages).await;
    agent.close().await;
    Ok(published?)
}

/// Makes the user's [`ENROLMENT_CREDENTIAL`] app password.
pub(crate) async fn new_password(
    path: &std::path::Path,
    tenant: &Tenant,
) -> Result<AppPassword, UsersError> {
    let credentials = WriteGate::of(path)
        .with_turn(|| Credentials::open(path, tenant))
        .await?;
    let (_, password) = credentials.add(ENROLMENT_CREDENTIAL, "cli").await?;
    Ok(password)
}

/// `users disable <name>` and `users enable <name>`; through a running
/// daemon, which stops or starts the user before it answers (bead
/// mimid-vc8m.7.2). Whether a daemon did.
///
/// # Errors
///
/// [`UsersError::DaemonRunning`], [`UsersError::NoSuchUser`],
/// [`UsersError::Removing`] for an enable while a user is being removed,
/// the database's, and the daemon's.
pub async fn set_disabled(
    config: &Config,
    name: &str,
    disabled: bool,
) -> Result<AppliedBy, UsersError> {
    let path = database(config);
    if mimid_agent_core::users::named_at(&path, name)?.is_none() {
        return Err(UsersError::NoSuchUser(name.to_owned()));
    }
    let writer = writer(config)?;
    // A removal beside a daemon that has stopped since does not hold the
    // state directory's lock.
    let _no_removal = match (&writer, disabled) {
        (Writer::Here(_), false) => Some(take_removal(config)?),
        _ => None,
    };
    write_disabled(config, &writer, name, disabled).await
}

/// [`set_disabled`] by `writer`.
async fn write_disabled(
    config: &Config,
    writer: &Writer,
    name: &str,
    disabled: bool,
) -> Result<AppliedBy, UsersError> {
    match writer {
        Writer::Here(_lock) => {
            let path = database(config);
            WriteGate::of(&path)
                .with_turn(|| mimid_agent_core::users::set_disabled_at(&path, name, disabled))
                .await?;
            Ok(AppliedBy::Database)
        }
        Writer::Daemon(at) => {
            let command = if disabled { "disable" } else { "enable" };
            ask(config, *at, command, &serde_json::json!({ "name": name })).await?;
            Ok(AppliedBy::Daemon)
        }
    }
}

/// `users password <name>`: the user's [`ENROLMENT_CREDENTIAL`] app
/// password replaced, or made if there is none, in one transaction
/// (`Credentials::replace`); through a running daemon if one holds the
/// state directory. The new password as shown.
///
/// # Errors
///
/// [`UsersError::DaemonRunning`], [`UsersError::NoSuchUser`], the
/// credential table's, and the daemon's.
pub async fn password(config: &Config, name: &str) -> Result<String, UsersError> {
    match writer(config)? {
        Writer::Here(_lock) => Ok(replace_password(&database(config), name)
            .await?
            .shown()
            .to_owned()),
        Writer::Daemon(at) => {
            let answer = ask(config, at, "password", &serde_json::json!({ "name": name })).await?;
            password_of(&answer)
        }
    }
}

/// What `users password` writes, with no daemon or in one.
pub(crate) async fn replace_password(
    path: &std::path::Path,
    name: &str,
) -> Result<AppPassword, UsersError> {
    let (tenant, _) = mimid_agent_core::users::named_at(path, name)?
        .ok_or_else(|| UsersError::NoSuchUser(name.to_owned()))?;
    let credentials = WriteGate::of(path)
        .with_turn(|| Credentials::open(path, &tenant))
        .await?;
    let (_, password) = credentials.replace(ENROLMENT_CREDENTIAL, "cli").await?;
    Ok(password)
}

/// `users operator <name> [on|off]` (bead mimid-9pkw): the only writer of
/// `users.operator`. It writes beside a running daemon, as `users list`
/// reads beside one: every inline operator command reads the flag for its
/// own user at the time it runs, so no reload is needed. The CLI is on the
/// host, and the flag is a property of the user's row, not of a session.
async fn set_operator_flag(config: &Config, name: &str, operator: bool) -> Result<(), UsersError> {
    let path = database(config);
    if mimid_agent_core::users::named_at(&path, name)?.is_none() {
        return Err(UsersError::NoSuchUser(name.to_owned()));
    }
    WriteGate::of(&path)
        .with_turn(|| mimid_agent_core::users::set_operator_at(&path, name, operator))
        .await?;
    tracing::info!(
        name: "agent_operator_flag",
        user = name,
        operator,
        "the operator flag was set"
    );
    Ok(())
}

/// `users list`: no lock, since it only reads. With an address in
/// `listen`, the running daemon there is asked which enabled users it
/// does not run (bead mimid-hehk.266).
async fn list(config: &Config, out: &mut dyn Write) -> Result<(), UsersError> {
    let (not_running, unasked) = match config.listen {
        Some(at) if at.port() != 0 => match not_running(config, at).await {
            Ok(names) => (names, None),
            // No daemon there, or none has run yet: the rows as they are.
            Err(UsersError::Daemon(
                crate::control::ControlError::Unreachable { .. }
                | crate::control::ControlError::Token { .. },
            )) => (Vec::new(), None),
            Err(error) => (Vec::new(), Some(error)),
        },
        _ => (Vec::new(), None),
    };
    list_with(config, out, not_running, unasked).await
}

/// [`list`] with what the running daemon says of the users it does not
/// run, for the CLI, which asks it, and for an inline operator command,
/// which asks the daemon's roster directly (bead mimid-9pkw): the same
/// listing, one handler.
pub(crate) async fn list_with<W: Write + ?Sized>(
    config: &Config,
    out: &mut W,
    not_running: Vec<String>,
    unasked: Option<UsersError>,
) -> Result<(), UsersError> {
    let usage = mimid_agent_store::dump::usage(
        &database(config),
        &config.state_dir.join(crate::BLOBS_DIR),
    )?;
    if usage.is_empty() {
        writeln!(out, "no users yet: users add <name> enrols one")?;
        return Ok(());
    }
    let width = usage
        .iter()
        .map(|u| u.name.chars().count())
        .max()
        .unwrap_or(0)
        .max("NAME".len());
    writeln!(
        out,
        "{:<width$}  {:<11}  {:>8}  {:>5}  {:>10}",
        "NAME", "STATE", "MESSAGES", "ROOMS", "BLOB-BYTES"
    )?;
    let mut any_not_running = false;
    for user in usage {
        let state = if user.disabled {
            "disabled"
        } else if not_running.contains(&user.name) {
            any_not_running = true;
            "not-running"
        } else {
            "enabled"
        };
        writeln!(
            out,
            "{:<width$}  {state:<11}  {:>8}  {:>5}  {:>10}",
            user.name, user.messages, user.rooms, user.blob_bytes
        )?;
    }
    if any_not_running {
        writeln!(
            out,
            "not-running: enabled, but the running daemon could not start it, or stopped it \
             because the hub said its token is another user's; its log says why \
             (agent_user_not_started, agent_user_stopping_wrong_user), and `users enable \
             <name>` tries again."
        )?;
    }
    if let Some(error) = unasked {
        writeln!(
            out,
            "The running daemon could not be asked which users it runs: {}",
            with_causes(&error)
        )?;
    }
    Ok(())
}

/// The names `GET /mimid/users/status` of the daemon at `at` answers as
/// not running.
async fn not_running(config: &Config, at: SocketAddr) -> Result<Vec<String>, UsersError> {
    let answer =
        crate::control::get_json(at, &config.state_dir, &format!("{USERS_PATH}/status")).await?;
    answer["not_running"]
        .as_array()
        .and_then(|names| {
            names
                .iter()
                .map(|name| name.as_str().map(str::to_owned))
                .collect()
        })
        .ok_or(UsersError::Daemon(crate::control::ControlError::Malformed))
}

/// The daemon's side of the commands (bead mimid-vc8m.7.2; the module
/// documentation): `POST /mimid/users/{add,disable,enable,password}` and
/// `GET /mimid/users/status` (bead mimid-hehk.266), for the plain
/// loopback `listener` only, behind
/// [`crate::http::operator_guard`], over `roster`. Each command once let
/// in runs on a task of its own ([`to_the_end`]).
pub(crate) fn operator_router(
    listener: Arc<crate::http::Listener>,
    roster: Arc<crate::daemon::Roster>,
) -> axum::Router {
    use axum::routing::{get, post};
    let control = crate::control::operator_router(Arc::clone(&listener));
    axum::Router::new()
        .route(&format!("{USERS_PATH}/add"), post(post_add))
        .route(&format!("{USERS_PATH}/disable"), post(post_disable))
        .route(&format!("{USERS_PATH}/enable"), post(post_enable))
        .route(&format!("{USERS_PATH}/password"), post(post_password))
        .route(&format!("{USERS_PATH}/status"), get(get_status))
        .with_state(roster)
        .merge(control)
        .layer(axum::middleware::from_fn(to_the_end))
        .layer(axum::middleware::from_fn_with_state(
            listener,
            crate::http::operator_guard,
        ))
}

/// Runs the command `request` asks for on a task of its own, and
/// answers with what it answers. A client that goes away mid-command
/// (Ctrl-C of the CLI) makes hyper drop the handler, and with it any
/// future the handler awaits: a [`crate::daemon::Roster`] change cut
/// short there would leave a user taken out of the list of those running
/// with its loops still going, or served but not in that list (bead
/// mimid-hehk.96). On a task, a command once begun runs to its end; only
/// its answer is lost.
async fn to_the_end(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    match tokio::spawn(next.run(request)).await {
        Ok(response) => response,
        // A panic: the task is never aborted.
        Err(error) => refusal(StatusCode::INTERNAL_SERVER_ERROR, &with_causes(&error)),
    }
}

/// The body of `add`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AddBody {
    name: String,
    user_uri: String,
    live_token: String,
}

/// The body of `disable`, `enable` and `password`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NameBody {
    name: String,
}

type Roster = axum::extract::State<Arc<crate::daemon::Roster>>;

/// A JSON body, or `400` saying why not.
type Body<T> = Result<axum::Json<T>, axum::extract::rejection::JsonRejection>;

async fn post_add(axum::extract::State(roster): Roster, body: Body<AddBody>) -> Response {
    let body = match body {
        Ok(axum::Json(body)) => body,
        Err(rejection) => return refusal(StatusCode::BAD_REQUEST, &rejection.body_text()),
    };
    if !mimid_agent_core::users::is_user_name(&body.name)
        || body.name.contains('/')
        || mimid_agent_core::users::name_of(&body.user_uri) != Some(body.name.as_str())
        || body.live_token.is_empty()
    {
        return answer(Err(UsersError::Name(body.name)));
    }
    let added = roster
        .add_user(&body.name, &body.user_uri, &body.live_token)
        .await;
    answer(added.map(|password| serde_json::json!({ "password": password.shown() })))
}

async fn post_disable(roster: Roster, body: Body<NameBody>) -> Response {
    set(roster, body, true).await
}

async fn post_enable(roster: Roster, body: Body<NameBody>) -> Response {
    set(roster, body, false).await
}

async fn set(
    axum::extract::State(roster): Roster,
    body: Body<NameBody>,
    disabled: bool,
) -> Response {
    match body {
        Ok(axum::Json(body)) => answer(
            roster
                .set_disabled(&body.name, disabled)
                .await
                .map(|()| serde_json::json!({})),
        ),
        Err(rejection) => refusal(StatusCode::BAD_REQUEST, &rejection.body_text()),
    }
}

async fn post_password(axum::extract::State(roster): Roster, body: Body<NameBody>) -> Response {
    match body {
        Ok(axum::Json(body)) => answer(
            roster
                .password(&body.name)
                .await
                .map(|password| serde_json::json!({ "password": password.shown() })),
        ),
        Err(rejection) => refusal(StatusCode::BAD_REQUEST, &rejection.body_text()),
    }
}

async fn get_status(axum::extract::State(roster): Roster) -> Response {
    answer(
        roster
            .not_running()
            .await
            .map(|names| serde_json::json!({ "not_running": names })),
    )
}

/// `200` with `done`, or the refusal for its error. The error's words
/// with its sources, which name no secret.
fn answer(done: Result<serde_json::Value, UsersError>) -> Response {
    match done {
        Ok(body) => (StatusCode::OK, axum::Json(body)).into_response(),
        Err(error) => {
            let status = match &error {
                UsersError::Name(_) => StatusCode::BAD_REQUEST,
                UsersError::NoSuchUser(_) => StatusCode::NOT_FOUND,
                UsersError::Exists(_) | UsersError::Removing(_) | UsersError::ConfiguredUser => {
                    StatusCode::CONFLICT
                }
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            refusal(status, &with_causes(&error))
        }
    }
}

/// A refusal with `status` and the JSON error `why`.
fn refusal(status: StatusCode, why: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": why }))).into_response()
}

/// The operator commands of one user's store, as the daemon installs
/// them (bead mimid-9pkw): the CLI's own users handlers, over the
/// running roster. One instance per user, so [`Operator::is_operator`]
/// reads that user's row and every command runs as that user.
pub(crate) struct OperatorUsers {
    config: Config,
    /// The daemon this store runs in. A weak reference: the roster owns
    /// the stores, not the other way round.
    roster: std::sync::Weak<crate::daemon::Roster>,
    tenant: Tenant,
    user_uri: String,
    name: String,
    database: PathBuf,
}

impl OperatorUsers {
    /// The operator commands for the user `user_uri` of `roster`.
    pub(crate) fn new(
        config: &Config,
        roster: std::sync::Weak<crate::daemon::Roster>,
        tenant: Tenant,
        user_uri: String,
        database: PathBuf,
    ) -> Self {
        let name = mimid_agent_core::users::name_of(&user_uri)
            .unwrap_or_default()
            .to_owned();
        Self {
            config: config.clone(),
            roster,
            tenant,
            user_uri,
            name,
            database,
        }
    }

    /// The command's lines, as the CLI prints them, or the failure with
    /// its sources. No password is logged: it is in the returned lines
    /// only.
    async fn execute(
        &self,
        command: UsersCommand<'_>,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        let what = command.name().replace('.', " ");
        let message = |text: String| -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(std::io::Error::other(text))
        };
        let roster = self
            .roster
            .upgrade()
            .ok_or_else(|| message(format!("{what}: the agent is stopping")))?;
        match command {
            UsersCommand::List => {
                let not_running = roster.not_running().await.map_err(boxed_error)?;
                let mut out = Vec::new();
                list_with(&self.config, &mut out, not_running, None)
                    .await
                    .map_err(boxed_error)?;
                Ok(text_lines(out))
            }
            UsersCommand::Add(name) => {
                let (user_uri, password, applied) = add_from_operator(&self.config, &roster, name)
                    .await
                    .map_err(boxed_error)?;
                Ok(enrolled_lines(
                    name,
                    &user_uri,
                    self.config.key_packages,
                    &password,
                    applied,
                ))
            }
            UsersCommand::Disable(name) => {
                if name == self.name {
                    return Err(message(NOT_YOURSELF.to_owned()));
                }
                roster.set_disabled(name, true).await.map_err(boxed_error)?;
                Ok(disabled_lines(name, AppliedBy::Daemon))
            }
            UsersCommand::Enable(name) => {
                roster
                    .set_disabled(name, false)
                    .await
                    .map_err(boxed_error)?;
                Ok(enabled_lines(name, AppliedBy::Daemon))
            }
            UsersCommand::Password(name) => {
                let password = roster.password(name).await.map_err(boxed_error)?;
                Ok(new_password_lines(name, password.shown()))
            }
            UsersCommand::Remove { name, abandon } => {
                if name == self.name {
                    return Err(message(NOT_YOURSELF.to_owned()));
                }
                let mut out = Vec::new();
                if abandon {
                    remove::abandon_from_operator(&self.config, name, &roster, &mut out)
                        .await
                        .map_err(boxed_error)?;
                } else {
                    remove::remove_from_operator(&self.config, name, &roster, &mut out)
                        .await
                        .map_err(boxed_error)?;
                }
                Ok(text_lines(out))
            }
            _ => Err(message(format!("{what} is not run here"))),
        }
    }

    /// One shared hub-admin command (bead mimid-49fe.4), through the
    /// shared `mimid_admin::handle` and this agent's `[provider] admin`
    /// client. The service checked the operator and the command's
    /// secret flag first; the handler's output is returned with its
    /// fail-closed secret flag for the service to check again.
    async fn execute_admin(&self, command: &Command) -> mimid_agent_store::operator::AdminAnswer {
        let admin = match Admin::of(&self.config) {
            Ok(admin) => admin,
            Err(UsersError::NoAdmin) => {
                return Err(Box::new(std::io::Error::other(
                    mimid_agent_store::operator::NO_ADMIN,
                )));
            }
            Err(error) => return Err(boxed_error(error)),
        };
        mimid_admin::handle(&admin.client, command)
            .await
            .map_err(|error| boxed_error(admin_error(admin.addr, command.name(), None, error)))
    }
}

/// A `UsersError` as the operator trait's open-ended error.
fn boxed_error(error: UsersError) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(error)
}

impl mimid_agent_store::operator::Operator for OperatorUsers {
    fn is_operator(&self) -> bool {
        match mimid_agent_core::users::is_operator_at(&self.database, &self.tenant) {
            Ok(operator) => operator,
            Err(error) => {
                tracing::warn!(
                    name: "agent_operator_flag_unreadable",
                    user = %self.user_uri,
                    error = &error as &dyn std::error::Error,
                    "whether the user is an operator could not be read; refusing"
                );
                false
            }
        }
    }

    fn run<'a>(
        &'a self,
        command: UsersCommand<'a>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = mimid_agent_store::operator::Answer> + Send + 'a>,
    > {
        Box::pin(self.execute(command))
    }

    fn run_admin<'a>(
        &'a self,
        command: &'a mimid_admin::Command,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = mimid_agent_store::operator::AdminAnswer> + Send + 'a>,
    > {
        Box::pin(self.execute_admin(command))
    }
}

/// `out` as lines, without the last empty one a trailing newline makes.
fn text_lines(out: Vec<u8>) -> Vec<String> {
    String::from_utf8(out)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The hub's loopback admin API (mimid-server's `local` module), as
/// `[provider]` names it: mimid-admin's shared client and handler, with
/// the agent's timeout.
struct Admin {
    addr: SocketAddr,
    /// Kept only so the token-file test can check the trimmed
    /// credential; production keeps it in the shared client.
    #[cfg(test)]
    token: Option<AdminToken>,
    client: AdminClient,
}

impl Admin {
    fn of(config: &Config) -> Result<Self, UsersError> {
        let addr = config.provider.admin.ok_or(UsersError::NoAdmin)?;
        let token = match &config.provider.admin_token_file {
            Some(path) => {
                let refused = |source| UsersError::AdminToken {
                    path: path.clone(),
                    source,
                };
                let text =
                    crate::token::read_configured_token(path).map_err(|e| refused(Some(e)))?;
                let token = text.trim();
                if token.is_empty() {
                    return Err(refused(None));
                }
                Some(AdminToken::new(token))
            }
            None => None,
        };
        // AdminClient refuses a non-loopback address and uses no proxy;
        // its default has no timeout, which is the CLI's, so the agent
        // asks for its own.
        let client = AdminClient::new(addr, token.clone())
            .map_err(|error| admin_error(addr, "starting the HTTP client", None, error))?
            .with_timeout(ADMIN_TIMEOUT);
        Ok(Self {
            addr,
            #[cfg(test)]
            token,
            client,
        })
    }

    /// `command` through the shared handler: its typed answer. `expected`
    /// is the status the hub's API answers that command with; the
    /// private client treated any other status as a refusal.
    async fn call(
        &self,
        what: &'static str,
        command: Command,
        expected: u16,
    ) -> Result<Answer, UsersError> {
        let output = mimid_admin::handle(&self.client, &command)
            .await
            .map_err(|error| admin_error(self.addr, what, Some(expected), error))?;
        let response = output.into_response();
        if let Some(status) = response.status()
            && status != expected
        {
            return Err(UsersError::AdminRefused {
                addr: self.addr,
                what,
                status,
                problem: problem_type(response.body()),
            });
        }
        Ok(response.into_answer())
    }

    fn malformed(&self, what: &'static str) -> UsersError {
        UsersError::AdminMalformed {
            addr: self.addr,
            what,
        }
    }

    /// The hub's domain, from its external-sender identity
    /// `mimi://<domain>`.
    async fn domain(&self) -> Result<String, UsersError> {
        const WHAT: &str = "reading the hub's domain";
        match self.call(WHAT, Command::HubSender, 200).await? {
            Answer::HubSender(answer) => answer
                .identity
                .strip_prefix("mimi://")
                .filter(|domain| !domain.is_empty() && !domain.contains('/'))
                .map(str::to_owned)
                .ok_or_else(|| self.malformed(WHAT)),
            _ => Err(self.malformed(WHAT)),
        }
    }

    /// `POST /local/v1/users`.
    async fn create_user(&self, user_uri: &str) -> Result<(), UsersError> {
        const WHAT: &str = "making the account";
        match self
            .call(WHAT, Command::AddUser(user_uri.to_owned()), 201)
            .await?
        {
            Answer::AddUser(_) => Ok(()),
            _ => Err(self.malformed(WHAT)),
        }
    }

    /// `POST /local/v1/users/{user}/tokens`: the new token.
    async fn issue_token(&self, user_uri: &str) -> Result<String, UsersError> {
        const WHAT: &str = "issuing the live-stream token";
        match self
            .call(
                WHAT,
                Command::Token {
                    user: user_uri.to_owned(),
                    name: Some(HUB_TOKEN_NAME.to_owned()),
                },
                201,
            )
            .await?
        {
            Answer::Token(answer) if !answer.token.is_empty() => Ok(answer.token),
            _ => Err(self.malformed(WHAT)),
        }
    }

    /// Whether `result`, of a call on one user, room or account, is the
    /// hub's refusal with `status` and one of `problems`: the last part of
    /// the problem's `type`.
    fn refused_with<T>(result: &Result<T, UsersError>, status: u16, problems: &[&str]) -> bool {
        matches!(result, Err(UsersError::AdminRefused { status: s, problem, .. })
            if *s == status && problems.iter().any(|p| problem.ends_with(p)))
    }

    /// `GET /local/v1/users/{user}`: whether the hub has the account.
    async fn has_account(&self, user_uri: &str) -> Result<bool, UsersError> {
        const WHAT: &str = "reading the account";
        let found = self
            .call(WHAT, Command::User(user_uri.to_owned()), 200)
            .await;
        if Self::refused_with(&found, 404, &["no-such-user"]) {
            return Ok(false);
        }
        match found? {
            Answer::User(_) => Ok(true),
            _ => Err(self.malformed(WHAT)),
        }
    }

    /// `DELETE /local/v1/users/{user}`: the account gone with its tokens,
    /// in one transaction of the hub's. Whether there was one.
    async fn delete_account(&self, user_uri: &str) -> Result<bool, UsersError> {
        const WHAT: &str = "deleting the account";
        let gone = self
            .call(WHAT, Command::DeleteUser(user_uri.to_owned()), 200)
            .await;
        if Self::refused_with(&gone, 404, &["no-such-user"]) {
            return Ok(false);
        }
        match gone? {
            Answer::DeleteUser(_) => Ok(true),
            _ => Err(self.malformed(WHAT)),
        }
    }

    /// `POST /local/v1/rooms/{room}/close`: whether the hub closed it now.
    /// Not one with a member left who could commit, nor one closed already
    /// or not stored there.
    async fn close_room(&self, room: &str) -> Result<bool, UsersError> {
        const WHAT: &str = "closing the room";
        let closed = self
            .call(WHAT, Command::CloseRoom(room.to_owned()), 200)
            .await;
        if Self::refused_with(&closed, 409, &["room-not-abandoned", "room-closed"])
            || Self::refused_with(&closed, 404, &["no-such-room"])
        {
            return Ok(false);
        }
        match closed? {
            Answer::CloseRoom(_) => Ok(true),
            _ => Err(self.malformed(WHAT)),
        }
    }

    /// `GET /local/v1/rooms`: the rooms the hub still holds with no member
    /// but `user_uri`'s clients, or no participant but the user.
    async fn rooms_of_only(&self, user_uri: &str) -> Result<Vec<String>, UsersError> {
        const WHAT: &str = "listing the rooms";
        match self.call(WHAT, Command::Rooms, 200).await? {
            Answer::Rooms(rooms) => Ok(rooms_only(&rooms, user_uri)),
            _ => Err(self.malformed(WHAT)),
        }
    }
}

/// The open rooms of `rooms` whose members are all `user_uri`'s clients,
/// or whose participants are all that user: the question the removal
/// asks of the hub, over the typed answer.
fn rooms_only(rooms: &mimid_admin::RoomsResponse, user_uri: &str) -> Vec<String> {
    rooms
        .rooms
        .iter()
        .filter(|room| room.closed_at.is_none())
        .filter(|room| {
            only_user(room.members.iter().map(|member| &member.identity), user_uri)
                || room.participants.as_ref().is_some_and(|participants| {
                    only_user(
                        participants.iter().map(|participant| &participant.user),
                        user_uri,
                    )
                })
        })
        .map(|room| room.room_id.clone())
        .collect()
}

/// Whether `identities` is non-empty and every one is `user_uri`'s
/// opaque identity as a UTF-8 string. A base64url identity is not a
/// user URI, so it is not the user, as the old JSON inspection had it.
fn only_user<'a>(identities: impl IntoIterator<Item = &'a Opaque>, user_uri: &str) -> bool {
    let mut any = false;
    for identity in identities {
        any = true;
        if !matches!(identity, Opaque::Text(text) if text == user_uri) {
            return false;
        }
    }
    any
}

/// A shared client's failure as the users command's. `expected` is the
/// status the operation's successful answer has, when there is one: a
/// successful status other than that is a refusal, as the private
/// client had it, even when the body does not decode.
fn admin_error(
    addr: SocketAddr,
    what: &'static str,
    expected: Option<u16>,
    error: AdminError,
) -> UsersError {
    match error {
        AdminError::Http { source, .. } => UsersError::AdminUnreachable { addr, what, source },
        AdminError::Refused { status, body } => UsersError::AdminRefused {
            addr,
            what,
            status,
            problem: problem_type(&body),
        },
        AdminError::Decode {
            status, problem, ..
        } if expected.is_some_and(|expected| status != expected) => UsersError::AdminRefused {
            addr,
            what,
            status,
            problem,
        },
        AdminError::Decode { .. } => UsersError::AdminMalformed { addr, what },
        AdminError::NotLoopback { addr } => UsersError::AdminNotLoopback { addr },
        // These commands carry no file and their request bodies are
        // fixed strings, so these cannot happen through them. Keep any
        // future failure of the shared client visible rather than
        // misreporting it as an answer of the hub's.
        source => UsersError::AdminClient { addr, what, source },
    }
}

/// The `type` member of an RFC 9457 problem body, or empty when the
/// body is not one, as the private HTTP helper read it.
fn problem_type(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|problem| problem.get("type")?.as_str().map(str::to_owned))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mimid_admin::{Base64Url, RoomMember, RoomParticipant, RoomSummary, RoomsResponse};
    use std::time::Duration;

    /// `[provider] admin_token_file` is a bearer credential too: opened at
    /// any mode, with a warning while its group or every user can read it
    /// (bead mimid-hehk.82).
    #[test]
    fn an_admin_token_file_is_read_at_any_mode_with_a_warning() {
        use mimid_telemetry::logging::testing::lines;
        use std::os::unix::fs::PermissionsExt;

        for (mode, event) in [
            (0o600, None),
            (0o640, Some("agent_token_group_access")),
            (0o644, Some("agent_token_world_access")),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("admin-token");
            std::fs::write(&path, "secret\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let config = Config::parse(&format!(
                "server_url = \"http://127.0.0.1:8080\"\n\
                 user_uri = \"mimi://a.example/u/alice\"\n\
                 token_file = \"/tmp/token\"\n\
                 state_dir = \"/tmp/state\"\n\
                 listen = \"127.0.0.1:0\"\n\
                 [provider]\n\
                 admin = \"127.0.0.1:8081\"\n\
                 admin_token_file = \"{}\"\n",
                path.display()
            ))
            .unwrap();
            let captured = lines(|| {
                let admin = Admin::of(&config).unwrap();
                assert_eq!(admin.token, Some(AdminToken::new("secret")));
            });
            match event {
                None => assert!(captured.is_empty(), "{mode:#o}: {captured:?}"),
                Some(event) => {
                    assert_eq!(captured.len(), 1, "{mode:#o}: {captured:?}");
                    assert_eq!(captured[0]["level"], "WARN");
                    assert_eq!(captured[0]["event"], event);
                    assert_eq!(captured[0]["fields"]["path"], path.display().to_string());
                    assert_eq!(captured[0]["fields"]["mode"], format!("{mode:#o}"));
                }
            }
        }
    }

    const USER: &str = "mimi://a.example/u/alice";
    const PROBLEM_PREFIX: &str = "tag:reviewcommit.com,2026:mimid:problem:";

    fn problem(kind: &str) -> String {
        format!(r#"{{"type":"{PROBLEM_PREFIX}{kind}","status":404}}"#)
    }

    /// One loopback HTTP answer, and the request it was asked with.
    /// The request is read in full, body included, before the answer.
    async fn fake_admin(
        status: u16,
        body: impl Into<String>,
    ) -> (Admin, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let body = body.into();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (sent, request) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            let mut buf = [0_u8; 4096];
            let header_end = loop {
                let read = socket.read(&mut buf).await.unwrap();
                assert_ne!(read, 0, "the client closed before its request head");
                data.extend_from_slice(&buf[..read]);
                if let Some(at) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                    break at + 4;
                }
            };
            let head = String::from_utf8(data[..header_end].to_vec()).unwrap();
            let length = head
                .split("\r\n")
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            while data.len() < header_end + length {
                let read = socket.read(&mut buf).await.unwrap();
                assert_ne!(read, 0, "the client closed before its request body");
                data.extend_from_slice(&buf[..read]);
            }
            sent.send(String::from_utf8(data).unwrap()).unwrap();
            let response = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let client = AdminClient::new(addr, None)
            .unwrap()
            .with_timeout(Duration::from_secs(5));
        (
            Admin {
                addr,
                token: None,
                client,
            },
            request,
        )
    }

    #[tokio::test]
    async fn enrolment_uses_the_shared_commands_and_their_typed_answers() {
        let (admin, request) = fake_admin(
            200,
            r#"{"signatureKey":"key","identity":"mimi://hub.example"}"#,
        )
        .await;
        assert_eq!(admin.domain().await.unwrap(), "hub.example");
        assert!(
            request
                .await
                .unwrap()
                .starts_with("GET /local/v1/hub-sender ")
        );

        let (admin, request) =
            fake_admin(201, format!(r#"{{"user":"{USER}","accountId":"01"}}"#)).await;
        admin.create_user(USER).await.unwrap();
        let request = request.await.unwrap();
        assert!(request.starts_with("POST /local/v1/users "), "{request}");
        assert!(
            request.ends_with(r#"{"user":"mimi://a.example/u/alice"}"#),
            "{request}"
        );

        // A successful status other than the operation's own is still a
        // refusal, as the private helper had it.
        let (admin, _request) =
            fake_admin(200, format!(r#"{{"user":"{USER}","accountId":"01"}}"#)).await;
        match admin.create_user(USER).await {
            Err(UsersError::AdminRefused {
                status,
                what,
                ref problem,
                ..
            }) => {
                assert_eq!(status, 200);
                assert_eq!(what, "making the account");
                assert!(problem.is_empty(), "{problem}");
            }
            other => panic!("wrong answer: {other:?}"),
        }

        let (admin, request) = fake_admin(
            201,
            r#"{"id":"01","name":"mimid-agent","token":"live-token"}"#,
        )
        .await;
        assert_eq!(admin.issue_token(USER).await.unwrap(), "live-token");
        let request = request.await.unwrap();
        assert!(
            request.starts_with("POST /local/v1/users/mimi%3A%2F%2Fa.example%2Fu%2Falice/tokens "),
            "{request}"
        );
        assert!(request.ends_with(r#"{"name":"mimid-agent"}"#), "{request}");
    }

    #[tokio::test]
    async fn refused_statuses_keep_their_problem_type_and_404_meanings() {
        // has_account: only the hub's no-such-user is absence.
        let (admin, _request) = fake_admin(404, problem("no-such-user")).await;
        assert!(!admin.has_account(USER).await.unwrap());
        let (admin, _request) = fake_admin(404, problem("no-such-room")).await;
        match admin.has_account(USER).await {
            Err(UsersError::AdminRefused {
                status,
                what,
                problem,
                ..
            }) => {
                assert_eq!(status, 404);
                assert_eq!(what, "reading the account");
                assert_eq!(problem, format!("{PROBLEM_PREFIX}no-such-room"));
            }
            other => panic!("wrong answer: {other:?}"),
        }

        // delete_account: no-such-user means there was no account.
        let (admin, _request) = fake_admin(404, problem("no-such-user")).await;
        assert!(!admin.delete_account(USER).await.unwrap());

        // close_room: the hub's three "nothing to close" refusals.
        for (status, kind) in [
            (409, "room-not-abandoned"),
            (409, "room-closed"),
            (404, "no-such-room"),
        ] {
            let (admin, _request) = fake_admin(status, problem(kind)).await;
            assert!(!admin.close_room("mimi://a.example/r/one").await.unwrap());
        }
    }

    #[tokio::test]
    async fn malformed_and_strictly_decoded_answers_are_the_users_error() {
        for body in [
            "not JSON".to_owned(),
            r#"{"signatureKey":"key","identity":"mimi://hub.example","extra":true}"#.to_owned(),
            r#"{"signatureKey":"key","identity":"mimi://hub.example/x"}"#.to_owned(),
        ] {
            let (admin, _request) = fake_admin(200, body).await;
            assert!(matches!(
                admin.domain().await,
                Err(UsersError::AdminMalformed {
                    what: "reading the hub's domain",
                    ..
                })
            ));
        }
        // A token answer without a token is malformed, as before.
        let (admin, _request) =
            fake_admin(201, r#"{"id":"01","name":"mimid-agent","token":""}"#).await;
        assert!(matches!(
            admin.issue_token(USER).await,
            Err(UsersError::AdminMalformed {
                what: "issuing the live-stream token",
                ..
            })
        ));
        // A body on a status the operation does not expect is a
        // refusal before it is a malformed answer, as before.
        let (admin, _request) = fake_admin(200, "not JSON").await;
        match admin.issue_token(USER).await {
            Err(UsersError::AdminRefused {
                status,
                what,
                problem,
                ..
            }) => {
                assert_eq!(status, 200);
                assert_eq!(what, "issuing the live-stream token");
                assert!(problem.is_empty(), "{problem}");
            }
            other => panic!("wrong answer: {other:?}"),
        }
    }

    #[test]
    fn a_non_loopback_admin_address_is_refused_by_the_shared_client() {
        let mut config = Config::parse(
            "server_url = \"http://127.0.0.1:8080\"\n\
             user_uri = \"mimi://a.example/u/alice\"\n\
             token_file = \"/tmp/token\"\n\
             state_dir = \"/tmp/state\"\n\
             listen = \"127.0.0.1:0\"\n\
             [provider]\n\
             admin = \"127.0.0.1:8081\"\n",
        )
        .unwrap();
        let addr = "192.0.2.1:8081".parse().unwrap();
        config.provider.admin = Some(addr);
        match Admin::of(&config) {
            Err(UsersError::AdminNotLoopback { addr: actual }) => assert_eq!(actual, addr),
            Err(other) => panic!("not refused: {other:?}"),
            Ok(_) => panic!("a non-loopback admin was not refused"),
        }
    }

    fn room(
        room_id: &str,
        closed_at: Option<u64>,
        members: &[&str],
        participants: Option<&[&str]>,
    ) -> RoomSummary {
        RoomSummary {
            room_id: room_id.to_owned(),
            group_id: String::new(),
            epoch: 0,
            members: members
                .iter()
                .enumerate()
                .map(|(leaf, identity)| RoomMember {
                    leaf: u32::try_from(leaf).unwrap(),
                    identity: Opaque::Text((*identity).to_owned()),
                })
                .collect(),
            participants: participants.map(|participants| {
                participants
                    .iter()
                    .map(|user| RoomParticipant {
                        user: Opaque::Text((*user).to_owned()),
                        role: 0,
                    })
                    .collect()
            }),
            roles: None,
            closed_at,
        }
    }

    #[test]
    fn rooms_of_only_keeps_the_old_non_empty_all_member_or_participant_rule() {
        let other = "mimi://a.example/u/bob";
        let mut encoded = room("encoded", None, &[USER], None);
        encoded.members[0].identity = Opaque::Base64Url(Base64Url {
            base64url: "AA==".to_owned(),
        });
        let rooms = RoomsResponse {
            rooms: vec![
                room("both", None, &[USER, USER], Some(&[USER, USER])),
                room("members", None, &[USER], None),
                room("participants", None, &[], Some(&[USER])),
                room("mixed-members", None, &[USER, other], Some(&[USER])),
                room("mixed-participants", None, &[], Some(&[USER, other])),
                room("empty", None, &[], Some(&[])),
                room("closed", Some(1), &[USER], None),
                room("other", None, &[other], Some(&[other])),
                encoded,
            ],
        };
        assert_eq!(
            rooms_only(&rooms, USER),
            ["both", "members", "participants", "mixed-members"]
        );
    }
}
