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
//!   that user's last save; an upload no record names is no user's
//!   (`mimid_agent_store::dump::usage`).

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_core::write_gate::WriteGate;
use mimid_agent_core::{Agent, AgentError, StateLock, Tenant};
use mimid_agent_store::credentials::{AppPassword, CredentialError, Credentials};
use mimid_agent_store::operator::{NOT_YOURSELF, UsersCommand};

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
/// [`UsersError`].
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
            let (user_uri, password, live) = add(config, name).await?;
            for line in enrolled_lines(name, &user_uri, config.key_packages, &password, live) {
                writeln!(out, "{line}")?;
            }
        }
        ["list"] => list(config, out).await?,
        ["disable", name] => {
            let live = set_disabled(config, name, true).await?;
            for line in disabled_lines(name, live) {
                writeln!(out, "{line}")?;
            }
        }
        ["enable", name] => {
            let live = set_disabled(config, name, false).await?;
            for line in enabled_lines(name, live) {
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
fn disabled_lines(name: &str, live: bool) -> Vec<String> {
    vec![if live {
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
fn enabled_lines(name: &str, live: bool) -> Vec<String> {
    vec![if live {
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
    live: bool,
) -> Vec<String> {
    let mut lines = vec![format!(
        "Enrolled {name} ({user_uri}): its account on the hub, its MLS identity and \
         {key_packages} KeyPackages."
    )];
    lines.extend(password_lines(password));
    lines.push(if live {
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
pub async fn add(config: &Config, name: &str) -> Result<(String, String, bool), UsersError> {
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
                Ok(answer) => Ok((user_uri, password_of(&answer)?, true)),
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
    Ok((user_uri, password.shown().to_owned(), false))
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
) -> Result<(String, String, bool), UsersError> {
    let admin = Admin::of(config)?;
    let (user_uri, live_token) = hub_account(config, &admin, name).await?;
    let password = roster.add_user(name, &user_uri, &live_token).await?;
    Ok((user_uri, password.shown().to_owned(), true))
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
pub async fn set_disabled(config: &Config, name: &str, disabled: bool) -> Result<bool, UsersError> {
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
) -> Result<bool, UsersError> {
    match writer {
        Writer::Here(_lock) => {
            let path = database(config);
            WriteGate::of(&path)
                .with_turn(|| mimid_agent_core::users::set_disabled_at(&path, name, disabled))
                .await?;
            Ok(false)
        }
        Writer::Daemon(at) => {
            let command = if disabled { "disable" } else { "enable" };
            ask(config, *at, command, &serde_json::json!({ "name": name })).await?;
            Ok(true)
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
            chain(&error)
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
    axum::Router::new()
        .route(&format!("{USERS_PATH}/add"), post(post_add))
        .route(&format!("{USERS_PATH}/disable"), post(post_disable))
        .route(&format!("{USERS_PATH}/enable"), post(post_enable))
        .route(&format!("{USERS_PATH}/password"), post(post_password))
        .route(&format!("{USERS_PATH}/status"), get(get_status))
        .with_state(roster)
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
        Err(error) => refusal(StatusCode::INTERNAL_SERVER_ERROR, &chain(&error)),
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
            refusal(status, &chain(&error))
        }
    }
}

/// `error` and its sources on one line.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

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
                let (user_uri, password, live) = add_from_operator(&self.config, &roster, name)
                    .await
                    .map_err(boxed_error)?;
                Ok(enrolled_lines(
                    name,
                    &user_uri,
                    self.config.key_packages,
                    &password,
                    live,
                ))
            }
            UsersCommand::Disable(name) => {
                if name == self.name {
                    return Err(message(NOT_YOURSELF.to_owned()));
                }
                roster.set_disabled(name, true).await.map_err(boxed_error)?;
                Ok(disabled_lines(name, true))
            }
            UsersCommand::Enable(name) => {
                roster
                    .set_disabled(name, false)
                    .await
                    .map_err(boxed_error)?;
                Ok(enabled_lines(name, true))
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
/// `[provider]` names it.
struct Admin {
    addr: SocketAddr,
    token: Option<String>,
    client: reqwest::Client,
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
                Some(token.to_owned())
            }
            None => None,
        };
        // No proxy: the address is loopback, and the token must not
        // leave the host.
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(ADMIN_TIMEOUT)
            .build()
            .map_err(|source| UsersError::AdminUnreachable {
                addr,
                what: "starting the HTTP client",
                source,
            })?;
        Ok(Self {
            addr,
            token,
            client,
        })
    }

    /// `method` on `/local/v1<path>` with `body`: the answer's JSON if its
    /// status is `expected`.
    async fn call(
        &self,
        what: &'static str,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
        expected: u16,
    ) -> Result<serde_json::Value, UsersError> {
        let addr = self.addr;
        let mut request = self
            .client
            .request(method, format!("http://{addr}/local/v1{path}"));
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_string());
        }
        let unreachable = |source| UsersError::AdminUnreachable { addr, what, source };
        let response = request.send().await.map_err(unreachable)?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await.map_err(unreachable)?;
        let json = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
        if status != expected {
            return Err(UsersError::AdminRefused {
                addr,
                what,
                status,
                problem: json
                    .as_ref()
                    .and_then(|j| j["type"].as_str())
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
        json.ok_or(UsersError::AdminMalformed { addr, what })
    }

    /// The hub's domain, from its external-sender identity
    /// `mimi://<domain>`.
    async fn domain(&self) -> Result<String, UsersError> {
        const WHAT: &str = "reading the hub's domain";
        let answer = self
            .call(WHAT, reqwest::Method::GET, "/hub-sender", None, 200)
            .await?;
        answer["identity"]
            .as_str()
            .and_then(|identity| identity.strip_prefix("mimi://"))
            .filter(|domain| !domain.is_empty() && !domain.contains('/'))
            .map(str::to_owned)
            .ok_or(UsersError::AdminMalformed {
                addr: self.addr,
                what: WHAT,
            })
    }

    /// `POST /local/v1/users`.
    async fn create_user(&self, user_uri: &str) -> Result<(), UsersError> {
        self.call(
            "making the account",
            reqwest::Method::POST,
            "/users",
            Some(serde_json::json!({ "user": user_uri })),
            201,
        )
        .await
        .map(drop)
    }

    /// `POST /local/v1/users/{user}/tokens`: the new token.
    async fn issue_token(&self, user_uri: &str) -> Result<String, UsersError> {
        const WHAT: &str = "issuing the live-stream token";
        let answer = self
            .call(
                WHAT,
                reqwest::Method::POST,
                &format!("/users/{}/tokens", segment(user_uri)),
                Some(serde_json::json!({ "name": HUB_TOKEN_NAME })),
                201,
            )
            .await?;
        answer["token"]
            .as_str()
            .filter(|token| !token.is_empty())
            .map(str::to_owned)
            .ok_or(UsersError::AdminMalformed {
                addr: self.addr,
                what: WHAT,
            })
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
        let path = format!("/users/{}", segment(user_uri));
        let found = self
            .call(
                "reading the account",
                reqwest::Method::GET,
                &path,
                None,
                200,
            )
            .await;
        if Self::refused_with(&found, 404, &["no-such-user"]) {
            return Ok(false);
        }
        found.map(|_| true)
    }

    /// `DELETE /local/v1/users/{user}`: the account gone with its tokens,
    /// in one transaction of the hub's. Whether there was one.
    async fn delete_account(&self, user_uri: &str) -> Result<bool, UsersError> {
        let path = format!("/users/{}", segment(user_uri));
        let gone = self
            .call(
                "deleting the account",
                reqwest::Method::DELETE,
                &path,
                None,
                200,
            )
            .await;
        if Self::refused_with(&gone, 404, &["no-such-user"]) {
            return Ok(false);
        }
        gone.map(|_| true)
    }

    /// `POST /local/v1/rooms/{room}/close`: whether the hub closed it now.
    /// Not one with a member left who could commit, nor one closed already
    /// or not stored there.
    async fn close_room(&self, room: &str) -> Result<bool, UsersError> {
        let closed = self
            .call(
                "closing the room",
                reqwest::Method::POST,
                &format!("/rooms/{}/close", segment(room)),
                None,
                200,
            )
            .await;
        if Self::refused_with(&closed, 409, &["room-not-abandoned", "room-closed"])
            || Self::refused_with(&closed, 404, &["no-such-room"])
        {
            return Ok(false);
        }
        closed.map(|_| true)
    }

    /// `GET /local/v1/rooms`: the rooms the hub still holds with no member
    /// but `user_uri`'s clients, or no participant but the user.
    async fn rooms_of_only(&self, user_uri: &str) -> Result<Vec<String>, UsersError> {
        const WHAT: &str = "listing the rooms";
        let answer = self
            .call(WHAT, reqwest::Method::GET, "/rooms", None, 200)
            .await?;
        let rooms = answer["rooms"]
            .as_array()
            .ok_or(UsersError::AdminMalformed {
                addr: self.addr,
                what: WHAT,
            })?;
        let only = |list: &serde_json::Value, member: &str| {
            list.as_array().is_some_and(|list| {
                !list.is_empty()
                    && list
                        .iter()
                        .all(|one| one[member].as_str() == Some(user_uri))
            })
        };
        Ok(rooms
            .iter()
            .filter(|room| room["closedAt"].is_null())
            .filter(|room| {
                only(&room["members"], "identity") || only(&room["participants"], "user")
            })
            .filter_map(|room| room["roomId"].as_str().map(str::to_owned))
            .collect())
    }
}

/// `text` as one path segment: every octet outside the RFC 3986
/// unreserved set percent-encoded, as `mimid admin` encodes a URI.
fn segment(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            // Into a String, which cannot fail.
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_uri_is_one_path_segment() {
        assert_eq!(
            segment("mimi://a.example/u/al ice"),
            "mimi%3A%2F%2Fa.example%2Fu%2Fal%20ice"
        );
    }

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
                assert_eq!(admin.token.as_deref(), Some("secret"));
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
}
