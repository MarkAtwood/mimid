//! `mimid-agent <config> users ...`: the operator enrols the users of an
//! agent of several (docs/design/multi-user-agent.md §6; bead
//! mimid-vc8m.7.1). INVENTED, NOT FROM SPEC.
//!
//! | Command | Does |
//! |---|---|
//! | `users add <name>` | makes `mimi://<domain>/u/<name>`'s account and live-stream token on the hub through `[provider] admin`, its row in `users`, its MLS identity and first KeyPackages, and prints an app password `<name>.<secret>`, once |
//! | `users list` | each user: name, enabled or disabled, messages, rooms not left, octets of the blobs its records name |
//! | `users disable <name>` | sets `users.disabled`: its logins are refused and the daemon does not run it; its rows are kept |
//! | `users enable <name>` | clears it |
//! | `users password <name>` | replaces the user's app password named [`ENROLMENT_CREDENTIAL`] (or makes it) in one transaction, and prints the new one, once |
//!
//! Every command but `list` writes the database. With no daemon it takes
//! the state directory's lock and writes itself
//! ([`mimid_agent_core::StateLock`]). While a daemon holds the lock, the
//! command asks that daemon instead (note §6, "A running daemon"; bead
//! mimid-vc8m.7.2), at `POST /mimid/users/<command>` on the configuration's
//! `listen` address with the agent token, and the daemon makes the change
//! and starts or stops the user before it answers. `add` makes the hub's
//! account itself first either way, since the daemon does not read
//! `[provider]`. A configuration with no `listen`, or with port 0, gives
//! no address to ask at, and the command is refused with
//! [`UsersError::DaemonRunning`]. `list` only reads, as `dump` does, and
//! runs beside a daemon. `users remove` is bead mimid-vc8m.7.3.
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
//!
//! A refusal is `400` (a malformed body or name), `404` (no such user),
//! `409` (a name taken, or a daemon of a configured user) or `500`, with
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
//!   both at its next start.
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

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::config::Config;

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
         enable <name> | password <name>"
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
    /// `users add` with no `[provider] admin`.
    #[error(
        "no [provider] admin in the configuration: users add makes the account through \
         the hub's loopback admin API, its local_listen"
    )]
    NoAdmin,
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
            writeln!(
                out,
                "Enrolled {name} ({user_uri}): its account on the hub, its MLS identity and \
                 {} KeyPackages.",
                config.key_packages
            )?;
            show_password(out, &password)?;
            if live {
                writeln!(out, "The running daemon runs the user now.")?;
            } else {
                writeln!(out, "Start or restart the daemon to run the user.")?;
            }
        }
        ["list"] => list(config, out)?,
        ["disable", name] => {
            if set_disabled(config, name, true).await? {
                writeln!(
                    out,
                    "Disabled {name}: its logins are refused, and the running daemon has \
                     stopped it and closed its connections. Its rows are kept."
                )?;
            } else {
                writeln!(
                    out,
                    "Disabled {name}: its logins are refused, and the daemon does not run it \
                     from its next start. Its rows are kept."
                )?;
            }
        }
        ["enable", name] => {
            if set_disabled(config, name, false).await? {
                writeln!(
                    out,
                    "Enabled {name}: its logins work again, and the running daemon runs it."
                )?;
            } else {
                writeln!(
                    out,
                    "Enabled {name}: its logins work again, and the daemon runs it from its \
                     next start."
                )?;
            }
        }
        ["password", name] => {
            let password = password(config, name).await?;
            writeln!(
                out,
                "A new app password for {name}; its {ENROLMENT_CREDENTIAL:?} one before is \
                 revoked."
            )?;
            show_password(out, &password)?;
        }
        _ => return Err(UsersError::Usage),
    }
    Ok(())
}

fn show_password(out: &mut dyn Write, password: &str) -> std::io::Result<()> {
    writeln!(
        out,
        "Its app password, for IRC and JMAP logins, is shown once:"
    )?;
    writeln!(out)?;
    writeln!(out, "    {password}")?;
    writeln!(out)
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
/// [`UsersError::DaemonRunning`], [`UsersError::NoSuchUser`], the
/// database's, and the daemon's.
pub async fn set_disabled(config: &Config, name: &str, disabled: bool) -> Result<bool, UsersError> {
    let path = database(config);
    if mimid_agent_core::users::named_at(&path, name)?.is_none() {
        return Err(UsersError::NoSuchUser(name.to_owned()));
    }
    match writer(config)? {
        Writer::Here(_lock) => {
            WriteGate::of(&path)
                .with_turn(|| mimid_agent_core::users::set_disabled_at(&path, name, disabled))
                .await?;
            Ok(false)
        }
        Writer::Daemon(at) => {
            let command = if disabled { "disable" } else { "enable" };
            ask(config, at, command, &serde_json::json!({ "name": name })).await?;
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

/// `users list`: no lock, since it only reads.
fn list(config: &Config, out: &mut dyn Write) -> Result<(), UsersError> {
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
        "{:<width$}  {:<8}  {:>8}  {:>5}  {:>10}",
        "NAME", "STATE", "MESSAGES", "ROOMS", "BLOB-BYTES"
    )?;
    for user in usage {
        let state = if user.disabled { "disabled" } else { "enabled" };
        writeln!(
            out,
            "{:<width$}  {state:<8}  {:>8}  {:>5}  {:>10}",
            user.name, user.messages, user.rooms, user.blob_bytes
        )?;
    }
    Ok(())
}

/// The daemon's side of the commands (bead mimid-vc8m.7.2; the module
/// documentation): `POST /mimid/users/{add,disable,enable,password}`,
/// for the plain loopback `listener` only, behind
/// [`crate::http::operator_guard`], over `roster`.
pub(crate) fn operator_router(
    listener: Arc<crate::http::Listener>,
    roster: Arc<crate::daemon::Roster>,
) -> axum::Router {
    use axum::routing::post;
    axum::Router::new()
        .route(&format!("{USERS_PATH}/add"), post(post_add))
        .route(&format!("{USERS_PATH}/disable"), post(post_disable))
        .route(&format!("{USERS_PATH}/enable"), post(post_enable))
        .route(&format!("{USERS_PATH}/password"), post(post_password))
        .with_state(roster)
        .layer(axum::middleware::from_fn_with_state(
            listener,
            crate::http::operator_guard,
        ))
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

/// `200` with `done`, or the refusal for its error. The error's words
/// with its sources, which name no secret.
fn answer(done: Result<serde_json::Value, UsersError>) -> Response {
    match done {
        Ok(body) => (StatusCode::OK, axum::Json(body)).into_response(),
        Err(error) => {
            let status = match &error {
                UsersError::Name(_) => StatusCode::BAD_REQUEST,
                UsersError::NoSuchUser(_) => StatusCode::NOT_FOUND,
                UsersError::Exists(_) | UsersError::ConfiguredUser => StatusCode::CONFLICT,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            let mut why = error.to_string();
            let mut source = std::error::Error::source(&error);
            while let Some(cause) = source {
                why.push_str(": ");
                why.push_str(&cause.to_string());
                source = cause.source();
            }
            refusal(status, &why)
        }
    }
}

fn refusal(status: StatusCode, why: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": why }))).into_response()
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
                let text = std::fs::read_to_string(path).map_err(|e| refused(Some(e)))?;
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
}
