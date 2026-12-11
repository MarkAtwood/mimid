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
//! | `users password <name>` | revokes the user's app password named [`ENROLMENT_CREDENTIAL`], if any, and prints a new one, once |
//!
//! Every command but `list` writes the database, and takes the state
//! directory's lock to do so ([`mimid_agent_core::StateLock`]): a daemon
//! holding it is refused with [`UsersError::DaemonRunning`]. The daemon's
//! handler of these commands, which makes a change take effect while it
//! runs, is bead mimid-vc8m.7.2, and `users remove` is mimid-vc8m.7.3
//! (note §6, "A running daemon"). `list` only reads, as `dump` does, and
//! runs beside a daemon. Each command is a function here, over the
//! `users` and `credentials` writes of mimid-agent-core and
//! mimid-agent-store, so that handler can call the same ones.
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
//! - `password` revokes the old enrolment password, then makes the new
//!   one, in two transactions: a failure between leaves the user with
//!   neither, until the command is run again. The user's own app
//!   passwords (made through the system Chat or `*mimid`) are kept.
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

use crate::config::Config;

/// The name of the app password `users add` and `users password` make,
/// as the user's `app-password list` shows it. INVENTED, NOT FROM SPEC.
pub const ENROLMENT_CREDENTIAL: &str = "enrolment";

/// The name of the live-stream token `users add` asks the hub for, as
/// `mimid admin <config> tokens <uri>` shows it. INVENTED, NOT FROM SPEC.
pub const HUB_TOKEN_NAME: &str = "mimid-agent";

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
    /// A daemon holds the state directory.
    #[error(
        "{}: a running mimid-agent holds the state directory; stop it first: changing \
         users under a running daemon is not built yet (bead mimid-vc8m.7.2)",
        .0.display()
    )]
    DaemonRunning(PathBuf),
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
            let (user_uri, password) = add(config, name).await?;
            writeln!(
                out,
                "Enrolled {name} ({user_uri}): its account on the hub, its MLS identity and \
                 {} KeyPackages.",
                config.key_packages
            )?;
            show_password(out, &password)?;
            writeln!(out, "Start or restart the daemon to run the user.")?;
        }
        ["list"] => list(config, out)?,
        ["disable", name] => {
            set_disabled(config, name, true).await?;
            writeln!(
                out,
                "Disabled {name}: its logins are refused, and the daemon does not run it from \
                 its next start. Its rows are kept."
            )?;
        }
        ["enable", name] => {
            set_disabled(config, name, false).await?;
            writeln!(
                out,
                "Enabled {name}: its logins work again, and the daemon runs it from its next \
                 start."
            )?;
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

fn show_password(out: &mut dyn Write, password: &AppPassword) -> std::io::Result<()> {
    writeln!(
        out,
        "Its app password, for IRC and JMAP logins, is shown once:"
    )?;
    writeln!(out)?;
    writeln!(out, "    {}", password.shown())?;
    writeln!(out)
}

/// The state directory's lock, for a write: refused while a daemon holds
/// it.
fn take_lock(config: &Config) -> Result<Arc<StateLock>, UsersError> {
    match StateLock::take_dir(&config.state_dir, config.world_access()) {
        Ok(lock) => Ok(Arc::new(lock)),
        Err(AgentError::Locked { path }) => Err(UsersError::DaemonRunning(path)),
        Err(other) => Err(other.into()),
    }
}

fn database(config: &Config) -> PathBuf {
    config.state_dir.join(mimid_agent_core::DATABASE_FILE)
}

/// `users add <name>` (note §6): the hub's account and live-stream token,
/// the row, the MLS identity and `key_packages` KeyPackages, and an app
/// password. Returns the user URI and the password.
///
/// # Errors
///
/// [`UsersError::DaemonRunning`], [`UsersError::NoAdmin`],
/// [`UsersError::Name`], [`UsersError::Exists`] (checked before the hub is
/// asked), the admin API's errors, [`UsersError::HubAccountLeft`] if the
/// row could not be written after the hub's account was made, and
/// [`UsersError::Unfinished`] for a failure after the row.
pub async fn add(config: &Config, name: &str) -> Result<(String, AppPassword), UsersError> {
    let admin = Admin::of(config)?;
    if !mimid_agent_core::users::is_user_name(name) || name.contains('/') {
        return Err(UsersError::Name(name.to_owned()));
    }
    let lock = take_lock(config)?;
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
    Ok((user_uri, password))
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
async fn new_password(path: &std::path::Path, tenant: &Tenant) -> Result<AppPassword, UsersError> {
    let credentials = WriteGate::of(path)
        .with_turn(|| Credentials::open(path, tenant))
        .await?;
    let (_, password) = credentials.add(ENROLMENT_CREDENTIAL, "cli").await?;
    Ok(password)
}

/// `users disable <name>` and `users enable <name>`.
///
/// # Errors
///
/// [`UsersError::DaemonRunning`], [`UsersError::NoSuchUser`], and the
/// database's.
pub async fn set_disabled(config: &Config, name: &str, disabled: bool) -> Result<(), UsersError> {
    let _lock = take_lock(config)?;
    let path = database(config);
    if mimid_agent_core::users::named_at(&path, name)?.is_none() {
        return Err(UsersError::NoSuchUser(name.to_owned()));
    }
    WriteGate::of(&path)
        .with_turn(|| mimid_agent_core::users::set_disabled_at(&path, name, disabled))
        .await?;
    Ok(())
}

/// `users password <name>`: the user's [`ENROLMENT_CREDENTIAL`] app
/// password revoked, if there is one, and a new one made.
///
/// # Errors
///
/// [`UsersError::DaemonRunning`], [`UsersError::NoSuchUser`], and the
/// credential table's.
pub async fn password(config: &Config, name: &str) -> Result<AppPassword, UsersError> {
    let _lock = take_lock(config)?;
    let path = database(config);
    let (tenant, _) = mimid_agent_core::users::named_at(&path, name)?
        .ok_or_else(|| UsersError::NoSuchUser(name.to_owned()))?;
    let credentials = WriteGate::of(&path)
        .with_turn(|| Credentials::open(&path, &tenant))
        .await?;
    // ponytail: revoke then add, two transactions; a failure between
    // leaves the user without one until this runs again. One transaction
    // would need a replace in the credential table.
    match credentials.revoke(ENROLMENT_CREDENTIAL, "cli").await {
        Ok(_) | Err(CredentialError::NoSuch(_)) => {}
        Err(other) => return Err(other.into()),
    }
    let (_, password) = credentials.add(ENROLMENT_CREDENTIAL, "cli").await?;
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
