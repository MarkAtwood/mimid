//! `mimid-irc`: the agent's IRC front end as a program of its own (bead
//! mimid-wmdj.1.7; docs/design/agent-frontend-protocol.md §5 step 4). It
//! serves IRC exactly as the agent's in-process `[irc]` does
//! ([`mimid_agent_irc::IrcFrontEnd`]), but over the agent's front-end
//! socket ([`mimid_agent_irc::IrcFrontEnd::connect`]): the records come
//! from the agent, and every write and every credential check is a
//! request to it.
//!
//! What the program has of its own (decision mimid-1wgh.270):
//!
//! - **a configuration file** ([`config`]), which `REHASH` and SIGHUP
//!   read again, never the agent's;
//! - **a state directory**, private (0700), guarded by its own state lock
//!   (`<state_dir>/lock`, the agent's [`mimid_agent_core::StateLock`]),
//!   which holds `irc.sqlite`
//!   ([`mimid_agent_irc::names_db::DbNames`]): the nicks, channel names,
//!   closed queries and system Chat marks, and the Web Push
//!   subscriptions and VAPID key (decision mimid-1wgh.290);
//! - **its own TLS certificate and key files** ([`tls`]);
//! - **a credential**, the agent token or an app password, read from
//!   `credential_file` and presented in its hello (decision
//!   mimid-1wgh.264);
//! - **tailnet identity asked of the agent** with `PeerIdentify`, whose
//!   rules decide ([`tailnet`]).
//!
//! The agent's in-process `[irc]` stays the default; this program is the
//! switch. Both may run against one agent at once, and so may two of
//! these with different `instance` names and state directories: each
//! names people and rooms in its own store, independently (decision
//! mimid-1wgh.266). The agent refuses a second connection with an
//! `instance` already connected.
//!
//! [`Program::start`] does it all in order -- the file, the state
//! directory and its lock, the credential, the certificate, the name
//! store, the connection to the agent, the listeners -- and
//! [`Program::serve`] serves until told to stop, then lets the lock go.
//!
//! # Limitations
//!
//! - The agent must be up when the program starts: the first connection
//!   must succeed ([`mimid_frontend_client::Client::connect`]). After
//!   that the agent may come and go (decision mimid-1wgh.301).
//! - `credential_file` is read once, at start ([`config`]).
//! - `tailnet deny` is refused here ([`tailnet::DENY_AT_THE_AGENT`]),
//!   and `tailnet` lists no denied node: the denied nodes are the
//!   agent's, which the protocol does not carry.
//! - No `[telemetry]` export: the program writes its log to standard
//!   output only, in the format the other two binaries write.
//! - Unix only: the state directory's and credential file's modes, the
//!   agent's socket, and the signals.

#![forbid(unsafe_code)]

pub mod config;
mod reload;
pub mod tailnet;
pub mod tls;

use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_core::{AgentError, StateLock};
use mimid_agent_irc::name_store::{NameStore as _, NameStoreError};
use mimid_agent_irc::names_db::{DATABASE_FILE, DbNames};
use mimid_agent_irc::{IrcError, IrcFrontEnd, IrcOptions, Reload, WebPushError};
use mimid_agent_store::push::PushSubscriptions;
use mimid_frontend_client::ConnectError;
use tokio::sync::watch;

use crate::config::{Config, ConfigError, MAX_CREDENTIAL_FILE_LEN};
use crate::tls::{Certificate, TlsError};

/// The kind of front end the program says it is in its hello.
pub const FRONT_END: &str = "irc";

/// How many times [`Program::start`] tries again when the agent answers
/// `busy`, the instance still connected. INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.303).
pub const BUSY_RETRIES: u32 = 3;

/// The wait before the first try again after `busy`, doubling after
/// each, so the last refusal comes 7 s after the first. INVENTED, NOT
/// FROM SPEC (decision mimid-1wgh.303).
pub const BUSY_FIRST_WAIT: Duration = Duration::from_secs(1);

/// Why the program could not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProgramError {
    /// The configuration file.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The state directory could not be made, or is open to group or
    /// others.
    #[error("the state directory {}: {detail}", path.display())]
    StateDir {
        /// The directory.
        path: PathBuf,
        /// What is wrong.
        detail: String,
    },
    /// Another `mimid-irc` holds the state directory's lock.
    #[error("{}: the state directory is in use by another mimid-irc", path.display())]
    Locked {
        /// The lock file.
        path: PathBuf,
    },
    /// The lock could not be taken for another reason.
    #[error("taking the state lock")]
    Lock(#[source] AgentError),
    /// The credential file could not be used. Its content is never
    /// named.
    #[error("the credential file {}: {detail}", path.display())]
    Credential {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        detail: String,
    },
    /// The TLS certificate.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// `irc.sqlite`.
    #[error("opening the name store")]
    Names(#[from] NameStoreError),
    /// The connection to the agent, or a listener.
    #[error(transparent)]
    Irc(#[from] IrcError),
    /// Web Push.
    #[error("starting Web Push")]
    WebPush(#[from] WebPushError),
}

/// A started program: connected to the agent and listening.
#[derive(Debug)]
pub struct Program {
    irc: IrcFrontEnd,
    reload: Option<Arc<dyn Reload>>,
    lock: StateLock,
}

impl Program {
    /// Starts the program `config` describes: makes its state directory
    /// (0700) if missing, takes its lock, reads the credential and the
    /// certificate, opens `irc.sqlite`, connects to the agent and binds
    /// the listeners. A configuration read from a file
    /// ([`Config::load`]) gets `REHASH`; one built in code does not.
    ///
    /// # Errors
    ///
    /// [`ProgramError`]: [`ProgramError::Locked`] before anything else is
    /// opened when another program holds the directory.
    pub async fn start(config: &Config) -> Result<Self, ProgramError> {
        private_dir(&config.state_dir)?;
        let lock = StateLock::acquire(&config.state_dir).map_err(|error| match error {
            AgentError::Locked { path } => ProgramError::Locked { path },
            other => ProgramError::Lock(other),
        })?;
        let credential = read_credential(&config.credential_file)?;
        let certificate = config.tls.as_ref().map(Certificate::load).transpose()?;
        let server_config = certificate
            .as_ref()
            .map(Certificate::server_config)
            .transpose()?;
        let (irc, push) = connect(config, &credential, server_config).await?;
        if config.irc.webpush
            && let Some(push) = push
        {
            irc.enable_web_push(push)?;
        }
        if config.tailnet.identity
            && let Some(client) = irc.agent_client()
        {
            irc.enable_peer_identity(Arc::new(tailnet::AgentTailnet::new(
                client,
                config.tailnet.recheck(),
            )));
        }
        let reload = config.loaded_from().map(|path| {
            Arc::new(reload::Reloader::new(
                path.to_owned(),
                config.clone(),
                certificate.clone(),
            )) as Arc<dyn Reload>
        });
        if let Some(reload) = &reload {
            irc.enable_rehash(Arc::clone(reload));
        }
        tracing::info!(
            name: "irc_program_started",
            instance = %config.instance,
            listen = %irc.local_addr(),
            listen_tls = %irc.tls_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            webpush = config.irc.webpush,
            tailnet_identity = config.tailnet.identity,
            "mimid-irc is connected to the agent and listening"
        );
        Ok(Self { irc, reload, lock })
    }

    /// The plain listener's address (the port filled in if it was 0).
    #[must_use]
    pub fn irc_addr(&self) -> SocketAddr {
        self.irc.local_addr()
    }

    /// The TLS listener's address, with `[irc] listen_tls`.
    #[must_use]
    pub fn tls_addr(&self) -> Option<SocketAddr> {
        self.irc.tls_addr()
    }

    /// What reads the configuration file again, for SIGHUP; `None` for a
    /// configuration built in code.
    #[must_use]
    pub fn reloader(&self) -> Option<Arc<dyn Reload>> {
        self.reload.clone()
    }

    /// Serves until `stop` becomes true, tells every connection the
    /// server is closing, waits for them, and lets the state lock go.
    pub async fn serve(self, stop: watch::Receiver<bool>) {
        self.irc.serve(stop).await;
        self.lock.release();
        tracing::info!(name: "irc_program_stopped", "mimid-irc stopped");
    }
}

/// Opens the name store and connects to the agent, trying again while the
/// agent answers `busy` (decision mimid-1wgh.266): a program started
/// again can reach the agent before it has seen the old connection end,
/// and an old connection waiting on the agent's lock ends only once its
/// request is answered. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.303).
async fn connect(
    config: &Config,
    credential: &[u8],
    server_config: Option<Arc<rustls::ServerConfig>>,
) -> Result<(IrcFrontEnd, Option<Arc<PushSubscriptions>>), ProgramError> {
    let mut wait = BUSY_FIRST_WAIT;
    let mut tries = 0;
    loop {
        // Again each time: `connect` takes the store, and a refused
        // attempt drops it.
        let names = DbNames::open(&config.state_dir.join(DATABASE_FILE))?;
        let push = names.push_subscriptions();
        let mut options = IrcOptions::new(config.irc.listen, config.irc.server_name.clone());
        options.listen_tls = config.irc.listen_tls;
        let connected = IrcFrontEnd::connect(
            mimid_frontend_client::Config::new(
                config.socket.clone(),
                FRONT_END,
                config.instance.clone(),
                credential.to_vec(),
            ),
            options,
            server_config.clone(),
            Box::new(names),
        )
        .await;
        match connected {
            Err(IrcError::Agent(ConnectError::Refused { code, .. }))
                if code == "busy" && tries < BUSY_RETRIES =>
            {
                tries += 1;
                tracing::info!(
                    name: "irc_program_instance_busy",
                    instance = %config.instance,
                    wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    "the agent has a connection of this instance open; trying again"
                );
                tokio::time::sleep(wait).await;
                wait = wait.saturating_mul(2);
            }
            connected => return Ok((connected?, push)),
        }
    }
}

/// Makes `dir` (0700) if missing, and refuses one group or others can
/// reach: it holds the push subscriptions, whose endpoints are
/// capabilities.
fn private_dir(dir: &Path) -> Result<(), ProgramError> {
    let fail = |detail: String| ProgramError::StateDir {
        path: dir.to_owned(),
        detail,
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| fail(format!("cannot be made: {e}")))?;
    let meta = std::fs::metadata(dir).map_err(|e| fail(format!("cannot be read: {e}")))?;
    if !meta.is_dir() {
        return Err(fail("is not a directory".to_owned()));
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(fail(format!(
            "has mode {mode:#o}; it must not be accessible to group or others"
        )));
    }
    Ok(())
}

/// The credential in the file at `path`, without the whitespace around
/// it. The file must be readable by its owner alone, as the agent's
/// `agent-token` is.
fn read_credential(path: &Path) -> Result<Vec<u8>, ProgramError> {
    let fail = |detail: String| ProgramError::Credential {
        path: path.to_owned(),
        detail,
    };
    let meta = std::fs::metadata(path).map_err(|e| fail(format!("cannot be read: {e}")))?;
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(fail(format!(
            "has mode {mode:#o}; it must not be accessible to group or others"
        )));
    }
    if meta.len() > MAX_CREDENTIAL_FILE_LEN {
        return Err(fail(format!(
            "is longer than {MAX_CREDENTIAL_FILE_LEN} octets"
        )));
    }
    let bytes = std::fs::read(path).map_err(|e| fail(format!("cannot be read: {e}")))?;
    let credential = bytes.trim_ascii();
    if credential.is_empty() {
        return Err(fail("is empty".to_owned()));
    }
    if credential.len() > mimid_frontend::MAX_SECRET_LEN {
        return Err(fail(format!(
            "holds more than {} octets",
            mimid_frontend::MAX_SECRET_LEN
        )));
    }
    Ok(credential.to_vec())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn write(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn a_credential_file_is_read_trimmed_and_only_when_private() {
        let dir = tempfile::tempdir().unwrap();
        let good = write(dir.path(), "good", b"  secret\n", 0o600);
        assert_eq!(read_credential(&good).unwrap(), b"secret");
        let open = write(dir.path(), "open", b"secret", 0o640);
        let Err(ProgramError::Credential { detail, .. }) = read_credential(&open) else {
            panic!("a group-readable file was read");
        };
        assert!(!detail.contains("secret"), "{detail}");
        let empty = write(dir.path(), "empty", b" \n", 0o600);
        assert!(read_credential(&empty).is_err());
        let at = write(
            dir.path(),
            "at",
            &vec![b'x'; mimid_frontend::MAX_SECRET_LEN],
            0o600,
        );
        assert!(read_credential(&at).is_ok());
        let past = write(
            dir.path(),
            "past",
            &vec![b'x'; mimid_frontend::MAX_SECRET_LEN + 1],
            0o600,
        );
        assert!(read_credential(&past).is_err());
        let huge = write(
            dir.path(),
            "huge",
            &vec![b' '; usize::try_from(MAX_CREDENTIAL_FILE_LEN).unwrap() + 1],
            0o600,
        );
        assert!(read_credential(&huge).is_err());
        assert!(read_credential(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn the_state_directory_is_made_private_and_an_open_one_refused() {
        let dir = tempfile::tempdir().unwrap();
        let made = dir.path().join("a/b");
        private_dir(&made).unwrap();
        assert_eq!(std::fs::metadata(&made).unwrap().mode() & 0o777, 0o700);
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            private_dir(&open),
            Err(ProgramError::StateDir { .. })
        ));
        let file = write(dir.path(), "file", b"", 0o600);
        assert!(private_dir(&file).is_err());
    }
}
