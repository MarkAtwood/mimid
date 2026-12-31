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
//! - **a state directory**, made 0700 and held to the agent's rule for
//!   its state's modes (bead mimid-9gii): refused when others can reach
//!   it unless `allow_world_access_to_state`, a warning when its group
//!   can; guarded by its own state lock (`<state_dir>/lock`, the agent's
//!   [`mimid_agent_core::StateLock`]), which holds `irc.sqlite`
//!   ([`mimid_agent_irc::names_db::DbNames`]): the nicks, channel names,
//!   closed queries and system Chat marks, and the Web Push
//!   subscriptions and VAPID key (decision mimid-1wgh.290);
//! - **its own TLS certificate and key files** ([`tls`]);
//! - **a credential**, the agent token or an app password, read from
//!   `credential_file` and presented in its hello (decision
//!   mimid-1wgh.264), with a warning if its group or every user can read
//!   it (bead mimid-hehk.82).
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
//! - No `[telemetry]` export: the program writes its log to standard
//!   output only, in the format the other two binaries write.
//! - Unix only: the state directory's and credential file's modes, the
//!   agent's socket, and the signals.
//! - The state's modes are checked once, at start, and only those of the
//!   directory, `lock` and `irc.sqlite`: SQLite makes `irc.sqlite-wal`
//!   and `-shm` with the database's mode. They keep out other users of
//!   the machine and nothing else; `irc.sqlite` is not encrypted.
//! - `credential_file`'s mode is checked once, at start. Group or world
//!   access warns rather than refuses; the credential is read either way.

#![forbid(unsafe_code)]

pub mod config;
mod reload;
pub mod tls;

use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_core::file_mode::{GROUP_ACCESS, WORLD_ACCESS};
use mimid_agent_core::{AgentError, StateLock, WorldAccess};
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
    /// The state directory could not be made, or is not a directory, or
    /// `irc.sqlite` is not a file.
    #[error("the state directory {}: {detail}", path.display())]
    StateDir {
        /// The directory, or the file in it.
        path: PathBuf,
        /// What is wrong.
        detail: String,
    },
    /// The state directory or `irc.sqlite` can be reached by every user
    /// of the machine, and `allow_world_access_to_state` is off (bead
    /// mimid-9gii).
    #[error(
        "{}: has mode {mode:#o}, so every user of this machine can reach it, and mimid-irc's \
         state holds the Web Push subscriptions, whose endpoints are capabilities, and their \
         VAPID signing key unencrypted; run `chmod o-rwx {}`, or set \
         allow_world_access_to_state = true in mimid-irc's configuration if that is meant",
        path.display(),
        path.display()
    )]
    WorldAccessible {
        /// The directory or file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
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
    /// (0700) if missing and takes its lock (`open_state`), reads the credential and the
    /// certificate, opens `irc.sqlite`, connects to the agent and binds
    /// the listeners. A configuration read from a file
    /// ([`Config::load`]) gets `REHASH`; one built in code does not.
    ///
    /// # Errors
    ///
    /// [`ProgramError`]: [`ProgramError::Locked`] before anything else is
    /// opened when another program holds the directory, and
    /// [`ProgramError::WorldAccessible`] for a state others can reach.
    pub async fn start(config: &Config) -> Result<Self, ProgramError> {
        let lock = open_state(config)?;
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
            irc.enable_web_push(push).await?;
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
        let names = DbNames::open_async(&config.state_dir.join(DATABASE_FILE)).await?;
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
                    retry_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    "the agent has a connection of this instance open; trying again"
                );
                tokio::time::sleep(wait).await;
                wait = wait.saturating_mul(2);
            }
            connected => return Ok((connected?, push)),
        }
    }
}

/// Makes the state directory (0700) if missing, takes its lock, and
/// holds the directory, the lock and an existing `irc.sqlite` to the
/// rule for the state's modes under `allow_world_access_to_state`
/// ([`check_mode`]; the lock through [`StateLock::acquire_with_access`],
/// whose warning is the agent's `agent_state_group_access`).
fn open_state(config: &Config) -> Result<StateLock, ProgramError> {
    let world_access = config.world_access();
    private_dir(&config.state_dir, world_access)?;
    let lock = StateLock::acquire_with_access(&config.state_dir, world_access).map_err(
        |error| match error {
            AgentError::Locked { path } => ProgramError::Locked { path },
            other => ProgramError::Lock(other),
        },
    )?;
    let database = config.state_dir.join(DATABASE_FILE);
    match std::fs::metadata(&database) {
        // The name store makes it, 0600.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(ProgramError::StateDir {
                path: database,
                detail: format!("cannot be read: {e}"),
            });
        }
        Ok(meta) if !meta.is_file() => {
            return Err(ProgramError::StateDir {
                path: database,
                detail: "is not a regular file".to_owned(),
            });
        }
        Ok(meta) => check_mode(&database, meta.mode(), world_access)?,
    }
    Ok(lock)
}

/// Makes `dir` (0700) if missing, and holds it to [`check_mode`].
fn private_dir(dir: &Path, world_access: WorldAccess) -> Result<(), ProgramError> {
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
    check_mode(dir, meta.mode(), world_access)
}

/// The agent's rule for its state's modes (bead mimid-ed63;
/// [`mimid_agent_core::file_mode`], whose constants it takes), applied
/// to mimid-irc's own state (bead mimid-9gii): with others' access
/// ([`WORLD_ACCESS`]) the state at `path` is refused, unless
/// `world_access` allows it, which warns (`irc_state_world_access`); with
/// the group's access ([`GROUP_ACCESS`]) it warns
/// (`irc_state_group_access`). Its own events and message, not
/// `file_mode::check`'s, because those speak of the agent's MLS keys and
/// the agent's configuration file.
fn check_mode(path: &Path, mode: u32, world_access: WorldAccess) -> Result<(), ProgramError> {
    let mode = mode & 0o777;
    if mode & WORLD_ACCESS != 0 {
        if world_access == WorldAccess::Refuse {
            return Err(ProgramError::WorldAccessible {
                path: path.to_owned(),
                mode,
            });
        }
        tracing::warn!(
            name: "irc_state_world_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            "every user of this machine can reach this state, which holds Web Push \
             subscriptions and their VAPID signing key unencrypted; opened because the \
             configuration allows it"
        );
    } else if mode & GROUP_ACCESS != 0 {
        tracing::warn!(
            name: "irc_state_group_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            fix = format!("chmod g-rwx {}", path.display()),
            "this state's group can reach it, and it holds Web Push subscriptions and their \
             VAPID signing key unencrypted; opened anyway; if anyone else is in the group, \
             remove the group's access"
        );
    }
    Ok(())
}

/// The credential in the file at `path`, without the whitespace around
/// it.
///
/// A credential is read at any mode, but group or world access is warned
/// about (`irc_credential_group_access`, `irc_credential_world_access`),
/// as it is for the agent's configured tokens (bead mimid-hehk.82). This
/// check is local rather than `mimid_agent_core::file_mode::check`: that
/// helper speaks of the agent's MLS state, while this file is a
/// front-end credential, and its warning must say what is exposed and
/// where its configuration is. `MetadataExt` is already the program's
/// facility for its state's modes.
fn read_credential(path: &Path) -> Result<Vec<u8>, ProgramError> {
    let fail = |detail: String| ProgramError::Credential {
        path: path.to_owned(),
        detail,
    };
    let meta = std::fs::metadata(path).map_err(|e| fail(format!("cannot be read: {e}")))?;
    warn_credential_mode(path, meta.mode());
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

/// Warns when the credential file's group or every user can reach it.
/// Never refuses: a credential may be installed by a secret manager with
/// a group, and the agent reads its configured tokens the same way.
fn warn_credential_mode(path: &Path, mode: u32) {
    let mode = mode & 0o777;
    if mode & WORLD_ACCESS != 0 {
        tracing::warn!(
            name: "irc_credential_world_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            fix = format!("chmod o-rwx {}", path.display()),
            "every user of this machine can read mimid-irc's agent credential; read anyway; if \
             that is not meant, remove their access"
        );
    } else if mode & GROUP_ACCESS != 0 {
        tracing::warn!(
            name: "irc_credential_group_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            fix = format!("chmod g-rwx {}", path.display()),
            "this credential file's group can read mimid-irc's agent credential; read anyway; \
             if anyone else is in the group, remove its access"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use mimid_telemetry::logging::testing::lines;

    use super::*;

    fn write(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn a_credential_file_is_read_trimmed_with_an_open_mode_warning() {
        let dir = tempfile::tempdir().unwrap();
        let good = write(dir.path(), "good", b"  secret\n", 0o600);
        let captured = lines(|| assert_eq!(read_credential(&good).unwrap(), b"secret"));
        assert!(captured.is_empty(), "{captured:?}");
        for (mode, event) in [
            (0o640, "irc_credential_group_access"),
            (0o644, "irc_credential_world_access"),
        ] {
            let open = write(dir.path(), "open", b"secret", mode);
            let captured = lines(|| assert_eq!(read_credential(&open).unwrap(), b"secret"));
            assert_eq!(captured.len(), 1, "{mode:#o}: {captured:?}");
            assert_eq!(captured[0]["level"], "WARN");
            assert_eq!(captured[0]["event"], event);
            assert_eq!(captured[0]["fields"]["path"], open.display().to_string());
            assert_eq!(captured[0]["fields"]["mode"], format!("{mode:#o}"));
            assert!(!captured[0].to_string().contains("secret"), "{captured:?}");
        }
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
    fn the_state_directory_is_made_private_and_a_file_refused() {
        let dir = tempfile::tempdir().unwrap();
        let made = dir.path().join("a/b");
        let captured = lines(|| private_dir(&made, WorldAccess::Refuse).unwrap());
        assert!(captured.is_empty(), "{captured:?}");
        assert_eq!(std::fs::metadata(&made).unwrap().mode() & 0o777, 0o700);
        let file = write(dir.path(), "file", b"", 0o600);
        assert!(private_dir(&file, WorldAccess::Refuse).is_err());
    }

    /// A directory with `mode` in `parent`.
    fn dir_with_mode(parent: &Path, mode: u32) -> PathBuf {
        let dir = parent.join(format!("state-{mode:o}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        dir
    }

    /// Bead mimid-9gii: a state directory its group can reach opens,
    /// with one warning naming it, its mode and the fix.
    #[test]
    fn a_group_accessible_state_directory_opens_with_a_warning() {
        let parent = tempfile::tempdir().unwrap();
        for mode in [0o750, 0o770, 0o710] {
            let dir = dir_with_mode(parent.path(), mode);
            let captured = lines(|| private_dir(&dir, WorldAccess::Refuse).unwrap());
            assert_eq!(captured.len(), 1, "{mode:#o}: {captured:?}");
            let line = &captured[0];
            assert_eq!(line["level"], "WARN");
            assert_eq!(line["event"], "irc_state_group_access");
            assert_eq!(line["fields"]["path"], dir.display().to_string());
            assert_eq!(line["fields"]["mode"], format!("{mode:#o}"));
            assert_eq!(
                line["fields"]["fix"],
                format!("chmod g-rwx {}", dir.display())
            );
        }
    }

    /// A state directory others can reach is refused, and the message
    /// names the mode, the fix, what is at stake and the setting.
    #[test]
    fn a_world_accessible_state_directory_is_refused_with_the_fix() {
        let parent = tempfile::tempdir().unwrap();
        for mode in [0o755, 0o701, 0o777] {
            let dir = dir_with_mode(parent.path(), mode);
            let Err(refused) = private_dir(&dir, WorldAccess::Refuse) else {
                panic!("{mode:#o} was opened");
            };
            assert!(
                matches!(&refused, ProgramError::WorldAccessible { path, mode: m } if *path == dir && *m == mode),
                "{refused:?}"
            );
            let said = refused.to_string();
            assert!(said.contains(&format!("{mode:#o}")), "{said}");
            assert!(
                said.contains(&format!("chmod o-rwx {}", dir.display())),
                "{said}"
            );
            assert!(said.contains("Web Push"), "{said}");
            assert!(
                said.contains("allow_world_access_to_state = true"),
                "{said}"
            );
        }
    }

    /// The setting opens a world-accessible directory, and says so.
    #[test]
    fn the_override_opens_a_world_accessible_state_directory() {
        let parent = tempfile::tempdir().unwrap();
        let dir = dir_with_mode(parent.path(), 0o755);
        let captured = lines(|| private_dir(&dir, WorldAccess::Allow).unwrap());
        assert_eq!(captured.len(), 1, "{captured:?}");
        assert_eq!(captured[0]["level"], "WARN");
        assert_eq!(captured[0]["event"], "irc_state_world_access");
        assert_eq!(captured[0]["fields"]["mode"], "0o755");
    }

    /// A configuration whose state directory is `state`.
    fn config_at(state: &Path, extra: &str) -> Config {
        Config::parse(&format!(
            "state_dir = \"{}\"\nsocket = \"/a/frontend.sock\"\n\
             credential_file = \"/a/agent-token\"\n{extra}",
            state.display()
        ))
        .unwrap()
    }

    /// `irc.sqlite` is held to the same rule as the directory, and a
    /// missing one is left for the name store to make.
    #[test]
    fn irc_sqlite_is_held_to_the_rule() {
        let parent = tempfile::tempdir().unwrap();
        let state = dir_with_mode(parent.path(), 0o700);
        let config = config_at(&state, "");
        let captured = lines(|| drop(open_state(&config).unwrap()));
        assert!(captured.is_empty(), "{captured:?}");

        let db = write(&state, DATABASE_FILE, b"", 0o660);
        let captured = lines(|| drop(open_state(&config).unwrap()));
        assert_eq!(captured.len(), 1, "{captured:?}");
        assert_eq!(captured[0]["event"], "irc_state_group_access");
        assert_eq!(captured[0]["fields"]["path"], db.display().to_string());

        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            open_state(&config),
            Err(ProgramError::WorldAccessible { path, mode: 0o644 }) if path == db
        ));
        let allowed = config_at(&state, "allow_world_access_to_state = true\n");
        let captured = lines(|| drop(open_state(&allowed).unwrap()));
        assert_eq!(captured.len(), 1, "{captured:?}");
        assert_eq!(captured[0]["event"], "irc_state_world_access");

        std::fs::remove_file(&db).unwrap();
        std::fs::create_dir(&db).unwrap();
        assert!(open_state(&config).is_err());
    }

    /// As [`Program::start`] takes the state: a directory its group can
    /// reach opens and its lock is held; one others can reach is refused
    /// unless the configuration allows it.
    #[test]
    fn the_state_is_opened_by_the_configuration_s_rule() {
        let parent = tempfile::tempdir().unwrap();
        let group = dir_with_mode(parent.path(), 0o770);
        let lock = open_state(&config_at(&group, "")).unwrap();
        assert!(matches!(
            open_state(&config_at(&group, "")),
            Err(ProgramError::Locked { .. })
        ));
        drop(lock);
        let world = dir_with_mode(parent.path(), 0o755);
        assert!(matches!(
            open_state(&config_at(&world, "")),
            Err(ProgramError::WorldAccessible { .. })
        ));
        open_state(&config_at(&world, "allow_world_access_to_state = true\n")).unwrap();
    }
}
