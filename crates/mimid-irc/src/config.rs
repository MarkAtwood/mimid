//! The program's TOML configuration file (bead mimid-wmdj.1.7; decisions
//! mimid-1wgh.270 and mimid-1wgh.303). INVENTED, NOT FROM SPEC: every
//! name here is mimid's.
//!
//! ```toml
//! state_dir = "/home/alice/.local/state/mimid-irc"      # its lock and irc.sqlite
//! allow_world_access_to_state = false                   # optional; true opens state others can read
//! socket = "/home/alice/.local/state/mimid-agent/frontend.sock"
//! credential_file = "/home/alice/.local/state/mimid-agent/agent-token"
//! instance = "mimid-irc"                                # the default
//!
//! [irc]                                                 # optional; the defaults
//! listen = "127.0.0.1:6667"                             # any address allowed
//! listen_tls = "100.64.1.2:6697"                        # optional; needs [tls]
//! server_name = "mimid.invalid"
//! webpush = true
//!
//! [tls]                                                 # needed by listen_tls
//! cert = "/etc/ssl/chat/fullchain.pem"
//! key = "/etc/ssl/chat/key.pem"
//!
//! [tailnet]                                             # optional; off by default
//! identity = true                                       # ask the agent who a peer is
//! recheck_s = 300
//! ```
//!
//! `[irc]` has the keys and defaults of the agent's own `[irc]` table, so
//! a table can be moved from the agent's file to this one as it is.
//!
//! # Limitations
//!
//! - `credential_file` is read once, at start: a credential revoked or
//!   rotated at the agent needs this program started again with the new
//!   one, and until then every reconnection is refused.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use mimid_agent_core::WorldAccess;
use serde::Deserialize;

/// The default `instance` (decision mimid-1wgh.266). INVENTED, NOT FROM
/// SPEC.
pub const DEFAULT_INSTANCE: &str = "mimid-irc";

/// The default `[irc] listen`: the agent's own `[irc]` default,
/// 127.0.0.1:6667.
pub const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6667);

/// The default `[irc] server_name`, the agent's own default.
pub const DEFAULT_SERVER_NAME: &str = "mimid.invalid";

/// The longest `[irc] server_name`: RFC 2812 §1.1's limit on a server's
/// name, as the agent has it.
pub const MAX_SERVER_NAME_LEN: usize = 63;

/// The default `[tailnet] recheck_s`, the agent's own default.
pub const DEFAULT_RECHECK_S: u64 = 300;

/// The least `[tailnet] recheck_s`, the agent's own least.
pub const MIN_RECHECK_S: u64 = 10;

/// The most octets of the file at `credential_file`: a secret past
/// [`mimid_frontend::MAX_SECRET_LEN`] is refused at the agent, and a
/// file much longer than that is not a credential.
pub const MAX_CREDENTIAL_FILE_LEN: u64 = 4096;

/// A parsed configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Config {
    /// The program's own state directory: its lock and `irc.sqlite`.
    pub state_dir: PathBuf,
    /// Whether a state directory or `irc.sqlite` that every user of the
    /// machine can access is opened, with a warning. Off by default:
    /// such a one is refused, and one its group can access only warns
    /// (bead mimid-9gii; the agent's setting of the same name).
    #[serde(default)]
    pub allow_world_access_to_state: bool,
    /// The agent's front-end socket, `<agent state_dir>/frontend.sock`.
    pub socket: PathBuf,
    /// The file holding the credential the program presents in its
    /// hello: the agent token or an app password (decision
    /// mimid-1wgh.264).
    pub credential_file: PathBuf,
    /// The name the program gives the agent (decision mimid-1wgh.266):
    /// one connection per instance.
    #[serde(default = "default_instance")]
    pub instance: String,
    /// How the IRC server serves.
    #[serde(default)]
    pub irc: IrcTable,
    /// The TLS listener's certificate.
    #[serde(default)]
    pub tls: Option<TlsTable>,
    /// Tailnet identity, asked of the agent.
    #[serde(default)]
    pub tailnet: TailnetTable,
    /// The file this was read from; `None` for one built in code.
    #[serde(skip)]
    loaded_from: Option<PathBuf>,
}

/// The `[irc]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct IrcTable {
    /// The address to listen on, plain; any address (decision
    /// mimid-1wgh.92).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// An address to listen on with TLS; needs `[tls]`.
    #[serde(default)]
    pub listen_tls: Option<SocketAddr>,
    /// The name the server gives itself.
    #[serde(default = "default_server_name")]
    pub server_name: String,
    /// Whether clients may register for Web Push, kept in `irc.sqlite`.
    #[serde(default = "yes")]
    pub webpush: bool,
}

impl Default for IrcTable {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN,
            listen_tls: None,
            server_name: DEFAULT_SERVER_NAME.to_owned(),
            webpush: true,
        }
    }
}

/// The `[tls]` table: a PEM certificate chain and its key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TlsTable {
    /// The certificate chain, leaf first.
    pub cert: PathBuf,
    /// The leaf's private key.
    pub key: PathBuf,
}

/// The `[tailnet]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TailnetTable {
    /// Whether a connection is first asked about at the agent
    /// (`PeerIdentify`), whose `[tailnet]` rules decide.
    #[serde(default)]
    pub identity: bool,
    /// How often an open session's node is asked about again, in
    /// seconds.
    #[serde(default = "default_recheck_s")]
    pub recheck_s: u64,
}

impl Default for TailnetTable {
    fn default() -> Self {
        Self {
            identity: false,
            recheck_s: DEFAULT_RECHECK_S,
        }
    }
}

impl TailnetTable {
    /// [`TailnetTable::recheck_s`] as a duration.
    #[must_use]
    pub fn recheck(&self) -> Duration {
        Duration::from_secs(self.recheck_s)
    }
}

fn default_instance() -> String {
    DEFAULT_INSTANCE.to_owned()
}

fn default_listen() -> SocketAddr {
    DEFAULT_LISTEN
}

fn default_server_name() -> String {
    DEFAULT_SERVER_NAME.to_owned()
}

fn default_recheck_s() -> u64 {
    DEFAULT_RECHECK_S
}

fn yes() -> bool {
    true
}

/// Why a configuration was refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The file could not be read.
    #[error("reading {}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The failure.
        #[source]
        source: std::io::Error,
    },
    /// The file is not TOML of this shape.
    #[error("parsing the configuration: {0}")]
    Parse(String),
    /// `instance` is empty, too long or holds a control character.
    #[error(
        "instance must be 1 to {} octets with no control character",
        mimid_frontend::MAX_INSTANCE_LEN
    )]
    Instance,
    /// `[irc] server_name` is not a server name.
    #[error(
        "[irc] server_name {0:?} must be 1 to {MAX_SERVER_NAME_LEN} letters, digits, '-' and '.', \
         with a dot and no empty label"
    )]
    ServerName(String),
    /// `[irc] listen_tls` without `[tls]`.
    #[error("[irc] listen_tls needs [tls]")]
    NoTls,
    /// `[tailnet] recheck_s` below [`MIN_RECHECK_S`].
    #[error("[tailnet] recheck_s must be at least {MIN_RECHECK_S}")]
    Recheck,
}

impl Config {
    /// Reads and checks the file at `path`, keeping `path` for `REHASH`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`].
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let mut config = Self::parse(&text)?;
        config.loaded_from = Some(path.to_owned());
        Ok(config)
    }

    /// Parses and checks `text`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`].
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        // The parser's message and not its error: the file holds no
        // secret (the credential is in a file of its own), but the
        // message is the one line a REHASH shows the user.
        let config: Self =
            toml::from_str(text).map_err(|e| ConfigError::Parse(e.message().to_owned()))?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), ConfigError> {
        if self.instance.is_empty()
            || self.instance.len() > mimid_frontend::MAX_INSTANCE_LEN
            || self.instance.chars().any(char::is_control)
        {
            return Err(ConfigError::Instance);
        }
        if !is_server_name(&self.irc.server_name) {
            return Err(ConfigError::ServerName(self.irc.server_name.clone()));
        }
        if self.irc.listen_tls.is_some() && self.tls.is_none() {
            return Err(ConfigError::NoTls);
        }
        if self.tailnet.recheck_s < MIN_RECHECK_S {
            return Err(ConfigError::Recheck);
        }
        Ok(())
    }

    /// [`Config::allow_world_access_to_state`] as the state's checks take
    /// it.
    #[must_use]
    pub fn world_access(&self) -> WorldAccess {
        if self.allow_world_access_to_state {
            WorldAccess::Allow
        } else {
            WorldAccess::Refuse
        }
    }

    /// The file this was read from; `None` for one built in code.
    #[must_use]
    pub fn loaded_from(&self) -> Option<&Path> {
        self.loaded_from.as_deref()
    }

    /// The settings that differ between `self` (as the file now has
    /// them) and `running`, by the names the file gives them: a top-level
    /// key by its name and a table as a whole. None of them can change
    /// under a running program, so every one needs a restart.
    #[must_use]
    pub fn changes_against(&self, running: &Self) -> Vec<&'static str> {
        let mut changed = Vec::new();
        let mut differ = |name, differs: bool| {
            if differs {
                changed.push(name);
            }
        };
        differ("state_dir", self.state_dir != running.state_dir);
        differ(
            "allow_world_access_to_state",
            self.allow_world_access_to_state != running.allow_world_access_to_state,
        );
        differ("socket", self.socket != running.socket);
        differ(
            "credential_file",
            self.credential_file != running.credential_file,
        );
        differ("instance", self.instance != running.instance);
        differ("[irc]", self.irc != running.irc);
        differ("[tls]", self.tls != running.tls);
        differ("[tailnet]", self.tailnet != running.tailnet);
        changed
    }
}

/// Whether `name` can be the IRC server's name: the agent's rule (RFC
/// 2812 §2.3.1 `servername = hostname`).
fn is_server_name(name: &str) -> bool {
    name.len() <= MAX_SERVER_NAME_LEN
        && name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAST: &str =
        "state_dir = \"/s\"\nsocket = \"/a/frontend.sock\"\ncredential_file = \"/a/agent-token\"\n";

    #[test]
    fn the_least_file_takes_the_agent_s_irc_defaults() {
        let config = Config::parse(LEAST).unwrap();
        assert_eq!(config.instance, DEFAULT_INSTANCE);
        assert_eq!(config.irc, IrcTable::default());
        assert_eq!(config.irc.listen.to_string(), "127.0.0.1:6667");
        assert!(config.irc.webpush);
        assert_eq!(config.tls, None);
        assert!(!config.tailnet.identity);
        assert_eq!(config.loaded_from(), None);
        assert!(!config.allow_world_access_to_state);
        assert_eq!(config.world_access(), WorldAccess::Refuse);
    }

    #[test]
    fn allow_world_access_to_state_is_read() {
        let config =
            Config::parse(&format!("{LEAST}allow_world_access_to_state = true\n")).unwrap();
        assert_eq!(config.world_access(), WorldAccess::Allow);
        let running = Config::parse(LEAST).unwrap();
        assert_eq!(
            config.changes_against(&running),
            ["allow_world_access_to_state"]
        );
    }

    #[test]
    fn unknown_and_missing_keys_are_refused() {
        assert!(matches!(
            Config::parse(&format!("{LEAST}token = \"x\"\n")),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            Config::parse("state_dir = \"/s\"\nsocket = \"/a\"\n"),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            Config::parse(&format!(
                "{LEAST}[irc]\nlisten = \"127.0.0.1:1\"\npassword = \"x\"\n"
            )),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn values_out_of_range_are_refused() {
        let at_limit = "i".repeat(mimid_frontend::MAX_INSTANCE_LEN);
        assert!(Config::parse(&format!("{LEAST}instance = \"{at_limit}\"\n")).is_ok());
        for bad in [
            String::new(),
            format!("{at_limit}i"),
            "a\\u0000b".to_owned(),
            "a\\nb".to_owned(),
        ] {
            assert!(
                matches!(
                    Config::parse(&format!("{LEAST}instance = \"{bad}\"\n")),
                    Err(ConfigError::Instance)
                ),
                "{bad:?}"
            );
        }
        let longest = format!("{}.b", "a".repeat(MAX_SERVER_NAME_LEN - 2));
        assert!(Config::parse(&format!("{LEAST}[irc]\nserver_name = \"{longest}\"\n")).is_ok());
        for bad in [
            format!("a{longest}"),
            "nodot".to_owned(),
            "a..b".to_owned(),
            "a b.c".to_owned(),
        ] {
            assert!(
                matches!(
                    Config::parse(&format!("{LEAST}[irc]\nserver_name = \"{bad}\"\n")),
                    Err(ConfigError::ServerName(_))
                ),
                "{bad:?}"
            );
        }
        assert!(matches!(
            Config::parse(&format!("{LEAST}[irc]\nlisten_tls = \"127.0.0.1:0\"\n")),
            Err(ConfigError::NoTls)
        ));
        assert!(Config::parse(&format!("{LEAST}[tailnet]\nrecheck_s = {MIN_RECHECK_S}\n")).is_ok());
        assert!(matches!(
            Config::parse(&format!(
                "{LEAST}[tailnet]\nrecheck_s = {}\n",
                MIN_RECHECK_S - 1
            )),
            Err(ConfigError::Recheck)
        ));
    }

    #[test]
    fn changes_are_named_by_key_and_table() {
        let running = Config::parse(LEAST).unwrap();
        assert!(running.changes_against(&running).is_empty());
        let new = Config::parse(&format!(
            "{LEAST}instance = \"other\"\n[irc]\nserver_name = \"other.invalid\"\n"
        ))
        .unwrap();
        assert_eq!(new.changes_against(&running), ["instance", "[irc]"]);
    }
}
