//! `mimid-agent <config> dump ...`: the agent's own database read out,
//! which [`mimid_agent_store::dump`] does; `dump live`, which asks the
//! running daemon what the database cannot say; and `dump sync`, which
//! asks it to sync now (the [`control`] module; beads
//! mimid-1wgh.172.1, mimid-1wgh.172.6, mimid-1wgh.172.2.1).
//!
//! A forced sync is also how an outbox entry left by a crash is
//! settled, since the agent finishes what is pending as part of a
//! sync. So there is no replay command.
//!
//! Where the files are, and where the daemon is, is what this adds: the
//! configuration says both and the store reads no configuration.

use std::io::Write;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mimid_agent_store::blobs::MAX_ATTACHMENT_LEN;

use crate::config::Config;
use crate::control;

/// Why a dump failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DumpError {
    /// The database could not be read.
    #[error(transparent)]
    Database(#[from] mimid_agent_store::dump::DumpError),
    /// The running daemon could not be asked.
    #[error(transparent)]
    Live(#[from] control::ControlError),
    /// The words are not a driving command.
    #[error(
        "usage: mimid-agent <config.toml> do <command> [--user <name>] [--at <address>], \
         or dump live|sync [--user <name>] [--at <address>]; do commands: rooms | \
         messages <room> [n] | \
         create <name> [user...] | dm <user> [text...] | send <room> <text...> | \
         invite <room> <user...> | kick <room> <user...> | \
         remove <room> <user...> | ban <room> <user> | \
         leave <room> | invites | accept <n> | decline <n> | \
         attach <room> <file> [text...] | fetch <room> <seq> <to> | \
         subject <room> <text...> | edit <room> <seq> <text...> | \
         retract <room> <seq> | react <room> <seq> <reaction> | \
         unreact <room> <seq> <reaction> | changes [--since <n>] | \
         consent request|cancel|allow|deny <user> | consents"
    )]
    Usage,
    /// The answer could not be written.
    #[error("writing the dump")]
    Io(#[from] std::io::Error),
    /// A file `do attach` reads or `do fetch` writes could not be.
    #[error("{doing} {path}", path = path.display())]
    File {
        /// What was being done.
        doing: &'static str,
        /// The file.
        path: std::path::PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// The file `do attach` names is larger than an attachment may be.
    #[error(
        "{path} is over {MAX_ATTACHMENT_LEN} octets, the most an attachment may be",
        path = path.display()
    )]
    TooLarge {
        /// The file.
        path: std::path::PathBuf,
    },
    /// The daemon's answer to `do fetch` carries no attachment, as one
    /// from before bead mimid-hehk.94 would not.
    #[error("the daemon's answer carries no attachment content")]
    NoContent,
}

/// Runs `do <args>` for `config`, writing to `out` (bead
/// mimid-1wgh.176).
///
/// `do attach` reads its file here and `do fetch` writes its file here,
/// with the rights of whoever runs the command; the daemon is sent and
/// answers only octets (bead mimid-hehk.94).
///
/// # Errors
///
/// [`DumpError::Usage`] if `words` is no `do` command,
/// [`DumpError::File`] and [`DumpError::TooLarge`] for the file
/// `do attach` reads, [`DumpError::NoContent`] if the command carries
/// nothing to send, [`DumpError::Io`] for `out` and for the file
/// `do fetch` writes, and [`DumpError::Live`] for the exchange with
/// the daemon.
pub async fn drive(config: &Config, args: &[String], out: &mut dyn Write) -> Result<(), DumpError> {
    // `--at <address>` and `--user <name>` may come last, as they do for
    // `dump live`.
    let (words, rest) = match args
        .iter()
        .position(|word| word == "--at" || word == "--user")
    {
        Some(index) => (&args[..index], &args[index..]),
        None => (args, &args[args.len()..]),
    };
    let Some(mut body) = crate::drive::body(words) else {
        return Err(DumpError::Usage);
    };
    let target = target(config, rest)?;
    if let Some(file) = take_string(&mut body, "file") {
        let path = std::path::PathBuf::from(file);
        let content = read_attachment(&path)?;
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        body["name"] = name.into();
        body["content"] = STANDARD.encode(content).into();
    }
    let to = take_string(&mut body, "to").map(std::path::PathBuf::from);
    let mut answer =
        control::drive_for(target.at, &config.state_dir, target.user.as_deref(), &body).await?;
    if let Some(to) = to {
        let content = take_string(&mut answer, "content")
            .and_then(|content| STANDARD.decode(content).ok())
            .ok_or(DumpError::NoContent)?;
        std::fs::write(&to, &content).map_err(|source| DumpError::File {
            doing: "writing",
            path: to.clone(),
            source,
        })?;
        answer["wrote"] = to.display().to_string().into();
    }
    serde_json::to_writer(&mut *out, &answer).map_err(std::io::Error::other)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Takes the string field `key` out of the object `value`, if it has one.
fn take_string(value: &mut serde_json::Value, key: &str) -> Option<String> {
    match value.as_object_mut()?.remove(key)? {
        serde_json::Value::String(text) => Some(text),
        _ => None,
    }
}

/// The octets of the file at `path`, refused past [`MAX_ATTACHMENT_LEN`]
/// before more than one octet over it is read.
fn read_attachment(path: &std::path::Path) -> Result<Vec<u8>, DumpError> {
    use std::io::Read;
    let file = |doing, source| DumpError::File {
        doing,
        path: path.to_owned(),
        source,
    };
    let mut content = Vec::new();
    std::fs::File::open(path)
        .map_err(|source| file("opening", source))?
        .take(u64::try_from(MAX_ATTACHMENT_LEN).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut content)
        .map_err(|source| file("reading", source))?;
    if content.len() > MAX_ATTACHMENT_LEN {
        return Err(DumpError::TooLarge {
            path: path.to_owned(),
        });
    }
    Ok(content)
}

/// Runs `dump <args>` for `config`, writing to `out`.
///
/// # Errors
///
/// [`DumpError::Usage`] if `args` is no `dump` command,
/// [`DumpError::Live`] for `dump sync` and `dump live`, which ask the
/// running daemon, [`DumpError::Database`] for the subcommands that
/// read the database directly, and [`DumpError::Io`] if `out` cannot
/// be written.
pub async fn dump(config: &Config, args: &[String], out: &mut dyn Write) -> Result<(), DumpError> {
    if args.first().map(String::as_str) == Some("sync") {
        let target = target(config, &args[1..])?;
        let report =
            control::sync_for(target.at, &config.state_dir, target.user.as_deref()).await?;
        serde_json::to_writer(&mut *out, &report).map_err(std::io::Error::other)?;
        out.write_all(b"\n")?;
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("live") {
        let target = target(config, &args[1..])?;
        let state =
            control::fetch_for(target.at, &config.state_dir, target.user.as_deref()).await?;
        serde_json::to_writer(&mut *out, &state).map_err(std::io::Error::other)?;
        out.write_all(b"\n")?;
        return Ok(());
    }
    Ok(mimid_agent_store::dump::dump(
        &config.state_dir.join(mimid_agent_core::DATABASE_FILE),
        &config.state_dir.join(crate::daemon::BLOBS_DIR),
        args,
        out,
    )?)
}

/// Where the daemon is and which user's stores a command acts on:
/// `--at <address>` and `--user <name>`, in either order, or the
/// configured `listen` and no user.
///
/// A configured port of 0 is the daemon's to choose, and a
/// configuration with no `listen` has no local endpoint at all, so in
/// both cases `--at` is the only way. The address must be loopback: the
/// local token is not sent off this host (bead mimid-hehk.192).
struct Target {
    at: std::net::SocketAddr,
    user: Option<String>,
}

/// Parses the `--at` and `--user` options after a `do`, `dump live` or
/// `dump sync` command.
fn target(config: &Config, rest: &[String]) -> Result<Target, DumpError> {
    let mut at = None;
    let mut user = None;
    let mut index = 0;
    while index < rest.len() {
        let Some(value) = rest.get(index + 1) else {
            return Err(DumpError::Usage);
        };
        match rest[index].as_str() {
            "--at" if at.is_none() => {
                at = value.parse().ok();
                if at.is_none() {
                    return Err(DumpError::Usage);
                }
            }
            "--user" if user.is_none() && !value.is_empty() => {
                user = Some(value.clone());
            }
            _ => return Err(DumpError::Usage),
        }
        index += 2;
    }
    let at = match at {
        Some(at) => at,
        None => match config.listen {
            Some(listen) if listen.port() != 0 => listen,
            Some(listen) => {
                return Err(control::ControlError::NoAddress {
                    listen: listen.to_string(),
                }
                .into());
            }
            None => {
                return Err(control::ControlError::NoAddress {
                    listen: "no listen address".to_owned(),
                }
                .into());
            }
        },
    };
    if !at.ip().is_loopback() {
        return Err(control::ControlError::NotLoopback { at }.into());
    }
    Ok(Target { at, user })
}
