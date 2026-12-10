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
        "usage: mimid-agent <config.toml> do rooms | messages <room> [n] | \
         create <name> [user...] | dm <user> [text...] | send <room> <text...> | \
         invite <room> <user...> | kick <room> <user...> | \
         remove <room> <user...> | ban <room> <user> | \
         leave <room> | invites | accept <n> | decline <n> | \
         attach <room> <file> [text...] | fetch <room> <seq> <to> | \
         subject <room> <text...> | edit <room> <seq> <text...> | \
         retract <room> <seq> | react <room> <seq> <reaction> | \
         unreact <room> <seq> <reaction> | changes [since] | \
         consent request|cancel|allow|deny <user> | consents [--at <address>]"
    )]
    Usage,
    /// The answer could not be written.
    #[error("writing the dump")]
    Io(#[from] std::io::Error),
}

/// Runs `do <args>` for `config`, writing to `out` (bead
/// mimid-1wgh.176).
///
/// # Errors
///
/// [`DumpError`].
pub async fn drive(config: &Config, args: &[String], out: &mut dyn Write) -> Result<(), DumpError> {
    // `--at <address>` may come last, as it does for `dump live`.
    let (words, rest) = match args.iter().position(|word| word == "--at") {
        Some(index) => (&args[..index], &args[index..]),
        None => (args, &args[args.len()..]),
    };
    let Some(body) = crate::drive::body(words) else {
        return Err(DumpError::Usage);
    };
    let at = live_address(config, rest)?;
    let answer = control::drive(at, &config.state_dir, &body).await?;
    serde_json::to_writer(&mut *out, &answer).map_err(std::io::Error::other)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Runs `dump <args>` for `config`, writing to `out`.
///
/// # Errors
///
/// [`DumpError`].
pub async fn dump(config: &Config, args: &[String], out: &mut dyn Write) -> Result<(), DumpError> {
    if args.first().map(String::as_str) == Some("sync") {
        let at = live_address(config, &args[1..])?;
        let report = control::sync(at, &config.state_dir).await?;
        serde_json::to_writer(&mut *out, &report).map_err(std::io::Error::other)?;
        out.write_all(b"\n")?;
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("live") {
        let at = live_address(config, &args[1..])?;
        let state = control::fetch(at, &config.state_dir).await?;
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

/// Where the daemon is: `--at <address>`, or the configured `listen`.
///
/// A configured port of 0 is the daemon's to choose, and a
/// configuration with no `listen` has no local endpoint at all, so in
/// both cases `--at` is the only way. A wildcard address is reachable on
/// loopback, which is where [`control::fetch`] asks.
fn live_address(
    config: &Config,
    rest: &[String],
) -> Result<std::net::SocketAddr, control::ControlError> {
    if let [flag, at] = rest
        && flag == "--at"
        && let Ok(parsed) = at.parse()
    {
        return Ok(parsed);
    }
    match config.listen {
        Some(listen) if listen.port() != 0 => Ok(listen),
        Some(listen) => Err(control::ControlError::NoAddress {
            listen: listen.to_string(),
        }),
        None => Err(control::ControlError::NoAddress {
            listen: "no listen address".to_owned(),
        }),
    }
}
