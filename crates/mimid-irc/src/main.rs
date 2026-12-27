//! `mimid-irc <config.toml>`: the agent's IRC front end as a program of
//! its own. See the [`mimid_irc`] library documentation and
//! docs/agent.md "IRC out of the agent's process".
//!
//! `RUST_LOG` filters the log and defaults to `info`, and
//! `MIMID_LOG_FORMAT=json` writes it as JSON lines, as the other two
//! binaries do ([`mimid_telemetry::logging`]). SIGHUP reads the
//! configuration file again, as `REHASH` does for a client, and logs
//! what it found. SIGINT and SIGTERM stop it gracefully, including
//! while it is still connecting to an agent that does not answer
//! (bead mimid-hehk.139).
//!
//! # Limitations
//!
//! - Unix only.
//! - No SIGUSR1 state dump or SIGUSR2 debug switch, which the agent has.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use anyhow::{Context, bail};
use mimid_irc::Program;
use mimid_irc::config::Config;
use mimid_telemetry::logging::{LogFormat, log_layer};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

const USAGE: &str = "usage: mimid-irc <config.toml>";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let (Some(path), None) = (args.next().map(PathBuf::from), args.next()) else {
        bail!(USAGE);
    };
    let format = LogFormat::from_env()?;
    // A RUST_LOG that does not parse comes back in `rejected` and is
    // reported below: here there is no subscriber yet, so an event would
    // go nowhere (bead mimid-hehk.224).
    let logs = mimid_telemetry::logging::directives_from_env();
    let (log, _level) = log_layer(format, &logs.directives, std::io::stdout);
    tracing_subscriber::registry().with(log).init();
    if let Some(filter) = &logs.rejected {
        tracing::warn!(
            name: "irc_log_filter_invalid",
            filter = filter.as_str(),
            "RUST_LOG does not parse; the default filter is in force"
        );
    }

    // Everything that can fail from here runs inside `run`, so the
    // failure that ends the program is an event in the log and not only
    // the runtime's print on stderr (bead mimid-hehk.224).
    let served = run(&path).await;
    if let Err(error) = &served {
        tracing::error!(
            name: "irc_program_stopped_with_error",
            error = error.as_ref() as &dyn std::error::Error,
            "mimid-irc stopped with an error"
        );
    }
    served
}

/// Connects to the agent and serves IRC until a signal stops it: every
/// fallible step after the subscriber is installed, so one place logs
/// what went wrong (bead mimid-hehk.224).
///
/// # Errors
///
/// Installing a signal handler, reading `path`, starting the program, or
/// serving.
async fn run(path: &std::path::Path) -> anyhow::Result<()> {
    let mut terminate = signal(SignalKind::terminate()).context("installing SIGTERM")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("installing SIGINT")?;
    let mut hangup = signal(SignalKind::hangup()).context("installing SIGHUP")?;

    let config = Config::load(path)?;
    // `Program::start` connects to the agent, and an agent that accepts
    // and says nothing must not keep SIGTERM and SIGINT unread until
    // the connect timeout (bead mimid-hehk.139): race the start, so a
    // signal stops the program even while it is connecting. Dropping
    // the start drops what it has opened so far.
    let mut starting = std::pin::pin!(Program::start(&config));
    let program = tokio::select! {
        biased;
        _ = terminate.recv() => {
            tracing::info!(
                name: "irc_program_stopping",
                signal = "SIGTERM",
                "stopping on a signal before the first connection"
            );
            return Ok(());
        }
        _ = interrupt.recv() => {
            tracing::info!(
                name: "irc_program_stopping",
                signal = "SIGINT",
                "stopping on a signal before the first connection"
            );
            return Ok(());
        }
        started = &mut starting => started.context("starting mimid-irc")?,
    };
    let reload = program.reloader();
    let (stop, stopped) = watch::channel(false);
    let mut serving = tokio::spawn(program.serve(stopped));
    loop {
        tokio::select! {
            finished = &mut serving => {
                finished.context("the IRC server ended")?;
                return Ok(());
            }
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            _ = hangup.recv() => {
                let Some(reload) = &reload else { continue };
                let reloaded = reload.reload().await;
                match &reloaded.failed {
                    // No line here: Reloader::reload has already
                    // written irc_config_reload_refused, with the same
                    // reason and with `suppressed`, and writing it
                    // again under the same name made a count by name
                    // twice the truth (bead mimid-hehk.215). The cost
                    // is that a refusal no longer says it was a SIGHUP
                    // rather than a REHASH; the rate-limited line is
                    // the one an operator is meant to find.
                    Some(_) => {}
                    None => tracing::info!(
                        name: "irc_config_reloaded",
                        asked_by = "SIGHUP",
                        applied = reloaded.applied.join(","),
                        needs_restart = reloaded.needs_restart.join(","),
                        "the configuration was read again"
                    ),
                }
            }
        }
    }
    tracing::info!(name: "irc_program_stopping", "stopping on a signal");
    stop.send_replace(true);
    serving.await.context("the IRC server ended")?;
    Ok(())
}
