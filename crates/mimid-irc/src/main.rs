//! `mimid-irc <config.toml>`: the agent's IRC front end as a program of
//! its own. See the [`mimid_irc`] library documentation and
//! docs/agent.md "IRC out of the agent's process".
//!
//! `RUST_LOG` filters the log and defaults to `info`, and
//! `MIMID_LOG_FORMAT=json` writes it as JSON lines, as the other two
//! binaries do ([`mimid_telemetry::logging`]). SIGHUP reads the
//! configuration file again, as `REHASH` does for a client, and logs
//! what it found. SIGINT and SIGTERM stop it gracefully.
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
    let directives = match std::env::var("RUST_LOG") {
        Ok(value) if tracing_subscriber::EnvFilter::try_new(&value).is_ok() => value,
        _ => "info".to_owned(),
    };
    let directives = mimid_telemetry::logging::cap_secret_bearing(&directives);
    let (log, _level) = log_layer(format, &directives, std::io::stdout);
    tracing_subscriber::registry().with(log).init();

    let mut terminate = signal(SignalKind::terminate()).context("installing SIGTERM")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("installing SIGINT")?;
    let mut hangup = signal(SignalKind::hangup()).context("installing SIGHUP")?;

    let config = Config::load(&path)?;
    let program = Program::start(&config)
        .await
        .context("starting mimid-irc")?;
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
                    Some(why) => tracing::warn!(
                        name: "irc_config_reload_refused",
                        asked_by = "SIGHUP",
                        reason = why.as_str(),
                        "the configuration was not read again; the settings in use are unchanged"
                    ),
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
