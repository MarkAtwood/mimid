//! `mimid-agent`: one user's MIMI rooms as a local JMAP Chat endpoint. See
//! the [`mimid_agent`] library documentation.
//!
//! Usage: `mimid-agent <config.toml>` runs the daemon. `RUST_LOG` filters
//! the log and defaults to `info`, and `MIMID_LOG_FORMAT=json` writes it
//! as JSON lines, with each event's stable name in `event`
//! ([`mimid_telemetry::logging`]). With a `[telemetry]` table the spans,
//! the events `RUST_LOG` keeps and the metrics also go to an
//! OpenTelemetry collector ([`mimid_telemetry`]). SIGHUP reloads the
//! configuration, as REHASH does for a client. SIGINT and SIGTERM stop
//! it gracefully. SIGUSR1 logs the daemon's state as one `state_dump`
//! event, and SIGUSR2 switches the log to `debug` and back
//! (`log_level_changed`; bead mimid-1wgh.196).
//! `mimid-agent <config.toml> app-password list | add <name> | revoke
//! <name> | rotate-token` manages the credentials, `users add <name> |
//! list | disable <name> | enable <name> | password <name> | operator
//! <name> [on|off] | remove <name> [--abandon]` enrols and removes the
//! users of an agent of several ([`mimid_agent::users`]), `dump ...` reads the
//! database out, `dump live` asks the running daemon and `dump sync`
//! makes it sync now, `setup ca` shows where to install the local
//! certificate authority ([`mimid_agent::local_ca`]) and `setup
//! <client> <device>` prints an IRC client's settings
//! ([`mimid_agent::cli`]).
//!
//! # Limitations
//!
//! - Unix only: SIGHUP, SIGTERM, SIGUSR1, SIGUSR2, and the token file's
//!   mode.
//! - SIGUSR1 and SIGUSR2 are handled from the start of the daemon's
//!   `main`; one that arrives before that, while the process is still
//!   being loaded, takes the default action and ends it.
//! - The SIGUSR1 dump leaves out the outbox's depth and which groups are
//!   out of sync, which the service command `status` reports
//!   (`Store::backlog`; bead mimid-1wgh.138.6), and
//!   what is an IRC connection's own (the channels it was shown, the
//!   nicks kept).

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use anyhow::{Context, bail};

use mimid_agent::{Config, Daemon};
use mimid_agent_irc::Reload;
use mimid_agent_store::Store;
use mimid_telemetry::Telemetry;
use mimid_telemetry::logging::{LogFormat, LogLevel, log_layer};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let Some(config_path) = args.next().map(PathBuf::from) else {
        bail!(
            "usage: mimid-agent <config.toml> [app-password ... | users ... | setup ... | dump ... | danger ... | do ... | device-key]"
        );
    };
    let rest: Vec<String> = args
        .map(|a| a.into_string())
        .collect::<Result<_, _>>()
        .map_err(|_| anyhow::anyhow!("the arguments are not UTF-8"))?;
    if let Some((command, words)) = rest.split_first() {
        let config = Config::load(&config_path)?;
        // The synchronous commands write the database, and wait for its
        // write gate by blocking (mimid_agent_core::write_gate): on a
        // thread of the blocking pool, not the runtime's. Standard output
        // is locked there, not here, where the lock would be held across
        // the wait for them.
        if matches!(command.as_str(), "app-password" | "danger" | "setup") {
            let command = command.clone();
            let words = words.to_vec();
            return tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                let mut out = std::io::stdout().lock();
                match command.as_str() {
                    "app-password" => {
                        Ok(mimid_agent::cli::app_password(&config, &words, &mut out)?)
                    }
                    "danger" => Ok(mimid_agent::danger::danger(&config, &words, &mut out)?),
                    _ => Ok(mimid_agent::cli::setup(
                        &config,
                        &words,
                        &mut std::io::stdin().lock(),
                        &mut out,
                    )?),
                }
            })
            .await?;
        }
        let mut out = std::io::stdout().lock();
        return match command.as_str() {
            "dump" => Ok(mimid_agent::dump::dump(&config, words, &mut out).await?),
            "do" => Ok(mimid_agent::dump::drive(&config, words, &mut out).await?),
            "users" => Ok(mimid_agent::users::users(&config, words, &mut out).await?),
            "device-key" if words.is_empty() => {
                writeln!(out, "{}", mimid_agent::device_key(&config).await?)?;
                Ok(())
            }
            _ => {
                bail!(
                    "usage: mimid-agent <config.toml> [app-password ... | users ... | setup ... | dump ... | danger ... | do ... | device-key]"
                )
            }
        };
    }
    // First of all, before anything that can take time: until these are
    // installed, SIGUSR1 and SIGUSR2 end the process (bead
    // mimid-1wgh.196). A failure is logged once there is a log.
    let started = Instant::now();
    let diagnostic = DiagnosticSignals::install();
    let format = LogFormat::from_env()?;
    // The configuration comes before the subscriber, since it says where
    // telemetry goes; an error loading it is printed by the runtime, as
    // mimid-server does it (bead mimid-c90r).
    let config = Config::load(&config_path)?;
    // `service.instance.id` is the user's URI: a collector that holds
    // both this agent's export and its provider's can then tell whose
    // agent it is. An agent of the users of its table has no one user,
    // and is named by its state directory.
    let instance = if config.serves_table() {
        config.state_dir.display().to_string()
    } else {
        config.user_uri.clone()
    };
    let telemetry =
        Telemetry::new(config.telemetry.as_ref(), &instance).context("starting telemetry")?;
    // The latency histograms (bead mimid-604m.11), after the global meter
    // provider `Telemetry::new` set, or they would be no-ops.
    if config.telemetry.as_ref().is_some_and(|t| t.metrics) {
        mimid_agent_core::latency::install();
    }
    // Kept as directives, not as one `EnvFilter`, because each layer
    // needs its own: `[telemetry] span_level` asks the collector for
    // spans the text log does not print, and a filter on the subscriber
    // would refuse them before any layer saw them (decision
    // mimid-1wgh.46.20.1.2).
    // The WebSocket layer writes frames, the live stream's bearer token
    // among them, at TRACE: `directives_from_env` caps them whatever
    // RUST_LOG says. A RUST_LOG that does not parse comes back in
    // `rejected` instead of being reported here, where no subscriber is
    // installed yet and an event would go nowhere (bead mimid-hehk.224).
    let logs = mimid_telemetry::logging::directives_from_env();
    let log_directives = logs.directives;
    // A registry rather than `fmt()`'s subscriber: every layer here has
    // a filter of its own, which only a registry supports. SIGUSR2
    // changes the log layer's alone.
    let (log, log_level) = log_layer(format, &log_directives, std::io::stdout);
    tracing_subscriber::registry()
        .with(log)
        .with(telemetry.layers(&log_directives))
        .init();
    // The first thing the log says, before the daemon's own lines: the
    // filter in force is not the one the operator asked for. A bad
    // MIMID_LOG_FORMAT stops the start, but a filter has a usable
    // default, and a daemon that already serves is not worth refusing to
    // start over one (bead mimid-hehk.224).
    if let Some(filter) = &logs.rejected {
        tracing::warn!(
            name: "agent_log_filter_invalid",
            filter = filter.as_str(),
            "RUST_LOG does not parse; the default filter is in force"
        );
    }
    // Before any startup work and before the first line, so a signal
    // from here on stops the daemon gracefully rather than killing it.
    let signals = shutdown_signal();
    // Set once the daemon has started; a SIGUSR1 before then says so.
    let serving: Arc<OnceLock<Arc<Store>>> = Arc::new(OnceLock::new());
    tokio::spawn(diagnostic.run(log_level, Arc::clone(&serving), started));
    if let Some(telemetry_config) = &config.telemetry {
        tracing::info!(
            name: "agent_telemetry_configured",
            endpoint = telemetry_config.endpoint,
            traces = telemetry_config.traces,
            logs = telemetry_config.logs,
            metrics = telemetry_config.metrics,
            span_level = telemetry_config.span_level.as_deref().unwrap_or(&log_directives),
            "OpenTelemetry export configured"
        );
    }
    // The process-wide did:webvh log cache's share of memory, from the
    // memory available now and again whenever the cache is about to grow,
    // at most once a second (beads mimid-hehk.289, mimid-hehk.321,
    // mimid-hehk.328): mimi-mls does no I/O, so it calls this to read
    // it. Without `/proc/meminfo` (not Linux) it keeps its fallback
    // share, mimi_mls::didwebvh::LOG_CACHE_FALLBACK_SHARE (256 MiB).
    match mimi_mls::didwebvh::set_log_cache_memory_source(read_mem_available) {
        Some((available, share)) => tracing::info!(
            name: "agent_did_webvh_cache_sized",
            available,
            share,
            "did:webvh log cache sized from available memory"
        ),
        None => tracing::warn!(
            name: "agent_did_webvh_cache_sized",
            share = mimi_mls::didwebvh::LOG_CACHE_FALLBACK_SHARE,
            "available memory unknown; the did:webvh log cache keeps its fixed fallback share"
        ),
    }
    // Everything that can fail from here runs inside `serve`, so its
    // failure is an event in the log and the export like any other, and
    // the flush below runs whatever happened. A `?` here would leave
    // only the runtime's print on stderr, and skip the flush, losing the
    // buffered records about the failure itself (bead mimid-hehk.224).
    let served = serve(&config, signals, &serving).await;
    if let Err(error) = &served {
        tracing::error!(
            name: "agent_stopped_with_error",
            error = error.as_ref() as &dyn std::error::Error,
            "mimid-agent stopped with an error"
        );
    }
    // Whatever the daemon ended with: the buffered spans and records are
    // the account of how it ended.
    for failure in telemetry.shutdown() {
        tracing::warn!(
            name: "agent_telemetry_flush_failed",
            failure,
            "telemetry not flushed at shutdown"
        );
    }
    served
}

/// Starts the daemon and serves until `signals` says to stop: every
/// fallible step after the subscriber is installed, so one place logs
/// what went wrong (bead mimid-hehk.224).
///
/// `serving` is set once the daemon is up, for the SIGUSR1 handler that
/// was spawned before this.
///
/// # Errors
///
/// Whatever stopped the daemon: starting it, or serving.
async fn serve(
    config: &Config,
    signals: impl Future<Output = ()> + Send + 'static,
    serving: &Arc<OnceLock<Arc<Store>>>,
) -> anyhow::Result<()> {
    let daemon = Daemon::start(config)
        .await
        .context("starting mimid-agent")?;
    // Only this sets it, once.
    let _ = serving.set(Arc::clone(daemon.store()));
    // The configuration reload without an IRC client (bead
    // mimid-1wgh.140.10): a daemon with `[jmap]` only has no REHASH,
    // because that verb is the IRC front end's.
    let reloads = hangup_reloads(daemon.reloader());
    let served = tokio::select! {
        served = daemon.serve(signals) => served,
        () = reloads => unreachable!("the reload loop does not end"),
    };
    served.context("serving the JMAP endpoint")
}

/// Installs the SIGHUP handler and reloads the configuration on every
/// one, logging what each did (bead mimid-1wgh.140.10). Never returns:
/// a daemon reloads as often as it is asked to.
///
/// Every other daemon reloads on SIGHUP, and IRC's REHASH is the only
/// other way to ask here, so without this a daemon with `[jmap]` only
/// has no reload at all. `reloader` is `None` when the configuration
/// came from code rather than a file, and then a SIGHUP is logged and
/// nothing is read.
///
/// If the handler cannot be installed, logs the failure and never
/// resolves, as [`shutdown_signal`] does for its own.
fn hangup_reloads(reloader: Option<Arc<dyn Reload>>) -> impl Future<Output = ()> {
    let hangup = match signal(SignalKind::hangup()) {
        Ok(signal) => Some(signal),
        Err(error) => {
            tracing::error!(
                name: "hangup_signal_unavailable",
                error = &error as &dyn std::error::Error,
                signal = "SIGHUP",
                "cannot listen for the signal; the configuration reload on it is disabled"
            );
            None
        }
    };
    async move {
        let Some(mut hangup) = hangup else {
            return std::future::pending::<()>().await;
        };
        loop {
            hangup.recv().await;
            match &reloader {
                // No line here: `Reloader::reload` writes the one
                // line for the reload, carrying what asked, and it is
                // the only layer that knows the whole outcome
                // (decision mimid-1wgh.404). A signal has nobody to
                // answer, so what `REHASH` would have put in NOTICEs
                // is in that line (bead mimid-1wgh.140.10).
                Some(reloader) => {
                    reloader.reload("SIGHUP").await;
                }
                None => tracing::warn!(
                    name: "config_reload_without_a_file",
                    asked_by = "SIGHUP",
                    "this configuration did not come from a file; nothing to read again"
                ),
            }
        }
    }
}

/// Installs the SIGINT and SIGTERM handlers now and returns a future that
/// resolves on the first of them, including one that arrived before it was
/// first polled.
///
/// The handlers go in before `Daemon::start`, not when `serve` first polls
/// this future, because until a handler is installed SIGINT takes its
/// default action and kills the process: the sync in flight, the open
/// EventSource streams and the IRC connections get no shutdown at all.
/// That window was reachable -- a SIGINT right after `mimid-agent
/// listening` raced the task that polls this future, and killed the
/// daemon on a loaded machine (bead mimid-8jsy for the same window in
/// mimid-server). A signal during startup is kept and stops the daemon as
/// soon as it serves.
///
/// If a handler cannot be installed, logs the failure and waits for the
/// other signal only; if neither can be, never resolves, so the daemon
/// keeps running rather than exiting at once.
///
/// Only the first signal is awaited. Tokio's process-wide handler stays
/// installed after this future resolves, so a second SIGINT or SIGTERM
/// while the daemon winds down is captured and does not end it; the
/// listeners' bounded grace does (bead mimid-hehk.106).
fn shutdown_signal() -> impl Future<Output = ()> {
    let install = |kind: SignalKind, name: &'static str| match signal(kind) {
        Ok(signal) => Some(signal),
        Err(error) => {
            tracing::error!(
                name: "shutdown_signal_unavailable",
                error = &error as &dyn std::error::Error,
                signal = name,
                "cannot listen for the signal; graceful shutdown on it disabled"
            );
            None
        }
    };
    let interrupt = install(SignalKind::interrupt(), "SIGINT");
    let terminate = install(SignalKind::terminate(), "SIGTERM");
    async move {
        let wait = |signal: Option<Signal>| async move {
            match signal {
                Some(mut signal) => {
                    signal.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let signal = tokio::select! {
            () = wait(interrupt) => "SIGINT",
            () = wait(terminate) => "SIGTERM",
        };
        tracing::info!(name: "shutdown_requested", signal, "shutting down");
    }
}

/// SIGUSR1 and SIGUSR2, installed at the start of `main` (bead
/// mimid-1wgh.196): each one's default action ends the process, and a
/// stray one must not. A signal that arrives before [`Self::run`] is
/// polled is kept and handled then.
struct DiagnosticSignals {
    dump: Option<Signal>,
    level: Option<Signal>,
    /// The handlers that could not be installed, logged by
    /// [`Self::run`], since there is no log yet when they are installed.
    failures: Vec<(&'static str, std::io::Error)>,
}

impl DiagnosticSignals {
    fn install() -> Self {
        let mut failures = Vec::new();
        let mut install = |kind: SignalKind, name: &'static str| match signal(kind) {
            Ok(signal) => Some(signal),
            Err(error) => {
                failures.push((name, error));
                None
            }
        };
        let dump = install(SignalKind::user_defined1(), "SIGUSR1");
        let level = install(SignalKind::user_defined2(), "SIGUSR2");
        Self {
            dump,
            level,
            failures,
        }
    }

    /// Logs the state on every SIGUSR1 ([`log_state`]) and switches the
    /// log level on every SIGUSR2 ([`toggle_log_level`]). Never returns.
    async fn run(self, level: LogLevel, serving: Arc<OnceLock<Arc<Store>>>, started: Instant) {
        let Self {
            mut dump,
            level: mut toggle,
            failures,
        } = self;
        for (signal, error) in failures {
            tracing::error!(
                name: "diagnostic_signal_unavailable",
                error = &error as &dyn std::error::Error,
                signal,
                "cannot listen for the signal; a stray one ends the process"
            );
        }
        loop {
            tokio::select! {
                () = next(&mut dump) => log_state(started, serving.get().map(Arc::as_ref)),
                () = next(&mut toggle) => toggle_log_level(&level),
            }
        }
    }
}

/// Resolves on `signal`'s next delivery; never, if there is no handler.
async fn next(signal: &mut Option<Signal>) {
    match signal {
        Some(handler) => {
            if handler.recv().await.is_none() {
                // The runtime's signal driver is gone: nothing more comes.
                *signal = None;
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// SIGUSR1: the daemon's state as one INFO event, `state_dump` (bead
/// mimid-1wgh.196). The record counts are `STATS a`'s
/// ([`Store::record_counts`]), absent while the daemon is still starting
/// (`serving` false), and each latency instrument is its 1, 5 and
/// 15-minute count and p50, p95 and p99, as `STATS a` prints them. No
/// secret and nothing a user wrote: counts and durations only.
fn log_state(started: Instant, store: Option<&Store>) {
    use mimid_agent_core::latency;

    let counts = store.map(Store::record_counts);
    tracing::info!(
        name: "state_dump",
        signal = "SIGUSR1",
        uptime_secs = started.elapsed().as_secs(),
        serving = counts.is_some(),
        rooms_active = counts.map(|c| c.rooms_active),
        rooms_leaving = counts.map(|c| c.rooms_leaving),
        rooms_left = counts.map(|c| c.rooms_left),
        messages = counts.map(|c| c.messages),
        people = counts.map(|c| c.people),
        invites_pending = counts.map(|c| c.invites_pending),
        change_feed_at = counts.map(|c| c.change_feed_at),
        mimid.agent.mls.encrypt = %latency::MLS_ENCRYPT.report(),
        mimid.agent.mls.handle = %latency::MLS_HANDLE.report(),
        mimid.agent.mls.create_group = %latency::MLS_CREATE_GROUP.report(),
        mimid.agent.mls.commit = %latency::MLS_COMMIT.report(),
        mimid.agent.mls.external_join = %latency::MLS_EXTERNAL_JOIN.report(),
        mimid.agent.mls.welcome = %latency::MLS_WELCOME.report(),
        mimid.agent.round_trip.submit = %latency::ROUND_TRIP_SUBMIT.report(),
        mimid.agent.round_trip.update = %latency::ROUND_TRIP_UPDATE.report(),
        mimid.agent.round_trip.fetch = %latency::ROUND_TRIP_FETCH.report(),
        mimid.agent.round_trip.finish_outbox = %latency::ROUND_TRIP_FINISH_OUTBOX.report(),
        mimid.agent.round_trip.send = %latency::ROUND_TRIP_SEND.report(),
        mimid.agent.round_trip.receive = %latency::ROUND_TRIP_RECEIVE.report(),
        "state dump"
    );
}

/// SIGUSR2: the log's filter to `debug`, or back to `RUST_LOG`'s, with
/// one INFO event, `log_level_changed`, saying which is now in effect.
/// The OpenTelemetry export keeps its own filters.
fn toggle_log_level(level: &LogLevel) {
    let toggled = level.toggle(|change| {
        tracing::info!(
            name: "log_level_changed",
            signal = "SIGUSR2",
            level = if change.debug { "debug" } else { "configured" },
            filter = change.directives,
            "log level changed"
        );
    });
    if let Err(error) = toggled {
        tracing::error!(
            name: "log_level_change_failed",
            error = &error as &dyn std::error::Error,
            "the log level was not changed"
        );
    }
}

/// `MemAvailable` from `/proc/meminfo`, for the did:webvh log cache,
/// which calls this as it is about to grow, at most once a second (bead
/// mimid-hehk.328). A blocking read, but of procfs, which answers from
/// memory without waiting on a device.
fn read_mem_available() -> Option<u64> {
    let available = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .as_deref()
        .and_then(mimi_mls::didwebvh::mem_available);
    tracing::debug!(
        available,
        "available memory read for the did:webvh log cache"
    );
    available
}
