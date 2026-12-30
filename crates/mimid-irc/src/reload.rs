//! `REHASH` (and SIGHUP) for the program (decision mimid-1wgh.270): it
//! reads the program's own configuration file again, never the agent's.
//!
//! Every setting in the file was taken at start -- into a listening
//! socket, the state lock, the connection to the agent -- so a change to
//! any of them is named as needing a restart, on every reload until the
//! program is started again. What a reload does put in use is the TLS
//! certificate: the files `[tls]` names are read again, as the agent
//! reads its own on `REHASH`.

use std::path::PathBuf;
use std::sync::Arc;

use mimid_agent_irc::{Reload, Reloaded};
use mimid_telemetry::refusals::Refusal;

use crate::config::Config;
use crate::tls::Certificate;

/// The program's configuration file, read again on demand.
#[derive(Debug)]
pub(crate) struct Reloader {
    /// The path as it was given, as the agent keeps its own.
    path: PathBuf,
    /// The settings in use; a reload never changes them.
    running: Config,
    /// The TLS listener's certificate, with `[tls]`.
    certificate: Option<Arc<Certificate>>,
    /// Serialises two reloads, so their answers do not interleave.
    turn: tokio::sync::Mutex<()>,
}

impl Reloader {
    pub(crate) fn new(
        path: PathBuf,
        running: Config,
        certificate: Option<Arc<Certificate>>,
    ) -> Self {
        Self {
            path,
            running,
            certificate,
            turn: tokio::sync::Mutex::new(()),
        }
    }
}

impl Reload for Reloader {
    fn config_file(&self) -> String {
        self.path.display().to_string()
    }

    fn reload<'a>(
        &'a self,
        asked_by: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Reloaded> + Send + 'a>> {
        Box::pin(async move {
            let _turn = self.turn.lock().await;
            let new = match Config::load(&self.path) {
                Ok(new) => new,
                Err(error) => {
                    // A registered client decides how many of these
                    // there are, so the line is rate limited (bead
                    // mimid-sami), as the agent's own is.
                    if let Some(suppressed) = Refusal::IrcConfigReloadRefused.count() {
                        tracing::warn!(
                            name: "irc_config_reload_refused",
                            asked_by,
                            reason = %error,
                            suppressed,
                            "the configuration file was not read again; \
                             the settings in use are unchanged"
                        );
                    }
                    return Reloaded::failed(error.to_string());
                }
            };
            let needs_restart: Vec<String> = new
                .changes_against(&self.running)
                .into_iter()
                .map(str::to_owned)
                .collect();
            let mut applied = Vec::new();
            if let Some(certificate) = &self.certificate {
                match certificate.reload() {
                    Ok(()) => applied.push("[tls] certificate".to_owned()),
                    Err(error) => tracing::warn!(
                        name: "irc_certificate_reload_refused",
                        error = &error as &dyn std::error::Error,
                        "the TLS certificate could not be read again; the old one stays in use"
                    ),
                }
            }
            if !applied.is_empty() || !needs_restart.is_empty() {
                // Names only, never values. Nothing at all when the
                // file matches the settings in use: that is no state
                // transition, and a REHASH still answers its user that
                // the file has not changed. The agent's own line is the
                // same shape (decision mimid-1wgh.404); what still
                // bounds its volume is bead mimid-hehk.215.1.
                tracing::info!(
                    name: "irc_config_reloaded",
                    asked_by,
                    applied = applied.join(","),
                    needs_restart = needs_restart.join(","),
                    "the configuration was read again"
                );
            }
            Reloaded::new(applied, needs_restart)
        })
    }
}
