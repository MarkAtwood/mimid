//! `REHASH` (and SIGHUP) for the program (decision mimid-1wgh.270): it
//! reads the program's own configuration file again, never the agent's.
//!
//! Every setting in the file was taken at start -- into a listening
//! socket, the state lock, the connection to the agent -- so a change to
//! any of them is named as needing a restart, on every reload until the
//! program is started again. What a reload does put in use is the TLS
//! certificate: the files `[tls]` names are read again, as the agent
//! reads its own on `REHASH`.
//!
//! The answer names what needs a restart on every reload. The log line
//! does not: it is written only when the outcome differs from the one
//! written last, so a file nobody has edited logs once however many
//! times `REHASH` asks. Without that the line had no bound, and a
//! registered client could drive it as fast as it could send `REHASH`,
//! since the needs-restart list above is non-empty on every reload and
//! `[tls]` puts the certificate in `applied` every time too (bead
//! mimid-hehk.215.1). The agent's line is bounded the same way.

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
    /// The last outcome the log line carried, so an unchanged file is
    /// logged once and not once per `REHASH` (bead mimid-hehk.215.1).
    /// A `std::sync::Mutex` only because `reload` takes `&self`: it is
    /// read and written inside `turn`'s critical section, and replaced
    /// whole, so a panic cannot leave it half changed.
    last_logged: std::sync::Mutex<Option<(Vec<String>, Vec<String>)>>,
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
            last_logged: std::sync::Mutex::new(None),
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
            // The empty outcome is recorded too, so a change, a quiet
            // reload, then the same change again is logged twice: the
            // second is news after the silence.
            let news = {
                let outcome = (applied.clone(), needs_restart.clone());
                let mut last = self
                    .last_logged
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let news = last.as_ref() != Some(&outcome);
                *last = Some(outcome);
                news
            };
            if news && (!applied.is_empty() || !needs_restart.is_empty()) {
                // Names only, never values. Nothing at all when the
                // file matches the settings in use: that is no state
                // transition, and a REHASH still answers its user that
                // the file has not changed. Nothing either when this
                // reload did what the last one did, which is what
                // bounds the line (bead mimid-hehk.215.1); the answer
                // below still carries it every time. The agent's own
                // line is the same shape (decision mimid-1wgh.404).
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

#[cfg(test)]
mod log_tests {
    use std::io::Write;
    use std::sync::{Mutex, PoisonError};

    use super::*;

    /// A `tracing` writer into a shared buffer, as the agent's own
    /// reload tests use.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A configuration file naming `socket`, written to `dir`.
    fn file(dir: &std::path::Path, socket: &str) -> PathBuf {
        let credential = dir.join("credential");
        std::fs::write(&credential, "secret\n").unwrap();
        let path = dir.join("mimid-irc.toml");
        std::fs::write(
            &path,
            format!(
                "state_dir = \"{}\"\nsocket = \"{socket}\"\ncredential_file = \"{}\"\n\
                 [irc]\nlisten = \"127.0.0.1:0\"\n",
                dir.join("state").display(),
                credential.display(),
            ),
        )
        .unwrap();
        path
    }

    /// What one `reload` wrote to the log.
    async fn logged(reloader: &Reloader, asked_by: &str) -> String {
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        reloader.reload(asked_by).await;
        drop(guard);
        String::from_utf8(
            capture
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
        .expect("UTF-8")
    }

    /// Oracle: bead mimid-hehk.215.1, as for the agent's own line. Every
    /// setting here is taken at start, so an edited file names one as
    /// needing a restart on every reload; the line is written only when
    /// the outcome differs from the one written last, while the answer
    /// names it every time.
    #[tokio::test]
    async fn an_unchanging_file_is_logged_once_however_many_reloads_ask() {
        let dir = tempfile::tempdir().unwrap();
        let path = file(dir.path(), "/tmp/a.sock");
        let running = Config::load(&path).expect("the fixture loads");
        let reloader = Reloader::new(path.clone(), running, None);
        file(dir.path(), "/tmp/b.sock");

        let first = logged(&reloader, "REHASH").await;
        assert!(first.contains("needs_restart=\"socket\""), "{first}");
        for n in 0..50 {
            assert_eq!(logged(&reloader, "REHASH").await, "", "reload {n}");
            assert_eq!(
                reloader.reload("REHASH").await.needs_restart,
                ["socket"],
                "the answer still says it, reload {n}"
            );
        }

        // A different outcome is news again.
        file(dir.path(), "/tmp/a.sock");
        assert_eq!(logged(&reloader, "REHASH").await, "", "back to the start");
        file(dir.path(), "/tmp/c.sock");
        let again = logged(&reloader, "REHASH").await;
        assert!(again.contains("needs_restart=\"socket\""), "{again}");
    }
}
