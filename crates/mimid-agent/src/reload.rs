//! Reading the configuration file again while the daemon runs
//! (docs/design/agent-frontends.md §7.38; bead mimid-1wgh.140.4): what
//! IRC's `REHASH` asks for ([`mimid_agent_irc::Reload`]).
//!
//! [`Reloader`] holds the path [`Config::load`] read, the settings in
//! use, and the store whose invite policy is the one setting a running
//! daemon can take. It reads the file, says which settings differ from
//! the settings in use ([`Config::changes_against`]), applies that one,
//! and names the rest, so nothing is put in use without being named and
//! nothing is named that was not done.
//!
//! The settings in use are behind a `tokio::sync::Mutex`, which also
//! serialises two connections that send `REHASH` at once and cannot be
//! poisoned by a panic while it is held. Only the settings that were
//! applied are written back into it: the rest still differ from the file
//! until the daemon is started again, so every `REHASH` until then says
//! so again rather than falling silent about a file the daemon is not
//! running.

use std::path::PathBuf;
use std::sync::Arc;

use mimid_agent_irc::{Reload, Reloaded};
use mimid_telemetry::refusals::Refusal;

use crate::Config;

/// The daemon's configuration file, read again on demand.
pub(crate) struct Reloader {
    /// The path [`Config::load`] was given, kept exactly as it was: a
    /// relative one is read against the working directory at reload
    /// time, as it was at start, and canonicalizing it would resolve
    /// symlinks and show the operator a path they did not write.
    path: PathBuf,
    /// The settings in use, which only an applied setting changes.
    running: tokio::sync::Mutex<Config>,
    /// Every user's store the daemon runs, as it starts and stops them.
    stores: crate::http::Stores,
    /// The TLS certificate source, with `[tls]`: a reload reads the
    /// certificate again where the source stays on this machine (bead
    /// mimid-1wgh.140.9).
    tls: Option<Arc<crate::tls::Tls>>,
}

impl std::fmt::Debug for Reloader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The path alone: a whole `Config` in a `Debug` would carry
        // `[tls.acme.acme_dns] password` past the redaction its own type
        // does (AGENTS.md's "secrets never reach logs").
        f.debug_struct("Reloader")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Reloader {
    /// Reading `path` again, with `config` as the settings in use and
    /// `stores`, every user's, as the stores they are applied to.
    pub(crate) fn new(
        path: PathBuf,
        config: &Config,
        stores: crate::http::Stores,
        tls: Option<Arc<crate::tls::Tls>>,
    ) -> Self {
        Self {
            path,
            running: tokio::sync::Mutex::new(config.clone()),
            stores,
            tls,
        }
    }

    /// The invite setting in use, for a store being built. This is only its
    /// starting value: `Reloader::attach_store` applies the setting in use
    /// again, under the same lock a reload holds, before the store is
    /// visible to a reload.
    pub(crate) async fn invites(&self) -> crate::config::Invites {
        self.running.lock().await.invites
    }

    /// Adds a user's `store` to the set a reload updates, with the invite
    /// policy in use when it becomes visible.
    ///
    /// The invariant is that no store is published with a policy a
    /// completed reload has already replaced. `running` is held from the
    /// read of the policy through the insertion into `stores`, and a
    /// reload holds it from its read of the stores through the update of
    /// every one of them and of the setting in use. A start therefore
    /// either inserts before a reload, which then updates the new store,
    /// or after it, and reads the value it left. A store being built may
    /// have read an older value; this is where it is corrected, before
    /// anything can use it.
    ///
    /// `running` is always taken before `stores`, here and in a reload. In
    /// this method the store's policy lock is taken and released before
    /// `stores`, and the `Roster` lock is never taken at all: a slow user
    /// open or network wait does not hold a lock a reload needs.
    pub(crate) async fn attach_store(&self, store: Arc<mimid_agent_store::Store>) {
        let running = self.running.lock().await;
        store.set_invite_policy(running.invites.into());
        self.stores
            .write()
            // The vector is the whole state: a panic in `push` leaves it
            // either unchanged or with the store, never half changed.
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(store);
    }
}

/// Logs what one [`Reload::reload`] did, for a caller with nobody to
/// answer (bead mimid-1wgh.140.10).
///
/// IRC's REHASH answers the user who asked, a NOTICE per setting and
/// then 382, or a NOTICE saying what was refused. A signal has no such
/// user, so the same [`Reloaded`] goes to the log instead.
///
/// `failed` is logged as the one-line reason [`Reloaded`] carries and
/// never as an error with its source chain: the chain of
/// `ConfigError::Parse` quotes the line the `toml` parser stumbled on,
/// which can be `[tls.acme.acme_dns] password` (§7.38; AGENTS.md
/// "secrets never reach logs"). `Reloader::reload` has already reduced
/// it to that line for the same reason.
pub fn log_reloaded(asked_by: &str, reloaded: &Reloaded) {
    if let Some(why) = &reloaded.failed {
        tracing::warn!(
            name: "config_reload_refused",
            asked_by,
            reason = why,
            "the configuration was not read again; the settings in use are unchanged"
        );
        return;
    }
    tracing::info!(
        name: "config_reloaded",
        asked_by,
        applied = reloaded.applied.join(","),
        needs_restart = reloaded.needs_restart.join(","),
        "the configuration was read again"
    );
}

impl Reload for Reloader {
    fn config_file(&self) -> String {
        self.path.display().to_string()
    }

    fn reload(&self) -> std::pin::Pin<Box<dyn Future<Output = Reloaded> + Send + '_>> {
        Box::pin(async move {
            let new = match Config::load(&self.path) {
                Ok(new) => new,
                Err(error) => {
                    // A registered client decides how many of these
                    // there are, so the line is rate limited (bead
                    // mimid-sami). `reason` is the error's own Display
                    // and never the error as a `dyn Error`: the source
                    // chain of `ConfigError::Parse` quotes the line the
                    // `toml` parser stumbled on, which can be
                    // `[tls.acme.acme_dns] password`.
                    if let Some(suppressed) = Refusal::AgentConfigReloadRefused.count() {
                        tracing::warn!(
                            name: "agent_config_reload_refused",
                            reason = %error,
                            suppressed,
                            "the configuration file was not read again; \
                             the settings in use are unchanged"
                        );
                    }
                    return Reloaded::failed(error.to_string());
                }
            };
            let mut running = self.running.lock().await;
            let changes = new.changes_against(&running);
            // `Config::changes_against` names `invites` on its applied
            // side, and this is where it is applied: the two move
            // together, and its rustdoc says what makes a setting
            // reloadable at all. A sync pass already under way keeps the
            // policy it read when it began.
            if new.invites != running.invites {
                for store in self
                    .stores
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .iter()
                {
                    store.set_invite_policy(new.invites.into());
                }
                running.invites = new.invites;
            }
            if !changes.applied.is_empty() {
                // Names only. A value here would put `invites` in the
                // log on the way to putting a password there.
                tracing::info!(
                    name: "agent_config_reloaded",
                    applied = %changes.applied.join(" "),
                    "settings read again from the configuration file are in use"
                );
            }
            let names =
                |keys: &[&str]| -> Vec<String> { keys.iter().map(|k| (*k).to_owned()).collect() };
            let mut applied = names(&changes.applied);
            // Modern's "REHASH message": a rehash "may include other
            // data, such as modules or TLS certificates", and the
            // certificate is the reload an operator wants after their
            // certbot has written a new pair (bead mimid-1wgh.140.9).
            // Only the sources that stay on this machine are asked,
            // which `Tls::reload_certificate_if_local` decides and says
            // why. A certificate that could not be read is logged there
            // and left out of `applied`: the settings were read, so the
            // reload did not fail, and the certificate in use is the one
            // that was in use before.
            if let Some(tls) = &self.tls
                && let Some(reloaded) = tls.reload_certificate_if_local().await
            {
                match reloaded {
                    Ok(()) => applied.push("[tls] certificate".to_owned()),
                    Err(error) => tracing::warn!(
                        name: "agent_certificate_reload_refused",
                        error = &error as &dyn std::error::Error,
                        "the TLS certificate could not be read again; the old one stays in use"
                    ),
                }
            }
            Reloaded::new(applied, names(&changes.needs_restart))
        })
    }
}

#[cfg(test)]
mod log_tests {
    use std::io::Write;
    use std::sync::{Mutex, PoisonError};

    use super::*;

    /// A `tracing` writer into a shared buffer.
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

    fn logged(reloaded: &Reloaded) -> String {
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || log_reloaded("SIGHUP", reloaded));
        let bytes = capture
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        String::from_utf8(bytes).expect("UTF-8")
    }

    /// A signal has nobody to answer, so what REHASH would have said in
    /// NOTICEs goes to the log instead (bead mimid-1wgh.140.10).
    #[test]
    fn a_reload_asked_for_by_signal_is_logged() {
        let said = logged(&Reloaded::new(
            vec!["[jmap] listen".to_owned()],
            vec!["[irc] listen".to_owned()],
        ));
        // The `fmt` layer renders the message and the fields; the
        // event's own name is metadata it does not print.
        assert!(said.contains("the configuration was read again"), "{said}");
        assert!(said.contains("asked_by=\"SIGHUP\""), "{said}");
        assert!(said.contains("[jmap] listen"), "{said}");
        assert!(said.contains("[irc] listen"), "{said}");
        assert!(
            !said.contains("WARN"),
            "a reload that read the file: {said}"
        );
    }

    /// A refusal carries the one line `Reloaded` holds and nothing
    /// around it: the source chain of a parse failure quotes the line the
    /// parser stumbled on, which can be `[tls.acme.acme_dns] password`
    /// (AGENTS.md "secrets never reach logs").
    #[test]
    fn a_refused_reload_logs_the_reason_and_no_more() {
        let said = logged(&Reloaded::failed("the file could not be parsed"));
        // The `fmt` layer renders the message and the fields; the
        // event's own name is metadata it does not print.
        assert!(said.contains("WARN"), "{said}");
        assert!(said.contains("was not read again"), "{said}");
        assert!(
            said.contains("reason=\"the file could not be parsed\""),
            "{said}"
        );
        assert!(!said.contains("password"), "{said}");
        assert!(
            !said.contains("the configuration was read again"),
            "not both lines: {said}"
        );
    }
}
