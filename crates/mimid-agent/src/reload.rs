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
//!
//! That promise is the ANSWER's, and [`Reloaded`] carries it on every
//! reload. The log line is not the answer and does not repeat: it is
//! written only when the outcome differs from the one written last, so
//! a file nobody has edited logs once however many times `REHASH`
//! asks. Without that the line had no bound at all, and a registered
//! client could drive it as fast as it could send `REHASH`, because
//! `needs_restart` is non-empty on every reload by the design above and
//! a local `[tls]` source puts the certificate in `applied` every time
//! too (bead mimid-hehk.215.1).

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
    /// The last outcome the log line carried, so an unchanged file is
    /// logged once and not once per `REHASH` (bead mimid-hehk.215.1).
    /// A `std::sync::Mutex` only because `reload` takes `&self`: it is
    /// read and written inside `running`'s critical section, which
    /// already serialises two reloads, and it is replaced whole, so a
    /// panic cannot leave it half changed.
    last_logged: std::sync::Mutex<Option<(Vec<String>, Vec<String>)>>,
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
            last_logged: std::sync::Mutex::new(None),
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

impl Reload for Reloader {
    fn config_file(&self) -> String {
        self.path.display().to_string()
    }

    fn reload<'a>(
        &'a self,
        asked_by: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Reloaded> + Send + 'a>> {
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
            let needs_restart = names(&changes.needs_restart);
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
                // Names only, never values: a value here would put
                // `invites` in the log on the way to putting a password
                // there. Logged after the certificate, so `applied`
                // is the whole of what the reload did and not what it
                // had done so far. Nothing at all when the file matches
                // the settings in use: that is no state transition, and
                // a REHASH still answers its user that the file has not
                // changed (decision mimid-1wgh.404). Nothing either when
                // this reload did what the last one did, which is what
                // bounds the line (bead mimid-hehk.215.1); the answer
                // below still carries it every time.
                tracing::info!(
                    name: "agent_config_reloaded",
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

    /// A configuration file naming `state` under `dir`, with `extra`
    /// appended. `state_dir` is not opened by a read, so the path need
    /// not exist for the file to load.
    fn file(dir: &std::path::Path, extra: &str) -> PathBuf {
        let path = dir.join("agent.toml");
        std::fs::write(
            &path,
            format!(
                "server_url = \"http://127.0.0.1:8080\"\n\
                 user_uri = \"mimi://a.example/u/alice\"\n\
                 token_file = \"{d}/token\"\n\
                 state_dir = \"{d}/state\"\n{extra}",
                d = dir.display()
            ),
        )
        .expect("the fixture is written");
        path
    }

    /// A directory of this test's own, named for the test.
    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mimid-reload-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("the fixture directory is made");
        dir
    }

    /// A `Reloader` over `path`, with no store and no TLS.
    fn reloader(path: &std::path::Path) -> Reloader {
        let config = Config::load(path).expect("the fixture loads");
        Reloader::new(
            path.to_path_buf(),
            &config,
            Arc::new(std::sync::RwLock::new(Vec::new())),
            None,
        )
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
        let bytes = capture
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        String::from_utf8(bytes).expect("UTF-8")
    }

    /// A reload writes one line naming what asked, what is in use and
    /// what waits for a restart, whichever path asked for it: a signal
    /// has nobody to answer, and a `REHASH`'s user is answered in
    /// NOTICEs as well (beads mimid-1wgh.140.10, mimid-hehk.215;
    /// decision mimid-1wgh.404).
    #[tokio::test]
    async fn a_reload_is_logged_once_under_the_name_of_what_asked() {
        let dir = dir("asked-by");
        let path = file(&dir, "listen = \"127.0.0.1:8484\"\n");
        let reloader = reloader(&path);
        // `invites` is the one setting a running daemon takes;
        // `listen` is taken at start, so it is named as needing one.
        file(&dir, "listen = \"127.0.0.1:8485\"\ninvites = \"any\"\n");
        let said = logged(&reloader, "SIGHUP").await;
        // The `fmt` layer renders the message and the fields; the
        // event's own name is metadata it does not print.
        assert!(said.contains("the configuration was read again"), "{said}");
        assert!(said.contains("asked_by=\"SIGHUP\""), "{said}");
        assert!(said.contains("applied=\"invites\""), "{said}");
        assert!(said.contains("needs_restart=\"listen\""), "{said}");
        assert!(
            !said.contains("WARN"),
            "a reload that read the file: {said}"
        );
        assert_eq!(said.lines().count(), 1, "one line, not two: {said}");
    }

    /// A file that has not changed is no state transition and writes
    /// nothing; a `REHASH` still answers its user that it has not
    /// changed (decision mimid-1wgh.404).
    #[tokio::test]
    async fn a_reload_that_changes_nothing_writes_nothing() {
        let dir = dir("unchanged");
        let path = file(&dir, "listen = \"127.0.0.1:8484\"\n");
        let reloader = reloader(&path);
        assert_eq!(logged(&reloader, "SIGHUP").await, "");
    }

    /// Oracle: bead mimid-hehk.215.1. A registered client can send
    /// `REHASH` as fast as it can write, and `needs_restart` is
    /// non-empty on every reload of an edited file by design, so the
    /// line is written only when the outcome differs from the one
    /// written last. The answer is not deduplicated and names what
    /// waits for a restart every time, which is the promise this
    /// module's documentation makes.
    #[tokio::test]
    async fn an_unchanging_file_is_logged_once_however_many_reloads_ask() {
        let dir = dir("driven-in-a-loop");
        let path = file(&dir, "listen = \"127.0.0.1:8484\"\n");
        let reloader = reloader(&path);
        file(&dir, "listen = \"127.0.0.1:8485\"\n");

        let first = logged(&reloader, "REHASH").await;
        assert!(first.contains("needs_restart=\"listen\""), "{first}");
        for n in 0..50 {
            assert_eq!(logged(&reloader, "REHASH").await, "", "reload {n}");
            // The answer still says it, every time.
            assert_eq!(
                reloader.reload("REHASH").await.needs_restart,
                ["listen"],
                "reload {n}"
            );
        }

        // A different outcome is news again, and so is the first
        // outcome after a reload that did nothing.
        file(&dir, "listen = \"127.0.0.1:8484\"\ninvites = \"any\"\n");
        let changed = logged(&reloader, "REHASH").await;
        assert!(changed.contains("applied=\"invites\""), "{changed}");
        assert_eq!(logged(&reloader, "REHASH").await, "", "the same again");
        file(&dir, "listen = \"127.0.0.1:8485\"\ninvites = \"any\"\n");
        let again = logged(&reloader, "REHASH").await;
        assert!(again.contains("needs_restart=\"listen\""), "{again}");
    }

    /// A refusal carries the one line the error's `Display` holds and
    /// nothing around it: the source chain of a parse failure quotes the
    /// line the parser stumbled on, which can be
    /// `[tls.acme.acme_dns] password` (AGENTS.md "secrets never reach
    /// logs"). It is rate limited, because a registered client decides
    /// how many `REHASH`es there are (bead mimid-sami).
    #[tokio::test]
    async fn a_refused_reload_logs_the_reason_and_no_more() {
        Refusal::AgentConfigReloadRefused.reset_for_test();
        let dir = dir("refused");
        let path = file(&dir, "listen = \"127.0.0.1:8484\"\n");
        let reloader = reloader(&path);
        std::fs::write(&path, "password = \"swordfish-marker\"\nthis is not toml\n")
            .expect("the broken fixture is written");
        let said = logged(&reloader, "SIGHUP").await;
        assert!(said.contains("WARN"), "{said}");
        assert!(said.contains("was not read again"), "{said}");
        assert!(said.contains("asked_by=\"SIGHUP\""), "{said}");
        assert!(said.contains("suppressed=0"), "{said}");
        assert!(!said.contains("swordfish-marker"), "{said}");
        assert!(
            !said.contains("the configuration was read again"),
            "not both lines: {said}"
        );
        assert_eq!(said.lines().count(), 1, "one line, not two: {said}");
    }
}
