//! [`Daemon`]: the agent, its plaintext store, its front ends over the
//! store (JMAP Chat on the HTTP endpoint unless `[jmap] enabled = false`,
//! IRC with `[irc]`, and the front-end socket with `[frontend]`),
//! the sync loop, and the expiry loop that deletes
//! messages at their time (docs/design/agent-frontends.md §7.20 to §7.23).
//! The loops are mimid-agent-store's [`Runner`], which embedders run too;
//! the daemon adds its did:webvh log watch before each sync.
//!
//! A daemon runs one user or several (docs/design/multi-user-agent.md §5;
//! bead mimid-vc8m.6): the one its configuration names, or, with no user
//! in it ([`Config::serves_table`]), every enabled user of the database's
//! `users` table. Each user has its own agent, store, live-stream
//! connection and loops, under the one state-directory lock; the listeners
//! are shared, and a login binds each connection to its user's one store.
//!
//! The users change while it runs (docs/design/multi-user-agent.md §6,
//! "A running daemon"; bead mimid-vc8m.7.2): the operator's `users`
//! commands reach a running daemon at `/mimid/users/...` on its loopback
//! listener (mimid-agent's `users` module), and [`Roster`] starts a user
//! added or enabled, or stops one disabled, as one start does.
//!
//! At the start, every user's first sync and KeyPackage top-up takes a
//! permit from one [`StartupGate`], so the whole table does not reach
//! the one writer at once (docs/design/multi-user-agent.md §5.2; bead
//! mimid-vc8m.15). The bound is computed from the host's logical CPUs.
//! Each runner returns its permit when its first round ends, however
//! that round ended.
//!
//! # Limitations
//!
//! - A user whose row is changed by another process while the daemon
//!   runs (anything but the `users` commands, which ask the daemon) is
//!   started or stopped at the next start.
//! - A provider that names another user for one user's live-stream token
//!   while the daemon serves stops that user only, as `users disable`
//!   does, leaving its row enabled (bead mimid-hehk.278); nothing tries
//!   the user again until the operator's `users enable`. With a
//!   configured user, the daemon's only one, it stops the daemon.
//! - The users' writes to the one database file wait for one another at
//!   the write gate (`mimid_agent_core::write_gate`), in the order they
//!   came.
//! - Every HTTP listener, `[jmap] listen`, `[jmap] listen_tls`, the CA
//!   bootstrap and the front-end WebSocket's own listener, serves
//!   through [`crate::serve`], whose fixed deadlines bound a request
//!   head, a body and an idle connection. The first three also count
//!   their connections against the shared limiter's unauthenticated
//!   caps until a login, or an attachment link's checked MAC, releases
//!   one ([`crate::serve::serve_limited`], bead mimid-hehk.74). A WebSocket, once upgraded,
//!   is no longer an HTTP connection and is not closed by those
//!   deadlines; its own protocol decides when it ends.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_core::write_gate::WriteGate;
use mimid_agent_core::{Agent, AgentConfig, AgentError, Tenant};
use mimid_agent_irc::{IrcFrontEnd, IrcOptions, IrcRoster};
use mimid_agent_jmap::{AgentChat, BlobLock, BlobStore, Options};
use mimid_agent_store::Store;
use mimid_agent_store::credentials::{AppPassword, Credentials, Logins};
use mimid_agent_store::push::PushSubscriptions;
use mimid_agent_store::runner::{
    AfterSync, BeforeSync, Runner, RunnerHooks, RunnerOptions, StartupGate, top_up_key_packages,
};
use mimid_agent_store::{SyncError, SyncReport};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};

use crate::config::{Config, ConfigError};
use crate::didwebvh::LogWatch;
#[cfg(test)]
use crate::http::Endpoint;
use crate::http::{self, CHANGE_BUFFER, Listener, stopped};
use crate::token::{LocalToken, TokenError};
use mimid_agent_store::links::AttachmentLinks;

/// The barrier a test uses to stop a user's start between reading the
/// invite policy and publishing its store, so a reload can run in that
/// window (bead mimid-hehk.137).
#[cfg(test)]
mod test_hooks {
    use std::sync::Arc;

    use tokio::sync::Barrier;

    pub(super) struct BeforeStore {
        pub(super) reached: Barrier,
        pub(super) release: Barrier,
    }

    impl BeforeStore {
        pub(super) fn new() -> Arc<Self> {
            Arc::new(Self {
                reached: Barrier::new(2),
                release: Barrier::new(2),
            })
        }
    }
}

/// A started daemon: the agent is open, its KeyPackages published and the
/// listeners bound. [`Daemon::serve`] runs it.
pub struct Daemon {
    /// The HTTP endpoint, unless `listen` is left out.
    http: Option<Http>,
    /// The HTTPS endpoint, with `[jmap] listen_tls`: the same routes over
    /// TLS on any address, with its own Session (bead mimid-e13m.6).
    https: Option<Https>,
    /// The IRC front end, with `[irc]`.
    irc: Option<IrcFrontEnd>,
    /// The front-end socket, with `[frontend] enabled`.
    frontend_socket: Option<crate::frontend_socket::FrontendSocket>,
    /// The front-end protocol's TCP and TLS listeners, with
    /// `[frontend] listen` or `listen_tls`.
    frontend_net: Option<crate::frontend_socket::FrontendNet>,
    /// The front-end WebSocket's own TLS listener, with `[frontend]
    /// websocket`.
    frontend_websocket: Option<crate::frontend_socket::FrontendWebSocket>,
    /// The TLS certificate source, with `[tls]`.
    tls: Option<Arc<crate::tls::Tls>>,
    /// The plain-HTTP listener that serves the CA setup page and nothing
    /// else, with `[tls.local-ca] bootstrap` (decision mimid-1wgh.127).
    ca_bootstrap: Option<(TcpListener, SocketAddr, Arc<http::CaPage>)>,
    /// The configuration reload, when the configuration came from a
    /// file: IRC's REHASH and the SIGHUP of bead mimid-1wgh.140.10 are
    /// the two ways to ask for it, and a daemon with `[jmap]` only has
    /// no REHASH, so it is built whether or not `[irc]` is on.
    reload: Option<Arc<crate::reload::Reloader>>,
    /// Every user the daemon starts with, in the order of the `users`
    /// table (one for a configuration that names its user), until
    /// [`Daemon::serve`] hands them to the roster.
    users: Vec<User>,
    /// The URIs of the table's enabled users that could not be started,
    /// in the order of the `users` table (bead mimid-hehk.101).
    not_started: Vec<String>,
    /// The users while the daemon serves, and what starts and stops one.
    roster: Arc<Roster>,
    /// The state directory's lock, which every user's agent holds a
    /// clone of, released when [`Daemon::serve`] returns.
    state_lock: Arc<mimid_agent_core::StateLock>,
    stop: watch::Sender<bool>,
    server_url: String,
    /// The watch of `[did_webvh].log_file`, when set: one user's, so only
    /// with a configuration that names its user.
    log_watch: Option<LogWatch>,
}

/// One user the daemon runs: the user's one store, which every
/// connection of the user is served by, what is the user's beside it,
/// and the user's own tasks.
struct User {
    /// The plaintext store the front ends share for this user; its sync
    /// is the user's loop's.
    store: Arc<Store>,
    /// The user's credentials (the listing, adding and revoking).
    credentials: Arc<Credentials>,
    /// The live stream's wake-up: it wakes the user's sync loop.
    stream_wake: Arc<tokio::sync::Notify>,
    /// The user's Web Push subscriptions, with `[jmap] webpush` or
    /// `[irc] webpush`.
    pushes: Option<Arc<PushSubscriptions>>,
    /// The user's JMAP Chat front end, with JMAP on.
    chat: Option<Arc<AgentChat>>,
    /// Ticks whenever the user's JMAP states may have moved: one channel
    /// for both HTTP listeners, so the states are recomputed once.
    changes: broadcast::Sender<()>,
    /// The user's JMAP request and upload permits, one pair for both
    /// HTTP listeners and no other user's (bead mimid-hehk.283).
    permits: http::Permits,
    /// The user's own stop: raised when the daemon stops, or when the
    /// operator stops this user (bead mimid-vc8m.7.2). Every task below
    /// ends at it.
    stop: Arc<watch::Sender<bool>>,
    /// The sync loop, the expiry loop and the stream follower, once the
    /// daemon serves.
    runner: Option<Runner>,
    /// The user's other tasks: the change feed, chatPush delivery, IRC's
    /// Web Push delivery.
    tasks: Vec<(&'static str, tokio::task::JoinHandle<()>)>,
}

/// The users a daemon runs while it serves, and what it starts one with
/// (docs/design/multi-user-agent.md §5, §6; bead mimid-vc8m.7.2): every
/// place that serves a user holds a list that changes with it (each HTTP
/// [`Listener`]'s endpoints, the IRC front end's [`IrcRoster`], the
/// front-end socket's users, every user's store for attachment links
/// and the reload), and [`Roster`] is the one place that adds a user to
/// all of them, or takes one out of all of them and lets the user go.
pub(crate) struct Roster {
    /// The roster itself, for a user's sync hook that stops its user
    /// ([`StopOnWrongUser`]).
    me: std::sync::Weak<Roster>,
    config: Config,
    /// The one lock of `<state_dir>/blobs`, which every user's store
    /// holds (bead mimid-hehk.317): their sweeps, evictions, deletions,
    /// upload admissions and send-time reads serialize across users.
    blobs_lock: BlobLock,
    database: PathBuf,
    logins: Arc<Logins>,
    /// The state directory's lock, with no user configured: a user
    /// started later opens its agent under it.
    lock: Option<Arc<mimid_agent_core::StateLock>>,
    /// How attachment links are made, with an HTTP listener.
    links: Option<AttachmentLinks>,
    /// Whether a front end pushes (`[jmap] webpush` or `[irc] webpush`).
    pushing: bool,
    http: Option<Arc<Listener>>,
    https: Option<Arc<Listener>>,
    /// The IRC front end's users, with `[irc]`, and whether it pushes.
    irc: Option<(IrcRoster, bool)>,
    frontend: Option<Arc<crate::frontend_socket::Shared>>,
    stores: http::Stores,
    reload: Option<Arc<crate::reload::Reloader>>,
    /// The daemon's stop, which a user's stop follows, and which a
    /// provider naming another user for a configured user's token
    /// raises.
    stop: watch::Sender<bool>,
    /// Set when the provider names another user for a configured user's
    /// token ([`StopOnWrongUser`]).
    wrong_user: Arc<std::sync::Mutex<Option<String>>>,
    sync_interval: Duration,
    key_packages: u32,
    /// The bound on the users' initial syncs and KeyPackage top-ups
    /// (docs/design/multi-user-agent.md §5.2; bead mimid-vc8m.15),
    /// shared by every user this daemon starts.
    startup: Arc<StartupGate>,
    /// The users running, once the daemon serves. Held across a whole
    /// change, so the operator's commands apply one at a time. A change
    /// cut short leaves this list wrong, so its callers run each on a
    /// task of its own (`users::to_the_end`; bead mimid-hehk.96).
    running: tokio::sync::Mutex<Vec<User>>,
    /// A test's barrier between building a store with its initial invite
    /// policy and attaching it, so a reload can be run in that window
    /// (bead mimid-hehk.137).
    #[cfg(test)]
    before_store: tokio::sync::Mutex<Option<Arc<test_hooks::BeforeStore>>>,
}

/// The HTTP endpoint: its listener and what its routes share.
struct Http {
    listener: TcpListener,
    local_addr: SocketAddr,
    endpoint: Arc<Listener>,
}

/// The HTTPS endpoint: the bound socket, the certificate every TLS
/// listener shares, and the routes' state. Its handshakes start in
/// [`Daemon::serve`], so a bind failure is still a start failure.
struct Https {
    listener: TcpListener,
    local_addr: SocketAddr,
    config: Arc<rustls::ServerConfig>,
    endpoint: Arc<Listener>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon")
            .field("local_addr", &self.local_addr())
            .field("irc_addr", &self.irc_addr())
            .field(
                "users",
                &self
                    .users
                    .iter()
                    .map(|user| user.store.user())
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// How often the daemon reads the credential table again, so that a
/// change the `app-password` CLI made is seen and the sessions of a
/// revoked credential close (docs/design/frontend-auth.md §3.6).
/// INVENTED VALUE, NOT FROM SPEC.
pub const CREDENTIAL_RECHECK: Duration = Duration::from_secs(2);

/// The blob store's directory in the state directory: attachments in
/// plaintext.
pub const BLOBS_DIR: &str = "blobs";

/// Why [`Daemon::start`] failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// The configuration does not pass [`Config::parse`]'s checks (it was
    /// built or changed in code).
    #[error("invalid configuration")]
    Config(#[from] ConfigError),
    /// The server token file could not be read, or is empty.
    #[error("cannot read the server token from {}", path.display())]
    ServerToken {
        /// The configured `token_file`.
        path: PathBuf,
        /// The I/O error, if any (none: the file is empty).
        #[source]
        source: Option<std::io::Error>,
    },
    /// The local token could not be made or read.
    #[error("the local token")]
    LocalToken(#[from] TokenError),
    /// The credential table (`mimid.sqlite`) could not be opened.
    #[error("opening the credential table")]
    Credentials(#[from] mimid_agent_store::credentials::CredentialError),
    /// The agent could not be opened (state directory, server Session).
    #[error("opening the agent")]
    Agent(#[from] AgentError),
    /// The listen address could not be bound.
    #[error("binding {addr}")]
    Bind {
        /// The configured `listen` address.
        addr: SocketAddr,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The TLS certificate could not be had (`[tls]`).
    #[error("TLS")]
    Tls(#[from] crate::tls::TlsError),
    /// The IRC front end could not start (`[irc].listen`).
    #[error("starting the IRC front end")]
    Irc(#[from] mimid_agent_irc::IrcError),
    /// The IRC front end's Web Push could not start (`[irc] webpush`).
    #[error("starting the IRC front end's Web Push")]
    WebPush(#[from] mimid_agent_irc::WebPushError),
    /// The push tables (`mimid.sqlite`) could not be opened.
    #[error("opening the push subscriptions")]
    Push(#[from] mimid_agent_store::push::PushError),
    /// The Session does not build (a crate-jmap type changed).
    #[error("building the Session")]
    Session(#[from] serde_json::Error),
    /// The plaintext store (its tables in `<state_dir>/mimid.sqlite`) could
    /// not be read.
    #[error("opening the plaintext store")]
    Records(#[from] mimid_agent_store::FileError),
    /// The plaintext store does not make this account's JMAP objects.
    #[error("opening the plaintext store")]
    Store(#[from] mimid_agent_jmap::PersistError),
    /// The blob store (`<state_dir>/blobs`) could not be opened.
    #[error("opening the blob store")]
    Blobs(#[from] mimid_agent_jmap::BlobError),
    /// The front-end socket could not be set up (`[frontend]`).
    #[error("the front-end socket")]
    FrontendSocket(#[from] crate::frontend_socket::SocketError),
    /// With no user in the configuration, the database has no enabled
    /// user to run (docs/design/multi-user-agent.md §5).
    #[error(
        "{}: no enabled user to run; the configuration names no user_uri, so the users \
         are the rows of the database's users table, and there are none enabled",
        path.display()
    )]
    NoUsers {
        /// The database.
        path: PathBuf,
    },
}

impl Daemon {
    /// Opens the agent for `config`'s user against its server, tops its
    /// KeyPackages up to `config.key_packages`, makes or reads the local
    /// token, binds the HTTP listener (if `listen` is set), builds the
    /// store and the front ends over it: JMAP unless `[jmap] enabled =
    /// false`, and IRC on `[irc].listen` with `[irc]`, its clients' `PASS`
    /// checked against the local token. Failing to publish KeyPackages is
    /// logged, not fatal: the sync loop tries again.
    ///
    /// With the server out of reach, the agent opens from the hello it
    /// saved on its last start (bead mimid-7n7n.18; decision
    /// mimid-1wgh.211): the front ends serve the local history, a message
    /// sent is queued, and what needs the provider is refused until the
    /// sync loop reaches it. A first start has no saved hello and fails.
    ///
    /// With the users table, an enabled user who cannot be opened, or
    /// whose store cannot be built, is logged at ERROR
    /// (`agent_user_not_started`, naming the user), left out of every
    /// front end and listed by [`Daemon::not_started`]; the others are
    /// served (bead mimid-hehk.101). So is one whose token the hub says is
    /// another user's ([`AgentError::WrongUser`]; bead mimid-hehk.266). A
    /// configured user is the daemon's only one, and its failure is the
    /// start's.
    ///
    /// # Errors
    ///
    /// See [`StartError`]. With the users table: the first user's error
    /// when no user can be started.
    pub async fn start(config: &Config) -> Result<Self, StartError> {
        config.check()?;
        let token = LocalToken::load_or_create(&config.state_dir)?;
        let database = config.state_dir.join(mimid_agent_core::DATABASE_FILE);
        // docs/design/multi-user-agent.md §5: the one user the
        // configuration names, made or reused as before, or every enabled
        // user of the table, each opened under the one lock of the state
        // directory.
        // Bead mimid-hehk.101: with the table, a user who cannot be
        // started is logged and left out, and the rest are served.
        let mut failed = NotStarted::default();
        let (lock, agents) = if config.serves_table() {
            let lock = Arc::new(mimid_agent_core::StateLock::take_dir(
                &config.state_dir,
                config.world_access(),
            )?);
            let users = mimid_agent_core::users::enabled_at(&database)?;
            if users.is_empty() {
                return Err(StartError::NoUsers { path: database });
            }
            let mut agents = Vec::with_capacity(users.len());
            for user in users {
                let opened = async {
                    let agent_config = agent_config(
                        config,
                        user.user_uri().to_owned(),
                        user.live_token().to_owned(),
                    )?;
                    Ok(
                        Agent::open_for_held(agent_config, user.tenant(), Arc::clone(&lock))
                            .await?,
                    )
                }
                .await;
                match opened {
                    Ok(agent) => agents.push(agent),
                    Err(error) => failed.not_started(user.user_uri(), error),
                }
            }
            (Some(lock), agents)
        } else {
            let server_token = read_server_token(&config.token_file)?;
            (
                None,
                vec![
                    Agent::open(agent_config(config, config.user_uri.clone(), server_token)?)
                        .await?,
                ],
            )
        };
        let state_lock = match &lock {
            Some(lock) => Arc::clone(lock),
            None => agents[0].state_lock(),
        };
        let mut x509_logged = false;
        let mut opened = Vec::with_capacity(agents.len());
        for mut agent in agents {
            match prepare(config, &mut agent, &mut x509_logged).await {
                Ok(()) => opened.push(agent),
                Err(error) if config.serves_table() => {
                    failed.not_started(agent.user(), error);
                }
                Err(error) => return Err(error),
            }
        }
        // docs/design/peer-posture.md §7; decision mimid-1wgh.371.
        if !config.unfranked_from.is_empty() {
            tracing::warn!(
                name: "franking_legacy_key",
                key = "unfranked_from",
                domains = ?config.unfranked_from,
                "unfranked_from is read as [franking.peers.\"<domain>\"] mode = \"allow\" for \
                 each listed domain, for one release; set that instead"
            );
        }
        // docs/design/frontend-auth.md §3, multi-user-agent.md §4: the one
        // credential check of every front end, across users, and each
        // user's own credentials over it.
        // Both write: under a turn of the file's write gate, waited for
        // without blocking a runtime thread (mimid_agent_core::write_gate).
        let gate = WriteGate::of(&database);
        let turn = gate.turn().await;
        let logins = Arc::new(Logins::open(&database)?);
        // The operator's, no user's (docs/design/multi-user-agent.md §4).
        logins.set_operator_token(token.as_bytes())?;
        drop(turn);
        // docs/design/frontend-auth.md §5.
        let tls = match &config.tls {
            Some(setting) => Some(Arc::new(
                crate::tls::Tls::start(setting, &config.state_dir).await?,
            )),
            None => None,
        };
        let listener = match config.listen {
            Some(addr) => {
                let bind = |source| StartError::Bind { addr, source };
                let listener = TcpListener::bind(addr).await.map_err(bind)?;
                let local_addr = listener.local_addr().map_err(bind)?;
                Some((listener, local_addr))
            }
            None => None,
        };
        // Config::check refuses [jmap] listen_tls without [tls] and with
        // JMAP off, so both are present here when it is.
        let tls_listener = match config.jmap.listen_tls {
            Some(addr) => {
                crate::tls::warn_if_public("jmap", addr);
                let bind = |source| StartError::Bind { addr, source };
                let listener = TcpListener::bind(addr).await.map_err(bind)?;
                let local_addr = listener.local_addr().map_err(bind)?;
                Some((listener, local_addr))
            }
            None => None,
        };
        // docs/design/agent-frontends.md §7.30: links any front end can
        // hand its client. A client off this machine reaches only the TLS
        // listener, so with one the links are its https URLs; a loopback
        // link would be useless to the remote clients that TLS is there
        // for.
        let link_base = match (&tls_listener, &listener) {
            (Some((_, tls_addr)), Some(_)) => {
                Some(https_endpoint(config.tls.as_ref(), *tls_addr).0)
            }
            (None, Some((_, local_addr))) => Some(format!("http://{local_addr}")),
            _ => None,
        };
        let links = link_base.map(|base| AttachmentLinks::new(token.link_key(), base));
        let pushing = config.jmap.webpush || config.irc.as_ref().is_some_and(|irc| irc.webpush);
        let stores: http::Stores = Arc::default();
        // A link names no user: one anonymous share, the size of a
        // user's, for the links whose blob is live in more than one
        // user's store, so such a link cannot spend a user's share
        // (bead mimid-hehk.311).
        let attachment_downloads =
            Arc::new(tokio::sync::Semaphore::new(http::MAX_CONCURRENT_DOWNLOADS));
        let (stop, stop_receiver) = watch::channel(false);
        // docs/design/frontend-auth.md §6.6: with `source = "local-ca"`
        // the endpoint serves the CA setup page, built once here.
        let ca_page = match tls.as_ref().and_then(|tls| tls.local_ca()) {
            Some(ca) => Some(Arc::new(http::CaPage::new(ca, &config.tls_names())?)),
            None => None,
        };
        // What every front-end transport shares: one connection limit
        // and one set of instance names (decision mimid-1wgh.334 item 4).
        // The front-end protocol serves an agent of one user; with
        // several it answers every hello with a refusal (docs/design/
        // multi-user-agent.md §5; bead mimid-g7qi).
        let frontend = config
            .frontend
            .serves()
            .then(|| crate::frontend_socket::Shared::new(Arc::clone(&logins)));
        // `[frontend] websocket`: /mimid/frontend on its own TLS
        // listener and on the `[jmap] listen_tls` listener when that is
        // on, never the plain HTTP one (beads mimid-wmdj.1.14,
        // mimid-wmdj.1.15; decision mimid-1wgh.334 item 7 as Mark revised
        // it; decision mimid-1wgh.340 item 1).
        let frontend_ws = frontend
            .as_ref()
            .filter(|_| config.frontend.websocket.is_some());
        // One listener's routes, with no user yet: each user's are added
        // as the user is (Roster::attach).
        let listener_for = |base: String, port: u16, names: Vec<String>, tls: bool| {
            let frontend = frontend_ws.filter(|_| tls).map(|shared| {
                crate::frontend_socket::WebSocketMount::new(
                    Arc::clone(shared),
                    config.allowed_origins.clone(),
                    port,
                    names.clone(),
                    stop_receiver.clone(),
                )
            });
            Arc::new(Listener {
                logins: Arc::clone(&logins),
                users: std::sync::RwLock::default(),
                base,
                stores: Arc::clone(&stores),
                attachment_downloads: Arc::clone(&attachment_downloads),
                stop: stop_receiver.clone(),
                allowed_origins: config.allowed_origins.clone(),
                port,
                names,
                local_ca: ca_page.clone(),
                frontend,
            })
        };
        let http = listener.map(|(listener, local_addr)| Http {
            endpoint: listener_for(
                format!("http://{local_addr}"),
                local_addr.port(),
                Vec::new(),
                false,
            ),
            listener,
            local_addr,
        });
        // Config::check refuses [jmap] listen_tls without [tls], so the
        // certificate is here whenever the listener is.
        let https = match (tls_listener, &tls) {
            (Some((listener, local_addr)), Some(tls)) => {
                let (base, names) = https_endpoint(config.tls.as_ref(), local_addr);
                Some(Https {
                    endpoint: listener_for(base, local_addr.port(), names, true),
                    listener,
                    local_addr,
                    config: tls.server_config(),
                })
            }
            _ => None,
        };
        // docs/design/frontend-auth.md §6.6, decision mimid-1wgh.127: a
        // device that does not trust the CA yet cannot fetch it over
        // TLS, so this one listener serves it in the clear — and serves
        // nothing else. Off unless `[tls.local-ca] bootstrap` names an
        // address.
        let ca_bootstrap = match (
            &ca_page,
            config
                .tls
                .as_ref()
                .and_then(|tls| tls.local_ca.as_ref())
                .and_then(|local| local.bootstrap),
        ) {
            (Some(page), Some(addr)) => {
                crate::tls::warn_if_public("ca-bootstrap", addr);
                let bind = |source| StartError::Bind { addr, source };
                let listener = TcpListener::bind(addr).await.map_err(bind)?;
                let local_addr = listener.local_addr().map_err(bind)?;
                Some((listener, local_addr, Arc::clone(page)))
            }
            _ => None,
        };
        // §7.38: the reload reads the file this configuration came from. A
        // configuration built in code has none, as an embedder's and
        // every test's do, and then there is nothing to read again.
        let reload = config.loaded_from().map(|path| {
            Arc::new(crate::reload::Reloader::new(
                path.to_owned(),
                config,
                Arc::clone(&stores),
                tls.clone(),
            ))
        });
        let irc = match &config.irc {
            Some(setting) => {
                // docs/design/frontend-auth.md §4.1: the IRC client's PASS
                // is any credential; the one check at the IRC boundary
                // (AGENTS.md). docs/design/multi-user-agent.md §5: a
                // login binds the connection to its user's store.
                let mut options = IrcOptions::new(setting.listen, setting.server_name.clone());
                options.listen_tls = setting.listen_tls;
                if let Some(addr) = setting.listen_tls {
                    crate::tls::warn_if_public("irc", addr);
                }
                let irc = IrcFrontEnd::bind_users(
                    options,
                    Arc::clone(&logins),
                    tls.as_ref().map(|t| t.server_config()),
                )
                .await?;
                // §7.38: REHASH reads the file this configuration came
                // from. A configuration built in code has no file, so an
                // embedder and every test that builds one get the
                // REHASH that says there is nothing to read; which
                // settings can be taken and which cannot is the
                // `reload` module's, not the front end's.
                if let Some(reload) = &reload {
                    irc.enable_rehash(Arc::clone(reload) as Arc<dyn mimid_agent_irc::Reload>);
                }
                Some(irc)
            }
            None => None,
        };
        let roster = Arc::new_cyclic(|me| Roster {
            me: me.clone(),
            config: config.clone(),
            blobs_lock: BlobLock::for_directory(config.state_dir.join(BLOBS_DIR)),
            database: database.clone(),
            logins: Arc::clone(&logins),
            lock,
            links,
            pushing,
            http: http.as_ref().map(|http| Arc::clone(&http.endpoint)),
            https: https.as_ref().map(|https| Arc::clone(&https.endpoint)),
            // client-survey.md §10 S4: push on by default, with its own
            // switch; each user's subscriptions in the agent's database,
            // the VAPID key the process's.
            irc: irc.as_ref().and_then(|irc| {
                let push = config.irc.as_ref().is_some_and(|irc| irc.webpush);
                irc.roster().map(|roster| (roster, push))
            }),
            frontend: frontend.clone(),
            stores,
            reload: reload.clone(),
            stop: stop.clone(),
            wrong_user: Arc::default(),
            sync_interval: config.sync_interval(),
            key_packages: config.key_packages,
            startup: Arc::new(StartupGate::new(startup_sync_bound())),
            running: tokio::sync::Mutex::default(),
            #[cfg(test)]
            before_store: tokio::sync::Mutex::new(None),
        });
        let mut users = Vec::with_capacity(opened.len());
        for agent in opened {
            let user_uri = agent.user().to_owned();
            let built = async {
                let mut user = roster.build(agent).await?;
                roster.attach(&mut user).await?;
                Ok(user)
            }
            .await;
            match built {
                Ok(user) => users.push(user),
                Err(error) if config.serves_table() => failed.not_started(&user_uri, error),
                Err(error) => return Err(error),
            }
        }
        let not_started = failed.into_uris(users.is_empty())?;
        // docs/design/frontend-auth.md §7.1; bead mimid-hehk.294.
        logins
            .limiter()
            .set_pool(users.len(), config.connections_per_user);
        // Each running user's contacts get fingerprint caches of their
        // own (bead mimid-hehk.290).
        mimid_agent_core::fingerprint::cache::set_running_users(users.len());
        // `[frontend] listen` and `listen_tls` (bead
        // mimid-wmdj.1.10). Config::check refuses a non-loopback listen
        // and listen_tls without [tls].
        let frontend_net = match &frontend {
            Some(shared)
                if config.frontend.listen.is_some() || config.frontend.listen_tls.is_some() =>
            {
                Some(
                    crate::frontend_socket::FrontendNet::bind(
                        config.frontend.listen,
                        config.frontend.listen_tls,
                        tls.as_ref().map(|t| t.server_config()),
                        Arc::clone(shared),
                    )
                    .await?,
                )
            }
            _ => None,
        };
        // `[frontend] websocket`'s own listener (bead mimid-wmdj.1.15).
        // Config::check refuses it without [tls]; its Host check takes
        // the names [jmap] listen_tls's does (decision mimid-1wgh.340
        // item 2).
        let frontend_websocket = match (&frontend, config.frontend.websocket, &tls) {
            (Some(shared), Some(addr), Some(tls)) => Some(
                crate::frontend_socket::FrontendWebSocket::bind(
                    addr,
                    tls.server_config(),
                    |local| https_endpoint(config.tls.as_ref(), local).1,
                    config.allowed_origins.clone(),
                    Arc::clone(shared),
                    stop_receiver.clone(),
                )
                .await?,
            ),
            _ => None,
        };
        // docs/design/agent-frontend-protocol.md §4; beads mimid-wmdj.1.3,
        // mimid-wmdj.1.10. Last, after the agents took the state lock (so
        // the default path is this daemon's to replace) and after every
        // other listener, so a start that fails leaves no socket behind.
        let frontend_socket = match &frontend {
            Some(shared) if config.frontend.enabled => {
                Some(crate::frontend_socket::FrontendSocket::bind(
                    &config.frontend.socket_path(&config.state_dir),
                    Arc::clone(shared),
                )?)
            }
            _ => None,
        };
        Ok(Self {
            http,
            https,
            irc,
            frontend_socket,
            frontend_net,
            frontend_websocket,
            ca_bootstrap,
            tls,
            reload,
            users,
            not_started,
            roster,
            state_lock,
            stop,
            server_url: config.server_url.clone(),
            // Bead mimid-1wgh.4.81.28: Agent::open has read the file; a
            // change from now on is taken while running. Config::check
            // refuses the file without a configured user.
            log_watch: config
                .did_webvh
                .log_file
                .clone()
                .map(|log| LogWatch::new(log, config.did_webvh.witness_file.clone())),
        })
    }

    /// The address the HTTP endpoint listens on (the configured one, with
    /// the port filled in if it was 0); `None` without `listen`.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.http.as_ref().map(|http| http.local_addr)
    }

    /// What the HTTP endpoint's routes share, for a test that calls a
    /// handler directly; `None` without `listen`.
    #[cfg(test)]
    pub(crate) fn endpoint(&self) -> Option<Arc<Endpoint>> {
        self.http
            .as_ref()
            .and_then(|http| http.endpoint.first())
            .map(|(endpoint, _)| endpoint)
    }

    /// The address the HTTPS endpoint listens on; `None` without
    /// `[jmap] listen_tls`.
    pub fn https_addr(&self) -> Option<SocketAddr> {
        self.https.as_ref().map(|https| https.local_addr)
    }

    /// The address the CA bootstrap listener answers on; `None` without
    /// `[tls.local-ca] bootstrap`.
    pub fn ca_bootstrap_addr(&self) -> Option<SocketAddr> {
        self.ca_bootstrap.as_ref().map(|(_, addr, _)| *addr)
    }

    /// The address the IRC front end listens on; `None` without `[irc]`.
    pub fn irc_addr(&self) -> Option<SocketAddr> {
        self.irc.as_ref().map(IrcFrontEnd::local_addr)
    }

    /// The address of the IRC front end's TLS listener; `None` without
    /// `[irc] listen_tls`.
    pub fn irc_tls_addr(&self) -> Option<SocketAddr> {
        self.irc.as_ref().and_then(IrcFrontEnd::tls_addr)
    }

    /// The front-end socket's path; `None` without `[frontend]
    /// enabled`.
    pub fn frontend_socket_path(&self) -> Option<&std::path::Path> {
        self.frontend_socket
            .as_ref()
            .map(crate::frontend_socket::FrontendSocket::path)
    }

    /// The front-end protocol's plain TCP address; `None` without
    /// `[frontend] listen`.
    pub fn frontend_tcp_addr(&self) -> Option<SocketAddr> {
        self.frontend_net
            .as_ref()
            .and_then(crate::frontend_socket::FrontendNet::local_addr)
    }

    /// The front-end protocol's TLS address; `None` without
    /// `[frontend] listen_tls`.
    pub fn frontend_tls_addr(&self) -> Option<SocketAddr> {
        self.frontend_net
            .as_ref()
            .and_then(crate::frontend_socket::FrontendNet::tls_addr)
    }

    /// The front-end WebSocket's own listener's address; `None` without
    /// `[frontend] websocket`.
    #[must_use]
    pub fn frontend_websocket_addr(&self) -> Option<SocketAddr> {
        self.frontend_websocket
            .as_ref()
            .map(crate::frontend_socket::FrontendWebSocket::local_addr)
    }

    /// The plaintext store of the daemon's first user (its only one, with
    /// a configuration that names its user). Its sync is the daemon's sync
    /// loop's: nothing else may call [`Store::sync`] while the daemon
    /// serves.
    pub fn store(&self) -> &Arc<Store> {
        &self.users[0].store
    }

    /// Every user's store, in the order of the `users` table: each user's
    /// one store, which every connection of that user is served by.
    pub fn stores(&self) -> impl Iterator<Item = &Arc<Store>> {
        self.users.iter().map(|user| &user.store)
    }

    /// The store of the user whose URI is `user_uri`, if the daemon runs
    /// that user.
    #[must_use]
    pub fn store_of(&self, user_uri: &str) -> Option<&Arc<Store>> {
        self.stores().find(|store| store.user() == user_uri)
    }

    /// The URIs of the enabled users of the table this daemon could not
    /// start, each logged as `agent_user_not_started` with why; empty
    /// for a configuration that names its user, whose failure ends the
    /// start. `users enable <name>` starts one once it can be opened.
    #[must_use]
    pub fn not_started(&self) -> &[String] {
        &self.not_started
    }

    /// The first user's credentials (see [`Daemon::store`]), over the
    /// checks every front end makes, with the outstanding WebSocket
    /// tickets (a test moves their clock).
    pub fn credentials(&self) -> &Arc<Credentials> {
        &self.users[0].credentials
    }

    /// The credential checks of the database, across users.
    #[must_use]
    pub fn logins(&self) -> &Arc<Logins> {
        &self.roster.logins
    }

    /// The configuration reload, for a caller that asks for one on a
    /// signal (bead mimid-1wgh.140.10); `None` when the configuration
    /// came from code rather than a file and there is nothing to read
    /// again.
    ///
    /// IRC's REHASH is the other way to ask, and a daemon with `[jmap]`
    /// only has no REHASH, so this is the only reload such a daemon has.
    #[must_use]
    pub fn reloader(&self) -> Option<Arc<dyn mimid_agent_irc::Reload>> {
        self.reload
            .as_ref()
            .map(|reload| Arc::clone(reload) as Arc<dyn mimid_agent_irc::Reload>)
    }

    /// The Web Push subscriptions of the first user (see
    /// [`Daemon::store`]), which its pushing front ends share; `None` with
    /// neither `[jmap] webpush` nor `[irc] webpush`.
    ///
    /// The handle, so a caller can follow
    /// [`PushSubscriptions::changed`]: a subscription a push service
    /// says is gone is dropped through this one.
    #[must_use]
    pub fn push_subscriptions(&self) -> Option<&Arc<PushSubscriptions>> {
        self.users[0].pushes.as_ref()
    }

    /// Serves the front ends and runs the sync loop until `shutdown`
    /// resolves, then stops accepting connections, ends the open
    /// EventSource streams of the local JMAP endpoint and the IRC
    /// connections (each IRC client gets `ERROR`), lets requests in
    /// flight and a running sync finish, and returns. With JMAP on, each
    /// save the store publishes tells the local EventSource streams to
    /// look. The sync loop runs at once, whenever the server's live
    /// stream delivers something, whenever a front end writes, and every
    /// `sync_interval_ms` as a fallback.
    ///
    /// When this returns, the state directory is free: the lock is
    /// released here rather than when the last clone of it drops, so a
    /// caller can open the same directory again at once (bead
    /// mimid-036n, [`mimid_agent_core::StateLock::release`]).
    ///
    /// # Errors
    ///
    /// The HTTP listener's I/O error; with a configured user, the
    /// provider naming another user for its token, which stopped the
    /// daemon (with the users table it stops that user only).
    pub async fn serve(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let jmap = self
            .http
            .as_ref()
            .and_then(|http| http.endpoint.first())
            .is_some_and(|(endpoint, _)| endpoint.jmap.is_some());
        tracing::info!(
            name: "agent_listening",
            listen = %self.local_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            listen_tls = %self.https_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            jmap,
            irc = self.irc.is_some(),
            irc_listen = %self.irc_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            irc_listen_tls = %self.irc_tls_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            ca_bootstrap = %self.ca_bootstrap_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            frontend_socket = %self.frontend_socket_path().map_or_else(|| "none".to_owned(), |p| p.display().to_string()),
            frontend_listen = %self.frontend_tcp_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            frontend_listen_tls = %self.frontend_tls_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            frontend_websocket = %self.frontend_websocket_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            frontend_websocket_jmap = self.https.as_ref().is_some_and(|https| https.endpoint.frontend.is_some()),
            users = self.users.len(),
            startup_syncs = self.roster.startup.bound(),
            user = %self.users[0].store.user(),
            not_started = ?self.not_started,
            server_url = %self.server_url,
            "mimid-agent listening"
        );
        let stop = self.stop;
        // The one place the stop signal is raised: it ends the sync loop,
        // the HTTP server, every local EventSource stream and every IRC
        // connection.
        let signal = tokio::spawn({
            let stop = stop.clone();
            async move {
                shutdown.await;
                stop.send_replace(true);
            }
        });
        // A `[did_webvh]` file written or renamed into place wakes the
        // sync loop, before which LogWatch compares the files (bead
        // mimid-67e0.1).
        let mut log_watch = self.log_watch;
        let log_events = match (
            log_watch.as_mut().and_then(LogWatch::events),
            self.users.first(),
        ) {
            (Some(events), Some(first)) => Some(tokio::spawn(
                events.run(Arc::clone(first.store.sync_wanted()), stop.subscribe()),
            )),
            _ => None,
        };
        // Per user (docs/design/multi-user-agent.md §5): the sync and
        // expiry loops, and the live stream's wake-ups (each Deliver,
        // Position or Changed, and each reconnection delay while the
        // stream is down, wakes the user's sync loop, which alone
        // receives: Store::sync). The log watch is the one user's, only
        // with a configuration that names its user.
        let roster = self.roster;
        roster.run(self.users, log_watch).await;
        let reload = self
            .tls
            .as_ref()
            .map(|tls| tokio::spawn(Arc::clone(tls).reload_loop(stop.subscribe())));
        let recheck = tokio::spawn(recheck_credentials(
            Arc::clone(&roster.logins),
            stop.subscribe(),
        ));
        let irc = self
            .irc
            .map(|irc| tokio::spawn(irc.serve(stop.subscribe())));
        // It removes its socket once its connections have ended.
        let frontend_socket = self
            .frontend_socket
            .map(|socket| tokio::spawn(socket.serve(stop.subscribe())));
        let frontend_net = self
            .frontend_net
            .map(|net| tokio::spawn(net.serve(stop.subscribe())));
        let serving_frontend_ws = self
            .frontend_websocket
            .map(|ws| tokio::spawn(ws.serve(stop.subscribe())));
        // The HTTPS endpoint, with `[jmap] listen_tls`: the same routes
        // over TLS, its handshakes in their own tasks (the `https`
        // module). `ConnectInfo` carries the peer to the guard, for the
        // per-source slowdown and the logs of §7; `serve_limited` holds
        // the connection against the unauthenticated caps until the
        // guard's login releases it (bead mimid-hehk.74).
        let serving_tls = self.https.map(|https| {
            let stopping = stop.subscribe();
            let limiter = Arc::clone(https.endpoint.logins.limiter());
            let listener = crate::https::TlsListener::spawn(
                https.listener,
                https.local_addr,
                https.config,
                stop.subscribe(),
            );
            tokio::spawn(async move {
                crate::serve::serve_limited(
                    listener,
                    http::router(https.endpoint),
                    stopping,
                    limiter,
                )
                .await
            })
        });
        // The CA bootstrap listener: plain HTTP, the three CA paths and a
        // 404 on everything else (decision mimid-1wgh.127).
        let serving_ca = self.ca_bootstrap.map(|(listener, _, page)| {
            let stopping = stop.subscribe();
            let limiter = Arc::clone(roster.logins.limiter());
            tokio::spawn(async move {
                crate::serve::serve_limited(listener, http::ca_router(page), stopping, limiter)
                    .await
            })
        });
        let served = match self.http {
            Some(http) => {
                let stopping = stop.subscribe();
                // The operator's `users` commands, on this loopback
                // listener only (bead mimid-vc8m.7.2).
                let routes = http::router(Arc::clone(&http.endpoint)).merge(
                    crate::users::operator_router(http.endpoint, Arc::clone(&roster)),
                );
                crate::serve::serve_limited(
                    crate::tcp::plain(http.listener),
                    routes,
                    stopping,
                    Arc::clone(roster.logins.limiter()),
                )
                .await
            }
            None => {
                stopped(&mut stop.subscribe()).await;
                Ok(())
            }
        };
        // The HTTP server ends only once stopped, or on an error.
        stop.send_replace(true);
        signal.abort();
        roster.shutdown().await;
        let served_ca = match serving_ca {
            Some(task) => match task.await {
                Ok(result) => result,
                Err(error) => {
                    tracing::error!(
                        name: "agent_task_panicked",
                        task = "CA bootstrap listener",
                        error = &error as &dyn std::error::Error,
                        "a task of the daemon ended abnormally"
                    );
                    Ok(())
                }
            },
            None => Ok(()),
        };
        let served_tls = match serving_tls {
            Some(task) => match task.await {
                Ok(result) => result,
                Err(error) => {
                    tracing::error!(
                        name: "agent_task_panicked",
                        task = "HTTPS endpoint",
                        error = &error as &dyn std::error::Error,
                        "a task of the daemon ended abnormally"
                    );
                    Ok(())
                }
            },
            None => Ok(()),
        };
        let served_frontend_ws = match serving_frontend_ws {
            Some(task) => match task.await {
                Ok(result) => result,
                Err(error) => {
                    tracing::error!(
                        name: "agent_task_panicked",
                        task = "front-end WebSocket listener",
                        error = &error as &dyn std::error::Error,
                        "a task of the daemon ended abnormally"
                    );
                    Ok(())
                }
            },
            None => Ok(()),
        };
        for (name, task) in [
            ("credential recheck", Some(recheck)),
            ("certificate reload", reload),
            ("did:webvh log watch", log_events),
            ("IRC front end", irc),
            ("front-end socket", frontend_socket),
            ("front-end TCP listeners", frontend_net),
        ] {
            if let Some(task) = task
                && let Err(error) = task.await
            {
                tracing::error!(
                    name: "agent_task_panicked",
                    task = name,
                    error = &error as &dyn std::error::Error,
                    "a task of the daemon ended abnormally"
                );
            }
        }
        // The daemon has stopped: every loop of its own is joined and
        // both servers have returned. A clone of the store can still sit
        // in a connection task that is being torn down, though, and with
        // it a clone of the state lock, so the lock is released here
        // rather than left to the last clone's drop. `Daemon::serve`
        // returning then means the state directory is free, which is
        // what an embedder stopping one agent and starting another on the
        // same directory needs (bead mimid-036n).
        // One lock for every user's agent (docs/design/multi-user-agent.md
        // §5).
        self.state_lock.release();
        tracing::info!(name: "agent_stopped", "mimid-agent stopped");
        let wrong_user = roster
            .wrong_user
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        // Either listener's failure is the daemon's; the plain one first,
        // since it is the one that always exists. Then the provider's
        // naming another user, which stopped it.
        served
            .and(served_tls)
            .and(served_ca)
            .and(served_frontend_ws)
            .and(wrong_user.map_or(Ok(()), |error| Err(std::io::Error::other(error))))
    }
}

/// How many users may do their initial sync and first KeyPackage
/// top-up at once, from the logical CPUs this process may use.
///
/// All users' agents and stores are opened before any of them syncs, so
/// the choice does not decide how many users are resident. What it
/// bounds is the work in flight against the one SQLite writer. One
/// initial sync can keep one CPU busy with MLS and provider I/O while
/// another sync's batch holds the writer; a sync per available CPU is
/// enough to keep that pipeline fed, and more would only queue at the
/// writer. The runtime's other work shares these CPUs rather than
/// having one reserved.
///
/// At least two, so one user's slow initial sync cannot hold every
/// permit. INVENTED, NOT FROM SPEC; the measurements are in
/// docs/design/multi-user-agent.md §5.2.
fn startup_sync_bound() -> usize {
    let cpus = std::thread::available_parallelism().map_or(1, |cpus| cpus.get());
    startup_sync_bound_for(cpus)
}

/// [`startup_sync_bound`] for a host with `cpus` logical CPUs.
fn startup_sync_bound_for(cpus: usize) -> usize {
    cpus.max(2)
}

/// What [`Daemon::start`] does to each user's agent before its store is
/// built, and [`Roster`] to a user it starts later: `[x509]`, the self
/// room and franking settings, and the KeyPackages topped up when the
/// provider is reached. `x509_logged` says whether the anchors were
/// logged already.
async fn prepare(
    config: &Config,
    agent: &mut Agent,
    x509_logged: &mut bool,
) -> Result<(), StartError> {
    configure(config, agent, x509_logged)?;
    // Started from the saved hello with the provider out of reach (bead
    // mimid-7n7n.18), there is nothing to top up against; the sync loop
    // tops up once it reaches the provider.
    if agent.provider_reached() {
        top_up_key_packages(agent, config.key_packages).await;
    }
    Ok(())
}

/// The part of [`prepare`] that sends nothing: how the agent is to read
/// what it receives, for `users remove` too, which reads a user's last
/// deliveries before it leaves their rooms.
pub(crate) fn configure(
    config: &Config,
    agent: &mut Agent,
    x509_logged: &mut bool,
) -> Result<(), StartError> {
    // Before any KeyPackage is published, so that every one lists x509
    // (bead mimid-7yn7.4.1.3).
    if let Some(trust) = config
        .x509
        .to_trust_store()
        .map_err(|e| AgentError::Invalid(format!("[x509]: {e}")))?
    {
        if !*x509_logged {
            tracing::info!(
                name: "agent_x509_anchors",
                anchors = trust.anchor_count(),
                intermediates = trust.intermediate_count(),
                "x509 credentials are checked against the configured anchors"
            );
            *x509_logged = true;
        }
        agent.support_x509(trust);
    }
    // docs/design/self-room.md; decisions mimid-1wgh.237, mimid-1wgh.245.
    agent.set_self_room_enabled(config.self_room.enabled);
    agent.set_franking(config.franking.settings(), &config.unfranked_from);
    agent.set_creating_expiry(config.creating_expiry());
    Ok(())
}

/// The enabled users of the table that [`Daemon::start`] could not
/// start, and the first one's error (bead mimid-hehk.101). One user's
/// broken account (a token the hub refuses, no saved hello with the hub
/// out of reach, state that does not load) is that user's, not every
/// user's: the daemon serves the rest, and `users enable` starts the
/// user once it can be opened, as on a running daemon.
#[derive(Default)]
struct NotStarted {
    uris: Vec<String>,
    first: Option<StartError>,
}

impl NotStarted {
    /// Logs that the table's user `user_uri` could not be started for
    /// `error`, and keeps it as one not started. A provider naming
    /// another user for the token at the start is one more such error:
    /// the agent was refused before any state of the user's was made,
    /// so nothing runs under that identity (bead mimid-hehk.266;
    /// docs/design/multi-user-agent.md §5). While the daemon serves it
    /// stops that user only ([`StopOnWrongUser`]; bead mimid-hehk.278).
    fn not_started(&mut self, user_uri: &str, error: StartError) {
        log_not_started(user_uri, &error);
        self.uris.push(user_uri.to_owned());
        self.first.get_or_insert(error);
    }

    /// The users not started, or, when `none_started`, the first one's
    /// error: a daemon that would serve no user does not start.
    fn into_uris(self, none_started: bool) -> Result<Vec<String>, StartError> {
        match (none_started, self.first) {
            (true, Some(error)) => Err(error),
            _ => Ok(self.uris),
        }
    }
}

/// Logs at ERROR that the table's user `user_uri` could not be started
/// for `error` and is not served: at the daemon's start, and at a `users
/// enable` or `users add` whose start fails (bead mimid-hehk.266), which
/// `users list` then shows as `not-running`.
fn log_not_started(user_uri: &str, error: &(dyn std::error::Error + 'static)) {
    tracing::error!(
        name: "agent_user_not_started",
        user = %user_uri,
        error = error,
        "a user of the table could not be started and is not served; the others are, \
         and `users enable` starts it once it can be opened"
    );
}

impl Roster {
    /// Opens the agent of the table's user `tenant` under the state
    /// directory's lock and prepares it, as [`Daemon::start`] does.
    async fn open(
        &self,
        tenant: &Tenant,
        user_uri: &str,
        live_token: &str,
    ) -> Result<Agent, crate::users::UsersError> {
        let lock = self
            .lock
            .clone()
            .ok_or(crate::users::UsersError::ConfiguredUser)?;
        let agent_config = agent_config(&self.config, user_uri.to_owned(), live_token.to_owned())?;
        let mut agent = Agent::open_for_held(agent_config, tenant, lock).await?;
        prepare(&self.config, &mut agent, &mut true).await?;
        Ok(agent)
    }

    /// The user's store over `agent`, and what is the user's beside it:
    /// credentials, push subscriptions, the JMAP front end. Nothing is
    /// served or run yet.
    async fn build(&self, agent: Agent) -> Result<User, StartError> {
        let config = &self.config;
        let tenant: Tenant = agent.tenant().clone();
        let user_uri = agent.user().to_owned();
        let stream_wake = agent.stream_wake();
        // A reload may have changed the setting since the start. This is
        // only the store's initial value: `try_attach` applies the value
        // in use again before publishing the store, under the reload's
        // lock (bead mimid-hehk.137).
        let invites = match &self.reload {
            Some(reload) => reload.invites().await,
            None => config.invites,
        };
        #[cfg(test)]
        if let Some(barrier) = self.before_store.lock().await.clone() {
            barrier.reached.wait().await;
            barrier.release.wait().await;
        }
        // The store first, the front ends over it (docs/design/
        // agent-frontends.md §3 step 6): the decrypted records, kept
        // across restarts (bead mimid-1wgh.13.12), with the attachments
        // (bead mimid-1wgh.14), in the one blob directory every user
        // shares (docs/design/multi-user-agent.md §2.3) and under the
        // one lock of that directory every user's store holds (bead
        // mimid-hehk.317).
        let blobs =
            BlobStore::open_with_access(config.state_dir.join(BLOBS_DIR), config.world_access())?
                .with_quota(config.blob_quota())
                .with_lock(self.blobs_lock.clone());
        let store = Store::new(agent, invites.into())
            .with_connections_per_user(config.connections_per_user)
            .with_download_limit(http::MAX_CONCURRENT_DOWNLOADS)
            .with_blobs(blobs);
        // docs/design/self-room.md §7.2; decision mimid-1wgh.226.
        store.set_share_reads(config.self_room.share_reads);
        // The records in the agent's own database, so a sync's records
        // and its acknowledgement commit together (bead mimid-1vul.10).
        store.open_database().await?;
        if let Some(links) = &self.links {
            store.set_attachment_links(links.clone());
        }
        let store = Arc::new(store);
        // Bead mimid-9pkw: the operator commands run in the daemon, for
        // this user; whether they may is the user's row's flag.
        store.set_operator(Arc::new(crate::users::OperatorUsers::new(
            config,
            self.me.clone(),
            tenant.clone(),
            user_uri.clone(),
            self.database.clone(),
        )));
        // Both write (purging revoked rows, the push tables): under a
        // turn.
        let turn = WriteGate::of(&self.database).turn().await;
        let credentials = Arc::new(self.logins.credentials(&tenant)?);
        // One subscription store per user for every front end that
        // pushes: the rows are keyed by front end, so IRC's
        // soju.im/webpush and JMAP's chatPush share it (bead
        // mimid-1wgh.99).
        let pushes = if self.pushing {
            Some(Arc::new(PushSubscriptions::open(&self.database, &tenant)?))
        } else {
            None
        };
        drop(turn);
        // One AgentChat over the user's store for both endpoints: the
        // plain one and, with `[jmap] listen_tls`, the TLS one. Each gets
        // its own Session and dispatcher, because their URLs differ, but
        // the account, its states and its push store are one (bead
        // mimid-e13m.6).
        let chat = if config.jmap.enabled && self.http.is_some() {
            // `[jmap] vtc`: off by default, because this capability hands
            // out key material (decision mimid-1wgh.119). Off, the VTC
            // methods are not registered at all and the Session does not
            // name the capability.
            let mut options = Options::default();
            if config.jmap.vtc {
                options.vtc = mimid_agent_jmap::VtcOptions::enabled();
            }
            // The system Chat's `passwords` and `password revoke` act on
            // the user's own credentials (bead mimid-7n7n.31).
            let mut chat =
                AgentChat::over(Arc::clone(&store), http::account_id(&user_uri), options)?
                    .with_credentials(Arc::clone(&credentials));
            if let Some(pushes) = &pushes {
                chat = chat.enable_push(Arc::clone(pushes));
            }
            Some(Arc::new(chat))
        } else {
            None
        };
        Ok(User {
            store,
            credentials,
            stream_wake,
            pushes,
            chat,
            changes: broadcast::channel(CHANGE_BUFFER).0,
            permits: http::Permits::new(),
            stop: Arc::new(watch::channel(false).0),
            runner: None,
            tasks: Vec::new(),
        })
    }

    /// Serves `user` from every place that serves a user: each HTTP
    /// listener's routes, the IRC front end (with its Web Push delivery,
    /// a task of the user's), the front-end socket, and the list of every
    /// user's store. On failure nothing of the user's is left in any.
    async fn attach(&self, user: &mut User) -> Result<(), StartError> {
        let attached = self.try_attach(user).await;
        if attached.is_err() {
            self.detach(user.store.tenant());
        }
        attached
    }

    /// The attach itself. The store is the last thing published: with a
    /// configuration file, [`crate::reload::Reloader::attach_store`] does
    /// it under the reload's lock, so a `REHASH` running concurrently
    /// either updates the new store or is followed by an attach that uses
    /// the policy it just applied. No store is left on the policy a
    /// successful reload replaced (bead mimid-hehk.137).
    async fn try_attach(&self, user: &mut User) -> Result<(), StartError> {
        for listener in [&self.http, &self.https].into_iter().flatten() {
            listener.add(
                &user.store,
                &user.credentials,
                user.chat.as_ref(),
                &user.changes,
                &user.permits,
            )?;
        }
        if let Some((irc, push)) = &self.irc {
            let pushes = user.pushes.clone().filter(|_| *push);
            let task = irc
                .add(
                    Arc::clone(&user.store),
                    Arc::clone(&user.credentials),
                    pushes,
                    user.stop.subscribe(),
                )
                .await?;
            if let Some(task) = task {
                user.tasks.push(("IRC Web Push delivery", task));
            }
        }
        // Publish the store and its invite policy as one step with
        // respect to a reload: it either sees this store and updates it,
        // or has already finished and `attach_store` reads the policy it
        // left. The store's first value, read while it was built, is not
        // enough (bead mimid-hehk.137).
        let store = Arc::clone(&user.store);
        match &self.reload {
            Some(reload) => reload.attach_store(store).await,
            None => self
                .stores
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(store),
        }
        if let Some(frontend) = &self.frontend {
            frontend.add_user(Arc::clone(&user.store), Arc::clone(&user.credentials));
        }
        Ok(())
    }

    /// Serves the user of `tenant` from nowhere: a login of theirs finds
    /// no routes from now on.
    fn detach(&self, tenant: &Tenant) {
        for listener in [&self.http, &self.https].into_iter().flatten() {
            listener.remove(tenant);
        }
        if let Some((irc, _)) = &self.irc {
            irc.remove(tenant);
        }
        self.stores
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|store| store.tenant() != tenant);
        if let Some(frontend) = &self.frontend {
            frontend.remove_user(tenant);
        }
    }

    /// Starts `user`'s loops: sync, expiry and the stream follower
    /// (mimid-agent-store's [`Runner`]), with `log_watch` before each
    /// sync; the change feed and chatPush delivery with JMAP on. Each
    /// ends at the user's stop, which the daemon's raises.
    fn start_loops(&self, user: &mut User, log_watch: Option<LogWatch>) {
        let stop = user.stop.subscribe();
        let follows = {
            let user_stop = Arc::clone(&user.stop);
            let mut daemon = self.stop.subscribe();
            let mut own = user.stop.subscribe();
            tokio::spawn(async move {
                tokio::select! {
                    () = stopped(&mut daemon) => {
                        user_stop.send_replace(true);
                    }
                    () = stopped(&mut own) => {}
                }
            })
        };
        user.tasks.push(("user stop", follows));
        let hooks = RunnerHooks::new().after(Box::new(StopOnWrongUser {
            roster: self.me.clone(),
            told: false,
        }) as Box<dyn AfterSync>);
        let hooks = match log_watch {
            Some(watch) => hooks.before(Box::new(watch) as Box<dyn BeforeSync>),
            None => hooks,
        };
        user.runner = Some(Runner::start(
            &user.store,
            RunnerOptions::new(self.sync_interval, self.key_packages)
                .with_stream_wake(Some(Arc::clone(&user.stream_wake)))
                .with_startup(Some(Arc::clone(&self.startup))),
            &stop,
            hooks,
        ));
        // Only the local EventSource streams, which are JMAP's, read the
        // ticks; chatPush delivery, when the user's chat has a
        // subscription store (bead mimid-1wgh.99), follows the same
        // change feed the EventSource does.
        if let Some(chat) = &user.chat {
            user.tasks.push((
                "feed",
                tokio::spawn(forward_feed(
                    Arc::clone(&user.store),
                    user.changes.clone(),
                    stop.clone(),
                )),
            ));
            if chat.push_store().is_some() {
                user.tasks.push((
                    "chatPush delivery",
                    tokio::spawn(mimid_agent_jmap::push::deliver(
                        Arc::clone(chat),
                        Arc::clone(user.credentials.logins()) as _,
                        stop,
                    )),
                ));
            }
        }
    }

    /// Starts the loops of the users the daemon started with, the first
    /// with `log_watch`, and keeps them as the users running.
    async fn run(&self, users: Vec<User>, mut log_watch: Option<LogWatch>) {
        let mut running = self.running.lock().await;
        for mut user in users {
            self.start_loops(&mut user, log_watch.take());
            running.push(user);
        }
    }

    /// Builds, serves and runs a user over `agent`, as one of those the
    /// daemon started with.
    async fn start_user(&self, running: &mut Vec<User>, agent: Agent) -> Result<(), StartError> {
        let mut user = self.build(agent).await?;
        self.attach(&mut user).await?;
        self.start_loops(&mut user, None);
        tracing::info!(
            name: "agent_user_started",
            user = %user.store.user(),
            "the daemon runs a user it did not start with"
        );
        running.push(user);
        self.size_pool(running);
        Ok(())
    }

    /// Sizes the pool of connections not logged in to the users running
    /// (docs/design/frontend-auth.md §7.1; bead mimid-hehk.294), and the
    /// fingerprint caches to the users running (bead mimid-hehk.290).
    fn size_pool(&self, running: &[User]) {
        self.logins
            .limiter()
            .set_pool(running.len(), self.config.connections_per_user);
        mimid_agent_core::fingerprint::cache::set_running_users(running.len());
    }

    /// Lets `user` go: no route reaches the user from now on; every
    /// connection and request of theirs is closed or finished; their
    /// loops and other tasks have ended; their store is saved and its
    /// live stream closed; and every write to the database queued before
    /// this has committed. Nothing of the daemon's touches the user's
    /// rows once this returns (bead mimid-vc8m.7.2; what `users remove`
    /// relies on).
    async fn stop_user(&self, mut user: User) {
        let tenant = user.store.tenant().clone();
        self.detach(&tenant);
        // The connection guards: IRC, the JMAP WebSocket and EventSource,
        // the front-end socket, and every request in flight. The stop goes
        // first: a long-lived request may end at it, and closing first
        // would wait for that request before the signal that ends it
        // (bead mimid-hehk.241).
        stop_then_close(&user.stop, user.store.connections()).await;
        join(&mut user).await;
        if let Err(error) = user.store.close().await {
            tracing::warn!(
                name: "agent_user_save_failed",
                user = %user.store.user(),
                error = &error as &dyn std::error::Error,
                "the last save of a user the daemon stopped failed"
            );
        }
        // A barrier at the write gate: every write queued before it,
        // such as a credential's last use written by a task of its own,
        // has committed once the turn comes.
        drop(WriteGate::of(&self.database).turn().await);
        tracing::info!(
            name: "agent_user_stopped",
            user = %user.store.user(),
            "the daemon stopped a user"
        );
    }

    /// Stops the user of `tenant`, as `users disable` does, because the
    /// provider named another user for its token (bead mimid-hehk.278):
    /// its row stays enabled, so it is listed as one the daemon does not
    /// run ([`Roster::not_running`]). Nothing if it no longer runs (a
    /// `users disable` or the daemon's stop came first).
    async fn stop_wrong_user(&self, tenant: Tenant) {
        let mut running = self.running.lock().await;
        if let Some(at) = running
            .iter()
            .position(|user| user.store.tenant() == &tenant)
        {
            let user = running.remove(at);
            self.size_pool(&running);
            self.stop_user(user).await;
        }
    }

    /// Stops every user's tasks, once the daemon has stopped serving.
    ///
    /// A store action a front-end connection handed over holds an
    /// uncounted guard of its user's connections, so closing them waits
    /// for it to finish before the user's tasks and store go. The user's
    /// stop is sent first: a long-lived request that ends at it must not
    /// be waited for before that signal (bead mimid-hehk.241).
    async fn shutdown(&self) {
        let users = std::mem::take(&mut *self.running.lock().await);
        for mut user in users {
            stop_then_close(&user.stop, user.store.connections()).await;
            join(&mut user).await;
        }
    }

    /// The users table's, or [`UsersError::ConfiguredUser`] for a daemon
    /// of the one user its configuration names.
    fn table(&self) -> Result<(), crate::users::UsersError> {
        match self.lock {
            Some(_) => Ok(()),
            None => Err(crate::users::UsersError::ConfiguredUser),
        }
    }

    /// `users add` on a running daemon (docs/design/multi-user-agent.md
    /// §6): the row of `name` with `live_token`, after the CLI made the
    /// hub's account; the user's MLS identity and first KeyPackages; an
    /// app password, returned; and the user started.
    ///
    /// # Errors
    ///
    /// As `users add`'s after the hub: [`crate::users::UsersError::Exists`],
    /// and `Unfinished` for a failure after the row.
    pub(crate) async fn add_user(
        &self,
        name: &str,
        user_uri: &str,
        live_token: &str,
    ) -> Result<AppPassword, crate::users::UsersError> {
        use crate::users::UsersError;
        let mut running = self.running.lock().await;
        self.table()?;
        if mimid_agent_core::users::named_at(&self.database, name)?.is_some() {
            return Err(UsersError::Exists(name.to_owned()));
        }
        let path = &self.database;
        let tenant = WriteGate::of(path)
            .with_turn(|| mimid_agent_core::users::add_at(path, user_uri, live_token))
            .await?;
        let unfinished = |step: &'static str| {
            move |source: UsersError| UsersError::Unfinished {
                name: name.to_owned(),
                step,
                source: Box::new(source),
            }
        };
        let started = async {
            let agent = self
                .open(&tenant, user_uri, live_token)
                .await
                .map_err(unfinished("making its MLS identity and KeyPackages"))?;
            let password = crate::users::new_password(path, &tenant)
                .await
                .map_err(unfinished("making its app password"))?;
            self.start_user(&mut running, agent)
                .await
                .map_err(|e| unfinished("starting it")(e.into()))?;
            Ok(password)
        }
        .await;
        // The row is written and enabled: a user the daemon does not run.
        if let Err(error) = &started {
            log_not_started(user_uri, error);
        }
        started
    }

    /// Reads the credential table again, so every check sees a change
    /// now rather than at its next read.
    fn refresh_logins(&self) {
        if let Err(error) = self.logins.refresh() {
            tracing::warn!(
                name: "agent_credentials_unreadable",
                error = &error as &dyn std::error::Error,
                "the credential table could not be read again"
            );
        }
    }

    /// `users disable` and `users enable` on a running daemon: the row,
    /// then the user stopped or started. An enable whose start fails
    /// leaves the row as it was: a user disabled before is disabled
    /// again, and one enabled (one the daemon could not start) stays
    /// enabled (bead mimid-hehk.266). One while a `users remove` is
    /// under way is refused, the row unchanged: that process may have the
    /// user's MLS state open (docs/design/multi-user-agent.md §6.1; bead
    /// mimid-vc8m.7.3).
    ///
    /// # Errors
    ///
    /// [`crate::users::UsersError::NoSuchUser`],
    /// [`crate::users::UsersError::Removing`], the database's, and an
    /// enabled user's start.
    pub(crate) async fn set_disabled(
        &self,
        name: &str,
        disabled: bool,
    ) -> Result<(), crate::users::UsersError> {
        use crate::users::UsersError;
        let mut running = self.running.lock().await;
        self.table()?;
        let path = &self.database;
        let (tenant, user_uri) = mimid_agent_core::users::named_at(path, name)?
            .ok_or_else(|| UsersError::NoSuchUser(name.to_owned()))?;
        // Held until the user runs, or is disabled again.
        let _no_removal = if disabled {
            None
        } else {
            Some(crate::users::take_removal(&self.config)?)
        };
        let was_enabled = mimid_agent_core::users::enabled_at(path)?
            .iter()
            .any(|user| user.tenant() == &tenant);
        let gate = WriteGate::of(path);
        gate.with_turn(|| mimid_agent_core::users::set_disabled_at(path, name, disabled))
            .await?;
        let at = running
            .iter()
            .position(|user| user.store.tenant() == &tenant);
        // A user disabled is stopped before the credential table is read
        // again, so its sessions are mostly told the operator stopped it
        // rather than that their credential was revoked; either ends
        // them, and a check reading the table first may win the race.
        if !(disabled && at.is_some()) {
            self.refresh_logins();
        }
        match (disabled, at) {
            (true, Some(at)) => {
                let user = running.remove(at);
                self.size_pool(&running);
                self.stop_user(user).await;
                // Every credential check sees it now, not at its next read.
                self.refresh_logins();
            }
            (false, None) => {
                let started = async {
                    let live = mimid_agent_core::users::enabled_at(path)?
                        .into_iter()
                        .find(|user| user.tenant() == &tenant)
                        .ok_or_else(|| UsersError::NoSuchUser(name.to_owned()))?;
                    let agent = self
                        .open(live.tenant(), live.user_uri(), live.live_token())
                        .await?;
                    self.start_user(&mut running, agent).await?;
                    Ok::<(), UsersError>(())
                }
                .await;
                if let Err(error) = started {
                    log_not_started(&user_uri, &error);
                    if !was_enabled {
                        gate.with_turn(|| {
                            mimid_agent_core::users::set_disabled_at(path, name, true)
                        })
                        .await?;
                        // `refresh_logins` logs a table it cannot read;
                        // the bare call threw that away (bead
                        // mimid-hehk.224).
                        self.refresh_logins();
                    }
                    return Err(error);
                }
            }
            // Already as asked.
            _ => {}
        }
        Ok(())
    }

    /// The names of the table's enabled users this daemon does not run,
    /// by id: those it could not start
    /// ([`Daemon::not_started`]) and those whose start failed since, at
    /// a `users enable` or `users add` (bead mimid-hehk.266). Read under
    /// the roster's lock, so it does not cross a command.
    ///
    /// # Errors
    ///
    /// [`crate::users::UsersError::ConfiguredUser`] and the database's.
    pub(crate) async fn not_running(&self) -> Result<Vec<String>, crate::users::UsersError> {
        let running = self.running.lock().await;
        self.table()?;
        Ok(mimid_agent_core::users::enabled_at(&self.database)?
            .into_iter()
            .filter(|user| !running.iter().any(|r| r.store.tenant() == user.tenant()))
            .map(|user| user.name().to_owned())
            .collect())
    }

    /// `users password` on a running daemon: as with none, under the
    /// roster's lock so it does not cross an add or a stop.
    ///
    /// # Errors
    ///
    /// As `users password`'s.
    pub(crate) async fn password(
        &self,
        name: &str,
    ) -> Result<AppPassword, crate::users::UsersError> {
        let _running = self.running.lock().await;
        self.table()?;
        crate::users::replace_password(&self.database, name).await
    }
}

/// Ends the user's work in the order it can end: the stop signal first,
/// which ends the loops and every request that ends at stop, then the
/// connections' close, which waits for the guards of requests and of
/// store actions still running. Sending the stop second can deadlock on
/// a guard whose holder ends only at the stop (bead mimid-hehk.241).
async fn stop_then_close(
    stop: &watch::Sender<bool>,
    connections: &mimid_agent_store::connections::Connections,
) {
    stop.send_replace(true);
    connections.close().await;
}

/// Waits for `user`'s loops and tasks to end (after its stop), logging
/// one that panicked.
async fn join(user: &mut User) {
    if let Some(runner) = user.runner.take() {
        runner.join().await;
    }
    for (name, task) in user.tasks.drain(..) {
        if let Err(error) = task.await {
            tracing::error!(
                name: "agent_task_panicked",
                task = name,
                error = &error as &dyn std::error::Error,
                "a task of the daemon ended abnormally"
            );
        }
    }
}

/// What a sync failing because the provider names another user for the
/// token ([`AgentError::WrongUser`]) stops: the live stream has closed
/// for good (docs/design/purple-mimi.md §7.2), and an agent started from
/// its saved hello (bead mimid-7n7n.18) learns it only at its first
/// connection.
///
/// With the users table it stops that user only, as `users disable`
/// does, on a task of its own (the stop waits for this sync loop to
/// end), and the other users keep running (Mark, 2026-12-12; bead
/// mimid-hehk.278; docs/design/multi-user-agent.md §5). With a
/// configured user, the daemon's only one, it stops the daemon, and
/// [`Daemon::serve`] returns the error, as [`Daemon::start`] would have.
///
/// One exception to the sync loop's "failures are retried": this one
/// cannot succeed, and serving local history under it would hide it.
struct StopOnWrongUser {
    roster: std::sync::Weak<Roster>,
    /// Whether this user's stop was asked for already: the syncs before
    /// it lands fail the same way.
    told: bool,
}

impl AfterSync for StopOnWrongUser {
    fn after_sync<'a>(
        &'a mut self,
        store: &'a mimid_agent_store::Store,
        outcome: Result<&'a SyncReport, &'a SyncError>,
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let Err(SyncError::Agent(error @ AgentError::WrongUser { .. })) = outcome else {
                return;
            };
            if self.told {
                return;
            }
            self.told = true;
            let Some(roster) = self.roster.upgrade() else {
                return;
            };
            if roster.table().is_ok() {
                tracing::error!(
                    name: "agent_user_stopping_wrong_user",
                    user = %store.user(),
                    error = error as &dyn std::error::Error,
                    "the provider names another user for this user's token; stopping this \
                     user only, its row left enabled; the others keep running, and `users \
                     enable` tries again"
                );
                let tenant = store.tenant().clone();
                tokio::spawn(async move { roster.stop_wrong_user(tenant).await });
            } else {
                tracing::error!(
                    name: "agent_stopping_wrong_user",
                    error = error as &dyn std::error::Error,
                    "the provider names another user for the token; stopping"
                );
                *roster
                    .wrong_user
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error.to_string());
                roster.stop.send_replace(true);
            }
        })
    }
}

/// Reads the credential table again every [`CREDENTIAL_RECHECK`] until
/// stopped: a change another process made (the `app-password` CLI) then
/// reaches the front ends ([`Credentials::changes`]). A failure is logged.
async fn recheck_credentials(credentials: Arc<Logins>, mut stop: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = stopped(&mut stop) => return,
            () = tokio::time::sleep(CREDENTIAL_RECHECK) => {}
        }
        if let Err(error) = credentials.refresh() {
            tracing::warn!(
                name: "agent_credentials_unreadable",
                error = &error as &dyn std::error::Error,
                "the credential table could not be read again"
            );
        }
    }
}

/// The HTTPS endpoint's base URL and the names its Host check accepts
/// besides the loopback ones (docs/design/frontend-auth.md §5.3).
///
/// The base URL names the first `[tls] names` entry, which is the name
/// the certificate is for and the one setup output prints, so the Session
/// hands a client URLs it can reach and whose certificate matches. With
/// no configured name, which `source = "files"` allows, it is the address
/// itself. The address is accepted as a Host either way, because a client
/// that connects by address sends it; that is no rebinding hole, since a
/// page served from another name cannot make a browser send an address as
/// its Host.
fn https_endpoint(tls: Option<&crate::tls::TlsSetting>, addr: SocketAddr) -> (String, Vec<String>) {
    let mut names: Vec<String> = tls.map(|tls| tls.names.clone()).unwrap_or_default();
    let base = match names.first() {
        // RFC 3986 §3.2.3: the port is left out when it is the scheme's.
        Some(name) if addr.port() == 443 => format!("https://{name}"),
        Some(name) => format!("https://{name}:{}", addr.port()),
        None => format!("https://{addr}"),
    };
    let literal = match addr.ip() {
        std::net::IpAddr::V4(ip) => ip.to_string(),
        std::net::IpAddr::V6(ip) => format!("[{ip}]"),
    };
    if !names.contains(&literal) {
        names.push(literal);
    }
    (base, names)
}

/// The trimmed contents of the server token file. Its mode is warned
/// about, never refused for (bead mimid-hehk.82).
pub(crate) fn read_server_token(path: &std::path::Path) -> Result<String, StartError> {
    let text =
        crate::token::read_configured_token(path).map_err(|source| StartError::ServerToken {
            path: path.to_owned(),
            source: Some(source),
        })?;
    let token = text.trim();
    if token.is_empty() {
        return Err(StartError::ServerToken {
            path: path.to_owned(),
            source: None,
        });
    }
    Ok(token.to_owned())
}

/// The agent's configuration as the daemon opens it, with `server_token`
/// read from `token_file`. [`device_key`] opens the identity the same way,
/// so the key it prints is the one the daemon will use.
pub(crate) fn agent_config(
    config: &Config,
    user_uri: String,
    server_token: String,
) -> Result<AgentConfig, StartError> {
    Ok(AgentConfig {
        server_url: config.server_url.clone(),
        token: server_token,
        user_uri,
        state_dir: config.state_dir.clone(),
        full_tree_hubs: config.full_tree_hubs.clone(),
        did_webvh: config
            .did_webvh
            .to_agent()
            .map_err(|e| AgentError::Invalid(format!("[did_webvh]: {e}")))?,
        world_access: config.world_access(),
        server_roots: config.server_tls.read_roots()?,
    })
}

/// `mimid-agent <config> device-key`: this device's MLS signature key, the
/// key a did:webvh controller lists for it (docs/agent.md `[did_webvh]`).
/// INVENTED, NOT FROM SPEC.
///
/// It opens the agent as the daemon does, but without `[did_webvh]`'s
/// `log_file` and `witness_file`, minting the identity in `state_dir` if
/// there is none, and publishes nothing: an identity that
/// has published a KeyPackage or joined a room can no longer take its
/// first `did_webvh` credential, so the key has to be had before the
/// daemon first starts. Run it with the daemon stopped.
///
/// # Errors
///
/// As [`Daemon::start`] for the configuration, the server token and
/// opening the agent.
pub async fn device_key(config: &Config) -> Result<String, StartError> {
    config.check()?;
    if config.serves_table() {
        return Err(StartError::Config(ConfigError::Users(
            "device-key is one user's: it needs user_uri and token_file",
        )));
    }
    // Without the log: before the first one there is no file to read, and
    // the key does not depend on it.
    let mut config = config.clone();
    config.did_webvh.log_file = None;
    config.did_webvh.witness_file = None;
    let server_token = read_server_token(&config.token_file)?;
    let agent = Agent::open(agent_config(
        &config,
        config.user_uri.clone(),
        server_token,
    )?)
    .await?;
    Ok(hex::encode(agent.signature_public_key()))
}

/// Tells the EventSource streams to look whenever the store publishes
/// changes (each save that has some), until the daemon stops: the JMAP
/// front end has shown them by then ([`mimid_agent_store::Frontend`]).
async fn forward_feed(
    store: Arc<Store>,
    changes: broadcast::Sender<()>,
    mut stop: watch::Receiver<bool>,
) {
    let mut published = store.subscribe();
    loop {
        tokio::select! {
            () = stopped(&mut stop) => return,
            received = published.recv() => match received {
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    // No receiver only means no stream is open.
                    let _ = changes.send(());
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
        }
    }
}

#[cfg(test)]
mod race_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use mimid_agent_store::connections::Connections;

    /// The startup bound grows with the CPUs this process may use, and
    /// never leaves one user's stuck initial sync holding every place
    /// (bead mimid-vc8m.15).
    #[test]
    fn startup_bound_follows_the_host_cpus() {
        for (cpus, bound) in [(1, 2), (2, 2), (3, 3), (4, 4), (5, 5), (18, 18), (64, 64)] {
            assert_eq!(startup_sync_bound_for(cpus), bound, "{cpus} CPUs");
        }
        let cpus = std::thread::available_parallelism().map_or(1, |cpus| cpus.get());
        assert_eq!(startup_sync_bound(), startup_sync_bound_for(cpus));
    }

    /// `[agent] token_file` is a bearer credential: read it at any mode, but
    /// warn when the group or every user can (bead mimid-hehk.82).
    #[test]
    fn a_server_token_file_is_read_at_any_mode_with_a_warning() {
        use mimid_telemetry::logging::testing::lines;
        use std::os::unix::fs::PermissionsExt;

        for (mode, event) in [
            (0o600, None),
            (0o640, Some("agent_token_group_access")),
            (0o644, Some("agent_token_world_access")),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("server-token");
            std::fs::write(&path, "secret\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let captured = lines(|| assert_eq!(read_server_token(&path).unwrap(), "secret"));
            match event {
                None => assert!(captured.is_empty(), "{mode:#o}: {captured:?}"),
                Some(event) => {
                    assert_eq!(captured.len(), 1, "{mode:#o}: {captured:?}");
                    assert_eq!(captured[0]["level"], "WARN");
                    assert_eq!(captured[0]["event"], event);
                    assert_eq!(captured[0]["fields"]["path"], path.display().to_string());
                    assert_eq!(captured[0]["fields"]["mode"], format!("{mode:#o}"));
                }
            }
        }
    }

    /// A request holding a guard until its user's stop is sent must not
    /// deadlock the shutdown: the stop goes first, then the close that
    /// waits for the guard (bead mimid-hehk.241).
    #[tokio::test]
    async fn stop_is_sent_before_the_connections_are_waited_for() {
        const WAIT: std::time::Duration = std::time::Duration::from_secs(60);

        let connections = Arc::new(Connections::new());
        let (stop, mut stopped) = watch::channel(false);
        let guard = connections.hold().unwrap();
        let request = tokio::spawn(async move {
            // A long-lived request that ends only at the stop.
            let _ = stopped.wait_for(|stopped| *stopped).await;
            drop(guard);
        });
        let closing = tokio::spawn({
            let connections = Arc::clone(&connections);
            async move { stop_then_close(&stop, &connections).await }
        });
        tokio::time::timeout(WAIT, closing)
            .await
            .expect("the stop waited for a guard whose holder waits for the stop")
            .unwrap();
        request.await.unwrap();
    }
}
