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
//! # Limitations
//!
//! - The users are read at start: a user enrolled, disabled or removed
//!   while the daemon runs takes effect at the next start.
//! - A provider that names another user for one user's live-stream token
//!   stops the whole daemon, as it did with one user: the token in the
//!   table is wrong and the operator must see it.
//! - The users' writes to the one database file wait for one another in
//!   SQLite's busy handler (a write-ahead log, a busy timeout on every
//!   connection); a fair queue in front of the file is bead mimid-vc8m.9.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_core::write_gate::WriteGate;
use mimid_agent_core::{Agent, AgentConfig, AgentError, Tenant};
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_jmap::{AgentChat, BlobStore, Options};
use mimid_agent_store::Store;
use mimid_agent_store::credentials::{Credentials, Logins};
use mimid_agent_store::push::PushSubscriptions;
use mimid_agent_store::runner::{
    AfterSync, BeforeSync, Runner, RunnerHooks, RunnerOptions, top_up_key_packages,
};
use mimid_agent_store::{SyncError, SyncReport};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast, watch};

use crate::config::{Config, ConfigError};
use crate::didwebvh::LogWatch;
use crate::http::{
    self, CHANGE_BUFFER, Endpoint, Jmap, Listener, MAX_CONCURRENT_REQUESTS, MAX_CONCURRENT_UPLOAD,
    stopped,
};
use crate::token::{LocalToken, TokenError};
use mimid_agent_store::links::AttachmentLinks;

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
    /// Whether tailnet identity is on (`[tailnet] identity`), for the
    /// start event; the rules themselves went to the front end.
    tailnet: bool,
    /// The plain-HTTP listener that serves the CA setup page and nothing
    /// else, with `[tls.local-ca] bootstrap` (decision mimid-1wgh.127).
    ca_bootstrap: Option<(TcpListener, SocketAddr, Arc<http::CaPage>)>,
    /// The configuration reload, when the configuration came from a
    /// file: IRC's REHASH and the SIGHUP of bead mimid-1wgh.140.10 are
    /// the two ways to ask for it, and a daemon with `[jmap]` only has
    /// no REHASH, so it is built whether or not `[irc]` is on.
    reload: Option<Arc<crate::reload::Reloader>>,
    /// Every user the daemon runs, in the order of the `users` table (one
    /// for a configuration that names its user).
    users: Vec<User>,
    /// The credential checks of the database, across users.
    logins: Arc<Logins>,
    stop: watch::Sender<bool>,
    sync_interval: Duration,
    key_packages: u32,
    server_url: String,
    /// The watch of `[did_webvh].log_file`, when set: one user's, so only
    /// with a configuration that names its user.
    log_watch: Option<LogWatch>,
}

/// One user the daemon runs: the user's one store, which every
/// connection of the user is served by, and what is the user's beside it.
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
    /// # Errors
    ///
    /// See [`StartError`].
    pub async fn start(config: &Config) -> Result<Self, StartError> {
        config.check()?;
        let token = LocalToken::load_or_create(&config.state_dir)?;
        let database = config.state_dir.join(mimid_agent_core::DATABASE_FILE);
        // docs/design/multi-user-agent.md §5: the one user the
        // configuration names, made or reused as before, or every enabled
        // user of the table, each opened under the one lock of the state
        // directory.
        let agents = if config.serves_table() {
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
                let agent_config = agent_config(
                    config,
                    user.user_uri().to_owned(),
                    user.live_token().to_owned(),
                )?;
                agents.push(
                    Agent::open_for_held(agent_config, user.tenant(), Arc::clone(&lock)).await?,
                );
            }
            agents
        } else {
            let server_token = read_server_token(&config.token_file)?;
            vec![Agent::open(agent_config(config, config.user_uri.clone(), server_token)?).await?]
        };
        let mut x509_logged = false;
        let mut opened = Vec::with_capacity(agents.len());
        for mut agent in agents {
            // Before any KeyPackage is published, so that every one lists
            // x509 (bead mimid-7yn7.4.1.3).
            if let Some(trust) = config
                .x509
                .to_trust_store()
                .map_err(|e| AgentError::Invalid(format!("[x509]: {e}")))?
            {
                if !x509_logged {
                    tracing::info!(
                        name: "agent_x509_anchors",
                        anchors = trust.anchor_count(),
                        intermediates = trust.intermediate_count(),
                        "x509 credentials are checked against the configured anchors"
                    );
                    x509_logged = true;
                }
                agent.support_x509(trust);
            }
            // docs/design/self-room.md; decisions mimid-1wgh.237, mimid-1wgh.245.
            agent.set_self_room_enabled(config.self_room.enabled);
            agent.set_franking(config.franking.settings(), &config.unfranked_from);
            // Started from the saved hello with the provider out of reach
            // (bead mimid-7n7n.18), there is nothing to top up against; the
            // sync loop tops up once it reaches the provider.
            if agent.provider_reached() {
                top_up_key_packages(&mut agent, config.key_packages).await;
            }
            opened.push(agent);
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
        // docs/design/frontend-auth.md §5; decision A6 is checked here
        // for the tailscale source.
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
        let pushing = config.jmap.webpush || config.irc.as_ref().is_some_and(|irc| irc.webpush);
        let mut users = Vec::with_capacity(opened.len());
        for agent in opened {
            let tenant: Tenant = agent.tenant().clone();
            let user_uri = agent.user().to_owned();
            let stream_wake = agent.stream_wake();
            // The store first, the front ends over it (docs/design/
            // agent-frontends.md §3 step 6): the decrypted records, kept
            // across restarts (bead mimid-1wgh.13.12), with the
            // attachments (bead mimid-1wgh.14), in the one blob directory
            // every user shares (docs/design/multi-user-agent.md §2.3).
            let blobs = BlobStore::open_with_access(
                config.state_dir.join(BLOBS_DIR),
                config.world_access(),
            )?
            .with_quota(config.blob_quota());
            let store = Store::new(agent, config.invites.into())
                .with_connections_per_user(config.connections_per_user)
                .with_blobs(blobs);
            // docs/design/self-room.md §7.2; decision mimid-1wgh.226.
            store.set_share_reads(config.self_room.share_reads);
            // The records in the agent's own database, so a sync's records
            // and its acknowledgement commit together (bead mimid-1vul.10).
            store.open_database().await?;
            if let Some(base) = &link_base {
                store.set_attachment_links(AttachmentLinks::new(token.link_key(), base.clone()));
            }
            let store = Arc::new(store);
            // Both write (purging revoked rows, the push tables): under a
            // turn.
            let turn = gate.turn().await;
            let credentials = Arc::new(logins.credentials(&tenant)?);
            // One subscription store per user for every front end that
            // pushes: the rows are keyed by front end, so IRC's
            // soju.im/webpush and JMAP's chatPush share it (bead
            // mimid-1wgh.99).
            let pushes = if pushing {
                Some(Arc::new(PushSubscriptions::open(&database, &tenant)?))
            } else {
                None
            };
            drop(turn);
            // One AgentChat over the user's store for both endpoints: the
            // plain one and, with `[jmap] listen_tls`, the TLS one. Each
            // gets its own Session and dispatcher, because their URLs
            // differ, but the account, its states and its push store are
            // one (bead mimid-e13m.6).
            let chat = if config.jmap.enabled && listener.is_some() {
                // `[jmap] vtc`: off by default, because this capability
                // hands out key material (decision mimid-1wgh.119). Off,
                // the VTC methods are not registered at all and the
                // Session does not name the capability.
                let mut options = Options::default();
                if config.jmap.vtc {
                    options.vtc = mimid_agent_jmap::VtcOptions::enabled();
                }
                // The system Chat's `passwords` and `password revoke` act
                // on the user's own credentials (bead mimid-7n7n.31).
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
            users.push(User {
                store,
                credentials,
                stream_wake,
                pushes,
                chat,
                changes: broadcast::channel(CHANGE_BUFFER).0,
            });
        }
        let stores: Arc<Vec<Arc<Store>>> =
            Arc::new(users.iter().map(|user| Arc::clone(&user.store)).collect());
        let (stop, stop_receiver) = watch::channel(false);
        // What the endpoints share: the request and upload limits are the
        // agent's rather than each listener's or each user's.
        let in_flight = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
        let uploads = Arc::new(Semaphore::new(MAX_CONCURRENT_UPLOAD));
        // docs/design/frontend-auth.md §6.6: with `source = "local-ca"`
        // the endpoint serves the CA setup page, built once here.
        let ca_page = match tls.as_ref().and_then(|tls| tls.local_ca()) {
            Some(ca) => Some(Arc::new(http::CaPage::new(ca, &config.tls_names())?)),
            None => None,
        };
        // docs/design/frontend-auth.md §4.6, decision A7: off unless
        // `[tailnet] identity = true`. Reading `status` now means a
        // tailscaled that cannot be reached is a start failure, rather
        // than the agent quietly serving the password rules while the
        // operator believes a node needs none.
        let tailnet = if config.tailnet.identity {
            Some(Arc::new(
                crate::tailnet::Tailnet::start(&config.tailnet, &config.state_dir).await?,
            ))
        } else {
            None
        };
        // What every front-end transport shares: one connection limit
        // and one set of instance names (decision mimid-1wgh.334 item 4).
        // The front-end protocol serves an agent of one user; with
        // several it answers every hello with a refusal (docs/design/
        // multi-user-agent.md §5; bead mimid-g7qi).
        let frontend = config.frontend.serves().then(|| {
            crate::frontend_socket::Shared::new(
                Arc::clone(&users[0].store),
                Arc::clone(&users[0].credentials),
                tailnet.clone(),
                users.len(),
            )
        });
        // `[frontend] websocket`: /mimid/frontend on its own TLS
        // listener and on the `[jmap] listen_tls` listener when that is
        // on, never the plain HTTP one (beads mimid-wmdj.1.14,
        // mimid-wmdj.1.15; decision mimid-1wgh.334 item 7 as Mark revised
        // it; decision mimid-1wgh.340 item 1).
        let frontend_ws = frontend
            .as_ref()
            .filter(|_| config.frontend.websocket.is_some());
        let endpoint_for = |base: &str, port: u16, names: Vec<String>, tls: bool| {
            let frontend = frontend_ws.filter(|_| tls).map(|shared| {
                crate::frontend_socket::WebSocketMount::new(
                    Arc::clone(shared),
                    config.allowed_origins.clone(),
                    port,
                    names.clone(),
                    stop_receiver.clone(),
                )
            });
            let mut endpoints = Vec::with_capacity(users.len());
            for user in &users {
                let jmap = match &user.chat {
                    Some(chat) => {
                        let push = chat.push_store().is_some();
                        let account = chat.account_id().clone();
                        let (session, _) = http::session(
                            base,
                            user.store.user(),
                            &account,
                            Some(chat.vtc_options()),
                            push,
                        )?;
                        Some(Jmap {
                            dispatcher: http::dispatcher(chat, &user.credentials, &account),
                            chat: Arc::clone(chat),
                            session,
                            capabilities: http::allowed_capabilities(
                                chat.vtc_options().enabled,
                                push,
                            ),
                        })
                    }
                    None => None,
                };
                endpoints.push(Arc::new(Endpoint {
                    credentials: Arc::clone(&user.credentials),
                    store: Arc::clone(&user.store),
                    stores: Arc::clone(&stores),
                    jmap,
                    in_flight: Arc::clone(&in_flight),
                    uploads: Arc::clone(&uploads),
                    changes: user.changes.clone(),
                    // The store's own: its write methods wake the loop too.
                    sync_now: Arc::clone(user.store.sync_wanted()),
                    stop: stop_receiver.clone(),
                    allowed_origins: config.allowed_origins.clone(),
                    local_ca: ca_page.clone(),
                    port,
                    names: names.clone(),
                    frontend: frontend.clone(),
                }));
            }
            // At least one user: start refuses none.
            Listener::new(Arc::clone(&logins), endpoints)
                .map(Arc::new)
                .ok_or_else(|| StartError::NoUsers {
                    path: database.clone(),
                })
        };
        let http = match listener {
            Some((listener, local_addr)) => Some(Http {
                endpoint: endpoint_for(
                    &format!("http://{local_addr}"),
                    local_addr.port(),
                    Vec::new(),
                    false,
                )?,
                listener,
                local_addr,
            }),
            // Config::check refuses JMAP on without listen.
            None => None,
        };
        // Config::check refuses [jmap] listen_tls without [tls], so the
        // certificate is here whenever the listener is.
        let https = match (tls_listener, &tls) {
            (Some((listener, local_addr)), Some(tls)) => {
                let (base, names) = https_endpoint(config.tls.as_ref(), local_addr);
                Some(Https {
                    endpoint: endpoint_for(&base, local_addr.port(), names, true)?,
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
                stores.to_vec(),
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
                    users
                        .iter()
                        .map(|user| (Arc::clone(&user.store), Arc::clone(&user.credentials)))
                        .collect(),
                    options,
                    Arc::clone(&logins),
                    tls.as_ref().map(|t| t.server_config()),
                )
                .await?;
                // §4.6: the rules are the daemon's (the `tailnet`
                // module); the front end only asks who a peer is.
                if let Some(tailnet) = &tailnet {
                    irc.enable_peer_identity(
                        Arc::clone(tailnet) as Arc<dyn mimid_agent_irc::PeerIdentity>
                    );
                }
                // §7.38: REHASH reads the file this configuration came
                // from. A configuration built in code has no file, so an
                // embedder and every test that builds one get the
                // REHASH that says there is nothing to read; which
                // settings can be taken and which cannot is the
                // `reload` module's, not the front end's.
                if let Some(reload) = &reload {
                    irc.enable_rehash(Arc::clone(reload) as Arc<dyn mimid_agent_irc::Reload>);
                }
                // client-survey.md §10 S4: push on by default, with its own
                // switch; each user's subscriptions in the agent's
                // database, the VAPID key the process's.
                if setting.webpush {
                    for user in &users {
                        if let Some(subscriptions) = &user.pushes {
                            irc.enable_web_push(Arc::clone(subscriptions)).await?;
                        }
                    }
                }
                Some(irc)
            }
            None => None,
        };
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
            tailnet: tailnet.is_some(),
            ca_bootstrap,
            tls,
            reload,
            users,
            logins,
            stop,
            sync_interval: config.sync_interval(),
            key_packages: config.key_packages,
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
    pub(crate) fn endpoint(&self) -> Option<&Arc<Endpoint>> {
        self.http.as_ref().and_then(|http| http.endpoint.first())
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

    /// The first user's credentials (see [`Daemon::store`]), over the
    /// checks every front end makes, with the outstanding WebSocket
    /// tickets (a test moves their clock).
    pub fn credentials(&self) -> &Arc<Credentials> {
        &self.users[0].credentials
    }

    /// The credential checks of the database, across users.
    #[must_use]
    pub fn logins(&self) -> &Arc<Logins> {
        &self.logins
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
    /// The HTTP listener's I/O error.
    pub async fn serve(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let jmap = self
            .http
            .as_ref()
            .and_then(|http| http.endpoint.first())
            .is_some_and(|endpoint| endpoint.jmap.is_some());
        tracing::info!(
            name: "agent_listening",
            listen = %self.local_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            listen_tls = %self.https_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            jmap,
            irc = self.irc.is_some(),
            irc_listen = %self.irc_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            irc_listen_tls = %self.irc_tls_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            // docs/design/frontend-auth.md §4.6: an operator reading the
            // log should see that a node can log in with no credential.
            tailnet = self.tailnet,
            ca_bootstrap = %self.ca_bootstrap_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            frontend_socket = %self.frontend_socket_path().map_or_else(|| "none".to_owned(), |p| p.display().to_string()),
            frontend_listen = %self.frontend_tcp_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            frontend_listen_tls = %self.frontend_tls_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            frontend_websocket = %self.frontend_websocket_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            frontend_websocket_jmap = self.https.as_ref().is_some_and(|https| https.endpoint.frontend.is_some()),
            users = self.users.len(),
            user = %self.users[0].store.user(),
            server_url = %self.server_url,
            "mimid-agent listening"
        );
        let stop = self.stop;
        // Set when the provider names another user (StopOnWrongUser).
        let wrong_user: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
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
        let first_store = Arc::clone(&self.users[0].store);
        let log_events = log_watch.as_mut().and_then(LogWatch::events).map(|events| {
            tokio::spawn(events.run(Arc::clone(first_store.sync_wanted()), stop.subscribe()))
        });
        // Per user (docs/design/multi-user-agent.md §5): the sync and
        // expiry loops, and the live stream's wake-ups (each Deliver,
        // Position or Changed, and each reconnection delay while the
        // stream is down, wakes the user's sync loop, which alone
        // receives: Store::sync). The log watch is the one user's, only
        // with a configuration that names its user.
        let mut runners = Vec::with_capacity(self.users.len());
        for user in &self.users {
            let hooks = RunnerHooks::new().after(Box::new(StopOnWrongUser {
                stop: stop.clone(),
                error: Arc::clone(&wrong_user),
            }) as Box<dyn AfterSync>);
            let hooks = match log_watch.take() {
                Some(watch) => hooks.before(Box::new(watch) as Box<dyn BeforeSync>),
                None => hooks,
            };
            runners.push(Runner::start(
                &user.store,
                RunnerOptions::new(self.sync_interval, self.key_packages)
                    .with_stream_wake(Some(Arc::clone(&user.stream_wake))),
                &stop.subscribe(),
                hooks,
            ));
        }
        let reload = self
            .tls
            .as_ref()
            .map(|tls| tokio::spawn(Arc::clone(tls).reload_loop(stop.subscribe())));
        let recheck = tokio::spawn(recheck_credentials(
            Arc::clone(&self.logins),
            stop.subscribe(),
        ));
        // Per user. Only the local EventSource streams, which are JMAP's,
        // read the ticks; chatPush delivery, when the user's chat has a
        // subscription store (bead mimid-1wgh.99), follows the same change
        // feed the EventSource does, and ends with `stop`.
        let mut feeds = Vec::new();
        let mut pushing = Vec::new();
        for user in &self.users {
            let Some(chat) = &user.chat else { continue };
            feeds.push(tokio::spawn(forward_feed(
                Arc::clone(&user.store),
                user.changes.clone(),
                stop.subscribe(),
            )));
            if chat.push_store().is_some() {
                pushing.push(tokio::spawn(mimid_agent_jmap::push::deliver(
                    Arc::clone(chat),
                    stop.subscribe(),
                )));
            }
        }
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
        // per-source slowdown and the logs of §7.
        let serving_tls = self.https.map(|https| {
            let mut stopping = stop.subscribe();
            let listener = crate::https::TlsListener::spawn(
                https.listener,
                https.local_addr,
                https.config,
                stop.subscribe(),
            );
            tokio::spawn(async move {
                axum::serve(
                    axum::serve::ListenerExt::tap_io(listener, |_| {}),
                    http::router(https.endpoint)
                        .into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move { stopped(&mut stopping).await })
                .await
            })
        });
        // The CA bootstrap listener: plain HTTP, the three CA paths and a
        // 404 on everything else (decision mimid-1wgh.127).
        let serving_ca = self.ca_bootstrap.map(|(listener, _, page)| {
            let mut stopping = stop.subscribe();
            tokio::spawn(async move {
                axum::serve(listener, http::ca_router(page))
                    .with_graceful_shutdown(async move { stopped(&mut stopping).await })
                    .await
            })
        });
        let served = match self.http {
            Some(http) => {
                let mut stopping = stop.subscribe();
                axum::serve(
                    crate::tcp::plain(http.listener),
                    http::router(http.endpoint).into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move { stopped(&mut stopping).await })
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
        for runner in runners {
            runner.join().await;
        }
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
        let per_user = pushing
            .into_iter()
            .map(|task| ("chatPush delivery", Some(task)))
            .chain(feeds.into_iter().map(|task| ("feed", Some(task))));
        for (name, task) in [
            ("credential recheck", Some(recheck)),
            ("certificate reload", reload),
            ("did:webvh log watch", log_events),
            ("IRC front end", irc),
            ("front-end socket", frontend_socket),
            ("front-end TCP listeners", frontend_net),
        ]
        .into_iter()
        .chain(per_user)
        {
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
        // §5): releasing it through any store releases it.
        first_store.state_lock().release();
        tracing::info!(name: "agent_stopped", "mimid-agent stopped");
        let wrong_user = wrong_user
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

/// Stops the daemon when a sync fails because the provider names another
/// user for the token ([`AgentError::WrongUser`]): the live stream has
/// closed for good (docs/design/purple-mimi.md §7.2), and an agent
/// started from its saved hello (bead mimid-7n7n.18) learns it only at
/// its first connection. [`Daemon::serve`] then returns the error, as
/// [`Daemon::start`] would have.
///
/// One exception to the sync loop's "failures are retried": this one
/// cannot succeed, and serving local history under it would hide it.
struct StopOnWrongUser {
    stop: watch::Sender<bool>,
    error: Arc<std::sync::Mutex<Option<String>>>,
}

impl AfterSync for StopOnWrongUser {
    fn after_sync<'a>(
        &'a mut self,
        _store: &'a mimid_agent_store::Store,
        outcome: Result<&'a SyncReport, &'a SyncError>,
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if let Err(SyncError::Agent(error @ AgentError::WrongUser { .. })) = outcome {
                tracing::error!(
                    name: "agent_stopping_wrong_user",
                    error = error as &dyn std::error::Error,
                    "the provider names another user for the token; stopping"
                );
                *self
                    .error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error.to_string());
                self.stop.send_replace(true);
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

/// The trimmed contents of the server token file.
pub(crate) fn read_server_token(path: &std::path::Path) -> Result<String, StartError> {
    let text = std::fs::read_to_string(path).map_err(|source| StartError::ServerToken {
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
