//! A front end's side of the protocol between the mimid agent and a
//! front end that runs as its own program
//! (docs/design/agent-frontend-protocol.md; decision mimid-1wgh.173;
//! beads mimid-wmdj.1.4, mimid-wmdj.1.10): a connection to the agent
//! over any of its transports ([`Transport`]: its Unix socket, plain TCP
//! on loopback, TLS, or a WebSocket), a mirror of the records, and
//! mimid-agent-store's [`StoreApi`] and [`Authenticator`] over it, so
//! that a front end's code reads as it does inside the agent's process.
//!
//! [`StoreApi`]: mimid_agent_store::api::StoreApi
//! [`Authenticator`]: mimid_agent_store::api::Authenticator
//!
//! # What it does
//!
//! [`Client::connect`] connects to the agent, says `FrontEndHello` with
//! the front end's credential (the agent token or an app password,
//! decision mimid-1wgh.264), loads the records into the mirror (`Load`),
//! and follows the change feed from the number the load gave
//! (`Subscribe`). Each record arrives as the image of its serde JSON form
//! and is typed back with mimid-agent-store's own record types (decision
//! mimid-1wgh.261, D1), so the mirror is a
//! [`mimid_agent_store::State`] holding what the agent's holds, less
//! `ext`, the user's self room and what is no record (the agent's
//! indexes of its own sync, its tombstones, its queues).
//!
//! What a front end reads (the state, history, the change feed, the
//! counts) is answered from the mirror; what writes or needs the agent is
//! a request, matched to its answer by id, at most
//! [`mimid_frontend::flow::MAX_OUTSTANDING`] outstanding (one more waits
//! for a place).
//!
//! The mirror's changes are published to the front end under the client's
//! own sequence numbers ([`StoreApi::subscribe`],
//! [`StoreApi::changes_since`]), after [`ChangeHook::on_changes`] has seen
//! them: that hook is what replaces the in-process
//! [`mimid_agent_store::Frontend::before_save`], a front end's chance to
//! name what it has not named before any of its users is shown it. It
//! keeps its names in its own database, not in the records (note §3.3
//! item 1).
//!
//! The reader hands `Changed` frames to that hook through a queue of at
//! most [`mimid_agent_store::feed::MAX_LOGGED_CHANGES`], the agent feed's
//! own log size. A hook that holds the client while more than that many
//! frames arrive overflows the queue: the reader stops and ends the
//! connection, and the client loads the mirror anew on the next one
//! before following the feed. That is the same recovery as the agent's
//! `TooOld`, taken before the client can fall further behind, rather
//! than an unbounded queue or a lost change (bead mimid-hehk.298).
//!
//! [`StoreApi::subscribe`]: mimid_agent_store::api::StoreApi::subscribe
//! [`StoreApi::changes_since`]: mimid_agent_store::api::StoreApi::changes_since
//!
//! # When the agent is down
//!
//! Decision mimid-1wgh.267 (D7), as built:
//!
//! - The front end keeps its users connected: nothing here ends it.
//! - Reads are served from the mirror as it was last.
//! - Every write is refused at once with one fixed text,
//!   [`mimid_agent_store::api::AGENT_DOWN`], as
//!   [`mimid_agent_store::api::RemoteError::AgentDown`]. Nothing is
//!   queued: the agent's outbox stays the only queue. A write whose
//!   connection ends after it was sent and before its answer is
//!   [`mimid_agent_store::api::RemoteError::Lost`]: it may have been done.
//! - `ping` answers at once, so a front end's keepalive does not drop its
//!   users for the agent's absence.
//! - The client connects again after [`RECONNECT_MIN`], doubling the wait
//!   after each failure up to [`RECONNECT_MAX`], and back to the least
//!   once a connection is made.
//! - On the agent's same run (`boot`) it resumes the feed where the mirror
//!   stands; on a new run, or if the feed no longer reaches back, it loads
//!   the mirror anew. A reload leaves a gap in the client's own numbers,
//!   so a subscriber that read before it gets
//!   [`mimid_agent_store::TooOld`] and shows what it shows again, and
//!   [`ChangeHook::on_reload`] runs first.
//!
//! [`Client::status`] says which, for a front end that tells its users.
//!
//! # Limitations
//!
//! - TLS is whatever the caller's rustls `ClientConfig` says: this crate
//!   brings no trust store of its own. A WebSocket goes straight to the
//!   agent's listener, through no HTTP proxy, and only as `wss:`, the
//!   one form the agent serves. Its `Origin` is the caller's to name.
//! - The first connection must succeed: [`Client::connect`] fails rather
//!   than waiting for an agent that is not there.
//! - Every attempt to connect is bounded by [`OPEN_TIMEOUT`], and every
//!   request by [`REQUEST_TIMEOUT`]: an agent that accepts and then says
//!   nothing fails the attempt rather than leaving it to the operating
//!   system's TCP timeout (bead mimid-hehk.189).
//! - A connection that has carried no frame from the agent for
//!   [`IDLE_PING_AFTER`] is sent a `Ping`; if no frame at all comes back
//!   within [`IDLE_PONG_TIMEOUT`] it is ended and the client reconnects, so
//!   a peer that vanished without a FIN is not left `Up` (bead
//!   mimid-hehk.189). The `Ping` is the protocol's own (decision
//!   mimid-1wgh.270), and the agent answers it only once it has taken its
//!   lock, so an operation that holds that lock for longer than
//!   [`IDLE_PONG_TIMEOUT`] can look like a dead peer. Any frame counts as
//!   the answer, not only the `Ping`'s.
//! - An overflowing change queue ends the connection at once, but the
//!   reload waits for the running [`ChangeHook`] future to return: the
//!   client cannot cancel the front end's hook. Until then no more frames
//!   are read, so the queue and the mirror stay bounded.
//! - A load whose connection ends after `Load` but before its
//!   `Subscribe` is answered is not announced: [`ChangeHook::on_reload`]
//!   does not run and no tick is sent for it. The next connection loads
//!   again, even on the same `boot`, so the state the subscribers are
//!   shown is the one the hook saw; a reload whose hook has run and
//!   whose tick has been sent is not replayed (bead mimid-hehk.181).
//! - The user's own DID is no record, so [`StoreApi::did_of`] answers it
//!   `None`; other users' come from their person records
//!   (decision mimid-1wgh.286).
//! - `send_call` has no request in the protocol; it is refused with
//!   [`mimid_agent_store::api::RemoteError::NotOverTheSocket`]. A front
//!   end sends a call link as the `Service` command
//!   `call <room URI> <url> [<description>]` instead (bead
//!   mimid-1wgh.138.14), as mimid-irc does for `*mimid call` (bead
//!   mimid-1wgh.138.21).
//! - A record an action's answer carries is put in the mirror only if
//!   none of its key is there (so the front end finds what it made at
//!   once); a record already there is left for the change feed, which
//!   may bring it a little later than the answer. Nor is one put back
//!   when the connection task has since applied its deletion (bead
//!   mimid-hehk.201): the mirror keeps a bounded number of recent
//!   deletions, and a full load clears them. An action older than that
//!   history leaves its absent record for the change feed.
//! - `Load`, every reload, and a removal in a batch of changes rebuild the
//!   mirror's indexes over every record.
//! - The room catalogue comes as `Catalogue` records into the state's
//!   catalogue (decision mimid-1wgh.345), checked by the catalogue's own
//!   rules (`Catalogue::put`): one that breaks them is left out and
//!   logged. A look-up, a forgotten catalogue room and a room created
//!   with its access, which `StoreApi` does not carry, are
//!   [`Client::lookup_room`], [`Client::forget_catalogue_room`] and
//!   [`Client::create_room_with`].
//! - A record the agent sent only as a stub, too large for a frame
//!   (decision mimid-1wgh.275 item 4), is in neither the state nor a
//!   history page;
//!   [`StoreApi::too_large`](mimid_agent_store::api::StoreApi::too_large)
//!   gives its size and room. One the mirror held whole before is kept
//!   as it was (decision mimid-1wgh.330).
//! - Revocations are told for the credentials the agent checked on the
//!   current connection; after a reconnection, a credential checked on
//!   an earlier one is not watched by the agent until it is checked
//!   again (decision mimid-1wgh.286), by a login or by
//!   [`Client::credential_active`] (decision mimid-1wgh.382), which a
//!   front end calls at each connection for what it keeps per credential.
//! - The client says version 3 and, refused `unsupportedVersion`,
//!   tries each older version down to 1, logging once when it reaches
//!   version 1 (`frontend_client_old_agent`), which has no
//!   [`Client::credential_active`]; a version 2 agent keeps it.
//! - The per-source limiter of failed logins is the agent's: the trait's
//!   `check_plain` and `scram_start` give it no source, and count against
//!   the socket's own; [`Client::check_plain_from`] and
//!   [`Client::scram_start_from`] name one. [`Authenticator::limiter`] is
//!   a limiter of this process, for the front end's own count of
//!   connections not logged in.
//!
//! [`StoreApi::did_of`]: mimid_agent_store::api::StoreApi::did_of
//! [`Authenticator::limiter`]: mimid_agent_store::api::Authenticator::limiter

#![forbid(unsafe_code)]

mod api;
mod link;
mod mirror;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use mimid_agent_store::api::{ApiFuture, RemoteError};
use mimid_agent_store::credentials::limits::Limiter;
use mimid_agent_store::{Boot, Change, State};
use mimid_frontend::{AgentHello, AgentMessage, OLDEST_VERSION, Op, Payload, Secret, VERSION};
use tokio::sync::{broadcast, mpsc, watch};

use crate::link::{CHANGE_QUEUE, Call, Link, Pushed};
use crate::mirror::LocalFeed;

/// How long the client waits before it connects again after the
/// connection to the agent ended (decision mimid-1wgh.267, D7). INVENTED,
/// NOT FROM SPEC.
pub const RECONNECT_MIN: Duration = Duration::from_secs(1);

/// The longest the client waits between two attempts to connect: the
/// wait doubles from [`RECONNECT_MIN`] after each failure and stops here
/// (decision mimid-1wgh.267, D7). INVENTED, NOT FROM SPEC.
pub const RECONNECT_MAX: Duration = Duration::from_secs(30);

/// How many times one connection loads the records again when the
/// `Subscribe` after a `Load` is answered `TooOld` (the feed moved more
/// than its log keeps while the load was read), before it gives the
/// connection up and connects again later. The last load is then still
/// owed, so the next connection loads again (bead mimid-hehk.181).
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.286).
pub const MAX_RELOADS: usize = 3;

/// How long connecting and the hello together may take before the
/// attempt is given up (bead mimid-hehk.189). INVENTED, NOT FROM SPEC.
///
/// The agent lets a front end [`mimid_frontend::flow::HELLO_TIMEOUT`]
/// (10 s) to send its hello once accepted; a client lets the agent the
/// same for its answer, and the rest of the 30 s is for the transport's
/// connect and, over TLS or a WebSocket, its handshake on a routed
/// path. Without this an agent that accepts and says nothing leaves
/// [`Client::connect`], and every reconnect, waiting for the operating
/// system's TCP timeout.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a request may go unanswered before its caller is told the
/// connection was lost (bead mimid-hehk.189). INVENTED, NOT FROM SPEC.
///
/// The longest ordinary request is a `Send` with attachments: the agent
/// uploads them, each through its provider's 30 s request timeout, and
/// then holds its lock across the provider's submit, another 30 s. Five
/// minutes covers a full set of them and the MLS and store work around
/// them, and is a backstop for a peer that answers liveness probes but
/// never the request at hand.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long a connection may carry no frame from the agent before the
/// client sends a `Ping` (bead mimid-hehk.189). INVENTED, NOT FROM SPEC.
///
/// Half a minute is under the point at which deployed NATs and load
/// balancers reap an idle TCP connection, as mimid-live's `PING_AFTER`,
/// and short enough that a dead peer is noticed within
/// [`IDLE_PING_AFTER`] plus [`IDLE_PONG_TIMEOUT`].
pub const IDLE_PING_AFTER: Duration = Duration::from_secs(30);

/// How long the client waits for any frame from the agent after it sent
/// a `Ping` before it declares the connection dead (bead
/// mimid-hehk.189). INVENTED, NOT FROM SPEC.
///
/// A `Ping` is answered only once the agent has taken its lock (decision
/// mimid-1wgh.270), and a send may hold that lock across the provider's
/// 30 s submit, so this is twice that: a busy agent is not mistaken for
/// a dead one.
pub const IDLE_PONG_TIMEOUT: Duration = Duration::from_secs(60);

/// The most `Changed` frames applied to the mirror as one batch, so one
/// call of [`ChangeHook::on_changes`] and one wake of the subscribers.
/// INVENTED, NOT FROM SPEC.
pub const MAX_BATCH: usize = 256;

/// How the client reaches the agent (docs/design/agent-frontend-protocol.md
/// §4; bead mimid-wmdj.1.10). Over every transport the hello's
/// credential is checked the same way.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Transport {
    /// The agent's Unix socket (`[frontend] enabled`), at
    /// `<state_dir>/frontend.sock` ([`mimid_frontend::flow::SOCKET_NAME`])
    /// or the configured `path`.
    Unix(PathBuf),
    /// Plain TCP (`[frontend] listen`), which the agent serves on
    /// loopback only.
    Tcp(SocketAddr),
    /// TLS (`[frontend] listen_tls`).
    Tls {
        /// `host:port` to connect to.
        address: String,
        /// The name the agent's certificate must have.
        server_name: tokio_rustls::rustls::pki_types::ServerName<'static>,
        /// The trust anchors and the rest of the TLS settings.
        config: Arc<tokio_rustls::rustls::ClientConfig>,
    },
    /// A WebSocket (`[frontend] websocket`): a `wss:` URL on the
    /// agent's WebSocket listener or its `[jmap] listen_tls` listener,
    /// the two that serve it; its path is `/mimid/frontend` (decision
    /// mimid-1wgh.334 item 7 as Mark revised it).
    WebSocket {
        /// The URL, `wss:`.
        url: String,
        /// The TLS settings.
        tls: Arc<tokio_rustls::rustls::ClientConfig>,
        /// The `Origin` the upgrade sends, which must be one of the
        /// agent's `allowed_origins` (decision mimid-1wgh.334 item 5).
        origin: String,
    },
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unix(path) => write!(f, "{}", path.display()),
            Self::Tcp(addr) => write!(f, "tcp://{addr}"),
            Self::Tls { address, .. } => write!(f, "tls://{address}"),
            Self::WebSocket { url, .. } => f.write_str(url),
        }
    }
}

/// Where the agent is and who the front end is.
#[derive(Debug, Clone)]
pub struct Config {
    transport: Transport,
    front_end: String,
    instance: String,
    credential: Secret,
}

impl Config {
    /// The agent's Unix socket at `socket` (`<state_dir>/frontend.sock`,
    /// [`mimid_frontend::flow::SOCKET_NAME`]), for a front end of kind
    /// `front_end` (`irc`, `xmpp`) named `instance`, one connection per
    /// instance (decision mimid-1wgh.266), presenting `credential`: the
    /// agent token or an app password (decision mimid-1wgh.264). Its
    /// `Debug` output does not show the credential.
    #[must_use]
    pub fn new(
        socket: impl Into<PathBuf>,
        front_end: impl Into<String>,
        instance: impl Into<String>,
        credential: Vec<u8>,
    ) -> Self {
        Self::over(
            Transport::Unix(socket.into()),
            front_end,
            instance,
            credential,
        )
    }

    /// As [`Config::new`], over `transport`.
    #[must_use]
    pub fn over(
        transport: Transport,
        front_end: impl Into<String>,
        instance: impl Into<String>,
        credential: Vec<u8>,
    ) -> Self {
        Self {
            transport,
            front_end: front_end.into(),
            instance: instance.into(),
            credential: Secret::new(credential),
        }
    }

    /// The Unix socket's path; `None` over another transport.
    #[must_use]
    pub fn socket(&self) -> Option<&Path> {
        match &self.transport {
            Transport::Unix(path) => Some(path),
            _ => None,
        }
    }

    /// How the client reaches the agent.
    #[must_use]
    pub fn transport(&self) -> &Transport {
        &self.transport
    }
}

/// Whether the client is connected to the agent ([`Client::status`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Status {
    /// Connected, the mirror loaded and following the feed of the agent's
    /// run `boot`.
    Up {
        /// The agent's boot id (decision mimid-1wgh.263).
        boot: Boot,
    },
    /// Not connected: reads come from the mirror as it was last, writes
    /// are refused (D7).
    Down,
}

/// Why [`Client::connect`] failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectError {
    /// The socket could not be connected to: no agent, or no socket.
    #[error("cannot connect to the agent's socket {}", path.display())]
    Socket {
        /// The socket's path.
        path: PathBuf,
        /// The failure.
        #[source]
        source: std::io::Error,
    },
    /// A TCP or TLS connection could not be made: no agent, no listener,
    /// or a TLS handshake that failed (a certificate not trusted).
    #[error("cannot connect to the agent at {endpoint}")]
    Connect {
        /// The transport, as [`Transport`]'s `Display` writes it.
        endpoint: String,
        /// The failure.
        #[source]
        source: std::io::Error,
    },
    /// The WebSocket upgrade failed: `status` is the agent's HTTP answer
    /// when it gave one (`421` for a Host it does not answer to, `403`
    /// for an `Origin` it does not allow, `404` where it serves no
    /// WebSocket).
    #[error("the WebSocket to the agent at {endpoint} failed: {text}{}", status.map(|s| format!(" ({s})")).unwrap_or_default())]
    WebSocket {
        /// The URL.
        endpoint: String,
        /// The HTTP status of a refusal.
        status: Option<u16>,
        /// What went wrong.
        text: String,
    },
    /// The agent refused the hello: `unauthorized` for a wrong
    /// credential, `busy` for an instance connected already,
    /// `unsupportedVersion`, `rateLimited`.
    #[error("the agent refused the hello: {code}{}", text.as_deref().map(|t| format!(": {t}")).unwrap_or_default())]
    Refused {
        /// The error code's wire name.
        code: String,
        /// The agent's text.
        text: Option<String>,
    },
    /// The agent at the socket serves another user than the mirror's.
    #[error("the agent's socket serves {got}, not {expected}")]
    WrongUser {
        /// The mirror's user.
        expected: String,
        /// The hello's.
        got: String,
    },
    /// The agent answered outside the protocol.
    #[error("the agent did not follow the protocol: {0}")]
    Protocol(String),
    /// The load or the subscription failed.
    #[error(transparent)]
    Remote(#[from] RemoteError),
}

/// What a front end runs as the mirror changes: the out-of-process
/// counterpart of [`mimid_agent_store::Frontend::before_save`]. Its
/// future runs before the subscribers are woken, so a front end can name
/// a new room or person in its own database before any user of its is
/// shown it.
pub trait ChangeHook: Send + Sync {
    /// The mirror has applied `changes`, a batch of the feed in order;
    /// the records are in [`Client`]'s state as they are now.
    fn on_changes<'a>(&'a self, client: &'a Client, changes: &'a [Change]) -> ApiFuture<'a, ()>;

    /// The mirror was loaded anew (the first load, a new run of the
    /// agent, or a feed that no longer reached back): any record may have
    /// come, gone or changed, and no change says which. `loaded` holds
    /// the keys that load sent. It runs only after a `Load` that ended
    /// with `Loaded` and whose `Subscribe` was answered: a connection
    /// that ends before the answer runs nothing, and the next connection
    /// loads again (bead mimid-hehk.181). None by default.
    fn on_reload<'a>(&'a self, client: &'a Client, loaded: &'a LoadedKeys) -> ApiFuture<'a, ()> {
        let _ = (client, loaded);
        Box::pin(std::future::ready(()))
    }
}

/// The keys of the people, rooms and catalogue rooms one `Load` sent,
/// complete since it ended with `Loaded`: what a front end that keeps
/// something per record in a store of its own prunes that store against
/// (bead mimid-wmdj.1.12). A record sent as a stub counts, as does a
/// catalogue room the mirror's catalogue refused: the agent holds both.
/// INVENTED, NOT FROM SPEC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoadedKeys {
    /// The people's record keys.
    pub people: BTreeSet<String>,
    /// The rooms' record keys.
    pub rooms: BTreeSet<String>,
    /// The catalogue rooms' URIs, as the agent sent them.
    pub catalogue: BTreeSet<String>,
    /// How many Person, Room or Catalogue images this build could not
    /// read, so whose keys are not here.
    pub unreadable: usize,
}

impl LoadedKeys {
    /// Whether every person, room and catalogue room the load sent has
    /// its key here: a front end prunes nothing against keys that are
    /// not.
    #[must_use]
    pub fn is_whole(&self) -> bool {
        self.unreadable == 0
    }

    /// Notes the key of a record of `record_type`, if it is one of the
    /// three kept.
    pub(crate) fn note(&mut self, record_type: mimid_frontend::RecordType, key: &str) {
        use mimid_frontend::RecordType as T;
        let set = match record_type {
            T::Person => &mut self.people,
            T::Room => &mut self.rooms,
            T::Catalogue => &mut self.catalogue,
            _ => return,
        };
        set.insert(key.to_owned());
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What every [`Client`] handle and the connection task share.
struct Shared {
    config: Config,
    user: String,
    state: Mutex<State>,
    /// The records the agent sent only as stubs; locked after `state`,
    /// and changed with it (decision mimid-1wgh.330).
    stubs: Mutex<mirror::Stubs>,
    /// What the connection task has deleted, for an action's late
    /// answer (bead mimid-hehk.201); locked after `state`.
    deletions: Mutex<mirror::Deletions>,
    feed: Mutex<LocalFeed>,
    ticks: broadcast::Sender<u64>,
    /// The connection, while there is one.
    link: Mutex<Option<Arc<Link>>>,
    status: watch::Sender<Status>,
    keys: Mutex<ulid::Generator>,
    hook: Option<Arc<dyn ChangeHook>>,
    /// The credentials the agent said were revoked, pushed or answered
    /// so (`Client::credential_active`).
    revoked: Mutex<BTreeSet<i64>>,
    /// The credentials whose logins were taken since this client was
    /// made (`Authenticator::first_use`).
    used_this_run: Mutex<BTreeSet<i64>>,
    /// Whether an agent of an older version was logged.
    told_old: AtomicBool,
    credential_changes: watch::Sender<u64>,
    limiter: Arc<Limiter>,
    /// The agent's run and the feed number the mirror stands at, once the
    /// load is announced: set after the hook and the subscribers' tick
    /// (bead mimid-hehk.181).
    at: Mutex<Option<(Boot, u64)>>,
    /// Whether the next connection must load the mirror anew before it
    /// follows the feed: a load whose `Subscribe` was never answered left
    /// state nobody was told about (bead mimid-hehk.181), or the reader's
    /// bounded change queue overflowed and its frames were not applied
    /// (bead mimid-hehk.298). Either way resuming `at` would show
    /// subscribers something other than what the hook saw.
    reload_owed: AtomicBool,
    /// Whether a load has been announced: a later one is a reload.
    loaded: AtomicBool,
    generation: AtomicU64,
    stop: watch::Sender<bool>,
}

impl Shared {
    fn link(&self) -> Option<Arc<Link>> {
        lock(&self.link)
            .as_ref()
            .filter(|link| !link.is_closed())
            .cloned()
    }
}

/// Stops the connection task when the last [`Client`] a caller holds is
/// dropped.
struct Owner {
    shared: Arc<Shared>,
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.shared.stop.send_replace(true);
        if let Some(link) = lock(&self.shared.link).take() {
            link.close();
        }
    }
}

/// A front end's connection to the agent: the mirror, and
/// [`mimid_agent_store::api::StoreApi`] and
/// [`mimid_agent_store::api::Authenticator`] over the socket. Cheap to
/// clone; the connection ends when the last clone is dropped.
#[derive(Clone)]
pub struct Client {
    shared: Arc<Shared>,
    /// `None` in the handle the connection task gives the hook, which
    /// must not keep the connection open by itself.
    _owner: Option<Arc<Owner>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("user", &self.shared.user)
            .field("status", &*self.shared.status.borrow())
            .finish_non_exhaustive()
    }
}

/// One connection past its hello, the mirror following its feed.
struct Session {
    link: Arc<Link>,
    pushed: Pushed,
    subscription: Call,
    boot: Boot,
}

impl Client {
    /// Connects to the agent, loads the mirror and follows the feed; then
    /// keeps doing so, reconnecting as D7 has it, until the last clone is
    /// dropped. `hook` sees every change, and every reload, before the
    /// subscribers do.
    ///
    /// # Errors
    ///
    /// [`ConnectError`] if the first connection, its hello, load or
    /// subscription fails.
    pub async fn connect(
        config: Config,
        hook: Option<Arc<dyn ChangeHook>>,
    ) -> Result<Self, ConnectError> {
        let told_old = AtomicBool::new(false);
        let (link, hello, pushed) = open(&config, 1, &told_old).await?;
        let (ticks, _) = broadcast::channel(16);
        let (status, _) = watch::channel(Status::Down);
        let (credential_changes, _) = watch::channel(0);
        let (stop, _) = watch::channel(false);
        let shared = Arc::new(Shared {
            config,
            user: hello.user.clone(),
            state: Mutex::new(State::new(hello.user.clone())),
            stubs: Mutex::default(),
            deletions: Mutex::default(),
            feed: Mutex::default(),
            ticks,
            link: Mutex::new(None),
            status,
            keys: Mutex::new(ulid::Generator::new()),
            hook,
            revoked: Mutex::default(),
            used_this_run: Mutex::default(),
            told_old,
            credential_changes,
            limiter: Arc::new(Limiter::new()),
            at: Mutex::new(None),
            reload_owed: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
            generation: AtomicU64::new(1),
            stop,
        });
        let session = begin(&shared, link, &hello, pushed).await?;
        tracing::info!(
            name: "frontend_client_connected",
            front_end = %shared.config.front_end,
            instance = %shared.config.instance,
            "connected to the agent's front-end socket"
        );
        tokio::spawn(run(Arc::clone(&shared), session));
        Ok(Self {
            _owner: Some(Arc::new(Owner {
                shared: Arc::clone(&shared),
            })),
            shared,
        })
    }

    /// Whether the client is connected; it changes as the connection
    /// comes and goes, for a front end that tells its users (D7).
    #[must_use]
    pub fn status(&self) -> watch::Receiver<Status> {
        self.shared.status.subscribe()
    }

    /// The agent's run the mirror follows, or `None` while down.
    #[must_use]
    pub fn boot(&self) -> Option<Boot> {
        match *self.shared.status.borrow() {
            Status::Up { boot } => Some(boot),
            Status::Down => None,
        }
    }

    /// Sends `op` and returns its answer's result as it came: for the
    /// requests [`mimid_agent_store::api::StoreApi`] has no method for
    /// (`ForgetRoom`, `Edit`, `Consents` and the rest of the note's
    /// §4.3), read with [`mimid_frontend::result`].
    ///
    /// # Errors
    ///
    /// [`RemoteError`]: [`RemoteError::AgentDown`] at once while down
    /// (D7), the agent's refusal, or the connection lost.
    pub async fn request(&self, op: Op) -> Result<Option<Payload>, RemoteError> {
        let link = self.shared.link().ok_or(RemoteError::AgentDown)?;
        link.request(op).await
    }

    fn hook_handle(shared: &Arc<Shared>) -> Self {
        Self {
            shared: Arc::clone(shared),
            _owner: None,
        }
    }
}

/// After the hello: resumes the feed where the mirror stands if the agent
/// is on the same run, and otherwise loads the mirror anew.
async fn begin(
    shared: &Arc<Shared>,
    link: Link,
    hello: &AgentHello,
    mut pushed: Pushed,
) -> Result<Session, ConnectError> {
    if hello.user != shared.user {
        return Err(ConnectError::WrongUser {
            expected: shared.user.clone(),
            got: hello.user.clone(),
        });
    }
    let link = Arc::new(link);
    *lock(&shared.link) = Some(Arc::clone(&link));
    let saved = *lock(&shared.at);
    // A load whose Subscribe was never answered swapped the mirror but
    // told no one, and an overflow ended the connection with changes
    // unapplied: either way resuming `at` would leave the subscribers
    // with a mirror that is not the state they were shown (beads
    // mimid-hehk.181, mimid-hehk.298).
    let owed = shared.reload_owed.load(Ordering::SeqCst);
    let resumed = match saved {
        Some((boot, seq)) if !owed && boot == hello.boot => link.subscribe(seq).await?,
        _ => None,
    };
    let subscription = match resumed {
        Some(call) => {
            tracing::debug!("resumed the agent's feed where the mirror stood");
            call
        }
        None => reload(shared, &link, hello.boot, &mut pushed).await?,
    };
    shared.status.send_replace(Status::Up { boot: hello.boot });
    Ok(Session {
        link,
        pushed,
        subscription,
        boot: hello.boot,
    })
}

/// Loads the mirror anew on `link` and subscribes from the number the
/// load gave.
async fn reload(
    shared: &Arc<Shared>,
    link: &Link,
    boot: Boot,
    pushed: &mut Pushed,
) -> Result<Call, RemoteError> {
    for _ in 0..MAX_RELOADS {
        // What the agent sent before it said TooOld is older than what
        // the load reads.
        while pushed.changes.try_recv().is_ok() {}
        let (records, seq) = link.load().await?;
        let count = records.len();
        let (state, stubs, unreadable, keys) = mirror::load(&shared.user, &records);
        if unreadable > 0 {
            tracing::warn!(
                name: "frontend_client_record_unreadable",
                unreadable,
                "records the agent sent are not this build's and are left out of the mirror"
            );
        }
        {
            let mut held = lock(&shared.state);
            *held = state;
            *lock(&shared.stubs) = stubs;
            // The loaded state is authoritative: an action sent before
            // this load adopts nothing into it (bead mimid-hehk.201).
            lock(&shared.deletions).reload();
            // The mirror holds the load, but no one has been told. If
            // the connection ends before the Subscribe below is
            // answered, the next connection loads again: resuming `at`
            // would leave on_reload unrun and the subscribers asleep
            // for this state (bead mimid-hehk.181).
            shared.reload_owed.store(true, Ordering::SeqCst);
        }
        let Some(subscription) = link.subscribe(seq).await? else {
            continue;
        };
        tracing::info!(
            name: "frontend_client_loaded",
            records = count,
            "the mirror of the agent's records was loaded"
        );
        if let Some(hook) = &shared.hook {
            hook.on_reload(&Client::hook_handle(shared), &keys).await;
        }
        // The hook sees the feed as it was; only then does the reload
        // leave its gap, and the tick that follows is what makes the
        // subscribers look again (decision mimid-1wgh.286 item 4).
        let last = if shared.loaded.swap(true, Ordering::SeqCst) {
            lock(&shared.feed).gap()
        } else {
            lock(&shared.feed).last()
        };
        let _ = shared.ticks.send(last);
        // The state the mirror stands at now: committed after the hook,
        // so a reconnect that finds it can resume (bead mimid-hehk.181).
        *lock(&shared.at) = Some((boot, seq));
        shared.reload_owed.store(false, Ordering::SeqCst);
        return Ok(subscription);
    }
    Err(RemoteError::BadAnswer(format!(
        "the feed moved past {MAX_RELOADS} loads in a row"
    )))
}

/// Applies `first` and the `Changed` frames queued behind it, up to
/// [`MAX_BATCH`], then runs the hook and wakes the subscribers.
async fn apply_batch(
    shared: &Arc<Shared>,
    first: mimid_frontend::Changed,
    queued: &mut mpsc::Receiver<mimid_frontend::Changed>,
) {
    let mut batch = vec![first];
    while batch.len() < MAX_BATCH {
        match queued.try_recv() {
            Ok(changed) => batch.push(changed),
            Err(_) => break,
        }
    }
    let changes: Vec<Change> = {
        let mut state = lock(&shared.state);
        let mut stubs = lock(&shared.stubs);
        let mut removed = mirror::Removals::default();
        let mut reindex = false;
        let mut changes = Vec::with_capacity(batch.len());
        for changed in &batch {
            reindex |= mirror::apply_tracked(&mut state, &mut stubs, changed, &mut removed);
            changes.extend(mirror::store_change(&changed.change));
        }
        if reindex {
            state.reindex();
        }
        // Under the state lock, so an adopt that sees the deletion also
        // sees the state it left (bead mimid-hehk.201).
        lock(&shared.deletions).note(removed);
        changes
    };
    if let Some(last) = batch.last()
        && let Some((_, seq)) = lock(&shared.at).as_mut()
    {
        *seq = last.seq;
    }
    if let Some(hook) = &shared.hook {
        hook.on_changes(&Client::hook_handle(shared), &changes)
            .await;
    }
    let last = lock(&shared.feed).publish(changes);
    if let Some(last) = last {
        let _ = shared.ticks.send(last);
    }
}

/// Notes that the agent revoked credential `id`, and wakes the front
/// end's users of it.
fn note_revoked(shared: &Arc<Shared>, id: i64) {
    lock(&shared.revoked).insert(id);
    shared.credential_changes.send_modify(|n| *n += 1);
}

/// Applies every revocation the reader has queued.
///
/// A channel yields its queued frames before its `None`, so the end of
/// one pushed channel can leave revocations queued on the other
/// (bead mimid-hehk.195).
fn drain_revocations(
    shared: &Arc<Shared>,
    revoked: &mut tokio::sync::mpsc::UnboundedReceiver<i64>,
) {
    while let Ok(id) = revoked.try_recv() {
        note_revoked(shared, id);
    }
}

/// Follows `session` until its connection ends or the client stops.
async fn serve(shared: &Arc<Shared>, session: &mut Session, stop: &mut watch::Receiver<bool>) {
    // The reader routes a `CredentialRevoked` and then ends, which
    // closes both pushed channels together: the revocation can still be
    // queued when the changes channel's `None` is seen. Each channel is
    // therefore followed to its own end rather than returning on the
    // first `None`, so no queued revocation or change is left
    // (bead mimid-hehk.195).
    let mut changes_open = true;
    let mut overflow_open = true;
    let mut revoked_open = true;
    while changes_open || revoked_open {
        tokio::select! {
            biased;
            () = link::until_set(stop) => break,
            overflow = session.pushed.overflow.recv(), if overflow_open => match overflow {
                Some(()) => {
                    tracing::warn!(
                        name: "frontend_client_change_overflow",
                        capacity = CHANGE_QUEUE,
                        "the change hook fell behind the agent's feed; loading the mirror again"
                    );
                    // The reader stopped and ended the connection. A live
                    // subscription cannot be replaced on it, so this is
                    // recovered as a TooOld is: the next connection loads
                    // the mirror anew before following the feed.
                    shared.reload_owed.store(true, Ordering::SeqCst);
                    break;
                }
                None => overflow_open = false,
            },
            changed = session.pushed.changes.recv(), if changes_open => match changed {
                Some(first) => apply_batch(shared, first, &mut session.pushed.changes).await,
                None => changes_open = false,
            },
            revoked = session.pushed.revoked.recv(), if revoked_open => match revoked {
                Some(id) => note_revoked(shared, id),
                None => revoked_open = false,
            },
            message = session.subscription.next() => match message {
                Ok(AgentMessage::TooOld(_)) => {
                    tracing::info!(
                        name: "frontend_client_too_old",
                        "the agent's feed went past the mirror; loading it again"
                    );
                    match reload(shared, &session.link, session.boot, &mut session.pushed).await {
                        Ok(subscription) => session.subscription = subscription,
                        Err(error) => {
                            tracing::warn!(
                                name: "frontend_client_reload_failed",
                                error = &error as &dyn std::error::Error,
                                "the mirror could not be loaded again; reconnecting"
                            );
                            break;
                        }
                    }
                }
                Ok(other) => tracing::debug!(?other, "a frame for the subscription that is not TooOld"),
                Err(_) => break,
            },
            // After the frames and the feed, so what the reader already
            // routed is applied before a keepalive's end of the
            // connection is acted on (bead mimid-hehk.189).
            () = session.link.wait_closed() => break,
        }
    }
    // Whatever ended the loop, a revocation the reader routed before
    // it ended is applied before the connection is given up.
    drain_revocations(shared, &mut session.pushed.revoked);
}

/// Connects again: a new connection, its hello and [`begin`].
async fn reconnect(shared: &Arc<Shared>) -> Result<Session, ConnectError> {
    let generation = shared.generation.fetch_add(1, Ordering::SeqCst) + 1;
    let (link, hello, pushed) = open(&shared.config, generation, &shared.told_old).await?;
    begin(shared, link, &hello, pushed).await
}

/// A new connection and its hello, of [`VERSION`]; with an agent that
/// refuses one as `unsupportedVersion`, each older version in turn down
/// to [`OLDEST_VERSION`] (decision mimid-1wgh.382). Reaching version 1
/// is logged once per client, since it has no `CredentialActive`. Each
/// attempt is bounded by [`OPEN_TIMEOUT`], so an agent that accepts and
/// says nothing fails the attempt instead of holding it for ever (bead
/// mimid-hehk.189).
async fn open(
    config: &Config,
    generation: u64,
    told_old: &AtomicBool,
) -> Result<(Link, AgentHello, Pushed), ConnectError> {
    let mut version = VERSION;
    loop {
        match open_within(config, generation, version).await {
            Err(ConnectError::Refused { code, .. })
                if code == "unsupportedVersion" && version > OLDEST_VERSION =>
            {
                version -= 1;
                if version < 2 && !told_old.swap(true, Ordering::SeqCst) {
                    tracing::warn!(
                        name: "frontend_client_old_agent",
                        version,
                        "the agent speaks an older version of the front-end protocol: it cannot be asked whether a credential is still active, so a credential revoked while this front end was not connected is not noticed"
                    );
                }
            }
            other => return other,
        }
    }
}

/// [`Link::open`] with [`OPEN_TIMEOUT`] round the connect, the TLS or
/// WebSocket handshake and the agent's answer to the hello.
async fn open_within(
    config: &Config,
    generation: u64,
    version: u64,
) -> Result<(Link, AgentHello, Pushed), ConnectError> {
    let attempt = Link::open(
        &config.transport,
        &config.front_end,
        &config.instance,
        &config.credential,
        (generation, version),
    );
    match tokio::time::timeout(OPEN_TIMEOUT, attempt).await {
        Ok(result) => result,
        Err(_) => Err(ConnectError::Protocol(format!(
            "the connection and hello to the agent timed out after {OPEN_TIMEOUT:?}"
        ))),
    }
}

/// The connection task: serves a session, and when it ends connects
/// again with backoff (D7), until the client stops.
async fn run(shared: Arc<Shared>, mut session: Session) {
    let mut stop = shared.stop.subscribe();
    loop {
        serve(&shared, &mut session, &mut stop).await;
        session.link.close();
        lock(&shared.link).take();
        shared.status.send_replace(Status::Down);
        if *stop.borrow() {
            return;
        }
        tracing::warn!(
            name: "frontend_client_down",
            "the connection to the agent ended: reads come from the mirror and writes are refused until it is back"
        );
        let mut wait = RECONNECT_MIN;
        session = loop {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = link::until_set(&mut stop) => return,
            }
            match tokio::select! {
                biased;
                () = link::until_set(&mut stop) => return,
                result = reconnect(&shared) => result,
            } {
                Ok(session) => break session,
                Err(error) => {
                    lock(&shared.link).take();
                    tracing::debug!(
                        error = &error as &dyn std::error::Error,
                        "the agent cannot be reached yet"
                    );
                }
            }
            wait = (wait * 2).min(RECONNECT_MAX);
        };
        tracing::info!(
            name: "frontend_client_up",
            "connected to the agent's front-end socket again"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mimid_agent_store::Change as StoreChange;
    use mimid_agent_store::record::Message;
    use mimid_frontend::{Change, Changed};
    use tokio::sync::mpsc;

    /// A client's shared state with no connection, as `connect` makes
    /// it, for a test that drives [`serve`] with pushed frames.
    fn shared() -> Arc<Shared> {
        let (ticks, _) = broadcast::channel(16);
        let (status, _) = watch::channel(Status::Down);
        let (credential_changes, _) = watch::channel(0);
        let (stop, _) = watch::channel(false);
        Arc::new(Shared {
            config: Config::new("/nonexistent", "test", "test", b"secret".to_vec()),
            user: "user".to_owned(),
            state: Mutex::new(State::new("user".to_owned())),
            stubs: Mutex::default(),
            deletions: Mutex::default(),
            feed: Mutex::default(),
            ticks,
            link: Mutex::new(None),
            status,
            keys: Mutex::new(ulid::Generator::new()),
            hook: None,
            revoked: Mutex::default(),
            used_this_run: Mutex::default(),
            told_old: AtomicBool::new(false),
            credential_changes,
            limiter: Arc::new(Limiter::new()),
            at: Mutex::new(None),
            reload_owed: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
            generation: AtomicU64::new(1),
            stop,
        })
    }

    /// A session whose pushed channels are the test's; the returned
    /// senders hold the subscription's frame stream open and can report
    /// an overflow.
    fn session(
        changes: mpsc::Receiver<Changed>,
        revoked: mpsc::UnboundedReceiver<i64>,
    ) -> (
        Session,
        mpsc::UnboundedSender<AgentMessage>,
        mpsc::Sender<()>,
    ) {
        let (subscription, sender) = Call::detached();
        let (overflow_tx, overflow) = mpsc::channel(1);
        (
            Session {
                link: Arc::new(Link::detached()),
                pushed: Pushed {
                    changes,
                    overflow,
                    revoked,
                },
                subscription,
                boot: [0; 16],
            },
            sender,
            overflow_tx,
        )
    }

    fn changed(seq: u64) -> Changed {
        Changed {
            seq,
            change: Change::InvitePending(7),
            record: None,
            stub: None,
            extra: Vec::new(),
        }
    }

    fn text(t: &str) -> mimid_frontend::cbor::Value {
        mimid_frontend::cbor::Value::Text(t.to_owned())
    }

    fn message_image(key: &str, room: &str) -> mimid_frontend::RecordImage {
        message_image_with_body(key, room, "hi")
    }

    fn message_image_with_body(key: &str, room: &str, body: &str) -> mimid_frontend::RecordImage {
        use mimid_frontend::cbor::Value;
        mimid_frontend::RecordImage::new(Value::Map(vec![
            (text("key"), text(key)),
            (text("room"), text(room)),
            (text("seq"), Value::Uint(1)),
            (
                text("sender"),
                Value::Map(vec![(text("user"), text("mimi://a/u/a"))]),
            ),
            (text("acceptedAt"), Value::Uint(1)),
            (text("receivedAt"), Value::Uint(1)),
            (text("senderMsgId"), text("01M7VA1QTK2Y4V6ER4Z3A3V6QN")),
            (text("body"), text(body)),
            (text("bodyType"), text("text/plain")),
        ]))
        .unwrap()
    }

    /// Regression for bead mimid-hehk.201: an action's answer arrives
    /// after the connection task applied another front end's add and
    /// delete of the same message. The late answer must not put the
    /// deleted message back.
    #[tokio::test]
    async fn a_late_answer_does_not_put_back_a_deleted_message() {
        let shared = shared();
        let client = Client {
            shared: Arc::clone(&shared),
            _owner: None,
        };
        // The action has been sent; its answer is still on the way.
        let at = lock(&shared.deletions).mark();
        let image = message_image("M1", "R1");
        let message: Message = mirror::typed(&image, "Message").unwrap();
        let (_tx, mut queued) = mpsc::channel(CHANGE_QUEUE);

        let added = Changed {
            seq: 1,
            change: Change::MessageAdded("M1".to_owned()),
            record: Some(image.clone()),
            stub: None,
            extra: Vec::new(),
        };
        apply_batch(&shared, added, &mut queued).await;
        assert!(lock(&shared.state).messages().contains_key("M1"));
        let deleted = Changed {
            seq: 2,
            change: Change::MessageDeleted("M1".to_owned()),
            record: None,
            stub: None,
            extra: Vec::new(),
        };
        apply_batch(&shared, deleted, &mut queued).await;
        assert!(!lock(&shared.state).messages().contains_key("M1"));
        let published = lock(&shared.feed).last();

        client.adopt(at, mirror::Typed::Message(Box::new(message)));

        assert!(
            !lock(&shared.state).messages().contains_key("M1"),
            "the late answer put the deleted message back"
        );
        assert_eq!(
            lock(&shared.feed).last(),
            published,
            "the late answer published a change"
        );
    }

    /// The other side of the same rule (bead mimid-hehk.201): a record
    /// the mirror has not seen is still adopted at once, before its
    /// change arrives.
    #[test]
    fn an_answer_adopts_a_record_the_mirror_has_not_seen() {
        let shared = shared();
        let client = Client {
            shared: Arc::clone(&shared),
            _owner: None,
        };
        let at = lock(&shared.deletions).mark();
        let image = message_image("M1", "R1");
        let message: Message = mirror::typed(&image, "Message").unwrap();
        let published = lock(&shared.feed).last();

        client.adopt(at, mirror::Typed::Message(Box::new(message)));

        assert!(lock(&shared.state).messages().contains_key("M1"));
        assert_eq!(lock(&shared.feed).last(), published);
    }

    /// And an answer never overwrites the newer record the change feed
    /// already brought (bead mimid-hehk.201).
    #[tokio::test]
    async fn an_answer_does_not_overwrite_a_newer_record() {
        let shared = shared();
        let client = Client {
            shared: Arc::clone(&shared),
            _owner: None,
        };
        let at = lock(&shared.deletions).mark();
        let old: Message = mirror::typed(&message_image("M1", "R1"), "Message").unwrap();
        let (_tx, mut queued) = mpsc::channel(CHANGE_QUEUE);
        let newer = Changed {
            seq: 1,
            change: Change::MessageAdded("M1".to_owned()),
            record: Some(message_image_with_body("M1", "R1", "newer")),
            stub: None,
            extra: Vec::new(),
        };
        apply_batch(&shared, newer, &mut queued).await;
        let published = lock(&shared.feed).last();

        client.adopt(at, mirror::Typed::Message(Box::new(old)));

        assert_eq!(lock(&shared.state).messages()["M1"].body, "newer");
        assert_eq!(lock(&shared.feed).last(), published);
    }

    /// The agent writes `CredentialRevoked` before it closes, so the
    /// reader routes it and then ends both pushed channels. The
    /// changes channel's `None` must not end `serve` with the
    /// revocation still queued (bead mimid-hehk.195).
    #[tokio::test]
    async fn a_revocation_queued_before_the_reader_ends_is_applied() {
        let shared = shared();
        let (changes_tx, changes) = mpsc::channel(CHANGE_QUEUE);
        let (revoked_tx, revoked) = mpsc::unbounded_channel();
        let (mut session, _subscription, _overflow) = session(changes, revoked);
        let (_stop_tx, mut stop) = watch::channel(false);

        revoked_tx.send(42).unwrap();
        drop(revoked_tx);
        drop(changes_tx);
        serve(&shared, &mut session, &mut stop).await;

        assert_eq!(
            lock(&shared.revoked).iter().copied().collect::<Vec<_>>(),
            [42]
        );
        assert_ne!(*shared.credential_changes.borrow(), 0);
    }

    /// A reader ending with both kinds of frame queued loses neither:
    /// the changes go to the mirror's feed, and the revocations to the
    /// client's set.
    #[tokio::test]
    async fn changes_and_a_revocation_queued_together_are_both_applied() {
        let shared = shared();
        let (changes_tx, changes) = mpsc::channel(CHANGE_QUEUE);
        let (revoked_tx, revoked) = mpsc::unbounded_channel();
        let (mut session, _subscription, _overflow) = session(changes, revoked);
        let (_stop_tx, mut stop) = watch::channel(false);

        changes_tx.try_send(changed(1)).unwrap();
        revoked_tx.send(42).unwrap();
        drop(revoked_tx);
        drop(changes_tx);
        serve(&shared, &mut session, &mut stop).await;

        assert!(lock(&shared.revoked).contains(&42));
        let feed = lock(&shared.feed);
        let queued = feed.since(0).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].1, StoreChange::InvitePending(7));
    }

    /// An overflow is handled before the changes still queued behind it:
    /// none of that connection's frames is applied to the old mirror, and
    /// the next connection is told to load (bead mimid-hehk.298).
    #[tokio::test]
    async fn an_overflow_takes_the_reload_path_before_queued_changes() {
        let shared = shared();
        let (changes_tx, changes) = mpsc::channel(CHANGE_QUEUE);
        let (_revoked_tx, revoked) = mpsc::unbounded_channel();
        let (mut session, _subscription, overflow) = session(changes, revoked);
        let (_stop_tx, mut stop) = watch::channel(false);

        changes_tx.try_send(changed(1)).unwrap();
        overflow.try_send(()).unwrap();
        serve(&shared, &mut session, &mut stop).await;

        assert!(shared.reload_owed.load(Ordering::SeqCst));
        assert_eq!(lock(&shared.feed).last(), 0, "no stale change applied");
        assert_eq!(
            session.pushed.changes.len(),
            1,
            "the queued change waits for the reload"
        );
    }
}
