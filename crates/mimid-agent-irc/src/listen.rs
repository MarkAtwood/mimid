//! [`IrcFrontEnd`]: the plain listener, the accept loop, and the front
//! end's part of every save.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use mimid_agent_store::api::{ApiFuture, Authenticator, StoreApi};
use mimid_agent_store::{Change, Frontend, State, Store};
use mimid_frontend_client::{ChangeHook, Client, LoadedKeys};
use mimid_telemetry::refusals::Refusal;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;

use crate::conn::{Agent, Shared, run, stopped};
use crate::lobby::{Lobby, Routes};
use crate::locks::{Locks, StoreLocks};
use crate::name_store::{ExtNames, NameStore};
use crate::names::Names;
use crate::{IrcError, IrcOptions, WebPushError};
use mimid_agent_store::credentials::{Credentials, Logins};

/// How long an accept loop waits after the listener's own failure before
/// accepting again. INVENTED, NOT FROM SPEC: hyper's and axum's second.
/// The failure is out of file descriptors most often, and the connection
/// that met it is still queued, so accepting again at once fails again
/// at once (bead mimid-hehk.338, as on the server in mimid-hehk.29). A
/// connection ending ends the wait early ([`accept_or_reap`]).
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_secs(1);

/// The listeners [`IrcFrontEnd`] binds: the plain one, its address, and
/// the TLS one if asked for.
type Listeners = (
    TcpListener,
    SocketAddr,
    Option<(TcpListener, SocketAddr, TlsAcceptor)>,
);

/// The IRC front end over one store per user, bound and not yet serving.
pub struct IrcFrontEnd {
    listener: TcpListener,
    local_addr: SocketAddr,
    /// The TLS listener, its address and its acceptor.
    tls: Option<(TcpListener, SocketAddr, TlsAcceptor)>,
    /// Where a connection starts, and each user's `Shared` behind it.
    routes: Arc<Routes>,
    /// Each user's `Shared`, for what the front end switches on and
    /// runs for every user; never handed to a connection, which reaches
    /// one only through `routes`.
    users: Vec<Arc<Shared>>,
    /// The lobby, the same as `routes`'.
    lobby: Arc<Lobby>,
    /// With [`IrcFrontEnd::bind_users`], what a user added later is
    /// served with: the credential checks and the options.
    in_process: Option<(Arc<Logins>, IrcOptions)>,
}

/// The users an IRC front end of the agent's database serves, changed
/// while it serves ([`IrcFrontEnd::roster`]; docs/design/
/// multi-user-agent.md §6, bead mimid-vc8m.7.2). A clone is the same
/// roster.
#[derive(Clone)]
pub struct IrcRoster {
    routes: Arc<Routes>,
    logins: Arc<Logins>,
    options: IrcOptions,
}

impl std::fmt::Debug for IrcRoster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrcRoster").finish_non_exhaustive()
    }
}

impl IrcRoster {
    /// Serves `store`'s user from now on, with `credentials`, REHASH as the
    /// front end has it switched on, and with `pushes` soju.im/webpush over
    /// that user's subscriptions, delivered by the task this returns until
    /// `stop` becomes true.
    ///
    /// # Errors
    ///
    /// [`WebPushError`] as [`IrcFrontEnd::enable_web_push`]; the user is
    /// not added then.
    pub async fn add(
        &self,
        store: Arc<Store>,
        credentials: Arc<Credentials>,
        pushes: Option<Arc<mimid_agent_store::push::PushSubscriptions>>,
        stop: watch::Receiver<bool>,
    ) -> Result<Option<tokio::task::JoinHandle<()>>, WebPushError> {
        let push = match pushes {
            Some(subscriptions) => {
                Some(Arc::new(crate::webpush::WebPush::new(subscriptions).await?))
            }
            None => None,
        };
        let shared = in_process(
            store,
            credentials,
            Arc::clone(&self.logins),
            self.options.clone(),
            Box::new(ExtNames::default()),
        );
        let lobby = self.routes.lobby();
        if let Some(reload) = lobby.reload() {
            let _ = shared.reload.set(reload);
        }
        let task = push.map(|push| {
            lobby.enable_web_push(&push.vapid_public);
            let _ = shared.web_push.set(Arc::clone(&push));
            tokio::spawn(crate::webpush::run(Arc::clone(&shared), push, stop))
        });
        self.routes.add(shared);
        Ok(task)
    }

    /// Serves the user of `tenant` no longer: a login of theirs binds no
    /// connection from now on. The connections already bound are the
    /// caller's to close (the user's store's connection guards). Whether
    /// the user was served.
    pub fn remove(&self, tenant: &mimid_agent_core::Tenant) -> bool {
        self.routes.remove(|shared| match &shared.agent {
            Agent::InProcess { store, .. } => store.tenant() == tenant,
            Agent::Remote(_) => false,
        })
    }
}

impl std::fmt::Debug for IrcFrontEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrcFrontEnd")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

/// The front end's part of each save: names for the people and rooms the
/// save's changes name, kept in the name store (in process their
/// records' `ext["irc"]`), and for the pending invites
/// ([`crate::names`]). It takes the state lock, then the
/// names' ([`crate::locks`] has the order).
struct IrcExt {
    names: Arc<Mutex<Names>>,
}

impl Frontend for IrcExt {
    fn before_save<'a>(
        &'a self,
        store: &'a Store,
        changes: &'a [Change],
    ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
    {
        Box::pin(async move {
            note_changes(
                &StoreLocks {
                    store,
                    names: &self.names,
                },
                changes,
            );
            Ok(())
        })
    }
}

/// The front end's part of each batch the mirror applies, outside the
/// agent's process: what [`IrcExt`] is in it, run by the client after
/// the mirror holds the batch and before any connection is woken for it
/// ([`ChangeHook`]). The names are set once the front end has loaded
/// them; a batch before that is already in the records the load reads.
#[derive(Default)]
struct RemoteNames {
    names: OnceLock<Arc<Mutex<Names>>>,
    /// The keys of the last complete load the hook saw before the names
    /// were set, for [`IrcFrontEnd::connect`] to prune against once it
    /// has set them. Written and taken under the state lock.
    pending: Mutex<Option<LoadedKeys>>,
}

/// Prunes `names`' store against `loaded`, the keys of a complete load,
/// and `state` (bead mimid-wmdj.1.12); nothing if the load held a person,
/// room or catalogue room this build could not read, whose key is then
/// unknown.
fn prune(names: &mut Names, state: &State, loaded: &LoadedKeys) {
    if !loaded.is_whole() {
        tracing::warn!(
            name: "agent_irc_names_not_pruned",
            unreadable = loaded.unreadable,
            "records this build cannot read were loaded; the IRC names of forgotten records are kept"
        );
        return;
    }
    names.prune(state, &loaded.people, &loaded.rooms, &loaded.catalogue);
}

impl ChangeHook for RemoteNames {
    fn on_changes<'a>(&'a self, client: &'a Client, changes: &'a [Change]) -> ApiFuture<'a, ()> {
        if let Some(names) = self.names.get() {
            note_changes(
                &StoreLocks {
                    store: client,
                    names,
                },
                changes,
            );
        }
        Box::pin(std::future::ready(()))
    }

    /// Any record may have come or gone, and no change says which: every
    /// person and active room the mirror now holds is named, as at bind,
    /// and what is kept for any the load did not hold is dropped
    /// (`loaded`; bead mimid-wmdj.1.12). Before the names are set, the
    /// keys wait for [`IrcFrontEnd::connect`].
    fn on_reload<'a>(&'a self, client: &'a Client, loaded: &'a LoadedKeys) -> ApiFuture<'a, ()> {
        // The state lock first (crate::locks), so that connect, which
        // sets the names under it, sees either the names unset and the
        // keys pending, or the names set here.
        let mut state = client.state();
        match self.names.get() {
            Some(names) => {
                let mut names = names.lock().unwrap_or_else(PoisonError::into_inner);
                names.load(&mut state);
                prune(&mut names, &state, loaded);
            }
            None => {
                *self.pending.lock().unwrap_or_else(PoisonError::into_inner) = Some(loaded.clone());
            }
        }
        Box::pin(std::future::ready(()))
    }
}

/// Names the people, rooms and pending invites `changes` name: the
/// front end's part of a save ([`IrcExt`]).
pub(crate) fn note_changes(locks: &impl Locks, changes: &[Change]) {
    let mut state = locks.state();
    let mut names = locks.names();
    for change in changes {
        match change {
            Change::PersonAdded(key) | Change::PersonChanged(key) => {
                if let Some(person) = state.people.get_mut(key) {
                    names.note_person(person);
                }
            }
            Change::RoomAdded(key) | Change::RoomChanged(key) | Change::RoomLeft(key) => {
                names.note_room(&mut state, key);
            }
            Change::RoomForgotten { key, .. } => names.room_forgotten(key),
            // docs/design/room-catalogue.md §6.1 "Names".
            Change::CatalogueChanged(uri) => names.note_catalogue(&mut state, uri),
            Change::PersonForgotten(key) => names.person_forgotten(key),
            Change::InvitePending(number) => {
                if let Some(invite) = state.invites.iter().find(|i| i.number == *number) {
                    names.invite_channel(invite);
                }
            }
            _ => {}
        }
    }
    // After the rooms: a room joined from an invite in this sync takes
    // the name its invite held before the invite is forgotten (§7.13).
    for change in changes {
        if let Change::InviteGone(number) = change {
            names.forget_invite(*number);
        }
    }
}

/// The `Shared` of one user's store in the agent's process: the names
/// read from the records (those with none are given one at the next
/// save), the front end's part of each save registered on the store, the
/// credential checks `logins`, across users.
fn in_process(
    store: Arc<Store>,
    credentials: Arc<Credentials>,
    logins: Arc<Logins>,
    options: IrcOptions,
    name_store: Box<dyn NameStore>,
) -> Arc<Shared> {
    let mut names = Names::with_store(store.user(), name_store);
    names.load(&mut store.state());
    let names = Arc::new(Mutex::new(names));
    store.add_frontend(Arc::new(IrcExt {
        names: Arc::clone(&names),
    }));
    let agent = Agent::InProcess {
        store: Arc::clone(&store),
        credentials,
    };
    Arc::new(Shared::new(store, names, options, logins, agent))
}

/// Binds `options.listen`, and `options.listen_tls` with `tls`.
async fn listen(
    options: &IrcOptions,
    tls: Option<Arc<ServerConfig>>,
) -> Result<Listeners, IrcError> {
    let bind = |source| IrcError::Bind {
        addr: options.listen,
        source,
    };
    let listener = TcpListener::bind(options.listen).await.map_err(bind)?;
    let local_addr = listener.local_addr().map_err(bind)?;
    let tls = match (options.listen_tls, tls) {
        (Some(addr), Some(config)) => {
            let bind = |source| IrcError::Bind { addr, source };
            let listener = TcpListener::bind(addr).await.map_err(bind)?;
            let local = listener.local_addr().map_err(bind)?;
            Some((listener, local, TlsAcceptor::from(config)))
        }
        (Some(addr), None) => return Err(IrcError::NoTls(addr)),
        (None, _) => None,
    };
    Ok((listener, local_addr, tls))
}

/// Accepts on the TLS listener, or never without one. A place among the
/// handshakes in progress ([`crate::MAX_TLS_HANDSHAKES`]) is taken
/// before accepting, so past the cap a connection waits in the
/// listener's queue instead of in a task of its own (bead
/// mimid-hehk.152); the permit travels with the connection and is
/// released when its handshake ends ([`serve_tls`]).
async fn accept_tls(
    tls: Option<&(TcpListener, SocketAddr, TlsAcceptor)>,
    handshake_slots: &Arc<Semaphore>,
) -> (tokio::net::TcpStream, SocketAddr, OwnedSemaphorePermit) {
    match tls {
        Some((listener, _, _)) => {
            let permit = match Arc::clone(handshake_slots).acquire_owned().await {
                Ok(permit) => permit,
                // The semaphore is never closed; a pending future keeps
                // a path reachable from the network from panicking.
                Err(_) => std::future::pending().await,
            };
            let (stream, peer) = accept(listener).await;
            (stream, peer, permit)
        }
        None => std::future::pending().await,
    }
}

/// The next connection on `listener`, with Nagle's algorithm off
/// (`TCP_NODELAY`; bead mimid-6z9i): the server's lines are small writes,
/// often several back to back, and with it on each after the first waits
/// for the client's delayed ACK, about 40 ms on Linux. A socket on which
/// it cannot be set is served anyway.
///
/// An error that is one connection's is skipped at DEBUG. Any other is
/// the listener's own, out of file descriptors most often: it is counted
/// as [`Refusal::AgentIrcAcceptFailed`] and logged at most once per
/// window, and [`ACCEPT_ERROR_PAUSE`] passes before the next attempt.
async fn accept(listener: &TcpListener) -> (tokio::net::TcpStream, SocketAddr) {
    accept_with(
        move || {
            let listener = listener;
            async move {
                let (stream, peer) = listener.accept().await?;
                if let Err(error) = stream.set_nodelay(true) {
                    tracing::debug!(
                        remote = %peer,
                        error = &error as &dyn std::error::Error,
                        "TCP_NODELAY could not be set"
                    );
                }
                Ok((stream, peer))
            }
        },
        Refusal::AgentIrcAcceptFailed,
    )
    .await
}

/// [`accept`] over an injected `next`, for a test.
async fn accept_with<T, F, Fut>(mut next: F, refusal: Refusal) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    loop {
        match next().await {
            Ok(accepted) => return accepted,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                ) =>
            {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "a connection ended before it was accepted"
                );
            }
            Err(error) => {
                if let Some(suppressed) = refusal.count() {
                    tracing::warn!(
                        name: "agent_irc_accept_failed",
                        error = &error as &dyn std::error::Error,
                        suppressed,
                        "accepting an IRC connection failed; accepting again in a second or when a \
                         connection ends"
                    );
                }
                // ponytail: a fixed pause, not a wake on every descriptor
                // the process frees; accept_or_reap ends it early when
                // one of the caller's own connections ends.
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
            }
        }
    }
}

/// Runs `accept`, which pauses after a listener failure, but ends that
/// pause when one of `connections` ends: a connection that ends frees a
/// file descriptor, so the next attempt need not wait. `None` then, and
/// the caller accepts again.
async fn accept_or_reap<T, F>(
    accept: F,
    connections: &mut JoinSet<()>,
    task: &'static str,
) -> Option<T>
where
    F: Future<Output = T>,
{
    tokio::select! {
        accepted = accept => Some(accepted),
        Some(joined) = connections.join_next(), if !connections.is_empty() => {
            // A connection ends: its panic is logged here rather than
            // discarded with the JoinError (bead mimid-hehk.140).
            if let Err(error) = joined {
                mimid_agent_store::runner::log_task_panic(task, &error);
            }
            None
        }
    }
}

/// Waits for every connection `serve` spawned, once it has stopped
/// accepting. A connection whose transport does not finish shutting
/// down must not keep this loop, and so the daemon's stop, waiting for
/// ever (bead mimid-hehk.134). A connection task that panicked is logged
/// (bead mimid-hehk.140).
async fn join_connections(connections: &mut JoinSet<()>) {
    mimid_agent_store::runner::reap_tasks(connections, "IRC connection").await;
}

/// The next connection on either listener.
enum Accepted {
    Tls(tokio::net::TcpStream, SocketAddr, OwnedSemaphorePermit),
    Plain(tokio::net::TcpStream, SocketAddr),
}

/// The next plain or TLS connection; each listener's accept ends the
/// other's pause, as a connection ending does. A TLS connection carries
/// its handshake place ([`accept_tls`]).
async fn next_connection(
    tls: Option<&(TcpListener, SocketAddr, TlsAcceptor)>,
    plain: &TcpListener,
    handshake_slots: &Arc<Semaphore>,
) -> Accepted {
    tokio::select! {
        accepted = accept_tls(tls, handshake_slots) => {
            Accepted::Tls(accepted.0, accepted.1, accepted.2)
        }
        accepted = accept(plain) => Accepted::Plain(accepted.0, accepted.1),
    }
}

/// One accepted TLS connection: the handshake within
/// [`crate::HANDSHAKE_WITHIN`], then [`run`]. `permit` is held until the
/// handshake ends, whatever the outcome, so its place is free before the
/// connection's registered life starts (bead mimid-hehk.152).
async fn serve_tls(
    acceptor: TlsAcceptor,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    permit: OwnedSemaphorePermit,
    routes: Arc<Routes>,
    stop: watch::Receiver<bool>,
) {
    let accepted = {
        let _permit = permit;
        tokio::time::timeout(crate::HANDSHAKE_WITHIN, acceptor.accept(stream)).await
    };
    match accepted {
        Ok(Ok(stream)) => {
            tracing::debug!(remote = %peer, "IRC connection over TLS");
            run(routes, stream, peer, "tls", stop).await;
        }
        Ok(Err(error)) => tracing::debug!(
            remote = %peer,
            error = &error as &dyn std::error::Error,
            "IRC TLS handshake failed"
        ),
        Err(_) => tracing::debug!(remote = %peer, "IRC TLS handshake timed out"),
    }
}

impl IrcFrontEnd {
    /// Binds `options.listen`, an address of any kind, and registers the
    /// front end on `store`: the names of every person and active room are
    /// read from the records, and those that have none are given one,
    /// written at the next save. A client logs in with one of
    /// `credentials`, on this listener as on the TLS one. With
    /// `options.listen_tls`, also binds that address, of any kind, for
    /// TLS with `tls`.
    ///
    /// Off loopback this listener's traffic is cleartext and the operator
    /// protects it (decision mimid-1wgh.92); nothing here refuses such an
    /// address.
    ///
    /// # Errors
    ///
    /// [`IrcError::Bind`], and [`IrcError::NoTls`] for `listen_tls`
    /// without `tls`.
    pub async fn bind(
        store: Arc<Store>,
        options: IrcOptions,
        credentials: Arc<Credentials>,
        tls: Option<Arc<ServerConfig>>,
    ) -> Result<Self, IrcError> {
        Self::bind_with_names(
            store,
            options,
            credentials,
            tls,
            Box::new(ExtNames::default()),
        )
        .await
    }

    /// [`IrcFrontEnd::bind`] for the users of the agent's database
    /// (docs/design/multi-user-agent.md §5; beads mimid-vc8m.6,
    /// mimid-vc8m.7.2), with none yet: the daemon adds each user it runs,
    /// and removes each it stops, through [`IrcFrontEnd::roster`]. A
    /// connection is served by the store of the user its login names,
    /// for its life, and every connection of one user by that user's one
    /// store. `logins` is the database's credential checks, across users.
    /// Each user's names are in that user's records' `ext["irc"]`.
    ///
    /// # Errors
    ///
    /// As [`IrcFrontEnd::bind`].
    pub async fn bind_users(
        options: IrcOptions,
        logins: Arc<Logins>,
        tls: Option<Arc<ServerConfig>>,
    ) -> Result<Self, IrcError> {
        let (listener, local_addr, tls) = listen(&options, tls).await?;
        let lobby = Arc::new(Lobby::new(&options, Arc::clone(&logins) as _, None));
        let mut irc = Self::with_users(listener, local_addr, tls, lobby, Vec::new());
        irc.in_process = Some((logins, options));
        Ok(irc)
    }

    /// [`IrcFrontEnd::bind`], with the names kept in `name_store` rather
    /// than in the records' `ext["irc"]`: for a front end whose records
    /// carry no `ext`, `name_store` is its own
    /// [`crate::names_db::DbNames`]. Names belong to the one instance
    /// whose store this is (decision mimid-1wgh.266).
    ///
    /// # Errors
    ///
    /// As [`IrcFrontEnd::bind`].
    pub async fn bind_with_names(
        store: Arc<Store>,
        options: IrcOptions,
        credentials: Arc<Credentials>,
        tls: Option<Arc<ServerConfig>>,
        name_store: Box<dyn NameStore>,
    ) -> Result<Self, IrcError> {
        let (listener, local_addr, tls) = listen(&options, tls).await?;
        let logins = Arc::clone(credentials.logins());
        let lobby = Arc::new(Lobby::new(&options, Arc::clone(&logins) as _, None));
        let shared = in_process(store, credentials, logins, options, name_store);
        Ok(Self::with_users(
            listener,
            local_addr,
            tls,
            lobby,
            vec![shared],
        ))
    }

    /// The IRC front end outside the agent's process (docs/design/
    /// agent-frontend-protocol.md §5 step 4; bead mimid-wmdj.1.6):
    /// connects to the agent's front-end socket as `agent` says, with
    /// the names in `name_store` (its own [`crate::names_db::DbNames`],
    /// since no `ext` crosses the socket), then binds as
    /// [`IrcFrontEnd::bind`] does. The records are the client's mirror
    /// and every write and credential check is a request to the agent
    /// ([`mimid_frontend_client::Client`]). While the agent is down the
    /// users stay connected, are told so, and every write is refused
    /// with [`mimid_agent_store::api::AGENT_DOWN`] (decisions
    /// mimid-1wgh.267 and mimid-1wgh.301).
    ///
    /// # Errors
    ///
    /// [`IrcError::Agent`] if the first connection to the agent fails;
    /// otherwise as [`IrcFrontEnd::bind`].
    pub async fn connect(
        agent: mimid_frontend_client::Config,
        options: IrcOptions,
        tls: Option<Arc<ServerConfig>>,
        name_store: Box<dyn NameStore>,
    ) -> Result<Self, IrcError> {
        let (listener, local_addr, tls) = listen(&options, tls).await?;
        let hook = Arc::new(RemoteNames::default());
        let client = Client::connect(agent, Some(Arc::clone(&hook) as Arc<dyn ChangeHook>))
            .await
            .map_err(IrcError::Agent)?;
        let names = Arc::new(Mutex::new(Names::with_store(client.user(), name_store)));
        {
            // The state before the names (crate::locks), and the hook
            // given them under the state lock: a batch the mirror
            // applied before this is in what `load` reads, and one after
            // it waits for the lock and then finds the names set.
            let mut state = client.state();
            let mut held = names.lock().unwrap_or_else(PoisonError::into_inner);
            held.load(&mut state);
            let loaded = hook
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(loaded) = loaded {
                prune(&mut held, &state, &loaded);
            }
            drop(held);
            let _ = hook.names.set(Arc::clone(&names));
        }
        let store: Arc<dyn StoreApi> = Arc::new(client.clone());
        let credentials: Arc<dyn Authenticator> = Arc::new(client.clone());
        let lobby = Arc::new(Lobby::new(
            &options,
            Arc::clone(&credentials),
            Some(client.status()),
        ));
        let shared = Arc::new(Shared::new(
            store,
            names,
            options,
            credentials,
            Agent::Remote(client),
        ));
        Ok(Self::with_users(
            listener,
            local_addr,
            tls,
            lobby,
            vec![shared],
        ))
    }

    /// The front end over `users` behind `lobby`.
    fn with_users(
        listener: TcpListener,
        local_addr: SocketAddr,
        tls: Option<(TcpListener, SocketAddr, TlsAcceptor)>,
        lobby: Arc<Lobby>,
        users: Vec<Arc<Shared>>,
    ) -> Self {
        Self {
            listener,
            local_addr,
            tls,
            routes: Arc::new(Routes::new(Arc::clone(&lobby), users.clone())),
            users,
            lobby,
            in_process: None,
        }
    }

    /// The users of a front end made by [`IrcFrontEnd::bind_users`], to
    /// add and remove while it serves; `None` for one of a single store.
    #[must_use]
    pub fn roster(&self) -> Option<IrcRoster> {
        let (logins, options) = self.in_process.clone()?;
        Some(IrcRoster {
            routes: Arc::clone(&self.routes),
            logins,
            options,
        })
    }

    /// The address it listens on (the port filled in if it was 0).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The TLS listener's address, if any.
    #[must_use]
    pub fn tls_addr(&self) -> Option<SocketAddr> {
        self.tls.as_ref().map(|(_, addr, _)| *addr)
    }

    /// Switches on soju.im/webpush (docs/design/client-survey.md §10 S4;
    /// docs/design/agent-frontends.md §7.35) over `subscriptions`: in
    /// process the push tables of the agent's database, and for an
    /// instance with a name store of its own, the ones it keeps
    /// ([`crate::name_store::NameStore::push_subscriptions`]; decision
    /// mimid-1wgh.270). The capability and ISUPPORT
    /// `VAPID` are offered, the VAPID key is made if there is none, and
    /// [`IrcFrontEnd::serve`] pushes to the subscriptions. Call before
    /// serving, once per user: the subscriptions go to the user whose
    /// rows they are (any one, for a front end of one user); a second
    /// call for a user changes nothing. The VAPID key is the process's,
    /// the same for every user ([`PushSubscriptions::server_key`](mimid_agent_store::push::PushSubscriptions::server_key)).
    ///
    /// # Errors
    ///
    /// [`WebPushError`] if the key cannot be read or made, or the HTTP
    /// client cannot be built.
    pub async fn enable_web_push(
        &self,
        subscriptions: Arc<mimid_agent_store::push::PushSubscriptions>,
    ) -> Result<(), WebPushError> {
        let user = match self.users.as_slice() {
            [only] => Some(only),
            all => all.iter().find(|shared| match &shared.agent {
                Agent::InProcess { store, .. } => store.tenant().user_id() == subscriptions.user(),
                Agent::Remote(_) => true,
            }),
        };
        if let Some(user) = user {
            let push = crate::webpush::WebPush::new(subscriptions).await?;
            self.lobby.enable_web_push(&push.vapid_public);
            let _ = user.web_push.set(Arc::new(push));
        }
        Ok(())
    }

    /// Switches on `REHASH` (docs/design/agent-frontends.md §7.38):
    /// `reload` reads the daemon's configuration file again and says
    /// what it could and could not apply, and the file and those
    /// answers are the daemon's. Called once, before
    /// [`IrcFrontEnd::serve`]; a second call changes nothing. Without
    /// it `REHASH` says there is no file to read.
    pub fn enable_rehash(&self, reload: Arc<dyn crate::Reload>) {
        self.lobby.enable_rehash(Arc::clone(&reload));
        for shared in &self.users {
            let _ = shared.reload.set(Arc::clone(&reload));
        }
    }

    /// Accepts connections until `stop` becomes true, then tells every
    /// connection the server is closing and waits for them to end.
    pub async fn serve(self, mut stop: watch::Receiver<bool>) {
        let mut connections = JoinSet::new();
        let handshake_slots = Arc::new(Semaphore::new(crate::MAX_TLS_HANDSHAKES));
        for shared in &self.users {
            if let Some(push) = shared.web_push() {
                connections.spawn(crate::webpush::run(Arc::clone(shared), push, stop.clone()));
            }
        }
        loop {
            tokio::select! {
                () = stopped(&mut stop) => break,
                accepted = accept_or_reap(
                    next_connection(self.tls.as_ref(), &self.listener, &handshake_slots),
                    &mut connections,
                    "IRC connection",
                ) => match accepted {
                    Some(Accepted::Tls(stream, peer, permit)) => {
                        let Some((_, _, acceptor)) = &self.tls else { continue };
                        connections.spawn(serve_tls(
                            acceptor.clone(),
                            stream,
                            peer,
                            permit,
                            Arc::clone(&self.routes),
                            stop.clone(),
                        ));
                    }
                    Some(Accepted::Plain(stream, peer)) => {
                        // Any peer that can reach the address is served;
                        // the credential check before registration ends
                        // is what guards the account (decision
                        // mimid-1wgh.92).
                        tracing::debug!(remote = %peer, "IRC connection");
                        connections.spawn(run(
                            Arc::clone(&self.routes),
                            stream,
                            peer,
                            "tcp",
                            stop.clone(),
                        ));
                    }
                    // A connection ended: the pause, if any, ended with it.
                    None => {}
                },
            }
        }
        join_connections(&mut connections).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mimid_telemetry::logging::testing;
    use serde_json::Value;
    use tokio_rustls::rustls;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

    use super::*;

    /// The most TLS handshakes this listener runs at once, as
    /// mimid-agent's HTTPS listener does (`https::MAX_HANDSHAKES`).
    const CAP: usize = 32;

    /// mimid-agent's test certificate for `localhost` and its CA
    /// (crates/mimid-agent/tests/fixtures/tls/PROVENANCE), as the TLS
    /// flush test in src/conn.rs uses them.
    const FIXTURES: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../mimid-agent/tests/fixtures/tls/"
    );

    fn server_config() -> Arc<ServerConfig> {
        let certs = CertificateDer::pem_file_iter(format!("{FIXTURES}server.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(format!("{FIXTURES}server.key")).unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        // No TLS 1.3 session tickets: the server would write them after
        // the client's handshake ended, into a pipe nobody reads yet, and
        // its handshake would never end (as src/conn.rs's test).
        config.send_tls13_tickets = 0;
        Arc::new(config)
    }

    fn client_config() -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(format!("{FIXTURES}ca.pem")).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        )
    }

    /// Runs `future` on a paused clock with the log captured.
    fn captured<F: Future>(future: F) -> (F::Output, Vec<Value>) {
        let mut output = None;
        let lines = testing::lines(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            output = Some(runtime.block_on(async {
                tokio::time::pause();
                future.await
            }));
        });
        (output.expect("the future completed"), lines)
    }

    /// The server's end of an IRC connection has Nagle's algorithm off.
    #[tokio::test]
    async fn accepted_connections_have_nagle_off() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, peer) = accept(&listener).await;
        assert_eq!(peer, client.local_addr().unwrap());
        assert!(stream.nodelay().unwrap(), "TCP_NODELAY is not set");
    }

    /// An error that is one connection's is skipped at DEBUG at once, with
    /// no pause and no WARN (bead mimid-hehk.338).
    #[test]
    fn connection_errors_are_skipped_at_debug() {
        let mut calls = 0;
        let (accepted, lines) = captured(accept_with(
            || {
                calls += 1;
                let call = calls;
                async move {
                    match call {
                        1 => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
                        2 => Err(io::Error::from(io::ErrorKind::ConnectionReset)),
                        3 => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
                        _ => Ok(call),
                    }
                }
            },
            Refusal::AgentIrcAcceptFailed,
        ));
        assert_eq!(accepted, 4);
        let debug: Vec<&Value> = lines
            .iter()
            .filter(|line| line["level"] == "DEBUG")
            .collect();
        assert_eq!(debug.len(), 3, "{lines:?}");
        assert!(
            debug
                .iter()
                .all(|line| line["message"] == "a connection ended before it was accepted"),
            "{lines:?}"
        );
        assert!(
            !lines.iter().any(|line| line["level"] == "WARN"),
            "{lines:?}"
        );
    }

    /// A listener that keeps failing is retried once a second, not spun
    /// on, and logs one `agent_irc_accept_failed` line however many
    /// failures the window holds (bead mimid-hehk.338).
    #[test]
    fn listener_failures_pause_and_log_one_warn_per_window() {
        let mut calls = 0;
        let mut at = Vec::new();
        let (accepted, lines) = captured(accept_with(
            || {
                calls += 1;
                assert!(calls <= 6, "the accept loop did not pause");
                at.push(tokio::time::Instant::now());
                let call = calls;
                async move {
                    if call <= 5 {
                        Err(io::Error::from(io::ErrorKind::InvalidInput))
                    } else {
                        Ok("accepted")
                    }
                }
            },
            Refusal::AcceptFailed,
        ));
        assert_eq!(accepted, "accepted");
        assert_eq!(calls, 6);
        for pair in at.windows(2) {
            assert!(
                pair[1] - pair[0] >= ACCEPT_ERROR_PAUSE,
                "accept attempts {:?} apart: the loop spins",
                pair[1] - pair[0]
            );
        }
        let warns: Vec<&Value> = lines
            .iter()
            .filter(|line| line["level"] == "WARN")
            .collect();
        assert_eq!(warns.len(), 1, "{lines:?}");
        assert_eq!(warns[0]["event"], "agent_irc_accept_failed");
        assert_eq!(warns[0]["fields"]["suppressed"], 0);
        assert!(
            warns[0]["fields"].get("peer").is_none(),
            "no peer text: {warns:?}"
        );
    }

    /// A connection ending ends the pause early, so the next attempt
    /// does not wait out the second (bead mimid-hehk.338).
    #[test]
    fn a_connection_ending_ends_the_accept_pause() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::pause();
            let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
            let mut connections: JoinSet<()> = JoinSet::new();
            connections.spawn(async move {
                let _ = closed_rx.await;
            });
            let attempts = Arc::new(AtomicUsize::new(0));
            let accept = {
                let attempts = Arc::clone(&attempts);
                accept_with(
                    move || {
                        let attempts = Arc::clone(&attempts);
                        async move {
                            let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                            assert!(attempt <= 2, "the accept loop spun");
                            Err::<(), _>(io::Error::from(io::ErrorKind::InvalidInput))
                        }
                    },
                    Refusal::FrontendSocketAcceptFailed,
                )
            };
            let mut waiting = Box::pin(accept_or_reap(accept, &mut connections, "test connection"));
            tokio::select! {
                biased;
                _ = &mut waiting => panic!("the accept completed"),
                () = tokio::task::yield_now() => {}
            }
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            closed_tx.send(()).unwrap();
            tokio::select! {
                biased;
                outcome = &mut waiting => assert!(outcome.is_none(), "a connection ended"),
                () = tokio::time::sleep(Duration::from_millis(1)) => { // clock is the event: the paused clock's deadline fails a pause that did not end.
                    panic!("the pause did not end when a connection ended")
                }
            }
        });
    }

    /// A connection task that panics is logged by the reap that ends the
    /// accept pause, not silently discarded (bead mimid-hehk.140).
    #[test]
    fn a_panicked_connection_is_logged() {
        let ((), lines) = captured(async {
            let mut connections: JoinSet<()> = JoinSet::new();
            connections.spawn(async { panic!("a test IRC connection panicked") });
            assert!(
                accept_or_reap(
                    std::future::pending::<()>(),
                    &mut connections,
                    "IRC connection",
                )
                .await
                .is_none()
            );
        });
        assert!(
            lines
                .iter()
                .any(|line| line["event"] == "agent_task_panicked"
                    && line["fields"]["task"] == "IRC connection"),
            "{lines:?}"
        );
    }

    /// A connection task that panics is logged when the listener drains
    /// its connections at shutdown (bead mimid-hehk.140).
    #[test]
    fn a_panicked_connection_is_logged_while_draining() {
        let ((), lines) = captured(async {
            let mut connections: JoinSet<()> = JoinSet::new();
            connections.spawn(async { panic!("a test IRC connection panicked") });
            mimid_agent_store::runner::reap_tasks(&mut connections, "IRC connection").await;
        });
        assert!(
            lines
                .iter()
                .any(|line| line["event"] == "agent_task_panicked"
                    && line["fields"]["task"] == "IRC connection"),
            "{lines:?}"
        );
    }

    /// One more connection than the handshake cap, and none of them
    /// finishes its handshake: only the cap's handshakes are running at
    /// the first deadline, and the rest wait in the listener's queue
    /// until a place frees (bead mimid-hehk.152). Before the cap, every
    /// one was spawned at once and all of them timed out here.
    #[test]
    fn incomplete_tls_handshakes_are_bounded() {
        assert_eq!(crate::MAX_TLS_HANDSHAKES, CAP);
        let dir = tempfile::tempdir().unwrap();
        let logins =
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap();
        let mut options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
        options.listen_tls = Some("127.0.0.1:0".parse().unwrap());
        options.ping_after = Duration::from_secs(3600);
        options.pong_within = Duration::from_secs(3600);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let lines = testing::lines(|| {
            runtime.block_on(async {
                let (listener, local_addr, tls) =
                    listen(&options, Some(server_config())).await.unwrap();
                let lobby = Arc::new(Lobby::new(&options, Arc::new(logins), None));
                let irc = IrcFrontEnd::with_users(listener, local_addr, tls, lobby, Vec::new());
                let tls_addr = irc.tls_addr().unwrap();
                let (_stop, stopped) = watch::channel(false);
                let serving = tokio::spawn(irc.serve(stopped));
                let mut clients = Vec::new();
                for _ in 0..=CAP {
                    clients.push(tokio::net::TcpStream::connect(tls_addr).await.unwrap());
                }
                // Every accept the listener will make before a handshake
                // ends, one scheduler turn per connection.
                for _ in 0..=CAP {
                    tokio::task::yield_now().await;
                }
                tokio::time::advance(crate::HANDSHAKE_WITHIN).await;
                // Stop before the clock moves again: the next handshake
                // would time out at 20 s.
                serving.abort();
                let _ = serving.await;
                drop(clients);
            });
        });
        let timeouts = lines
            .iter()
            .filter(|line| line["message"] == "IRC TLS handshake timed out")
            .count();
        assert_eq!(timeouts, CAP, "{lines:#?}");
    }

    /// An empty store's lobby, for a connection that only needs the
    /// unregistered commands.
    fn test_routes(
        options: &crate::IrcOptions,
        logins: Arc<mimid_agent_store::credentials::Logins>,
    ) -> Arc<Routes> {
        let lobby = Arc::new(Lobby::new(options, logins, None));
        Arc::new(Routes::new(lobby, Vec::new()))
    }

    /// With the handshake places full, a TLS connection waits in the
    /// listener's queue; a place freeing lets it be accepted (bead
    /// mimid-hehk.152).
    #[test]
    fn a_tls_accept_waits_for_a_handshake_place() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let tls = (listener, addr, TlsAcceptor::from(server_config()));
            let slots = Arc::new(Semaphore::new(1));
            let held = Arc::clone(&slots).acquire_owned().await.unwrap();
            let mut waiting = Box::pin(accept_tls(Some(&tls), &slots));
            let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
            tokio::select! {
                biased;
                _ = &mut waiting => panic!("accepted a TLS connection with no handshake place"),
                () = tokio::task::yield_now() => {}
            }
            drop(held);
            let (_stream, _peer, permit) = tokio::select! {
                biased;
                accepted = &mut waiting => accepted,
                () = tokio::time::sleep(Duration::from_secs(1)) => { // clock is the event: the paused clock's deadline fails an accept that did not resume.
                    panic!("the accept did not resume when a handshake place freed")
                }
            };
            assert_eq!(
                slots.available_permits(),
                0,
                "the accepted connection holds the place"
            );
            drop(permit);
            assert_eq!(slots.available_permits(), 1);
        });
    }

    /// A handshake that completes releases its place before the
    /// connection's registered life starts (bead mimid-hehk.152).
    #[test]
    fn a_completed_tls_handshake_frees_its_place() {
        let dir = tempfile::tempdir().unwrap();
        // Opened before the runtime: the write gate wants no async
        // thread without a turn (as src/conn.rs's TLS test).
        let logins = Arc::new(
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap(),
        );
        let options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let routes = test_routes(&options, logins);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let slots = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&slots).acquire_owned().await.unwrap();
            let (_stop, stopped) = watch::channel(false);
            let server = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                serve_tls(
                    TlsAcceptor::from(server_config()),
                    stream,
                    peer,
                    permit,
                    routes,
                    stopped,
                )
                .await;
            });
            let connector = tokio_rustls::TlsConnector::from(client_config());
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let client = connector
                .connect(
                    rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    stream,
                )
                .await
                .unwrap();
            for _ in 0..100 {
                if slots.available_permits() == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(
                slots.available_permits(),
                1,
                "the place is still held after the handshake"
            );
            drop(client);
            let _ = server.await;
        });
    }

    /// A handshake the client abandons releases its place (bead
    /// mimid-hehk.152).
    #[test]
    fn a_failed_tls_handshake_frees_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let logins = Arc::new(
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap(),
        );
        let options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let routes = test_routes(&options, logins);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let slots = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&slots).acquire_owned().await.unwrap();
            let (_stop, stopped) = watch::channel(false);
            let server = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                serve_tls(
                    TlsAcceptor::from(server_config()),
                    stream,
                    peer,
                    permit,
                    routes,
                    stopped,
                )
                .await;
            });
            let client = tokio::net::TcpStream::connect(addr).await.unwrap();
            drop(client);
            let _ = server.await;
            assert_eq!(slots.available_permits(), 1);
        });
    }

    /// A handshake that never finishes releases its place at
    /// [`crate::HANDSHAKE_WITHIN`] (bead mimid-hehk.152).
    #[test]
    fn a_timed_out_tls_handshake_frees_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let logins = Arc::new(
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap(),
        );
        let options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let routes = test_routes(&options, logins);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let slots = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&slots).acquire_owned().await.unwrap();
            let (_stop, stopped) = watch::channel(false);
            let server = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                serve_tls(
                    TlsAcceptor::from(server_config()),
                    stream,
                    peer,
                    permit,
                    routes,
                    stopped,
                )
                .await;
            });
            // Connects, then says nothing: the handshake cannot finish.
            let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _ = server.await;
            assert_eq!(slots.available_permits(), 1);
        });
    }

    /// A normal client still connects and is served over TLS (bead
    /// mimid-hehk.152).
    #[test]
    fn a_tls_client_connects_through_serve() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let logins =
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap();
        let mut options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
        options.listen_tls = Some("127.0.0.1:0".parse().unwrap());
        options.ping_after = Duration::from_secs(3600);
        options.pong_within = Duration::from_secs(3600);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (listener, local_addr, tls) =
                listen(&options, Some(server_config())).await.unwrap();
            let lobby = Arc::new(Lobby::new(&options, Arc::new(logins), None));
            let irc = IrcFrontEnd::with_users(listener, local_addr, tls, lobby, Vec::new());
            let tls_addr = irc.tls_addr().unwrap();
            let (stop, stopped) = watch::channel(false);
            let serving = tokio::spawn(irc.serve(stopped));
            let connector = tokio_rustls::TlsConnector::from(client_config());
            let stream = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
            let client = connector
                .connect(
                    rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    stream,
                )
                .await
                .unwrap();
            let mut client = BufReader::new(client);
            client.write_all(b"CAP LS 302\r\n").await.unwrap();
            client.flush().await.unwrap();
            let mut line = String::new();
            let read = tokio::time::timeout(Duration::from_secs(10), client.read_line(&mut line))
                .await
                .expect("the server answered");
            assert!(read.unwrap() > 0, "the server closed the connection");
            assert!(line.starts_with(":irc.test CAP * LS"), "{line:?}");
            stop.send_replace(true);
            serving.await.unwrap();
        });
    }

    /// Bead mimid-hehk.134: once `serve` stops accepting, it waits for
    /// every connection task. A TLS peer that does not read must not keep
    /// that join loop, and so the daemon's stop, waiting for ever.
    #[test]
    fn the_join_loop_ends_with_a_tls_peer_that_does_not_read() {
        use tokio::io::{AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let logins =
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap();
        let mut options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
        options.ping_after = Duration::from_secs(3600);
        // The flush gives up with answers still queued, and the
        // shutdown that follows must be bounded too.
        options.pong_within = Duration::from_secs(1);
        let routes = test_routes(&options, Arc::new(logins));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async move {
            // A transport smaller than any TLS record, so the answers
            // cannot all reach a client that does not read.
            let (client, server) = tokio::io::duplex(64);
            let acceptor = TlsAcceptor::from(server_config());
            let connector = tokio_rustls::TlsConnector::from(client_config());
            let server = async move { acceptor.accept(server).await.unwrap() };
            let client = connector.connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                client,
            );
            let (server, client) = tokio::join!(server, client);
            let client = client.unwrap();
            let (stop, stopped) = watch::channel(false);
            let mut connections = JoinSet::new();
            let peer = "127.0.0.1:6697".parse().unwrap();
            connections.spawn(crate::conn::run(routes, server, peer, "tcp", stopped));
            let mut client = BufReader::new(client);
            client.write_all(b"CAP LS 302\r\n").await.unwrap();
            client.flush().await.unwrap();
            // Never read again, and stop the daemon.
            stop.send_replace(true);
            let joined =
                tokio::time::timeout(Duration::from_secs(10), join_connections(&mut connections))
                    .await;
            assert!(
                joined.is_ok(),
                "the join loop waited for a TLS peer that did not read"
            );
            drop(client);
        });
    }
}
