//! [`IrcFrontEnd`]: the plain listener, the accept loop, and the front
//! end's part of every save.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use mimid_agent_store::api::{ApiFuture, Authenticator, StoreApi};
use mimid_agent_store::{Change, Frontend, State, Store};
use mimid_frontend_client::{ChangeHook, Client, LoadedKeys};
use tokio::net::TcpListener;
use tokio::sync::watch;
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
    /// Serves `store`'s user from now on, with `credentials`, tailnet
    /// identity and REHASH as the front end has them switched on, and
    /// with `pushes` soju.im/webpush over that user's subscriptions,
    /// delivered by the task this returns until `stop` becomes true.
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
        if let Some(identity) = lobby.peer_identity() {
            let _ = shared.peer_identity.set(identity);
        }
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
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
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

/// Accepts on the TLS listener, or never without one.
async fn accept_tls(
    tls: Option<&(TcpListener, SocketAddr, TlsAcceptor)>,
) -> std::io::Result<(tokio::net::TcpStream, SocketAddr)> {
    match tls {
        Some((listener, _, _)) => accept(listener).await,
        None => std::future::pending().await,
    }
}

/// The next connection on `listener`, with Nagle's algorithm off
/// (`TCP_NODELAY`; bead mimid-6z9i): the server's lines are small writes,
/// often several back to back, and with it on each after the first waits
/// for the client's delayed ACK, about 40 ms on Linux. A socket on which
/// it cannot be set is served anyway.
async fn accept(listener: &TcpListener) -> std::io::Result<(tokio::net::TcpStream, SocketAddr)> {
    let (stream, peer) = listener.accept().await?;
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!(
            peer = %peer,
            error = &error as &dyn std::error::Error,
            "TCP_NODELAY could not be set"
        );
    }
    Ok((stream, peer))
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

    /// The connection to the agent of a front end made by
    /// [`IrcFrontEnd::connect`], for the requests a program around it
    /// sends itself (the `mimid-irc` program's `PeerIdentify`, decision
    /// mimid-1wgh.270); `None` in the agent's process.
    #[must_use]
    pub fn agent_client(&self) -> Option<Client> {
        self.users.iter().find_map(|shared| match &shared.agent {
            Agent::Remote(client) => Some(client.clone()),
            Agent::InProcess { .. } => None,
        })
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

    /// Switches on tailnet identity (docs/design/frontend-auth.md §4.6):
    /// `identity` says who a peer is before any credential, and the
    /// rules behind it are the daemon's. Called once, before
    /// [`IrcFrontEnd::serve`]; a second call changes nothing.
    pub fn enable_peer_identity(&self, identity: Arc<dyn crate::PeerIdentity>) {
        self.lobby.enable_peer_identity(Arc::clone(&identity));
        for shared in &self.users {
            let _ = shared.peer_identity.set(Arc::clone(&identity));
        }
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
        for shared in &self.users {
            if let Some(push) = shared.web_push() {
                connections.spawn(crate::webpush::run(Arc::clone(shared), push, stop.clone()));
            }
        }
        loop {
            tokio::select! {
                accepted = accept_tls(self.tls.as_ref()) => match accepted {
                    Ok((stream, peer)) => {
                        let Some((_, _, acceptor)) = &self.tls else { continue };
                        let acceptor = acceptor.clone();
                        let routes = Arc::clone(&self.routes);
                        let stop = stop.clone();
                        connections.spawn(async move {
                            match tokio::time::timeout(crate::HANDSHAKE_WITHIN, acceptor.accept(stream)).await {
                                Ok(Ok(stream)) => {
                                    tracing::debug!(peer = %peer, "IRC connection over TLS");
                                    run(routes, stream, peer, stop).await;
                                }
                                Ok(Err(error)) => tracing::debug!(
                                    peer = %peer,
                                    error = &error as &dyn std::error::Error,
                                    "IRC TLS handshake failed"
                                ),
                                Err(_) => tracing::debug!(peer = %peer, "IRC TLS handshake timed out"),
                            }
                        });
                    }
                    Err(error) => tracing::warn!(
                        name: "agent_irc_accept_failed",
                        error = &error as &dyn std::error::Error,
                        "accepting an IRC TLS connection failed"
                    ),
                },
                () = stopped(&mut stop) => break,
                accepted = accept(&self.listener) => match accepted {
                    Ok((stream, peer)) => {
                        // Any peer that can reach the address is served;
                        // the credential check before registration ends
                        // is what guards the account (decision
                        // mimid-1wgh.92).
                        tracing::debug!(peer = %peer, "IRC connection");
                        connections.spawn(run(Arc::clone(&self.routes), stream, peer, stop.clone()));
                    }
                    Err(error) => tracing::warn!(
                        name: "agent_irc_accept_failed",
                        error = &error as &dyn std::error::Error,
                        "accepting an IRC connection failed"
                    ),
                },
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }
        while connections.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server's end of an IRC connection has Nagle's algorithm off.
    #[tokio::test]
    async fn accepted_connections_have_nagle_off() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, peer) = accept(&listener).await.unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        assert!(stream.nodelay().unwrap(), "TCP_NODELAY is not set");
    }
}
