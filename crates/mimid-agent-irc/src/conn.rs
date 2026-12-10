//! One connection: a reader task that cuts the input into lines, and the
//! session loop, which handles the client's lines, the change feed and
//! the keepalive, and writes what it has to say after each.
//!
//! # Limitations
//!
//! - Lines are written in the session's own task; a client that does not
//!   read for [`crate::IrcOptions::pong_within`] is closed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use mimid_agent_store::Store;
use mimid_agent_store::api::{Authenticator, StoreApi};
use mimid_agent_store::record::Key;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::Instant;

use crate::IrcOptions;
use crate::line::{self, MAX_CLIENT_TAGS, MAX_LINE, Out};
use crate::names::{Identity, Names};
use mimid_agent_store::credentials::limits::LOGIN_WITHIN;
use mimid_agent_store::credentials::{Credentials, Login};

/// The longest line the reader keeps: tags and the rest at their limits.
const MAX_READ: usize = MAX_CLIENT_TAGS + MAX_LINE;

/// Lines read ahead of the session.
const READ_AHEAD: usize = 16;

/// The server NOTICE to every registered connection when, outside the
/// agent's process, the connection to the agent ends (decision
/// mimid-1wgh.301). INVENTED, NOT FROM SPEC.
pub(crate) const AGENT_GONE: &str = "mimid: the agent is not running: what you see is what \
     this server last had, and what you send is refused, not queued, until it is back";

/// The server NOTICE when the agent is back (decision mimid-1wgh.301).
/// INVENTED, NOT FROM SPEC.
pub(crate) const AGENT_BACK: &str = "mimid: the agent is back";

/// The software version in 002, 004, 351 and CTCP VERSION.
pub(crate) const VERSION: &str = concat!("mimid-agent-irc-", env!("CARGO_PKG_VERSION"));

/// What the two traits do not carry, and so where the front end runs:
/// in the agent's process or outside it, over the front-end socket.
pub(crate) enum Agent {
    /// In the agent's process. The `*mimid` commands that mean the same
    /// on every front end run here, over the store itself
    /// ([`mimid_agent_store::service::run`], whose `Caller` hands out a
    /// `Store`), and `password add` writes to the credential table.
    InProcess {
        /// The same store as [`Shared::store`].
        store: Arc<Store>,
        /// The same table as [`Shared::credentials`].
        credentials: Arc<Credentials>,
    },
    /// Outside it: those commands are sent to the agent as `Service`
    /// (decision mimid-1wgh.265, D5), and whether the agent is up is the
    /// client's status (decision mimid-1wgh.267, D7).
    Remote(mimid_frontend_client::Client),
}

impl Agent {
    /// Whether the front end runs outside the agent and cannot reach it
    /// now: what a failed login or an empty answer is then told by
    /// (decision mimid-1wgh.301).
    pub(crate) fn is_down(&self) -> bool {
        match self {
            Self::InProcess { .. } => false,
            Self::Remote(client) => client.boot().is_none(),
        }
    }
}

/// What every connection of one front end shares.
pub(crate) struct Shared {
    /// The records and the user's actions: the agent's [`Store`] in
    /// process, a [`mimid_frontend_client::Client`] outside it.
    pub(crate) store: Arc<dyn StoreApi>,
    /// Lock order ([`crate::locks`]): the store's sync lock, its agent,
    /// its state, then these names, then the leaf locks below (the part
    /// reasons, the sessions, the command counts), each held by one
    /// method that takes nothing else while it holds it.
    pub(crate) names: Arc<Mutex<Names>>,
    pub(crate) server: String,
    /// The credential checks: the agent's [`Credentials`] in process,
    /// the agent's answers over the socket outside it.
    pub(crate) credentials: Arc<dyn Authenticator>,
    /// In process or not ([`Agent`]).
    pub(crate) agent: Agent,
    ping_after: Duration,
    pong_within: Duration,
    /// When the front end started, for 003.
    pub(crate) created: String,
    /// The same instant in milliseconds, for `STATS u`, which reports a
    /// duration where 003 reports a date.
    pub(crate) started_ms: u64,
    /// The reason of the user's last PART of each room on any connection,
    /// by room key, for the PART the other connections show (§7.16). MIMI
    /// carries no reason for a leave, so it reaches no one else.
    part_reasons: Mutex<HashMap<Key, String>>,
    /// The Web Push sender, once switched on (soju.im/webpush, §7.35).
    pub(crate) web_push: std::sync::OnceLock<Arc<crate::webpush::WebPush>>,
    /// Tailnet identity, once switched on (docs/design/frontend-auth.md
    /// §4.6): who the daemon says a peer is, before any credential.
    pub(crate) peer_identity: std::sync::OnceLock<Arc<dyn crate::PeerIdentity>>,
    /// Reading the daemon's configuration file again, once switched on
    /// (docs/design/agent-frontends.md §7.38): what `REHASH` asks for.
    pub(crate) reload: std::sync::OnceLock<Arc<dyn crate::Reload>>,
    /// Every registered connection, so `/msg *mimid tailnet` can list the
    /// matched nodes with their open sessions (§4.6; bead
    /// mimid-e13m.18). A connection adds itself when registration ends
    /// and takes itself out when it closes.
    sessions: Mutex<BTreeMap<u64, SessionInfo>>,
    /// The next session id; ids are never reused.
    next_session: std::sync::atomic::AtomicU64,
    /// The most connections registered at one time since the daemon
    /// started, which LUSERS gives as the maximum of 265 and 266
    /// (`crate::command`).
    peak_sessions: std::sync::atomic::AtomicUsize,
    /// Each command this front end has parsed, by its upper-case verb,
    /// with how many arrived and how many bytes they took: what `STATS
    /// m` reports (RPL_STATSCOMMANDS, `<command> <count> <byte count>
    /// <remote count>`).
    ///
    /// Over every connection of this user and not one, because the
    /// numeric describes the server's own usage. Ordered, so the report
    /// does not change order between calls.
    commands: Mutex<BTreeMap<String, (u64, u64)>>,
}

/// One registered connection, as `/msg *mimid tailnet` lists it.
#[derive(Debug, Clone)]
pub(crate) struct SessionInfo {
    /// Where it came from.
    pub(crate) peer: SocketAddr,
    /// The tailnet node the daemon matched, if any.
    pub(crate) node: Option<String>,
    /// Whether that node, rather than a credential, let it in.
    pub(crate) by_tailnet: bool,
    /// The credential that let it in, if one did.
    pub(crate) credential: Option<String>,
    /// When it registered, in milliseconds.
    pub(crate) since_ms: u64,
}

/// A connection's place in [`Shared::sessions`], taken out when dropped.
pub(crate) struct Registered {
    shared: Arc<Shared>,
    id: u64,
}

impl Drop for Registered {
    fn drop(&mut self) {
        self.shared
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

impl Shared {
    /// Counts one parsed command of `verb`, arriving in `bytes` bytes.
    pub(crate) fn count_command(&self, verb: &str, bytes: u64) {
        let mut counts = self
            .commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = counts.entry(verb.to_owned()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(bytes);
    }

    /// Each verb counted, with its count and byte total, in verb order.
    pub(crate) fn command_counts(&self) -> Vec<(String, u64, u64)> {
        self.commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(verb, (count, bytes))| (verb.clone(), *count, *bytes))
            .collect()
    }

    pub(crate) fn new(
        store: Arc<dyn StoreApi>,
        names: Arc<Mutex<Names>>,
        options: IrcOptions,
        credentials: Arc<dyn Authenticator>,
        agent: Agent,
    ) -> Self {
        Self {
            store,
            names,
            server: options.server_name,
            credentials,
            agent,
            ping_after: options.ping_after,
            pong_within: options.pong_within,
            created: mimid_agent_store::convert::utc_date(crate::render::now_ms()),
            started_ms: crate::render::now_ms(),
            commands: Mutex::new(BTreeMap::new()),
            part_reasons: Mutex::new(HashMap::new()),
            web_push: std::sync::OnceLock::new(),
            peer_identity: std::sync::OnceLock::new(),
            reload: std::sync::OnceLock::new(),
            sessions: Mutex::new(BTreeMap::new()),
            next_session: std::sync::atomic::AtomicU64::new(1),
            peak_sessions: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Keeps `reason` as the user's reason for leaving room `key`, or
    /// forgets it (`None`).
    pub(crate) fn set_part_reason(&self, key: &str, reason: Option<&str>) {
        let mut reasons = self
            .part_reasons
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match reason {
            Some(reason) => reasons.insert(key.to_owned(), reason.to_owned()),
            None => reasons.remove(key),
        };
    }

    /// The reason the user gave on a connection of this front end for
    /// leaving room `key`, if any.
    pub(crate) fn part_reason(&self, key: &str) -> Option<String> {
        self.part_reasons
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned()
    }

    /// The Web Push sender, if switched on.
    pub(crate) fn web_push(&self) -> Option<Arc<crate::webpush::WebPush>> {
        self.web_push.get().cloned()
    }

    /// Tailnet identity, if the daemon switched it on.
    pub(crate) fn peer_identity(&self) -> Option<Arc<dyn crate::PeerIdentity>> {
        self.peer_identity.get().cloned()
    }

    /// Reading the configuration file again, if the daemon switched it
    /// on; `None` for a daemon that was configured in code and has no
    /// file to read.
    pub(crate) fn reload(&self) -> Option<Arc<dyn crate::Reload>> {
        self.reload.get().cloned()
    }

    /// Every registered connection, oldest first.
    pub(crate) fn sessions(&self) -> Vec<SessionInfo> {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// How many connections are registered.
    pub(crate) fn session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The most connections that were registered at one time since the
    /// daemon started.
    pub(crate) fn peak_sessions(&self) -> usize {
        self.peak_sessions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Adds `info` to the registry; the place is taken out when the
    /// returned guard drops.
    pub(crate) fn register(self: &Arc<Self>, info: SessionInfo) -> Registered {
        let id = self
            .next_session
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            sessions.insert(id, info);
            // Raised under the registry's own lock, so the mark cannot
            // miss a connection that registered between the insert and
            // the read.
            self.peak_sessions
                .fetch_max(sessions.len(), std::sync::atomic::Ordering::Relaxed);
        }
        Registered {
            shared: Arc::clone(self),
            id,
        }
    }

    /// The names, locked. Taken after the store's state lock, never
    /// before, and never held across an await ([`crate::locks`]).
    pub(crate) fn names(&self) -> MutexGuard<'_, Names> {
        self.names.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The credential `presented` is, if any, refused if `username` (SASL
    /// PLAIN's authcid) is not its user's name: `None` also outside the
    /// agent's process while the agent cannot be asked, which
    /// [`Session::login_failed`] then says. Whether the login has a user
    /// this front end serves is [`Routes::route`]'s.
    pub(crate) async fn check_password(
        &self,
        presented: &[u8],
        username: Option<&[u8]>,
    ) -> Option<Login> {
        self.credentials.check_plain(presented, username).await
    }

    /// Whether `nick`, sent with `PASS`, is the name of this front end's
    /// user (docs/design/multi-user-agent.md §4: the IRC nick with `PASS`
    /// is the username), under the casemapping, as a nick is compared
    /// anywhere.
    pub(crate) fn nick_is_user(&self, nick: &str) -> bool {
        mimid_agent_core::users::name_of(self.store.user())
            .is_some_and(|name| crate::names::fold(nick) == crate::names::fold(name))
    }

    /// Whether this front end serves `login`'s user: in the agent's
    /// process, the user whose credential matched must be this store's
    /// (docs/design/multi-user-agent.md §3). Outside the process the agent
    /// checked it and no `Tenant` crosses the socket.
    fn serves(&self, login: &Login) -> bool {
        match &self.agent {
            Agent::InProcess { store, .. } => login.tenant() == Some(store.tenant()),
            Agent::Remote(_) => true,
        }
    }
}

/// The users one front end serves, each with its [`Shared`] over that
/// user's one store, and where a connection starts before a login picks
/// its user (docs/design/multi-user-agent.md §5; bead mimid-vc8m.6).
///
/// A connection begins on the lobby, which is the first user's `Shared`,
/// for what registration needs before anyone is logged in: the server
/// name, the credential checks (which are the database's, across users),
/// the limiter, the keepalive, tailnet identity, and whether Web Push is
/// on and its VAPID key (one for the process). Nothing before
/// registration reads the store. Once a login has a user, the connection
/// moves to that user's `Shared` ([`Routes::route`]) for its life, so
/// every connection of one user is served by the same store and sees the
/// same change feed, as with a bouncer.
pub(crate) struct Routes {
    lobby: Arc<Shared>,
    users: Vec<Arc<Shared>>,
}

impl Routes {
    /// `users`, the first of which is the lobby: at least one.
    pub(crate) fn new(users: Vec<Arc<Shared>>) -> Option<Self> {
        let lobby = Arc::clone(users.first()?);
        Some(Self { lobby, users })
    }

    /// Where a connection starts.
    pub(crate) fn lobby(&self) -> &Arc<Shared> {
        &self.lobby
    }

    /// Every user's `Shared`.
    pub(crate) fn all(&self) -> &[Arc<Shared>] {
        &self.users
    }

    /// The `Shared` of `login`'s user, if this front end serves it: the
    /// one place a connection is bound to its user. A login of a user
    /// this front end does not run (a user disabled since the start, or
    /// none) is no login here.
    pub(crate) fn route(&self, login: &Login) -> Option<Arc<Shared>> {
        self.users
            .iter()
            .find(|shared| shared.serves(login))
            .cloned()
    }

    /// The one user's `Shared`, for a login that names no user (a matched
    /// tailnet node, docs/design/frontend-auth.md §4.6): `None` when this
    /// front end serves several users, since nothing then says whose the
    /// connection is.
    pub(crate) fn only(&self) -> Option<Arc<Shared>> {
        match self.users.as_slice() {
            [only] => Some(Arc::clone(only)),
            _ => None,
        }
    }
}

/// What the reader hands the session.
enum Incoming {
    /// One line, without its line ending.
    Line(Vec<u8>),
    /// A line longer than [`MAX_READ`]; it was dropped.
    TooLong,
}

/// The capabilities a client turned on.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Caps {
    pub(crate) sasl: bool,
    pub(crate) message_tags: bool,
    pub(crate) server_time: bool,
    pub(crate) echo_message: bool,
    pub(crate) batch: bool,
    pub(crate) chathistory: bool,
    pub(crate) event_playback: bool,
    pub(crate) read_marker: bool,
    pub(crate) webpush: bool,
    pub(crate) message_redaction: bool,
    pub(crate) multi_prefix: bool,
    pub(crate) account_tag: bool,
    pub(crate) extended_join: bool,
    pub(crate) standard_replies: bool,
    pub(crate) metadata: bool,
    pub(crate) userhost_in_names: bool,
}

impl Caps {
    /// Whether tag `key` is written to a client with these capabilities.
    ///
    /// `message-tags` is support for every well-formed tag. Without it,
    /// `account-tag`, `server-time` and `batch` each "implicitly depend
    /// on the tag format", and a client that negotiates one of them
    /// "MUST support the full tag format"
    /// (~/PROJECT/IETF/specs/ircv3-message-tags.md, "Capabilities"), so
    /// that capability's own tag is written to it and no other: the same
    /// section says implementations "SHOULD NOT assume support for all
    /// tags when an individual tag capability is negotiated". HexChat is
    /// the client this is for: it negotiates `server-time` and
    /// `account-tag` and not `message-tags`
    /// (docs/design/client-survey.md §2 "What the clients use").
    pub(crate) fn takes_tag(&self, key: &str) -> bool {
        self.message_tags
            || (self.account_tag && key == "account")
            || (self.server_time && key == "time")
            || (self.batch && key == "batch")
    }
}

/// What the session showed of a channel.
#[derive(Debug, Clone)]
pub(crate) struct ChannelView {
    /// The channel name.
    pub(crate) name: String,
    /// The topic shown.
    pub(crate) topic: String,
    /// Members shown, by user URI, with whether they are shown as `@`.
    pub(crate) members: BTreeMap<String, bool>,
    /// The access shown: whether the room is discoverable and open
    /// (`-s` and `-i`; decision mimid-1wgh.318).
    pub(crate) access: (bool, bool),
}

/// What the session showed of a message.
#[derive(Debug, Clone, Default)]
pub(crate) struct ShownMessage {
    /// The edit time last shown.
    pub(crate) edited_at: Option<u64>,
    /// The reference octets of the latest version shown, which a reply
    /// or reaction from this connection names (mimi-content-10 §4.1;
    /// docs/design/agent-frontends.md §7.26); `None` for a message shown
    /// with no MIMI message ID.
    pub(crate) version: Option<mimid_agent_store::convert::MessageRef>,
    /// Whether its retraction was shown.
    pub(crate) retracted: bool,
    /// The reactions shown, by key: who reacted, by URI, and the
    /// reaction, so that taking one back can be shown after the record
    /// lost it.
    pub(crate) reactions: BTreeMap<Key, (String, String)>,
}

/// One connection's state.
pub(crate) struct Session {
    /// The lobby until a login picks the user, then that user's
    /// ([`Routes`]).
    pub(crate) shared: Arc<Shared>,
    /// The users this front end serves.
    pub(crate) routes: Arc<Routes>,
    pub(crate) peer: SocketAddr,
    /// What is to be written after this turn.
    out: Vec<u8>,
    pub(crate) caps: Caps,
    /// The client is past `CAP LS` or `CAP REQ` and has not sent `CAP
    /// END`.
    pub(crate) cap_negotiating: bool,
    /// What the last PASS logged in as: `None` before any, `Some(None)`
    /// for a wrong one.
    pub(crate) pass: Option<Option<Login>>,
    /// The credential the connection logged in with, once registered.
    pub(crate) login: Option<Login>,
    /// Who the daemon said this peer is, asked once when the connection
    /// arrived (docs/design/frontend-auth.md §4.6). `Some` means the
    /// connection may register with no credential, and that any
    /// credential it does send succeeds.
    pub(crate) tailnet: Option<crate::PeerName>,
    /// Whether the node, and not a credential, is what let this
    /// connection register: then it closes when the node stops matching
    /// (§4.6). A connection that sent a credential that checked out is
    /// an ordinary session and lives by §3.7 instead.
    pub(crate) by_tailnet: bool,
    /// This connection's place in the registry, from registration until
    /// it closes (§4.6).
    pub(crate) registered: Option<Registered>,
    /// Where an AUTHENTICATE exchange stands.
    pub(crate) sasl: crate::sasl::Sasl,
    /// What SASL logged in as, before registration ends.
    pub(crate) sasl_login: Option<Login>,
    /// Whether a SASL exchange failed: then PASS is not looked at.
    pub(crate) sasl_failures: bool,
    /// The user the last login attempt named (the `<name>` of its app
    /// password, PLAIN's authcid, SCRAM's username), for the limiter's
    /// count per name (docs/design/multi-user-agent.md §4). Never logged.
    pub(crate) login_name: Option<String>,
    /// The connection's place under the caps on connections not logged
    /// in; dropped at login.
    pub(crate) unauthenticated: Option<mimid_agent_store::credentials::limits::Unauthenticated>,
    /// The nick the client asked for.
    pub(crate) client_nick: Option<String>,
    pub(crate) got_user: bool,
    /// The user's identity, once registered.
    pub(crate) me: Option<Identity>,
    pub(crate) feed: Option<broadcast::Receiver<u64>>,
    /// The last change applied.
    pub(crate) mark: u64,
    /// The channels shown, by room key.
    pub(crate) channels: BTreeMap<Key, ChannelView>,
    pub(crate) shown: HashMap<Key, ShownMessage>,
    pub(crate) invites_shown: BTreeSet<u64>,
    /// The nicks this connection monitors, by folded nick, with the nick
    /// as the client sent it and the verdict last reported for it
    /// ([`crate::monitor`]). Per connection and never persisted: a
    /// reconnect starts empty, which is what a client that re-sends
    /// `MONITOR +` after registration expects.
    pub(crate) monitor: BTreeMap<String, crate::monitor::Monitored>,
    /// The name this connection sent JOIN for to accept an invite, by the room's
    /// URI, until the room arrives: a one-to-one room is a query, so the
    /// name is answered with JOIN and PART (docs/irc-lessons.md "Answer
    /// a JOIN under the name it asked for").
    pub(crate) accepted_names: HashMap<String, String>,
    /// Messages and reactions this connection sent, not yet seen on the
    /// feed.
    pub(crate) own_sends: HashSet<Key>,
    /// By msgid, messages a `*mimid` command run at the agent sent from
    /// this connection (`burn`), not yet seen on the feed: outside the
    /// agent's process the agent picks the key, and its answer names the
    /// msgid (bead mimid-1wgh.138.22).
    pub(crate) own_msgids: HashSet<String>,
    /// Messages this connection said were too large to show
    /// ([`Session::show_too_large`]), so each is said once.
    pub(crate) too_large_shown: HashSet<Key>,
    /// The pack list the last `xdcc list` built, which `xdcc send` and
    /// `xdcc info` number into (bead mimid-kcea). Per connection and per
    /// list, as a file-serving bot's pack list is: a later list
    /// renumbers it.
    pub(crate) packs: Vec<crate::service::Pack>,
    /// The room URIs the last `*mimid catalogue` listing numbered, the
    /// first numbered 1, which a later `lookup`, `join`, `forget-room` or
    /// `access` with a number names (decision mimid-1wgh.343 item 1).
    /// Per connection and per listing, as the packs are.
    pub(crate) catalogue_numbers: Vec<String>,
    /// Whether this connection was told what a look-up reveals
    /// (docs/design/room-catalogue.md §5.1 rule 5): once per connection.
    pub(crate) lookup_warned: bool,
    /// While a CTCP query of a service verb runs, the lines the service
    /// says, held to be sent as its framed CTCP replies once it is done
    /// (`Session::service_by_ctcp`; decision mimid-1wgh.357); `None`
    /// otherwise, when the service says each line as it comes.
    pub(crate) ctcp_answer: Option<Vec<String>>,
    /// When the connection registered, in milliseconds.
    pub(crate) connected_at: u64,
    /// Received messages with a read rule whose lines are queued: once
    /// written to the client, they are read (docs/design/agent-frontends.md
    /// §7.22).
    pub(crate) delivered: Vec<Key>,
    /// The batches opened so far, for the next batch's reference.
    pub(crate) batches: u64,
    /// The metadata keys this connection subscribed to, which bound
    /// what `METADATA SUBS` lists and what a `SYNC` answers
    /// (~/PROJECT/IETF/specs/ircv3-metadata.md, `SUB`); at most
    /// [`crate::command::MAX_METADATA_SUBS`]. Per connection, since the
    /// spec's subscription list is the client's and not the user's.
    pub(crate) metadata_subs: BTreeSet<String>,
    /// The metadata values this connection was last told, by user URI or
    /// channel name and key, so a change is notified once and an
    /// unrelated one is not (bead mimid-i0id.13).
    ///
    /// Bounded by what the connection can see rather than by a cap:
    /// `ircv3-metadata.md` says a client receives updates for itself,
    /// the channels it is joined to, the other clients in them and the
    /// users it monitors, and an entry for anything else is dropped when
    /// a change names it.
    pub(crate) metadata_shown: BTreeMap<(String, String), String>,
    /// Close after writing what is queued.
    pub(crate) closing: bool,
    seen_first_line: bool,
}

impl Session {
    fn new(routes: Arc<Routes>, peer: SocketAddr) -> Self {
        Self {
            shared: Arc::clone(routes.lobby()),
            routes,
            peer,
            out: Vec::new(),
            caps: Caps::default(),
            cap_negotiating: false,
            pass: None,
            login: None,
            tailnet: None,
            by_tailnet: false,
            registered: None,
            sasl: crate::sasl::Sasl::Idle,
            sasl_login: None,
            sasl_failures: false,
            login_name: None,
            unauthenticated: None,
            client_nick: None,
            got_user: false,
            me: None,
            feed: None,
            mark: 0,
            channels: BTreeMap::new(),
            shown: HashMap::new(),
            invites_shown: BTreeSet::new(),
            monitor: BTreeMap::new(),
            accepted_names: HashMap::new(),
            own_sends: HashSet::new(),
            own_msgids: HashSet::new(),
            too_large_shown: HashSet::new(),
            packs: Vec::new(),
            catalogue_numbers: Vec::new(),
            lookup_warned: false,
            ctcp_answer: None,
            connected_at: 0,
            delivered: Vec::new(),
            batches: 0,
            metadata_subs: BTreeSet::new(),
            metadata_shown: BTreeMap::new(),
            closing: false,
            seen_first_line: false,
        }
    }

    /// Queues `out`, with the tags this client takes.
    pub(crate) fn send(&mut self, out: &Out) {
        let wire = self.tags_taken(out).to_wire(true);
        self.out.extend_from_slice(wire.as_bytes());
    }

    /// `out` with the tags this client does not take dropped
    /// ([`Caps::takes_tag`]).
    fn tags_taken(&self, out: &Out) -> Out {
        if self.caps.message_tags || out.tags.is_empty() {
            return out.clone();
        }
        let mut taken = out.clone();
        taken.tags.retain(|(key, _)| self.caps.takes_tag(key));
        taken
    }

    /// What is left of [`MAX_LINE`] for the last parameter of `probe`,
    /// the tags this client takes counted in.
    ///
    /// Tags have a budget of their own, "the size limit for the rest of
    /// the message remains unchanged at 512 bytes"
    /// (~/PROJECT/IETF/specs/ircv3-message-tags.md, "Size limit"), and
    /// charging them to the 512 as well is this front end's own
    /// narrowing: every line it writes then fits 512 octets tags
    /// included, which is what the test harness asserts of each one.
    pub(crate) fn room_for(&self, probe: &Out) -> usize {
        self.tags_taken(probe).room_for_trailing(true)
    }

    /// The octets `out` takes on the wire for this client, the tags it
    /// takes counted in: for a caller whose room is in a middle
    /// parameter and not the last ([`Session::room_for`]).
    pub(crate) fn wire_len(&self, out: &Out) -> usize {
        self.tags_taken(out).to_wire(true).len()
    }

    /// Queues `wire`, a whole line with its CR-LF.
    pub(crate) fn send_raw(&mut self, wire: &str) {
        self.out.extend_from_slice(wire.as_bytes());
    }

    /// The nick numerics and CAP go to: the user's once registered, else
    /// `*`.
    pub(crate) fn target(&self) -> String {
        self.me
            .as_ref()
            .map_or_else(|| "*".to_owned(), |me| me.nick.clone())
    }

    /// Queues numeric `code` to the client, with `params` after its nick.
    pub(crate) fn numeric(&mut self, code: &str, params: &[&str]) {
        let mut all = vec![self.target()];
        all.extend(params.iter().map(|p| (*p).to_owned()));
        let out = Out::new(&self.shared.server, code, all);
        self.send(&out);
    }

    /// Queues `out` with its last parameter cut, on a UTF-8 boundary, to
    /// fit the line limit: for peer text that is not split over lines
    /// (a topic).
    pub(crate) fn send_cut(&mut self, mut out: Out) {
        out.cut_to_room(self.room_for(&out));
        self.send(&out);
    }

    /// Queues numeric `code` as [`Session::numeric`] does, its last
    /// parameter cut to fit ([`Session::send_cut`]).
    pub(crate) fn numeric_cut(&mut self, code: &str, params: &[&str]) {
        let mut all = vec![self.target()];
        all.extend(params.iter().map(|p| (*p).to_owned()));
        let out = Out::new(&self.shared.server, code, all);
        self.send_cut(out);
    }

    /// Queues `FAIL <command> <code> [<context>...] <description>` from
    /// the server, its description cut to fit
    /// (~/PROJECT/IETF/specs/ircv3-standard-replies.md, "Message
    /// Format"; the `standard-replies` capability).
    ///
    /// `command` is `*` where the reply "is initiated outside the
    /// context of a client command" or "the client command is not
    /// available or cannot be relayed" (ibid.), which is the case for a
    /// line that could not be parsed.
    pub(crate) fn fail(&mut self, command: &str, code: &str, context: &[&str], description: &str) {
        let mut params = vec![command.to_owned(), code.to_owned()];
        params.extend(context.iter().map(|c| (*c).to_owned()));
        params.push(description.to_owned());
        let server = self.shared.server.clone();
        self.send_cut(Out::new(&server, "FAIL", params));
    }

    /// Tells the client, if `outcome` is a change the provider could not
    /// be reached for, that it is queued (bead mimid-7n7n.26), in place of
    /// the error it would have had: the agent sends it when it can.
    /// `what` names the change, as "your reaction in #room".
    pub(crate) fn tell_if_change_queued(
        &mut self,
        what: &str,
        outcome: mimid_agent_store::action::Outcome,
    ) {
        if outcome == mimid_agent_store::action::Outcome::Queued {
            self.server_notice(&format!(
                "Not sent yet: {what} is queued and will be sent when your provider \
                 can be reached."
            ));
        }
    }

    /// Tells the client, if `sent` is a message the provider could not be
    /// reached for, that it is queued (bead mimid-7n7n.19): the agent
    /// sends it when it can, and the line shows it then, as any other
    /// message this connection sent. `target` is what the client sent
    /// it to.
    pub(crate) fn tell_if_queued(
        &mut self,
        target: &str,
        sent: &mimid_agent_store::record::Message,
    ) {
        if sent.delivery == mimid_agent_store::record::Delivery::Pending {
            self.tell_queued(target);
        }
    }

    /// Tells the client that a message it sent to `target` is queued, as
    /// `Session::tell_if_queued` does.
    pub(crate) fn tell_queued(&mut self, target: &str) {
        self.server_notice(&format!(
            "Not sent yet: your message to {target} is queued and will be sent when your \
             provider can be reached."
        ));
    }

    /// Queues a NOTICE from the server to the client.
    pub(crate) fn server_notice(&mut self, text: &str) {
        let out = Out::new(
            &self.shared.server,
            "NOTICE",
            vec![self.target(), one_line(text)],
        );
        self.send(&out);
    }

    /// Queues a NOTICE from the server to the client, cut to fit the
    /// line limit ([`Session::send_cut`]): for text holding something
    /// whose length is not the crate's to bound, as a configured path is
    /// not (§7.38).
    pub(crate) fn server_notice_cut(&mut self, text: &str) {
        let out = Out::new(
            &self.shared.server,
            "NOTICE",
            vec![self.target(), one_line(text)],
        );
        self.send_cut(out);
    }

    /// The user's own identity; registered sessions only.
    pub(crate) fn me(&self) -> Identity {
        self.me
            .clone()
            .unwrap_or_else(|| self.shared.names().own().clone())
    }

    /// Queues `ERROR :Closing Link: <peer> (<why>)` and closes after it.
    pub(crate) fn close(&mut self, why: &str) {
        // ERROR has no source.
        let wire = format!(
            "ERROR :Closing Link: {} ({})\r\n",
            self.peer.ip(),
            one_line(why)
        );
        self.out.extend_from_slice(wire.as_bytes());
        self.closing = true;
    }

    /// Saves the store after a write; a failure is told to the client.
    pub(crate) async fn save(&mut self) {
        if let Err(error) = self.shared.store.save().await {
            self.server_notice(&format!("mimid: saving failed: {error}"));
        }
    }

    /// Marks read the messages with a read rule whose lines were just
    /// written to the client, and saves (docs/design/agent-frontends.md
    /// §7.22: on IRC a message is read once it reached a connected
    /// client): a burn-on-read message is deleted now, everywhere; one
    /// deleted some seconds after the read gets its deadline.
    async fn read_delivered(&mut self) {
        if self.delivered.is_empty() {
            return;
        }
        let at = mimid_agent_store::sync::now_ms();
        let mut changed = false;
        let mut failed = None;
        for key in std::mem::take(&mut self.delivered) {
            match self.shared.store.mark_read(&key, at).await {
                Ok(marked) => changed |= marked,
                Err(error) => failed = Some(error),
            }
        }
        if changed {
            self.save().await;
        }
        // Outside the agent's process with the agent down: the read
        // could not be told to it, so a burn-on-read message the user
        // just saw is not deleted yet. Said once per batch rather than
        // kept and retried: nothing is queued (decision mimid-1wgh.267).
        if let Some(error) = failed {
            self.server_notice(&format!(
                "mimid: a message shown here could not be marked read, so its read rule \
                 has not run: {error}"
            ));
        }
    }

    /// Handles one line's octets.
    async fn on_line(&mut self, bytes: &[u8]) {
        if !self.seen_first_line {
            self.seen_first_line = true;
            // A browser's request, or another protocol: no IRC client
            // starts like this.
            const HTTP: [&[u8]; 8] = [
                b"GET ",
                b"POST ",
                b"PUT ",
                b"HEAD ",
                b"OPTIONS ",
                b"DELETE ",
                b"CONNECT ",
                b"PATCH ",
            ];
            if HTTP.iter().any(|m| bytes.starts_with(m)) {
                self.closing = true;
                return;
            }
        }
        let tag_len = if bytes.first() == Some(&b'@') {
            bytes
                .iter()
                .position(|b| *b == b' ')
                .map_or(bytes.len(), |i| i + 1)
        } else {
            0
        };
        let too_long = if self.caps.message_tags {
            tag_len > MAX_CLIENT_TAGS || bytes.len() - tag_len + 2 > MAX_LINE
        } else {
            bytes.len() + 2 > MAX_LINE
        };
        if too_long {
            self.numeric("417", &["Input line was too long"]);
            return;
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            // ~/PROJECT/IETF/specs/ircv3-utf8-only.md: a server
            // publishing UTF8ONLY in 005 "MUST NOT relay content ...
            // containing non-UTF-8 data", and handling of such a line
            // "is implementation-defined; for example, they MAY send the
            // `INVALID_UTF8` code". The command is `*` and not a verb
            // read out of undecodable octets. The NOTICE stays for a
            // client without `standard-replies`, which has no contract
            // to show an unrecognised FAIL and would otherwise see
            // nothing at all.
            if self.caps.standard_replies {
                self.fail(
                    "*",
                    "INVALID_UTF8",
                    &[],
                    "That line was not UTF-8 and was not sent",
                );
            } else {
                self.server_notice("mimid: that line was not UTF-8 and was not sent (UTF8ONLY)");
            }
            return;
        };
        let Some(line) = line::parse(text) else {
            return;
        };
        tracing::trace!(command = %line.verb(), "IRC command");
        // Counted here, the one place that has both the verb and the
        // bytes it arrived in, and before the dispatch so a command that
        // is refused still counts as one the server handled.
        self.shared.count_command(&line.verb(), text.len() as u64);
        if self.me.is_some() {
            self.command(&line).await;
        } else {
            self.unregistered(&line).await;
        }
    }

    /// Takes what the change feed published since the last look.
    /// Applies what the store has published past this connection's
    /// mark, before a line is answered: `select!` picks at random among
    /// ready branches, so without this a line read in the same turn as a
    /// change could be answered first, and a client's PING would not
    /// follow a change saved before it was sent (bead mimid-wrwb). The
    /// wake-ups already queued for those changes are taken off the feed;
    /// one that arrives later finds nothing new.
    async fn catch_up(&mut self) {
        let Some(feed) = self.feed.as_mut() else {
            return;
        };
        if self.shared.store.last_seq() <= self.mark {
            return;
        }
        while matches!(
            feed.try_recv(),
            Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_))
        ) {}
        self.on_feed().await;
    }

    async fn on_feed(&mut self) {
        let store = Arc::clone(&self.shared.store);
        match store.changes_since(self.mark) {
            Ok(changes) => {
                for (seq, change) in changes {
                    self.apply(&change);
                    self.mark = seq;
                }
                // One hook for every change that could have moved a
                // monitored nick's reachability, so no Change variant
                // has to be enumerated (§7.39).
                self.monitor_refresh();
            }
            Err(_too_old) => {
                self.mark = store.last_seq();
                self.server_notice(
                    "mimid: this connection fell behind; channels are shown again, \
                     and messages in between are not shown",
                );
                self.show_all();
                self.monitor_refresh();
            }
        }
    }
}

/// Resolves once `stop` is true (or its sender is gone).
pub(crate) async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// `text` with CR and LF as spaces, for one parameter.
pub(crate) fn one_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
}

/// Serves one connection until it closes or `stop` becomes true.
pub(crate) async fn run<S>(
    routes: Arc<Routes>,
    stream: S,
    peer: SocketAddr,
    mut stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (read, mut write) = tokio::io::split(stream);
    let (lines, mut incoming) = mpsc::channel(READ_AHEAD);
    let reader = tokio::spawn(read_lines(read, lines));
    let ping_after = routes.lobby().ping_after;
    let pong_within = routes.lobby().pong_within;
    let mut session = Session::new(routes, peer);
    // docs/design/frontend-auth.md §7.1: connections not logged in are
    // capped, and have LOGIN_WITHIN to log in.
    match session.shared.credentials.limiter().admit(peer.ip()) {
        Some(guard) => session.unauthenticated = Some(guard),
        None => {
            tracing::debug!(peer = %peer, "IRC connection refused: too many not logged in");
            let _ = write
                .write_all(b"ERROR :Closing Link (too many connections)\r\n")
                .await;
            let _ = write.shutdown().await;
            reader.abort();
            return;
        }
    }
    // docs/design/frontend-auth.md §4.6: who the daemon says this peer
    // is, asked once, before the client speaks, so CAP LS can leave out
    // `soju.im/account-required` for a matched node. A failure is no
    // answer, which is the password rules.
    let identity = session.shared.peer_identity();
    if let Some(identity) = &identity {
        session.tailnet = identity.identify(peer).await;
        if let Some(matched) = &session.tailnet {
            tracing::info!(
                name: "agent_login_tailnet",
                front_end = "irc",
                peer = %peer,
                node = %matched.node,
                matched = %matched.matched,
                "a tailnet node may register with no credential"
            );
        }
    }
    // §4.6: the node is asked about again while the connection is open,
    // so a node removed from the tailnet, or whose key expired or whose
    // tag was taken away, loses its session.
    let mut tailnet_recheck = match (&identity, &session.tailnet) {
        (Some(identity), Some(_)) => Some(Instant::now() + identity.recheck()),
        _ => None,
    };
    // `/msg *mimid tailnet deny <node>` must not wait for that recheck,
    // so a change to the denied nodes brings the next one forward
    // (bead mimid-e13m.18).
    let mut denied = identity.as_ref().map(|identity| identity.changes());
    let login_by = Instant::now() + LOGIN_WITHIN.min(ping_after + pong_within);
    let mut last_heard = Instant::now();
    let mut ping_sent: Option<Instant> = None;
    // docs/design/frontend-auth.md §3.7: a connection closes once the
    // credential it logged in with is revoked.
    let mut credentials = session.shared.credentials.changes();
    // Outside the agent's process: the agent going and coming back is
    // told to a registered connection, which stays open (decisions
    // mimid-1wgh.267 and mimid-1wgh.301).
    let mut agent_status = match &session.shared.agent {
        Agent::Remote(client) => Some(client.status()),
        Agent::InProcess { .. } => None,
    };
    loop {
        let deadline = match (session.me.is_some(), ping_sent) {
            (false, _) => login_by,
            (true, Some(sent)) => sent + pong_within,
            (true, None) => last_heard + ping_after,
        };
        let feed = async {
            match session.feed.as_mut() {
                Some(feed) => Some(feed.recv().await),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = stopped(&mut stop) => {
                session.close("mimid-agent is stopping");
            }
            // §4.6: every recheck, the node is asked about again.
            () = async {
                match tailnet_recheck {
                    Some(due) => tokio::time::sleep_until(due).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(identity) = &identity {
                    // A connection that registered with a credential of
                    // its own is an ordinary session: the node is not
                    // what authorized it, so it is left alone and asked
                    // about no more. It lives by §3.7, like any other.
                    if session.me.is_some() && !session.by_tailnet {
                        tailnet_recheck = None;
                    } else {
                        let before = session.tailnet.clone();
                        let now = identity.identify(session.peer).await;
                        if now.is_none() {
                            let node = before.map(|p| p.node).unwrap_or_default();
                            tracing::info!(
                                name: "agent_tailnet_session_closed",
                                front_end = "irc",
                                node = %node,
                                peer = %session.peer,
                                "an IRC connection closed: its tailnet node no longer matches"
                            );
                            session.close("tailnet node no longer matches");
                        } else {
                            session.tailnet = now;
                            tailnet_recheck = Some(Instant::now() + identity.recheck());
                        }
                    }
                }
            }
            // A node was denied: ask about this connection's node now.
            Ok(()) = async {
                match denied.as_mut() {
                    Some(denied) => denied.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if session.tailnet.is_some() {
                    tailnet_recheck = Some(Instant::now());
                }
            }
            Ok(up) = async {
                match agent_status.as_mut() {
                    Some(status) => status.changed().await.map(|()| {
                        matches!(*status.borrow_and_update(), mimid_frontend_client::Status::Up { .. })
                    }),
                    None => std::future::pending().await,
                }
            } => {
                if session.me.is_some() {
                    session.server_notice(if up { AGENT_BACK } else { AGENT_GONE });
                }
            }
            Ok(()) = credentials.changed() => {
                if let Some(login) = &session.login
                    && !session.shared.credentials.is_active(login.id)
                {
                    tracing::info!(
                        name: "agent_session_revoked",
                        front_end = "irc",
                        credential = %login.name,
                        peer = %session.peer,
                        "an IRC connection closed: its credential was revoked"
                    );
                    session.close("credential revoked");
                }
            }
            received = incoming.recv() => match received {
                Some(Incoming::Line(bytes)) => {
                    last_heard = Instant::now();
                    ping_sent = None;
                    session.catch_up().await;
                    session.on_line(&bytes).await;
                }
                Some(Incoming::TooLong) => {
                    last_heard = Instant::now();
                    session.numeric("417", &["Input line was too long"]);
                }
                None => break,
            },
            woken = feed => match woken {
                Some(Ok(_) | Err(broadcast::error::RecvError::Lagged(_))) => session.on_feed().await,
                Some(Err(broadcast::error::RecvError::Closed)) | None => break,
            },
            () = tokio::time::sleep_until(deadline) => {
                if session.me.is_none() {
                    session.close("Registration timeout");
                } else if ping_sent.is_some() {
                    session.close("Ping timeout");
                } else {
                    let server = session.shared.server.clone();
                    session.send(&Out::new(&server, "PING", vec![server.clone()]));
                    ping_sent = Some(Instant::now());
                }
            }
        }
        if !session.out.is_empty() {
            let out = std::mem::take(&mut session.out);
            match tokio::time::timeout(pong_within, write.write_all(&out)).await {
                Ok(Ok(())) => session.read_delivered().await,
                _ => break,
            }
        }
        if session.closing {
            break;
        }
    }
    // The session leaves the registry and the limiter's count of
    // connections not logged in before its peer sees the end, so a
    // client that has read the close knows LUSERS no longer counts it.
    drop(session);
    let _ = write.shutdown().await;
    reader.abort();
}

/// Reads lines from `read` into `lines` until the end of input: each line
/// ends at LF, with a CR before it dropped. A line past [`MAX_READ`]
/// octets is dropped whole and handed over as [`Incoming::TooLong`].
async fn read_lines(read: impl AsyncRead + Unpin + Send, lines: mpsc::Sender<Incoming>) {
    let mut read = BufReader::new(read);
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        let buffer = match read.fill_buf().await {
            Ok([]) | Err(_) => return,
            Ok(buffer) => buffer,
        };
        let (chunk, ends) = match buffer.iter().position(|b| *b == b'\n') {
            Some(i) => (&buffer[..i], Some(i + 1)),
            None => (buffer, None),
        };
        if !too_long {
            if line.len() + chunk.len() > MAX_READ {
                too_long = true;
                line.clear();
            } else {
                line.extend_from_slice(chunk);
            }
        }
        let used = ends.unwrap_or(buffer.len());
        read.consume(used);
        if ends.is_some() {
            let item = if too_long {
                Incoming::TooLong
            } else {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                Incoming::Line(std::mem::take(&mut line))
            };
            too_long = false;
            line.clear();
            if lines.send(item).await.is_err() {
                return;
            }
        }
    }
}
