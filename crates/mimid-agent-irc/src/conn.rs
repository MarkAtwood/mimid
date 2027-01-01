//! One connection: a reader task that cuts the input into lines, and the
//! session loop, which handles the client's lines, the change feed and
//! the keepalive, and writes what it has to say after each.
//!
//! The loop runs in two phases. Until registration ends the connection
//! is a [`crate::register::Unregistered`] in the
//! [`crate::lobby::Lobby`], which holds no user's store; registration
//! hands over a [`crate::register::Registration`] carrying the user's
//! [`Shared`], and the [`Session`] made from it serves the connection
//! from then on (bead mimid-vc8m.11). What both phases write goes
//! through [`Wire`].
//!
//! # Limitations
//!
//! - Lines are written in the session's own task; a client that does not
//!   read for [`crate::IrcOptions::pong_within`] is closed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use mimid_agent_core::with_causes;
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
    /// Reading the daemon's configuration file again, once switched on
    /// (docs/design/agent-frontends.md §7.38): what `REHASH` asks for.
    pub(crate) reload: std::sync::OnceLock<Arc<dyn crate::Reload>>,
    /// Every registered connection, for LUSERS's counts (§4.6; bead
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

/// Why [`Shared::admit_connection`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotAdmitted {
    /// The user has the most long-lived connections open at once: the
    /// cap, for the refusal's line.
    CapReached(usize),
    /// The daemon stopped the user (a `users disable`; bead
    /// mimid-vc8m.7.2) after this connection's login bound it.
    Stopped,
}

/// One registered connection's place in the registry, which LUSERS
/// counts.
#[derive(Debug, Clone)]
pub(crate) struct SessionInfo;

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
        self.add_command_counts(verb, 1, bytes);
    }

    /// Counts `count` parsed commands of `verb`, arriving in `bytes`
    /// bytes: a connection's from before its login bound it here.
    pub(crate) fn add_command_counts(&self, verb: &str, count: u64, bytes: u64) {
        let mut counts = self
            .commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = counts.entry(verb.to_owned()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(count);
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
            created: mimid_agent_store::convert::utc_date(crate::render::now_ms()),
            started_ms: crate::render::now_ms(),
            commands: Mutex::new(BTreeMap::new()),
            part_reasons: Mutex::new(HashMap::new()),
            web_push: std::sync::OnceLock::new(),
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

    /// Reading the configuration file again, if the daemon switched it
    /// on; `None` for a daemon that was configured in code and has no
    /// file to read.
    pub(crate) fn reload(&self) -> Option<Arc<dyn crate::Reload>> {
        self.reload.get().cloned()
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

    /// Whether `nick`, sent with `PASS`, is the name of this front end's
    /// user (docs/design/multi-user-agent.md §4: the IRC nick with `PASS`
    /// is the username), under the casemapping, as a nick is compared
    /// anywhere.
    pub(crate) fn nick_is_user(&self, nick: &str) -> bool {
        mimid_agent_core::users::name_of(self.store.user())
            .is_some_and(|name| crate::names::fold(nick) == crate::names::fold(name))
    }

    /// Takes a place for one of the user's connections under its store's
    /// cap ([`mimid_agent_store::connections::Connections::max`]), in
    /// the agent's process: `Err` when the user has the most open
    /// (bead mimid-vc8m.10). Outside the process the agent does not see
    /// this front end's clients, and nothing is counted (`Ok(None)`).
    pub(crate) fn admit_connection(
        &self,
    ) -> Result<Option<mimid_agent_store::connections::ConnectionGuard>, NotAdmitted> {
        match &self.agent {
            Agent::InProcess { store, .. } => {
                let connections = store.connections();
                if connections.is_closed() {
                    return Err(NotAdmitted::Stopped);
                }
                connections
                    .admit(mimid_agent_store::connections::Kind::Irc, store.user())
                    .map(Some)
                    .ok_or(NotAdmitted::CapReached(connections.max()))
            }
            Agent::Remote(_) => Ok(None),
        }
    }

    /// Whether this front end serves `login`'s user: in the agent's
    /// process, the user whose credential matched must be this store's
    /// (docs/design/multi-user-agent.md §3). Outside the process the agent
    /// checked it and no `Tenant` crosses the socket.
    pub(crate) fn serves(&self, login: &Login) -> bool {
        match &self.agent {
            Agent::InProcess { store, .. } => login.tenant() == Some(store.tenant()),
            Agent::Remote(_) => true,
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

/// The lines a connection queues, before registration
/// ([`crate::register::Unregistered`]) and after ([`Session`]): one
/// writer of numerics, notices and `ERROR` for both, so the two cannot
/// drift.
pub(crate) trait Wire {
    /// The name the server gives itself, the source of its lines.
    fn server(&self) -> &str;
    /// The nick numerics and CAP go to: the user's once registered, else
    /// `*`.
    fn target(&self) -> String;
    /// The capabilities the client turned on.
    fn caps(&self) -> &Caps;
    /// What is to be written after this turn.
    fn out(&mut self) -> &mut Vec<u8>;
    /// Where the connection came from.
    fn peer(&self) -> SocketAddr;
    /// Closes the connection after writing what is queued.
    fn set_closing(&mut self);

    /// Queues `out`, with the tags this client takes.
    fn send(&mut self, out: &Out) {
        let wire = self.tags_taken(out).to_wire(true);
        self.out().extend_from_slice(wire.as_bytes());
    }

    /// `out` with the tags this client does not take dropped
    /// ([`Caps::takes_tag`]).
    fn tags_taken(&self, out: &Out) -> Out {
        if self.caps().message_tags || out.tags.is_empty() {
            return out.clone();
        }
        let mut taken = out.clone();
        taken.tags.retain(|(key, _)| self.caps().takes_tag(key));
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
    fn room_for(&self, probe: &Out) -> usize {
        self.tags_taken(probe).room_for_trailing(true)
    }

    /// The octets `out` takes on the wire for this client, the tags it
    /// takes counted in: for a caller whose room is in a middle
    /// parameter and not the last ([`Session::room_for`]).
    fn wire_len(&self, out: &Out) -> usize {
        self.tags_taken(out).to_wire(true).len()
    }

    /// Queues `wire`, a whole line with its CR-LF.
    fn send_raw(&mut self, wire: &str) {
        self.out().extend_from_slice(wire.as_bytes());
    }

    /// Queues numeric `code` to the client, with `params` after its nick.
    fn numeric(&mut self, code: &str, params: &[&str]) {
        let mut all = vec![self.target()];
        all.extend(params.iter().map(|p| (*p).to_owned()));
        let out = Out::new(self.server(), code, all);
        self.send(&out);
    }

    /// Queues `out` with its last parameter cut, on a UTF-8 boundary, to
    /// fit the line limit: for peer text that is not split over lines
    /// (a topic). Never for a TAGMSG, whose last parameter is its target
    /// and not text: a reaction uses [`crate::render::send_tagmsg`],
    /// which leaves optional tags off instead (bead mimid-hehk.172).
    fn send_cut(&mut self, mut out: Out) {
        out.cut_to_room(self.room_for(&out));
        self.send(&out);
    }

    /// Queues numeric `code` as [`Session::numeric`] does, its last
    /// parameter cut to fit ([`Session::send_cut`]).
    fn numeric_cut(&mut self, code: &str, params: &[&str]) {
        let mut all = vec![self.target()];
        all.extend(params.iter().map(|p| (*p).to_owned()));
        let out = Out::new(self.server(), code, all);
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
    fn fail(&mut self, command: &str, code: &str, context: &[&str], description: &str) {
        let mut params = vec![command.to_owned(), code.to_owned()];
        params.extend(context.iter().map(|c| (*c).to_owned()));
        params.push(description.to_owned());
        let server = self.server().to_owned();
        self.send_cut(Out::new(&server, "FAIL", params));
    }

    /// Queues a NOTICE from the server to the client.
    fn server_notice(&mut self, text: &str) {
        let out = Out::new(self.server(), "NOTICE", vec![self.target(), one_line(text)]);
        self.send(&out);
    }

    /// Queues a NOTICE from the server to the client, cut to fit the
    /// line limit ([`Session::send_cut`]): for text holding something
    /// whose length is not the crate's to bound, as a configured path is
    /// not (§7.38).
    fn server_notice_cut(&mut self, text: &str) {
        let out = Out::new(self.server(), "NOTICE", vec![self.target(), one_line(text)]);
        self.send_cut(out);
    }

    /// Queues `ERROR :Closing Link: <peer> (<why>)` and closes after it.
    fn close(&mut self, why: &str) {
        // ERROR has no source.
        let wire = format!(
            "ERROR :Closing Link: {} ({})\r\n",
            self.peer().ip(),
            one_line(why)
        );
        self.out().extend_from_slice(wire.as_bytes());
        self.set_closing();
    }
}

impl Wire for Session {
    fn server(&self) -> &str {
        &self.shared.server
    }

    fn target(&self) -> String {
        self.me
            .as_ref()
            .map_or_else(|| "*".to_owned(), |me| me.nick.clone())
    }

    fn caps(&self) -> &Caps {
        &self.caps
    }

    fn out(&mut self) -> &mut Vec<u8> {
        &mut self.out
    }

    fn peer(&self) -> SocketAddr {
        self.peer
    }

    fn set_closing(&mut self) {
        self.closing = true;
    }
}

/// One registered connection's state: one made only from a
/// [`crate::register::Registration`], so it always has its user's
/// [`Shared`]. Before that a connection is a
/// [`crate::register::Unregistered`] in the [`crate::lobby::Lobby`], which
/// holds no store of any user's.
pub(crate) struct Session {
    /// The user's, chosen by the login ([`crate::lobby::Routes::route`]).
    pub(crate) shared: Arc<Shared>,
    pub(crate) peer: SocketAddr,
    /// How the client reached the listener, carried from the accept
    /// site (bead mimid-hehk.211.1).
    pub(crate) transport: &'static str,
    /// What is to be written after this turn.
    out: Vec<u8>,
    pub(crate) caps: Caps,
    /// The credential the connection logged in with.
    pub(crate) login: Option<Login>,
    /// This connection's place in the registry, from registration until
    /// it closes.
    pub(crate) registered: Option<Registered>,
    /// Its place under the user's connection cap, given back when the
    /// session drops, however the connection ended (bead mimid-vc8m.10).
    pub(crate) place: Option<mimid_agent_store::connections::ConnectionGuard>,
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
    /// The DCC transfers this connection offered (bead mimid-hehk.131),
    /// at most [`crate::dcc::MAX_DCC_TRANSFERS_PER_CONNECTION`]. Each
    /// ends at the connection's end or its own timeout; the set is
    /// aborted and reaped before the connection's place is let go, so
    /// no transfer keeps the user's store after the user's stop.
    pub(crate) transfers: crate::dcc::Transfers,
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
    /// The highest `seq` of a system notice whose lines are queued in
    /// `out`: its mark moves only once a flush writes them
    /// (crate::system).
    pub(crate) system_notice_queued: Option<u64>,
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
}

impl Session {
    /// The session `registration` begins, before its burst.
    fn new(registration: crate::register::Registration, peer: SocketAddr) -> Self {
        let crate::register::Registration {
            shared,
            login,
            caps,
            client_nick: _,
            place,
            transport,
        } = registration;
        Self {
            shared,
            peer,
            transport,
            out: Vec::new(),
            caps,
            login,
            registered: None,
            place,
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
            transfers: crate::dcc::Transfers::new(),
            packs: Vec::new(),
            catalogue_numbers: Vec::new(),
            lookup_warned: false,
            ctcp_answer: None,
            connected_at: 0,
            delivered: Vec::new(),
            system_notice_queued: None,
            batches: 0,
            metadata_subs: BTreeSet::new(),
            metadata_shown: BTreeMap::new(),
            closing: false,
        }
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

    /// The user's own identity; registered sessions only.
    pub(crate) fn me(&self) -> Identity {
        self.me
            .clone()
            .unwrap_or_else(|| self.shared.names().own().clone())
    }

    /// Saves the store after a write; a failure is told to the client.
    pub(crate) async fn save(&mut self) {
        if let Err(error) = self.shared.store.save().await {
            self.server_notice(&format!("mimid: saving failed: {}", with_causes(&error)));
        }
    }

    /// Marks read the messages with a read rule whose lines were just
    /// written and flushed to the client ([`flush`]), and saves (docs/design/agent-frontends.md
    /// §7.22: on IRC a message is read once it reached a connected
    /// client): a burn-on-read message is deleted now, everywhere; one
    /// deleted some seconds after the read gets its deadline. The
    /// system notices whose lines the same flush wrote are noted by
    /// [`Session::note_queued_system_shown`], called beside this.
    async fn read_delivered(&mut self) {
        if self.delivered.is_empty() {
            return;
        }
        let at = mimid_agent_store::sync::now_ms();
        let mut changed = false;
        let mut failed = None;
        for key in std::mem::take(&mut self.delivered) {
            match self.shared.store.mark_read(&key, at).await {
                // A read sets the Message's read state even when it has
                // no read rule (decision mimid-1wgh.11.11.4), and that
                // is now what the answer means: `mark_read` used to
                // report the read rule's expiry instead, so this had to
                // discard it and save for every read (bead
                // mimid-hehk.238 item 1). Nothing is recorded for a
                // message that is not there or was already read, and
                // nothing to save then either.
                Ok(recorded) => changed |= recorded,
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
                 has not run: {}",
                with_causes(&error)
            ));
        }
    }

    /// Handles one line's octets ([`checked_line`]), counted for `STATS
    /// m` before the dispatch so a command that is refused still counts
    /// as one the server handled.
    async fn on_line(&mut self, bytes: &[u8]) {
        let Some((line, len)) = checked_line(self, bytes) else {
            return;
        };
        tracing::trace!(command = %line.verb(), "IRC command");
        self.shared.count_command(&line.verb(), len as u64);
        self.command(&line).await;
    }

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

    /// Takes what the change feed published since the last look.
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

/// The line `bytes` holds, with its length in octets; `None` once what
/// is wrong with it is answered (417 for a line too long, `INVALID_UTF8`
/// for one that is not UTF-8) or for one that does not parse. Before
/// registration and after alike.
pub(crate) fn checked_line(conn: &mut impl Wire, bytes: &[u8]) -> Option<(line::Line, usize)> {
    let tag_len = if bytes.first() == Some(&b'@') {
        bytes
            .iter()
            .position(|b| *b == b' ')
            .map_or(bytes.len(), |i| i + 1)
    } else {
        0
    };
    let too_long = if conn.caps().message_tags {
        tag_len > MAX_CLIENT_TAGS || bytes.len() - tag_len + 2 > MAX_LINE
    } else {
        bytes.len() + 2 > MAX_LINE
    };
    if too_long {
        conn.numeric("417", &["Input line was too long"]);
        return None;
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
        if conn.caps().standard_replies {
            conn.fail(
                "*",
                "INVALID_UTF8",
                &[],
                "That line was not UTF-8 and was not sent",
            );
        } else {
            conn.server_notice("mimid: that line was not UTF-8 and was not sent (UTF8ONLY)");
        }
        return None;
    };
    let line = line::parse(text)?;
    Some((line, text.len()))
}

/// The first line of a connection that is a browser's request, or
/// another protocol's: no IRC client starts like this.
pub(crate) fn looks_like_http(bytes: &[u8]) -> bool {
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
    HTTP.iter().any(|m| bytes.starts_with(m))
}

/// Shuts `write` down, waiting at most [`crate::SHUTDOWN_WITHIN`] for
/// the transport to finish. A TLS shutdown first writes the session's
/// pending records and close_notify, which a peer that does not read
/// can block for ever (bead mimid-hehk.134).
///
/// `held` is what the connection still owes a place under a connection
/// cap (the pre-registration limiter's guard, or a registered
/// connection's [`mimid_agent_store::connections::ConnectionGuard`]);
/// it is dropped only once the shutdown has settled, so the connection
/// counts until its transport is gone. `reader` is aborted and waited
/// for, so no task of the connection outlives it.
async fn shut_down<H>(
    write: &mut (impl AsyncWrite + Unpin),
    held: H,
    reader: tokio::task::JoinHandle<()>,
) {
    let _ = tokio::time::timeout(crate::SHUTDOWN_WITHIN, write.shutdown()).await;
    drop(held);
    reader.abort();
    let _ = reader.await;
}

/// Resolves once `stop` is true (or its sender is gone).
pub(crate) async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// `text` with CR and LF as spaces, for one parameter.
pub(crate) fn one_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
}

/// Ends registration: a login revoked while the client held back CAP END
/// is closed without the burst, so none of the rooms, members, topics,
/// invites or system notices is queued and the system-notice mark does
/// not move (bead mimid-hehk.194). `revoked` is computed from the
/// credential table before anything is queued. A test passes a log as
/// `session`: a revoked login gets `close` and never `burst`.
fn handoff_registration<T>(
    session: &mut T,
    revoked: bool,
    burst: impl FnOnce(&mut T),
    close: impl FnOnce(&mut T),
) {
    if revoked {
        close(session);
    } else {
        burst(session);
    }
}

/// Serves one connection until it closes or `stop` becomes true: in the
/// lobby until a login registers it ([`crate::register::Unregistered`]),
/// then as its user's [`Session`].
pub(crate) async fn run<S>(
    routes: Arc<crate::lobby::Routes>,
    stream: S,
    peer: SocketAddr,
    transport: &'static str,
    mut stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (read, mut write) = tokio::io::split(stream);
    let (lines, mut incoming) = mpsc::channel(READ_AHEAD);
    let reader = tokio::spawn(read_lines(read, lines));
    let lobby = Arc::clone(routes.lobby());
    let ping_after = lobby.ping_after;
    let pong_within = lobby.pong_within;
    // docs/design/frontend-auth.md §7.1: connections not logged in are
    // capped, and have LOGIN_WITHIN to log in.
    let Some(unauthenticated) = lobby.credentials.limiter().admit(peer.ip()) else {
        tracing::debug!(remote = %peer, "IRC connection refused: too many not logged in");
        let _ = write
            .write_all(b"ERROR :Closing Link (too many connections)\r\n")
            .await;
        shut_down(&mut write, (), reader).await;
        return;
    };
    let mut pre = crate::register::Unregistered::new(routes, peer, transport, unauthenticated);
    // docs/design/frontend-auth.md §3.7: a connection closes once the
    // credential it logged in with is revoked. Followed from the start,
    // so a revocation while the connection registers is not missed.
    let mut credentials = lobby.credentials.changes();
    // Outside the agent's process: the agent going and coming back is
    // told to a registered connection, which stays open (decisions
    // mimid-1wgh.267 and mimid-1wgh.301).
    let mut agent_status = lobby.agent_status();
    let login_by = Instant::now() + LOGIN_WITHIN.min(ping_after + pong_within);

    // In the lobby: nothing here can name a user's store.
    let registration = loop {
        tokio::select! {
            () = stopped(&mut stop) => pre.close("mimid-agent is stopping"),
            received = incoming.recv() => match received {
                Some(Incoming::Line(bytes)) => pre.on_line(&bytes).await,
                Some(Incoming::TooLong) => pre.numeric("417", &["Input line was too long"]),
                None => break None,
            },
            () = tokio::time::sleep_until(login_by) => pre.close("Registration timeout"),
        }
        if !flush(&mut write, pre.out(), pong_within).await || pre.closing {
            break None;
        }
        if let Some(registration) = pre.registration.take() {
            break Some(registration);
        }
    };
    // A PASS that never reached registration is accounted for first
    // (bead mimid-hehk.162). When the connection never registered, its
    // limiter place is held until the shutdown below has settled, so a
    // peer that does not read cannot free it early (bead
    // mimid-hehk.134).
    if registration.is_none() {
        pre.finish().await;
    }
    let Some(registration) = registration else {
        // The limiter's place is held, and nothing else of the
        // pre-registration state, until the shutdown has settled: a peer
        // that does not read must not free it early (bead
        // mimid-hehk.134).
        let unauthenticated = pre.take_unauthenticated();
        drop(pre);
        shut_down(&mut write, unauthenticated, reader).await;
        return;
    };
    drop(pre);

    let asked = registration.client_nick.clone();
    let mut session = Session::new(registration, peer);
    // What the agent's status did while the connection registered is not
    // news to it: the burst is the state as it is now.
    if let Some(status) = agent_status.as_mut() {
        status.borrow_and_update();
    }
    // The client ends registration, by CAP END, so it can hold this
    // window open until LOGIN_WITHIN. The lobby loop has no user's
    // credential table to watch, and the burst shows rooms, members,
    // topics, invites and system notices: a credential revoked in the
    // window must be closed before any of that is queued, not after
    // (bead mimid-hehk.194). The watch below keeps the race semantics
    // once registration has ended.
    let revoked = session
        .login
        .as_ref()
        .is_some_and(|login| !session.shared.credentials.is_active(login.id));
    handoff_registration(
        &mut session,
        revoked,
        |session| session.burst(asked),
        |session| session.close("credential revoked"),
    );
    // Bead mimid-vc8m.7.2: the daemon stopping the user (a `users
    // disable`) closes the connection through its place.
    let mut user_stopped = session.place.as_ref().map(|place| place.closing());
    let mut last_heard = Instant::now();
    let mut ping_sent: Option<Instant> = None;
    let mut wrote = flush(&mut write, &mut session.out, pong_within).await;
    if wrote {
        session.read_delivered().await;
        session.note_queued_system_shown();
    }
    while wrote && !session.closing {
        let deadline = match ping_sent {
            Some(sent) => sent + pong_within,
            None => last_heard + ping_after,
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
            Ok(_) = async {
                match user_stopped.as_mut() {
                    Some(closing) => closing.wait_for(|closing| *closing).await.map(drop),
                    None => std::future::pending().await,
                }
            } => {
                tracing::info!(
                    name: "agent_session_user_stopped",
                    front_end = "irc",
                    transport = session.transport,
                    remote = %session.peer,
                    "an IRC connection closed: the operator stopped its user"
                );
                session.close("the operator stopped this user");
            }
            Ok(up) = async {
                match agent_status.as_mut() {
                    Some(status) => status.changed().await.map(|()| {
                        matches!(*status.borrow_and_update(), mimid_frontend_client::Status::Up { .. })
                    }),
                    None => std::future::pending().await,
                }
            } => {
                session.server_notice(if up { AGENT_BACK } else { AGENT_GONE });
            }
            Ok(()) = credentials.changed() => {
                if let Some(login) = &session.login
                    && !session.shared.credentials.is_active(login.id)
                {
                    tracing::info!(
                        name: "agent_session_revoked",
                        front_end = "irc",
                    transport = session.transport,
                        credential = %login.name,
                        remote = %session.peer,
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
                if ping_sent.is_some() {
                    session.close("Ping timeout");
                } else {
                    let server = session.shared.server.clone();
                    session.send(&Out::new(&server, "PING", vec![server.clone()]));
                    ping_sent = Some(Instant::now());
                }
            }
        }
        wrote = flush(&mut write, &mut session.out, pong_within).await;
        if wrote {
            session.read_delivered().await;
            session.note_queued_system_shown();
        }
    }
    // The session leaves the registry before its peer sees the end, so a
    // client that has read the close knows LUSERS no longer counts it.
    // Its place is held until the shutdown has settled, last of
    // everything of the user's it held: a daemon stopping the user waits
    // for the place (bead mimid-vc8m.7.2), and a peer that does not read
    // must not free it early (bead mimid-hehk.134). The DCC transfers
    // this connection offered end first, aborted and reaped, so one
    // whose client stopped reading holds the user's store no longer
    // (bead mimid-hehk.131).
    let transfers = std::mem::take(&mut session.transfers);
    let place = session.place.take();
    drop(session);
    transfers.shutdown().await;
    shut_down(&mut write, place, reader).await;
}

/// Writes what `out` holds, flushed to the transport, and empties it;
/// false if the write failed or took longer than `within`, after which
/// the connection is dropped.
///
/// The flush is what sends the end of a TLS write: tokio-rustls counts
/// plaintext as written once its session holds it, and keeps the
/// ciphertext a full socket would not take until `poll_flush` (bead
/// mimid-hehk.111). Callers mark messages read only after this returns
/// true (§7.22), so a burn-on-read message is not burnt while its line
/// is still in the process; a system notice's mark moves only then too
/// (bead mimid-hehk.200).
async fn flush(write: &mut (impl AsyncWrite + Unpin), out: &mut Vec<u8>, within: Duration) -> bool {
    if out.is_empty() {
        return true;
    }
    let bytes = std::mem::take(out);
    let write = async {
        write.write_all(&bytes).await?;
        write.flush().await
    };
    matches!(tokio::time::timeout(within, write).await, Ok(Ok(())))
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

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use mimid_agent_store::credentials::limits::MAX_UNAUTHENTICATED_PER_SOURCE;
    use tokio::io::{
        AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
    };
    use tokio::sync::Notify;
    use tokio_rustls::rustls;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

    /// mimid-agent's test certificate for `localhost` and its CA
    /// (crates/mimid-agent/tests/fixtures/tls/PROVENANCE).
    const FIXTURES: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../mimid-agent/tests/fixtures/tls/"
    );

    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    fn server_config() -> Arc<rustls::ServerConfig> {
        let certs = CertificateDer::pem_file_iter(format!("{FIXTURES}server.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(format!("{FIXTURES}server.key")).unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        // No TLS 1.3 session tickets: the server would write them after
        // the client's handshake ended, into a pipe nobody reads yet, and
        // its handshake would never end.
        config.send_tls13_tickets = 0;
        Arc::new(config)
    }

    fn client_config() -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(format!("{FIXTURES}ca.pem")).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// A transport whose writes work and whose shutdown never completes,
    /// as a TLS peer that does not read can make it: polling shutdown
    /// notifies `started` and stays pending. Deterministic, so a test
    /// needs no socket buffers filled (bead mimid-hehk.134).
    struct BlockedShutdown<S> {
        inner: S,
        started: Arc<Notify>,
    }

    impl<S> BlockedShutdown<S> {
        fn new(inner: S) -> (Self, Arc<Notify>) {
            let started = Arc::new(Notify::new());
            (
                Self {
                    inner,
                    started: Arc::clone(&started),
                },
                started,
            )
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for BlockedShutdown<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for BlockedShutdown<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.started.notify_one();
            Poll::Pending
        }
    }

    /// `options`' lobby with no users, for a connection that never logs
    /// in.
    fn test_routes(
        options: &crate::IrcOptions,
        logins: Arc<mimid_agent_store::credentials::Logins>,
    ) -> Arc<crate::lobby::Routes> {
        let lobby = Arc::new(crate::lobby::Lobby::new(options, logins, None));
        Arc::new(crate::lobby::Routes::new(lobby, Vec::new()))
    }

    /// A connection that sends nothing still has a login deadline: a
    /// millisecond before 30 s it holds its place, and at 30 s the
    /// registration timeout closes it and releases the place.
    #[test]
    fn a_silent_connection_is_closed_at_the_login_deadline() {
        let dir = tempfile::tempdir().unwrap();
        // Opened before the runtime: the write gate wants no async thread
        // without a turn.
        let logins = Arc::new(
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap(),
        );
        let limiter = Arc::clone(logins.limiter());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async move {
            let mut options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
            // Later than LOGIN_WITHIN, so the login timer is the 30 s one.
            options.ping_after = Duration::from_secs(3600);
            options.pong_within = Duration::from_secs(3600);
            let routes = test_routes(&options, logins);
            let (mut client, server) = tokio::io::duplex(4096);
            let (_stop, stopped) = tokio::sync::watch::channel(false);
            let peer = "127.0.0.1:6697".parse().unwrap();
            let task = tokio::spawn(super::run(routes, server, peer, "tcp", stopped));
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(30) - Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            assert!(!task.is_finished());
            assert_eq!(limiter.unauthenticated(), 1);
            tokio::time::advance(Duration::from_millis(1)).await;
            let mut received = String::new();
            tokio::time::timeout(Duration::from_secs(1), client.read_to_string(&mut received))
                .await
                .expect("the registration timeout did not close the connection")
                .unwrap();
            assert!(
                received.contains("Registration timeout"),
                "no registration timeout: {received:?}"
            );
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("the connection did not finish after its timeout")
                .unwrap();
            assert_eq!(limiter.unauthenticated(), 0);
        });
    }

    /// Bead mimid-hehk.194: a credential revoked while registration is
    /// held back gets no burst, and a live one gets only the burst. The
    /// handoff is the whole ordering; a log as the session shows which
    /// action ran.
    #[test]
    fn a_revoked_login_is_closed_without_a_burst() {
        let mut revoked = Vec::new();
        super::handoff_registration(
            &mut revoked,
            true,
            |log| log.push("burst"),
            |log| log.push("close"),
        );
        assert_eq!(revoked, ["close"]);

        let mut active = Vec::new();
        super::handoff_registration(
            &mut active,
            false,
            |log| log.push("burst"),
            |log| log.push("close"),
        );
        assert_eq!(active, ["burst"]);
    }

    /// Bead mimid-hehk.134: a TLS peer that stops reading leaves the
    /// server's shutdown writing into a full pipe for ever. The flush
    /// times out and the loop ends, but the shutdown that follows must
    /// be bounded too, or the connection's task never ends.
    #[test]
    fn a_tls_peer_that_stops_reading_does_not_hang_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        // Opened before the runtime: the write gate wants no async
        // thread without a turn.
        let logins = Arc::new(
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap(),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async move {
            let mut options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
            options.ping_after = Duration::from_secs(3600);
            // The flush gives up well before the registration timeout,
            // leaving the TLS session with answers still to write.
            options.pong_within = Duration::from_secs(1);
            let routes = test_routes(&options, logins);
            // Smaller than the CAP reply, so the answers cannot all
            // reach the client's side of the pipe.
            let (client, server) = tokio::io::duplex(64);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config());
            let connector = tokio_rustls::TlsConnector::from(client_config());
            let server = async move { acceptor.accept(server).await.unwrap() };
            let client = connector.connect(ServerName::try_from("localhost").unwrap(), client);
            let (server, client) = tokio::join!(server, client);
            let client = client.unwrap();
            let (_stop, stopped) = tokio::sync::watch::channel(false);
            let peer = "127.0.0.1:6697".parse().unwrap();
            let task = tokio::spawn(super::run(routes, server, peer, "tcp", stopped));
            let mut client = BufReader::new(client);
            client.write_all(b"CAP LS 302\r\n").await.unwrap();
            client.flush().await.unwrap();
            // Never read again: the server's flush times out, then its
            // shutdown must too.
            let ended = tokio::time::timeout(Duration::from_secs(10), task).await;
            assert!(
                ended.is_ok(),
                "the connection did not end after its peer stopped reading"
            );
            ended.unwrap().unwrap();
        });
    }

    /// Bead mimid-hehk.134: the connection refused by the
    /// unauthenticated cap writes its ERROR, then shuts down. That
    /// shutdown must be bounded too, although this path holds no
    /// limiter place.
    #[test]
    fn a_refused_connections_shutdown_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let logins = Arc::new(
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap(),
        );
        let limiter = Arc::clone(logins.limiter());
        let peer: std::net::SocketAddr = "127.0.0.1:6697".parse().unwrap();
        let mut held = Vec::new();
        for _ in 0..MAX_UNAUTHENTICATED_PER_SOURCE {
            held.push(limiter.admit(peer.ip()).unwrap());
        }
        assert_eq!(limiter.unauthenticated(), MAX_UNAUTHENTICATED_PER_SOURCE);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let counted = Arc::clone(&limiter);
        runtime.block_on(async move {
            let mut options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
            options.ping_after = Duration::from_secs(3600);
            options.pong_within = Duration::from_secs(3600);
            let routes = test_routes(&options, logins);
            let (client, server) = tokio::io::duplex(4096);
            let (server, started) = BlockedShutdown::new(server);
            let (_stop, stopped) = tokio::sync::watch::channel(false);
            let task = tokio::spawn(super::run(routes, server, peer, "tcp", stopped));
            let _client = client;
            tokio::time::timeout(Duration::from_secs(1), started.notified())
                .await
                .expect("the refused connection started shutting down");
            assert!(
                !task.is_finished(),
                "the refused connection's shutdown returned at once"
            );
            tokio::time::advance(crate::SHUTDOWN_WITHIN).await;
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("the refused connection's shutdown was not bounded")
                .unwrap();
            assert_eq!(
                counted.unauthenticated(),
                MAX_UNAUTHENTICATED_PER_SOURCE,
                "the refused connection took a place it was never given"
            );
        });
        drop(held);
        assert_eq!(limiter.unauthenticated(), 0);
    }

    /// Bead mimid-hehk.134: the unauthenticated connection's place must
    /// still count while its shutdown is in progress, and be released
    /// once the shutdown has settled, by completion or by timeout.
    #[test]
    fn an_unauthenticated_place_is_held_until_shutdown_settles() {
        let dir = tempfile::tempdir().unwrap();
        let logins = Arc::new(
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap(),
        );
        let limiter = Arc::clone(logins.limiter());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async move {
            let mut options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
            options.ping_after = Duration::from_secs(3600);
            options.pong_within = Duration::from_secs(3600);
            let routes = test_routes(&options, logins);
            let (client, server) = tokio::io::duplex(4096);
            let (server, started) = BlockedShutdown::new(server);
            // Stopping ends the lobby loop before registration.
            let (stop, stopped) = tokio::sync::watch::channel(true);
            let peer = "127.0.0.1:6697".parse().unwrap();
            let task = tokio::spawn(super::run(routes, server, peer, "tcp", stopped));
            let _client = client;
            tokio::time::timeout(Duration::from_secs(1), started.notified())
                .await
                .expect("the connection started shutting down");
            assert_eq!(
                limiter.unauthenticated(),
                1,
                "the limiter place was released before the shutdown settled"
            );
            assert!(!task.is_finished(), "the shutdown did not wait");
            tokio::time::advance(crate::SHUTDOWN_WITHIN).await;
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("the shutdown was not bounded")
                .unwrap();
            assert_eq!(
                limiter.unauthenticated(),
                0,
                "the limiter place was not released with the connection"
            );
            drop(stop);
        });
    }

    /// Bead mimid-hehk.134: a client that keeps reading still sees the
    /// server's closing line and a clean end, and the server's task
    /// ends.
    #[test]
    fn a_tls_client_that_reads_quits_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let logins = Arc::new(
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap(),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async move {
            let mut options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
            options.ping_after = Duration::from_secs(3600);
            options.pong_within = Duration::from_secs(3600);
            let routes = test_routes(&options, logins);
            let (client, server) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config());
            let connector = tokio_rustls::TlsConnector::from(client_config());
            let server = async move { acceptor.accept(server).await.unwrap() };
            let client = connector.connect(ServerName::try_from("localhost").unwrap(), client);
            let (server, client) = tokio::join!(server, client);
            let client = client.unwrap();
            let (_stop, stopped) = tokio::sync::watch::channel(false);
            let peer = "127.0.0.1:6697".parse().unwrap();
            let task = tokio::spawn(super::run(routes, server, peer, "tcp", stopped));
            let mut client = BufReader::new(client);
            client.write_all(b"QUIT\r\n").await.unwrap();
            client.flush().await.unwrap();
            let mut received = String::new();
            let read =
                tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut received))
                    .await;
            assert!(
                matches!(read, Ok(Ok(_))),
                "the client did not see a clean end: {received:?}"
            );
            assert!(
                received.contains("ERROR :Closing Link"),
                "no closing line: {received:?}"
            );
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("the server did not finish after the client read the close")
                .unwrap();
        });
    }

    /// Bead mimid-hehk.134: the one shutdown helper holds every place the
    /// connection owes until the transport's shutdown has settled, and
    /// releases it then, whether the shutdown completed or timed out.
    /// This is the helper all three of `run`'s closing paths use.
    #[test]
    fn the_shutdown_helper_holds_places_until_it_settles() {
        use mimid_agent_store::connections::{Connections, Kind};
        use mimid_agent_store::credentials::limits::Limiter;

        let limiter = Arc::new(Limiter::new());
        let connections = Arc::new(Connections::new());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let limiter_in = Arc::clone(&limiter);
        let connections_in = Arc::clone(&connections);
        runtime.block_on(async move {
            let unauthenticated = limiter_in.admit("127.0.0.1".parse().unwrap()).unwrap();
            let place = connections_in
                .admit(Kind::Irc, "mimi://a.example/u/alice")
                .unwrap();
            let (_client, server) = tokio::io::duplex(64);
            let (mut server, started) = BlockedShutdown::new(server);
            let reader = tokio::spawn(std::future::pending::<()>());
            let task = tokio::spawn(async move {
                super::shut_down(&mut server, (unauthenticated, place), reader).await;
            });
            tokio::time::timeout(Duration::from_secs(1), started.notified())
                .await
                .expect("the shutdown started");
            assert_eq!(limiter_in.unauthenticated(), 1);
            assert_eq!(connections_in.open(), 1);
            assert!(!task.is_finished(), "the shutdown did not wait");
            tokio::time::advance(crate::SHUTDOWN_WITHIN).await;
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("the shutdown was not bounded")
                .unwrap();
            assert_eq!(limiter_in.unauthenticated(), 0);
            assert_eq!(connections_in.open(), 0);
        });
    }

    /// Regression, bead mimid-hehk.111: over TLS a line the server wrote
    /// reaches a client that sends nothing more, even when the transport
    /// took only part of its record at once. tokio-rustls's `poll_write`
    /// reports the plaintext written once the session holds it, and only
    /// `poll_flush` sends what the transport would not take; without it
    /// the rest waited for the next line the server wrote.
    ///
    /// The transport is a 32-byte pipe, smaller than any reply record, so
    /// every write leaves ciphertext behind. The clock is paused: tokio
    /// moves it only once every task is idle, so the client's deadline
    /// fires only if the server went idle with the line still held, and
    /// it is shorter than the registration timeout, whose close would
    /// flush the line and hide the fault.
    #[test]
    fn a_tls_reply_reaches_a_client_that_sends_nothing_more() {
        let dir = tempfile::tempdir().unwrap();
        // Opened before the runtime: the write gate wants no async
        // thread without a turn.
        let logins =
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async move {
            let mut options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
            options.ping_after = Duration::from_secs(3600);
            options.pong_within = Duration::from_secs(3600);
            let lobby = Arc::new(crate::lobby::Lobby::new(&options, Arc::new(logins), None));
            let routes = Arc::new(crate::lobby::Routes::new(lobby, Vec::new()));
            let (client, server) = tokio::io::duplex(32);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config());
            let connector = tokio_rustls::TlsConnector::from(client_config());
            let server = async move { acceptor.accept(server).await.unwrap() };
            let client = connector.connect(ServerName::try_from("localhost").unwrap(), client);
            let (server, client) = tokio::join!(server, client);
            let (_stop, stop) = tokio::sync::watch::channel(false);
            let peer = "127.0.0.1:6697".parse().unwrap();
            tokio::spawn(super::run(routes, server, peer, "tcp", stop));

            let mut client = BufReader::new(client.unwrap());
            client.write_all(b"CAP LS 302\r\n").await.unwrap();
            client.flush().await.unwrap();
            let mut line = String::new();
            // Well before LOGIN_WITHIN (30 s), the earliest the server
            // writes again on its own.
            let read = tokio::time::timeout(Duration::from_secs(10), client.read_line(&mut line));
            assert!(
                matches!(read.await, Ok(Ok(n)) if n > 0),
                "the server went idle with its reply held in the TLS session; got {line:?}"
            );
            assert!(line.starts_with(":irc.test CAP * LS"), "{line:?}");
        });
    }
}
