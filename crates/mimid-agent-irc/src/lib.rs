//! The IRC front end of mimid-agent (docs/design/agent-frontends.md §4,
//! §7; epic mimid-1vul): a local IRC server over the agent's plaintext
//! store ([`mimid_agent_store::Store`]), so that a stock IRC client can be
//! a MIMI client. It calls the store through
//! [`mimid_agent_store::api::StoreApi`] and checks credentials through
//! [`mimid_agent_store::api::Authenticator`]: in the agent's process the
//! daemon's `Store` and `Credentials`, outside it a
//! [`mimid_frontend_client::Client`] over the agent's front-end socket
//! (docs/design/agent-frontend-protocol.md §5 step 4). It is not a JMAP
//! client of the agent, and it uses no IRC library.
//!
//! [`IrcFrontEnd::bind`] listens on the address it is given, of any
//! kind, and registers the front end's part of every save
//! ([`mimid_agent_store::Frontend`]: it gives each person a nick and
//! each room a channel name, kept in the record's `ext["irc"]`).
//! [`IrcFrontEnd::bind_with_names`] keeps them instead in another
//! [`name_store::NameStore`], such as the IRC process's own `irc.sqlite`
//! ([`names_db::DbNames`]) for a front end out of process.
//! [`IrcFrontEnd::connect`] is that front end: it connects to the
//! agent's socket and names what the client's mirror brings
//! ([`mimid_frontend_client::ChangeHook`]). [`IrcFrontEnd::serve`] runs
//! one task per connection until told to stop. A connection is served
//! by the user its login names, for its life, and sees that user's
//! changes: it follows the store's change feed
//! ([`mimid_agent_store::Store::subscribe`]).
//!
//! # The server
//!
//! - **Authentication** (docs/design/frontend-auth.md §4.1): the client
//!   sends an app password, or the agent token while the agent has one
//!   user, with SASL PLAIN or as its server password (`PASS`); SASL
//!   SCRAM-SHA-256 takes an app password (`sasl=PLAIN,SCRAM-SHA-256`,
//!   decision A3). The daemon hands the front end its credential table
//!   ([`mimid_agent_store::credentials::Credentials`]), whose check is
//!   the one at this boundary. A wrong or missing one gets 464 (or
//!   `FAIL * ACCOUNT_REQUIRED` to a client that turned `sasl` on and sent
//!   nothing) and `ERROR :Closing Link`. If both PASS and SASL come, SASL
//!   decides. The connection keeps which credential it logged in with,
//!   and closes when that credential is revoked. Failed logins are
//!   answered more slowly per source, and connections not logged in are
//!   capped and must log in within 30 s
//!   (`mimid_agent_store::credentials::limits`). The
//!   `soju.im/account-required` capability and ISUPPORT
//!   `draft/ACCOUNTREQUIRED` say a login is needed. Before registration
//!   only `CAP`, `PASS`, `NICK`, `USER`, `PING`, `PONG` and `QUIT` are
//!   read, and a first line that looks like HTTP closes the connection.
//!   No line is ever logged.
//! - **Registration**: `CAP LS 302` (`account-tag`, `batch`,
//!   `draft/chathistory`, `draft/event-playback`,
//!   `draft/message-redaction`, `draft/metadata-2`, `draft/read-marker`,
//!   `echo-message`, `extended-join`, `message-tags`, `multi-prefix`,
//!   `sasl`, `server-time`, `soju.im/account-required`, `soju.im/webpush`
//!   when push is on, `standard-replies`, `userhost-in-names`),
//!   `CAP REQ` acknowledged or refused as a whole; the client's nick is
//!   replaced by the user's own (`<local>-<label>`), 001 to 005, 900 with
//!   the user URI, 422.
//! - **Which MIMI user a nick is** (§7.40): with `extended-join` the
//!   JOIN carries the user URI as the account and the realname, the
//!   string 311 and 330 send; with `account-tag` every line from a user
//!   carries `@account=<uri>`, whether or not the client also asked for
//!   `message-tags`. With `standard-replies` a line that is not UTF-8
//!   is answered `FAIL * INVALID_UTF8`, where every other client gets a
//!   NOTICE.
//! - **Server queries**: `ADMIN` (256 to 259, and 402 for a target that
//!   names another server), `LUSERS` (251 to 255, 265, 266) and `LINKS`
//!   (one 364, then 365) answer with the agent's own facts -- the user
//!   whose agent it is, their provider's domain, their clients and this
//!   connection's channels -- and name no host, no path and no peer
//!   (decision mimid-1wgh.142). `LINKS` lists this server alone, which
//!   is how a client learns there is no network behind the port.
//! - **The daemon's own configuration** (§7.38): with `REHASH` switched
//!   on ([`IrcFrontEnd::enable_rehash`]), `REHASH` reads the file the
//!   daemon was started from again, puts in use what a running daemon
//!   can take, and sends a NOTICE for every other setting that changed
//!   saying it needs a restart; 382 follows what was done. `RESTART` is
//!   481: the daemon leaves restarting to whatever supervises it.
//! - **Rooms are channels** (`#name`); the client is joined to every room
//!   the user is in. JOIN of an unknown name hosts a new room, PART leaves
//!   the room for good (§7.1). People are nicks `<local>-<label>`
//!   ([`names`]).
//! - **One-to-one rooms are private queries** (docs/design/client-survey.md
//!   §10 S2; §7.32): a message in one is a PRIVMSG to the user's nick from
//!   the other user, or to theirs from the user. PRIVMSG to a nick (or a
//!   user URI, or `user@domain`) opens the one-to-one room with them
//!   (`Store::open_direct`, their consent applying as to any invite) or
//!   writes into the one there is. `PART <nick>` closes the query: the
//!   room stays, hidden from chathistory `TARGETS` until the next message
//!   (bead mimid-2vcw, option B).
//! - **Invites and consent** (§7.5, §7.13): a pending invite is an
//!   `INVITE` to the channel name its room will have, which JOIN accepts
//!   (or to `&invite-<number>` when its Welcome could not be read, which
//!   JOIN also accepts); `/msg *mimid allow <nick> [room URI]` and
//!   `deny <nick> [room URI]` decide consent, `consent policy` shows or
//!   sets this account's keyMaterial policy, and `consents` lists the
//!   records, the policy and any pending reciprocal grant
//!   (`/msg *mimid help`).
//! - **Disappearing messages** (§7.20 to §7.22): a message is read once
//!   its lines are written to a connected client, which deletes a
//!   burn-on-read message (and starts a delete-after-read one's clock)
//!   in every front end; `/msg *mimid burn #c <text>` sends one, and
//!   `/msg *mimid expire #c <duration|off>` sets the room's local policy.
//!   A line already shown stays in the client: IRC cannot take it back.
//! - Messages are `PRIVMSG` with `msgid` (the store's `senderMsgId`) and
//!   `time`; an edit is a new line starting `(edited) `, a retraction a
//!   `REDACT` from the sender with `draft/message-redaction` (§7.36),
//!   else a server NOTICE. `REDACT` of the user's own message retracts
//!   it. Attachments are not shown (§7.4). Nothing that came
//!   before the connection is played back unasked, except the system
//!   Chat's notices below; a client asks with `draft/chathistory`
//!   (§7.33, `history`), served from the store.
//! - **The system Chat** (bead mimid-7n7n.28, Mark's 1A; the `system`
//!   module): the store's notices about the account, the agent or a
//!   person are NOTICEs from the `*mimid` service nick to the user's own
//!   nick, live and, at connect, those stored since the login's last
//!   session (decision mimid-1wgh.217); `CHATHISTORY` with target
//!   `*mimid` returns them. A notice about one room is a server NOTICE to
//!   its channel.
//! - **Read markers** (§7.34, `markread`): `draft/read-marker`'s
//!   `MARKREAD` is the store's read position of the room, the one JMAP
//!   Chat's ReadPosition shows, both ways.
//! - **Web Push** (§7.35, `webpush`): with the push switched on
//!   ([`IrcFrontEnd::enable_web_push`]), `soju.im/webpush` and ISUPPORT
//!   `VAPID`; a registered client is pushed one line per private
//!   message, mention, invite and moved read marker, encrypted to its
//!   keys (RFC 8291), padded to one size, signed with the agent's VAPID
//!   key (RFC 8292).
//! - **Replies** (§7.26): a reply is shown addressed `<nick>: ` to the
//!   replied-to sender, with `+draft/reply` under message-tags; a
//!   PRIVMSG with `+draft/reply` is sent as a reply, naming the latest
//!   version of the message this connection showed (mimi-content-10
//!   §4.1).
//! - **On behalf of** (§7.28): a message carrying `mimid-on-behalf-of`
//!   is shown `<name> (via <nick>): <text>` unless its text starts with
//!   the name.
//! - **Sender trust** (docs/design/identity-trust.md §6.1, the
//!   `identity` module): a message whose sender's device contradicts a
//!   pin, its certificate's anchors or the user's own verification
//!   starts `[changed identity] `, `[certificate unverified] ` or
//!   `[unverified device] `; with message-tags every received message
//!   carries `reviewcommit.com/trust=<trust>`; an edit, a retraction
//!   and a reaction are marked by their own device's trust (bead
//!   mimid-hehk.126). The service's `identity`,
//!   `devices`, `verify`, `unverify` and `accept` show and change it.
//! - **Reactions** (§7.27): shown as TAGMSG with `+draft/react` under
//!   message-tags, else as a short ACTION line; a TAGMSG with
//!   `+draft/react` or `+draft/unreact` reacts or takes it back.
//! - **Reachability** (§7.39, the `monitor` module): `MONITOR` answers 730 for a
//!   nick whose user has a client in the MLS group of a room this user
//!   shares with them, and 731 for one who has none. That is
//!   reachability and not availability: MIMI defines no presence, and a
//!   user with no clients in the group receives nothing. The list is per
//!   connection and bounded by [`MAX_MONITOR`], which 005
//!   advertises. `SETNAME` is refused with `FAIL SETNAME
//!   CANNOT_CHANGE_REALNAME`: the realname this front end reports is the
//!   user URI, and MIMI carries no display name a client may set
//!   (decision mimid-1wgh.146).
//!
//! # Limitations
//!
//! - The service nick became `*mimid` with no alias (decision
//!   mimid-1wgh.224). A notice stored before then still says
//!   `/msg mimid`, which is now an ordinary nick and 401 while no one
//!   holds it; stored notices are not rewritten. A `*` is a wildcard in
//!   a client's ignore mask, so ignoring `*mimid` there ignores every
//!   nick ending in `mimid`, and a client that checks nicks against
//!   RFC 2812 §2.3.1 before sending may refuse to open a query with it
//!   (the raw `MIMID` verb reaches the same commands).
//! - Both listeners take any address: the plain one
//!   ([`IrcOptions::listen`], loopback by default) and the TLS one
//!   ([`IrcOptions::listen_tls`]). On a plain listener off loopback the
//!   wire is cleartext — message bodies, and the credential itself with
//!   `PASS` or SASL PLAIN, though not with SASL SCRAM-SHA-256 — and
//!   keeping it off the wrong network is the operator's, with a firewall
//!   or a proxy (decision mimid-1wgh.92). A credential is still required
//!   either way. A TLS handshake must end within [`HANDSHAKE_WITHIN`],
//!   and at most [`MAX_TLS_HANDSHAKES`] run at once: past that a
//!   connection waits in the listener's queue until a handshake ends, so
//!   one that never finishes costs one task and one descriptor, not an
//!   unbounded number (bead mimid-hehk.152). A listener's own accept
//!   failures (out of file descriptors most often) are logged as
//!   `agent_irc_accept_failed`, at most one per
//!   [`mimid_telemetry::refusals::Refusal`] window, and accepting waits a second, or until one of
//!   the listener's connections ends; a connection that ended before it
//!   was accepted is a DEBUG line (bead mimid-hehk.338). Once a
//!   connection ends, its transport's shutdown is bounded by
//!   [`SHUTDOWN_WITHIN`], because a TLS shutdown writes the session's
//!   pending records and close_notify and a peer that does not read can
//!   block that write indefinitely; the connection's places under the
//!   unauthenticated and per-user connection caps are held until that
//!   shutdown settles (bead mimid-hehk.134).
//! - A login's mark of the system notices it was shown is saved with the
//!   store's next save, so a crash before it shows them again at the
//!   next connect; a revoked credential's mark stays in the store.
//! - No attachments or history playback without chathistory (§4
//!   "Sending", §7). An edit is sent only through the service's `edit`:
//!   IRCv3 has no published edit for a client to send instead.
//! - Five IRCv3 capabilities are not offered, each because no line
//!   exists for it (§7.40): `away-notify`, there being no away state at
//!   all; `account-notify`, a nick's account being its user URI and
//!   never moved to another person; `invite-notify`, a third party's
//!   invite being invisible in the store's participant record;
//!   `chghost`, the user and host coming from that URI; and
//!   `labeled-response`, the answers a label would ride on coming back
//!   later from the change feed and not from the command's dispatch.
//! - `standard-replies` is offered, and its RECOMMENDED replacement of
//!   the remaining failure notices with standard replies is not done:
//!   the specification requires a registered reply code where one
//!   exists, and that registry is not among the local specification
//!   files, so an invented code could collide with a real one
//!   (`register::CAPS`).
//! - A user URI longer than [`names::MAX_ACCOUNT`], or holding a
//!   character IRC cannot write, is shown as the `*` account and
//!   carries no `account` tag (decision mimid-1wgh.150). The same URI is
//!   still written at its own length in 311, 312, 314, 330, 352 and
//!   every hostmask, so one past [`names::MAX_ACCOUNT`] can carry the
//!   reply past [`line::MAX_LINE`]: bead mimid-1wgh.140.11. What no
//!   length can do is break the line, because no parameter reaches the
//!   wire holding CR, LF or NUL ([`line::Out::to_wire`]).
//! - A name a client sent is echoed back by 401, 402, 406, 421, the 369
//!   after a 406, and `FAIL MONITOR` only while it fits
//!   [`line::MAX_ECHO`] and the parameter grammar; otherwise the reply
//!   names `*`. A client that asks about a name longer than any this
//!   daemon could have issued therefore cannot tell two such replies
//!   apart, which is the cost of keeping the reply inside the 512
//!   octets 005 advertises as `LINELEN`.
//! - A user not seen yet has no nick: a first private message to them
//!   names them by user URI or `user@domain`.
//! - A nick's label comes from the Public Suffix List as the pinned
//!   `psl` crate (2.1.259) embeds it, so a suffix added to the list
//!   later is not one here until the pin moves, and moving it changes
//!   only nicks given afterwards (decision mimid-1wgh.285). Nicks given
//!   before that decision keep the old `<local>-<label>` form, the label
//!   then being the domain's first, so a client sees both forms.
//! - `KICK` takes the user off the room's participant list, so only a
//!   new invite brings them back; the MIMI kick, which leaves them a
//!   participant, is the service's `kick` (decision mimid-1wgh.182).
//!   The reason a `KICK` gives is not sent: MIMI carries none. After the
//!   service's `kick` the nick stays in the channel, and `MONITOR`
//!   then reports that nick offline while `NAMES` still lists it, which
//!   is the two verbs answering two different questions and not a
//!   disagreement. Neither is fresher than the last sync.
//! - A client shows a 730 as "online" and a user reads it as "here".
//!   mimid cannot say whether anyone is at the other end, only whether
//!   anything of theirs is in the group.
//! - There is no IRC operator and no server link, so `OPER` is answered
//!   491 ERR_NOOPERHOST and `CONNECT`, `SQUIT`, `KILL` and `WALLOPS` 481
//!   ERR_NOPRIVILEGES: a refusal that names what mimid is, not the 421
//!   that would claim it does not know the verb (decision
//!   mimid-1wgh.141). None of Modern's KILL behaviour happens: no `KILL`
//!   line to the target, no `QUIT` to their channels, no `ERROR`, no
//!   close. The user's own other devices are dropped with the `*mimid`
//!   service's `forget-device`, which is a MIMI operation. A
//!   `CONNECT` sent as a connection's first line is not answered at all:
//!   it is taken for HTTP's `CONNECT` method and the connection closes
//!   in silence.
//! - `ADMIN`'s 259 RPL_ADMINEMAIL carries the user's MIMI address, not an
//!   email address, which Modern's numeric requires: an agent has none,
//!   and the parameter says so in the same breath. It is the one MUST
//!   this crate does not meet (decision mimid-1wgh.142). `ADMIN` matches
//!   no mask but the literal `*`, so `ADMIN <server name with a
//!   wildcard>` is 402 although Modern allows wildcards in the target:
//!   the crate matches no masks anywhere.
//! - `LUSERS` counts this front end's IRC connections and the channels
//!   the asking connection shows, which are the user's clients and rooms
//!   on IRC and not their JMAP clients or their MLS devices; its 253
//!   counts the connections admitted under the agent's caps that have
//!   not logged in, whichever boundary admitted them, since one limiter
//!   serves the whole agent. 265 and 266 give a maximum since this
//!   daemon started, which a restart forgets. In the agent's process a
//!   user's registered connections are capped, with their JMAP streams,
//!   at the agent's `connections_per_user`, 16 by default (beads
//!   mimid-vc8m.10, mimid-vc8m.13); outside it nothing caps them, so the number
//!   255, 265 and 266 publish is bounded there by nothing but the
//!   listener.
//! - `JOIN 0` leaves every room for good, as IRC defines it (§7.12): each
//!   is a `PART` (§7.1), and only a new invite brings the user back.
//! - `WHOWAS` reaches only this daemon run, and only forwards: it says
//!   which MIMI user a nick stands for and since when this run has had
//!   it, never which user it used to stand for. A nick here is derived
//!   from the user URI and is never released or moved while the daemon
//!   lives, so within a run there is nothing else to say; across a
//!   restart a kept nick can come out as another user's, and that is the
//!   one case WHOWAS was asked for and cannot answer, because the times
//!   die with the process (decision mimid-1wgh.143, bead
//!   mimid-1wgh.140.8). Modern calls the verb one about "a nickname which
//!   no longer exists"; mimid answers for nicks in use, since none ever
//!   stops existing. `<count>` is accepted and not read: there is at most
//!   one entry per nick. The `*mimid` service nick is 406: it stands for
//!   no user.
//! - `REHASH` reads the configuration file and nothing else: not the
//!   TLS certificate at its configured path, which Modern names as
//!   rehash material, and not the did:webvh log file (bead
//!   mimid-1wgh.140.9). So every setting it puts in use is one it also
//!   names, and one it does not name did not change. Of the settings in
//!   the file only `invites` can be taken by a running daemon; every
//!   other one is a bound socket, an open database, the MLS identity, a
//!   spawned loop's local or a built router, and gets a NOTICE saying it
//!   needs a restart. That NOTICE comes on every `REHASH` until the
//!   daemon is started again, because until then the file and the
//!   daemon still disagree. Sending 382 at all treats the one
//!   authenticated user as this server's operator, a state mimid keeps
//!   nowhere else (decision mimid-1wgh.145).
//! - A connection waits while the store's sync holds the agent, PING
//!   included: a PONG is written only once the agent is free, so it says
//!   the user's next message could have been taken rather than that the
//!   socket is open (decision mimid-1wgh.132). A client whose ping
//!   timeout is shorter than a sync's hold of the agent gives up during
//!   one. A sync lets go of the agent while it lists records and fetches
//!   attachments (docs/design/agent-frontends.md §2), so what it holds
//!   the agent for is decryption and the writes of its rounds. `ADMIN`,
//!   `LUSERS` and `LINKS` are the exception: they touch neither the
//!   agent nor the store, so they answer during a sync.
//! - A connection that falls behind the change feed's log
//!   ([`mimid_agent_store::TooOld`]) shows its channels again from the
//!   records and is told that messages in between are not shown.
//! - The keepalive times ([`DEFAULT_PING_AFTER`],
//!   [`DEFAULT_PONG_WITHIN`]) are invented values.
//! - Outside the agent's process ([`IrcFrontEnd::connect`]; decisions
//!   mimid-1wgh.286 and mimid-1wgh.301): while the agent is down the
//!   connections stay open and are told, PING is answered at once, every
//!   write is refused with [`mimid_agent_store::api::AGENT_DOWN`] in the
//!   command's own failure reply and nothing is queued, and a login
//!   cannot be checked and is told so. WHOIS and METADATA say the
//!   user's own DID is not known here. The `*mimid` commands that run at
//!   the agent name users in their answers by URI, not by nick. `PING`
//!   waits for the agent's lock at the agent, so a PONG says as much as
//!   in process only while the agent is up.
//! - See [`names`] for the limits of the names.

#![forbid(unsafe_code)]

pub mod client_pack;
mod command;
mod conn;
mod dcc;
mod history;
mod identity;
pub mod line;
mod listen;
mod lobby;
mod locks;
mod markread;
mod monitor;
pub mod name_store;
pub mod names;
pub mod names_db;
mod register;
mod render;
mod sasl;
mod service;
mod system;
mod webpush;

use std::net::SocketAddr;
use std::time::Duration;

pub use command::MAX_LIST_CATALOGUE;
pub use dcc::MAX_DCC_TRANSFERS_PER_CONNECTION;
pub use listen::{IrcFrontEnd, IrcRoster};
pub use monitor::MAX_MONITOR;
pub use sasl::MECHANISMS as SASL_MECHANISMS;
pub use webpush::{PAD_TO as PUSH_PAD_TO, TTL_SECONDS as PUSH_TTL_SECONDS, WebPushError};

/// How long a connection may be silent before the server sends PING.
/// INVENTED VALUE, NOT FROM SPEC (docs/design/agent-frontends.md §4).
pub const DEFAULT_PING_AFTER: Duration = Duration::from_secs(90);

/// How long the server waits for an answer to its PING before it closes
/// the connection; also how long a client has to register. INVENTED
/// VALUE, NOT FROM SPEC.
pub const DEFAULT_PONG_WITHIN: Duration = Duration::from_secs(90);

/// How long a client has to finish the TLS handshake. INVENTED VALUE, NOT
/// FROM SPEC.
pub const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);

/// How long a connection's transport may take to shut down once its
/// session has ended. INVENTED VALUE, NOT FROM SPEC: a TLS shutdown
/// writes the session's pending records and close_notify first, and a
/// peer that does not read can block that write for as long as it keeps
/// the connection open (bead mimid-hehk.134). A second is far beyond one
/// round trip for the few octets of a close_notify, and short enough
/// that a closing connection's places under the connection caps are
/// held only briefly.
pub const SHUTDOWN_WITHIN: Duration = Duration::from_secs(1);

/// The most TLS handshakes in progress at once. INVENTED VALUE, NOT FROM
/// SPEC: the same bound as mimid-agent's HTTPS listener
/// (`https::MAX_HANDSHAKES`, 32). Past it a connection waits in the
/// listener's queue, so a peer that never finishes its handshake costs
/// one task and one descriptor, not an unbounded number of them (bead
/// mimid-hehk.152).
///
/// The credential limiter's per-source places are not these: one is
/// taken in `run` once a connection exists, for plain and TLS alike, and
/// moving it before the handshake would change that accounting.
pub const MAX_TLS_HANDSHAKES: usize = 32;

/// How the IRC front end serves.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IrcOptions {
    /// The address to listen on, plain. Any address: loopback keeps the
    /// cleartext local, and anything else is the operator's to protect
    /// (decision mimid-1wgh.92).
    pub listen: SocketAddr,
    /// An address of any kind to listen on with TLS; `None` for none.
    pub listen_tls: Option<SocketAddr>,
    /// The name the server gives itself.
    pub server_name: String,
    /// See [`DEFAULT_PING_AFTER`].
    pub ping_after: Duration,
    /// See [`DEFAULT_PONG_WITHIN`].
    pub pong_within: Duration,
}

impl IrcOptions {
    /// Listening on `listen` as `server_name`, with the default keepalive,
    /// and no TLS listener.
    #[must_use]
    pub fn new(listen: SocketAddr, server_name: impl Into<String>) -> Self {
        Self {
            listen,
            listen_tls: None,
            server_name: server_name.into(),
            ping_after: DEFAULT_PING_AFTER,
            pong_within: DEFAULT_PONG_WITHIN,
        }
    }
}

/// Reading the daemon's configuration file again, which `REHASH` asks
/// for (docs/design/agent-frontends.md §7.38).
///
/// Which settings a running daemon can take and which need a restart is
/// the daemon's to know, as the file itself is (mimid-agent's `reload`
/// module). This crate only asks and says what came back, so it still
/// holds no configuration knowledge of its own (AGENTS.md's crate map).
pub trait Reload: std::fmt::Debug + Send + Sync {
    /// The configuration file's path, as 382 RPL_REHASHING's `<config
    /// file>` parameter and as the line that names it to the user.
    fn config_file(&self) -> String;

    /// Reads the file again and applies what can be applied.
    ///
    /// `asked_by` is what asked for it, as the daemon's log calls it:
    /// `"REHASH"` from this crate, `"SIGHUP"` from a signal handler. The
    /// implementor writes the one log line for the reload, so it has to
    /// be told, and the line is written where the whole outcome is known
    /// rather than assembled by whichever layer saw part of it
    /// (decision mimid-1wgh.404).
    fn reload<'a>(
        &'a self,
        asked_by: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Reloaded> + Send + 'a>>;
}

/// What one [`Reload::reload`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reloaded {
    /// The settings that changed in the file and are now in use, by the
    /// name each has in the file.
    pub applied: Vec<String>,
    /// The settings that changed in the file and will not take effect
    /// until the daemon is started again, by the name each has in the
    /// file.
    pub needs_restart: Vec<String>,
    /// Why nothing at all was read, in one line fit to show the user;
    /// `None` when the file was read. The settings in use are then
    /// exactly what they were.
    pub failed: Option<String>,
}

impl Reloaded {
    /// A reload that read the file: `applied` is in use, and
    /// `needs_restart` waits for the daemon to be started again.
    #[must_use]
    pub fn new(applied: Vec<String>, needs_restart: Vec<String>) -> Self {
        Self {
            applied,
            needs_restart,
            failed: None,
        }
    }

    /// A reload that read nothing, because of `why`.
    #[must_use]
    pub fn failed(why: impl Into<String>) -> Self {
        Self {
            failed: Some(why.into()),
            ..Self::default()
        }
    }
}

/// Why the IRC front end could not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IrcError {
    /// A TLS listener without a TLS configuration.
    #[error("IRC listen_tls {0} has no certificate")]
    NoTls(SocketAddr),
    /// The listen address could not be bound.
    #[error("binding the IRC listener on {addr}")]
    Bind {
        /// The address.
        addr: SocketAddr,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Outside the agent's process: the first connection to the agent's
    /// front-end socket failed ([`IrcFrontEnd::connect`]).
    #[error("connecting to the agent")]
    Agent(#[source] mimid_frontend_client::ConnectError),
}
