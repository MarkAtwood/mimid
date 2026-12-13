//! Registration: `CAP`, `PASS`, `NICK`, `USER`, and the burst
//! (docs/irc-lessons.md "Registration"; docs/design/agent-frontends.md §4
//! "Commands in v1").
//!
//! - Nothing is sent before the client's first line.
//! - `CAP LS [302]` lists [`CAPS`]; a `CAP REQ` is acknowledged or refused
//!   as a whole; `CAP LS` or `CAP REQ` before registration holds it until
//!   `CAP END`. The CAP target is `*` until registered, then the nick.
//! - Registration ends once NICK and USER came and CAP is not being
//!   negotiated. The last PASS must have been the local token, or the
//!   client gets 464 and `ERROR`, and the connection closes.
//! - The burst: 001 (`Welcome to the mimid IRC Network nick!user@host`,
//!   to the user's own nick), a NICK change from the client's nick if it
//!   differs, 002 to 004, 005 ([`isupport`]), 900 with the user URI, 422.
//!   Then the client is shown every room the user is in, and the pending
//!   invites.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::conn::{Caps, Session, Shared, VERSION, Wire, one_line};
use crate::line::{Line, MAX_LINE, Out, pack_words};
use crate::lobby::{Lobby, Routes};
use crate::monitor::MAX_MONITOR;
use crate::names::{CHANNELLEN, NICKLEN};
use mimid_agent_store::credentials::Login;

/// The capabilities offered: only those that are wired up
/// (docs/irc-lessons.md "CAP"). `soju.im/account-required` only says that
/// a login is needed (docs/design/frontend-auth.md §4.1); a REQ of it is
/// acknowledged and changes nothing.
///
/// `MONITOR` is not here and never will be: the IRCv3 Monitor spec
/// announces itself through the 005 token alone ([`isupport`]). Two
/// capabilities must never be added (bead mimid-1wgh.140.6 owns this
/// list): `setname`, because "Servers advertising the `setname`
/// capability MUST support usage of the command"
/// (~/PROJECT/IETF/specs/ircv3-setname.md:28-30) and mimid refuses it;
/// and `extended-monitor`, which adds only AWAY, ACCOUNT, CHGHOST and
/// SETNAME notifications for monitored nicks, none of which this front
/// end has.
///
/// The three of bead mimid-1wgh.140.6, with the file each came from:
/// `account-tag` (~/PROJECT/IETF/specs/ircv3-account-tag.md) and
/// `extended-join` (ircv3-extended-join.md), which carry the MIMI user
/// URI a nick stands for, the same string 311 `RPL_WHOISUSER` and 330
/// `RPL_WHOISACCOUNT` already send; and `standard-replies`
/// (ircv3-standard-replies.md), the `FAIL`, `WARN` and `NOTE` format
/// this front end already writes for `CHATHISTORY`, `METADATA`,
/// `REDACT`, `MONITOR` and `ACCOUNT_REQUIRED`.
///
/// `standard-replies` carries a RECOMMENDED this front end does not
/// follow: that a server "use standard replies instead of
/// vendor-specific error numerics or server notices for
/// non-standardised features" when answering a client that supports it
/// (ircv3-standard-replies.md, "Capabilities"). The same document
/// requires that implementers "MUST use an existing code if one is
/// already defined", and the registry it names for that is a web page,
/// not one of the files in ~/PROJECT/IETF/specs, so a code invented here
/// for one of the remaining failure notices is unverifiable and may
/// collide with a registered one later. Those notices stay notices until
/// the registry is in hand.
///
/// `utf8only` is not a capability and so is not here:
/// ircv3-utf8-only.md defines an ISUPPORT token, which [`isupport`]
/// sends. What that document gives this front end is the `INVALID_UTF8`
/// reply code (`conn::checked_line`).
pub const CAPS: [&str; 17] = [
    "account-tag",
    "batch",
    "draft/chathistory",
    "draft/event-playback",
    "draft/message-redaction",
    "draft/metadata-2",
    "draft/read-marker",
    "echo-message",
    "extended-join",
    "message-tags",
    "multi-prefix",
    "sasl",
    "server-time",
    "soju.im/account-required",
    "soju.im/webpush",
    "standard-replies",
    "userhost-in-names",
];

/// The 005 tokens (docs/design/agent-frontends.md §4 "Capabilities in
/// v1"). 004 lists the same channel modes as `CHANMODES` and `PREFIX`.
#[must_use]
pub fn isupport() -> Vec<String> {
    vec![
        "CASEMAPPING=ascii".to_owned(),
        "CHANTYPES=#&".to_owned(),
        "PREFIX=(o)@".to_owned(),
        // `i` and `s` in type D: a room's open join and discoverable
        // (decision mimid-1wgh.318).
        "CHANMODES=b,,,inst".to_owned(),
        format!("NICKLEN={NICKLEN}"),
        format!("CHANNELLEN={CHANNELLEN}"),
        // `MONITOR:` with no limit: Modern §"TARGMAX Parameter" says a
        // client "SHOULD assume that no commands except the JOIN and
        // PART commands accept multiple parameters" where a command is
        // not listed, and MONITOR takes a target list bounded only by
        // the line (ircv3-monitor.md:56-58). Modern's own example shows
        // the same empty-limit form, `ACCEPT:,MONITOR:`.
        "TARGMAX=PRIVMSG:1,NOTICE:1,JOIN:,PART:,KICK:1,WHOIS:1,MONITOR:".to_owned(),
        format!("LINELEN={MAX_LINE}"),
        "UTF8ONLY".to_owned(),
        "NETWORK=mimid".to_owned(),
        // ircv3-bot-mode.md: "Servers publishing the `BOT` ISUPPORT
        // token let clients mark themselves as bots by setting a user
        // mode." mimid publishes it to say what the service nick is,
        // not to let a client set it: a client here is this user's own
        // and has no reason to claim to be a bot, and MODE refuses a
        // change it does not know.
        format!("BOT={}", crate::names::BOT_MODE),
        "draft/ACCOUNTREQUIRED".to_owned(),
        // draft/chathistory: the most messages one command returns, and
        // both kinds of reference.
        format!(
            "CHATHISTORY={}",
            mimid_agent_store::history::MAX_HISTORY_PAGE
        ),
        "MSGREFTYPES=timestamp,msgid".to_owned(),
        // How the IRCv3 Monitor spec says support is announced:
        // "Support of this specification is indicated by the MONITOR
        // token in RPL_ISUPPORT (005). This token takes an optional
        // parameter, of the maximum amount of targets a client may have
        // in their monitor list" (ircv3-monitor.md:60-65). mimid's list
        // is bounded, so the parameter is always there. No NAMELEN
        // token: that one belongs to the `setname` capability, which
        // mimid refuses the command of (crate::command, decision
        // mimid-1wgh.146).
        format!("MONITOR={MAX_MONITOR}"),
        // The client-only tags the front end reads; others (`+typing`)
        // would go nowhere (IRCv3 Message Tags, "CLIENTTAGDENY").
        "CLIENTTAGDENY=*,-draft/reply,-reply,-draft/react,-draft/unreact".to_owned(),
    ]
}

/// The 004 channel modes: `CHANMODES` and `PREFIX` together.
const CHANNEL_MODES: &str = "binost";

/// The 004 channel modes that take a parameter.
const PARAMETER_MODES: &str = "bo";

/// The CAP LS lines for `caps`: as many as needed within [`MAX_LINE`]
/// given that the rest of a line takes `overhead` octets, each but the
/// last marked `*` if `multiline` (CAP 302), as (more, list).
#[must_use]
pub fn cap_ls_lines(caps: &[String], overhead: usize, multiline: bool) -> Vec<(bool, String)> {
    let room = MAX_LINE.saturating_sub(overhead);
    if !multiline {
        return vec![(false, caps.join(" "))];
    }
    let lines = pack_words(caps, room);
    if lines.is_empty() {
        return vec![(false, String::new())];
    }
    let last = lines.len() - 1;
    lines
        .into_iter()
        .enumerate()
        .map(|(i, list)| (i < last, list))
        .collect()
}

/// The most distinct verbs a connection's `STATS m` counts are kept for
/// before it has a user to count them for ([`Unregistered::count`]):
/// the verbs registration reads are eight, and a client that sends more
/// kinds than this before logging in is not a client whose counts
/// matter. INVENTED, NOT FROM SPEC.
pub(crate) const MAX_UNREGISTERED_VERBS: usize = 16;

/// What a registration hands the [`Session`] it begins: the user's
/// [`Shared`] the login chose, and what the connection said and was
/// given before.
pub(crate) struct Registration {
    /// The user's, from [`crate::lobby::Routes`].
    pub(crate) shared: Arc<Shared>,
    /// The credential, or `None` for a tailnet node let in with none.
    pub(crate) login: Option<Login>,
    /// Whether the node, not a credential, let it in.
    pub(crate) by_tailnet: bool,
    /// Who the daemon said the peer is.
    pub(crate) tailnet: Option<crate::PeerName>,
    /// The capabilities turned on.
    pub(crate) caps: Caps,
    /// The nick the client asked for, which the burst changes to the
    /// user's.
    pub(crate) client_nick: Option<String>,
    /// Its place under the user's connection cap (bead mimid-vc8m.10).
    pub(crate) place: Option<mimid_agent_store::connections::ConnectionGuard>,
}

/// A connection before registration ends, in the [`Lobby`]: it holds no
/// user's store until a login binds it to one (`user`, set only by
/// [`Unregistered::attach`] and [`Unregistered::attach_only`] from
/// [`crate::lobby::Routes`]), so nothing a client sends before logging
/// in can read a user's records (bead mimid-vc8m.11).
pub(crate) struct Unregistered {
    routes: Arc<Routes>,
    lobby: Arc<Lobby>,
    /// The user a login bound the connection to, from a SASL success
    /// until registration ends; `None` before any.
    user: Option<Arc<Shared>>,
    peer: SocketAddr,
    /// What is to be written after this turn.
    out: Vec<u8>,
    caps: Caps,
    /// The client is past `CAP LS` or `CAP REQ` and has not sent `CAP
    /// END`.
    cap_negotiating: bool,
    /// What the last PASS logged in as: `None` before any, `Some(None)`
    /// for a wrong one.
    pass: Option<Option<Login>>,
    /// Who the daemon said this peer is, asked once when the connection
    /// arrived (docs/design/frontend-auth.md §4.6). `Some` means the
    /// connection may register with no credential, and that any
    /// credential it does send succeeds.
    pub(crate) tailnet: Option<crate::PeerName>,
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
    unauthenticated: Option<mimid_agent_store::credentials::limits::Unauthenticated>,
    /// The nick the client asked for.
    client_nick: Option<String>,
    got_user: bool,
    /// Close after writing what is queued.
    pub(crate) closing: bool,
    seen_first_line: bool,
    /// The commands counted for `STATS m` before there was a user to
    /// count them for, by verb, with their count and bytes: added to
    /// the user's when a login binds the connection.
    counts: BTreeMap<String, (u64, u64)>,
    /// Set once registration ended: what the session begins with.
    pub(crate) registration: Option<Registration>,
}

impl Wire for Unregistered {
    fn server(&self) -> &str {
        &self.lobby.server
    }

    fn target(&self) -> String {
        "*".to_owned()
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

impl Negotiate for Unregistered {
    fn begin_negotiating(&mut self) {
        self.cap_negotiating = true;
    }

    fn end_negotiating(&mut self) {
        self.cap_negotiating = false;
    }

    fn web_push(&self) -> bool {
        self.lobby.web_push()
    }

    fn tailnet_matched(&self) -> bool {
        self.tailnet.is_some()
    }

    fn caps_mut(&mut self) -> &mut Caps {
        &mut self.caps
    }
}

impl Unregistered {
    /// A connection from `peer`, admitted under the caps on connections
    /// not logged in (`unauthenticated`).
    pub(crate) fn new(
        routes: Arc<Routes>,
        peer: SocketAddr,
        unauthenticated: mimid_agent_store::credentials::limits::Unauthenticated,
    ) -> Self {
        let lobby = Arc::clone(routes.lobby());
        Self {
            routes,
            lobby,
            user: None,
            peer,
            out: Vec::new(),
            caps: Caps::default(),
            cap_negotiating: false,
            pass: None,
            tailnet: None,
            sasl: crate::sasl::Sasl::Idle,
            sasl_login: None,
            sasl_failures: false,
            login_name: None,
            unauthenticated: Some(unauthenticated),
            client_nick: None,
            got_user: false,
            closing: false,
            seen_first_line: false,
            counts: BTreeMap::new(),
            registration: None,
        }
    }

    /// The lobby: what registration needs, and no store of any user's.
    pub(crate) fn lobby(&self) -> &Lobby {
        &self.lobby
    }

    /// The routes, for a login to pick its user.
    pub(crate) fn routes(&self) -> &Routes {
        &self.routes
    }

    /// The user a login bound the connection to, if one has.
    pub(crate) fn user(&self) -> Option<&Arc<Shared>> {
        self.user.as_ref()
    }

    /// Handles one line's octets: a first line that looks like HTTP
    /// closes the connection; otherwise as a registered connection's
    /// ([`crate::conn::checked_line`]).
    pub(crate) async fn on_line(&mut self, bytes: &[u8]) {
        if !self.seen_first_line {
            self.seen_first_line = true;
            if crate::conn::looks_like_http(bytes) {
                self.closing = true;
                return;
            }
        }
        let Some((line, len)) = crate::conn::checked_line(self, bytes) else {
            return;
        };
        tracing::trace!(command = %line.verb(), "IRC command");
        self.count(&line.verb(), len as u64);
        self.unregistered(&line).await;
    }

    /// Counts one parsed command for `STATS m`: on the user's `Shared`
    /// once a login bound the connection, else kept until one does, for
    /// at most [`MAX_UNREGISTERED_VERBS`] verbs.
    fn count(&mut self, verb: &str, bytes: u64) {
        if let Some(user) = &self.user {
            user.count_command(verb, bytes);
            return;
        }
        if self.counts.len() >= MAX_UNREGISTERED_VERBS && !self.counts.contains_key(verb) {
            return;
        }
        let entry = self.counts.entry(verb.to_owned()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(bytes);
    }

    /// A line before registration: only CAP, AUTHENTICATE, PASS, NICK,
    /// USER, PING, PONG and QUIT are read; anything else is 451.
    /// The verb alone, for the reason [`Session::command`] gives: this arm
    /// is where `PASS` and the SASL exchange arrive, so a parameter
    /// recorded here would be a credential.
    #[tracing::instrument(
        level = "debug",
        name = "irc_unregistered",
        skip_all,
        fields(verb = %line.verb())
    )]
    pub(crate) async fn unregistered(&mut self, line: &Line) {
        match line.verb().as_str() {
            "CAP" => cap(self, line),
            "AUTHENTICATE" => self.authenticate(line.param(0)).await,
            "PASS" => match line.param(0) {
                Some(pass) => {
                    self.login_name = mimid_agent_store::credentials::login_name(pass.as_bytes())
                        .map(str::to_owned);
                    // The nick is the username, checked when registration
                    // ends (`try_register`), since it may come after.
                    let login = self
                        .lobby
                        .credentials
                        .check_plain(pass.as_bytes(), None)
                        .await
                        .filter(|login| self.routes.route(login).is_some());
                    self.pass = Some(login);
                }
                None => self.numeric("461", &["PASS", "Not enough parameters"]),
            },
            "NICK" => match line.param(0).filter(|n| !n.is_empty()) {
                Some(nick) => self.client_nick = Some(nick.to_owned()),
                None => self.numeric("431", &["No nickname given"]),
            },
            "USER" => {
                if line.params.len() < 4 {
                    self.numeric("461", &["USER", "Not enough parameters"]);
                } else {
                    self.got_user = true;
                }
            }
            "PING" => ping(self, line),
            "PONG" => {}
            "QUIT" => self.close("Quit"),
            _ => self.numeric("451", &["You have not registered"]),
        }
        if !self.closing {
            self.try_register().await;
        }
    }

    /// Logs a login with `login` by `mechanism` once it is attached to
    /// its user (§7.2: INFO from the network; on loopback INFO for the
    /// credential's first login this run and DEBUG after,
    /// [`Authenticator::first_use`]), records its use, and frees the
    /// connection's place under the caps.
    ///
    /// [`Authenticator::first_use`]: mimid_agent_store::api::Authenticator::first_use
    pub(crate) fn log_login(&mut self, login: &Login, mechanism: &str) {
        let first = self.lobby.credentials.first_use(login.id);
        if self.peer.ip().is_loopback() && !first {
            tracing::debug!(peer = %self.peer, mechanism, credential = %login.name, "IRC login");
        } else {
            tracing::info!(
                name: "agent_login",
                front_end = "irc",
                peer = %self.peer,
                mechanism,
                credential = %login.name,
                "IRC login"
            );
        }
        self.lobby
            .credentials
            .note_used(login.id, &format!("irc {}", self.peer));
    }

    /// Counts a failed login and waits the limiter's delay before the
    /// answer (§7.1); logs it (§7.2).
    pub(crate) async fn login_failed(&mut self, mechanism: &str, reason: &str) {
        let failure = self
            .lobby
            .credentials
            .limiter()
            .failed(self.peer.ip(), self.login_name.as_deref());
        if failure.slowing_starts {
            tracing::warn!(
                name: "agent_login_slowed",
                front_end = "irc",
                peer = %self.peer,
                "failed logins from this source are now answered slowly"
            );
        }
        if failure.first {
            tracing::info!(
                name: "agent_login_failed",
                front_end = "irc",
                peer = %self.peer,
                mechanism,
                reason,
                "IRC login failed"
            );
        } else {
            tracing::debug!(peer = %self.peer, mechanism, reason, "IRC login failed");
        }
        if !failure.delay.is_zero() {
            tokio::time::sleep(failure.delay).await;
        }
        // Outside the agent's process with the agent down, no credential
        // could be checked: the refusal that follows is not a verdict on
        // the one sent, and the user is told so (decision
        // mimid-1wgh.301). It still counts above: an absent agent opens
        // no way past the slowdown.
        if self.lobby.agent_is_down() {
            self.server_notice(&format!(
                "mimid: your credential could not be checked: {}",
                mimid_agent_store::api::AGENT_DOWN
            ));
        }
    }

    /// Ends registration if it can: NICK and USER came, CAP is not being
    /// negotiated and no SASL exchange is under way. The login is SASL's
    /// if it succeeded; else, unless a SASL exchange failed, the PASS's
    /// (§4.1: SASL decides). Without one: 464, or `FAIL * ACCOUNT_REQUIRED`
    /// to a client that turned `sasl` on and sent no credential at all;
    /// then `ERROR` and close.
    /// No fields: what this decides is whether a credential checked
    /// out, and the outcome is already an event of its own
    /// ([`Unregistered::log_login`], [`Unregistered::login_failed`]).
    #[tracing::instrument(level = "debug", name = "irc_register", skip_all)]
    async fn try_register(&mut self) {
        if self.registration.is_some()
            || self.client_nick.is_none()
            || !self.got_user
            || self.cap_negotiating
            || !matches!(self.sasl, crate::sasl::Sasl::Idle)
        {
            return;
        }
        // SASL's login was logged when it succeeded (`sasl_succeeded`);
        // PASS's is logged below, once attached.
        let (login, by_pass) = match (
            self.sasl_login.clone(),
            self.sasl_failures,
            self.pass.clone(),
        ) {
            (Some(login), _, _) => (Some(login), false),
            // docs/design/multi-user-agent.md §4: the nick that comes
            // with PASS is a username, and with an app password must be
            // its user's name. The agent token names no user.
            (None, false, Some(Some(login)))
                if self.routes.route(&login).is_some_and(|user| {
                    login.is_operator()
                        || self
                            .client_nick
                            .as_deref()
                            .is_some_and(|nick| user.nick_is_user(nick))
                }) =>
            {
                (Some(login), true)
            }
            _ => (None, false),
        };
        let Some(login) = login else {
            // docs/design/frontend-auth.md §4.6: a matched tailnet node
            // registers with no credential, and any credential it did
            // send is not held against it (the user may have left an old
            // password in the client). The node, not a credential, is
            // what authorized it, so the connection closes when the node
            // stops matching rather than when a credential is revoked.
            // It names no user, so it is taken only while this front
            // end serves one (docs/design/multi-user-agent.md §5).
            if let Some(matched) = self.tailnet.clone()
                && self.attach_only()
            {
                self.lobby.credentials.limiter().succeeded(self.peer.ip());
                tracing::info!(
                    name: "agent_login",
                    front_end = "irc",
                    peer = %self.peer,
                    mechanism = "tailnet",
                    node = %matched.node,
                    matched = %matched.matched,
                    "IRC login by tailnet identity"
                );
                self.registered(None, true);
                return;
            }
            let nothing = self.pass.is_none() && !self.sasl_failures;
            if self.pass.is_some() && !self.sasl_failures {
                self.login_failed("PASS", "no-such-credential").await;
            }
            if nothing && self.caps.sasl {
                self.send_raw(
                    "FAIL * ACCOUNT_REQUIRED :An account is required to use this server\r\n",
                );
            } else {
                self.numeric("464", &["Password incorrect"]);
            }
            self.close("Bad password");
            return;
        };
        if !self.attach(&login) {
            // Checked when the login was taken; a user no longer served
            // since is refused as a wrong password is, and logged as a
            // failure: a PASS login is logged only past this point
            // (§7.2).
            let mechanism = if by_pass { "PASS" } else { "SASL" };
            self.login_failed(mechanism, "user-not-served").await;
            self.numeric("464", &["Password incorrect"]);
            self.close("Bad password");
            return;
        }
        if by_pass {
            self.lobby.credentials.limiter().succeeded(self.peer.ip());
            self.log_login(&login, "PASS");
        }
        self.registered(Some(login), false);
    }

    /// Ends registration as `login`, or by the tailnet node if
    /// `by_tailnet`, on the user [`Unregistered::attach`] bound: the
    /// connection takes a place under the user's connection cap, leaves
    /// the caps on connections not logged in, and the run loop begins its
    /// [`Session`].
    ///
    /// A user who has the most connections open at once
    /// ([`mimid_agent_store::connections::Connections::max`]) is
    /// refused here, after the login chose the user and before anything
    /// of theirs is shown: `ERROR :Closing Link: <ip> (Too many user
    /// connections (<max>))`, then the connection closes (bead
    /// mimid-vc8m.10). No numeric: none in RFC 2812 or Modern means a
    /// per-account connection limit (464 would have the client ask for
    /// another password, 465 says banned), and the line is the one
    /// charybdis, ratbox and hybrid send for theirs.
    fn registered(&mut self, login: Option<Login>, by_tailnet: bool) {
        let Some(shared) = self.user.clone() else {
            return;
        };
        let place = match shared.admit_connection() {
            Ok(place) => place,
            Err(crate::conn::NotAdmitted::CapReached(max)) => {
                self.close(&format!("Too many user connections ({max})"));
                return;
            }
            Err(crate::conn::NotAdmitted::Stopped) => {
                self.close("the operator stopped this user");
                return;
            }
        };
        self.unauthenticated = None;
        self.registration = Some(Registration {
            shared,
            login,
            by_tailnet,
            tailnet: self.tailnet.clone(),
            caps: self.caps,
            client_nick: self.client_nick.clone(),
            place,
        });
    }

    /// Binds the connection to `login`'s user for its life: from now on
    /// it is served by that user's store ([`crate::lobby::Routes::route`];
    /// docs/design/multi-user-agent.md §5). False if this front end does
    /// not serve that user.
    pub(crate) fn attach(&mut self, login: &Login) -> bool {
        let user = self.routes.route(login);
        self.bind(user)
    }

    /// Binds the connection to the one user this front end serves, for a
    /// matched tailnet node, which names none; false when there is no
    /// match or it serves several.
    pub(crate) fn attach_only(&mut self) -> bool {
        let user = self
            .tailnet
            .as_ref()
            .and_then(|matched| self.routes.only(matched));
        self.bind(user)
    }

    /// Binds the connection to `user`, and adds what was counted before
    /// to that user's `STATS m`.
    fn bind(&mut self, user: Option<Arc<Shared>>) -> bool {
        let Some(user) = user else {
            return false;
        };
        for (verb, (count, bytes)) in std::mem::take(&mut self.counts) {
            user.add_command_counts(&verb, count, bytes);
        }
        self.user = Some(user);
        true
    }
}

/// What `CAP` needs of a connection beyond its [`Wire`], before
/// registration and after.
pub(crate) trait Negotiate: Wire {
    /// `CAP LS` or `CAP REQ` arrived: registration waits for `CAP END`
    /// (nothing once registered).
    fn begin_negotiating(&mut self);
    /// `CAP END` arrived.
    fn end_negotiating(&mut self);
    /// Whether Web Push is on, so `soju.im/webpush` is offered.
    fn web_push(&self) -> bool;
    /// Whether the peer is a matched tailnet node, which is not offered
    /// `soju.im/account-required`.
    fn tailnet_matched(&self) -> bool;
    /// The capabilities, to turn on and off.
    fn caps_mut(&mut self) -> &mut Caps;
}

impl Negotiate for Session {
    fn begin_negotiating(&mut self) {}

    fn end_negotiating(&mut self) {}

    fn web_push(&self) -> bool {
        self.shared.web_push().is_some()
    }

    fn tailnet_matched(&self) -> bool {
        self.tailnet.is_some()
    }

    fn caps_mut(&mut self) -> &mut Caps {
        &mut self.caps
    }
}

/// `PING <token>`: `:server PONG server :token` (docs/irc-lessons.md
/// "Keepalive").
pub(crate) fn ping(conn: &mut impl Wire, line: &Line) {
    match line.param(0) {
        Some(token) => {
            // The token as trailing, which irssi matches.
            let server = conn.server();
            let wire = format!(":{server} PONG {server} :{}\r\n", one_line(token));
            conn.send_raw(&wire);
        }
        None => conn.numeric("409", &["No origin specified"]),
    }
}

/// `CAP`, before or after registration.
pub(crate) fn cap(conn: &mut impl Negotiate, line: &Line) {
    let sub = line.param(0).unwrap_or_default().to_ascii_uppercase();
    let target = conn.target();
    let server = conn.server().to_owned();
    match sub.as_str() {
        "LS" => {
            conn.begin_negotiating();
            let multiline = line
                .param(1)
                .and_then(|v| v.parse::<u32>().ok())
                .is_some_and(|v| v >= 302);
            // CAP 302 shows values (IRCv3 Capability Negotiation).
            let push = conn.web_push();
            // docs/design/frontend-auth.md §4.6: a matched tailnet
            // node needs no credential, so `account-required` is not
            // offered to it; Goguma then labels its password field
            // "Password (optional)" instead of demanding one.
            let account_required = !conn.tailnet_matched();
            let caps: Vec<String> = CAPS
                .iter()
                .filter(|c| push || **c != "soju.im/webpush")
                .filter(|c| account_required || **c != "soju.im/account-required")
                .map(|c| match *c {
                    "sasl" if multiline => format!("sasl={}", crate::sasl::MECHANISMS),
                    // `max-keys=0` says what SET's refusal says, so
                    // a client need not offer to set one; this
                    // server names no `before-connect`, so a client
                    // waits until it has registered.
                    "draft/metadata-2" if multiline => format!(
                        "draft/metadata-2=max-subs={},max-keys=0",
                        crate::command::MAX_METADATA_SUBS
                    ),
                    _ => (*c).to_owned(),
                })
                .collect();
            let overhead = format!(":{server} CAP {target} LS * :\r\n").len();
            for (more, list) in cap_ls_lines(&caps, overhead, multiline) {
                let mut params = vec![target.clone(), "LS".to_owned()];
                if more {
                    params.push("*".to_owned());
                }
                params.push(list);
                send_trailing(conn, &server, "CAP", params);
            }
        }
        "LIST" => {
            let mut on = Vec::new();
            for (cap, enabled) in [
                ("account-tag", conn.caps().account_tag),
                ("batch", conn.caps().batch),
                ("draft/chathistory", conn.caps().chathistory),
                ("draft/event-playback", conn.caps().event_playback),
                ("draft/message-redaction", conn.caps().message_redaction),
                ("draft/metadata-2", conn.caps().metadata),
                ("draft/read-marker", conn.caps().read_marker),
                ("soju.im/webpush", conn.caps().webpush),
                ("echo-message", conn.caps().echo_message),
                ("extended-join", conn.caps().extended_join),
                ("message-tags", conn.caps().message_tags),
                ("multi-prefix", conn.caps().multi_prefix),
                ("sasl", conn.caps().sasl),
                ("server-time", conn.caps().server_time),
                ("standard-replies", conn.caps().standard_replies),
                ("userhost-in-names", conn.caps().userhost_in_names),
            ] {
                if enabled {
                    on.push(cap);
                }
            }
            send_trailing(
                conn,
                &server,
                "CAP",
                vec![target, "LIST".into(), on.join(" ")],
            );
        }
        "REQ" => {
            conn.begin_negotiating();
            let asked = line.param(1).unwrap_or_default().to_owned();
            let mut caps = *conn.caps();
            let mut known = true;
            for item in asked.split(' ').filter(|i| !i.is_empty()) {
                let (on, name) = match item.strip_prefix('-') {
                    Some(name) => (false, name),
                    None => (true, item),
                };
                match name {
                    "echo-message" => caps.echo_message = on,
                    "batch" => caps.batch = on,
                    "draft/chathistory" => caps.chathistory = on,
                    "draft/event-playback" => caps.event_playback = on,
                    "draft/message-redaction" => caps.message_redaction = on,
                    // ircv3-metadata.md "Relation with other
                    // specifications": `batch` MUST be negotiated to
                    // use this, and the order "MUST NOT be enforced",
                    // so a request that omits `batch` is answered
                    // here and the batches go unsent.
                    "draft/metadata-2" => caps.metadata = on,
                    // One prefix is all a member has (`@`), so every
                    // NAMES and WHO already lists them all.
                    "multi-prefix" => caps.multi_prefix = on,
                    "draft/read-marker" => caps.read_marker = on,
                    "soju.im/webpush" if conn.web_push() => {
                        caps.webpush = on;
                    }
                    "sasl" => caps.sasl = on,
                    "soju.im/account-required" => {}
                    "message-tags" => caps.message_tags = on,
                    "server-time" => caps.server_time = on,
                    // The `account` tag goes to this client whether
                    // or not it also asked for message-tags
                    // ([`crate::conn::Caps::takes_tag`]).
                    "account-tag" => caps.account_tag = on,
                    "extended-join" => caps.extended_join = on,
                    "standard-replies" => caps.standard_replies = on,
                    // ircv3-userhost-in-names.md: 353 carries each
                    // member's full mask (bead mimid-1wgh.140.12).
                    "userhost-in-names" => caps.userhost_in_names = on,
                    _ => known = false,
                }
            }
            // As a whole: all or nothing (docs/irc-lessons.md "CAP").
            let answer = if known {
                *conn.caps_mut() = caps;
                "ACK"
            } else {
                "NAK"
            };
            send_trailing(conn, &server, "CAP", vec![target, answer.into(), asked]);
        }
        "END" => conn.end_negotiating(),
        _ => {
            let sub = line.param(0).unwrap_or_default().to_owned();
            conn.numeric("410", &[&sub, "Invalid CAP command"]);
        }
    }
}

/// Queues `params` from `source`, the last always as trailing (CAP
/// lists may be one word or none).
fn send_trailing(conn: &mut impl Wire, source: &str, command: &str, params: Vec<String>) {
    let mut wire = format!(":{source} {command}");
    let last = params.len().saturating_sub(1);
    for (i, param) in params.iter().enumerate() {
        wire.push(' ');
        if i == last {
            wire.push(':');
        }
        wire.push_str(param);
    }
    wire.push_str("\r\n");
    conn.send_raw(&wire);
}

impl Session {
    /// The `RPL_ISUPPORT` replies: at the end of registration, and
    /// again for every `VERSION`, which Modern says a server SHOULD
    /// answer with one 351 and one or more of these (bead
    /// mimid-1wgh.140.7). One function so the two cannot drift.
    pub(crate) fn send_isupport(&mut self) {
        let server = self.shared.server.clone();
        let mut tokens = isupport();
        // §4.6: the ISUPPORT token says the same as the capability, so
        // it goes too for a matched tailnet node.
        if self.tailnet.is_some() {
            tokens.retain(|token| token != "draft/ACCOUNTREQUIRED");
        }
        // soju.im/webpush: the VAPID public key, which never changes.
        if let Some(push) = self.shared.web_push() {
            tokens.push(format!("VAPID={}", push.vapid_public));
        }
        let overhead = format!(
            ":{server} 005 {} :are supported by this server\r\n",
            self.target()
        )
        .len();
        for group in pack_words(&tokens, MAX_LINE - overhead) {
            let mut params: Vec<&str> = group.split(' ').collect();
            params.push("are supported by this server");
            self.numeric("005", &params);
        }
    }

    /// 001 to 005, 900, 422, then the rooms and the invites, then the
    /// system Chat's notices this login has not been shown. `asked` is
    /// the nick the client asked for, which is changed to the user's.
    pub(crate) fn burst(&mut self, asked: Option<String>) {
        let me = self.shared.names().own().clone();
        self.me = Some(me.clone());
        self.connected_at = crate::render::now_ms();
        // docs/design/frontend-auth.md §4.6: the connection joins the
        // registry now that it is registered, and leaves it when the
        // guard drops with the session.
        self.registered = Some(self.shared.register(crate::conn::SessionInfo {
            peer: self.peer,
            node: self.tailnet.as_ref().map(|matched| matched.node.clone()),
            by_tailnet: self.by_tailnet,
            credential: self.login.as_ref().map(|login| login.name.clone()),
            since_ms: self.connected_at,
        }));
        let server = self.shared.server.clone();
        self.numeric(
            "001",
            &[&format!("Welcome to the mimid IRC Network {}", me.mask())],
        );
        if let Some(asked) = asked
            && asked != me.nick
        {
            let mut out = Out::new(
                &format!("{asked}!{}@{}", me.user, me.host),
                "NICK",
                vec![me.nick.clone()],
            );
            // The user's own command, so it carries the user's
            // `account` (`crate::render::account_tag`).
            out.tags
                .extend(crate::render::account_tag(&me, self.caps.account_tag));
            self.send(&out);
        }
        self.numeric(
            "002",
            &[&format!("Your host is {server}, running version {VERSION}")],
        );
        let created = self.shared.created.clone();
        self.numeric("003", &[&format!("This server was created {created}")]);
        self.numeric(
            "004",
            &[&server, VERSION, "i", CHANNEL_MODES, PARAMETER_MODES],
        );
        self.send_isupport();
        self.numeric(
            "900",
            &[
                &me.mask(),
                &me.nick,
                &format!("You are now logged in as {}", me.uri),
            ],
        );
        // ircv3-metadata.md "Notifications": a client that negotiated
        // the capability while registering is owed its own metadata
        // before the end of the MOTD, as an empty batch when it has
        // none.
        if self.caps.metadata {
            self.metadata_burst();
        }
        self.numeric("422", &["MOTD File is missing"]);
        let store = std::sync::Arc::clone(&self.shared.store);
        self.feed = Some(store.subscribe());
        self.mark = store.last_seq();
        self.show_all();
        // What the system Chat holds that this login has not been shown
        // (crate::system; decision mimid-1wgh.217).
        self.replay_system_notices();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Oracles: the capability name each of
    /// ~/PROJECT/IETF/specs/ircv3-*.md gives at "capability negotiation
    /// time", written out by hand; docs/irc-lessons.md "CAP", that a
    /// capability advertised and not honoured is worse than one absent.
    ///
    /// The list is the whole offer, in the order a reviewer lines it up
    /// against those files, and the names that must stay out of it are
    /// named here too (bead mimid-1wgh.140.6): re-offering one takes
    /// changing this test, which takes an argument.
    #[test]
    fn the_cap_list_holds_only_what_is_wired_up() {
        assert_eq!(
            CAPS,
            [
                "account-tag",
                "batch",
                "draft/chathistory",
                "draft/event-playback",
                "draft/message-redaction",
                "draft/metadata-2",
                "draft/read-marker",
                "echo-message",
                "extended-join",
                "message-tags",
                "multi-prefix",
                "sasl",
                "server-time",
                "soju.im/account-required",
                "soju.im/webpush",
                "standard-replies",
                "userhost-in-names",
            ]
        );
        let mut sorted = CAPS;
        sorted.sort_unstable();
        assert_eq!(CAPS, sorted);
        for out in [
            // No away state exists to propagate: AWAY answers 305 and
            // 306 and stores nothing, and WHO's flags are always `H`.
            "away-notify",
            // A nick's account is its user URI and is never moved to
            // another person, so ACCOUNT can never be sent.
            "account-notify",
            // A third party's invite is invisible: a member added by
            // someone else is indistinguishable from one who joined.
            "invite-notify",
            // The user and host are the URI's local part and domain;
            // neither changes.
            "chghost",
            // The answers a label would ride on come back from the
            // change feed, not from the dispatch of the command
            // (docs/irc-lessons.md "labeled-response").
            "labeled-response",
            // An ISUPPORT token, not a capability
            // (ircv3-utf8-only.md); `isupport` sends it.
            "utf8only",
            // Both would promise a command this front end refuses.
            "setname",
            "extended-monitor",
        ] {
            assert!(!CAPS.contains(&out), "{out}");
        }
    }

    /// Oracle: ~/PROJECT/IETF/specs/ircv3-message-tags.md,
    /// "Capabilities": `account-tag`, `server-time` and `batch`
    /// "implicitly depend on the tag format", and a client negotiating
    /// one "MUST support the full tag format"; the same section says an
    /// implementation "SHOULD NOT assume support for all tags when an
    /// individual tag capability is negotiated".
    ///
    /// HexChat negotiates `account-tag` and `server-time` and not
    /// `message-tags` (docs/design/client-survey.md §2), so a gate on
    /// `message-tags` alone would drop the tag of a capability that
    /// client asked for.
    #[test]
    fn a_tag_capability_carries_its_own_tag_without_message_tags() {
        let caps = crate::conn::Caps {
            account_tag: true,
            server_time: true,
            ..crate::conn::Caps::default()
        };
        assert!(caps.takes_tag("account"));
        assert!(caps.takes_tag("time"));
        assert!(!caps.takes_tag("batch"));
        assert!(!caps.takes_tag("msgid"));
        assert!(!caps.takes_tag("+draft/reply"));
        let tags = crate::conn::Caps {
            message_tags: true,
            ..crate::conn::Caps::default()
        };
        for key in ["account", "time", "batch", "msgid", "+draft/reply"] {
            assert!(tags.takes_tag(key), "{key}");
        }
        let none = crate::conn::Caps::default();
        for key in ["account", "time", "batch", "msgid"] {
            assert!(!none.takes_tag(key), "{key}");
        }
    }

    /// Oracle: IRCv3 Capability Negotiation, "CAP LS": with 302, every
    /// line but the last carries `*`; without it, one line.
    #[test]
    fn a_long_cap_list_is_split_over_continuation_lines() {
        let caps: Vec<String> = (0..60).map(|i| format!("vendor.example/cap-{i}")).collect();
        let overhead = ":s.x CAP * LS * :\r\n".len();
        let lines = cap_ls_lines(&caps, overhead, true);
        assert!(lines.len() > 1);
        for (i, (more, list)) in lines.iter().enumerate() {
            assert_eq!(*more, i + 1 < lines.len());
            assert!(overhead + list.len() <= MAX_LINE, "{list}");
        }
        let joined: Vec<String> = lines
            .iter()
            .flat_map(|(_, l)| l.split(' ').map(str::to_owned))
            .collect();
        assert_eq!(joined, caps);
        assert_eq!(cap_ls_lines(&caps, overhead, false).len(), 1);
        assert_eq!(cap_ls_lines(&[], overhead, true), [(false, String::new())]);
    }

    /// Oracle: docs/irc-lessons.md "NICK and the burst": at least
    /// CASEMAPPING, CHANTYPES, PREFIX, CHANMODES (list modes as type A),
    /// NICKLEN, CHANNELLEN and TARGMAX, LINELEN and UTF8ONLY as enforced;
    /// 004 agrees with CHANMODES and PREFIX.
    #[test]
    fn isupport_has_the_tokens_the_lessons_ask_for() {
        let tokens = isupport();
        for prefix in [
            "CASEMAPPING=ascii",
            "CHANTYPES=",
            "PREFIX=(o)@",
            "CHANMODES=b,,,inst",
            "NICKLEN=30",
            "CHANNELLEN=64",
            "TARGMAX=",
            "LINELEN=512",
            "UTF8ONLY",
        ] {
            assert!(tokens.iter().any(|t| t.starts_with(prefix)), "{prefix}");
        }
        let mut from_005: Vec<char> = "binst".chars().chain("o".chars()).collect();
        from_005.sort_unstable();
        let mut from_004: Vec<char> = CHANNEL_MODES.chars().collect();
        from_004.sort_unstable();
        assert_eq!(from_004, from_005);
        assert!(tokens.contains(&"draft/ACCOUNTREQUIRED".to_owned()));
        // How the IRCv3 Monitor spec says support is announced
        // (ircv3-monitor.md:60-65), with the bound as its parameter,
        // and `MONITOR:` in TARGMAX because the command takes a list
        // (Modern §"TARGMAX Parameter"). No NAMELEN, which belongs to
        // the `setname` capability mimid does not advertise.
        assert!(
            tokens.contains(&format!("MONITOR={MAX_MONITOR}")),
            "{tokens:?}"
        );
        assert!(
            tokens
                .iter()
                .any(|t| t.starts_with("TARGMAX=") && t.contains(",MONITOR:")),
            "{tokens:?}"
        );
        assert!(
            !tokens.iter().any(|t| t.starts_with("NAMELEN")),
            "{tokens:?}"
        );
        // Neither capability may be offered (ircv3-setname.md:28-30).
        for absent in ["setname", "extended-monitor"] {
            assert!(!CAPS.contains(&absent), "{absent}");
        }
    }
}
