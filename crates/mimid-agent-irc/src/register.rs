//! Registration: `CAP`, `PASS`, `NICK`, `USER`, and the burst
//! (docs/irc-lessons.md "Registration"; docs/design/agent-frontends.md §4
//! "Commands in v1").
//!
//! - Nothing is sent before the client's first line.
//! - `CAP LS [302]` lists [`CAPS`], less `soju.im/webpush` while push is
//!   off; a `CAP REQ` is acknowledged or refused as a whole; `CAP LS` or
//!   `CAP REQ` before registration holds it until `CAP END`. The CAP
//!   target is `*` until registered, then the nick.
//! - NICK is taken only where [`is_nick`] accepts it; an invalid one is
//!   answered with 432 and ignored, so a later valid NICK still registers
//!   (bead mimid-1wgh.140.11). Registration ends once NICK and USER came
//!   and CAP is not being negotiated. A successful SASL login decides,
//!   and a failed SASL exchange is not answered by trying PASS. Without
//!   either outcome, the last PASS must be a credential the nick may use
//!   -- the agent token while the agent has one user, or an app password
//!   whose user's name the nick is -- or the client gets 464 (or
//!   `FAIL * ACCOUNT_REQUIRED` if it turned `sasl` on and sent no
//!   credential at all) and `ERROR`, and the connection closes. PASS is
//!   not checked when it arrives: its parameter is kept, the last one is
//!   checked once at the end of registration, and a client that leaves
//!   before then has a wrong PASS counted, slowed and logged at close
//!   (bead mimid-hehk.162).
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
use crate::names::{CHANNELLEN, NICKLEN, is_nick};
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
    /// The credential.
    pub(crate) login: Option<Login>,
    /// The capabilities turned on.
    pub(crate) caps: Caps,
    /// The nick the client asked for, which the burst changes to the
    /// user's.
    pub(crate) client_nick: Option<String>,
    /// Its place under the user's connection cap (bead mimid-vc8m.10).
    pub(crate) place: Option<mimid_agent_store::connections::ConnectionGuard>,
    /// How the client reached the listener, carried from the accept
    /// site (bead mimid-hehk.211.1).
    pub(crate) transport: &'static str,
}

/// The last `PASS` before registration ends (bead mimid-hehk.162): its
/// parameter, kept only so it can be checked once, and the user name it
/// carries, under which a failure is counted. The parameter is a
/// credential: no `Debug`, and never logged.
struct Pass {
    /// Taken by the one check; `None` once it has been made, so PASS
    /// lines pipelined before registration ends cost one derivation,
    /// not one each.
    parameter: Option<String>,
    /// The user the parameter named
    /// ([`mimid_agent_store::credentials::login_name`]), kept apart from
    /// [`Unregistered::login_name`], which a later SASL attempt sets for
    /// its own failures.
    name: Option<String>,
    /// What the one check found: `None` until it is made, and for a
    /// wrong credential.
    login: Option<Login>,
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
    /// How the client reached this listener: `"tls"` or `"tcp"`. The
    /// accept site is the only place that knows, so it is carried from
    /// there rather than guessed here (bead mimid-hehk.211.1).
    transport: &'static str,
    /// What is to be written after this turn.
    out: Vec<u8>,
    caps: Caps,
    /// The client is past `CAP LS` or `CAP REQ` and has not sent `CAP
    /// END`.
    cap_negotiating: bool,
    /// The last PASS, checked once ([`Unregistered::check_pass`]), with the
    /// name a failure of it is counted under (bead mimid-hehk.162).
    pass: Option<Pass>,
    /// Whether a failed PASS has been counted, so `try_register` and the
    /// close path count it once.
    pass_failure_accounted: bool,
    /// Where an AUTHENTICATE exchange stands.
    pub(crate) sasl: crate::sasl::Sasl,
    /// What SASL logged in as, before registration ends.
    pub(crate) sasl_login: Option<Login>,
    /// Whether a SASL exchange failed: then PASS is not looked at.
    pub(crate) sasl_failures: bool,
    /// The user the last SASL attempt named (PLAIN's authcid, SCRAM's
    /// username), with the last PASS's name as the fallback before one,
    /// for the limiter's count of a SASL failure
    /// (docs/design/multi-user-agent.md §4). A PASS failure is counted
    /// under [`Pass::name`] instead, so a later SCRAM username cannot
    /// take it over. Never logged.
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
        transport: &'static str,
        unauthenticated: mimid_agent_store::credentials::limits::Unauthenticated,
    ) -> Self {
        let lobby = Arc::clone(routes.lobby());
        Self {
            routes,
            lobby,
            user: None,
            peer,
            transport,
            out: Vec::new(),
            caps: Caps::default(),
            cap_negotiating: false,
            pass: None,
            pass_failure_accounted: false,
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
                    // Kept, not checked: the check is one derivation, and
                    // a client may pipeline many PASS lines. The last one
                    // is checked once in `try_register`, or at close if
                    // registration never ends (bead mimid-hehk.162).
                    let name = mimid_agent_store::credentials::login_name(pass.as_bytes())
                        .map(str::to_owned);
                    // The nick is the username, checked when registration
                    // ends (`try_register`), since it may come after.
                    // `login_name` stays the SASL failure name as before,
                    // with this as its fallback; a PASS failure is counted
                    // under `name`, which a later SCRAM username cannot
                    // overwrite.
                    self.login_name = name.clone();
                    self.pass = Some(Pass {
                        parameter: Some(pass.to_owned()),
                        name,
                        login: None,
                    });
                    self.pass_failure_accounted = false;
                }
                None => self.numeric("461", &["PASS", "Not enough parameters"]),
            },
            "NICK" => match line.param(0).filter(|n| !n.is_empty()) {
                // The burst writes the asked nick as the source of the
                // NICK line that changes it to the user's, raw: the
                // source is every octet of it, and `Out::to_wire` cannot
                // clean a token. Only a nick this module could have
                // minted may be kept (bead mimid-1wgh.140.11). An
                // invalid one is ignored, leaving a previous valid one
                // and registration usable.
                Some(nick) if is_nick(nick) => self.client_nick = Some(nick.to_owned()),
                Some(nick) => {
                    self.numeric("432", &[crate::line::echoed(nick), "Erroneous nickname"])
                }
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
            tracing::debug!(
                front_end = "irc",
                transport = self.transport,
                remote = %self.peer,
                mechanism,
                credential = %login.name,
                "IRC login"
            );
        } else {
            tracing::info!(
                name: "agent_login",
                front_end = "irc",
                transport = self.transport,
                remote = %self.peer,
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
    /// answer (§7.1); logs it (§7.2). The name is the one the SASL
    /// attempt carried.
    pub(crate) async fn login_failed(&mut self, mechanism: &str, reason: &str) {
        let name = self.login_name.clone();
        self.login_failed_named(mechanism, reason, name.as_deref())
            .await;
    }

    /// [`Unregistered::login_failed`] under `name`, for a PASS failure:
    /// the name its PASS carried, not a later SASL attempt's
    /// (bead mimid-hehk.162).
    async fn login_failed_named(&mut self, mechanism: &str, reason: &str, name: Option<&str>) {
        // While the agent cannot be reached no credential check can be
        // made, so a failure that would otherwise be read as a verdict
        // on the credential is the agent's absence instead (decision
        // mimid-1wgh.301). It still counts below, exactly as before.
        let reason =
            if self.lobby.agent_is_down() && matches!(reason, "no-such-credential" | "bad-proof") {
                "agent-unreachable"
            } else {
                reason
            };
        let failure = self
            .lobby
            .credentials
            .limiter()
            .failed(self.peer.ip(), name);
        if failure.slowing_starts {
            tracing::warn!(
                name: "agent_login_slowed",
                front_end = "irc",
                transport = self.transport,
                remote = %self.peer,
                failures = failure.failures,
                "failed logins from this source are now answered slowly"
            );
        }
        if failure.first {
            tracing::info!(
                name: "agent_login_failed",
                front_end = "irc",
                transport = self.transport,
                remote = %self.peer,
                mechanism,
                reason,
                "IRC login failed"
            );
        } else {
            tracing::debug!(
                front_end = "irc",
                transport = self.transport,
                remote = %self.peer,
                mechanism,
                reason,
                "IRC login failed"
            );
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

    /// Checks the last PASS once, if it has not been: the one PBKDF2
    /// derivation is made on the first call and its result kept. `None`
    /// for no PASS, or a wrong one.
    async fn check_pass(&mut self) -> Option<Login> {
        let presented = self.pass.as_mut().and_then(|pass| pass.parameter.take());
        if let Some(presented) = presented {
            let login = self
                .lobby
                .credentials
                .check_plain(presented.as_bytes(), None)
                .await
                .filter(|login| self.routes.route(login).is_some());
            if let Some(pass) = self.pass.as_mut() {
                pass.login = login;
            }
        }
        self.pass.as_ref().and_then(|pass| pass.login.clone())
    }

    /// Counts the last PASS's failure once, under the name that PASS
    /// carried (bead mimid-hehk.162).
    async fn pass_failed(&mut self, reason: &str) {
        if self.pass_failure_accounted {
            return;
        }
        self.pass_failure_accounted = true;
        let name = self.pass.as_ref().and_then(|pass| pass.name.clone());
        self.login_failed_named("PASS", reason, name.as_deref())
            .await;
    }

    /// Accounts for a PASS that never reached `try_register`, when the
    /// connection closes: a wrong one is counted, slowed and logged once,
    /// under the name the PASS carried (bead mimid-hehk.162). Nothing once
    /// registered, when SASL decided, when no PASS came, or when the
    /// failure was already counted.
    pub(crate) async fn finish(&mut self) {
        if self.registration.is_some()
            || self.pass_failure_accounted
            || self.sasl_login.is_some()
            || self.sasl_failures
            || self.pass.is_none()
        {
            return;
        }
        if self.check_pass().await.is_none() {
            self.pass_failed("no-such-credential").await;
        }
    }

    /// Takes the connection's place under the caps on connections not
    /// logged in, for the caller to hold until the transport is gone
    /// (bead mimid-hehk.134).
    pub(crate) fn take_unauthenticated(
        &mut self,
    ) -> Option<mimid_agent_store::credentials::limits::Unauthenticated> {
        self.unauthenticated.take()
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
        // PASS's is logged below, once attached. SASL decides, so PASS is
        // not even checked when a SASL outcome is in.
        let pass = if self.sasl_login.is_none() && !self.sasl_failures {
            self.check_pass().await
        } else {
            None
        };
        let (login, by_pass) = match (self.sasl_login.clone(), self.sasl_failures, pass) {
            (Some(login), _, _) => (Some(login), false),
            // docs/design/multi-user-agent.md §4: the nick that comes
            // with PASS is a username, and with an app password must be
            // its user's name. The agent token names no user.
            (None, false, Some(login))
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
            let nothing = self.pass.is_none() && !self.sasl_failures;
            if self.pass.is_some() && !self.sasl_failures {
                self.pass_failed("no-such-credential").await;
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
            if by_pass {
                self.pass_failed("user-not-served").await;
            } else {
                self.login_failed("SASL", "user-not-served").await;
            }
            self.numeric("464", &["Password incorrect"]);
            self.close("Bad password");
            return;
        }
        if by_pass {
            self.lobby.credentials.limiter().succeeded(self.peer.ip());
            self.log_login(&login, "PASS");
        }
        self.registered(Some(login));
    }

    /// Ends registration as `login` on the user [`Unregistered::attach`]
    /// bound: the connection takes a place under the user's connection
    /// cap, leaves the caps on connections not logged in, and the run
    /// loop begins its [`Session`].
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
    fn registered(&mut self, login: Option<Login>) {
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
            transport: self.transport,
            shared,
            login,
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
    /// The capabilities, to turn on and off.
    fn caps_mut(&mut self) -> &mut Caps;
}

impl Negotiate for Session {
    fn begin_negotiating(&mut self) {}

    fn end_negotiating(&mut self) {}

    fn web_push(&self) -> bool {
        self.shared.web_push().is_some()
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
            let caps: Vec<String> = CAPS
                .iter()
                .filter(|c| push || **c != "soju.im/webpush")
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
        // The connection joins the registry now that it is registered, and
        // leaves it when the guard drops with the session.
        self.registered = Some(self.shared.register(crate::conn::SessionInfo));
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mimid_agent_store::api::{ApiFuture, Authenticator, ScramExchange};
    use mimid_agent_store::credentials::limits::Limiter;
    use mimid_agent_store::credentials::scram::ScramError;
    use mimid_agent_store::credentials::{CredentialId, Login};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// An [`Authenticator`] that answers every plain check with "no such
    /// credential" and counts the calls, so a test can see how many
    /// PBKDF2 derivations a connection's PASS lines caused.
    struct FakeAuth {
        checks: AtomicUsize,
        presented: std::sync::Mutex<Vec<Vec<u8>>>,
        limiter: Arc<Limiter>,
    }

    impl FakeAuth {
        fn new() -> Self {
            Self {
                checks: AtomicUsize::new(0),
                presented: std::sync::Mutex::new(Vec::new()),
                limiter: Arc::new(Limiter::new()),
            }
        }

        fn checks(&self) -> usize {
            self.checks.load(Ordering::SeqCst)
        }

        fn presented(&self) -> Vec<Vec<u8>> {
            self.presented
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl Authenticator for FakeAuth {
        fn check_plain<'a>(
            &'a self,
            presented: &'a [u8],
            _username: Option<&'a [u8]>,
        ) -> ApiFuture<'a, Option<Login>> {
            self.checks.fetch_add(1, Ordering::SeqCst);
            self.presented
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(presented.to_vec());
            Box::pin(std::future::ready(None))
        }

        fn scram_start<'a>(
            &'a self,
            _client_first: &'a [u8],
        ) -> ApiFuture<'a, Result<ScramExchange, ScramError>> {
            Box::pin(std::future::ready(Ok(ScramExchange::new(
                "r=fake-nonce,s=AA==,i=4096".to_owned(),
                (),
            ))))
        }

        fn scram_finish<'a>(
            &'a self,
            _exchange: &'a ScramExchange,
            _client_final: &'a [u8],
        ) -> ApiFuture<'a, Result<(Login, String), ScramError>> {
            Box::pin(std::future::ready(Err(ScramError::Malformed)))
        }

        fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
            tokio::sync::watch::channel(0).1
        }

        fn is_active(&self, _id: CredentialId) -> bool {
            true
        }

        fn note_used(&self, _id: CredentialId, _by: &str) {}

        fn first_use(&self, _id: CredentialId) -> bool {
            true
        }

        fn limiter(&self) -> &Arc<Limiter> {
            &self.limiter
        }
    }

    /// Counts the `agent_login_failed` events a connection's failure
    /// logs, through the subscriber of the test's own thread.
    #[derive(Clone, Default)]
    struct FailedEvents(Arc<AtomicUsize>);

    impl tracing::Subscriber for FailedEvents {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if event.metadata().name() == "agent_login_failed" {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    fn options() -> crate::IrcOptions {
        let mut options = crate::IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
        options.ping_after = std::time::Duration::from_secs(3600);
        options.pong_within = std::time::Duration::from_secs(3600);
        options
    }

    fn peer() -> SocketAddr {
        "127.0.0.1:6667".parse().unwrap()
    }

    /// An unregistered connection with no user behind its routes, so
    /// every credential the fake is given is a wrong one.
    fn unregistered(auth: &Arc<FakeAuth>) -> Unregistered {
        let lobby = Arc::new(Lobby::new(&options(), Arc::clone(auth) as _, None));
        let routes = Arc::new(Routes::new(lobby, Vec::new()));
        let place = auth.limiter.admit(peer().ip()).unwrap();
        Unregistered::new(routes, peer(), "tcp", place)
    }

    /// A line to an unregistered connection, as `conn::run` hands it
    /// over (without CR-LF).
    async fn line(pre: &mut Unregistered, line: &str) {
        pre.on_line(line.as_bytes()).await;
    }

    /// The probe number at which `name` starts being slowed, with each
    /// probe from a source of its own, so the per-source count cannot
    /// hide the per-name one. A failure already counted under `name`
    /// makes it the tenth probe, none the eleventh.
    fn name_slowed_at(limiter: &Limiter, name: &str) -> Option<u32> {
        for i in 1..=12u32 {
            let ip = format!("127.0.0.{}", i + 1).parse().unwrap();
            if limiter.failed(ip, Some(name)).name_slowing_starts {
                return Some(i);
            }
        }
        None
    }

    /// Serves one connection over a pipe, handing it `input`, and waits
    /// for it to end.
    async fn served(auth: Arc<FakeAuth>, input: &[u8]) -> Arc<FakeAuth> {
        let lobby = Arc::new(Lobby::new(&options(), Arc::clone(&auth) as _, None));
        let routes = Arc::new(Routes::new(lobby, Vec::new()));
        let (client, server) = tokio::io::duplex(4096);
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(crate::conn::run(routes, server, peer(), "tcp", stopped));
        let mut client = client;
        client.write_all(input).await.unwrap();
        client.flush().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        task.await.unwrap();
        auth
    }

    /// Bead mimid-hehk.162: every PASS used to run `check_plain` at once,
    /// one PBKDF2 derivation each, although only the last result is kept.
    /// The last one is checked once, when registration ends.
    #[tokio::test(start_paused = true)]
    async fn many_pass_lines_cause_one_credential_check() {
        let auth = Arc::new(FakeAuth::new());
        let mut pre = unregistered(&auth);
        for i in 0..20 {
            line(&mut pre, &format!("PASS victim.guess{i}")).await;
        }
        line(&mut pre, "NICK visitor").await;
        line(&mut pre, "USER visitor 0 * :a visitor").await;
        assert_eq!(auth.checks(), 1, "one derivation, not one per PASS");
        assert_eq!(
            auth.presented(),
            [b"victim.guess19".to_vec()],
            "the last PASS is the one checked"
        );
        assert!(pre.closing, "a wrong credential is refused");
    }

    /// Bead mimid-hehk.162: a client that sends a wrong PASS and quits
    /// without ever reaching registration still has that one failed
    /// attempt counted, slowed and logged.
    #[tokio::test(start_paused = true)]
    async fn a_pass_that_never_reaches_registration_is_counted_at_close() {
        let events = FailedEvents::default();
        let _capture = tracing::subscriber::set_default(events.clone());
        let auth = Arc::new(FakeAuth::new());
        let limiter = Arc::clone(&auth.limiter);
        let auth = served(auth, b"PASS victim.guess\r\nQUIT\r\n").await;
        assert_eq!(auth.checks(), 1, "the one PASS is checked once");
        assert_eq!(
            name_slowed_at(&limiter, "victim"),
            Some(10),
            "the failed attempt is counted once, under the name PASS carried"
        );
        assert_eq!(events.0.load(Ordering::SeqCst), 1, "logged once");
    }

    /// Bead mimid-hehk.162: `AUTHENTICATE *` leaves no SASL failure, so
    /// the PASS failure is counted under the name the PASS carried, not
    /// the SCRAM username that came after it.
    #[tokio::test(start_paused = true)]
    async fn a_pass_failure_is_counted_under_the_name_pass_carries() {
        use base64::Engine;

        let auth = Arc::new(FakeAuth::new());
        let limiter = Arc::clone(&auth.limiter);
        let mut pre = unregistered(&auth);
        line(&mut pre, "PASS victim.guess").await;
        line(&mut pre, "AUTHENTICATE SCRAM-SHA-256").await;
        let first =
            base64::engine::general_purpose::STANDARD.encode(b"n,,n=other,r=clientnonce0123456789");
        line(&mut pre, &format!("AUTHENTICATE {first}")).await;
        line(&mut pre, "AUTHENTICATE *").await;
        line(&mut pre, "NICK visitor").await;
        line(&mut pre, "USER visitor 0 * :a visitor").await;
        assert!(pre.closing, "the wrong PASS is refused");
        assert_eq!(auth.checks(), 1, "one derivation for the PASS");
        assert_eq!(
            name_slowed_at(&limiter, "victim"),
            Some(10),
            "counted under the name PASS carried"
        );
        assert_eq!(
            name_slowed_at(&limiter, "other"),
            Some(11),
            "not under the later SCRAM username"
        );
    }

    /// Bead mimid-hehk.162: the failure a registration attempt counts is
    /// not counted again when the connection closes.
    #[tokio::test(start_paused = true)]
    async fn a_failed_registration_is_counted_once() {
        let events = FailedEvents::default();
        let _capture = tracing::subscriber::set_default(events.clone());
        let auth = Arc::new(FakeAuth::new());
        let limiter = Arc::clone(&auth.limiter);
        let auth = served(
            auth,
            b"PASS victim.guess\r\nNICK visitor\r\nUSER visitor 0 * :a visitor\r\n",
        )
        .await;
        assert_eq!(auth.checks(), 1, "the one PASS is checked once");
        assert_eq!(
            name_slowed_at(&limiter, "victim"),
            Some(10),
            "counted once, not once at registration and again at close"
        );
        assert_eq!(events.0.load(Ordering::SeqCst), 1, "logged once");
    }

    /// A login the agent could not check is not a wrong credential (bead
    /// mimid-hehk.193): its event says `agent-unreachable`, and the
    /// failure still counts against the source and name exactly as
    /// before (decision mimid-1wgh.301). A wrong credential, with the
    /// agent there, is still `no-such-credential`.
    #[test]
    fn a_login_the_agent_cannot_check_is_not_a_wrong_credential() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        fn failures(lines: &[serde_json::Value]) -> Vec<(&str, &str)> {
            lines
                .iter()
                .filter(|line| line["event"] == "agent_login_failed")
                .map(|line| {
                    (
                        line["fields"]["mechanism"].as_str().unwrap_or_default(),
                        line["fields"]["reason"].as_str().unwrap_or_default(),
                    )
                })
                .collect()
        }

        // The agent is down: the check cannot be made.
        let auth = Arc::new(FakeAuth::new());
        let limiter = Arc::clone(&auth.limiter);
        let down_auth = Arc::clone(&auth);
        let lines = mimid_telemetry::logging::testing::lines(|| {
            runtime().block_on(async {
                let (_, status) = tokio::sync::watch::channel(mimid_frontend_client::Status::Down);
                let lobby = Arc::new(Lobby::new(
                    &options(),
                    Arc::clone(&down_auth) as _,
                    Some(status),
                ));
                let routes = Arc::new(Routes::new(lobby, Vec::new()));
                let place = down_auth.limiter.admit(peer().ip()).unwrap();
                let mut pre = Unregistered::new(routes, peer(), "tcp", place);
                line(&mut pre, "PASS victim.guess").await;
                line(&mut pre, "NICK visitor").await;
                line(&mut pre, "USER visitor 0 * :a visitor").await;
                assert!(pre.closing, "a failed login closes the connection");
            });
        });
        assert_eq!(
            failures(&lines),
            [("PASS", "agent-unreachable")],
            "{lines:?}"
        );
        assert_eq!(
            name_slowed_at(&limiter, "victim"),
            Some(10),
            "the failure is counted as it was"
        );

        // The agent is there: a credential that does not match is still
        // the rejection it was.
        let auth = Arc::new(FakeAuth::new());
        let limiter = Arc::clone(&auth.limiter);
        let up_auth = Arc::clone(&auth);
        let lines = mimid_telemetry::logging::testing::lines(|| {
            runtime().block_on(async {
                let lobby = Arc::new(Lobby::new(&options(), Arc::clone(&up_auth) as _, None));
                let routes = Arc::new(Routes::new(lobby, Vec::new()));
                let place = up_auth.limiter.admit(peer().ip()).unwrap();
                let mut pre = Unregistered::new(routes, peer(), "tcp", place);
                line(&mut pre, "PASS victim.guess").await;
                line(&mut pre, "NICK visitor").await;
                line(&mut pre, "USER visitor 0 * :a visitor").await;
                assert!(pre.closing, "a wrong credential closes the connection");
            });
        });
        assert_eq!(
            failures(&lines),
            [("PASS", "no-such-credential")],
            "{lines:?}"
        );
        assert_eq!(
            name_slowed_at(&limiter, "victim"),
            Some(10),
            "the failure is counted as it was"
        );

        // SASL PLAIN while the agent is down is the same: the check
        // cannot be made, and the reason is not a verdict on it.
        let auth = Arc::new(FakeAuth::new());
        let down_auth = Arc::clone(&auth);
        let lines = mimid_telemetry::logging::testing::lines(|| {
            runtime().block_on(async {
                let (_, status) = tokio::sync::watch::channel(mimid_frontend_client::Status::Down);
                let lobby = Arc::new(Lobby::new(
                    &options(),
                    Arc::clone(&down_auth) as _,
                    Some(status),
                ));
                let routes = Arc::new(Routes::new(lobby, Vec::new()));
                let place = down_auth.limiter.admit(peer().ip()).unwrap();
                let mut pre = Unregistered::new(routes, peer(), "tcp", place);
                line(&mut pre, "AUTHENTICATE PLAIN").await;
                use base64::Engine;
                let payload = base64::engine::general_purpose::STANDARD.encode(b"\0victim\0guess");
                line(&mut pre, &format!("AUTHENTICATE {payload}")).await;
            });
        });
        assert_eq!(
            failures(&lines),
            [("SASL", "agent-unreachable")],
            "{lines:?}"
        );
    }

    /// Bead mimid-1wgh.140.11. Oracle: Modern's "NICK message", that a
    /// server which does not accept a nickname as valid answers
    /// ERR_ERRONEUSNICKNAME (432) and ignores the command; `NICK` with no
    /// nickname is 431. Every answer is one line of at most
    /// [`MAX_LINE`] octets, because the burst's NICK source is the asked
    /// nick raw.
    #[tokio::test(start_paused = true)]
    async fn an_invalid_nick_is_answered_and_never_kept() {
        let over = "n".repeat(NICKLEN + 1);
        let huge = "n".repeat(crate::line::MAX_ECHO + 1);
        for bad in [
            "two words",
            "carriage\rreturn",
            "line\nfeed",
            "nul\0inside",
            "bell\u{7}inside",
            "\u{202e}bidi",
            "\u{200b}zero-width",
            "1starts-with-digit",
            "-starts-with-dash",
            over.as_str(),
            huge.as_str(),
        ] {
            let auth = Arc::new(FakeAuth::new());
            let mut pre = unregistered(&auth);
            line(&mut pre, &format!("NICK :{bad}")).await;
            assert!(pre.client_nick.is_none(), "{bad:?}");
            assert!(!pre.closing, "{bad:?}");
            assert!(pre.registration.is_none(), "{bad:?}");
            let wire = String::from_utf8(std::mem::take(pre.out())).unwrap();
            assert_eq!(wire.matches("\r\n").count(), 1, "{bad:?}: {wire:?}");
            assert!(
                wire.len() <= MAX_LINE,
                "{bad:?}: {} octets: {wire:?}",
                wire.len()
            );
            let parsed = crate::line::parse(wire.trim_end_matches("\r\n")).unwrap();
            assert_eq!(parsed.command, "432", "{bad:?}: {wire:?}");
            assert_eq!(
                parsed.params.last().map(String::as_str),
                Some("Erroneous nickname"),
                "{bad:?}: {wire:?}"
            );
        }
        for missing in ["NICK", "NICK :"] {
            let auth = Arc::new(FakeAuth::new());
            let mut pre = unregistered(&auth);
            line(&mut pre, missing).await;
            assert!(pre.client_nick.is_none(), "{missing:?}");
            let wire = String::from_utf8(std::mem::take(pre.out())).unwrap();
            let parsed = crate::line::parse(wire.trim_end_matches("\r\n")).unwrap();
            assert_eq!(parsed.command, "431", "{missing:?}: {wire:?}");
            assert!(pre.registration.is_none(), "{missing:?}");
        }
    }

    /// Bead mimid-1wgh.140.11: an invalid NICK is ignored, so a valid one
    /// before or after it is the one registration keeps.
    #[tokio::test(start_paused = true)]
    async fn a_valid_nick_before_or_after_an_invalid_one_is_kept() {
        let auth = Arc::new(FakeAuth::new());
        let mut pre = unregistered(&auth);
        line(&mut pre, "NICK :two words").await;
        assert!(pre.client_nick.is_none());
        line(&mut pre, "NICK visitor").await;
        assert_eq!(pre.client_nick.as_deref(), Some("visitor"));
        line(&mut pre, "NICK :bad\0nick").await;
        assert_eq!(
            pre.client_nick.as_deref(),
            Some("visitor"),
            "an invalid NICK does not replace the valid one"
        );
        assert!(!pre.closing);
        assert!(pre.registration.is_none(), "no USER yet");
    }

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
