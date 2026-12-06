//! The `*mimid` service nick (INVENTED, NOT FROM SPEC;
//! docs/design/agent-frontends.md §4, §7.5): what IRC has no command for.
//! The user sends it text (`/msg *mimid <command>`) and it answers with
//! NOTICEs from `*mimid!mimid@<server>`. The store's system Chat speaks
//! through it too: its notices are NOTICEs from the same source
//! ([`crate::system`]; bead mimid-7n7n.28).
//!
//! The same commands also reach it as a raw verb, `MIMID <command>`
//! (`/quote MIMID ...`), which Mark asked for on 2026-11-22 for scripts
//! and muscle memory; both forms call this one handler. The service nick
//! stays the documented path, because its NOTICEs land in a query window
//! that a client renders and logs, which `password add` depends on: it
//! shows a secret once, and a raw-verb reply can land in a status window
//! a client renders oddly or discards.
//!
//! Every command is a CTCP query to the nick as well (`/ctcp *mimid
//! status`; Mark, 2026-12-06), any word of
//! [`mimid_agent_store::service::VERBS`] as the query's verb, run by the
//! same handler and answered in CTCP replies a script can read: one per
//! line, counted, a long line cut with a mark (`ctcp_replies`; decision
//! mimid-1wgh.357). The service's standard CTCP answers, `VERSION`
//! among them, come first (`crate::command`).
//!
//! The commands, their parser, the help text and the handlers of those
//! that mean the same on every front end are mimid-agent-store's
//! ([`mimid_agent_store::service`], whose table lists them), since the
//! JMAP system Chat takes them too (bead mimid-7n7n.31). This module is
//! IRC's part: the [`Caller`] that answers in NOTICEs and names a user by
//! nick, and the commands only IRC serves: `help` with IRC's prose,
//! `tailnet`, `invites`, `rooms`, the room commands (`expire`, `burn`,
//! `call`, `report`, `remove`, `kick`), `link`, `dcc`, `xdcc`, and
//! `password add`, which the system Chat refuses (decision
//! mimid-1wgh.221).
//!
//! # Limitations
//!
//! - English only.
//! - PART of a channel is `leave` (§7.1) and PART of a query only hides
//!   it (§7.32), so PART cannot ask for room-policy-04 §5's other way
//!   out, removing every device and staying a participant: that is the
//!   service's `unplug`, and `leave` is there beside it so the two are
//!   named apart (bead mimid-1wgh.138.2). Rooms are made with JOIN, or
//!   with `create` for a room that may be found or joined from outside
//!   (docs/design/room-catalogue.md §7.1).
//! - Outside the agent's process the room catalogue's commands
//!   (`catalogue`, `lookup`, `join`, `forget-room`, `create`, `access`)
//!   run at the agent, a channel of a room shown here sent as its URI;
//!   they answer with URIs, and a number from `catalogue` is refused
//!   there, since the agent keeps no listing per front end (decision
//!   mimid-1wgh.343 item 10).
//! - The reason given to `remove` and `kick`, as to `KICK`, is not sent:
//!   neither MIMI operation carries one.

use std::sync::Arc;

use crate::command::{TakeOut, TakeOutError, Who};
use crate::conn::{Agent, Session, VERSION, one_line};
use crate::line::Out;
use crate::locks::Locks;
use mimid_agent_store::Store;
use mimid_agent_store::action::{ActionError, Outcome};
use mimid_agent_store::api::{AGENT_DOWN, BlobAccessError, RemoteError};
use mimid_agent_store::credentials::Credentials;
use mimid_agent_store::record::{Call, Invite, MessageExpiry, RoomStatus};
use mimid_agent_store::service::{self, Caller, Command, Dialect, IRC_ROOM, RoomName};

/// The help text, one NOTICE a line, and the lines the `HELP` verb
/// returns as 705s (`crate::command`): one source, so the two paths
/// cannot drift.
pub(crate) use mimid_agent_store::service::HELP;

/// How the usage lines name a user here.
const DIALECT: Dialect = Dialect {
    user: "nick, user URI or name@domain",
    short: "nick",
    room: IRC_ROOM,
    room_name: RoomName::Channel,
};

/// How long a link from `link` is good for: long enough to switch to a
/// browser and open it, short enough that a line left in a log is not a
/// lasting key. INVENTED VALUE, NOT FROM SPEC.
pub const LINK_LIFETIME: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The most packs one `xdcc list` numbers. INVENTED, NOT FROM SPEC:
/// ircdocs-dcc.md describes XDCC in a paragraph and bounds nothing
/// (bead mimid-kcea).
const MAX_PACKS: usize = 50;

/// One entry of the pack list an `xdcc list` built (bead mimid-kcea).
#[derive(Debug, Clone)]
pub(crate) struct Pack {
    /// The channel this connection shows that room under, or `None` for
    /// a room it has not joined: an attachment is still the user's when
    /// the window for it is closed, so it is listed and named as such.
    pub(crate) channel: Option<String>,
    /// That message's `senderMsgId`, as the `dcc` command takes.
    pub(crate) msgid: String,
    /// Which attachment of that message, from 1.
    pub(crate) index: usize,
    /// The name it was sent under.
    pub(crate) name: String,
    /// The blob holding it.
    pub(crate) blob_id: String,
}

impl Session {
    /// What made a credential from here: `irc (<credential>)`.
    fn credential_label(&self) -> String {
        match (&self.login, &self.tailnet) {
            (Some(login), _) => format!("irc ({})", login.name),
            // A tailnet session has no credential, so the node is what
            // made this one (docs/design/frontend-auth.md §4.6).
            (None, Some(matched)) => format!("irc (tailnet {})", matched.node),
            (None, None) => "irc".to_owned(),
        }
    }

    /// `password add <name>` (docs/design/frontend-auth.md §3.6; decision
    /// A5): the new secret in a NOTICE, with the warning that IRC clients
    /// log what they are sent.
    ///
    /// In process only: outside it the command is the agent's, sent as
    /// `Service` ([`Session::service_at_agent`]).
    fn password_add(&mut self, name: &str) {
        let by = self.credential_label();
        let added = match &self.shared.agent {
            Agent::InProcess { credentials, .. } => credentials.add(name, &by),
            Agent::Remote(_) => {
                self.service_says("password add runs at the agent; it was not sent");
                return;
            }
        };
        match added {
            Ok((info, password)) => {
                self.service_says(&format!(
                    "app password {} made; it is shown once: {}",
                    info.name,
                    password.shown()
                ));
                self.service_says(
                    "warning: your IRC client may have written that line to its log on \
                     disk; delete it there, or make passwords with \
                     `mimid-agent <config> app-password add` instead",
                );
            }
            Err(error) => self.service_says(&format!("password add failed: {error}")),
        }
    }

    /// `remove` or `kick` (`command`) of `nicks` from `channel`, through
    /// [`Session::take_out`] (decision mimid-1wgh.182).
    async fn take_out_service(&mut self, command: &str, channel: &str, nicks: &str) {
        let how = if command == "kick" {
            TakeOut::Kick
        } else {
            TakeOut::Remove
        };
        match self.take_out(channel, nicks, how).await {
            // Queued is not failed (bead mimid-7n7n.26).
            Ok(Outcome::Queued) => self.service_says(&format!(
                "not sent yet: your {command} of {nicks} in {channel} is queued and will be \
                 sent when your provider can be reached"
            )),
            Ok(_) if command == "kick" => self.service_says(&format!(
                "kicked {nicks} from {channel}: their devices left; they stay a participant \
                 and their devices can rejoin"
            )),
            Ok(_) => self.service_says(&format!(
                "removed {nicks} from {channel}: only a new invite brings them back"
            )),
            Err(TakeOutError::NoChannel) => {
                self.service_says(&format!("{channel}: no such channel here"));
            }
            Err(TakeOutError::NoNick(nick)) => self.service_says(&format!(
                "{nick} is no nick here; give a nick or a user URI (mimi://<domain>/u/<name>)"
            )),
            Err(TakeOutError::Failed(error)) => {
                self.service_says(&format!("{command} {nicks} from {channel} failed: {error}"));
            }
        }
    }

    /// A NOTICE from the service to the user; while a CTCP query of a
    /// service verb runs, a line held for its replies instead
    /// ([`Session::service_by_ctcp`]).
    pub(crate) fn service_says(&mut self, text: &str) {
        if let Some(lines) = &mut self.ctcp_answer {
            lines.push(text.to_owned());
            return;
        }
        let me = self.me();
        let source = self.service_mask();
        self.send(&Out::new(&source, "NOTICE", vec![me.nick, one_line(text)]));
    }

    /// A CTCP query of service verb `verb` (upper case), `text` being
    /// the command as `/msg *mimid` would take it: run by
    /// [`Session::service`], in process or at the agent as any command
    /// is, and every line it says sent back as a CTCP reply framed by
    /// [`ctcp_replies`] (decision mimid-1wgh.357).
    ///
    /// The lines are held until the command ends, since each reply
    /// carries how many there are.
    pub(crate) async fn service_by_ctcp(&mut self, verb: &str, text: &str) {
        self.ctcp_answer = Some(Vec::new());
        self.service(text).await;
        let lines = self.ctcp_answer.take().unwrap_or_default();
        let me = self.me();
        let source = self.service_mask();
        let room = self.room_for(&Out::new(
            &source,
            "NOTICE",
            vec![me.nick.clone(), String::new()],
        ));
        for reply in ctcp_replies(verb, &lines, room) {
            self.send(&Out::new(&source, "NOTICE", vec![me.nick.clone(), reply]));
        }
    }

    /// Text the user sent the service: run by
    /// [`mimid_agent_store::service::run`] if it means the same on every
    /// front end (in process here, outside it at the agent:
    /// [`Session::service_at_agent`]), else here.
    pub(crate) async fn service(&mut self, text: &str) {
        let shared = Arc::clone(&self.shared);
        let command = match &shared.agent {
            Agent::InProcess { store, credentials } => {
                let mut caller = InProcess {
                    session: self,
                    store: Arc::clone(store),
                    credentials: Arc::clone(credentials),
                };
                service::run(&mut caller, service::parse(text, &DIALECT)).await
            }
            Agent::Remote(client) => self.service_at_agent(client, text).await,
        };
        let Some(command) = command else {
            return;
        };
        match command {
            Command::Help => {
                for line in HELP {
                    self.service_says(line);
                }
            }
            // A room the user has left, or is leaving, keeps its record
            // and its channel in the client, so the state is worth
            // showing: PART alone does not say which it is.
            Command::Rooms => {
                // The channel name this client knows the room by, not the
                // room's own name: in an IRC client the user knows
                // #lobby, and the room is named "lobby".
                let rooms = rooms_listed(&*self.shared);
                if rooms.is_empty() {
                    self.service_says("no rooms; JOIN #name hosts one");
                }
                for (uri, name, status) in rooms {
                    let state = match status {
                        RoomStatus::Active => "in",
                        RoomStatus::Leaving => "leaving (the hub has not removed you yet)",
                        RoomStatus::Left => "left",
                        _ => "in some state this version does not know",
                    };
                    match name {
                        Some(channel) => {
                            self.service_says(&format!("{channel}  {state}  {uri}"));
                        }
                        // A room with no channel here: left, or not shown.
                        None => self.service_says(&format!("(no channel)  {state}  {uri}")),
                    }
                }
                // docs/design/room-catalogue.md §6.1, decision
                // mimid-1wgh.319: the catalogue's count and the hint.
                let met = self
                    .shared
                    .store
                    .state()
                    .catalogue_entries()
                    .iter()
                    .filter(|entry| !entry.joined)
                    .count();
                if met > 0 {
                    self.service_says(&format!(
                        "and {met} room(s) in the catalogue that you are not in: LIST shows \
                         them, catalogue numbers them"
                    ));
                }
            }
            Command::Invites => {
                let invites: Vec<Invite> = self.shared.store.state().invites.clone();
                if invites.is_empty() {
                    self.service_says("no pending invites");
                }
                for invite in invites {
                    let number = invite.number;
                    let (from, channel) = {
                        let mut names = self.shared.names();
                        let from = match &invite.inviter {
                            Some(uri) => format!("{} ({uri})", names.nick(uri)),
                            None => "an unknown inviter".to_owned(),
                        };
                        (from, names.invite_channel(&invite))
                    };
                    let how = if channel.starts_with('#') {
                        format!("JOIN {channel} or JOIN &invite-{number} to accept")
                    } else {
                        format!("JOIN &invite-{number} to accept")
                    };
                    self.service_says(&format!("invite {number} from {from}: {how}"));
                }
            }
            Command::Expire { channel, duration } => self.expire(channel, duration).await,
            Command::Burn { channel, text } => self.burn(channel, text).await,
            Command::Call {
                channel,
                url,
                description,
            } => self.call(channel, url, description).await,
            // Bead mimid-i0id.7: the service's own Limitations said
            // reports had no command in v1, so abuse reporting was
            // JMAP-only.
            Command::Report { channel, rest } => {
                let rest: Vec<String> = rest.into_iter().map(str::to_owned).collect();
                self.report(channel, &rest).await;
            }
            // Decision mimid-1wgh.182: `remove` is KICK, and `kick` keeps
            // the MIMI kick, which KICK no longer does, an IRC route. A
            // reason after the nick is taken and not sent: neither MIMI
            // operation has a field for one.
            Command::Remove { channel, nicks } => {
                self.take_out_service("remove", channel, nicks).await;
            }
            Command::Kick { channel, nicks } => {
                self.take_out_service("kick", channel, nicks).await;
            }
            // Bead mimid-i0id.9: IRC has no attachment story, and DCC is
            // not it; the agent already serves the blob over its loopback
            // listener behind an HMAC link.
            Command::Link {
                channel,
                msgid,
                index,
            } => self.attachment_link(channel, msgid, index).await,
            Command::Dcc {
                channel,
                msgid,
                index,
            } => self.attachment_dcc(channel, msgid, index).await,
            Command::XdccList(channel) => self.xdcc_list(channel),
            Command::XdccSend(n) => self.xdcc_send(n).await,
            Command::XdccInfo(n) => self.xdcc_info(n).await,
            Command::PasswordAdd(name) => self.password_add(name),
            // docs/design/frontend-auth.md §4.6, bead mimid-e13m.18.
            Command::TailnetDeny(node) => self.tailnet_deny(node),
            Command::Tailnet => self.tailnet(),
            // In process `run` answered these; outside it they are this
            // front end's, with `run`'s words (`service_at_agent`).
            Command::Version => self.service_says(VERSION),
            Command::Usage(line) => self.service_says(&line),
            Command::Unknown(command) => {
                self.service_says(&format!("unknown command {command:?}; try help"));
            }
            Command::TooLong => self.service_says(&format!(
                "that is longer than any command: at most {} bytes are read",
                service::MAX_COMMAND_BYTES
            )),
            // `run` answers every other command there is now.
            other => self.service_says(&format!("unknown command {other:?}; try help")),
        }
    }

    /// Outside the agent's process: sends a command that means the same
    /// on every front end to the agent as `Service`, a nick it names
    /// turned into the user URI first, and says the lines it answers
    /// (decision mimid-1wgh.265, D5); returns the others unrun, for this
    /// front end to answer as in process.
    ///
    /// The agent names users in its answer by URI, not by nick, since
    /// nicks are this front end's (decision mimid-1wgh.301).
    async fn service_at_agent<'a>(
        &mut self,
        client: &mimid_frontend_client::Client,
        text: &'a str,
    ) -> Option<Command<'a>> {
        let command = service::parse(text, &DIALECT);
        // The room catalogue's commands run at the agent, which holds the
        // catalogue; a channel of a room shown here is sent as its URI,
        // and a number is the agent's to refuse, since it keeps no
        // listing (decision mimid-1wgh.343 item 10).
        // `leave` and `unplug` (bead mimid-1wgh.138.2) name a room the same
        // way, and a one-to-one room, a query here, by its other user's
        // nick, sent as the user's URI.
        // `Some(room)` for a catalogue command, the room it names if any.
        let catalogue: Option<Option<&str>> = match &command {
            Command::Lookup { room, .. }
            | Command::Join(room)
            | Command::ForgetRoom(room)
            | Command::Access { room, .. }
            | Command::Leave(room)
            | Command::Unplug(room) => Some(Some(*room)),
            Command::Catalogue(_) | Command::Create { .. } => Some(None),
            _ => None,
        };
        if let Some(room) = catalogue {
            let verb = text.split_whitespace().next().unwrap_or_default();
            let sent = match room {
                Some(room) if room.starts_with(['#', '&']) => {
                    let Some(uri) = self.room_uri_named(room) else {
                        self.service_says(&format!("{room}: no such channel here"));
                        return None;
                    };
                    let rest = service::after_words(text, 2);
                    format!("{verb} {uri} {rest}").trim_end().to_owned()
                }
                Some(name)
                    if matches!(command, Command::Leave(_) | Command::Unplug(_))
                        && mimid_agent_store::catalogue::scan::room_uri(name).is_none()
                        && !name.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    let uri = self.service_user(name)?;
                    format!("{verb} {uri}")
                }
                _ => text.to_owned(),
            };
            match client.service(&sent).await {
                Ok(lines) => {
                    for line in lines {
                        self.service_says(&line);
                    }
                }
                Err(error) => self.service_says(&agent_did_not_answer(&error)),
            }
            return None;
        }
        let name = match &command {
            Command::Allow(name)
            | Command::Deny(name)
            | Command::Identity(name)
            | Command::Verify(name, _)
            | Command::Unverify(name, _)
            | Command::Accept(name, _)
            | Command::Devices(Some(name)) => Some(*name),
            Command::Whoami
            | Command::Sync
            | Command::Devices(None)
            | Command::ForgetDevice(_)
            | Command::Passwords
            | Command::PasswordAdd(_)
            | Command::PasswordRevoke(_)
            // Bead mimid-1wgh.138.3: the agent holds the records; a room
            // comes back as its URI, there being no channel there.
            | Command::Msgid(_)
            // Bead mimid-1wgh.138.6: the outbox and the groups are the
            // agent's.
            | Command::Status => None,
            _ => return Some(command),
        };
        let sent = match name {
            Some(name) => {
                let uri = self.service_user(name)?;
                let verb = text.split_whitespace().next().unwrap_or_default();
                let rest = service::after_words(text, 2);
                if rest.is_empty() {
                    format!("{verb} {uri}")
                } else {
                    format!("{verb} {uri} {rest}")
                }
            }
            None => text.to_owned(),
        };
        match client.service(&sent).await {
            Ok(lines) => {
                for line in lines {
                    self.service_says(&line);
                }
            }
            Err(error) => self.service_says(&agent_did_not_answer(&error)),
        }
        None
    }

    /// `tailnet` (docs/design/frontend-auth.md §4.6): whether tailnet
    /// identity is on, every node it has let in with the sessions open
    /// from it, and the nodes denied.
    fn tailnet(&mut self) {
        let Some(identity) = self.shared.peer_identity() else {
            self.service_says(
                "tailnet identity is off: every connection logs in with a credential",
            );
            return;
        };
        match (&self.tailnet, self.by_tailnet) {
            (Some(matched), true) => self.service_says(&format!(
                "this connection was let in by its node {} ({})",
                matched.node, matched.matched
            )),
            (Some(matched), false) => self.service_says(&format!(
                "this connection's node {} matches ({}), but it logged in with a credential",
                matched.node, matched.matched
            )),
            (None, _) => self.service_says(
                "this connection's peer matches no node: it logged in with a credential",
            ),
        }
        // Every registered connection, which is what makes this a listing
        // and not a statement about the asking one alone.
        let sessions = self.shared.sessions();
        let mut nodes: std::collections::BTreeMap<&str, Vec<&crate::conn::SessionInfo>> =
            std::collections::BTreeMap::new();
        for session in &sessions {
            if let Some(node) = session.node.as_deref() {
                nodes.entry(node).or_default().push(session);
            }
        }
        if nodes.is_empty() {
            self.service_says("no connection is open from a tailnet node");
        }
        for (node, open) in nodes {
            let by_node = open.iter().filter(|s| s.by_tailnet).count();
            self.service_says(&format!(
                "  {node}  {} session(s), {by_node} let in by the node",
                open.len()
            ));
            for session in open {
                self.service_says(&format!(
                    "    {} since {}{}",
                    session.peer,
                    crate::render::server_time(session.since_ms),
                    match &session.credential {
                        Some(name) => format!(" (credential {name})"),
                        None => String::new(),
                    }
                ));
            }
        }
        let denied = identity.denied();
        if denied.is_empty() {
            self.service_says("no node is denied; `tailnet deny <node>` refuses one");
        } else {
            self.service_says(&format!("denied: {}", denied.join(", ")));
        }
    }

    /// `tailnet deny <node>` (§4.6): refuses the node from now on and
    /// closes its sessions. The real revocation is removing the node in
    /// the tailnet, which this does not do.
    fn tailnet_deny(&mut self, node: &str) {
        let Some(identity) = self.shared.peer_identity() else {
            self.service_says("tailnet identity is off: there is nothing to deny");
            return;
        };
        match identity.deny(node) {
            Ok(true) => self.service_says(&format!(
                "denied {node}: its sessions close now. This agent refuses it; \
                 remove the node in the tailnet to revoke it everywhere."
            )),
            Ok(false) => self.service_says(&format!("{node} was denied already")),
            Err(why) => self.service_says(&format!("tailnet deny {node} failed: {why}")),
        }
    }

    /// `expire #channel [duration|off]` (docs/design/agent-frontends.md
    /// §7.21): shows or sets the room's local expiry policy.
    async fn expire(&mut self, channel: &str, duration: Option<&str>) {
        let Some(key) = self.shown_room(channel) else {
            self.service_says(&format!("{channel}: no such channel here"));
            return;
        };
        let store = self.store();
        let Some(duration) = duration else {
            let now = store
                .state()
                .rooms
                .get(&key)
                .and_then(|r| r.message_expiry_seconds);
            self.service_says(&match now {
                Some(seconds) => format!(
                    "{channel}: messages are deleted here {} after they arrive",
                    show_duration(seconds)
                ),
                None => format!("{channel}: messages are kept"),
            });
            return;
        };
        let Some(seconds) = parse_duration(duration) else {
            self.service_says(&format!(
                "{duration:?} is no duration; give 90s, 30m, 12h, 7d, 2w, or off"
            ));
            return;
        };
        if let Err(error) = store.set_message_expiry(&key, seconds).await {
            self.service_says(&format!("{channel}: the policy was not changed: {error}"));
            return;
        }
        self.save().await;
        self.service_says(&match seconds {
            Some(seconds) => format!(
                "{channel}: messages are deleted here {} after they arrive;                  others in the room keep their own copies",
                show_duration(seconds)
            ),
            None => format!("{channel}: messages are kept"),
        });
    }

    /// `burn #channel text` (docs/design/agent-frontends.md §7.22): sends
    /// `text` with burnOnRead.
    /// `report #channel <msgid>... [<reason>] [<note>]`: the messages to
    /// the room's hub as abusive (bead mimid-i0id.7).
    ///
    /// The words after the ids are the reason, if the first parses as a
    /// number 0 to 255 (the protocol-07 §5.9 `AbuseType`; the draft
    /// defines no codes yet, decision mimid-1wgh.5.32), and the rest a
    /// note. A message that kept nothing cannot be reported, and says so.
    async fn report(&mut self, channel: &str, rest: &[String]) {
        let Some(room) = self.shown_room(channel) else {
            self.service_says(&format!("{channel}: no such channel here"));
            return;
        };
        // The ids come first; the first word that is not a known message
        // of this room begins the reason and note.
        let mut keys = Vec::new();
        let mut tail = rest;
        while let Some((word, more)) = tail.split_first() {
            match self.message_of_msgid(&room, word) {
                Some(key) => {
                    keys.push(key);
                    tail = more;
                }
                None => break,
            }
        }
        if keys.is_empty() {
            self.service_says(
                "give at least one message id of that channel (the msgid tag of its line)",
            );
            return;
        }
        let (reason, note) = match tail.split_first() {
            Some((first, more)) => match first.parse::<u8>() {
                Ok(code) => (code, more.join(" ")),
                Err(_) => (0, tail.join(" ")),
            },
            None => (0, String::new()),
        };

        let reason = mimid_agent_store::AbuseType(reason);
        match self.store().report(&keys, reason, &note).await {
            Ok(reported) => {
                self.service_says(&format!(
                    "reported {} message(s) to the room's hub: {reported:?}",
                    keys.len()
                ));
            }
            Err(error) => {
                self.service_says(&format!("report failed: {error}"));
                self.service_says(
                    "  a message you sent, or one stored before franks were kept, \
                     cannot be reported",
                );
            }
        }
    }

    /// `link #channel <msgid> [<n>]`: a link to the message's nth
    /// attachment, default the first (bead mimid-i0id.9).
    async fn attachment_link(&mut self, channel: &str, msgid: &str, index: Option<usize>) {
        let Some(room) = self.shown_room(channel) else {
            self.service_says(&format!("{channel}: no such channel here"));
            return;
        };
        let Some(key) = self.message_of_msgid(&room, msgid) else {
            self.service_says(&format!("{msgid} is no message of {channel}"));
            return;
        };
        let nth = index.unwrap_or(1).max(1);
        let attachment = {
            let state = self.shared.store.state();
            state
                .messages
                .get(&key)
                .and_then(|m| m.attachments.get(nth - 1).cloned())
        };
        let Some(attachment) = attachment else {
            self.service_says(&format!("that message has no attachment {nth}"));
            return;
        };
        let link = self
            .shared
            .store
            .attachment_link(&key, &attachment.blob_id, crate::service::LINK_LIFETIME)
            .await;
        if link.is_none() && self.shared.agent.is_down() {
            self.service_says(&format!("no link: {AGENT_DOWN}"));
            return;
        }
        match link {
            Some(url) => {
                self.service_says(&format!("{}: {url}", attachment.file_name));
                self.service_says(
                    "  that link carries its own authority and expires;                      do not paste it into a room",
                );
            }
            // No links means no HTTP listener (`[jmap]` off and no
            // `listen`), which is a configuration, not a failure.
            None => self.service_says(
                "no attachment links: this agent serves no HTTP listener to hand them out",
            ),
        }
    }

    /// Numbers the newest attachments this agent holds, in `channel` or
    /// across every room, and keeps that numbering on the connection
    /// (bead mimid-kcea).
    ///
    /// XDCC is a plain message to a bot and not a CTCP query, so it is a
    /// service command. ircdocs-dcc.md §"Extended DCC (XDCC)" describes
    /// listing files and requesting one by number but defines no
    /// grammar, so these shapes are field practice. INVENTED, NOT FROM
    /// SPEC.
    fn xdcc_list(&mut self, channel: Option<&str>) {
        let only = match channel {
            Some(channel) => match self.shown_room(channel) {
                Some(room) => Some(room),
                None => {
                    self.service_says(&format!("{channel}: no such channel here"));
                    return;
                }
            },
            None => None,
        };
        let mut found: Vec<(u64, Pack)> = Vec::new();
        {
            let state = self.shared.store.state();
            for message in state.messages.values() {
                if only.as_ref().is_some_and(|room| *room != message.room) {
                    continue;
                }
                let channel = self.channels.get(&message.room).map(|v| v.name.clone());
                for (nth, attachment) in message.attachments.iter().enumerate() {
                    found.push((
                        message.seq,
                        Pack {
                            channel: channel.clone(),
                            msgid: message.sender_msg_id.clone(),
                            index: nth + 1,
                            name: attachment.file_name.clone(),
                            blob_id: attachment.blob_id.clone(),
                        },
                    ));
                }
            }
        }
        // Newest first, which is what a list is for, and cut rather than
        // run: a room with years of attachments would otherwise be an
        // unbounded answer to one command.
        found.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
        let all = found.len();
        self.packs = found.into_iter().take(MAX_PACKS).map(|(_, p)| p).collect();
        if self.packs.is_empty() {
            self.service_says("no attachments here");
            return;
        }
        let lines: Vec<String> = self
            .packs
            .iter()
            .enumerate()
            .map(|(i, pack)| {
                let where_ = pack.channel.as_deref().unwrap_or("a room not joined here");
                format!(
                    "#{} {} in {where_} ({} {})",
                    i + 1,
                    pack.name,
                    pack.msgid,
                    pack.index
                )
            })
            .collect();
        for line in lines {
            self.service_says(&line);
        }
        if all > MAX_PACKS {
            self.service_says(&format!(
                "{MAX_PACKS} of {all}, newest first; name a channel to narrow it"
            ));
        }
        self.service_says("xdcc send #<n> to take one");
    }

    /// What pack `n` is, without offering it (bead mimid-kcea).
    ///
    /// The numbering is a snapshot, so this exists to check one before
    /// a send acts on it.
    async fn xdcc_info(&mut self, n: usize) {
        let Some(pack) = self.packs.get(n - 1).cloned() else {
            self.service_says(&format!("no pack #{n}; xdcc list first"));
            return;
        };
        let size = match self.shared.store.blob_info(&pack.blob_id).await {
            Ok(Some(info)) => format!("{} bytes", info.size),
            // The agent could not be asked: that, not "not kept".
            Err(BlobAccessError::Remote(error)) => error.to_string(),
            Ok(None) | Err(_) => "not kept here any more".to_owned(),
        };
        self.service_says(&format!(
            "#{n} {}: {size}, attachment {} of {}",
            pack.name, pack.index, pack.msgid
        ));
    }

    /// Offers pack `n` over DCC (bead mimid-kcea).
    async fn xdcc_send(&mut self, n: usize) {
        let Some(pack) = self.packs.get(n - 1).cloned() else {
            self.service_says(&format!("no pack #{n}; xdcc list first"));
            return;
        };
        self.offer_over_dcc(&pack.blob_id, &pack.name).await;
    }

    /// Offers attachment `index` of `msgid` to this connection over DCC
    /// (beads mimid-t7z3, mimid-jphx), as [`Session::attachment_link`]
    /// offers the same bytes as a URL.
    ///
    /// The offer is a PRIVMSG and not a NOTICE: draft-oakley-irc-ctcp-02
    /// §2 says "CTCP queries are sent with the PRIVMSG IRC command",
    /// replies with NOTICE, and a DCC SEND is a query. A client parsing
    /// DCC only from a PRIVMSG, which is usual, would ignore a NOTICE.
    async fn attachment_dcc(&mut self, channel: &str, msgid: &str, index: Option<usize>) {
        let Some(room) = self.shown_room(channel) else {
            self.service_says(&format!("{channel}: no such channel here"));
            return;
        };
        let Some(key) = self.message_of_msgid(&room, msgid) else {
            self.service_says(&format!("{msgid} is no message of {channel}"));
            return;
        };
        let nth = index.unwrap_or(1).max(1);
        let attachment = {
            let state = self.shared.store.state();
            state
                .messages
                .get(&key)
                .and_then(|m| m.attachments.get(nth - 1).cloned())
        };
        let Some(attachment) = attachment else {
            self.service_says(&format!("that message has no attachment {nth}"));
            return;
        };
        self.offer_over_dcc(&attachment.blob_id, &attachment.file_name)
            .await;
    }

    /// Offers the blob `blob_id`, named `file_name`, to this connection
    /// as a `DCC SEND` (beads mimid-t7z3, mimid-jphx).
    ///
    /// The one place a transfer is offered, so the size check, the
    /// read-at-accept and the name handling are written once however the
    /// blob was named: by a message and an index, or by a pack number
    /// (bead mimid-kcea).
    async fn offer_over_dcc(&mut self, blob_id: &str, file_name: &str) {
        // The size from the blob on disk, not `attachment.size`, which
        // came with the message and is therefore a sender's claim. The
        // number told to the user, and the one checked below, is the
        // one the file actually is.
        let info = match self.shared.store.blob_info(blob_id).await {
            Ok(Some(info)) => info,
            Ok(None) => {
                self.service_says("that attachment is not kept here any more");
                return;
            }
            Err(error) => {
                self.service_says(&blob_failed("that attachment could not be read", &error));
                return;
            }
        };
        // Defence in depth: the blob store refuses a larger blob when it
        // is put (`MAX_ATTACHMENT_LEN`), so this should be unreachable,
        // and it is the one place a transfer's size is decided, so it is
        // checked here rather than assumed (Mark 2026-11-29: "make sure
        // nobody gets fucked by a huuuge dcc").
        if info.size > mimid_agent_store::blobs::MAX_ATTACHMENT_LEN as u64 {
            self.service_says(&format!(
                "that attachment is {} bytes, past the {} this agent will hand out",
                info.size,
                mimid_agent_store::blobs::MAX_ATTACHMENT_LEN
            ));
            return;
        }
        let offer = match crate::dcc::Offer::bind(self.peer.ip()).await {
            Ok(offer) => offer,
            Err(error) => {
                self.service_says(&format!("no port for the transfer: {error}"));
                return;
            }
        };
        let address = offer.address();
        // The grammar is space-separated and this document defines no
        // quoting, so a name with a space would be read as a name and a
        // host. Replaced rather than quoted, which would be inventing a
        // convention the reference does not carry.
        let name: String = file_name
            .chars()
            .map(|c| if c.is_whitespace() { '_' } else { c })
            .collect();
        let size = info.size;
        let query = format!(
            "\x01DCC SEND {name} {} {}\x01",
            crate::dcc::host_param(address.ip()),
            address.port()
        );
        let me = self.me();
        let source = self.service_mask();
        self.send(&Out::new(&source, "PRIVMSG", vec![me.nick, query]));
        self.service_says(&format!(
            "offered {name}, {size} bytes, for {:?}; the transfer is local to this host",
            crate::dcc::OFFER_LIFETIME
        ));
        // The content is read when a client is there to take it, so an
        // offer nobody accepts costs a socket rather than a copy of the
        // file, and several outstanding offers do not multiply into
        // memory. `get` verifies the content against its id as it reads.
        let store = std::sync::Arc::clone(&self.shared.store);
        let blob = blob_id.to_owned();
        tokio::spawn(async move {
            let read = || async move {
                match store.blob_get(&blob).await {
                    Ok(Some(bytes)) => Ok(bytes),
                    Ok(None) => Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "the blob is gone",
                    )),
                    Err(BlobAccessError::NoBlobStore) => Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "no blob store",
                    )),
                    Err(error) => Err(std::io::Error::other(error.to_string())),
                }
            };
            if let Err(error) = offer.give(read).await {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "a DCC offer ended without a transfer"
                );
            }
        });
    }

    async fn burn(&mut self, channel: &str, text: &str) {
        let Some(key) = self.shown_room(channel) else {
            self.service_says(&format!("{channel}: no such channel here"));
            return;
        };
        if text.is_empty() {
            self.service_says("usage: burn #channel <text>");
            return;
        }
        let store = self.store();
        let message_key = store.new_key();
        let expiry = MessageExpiry {
            burn_on_read: true,
            ..MessageExpiry::default()
        };
        self.own_sends.insert(message_key.clone());
        match store
            .send_with(message_key.clone(), &key, text, &[], expiry)
            .await
        {
            Ok(sent) => {
                self.tell_if_queued(channel, &sent);
                self.save().await;
            }
            Err(error) => {
                self.own_sends.remove(&message_key);
                self.service_says(&format!("{channel}: not sent: {error}"));
            }
        }
    }
}

impl Session {
    /// `call #channel url [description]` (docs/design/agent-frontends.md
    /// §7.24): sends a call to join.
    async fn call(&mut self, channel: &str, url: &str, description: &str) {
        let Some(key) = self.shown_room(channel) else {
            self.service_says(&format!("{channel}: no such channel here"));
            return;
        };
        let store = self.store();
        let message_key = store.new_key();
        let call = Call {
            url: url.to_owned(),
            description: description.to_owned(),
            expires: None,
        };
        self.own_sends.insert(message_key.clone());
        match store
            .send_call(
                message_key.clone(),
                &key,
                "",
                &call,
                MessageExpiry::default(),
            )
            .await
        {
            Ok(sent) => {
                self.tell_if_queued(channel, &sent);
                self.save().await;
            }
            // Outside the agent's process: the front-end protocol has no
            // request for a call (decision mimid-1wgh.286), and `call`
            // names a channel, which the agent's `Service` refuses as
            // this front end's (decision mimid-1wgh.301).
            Err(ActionError::Remote(RemoteError::NotOverTheSocket(_))) => {
                self.own_sends.remove(&message_key);
                self.service_says(&format!("{channel}: not sent: {NO_CALL_OUT_OF_PROCESS}"));
            }
            Err(error) => {
                self.own_sends.remove(&message_key);
                self.service_says(&format!("{channel}: not sent: {error}"));
            }
        }
    }
}

/// What `call` answers outside the agent's process, where it cannot be
/// sent (decision mimid-1wgh.301). INVENTED, NOT FROM SPEC.
pub(crate) const NO_CALL_OUT_OF_PROCESS: &str = "a call cannot be sent from IRC while it runs \
     outside the agent: the front-end protocol has no request for one; send it from a client \
     of the agent's own JMAP endpoint, or run IRC inside the agent";

/// What the service says when the agent did not answer a command sent to
/// it: [`RemoteError`]'s own text, which for an agent that is not
/// running is [`mimid_agent_store::api::AGENT_DOWN`] (decision
/// mimid-1wgh.301).
pub(crate) fn agent_did_not_answer(error: &RemoteError) -> String {
    format!("not done: {error}")
}

/// What the service says of a blob it could not read or keep.
pub(crate) fn blob_failed(what: &str, error: &BlobAccessError) -> String {
    match error {
        BlobAccessError::NoBlobStore => error.to_string(),
        _ => format!("{what}: {error}"),
    }
}

/// The service as the shared commands' caller, in the agent's process:
/// answers are NOTICEs from the service, a user is a nick here, a user
/// URI or `name@domain`, and the commands act on the store itself.
struct InProcess<'s> {
    session: &'s mut Session,
    store: Arc<Store>,
    credentials: Arc<Credentials>,
}

impl Caller for InProcess<'_> {
    fn store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    fn credentials(&self) -> Option<Arc<Credentials>> {
        Some(Arc::clone(&self.credentials))
    }

    fn say(&mut self, line: &str) {
        self.session.service_says(line);
    }

    fn user(&mut self, name: &str) -> Option<String> {
        self.session.service_user(name)
    }

    fn handle(&self, user: &str) -> String {
        self.session.shared.names().nick(user)
    }

    fn version(&self) -> &str {
        VERSION
    }

    fn credential_label(&self) -> String {
        self.session.credential_label()
    }

    fn room_named(&mut self, name: &str) -> Option<String> {
        self.session.room_uri_named(name)
    }

    fn room_handle(&mut self, uri: &str) -> Option<String> {
        channel_of_uri(&*self.session.shared, uri)
    }

    fn keep_numbers(&mut self, uris: Vec<String>) {
        self.session.catalogue_numbers = uris;
    }

    fn numbered(&self, n: usize) -> Option<String> {
        n.checked_sub(1)
            .and_then(|at| self.session.catalogue_numbers.get(at))
            .cloned()
    }

    fn warn_before_lookup(&mut self) -> bool {
        !std::mem::replace(&mut self.session.lookup_warned, true)
    }
}

/// The channel this front end shows room `uri` under, or holds for it in
/// the room catalogue (docs/design/room-catalogue.md §6.1 "Names"). The
/// state is locked before the names ([`crate::locks`]).
fn channel_of_uri(locks: &impl Locks, uri: &str) -> Option<String> {
    let normal = mimid_agent_store::catalogue::scan::room_uri(uri);
    let state = locks.state();
    let key = state
        .rooms
        .values()
        .find(|room| room.uri == uri || normal.as_deref() == Some(room.uri.as_str()))
        .map(|room| room.key.clone());
    let names = locks.names();
    key.and_then(|key| names.channel(&key).map(str::to_owned))
        .or_else(|| names.catalogue_channel(uri).map(str::to_owned))
}

impl Session {
    /// The room URI channel `name` stands for here: a room this front end
    /// shows, or one a held name stands for (a pending invite's, a
    /// catalogue room's).
    fn room_uri_named(&self, name: &str) -> Option<String> {
        let key = self.shared.names().room_of(name).cloned();
        if let Some(key) = key {
            return self
                .shared
                .store
                .state()
                .rooms
                .get(&key)
                .map(|room| room.uri.clone());
        }
        self.shared.names().held_room(name).map(str::to_owned)
    }
    /// The user URI `name` names here, a nick, a user URI or
    /// `name@domain`; `None` after the service said why it names nobody.
    fn service_user(&mut self, name: &str) -> Option<String> {
        match self.who_or_address(name) {
            Who::User(user) => Some(user),
            _ => {
                self.service_says(&format!(
                    "{name} is no nick here; give the user URI (mimi://<domain>/u/<name>) or \
                     <name>@<domain>"
                ));
                None
            }
        }
    }
}

/// Each room's URI, the channel this front end shows it as, if any, and
/// its status, for `rooms`. The state is locked before the names
/// ([`crate::locks`]; bead mimid-1wgh.201).
pub(crate) fn rooms_listed(locks: &impl Locks) -> Vec<(String, Option<String>, RoomStatus)> {
    let state = locks.state();
    let names = locks.names();
    state
        .rooms
        .values()
        .map(|room| {
            (
                room.uri.clone(),
                names.channel(&room.key).map(str::to_owned),
                room.status,
            )
        })
        .collect()
}

/// The largest duration `expire` takes: a year, as mimi-content-10 §9.1
/// bounds an expiry. INVENTED, NOT FROM SPEC: applying that bound to a
/// local policy.
const MAX_DURATION_SECS: u64 = mimid_agent_store::expiry::ONE_YEAR_SECS;

/// `off` or `0` as `None`; `<n>[s|m|h|d|w]` (seconds without a unit) as
/// seconds, up to [`MAX_DURATION_SECS`]; `None` inside for off, outer
/// `None` for anything else.
fn parse_duration(text: &str) -> Option<Option<u64>> {
    let text = text.to_ascii_lowercase();
    if text == "off" || text == "0" {
        return Some(None);
    }
    let (digits, unit) = match text.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => text.split_at(i),
        None => (text.as_str(), "s"),
    };
    let unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return None,
    };
    let seconds = digits.parse::<u64>().ok()?.checked_mul(unit)?;
    match seconds {
        0 => Some(None),
        s if s <= MAX_DURATION_SECS => Some(Some(s)),
        _ => None,
    }
}

/// `seconds` in the largest unit that divides it.
fn show_duration(seconds: u64) -> String {
    for (unit, name) in [(604_800, "w"), (86_400, "d"), (3600, "h"), (60, "m")] {
        if seconds.is_multiple_of(unit) {
            return format!("{}{name}", seconds / unit);
        }
    }
    format!("{seconds}s")
}

/// The CTCP replies that carry `lines`, the answer to a query of service
/// verb `verb` (upper case), each a NOTICE body of at most `room` octets
/// (decision mimid-1wgh.357; INVENTED, NOT FROM SPEC):
///
/// ```text
/// reply = %x01 verb SP index "/" total [ "+" ] [ SP text ] %x01
/// ```
///
/// `index` counts from 1 to `total`, the number of replies; `+` says the
/// text goes on in the next reply with nothing between, where a line was
/// cut to fit; `text` is the line as the service says it, `\x01` shown
/// as U+2401, NUL as U+2400 and CR and LF as a space, so that nothing in
/// it ends the reply or the IRC line. No lines is the one reply
/// `verb 0/0`, so an answer always has an end a script can see.
///
/// draft-oakley-irc-ctcp-02 §2 defines one reply's body and nothing
/// about an answer of several, which is what this adds.
fn ctcp_replies(verb: &str, lines: &[String], room: usize) -> Vec<String> {
    let lines: Vec<String> = lines
        .iter()
        .map(|line| one_line(&crate::render::no_ctcp(line)))
        .collect();
    if lines.is_empty() {
        return vec![format!("\x01{verb} 0/0\x01")];
    }
    // The framing's length depends on the digits of `total`, which
    // depends on how the lines are cut, so the cut is redone with one
    // more digit until the two agree; it settles at once in practice.
    let mut digits = 1;
    loop {
        // Two delimiters, the verb, two spaces, index and total at the
        // width of total, the `/` and the `+`.
        let framing = 2 + verb.len() + 2 + 2 * digits + 2;
        let max = room.saturating_sub(framing).max(1);
        let mut pieces: Vec<(&str, bool)> = Vec::new();
        for line in &lines {
            let cut = crate::line::split_text(line, max);
            if cut.is_empty() {
                pieces.push(("", false));
            }
            let last = cut.len().saturating_sub(1);
            pieces.extend(cut.into_iter().enumerate().map(|(i, p)| (p, i != last)));
        }
        let total = pieces.len();
        let width = total.to_string().len();
        if width > digits {
            digits = width;
            continue;
        }
        return pieces
            .into_iter()
            .enumerate()
            .map(|(i, (text, more))| {
                let more = if more { "+" } else { "" };
                let text = if text.is_empty() {
                    String::new()
                } else {
                    format!(" {text}")
                };
                format!("\x01{verb} {}/{total}{more}{text}\x01", i + 1)
            })
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The framing of decision mimid-1wgh.357: counted, cut to the room
    /// with `+` on every piece but a line's last, the pieces giving the
    /// line back, and nothing in a reply that ends it. Oracle: the
    /// grammar written on [`ctcp_replies`], checked by hand.
    #[test]
    fn ctcp_replies_are_counted_cut_and_clean() {
        assert_eq!(ctcp_replies("BURN", &[], 400), ["\x01BURN 0/0\x01"]);
        let lines = vec!["one".to_owned(), String::new(), "three".to_owned()];
        assert_eq!(
            ctcp_replies("STATUS", &lines, 400),
            [
                "\x01STATUS 1/3 one\x01",
                "\x01STATUS 2/3\x01",
                "\x01STATUS 3/3 three\x01"
            ]
        );

        // Hostile text: delimiters, NUL, CR and LF inside a line.
        let lines = vec!["a\x01b\0c\r\nd".to_owned()];
        assert_eq!(
            ctcp_replies("MSGID", &lines, 400),
            ["\x01MSGID 1/1 a\u{2401}b\u{2400}c  d\x01"]
        );

        // A long line, multibyte, is cut on character boundaries to the
        // room; every piece fits, and the pieces join to the line.
        let long = "é".repeat(300) + "end";
        let room = 100;
        let replies = ctcp_replies("HELP", &[long.clone(), "after".to_owned()], room);
        let total = replies.len();
        assert!(total > 2, "{replies:#?}");
        let mut joined = String::new();
        for (i, reply) in replies.iter().enumerate() {
            assert!(reply.len() <= room, "{} > {room}: {reply:?}", reply.len());
            let body = reply
                .strip_prefix('\x01')
                .and_then(|r| r.strip_suffix('\x01'))
                .unwrap();
            assert!(!body.contains(['\x01', '\0', '\r', '\n']), "{body:?}");
            let (head, text) = body
                .strip_prefix("HELP ")
                .and_then(|r| r.split_once(' '))
                .unwrap();
            let more = head.ends_with('+');
            assert_eq!(head.trim_end_matches('+'), format!("{}/{total}", i + 1));
            if i + 1 < total - 1 {
                assert!(more, "every piece of the long line but its last: {reply:?}");
                joined.push_str(text);
            } else if i + 1 == total - 1 {
                assert!(!more, "the long line's last piece: {reply:?}");
                joined.push_str(text);
            } else {
                assert_eq!((more, text), (false, "after"));
            }
        }
        assert_eq!(joined, long);

        // Ten pieces or more widen the count, and the width is charged.
        let lines: Vec<String> = (0..12).map(|i| format!("line {i}")).collect();
        let replies = ctcp_replies("ROOMS", &lines, 30);
        assert!(replies.len() >= 12);
        assert!(replies.iter().all(|r| r.len() <= 30), "{replies:#?}");
        assert!(replies[0].starts_with(&format!("\x01ROOMS 1/{} ", replies.len())));
    }

    #[test]
    fn durations_parse_with_units_and_off() {
        assert_eq!(parse_duration("off"), Some(None));
        assert_eq!(parse_duration("OFF"), Some(None));
        assert_eq!(parse_duration("0"), Some(None));
        assert_eq!(parse_duration("0h"), Some(None));
        assert_eq!(parse_duration("90"), Some(Some(90)));
        assert_eq!(parse_duration("90s"), Some(Some(90)));
        assert_eq!(parse_duration("30m"), Some(Some(1_800)));
        assert_eq!(parse_duration("12h"), Some(Some(43_200)));
        assert_eq!(parse_duration("7d"), Some(Some(604_800)));
        assert_eq!(parse_duration("2W"), Some(Some(1_209_600)));
        assert_eq!(parse_duration("365d"), Some(Some(31_536_000)));
        for bad in [
            "",
            "m",
            "-5",
            "5x",
            "1.5h",
            "366d",
            "99999999999999999999w",
            "5 m",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad:?}");
        }
        assert_eq!(show_duration(90), "90s");
        assert_eq!(show_duration(1_800), "30m");
        assert_eq!(show_duration(1_209_600), "2w");
    }
}
