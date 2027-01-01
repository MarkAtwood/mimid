//! The v1 commands of a registered client (docs/design/agent-frontends.md
//! §4 "Commands in v1", §7; docs/irc-lessons.md "Must do").
//!
//! A write is a store method ([`mimid_agent_store::action`]); the
//! connection then saves, and shows the result when the change comes back
//! from the feed, as every other connection does. A refused write is told
//! as a numeric where IRC has one, else as a server NOTICE.
//!
//! - `JOIN #name`: a room the user is in is shown; the name a pending
//!   invite is shown under accepts it (§7.13); any other name hosts a new
//!   room named `name` (§7.1). `JOIN &invite-<n>` accepts pending invite
//!   `n` (§7.5) and is answered with JOIN and PART of `&invite-<n>`, so
//!   the client closes that window, before the room's own JOIN. `JOIN 0`
//!   leaves every room shown, each as `PART` does (§7.12).
//! - `PART #c [reason]`: leaves the room for good (§7.1). The reason is
//!   shown to the user's other IRC connections of this daemon only: MIMI
//!   carries no reason for a leave, so other members see "no longer in
//!   this room" (§7.16). `PART <nick>` closes the private query with that
//!   user: hidden until the next message (bead mimid-2vcw, option B).
//! - `PRIVMSG #c`: sends the text; `/me` as ACTION text; with a
//!   `+draft/reply` tag naming a message of the room, as a reply to it. To
//!   a nick, a user URI or `user@domain`: the same into the one-to-one room
//!   with that user, opened if there is none (client-survey.md §10 S2); to
//!   [`crate::names::SERVICE_NICK`]: the service ([`crate::service`]).
//! - `TAGMSG #c` (or to the nick of a query) with `+draft/react` or `+draft/unreact` and
//!   `+draft/reply` reacts to a message or takes the reaction back
//!   (§7.27); any other TAGMSG is dropped.
//! - `REDACT <target> <msgid>` (draft/message-redaction, §7.36) retracts
//!   the user's own message; anyone else's is `FAIL REDACT
//!   REDACT_FORBIDDEN`.
//! - `CHATHISTORY` ([`crate::history`]), `MARKREAD` ([`crate::markread`])
//!   and `WEBPUSH` ([`crate::webpush`]), `METADATA` (draft/metadata-2,
//!   read only: `display-name` for a user and a channel, and
//!   `identity`, whose value meshIRCd shapes) and `MIMID` (the
//!   service's commands as a raw verb).
//! - `+reply` is read where `+draft/reply` is absent.
//! - `NOTICE` is never answered with an error (docs/irc-lessons.md
//!   "NOTICE"); to a channel it is sent as a plain message.
//! - `MODE #c` and `MODE #c b|e|I` are queries, answered 324 (no 329,
//!   §7.15), 367/368, 349, 347, never 482. `+o`, `-o`, `+b`, `-b` change roles and
//!   bans; a ban mask must be `nick` or `nick!*@*`.
//! - `TOPIC #c` reads (332, and 333 when the setter is known; §7.14).
//!   `TOPIC #c :text` sets the room's subject (`Store::set_subject`); the
//!   TOPIC line comes with the room's change. A role without
//!   room-policy-04 `canChangeRoomSubject` gets 482, any other failure a
//!   NOTICE saying why.
//! - `KICK` (a removal from the participant list, as the service's
//!   `remove`; decision mimid-1wgh.182), `INVITE` (nick, user URI or
//!   `user@domain`, §7.15), `NAMES`,
//!   `LIST`, `WHO` (always ends 315), `WHOIS` (always ends 318, 330 giving
//!   the user URI as the account), `ISON`, `USERHOST`,
//!   `AWAY` (305, 306), `MOTD` (422), `PING`, `PONG`, `QUIT`, `CAP`.
//! - `MONITOR` (730, 731, 732, 733, 734; 461 for a missing or empty
//!   target list, `FAIL MONITOR INVALID_PARAMS` for an unknown modifier,
//!   a target that is no nick here or a parameter too many) reports
//!   reachability and not availability ([`crate::monitor`]), and
//!   `SETNAME` is refused with `FAIL SETNAME CANNOT_CHANGE_REALNAME`
//!   (decision mimid-1wgh.146).
//! - `WHOWAS` (314, 312, then 369; 406 then 369 for a nick this run has
//!   not given; always ends 369) says which MIMI user a nick stands for
//!   and since when (decision mimid-1wgh.143).
//! - `ADMIN` (256 to 259, and 402 for a target that is not this server),
//!   `LUSERS` (251 to 255, 265, 266) and `LINKS` (one 364, then 365)
//!   answer from the agent's own facts and name no host, no provider and
//!   no peer (decision mimid-1wgh.142).
//! - `OPER` is 491 and `CONNECT`, `SQUIT`, `KILL` and `WALLOPS` are 481:
//!   mimid knows the five and none can apply to one user with no server
//!   link behind the agent, so each answers the numeric that says so
//!   rather than the 421 that would call the verb unknown (decision
//!   mimid-1wgh.141). A command mimid does not know is still 421.
//! - `REHASH` reads the daemon's configuration file again and answers a
//!   NOTICE for each setting that changed, saying whether it is in use
//!   now or needs a restart, and then 382; a reload that read nothing
//!   gets the NOTICE alone (§7.38). `RESTART` is 481, the one numeric
//!   Modern gives a command it calls optional.

use mimid_agent_core::with_causes;
use mimid_agent_store::action::{ActionError, MemberChanges, Outcome, Role, SendOptions};
use mimid_agent_store::content::{BodyType, mention_link};
use mimid_agent_store::convert::MessageRef;
use mimid_agent_store::record::{Key, RoomStatus};

use crate::conn::{Session, VERSION, Wire, one_line};
use crate::line::{Line, Out, echoed};
use crate::names::{
    Attempt, Held, SERVICE_NICK, SERVICE_USER, fold, is_channel_name, is_nick, is_service_nick,
    parse_user_address, parse_user_uri,
};
use crate::render::server_time;

/// The message a line replies to: `+draft/reply`, or `+reply`, which
/// Goguma sends beside it (goguma 5aa7baa5 `lib/client.dart:1359-1363`).
fn reply_tag(line: &Line) -> Option<&str> {
    line.tag("+draft/reply").or_else(|| line.tag("+reply"))
}

/// The nick `WHOWAS` asks about: its first parameter. Modern gives the
/// command "Parameters: `<nick> [<count>]`", so the nick is the first,
/// not the last as in WHOIS, and one nick, not RFC 2812's comma list
/// (decision mimid-1wgh.143).
fn whowas_nick(line: &Line) -> Option<&str> {
    line.param(0).filter(|nick| !nick.is_empty())
}

/// How `WHOWAS <asked>` is answered: one entry, or none.
///
/// Modern ("WHOWAS message"): "Servers MUST reply with either
/// ERR_WASNOSUCHNICK (406) or a non-empty list of WHOWAS entries, both
/// followed with RPL_ENDOFWHOWAS (369)", and "A WHOWAS entry is a series
/// of numeric messages starting with RPL_WHOWASUSER (314), optionally
/// followed by other numerics relevant to that user, such as ...
/// RPL_WHOISSERVER (312)". The numbers are
/// ~/PROJECT/IETF/specs/ircdocs-modern-numerics.yml; the parameters of
/// each are that document's `RPL_WHOWASUSER (314)`,
/// `RPL_WHOISSERVER (312)`, `RPL_ENDOFWHOWAS (369)` and
/// `ERR_WASNOSUCHNICK (406)`, none of which RFC 2812 gives a `<client>`.
///
/// 314 carries what WHOIS 311 carries: the user URI as the realname, the
/// URI's local part and domain as the hostmask parts, and a literal `*`
/// before the realname, which "does not mean anything". 312's
/// `<server info>` stays a description of the server, as it is in WHOIS,
/// and names in the same breath since when this run has had the nick:
/// INVENTED, NOT FROM SPEC, and not a bare timestamp, which would read
/// as when the user was first met (decision mimid-1wgh.143).
///
/// The found lines name the nick as this run gave it; 406 and the 369
/// after it name the nick as the client spelled it, since there is no
/// other spelling to give. 314's and 312's last parameters go out
/// without a leading `:`, which [`Out::to_wire`] writes only where the
/// value is empty, holds a space or starts with a colon: a trailing
/// parameter is optional when it needs no delimiter, Modern's own ergo
/// example writes 314 that way, and the WHOIS numerics beside this one
/// already do.
fn whowas_lines(server: &str, client: &str, asked: &str, entries: &[WhoWas]) -> Vec<Out> {
    let [first, rest @ ..] = entries else {
        return vec![
            Out::new(
                server,
                "406",
                vec![
                    client.to_owned(),
                    echoed(asked).to_owned(),
                    "There was no such nickname".to_owned(),
                ],
            ),
            Out::new(
                server,
                "369",
                vec![
                    client.to_owned(),
                    echoed(asked).to_owned(),
                    "End of WHOWAS".to_owned(),
                ],
            ),
        ];
    };
    let mut lines = Vec::new();
    for entry in std::iter::once(first).chain(rest) {
        let who = &entry.who;
        lines.push(Out::new(
            server,
            "314",
            vec![
                client.to_owned(),
                who.nick.clone(),
                who.user.clone(),
                who.host.clone(),
                "*".to_owned(),
                who.uri.clone(),
            ],
        ));
        lines.push(Out::new(
            server,
            "312",
            vec![
                client.to_owned(),
                who.nick.clone(),
                server.to_owned(),
                entry.window(),
            ],
        ));
    }
    lines.push(Out::new(
        server,
        "369",
        vec![
            client.to_owned(),
            first.who.nick.clone(),
            "End of WHOWAS".to_owned(),
        ],
    ));
    lines
}

/// One WHOWAS entry: what a nick stood for, and when it did.
struct WhoWas {
    /// How IRC shows the user, under the nick this entry is about.
    who: crate::names::Identity,
    /// When the nick was given, in milliseconds; `None` where the
    /// record predates the history being kept.
    from: Option<u64>,
    /// When it was given up, in milliseconds; `None` while it is still
    /// theirs.
    to: Option<u64>,
}

impl WhoWas {
    /// 312's `<server info>`, which stays a description of the server
    /// and names in the same breath when the nick meant this user:
    /// INVENTED, NOT FROM SPEC, and not a bare timestamp, which would
    /// read as when the user was first met (decision mimid-1wgh.143, as
    /// amended by bead mimid-1wgh.140.8).
    fn window(&self) -> String {
        match (self.from, self.to) {
            (Some(from), Some(to)) => format!(
                "mimid-agent; this nick meant them from {} to {}",
                server_time(from),
                server_time(to)
            ),
            (Some(from), None) => format!(
                "mimid-agent; this nick has meant them since {}",
                server_time(from)
            ),
            // A record written before the history was kept, so the only
            // time there is is this run's.
            (None, Some(to)) => format!(
                "mimid-agent; this nick meant them until {}",
                server_time(to)
            ),
            (None, None) => "mimid-agent; this nick means them".to_owned(),
        }
    }
}

/// 382 RPL_REHASHING's `<config file>` parameter for the file at `path`,
/// in the line this connection would be sent it on: the path, or `*`
/// where the path cannot be written there.
///
/// Modern §"RPL_REHASHING (382)" shapes the line `<client> <config file>
/// :Rehashing`, so the path is a middle parameter: one holding a space
/// would split into two and push `Rehashing` out of place, one holding
/// CR or LF would end the line and inject another, and an empty one or
/// one starting with `:` would be read as the trailing parameter
/// ([`crate::line::is_middle_param`]). A path that fits the grammar can
/// still be long enough to carry the whole line past
/// [`crate::line::MAX_LINE`], where cutting the last parameter would eat
/// `Rehashing` and leave the path. That decision needs the line and not
/// the path alone, the server's name and the client's nick being in it,
/// so it is taken over the built line.
fn config_file_param(server: &str, client: &str, path: &str, with_tags: bool) -> String {
    if !crate::line::is_middle_param(path) {
        return "*".to_owned();
    }
    let out = Out::new(
        server,
        "382",
        vec![client.to_owned(), path.to_owned(), "Rehashing".to_owned()],
    );
    if out.to_wire(with_tags).len() > crate::line::MAX_LINE {
        return "*".to_owned();
    }
    path.to_owned()
}

/// The standard CTCP messages the service answers, which with the
/// service verbs is what it reports for `CLIENTINFO` (`CLIENTINFO
/// <token>{ <token>}`, ircdocs-ctcp.html; [`clientinfo`]).
///
/// One list, so the report cannot name a message
/// [`Session::service_ctcp`] does not handle. Only what it answers: ACTION
/// is not here, because a query of it means nothing and this service
/// sends none of its own.
///
/// FINGER and USERINFO are here although the registry calls both
/// "largely obsolete" (Mark 2026-11-29: "answer FINGER and USERINFO").
/// A nick whose purpose is to be asked things should answer when asked,
/// and §4's silence for an unanswered query is indistinguishable from a
/// client that is not there.
const SERVICE_CTCP: &[&str] = &[
    "CLIENTINFO",
    // Advertised because a client may receive it, which is what
    // CLIENTINFO reports (decision mimid-cr4a).
    "ERRMSG",
    "FINGER",
    "PING",
    "SOURCE",
    "TIME",
    "USERINFO",
    "VERSION",
];

/// The most octets of a failed query echoed back in an ERRMSG, so a
/// long one cannot push the reply past what a line holds. INVENTED, NOT
/// FROM SPEC: no reference here defines ERRMSG at all (decision
/// mimid-cr4a).
const MAX_ERRMSG_QUERY: usize = 80;

/// What a client is told when its CTCP to a peer cannot be carried
/// (decision mimid-cr4a).
///
/// §4's SHOULD is about a client that *receives* an unexpected message;
/// this is mimid declining to relay one, which no reference here speaks
/// to, so the silence it replaced was this front end's own choice and
/// not a SHOULD honoured. A query to the service nick already answers
/// ERRMSG, and a peer target swallowing the same query was the harder
/// asymmetry to defend.
///
/// A NOTICE from the service and not an ERRMSG, because an ERRMSG is a
/// CTCP reply and would purport to come from the peer, who sent nothing:
/// the same rule that stops this agent answering any CTCP on a contact's
/// behalf.
fn goes_nowhere(ctcp: &str, target: &str) -> String {
    let shown: String = crate::render::no_ctcp(ctcp)
        .chars()
        .take(MAX_ERRMSG_QUERY)
        .collect();
    format!(
        "{shown} was not sent to {target}: of the CTCP messages, a MIMI room \
         carries ACTION as text and DCC SEND as an attachment, and nothing else"
    )
}

/// An ERRMSG naming the query that failed and why (decision
/// mimid-cr4a).
///
/// The IRCHelp CTCP specification's form: the failed query followed by
/// explanatory text. `query` came from the client, so it is escaped
/// before going back out -- an unescaped `\x01` in it would close this
/// reply's own delimiters and start a second CTCP inside it -- and
/// truncated at [`MAX_ERRMSG_QUERY`].
fn errmsg(query: &str, why: &str) -> String {
    let shown: String = crate::render::no_ctcp(query)
        .chars()
        .take(MAX_ERRMSG_QUERY)
        .collect();
    format!("ERRMSG {shown} :{why}")
}

/// One line about each CTCP message the service answers, for
/// `CLIENTINFO <verb>`, or `None` for one it does not answer.
///
/// `CLIENTINFO` is "a list of the CTCP messages that this client
/// supports and implements" (ircdocs-ctcp.yaml), and with an argument
/// ircII described the one named. `verb` is already upper case. A
/// service verb is described from the one list, as it is answered
/// (decision mimid-1wgh.357).
fn ctcp_help(verb: &str) -> Option<String> {
    Some(
        match verb {
            "CLIENTINFO" => {
                "CLIENTINFO: with no argument, what this service answers; with one, this"
            }
            "ERRMSG" => "ERRMSG: what a query this service does not answer comes back as",
            "FINGER" => {
                "FINGER: that this nick is a service and not a person, so it has no idle time"
            }
            "PING" => "PING: the parameters back unchanged, timing the round trip to this agent",
            "SOURCE" => "SOURCE: where this agent's source is",
            "TIME" => "TIME: this agent's clock, in UTC",
            "USERINFO" => "USERINFO: what this service is for",
            "VERSION" => "VERSION: this agent's name and version",
            _ => {
                let word = service_verb(verb)?;
                return Some(format!(
                    "{verb}: the service command {word}, as /msg {SERVICE_NICK} help shows it; \
                     each line comes back as {verb} <i>/<n>[+] <text>, + where the line goes \
                     on in the next"
                ));
            }
        }
        .to_owned(),
    )
}

/// The service command `verb` names, in any case, from the one list of
/// them ([`mimid_agent_store::service::VERBS`]).
fn service_verb(verb: &str) -> Option<&'static str> {
    mimid_agent_store::service::VERBS
        .iter()
        .copied()
        .find(|word| word.eq_ignore_ascii_case(verb))
}

/// What `CLIENTINFO` lists: the standard messages the service answers,
/// then every service verb in upper case that is not one of them
/// (`VERSION` is both, and its standard reply answers it), from the two
/// lists, so the report cannot name a message that is not answered
/// (decision mimid-1wgh.357).
fn clientinfo() -> Vec<String> {
    let mut tokens: Vec<String> = SERVICE_CTCP.iter().map(|t| (*t).to_owned()).collect();
    for word in mimid_agent_store::service::VERBS {
        let upper = word.to_ascii_uppercase();
        if !tokens.contains(&upper) {
            tokens.push(upper);
        }
    }
    tokens
}

/// [`clientinfo`], split into as many `CLIENTINFO` reply bodies as the
/// IRC line leaves room for (`room` octets, CTCP delimiters already
/// taken off). Each body starts with `CLIENTINFO`, so every one is a
/// reply of its own; the whole list is too long for one IRC line now
/// that the service verbs are as many as they are (bead
/// mimid-1wgh.138.13). INVENTED, NOT FROM SPEC.
fn clientinfo_lines(room: usize) -> Vec<String> {
    const PREFIX: &str = "CLIENTINFO";
    let mut lines = Vec::new();
    let mut line = PREFIX.to_owned();
    for token in clientinfo() {
        let extra = 1 + token.len();
        if line.len() > PREFIX.len() && line.len() + extra > room {
            lines.push(std::mem::replace(&mut line, format!("{PREFIX} {token}")));
        } else {
            line.push(' ');
            line.push_str(&token);
        }
    }
    lines.push(line);
    lines
}

/// Whether CTCP `ctcp` (without its `\x01`s) is an ACTION.
fn is_action(ctcp: &str) -> bool {
    ctcp.split_once(' ')
        .is_some_and(|(verb, _)| verb.eq_ignore_ascii_case("ACTION"))
}

/// The metadata keys this front end serves for a user, in the order
/// `LIST` answers them (~/PROJECT/IETF/specs/ircv3-metadata.md).
///
/// `display-name` is the IRCv3 registry's user key of that name
/// (ircv3-registry-metadata-keys.yml; bead mimid-i0id.15). `identity`
/// is not a key the registry lists at all: decision mimid-1wgh.157
/// keeps meshIRCd's name rather than inventing a prefixed one, so that
/// one key answers for both servers.
const USER_METADATA_KEYS: [&str; 2] = ["display-name", "identity"];

/// The metadata keys this front end serves for a channel. The registry
/// lists `avatar` beside this one; no room record holds an image
/// (mimid-jzdg).
const CHANNEL_METADATA_KEYS: [&str; 1] = ["display-name"];

/// The `identity` METADATA value of `did` and its `did:key` aliases:
/// the minimal DID document bead mimid-i0id.11 settled on, with an
/// `alsoKnownAs` array when the log publishes any (decision
/// mimid-1wgh.97). The values are JSON-encoded rather than formatted
/// into place because an alias is peer-written text.
///
/// `None` only if a string cannot be JSON-encoded, which it cannot.
fn identity_document(did: &str, did_keys: &[String]) -> Option<String> {
    let did = serde_json::to_string(did).ok()?;
    if did_keys.is_empty() {
        return Some(format!("{{\"id\":{did}}}"));
    }
    let also_known_as = serde_json::to_string(did_keys).ok()?;
    Some(format!("{{\"id\":{did},\"alsoKnownAs\":{also_known_as}}}"))
}

/// The `did:key` aliases of `uri`: the user's own from the state's
/// unsaved `own_did_keys`, a contact's from their person record, in the
/// order the verified log lists them. Empty where there are none.
fn did_keys_of(state: &mimid_agent_store::State, uri: &str) -> Vec<String> {
    if uri == state.user {
        return state.own_did_keys.clone();
    }
    state
        .person_of_user(uri)
        .and_then(|key| state.people().get(key))
        .map(|person| person.did_keys.clone())
        .unwrap_or_default()
}

/// What WHOIS's 320 and METADATA say of the user's own DID outside the
/// agent's process, where it does not cross the socket (decisions
/// mimid-1wgh.286 and mimid-1wgh.301). INVENTED, NOT FROM SPEC.
pub(crate) const OWN_DID_UNKNOWN: &str = "DID not known here: this IRC server runs outside \
     the agent, which keeps your own DID; /msg *mimid identity <your nick> asks the agent";

/// The most users one `WHO <mask>` answers for (bead
/// mimid-1wgh.140.15). A mask walks every channel this connection shows
/// at once, where a channel's own WHO is bounded by that room; Modern
/// allows the cut, since "Servers MAY filter or limit visible users
/// replies arbitrarily".
const MAX_WHO_MATCHES: usize = 200;

/// The most catalogue rooms a `LIST` with no channel names shows, after
/// the channels the user is in, newest `last_met` first. INVENTED, NOT
/// FROM SPEC: decision mimid-1wgh.316.
pub const MAX_LIST_CATALOGUE: usize = 200;

/// What a connection may subscribe to, advertised as the capability's
/// `max-subs` token. The spec bounds neither the list nor a key's
/// length, so both bounds are this front end's.
pub(crate) const MAX_METADATA_SUBS: usize = 20;

/// The longest metadata key name read.
const MAX_METADATA_KEY: usize = 64;

/// Whether `key` is a well-formed metadata key name: "restricted to the
/// ranges `a-z`, `0-9`, and `_./-`", and "The empty string is an
/// invalid value" (~/PROJECT/IETF/specs/ircv3-metadata.md, "Keys and
/// Values"). Upper case is outside those ranges, so `IDENTITY` is a
/// different name and an invalid one, not this key shouted.
fn is_metadata_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_METADATA_KEY
        && key.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '/' | '-')
        })
}

/// What a `METADATA` target names.
#[derive(Clone)]
pub(crate) enum MetaTarget {
    /// A user, by URI, under the nick shown for them. The service is
    /// this with an empty URI: it has a nick and no keys.
    User { uri: String, nick: String },
    /// A channel this connection shows, and the room behind it.
    Channel { name: String, room: Key },
}

impl MetaTarget {
    /// A user, by URI, under `nick`.
    pub(crate) fn user(uri: String, nick: String) -> Self {
        Self::User { uri, nick }
    }

    /// A channel this connection shows, and the room behind it.
    pub(crate) fn channel(name: String, room: Key) -> Self {
        Self::Channel { name, room }
    }

    /// The name a reply names this target by.
    pub(crate) fn shown(&self) -> &str {
        match self {
            Self::User { nick, .. } => nick,
            Self::Channel { name, .. } => name,
        }
    }

    /// The keys a target of this kind can have: the registry's keys are
    /// a user's or a channel's and not both.
    pub(crate) fn keys(&self) -> &'static [&'static str] {
        match self {
            Self::User { .. } => &USER_METADATA_KEYS,
            Self::Channel { .. } => &CHANNEL_METADATA_KEYS,
        }
    }
}

/// Whom a nick or user URI names.
pub(crate) enum Who {
    /// A user, by URI.
    User(String),
    /// The service.
    Service,
    /// Not a nick given here, nor a user URI.
    Unknown,
}

/// Why [`Session::take_out`] took nobody out, or stopped.
#[derive(Debug)]
pub(crate) enum TakeOutError {
    /// No room is shown under that channel name here.
    NoChannel,
    /// This name is not a nick given here, nor a user URI.
    NoNick(String),
    /// The store's, the agent's or the hub's refusal; the users before
    /// the one refused stay taken out.
    Failed(mimid_agent_store::action::ActionError),
}

impl Session {
    /// The user `name` names: a nick given here, or a user URI.
    pub(crate) fn who(&self, name: &str) -> Who {
        if parse_user_uri(name).is_some() {
            return self.named_user(name.to_owned());
        }
        match self.shared.names().user_of(name) {
            Some("") => Who::Service,
            Some(uri) => Who::User(uri.to_owned()),
            None => Who::Unknown,
        }
    }

    /// The user `name` names where a user may be named who has no nick
    /// yet (INVITE, the service's `allow` and `deny`; §7.15): as
    /// [`Session::who`], or `user@domain` for `mimi://domain/u/user`.
    pub(crate) fn who_or_address(&self, name: &str) -> Who {
        match parse_user_address(name) {
            Some(uri) => self.named_user(uri),
            None => self.who(name),
        }
    }

    /// `uri` as a user, unless naming it would mint a nick past the
    /// ceiling on the nicks this run keeps
    /// ([`crate::names::MAX_KEPT_NICKS`]; bead mimid-1wgh.144). This is
    /// the one place a user URI a client typed becomes kept state, so it
    /// is the one place the bound belongs; past it the user is unknown,
    /// which every caller already answers for.
    fn named_user(&self, uri: String) -> Who {
        if self.shared.names().may_name(&uri) {
            Who::User(uri)
        } else {
            Who::Unknown
        }
    }

    /// The key of the message of room `room` shown under `msgid`: its
    /// `senderMsgId` or that of a later version.
    pub(crate) fn message_of_msgid(&self, room: &str, msgid: &str) -> Option<Key> {
        let reference = mimid_agent_store::reference_of(msgid)?;
        self.shared
            .store
            .state()
            .message_of_ref(room, &reference)
            .cloned()
    }

    /// The version of message `key` a reply or reaction from this
    /// connection names, by its reference octets: the latest version this
    /// connection showed (docs/design/agent-frontends.md §7.26), else the
    /// one `msgid` names. The store takes octets that name no version of
    /// the message as its latest version.
    pub(crate) fn version_shown(&self, key: &str, msgid: &str) -> Option<MessageRef> {
        self.shown
            .get(key)
            .and_then(|shown| shown.version)
            .or_else(|| mimid_agent_store::reference_of(msgid))
    }

    /// The room key of `channel`, if this connection shows it.
    pub(crate) fn shown_room(&self, channel: &str) -> Option<Key> {
        let folded = fold(channel);
        self.channels
            .iter()
            .find(|(_, v)| fold(&v.name) == folded)
            .map(|(k, _)| k.clone())
    }

    /// The room `target` names: a channel this connection shows, or the
    /// one-to-one room with the user a nick, user URI or `user@domain`
    /// names, if there is one (a private query).
    pub(crate) fn target_room(&self, target: &str) -> Option<Key> {
        if target.starts_with(['#', '&']) {
            return self.shown_room(target);
        }
        match self.who_or_address(target) {
            Who::User(uri) => self.shared.store.direct_room(&uri),
            _ => None,
        }
    }

    /// A command of a registered client.
    ///
    /// The span carries the verb and nothing else. A parameter is not
    /// recorded here because this arm dispatches `PASS`, whose
    /// parameter is a password; the commands whose target is a nick or
    /// a channel record it on their own spans instead (bead
    /// mimid-604m.10).
    #[tracing::instrument(
        level = "debug",
        name = "irc_command",
        skip_all,
        fields(verb = %line.verb())
    )]
    pub(crate) async fn command(&mut self, line: &Line) {
        match line.verb().as_str() {
            "CAP" => crate::register::cap(self, line),
            // Through the agent, not from the socket: a PONG says the
            // user's next message could have been taken, which is what
            // a keepalive is asked. Every other command here waits for
            // the same lock, so a PING that answered without it was the
            // one line a wedged daemon still got right (decision
            // mimid-1wgh.132). An unregistered connection keeps the
            // plain answer in `register`, so an unauthenticated peer
            // queues nothing behind the agent. Outside the agent's
            // process the agent answers `Ping` after taking the same
            // lock, and while it is down the answer is at once, so the
            // users stay connected (decision mimid-1wgh.267, D7).
            "PING" => {
                self.shared.store.ping().await;
                crate::register::ping(self, line);
            }
            "PONG" => {}
            "PASS" | "USER" => self.numeric("462", &["You may not reregister"]),
            "NICK" => {
                let me = self.me();
                match line.param(0).filter(|nick| !nick.is_empty()) {
                    // The same rule as before registration
                    // (`register::Unregistered`), so a nick is either one
                    // this module could have minted or it is not taken as
                    // one. A valid different nick still gets the fixed
                    // answer below.
                    Some(nick) if !is_nick(nick) => {
                        self.numeric("432", &[echoed(nick), "Erroneous nickname"]);
                    }
                    Some(nick) if nick != me.nick => {
                        self.numeric("432", &[nick, "Nicks are given by mimid: yours is fixed"]);
                    }
                    Some(_) => {}
                    None => self.numeric("431", &["No nickname given"]),
                }
            }
            "QUIT" => {
                let why = line.param(0).unwrap_or("Client quit");
                self.close(&format!("Quit: {why}"));
            }
            "JOIN" => self.join(line).await,
            "PART" => self.part(line).await,
            "PRIVMSG" => self.privmsg(line, false).await,
            "NOTICE" => self.privmsg(line, true).await,
            "TAGMSG" => self.tagmsg(line).await,
            "MODE" => self.mode(line).await,
            "TOPIC" => self.topic(line).await,
            "NAMES" => self.names(line),
            "LIST" => self.list(line),
            "WHO" => self.who_cmd(line),
            "WHOIS" => self.whois(line).await,
            "WHOWAS" => self.whowas(line),
            "ISON" => self.ison(line),
            "USERHOST" => self.userhost(line),
            // The two IRCv3 verbs (class 1 and class 2 of epic
            // mimid-1wgh.140, decision mimid-1wgh.146). Neither reads a
            // credential: both run on a connection that is registered
            // and so already authenticated, and `crate::register`
            // answers 451 before that.
            //
            // MONITOR reports reachability -- whether a nick's user has
            // a client in a group this user shares -- because MIMI
            // defines no presence (`crate::monitor`). It touches the
            // nicks and the records and never the agent, so it is
            // answered while a sync holds the agent, as ISON is.
            "MONITOR" => self.monitor(line),
            "SETNAME" => self.setname(),
            "AWAY" => {
                if line.param(0).is_some_and(|m| !m.is_empty()) {
                    self.numeric("306", &["You have been marked as being away"]);
                } else {
                    self.numeric("305", &["You are no longer marked as being away"]);
                }
            }
            // The three server queries, answered from the agent's own
            // facts (class 1 of epic mimid-1wgh.140, decision
            // mimid-1wgh.142). Each runs on a registered and therefore
            // already authenticated connection, which is why none reads
            // a credential; and none touches the agent or the store, so
            // each is answered while a sync holds the agent.
            "ADMIN" => self.admin(line),
            "VERSION" => self.version(line),
            "LUSERS" => self.lusers(),
            "LINKS" => self.links(),
            "MOTD" => self.numeric("422", &["MOTD File is missing"]),
            "KICK" => self.kick(line).await,
            "INVITE" => self.invite(line).await,
            "CHATHISTORY" => self.chathistory(line),
            "MARKREAD" => self.markread(line).await,
            "WEBPUSH" => self.webpush(line).await,
            // IRCv3 METADATA, in the shapes meshIRCd uses, for the one
            // reserved key it and mimid share (bead mimid-i0id.11).
            // Reading only: in mimid a DID comes from the MLS leaf
            // credential, so there is nothing for a client to assert.
            "METADATA" => self.metadata(line),
            // Mark 2026-11-22: the service's commands as a raw verb too,
            // for `/quote MIMID <command>` and for scripts, dispatching
            // to the same handler as `/msg *mimid <command>`. The service
            // nick stays the documented path, since its NOTICE replies
            // land in a query window a client renders and logs, which
            // `password add` depends on (it shows a secret once).
            "MIMID" => {
                // Both forms a client may send: `MIMID allow bob` as
                // separate parameters, and `MIMID :allow bob` as one
                // trailing parameter.
                let text = line.params.join(" ");
                if text.trim().is_empty() {
                    self.numeric("461", &["MIMID", "Not enough parameters"]);
                } else {
                    self.service(&text).await;
                }
            }
            // RFC 2812 §3.5.2: SQUERY "is used similarly to PRIVMSG.
            // The only difference is that the recipient MUST be a
            // service. This is the only way for a text message to be
            // delivered to a service." mimid has one service, the
            // `*mimid` nick, so this is the RFC's own verb for the
            // surface that `PRIVMSG *mimid` and the `MIMID` verb already
            // carry, and it dispatches to the same handler.
            "SQUERY" => {
                let (Some(target), Some(text)) = (line.param(0), line.param(1)) else {
                    self.numeric("461", &["SQUERY", "Not enough parameters"]);
                    return;
                };
                match self.who_or_address(target) {
                    Who::Service => self.service(text).await,
                    // ERR_NOSUCHSERVICE, RFC 2812 §5.2: "Returned to a
                    // client which is attempting to send a SQUERY to a
                    // service which does not exist." A user is not a
                    // service, so a SQUERY naming one is refused rather
                    // than delivered as a PRIVMSG would be.
                    _ => self.numeric("408", &[target, "No such service"]),
                }
            }
            "SERVLIST" => self.servlist(line),
            "TRACE" => self.trace(line),
            "SUMMON" => self.summon(line).await,
            // Modern's "Obsolete Commands" drops USERS, which listed who
            // was logged in to the host running the IRC daemon. Here
            // that host is the user's own and the only user on it is
            // this one, so there is no list to give; LUSERS already
            // counts the connections. RFC 2812 §5.2 makes the refusal a
            // MUST -- 446 "MUST be returned by any server which doesn't
            // implement it" -- with its text pinned here; Modern defines
            // no numeric, having dropped the command. 421 was the answer
            // before, which is for a command the server does not know
            // (bead mimid-1wgh.140.13).
            "USERS" => self.numeric("446", &["USERS has been disabled"]),
            "STATS" => self.stats(line).await,
            // Modern §"TIME message": "TIME [<server>]", and RFC 2812
            // §5.2's 391 "<server> :<string showing server's local
            // time>". Not a formality here: a message's expiry
            // (`Store::set_message_expiry`) and every timestamp a
            // client renders run off this clock, so a user comparing
            // their own with the agent's has a real question. The
            // string is an ISO-8601 instant in UTC, the same form 003
            // and `server-time` tags use, so the comparison is exact
            // rather than a localised rendering.
            "TIME" => {
                let server = self.shared.server.clone();
                if let Some(target) = line.param(0)
                    && !target.eq_ignore_ascii_case(&server)
                {
                    self.numeric("402", &[target, "No such server"]);
                } else {
                    let now = mimid_agent_store::convert::utc_date(crate::render::now_ms());
                    self.numeric("391", &[&server, &now]);
                }
            }
            "INFO" => self.info(line),
            "HELP" => self.help(line),
            "REDACT" => self.redact(line).await,
            // The five verbs mimid knows and cannot apply: one user, and
            // no server link behind the agent. Each answers the numeric
            // its own reply list in the Modern IRC Client Protocol
            // gives, not 421, which Modern §"ERR_UNKNOWNCOMMAND (421)"
            // defines as a command the server does not know. Decision
            // mimid-1wgh.141 records why WALLOPS's SHOULD under
            // §"Optional Messages" is declined, why OPER is not 464
            // ERR_PASSWDMISMATCH, and why 723 ERR_NOPRIVS fits none of
            // the four: it is for an operator missing one named
            // privilege and takes a `<priv>` mimid would invent.
            //
            // No parameter is read. Comparing OPER's password would put
            // a second authorization boundary here, and the one for IRC
            // is the credential checked before registration ends
            // (`crate::register`); not reading it also keeps a local
            // token mistyped as that password out of every variable. So
            // a bare `OPER` or `WALLOPS` is refused, not answered 461.
            //
            // ERR_NOOPERHOST, Modern §"OPER message" and numerics.yml
            // `ERR_NOOPERHOST`: no operator block exists to match a host
            // against, so 381 RPL_YOUREOPER is never sent.
            "OPER" => self.numeric("491", &["No O-lines for your host"]),
            // ERR_NOPRIVILEGES, Modern §"CONNECT message", §"SQUIT
            // message", §"KILL message", §"WALLOPS message" and
            // numerics.yml `ERR_NOPRIVILEGES`. CONNECT and SQUIT act on
            // a server link. KILL closes another client's connection,
            // and the user's own other devices go through the service's
            // `forget-device` (`crate::service`) instead. WALLOPS
            // reaches every user who set mode `w`, and this user's own
            // notices already come from the service nick.
            "CONNECT" | "SQUIT" | "KILL" | "WALLOPS" => {
                self.numeric("481", &["Permission Denied- You're not an IRC operator"]);
            }
            // The one operator verb whose operation a personal daemon
            // has: mimid-agent is started from a configuration file and
            // can read it again (class 3 of epic mimid-1wgh.140, §7.38).
            //
            // Why this one is not 481 like the five above. There is one
            // user, that user runs this daemon, and asking it to re-read
            // its own file escalates nothing. Modern §"RPL_REHASHING
            // (382)" sends 382 to "an operator which has just
            // successfully issued a REHASH command", and mimid has no
            // operator state at all -- no OPER that grants it, no user
            // mode `o`, no 381 -- so sending 382 treats the single
            // authenticated user as the operator for this one verb. That
            // is a deviation from the numeric's prose, and §7.38 records
            // it.
            //
            // It is also why nothing on this path answers 481, which
            // Modern §"ERR_NOPRIVILEGES (481)" defines as "the command
            // failed because the user is not an IRC operator". Modern
            // lets that numeric's text vary, not its condition, so 481
            // for a REHASH this daemon cannot carry out would tell the
            // same client it is not an operator that a readable file
            // tells it is one. A REHASH that read nothing gets a NOTICE
            // and no 382.
            //
            // No credential is read here, and adding one would be a
            // second authorization boundary: `Session::command` runs
            // only after registration, and until then `crate::register`
            // answers 451. What ended registration was the credential
            // check; which rule applies is the daemon's, not this verb's.
            "REHASH" => self.rehash(line).await,
            // ERR_NOPRIVILEGES, Modern §"RESTART message", which lists
            // 481 as its only numeric and makes the command itself
            // optional: "it may be viewed as a risk to allow arbitrary
            // people to connect to a server as an operator and execute
            // this command, causing (at least) a disruption to service".
            // mimid declines it on that sentence: a daemon that restarts
            // on a client's word fights whatever supervises it, and the
            // operator who wants a restart has their service manager.
            // The text of the last parameter may vary, so the refusal
            // says which refusal it is. REHASH carries no such
            // optionality sentence, which is where the two verbs part.
            "RESTART" => {
                self.numeric("481", &["mimid-agent does not restart itself"]);
            }
            other => self.numeric("421", &[echoed(other), "Unknown command"]),
        }
    }

    /// SERVLIST: the one service, `*mimid`, if the mask and type name it.
    ///
    /// RFC 2812 §3.5.1, with the reply formats of §5.2: RPL_SERVLIST is
    /// `<name> <server> <mask> <type> <hopcount> <info>` and
    /// RPL_SERVLISTEND is `<mask> <type> :End of service listing`, so both
    /// echo the mask and type back. Hopcount is 0: the service is this
    /// agent, not something reached through it.
    ///
    /// A mask matches as `*` or the name itself and not as a
    /// glob. With one service a partial wildcard could only hide
    /// or show that one, so there is nothing for a glob to
    /// filter and none is written.
    fn servlist(&mut self, line: &Line) {
        let mask = line.param(0).unwrap_or("*");
        let kind = line.param(1).unwrap_or("0");
        if (mask == "*" || is_service_nick(mask)) && kind == "0" {
            let server = self.shared.server.clone();
            self.numeric(
                "234",
                &[SERVICE_NICK, &server, mask, kind, "0", "the mimid service"],
            );
        }
        self.numeric("235", &[mask, kind, "End of service listing"]);
    }

    /// TRACE: this connection and the service nick.
    ///
    /// RFC 2812 §3.4.8, with the reply formats of §5.2. A leaf server's
    /// TRACE lists what is attached to it, and here that is this
    /// connection (205 `User <class> <nick>`) and the service nick (207
    /// `Service <class> <name> <type> <active type>`), ended by 262
    /// `<server name> <version & debug level> :End of TRACE`. 262 is in
    /// that RFC and not in Modern's numerics, which is why it is cited
    /// there.
    ///
    /// The class is 0 throughout: mimid defines no connection
    /// classes, and 0 is a value rather than an invention of a
    /// name the formats have no room for.
    ///
    /// NO RPL_TRACESERVER FOR THE PROVIDER, though it is what is
    /// upstream. 206's format is `Serv <class> <int>S <int>C <server>
    /// <nick!user|*!*>@<host|server> V<protocol version>`, and a MIMI
    /// provider has no server or client
    /// counts and no IRC protocol version, so filling it would
    /// describe a server link that does not exist. Where the
    /// carrier points belongs in STATS, whose letters are
    /// server-defined (bead mimid-1wgh.138.1).
    ///
    /// The other registered connections are not listed either.
    /// 205 carries a class and a nick, every connection here is
    /// this one user, so the lines would be identical; LUSERS
    /// counts them.
    fn trace(&mut self, line: &Line) {
        let server = self.shared.server.clone();
        match line.param(0) {
            // ERR_NOSUCHSERVER, §5.2 "<server name> :No such
            // server": there is one, this agent.
            Some(target) if !target.eq_ignore_ascii_case(&server) => {
                self.numeric("402", &[target, "No such server"]);
            }
            _ => {
                let nick = self.me().nick;
                self.numeric("205", &["User", "0", &nick]);
                self.numeric("207", &["Service", "0", SERVICE_NICK, "0", "0"]);
                self.numeric("262", &[&server, VERSION, "End of TRACE"]);
            }
        }
    }

    /// STATS: `m` (commands), `u` (uptime) and `a` (the agent's state).
    ///
    /// Modern §"STATS message": `STATS <query> [<server>]`, where the
    /// query "may be given by any single letter which is only checked by
    /// the destination server". Every reply ends in 219 RPL_ENDOFSTATS,
    /// `<stats letter> :End of STATS report` (RFC 2812 §5.2), and a letter this agent
    /// has nothing for is that line alone: an empty report is a
    /// valid reply, and 421 is for a command the server does not
    /// know.
    ///
    /// `m` AND `u`, and the formats decide which others. Modern's
    /// conventional letters are c, h, i, k, l, m, o, u and y.
    /// `l` wants RPL_STATSLINKINFO's `<sendq> <sent messages> <sent
    /// Kbytes> <received messages> <received Kbytes>`, and
    /// sendq is not measurable here: a connection writes into a
    /// channel with no readable depth, so the field could only
    /// be filled with a number nothing measured. The rest
    /// describe a server link, a connection class or an operator
    /// block, none of which exist here.
    ///
    /// The agent's own state goes under the letter `a`, whose
    /// lines are 249 RPL_STATSDEBUG (Mark 2026-11-29, bead
    /// mimid-ea57). The letter is INVENTED, NOT FROM SPEC, which
    /// Modern permits: a query "may be given by any single letter
    /// which is only checked by the destination server". 249 is
    /// what ircd-hybrid, charybdis and solanum emit for free
    /// stats text, and ircdocs-numerics.yaml attests the name and
    /// its Hybrid origin, so it is not written from memory --
    /// what that file does not give it is a format, and for a
    /// free-text numeric there is none to give. It marks 249
    /// `conflict: true` against RPL_STATSULINE, an entry it
    /// comments "Extension to RFC1459?" and which nothing
    /// emits.
    async fn stats(&mut self, line: &Line) {
        let Some(query) = line.param(0).map(str::to_owned) else {
            self.numeric("461", &["STATS", "Not enough parameters"]);
            return;
        };
        let server = self.shared.server.clone();
        if let Some(target) = line.param(1)
            && !target.eq_ignore_ascii_case(&server)
        {
            self.numeric("402", &[target, "No such server"]);
            return;
        }
        if query == "m" {
            // RPL_STATSCOMMANDS, RFC 2812 §5.2: "<command>
            // <count> <byte count> <remote count>". The remote
            // count is 0 and that is a measurement, not a
            // filler: no command here arrived from another
            // server, there being none.
            for (verb, count, bytes) in self.shared.command_counts() {
                let (count, bytes) = (count.to_string(), bytes.to_string());
                self.numeric("212", &[&verb, &count, &bytes, "0"]);
            }
        }
        if query == "u" {
            // RPL_STATSUPTIME, RFC 2812 §5.2: ":Server Up %d
            // days %d:%02d:%02d", one trailing parameter.
            let secs = crate::render::now_ms().saturating_sub(self.shared.started_ms) / 1000;
            let text = format!(
                "Server Up {} days {}:{:02}:{:02}",
                secs / 86_400,
                (secs % 86_400) / 3_600,
                (secs % 3_600) / 60,
                secs % 60
            );
            self.numeric("242", &[&text]);
        }
        if query == "a" {
            let mut lines = self.agent_state();
            // The outbox and the groups out of sync, which are
            // the agent's and not in the records (bead
            // mimid-1wgh.138.6): the `status` service command's
            // lines, read without the agent's lock.
            lines.extend(self.shared.store.status().await);
            for line in lines {
                // A reason or a room URI is not bounded.
                self.numeric_cut("249", &[&line]);
            }
        }
        self.numeric("219", &[&query, "End of STATS report"]);
    }

    /// INFO: what this agent is, for someone who found it with a stock
    /// client.
    ///
    /// Modern §"INFO message" and RFC 2812 §5.2's 371 `:<string>` then 374
    /// `:End of INFO list`. The discovery path for
    /// someone who pointed a stock client at this and found a
    /// server that is not one: what it is, what the nicks and
    /// channels are, that only this user connects, and where the
    /// commands IRC has no verb for live.
    fn info(&mut self, line: &Line) {
        let server = self.shared.server.clone();
        if let Some(target) = line.param(0)
            && !target.eq_ignore_ascii_case(&server)
        {
            self.numeric("402", &[target, "No such server"]);
            return;
        }
        let lines = [
            format!("mimid {VERSION}: an agent for IETF MIMI over MLS, not an IRC network."),
            "Channels are MIMI rooms and nicks are the identities in them.".to_owned(),
            "Only this user connects here, from as many clients as they like. Every other nick is a contact this agent renders, and cannot connect."
                .to_owned(),
            format!(
                "What IRC has no verb for is at the {SERVICE_NICK} nick: /msg {SERVICE_NICK} help"
            ),
        ];
        for text in &lines {
            self.numeric("371", &[text]);
        }
        self.numeric("374", &["End of INFO list"]);
    }

    /// HELP: the service commands' help, whole or for one command.
    ///
    /// Modern §"HELP message": `HELP [<subject>]`, and a server
    /// MUST reply either with a single 524 or with one 704, then
    /// any number of 705, then one 706, where 704 "SHOULD be
    /// some sort of title". All three numerics are Modern's and
    /// appear in no RFC, so a reader checking them against RFC
    /// 2812 will not find them.
    ///
    /// The subject is a service command. Those are what this
    /// agent has to document: IRC's own verbs a client already
    /// explains, and nothing else would lead someone who typed
    /// /help to a service surface of twenty-odd commands they
    /// had no way to discover. The text is `crate::service`'s
    /// HELP, so `/help` and `/msg *mimid help` cannot drift.
    fn help(&mut self, line: &Line) {
        let subject = line.param(0).unwrap_or("").to_owned();
        let whole = subject.is_empty() || subject.eq_ignore_ascii_case(SERVICE_NICK);
        let mut taking = false;
        let shown: Vec<&str> = if whole {
            crate::service::HELP.to_vec()
        } else {
            crate::service::HELP
                .iter()
                .filter(|text| {
                    match text.len() - text.trim_start().len() {
                        // A command's own line, named by its
                        // first word.
                        2 => {
                            taking = text
                                .split_whitespace()
                                .next()
                                .is_some_and(|word| word.eq_ignore_ascii_case(&subject));
                            taking
                        }
                        // Its continuation, indented deeper.
                        deeper if deeper > 2 => taking,
                        // A heading or prose, which ends a run.
                        _ => {
                            taking = false;
                            false
                        }
                    }
                })
                .copied()
                .collect()
        };
        let name = if subject.is_empty() {
            SERVICE_NICK.to_owned()
        } else {
            subject
        };
        if shown.is_empty() {
            self.numeric("524", &[&name, "No help available on this topic"]);
        } else {
            let title = if whole {
                "mimid service commands".to_owned()
            } else {
                format!("the {name} service command")
            };
            self.numeric("704", &[&name, &title]);
            for text in &shown {
                self.numeric("705", &[&name, text]);
            }
            self.numeric("706", &[&name, "End of /HELP"]);
        }
    }

    async fn join(&mut self, line: &Line) {
        let Some(targets) = line.param(0) else {
            self.numeric("461", &["JOIN", "Not enough parameters"]);
            return;
        };
        if targets == "0" {
            // §7.12: leave every room this connection shows, each as PART
            // does (§7.1).
            let keys: Vec<Key> = self.channels.keys().cloned().collect();
            for key in keys {
                self.part_room(&key, "left every room").await;
            }
            return;
        }
        for target in targets.split(',').filter(|t| !t.is_empty()) {
            self.join_one(target).await;
        }
    }

    async fn join_one(&mut self, target: &str) {
        if let Some(number) = target.strip_prefix("&invite-") {
            let Ok(number) = number.parse::<u64>() else {
                self.numeric("403", &[target, "No such invite"]);
                return;
            };
            if self.accept(number, target).await {
                // irssi keeps a window for every JOIN it sent until the
                // server answers it under the same name; without this the
                // user types into a dead `&invite-<n>` (§7.13;
                // docs/irc-lessons.md "Answer a JOIN under the name it
                // asked for").
                let me = self.me();
                let out = crate::render::join_line(
                    &me,
                    target,
                    self.caps.extended_join,
                    self.caps.account_tag,
                );
                self.send(&out);
                self.part_own(target, "accepted");
            }
            return;
        }
        if self.shown_room(target).is_some() {
            return;
        }
        let known = self.shared.names().room_of(target).cloned();
        if let Some(key) = known {
            // Shown by another connection's change before this one's.
            self.show_room(&key);
            return;
        }
        // §7.13: the name of a pending invite accepts it, rather than
        // hosting a new room (§7.1); the room's JOIN follows when it
        // arrives.
        let held = self.shared.names().held(target);
        match held {
            Some(Held::Invite(number)) => {
                self.accept(number, target).await;
                return;
            }
            Some(Held::Joining) => return,
            // docs/design/room-catalogue.md §6.1 JOIN; decision
            // mimid-1wgh.317: a catalogue room's name joins it at once.
            Some(Held::Catalogue(uri)) => {
                self.join_catalogue(target, &uri).await;
                return;
            }
            // Decision mimid-1wgh.367: the name of a room the user left
            // asks to go back into it first.
            Some(Held::Left(uri)) => {
                self.join_left(target, &uri).await;
                return;
            }
            None => {}
        }
        if !is_channel_name(target) {
            self.numeric(
                "403",
                &[
                    target,
                    "No such channel: a new channel's name is # and letters, digits, '_', '.' and '-'",
                ],
            );
            return;
        }
        // A room left with no name held for it (left before names were
        // held, or its name was taken): the new room is not that one, and
        // the answer says so (decision mimid-1wgh.367).
        let left = crate::names::left_room_named(&self.shared.store.state(), target);
        if let Some(uri) = left {
            self.server_notice_cut(&format!(
                "mimid: hosting a new room {target}; {uri}, a room you left with that name, is \
                 another room, still listed under its URI (/msg *mimid rooms; join <uri> asks \
                 to go back)"
            ));
        }
        self.host(target).await;
    }

    /// Hosts a new room named after channel name `target` (§7.1: JOIN of
    /// a name that is not one of the user's rooms hosts a new room with
    /// that name). Its JOIN comes when the room is recorded.
    async fn host(&mut self, target: &str) {
        let store = self.store();
        let name = &target[1..];
        match store.create_room(store.new_key(), name, &[]).await {
            Ok(_) => self.save().await,
            Err(error) => {
                self.numeric(
                    "403",
                    &[
                        target,
                        &one_line(&format!("Cannot host the room: {}", with_causes(&error))),
                    ],
                );
            }
        }
    }

    /// Whether room `uri`'s record is `Leaving`: the user asked to leave
    /// and the hub's removing Commit has not been read (bead
    /// mimid-1wgh.138.28).
    fn leave_in_progress(&self, uri: &str) -> bool {
        let state = self.shared.store.state();
        state
            .room_of_uri(uri)
            .and_then(|key| state.rooms().get(key))
            .is_some_and(|room| room.status == RoomStatus::Leaving)
    }

    /// Tells the user that JOIN of `target`, the channel of `uri`, has to
    /// wait for the leave to finish: a NOTICE and 403, with no join
    /// attempted (bead mimid-1wgh.138.28). The name stays held, so a later
    /// JOIN of it takes decision mimid-1wgh.367's rejoin path.
    fn leave_in_progress_answer(&mut self, target: &str, uri: &str) {
        self.server_notice(&format!(
            "mimid: {uri}: the leave is still going through; try again with JOIN {target} in a moment"
        ));
        self.numeric(
            "403",
            &[
                target,
                &one_line(&format!(
                    "Cannot join {uri}: the leave is still going through; try again in a moment"
                )),
            ],
        );
    }

    /// Asks to go back into room `uri`, which the user left and which
    /// `target` was its channel name (decision mimid-1wgh.367), by
    /// external Commit, as the service's `join` does
    /// ([`mimid_agent_store::Store::join_catalogue_room`]): a kicked user,
    /// still a participant, comes back (room-policy-04 §2.1; decision
    /// mimid-1wgh.364), and so does anyone if the room is open. The
    /// room's JOIN comes when it arrives, under `target`.
    ///
    /// While the room's record is still `Leaving`, no join is attempted:
    /// the user gets a NOTICE and 403 saying to try again once the leave
    /// has gone through (bead mimid-1wgh.138.28). The name stays held.
    ///
    /// If the hub or the room's policy refuses (the user was removed or
    /// banned, or left a room that is not open), the name is given up and
    /// a new room is hosted under it, as JOIN of any other name does,
    /// after a NOTICE that says so and names the old room. Any other
    /// failure is 403, and the name stays held for the old room.
    async fn join_left(&mut self, target: &str, uri: &str) {
        if self.leave_in_progress(uri) {
            self.leave_in_progress_answer(target, uri);
            return;
        }
        self.shared.names().joining_catalogue(uri, Attempt::Started);
        let store = self.store();
        match store.join_catalogue_room(uri).await {
            Ok(room) => {
                self.server_notice(&format!(
                    "mimid: joining {room}: {}; {target} follows once the room arrives",
                    mimid_agent_store::service::catalogue::JOIN_SEEN
                ));
                self.save().await;
            }
            // A leave that began while the join was being asked about:
            // still no second join (bead mimid-1wgh.138.28).
            Err(_) if self.leave_in_progress(uri) => {
                self.shared.names().joining_catalogue(uri, Attempt::Failed);
                self.leave_in_progress_answer(target, uri);
            }
            Err(error) if error.refused_by_hub_or_policy() => {
                {
                    // The state before the names (crate::locks).
                    let mut state = self.shared.store.state();
                    let mut names = self.shared.names();
                    names.joining_catalogue(uri, Attempt::Failed);
                    names.release_left(&mut state, uri);
                }
                self.server_notice_cut(&format!(
                    "mimid: hosting a new room {target}: {uri}, the room it was, did not let you \
                     back in, and is still listed under its URI (/msg *mimid rooms)"
                ));
                self.server_notice_cut(&format!(
                    "mimid: {}; {}",
                    with_causes(&error),
                    mimid_agent_store::service::catalogue::JOIN_REFUSED
                ));
                self.host(target).await;
            }
            Err(error) => {
                self.shared.names().joining_catalogue(uri, Attempt::Failed);
                self.numeric(
                    "403",
                    &[
                        target,
                        &one_line(&format!(
                            "Cannot join {uri}, the room you left: {}; JOIN another name to \
                             host a new room",
                            with_causes(&error)
                        )),
                    ],
                );
            }
        }
    }

    /// Joins catalogue room `uri`, which the user sent JOIN for as
    /// `target`, by external Commit, with no question first
    /// (docs/design/room-catalogue.md §5.3, §6.1; decision
    /// mimid-1wgh.317). The room's JOIN comes when the room arrives,
    /// under the name the catalogue held; a NOTICE says now what joining
    /// revealed. The hub's refusal, or a room whose policy does not let
    /// the user in, is 473 ERR_INVITEONLYCHAN with why; any other
    /// failure 403 (decision mimid-1wgh.343 item 7), alike in process and
    /// over the front-end socket (decision mimid-1wgh.348).
    async fn join_catalogue(&mut self, target: &str, uri: &str) {
        self.shared.names().joining_catalogue(uri, Attempt::Started);
        let store = self.store();
        match store.join_catalogue_room(uri).await {
            Ok(room) => {
                self.server_notice(&format!(
                    "mimid: joining {room}: {}; {target} follows once the room arrives",
                    mimid_agent_store::service::catalogue::JOIN_SEEN
                ));
                self.save().await;
            }
            Err(error) => {
                self.shared.names().joining_catalogue(uri, Attempt::Failed);
                if error.refused_by_hub_or_policy() {
                    self.numeric(
                        "473",
                        &[
                            target,
                            &one_line(&format!(
                                "Cannot join channel (+i): {}; {}",
                                with_causes(&error),
                                mimid_agent_store::service::catalogue::JOIN_REFUSED
                            )),
                        ],
                    );
                } else {
                    self.numeric(
                        "403",
                        &[
                            target,
                            &one_line(&format!("Cannot join: {}", with_causes(&error))),
                        ],
                    );
                }
            }
        }
    }

    /// Accepts pending invite `number`, which the user sent JOIN for as
    /// `target`; whether it was accepted. The room's JOIN comes when the
    /// room arrives, under the name the invite held, if any (§7.13).
    async fn accept(&mut self, number: u64, target: &str) -> bool {
        self.shared.names().accepting(number, Attempt::Started);
        let room = self
            .shared
            .store
            .state()
            .invites
            .iter()
            .find(|i| i.number == number)
            .and_then(|i| i.room.clone());
        if let Some(room) = room
            && !target.starts_with("&invite-")
        {
            self.accepted_names.insert(room, target.to_owned());
        }
        let store = self.store();
        match store.accept_invite(number).await {
            Ok(uri) => {
                self.server_notice(&format!(
                    "mimid: joining {uri}; its channel follows once the room arrives"
                ));
                self.save().await;
                true
            }
            Err(error) => {
                self.shared.names().accepting(number, Attempt::Failed);
                // Outside the agent's process "no such invite" would be
                // a claim about an invite the agent was not asked about
                // (decision mimid-1wgh.301).
                let why = if matches!(error, ActionError::Remote(_)) {
                    "Cannot join"
                } else {
                    "No such invite"
                };
                self.numeric(
                    "403",
                    &[
                        target,
                        &one_line(&format!("{why}: {}", with_causes(&error))),
                    ],
                );
                false
            }
        }
    }

    async fn part(&mut self, line: &Line) {
        let Some(targets) = line.param(0) else {
            self.numeric("461", &["PART", "Not enough parameters"]);
            return;
        };
        let reason = line.param(1).unwrap_or("left the room").to_owned();
        for target in targets.split(',').filter(|t| !t.is_empty()) {
            if !target.starts_with(['#', '&']) {
                self.close_query(target).await;
                continue;
            }
            let Some(key) = self.shown_room(target) else {
                self.numeric("442", &[target, "You're not on that channel"]);
                continue;
            };
            self.part_room(&key, &reason).await;
        }
    }

    /// Whether the record of room `key` lets the user send to it
    /// (`Room::may_send`); true for a room the store does not hold, which
    /// the send then finds.
    fn may_send(&self, key: &str) -> bool {
        let user = self.shared.store.user().to_owned();
        self.shared
            .store
            .state()
            .rooms()
            .get(key)
            .is_none_or(|room| room.may_send(&user))
    }

    /// `PART <nick>`: closes the private query with that user (bead
    /// mimid-2vcw, option B; docs/design/agent-frontends.md §7.32). A
    /// one-to-one room cannot be left (room-policy-04 §5), so it is only
    /// hidden here: chathistory `TARGETS` leaves it out until a message
    /// newer than the close, and the user's devices stay in it. The
    /// next message, either way, opens it again. Answered with a server
    /// NOTICE.
    async fn close_query(&mut self, target: &str) {
        let Some(key) = self.target_room(target) else {
            self.server_notice(&format!("mimid: there is no private query with {target}"));
            return;
        };
        let at = crate::render::now_ms();
        {
            let mut state = self.shared.store.state();
            if let Some(room) = state.room_mut(&key) {
                self.shared.names().set_hidden_at(room, at);
            }
        }
        self.save().await;
        self.server_notice(&format!(
            "mimid: the query with {target} is closed here; their next message opens it again"
        ));
    }

    /// Leaves room `key`, shown by this connection, for good (§7.1): PART
    /// from the user's own hostmask with `reason`, or a NOTICE if leaving
    /// fails.
    async fn part_room(&mut self, key: &str, reason: &str) {
        let store = self.store();
        // Before the leave, so that the other connections have it when
        // the change reaches them.
        self.shared.set_part_reason(key, Some(reason));
        match store.leave(key).await {
            // Queued (bead mimid-7n7n.26): the PART comes, with the
            // reason kept above, when the room's record is leaving, at
            // the sync after the agent has sent the leave.
            Ok(Outcome::Queued) => {
                let channel = self
                    .channels
                    .get(key)
                    .map_or_else(|| key.to_owned(), |view| view.name.clone());
                self.tell_if_change_queued(&format!("your leaving {channel}"), Outcome::Queued);
                self.save().await;
            }
            Ok(_) => {
                if let Some(view) = self.channels.remove(key) {
                    self.part_own(&view.name, reason);
                }
                self.save().await;
            }
            Err(error) => {
                self.shared.set_part_reason(key, None);
                let channel = self
                    .channels
                    .get(key)
                    .map_or_else(|| key.to_owned(), |view| view.name.clone());
                self.server_notice(&format!(
                    "mimid: leaving {channel} failed: {}",
                    with_causes(&error)
                ));
            }
        }
    }

    #[tracing::instrument(
        level = "debug",
        name = "irc_privmsg",
        skip_all,
        fields(target = line.param(0).unwrap_or(""), notice = notice)
    )]
    async fn privmsg(&mut self, line: &Line, notice: bool) {
        let (Some(target), Some(text)) = (line.param(0), line.param(1)) else {
            if !notice {
                if line.params.is_empty() {
                    self.numeric("411", &["No recipient given (PRIVMSG)"]);
                } else {
                    self.numeric("412", &["No text to send"]);
                }
            }
            return;
        };
        if text.is_empty() {
            if !notice {
                self.numeric("412", &["No text to send"]);
            }
            return;
        }
        if target.contains(',') {
            if !notice {
                self.numeric(
                    "407",
                    &[target, "Too many recipients: one target per message"],
                );
            }
            return;
        }
        let ctcp = text
            .strip_prefix('\x01')
            .map(|t| t.strip_suffix('\x01').unwrap_or(t));
        let room = if target.starts_with(['#', '&']) {
            let Some(key) = self.shown_room(target) else {
                if !notice {
                    self.numeric("403", &[target, "No such channel"]);
                }
                return;
            };
            Some(key)
        } else {
            None
        };
        // A private query (docs/design/client-survey.md §10 S2): the
        // one-to-one room with the user, opened if there is none.
        let room = match (room, self.who_or_address(target)) {
            (Some(key), _) => key,
            (None, Who::User(uri))
                if ctcp.is_none_or(|c| is_action(c) || crate::dcc::parse_send(c).is_some()) =>
            {
                match self.direct_for(&uri).await {
                    Ok(key) => key,
                    Err(error) => {
                        if !notice {
                            self.numeric(
                                "404",
                                &[
                                    target,
                                    &one_line(&format!("Cannot send: {}", with_causes(&error))),
                                ],
                            );
                        }
                        return;
                    }
                }
            }
            (None, Who::Service) => {
                if notice {
                    return;
                }
                match ctcp {
                    Some(ctcp) => self.ctcp_to_service(ctcp).await,
                    None => self.service(text).await,
                }
                return;
            }
            // Other CTCP to a user never reaches them, and the user who
            // sent it is told so rather than left to guess (decision
            // mimid-cr4a). No room is opened for it either: a query
            // nothing can carry is not a reason to host a room.
            (None, Who::User(_)) => {
                if !notice && let Some(ctcp) = ctcp {
                    self.ctcp_goes_nowhere(ctcp, target);
                }
                return;
            }
            (None, Who::Unknown) => {
                if !notice {
                    self.numeric("401", &[target, "No such nick/channel"]);
                }
                return;
            }
        };
        let key = room;
        // A user whose role lacks canSendMessage (room-policy-04 §8.3) is
        // told now, not after the message waited in the outbox for the
        // hub's refusal (decision mimid-1wgh.203 item 4).
        if !self.may_send(&key) {
            if !notice {
                self.numeric(
                    "404",
                    &[
                        target,
                        "Cannot send to channel: your role in this room may not send messages (canSendMessage)",
                    ],
                );
            }
            return;
        }
        // A client's own DCC SEND becomes an attachment of this room
        // (bead mimid-mfl7), handled here rather than through the text
        // below because it ends in a file and not a line.
        if !notice
            && let Some(ctcp) = ctcp
            && let Some(send) = crate::dcc::parse_send(ctcp)
        {
            self.take_dcc_send(&key, send).await;
            return;
        }
        let text = match ctcp {
            None => text.to_owned(),
            Some(ctcp) => match ctcp.split_once(' ') {
                Some((verb, rest)) if verb.eq_ignore_ascii_case("ACTION") && !notice => {
                    format!("/me {rest}")
                }
                // Other CTCP never reaches a peer, and a query is
                // answered to the client that asked (decision
                // mimid-cr4a). A NOTICE is not: it is a reply already,
                // and answering one would make a loop.
                _ => {
                    if !notice {
                        self.ctcp_goes_nowhere(ctcp, target);
                    }
                    return;
                }
            },
        };
        let store = self.store();
        let message_key = store.new_key();
        self.own_sends.insert(message_key.clone());
        let mut options = SendOptions::new();
        // +draft/reply names the msgid (senderMsgId) of a message of
        // this room; one not stored here is sent as a plain message. IRC
        // has no topics: a reply stays in its target's MIMI topic (the
        // default, Topic::OfReply; decision mimid-1wgh.212), and a plain
        // line is in none.
        if let Some(msgid) = reply_tag(line)
            && let Some(target) = self.message_of_msgid(&key, msgid)
        {
            options.in_reply_to_version = self.version_shown(&target, msgid);
            options.in_reply_to = Some(target);
        }
        match store
            .send_message(message_key.clone(), &key, &text, &[], &options)
            .await
        {
            // Queued is not failed: no 404, which would have the user
            // send it again (bead mimid-7n7n.19).
            Ok(sent) => {
                self.tell_if_queued(target, &sent);
                self.save().await;
            }
            Err(error) => {
                self.own_sends.remove(&message_key);
                if !notice {
                    self.numeric(
                        "404",
                        &[
                            target,
                            &one_line(&format!("Cannot send: {}", with_causes(&error))),
                        ],
                    );
                }
            }
        }
    }

    /// `REDACT <target> <msgid> [reason]` (draft/message-redaction): the
    /// user's own message is retracted (`Store::retract`; MIMI carries no
    /// reason, so the reason goes nowhere); the REDACT line comes with the
    /// change, to every connection. Someone else's message is
    /// `REDACT_FORBIDDEN`: in MIMI only the sender retracts
    /// (mimi-content-10 §9.3).
    async fn redact(&mut self, line: &Line) {
        let fail = |session: &mut Self, params: Vec<String>| {
            let server = session.shared.server.clone();
            let mut all = vec!["REDACT".to_owned()];
            all.extend(params);
            session.send_cut(Out::new(&server, "FAIL", all));
        };
        let (Some(target), Some(msgid)) = (line.param(0), line.param(1)) else {
            self.numeric("461", &["REDACT", "Not enough parameters"]);
            return;
        };
        let (target, msgid) = (target.to_owned(), msgid.to_owned());
        let Some(room) = self.target_room(&target) else {
            fail(
                self,
                vec![
                    "INVALID_TARGET".into(),
                    target.clone(),
                    format!("You cannot delete messages from {target}"),
                ],
            );
            return;
        };
        let Some(key) = self.message_of_msgid(&room, &msgid) else {
            fail(
                self,
                vec![
                    "UNKNOWN_MSGID".into(),
                    target,
                    msgid,
                    "This message does not exist or is too old".into(),
                ],
            );
            return;
        };
        let me = self.me();
        let own = self
            .shared
            .store
            .state()
            .messages()
            .get(&key)
            .is_some_and(|m| m.sender == mimid_agent_store::record::Sender::User(me.uri.clone()));
        if !own {
            fail(
                self,
                vec![
                    "REDACT_FORBIDDEN".into(),
                    target,
                    msgid,
                    "Only the sender of a message can delete it".into(),
                ],
            );
            return;
        }
        let store = self.store();
        match store.retract(&key).await {
            // Queued is not failed (bead mimid-7n7n.26): no FAIL, which
            // would have the user redact it again.
            Ok((_, outcome)) => {
                self.tell_if_change_queued(&format!("your deletion in {target}"), outcome);
                self.save().await;
            }
            // Outside the agent's process: REDACT_FORBIDDEN would say the
            // user may not, and the redaction spec has no code for a
            // server that cannot act now (decision mimid-1wgh.301).
            Err(error @ ActionError::Remote(_)) => self.server_notice(&format!(
                "mimid: the message in {target} was not deleted: {}",
                with_causes(&error)
            )),
            Err(error) => fail(
                self,
                vec![
                    "REDACT_FORBIDDEN".into(),
                    target,
                    msgid,
                    one_line(&format!(
                        "The message was not deleted: {}",
                        with_causes(&error)
                    )),
                ],
            ),
        }
    }

    /// The one-to-one room with `user` (a private query): the one there
    /// is ([`mimid_agent_store::Store::direct_room`]), or a new one
    /// ([`mimid_agent_store::Store::open_direct`]: their consent applies
    /// as to any invite). A query this user closed is open again once
    /// this message is stored (bead mimid-2vcw, option B).
    async fn direct_for(
        &mut self,
        user: &str,
    ) -> Result<Key, mimid_agent_store::action::ActionError> {
        let store = self.store();
        if let Some(key) = store.direct_room(user) {
            return Ok(key);
        }
        let (room, _new) = store.open_direct(store.new_key(), user).await?;
        self.save().await;
        Ok(room.key)
    }

    /// TAGMSG to a channel (§7.27): `+draft/react` with `+draft/reply`
    /// naming a message of the room reacts to it; `+draft/unreact` takes
    /// back the user's reaction of that text to it. Anything else is
    /// read and dropped; a refusal is a server NOTICE.
    async fn tagmsg(&mut self, line: &Line) {
        let Some(target) = line.param(0) else {
            return;
        };
        let Some(room) = self.target_room(target) else {
            return;
        };
        let (react, unreact) = (line.tag("+draft/react"), line.tag("+draft/unreact"));
        let Some(msgid) = reply_tag(line) else {
            return;
        };
        let Some(message) = self.message_of_msgid(&room, msgid) else {
            return;
        };
        let version = self.version_shown(&message, msgid);
        let store = self.store();
        let result = if let Some(reaction) = react {
            let key = store.new_key();
            self.own_sends.insert(key.clone());
            let result = store
                .react(key.clone(), &message, version.as_ref(), reaction)
                .await;
            if result.is_err() {
                self.own_sends.remove(&key);
            }
            result.map(|(_, outcome)| outcome)
        } else if let Some(reaction) = unreact {
            let me = self.me();
            let own = store.state().messages().get(&message).and_then(|m| {
                m.reactions
                    .iter()
                    .find(|r| r.sender == me.uri && r.reaction == reaction)
                    .map(|r| r.key.clone())
            });
            match own {
                Some(key) => store
                    .unreact(&message, &key)
                    .await
                    .map(|(_, outcome)| outcome),
                None => return,
            }
        } else {
            return;
        };
        match result {
            // Queued is not failed (bead mimid-7n7n.26).
            Ok(outcome) => {
                self.tell_if_change_queued(&format!("your reaction in {target}"), outcome);
                self.save().await;
            }
            Err(error) => {
                let text = one_line(&format!("Reaction not sent: {}", with_causes(&error)));
                let server = self.shared.server.clone();
                self.send(&Out::new(&server, "NOTICE", vec![target.to_owned(), text]));
            }
        }
    }

    async fn mode(&mut self, line: &Line) {
        let Some(target) = line.param(0) else {
            self.numeric("461", &["MODE", "Not enough parameters"]);
            return;
        };
        if !target.starts_with(['#', '&']) {
            let me = self.me();
            if fold(target) != fold(&me.nick) {
                self.numeric("502", &["Can't change mode for other users"]);
            } else if line.param(1).is_none() {
                self.numeric("221", &["+i"]);
            }
            return;
        }
        let Some(key) = self.shown_room(target) else {
            self.numeric("403", &[target, "No such channel"]);
            return;
        };
        let channel = self.channels[&key].name.clone();
        let Some(modes) = line.param(1) else {
            // No 329: the agent knows no creation time that every member
            // would agree on (§7.15). `s` and `i` from the room's policy
            // (decision mimid-1wgh.318).
            let access = self
                .shared
                .store
                .state()
                .rooms()
                .get(&key)
                .map_or((false, false), |room| (room.discoverable, room.open_join));
            self.numeric("324", &[&channel, &crate::render::channel_modes(access)]);
            return;
        };
        let mut args = line.params[2..].iter();
        let mut sign = None;
        // `+s`/`-s` and `+i`/`-i` of one line are one Commit (decision
        // mimid-1wgh.318); the last of a letter given twice holds.
        let mut discoverable = None;
        let mut open_join = None;
        for mode in modes.chars() {
            match mode {
                '+' => sign = Some(true),
                '-' => sign = Some(false),
                's' => discoverable = Some(!sign.unwrap_or(true)),
                'i' => open_join = Some(!sign.unwrap_or(true)),
                'b' | 'e' | 'I' => match args.next() {
                    None => self.list_query(&key, &channel, mode),
                    Some(mask) if mode == 'b' => {
                        self.ban_mode(&key, &channel, sign.unwrap_or(true), mask)
                            .await;
                    }
                    Some(_) => self.server_notice(&format!(
                        "mimid: {channel} keeps no exception or invite lists"
                    )),
                },
                'o' => match args.next() {
                    Some(nick) => {
                        self.op_mode(&key, &channel, sign.unwrap_or(true), nick)
                            .await
                    }
                    None => self.numeric("461", &["MODE", "Not enough parameters"]),
                },
                'n' | 't' => self.server_notice(&format!(
                    "mimid: {channel} is always +nt: only members send, and the room policy says who sets the topic"
                )),
                other => {
                    let other = other.to_string();
                    self.numeric("472", &[&other, "is an unknown mode char to me"]);
                }
            }
        }
        if discoverable.is_some() || open_join.is_some() {
            self.access_mode(&key, &channel, discoverable, open_join)
                .await;
        }
    }

    /// `MODE #c ±s±i`: the room's access, in one Commit
    /// (docs/design/room-catalogue.md §7.2; decision mimid-1wgh.318). The
    /// MODE line comes with the room's change, to every member's
    /// clients, this one's included; a role without the capability gets
    /// 482 ERR_CHANOPRIVSNEEDED.
    async fn access_mode(
        &mut self,
        key: &str,
        channel: &str,
        discoverable: Option<bool>,
        open_join: Option<bool>,
    ) {
        let store = self.store();
        match store.set_room_access(key, discoverable, open_join).await {
            Ok(outcome) => {
                self.tell_if_change_queued(&format!("your mode change of {channel}"), outcome);
                self.save().await;
            }
            Err(ref error) if let Some(capability) = error.missing_capability() => {
                self.numeric(
                    "482",
                    &[
                        channel,
                        &format!(
                            "Your role in this room may not change who can find or join it \
                             ({capability})"
                        ),
                    ],
                );
            }
            Err(error) => self.server_notice(&format!(
                "mimid: the modes of {channel} were not changed: {}",
                with_causes(&error)
            )),
        }
    }

    /// `MODE #c b`, `e` or `I` with no argument: the lists.
    fn list_query(&mut self, key: &str, channel: &str, mode: char) {
        match mode {
            'b' => {
                let bans: Vec<String> = self
                    .shared
                    .store
                    .state()
                    .bans()
                    .values()
                    .filter(|b| b.room == key)
                    .map(|b| b.user.clone())
                    .collect();
                for user in bans {
                    let who = self.shared.names().identity(&user);
                    let mask = format!("{}!*@{}", who.nick, who.host);
                    self.numeric("367", &[channel, &mask]);
                }
                self.numeric("368", &[channel, "End of channel ban list"]);
            }
            'e' => self.numeric("349", &[channel, "End of channel exception list"]),
            _ => self.numeric("347", &[channel, "End of channel invite list"]),
        }
    }

    async fn ban_mode(&mut self, key: &str, channel: &str, add: bool, mask: &str) {
        let nick = mask.strip_suffix("!*@*").unwrap_or(mask);
        let user = match (nick.contains(['!', '@', '*', '?']), self.who(nick)) {
            (false, Who::User(uri)) => uri,
            _ => {
                self.server_notice(&format!(
                    "mimid: a ban mask is nick or nick!*@*; {mask} was not changed"
                ));
                return;
            }
        };
        let store = self.store();
        let result = if add {
            store
                .ban(store.new_key(), key, &user, None, None)
                .await
                .map(|(_, outcome)| outcome)
        } else {
            let ban = store
                .state()
                .bans()
                .values()
                .find(|b| b.room == key && b.user == user)
                .map(|b| b.key.clone());
            match ban {
                Some(ban) => store
                    .unban(&ban)
                    .await
                    .map(|lifted| lifted.map_or(Outcome::Accepted, |(_, outcome)| outcome)),
                None => {
                    self.server_notice(&format!("mimid: {nick} is not banned in {channel}"));
                    return;
                }
            }
        };
        match result {
            Ok(outcome) => {
                self.tell_if_change_queued(&format!("your ban change in {channel}"), outcome);
                let server = self.shared.server.clone();
                let mode = if add { "+b" } else { "-b" };
                self.send(&Out::new(
                    &server,
                    "MODE",
                    vec![channel.to_owned(), mode.into(), mask.to_owned()],
                ));
                self.save().await;
            }
            Err(error) => self.server_notice(&format!(
                "mimid: {mask} in {channel}: {}",
                with_causes(&error)
            )),
        }
    }

    async fn op_mode(&mut self, key: &str, channel: &str, add: bool, nick: &str) {
        let Who::User(user) = self.who(nick) else {
            self.numeric("401", &[nick, "No such nick/channel"]);
            return;
        };
        let mut changes = MemberChanges::new();
        changes
            .roles
            .push((user, if add { Role::Admin } else { Role::Member }));
        let store = self.store();
        match store.change_members(key, &changes).await {
            // The MODE line comes with the room's change; for a change
            // queued (bead mimid-7n7n.26), once the sync reads it back.
            Ok(outcome) => {
                self.tell_if_change_queued(&format!("your role change in {channel}"), outcome);
                self.save().await;
            }
            // No role of the room would show the user as asked (decision
            // mimid-1wgh.203 part 3): 696 ERR_INVALIDMODEPARAM, with why.
            Err(error @ ActionError::NoSuchRole { .. }) => {
                let mode = if add { "+o" } else { "-o" };
                self.numeric(
                    "696",
                    &[
                        channel,
                        "o",
                        nick,
                        &format!("Cannot {mode} {nick}: {}", with_causes(&error)),
                    ],
                );
            }
            Err(error) => self.server_notice(&format!(
                "mimid: {nick} in {channel}: {}",
                with_causes(&error)
            )),
        }
    }

    async fn topic(&mut self, line: &Line) {
        let Some(target) = line.param(0) else {
            self.numeric("461", &["TOPIC", "Not enough parameters"]);
            return;
        };
        let Some(key) = self.shown_room(target) else {
            self.numeric("403", &[target, "No such channel"]);
            return;
        };
        let channel = self.channels[&key].name.clone();
        let Some(subject) = line.param(1) else {
            match self.room_shown(&key) {
                Some(shown) => self.topic_reply(&shown),
                None => self.numeric("331", &[&channel, "No topic is set"]),
            }
            return;
        };
        // §7.14: the topic sets the room's subject; the TOPIC line comes
        // with the room's change, to every connection.
        let store = self.store();
        match store.set_subject(&key, subject).await {
            Ok(outcome) => {
                self.tell_if_change_queued(&format!("your topic of {channel}"), outcome);
                self.save().await;
            }
            Err(ref error) if let Some(capability) = error.missing_capability() => {
                self.numeric(
                    "482",
                    &[
                        &channel,
                        &format!(
                            "Your role in this room may not change its subject ({capability})"
                        ),
                    ],
                );
            }
            Err(error) => self.server_notice(&format!(
                "mimid: the subject of {channel} was not changed: {}",
                with_causes(&error)
            )),
        }
    }

    fn names(&mut self, line: &Line) {
        let keys: Vec<Key> = match line.param(0) {
            Some(targets) => {
                let mut keys = Vec::new();
                for target in targets.split(',').filter(|t| !t.is_empty()) {
                    match self.shown_room(target) {
                        Some(key) => keys.push(key),
                        None => self.numeric("366", &[target, "End of /NAMES list"]),
                    }
                }
                keys
            }
            None => self.channels.keys().cloned().collect(),
        };
        for key in keys {
            if let Some(shown) = self.room_shown(&key) {
                self.names_reply(&shown.channel, &shown.members);
            }
        }
    }

    /// `LIST [<channel>{,<channel>}] [<elistcond>{,<elistcond>}]`
    /// (Modern "LIST message"; bead mimid-1wgh.140.14): the channels
    /// this connection shows, or only those named.
    ///
    /// The first parameter is a list of names and not a mask, so nothing
    /// is matched here. The second is ELIST conditions, which a client
    /// "MUST NOT submit ... unless the server has explicitly defined
    /// support for that condition with the ELIST token"; this server
    /// advertises no ELIST, so one is ignored. 321 RPL_LISTSTART is a
    /// MAY and is not sent.
    ///
    /// Then the room catalogue's rooms the user is not in, each under the
    /// channel name held for it, newest `last_met` first, at most
    /// [`MAX_LIST_CATALOGUE`] without names, every one named with them
    /// (docs/design/room-catalogue.md §6.1; decisions mimid-1wgh.315,
    /// mimid-1wgh.316, mimid-1wgh.324): only what is stored, so neither
    /// form asks any hub anything (§5.1 rule 2).
    fn list(&mut self, line: &Line) {
        let only: Vec<String> = line
            .param(0)
            .unwrap_or_default()
            .split(',')
            .filter(|name| !name.is_empty())
            .map(fold)
            .collect();
        let keys: Vec<Key> = self.channels.keys().cloned().collect();
        for key in keys {
            if let Some(shown) = self.room_shown(&key) {
                if !only.is_empty() && !only.contains(&fold(&shown.channel)) {
                    continue;
                }
                let count = shown.members.len().to_string();
                self.numeric_cut("322", &[&shown.channel, &count, &shown.topic]);
            }
        }
        let mut listed = 0;
        for (channel, count, topic) in self.catalogue_listing() {
            if only.is_empty() {
                if listed == MAX_LIST_CATALOGUE {
                    break;
                }
            } else if !only.contains(&fold(&channel)) {
                continue;
            }
            listed += 1;
            self.numeric_cut("322", &[&channel, &count.to_string(), &topic]);
        }
        self.numeric("323", &["End of /LIST"]);
    }

    /// The 322s of the catalogue rooms the user is not in, newest
    /// `last_met` first, as (channel, count, topic) (decision
    /// mimid-1wgh.315): the count is the details' users or 0; the topic
    /// starts with `[not joined; <how> <date>]`, with `; private` when
    /// the details say the room is not discoverable (decision
    /// mimid-1wgh.324), then the subject, else the description, else a
    /// hint to look it up, or when it was closed. A room with no held
    /// name is left out.
    fn catalogue_listing(&self) -> Vec<(String, u64, String)> {
        use mimid_agent_store::record::DetailsRecord;
        use mimid_agent_store::service::catalogue::{day, how_met, listing_order};
        let state = self.shared.store.state();
        let mut entries: Vec<_> = state
            .catalogue_entries()
            .into_iter()
            .filter(|entry| !entry.joined)
            .collect();
        listing_order(&mut entries);
        let mut names = self.shared.names();
        let mut rows = Vec::new();
        for entry in entries {
            let Some(channel) = names.catalogue_channel(&entry.room.uri).map(str::to_owned) else {
                continue;
            };
            let how = match entry.sightings.last() {
                Some(last) => {
                    let mut nick = |user: &str| {
                        if names.may_name(user) {
                            names.nick(user)
                        } else {
                            user.to_owned()
                        }
                    };
                    format!("{} {}", how_met(last, &mut nick), day(last.at))
                }
                None => String::new(),
            };
            let (count, private, topic) = match entry.details.as_ref().map(|d| (d, &d.record)) {
                Some((_, DetailsRecord::Room(facts))) => (
                    facts.users,
                    !facts.discoverable,
                    // Details with neither text: the marker alone, not
                    // the hint to look up (decision mimid-1wgh.343
                    // item 2).
                    Some(
                        facts
                            .room_subject
                            .as_deref()
                            .or(facts.description.as_deref())
                            .filter(|t| !t.trim().is_empty())
                            .map(|t| crate::render::no_ctcp(t).replace(['\r', '\n'], " "))
                            .unwrap_or_default(),
                    ),
                ),
                Some((details, DetailsRecord::Refused { .. })) => (
                    0,
                    false,
                    Some(format!("(closed as of {})", day(details.fetched_at))),
                ),
                _ => (0, false, None),
            };
            let topic =
                topic.unwrap_or_else(|| format!("(no details; /msg *mimid lookup {channel})"));
            let private = if private { "; private" } else { "" };
            let marker = format!("[not joined; {how}{private}]");
            let topic = if topic.is_empty() {
                marker
            } else {
                format!("{marker} {topic}")
            };
            rows.push((channel, count, topic));
        }
        rows
    }

    /// The visible users `mask` matches, each under the first channel
    /// this connection shows them in ([`Session::who_cmd`]).
    fn who_matching(&mut self, mask: &str) {
        use crate::names::mask_matches;
        let keys: Vec<Key> = self.channels.keys().cloned().collect();
        let mut matched: Vec<(String, crate::names::Identity, bool)> = Vec::new();
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for key in keys {
            let Some(shown) = self.room_shown(&key) else {
                continue;
            };
            for (who, op) in shown.members {
                if !seen.insert(who.uri.clone()) {
                    continue;
                }
                if mask_matches(mask, &who.nick)
                    || mask_matches(mask, &who.user)
                    || mask_matches(mask, &who.host)
                {
                    matched.push((shown.channel.clone(), who, op));
                }
                if matched.len() >= MAX_WHO_MATCHES {
                    break;
                }
            }
            if matched.len() >= MAX_WHO_MATCHES {
                break;
            }
        }
        for (channel, who, op) in matched {
            self.who_reply(&channel, &who, op);
        }
        if mask_matches(mask, SERVICE_NICK) {
            self.who_service();
        }
    }

    fn who_reply(&mut self, channel: &str, who: &crate::names::Identity, op: bool) {
        let server = self.shared.server.clone();
        let flags = if op { "H@" } else { "H" };
        // The trailing parameter holds a peer's URI, which nothing
        // bounds (bead mimid-1wgh.140.11).
        self.numeric_cut(
            "352",
            &[
                channel,
                &who.user,
                &who.host,
                &server,
                &who.nick,
                flags,
                &format!("0 {}", who.uri),
            ],
        );
    }

    /// `WHO <mask>` (Modern "WHO message"): a channel this connection
    /// shows lists its members, an exact nick or user URI answers for
    /// that one, and a mask with a wildcard lists the visible users it
    /// matches (bead mimid-1wgh.140.15).
    ///
    /// Modern defines the set a mask may draw from: "Visible users are
    /// users who either aren't invisible (user mode +i) or have a common
    /// channel with the requesting client." This server's 004 names `i`
    /// as its only user mode, so every user is invisible and the visible
    /// set is exactly the members of the channels this connection shows.
    /// The service is in no channel and is listed anyway when the mask
    /// matches its nick, since an exact `WHO *mimid` already answers.
    ///
    /// Bounded by [`MAX_WHO_MATCHES`], because a mask walks every
    /// channel at once where a channel's own WHO is bounded by that one
    /// room. Modern allows it: "Servers MAY filter or limit visible
    /// users replies arbitrarily."
    fn who_cmd(&mut self, line: &Line) {
        let mask = line.param(0).unwrap_or("*").to_owned();
        if let Some(key) = self.shown_room(&mask) {
            if let Some(shown) = self.room_shown(&key) {
                for (who, op) in &shown.members {
                    self.who_reply(&shown.channel, who, *op);
                }
            }
        } else if is_service_nick(&mask) {
            // The service's nick has a `*` in it (decision
            // mimid-1wgh.224), so it is taken as the exact nick it is
            // before it could be read as a mask, which would also list
            // every person whose nick ends in `mimid`.
            self.who_service();
        } else if mask.contains(['*', '?']) {
            self.who_matching(&mask);
        } else {
            match self.who(&mask) {
                Who::User(uri) => {
                    let who = self.shared.names().identity(&uri);
                    self.who_reply("*", &who, false);
                }
                Who::Service => self.who_service(),
                Who::Unknown => {}
            }
        }
        self.numeric("315", &[&mask, "End of /WHO list"]);
    }

    /// The service's 352. The service answered nothing here once, so
    /// `WHO` of its nick was a 315 and no reply at all.
    /// ircv3-bot-mode.md puts the `BOT` token's character in a bot's
    /// flags "alongside H|G", which is what the reply is for: a client
    /// that asks who this nick is learns it is a bot rather than a user
    /// who happens never to speak first.
    fn who_service(&mut self) {
        let server = self.shared.server.clone();
        let flags = format!("H{}", crate::names::BOT_MODE);
        self.numeric(
            "352",
            &[
                "*",
                SERVICE_USER,
                &server,
                &server,
                SERVICE_NICK,
                &flags,
                "0 the mimid service",
            ],
        );
    }

    /// Tells the user that their CTCP to `target` was not sent
    /// ([`goes_nowhere`]; decision mimid-cr4a).
    fn ctcp_goes_nowhere(&mut self, ctcp: &str, target: &str) {
        let said = goes_nowhere(ctcp, target);
        self.service_says(&said);
    }

    /// Takes the file a client offered with `DCC SEND` and sends it to
    /// `room` as an attachment (bead mimid-mfl7).
    ///
    /// ONLY A CLIENT'S OWN OFFER. The address arrives in a message, so
    /// it is checked and not dialled: this connection's own peer, or
    /// loopback, and nothing else. A peer's DCC offer reaches the client
    /// since decision mimid-bg3e, and naming a peer's address is exactly
    /// what this refuses -- acting on one would have the agent open a
    /// connection because a line of text told it to.
    ///
    /// Inline rather than spawned, so a refusal can be said to the user
    /// who asked, and bounded by [`crate::dcc::OFFER_LIFETIME`] so a
    /// client that offers and then serves nothing does not hold its own
    /// connection.
    async fn take_dcc_send(&mut self, room: &Key, send: crate::dcc::Send) {
        let peer = self.peer.ip();
        if send.host != peer && !send.host.is_loopback() {
            self.service_says(&format!(
                "that DCC names {}, which is neither this connection nor loopback; not taken",
                send.host
            ));
            return;
        }
        let limit = mimid_agent_store::blobs::MAX_ATTACHMENT_LEN;
        let taken = tokio::time::timeout(
            crate::dcc::OFFER_LIFETIME,
            crate::dcc::take(send.host, send.port, limit),
        )
        .await;
        let bytes = match taken {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::FileTooLarge => {
                self.service_says(&format!(
                    "that transfer is past the {limit} octets this agent will take; not sent"
                ));
                return;
            }
            Ok(Err(error)) => {
                self.service_says(&format!(
                    "that transfer could not be read: {}",
                    with_causes(&error)
                ));
                return;
            }
            Err(_) => {
                self.service_says("that transfer did not start; not sent");
                return;
            }
        };
        let info = match self.shared.store.blob_put(&bytes).await {
            Ok(info) => info,
            Err(error) => {
                self.service_says(&crate::service::blob_failed(
                    "that file could not be kept",
                    &error,
                ));
                return;
            }
        };
        // DCC names no media type -- the query carries a file name, a
        // host and a port and nothing else -- so this is what a type is
        // when none was given rather than a guess at the content.
        let file = mimid_agent_store::action::OutgoingFile::new(
            info.id.as_str(),
            "application/octet-stream",
            send.file_name.clone(),
        );
        let store = self.store();
        let message_key = store.new_key();
        self.own_sends.insert(message_key.clone());
        let options = SendOptions::new();
        match store
            .send_message(message_key.clone(), room, "", &[file], &options)
            .await
        {
            Ok(sent) if sent.delivery == mimid_agent_store::record::Delivery::Pending => {
                self.service_says(&format!(
                    "{} is queued as an attachment and will be sent when your provider \
                     can be reached",
                    send.file_name
                ));
                self.save().await;
            }
            Ok(_) => {
                self.service_says(&format!(
                    "sent {} as an attachment, {} octets",
                    send.file_name, info.size
                ));
                self.save().await;
            }
            Err(error) => {
                self.own_sends.remove(&message_key);
                self.service_says(&format!(
                    "that attachment was not sent: {}",
                    with_causes(&error)
                ));
            }
        }
    }

    /// A CTCP query `ctcp` (without its delimiters) to the service: a
    /// standard one answered by [`Session::service_ctcp`] in one reply,
    /// a service verb run as `/msg *mimid` would run it and answered in
    /// framed replies ([`Session::service_by_ctcp`]), and anything else
    /// an ERRMSG (decision mimid-1wgh.357).
    ///
    /// Refused before anything runs: a body holding `\x01` other than
    /// its framing, since draft-oakley-irc-ctcp-02 §2's `params` excludes
    /// the delimiter and a second CTCP packed after the first is not
    /// read; and a `DCC SEND`, which offers the service a file it does
    /// not take, rather than run as the `dcc` command with `SEND` for a
    /// channel.
    async fn ctcp_to_service(&mut self, ctcp: &str) {
        let (verb, params) = ctcp.split_once(' ').unwrap_or((ctcp, ""));
        let upper = verb.to_ascii_uppercase();
        let answer = if ctcp.contains('\x01') {
            errmsg(verb, "a query holds no \\x01 between its delimiters")
        } else if verb.eq_ignore_ascii_case("DCC")
            && params
                .split_whitespace()
                .next()
                .is_some_and(|word| word.eq_ignore_ascii_case("SEND"))
        {
            errmsg(
                verb,
                "the service takes no file: DCC SEND to a channel or a nick sends one",
            )
        } else if !SERVICE_CTCP.contains(&upper.as_str())
            && let Some(word) = service_verb(verb)
        {
            let text = if params.is_empty() {
                word.to_owned()
            } else {
                format!("{word} {params}")
            };
            self.service_by_ctcp(&upper, &text).await;
            return;
        } else if upper == "CLIENTINFO" && params.is_empty() {
            // The whole list outgrew one IRC line (bead
            // mimid-1wgh.138.13), so each reply is a complete
            // CLIENTINFO body with as many of the tokens as fit.
            let me = self.me();
            let source = self.service_mask();
            let room = self
                .room_for(&Out::new(
                    &source,
                    "NOTICE",
                    vec![me.nick.clone(), String::new()],
                ))
                .saturating_sub(2);
            for answer in clientinfo_lines(room) {
                let out = Out::new(
                    &source,
                    "NOTICE",
                    vec![me.nick.clone(), format!("\x01{answer}\x01")],
                );
                self.send(&out);
            }
            return;
        } else {
            self.service_ctcp(ctcp)
        };
        let me = self.me();
        let out = Out::new(
            &self.service_mask(),
            "NOTICE",
            vec![me.nick, format!("\x01{answer}\x01")],
        );
        self.send(&out);
    }

    /// The service's answer to the CTCP query `ctcp`, without its
    /// delimiters. There is always one: a query this service does not
    /// answer comes back as an ERRMSG.
    ///
    /// draft-oakley-irc-ctcp-02 §2: a query is a PRIVMSG and its reply a
    /// NOTICE, the verb is case-insensitive, and the body is `delim
    /// command [ SPACE params ] [ delim ]`.
    ///
    /// §4 says a client receiving "either unexpected messages or known
    /// messages with unexpected values SHOULD ignore them and produce no
    /// response". This answers an unknown query with an ERRMSG instead,
    /// which decision mimid-cr4a records and argues: the flooding that
    /// SHOULD guards against needs a third party to aim replies at, and
    /// this service answers only the one authenticated local connection
    /// that asked. A reply cannot answer a reply, because the caller
    /// returns early for a NOTICE.
    ///
    /// Only the service answers these. A CTCP to a contact has nobody
    /// behind it, and this agent answering on their behalf would be
    /// fabricating a reply from someone who never sent one.
    fn service_ctcp(&self, ctcp: &str) -> String {
        let (verb, params) = ctcp.split_once(' ').unwrap_or((ctcp, ""));
        match verb.to_ascii_uppercase().as_str() {
            "VERSION" => format!("VERSION {VERSION}"),
            // "the reply must contain exactly the same parameters as the
            // original query" (ircdocs-ctcp.html, PING), so it is an echo
            // and the round trip it measures is to this agent.
            "PING" => format!("PING {params}"),
            // The registry's example reply is an instant and it says "New
            // implementations SHOULD default to UTC time". The same clock
            // and form as the TIME verb's 391, since a message's expiry
            // runs off it.
            "TIME" => format!(
                "TIME {}",
                mimid_agent_store::convert::utc_date(crate::render::now_ms())
            ),
            "SOURCE" => format!("SOURCE {}", env!("CARGO_PKG_REPOSITORY")),
            // Both are "largely obsolete" in the registry's own words,
            // and both are one string, so the cost of answering is a
            // string that has to stay true. Each says something the
            // others do not: FINGER conventionally carried a name and
            // an idle time, and this nick has no idle time because it
            // is not a person; USERINFO carried what a user chose to
            // say about themselves, and what this one would say is what
            // it is for.
            "FINGER" => format!(
                "FINGER the {SERVICE_NICK} service, not a person, so no idle time; \
                 /msg {SERVICE_NICK} help"
            ),
            "USERINFO" => {
                "USERINFO the local agent's service nick: the commands IRC has no verb for"
                    .to_owned()
            }
            // "CLIENTINFO <token>{ <token>}": what this service answers,
            // from the one list, so the report cannot name a message the
            // match above does not handle.
            "CLIENTINFO" => match params.split_whitespace().next() {
                None => format!("CLIENTINFO {}", clientinfo().join(" ")),
                Some(asked) => match ctcp_help(&asked.to_ascii_uppercase()) {
                    Some(help) => format!("CLIENTINFO {help}"),
                    None => errmsg(asked, "not a message this service answers"),
                },
            },
            // Answered rather than left to the arm below, because
            // advertising a verb in CLIENTINFO and then calling it
            // unknown would contradict that list.
            "ERRMSG" => errmsg(verb, "a reply this service sends, not a query it answers"),
            _ => errmsg(verb, "not a message this service answers"),
        }
    }

    async fn whois(&mut self, line: &Line) {
        let Some(nick) = line.params.last().cloned() else {
            self.numeric("431", &["No nickname given"]);
            return;
        };
        let nick = nick.split(',').next().unwrap_or_default().to_owned();
        let server = self.shared.server.clone();
        match self.who(&nick) {
            Who::Service => {
                self.numeric(
                    "311",
                    &[
                        SERVICE_NICK,
                        SERVICE_USER,
                        &server,
                        "*",
                        "the mimid service: /msg *mimid help",
                    ],
                );
                self.numeric("312", &[SERVICE_NICK, &server, "mimid-agent"]);
                // RPL_WHOISBOT, ircv3-bot-mode.md: "This numeric is
                // returned as part of a bot's WHOIS reply", with
                // arbitrary human-readable text. 335 is in that
                // specification and not in Modern's numerics, which is
                // why it is cited here and not there.
                self.numeric("335", &[SERVICE_NICK, "is the mimid service, not a person"]);
            }
            Who::User(uri) => {
                let who = self.shared.names().identity(&uri);
                // The URI is a peer's, from their credential, and nothing
                // between there and here bounds its length, so the line
                // is cut rather than written past the limit (bead
                // mimid-1wgh.140.11). Its user and host are middle
                // parameters, which `Out::to_wire` already writes as `*`
                // when the wire cannot carry them.
                self.numeric_cut("311", &[&who.nick, &who.user, &who.host, "*", &who.uri]);
                let channels: Vec<String> = self
                    .channels
                    .values()
                    .filter_map(|v| {
                        v.members
                            .get(&uri)
                            .map(|op| format!("{}{}", if *op { "@" } else { "" }, v.name))
                    })
                    .collect();
                if !channels.is_empty() {
                    self.numeric("319", &[&who.nick, &channels.join(" ")]);
                }
                self.numeric("312", &[&who.nick, &server, "mimid-agent"]);
                // The user's own DID is not on a person record, so this
                // asks the store rather than the records (bead
                // mimid-i0id.16).
                let did_keys = {
                    let state = self.shared.store.state();
                    did_keys_of(&state, &uri)
                };
                let did = self.shared.store.did_of(&uri).await;
                // 320 in meshIRCd's shape, so one convention covers both
                // of Mark's servers and a script can parse either
                // (meshIRCd main.go:50 RPL_WHOISIDENTITY; bead
                // mimid-i0id.11). "Verified" is honest here: a did:webvh
                // DID on a leaf was verified as a condition of
                // membership, and its absence means the provider's word
                // is all there is (decision mimid-1wgh.4.81). The `AKA`
                // lines are the did:key names that same verified log
                // publishes (decision mimid-1wgh.97): names, not
                // credentials, so they say nothing about MLS authority.
                match &did {
                    Some(did) => {
                        self.numeric("320", &[&who.nick, &format!("DID {did}")]);
                        self.numeric("320", &[&who.nick, "Verified true"]);
                        for key in &did_keys {
                            self.numeric_cut(
                                "320",
                                &[&who.nick, &format!("AKA {}", one_line(key))],
                            );
                        }
                    }
                    // Outside the agent's process the user's own DID is
                    // no record and does not cross the socket (decision
                    // mimid-1wgh.286): "none" would be a claim.
                    None if self.own_did_unknown(&uri) => {
                        self.numeric("320", &[&who.nick, OWN_DID_UNKNOWN]);
                    }
                    None => self.numeric(
                        "320",
                        &[&who.nick, "DID none (their provider vouches for this name)"],
                    ),
                }
                // §7.15: the account is the user URI. 330's account is a
                // middle parameter, so a URI the wire cannot carry would
                // go out as `*` and claim an account of that name; a
                // user whose URI cannot be written has no account to
                // report instead (decision mimid-1wgh.150, bead
                // mimid-1wgh.140.11).
                if let Some(account) = crate::names::account_of(&who.uri) {
                    let account = account.to_owned();
                    self.numeric("330", &[&who.nick, &account, "is logged in as"]);
                }
                // 760 RPL_WHOISKEYVALUE, which
                // ~/PROJECT/IETF/specs/ircv3-metadata.md makes a MAY:
                // "When a user with the capability enabled runs WHOIS
                // on a user with metadata set, a subset of that metadata
                // MAY be sent with RPL_WHOISKEYVALUE numerics" (bead
                // mimid-i0id.13). The subset is every key that is set,
                // there being at most two. It adds to 320's DID line
                // rather than replacing it (mimid-i0id.11), and goes
                // only to a client that took the capability, which is
                // what "with the capability enabled" asks.
                if self.caps.metadata {
                    let target = MetaTarget::user(uri.clone(), who.nick.clone());
                    for key in target.keys() {
                        if let Some(value) = self.metadata_value(&target, key) {
                            self.numeric_cut("760", &[&who.nick, key, "*", &value]);
                        }
                    }
                }
                self.numeric("318", &[&who.nick, "End of /WHOIS list"]);
                return;
            }
            _ => self.numeric("401", &[echoed(&nick), "No such nick/channel"]),
        }
        self.numeric("318", &[echoed(&nick), "End of /WHOIS list"]);
    }

    /// `WHOWAS <nick> [<count>]`: which MIMI user the nick stands for
    /// and since when, class 1 of epic mimid-1wgh.140 (decision
    /// mimid-1wgh.143; ~/PROJECT/IETF/specs/ircdocs-modern.html, "WHOWAS
    /// message").
    ///
    /// Modern says WHOWAS "asks for information about a nickname which
    /// no longer exists". No nick here ever stops existing: it is
    /// derived from the user URI, given once and never released
    /// ([`crate::names`]), so mimid answers for a nick that is still in
    /// use, which is its own deviation from that sentence and the only
    /// reading with anything true to say.
    ///
    /// `<count>` is accepted and not read. There is at most one entry
    /// per nick, so the reply is one entry or none, which is what every
    /// value of `<count>` asks for: a positive count is at least one,
    /// and anything else is "a full search" (Modern "WHOWAS message";
    /// RFC 2812 §3.6.3, "If a non-positive number is passed as being
    /// `<count>`, then a full search is done"), which is that same one
    /// entry. RFC 2812's `<target>` is not read either: there is no
    /// other server to ask.
    ///
    /// Only one nick is read, Modern's `<nick>`, not RFC 2812's comma
    /// list: `WHOWAS a,b` asks about the nick `a,b`, which is no nick,
    /// and is answered 406.
    fn whowas(&mut self, line: &Line) {
        // Modern: "If the <nick> argument is missing, they SHOULD send a
        // single reply, using either ERR_NONICKNAMEGIVEN (431) or
        // ERR_NEEDMOREPARAMS (461)". 431 is what WHOIS above sends, and
        // a single reply means no 369 after it.
        let Some(nick) = whowas_nick(line).map(str::to_owned) else {
            self.numeric("431", &["No nickname given"]);
            return;
        };
        // The guard is gone before anything is written: nothing under it
        // is needed to render, and a send must never hold it.
        let entries = self.whowas_entries(&nick);
        let client = self.target();
        let server = self.shared.server.clone();
        for out in whowas_lines(&server, &client, &nick, &entries) {
            // 314's last parameter is the peer's URI, which nothing
            // bounds (bead mimid-1wgh.140.11).
            self.send_cut(out);
        }
    }

    /// The agent's own state, one line per fact, for `STATS a`
    /// (bead mimid-ea57).
    ///
    /// The records' counts are [`mimid_agent_store::Store::record_counts`],
    /// which the daemon's SIGUSR1 dump logs as well (bead mimid-1wgh.196),
    /// read without the agent's lock; that method says what it cannot
    /// see. The channels shown and the nicks kept are this front end's.
    ///
    /// After the records, one line per latency instrument: a count and
    /// p50, p95 and p99 over the last 1, 5 and 15 minutes (bead
    /// mimid-604m.11). Those are kept in the process, not under the
    /// agent's lock, so they too are read without it.
    fn agent_state(&mut self) -> Vec<String> {
        let shown = self.channels.len();
        let kept = self.shared.names().kept_nicks();
        let counts = self.shared.store.record_counts();
        vec![
            format!(
                "rooms: {} active, {} leaving, {} left",
                counts.rooms_active, counts.rooms_leaving, counts.rooms_left
            ),
            format!("channels shown to this connection: {shown}"),
            format!("messages held: {}", counts.messages),
            format!("people known: {}", counts.people),
            format!("nicks kept: {kept} of {}", crate::names::MAX_KEPT_NICKS),
            format!("invites pending: {}", counts.invites_pending),
            format!("change feed at: {}", counts.change_feed_at),
        ]
        .into_iter()
        .chain(mimid_agent_store::latency::report_lines())
        .collect()
    }

    /// Every WHOWAS entry for `nick`: the user who has it, and every
    /// user who held it before (bead mimid-1wgh.140.8).
    ///
    /// The nick this run gave comes from [`crate::names::Names::whowas`]
    /// and is dated from the record rather than from when this run
    /// started, which is the claim decision mimid-1wgh.143 could not
    /// make before the history was kept. The rest come from the records:
    /// one person's history holds the nick at most once, since a nick is
    /// theirs from when it is given until it is given up, but two people
    /// may have held it in turn, so every match is answered, newest
    /// first.
    fn whowas_entries(&mut self, nick: &str) -> Vec<WhoWas> {
        let folded = crate::names::fold(nick);
        let mut entries = Vec::new();
        let live = self.shared.names().whowas(nick);
        // The state, then the names (crate::locks).
        let state = self.shared.store.state();
        let names = self.shared.names();
        if let Some(was) = live {
            let since = state
                .person_of_user(&was.who.uri)
                .and_then(|key| state.people().get(key))
                .and_then(|person| names.since(person));
            entries.push(WhoWas {
                who: was.who,
                // A record with no `since` is one written before the
                // history; this run's own time is then all there is.
                from: since.or(Some(was.at)),
                to: None,
            });
        }
        let mut older: Vec<(u64, WhoWas)> = Vec::new();
        for person in state.people().values() {
            for had in names.had(person) {
                if crate::names::fold(&had.nick) != folded {
                    continue;
                }
                older.push((
                    had.to,
                    WhoWas {
                        who: crate::names::identity_under(&person.user, &had.nick),
                        from: had.from,
                        to: Some(had.to),
                    },
                ));
            }
        }
        older.sort_by_key(|(to, _)| std::cmp::Reverse(*to));
        entries.extend(older.into_iter().map(|(_, entry)| entry));
        entries
    }

    /// `METADATA`: draft/metadata-2 over the keys this front end serves
    /// (~/PROJECT/IETF/specs/ircv3-metadata.md; bead mimid-i0id.12).
    ///
    /// `GET`, `LIST` and `SYNC` read; `SUB`, `UNSUB` and `SUBS` keep
    /// this connection's subscription list; `SET` and `CLEAR` are
    /// refused with `KEY_NO_PERMISSION`, because in mimid an identity
    /// comes from the MLS leaf credential and not from the client
    /// (mimid-5ltz).
    ///
    /// The keys are [`USER_METADATA_KEYS`] and
    /// [`CHANNEL_METADATA_KEYS`]. The value of `identity` is a minimal
    /// DID document,
    /// `{"id":"<did>"}`: meshIRCd's is the whole JSON-LD document its
    /// client set, while mimid has only the DID, because the document
    /// lives in the did:webvh log the agent verified and does not
    /// republish. When that log's `alsoKnownAs` publishes `did:key`
    /// names, the value carries them as
    /// `"alsoKnownAs":["did:key:..."]` beside `id` (decision
    /// mimid-1wgh.97); they are names only and say nothing about MLS
    /// authority. INVENTED, NOT FROM SPEC: the shape is chosen so a
    /// consumer written for meshIRCd can read it.
    fn metadata(&mut self, line: &Line) {
        let (Some(target), Some(verb)) = (line.param(0), line.param(1)) else {
            self.numeric("461", &["METADATA", "Not enough parameters"]);
            return;
        };
        let (target, verb) = (target.to_owned(), verb.to_ascii_uppercase());
        // A subcommand's keys are one per parameter in the examples, so
        // take them that way and split each, which also reads a client
        // that sent them as one trailing parameter.
        let keys: Vec<String> = line
            .params
            .iter()
            .skip(2)
            .flat_map(|p| p.split(' '))
            .filter(|key| !key.is_empty())
            .map(str::to_owned)
            .collect();
        match verb.as_str() {
            "GET" => self.metadata_get(&target, &keys),
            "LIST" => self.metadata_list(&target),
            "SET" | "CLEAR" => self.metadata_refuse(&target, &verb, keys.first()),
            "SUB" => self.metadata_sub(&target, &keys),
            "UNSUB" => self.metadata_unsub(&target, &keys),
            "SUBS" => self.metadata_subs_list(),
            "SYNC" => self.metadata_sync(&target),
            _ => self.metadata_fail(None, "SUBCOMMAND_INVALID", &[&verb], "invalid subcommand"),
        }
    }

    /// `METADATA <target> GET <key>...`: a `metadata` batch holding one
    /// reply per key, in the order the keys were given.
    fn metadata_get(&mut self, target: &str, keys: &[String]) {
        if keys.is_empty() {
            self.numeric("461", &["METADATA", "Not enough parameters"]);
            return;
        }
        let Some(what) = self.metadata_target(target) else {
            return;
        };
        let batch = self.open_batch("metadata", &[what.shown()], None);
        let mut unknown_own_did = false;
        for key in keys {
            if !is_metadata_key(key) {
                self.metadata_fail(batch.as_deref(), "KEY_INVALID", &[key], "invalid key");
                continue;
            }
            match self.metadata_value(&what, key) {
                Some(value) => self.metadata_key_value(what.shown(), key, &value, batch.as_deref()),
                // A key this server does not serve is not set here,
                // rather than invalid or forbidden: the spec's
                // KEY_INVALID is about the name.
                None => {
                    self.metadata_not_set(what.shown(), key, batch.as_deref());
                    if key == "identity"
                        && let MetaTarget::User { uri, .. } = &what
                        && self.own_did_unknown(uri)
                    {
                        unknown_own_did = true;
                    }
                }
            }
        }
        self.close_batch(batch);
        if unknown_own_did {
            self.server_notice(&format!("mimid: {OWN_DID_UNKNOWN}"));
        }
    }

    /// Whether `uri` is the user's own and this front end, outside the
    /// agent's process, does not know their DID (decision
    /// mimid-1wgh.286): the one DID that is no record.
    pub(crate) fn own_did_unknown(&self, uri: &str) -> bool {
        matches!(self.shared.agent, crate::conn::Agent::Remote(_))
            && uri == self.shared.store.user()
    }

    /// `METADATA <target> LIST`: a `metadata` batch of the target's set
    /// keys, so empty for a user with no DID and for every channel.
    fn metadata_list(&mut self, target: &str) {
        let Some(what) = self.metadata_target(target) else {
            return;
        };
        let batch = self.open_batch("metadata", &[what.shown()], None);
        for key in what.keys() {
            if let Some(value) = self.metadata_value(&what, key) {
                self.metadata_key_value(what.shown(), key, &value, batch.as_deref());
            }
        }
        self.close_batch(batch);
    }

    /// `METADATA <target> SET` and `CLEAR`, both refused. `CLEAR` names
    /// every key with an asterisk, as the spec's `CLEAR` section says.
    fn metadata_refuse(&mut self, target: &str, verb: &str, key: Option<&String>) {
        let Some(what) = self.metadata_target(target) else {
            return;
        };
        let key = match (verb, key) {
            ("CLEAR", _) => "*".to_owned(),
            (_, Some(key)) if is_metadata_key(key) => key.clone(),
            (_, Some(key)) => {
                let key = key.clone();
                self.metadata_fail(None, "KEY_INVALID", &[&key], "invalid key");
                return;
            }
            (_, None) => {
                self.numeric("461", &["METADATA", "Not enough parameters"]);
                return;
            }
        };
        self.metadata_fail(
            None,
            "KEY_NO_PERMISSION",
            &[what.shown(), &key],
            "a MIMI identity comes from your MLS credential, not from the client",
        );
    }

    /// `METADATA * SUB <key>...`, bounded at [`MAX_METADATA_SUBS`]. A
    /// valid key is subscribed to whether or not this server serves it:
    /// "The server MUST allow clients to subscribe to any valid keys".
    fn metadata_sub(&mut self, target: &str, keys: &[String]) {
        if keys.is_empty() {
            self.numeric("461", &["METADATA", "Not enough parameters"]);
            return;
        }
        if self.metadata_target(target).is_none() {
            return;
        }
        let mut done: Vec<String> = Vec::new();
        for key in keys {
            if !is_metadata_key(key) {
                self.metadata_fail(None, "KEY_INVALID", &[key], "invalid key");
                continue;
            }
            if !self.metadata_subs.contains(key) && self.metadata_subs.len() >= MAX_METADATA_SUBS {
                // "the server does not process any further keys", and
                // the named key is the first one left out.
                self.metadata_fail(None, "TOO_MANY_SUBS", &[key], "too many subscriptions");
                break;
            }
            self.metadata_subs.insert(key.clone());
            done.push(key.clone());
        }
        self.metadata_keys_numeric("770", &done, None);
    }

    /// `METADATA * UNSUB <key>...`. A key not subscribed to is still
    /// answered as unsubscribed.
    fn metadata_unsub(&mut self, target: &str, keys: &[String]) {
        if keys.is_empty() {
            self.numeric("461", &["METADATA", "Not enough parameters"]);
            return;
        }
        if self.metadata_target(target).is_none() {
            return;
        }
        let mut done: Vec<String> = Vec::new();
        for key in keys {
            if !is_metadata_key(key) {
                self.metadata_fail(None, "KEY_INVALID", &[key], "invalid key");
                continue;
            }
            self.metadata_subs.remove(key);
            done.push(key.clone());
        }
        self.metadata_keys_numeric("771", &done, None);
    }

    /// `METADATA * SUBS`: a `metadata-subs` batch, empty when this
    /// connection has subscribed to nothing.
    fn metadata_subs_list(&mut self) {
        let batch = self.open_batch("metadata-subs", &[], None);
        let subscribed: Vec<String> = self.metadata_subs.iter().cloned().collect();
        self.metadata_keys_numeric("772", &subscribed, batch.as_deref());
        self.close_batch(batch);
    }

    /// `METADATA <target> SYNC`: the subscribed keys of the target, and
    /// of every member when it is a channel. No `RPL_METADATASYNCLATER`
    /// is sent: this server reads one key from its own store and has no
    /// load that would postpone it.
    fn metadata_sync(&mut self, target: &str) {
        let Some(what) = self.metadata_target(target) else {
            return;
        };
        let batch = self.open_batch("metadata", &[what.shown()], None);
        let subscribed: Vec<String> = self.metadata_subs.iter().cloned().collect();
        let mut whose = vec![what.clone()];
        if let MetaTarget::Channel { room, .. } = &what {
            let members: Vec<String> = self
                .channels
                .get(room)
                .map(|view| view.members.keys().cloned().collect())
                .unwrap_or_default();
            for uri in members {
                let nick = self.shared.names().identity(&uri).nick;
                whose.push(MetaTarget::User { uri, nick });
            }
        }
        for one in whose {
            for key in &subscribed {
                if let Some(value) = self.metadata_value(&one, key) {
                    self.metadata_message(one.shown(), key, &value, batch.as_deref());
                }
            }
        }
        self.close_batch(batch);
    }

    /// This client's own metadata as part of the registration burst,
    /// which the spec's "Notifications" section requires of a server
    /// whose client negotiated the capability while registering, as an
    /// empty batch when there is none. A client that took the
    /// capability without `batch` gets nothing, since there is then no
    /// batch to put it in.
    pub(crate) fn metadata_burst(&mut self) {
        let uri = self.shared.store.user().to_owned();
        let nick = self.shared.names().identity(&uri).nick;
        let me = MetaTarget::User { uri, nick };
        let batch = self.open_batch("metadata", &[me.shown()], None);
        for key in me.keys() {
            if let Some(value) = self.metadata_value(&me, key) {
                self.metadata_message(me.shown(), key, &value, batch.as_deref());
            }
        }
        self.close_batch(batch);
    }

    /// Whom `target` names, or `None` with `FAIL METADATA
    /// INVALID_TARGET` already sent. `*` is the user themself, as in
    /// meshIRCd.
    fn metadata_target(&mut self, target: &str) -> Option<MetaTarget> {
        if target == "*" {
            let uri = self.shared.store.user().to_owned();
            let nick = self.shared.names().identity(&uri).nick;
            return Some(MetaTarget::User { uri, nick });
        }
        if is_channel_name(target) {
            if let Some(room) = self.shown_room(target)
                && let Some(name) = self.channels.get(&room).map(|view| view.name.clone())
            {
                return Some(MetaTarget::Channel { name, room });
            }
        } else {
            match self.who(target) {
                Who::User(uri) => {
                    let nick = self.shared.names().identity(&uri).nick;
                    return Some(MetaTarget::User { uri, nick });
                }
                // The service has a nick and no keys, which is a target
                // whose metadata is not set rather than no target.
                Who::Service => {
                    return Some(MetaTarget::User {
                        uri: String::new(),
                        nick: SERVICE_NICK.to_owned(),
                    });
                }
                Who::Unknown => {}
            }
        }
        self.metadata_fail(None, "INVALID_TARGET", &[target], "invalid metadata target");
        None
    }

    /// The value of `key` for `what`, if it is set. The service has a
    /// nick and no keys.
    ///
    /// The state guard is dropped before the caller writes anything.
    pub(crate) fn metadata_value(&mut self, what: &MetaTarget, key: &str) -> Option<String> {
        match what {
            MetaTarget::User { uri, .. } if uri.is_empty() => None,
            MetaTarget::User { uri, .. } => {
                // The DID of whoever this is, the user's own included,
                // which no person record carries (bead mimid-i0id.16).
                if key == "identity" {
                    // Only `id`, plus `alsoKnownAs` when the log
                    // publishes did:key names: see
                    // [`Session::metadata`]. Read from the records
                    // as `Store::did_of` reads them, since a METADATA
                    // reply is written in step with the feed and does
                    // not wait; outside the agent's process the user's
                    // own is not there (`metadata_get` says so).
                    let state = self.shared.store.state();
                    let (did, did_keys) = if *uri == state.user {
                        (state.own_did.clone(), state.own_did_keys.clone())
                    } else {
                        let person = state
                            .person_of_user(uri)
                            .and_then(|key| state.people().get(key));
                        (
                            person.and_then(|person| person.did.clone()),
                            person
                                .map(|person| person.did_keys.clone())
                                .unwrap_or_default(),
                        )
                    };
                    return did.and_then(|did| identity_document(&did, &did_keys));
                }
                let state = self.shared.store.state();
                let person = state
                    .person_of_user(uri)
                    .and_then(|person| state.people().get(person))?;
                match key {
                    // The name this user gave this person, which is
                    // what the registry's key is for: a nick is the
                    // user URI's local part and is no one's name. It is
                    // local and not something the person published, so
                    // answering it claims nothing on their behalf.
                    "display-name" => person.display_name.clone(),
                    // `identity` is answered above, from the store.
                    _ => None,
                }
            }
            // A channel's name is the room's name with everything IRC
            // cannot carry in one filtered out (`names::new_channel`),
            // so the room's own name is the one to show.
            MetaTarget::Channel { room, .. } => {
                if key != "display-name" {
                    return None;
                }
                let state = self.shared.store.state();
                state.rooms().get(room).and_then(|room| room.name.clone())
            }
        }
    }

    /// `761 RPL_KEYVALUE`.
    fn metadata_key_value(&mut self, shown: &str, key: &str, value: &str, batch: Option<&str>) {
        self.metadata_numeric("761", &[shown, key, "*", value], batch);
    }

    /// `766 RPL_KEYNOTSET`.
    fn metadata_not_set(&mut self, shown: &str, key: &str, batch: Option<&str>) {
        self.metadata_numeric("766", &[shown, key, "key not set"], batch);
    }

    /// `770 RPL_METADATASUBOK`, `771 RPL_METADATAUNSUBOK` or `772
    /// RPL_METADATASUBS`, each key a parameter of its own and nothing at
    /// all for no key, over as many lines of `code` as the names take.
    ///
    /// A full list is 20 names of 64 octets, which no one line can
    /// carry, and `SUBS` reports the whole list however it was built up.
    /// A `SUB` or `UNSUB` is bounded by the command that asked for it,
    /// but this server's prefix and numeric are longer than the
    /// client's `METADATA * SUB `, so a command at the line limit is
    /// answered past it.
    fn metadata_keys_numeric(&mut self, code: &str, keys: &[String], batch: Option<&str>) {
        let overhead = format!(":{} {code} {} \r\n", self.shared.server, self.target()).len()
            + batch.map_or(0, |id| format!("@batch={id} ").len());
        for group in crate::line::pack_words(keys, crate::line::MAX_LINE.saturating_sub(overhead)) {
            let params: Vec<&str> = group.split(' ').collect();
            self.metadata_numeric(code, &params, batch);
        }
    }

    /// Queues numeric `code` as [`Session::numeric`] does, in `batch` if
    /// there is one.
    fn metadata_numeric(&mut self, code: &str, params: &[&str], batch: Option<&str>) {
        let mut all = vec![self.target()];
        all.extend(params.iter().map(|p| (*p).to_owned()));
        let mut out = Out::new(&self.shared.server, code, all);
        if let Some(id) = batch {
            out = out.tag("batch", id);
        }
        // A value is any string the store holds, so the line is cut to
        // fit rather than written past the limit.
        self.send_cut(out);
    }

    /// A `METADATA` server message, whose visibility is `*`: the key is
    /// visible to everyone.
    pub(crate) fn metadata_message(
        &mut self,
        shown: &str,
        key: &str,
        value: &str,
        batch: Option<&str>,
    ) {
        let server = self.shared.server.clone();
        let mut out = Out::new(
            &server,
            "METADATA",
            vec![
                shown.to_owned(),
                key.to_owned(),
                "*".to_owned(),
                value.to_owned(),
            ],
        );
        if let Some(id) = batch {
            out = out.tag("batch", id);
        }
        self.send_cut(out);
    }

    /// `FAIL METADATA <code>`, in `batch` if there is one. Every code
    /// here is one of the nine
    /// ~/PROJECT/IETF/specs/ircv3-registry-standard-replies.yml gives
    /// `METADATA`.
    fn metadata_fail(&mut self, batch: Option<&str>, code: &str, params: &[&str], why: &str) {
        let server = self.shared.server.clone();
        let mut all = vec!["METADATA".to_owned(), code.to_owned()];
        all.extend(params.iter().map(|p| (*p).to_owned()));
        all.push(why.to_owned());
        let mut out = Out::new(&server, "FAIL", all);
        if let Some(id) = batch {
            out = out.tag("batch", id);
        }
        self.send(&out);
    }
    fn ison(&mut self, line: &Line) {
        let names = self.shared.names();
        let present: Vec<String> = line
            .params
            .iter()
            .flat_map(|p| p.split(' '))
            .filter(|n| !n.is_empty())
            .filter_map(|n| {
                names
                    .every_nick()
                    .find(|(nick, _)| fold(nick) == fold(n))
                    .map(|(nick, _)| nick.to_owned())
            })
            .collect();
        drop(names);
        self.numeric("303", &[&present.join(" ")]);
    }

    fn userhost(&mut self, line: &Line) {
        let mut replies = Vec::new();
        for nick in line.params.iter().flat_map(|p| p.split(' ')).take(5) {
            match self.who(nick) {
                Who::User(uri) if parse_user_uri(nick).is_none() => {
                    let who = self.shared.names().identity(&uri);
                    replies.push(format!("{}=+{}@{}", who.nick, who.user, who.host));
                }
                Who::Service => {
                    replies.push(format!(
                        "{SERVICE_NICK}=+{SERVICE_USER}@{}",
                        self.shared.server
                    ));
                }
                _ => {}
            }
        }
        self.numeric("302", &[&replies.join(" ")]);
    }

    /// `SETNAME`: refused, always, with `FAIL SETNAME
    /// CANNOT_CHANGE_REALNAME` (~/PROJECT/IETF/specs/ircv3-setname.md:84-89,
    /// "If the server rejects the change for any other reason, it MUST
    /// send a `FAIL` message with the `CANNOT_CHANGE_REALNAME` code and
    /// an appropriate description of the reason").
    ///
    /// There is nothing for the command to change. The realname this
    /// front end reports is the user URI itself, in 352's last parameter
    /// and in 311's, and MIMI carries no display name a client may set:
    /// protocol-07's only profile is the `UserProfile` a provider's
    /// identity service returns for an `identifierQuery`, room-policy-04
    /// names "Nickname" in its terminology alone, and mimi-content-10
    /// carries no name for a sender. So a `SETNAME` asks to change the
    /// identity the provider authenticates, and the only other reading --
    /// a name this one connection reports to itself -- tells the user
    /// something no peer will ever see. Decision mimid-1wgh.146 records
    /// both readings; the `setname` capability is never advertised, and
    /// no `NAMELEN` token with it, which is what lets the command be
    /// refused at all (:28-37).
    ///
    /// INVALID_REALNAME (:79-82) is not used: the refusal is not about
    /// the value sent, and is the same for every value, so the parameter
    /// is not read and a bare `SETNAME` is not 461 either. This declines
    /// :32-34's SHOULD ("the server SHOULD handle it silently (with no
    /// response), as historic implementations did"): a user who types
    /// `/setname` and is answered with silence cannot tell it from
    /// success, and the FAIL carries the spec's own code, so a client
    /// that knows `setname` shows the reason.
    fn setname(&mut self) {
        let server = self.shared.server.clone();
        self.send_cut(Out::new(
            &server,
            "FAIL",
            vec![
                "SETNAME".to_owned(),
                "CANNOT_CHANGE_REALNAME".to_owned(),
                "your realname here is your MIMI user URI, which only your provider sets"
                    .to_owned(),
            ],
        ));
    }

    /// ADMIN: who runs this agent and how to reach them, in the four
    /// replies the Modern IRC Client Protocol §"ADMIN message" names --
    /// 256 RPL_ADMINME, 257 RPL_ADMINLOC1, 258 RPL_ADMINLOC2 and 259
    /// RPL_ADMINEMAIL, whose numbers and parameters come from Modern's
    /// own numerics section and not from RFC 2812.
    ///
    /// A `<target>` is answered only when it names this server: `*`, the
    /// configured server name, the user's own nick or [`SERVICE_NICK`],
    /// which are the only clients connected here. Any other name is 402
    /// ERR_NOSUCHSERVER, another wildcard included, because Modern makes
    /// a client target mean the server that client is connected to and
    /// every other nick this front end knows belongs to someone at a
    /// provider, who is connected to no server of mimid's.
    ///
    /// The text of 257, 258 and 259 is INVENTED, NOT FROM SPEC: Modern
    /// says the last parameter of all three varies wildly. 259 carries
    /// the user's MIMI address where Modern requires an email address,
    /// which is the one MUST this crate does not meet (see its
    /// `# Limitations`). Decision mimid-1wgh.142 carries that reading,
    /// why an empty parameter is no target, and why no mask is matched.
    /// `SUMMON <user> [<target> [<channel>]]`: a nudge in the private
    /// room with that user, naming the channel if one was given, then
    /// 342 `RPL_SUMMONING` (decision mimid-1wgh.167).
    ///
    /// RFC 2812 §4.5 wrote to the tty of a user with a shell on the IRC
    /// daemon's host. Everything that made that work has an equivalent
    /// here: "the user is logged in" is reachability, which is why a
    /// user no client of whose is in a shared group is 444
    /// `ERR_NOLOGIN`; and "can write to the user's tty" is the message
    /// this sends, which their own agent turns into a notification.
    /// §4.5's MUST is conditional -- "if summon is not enabled in a
    /// server, it MUST return the ERR_SUMMONDISABLED numeric" -- so 445
    /// was never the only answer, and this server enables it.
    ///
    /// The body is INVENTED, NOT FROM SPEC: mimid writes it, and it goes
    /// out as the user's own message, so it is kept to the shortest line
    /// that says who is wanted and where. The user URI leads it, where
    /// IRC would put a nick, because that is what names the recipient to
    /// their own agent: a nick is this connection's name for them and
    /// means nothing on their side. It leads as a Markdown mention link
    /// to that URI (mimi-content-10 §5.4), so their agent can tell it is
    /// a mention without matching their nick in text (bead
    /// mimid-1wgh.168).
    async fn summon(&mut self, line: &Line) {
        let Some(whom) = line.param(0).filter(|whom| !whom.is_empty()) else {
            // §5.2: "<command> :No recipient given (<command>)".
            self.numeric("411", &["No recipient given (SUMMON)"]);
            return;
        };
        let whom = whom.to_owned();
        let server = self.shared.server.clone();
        if let Some(at) = line.param(1).filter(|at| !at.is_empty())
            && at != "*"
            && !at.eq_ignore_ascii_case(&server)
        {
            self.numeric("402", &[echoed(at), "No such server"]);
            return;
        }
        // The channel is the one they are asked to come to, so it has to
        // be one this connection shows; its shown name goes in the body
        // rather than what was typed. 403 is not in §4.5's list, which
        // names no channel error at all, and is the refusal every other
        // unknown channel gets here.
        let named = match line.param(2).filter(|name| !name.is_empty()) {
            Some(name) => {
                let Some(room) = self.shown_room(name) else {
                    self.numeric("403", &[echoed(name), "No such channel"]);
                    return;
                };
                self.channels.get(&room).map(|view| view.name.clone())
            }
            None => None,
        };
        let Who::User(uri) = self.who(&whom) else {
            self.numeric("401", &[echoed(&whom), "No such nick/channel"]);
            return;
        };
        let nick = self.shared.names().identity(&uri).nick;
        // "the user is logged in": `Some(0)` says no client of theirs is
        // in any group shared with this user, so nothing sent reaches
        // them (`Person::clients`). `None` is nothing counted yet, which
        // that field says to read as nothing known and not as zero.
        let reachable = {
            let state = self.shared.store.state();
            state
                .person_of_user(&uri)
                .and_then(|person| state.people().get(person))
                .and_then(|person| person.clients)
        };
        if reachable == Some(0) {
            self.numeric("444", &[&nick, "User not logged in"]);
            return;
        }
        let room = match self.direct_for(&uri).await {
            Ok(key) => key,
            Err(error) => {
                self.numeric(
                    "404",
                    &[
                        &nick,
                        &one_line(&format!("Cannot send: {}", with_causes(&error))),
                    ],
                );
                return;
            }
        };
        let mention = mention_link(&format!("@{nick}"), &uri);
        let body = match &named {
            Some(channel) => format!("{mention}: please come to {channel}"),
            None => format!("{mention}: please come to this conversation"),
        };
        let store = self.store();
        let message_key = store.new_key();
        self.own_sends.insert(message_key.clone());
        let mut options = SendOptions::new();
        options.body_type = BodyType::Markdown;
        match store
            .send_message(message_key.clone(), &room, &body, &[], &options)
            .await
        {
            Ok(sent) => {
                self.tell_if_queued(&nick, &sent);
                self.save().await;
                // §5.2: "<user> :Summoning user to IRC".
                self.numeric("342", &[&nick, "Summoning user to IRC"]);
            }
            Err(error) => {
                self.own_sends.remove(&message_key);
                self.numeric(
                    "404",
                    &[
                        &nick,
                        &one_line(&format!("Cannot send: {}", with_causes(&error))),
                    ],
                );
            }
        }
    }

    /// Whether `target` names a server this front end can answer for:
    /// absent, empty or `*`, its own name, or a nick this run has given.
    ///
    /// Modern says of both `ADMIN` and `VERSION` that "if `<target>` is
    /// a client, the information for the server that client is connected
    /// to is requested", and reserves `ERR_NOSUCHSERVER` for when "a
    /// matching server cannot be found". A nick this run has given is a
    /// client of this server by this front end's own account: `WHOIS`
    /// answers 312 naming this server for every one of them. Refusing
    /// the same nick here contradicted that, which bead mimid-1wgh.144's
    /// sibling mimid-1wgh.152 found; the set accepted is now exactly the
    /// set 312 is sent for.
    fn names_this_server(&self, target: Option<&str>) -> bool {
        let Some(target) = target.filter(|target| !target.is_empty()) else {
            return true;
        };
        let server = &self.shared.server;
        target == "*"
            || target.eq_ignore_ascii_case(server)
            || is_service_nick(target)
            || fold(target) == fold(&self.me().nick)
            || self.shared.names().user_of(target).is_some()
    }

    /// `VERSION [<target>]`: 351 and the `RPL_ISUPPORT` replies, which
    /// Modern's "VERSION message" says a server SHOULD answer with
    /// (bead mimid-1wgh.140.7). 351 is
    /// `<client> <version> <server> :<comments>`.
    fn version(&mut self, line: &Line) {
        if !self.names_this_server(line.param(0)) {
            let target = line.param(0).unwrap_or_default().to_owned();
            self.numeric("402", &[echoed(&target), "No such server"]);
            return;
        }
        let server = self.shared.server.clone();
        self.numeric(
            "351",
            &[
                crate::conn::VERSION,
                &server,
                "one user's MIMI agent, serving this user only",
            ],
        );
        self.send_isupport();
    }

    fn admin(&mut self, line: &Line) {
        let me = self.me();
        let server = self.shared.server.clone();
        if !self.names_this_server(line.param(0)) {
            let target = line.param(0).unwrap_or_default().to_owned();
            self.numeric("402", &[echoed(&target), "No such server"]);
            return;
        }
        // 256's `<server>` is optional and goes out as a middle
        // parameter, before the text Modern lets a server vary.
        self.numeric("256", &[&server, "Administrative info"]);
        self.numeric_cut("257", &[&format!("The mimid agent of {}", me.uri)]);
        self.numeric_cut(
            "258",
            &[&format!(
                "Run by its own user; {} serves this user's identity, not this agent",
                me.host
            )],
        );
        self.numeric_cut(
            "259",
            &[&format!(
                "{}@{} (a MIMI address, not an email address)",
                me.user, me.host
            )],
        );
    }

    /// LUSERS: this user, their clients and their channels, in the seven
    /// numerics Modern §"LUSERS message" lists. That section makes 251
    /// RPL_LUSERCLIENT and 255 RPL_LUSERME a MUST and 252 RPL_LUSEROP,
    /// 253 RPL_LUSERUNKNOWN, 254 RPL_LUSERCHANNELS, 265 RPL_LOCALUSERS
    /// and 266 RPL_GLOBALUSERS a SHOULD; 265 and 266 carry the two
    /// optional parameters their own numerics make a further SHOULD.
    /// Modern gives the command "Parameters: None", so nothing the
    /// client sent is read: RFC 2812's `<mask>` and `<target>` are not
    /// this command, and reading them would answer 461 or 402 where
    /// Modern defines no parameter at all.
    ///
    /// Which number each one is, and why it is the truthful one here
    /// (decision mimid-1wgh.142):
    ///
    /// - 251: one user, who is invisible, since `MODE <own nick>` answers
    ///   `221 +i` and 004 advertises `i` as the one user mode; and zero
    ///   *other* servers, which is Modern's word. meshIRCd counts itself
    ///   there (`main.go:1676`), so a script written against it reads 0
    ///   here.
    /// - 252: no IRC operator exists, which is what a server that
    ///   answers OPER with 491 must say (decision mimid-1wgh.141).
    /// - 253: the connections admitted under the agent's caps that have
    ///   not logged in
    ///   ([`mimid_agent_store::credentials::limits::Limiter::unauthenticated`]),
    ///   which is Modern's "unknown state". One that has logged in is in
    ///   255 instead and in neither for no observable instant: its place
    ///   under the caps is given up and its place in the registry taken
    ///   in one turn, with no await between (`crate::register`).
    /// - 254: the channels this connection shows. A channel exists on
    ///   this server exactly when a room the user is in has a channel
    ///   name, and a one-to-one room is a query with no channel name
    ///   ([`crate::names`]), so it is not counted; LIST walks the same
    ///   set.
    /// - 255, 265 and 266: the registered connections of this front end,
    ///   which is the user's own clients and the multi-device fact IRC
    ///   has no other place for, with the most seen at one time since
    ///   the daemon started. There is no server link, so global is
    ///   local and 266 repeats 265.
    ///
    /// 252, 253 and 254 can be 0 where Modern calls each a positive
    /// integer, and 251 and 255 keep Modern's sentence, which reads "1
    /// users" for one user: the numbers are in no separate parameter
    /// there, and the section says a client SHOULD NOT parse that text.
    fn lusers(&mut self) {
        let clients = self.shared.session_count().to_string();
        let peak = self.shared.peak_sessions().to_string();
        let unknown = self.shared.credentials.limiter().unauthenticated();
        let channels = self.channels.len();
        self.numeric("251", &["There are 1 users and 1 invisible on 0 servers"]);
        self.numeric("252", &["0", "operator(s) online"]);
        self.numeric("253", &[&unknown.to_string(), "unknown connection(s)"]);
        self.numeric("254", &[&channels.to_string(), "channels formed"]);
        self.numeric("255", &[&format!("I have {clients} clients and 0 servers")]);
        self.numeric(
            "265",
            &[
                &clients,
                &peak,
                &format!("Current local users {clients}, max {peak}"),
            ],
        );
        self.numeric(
            "266",
            &[
                &clients,
                &peak,
                &format!("Current global users {clients}, max {peak}"),
            ],
        );
    }

    /// LINKS: this server, alone. Modern §"LINKS message" requires zero
    /// or more 364 RPL_LINKS and then one 365 RPL_ENDOFLINKS, and says a
    /// server MAY omit any server on the network, itself included, so
    /// one self-entry is a correct answer for a network of one and the
    /// way a client learns there is none. Its shape is that section's
    /// own reply example: `<server1>` and `<server2>` are this server
    /// and the hopcount is 0, with the server info WHOIS 312 sends.
    /// 365's first parameter is the literal `*` its numeric gives.
    ///
    /// The provider and every peer are left out: they are not IRC
    /// servers, and naming them would describe mimid's topology to
    /// anything that asks (bead mimid-1wgh.140.1). Modern gives the
    /// command "Parameters: None", so nothing the client sent is read.
    /// `LINKS` (bead mimid-1wgh.140.17): this agent, and nothing else.
    ///
    /// Modern gives LINKS "Parameters: None" -- RFC 2812's `[[<remote
    /// server>] <server mask>]` is gone -- so a parameter is not part of
    /// the command and is ignored rather than matched; this is not LIST's
    /// case (mimid-1wgh.140.14). "Servers MAY omit some or all servers
    /// on the network, including itself", and there is one to name.
    fn links(&mut self) {
        let server = self.shared.server.clone();
        self.numeric("364", &[&server, &server, "0 mimid-agent"]);
        self.numeric("365", &["*", "End of /LINKS list"]);
    }

    /// `KICK <channel> <nick>[,<nick>...] [:<reason>]`: removes each user
    /// from the room, participant list and clients both, as the service's
    /// `remove` does (decision mimid-1wgh.182). The reason is not sent:
    /// a MIMI removal has no field for one.
    async fn kick(&mut self, line: &Line) {
        let (Some(channel), Some(nicks)) = (line.param(0), line.param(1)) else {
            self.numeric("461", &["KICK", "Not enough parameters"]);
            return;
        };
        match self.take_out(channel, nicks).await {
            // Queued is not failed (bead mimid-7n7n.26).
            Ok(Outcome::Queued) => self.tell_if_change_queued(
                &format!("your removal of {nicks} from {channel}"),
                Outcome::Queued,
            ),
            Ok(_) => self.server_notice(&format!(
                "mimid: {nicks} removed from {channel}; only a new invite brings them back"
            )),
            Err(TakeOutError::NoChannel) => self.numeric("403", &[channel, "No such channel"]),
            Err(TakeOutError::NoNick(nick)) => {
                self.numeric("401", &[&nick, "No such nick/channel"]);
            }
            Err(TakeOutError::Failed(error)) => {
                self.server_notice(&format!(
                    "mimid: removing {nicks} from {channel}: {}",
                    with_causes(&error)
                ));
            }
        }
    }

    /// Takes the users `nicks` (comma-separated nicks or user URIs) off
    /// the participant list of the room shown as `channel`, every client
    /// with them, in one Commit each (room-policy-04 §8.1.2
    /// `canRemoveParticipant`; decision mimid-1wgh.182): `KICK`. The
    /// service's `remove` and `kick` are the shared module's
    /// (`mimid_agent_store::service::rooms`). Nothing is sent unless every
    /// name is known.
    async fn take_out(&mut self, channel: &str, nicks: &str) -> Result<Outcome, TakeOutError> {
        let key = self.shown_room(channel).ok_or(TakeOutError::NoChannel)?;
        let mut users = Vec::new();
        for nick in nicks.split(',').filter(|n| !n.is_empty()) {
            match self.who(nick) {
                Who::User(uri) => users.push(uri),
                _ => return Err(TakeOutError::NoNick(nick.to_owned())),
            }
        }
        if users.is_empty() {
            return Err(TakeOutError::NoNick(nicks.to_owned()));
        }
        let store = self.store();
        let mut changes = MemberChanges::new();
        changes.remove = users;
        let outcome = store
            .change_members(&key, &changes)
            .await
            .map_err(TakeOutError::Failed)?;
        self.save().await;
        Ok(outcome)
    }

    async fn invite(&mut self, line: &Line) {
        let (Some(nick), Some(channel)) = (line.param(0), line.param(1)) else {
            self.numeric("461", &["INVITE", "Not enough parameters"]);
            return;
        };
        let Some(key) = self.shown_room(channel) else {
            self.numeric("442", &[channel, "You're not on that channel"]);
            return;
        };
        let Who::User(user) = self.who_or_address(nick) else {
            self.numeric("401", &[nick, "No such nick/channel"]);
            return;
        };
        let mut changes = MemberChanges::new();
        changes.invite.push(user.clone());
        let store = self.store();
        match store.change_members(&key, &changes).await {
            Ok(Outcome::ConsentRequested {
                user,
                room,
                already_pending,
            }) => {
                let state = if already_pending {
                    "is already pending"
                } else {
                    "was sent"
                };
                self.server_notice(&format!(
                    "mimid: inviting {nick} to {channel} waits for their consent: the request                      for {room} {state}; retry after they allow it"
                ));
                let _ = user;
                self.save().await;
            }
            Ok(outcome) => {
                self.tell_if_change_queued(&format!("your invite of {nick} to {channel}"), outcome);
                let who = self.shared.names().identity(&user);
                let name = self.channels[&key].name.clone();
                self.numeric("341", &[&who.nick, &name]);
                self.save().await;
            }
            Err(error) => self.server_notice(&format!(
                "mimid: inviting {nick} to {channel}: {}",
                with_causes(&error)
            )),
        }
    }

    /// REHASH: reads the daemon's configuration file again and says what
    /// it could and could not apply (§7.38; bead mimid-1wgh.140.4).
    ///
    /// Modern §"REHASH message" gives the command "Parameters: None" and
    /// has no MUST in it, so what is sent and in what order is this
    /// daemon's choice: a NOTICE naming each setting that changed, then
    /// 382 RPL_REHASHING last, when the work is already done. 382 is
    /// therefore a report and not a promise, and a reload that read
    /// nothing -- no file, a file that will not parse, a target that is
    /// not this server -- sends the NOTICE alone. The NOTICEs are
    /// mimid's own: INVENTED, NOT FROM SPEC, since Modern defines only
    /// 382 and 481 here.
    ///
    /// Each NOTICE names the setting and never its value. A value in
    /// `[tls.acme.acme_dns] password` is a secret whose type redacts its
    /// own `Debug`, and a line built as `key = value` would carry it
    /// past that redaction onto a wire that may be cleartext (decision
    /// mimid-1wgh.92) and into the log.
    ///
    /// Modern's "Servers MAY accept, as an optional argument, the name of
    /// a remote server that should be rehashed instead of the current
    /// one" is a MAY, and this one does not: there is no network behind
    /// the port (`LINKS` lists this server alone). A parameter naming
    /// something else is refused rather than read as this server, which
    /// is what AGENTS.md's "reject bad input rather than guessing" asks
    /// and what `ADMIN` does with the same target. It is a NOTICE and
    /// not the 402 `ADMIN` sends, because 402 is not among the two
    /// numerics Modern gives this command.
    async fn rehash(&mut self, line: &Line) {
        let server = self.shared.server.clone();
        if let Some(target) = line.param(0).filter(|target| !target.is_empty())
            && target != "*"
            && !target.eq_ignore_ascii_case(&server)
        {
            self.server_notice(&format!(
                "REHASH: {server} rehashes itself only; it has no link to another server"
            ));
            return;
        }
        let Some(reload) = self.shared.reload() else {
            self.server_notice(
                "REHASH: this daemon was not started from a configuration file, \
                 so there is nothing to read again",
            );
            return;
        };
        let path = reload.config_file();
        // The daemon writes the one log line for the reload and needs
        // to know what asked; the user asking is answered in NOTICEs
        // below either way (decision mimid-1wgh.404).
        let done = reload.reload("REHASH").await;
        if let Some(why) = &done.failed {
            self.server_notice_cut(&format!(
                "REHASH: {why}; every setting in use is what it was"
            ));
            return;
        }
        if done.applied.is_empty() && done.needs_restart.is_empty() {
            self.server_notice_cut(&format!("REHASH: {path} has not changed"));
        }
        // One line per setting, so the output is proportional to what
        // changed and no line has to be cut: the count is bounded by the
        // configuration's keys and each name is short.
        for key in &done.applied {
            self.server_notice(&format!("REHASH: {key} is now in use"));
        }
        for key in &done.needs_restart {
            self.server_notice(&format!(
                "REHASH: {key} changed in the file and needs a restart to take effect"
            ));
        }
        let shown = config_file_param(
            &self.shared.server,
            &self.target(),
            &path,
            self.caps.message_tags,
        );
        if shown == "*" {
            // The path cannot be a middle parameter, so it goes where a
            // space or a colon is allowed and CR and LF are taken out
            // (`one_line`).
            self.server_notice_cut(&format!("REHASH: the configuration file is {path}"));
        }
        self.numeric("382", &[&shown, "Rehashing"]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clientinfo_is_complete_within_the_line_budget() {
        let all = clientinfo();
        for room in [40, 80, 120, 400] {
            let lines = clientinfo_lines(room);
            assert!(lines.len() > 1, "{room}: {lines:?}");
            assert!(
                lines.iter().all(|line| line.len() <= room),
                "{room}: {lines:?}"
            );
            let seen: Vec<&str> = lines
                .iter()
                .map(|line| {
                    line.strip_prefix("CLIENTINFO ")
                        .unwrap_or_else(|| panic!("{line:?}"))
                })
                .flat_map(|tokens| tokens.split_whitespace())
                .collect();
            assert_eq!(seen, all, "{room}");
        }
        assert!(
            clientinfo_lines(400)
                .iter()
                .any(|line| line.contains(" CALL-SIGNAL "))
        );
        assert!(
            clientinfo_lines(400)
                .iter()
                .any(|line| line.contains(" MEDIA-SECRET "))
        );
    }

    /// The same user, under `nick`, with the window `from` to `to`.
    fn entry(nick: &str, from: Option<u64>, to: Option<u64>) -> WhoWas {
        WhoWas {
            who: crate::names::identity_under("mimi://example.com/u/someone", nick),
            from,
            to,
        }
    }

    /// Oracle: the Reply Examples of Modern's "WHOWAS message", whose
    /// no-such-nick pair is taken byte for byte with the server name
    /// substituted, and the parameters of `RPL_WHOWASUSER (314)`,
    /// `RPL_WHOISSERVER (312)`, `RPL_ENDOFWHOWAS (369)` and
    /// `ERR_WASNOSUCHNICK (406)`
    /// (~/PROJECT/IETF/specs/ircdocs-modern.html,
    /// ~/PROJECT/IETF/specs/ircdocs-modern-numerics.yml).
    ///
    /// 314's and 312's last parameters carry no `:`, which the examples
    /// show both ways (inspircd writes `:Realname`, ergo `Realname`):
    /// the delimiter is optional where the value needs none, and
    /// `Out::to_wire` writes it only where it does. The time is the
    /// fixture's own field, never the clock.
    #[test]
    fn whowas_lines_match_moderns_reply_examples() {
        let held = [entry("someone", Some(1_500), None)];
        let found = whowas_lines("server.example", "val", "someone", &held);
        let wire: Vec<String> = found.iter().map(|o| o.to_wire(false)).collect();
        assert_eq!(
            wire,
            [
                ":server.example 314 val someone someone example.com * mimi://example.com/u/someone\r\n",
                ":server.example 312 val someone server.example :mimid-agent; this nick has meant them since 1970-01-01T00:00:01.500Z\r\n",
                ":server.example 369 val someone :End of WHOWAS\r\n",
            ]
        );

        // A nick given up, and one the history has no start for: a pair
        // of lines each, newest first, and one 369 for the lot (bead
        // mimid-1wgh.140.8).
        let older = [
            entry("someone", Some(1_500), None),
            entry("someone", Some(500), Some(1_000)),
            entry("someone", None, Some(400)),
        ];
        let found = whowas_lines("server.example", "val", "someone", &older);
        let wire: Vec<String> = found.iter().map(|o| o.to_wire(false)).collect();
        assert_eq!(wire.len(), 7, "{wire:#?}");
        assert!(
            wire[3].ends_with(
                ":mimid-agent; this nick meant them from 1970-01-01T00:00:00.500Z \
                 to 1970-01-01T00:00:01.000Z\r\n"
            ),
            "{:?}",
            wire[3]
        );
        assert!(
            wire[5]
                .ends_with(":mimid-agent; this nick meant them until 1970-01-01T00:00:00.400Z\r\n"),
            "{:?}",
            wire[5]
        );
        assert_eq!(
            wire[6],
            ":server.example 369 val someone :End of WHOWAS\r\n"
        );

        let missing = whowas_lines("server.example", "val", "someone", &[]);
        let wire: Vec<String> = missing.iter().map(|o| o.to_wire(false)).collect();
        assert_eq!(
            wire,
            [
                ":server.example 406 val someone :There was no such nickname\r\n",
                ":server.example 369 val someone :End of WHOWAS\r\n",
            ]
        );
    }

    /// Oracle: Modern's "WHOWAS message" gives "Parameters: `<nick>
    /// [<count>]`", so the nick is the first parameter. WHOIS beside it
    /// reads `params.last()`, which would make `WHOWAS someone 2` ask
    /// about the nick "2".
    #[test]
    fn whowas_reads_the_nick_from_its_first_parameter() {
        for (line, nick) in [
            ("WHOWAS someone", Some("someone")),
            ("WHOWAS someone 2", Some("someone")),
            ("WHOWAS someone 2 *.edu", Some("someone")),
            ("WHOWAS :someone", Some("someone")),
            ("WHOWAS Someone -1", Some("Someone")),
            // One nick, not RFC 2812's list: this is a nick no run gave.
            ("WHOWAS a,b", Some("a,b")),
            ("WHOWAS", None),
            ("WHOWAS :", None),
        ] {
            let parsed = crate::line::parse(line).expect("a verb and its parameters");
            assert_eq!(whowas_nick(&parsed), nick, "{line}");
        }
    }

    /// Oracle: Modern's `RPL_ENDOFWHOWAS (369)` marks the end of the
    /// reply for the nickname `<nick>` and comes after every other
    /// WHOWAS numeric. The found lines carry the nick as the daemon gave it;
    /// 406 carries the spelling the client sent, which is all there is.
    #[test]
    fn every_whowas_reply_ends_369_and_names_one_nick() {
        let held = [entry("someone", Some(0), None)];
        let found = whowas_lines("server.example", "val", "SOMEONE", &held);
        let codes: Vec<&str> = found.iter().map(|o| o.command.as_str()).collect();
        assert_eq!(codes, ["314", "312", "369"]);
        for out in &found {
            assert_eq!(out.params[1], "someone", "{}", out.to_wire(false));
        }

        let missing = whowas_lines("server.example", "val", "SOMEONE", &[]);
        let codes: Vec<&str> = missing.iter().map(|o| o.command.as_str()).collect();
        assert_eq!(codes, ["406", "369"]);
        for out in &missing {
            assert_eq!(out.params[1], "SOMEONE", "{}", out.to_wire(false));
        }
    }
    /// Oracle: `RPL_REHASHING (382)`'s shape `<client> <config file>
    /// :Rehashing` and the parameter grammar of Modern §"Parameters",
    /// with its 512-octet line (§"Message Format"), written out by hand.
    /// A configured path is not this crate's to bound, so each class the
    /// grammar refuses becomes `*`, and so does one that fits the
    /// grammar and not the line.
    #[test]
    fn a_config_path_that_cannot_be_one_parameter_is_sent_as_a_star() {
        let param = |path: &str| config_file_param("mimid.invalid", "alice-a", path, false);
        assert_eq!(param("/etc/mimid/agent.toml"), "/etc/mimid/agent.toml");
        for path in [
            "",
            "/etc/my config.toml",
            "/etc/a\rb.toml",
            "/etc/a\nb.toml",
            "/etc/a\0b.toml",
            ":/etc/mimid.toml",
        ] {
            assert_eq!(param(path), "*", "{path:?}");
        }
        // The line and not the path decides the length: `:mimid.invalid
        // 382 alice-a ` and the trailing `Rehashing\r\n` are in the
        // budget too, so the longest path that fits is shorter than 512.
        let prefix = ":mimid.invalid 382 alice-a ".len();
        let suffix = " Rehashing\r\n".len();
        let fits = "a".repeat(crate::line::MAX_LINE - prefix - suffix);
        assert_eq!(param(&fits), fits);
        let one_too_many = "a".repeat(fits.len() + 1);
        assert_eq!(param(&one_too_many), "*");
        // The path the grammar and the limit both allow really is one
        // parameter of the line sent.
        let out = Out::new(
            "mimid.invalid",
            "382",
            vec![
                "alice-a".to_owned(),
                param("/etc/mimid/agent.toml"),
                "Rehashing".to_owned(),
            ],
        );
        assert_eq!(
            out.to_wire(false),
            ":mimid.invalid 382 alice-a /etc/mimid/agent.toml Rehashing\r\n"
        );
    }

    /// Oracle: bead mimid-i0id.11's minimal `{"id":"<did>"}`, with
    /// decision mimid-1wgh.97's did:key names as `alsoKnownAs` beside
    /// it, and peer-written text JSON-escaped rather than spliced in.
    #[test]
    fn identity_metadata_carries_the_did_key_names_as_json() {
        let did = "did:webvh:QmX:a.example";
        assert_eq!(
            identity_document(did, &[]).as_deref(),
            Some("{\"id\":\"did:webvh:QmX:a.example\"}")
        );
        let keys = [
            "did:key:z6MkFirst".to_owned(),
            "did:key:z6Mk\"\\\r\n".to_owned(),
        ];
        let value = identity_document(did, &keys).expect("json");
        assert_eq!(
            value,
            "{\"id\":\"did:webvh:QmX:a.example\",\"alsoKnownAs\":[\"did:key:z6MkFirst\",\"did:key:z6Mk\\\"\\\\\\r\\n\"]}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&value).expect("valid JSON");
        assert_eq!(parsed["id"], did);
        assert_eq!(parsed["alsoKnownAs"][0], "did:key:z6MkFirst");
        assert_eq!(parsed["alsoKnownAs"][1], "did:key:z6Mk\"\\\r\n");
    }
}
