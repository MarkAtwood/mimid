//! Store records and changes as IRC lines (docs/design/agent-frontends.md
//! §4 "The mapping", §7).
//!
//! | Store | IRC |
//! |---|---|
//! | Active room | Channel: JOIN, 332 (the subject, the name and the room URI), 333 when the subject's setter and time are known (§7.14), 353/366 |
//! | Subject changed | TOPIC from the Commit's sender, or from the server if not known (§7.14) |
//! | Participants | NAMES, `@` for a role holding a moderation capability (decision mimid-1wgh.203); banned users (role 1) left out |
//! | Members changed | JOIN and PART of others; MODE +o/-o from the server |
//! | The user out of a room | PART from the user, with the reason the user gave on another connection of this daemon, else "no longer in this room" (§7.16) |
//! | Room deleted here | PART from the user, "deleted here" |
//! | Message | PRIVMSG from the sender's hostmask, `msgid` and `time`; `/me ` text as ACTION |
//! | Message whose received text was past the store's limit (decision mimid-1wgh.381) | `[message too long to show: N KiB]` in place of the text, live, edited and from CHATHISTORY; N is the stored octet count in KiB, rounded up (decision mimid-1wgh.385) |
//! | Message in a one-to-one room | PRIVMSG to the user's nick from the other user, or to the other user's nick from the user: a private query (§7.32) |
//! | Call to join (§7.24) | ACTION from the sender after the text: `call: <description> <<url>>`, or `(not a web link: <url>)` for a URL that is not `https` or `wss` |
//! | On behalf of (§7.28) | `<name> (via <sender>): <text>`, unless the text starts with the name |
//! | Reply | The text after `<nick>: `, the replied-to sender's nick, unless it starts so already; `+draft/reply=<msgid>` of a stored message |
//! | Edit | PRIVMSG `(edited) <text>`, its own msgid, `+draft/reply` naming the first version |
//! | Retraction | NOTICE from the server: `<nick> retracted a message` |
//! | Reaction (§7.27) | TAGMSG from the reacting user, `+draft/react` and `+draft/reply`; without message-tags an ACTION `reacted <reaction> to <nick>` |
//! | Reaction taken back | TAGMSG with `+draft/unreact`; without message-tags an ACTION `took back <reaction> from <nick>` |
//! | Notice of the agent's | NOTICE from the server, with the notice's text; an identity notice gains a line naming the service command that acts on it (`crate::identity::notice_hint`). One about a room goes to its channel. One of the system Chat, about the account, the agent or a person (`NoticeKind::is_account_level`), is a NOTICE from the `*mimid` service nick to the user's own nick (`crate::system`; bead mimid-7n7n.28) |
//! | Sender trust (docs/design/identity-trust.md §6.1) | `[changed identity] `, `[certificate unverified] ` or `[unverified device] ` before the first line of a marked message, an edit's `(edited) `, a retraction NOTICE's text and a reaction's ACTION; `reviewcommit.com/trust=<trust>` on the first line of every received message, edit, REDACT, retraction NOTICE and reaction TAGMSG that has one (bead mimid-hehk.126) |
//! | Pending invite | `:<inviter> INVITE <nick> #<channel>`, the channel the room will have (§7.13); `&invite-<number>` if its Welcome could not be read |
//! | Message of more than [`MAX_MESSAGE_LINES`] lines (bead mimid-hehk.104) | Its first [`MAX_MESSAGE_LINES`] lines, then a NOTICE from the server to the same target, `the rest of this message is too long to show here (<n> octets)`, live, edited and from CHATHISTORY |
//! | Message too large for a frame of the agent's socket (out of process only; decision mimid-1wgh.330) | NOTICE from the server to its channel, `a message too large to show here (<size> octets)`; for a query, to the user's own nick with `, in the query with <nick>`; for the system Chat, from the service to the user's own nick. Once per message per connection |
//!
//! A front end is told of its own writes too: the user's own message comes
//! back from the feed, and is shown to the connection that sent it only
//! with echo-message, and from the user's own hostmask to every other.
//!
//! Text from peers is data: CR and LF split it into lines and NUL
//! becomes U+2400. `\x01` passes, so a peer's CTCP reaches the user's
//! client as the client's own to read or refuse ([`data`]), except a DCC
//! (decision mimid-1wgh.169) and the delimiters inside an ACTION this
//! front end writes: those are shown as U+2401, because a raw one closes
//! the ACTION and starts a second CTCP (command.rs's `errmsg` comment).
//!
//! # Limitations
//!
//! - Messages stored before the connection registered are not shown, and
//!   neither are edits or retractions made before it (§7.6).
//! - A message whose text is empty and that has no call (attachments
//!   only) is not shown (§7.4).
//! - An IRC client may make a link of any URL it sees, the ones shown as
//!   `not a web link` too; the front end only does not mark them as links.
//! - A reply to a message not stored here carries no `+draft/reply` and
//!   no nick.
//! - A message is shown as at most [`MAX_MESSAGE_LINES`] lines; the rest
//!   is only counted, and is read in another front end. The NOTICE saying
//!   so goes to the message's target, which for the user's own message in
//!   a query is the other user's nick, where a client may show it oddly.
//! - Where tags would leave a line less than [`MIN_PIECE_ROOM`] octets
//!   of text, the message's lines go without `account`, then
//!   `+draft/reply`, the trust tag, `time` and `msgid`, as needed
//!   ([`SHED_TAGS`]).

use std::collections::BTreeSet;
use std::sync::Arc;

use mimid_agent_store::Change;
use mimid_agent_store::content::{BodyType, mention_links};
use mimid_agent_store::projection::Kind;
use mimid_agent_store::record::{
    Invite, Key, Message, NoticeKind, OnBehalfOf, Reply, Room, RoomStatus, Sender,
};

use crate::conn::{ChannelView, Session, ShownMessage, Wire, one_line};
use crate::line::{Out, split_text};
use crate::names::{Identity, SERVICE_NICK};

/// What a message too large for a frame of the agent's front-end socket
/// is shown as; its size follows (decision mimid-1wgh.330). INVENTED,
/// NOT FROM SPEC.
pub(crate) const TOO_LARGE: &str = "a message too large to show here";

/// The most IRC lines one message is shown as, live, edited or from
/// CHATHISTORY; a last NOTICE from the server, [`CUT_SHORT`], says how
/// much was left out. INVENTED, NOT FROM SPEC: IRC presentation (bead
/// mimid-hehk.104).
///
/// The store keeps a received text of up to
/// `mimid_agent_store::content::MAX_RECEIVED_TEXT_LEN` (256 KiB; decision
/// mimid-1wgh.381): mimid's own sender stops at
/// `mimid_agent_core::MAX_TEXT_LEN` (16 KiB), a modified peer does not,
/// and a body of one-character lines would otherwise be 131 072 PRIVMSGs
/// queued at once in the agent that holds every user's MLS state. 100 shows whole any text of mimid's
/// own without line breaks, which at the [`MIN_PIECE_ROOM`] floor is 82
/// lines (16384 / 200), and a paste of up to 100 lines; past that an IRC
/// window is the wrong place to read it, and the whole text is still in
/// the store for any other front end.
pub(crate) const MAX_MESSAGE_LINES: usize = 100;

/// What the line after [`MAX_MESSAGE_LINES`] says, the octets of text
/// left out following, as [`TOO_LARGE`] is worded. INVENTED, NOT FROM
/// SPEC.
pub(crate) const CUT_SHORT: &str = "the rest of this message is too long to show here";

/// The least room for text one line of a message is given. INVENTED,
/// NOT FROM SPEC: IRC presentation (bead mimid-hehk.104).
///
/// Tags count in the 512 octets here ([`crate::conn::Wire::room_for`]),
/// and with account-tag and message-tags an account URI of
/// [`crate::names::MAX_ACCOUNT`] octets of `;`, escaped to twice that,
/// beside a long hostmask, `msgid`, the trust tag, `+draft/reply` and
/// `time`, leaves no room at all, so the text would go one character a
/// line. Below this floor the optional tags are left off the message's
/// lines ([`SHED_TAGS`]). 200 is what is left, with room to spare, when
/// only `batch` stays on an ACTION from the longest hostmask to the
/// longest channel name (236 octets: 512 less `@batch=b<u64::MAX> `, a
/// hostmask of 30, 64 and 64 octets, ` PRIVMSG `, 64 octets of channel,
/// ` :`, CR-LF and the ACTION's delimiters, as the test
/// `the_longest_tags_still_leave_the_floor` works out).
pub(crate) const MIN_PIECE_ROOM: usize = 200;

/// The tags left off a message's lines, in this order, until the room
/// reaches [`MIN_PIECE_ROOM`]. A judgement call: `account` first, the
/// longest and the one a client can learn again from WHOIS or
/// extended-join; then the reply and trust marks, which are
/// annotations; then `time` and last `msgid`, which a client uses to
/// order and deduplicate. `batch` is never left off: a line out of its
/// CHATHISTORY batch would read as a live one.
const SHED_TAGS: [&str; 5] = [
    "account",
    "+draft/reply",
    crate::identity::TRUST_TAG,
    "time",
    "msgid",
];

/// `out`, a reaction's TAGMSG, if it can be written whole: with the
/// optional tags of [`SHED_TAGS`] left off, in that order, until the
/// line fits [`crate::line::MAX_LINE`]; `None` if it cannot.
///
/// A TAGMSG's last parameter is its target, so
/// [`Out::cut_to_room`] would cut the target and not the reaction: with
/// long tags, `#lobby` became `#lob` or an empty parameter (bead
/// mimid-hehk.172). The target is never cut here. A line that already
/// fits is returned untouched, so an ordinary reaction is byte for
/// byte what it was.
pub(crate) fn tagmsg_that_fits(wire: &impl Wire, mut out: Out) -> Option<Out> {
    let fits = |out: &Out| wire.wire_len(out) <= crate::line::MAX_LINE;
    if fits(&out) {
        return Some(out);
    }
    for shed in SHED_TAGS {
        out.tags.retain(|(key, _)| key != shed);
        if fits(&out) {
            return Some(out);
        }
    }
    None
}

/// Queues a reaction's TAGMSG, or nothing where it cannot be written
/// whole ([`tagmsg_that_fits`]).
pub(crate) fn send_tagmsg(wire: &mut impl Wire, out: Out) {
    if let Some(out) = tagmsg_that_fits(wire, out) {
        wire.send(&out);
    }
}

/// Milliseconds since the UNIX epoch, now.
pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The JOIN of `who` into `channel`.
///
/// With `extended` it is the extended-join form, "`:nick!user@host JOIN
/// #channelname accountname :Real Name`"
/// (~/PROJECT/IETF/specs/ircv3-extended-join.md, "Description"), the
/// account and the realname both the user URI
/// ([`crate::names::account_param`]): the realname this front end
/// reports is the URI everywhere, in 311 `RPL_WHOISUSER` and in 352
/// `RPL_WHOREPLY`, so a client reading any of the three gets one answer.
/// The trailing `:` the specification's example shows before the
/// realname is written only where the grammar needs it
/// ([`Out::to_wire`]).
///
/// With `account` it carries the `account` tag, the tag every line from
/// a user carries ([`account_tag`]).
pub(crate) fn join_line(who: &Identity, channel: &str, extended: bool, account: bool) -> Out {
    let mut params = vec![channel.to_owned()];
    if extended {
        let param = crate::names::account_param(&who.uri).to_owned();
        params.push(param.clone());
        params.push(param);
    }
    let mut out = Out::new(&who.mask(), "JOIN", params);
    if account {
        out.tags.extend(account_tag(who, true));
    }
    out
}

/// The `account` tag of a line whose sender is `who`, for a client with
/// account-tag (`on`): "The tag MUST be named `account`, and contain the
/// sender's current services username. (If the user is not identified to
/// any services account, the tag MUST NOT be sent.)"
/// (~/PROJECT/IETF/specs/ircv3-account-tag.md, "Description"). The
/// account is the user URI (§7.15), where that URI can be written
/// ([`crate::names::account_of`]).
///
/// The tag goes on every line whose source is a user's hostmask, the
/// specification's "all commands sent by a user (e.g. PRIVMSG, MODE,
/// NOTICE, and all others)". Three kinds of line do not carry it and
/// cannot:
///
/// - numerics. The specification's SHOULD for "numerics directly caused
///   by the sender" was "relaxed to SHOULD after it was found to be
///   widely not implemented" (ibid., "Errata"), and every numeric this
///   front end sends answers the client's own command, where the
///   client's own account tells it nothing it did not send.
/// - the MODE lines of a role change, and the TOPIC of a subject whose
///   setter is unknown. The specification names MODE among the commands
///   that MUST carry the tag, but a role change has no actor in the
///   store's record (`mimid_agent_store::record::Participant` carries a
///   user and a role), so these lines are sourced from the server and
///   there is no account to attach.
/// - the service's NOTICE (`crate::service`) and the Web Push preview
///   (`crate::webpush`): the service stands for no MIMI user, and a push
///   payload goes to a push service and not to a client that negotiated
///   anything.
pub(crate) fn account_tag(who: &Identity, on: bool) -> Vec<(String, String)> {
    match crate::names::account_of(&who.uri) {
        Some(account) if on => vec![("account".to_owned(), account.to_owned())],
        _ => Vec::new(),
    }
}

/// IRCv3 server-time's `time`: `YYYY-MM-DDThh:mm:ss.sssZ`, as the
/// service's answers show a time.
pub(crate) use mimid_agent_store::service::shown_time as server_time;

/// A room's topic (§7.14): `subject | name | URI`, leaving out an empty
/// subject or name. Peer text is data, on one line.
pub(crate) fn topic_of(room: &Room) -> String {
    [room.subject.as_deref(), room.name.as_deref()]
        .into_iter()
        .flatten()
        .filter(|t| !t.trim().is_empty())
        .map(|t| no_ctcp(t).replace(['\r', '\n'], " "))
        .chain(std::iter::once(room.uri.clone()))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// The members a room shows: its participants but the banned (role 1
/// "banned", room-policy-04 §8.1.3), each with whether they are a channel
/// operator: whether their role holds a moderation capability
/// (`Room::is_moderator`: canKick, canRemoveParticipant, canBan, canUnban
/// or canChangeUserRole, what a chanop's KICK, `+b` and `+o` do), not
/// what it is named. There is no voice: decision mimid-1wgh.203 items 3
/// and 4.
pub(crate) fn members_of(room: &Room) -> Vec<(String, bool)> {
    room.participants
        .iter()
        .filter(|p| !room.is_banned(p))
        .map(|p| (p.user.clone(), room.is_moderator(p)))
        .collect()
}

/// Peer text as data on one line: as [`no_ctcp`], with every other
/// control character a space; the service's answers use it too.
pub(crate) use mimid_agent_store::service::one_line_data;

/// Peer text as data: NUL as U+2400.
///
/// `\x01` passes, so a peer's CTCP reaches the user's client (Mark
/// 2026-11-29, decision below). CR and LF do not pass: they are split
/// or replaced by the callers, because a peer that could send either
/// would be writing lines into the client's stream rather than a
/// message into its window, and that is injection rather than CTCP.
///
/// [`one_line_data`] still turns `\x01` into a space with every other
/// control character. CTCP framing is only read at the start of a
/// message body, so it means nothing in a topic or a name, and a
/// delimiter there would only confuse a renderer.
pub(crate) fn data(text: &str) -> String {
    text.replace('\0', "\u{2400}")
}

/// The CTCP command of `body`, where `body` is one.
///
/// draft-oakley-irc-ctcp-02 §2: `body = delim command [ SPACE params ] [
/// delim ]`, so only a leading delimiter frames a CTCP, and `command` is
/// "any octet except NUL, delim, CR, LF, and SPACE". The closing
/// delimiter is not required: "software MUST accept incoming messages
/// which lack it".
fn ctcp_command(body: &str) -> Option<&str> {
    let rest = body.strip_prefix('\x01')?;
    let end = rest.find([' ', '\x01']).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// Peer text with a `DCC` CTCP made inert: its delimiters become U+2401,
/// as [`no_ctcp`] does for a string that is not a message body.
///
/// A peer's CTCP reaches the user's client (decision mimid-bg3e), and
/// `DCC` is the one message that does not, because a peer cannot have
/// meant it: a MIMI peer sending a file sends an attachment, which this
/// front end then offers the client over DCC itself, from loopback
/// (§7.30; bead mimid-rv0v). A `DCC` in a peer's body is therefore
/// confusion or bait, and acting on one has the user's *client* open a
/// TCP connection to an address the peer chose with this agent nowhere
/// in the path, which mimid-bg3e named as its own real cost.
///
/// Filtering CTCP is not novel: §2 notes that "many servers implement
/// optional filtering so that only the ACTION CTCP message can be sent
/// to channels". This filters one message in one direction and keeps the
/// text visible rather than dropping it, so the user can see what was
/// offered to them.
pub(crate) fn no_dcc(line: &str) -> String {
    match ctcp_command(line) {
        Some(command) if command.eq_ignore_ascii_case("DCC") => line.replace('\x01', "\u{2401}"),
        _ => line.to_owned(),
    }
}

/// Peer text with its CTCP delimiters shown rather than passed: `\x01`
/// as U+2401, over [`data`].
///
/// For every peer string that is not a message body -- a topic, a name.
/// CTCP framing is read only at the start of a body, so a delimiter
/// anywhere else says nothing and would only confuse a renderer; the
/// symbol keeps it visible instead of dropping it silently.
pub(crate) fn no_ctcp(text: &str) -> String {
    data(text).replace('\x01', "\u{2401}")
}

/// The text of a message sent on behalf of `o` by `nick` (§7.28;
/// docs/design/marmot-bridge.md §3.2): `<name> (via <nick>): <text>`,
/// the name `o`'s name or else its URI, unless the text already starts
/// with that name, as a bridge's own prefix does. Peer text on one line.
pub(crate) fn via_text(o: &OnBehalfOf, nick: &str, text: &str) -> String {
    let name = one_line_data(o.name.as_deref().unwrap_or(&o.uri));
    let name = name.trim();
    if name.is_empty() || text.starts_with(name) {
        return text.to_owned();
    }
    format!("{name} (via {nick}): {text}")
}

/// A room as a connection shows it.
pub(crate) struct RoomShown {
    pub(crate) channel: String,
    pub(crate) topic: String,
    /// Who set the subject and when, in seconds, if both are known.
    pub(crate) topic_set: Option<(Identity, u64)>,
    pub(crate) members: Vec<(Identity, bool)>,
    /// Whether the room is discoverable and whether it is open
    /// ([`mimid_agent_store::record::Room::discoverable`],
    /// [`mimid_agent_store::record::Room::open_join`]).
    pub(crate) access: (bool, bool),
    /// Who last changed them, if the record says.
    pub(crate) access_by: Option<Identity>,
    /// For a second one-to-one room with a user, shown as a channel
    /// ([`crate::names::second_direct`]; bead mimid-7n7n.22), the NOTICE
    /// that says so when the channel is joined.
    pub(crate) second: Option<String>,
}

/// The modes 324 RPL_CHANNELMODEIS shows for a room whose access is
/// `(discoverable, open_join)` (decision mimid-1wgh.318): `+nt` always,
/// `s` when it is not discoverable and `i` when it is not open, the
/// letters in ASCII order (decision mimid-1wgh.343 item 4).
pub(crate) fn channel_modes((discoverable, open_join): (bool, bool)) -> String {
    let mut modes = String::from("+");
    if !open_join {
        modes.push('i');
    }
    modes.push('n');
    if !discoverable {
        modes.push('s');
    }
    modes.push('t');
    modes
}

/// The MODE string that takes a channel shown with access `was` to
/// access `now`, each `(discoverable, open_join)`: `+s` for a room no
/// longer discoverable, `-i` for one now open, grouped by sign (`+s-i`,
/// `-is`); `None` if nothing changed (decisions mimid-1wgh.318,
/// mimid-1wgh.343 item 6).
pub(crate) fn access_modes(was: (bool, bool), now: (bool, bool)) -> Option<String> {
    let mut plus = String::new();
    let mut minus = String::new();
    // `i` first, as 324 orders them.
    for (letter, before, after) in [('i', was.1, now.1), ('s', was.0, now.0)] {
        match (before, after) {
            (true, false) => plus.push(letter),
            (false, true) => minus.push(letter),
            _ => {}
        }
    }
    if plus.is_empty() && minus.is_empty() {
        return None;
    }
    let mut modes = String::new();
    if !plus.is_empty() {
        modes.push('+');
        modes.push_str(&plus);
    }
    if !minus.is_empty() {
        modes.push('-');
        modes.push_str(&minus);
    }
    Some(modes)
}

/// The provider part of room URI `uri` (`mimi://<domain>/...`), which
/// is the hub hosting the room, or the URI itself if it has none.
fn hub_of(uri: &str) -> &str {
    uri.strip_prefix("mimi://")
        .and_then(|rest| rest.split('/').next())
        .filter(|domain| !domain.is_empty())
        .unwrap_or(uri)
}

/// A message as a connection shows it.
pub(crate) struct MessageShown {
    pub(crate) record: Message,
    /// Where its lines go: the channel, or for a private query the user's
    /// own nick (a message from the other user) or the other user's (one
    /// from the user).
    pub(crate) target: String,
    /// The sender, `None` for the agent's notice.
    pub(crate) sender: Option<Identity>,
    /// The msgid of what it replies to, if stored.
    reply_to: Option<String>,
    /// The nick of the sender of what it replies to, if stored and sent
    /// by a user.
    reply_nick: Option<String>,
}

/// The text of a reply to `nick`'s message as IRC shows it: `nick: text`,
/// the usual way to address someone on IRC, unless the text already
/// starts so (`nick:` or `nick,`, as the IRC user who sent it may have
/// typed it).
pub(crate) fn reply_text(nick: &str, text: &str) -> String {
    let addressed = text
        .strip_prefix(nick)
        .is_some_and(|rest| rest.starts_with([':', ',']));
    if addressed {
        text.to_owned()
    } else if let Some(action) = text.strip_prefix("/me ") {
        format!("/me {nick}: {action}")
    } else {
        format!("{nick}: {text}")
    }
}

/// The text of a message as IRC shows it: its `body`, or, when the
/// store did not keep a received text past its limit, the placeholder
/// [`mimid_agent_store::content::withheld_placeholder`] (decisions
/// mimid-1wgh.381, mimid-1wgh.385), so the line is not empty.
fn shown_body(body: &str, withheld: Option<u64>) -> String {
    withheld.map_or_else(
        || body.to_owned(),
        mimid_agent_store::content::withheld_placeholder,
    )
}

/// `body` with each MIMI mention link (mimi-content-10 §5.4) shown as
/// `@nick`, found by the byte ranges [`mention_links`] gives, and every
/// other octet left exactly as it is. `nick_for` names the link's target
/// URI; when it cannot (a nick past the front end's ceiling), the link
/// stays as written. A peer's label and destination never reach the
/// line: the replacement is a nick this front end made, which holds no
/// CTCP delimiter, CR, LF or NUL.
pub(crate) fn render_mentions(
    body: &str,
    mut nick_for: impl FnMut(&str) -> Option<String>,
) -> String {
    let links = mention_links(body);
    if links.is_empty() {
        return body.to_owned();
    }
    let mut out = String::with_capacity(body.len());
    let mut copied = 0;
    for link in links {
        out.push_str(&body[copied..link.range.start]);
        match nick_for(&link.uri) {
            Some(nick) => {
                out.push('@');
                out.push_str(&nick);
            }
            None => out.push_str(&body[link.range.clone()]),
        }
        copied = link.range.end;
    }
    out.push_str(&body[copied..]);
    out
}

impl Session {
    /// Shows every room the user is in that is not shown yet, shows again
    /// those that are, and the pending invites: at registration, and after
    /// the feed's log no longer reached back.
    pub(crate) fn show_all(&mut self) {
        let mut keys: BTreeSet<Key> = self
            .shared
            .store
            .state()
            .rooms()
            .values()
            .filter(|r| r.status == RoomStatus::Active)
            .map(|r| r.key.clone())
            .collect();
        keys.extend(self.channels.keys().cloned());
        for key in keys {
            self.show_room(&key);
        }
        self.show_invites();
    }

    /// Shows one change from the feed.
    pub(crate) fn apply(&mut self, change: &Change) {
        match change {
            Change::RoomAdded(key) | Change::RoomChanged(key) | Change::RoomLeft(key) => {
                self.answer_accepted_query(key);
                self.show_room(key);
                // A room's name is its channel's `display-name`, so a
                // renamed room owes its subscribers a METADATA message
                // (bead mimid-i0id.13). After `show_room`, which is
                // what gives or takes the channel the message names.
                self.metadata_changed_for_room(key);
            }
            Change::RoomForgotten { key, .. } => {
                if let Some(view) = self.channels.remove(key) {
                    self.part_own(&view.name, "deleted here");
                }
            }
            Change::MessageAdded(key) | Change::MessageChanged(key) if self.is_too_large(key) => {
                self.show_too_large(key);
            }
            Change::MessageAdded(key) => self.show_message(key),
            Change::MessageChanged(key) if self.settled(key) => self.show_message(key),
            Change::MessageChanged(key) => self.show_change(key),
            // IRC cannot take a line back; the record is gone, so nothing
            // shows it again (docs/design/agent-frontends.md §7.20).
            Change::MessageExpired(key) | Change::MessageDeleted(key) => {
                self.shown.remove(key);
            }
            Change::InvitePending(_) => self.show_invites(),
            Change::ReadPositionMoved(key) => self.show_read_position(key),
            // A key's value changed in the records, so a subscriber is
            // owed a METADATA message (bead mimid-i0id.13). A person
            // change also fires for the count of their clients at every
            // sync, so what decides is whether the value this connection
            // was last told has moved, not that the record did.
            Change::PersonAdded(key) | Change::PersonChanged(key) => {
                let uri = self
                    .shared
                    .store
                    .state()
                    .people()
                    .get(key)
                    .map(|person| person.user.clone());
                if let Some(uri) = uri {
                    self.metadata_changed_for_user(&uri);
                }
            }
            _ => {}
        }
    }

    /// Tells this connection of a metadata key whose value moved for the
    /// user `uri`, if it subscribed to the key and receives updates for
    /// that user (bead mimid-i0id.13).
    pub(crate) fn metadata_changed_for_user(&mut self, uri: &str) {
        if !self.caps.metadata {
            return;
        }
        let visible = self.sees_user(uri);
        let nick = self.shared.names().identity(uri).nick;
        let target = crate::command::MetaTarget::user(uri.to_owned(), nick);
        self.metadata_changed(&target, uri.to_owned(), visible);
    }

    /// The same for a room, whose name is its channel's `display-name`.
    pub(crate) fn metadata_changed_for_room(&mut self, room: &str) {
        if !self.caps.metadata {
            return;
        }
        let Some(view) = self.channels.get(room) else {
            // Not shown here any more: forget what was said about it.
            self.metadata_forget(room);
            return;
        };
        let target = crate::command::MetaTarget::channel(view.name.clone(), room.to_owned());
        self.metadata_changed(&target, room.to_owned(), true);
    }

    /// Whether this connection receives metadata updates for `uri`:
    /// itself, a member of a channel it shows, or a user it monitors
    /// (~/PROJECT/IETF/specs/ircv3-metadata.md, "Notifications").
    fn sees_user(&mut self, uri: &str) -> bool {
        if uri == self.shared.store.user() {
            return true;
        }
        if self
            .channels
            .values()
            .any(|view| view.members.contains_key(uri))
        {
            return true;
        }
        let nick = self.shared.names().identity(uri).nick;
        self.monitor.contains_key(&crate::names::fold(&nick))
    }

    /// Sends a METADATA message for every subscribed key of `target`
    /// whose value is not the one this connection was last told, and
    /// remembers what it was told. A target it does not receive updates
    /// for is forgotten instead of notified.
    fn metadata_changed(&mut self, target: &crate::command::MetaTarget, id: String, visible: bool) {
        if !visible {
            self.metadata_forget(&id);
            return;
        }
        let subscribed: Vec<String> = self.metadata_subs.iter().cloned().collect();
        for key in subscribed {
            let value = self.metadata_value(target, &key);
            let remembered = self.metadata_shown.get(&(id.clone(), key.clone()));
            match (value, remembered) {
                // Unchanged, or still unset and never said.
                (Some(value), Some(was)) if &value == was => {}
                (None, None) => {}
                (Some(value), _) => {
                    self.metadata_shown
                        .insert((id.clone(), key.clone()), value.clone());
                    let shown = target.shown().to_owned();
                    self.metadata_message(&shown, &key, &value, None);
                }
                // It had a value and has none. The spec's notification
                // is a METADATA message and its value "can take any
                // form", with "the empty string is a valid value", so a
                // key that went away is notified as an empty one; the
                // ambiguity is decision mimid-1wgh.171.
                (None, Some(_)) => {
                    self.metadata_shown.remove(&(id.clone(), key.clone()));
                    let shown = target.shown().to_owned();
                    self.metadata_message(&shown, &key, "", None);
                }
            }
        }
    }

    /// Forgets every value remembered for `id`, for a target this
    /// connection no longer receives updates for.
    fn metadata_forget(&mut self, id: &str) {
        self.metadata_shown.retain(|(held, _), _| held != id);
    }

    /// If room `key` is a one-to-one room whose invite this connection
    /// accepted with JOIN of a channel name, answers that JOIN with JOIN
    /// and PART of the name: the room is a private query, not a channel
    /// (docs/irc-lessons.md "Answer a JOIN under the name it asked for").
    /// A second one-to-one room with the same user is a channel (bead
    /// mimid-7n7n.22) under the name the JOIN asked for, which its
    /// invite held, and `show_room` answers that JOIN.
    fn answer_accepted_query(&mut self, key: &str) {
        let (uri, peer) = {
            let state = self.shared.store.state();
            let Some(room) = state.rooms().get(key) else {
                return;
            };
            if !room.direct || room.status != RoomStatus::Active {
                return;
            }
            let me = self.me();
            (
                room.uri.clone(),
                room.direct_peer(&me.uri).map(str::to_owned),
            )
        };
        let Some(name) = self.accepted_names.remove(&uri) else {
            return;
        };
        if self.shared.names().channel(key).is_some() {
            return;
        }
        let me = self.me();
        let out = join_line(&me, &name, self.caps.extended_join, self.caps.account_tag);
        self.send(&out);
        let why = match peer {
            Some(peer) => format!("a private query with {}", self.shared.names().nick(&peer)),
            None => "a private query".to_owned(),
        };
        self.part_own(&name, &why);
    }

    /// Room `key` as this connection shows it, if the user is in it.
    pub(crate) fn room_shown(&self, key: &str) -> Option<RoomShown> {
        let mut state = self.shared.store.state();
        if state.rooms().get(key)?.status != RoomStatus::Active {
            return None;
        }
        let mut names = self.shared.names();
        names.note_room(&mut state, key);
        let channel = names.channel(key)?.to_owned();
        let second = crate::names::second_direct(&state, key).map(|peer| {
            let nick = names.nick(&peer);
            let first = state
                .direct_room(&peer)
                .and_then(|first| state.rooms().get(first))
                .map_or("", |first| hub_of(&first.uri));
            let here = state.rooms().get(key).map_or("", |room| hub_of(&room.uri));
            format!(
                "mimid: {channel} is a second one-to-one room with {nick}, hosted by {here}; \
                 the private query {nick} is the one hosted by {first}. \
                 What is written here goes to this room."
            )
        });
        let room = state.rooms().get(key)?;
        let members = members_of(room)
            .into_iter()
            .map(|(uri, op)| (names.identity(&uri), op))
            .collect();
        let topic_set = room
            .subject_set
            .as_ref()
            .and_then(|set| Some((names.identity(set.by.as_deref()?), set.at / 1000)));
        let access_by = room
            .access_set
            .as_ref()
            .and_then(|set| Some(names.identity(set.by.as_deref()?)));
        Some(RoomShown {
            channel,
            topic: topic_of(room),
            topic_set,
            members,
            access: (room.discoverable, room.open_join),
            access_by,
            second,
        })
    }

    /// Brings what this connection shows of room `key` up to date: JOIN
    /// it, PART it, or the JOIN, PART and MODE lines of its members.
    pub(crate) fn show_room(&mut self, key: &str) {
        let Some(shown) = self.room_shown(key) else {
            if let Some(view) = self.channels.remove(key) {
                let reason = self.shared.part_reason(key);
                self.part_own(
                    &view.name,
                    reason.as_deref().unwrap_or("no longer in this room"),
                );
            }
            return;
        };
        let Some(view) = self.channels.get(key).cloned() else {
            self.join_burst(key, &shown);
            return;
        };
        let server = self.shared.server.clone();
        let channel = view.name.clone();
        let me = self.me();
        let mut members = view.members.clone();
        let now: Vec<(Identity, bool)> = shown.members;
        for (who, _) in &now {
            members.remove(&who.uri);
        }
        // Gone.
        for uri in members.keys() {
            if *uri == me.uri {
                continue;
            }
            let who = self.shared.names().identity(uri);
            let mut out = Out::new(
                &who.mask(),
                "PART",
                vec![channel.clone(), "no longer in this room".into()],
            );
            out.tags.extend(account_tag(&who, self.caps.account_tag));
            self.send(&out);
        }
        for (who, op) in &now {
            match view.members.get(&who.uri) {
                None => {
                    let out = join_line(
                        who,
                        &channel,
                        self.caps.extended_join,
                        self.caps.account_tag,
                    );
                    self.send(&out);
                    if *op {
                        // From the server and so with no `account` tag
                        // ([`account_tag`]).
                        self.send(&Out::new(
                            &server,
                            "MODE",
                            vec![channel.clone(), "+o".into(), who.nick.clone()],
                        ));
                    }
                }
                Some(was) if was != op => {
                    let mode = if *op { "+o" } else { "-o" };
                    self.send(&Out::new(
                        &server,
                        "MODE",
                        vec![channel.clone(), mode.into(), who.nick.clone()],
                    ));
                }
                Some(_) => {}
            }
        }
        if view.topic != shown.topic {
            let source = shown
                .topic_set
                .as_ref()
                .map_or_else(|| server.clone(), |(who, _)| who.mask());
            let mut out = Out::new(&source, "TOPIC", vec![channel.clone(), shown.topic.clone()]);
            // Only where the setter is known: the fallback is the
            // server's own line ([`account_tag`]).
            if let Some((who, _)) = &shown.topic_set {
                out.tags.extend(account_tag(who, self.caps.account_tag));
            }
            self.send_cut(out);
        }
        // Decisions mimid-1wgh.318, mimid-1wgh.328: every member's
        // clients see the change from whoever committed it
        // (mimid-1wgh.343 item 6).
        if let Some(modes) = access_modes(view.access, shown.access) {
            let source = shown
                .access_by
                .as_ref()
                .map_or_else(|| server.clone(), Identity::mask);
            let mut out = Out::new(&source, "MODE", vec![channel.clone(), modes]);
            if let Some(who) = &shown.access_by {
                out.tags.extend(account_tag(who, self.caps.account_tag));
            }
            self.send(&out);
        }
        self.channels.insert(
            key.to_owned(),
            ChannelView {
                name: channel,
                topic: shown.topic,
                members: now.into_iter().map(|(w, op)| (w.uri, op)).collect(),
                access: shown.access,
            },
        );
    }

    /// The JOIN of a channel: JOIN, 332, 333 if known, 353, 366
    /// (docs/irc-lessons.md "JOIN").
    fn join_burst(&mut self, key: &str, shown: &RoomShown) {
        let me = self.me();
        let channel = shown.channel.clone();
        // In the room again: a reason for leaving it before is spent.
        self.shared.set_part_reason(key, None);
        let out = join_line(
            &me,
            &channel,
            self.caps.extended_join,
            self.caps.account_tag,
        );
        self.send(&out);
        // draft/read-marker: after the JOIN, before the end of the names.
        if self.caps.read_marker {
            let out = self.marker_line(&channel, key);
            self.send(&out);
        }
        self.topic_reply(shown);
        self.names_reply(&channel, &shown.members);
        if let Some(text) = &shown.second {
            let out = Out::new(
                &self.shared.server,
                "NOTICE",
                vec![channel.clone(), one_line(text)],
            );
            self.send_cut(out);
        }
        self.channels.insert(
            key.to_owned(),
            ChannelView {
                name: channel,
                topic: shown.topic.clone(),
                members: shown
                    .members
                    .iter()
                    .map(|(w, op)| (w.uri.clone(), *op))
                    .collect(),
                access: shown.access,
            },
        );
    }

    /// The topic of a channel (§7.14): 332, then 333 naming the subject's
    /// setter and the hub's time when both are known. Nothing else is
    /// honest: the agent knows no setter or time for a subject the room
    /// had when it joined, and a time from its own records would differ
    /// between members.
    pub(crate) fn topic_reply(&mut self, shown: &RoomShown) {
        self.numeric_cut("332", &[&shown.channel, &shown.topic]);
        if let Some((who, at)) = &shown.topic_set {
            self.numeric("333", &[&shown.channel, &who.mask(), &at.to_string()]);
        }
    }

    /// 353 lines within the line limit, then 366.
    ///
    /// With `userhost-in-names` each member is their full
    /// `nick!user@host` rather than the nick alone
    /// (~/PROJECT/IETF/specs/ircv3-userhost-in-names.md; bead
    /// mimid-1wgh.140.12), which carries into NAMES the same
    /// `local@domain` identity that `extended-join` and `account-tag`
    /// carry elsewhere, so a client filling its member list learns which
    /// MIMI user each nick is without a WHOIS per nick.
    ///
    /// A mask falls back to the nick when it is longer than
    /// [`crate::names::MAX_ACCOUNT`], the bound on a user URI written on
    /// the wire, or when the wire cannot carry it as one word. Nothing
    /// bounds the length of a peer's URI (bead mimid-1wgh.140.11) and
    /// `pack_words` gives an item longer than the room a line of its
    /// own, so one long local part would otherwise be a 353 past 512
    /// octets. The user and host parts are already `nick_part` and
    /// `host_part` of the URI, so the word check is a floor and not the
    /// main defence.
    pub(crate) fn names_reply(&mut self, channel: &str, members: &[(Identity, bool)]) {
        let masks = self.caps.userhost_in_names;
        let words: Vec<String> = members
            .iter()
            .map(|(who, op)| {
                let mask = who.mask();
                let name = if masks && crate::line::is_middle_param(&mask) {
                    mask
                } else {
                    who.nick.clone()
                };
                if *op { format!("@{name}") } else { name }
            })
            .collect();
        let probe = Out::new(
            &self.shared.server,
            "353",
            vec![self.target(), "=".into(), channel.to_owned(), String::new()],
        );
        let room = self.room_for(&probe);
        for list in crate::line::pack_words(&words, room) {
            self.numeric("353", &["=", channel, &list]);
        }
        self.numeric("366", &[channel, "End of /NAMES list"]);
    }

    /// PART of `channel` from the user's own hostmask.
    pub(crate) fn part_own(&mut self, channel: &str, reason: &str) {
        let me = self.me();
        let mut out = Out::new(
            &me.mask(),
            "PART",
            vec![channel.to_owned(), reason.to_owned()],
        );
        out.tags.extend(account_tag(&me, self.caps.account_tag));
        self.send(&out);
    }

    /// Message `key` with what showing it needs, if its room is shown as
    /// a channel or is a private query.
    pub(crate) fn message_shown(&self, key: &str) -> Option<MessageShown> {
        let record = self.shared.store.state().messages().get(key)?.clone();
        self.shown_record(record)
    }

    /// Where the lines of room `key` go for a message from `sender`: its
    /// channel, if shown, or for a one-to-one room with another user the
    /// user's own nick (from the other user) or the other user's nick
    /// (from the user or the agent); `None` for any other room.
    pub(crate) fn target_of(&self, key: &str, sender: Option<&str>) -> Option<String> {
        if let Some(view) = self.channels.get(key) {
            return Some(view.name.clone());
        }
        let me = self.me();
        let peer = {
            let state = self.shared.store.state();
            let room = state.rooms().get(key)?;
            if room.status != RoomStatus::Active {
                return None;
            }
            room.direct_peer(&me.uri)?.to_owned()
        };
        if sender.is_some_and(|s| s == peer) {
            Some(me.nick)
        } else {
            Some(self.shared.names().nick(&peer))
        }
    }

    /// `record` with what showing it needs, if its room is shown as a
    /// channel or is a private query; a notice of the system Chat always,
    /// addressed to the user's own nick, from the service
    /// ([`crate::system`]; bead mimid-7n7n.28).
    pub(crate) fn shown_record(&self, record: Message) -> Option<MessageShown> {
        let sender_uri = match &record.sender {
            Sender::User(uri) => Some(uri.as_str()),
            _ => None,
        };
        // A request the user wrote in the system Chat over JMAP is their
        // query to the service (decision mimid-1wgh.222).
        let channel = if self.is_system_notice(&record) {
            match record.sender {
                Sender::Agent => self.me().nick,
                _ => SERVICE_NICK.to_owned(),
            }
        } else {
            self.target_of(&record.room, sender_uri)?
        };
        let state = self.shared.store.state();
        let target = match &record.in_reply_to {
            Some(Reply::Message(target)) => state.messages().get(target),
            _ => None,
        };
        let reply_to = target.map(|m| m.sender_msg_id.clone());
        let reply_user = target.and_then(|m| match &m.sender {
            Sender::User(uri) => Some(uri.clone()),
            _ => None,
        });
        drop(state);
        let sender = match &record.sender {
            Sender::User(uri) => Some(self.shared.names().identity(uri)),
            _ => None,
        };
        let reply_nick = reply_user.map(|uri| self.shared.names().identity(&uri).nick);
        Some(MessageShown {
            record,
            target: channel,
            sender,
            reply_to,
            reply_nick,
        })
    }

    /// Whether message `key` is the user's own, sent since this
    /// connection registered and not shown here: a send that was queued
    /// and has now reached the hub (bead mimid-7n7n.19), which is shown
    /// as it would have been when it was stored.
    fn settled(&self, key: &str) -> bool {
        if self.shown.contains_key(key) {
            return false;
        }
        let me = self.me();
        self.shared
            .store
            .state()
            .messages()
            .get(key)
            .is_some_and(|m| {
                m.delivery.is_delivered()
                    && m.sender == Sender::User(me.uri.clone())
                    && m.accepted_at >= self.connected_at
            })
    }

    /// Shows a message stored now. A send still queued, or refused after
    /// it was, is not shown: the line would say it was sent (bead
    /// mimid-7n7n.19). It is shown when it reaches the hub
    /// ([`Session::settled`]).
    fn show_message(&mut self, key: &str) {
        let queued = self
            .shared
            .store
            .state()
            .messages()
            .get(key)
            .is_some_and(|m| !m.delivery.is_delivered());
        if queued {
            return;
        }
        let mut own_send = self.own_sends.remove(key);
        if !self.own_msgids.is_empty() {
            let msgid = self
                .shared
                .store
                .state()
                .messages()
                .get(key)
                .map(|m| m.sender_msg_id.clone());
            if let Some(msgid) = msgid {
                own_send |= self.own_msgids.remove(&msgid);
            }
        }
        if self.shown.contains_key(key) {
            return;
        }
        let Some(m) = self.message_shown(key) else {
            return;
        };
        self.shown.insert(key.to_owned(), shown_now(&m.record));
        if m.record.deleted.is_some() || (own_send && !self.caps.echo_message) {
            return;
        }
        if m.record.expiry.counts_from_read() {
            self.delivered.push(key.to_owned());
        }
        for out in self.message_lines(&m, &[]) {
            self.send(&out);
        }
        if self.is_system_notice(&m.record) {
            self.queue_system_shown(m.record.seq);
        }
    }

    /// Whether message `key` is one the agent sent this front end only as
    /// a stub, too large for a frame of its socket (out of process only;
    /// decision mimid-1wgh.330).
    fn is_too_large(&self, key: &str) -> bool {
        self.shared.store.too_large(Kind::Message, key).is_some()
    }

    /// Says once that message `key` is too large to show: a NOTICE from
    /// the server to its room's channel, or to the user's own nick naming
    /// the query it is in, or from the service for the system Chat
    /// (decision mimid-1wgh.330). Nothing for a message of a room shown
    /// nowhere here, as for any other message there.
    fn show_too_large(&mut self, key: &str) {
        let Some(stub) = self.shared.store.too_large(Kind::Message, key) else {
            return;
        };
        if self.too_large_shown.contains(key) {
            return;
        }
        let text = format!("{TOO_LARGE} ({} octets)", stub.size);
        let me = self.me().nick;
        let system = self.shared.store.system_chat().map(|c| c.key);
        let (source, target, text) = match stub.room.as_deref() {
            Some(room) if system.as_deref() == Some(room) => (self.service_mask(), me, text),
            Some(room) => match self.channels.get(room) {
                Some(view) => (self.shared.server.clone(), view.name.clone(), text),
                None => match self.target_of(room, None) {
                    Some(peer) => (
                        self.shared.server.clone(),
                        me,
                        format!("{text}, in the query with {peer}"),
                    ),
                    None => return,
                },
            },
            None => (self.shared.server.clone(), me, text),
        };
        self.too_large_shown.insert(key.to_owned());
        self.send(&Out::new(&source, "NOTICE", vec![target, text]));
    }

    /// The lines of message `m`, not retracted: its text from the sender
    /// (split to fit, `/me ` as ACTION), then each call as an ACTION line
    /// (§7.24); a notice of the agent's as a NOTICE from the server. The
    /// first line carries `msgid` and `+draft/reply`, every line `time`
    /// with server-time, `every` (a `batch` tag) and, from a sender with
    /// account-tag, `account`. At most [`MAX_MESSAGE_LINES`] lines and a
    /// NOTICE saying how much was left out ([`text_lines`]).
    pub(crate) fn message_lines(
        &mut self,
        m: &MessageShown,
        every: &[(String, String)],
    ) -> Vec<Out> {
        let mut tags = vec![("msgid".to_owned(), m.record.sender_msg_id.clone())];
        // A server tag, so before the client-only one: "Any server-sent
        // tags attached to messages MUST be included before client-only
        // tags" (~/PROJECT/IETF/specs/ircv3-message-tags.md).
        if m.sender.is_some() {
            tags.extend(crate::identity::trust_tag(m.record.sender_trust));
        }
        if let Some(reply) = &m.reply_to {
            tags.push(("+draft/reply".to_owned(), reply.clone()));
        }
        let time = m.record.accepted_at;
        // A keyed call announced elsewhere is a server NOTICE naming who
        // started it and saying this client cannot join, not the plain
        // line (bead mimid-1wgh.114.6 item 1). A stock IRC client has no
        // media stack, so rendering the sentence as an ordinary message
        // would offer something that silently does nothing. The service's
        // explicit call verbs (bead mimid-1wgh.138.13) are the separate
        // path for a media stack the user runs elsewhere. Decision
        // mimid-1wgh.117: a chat event, never a live badge.
        match &m.sender {
            Some(sender) => {
                let mask = sender.mask();
                // The sender's `account` on every line and not only the
                // first, this being where the text is split: the tag is
                // part of what `text_lines` measures a piece against
                // ([`account_tag`]).
                let mut from_sender = every.to_vec();
                from_sender.extend(account_tag(sender, self.caps.account_tag));
                let every: &[(String, String)] = &from_sender;
                // The mark goes on the message's first line, whichever
                // that is (docs/design/identity-trust.md §6.1).
                let prefix = crate::identity::trust_prefix(m.record.sender_trust);
                let mut bodies = Vec::new();
                let body = shown_body(&m.record.body, m.record.withheld);
                let body = if m.record.body_type == BodyType::Markdown {
                    let mut names = self.shared.names();
                    render_mentions(&body, |uri| names.may_name(uri).then(|| names.nick(uri)))
                } else {
                    body
                };
                if !body.is_empty() {
                    let body = match &m.reply_nick {
                        Some(nick) => reply_text(nick, &body),
                        None => body,
                    };
                    bodies.push(match m.record.on_behalf_of() {
                        Some(o) => via_text(&o, &sender.nick, &body),
                        None => body,
                    });
                }
                // Each call as an ACTION line of its own (§7.24).
                bodies.extend(m.record.calls.iter().map(|c| format!("/me {}", c.text())));
                text_lines(
                    self, &mask, "PRIVMSG", &m.target, &bodies, prefix, tags, every, time,
                )
            }
            None => {
                // A notice of the system Chat is the service's
                // (crate::system), any other the server's.
                let server = if self.is_system_notice(&m.record) {
                    self.service_mask()
                } else {
                    self.shared.server.clone()
                };
                // An identity notice names the service command that acts
                // on it, which only this front end knows (bead
                // mimid-7n7n.10.7).
                let hint = m.record.notice.as_ref().and_then(|kind| {
                    let user = match kind {
                        NoticeKind::IdentityChanged { user, .. }
                        | NoticeKind::IdentityAccepted { user, .. } => user,
                        _ => return None,
                    };
                    let nick = self.shared.names().nick(user);
                    crate::identity::notice_hint(kind, &nick)
                });
                let body = match hint {
                    Some(hint) => format!("{}\n{hint}", m.record.body),
                    None => m.record.body.clone(),
                };
                text_lines(
                    self,
                    &server,
                    "NOTICE",
                    &m.target,
                    &[body],
                    "",
                    tags,
                    every,
                    time,
                )
            }
        }
    }

    /// `:<sender> REDACT <target> <msgid>` (draft/message-redaction): the
    /// sender of `m` retracted it.
    pub(crate) fn redact_line(&self, m: &MessageShown) -> Out {
        let source = m
            .sender
            .as_ref()
            .map_or_else(|| self.shared.server.clone(), crate::names::Identity::mask);
        let mut out = Out::new(
            &source,
            "REDACT",
            vec![m.target.clone(), m.record.sender_msg_id.clone()],
        );
        // A command from a user, so it carries the sender's `account`
        // ([`account_tag`]), and the trust of the device that retracted
        // it (docs/design/identity-trust.md §6.1; bead mimid-hehk.126).
        if let Some(sender) = &m.sender {
            out.tags
                .extend(crate::identity::trust_tag(m.record.sender_trust));
            out.tags.extend(account_tag(sender, self.caps.account_tag));
        }
        out
    }

    /// The NOTICE that says the sender of `m` retracted it: from the
    /// server, `+draft/reply` naming it, with `every` (a `batch` tag).
    /// From a user, it carries the mark and the tag of the message's
    /// trust, which is the retracting device's where that is marked
    /// (docs/design/identity-trust.md §6.1; bead mimid-hehk.126).
    pub(crate) fn retraction_line(&self, m: &MessageShown, every: &[(String, String)]) -> Out {
        let (nick, prefix, trust) = match &m.sender {
            Some(s) => (
                s.nick.as_str(),
                crate::identity::trust_prefix(m.record.sender_trust),
                crate::identity::trust_tag(m.record.sender_trust),
            ),
            None => (SERVICE_NICK, "", None),
        };
        let mut out = Out::new(
            &self.shared.server,
            "NOTICE",
            vec![
                m.target.clone(),
                format!("{prefix}{nick} retracted a message"),
            ],
        );
        // A server tag, so before the client-only one (message_lines).
        out.tags.extend(trust);
        let mut out = out.tag("+draft/reply", &m.record.sender_msg_id);
        out.tags.extend(every.iter().cloned());
        out
    }

    /// Shows a message changed now: an edit or a retraction made since
    /// this connection last showed it, or since it registered.
    fn show_change(&mut self, key: &str) {
        let Some(m) = self.message_shown(key) else {
            return;
        };
        let since = self.shown.get(key).cloned();
        // A send of the user's that is still queued is not shown on
        // their other connections until it reaches the hub (bead
        // mimid-7n7n.19). A change of it made meanwhile (a reaction, a
        // local deletion from another front end) has no line to belong
        // to here, and recording it in `shown` would make `settled`
        // treat the message as shown, so its delivery would never be
        // displayed (bead mimid-hehk.180). Leave both to the delivery's
        // own change, which shows the message as it is then.
        if since.is_none()
            && matches!(&m.record.sender, Sender::User(uri) if uri == self.shared.store.user())
            && !m.record.delivery.is_delivered()
        {
            return;
        }
        let mut seen = since.clone().unwrap_or_default();
        self.show_reactions(&m, since.is_some(), &mut seen);
        let after = |at: u64| at >= self.connected_at;
        if let Some(deleted) = m.record.deleted {
            if deleted.for_all && !seen.retracted && (since.is_some() || after(deleted.at)) {
                let out = if self.caps.message_redaction {
                    self.redact_line(&m)
                } else {
                    self.retraction_line(&m, &[])
                };
                self.send(&out);
            }
            seen.retracted = true;
        } else if let Some(edited_at) = m.record.edited_at
            && seen.edited_at.is_none_or(|was| edited_at > was)
            && (since.is_some() || after(edited_at))
        {
            seen.edited_at = Some(edited_at);
            seen.version = latest_ref(&m.record);
            let msgid = m
                .record
                .aliases
                .last()
                .map(|alias| {
                    let mut random = [0u8; 16];
                    random[6..].copy_from_slice(&alias.reference());
                    ulid::Ulid::from_parts(edited_at, u128::from_be_bytes(random)).to_string()
                })
                .unwrap_or_else(|| m.record.sender_msg_id.clone());
            // The mark and the tag as a new message has them, of the
            // trust the edit left (docs/design/identity-trust.md §6.1;
            // bead mimid-hehk.126): an unverified device's edit of a
            // verified device's message is marked.
            let mut tags = vec![("msgid".to_owned(), msgid)];
            if m.sender.is_some() {
                tags.extend(crate::identity::trust_tag(m.record.sender_trust));
            }
            tags.push(("+draft/reply".to_owned(), m.record.sender_msg_id.clone()));
            let prefix = match &m.sender {
                Some(_) => format!(
                    "{}(edited) ",
                    crate::identity::trust_prefix(m.record.sender_trust)
                ),
                None => "(edited) ".to_owned(),
            };
            let source = match &m.sender {
                Some(sender) => sender.mask(),
                None => self.shared.server.clone(),
            };
            let every = match &m.sender {
                Some(sender) => account_tag(sender, self.caps.account_tag),
                None => Vec::new(),
            };
            for out in text_lines(
                self,
                &source,
                "PRIVMSG",
                &m.target,
                std::slice::from_ref(&shown_body(&m.record.body, m.record.withheld)),
                &prefix,
                tags,
                &every,
                edited_at,
            ) {
                self.send(&out);
            }
        }
        self.shown.insert(key.to_owned(), seen);
    }

    /// Shows the reactions of `m` added or taken back since `seen` was
    /// shown (§7.27), and records them in `seen`: with message-tags, a
    /// TAGMSG from the reacting user with `+draft/react` (or
    /// `+draft/unreact`) and `+draft/reply` naming the message; without,
    /// an ACTION line `reacted <reaction> to <nick>` (or `took back
    /// <reaction> from <nick>`). A reaction added before the connection
    /// registered to a message it has not shown is recorded, not shown;
    /// one this connection sent is shown to it only with echo-message.
    fn show_reactions(&mut self, m: &MessageShown, known: bool, seen: &mut ShownMessage) {
        let target = m
            .sender
            .as_ref()
            .map_or(SERVICE_NICK, |s| s.nick.as_str())
            .to_owned();
        let mut lines = Vec::new();
        for r in &m.record.reactions {
            if seen.reactions.contains_key(&r.key) {
                continue;
            }
            seen.reactions
                .insert(r.key.clone(), (r.sender.clone(), r.reaction.clone()));
            let own = self.own_sends.remove(&r.key);
            if (!known && r.accepted_at < self.connected_at) || (own && !self.caps.echo_message) {
                continue;
            }
            lines.push((
                r.sender.clone(),
                r.reaction.clone(),
                true,
                r.accepted_at,
                r.sender_trust,
            ));
        }
        let now: BTreeSet<&str> = m.record.reactions.iter().map(|r| r.key.as_str()).collect();
        let gone: Vec<Key> = seen
            .reactions
            .keys()
            .filter(|k| !now.contains(k.as_str()))
            .cloned()
            .collect();
        for key in gone {
            if let Some((sender, reaction)) = seen.reactions.remove(&key) {
                lines.push((sender, reaction, false, now_ms(), None));
            }
        }
        // A reaction carries the mark and the tag of its own device's
        // trust (docs/design/identity-trust.md §6.1; bead mimid-hehk.126);
        // a take-back none, its reaction's record being gone.
        for (sender, reaction, added, at, trust) in lines {
            let who = self.shared.names().identity(&sender);
            let reaction = one_line_data(&reaction);
            let time = self.caps.server_time.then(|| server_time(at));
            let mut out = if self.caps.message_tags {
                let tag = if added {
                    "+draft/react"
                } else {
                    "+draft/unreact"
                };
                let mut out = Out::new(&who.mask(), "TAGMSG", vec![m.target.clone()]);
                out.tags.extend(crate::identity::trust_tag(trust));
                out.tag(tag, &reaction)
                    .tag("+draft/reply", &m.record.sender_msg_id)
            } else {
                let prefix = crate::identity::trust_prefix(trust);
                let text = if added {
                    format!("\x01ACTION {prefix}reacted {reaction} to {target}\x01")
                } else {
                    format!("\x01ACTION took back {reaction} from {target}\x01")
                };
                Out::new(&who.mask(), "PRIVMSG", vec![m.target.clone(), text])
            };
            if let Some(time) = time {
                out = out.tag("time", &time);
            }
            out.tags.extend(account_tag(&who, self.caps.account_tag));
            send_tagmsg(self, out);
        }
    }

    /// Shows the pending invites not shown yet as INVITE lines to the
    /// channel name each room will have, or to `&invite-<number>` if its
    /// Welcome could not be read (§7.13).
    pub(crate) fn show_invites(&mut self) {
        let invites: Vec<Invite> = self
            .shared
            .store
            .state()
            .invites
            .iter()
            .filter(|i| !self.invites_shown.contains(&i.number))
            .cloned()
            .collect();
        let me = self.me();
        for invite in invites {
            self.invites_shown.insert(invite.number);
            let (source, inviter, channel) = {
                let mut names = self.shared.names();
                let inviter = invite.inviter.as_ref().map(|uri| names.identity(uri));
                let source = inviter
                    .as_ref()
                    .map_or_else(|| self.shared.server.clone(), Identity::mask);
                (source, inviter, names.invite_channel(&invite))
            };
            let mut out = Out::new(&source, "INVITE", vec![me.nick.clone(), channel]);
            // Only where an inviter is known; an invite whose Welcome
            // named none is the server's own line ([`account_tag`]).
            if let Some(inviter) = &inviter {
                out.tags.extend(account_tag(inviter, self.caps.account_tag));
            }
            self.send(&out);
        }
    }

    /// The store, for the commands: the agent's in process, the client's
    /// outside it.
    pub(crate) fn store(&self) -> Arc<dyn mimid_agent_store::api::StoreApi> {
        Arc::clone(&self.shared.store)
    }
}

/// `bodies` as `command` lines from `source` to `target`, each split on
/// line breaks and to fit the line limit, `prefix` before the first line.
/// Only the first line carries `tags`; every line carries `every` and,
/// with server-time, `time`. A body whose first line starts `/me ` is an
/// ACTION, for PRIVMSG.
///
/// At most [`MAX_MESSAGE_LINES`] lines in all, then a NOTICE from the
/// server to `target`, with `every` and `time`: [`CUT_SHORT`] and the
/// octets of text not shown, line breaks not counted. What is left out
/// is counted, never copied or split. Where the tags would leave a line
/// less than [`MIN_PIECE_ROOM`] octets of text, those of [`SHED_TAGS`]
/// are left off every line of the message, in that order, until it has
/// that much (bead mimid-hehk.104).
#[allow(clippy::too_many_arguments)]
pub(crate) fn text_lines(
    wire: &impl Wire,
    source: &str,
    command: &str,
    target: &str,
    bodies: &[String],
    prefix: &str,
    mut tags: Vec<(String, String)>,
    every: &[(String, String)],
    time: u64,
) -> Vec<Out> {
    let mut common: Vec<(String, String)> = every.to_vec();
    if wire.caps().server_time {
        common.push(("time".to_owned(), server_time(time)));
    }
    let action_len = "\x01ACTION \x01".len();
    // The room an ACTION would leave, the least any line of the message
    // has: `tags` are counted on every line, as the first line's.
    let room_with = |tags: &[(String, String)], common: &[(String, String)]| {
        let mut probe = Out::new(source, command, vec![target.to_owned(), String::new()]);
        probe.tags = tags.iter().chain(common).cloned().collect();
        wire.room_for(&probe)
    };
    for shed in SHED_TAGS {
        if room_with(&tags, &common).saturating_sub(action_len) >= MIN_PIECE_ROOM {
            break;
        }
        tags.retain(|(key, _)| key != shed);
        common.retain(|(key, _)| key != shed);
    }
    let room = room_with(&tags, &common);
    let mut out_lines = Vec::new();
    let mut left_out = 0;
    for body in bodies {
        let text = data(body);
        let lines = text
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .flat_map(|l| l.split('\r'))
            .filter(|l| !l.is_empty());
        for (i, line) in lines.enumerate() {
            if out_lines.len() >= MAX_MESSAGE_LINES {
                left_out += line.len();
                continue;
            }
            // A body is split into one line per piece, so a piece after
            // the first begins a body of its own on the wire and would
            // frame a CTCP there: `no_dcc` runs on every piece, not only
            // the first.
            let line = no_dcc(line);
            let (action, line) = match line.strip_prefix("/me ") {
                Some(rest) if i == 0 && command == "PRIVMSG" => {
                    // An ACTION's body is delimited too: a raw `\x01`
                    // in it closes the ACTION and starts a second CTCP
                    // (command.rs's `errmsg` comment). Show every
                    // delimiter of the `/me` text before wrapping it.
                    (true, no_ctcp(rest))
                }
                _ => (false, line),
            };
            let content = if out_lines.is_empty() {
                format!("{prefix}{line}")
            } else {
                line.clone()
            };
            let room = if action {
                room.saturating_sub(action_len)
            } else {
                room
            };
            // The floor holds by MIN_PIECE_ROOM's arithmetic; the `max` is
            // only so that `split_text` can never be given less.
            let piece_room = room.max(MIN_PIECE_ROOM);
            for piece in split_text(&content, piece_room) {
                if out_lines.len() >= MAX_MESSAGE_LINES {
                    left_out += piece.len();
                    continue;
                }
                // A piece after the first begins a body of its own on
                // the wire, so the length split can make a DCC leading
                // though it was mid-line: filter every piece, not only
                // the line before the split (decision mimid-1wgh.169).
                // U+2401 is two octets longer than `\x01`, so a piece
                // the filter changed can outgrow the room and is cut
                // again. That cut cannot make a DCC leading: a changed
                // piece holds no `\x01` at all. An ACTION's text was
                // already shown with all its delimiters above, before
                // the split, so its pieces hold none either.
                let filtered = no_dcc(piece);
                let pieces: Vec<&str> = if filtered.len() > piece_room {
                    split_text(&filtered, piece_room)
                } else {
                    vec![filtered.as_str()]
                };
                for piece in pieces {
                    if out_lines.len() >= MAX_MESSAGE_LINES {
                        left_out += piece.len();
                        continue;
                    }
                    let text = if action {
                        format!("\x01ACTION {piece}\x01")
                    } else {
                        piece.to_owned()
                    };
                    let mut out = Out::new(source, command, vec![target.to_owned(), text]);
                    if out_lines.is_empty() {
                        out.tags.clone_from(&tags);
                    }
                    out.tags.extend(common.iter().cloned());
                    out_lines.push(out);
                }
            }
        }
    }
    if left_out > 0 {
        let text = format!("{CUT_SHORT} ({left_out} octets)");
        let mut out = Out::new(wire.server(), "NOTICE", vec![target.to_owned(), text]);
        out.tags = common;
        out_lines.push(out);
    }
    out_lines
}

/// What a connection keeps of `record` once it showed it.
pub(crate) fn shown_now(record: &Message) -> ShownMessage {
    ShownMessage {
        edited_at: record.edited_at,
        version: latest_ref(record),
        retracted: record.deleted.is_some(),
        reactions: record
            .reactions
            .iter()
            .map(|r| (r.key.clone(), (r.sender.clone(), r.reaction.clone())))
            .collect(),
    }
}

/// The reference octets of the latest version of `record`, the version
/// shown when it is shown now.
fn latest_ref(record: &Message) -> Option<mimid_agent_store::convert::MessageRef> {
    record.latest_mimi_id().map(|id| id.reference())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::{CHANNELLEN, MAX_ACCOUNT, NICKLEN};

    /// A client with `caps`, for [`text_lines`].
    struct Client {
        caps: crate::conn::Caps,
        out: Vec<u8>,
    }

    impl Wire for Client {
        fn server(&self) -> &str {
            "mimid.invalid"
        }
        fn target(&self) -> String {
            "alice-a".to_owned()
        }
        fn caps(&self) -> &crate::conn::Caps {
            &self.caps
        }
        fn out(&mut self) -> &mut Vec<u8> {
            &mut self.out
        }
        fn peer(&self) -> std::net::SocketAddr {
            std::net::SocketAddr::from(([127, 0, 0, 1], 1))
        }
        fn set_closing(&mut self) {}
    }

    fn client(caps: crate::conn::Caps) -> Client {
        Client {
            caps,
            out: Vec::new(),
        }
    }

    /// [`text_lines`] of `bodies` from bob to `#c`, no tags.
    fn plain_lines(bodies: &[String]) -> Vec<Out> {
        let c = client(crate::conn::Caps::default());
        text_lines(
            &c,
            &bob().mask(),
            "PRIVMSG",
            "#c",
            bodies,
            "",
            vec![],
            &[],
            0,
        )
    }

    fn bob() -> Identity {
        Identity {
            uri: "mimi://a.example/u/bob".to_owned(),
            nick: "bob-a".to_owned(),
            user: "bob".to_owned(),
            host: "a.example".to_owned(),
        }
    }

    /// Oracles: ~/PROJECT/IETF/specs/ircv3-extended-join.md, "The JOIN
    /// message is one of the following", written out by hand;
    /// ircv3-account-tag.md, "The tag MUST be named `account`".
    ///
    /// meshIRCd prints the same shape with its own format string
    /// (~/PROJECT/meshIRCd/main.go `":%s JOIN %s %s :%s"`), where the
    /// realname is written as a trailing parameter; here the `:` is
    /// written only where the grammar needs it, which Modern allows of
    /// any last parameter without a space (§"Parameters").
    #[test]
    fn an_extended_join_names_the_account_and_the_realname() {
        let who = bob();
        let plain = join_line(&who, "#c", false, false);
        assert_eq!(plain.to_wire(true), ":bob-a!bob@a.example JOIN #c\r\n");
        let tagged = join_line(&who, "#c", false, true);
        assert_eq!(
            tagged.to_wire(true),
            "@account=mimi://a.example/u/bob :bob-a!bob@a.example JOIN #c\r\n"
        );
        let extended = join_line(&who, "#c", true, false);
        assert_eq!(
            extended.to_wire(true),
            ":bob-a!bob@a.example JOIN #c mimi://a.example/u/bob mimi://a.example/u/bob\r\n"
        );
        let both = join_line(&who, "#c", true, true);
        assert_eq!(
            both.to_wire(true),
            "@account=mimi://a.example/u/bob :bob-a!bob@a.example JOIN #c \
             mimi://a.example/u/bob mimi://a.example/u/bob\r\n"
        );
    }

    /// Oracle: decision mimid-1wgh.150: `*` and no tag for a URI that
    /// cannot be written, and [`MAX_ACCOUNT`] chosen so that the longest
    /// JOIN line this front end can write stays inside
    /// [`crate::line::MAX_LINE`].
    #[test]
    fn an_extended_join_of_a_hostile_uri_is_a_star_and_fits() {
        let mut who = bob();
        who.uri = "mimi://a.example/u/b ob".to_owned();
        let out = join_line(&who, "#c", true, true);
        assert!(out.tags.is_empty(), "{:?}", out.tags);
        assert_eq!(out.params, ["#c", "*", "*"]);
        assert_eq!(out.to_wire(true), ":bob-a!bob@a.example JOIN #c * *\r\n");
        // Every part at its limit: a nick of NICKLEN, a channel of
        // CHANNELLEN and a URI of MAX_ACCOUNT, written twice.
        let local = "a".repeat(MAX_ACCOUNT - "mimi://a.example/u/".len());
        let who = Identity {
            uri: format!("mimi://a.example/u/{local}"),
            nick: "n".repeat(NICKLEN),
            user: local,
            host: "a.example".to_owned(),
        };
        let channel = format!("#{}", "c".repeat(CHANNELLEN - 1));
        let out = join_line(&who, &channel, true, true);
        assert_eq!(out.params[1].len(), MAX_ACCOUNT);
        let wire = out.to_wire(true);
        assert!(wire.len() <= crate::line::MAX_LINE, "{} octets", wire.len());
    }

    /// Oracle: the IRC custom of addressing a line to a nick (`bob: hi`),
    /// and §4 "CTCP from the user" for `/me`.
    #[test]
    fn a_reply_is_addressed_to_the_nick_once() {
        assert_eq!(reply_text("bob-a", "sure"), "bob-a: sure");
        assert_eq!(reply_text("bob-a", "bob-a: sure"), "bob-a: sure");
        assert_eq!(reply_text("bob-a", "bob-a, sure"), "bob-a, sure");
        assert_eq!(reply_text("bob-a", "bob-ab: x"), "bob-a: bob-ab: x");
        assert_eq!(reply_text("bob-a", "/me nods"), "/me bob-a: nods");
    }

    /// A received text the store did not keep is one line with the
    /// placeholder and its size, never an empty message; an ordinary
    /// message is shown as stored (decisions mimid-1wgh.381, .385).
    #[test]
    fn a_withheld_text_is_shown_as_a_placeholder() {
        let octets = mimid_agent_store::content::MAX_RECEIVED_TEXT_LEN as u64 + 1;
        let body = shown_body("", Some(octets));
        assert_eq!(body, "[message too long to show: 257 KiB]");
        let lines = plain_lines(&[body]);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].command, "PRIVMSG");
        assert_eq!(
            lines[0].params,
            [
                "#c".to_owned(),
                "[message too long to show: 257 KiB]".to_owned()
            ]
        );
        assert_ne!(lines[0].params[1], "", "not an empty message");

        let body = shown_body("hello", None);
        assert_eq!(body, "hello");
        assert_eq!(plain_lines(&[body])[0].params, ["#c", "hello"]);
    }

    /// Oracle: decision mimid-1wgh.318: `s` is not discoverable and `i`
    /// is not open, beside the `nt` every room has; and Modern's MODE
    /// grammar, `+` or `-` then letters, for the change line.
    #[test]
    fn modes_say_the_rooms_access() {
        assert_eq!(channel_modes((false, false)), "+inst");
        assert_eq!(channel_modes((true, false)), "+int");
        assert_eq!(channel_modes((false, true)), "+nst");
        assert_eq!(channel_modes((true, true)), "+nt");
        assert_eq!(access_modes((false, false), (false, false)), None);
        assert_eq!(
            access_modes((false, false), (true, true)),
            Some("-is".to_owned())
        );
        assert_eq!(
            access_modes((true, true), (false, false)),
            Some("+is".to_owned())
        );
        assert_eq!(
            access_modes((false, true), (true, false)),
            Some("+i-s".to_owned())
        );
        assert_eq!(
            access_modes((true, false), (true, true)),
            Some("-i".to_owned())
        );
        assert_eq!(
            access_modes((true, true), (false, true)),
            Some("+s".to_owned())
        );
    }

    #[test]
    fn server_time_always_has_milliseconds() {
        assert_eq!(server_time(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(server_time(1_500), "1970-01-01T00:00:01.500Z");
    }

    /// A peer's DCC does not pass, and nothing else is touched
    /// (decision mimid-bg3e as amended).
    ///
    /// Oracle: draft-oakley-irc-ctcp-02 §2's `body = delim command [
    /// SPACE params ] [ delim ]`, so only a leading delimiter frames one
    /// and the closing one is optional on an incoming message; commands
    /// "are case-insensitive".
    #[test]
    fn a_peers_dcc_is_made_inert_and_nothing_else_is() {
        assert_eq!(
            no_dcc("\x01DCC SEND f 1 2\x01"),
            "\u{2401}DCC SEND f 1 2\u{2401}"
        );
        // No closing delimiter, which §2 says must be accepted.
        assert_eq!(no_dcc("\x01DCC SEND f 1 2"), "\u{2401}DCC SEND f 1 2");
        assert_eq!(
            no_dcc("\x01dcc chat x 1 2\x01"),
            "\u{2401}dcc chat x 1 2\u{2401}"
        );
        assert_eq!(no_dcc("\x01DCC\x01"), "\u{2401}DCC\u{2401}");
        // Every other CTCP passes, delimiters and all.
        for passes in [
            "\x01VERSION\x01",
            "\x01ACTION waves\x01",
            "\x01PING 1234\x01",
            "\x01DCCX SEND f 1 2\x01",
        ] {
            assert_eq!(no_dcc(passes), passes);
        }
        // Not at the start of the body, so not a CTCP at all (§2).
        assert_eq!(
            no_dcc("look: \x01DCC SEND f 1 2\x01"),
            "look: \x01DCC SEND f 1 2\x01"
        );
        assert_eq!(no_dcc("plain"), "plain");
        assert_eq!(ctcp_command("\x01DCC SEND f"), Some("DCC"));
        assert_eq!(ctcp_command("no delimiter"), None);
    }

    /// A length split makes a piece begin a body of its own on the wire,
    /// so a DCC whose leading delimiter falls at the cut must be filtered
    /// on the piece, not only on the line (decision mimid-1wgh.169).
    ///
    /// U+2401 is two octets longer than `\x01`, so a filtered piece that
    /// filled the line's room is cut again; every line still fits.
    #[test]
    fn a_dcc_at_a_length_split_is_inert_and_fits() {
        let target_long = format!("#{}", "c".repeat(CHANNELLEN - 1));
        let cases = [
            (
                crate::conn::Caps::default(),
                "#c".to_owned(),
                Vec::new(),
                Vec::new(),
            ),
            (
                crate::conn::Caps {
                    server_time: true,
                    ..crate::conn::Caps::default()
                },
                "#c".to_owned(),
                Vec::new(),
                Vec::new(),
            ),
            (
                crate::conn::Caps {
                    message_tags: true,
                    server_time: true,
                    ..crate::conn::Caps::default()
                },
                "#c".to_owned(),
                vec![("msgid".to_owned(), "0".repeat(26))],
                Vec::new(),
            ),
            (
                crate::conn::Caps {
                    message_tags: true,
                    server_time: true,
                    account_tag: true,
                    batch: true,
                    ..crate::conn::Caps::default()
                },
                target_long,
                vec![
                    ("msgid".to_owned(), "0".repeat(26)),
                    (crate::identity::TRUST_TAG.to_owned(), "verified".to_owned()),
                    ("+draft/reply".to_owned(), "1".repeat(26)),
                ],
                vec![("account".to_owned(), "mimi://a.example/u/bob".to_owned())],
            ),
        ];
        for (caps, target, tags, every) in cases {
            let c = client(caps);
            // The room is what the first piece of a long line gets: the
            // tags and target of this case, as `text_lines` measures
            // them. A probe finds it without restating the arithmetic.
            let probe = "p".repeat(2_000);
            let probe_lines = text_lines(
                &c,
                &bob().mask(),
                "PRIVMSG",
                &target,
                std::slice::from_ref(&probe),
                "",
                tags.clone(),
                &every,
                1_500,
            );
            let room = probe_lines[0].params[1].len();
            assert!(probe_lines.len() > 1, "the probe is cut");
            for padding in [1, 2] {
                let body = format!(
                    "{}\x01DCC SEND name 2130706433 9999\x01{}",
                    "a".repeat(room * padding),
                    "b".repeat(room)
                );
                let lines = text_lines(
                    &c,
                    &bob().mask(),
                    "PRIVMSG",
                    &target,
                    std::slice::from_ref(&body),
                    "",
                    tags.clone(),
                    &every,
                    1_500,
                );
                for out in &lines {
                    let text = out.params[1].as_str();
                    assert_eq!(no_dcc(text), text, "a live DCC in {text:?}");
                    let wire = out.to_wire(true);
                    assert!(
                        wire.len() <= crate::line::MAX_LINE,
                        "{} octets: {wire}",
                        wire.len()
                    );
                }
                assert!(
                    lines[padding].params[1]
                        .starts_with("\u{2401}DCC SEND name 2130706433 9999\u{2401}"),
                    "{:?}",
                    lines[padding].params[1]
                );
            }
        }
    }

    /// An ACTION's body is itself delimited, so a raw `\x01` in its text
    /// closes it and starts a second CTCP (the `errmsg` comment in
    /// command.rs; draft-oakley-irc-ctcp-02 §2). A length split must not
    /// put a peer's DCC at that place, and the piece must still fit.
    #[test]
    fn an_action_piece_cannot_carry_a_second_ctcp_dcc() {
        let action_len = "\x01ACTION \x01".len();
        let probe = plain_lines(&[format!("/me {}", "p".repeat(2_000))]);
        let piece_room = probe[0].params[1].len() - action_len;
        let body = format!(
            "/me {}\x01DCC SEND name 2130706433 9999\x01{}",
            "a".repeat(piece_room),
            "b".repeat(piece_room)
        );
        let lines = plain_lines(&[body]);
        assert!(lines.len() > 1, "{lines:#?}");
        for out in &lines {
            let text = out.params[1].as_str();
            assert!(text.starts_with("\x01ACTION "), "{text:?}");
            assert!(text.ends_with('\x01'), "{text:?}");
            assert_eq!(
                text.matches('\x01').count(),
                2,
                "a raw delimiter in the ACTION body starts a second CTCP: {text:?}"
            );
            assert!(!text.contains("\x01DCC"), "{text:?}");
            let wire = out.to_wire(true);
            assert!(
                wire.len() <= crate::line::MAX_LINE,
                "{} octets: {wire}",
                wire.len()
            );
        }
        assert!(
            lines[1].params[1]
                .starts_with("\x01ACTION \u{2401}DCC SEND name 2130706433 9999\u{2401}"),
            "{}",
            lines[1].params[1]
        );
    }

    /// The ACTION of a first-line `/me` is sanitized before wrapping,
    /// whether or not the line carries a trust prefix (decision
    /// mimid-1wgh.169).
    #[test]
    fn a_first_line_action_with_a_dcc_is_inert() {
        let lines = plain_lines(&["/me \x01DCC SEND f 1 2\x01".to_owned()]);
        assert_eq!(
            lines[0].params[1],
            "\x01ACTION \u{2401}DCC SEND f 1 2\u{2401}\x01"
        );
        // Nor a DCC in the middle of the ACTION's text: the raw
        // delimiter there is what closes the ACTION (command.rs's
        // `errmsg` comment), so every delimiter is shown.
        let lines = plain_lines(&["/me look: \x01DCC SEND f 1 2\x01 and more".to_owned()]);
        assert_eq!(
            lines[0].params[1],
            "\x01ACTION look: \u{2401}DCC SEND f 1 2\u{2401} and more\x01"
        );
        assert_eq!(lines[0].params[1].matches('\x01').count(), 2);
        let c = client(crate::conn::Caps::default());
        let lines = text_lines(
            &c,
            &bob().mask(),
            "PRIVMSG",
            "#c",
            &["/me \x01DCC SEND f 1 2\x01".to_owned()],
            "[unverified device] ",
            vec![],
            &[],
            0,
        );
        assert_eq!(
            lines[0].params[1],
            "\x01ACTION [unverified device] \u{2401}DCC SEND f 1 2\u{2401}\x01"
        );
        for out in &lines {
            assert_eq!(out.params[1].matches('\x01').count(), 2);
        }
    }

    /// The ordinary text a length split produces is exactly what it was
    /// before the piece filter, and a first-line DCC is still refused.
    #[test]
    fn ordinary_pieces_and_a_first_line_dcc_are_unchanged() {
        let probe = "p".repeat(2_000);
        let probe_lines = plain_lines(std::slice::from_ref(&probe));
        let room = probe_lines[0].params[1].len();
        let body = format!("{}{}", "a".repeat(room * 2), "b".repeat(7));
        let lines = plain_lines(std::slice::from_ref(&body));
        let texts: Vec<String> = lines.iter().map(|o| o.params[1].clone()).collect();
        assert_eq!(
            texts,
            vec!["a".repeat(room), "a".repeat(room), "b".repeat(7)]
        );
        let lines = plain_lines(&["\x01DCC SEND f 1 2\x01".to_owned()]);
        assert_eq!(lines[0].params[1], "\u{2401}DCC SEND f 1 2\u{2401}");
    }

    /// Oracle: §4 "Text from peers is data": a peer cannot send CTCP.
    #[test]
    fn peer_text_cannot_carry_ctcp_or_nul() {
        // A peer's CTCP passes, delimiters and all, so the client
        // reads it as CTCP (Mark 2026-11-29). What does not pass is NUL
        // and, by the callers, CR and LF. `data` passes every
        // delimiter, DCC included: `no_dcc` is what holds that one
        // back, and the two are tested apart.
        assert_eq!(data("\x01DCC SEND x\x01"), "\x01DCC SEND x\x01");
        assert_eq!(data("\x01ACTION waves\x01"), "\x01ACTION waves\x01");
        assert_eq!(data("\x01VERSION\x01"), "\x01VERSION\x01");
        assert_eq!(data("a\0b"), "a\u{2400}b");
        // A delimiter in a one-line context is a space: CTCP framing is
        // read only at the start of a message body, so it says nothing
        // in a topic or a name.
        assert_eq!(
            one_line_data("\x01ACTION x\x01"),
            "\u{2401}ACTION x\u{2401}"
        );

        assert_eq!(data("\x02bold\x02"), "\x02bold\x02");
    }

    /// Oracle: room-policy-04 §8.1.2 and §8.1.3, by hand: `@` for a role
    /// holding canKick or canBan whatever it is named, none for a role
    /// named "admin" holding neither; banned is role 1 named "banned",
    /// and a role named "banned" at another index is not (bug
    /// mimid-7n7n.13; decision mimid-1wgh.203).
    #[test]
    fn operators_are_chosen_by_capability_not_name() {
        let room: Room = serde_json::from_value(serde_json::json!({
            "key": "R", "uri": "mimi://a.example/r/x", "status": "active",
            "participants": [
                {"user": "mimi://a.example/u/mod", "role": 3},
                {"user": "mimi://a.example/u/kicker", "role": 6},
                {"user": "mimi://a.example/u/admin", "role": 5},
                {"user": "mimi://a.example/u/reader", "role": 4},
                {"user": "mimi://a.example/u/out", "role": 1},
                {"user": "mimi://a.example/u/named", "role": 7},
            ],
            "roleNames": {"1": "banned", "3": "moderator", "4": "reader",
                          "5": "admin", "6": "bouncer", "7": "banned"},
            // canBan 0x000a, canKick 0x000c, canSendMessage 0x0100,
            // canReceiveMessage 0x0101 (§10.2).
            "roleCapabilities": {"1": [], "3": [10, 12, 256, 257], "4": [257],
                                 "5": [256, 257], "6": [12], "7": [256, 257]},
        }))
        .unwrap();
        assert_eq!(
            members_of(&room),
            [
                ("mimi://a.example/u/mod".to_owned(), true),
                ("mimi://a.example/u/kicker".to_owned(), true),
                ("mimi://a.example/u/admin".to_owned(), false),
                ("mimi://a.example/u/reader".to_owned(), false),
                ("mimi://a.example/u/named".to_owned(), false),
            ]
        );
    }

    /// A record written before role capabilities were kept goes by the
    /// names, as before (decision mimid-1wgh.203 item 1).
    #[test]
    fn banned_participants_are_not_members() {
        let room: Room = serde_json::from_value(serde_json::json!({
            "key": "R", "uri": "mimi://a.example/r/x", "status": "active",
            "participants": [
                {"user": "mimi://a.example/u/a", "role": 3},
                {"user": "mimi://a.example/u/b", "role": 2},
                {"user": "mimi://a.example/u/c", "role": 1},
                {"user": "mimi://a.example/u/d"},
            ],
            "roleNames": {"1": "banned", "2": "member", "3": "admin"},
        }))
        .unwrap();
        assert_eq!(
            members_of(&room),
            [
                ("mimi://a.example/u/a".to_owned(), true),
                ("mimi://a.example/u/b".to_owned(), false),
                ("mimi://a.example/u/d".to_owned(), false),
            ]
        );
        assert_eq!(topic_of(&room), "mimi://a.example/r/x");
    }

    /// Oracle: §7.14: `subject | name | URI`, an empty or absent part left
    /// out, peer text on one line and without CTCP.
    #[test]
    fn topic_is_subject_name_and_uri() {
        let room = |subject: Option<&str>, name: Option<&str>| -> Room {
            serde_json::from_value(serde_json::json!({
                "key": "R", "uri": "mimi://a.example/r/x", "status": "active",
                "name": name, "subject": subject,
            }))
            .unwrap()
        };
        let uri = "mimi://a.example/r/x";
        assert_eq!(
            topic_of(&room(Some("plans"), Some("lobby"))),
            format!("plans | lobby | {uri}")
        );
        assert_eq!(
            topic_of(&room(Some(""), Some("lobby"))),
            format!("lobby | {uri}")
        );
        assert_eq!(
            topic_of(&room(Some("plans"), None)),
            format!("plans | {uri}")
        );
        assert_eq!(topic_of(&room(Some(" "), Some(""))), uri);
        assert_eq!(
            topic_of(&room(Some("a\r\nb\x01"), Some("lobby"))),
            format!("a  b\u{2401} | lobby | {uri}")
        );
    }

    /// A MIMI mention link is shown as the target's nick; other Markdown is
    /// left exactly as written (mimi-content-10 §5.4; bead
    /// mimid-1wgh.168).
    #[test]
    fn mention_links_are_shown_as_nicks_and_other_markdown_is_left() {
        let body = "hi [@Alice](mimi://a.example/u/alice), **bold** and \
                    [Bob](mimi://b.example/u/bob)!";
        let shown = render_mentions(body, |uri| match uri {
            "mimi://a.example/u/alice" => Some("alice-a".to_owned()),
            "mimi://b.example/u/bob" => Some("bob-b".to_owned()),
            _ => None,
        });
        assert_eq!(shown, "hi @alice-a, **bold** and @bob-b!");
        // A target this front end cannot name keeps its link.
        let shown = render_mentions(body, |_| None);
        assert_eq!(shown, body);
    }

    /// A link's label and URI are not copied into the line, so a peer
    /// cannot put a CTCP delimiter or a line break in one and have it
    /// rendered. Such a link is not a mention at all.
    #[test]
    fn a_peer_cannot_inject_controls_through_a_mention_link() {
        for body in [
            "[a\x01b](mimi://a.example/u/alice)",
            "[a\r\nb](mimi://a.example/u/alice)",
            "[a](mimi://a.example/u/alice\x01b)",
            "[a](mimi://a.example/u/alice\r\nb)",
            "[a](mimi://a.example/u/alice\0b)",
        ] {
            let shown = render_mentions(body, |_| Some("alice-a".to_owned()));
            assert_eq!(shown, body, "{body:?}");
            assert!(!shown.contains("@alice-a"), "{body:?}");
        }
    }

    /// Oracle: §4's mapping, one PRIVMSG per line of the text, and IRC's
    /// own CR-LF framing, written out by hand: an ordinary message of a
    /// few lines is shown as it always was, its tags on the first line
    /// and `time` on each (bead mimid-hehk.104).
    #[test]
    fn an_ordinary_message_of_a_few_lines_is_shown_whole() {
        let wire: Vec<String> = plain_lines(&["hello\nworld\r\n\nthird".to_owned()])
            .iter()
            .map(|o| o.to_wire(true))
            .collect();
        assert_eq!(
            wire,
            [
                ":bob-a!bob@a.example PRIVMSG #c hello\r\n",
                ":bob-a!bob@a.example PRIVMSG #c world\r\n",
                ":bob-a!bob@a.example PRIVMSG #c third\r\n",
            ]
        );
        let c = client(crate::conn::Caps {
            message_tags: true,
            server_time: true,
            ..crate::conn::Caps::default()
        });
        let wire: Vec<String> = text_lines(
            &c,
            &bob().mask(),
            "PRIVMSG",
            "#c",
            &["/me waves\nand goes".to_owned(), "/me call: x".to_owned()],
            "[unverified device] ",
            vec![("msgid".to_owned(), "M".to_owned())],
            &[],
            1_500,
        )
        .iter()
        .map(|o| o.to_wire(true))
        .collect();
        let at = "time=1970-01-01T00:00:01.500Z";
        assert_eq!(
            wire,
            [
                format!(
                    "@msgid=M;{at} :bob-a!bob@a.example PRIVMSG #c \
                     :\x01ACTION [unverified device] waves\x01\r\n"
                ),
                format!("@{at} :bob-a!bob@a.example PRIVMSG #c :and goes\r\n"),
                format!("@{at} :bob-a!bob@a.example PRIVMSG #c :\x01ACTION call: x\x01\r\n"),
            ]
        );
    }

    /// Oracle: bead mimid-hehk.104: one received message is at most
    /// [`MAX_MESSAGE_LINES`] lines and one NOTICE from the server saying
    /// how many octets of text were left out, however it is made long:
    /// many short lines, one long line, or calls after a long text. The
    /// count of what is left out is worked out here by hand.
    #[test]
    fn a_message_of_many_lines_is_cut_short_with_a_notice() {
        let notice = |out: &Out, left: usize| {
            assert_eq!(out.source, "mimid.invalid");
            assert_eq!(out.command, "NOTICE");
            assert_eq!(
                out.params,
                ["#c".to_owned(), format!("{CUT_SHORT} ({left} octets)")]
            );
        };
        // 8192 lines of `a`, 16 KiB: one of mimid's own longest.
        let lines = plain_lines(&["a\n".repeat(8192)]);
        assert_eq!(lines.len(), MAX_MESSAGE_LINES + 1, "{} lines", lines.len());
        for out in &lines[..MAX_MESSAGE_LINES] {
            assert_eq!(out.params, ["#c", "a"]);
        }
        notice(&lines[MAX_MESSAGE_LINES], 8192 - MAX_MESSAGE_LINES);

        // One line of 64 KiB, split to fit.
        let long = "b".repeat(64 * 1024);
        let lines = plain_lines(std::slice::from_ref(&long));
        assert_eq!(lines.len(), MAX_MESSAGE_LINES + 1, "{} lines", lines.len());
        let shown: usize = lines[..MAX_MESSAGE_LINES]
            .iter()
            .map(|o| o.params[1].len())
            .sum();
        notice(&lines[MAX_MESSAGE_LINES], long.len() - shown);

        // The cap is the message's, its calls counted in: those past it
        // are left out and counted as the text they are.
        let lines = plain_lines(&["c\n".repeat(MAX_MESSAGE_LINES), "/me call: x".to_owned()]);
        assert_eq!(lines.len(), MAX_MESSAGE_LINES + 1);
        notice(&lines[MAX_MESSAGE_LINES], "/me call: x".len());

        // Exactly at the cap: no notice.
        let lines = plain_lines(&["d\n".repeat(MAX_MESSAGE_LINES)]);
        assert_eq!(lines.len(), MAX_MESSAGE_LINES);
        assert!(lines.iter().all(|o| o.command == "PRIVMSG"));
    }

    /// Oracle: ircv3-message-tags.md's escaping (`;` as `\:`) and the
    /// 512-octet line this front end charges tags to
    /// ([`crate::conn::Wire::room_for`]), worked out by hand: every
    /// hostmask part, the channel and the account at its limit, the
    /// account all `;`, and every tag on. Each line still fits, still
    /// carries `batch`, and gives every piece but a line's last at least
    /// [`MIN_PIECE_ROOM`] octets of text, the optional tags having been
    /// left off rather than the text cut a character a line (bead
    /// mimid-hehk.104).
    #[test]
    fn the_longest_tags_still_leave_the_floor() {
        let c = client(crate::conn::Caps {
            message_tags: true,
            account_tag: true,
            server_time: true,
            batch: true,
            ..crate::conn::Caps::default()
        });
        let who = Identity {
            uri: String::new(),
            nick: "n".repeat(NICKLEN),
            user: "u".repeat(64),
            host: "h".repeat(64),
        };
        let channel = format!("#{}", "c".repeat(CHANNELLEN - 1));
        let every = vec![
            ("batch".to_owned(), format!("b{}", u64::MAX)),
            ("account".to_owned(), ";".repeat(MAX_ACCOUNT)),
        ];
        let tags = vec![
            ("msgid".to_owned(), "0".repeat(26)),
            (
                crate::identity::TRUST_TAG.to_owned(),
                "certificate-unverified".to_owned(),
            ),
            ("+draft/reply".to_owned(), "1".repeat(26)),
        ];
        // MIN_PIECE_ROOM's arithmetic: with only `batch` left, an ACTION
        // here has this much room.
        let mut probe = Out::new(&who.mask(), "PRIVMSG", vec![channel.clone(), String::new()]);
        probe.tags = every[..1].to_vec();
        assert_eq!(c.room_for(&probe) - "\x01ACTION \x01".len(), 236);
        for body in ["x".repeat(2_000), format!("/me {}", "x".repeat(2_000))] {
            let lines = text_lines(
                &c,
                &who.mask(),
                "PRIVMSG",
                &channel,
                std::slice::from_ref(&body),
                "",
                tags.clone(),
                &every,
                0,
            );
            assert!(
                lines.len() <= 2_000 / MIN_PIECE_ROOM + 1,
                "{} lines",
                lines.len()
            );
            for (i, out) in lines.iter().enumerate() {
                let wire = out.to_wire(true);
                assert!(
                    wire.len() <= crate::line::MAX_LINE,
                    "{} octets: {wire}",
                    wire.len()
                );
                assert!(out.tags.iter().any(|(k, _)| k == "batch"), "{wire}");
                let text = out.params[1]
                    .trim_start_matches("\x01ACTION ")
                    .trim_end_matches('\x01');
                if i + 1 < lines.len() {
                    assert!(
                        text.len() >= MIN_PIECE_ROOM,
                        "{} octets: {wire}",
                        text.len()
                    );
                }
            }
        }
    }

    /// Oracle: bead mimid-hehk.172: a TAGMSG that fits is written exactly
    /// as before, its target the only parameter.
    #[test]
    fn an_ordinary_reaction_tagmsg_is_byte_for_byte_unchanged() {
        let c = client(crate::conn::Caps {
            message_tags: true,
            account_tag: true,
            server_time: true,
            ..crate::conn::Caps::default()
        });
        let who = bob();
        let mut out = Out::new(&who.mask(), "TAGMSG", vec!["#lobby".to_owned()]);
        out.tags = vec![
            (crate::identity::TRUST_TAG.to_owned(), "provider".to_owned()),
            ("+draft/react".to_owned(), "👍".to_owned()),
            ("+draft/reply".to_owned(), "0".repeat(26)),
            ("time".to_owned(), "2026-12-17T00:00:00.000Z".to_owned()),
            ("account".to_owned(), "mimi://a.example/u/bob".to_owned()),
        ];
        let before = out.to_wire(true);
        assert_eq!(
            before,
            format!(
                "@reviewcommit.com/trust=provider;time=2026-12-17T00:00:00.000Z;\
             account=mimi://a.example/u/bob;+draft/react=👍;+draft/reply={} \
             :bob-a!bob@a.example TAGMSG #lobby\r\n",
                "0".repeat(26)
            )
        );
        let fit = tagmsg_that_fits(&c, out.clone()).expect("an ordinary line fits");
        assert_eq!(fit, out);
        assert_eq!(fit.to_wire(true), before);
    }

    /// Oracle: bead mimid-hehk.172: a TAGMSG's last parameter is its target.
    /// A reaction too long for [`crate::line::MAX_LINE`] therefore loses its
    /// optional tags in [`SHED_TAGS`] order, account first, and never its
    /// target. A `batch` tag is not optional and stays on.
    #[test]
    fn a_long_reaction_tagmsg_sheds_tags_in_order_and_keeps_its_target() {
        let c = client(crate::conn::Caps {
            message_tags: true,
            account_tag: true,
            server_time: true,
            batch: true,
            ..crate::conn::Caps::default()
        });
        let who = Identity {
            uri: String::new(),
            nick: "n".repeat(NICKLEN),
            user: "u".repeat(64),
            host: "h".repeat(64),
        };
        let target = format!("#{}", "c".repeat(CHANNELLEN - 1));
        // 96 octets, the most an account tag can carry, every octet past
        // `mimi://` and `/u/` escaped from `;` to `\:`.
        let account = format!("mimi://{}/u/{}", ";".repeat(64), ";".repeat(22));
        assert_eq!(account.len(), MAX_ACCOUNT);
        let mut base = Out::new(&who.mask(), "TAGMSG", vec![target.clone()]);
        base.tags = vec![
            (
                crate::identity::TRUST_TAG.to_owned(),
                "certificateUnverified".to_owned(),
            ),
            ("+draft/react".to_owned(), String::new()),
            ("+draft/reply".to_owned(), "0".repeat(26)),
            ("time".to_owned(), "2026-12-17T00:00:00.000Z".to_owned()),
            ("account".to_owned(), account),
            // Not optional: a line out of its CHATHISTORY batch would read
            // as a live one. Long here so that every optional tag has to go.
            ("batch".to_owned(), "b".repeat(60)),
        ];
        let optional: Vec<&str> = [
            "account",
            "+draft/reply",
            crate::identity::TRUST_TAG,
            "time",
        ]
        .into_iter()
        .filter(|key| base.tags.iter().any(|(k, _)| k == key))
        .collect();
        let mut all_shed = false;
        for n in 1..=mimid_agent_core::MAX_REACTION_LEN {
            let mut out = base.clone();
            // one_line_data turns each \x01 into U+2401, three octets, so
            // the tag value grows past the reaction's own 64.
            out.tags[1].1 = one_line_data(&"\u{1}".repeat(n));
            let fit = tagmsg_that_fits(&c, out).expect("batch alone still fits");
            assert_eq!(
                fit.params.as_slice(),
                std::slice::from_ref(&target),
                "target cut at {n}"
            );
            let wire = fit.to_wire(true);
            assert!(
                wire.len() <= crate::line::MAX_LINE,
                "{n}: {} octets: {wire}",
                wire.len()
            );
            assert!(
                fit.tags.iter().any(|(k, _)| k == "+draft/react"),
                "the reaction itself is not optional: {wire}"
            );
            assert!(
                fit.tags.iter().any(|(k, _)| k == "batch"),
                "batch is not optional: {wire}"
            );
            // What is left of the optional tags is a suffix of their order:
            // each one shed was shed after everything before it.
            let kept: Vec<&str> = optional
                .iter()
                .copied()
                .filter(|key| fit.tags.iter().any(|(k, _)| k == key))
                .collect();
            assert!(
                optional.ends_with(&kept),
                "{n}: {optional:?} became {kept:?}: {wire}"
            );
            all_shed |= kept.is_empty();
        }
        assert!(all_shed, "the longest reaction sheds every optional tag");
    }

    /// Oracle: bead mimid-hehk.172: where no shedding makes the line fit,
    /// the TAGMSG is dropped whole. Cutting its target instead would send
    /// the reaction to another channel, or to no channel at all.
    #[test]
    fn a_tagmsg_that_cannot_fit_is_dropped_never_cut() {
        let c = client(crate::conn::Caps {
            message_tags: true,
            ..crate::conn::Caps::default()
        });
        // A target too long for any line.
        let mut out = Out::new(
            "n!u@h",
            "TAGMSG",
            vec![format!("#{}", "c".repeat(crate::line::MAX_LINE))],
        );
        out.tags = vec![("+draft/react".to_owned(), "👍".to_owned())];
        assert_eq!(tagmsg_that_fits(&c, out), None);
        // Or a reaction tag no line could carry.
        let mut out = Out::new("n!u@h", "TAGMSG", vec!["#lobby".to_owned()]);
        out.tags = vec![("+draft/react".to_owned(), "x".repeat(crate::line::MAX_LINE))];
        assert_eq!(tagmsg_that_fits(&c, out), None);
    }
}
