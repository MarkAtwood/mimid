//! Nicks and channel names (docs/design/agent-frontends.md §4 "Names",
//! §7.3): assigned once, kept in the instance's name store
//! ([`crate::name_store`]: in process the record's `ext["irc"]`, out of
//! process the IRC process's own `irc.sqlite`), and never moved to
//! another person or room while it is shown.
//!
//! - **Casemapping**: `CASEMAPPING=ascii`; [`fold`] folds exactly A-Z.
//! - **Nicks**: from the user URI `mimi://<domain>/u/<local>`, never from
//!   a display name: `<local>-<label>-<hash>` for every user, the user's
//!   own provider and the user themself included (§7.3; decision
//!   mimid-1wgh.285). The label is the DNS label just left of the
//!   domain's public suffix, in lowercase (`registrable_label` has the
//!   fallbacks); the hash is `-` and 4 base32 characters of SHA-256 of
//!   the URI. Characters outside `[A-Za-z0-9_-]` become `_`, and a local
//!   part starting with a digit or `-` gets a `_` in front. Past
//!   [`NICKLEN`] the local part is cut first, then the label, each to one
//!   character at the least, and never the hash. The user's own nick is
//!   reserved first, then the service nick [`SERVICE_NICK`]; a nick that
//!   is still taken is made again with the URI hashed with `#1`, `#2`
//!   and so on.
//! - **The suffix list** is the Public Suffix List the `psl` crate
//!   compiles in, private section included, at the version the
//!   workspace pins (2.1.259). A nick once given is kept in the name
//!   store,
//!   so a later list changes only nicks given after the upgrade; so did
//!   the change from `<local>-<label>` to this form, and the user's own
//!   kept nick is read back too ([`Names::load`]).
//! - **The service nick** is `*mimid` (decision mimid-1wgh.224). No nick
//!   made here or read back from a record can hold a `*`, so no person
//!   is ever given it; `mimid` is an ordinary nick. A target is checked
//!   with [`is_target_nick`], which takes `*mimid` and no other name
//!   with a `*`.
//! - **Hostmask**: `<nick>!<local>@<domain>`; the service's is
//!   `*mimid!mimid@<server>` ([`service_mask`]).
//! - **Channels**: `#` and the room's `room_name` without the characters
//!   outside `[A-Za-z0-9_.-]`, at most [`CHANNELLEN`]; a room with no
//!   usable name gets the id part of its URI. A collision gets `-` and 4
//!   base32 characters of SHA-256 of the room URI.
//! - **A second one-to-one room with the same user** (§7.32; decision
//!   mimid-1wgh.199): the query with the nick is the room
//!   `Store::direct_room` answers; any other is a channel named after the
//!   nick, kept like any other channel name ([`second_direct`]).
//! - **Pending invites** (§7.13): an invite whose Welcome could be read
//!   is shown under the channel name its room will have, made by the same
//!   rules from the room name and URI in the Welcome, and held from then
//!   on: no room or other invite takes it, and the room takes it when it
//!   arrives. A name is held by whichever comes first, a room or an
//!   invite; the later one gets the collision suffix. An invite whose
//!   Welcome could not be read is `&invite-<number>`.
//! - **Catalogue rooms** (docs/design/room-catalogue.md §6.1 "Names";
//!   decision mimid-1wgh.317): a room the room catalogue holds and the
//!   user is not in holds a channel name as a pending invite does, made
//!   from the best name known of it (its details' `room_name`, else its
//!   latest sighting's) and kept in the name store (in process the
//!   catalogue room's `ext["irc"]`). JOIN of it joins the room; the room
//!   takes it when it arrives, and when the user leaves, the catalogue
//!   holds it again. A room the catalogue forgets gives it up, unless an
//!   invite shares it.
//! - **When a nick was given**: a nick is stamped with the time it was
//!   given, which is what WHOWAS answers ([`Names::whowas`], decision
//!   mimid-1wgh.143). Nothing here is ever taken back or moved to
//!   another user while the daemon lives, so there is at most one entry
//!   per nick and the stamp says "known here since", never when a nick's
//!   second meaning began.
//! - **Hosts in a numeric**: the URI's domain is shown with every
//!   character outside `[A-Za-z0-9.-]` as `_`, so a `<host>` cannot
//!   start with the `:` Modern forbids there, nor carry a space that
//!   would split the parameter after it
//!   (~/PROJECT/IETF/specs/ircdocs-modern.html, `RPL_WHOISUSER (311)`).
//!   The user URI itself is shown as it is.
//!
//! # Limitations
//!
//! - [`mask_matches`] reads the `*` of [`SERVICE_NICK`] as a wildcard
//!   like any other, so a mask that is the service nick also matches
//!   every nick ending in `mimid`. `WHO`, the one verb here that matches
//!   a mask against nicks, takes the exact service nick before it reads
//!   a mask, so only a mask such as `*mim*` lists both.
//! - A user with no person record (the user themselves, someone invited
//!   but not yet seen at a sync, an inviter) has a nick in memory only
//!   until the record is made. If the daemon restarts first, a colliding
//!   nick may come out with another suffix.
//! - A room the user is no longer in gives its channel name up: it is not
//!   shown, and JOIN of the name hosts a new room (§7.1).
//! - A second one-to-one room with a user stays a channel until the next
//!   start if the first one stops being active while the daemon runs;
//!   then it is the query (decision mimid-1wgh.199).
//! - Non-Latin room names come out as ids, and a non-ASCII DNS label in
//!   a nick as `_`s: `bob-__-sy3v` for a user on `www.食狮.中国`. The
//!   label is found in the suffix list either way, the list holding both
//!   the Unicode and the punycode form of a rule.
//! - The suffix list is frozen at the `psl` version pinned; a suffix
//!   added later is not one here until the pin moves, and moving it
//!   changes only nicks given after that. Users with nicks from before
//!   decision mimid-1wgh.285 keep `<local>-<label>`, so both forms are
//!   seen side by side.
//! - The name held for a room whose invite was accepted is given up only
//!   when the room arrives; if the room never does, the name stays held
//!   until the daemon restarts.
//! - The times WHOWAS answers with are in memory and die with the
//!   daemon, and [`Names::load`] stamps a nick it reads back from a
//!   record with the time of the load. The stamp therefore says when
//!   this run first gave or read the nick, not when the user first saw
//!   it, and the one case where a nick comes out as another user's — a
//!   kept nick dropped at a restart, the first limitation above — cannot
//!   be reported at all. Only a persisted history could (bead
//!   mimid-1wgh.140.8).

use std::collections::{BTreeMap, BTreeSet};

use std::sync::Arc;

use mimid_agent_store::State;
use mimid_agent_store::catalogue::scan::room_uri;
use mimid_agent_store::push::PushSubscriptions;
use mimid_agent_store::record::{Invite, Key, Person, Room, RoomStatus};
use sha2::{Digest, Sha256};

use crate::name_store::{ExtNames, NameStore, NameStoreError, RoomName};

/// The longest nick (`NICKLEN` in 005).
pub const NICKLEN: usize = 30;

/// The longest channel name, `#` included (`CHANNELLEN` in 005).
pub const CHANNELLEN: usize = 64;

/// The nick of the service the user sends what IRC has no command for
/// (`/msg *mimid help`). INVENTED, NOT FROM SPEC; decision
/// mimid-1wgh.224.
///
/// The `*` is ZNC's `*status` convention: RFC 2812 §2.3.1 allows no `*`
/// in a nick, and [`is_nick`] allows none either, so no person's nick
/// can ever equal it and the name says it is the agent's own. It is a
/// valid target only through [`is_target_nick`]. [`fold`] leaves `*` as
/// it is, so a comparison under the casemapping needs nothing more.
pub const SERVICE_NICK: &str = "*mimid";

/// The user part of the service's hostmask, `*mimid!mimid@<server>`
/// ([`service_mask`]): without the `*`, as ZNC's `*status!znc@znc.in`
/// keeps its own out of the user part. Decision mimid-1wgh.224.
pub const SERVICE_USER: &str = "mimid";

/// The service's hostmask, the source of every line it sends:
/// `*mimid!mimid@<server>`.
#[must_use]
pub fn service_mask(server: &str) -> String {
    format!("{SERVICE_NICK}!{SERVICE_USER}@{server}")
}

/// Whether `name` is [`SERVICE_NICK`] under the casemapping.
#[must_use]
pub fn is_service_nick(name: &str) -> bool {
    fold(name) == fold(SERVICE_NICK)
}

/// The user mode that marks a client a bot, and the flag for it in a
/// `WHO` reply (ircv3-bot-mode.md).
///
/// One constant because the specification makes them the same
/// character: the `BOT` ISUPPORT token's value "is the mode character
/// which is used to enable bot mode and is also the flag used in `WHO`
/// responses of bots". `B` is the conventional value the spec's own
/// examples call conventional.
///
/// mimid sets it on [`SERVICE_NICK`] and nowhere else: the service is
/// the only client here that is not a person.
pub const BOT_MODE: &str = "B";

/// The key of the IRC front end's part of a record's `ext`.
pub const EXT_KEY: &str = "irc";

/// The length of a collision suffix: `-` and 4 base32 characters.
const SUFFIX_LEN: usize = 5;

/// `text` with A-Z folded to a-z and nothing else changed
/// (`CASEMAPPING=ascii`).
#[must_use]
pub fn fold(text: &str) -> String {
    text.to_ascii_lowercase()
}

/// The user URI forms both front ends read (bead mimid-7n7n.31): the
/// domain and local part of `mimi://<domain>/u/<local>`, and the user
/// URI that `<user>@<domain>` stands for (docs/design/agent-frontends.md
/// §7.15).
pub use mimid_agent_store::service::{parse_user_address, parse_user_uri};

/// How IRC shows one user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The user URI.
    pub uri: String,
    /// The nick.
    pub nick: String,
    /// The user part of the hostmask: the URI's local part.
    pub user: String,
    /// The host part of the hostmask: the URI's domain.
    pub host: String,
}

impl Identity {
    /// `nick!user@host`.
    #[must_use]
    pub fn mask(&self) -> String {
        format!("{}!{}@{}", self.nick, self.user, self.host)
    }
}

/// Whether `text` matches the IRC mask `mask`: `*` stands for any run
/// of characters and `?` for exactly one, compared under this server's
/// casemapping (bead mimid-1wgh.140.16).
///
/// Greedy with one remembered star, so it is linear in the two lengths.
/// The recursive form backtracks exponentially on a mask like
/// `*a*a*a*b` against a run of `a`s, and the mask comes from a socket.
#[must_use]
pub fn mask_matches(mask: &str, text: &str) -> bool {
    let mask: Vec<char> = fold(mask).chars().collect();
    let text: Vec<char> = fold(text).chars().collect();
    let (mut m, mut t) = (0, 0);
    // The last `*` seen, and how much of `text` it had eaten.
    let mut star: Option<usize> = None;
    let mut eaten = 0;
    while t < text.len() {
        // The wildcard first: a `*` in the text, as in the service nick
        // `*mimid`, would otherwise take a mask's `*` as a literal.
        if m < mask.len() && mask[m] == '*' {
            star = Some(m);
            m += 1;
            eaten = t;
        } else if m < mask.len() && (mask[m] == '?' || mask[m] == text[t]) {
            m += 1;
            t += 1;
        } else if let Some(at) = star {
            // Give the star one more character and try again.
            m = at + 1;
            eaten += 1;
            t = eaten;
        } else {
            return false;
        }
    }
    while m < mask.len() && mask[m] == '*' {
        m += 1;
    }
    m == mask.len()
}

/// The most user URIs this run keeps a nick for (bead mimid-1wgh.144).
///
/// A nick is minted and kept for every user named to this front end, and
/// nothing removes one, so without a ceiling a client could make the
/// agent hold as many as it has memory for: `WHOIS` of any
/// syntactically valid user URI mints one, and the connection is the
/// user's own but is still a socket. The ceiling is high because a user
/// may legitimately know many people and each entry is a nick and a URI;
/// it is a bound, not a budget.
///
/// Nothing is ever dropped to make room, which decision mimid-1wgh.143
/// settled for WHOWAS: evicting from the mapping would make `WHOIS`
/// answer for a nick already in a client's scrollback and then stop.
/// Past the bound a user not already known is simply not named
/// ([`Names::may_name`]), so every nick ever shown keeps working.
pub const MAX_KEPT_NICKS: usize = 10_000;

/// The longest `<user>` and `<host>` of a hostmask (bead
/// mimid-1wgh.140.11).
///
/// Both come from a user URI, which arrives in a peer's MLS credential,
/// and nothing between there and here bounds its length: a 600-octet
/// local part made a 352 of over 512 octets, where the parts are middle
/// parameters that no cut of the last one can reach. The nick is already
/// bounded by [`NICKLEN`], so bounding these two bounds every hostmask
/// and every line built from one. The parts are already `nick_part` and
/// `host_part` of the URI, so both are ASCII and can be cut on any
/// index; the whole URI still reaches a client that asked for it, as an
/// account ([`account_of`]) or in 311, 314 and 352, which cut their last
/// parameter to fit.
const MAX_USER_PART: usize = 64;

/// The longest `<host>` of a hostmask; see [`MAX_USER_PART`].
const MAX_HOST_PART: usize = 64;

/// The longest user URI written as an account (decision mimid-1wgh.150).
///
/// A JOIN line under extended-join carries the URI three times — the
/// `account` tag and the account and realname parameters — and its local
/// part and domain a fourth time inside the hostmask, and nothing cuts
/// that line. This is the length that keeps it inside
/// [`crate::line::MAX_LINE`] with a nick at [`NICKLEN`] and a channel at
/// [`CHANNELLEN`]: `@account=<uri> :<mask> JOIN <channel> <uri> <uri>`
/// is then 491 octets of the 512. Tags have a budget of their own
/// (~/PROJECT/IETF/specs/ircv3-message-tags.md, "Size limit"), and this
/// front end charges them to the 512 as well
/// (`Session::room_for`).
///
/// Nothing between an MLS credential and this module bounds a user URI
/// (bead mimid-1wgh.140.11).
pub const MAX_ACCOUNT: usize = 96;

/// The account `uri` names: the URI itself, where it can be written both
/// as a parameter and as a tag value; `None` otherwise.
///
/// `None` is what both capabilities say for a nick whose account is not
/// known: the tag "MUST NOT be sent"
/// (~/PROJECT/IETF/specs/ircv3-account-tag.md, "Description") and the
/// JOIN parameter is `*` ([`account_param`]). Decision mimid-1wgh.150
/// says why a URI mimid cannot write gets the answer meant for a user
/// who has no account.
///
/// A user URI reaches this front end from a peer's credential and from
/// the client's own line, so the check is on the string, not on where it
/// came from: a user URI ([`parse_user_uri`]), at most [`MAX_ACCOUNT`]
/// octets, and writable as a middle parameter
/// ([`crate::line::is_middle_param`], which rejects the space, CR and LF
/// that would split or end the line, the NUL that RFC 1459 §2.3 forbids
/// and [`crate::line::escape_tag_value`] does not escape, and the
/// leading `:` that would make the parameter trailing).
#[must_use]
pub fn account_of(uri: &str) -> Option<&str> {
    (parse_user_uri(uri).is_some() && uri.len() <= MAX_ACCOUNT && crate::line::is_middle_param(uri))
        .then_some(uri)
}

/// The `<account>` parameter and `<realname>` of an extended JOIN for
/// `uri`: the URI, or `*` where [`account_of`] has none.
///
/// `*` is the second of the two forms
/// ~/PROJECT/IETF/specs/ircv3-extended-join.md defines, "that the user
/// has not logged in to an account prior to channel ingress"; the spec
/// notes that "an asterisk is not a valid account name", so it cannot be
/// read as one (decision mimid-1wgh.150).
#[must_use]
pub fn account_param(uri: &str) -> &str {
    account_of(uri).unwrap_or("*")
}

/// Whether `c` may be in a nick.
fn nick_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Whether `c` may be in a channel name after the `#`.
fn channel_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-'
}

/// `text` with every character outside the nick characters as `_`.
fn nick_part(text: &str) -> String {
    text.chars()
        .map(|c| if nick_char(c) { c } else { '_' })
        .collect()
}

/// `domain` with every character outside the DNS characters
/// `[A-Za-z0-9.-]` as `_`: the `<host>` of a hostmask and of the
/// numerics that carry one.
///
/// `mimi://<domain>/u/<local>` admits any non-empty domain
/// ([`parse_user_uri`]) and a user URI reaches here from a peer and from
/// the client's own line, so this is where the constraint on `<host>` is
/// met: Modern says `<host>` "CANNOT start with a colon (':', 0x3A) as
/// this would get parsed as a trailing parameter"
/// (~/PROJECT/IETF/specs/ircdocs-modern.html, `RPL_WHOISUSER (311)`,
/// which `RPL_WHOWASUSER (314)` takes the meaning of each argument
/// from), and the message format would make a space in it two
/// parameters. `_` is what [`nick_part`] already does for the same job.
fn host_part(domain: &str) -> String {
    domain
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Whether `nick` is one this module could have made: non-empty, at most
/// [`NICKLEN`] octets of `[A-Za-z0-9_-]`, and not starting with a digit
/// or `-`.
///
/// Public because a MONITOR target "MUST be a valid nick as determined by
/// the IRC daemon" (~/PROJECT/IETF/specs/ircv3-monitor.md:67-68) and this
/// is that determination. A nick rule changed here is therefore visible
/// to the crate's `monitor` module as well.
#[must_use]
pub fn is_nick(nick: &str) -> bool {
    !nick.is_empty()
        && nick.len() <= NICKLEN
        && nick.chars().all(nick_char)
        && !nick.starts_with(|c: char| c.is_ascii_digit() || c == '-')
}

/// Whether `nick` may be named as a nick target: one [`is_nick`]
/// accepts, or [`SERVICE_NICK`], which is the one name with a `*` that
/// is (decision mimid-1wgh.224). Any other name with a `*` is refused,
/// as [`is_nick`] refuses it.
#[must_use]
pub fn is_target_nick(nick: &str) -> bool {
    is_nick(nick) || is_service_nick(nick)
}

/// Whether `name` is a channel name JOIN may create or this module could
/// have made: `#`, then 1 to [`CHANNELLEN`] - 1 of `[A-Za-z0-9_.-]`.
#[must_use]
pub fn is_channel_name(name: &str) -> bool {
    name.strip_prefix('#').is_some_and(|rest| {
        !rest.is_empty() && name.len() <= CHANNELLEN && rest.chars().all(channel_char)
    })
}

/// `-` and 4 base32 characters of SHA-256 of `seed`, and of attempt `n`
/// past the first.
fn suffix(seed: &str, n: u32) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut hash = Sha256::new();
    hash.update(seed.as_bytes());
    if n > 0 {
        hash.update(format!("#{n}").as_bytes());
    }
    let digest = hash.finalize();
    let bits = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let mut out = String::from("-");
    for i in 0..4 {
        out.push(char::from(ALPHABET[(bits >> (27 - 5 * i)) as usize & 31]));
    }
    out
}

/// `text` cut to at most `max` octets (it is ASCII).
fn cut(text: &str, max: usize) -> &str {
    &text[..text.len().min(max)]
}

/// The label of `domain` a nick carries (decision mimid-1wgh.285): the
/// DNS label just left of its public suffix under the Public Suffix List
/// the `psl` crate embeds, private section included, in lowercase, so
/// `foo.example.com` and `example.co.uk` both give `example` and
/// `user.github.io` gives `user`.
///
/// The first label instead where there is no label left of a suffix to
/// take: the domain is itself a public suffix (`co.uk` gives `co`), is a
/// single label, or is an IP literal (`192.0.2.1` gives `192`, a
/// bracketed IPv6 literal the whole bracket). A `:<port>` and a trailing
/// `.` are not part of the name looked up. A top-level domain the list
/// does not know is a suffix of one label by the list's default rule
/// `*`, so `a.example` gives `a` and `b.a.example` gives `a`.
fn registrable_label(domain: &str) -> String {
    let host = match domain.strip_prefix('[') {
        // An IPv6 literal: the bracket and what is in it, port dropped.
        Some(rest) => {
            return rest
                .split_once(']')
                .map_or_else(|| domain.to_owned(), |(inner, _)| format!("[{inner}]"));
        }
        None => domain.split_once(':').map_or(domain, |(host, _)| host),
    };
    let host = host.strip_suffix('.').unwrap_or(host).to_lowercase();
    let first = host.split('.').next().unwrap_or(&host).to_owned();
    if !host.contains('.') || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return first;
    }
    match psl::suffix(host.as_bytes()) {
        Some(suffix) if suffix.as_bytes().len() < host.len() => {
            let left = &host[..host.len() - suffix.as_bytes().len() - 1];
            left.rsplit('.').next().unwrap_or(left).to_owned()
        }
        _ => first,
    }
}

/// The nick `uri` is given on attempt `n`: `<local>-<label>-<hash>`
/// (decision mimid-1wgh.285), the label from [`registrable_label`] and
/// the hash [`suffix`] of the URI and attempt `n`, so a nick another URI
/// holds is tried again with `n + 1`.
///
/// At most [`NICKLEN`]: past it the local part is cut first and then the
/// label, each to no fewer than one character, and the hash never. A
/// local part starting with a digit or `-` gets a `_` in front, which
/// counts as part of it.
fn nick_for(uri: &str, n: u32) -> String {
    let (domain, local) = parse_user_uri(uri).unwrap_or(("unknown.invalid", "user"));
    let mut local = nick_part(local);
    if local.is_empty() || local.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
        local.insert(0, '_');
    }
    let mut label = nick_part(&registrable_label(domain));
    if label.is_empty() {
        label.push('_');
    }
    // The room the two parts share: NICKLEN less the `-` between them
    // and the hash.
    let room = NICKLEN - SUFFIX_LEN - 1;
    local.truncate(local.len().min(room.saturating_sub(label.len()).max(1)));
    label.truncate(room - local.len());
    format!("{local}-{label}{}", suffix(uri, n))
}

/// The `<user>` and `<host>` of `uri`'s hostmask.
fn hostmask_parts(uri: &str) -> (String, String) {
    let (domain, local) = parse_user_uri(uri).unwrap_or(("unknown.invalid", "user"));
    (
        cut(&nick_part(local), MAX_USER_PART).to_owned(),
        cut(&host_part(domain), MAX_HOST_PART).to_owned(),
    )
}

/// How IRC shows `uri` under a nick it is not given now: a historical
/// WHOWAS entry, whose hostmask parts and account are the user's and
/// whose nick is the one that was theirs (bead mimid-1wgh.140.8).
#[must_use]
pub fn identity_under(uri: &str, nick: &str) -> Identity {
    identity_with_nick(uri, nick.to_owned())
}

/// How IRC shows `uri` under the nick it already has.
fn identity_with_nick(uri: &str, nick: String) -> Identity {
    let (user, host) = hostmask_parts(uri);
    Identity {
        uri: uri.to_owned(),
        nick,
        user,
        host,
    }
}

/// The nicks and channel names of one store, for every IRC connection.
#[derive(Debug)]
pub struct Names {
    own: Identity,
    /// Where the names are kept between runs.
    kept: Box<dyn NameStore>,
    /// User URI to nick.
    nicks: BTreeMap<String, String>,
    /// Folded nick to user URI; the service nick maps to "".
    users: BTreeMap<String, String>,
    /// Folded nick to the time it was given, in milliseconds since the
    /// epoch: what WHOWAS answers ([`Names::whowas`]). Written only in
    /// [`Names::take_nick`], beside the mapping itself, so the two
    /// cannot drift apart (decision mimid-1wgh.143).
    when: BTreeMap<String, u64>,
    /// Person record key to the user URI it was named under, for the
    /// people this run named from a record. `prune` uses it to find a
    /// record forgotten while the front end was away; the nick itself
    /// stays in `nicks` for the run, as it does on the live
    /// [`Names::person_forgotten`] path.
    person_keys: BTreeMap<Key, String>,
    /// Room key to channel name, for the rooms shown.
    channels: BTreeMap<Key, String>,
    /// Folded channel name to room key.
    rooms: BTreeMap<String, Key>,
    /// Pending invite number to the name it is shown under.
    invites: BTreeMap<u64, InviteName>,
    /// Folded channel name to the hold on it for a room not shown yet.
    held: BTreeMap<String, Hold>,
}

/// The name a pending invite is shown under.
#[derive(Debug, Clone)]
struct InviteName {
    /// `#<name>`, held; or `&invite-<number>`, which is never a channel.
    channel: String,
    /// The room URI from the Welcome, if it could be read.
    room: Option<String>,
}

/// A channel name held for a room not shown yet, which takes it when it
/// arrives.
#[derive(Debug, Clone)]
struct Hold {
    /// The name as shown.
    channel: String,
    /// The room URI: as the invite's Welcome gave it, or as the
    /// catalogue keeps it, normalized.
    room: String,
    /// Whether the user accepted the invite or joined the catalogue
    /// room: the room is being joined.
    accepted: bool,
    /// Whether the room catalogue holds the room and the user is not in
    /// it (docs/design/room-catalogue.md §6.1 "Names"; decision
    /// mimid-1wgh.317).
    catalogue: bool,
    /// The key of the room record the user left that had this name, if
    /// one did: JOIN of it asks to go back ([`Held::Left`]; decision
    /// mimid-1wgh.367).
    left: Option<Key>,
}

/// The most nicks a person's history keeps besides the one they have
/// (bead mimid-1wgh.140.8).
///
/// A nick only ever changes meaning in [`Names::load`], when a nick kept
/// in a record is malformed or was taken first, so the history is almost
/// always empty and this is a safety valve rather than a policy; the
/// oldest goes when it fills.
///
/// Nothing expires it by age, and decision mimid-1wgh.143 as amended
/// says why: the store's expiry is disappearing messages, and burn on
/// read deletes the store's copy of a line as soon as a client has been
/// shown it, so a client's scrollback outlives it -- and that scrollback
/// is what this answers for. The history is dropped with the contact
/// (`Store::forget_person`), which is the record that carries it.
pub const MAX_NICK_HISTORY: usize = 16;

/// A nick a person held before the one they have ([`Names::had`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Had {
    /// The nick, as it was given.
    pub nick: String,
    /// When it was given, in milliseconds since the epoch; `None` where
    /// the record was written before the history was kept.
    pub from: Option<u64>,
    /// When it was given up, in milliseconds since the epoch.
    pub to: u64,
}

/// What a nick stood for and since when: one WHOWAS entry
/// ([`Names::whowas`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Was {
    /// How IRC shows the user the nick was given to. The same
    /// [`Identity`] WHOIS shows, so 314 and 311 cannot disagree.
    pub who: Identity,
    /// When this run gave the nick, in milliseconds since the epoch.
    pub at: u64,
}

/// Whether a join or an accept is under way, so the name is its room's,
/// or has failed, so whatever held it holds it again (bead
/// mimid-hehk.235: this was a `bool`, and `joining_catalogue(uri,
/// false)` read as its opposite).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    /// Under way.
    Started,
    /// Failed.
    Failed,
}

/// What a held channel name stands for ([`Names::held`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// A pending invite, by number, which JOIN of the name accepts
    /// (§7.13).
    Invite(u64),
    /// The room of an accepted invite, or of a catalogue room the user
    /// joined, which has not arrived yet.
    Joining,
    /// A catalogue room the user is not in, by its room URI, which JOIN
    /// of the name joins (docs/design/room-catalogue.md §6.1; decision
    /// mimid-1wgh.317).
    Catalogue(String),
    /// A room the user was in and left, by its room URI, which JOIN of
    /// the name asks to go back into (decision mimid-1wgh.367).
    Left(String),
}

impl Names {
    /// The names of `own_uri`'s store, with the user's own nick and the
    /// service nick reserved, before any other, kept in the records'
    /// `ext["irc"]` ([`ExtNames`], the in-process default).
    #[must_use]
    pub fn new(own_uri: &str) -> Self {
        Self::with_store(own_uri, Box::new(ExtNames::default()))
    }

    /// [`Names::new`], with the names kept in `store`.
    #[must_use]
    pub fn with_store(own_uri: &str, store: Box<dyn NameStore>) -> Self {
        // The rule for anyone (§7.3), with nothing taken yet; no nick made
        // here holds a `*`, so it is never the service nick. A nick kept
        // in the user's own record replaces it in `load`.
        let nick = nick_for(own_uri, 0);
        let (user, host) = hostmask_parts(own_uri);
        let mut names = Self {
            own: Identity {
                uri: own_uri.to_owned(),
                nick: nick.clone(),
                user,
                host,
            },
            kept: store,
            nicks: BTreeMap::new(),
            users: BTreeMap::new(),
            person_keys: BTreeMap::new(),
            channels: BTreeMap::new(),
            rooms: BTreeMap::new(),
            invites: BTreeMap::new(),
            held: BTreeMap::new(),
            when: BTreeMap::new(),
        };
        // The service nick is reserved here and not through take_nick:
        // it stands for no user, so WHOWAS of it is 406 and the service
        // is never shown as a MIMI user (decision mimid-1wgh.143).
        names.users.insert(fold(SERVICE_NICK), String::new());
        names.take_nick(own_uri, nick);
        names
    }

    /// Binds `nick` to `uri`: the one place a nick is ever given, and so
    /// the one place the time it was given is recorded. Nothing ever
    /// unbinds one, which is why there is at most one [`Was`] per nick,
    /// and why `<count>` and Modern's newest-first order are satisfied
    /// with nothing to sort (decision mimid-1wgh.143). A persisted
    /// history would make both bite (bead mimid-1wgh.140.8).
    fn take_nick(&mut self, uri: &str, nick: String) {
        self.when.insert(fold(&nick), crate::render::now_ms());
        self.users.insert(fold(&nick), uri.to_owned());
        self.nicks.insert(uri.to_owned(), nick);
    }

    /// The user's own identity.
    #[must_use]
    pub fn own(&self) -> &Identity {
        &self.own
    }

    /// Reads the names the store keeps for `state`'s records, then gives
    /// every person and every active room without one a name and keeps
    /// it, in key order. A kept name that another took first, or that is
    /// malformed, is given again.
    pub fn load(&mut self, state: &mut State) {
        let seconds: BTreeSet<Key> = state
            .rooms()
            .keys()
            .filter(|key| second_direct(state, key).is_some())
            .cloned()
            .collect();
        // The user's own nick first, as `new` reserved it first: one kept
        // in their own record stands, so a nick rule changed since it was
        // given changes nobody's nick, the user's included (decision
        // mimid-1wgh.285).
        let own_kept = state
            .people()
            .values()
            .find(|person| person.user == self.own.uri)
            .and_then(|person| self.kept.nick(person))
            .filter(|nick| is_nick(nick) && fold(nick) != fold(&self.own.nick));
        if let Some(nick) = own_kept
            && !self.users.contains_key(&fold(&nick))
        {
            let made = fold(&self.own.nick);
            self.users.remove(&made);
            self.when.remove(&made);
            self.own.nick.clone_from(&nick);
            let uri = self.own.uri.clone();
            self.take_nick(&uri, nick);
        }
        // Reads only: NameStore::nick takes &Person (bead
        // mimid-hehk.260.1.2).
        for person in state.people().values() {
            if let Some(nick) = self.kept.nick(person)
                && is_nick(&nick)
                && !self.users.contains_key(&fold(&nick))
                && !self.nicks.contains_key(&person.user)
            {
                self.take_nick(&person.user, nick);
            }
        }
        // Reads only: NameStore::channel takes &Room.
        for room in state.rooms().values() {
            if room.status != RoomStatus::Active || (room.direct && !seconds.contains(&room.key)) {
                continue;
            }
            if let Some(channel) = self.kept.channel(room)
                && is_channel_name(&channel)
                && !self.rooms.contains_key(&fold(&channel))
            {
                self.rooms.insert(fold(&channel), room.key.clone());
                self.channels.insert(room.key.clone(), channel);
            }
        }
        state.each_person_mut(|person| self.note_person(person));
        let keys: Vec<Key> = state.rooms().keys().cloned().collect();
        for key in keys {
            self.note_room(state, &key);
        }
        for invite in &state.invites {
            self.invite_channel(invite);
        }
        // After the rooms and the invites, which keep the names they had
        // first (docs/design/room-catalogue.md §6.1 "Names").
        let catalogue: Vec<String> = state.catalogue.uris().map(str::to_owned).collect();
        for uri in catalogue {
            self.note_catalogue(state, &uri);
        }
    }

    /// The nick of `uri`, given now if it has none.
    pub fn nick(&mut self, uri: &str) -> String {
        if let Some(nick) = self.nicks.get(uri) {
            return nick.clone();
        }
        let mut n = 0;
        let mut nick = nick_for(uri, n);
        while self.users.contains_key(&fold(&nick)) {
            n += 1;
            nick = nick_for(uri, n);
        }
        self.take_nick(uri, nick.clone());
        nick
    }

    /// How IRC shows `uri`.
    pub fn identity(&mut self, uri: &str) -> Identity {
        let nick = self.nick(uri);
        identity_with_nick(uri, nick)
    }

    /// Every user this run has given a nick, for a verb that matches a
    /// mask over them ([`mask_matches`]); at most [`MAX_KEPT_NICKS`].
    #[must_use]
    pub fn identities(&self) -> Vec<Identity> {
        self.nicks
            .iter()
            .map(|(uri, nick)| identity_with_nick(uri, nick.clone()))
            .collect()
    }

    /// How many users this run keeps a nick for, against
    /// [`MAX_KEPT_NICKS`] (bead mimid-ea57's `STATS a`).
    #[must_use]
    pub fn kept_nicks(&self) -> usize {
        self.nicks.len()
    }

    /// Whether a nick may be minted for `uri`: it already has one, or
    /// this run is still under [`MAX_KEPT_NICKS`] (bead mimid-1wgh.144).
    /// A caller that is told no must not name that user at all.
    #[must_use]
    pub fn may_name(&self, uri: &str) -> bool {
        self.nicks.contains_key(uri) || self.nicks.len() < MAX_KEPT_NICKS
    }

    /// The user URI of `nick`, if it is one given here; `Some("")` for the
    /// service nick.
    #[must_use]
    pub fn user_of(&self, nick: &str) -> Option<&str> {
        self.users.get(&fold(nick)).map(String::as_str)
    }

    /// What `nick` stands for and since when, if this run has given it:
    /// the one entry WHOWAS answers with (decision mimid-1wgh.143).
    ///
    /// `None` for anything else, including the service nick, a user URI
    /// and a comma-separated list, each of which is a nick this run has
    /// not given. Nothing is given a nick here: a nick WHOWAS does not
    /// know stays unknown.
    ///
    /// Nicks are compared folded, which is `CASEMAPPING=ascii` (the 005
    /// token this front end sends) applied to Modern's "looking for any
    /// nicks which are lexically the same (no wild card matching here)"
    /// (~/PROJECT/IETF/specs/ircdocs-modern.html, "WHOWAS message").
    #[must_use]
    pub fn whowas(&self, nick: &str) -> Option<Was> {
        let folded = fold(nick);
        let at = *self.when.get(&folded)?;
        let uri = self.users.get(&folded)?;
        let given = self.nicks.get(uri)?.clone();
        Some(Was {
            who: identity_with_nick(uri, given),
            at,
        })
    }

    /// Every nick given, with its URI ("" for the service).
    pub fn every_nick(&self) -> impl Iterator<Item = (&str, &str)> {
        self.nicks
            .iter()
            .map(|(uri, nick)| (nick.as_str(), uri.as_str()))
            .chain(std::iter::once((SERVICE_NICK, "")))
    }

    /// Gives `person` its nick, if it has none, and keeps it in the name
    /// store. A different nick kept for them goes to their history: it
    /// meant this person until now, which is what a client looking at
    /// older scrollback needs (bead mimid-1wgh.140.8). `Names::load` is
    /// the only place a nick changes meaning, so this is the only place
    /// an entry is made.
    pub fn note_person(&mut self, person: &mut Person) {
        self.person_keys
            .insert(person.key.clone(), person.user.clone());
        let nick = self.nick(&person.user);
        if self.kept.nick(person).as_deref() == Some(nick.as_str()) {
            return;
        }
        let now = crate::render::now_ms();
        let kept = self.kept.give_nick(person, &nick, now);
        logged(kept, "nick");
    }

    /// Gives active `room` its channel name, if it has none, and keeps it
    /// in the name store; a room no longer active is no longer shown, and
    /// its name is held for it ([`Held::Left`]; decision mimid-1wgh.367)
    /// unless another room or hold took it. A one-to-one room ([`Room::direct`]) is a private query,
    /// not a channel (docs/design/client-survey.md §10 S2): it gets no
    /// channel name, gives up any name held for it by its invite, and
    /// keeps only when its query was closed ([`Names::hidden_at`]).
    ///
    /// A **call's own room** gets no channel either (bead
    /// mimid-1wgh.114.6). It is a room carrying the call marker
    /// ([`Room::call`]; decision mimid-1wgh.205) that `Store::start_call`
    /// invited this user to, and a stock IRC client has no media stack to
    /// give a media secret to. Given a channel it became a trap — an
    /// unnamed channel appearing for every call, whose signalling
    /// messages are not content and whose "join" does nothing. The
    /// service's explicit `start-call`, `call-signal`, `rekey` and
    /// `media-secret` commands (bead mimid-1wgh.138.13) are how an IRC
    /// user drives a call for a media stack they run elsewhere; they
    /// name the call by its room URI, not by a channel. The JMAP front
    /// end skips these rooms for the same reason
    /// (`mimid_agent_jmap`'s `Render::is_call_room`).
    ///
    /// A **second one-to-one room with the same user** (bead
    /// mimid-7n7n.22; decision mimid-1wgh.199) is a
    /// channel and not the query: the query with a user stands for the
    /// room `Store::direct_room` answers, the first one recorded, so that
    /// a PRIVMSG to the nick and the lines from it are the same room.
    /// Every other gets a channel named after the user's nick (or the
    /// name its invite held, if it was joined by JOIN of that name), kept
    /// like any other channel name. See [`second_direct`].
    ///
    /// A room no longer active that the room catalogue holds has its
    /// catalogue name held for it again ([`Names::note_catalogue`]).
    pub fn note_room(&mut self, state: &mut State, key: &str) {
        let second = second_direct(state, key);
        let Some(room) = state.room_mut(key) else {
            return;
        };
        self.note_room_as(room, second.as_deref());
        if room.status != RoomStatus::Active {
            let uri = room.uri.clone();
            if state.catalogue_entry(&uri).is_some() {
                self.note_catalogue(state, &uri);
            }
        }
    }

    /// [`Names::note_room`] for `room`, given what [`second_direct`]
    /// says of it.
    fn note_room_as(&mut self, room: &mut Room, second: Option<&str>) {
        if room.status != RoomStatus::Active || is_call_room(room) {
            let channel = self
                .channels
                .get(&room.key)
                .cloned()
                .or_else(|| self.kept.channel(room));
            self.forget_room(&room.key);
            let held = channel
                .filter(|_| !is_call_room(room))
                .and_then(|channel| self.hold_left(room, channel));
            match held {
                Some(channel) => {
                    if self.kept.channel(room).as_deref() != Some(channel.as_str()) {
                        self.keep_room(room, Some(RoomName::Channel(channel)));
                    }
                }
                None => self.keep_room(room, None),
            }
            return;
        }
        if let Some(peer) = second {
            let nick = self.nick(peer);
            let channel = self.channel_for(room, Some(&nick));
            if self.kept.channel(room).as_deref() != Some(channel.as_str()) {
                self.keep_room(room, Some(RoomName::Channel(channel)));
            }
            return;
        }
        if room.direct {
            self.forget_room(&room.key);
            if let Some(folded) = self.hold_of(&room.uri) {
                self.held.remove(&folded);
            }
            let hidden = self.kept.hidden_at(room).map(RoomName::HiddenAt);
            self.keep_room(room, hidden);
            return;
        }
        let channel = self.channel_for(room, None);
        if self.kept.channel(room).as_deref() != Some(channel.as_str()) {
            self.keep_room(room, Some(RoomName::Channel(channel)));
        }
    }

    /// Holds `channel`, the name left room `room` was shown under, for
    /// it ([`Held::Left`]; decision mimid-1wgh.367), and returns the name
    /// held: the one a hold on the room already has (an invite's, the
    /// catalogue's), else `channel` if no other room or hold has it.
    /// `None` if nothing is held.
    fn hold_left(&mut self, room: &Room, channel: String) -> Option<String> {
        if let Some(folded) = self.hold_of(&room.uri) {
            let hold = self.held.get_mut(&folded)?;
            hold.left = Some(room.key.clone());
            return Some(hold.channel.clone());
        }
        let folded = fold(&channel);
        if !is_channel_name(&channel)
            || self.rooms.contains_key(&folded)
            || self.held.contains_key(&folded)
        {
            return None;
        }
        self.held.insert(
            folded,
            Hold {
                channel: channel.clone(),
                room: room.uri.clone(),
                accepted: false,
                catalogue: false,
                left: Some(room.key.clone()),
            },
        );
        Some(channel)
    }

    /// Gives up the name held for left room `uri` ([`Held::Left`]), and
    /// what the name store keeps for it: the room did not let the user
    /// back in, and JOIN of the name hosts a new room (decision
    /// mimid-1wgh.367). A hold that an invite or the catalogue shares
    /// stays theirs.
    pub fn release_left(&mut self, state: &mut State, uri: &str) {
        let Some(folded) = self.hold_of(uri) else {
            return;
        };
        let Some(key) = self.held.get_mut(&folded).and_then(|hold| hold.left.take()) else {
            return;
        };
        self.drop_unshared_hold(&folded);
        if let Some(room) = state.room_mut(&key) {
            self.keep_room(room, None);
        }
    }

    /// Removes the hold on folded `folded` unless something still holds
    /// it: the room is being joined, the catalogue holds it, a left room
    /// had it, or a pending invite shares it.
    fn drop_unshared_hold(&mut self, folded: &str) {
        let Some(hold) = self.held.get(folded) else {
            return;
        };
        let shared = self
            .invites
            .values()
            .any(|i| i.room.as_deref().is_some_and(|r| same_room(r, &hold.room)));
        if !shared && !hold.accepted && !hold.catalogue && hold.left.is_none() {
            self.held.remove(folded);
        }
    }

    /// Keeps `name` in `room`'s slot of the name store, or empties it.
    fn keep_room(&mut self, room: &mut Room, name: Option<RoomName>) {
        let kept = self.kept.set_room(room, name);
        logged(kept, "room");
    }

    /// When the user last closed the private query of one-to-one room
    /// `room` (`PART <nick>`; bead mimid-2vcw, option B), in
    /// milliseconds: the query is hidden until a message newer than
    /// this. INVENTED, NOT FROM SPEC: the field.
    #[must_use]
    pub fn hidden_at(&self, room: &Room) -> Option<u64> {
        self.kept.hidden_at(room)
    }

    /// Marks one-to-one room `room`'s query closed at `at`
    /// ([`Names::hidden_at`]).
    pub fn set_hidden_at(&mut self, room: &mut Room, at: u64) {
        self.keep_room(room, Some(RoomName::HiddenAt(at)));
    }

    /// When `person` was given the nick they have, in milliseconds since
    /// the epoch; `None` where it was kept before the time was.
    #[must_use]
    pub fn since(&self, person: &Person) -> Option<u64> {
        self.kept.since(person)
    }

    /// The nicks `person` held before the one they have, newest first
    /// (bead mimid-1wgh.140.8). An entry without a nick or a `to` is
    /// skipped: another version of this front end wrote it.
    #[must_use]
    pub fn had(&self, person: &Person) -> Vec<Had> {
        self.kept.had(person)
    }

    /// The highest `seq` of a system notice `login` was shown
    /// (the system Chat; decision mimid-1wgh.217); 0 for a login never
    /// seen.
    #[must_use]
    pub fn system_shown(&self, state: &State, login: &str) -> u64 {
        self.kept.system_shown(state, login)
    }

    /// Notes that `login` was shown the system notice of `seq`.
    pub fn note_system_shown(&mut self, state: &mut State, login: &str, seq: u64) {
        let kept = self.kept.note_system_shown(state, login, seq);
        logged(kept, "system notice mark");
    }

    /// The person whose record is `key` is forgotten: the store drops
    /// their nick and its history, and the record key is forgotten here.
    /// The nick stays theirs in memory for the run, as every nick does.
    pub fn person_forgotten(&mut self, key: &str) {
        self.person_keys.remove(key);
        let kept = self.kept.forget_person(key);
        logged(kept, "forgotten person");
    }

    /// Room `key`'s record is forgotten: its channel name is given up,
    /// shown or held for it as a left room, and the store drops what it
    /// kept for it.
    pub fn room_forgotten(&mut self, key: &str) {
        self.forget_room(key);
        let left: Vec<String> = self
            .held
            .iter()
            .filter(|(_, hold)| hold.left.as_deref() == Some(key))
            .map(|(folded, _)| folded.clone())
            .collect();
        for folded in left {
            if let Some(hold) = self.held.get_mut(&folded) {
                hold.left = None;
            }
            self.drop_unshared_hold(&folded);
        }
        let kept = self.kept.forget_room(key);
        logged(kept, "forgotten room");
    }

    /// A complete load of the records holds the people `people`, the
    /// rooms `rooms` and the catalogue rooms `catalogue` (their URIs, in
    /// any spelling), and `state`, which may have moved on since: the
    /// store drops what it kept for every other one, in one transaction
    /// ([`NameStore::prune`]; bead mimid-wmdj.1.12). What this run named
    /// is in `state` and stays.
    ///
    /// The in-memory entries go the same way, by the live path's own
    /// methods: a room the load no longer holds is [`Names::room_forgotten`],
    /// so JOIN of its channel name is not left looking for a room that
    /// is not there, and a person record the load no longer holds is
    /// [`Names::person_forgotten`], which drops its key here and its
    /// rows in the store while its nick stays for the run (bead
    /// mimid-hehk.188).
    pub fn prune(
        &mut self,
        state: &State,
        people: &BTreeSet<Key>,
        rooms: &BTreeSet<Key>,
        catalogue: &BTreeSet<String>,
    ) {
        let people: BTreeSet<Key> = people
            .iter()
            .chain(state.people().keys())
            .cloned()
            .collect();
        let rooms: BTreeSet<Key> = rooms.iter().chain(state.rooms().keys()).cloned().collect();
        let catalogue: BTreeSet<String> = catalogue
            .iter()
            .filter_map(|uri| room_uri(uri))
            .chain(catalogue.iter().cloned())
            .chain(state.catalogue.uris().map(str::to_owned))
            .collect();
        let pruned = match self.kept.prune(&people, &rooms, &catalogue) {
            Ok(pruned) if pruned.is_empty() => true,
            Ok(pruned) => {
                tracing::info!(
                    name: "agent_irc_names_pruned",
                    people = pruned.people,
                    rooms = pruned.rooms,
                    catalogue = pruned.catalogue,
                    "the IRC names of records forgotten while the front end was away were dropped"
                );
                true
            }
            Err(error) => {
                tracing::warn!(
                    name: "agent_irc_name_not_kept",
                    what = "pruning",
                    error = &error as &dyn std::error::Error,
                    "the IRC name store could not keep a name"
                );
                false
            }
        };
        // Nothing is half pruned: when the store's one transaction
        // failed, memory keeps its entries too, and the next complete
        // load tries again.
        if !pruned {
            return;
        }
        let gone_rooms: BTreeSet<Key> = self
            .channels
            .keys()
            .cloned()
            .chain(self.rooms.values().cloned())
            .chain(self.held.values().filter_map(|hold| hold.left.clone()))
            .filter(|key| !rooms.contains(key))
            .collect();
        for key in gone_rooms {
            self.room_forgotten(&key);
        }
        let gone_people: Vec<Key> = self
            .person_keys
            .keys()
            .filter(|key| !people.contains(*key))
            .cloned()
            .collect();
        for key in gone_people {
            self.person_forgotten(&key);
        }
    }

    /// The Web Push subscriptions the name store keeps, if it keeps its
    /// own ([`NameStore::push_subscriptions`]).
    #[must_use]
    pub fn push_subscriptions(&self) -> Option<Arc<PushSubscriptions>> {
        self.kept.push_subscriptions()
    }

    /// The channel name of `room`, given now if it has none: the one held
    /// for its URI, if any, else a new one from `name`, if given, or
    /// else from the room's own name.
    fn channel_for(&mut self, room: &Room, name: Option<&str>) -> String {
        if let Some(channel) = self.channels.get(&room.key) {
            return channel.clone();
        }
        let channel = match self.hold_of(&room.uri) {
            Some(folded) => self
                .held
                .remove(&folded)
                .map_or(folded, |hold| hold.channel),
            None => self.new_channel(name.or(room.name.as_deref()), &room.uri),
        };
        self.rooms.insert(fold(&channel), room.key.clone());
        self.channels.insert(room.key.clone(), channel.clone());
        channel
    }

    /// The folded name held for the room with URI `uri`, in the spelling
    /// given or in the normal form the catalogue keeps
    /// ([`mimid_agent_store::catalogue::scan::room_uri`]).
    fn hold_of(&self, uri: &str) -> Option<String> {
        let normal = room_uri(uri);
        self.held
            .iter()
            .find(|(_, hold)| hold.room == uri || normal.as_deref() == Some(hold.room.as_str()))
            .map(|(folded, _)| folded.clone())
    }

    /// Gives catalogue room `uri` its channel name, held for it while the
    /// user is not in it (docs/design/room-catalogue.md §6.1 "Names";
    /// decision mimid-1wgh.317), and keeps it in the name store; a room
    /// the catalogue no longer holds gives its hold up, unless an invite
    /// shares it or the room is being joined.
    ///
    /// The name is the one the name store kept for it, if no other room
    /// or hold has it, else one made by the rules a room's is from the
    /// best name known (the details row's `room_name`, else the latest
    /// sighting's), else from the URI. A room the user is in has the
    /// name its record has and no hold; once it is left, the catalogue's
    /// name is held for it again.
    pub fn note_catalogue(&mut self, state: &mut State, uri: &str) {
        let Some(entry) = state.catalogue_entry(uri) else {
            self.drop_catalogue_hold(uri);
            if let Some(normal) = room_uri(uri) {
                let kept = self.kept.forget_catalogue_channel(&normal);
                logged(kept, "catalogue room");
            }
            return;
        };
        let uri = entry.room.uri.clone();
        if entry.joined {
            // The room's record takes the name when it is noted, as a
            // room joined from an invite does.
            return;
        }
        if let Some(folded) = self.hold_of(&uri) {
            if let Some(hold) = self.held.get_mut(&folded) {
                hold.catalogue = true;
            }
            return;
        }
        let taken = |names: &Self, channel: &str| {
            let folded = fold(channel);
            names.rooms.contains_key(&folded) || names.held.contains_key(&folded)
        };
        let channel = match self.kept.catalogue_channel(&entry.room) {
            Some(kept) if is_channel_name(&kept) && !taken(self, &kept) => kept,
            _ => {
                let name = mimid_agent_store::service::catalogue::best_name(&entry);
                self.new_channel(name, &uri)
            }
        };
        if self.kept.catalogue_channel(&entry.room).as_deref() != Some(channel.as_str()) {
            let kept = self.kept.set_catalogue_channel(state, &uri, &channel);
            logged(kept, "catalogue room");
        }
        self.held.insert(
            fold(&channel),
            Hold {
                channel,
                room: uri,
                accepted: false,
                catalogue: true,
                left: None,
            },
        );
    }

    /// Catalogue room `uri` is gone from the catalogue: its hold goes,
    /// unless a pending invite shares it or the room is being joined.
    fn drop_catalogue_hold(&mut self, uri: &str) {
        let Some(folded) = self.hold_of(uri) else {
            return;
        };
        let room = self.held[&folded].room.clone();
        let shared = self
            .invites
            .values()
            .any(|i| i.room.as_deref().is_some_and(|r| same_room(r, &room)));
        match self.held.get_mut(&folded) {
            Some(hold) if shared || hold.accepted || hold.left.is_some() => {
                hold.catalogue = false;
            }
            Some(_) => {
                self.held.remove(&folded);
            }
            None => {}
        }
    }

    /// The channel name held for catalogue room `uri`, if it holds one.
    #[must_use]
    pub fn catalogue_channel(&self, uri: &str) -> Option<&str> {
        let folded = self.hold_of(uri)?;
        let hold = &self.held[&folded];
        hold.catalogue.then_some(hold.channel.as_str())
    }

    /// The room URI a held channel name stands for, whatever holds it.
    #[must_use]
    pub fn held_room(&self, channel: &str) -> Option<&str> {
        self.held.get(&fold(channel)).map(|hold| hold.room.as_str())
    }

    /// Marks the name held for catalogue room `uri`, or for left room
    /// `uri`, as its room's while the user joins it ([`Held::Joining`]),
    /// or, with [`Attempt::Failed`], as the catalogue's or the left
    /// room's again.
    pub fn joining_catalogue(&mut self, uri: &str, attempt: Attempt) {
        let joining = attempt == Attempt::Started;
        if let Some(folded) = self.hold_of(uri)
            && let Some(hold) = self.held.get_mut(&folded)
        {
            hold.accepted = joining;
        }
    }

    /// A channel name that no room shown has and nothing holds, for a room
    /// named `name` with URI `uri`: `#` and the name's channel characters,
    /// else the URI's id part, with the collision suffix if taken.
    fn new_channel(&self, name: Option<&str>, uri: &str) -> String {
        let clean = |text: &str| -> String { text.chars().filter(|c| channel_char(*c)).collect() };
        let mut base = name.map(clean).unwrap_or_default();
        if base.is_empty() {
            base = clean(uri.rsplit('/').next().unwrap_or_default());
        }
        if base.is_empty() {
            base = "room".to_owned();
        }
        let base = format!("#{}", cut(&base, CHANNELLEN - 1));
        let taken = |channel: &str| {
            let folded = fold(channel);
            self.rooms.contains_key(&folded) || self.held.contains_key(&folded)
        };
        let mut channel = base.clone();
        let mut n = 0;
        while taken(&channel) {
            channel = format!("{}{}", cut(&base, CHANNELLEN - SUFFIX_LEN), suffix(uri, n));
            n += 1;
        }
        channel
    }

    /// The name pending `invite` is shown under, given now if it has none
    /// (§7.13): if its Welcome could be read, the channel name its room
    /// will have, held from now on (another invite to the same room shares
    /// it); else `&invite-<number>`.
    pub fn invite_channel(&mut self, invite: &Invite) -> String {
        if let Some(name) = self.invites.get(&invite.number) {
            return name.channel.clone();
        }
        let channel = match invite.room.as_deref() {
            Some(uri) => match self.hold_of(uri) {
                Some(folded) => self.held[&folded].channel.clone(),
                None => {
                    let channel = self.new_channel(invite.room_name.as_deref(), uri);
                    self.held.insert(
                        fold(&channel),
                        Hold {
                            channel: channel.clone(),
                            room: uri.to_owned(),
                            accepted: false,
                            catalogue: false,
                            left: None,
                        },
                    );
                    channel
                }
            },
            None => format!("&invite-{}", invite.number),
        };
        self.invites.insert(
            invite.number,
            InviteName {
                channel: channel.clone(),
                room: invite.room.clone(),
            },
        );
        channel
    }

    /// What held channel name `channel` stands for, if it is held: a
    /// pending invite to accept, a room being joined, a catalogue room
    /// to join, or a room the user left, to ask to go back into. An
    /// invite comes first: accepting it is how JOIN of its name always
    /// answered (decision mimid-1wgh.343 item 7); the catalogue comes
    /// before a left room, so a catalogue room's JOIN answers as it did
    /// (decision mimid-1wgh.367).
    #[must_use]
    pub fn held(&self, channel: &str) -> Option<Held> {
        let hold = self.held.get(&fold(channel))?;
        if hold.accepted {
            return Some(Held::Joining);
        }
        self.invites
            .iter()
            .find(|(_, name)| {
                name.room
                    .as_deref()
                    .is_some_and(|r| same_room(r, &hold.room))
            })
            .map(|(number, _)| Held::Invite(*number))
            .or_else(|| hold.catalogue.then(|| Held::Catalogue(hold.room.clone())))
            .or_else(|| hold.left.is_some().then(|| Held::Left(hold.room.clone())))
    }

    /// Marks the name of pending invite `number`, if it holds one, as
    /// its room's while the user accepts it, or, with
    /// [`Attempt::Failed`], as the invite's again. A room being joined
    /// keeps the name until it arrives, though the invite is gone.
    pub fn accepting(&mut self, number: u64, attempt: Attempt) {
        let accepted = attempt == Attempt::Started;
        let Some(uri) = self.invites.get(&number).and_then(|i| i.room.clone()) else {
            return;
        };
        if let Some(folded) = self.hold_of(&uri)
            && let Some(hold) = self.held.get_mut(&folded)
        {
            hold.accepted = accepted;
        }
    }

    /// Forgets pending invite `number`, gone from the store, and gives up
    /// its held name unless its room is being joined, another pending
    /// invite to the room shares it, the catalogue holds the room, or the
    /// user left the room ([`Held::Left`]).
    pub fn forget_invite(&mut self, number: u64) {
        let Some(gone) = self.invites.remove(&number) else {
            return;
        };
        let Some(uri) = gone.room else {
            return;
        };
        let shared = self
            .invites
            .values()
            .any(|i| i.room.as_deref() == Some(uri.as_str()));
        if let Some(folded) = self.hold_of(&uri)
            && !shared
            && !self.held[&folded].accepted
            && !self.held[&folded].catalogue
            && self.held[&folded].left.is_none()
        {
            self.held.remove(&folded);
        }
    }

    /// The channel name of room `key`, if it is shown.
    #[must_use]
    pub fn channel(&self, key: &str) -> Option<&str> {
        self.channels.get(key).map(String::as_str)
    }

    /// The key of the room shown as `channel`.
    #[must_use]
    pub fn room_of(&self, channel: &str) -> Option<&Key> {
        self.rooms.get(&fold(channel))
    }

    /// Gives up room `key`'s channel name.
    pub fn forget_room(&mut self, key: &str) {
        if let Some(channel) = self.channels.remove(key) {
            self.rooms.remove(&fold(&channel));
        }
    }
}

/// The URI of a room the user left whose own name gives channel name
/// `channel` (`#` and the name's channel characters, as a room without a
/// kept name is given one), if there is one: a room left with no name
/// held for it, which JOIN of `channel` would otherwise pass over without
/// a word (decision mimid-1wgh.367). A one-to-one room and a call's room
/// are no channel and are not matched.
#[must_use]
pub fn left_room_named(state: &State, channel: &str) -> Option<String> {
    let wanted = fold(channel);
    state
        .rooms()
        .values()
        .filter(|room| room.status != RoomStatus::Active && !room.direct && !is_call_room(room))
        .find(|room| {
            room.name.as_deref().is_some_and(|name| {
                let clean: String = name.chars().filter(|c| channel_char(*c)).collect();
                !clean.is_empty() && fold(&format!("#{}", cut(&clean, CHANNELLEN - 1))) == wanted
            })
        })
        .map(|room| room.uri.clone())
}

/// The other user of room `key`, if it is an active one-to-one room
/// that is not the one [`State::direct_room`] answers for that user: a
/// second one-to-one room with the same person, which IRC shows as a
/// channel ([`Names::note_room`]; bead mimid-7n7n.22).
#[must_use]
pub fn second_direct(state: &State, key: &str) -> Option<String> {
    let room = state.rooms().get(key)?;
    if room.status != RoomStatus::Active || is_call_room(room) {
        return None;
    }
    let peer = room.direct_peer(&state.user)?;
    (state.direct_room(peer).map(String::as_str) != Some(key)).then(|| peer.to_owned())
}

/// Whether room URIs `a` and `b` name one room: equal as given, or in
/// the normal form the catalogue keeps them in.
fn same_room(a: &str, b: &str) -> bool {
    a == b || room_uri(a).is_some_and(|a| room_uri(b).as_deref() == Some(a.as_str()))
}

/// Whether `room` is a call's own room: one carrying the call marker
/// ([`Room::call`]; decision mimid-1wgh.205), as `Store::start_call`
/// hosts under the chat the call was started from. Any other
/// parent-dependent room (room-policy-04 §5) is a channel (bead
/// mimid-7n7n.12). The same test `mimid_agent_jmap`'s
/// `Render::is_call_room` makes.
fn is_call_room(room: &Room) -> bool {
    room.call
}

/// Logs a write the name store could not make (module
/// [`crate::name_store`], "Limitations"): the name holds in memory for
/// this run, and is written again when it is next noted.
fn logged(kept: Result<(), NameStoreError>, what: &'static str) {
    if let Err(error) = kept {
        tracing::warn!(
            name: "agent_irc_name_not_kept",
            what,
            error = &error as &dyn std::error::Error,
            "the IRC name store could not keep a name"
        );
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::name_store::{history, kept};

    const ME: &str = "mimi://a.example/u/alice";

    /// Oracles: Modern's "WHO message", whose mask is "*" for everyone
    /// and whose two wildcards are `*` and `?`; the casemapping is
    /// `CASEMAPPING=ascii`, which [`fold`] applies. The last case is the
    /// one the recursive form cannot do: it must not backtrack
    /// exponentially (bead mimid-1wgh.140.16).
    #[test]
    fn a_mask_matches_with_two_wildcards() {
        assert!(mask_matches("*", "anything"));
        assert!(mask_matches("*", ""));
        assert!(mask_matches("alice-a", "alice-a"));
        assert!(mask_matches("ALICE-A", "alice-a"));
        assert!(mask_matches("ali*", "alice-a"));
        assert!(mask_matches("*-a", "alice-a"));
        assert!(mask_matches("a*e-?", "alice-a"));
        assert!(mask_matches("?????-?", "alice-a"));
        assert!(mask_matches("a*b*c", "axxbxxc"));
        assert!(!mask_matches("ali", "alice-a"));
        assert!(!mask_matches("?", "ab"));
        assert!(!mask_matches("a*b", "axxc"));
        assert!(!mask_matches("", "a"));
        assert!(mask_matches("", ""));
        // A mask that makes the recursive form exponential.
        assert!(!mask_matches(
            "*a*a*a*a*a*a*a*a*a*a*a*a*a*b",
            &"a".repeat(64)
        ));
    }

    /// Regression test, decision mimid-1wgh.224: a `*` in the text, as
    /// in the service nick `*mimid`, must not eat a `*` of the mask as a
    /// literal. The matcher compared characters before it looked for a
    /// wildcard, so `WHO *` stopped listing the service.
    #[test]
    fn a_star_in_the_text_is_still_matched_by_a_wildcard() {
        assert!(mask_matches("*", "*mimid"));
        assert!(mask_matches("*mim*", "*mimid"));
        assert!(mask_matches("*d", "*mimid"));
        assert!(mask_matches("?mimid", "*mimid"));
        assert!(mask_matches("*mimid", "*mimid"));
        assert!(mask_matches("*mimid", "mimid"), "a `*` is a wildcard");
        assert!(!mask_matches("mimid", "*mimid"));
    }

    /// A nick is kept for every user named and never dropped, so the
    /// mapping has a ceiling (bead mimid-1wgh.144). Past it a user
    /// already named keeps their nick and a new one is refused, rather
    /// than anything being evicted to make room (decision
    /// mimid-1wgh.143).
    #[test]
    fn the_nicks_kept_have_a_ceiling() {
        let mut names = Names::new(ME);
        let uri = |n: usize| format!("mimi://far.example/u/p{n}");
        assert!(names.may_name(&uri(0)), "a fresh mapping names anyone");
        // The own nick is already kept, so this stops one short of the
        // ceiling counting from zero.
        let mut n = 0;
        while names.nicks.len() < MAX_KEPT_NICKS {
            names.nick(&uri(n));
            n += 1;
        }
        assert!(
            !names.may_name(&uri(MAX_KEPT_NICKS + 1)),
            "a user not named yet is refused at the ceiling"
        );
        assert!(
            names.may_name(&uri(0)),
            "a user already named keeps their nick at the ceiling"
        );
        assert!(names.may_name(ME), "and so does the user themself");
    }

    /// Oracles: ~/PROJECT/IETF/specs/ircv3-extended-join.md, the `*`
    /// form "that the user has not logged in to an account";
    /// ircv3-account-tag.md, that the tag "MUST NOT be sent" for a user
    /// who is not identified; decision mimid-1wgh.150 for which of the
    /// two a URI mimid cannot write gets.
    ///
    /// A user URI reaches this module from a peer's MLS credential,
    /// where nothing rejects a space, a control character or a length
    /// (bead mimid-1wgh.140.11), so every one of these is reachable.
    #[test]
    fn an_account_that_cannot_be_written_has_none() {
        assert_eq!(account_of(ME), Some(ME));
        assert_eq!(account_param(ME), ME);
        for bad in [
            "mimi://a.example/u/a b",
            "mimi://a.example/u/a\0b",
            "mimi://a.example/u/a\rb",
            "mimi://a.example/u/a\nb",
            "mimi://a example/u/bob",
            // Not a user URI at all: `Names::identity` copies whatever
            // it is given into `Identity.uri`, and `hostmask_parts`
            // falls back to `unknown.invalid` without rejecting it.
            "",
            "alice",
            ":alice",
            "mimi://a.example/r/room1",
            "https://a.example/u/alice",
        ] {
            assert_eq!(account_of(bad), None, "{bad:?}");
            assert_eq!(account_param(bad), "*", "{bad:?}");
        }
        // At the limit and one octet past it.
        let fill = MAX_ACCOUNT - "mimi://a.example/u/".len();
        let at = format!("mimi://a.example/u/{}", "a".repeat(fill));
        assert_eq!(at.len(), MAX_ACCOUNT);
        assert_eq!(account_of(&at), Some(at.as_str()));
        let past = format!("{at}a");
        assert_eq!(account_of(&past), None);
        assert_eq!(account_param(&past), "*");
    }

    fn room(key: &str, uri: &str, name: Option<&str>) -> Room {
        serde_json::from_value(json!({
            "key": key, "uri": uri, "name": name, "status": "active",
        }))
        .unwrap()
    }

    /// A one-to-one room with `ME` and `peer`.
    fn direct(key: &str, uri: &str, peer: &str) -> Room {
        serde_json::from_value(json!({
            "key": key, "uri": uri, "status": "active", "direct": true,
            "participants": [{ "user": ME }, { "user": peer }],
        }))
        .unwrap()
    }

    /// Bead mimid-7n7n.22. Oracles: decision mimid-1wgh.89 reading 5
    /// (two one-to-one rooms with one user can exist, one per hub);
    /// `State::direct_room` (the first recorded is the one a PRIVMSG to
    /// the nick writes in); §4 (a name is kept in `ext["irc"]` and read
    /// back at the next start).
    #[test]
    fn a_second_room_with_one_user_is_a_channel_kept_across_restarts() {
        const BOB: &str = "mimi://b.example/u/bob";
        let mut state = State::new(ME);
        for room in [
            direct("01A", "mimi://a.example/r/first", BOB),
            direct("01B", "mimi://b.example/r/second", BOB),
            room("01C", "mimi://a.example/r/group", Some("bob-b-2ugo")),
        ] {
            state.insert_room(room);
        }
        let mut names = Names::new(ME);
        names.load(&mut state);
        assert_eq!(names.channel("01A"), None);
        assert_eq!(names.channel("01B"), Some("#bob-b-2ugo"));
        assert_eq!(second_direct(&state, "01A"), None);
        assert_eq!(second_direct(&state, "01B").as_deref(), Some(BOB));
        assert_eq!(state.rooms()["01A"].ext.get(EXT_KEY), None);
        assert_eq!(
            kept(&state.rooms()["01B"].ext, "channel").as_deref(),
            Some("#bob-b-2ugo")
        );
        // The group named "bob-b-2ugo" came later in key order and took
        // the collision suffix.
        let group = names.channel("01C").unwrap().to_owned();
        assert_ne!(group, "#bob-b-2ugo");
        assert!(group.starts_with("#bob-b-2ugo-"), "{group}");

        // A restart reads the same names back.
        let before = state.clone();
        let mut again = Names::new(ME);
        again.load(&mut state);
        assert_eq!(again.channel("01A"), None);
        assert_eq!(again.channel("01B"), Some("#bob-b-2ugo"));
        assert_eq!(again.channel("01C"), Some(group.as_str()));
        assert_eq!(state, before);
    }

    /// Oracle: §7.15 (Mark, 2026-11-21): `user@domain` stands for
    /// `mimi://domain/u/user`; anything else is not an address.
    #[test]
    fn user_at_domain_is_a_user_uri() {
        assert_eq!(
            parse_user_address("bob@b.example").as_deref(),
            Some("mimi://b.example/u/bob")
        );
        assert_eq!(
            parse_user_address("Bob.X@B.Example").as_deref(),
            Some("mimi://b.example/u/Bob.X")
        );
        for not in [
            "bob",
            "@b.example",
            "bob@",
            "bob@b.example.",
            "bob@.b.example",
            "bob@b_example",
            "bob@b.example/x",
            "bo/b@b.example",
            "bob@x@b.example",
            "bob smith@b.example",
            "nick!*@*",
            "mimi://b.example/u/bob",
        ] {
            assert_eq!(parse_user_address(not), None, "{not}");
        }
    }

    /// A nick that changes meaning leaves the one it had in the
    /// person's history, so WHOWAS can say what it used to mean and not
    /// only since when this run has had it (bead mimid-1wgh.140.8,
    /// amending decision mimid-1wgh.143).
    ///
    /// The nick changes meaning in `load`: here the kept nick is one
    /// `alice-a` already has, so carol is given another and her record
    /// keeps what hers used to be.
    #[test]
    fn a_nick_that_changes_meaning_is_kept_in_the_history() {
        let mut names = Names::new(ME);
        let mut person: Person = serde_json::from_value(json!({
            "key": "P1", "user": "mimi://b.example/u/carol", "firstSeen": 0,
            "ext": {"irc": {"nick": "carol-old", "since": 1_000}},
        }))
        .unwrap();
        names.note_person(&mut person);
        let nick = kept(&person.ext, "nick").expect("a nick");
        assert_ne!(nick, "carol-old", "the kept nick was not hers to keep");
        assert!(names.since(&person).is_some(), "the new nick is dated");
        let entries = names.had(&person);
        assert_eq!(entries.len(), 1, "{entries:#?}");
        assert_eq!(entries[0].nick, "carol-old");
        assert_eq!(entries[0].from, Some(1_000), "when it was given");
        assert!(entries[0].to >= 1_000, "and given up after that");

        // Noting her again changes nothing: the nick is hers now.
        let before = person.ext.clone();
        names.note_person(&mut person);
        assert_eq!(person.ext, before, "no second entry for the same nick");

        // The history is bounded, and the oldest goes.
        for n in 0..MAX_NICK_HISTORY + 4 {
            person.ext.insert(
                EXT_KEY.to_owned(),
                json!({
                    "nick": format!("spent-{n}"),
                    "since": 2_000 + n as u64,
                    "was": history(&person.ext),
                }),
            );
            names.note_person(&mut person);
        }
        let entries = names.had(&person);
        assert_eq!(entries.len(), MAX_NICK_HISTORY, "{}", entries.len());
        assert!(
            !entries.iter().any(|h| h.nick == "carol-old"),
            "the oldest went: {entries:#?}"
        );
    }

    /// Oracle: `CASEMAPPING=ascii` folds A-Z and nothing else
    /// (docs/irc-lessons.md "Casemapping"): not the rfc1459 pairs, not
    /// Unicode.
    #[test]
    fn casemapping_folds_exactly_ascii() {
        assert_eq!(fold("AbC-XyZ_09"), "abc-xyz_09");
        assert_eq!(fold("[]\\^{}|~"), "[]\\^{}|~");
        assert_eq!(fold("ÉÀ"), "ÉÀ");
        let mut names = Names::new(ME);
        assert_eq!(names.user_of("ALICE-A-CR3P"), Some(ME));
        assert_eq!(names.user_of("Alice-a-Cr3p"), Some(ME));
        assert_eq!(fold("*MiMiD"), "*mimid", "a `*` is left as it is");
        assert_eq!(names.user_of("*MIMID"), Some(""));
        assert_eq!(names.user_of("MIMID"), None);
        let bob = names.nick("mimi://a.example/u/Bob");
        assert_eq!(bob, "Bob-a-7nwp");
        assert_eq!(names.user_of("BOB-A-7NWP"), Some("mimi://a.example/u/Bob"));
        // Another case of the local part is another URI, so another hash
        // (`a_nick_whose_hash_collides_is_hashed_again` has a nick that
        // differs only in case).
        assert_eq!(names.nick("mimi://a.example/u/bob"), "bob-a-s5ov");
    }

    /// Oracle: §7.3: `<local>-<label>-<hash>` for every user, the own
    /// provider included (decision mimid-1wgh.285); characters outside
    /// `[A-Za-z0-9_-]` are `_`. The hashes are from Python's `hashlib`.
    #[test]
    fn every_nick_carries_its_provider_label() {
        let mut names = Names::new(ME);
        assert_eq!(names.own().nick, "alice-a-cr3p");
        assert_eq!(names.own().mask(), "alice-a-cr3p!alice@a.example");
        assert_eq!(names.nick("mimi://a.example/u/bob"), "bob-a-s5ov");
        assert_eq!(names.nick("mimi://evil.example/u/bob"), "bob-evil-cd37");
        assert_eq!(names.nick("mimi://x.y.z/u/j.r%20s"), "j_r_20s-y-yeoi");
        assert_eq!(names.nick("mimi://b.example/u/9lives"), "_9lives-b-ybhf");
        assert_eq!(names.nick("mimi://b.example/u/zoë"), "zo_-b-qamx");
        let id = names.identity("mimi://evil.example/u/bob");
        assert_eq!(id.mask(), "bob-evil-cd37!bob@evil.example");
        // Assigned once: the same URI keeps its nick.
        assert_eq!(names.nick("mimi://evil.example/u/bob"), "bob-evil-cd37");
    }

    /// Oracle: §4 "Names": every nick ends in `-` and 4 base32
    /// characters of SHA-256 of the URI (decision mimid-1wgh.285), and a
    /// nick past NICKLEN is cut before the hash. The cut rule itself is
    /// in `a_nick_is_local_registrable_label_and_hash`.
    #[test]
    fn collisions_and_long_nicks_get_a_hash_suffix() {
        let mut names = Names::new(ME);
        // alice on a.example.org: the label is `example` now, so she no
        // longer shadows the user's own `alice-a-...`.
        let other = names.nick("mimi://a.example.org/u/alice");
        assert_eq!(
            other,
            format!("alice-example{}", suffix("mimi://a.example.org/u/alice", 0))
        );
        let long_uri = format!("mimi://b.example/u/{}", "x".repeat(40));
        let long = names.nick(&long_uri);
        assert_eq!(long.len(), NICKLEN);
        assert_eq!(
            long,
            format!("{}-b{}", "x".repeat(23), suffix(&long_uri, 0))
        );
        // The suffix is 4 characters of the base32 alphabet.
        let s = suffix("anything", 0);
        assert_eq!(s.len(), SUFFIX_LEN);
        assert!(
            s[1..]
                .chars()
                .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c))
        );
        // A user named like the service is not the service.
        let mut names = Names::new("mimi://mimid/u/x");
        assert_eq!(names.own().nick, "x-mimid-ey7k");
        assert_eq!(names.user_of(SERVICE_NICK), Some(""));
        assert!(!is_service_nick(&names.nick("mimi://q/u/mimid")));
    }

    #[test]
    fn kept_names_are_read_back_and_bad_ones_given_again() {
        let mut state = State::new(ME);
        let person: Person = serde_json::from_value(json!({
            "key": "P1", "user": "mimi://b.example/u/carol", "firstSeen": 0,
            "ext": {"irc": {"nick": "carol-kept"}},
        }))
        .unwrap();
        state.insert_person(person);
        let stolen: Person = serde_json::from_value(json!({
            "key": "P2", "user": "mimi://c.example/u/dave", "firstSeen": 0,
            "ext": {"irc": {"nick": "alice-a-cr3p"}},
        }))
        .unwrap();
        state.insert_person(stolen);
        let mut r = room("R1", "mimi://a.example/r/r1", Some("Lobby!"));
        r.ext.insert("irc".into(), json!({"channel": "#kept"}));
        state.insert_room(r);
        state.insert_room(room("R2", "mimi://a.example/r/r2", Some("lobby")));
        state.insert_room(room("R3", "mimi://a.example/r/r3", Some("LOBBY")));
        state.insert_room(room("R4", "mimi://a.example/r/xyz", None));
        state.insert_room(room("R5", "mimi://a.example/r/r5", Some("日本")));
        let mut left = room("R6", "mimi://a.example/r/r6", Some("gone"));
        left.status = RoomStatus::Left;
        left.ext.insert("irc".into(), json!({"channel": "#gone"}));
        state.insert_room(left);

        let mut names = Names::new(ME);
        names.load(&mut state);
        assert_eq!(names.nick("mimi://b.example/u/carol"), "carol-kept");
        assert_eq!(names.nick("mimi://c.example/u/dave"), "dave-c-m6lw");
        // dave's record claimed the nick the user themself holds, so he
        // is given another and the one he had goes into his history,
        // with no start because his record was written before it was
        // kept (bead mimid-1wgh.140.8).
        let dave = &state.people()["P2"].ext["irc"];
        assert_eq!(dave["nick"], "dave-c-m6lw");
        assert!(dave["since"].is_u64(), "{dave}");
        let had = names.had(&state.people()["P2"]);
        assert_eq!(had.len(), 1, "{had:#?}");
        assert_eq!(had[0].nick, "alice-a-cr3p");
        assert_eq!(had[0].from, None, "his record had no start");
        assert_eq!(names.channel("R1"), Some("#kept"));
        assert_eq!(names.channel("R2"), Some("#lobby"));
        let r3 = names.channel("R3").unwrap().to_owned();
        assert_eq!(r3, format!("#LOBBY{}", suffix("mimi://a.example/r/r3", 0)));
        assert_eq!(names.channel("R4"), Some("#xyz"));
        assert_eq!(names.channel("R5"), Some("#r5"));
        // A left room is not shown; its kept name is held for it
        // (decision mimid-1wgh.367).
        assert_eq!(names.channel("R6"), None);
        assert_eq!(
            names.held("#gone"),
            Some(Held::Left("mimi://a.example/r/r6".to_owned()))
        );
        assert_eq!(state.rooms()["R6"].ext["irc"], json!({"channel": "#gone"}));
        assert_eq!(state.rooms()["R3"].ext["irc"], json!({"channel": r3}));
        assert_eq!(names.room_of("#LoBbY"), Some(&"R2".to_owned()));
        names.forget_room("R2");
        assert_eq!(names.room_of("#lobby"), None);
    }

    /// Bead mimid-hehk.188. A room forgotten while the front end was
    /// away is gone from the next load and from `state`: `load` adds
    /// what the load holds and `prune` drops the rest. The in-memory
    /// channels must go with the name store's rows, or JOIN of the old
    /// name finds a key no room has and says nothing.
    #[test]
    fn a_room_forgotten_while_away_is_forgotten_by_prune() {
        let mut state = State::new(ME);
        state.insert_room(room("R1", "mimi://a.example/r/gone", Some("Gone")));
        state.insert_room(room("R2", "mimi://a.example/r/kept", Some("Kept")));
        let mut names = Names::new(ME);
        names.load(&mut state);
        assert_eq!(names.channel("R1"), Some("#Gone"));
        assert_eq!(names.room_of("#Gone"), Some(&"R1".to_owned()));

        // The front end was disconnected; the agent forgot R1, and the
        // next complete load holds only R2.
        let mut reloaded = State::new(ME);
        reloaded.insert_room(room("R2", "mimi://a.example/r/kept", Some("Kept")));
        names.load(&mut reloaded);
        let people = BTreeSet::new();
        let rooms: BTreeSet<Key> = reloaded.rooms().keys().cloned().collect();
        names.prune(&reloaded, &people, &rooms, &BTreeSet::new());

        assert_eq!(names.channel("R1"), None);
        assert_eq!(names.room_of("#Gone"), None);
        assert_eq!(names.channel("R2"), Some("#Kept"));
        assert_eq!(names.room_of("#Kept"), Some(&"R2".to_owned()));
        // The name is free again: a new room takes it at once, as after
        // the live `RoomForgotten` path.
        let mut hosted = room("R3", "mimi://a.example/r/new", Some("Gone"));
        names.note_room_as(&mut hosted, None);
        assert_eq!(names.channel("R3"), Some("#Gone"));
        assert_eq!(names.room_of("#Gone"), Some(&"R3".to_owned()));
    }

    /// Bead mimid-hehk.188: a person record forgotten while the front
    /// end was away is forgotten by `prune` too, by the live path's own
    /// method. The nick stays in memory for the run, as it does when the
    /// change arrives live.
    #[test]
    fn a_person_forgotten_while_away_is_forgotten_by_prune() {
        const CAROL: &str = "mimi://b.example/u/carol";
        let carol: Person = serde_json::from_value(json!({
            "key": "P1", "user": CAROL, "firstSeen": 0,
            "ext": {"irc": {"nick": "carol-kept"}},
        }))
        .unwrap();
        let mut state = State::new(ME);
        state.insert_person(carol);
        let mut names = Names::new(ME);
        names.load(&mut state);
        assert_eq!(names.nick(CAROL), "carol-kept");
        assert!(names.person_keys.contains_key("P1"));

        let mut reloaded = State::new(ME);
        names.load(&mut reloaded);
        names.prune(
            &reloaded,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        );

        assert!(!names.person_keys.contains_key("P1"));
        assert_eq!(names.nick(CAROL), "carol-kept");
        assert_eq!(names.user_of("carol-kept"), Some(CAROL));
    }

    fn invite(number: u64, uri: Option<&str>, name: Option<&str>) -> Invite {
        Invite {
            number,
            inviter: Some("mimi://b.example/u/bob".to_owned()),
            room: uri.map(str::to_owned),
            room_name: name.map(str::to_owned),
            // A call's own room is not what these name rules are about
            // (bead mimid-1wgh.114.16 decides what IRC shows for one).
            parent: None,
            refused: true,
        }
    }

    /// Oracle: §7.13: a pending invite is shown under the channel its
    /// room will get by the §4 "Names" rules, the name held; JOIN of it
    /// accepts; the room takes it when it arrives; `&invite-<n>` when the
    /// Welcome could not be read.
    #[test]
    fn a_pending_invite_holds_its_rooms_channel_name() {
        let mut names = Names::new(ME);
        let pending = invite(1, Some("mimi://b.example/r/q1"), Some("B side!"));
        assert_eq!(names.invite_channel(&pending), "#Bside");
        // Assigned once.
        assert_eq!(names.invite_channel(&pending), "#Bside");
        assert_eq!(names.held("#bside"), Some(Held::Invite(1)));
        assert_eq!(names.held("#other"), None);
        // No usable name: the id part of the URI, as for a room.
        assert_eq!(
            names.invite_channel(&invite(2, Some("mimi://b.example/r/q2"), Some("日本"))),
            "#q2"
        );
        // Not read: the fallback, which holds nothing.
        assert_eq!(names.invite_channel(&invite(3, None, None)), "&invite-3");
        assert_eq!(names.held("&invite-3"), None);

        // Accepted: the name stays held, for the room, after the invite
        // is gone; then the room takes it.
        names.accepting(1, Attempt::Started);
        assert_eq!(names.held("#Bside"), Some(Held::Joining));
        names.forget_invite(1);
        assert_eq!(names.held("#Bside"), Some(Held::Joining));
        let mut r = room("R1", "mimi://b.example/r/q1", Some("renamed since"));
        names.note_room_as(&mut r, None);
        assert_eq!(names.channel("R1"), Some("#Bside"));
        assert_eq!(names.held("#Bside"), None);
        assert_eq!(r.ext["irc"], json!({"channel": "#Bside"}));

        // Accepting failed: the invite holds it again.
        names.accepting(2, Attempt::Started);
        names.accepting(2, Attempt::Failed);
        assert_eq!(names.held("#q2"), Some(Held::Invite(2)));
        // Gone without being accepted (refused elsewhere): the name is
        // free again.
        names.forget_invite(2);
        assert_eq!(names.held("#q2"), None);
        assert_eq!(
            names.invite_channel(&invite(4, Some("mimi://b.example/r/q4"), Some("q2"))),
            "#q2"
        );
    }

    /// Oracle: §7.13: whichever comes first, a room or an invite, keeps
    /// the name; the later one gets the collision suffix of its own room
    /// URI, as two rooms do.
    #[test]
    fn invite_and_room_names_collide_first_come_first_kept() {
        let mut names = Names::new(ME);
        // A room shown first: the invite gets the suffix.
        let mut mine = room("R1", "mimi://a.example/r/mine", Some("bside"));
        names.note_room_as(&mut mine, None);
        let theirs = "mimi://b.example/r/theirs";
        let shown = names.invite_channel(&invite(1, Some(theirs), Some("bside")));
        assert_eq!(shown, format!("#bside{}", suffix(theirs, 0)));
        // The room arrives under the name the invite showed.
        let mut joined = room("R2", theirs, Some("bside"));
        names.note_room_as(&mut joined, None);
        assert_eq!(names.channel("R2"), Some(shown.as_str()));

        // An invite first: a room the user hosts afterwards, before
        // accepting, gets the suffix, and the invite keeps its name.
        let mut names = Names::new(ME);
        let pending = names.invite_channel(&invite(1, Some(theirs), Some("bside")));
        assert_eq!(pending, "#bside");
        let hosted = "mimi://a.example/r/hosted";
        let mut r = room("R3", hosted, Some("bside"));
        names.note_room_as(&mut r, None);
        assert_eq!(
            names.channel("R3"),
            Some(format!("#bside{}", suffix(hosted, 0)).as_str())
        );
        assert_eq!(names.held("#bside"), Some(Held::Invite(1)));
        // A second invite to the same room shares the name.
        assert_eq!(
            names.invite_channel(&invite(2, Some(theirs), Some("bside"))),
            "#bside"
        );
        names.forget_invite(1);
        assert_eq!(names.held("#bside"), Some(Held::Invite(2)));
        // Joined by the invite policy: the room takes the name before the
        // invite is forgotten.
        let mut r = room("R4", theirs, Some("bside"));
        names.note_room_as(&mut r, None);
        assert_eq!(names.channel("R4"), Some("#bside"));
        names.forget_invite(2);
        assert_eq!(names.room_of("#bside"), Some(&"R4".to_owned()));
    }

    /// Oracle: bead mimid-1wgh.114.6: a stock IRC client cannot join a
    /// keyed call, so the call's own room must not appear as a channel.
    /// Given one it was a trap: an unnamed channel for every call, whose
    /// "join" does nothing. The explicit service verbs of bead
    /// mimid-1wgh.138.13 name the room by URI instead.
    #[test]
    fn a_calls_own_room_is_not_a_channel() {
        let mut names = Names::new(ME);
        let chat = "mimi://a.example/r/chat";
        let mut parent = room("R1", chat, Some("lobby"));
        names.note_room_as(&mut parent, None);
        assert_eq!(names.channel("R1"), Some("#lobby"));

        // The call's room: active, not direct, parent-dependent, and
        // carrying the call marker (decision mimid-1wgh.205).
        let mut call: Room = serde_json::from_value(json!({
            "key": "R2",
            "uri": "mimi://a.example/r/call",
            "name": Value::Null,
            "status": "active",
            "parent": chat,
            "call": true,
        }))
        .unwrap();
        names.note_room_as(&mut call, None);
        assert_eq!(names.channel("R2"), None, "a call room gets no channel");
        assert!(
            !call.ext.contains_key(EXT_KEY),
            "and nothing is kept for it: {:?}",
            call.ext
        );
        // The chat it hangs under is untouched.
        assert_eq!(names.channel("R1"), Some("#lobby"));

        // A name held for it is given up, as a direct room's is: a room
        // that becomes a call must not keep a channel it was given
        // before.
        let mut was_a_channel = room("R3", "mimi://a.example/r/three", Some("three"));
        names.note_room_as(&mut was_a_channel, None);
        assert_eq!(names.channel("R3"), Some("#three"));
        was_a_channel.parent = Some(chat.to_owned());
        was_a_channel.call = true;
        names.note_room_as(&mut was_a_channel, None);
        assert_eq!(names.channel("R3"), None);
        assert!(!was_a_channel.ext.contains_key(EXT_KEY));
    }

    /// Oracle: room-policy-04 §5 makes a call one kind of
    /// parent-dependent room, and Mark's decision on bead mimid-7n7n.12
    /// makes only the call marker (decision mimid-1wgh.205) a call. A
    /// sub-room without it (a channel under a space, a private thread)
    /// is an ordinary room and gets a channel; before the fix it had none.
    #[test]
    fn a_sub_room_that_is_not_a_call_is_a_channel() {
        let mut names = Names::new(ME);
        let chat = "mimi://a.example/r/chat";
        let mut parent = room("R1", chat, Some("lobby"));
        names.note_room_as(&mut parent, None);
        let mut sub: Room = serde_json::from_value(json!({
            "key": "R2",
            "uri": "mimi://a.example/r/side",
            "name": "side",
            "status": "active",
            "parent": chat,
        }))
        .unwrap();
        names.note_room_as(&mut sub, None);
        assert_eq!(names.channel("R2"), Some("#side"));
        assert_eq!(sub.ext[EXT_KEY], json!({"channel": "#side"}));
        assert_eq!(names.room_of("#side"), Some(&"R2".to_owned()));
    }

    #[test]
    fn channel_names_are_checked() {
        assert!(is_channel_name("#a"));
        assert!(is_channel_name("#a.b-c_9"));
        assert!(is_channel_name(&format!("#{}", "x".repeat(63))));
        assert!(!is_channel_name(&format!("#{}", "x".repeat(64))));
        for bad in ["#", "a", "#a b", "#a,b", "&x", "#é", "#a:b"] {
            assert!(!is_channel_name(bad), "{bad}");
        }
    }

    /// Oracle: Modern "WHOWAS message" — the server "searches through its
    /// nickname history, looking for any nicks which are lexically the
    /// same (no wild card matching here)", under `CASEMAPPING=ascii`.
    /// Every nick given is in it, with the hostmask parts WHOIS 311
    /// shows; nothing else is, the service nick included (decision
    /// mimid-1wgh.143).
    #[test]
    fn a_nick_given_is_what_whowas_answers() {
        let before = crate::render::now_ms();
        let mut names = Names::new(ME);
        let bob = names.nick("mimi://b.example/u/bob");
        let after = crate::render::now_ms();
        assert_eq!(bob, "bob-b-2ugo");

        let was = names.whowas(&bob).expect("bob's nick was given");
        assert_eq!(was.who.nick, bob);
        assert_eq!(was.who.uri, "mimi://b.example/u/bob");
        assert_eq!(was.who.user, "bob");
        assert_eq!(was.who.host, "b.example");
        assert!(
            (before..=after).contains(&was.at),
            "{} is not within {before}..={after}",
            was.at
        );
        // The hostmask parts are the ones WHOIS shows for the same user.
        assert_eq!(was.who, names.identity("mimi://b.example/u/bob"));

        // The user's own nick is answered for, and only ASCII case is
        // folded away.
        assert_eq!(
            names.whowas("alice-a-cr3p").map(|w| w.who.uri).as_deref(),
            Some(ME)
        );
        assert_eq!(
            names.whowas("ALICE-A-CR3P").map(|w| w.who.nick).as_deref(),
            Some("alice-a-cr3p")
        );
        assert_eq!(
            names.whowas("BOB-B-2UGO").map(|w| w.who.nick).as_deref(),
            Some("bob-b-2ugo")
        );

        // Nothing else is a nick this run gave.
        for not in [
            SERVICE_NICK,
            "MIMID",
            "mimi://b.example/u/bob",
            "bob-b-2ugo,alice-a-cr3p",
            "bob-b",
            "alice-a",
            "nobody-x",
            "",
            "zoë-b",
        ] {
            assert_eq!(names.whowas(not), None, "{not}");
        }
    }

    /// Oracle: §4 "Names": a nick is never moved to another user. Two
    /// users wanting the same base nick must not make WHOWAS of that
    /// nick name the one who did not get it, which is the impersonation
    /// bead mimid-1wgh.140.3 names.
    #[test]
    fn whowas_names_the_user_who_holds_the_nick() {
        // alice on a.example.org claims alice-a-cr3p, which the user
        // holds: a nick kept in her record, the one way two users can
        // want one nick short of their hashes colliding.
        let mut state = State::new(ME);
        let person: Person = serde_json::from_value(json!({
            "key": "P1", "user": "mimi://a.example.org/u/alice", "firstSeen": 0,
            "ext": {"irc": {"nick": "alice-a-cr3p"}},
        }))
        .unwrap();
        state.insert_person(person);
        let mut names = Names::new(ME);
        names.load(&mut state);
        let shadow = names.nick("mimi://a.example.org/u/alice");
        assert_ne!(shadow, "alice-a-cr3p");
        assert_eq!(
            names.whowas("alice-a-cr3p").map(|w| w.who.uri).as_deref(),
            Some(ME)
        );
        assert_eq!(
            names.whowas(&shadow).map(|w| w.who.uri).as_deref(),
            Some("mimi://a.example.org/u/alice")
        );
    }

    /// Oracle: Modern `RPL_WHOISUSER (311)`, whose argument meanings
    /// `RPL_WHOWASUSER (314)` takes: `<host>` "CANNOT start with a colon
    /// (':', 0x3A) as this would get parsed as a trailing parameter".
    /// `Session::who` takes any `mimi://<domain>/u/<local>` from the
    /// client's own line, and a peer names users by URI too, so the
    /// authority reaches the numerics and must not be able to split or
    /// end a line.
    #[test]
    fn a_hostile_authority_cannot_split_a_numeric() {
        let mut names = Names::new(ME);
        for (uri, host) in [
            ("mimi://:1/u/bob", "_1"),
            ("mimi://a b/u/bob", "a_b"),
            ("mimi://a\rb\nc\0d/u/bob", "a_b_c_d"),
            ("mimi://zoë/u/bob", "zo_"),
            ("mimi://a.example/u/bob", "a.example"),
        ] {
            let id = names.identity(uri);
            assert_eq!(id.host, host, "{uri}");
            let was = names.whowas(&id.nick).expect("the nick was just given");
            assert_eq!(was.who.host, host, "{uri}");
        }
        let own = Names::new("mimi:// :/u/alice");
        assert_eq!(own.own().host, "__");
    }

    /// Decision mimid-1wgh.224: the service is `*mimid`, which RFC 2812
    /// §2.3.1 makes no nick, and `mimid` is no longer held for it.
    #[test]
    fn the_service_is_star_mimid_and_mimid_is_free() {
        let names = Names::new(ME);
        assert_eq!(names.user_of("*mimid"), Some(""));
        assert_eq!(names.user_of("*MIMID"), Some(""), "folded like any nick");
        assert_eq!(names.user_of("mimid"), None, "a clean break, no alias");
    }

    /// Decision mimid-1wgh.224: a remote person can hold `mimid` now,
    /// and none can ever be given `*mimid`, whatever their URI or the
    /// nick their record claims.
    #[test]
    fn a_remote_person_may_hold_mimid_and_never_star_mimid() {
        let mut state = State::new(ME);
        for (key, user, nick) in [
            ("P1", "mimi://b.example/u/carol", "mimid"),
            ("P2", "mimi://c.example/u/dave", "*mimid"),
            ("P3", "mimi://d.example/u/erin", "*MIMID"),
            ("P4", "mimi://e.example/u/frank", "foo*bar"),
        ] {
            let person: Person = serde_json::from_value(json!({
                "key": key, "user": user, "firstSeen": 0,
                "ext": {"irc": {"nick": nick}},
            }))
            .unwrap();
            state.insert_person(person);
        }
        let mut names = Names::new(ME);
        names.load(&mut state);
        assert_eq!(names.nick("mimi://b.example/u/carol"), "mimid");
        assert_eq!(names.user_of("mimid"), Some("mimi://b.example/u/carol"));
        assert_eq!(names.nick("mimi://c.example/u/dave"), "dave-c-m6lw");
        assert_eq!(names.nick("mimi://d.example/u/erin"), "erin-d-qaap");
        assert_eq!(names.nick("mimi://e.example/u/frank"), "frank-e-2oqs");
        assert_eq!(names.user_of("*mimid"), Some(""), "still the service");
        // A URI whose local part or domain is the service's name.
        for uri in [
            "mimi://star.example/u/*mimid",
            "mimi://*mimid/u/x",
            "mimi://mimid/u/*mimid",
            "mimi://q/u/mimid",
        ] {
            let nick = names.nick(uri);
            assert!(is_nick(&nick), "{uri}: {nick}");
            assert!(!nick.contains('*'), "{uri}: {nick}");
            assert_ne!(fold(&nick), fold(SERVICE_NICK), "{uri}");
        }
        assert_eq!(
            names.nick("mimi://star.example/u/*mimid"),
            "_mimid-star-4gdq"
        );
    }

    /// Decision mimid-1wgh.224: the service nick is the one target with
    /// a `*` in it; every other is refused, and nothing generated has one.
    #[test]
    fn only_the_service_nick_has_a_star() {
        assert!(is_target_nick("*mimid"));
        assert!(is_target_nick("*MiMiD"));
        assert!(is_target_nick("bob-a"));
        for bad in ["foo*bar", "*", "**mimid", "*mimid2", "mimid*", "*bob-a"] {
            assert!(!is_target_nick(bad), "{bad}");
            assert!(!is_nick(bad), "{bad}");
        }
        assert!(!is_nick(SERVICE_NICK), "no person can be given it");
    }

    /// Decision mimid-1wgh.285: a nick is `<local>-<label>-<hash>`, the
    /// label the one left of the domain's public suffix.
    ///
    /// Oracles: the labels are read off the Public Suffix List by hand
    /// (`co.uk`, `com`, `github.io` and `cn` are rules in it; `example`,
    /// `z` and `localhost` are not, so the default rule `*` makes their
    /// last label the suffix), and every hash was computed outside this
    /// code, by Python's `hashlib` over the URI: the top 20 bits of
    /// SHA-256 in RFC 4648 base32, lowercase.
    #[test]
    fn a_nick_is_local_registrable_label_and_hash() {
        let x = |n: usize| "x".repeat(n);
        let y = |n: usize| "y".repeat(n);
        let cases: Vec<(String, String)> = [
            // Mark's examples.
            ("mimi://foo.example.com/u/bob", "bob-example-zhft"),
            ("mimi://example.co.uk/u/jane", "jane-example-jspj"),
            (
                "mimi://mimi.reviewcommit.com/u/mark",
                "mark-reviewcommit-e6qb",
            ),
            (
                "mimi://mimi.havenmessenger.com/u/mark",
                "mark-havenmessenger-mrsk",
            ),
            // The domain is itself a public suffix: its first label. The
            // private section counts, so a GitHub Pages host is named by
            // its owner, and github.io itself is a suffix.
            ("mimi://co.uk/u/bob", "bob-co-bsh2"),
            ("mimi://github.io/u/bob", "bob-github-5kgb"),
            ("mimi://mark.github.io/u/bob", "bob-mark-t4qg"),
            // IP literals, with and without a port: the first label.
            ("mimi://192.0.2.1/u/bob", "bob-192-jnnz"),
            ("mimi://192.0.2.1:8443/u/bob", "bob-192-7bf3"),
            ("mimi://[2001:db8::1]/u/bob", "bob-_2001_db8__1_-yojn"),
            ("mimi://[2001:db8::1]:8443/u/bob", "bob-_2001_db8__1_-gnql"),
            // A single label.
            ("mimi://localhost/u/bob", "bob-localhost-5ltd"),
            // A TLD not in the list is one label by the default rule.
            ("mimi://a.example/u/carol", "carol-a-5ii5"),
            ("mimi://b.a.example/u/carol", "carol-a-itlz"),
            ("mimi://x.y.z/u/j.r%20s", "j_r_20s-y-yeoi"),
            // The label in lowercase, the local part as it is; a
            // trailing dot is not a label.
            ("mimi://Mail.EXAMPLE.co.uk/u/Bob", "Bob-example-hog2"),
            ("mimi://foo.example.com./u/bob", "bob-example-2jgo"),
            // Non-ASCII labels are found in the list, then made `_`.
            ("mimi://bücher.de/u/bob", "bob-b_cher-pcoi"),
            ("mimi://www.食狮.中国/u/bob", "bob-__-sy3v"),
            // A punycode label is matched as the list's rule, too.
            (
                "mimi://www.xn--85x722f.xn--55qx5d.cn/u/bob",
                "bob-xn--85x722f-wldl",
            ),
            ("mimi://b.example/u/9lives", "_9lives-b-ybhf"),
        ]
        .into_iter()
        .map(|(uri, nick)| (uri.to_owned(), nick.to_owned()))
        .chain([
            // Too long: the local part is cut first...
            (
                format!("mimi://example.com/u/{}", x(40)),
                format!("{}-example-eavr", x(17)),
            ),
            (
                format!("mimi://b.example/u/{}", x(40)),
                format!("{}-b-sjkq", x(23)),
            ),
            (
                format!("mimi://{}.com/u/{}", y(20), x(20)),
                format!("{}-{}-hixg", x(4), y(20)),
            ),
            // ...to one character, then the label; the hash never.
            (
                format!("mimi://{}.com/u/bob", y(40)),
                format!("b-{}-wdr7", y(23)),
            ),
        ])
        .collect();
        for (uri, want) in &cases {
            let mut names = Names::new(ME);
            let nick = names.nick(uri);
            assert_eq!(&nick, want, "{uri}");
            assert!(is_nick(&nick), "{uri}: {nick}");
            assert!(nick.len() <= NICKLEN, "{uri}: {nick}");
            // The user's own nick follows the same rule (§7.3).
            assert_eq!(&Names::new(uri).own().nick, want, "own {uri}");
        }
    }

    /// Decision mimid-1wgh.285: two URIs whose nicks still collide, which
    /// now takes their hashes colliding, keep the tiebreak: the later one
    /// hashes its URI with `#1`, then `#2`. Oracle: Python's `hashlib`
    /// over `mimi://a.example/u/bob#1`.
    #[test]
    fn a_nick_whose_hash_collides_is_hashed_again() {
        let mut state = State::new(ME);
        let person: Person = serde_json::from_value(json!({
            "key": "P1", "user": "mimi://c.example/u/dave", "firstSeen": 0,
            "ext": {"irc": {"nick": "BOB-A-S5OV"}},
        }))
        .unwrap();
        state.insert_person(person);
        let mut names = Names::new(ME);
        names.load(&mut state);
        assert_eq!(names.nick("mimi://c.example/u/dave"), "BOB-A-S5OV");
        assert_eq!(names.nick("mimi://a.example/u/bob"), "bob-a-qpza");
    }

    /// Decision mimid-1wgh.285: a nick kept in a record stands across the
    /// change of rule and every restart after it, the user's own
    /// included; only a person seen for the first time gets the new form.
    #[test]
    fn a_kept_nick_survives_the_rule_change_and_a_restart() {
        let mut state = State::new(ME);
        for (key, user, ext) in [
            ("P0", ME, json!({"irc": {"nick": "alice-a", "since": 1}})),
            (
                "P1",
                "mimi://b.example/u/bob",
                json!({"irc": {"nick": "bob-b", "since": 2}}),
            ),
            ("P2", "mimi://b.example/u/carol", json!({})),
        ] {
            let person: Person = serde_json::from_value(json!({
                "key": key, "user": user, "firstSeen": 0, "ext": ext,
            }))
            .unwrap();
            state.insert_person(person);
        }
        let kept_before = (
            state.people()["P0"].ext.clone(),
            state.people()["P1"].ext.clone(),
        );
        let mut names = Names::new(ME);
        names.load(&mut state);
        assert_eq!(names.own().nick, "alice-a");
        assert_eq!(names.own().mask(), "alice-a!alice@a.example");
        assert_eq!(names.user_of("alice-a"), Some(ME));
        assert_eq!(
            names.user_of("alice-a-cr3p"),
            None,
            "the made one is let go"
        );
        assert_eq!(names.whowas("alice-a-cr3p"), None);
        assert_eq!(names.nick("mimi://b.example/u/bob"), "bob-b");
        assert_eq!(names.nick("mimi://b.example/u/carol"), "carol-b-cms5");
        assert_eq!(
            (
                state.people()["P0"].ext.clone(),
                state.people()["P1"].ext.clone()
            ),
            kept_before,
            "the kept nicks' records are untouched"
        );
        assert_eq!(state.people()["P2"].ext["irc"]["nick"], "carol-b-cms5");

        let after_first = state.clone();
        let mut again = Names::new(ME);
        again.load(&mut state);
        assert_eq!(again.own().nick, "alice-a");
        assert_eq!(again.nick("mimi://b.example/u/bob"), "bob-b");
        assert_eq!(again.nick("mimi://b.example/u/carol"), "carol-b-cms5");
        assert_eq!(state, after_first, "a restart writes nothing");
    }

    /// `uri` met in a message from bob, the message carrying `name` as
    /// the room's name if given, at `at` seconds.
    fn met(state: &mut State, uri: &str, name: Option<&str>, at: u64) {
        state
            .add_sighting(mimid_agent_store::catalogue::NewSighting {
                uri: uri.to_owned(),
                kind: mimid_agent_store::record::SightingKind::Message,
                at,
                by: Some("mimi://b.example/u/bob".to_owned()),
                message: Some("M1".to_owned()),
                name: name.map(str::to_owned),
            })
            .unwrap();
    }

    /// Oracle: docs/design/room-catalogue.md §6.1 "Names" and decision
    /// mimid-1wgh.317: a catalogue room the user is not in holds a name
    /// made by the rules a room's is, kept in its `ext["irc"]`, which
    /// JOIN of it joins; the room takes it when it arrives and the
    /// catalogue holds it again when the user leaves; a room forgotten
    /// gives it up; an invite to the same room shares it and comes first
    /// (decision mimid-1wgh.343 item 7); a restart reads it back.
    #[test]
    fn a_catalogue_room_holds_its_channel_name() {
        const CLUB: &str = "mimi://b.example/r/club";
        let mut state = State::new(ME);
        // Bidi, zero-width and CR-LF in a name a peer sent: none of it is
        // a channel character, so none reaches the name.
        met(&mut state, CLUB, Some("Club\u{202e}\u{200b}\r\nHouse"), 10);
        met(&mut state, "MIMI://B.Example/r/bare", None, 11);
        let mut names = Names::new(ME);
        names.load(&mut state);
        assert_eq!(names.catalogue_channel(CLUB), Some("#ClubHouse"));
        assert_eq!(
            names.held("#clubhouse"),
            Some(Held::Catalogue(CLUB.to_owned()))
        );
        assert_eq!(names.held_room("#clubhouse"), Some(CLUB));
        // No name: the id part of the URI, the URI kept normalized.
        assert_eq!(
            names.catalogue_channel("mimi://b.example/r/bare"),
            Some("#bare")
        );
        assert_eq!(
            state.catalogue_entry(CLUB).unwrap().room.ext["irc"],
            json!({"channel": "#ClubHouse"})
        );
        // Nothing else takes it: a room named the same gets the suffix.
        let mut other = room("R9", "mimi://a.example/r/other", Some("ClubHouse"));
        names.note_room_as(&mut other, None);
        assert_ne!(names.channel("R9"), Some("#ClubHouse"));

        // Joining: a second JOIN of the name waits; a failed join gives
        // it back to the catalogue.
        names.joining_catalogue(CLUB, Attempt::Started);
        assert_eq!(names.held("#ClubHouse"), Some(Held::Joining));
        names.joining_catalogue(CLUB, Attempt::Failed);
        assert_eq!(
            names.held("#ClubHouse"),
            Some(Held::Catalogue(CLUB.to_owned()))
        );

        // The room arrives and takes the name; the catalogue no longer
        // holds it.
        state.insert_room(room("R1", CLUB, Some("renamed")));
        names.note_room(&mut state, "R1");
        names.note_catalogue(&mut state, CLUB);
        assert_eq!(names.channel("R1"), Some("#ClubHouse"));
        assert_eq!(names.held("#ClubHouse"), None);
        assert_eq!(names.catalogue_channel(CLUB), None);

        // Left: the catalogue holds the same name again.
        state.room_mut("R1").unwrap().status = RoomStatus::Left;
        names.note_room(&mut state, "R1");
        assert_eq!(names.channel("R1"), None);
        assert_eq!(
            names.held("#ClubHouse"),
            Some(Held::Catalogue(CLUB.to_owned()))
        );

        // An invite to the same room shares the hold and comes first;
        // when it goes, the catalogue keeps the name.
        let pending = invite(7, Some(CLUB), Some("whatever"));
        assert_eq!(names.invite_channel(&pending), "#ClubHouse");
        assert_eq!(names.held("#ClubHouse"), Some(Held::Invite(7)));
        names.forget_invite(7);
        assert_eq!(
            names.held("#ClubHouse"),
            Some(Held::Catalogue(CLUB.to_owned()))
        );

        // A restart reads the kept name back.
        let mut again = Names::new(ME);
        again.load(&mut state);
        assert_eq!(again.catalogue_channel(CLUB), Some("#ClubHouse"));

        // Forgotten from the catalogue: the name stays held for the room
        // the user left (decision mimid-1wgh.367), until its record is
        // forgotten too.
        state.catalogue.forget(CLUB);
        names.note_catalogue(&mut state, CLUB);
        assert_eq!(names.held("#ClubHouse"), Some(Held::Left(CLUB.to_owned())));
        assert_eq!(names.catalogue_channel(CLUB), None);
        names.room_forgotten("R1");
        assert_eq!(names.held("#ClubHouse"), None);
    }

    /// Oracle: decision mimid-1wgh.367 (bug mimid-1wgh.138.27). A room
    /// the user left keeps its channel name held, so JOIN of the name
    /// asks to go back into it ([`Held::Left`]) rather than hosting a new
    /// room; a new room of the same name gets the suffix; the room takes
    /// the name back when it is active again; a restart reads the hold
    /// back from the name store; giving it up after a refusal frees the
    /// name and empties the store's slot; a forgotten record frees it.
    #[test]
    fn a_left_room_keeps_its_name_held() {
        let lobby = "mimi://b.example/r/lobby";
        let mut state = State::new(ME);
        state.insert_room(room("R1", lobby, Some("lobby")));
        let mut names = Names::new(ME);
        names.note_room(&mut state, "R1");
        assert_eq!(names.channel("R1"), Some("#lobby"));

        // Left (a kick, a removal or PART alike): no longer shown, held.
        state.room_mut("R1").unwrap().status = RoomStatus::Left;
        names.note_room(&mut state, "R1");
        assert_eq!(names.channel("R1"), None);
        assert_eq!(names.room_of("#lobby"), None);
        assert_eq!(names.held("#LOBBY"), Some(Held::Left(lobby.to_owned())));
        assert_eq!(names.held_room("#lobby"), Some(lobby));
        assert_eq!(
            state.rooms()["R1"].ext[EXT_KEY],
            json!({"channel": "#lobby"}),
            "kept for a restart"
        );
        // Noted again: nothing changes.
        names.note_room(&mut state, "R1");
        assert_eq!(names.held("#lobby"), Some(Held::Left(lobby.to_owned())));

        // Another room named lobby does not take it.
        let other = "mimi://a.example/r/other";
        state.insert_room(room("R2", other, Some("lobby")));
        names.note_room(&mut state, "R2");
        assert_eq!(
            names.channel("R2"),
            Some(format!("#lobby{}", suffix(other, 0)).as_str())
        );

        // An invite to the left room shares the name and comes first;
        // when it goes, the left room still holds it.
        assert_eq!(
            names.invite_channel(&invite(3, Some(lobby), None)),
            "#lobby"
        );
        assert_eq!(names.held("#lobby"), Some(Held::Invite(3)));
        names.forget_invite(3);
        assert_eq!(names.held("#lobby"), Some(Held::Left(lobby.to_owned())));

        // A restart reads the hold back.
        let mut again = Names::new(ME);
        again.load(&mut state);
        assert_eq!(again.held("#lobby"), Some(Held::Left(lobby.to_owned())));

        // Joining: a second JOIN waits; a failure gives it back.
        names.joining_catalogue(lobby, Attempt::Started);
        assert_eq!(names.held("#lobby"), Some(Held::Joining));
        names.joining_catalogue(lobby, Attempt::Failed);
        assert_eq!(names.held("#lobby"), Some(Held::Left(lobby.to_owned())));

        // Back in: the room takes the name again.
        state.room_mut("R1").unwrap().status = RoomStatus::Active;
        names.note_room(&mut state, "R1");
        assert_eq!(names.channel("R1"), Some("#lobby"));
        assert_eq!(names.held("#lobby"), None);

        // Left again, then refused: the name is free and nothing is kept,
        // so a new room takes it and a restart holds nothing.
        state.room_mut("R1").unwrap().status = RoomStatus::Left;
        names.note_room(&mut state, "R1");
        names.release_left(&mut state, lobby);
        assert_eq!(names.held("#lobby"), None);
        assert!(!state.rooms()["R1"].ext.contains_key(EXT_KEY));
        names.note_room(&mut state, "R1");
        assert_eq!(names.held("#lobby"), None, "noted again, still free");
        assert_eq!(
            left_room_named(&state, "#Lobby").as_deref(),
            Some(lobby),
            "but a JOIN of the name can still say which room it was"
        );
        state.insert_room(room("R3", "mimi://a.example/r/new", Some("lobby")));
        names.note_room(&mut state, "R3");
        assert_eq!(names.channel("R3"), Some("#lobby"));

        // A forgotten record gives its hold up.
        let mut names = Names::new(ME);
        let mut state = State::new(ME);
        state.insert_room(room("R1", lobby, Some("lobby")));
        names.note_room(&mut state, "R1");
        state.room_mut("R1").unwrap().status = RoomStatus::Left;
        names.note_room(&mut state, "R1");
        names.room_forgotten("R1");
        assert_eq!(names.held("#lobby"), None);
    }
}
