//! `msgid <id>` (INVENTED, NOT FROM SPEC; bead mimid-1wgh.138.3): the
//! message an id names, for joining a line a user saw to the trace of
//! how it arrived, and back.
//!
//! A message has two ids a user meets. A client shows its msgid: IRC's
//! `msgid` tag and JMAP's `senderMsgId`, the ULID whose time is the hub's
//! acceptance time and whose random part is octets 1 to 10 of the MIMI
//! message ID ([`crate::convert::sender_msg_id`]). A trace carries the
//! message ID itself, as 64 lowercase hex digits (the `msgid` span field,
//! docs/agent.md). Neither can be turned into the other without the
//! record: the ULID holds 10 of the ID's 32 octets, and the ID holds no
//! time. So the answer comes from the records only, and for an id no
//! record holds it says what the id itself holds and no more.
//!
//! A msgid matches a record whose `senderMsgId` it is, or whose message
//! ID, or a later version's, has its random part as reference octets:
//! IRC tags an edit's line with the version's octets under the edit's
//! time (`mimid-agent-irc`'s render), and resolves a msgid the same way
//! within a room ([`crate::State::message_of_ref`]). Here no room is
//! given, so every room is searched.
//!
//! Reads the records only, never the agent's lock, so it answers while a
//! sync runs.
//!
//! # Limitations
//!
//! - A message expired or deleted here has no record, so it cannot be
//!   answered for; neither can one that never reached this agent.
//! - The self room's records are searched like any other: telling them
//!   apart takes the agent's lock (`Store::hidden_rooms`), and they are
//!   the user's own.
//! - At most [`MAX_MSGID_MATCHES`] records are shown; reference octets
//!   are 80 bits, so more than one is not expected.

use super::Caller;
use super::catalogue::label;
use crate::blobs::hex;
use crate::record::{Octets, Sender};

/// The usage line of `msgid`.
pub const MSGID_USAGE: &str =
    "usage: msgid <msgid as your client shows it, or message ID as 64 hex digits>";

/// The most records one `msgid` answer describes. INVENTED, NOT FROM
/// SPEC: one is expected; the bound keeps an answer short whatever the
/// records hold.
pub const MAX_MSGID_MATCHES: usize = 4;

/// What the user gave: which of the two ids.
enum Wanted {
    /// A msgid: the ULID.
    Msgid(ulid::Ulid),
    /// A message ID.
    Id(Octets<32>),
}

/// One record found, copied out of the state so that the state's lock is
/// not held while the caller names things.
struct Found {
    sender_msg_id: String,
    mimi_id: Option<Octets<32>>,
    /// The later version matched, if it was one.
    version: Option<Octets<32>>,
    room_uri: Option<String>,
    sender: Sender,
    accepted_at: u64,
    deleted: Option<(u64, bool)>,
}

/// `msgid <id>`: see the module documentation.
pub(super) fn msgid<C: Caller + Send>(caller: &mut C, id: &str) {
    let Some(wanted) = wanted(id) else {
        caller.say(&format!(
            "{id:?} is neither a msgid (26 characters, as a client shows one) \
             nor a message ID (64 hex digits, as a trace shows one)"
        ));
        return;
    };
    let (found, total) = find(caller, &wanted);
    if found.is_empty() {
        not_found(caller, &wanted);
        return;
    }
    for record in found {
        describe(caller, record);
    }
    if total > MAX_MSGID_MATCHES {
        caller.say(&format!(
            "({total} records match; the first {MAX_MSGID_MATCHES} are shown)"
        ));
    }
}

/// `id` as one of the two ids, in either case; `None` if it is neither.
fn wanted(id: &str) -> Option<Wanted> {
    if id.len() == ulid::ULID_LEN {
        return ulid::Ulid::from_string(id).ok().map(Wanted::Msgid);
    }
    Octets::from_hex(&id.to_ascii_lowercase()).map(Wanted::Id)
}

/// The records `wanted` names, at most [`MAX_MSGID_MATCHES`], and how
/// many there were.
fn find<C: Caller + Send>(caller: &mut C, wanted: &Wanted) -> (Vec<Found>, usize) {
    let store = caller.store();
    let state = store.state();
    let mut found = Vec::new();
    let mut total = 0;
    for message in state.messages().values() {
        let versions = || message.mimi_id.iter().chain(&message.aliases);
        let matched = match wanted {
            Wanted::Msgid(ulid) => {
                let reference = reference(*ulid);
                if ulid::Ulid::from_string(&message.sender_msg_id).ok() == Some(*ulid) {
                    Some(None)
                } else {
                    versions()
                        .find(|v| v.reference() == reference)
                        .map(|v| (Some(*v) != message.mimi_id).then_some(*v))
                }
            }
            Wanted::Id(id) => versions()
                .find(|v| *v == id)
                .map(|v| (Some(*v) != message.mimi_id).then_some(*v)),
        };
        let Some(version) = matched else {
            continue;
        };
        total += 1;
        if found.len() < MAX_MSGID_MATCHES {
            found.push(Found {
                sender_msg_id: message.sender_msg_id.clone(),
                mimi_id: message.mimi_id,
                version,
                room_uri: state.rooms().get(&message.room).map(|r| r.uri.clone()),
                sender: message.sender.clone(),
                accepted_at: message.accepted_at,
                deleted: message.deleted.as_ref().map(|d| (d.at, d.for_all)),
            });
        }
    }
    (found, total)
}

/// The reference octets a msgid carries: its random part's last 10.
fn reference(ulid: ulid::Ulid) -> crate::convert::MessageRef {
    let random = ulid.random().to_be_bytes();
    let mut out = [0u8; 10];
    out.copy_from_slice(&random[6..]);
    out
}

/// The lines for one record.
fn describe<C: Caller + Send>(caller: &mut C, record: Found) {
    match record.mimi_id {
        Some(id) => caller.say(&format!(
            "msgid {} is message {}",
            record.sender_msg_id,
            hex(&id.0)
        )),
        None => caller.say(&format!(
            "msgid {} is a record of the agent's own, with no MIMI message ID",
            record.sender_msg_id
        )),
    }
    if let Some(version) = record.version {
        caller.say(&format!("  an edit: version {} of it", hex(&version.0)));
    }
    match &record.room_uri {
        Some(uri) => {
            let room = label(caller, uri);
            caller.say(&format!("  room: {room}"));
        }
        None => caller.say("  room: no record of it here"),
    }
    match &record.sender {
        Sender::User(user) => {
            let handle = caller.handle(user);
            if handle == *user {
                caller.say(&format!("  from: {user}"));
            } else {
                caller.say(&format!("  from: {handle} {user}"));
            }
        }
        Sender::Agent => caller.say("  from: the agent"),
    }
    let at = super::shown_time(record.accepted_at);
    if record.mimi_id.is_some() {
        caller.say(&format!("  accepted by the hub: {at}"));
    } else {
        caller.say(&format!("  made here: {at}"));
    }
    if let Some((at, for_all)) = record.deleted {
        let by = if for_all {
            ", retracted by its sender for everyone"
        } else {
            ""
        };
        caller.say(&format!("  deleted here at {}{by}", super::shown_time(at)));
    }
}

/// The answer for an id no record holds: what the id itself says.
fn not_found<C: Caller + Send>(caller: &mut C, wanted: &Wanted) {
    const WHY: &str = "it may have expired or been deleted here, or never reached this agent";
    match wanted {
        Wanted::Msgid(ulid) => {
            caller.say(&format!("no message here has msgid {ulid}: {WHY}"));
            caller.say(&format!(
                "  the msgid itself says the hub accepted it at {}, and holds octets 1 to 10 \
                 of its message ID, {}, not the whole ID",
                super::shown_time(ulid.timestamp_ms()),
                hex(&reference(*ulid))
            ));
        }
        Wanted::Id(id) => {
            caller.say(&format!("no message here has ID {}: {WHY}", hex(&id.0)));
            caller
                .say("  its msgid needs the time the hub accepted it, which only the record keeps");
        }
    }
}
