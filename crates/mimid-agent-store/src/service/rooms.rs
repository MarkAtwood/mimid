//! The commands that act in one room or on what it holds (INVENTED, NOT
//! FROM SPEC; bead mimid-1wgh.138.14): `expire`, `burn`, `call`,
//! `report`, `remove`, `kick`, `link` and `edit` (bead
//! mimid-1wgh.138.12), and the listings `rooms` and `invites`. They were IRC's alone while they named a room by its IRC
//! channel and a message by its IRC `msgid` tag (decision
//! mimid-1wgh.220); each means the same on any front end (Mark
//! 2026-12-06: the service surface is allowed to be powerful), so they
//! are here, and a front end's own naming is a thin layer over them.
//!
//! - A `<room>` is named as for the other room commands
//!   ([`super::leave`]): a room URI, the number `catalogue` printed, or
//!   the front end's own name for it (an IRC channel, a JMAP Chat's id);
//!   all but `remove` and `kick` also take the other user of a
//!   one-to-one room.
//! - A message is named by its msgid, as a client shows it (IRC's `msgid`
//!   tag, JMAP's `senderMsgId`), or by its message ID as 64 hex digits
//!   ([`message_in_room`]), within the room named.
//! - An answer names the room as the front end shows it
//!   ([`Caller::room_handle`]), else by URI and name.
//! - What a message a command sent is told as is the front end's
//!   ([`Caller::command_sent`]): IRC shows the line itself, so it says
//!   only that a send is queued; the system Chat says what was sent.
//!
//! Nothing here checks the user's own capabilities: the hub checks every
//! Commit and report against the room's policy, and its refusal is the
//! answer. `edit` alone checks something first, that the user sent the
//! message: an edit is an application message, which no hub reads, and
//! receivers drop one from anyone but the original sender
//! (mimi-content-10 §9.3), so sending it would change nothing anywhere
//! but here.
//!
//! # Limitations
//!
//! - The reason given to `remove` and `kick` is not sent: neither MIMI
//!   operation carries one.
//! - `rooms` and `invites` here name a room by URI and name; the IRC
//!   front end answers both itself, by the channel names it holds, which
//!   only it knows.
//! - A link from `link` is a bearer capability for one attachment until it
//!   expires ([`LINK_LIFETIME`]); on the system Chat the answer is a
//!   stored notice that every client of the account reads, as the
//!   attachment itself is.

use mimid_agent_core::with_causes;

use super::catalogue::label;
use super::leave::{Named, active_room};
use super::{Caller, parse_duration, show_duration};
use crate::action::{MemberChanges, Outcome};
use crate::content::BodyType;
use crate::record::{Call, Key, MessageExpiry, Octets, RoomStatus, Sender};

/// How long a link from `link` is good for: long enough to switch to a
/// browser and open it, short enough that a line left in a log is not a
/// lasting key. INVENTED VALUE, NOT FROM SPEC.
pub const LINK_LIFETIME: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The message of room `room` that `id` names: a msgid as a client shows
/// it (a ULID), matched by its reference octets as IRC resolves a tag
/// ([`crate::State::message_of_ref`]), or a message ID as 64 hex digits,
/// of the message or any later version of it. `None` for any other word,
/// and for a message of another room.
#[must_use]
pub fn message_in_room(store: &crate::Store, room: &str, id: &str) -> Option<Key> {
    let state = store.state();
    if let Some(reference) = crate::reference_of(id) {
        return state.message_of_ref(room, &reference).cloned();
    }
    let wanted = Octets::<32>::from_hex(&id.to_ascii_lowercase())?;
    state
        .messages()
        .values()
        .find(|m| m.room == room && m.mimi_id.iter().chain(&m.aliases).any(|v| *v == wanted))
        .map(|m| m.key.clone())
}

/// How room `uri` is named in an answer: as the front end shows it, else
/// by URI and name.
fn shown<C: Caller + Send>(caller: &mut C, uri: &str) -> String {
    match caller.room_handle(uri) {
        Some(handle) => handle,
        None => label(caller, uri),
    }
}

/// Saves the store, saying so if it fails.
async fn save<C: Caller + Send>(caller: &mut C) {
    if let Err(error) = caller.store().save().await {
        caller.say(&format!("  saving failed: {}", with_causes(&error)));
    }
}

/// `rooms`: every room with a record here, its state, and the count of
/// catalogue rooms the user is not in.
pub(super) fn rooms<C: Caller + Send>(caller: &mut C) {
    let listed: Vec<(String, RoomStatus)> = caller
        .store()
        .state()
        .rooms()
        .values()
        .map(|room| (room.uri.clone(), room.status))
        .collect();
    if listed.is_empty() {
        caller.say("no rooms; create <name> hosts one");
    }
    for (uri, status) in listed {
        let state = match status {
            RoomStatus::Active => "in",
            RoomStatus::Leaving => "leaving (the hub has not removed you yet)",
            RoomStatus::Left => "left",
        };
        let room = label(caller, &uri);
        caller.say(&format!("{room}  {state}"));
    }
    // docs/design/room-catalogue.md §6.1, decision mimid-1wgh.319.
    let met = caller
        .store()
        .state()
        .catalogue_entries()
        .iter()
        .filter(|entry| !entry.joined)
        .count();
    if met > 0 {
        caller.say(&format!(
            "and {met} room(s) in the catalogue that you are not in: catalogue numbers them"
        ));
    }
}

/// `invites`: the pending invites, by number, with who sent each and the
/// room it is to, where the Welcome could be read.
pub(super) fn invites<C: Caller + Send>(caller: &mut C) {
    let invites = caller.store().state().invites.clone();
    if invites.is_empty() {
        caller.say("no pending invites");
    }
    for invite in invites {
        let from = match &invite.inviter {
            Some(uri) => {
                let handle = caller.handle(uri);
                if handle == *uri {
                    uri.clone()
                } else {
                    format!("{handle} ({uri})")
                }
            }
            None => "an unknown inviter".to_owned(),
        };
        let to = match (&invite.room, &invite.room_name) {
            (Some(uri), Some(name)) => format!("{uri} {name:?}"),
            (Some(uri), None) => uri.clone(),
            (None, _) => "a room its Welcome does not say".to_owned(),
        };
        let number = invite.number;
        caller.say(&format!(
            "invite {number} from {from} to {to}: accept it where your client shows it; \
             decline {number} turns it down"
        ));
    }
}

/// `expire <room> [<duration> or off]` (docs/design/agent-frontends.md
/// §7.21): shows or sets the room's local expiry policy.
pub(super) async fn expire<C: Caller + Send>(caller: &mut C, name: &str, duration: Option<&str>) {
    let Some((key, uri)) = active_room(caller, name, Named::RoomOrOtherUser) else {
        return;
    };
    let room = shown(caller, &uri);
    let store = caller.store();
    let Some(duration) = duration else {
        let now = store
            .state()
            .rooms()
            .get(&key)
            .and_then(|r| r.message_expiry_seconds);
        caller.say(&match now {
            Some(seconds) => format!(
                "{room}: messages are deleted here {} after they arrive",
                show_duration(seconds)
            ),
            None => format!("{room}: messages are kept"),
        });
        return;
    };
    let Some(seconds) = parse_duration(duration) else {
        caller.say(&format!(
            "{duration:?} is no duration; give 90s, 30m, 12h, 7d, 2w, or off"
        ));
        return;
    };
    if !store.set_message_expiry(&key, seconds) {
        caller.say(&format!("{room}: the policy was not changed: no such room"));
        return;
    }
    save(caller).await;
    caller.say(&match seconds {
        Some(seconds) => format!(
            "{room}: messages are deleted here {} after they arrive; others in the room keep \
             their own copies",
            show_duration(seconds)
        ),
        None => format!("{room}: messages are kept"),
    });
}

/// `burn <room> <text>` (docs/design/agent-frontends.md §7.22): sends
/// `text` with burnOnRead.
pub(super) async fn burn<C: Caller + Send>(caller: &mut C, name: &str, text: &str) {
    let Some((key, uri)) = active_room(caller, name, Named::RoomOrOtherUser) else {
        return;
    };
    let room = shown(caller, &uri);
    let store = caller.store();
    let expiry = MessageExpiry {
        burn_on_read: true,
        ..MessageExpiry::default()
    };
    match store
        .send_with(store.new_key(), &key, text, &[], expiry)
        .await
    {
        Ok(sent) => {
            caller.command_sent(&room, &sent);
            save(caller).await;
        }
        Err(error) => caller.say(&format!("{room}: not sent: {}", with_causes(&error))),
    }
}

/// `call <room> <url> [<description>]` (docs/design/agent-frontends.md
/// §7.24): sends a call to join, a link to a call hosted elsewhere
/// (mimi-content-10 §5.10).
pub(super) async fn call<C: Caller + Send>(
    caller: &mut C,
    name: &str,
    url: &str,
    description: &str,
) {
    let Some((key, uri)) = active_room(caller, name, Named::RoomOrOtherUser) else {
        return;
    };
    let room = shown(caller, &uri);
    let store = caller.store();
    let call = Call {
        url: url.to_owned(),
        description: description.to_owned(),
        expires: None,
    };
    match store
        .send_call(store.new_key(), &key, "", &call, MessageExpiry::default())
        .await
    {
        Ok(sent) => {
            caller.command_sent(&room, &sent);
            save(caller).await;
        }
        Err(error) => caller.say(&format!("{room}: not sent: {}", with_causes(&error))),
    }
}

/// `report <room> <msgid>... [<reason>] [<note>]`: the messages to the
/// room's hub as abusive (bead mimid-i0id.7).
///
/// The words after the ids are the reason, if the first parses as a
/// number 0 to 255 (the protocol-07 §5.9 `AbuseType`; the draft defines
/// no codes yet, decision mimid-1wgh.5.32), and the rest a note. A
/// message that kept nothing cannot be reported, and says so.
pub(super) async fn report<C: Caller + Send>(caller: &mut C, name: &str, rest: &[&str]) {
    let Some((room_key, uri)) = active_room(caller, name, Named::RoomOrOtherUser) else {
        return;
    };
    let store = caller.store();
    // The ids come first; the first word that is not a message of this
    // room begins the reason and note.
    let mut keys = Vec::new();
    let mut tail = rest;
    while let Some((word, more)) = tail.split_first() {
        match message_in_room(&store, &room_key, word) {
            Some(key) => {
                keys.push(key);
                tail = more;
            }
            None => break,
        }
    }
    if keys.is_empty() {
        let room = shown(caller, &uri);
        caller.say(&format!(
            "give at least one message id of {room}: a msgid as your client shows it, or a \
             message ID (64 hex digits)"
        ));
        return;
    }
    let (reason, note) = match tail.split_first() {
        Some((first, more)) => match first.parse::<u8>() {
            Ok(code) => (code, more.join(" ")),
            Err(_) => (0, tail.join(" ")),
        },
        None => (0, String::new()),
    };
    match store.report(&keys, crate::AbuseType(reason), &note).await {
        Ok(reported) => caller.say(&format!(
            "reported {} message(s) to the room's hub: {reported:?}",
            keys.len()
        )),
        Err(error) => {
            caller.say(&format!("report failed: {}", with_causes(&error)));
            caller.say(
                "  a message you sent, or one stored before franks were kept, cannot be reported",
            );
        }
    }
}

/// Which of the two commands takes the users out (bead mimid-hehk.235:
/// this was a `bool`, passed as `false` and `true` on adjacent lines).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TakeOut {
    /// `remove`: off the participant list with every device
    /// (room-policy-04 §8.1.2 `canRemoveParticipant`).
    Remove,
    /// `kick`: every device out, still a participant (§8.1.2 `canKick`).
    Kick,
}

/// `remove <room> <users>` or `kick <room> <users>` (decision
/// mimid-1wgh.182): `users` are comma-separated, each as the front end
/// names a user. Nothing is sent unless every name names a user.
pub(super) async fn take_out<C: Caller + Send>(
    caller: &mut C,
    which: TakeOut,
    name: &str,
    users: &str,
) {
    let kick = which == TakeOut::Kick;
    let command = if kick { "kick" } else { "remove" };
    let Some((key, uri)) = active_room(caller, name, Named::Room) else {
        return;
    };
    let room = shown(caller, &uri);
    let mut named = Vec::new();
    for user in users.split(',').filter(|u| !u.is_empty()) {
        let Some(uri) = caller.user(user) else {
            return;
        };
        named.push(uri);
    }
    if named.is_empty() {
        caller.say(&format!("{users:?} names nobody"));
        return;
    }
    let store = caller.store();
    let result = if kick {
        store.kick(&key, &named).await
    } else {
        let mut changes = MemberChanges::new();
        changes.remove = named;
        store.change_members(&key, &changes).await
    };
    match result {
        // Queued is not failed (bead mimid-7n7n.26).
        Ok(Outcome::Queued) => caller.say(&format!(
            "not sent yet: your {command} of {users} in {room} is queued and will be sent when \
             your provider can be reached"
        )),
        Ok(_) if kick => caller.say(&format!(
            "kicked {users} from {room}: their devices left; they stay a participant and their \
             devices can rejoin"
        )),
        Ok(_) => caller.say(&format!(
            "removed {users} from {room}: only a new invite brings them back"
        )),
        Err(error) => {
            caller.say(&format!(
                "{command} {users} from {room} failed: {}",
                with_causes(&error)
            ));
            return;
        }
    }
    save(caller).await;
}

/// `edit <room> <msgid> <text>` (bead mimid-1wgh.138.12): sends `text`
/// as a new version of the user's message `msgid` in the room
/// (`Store::edit`): MIMI content whose `replaces` names the message's
/// first version, which each receiver shows in its place, marked as
/// edited (mimi-content-10 §5.5, §9.3). The text is plain, as a line
/// typed is. A message the user did not send is refused before anything
/// is sent, since receivers drop an edit from anyone but the original
/// sender (§9.3); so is one deleted here or retracted.
pub(super) async fn edit<C: Caller + Send>(caller: &mut C, name: &str, id: &str, text: &str) {
    let Some((room_key, uri)) = active_room(caller, name, Named::RoomOrOtherUser) else {
        return;
    };
    let room = shown(caller, &uri);
    let store = caller.store();
    let found = message_in_room(&store, &room_key, id)
        .and_then(|key| store.state().messages().get(&key).cloned());
    let Some(message) = found else {
        caller.say(&format!("{id} is no message of {room}"));
        return;
    };
    let msgid = message.sender_msg_id.clone();
    if !matches!(&message.sender, Sender::User(user) if user == store.user()) {
        caller.say(&format!(
            "{msgid} in {room} is not yours: only the sender of a message may edit it \
             (mimi-content-10 §9.3), and the others' clients would drop the edit"
        ));
        return;
    }
    if message.deleted.is_some() {
        caller.say(&format!(
            "{msgid} in {room} is deleted here: there is nothing to edit"
        ));
        return;
    }
    match store.edit(&message.key, text, BodyType::Plain).await {
        Ok((_, Outcome::Queued)) => caller.say(&format!(
            "{room}: not sent yet: your edit of {msgid} is queued and will be sent when your \
             provider can be reached; it shows here already"
        )),
        Ok(_) => caller.say(&format!(
            "{room}: edited your message {msgid}: the others get a new version that replaces \
             it, shown as edited (mimi-content-10 §5.5)"
        )),
        Err(error) => {
            caller.say(&format!(
                "{room}: {msgid} not edited: {}",
                with_causes(&error)
            ));
            return;
        }
    }
    save(caller).await;
}

/// `link <room> <msgid> [<n>]`: a link to the message's nth attachment,
/// default the first, served by the agent's HTTP listener behind an HMAC
/// (bead mimid-i0id.9; docs/design/agent-frontends.md §7.30).
pub(super) fn link<C: Caller + Send>(caller: &mut C, name: &str, id: &str, index: Option<usize>) {
    let Some((room_key, uri)) = active_room(caller, name, Named::RoomOrOtherUser) else {
        return;
    };
    let store = caller.store();
    let Some(key) = message_in_room(&store, &room_key, id) else {
        let room = shown(caller, &uri);
        caller.say(&format!("{id} is no message of {room}"));
        return;
    };
    let nth = index.unwrap_or(1).max(1);
    let attachment = store
        .state()
        .messages()
        .get(&key)
        .and_then(|m| m.attachments.get(nth - 1).cloned());
    let Some(attachment) = attachment else {
        caller.say(&format!("that message has no attachment {nth}"));
        return;
    };
    match store.attachment_link(&key, &attachment.blob_id, LINK_LIFETIME) {
        Some(url) => {
            caller.say(&format!("{}: {url}", attachment.file_name));
            caller.say(
                "  that link carries its own authority and expires; do not paste it into a room",
            );
        }
        // No links means no HTTP listener (`[jmap]` off and no `listen`),
        // which is a configuration, not a failure.
        None => {
            caller.say("no attachment links: this agent serves no HTTP listener to hand them out")
        }
    }
}
