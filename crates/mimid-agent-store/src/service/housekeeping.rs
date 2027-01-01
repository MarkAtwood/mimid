//! `decline <invite>`, `delete-local <room>` and `forget-read <room>`
//! (INVENTED, NOT FROM SPEC; bead mimid-1wgh.138.8): the store's local
//! housekeeping, which JMAP Chat does with a destroy and IRC had no verb
//! for.
//!
//! - `decline` answers a pending invite no ([`Store::decline_invite`]):
//!   the user leaves the room the inviter's Commit added them to, or in a
//!   fixed-membership room takes their devices out of it (decision
//!   mimid-1wgh.358). It is named by the number `invites` printed, by
//!   `&invite-<number>`, by the room's URI, or by the front end's name
//!   for the room the invite is shown under (on IRC the channel of its
//!   INVITE line).
//! - `delete-local` deletes a room's record here with its messages, bans
//!   and read positions ([`Store::forget_room`]). Its name says both what
//!   it does and where, so it reads as neither `forget-room`, which
//!   deletes the catalogue's entry for a room ([`Store::forget_catalogue_room`]),
//!   nor `leave`.
//! - `forget-read` deletes the room's read positions here
//!   ([`Store::forget_read_position`]).
//!
//! `delete-local` and `forget-read` are local: nothing is sent, and no
//! other member, nor the user's other devices, sees either. `decline` is
//! seen, except where its answer says nothing was sent. Each answer says
//! what the other members see, and what the command does not do,
//! because a user who reads "delete" as "leave" is wrong about who can
//! still reach them.
//!
//! Each saves the store before it answers ([`Store::save`]): a front end
//! shows a deleted record gone only once a save publishes the change.
//!
//! # Limitations
//!
//! - A one-to-one room hidden here ([`Store::hide_room`]) has no record,
//!   so `delete-local` and `forget-read` do not find it.
//! - An invite whose Welcome could not be read names no room, so it is
//!   declined by its number only.
//! - `forget-read` deletes every read position of the room: the store
//!   keeps them by key, and a front end that keeps one per room (JMAP
//!   Chat's ReadPosition) may make a new one when a client sets it.
//!
//! [`Store::decline_invite`]: crate::Store::decline_invite
//! [`Store::forget_room`]: crate::Store::forget_room
//! [`Store::forget_catalogue_room`]: crate::Store::forget_catalogue_room
//! [`Store::forget_read_position`]: crate::Store::forget_read_position
//! [`Store::save`]: crate::Store::save
//! [`Store::hide_room`]: crate::Store::hide_room

use mimid_agent_core::with_causes;

use super::catalogue::label;
use super::leave::{Named, Wanted, room_named};
use super::{Caller, Dialect, RoomName};
use crate::catalogue::scan;
use crate::record::{Invite, Key, RoomStatus};
use crate::{Declined, NotSent};

/// The usage of `decline` on a front end that speaks `dialect`.
#[must_use]
pub fn decline_usage(dialect: &Dialect) -> String {
    match dialect.room_name {
        RoomName::Channel => "usage: decline <invite>; an invite is the number invites printed, \
                              &invite-<number>, the #channel its INVITE named or its room URI \
                              (mimi://<domain>/r/<id>)"
            .to_owned(),
        RoomName::Text => "usage: decline <invite>; an invite is its number or its room URI \
                           (mimi://<domain>/r/<id>)"
            .to_owned(),
    }
}

/// The pending invite `name` names: its number, `&invite-<number>`, its
/// room's URI or the front end's name for that room; with whether it was
/// that name. `None` after saying why it names none.
fn invite_named<C: Caller + Send>(caller: &mut C, name: &str) -> Option<(Invite, bool)> {
    let store = caller.store();
    let number = name.strip_prefix("&invite-").unwrap_or(name);
    if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
        let found = number.parse::<u64>().ok().and_then(|n| {
            store
                .state()
                .invites
                .iter()
                .find(|i| i.number == n)
                .cloned()
        });
        if found.is_none() {
            caller.say(&format!(
                "there is no pending invite {number}; invites lists them"
            ));
        }
        return found.map(|invite| (invite, false));
    }
    let by_uri = scan::room_uri(name);
    let named = by_uri.is_none();
    let uri = by_uri.or_else(|| caller.room_named(name));
    let found = uri.and_then(|uri| {
        store
            .state()
            .invites
            .iter()
            .find(|i| {
                i.room
                    .as_deref()
                    .is_some_and(|room| scan::room_uri(room).as_deref() == Some(uri.as_str()))
            })
            .cloned()
    });
    if found.is_none() {
        caller.say(&format!(
            "{name:?} names no pending invite; give the number invites printed or the room URI"
        ));
    }
    found.map(|invite| (invite, named))
}

/// Saves the store, saying so if it fails.
async fn save<C: Caller + Send>(caller: &mut C) {
    if let Err(error) = caller.store().save().await {
        caller.say(&format!("  saving failed: {}", with_causes(&error)));
    }
}

/// `decline <invite>`: a leave of the invite's room, an unplug of a
/// fixed-membership one, or the removal of this device alone from a room
/// another device of the user accepted (decision mimid-1wgh.358; bead
/// mimid-1wgh.138.25).
pub(super) async fn decline<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some((invite, named)) = invite_named(caller, name) else {
        return;
    };
    let number = invite.number;
    // A pending invite's room has no name of the front end's but the one
    // it was just named by (on IRC the channel its INVITE line held).
    let room = match &invite.room {
        Some(uri) if named => format!("{name} {uri}"),
        Some(uri) => label(caller, uri),
        None => "a room whose Welcome could not be read".to_owned(),
    };
    let inviter = match &invite.inviter {
        Some(user) => {
            let handle = caller.handle(user);
            if handle == *user {
                user.clone()
            } else {
                format!("{handle} ({user})")
            }
        }
        None => "an unknown inviter".to_owned(),
    };
    let declined = match caller.store().decline_invite(number).await {
        Ok(declined) => declined,
        Err(error) => {
            caller.say(&format!(
                "invite {number} was not declined: {}",
                with_causes(&error)
            ));
            return;
        }
    };
    save(caller).await;
    let head = format!("declined invite {number} to {room} from {inviter}");
    let stays = "your device their Commit added stays in the group until a member removes it, \
                 and the participant list still names you";
    let (what, seen) = match declined {
        Declined::Leaving { queued, .. } => (
            "you leave the room their Commit added you to (draft-ietf-mimi-arch-03 §2: an \
             invite is accepted by joining and rejected by leaving)"
                .to_owned(),
            format!(
                "{}the other members see it: a Commit takes you off the participant list and \
                 your devices out of the group, as for leave. Nothing of the room is kept here",
                if queued {
                    "not sent yet: your leave is queued and is sent when your provider can be \
                     reached; then "
                } else {
                    ""
                }
            ),
        ),
        Declined::Unplugging { queued, .. } => (
            "your devices leave the room: it is a fixed-membership room, which room-policy-04 \
             §5 does not let you leave"
                .to_owned(),
            format!(
                "{}the other members see it: a Commit removes your devices, and the participant \
                 list still names you, as for unplug. Nothing of the room is kept here",
                if queued {
                    "not sent yet: the removal of your devices is queued and is sent when your \
                     provider can be reached; then "
                } else {
                    ""
                }
            ),
        ),
        Declined::RemovingThisDevice { queued, .. } => (
            "this device leaves the room: another device of yours accepted it, so you stay in \
             it there"
                .to_owned(),
            format!(
                "{}the other members see it: a Commit removes this device only; your other \
                 devices stay in the group and the participant list still names you. Nothing \
                 of the room is kept here, and plug does not bring this device back",
                if queued {
                    "not sent yet: the removal of this device is queued and is sent when your \
                     provider can be reached; then "
                } else {
                    ""
                }
            ),
        ),
        Declined::Out { .. } => (
            "you were already out of the room".to_owned(),
            "nothing is sent: a Commit had removed your device before you declined, and the \
             other members saw that"
                .to_owned(),
        ),
        Declined::Kept { why, .. } => {
            let what = match why {
                NotSent::Unusable(error) => format!(
                    "dropped here only: its Welcome cannot be joined ({error}), so this device \
                     cannot send the leave"
                ),
                NotSent::Refused(error) => {
                    format!("dropped here only: the room refused your leave ({error})")
                }
                _ => "dropped here only".to_owned(),
            };
            (
                what,
                format!(
                    "nothing is sent, so the inviter and the room's other members see nothing: \
                     {stays}"
                ),
            )
        }
        _ => ("declined".to_owned(), String::new()),
    };
    caller.say(&format!("{head}: {what}"));
    if !seen.is_empty() {
        caller.say(&format!("  {seen}"));
    }
    caller.say(
        "  the room is kept in the catalogue as declined; a new invite asks again, and deny \
         <user> refuses a user's invites for good",
    );
}

/// `delete-local <room>`: the record and what is in it deleted here.
pub(super) async fn delete_local<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some((key, uri, status)) =
        room_named(caller, name, Named::RoomOrOtherUser, Wanted::AnyStatus)
    else {
        return;
    };
    // Named before the record goes: a front end's name goes with it.
    let room = label(caller, &uri);
    let Some(deleted) = caller.store().forget_room(&key).await else {
        caller.say(&format!("{room} has no record here; nothing was deleted"));
        return;
    };
    save(caller).await;
    caller.say(&format!(
        "deleted {room} here: its record, {} message(s), {} ban(s) and its read positions are \
         gone from this agent, and the files of its attachments that nothing else names go too",
        deleted.removed.messages.len(),
        deleted.removed.bans.len()
    ));
    caller.say(
        "  local only: nothing is sent, and the other members see nothing; their copies are \
         theirs. This is not leaving: you and your devices are still where you were in the \
         room. It is not forget-room either, which deletes a room from the catalogue",
    );
    match status {
        RoomStatus::Active => caller.say(&format!(
            "  you are still in it: the next sync makes a new, empty record for it and what is \
             sent from then on arrives there; leave {uri} or unplug {uri} first to be out of it"
        )),
        RoomStatus::Leaving => caller.say(
            "  you are leaving it: once the hub has removed you, nothing of it comes back here",
        ),
        _ => caller
            .say("  you are out of it, so nothing of it comes back here; only a new invite would"),
    }
}

/// `forget-read <room>`: the room's read positions deleted here.
pub(super) async fn forget_read<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some((key, uri, _)) = room_named(caller, name, Named::RoomOrOtherUser, Wanted::AnyStatus)
    else {
        return;
    };
    let room = label(caller, &uri);
    let store = caller.store();
    let keys: Vec<Key> = store
        .state()
        .read_positions()
        .values()
        .filter(|p| p.room == key)
        .map(|p| p.key.clone())
        .collect();
    if keys.is_empty() {
        caller.say(&format!(
            "{room} has no read position here; nothing was changed"
        ));
        return;
    }
    let forgotten = keys
        .iter()
        .filter(|key| store.forget_read_position(key).is_some())
        .count();
    save(caller).await;
    caller.say(&format!(
        "forgot your read position in {room}: {forgotten} deleted here, so no client is shown \
         where you read up to until one sets it again"
    ));
    caller.say(
        "  local only: nothing is sent; your other devices and the other members see nothing. \
         Messages already read stay read, and one deleted on reading stays deleted",
    );
}
