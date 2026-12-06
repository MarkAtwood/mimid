//! `leave <room>` and `unplug <room>` (INVENTED, NOT FROM SPEC; bead
//! mimid-1wgh.138.2): the two ways out of a room MIMI has, which IRC's
//! PART cannot tell apart.
//!
//! - `leave` takes the user off the room's participant list, with every
//!   device ([`Store::leave`], protocol-07 §3.5, room-policy-04 §8.1.2
//!   `canRemoveSelf`). Refused in a fixed-membership room, a one-to-one
//!   room among them: room-policy-04 §5, "Ordinary users cannot leave or
//!   be removed" (decision mimid-1wgh.136).
//! - `unplug` takes every device of the user out of the room's MLS group
//!   and leaves the user a participant ([`Store::remove_own_clients`],
//!   §5: "a user can remove all its clients from the associated MLS
//!   group"; §8.1.2 `canRemoveOwnClient`). The only way out of a
//!   one-to-one room.
//!
//! The names differ in their first letter and in kind, so neither reads
//! as the other: "leave" is what a user says of a group they are done
//! with, "unplug" is about devices, and neither is `kick`, `remove` or
//! `forget-device`, which act on others or on one device.
//!
//! Each answer says what the other members see, because both are an MLS
//! Commit they receive: a user who thinks either is private is wrong.
//!
//! A room is named as for the catalogue's commands, by its URI, the
//! number `catalogue` printed or the front end's own name for it, and a
//! one-to-one room also by its other user, since on IRC it is a query
//! and has no channel.
//!
//! # Limitations
//!
//! - Nothing brings a user's devices back after `unplug`: the agent
//!   rejoins no room of a participant with no client in its group, as
//!   after a kick, and the answer says so. Whether it should is bead
//!   mimid-1wgh.138.17, Mark's.
//! - A one-to-one room hidden here ([`Store::hide_room`]) has no record,
//!   so neither command finds it.
//!
//! [`Store::leave`]: crate::Store::leave
//! [`Store::remove_own_clients`]: crate::Store::remove_own_clients
//! [`Store::hide_room`]: crate::Store::hide_room

use super::Caller;
use super::catalogue::label;
use crate::action::{ActionError, Outcome};
use crate::catalogue::scan;
use crate::record::{Key, RoomStatus};

/// The usage of `leave` or `unplug` (`command`) on a front end whose
/// `<room>` is `room` and whose user is `user`.
#[must_use]
pub fn usage(command: &str, room: &str, user: &str) -> String {
    format!(
        "usage: {command} <room>; a room is {room}, or for a one-to-one room the other user \
         ({user})"
    )
}

/// The key and URI of the active room `name` names: a room URI, a
/// number of the last `catalogue` listing, the front end's name for a
/// room, or, if `direct`, the other user of a one-to-one room. `None`
/// after saying why it names none.
pub(super) fn active_room<C: Caller + Send>(
    caller: &mut C,
    name: &str,
    direct: bool,
) -> Option<(Key, String)> {
    let store = caller.store();
    let uri = if let Some(uri) = scan::room_uri(name) {
        Some(uri)
    } else if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
        let found = name.parse::<usize>().ok().and_then(|n| caller.numbered(n));
        if found.is_none() {
            caller.say(&format!(
                "{name} is no number of a catalogue listing here; run catalogue, or give the \
                 room URI (mimi://<domain>/r/<id>)"
            ));
            return None;
        }
        found
    } else {
        caller.room_named(name)
    };
    let key = match uri {
        Some(uri) => {
            // The state is not locked while the caller answers.
            let found = store
                .state()
                .rooms
                .values()
                .find(|r| {
                    r.status == RoomStatus::Active && scan::room_uri(&r.uri).as_ref() == Some(&uri)
                })
                .map(|r| r.key.clone());
            let Some(key) = found else {
                caller.say(&format!("you are not in {uri}"));
                return None;
            };
            key
        }
        None if !direct || name.starts_with(['#', '&']) => {
            let forms = caller.room_forms();
            caller.say(&format!("{name:?} names no room here; give {forms}"));
            return None;
        }
        None => {
            let user = caller.user(name)?;
            let Some(key) = store.direct_room(&user) else {
                let handle = caller.handle(&user);
                caller.say(&format!("you have no one-to-one room with {handle}"));
                return None;
            };
            key
        }
    };
    let uri = store.state().rooms.get(&key)?.uri.clone();
    Some((key, uri))
}

/// `leave <room>`: off the participant list, with every device.
pub(super) async fn leave<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some((key, uri)) = active_room(caller, name, true) else {
        return;
    };
    let room = label(caller, &uri);
    match caller.store().leave(&key).await {
        Ok(Outcome::Queued) => caller.say(&format!(
            "not sent yet: your leave of {room} is queued and is sent when your provider can be \
             reached"
        )),
        Ok(_) => caller.say(&format!(
            "leaving {room}: every device of yours leaves and you are no longer a participant. \
             The other members see it: a Commit removes you from the participant list and your \
             devices from the group. Only a new invite brings you back"
        )),
        Err(ActionError::FixedMembership) => caller.say(&format!(
            "{room} is a fixed-membership room, as every one-to-one room is: room-policy-04 §5 \
             says \"Ordinary users cannot leave or be removed\", so you stay a participant. \
             unplug {name} takes all your devices out of it instead, which §5 allows; nothing \
             was sent"
        )),
        Err(error) => caller.say(&format!("{room} was not left: {error}")),
    }
}

/// `unplug <room>`: every device out of the group, still a participant.
pub(super) async fn unplug<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some((key, uri)) = active_room(caller, name, true) else {
        return;
    };
    let room = label(caller, &uri);
    match caller.store().remove_own_clients(&key).await {
        Ok(Outcome::Queued) => caller.say(&format!(
            "not sent yet: the removal of your devices from {room} is queued and is sent when \
             your provider can be reached"
        )),
        Ok(_) => caller.say(&format!(
            "unplugging {room}: every device of yours leaves it and you stay a participant \
             (room-policy-04 §5). The other members see it: a Commit removes your devices, and \
             the participant list still names you. You receive nothing from it, and nothing here \
             brings your devices back yet: no device of yours rejoins it, join refuses it, and \
             a participant cannot be invited"
        )),
        Err(error) => caller.say(&format!("{room} was not unplugged: {error}")),
    }
}
