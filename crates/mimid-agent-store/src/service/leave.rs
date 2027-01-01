//! `leave <room>` and `unplug <room>` (INVENTED, NOT FROM SPEC; bead
//! mimid-1wgh.138.2): the two ways out of a room MIMI has, which IRC's
//! PART cannot tell apart; and `plug <room>`, the way back from `unplug`
//! (bead mimid-1wgh.138.17).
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
//! - `plug` undoes `unplug` from the device that ran it: this device
//!   rejoins by external Commit, the user still a participant
//!   ([`Store::rejoin_unplugged`], §8.1.1 `canAddOwnClient`). A user
//!   whose devices another member kicked is listed the same way and is
//!   not let back by it.
//!
//! The names differ in their first letter and in kind, so neither reads
//! as the other: "leave" is what a user says of a group they are done
//! with, "unplug" is about devices, and neither is `kick`, `remove` or
//! `forget-device`, which act on others or on one device.
//!
//! Each answer says what the other members see, because each is an MLS
//! Commit they receive: a user who thinks one is private is wrong.
//!
//! A room is named as for the catalogue's commands, by its URI, the
//! number `catalogue` printed or the front end's own name for it, and a
//! one-to-one room also by its other user, since on IRC it is a query
//! and has no channel.
//!
//! # Limitations
//!
//! - `plug` works only on the device that ran `unplug`: the agent's
//!   record of the unplug is what tells it from a kick. Once it has, a
//!   new device of the user joins the room at its next sync, but the
//!   user's other devices that `unplug` took out do not, and `plug`
//!   refuses them: bead mimid-1wgh.138.19.
//! - A one-to-one room hidden here ([`Store::hide_room`]) has no record,
//!   so no command here finds it.
//!
//! [`Store::leave`]: crate::Store::leave
//! [`Store::remove_own_clients`]: crate::Store::remove_own_clients
//! [`Store::rejoin_unplugged`]: crate::Store::rejoin_unplugged
//! [`Store::hide_room`]: crate::Store::hide_room

use mimid_agent_core::with_causes;

use super::Caller;
use super::catalogue::label;
use crate::action::{ActionError, Outcome};
use crate::catalogue::scan;
use crate::record::{Key, RoomStatus};

/// The usage of `leave`, `unplug` or `plug` (`command`) on a front end whose
/// `<room>` is `room` and whose user is `user`.
#[must_use]
pub fn usage(command: &str, room: &str, user: &str) -> String {
    format!(
        "usage: {command} <room>; a room is {room}, or for a one-to-one room the other user \
         ({user})"
    )
}

/// What a service command's `<room>` word may name (bead
/// mimid-hehk.235: these were two `bool`s, and every call passed
/// literals).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Named {
    /// A room: its URI, a number of the last `catalogue` listing, or the
    /// front end's name for it.
    Room,
    /// Any of those, or the other user of a one-to-one room.
    RoomOrOtherUser,
}

/// Which rooms a service command's `<room>` word may find.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Wanted {
    /// A room this device is in.
    Active,
    /// A room with a record here whatever its status, one that is not
    /// active preferred for a one-to-one room.
    AnyStatus,
}

/// The key and URI of the active room `name` names. `None` after saying
/// why it names none.
pub(super) fn active_room<C: Caller + Send>(
    caller: &mut C,
    name: &str,
    named: Named,
) -> Option<(Key, String)> {
    room_named(caller, name, named, Wanted::Active).map(|(key, uri, _)| (key, uri))
}

/// As [`active_room`], with `wanted` saying which rooms count, and with
/// the record's status.
pub(super) fn room_named<C: Caller + Send>(
    caller: &mut C,
    name: &str,
    named: Named,
    wanted: Wanted,
) -> Option<(Key, String, RoomStatus)> {
    let direct = named == Named::RoomOrOtherUser;
    let active = wanted == Wanted::Active;
    let status_ok = |status: RoomStatus| !active || status == RoomStatus::Active;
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
                .rooms()
                .values()
                .find(|r| status_ok(r.status) && scan::room_uri(&r.uri).as_ref() == Some(&uri))
                .map(|r| r.key.clone());
            let Some(key) = found else {
                caller.say(&format!("you are not in {uri}"));
                return None;
            };
            key
        }
        None if !direct || name.starts_with(['#', '&']) => {
            let forms = caller.room_forms();
            // A room this device is out of has no channel on IRC.
            let hint = if active {
                ""
            } else {
                "; a room you unplugged has no channel until you are back in it, so give the URI \
                 unplug's answer named"
            };
            caller.say(&format!("{name:?} names no room here; give {forms}{hint}"));
            return None;
        }
        None => {
            let user = caller.user(name)?;
            let found = if active {
                store.direct_room(&user)
            } else {
                unplugged_direct_room(&store, &user)
            };
            let Some(key) = found else {
                let handle = caller.handle(&user);
                caller.say(&format!("you have no one-to-one room with {handle}"));
                return None;
            };
            key
        }
    };
    let (uri, status) = store
        .state()
        .rooms()
        .get(&key)
        .map(|r| (r.uri.clone(), r.status))?;
    Some((key, uri, status))
}

/// The key of the one-to-one room with `user` that is not active here,
/// the oldest by key, or else the active one ([`crate::Store::direct_room`]).
fn unplugged_direct_room(store: &crate::Store, user: &str) -> Option<Key> {
    let state = store.state();
    let me = state.user.clone();
    let mut keys: Vec<&Key> = state
        .rooms()
        .values()
        .filter(|r| r.status != RoomStatus::Active && r.direct_peer(&me) == Some(user))
        .map(|r| &r.key)
        .collect();
    keys.sort();
    keys.first()
        .map(|key| (*key).clone())
        .or_else(|| state.direct_room(user).cloned())
}

/// `leave <room>`: off the participant list, with every device.
pub(super) async fn leave<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some((key, uri)) = active_room(caller, name, Named::RoomOrOtherUser) else {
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
        Err(error) => caller.say(&format!("{room} was not left: {}", with_causes(&error))),
    }
}

/// `unplug <room>`: every device out of the group, still a participant.
pub(super) async fn unplug<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some((key, uri)) = active_room(caller, name, Named::RoomOrOtherUser) else {
        return;
    };
    let room = label(caller, &uri);
    // What `plug` takes back: a one-to-one room's other user still names
    // it, but a channel goes with the room (bead mimid-1wgh.138.17).
    let direct = caller
        .store()
        .state()
        .rooms()
        .get(&key)
        .is_some_and(|r| r.direct);
    let by_user = scan::room_uri(name).is_none()
        && !name.starts_with(['#', '&'])
        && !name.bytes().all(|b| b.is_ascii_digit());
    let back = if direct && by_user {
        name.to_owned()
    } else {
        uri.clone()
    };
    match caller.store().remove_own_clients(&key).await {
        Ok(Outcome::Queued) => caller.say(&format!(
            "not sent yet: the removal of your devices from {room} is queued and is sent when \
             your provider can be reached"
        )),
        Ok(_) => caller.say(&format!(
            "unplugging {room}: every device of yours leaves it and you stay a participant \
             (room-policy-04 §5). The other members see it: a Commit removes your devices, and \
             the participant list still names you. You receive nothing from it until plug {back} \
             on this device brings your devices back"
        )),
        Err(error) => caller.say(&format!(
            "{room} was not unplugged: {}",
            with_causes(&error)
        )),
    }
}

/// `plug <room>`: this device back into a room it unplugged.
pub(super) async fn plug<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some((key, uri, status)) =
        room_named(caller, name, Named::RoomOrOtherUser, Wanted::AnyStatus)
    else {
        return;
    };
    let room = label(caller, &uri);
    if status == RoomStatus::Active {
        caller.say(&format!(
            "{room} is not unplugged: your devices are in it; nothing was sent"
        ));
        return;
    }
    match caller.store().rejoin_unplugged(&key).await {
        Ok(Outcome::Queued) => caller.say(&format!(
            "not sent yet: your return to {room} is queued and is sent when your provider can be \
             reached"
        )),
        Ok(_) => caller.say(&format!(
            "plugging {room} back in: this device rejoins it, you still a participant \
             (room-policy-04 §8.1.1 canAddOwnClient). The other members see it: a Commit adds \
             your device back, and the participant list is as it was. A new device of yours \
             joins it too; your other devices that unplug took out stay out"
        )),
        Err(error) => caller.say(&format!(
            "{room} was not plugged back in: {}",
            with_causes(&error)
        )),
    }
}
