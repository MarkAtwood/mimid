//! `ban`, `unban` and `role` (INVENTED, NOT FROM SPEC; bead
//! mimid-1wgh.138.9): moderation with what IRC's `MODE +b` and `MODE +o`
//! cannot carry, a ban's reason and expiry and any role a room's policy
//! defines, the same on every front end.
//!
//! - `ban <room> <user> [<expiry>] [<reason>]` gives the user the room's
//!   "banned" role and removes every client of theirs, in one Commit
//!   ([`Store::ban`]; room-policy-04 §8.1.3 `canBan`). A ban on the wire
//!   is that role change and nothing more: room-policy-04 has no field
//!   for a reason or an expiry, so both are the ban record's, kept by
//!   this agent only (draft-atwood-jmap-chat-00 §ChatBan's `reason` and
//!   `expiresAt`), and this agent lifts an expired ban at its next sync
//!   (`crate::sync::bans`). The expiry is a duration as `expire` takes
//!   one, with its unit ([`parse_duration`]); a third word that is not
//!   one begins the reason. Banning a user banned already changes only
//!   the terms given, with nothing sent ([`Store::set_ban_terms`]).
//! - `unban <room> <user>` gives the user the room's "member" role again,
//!   adding no client ([`Store::unban`]; §8.1.3 `canUnban`).
//! - `role <room>` lists the room's roles (§3 `role_index` and
//!   `role_name`) with who holds each; `role <room> <user>` says the
//!   user's; `role <room> <user> <role>` gives the user the role named by
//!   its index or its name ([`Store::change_role`]; §8.1.3
//!   `canChangeUserRole`). What each role may do is bead mimid-1wgh.138.4.
//!
//! Nothing here checks the user's own capabilities: the hub checks every
//! Commit against the room's policy, and its refusal is the answer
//! (Mark 2026-12-06: limits come from the protocol and the hub's room
//! policy, not from the front end). Each answer says what the other
//! members see, since each change is a Commit they receive.
//!
//! # Limitations
//!
//! - A ban's reason and expiry are this agent's: other members, and this
//!   user's other devices, do not see them, and an expired ban is lifted
//!   only while this agent runs and the user's role may unban.
//! - Re-banning cannot clear a reason or an expiry; JMAP's `ChatBan/set`
//!   can.
//! - A role's name is matched exactly, else in ASCII case when only one
//!   role matches so; a role named by digits is named by its index.
//!
//! [`Store::ban`]: crate::Store::ban
//! [`Store::unban`]: crate::Store::unban
//! [`Store::set_ban_terms`]: crate::Store::set_ban_terms
//! [`Store::change_role`]: crate::Store::change_role

use super::catalogue::label;
use super::leave::{Named, active_room};
use mimid_agent_core::with_causes;

use super::{Caller, parse_duration, shown_time};
use crate::action::{ActionError, Outcome};
use crate::record::Key;
use crate::sync::bans::BANNED_ROLE_INDEX;
use crate::sync::now_ms;

/// The usage of `ban`.
pub const BAN_USAGE: &str = "usage: ban <room> <user> [<expiry>] [<reason>]; an expiry is a \
     duration with its unit, 90s, 30m, 12h, 7d or 2w, at most 365d; the reason is the rest of \
     the line";

/// The usage of `unban`.
pub const UNBAN_USAGE: &str = "usage: unban <room> <user>";

/// The usage of `role`.
pub const ROLE_USAGE: &str = "usage: role <room> lists the room's roles; role <room> <user> \
     says the user's; role <room> <user> <role> gives the role, by its number or its name";

/// What a ban's third word is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BanWord {
    /// A duration with its unit, in seconds.
    Expiry(u64),
    /// Shaped as a duration with its unit, but zero or longer than a
    /// year.
    BadExpiry,
    /// The first word of the reason.
    Reason,
}

/// Reads `word` as a ban's expiry: digits and one unit letter, as
/// [`parse_duration`] takes them; anything else begins the reason, so a
/// reason may start with a number.
pub(super) fn ban_word(word: &str) -> BanWord {
    // The unit is stripped as a character: a byte-index slice panics
    // when the word ends in a multi-octet one (bead mimid-hehk.64).
    let shaped = word
        .strip_suffix(|c: char| "smhdwSMHDW".contains(c))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    match (shaped, parse_duration(word)) {
        (false, _) => BanWord::Reason,
        (true, Some(Some(seconds))) => BanWord::Expiry(seconds),
        (true, _) => BanWord::BadExpiry,
    }
}

/// The key and URI of the room `name` names, and the URI of the user
/// `user` names; `None` after saying why not.
fn room_and_user<C: Caller + Send>(
    caller: &mut C,
    name: &str,
    user: &str,
) -> Option<(Key, String, String)> {
    let (key, uri) = active_room(caller, name, Named::Room)?;
    let user = caller.user(user)?;
    Some((key, uri, user))
}

/// The key of `user`'s ban record in room `key`.
fn ban_key(caller: &impl Caller, key: &str, user: &str) -> Option<Key> {
    caller
        .store()
        .state()
        .bans()
        .values()
        .find(|b| b.room == key && b.user == user)
        .map(|b| b.key.clone())
}

/// How a ban's terms read in an answer.
fn terms(reason: Option<&str>, expires_at: Option<u64>) -> String {
    let reason = reason.map_or_else(|| "no reason".to_owned(), |r| format!("reason {r:?}"));
    let until = expires_at.map_or_else(
        || "no expiry".to_owned(),
        |at| format!("lifted at this agent's first sync after {}", shown_time(at)),
    );
    format!("{reason}, {until}")
}

/// What an answer says when the hub or the room's policy refused, or
/// another error stopped the change.
fn failed(error: &ActionError, what: &str) -> String {
    if error.refused_by_hub_or_policy() {
        format!(
            "the room refused {what}: {}; nothing changed",
            with_causes(error)
        )
    } else {
        format!("{what} was not made: {}", with_causes(error))
    }
}

/// `ban <room> <user> [<expiry>] [<reason>]`.
pub(super) async fn ban<C: Caller + Send>(
    caller: &mut C,
    name: &str,
    user: &str,
    expiry: Option<u64>,
    reason: &str,
) {
    let Some((key, uri, user)) = room_and_user(caller, name, user) else {
        return;
    };
    let room = label(caller, &uri);
    let who = caller.handle(&user);
    let reason = (!reason.is_empty()).then(|| reason.to_owned());
    let expires_at = expiry.map(|s| now_ms().saturating_add(s.saturating_mul(1000)));
    let store = caller.store();
    if let Some(existing) = ban_key(caller, &key, &user) {
        if reason.is_none() && expires_at.is_none() {
            let ban = store.state().bans().get(&existing).cloned();
            if let Some(ban) = ban {
                caller.say(&format!(
                    "{who} is banned already in {room}: {}",
                    terms(ban.reason.as_deref(), ban.expires_at)
                ));
            }
            return;
        }
        let Some(ban) = store.state().bans().get(&existing).cloned() else {
            return;
        };
        let reason = reason.or(ban.reason);
        let expires_at = expires_at.or(ban.expires_at);
        store.set_ban_terms(&existing, reason.clone(), expires_at);
        caller.say(&format!(
            "{who} is banned already in {room}; the ban's terms are now {}. They are kept here \
             only, so nothing was sent",
            terms(reason.as_deref(), expires_at)
        ));
        return;
    }
    let result = store
        .ban(store.new_key(), &key, &user, reason.clone(), expires_at)
        .await;
    let terms = terms(reason.as_deref(), expires_at);
    match result {
        Ok((_, Outcome::Queued)) => caller.say(&format!(
            "not sent yet: your ban of {who} in {room} is queued and is sent when your provider \
             can be reached; its terms ({terms}) are kept here only"
        )),
        // Two lines, each short enough for one IRC NOTICE.
        Ok(_) => {
            caller.say(&format!(
                "banned {who} in {room}: the room's \"banned\" role, every device of theirs \
                 removed (room-policy-04 §8.1.3 canBan). The other members see it: a Commit \
                 gives the role and removes the devices; they stay a participant, and no invite \
                 reaches them until unban"
            ));
            caller.say(&format!(
                "kept here only, as a ban carries no reason or expiry on the wire: {terms}"
            ));
        }
        Err(error) => caller.say(&failed(&error, &format!("the ban of {who}"))),
    }
}

/// `unban <room> <user>`.
pub(super) async fn unban<C: Caller + Send>(caller: &mut C, name: &str, user: &str) {
    let Some((key, uri, user)) = room_and_user(caller, name, user) else {
        return;
    };
    let room = label(caller, &uri);
    let who = caller.handle(&user);
    let Some(ban) = ban_key(caller, &key, &user) else {
        caller.say(&format!("{who} is not banned in {room}"));
        return;
    };
    match caller.store().unban(&ban).await {
        Ok(Some((_, Outcome::Queued))) => caller.say(&format!(
            "not sent yet: your unban of {who} in {room} is queued and is sent when your \
             provider can be reached"
        )),
        Ok(Some(_)) => caller.say(&format!(
            "unbanned {who} in {room}: the room's \"member\" role again (room-policy-04 §8.1.3 \
             canUnban), and no device of theirs is added. The other members see it: a Commit \
             changes their role. The ban's reason and expiry are gone"
        )),
        Ok(None) => caller.say(&format!("{who} is not banned in {room}")),
        Err(error) => caller.say(&failed(&error, &format!("the unban of {who}"))),
    }
}

/// `role <room> [<user> [<role>]]`.
pub(super) async fn role<C: Caller + Send>(
    caller: &mut C,
    name: &str,
    user: Option<&str>,
    role: &str,
) {
    let Some((key, uri)) = active_room(caller, name, Named::Room) else {
        return;
    };
    let room = label(caller, &uri);
    let Some(record) = caller.store().state().rooms().get(&key).cloned() else {
        return;
    };
    let Some(user) = user else {
        if record.role_names.is_empty() {
            caller.say(&format!(
                "{room} defines no roles: it has no roles_list (room-policy-04 §3)"
            ));
            return;
        }
        caller.say(&format!(
            "the roles of {room} (room-policy-04 §3), by number, with who holds each:"
        ));
        for (index, role_name) in &record.role_names {
            let holders: Vec<String> = record
                .participants
                .iter()
                .filter(|p| p.role == Some(*index))
                .map(|p| caller.handle(&p.user))
                .collect();
            if holders.is_empty() {
                caller.say(&format!("  {index} {role_name:?}"));
            } else {
                caller.say(&format!("  {index} {role_name:?}: {}", holders.join(", ")));
            }
        }
        return;
    };
    let Some(user) = caller.user(user) else {
        return;
    };
    let who = caller.handle(&user);
    let shown = |index: u32| match record.role_names.get(&index) {
        Some(name) => format!("role {index} {name:?}"),
        None => format!("role {index}"),
    };
    if role.is_empty() {
        let held = record
            .participants
            .iter()
            .find(|p| p.user == user)
            .map(|p| p.role);
        caller.say(&match held {
            Some(Some(index)) => format!("{who} has {} in {room}", shown(index)),
            Some(None) => format!("{who}'s role in {room} is not known yet; sync, then ask again"),
            None => format!("{who} is not a participant of {room}"),
        });
        return;
    }
    let index = if role.bytes().all(|b| b.is_ascii_digit()) {
        role.parse::<u32>().ok()
    } else {
        let exact = record.role_names.iter().find(|(_, n)| *n == role);
        let folded: Vec<u32> = record
            .role_names
            .iter()
            .filter(|(_, n)| n.eq_ignore_ascii_case(role))
            .map(|(i, _)| *i)
            .collect();
        match (exact, folded.as_slice()) {
            (Some((index, _)), _) => Some(*index),
            (None, [index]) => Some(*index),
            _ => {
                caller.say(&format!(
                    "{room} has no role named {role:?}; role {name} lists its roles"
                ));
                return;
            }
        }
    };
    let Some(index) = index else {
        caller.say(&format!("{role:?} is no role number"));
        return;
    };
    if index == 0 {
        caller.say(&format!(
            "role 0 is no participant's (room-policy-04 §3): remove takes {who} off the room"
        ));
        return;
    }
    if index == BANNED_ROLE_INDEX {
        caller.say(&format!(
            "role 1 is the ban (room-policy-04 §8.1.3), which also removes their devices: use \
             ban {name} {who}"
        ));
        return;
    }
    if !record.role_names.is_empty() && !record.role_names.contains_key(&index) {
        caller.say(&format!(
            "{room} has no role {index}; role {name} lists its roles"
        ));
        return;
    }
    match caller.store().change_role(&key, &user, index).await {
        Ok(Outcome::Queued) => caller.say(&format!(
            "not sent yet: giving {who} {} in {room} is queued and is sent when your provider \
             can be reached",
            shown(index)
        )),
        Ok(_) => caller.say(&format!(
            "{who} now has {} in {room} (room-policy-04 §8.1.3 canChangeUserRole). The other \
             members see it: a Commit changes their role",
            shown(index)
        )),
        Err(error) => caller.say(&failed(&error, &format!("giving {who} {}", shown(index)))),
    }
}
