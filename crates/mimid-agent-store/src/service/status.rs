//! `status` (INVENTED, NOT FROM SPEC; bead mimid-1wgh.138.6): what waits
//! in the agent's outbox, room by room, and which groups this device holds
//! out of sync or behind a gap, and how many of its KeyPackages the
//! provider holds, as last counted (bead mimid-1wgh.138.11). IRC's
//! `STATS a` ends with the same lines ([`crate::api::StoreApi::status`]).
//!
//! Both are what a user asks first when a message has not arrived, and
//! neither is in the records: the outbox and the out-of-sync marks are
//! the agent's. [`Store::backlog`] reads them without the agent's lock,
//! so the answer comes while a sync runs, as the agent last committed it.
//!
//! # Limitations
//!
//! - An entry's age is not known (the outbox keeps no time); the count of
//!   sends again in this run of the agent stands in for it
//!   ([`mimid_agent_core::backlog`]).
//! - At most [`MAX_STATUS_ROOMS`] rooms are named in each part; the rest
//!   are counted.

use mimid_agent_core::AgentError;
use mimid_agent_core::backlog::{Backlog, OutboxRoom};
use mimid_agent_core::with_causes;

use super::Caller;
use super::catalogue::label;
use crate::Store;

/// The most rooms one part of the answer names. INVENTED VALUE, NOT FROM
/// SPEC: enough for every room a user is in at once, and a bound on the
/// answer whatever the database holds.
pub const MAX_STATUS_ROOMS: usize = 64;

/// `status`: see the module documentation.
pub(super) fn status<C: Caller + Send>(caller: &mut C) {
    let read = caller.store().backlog();
    for line in lines(read, |uri| label(caller, uri)) {
        caller.say(&line);
    }
}

/// [`Store::backlog`] as the lines `status` answers, each room named by
/// its URI, for a front end that has no names of its own here
/// ([`crate::api::StoreApi::status`]).
#[must_use]
pub fn status_lines(store: &Store) -> Vec<String> {
    lines(store.backlog(), str::to_owned)
}

/// The lines of `read`, rooms named by `name`.
fn lines(read: Result<Backlog, AgentError>, mut name: impl FnMut(&str) -> String) -> Vec<String> {
    let backlog = match read {
        Ok(backlog) => backlog,
        Err(error) => {
            return vec![format!(
                "the outbox and the groups cannot be read: {}",
                with_causes(&error)
            )];
        }
    };
    let mut out = Vec::new();
    let entries: usize = backlog.outbox.iter().map(OutboxRoom::total).sum();
    if entries == 0 {
        out.push("outbox: empty, nothing waits to be sent".to_owned());
    } else {
        out.push(format!(
            "outbox: {entries} {} waiting in {} {}",
            plural(entries, "entry", "entries"),
            backlog.outbox.len(),
            plural(backlog.outbox.len(), "room", "rooms"),
        ));
    }
    for room in backlog.outbox.iter().take(MAX_STATUS_ROOMS) {
        out.push(format!("  {}: {}", name(&room.room), outbox_room(room)));
    }
    more(&mut out, backlog.outbox.len());
    if backlog.out_of_sync.is_empty() {
        out.push("out of sync: none".to_owned());
    } else {
        out.push(format!(
            "out of sync: {} {}, waiting as they are",
            backlog.out_of_sync.len(),
            plural(backlog.out_of_sync.len(), "group", "groups"),
        ));
    }
    for held in backlog.out_of_sync.iter().take(MAX_STATUS_ROOMS) {
        out.push(format!(
            "  {}: at epoch {}: {:?}",
            name(&held.room),
            held.epoch,
            held.reason
        ));
    }
    more(&mut out, backlog.out_of_sync.len());
    if backlog.gaps.is_empty() {
        out.push("behind a gap: none".to_owned());
    } else {
        out.push(format!(
            "behind a gap: {} {}, Commits missed, waiting to rejoin",
            backlog.gaps.len(),
            plural(backlog.gaps.len(), "room", "rooms"),
        ));
    }
    for room in backlog.gaps.iter().take(MAX_STATUS_ROOMS) {
        out.push(format!("  {}", name(room)));
    }
    more(&mut out, backlog.gaps.len());
    // Bead mimid-1wgh.138.11: the stock as last counted, without asking
    // the provider; `key-packages` asks.
    out.push(format!(
        "key packages: {} of this device's at the provider, as last counted; key-packages \
         counts again",
        backlog.key_packages
    ));
    out
}

/// One room's entries: each kind there is, then how often the oldest was
/// sent again and how long the provider holds the room back.
fn outbox_room(room: &OutboxRoom) -> String {
    let mut kinds = Vec::new();
    for (count, one, many) in [
        (room.messages, "message", "messages"),
        (room.commits, "Commit", "Commits"),
        (room.proposals, "set of proposals", "sets of proposals"),
        (room.external_commits, "external Commit", "external Commits"),
        (room.creates, "Room/create", "Room/creates"),
    ] {
        if count > 0 {
            kinds.push(format!("{count} {}", plural(count, one, many)));
        }
    }
    let mut text = kinds.join(", ");
    if room.sent_again > 0 {
        text.push_str(&format!(
            "; the oldest sent again {} {} since the agent started",
            room.sent_again,
            plural(
                usize::try_from(room.sent_again).unwrap_or(usize::MAX),
                "time",
                "times"
            )
        ));
    }
    if let Some(left) = room.not_before {
        text.push_str(&format!(
            "; the provider asked for nothing before {}s from now",
            left.as_secs().max(1)
        ));
    }
    text
}

/// The line that counts the rooms past [`MAX_STATUS_ROOMS`], if any.
fn more(out: &mut Vec<String>, total: usize) {
    if total > MAX_STATUS_ROOMS {
        out.push(format!("  and {} more", total - MAX_STATUS_ROOMS));
    }
}

fn plural<'a>(count: usize, one: &'a str, many: &'a str) -> &'a str {
    if count == 1 { one } else { many }
}
