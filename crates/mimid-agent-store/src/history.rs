//! A room's history, a page at a time (docs/design/agent-frontends.md
//! §7.31; epic mimid-qqtk): for IRCv3 `draft/chathistory` and Matrix
//! `/messages`, which ask for the messages before or after a point.
//!
//! History is in hub order: by the hub's acceptance time
//! ([`Message::accepted_at`]), then by the store's sequence number
//! ([`Message::seq`]), which orders messages the hub accepted in the same
//! millisecond as they were stored. A notice is at the time it was made.
//! A page holds what a front end may show: a message deleted here (its
//! record gone, or [`crate::record::Deletion`] not for all) is left out,
//! and so is one whose expiry has come ([`crate::expiry::deadline`]) but
//! that the store has not deleted yet, and so is a send the hub has not
//! accepted ([`crate::record::Delivery`]). A retracted message stays, as the
//! placeholder front ends show for it.
//!
//! # Limitations
//!
//! - A page is read from the records in memory, through the index of the
//!   room's messages in hub order ([`State::messages_in`]): it costs the
//!   page, and the messages next to it that are not shown, rather than
//!   every message the store holds.
//! - The hub's time orders messages across rooms and providers only as
//!   well as the hub's clock; within one room it is the hub's order.

use std::ops::Bound;

use crate::action::ActionError;
use crate::record::{Key, Message};
use crate::state::State;
use crate::store::Store;

/// The most messages one page holds; a larger limit is cut to it.
/// INVENTED, NOT FROM SPEC.
pub const MAX_HISTORY_PAGE: usize = 1000;

/// Where a page of history starts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Point {
    /// Before the first message, or after the last: with
    /// [`Direction::Before`] the newest messages, with
    /// [`Direction::After`] the oldest.
    Edge,
    /// A message of the room, by key; the page does not hold it.
    Message(Key),
    /// A time in milliseconds since the UNIX epoch: the page holds
    /// messages accepted strictly before it, or at or after it.
    Time(u64),
}

/// Which way a page goes from its [`Point`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Direction {
    /// Older messages.
    Before,
    /// Newer messages.
    After,
}

/// A page of history.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Page {
    /// The messages, oldest first, whichever the direction.
    pub messages: Vec<Message>,
    /// Whether there are more beyond the page, in its direction.
    pub more: bool,
}

impl Store {
    /// At most `limit` (cut to [`MAX_HISTORY_PAGE`]) messages of room
    /// `room`, or of the system Chat by its key, in hub order, from
    /// `point` going `direction` (see the module documentation). A page
    /// after a [`Point::Message`] starts with the message after it, and
    /// one before ends with the message before it.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::NoSuchMessage`] for
    /// a [`Point::Message`] that is not a message of the room shown in
    /// history.
    pub fn history(
        &self,
        room: &str,
        point: &Point,
        direction: Direction,
        limit: usize,
    ) -> Result<Page, ActionError> {
        page(
            &self.state(),
            room,
            point,
            direction,
            limit,
            crate::sync::now_ms(),
        )
    }
}

/// [`Store::history`] over `state`, as of `now` in milliseconds since
/// the UNIX epoch: the same page from any copy of the records, such as
/// the mirror a front end outside the agent's process keeps
/// (mimid-frontend-client).
///
/// # Errors
///
/// Those of [`Store::history`].
pub fn page(
    state: &State,
    room: &str,
    point: &Point,
    direction: Direction,
    limit: usize,
    now: u64,
) -> Result<Page, ActionError> {
    let limit = limit.min(MAX_HISTORY_PAGE);
    // The system Chat has a history too, though it is no room (bead
    // mimid-7n7n.28, step 2).
    let record = state.rooms().get(room);
    if record.is_none() && !state.is_system_chat(room) {
        return Err(ActionError::NoSuchRoom(room.to_owned()));
    }
    // What a front end may show (see the module documentation).
    let shown = |m: &Message| {
        !m.deleted.is_some_and(|d| !d.for_all)
            // A send still queued has no place in hub order yet (bead
            // mimid-7n7n.19).
            && m.delivery.is_delivered()
            && crate::expiry::deadline(m, record, &state.user).is_none_or(|at| at > now)
    };
    // Where the point falls in hub order, as a bound on the page: a page
    // after a Point::Message starts with the message after it, and one
    // before ends with the message before it, while a Point::Time is held
    // by the page after it and not by the page before it.
    let bound = match point {
        Point::Edge => None,
        Point::Message(key) => {
            let at = state
                .messages()
                .get(key)
                .filter(|m| m.room == room && shown(m))
                .ok_or_else(|| ActionError::NoSuchMessage(key.clone()))?;
            Some(Bound::Excluded((at.accepted_at, at.seq)))
        }
        Point::Time(t) => Some(match direction {
            Direction::Before => Bound::Excluded((*t, 0)),
            Direction::After => Bound::Included((*t, 0)),
        }),
    };
    let range = match (direction, bound) {
        (Direction::Before, Some(bound)) => (Bound::Unbounded, bound),
        (Direction::After, Some(bound)) => (bound, Bound::Unbounded),
        (_, None) => (Bound::Unbounded, Bound::Unbounded),
    };
    // One past the page says whether there is more beyond it.
    let wanted = limit.saturating_add(1);
    let messages = state.messages_in(room, range);
    let mut found: Vec<Message> = match direction {
        Direction::Before => messages
            .rev()
            .filter(|m| shown(m))
            .take(wanted)
            .cloned()
            .collect(),
        Direction::After => messages
            .filter(|m| shown(m))
            .take(wanted)
            .cloned()
            .collect(),
    };
    let more = found.len() > limit;
    if more {
        found.pop();
    }
    if direction == Direction::Before {
        found.reverse();
    }
    Ok(Page {
        messages: found,
        more,
    })
}
