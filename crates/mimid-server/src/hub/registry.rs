//! The hub's rooms, each behind a lock of its own (bead mimid-1wgh.6.85),
//! replacing one lock over all of them (decision mimid-1wgh.6.7).
//!
//! Rooms are independent in MLS and in protocol-07's ordering: the first
//! valid Commit of an epoch wins in hub order, which is per room. So each
//! [`RoomSlot`] has its own `tokio::sync::Mutex`, held by a request for
//! the whole of its work on the room, its store write included, and by
//! nothing else. Decision mimid-1wgh.6.7's property is kept per room: a
//! room's in-memory state and its stored snapshot change together under
//! its lock, so no request sees one without the other.
//!
//! The map from room ID to slot is a `std::sync::Mutex`, held only to
//! look a room up, add one or take one out, never across an await.
//!
//! # What one room needs of the others
//!
//! A few rules look across rooms: a fixed-membership room's participant
//! set must be unique among the hub's fixed-membership rooms, a
//! parent-dependent room's participants must be a subset of its parent's,
//! and a user leaving a parent is proposed out of its children
//! (room-policy-04 §5; decisions mimid-1wgh.89, mimid-1wgh.110,
//! mimid-1wgh.111). For those, each map entry keeps the room's
//! [`RoomFacts`]: its group ID and what its policy and participant list
//! say. A request never holds two rooms' locks; it reads the other rooms'
//! facts from the map. An accepted Commit checks the cross-room rules
//! against the facts and publishes its room's new facts in one hold of
//! the map's lock, before its store write, so two rooms' Commits that
//! the rules relate are ordered by that lock: the second sees the first.
//! A store write that then fails puts the facts back as the rebuilt room
//! has them; another room may have been refused for facts that were
//! never stored meanwhile, which costs that room a retry.
//!
//! # The gate
//!
//! [`super::Hub::admin_statement`] rebuilds every room from the database,
//! so it needs every room still. Each request holds the hub's gate for
//! reading while it holds a room; the statement holds it for writing. A
//! request never takes the gate twice: a request that leads to another
//! (a parent's Commit proposing a removal from its child, an operator's
//! removal) lets go of the first before it starts the second, since a
//! writer waiting between the two would otherwise wait forever.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use mimi_mls::observer::Observer;
use tokio::sync::OwnedMutexGuard;

use super::state::room_state;
use super::{HubError, Room};

/// A hosted room's slot.
#[derive(Default)]
pub(super) struct RoomSlot {
    /// The room, `None` while it is being created and after it could not
    /// be rebuilt (decision mimid-1wgh.6.58): a request that finds `None`
    /// answers [`HubError::NoSuchRoom`].
    room: Arc<tokio::sync::Mutex<Option<Room>>>,
    /// The requests holding or waiting for `room` that count against the
    /// room's admission limit ([`super::Hub::hold_for_write`]).
    queued: AtomicUsize,
}

/// What the cross-room rules need of a room (see the module
/// documentation), as of its last accepted Commit.
#[derive(Debug, Clone, Default)]
pub(super) struct RoomFacts {
    /// The MLS group ID, unique among hosted rooms.
    pub(super) group_id: Vec<u8>,
    /// Whether the room's policy state decodes; a room whose state does
    /// not is never a parent, a child or a fixed-membership room here, as
    /// when the rules read its Observer.
    pub(super) usable: bool,
    /// The room has no `base_room_policy` (decision mimid-1wgh.52).
    pub(super) open: bool,
    pub(super) fixed_membership: bool,
    pub(super) parent_dependent: bool,
    /// The `parent_room` of a parent-dependent room.
    pub(super) parent_room: Option<String>,
    /// The participant list's users.
    pub(super) participants: BTreeSet<Vec<u8>>,
}

impl RoomFacts {
    /// The facts of the room `room_id` as `observer` holds it.
    pub(super) fn of(observer: &Observer, room_id: &str) -> Self {
        let mut facts = Self {
            group_id: observer.group_id().to_vec(),
            ..Self::default()
        };
        if let Ok(state) = room_state(observer, room_id) {
            facts.usable = true;
            facts.open = state.open;
            facts.fixed_membership = bool::from(state.base.fixed_membership);
            facts.parent_dependent = bool::from(state.base.parent_dependant);
            facts.parent_room = state
                .base
                .parent_room
                .first()
                .map(|parent| parent.as_str().to_owned());
            facts.participants = state
                .participants
                .participants
                .iter()
                .map(|pair| pair.user.clone())
                .collect();
        }
        facts
    }

    /// The participant set of a fixed-membership room that counts for
    /// room-policy-04 §5's uniqueness rule: not open and not
    /// parent-dependent (decision mimid-1wgh.110).
    pub(super) fn fixed_set(&self) -> Option<&BTreeSet<Vec<u8>>> {
        (self.usable && !self.open && self.fixed_membership && !self.parent_dependent)
            .then_some(&self.participants)
    }
}

/// One entry of the map.
pub(super) struct Entry {
    pub(super) slot: Arc<RoomSlot>,
    pub(super) facts: RoomFacts,
}

/// The map from room ID to slot and facts.
#[derive(Default)]
pub(super) struct Registry(Mutex<BTreeMap<String, Entry>>);

impl Registry {
    /// A registry holding `rooms`, each ready.
    pub(super) fn with(rooms: BTreeMap<String, Room>) -> Self {
        Self(Mutex::new(entries(rooms)))
    }

    /// The map, for a short hold that never spans an await. A panic
    /// while it was held leaves it as the panicking code left it, which
    /// every change here keeps consistent: each is one insert, removal or
    /// replacement.
    pub(super) fn map(&self) -> MutexGuard<'_, BTreeMap<String, Entry>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces every room with `rooms`.
    pub(super) fn replace(&self, rooms: BTreeMap<String, Room>) -> usize {
        let mut map = self.map();
        *map = entries(rooms);
        map.len()
    }

    /// The slot of `room_id`, if it is hosted.
    pub(super) fn slot(&self, room_id: &str) -> Option<Arc<RoomSlot>> {
        self.map().get(room_id).map(|entry| Arc::clone(&entry.slot))
    }

    /// Every room's ID and slot, in room ID order.
    pub(super) fn slots(&self) -> Vec<(String, Arc<RoomSlot>)> {
        self.map()
            .iter()
            .map(|(id, entry)| (id.clone(), Arc::clone(&entry.slot)))
            .collect()
    }

    /// Adds `room_id` with an empty slot and `facts`, for a room being
    /// created: a request for it answers [`HubError::NoSuchRoom`] until
    /// the creator fills the slot, and a second creation of it is refused.
    pub(super) fn reserve(&self, room_id: &str, facts: RoomFacts) -> Arc<RoomSlot> {
        let slot = Arc::new(RoomSlot::default());
        self.map().insert(
            room_id.to_owned(),
            Entry {
                slot: Arc::clone(&slot),
                facts,
            },
        );
        slot
    }

    /// Sets the facts of `room_id`, if `slot` is still its slot.
    pub(super) fn set_facts(&self, room_id: &str, slot: &Arc<RoomSlot>, facts: RoomFacts) {
        if let Some(entry) = self.map().get_mut(room_id)
            && Arc::ptr_eq(&entry.slot, slot)
        {
            entry.facts = facts;
        }
    }

    /// Takes `room_id` out, if `slot` is still its slot.
    pub(super) fn remove(&self, room_id: &str, slot: &Arc<RoomSlot>) {
        let mut map = self.map();
        if map
            .get(room_id)
            .is_some_and(|entry| Arc::ptr_eq(&entry.slot, slot))
        {
            map.remove(room_id);
        }
    }
}

fn entries(rooms: BTreeMap<String, Room>) -> BTreeMap<String, Entry> {
    rooms
        .into_iter()
        .map(|(room_id, room)| {
            let facts = RoomFacts::of(&room.observer, &room_id);
            let slot = Arc::new(RoomSlot {
                room: Arc::new(tokio::sync::Mutex::new(Some(room))),
                queued: AtomicUsize::new(0),
            });
            (room_id, Entry { slot, facts })
        })
        .collect()
}

/// A request's hold on one room: the room's lock and, for a write, its
/// place in the room's admission count.
pub(super) struct Held {
    pub(super) slot: Arc<RoomSlot>,
    guard: OwnedMutexGuard<Option<Room>>,
    counted: bool,
}

impl Held {
    /// Waits for `slot`'s lock. With `counted`, the hold counts against
    /// the room's admission limit until it is dropped; the caller has
    /// already counted it.
    pub(super) async fn lock(slot: Arc<RoomSlot>, counted: bool) -> Self {
        let guard = Arc::clone(&slot.room).lock_owned().await;
        Self {
            slot,
            guard,
            counted,
        }
    }

    /// The room, or [`HubError::NoSuchRoom`] if it is being created or
    /// was dropped.
    pub(super) fn room(&mut self) -> Result<&mut Room, HubError> {
        self.guard.as_mut().ok_or(HubError::NoSuchRoom)
    }

    /// The room, read only.
    pub(super) fn get(&self) -> Result<&Room, HubError> {
        self.guard.as_ref().ok_or(HubError::NoSuchRoom)
    }

    /// Puts `room` in the slot.
    pub(super) fn fill(&mut self, room: Room) {
        *self.guard = Some(room);
    }

    /// Takes the room out of the slot, leaving `None`.
    pub(super) fn take(&mut self) -> Option<Room> {
        self.guard.take()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.counted {
            self.slot.queued.fetch_sub(1, Ordering::AcqRel);
        }
    }
}
