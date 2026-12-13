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

use std::collections::{BTreeMap, BTreeSet, HashSet};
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
    /// The writes waiting for `room`, and how long they wait
    /// ([`super::Hub::hold_for_write`]; `crate::admission`).
    pub(super) queue: crate::admission::Queue,
    /// The SHA-256 of each submitMessage request whose write is queued
    /// for the store but not yet committed ([`Uncommitted`]; bead
    /// mimid-1wgh.6.94).
    uncommitted: Mutex<HashSet<[u8; 32]>>,
}

impl RoomSlot {
    fn uncommitted(&self) -> MutexGuard<'_, HashSet<[u8; 32]>> {
        self.uncommitted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a submitMessage request with SHA-256 `hash` has its write
    /// queued and not yet committed. Read under the room's lock, before
    /// the request log: a write is marked before its room's lock is let
    /// go and unmarked only once its commit is known, so a request that
    /// finds neither the mark nor the log entry has no copy in flight.
    pub(super) fn is_uncommitted(&self, hash: &[u8; 32]) -> bool {
        self.uncommitted().contains(hash)
    }
}

/// The mark of one submitMessage write queued and not yet committed,
/// removed when this is dropped. Its holder drops it once the write's
/// commit or failure is known, whether or not the request that sent the
/// write is still there to answer (bead mimid-1wgh.6.94).
pub(super) struct Uncommitted {
    slot: Arc<RoomSlot>,
    hash: [u8; 32],
}

impl Uncommitted {
    /// Marks `hash` as uncommitted in `slot`. The caller holds the room's
    /// lock.
    pub(super) fn mark(slot: &Arc<RoomSlot>, hash: [u8; 32]) -> Self {
        slot.uncommitted().insert(hash);
        Self {
            slot: Arc::clone(slot),
            hash,
        }
    }
}

impl Drop for Uncommitted {
    fn drop(&mut self) {
        self.slot.uncommitted().remove(&self.hash);
    }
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
    /// The users the group's leaves name, whatever the policy state: what
    /// [`super::Hub::create_room`] counts an account's rooms by (bead
    /// mimid-hehk.302).
    pub(super) members: BTreeSet<Vec<u8>>,
}

impl RoomFacts {
    /// The facts of the room `room_id` as `observer` holds it.
    pub(super) fn of(observer: &Observer, room_id: &str) -> Self {
        let mut facts = Self {
            group_id: observer.group_id().to_vec(),
            members: observer
                .members()
                .into_iter()
                .map(|(_, user)| user)
                .collect(),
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

/// How many hosted rooms in `map` have `user` as their only member, and
/// how many have `user` and someone else (bead mimid-hehk.302).
///
/// ponytail: a scan of every room on each `CreateRoom`, under the map's
/// lock; a per-user count kept as facts change is the upgrade if a hub
/// hosts enough rooms for the scan to show.
pub(super) fn rooms_of(map: &BTreeMap<String, Entry>, user: &[u8]) -> (usize, usize) {
    map.values()
        .map(|entry| &entry.facts.members)
        .filter(|members| members.contains(user))
        .fold((0, 0), |(alone, shared), members| {
            if members.len() == 1 {
                (alone + 1, shared)
            } else {
                (alone, shared + 1)
            }
        })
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
                ..RoomSlot::default()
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
}

impl Held {
    /// Waits for `slot`'s lock.
    pub(super) async fn lock(slot: Arc<RoomSlot>) -> Self {
        let guard = Arc::clone(&slot.room).lock_owned().await;
        Self { slot, guard }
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
