//! Closing an abandoned room, by an operator (bead mimid-2pwx; decision
//! mimid-1wgh.374) or when idle (bead mimid-hehk.302). INVENTED, NOT
//! FROM SPEC: protocol-07 has no room deletion.
//!
//! A room whose pending proposals remove every member is abandoned: no
//! member is left to commit them (RFC 9420 §12.4), so it never changes
//! again ([`Observer::pending_removes_every_member`]).
//!
//! # An operator's close
//!
//! [`Hub::close_room`] marks such a room closed in the store and takes it
//! out of the hub:
//!
//! - every row of it is kept, for inspection;
//! - the hub does not hold it in memory and does not rebuild it at start,
//!   so every request for it gets [`HubError::NoSuchRoom`], or catchUp's
//!   `noSuchRoom`, the answers a room never hosted here gets;
//! - nothing new is enqueued for it, since only a hosted room enqueues;
//!   rows already in the fanout outbox are left to drain, because they
//!   carry events the hub accepted, which their destinations are owed and
//!   which catchUp no longer serves once the room is closed;
//! - its room ID is not created again ([`HubError::RoomExists`]), since
//!   its log is kept under it.
//!
//! A room with a member who could still commit is refused
//! ([`HubError::NotAbandoned`]) and left as it was.
//!
//! # An idle close
//!
//! [`Hub::close_idle_rooms`] closes every hosted room that has had no
//! event accepted for the retention window (the room's creation counts
//! as one) and that either is abandoned or has its creator as its only
//! member (Mark, 2026-12-12; bead mimid-hehk.302;
//! decision mimid-1wgh.374 as amended). The message sweep
//! ([`crate::retention::MessageSweeper::with_hub`]) runs it; with
//! unlimited retention nothing runs it. Kept:
//!
//! - a room whose GroupContext carries the self-room marker
//!   (`MIMID_SELF_ROOM`, docs/design/self-room.md §3.4): the user's
//!   self room is theirs alone by design and holds their settings, and
//!   a quiet week is no sign it was left (a reading for Mark, recorded
//!   in bead mimid-hehk.302);
//! - a room created before the hub recorded creators (migration 0035)
//!   that is not abandoned, since its creator is not known;
//! - a room whose only member is a user other than its creator.
//!
//! Each auto-closed room is logged as `room_closed_idle`.
//!
//! Unlike an operator's close, an idle close deletes every row of the
//! room and keeps only a small [`RoomTombstone`]
//! ([`crate::store::Store::tombstone_room`]): its snapshot, log,
//! pending proposals, fanout, the local follower projection and the
//! replay cache, so a CreateRoom loop does not grow the disk for good (bead mimid-hehk.335;
//! decision mimid-1wgh.374 as amended 2026-12-13). The tombstone keeps
//! the room ID from being created again ([`HubError::RoomExists`]); the
//! room has no state to summarize, is not listed by `mimid admin rooms`,
//! and every request for it is answered as for one not hosted here.
//!
//! [`RoomTombstone`]: crate::store::RoomTombstone
//! [`Observer::pending_removes_every_member`]: mimi_mls::observer::Observer::pending_removes_every_member

use std::time::Duration;

use mimi_protocol::component_id::MIMID_SELF_ROOM;

use super::registry::Held;
use super::{Hub, HubError};

impl Hub {
    /// Closes the abandoned room `room_id`: see the module documentation.
    /// Returns when it was closed, in milliseconds since the UNIX epoch by
    /// the hub's clock.
    ///
    /// # Errors
    ///
    /// [`HubError::NoSuchRoom`] if the room is not stored here,
    /// [`HubError::RoomClosed`] if it is closed already,
    /// [`HubError::NotAbandoned`] if a member is left who could commit,
    /// [`HubError::Mls`] if its pending proposals cannot be read, and
    /// [`HubError::Store`] if the store fails. Nothing changes on error.
    pub async fn close_room(&self, room_id: &str) -> Result<u64, HubError> {
        let _gate = self.gate.read().await;
        let mut held = match self.hold(room_id).await {
            Ok(held) => held,
            Err(HubError::NoSuchRoom) => {
                let closed = matches!(self.store.room_closed_at(room_id).await?, Some(Some(_)));
                let tombstoned = self.store.room_tombstone(room_id).await?.is_some();
                return Err(if closed || tombstoned {
                    HubError::RoomClosed
                } else {
                    HubError::NoSuchRoom
                });
            }
            Err(error) => return Err(error),
        };
        let room = held.room()?;
        let abandoned = room
            .observer
            .pending_removes_every_member(&room.mls_store)
            .map_err(HubError::Mls)?;
        if !abandoned {
            tracing::info!(
                name: "room_close_refused",
                room_id,
                epoch = room.observer.epoch(),
                "room not closed: a member is left who could commit"
            );
            return Err(HubError::NotAbandoned);
        }
        let epoch = room.observer.epoch();
        let at = self.close_held(room_id, held).await?;
        tracing::info!(
            name: "room_closed",
            room_id,
            epoch,
            closed_at = at,
            "room closed by the operator: it was abandoned; its rows are kept"
        );
        Ok(at)
    }

    /// Closes every hosted room that has had no event accepted for
    /// `idle` and that is abandoned or has only its creator as a member,
    /// except a self room (the module documentation; bead
    /// mimid-hehk.302). Returns how many it closed.
    ///
    /// Unlike [`Hub::close_room`], this deletes each room's rows and
    /// leaves only a tombstone for its ID (bead mimid-hehk.335).
    ///
    /// A room that fails here is logged and left as it was; the others
    /// go on.
    ///
    /// # Errors
    ///
    /// [`HubError::Store`] if the idle rooms cannot be read.
    pub async fn close_idle_rooms(&self, idle: Duration) -> Result<usize, HubError> {
        let idle_ms = u64::try_from(idle.as_millis()).unwrap_or(u64::MAX);
        // A window longer than the clock's reading has not passed yet.
        let Some(cutoff) = self.clock.now_ms().checked_sub(idle_ms) else {
            return Ok(0);
        };
        let mut closed = 0;
        for (room_id, creator) in self.store.idle_rooms(cutoff).await? {
            match self
                .close_if_idle(&room_id, creator.as_deref(), cutoff)
                .await
            {
                Ok(true) => closed += 1,
                // Closed or dropped since the store was read.
                Ok(false) | Err(HubError::NoSuchRoom) => {}
                Err(error) => tracing::warn!(
                    name: "room_close_idle_failed",
                    room_id,
                    error = &error as &dyn std::error::Error,
                    "idle room not closed; the next sweep tries again"
                ),
            }
        }
        Ok(closed)
    }

    /// Closes `room_id`, created by `creator` (`None` if not recorded),
    /// if it still has had no event since `cutoff` and is one
    /// [`Hub::close_idle_rooms`] closes, deleting its rows and leaving
    /// its tombstone. Returns whether it did.
    async fn close_if_idle(
        &self,
        room_id: &str,
        creator: Option<&[u8]>,
        cutoff: u64,
    ) -> Result<bool, HubError> {
        let _gate = self.gate.read().await;
        let mut held = self.hold(room_id).await?;
        let room = held.room()?;
        // An event since the store was read.
        if room.last_accepted_at > cutoff {
            return Ok(false);
        }
        // The user's self room: it holds their settings and is theirs
        // alone by design (docs/design/self-room.md §3.4).
        if room.observer.component(MIMID_SELF_ROOM).is_some() {
            return Ok(false);
        }
        let creator_alone = creator.is_some_and(|creator| {
            room.observer
                .members()
                .iter()
                .all(|(_, user)| user.as_slice() == creator)
        });
        let why = if creator_alone {
            "its creator is its only member"
        } else if room
            .observer
            .pending_removes_every_member(&room.mls_store)
            .map_err(HubError::Mls)?
        {
            "it is abandoned"
        } else {
            return Ok(false);
        };
        let epoch = room.observer.epoch();
        let at = self.delete_held(room_id, held).await?;
        tracing::info!(
            name: "room_closed_idle",
            room_id,
            epoch,
            closed_at = at,
            reason = why,
            "idle room closed: no event for the retention window; its rows are deleted, its ID tombstoned"
        );
        Ok(true)
    }

    /// Marks the held room `room_id` closed and takes it out of the hub.
    /// Returns when, by the hub's clock.
    async fn close_held(&self, room_id: &str, mut held: Held) -> Result<u64, HubError> {
        let at = self.clock.now_ms();
        if !self.store.close_room(room_id, at).await? {
            // The room is held and in the registry, so its row is there
            // and open; anything else is a store out of step with the hub.
            return Err(HubError::Store(crate::store::StoreError::Corrupt(
                "a hosted room is not open in the store",
            )));
        }
        held.take();
        self.rooms.remove(room_id, &held.slot);
        Ok(at)
    }

    /// Deletes every row of the held room `room_id`, leaves its
    /// tombstone, and takes it out of the hub (bead mimid-hehk.335).
    /// Returns when, by the hub's clock.
    async fn delete_held(&self, room_id: &str, mut held: Held) -> Result<u64, HubError> {
        let at = self.clock.now_ms();
        if !self.store.tombstone_room(room_id, at).await? {
            // The room is held and in the registry, so its row is there
            // and open; anything else is a store out of step with the hub.
            return Err(HubError::Store(crate::store::StoreError::Corrupt(
                "a hosted room is not open in the store",
            )));
        }
        held.take();
        self.rooms.remove(room_id, &held.slot);
        Ok(at)
    }
}
