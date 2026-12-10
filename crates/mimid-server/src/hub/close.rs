//! Operator close of an abandoned room (bead mimid-2pwx; decision
//! mimid-1wgh.374). INVENTED, NOT FROM SPEC: protocol-07 has no room
//! deletion.
//!
//! A room whose pending proposals remove every member is abandoned: no
//! member is left to commit them (RFC 9420 §12.4), so it never changes
//! again ([`Observer::pending_removes_every_member`]). Closing marks it
//! closed in the store and takes it out of the hub:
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
//! [`Observer::pending_removes_every_member`]: mimi_mls::observer::Observer::pending_removes_every_member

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
                return Err(match self.store.room_closed_at(room_id).await? {
                    Some(Some(_)) => HubError::RoomClosed,
                    _ => HubError::NoSuchRoom,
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
        tracing::info!(
            name: "room_closed",
            room_id,
            epoch,
            closed_at = at,
            "room closed by the operator: it was abandoned; its rows are kept"
        );
        Ok(at)
    }
}
