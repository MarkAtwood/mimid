//! The `room` table: one snapshot per hosted room.

use super::{Store, StoreError, from_sql_int, to_sql_int};

/// What remains of a room the idle sweep closed: its ID and when
/// (bead mimid-hehk.335; decision mimid-1wgh.374 as amended
/// 2026-12-13). Every other row of the room is deleted, so there is no
/// state to rebuild.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomTombstone {
    /// The full room URI.
    pub room_id: String,
    /// When the idle sweep closed it, milliseconds since the UNIX epoch.
    pub closed_at: u64,
}

/// A hosted room's snapshot: what its Observer is rebuilt from at startup
/// (decision mimid-1wgh.6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomSnapshot {
    /// The full room URI (decision mimid-1wgh.5.18).
    pub room_id: String,
    /// The MLS group ID.
    pub group_id: Vec<u8>,
    /// The current epoch.
    pub epoch: u64,
    /// The current epoch's GroupInfo, a TLS-encoded MLSMessage without a
    /// ratchet_tree extension.
    pub group_info: Vec<u8>,
    /// The current epoch's TLS-encoded ratchet tree.
    pub ratchet_tree: Vec<u8>,
    /// Creation time, milliseconds since the UNIX epoch.
    pub created_at: u64,
}

impl Store {
    /// Inserts a new room, created by the user `creator` (the
    /// BasicCredential identity of its one leaf; bead mimid-hehk.302).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `epoch` or `created_at`
    /// exceeds `i64::MAX`, and [`StoreError::Sqlx`] if the insert fails,
    /// including when the room ID or group ID is already stored.
    pub async fn insert_room(&self, room: &RoomSnapshot, creator: &[u8]) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO room \
             (room_id, group_id, epoch, group_info, ratchet_tree, created_at, creator) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&room.room_id)
        .bind(&room.group_id)
        .bind(to_sql_int(room.epoch)?)
        .bind(&room.group_info)
        .bind(&room.ratchet_tree)
        .bind(to_sql_int(room.created_at)?)
        .bind(creator)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Every hosted room with no activity since `cutoff`: created at or
    /// before it, and no event accepted in it after it
    /// (`last_accepted_at`, which retention does not lower). Each comes
    /// with its creator, `None` for a room created before the hub kept
    /// one (bead mimid-hehk.302). Ordered by room ID.
    ///
    /// ponytail: a scan of the `room` table, run once a sweep interval;
    /// an index on the activity time is the upgrade if a hub hosts
    /// enough rooms for the scan to show.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `cutoff` exceeds `i64::MAX`,
    /// and [`StoreError::Sqlx`] if the query fails.
    pub async fn idle_rooms(
        &self,
        cutoff: u64,
    ) -> Result<Vec<(String, Option<Vec<u8>>)>, StoreError> {
        let cutoff = to_sql_int(cutoff)?;
        Ok(sqlx::query_as(
            "SELECT room_id, creator FROM room \
             WHERE closed_at IS NULL AND created_at <= ? AND last_accepted_at <= ? \
             ORDER BY room_id",
        )
        .bind(cutoff)
        .bind(cutoff)
        .fetch_all(&self.reader)
        .await?)
    }

    /// Returns the snapshot of every room the hub hosts, ordered by room
    /// ID. A closed room is left out ([`Store::closed_rooms`]; decision
    /// mimid-1wgh.374).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::OutOfRange`] if a stored integer is negative.
    pub async fn rooms(&self) -> Result<Vec<RoomSnapshot>, StoreError> {
        let rows: Vec<RoomRow> = sqlx::query_as(
            "SELECT room_id, group_id, epoch, group_info, ratchet_tree, created_at \
             FROM room WHERE closed_at IS NULL ORDER BY room_id",
        )
        .fetch_all(&self.reader)
        .await?;
        rows.into_iter().map(RoomRow::into_snapshot).collect()
    }

    /// Returns every closed room's snapshot with when it was closed, in
    /// milliseconds since the UNIX epoch, ordered by room ID (decision
    /// mimid-1wgh.374). A room the idle sweep closed has no snapshot:
    /// only its tombstone ([`Store::room_tombstone`]) remains
    /// (bead mimid-hehk.335).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::OutOfRange`] if a stored integer is negative.
    pub async fn closed_rooms(&self) -> Result<Vec<(RoomSnapshot, u64)>, StoreError> {
        let rows: Vec<ClosedRoomRow> = sqlx::query_as(
            "SELECT room_id, group_id, epoch, group_info, ratchet_tree, created_at, closed_at \
             FROM room WHERE closed_at IS NOT NULL ORDER BY room_id",
        )
        .fetch_all(&self.reader)
        .await?;
        rows.into_iter()
            .map(|row| {
                let closed_at = from_sql_int(row.closed_at)?;
                let snapshot = RoomRow {
                    room_id: row.room_id,
                    group_id: row.group_id,
                    epoch: row.epoch,
                    group_info: row.group_info,
                    ratchet_tree: row.ratchet_tree,
                    created_at: row.created_at,
                }
                .into_snapshot()?;
                Ok((snapshot, closed_at))
            })
            .collect()
    }

    /// When the room `room_id` was closed: `None` if it is not stored,
    /// `Some(None)` if the hub hosts it, and `Some(Some(at))` if it was
    /// closed at `at` (decision mimid-1wgh.374).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::OutOfRange`] if a stored integer is negative.
    pub async fn room_closed_at(&self, room_id: &str) -> Result<Option<Option<u64>>, StoreError> {
        let row: Option<(Option<i64>,)> =
            sqlx::query_as("SELECT closed_at FROM room WHERE room_id = ?")
                .bind(room_id)
                .fetch_optional(&self.reader)
                .await?;
        row.map(|(at,)| at.map(from_sql_int).transpose())
            .transpose()
    }

    /// Marks the room `room_id` closed at `at`, keeping every row of it
    /// (decision mimid-1wgh.374). Returns whether it was: `false` if the
    /// room is not stored or is closed already.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `at` exceeds `i64::MAX`, and
    /// [`StoreError::Sqlx`] if the update fails.
    pub async fn close_room(&self, room_id: &str, at: u64) -> Result<bool, StoreError> {
        let done =
            sqlx::query("UPDATE room SET closed_at = ? WHERE room_id = ? AND closed_at IS NULL")
                .bind(to_sql_int(at)?)
                .bind(room_id)
                .execute(&self.pool)
                .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Deletes every row of the open room `room_id` and leaves a
    /// [`RoomTombstone`], so that its ID cannot be created again
    /// (bead mimid-hehk.335; decision mimid-1wgh.374 as amended
    /// 2026-12-13). Returns whether it was: `false` if the room is not
    /// stored or is closed already.
    ///
    /// The idle close uses this rather than [`Store::close_room`], which
    /// keeps the rows for inspection. The rows go: the snapshot
    /// (`room`), its log (`room_event`, and with it `room_fanout` through
    /// the trigger of migration 0021), the `pending_proposal` and
    /// `outbox` rows, the local follower projection of the room
    /// (`follower_room`, `follower_event` and its `welcome_ref` rows,
    /// `follower_member`, `follower_chat` and its
    /// `chat_private_metadata`), and the `accepted_request` replay cache.
    /// Consent entries and KeyPackage claims are not the room's rows: they
    /// belong to the users and keys they name, and a claim still protects
    /// a one-time KeyPackage after the room is gone.
    ///
    /// Everything is one transaction, so a failure leaves the room as it
    /// was.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `at` exceeds `i64::MAX`, and
    /// [`StoreError::Sqlx`] if a query fails.
    pub async fn tombstone_room(&self, room_id: &str, at: u64) -> Result<bool, StoreError> {
        let at = to_sql_int(at)?;
        let mut tx = self.pool.begin().await?;
        let open: Option<(i64,)> =
            sqlx::query_as("SELECT 1 FROM room WHERE room_id = ? AND closed_at IS NULL")
                .bind(room_id)
                .fetch_optional(&mut *tx)
                .await?;
        if open.is_none() {
            return Ok(false);
        }
        // The local projection of the room for this provider's users.
        // chat_private_metadata references follower_chat, and
        // follower_chat and follower_member reference follower_room.
        sqlx::query(
            "DELETE FROM chat_private_metadata WHERE chat_id IN (SELECT chat_id FROM follower_chat WHERE room_id = ?)",
        )
        .bind(room_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM follower_chat WHERE room_id = ?")
            .bind(room_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM follower_member WHERE room_id = ?")
            .bind(room_id)
            .execute(&mut *tx)
            .await?;
        // Its BEFORE DELETE trigger takes welcome_ref with it.
        sqlx::query("DELETE FROM follower_event WHERE room_id = ?")
            .bind(room_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM follower_room WHERE room_id = ?")
            .bind(room_id)
            .execute(&mut *tx)
            .await?;
        // The hub's rows. room_event's trigger takes the matching
        // room_fanout rows; the direct delete also takes fanout whose
        // event retention already deleted.
        sqlx::query("DELETE FROM room_fanout WHERE room_id = ?")
            .bind(room_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM room_event WHERE room_id = ?")
            .bind(room_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM pending_proposal WHERE room_id = ?")
            .bind(room_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM outbox WHERE room_id = ?")
            .bind(room_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM accepted_request WHERE room_id = ?")
            .bind(room_id)
            .execute(&mut *tx)
            .await?;
        let deleted = sqlx::query("DELETE FROM room WHERE room_id = ? AND closed_at IS NULL")
            .bind(room_id)
            .execute(&mut *tx)
            .await?;
        if deleted.rows_affected() != 1 {
            // The row was read open above and nothing else writes in
            // this transaction.
            return Err(StoreError::Corrupt("an open room did not delete"));
        }
        sqlx::query("INSERT INTO room_tombstone (room_id, closed_at) VALUES (?, ?)")
            .bind(room_id)
            .bind(at)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// The tombstone of `room_id`, if the idle sweep closed it
    /// (bead mimid-hehk.335).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::OutOfRange`] if a stored integer is negative.
    pub async fn room_tombstone(&self, room_id: &str) -> Result<Option<RoomTombstone>, StoreError> {
        let row: Option<(String, i64)> =
            sqlx::query_as("SELECT room_id, closed_at FROM room_tombstone WHERE room_id = ?")
                .bind(room_id)
                .fetch_optional(&self.reader)
                .await?;
        row.map(|(room_id, closed_at)| {
            Ok(RoomTombstone {
                room_id,
                closed_at: from_sql_int(closed_at)?,
            })
        })
        .transpose()
    }

    /// Returns the snapshot of the room `room_id`, if it is stored, closed
    /// or not.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::OutOfRange`] if a stored integer is negative.
    pub async fn room(&self, room_id: &str) -> Result<Option<RoomSnapshot>, StoreError> {
        let row: Option<RoomRow> = sqlx::query_as(
            "SELECT room_id, group_id, epoch, group_info, ratchet_tree, created_at \
             FROM room WHERE room_id = ?",
        )
        .bind(room_id)
        .fetch_optional(&self.reader)
        .await?;
        row.map(RoomRow::into_snapshot).transpose()
    }

    /// The creator recorded for the room `room_id`: `None` if there is no
    /// such room, and `Some(None)` for a room created before the hub kept
    /// its creator (migration 0035). The creator is the user URI's octets
    /// the room's one leaf names (bead mimid-hehk.269).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn room_creator(&self, room_id: &str) -> Result<Option<Option<Vec<u8>>>, StoreError> {
        let row: Option<(Option<Vec<u8>>,)> =
            sqlx::query_as("SELECT creator FROM room WHERE room_id = ?")
                .bind(room_id)
                .fetch_optional(&self.reader)
                .await?;
        Ok(row.map(|(creator,)| creator))
    }
}

/// A closed `room` row as SQLite returns it.
#[derive(sqlx::FromRow)]
struct ClosedRoomRow {
    room_id: String,
    group_id: Vec<u8>,
    epoch: i64,
    group_info: Vec<u8>,
    ratchet_tree: Vec<u8>,
    created_at: i64,
    closed_at: i64,
}

/// A `room` row as SQLite returns it.
#[derive(sqlx::FromRow)]
struct RoomRow {
    room_id: String,
    group_id: Vec<u8>,
    epoch: i64,
    group_info: Vec<u8>,
    ratchet_tree: Vec<u8>,
    created_at: i64,
}

impl RoomRow {
    fn into_snapshot(self) -> Result<RoomSnapshot, StoreError> {
        Ok(RoomSnapshot {
            room_id: self.room_id,
            group_id: self.group_id,
            epoch: from_sql_int(self.epoch)?,
            group_info: self.group_info,
            ratchet_tree: self.ratchet_tree,
            created_at: from_sql_int(self.created_at)?,
        })
    }
}
