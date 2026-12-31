//! The read projection's queries of the follower log (bead
//! mimid-1wgh.11.3): [`Store::projection_chats`],
//! [`Store::projection_messages`] and the others named `projection_*`,
//! which `crate::stream::projection` turns into what a subscription
//! delivers.

use std::collections::BTreeMap;

use sqlx::SqliteConnection;

use super::{Store, StoreError, from_sql_int, to_sql_int};

// The read projection of the follower log (bead mimid-1wgh.11.3;
// plan of mimid-1wgh.12 §3 "Projection"). Every function reads in one
// transaction, so the cursor it returns matches the rows it returns.

/// The events of the follower log that the user bound to `?1` may see
/// (decision mimid-1wgh.7.7): those inside one of the user's memberships,
/// past or current, and a Welcome only if the user holds a claim on one of
/// its KeyPackageRefs (decision mimid-1wgh.12.17). `e` is the event.
macro_rules! visible {
    () => {
        "EXISTS (SELECT 1 FROM follower_member m \
           WHERE m.user_uri = ?1 AND m.room_id = e.room_id AND e.seq >= m.since_seq \
             AND (m.left_seq IS NULL OR e.seq < m.left_seq)) \
         AND (e.kind <> 'welcome' OR EXISTS ( \
           SELECT 1 FROM welcome_ref w JOIN key_package_claim k ON k.ref = w.key_package_ref \
           WHERE w.event_seq = e.seq AND k.user_uri = ?1))"
    };
}

/// Where a user's view of the follower log stands: the parts of the
/// state strings (plan of mimid-1wgh.12 §3 "State strings").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectionCursor {
    /// The highest seq the user may see, or 0.
    pub seq: u64,
    /// The user's highest `follower_member` id, or 0.
    pub member: u64,
    /// How many events of the rooms the user was ever in this provider
    /// will never serve (`follower_room.gone`; decisions mimid-1wgh.82,
    /// mimid-1wgh.83). A state with another count cannot be followed by
    /// `/changes`: what it knew may be gone, and `seq` may have gone
    /// back.
    ///
    /// Two things count here, because to a client they are one fact --
    /// events it will never see -- and both make `/changes`
    /// inexpressible:
    ///
    /// - an event deleted by retention, the original case;
    /// - a range of a room's fanout that catch-up cannot fill, one per
    ///   range, counted when the hub says it is older than it holds
    ///   (docs/design/mimi-catchup.md §5.1; decision
    ///   mimid-1wgh.37.104.8;
    ///   [`Store::mark_gap_unfillable`](super::Store::mark_gap_unfillable)).
    ///
    /// Only the count's CHANGING is read, never its magnitude, so it is
    /// a resync signal and not a number of anything.
    pub gone: u64,
}

/// A user's Chat for one room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatRow {
    /// The Chat id, a ULID.
    pub chat_id: String,
    /// The room's ID.
    pub room_id: String,
    /// The room's hub.
    pub hub_domain: String,
    /// When the Chat was made, milliseconds since the UNIX epoch.
    pub created_at: u64,
    /// Whether the user is a current member of the room and, if this
    /// provider hosts it, its local `room` row is open and it has no
    /// tombstone. A remote room has no local `room` row, so it stays
    /// bound while the membership is current.
    pub bound: bool,
    /// The leaving number of the user's latest leaving of the room, or 0
    /// (findings log F15).
    pub last_left: u64,
    /// The Chat's privateMetadata as stored JSON text, if it was ever
    /// written (draft-ietf-jmap-metadata-05 §2; decision mimid-1wgh.63).
    pub private_metadata: Option<String>,
    /// The sequence number of the latest privateMetadata write, or 0.
    pub metadata_modseq: u64,
}

/// What [`Store::update_chat_private_metadata`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MetadataUpdate<E> {
    /// The user has no Chat with that id.
    NotFound,
    /// The change refused the write; nothing was stored.
    Refused(E),
    /// The change left the value as it was.
    Unchanged,
    /// The new value was stored.
    Written,
}

/// One event of the follower log as a user sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageRow {
    /// The Message id, a ULID.
    pub message_id: String,
    /// The id of the user's Chat for the event's room.
    pub chat_id: String,
    /// The room's hub.
    pub hub_domain: String,
    /// Arrival time, milliseconds since the UNIX epoch.
    pub received_at: u64,
    /// The FanoutMessage `timestamp`.
    pub hub_timestamp: u64,
    /// SHA-256 of `bytes`.
    pub hash: [u8; 32],
    /// The FanoutMessage exactly as received.
    pub bytes: Vec<u8>,
}

/// What [`Store::projection_message_changes`] does when events were
/// deleted since its `since` cursor (bead mimid-hehk.235: this was a
/// `bool` named `past_deletions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDeletions {
    /// Refuse, with `None`. That is what a `/changes` needs: it would
    /// have to list the deleted ones as destroyed, and cannot.
    Refuse,
    /// List the new Messages and leave the deleted ones out. That suits
    /// a follower that has every Message up to `since` and needs only
    /// the new ones (the live stream's subscription).
    ListTheNewOnes,
}

/// What [`Store::projection_message_changes`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageChanges {
    /// The ids of the Messages that became visible, in seq order.
    pub created: Vec<String>,
    /// The cursor the client is at after `created`: the current one unless
    /// `has_more`.
    pub new_cursor: ProjectionCursor,
    /// Whether more changes follow `new_cursor`.
    pub has_more: bool,
}

type MessageTuple = (String, String, String, i64, i64, Vec<u8>, Vec<u8>);

fn message_row(
    (message_id, chat_id, hub_domain, received_at, hub_timestamp, hash, bytes): MessageTuple,
) -> Result<MessageRow, StoreError> {
    Ok(MessageRow {
        message_id,
        chat_id,
        hub_domain,
        received_at: from_sql_int(received_at)?,
        hub_timestamp: from_sql_int(hub_timestamp)?,
        hash: hash
            .try_into()
            .map_err(|_| StoreError::Corrupt("follower_event hash is not 32 bytes"))?,
        bytes,
    })
}

/// The start of a query for [`MessageTuple`]s of the user bound to `?1`.
macro_rules! message_columns {
    () => {
        "SELECT e.message_id, c.chat_id, r.hub_domain, e.received_at, e.hub_timestamp, e.hash, \
           e.bytes \
         FROM follower_event e \
         JOIN follower_chat c ON c.room_id = e.room_id AND c.user_uri = ?1 \
         JOIN follower_room r ON r.room_id = e.room_id "
    };
}

/// The events at or below seq `?2` that a membership of the user bound
/// to `?1` with an id above `?3` reveals, in seq order: the second set of
/// [`Store::projection_message_changes`]. The `room_id IN` term only
/// restates the `EXISTS`, so that SQLite reads the new memberships' rooms
/// through `follower_event_by_room` rather than every retained event of
/// the provider (bead mimid-hehk.2).
const REVEALED_BY_NEWER_MEMBERSHIPS: &str = concat!(
    "SELECT e.message_id FROM follower_event e \
     WHERE e.room_id IN (SELECT room_id FROM follower_member WHERE user_uri = ?1 AND id > ?3) \
       AND e.seq <= ?2 AND EXISTS (SELECT 1 FROM follower_member n \
       WHERE n.user_uri = ?1 AND n.room_id = e.room_id AND n.id > ?3 \
         AND e.seq >= n.since_seq AND (n.left_seq IS NULL OR e.seq < n.left_seq)) \
     AND ",
    visible!(),
    " ORDER BY e.seq"
);

/// The [`MessageTuple`]s of the user bound to `?1` after the Message ids
/// in the JSON object `?2`, keyed by Chat id, in seq order: in a Chat it
/// names, those whose id sorts after the one given; in any other, all.
///
/// Ids increase with seq across the whole log (decision
/// mimid-1wgh.12.31), so "id after `v`" is "seq after the seq of the
/// greatest stored id not after `v`", or after 0 if there is none. That
/// seq is one seek of `follower_event_message_id`, and the seq bound lets
/// SQLite read each room from it on through `follower_event_by_room`
/// rather than every Message of the account (bead mimid-hehk.4). It holds
/// for an id no longer stored, too, since it compares with what is.
const MESSAGES_AFTER: &str = concat!(
    message_columns!(),
    "WHERE e.seq > COALESCE((SELECT x.seq FROM follower_event x \
       WHERE x.message_id <= (SELECT a.value FROM json_each(?2) a WHERE a.key = c.chat_id) \
       ORDER BY x.message_id DESC LIMIT 1), 0) AND ",
    visible!(),
    " ORDER BY e.seq"
);

async fn cursor(
    conn: &mut SqliteConnection,
    user_uri: &str,
) -> Result<ProjectionCursor, StoreError> {
    let (seq, member, gone): (i64, i64, i64) = sqlx::query_as(concat!(
        "SELECT COALESCE((SELECT MAX(e.seq) FROM follower_event e \
           WHERE e.room_id IN (SELECT room_id FROM follower_member WHERE user_uri = ?1) AND ",
        visible!(),
        "), 0), COALESCE((SELECT MAX(id) FROM follower_member WHERE user_uri = ?1), 0), \
         COALESCE((SELECT SUM(r.gone) FROM follower_room r \
           WHERE r.room_id IN (SELECT room_id FROM follower_member WHERE user_uri = ?1)), 0)"
    ))
    .bind(user_uri)
    .fetch_one(conn)
    .await?;
    Ok(ProjectionCursor {
        seq: from_sql_int(seq)?,
        member: from_sql_int(member)?,
        gone: from_sql_int(gone)?,
    })
}

impl Store {
    /// `user_uri`'s cursor (see [`ProjectionCursor`]).
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlx`] if the query fails.
    pub async fn projection_cursor(&self, user_uri: &str) -> Result<ProjectionCursor, StoreError> {
        let mut conn = self.reader.acquire().await?;
        cursor(&mut conn, user_uri).await
    }

    /// Whether `user_uri` has a Chat for the room `room_id`: whether the
    /// user was ever a member of it. One lookup on the `follower_chat`
    /// unique index.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlx`] if the query fails.
    pub async fn has_chat(&self, user_uri: &str, room_id: &str) -> Result<bool, StoreError> {
        let mut conn = self.reader.acquire().await?;
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM follower_chat WHERE user_uri = ? AND room_id = ?)",
        )
        .bind(user_uri)
        .bind(room_id)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Whether `user_uri` has a Chat for the room `room_id` and is a
    /// current member of it: the Chat is bound. A Chat outlives a
    /// membership, so the `follower_chat` row alone is not enough; the
    /// `follower_member` row must have `left_at IS NULL`. A room this
    /// provider hosts is bound only while its `room` row is open
    /// (`closed_at IS NULL`) and it has no tombstone. A remote room has
    /// no local `room` row, so those checks do not unbind it.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlx`] if the query fails.
    pub async fn chat_bound(&self, user_uri: &str, room_id: &str) -> Result<bool, StoreError> {
        let mut conn = self.reader.acquire().await?;
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (\
                 SELECT 1 FROM follower_chat c \
                 JOIN follower_member m \
                   ON m.user_uri = c.user_uri AND m.room_id = c.room_id \
                  AND m.left_at IS NULL \
                 WHERE c.user_uri = ?1 AND c.room_id = ?2 \
                   AND NOT EXISTS (\
                       SELECT 1 FROM room closed \
                       WHERE closed.room_id = c.room_id \
                         AND closed.closed_at IS NOT NULL\
                   ) \
                   AND NOT EXISTS (\
                       SELECT 1 FROM room_tombstone t \
                       WHERE t.room_id = c.room_id\
                   )\
             )",
        )
        .bind(user_uri)
        .bind(room_id)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// `user_uri`'s cursor and every Chat of the user, by Chat id.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlx`] if a query fails, and [`StoreError::OutOfRange`]
    /// for a value the schema should have refused.
    pub async fn projection_chats(
        &self,
        user_uri: &str,
    ) -> Result<(ProjectionCursor, Vec<ChatRow>), StoreError> {
        type Row = (
            String,
            String,
            String,
            i64,
            bool,
            Option<i64>,
            Option<String>,
            Option<i64>,
        );
        let mut tx = self.reader.begin().await?;
        let at = cursor(&mut tx, user_uri).await?;
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT c.chat_id, c.room_id, r.hub_domain, c.created_at, \
               EXISTS (SELECT 1 FROM follower_member n \
                 WHERE n.user_uri = ?1 AND n.room_id = c.room_id AND n.left_at IS NULL) \
               AND NOT EXISTS (SELECT 1 FROM room closed \
                 WHERE closed.room_id = c.room_id AND closed.closed_at IS NOT NULL) \
               AND NOT EXISTS (SELECT 1 FROM room_tombstone t \
                 WHERE t.room_id = c.room_id), \
               (SELECT MAX(n.left_mod) FROM follower_member n \
                 WHERE n.user_uri = ?1 AND n.room_id = c.room_id), \
               m.value, m.modseq \
             FROM follower_chat c JOIN follower_room r ON r.room_id = c.room_id \
             LEFT JOIN chat_private_metadata m ON m.chat_id = c.chat_id \
             WHERE c.user_uri = ?1 ORDER BY c.chat_id",
        )
        .bind(user_uri)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let chats = rows
            .into_iter()
            .map(
                |(
                    chat_id,
                    room_id,
                    hub_domain,
                    created_at,
                    bound,
                    last_left,
                    private_metadata,
                    modseq,
                )| {
                    Ok(ChatRow {
                        chat_id,
                        room_id,
                        hub_domain,
                        created_at: from_sql_int(created_at)?,
                        bound,
                        last_left: last_left.map(from_sql_int).transpose()?.unwrap_or(0),
                        private_metadata,
                        metadata_modseq: modseq.map(from_sql_int).transpose()?.unwrap_or(0),
                    })
                },
            )
            .collect::<Result<_, StoreError>>()?;
        Ok((at, chats))
    }

    /// Changes the privateMetadata of `user_uri`'s Chat `chat_id`
    /// (draft-ietf-jmap-metadata-05 §2; decision mimid-1wgh.63) in one
    /// write transaction: `change` gets the stored JSON text (`None` for a
    /// Chat never written) and returns the new text, or `None` to leave it
    /// as it is. Each write takes the next sequence number over every
    /// Chat, which [`ChatRow::metadata_modseq`] reports.
    ///
    /// The caller checks that the new text is a JSON object; the schema
    /// refuses anything else.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlx`] if a query fails.
    pub async fn update_chat_private_metadata<E>(
        &self,
        user_uri: &str,
        chat_id: &str,
        change: impl FnOnce(Option<&str>) -> Result<Option<String>, E>,
    ) -> Result<MetadataUpdate<E>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let found: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT c.chat_id, m.value FROM follower_chat c \
             LEFT JOIN chat_private_metadata m ON m.chat_id = c.chat_id \
             WHERE c.user_uri = ? AND c.chat_id = ?",
        )
        .bind(user_uri)
        .bind(chat_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((_, stored)) = found else {
            return Ok(MetadataUpdate::NotFound);
        };
        let value = match change(stored.as_deref()) {
            Err(error) => return Ok(MetadataUpdate::Refused(error)),
            Ok(None) => return Ok(MetadataUpdate::Unchanged),
            Ok(Some(value)) => value,
        };
        sqlx::query(
            "INSERT INTO chat_private_metadata (chat_id, value, modseq) \
             VALUES (?1, ?2, (SELECT COALESCE(MAX(modseq), 0) + 1 FROM chat_private_metadata)) \
             ON CONFLICT (chat_id) DO UPDATE SET value = excluded.value, modseq = excluded.modseq",
        )
        .bind(chat_id)
        .bind(value)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(MetadataUpdate::Written)
    }

    /// `user_uri`'s cursor and the Messages the user may see among `ids`,
    /// in seq order; ids of other or unknown Messages are left out.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlx`] if a query fails, and [`StoreError::Corrupt`]
    /// or [`StoreError::OutOfRange`] for a row the schema should have
    /// refused.
    pub async fn projection_messages(
        &self,
        user_uri: &str,
        ids: &[String],
    ) -> Result<(ProjectionCursor, Vec<MessageRow>), StoreError> {
        let ids =
            serde_json::to_string(ids).map_err(|_| StoreError::Corrupt("ids do not serialize"))?;
        self.messages_query(
            user_uri,
            concat!(
                message_columns!(),
                "WHERE e.message_id IN (SELECT value FROM json_each(?2)) AND ",
                visible!(),
                " ORDER BY e.seq"
            ),
            ids,
        )
        .await
    }

    /// `user_uri`'s cursor and every Message the user may see, in seq
    /// order, except in a Chat named in `after` (Chat id to Message id)
    /// those whose id does not sort after the one given: the replay of a
    /// live-stream `Subscribe` without `since` (docs/design/binary-live-stream.md
    /// §6.2; findings log F12). Only the rows past `after` are read.
    ///
    /// # Errors
    ///
    /// As [`Store::projection_messages`].
    pub async fn projection_messages_after(
        &self,
        user_uri: &str,
        after: &BTreeMap<String, String>,
    ) -> Result<(ProjectionCursor, Vec<MessageRow>), StoreError> {
        let after = serde_json::to_string(after)
            .map_err(|_| StoreError::Corrupt("after does not serialize"))?;
        self.messages_query(user_uri, MESSAGES_AFTER, after).await
    }

    /// The cursor and the rows of `query`, binding `user_uri` to `?1` and
    /// `json` to `?2`, in one transaction.
    async fn messages_query(
        &self,
        user_uri: &str,
        query: &'static str,
        json: String,
    ) -> Result<(ProjectionCursor, Vec<MessageRow>), StoreError> {
        let mut tx = self.reader.begin().await?;
        let at = cursor(&mut tx, user_uri).await?;
        // ponytail: one fetch_all, so a replay's rows are all in memory
        // before the first is sent; bounded now by what the client lacks,
        // not by the account's history. Paging by seq would need each page
        // read against the first page's cursor.
        let rows: Vec<MessageTuple> = sqlx::query_as(query)
            .bind(user_uri)
            .bind(json)
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        let messages = rows
            .into_iter()
            .map(message_row)
            .collect::<Result<_, StoreError>>()?;
        Ok((at, messages))
    }

    /// The ids of the Messages `user_uri` may see in the room `room_id`
    /// whose FanoutMessage carries the MLSMessage with SHA-256
    /// `message_hash`: the user's own accepted message or handshake as
    /// stored (docs/design/binary-live-stream.md §8.5, §8.6;
    /// findings log F18). A room stores one such Message at most (decision
    /// mimid-1wgh.7.30), so there is at most one id.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlx`] if the query fails.
    pub async fn projection_accepted_ids(
        &self,
        user_uri: &str,
        room_id: &str,
        message_hash: &[u8; 32],
    ) -> Result<Vec<String>, StoreError> {
        Ok(sqlx::query_scalar(concat!(
            "SELECT e.message_id FROM follower_event e \
             WHERE e.room_id = ?2 AND e.message_hash = ?3 AND ",
            visible!(),
            " ORDER BY e.seq"
        ))
        .bind(user_uri)
        .bind(room_id)
        .bind(&message_hash[..])
        .fetch_all(&self.reader)
        .await?)
    }

    /// The Messages that became visible to `user_uri` since `since`, at
    /// most `max_changes` of them (plan of mimid-1wgh.12 §3 "State
    /// strings"): every visible event with a seq above `since.seq`, and
    /// every visible event of a membership with an id above
    /// `since.member`. The second set is needed because a relayed join's
    /// membership starts at a seq taken before the request was sent, so it
    /// can reveal events at or below `since.seq`.
    ///
    /// Returns `None` if the changes cannot be calculated: `since` is ahead
    /// of the current cursor, events were deleted since (its `gone`
    /// differs; decision mimid-1wgh.83), or the second set alone exceeds
    /// `max_changes`.
    ///
    /// `on_deletions` says what a deletion since `since` does.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlx`] if a query fails, and
    /// [`StoreError::OutOfRange`] if `since` does not fit SQLite.
    pub async fn projection_message_changes(
        &self,
        user_uri: &str,
        since: ProjectionCursor,
        max_changes: Option<u64>,
        on_deletions: OnDeletions,
    ) -> Result<Option<MessageChanges>, StoreError> {
        let past_deletions = on_deletions == OnDeletions::ListTheNewOnes;
        let mut tx = self.reader.begin().await?;
        let mut current = cursor(&mut tx, user_uri).await?;
        let deleted = since.gone != current.gone;
        if since.member > current.member
            || since.gone > current.gone
            || (deleted && !past_deletions)
            || (!deleted && since.seq > current.seq)
        {
            return Ok(None);
        }
        // A deletion may have taken the newest events: the follower's
        // cursor never goes back.
        current.seq = current.seq.max(since.seq);
        // With no newer membership there is nothing for the query to find,
        // and it is the usual case of a live follow (bead mimid-hehk.2).
        let mut created: Vec<String> = if since.member == current.member {
            Vec::new()
        } else {
            sqlx::query_scalar(REVEALED_BY_NEWER_MEMBERSHIPS)
                .bind(user_uri)
                .bind(to_sql_int(since.seq)?)
                .bind(to_sql_int(since.member)?)
                .fetch_all(&mut *tx)
                .await?
        };
        let room = match max_changes {
            Some(max) => match max.checked_sub(created.len() as u64) {
                Some(room) => Some(room),
                None => return Ok(None),
            },
            None => None,
        };
        // One more than there is room for tells whether more follow.
        let fetch = room.map_or(-1, |room| i64::try_from(room).unwrap_or(i64::MAX - 1) + 1);
        let later: Vec<(String, i64)> = sqlx::query_as(concat!(
            "SELECT e.message_id, e.seq FROM follower_event e \
             WHERE e.room_id IN (SELECT room_id FROM follower_member WHERE user_uri = ?1) \
               AND e.seq > ?2 AND ",
            visible!(),
            " ORDER BY e.seq LIMIT ?3"
        ))
        .bind(user_uri)
        .bind(to_sql_int(since.seq)?)
        .bind(fetch)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let has_more = room.is_some_and(|room| later.len() as u64 > room);
        let mut new_cursor = current;
        if has_more {
            let room = room
                .and_then(|room| usize::try_from(room).ok())
                .unwrap_or(0);
            new_cursor.seq = match room.checked_sub(1).and_then(|last| later.get(last)) {
                Some((_, seq)) => from_sql_int(*seq)?,
                None => since.seq,
            };
            created.extend(later.into_iter().take(room).map(|(id, _)| id));
        } else {
            created.extend(later.into_iter().map(|(id, _)| id));
        }
        Ok(Some(MessageChanges {
            created,
            new_cursor,
            has_more,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Domain;

    /// The query for memberships newer than the client's position reads
    /// only their rooms' events, by `follower_event_by_room`, not the
    /// whole follower log by seq (bead mimid-hehk.2). Oracle: SQLite's own
    /// query plan.
    #[tokio::test]
    async fn newer_memberships_read_only_their_rooms() {
        let dir = tempfile::tempdir().unwrap();
        let domain = Domain::try_from("a.example".to_owned()).unwrap();
        let store = Store::open(&dir.path().join("mimid.sqlite"), &domain)
            .await
            .unwrap();
        let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {REVEALED_BY_NEWER_MEMBERSHIPS}"
        )))
        .fetch_all(&store.reader)
        .await
        .unwrap();
        store.close().await;
        let details: Vec<&str> = plan.iter().map(|(.., detail)| detail.as_str()).collect();
        assert!(
            details
                .iter()
                .any(|d| d.starts_with("SEARCH e USING INDEX follower_event_by_room")),
            "{details:#?}"
        );
        assert!(
            !details
                .iter()
                .any(|d| d.starts_with("SEARCH e USING INTEGER PRIMARY KEY")
                    || d.starts_with("SCAN e")),
            "{details:#?}"
        );
    }

    /// A replay with `after` reads each room of the account from the seq
    /// past the id given for its Chat, by a range of
    /// `follower_event_by_room`, the bound found by a seek of
    /// `follower_event_message_id`; not every Message of the account
    /// (bead mimid-hehk.4). Oracle: SQLite's own query plan.
    #[tokio::test]
    async fn a_replay_after_reads_only_the_rows_past_it() {
        let dir = tempfile::tempdir().unwrap();
        let domain = Domain::try_from("a.example".to_owned()).unwrap();
        let store = Store::open(&dir.path().join("mimid.sqlite"), &domain)
            .await
            .unwrap();
        let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {MESSAGES_AFTER}"
        )))
        .fetch_all(&store.reader)
        .await
        .unwrap();
        store.close().await;
        let details: Vec<&str> = plan.iter().map(|(.., detail)| detail.as_str()).collect();
        assert!(
            details.contains(&"SEARCH e USING INDEX follower_event_by_room (room_id=? AND seq>?)"),
            "{details:#?}"
        );
        assert!(
            details
                .iter()
                .any(|d| d.starts_with("SEARCH x USING") && d.contains("follower_event_message_id")),
            "{details:#?}"
        );
        assert!(
            !details
                .iter()
                .any(|d| d.starts_with("SCAN e") || d.starts_with("SCAN x")),
            "{details:#?}"
        );
    }
}
