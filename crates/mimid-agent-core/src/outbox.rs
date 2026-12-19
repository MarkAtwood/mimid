//! The outbox: what this agent is sending, from before it leaves until
//! the provider's answer is handled (docs/design/agent-frontends.md §3
//! step 10, §7.19), kept in the `outbox` table of the agent's database
//! (`mimid.sqlite`, [`crate::DATABASE_FILE`]).
//!
//! Sending consumes MLS secrets as receiving does: an application message
//! is encrypted with a ratchet generation that cannot be used again, a
//! Commit is pending in the group until it is merged, proposals are
//! stored in the group for a later Commit, and an external Commit makes
//! the group. MLS cannot decrypt the sender's own messages, so the stored
//! copy the provider keeps of one cannot give the sender its plaintext
//! back. So the agent writes the MLSMessage (or the UpdateRequest of a
//! Commit or of proposals) as it will send it, with what it must record
//! once the hub has it (the plaintext of a message, what a Commit
//! removes, that a room is being left, the room an external Commit
//! joins), in the transaction that encrypts it or writes OpenMLS's state.
//! Then it sends. On the provider's answer, one transaction ends the
//! entry: a message's plaintext goes to the journal as this user's own
//! message, a Commit is merged and its events journaled, a leave marks
//! the room as being left, an external Commit's room is joined, or a
//! refused one is dropped (a refused Commit cleared, the group of a
//! refused external Commit deleted, and this device's stored proposals
//! of a refused proposals entry removed unless another entry still
//! waits on them; bead mimid-hehk.167). A refusal is the hub's, or any
//! method error of the provider's but `serverFail`, `serverUnavailable`,
//! `rateLimited` and `unauthorized` (decision mimid-1wgh.349; bead
//! mimid-xqh1; [`crate::AgentError::request_outcome`]). An entry still
//! here at the next sync, after a crash, a lost answer, `serverFail`,
//! `serverUnavailable`, `rateLimited` or `unauthorized` (which a sync
//! with a working credential gets past), is sent again with the same
//! bytes, never encrypted or built again (which would use a ratchet
//! generation twice or skip one, or put a second leaf of this device in
//! the group): the provider answers a request its hub already accepted
//! with the earlier answer (docs/design/binary-live-stream.md §5.7, §8.5,
//! §8.6; findings log F11) and the ids of the stored copies
//! (findings log F18). One that cannot be sent then holds back only its
//! own room: that room's later entries, and the Messages of its Chat,
//! which may need the epoch its Commit makes, wait for a later sync,
//! while every other room goes on (decision mimid-1wgh.349). So does a
//! message or set of proposals made while an entry of its room waits: it
//! is written behind that entry and not sent then (the caller is told it
//! is queued, [`crate::AgentError::HeldBehind`]), and goes after it, so
//! the room's peers see the user's actions in the order made (decision
//! mimid-1wgh.349 as amended for bead mimid-hehk.314). Such a message is
//! not encrypted until its turn: its entry holds the plaintext
//! (`content`) and no `wire`, and the sync that sends the earlier entry
//! encrypts it then, in the epoch an accepted Commit has made by then
//! (bead mimid-hehk.185). It has never been sent, so that encryption
//! cannot use a ratchet generation twice; an entry with `wire` is one
//! that may have been, and is sent again only with the same bytes. One
//! the hub accepted that the agent then cannot end (the group refuses
//! to merge it, or is gone) is given up, its room's group marked out of
//! sync, and the sync goes on (bead mimid-hehk.130). A Commit of this
//! device's is then resynced by the agent itself after a backoff, with no
//! Problem unless that resync keeps failing (bead mimid-hehk.272). A room whose
//! entry was answered `rateLimited` with a `retryAfter` the stream did not
//! wait out itself is held so until that has passed: its entries are not
//! sent before (docs/design/binary-live-stream.md §5.6; bead mimid-xqh1).
//! Nor is a new Commit built for a room while an entry of the room waits:
//! it would go ahead of the waiting one, and a Commit of this device that
//! the hub accepted with its answer lost is still pending in the group,
//! which holds only one (bead mimid-hehk.90).
//!
//! # Limitations
//!
//! - A provider that does not answer a repeated request from its record
//!   sends it to the hub again: a message then reaches the other members
//!   twice (their MLS refuses the second copy), and a Commit gets
//!   `wrongEpoch`, which drops it here although the hub has it; the group
//!   is then out of step until the Commit's stored copy arrives, which the
//!   agent skips as its own. mimid-server keeps its record for 30 days
//!   (`ACCEPTED_RETENTION_MS`).
//! - A held entry is sent again at every sync, paced only by the sync
//!   loop, by the stream's own wait on `rateLimited`, and by a
//!   `retryAfter` it gave up on; it waits no longer for having been held
//!   before. That `retryAfter`'s not-before is kept in memory only: after
//!   a restart the entry goes at the first sync, and a provider still
//!   limiting answers `rateLimited` again. While a room is held, the
//!   position read up to stays before its Messages, so each sync opens a
//!   new connection and reads again what followed, skipping what it
//!   handled already.
//! - A message queued behind an earlier entry of its room is encrypted
//!   only when its turn comes, so its bytes are not fixed until then. If
//!   the group cannot encrypt it yet (its own proposals wait for a
//!   Commit, say), it holds its room, and the Messages of its Chat, until
//!   a later sync can (bead mimid-hehk.185).
//! - An accepted entry given up because the agent cannot end it leaves its
//!   room out of sync until [`crate::Agent::resync`] rejoins it, though
//!   the hub applied the change. For a Commit of this device's the agent
//!   tries that resync itself, one minute after the mark and then with a
//!   backoff that doubles to a day; the user is told
//!   ([`crate::Event::Problem`]) only when a try fails, once for the run
//!   of failures, not at the mark (bead mimid-hehk.272). The failure
//!   count and the next try are in memory; the mark that the room is one
//!   of these is in the state, so a restart starts the one-minute wait
//!   again. Marks made by an earlier version, and marks for an external
//!   Commit's entry, keep the refusal path of decision mimid-1wgh.368
//!   and wait for the user.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::users::tenant::Db;

/// What an outbox entry sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// An application message: Room/send of an MLSMessage.
    Message,
    /// A Commit of this device: Room/update of an UpdateRequest.
    Commit,
    /// Proposals of this device (a leave, a credential Update):
    /// Room/update of an UpdateRequest carrying them.
    Proposals,
    /// The external Commit by which this device joins a room
    /// (decision mimid-1wgh.61): Room/update of an UpdateRequest.
    ExternalCommit,
}

impl Kind {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Commit => "commit",
            Self::Proposals => "proposals",
            Self::ExternalCommit => "external_commit",
        }
    }

    fn from_sql(text: &str) -> Option<Self> {
        match text {
            "message" => Some(Self::Message),
            "commit" => Some(Self::Commit),
            "proposals" => Some(Self::Proposals),
            "external_commit" => Some(Self::ExternalCommit),
            _ => None,
        }
    }
}

/// What the agent records once the hub has accepted proposals or an
/// external Commit, besides the ids of their stored copies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "finish")]
pub(crate) enum Finish {
    /// The room is being left (protocol-07 §3.5); with `alone`, the user
    /// was its last participant, and it is left at once.
    Leave {
        /// No other participant is left to commit the leave.
        alone: bool,
    },
    /// Every client of this user is being removed from the room, the user
    /// staying a participant (room-policy-04 §5, §8.1.2
    /// `canRemoveOwnClient`; [`crate::Agent::remove_own_clients`]). As
    /// [`Finish::Leave`] with `alone` false once accepted: another user's
    /// client commits it.
    RemoveOwnClients,
    /// This client alone is being removed from the room, the user staying
    /// a participant on another device of theirs that accepted it
    /// (room-policy-04 §8.1.2 `canRemoveOwnClient`; a declined invite,
    /// bead mimid-1wgh.138.25). As [`Finish::RemoveOwnClients`] once
    /// accepted, save that the record of the user's acceptance stands and
    /// no unplug is recorded.
    RemoveThisClient,
    /// The room is joined; its group, which the external Commit made and
    /// OpenMLS keeps, has this ID (hex).
    Join {
        /// The MLS group ID, hex.
        group_id: String,
        /// The join is the user's request of the room
        /// ([`crate::Agent::join_open`]), so its acceptance is reported
        /// with [`crate::Event::JoinOpenAccepted`] (bead
        /// mimid-7n7n.41.20). Absent, and false, in entries of every other
        /// external join and in those written before it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        requested: bool,
    },
}

/// One entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pending {
    /// Its number, in the order the entries were made.
    pub id: i64,
    /// The room URI.
    pub room: String,
    /// What it sends.
    pub kind: Kind,
    /// The bytes sent: the MLSMessage of a message, the UpdateRequest of
    /// a Commit, exactly as the first attempt sent them. Empty only for a
    /// message queued behind an earlier entry before it was encrypted
    /// (bead mimid-hehk.185): its plaintext is `content`, and it is
    /// encrypted, and these bytes written, when its turn comes.
    pub wire: Vec<u8>,
    /// A message's mimi-content, as encrypted; for a deferred message,
    /// the plaintext to encrypt when its turn comes.
    pub content: Option<Vec<u8>>,
    /// The users a Commit removes for lacking AppDataUpdate
    /// ([`crate::Event::RemovedWithoutAppDataUpdate`]).
    pub removed: Vec<String>,
    /// What to record once proposals or an external Commit are accepted.
    pub finish: Option<Finish>,
}

impl Pending {
    /// Whether this is a message waiting to be encrypted at its turn:
    /// one queued behind an earlier entry of its room (bead
    /// mimid-hehk.185). Every other entry carries `wire`, the bytes to
    /// send again.
    pub(crate) fn is_deferred(&self) -> bool {
        self.kind == Kind::Message && self.wire.is_empty()
    }
}

/// The table, part of the agent's schema ([`crate::SCHEMA_VERSION`] 5).
/// `silent` is 1 for a message sent with Room/send `silent`. An entry's
/// `id` is numbered across users and never reused; `user_id` comes first
/// in a unique index beside it (bead mimid-vc8m.3).
pub(crate) const SCHEMA: &str = "
CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     user_id INTEGER NOT NULL REFERENCES users(id),
                     room TEXT NOT NULL,
                     kind TEXT NOT NULL
                         CHECK (kind IN ('message', 'commit', 'proposals', 'external_commit')),
                     wire BLOB NOT NULL,
                     content BLOB,
                     removed TEXT NOT NULL,
                     finish TEXT,
                     silent INTEGER NOT NULL DEFAULT 0 CHECK (silent IN (0, 1)));
CREATE UNIQUE INDEX outbox_user_id ON outbox (user_id, id);
";

/// Adds an entry of `db`'s user inside the caller's transaction; returns
/// its number.
pub(crate) fn insert(
    db: Db<'_>,
    room: &str,
    kind: Kind,
    wire: &[u8],
    content: Option<&[u8]>,
    removed: &[String],
    finish: Option<&Finish>,
) -> rusqlite::Result<i64> {
    let (connection, user) = (db.connection(), db.user());
    let removed = to_text(&removed)?;
    let finish = finish.map(to_text).transpose()?;
    connection.execute(
        "INSERT INTO outbox (user_id, room, kind, wire, content, removed, finish)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![user, room, kind.as_sql(), wire, content, removed, finish],
    )?;
    Ok(connection.last_insert_rowid())
}

fn to_text<T: Serialize + ?Sized>(value: &T) -> rusqlite::Result<String> {
    serde_json::to_string(value).map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))
}

/// Marks message entry `id` to be sent with Room/send `silent`, inside
/// the caller's transaction, so a send again after a crash is silent too.
pub(crate) fn mark_silent(db: Db<'_>, id: i64) -> rusqlite::Result<()> {
    let (connection, user) = (db.connection(), db.user());
    connection.execute(
        "UPDATE outbox SET silent = 1 WHERE user_id = ?1 AND id = ?2",
        params![user, id],
    )?;
    Ok(())
}

/// Records what a message queued behind an earlier entry of its room
/// was encrypted to when its turn came (bead mimid-hehk.185): its
/// `wire`, written in the transaction that encrypted it, before it is
/// sent. An entry with `wire` set is sent again with those same bytes,
/// as any other.
pub(crate) fn set_wire(db: Db<'_>, id: i64, wire: &[u8]) -> rusqlite::Result<()> {
    let (connection, user) = (db.connection(), db.user());
    connection.execute(
        "UPDATE outbox SET wire = ?3 WHERE user_id = ?1 AND id = ?2",
        params![user, id, wire],
    )?;
    Ok(())
}

/// Whether entry `id` is sent `silent` ([`mark_silent`]); `false` for one
/// that is gone.
pub(crate) fn is_silent(db: Db<'_>, id: i64) -> rusqlite::Result<bool> {
    let (connection, user) = (db.connection(), db.user());
    Ok(connection
        .query_row(
            "SELECT silent FROM outbox WHERE user_id = ?1 AND id = ?2",
            params![user, id],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        == Some(1))
}

/// Removes entry `id`, inside the caller's transaction.
pub(crate) fn remove(db: Db<'_>, id: i64) -> rusqlite::Result<()> {
    let (connection, user) = (db.connection(), db.user());
    connection.execute(
        "DELETE FROM outbox WHERE user_id = ?1 AND id = ?2",
        params![user, id],
    )?;
    Ok(())
}

/// Removes every entry of `room`, inside the caller's transaction.
///
/// A room this device has left has no group to send them in, and no answer
/// of its outbox is meaningful any more (bead mimid-hehk.272).
pub(crate) fn remove_room(db: Db<'_>, room: &str) -> rusqlite::Result<()> {
    let (connection, user) = (db.connection(), db.user());
    connection.execute(
        "DELETE FROM outbox WHERE user_id = ?1 AND room = ?2",
        params![user, room],
    )?;
    Ok(())
}

/// Entry `id`, if it is still there.
pub(crate) fn get(db: Db<'_>, id: i64) -> rusqlite::Result<Option<Pending>> {
    let (connection, user) = (db.connection(), db.user());
    connection
        .query_row(
            "SELECT id, room, kind, wire, content, removed, finish FROM outbox
             WHERE user_id = ?1 AND id = ?2",
            params![user, id],
            row,
        )
        .optional()?
        .transpose()
}

/// Every entry, oldest first.
pub(crate) fn all(db: Db<'_>) -> rusqlite::Result<Vec<Pending>> {
    let (connection, user) = (db.connection(), db.user());
    let mut select = connection.prepare(
        "SELECT id, room, kind, wire, content, removed, finish FROM outbox
         WHERE user_id = ?1 ORDER BY id",
    )?;
    let rows = select.query_map([user], row)?;
    rows.map(|row| row.and_then(|entry| entry)).collect()
}

/// Every entry's number, room and kind, oldest first, without its bytes
/// ([`crate::backlog`]).
pub(crate) fn summary(db: Db<'_>) -> rusqlite::Result<Vec<(i64, String, Kind)>> {
    let (connection, user) = (db.connection(), db.user());
    let mut select =
        connection.prepare("SELECT id, room, kind FROM outbox WHERE user_id = ?1 ORDER BY id")?;
    let rows = select.query_map([user], |row| {
        let kind: String = row.get(2)?;
        let kind = Kind::from_sql(&kind).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                "outbox kind".into(),
            )
        })?;
        Ok((row.get(0)?, row.get(1)?, kind))
    })?;
    rows.collect()
}

type Row = rusqlite::Result<Pending>;

fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    let kind: String = row.get(2)?;
    let removed: String = row.get(5)?;
    let finish: Option<String> = row.get(6)?;
    let bad = |what: &str| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("outbox {what}").into(),
        )
    };
    Ok(Ok(Pending {
        id: row.get(0)?,
        room: row.get(1)?,
        kind: match Kind::from_sql(&kind) {
            Some(kind) => kind,
            None => return Ok(Err(bad("kind"))),
        },
        wire: row.get(3)?,
        content: row.get(4)?,
        removed: match serde_json::from_str(&removed) {
            Ok(removed) => removed,
            Err(_) => return Ok(Err(bad("removed"))),
        },
        finish: match finish.as_deref().map(serde_json::from_str).transpose() {
            Ok(finish) => finish,
            Err(_) => return Ok(Err(bad("finish"))),
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entries of every kind come back as written, oldest first, and a
    /// removed one is gone.
    /// A join's `finish` text, written by hand: an entry written before
    /// bead mimid-7n7n.41.20 has no `requested` and reads as false, and
    /// each form encodes back to the same text.
    #[test]
    fn join_finish_text() {
        let before = r#"{"finish":"join","group_id":"00ff"}"#;
        let read: Finish = serde_json::from_str(before).unwrap();
        assert_eq!(
            read,
            Finish::Join {
                group_id: "00ff".to_owned(),
                requested: false,
            }
        );
        assert_eq!(to_text(&read).unwrap(), before);
        let requested = r#"{"finish":"join","group_id":"00ff","requested":true}"#;
        let read: Finish = serde_json::from_str(requested).unwrap();
        assert_eq!(
            read,
            Finish::Join {
                group_id: "00ff".to_owned(),
                requested: true,
            }
        );
        assert_eq!(to_text(&read).unwrap(), requested);
    }

    #[test]
    fn entries_come_back_in_order_until_removed() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        let user = crate::users::add(&connection, "mimi://a.example/u/one", "t").unwrap();
        let other = crate::users::add(&connection, "mimi://a.example/u/two", "t").unwrap();
        // Another user's entry, which none of the calls below sees.
        insert(
            other.on(&connection),
            "mimi://a.example/r/one",
            Kind::Message,
            b"other",
            None,
            &[],
            None,
        )
        .unwrap();
        let first = insert(
            user.on(&connection),
            "mimi://a.example/r/one",
            Kind::Message,
            b"wire-1",
            Some(b"content"),
            &[],
            None,
        )
        .unwrap();
        let second = insert(
            user.on(&connection),
            "mimi://a.example/r/two",
            Kind::Commit,
            b"wire-2",
            None,
            &["mimi://a.example/u/bob".to_owned()],
            None,
        )
        .unwrap();
        let leave = Finish::Leave { alone: true };
        let third = insert(
            user.on(&connection),
            "mimi://a.example/r/one",
            Kind::Proposals,
            b"wire-3",
            None,
            &[],
            Some(&leave),
        )
        .unwrap();
        let join = Finish::Join {
            group_id: "00ff".to_owned(),
            requested: false,
        };
        let fourth = insert(
            user.on(&connection),
            "mimi://a.example/r/three",
            Kind::ExternalCommit,
            b"wire-4",
            None,
            &[],
            Some(&join),
        )
        .unwrap();
        let entries = all(user.on(&connection)).unwrap();
        assert_eq!(
            entries,
            [
                Pending {
                    id: first,
                    room: "mimi://a.example/r/one".to_owned(),
                    kind: Kind::Message,
                    wire: b"wire-1".to_vec(),
                    content: Some(b"content".to_vec()),
                    removed: Vec::new(),
                    finish: None,
                },
                Pending {
                    id: second,
                    room: "mimi://a.example/r/two".to_owned(),
                    kind: Kind::Commit,
                    wire: b"wire-2".to_vec(),
                    content: None,
                    removed: vec!["mimi://a.example/u/bob".to_owned()],
                    finish: None,
                },
                Pending {
                    id: third,
                    room: "mimi://a.example/r/one".to_owned(),
                    kind: Kind::Proposals,
                    wire: b"wire-3".to_vec(),
                    content: None,
                    removed: Vec::new(),
                    finish: Some(leave),
                },
                Pending {
                    id: fourth,
                    room: "mimi://a.example/r/three".to_owned(),
                    kind: Kind::ExternalCommit,
                    wire: b"wire-4".to_vec(),
                    content: None,
                    removed: Vec::new(),
                    finish: Some(join),
                },
            ]
        );
        assert_eq!(
            get(user.on(&connection), second).unwrap(),
            Some(entries[1].clone())
        );
        remove(user.on(&connection), first).unwrap();
        assert_eq!(all(user.on(&connection)).unwrap(), entries[1..]);
        assert_eq!(get(user.on(&connection), first).unwrap(), None);
    }

    /// The stored form of a removal of this user's clients, which a
    /// later version must still read (bead mimid-1wgh.138.2).
    #[test]
    fn a_removal_of_own_clients_is_stored_by_name() {
        let text = serde_json::to_string(&Finish::RemoveOwnClients).unwrap();
        assert_eq!(text, r#"{"finish":"remove_own_clients"}"#);
        let back: Finish = serde_json::from_str(&text).unwrap();
        assert_eq!(back, Finish::RemoveOwnClients);
    }

    /// The stored form of a removal of this client alone (bead
    /// mimid-1wgh.138.25), which a later version must still read.
    #[test]
    fn a_removal_of_this_client_is_stored_by_name() {
        let text = serde_json::to_string(&Finish::RemoveThisClient).unwrap();
        assert_eq!(text, r#"{"finish":"remove_this_client"}"#);
        let back: Finish = serde_json::from_str(&text).unwrap();
        assert_eq!(back, Finish::RemoveThisClient);
    }
}
