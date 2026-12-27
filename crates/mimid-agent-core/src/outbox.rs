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
//! joins, the group a Room/create made), in the transaction that encrypts
//! it or writes OpenMLS's state.
//! Then it sends. On the provider's answer, one transaction ends the
//! entry: a message's plaintext goes to the journal as this user's own
//! message, a Commit is merged and its events journaled, a leave marks
//! the room as being left, an external Commit's room is joined, a
//! Room/create's room is taken up, or a refused one is dropped (a refused Commit cleared, the group of a
//! refused external Commit deleted, and this device's stored proposals
//! of a refused proposals entry removed unless another entry still
//! waits on them; bead mimid-hehk.167). A refusal is the hub's, or any
//! method error of the provider's but `serverFail`, `serverUnavailable`,
//! `rateLimited` and `unauthorized` (decision mimid-1wgh.349; bead
//! mimid-xqh1; [`crate::AgentError::request_outcome`]). An entry still
//! here at the next sync, after a crash, a lost answer, `serverFail`,
//! `serverUnavailable`, `rateLimited` or `unauthorized` (which a sync
//! with a working credential gets past), is sent again with the same
//! bytes, once any backoff for its answer has passed (below), never
//! encrypted or built again (which would use a ratchet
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
//! An entry's `sent` column is set immediately before the provider is
//! called. False means the entry is definitely unsent (newly made, or
//! still waiting behind an earlier one); true may mean only that the
//! agent crashed between the mark and the call, which is indistinguishable
//! from an answer lost. Reciprocal consent obligations use that
//! distinction when an entry is given up (decision mimid-1wgh.369).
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
//! - An entry a provider answers `serverFail`, `serverUnavailable` or
//!   `unauthorized` is sent again with an exponential backoff per room
//!   ([`RETRY`], equal jitter), not at every sync: the first wait is one
//!   minute, doubling to an hour. The wait and its failure count are in the
//!   entry's `retry_at` and `failures` columns, so a restart does not
//!   start the room's retries over; an entry that cannot be sent holds
//!   back only its own room. A `rateLimited` with a `retryAfter` keeps its
//!   own not-before (in memory only, as before); one without it is not
//!   backed off, so a provider that only says "try later" is asked at
//!   every sync. A lost answer (`RequestOutcome::Unknown` that is not
//!   `serverFail`) is not backed off either: it may have been applied,
//!   and the next sync is the only way to learn.
//! - An entry older than the provider's retention is given up rather
//!   than sent: the provider's `messageRetention`, at most the 30 days
//!   mimid-server keeps its accepted-request record
//!   ([`ACCEPTED_RETENTION`]; binary-live-stream.md §4.2 says the hello
//!   may leave the retention out, which means no limit, so the 30 days is
//!   the ceiling, not the provider's promise). A message is reported
//!   [`crate::Event::Unsent`], and every entry an
//!   [`crate::Event::Problem`], and its room is marked out of sync: once
//!   the provider's record is gone, a repeat may be sent to the hub
//!   again and answered differently (a duplicate, or `wrongEpoch`), and
//!   the agent cannot tell which. The room's group is kept (AGENTS.md);
//!   the user resyncs it. A Room/create is the exception: it is not aged
//!   out here, because a late repeat cannot make a second room (the hub
//!   answers `RoomExists`, and the server recovers the room it stored),
//!   so it is retried until the room is taken up or the request is
//!   refused. The local creating timer never removes it while its outbox
//!   entry exists: that timer is only for a legacy creating record whose
//!   entry is gone (bead mimid-hehk.269).
//!   `queued_at`, `retry_at` and `failures` are milliseconds and a count
//!   on the agent's clock; a time that lies in the future because the
//!   clock went back waits rather than expiring.
//! - A held entry's room is still paced only by the sync loop apart from
//!   that backoff: the position read up to stays before its Messages, so
//!   each sync opens a new connection and reads again what followed,
//!   skipping what it handled already.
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

use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::backoff::Backoff;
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
    /// This device's Room/create: the group, its GroupInfo and its
    /// ratchet tree are in `wire` ([`create_wire`]), and the room is
    /// made when the hub answers (bead mimid-hehk.269).
    CreateRoom,
}

impl Kind {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Commit => "commit",
            Self::Proposals => "proposals",
            Self::ExternalCommit => "external_commit",
            Self::CreateRoom => "create_room",
        }
    }

    fn from_sql(text: &str) -> Option<Self> {
        match text {
            "message" => Some(Self::Message),
            "commit" => Some(Self::Commit),
            "proposals" => Some(Self::Proposals),
            "external_commit" => Some(Self::ExternalCommit),
            "create_room" => Some(Self::CreateRoom),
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
    /// The room is made; its group, which Room/create made and OpenMLS
    /// keeps, has this ID (hex). The request is in `wire` as
    /// [`create_wire`] encodes it (bead mimid-hehk.269).
    CreateRoom {
        /// The MLS group ID, hex.
        group_id: String,
    },
    /// This invite's Commit: once it is accepted, the inviter owes
    /// `invitee` a room-scoped reciprocal consent grant (decision
    /// mimid-1wgh.369). Kept in the outbox entry with the Commit, so the
    /// obligation survives a crash before the answer.
    ReciprocalGrant {
        /// The invited user.
        invitee: String,
    },
}

/// How long an entry the provider answers `serverFail`,
/// `serverUnavailable` or `unauthorized` waits before it is sent again:
/// one minute after the first failure, doubling with each further
/// failure to at most an hour (equal jitter, [`Backoff`]). INVENTED, NOT
/// FROM SPEC (bead mimid-hehk.286): the stream has no schedule for these,
/// and a provider having one bad moment must not be asked at every sync,
/// while a dead one must still be tried, bounded by the retention.
pub(crate) const RETRY: Backoff =
    Backoff::new(Duration::from_secs(60), Duration::from_secs(60 * 60));

/// The longest an entry other than a Room/create is kept for the
/// provider's accepted-request record: 30 days, mimid-server's
/// `ACCEPTED_RETENTION_MS`. INVENTED, NOT FROM SPEC (bead mimid-hehk.286):
/// the live stream does not advertise it, only `messageRetention`
/// (binary-live-stream.md §4.2), so the agent uses that when it is shorter
/// and this as the ceiling. A Room/create is retried until it is taken
/// up or refused; while its outbox entry exists the local creating timer
/// never removes it (bead mimid-hehk.269).
pub(crate) const ACCEPTED_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How long an entry other than a Room/create is kept when the
/// provider's `messageRetention` is `retention` seconds (`None`: it
/// keeps every message): the shorter of the two, at most
/// [`ACCEPTED_RETENTION`].
#[must_use]
pub(crate) fn retention(retention: Option<u64>) -> Duration {
    retention
        .map(Duration::from_secs)
        .unwrap_or(Duration::MAX)
        .min(ACCEPTED_RETENTION)
}

/// Whether an entry of `queued_at` (milliseconds) may be given up at
/// `now` (milliseconds) with the provider's `retention`: it is at least
/// that old. A `now` before `queued_at` (the clock went back) is not an
/// age.
#[must_use]
pub(crate) fn expired(queued_at: u64, now: u64, retention: Duration) -> bool {
    if now < queued_at {
        // The clock went back: the entry is not old, and its retry times
        // wait for the clock to catch up.
        return false;
    }
    let retention = u64::try_from(retention.as_millis()).unwrap_or(u64::MAX);
    now - queued_at >= retention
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
    /// a Commit, or the GroupInfo and ratchet tree of a Room/create
    /// ([`create_wire`]), exactly as the first attempt sent them. Empty
    /// only for a message queued behind an earlier entry before it was
    /// encrypted
    /// (bead mimid-hehk.185): its plaintext is `content`, and it is
    /// encrypted, and these bytes written, when its turn comes.
    pub wire: Vec<u8>,
    /// A message's mimi-content, as encrypted; for a deferred message,
    /// the plaintext to encrypt when its turn comes.
    pub content: Option<Vec<u8>>,
    /// The users a Commit removes for lacking AppDataUpdate
    /// ([`crate::Event::RemovedWithoutAppDataUpdate`]).
    pub removed: Vec<String>,
    /// The users a Commit adds, each once, as user URIs, read from the
    /// Commit while it was pending in the group and written in the
    /// transaction that staged it. Empty for every other kind.
    ///
    /// It is kept here rather than read back from the group because a
    /// pending Commit need not survive a reload (decision
    /// mimid-1wgh.391): after a restart the group may hold nothing
    /// pending, the agent reaching the Commit's epoch from the hub's
    /// echo instead. The entry does outlive the restart, so the users
    /// its Commit adds are named from it
    /// ([`crate::Agent::pending_commit_users`], bead mimid-hehk.257).
    pub added: Vec<String>,
    /// What to record once proposals or an external Commit are accepted.
    pub finish: Option<Finish>,
    /// When it was queued, milliseconds since the Unix epoch on the
    /// agent's clock: when its retention ends
    /// ([`retention`]). Persisted, so a restart does not give it a
    /// fresh one.
    pub queued_at: u64,
    /// When it may be sent again after a retryable failure, milliseconds
    /// since the Unix epoch on the agent's clock; 0 means at once. Kept
    /// with the entry, so a restart in the middle of a backoff does not
    /// send it early.
    pub retry_at: u64,
    /// How many times in a row the provider has answered this entry
    /// `serverFail`, `serverUnavailable` or `unauthorized`: the backoff's
    /// doubling count ([`RETRY`]).
    pub failures: u32,
    /// Whether the bytes were sent, or at least handed to the provider.
    /// Written before the send is attempted, so a crash after that is
    /// ambiguous (the hub may have it) rather than "never sent"; an
    /// entry still waiting behind another one has this false. It is what
    /// decides whether a reciprocal grant owed by the entry may still be
    /// made (decision mimid-1wgh.369).
    pub sent: bool,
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

/// Octets of one length prefix in [`create_wire`].
const CREATE_LEN_PREFIX: usize = 8;

/// The `wire` of a Room/create outbox entry: the GroupInfo and the
/// ratchet tree, each length-prefixed (bead mimid-hehk.269). Private to
/// this crate; it is bounded by the live stream's request limit
/// ([`mimid_live::MAX_REQUEST_BYTES`]) so an entry never holds more than
/// a request could carry. `None` for octets that exceed it.
#[must_use]
pub(crate) fn create_wire(group_info: &[u8], ratchet_tree: &[u8]) -> Option<Vec<u8>> {
    let total = CREATE_LEN_PREFIX
        .checked_add(group_info.len())?
        .checked_add(CREATE_LEN_PREFIX)?
        .checked_add(ratchet_tree.len())?;
    if group_info.len() > mimid_live::MAX_REQUEST_BYTES
        || ratchet_tree.len() > mimid_live::MAX_REQUEST_BYTES
        || total > mimid_live::MAX_REQUEST_BYTES
    {
        return None;
    }
    let mut wire = Vec::with_capacity(total);
    for field in [group_info, ratchet_tree] {
        wire.extend_from_slice(&u64::try_from(field.len()).ok()?.to_be_bytes());
        wire.extend_from_slice(field);
    }
    Some(wire)
}

/// The GroupInfo and ratchet tree of a [`create_wire`] `wire`, or `None`
/// unless it is exactly two length-prefixed fields, neither longer than
/// the live request limit, with no trailing octets (bead
/// mimid-hehk.269). Strict: a truncated field, a length past the limit
/// or any trailing byte is refused.
#[must_use]
pub(crate) fn create_parts(wire: &[u8]) -> Option<(&[u8], &[u8])> {
    if wire.len() > mimid_live::MAX_REQUEST_BYTES {
        return None;
    }
    fn field(input: &[u8]) -> Option<(&[u8], &[u8])> {
        let prefix: [u8; CREATE_LEN_PREFIX] = input.get(..CREATE_LEN_PREFIX)?.try_into().ok()?;
        let len = usize::try_from(u64::from_be_bytes(prefix)).ok()?;
        if len > mimid_live::MAX_REQUEST_BYTES {
            return None;
        }
        let end = CREATE_LEN_PREFIX.checked_add(len)?;
        let data = input.get(CREATE_LEN_PREFIX..end)?;
        Some((data, input.get(end..)?))
    }
    let (group_info, rest) = field(wire)?;
    let (ratchet_tree, rest) = field(rest)?;
    if !rest.is_empty() {
        return None;
    }
    Some((group_info, ratchet_tree))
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
                         CHECK (kind IN ('message', 'commit', 'proposals', 'external_commit',
                                         'create_room')),
                     wire BLOB NOT NULL,
                     content BLOB,
                     removed TEXT NOT NULL,
                     added TEXT NOT NULL DEFAULT '[]',
                     finish TEXT,
                     silent INTEGER NOT NULL DEFAULT 0 CHECK (silent IN (0, 1)),
                     queued_at INTEGER NOT NULL DEFAULT 0,
                     retry_at INTEGER NOT NULL DEFAULT 0,
                     failures INTEGER NOT NULL DEFAULT 0,
                     sent INTEGER NOT NULL DEFAULT 0 CHECK (sent IN (0, 1)));
CREATE UNIQUE INDEX outbox_user_id ON outbox (user_id, id);
";

/// Adds the retry and `sent` columns to an `outbox` table made before
/// them, in the caller's transaction. An existing row's `queued_at` is
/// the time of the upgrade: when it was queued is not recorded, and
/// giving it a whole retention from now loses less than treating it as
/// already expired. A row written since, including one whose
/// `queued_at` a test sets to 0, is left alone. Existing rows are
/// marked sent because an earlier version did not record whether they
/// were: they are ambiguous, not definitely unsent (decision
/// mimid-1wgh.369).
pub(crate) fn ensure_schema(connection: &Connection) -> rusqlite::Result<()> {
    let mut added_queued_at = false;
    let mut added_sent = false;
    for (name, alter) in [
        (
            "queued_at",
            "ALTER TABLE outbox ADD COLUMN queued_at INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "retry_at",
            "ALTER TABLE outbox ADD COLUMN retry_at INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "failures",
            "ALTER TABLE outbox ADD COLUMN failures INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "sent",
            "ALTER TABLE outbox ADD COLUMN sent INTEGER NOT NULL DEFAULT 0 \
             CHECK (sent IN (0, 1))",
        ),
        (
            // An entry written before decision mimid-1wgh.391 records
            // no added users: the agent read them from the group's
            // pending Commit until now. The empty default is not
            // backfilled, because a Commit that adds nobody records the
            // same empty list and nothing tells the two apart; the cost
            // is in the crate's `# Limitations`.
            "added",
            "ALTER TABLE outbox ADD COLUMN added TEXT NOT NULL DEFAULT '[]'",
        ),
    ] {
        let present: bool = connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('outbox') WHERE name = ?1)",
            [name],
            |row| row.get(0),
        )?;
        if !present {
            connection.execute_batch(alter)?;
            added_queued_at |= name == "queued_at";
            added_sent |= name == "sent";
        }
    }
    if added_sent {
        // An entry an earlier version left may already have been sent:
        // nothing then recorded which. It is ambiguous, not definitely
        // unsent, so its reciprocal obligation, if any, is kept
        // (decision mimid-1wgh.369). A new row starts at the default,
        // false, until its bytes are about to leave.
        connection.execute("UPDATE outbox SET sent = 1", [])?;
    }
    if added_queued_at {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        connection.execute(
            "UPDATE outbox SET queued_at = ?1 WHERE queued_at = 0",
            [to_sql_int(u64::try_from(now).unwrap_or(u64::MAX))],
        )?;
    }
    // Bead mimid-hehk.269: an outbox made before Room/create had an
    // entry's CHECK refuses that kind. SQLite cannot change a CHECK in
    // place, so rebuild the table with the new one. The rows and their
    // ids are copied, the index is made again, and the AUTOINCREMENT
    // sequence is kept so a deleted id is not handed out again.
    let table_sql: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'outbox'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if table_sql.is_none_or(|sql| !sql.contains("create_room")) {
        rebuild(connection)?;
    }
    Ok(())
}

/// [`ensure_schema`]'s rebuild, in the caller's transaction.
fn rebuild(connection: &Connection) -> rusqlite::Result<()> {
    let sequence_table: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master \
         WHERE type = 'table' AND name = 'sqlite_sequence')",
        [],
        |row| row.get(0),
    )?;
    let sequence: Option<i64> = if sequence_table {
        connection
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'outbox'",
                [],
                |row| row.get(0),
            )
            .optional()?
    } else {
        None
    };
    // Every index the old table has, not only the one this schema makes:
    // the rebuild must not drop one a database carries (bead
    // mimid-hehk.269).
    let indexes: Vec<String> = connection
        .prepare(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'outbox' \
             AND sql IS NOT NULL",
        )?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    connection.execute_batch(
        "CREATE TABLE outbox_new (id INTEGER PRIMARY KEY AUTOINCREMENT,
             user_id INTEGER NOT NULL REFERENCES users(id),
             room TEXT NOT NULL,
             kind TEXT NOT NULL
                 CHECK (kind IN ('message', 'commit', 'proposals', 'external_commit',
                                 'create_room')),
             wire BLOB NOT NULL,
             content BLOB,
             removed TEXT NOT NULL,
             added TEXT NOT NULL DEFAULT '[]',
             finish TEXT,
             silent INTEGER NOT NULL DEFAULT 0 CHECK (silent IN (0, 1)),
             queued_at INTEGER NOT NULL DEFAULT 0,
             retry_at INTEGER NOT NULL DEFAULT 0,
             failures INTEGER NOT NULL DEFAULT 0,
             sent INTEGER NOT NULL DEFAULT 0 CHECK (sent IN (0, 1)));
         INSERT INTO outbox_new
             (id, user_id, room, kind, wire, content, removed, added, finish, silent,
              queued_at, retry_at, failures, sent)
         SELECT id, user_id, room, kind, wire, content, removed, added, finish, silent,
                queued_at, retry_at, failures, sent
         FROM outbox;
         DROP TABLE outbox;
         ALTER TABLE outbox_new RENAME TO outbox;",
    )?;
    for index in indexes {
        connection.execute_batch(&index)?;
    }
    if let Some(sequence) = sequence {
        connection.execute(
            "INSERT OR IGNORE INTO sqlite_sequence (name, seq) VALUES ('outbox', 0)",
            [],
        )?;
        connection.execute(
            "UPDATE sqlite_sequence SET seq = MAX(seq, ?1) WHERE name = 'outbox'",
            [sequence],
        )?;
    }
    Ok(())
}

/// Adds an entry of `db`'s user inside the caller's transaction; returns
/// its number. One argument per column the entry has.
///
/// `removed` and `added` are both lists of users and are next to each
/// other: `removed` first, as in [`Pending`]. Only a Commit has either,
/// and `a_queued_commits_added_users_outlive_a_restart`
/// (`mimid-agent-store`) is what notices them swapped, since it is the
/// one case where both are non-empty.
#[allow(clippy::too_many_arguments)]
pub(crate) fn insert(
    db: Db<'_>,
    room: &str,
    kind: Kind,
    wire: &[u8],
    content: Option<&[u8]>,
    removed: &[String],
    added: &[String],
    finish: Option<&Finish>,
    queued_at: u64,
) -> rusqlite::Result<i64> {
    let (connection, user) = (db.connection(), db.user());
    let removed = to_text(&removed)?;
    let added = to_text(&added)?;
    let finish = finish.map(to_text).transpose()?;
    connection.execute(
        "INSERT INTO outbox (user_id, room, kind, wire, content, removed, added, finish,
                             queued_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            user,
            room,
            kind.as_sql(),
            wire,
            content,
            removed,
            added,
            finish,
            to_sql_int(queued_at)
        ],
    )?;
    Ok(connection.last_insert_rowid())
}

/// Records that entry `id` was answered in a way that backs off: it may
/// be sent again at `retry_at` (milliseconds), its `failures` count.
pub(crate) fn schedule_retry(
    db: Db<'_>,
    id: i64,
    failures: u32,
    retry_at: u64,
) -> rusqlite::Result<()> {
    let (connection, user) = (db.connection(), db.user());
    connection.execute(
        "UPDATE outbox SET failures = ?3, retry_at = ?4 WHERE user_id = ?1 AND id = ?2",
        params![user, id, i64::from(failures), to_sql_int(retry_at)],
    )?;
    Ok(())
}

/// Marks entry `id` as sent (or at least handed to the provider), in
/// the caller's transaction, before the send is attempted. A crash
/// after this is ambiguous, not "never sent" (decision mimid-1wgh.369).
pub(crate) fn mark_sent(db: Db<'_>, id: i64) -> rusqlite::Result<()> {
    let (connection, user) = (db.connection(), db.user());
    connection.execute(
        "UPDATE outbox SET sent = 1 WHERE user_id = ?1 AND id = ?2",
        params![user, id],
    )?;
    Ok(())
}

fn to_sql_int(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn from_sql_int(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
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

/// Removes every entry of `kind` for `room`, inside the caller's
/// transaction: a Room/create's entry when the room is taken up or
/// given up, without touching anything else the room has (bead
/// mimid-hehk.269).
pub(crate) fn remove_room_kind(db: Db<'_>, room: &str, kind: Kind) -> rusqlite::Result<()> {
    let (connection, user) = (db.connection(), db.user());
    connection.execute(
        "DELETE FROM outbox WHERE user_id = ?1 AND room = ?2 AND kind = ?3",
        params![user, room, kind.as_sql()],
    )?;
    Ok(())
}

/// Entry `id`, if it is still there.
pub(crate) fn get(db: Db<'_>, id: i64) -> rusqlite::Result<Option<Pending>> {
    let (connection, user) = (db.connection(), db.user());
    connection
        .query_row(
            "SELECT id, room, kind, wire, content, removed, finish,
                    queued_at, retry_at, failures, sent, added FROM outbox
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
        "SELECT id, room, kind, wire, content, removed, finish,
                queued_at, retry_at, failures, sent, added FROM outbox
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
    // Last in the select: the column was added after the others, and
    // keeping its index at the end leaves every earlier one alone.
    let added: String = row.get(11)?;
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
        added: match serde_json::from_str(&added) {
            Ok(added) => added,
            Err(_) => return Ok(Err(bad("added"))),
        },
        finish: match finish.as_deref().map(serde_json::from_str).transpose() {
            Ok(finish) => finish,
            Err(_) => return Ok(Err(bad("finish"))),
        },
        queued_at: from_sql_int(row.get(7)?),
        retry_at: from_sql_int(row.get(8)?),
        failures: u32::try_from(row.get::<_, i64>(9)?).unwrap_or(u32::MAX),
        sent: row.get::<_, i64>(10)? != 0,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// A Room/create's `finish` text (bead mimid-hehk.269).
    #[test]
    fn create_room_finish_text() {
        let text = r#"{"finish":"create_room","group_id":"00ff"}"#;
        let read: Finish = serde_json::from_str(text).unwrap();
        assert_eq!(
            read,
            Finish::CreateRoom {
                group_id: "00ff".to_owned(),
            }
        );
        assert_eq!(to_text(&read).unwrap(), text);
    }

    /// A Room/create's wire is two bounded, length-prefixed fields and
    /// decodes only exactly (bead mimid-hehk.269).
    #[test]
    fn create_wire_is_bounded_and_strict() {
        let wire = create_wire(b"group", b"tree").unwrap();
        assert_eq!(create_parts(&wire), Some((&b"group"[..], &b"tree"[..])));
        let mut trailing = wire.clone();
        trailing.push(0);
        assert_eq!(create_parts(&trailing), None, "trailing octets");
        let mut truncated = wire.clone();
        truncated.pop();
        assert_eq!(create_parts(&truncated), None, "a truncated field");
        let mut short = wire;
        short.truncate(7);
        assert_eq!(create_parts(&short), None, "a truncated length");
        let mut huge = u64::try_from(mimid_live::MAX_REQUEST_BYTES + 1)
            .unwrap()
            .to_be_bytes()
            .to_vec();
        huge.extend_from_slice(&[0; 8]);
        assert_eq!(create_parts(&huge), None, "a length past the limit");
        let too_large = vec![0; mimid_live::MAX_REQUEST_BYTES + 1];
        assert!(create_wire(&too_large, b"").is_none());
        let largest = vec![0; mimid_live::MAX_REQUEST_BYTES];
        let one = vec![0; 1];
        assert!(
            create_wire(&largest, &one).is_none(),
            "both fields and their prefixes must fit one request"
        );
    }

    /// Entries of every kind come back as written, oldest first, and a
    /// removed one is gone.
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
            &[],
            None,
            0,
        )
        .unwrap();
        let first = insert(
            user.on(&connection),
            "mimi://a.example/r/one",
            Kind::Message,
            b"wire-1",
            Some(b"content"),
            &[],
            &[],
            None,
            0,
        )
        .unwrap();
        let second = insert(
            user.on(&connection),
            "mimi://a.example/r/two",
            Kind::Commit,
            b"wire-2",
            None,
            &["mimi://a.example/u/bob".to_owned()],
            &["mimi://a.example/u/carol".to_owned()],
            None,
            0,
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
            &[],
            Some(&leave),
            0,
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
            &[],
            Some(&join),
            0,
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
                    added: Vec::new(),
                    finish: None,
                    queued_at: 0,
                    retry_at: 0,
                    failures: 0,
                    sent: false,
                },
                Pending {
                    id: second,
                    room: "mimi://a.example/r/two".to_owned(),
                    kind: Kind::Commit,
                    wire: b"wire-2".to_vec(),
                    content: None,
                    removed: vec!["mimi://a.example/u/bob".to_owned()],
                    added: vec!["mimi://a.example/u/carol".to_owned()],
                    finish: None,
                    queued_at: 0,
                    retry_at: 0,
                    failures: 0,
                    sent: false,
                },
                Pending {
                    id: third,
                    room: "mimi://a.example/r/one".to_owned(),
                    kind: Kind::Proposals,
                    wire: b"wire-3".to_vec(),
                    content: None,
                    removed: Vec::new(),
                    added: Vec::new(),
                    finish: Some(leave),
                    queued_at: 0,
                    retry_at: 0,
                    failures: 0,
                    sent: false,
                },
                Pending {
                    id: fourth,
                    room: "mimi://a.example/r/three".to_owned(),
                    kind: Kind::ExternalCommit,
                    wire: b"wire-4".to_vec(),
                    content: None,
                    removed: Vec::new(),
                    added: Vec::new(),
                    finish: Some(join),
                    queued_at: 0,
                    retry_at: 0,
                    failures: 0,
                    sent: false,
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

    /// An `outbox` table made before bead mimid-hehk.286 gains the retry
    /// columns when it is opened, and its existing entries get a whole
    /// retention from then, since when they were queued was not kept. A
    /// later open leaves a row's own `queued_at` alone. It gains the
    /// `added` column of decision mimid-1wgh.391 the same way, and an
    /// older row reads as adding nobody.
    #[test]
    fn an_old_outbox_gains_the_retry_columns_once() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch(crate::users::SCHEMA).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     user_id INTEGER NOT NULL REFERENCES users(id),
                     room TEXT NOT NULL,
                     kind TEXT NOT NULL
                         CHECK (kind IN ('message', 'commit', 'proposals', 'external_commit')),
                     wire BLOB NOT NULL,
                     content BLOB,
                     removed TEXT NOT NULL,
                     finish TEXT,
                     silent INTEGER NOT NULL DEFAULT 0 CHECK (silent IN (0, 1)));
                 CREATE UNIQUE INDEX outbox_user_id ON outbox (user_id, id);",
            )
            .unwrap();
        let user = crate::users::add(&connection, "mimi://a.example/u/one", "t").unwrap();
        connection
            .execute(
                "INSERT INTO outbox (user_id, room, kind, wire, removed)
                 VALUES (?1, 'mimi://a.example/r/one', 'message', x'00', '[]')",
                [user.user_id()],
            )
            .unwrap();
        ensure_schema(&connection).unwrap();
        let (queued_at, retry_at, failures): (i64, i64, i64) = connection
            .query_row(
                "SELECT queued_at, retry_at, failures FROM outbox",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert!(queued_at > 0, "{queued_at}");
        assert_eq!((retry_at, failures), (0, 0));
        // Decision mimid-1wgh.391's column: a row written before it
        // parses, and names no added users, rather than failing.
        let entries = all(user.on(&connection)).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].added.is_empty(), "{:?}", entries[0].added);
        // A value written since is not taken for an old row's default.
        connection
            .execute("UPDATE outbox SET queued_at = 0", [])
            .unwrap();
        ensure_schema(&connection).unwrap();
        let queued_at: i64 = connection
            .query_row("SELECT queued_at FROM outbox", [], |row| row.get(0))
            .unwrap();
        assert_eq!(queued_at, 0);
    }

    /// An outbox made before Room/create is rebuilt with the new CHECK:
    /// its rows and ids survive, its index is made again, and the
    /// AUTOINCREMENT sequence is not restarted, so an id it already used
    /// is not handed out again (bead mimid-hehk.269).
    #[test]
    fn an_old_outbox_gains_create_room_without_losing_rows_or_ids() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch(crate::users::SCHEMA).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     user_id INTEGER NOT NULL REFERENCES users(id),
                     room TEXT NOT NULL,
                     kind TEXT NOT NULL
                         CHECK (kind IN ('message', 'commit', 'proposals', 'external_commit')),
                     wire BLOB NOT NULL,
                     content BLOB,
                     removed TEXT NOT NULL,
                     finish TEXT,
                     silent INTEGER NOT NULL DEFAULT 0 CHECK (silent IN (0, 1)),
                     queued_at INTEGER NOT NULL DEFAULT 0,
                     retry_at INTEGER NOT NULL DEFAULT 0,
                     failures INTEGER NOT NULL DEFAULT 0);
                 CREATE UNIQUE INDEX outbox_user_id ON outbox (user_id, id);
                 CREATE INDEX outbox_by_room ON outbox (room);",
            )
            .unwrap();
        let user = crate::users::add(&connection, "mimi://a.example/u/one", "t").unwrap();
        for id in [7, 20] {
            connection
                .execute(
                    "INSERT INTO outbox (id, user_id, room, kind, wire, removed, queued_at)
                     VALUES (?1, ?2, 'mimi://a.example/r/one', 'message', x'00', '[]', 12)",
                    rusqlite::params![id, user.user_id()],
                )
                .unwrap();
        }
        connection
            .execute("DELETE FROM outbox WHERE id = 20", [])
            .unwrap();
        ensure_schema(&connection).unwrap();
        assert_eq!(
            get(user.on(&connection), 7).unwrap(),
            Some(Pending {
                id: 7,
                room: "mimi://a.example/r/one".to_owned(),
                kind: Kind::Message,
                wire: vec![0],
                content: None,
                removed: Vec::new(),
                added: Vec::new(),
                finish: None,
                queued_at: 12,
                retry_at: 0,
                failures: 0,
                sent: true,
            })
        );
        let finish = Finish::CreateRoom {
            group_id: "00ff".to_owned(),
        };
        let wire = create_wire(b"group-info", b"tree").unwrap();
        let created = insert(
            user.on(&connection),
            "mimi://a.example/r/two",
            Kind::CreateRoom,
            &wire,
            None,
            &[],
            &[],
            Some(&finish),
            34,
        )
        .unwrap();
        assert_eq!(created, 21, "the sequence survived the rebuild");
        let entry = get(user.on(&connection), created).unwrap().unwrap();
        assert_eq!(entry.kind, Kind::CreateRoom);
        assert_eq!(entry.finish, Some(finish));
        assert_eq!(
            create_parts(&entry.wire),
            Some((&b"group-info"[..], &b"tree"[..]))
        );
        let indexes: Vec<String> = connection
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'index' \
                 AND tbl_name = 'outbox' AND sql IS NOT NULL ORDER BY name",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            indexes,
            ["outbox_by_room".to_owned(), "outbox_user_id".to_owned()]
        );
        // A second open leaves it as it is.
        ensure_schema(&connection).unwrap();
        assert_eq!(all(user.on(&connection)).unwrap().len(), 2);
    }

    /// An old outbox whose rows were all deleted keeps its
    /// AUTOINCREMENT sequence too, so the next id is not reused
    /// (bead mimid-hehk.269).
    #[test]
    fn an_empty_old_outbox_keeps_its_sequence() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch(crate::users::SCHEMA).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     user_id INTEGER NOT NULL REFERENCES users(id),
                     room TEXT NOT NULL,
                     kind TEXT NOT NULL
                         CHECK (kind IN ('message', 'commit', 'proposals', 'external_commit')),
                     wire BLOB NOT NULL,
                     content BLOB,
                     removed TEXT NOT NULL,
                     finish TEXT,
                     silent INTEGER NOT NULL DEFAULT 0 CHECK (silent IN (0, 1)),
                     queued_at INTEGER NOT NULL DEFAULT 0,
                     retry_at INTEGER NOT NULL DEFAULT 0,
                     failures INTEGER NOT NULL DEFAULT 0);",
            )
            .unwrap();
        let user = crate::users::add(&connection, "mimi://a.example/u/one", "t").unwrap();
        connection
            .execute(
                "INSERT INTO outbox (user_id, room, kind, wire, removed) VALUES
                 (?1, 'mimi://a.example/r/one', 'message', x'00', '[]')",
                [user.user_id()],
            )
            .unwrap();
        connection.execute("DELETE FROM outbox", []).unwrap();
        ensure_schema(&connection).unwrap();
        let id = insert(
            user.on(&connection),
            "mimi://a.example/r/one",
            Kind::Message,
            b"next",
            None,
            &[],
            &[],
            None,
            0,
        )
        .unwrap();
        assert_eq!(id, 2, "the id the deleted row used is not used again");
    }

    #[test]
    fn the_retention_is_the_providers_at_most_the_replay_ceiling() {
        assert_eq!(retention(None), ACCEPTED_RETENTION);
        assert_eq!(retention(Some(1)), Duration::from_secs(1));
        assert_eq!(retention(Some(u64::MAX)), ACCEPTED_RETENTION);
        assert_eq!(retention(Some(0)), Duration::ZERO);
    }

    #[test]
    fn an_entry_expires_at_the_retention_but_not_before_its_queued_at() {
        assert!(!expired(1_000, 999, Duration::ZERO));
        assert!(expired(1_000, 1_000, Duration::ZERO));
        assert!(!expired(1_000, 1_099, Duration::from_millis(100)));
        assert!(expired(1_000, 1_100, Duration::from_millis(100)));
        assert!(!expired(1_000, 1_100, Duration::from_millis(101)));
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
