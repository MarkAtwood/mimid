//! The store's database (docs/design/agent-frontends.md §7.10, §3 step 9): the
//! store's tables in the agent's own SQLite database, `mimid.sqlite` in its
//! state directory (0600; [`mimid_agent_core::DATABASE_FILE`]), beside
//! OpenMLS's state, the agent's state and its delivery journal. The store
//! reaches it through a connection of its own, so its saves do not wait for
//! the agent's lock; SQLite keeps writers one at a time.
//!
//! One table per record type, each row a record by its key: the record as
//! JSON (the serde form of [`crate::record`]) in `record`, and beside it
//! the columns that name its room or user. The store holds every record in
//! memory ([`State`], with its own lookup indexes), so the database is read
//! whole once at start and otherwise only written by key: it has no index
//! beyond the primary keys. The schema version is the `store` row of the
//! database's `schema_version` table ([`SCHEMA_VERSION`]), which the agent's
//! tables share (`agent` row), not SQLite's `user_version`, which is one per
//! database.
//!
//! [`Database::save`] writes what changed since the last save or load, and
//! nothing else, in one transaction, so a crash leaves the database as
//! the last save left it. [`Database::save_with`] runs more in that
//! transaction: [`crate::Store::sync`] acknowledges there what the agent
//! delivered (`Agent::acknowledge_in`), so the records of a delivery and
//! its acknowledgement commit together. A store starts from an empty
//! database; there is no conversion from the `chat.json` mimid-agent-jmap
//! kept before the store (Mark, §7.10) or from the `chat.sqlite` of schema
//! version 2. A database of the version before this one is brought up to
//! date when only tables were added ([`SCHEMA_VERSION`]); one of any other
//! version is refused, not converted.
//!
//! The self-state registers ([`crate::self_state::merge`]) are kept apart
//! from the records, because a [`State`] does not hold them: the
//! `self_state` table has one row per register, by its op kind and key
//! (the normalized user or room URI, or an unknown op's bytes), with its
//! version in `accepted_at` and `message_id` and the entry itself in
//! `entry`, encoded as a one-entry self-state Snapshot (§6.2) so that
//! loading decodes it as strictly as a received one. `self_state_watermark`
//! holds the eviction watermark in its one row, or no row (decision
//! mimid-1wgh.239). [`write_self_state`] writes the registers that changed
//! in the caller's transaction. Times and kinds are `u64` and SQLite
//! integers are `i64`: the columns hold the same 64 bits, so one past
//! `i64::MAX` reads as negative by hand; the entry is authoritative.
//!
//! The room catalogue ([`crate::catalogue`]; docs/design/room-catalogue.md
//! §4.1) has three tables of its own, with a column per field rather than
//! a record as JSON: `catalogue_rooms` by room URI, `catalogue_sightings`
//! by row id, and `catalogue_details` by room URI and epoch. A save
//! compares the catalogue with the one last read or written, room by room,
//! and writes only the rooms that differ; a sighting row is inserted or
//! deleted, never rewritten. Loading checks the rows against the
//! catalogue's bounds and refuses a database that breaks one.
//!
//! # Limitations
//!
//! - Each save serializes every record to find what changed: no disk work
//!   for what did not, but CPU in proportion to the history.
//! - A row holds its record as JSON, so the database is not meant to be
//!   queried by field; the columns beside it are for reading the file by
//!   hand.
//! - Deleted rows are overwritten (`PRAGMA secure_delete`), but the
//!   database runs in a write-ahead log (decision mimid-1wgh.134): the
//!   zeroed page goes to `mimid.sqlite-wal`, and `mimid.sqlite` keeps the
//!   page that carried the old text until a checkpoint copies the frame
//!   back, so the overwrite is prompt in the log and eventual in the
//!   database file. Nothing checkpoints on the delete path. What the file
//!   system keeps of a deleted file is out of reach here.
//! - Two connections write the file, the agent's and the store's; one
//!   waits for the other's transaction up to [`BUSY_TIMEOUT`], then the
//!   save fails and the next one writes what it would have.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::catalogue::Catalogue;
use crate::record::{
    Ban, CatalogueDetails, CatalogueRoom, Client, DetailsSource, Key, Message, Person,
    ReadPosition, Room, Sighting, SightingKind, Tombstone,
};
use crate::retry::PendingAttachment;
use crate::self_state::codec::{SelfState, Snapshot, Version, VersionedEntry};
use crate::self_state::merge::{Key as SelfStateKey, SelfStateTable};
use crate::state::State;

/// Why the store could not be read or written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FileError {
    /// Creating the database file failed.
    #[error("the plaintext store {path}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The failure.
        #[source]
        source: std::io::Error,
    },
    /// SQLite failed.
    #[error("the plaintext store database {path}")]
    Database {
        /// The database file.
        path: PathBuf,
        /// The failure.
        #[source]
        source: rusqlite::Error,
    },
    /// The database is not a store this version reads, or not this
    /// user's, or a record cannot be encoded.
    #[error("the plaintext store is malformed: {0}")]
    Malformed(String),
    /// A front end could not bring its part of the records up to date
    /// before a save ([`crate::Frontend`]).
    #[error("a front end's part of the plaintext store: {0}")]
    Frontend(String),
    /// The agent could not acknowledge what the save stored; nothing was
    /// written, and the agent delivers it again.
    #[error("acknowledging what the agent delivered")]
    Acknowledge(#[source] mimid_agent_core::AgentError),
}

/// The schema this version reads and writes. A database of version 14
/// is brought to it by adding the empty catalogue tables, one of version
/// 13 by adding those and the empty self-state tables, one of version 12
/// by adding those and the empty `clients` table; one of any other
/// version is refused (§7.10: no conversions). Version 15 adds the
/// `catalogue_rooms`, `catalogue_sightings` and `catalogue_details`
/// tables of [`crate::catalogue`] (bead mimid-7n7n.41.3). Version 14 adds the
/// `self_state` and `self_state_watermark` tables of
/// [`crate::self_state::merge`] (bead mimid-7n7n.23.4). Version 13 adds the `clients` table
/// of [`crate::record::Client`] records, and the
/// [`crate::record::NoticeKind::NewDevice`] notice (bead
/// mimid-7n7n.10.5). Version 12 adds the
/// `hiddenRoom` tombstone of a one-to-one room hidden without leaving
/// (bead mimid-2vcw). Version 11 sets each
/// room's `direct` from its room-policy-04 §5 `fixed_membership` policy
/// instead of its name and count (bead mimid-qrbe). Version 10 keeps each
/// later version's whole MIMI message ID in a message's `aliases`, and
/// the version a reaction names in its `inReplyTo` (bead mimid-y5or).
/// Version 9 adds each
/// room's `direct` (epic mimid-qqtk). Version 8 adds each
/// message's `extensions` (epic mimid-qqtk). Version 7 adds each
/// message's `reactions` (epic mimid-qqtk). Version 6 adds each
/// message's `inReplyToId`, its `inReplyTo` exactly (epic mimid-qqtk).
/// Version 5 adds each
/// message's `expiry` and `readAt`, and each room's
/// `messageExpirySeconds` (§7.20 to §7.23). Version 4 adds each
/// message's `receivedAt`, its arrival here (§7.18). Version 3 (bead
/// mimid-1vul.10) keeps the tables in the agent's database, with the
/// version in its `schema_version` table; version 2 (bead mimid-1vul.11),
/// in `chat.sqlite` under `user_version`, names every participant, sender,
/// banned user and banner by URI; version 1 also allowed an unknown one.
pub const SCHEMA_VERSION: i64 = 15;

/// What brings a database of version 12 to version 13: the `clients`
/// table, empty. Every record of version 12 reads as it is in version 13,
/// which only adds a record type and a notice kind, so nothing is
/// rewritten; the first sync then records every device it finds as first
/// seen, with no new-device notice (docs/design/identity-trust.md §5.4).
/// [`MIGRATE_FROM_13`] then takes it on.
const MIGRATE_FROM_12: &str = "
CREATE TABLE clients (key TEXT PRIMARY KEY NOT NULL, user TEXT NOT NULL, record TEXT NOT NULL);
UPDATE schema_version SET version = 13 WHERE part = 'store';
";

/// What brings a database of version 13 to version 14: the self-state
/// tables, empty. Nothing else changed, so nothing is rewritten.
/// [`MIGRATE_FROM_14`] then takes it on.
const MIGRATE_FROM_13: &str = "
CREATE TABLE self_state (kind INTEGER NOT NULL, key BLOB NOT NULL,
                         accepted_at INTEGER NOT NULL, message_id BLOB NOT NULL,
                         entry BLOB NOT NULL, PRIMARY KEY (kind, key));
CREATE TABLE self_state_watermark (id INTEGER PRIMARY KEY NOT NULL CHECK (id = 0),
                                   accepted_at INTEGER NOT NULL,
                                   message_id BLOB NOT NULL);
UPDATE schema_version SET version = 14 WHERE part = 'store';
";

/// What brings a database of version 14 to [`SCHEMA_VERSION`]: the
/// catalogue tables, empty (docs/design/room-catalogue.md §4.1). Nothing
/// else changed, so nothing is rewritten, and the catalogue starts empty:
/// nothing received before is scanned again.
const MIGRATE_FROM_14: &str = "
CREATE TABLE catalogue_rooms (uri TEXT PRIMARY KEY NOT NULL, first_met INTEGER NOT NULL,
                              last_met INTEGER NOT NULL, ext TEXT NOT NULL);
CREATE TABLE catalogue_sightings (id INTEGER PRIMARY KEY NOT NULL, uri TEXT NOT NULL,
                                  kind INTEGER NOT NULL, at INTEGER NOT NULL,
                                  by TEXT, message TEXT, name TEXT);
CREATE TABLE catalogue_details (uri TEXT NOT NULL, epoch INTEGER NOT NULL,
                                fetched_at INTEGER NOT NULL, source INTEGER NOT NULL,
                                record TEXT NOT NULL, PRIMARY KEY (uri, epoch));
UPDATE schema_version SET version = 15 WHERE part = 'store';
";

/// The store's row in `schema_version`.
const SCHEMA_PART: &str = "store";

/// How long a statement waits for the agent's write lock.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// The table of schema versions the agent's tables share; made only if
/// missing, as mimid-agent-core makes it.
const SCHEMA_VERSIONS: &str = "
CREATE TABLE IF NOT EXISTS schema_version (part TEXT PRIMARY KEY NOT NULL,
                                           version INTEGER NOT NULL);
";

/// The schema's tables; only the records' JSON changed from version 1.
const SCHEMA: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY NOT NULL, record TEXT NOT NULL);
CREATE TABLE rooms (key TEXT PRIMARY KEY NOT NULL, uri TEXT NOT NULL, record TEXT NOT NULL);
CREATE TABLE people (key TEXT PRIMARY KEY NOT NULL, user TEXT NOT NULL, record TEXT NOT NULL);
CREATE TABLE clients (key TEXT PRIMARY KEY NOT NULL, user TEXT NOT NULL, record TEXT NOT NULL);
CREATE TABLE messages (key TEXT PRIMARY KEY NOT NULL, room TEXT NOT NULL,
                       seq INTEGER NOT NULL, record TEXT NOT NULL);
CREATE TABLE bans (key TEXT PRIMARY KEY NOT NULL, room TEXT NOT NULL, record TEXT NOT NULL);
CREATE TABLE read_positions (key TEXT PRIMARY KEY NOT NULL, room TEXT NOT NULL,
                             record TEXT NOT NULL);
CREATE TABLE pending_attachments (key TEXT PRIMARY KEY NOT NULL, record TEXT NOT NULL);
CREATE TABLE tombstones (key TEXT PRIMARY KEY NOT NULL, record TEXT NOT NULL);
CREATE TABLE self_state (kind INTEGER NOT NULL, key BLOB NOT NULL,
                         accepted_at INTEGER NOT NULL, message_id BLOB NOT NULL,
                         entry BLOB NOT NULL, PRIMARY KEY (kind, key));
CREATE TABLE self_state_watermark (id INTEGER PRIMARY KEY NOT NULL CHECK (id = 0),
                                   accepted_at INTEGER NOT NULL,
                                   message_id BLOB NOT NULL);
CREATE TABLE catalogue_rooms (uri TEXT PRIMARY KEY NOT NULL, first_met INTEGER NOT NULL,
                              last_met INTEGER NOT NULL, ext TEXT NOT NULL);
CREATE TABLE catalogue_sightings (id INTEGER PRIMARY KEY NOT NULL, uri TEXT NOT NULL,
                                  kind INTEGER NOT NULL, at INTEGER NOT NULL,
                                  by TEXT, message TEXT, name TEXT);
CREATE TABLE catalogue_details (uri TEXT NOT NULL, epoch INTEGER NOT NULL,
                                fetched_at INTEGER NOT NULL, source INTEGER NOT NULL,
                                record TEXT NOT NULL, PRIMARY KEY (uri, epoch));
";

/// The tables, each with the columns beside `key` and `record`.
const TABLES: [(&str, &[&str]); 9] = [
    ("meta", &[]),
    ("rooms", &["uri"]),
    ("people", &["user"]),
    ("clients", &["user"]),
    ("messages", &["room", "seq"]),
    ("bans", &["room"]),
    ("read_positions", &["room"]),
    ("pending_attachments", &[]),
    ("tombstones", &[]),
];

/// The `meta` rows.
const USER: &str = "user";
const EXT: &str = "ext";
const NEXT_SEQ: &str = "nextSeq";
/// [`State::tombstone_generation`]. A database without it was saved
/// before tombstones had generations: 0.
const TOMBSTONE_GENERATION: &str = "tombstoneGeneration";
/// [`State::queued_changes`], written only when there are any (bead
/// mimid-7n7n.30). A database without it has none.
const QUEUED_CHANGES: &str = "queuedChanges";
/// [`State::lifted_bans`], written only when there are any (bead
/// mimid-7n7n.30). A database without it has none.
const LIFTED_BANS: &str = "liftedBans";
/// [`State::system_chat`], written only when there is one (bead
/// mimid-7n7n.28, step 2). A database without it has none.
const SYSTEM_CHAT: &str = "systemChat";
/// [`State::self_state_queue`], written only when there are any (bead
/// mimid-7n7n.23.7). A database without it has none.
const SELF_STATE_QUEUE: &str = "selfStateQueue";
/// [`State::forgotten_blocks`], written only when there are any
/// (decision mimid-1wgh.251). A database without it has none.
const FORGOTTEN_BLOCKS: &str = "forgottenBlocks";
/// [`State::self_room_watch`], written only when it holds anything (bead
/// mimid-7n7n.23.8). A database without it knows no self room's leaves.
const SELF_ROOM_WATCH: &str = "selfRoomWatch";
/// [`State::pending_reads`], written only when it holds anything (bead
/// mimid-7n7n.23.9). A database without it holds no reads.
const PENDING_READS: &str = "pendingReads";
/// [`State::self_room_migration`], written only when it holds anything
/// (bead mimid-7n7n.23.11). A database without it has not migrated.
const SELF_ROOM_MIGRATION: &str = "selfRoomMigration";
/// [`State::unechoed_ops`], written only when there are any (decisions
/// mimid-1wgh.258, mimid-1wgh.259). A database without it waits for no
/// echo. The row keeps the name it had when it held blocks only, and a
/// key in that row's form, a bare user URI, is read as that user's
/// `block/` key ([`unechoed_ops`]).
const UNECHOED_OPS: &str = "unechoedBlocks";

/// One row: the columns beside `key` and `record`, and the record's JSON.
#[derive(Debug, Clone, PartialEq)]
struct Row {
    columns: Vec<rusqlite::types::Value>,
    record: String,
}

/// Every row of a state, by table and key.
type Rows = BTreeMap<&'static str, BTreeMap<String, Row>>;

fn malformed(why: impl Into<String>) -> FileError {
    FileError::Malformed(why.into())
}

/// The meta row `unechoedBlocks` as [`State::unechoed_ops`]: a key
/// written before decision mimid-1wgh.259, a bare user URI that was
/// waiting for its block's echo, becomes that user's `block/` key.
fn unechoed_ops(row: BTreeMap<String, String>) -> BTreeMap<String, String> {
    use crate::self_state::merge::Key;
    row.into_iter()
        .map(|(name, id)| match Key::from_name(&name) {
            Some(key) => (key.name().unwrap_or(name), id),
            None => (
                Key::Block(mimid_agent_core::uri::normalized_uri(&name).into_owned())
                    .name()
                    .unwrap_or(name),
                id,
            ),
        })
        .collect()
}

fn json<T: Serialize>(value: &T) -> Result<String, FileError> {
    serde_json::to_string(value).map_err(|e| malformed(e.to_string()))
}

fn text(value: &str) -> rusqlite::types::Value {
    rusqlite::types::Value::Text(value.to_owned())
}

/// `state` as rows.
fn rows_of(state: &State) -> Result<Rows, FileError> {
    let mut rows = Rows::new();
    let mut put = |table: &'static str, key: String, columns, record| {
        rows.entry(table)
            .or_default()
            .insert(key, Row { columns, record });
    };
    put("meta", USER.to_owned(), vec![], json(&state.user)?);
    put("meta", EXT.to_owned(), vec![], json(&state.ext)?);
    put("meta", NEXT_SEQ.to_owned(), vec![], json(&state.next_seq)?);
    put(
        "meta",
        TOMBSTONE_GENERATION.to_owned(),
        vec![],
        json(&state.tombstone_generation)?,
    );
    if !state.queued_changes.is_empty() {
        put(
            "meta",
            QUEUED_CHANGES.to_owned(),
            vec![],
            json(&state.queued_changes)?,
        );
    }
    if !state.lifted_bans.is_empty() {
        put(
            "meta",
            LIFTED_BANS.to_owned(),
            vec![],
            json(&state.lifted_bans)?,
        );
    }
    if let Some(chat) = &state.system_chat {
        put("meta", SYSTEM_CHAT.to_owned(), vec![], json(chat)?);
    }
    if !state.self_state_queue.is_empty() {
        put(
            "meta",
            SELF_STATE_QUEUE.to_owned(),
            vec![],
            json(&state.self_state_queue)?,
        );
    }
    if !state.forgotten_blocks.is_empty() {
        put(
            "meta",
            FORGOTTEN_BLOCKS.to_owned(),
            vec![],
            json(&state.forgotten_blocks)?,
        );
    }
    if state.self_room_watch != crate::self_state::snapshot::SnapshotWatch::default() {
        put(
            "meta",
            SELF_ROOM_WATCH.to_owned(),
            vec![],
            json(&state.self_room_watch)?,
        );
    }
    if state.pending_reads != crate::self_state::read_timer::PendingReads::default() {
        put(
            "meta",
            PENDING_READS.to_owned(),
            vec![],
            json(&state.pending_reads)?,
        );
    }
    if state.self_room_migration != crate::self_state::migrate::Migration::default() {
        put(
            "meta",
            SELF_ROOM_MIGRATION.to_owned(),
            vec![],
            json(&state.self_room_migration)?,
        );
    }
    if !state.unechoed_ops.is_empty() {
        put(
            "meta",
            UNECHOED_OPS.to_owned(),
            vec![],
            json(&state.unechoed_ops)?,
        );
    }
    for r in state.rooms.values() {
        put("rooms", r.key.clone(), vec![text(&r.uri)], json(r)?);
    }
    for p in state.people.values() {
        put("people", p.key.clone(), vec![text(&p.user)], json(p)?);
    }
    for c in state.clients.values() {
        put("clients", c.key.clone(), vec![text(&c.user)], json(c)?);
    }
    for m in state.messages.values() {
        let seq = i64::try_from(m.seq).map_err(|_| malformed("a sequence number past i64"))?;
        put(
            "messages",
            m.key.clone(),
            vec![text(&m.room), rusqlite::types::Value::Integer(seq)],
            json(m)?,
        );
    }
    for b in state.bans.values() {
        put("bans", b.key.clone(), vec![text(&b.room)], json(b)?);
    }
    for r in state.read_positions.values() {
        put(
            "read_positions",
            r.key.clone(),
            vec![text(&r.room)],
            json(r)?,
        );
    }
    // Kept in order: the key is the position, zero-padded.
    for (i, p) in state.pending_attachments.iter().enumerate() {
        put("pending_attachments", format!("{i:010}"), vec![], json(p)?);
    }
    for t in &state.tombstones {
        let record = json(t)?;
        put("tombstones", record.clone(), vec![], record);
    }
    Ok(rows)
}

/// The store's SQLite database (see the module documentation).
pub struct Database {
    path: PathBuf,
    connection: Connection,
    /// The rows as last read or written.
    saved: Rows,
    /// The catalogue as last read or written.
    saved_catalogue: Catalogue,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Database {
    /// Opens the database at `path`, creating it 0600 if it does not exist,
    /// and the store's tables in it if it has none: the agent's database
    /// ([`crate::Store::open_database`]), or any file of its own.
    ///
    /// # Errors
    ///
    /// [`FileError::Io`] if the file cannot be created,
    /// [`FileError::Database`] if SQLite fails, and
    /// [`FileError::Malformed`] for a schema this version does not know.
    pub fn open(path: &Path) -> Result<Self, FileError> {
        // Created 0600 first, so SQLite never makes it with wider
        // permissions; its `-wal` and `-shm` files take the file's.
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path).map_err(|source| FileError::Io {
            path: path.to_owned(),
            source,
        })?;
        let database = |source| FileError::Database {
            path: path.to_owned(),
            source,
        };
        let mut connection = Connection::open(path).map_err(database)?;
        // A deleted record's text is overwritten, not left in a free page
        // (a deleted chat, §7.9). With a log the zeroed page reaches
        // `mimid.sqlite` at the next checkpoint, not at the commit.
        connection
            .pragma_update(None, "secure_delete", true)
            .map_err(database)?;
        connection.busy_timeout(BUSY_TIMEOUT).map_err(database)?;
        // A write-ahead log, so a writer among the four connections this
        // process opens on the file stops excluding every reader and a
        // commit fsyncs once instead of four times (decision
        // mimid-1wgh.134, §7.37). The mode belongs to the database, not to
        // the connection, so each of the four sets it and the file's mode
        // does not depend on which opens first; the cost is a pragma that
        // returns `wal` and changes nothing. After `busy_timeout`, so it
        // waits for another connection rather than failing at once.
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(database)?;
        // Commits are not flushed to the device (decision mimid-1wgh.134
        // took the fsyncs; this gives them back). What NORMAL gives up is
        // the last commits to a power loss or an operating-system crash:
        // a transaction stays atomic, the database stays consistent, and
        // a commit survives a crash of this process, which is the case
        // the outbox and the ratchet-generation hazard are about. Per
        // connection, unlike journal_mode, so all four set it.
        connection
            .pragma_update(None, "synchronous", "NORMAL")
            .map_err(database)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database)?;
        tx.execute_batch(SCHEMA_VERSIONS).map_err(database)?;
        let version: Option<i64> = tx
            .query_row(
                "SELECT version FROM schema_version WHERE part = ?1",
                [SCHEMA_PART],
                |row| row.get(0),
            )
            .optional()
            .map_err(database)?;
        match version {
            None => {
                tx.execute_batch(SCHEMA).map_err(database)?;
                tx.execute(
                    "INSERT INTO schema_version (part, version) VALUES (?1, ?2)",
                    params![SCHEMA_PART, SCHEMA_VERSION],
                )
                .map_err(database)?;
                tx.commit().map_err(database)?;
            }
            Some(SCHEMA_VERSION) => drop(tx),
            Some(version @ 12..=14) => {
                let steps = [MIGRATE_FROM_12, MIGRATE_FROM_13, MIGRATE_FROM_14];
                for step in &steps[usize::try_from(version - 12).unwrap_or_default()..] {
                    tx.execute_batch(step).map_err(database)?;
                }
                tx.commit().map_err(database)?;
            }
            Some(other) => {
                return Err(malformed(format!(
                    "schema version {other}; this agent reads only version \
                     {SCHEMA_VERSION}, and converts only one of version 12, 13 or 14"
                )));
            }
        }
        Ok(Self {
            path: path.to_owned(),
            connection,
            saved: Rows::new(),
            saved_catalogue: Catalogue::default(),
        })
    }

    fn error(&self) -> impl FnOnce(rusqlite::Error) -> FileError + '_ {
        |source| FileError::Database {
            path: self.path.clone(),
            source,
        }
    }

    /// The rows of `table`.
    fn read_table(
        &self,
        table: &str,
        columns: &[&str],
    ) -> Result<BTreeMap<String, Row>, FileError> {
        let mut select = String::from("SELECT key, record");
        for c in columns {
            select.push_str(", ");
            select.push_str(c);
        }
        select.push_str(" FROM ");
        select.push_str(table);
        let mut statement = self.connection.prepare(&select).map_err(self.error())?;
        let rows = statement
            .query_map([], |row| {
                let key: String = row.get(0)?;
                let record: String = row.get(1)?;
                let columns = (0..columns.len())
                    .map(|i| row.get::<_, rusqlite::types::Value>(i + 2))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((key, Row { columns, record }))
            })
            .map_err(self.error())?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (key, row) = row.map_err(self.error())?;
            out.insert(key, row);
        }
        Ok(out)
    }

    /// `user`'s state, or `None` if the database holds no store yet.
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails, and
    /// [`FileError::Malformed`] if the store is another user's or a row
    /// does not hold its record.
    pub fn load(&mut self, user: &str) -> Result<Option<State>, FileError> {
        let stored: Option<String> = self
            .connection
            .query_row("SELECT record FROM meta WHERE key = ?1", [USER], |row| {
                row.get(0)
            })
            .optional()
            .map_err(self.error())?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        let stored: String = from_json("meta", USER, &stored)?;
        if stored != user {
            return Err(malformed(format!("user {stored} is not this one")));
        }
        let mut rows = Rows::new();
        for (table, columns) in TABLES {
            rows.insert(table, self.read_table(table, columns)?);
        }
        let mut state = State::new(user);
        let meta = &rows["meta"];
        if let Some(row) = meta.get(EXT) {
            state.ext = from_json("meta", EXT, &row.record)?;
        }
        if let Some(row) = meta.get(NEXT_SEQ) {
            state.next_seq = from_json("meta", NEXT_SEQ, &row.record)?;
        }
        if let Some(row) = meta.get(TOMBSTONE_GENERATION) {
            state.tombstone_generation = from_json("meta", TOMBSTONE_GENERATION, &row.record)?;
        }
        if let Some(row) = meta.get(QUEUED_CHANGES) {
            state.queued_changes = from_json("meta", QUEUED_CHANGES, &row.record)?;
        }
        if let Some(row) = meta.get(LIFTED_BANS) {
            state.lifted_bans = from_json("meta", LIFTED_BANS, &row.record)?;
        }
        if let Some(row) = meta.get(SYSTEM_CHAT) {
            state.system_chat = Some(from_json("meta", SYSTEM_CHAT, &row.record)?);
        }
        if let Some(row) = meta.get(SELF_STATE_QUEUE) {
            state.self_state_queue = from_json("meta", SELF_STATE_QUEUE, &row.record)?;
        }
        if let Some(row) = meta.get(FORGOTTEN_BLOCKS) {
            state.forgotten_blocks = from_json("meta", FORGOTTEN_BLOCKS, &row.record)?;
        }
        if let Some(row) = meta.get(SELF_ROOM_WATCH) {
            state.self_room_watch = from_json("meta", SELF_ROOM_WATCH, &row.record)?;
        }
        if let Some(row) = meta.get(PENDING_READS) {
            state.pending_reads = from_json("meta", PENDING_READS, &row.record)?;
        }
        if let Some(row) = meta.get(SELF_ROOM_MIGRATION) {
            state.self_room_migration = from_json("meta", SELF_ROOM_MIGRATION, &row.record)?;
        }
        if let Some(row) = meta.get(UNECHOED_OPS) {
            state.unechoed_ops = unechoed_ops(from_json("meta", UNECHOED_OPS, &row.record)?);
        }
        state.rooms = keyed::<Room>(&rows["rooms"], "rooms", |r| &r.key)?;
        state.people = keyed::<Person>(&rows["people"], "people", |r| &r.key)?;
        state.clients = keyed::<Client>(&rows["clients"], "clients", |r| &r.key)?;
        state.messages = keyed::<Message>(&rows["messages"], "messages", |r| &r.key)?;
        state.bans = keyed::<Ban>(&rows["bans"], "bans", |r| &r.key)?;
        state.read_positions =
            keyed::<ReadPosition>(&rows["read_positions"], "read_positions", |r| &r.key)?;
        for (key, row) in &rows["pending_attachments"] {
            let p: PendingAttachment = from_json("pending_attachments", key, &row.record)?;
            state.pending_attachments.push(p);
        }
        for (key, row) in &rows["tombstones"] {
            let t: Tombstone = from_json("tombstones", key, &row.record)?;
            state.tombstones.insert(t);
        }
        state.catalogue = self.read_catalogue()?;
        state.reindex();
        // What is saved is what this state writes, so a record written
        // in another form is written again at the next save.
        self.saved = rows;
        self.saved_catalogue = state.catalogue.clone();
        Ok(Some(state))
    }

    /// Writes what in `state` differs from what was last read or written,
    /// in one transaction; returns how many rows it wrote or deleted.
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails, and
    /// [`FileError::Malformed`] if a record cannot be encoded. Nothing is
    /// then written.
    pub fn save(&mut self, state: &State) -> Result<usize, FileError> {
        self.save_with(state, |_| Ok(()))
    }

    /// [`Database::save`], with `also` run in the same transaction after
    /// the rows are written and before the commit (the agent's
    /// acknowledgement, `Agent::acknowledge_in`).
    ///
    /// # Errors
    ///
    /// Those of [`Database::save`], and the error of `also`. Nothing is
    /// then written.
    pub fn save_with(
        &mut self,
        state: &State,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), FileError>,
    ) -> Result<usize, FileError> {
        let rows = rows_of(state)?;
        let empty = BTreeMap::new();
        let path = self.path.clone();
        let database = |source| FileError::Database {
            path: path.clone(),
            source,
        };
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database)?;
        let mut written = 0;
        for (table, columns) in TABLES {
            let now = rows.get(table).unwrap_or(&empty);
            let before = self.saved.get(table).unwrap_or(&empty);
            let mut insert = format!("INSERT OR REPLACE INTO {table} (key, record");
            for c in columns {
                insert.push_str(", ");
                insert.push_str(c);
            }
            insert.push_str(") VALUES (?1, ?2");
            for i in 0..columns.len() {
                insert.push_str(&format!(", ?{}", i + 3));
            }
            insert.push(')');
            for (key, row) in now {
                if before.get(key) == Some(row) {
                    continue;
                }
                let mut values: Vec<rusqlite::types::Value> = vec![text(key), text(&row.record)];
                values.extend(row.columns.iter().cloned());
                tx.execute(&insert, rusqlite::params_from_iter(values))
                    .map_err(database)?;
                written += 1;
            }
            for key in before.keys() {
                if !now.contains_key(key) {
                    tx.execute(&format!("DELETE FROM {table} WHERE key = ?1"), params![key])
                        .map_err(database)?;
                    written += 1;
                }
            }
        }
        written += write_catalogue(&tx, &self.saved_catalogue, &state.catalogue)?;
        also(&tx)?;
        tx.commit().map_err(database)?;
        self.saved = rows;
        if self.saved_catalogue != state.catalogue {
            self.saved_catalogue = state.catalogue.clone();
        }
        Ok(written)
    }

    /// Whether the database holds a store.
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub fn holds_store(&self) -> Result<bool, FileError> {
        self.connection
            .query_row("SELECT 1 FROM meta WHERE key = ?1", [USER], |_| Ok(()))
            .optional()
            .map(|found| found.is_some())
            .map_err(self.error())
    }
}

impl Database {
    /// The self-state registers and watermark as last written.
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails, and
    /// [`FileError::Malformed`] if a row does not decode, is not under its
    /// own key and version, or the rows break a limit of the table.
    pub fn load_self_state(&self) -> Result<SelfStateTable, FileError> {
        let mut statement = self
            .connection
            .prepare("SELECT kind, key, accepted_at, message_id, entry FROM self_state")
            .map_err(self.error())?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            })
            .map_err(self.error())?;
        let mut entries = Vec::new();
        for row in rows {
            let (kind, key, accepted_at, message_id, entry) = row.map_err(self.error())?;
            let entry = stored_entry(&entry)?;
            let stored_key = SelfStateKey::of(&entry.entry);
            if stored_key.kind().cast_signed() != kind || stored_key.as_bytes() != key {
                return Err(malformed("a self_state row is not under its own key"));
            }
            if entry.accepted_at.cast_signed() != accepted_at
                || entry.message_id.0.as_slice() != message_id
            {
                return Err(malformed("a self_state row is not under its own version"));
            }
            entries.push(entry);
        }
        let watermark = self
            .connection
            .query_row(
                "SELECT accepted_at, message_id FROM self_state_watermark WHERE id = 0",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .map_err(self.error())?
            .map(|(accepted_at, message_id)| {
                let message_id = <[u8; 32]>::try_from(message_id)
                    .map_err(|_| malformed("the self-state watermark's message ID"))?;
                Ok::<_, FileError>(Version {
                    accepted_at: accepted_at.cast_unsigned(),
                    message_id: mimi_content::MessageId(message_id),
                })
            })
            .transpose()?;
        SelfStateTable::from_stored(entries, watermark).map_err(|e| malformed(e.to_string()))
    }

    /// Writes what changed in `table` in a transaction of its own and
    /// marks it written; returns how many rows it wrote or deleted.
    ///
    /// # Errors
    ///
    /// Those of [`write_self_state`]; nothing is then written, and
    /// `table` still holds its changes.
    pub fn save_self_state(&mut self, table: &mut SelfStateTable) -> Result<usize, FileError> {
        let path = self.path.clone();
        let database = |source| FileError::Database {
            path: path.clone(),
            source,
        };
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database)?;
        let written = write_self_state(&tx, table)?;
        tx.commit().map_err(database)?;
        table.written();
        Ok(written)
    }
}

/// Writes the registers and watermark that changed in `table` in `tx`,
/// the caller's transaction (a sync's, with [`Database::save_with`]), and
/// returns how many rows it wrote or deleted. The caller calls
/// [`SelfStateTable::written`] once `tx` has committed.
///
/// # Errors
///
/// [`FileError::Malformed`] if SQLite fails or an entry cannot be
/// encoded; the transaction should then be dropped.
pub fn write_self_state(tx: &Transaction<'_>, table: &SelfStateTable) -> Result<usize, FileError> {
    let sql = |e: rusqlite::Error| malformed(format!("writing self-state: {e}"));
    let (changed, watermark_changed) = table.changes();
    let mut written = 0;
    for key in changed {
        let kind = key.kind().cast_signed();
        match table.get(key) {
            Some(entry) => {
                let encoded = SelfState::Snapshot(Snapshot {
                    entries: vec![entry.clone()],
                    watermark: None,
                })
                .encode()
                .map_err(|e| malformed(format!("a self-state entry: {e}")))?;
                tx.execute(
                    "INSERT OR REPLACE INTO self_state (kind, key, accepted_at, message_id, entry) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        kind,
                        key.as_bytes(),
                        entry.accepted_at.cast_signed(),
                        entry.message_id.0.as_slice(),
                        encoded
                    ],
                )
                .map_err(sql)?;
            }
            None => {
                tx.execute(
                    "DELETE FROM self_state WHERE kind = ?1 AND key = ?2",
                    params![kind, key.as_bytes()],
                )
                .map_err(sql)?;
            }
        }
        written += 1;
    }
    if watermark_changed {
        match table.watermark() {
            Some(w) => tx.execute(
                "INSERT OR REPLACE INTO self_state_watermark (id, accepted_at, message_id) \
                 VALUES (0, ?1, ?2)",
                params![w.accepted_at.cast_signed(), w.message_id.0.as_slice()],
            ),
            None => tx.execute("DELETE FROM self_state_watermark", []),
        }
        .map_err(sql)?;
        written += 1;
    }
    Ok(written)
}

/// One row of `catalogue_sightings`, as SQLite gives it.
type SightingRow = (
    i64,
    String,
    i64,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
);

impl Database {
    /// The catalogue's three tables, checked as strictly as the rules that
    /// wrote them ([`Catalogue`]).
    fn read_catalogue(&self) -> Result<Catalogue, FileError> {
        let rooms = self
            .query_rows(
                "SELECT uri, first_met, last_met, ext FROM catalogue_rooms",
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )?
            .into_iter()
            .map(|(uri, first, last, ext)| {
                Ok(CatalogueRoom {
                    ext: from_json("catalogue_rooms", &uri, &ext)?,
                    uri,
                    first_met: first.cast_unsigned(),
                    last_met: last.cast_unsigned(),
                })
            })
            .collect::<Result<Vec<_>, FileError>>()?;
        let sightings = self
            .query_rows(
                "SELECT id, uri, kind, at, by, message, name FROM catalogue_sightings",
                |row| -> rusqlite::Result<SightingRow> {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )?
            .into_iter()
            .map(|(id, uri, kind, at, by, message, name)| {
                Ok(Sighting {
                    id: u64::try_from(id)
                        .map_err(|_| malformed(format!("catalogue sighting id {id}")))?,
                    kind: SightingKind::from_number(kind).ok_or_else(|| {
                        malformed(format!("catalogue sighting {id}: kind {kind}"))
                    })?,
                    uri,
                    at: at.cast_unsigned(),
                    by,
                    message,
                    name,
                })
            })
            .collect::<Result<Vec<_>, FileError>>()?;
        let details = self
            .query_rows(
                "SELECT uri, epoch, fetched_at, source, record FROM catalogue_details",
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )?
            .into_iter()
            .map(|(uri, epoch, fetched_at, source, record)| {
                Ok(CatalogueDetails {
                    source: DetailsSource::from_number(source).ok_or_else(|| {
                        malformed(format!("catalogue details of {uri}: source {source}"))
                    })?,
                    record: from_json("catalogue_details", &uri, &record)?,
                    uri,
                    epoch: epoch.cast_unsigned(),
                    fetched_at: fetched_at.cast_unsigned(),
                })
            })
            .collect::<Result<Vec<_>, FileError>>()?;
        Catalogue::from_rows(rooms, sightings, details).map_err(malformed)
    }

    /// Every row `sql` selects, each as `read` makes it.
    fn query_rows<T>(
        &self,
        sql: &str,
        read: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, FileError> {
        let mut statement = self.connection.prepare(sql).map_err(self.error())?;
        let rows = statement.query_map([], read).map_err(self.error())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(self.error())
    }
}

/// Writes in `tx` what differs between `before`, the catalogue as last
/// read or written, and `now`, and returns how many rows it wrote or
/// deleted. A room equal in both is passed over without a write. Of one
/// that is not, a changed room row is replaced, sightings are inserted
/// and deleted by id (a sighting is never rewritten), and a changed
/// details row is replaced. A room gone takes its rows with it.
fn write_catalogue(
    tx: &Transaction<'_>,
    before: &Catalogue,
    now: &Catalogue,
) -> Result<usize, FileError> {
    let sql = |e: rusqlite::Error| malformed(format!("writing the catalogue: {e}"));
    let (before, now) = (before.rows(), now.rows());
    let mut written = 0;
    for uri in before.keys().filter(|uri| !now.contains_key(*uri)) {
        for table in [
            "catalogue_rooms",
            "catalogue_sightings",
            "catalogue_details",
        ] {
            written += tx
                .execute(&format!("DELETE FROM {table} WHERE uri = ?1"), [uri])
                .map_err(sql)?;
        }
    }
    for (uri, entry) in now {
        let old = before.get(uri);
        if old == Some(entry) {
            continue;
        }
        if old.map(|o| &o.room) != Some(&entry.room) {
            tx.execute(
                "INSERT OR REPLACE INTO catalogue_rooms (uri, first_met, last_met, ext) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    uri,
                    entry.room.first_met.cast_signed(),
                    entry.room.last_met.cast_signed(),
                    json(&entry.room.ext)?
                ],
            )
            .map_err(sql)?;
            written += 1;
        }
        let old_sightings: BTreeMap<u64, &Sighting> = old
            .map(|o| o.sightings.iter().map(|s| (s.id, s)).collect())
            .unwrap_or_default();
        let new_ids: std::collections::BTreeSet<u64> =
            entry.sightings.iter().map(|s| s.id).collect();
        for id in old_sightings.keys().filter(|id| !new_ids.contains(*id)) {
            written += tx
                .execute(
                    "DELETE FROM catalogue_sightings WHERE id = ?1",
                    [id.cast_signed()],
                )
                .map_err(sql)?;
        }
        for s in &entry.sightings {
            if old_sightings.get(&s.id) == Some(&s) {
                continue;
            }
            tx.execute(
                "INSERT OR REPLACE INTO catalogue_sightings \
                 (id, uri, kind, at, by, message, name) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    s.id.cast_signed(),
                    s.uri,
                    s.kind.number(),
                    s.at.cast_signed(),
                    s.by,
                    s.message,
                    s.name
                ],
            )
            .map_err(sql)?;
            written += 1;
        }
        if old.and_then(|o| o.details.as_ref()) != entry.details.as_ref() {
            written += tx
                .execute("DELETE FROM catalogue_details WHERE uri = ?1", [uri])
                .map_err(sql)?;
            if let Some(d) = &entry.details {
                tx.execute(
                    "INSERT INTO catalogue_details (uri, epoch, fetched_at, source, record) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        uri,
                        d.epoch.cast_signed(),
                        d.fetched_at.cast_signed(),
                        d.source.number(),
                        json(&d.record)?
                    ],
                )
                .map_err(sql)?;
                written += 1;
            }
        }
    }
    Ok(written)
}

/// The one entry of a `self_state` row's `entry`.
fn stored_entry(encoded: &[u8]) -> Result<VersionedEntry, FileError> {
    match SelfState::decode(encoded) {
        Ok(SelfState::Snapshot(Snapshot {
            mut entries,
            watermark: None,
        })) if entries.len() == 1 => Ok(entries.remove(0)),
        Ok(_) => Err(malformed("a self_state row holds other than one entry")),
        Err(e) => Err(malformed(format!("a self_state row: {e}"))),
    }
}

fn from_json<T: DeserializeOwned>(table: &str, key: &str, record: &str) -> Result<T, FileError> {
    serde_json::from_str(record).map_err(|e| malformed(format!("{table} {key}: {e}")))
}

/// The records of `rows`, each of which must be under its own key.
fn keyed<R: DeserializeOwned>(
    rows: &BTreeMap<String, Row>,
    table: &str,
    key: impl Fn(&R) -> &Key,
) -> Result<BTreeMap<Key, R>, FileError> {
    let mut out = BTreeMap::new();
    for (k, row) in rows {
        let record: R = from_json(table, k, &row.record)?;
        if key(&record) != k {
            return Err(malformed(format!("{table} {k} holds another key")));
        }
        out.insert(k.clone(), record);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every connection the agent opens on its database commits without
    /// waiting for the device: `synchronous` is NORMAL, not SQLite's
    /// default FULL.
    ///
    /// What that gives up is the last commits to a power loss or an
    /// operating-system crash. A transaction stays atomic, the database
    /// stays consistent, and a commit survives a crash of this process,
    /// which is the case the outbox and the ratchet-generation hazard
    /// are about (docs/design/agent-frontends.md section 3 step 10).
    ///
    /// Per connection, unlike `journal_mode`, so each of the four the
    /// process opens sets it and each is asserted where it is set.
    #[test]
    fn the_connection_does_not_flush_on_every_commit() {
        let dir = tempfile::tempdir().unwrap();
        let database = Database::open(&dir.path().join("x.sqlite")).unwrap();
        let synchronous: i64 = database
            .connection
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 1, "NORMAL (1), not FULL (2)");
    }
}
