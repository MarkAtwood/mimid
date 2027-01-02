//! The store's database (docs/design/agent-frontends.md §7.10, §3 step 9): the
//! store's tables in the agent's own SQLite database, `mimid.sqlite` in its
//! state directory (0600; [`mimid_agent_core::DATABASE_FILE`]), beside
//! OpenMLS's state, the agent's state and its delivery journal. The store
//! reaches it through a connection of its own, so its saves do not wait for
//! the agent's lock; SQLite keeps writers one at a time.
//!
//! The database serves many users (docs/design/multi-user-agent.md §2.2;
//! bead mimid-vc8m.3): every table here has `user_id`, the user's row in
//! mimid-agent-core's `users`, first in its primary key, and a
//! [`Database`] reads and writes one user's rows only. So the `meta`
//! rows, the next sequence number of the user's messages among them, are
//! each user's own.
//!
//! One table per record type, each row a record by its user and key: the
//! record as JSON (the serde form of [`crate::record`]) in `record`, and
//! beside it the columns that name its room or user. The store holds every record in
//! memory ([`State`], with its own lookup indexes), so the database is read
//! whole once at start and otherwise only written by key: it has no index
//! beyond the primary keys. The schema version is the `store` row of the
//! database's `schema_version` table ([`SCHEMA_VERSION`]), which the agent's
//! tables share (`agent` row), not SQLite's `user_version`, which is one per
//! database. The `uploads` table of the user's upload records (bead
//! mimid-hehk.323) has a version of its own, the `uploads` row: it is
//! additive, so a database of store version 16 gains it on its next open
//! without a conversion of the records. The receiver's `fetched_parts`
//! and the sender's `sent_parts` attachment indexes (bead
//! mimid-1wgh.177.1.45) share the `attachment_reuse` row the same way;
//! both hold an ExternalPart's key material, so they are not dumpable to
//! a terminal.
//!
//! [`Database::save`] writes what changed since the last save or load, and
//! nothing else, in one transaction, so a crash leaves the database as
//! the last save left it. `Database::save_with` runs more in that
//! transaction: [`crate::Store::sync`] acknowledges there what the agent
//! delivered (`Agent::acknowledge_in`), so the records of a delivery and
//! its acknowledgement commit together. A store starts from an empty
//! database; there is no conversion from the `chat.json` mimid-agent-jmap
//! kept before the store (Mark, §7.10), from the `chat.sqlite` of schema
//! version 2, or from the single-user database of the versions before
//! [`SCHEMA_VERSION`], which is refused with [`FileError::OldSchema`] and
//! left as it was (Mark, 2026-12-10). One of a later version is refused
//! too.
//!
//! The blobs a user's records and front ends name are that user's rows of
//! `blob_refs`, by the blob's SHA-256 in hex (`Database::save_with`):
//! the blob files are shared by every user, and one is deleted only when
//! no user names it (note §2.3; [`Database::blobs_of_others`]).
//!
//! The self-state registers ([`crate::self_state::merge`]) are kept apart
//! from the records, because a [`State`] does not hold them: the
//! `self_state` table has one row per register of a user's, by its op kind and key
//! (the normalized user or room URI, or an unknown op's bytes), with its
//! version in `accepted_at` and `message_id` and the entry itself in
//! `entry`, encoded as a one-entry self-state Snapshot (§6.2) so that
//! loading decodes it as strictly as a received one. `self_state_watermark`
//! holds the eviction watermark in the user's one row, or no row (decision
//! mimid-1wgh.239). `write_self_state` writes the registers that changed
//! in the caller's transaction. Times and kinds are `u64` and SQLite
//! integers are `i64`: the columns hold the same 64 bits, so one past
//! `i64::MAX` reads as negative by hand; the entry is authoritative.
//!
//! The room catalogue ([`crate::catalogue`]; docs/design/room-catalogue.md
//! §4.1) has three tables of its own, with a column per field rather than
//! a record as JSON: `catalogue_rooms` by user and room URI,
//! `catalogue_sightings` by user and sighting id (each user's catalogue
//! numbers its own), and `catalogue_details` by user, room URI and epoch.
//! A save
//! compares the catalogue with the one last read or written, room by room,
//! and writes only the rooms that differ; a sighting row is inserted or
//! deleted, never rewritten. Loading checks the rows against the
//! catalogue's bounds and refuses a database that breaks one.
//!
//! # Limitations
//!
//! - Each save serializes every record to find what changed: no disk work
//!   for what did not, but CPU in proportion to the history, spent on a
//!   copy of the records (`Prepared`) before the save takes the file's
//!   write gate, so other users' writes do not wait for it (bead
//!   mimid-hehk.6). [`Database`] keeps the JSON of every row as last
//!   written, beside the records the store holds: the history is in
//!   memory more than once, and more during a save.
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
//! - Several connections write the file, each user's agent's and
//!   store's among them; they wait for each other at the file's write
//!   gate (`mimid_agent_core::write_gate`; bead mimid-vc8m.9), which
//!   every transaction here begins under. A writer of another process
//!   is waited for up to [`BUSY_TIMEOUT`], then the save fails and the
//!   next one writes what it would have.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Serialize;
use serde::de::DeserializeOwned;

use mimid_agent_core::write_gate::WriteGate;
use mimid_agent_core::{Tenant, UserId};

use crate::catalogue::Catalogue;
use crate::record::{
    Ban, CatalogueDetails, CatalogueRoom, Client, DetailsSource, Key, Message, Person,
    ReadPosition, Room, Sighting, SightingKind, Tombstone,
};
use crate::self_state::codec::{SelfState, Snapshot, Version, VersionedEntry};
use crate::self_state::merge::{Key as SelfStateKey, SelfStateTable};
use crate::state::{Dirty, State};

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
    /// SQLite failed, as when the disk is full or the file is read-only.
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
    /// before a save ([`crate::Frontend`]). The error it failed with is
    /// the source, so a local report or log shows the reason beneath it
    /// (bead mimid-hehk.354).
    #[error("a front end's part of the plaintext store")]
    Frontend(#[source] crate::FrontendError),
    /// The agent could not acknowledge what the save stored; nothing was
    /// written, and the agent delivers it again.
    #[error("acknowledging what the agent delivered")]
    Acknowledge(#[source] mimid_agent_core::AgentError),
    /// The database is of the single-user layout, which this version does
    /// not read or convert (bead mimid-vc8m.3). Nothing in it was changed.
    #[error("the plaintext store database {path}")]
    OldSchema {
        /// The database file.
        path: PathBuf,
        /// The store's version in it, and the one read.
        #[source]
        old: mimid_agent_core::OldSchema,
    },
}

/// The schema this version reads and writes: 16, the multi-user schema
/// (bead mimid-vc8m.3), with `user_id` first in every table's key and
/// the `blob_refs` table.
///
/// Every earlier version is refused ([`FileError::OldSchema`]) and
/// never converted, so none of them is a layout this code can read.
/// What each added is in the git history and in the beads of epic
/// mimid-qqtk; it is not a caller's concern, because a caller can only
/// meet 16 or a refusal.
pub const SCHEMA_VERSION: i64 = 16;

/// The store's row in `schema_version`.
const SCHEMA_PART: &str = "store";

/// The `uploads` table's row in `schema_version` (bead
/// mimid-hehk.323). It has a version of its own, rather than a bump of
/// [`SCHEMA_VERSION`], because the table is additive: a database of the
/// store's version 16 gains it on its next open, with its records
/// untouched.
const UPLOADS_SCHEMA_PART: &str = "uploads";
/// The version of the `uploads` table.
const UPLOADS_SCHEMA_VERSION: i64 = 1;
/// The per-user upload records: one row per blob a user uploaded, with
/// the time of its latest upload. The key is the user first, like every
/// table of the store's, and the blob second, so recording the same
/// upload again replaces its time instead of counting it twice.
const UPLOADS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS uploads (user_id INTEGER NOT NULL REFERENCES users(id),
                                    blob_id TEXT NOT NULL,
                                    uploaded_at INTEGER NOT NULL,
                                    PRIMARY KEY (user_id, blob_id));
";

/// The attachment reuse indexes' row in `schema_version` (bead
/// mimid-1wgh.177.1.45). Additive like `uploads`, so a database of store
/// version 16 gains it on its next open without a conversion.
const REUSE_SCHEMA_PART: &str = "attachment_reuse";
/// The version of the attachment reuse index tables.
const REUSE_SCHEMA_VERSION: i64 = 1;
/// The receiver's fetched-ciphertext index and the sender's
/// earlier-upload index, each a row per user and key. Both hold an
/// ExternalPart's key material in `record`, so [`crate::dump`] treats
/// them as secret. `fetched_parts` is keyed by the two mimi-content-10
/// §4.5 fields that name the stored content; `sent_parts` by the
/// lowercase hex SHA-256 of the plaintext.
const REUSE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS fetched_parts (user_id INTEGER NOT NULL REFERENCES users(id),
                                          hash_alg INTEGER NOT NULL,
                                          content_hash BLOB NOT NULL,
                                          record TEXT NOT NULL,
                                          PRIMARY KEY (user_id, hash_alg, content_hash));
CREATE TABLE IF NOT EXISTS sent_parts (user_id INTEGER NOT NULL REFERENCES users(id),
                                       plaintext_sha256 TEXT NOT NULL,
                                       record TEXT NOT NULL,
                                       PRIMARY KEY (user_id, plaintext_sha256));
";

/// Makes an additive schema's tables and records its version, or refuses
/// a later one. Used by `uploads` and the attachment reuse indexes, each
/// of which a store database of any records schema can gain on its next
/// open.
fn ensure_additive_schema(
    gate: &Arc<WriteGate>,
    connection: &mut Connection,
    path: &Path,
    part: &str,
    version: i64,
    schema: &str,
) -> Result<(), FileError> {
    let database = |source| FileError::Database {
        path: path.to_owned(),
        source,
    };
    let tx = gate.begin(connection).map_err(database)?;
    let found: Option<i64> = tx
        .query_row(
            "SELECT version FROM schema_version WHERE part = ?1",
            [part],
            |row| row.get(0),
        )
        .optional()
        .map_err(database)?;
    match found {
        None => {
            tx.execute_batch(schema).map_err(database)?;
            tx.execute(
                "INSERT INTO schema_version (part, version) VALUES (?1, ?2)",
                params![part, version],
            )
            .map_err(database)?;
            tx.commit().map_err(database)?;
        }
        Some(found) if found == version => {
            tx.execute_batch(schema).map_err(database)?;
            tx.commit().map_err(database)?;
        }
        Some(other) => {
            return Err(malformed(format!(
                "{part} schema version {other}; this agent reads only version {version}"
            )));
        }
    }
    Ok(())
}

/// How long a statement waits for the agent's write lock.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// The table of schema versions the agent's tables share; made only if
/// missing, as mimid-agent-core makes it.
const SCHEMA_VERSIONS: &str = "
CREATE TABLE IF NOT EXISTS schema_version (part TEXT PRIMARY KEY NOT NULL,
                                           version INTEGER NOT NULL);
";

/// The schema's tables, each user's rows by its `user_id` first
/// (mimid-agent-core's `users`, made first if missing).
const SCHEMA: &str = "
CREATE TABLE meta (user_id INTEGER NOT NULL REFERENCES users(id), key TEXT NOT NULL,
                   record TEXT NOT NULL, PRIMARY KEY (user_id, key));
CREATE TABLE rooms (user_id INTEGER NOT NULL REFERENCES users(id), key TEXT NOT NULL,
                    uri TEXT NOT NULL, record TEXT NOT NULL, PRIMARY KEY (user_id, key));
CREATE TABLE people (user_id INTEGER NOT NULL REFERENCES users(id), key TEXT NOT NULL,
                     user TEXT NOT NULL, record TEXT NOT NULL, PRIMARY KEY (user_id, key));
CREATE TABLE clients (user_id INTEGER NOT NULL REFERENCES users(id), key TEXT NOT NULL,
                      user TEXT NOT NULL, record TEXT NOT NULL, PRIMARY KEY (user_id, key));
CREATE TABLE messages (user_id INTEGER NOT NULL REFERENCES users(id), key TEXT NOT NULL,
                       room TEXT NOT NULL, seq INTEGER NOT NULL, record TEXT NOT NULL,
                       PRIMARY KEY (user_id, key));
CREATE TABLE bans (user_id INTEGER NOT NULL REFERENCES users(id), key TEXT NOT NULL,
                   room TEXT NOT NULL, record TEXT NOT NULL, PRIMARY KEY (user_id, key));
CREATE TABLE read_positions (user_id INTEGER NOT NULL REFERENCES users(id), key TEXT NOT NULL,
                             room TEXT NOT NULL, record TEXT NOT NULL,
                             PRIMARY KEY (user_id, key));
CREATE TABLE pending_attachments (user_id INTEGER NOT NULL REFERENCES users(id),
                                  key TEXT NOT NULL, record TEXT NOT NULL,
                                  PRIMARY KEY (user_id, key));
CREATE TABLE tombstones (user_id INTEGER NOT NULL REFERENCES users(id), key TEXT NOT NULL,
                         record TEXT NOT NULL, PRIMARY KEY (user_id, key));
CREATE TABLE self_state (user_id INTEGER NOT NULL REFERENCES users(id),
                         kind INTEGER NOT NULL, key BLOB NOT NULL,
                         accepted_at INTEGER NOT NULL, message_id BLOB NOT NULL,
                         entry BLOB NOT NULL, PRIMARY KEY (user_id, kind, key));
CREATE TABLE self_state_watermark (user_id INTEGER PRIMARY KEY NOT NULL REFERENCES users(id),
                                   accepted_at INTEGER NOT NULL,
                                   message_id BLOB NOT NULL);
CREATE TABLE catalogue_rooms (user_id INTEGER NOT NULL REFERENCES users(id),
                              uri TEXT NOT NULL, first_met INTEGER NOT NULL,
                              last_met INTEGER NOT NULL, ext TEXT NOT NULL,
                              PRIMARY KEY (user_id, uri));
CREATE TABLE catalogue_sightings (user_id INTEGER NOT NULL REFERENCES users(id),
                                  id INTEGER NOT NULL, uri TEXT NOT NULL,
                                  kind INTEGER NOT NULL, at INTEGER NOT NULL,
                                  by TEXT, message TEXT, name TEXT,
                                  PRIMARY KEY (user_id, id));
CREATE TABLE catalogue_details (user_id INTEGER NOT NULL REFERENCES users(id),
                                uri TEXT NOT NULL, epoch INTEGER NOT NULL,
                                fetched_at INTEGER NOT NULL, source INTEGER NOT NULL,
                                record TEXT NOT NULL, PRIMARY KEY (user_id, uri, epoch));
CREATE TABLE blob_refs (user_id INTEGER NOT NULL REFERENCES users(id), hash TEXT NOT NULL,
                        PRIMARY KEY (user_id, hash));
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

/// Hands each [`Database`] its own [`Database::id`].
static NEXT_DATABASE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The tables a save rebuilds whole, the rest of [`TABLES`] being the
/// six [`Dirty`] marks keys in. None of them grows with the history:
/// see [`Dirty`] for why each cannot take a per-key mark.
const WHOLE_TABLES: [&str; 3] = ["meta", "pending_attachments", "tombstones"];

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
/// [`State::pending_receipts`], written only when there are any
/// (decision mimid-1wgh.11.11.4). A database without it holds none.
const PENDING_RECEIPTS: &str = "pendingReceipts";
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

/// A SHA-256 of every row of a state, by table and key: what the
/// database keeps of what it last read or wrote, to tell at the next
/// save which rows changed.
///
/// A digest, not the row, because the row holds the record's whole
/// JSON and a user's history is unbounded (bead mimid-hehk.260). A
/// collision would skip a write; SHA-256 puts that out of reach.
type Saved = BTreeMap<&'static str, BTreeMap<String, [u8; 32]>>;

/// [`Row`]'s SHA-256, over a form no two different rows share: each
/// value is tagged by its type and prefixed by its length, so no run of
/// bytes can be read as a different split of values.
fn digest(row: &Row) -> [u8; 32] {
    use rusqlite::types::Value;
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update((row.columns.len() as u64).to_le_bytes());
    for value in &row.columns {
        let (tag, bytes): (u8, &[u8]) = match value {
            Value::Null => (0, &[]),
            Value::Integer(i) => (1, &i.to_le_bytes()[..]),
            Value::Real(f) => (2, &f.to_le_bytes()[..]),
            Value::Text(t) => (3, t.as_bytes()),
            Value::Blob(b) => (4, b),
        };
        // `bytes` of an Integer or a Real borrows the array the match
        // arm made, so each arm hashes before the next one runs.
        hasher.update([tag]);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    hasher.update((row.record.len() as u64).to_le_bytes());
    hasher.update(row.record.as_bytes());
    hasher.finalize().into()
}

/// A digest as hex, for the message of
/// [`Database::check_against_a_full_rebuild`].
#[cfg(debug_assertions)]
fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// [`digest`] of every row.
fn digests(rows: &Rows) -> Saved {
    rows.iter()
        .map(|(table, table_rows)| {
            let digested = table_rows
                .iter()
                .map(|(key, row)| (key.clone(), digest(row)))
                .collect();
            (*table, digested)
        })
        .collect()
}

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

/// The records of `map` whose rows a save writes: those `marked`, or
/// every one where the save rebuilds the table whole.
fn to_write<'a, V>(
    map: &'a BTreeMap<Key, V>,
    marked: Option<&'a BTreeSet<Key>>,
) -> Box<dyn Iterator<Item = &'a V> + 'a> {
    match marked {
        None => Box::new(map.values()),
        // A marked key with no record was taken out: the save deletes
        // its row, which needs no row built here.
        Some(keys) => Box::new(keys.iter().filter_map(|key| map.get(key))),
    }
}

/// `state` as rows: every one, or, with `dirty`, the rows of the keys
/// it marks together with the whole of [`WHOLE_TABLES`].
fn rows_of(state: &State, dirty: Option<&Dirty>) -> Result<Rows, FileError> {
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
    if !state.pending_receipts.is_empty() {
        put(
            "meta",
            PENDING_RECEIPTS.to_owned(),
            vec![],
            json(&state.pending_receipts)?,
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
    for r in to_write(state.rooms(), dirty.map(|d| &d.rooms)) {
        put("rooms", r.key.clone(), vec![text(&r.uri)], json(r)?);
    }
    for p in to_write(state.people(), dirty.map(|d| &d.people)) {
        put("people", p.key.clone(), vec![text(&p.user)], json(p)?);
    }
    for c in to_write(state.clients(), dirty.map(|d| &d.clients)) {
        put("clients", c.key.clone(), vec![text(&c.user)], json(c)?);
    }
    for m in to_write(state.messages(), dirty.map(|d| &d.messages)) {
        let seq = i64::try_from(m.seq).map_err(|_| malformed("a sequence number past i64"))?;
        put(
            "messages",
            m.key.clone(),
            vec![text(&m.room), rusqlite::types::Value::Integer(seq)],
            json(m)?,
        );
    }
    for b in to_write(state.bans(), dirty.map(|d| &d.bans)) {
        put("bans", b.key.clone(), vec![text(&b.room)], json(b)?);
    }
    for r in to_write(state.read_positions(), dirty.map(|d| &d.read_positions)) {
        put(
            "read_positions",
            r.key.clone(),
            vec![text(&r.room)],
            json(r)?,
        );
    }
    // Kept in order: the key is the position, zero-padded.
    for (i, p) in state.pending_attachments().iter().enumerate() {
        put("pending_attachments", format!("{i:010}"), vec![], json(p)?);
    }
    for t in state.tombstones() {
        let record = json(t)?;
        put("tombstones", record.clone(), vec![], record);
    }
    Ok(rows)
}

/// What a save of a [`State`] writes, worked out from the state alone:
/// every row ([`rows_of`]) and the catalogue. Made before the save takes
/// the file's write gate, so the CPU it costs, in proportion to the
/// history, is not spent while every other writer of the file waits
/// (bead mimid-hehk.6).
pub(crate) struct Prepared {
    rows: Rows,
    catalogue: Catalogue,
    /// The keys this save reconciles, or `None` to reconcile every
    /// row.
    dirty: Option<Dirty>,
    /// Every row of the state, built in debug builds only, for the
    /// save to check what the marks produced against
    /// ([`Database::check_against_a_full_rebuild`]).
    #[cfg(debug_assertions)]
    full: Rows,
    /// The marks taken from the state, to give back if the save does
    /// not commit ([`Prepared::taken`]).
    ///
    /// Taken in both modes. A full rebuild writes every row the marks
    /// stand for and more, so committing one spends them just as a
    /// marked save does; giving them back instead would leave the
    /// next save re-examining rows it has already written.
    taken: Dirty,
}

impl Prepared {
    /// `state`'s rows and catalogue, and the keys it has marked since
    /// the database `id` last read or wrote it.
    ///
    /// Takes the marks, so a write between here and the commit is
    /// marked afresh rather than cleared with what this save wrote.
    /// A save that does not commit gives them back
    /// ([`Prepared::taken`], [`State::return_dirty`]).
    ///
    /// A state that did not come from database `id` has no complete
    /// account of what that database's rows need, so every row is
    /// rebuilt and the marks are left where they are.
    ///
    /// # Errors
    ///
    /// [`FileError::Malformed`] if a record cannot be encoded. The
    /// marks are then left where they are.
    pub(crate) fn of(state: &mut State, id: Option<u64>) -> Result<Self, FileError> {
        let (taken, complete) = state.take_dirty(id);
        let rows = match rows_of(state, complete.then_some(&taken)) {
            Ok(rows) => rows,
            Err(error) => {
                state.return_dirty(taken);
                return Err(error);
            }
        };
        #[cfg(debug_assertions)]
        let full = match rows_of(state, None) {
            Ok(full) => full,
            Err(error) => {
                state.return_dirty(taken);
                return Err(error);
            }
        };
        Ok(Self {
            rows,
            catalogue: state.catalogue.clone(),
            dirty: complete.then(|| taken.clone()),
            taken,
            #[cfg(debug_assertions)]
            full,
        })
    }

    /// The marks this took from the state, for the caller to give
    /// back if the save does not commit.
    pub(crate) fn taken(&self) -> Dirty {
        self.taken.clone()
    }
}

/// The store's SQLite database, one user's rows of it (see the module
/// documentation).
pub struct Database {
    path: PathBuf,
    connection: Connection,
    /// The file's write gate (`mimid_agent_core::write_gate`; bead
    /// mimid-vc8m.9): `connection` is watched, and every transaction here
    /// begins under a turn ([`WriteGate::begin`]).
    gate: Arc<WriteGate>,
    /// Whose rows these are: every query names it. Taken from the
    /// [`Tenant`] the database was opened for, so that no `Database` is
    /// had without one (docs/design/multi-user-agent.md §3).
    user: UserId,
    /// Which database this is, for a [`State`] to say that its marked
    /// keys are a complete account of what these rows need
    /// (`State::take_dirty`). Taken from a counter, so no two
    /// `Database` values of one process share one, and a state loaded
    /// from a file and saved to another copy of it rebuilds every row.
    id: u64,
    /// The rows as last read or written.
    saved: Saved,
    /// The catalogue as last read or written.
    saved_catalogue: Catalogue,
    /// The blobs the user names, for the next save to write
    /// ([`Database::set_blob_refs`]).
    blob_refs: BTreeSet<String>,
    /// The user's `blob_refs` rows as last read or written.
    saved_blob_refs: BTreeSet<String>,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("path", &self.path)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl Database {
    /// Opens `tenant`'s rows of the database at `path`, creating the
    /// file 0600 if it does not exist, and the store's tables in it if it
    /// has none: the agent's database ([`crate::Store::open_database`]), or
    /// any file of its own. `tenant` is a row of mimid-agent-core's
    /// `users` (`mimid_agent_core::users`), which a save needs and the
    /// open does not.
    ///
    /// # Errors
    ///
    /// [`FileError::Io`] if the file cannot be created,
    /// [`FileError::Database`] if SQLite fails,
    /// [`FileError::OldSchema`] for a database of the single-user layout,
    /// which is left as it was, and [`FileError::Malformed`] for a later
    /// schema.
    ///
    /// # Panics
    ///
    /// As [`WriteGate::enter`], which it reaches: with debug
    /// assertions it aborts the process when called without a turn on a
    /// thread that drives async tasks. Call it outside async code, or
    /// inside [`WriteGate::with_turn`].
    pub fn open(path: &Path, tenant: &Tenant) -> Result<Self, FileError> {
        let user = tenant.user_id();
        mimid_agent_core::create_database_file(path).map_err(|source| FileError::Io {
            path: path.to_owned(),
            source,
        })?;
        let database = |source| FileError::Database {
            path: path.to_owned(),
            source,
        };
        let mut connection = Connection::open(path).map_err(database)?;
        connection.busy_timeout(BUSY_TIMEOUT).map_err(database)?;
        // Read before anything is written, so a database refused here is
        // left as it was (bead mimid-vc8m.3).
        let version =
            mimid_agent_core::users::schema_version(&connection, SCHEMA_PART).map_err(database)?;
        match version {
            None | Some(SCHEMA_VERSION) => {}
            Some(found) if found < SCHEMA_VERSION => {
                return Err(FileError::OldSchema {
                    path: path.to_owned(),
                    old: mimid_agent_core::OldSchema {
                        part: SCHEMA_PART.to_owned(),
                        found,
                        required: SCHEMA_VERSION,
                    },
                });
            }
            Some(other) => {
                return Err(malformed(format!(
                    "schema version {other}; this agent reads only version {SCHEMA_VERSION}"
                )));
            }
        }
        // A deleted record's text is overwritten, not left in a free page
        // (a deleted chat, §7.9). With a log the zeroed page reaches
        // `mimid.sqlite` at the next checkpoint, not at the commit.
        connection
            .pragma_update(None, "secure_delete", true)
            .map_err(database)?;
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
        // Watched after the pragmas: putting the file in WAL is a write
        // of its own, made before any turn.
        let gate = WriteGate::of(path);
        gate.watch(&connection).map_err(database)?;
        let tx = gate.begin(&mut connection).map_err(database)?;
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
                tx.execute_batch(mimid_agent_core::users::SCHEMA)
                    .map_err(database)?;
                tx.execute_batch(SCHEMA).map_err(database)?;
                tx.execute(
                    "INSERT INTO schema_version (part, version) VALUES (?1, ?2)",
                    params![SCHEMA_PART, SCHEMA_VERSION],
                )
                .map_err(database)?;
                tx.commit().map_err(database)?;
            }
            Some(SCHEMA_VERSION) => drop(tx),
            // Another connection wrote a version between the read above
            // and this transaction.
            Some(other) => {
                return Err(malformed(format!(
                    "schema version {other}; this agent reads only version {SCHEMA_VERSION}"
                )));
            }
        }
        // The uploads table and the attachment reuse indexes are versioned
        // apart from the records' schema (beads mimid-hehk.323,
        // mimid-1wgh.177.1.45), so a database of store version 16 gains
        // them here without a conversion. A later version is refused
        // before anything of it is changed.
        ensure_additive_schema(
            &gate,
            &mut connection,
            path,
            UPLOADS_SCHEMA_PART,
            UPLOADS_SCHEMA_VERSION,
            UPLOADS_SCHEMA,
        )?;
        ensure_additive_schema(
            &gate,
            &mut connection,
            path,
            REUSE_SCHEMA_PART,
            REUSE_SCHEMA_VERSION,
            REUSE_SCHEMA,
        )?;
        Ok(Self {
            path: path.to_owned(),
            connection,
            gate,
            user,
            id: NEXT_DATABASE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            saved: Saved::new(),
            saved_catalogue: Catalogue::default(),
            blob_refs: BTreeSet::new(),
            saved_blob_refs: BTreeSet::new(),
        })
    }

    /// Whose rows these are.
    #[must_use]
    pub fn user(&self) -> UserId {
        self.user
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
        select.push_str(" WHERE user_id = ?1");
        let mut statement = self.connection.prepare(&select).map_err(self.error())?;
        let rows = statement
            .query_map([self.user], |row| {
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
            .query_row(
                "SELECT record FROM meta WHERE user_id = ?1 AND key = ?2",
                params![self.user, USER],
                |row| row.get(0),
            )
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
        if let Some(row) = meta.get(PENDING_RECEIPTS) {
            // The bound is enforced while the row is read, so a row
            // written by another build, or by hand, cannot make the
            // store allocate without bound.
            let pending: crate::receipts::BoundedPendingReceipts =
                from_json("meta", PENDING_RECEIPTS, &row.record)?;
            state.pending_receipts = pending.0;
        }
        if let Some(row) = meta.get(SELF_ROOM_MIGRATION) {
            state.self_room_migration = from_json("meta", SELF_ROOM_MIGRATION, &row.record)?;
        }
        if let Some(row) = meta.get(UNECHOED_OPS) {
            state.unechoed_ops = unechoed_ops(from_json("meta", UNECHOED_OPS, &row.record)?);
        }
        let mut pending_attachments = Vec::new();
        for (key, row) in &rows["pending_attachments"] {
            pending_attachments.push(from_json("pending_attachments", key, &row.record)?);
        }
        let mut tombstones = BTreeSet::new();
        for (key, row) in &rows["tombstones"] {
            let t: Tombstone = from_json("tombstones", key, &row.record)?;
            tombstones.insert(t);
        }
        state.load_records(crate::state::Records {
            rooms: keyed::<Room>(&rows["rooms"], "rooms", |r| &r.key)?,
            people: keyed::<Person>(&rows["people"], "people", |r| &r.key)?,
            clients: keyed::<Client>(&rows["clients"], "clients", |r| &r.key)?,
            messages: keyed::<Message>(&rows["messages"], "messages", |r| &r.key)?,
            bans: keyed::<Ban>(&rows["bans"], "bans", |r| &r.key)?,
            read_positions: keyed::<ReadPosition>(
                &rows["read_positions"],
                "read_positions",
                |r| &r.key,
            )?,
            pending_attachments,
            tombstones,
        });
        state.catalogue = self.read_catalogue()?;
        state.reindex();
        // What is saved is what this state writes, so a record written
        // in another form is written again at the next save.
        self.saved = digests(&rows);
        // These rows are this database's, so what the state marks
        // from here is all the next save needs to write.
        state.saved_to(self.id);
        self.saved_catalogue = state.catalogue.clone();
        self.saved_blob_refs = self.read_blob_refs()?;
        self.blob_refs = self.saved_blob_refs.clone();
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
    pub fn save(&mut self, state: &mut State) -> Result<usize, FileError> {
        let prepared = Prepared::of(state, Some(self.id))?;
        let taken = prepared.taken();
        match self.save_with(prepared, |_, _| Ok(())) {
            Ok(written) => {
                state.saved_to(self.id);
                Ok(written)
            }
            Err(error) => {
                state.return_dirty(taken);
                Err(error)
            }
        }
    }

    /// Whether `prepared` and the blobs set last
    /// ([`Database::set_blob_refs`]) are what was last read or written,
    /// so that a save of them would write no row. Reads no file.
    pub(crate) fn is_saved(&self, prepared: &Prepared) -> bool {
        let rows_saved = match &prepared.dirty {
            None => self.saved == digests(&prepared.rows),
            // Nothing marked means no keyed row can differ, so only
            // the tables a save rebuilds whole are left to compare,
            // and `prepared.rows` holds just those.
            Some(dirty) => {
                let empty = BTreeMap::new();
                let now = digests(&prepared.rows);
                dirty.is_empty()
                    && WHOLE_TABLES.iter().all(|table| {
                        self.saved.get(table).unwrap_or(&empty) == now.get(table).unwrap_or(&empty)
                    })
            }
        };
        rows_saved
            && self.saved_catalogue == prepared.catalogue
            && self.saved_blob_refs == self.blob_refs
    }

    /// [`Database::save`] of a state already turned into rows
    /// ([`Prepared::of`], which needs no database and so no turn of the
    /// write gate), with `also` run in the same transaction after the
    /// rows are written and before the commit (the agent's
    /// acknowledgement, `Agent::acknowledge_in`). Crate-private: `also` is
    /// handed the transaction, a connection to every user's rows
    /// (docs/design/multi-user-agent.md §3), and the database's path, so
    /// what it writes reports [`FileError::Database`] with it.
    ///
    /// The caller owns what [`Prepared::of`] took from the state: on
    /// any error here, it must give [`Prepared::taken`] back with
    /// [`State::return_dirty`], or the rows those keys stand for are
    /// never written and the records are gone at the next restart.
    /// [`Database::save`] does it inline; `Store::write` does it with
    /// a guard, having five ways out.
    ///
    /// # Errors
    ///
    /// Those of [`Database::save`], and the error of `also`. Nothing is
    /// then written.
    pub(crate) fn save_with(
        &mut self,
        prepared: Prepared,
        also: impl FnOnce(&Transaction<'_>, &Path) -> Result<(), FileError>,
    ) -> Result<usize, FileError> {
        let Prepared {
            rows,
            catalogue,
            dirty,
            taken: _,
            #[cfg(debug_assertions)]
            full,
        } = prepared;
        let now_digests = digests(&rows);
        let empty = BTreeMap::new();
        let empty_digests = BTreeMap::new();
        let path = self.path.clone();
        let database = |source| FileError::Database {
            path: path.clone(),
            source,
        };
        let tx = self.gate.begin(&mut self.connection).map_err(database)?;
        let mut written = 0;
        for (table, columns) in TABLES {
            let now = rows.get(table).unwrap_or(&empty);
            let now_digested = now_digests.get(table).unwrap_or(&empty_digests);
            let before = self.saved.get(table).unwrap_or(&empty_digests);
            let mut insert = format!("INSERT OR REPLACE INTO {table} (user_id, key, record");
            for c in columns {
                insert.push_str(", ");
                insert.push_str(c);
            }
            insert.push_str(") VALUES (?1, ?2, ?3");
            for i in 0..columns.len() {
                insert.push_str(&format!(", ?{}", i + 4));
            }
            insert.push(')');
            for (key, row) in now {
                if before.get(key) == now_digested.get(key) {
                    continue;
                }
                let mut values: Vec<rusqlite::types::Value> = vec![
                    rusqlite::types::Value::Integer(self.user.get()),
                    text(key),
                    text(&row.record),
                ];
                values.extend(row.columns.iter().cloned());
                tx.execute(&insert, rusqlite::params_from_iter(values))
                    .map_err(database)?;
                written += 1;
            }
            // Which keys this save may delete: with a dirty set, only
            // the marked ones, because an unmarked key absent from
            // `rows` was not built rather than taken out. A marked key
            // the file does not hold is skipped: a remove of a record
            // that was never saved is not a row to delete.
            // `None` for a table of `WHOLE_TABLES` even under a
            // dirty set. Those are rebuilt entire, so a key missing
            // from `rows` really is a row to delete, and reading
            // their absence from `Dirty` as "nothing marked" would
            // leave every one of their deletes unwritten.
            let marked = dirty.as_ref().and_then(|dirty| {
                dirty
                    .tables()
                    .into_iter()
                    .find(|(name, _)| *name == table)
                    .map(|(_, keys)| keys)
            });
            let gone: Vec<&String> = match marked {
                None => before.keys().filter(|k| !now.contains_key(*k)).collect(),
                Some(keys) => keys
                    .iter()
                    .filter(|k| !now.contains_key(*k) && before.contains_key(*k))
                    .collect(),
            };
            for key in gone {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE user_id = ?1 AND key = ?2"),
                    params![self.user, key],
                )
                .map_err(database)?;
                written += 1;
            }
        }
        written += write_catalogue(
            &tx,
            &self.path,
            self.user,
            &self.saved_catalogue,
            &catalogue,
        )?;
        written += write_blob_refs(
            &tx,
            &self.path,
            self.user,
            &self.saved_blob_refs,
            &self.blob_refs,
        )?;
        also(&tx, &self.path)?;

        // What the file will hold once this commits. Worked out
        // before the commit so that the check below runs against it
        // and not against a file already written.
        let mut next = match &dirty {
            None => now_digests,
            Some(dirty) => {
                let mut next = std::mem::take(&mut self.saved);
                for table in WHOLE_TABLES {
                    match now_digests.get(table) {
                        Some(digested) => {
                            next.insert(table, digested.clone());
                        }
                        None => {
                            next.remove(table);
                        }
                    }
                }
                for (table, keys) in dirty.tables() {
                    let saved = next.entry(table).or_default();
                    for key in keys {
                        match now_digests.get(table).and_then(|t| t.get(key)) {
                            Some(digest) => {
                                saved.insert(key.clone(), *digest);
                            }
                            None => {
                                saved.remove(key);
                            }
                        }
                    }
                }
                next
            }
        };
        // Empty tables are not written, so a table that lost its last
        // row leaves an empty map behind where a full rebuild has no
        // entry. The same rows either way; make the two comparable.
        next.retain(|_, rows| !rows.is_empty());
        #[cfg(debug_assertions)]
        Self::check_against_a_full_rebuild(&next, &full);

        tx.commit().map_err(database)?;
        self.saved = next;
        self.saved_catalogue = catalogue;
        if self.saved_blob_refs != self.blob_refs {
            self.saved_blob_refs = self.blob_refs.clone();
        }
        Ok(written)
    }

    /// Fails the save if what the marked rows will leave in the file
    /// is not what every row of the state says should be there.
    ///
    /// Both guards of bead mimid-hehk.260.1, not either: private
    /// fields with marking methods still let a NEW method mutate and
    /// forget to mark, and nothing would notice. This notices, in the
    /// build every test in the workspace runs, which is where its
    /// coverage comes from rather than from a test written for it.
    ///
    /// A panic rather than an error because it is a bug check, not a
    /// condition a caller can meet or handle: the state and the file
    /// have already diverged, and a save that reported it and carried
    /// on would write the wrong rows. Debug only, so a release build
    /// pays nothing; what a release build would lose silently is what
    /// bead mimid-hehk.260.1.3's marking methods are for.
    ///
    /// Not a check a test could make after the fact. A record that is
    /// never written is gone at the next restart with no error
    /// anywhere, unlike the message index of bead mimid-hehk.208,
    /// which could be rebuilt and compared.
    ///
    /// # Panics
    ///
    /// If `next` and a full rebuild differ, naming the table and key.
    #[cfg(debug_assertions)]
    fn check_against_a_full_rebuild(next: &Saved, full: &Rows) {
        let full = digests(full);
        let tables = next.keys().chain(full.keys()).collect::<BTreeSet<_>>();
        for table in tables {
            let empty = BTreeMap::new();
            let saved = next.get(table).unwrap_or(&empty);
            let rebuilt = full.get(table).unwrap_or(&empty);
            if saved == rebuilt {
                continue;
            }
            for key in saved.keys().chain(rebuilt.keys()).collect::<BTreeSet<_>>() {
                assert!(
                    saved.get(key) == rebuilt.get(key),
                    "a save left {table} {key} as {left:?}, and the whole \
                     state says {right:?}: a write that did not mark its key, \
                     or marked the wrong one (bead mimid-hehk.260.1.4)",
                    left = saved.get(key).map(hex),
                    right = rebuilt.get(key).map(hex),
                );
            }
        }
    }

    /// Which database this is, for [`Prepared::of`].
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Whether the database holds a store.
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub fn holds_store(&self) -> Result<bool, FileError> {
        self.connection
            .query_row(
                "SELECT 1 FROM meta WHERE user_id = ?1 AND key = ?2",
                params![self.user, USER],
                |_| Ok(()),
            )
            .optional()
            .map(|found| found.is_some())
            .map_err(self.error())
    }

    /// Sets the blobs the user's records and front ends name, which the
    /// next save writes as the user's `blob_refs` rows (the ids that are
    /// not blob ids are left out): what another user's store keeps
    /// ([`Database::blobs_of_others`]; docs/design/multi-user-agent.md
    /// §2.3).
    pub fn set_blob_refs(&mut self, blobs: BTreeSet<String>) {
        self.blob_refs = blobs
            .into_iter()
            .filter(|id| blob_hash(id).is_some())
            .collect();
    }

    /// Every blob id another user of the database names, as of that
    /// user's last save: a blob file this user's store finds unreferenced
    /// is deleted only if no other user names it either (§2.3).
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub fn blobs_of_others(&self) -> Result<BTreeSet<String>, FileError> {
        let mut statement = self
            .connection
            .prepare("SELECT DISTINCT hash FROM blob_refs WHERE user_id != ?1")
            .map_err(self.error())?;
        let rows = statement
            .query_map([self.user], |row| row.get::<_, String>(0))
            .map_err(self.error())?;
        rows.map(|hash| hash.map(|hash| format!("{BLOB_ID_PREFIX}{hash}")))
            .collect::<Result<_, _>>()
            .map_err(self.error())
    }

    /// The user's `blob_refs` rows, as blob ids.
    fn read_blob_refs(&self) -> Result<BTreeSet<String>, FileError> {
        let mut statement = self
            .connection
            .prepare("SELECT hash FROM blob_refs WHERE user_id = ?1")
            .map_err(self.error())?;
        let rows = statement
            .query_map([self.user], |row| row.get::<_, String>(0))
            .map_err(self.error())?;
        rows.map(|hash| hash.map(|hash| format!("{BLOB_ID_PREFIX}{hash}")))
            .collect::<Result<_, _>>()
            .map_err(self.error())
    }

    /// Records that the user uploaded blob `id` at `at`, for
    /// [`crate::Store::may_read_blob`] and the user's share of the
    /// unreferenced-blob quota (bead mimid-hehk.323). One row per blob:
    /// an upload of the same content again replaces its time rather than
    /// counting it twice. Rows whose hour is up at `at` are deleted
    /// first, so the table holds the user's current hour of uploads.
    ///
    /// The caller holds a turn of the database's write gate, as
    /// [`crate::Store::save`] does; the transaction joins it.
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub(crate) fn record_upload(&mut self, id: &str, at: SystemTime) -> Result<(), FileError> {
        let path = self.path.clone();
        let database = |source| FileError::Database {
            path: path.clone(),
            source,
        };
        let tx = self.gate.begin(&mut self.connection).map_err(database)?;
        let cutoff = at
            .checked_sub(crate::blobs::MIN_UNREFERENCED_AGE)
            .unwrap_or(UNIX_EPOCH);
        tx.execute(
            "DELETE FROM uploads WHERE user_id = ?1 AND uploaded_at <= ?2",
            params![self.user, unix_nanos(cutoff)],
        )
        .map_err(database)?;
        tx.execute(
            "INSERT OR REPLACE INTO uploads (user_id, blob_id, uploaded_at) VALUES (?1, ?2, ?3)",
            params![self.user, id, unix_nanos(at)],
        )
        .map_err(database)?;
        tx.commit().map_err(database)
    }

    /// The user's upload records, by blob id, with the time of the latest
    /// upload of each (bead mimid-hehk.323).
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub(crate) fn read_uploads(&self) -> Result<BTreeMap<String, SystemTime>, FileError> {
        let mut statement = self
            .connection
            .prepare("SELECT blob_id, uploaded_at FROM uploads WHERE user_id = ?1")
            .map_err(self.error())?;
        let rows = statement
            .query_map([self.user], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(self.error())?;
        let mut uploads = BTreeMap::new();
        for row in rows {
            let (id, at) = row.map_err(self.error())?;
            uploads.insert(id, from_unix_nanos(at));
        }
        Ok(uploads)
    }

    /// The user's receiver-index rows: `(hashAlg, contentHash, record)`
    /// (bead mimid-1wgh.177.1.45).
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub(crate) fn read_fetched_parts(&self) -> Result<Vec<(u8, Vec<u8>, String)>, FileError> {
        let mut statement = self
            .connection
            .prepare("SELECT hash_alg, content_hash, record FROM fetched_parts WHERE user_id = ?1")
            .map_err(self.error())?;
        let rows = statement
            .query_map([self.user], |row| {
                Ok((
                    row.get::<_, u8>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(self.error())?;
        rows.collect::<Result<_, _>>().map_err(self.error())
    }

    /// Records that the user's fetch of `(hash_alg, content_hash)` gave
    /// the blob in `record` (bead mimid-1wgh.177.1.45).
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub(crate) fn write_fetched_part(
        &mut self,
        hash_alg: u8,
        content_hash: &[u8],
        record: &str,
    ) -> Result<(), FileError> {
        let path = self.path.clone();
        let database = |source| FileError::Database {
            path: path.clone(),
            source,
        };
        let tx = self.gate.begin(&mut self.connection).map_err(database)?;
        tx.execute(
            "INSERT OR REPLACE INTO fetched_parts
             (user_id, hash_alg, content_hash, record) VALUES (?1, ?2, ?3, ?4)",
            params![self.user, hash_alg, content_hash, record],
        )
        .map_err(database)?;
        tx.commit().map_err(database)
    }

    /// Forgets the user's receiver-index row for `(hash_alg,
    /// content_hash)` (bead mimid-1wgh.177.1.45).
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub(crate) fn delete_fetched_part(
        &mut self,
        hash_alg: u8,
        content_hash: &[u8],
    ) -> Result<(), FileError> {
        let path = self.path.clone();
        let database = |source| FileError::Database {
            path: path.clone(),
            source,
        };
        let tx = self.gate.begin(&mut self.connection).map_err(database)?;
        tx.execute(
            "DELETE FROM fetched_parts
             WHERE user_id = ?1 AND hash_alg = ?2 AND content_hash = ?3",
            params![self.user, hash_alg, content_hash],
        )
        .map_err(database)?;
        tx.commit().map_err(database)
    }

    /// The user's sender-index rows: `(plaintext_sha256, record)` (bead
    /// mimid-1wgh.177.1.45).
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub(crate) fn read_sent_parts(&self) -> Result<Vec<(String, String)>, FileError> {
        let mut statement = self
            .connection
            .prepare("SELECT plaintext_sha256, record FROM sent_parts WHERE user_id = ?1")
            .map_err(self.error())?;
        let rows = statement
            .query_map([self.user], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(self.error())?;
        rows.collect::<Result<_, _>>().map_err(self.error())
    }

    /// Records the user's earlier upload `record` of the file whose
    /// plaintext SHA-256 is `plaintext_sha256` (bead
    /// mimid-1wgh.177.1.45).
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub(crate) fn write_sent_part(
        &mut self,
        plaintext_sha256: &str,
        record: &str,
    ) -> Result<(), FileError> {
        let path = self.path.clone();
        let database = |source| FileError::Database {
            path: path.clone(),
            source,
        };
        let tx = self.gate.begin(&mut self.connection).map_err(database)?;
        tx.execute(
            "INSERT OR REPLACE INTO sent_parts (user_id, plaintext_sha256, record)
             VALUES (?1, ?2, ?3)",
            params![self.user, plaintext_sha256, record],
        )
        .map_err(database)?;
        tx.commit().map_err(database)
    }

    /// Forgets the user's sender-index row for `plaintext_sha256` (bead
    /// mimid-1wgh.177.1.45).
    ///
    /// # Errors
    ///
    /// [`FileError::Database`] if SQLite fails.
    pub(crate) fn delete_sent_part(&mut self, plaintext_sha256: &str) -> Result<(), FileError> {
        let path = self.path.clone();
        let database = |source| FileError::Database {
            path: path.clone(),
            source,
        };
        let tx = self.gate.begin(&mut self.connection).map_err(database)?;
        tx.execute(
            "DELETE FROM sent_parts WHERE user_id = ?1 AND plaintext_sha256 = ?2",
            params![self.user, plaintext_sha256],
        )
        .map_err(database)?;
        tx.commit().map_err(database)
    }
}

/// `at` as nanoseconds since the Unix epoch, saturated to SQLite's signed
/// 64-bit integer. Before the epoch is 0; a SystemTime nanosecond count
/// fits until the year 2262.
fn unix_nanos(at: SystemTime) -> i64 {
    let nanos = at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    i64::try_from(nanos).unwrap_or(i64::MAX)
}

/// The inverse of [`unix_nanos`]. A negative value is the epoch.
fn from_unix_nanos(at: i64) -> SystemTime {
    let nanos = u128::try_from(at).unwrap_or(0);
    let secs = u64::try_from(nanos / 1_000_000_000).unwrap_or(u64::MAX);
    let subsec = u32::try_from(nanos % 1_000_000_000).unwrap_or(0);
    UNIX_EPOCH + Duration::new(secs, subsec)
}

/// The prefix of a blob id before the hex SHA-256 that `blob_refs` keeps
/// ([`crate::blobs`]).
pub(crate) const BLOB_ID_PREFIX: &str = "s";

/// The hex SHA-256 of blob id `id`, or `None` if it is not a blob id.
fn blob_hash(id: &str) -> Option<&str> {
    let hash = id.strip_prefix(BLOB_ID_PREFIX)?;
    (hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(hash)
}

/// Writes in `tx` `user`'s `blob_refs` rows that differ between `before`
/// and `now`, and returns how many it wrote or deleted.
///
/// # Errors
///
/// [`FileError::Database`] if SQLite fails.
fn write_blob_refs(
    tx: &Transaction<'_>,
    path: &Path,
    user: UserId,
    before: &BTreeSet<String>,
    now: &BTreeSet<String>,
) -> Result<usize, FileError> {
    let database = |source| FileError::Database {
        path: path.to_owned(),
        source,
    };
    let mut written = 0;
    for id in before.difference(now) {
        if let Some(hash) = blob_hash(id) {
            written += tx
                .execute(
                    "DELETE FROM blob_refs WHERE user_id = ?1 AND hash = ?2",
                    params![user, hash],
                )
                .map_err(database)?;
        }
    }
    for id in now.difference(before) {
        if let Some(hash) = blob_hash(id) {
            written += tx
                .execute(
                    "INSERT OR IGNORE INTO blob_refs (user_id, hash) VALUES (?1, ?2)",
                    params![user, hash],
                )
                .map_err(database)?;
        }
    }
    Ok(written)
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
            .prepare(
                "SELECT kind, key, accepted_at, message_id, entry FROM self_state
                 WHERE user_id = ?1",
            )
            .map_err(self.error())?;
        let rows = statement
            .query_map([self.user], |row| {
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
                "SELECT accepted_at, message_id FROM self_state_watermark WHERE user_id = ?1",
                [self.user],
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
    /// Those of `write_self_state`; nothing is then written, and
    /// `table` still holds its changes.
    ///
    /// # Panics
    ///
    /// As [`WriteGate::enter`], which it reaches: with debug
    /// assertions it aborts the process when called without a turn on a
    /// thread that drives async tasks. Call it outside async code, or
    /// inside [`WriteGate::with_turn`].
    pub fn save_self_state(&mut self, table: &mut SelfStateTable) -> Result<usize, FileError> {
        let path = self.path.clone();
        let database = |source| FileError::Database {
            path: path.clone(),
            source,
        };
        let tx = self.gate.begin(&mut self.connection).map_err(database)?;
        let written = write_self_state(&tx, &self.path, self.user, table)?;
        tx.commit().map_err(database)?;
        table.written();
        Ok(written)
    }
}

/// Writes the registers and watermark that changed in `user`'s `table` in
/// `tx`, the caller's transaction (a sync's, with
/// `Database::save_with`), and returns how many rows it wrote or
/// deleted. The caller calls [`SelfStateTable::written`] once `tx` has
/// committed.
///
/// # Errors
///
/// [`FileError::Database`] if SQLite fails, and
/// [`FileError::Malformed`] if an entry cannot be encoded; the
/// transaction should then be dropped.
pub(crate) fn write_self_state(
    tx: &Transaction<'_>,
    path: &Path,
    user: UserId,
    table: &SelfStateTable,
) -> Result<usize, FileError> {
    let database = |source| FileError::Database {
        path: path.to_owned(),
        source,
    };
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
                    "INSERT OR REPLACE INTO self_state \
                     (user_id, kind, key, accepted_at, message_id, entry) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        user,
                        kind,
                        key.as_bytes(),
                        entry.accepted_at.cast_signed(),
                        entry.message_id.0.as_slice(),
                        encoded
                    ],
                )
                .map_err(database)?;
            }
            None => {
                tx.execute(
                    "DELETE FROM self_state WHERE user_id = ?1 AND kind = ?2 AND key = ?3",
                    params![user, kind, key.as_bytes()],
                )
                .map_err(database)?;
            }
        }
        written += 1;
    }
    if watermark_changed {
        match table.watermark() {
            Some(w) => tx.execute(
                "INSERT OR REPLACE INTO self_state_watermark (user_id, accepted_at, message_id) \
                 VALUES (?1, ?2, ?3)",
                params![user, w.accepted_at.cast_signed(), w.message_id.0.as_slice()],
            ),
            None => tx.execute(
                "DELETE FROM self_state_watermark WHERE user_id = ?1",
                [user],
            ),
        }
        .map_err(database)?;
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
                "SELECT uri, first_met, last_met, ext FROM catalogue_rooms WHERE user_id = ?1",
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
                "SELECT id, uri, kind, at, by, message, name FROM catalogue_sightings
                 WHERE user_id = ?1",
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
                "SELECT uri, epoch, fetched_at, source, record FROM catalogue_details
                 WHERE user_id = ?1",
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

    /// Every row `sql` selects with the user as `?1`, each as `read`
    /// makes it.
    fn query_rows<T>(
        &self,
        sql: &str,
        read: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, FileError> {
        let mut statement = self.connection.prepare(sql).map_err(self.error())?;
        let rows = statement
            .query_map([self.user], read)
            .map_err(self.error())?;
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
    path: &Path,
    user: UserId,
    before: &Catalogue,
    now: &Catalogue,
) -> Result<usize, FileError> {
    let database = |source| FileError::Database {
        path: path.to_owned(),
        source,
    };
    let (before, now) = (before.rows(), now.rows());
    let mut written = 0;
    for uri in before.keys().filter(|uri| !now.contains_key(*uri)) {
        for table in [
            "catalogue_rooms",
            "catalogue_sightings",
            "catalogue_details",
        ] {
            written += tx
                .execute(
                    &format!("DELETE FROM {table} WHERE user_id = ?1 AND uri = ?2"),
                    params![user, uri],
                )
                .map_err(database)?;
        }
    }
    for (uri, entry) in now {
        let old = before.get(uri);
        if old == Some(entry) {
            continue;
        }
        if old.map(|o| &o.room) != Some(&entry.room) {
            tx.execute(
                "INSERT OR REPLACE INTO catalogue_rooms (user_id, uri, first_met, last_met, ext) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    user,
                    uri,
                    entry.room.first_met.cast_signed(),
                    entry.room.last_met.cast_signed(),
                    json(&entry.room.ext)?
                ],
            )
            .map_err(database)?;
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
                    "DELETE FROM catalogue_sightings WHERE user_id = ?1 AND id = ?2",
                    params![user, id.cast_signed()],
                )
                .map_err(database)?;
        }
        for s in &entry.sightings {
            if old_sightings.get(&s.id) == Some(&s) {
                continue;
            }
            tx.execute(
                "INSERT OR REPLACE INTO catalogue_sightings \
                 (user_id, id, uri, kind, at, by, message, name) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    user,
                    s.id.cast_signed(),
                    s.uri,
                    s.kind.number(),
                    s.at.cast_signed(),
                    s.by,
                    s.message,
                    s.name
                ],
            )
            .map_err(database)?;
            written += 1;
        }
        if old.and_then(|o| o.details.as_ref()) != entry.details.as_ref() {
            written += tx
                .execute(
                    "DELETE FROM catalogue_details WHERE user_id = ?1 AND uri = ?2",
                    params![user, uri],
                )
                .map_err(database)?;
            if let Some(d) = &entry.details {
                tx.execute(
                    "INSERT INTO catalogue_details \
                     (user_id, uri, epoch, fetched_at, source, record) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        user,
                        uri,
                        d.epoch.cast_signed(),
                        d.fetched_at.cast_signed(),
                        d.source.number(),
                        json(&d.record)?
                    ],
                )
                .map_err(database)?;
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
    use crate::self_state::codec::{Block, Op, Version};
    use crate::self_state::merge::SelfStateTable;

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
    /// A self-state write in the caller's transaction (`Database::save_with`)
    /// commits with it and is undone with it, leaving the table's changes
    /// to write again. Moved from tests/self_state_merge.rs when the
    /// transaction stopped being handed outside the crate (bead
    /// mimid-vc8m.4).
    /// Oracle: hand-written rows, each differing from the first in one
    /// place. [`digest`] stands in for the row at a save
    /// ([`Database::save_with`]), so every difference that would make
    /// the row written again has to reach the hash, and no two
    /// different rows may share one (bead mimid-hehk.260).
    #[test]
    fn a_rows_digest_changes_with_every_part_of_the_row() {
        use rusqlite::types::Value;
        let row = |columns: Vec<Value>, record: &str| Row {
            columns,
            record: record.to_owned(),
        };
        let base = row(vec![Value::Integer(1), Value::Text("ab".into())], "{}");
        let others = [
            // The record alone.
            row(vec![Value::Integer(1), Value::Text("ab".into())], "{ }"),
            // One column's value.
            row(vec![Value::Integer(2), Value::Text("ab".into())], "{}"),
            row(vec![Value::Integer(1), Value::Text("xy".into())], "{}"),
            // A column's type, at the same bytes.
            row(vec![Value::Integer(1), Value::Blob(b"ab".to_vec())], "{}"),
            row(vec![Value::Real(1.0), Value::Text("ab".into())], "{}"),
            // A column's absence, and the order of two.
            row(vec![Value::Integer(1)], "{}"),
            row(vec![Value::Text("ab".into()), Value::Integer(1)], "{}"),
            // The split between two values: "a" + "b" is not "ab" + "".
            row(vec![Value::Integer(1), Value::Text("a".into())], "b{}"),
            // A NULL where a column was.
            row(vec![Value::Null, Value::Text("ab".into())], "{}"),
        ];
        let want = digest(&base);
        assert_eq!(want, digest(&base.clone()), "the same row, the same hash");
        for other in &others {
            assert_ne!(
                want,
                digest(other),
                "{other:?} hashes as {base:?}, so a save would skip writing it"
            );
        }
    }

    #[test]
    fn a_write_goes_in_the_callers_transaction() {
        use crate::self_state::codec::{Block, Op, Version};
        use crate::self_state::merge::SelfStateTable;
        const BOB: &str = "mimi://a.example/u/bob";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let tenant =
            mimid_agent_core::users::ensure(&Connection::open(&path).unwrap(), BOB, "t").unwrap();
        let mut db = Database::open(&path, &tenant).unwrap();
        let user = db.user();
        let mut state = State::new(BOB);
        let mut table = SelfStateTable::new();
        let _ = table.apply_ops(
            Version {
                accepted_at: 7,
                message_id: mimi_content::MessageId([1; 32]),
            },
            &[Op::Block(Block {
                user: "mimi://a.example/u/carol".to_owned(),
                blocked: true,
                base: None,
            })],
        );
        let failed = db.save_with(
            Prepared::of(&mut state, Some(db.id())).unwrap(),
            |tx, path| {
                write_self_state(tx, path, user, &table)?;
                Err(FileError::Malformed("the caller's own failure".to_owned()))
            },
        );
        assert!(matches!(failed, Err(FileError::Malformed(_))));
        assert!(db.load_self_state().unwrap().is_empty());
        assert_eq!(table.changes().0.len(), 1);
        db.save_with(
            Prepared::of(&mut state, Some(db.id())).unwrap(),
            |tx, path| write_self_state(tx, path, user, &table).map(|_| ()),
        )
        .unwrap();
        table.written();
        let back = db.load_self_state().unwrap();
        assert_eq!(
            back.entries().collect::<Vec<_>>(),
            table.entries().collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_connection_does_not_flush_on_every_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.sqlite");
        let tenant = mimid_agent_core::users::ensure(
            &Connection::open(&path).unwrap(),
            "mimi://a.example/u/bob",
            "t",
        )
        .unwrap();
        let database = Database::open(&path, &tenant).unwrap();
        let synchronous: i64 = database
            .connection
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 1, "NORMAL (1), not FULL (2)");
    }

    const BOB: &str = "mimi://a.example/u/bob";

    /// Bob's rows of a new database in `dir`.
    fn open_db(dir: &tempfile::TempDir) -> Database {
        let path = dir.path().join("mimid.sqlite");
        let tenant =
            mimid_agent_core::users::ensure(&Connection::open(&path).unwrap(), BOB, "t").unwrap();
        Database::open(&path, &tenant).unwrap()
    }

    /// `count` blob ids, each a prefix and a 64-digit hex SHA-256.
    fn blob_ids(count: usize) -> BTreeSet<String> {
        (0..count).map(|n| format!("s{n:064x}")).collect()
    }

    /// `count` block registers, each of a user of its own.
    fn self_state_entries(count: usize) -> SelfStateTable {
        let mut table = SelfStateTable::new();
        let ops: Vec<Op> = (0..count)
            .map(|n| {
                Op::Block(Block {
                    user: format!("mimi://a.example/u/{n}"),
                    blocked: true,
                    base: None,
                })
            })
            .collect();
        let _ = table.apply_ops(
            Version {
                accepted_at: 1,
                message_id: mimi_content::MessageId([1; 32]),
            },
            &ops,
        );
        table
    }

    /// `rooms` catalogue rooms of `sightings` sightings each, every name
    /// at the catalogue's bound, so writing them takes many pages.
    fn filled_catalogue(rooms: usize, sightings: usize) -> Catalogue {
        let mut catalogue = Catalogue::default();
        let joined = BTreeSet::new();
        for room in 0..rooms {
            for sighting in 0..sightings {
                let _ = catalogue.add_sighting(
                    crate::catalogue::NewSighting {
                        uri: format!("mimi://hub.example/r/room{room}"),
                        kind: crate::record::SightingKind::Message,
                        at: sighting as u64 + 1,
                        by: Some("mimi://a.example/u/alice".to_owned()),
                        message: Some(format!("M{room}-{sighting}")),
                        name: Some("x".repeat(crate::catalogue::MAX_CATALOGUE_NAME)),
                    },
                    &joined,
                );
            }
        }
        catalogue
    }

    /// Makes `db`'s next write need a page it may not add, so SQLite
    /// answers `SQLITE_FULL`: a full disk without filling one.
    fn full(db: &Database) {
        db.connection
            .pragma_update(None, "max_page_count", 1)
            .unwrap();
    }

    /// Makes the next write of `tx` fail `SQLITE_READONLY`.
    fn read_only(tx: &Transaction<'_>) {
        tx.pragma_update(None, "query_only", true).unwrap();
    }

    /// `error` is the SQLite failure `code` with its message, not a
    /// [`FileError::Malformed`], and its source is the rusqlite error.
    fn assert_sqlite_error(error: &FileError, code: rusqlite::ErrorCode, text: &str) {
        match error {
            FileError::Database { source, .. } => {
                match source {
                    rusqlite::Error::SqliteFailure(sqlite, _) => {
                        assert_eq!(sqlite.code, code, "{source}");
                    }
                    other => panic!("not a SQLite failure: {other:?}"),
                }
                assert!(source.to_string().contains(text), "{source}");
            }
            other => panic!("not FileError::Database: {other:?}"),
        }
        assert!(
            std::error::Error::source(error).is_some_and(|source| source.is::<rusqlite::Error>())
        );
    }

    #[test]
    fn a_full_disk_writing_blob_references_is_a_database_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        let user = db.user();
        full(&db);
        let tx = db.gate.begin(&mut db.connection).unwrap();
        let error =
            write_blob_refs(&tx, &db.path, user, &BTreeSet::new(), &blob_ids(10_000)).unwrap_err();
        assert_sqlite_error(&error, rusqlite::ErrorCode::DiskFull, "disk is full");
    }

    #[test]
    fn a_read_only_database_writing_blob_references_is_a_database_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        let user = db.user();
        let tx = db.gate.begin(&mut db.connection).unwrap();
        read_only(&tx);
        let error =
            write_blob_refs(&tx, &db.path, user, &BTreeSet::new(), &blob_ids(1)).unwrap_err();
        assert_sqlite_error(&error, rusqlite::ErrorCode::ReadOnly, "readonly");
    }

    #[test]
    fn a_full_disk_writing_self_state_is_a_database_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        let user = db.user();
        let table = self_state_entries(5_000);
        full(&db);
        let tx = db.gate.begin(&mut db.connection).unwrap();
        let error = write_self_state(&tx, &db.path, user, &table).unwrap_err();
        assert_sqlite_error(&error, rusqlite::ErrorCode::DiskFull, "disk is full");
    }

    #[test]
    fn a_read_only_database_writing_self_state_is_a_database_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        let user = db.user();
        let table = self_state_entries(1);
        let tx = db.gate.begin(&mut db.connection).unwrap();
        read_only(&tx);
        let error = write_self_state(&tx, &db.path, user, &table).unwrap_err();
        assert_sqlite_error(&error, rusqlite::ErrorCode::ReadOnly, "readonly");
    }

    #[test]
    fn a_full_disk_writing_the_catalogue_is_a_database_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        let user = db.user();
        let now = filled_catalogue(
            crate::catalogue::MAX_CATALOGUE_ROOMS,
            crate::catalogue::MAX_SIGHTINGS_PER_ROOM,
        );
        full(&db);
        let tx = db.gate.begin(&mut db.connection).unwrap();
        let error = write_catalogue(&tx, &db.path, user, &Catalogue::default(), &now).unwrap_err();
        assert_sqlite_error(&error, rusqlite::ErrorCode::DiskFull, "disk is full");
    }

    #[test]
    fn a_read_only_database_writing_the_catalogue_is_a_database_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        let user = db.user();
        let now = filled_catalogue(1, 1);
        let tx = db.gate.begin(&mut db.connection).unwrap();
        read_only(&tx);
        let error = write_catalogue(&tx, &db.path, user, &Catalogue::default(), &now).unwrap_err();
        assert_sqlite_error(&error, rusqlite::ErrorCode::ReadOnly, "readonly");
    }

    /// Every table a save writes is either marked key by key or
    /// rebuilt whole, and no table is both.
    ///
    /// The guard over the gap that cost a bug here: a table absent
    /// from both lists is read as "nothing marked" by the delete
    /// sweep, so its rows are never deleted. A table in both would
    /// have its deletes decided twice. Neither shows in a round trip,
    /// because both leave a row behind rather than writing a wrong
    /// one, and only a save that takes something OUT would notice.
    #[test]
    fn a_save_either_marks_a_tables_keys_or_rebuilds_it_whole() {
        let marked: Vec<&str> = Dirty::default()
            .tables()
            .into_iter()
            .map(|(table, _)| table)
            .collect();
        let mut covered: Vec<&str> = marked.clone();
        covered.extend(WHOLE_TABLES);
        covered.sort_unstable();

        let mut every: Vec<&str> = TABLES.into_iter().map(|(table, _)| table).collect();
        every.sort_unstable();

        assert_eq!(covered, every, "every table is in exactly one list");
        for table in marked {
            assert!(
                !WHOLE_TABLES.contains(&table),
                "{table} is marked key by key and rebuilt whole"
            );
        }
    }

    /// A save catches a write that changed a record and did not mark
    /// it, naming the table and the key.
    ///
    /// The regression test for the check itself: without it this save
    /// writes nothing, reports success, and the change is gone at the
    /// next restart with no error anywhere. With the whole workspace
    /// running in debug, this one deliberate offender stands for
    /// every accidental one.
    #[test]
    #[should_panic(expected = "a write that did not mark its key")]
    fn a_save_catches_a_write_that_did_not_mark_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        let mut state = State::new(BOB);
        state.read_position_or_new("C1".to_owned(), "R1".to_owned());
        db.save(&mut state).unwrap();

        state.write_without_marking_for_test("C1", 1_700_000_000_000);
        let _ = db.save(&mut state);
    }

    /// A save that fails leaves the state's marks where a later save
    /// will find them.
    ///
    /// `Prepared::of` takes the marks before the write, so a failure
    /// that did not give them back would leave the record marked
    /// nowhere: the next save would find nothing to do and write
    /// nothing, and the record would be gone at the next restart with
    /// no error anywhere. Every other failed-save test in the
    /// workspace restarts the process afterwards and reads the state
    /// from the file again, which cannot show this.
    #[test]
    fn a_failed_save_leaves_its_marks_for_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        let mut state = State::new(BOB);
        // Saved once, so that the state is this database's and the
        // save below is the marked path rather than a full rebuild.
        db.save(&mut state).unwrap();

        // Enough rows to need pages the database does not have, so
        // that `full` makes the write fail: it caps the file at the
        // pages already in it, and one small row fits in those.
        for i in 0..5_000 {
            state.read_position_or_new(format!("C{i}"), "R1".to_owned());
        }
        full(&db);
        assert!(db.save(&mut state).is_err(), "the disk is full");

        db.connection
            .pragma_update(None, "max_page_count", 1_073_741_823)
            .unwrap();
        assert!(
            db.save(&mut state).unwrap() > 0,
            "the retry writes the row the failed save marked"
        );
        let read = db.load(BOB).unwrap().unwrap();
        assert!(
            read.read_positions().contains_key("C4999"),
            "and the records are in the file"
        );
    }

    /// The blob-reference write through the call a store makes, so the path
    /// of the database reaches its error.
    #[test]
    fn a_save_reports_a_full_disk_writing_blob_references_as_a_database_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        let mut state = State::new(BOB);
        db.save(&mut state).unwrap();
        db.set_blob_refs(blob_ids(10_000));
        full(&db);
        let error = db.save(&mut state).unwrap_err();
        assert_sqlite_error(&error, rusqlite::ErrorCode::DiskFull, "disk is full");
    }

    /// The catalogue write through the call a store makes, so the path of
    /// the database reaches its error.
    #[test]
    fn a_save_reports_a_full_disk_writing_the_catalogue_as_a_database_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        db.save(&mut State::new(BOB)).unwrap();
        let mut state = State::new(BOB);
        state.catalogue = filled_catalogue(
            crate::catalogue::MAX_CATALOGUE_ROOMS,
            crate::catalogue::MAX_SIGHTINGS_PER_ROOM,
        );
        full(&db);
        let error = db.save(&mut state).unwrap_err();
        assert_sqlite_error(&error, rusqlite::ErrorCode::DiskFull, "disk is full");
    }

    #[test]
    fn saving_self_state_reports_a_full_disk_as_a_database_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open_db(&dir);
        let mut table = self_state_entries(5_000);
        full(&db);
        let error = db.save_self_state(&mut table).unwrap_err();
        assert_sqlite_error(&error, rusqlite::ErrorCode::DiskFull, "disk is full");
    }

    #[test]
    fn upload_rows_are_one_per_blob_and_survive_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let first = format!("s{:064x}", 1);
        let second = format!("s{:064x}", 2);
        let mut db = open_db(&dir);
        db.record_upload(&first, t0).unwrap();
        db.record_upload(&second, t0 + Duration::from_secs(60))
            .unwrap();
        db.record_upload(&first, t0 + Duration::from_secs(120))
            .unwrap();
        let uploads = db.read_uploads().unwrap();
        assert_eq!(uploads.len(), 2, "one blob has two rows");
        assert_eq!(uploads[&first], t0 + Duration::from_secs(120));
        drop(db);

        let db = open_db(&dir);
        let uploads = db.read_uploads().unwrap();
        assert_eq!(uploads.len(), 2, "the rows did not survive the reopen");
        assert_eq!(uploads[&first], t0 + Duration::from_secs(120));
    }

    #[test]
    fn an_upload_row_past_its_hour_is_deleted_by_the_next_record() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let old = format!("s{:064x}", 1);
        let fresh = format!("s{:064x}", 2);
        let mut db = open_db(&dir);
        db.record_upload(&old, t0).unwrap();
        db.record_upload(&fresh, t0 + crate::blobs::MIN_UNREFERENCED_AGE)
            .unwrap();
        let uploads = db.read_uploads().unwrap();
        assert_eq!(uploads.len(), 1);
        assert!(uploads.contains_key(&fresh));
    }

    /// The attachment reuse indexes have a version of their own (bead
    /// mimid-1wgh.177.1.45), so a store database made before them gains
    /// them without a conversion of its records.
    #[test]
    fn a_store_database_without_attachment_reuse_gains_the_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let mut db = open_db(&dir);
        db.save(&mut State::new(BOB)).unwrap();
        drop(db);
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "DROP TABLE fetched_parts;
                 DROP TABLE sent_parts;
                 DELETE FROM schema_version WHERE part = 'attachment_reuse';",
            )
            .unwrap();
        drop(connection);

        let mut db = open_db(&dir);
        assert!(db.read_fetched_parts().unwrap().is_empty());
        assert!(db.read_sent_parts().unwrap().is_empty());
        assert!(db.load(BOB).unwrap().is_some(), "the records were lost");
        let version: i64 = db
            .connection
            .query_row(
                "SELECT version FROM schema_version WHERE part = 'attachment_reuse'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, REUSE_SCHEMA_VERSION);
    }

    #[test]
    fn attachment_index_rows_are_one_per_key_and_survive_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let hash = vec![7u8; 32];
        let plaintext = format!("{:064x}", 1);
        let mut db = open_db(&dir);
        db.write_fetched_part(1, &hash, "first").unwrap();
        db.write_fetched_part(1, &hash, "second").unwrap();
        db.write_sent_part(&plaintext, "sent one").unwrap();
        db.write_sent_part(&plaintext, "sent two").unwrap();
        assert_eq!(
            db.read_fetched_parts().unwrap(),
            vec![(1, hash.clone(), "second".to_owned())]
        );
        assert_eq!(
            db.read_sent_parts().unwrap(),
            vec![(plaintext.clone(), "sent two".to_owned())]
        );
        drop(db);

        let mut db = open_db(&dir);
        assert_eq!(
            db.read_fetched_parts().unwrap(),
            vec![(1, hash.clone(), "second".to_owned())]
        );
        assert_eq!(
            db.read_sent_parts().unwrap(),
            vec![(plaintext.clone(), "sent two".to_owned())]
        );
        db.delete_fetched_part(1, &hash).unwrap();
        db.delete_sent_part(&plaintext).unwrap();
        assert!(db.read_fetched_parts().unwrap().is_empty());
        assert!(db.read_sent_parts().unwrap().is_empty());
    }

    /// The uploads table has a version of its own (bead mimid-hehk.323),
    /// so a store database made before it gains it without a conversion
    /// of its records.
    #[test]
    fn a_store_database_without_uploads_gains_the_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let mut db = open_db(&dir);
        db.save(&mut State::new(BOB)).unwrap();
        drop(db);
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("DROP TABLE uploads; DELETE FROM schema_version WHERE part = 'uploads';")
            .unwrap();
        drop(connection);

        let mut db = open_db(&dir);
        assert!(db.read_uploads().unwrap().is_empty());
        assert!(db.load(BOB).unwrap().is_some(), "the records were lost");
        let version: i64 = db
            .connection
            .query_row(
                "SELECT version FROM schema_version WHERE part = 'uploads'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, UPLOADS_SCHEMA_VERSION);
    }
}
