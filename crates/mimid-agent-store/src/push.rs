//! The Web Push subscriptions front ends keep for their clients
//! (docs/design/client-survey.md §10 S4; docs/design/agent-frontends.md
//! §7.35): each the push endpoint a client registered and the keys its
//! pushes are encrypted to (RFC 8291), by the front end that took it,
//! and the front ends' own long-lived keys (the IRC front end's VAPID
//! key, RFC 8292). They live in the agent's database, `mimid.sqlite`,
//! in tables of their own with their own row in `schema_version`
//! (`push`, [`SCHEMA_VERSION`]), as the credential table does
//! ([`crate::credentials`]); the store's records do not change. Both
//! tables are per user (`user_id` first in their keys; bead
//! mimid-vc8m.3), and a [`PushSubscriptions`] is one user's.
//!
//! The same tables are also kept in an out-of-process front end's own
//! file (the IRC process's `irc.sqlite`; decision mimid-1wgh.290), which
//! serves one user and has no `users` table
//! (docs/design/multi-user-agent.md §5). So `user_id` here declares no
//! foreign key, unlike the agent's other per-user tables, and such a
//! file keeps its rows under [`FRONT_END_FILE_USER`]
//! ([`PushSubscriptions::open_front_end_file`]); the agent's own are
//! opened for a [`mimid_agent_core::Tenant`] ([`PushSubscriptions::open`]).
//!
//! A subscription lasts no longer than the credential that registered it
//! ([`Subscription::credential`]; RFC 8620 §7.2; docs/design/
//! frontend-auth.md §3.7): a front end reads its subscriptions through
//! [`PushSubscriptions::list_active`], which drops those whose credential
//! is no longer active before it answers, so nothing is pushed to the
//! device of a revoked app password or a replaced agent token. The check
//! reads the credential table as it is, so a revocation the CLI made
//! while the agent was down is caught as one made while it runs.
//!
//! What a subscription holds is secret enough to send to the client's
//! device through its push service: [`Subscription`]'s `Debug` leaves the
//! keys out, and nothing here logs.
//!
//! # Limitations
//!
//! - At most [`MAX_SUBSCRIPTIONS`] subscriptions per front end of a
//!   user's; a registration past it is refused, not one dropped for it.
//! - A front end's key ([`PushSubscriptions::key`]) is per user, as
//!   docs/design/multi-user-agent.md §2.2 lists it. A key that identifies
//!   the server rather than a user is in the global table
//!   `push_server_keys` instead ([`PushSubscriptions::server_key`]): the
//!   IRC front end's VAPID key, which it advertises before a login picks
//!   the user (bead mimid-vc8m.6; decision recorded in
//!   docs/design/multi-user-agent.md §5, for Mark to confirm).
//! - A subscription is kept until its client unregisters it, its push
//!   service says it is gone, its credential stops being active, or (for
//!   a JMAP subscription) its RFC 8620 §7.2 `expires` has passed and the
//!   delivery loop next reads it. A device that is lost goes on getting
//!   pushes until one of those, or the user drops it with the service's
//!   `push drop <id>` ([`crate::service::push`]).
//! - A revoked credential's subscriptions are dropped when a front end
//!   next reads its subscriptions through
//!   [`PushSubscriptions::list_active`] (at its start, on a change of the
//!   credential table, and before each round of pushes), not by the
//!   revocation itself: until then the row, with its endpoint and keys,
//!   stays in the file, though nothing is pushed to it.
//! - In an out-of-process front end's own file the check is only as good
//!   as that front end's `is_active`, which over the front-end socket
//!   knows the revocations the agent pushed to its connection and those
//!   it answered to `CredentialActive`, which the front end asks for its
//!   subscriptions' credentials at each connection
//!   (docs/design/agent-frontend-protocol.md §4.5, §4.6; decision
//!   mimid-1wgh.382). Against an agent of protocol version 1, which has
//!   no such request, a credential revoked while the front end was not
//!   connected is taken as active.
//! - Every call reads or writes the database at once, under one lock;
//!   front ends call it rarely (a registration, a push).
//! - [`PushSubscriptions::changed`] fires for the writes made through
//!   that handle. A write by another process holding the same file is
//!   not seen, because SQLite does not report one.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use mimid_agent_core::write_gate::WriteGate;
use rusqlite::{Connection, OptionalExtension, params};

use crate::credentials::CredentialId;
use crate::db::BUSY_TIMEOUT;

/// This part's schema. Version 2 is the multi-user schema (bead
/// mimid-vc8m.3): `user_id` first in every key. Version 3 has each
/// subscription name the credential that registered it
/// ([`Subscription::credential`]); a version 2 database is converted at
/// open by dropping its subscriptions, which name none, and clients
/// register again when they next connect (bead mimid-hehk.118). Version
/// 1, the single-user one, is refused, not converted
/// ([`PushError::OldSchema`]).
pub const SCHEMA_VERSION: i64 = 3;

/// The oldest schema version [`PushSubscriptions::open`] converts.
const OLDEST_CONVERTED: i64 = 2;

/// This part's row in `schema_version`.
const SCHEMA_PART: &str = "push";

/// The user an out-of-process front end's own file keeps its rows under:
/// the file serves one user, and has no `users` table to name it by. No
/// row of the agent's `users` has it, since SQLite numbers those from 1.
/// INVENTED, NOT FROM SPEC (bead mimid-vc8m.3).
pub const FRONT_END_FILE_USER: mimid_agent_core::UserId =
    mimid_agent_core::users::FRONT_END_FILE_USER;

/// The most subscriptions one front end keeps. INVENTED, NOT FROM SPEC.
pub const MAX_SUBSCRIPTIONS: usize = 64;

/// The longest endpoint URL kept, in octets. INVENTED, NOT FROM SPEC.
pub const MAX_ENDPOINT_LEN: usize = 2048;

/// The table of schema versions every part of the database shares.
const SCHEMA_VERSIONS: &str = "
CREATE TABLE IF NOT EXISTS schema_version (part TEXT PRIMARY KEY NOT NULL,
                                           version INTEGER NOT NULL);
";

/// The schema of this part.
const SCHEMA: &str = "
CREATE TABLE push_subscriptions (user_id INTEGER NOT NULL,
                                 endpoint TEXT NOT NULL,
                                 front_end TEXT NOT NULL,
                                 record TEXT NOT NULL,
                                 PRIMARY KEY (user_id, endpoint));
CREATE TABLE push_keys (user_id INTEGER NOT NULL,
                        name TEXT NOT NULL, value BLOB NOT NULL,
                        PRIMARY KEY (user_id, name));
";

/// The table of keys that are the agent's and no user's
/// ([`PushSubscriptions::server_key`]). Global: a Web Push
/// application-server key (RFC 8292) identifies the server to the push
/// service, not a user, and the IRC front end advertises its VAPID key in
/// `CAP LS` and ISUPPORT before any login has picked the user (bead
/// mimid-vc8m.6). Made if missing at every open, so a database of this
/// schema version made before it gains it.
const SERVER_KEYS: &str = "
CREATE TABLE IF NOT EXISTS push_server_keys (name TEXT PRIMARY KEY NOT NULL,
                                             value BLOB NOT NULL);
";

/// Why the subscriptions could not be read or written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PushError {
    /// Creating the database file failed.
    #[error("the push subscriptions in {path}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The failure.
        #[source]
        source: std::io::Error,
    },
    /// SQLite failed.
    #[error("the push subscriptions in {path}")]
    Database {
        /// The database file.
        path: PathBuf,
        /// The failure.
        #[source]
        source: rusqlite::Error,
    },
    /// The tables are of another schema version, or a row is malformed.
    #[error("the push subscriptions are malformed: {0}")]
    Malformed(String),
    /// The database is of the single-user layout, which this version does
    /// not read or convert (bead mimid-vc8m.3). Nothing in it was changed.
    #[error("the push subscriptions in {path}")]
    OldSchema {
        /// The database file.
        path: PathBuf,
        /// The push tables' version in it, and the one read.
        #[source]
        old: mimid_agent_core::OldSchema,
    },
    /// The front end has [`MAX_SUBSCRIPTIONS`] already.
    #[error("too many push subscriptions (at most {MAX_SUBSCRIPTIONS})")]
    TooMany,
    /// The endpoint is longer than [`MAX_ENDPOINT_LEN`].
    #[error("the push endpoint is too long (at most {MAX_ENDPOINT_LEN} octets)")]
    TooLong,
    /// The OS RNG failed.
    #[error("the OS random number generator failed")]
    Random,
}

/// One Web Push subscription (RFC 8030 §4, RFC 8291 §2).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct Subscription {
    /// The push resource the client's push service gave it: where pushes
    /// are POSTed.
    pub endpoint: String,
    /// The front end that took it, e.g. `irc`.
    pub front_end: String,
    /// The client's keys as it sent them, by name (for `aes128gcm`, its
    /// P-256 public key `p256dh` and its 16-octet `auth` secret, both
    /// base64url).
    pub keys: BTreeMap<String, String>,
    /// When it was registered, in milliseconds since the UNIX epoch.
    pub created_at: u64,
    /// The credential the client logged in with when it registered: the
    /// subscription lasts no longer than it does (RFC 8620 §7.2;
    /// [`PushSubscriptions::list_active`]).
    pub credential: CredentialId,
    /// The front end's own fields, e.g. how the client's lines look.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub ext: serde_json::Value,
}

impl Subscription {
    /// A subscription to `endpoint` for `front_end` with `keys`, made now
    /// by a client logged in with `credential`.
    #[must_use]
    pub fn new(
        front_end: impl Into<String>,
        endpoint: impl Into<String>,
        keys: BTreeMap<String, String>,
        ext: serde_json::Value,
        credential: CredentialId,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            front_end: front_end.into(),
            keys,
            created_at: crate::sync::now_ms(),
            credential,
            ext,
        }
    }
}

impl std::fmt::Debug for Subscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The endpoint is a capability to push to the device; the keys
        // decrypt. Neither is shown.
        f.debug_struct("Subscription")
            .field("front_end", &self.front_end)
            .field("created_at", &self.created_at)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

/// One user's push subscriptions and keys in the agent's database.
pub struct PushSubscriptions {
    path: PathBuf,
    /// Whose rows these are: every query names it. The
    /// [`mimid_agent_core::Tenant`]'s it was opened for, or
    /// [`FRONT_END_FILE_USER`].
    user: mimid_agent_core::UserId,
    connection: Mutex<Connection>,
    /// The file's write gate (`mimid_agent_core::write_gate`; bead
    /// mimid-vc8m.9): `connection` is watched, and every write takes a
    /// turn, waited for without blocking, before the connection's lock.
    gate: Arc<WriteGate>,
    /// Notified after each row added or dropped, for a front end that
    /// follows its subscriptions rather than asking for them.
    changed: Arc<tokio::sync::Notify>,
}

impl std::fmt::Debug for PushSubscriptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushSubscriptions")
            .field("path", &self.path)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl PushSubscriptions {
    /// Opens `tenant`'s rows of the push tables in the database at `path`
    /// (the agent's `mimid.sqlite`), making the file (mode 0600, its
    /// directory 0700 if missing) and the tables if they do not exist.
    ///
    /// # Errors
    ///
    /// [`PushError::Io`], [`PushError::Database`],
    /// [`PushError::OldSchema`] for a database of the single-user layout,
    /// which is left as it was, and [`PushError::Malformed`] for a later
    /// schema version.
    ///
    /// # Panics
    ///
    /// As [`WriteGate::enter`], which it reaches: with debug
    /// assertions it aborts the process when called without a turn on a
    /// thread that drives async tasks. Call it outside async code, or
    /// inside [`WriteGate::with_turn`].
    pub fn open(path: &Path, tenant: &mimid_agent_core::Tenant) -> Result<Self, PushError> {
        Self::open_as(path, tenant.user_id())
    }

    /// [`PushSubscriptions::open`] for an out-of-process front end's own
    /// file (the IRC process's `irc.sqlite`), which serves one user and
    /// has no `users` table: its rows are [`FRONT_END_FILE_USER`]'s. In the
    /// agent's database that user has no rows of anyone's.
    ///
    /// # Errors
    ///
    /// As [`PushSubscriptions::open`].
    ///
    /// # Panics
    ///
    /// As [`WriteGate::enter`], which it reaches: with debug
    /// assertions it aborts the process when called without a turn on a
    /// thread that drives async tasks. Call it outside async code, or
    /// inside [`WriteGate::with_turn`].
    pub fn open_front_end_file(path: &Path) -> Result<Self, PushError> {
        Self::open_as(path, FRONT_END_FILE_USER)
    }

    fn open_as(path: &Path, user: mimid_agent_core::UserId) -> Result<Self, PushError> {
        let io = |source| PushError::Io {
            path: path.to_owned(),
            source,
        };
        if let Some(parent) = path.parent() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(io)?;
        }
        mimid_agent_core::create_database_file(path).map_err(io)?;
        let database = |source| PushError::Database {
            path: path.to_owned(),
            source,
        };
        let mut connection = Connection::open(path).map_err(database)?;
        connection.busy_timeout(BUSY_TIMEOUT).map_err(database)?;
        // Read before anything is written, so a database refused here is
        // left as it was (bead mimid-vc8m.3).
        if let Some(found) = mimid_agent_core::users::schema_version(&connection, SCHEMA_PART)
            .map_err(database)?
            .filter(|found| *found < OLDEST_CONVERTED)
        {
            return Err(PushError::OldSchema {
                path: path.to_owned(),
                old: mimid_agent_core::OldSchema {
                    part: SCHEMA_PART.to_owned(),
                    found,
                    required: SCHEMA_VERSION,
                },
            });
        }
        connection
            .pragma_update(None, "secure_delete", true)
            .map_err(database)?;
        // A write-ahead log, as the other connections on this file set it
        // (decision mimid-1wgh.134); [`crate::db::Database::open`] says
        // why each of them sets a mode that belongs to the database.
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
                tx.execute_batch(SCHEMA).map_err(database)?;
                tx.execute(
                    "INSERT INTO schema_version (part, version) VALUES (?1, ?2)",
                    params![SCHEMA_PART, SCHEMA_VERSION],
                )
                .map_err(database)?;
            }
            Some(SCHEMA_VERSION) => {}
            // Version 2's subscriptions name no credential, so none can
            // be tied to one: dropped, once (bead mimid-hehk.118).
            Some(OLDEST_CONVERTED) => {
                tx.execute("DELETE FROM push_subscriptions", [])
                    .map_err(database)?;
                tx.execute(
                    "UPDATE schema_version SET version = ?2 WHERE part = ?1",
                    params![SCHEMA_PART, SCHEMA_VERSION],
                )
                .map_err(database)?;
            }
            Some(other) => {
                return Err(PushError::Malformed(format!(
                    "schema version {other}; this agent reads only version {SCHEMA_VERSION}"
                )));
            }
        }
        tx.execute_batch(SERVER_KEYS).map_err(database)?;
        tx.commit().map_err(database)?;
        Ok(Self {
            path: path.to_owned(),
            user,
            connection: Mutex::new(connection),
            gate,
            changed: Arc::new(tokio::sync::Notify::new()),
        })
    }

    /// Whose rows these are.
    #[must_use]
    pub fn user(&self) -> mimid_agent_core::UserId {
        self.user
    }

    fn database(&self, source: rusqlite::Error) -> PushError {
        PushError::Database {
            path: self.path.clone(),
            source,
        }
    }

    fn connection(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The key kept under `name`, made by `make` and kept first if there
    /// is none. `make` may fail; then nothing is kept.
    ///
    /// # Errors
    ///
    /// [`PushError::Database`], and `make`'s error as
    /// [`PushError::Malformed`].
    pub async fn key(
        &self,
        name: &str,
        make: impl FnOnce() -> Result<Vec<u8>, String>,
    ) -> Result<Vec<u8>, PushError> {
        let kept: Option<Vec<u8>> = self
            .connection()
            .query_row(
                "SELECT value FROM push_keys WHERE user_id = ?1 AND name = ?2",
                params![self.user, name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| self.database(e))?;
        if let Some(kept) = kept {
            return Ok(kept);
        }
        let made = make().map_err(PushError::Malformed)?;
        // The turn, then the connection's lock (module write_gate).
        let _turn = self.gate.turn().await;
        self.connection()
            .execute(
                "INSERT INTO push_keys (user_id, name, value) VALUES (?1, ?2, ?3)",
                params![self.user, name, &made],
            )
            .map_err(|e| self.database(e))?;
        Ok(made)
    }

    /// [`PushSubscriptions::key`] for a key that is the agent's and no
    /// user's, the same for every user's handle on the file: in the
    /// global table `push_server_keys` (the IRC front end's VAPID key;
    /// docs/design/multi-user-agent.md §5).
    ///
    /// # Errors
    ///
    /// As [`PushSubscriptions::key`].
    pub async fn server_key(
        &self,
        name: &str,
        make: impl FnOnce() -> Result<Vec<u8>, String>,
    ) -> Result<Vec<u8>, PushError> {
        let kept: Option<Vec<u8>> = self
            .connection()
            .query_row(
                "SELECT value FROM push_server_keys WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| self.database(e))?;
        if let Some(kept) = kept {
            return Ok(kept);
        }
        let made = make().map_err(PushError::Malformed)?;
        // Another user's handle may have made it meanwhile: the first
        // kept is the key. The turn, then the connection's lock.
        let turn = self.gate.turn().await;
        let connection = self.connection();
        connection
            .execute(
                "INSERT OR IGNORE INTO push_server_keys (name, value) VALUES (?1, ?2)",
                params![name, &made],
            )
            .map_err(|e| self.database(e))?;
        drop(turn);
        connection
            .query_row(
                "SELECT value FROM push_server_keys WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .map_err(|e| self.database(e))
    }

    /// Keeps `subscription`, replacing any with the same endpoint (the
    /// soju.im/webpush `REGISTER` rule).
    ///
    /// # Errors
    ///
    /// [`PushError::TooLong`], [`PushError::TooMany`] if its front end has
    /// [`MAX_SUBSCRIPTIONS`] others, [`PushError::Malformed`] if the
    /// subscription cannot be encoded as JSON, and [`PushError::Database`].
    pub async fn register(&self, subscription: &Subscription) -> Result<(), PushError> {
        if subscription.endpoint.len() > MAX_ENDPOINT_LEN {
            return Err(PushError::TooLong);
        }
        let record =
            serde_json::to_string(subscription).map_err(|e| PushError::Malformed(e.to_string()))?;
        // The turn, then the connection's lock (module write_gate).
        let _turn = self.gate.turn().await;
        let mut connection = self.connection();
        let tx = self
            .gate
            .begin(&mut connection)
            .map_err(|e| self.database(e))?;
        let others: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM push_subscriptions
                 WHERE user_id = ?1 AND front_end = ?2 AND endpoint != ?3",
                params![self.user, subscription.front_end, subscription.endpoint],
                |row| row.get(0),
            )
            .map_err(|e| self.database(e))?;
        if usize::try_from(others).unwrap_or(usize::MAX) >= MAX_SUBSCRIPTIONS {
            return Err(PushError::TooMany);
        }
        tx.execute(
            "INSERT OR REPLACE INTO push_subscriptions (user_id, endpoint, front_end, record)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                self.user,
                subscription.endpoint,
                subscription.front_end,
                record
            ],
        )
        .map_err(|e| self.database(e))?;
        tx.commit().map_err(|e| self.database(e))?;
        self.changed.notify_waiters();
        Ok(())
    }

    /// Drops the subscription to `endpoint` of `front_end`; whether there
    /// was one.
    ///
    /// # Errors
    ///
    /// [`PushError::Database`].
    pub async fn unregister(&self, front_end: &str, endpoint: &str) -> Result<bool, PushError> {
        let _turn = self.gate.turn().await;
        let connection = self.connection();
        let removed = connection
            .execute(
                "DELETE FROM push_subscriptions
                 WHERE user_id = ?1 AND front_end = ?2 AND endpoint = ?3",
                params![self.user, front_end, endpoint],
            )
            .map_err(|e| self.database(e))?;
        if removed > 0 {
            self.changed.notify_waiters();
        }
        Ok(removed > 0)
    }

    /// Notified after each subscription added or dropped.
    ///
    /// One handle's writes only: these tables are in a file another
    /// process may also have open, and SQLite has nothing to say about
    /// a write made through another connection. A front end that shares
    /// this handle with whatever registers for it -- which is how the
    /// daemon wires them (`Daemon::start`) -- learns of every change it
    /// could have caused.
    #[must_use]
    pub fn changed(&self) -> &Arc<tokio::sync::Notify> {
        &self.changed
    }

    /// The subscriptions of `front_end` whose credential `is_active` says
    /// is still active, by endpoint, after dropping the others: what a
    /// front end pushes to (RFC 8620 §7.2: "Should these credentials
    /// expire or be revoked, the push subscription MUST be destroyed";
    /// docs/design/frontend-auth.md §3.7). [`PushSubscriptions::changed`]
    /// fires if any was dropped.
    ///
    /// `is_active` is the front end's credential check
    /// ([`crate::api::Authenticator::is_active`]).
    ///
    /// # Errors
    ///
    /// As [`PushSubscriptions::list`], and [`PushError::Database`] for a
    /// drop that failed, in which case nothing was dropped.
    pub async fn list_active(
        &self,
        front_end: &str,
        is_active: impl Fn(CredentialId) -> bool,
    ) -> Result<Vec<Subscription>, PushError> {
        let (active, revoked): (Vec<_>, Vec<_>) = self
            .list(front_end)?
            .into_iter()
            .partition(|s| is_active(s.credential));
        if revoked.is_empty() {
            return Ok(active);
        }
        // The turn, then the connection's lock (module write_gate).
        let _turn = self.gate.turn().await;
        let mut connection = self.connection();
        let tx = self
            .gate
            .begin(&mut connection)
            .map_err(|e| self.database(e))?;
        for subscription in &revoked {
            // Only if it still names that credential: the client may have
            // registered the endpoint again since it was read, with a
            // credential that is active.
            tx.execute(
                "DELETE FROM push_subscriptions
                 WHERE user_id = ?1 AND front_end = ?2 AND endpoint = ?3
                   AND json_extract(record, '$.credential') = ?4",
                params![
                    self.user,
                    front_end,
                    subscription.endpoint,
                    subscription.credential.0
                ],
            )
            .map_err(|e| self.database(e))?;
        }
        tx.commit().map_err(|e| self.database(e))?;
        self.changed.notify_waiters();
        Ok(active)
    }

    /// The subscriptions of `front_end`, by endpoint, whatever their
    /// credential: a front end pushes only to
    /// [`PushSubscriptions::list_active`]'s.
    ///
    /// # Errors
    ///
    /// [`PushError::Database`], and [`PushError::Malformed`] for a row
    /// that is not a subscription.
    pub fn list(&self, front_end: &str) -> Result<Vec<Subscription>, PushError> {
        self.select(Some(front_end))
    }

    /// Every front end's subscriptions in this file, whatever their
    /// credential, oldest first (by [`Subscription::created_at`], then
    /// front end and endpoint): what the service's `push` numbers (bead
    /// mimid-hehk.254). A registration again of an endpoint is newer, so
    /// it moves to the end.
    ///
    /// # Errors
    ///
    /// As [`PushSubscriptions::list`].
    pub fn list_all(&self) -> Result<Vec<Subscription>, PushError> {
        let mut all = self.select(None)?;
        all.sort_by(|a, b| {
            (a.created_at, &a.front_end, &a.endpoint).cmp(&(
                b.created_at,
                &b.front_end,
                &b.endpoint,
            ))
        });
        Ok(all)
    }

    /// The rows of `front_end`, or of every front end, by endpoint.
    fn select(&self, front_end: Option<&str>) -> Result<Vec<Subscription>, PushError> {
        let connection = self.connection();
        let mut statement = connection
            .prepare(
                "SELECT record FROM push_subscriptions
                 WHERE user_id = ?1 AND (?2 IS NULL OR front_end = ?2) ORDER BY endpoint",
            )
            .map_err(|e| self.database(e))?;
        let rows = statement
            .query_map(params![self.user, front_end], |row| row.get::<_, String>(0))
            .map_err(|e| self.database(e))?;
        let mut subscriptions = Vec::new();
        for row in rows {
            let record = row.map_err(|e| self.database(e))?;
            let subscription = serde_json::from_str(&record)
                .map_err(|e| PushError::Malformed(format!("a push subscription: {e}")))?;
            subscriptions.push(subscription);
        }
        Ok(subscriptions)
    }
}

#[cfg(test)]
mod tests {
    /// Runs `future` to its end on a runtime of its own: the tests here
    /// are synchronous.
    fn now<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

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
        let opened = open_at(&dir.path().join("x.sqlite"));
        let synchronous: i64 = opened
            .connection
            .lock()
            .unwrap()
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 1, "NORMAL (1), not FULL (2)");
    }

    use super::*;

    /// The push rows of the file at `path`, a front end's own.
    fn open_at(path: &Path) -> PushSubscriptions {
        PushSubscriptions::open_front_end_file(path).unwrap()
    }

    fn subscription(endpoint: &str) -> Subscription {
        Subscription::new(
            "irc",
            endpoint,
            BTreeMap::from([("auth".to_owned(), "secret-auth".to_owned())]),
            serde_json::json!({"messageTags": true}),
            CredentialId(7),
        )
    }

    /// Oracle: soju.im/webpush "REGISTER": "Servers MUST replace any
    /// previous subscription with the same <endpoint>"; "UNREGISTER":
    /// "Servers MUST silently ignore UNREGISTER commands for non-existing
    /// subscriptions".
    #[test]
    fn subscriptions_are_kept_by_endpoint_across_opens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let push = open_at(&path);
        now(push.register(&subscription("https://push.example/a"))).unwrap();
        let mut again = subscription("https://push.example/a");
        again.keys.insert("p256dh".to_owned(), "x".to_owned());
        now(push.register(&again)).unwrap();
        now(push.register(&subscription("https://push.example/b"))).unwrap();
        drop(push);
        let push = open_at(&path);
        let listed = push.list("irc").unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0], again);
        assert!(push.list("matrix").unwrap().is_empty());
        assert!(now(push.unregister("irc", "https://push.example/a")).unwrap());
        assert!(!now(push.unregister("irc", "https://push.example/a")).unwrap());
        assert_eq!(push.list("irc").unwrap().len(), 1);
    }

    #[test]
    fn a_key_is_made_once_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let push = open_at(&path);
        assert!(now(push.key("vapid", || Err("no".to_owned()))).is_err());
        assert_eq!(
            now(push.key("vapid", || Ok(vec![1, 2, 3]))).unwrap(),
            [1, 2, 3]
        );
        drop(push);
        let push = open_at(&path);
        assert_eq!(now(push.key("vapid", || Ok(vec![9]))).unwrap(), [1, 2, 3]);
    }

    /// Oracle: [`MAX_SUBSCRIPTIONS`] and [`MAX_ENDPOINT_LEN`], at and past
    /// the limit; a registration that replaces one is not counted.
    #[test]
    fn limits_are_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let push = open_at(&dir.path().join("mimid.sqlite"));
        for i in 0..MAX_SUBSCRIPTIONS {
            now(push.register(&subscription(&format!("https://push.example/{i}")))).unwrap();
        }
        assert!(matches!(
            now(push.register(&subscription("https://push.example/more"))),
            Err(PushError::TooMany)
        ));
        now(push.register(&subscription("https://push.example/0"))).unwrap();
        let long = format!("https://push.example/{}", "a".repeat(MAX_ENDPOINT_LEN));
        assert!(matches!(
            now(push.register(&subscription(&long))),
            Err(PushError::TooLong)
        ));
    }

    /// Oracle: AGENTS.md "Secrets never reach logs": `Debug` shows neither
    /// the endpoint nor the keys.
    #[test]
    fn debug_shows_no_secret() {
        let shown = format!("{:?}", subscription("https://push.example/cap"));
        assert!(
            !shown.contains("secret-auth") && !shown.contains("push.example"),
            "{shown}"
        );
    }

    /// The regression test of bug mimid-hehk.118, in the store: only the
    /// subscriptions of an active credential are listed, the others are
    /// dropped, and another credential's are untouched.
    ///
    /// Oracle: RFC 8620 §7.2, "Should these credentials expire or be
    /// revoked, the push subscription MUST be destroyed".
    #[test]
    fn a_revoked_credentials_subscriptions_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let push = open_at(&dir.path().join("mimid.sqlite"));
        let mut lost = subscription("https://push.example/lost");
        lost.credential = CredentialId(1);
        let mut kept = subscription("https://push.example/kept");
        kept.credential = CredentialId(2);
        now(push.register(&lost)).unwrap();
        now(push.register(&kept)).unwrap();
        let active = |id: CredentialId| id != CredentialId(1);
        let dropped = push.changed().notified();
        let listed = now(push.list_active("irc", active)).unwrap();
        assert_eq!(listed, [kept.clone()]);
        assert_eq!(
            push.list("irc").unwrap(),
            [kept.clone()],
            "dropped, not hidden"
        );
        // A Notified hears notify_waiters from its creation on, so it is
        // ready now if the drop fired it.
        let fired = now(async {
            tokio::select! {
                biased;
                () = dropped => true,
                () = std::future::ready(()) => false,
            }
        });
        assert!(fired, "changed fires for the drop");
        assert_eq!(now(push.list_active("irc", active)).unwrap(), [kept]);
    }

    /// A version 2 database's subscriptions name no credential: opening
    /// it drops them, once, and keeps its keys (bead mimid-hehk.118).
    #[test]
    fn a_version_2_database_loses_its_subscriptions_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        // Version 2 as it was written: its schema, a row of its form,
        // under FRONT_END_FILE_USER (0).
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(SCHEMA_VERSIONS).unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        connection
            .execute_batch(
                "INSERT INTO schema_version (part, version) VALUES ('push', 2);
                 INSERT INTO push_subscriptions (user_id, endpoint, front_end, record)
                 VALUES (0, 'https://push.example/old', 'irc',
                         '{\"endpoint\":\"https://push.example/old\",\"frontEnd\":\"irc\",\"keys\":{},\"createdAt\":1}');
                 INSERT INTO push_keys (user_id, name, value) VALUES (0, 'vapid', x'010203');"
            )
            .unwrap();
        drop(connection);
        let push = open_at(&path);
        assert!(push.list("irc").unwrap().is_empty());
        assert_eq!(now(push.key("vapid", || Ok(vec![9]))).unwrap(), [1, 2, 3]);
        let version: i64 = Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT version FROM schema_version WHERE part = 'push'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        // Once: a subscription made after the conversion stays.
        now(push.register(&subscription("https://push.example/new"))).unwrap();
        drop(push);
        assert_eq!(open_at(&path).list("irc").unwrap().len(), 1);
    }

    #[test]
    fn another_schema_version_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        drop(open_at(&path));
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE schema_version SET version = 4 WHERE part = 'push'",
                [],
            )
            .unwrap();
        assert!(matches!(
            PushSubscriptions::open_front_end_file(&path),
            Err(PushError::Malformed(_))
        ));
        connection
            .execute(
                "UPDATE schema_version SET version = 1 WHERE part = 'push'",
                [],
            )
            .unwrap();
        assert!(matches!(
            PushSubscriptions::open_front_end_file(&path),
            Err(PushError::OldSchema { .. })
        ));
    }
}
