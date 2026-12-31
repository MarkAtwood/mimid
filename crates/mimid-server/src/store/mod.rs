//! SQLite persistence (decision mimid-1wgh.18). All SQL lives in this module
//! and its submodules.
//!
//! # Limitations
//!
//! - The hub's secrets are stored unencrypted (see [`StoredHubSecret`]).
//!   [`Store::open`] creates the database file with mode 0600. An existing
//!   file that others can access is refused unless the operator allows it
//!   ([`WorldAccess`]), and one its group can access is opened with a
//!   warning. SQLite gives its `-wal` and `-shm` files the main file's
//!   mode. The same rule guards `[provider_auth] key_file`
//!   ([`crate::provider_auth::read_signing_seed_with_access`]).
//! - One write transaction runs at a time (decision mimid-1wgh.42; see
//!   [`Store`]).
//! - Reads run on four connections and a further concurrent read waits for
//!   one of them, rather than for a connection to be opened. Each is held
//!   for one query or one read transaction, so the wait is a query's
//!   length.
//! - Blob octets are files in a `blobs` directory beside the database,
//!   not in it (see `blobs`'s documentation), so a copy of the database
//!   file alone is not a whole backup.
//! - Every commit waits for an fsync of the `-wal` file
//!   (`synchronous = FULL`), so the store's write rate is the disk's
//!   flush rate (bead mimid-67e0.7). The writes of accepted messages,
//!   Commits, proposals and their delivery are grouped: concurrent ones
//!   share one transaction and one fsync ([`group`]; bead
//!   mimid-1wgh.6.85). Other writes commit on their own.

mod accepted;
mod accounts;
mod blobs;
mod clients;
mod consent;
mod consent_record;
pub mod dump;
mod follower_log;
pub mod group;
mod key_packages;
mod keys;
mod log;
mod outbox;
mod peer_observation;
mod projection;
mod retention;
mod rooms;
pub mod views;

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};

use crate::config::Domain;

pub use accepted::{ACCEPTED_RETENTION_MS, AcceptedKind};
pub use accounts::{
    AccountStoreError, BearerToken, ConsentMode, IssuedToken, LAST_USED_GRANULARITY_MS,
    MAX_TOKEN_NAME_CHARS, MalformedToken, TOKEN_LEN, TokenInfo, TokenOwner, TokenRevocation,
};
pub use blobs::{
    AssetFile, BLOBS_DIR, Blob, BlobError, BlobId, BlobQuota, DEFAULT_BLOB_LIFETIME_SECS,
    ExpiredBlobs, MAX_ACCOUNT_BLOB_BYTES, MAX_ACCOUNT_BLOBS, MAX_BLOB_LEN, MAX_MEDIA_TYPE_LEN,
    MIN_BLOB_LIFETIME_SECS, MalformedBlobId,
};
pub use clients::{ClientBinding, ClientChanges, ClientRow};
pub use consent::{
    ConsentDecision, ConsentKey, ConsentRefusal, ConsentRow, ConsentSnapshot, EvictedRequest,
    ReceivedConsent,
};
pub use consent_record::{ConsentChanges, ConsentPatch, ConsentRecord};
pub use follower_log::{
    AppendedFanout, FanoutKind, FollowerEvent, FollowerPosition, NewFanout, RoomAccess,
};
pub use key_packages::{
    ClaimCandidate, ClaimError, InsertOptions, KeyPackageClaim, KeyPackageInsert, NewKeyPackage,
    StoredKeyPackage,
};
pub use keys::{StoredHpkeKey, StoredHubSecret};
pub use log::{AppendedEvent, EpochSnapshot, EventKind, NewEvent, OutboxEntry};
pub use outbox::{
    DEFAULT_OUTBOX_MAX_BYTES, DEFAULT_OUTBOX_MAX_ROWS, DEFAULT_OUTBOX_WARN_PERCENT, FreeSpace,
    MIN_OUTBOX_MAX_BYTES, OUTBOX_ROW_OVERHEAD, OUTBOX_WARN_HYSTERESIS_PERCENT, OutboxDepth,
    OutboxLimits, OutboxRow, ShedFanout,
};
pub use peer_observation::{MAX_OBSERVED_PEERS, PeerObservation, RecordedObservation};
pub use projection::{
    ChatRow, MessageChanges, MessageRow, MetadataUpdate, OnDeletions, ProjectionCursor,
};
pub use retention::ExpiredEvents;
pub use rooms::{RoomSnapshot, RoomTombstone};

/// Permission bits that refuse a database file: any access by others. For
/// a single-tenant container or VM, where nobody else should be on the
/// host and a world-readable file is a misplaced one (a shared mount,
/// `/tmp`); mimid-agent-core's `file_mode` keeps the same number for the
/// agent's state.
pub(crate) const WORLD_ACCESS: u32 = 0o007;

/// Permission bits that only warn: access by the file's group, which a
/// container volume owned by `root:app` or a umask of 002 gives
/// (mimid-agent-core's `file_mode` keeps the same number).
pub(crate) const GROUP_ACCESS: u32 = 0o070;

/// Whether a database file that anyone on the host can reach is opened
/// (the configuration's `allow_world_access_to_state`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum WorldAccess {
    /// Refuse it, the default.
    #[default]
    Refuse,
    /// Open it, with a warning: the operator means it.
    Allow,
}

/// How long a connection waits for a lock held by another process, such as
/// the admin CLI. Writers in this process queue for the one write
/// connection instead.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// How many read-only connections the store keeps. [`Store::open`] opens
/// all of them and the pool retires none, so no query pays for an open:
/// sqlx gives every new connection its pragmas as a statement
/// (`PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;`), and a loaded
/// machine has taken 2.4 seconds to answer that statement (bead
/// mimid-604m.3). The cost is four read connections and their page caches
/// for the life of the process, and a fifth concurrent read waiting for one
/// of the four; a reader holds its connection for one query or one read
/// transaction, never across network I/O.
const READ_CONNECTIONS: u32 = 4;

/// A handle to the provider's database, with migrations applied.
///
/// All writes go through `pool`, which holds exactly one connection, so
/// writers in this process queue in order for it instead of racing for
/// SQLite's write lock and failing with `SQLITE_BUSY` once the busy timeout
/// runs out (decision mimid-1wgh.42). Reads go through `reader`, whose
/// connections are read-only: a write sent there by mistake fails with
/// `SQLITE_READONLY` instead of bypassing the queue.
#[derive(Debug, Clone)]
pub struct Store {
    /// The single read-write connection. Every write, inside a transaction
    /// or not, uses it.
    // ponytail: one write transaction at a time, and each holds the writer
    // across its awaits. Upgrade path if write throughput becomes the
    // limit: shorten transactions or batch writes per transaction; SQLite
    // never runs two writers at once anyway.
    pool: SqlitePool,
    /// Read-only connections for queries outside a write transaction:
    /// [`READ_CONNECTIONS`] of them, all open before [`Store::open`]
    /// returns and none retired afterwards.
    reader: SqlitePool,
    /// The ids of the tokens revoked since the store was opened, for the
    /// connections they opened to close (bead mimid-v9co). Every clone
    /// shares it. Not persisted: after a restart no connection holds an
    /// old token, and each new one is checked against the database.
    revoked: Arc<tokio::sync::watch::Sender<BTreeSet<String>>>,
    /// The directory of blob files, `blobs` beside the database
    /// ([`blobs::BLOBS_DIR`]).
    blob_dir: Arc<std::path::Path>,
    /// The domain the database is bound to: the destination the outbox
    /// cap never sheds (decision mimid-1wgh.360).
    own_domain: Domain,
    /// The fixed ceilings on each destination's outbox queue
    /// ([`Store::with_outbox_limits`]).
    outbox_limits: OutboxLimits,
    /// The free space each destination's outbox queue has a share of
    /// ([`Store::with_free_space`]; bead mimid-hehk.303).
    free_space: FreeSpace,
    /// The free octets each account's blob byte quota was lowered to
    /// at the last blob sweep ([`Store::recheck_blob_quota`]): the
    /// configured ceiling, `u64::MAX`, until the first one. Every clone
    /// shares it, so the sweep's recheck reaches the stream's uploads
    /// without a `statvfs` per upload (bead mimid-hehk.306).
    blob_byte_share: Arc<AtomicU64>,
    /// The writes of accepted messages and their delivery, grouped into
    /// shared transactions (`group`; bead mimid-1wgh.6.85).
    committer: group::Committer,
}

impl Store {
    /// Opens or creates the database at `path`, applies the embedded
    /// migrations, and binds the database to `domain`.
    ///
    /// A missing file is created with mode 0600. An existing one that
    /// others can access is refused, and one its group can access is
    /// opened with a warning (`store_database_group_access`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if the file cannot be created or
    /// inspected, [`StoreError::NotAFile`] if something other than a
    /// regular file is at `path`, [`StoreError::InsecurePermissions`] if
    /// others have any access to it, [`StoreError::Sqlx`] if
    /// the database cannot be
    /// opened or queried, [`StoreError::Migrate`] if a migration fails, and
    /// [`StoreError::DomainMismatch`] if the database was created for a
    /// different domain.
    pub async fn open(path: &Path, domain: &Domain) -> Result<Self, StoreError> {
        Self::open_with_access(path, domain, WorldAccess::Refuse).await
    }

    /// As [`Store::open`], opening a file that others can access when
    /// `world_access` allows it, with a warning
    /// (`store_database_world_access`).
    ///
    /// # Errors
    ///
    /// As [`Store::open`].
    pub async fn open_with_access(
        path: &Path,
        domain: &Domain,
        world_access: WorldAccess,
    ) -> Result<Self, StoreError> {
        // FULL, not NORMAL as the agent's stores (decision mimid-usfy): in
        // WAL mode NORMAL can lose the last commits to a power loss, and a
        // hub that loses a Commit it has answered and fanned out forks the
        // room (bead mimid-67e0.7). Set here rather than left to sqlx's
        // default, so that a change of that default cannot weaken it.
        Self::open_with(path, domain, SqliteSynchronous::Full, world_access).await
    }

    /// Test only (feature `test-no-fsync`): as [`Store::open`], with
    /// `synchronous = OFF`, so that no commit waits for the disk. A crash of
    /// the process still leaves every committed transaction in place; a
    /// power loss or OS crash can corrupt the database. The `mimid` binary
    /// never calls it (bead mimid-67e0.7).
    ///
    /// # Errors
    ///
    /// As [`Store::open`].
    #[cfg(any(test, feature = "test-no-fsync"))]
    #[doc(hidden)]
    pub async fn open_without_fsync(path: &Path, domain: &Domain) -> Result<Self, StoreError> {
        Self::open_with(path, domain, SqliteSynchronous::Off, WorldAccess::Refuse).await
    }

    /// Test only (feature `test-no-fsync`): holds the group committer
    /// (`group`) until the returned value is dropped. Writes sent
    /// meanwhile are queued but none commits, so a test can see what a
    /// request does between queueing its write and hearing it is durable
    /// (bead mimid-1wgh.6.94).
    ///
    /// # Errors
    ///
    /// [`StoreError::NotCommitted`] if the committer has stopped.
    #[cfg(any(test, feature = "test-no-fsync"))]
    #[doc(hidden)]
    pub async fn hold_writes_for_test(&self) -> Result<impl Send + use<>, StoreError> {
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let queued = self
            .committer
            .enqueue(move |_tx| {
                Box::pin(async move {
                    // Either a send or the sender's drop ends the hold.
                    let _ = released.await;
                    Ok(())
                })
            })
            .await?;
        Ok((release, queued))
    }

    /// Test only (feature `test-no-fsync`): the count of writes queued
    /// for the group committer, which changes as each is queued, so that
    /// a test can wait for a request to reach its write rather than guess
    /// (bead mimid-hehk.25).
    #[cfg(any(test, feature = "test-no-fsync"))]
    #[doc(hidden)]
    pub fn writes_queued_for_test(&self) -> tokio::sync::watch::Receiver<u64> {
        self.committer.queued()
    }

    /// [`Store::open`] with `synchronous` on every connection.
    async fn open_with(
        path: &Path,
        domain: &Domain,
        synchronous: SqliteSynchronous,
        world_access: WorldAccess,
    ) -> Result<Self, StoreError> {
        create_private(path, world_access)?;
        let blob_dir = blobs::open_dir(path, world_access)?;
        let options = SqliteConnectOptions::new()
            .filename(path)
            .busy_timeout(BUSY_TIMEOUT)
            .foreign_keys(true)
            .synchronous(synchronous);
        // The writer keeps its connection open for the pool's lifetime, so
        // the `-wal` and `-shm` files the read-only connections need exist.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(
                options
                    .clone()
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal),
            )
            .await?;
        sqlx::migrate!().run(&pool).await?;

        sqlx::query("INSERT OR IGNORE INTO provider (id, domain) VALUES (1, ?)")
            .bind(domain.as_str())
            .execute(&pool)
            .await?;
        let stored: String = sqlx::query_scalar("SELECT domain FROM provider WHERE id = 1")
            .fetch_one(&pool)
            .await?;
        if stored != domain.as_str() {
            pool.close().await;
            return Err(StoreError::DomainMismatch {
                stored,
                configured: domain.to_string(),
            });
        }
        let moved = clients::move_legacy_client_ids(&pool, domain).await?;
        if moved > 0 {
            tracing::info!(
                name: "store_client_ids_moved",
                clients = moved,
                "moved clients bound under the client ID derivation before 90849d97 to their \
                 current IDs"
            );
        }
        // Opened here, all of them, and kept: neither an idle timeout nor a
        // maximum lifetime retires one, so no query runs the pragma
        // statement a new connection needs (bead mimid-604m.3).
        let reader = SqlitePoolOptions::new()
            .max_connections(READ_CONNECTIONS)
            .min_connections(READ_CONNECTIONS)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options.read_only(true))
            .await?;
        Ok(Self {
            committer: group::Committer::spawn(pool.clone()),
            pool,
            reader,
            revoked: Arc::new(tokio::sync::watch::Sender::new(BTreeSet::new())),
            blob_dir: blob_dir.into(),
            own_domain: domain.clone(),
            outbox_limits: OutboxLimits::default(),
            free_space: FreeSpace::of_dir(
                path.parent()
                    .filter(|dir| !dir.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            ),
            blob_byte_share: Arc::new(AtomicU64::new(u64::MAX)),
        })
    }

    /// The ids of the tokens revoked since the store was opened, updated as
    /// each is revoked ([`Store::revoke_token_id`], [`Store::revoke_token`])
    /// or its account is deleted ([`Store::delete_account`], which
    /// announces only the tokens that were still valid). A connection
    /// authenticated by a token waits for its id to appear, then closes; an
    /// id already in the set ends it at once, so a token revoked between its
    /// check and the subscription is not missed.
    pub fn subscribe_revocations(&self) -> tokio::sync::watch::Receiver<BTreeSet<String>> {
        self.revoked.subscribe()
    }

    /// Adds `token_id` to the revoked set and wakes every subscriber.
    fn announce_revoked(&self, token_id: String) {
        self.revoked.send_modify(|revoked| {
            revoked.insert(token_id);
        });
    }

    /// Closes all connections, waiting for in-flight queries to finish.
    pub async fn close(&self) {
        self.reader.close().await;
        self.pool.close().await;
    }
}

/// Creates `path` with mode 0600 if it does not exist, then checks its
/// mode: others' access is refused unless `world_access` allows it, and
/// either that or the group's access is logged as a warning.
fn create_private(path: &Path, world_access: WorldAccess) -> Result<(), StoreError> {
    let io = |source| StoreError::Io {
        path: path.to_owned(),
        source,
    };
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(io(error)),
    }
    // `O_CREAT|O_EXCL` fails with EEXIST on a directory too, so the arm
    // above does not show that a file is there (bead mimid-8se8).
    let metadata = std::fs::metadata(path).map_err(io)?;
    if !metadata.is_file() {
        return Err(StoreError::NotAFile {
            path: path.to_owned(),
        });
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & WORLD_ACCESS != 0 {
        if world_access == WorldAccess::Refuse {
            return Err(StoreError::InsecurePermissions {
                path: path.to_owned(),
                mode,
            });
        }
        tracing::warn!(
            name: "store_database_world_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            "every user of this host can reach the database, which holds the hub's keys \
             unencrypted; opened because allow_world_access_to_state is set"
        );
    } else if mode & GROUP_ACCESS != 0 {
        tracing::warn!(
            name: "store_database_group_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            fix = format!("chmod g-rwx {}", path.display()),
            "the database's group can reach it, and it holds the hub's keys unencrypted; \
             opened anyway; if anything else runs under that group, remove its access"
        );
    }
    Ok(())
}

/// Converts a `u64` to SQLite's signed 64-bit integer.
fn to_sql_int(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::OutOfRange)
}

/// Converts SQLite's signed 64-bit integer back to a `u64`.
fn from_sql_int(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::OutOfRange)
}

/// An error opening or using the store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The database file could not be created or inspected.
    #[error("cannot access database file {}", path.display())]
    Io {
        /// The database path.
        path: std::path::PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The database file is accessible to others, and
    /// [`WorldAccess::Allow`] was not given.
    #[error(
        "database file {path} has mode {mode:#o}, so every user of this host can reach it, and \
         it holds the hub's signing keys and account data unencrypted; run `chmod o-rwx {path}`, \
         or set allow_world_access_to_state = true if that is meant",
        path = path.display()
    )]
    InsecurePermissions {
        /// The database path.
        path: std::path::PathBuf,
        /// The file's permission bits.
        mode: u32,
    },
    /// The blobs directory is accessible to others, and
    /// [`WorldAccess::Allow`] was not given.
    #[error(
        "blobs directory {path} has mode {mode:#o}, so every user of this host can reach the \
         attachments uploaded to this server; run `chmod o-rwx {path}`, or set \
         allow_world_access_to_state = true if that is meant",
        path = path.display()
    )]
    InsecureBlobDirectory {
        /// The directory's path.
        path: std::path::PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// Something other than a directory is at the blobs directory's path.
    #[error("blobs path {} is not a directory", path.display())]
    NotADirectory {
        /// The path.
        path: std::path::PathBuf,
    },
    /// Something other than a regular file, a directory for one, is at
    /// the database path.
    #[error("database path {} is not a regular file", path.display())]
    NotAFile {
        /// The database path.
        path: std::path::PathBuf,
    },
    /// A database operation failed.
    #[error("database error")]
    Sqlx(#[from] sqlx::Error),
    /// Applying the embedded migrations failed.
    #[error("database migration failed")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// The database belongs to a different provider domain.
    #[error("database belongs to domain {stored:?}, but config says {configured:?}")]
    DomainMismatch {
        /// The domain recorded in the database.
        stored: String,
        /// The domain in the configuration file.
        configured: String,
    },
    /// A stored or supplied integer does not fit the column or the API type.
    #[error("integer out of range for the database")]
    OutOfRange,
    /// A stored value violates an invariant the schema cannot express.
    #[error("corrupt database: {0}")]
    Corrupt(&'static str),
    /// The OS CSPRNG failed while minting an id.
    #[error("no system randomness")]
    Random(#[source] mimi_mls::ErrorSource),
    /// The group of writes this one was part of did not commit, so
    /// nothing of it is stored (`group`). The cause is logged once for
    /// the group, as `store_group_commit_failed`.
    #[error("the write was not committed")]
    NotCommitted,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(s: &str) -> Domain {
        Domain::try_from(s.to_owned()).unwrap()
    }

    #[test]
    fn a_random_failure_keeps_its_source() {
        let error = StoreError::Random(Box::new(mimi_mls::label::Error::Random(Box::new(
            std::io::Error::other("rng"),
        ))));
        let source = std::error::Error::source(&error).expect("the random error is kept");
        assert!(
            source.downcast_ref::<mimi_mls::label::Error>().is_some(),
            "{source:?}"
        );
    }

    #[tokio::test]
    async fn open_applies_migrations_and_records_domain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let store = Store::open(&path, &domain("a.example")).await.unwrap();

        let applied: Vec<i64> =
            sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
                .fetch_all(&store.pool)
                .await
                .unwrap();
        assert_eq!(
            applied,
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
                24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40
            ]
        );

        let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id, domain FROM provider")
            .fetch_all(&store.pool)
            .await
            .unwrap();
        assert_eq!(rows, [(1, "a.example".to_owned())]);
        store.close().await;
    }

    /// `PRAGMA synchronous` on one connection of `pool`: 0 is OFF, 1 NORMAL,
    /// 2 FULL (SQLite's pragma documentation).
    async fn synchronous(pool: &SqlitePool) -> i64 {
        sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    // Bead mimid-67e0.7: the path the `mimid` binary takes commits with
    // synchronous = FULL, so that an answered Commit survives a power loss.
    #[tokio::test]
    async fn open_commits_with_synchronous_full() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("mimid.sqlite"), &domain("a.example"))
            .await
            .unwrap();
        assert_eq!(synchronous(&store.pool).await, 2);
        assert_eq!(synchronous(&store.reader).await, 2);
        store.close().await;
    }

    #[tokio::test]
    async fn open_without_fsync_commits_with_synchronous_off() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let store = Store::open_without_fsync(&path, &domain("a.example"))
            .await
            .unwrap();
        assert_eq!(synchronous(&store.pool).await, 0);
        assert_eq!(synchronous(&store.reader).await, 0);
        store.close().await;
        // The setting belongs to the connection, not the file: the same
        // database opened by Store::open is FULL again.
        let store = Store::open(&path, &domain("a.example")).await.unwrap();
        assert_eq!(synchronous(&store.pool).await, 2);
        store.close().await;
    }

    // Decision mimid-1wgh.42: a write sent to the read pool must fail, not
    // bypass the single writer. 8 is SQLite's SQLITE_READONLY.
    #[tokio::test]
    async fn reader_refuses_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("mimid.sqlite"), &domain("a.example"))
            .await
            .unwrap();
        let error = sqlx::query("UPDATE provider SET domain = 'b.example'")
            .execute(&store.reader)
            .await
            .unwrap_err();
        let code = error.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("8"), "{error}");
        let stored: String = sqlx::query_scalar("SELECT domain FROM provider")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(stored, "a.example");
        store.close().await;
    }

    /// Bead mimid-604m.3: sqlx gives every connection it opens its pragmas
    /// as one statement, which a gate run measured at 2.4 seconds under I/O
    /// load, so a pool that opens a connection to answer a query charges
    /// that to the caller. Both pools open every connection they will use
    /// in [`Store::open`] and retire none, so the count sqlx keeps
    /// (`SqlitePool::size`) does not move while queries run. What this
    /// asserts is that count, not an elapsed time: the machine decides the
    /// latter.
    #[tokio::test]
    async fn queries_open_no_connection() {
        const QUERIES: usize = 20;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("mimid.sqlite"), &domain("a.example"))
            .await
            .unwrap();
        assert_eq!(store.reader.size(), READ_CONNECTIONS);
        assert_eq!(store.pool.size(), 1);

        let mut tasks = Vec::new();
        for _ in 0..QUERIES {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                store
                    .projection_cursor("mimi://a.example/u/alice")
                    .await
                    .unwrap();
                sqlx::query("UPDATE provider SET domain = domain")
                    .execute(&store.pool)
                    .await
                    .unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }

        assert_eq!(
            store.reader.size(),
            READ_CONNECTIONS,
            "a read opened a connection"
        );
        assert_eq!(store.pool.size(), 1, "a write opened a connection");
        store.close().await;
    }

    /// Migration 0006 on a database holding pre-0006 rows. Oracle: the
    /// ULIDs were computed independently with Python integer base32
    /// arithmetic (Crockford alphabet, 48-bit time, 80-bit random part),
    /// and the membership history by hand from the migration's rules.
    #[tokio::test]
    async fn migration_6_backfills_history_and_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        create_private(&path, WorldAccess::Refuse).unwrap();
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        sqlx::migrate!().run_to(5, &pool).await.unwrap();
        for statement in [
            "INSERT INTO follower_room (room_id, hub_domain, first_seen) VALUES \
             ('mimi://c.example/r/one', 'c.example', 1000), \
             ('mimi://c.example/r/two', 'c.example', 5000)",
            // Arrival times are not monotonic in seq: seq 4 arrived
            // "before" seq 3.
            "INSERT INTO follower_event \
             (seq, room_id, received_at, hub_timestamp, kind, bytes, hash) VALUES \
             (1, 'mimi://c.example/r/one', 1500, 1, 'application', x'01', zeroblob(32)), \
             (2, 'mimi://c.example/r/one', 2000, 2, 'application', x'02', randomblob(32)), \
             (3, 'mimi://c.example/r/two', 3000, 3, 'application', x'03', randomblob(32)), \
             (4, 'mimi://c.example/r/two', 2500, 4, 'application', x'04', randomblob(32))",
            // alice left room one at 1700 and rejoined; bob is in room two
            // and left room one at 2500, after its last event.
            "INSERT INTO follower_member (rowid, room_id, user_uri, since_seq, left_at) VALUES \
             (1, 'mimi://c.example/r/one', 'mimi://a.example/u/alice', 1, 1700), \
             (2, 'mimi://c.example/r/two', 'mimi://a.example/u/bob', 3, NULL), \
             (3, 'mimi://c.example/r/one', 'mimi://a.example/u/alice', 2, NULL), \
             (4, 'mimi://c.example/r/one', 'mimi://a.example/u/bob', 1, 2500)",
        ] {
            sqlx::query(statement).execute(&pool).await.unwrap();
        }
        pool.close().await;

        let store = Store::open(&path, &domain("a.example")).await.unwrap();
        // (id, user_uri, since_seq, left_at, left_seq, joined_at)
        type Member = (i64, String, i64, Option<i64>, Option<i64>, i64);
        let members: Vec<Member> = sqlx::query_as(
            "SELECT id, user_uri, since_seq, left_at, left_seq, joined_at FROM follower_member \
             ORDER BY id",
        )
        .fetch_all(&store.reader)
        .await
        .unwrap();
        let alice = "mimi://a.example/u/alice".to_owned();
        let bob = "mimi://a.example/u/bob".to_owned();
        assert_eq!(
            members,
            [
                // Room one's first event after 1700 is seq 2.
                (1, alice.clone(), 1, Some(1700), Some(2), 1000),
                (2, bob.clone(), 3, None, None, 5000),
                (3, alice.clone(), 2, None, None, 1000),
                // No event of room one after 2500: the next seq, 5.
                (4, bob.clone(), 1, Some(2500), Some(5), 1000),
            ]
        );
        let chats: Vec<(String, String, String, i64)> = sqlx::query_as(
            "SELECT chat_id, user_uri, room_id, created_at FROM follower_chat ORDER BY chat_id",
        )
        .fetch_all(&store.reader)
        .await
        .unwrap();
        assert_eq!(
            chats,
            [
                // ULID(time 1000, random 1): alice's first membership.
                (
                    "00000000Z80000000000000001".to_owned(),
                    alice,
                    "mimi://c.example/r/one".to_owned(),
                    1000
                ),
                (
                    "00000000Z80000000000000004".to_owned(),
                    bob.clone(),
                    "mimi://c.example/r/one".to_owned(),
                    1000
                ),
                (
                    "00000004W80000000000000002".to_owned(),
                    bob,
                    "mimi://c.example/r/two".to_owned(),
                    5000
                ),
            ]
        );
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT message_id FROM follower_event ORDER BY seq")
                .fetch_all(&store.reader)
                .await
                .unwrap();
        // ULID(running maximum of the arrival times, seq).
        assert_eq!(
            ids,
            [
                "00000001EW0000000000000001",
                "00000001YG0000000000000002",
                "00000002XR0000000000000003",
                "00000002XR0000000000000004",
            ]
        );
        store.close().await;
    }

    #[tokio::test]
    async fn open_creates_follower_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let store = Store::open(&path, &domain("a.example")).await.unwrap();

        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN \
             ('follower_room', 'follower_event', 'welcome_ref', 'follower_member', \
              'client', 'key_package', 'key_package_claim') ORDER BY name",
        )
        .fetch_all(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            tables,
            [
                "client",
                "follower_event",
                "follower_member",
                "follower_room",
                "key_package",
                "key_package_claim",
                "welcome_ref",
            ]
        );
        store.close().await;
    }

    #[tokio::test]
    async fn reopen_with_same_domain_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        Store::open(&path, &domain("a.example"))
            .await
            .unwrap()
            .close()
            .await;
        Store::open(&path, &domain("a.example"))
            .await
            .unwrap()
            .close()
            .await;
    }

    #[tokio::test]
    async fn reopen_with_other_domain_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        Store::open(&path, &domain("a.example"))
            .await
            .unwrap()
            .close()
            .await;
        let err = Store::open(&path, &domain("b.example")).await.unwrap_err();
        assert!(
            matches!(&err, StoreError::DomainMismatch { stored, configured }
                if stored == "a.example" && configured == "b.example"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn open_creates_file_readable_by_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        Store::open(&path, &domain("a.example"))
            .await
            .unwrap()
            .close()
            .await;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn open_refuses_world_accessible_file() {
        for mode in [0o604, 0o644, 0o602, 0o601] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("mimid.sqlite");
            Store::open(&path, &domain("a.example"))
                .await
                .unwrap()
                .close()
                .await;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = Store::open(&path, &domain("a.example")).await.unwrap_err();
            assert!(
                matches!(&err, StoreError::InsecurePermissions { mode: m, .. } if *m == mode),
                "{mode:#o}: {err:?}"
            );
            let said = err.to_string();
            assert!(said.contains(&format!("{mode:#o}")), "{said}");
            assert!(
                said.contains(&format!("chmod o-rwx {}", path.display())),
                "{said}"
            );
            assert!(
                said.contains("allow_world_access_to_state = true"),
                "{said}"
            );
            // The operator who means it opens it.
            Store::open_with_access(&path, &domain("a.example"), WorldAccess::Allow)
                .await
                .unwrap()
                .close()
                .await;
        }
    }

    /// Bead mimid-ed63: a database file its group can reach (a container
    /// volume, a umask of 002) is opened, with one warning naming it; one
    /// others can reach is opened only with the override, also with a
    /// warning. Before, the group's access stopped the server.
    #[test]
    fn group_access_warns_and_world_access_needs_the_override() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        create_private(&path, WorldAccess::Refuse).unwrap();
        for mode in [0o640, 0o660] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let captured = mimid_telemetry::logging::testing::lines(|| {
                create_private(&path, WorldAccess::Refuse).unwrap();
            });
            assert_eq!(captured.len(), 1, "{captured:?}");
            assert_eq!(captured[0]["level"], "WARN");
            assert_eq!(captured[0]["event"], "store_database_group_access");
            assert_eq!(captured[0]["fields"]["path"], path.display().to_string());
            assert_eq!(captured[0]["fields"]["mode"], format!("{mode:#o}"));
            assert_eq!(
                captured[0]["fields"]["fix"],
                format!("chmod g-rwx {}", path.display())
            );
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            assert!(create_private(&path, WorldAccess::Refuse).is_err());
            create_private(&path, WorldAccess::Allow).unwrap();
        });
        assert_eq!(captured.len(), 1, "{captured:?}");
        assert_eq!(captured[0]["event"], "store_database_world_access");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            create_private(&path, WorldAccess::Refuse).unwrap();
        });
        assert!(captured.is_empty(), "{captured:?}");
    }

    /// A directory at the database path is named as one (bead
    /// mimid-8se8). Opening it with `O_CREAT|O_EXCL` fails with EEXIST,
    /// as a file there would, so without the check it was reported as a
    /// database file with the directory's mode.
    #[tokio::test]
    async fn open_refuses_a_directory_as_not_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775)).unwrap();
        let err = Store::open(&path, &domain("a.example")).await.unwrap_err();
        assert!(
            matches!(&err, StoreError::NotAFile { path: p } if *p == path),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!("database path {} is not a regular file", path.display())
        );
    }

    /// Migration 0026 renames `jmap_account` and `jmap_token` on a
    /// database holding rows from before it: the rows and the token's link
    /// to its account survive, the foreign keys name the new tables, the
    /// indexes move, and a token issued before still authenticates. The
    /// blob inserted here is discarded by migration 0029, whose new table
    /// must reference the renamed one too. Oracle: the rows as inserted.
    #[tokio::test]
    async fn migration_26_renames_accounts_and_tokens_keeping_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        create_private(&path, WorldAccess::Refuse).unwrap();
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        sqlx::migrate!().run_to(25, &pool).await.unwrap();
        let token = BearerToken::parse("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA").unwrap();
        for statement in [
            "INSERT INTO jmap_account (account_id, user_uri, created_at, display_name) VALUES \
             ('01ARYZ6S41TSV4RRFFQ69G5FAV', 'mimi://a.example/u/alice', 1000, 'Alice')",
            "INSERT INTO blob (blob_id, account_id, media_type, bytes, created_at) VALUES \
             ('AAAAAAAAAAAAAAAAAAAAAA', '01ARYZ6S41TSV4RRFFQ69G5FAV', 'a/b', x'01', 2000)",
        ] {
            sqlx::query(statement).execute(&pool).await.unwrap();
        }
        sqlx::query(
            "INSERT INTO jmap_token (token_hash, account_id, created_at, token_id, name) \
             VALUES (?1, '01ARYZ6S41TSV4RRFFQ69G5FAV', 3000, '0123456789abcdef0123456789abcdef', 'phone')",
        )
        .bind(token.hash().as_slice())
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let store = Store::open(&path, &domain("a.example")).await.unwrap();
        let tables: Vec<(String,)> = sqlx::query_as(
            "SELECT name FROM sqlite_schema WHERE type = 'table' AND name LIKE '%account%' \
             OR type = 'table' AND name LIKE '%token%' ORDER BY name",
        )
        .fetch_all(&store.reader)
        .await
        .unwrap();
        assert_eq!(tables, [("account".to_owned(),), ("token".to_owned(),)]);
        let accounts: Vec<(String, String, i64, Option<String>, String)> = sqlx::query_as(
            "SELECT account_id, user_uri, created_at, display_name, attributes FROM account",
        )
        .fetch_all(&store.reader)
        .await
        .unwrap();
        assert_eq!(
            accounts,
            [(
                "01ARYZ6S41TSV4RRFFQ69G5FAV".to_owned(),
                "mimi://a.example/u/alice".to_owned(),
                1000,
                Some("Alice".to_owned()),
                "{}".to_owned()
            )]
        );
        // The foreign keys name the renamed table.
        for table in ["token", "blob"] {
            let targets: Vec<(String,)> =
                sqlx::query_as("SELECT \"table\" FROM pragma_foreign_key_list(?1)")
                    .bind(table)
                    .fetch_all(&store.reader)
                    .await
                    .unwrap();
            assert_eq!(targets, [("account".to_owned(),)], "{table}");
        }
        let check: Vec<(String,)> =
            sqlx::query_as("SELECT \"table\" FROM pragma_foreign_key_check")
                .fetch_all(&store.reader)
                .await
                .unwrap();
        assert!(check.is_empty(), "{check:?}");
        let indexes: Vec<(String,)> = sqlx::query_as(
            "SELECT name FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'token' \
             AND sql IS NOT NULL ORDER BY name",
        )
        .fetch_all(&store.reader)
        .await
        .unwrap();
        assert_eq!(
            indexes,
            [
                ("token_by_account".to_owned(),),
                ("token_by_id".to_owned(),)
            ]
        );
        // The token from before authenticates its account.
        let owner = store.account_for_token(&token).await.unwrap().unwrap();
        assert_eq!(
            (
                owner.account_id.as_str(),
                owner.user_uri.as_str(),
                owner.token_id.as_str()
            ),
            (
                "01ARYZ6S41TSV4RRFFQ69G5FAV",
                "mimi://a.example/u/alice",
                "0123456789abcdef0123456789abcdef"
            )
        );
        // Migration 0029 discards the blobs stored before it, octets and
        // rows (bead mimid-1wgh.14.8).
        let blobs: Vec<(String,)> = sqlx::query_as("SELECT account_id FROM blob")
            .fetch_all(&store.reader)
            .await
            .unwrap();
        assert!(blobs.is_empty(), "{blobs:?}");
        store.close().await;
    }

    /// Migration 0027 gives each room stored before it the latest
    /// `accepted_at` of its logged events, and 0 to a room with none (bug
    /// mimid-7n7n.35). Oracle: the rows as inserted.
    #[tokio::test]
    async fn migration_27_takes_each_rooms_last_accepted_at_from_its_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        create_private(&path, WorldAccess::Refuse).unwrap();
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        sqlx::migrate!().run_to(26, &pool).await.unwrap();
        for statement in [
            "INSERT INTO room (room_id, group_id, epoch, group_info, ratchet_tree, created_at) \
             VALUES ('mimi://a.example/r/one', x'01', 1, x'01', x'02', 10), \
                    ('mimi://a.example/r/two', x'02', 1, x'01', x'02', 20)",
            // Out of order in the log: the clock stepped back before 0027.
            "INSERT INTO room_event (room_id, epoch, accepted_at, kind, hash, fanout_seq) \
             VALUES ('mimi://a.example/r/one', 1, 900, 'application', x'01', 1), \
                    ('mimi://a.example/r/one', 1, 500, 'application', x'02', 2)",
        ] {
            sqlx::query(statement).execute(&pool).await.unwrap();
        }
        pool.close().await;

        let store = Store::open(&path, &domain("a.example")).await.unwrap();
        for (room, last) in [
            ("mimi://a.example/r/one", Some(900)),
            ("mimi://a.example/r/two", Some(0)),
            ("mimi://a.example/r/three", None),
        ] {
            assert_eq!(store.last_accepted_at(room).await.unwrap(), last, "{room}");
        }
        store.close().await;
    }

    /// Migration 0028 keeps only each user's highest KeyPackage change,
    /// so each user's state is the one from before it (bead
    /// mimid-1wgh.177.1.44). Oracle: the rows as inserted.
    #[tokio::test]
    async fn migration_28_keeps_each_users_key_package_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        create_private(&path, WorldAccess::Refuse).unwrap();
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        sqlx::migrate!().run_to(27, &pool).await.unwrap();
        sqlx::query(
            "INSERT INTO key_package_change (modseq, user_uri, ref, destroyed) \
             VALUES (1, 'mimi://a.example/u/bob', x'01', 0), \
                    (2, 'mimi://a.example/u/eve', x'02', 0), \
                    (3, 'mimi://a.example/u/bob', x'01', 1), \
                    (4, 'mimi://a.example/u/bob', x'03', 0), \
                    (5, 'mimi://a.example/u/eve', x'02', 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let store = Store::open(&path, &domain("a.example")).await.unwrap();
        let rows: Vec<(i64, String)> =
            sqlx::query_as("SELECT modseq, user_uri FROM key_package_change ORDER BY modseq")
                .fetch_all(&store.reader)
                .await
                .unwrap();
        assert_eq!(
            rows,
            [
                (4, "mimi://a.example/u/bob".to_owned()),
                (5, "mimi://a.example/u/eve".to_owned())
            ]
        );
        assert_eq!(
            store
                .key_package_modseq("mimi://a.example/u/bob")
                .await
                .unwrap(),
            4
        );
        store.close().await;
    }

    /// Migration 0039 rebuilds `accepted_request` to allow Room/create,
    /// keeping the rows recorded before it and its retention index
    /// (bead mimid-hehk.269). Oracle: the rows as inserted.
    #[tokio::test]
    async fn migration_39_keeps_accepted_requests_and_allows_create_room() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        create_private(&path, WorldAccess::Refuse).unwrap();
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        sqlx::migrate!().run_to(38, &pool).await.unwrap();
        let hash = [7_u8; 32];
        let at = 1_000_000_000_000_i64;
        sqlx::query(
            "INSERT INTO accepted_request (user_uri, room_id, kind, hash, response, recorded_at) \
             VALUES ('mimi://a.example/u/alice', 'mimi://a.example/r/one', 'send', ?1, x'72', ?2)",
        )
        .bind(&hash[..])
        .bind(at)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let store = Store::open(&path, &domain("a.example")).await.unwrap();
        assert_eq!(
            store
                .accepted_response(
                    "mimi://a.example/u/alice",
                    "mimi://a.example/r/one",
                    AcceptedKind::Send,
                    &hash,
                    u64::try_from(at).unwrap() + 1,
                )
                .await
                .unwrap(),
            Some(b"r".to_vec())
        );
        let create = [3_u8; 32];
        store
            .record_accepted(
                "mimi://a.example/u/alice",
                "mimi://a.example/r/one",
                AcceptedKind::CreateRoom,
                &create,
                b"chat",
                u64::try_from(at).unwrap() + 2,
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .accepted_response(
                    "mimi://a.example/u/alice",
                    "mimi://a.example/r/one",
                    AcceptedKind::CreateRoom,
                    &create,
                    u64::try_from(at).unwrap() + 3,
                )
                .await
                .unwrap(),
            Some(b"chat".to_vec())
        );
        let indexes: Vec<(String,)> = sqlx::query_as(
            "SELECT name FROM sqlite_schema WHERE type = 'index' \
             AND tbl_name = 'accepted_request' AND sql IS NOT NULL ORDER BY name",
        )
        .fetch_all(&store.reader)
        .await
        .unwrap();
        assert_eq!(indexes, [("accepted_request_by_time".to_owned(),)]);
        store.close().await;
    }
    /// Migration 0040 adds the per-account consent policy, keeping
    /// accounts, their profiles and their tokens from 0039; existing
    /// rows become `explicit` (decision mimid-1wgh.369; bead
    /// mimid-ln78.1). Oracle: the rows as inserted, and the constraint.
    #[tokio::test]
    async fn migration_40_adds_explicit_consent_mode_preserving_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        create_private(&path, WorldAccess::Refuse).unwrap();
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        sqlx::migrate!().run_to(39, &pool).await.unwrap();
        let user = "mimi://a.example/u/alice";
        let account_id = "01ARYZ6S41TSV4RRFFQ69G5FAV";
        let token = BearerToken::parse("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA").unwrap();
        sqlx::query(
            "INSERT INTO account (account_id, user_uri, created_at, display_name, attributes) \
             VALUES (?1, ?2, 1000, 'Alice', '{\"color\":\"blue\"}')",
        )
        .bind(account_id)
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO token (token_hash, account_id, created_at, token_id, name) \
             VALUES (?1, ?2, 3000, '0123456789abcdef0123456789abcdef', 'phone')",
        )
        .bind(token.hash().as_slice())
        .bind(account_id)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let store = Store::open(&path, &domain("a.example")).await.unwrap();
        assert_eq!(
            store.consent_mode(user).await.unwrap(),
            Some(ConsentMode::Explicit)
        );
        assert_eq!(
            store.profile(user).await.unwrap(),
            Some((Some("Alice".to_owned()), "{\"color\":\"blue\"}".to_owned()))
        );
        assert_eq!(
            store.accounts_with_consent_modes().await.unwrap(),
            [(
                account_id.to_owned(),
                user.to_owned(),
                1000,
                ConsentMode::Explicit
            )]
        );
        let owner = store.account_for_token(&token).await.unwrap().unwrap();
        assert_eq!(
            (owner.account_id.as_str(), owner.user_uri.as_str()),
            (account_id, user)
        );
        let refused = sqlx::query("UPDATE account SET consent_mode = 'allow' WHERE user_uri = ?")
            .bind(user)
            .execute(&store.pool)
            .await;
        assert!(refused.is_err(), "the CHECK rejects an unknown mode");
        store.close().await;
    }
}
