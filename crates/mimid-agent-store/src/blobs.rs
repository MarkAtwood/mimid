//! The plaintext blob store (bead mimid-1wgh.14): the attachments a client
//! uploads to the local endpoint and those the agent fetched and decrypted,
//! as files under one directory (`<state_dir>/blobs` in the daemon).
//!
//! Blobs are content-addressed: a blob's id is `s` and the lowercase hex
//! SHA-256 of its content (65 characters, a valid RFC 8620 §1.2 Id), and
//! its file is named by that id. The id gives the digest and the file's
//! length the size, so there is no metadata to keep. Identical content
//! has one id (RFC 8620 §6.1 allows returning the existing blobId).
//!
//! The directory is created 0700 and every file 0600. A blob is written to
//! a uniquely named temporary file, flushed, then renamed to its id, so a
//! crash leaves a whole blob or none. A blob is at most
//! [`MAX_ATTACHMENT_LEN`] octets.
//!
//! Unreferenced blobs have a quota of their own (RFC 8620 §6; decision
//! mimid-1wgh.68), shared out by user (bead mimid-hehk.292;
//! docs/design/multi-user-agent.md §7): [`BlobQuota`] is one user's
//! share, by default [`MAX_UNREFERENCED_BLOB_BYTES`] and
//! [`MAX_UNREFERENCED_BLOBS`], and the directory's total is that share
//! times the users running, counted while running as the
//! [`crate::Store`]s in this process that hold a store of this directory
//! (`BlobStore::share`). The caller says which blobs are referenced
//! ([`crate::Store::blobs_in_use`]: any blob id a record or a front end
//! names) and which are the uploader's own (those it uploaded within
//! [`MIN_UNREFERENCED_AGE`], kept in the user's `uploads` rows and loaded
//! by [`crate::Store::open_database`]; [`crate::Store::record_upload`]).
//! An upload
//! ([`BlobStore::put_upload`]) that would take the uploader's own
//! unreferenced uploads younger than [`MIN_UNREFERENCED_AGE`] over their
//! share is refused
//! ([`BlobError::OverQuota`]). One that would take the directory's
//! unreferenced blobs over the total deletes the oldest first, by file
//! modification time, until there is room; none younger than
//! [`MIN_UNREFERENCED_AGE`] is ever deleted, and if deleting every older
//! one would not make room, nothing is deleted and the upload is refused
//! ([`BlobError::OverQuota`]). A
//! blob's time is reset whenever it is stored again
//! ([`BlobStore::put`], [`BlobStore::put_upload`]) or read to be sent
//! ([`BlobStore::touch`]). One lock per directory, shared by every store
//! of it in the process (the daemon gives each user's store the same
//! one), serializes every write, deletion, upload admission and the
//! touch and read of a blob a send references (bead mimid-hehk.317).
//!
//! The attachments of a chat deleted here are deleted at once
//! ([`BlobStore::delete_if_unreferenced`], through
//! [`crate::Store::delete_blobs`]), except the user's own uploads younger
//! than [`MIN_UNREFERENCED_AGE`] (docs/design/agent-frontends.md §7.9),
//! and except a blob a sync has fetched that no saved record names yet:
//! the sync holds it as in use until its save, for every store in the
//! process that opens this directory (bead mimid-hehk.66). So are those
//! of a message deleted, expired or retracted, after the save that
//! writes it (`Store::drop_blobs`, bead mimid-hehk.291).
//!
//! Whatever is left, no record naming it, goes at the next sweep
//! ([`BlobStore::sweep`], through [`crate::Store::sweep_blobs`], which the
//! runner calls when it starts and every
//! [`crate::runner::SWEEP_INTERVAL`]): every unreferenced blob and every
//! temporary file at least [`MIN_UNREFERENCED_AGE`] old. Uploads go
//! through [`BlobStore::put_upload`] and its quota (JMAP's, and
//! [`crate::Store::put_blob`] for every other front end); [`BlobStore::put`]
//! is for a blob a record names at once.
//!
//! The store knows no users: [`BlobStore::get`] and [`BlobStore::info`]
//! answer for any blob in the directory, which every user of the agent
//! shares. Who may read a blob by its id is [`crate::Store::may_read_blob`],
//! which every read path a user reaches asks first (bead mimid-hehk.67).
//!
//! # Limitations
//!
//! - An unreferenced blob younger than [`MIN_UNREFERENCED_AGE`] is kept
//!   (RFC 8620 §6's hour), so within the hour the quota bounds the
//!   uploads but not a received attachment of a message deleted at once,
//!   which the save after it deletes.
//! - A user's share counts the uploads their store recorded within the
//!   hour, kept in the user's `uploads` rows and loaded when the store
//!   opens, so a restart counts them again (bead mimid-hehk.323). A row
//!   that could not be written is logged and leaves the upload counted
//!   in this run only. A user's own uploads are taken one at a time
//!   ([`crate::Store::put_blob`]); all users' uploads take the
//!   directory's one lock, so the total holds across them (bead
//!   mimid-hehk.317).
//! - The users running are counted as the stores alive in this process
//!   that hold a store of this directory, by its path as given: a store
//!   kept alive past its user's stop counts until it is dropped.
//! - A sweep lists the directory and reads every record, and runs every
//!   [`crate::runner::SWEEP_INTERVAL`] only, so a leftover lasts up to
//!   its hour and that much more.
//! - The directory's lock is one per process, by its path as given:
//!   another process (such as `mimid-agent users remove`), or a store
//!   that names the directory by another path, has a lock of its own,
//!   and the total is only as exact as the stores that share it. It is
//!   held for local file work only, never across the network I/O of an
//!   attachment upload: a blob a send references is read into memory
//!   under it first.
//! - Referenced blobs (received attachments and those of kept Messages)
//!   have no quota.
//! - Each upload lists the directory, and the caller reads every stored
//!   object to find the references: fine for one user's device.
//! - The whole blob is read into memory, and file I/O blocks the calling
//!   thread.
//! - A blob read back is checked against its id; a file changed on disk is
//!   an error, not repaired.
//! - The holds of fetched blobs are known only within one process, by the
//!   directory's path as each store was opened with: another process, or
//!   a store that names the directory by another path, does not see them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use mimid_agent_core::WorldAccess;
use sha2::{Digest, Sha256};

/// The largest blob, in octets: 16 MiB less the 16-octet AES-128-GCM tag,
/// so a sealed attachment fits the 16 MiB mimid-server stores and
/// mimid-agent-core fetches (`MAX_ASSET_LEN`). INVENTED, NOT FROM SPEC.
pub const MAX_ATTACHMENT_LEN: usize = 16 * 1024 * 1024 - 16;

/// The most octets of one user's unreferenced uploads kept, their share
/// (bead mimid-hehk.292): twice the most one Message references (`MAX_ATTACHMENTS_PER_MESSAGE` × [`MAX_ATTACHMENT_LEN`]),
/// so RFC 8620 §6's "at least the maximum total size that a single object
/// can reference" holds. INVENTED VALUE, NOT FROM SPEC (decision
/// mimid-1wgh.68).
pub const MAX_UNREFERENCED_BLOB_BYTES: u64 = 256 * 1024 * 1024;

/// The most unreferenced uploads one user keeps, their share (bead
/// mimid-hehk.292). INVENTED VALUE, NOT FROM SPEC (decision
/// mimid-1wgh.68).
pub const MAX_UNREFERENCED_BLOBS: u64 = 256;

/// How long an unreferenced blob is kept at least, from its upload: RFC
/// 8620 §6's one hour, which mimid keeps even under quota pressure
/// (decision mimid-1wgh.68).
pub const MIN_UNREFERENCED_AGE: Duration = Duration::from_secs(3600);

/// The prefix of a blob id, before the hex digest.
const ID_PREFIX: char = 's';

/// Distinguishes the temporary files of concurrent writes.
static TEMPORARY: AtomicU64 = AtomicU64::new(0);

/// Where a test pauses a blob operation, so the race of bead
/// mimid-hehk.317 can be driven exactly: the caller holds the
/// directory's lock at each point.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestPoint {
    /// `put_upload` has passed its quota admission, before it writes.
    UploadAdmitted,
    /// `make_room` has chosen the blobs to evict, before it deletes them.
    EvictionReady,
    /// `sweep` has listed and statted the files, before it deletes.
    SweepListed,
    /// `delete_if_unreferenced` has inspected the blob, before it deletes.
    DeleteChecked,
    /// `touch_and_get` has touched the blob, before it reads it.
    SendTouched,
}

/// Calls the calling thread's test hook, if it has one.
#[cfg(test)]
fn test_point(point: TestPoint) {
    tests::at(point);
}

/// The blobs held by a [`Held`], by path, with how many holds each has:
/// those a sync fetched that no saved record names yet. Process-wide,
/// since every user's store in the daemon opens the shared directory on
/// its own (bead mimid-hehk.66).
///
/// ponytail: one global lock and a scan of every hold per
/// [`BlobStore::held`]; there are at most a round's attachments per user.
/// A process outside the daemon (`mimid-agent users remove`) cannot see
/// them, and keeps young files by [`MIN_UNREFERENCED_AGE`] instead.
static HELD: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());

/// Locks [`HELD`].
fn held_map() -> std::sync::MutexGuard<'static, BTreeMap<PathBuf, usize>> {
    HELD.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How many [`Share`]s each blob directory, by path, has now: the users
/// running over it, whose shares make its total quota (bead
/// mimid-hehk.292).
///
/// ponytail: one global lock, held for a map update or read per
/// upload; per process, so another process's stores are not counted.
static SHARES: Mutex<BTreeMap<PathBuf, u64>> = Mutex::new(BTreeMap::new());

/// Locks [`SHARES`]. A panic cannot leave the map half changed: each
/// change is one insert or decrement.
fn shares_map() -> std::sync::MutexGuard<'static, BTreeMap<PathBuf, u64>> {
    SHARES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The lock of one blob directory, held by every [`BlobStore`] of it in
/// this process (bead mimid-hehk.317). A clone is the same lock. It
/// serializes writes, deletions, quota admission and a send's touch and
/// read of a blob, so one user's sweep, eviction, chat deletion or upload
/// cannot take a blob another is about to reference, and two uploads
/// cannot both pass the directory's total. It is for local file work
/// only: never held across network I/O.
#[derive(Debug, Clone)]
pub struct BlobLock(Arc<Mutex<()>>);

impl Default for BlobLock {
    /// A lock no store has yet; [`BlobLock::for_directory`] is the one
    /// every store of a directory shares.
    fn default() -> Self {
        Self(Arc::new(Mutex::new(())))
    }
}

impl BlobLock {
    /// A lock no store has yet. Every store of one directory should
    /// instead be given [`BlobLock::for_directory`]'s, or one the daemon
    /// passes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The lock of `dir` for this process: every [`BlobStore`] that opens
    /// `dir`, by that path, gets the same one, and the lock lives while
    /// any store of it does. Stores of unrelated directories have
    /// different locks, so one user's blob directory does not serialize
    /// another's.
    ///
    /// A store may also be given a lock explicitly
    /// ([`BlobStore::with_lock`]), as the daemon gives every user's store
    /// the one it made for `<state_dir>/blobs`.
    #[must_use]
    pub fn for_directory(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        let mut locks = locks_map();
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(&dir).and_then(std::sync::Weak::upgrade) {
            return Self(lock);
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(dir, Arc::downgrade(&lock));
        Self(lock)
    }

    /// Whether `other` is this same lock.
    #[must_use]
    pub fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Takes the lock, waiting for its holder.
    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        // A panic cannot leave the directory's bookkeeping half changed:
        // a write is a whole temporary file renamed, a deletion is one
        // unlink, and the next operation lists the directory again.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The locks of the blob directories, by path.
type DirectoryLocks = BTreeMap<PathBuf, std::sync::Weak<Mutex<()>>>;

/// The lock of each blob directory, by path, held weakly so that a lock
/// lives exactly as long as a store of its directory (bead
/// mimid-hehk.317).
///
/// ponytail: one global map lock per open, and a linear sweep of the
/// entries; the daemon opens one directory, so the map has one live
/// entry. Per process: another process has locks of its own.
static LOCKS: Mutex<DirectoryLocks> = Mutex::new(BTreeMap::new());

/// Locks [`LOCKS`]. A panic cannot leave the map half changed: a change
/// is one insert, removal or retain of whole entries.
fn locks_map() -> std::sync::MutexGuard<'static, DirectoryLocks> {
    LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One running user's share of a blob directory's quota of unreferenced
/// blobs, counted until dropped ([`BlobStore::share`]): a [`crate::Store`]
/// holds one while it holds the blob store.
#[derive(Debug)]
pub(crate) struct Share {
    dir: PathBuf,
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut shares = shares_map();
        if let Some(count) = shares.get_mut(&self.dir) {
            *count -= 1;
            if *count == 0 {
                shares.remove(&self.dir);
            }
        }
    }
}

/// Keeps one blob counted as in use ([`BlobStore::held`]) until dropped:
/// what [`BlobStore::put_held`] gives with a blob a record will name only
/// once it is saved.
#[derive(Debug)]
pub(crate) struct Held {
    path: PathBuf,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut held = held_map();
        if let Some(count) = held.get_mut(&self.path) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.path);
            }
        }
    }
}

/// Why the blob store failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BlobError {
    /// The blob is over [`MAX_ATTACHMENT_LEN`] octets.
    #[error("the blob is {len} octets, over the limit of {MAX_ATTACHMENT_LEN}")]
    TooLarge {
        /// Its length.
        len: usize,
    },
    /// A file or the directory could not be read or written.
    #[error("the blob store {path}: cannot {what}")]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// What was being done.
        what: &'static str,
        /// The failure.
        #[source]
        source: std::io::Error,
    },
    /// The uploader's own unreferenced uploads would exceed their share
    /// (the [`BlobQuota`]), or the directory's unreferenced blobs its
    /// total even after every one older than [`MIN_UNREFERENCED_AGE`]
    /// was deleted. Nothing was deleted or written.
    #[error("the unreferenced blobs are over quota")]
    OverQuota,
    /// The directory can be reached by others (and that was not allowed),
    /// or a stored blob does not match its id.
    #[error("the blob store {path}: {reason}")]
    Unsafe {
        /// The file or directory.
        path: PathBuf,
        /// What is wrong.
        reason: String,
    },
}

/// A blob id: `s` and the lowercase hex SHA-256 of the blob's content,
/// 65 characters. Only the store makes one; it serializes as the string.
///
/// Not a bare `String`, so that `id.as_ref()` has one meaning (`&str`)
/// wherever a caller passes it on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(transparent)]
pub struct BlobId(String);

impl BlobId {
    /// The id as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The id of the content whose SHA-256 is `sha256`, made as the
    /// store makes it: so that a front end outside the agent's process
    /// (mimid-frontend-client) can check the id the agent names against
    /// the digest it gives, rather than take the text on trust.
    #[must_use]
    pub fn of_digest(sha256: &[u8; 32]) -> Self {
        Self(blob_id(sha256))
    }
}

impl AsRef<str> for BlobId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for BlobId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<BlobId> for String {
    fn from(id: BlobId) -> Self {
        id.0
    }
}

/// What the store knows of one blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobInfo {
    /// Its id.
    pub id: BlobId,
    /// Its length in octets.
    pub size: u64,
    /// The SHA-256 of its content.
    pub sha256: [u8; 32],
}

/// One user's share of the quota of unreferenced blobs (RFC 8620 §6;
/// bead mimid-hehk.292; see the module documentation): the directory's
/// total is this times the users running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlobQuota {
    /// The most octets of one user's unreferenced uploads.
    pub max_bytes: u64,
    /// The most unreferenced uploads of one user.
    pub max_count: u64,
}

impl BlobQuota {
    /// A quota of `max_bytes` octets and `max_count` blobs.
    #[must_use]
    pub fn new(max_bytes: u64, max_count: u64) -> Self {
        Self {
            max_bytes,
            max_count,
        }
    }
}

impl Default for BlobQuota {
    /// [`MAX_UNREFERENCED_BLOB_BYTES`] and [`MAX_UNREFERENCED_BLOBS`].
    fn default() -> Self {
        Self::new(MAX_UNREFERENCED_BLOB_BYTES, MAX_UNREFERENCED_BLOBS)
    }
}

/// Plaintext blobs under one directory. See the module documentation.
#[derive(Debug, Clone)]
pub struct BlobStore {
    dir: PathBuf,
    quota: BlobQuota,
    /// The directory's one lock (bead mimid-hehk.317): held across every
    /// write, deletion, quota admission, and the touch and read of a blob
    /// a send references. Every store of the directory shares it.
    writing: BlobLock,
}

/// A stored blob no one references, for eviction.
struct Unreferenced {
    path: PathBuf,
    size: u64,
    modified: SystemTime,
}

fn io<'a>(path: &'a Path, what: &'static str) -> impl FnOnce(std::io::Error) -> BlobError + 'a {
    move |source| BlobError::Io {
        path: path.to_owned(),
        what,
        source,
    }
}

impl BlobStore {
    /// As [`BlobStore::open_with_access`], refusing a directory others can
    /// reach.
    ///
    /// # Errors
    ///
    /// As [`BlobStore::open_with_access`].
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, BlobError> {
        Self::open_with_access(dir, WorldAccess::Refuse)
    }

    /// The store in `dir`, which is created (with missing parents) mode
    /// 0700 if it does not exist. An existing one is held to
    /// [`mimid_agent_core::file_mode::check`] under `world_access`, as
    /// the rest of the state directory is: one its group can reach opens
    /// with a warning.
    ///
    /// # Errors
    ///
    /// [`BlobError::Io`] if it cannot be created, and
    /// [`BlobError::Unsafe`] if it exists, others can reach it, and
    /// `world_access` does not allow that.
    pub fn open_with_access(
        dir: impl Into<PathBuf>,
        world_access: WorldAccess,
    ) -> Result<Self, BlobError> {
        let dir = dir.into();
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&dir).map_err(io(&dir, "create"))?;
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&dir)
                .map_err(io(&dir, "inspect"))?
                .permissions()
                .mode();
            if let Err(refused) = mimid_agent_core::file_mode::check(&dir, mode, world_access) {
                return Err(BlobError::Unsafe {
                    reason: refused.to_string(),
                    path: refused.path,
                });
            }
        }
        Ok(Self {
            dir: dir.clone(),
            quota: BlobQuota::default(),
            writing: BlobLock::for_directory(dir),
        })
    }

    /// This store held to `lock`, the one lock of its directory (bead
    /// mimid-hehk.317): the daemon gives every user's store the one it
    /// made for `<state_dir>/blobs`, so their sweeps, evictions,
    /// deletions, uploads and sends serialize with each other. A store
    /// given no lock uses its directory's ([`BlobLock::for_directory`]).
    #[must_use]
    pub fn with_lock(mut self, lock: BlobLock) -> Self {
        self.writing = lock;
        self
    }

    /// Whether this store and `other` are serialized by the same
    /// directory lock (bead mimid-hehk.317).
    #[must_use]
    pub fn shares_lock(&self, other: &Self) -> bool {
        self.writing.is_same(&other.writing)
    }

    /// This store with each user's unreferenced uploads held to `quota`,
    /// and the directory's to `quota` times the users running.
    #[must_use]
    pub fn with_quota(mut self, quota: BlobQuota) -> Self {
        self.quota = quota;
        self
    }

    /// Stores `content`, with no quota, and returns its id, size and
    /// digest: for content a Message references as soon as it is stored (a
    /// received attachment). Storing content the store already has
    /// rewrites nothing but resets its time to now.
    ///
    /// # Errors
    ///
    /// [`BlobError::TooLarge`] for content over [`MAX_ATTACHMENT_LEN`], and
    /// [`BlobError::Io`] if the file cannot be written.
    pub fn put(&self, content: &[u8]) -> Result<BlobInfo, BlobError> {
        let _writing = self.lock();
        self.write(content, SystemTime::now())
    }

    /// Holds blob `id`, which the store already has, as [`BlobStore::put_held`]
    /// holds a new one: for an attachment a receiver reuses, so a sweep,
    /// eviction or deletion cannot take it before the record that names it
    /// is saved (bead mimid-1wgh.177.1.45). Its time is set to `now` as well,
    /// so a deletion already under way with an earlier cutoff leaves it.
    /// `None` if the store has no such blob (or `id` is not a blob id).
    ///
    /// The hold is taken before the file's time is set, so a deletion that
    /// computes what is in use after the hold sees it; one that computed
    /// before finds the new time later than its cutoff.
    ///
    /// # Errors
    ///
    /// [`BlobError::Io`] if the file exists but its time cannot be set.
    pub(crate) fn hold(&self, id: &str, now: SystemTime) -> Result<Option<Held>, BlobError> {
        if digest_of(id).is_none() {
            return Ok(None);
        }
        let path = self.dir.join(id);
        *held_map().entry(path.clone()).or_default() += 1;
        let held = Held { path: path.clone() };
        let _writing = self.lock();
        match set_modified(&path, now) {
            Ok(()) => Ok(Some(held)),
            Err(BlobError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// [`BlobStore::put`], with the blob held ([`BlobStore::held`]) until
    /// the [`Held`] is dropped: for a received attachment, which a record
    /// names only from the save after it is stored (bead mimid-hehk.66).
    ///
    /// Held before it is written, so a deletion that missed the hold
    /// began before the write and finds the file's time later than its
    /// cut-off ([`BlobStore::delete_if_unreferenced`]).
    ///
    /// # Errors
    ///
    /// As [`BlobStore::put`]; the hold is then dropped.
    pub(crate) fn put_held(&self, content: &[u8]) -> Result<(BlobInfo, Held), BlobError> {
        if content.len() > MAX_ATTACHMENT_LEN {
            return Err(BlobError::TooLarge { len: content.len() });
        }
        let sha256: [u8; 32] = Sha256::digest(content).into();
        let path = self.dir.join(blob_id(&sha256));
        *held_map().entry(path.clone()).or_default() += 1;
        let held = Held { path };
        let _writing = self.lock();
        Ok((self.write_digest(content, sha256, SystemTime::now())?, held))
    }

    /// The ids of this directory's blobs held now ([`BlobStore::put_held`]),
    /// by any store in this process: blobs a sync fetched that no saved
    /// record names yet, which a deletion counts as in use
    /// (`Store::blobs_in_use`).
    pub(crate) fn held(&self) -> BTreeSet<String> {
        held_map()
            .keys()
            .filter(|path| path.parent() == Some(self.dir.as_path()))
            .filter_map(|path| path.file_name()?.to_str().map(str::to_owned))
            .collect()
    }

    /// Stores `content` uploaded at `now` as an unreferenced blob, and
    /// returns its id, size and digest. `referenced` is every blob id a
    /// stored object names; `own` is every blob id the uploader uploaded
    /// within [`MIN_UNREFERENCED_AGE`]. If the uploader's own unreferenced
    /// uploads younger than that would then exceed their share (the
    /// quota), the upload is refused. If the directory's unreferenced blobs would exceed the
    /// total (the quota times the users running, `BlobStore::share`),
    /// the oldest not in `referenced` and older than
    /// [`MIN_UNREFERENCED_AGE`] at `now` are deleted first, until there is
    /// room. Uploading content the store already has deletes nothing and
    /// resets its time to `now` (RFC 8620 §6: "this SHOULD reset the
    /// expiry time").
    ///
    /// # Errors
    ///
    /// [`BlobError::TooLarge`] for content over [`MAX_ATTACHMENT_LEN`],
    /// [`BlobError::OverQuota`] if the uploader's share is full or
    /// deleting every blob it may would not make room (nothing is deleted
    /// then), and [`BlobError::Io`] if the directory cannot be listed or a
    /// file written or deleted.
    pub fn put_upload(
        &self,
        content: &[u8],
        referenced: &BTreeSet<String>,
        own: &BTreeSet<String>,
        now: SystemTime,
    ) -> Result<BlobInfo, BlobError> {
        if content.len() > MAX_ATTACHMENT_LEN {
            return Err(BlobError::TooLarge { len: content.len() });
        }
        let _writing = self.lock();
        let id = blob_id(&Sha256::digest(content).into());
        if !self.dir.join(&id).is_file() {
            self.make_room(content.len() as u64, referenced, own, now)?;
            #[cfg(test)]
            test_point(TestPoint::UploadAdmitted);
        }
        self.write(content, now)
    }

    /// One running user's share of this directory's quota, counted until
    /// the [`Share`] is dropped: a [`crate::Store`] takes one when it is
    /// given the blob store (bead mimid-hehk.292).
    pub(crate) fn share(&self) -> Share {
        *shares_map().entry(self.dir.clone()).or_default() += 1;
        Share {
            dir: self.dir.clone(),
        }
    }

    /// The directory's quota of unreferenced blobs: the share times the
    /// users running ([`BlobStore::share`]), at least one.
    fn total(&self) -> BlobQuota {
        let users = shares_map().get(&self.dir).copied().unwrap_or(0).max(1);
        BlobQuota::new(
            self.quota.max_bytes.saturating_mul(users),
            self.quota.max_count.saturating_mul(users),
        )
    }

    /// Resets blob `id`'s time to `now`, so it is not evicted for another
    /// [`MIN_UNREFERENCED_AGE`]: a Message/set create calls it for each
    /// blob it sends, before the Message that references it is stored.
    /// Returns whether the store has the blob.
    ///
    /// # Errors
    ///
    /// [`BlobError::Io`] if the file exists but its time cannot be set.
    pub fn touch(&self, id: &str, now: SystemTime) -> Result<bool, BlobError> {
        if digest_of(id).is_none() {
            return Ok(false);
        }
        let _writing = self.lock();
        self.touch_locked(id, now)
    }

    /// [`BlobStore::touch`] with the directory's lock held.
    fn touch_locked(&self, id: &str, now: SystemTime) -> Result<bool, BlobError> {
        let path = self.dir.join(id);
        match set_modified(&path, now) {
            Ok(()) => Ok(true),
            Err(BlobError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Resets blob `id`'s time to `now` and returns its content, both under
    /// one hold of the directory's lock: the reference a send takes before
    /// its network I/O (bead mimid-hehk.317). Another user's sweep, eviction
    /// or deletion therefore either finds the blob touched and keeps it, or
    /// has deleted it before the touch, in which case this answers `None`;
    /// it cannot delete the blob between the touch and the read, which made
    /// the send fail as not found. `None` if the store has no such blob (or
    /// `id` is not a blob id).
    ///
    /// # Errors
    ///
    /// [`BlobError::Io`] if the file exists but its time cannot be set or it
    /// cannot be read, and [`BlobError::Unsafe`] if its content no longer
    /// matches its id.
    pub fn touch_and_get(&self, id: &str, now: SystemTime) -> Result<Option<Vec<u8>>, BlobError> {
        let _writing = self.lock();
        self.touch_and_get_locked(id, now)
    }

    /// [`BlobStore::touch_and_get`] for each of `ids`, all under one
    /// hold of the directory's lock: the reference a send takes for all
    /// its attachments before its network I/O, so another user's sweep,
    /// eviction or deletion cannot take one of them between its touch
    /// and its read, nor between two of them. The answers are in `ids`'
    /// order.
    ///
    /// # Errors
    ///
    /// Those of [`BlobStore::touch_and_get`].
    pub fn touch_and_get_all<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a str>,
        now: SystemTime,
    ) -> Result<Vec<Option<Vec<u8>>>, BlobError> {
        let _writing = self.lock();
        ids.into_iter()
            .map(|id| self.touch_and_get_locked(id, now))
            .collect()
    }

    /// [`BlobStore::touch_and_get`] with the directory's lock held.
    fn touch_and_get_locked(
        &self,
        id: &str,
        now: SystemTime,
    ) -> Result<Option<Vec<u8>>, BlobError> {
        if digest_of(id).is_none() {
            return Ok(None);
        }
        if !self.touch_locked(id, now)? {
            return Ok(None);
        }
        #[cfg(test)]
        test_point(TestPoint::SendTouched);
        self.get_locked(id)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.writing.lock()
    }

    /// Refuses one more upload of `len` octets if the uploader's own
    /// unreferenced uploads (`own`) younger than [`MIN_UNREFERENCED_AGE`]
    /// would then exceed their share; else
    /// deletes the oldest unreferenced blobs older than
    /// [`MIN_UNREFERENCED_AGE`] at `now` until it fits the directory's
    /// total, or deletes none and refuses if that is not enough. The
    /// caller holds the lock.
    fn make_room(
        &self,
        len: u64,
        referenced: &BTreeSet<String>,
        own: &BTreeSet<String>,
        now: SystemTime,
    ) -> Result<(), BlobError> {
        let mut unreferenced = self.unreferenced(referenced)?;
        let fits = |quota: BlobQuota, bytes: u64, count: u64| {
            bytes.saturating_add(len) <= quota.max_bytes && count < quota.max_count
        };
        let old_enough = |blob: &Unreferenced| {
            now.duration_since(blob.modified)
                .is_ok_and(|age| age >= MIN_UNREFERENCED_AGE)
        };
        // The uploader's own that no one names and whose hour is not up:
        // an older one is the total's to delete.
        let mine = unreferenced.iter().filter(|blob| {
            !old_enough(blob)
                && blob
                    .path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| own.contains(name))
        });
        let (mine_bytes, mine_count) = mine.fold((0u64, 0u64), |(bytes, count), blob| {
            (bytes.saturating_add(blob.size), count + 1)
        });
        if !fits(self.quota, mine_bytes, mine_count) {
            return Err(BlobError::OverQuota);
        }
        let total = self.total();
        let fits = |bytes: u64, count: u64| fits(total, bytes, count);
        let mut bytes: u64 = unreferenced.iter().map(|b| b.size).sum();
        let mut count = unreferenced.len() as u64;
        if fits(bytes, count) {
            return Ok(());
        }
        // Oldest first; ties by path, so the order is fixed.
        unreferenced.sort_by(|a, b| a.modified.cmp(&b.modified).then(a.path.cmp(&b.path)));
        let mut evict = 0;
        for blob in &unreferenced {
            if !old_enough(blob) {
                // The rest are younger still.
                break;
            }
            bytes -= blob.size;
            count -= 1;
            evict += 1;
            if fits(bytes, count) {
                break;
            }
        }
        if !fits(bytes, count) {
            return Err(BlobError::OverQuota);
        }
        #[cfg(test)]
        if evict > 0 {
            test_point(TestPoint::EvictionReady);
        }
        for blob in &unreferenced[..evict] {
            match std::fs::remove_file(&blob.path) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(io(&blob.path, "delete")(e)),
            }
        }
        tracing::debug!(
            evicted = evict,
            "unreferenced blobs deleted to make room for an upload"
        );
        Ok(())
    }

    /// The stored blobs whose ids are not in `referenced`. Temporary files
    /// and anything else that is not named by a blob id are left out.
    fn unreferenced(&self, referenced: &BTreeSet<String>) -> Result<Vec<Unreferenced>, BlobError> {
        self.files(|name| digest_of(name).is_some() && !referenced.contains(name))
    }

    /// The files in the directory whose names `wanted` takes.
    fn files(&self, wanted: impl Fn(&str) -> bool) -> Result<Vec<Unreferenced>, BlobError> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&self.dir).map_err(io(&self.dir, "list"))? {
            let entry = entry.map_err(io(&self.dir, "list"))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if !wanted(name) {
                continue;
            }
            let path = entry.path();
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(io(&path, "inspect")(e)),
            };
            if !meta.is_file() {
                continue;
            }
            let modified = meta.modified().map_err(io(&path, "inspect"))?;
            found.push(Unreferenced {
                path,
                size: meta.len(),
                modified,
            });
        }
        Ok(found)
    }

    /// Deletes every blob not in `referenced` whose time is at least
    /// [`MIN_UNREFERENCED_AGE`] before `now`, and every temporary file of
    /// a write as old (one a crash left): what no record names any more
    /// and no upload's hour keeps (bead mimid-hehk.291). `referenced` is
    /// every blob id in use (`Store::blobs_in_use`). Returns how many
    /// files it deleted.
    ///
    /// Done under the lock, so a blob stored, uploaded or touched
    /// meanwhile is either seen young or stored again after.
    ///
    /// # Errors
    ///
    /// [`BlobError::Io`] if the directory cannot be listed or a file
    /// inspected or deleted; what was deleted before stays deleted.
    pub fn sweep(
        &self,
        referenced: &BTreeSet<String>,
        now: SystemTime,
    ) -> Result<usize, BlobError> {
        let _writing = self.lock();
        let unnamed = |name: &str| {
            let blob = digest_of(name).is_some() && !referenced.contains(name);
            let temporary = name.starts_with('.') && name.ends_with(".tmp");
            blob || temporary
        };
        let mut swept = 0;
        let files = self.files(unnamed)?;
        #[cfg(test)]
        test_point(TestPoint::SweepListed);
        for file in files {
            let old = now
                .duration_since(file.modified)
                .is_ok_and(|age| age >= MIN_UNREFERENCED_AGE);
            if !old {
                continue;
            }
            match std::fs::remove_file(&file.path) {
                Ok(()) => swept += 1,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(io(&file.path, "delete")(e)),
            }
        }
        Ok(swept)
    }

    /// Writes `content` (or finds it already written) and sets its time
    /// to `now`. The caller holds the lock.
    fn write(&self, content: &[u8], now: SystemTime) -> Result<BlobInfo, BlobError> {
        if content.len() > MAX_ATTACHMENT_LEN {
            return Err(BlobError::TooLarge { len: content.len() });
        }
        self.write_digest(content, Sha256::digest(content).into(), now)
    }

    /// [`BlobStore::write`] of `content`, at most [`MAX_ATTACHMENT_LEN`]
    /// octets, whose SHA-256 is `sha256`. The caller holds the lock.
    fn write_digest(
        &self,
        content: &[u8],
        sha256: [u8; 32],
        now: SystemTime,
    ) -> Result<BlobInfo, BlobError> {
        let id = blob_id(&sha256);
        let info = BlobInfo {
            id: BlobId(id.clone()),
            size: content.len() as u64,
            sha256,
        };
        let path = self.dir.join(&id);
        if path.is_file() {
            set_modified(&path, now)?;
            return Ok(info);
        }
        let temporary = self.dir.join(format!(
            ".{id}.{}.{}.tmp",
            std::process::id(),
            TEMPORARY.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let written = options
            .open(&temporary)
            .map_err(io(&temporary, "create"))
            .and_then(|mut file| {
                file.write_all(content)
                    .and_then(|()| file.set_modified(now))
                    .and_then(|()| file.sync_all())
                    .map_err(io(&temporary, "write"))
            })
            .and_then(|()| std::fs::rename(&temporary, &path).map_err(io(&path, "replace")));
        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        written.map(|()| info)
    }

    /// Deletes blob `id` now unless it is in `referenced` or its time is
    /// later than `stored_by`: it was stored, uploaded or touched since
    /// (for a deleted chat's attachments, docs/design/agent-frontends.md
    /// §7.9). Returns whether it was deleted; a blob the store does not
    /// have is not.
    ///
    /// # Errors
    ///
    /// [`BlobError::Io`] if the file cannot be inspected or deleted.
    pub fn delete_if_unreferenced(
        &self,
        id: &str,
        referenced: &BTreeSet<String>,
        stored_by: SystemTime,
    ) -> Result<bool, BlobError> {
        if digest_of(id).is_none() || referenced.contains(id) {
            return Ok(false);
        }
        let _writing = self.lock();
        let path = self.dir.join(id);
        let modified = match std::fs::metadata(&path).and_then(|meta| meta.modified()) {
            Ok(modified) => modified,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(io(&path, "inspect")(e)),
        };
        if modified > stored_by {
            return Ok(false);
        }
        #[cfg(test)]
        test_point(TestPoint::DeleteChecked);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io(&path, "delete")(e)),
        }
    }

    /// The id, size and digest of blob `id`, or `None` if the store has no
    /// such blob (or `id` is not a blob id). The content is not read.
    ///
    /// # Errors
    ///
    /// [`BlobError::Io`] if the file exists but cannot be inspected.
    pub fn info(&self, id: &str) -> Result<Option<BlobInfo>, BlobError> {
        let _writing = self.lock();
        let Some(sha256) = digest_of(id) else {
            return Ok(None);
        };
        let path = self.dir.join(id);
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => Ok(Some(BlobInfo {
                id: BlobId(id.to_owned()),
                size: meta.len(),
                sha256,
            })),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(&path, "inspect")(e)),
        }
    }

    /// The content of blob `id`, or `None` if the store has no such blob
    /// (or `id` is not a blob id).
    ///
    /// # Errors
    ///
    /// [`BlobError::Io`] if the file cannot be read, and
    /// [`BlobError::Unsafe`] if its content no longer matches its id.
    pub fn get(&self, id: &str) -> Result<Option<Vec<u8>>, BlobError> {
        let _writing = self.lock();
        self.get_locked(id)
    }

    /// [`BlobStore::get`] with the directory's lock held.
    fn get_locked(&self, id: &str) -> Result<Option<Vec<u8>>, BlobError> {
        let Some(sha256) = digest_of(id) else {
            return Ok(None);
        };
        let path = self.dir.join(id);
        let content = match std::fs::read(&path) {
            Ok(content) => content,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(&path, "read")(e)),
        };
        if Sha256::digest(&content).as_slice() != sha256 {
            return Err(BlobError::Unsafe {
                path,
                reason: "the content does not match its id".to_owned(),
            });
        }
        Ok(Some(content))
    }
}

/// Sets the modification time of the file at `path` to `when`.
fn set_modified(path: &Path, when: SystemTime) -> Result<(), BlobError> {
    OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|file| file.set_modified(when))
        .map_err(io(path, "set the time of"))
}

/// The blob id of content with digest `sha256`.
fn blob_id(sha256: &[u8; 32]) -> String {
    let mut id = String::with_capacity(65);
    id.push(ID_PREFIX);
    id.push_str(&hex(sha256));
    id
}

/// Lowercase hex of `octets`.
#[must_use]
pub fn hex(octets: &[u8]) -> String {
    octets.iter().map(|b| format!("{b:02x}")).collect()
}

/// The octets `text` spells in hex, either case, or `None` if it is not
/// an even number of hex digits.
#[must_use]
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let value = |c: u8| (c as char).to_digit(16).and_then(|d| u8::try_from(d).ok());
    pairs
        .iter()
        .map(|[high, low]| Some(value(*high)? << 4 | value(*low)?))
        .collect()
}

/// The digest a blob id names, or `None` if `id` is not `s` and 64
/// lowercase hex digits. Anything else (a path, `..`) never reaches the
/// file system.
fn digest_of(id: &str) -> Option<[u8; 32]> {
    let digits = id.strip_prefix(ID_PREFIX)?.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let value = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    let (pairs, _) = digits.as_chunks::<2>();
    for (octet, [high, low]) in out.iter_mut().zip(pairs) {
        *octet = value(*high)? << 4 | value(*low)?;
    }
    Some(out)
}

/// Whether `text` is a syntactically valid media type: RFC 6838 §4.2
/// `type "/" subtype`, each a restricted-name, then any number of RFC 2045
/// §5.1 `";" attribute "=" value` parameters, a value being a token or a
/// quoted string of printable characters without `"` or `\`. A `;` inside
/// a quoted value is part of that value, not a parameter separator.
/// Whitespace around the parts is allowed.
pub fn is_media_type(text: &str) -> bool {
    let restricted = |name: &str| {
        let bytes = name.as_bytes();
        (1..=127).contains(&bytes.len())
            && bytes[0].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(b))
    };
    // RFC 2045 §5.1: any CHAR except SPACE, CTLs and tspecials.
    let token = |t: &str| {
        !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
    };
    let quoted = |v: &str| {
        v.len() >= 2
            && v.starts_with('"')
            && v.ends_with('"')
            && v[1..v.len() - 1]
                .bytes()
                .all(|b| (b == b' ' || b.is_ascii_graphic()) && b != b'"' && b != b'\\')
    };
    let Some(parts) = split_parameters(text) else {
        return false;
    };
    let mut parts = parts.into_iter();
    let essence = parts.next().unwrap_or_default().trim();
    let Some((kind, subtype)) = essence.split_once('/') else {
        return false;
    };
    restricted(kind)
        && restricted(subtype)
        && parts.all(|parameter| {
            parameter.split_once('=').is_some_and(|(name, value)| {
                let value = value.trim();
                token(name.trim()) && (token(value) || quoted(value))
            })
        })
}

/// Splits `text` at each `;` that is outside a quoted string, so a quoted
/// parameter value keeps its semicolons. `None` if a quote is never
/// closed.
///
/// No escape state is needed: a token and a quoted value both refuse `\`,
/// so a part containing one is rejected however it is split.
fn split_parameters(text: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            b'"' => quoted = !quoted,
            b';' if !quoted => {
                parts.push(&text[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    if quoted {
        return None;
    }
    parts.push(&text[start..]);
    Some(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test's hook at a [`TestPoint`].
    type Hook = dyn Fn(TestPoint);

    thread_local! {
        /// The calling thread's hook at the [`TestPoint`]s, set by
        /// [`on_test_point`]: thread-local so a test's pause never holds
        /// up another test running at the same time.
        static HOOK: std::cell::RefCell<Option<Box<Hook>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Calls the calling thread's hook, if it set one.
    pub(super) fn at(point: TestPoint) {
        HOOK.with(|hook| {
            if let Some(hook) = hook.borrow().as_ref() {
                hook(point);
            }
        });
    }

    /// Makes the calling thread run `hook` at each [`TestPoint`] it
    /// reaches, until the thread ends.
    fn on_test_point(hook: impl Fn(TestPoint) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    /// A hook that waits at `point` until `release` is told, first
    /// telling `reached` it is there.
    fn pause_at(
        point: TestPoint,
        reached: std::sync::mpsc::Sender<()>,
        release: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    ) -> impl Fn(TestPoint) + 'static {
        move |at| {
            if at != point {
                return;
            }
            let _ = reached.send(());
            let (released, wake) = &*release;
            let mut released = released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !*released {
                released = wake
                    .wait(released)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
    }

    /// Lets every thread waiting in [`pause_at`] go.
    fn release(release: &std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>) {
        let (released, wake) = &**release;
        *released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        wake.notify_all();
    }

    #[test]
    fn unhex_reads_either_case_and_refuses_the_rest() {
        assert_eq!(unhex("00ff7Fa0"), Some(vec![0x00, 0xff, 0x7f, 0xa0]));
        assert_eq!(unhex(""), Some(vec![]));
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex("0g"), None);
        assert_eq!(unhex("+1"), None);
        // Two octets of UTF-8 that are not hex.
        assert_eq!(unhex("\u{e9}"), None);
    }

    /// SHA-256("abc"), FIPS 180-2 Appendix B.1.
    const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn store() -> (tempfile::TempDir, BlobStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path().join("blobs")).unwrap();
        (dir, store)
    }

    #[test]
    fn the_id_is_the_sha256_of_the_content() {
        let (_dir, store) = store();
        let info = store.put(b"abc").unwrap();
        assert_eq!(info.id.as_ref(), format!("s{SHA256_ABC}"));
        assert_eq!(hex(&info.sha256), SHA256_ABC);
        assert_eq!(info.size, 3);
        assert_eq!(store.info(info.id.as_ref()).unwrap(), Some(info.clone()));
        assert_eq!(store.get(info.id.as_ref()).unwrap().unwrap(), b"abc");
        // The same content again: the same id, one file.
        assert_eq!(store.put(b"abc").unwrap(), info);
        let files: Vec<_> = std::fs::read_dir(&store.dir).unwrap().collect();
        assert_eq!(files.len(), 1, "{files:?}");
    }

    #[test]
    fn empty_and_largest_blobs_round_trip() {
        let (_dir, store) = store();
        let empty = store.put(b"").unwrap();
        // SHA-256 of the empty string (FIPS 180-2).
        assert_eq!(
            hex(&empty.sha256),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(store.get(empty.id.as_ref()).unwrap().unwrap(), b"");
        let largest = vec![7u8; MAX_ATTACHMENT_LEN];
        let info = store.put(&largest).unwrap();
        assert_eq!(info.size, MAX_ATTACHMENT_LEN as u64);
        assert_eq!(store.get(info.id.as_ref()).unwrap().unwrap(), largest);
    }

    #[test]
    fn content_over_the_limit_is_refused_and_not_written() {
        let (_dir, store) = store();
        let too_large = vec![0u8; MAX_ATTACHMENT_LEN + 1];
        assert!(matches!(
            store.put(&too_large),
            Err(BlobError::TooLarge { len }) if len == MAX_ATTACHMENT_LEN + 1
        ));
        assert_eq!(std::fs::read_dir(&store.dir).unwrap().count(), 0);
    }

    #[test]
    fn ids_that_are_not_blob_ids_find_nothing() {
        let (dir, store) = store();
        std::fs::write(dir.path().join("secret"), b"x").unwrap();
        let upper = format!("s{}", SHA256_ABC.to_uppercase());
        let short = format!("s{}", &SHA256_ABC[..62]);
        let long = format!("s{SHA256_ABC}00");
        let unprefixed = SHA256_ABC.to_owned();
        store.put(b"abc").unwrap();
        for bad in [
            "",
            "s",
            "../secret",
            "s/../../secret",
            upper.as_str(),
            short.as_str(),
            long.as_str(),
            unprefixed.as_str(),
        ] {
            assert_eq!(store.get(bad).unwrap(), None, "{bad}");
            assert_eq!(store.info(bad).unwrap(), None, "{bad}");
        }
        // A well-formed id of content never stored.
        let missing = format!("s{}", "0".repeat(64));
        assert_eq!(store.get(&missing).unwrap(), None);
        assert_eq!(store.info(&missing).unwrap(), None);
    }

    #[test]
    fn media_types_follow_rfc_6838_and_rfc_2045() {
        for good in [
            "text/plain",
            "application/octet-stream",
            "image/svg+xml",
            "application/vnd.ms-excel",
            "text/plain; charset=utf-8",
            "text/plain;charset=\"utf-8\"",
            "multipart/mixed; boundary=\"a b\"; x=1",
        ] {
            assert!(is_media_type(good), "{good}");
        }
        for bad in [
            "",
            "text",
            "text/",
            "/plain",
            "text/plain/x",
            "-text/plain",
            "te xt/plain",
            "text/plain; charset",
            "text/plain; charset=",
            "text/plain; =utf-8",
            "text/plain; a=b c",
            "text/plain; a=\"b\"c\"",
            "text/plain\r\nX-Evil: 1",
            "text/plain; a=\u{7f}",
            "text/pl\u{e4}in",
        ] {
            assert!(!is_media_type(bad), "{bad:?}");
        }
    }

    #[test]
    fn media_type_semicolons_inside_quoted_parameters_do_not_split() {
        // RFC 2045 §5.1 quoted strings may hold any printable character
        // except `"` and `\`, `;` included: only a `;` outside quotes
        // separates parameters.
        for good in [
            "text/plain; name=\"a;b.txt\"",
            "text/plain; name=\"\"",
            "text/plain; name=\"a;b\"; charset=utf-8",
            "text/plain; charset=utf-8; name=\"a;b\"",
            "text/plain; a=\";\"; b=\"c;d\"; e=f",
            "text/plain; name=\"a b;c\"",
        ] {
            assert!(is_media_type(good), "{good}");
        }
        for bad in [
            // An unterminated quoted string.
            "text/plain; name=\"a;b.txt",
            "text/plain; name=\"a;b.txt; charset=utf-8",
            // A `\` or an escaped `"` is not allowed in a quoted value
            // by the documented rule.
            "text/plain; name=\"a\\\\b\"",
            "text/plain; name=\"a\\\"b\"",
            "text/plain; name=\"a\\\";b\"",
            // Malformed quoting after a quoted value.
            "text/plain; name=\"a;b\"c\"",
            "text/plain; name=\"a;b\"; =x",
            "text/plain; name=\"a;b\"; c",
            // A semicolon outside quotes still separates parameters.
            "text/plain; name=a;b",
            "text/plain; name=a;b=c;d",
        ] {
            assert!(!is_media_type(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_changed_file_is_an_error() {
        let (_dir, store) = store();
        let info = store.put(b"abc").unwrap();
        let path = store.dir.join(info.id.as_ref());
        std::fs::write(&path, b"abx").unwrap();
        assert!(matches!(
            store.get(info.id.as_ref()),
            Err(BlobError::Unsafe { .. })
        ));
    }

    /// A fixed start, so ages are exact.
    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn mins(m: u64) -> Duration {
        Duration::from_secs(60 * m)
    }

    fn quota_store(quota: BlobQuota) -> (tempfile::TempDir, BlobStore) {
        let (dir, store) = store();
        (dir, store.with_quota(quota))
    }

    fn has(store: &BlobStore, blob: &BlobInfo) -> bool {
        store.info(blob.id.as_ref()).unwrap().is_some()
    }

    /// Bead mimid-hehk.292: the quota is each user's share, and the
    /// directory's total is the share times the shares taken, so one
    /// user's full share refuses only that user's next upload.
    #[test]
    fn each_share_is_its_own_and_the_total_counts_the_shares() {
        let (_dir, store) = quota_store(BlobQuota::new(1000, 1));
        let none = BTreeSet::new();
        assert_eq!(store.total(), BlobQuota::new(1000, 1), "none taken: one");
        let alice = store.share();
        let bob = store.share();
        assert_eq!(store.total(), BlobQuota::new(2000, 2));
        let a = store.put_upload(b"a", &none, &none, t0()).unwrap();
        let mine = BTreeSet::from([a.id.to_string()]);
        assert!(matches!(
            store.put_upload(b"a2", &none, &mine, t0() + mins(1)),
            Err(BlobError::OverQuota)
        ));
        // Bob's own are none: his upload fits the total of two.
        let b = store
            .put_upload(b"b", &none, &none, t0() + mins(1))
            .unwrap();
        // A third, with no share for it, finds the total full of young
        // blobs.
        assert!(matches!(
            store.put_upload(b"c", &none, &none, t0() + mins(2)),
            Err(BlobError::OverQuota)
        ));
        drop(bob);
        assert_eq!(store.total(), BlobQuota::new(1000, 1));
        drop(alice);
        assert!(has(&store, &a) && has(&store, &b));
    }

    /// Bead mimid-hehk.317: every store of one blob directory shares its
    /// one lock; a store of another directory has a lock of its own.
    #[test]
    fn a_directory_has_one_lock_shared_by_its_stores_only() {
        let (dir, store) = store();
        let same = BlobStore::open(dir.path().join("blobs")).unwrap();
        let (_other_dir, other) = self::store();

        assert!(store.shares_lock(&same));
        assert!(store.shares_lock(&store.clone()));
        assert!(!store.shares_lock(&other));

        let held = store.lock();
        assert!(
            same.writing.0.try_lock().is_err(),
            "one directory, one lock"
        );
        assert!(
            other.writing.0.try_lock().is_ok(),
            "another directory, another lock"
        );
        drop(held);
        assert!(same.writing.0.try_lock().is_ok());
    }

    /// Bead mimid-hehk.317 (regression): an upload no running user's
    /// share counts leaves one place of the directory's total for two
    /// users' simultaneous uploads. Without one lock both pass the total
    /// and both write; with it the second is admitted only after the
    /// first wrote, finds no room and is refused.
    #[test]
    fn two_users_uploading_at_once_cannot_pass_the_directory_total() {
        let (dir, store) = quota_store(BlobQuota::new(1 << 20, 1));
        let none = BTreeSet::new();
        store.put_upload(b"orphan", &none, &none, t0()).unwrap();
        let alice = BlobStore::open(dir.path().join("blobs"))
            .unwrap()
            .with_quota(BlobQuota::new(1 << 20, 1));
        let bob = BlobStore::open(dir.path().join("blobs"))
            .unwrap()
            .with_quota(BlobQuota::new(1 << 20, 1));
        assert!(alice.shares_lock(&bob));
        let _alice_share = alice.share();
        let _bob_share = bob.share();
        let at = t0() + mins(1);

        let (admitted_tx, admitted_rx) = std::sync::mpsc::channel();
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let alice_thread = {
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                on_test_point(pause_at(TestPoint::UploadAdmitted, admitted_tx, gate));
                alice.put_upload(b"alice", &BTreeSet::new(), &BTreeSet::new(), at)
            })
        };
        // Alice passed the admission and is paused before her write.
        admitted_rx.recv().unwrap();
        let (calling_tx, calling_rx) = std::sync::mpsc::channel();
        let bob_thread = std::thread::spawn(move || {
            calling_tx.send(()).unwrap();
            bob.put_upload(b"bob", &BTreeSet::new(), &BTreeSet::new(), at)
        });
        calling_rx.recv().unwrap();
        assert!(
            admitted_rx.try_recv().is_err(),
            "bob was admitted while alice held the directory's lock"
        );
        release(&gate);
        let alice_result = alice_thread.join().unwrap();
        let bob_result = bob_thread.join().unwrap();
        assert!(alice_result.is_ok(), "{alice_result:?}");
        assert!(
            matches!(bob_result, Err(BlobError::OverQuota)),
            "{bob_result:?}"
        );
        assert_eq!(
            std::fs::read_dir(dir.path().join("blobs")).unwrap().count(),
            2,
            "the orphan and the one admitted upload"
        );
    }

    /// Bead mimid-hehk.317 (regression): a send's touches and reads are one
    /// reference under one hold of the directory's lock, so another
    /// user's sweep cannot delete a blob between them.
    #[test]
    fn a_sends_touches_and_reads_are_one_reference_under_the_directory_lock() {
        let (dir, store) = store();
        let none = BTreeSet::new();
        let first = store.put_upload(b"first", &none, &none, t0()).unwrap();
        let second = store.put_upload(b"second", &none, &none, t0()).unwrap();
        let sender = BlobStore::open(dir.path().join("blobs")).unwrap();
        let sweeper = BlobStore::open(dir.path().join("blobs")).unwrap();
        let at = t0() + MIN_UNREFERENCED_AGE;
        let ids = [first.id.as_ref().to_owned(), second.id.as_ref().to_owned()];

        let (touched_tx, touched_rx) = std::sync::mpsc::channel();
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let sending = {
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                on_test_point(pause_at(TestPoint::SendTouched, touched_tx, gate));
                sender.touch_and_get_all(ids.iter().map(String::as_str), at)
            })
        };
        // The send has touched its first blob and is paused before its
        // read, holding the directory's lock.
        touched_rx.recv().unwrap();
        let (sweeping_tx, sweeping_rx) = std::sync::mpsc::channel();
        let sweeping = std::thread::spawn(move || {
            sweeping_tx.send(()).unwrap();
            sweeper.sweep(&none, at)
        });
        sweeping_rx.recv().unwrap();
        assert!(
            store.writing.0.try_lock().is_err(),
            "the send holds the directory's lock from its first touch to its last read"
        );
        release(&gate);
        assert_eq!(
            sending.join().unwrap().unwrap(),
            vec![Some(b"first".to_vec()), Some(b"second".to_vec())]
        );
        // The sweep ran after both touches and found both blobs young.
        assert_eq!(sweeping.join().unwrap().unwrap(), 0);
        assert!(has(&store, &first) && has(&store, &second));
    }

    /// Bead mimid-hehk.317 (regression): a sweep that listed the blob
    /// before the send's touch finishes its delete before the send can
    /// touch, so the send finds nothing rather than a blob that vanishes
    /// after a successful touch.
    #[test]
    fn a_sweep_that_listed_first_deletes_before_a_send_touches() {
        let (dir, store) = store();
        let none = BTreeSet::new();
        let blob = store.put_upload(b"old", &none, &none, t0()).unwrap();
        let sweeper = BlobStore::open(dir.path().join("blobs")).unwrap();
        let sender = BlobStore::open(dir.path().join("blobs")).unwrap();
        let at = t0() + MIN_UNREFERENCED_AGE;

        let (listed_tx, listed_rx) = std::sync::mpsc::channel();
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let sweeping = {
            let gate = Arc::clone(&gate);
            let none = none.clone();
            std::thread::spawn(move || {
                on_test_point(pause_at(TestPoint::SweepListed, listed_tx, gate));
                sweeper.sweep(&none, at)
            })
        };
        // The sweep has statted the old blob and is paused before the
        // delete; it holds the directory's lock.
        listed_rx.recv().unwrap();
        let id = blob.id.as_ref().to_owned();
        let (calling_tx, calling_rx) = std::sync::mpsc::channel();
        let sending = std::thread::spawn(move || {
            calling_tx.send(()).unwrap();
            sender.touch_and_get(&id, at)
        });
        calling_rx.recv().unwrap();
        assert!(store.writing.0.try_lock().is_err());
        release(&gate);
        assert_eq!(sweeping.join().unwrap().unwrap(), 1);
        assert_eq!(sending.join().unwrap().unwrap(), None);
        assert!(!has(&store, &blob));
    }

    /// Bead mimid-hehk.317 (regression): an eviction that chose its
    /// blobs before the send's touch finishes before the send can touch,
    /// so the send finds nothing rather than a blob that vanishes after
    /// a successful touch.
    #[test]
    fn an_eviction_that_chose_first_finishes_before_a_send_touches() {
        let (dir, store) = quota_store(BlobQuota::new(1000, 1));
        let none = BTreeSet::new();
        let old = store.put_upload(b"old", &none, &none, t0()).unwrap();
        let evictor = BlobStore::open(dir.path().join("blobs"))
            .unwrap()
            .with_quota(BlobQuota::new(1000, 1));
        let sender = BlobStore::open(dir.path().join("blobs")).unwrap();
        let at = t0() + MIN_UNREFERENCED_AGE;

        let (chosen_tx, chosen_rx) = std::sync::mpsc::channel();
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let evicting = {
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                on_test_point(pause_at(TestPoint::EvictionReady, chosen_tx, gate));
                evictor.put_upload(b"new", &BTreeSet::new(), &BTreeSet::new(), at)
            })
        };
        // The eviction has chosen the old blob and is paused before the
        // delete, holding the directory's lock.
        chosen_rx.recv().unwrap();
        let id = old.id.as_ref().to_owned();
        let (calling_tx, calling_rx) = std::sync::mpsc::channel();
        let sending = std::thread::spawn(move || {
            calling_tx.send(()).unwrap();
            sender.touch_and_get(&id, at)
        });
        calling_rx.recv().unwrap();
        assert!(store.writing.0.try_lock().is_err());
        release(&gate);
        let new = evicting.join().unwrap().unwrap();
        assert_eq!(sending.join().unwrap().unwrap(), None);
        assert!(!has(&store, &old));
        assert!(has(&store, &new));
    }

    /// Bead mimid-hehk.317 (regression): a chat deletion that inspected
    /// the blob before the send's touch finishes before the send can
    /// touch, so the send finds nothing rather than a blob that vanishes
    /// after a successful touch.
    #[test]
    fn a_deletion_that_inspected_first_finishes_before_a_send_touches() {
        let (dir, store) = store();
        let none = BTreeSet::new();
        let blob = store.put_upload(b"old", &none, &none, t0()).unwrap();
        let deleter = BlobStore::open(dir.path().join("blobs")).unwrap();
        let sender = BlobStore::open(dir.path().join("blobs")).unwrap();
        let at = t0() + MIN_UNREFERENCED_AGE;

        let (checked_tx, checked_rx) = std::sync::mpsc::channel();
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let deleting = {
            let gate = Arc::clone(&gate);
            let id = blob.id.as_ref().to_owned();
            let none = none.clone();
            std::thread::spawn(move || {
                on_test_point(pause_at(TestPoint::DeleteChecked, checked_tx, gate));
                deleter.delete_if_unreferenced(&id, &none, at)
            })
        };
        // The deletion has inspected the old blob and is paused before
        // the delete, holding the directory's lock.
        checked_rx.recv().unwrap();
        let id = blob.id.as_ref().to_owned();
        let (calling_tx, calling_rx) = std::sync::mpsc::channel();
        let sending = std::thread::spawn(move || {
            calling_tx.send(()).unwrap();
            sender.touch_and_get(&id, at)
        });
        calling_rx.recv().unwrap();
        assert!(store.writing.0.try_lock().is_err());
        release(&gate);
        assert!(deleting.join().unwrap().unwrap());
        assert_eq!(sending.join().unwrap().unwrap(), None);
        assert!(!has(&store, &blob));
    }

    #[test]
    fn an_upload_over_the_count_quota_evicts_the_oldest_old_enough_blob() {
        let (_dir, store) = quota_store(BlobQuota::new(1000, 2));
        let none = BTreeSet::new();
        let a = store
            .put_upload(b"a", &none, &BTreeSet::new(), t0())
            .unwrap();
        let b = store
            .put_upload(b"b", &none, &BTreeSet::new(), t0() + mins(1))
            .unwrap();
        // Two hours on, both are old enough; only the oldest goes.
        let c = store
            .put_upload(b"c", &none, &BTreeSet::new(), t0() + mins(120))
            .unwrap();
        assert!(!has(&store, &a));
        assert!(has(&store, &b));
        assert!(has(&store, &c));
    }

    #[test]
    fn a_referenced_blob_is_never_evicted() {
        let (_dir, store) = quota_store(BlobQuota::new(1000, 1));
        let none = BTreeSet::new();
        let a = store
            .put_upload(b"a", &none, &BTreeSet::new(), t0())
            .unwrap();
        let referenced = BTreeSet::from([a.id.as_ref().to_owned()]);
        let b = store
            .put_upload(b"b", &referenced, &BTreeSet::new(), t0() + mins(1))
            .unwrap();
        // B is the one unreferenced blob: C evicts it, not the older A.
        let c = store
            .put_upload(b"c", &referenced, &BTreeSet::new(), t0() + mins(120))
            .unwrap();
        assert!(has(&store, &a));
        assert!(!has(&store, &b));
        assert!(has(&store, &c));
    }

    #[test]
    fn no_blob_younger_than_an_hour_is_evicted_and_the_upload_is_refused() {
        let (dir, store) = quota_store(BlobQuota::new(1000, 1));
        let none = BTreeSet::new();
        let a = store
            .put_upload(b"a", &none, &BTreeSet::new(), t0())
            .unwrap();
        // One second short of an hour: refused, nothing deleted or written.
        let before = t0() + mins(60) - Duration::from_secs(1);
        assert!(matches!(
            store.put_upload(b"b", &none, &BTreeSet::new(), before),
            Err(BlobError::OverQuota)
        ));
        assert!(has(&store, &a));
        assert_eq!(
            std::fs::read_dir(dir.path().join("blobs")).unwrap().count(),
            1
        );
        // At the hour it may go.
        let b = store
            .put_upload(b"b", &none, &BTreeSet::new(), t0() + mins(60))
            .unwrap();
        assert!(!has(&store, &a));
        assert!(has(&store, &b));
    }

    #[test]
    fn the_byte_quota_evicts_only_what_makes_room() {
        let (_dir, store) = quota_store(BlobQuota::new(10, 100));
        let none = BTreeSet::new();
        let a = store
            .put_upload(&[1; 6], &none, &BTreeSet::new(), t0())
            .unwrap();
        let b = store
            .put_upload(&[2; 4], &none, &BTreeSet::new(), t0() + mins(1))
            .unwrap();
        // 5 more: evicting A (6) leaves 4 + 5 = 9, which fits.
        let c = store
            .put_upload(&[3; 5], &none, &BTreeSet::new(), t0() + mins(120))
            .unwrap();
        assert!(!has(&store, &a));
        assert!(has(&store, &b));
        assert!(has(&store, &c));
    }

    #[test]
    fn a_refused_upload_deletes_nothing_even_when_some_could_go() {
        let (_dir, store) = quota_store(BlobQuota::new(10, 100));
        let none = BTreeSet::new();
        let old = store
            .put_upload(&[1; 6], &none, &BTreeSet::new(), t0())
            .unwrap();
        let young = store
            .put_upload(&[2; 4], &none, &BTreeSet::new(), t0() + mins(90))
            .unwrap();
        // 8 more needs both gone, and the younger may not go yet.
        assert!(matches!(
            store.put_upload(&[3; 8], &none, &BTreeSet::new(), t0() + mins(120)),
            Err(BlobError::OverQuota)
        ));
        assert!(has(&store, &old));
        assert!(has(&store, &young));
    }

    /// Bead mimid-hehk.291: the sweep deletes what nothing names once
    /// it is older than an upload's hour (RFC 8620 §6), a crash's
    /// temporary file too, and keeps a younger blob, a referenced one
    /// however old, and a file that is neither a blob nor a temporary.
    #[test]
    fn the_sweep_deletes_only_old_unreferenced_files() {
        let (dir, store) = store();
        let none = BTreeSet::new();
        let orphan = store
            .put_upload(b"orphan", &none, &BTreeSet::new(), t0())
            .unwrap();
        let named = store
            .put_upload(b"named", &none, &BTreeSet::new(), t0())
            .unwrap();
        let fresh = store
            .put_upload(b"fresh", &none, &BTreeSet::new(), t0() + mins(61))
            .unwrap();
        let blobs = dir.path().join("blobs");
        let leftover = blobs.join(format!(".{}.1.0.tmp", orphan.id));
        let other = blobs.join("not-a-blob");
        for path in [&leftover, &other] {
            std::fs::write(path, b"x").unwrap();
            set_modified(path, t0()).unwrap();
        }
        let referenced = BTreeSet::from([named.id.to_string()]);
        let hour = t0() + MIN_UNREFERENCED_AGE;

        let before = hour - Duration::from_secs(1);
        assert_eq!(store.sweep(&referenced, before).unwrap(), 0);
        assert_eq!(store.sweep(&referenced, hour).unwrap(), 2);
        assert!(!has(&store, &orphan));
        assert!(!leftover.exists());
        assert!(has(&store, &named) && has(&store, &fresh) && other.exists());
    }

    #[test]
    fn uploading_again_or_touching_resets_the_time() {
        let (_dir, store) = quota_store(BlobQuota::new(1000, 2));
        let none = BTreeSet::new();
        let a = store
            .put_upload(b"a", &none, &BTreeSet::new(), t0())
            .unwrap();
        let b = store
            .put_upload(b"b", &none, &BTreeSet::new(), t0() + mins(1))
            .unwrap();
        // A again at 90 minutes: the same id, nothing evicted, and A is
        // now the younger.
        assert_eq!(
            store
                .put_upload(b"a", &none, &BTreeSet::new(), t0() + mins(90))
                .unwrap(),
            a
        );
        assert!(has(&store, &b));
        let c = store
            .put_upload(b"c", &none, &BTreeSet::new(), t0() + mins(121))
            .unwrap();
        assert!(has(&store, &a));
        assert!(!has(&store, &b));
        // Touching C keeps it: at 3 hours A goes instead.
        assert!(store.touch(c.id.as_ref(), t0() + mins(170)).unwrap());
        let d = store
            .put_upload(b"d", &none, &BTreeSet::new(), t0() + mins(180))
            .unwrap();
        assert!(!has(&store, &a));
        assert!(has(&store, &c));
        assert!(has(&store, &d));
        // Touching what is not there says so.
        assert!(!store.touch(b.id.as_ref(), t0()).unwrap());
        assert!(!store.touch("../x", t0()).unwrap());
    }

    #[test]
    fn put_has_no_quota_and_temporary_files_are_not_blobs() {
        let (dir, store) = quota_store(BlobQuota::new(1, 1));
        store.put(b"received").unwrap();
        store.put(b"received too").unwrap();
        assert_eq!(
            std::fs::read_dir(dir.path().join("blobs")).unwrap().count(),
            2
        );
        // A stray temporary file is neither counted nor deleted.
        let stray = dir.path().join("blobs").join(".stray.tmp");
        std::fs::write(&stray, b"half a blob").unwrap();
        let referenced = BTreeSet::new();
        let far = SystemTime::now() + mins(24 * 60);
        store
            .put_upload(b"", &referenced, &BTreeSet::new(), far)
            .unwrap();
        assert!(stray.exists());
    }

    /// Bead mimid-hehk.66: a hold counts for every store open on the
    /// directory (each user's store in the daemon opens its own), none
    /// on another, and lasts until its last guard is dropped.
    #[test]
    fn a_held_blob_is_held_for_every_store_on_its_directory_until_dropped() {
        let (_other_dir, other) = store();
        let (dir, store) = store();
        let same = BlobStore::open(dir.path().join("blobs")).unwrap();
        let (info, first) = store.put_held(b"held").unwrap();
        let id = BTreeSet::from([info.id.to_string()]);
        assert!(has(&store, &info));
        assert_eq!(same.held(), id);
        assert!(other.held().is_empty());
        let (_, second) = same.put_held(b"held").unwrap();
        drop(first);
        assert_eq!(store.held(), id, "one guard left");
        drop(second);
        assert!(store.held().is_empty());
        // A refused put holds nothing.
        let too_large = vec![0; MAX_ATTACHMENT_LEN + 1];
        assert!(matches!(
            store.put_held(&too_large),
            Err(BlobError::TooLarge { .. })
        ));
        assert!(store.held().is_empty());
    }

    /// Bead mimid-1wgh.177.1.45: the hold of a reused attachment's blob
    /// is the same hold for every store of the directory, and is gone
    /// with its guard; a missing blob is not held.
    #[test]
    fn an_existing_blob_can_be_held_for_a_reused_attachment() {
        let (_dir, store) = store();
        let same = BlobStore::open(store.dir.clone()).unwrap();
        let info = store.put(b"reused").unwrap();
        let id = BTreeSet::from([info.id.to_string()]);
        let now = SystemTime::now();
        let held = store.hold(info.id.as_str(), now).unwrap().unwrap();
        assert_eq!(same.held(), id);
        drop(held);
        assert!(same.held().is_empty());
        assert!(store.hold("../nope", now).unwrap().is_none());
        assert!(store.hold(&format!("s{:064x}", 7), now).unwrap().is_none());
        assert!(same.held().is_empty());
    }

    /// Oracle: docs/design/agent-frontends.md §7.9 and RFC 8620 §6: a
    /// deleted chat's blob goes unless something still names it or it was
    /// stored again after the cut-off.
    #[test]
    fn a_blob_is_deleted_only_when_unreferenced_and_not_stored_since() {
        let (_dir, store) = store();
        let none = BTreeSet::new();
        let a = store
            .put_upload(b"a", &none, &BTreeSet::new(), t0())
            .unwrap();
        let b = store
            .put_upload(b"b", &none, &BTreeSet::new(), t0() + mins(2))
            .unwrap();
        let referenced = BTreeSet::from([a.id.as_ref().to_owned()]);
        let cut_off = t0() + mins(1);
        // Named still: kept.
        assert!(
            !store
                .delete_if_unreferenced(a.id.as_ref(), &referenced, cut_off)
                .unwrap()
        );
        assert!(has(&store, &a));
        // Stored after the cut-off: kept.
        assert!(
            !store
                .delete_if_unreferenced(b.id.as_ref(), &none, cut_off)
                .unwrap()
        );
        assert!(has(&store, &b));
        // Neither: deleted, and a second time there is nothing to delete.
        assert!(
            store
                .delete_if_unreferenced(a.id.as_ref(), &none, cut_off)
                .unwrap()
        );
        assert!(!has(&store, &a));
        assert!(
            !store
                .delete_if_unreferenced(a.id.as_ref(), &none, cut_off)
                .unwrap()
        );
        // Not a blob id: nothing.
        assert!(
            !store
                .delete_if_unreferenced("../x", &none, cut_off)
                .unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_directory_is_0700_and_files_0600() {
        let (dir, store) = store();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&store.dir), 0o700);
        let info = store.put(b"abc").unwrap();
        assert_eq!(mode(&store.dir.join(info.id.as_ref())), 0o600);
        // An existing directory others can reach is refused, with the fix,
        // unless that is allowed.
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        let refused = BlobStore::open(&open).err().unwrap();
        assert!(
            matches!(&refused, BlobError::Unsafe { path, reason }
                if *path == open
                    && reason.contains(&format!("chmod o-rwx {}", open.display()))),
            "{refused:?}"
        );
        BlobStore::open_with_access(&open, WorldAccess::Allow).unwrap();
        // One its group can reach opens (bead mimid-ed63).
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).unwrap();
        BlobStore::open(&open).unwrap();
    }
}
