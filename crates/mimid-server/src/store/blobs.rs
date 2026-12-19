//! Attachments users uploaded (bead mimid-1wgh.14): the `blob` table and
//! the blob files (bead mimid-1wgh.14.8).
//!
//! A blob is opaque bytes one account uploaded, with the media type the
//! upload named. Its id is 128 random bits, unpadded base64url
//! ([`BlobId`]). Only the uploader may read it by account
//! ([`Store::blob`]); the asset server serves any blob to anyone who
//! knows its id ([`Store::asset`], [`Store::open_asset`]), so the id is
//! the capability.
//!
//! # Where the octets are
//!
//! Each blob's octets are a file in the directory [`BLOBS_DIR`] beside the
//! database, named by its id; the `blob` table keeps its uploader, media
//! type, size and upload time. A file's name is built only from a parsed
//! [`BlobId`], 22 base64url characters, so no request can name a path
//! outside the directory. [`Store::open`] creates the directory 0700 and
//! holds it to the database's rule: one that others can reach is refused
//! unless the operator allows it, one its group can reach is opened with
//! a warning (`store_blobs_group_access`). Every file is created 0600.
//!
//! An upload ([`Store::insert_blob`]) checks the quota, writes the octets
//! to a temporary file `.<id>.tmp`, sets its mtime to the upload time,
//! flushes it, renames it to `<id>` and flushes the directory; only then
//! does one transaction check the quota again and insert the row. So a
//! row never names a file that was not written, and a crash between the
//! two leaves a file with no row, which nothing serves (every read looks
//! the row up first) and which the sweep deletes once it is older than
//! the lifetime. A refused upload deletes its file.
//!
//! Every upload is checked against a [`BlobQuota`]: one blob's length,
//! and the bytes and count an account holds in all, counted from the
//! rows. The check that decides and the insert are one transaction on
//! the single writer, so concurrent uploads cannot overshoot the quota.
//!
//! # The byte quota's share of the disk
//!
//! The configured `max_bytes` is a ceiling, not the whole story: each
//! account may hold the smaller of it and its share of the free space
//! on the filesystem holding the database (bead mimid-hehk.306). The
//! share is the free octets `statvfs` reports as available to an
//! unprivileged user (`f_bavail` blocks of `f_frsize`), divided by the
//! number of accounts, with one as the divisor when there are none,
//! so there is no division by zero. [`Store::recheck_blob_quota`] works it out and
//! [`Store::effective_blob_quota`] applies it; the blob sweep
//! ([`crate::stream::blobs::BlobSweeper`]) rechecks it
//! before and after each expiry pass, so a filling disk lowers what
//! every account may hold and a pass that frees blobs raises it. Uploads use the share from
//! the last recheck, not a fresh `statvfs` per upload. INVENTED, NOT
//! FROM SPEC.
//!
//! The count quota ([`BlobQuota::max_count`]) stays the configured one:
//! free space says nothing about how many zero-octet blobs fit, and the
//! byte quota is what stands between the accounts and a full disk.
//!
//! # Expiry
//!
//! Blobs expire (decision mimid-1wgh.67): the server cannot read the
//! encrypted messages that reference a blob, so it cannot tell a
//! referenced blob from an unreferenced one (RFC 8620 §6), and instead
//! deletes every blob a fixed lifetime after upload, by its file's mtime
//! ([`Store::expire_blobs`], run by `crate::stream::blobs::BlobSweeper`).
//! The sweep deletes every blob file and temporary file whose mtime is
//! before the cutoff, row or no row, then the rows whose file is gone.
//! Between the two a row may name a deleted file; a read then finds
//! nothing, as for an expired blob, and answers 404. The lifetime
//! defaults to [`DEFAULT_BLOB_LIFETIME_SECS`] and is never under
//! [`MIN_BLOB_LIFETIME_SECS`].
//!
//! Deleting an account ([`Store::delete_account`]) deletes its rows,
//! commits, then deletes their files; a crash in between leaves files
//! with no row, deleted by the sweep as above.
//!
//! # Limitations
//!
//! - The mtime is the authority on age: a file whose mtime something else
//!   moves forward (a restore that does not keep times, `touch`) lives
//!   longer, and one moved back is deleted sooner. The row's
//!   `created_at` is kept but not consulted.
//! - A file with no row, from a crash, holds disk space until it is a
//!   lifetime old; it does not count against any quota.
//! - The byte quota's share is of the free space on the filesystem
//!   holding the database, which is where [`BLOBS_DIR`] is unless it
//!   is mounted separately; a separate filesystem is not measured.
//!   The share leaves no headroom: if every account fills its quota,
//!   the blobs can take all the space that was free at the last
//!   recheck, the database's and logs' needs included. Between
//!   rechecks, up to [`crate::stream::blobs::BLOB_SWEEP_INTERVAL`], an
//!   account may still reach the previous, higher share. A free-space
//!   reading that fails counts as zero, so new uploads are refused
//!   until the next recheck.
//! - Each sweep lists the directory and looks up every row's file.
//! - The directory's owner is not checked, only its mode; files already
//!   in it are not checked at all.
//! - Two servers whose databases share a directory share the blobs
//!   directory, and each sweep deletes the other's expired files.
//! - A file changed on disk is served as it is: nothing checks it
//!   against its row's size, except that [`Store::asset`] refuses one
//!   over [`MAX_BLOB_LEN`].

use std::fs::DirBuilder;
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{GROUP_ACCESS, Store, StoreError, WORLD_ACCESS, WorldAccess, from_sql_int, to_sql_int};

/// The directory of blob files, beside the database file.
pub const BLOBS_DIR: &str = "blobs";

/// The longest blob accepted, in octets: `maxSizeUpload`. INVENTED, NOT
/// FROM SPEC (bead mimid-1wgh.14): RFC 8620 §2 leaves it to the server.
pub const MAX_BLOB_LEN: usize = 16 * 1024 * 1024;

/// The most octets of blobs one account may hold as configured.
/// INVENTED, NOT FROM SPEC (bead mimid-1wgh.14). The effective ceiling
/// is the smaller of this and the account's share of the free disk
/// space ([`Store::effective_blob_quota`]; bead mimid-hehk.306).
pub const MAX_ACCOUNT_BLOB_BYTES: u64 = 512 * 1024 * 1024;

/// The most blobs one account may hold. INVENTED, NOT FROM SPEC (bead
/// mimid-1wgh.14).
pub const MAX_ACCOUNT_BLOBS: u64 = 4096;

/// How long a blob is kept after upload, in seconds: 30 days. INVENTED,
/// NOT FROM SPEC (decision mimid-1wgh.67): long enough for a member who
/// is offline for weeks to fetch an attachment.
pub const DEFAULT_BLOB_LIFETIME_SECS: u64 = 30 * 24 * 3600;

/// The shortest lifetime a server may be set to, in seconds: RFC 8620
/// §6's "an unreferenced blob MUST NOT be deleted for at least 1 hour from
/// the time of upload".
pub const MIN_BLOB_LIFETIME_SECS: u64 = 3600;

/// The longest media type stored with a blob, in octets. INVENTED, NOT
/// FROM SPEC: RFC 6838 §4.2 caps a type and a subtype at 127 characters
/// each, but a `Content-Type` value may carry parameters too.
pub const MAX_MEDIA_TYPE_LEN: usize = 255;

/// The octets of a blob id before encoding.
const BLOB_ID_LEN: usize = 16;

/// The length of a blob id's unpadded base64url text: 128 bits need 22
/// six-bit characters.
const BLOB_ID_TEXT_LEN: usize = 22;

/// The start and end of a temporary file's name, around a blob id.
const TEMPORARY_PREFIX: &str = ".";
const TEMPORARY_SUFFIX: &str = ".tmp";

/// A blob id: 16 random octets as unpadded base64url (RFC 4648 §5), which
/// is an RFC 8620 §1.2 `Id`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlobId(String);

impl BlobId {
    /// Parses a blob id.
    ///
    /// # Errors
    ///
    /// Returns [`MalformedBlobId`] unless `text` is exactly 22 base64url
    /// characters without padding and with zero trailing bits, so each id
    /// has one accepted spelling.
    pub fn parse(text: &str) -> Result<Self, MalformedBlobId> {
        if text.len() != BLOB_ID_TEXT_LEN {
            return Err(MalformedBlobId);
        }
        match URL_SAFE_NO_PAD.decode(text) {
            Ok(bytes) if bytes.len() == BLOB_ID_LEN => Ok(Self(text.to_owned())),
            _ => Err(MalformedBlobId),
        }
    }

    /// A fresh id from the OS CSPRNG.
    fn random() -> Result<Self, StoreError> {
        let bytes = mimi_mls::label::random_array::<BLOB_ID_LEN>()
            .map_err(|source| StoreError::Random(source.into()))?;
        Ok(Self(URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// The id's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for BlobId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Text that is not a blob id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed blob id")]
pub struct MalformedBlobId;

/// The limits an upload is checked against.
///
/// The live stream lowers `max_bytes` to the account's share of the
/// free disk space when that is smaller
/// ([`Store::effective_blob_quota`]); a [`Store::insert_blob`] called
/// with a quota applies exactly that quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlobQuota {
    /// The longest blob, in octets.
    pub max_len: usize,
    /// The most octets one account may hold.
    pub max_bytes: u64,
    /// The most blobs one account may hold.
    pub max_count: u64,
}

impl BlobQuota {
    /// A quota with the given limits.
    #[must_use]
    pub fn new(max_len: usize, max_bytes: u64, max_count: u64) -> Self {
        Self {
            max_len,
            max_bytes,
            max_count,
        }
    }
}

impl Default for BlobQuota {
    /// [`MAX_BLOB_LEN`], [`MAX_ACCOUNT_BLOB_BYTES`] and
    /// [`MAX_ACCOUNT_BLOBS`].
    fn default() -> Self {
        Self::new(MAX_BLOB_LEN, MAX_ACCOUNT_BLOB_BYTES, MAX_ACCOUNT_BLOBS)
    }
}

/// A stored blob.
#[derive(Clone, PartialEq, Eq)]
pub struct Blob {
    /// The media type the upload named.
    pub media_type: String,
    /// The octets, as uploaded.
    pub bytes: Vec<u8>,
    /// Upload time, milliseconds since the UNIX epoch.
    pub created_at: u64,
}

impl std::fmt::Debug for Blob {
    /// Shows the length, not the octets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blob")
            .field("media_type", &self.media_type)
            .field("len", &self.bytes.len())
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// A blob's file, open for the asset server to stream
/// ([`Store::open_asset`]). The file stays readable even if the sweep
/// deletes it meanwhile.
#[derive(Debug)]
pub struct AssetFile {
    file: tokio::fs::File,
    len: u64,
}

impl AssetFile {
    /// The file's length in octets, when it was opened.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the file is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The open file, positioned at its start.
    #[must_use]
    pub fn into_file(self) -> tokio::fs::File {
        self.file
    }
}

/// Why an upload was not stored.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BlobError {
    /// The blob is longer than the quota's `max_len`.
    #[error("blob of {len} octets exceeds the limit")]
    TooLarge {
        /// The blob's length.
        len: usize,
    },
    /// The account's blobs would exceed its byte or count quota.
    #[error("account blob quota exceeded")]
    OverQuota,
    /// The media type is longer than [`MAX_MEDIA_TYPE_LEN`].
    #[error("media type too long")]
    MediaTypeTooLong,
    /// No account has this id.
    #[error("no such account")]
    NoSuchAccount,
    /// A database or file operation failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What one [`Store::expire_blobs`] deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ExpiredBlobs {
    /// The blob files deleted, with a row or without.
    pub count: u64,
    /// Their octets in all.
    pub octets: u64,
}

impl From<sqlx::Error> for BlobError {
    fn from(error: sqlx::Error) -> Self {
        Self::Store(error.into())
    }
}

/// An I/O error on `path`, as a [`StoreError`].
fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Creates the blobs directory beside the `database` file, mode 0700, if
/// it does not exist, and checks its mode as [`super::create_private`]
/// checks the database's: the directory's path.
pub(super) fn open_dir(database: &Path, world_access: WorldAccess) -> Result<PathBuf, StoreError> {
    let parent = database
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = parent.join(BLOBS_DIR);
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(io_error(&dir)(error)),
    }
    let metadata = std::fs::metadata(&dir).map_err(io_error(&dir))?;
    if !metadata.is_dir() {
        return Err(StoreError::NotADirectory { path: dir });
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & WORLD_ACCESS != 0 {
        if world_access == WorldAccess::Refuse {
            return Err(StoreError::InsecureBlobDirectory { path: dir, mode });
        }
        tracing::warn!(
            name: "store_blobs_world_access",
            path = %dir.display(),
            mode = format!("{mode:#o}"),
            "every user of this host can reach the uploaded attachments; opened because \
             allow_world_access_to_state is set"
        );
    } else if mode & GROUP_ACCESS != 0 {
        tracing::warn!(
            name: "store_blobs_group_access",
            path = %dir.display(),
            mode = format!("{mode:#o}"),
            fix = format!("chmod g-rwx {}", dir.display()),
            "the blobs directory's group can reach the uploaded attachments; opened anyway; \
             if anything else runs under that group, remove its access"
        );
    }
    Ok(dir)
}

/// `ms` milliseconds after the UNIX epoch.
fn system_time(ms: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(ms)
}

/// `time` in milliseconds after the UNIX epoch; 0 for an earlier time.
fn millis(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |since| {
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    })
}

/// What a file in the blobs directory is, by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    /// A blob's file: its id.
    Blob,
    /// A blob's file being written: `.<id>.tmp`.
    Temporary,
}

/// What the file named `name` is, if it is the sweep's to delete;
/// `None` for anything else, which the sweep leaves alone.
fn file_kind(name: &str) -> Option<FileKind> {
    if BlobId::parse(name).is_ok() {
        return Some(FileKind::Blob);
    }
    name.strip_prefix(TEMPORARY_PREFIX)
        .and_then(|rest| rest.strip_suffix(TEMPORARY_SUFFIX))
        .filter(|id| BlobId::parse(id).is_ok())
        .map(|_| FileKind::Temporary)
}

impl Store {
    /// The path of blob `blob_id`'s file. Built only from a parsed id,
    /// which has no `/` and no `.`.
    fn blob_path(&self, blob_id: &BlobId) -> PathBuf {
        self.blob_dir.join(blob_id.as_str())
    }

    /// Writes `bytes` as blob `blob_id`'s file with mtime `now_ms`: to a
    /// temporary file, flushed, renamed, and the directory flushed, so
    /// that afterwards the file survives a power loss whole.
    async fn write_blob_file(
        &self,
        blob_id: &BlobId,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let temporary = self
            .blob_dir
            .join(format!("{TEMPORARY_PREFIX}{blob_id}{TEMPORARY_SUFFIX}"));
        let path = self.blob_path(blob_id);
        let dir = self.blob_dir.to_path_buf();
        let written = async {
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
                .await?;
            file.write_all(bytes).await?;
            file.flush().await?;
            let file = file.into_std().await;
            let (temporary, path) = (temporary.clone(), path.clone());
            tokio::task::spawn_blocking(move || {
                file.set_modified(system_time(now_ms))?;
                file.sync_all()?;
                drop(file);
                std::fs::rename(&temporary, &path)?;
                std::fs::File::open(&dir)?.sync_all()
            })
            .await
            .map_err(std::io::Error::other)?
        }
        .await;
        if let Err(error) = written {
            let _ = tokio::fs::remove_file(&temporary).await;
            return Err(io_error(&path)(error));
        }
        Ok(())
    }

    /// Deletes the files of `blob_ids`, whose rows are gone. A file
    /// already gone is no error; any other failure is logged and left to
    /// the sweep.
    pub(super) async fn remove_blob_files(&self, blob_ids: &[String]) {
        for blob_id in blob_ids {
            let Ok(blob_id) = BlobId::parse(blob_id) else {
                continue;
            };
            let path = self.blob_path(&blob_id);
            match tokio::fs::remove_file(&path).await {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => tracing::warn!(
                    name: "blob_file_remove_failed",
                    path = %path.display(),
                    error = &error as &dyn std::error::Error,
                    "a deleted blob's file was not removed; the sweep removes it once expired"
                ),
            }
        }
    }

    /// Opens blob `blob_id`'s file, if its row exists (in `account_id`'s
    /// name when given) and its file does: the file, its length, and the
    /// row's media type and upload time.
    async fn open_blob_file(
        &self,
        account_id: Option<&str>,
        blob_id: &BlobId,
    ) -> Result<Option<(AssetFile, String, u64)>, StoreError> {
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT media_type, created_at FROM blob \
             WHERE blob_id = ?1 AND (?2 IS NULL OR account_id = ?2)",
        )
        .bind(blob_id.as_str())
        .bind(account_id)
        .fetch_optional(&self.reader)
        .await?;
        let Some((media_type, created_at)) = row else {
            return Ok(None);
        };
        let path = self.blob_path(blob_id);
        let file = match tokio::fs::File::open(&path).await {
            Ok(file) => file,
            // Expired, and the sweep has not reached the row yet.
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_error(&path)(error)),
        };
        let len = file.metadata().await.map_err(io_error(&path))?.len();
        Ok(Some((
            AssetFile { file, len },
            media_type,
            from_sql_int(created_at)?,
        )))
    }

    /// The account's blob usage: whether it exists, then its blob count
    /// and octets.
    async fn blob_usage<'e, E: sqlx::SqliteExecutor<'e>>(
        executor: E,
        account_id: &str,
    ) -> Result<(bool, u64, u64), StoreError> {
        let (exists, count, total): (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM account WHERE account_id = ?1), \
             (SELECT COUNT(*) FROM blob WHERE account_id = ?1), \
             (SELECT COALESCE(SUM(size), 0) FROM blob WHERE account_id = ?1)",
        )
        .bind(account_id)
        .fetch_one(executor)
        .await?;
        Ok((exists > 0, from_sql_int(count)?, from_sql_int(total)?))
    }

    /// `configured` with its byte ceiling lowered to the share of the
    /// free disk space one account had at the last
    /// [`Store::recheck_blob_quota`]: the smaller of the configured
    /// `max_bytes` and that share. `max_len` and `max_count` are the
    /// configured ones. Before any recheck the share is `u64::MAX`, so
    /// the configured ceiling is the whole quota.
    #[must_use]
    pub fn effective_blob_quota(&self, configured: BlobQuota) -> BlobQuota {
        let share = self.blob_byte_share.load(Ordering::Relaxed);
        BlobQuota::new(
            configured.max_len,
            configured.max_bytes.min(share),
            configured.max_count,
        )
    }

    /// Rechecks the share of the free disk space each account's blob
    /// byte quota may be: the free octets the store's free-space source
    /// reports, divided by the number of accounts, one when there are
    /// none (so there is no division by zero). Returns the share and
    /// stores it for [`Store::effective_blob_quota`].
    ///
    /// A free-space reading that fails counts as zero and logs
    /// `blob_free_space_unknown`: the quota fails closed, so no account
    /// adds blobs against a cap that cannot be worked out, until a
    /// later recheck reads it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the account count cannot be read
    /// and [`StoreError::OutOfRange`] if it is negative; the share then
    /// stays as it was.
    pub async fn recheck_blob_quota(&self) -> Result<u64, StoreError> {
        let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM account")
            .fetch_one(&self.reader)
            .await?;
        let accounts = from_sql_int(accounts)?.max(1);
        let free = match self.free_space.read() {
            Ok(free) => free,
            Err(error) => {
                tracing::warn!(
                    name: "blob_free_space_unknown",
                    error = &error as &dyn std::error::Error,
                    "free space not read; no blob byte quota until the next recheck"
                );
                0
            }
        };
        let share = free / accounts;
        self.blob_byte_share.store(share, Ordering::Relaxed);
        Ok(share)
    }

    /// Stores `bytes`, of media type `media_type`, as a new blob of
    /// `account_id` uploaded at `now_ms`, and returns its fresh id. The
    /// same bytes uploaded twice get two ids (RFC 8620 §6.1 allows either).
    /// The file is written before the row is inserted (see the module
    /// documentation).
    ///
    /// # Errors
    ///
    /// Returns [`BlobError::TooLarge`] if `bytes` is longer than
    /// `quota.max_len`, [`BlobError::MediaTypeTooLong`] if `media_type` is
    /// longer than [`MAX_MEDIA_TYPE_LEN`], [`BlobError::OverQuota`] if the
    /// account would then hold more than `quota.max_bytes` octets or
    /// `quota.max_count` blobs, [`BlobError::NoSuchAccount`] if the account
    /// does not exist, and [`BlobError::Store`] if the CSPRNG, a query or
    /// the file's write fails. On error no row is left, and the file is
    /// deleted or, if that fails too, left for the sweep.
    pub async fn insert_blob(
        &self,
        account_id: &str,
        media_type: &str,
        bytes: &[u8],
        now_ms: u64,
        quota: BlobQuota,
    ) -> Result<BlobId, BlobError> {
        if bytes.len() > quota.max_len {
            return Err(BlobError::TooLarge { len: bytes.len() });
        }
        if media_type.len() > MAX_MEDIA_TYPE_LEN {
            return Err(BlobError::MediaTypeTooLong);
        }
        let len = u64::try_from(bytes.len()).map_err(|_| StoreError::OutOfRange)?;
        let over = |count: u64, total: u64| {
            count >= quota.max_count || total.saturating_add(len) > quota.max_bytes
        };
        // A first check, before any file is written: an account that is
        // full or gone costs no disk write. The one that decides is in
        // the transaction below.
        let (exists, count, total) = Self::blob_usage(&self.reader, account_id).await?;
        if !exists {
            return Err(BlobError::NoSuchAccount);
        }
        if over(count, total) {
            return Err(BlobError::OverQuota);
        }
        let blob_id = BlobId::random()?;
        let created_at = to_sql_int(now_ms)?;
        self.write_blob_file(&blob_id, bytes, now_ms).await?;
        let inserted = self
            .insert_blob_row(account_id, media_type, &blob_id, len, created_at, over)
            .await;
        if inserted.is_err() {
            self.remove_blob_files(&[blob_id.as_str().to_owned()]).await;
        }
        inserted.map(|()| blob_id)
    }

    /// The transaction of [`Store::insert_blob`]: the quota check that
    /// decides, then the row.
    async fn insert_blob_row(
        &self,
        account_id: &str,
        media_type: &str,
        blob_id: &BlobId,
        len: u64,
        created_at: i64,
        over: impl Fn(u64, u64) -> bool,
    ) -> Result<(), BlobError> {
        let mut tx = self.pool.begin().await?;
        let (exists, count, total) = Self::blob_usage(&mut *tx, account_id).await?;
        if !exists {
            return Err(BlobError::NoSuchAccount);
        }
        if over(count, total) {
            return Err(BlobError::OverQuota);
        }
        let inserted = sqlx::query(
            "INSERT INTO blob (blob_id, account_id, media_type, size, created_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(blob_id.as_str())
        .bind(account_id)
        .bind(media_type)
        .bind(to_sql_int(len)?)
        .bind(created_at)
        .execute(&mut *tx)
        .await;
        match inserted {
            Ok(_) => {}
            Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => {
                return Err(BlobError::NoSuchAccount);
            }
            Err(error) => return Err(error.into()),
        }
        tx.commit().await?;
        Ok(())
    }

    /// The blob `blob_id` if `account_id` uploaded it: another account's
    /// blob is `None`, as is an unknown one (RFC 8620 §6.1: an
    /// unreferenced blob is the uploader's only), and one whose file is
    /// gone.
    ///
    /// No server path reads a blob by account or reads its media type;
    /// this is public for the integration tests, which check through it
    /// what an Upload stored (bead mimid-1wgh.177.1.32).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails,
    /// [`StoreError::Io`] if the file cannot be read, and
    /// [`StoreError::OutOfRange`] for a row the schema should have
    /// refused or a file over [`MAX_BLOB_LEN`].
    pub async fn blob(
        &self,
        account_id: &str,
        blob_id: &BlobId,
    ) -> Result<Option<Blob>, StoreError> {
        let Some((file, media_type, created_at)) =
            self.open_blob_file(Some(account_id), blob_id).await?
        else {
            return Ok(None);
        };
        Ok(Some(Blob {
            media_type,
            bytes: self.read_whole(blob_id, file).await?,
            created_at,
        }))
    }

    /// The octets of the blob `blob_id`, whoever uploaded it, read into
    /// memory: what `FetchAsset` and a hub's own proxyDownload answer
    /// with. `None` for an unknown or expired blob, or one whose file is
    /// gone.
    ///
    /// # Errors
    ///
    /// As [`Store::blob`].
    pub async fn asset(&self, blob_id: &BlobId) -> Result<Option<Vec<u8>>, StoreError> {
        let Some((file, _, _)) = self.open_blob_file(None, blob_id).await? else {
            return Ok(None);
        };
        Ok(Some(self.read_whole(blob_id, file).await?))
    }

    /// The file of the blob `blob_id`, whoever uploaded it, open to be
    /// streamed: what the asset server serves. `None` as for
    /// [`Store::asset`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails and
    /// [`StoreError::Io`] if the file cannot be opened.
    pub async fn open_asset(&self, blob_id: &BlobId) -> Result<Option<AssetFile>, StoreError> {
        Ok(self
            .open_blob_file(None, blob_id)
            .await?
            .map(|(file, _, _)| file))
    }

    /// Reads all of `file`, at most [`MAX_BLOB_LEN`] octets.
    async fn read_whole(&self, blob_id: &BlobId, file: AssetFile) -> Result<Vec<u8>, StoreError> {
        let len = usize::try_from(file.len)
            .ok()
            .filter(|len| *len <= MAX_BLOB_LEN)
            .ok_or(StoreError::OutOfRange)?;
        let mut bytes = Vec::with_capacity(len);
        file.file
            .take(MAX_BLOB_LEN as u64 + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(io_error(&self.blob_path(blob_id)))?;
        if bytes.len() > MAX_BLOB_LEN {
            return Err(StoreError::OutOfRange);
        }
        Ok(bytes)
    }
}

impl Store {
    /// Deletes every blob file, of any account, whose mtime is before
    /// `cutoff_ms` (milliseconds since the UNIX epoch), with a row or
    /// without, and every temporary file as old; then the rows whose file
    /// is gone. Says how many blob files it deleted and how many octets.
    /// Afterwards neither [`Store::blob`] nor [`Store::asset`] finds them,
    /// and they no longer count against their accounts' quotas.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if the directory cannot be listed or a
    /// file cannot be inspected or deleted, [`StoreError::OutOfRange`] if
    /// a row's count does not fit, and [`StoreError::Sqlx`] if a query
    /// fails. What was deleted before the error stays deleted, and the
    /// next sweep goes on from there.
    pub async fn expire_blobs(&self, cutoff_ms: u64) -> Result<ExpiredBlobs, StoreError> {
        let dir = self.blob_dir.to_path_buf();
        let expired = tokio::task::spawn_blocking(move || expire_files(&dir, cutoff_ms))
            .await
            .map_err(|error| io_error(&self.blob_dir)(std::io::Error::other(error)))??;

        // The rows whose file is gone: those just deleted, and any
        // removed by other means. A row is inserted only after its file
        // is written, so a row read here has had a file.
        let ids: Vec<String> = sqlx::query_scalar("SELECT blob_id FROM blob")
            .fetch_all(&self.reader)
            .await?;
        let dir = self.blob_dir.to_path_buf();
        let gone = tokio::task::spawn_blocking(move || {
            let mut gone = Vec::new();
            for id in ids {
                match std::fs::symlink_metadata(dir.join(&id)) {
                    Ok(_) => {}
                    Err(error) if error.kind() == ErrorKind::NotFound => gone.push(id),
                    Err(error) => return Err(io_error(&dir.join(&id))(error)),
                }
            }
            Ok(gone)
        })
        .await
        .map_err(|error| io_error(&self.blob_dir)(std::io::Error::other(error)))??;
        if !gone.is_empty() {
            let mut tx = self.pool.begin().await?;
            for id in &gone {
                sqlx::query("DELETE FROM blob WHERE blob_id = ?")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }
        Ok(expired)
    }
}

/// The file half of [`Store::expire_blobs`], blocking.
fn expire_files(dir: &Path, cutoff_ms: u64) -> Result<ExpiredBlobs, StoreError> {
    let mut expired = ExpiredBlobs::default();
    for entry in std::fs::read_dir(dir).map_err(io_error(dir))? {
        let entry = entry.map_err(io_error(dir))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(kind) = file_kind(name) else {
            continue;
        };
        let path = entry.path();
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(io_error(&path)(error)),
        };
        if !metadata.is_file() {
            continue;
        }
        let modified = metadata.modified().map_err(io_error(&path))?;
        if millis(modified) >= cutoff_ms {
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(io_error(&path)(error)),
        }
        if kind == FileKind::Blob {
            expired.count += 1;
            expired.octets = expired.octets.saturating_add(metadata.len());
        }
    }
    Ok(expired)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Domain;
    use std::os::unix::fs::PermissionsExt;

    const ALICE: &str = "mimi://a.example/u/alice";
    const BOB: &str = "mimi://a.example/u/bob";

    async fn open() -> (tempfile::TempDir, Store, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let domain = Domain::try_from("a.example".to_owned()).unwrap();
        let store = Store::open(&dir.path().join("mimid.sqlite"), &domain)
            .await
            .unwrap();
        let alice = store.create_account(&domain, ALICE, 1).await.unwrap();
        let bob = store.create_account(&domain, BOB, 2).await.unwrap();
        (dir, store, alice, bob)
    }

    #[test]
    fn blob_ids_have_one_spelling() {
        // 16 octets 0x00..0x0f, encoded by hand: 000000 000000 000100 ...
        let id = "AAECAwQFBgcICQoLDA0ODw";
        assert_eq!(BlobId::parse(id).unwrap().as_str(), id);
        for bad in [
            "",
            "AAECAwQFBgcICQoLDA0OD",    // 21 characters
            "AAECAwQFBgcICQoLDA0ODwA",  // 23
            "AAECAwQFBgcICQoLDA0ODx",   // nonzero trailing bits
            "AAECAwQFBgcICQoLDA0OD+",   // standard, not url-safe, alphabet
            "AAECAwQFBgcICQoLDA0OD/",   // ditto
            "AAECAwQFBgcICQoLDA0ODw==", // padding
            "AAECAwQFBgcICQoLDA0O\u{0}w",
        ] {
            assert_eq!(BlobId::parse(bad), Err(MalformedBlobId), "{bad:?}");
        }
        let fresh = BlobId::random().unwrap();
        assert_eq!(BlobId::parse(fresh.as_str()).unwrap(), fresh);
    }

    #[tokio::test]
    async fn a_blob_reads_back_for_its_owner_only() {
        let (_dir, store, alice, bob) = open().await;
        let bytes = b"\x00\xffciphertext".to_vec();
        let id = store
            .insert_blob(
                &alice,
                "application/octet-stream",
                &bytes,
                7,
                BlobQuota::default(),
            )
            .await
            .unwrap();
        let blob = store.blob(&alice, &id).await.unwrap().unwrap();
        assert_eq!(blob.bytes, bytes);
        assert_eq!(blob.media_type, "application/octet-stream");
        assert_eq!(blob.created_at, 7);
        // Another account sees nothing, as for an id never issued.
        assert_eq!(store.blob(&bob, &id).await.unwrap(), None);
        let never = BlobId::parse("AAECAwQFBgcICQoLDA0ODw").unwrap();
        assert_eq!(store.blob(&alice, &never).await.unwrap(), None);
        // The asset server serves it to anyone.
        assert_eq!(store.asset(&id).await.unwrap(), Some(bytes));
        assert_eq!(store.asset(&never).await.unwrap(), None);
    }

    #[tokio::test]
    async fn uploads_get_distinct_ids() {
        let (_dir, store, alice, _) = open().await;
        let quota = BlobQuota::default();
        let one = store
            .insert_blob(&alice, "a/b", b"x", 1, quota)
            .await
            .unwrap();
        let two = store
            .insert_blob(&alice, "a/b", b"x", 1, quota)
            .await
            .unwrap();
        assert_ne!(one, two);
    }

    #[tokio::test]
    async fn the_length_cap_holds_at_and_past_the_limit() {
        let (_dir, store, alice, _) = open().await;
        let quota = BlobQuota::new(8, 1000, 1000);
        store
            .insert_blob(&alice, "a/b", &[1; 8], 1, quota)
            .await
            .unwrap();
        assert!(matches!(
            store.insert_blob(&alice, "a/b", &[1; 9], 1, quota).await,
            Err(BlobError::TooLarge { len: 9 })
        ));
        // The default cap is MAX_BLOB_LEN.
        assert!(matches!(
            store
                .insert_blob(
                    &alice,
                    "a/b",
                    &vec![0; MAX_BLOB_LEN + 1],
                    1,
                    BlobQuota::default()
                )
                .await,
            Err(BlobError::TooLarge { .. })
        ));
        let long = "a/".to_owned() + &"b".repeat(MAX_MEDIA_TYPE_LEN - 1);
        assert!(matches!(
            store.insert_blob(&alice, &long, b"", 1, quota).await,
            Err(BlobError::MediaTypeTooLong)
        ));
    }

    #[tokio::test]
    async fn the_account_quota_counts_bytes_and_blobs_per_account() {
        let (_dir, store, alice, bob) = open().await;
        // Bytes: 10 in all.
        let quota = BlobQuota::new(10, 10, 100);
        store
            .insert_blob(&alice, "a/b", &[0; 6], 1, quota)
            .await
            .unwrap();
        store
            .insert_blob(&alice, "a/b", &[0; 4], 1, quota)
            .await
            .unwrap();
        assert!(matches!(
            store.insert_blob(&alice, "a/b", &[0; 1], 1, quota).await,
            Err(BlobError::OverQuota)
        ));
        // An empty blob still fits the byte quota.
        store
            .insert_blob(&alice, "a/b", b"", 1, quota)
            .await
            .unwrap();
        // Bob's quota is his own.
        store
            .insert_blob(&bob, "a/b", &[0; 10], 1, quota)
            .await
            .unwrap();

        // Count: 4 blobs, of which bob holds one.
        let quota = BlobQuota::new(10, 1000, 4);
        store.insert_blob(&bob, "a/b", b"", 1, quota).await.unwrap();
        store.insert_blob(&bob, "a/b", b"", 1, quota).await.unwrap();
        store.insert_blob(&bob, "a/b", b"", 1, quota).await.unwrap();
        assert!(matches!(
            store.insert_blob(&bob, "a/b", b"", 1, quota).await,
            Err(BlobError::OverQuota)
        ));
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blob WHERE account_id = ?")
            .bind(&bob)
            .fetch_one(&store.reader)
            .await
            .unwrap();
        assert_eq!(count, 4, "a refused upload writes nothing");
    }

    #[tokio::test]
    async fn expired_blobs_are_deleted_and_free_the_quota() {
        let (_dir, store, alice, bob) = open().await;
        let quota = BlobQuota::new(10, 10, 100);
        let old = store
            .insert_blob(&alice, "a/b", &[1; 6], 1000, quota)
            .await
            .unwrap();
        let at_cutoff = store
            .insert_blob(&alice, "a/b", &[2; 4], 2000, quota)
            .await
            .unwrap();
        let bobs = store
            .insert_blob(&bob, "a/b", &[3; 3], 1999, quota)
            .await
            .unwrap();
        // Alice is full.
        assert!(matches!(
            store.insert_blob(&alice, "a/b", &[0; 1], 2500, quota).await,
            Err(BlobError::OverQuota)
        ));

        // Strictly before the cutoff: alice's 6 octets and bob's 3.
        assert_eq!(
            store.expire_blobs(2000).await.unwrap(),
            ExpiredBlobs {
                count: 2,
                octets: 9
            }
        );
        assert_eq!(store.blob(&alice, &old).await.unwrap(), None);
        assert_eq!(store.asset(&old).await.unwrap(), None);
        assert_eq!(store.asset(&bobs).await.unwrap(), None);
        assert_eq!(
            store.asset(&at_cutoff).await.unwrap(),
            Some(vec![2; 4]),
            "a blob uploaded at the cutoff is kept"
        );
        // Alice's quota has room for 6 octets again.
        store
            .insert_blob(&alice, "a/b", &[0; 6], 2500, quota)
            .await
            .unwrap();
        // Nothing left to delete.
        assert_eq!(
            store.expire_blobs(2000).await.unwrap(),
            ExpiredBlobs::default()
        );
    }

    #[tokio::test]
    async fn an_unknown_account_cannot_upload() {
        let (_dir, store, _, _) = open().await;
        assert!(matches!(
            store
                .insert_blob(
                    "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                    "a/b",
                    b"x",
                    1,
                    BlobQuota::default()
                )
                .await,
            Err(BlobError::NoSuchAccount)
        ));
    }

    /// Bead mimid-1wgh.177.1.12: deleting a user who has uploaded a blob.
    /// `blob.account_id` references `jmap_account` and the store opens
    /// every connection with `foreign_keys = ON`, so before the fix the
    /// account's delete failed on the constraint and `delete-user`
    /// answered 500 for any user with an attachment.
    #[tokio::test]
    async fn deleting_an_account_deletes_its_blobs_and_no_one_elses() {
        let (_dir, store, alice, bob) = open().await;
        let quota = BlobQuota::default();
        let one = store
            .insert_blob(&alice, "a/b", &[1; 3], 1, quota)
            .await
            .unwrap();
        let two = store
            .insert_blob(&alice, "a/b", &[2; 5], 1, quota)
            .await
            .unwrap();
        let bobs = store
            .insert_blob(&bob, "a/b", &[3; 7], 1, quota)
            .await
            .unwrap();

        let gone = store.delete_account(ALICE).await.unwrap().unwrap();
        assert_eq!(gone.blobs, 2);
        assert_eq!(gone.blob_octets, 8);
        assert_eq!(store.asset(&one).await.unwrap(), None);
        assert_eq!(store.asset(&two).await.unwrap(), None);
        // Bob's upload is his, and stays.
        assert_eq!(store.asset(&bobs).await.unwrap(), Some(vec![3; 7]));
        // Their files went after the rows; bob's is still there.
        assert_eq!(files(&store), [bobs.as_str().to_owned()]);
    }

    /// The names in the blobs directory, sorted.
    fn files(store: &Store) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&*store.blob_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// The mtime of `path`, in milliseconds since the epoch.
    fn mtime_ms(path: &Path) -> u64 {
        millis(std::fs::metadata(path).unwrap().modified().unwrap())
    }

    /// Sets the mtime of `path` to `ms` milliseconds since the epoch.
    fn set_mtime_ms(path: &Path, ms: u64) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(system_time(ms))
            .unwrap();
    }

    #[tokio::test]
    async fn a_blob_is_a_file_named_by_its_id_beside_the_database() {
        let (dir, store, alice, _) = open().await;
        let id = store
            .insert_blob(&alice, "a/b", b"octets", 1234, BlobQuota::default())
            .await
            .unwrap();
        let path = dir.path().join(BLOBS_DIR).join(id.as_str());
        assert_eq!(std::fs::read(&path).unwrap(), b"octets");
        // Its mtime is the upload time, which expiry goes by.
        assert_eq!(mtime_ms(&path), 1234);
        // No temporary file is left, and the row has the size, not the
        // octets.
        assert_eq!(files(&store), [id.as_str().to_owned()]);
        let (size,): (i64,) = sqlx::query_as("SELECT size FROM blob WHERE blob_id = ?")
            .bind(id.as_str())
            .fetch_one(&store.reader)
            .await
            .unwrap();
        assert_eq!(size, 6);
        let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info('blob')")
            .fetch_all(&store.reader)
            .await
            .unwrap();
        assert!(!columns.iter().any(|name| name == "bytes"), "{columns:?}");
    }

    #[tokio::test]
    async fn the_directory_is_0700_and_files_0600() {
        let (dir, store, alice, _) = open().await;
        let id = store
            .insert_blob(&alice, "a/b", b"x", 1, BlobQuota::default())
            .await
            .unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let blobs = dir.path().join(BLOBS_DIR);
        assert_eq!(mode(&blobs), 0o700);
        assert_eq!(mode(&blobs.join(id.as_str())), 0o600);
    }

    #[tokio::test]
    async fn a_blobs_directory_others_can_reach_is_refused_unless_allowed() {
        let domain = Domain::try_from("a.example".to_owned()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("mimid.sqlite");
        let blobs = dir.path().join(BLOBS_DIR);
        std::fs::create_dir(&blobs).unwrap();
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            Store::open(&database, &domain).await,
            Err(StoreError::InsecureBlobDirectory { mode: 0o755, .. })
        ));
        Store::open_with_access(&database, &domain, WorldAccess::Allow)
            .await
            .unwrap()
            .close()
            .await;
        // Group access only warns.
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o750)).unwrap();
        Store::open(&database, &domain).await.unwrap().close().await;
        // A file where the directory goes is refused.
        std::fs::remove_dir(&blobs).unwrap();
        std::fs::write(&blobs, b"").unwrap();
        assert!(matches!(
            Store::open(&database, &domain).await,
            Err(StoreError::NotADirectory { .. })
        ));
    }

    /// A crash after the file is written and before its row is inserted
    /// leaves a file no row names: simulated by writing the file alone.
    /// Nothing serves it, and the sweep deletes it once it is a lifetime
    /// old, as it does a leftover temporary file; a file that is neither
    /// is left alone.
    #[tokio::test]
    async fn a_file_without_a_row_is_not_served_and_expires() {
        let (_dir, store, _, _) = open().await;
        let orphan = BlobId::random().unwrap();
        store.write_blob_file(&orphan, b"lost", 5000).await.unwrap();
        let temporary = store.blob_dir.join(format!(".{orphan}.tmp"));
        std::fs::write(&temporary, b"half").unwrap();
        set_mtime_ms(&temporary, 5000);
        let foreign = store.blob_dir.join("README");
        std::fs::write(&foreign, b"not a blob").unwrap();
        set_mtime_ms(&foreign, 1);

        assert_eq!(store.asset(&orphan).await.unwrap(), None);
        assert!(store.open_asset(&orphan).await.unwrap().is_none());
        // At its mtime: kept.
        assert_eq!(
            store.expire_blobs(5000).await.unwrap(),
            ExpiredBlobs::default()
        );
        assert_eq!(files(&store).len(), 3);
        // Past it: the blob file and the temporary file go.
        assert_eq!(
            store.expire_blobs(5001).await.unwrap(),
            ExpiredBlobs {
                count: 1,
                octets: 4
            }
        );
        assert_eq!(files(&store), ["README".to_owned()]);
    }

    /// Expiry goes by the file's mtime, not the row's `created_at`: the
    /// mtime is set by hand here, never waited for.
    #[tokio::test]
    async fn expiry_goes_by_the_files_mtime() {
        let (_dir, store, alice, _) = open().await;
        let quota = BlobQuota::default();
        let later = store
            .insert_blob(&alice, "a/b", b"later", 1000, quota)
            .await
            .unwrap();
        let sooner = store
            .insert_blob(&alice, "a/b", b"sooner", 9000, quota)
            .await
            .unwrap();
        set_mtime_ms(&store.blob_path(&later), 9000);
        set_mtime_ms(&store.blob_path(&sooner), 1000);
        assert_eq!(
            store.expire_blobs(2000).await.unwrap(),
            ExpiredBlobs {
                count: 1,
                octets: 6
            }
        );
        assert_eq!(store.asset(&sooner).await.unwrap(), None);
        assert_eq!(store.asset(&later).await.unwrap(), Some(b"later".to_vec()));
        let rows: Vec<String> = sqlx::query_scalar("SELECT blob_id FROM blob")
            .fetch_all(&store.reader)
            .await
            .unwrap();
        assert_eq!(
            rows,
            [later.as_str().to_owned()],
            "the expired row went too"
        );
    }

    /// A row whose file is gone finds nothing (the asset server's 404,
    /// not an error), counts against the quota until the next sweep, and
    /// the sweep deletes it.
    #[tokio::test]
    async fn a_row_whose_file_is_gone_finds_nothing_and_is_swept() {
        let (_dir, store, alice, _) = open().await;
        let quota = BlobQuota::new(10, 10, 100);
        let id = store
            .insert_blob(&alice, "a/b", &[1; 10], 1000, quota)
            .await
            .unwrap();
        std::fs::remove_file(store.blob_path(&id)).unwrap();
        assert_eq!(store.blob(&alice, &id).await.unwrap(), None);
        assert_eq!(store.asset(&id).await.unwrap(), None);
        assert!(store.open_asset(&id).await.unwrap().is_none());
        assert!(matches!(
            store.insert_blob(&alice, "a/b", &[1; 1], 1000, quota).await,
            Err(BlobError::OverQuota)
        ));
        // No file expired, but the row went with its file.
        assert_eq!(
            store.expire_blobs(0).await.unwrap(),
            ExpiredBlobs::default()
        );
        store
            .insert_blob(&alice, "a/b", &[1; 10], 1000, quota)
            .await
            .unwrap();
    }

    /// A refused upload, whatever the reason, leaves no file: only the
    /// stored blob is in the directory.
    #[tokio::test]
    async fn a_refused_upload_leaves_no_file() {
        let (_dir, store, alice, _) = open().await;
        let quota = BlobQuota::new(4, 4, 2);
        let one = store
            .insert_blob(&alice, "a/b", &[1; 4], 1, quota)
            .await
            .unwrap();
        assert!(matches!(
            store.insert_blob(&alice, "a/b", &[1; 5], 1, quota).await,
            Err(BlobError::TooLarge { len: 5 })
        ));
        assert!(matches!(
            store.insert_blob(&alice, "a/b", &[1; 1], 1, quota).await,
            Err(BlobError::OverQuota)
        ));
        assert!(matches!(
            store
                .insert_blob("01ARZ3NDEKTSV4RRFFQ69G5FAV", "a/b", b"x", 1, quota)
                .await,
            Err(BlobError::NoSuchAccount)
        ));
        assert_eq!(files(&store), [one.as_str().to_owned()]);
    }

    /// The check that decides is in the transaction, after the file is
    /// written: an upload that passes the first check and fails that one
    /// (another upload filled the quota between them) inserts no row, so
    /// its file is never served. The race is stood in for by a check that
    /// always fails.
    #[tokio::test]
    async fn the_quota_check_in_the_transaction_writes_no_row() {
        let (_dir, store, alice, _) = open().await;
        let id = BlobId::random().unwrap();
        store.write_blob_file(&id, b"xy", 1).await.unwrap();
        let refused = store
            .insert_blob_row(&alice, "a/b", &id, 2, 1, |_, _| true)
            .await;
        assert!(matches!(refused, Err(BlobError::OverQuota)));
        assert_eq!(store.asset(&id).await.unwrap(), None);
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blob")
            .fetch_one(&store.reader)
            .await
            .unwrap();
        assert_eq!(rows, 0);
    }

    /// No id the asset server can be asked for names a path outside the
    /// blobs directory: everything but 22 base64url characters is refused
    /// before a path is built.
    #[test]
    fn hostile_ids_never_become_paths() {
        for hostile in [
            "..",
            "../mimid.sqlite",
            "../../../../../etc/passwd",
            "......................",
            "..AAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAA/.",
            "/AAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAA\\A",
            "AAAAAAAAAAAAAAAAAAAAA\u{0}",
            "AAAAAAAAAAAAAAAAAAA\u{202e}",
            "%2e%2e%2fmimid.sqlite%2",
        ] {
            assert_eq!(BlobId::parse(hostile), Err(MalformedBlobId), "{hostile:?}");
        }
        for _ in 0..64 {
            let id = BlobId::random().unwrap();
            assert!(
                id.as_str()
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "{id}"
            );
        }
        // A temporary file's name is not a blob id, so no request reads
        // one.
        assert_eq!(
            file_kind(".AAECAwQFBgcICQoLDA0ODw.tmp"),
            Some(FileKind::Temporary)
        );
        assert_eq!(file_kind("AAECAwQFBgcICQoLDA0ODw"), Some(FileKind::Blob));
        assert_eq!(file_kind(".x.tmp"), None);
        assert_eq!(file_kind("mimid.sqlite"), None);
    }
}
