//! Deleting a user from the agent's database and blob store: the last
//! step of `mimid-agent <config> users remove` (docs/design/
//! multi-user-agent.md §6.1; bead mimid-vc8m.7.3). INVENTED, NOT FROM
//! SPEC.
//!
//! The blob files go first and the rows after, in one transaction
//! ([`mimid_agent_core::users::remove_at`]), so a failure between them
//! leaves the rows that name the files and a second call finishes; the
//! files gone by then are skipped.
//!
//! # Limitations
//!
//! - An upload no record names yet is not in `blob_refs`, so a removed
//!   user's unreferenced upload files stay until an upload needs their
//!   room ([`crate::blobs`]). Their `uploads` rows go with the user's
//!   other rows (bead mimid-hehk.323).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use mimid_agent_core::{AgentError, Tenant};
use rusqlite::{Connection, OpenFlags};

use crate::blobs::{BlobError, BlobStore};

/// Why [`delete_user`] failed. Nothing of the rows is deleted then.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RemoveError {
    /// The user's blob references could not be read.
    #[error("{}: reading which blobs the user's records name", path.display())]
    Sqlite {
        /// The database.
        path: PathBuf,
        /// What SQLite said.
        #[source]
        source: rusqlite::Error,
    },
    /// A blob file could not be deleted.
    #[error(transparent)]
    Blob(#[from] BlobError),
    /// The rows could not be deleted.
    #[error(transparent)]
    Agent(#[from] AgentError),
}

/// Deletes the blob files that `tenant`'s records alone name, then every
/// row of `tenant`'s in `database`. A blob another user's records name is
/// kept, and so is one stored or touched after `stored_by`, which another
/// user's store may hold in a message it has not saved yet. Returns how
/// many were kept for that second reason: no record names them once this
/// returns, and the blob store's quota deletes them when an upload needs
/// the room.
///
/// The caller has closed the user's agent and store, holds
/// [`mimid_agent_core::StateLock::take_removal`], and passes as
/// `stored_by` the time now when no daemon runs, else one earlier than any
/// save that could be under way. Takes a turn of the write gate as
/// [`mimid_agent_core::users::add_at`] does.
///
/// # Errors
///
/// [`RemoveError`], an enabled user among them.
///
/// # Panics
///
/// As [`mimid_agent_core::write_gate::WriteGate::enter`], which it
/// reaches: with debug assertions it aborts the process when called
/// without a turn on a thread that drives async tasks. Call it outside
/// async code, or inside
/// [`mimid_agent_core::write_gate::WriteGate::with_turn`].
pub fn delete_user(
    database: &Path,
    tenant: &Tenant,
    blobs: &BlobStore,
    stored_by: SystemTime,
) -> Result<usize, RemoveError> {
    let mut kept = 0;
    for hash in only_named_by(database, tenant).map_err(|source| RemoveError::Sqlite {
        path: database.to_owned(),
        source,
    })? {
        let id = format!("{}{hash}", crate::db::BLOB_ID_PREFIX);
        if !blobs.delete_if_unreferenced(&id, &BTreeSet::new(), stored_by)?
            && blobs.info(&id)?.is_some()
        {
            kept += 1;
        }
    }
    mimid_agent_core::users::remove_at(database, tenant)?;
    Ok(kept)
}

/// The hashes `tenant`'s `blob_refs` rows name and no other user's do;
/// none in a database no store has been opened on.
fn only_named_by(database: &Path, tenant: &Tenant) -> rusqlite::Result<Vec<String>> {
    let connection = Connection::open_with_flags(
        database,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(mimid_agent_core::write_gate::BUSY_TIMEOUT)?;
    let exists: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'blob_refs')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(Vec::new());
    }
    connection
        .prepare(
            "SELECT hash FROM blob_refs WHERE user_id = ?1
             AND hash NOT IN (SELECT hash FROM blob_refs WHERE user_id != ?1)",
        )?
        .query_map([tenant.user_id()], |row| row.get(0))?
        .collect()
}
