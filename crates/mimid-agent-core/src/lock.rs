//! The state directory's lock (docs/design/agent-frontends.md §10;
//! decision PQ2): only one agent at a time, in any process, has `mimid.sqlite`
//! open. Two agents on one directory would each hold the MLS groups in
//! memory and diverge: one advances a group and deletes the old epoch's
//! secrets while the other still sends under it (§10). SQLite's own
//! locking keeps the file whole, not the MLS state.
//!
//! The lock is an exclusive advisory lock on `<state_dir>/lock`
//! ([`LOCK_FILE`]), made 0600 if missing and never deleted, its mode held
//! to [`crate::file_mode::check`] as the database's is, taken without
//! waiting ([`std::fs::File::try_lock`]: `flock(2)` on Unix). A lock
//! belongs to the open file description, so two agents in one process
//! exclude each other too. After taking it, the path must still name the
//! file locked (same device and inode); if it was replaced in between, the
//! lock is taken again on the new file. A symbolic link at the path never
//! names the file locked (its own inode is compared), so it is refused.
//!
//! [`crate::Agent::open`] takes it before the database is opened, and
//! holds it as long as the agent and every [`crate::Agent::state_lock`]
//! clone. The admin tool takes it the same way for a write of its own
//! (`mimid-agent-store`'s `edit`, bead mimid-1wgh.172.2): a write
//! underneath a running daemon would be overwritten at the next sync,
//! and two writers of one directory are what this lock is for. Taking over an account from another
//! process (a handshake that asks the holder to let go) is the
//! embedder's: this module only refuses.
//!
//! Taking over a directory from another process -- a handshake that asks
//! the holder to let go -- was designed for a libpurple plugin that was
//! dropped (purple-mimi.md §6.3) and is not built: this module only
//! refuses.
//!
//! A holder that has finished with the directory but cannot be sure every
//! clone of the handle is gone calls [`StateLock::release`], which drops
//! the lock through a shared reference, so the directory can be opened
//! again at once instead of when the last clone happens to drop.
//!
//! # Removing one user beside a running agent
//!
//! `mimid-agent <config> users remove` (docs/design/multi-user-agent.md
//! §6.1; bead mimid-vc8m.7.3) opens one disabled user's agent in a process
//! of its own while the daemon, which holds [`LOCK_FILE`], runs the
//! others. What keeps that user's MLS state with one owner is a second
//! lock file, [`REMOVAL_LOCK_FILE`], taken the same way
//! ([`StateLock::take_removal`]):
//!
//! - a removal holds it from before it disables the user until the user's
//!   rows are gone;
//! - whoever enables a user holds it from before the row is changed, so a
//!   user is never enabled while a removal is under way;
//! - the daemon of the users table runs enabled users only, so it starts
//!   and runs beside a removal ([`StateLock::take_dir`]);
//! - whatever takes the directory as one owner of everything in it
//!   ([`StateLock::acquire`]: the agent of one configured user, `danger`)
//!   is refused while the file is held.
//!
//! [`crate::Agent::open_for_held`] under the removal's lock opens a
//! disabled user's agent only.
//!
//! # Limitations
//!
//! - One removal, or one enable, at a time per state directory, whichever
//!   users they are of.
//! - Advisory: a program that opens `mimid.sqlite` without taking the lock
//!   (the `sqlite3` CLI, `mimid-agent app-password` on its own tables) is
//!   not stopped. `mimid-agent danger ...` does take it, and
//!   `mimid-agent dump ...` reads without it, which a write-ahead log
//!   makes safe: a reader sees the last committed state.
//! - Not for network file systems, where `flock` may be emulated or
//!   missing.
//! - A lock file deleted or replaced while held leaves the holder locking
//!   a file no longer at the path, so a second agent could lock the new
//!   one; [`StateLock::intact`] tells the holder, which should stop.
//! - The file's content is unused and the lock names no holder: a
//!   refused agent is told only that the directory is in use, never by
//!   which process (Mark 2026-11-22, decision mimid-1wgh.90).
//! - [`StateLock::release`] is taken on the caller's word that it has
//!   stopped. Nothing stops a clone of the handle being used afterwards,
//!   and a write through one then happens with no lock held.

use std::fs::{File, OpenOptions, TryLockError};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::AgentError;
use crate::file_mode::WorldAccess;

/// The lock file in the state directory.
pub const LOCK_FILE: &str = "lock";

/// The lock file of a user's removal, in the state directory beside
/// [`LOCK_FILE`] (module documentation). INVENTED, NOT FROM SPEC.
pub const REMOVAL_LOCK_FILE: &str = "lock.remove";

/// How many times the lock is taken again when the file at the path was
/// replaced between opening and locking. INVENTED, NOT FROM SPEC.
const LOCK_ATTEMPTS: usize = 3;

/// The held lock of one state directory ([`LOCK_FILE`], or
/// [`REMOVAL_LOCK_FILE`] from [`StateLock::take_removal`]). Dropping it
/// releases the lock,
/// and so does [`StateLock::release`], for a holder that cannot wait for
/// the last clone of it to drop.
#[derive(Debug)]
pub struct StateLock {
    file: File,
    path: PathBuf,
}

impl StateLock {
    /// As [`StateLock::acquire_with_access`], refusing a lock file that
    /// others can reach ([`WorldAccess::Refuse`]).
    ///
    /// # Errors
    ///
    /// As [`StateLock::acquire_with_access`].
    pub fn acquire(dir: &Path) -> Result<Self, AgentError> {
        Self::acquire_with_access(dir, WorldAccess::Refuse)
    }

    /// Makes state directory `dir` (mode 0700) if missing and takes its
    /// lock, for a caller that opens several agents in it, each with
    /// [`crate::Agent::open_for_held`] (docs/design/multi-user-agent.md
    /// §5; bead mimid-vc8m.6): one lock for the process, whatever the
    /// number of users. Not refused while a user is being removed: the
    /// caller opens enabled users only, and holds
    /// [`StateLock::take_removal`] while it enables one.
    ///
    /// # Errors
    ///
    /// [`AgentError::Locked`] if another agent holds it, and
    /// [`AgentError::State`] as [`StateLock::acquire_with_access`], or if
    /// the directory cannot be made or is reachable by others.
    pub fn take_dir(dir: &Path, world_access: WorldAccess) -> Result<Self, AgentError> {
        crate::state::make_private_dir(dir, world_access)?;
        Self::take_file(dir, LOCK_FILE, world_access)
    }

    /// Takes [`REMOVAL_LOCK_FILE`] of state directory `dir`, made if
    /// missing: the right to open a disabled user's agent beside a daemon
    /// ([`crate::Agent::open_for_held`]), and to enable one (module
    /// documentation; bead mimid-vc8m.7.3). It says nothing about
    /// [`LOCK_FILE`].
    ///
    /// # Errors
    ///
    /// As [`StateLock::take_dir`]: [`AgentError::Locked`], naming the
    /// file, if a removal or an enable is under way.
    pub fn take_removal(dir: &Path, world_access: WorldAccess) -> Result<Self, AgentError> {
        crate::state::make_private_dir(dir, world_access)?;
        Self::take_file(dir, REMOVAL_LOCK_FILE, world_access)
    }

    /// Takes the lock of state directory `dir`, which exists. The lock
    /// file's mode is held to [`crate::file_mode::check`] under
    /// `world_access`: a group that can reach it is a warning. The holder
    /// owns every user's rows, so it is refused while a user is being
    /// removed, or enabled, beside a daemon ([`StateLock::take_removal`]).
    ///
    /// # Errors
    ///
    /// [`AgentError::Locked`] if another agent holds it or
    /// [`REMOVAL_LOCK_FILE`], and
    /// [`AgentError::State`] if the file cannot be made, opened or locked,
    /// is reachable by others (unless `world_access` allows it), or keeps
    /// being replaced.
    pub fn acquire_with_access(dir: &Path, world_access: WorldAccess) -> Result<Self, AgentError> {
        let lock = Self::take_file(dir, LOCK_FILE, world_access)?;
        // After the lock above, never before: a removal takes its own
        // first and then this one, or asks the daemon holding this one,
        // so either it is seen here or it finds this lock held.
        if dir.join(REMOVAL_LOCK_FILE).exists() {
            drop(Self::take_file(dir, REMOVAL_LOCK_FILE, world_access)?);
        }
        Ok(lock)
    }

    /// Takes the lock file `name` of `dir`, made if missing.
    fn take_file(dir: &Path, name: &str, world_access: WorldAccess) -> Result<Self, AgentError> {
        let path = dir.join(name);
        let io = |what: &str, source: std::io::Error| AgentError::State {
            path: path.clone(),
            detail: format!("cannot {what} the state lock"),
            source: Some(source),
        };
        for _ in 0..LOCK_ATTEMPTS {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)
                .map_err(|e| io("open", e))?;
            let mode = file.metadata().map_err(|e| io("inspect", e))?.mode();
            crate::file_mode::check(&path, mode, world_access)?;
            match file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => return Err(AgentError::Locked { path }),
                Err(TryLockError::Error(e)) => return Err(io("take", e)),
            }
            let lock = Self {
                file,
                path: path.clone(),
            };
            if lock.intact() {
                return Ok(lock);
            }
            tracing::debug!("the state lock file was replaced while it was being locked");
        }
        Err(AgentError::State {
            path,
            detail: "the state lock file keeps being replaced".to_owned(),
            source: None,
        })
    }

    /// Releases the lock now, through a shared reference, leaving the
    /// file in place. Later calls do nothing, and dropping the lock
    /// afterwards is harmless.
    ///
    /// This exists because the lock is held behind an
    /// [`std::sync::Arc`] ([`crate::Agent::state_lock`]), so dropping it
    /// means dropping the last clone, and a holder that has stopped
    /// cannot always tell when that happens: a clone can sit in a task
    /// that is being torn down, outliving the stop by a moment (bead
    /// mimid-036n). Releasing makes the lock free when the holder says
    /// it is finished rather than when the last clone drops, which is
    /// what an embedder stopping one agent and opening the directory
    /// with another needs.
    ///
    /// The caller promises it has stopped: every loop of its own has
    /// ended, so no clone can begin work on the database again. A write
    /// through a clone after this would be a write with no lock held,
    /// which is what the lock exists to prevent, so release only when
    /// nothing can still write.
    pub fn release(&self) {
        // `flock(2)` with `LOCK_UN`: unlocking an unlocked open file
        // description succeeds, so this needs no state of its own. A
        // failure leaves the lock held, which is the safe side.
        if let Err(error) = self.file.unlock() {
            tracing::warn!(
                name: "agent_state_lock_not_released",
                path = %self.path.display(),
                error = &error as &dyn std::error::Error,
                "the state lock could not be released; it is freed when the holder exits"
            );
        }
    }

    /// Whether `<state_dir>/lock` is still the file this lock holds: same
    /// device and inode. `false` once it was deleted or replaced, when a
    /// second agent could take a lock of its own (docs/design/
    /// agent-frontends.md §10); the holder should then stop at once.
    #[must_use]
    pub fn intact(&self) -> bool {
        match (self.file.metadata(), std::fs::symlink_metadata(&self.path)) {
            (Ok(held), Ok(named)) => held.dev() == named.dev() && held.ino() == named.ino(),
            _ => false,
        }
    }

    /// The lock file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        dir
    }

    #[test]
    fn a_second_lock_is_refused_until_the_first_is_dropped() {
        let dir = private_dir();
        let first = StateLock::acquire(dir.path()).unwrap();
        assert!(first.intact());
        match StateLock::acquire(dir.path()) {
            Err(AgentError::Locked { path }) => assert_eq!(path, dir.path().join(LOCK_FILE)),
            other => panic!("{other:?}"),
        }
        drop(first);
        let again = StateLock::acquire(dir.path()).unwrap();
        assert!(dir.path().join(LOCK_FILE).exists(), "never deleted");
        drop(again);
        assert!(dir.path().join(LOCK_FILE).exists(), "never deleted");
    }

    /// The module documentation's rules for [`REMOVAL_LOCK_FILE`]: a
    /// removal runs beside the daemon of the users table, in either
    /// order; a second removal (or an enable) and the owner of the whole
    /// directory are refused until it ends.
    #[test]
    fn a_removal_runs_beside_the_table_daemon_and_excludes_the_rest() {
        let dir = private_dir();
        let access = WorldAccess::Refuse;
        let daemon = StateLock::take_dir(dir.path(), access).unwrap();
        let removal = StateLock::take_removal(dir.path(), access).unwrap();
        let removal_path = dir.path().join(REMOVAL_LOCK_FILE);
        let held = |refused: Result<StateLock, AgentError>| match refused {
            Err(AgentError::Locked { path }) => assert_eq!(path, removal_path),
            other => panic!("{other:?}"),
        };
        held(StateLock::take_removal(dir.path(), access));
        drop(daemon);
        // The daemon restarts; the one owner of everything does not start,
        // and leaves the state lock free.
        drop(StateLock::take_dir(dir.path(), access).unwrap());
        held(StateLock::acquire(dir.path()));
        drop(StateLock::take_dir(dir.path(), access).unwrap());
        drop(removal);
        drop(StateLock::acquire(dir.path()).unwrap());
    }

    #[test]
    fn the_lock_file_is_private() {
        let dir = private_dir();
        drop(StateLock::acquire(dir.path()).unwrap());
        let mode = std::fs::metadata(dir.path().join(LOCK_FILE))
            .unwrap()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::set_permissions(
            dir.path().join(LOCK_FILE),
            std::os::unix::fs::PermissionsExt::from_mode(0o644),
        )
        .unwrap();
        let path = dir.path().join(LOCK_FILE);
        let refused = StateLock::acquire(dir.path()).unwrap_err();
        assert!(
            matches!(&refused, AgentError::State { path: p, detail, .. }
                if *p == path
                    && detail.contains("0o644")
                    && detail.contains(&format!("chmod o-rwx {}", path.display()))),
            "{refused:?}"
        );
    }

    /// Bead mimid-ed63: a lock file its group can reach is taken, with a
    /// warning; one others can reach is taken only with the override.
    #[test]
    fn a_group_readable_lock_file_is_taken_with_a_warning() {
        let dir = private_dir();
        let path = dir.path().join(LOCK_FILE);
        drop(StateLock::acquire(dir.path()).unwrap());
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o660))
            .unwrap();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            drop(StateLock::acquire(dir.path()).unwrap());
        });
        assert_eq!(captured.len(), 1, "{captured:?}");
        assert_eq!(captured[0]["event"], "agent_state_group_access");
        assert_eq!(captured[0]["fields"]["path"], path.display().to_string());
        assert_eq!(captured[0]["fields"]["mode"], "0o660");

        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o666))
            .unwrap();
        assert!(StateLock::acquire(dir.path()).is_err());
        let held = StateLock::acquire_with_access(dir.path(), WorldAccess::Allow).unwrap();
        assert!(held.intact());
    }

    /// §6.5: deleting or replacing the file under the holder is seen, and
    /// a newcomer then gets a lock of its own, which is why the holder
    /// must stop.
    #[test]
    fn a_replaced_lock_file_is_noticed() {
        let dir = private_dir();
        let held = StateLock::acquire(dir.path()).unwrap();
        std::fs::remove_file(dir.path().join(LOCK_FILE)).unwrap();
        assert!(!held.intact(), "deleted");
        let newcomer = StateLock::acquire(dir.path()).unwrap();
        assert!(newcomer.intact());
        assert!(!held.intact(), "replaced");
    }

    /// Bead mimid-036n: a holder behind an `Arc` frees the directory when
    /// it says it is finished, not when the last clone drops.
    #[test]
    fn releasing_frees_the_lock_while_a_clone_is_still_alive() {
        let dir = private_dir();
        let held = std::sync::Arc::new(StateLock::acquire(dir.path()).unwrap());
        let clone = std::sync::Arc::clone(&held);
        assert!(matches!(
            StateLock::acquire(dir.path()),
            Err(AgentError::Locked { .. })
        ));
        clone.release();
        let newcomer = StateLock::acquire(dir.path()).unwrap();
        assert!(newcomer.intact());
        assert!(dir.path().join(LOCK_FILE).exists(), "never deleted");
        // Releasing again, and dropping afterwards, do not disturb the
        // newcomer's lock: each is on its own open file description.
        clone.release();
        drop(clone);
        drop(held);
        assert!(newcomer.intact());
        assert!(matches!(
            StateLock::acquire(dir.path()),
            Err(AgentError::Locked { .. })
        ));
    }

    #[test]
    fn a_symbolic_link_is_refused() {
        let dir = private_dir();
        let target = dir.path().join("elsewhere");
        std::os::unix::fs::symlink(&target, dir.path().join(LOCK_FILE)).unwrap();
        assert!(matches!(
            StateLock::acquire(dir.path()),
            Err(AgentError::State { .. })
        ));
    }
}
