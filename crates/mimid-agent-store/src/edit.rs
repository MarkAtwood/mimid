//! `mimid-agent <config> danger ...`: writing anything in the agent's
//! own database (bead mimid-1wgh.172.2). INVENTED, NOT FROM SPEC.
//!
//! | Command | Does |
//! |---|---|
//! | `danger sql <statement>` | runs it in one transaction and says what it changed |
//! | `danger blob put <file>` | writes a blob and prints its id |
//! | `danger blob rm <id>` | removes one |
//! | `danger out-of-sync <room> <epoch> <reason> [--user <name>]` | marks a group of a user's out of sync |
//!
//! `out-of-sync` is one user's: in a database of several users
//! (docs/design/multi-user-agent.md §5) it needs `--user <name>`, the
//! `users.name` of the user whose group it is; with one user it may be
//! left out. `sql` and `blob` act on the whole file.
//!
//! The namespace is the warning, and there is no prompt: a prompt is
//! defeated by a pipe and makes the tool useless in a script. What
//! guards these is three rules instead.
//!
//! **The daemon's lock.** Every command here takes the state
//! directory's lock ([`mimid_agent_core::StateLock`]) and refuses while
//! a daemon holds it. The lock exists because two writers of one
//! directory diverge -- each holds the MLS groups in memory, and one
//! advances a group and drops the old epoch's secrets while the other
//! still sends under it -- and that module's own limitations name this
//! tool's predecessors as programs that wrote without it. A write
//! underneath a running daemon would be overwritten anyway: the daemon
//! holds `State::own_did` and `State::invites` in memory and writes at
//! each sync.
//!
//! **Every invocation is a row.** The command, what it changed and what
//! it was warned about go into `edits`, in the same transaction as the
//! write, so the database carries the history of what was done to it by
//! hand. Nothing deletes from it but a later `danger sql`, which records
//! that too.
//!
//! `edits` is not on the dump's allowlist, and must not be: the command
//! it records is the operator's own text, and a statement that writes a
//! verifier or a key quotes one. So `dump edits` needs `--to` like any
//! other table that may hold key material.
//!
//! **An invariant broken is said out loud.** A statement is matched
//! against the tables this module knows ([`invariants`]) and each match
//! prints what dropping or rewriting that table costs. The match is on
//! the statement's text, so it is a warning and not a promise: a
//! statement that names no known table changes nothing this module can
//! describe, and says so.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;

use crate::blobs::BlobStore;

/// This module's row in `schema_version`.
const SCHEMA_PART: &str = "admin";

/// The schema of this module's one table.
const SCHEMA_VERSION: i64 = 1;

/// The record of what was done by hand.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS edits (id INTEGER PRIMARY KEY AUTOINCREMENT,
                                  at INTEGER NOT NULL,
                                  command TEXT NOT NULL,
                                  rows INTEGER NOT NULL,
                                  warned TEXT NOT NULL);
";

/// What a table costs to rewrite or drop rows from, for the tables where
/// the answer is not "the user's own records".
///
/// A name here is matched in a statement's text, so the list is of whole
/// table names and the match is advisory. OpenMLS's tables are matched
/// by their prefix instead, since the crate names them.
pub const INVARIANTS: [(&str, &str); 10] = [
    (
        "users",
        "each row is a user of this agent: every per-user row of every other table names \
         it, and its live-stream token is the one the user's stream connects with",
    ),
    (
        "outbox",
        "each row is a message, Commit, set of proposals or external Commit that has not \
         left yet and is sent again with the same bytes after a crash; a row dropped here \
         is lost for good",
    ),
    (
        "journal",
        "a sync's records and its acknowledgement commit together, and this is the \
         acknowledgement's half; truncating it makes the agent take the same events again \
         or skip them",
    ),
    (
        "agent_state",
        "one row per user: the sync position, every room's status and out-of-sync mark, the \
         published KeyPackages and the pinned SCIDs; a wrong one skips or replays what the \
         provider holds",
    ),
    (
        "pending_invite",
        "each row is the Welcome and ratchet tree of an invite the agent_state row lists as \
         pending; a row dropped here leaves that invite unreadable and the agent refuses to \
         start, and the invite cannot be had again but from the inviter",
    ),
    (
        "awaiting_tree",
        "each row is the Welcome of an invite waiting for its ratchet tree that the \
         agent_state row lists; a row dropped here makes the agent refuse to start, and the \
         invite cannot be had again but from the inviter",
    ),
    (
        "credentials",
        "the SCRAM verifiers every front end checks a login against; a row removed here \
         logs that device out and one added lets a secret in",
    ),
    (
        "push_keys",
        "the signing key RFC 8291 rests on; replacing it makes every subscription a push \
         service already holds unusable",
    ),
    (
        "messages",
        "the user's own messages, which a client's scrollback may outlive but nothing else \
         keeps",
    ),
    (
        "rooms",
        "a room's record; the MLS group it names lives in OpenMLS's tables and is not \
         removed with it",
    ),
];

/// What OpenMLS's tables cost, which no mark can undo.
const OPENMLS_COST: &str = "this device's only copy of the group's MLS state, including the \
                            private keys and the epoch secrets. Deleting it cannot be \
                            undone and the group cannot be rejoined from it: AGENTS.md says \
                            to mark the group out of sync and wait, which `danger \
                            out-of-sync` does";

/// Why an edit could not be made.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EditError {
    /// The command line is not an edit command with its arguments.
    #[error(
        "usage: mimid-agent <config.toml> danger sql <statement> | blob put <file> | \
         blob rm <id> | out-of-sync <room> <epoch> <reason> [--user <name>]"
    )]
    Usage,
    /// A daemon holds the state directory.
    #[error(
        "a daemon holds {}: stop it first. A write underneath it would be overwritten, \
         since it holds the state in memory and writes at each sync. (Or a users remove or \
         users enable is under way: wait for it)",
        .0.display()
    )]
    DaemonRunning(PathBuf),
    /// The state directory could not be locked.
    #[error("locking {}", .path.display())]
    Lock {
        /// The state directory.
        path: PathBuf,
        /// What the agent said.
        source: mimid_agent_core::AgentError,
    },
    /// There is no database at the state directory.
    #[error("no agent database at {}: nothing to edit", .0.display())]
    NoDatabase(PathBuf),
    /// The database could not be written.
    #[error("writing {}", .path.display())]
    Sqlite {
        /// The database.
        path: PathBuf,
        /// What SQLite said.
        source: rusqlite::Error,
    },
    /// A file could not be read or written.
    #[error("{} {}", .doing, .path.display())]
    Io {
        /// What was being done to it.
        doing: &'static str,
        /// The file.
        path: PathBuf,
        /// What the system said.
        source: std::io::Error,
    },
    /// A blob could not be written or removed.
    #[error(transparent)]
    Blob(#[from] crate::blobs::BlobError),
    /// The `agent_state` row could not be read or amended.
    #[error("the agent_state row is not an agent's state")]
    NotState,
    /// There is no `agent_state` row to amend.
    #[error("no agent_state row: this database has never run an agent")]
    NoState,
    /// The database holds more than one user's `agent_state`, and the
    /// command names none.
    #[error("the database holds more than one user's agent_state row: name one with --user <name>")]
    ManyUsers,
    /// `--user` names no user of the database, or one with no
    /// `agent_state`.
    #[error("no user {0:?} with an agent_state row")]
    NoUser(String),
    /// A blob id that is a path, which would reach outside the store.
    #[error("{0} is not a blob id")]
    NotABlob(String),
    /// The epoch is not a number.
    #[error("{0} is not an epoch")]
    NotAnEpoch(String),
}

/// What `statement` was warned about, one line each.
pub fn invariants(statement: &str) -> Vec<String> {
    let lower = statement.to_lowercase();
    let named = |name: &str| {
        lower
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|word| word == name)
    };
    let mut warned: Vec<String> = INVARIANTS
        .iter()
        .filter(|(table, _)| named(table))
        .map(|(table, cost)| format!("{table}: {cost}"))
        .collect();
    if lower.contains("openmls") {
        warned.push(format!("openmls: {OPENMLS_COST}"));
    }
    warned
}

/// Runs `danger <args>` on the state directory at `state_dir`, writing
/// to `out`. The lock file and the blob directory are held to
/// [`mimid_agent_core::file_mode::check`] under `world_access`, as the
/// agent holds them.
///
/// # Errors
///
/// Any [`EditError`]: this dispatches the whole `danger` command, so
/// every variant is reachable. [`EditError::Usage`] if `args` is no
/// `danger` command, [`EditError::NoDatabase`] if the state directory
/// holds none, [`EditError::Lock`] if the lock cannot be taken or the
/// directory does not meet `world_access`, and
/// [`EditError::DaemonRunning`] if an agent holds the lock, since
/// editing under a running agent is what the lock is for.
pub fn edit(
    state_dir: &Path,
    blobs: &Path,
    world_access: mimid_agent_core::WorldAccess,
    args: &[String],
    out: &mut dyn Write,
) -> Result<(), EditError> {
    let (words, user) = crate::dump::take_user(args).ok_or(EditError::Usage)?;
    let database = state_dir.join(mimid_agent_core::DATABASE_FILE);
    if !database.exists() {
        return Err(EditError::NoDatabase(database));
    }
    // Before anything is opened, as the agent takes it.
    let _lock = mimid_agent_core::StateLock::acquire_with_access(state_dir, world_access).map_err(
        |source| {
            if matches!(source, mimid_agent_core::AgentError::Locked { .. }) {
                EditError::DaemonRunning(state_dir.to_owned())
            } else {
                EditError::Lock {
                    path: state_dir.to_owned(),
                    source,
                }
            }
        },
    )?;
    let mut connection = open(&database)?;
    schema(&connection, &database)?;
    match words.as_slice() {
        ["sql", rest @ ..] if !rest.is_empty() => {
            let statement = rest.join(" ");
            sql_command(&mut connection, &database, &statement, out)
        }
        ["blob", "put", file] => blob_put(
            blobs,
            world_access,
            &mut connection,
            &database,
            file.as_ref(),
            out,
        ),
        ["blob", "rm", id] => blob_remove(blobs, &mut connection, &database, id, out),
        ["out-of-sync", room, epoch, rest @ ..] if !rest.is_empty() => {
            let epoch: u64 = epoch
                .parse()
                .map_err(|_| EditError::NotAnEpoch((*epoch).to_owned()))?;
            out_of_sync(
                &mut connection,
                &database,
                user.as_deref(),
                (room, epoch),
                &rest.join(" "),
                out,
            )
        }
        _ => Err(EditError::Usage),
    }
}

/// The database at `path`, open for writing.
fn open(path: &Path) -> Result<Connection, EditError> {
    let connection = Connection::open(path).map_err(|source| EditError::Sqlite {
        path: path.to_owned(),
        source,
    })?;
    connection
        .busy_timeout(std::time::Duration::from_secs(10))
        .map_err(|source| EditError::Sqlite {
            path: path.to_owned(),
            source,
        })?;
    Ok(connection)
}

/// This module's table, made on first use.
fn schema(connection: &Connection, path: &Path) -> Result<(), EditError> {
    let sqlite = |source| EditError::Sqlite {
        path: path.to_owned(),
        source,
    };
    connection.execute_batch(SCHEMA).map_err(sqlite)?;
    connection
        .execute(
            "INSERT OR REPLACE INTO schema_version (part, version) VALUES (?1, ?2)",
            rusqlite::params![SCHEMA_PART, SCHEMA_VERSION],
        )
        .map_err(sqlite)?;
    Ok(())
}

/// Now, in milliseconds since the UNIX epoch.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| i64::try_from(since.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

/// Records what was done, in the transaction that did it.
fn record(
    tx: &rusqlite::Transaction<'_>,
    command: &str,
    rows: i64,
    warned: &[String],
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO edits (at, command, rows, warned) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![now(), command, rows, warned.join("\n")],
    )?;
    Ok(())
}

/// `danger sql <statement>`: in one transaction, with what it changed.
fn sql_command(
    connection: &mut Connection,
    path: &Path,
    statement: &str,
    out: &mut dyn Write,
) -> Result<(), EditError> {
    let sqlite = |source| EditError::Sqlite {
        path: path.to_owned(),
        source,
    };
    let warned = invariants(statement);
    let before = connection.total_changes();
    let tx = connection.transaction().map_err(sqlite)?;
    tx.execute_batch(statement).map_err(sqlite)?;
    // The rows of the whole batch, since a batch may be several
    // statements and only the last one's count is otherwise kept.
    let rows = i64::try_from(tx.total_changes().saturating_sub(before)).unwrap_or(i64::MAX);
    record(&tx, &format!("sql {statement}"), rows, &warned).map_err(sqlite)?;
    tx.commit().map_err(sqlite)?;
    say(out, rows, &warned, path)
}

/// `danger blob put <file>`.
fn blob_put(
    blobs: &Path,
    world_access: mimid_agent_core::WorldAccess,
    connection: &mut Connection,
    path: &Path,
    file: &Path,
    out: &mut dyn Write,
) -> Result<(), EditError> {
    let content = std::fs::read(file).map_err(|source| EditError::Io {
        doing: "reading",
        path: file.to_owned(),
        source,
    })?;
    let store = BlobStore::open_with_access(blobs, world_access)?;
    let info = store.put(&content)?;
    let sqlite = |source| EditError::Sqlite {
        path: path.to_owned(),
        source,
    };
    let tx = connection.transaction().map_err(sqlite)?;
    record(&tx, &format!("blob put {}", file.display()), 1, &[]).map_err(sqlite)?;
    tx.commit().map_err(sqlite)?;
    writeln!(out, "{}", info.id).map_err(|source| EditError::Io {
        doing: "writing",
        path: PathBuf::from("the answer"),
        source,
    })
}

/// `danger blob rm <id>`.
fn blob_remove(
    blobs: &Path,
    connection: &mut Connection,
    path: &Path,
    id: &str,
    out: &mut dyn Write,
) -> Result<(), EditError> {
    // A blob's id is its file's name, so a name with a path in it would
    // otherwise remove any file this user can.
    if id.is_empty() || id.contains('/') || id.contains('\\') || id.starts_with('.') {
        return Err(EditError::NotABlob(id.to_owned()));
    }
    // The file, and not `BlobStore::delete_if_unreferenced`: a blob a
    // message still names is exactly what that refuses and this is for.
    let file = blobs.join(id);
    let gone = match std::fs::remove_file(&file) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(source) => {
            return Err(EditError::Io {
                doing: "removing",
                path: file,
                source,
            });
        }
    };
    let sqlite = |source| EditError::Sqlite {
        path: path.to_owned(),
        source,
    };
    let tx = connection.transaction().map_err(sqlite)?;
    record(
        &tx,
        &format!("blob rm {id}"),
        i64::from(gone),
        &["a blob a message still names is not fetched again: the attachment is gone".to_owned()],
    )
    .map_err(sqlite)?;
    tx.commit().map_err(sqlite)?;
    writeln!(out, "{}", if gone { "removed" } else { "no such blob" }).map_err(|source| {
        EditError::Io {
            doing: "writing",
            path: PathBuf::from("the answer"),
            source,
        }
    })
}

/// `danger out-of-sync <room> <epoch> <reason>`: the mark AGENTS.md
/// asks for in place of deleting a group's state.
fn out_of_sync(
    connection: &mut Connection,
    path: &Path,
    named: Option<&str>,
    (room, epoch): (&str, u64),
    reason: &str,
    out: &mut dyn Write,
) -> Result<(), EditError> {
    let sqlite = |source| EditError::Sqlite {
        path: path.to_owned(),
        source,
    };
    let tx = connection.transaction().map_err(sqlite)?;
    // The user `--user` names, or the database's one user.
    let rows: Vec<(i64, String)> = match named {
        Some(name) => tx
            .prepare(
                "SELECT agent_state.user_id, agent_state.record FROM agent_state
                 JOIN users ON users.id = agent_state.user_id WHERE users.name = ?1",
            )
            .and_then(|mut select| {
                select
                    .query_map([name], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            }),
        None => tx
            .prepare("SELECT user_id, record FROM agent_state ORDER BY user_id LIMIT 2")
            .and_then(|mut select| {
                select
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            }),
    }
    .map_err(sqlite)?;
    let (user, record_json) = match (rows.as_slice(), named) {
        ([], Some(name)) => return Err(EditError::NoUser(name.to_owned())),
        ([], None) => return Err(EditError::NoState),
        ([(user, record)], _) => (*user, record),
        _ => return Err(EditError::ManyUsers),
    };
    let amended = mimid_agent_core::mark_out_of_sync(record_json, room, epoch, reason)
        .map_err(|_| EditError::NotState)?;
    let rows = tx
        .execute(
            "UPDATE agent_state SET record = ?1 WHERE user_id = ?2",
            rusqlite::params![amended, user],
        )
        .map_err(sqlite)?;
    let warned = vec![format!(
        "agent_state: {room} is marked out of sync at epoch {epoch}, so this device stops \
         sending in it and waits for a rejoin"
    )];
    record(
        &tx,
        &format!("out-of-sync {room} {epoch} {reason}"),
        i64::try_from(rows).unwrap_or(i64::MAX),
        &warned,
    )
    .map_err(sqlite)?;
    tx.commit().map_err(sqlite)?;
    say(out, i64::try_from(rows).unwrap_or(i64::MAX), &warned, path)
}

/// What was changed and what was warned about.
fn say(out: &mut dyn Write, rows: i64, warned: &[String], path: &Path) -> Result<(), EditError> {
    let io = |source| EditError::Io {
        doing: "writing",
        path: path.to_owned(),
        source,
    };
    writeln!(out, "{rows} row(s) changed").map_err(io)?;
    if warned.is_empty() {
        writeln!(
            out,
            "nothing this tool knows about was named, so it has nothing to warn about: \
             the warning is matched from the statement's text and is not a promise"
        )
        .map_err(io)?;
    }
    for line in warned {
        writeln!(out, "WARNING {line}").map_err(io)?;
    }
    Ok(())
}
