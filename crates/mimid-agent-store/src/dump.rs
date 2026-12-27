//! `mimid-agent <config> dump ...`: every row, every blob and the views
//! of this agent's own database (bead mimid-1wgh.172.1). INVENTED, NOT
//! FROM SPEC.
//!
//! | Command | Does |
//! |---|---|
//! | `dump tables` | every table, its rows, and whether it needs `--to` |
//! | `dump <table>` | its rows, one JSON object a line |
//! | `dump blobs` | the blob store's ids and sizes |
//! | `dump blob <id>` | one blob's bytes, which need `--to` |
//! | `dump state` | what is not a row: the counts, the outbox, the journal |
//!
//! In a database of several users (docs/design/multi-user-agent.md §5),
//! `--user <name>` (a `users.name`) picks whose: `dump state` needs it,
//! and `dump <table>` then writes only that user's rows of a table keyed
//! by user (`user_id`, or OpenMLS's `owner`). With one user it may be
//! left out. `dump users` never writes a user's live-stream token or SCRAM
//! salt: those columns are left out of the rows.
//!
//! `dump state` counts a table with `user_id` for that user. A table
//! without one is the database's and not a user's, so its count is the
//! whole database's, and in a `--user` view `rows_global` names it.
//!
//! A read is not dangerous on one's own agent. The keys and the
//! plaintext are already in the user's own file, 0600 under a 0700
//! directory, and this saves them writing SQL rather than giving them
//! anything new. The one rule is that key material does not reach a
//! terminal, where scrollback and shell history keep it: a table that
//! is not in [`PLAIN`] is written to the file `--to` names, created
//! 0600, and never to stdout. `--to` must name a path that does not
//! exist: an existing one is refused, so a dump never reuses a file
//! with a looser mode, follows a symlink, or empties an earlier dump
//! before the command and table are checked. [`PLAIN`] is an allowlist
//! and not a list of secrets, so a table this code has never heard of --
//! a new one of OpenMLS's, say -- needs the file until someone says
//! otherwise.
//!
//! The connection is `query_only`, so nothing here can write. It is
//! opened read-write all the same: a reader of a database in WAL needs
//! its shared-memory file, which `SQLITE_OPEN_READONLY` will not make.
//! The daemon may hold the database at the same time, which WAL allows;
//! what a dump then shows is the last committed state.
//!
//! Two things no dump of the file can see, because a running agent
//! keeps them in memory and never saves them: `State::own_did` and
//! `State::invites`. `dump state` names them rather than reporting them
//! as empty, and `mimid-agent <config> dump live` asks the daemon
//! itself (mimid-agent's `control` module, bead mimid-1wgh.172.6).

use std::io::Write;
use std::path::{Path, PathBuf};

use rusqlite::OptionalExtension;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value, json};

/// The tables whose every column a dump may write to a terminal: this
/// agent's own records, and its bookkeeping.
///
/// Message text and a journal entry are in it. On one's own agent they
/// are not secrets but the point: the user's own words, already in their
/// own file. What is not in it is key material -- `credentials` and its
/// SCRAM verifiers, `credential_secrets` and the key of the fake SCRAM
/// salts, `operator_token`, `push_keys` and the signing key RFC 8291 rests on,
/// `push_subscriptions` and a subscription's auth secret, and every
/// table of OpenMLS's, which hold the private keys and the epoch
/// secrets. `agent_state` is in it because its row is documented to
/// hold no private key. The room catalogue's tables are in it: room URIs,
/// who showed them and when. `users` is, because its rows are written
/// without the columns that are secret ([`SECRET_COLUMNS`]).
pub const PLAIN: [&str; 19] = [
    "agent_state",
    "bans",
    "blob_refs",
    "catalogue_details",
    "catalogue_rooms",
    "catalogue_sightings",
    "clients",
    "journal",
    "messages",
    "meta",
    "outbox",
    "pending_attachments",
    "people",
    "read_positions",
    "rooms",
    "schema_version",
    "sqlite_sequence",
    "uploads",
    "users",
];

/// The columns a dump never writes, by table, to a file or a terminal:
/// a user's live-stream token, a bearer secret, and the user's SCRAM salt
/// (docs/design/multi-user-agent.md §2.2, §4).
pub const SECRET_COLUMNS: [(&str, &str); 2] = [("users", "live_token"), ("users", "scram_salt")];

/// Why a dump could not be made.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DumpError {
    /// The command line is not a dump command with its arguments.
    #[error(
        "usage: mimid-agent <config.toml> dump tables | <table> | blobs | blob <id> | state [--to <file>] [--user <name>]"
    )]
    Usage,
    /// There is no database at the configured state directory.
    #[error("no agent database at {}: nothing to dump", .0.display())]
    NoDatabase(PathBuf),
    /// The database could not be read.
    #[error("reading {}", .path.display())]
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
    /// The database holds more than one user's `agent_state`, and the
    /// command names none.
    #[error("the database holds more than one user's agent_state row: name one with --user <name>")]
    ManyUsers,
    /// `--user` names no user of the database.
    #[error("no user {0:?} in the database")]
    NoUser(String),
    /// The database has no such table.
    #[error("no table {table}: `dump tables` lists them")]
    NoTable {
        /// The name asked for.
        table: String,
    },
    /// The table may hold key material, and no `--to` file was named.
    #[error(
        "{table} may hold key material, so it is not written to a terminal: name a file with --to"
    )]
    Secret {
        /// The table asked for.
        table: String,
    },
    /// A blob's bytes were asked for with no `--to` file.
    #[error("a blob's bytes are not written to a terminal: name a file with --to")]
    BlobToTerminal,
    /// There is no such blob.
    #[error("no blob {id}: `dump blobs` lists them")]
    NoBlob {
        /// The id asked for.
        id: String,
    },
    /// The MLS state could not be read.
    #[error("reading the MLS groups")]
    Groups {
        /// What the agent said.
        source: mimid_agent_core::AgentError,
    },
    /// The `agent_state` row is not what that crate wrote.
    #[error("the agent_state row is not an agent's state")]
    NotJson {
        /// What serde said.
        source: serde_json::Error,
    },
    /// A column holds text that is not UTF-8.
    #[error("{table}.{column} is not UTF-8")]
    NotUtf8 {
        /// The table.
        table: String,
        /// The column.
        column: String,
    },
}

/// `expr` or a [`DumpError::Sqlite`] naming `path`.
fn sql<T>(path: &Path, result: rusqlite::Result<T>) -> Result<T, DumpError> {
    result.map_err(|source| DumpError::Sqlite {
        path: path.to_owned(),
        source,
    })
}

/// `bytes` as lowercase hex.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        // Into a String, which cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `name` as an SQLite identifier, which is the only way a name from
/// `sqlite_master` reaches a statement here.
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// `name` as an SQL string literal.
fn quoted_text(name: &str) -> String {
    format!("'{}'", name.replace('\'', "''"))
}

/// Runs `dump <args>` against the database at `database` and the blob
/// store at `blobs`, writing to `out`.
///
/// # Errors
///
/// Any [`DumpError`]: this dispatches the whole `dump` command, so
/// every variant is reachable. [`DumpError::Usage`] if `args` is no
/// `dump` command, [`DumpError::NoDatabase`] if `database` does not
/// exist, which is checked rather than left to SQLite because opening
/// a missing database would make an empty one and report it, and
/// [`DumpError::ManyUsers`] or [`DumpError::NoUser`] if `args` does
/// not pick one user of several.
pub fn dump(
    database: &Path,
    blobs: &Path,
    args: &[String],
    out: &mut dyn Write,
) -> Result<(), DumpError> {
    let (words, to) = destination(args)?;
    let words: Vec<String> = words.into_iter().map(str::to_owned).collect();
    let (words, user) = take_user(&words).ok_or(DumpError::Usage)?;
    // A dump of a database that is not there would otherwise make an
    // empty one and report it.
    if !database.exists() {
        return Err(DumpError::NoDatabase(database.to_owned()));
    }
    let mut file;
    let out: &mut dyn Write = match &to {
        Some(path) => {
            file = create(path)?;
            &mut file
        }
        None => out,
    };
    let user = user.as_deref();
    match words.as_slice() {
        ["tables"] => tables(database, out),
        ["state"] => state(database, blobs, user, out),
        ["blobs"] => blob_list(blobs, out),
        ["blob", id] => blob(blobs, id, to.is_some(), out),
        [table] => rows(database, table, user, to.is_some(), out),
        _ => Err(DumpError::Usage),
    }
}

/// What one user of the database holds, for `mimid-agent <config> users
/// list` (docs/design/multi-user-agent.md §6, §7; bead mimid-vc8m.7.1):
/// what is shared is made visible rather than limited.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Usage {
    /// `users.name`.
    pub name: String,
    /// `users.disabled`.
    pub disabled: bool,
    /// The user's rows of `messages`.
    pub messages: u64,
    /// The user's rows of `rooms` whose room the user has not left.
    pub rooms: u64,
    /// The octets of the blob files the user's `blob_refs` name, each
    /// counted in full for every user who names it.
    pub blob_bytes: u64,
}

/// Every user of the database at `database`, by id, with what each holds
/// ([`Usage`]), the blob files read from `blobs`. Reads only; the daemon
/// may hold the database meanwhile. No file, or no table yet, is no user
/// or nothing held.
///
/// # Limitations
///
/// - A blob counts as of the user's last save, and only once a record
///   names it: an upload no message names yet is in the user's `uploads`
///   rows (bead mimid-hehk.323), but not in this count.
/// - A blob named by several users counts in full for each, so the
///   column does not add up to the directory's size.
///
/// # Errors
///
/// [`DumpError::Sqlite`], and [`DumpError::Io`] for a blob file that
/// exists and cannot be inspected.
pub fn usage(database: &Path, blobs: &Path) -> Result<Vec<Usage>, DumpError> {
    if !database.exists() {
        return Ok(Vec::new());
    }
    let connection = open(database)?;
    let has = |table: &str| -> Result<bool, DumpError> {
        sql(
            database,
            connection.query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                [table],
                |row| row.get(0),
            ),
        )
    };
    let (store, refs) = (has("messages")?, has("blob_refs")?);
    let count = |statement: &str, user: i64| -> Result<u64, DumpError> {
        let n: i64 = sql(
            database,
            connection.query_row(statement, [user], |row| row.get(0)),
        )?;
        Ok(u64::try_from(n).unwrap_or(0))
    };
    let mut usage = Vec::new();
    for account in sql(database, mimid_agent_core::users::accounts(&connection))? {
        let user = account.tenant().user_id().get();
        let (mut messages, mut rooms, mut blob_bytes) = (0, 0, 0);
        if store {
            messages = count("SELECT COUNT(*) FROM messages WHERE user_id = ?1", user)?;
            rooms = count(
                "SELECT COUNT(*) FROM rooms
                 WHERE user_id = ?1 AND json_extract(record, '$.status') IS NOT 'left'",
                user,
            )?;
        }
        if refs {
            let mut statement = sql(
                database,
                connection.prepare("SELECT hash FROM blob_refs WHERE user_id = ?1"),
            )?;
            let hashes: Vec<String> = sql(
                database,
                statement
                    .query_map([user], |row| row.get(0))
                    .and_then(Iterator::collect),
            )?;
            for hash in hashes {
                let path = blobs.join(format!("{}{hash}", crate::db::BLOB_ID_PREFIX));
                match std::fs::metadata(&path) {
                    Ok(meta) => blob_bytes += meta.len(),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(source) => {
                        return Err(DumpError::Io {
                            doing: "inspecting",
                            path,
                            source,
                        });
                    }
                }
            }
        }
        usage.push(Usage {
            name: account.name().to_owned(),
            disabled: account.is_disabled(),
            messages,
            rooms,
            blob_bytes,
        });
    }
    Ok(usage)
}

/// `args` with any `--user <name>` taken out of it, and the name: the
/// user a command of the operator's tools is about, in a database of
/// several (docs/design/multi-user-agent.md §5). `None` for a `--user`
/// with no name, or two of them.
#[must_use]
pub fn take_user(args: &[String]) -> Option<(Vec<&str>, Option<String>)> {
    let mut words = Vec::new();
    let mut user = None;
    let mut rest = args.iter();
    while let Some(word) = rest.next() {
        if word == "--user" {
            let name = rest.next()?;
            if user.replace(name.clone()).is_some() {
                return None;
            }
        } else {
            words.push(word.as_str());
        }
    }
    Some((words, user))
}

/// The `users.id` of the user named `name`.
fn user_id(connection: &Connection, path: &Path, name: &str) -> Result<i64, DumpError> {
    sql(
        path,
        connection
            .query_row("SELECT id FROM users WHERE name = ?1", [name], |row| {
                row.get(0)
            })
            .optional(),
    )?
    .ok_or_else(|| DumpError::NoUser(name.to_owned()))
}

/// `args` with any `--to <file>` taken out of it.
fn destination(args: &[String]) -> Result<(Vec<&str>, Option<PathBuf>), DumpError> {
    let mut words = Vec::new();
    let mut to = None;
    let mut rest = args.iter();
    while let Some(word) = rest.next() {
        if word == "--to" {
            let path = rest.next().ok_or(DumpError::Usage)?;
            to = Some(PathBuf::from(path));
        } else {
            words.push(word.as_str());
        }
    }
    Ok((words, to))
}

/// A new file at `path`, readable by its owner alone, since a dump may
/// carry key material. An existing path is refused, a symlink included:
/// `mode` applies only to a file this call creates, and a dump must not
/// empty a file before its command is checked.
fn create(path: &Path) -> Result<std::fs::File, DumpError> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| DumpError::Io {
            doing: "writing",
            path: path.to_owned(),
            source,
        })
}

/// The database at `path`, which this connection cannot write.
fn open(path: &Path) -> Result<Connection, DumpError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = sql(path, Connection::open_with_flags(path, flags))?;
    sql(
        path,
        connection.busy_timeout(std::time::Duration::from_secs(5)),
    )?;
    sql(path, connection.pragma_update(None, "query_only", true))?;
    Ok(connection)
}

/// Every table in `path`, in name order.
fn table_names(connection: &Connection, path: &Path) -> Result<Vec<String>, DumpError> {
    let mut statement = sql(
        path,
        connection.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"),
    )?;
    let mut queried = sql(path, statement.query([]))?;
    let mut names = Vec::new();
    while let Some(row) = sql(path, queried.next())? {
        names.push(sql(path, row.get::<_, String>(0))?);
    }
    Ok(names)
}

/// `table`'s rows.
fn count(connection: &Connection, path: &Path, table: &str) -> Result<i64, DumpError> {
    sql(
        path,
        connection.query_row(
            &format!("SELECT count(*) FROM {}", quoted(table)),
            [],
            |row| row.get(0),
        ),
    )
}

/// `table`'s columns, in the database's own order.
fn columns(connection: &Connection, path: &Path, table: &str) -> Result<Vec<String>, DumpError> {
    let mut statement = sql(
        path,
        connection.prepare(&format!(
            "SELECT name FROM pragma_table_info({})",
            quoted_text(table)
        )),
    )?;
    sql(
        path,
        statement
            .query_map([], |row| row.get(0))
            .and_then(Iterator::collect),
    )
}

/// `table`'s rows of user `user`, for a table with `user_id`.
fn count_user(
    connection: &Connection,
    path: &Path,
    table: &str,
    user: i64,
) -> Result<i64, DumpError> {
    sql(
        path,
        connection.query_row(
            &format!("SELECT count(*) FROM {} WHERE user_id = ?1", quoted(table)),
            [user],
            |row| row.get(0),
        ),
    )
}

/// Writes every table with its rows and whether it needs a file.
fn tables(path: &Path, out: &mut dyn Write) -> Result<(), DumpError> {
    let connection = open(path)?;
    let mut listed = Vec::new();
    for name in table_names(&connection, path)? {
        let rows = count(&connection, path, &name)?;
        let plain = PLAIN.contains(&name.as_str());
        listed.push(json!({"table": name, "rows": rows, "needs_to_file": !plain}));
    }
    write(
        out,
        &json!({
            "database": path.display().to_string(),
            "bytes": std::fs::metadata(path).map(|m| m.len()).unwrap_or_default(),
            "tables": listed,
        }),
    )
}

/// Writes `table`'s rows, one JSON object a line.
fn rows(
    path: &Path,
    table: &str,
    user: Option<&str>,
    to_file: bool,
    out: &mut dyn Write,
) -> Result<(), DumpError> {
    let connection = open(path)?;
    let names = table_names(&connection, path)?;
    if !names.iter().any(|name| name == table) {
        return Err(DumpError::NoTable {
            table: table.to_owned(),
        });
    }
    if !to_file && !PLAIN.contains(&table) {
        return Err(DumpError::Secret {
            table: table.to_owned(),
        });
    }
    // With --user, that user's rows of a table keyed by user, by
    // `user_id` or OpenMLS's `owner` (docs/design/multi-user-agent.md
    // §2); every row of a global table.
    let filter = match user {
        Some(name) => {
            let id = user_id(&connection, path, name)?;
            let mut keyed = sql(
                path,
                connection.prepare(&format!(
                    "SELECT name FROM pragma_table_info({})",
                    quoted_text(table)
                )),
            )?;
            let names: Vec<String> = sql(
                path,
                keyed
                    .query_map([], |row| row.get(0))
                    .and_then(Iterator::collect),
            )?;
            if names.iter().any(|c| c == "user_id") {
                Some(("user_id", rusqlite::types::Value::Integer(id)))
            } else if names.iter().any(|c| c == "owner") {
                Some((
                    "owner",
                    rusqlite::types::Value::Blob(id.to_be_bytes().to_vec()),
                ))
            } else {
                None
            }
        }
        None => None,
    };
    let query = match &filter {
        Some((column, _)) => format!("SELECT * FROM {} WHERE {column} = ?1", quoted(table)),
        None => format!("SELECT * FROM {}", quoted(table)),
    };
    let mut statement = sql(path, connection.prepare(&query))?;
    let columns: Vec<String> = statement
        .column_names()
        .iter()
        .map(|c| (*c).to_owned())
        .collect();
    let mut queried = match filter {
        Some((_, key)) => sql(path, statement.query([key]))?,
        None => sql(path, statement.query([]))?,
    };
    while let Some(row) = sql(path, queried.next())? {
        let mut object = Map::new();
        for (index, column) in columns.iter().enumerate() {
            if SECRET_COLUMNS.contains(&(table, column.as_str())) {
                continue;
            }
            let value = match sql(path, row.get_ref(index))? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(number) => json!(number),
                ValueRef::Real(number) => json!(number),
                ValueRef::Text(bytes) => {
                    let text = std::str::from_utf8(bytes).map_err(|_| DumpError::NotUtf8 {
                        table: table.to_owned(),
                        column: column.clone(),
                    })?;
                    json!(text)
                }
                // Tagged, and not bare hex, so that a dump says which
                // of a text column and a blob column it read, and so
                // that what writes a row back can tell them apart.
                ValueRef::Blob(bytes) => json!({"blob": hex(bytes)}),
            };
            object.insert(column.clone(), value);
        }
        write(out, &Value::Object(object))?;
    }
    Ok(())
}

/// Writes the blob store's ids and sizes.
fn blob_list(blobs: &Path, out: &mut dyn Write) -> Result<(), DumpError> {
    let io = |doing: &'static str, path: &Path| {
        let path = path.to_owned();
        move |source| DumpError::Io {
            doing,
            path,
            source,
        }
    };
    if !blobs.is_dir() {
        return write(
            out,
            &json!({"blobs": blobs.display().to_string(), "files": 0}),
        );
    }
    let mut entries: Vec<(String, u64)> = Vec::new();
    for entry in std::fs::read_dir(blobs).map_err(io("reading", blobs))? {
        let entry = entry.map_err(io("reading", blobs))?;
        let length = entry
            .metadata()
            .map_err(io("reading", &entry.path()))?
            .len();
        entries.push((entry.file_name().to_string_lossy().into_owned(), length));
    }
    entries.sort();
    for (id, bytes) in entries {
        write(out, &json!({"blob": id, "bytes": bytes}))?;
    }
    Ok(())
}

/// Writes one blob's bytes, which need a file.
fn blob(blobs: &Path, id: &str, to_file: bool, out: &mut dyn Write) -> Result<(), DumpError> {
    if !to_file {
        return Err(DumpError::BlobToTerminal);
    }
    // A blob's id is its file's name, so a name with a path in it would
    // otherwise read any file this user can.
    if id.is_empty() || id.contains('/') || id.contains('\\') || id.starts_with('.') {
        return Err(DumpError::NoBlob { id: id.to_owned() });
    }
    let path = blobs.join(id);
    let bytes = std::fs::read(&path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            DumpError::NoBlob { id: id.to_owned() }
        } else {
            DumpError::Io {
                doing: "reading",
                path: path.clone(),
                source,
            }
        }
    })?;
    out.write_all(&bytes).map_err(|source| DumpError::Io {
        doing: "writing",
        path,
        source,
    })
}

/// Writes what is not a row: the counts, the outbox, the journal, and
/// what a dump cannot see.
fn state(
    path: &Path,
    blobs: &Path,
    named: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), DumpError> {
    let connection = open(path)?;
    let names = table_names(&connection, path)?;
    // The user --user names, or the database's one user. Resolved here
    // so that every count below can be that user's.
    let named_id = match named {
        Some(name) => Some(user_id(&connection, path, name)?),
        None => None,
    };
    let mut scope = named_id;
    // From `agent_state` where an agent wrote it, and from the store's
    // own `meta` row otherwise, which is the same user. The row itself
    // is described by the crate that owns it, since its shape is that
    // crate's own.
    let mut agent = Value::Null;
    let user: Option<String> = if names.iter().any(|name| name == "agent_state") {
        let rows: Vec<(i64, String, String)> = match named_id {
            Some(id) => sql(
                path,
                connection
                    .prepare(
                        "SELECT users.id, users.user_uri, agent_state.record FROM agent_state
                         JOIN users ON users.id = agent_state.user_id
                         WHERE users.id = ?1",
                    )
                    .and_then(|mut select| {
                        select
                            .query_map([id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                            .collect()
                    }),
            )?,
            None => sql(
                path,
                connection
                    .prepare(
                        "SELECT users.id, users.user_uri, agent_state.record FROM agent_state
                         JOIN users ON users.id = agent_state.user_id
                         ORDER BY agent_state.user_id LIMIT 2",
                    )
                    .and_then(|mut select| {
                        select
                            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                            .collect()
                    }),
            )?,
        };
        if rows.len() > 1 {
            return Err(DumpError::ManyUsers);
        }
        match rows.into_iter().next() {
            Some((id, user, record)) => {
                agent = mimid_agent_core::describe_state(&record)
                    .map_err(|source| DumpError::NotJson { source })?;
                scope = Some(id);
                Some(user)
            }
            None => None,
        }
    } else {
        // The same user's `meta` row, when there is no agent_state:
        // named, or the file's first. Never another user's.
        let row: Option<(i64, String)> = match named_id {
            Some(id) => sql(
                path,
                connection
                    .query_row(
                        "SELECT user_id, record FROM meta WHERE key = 'user' AND user_id = ?1",
                        [id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional(),
            )?,
            None => sql(
                path,
                connection
                    .query_row(
                        "SELECT user_id, record FROM meta WHERE key = 'user' ORDER BY user_id LIMIT 1",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional(),
            )?,
        };
        match row {
            Some((id, text)) => {
                scope = Some(id);
                serde_json::from_str(&text).ok()
            }
            None => None,
        }
    };
    // A table with user_id counts that user's rows. One without it is
    // the database's and not a user's, so its count is the whole
    // database's and is named in `rows_global` rather than passed off
    // as the named user's.
    let mut counts = Map::new();
    let mut global = Vec::new();
    for name in &names {
        let keyed = match scope {
            Some(_) => columns(&connection, path, name)?
                .iter()
                .any(|column| column == "user_id"),
            None => false,
        };
        match scope {
            Some(id) if keyed => {
                counts.insert(
                    name.clone(),
                    json!(count_user(&connection, path, name, id)?),
                );
            }
            _ => {
                counts.insert(name.clone(), json!(count(&connection, path, name)?));
                global.push(name.clone());
            }
        }
    }
    // By kind, because what an entry costs to lose differs: a message
    // is one room's, a Commit is every member's next epoch.
    //
    // The outbox and the journal are the agent's tables and not the
    // store's, and the store's records are also opened without an agent
    // -- an embedder's own file, a test -- so each is reported only
    // where it is there rather than failing the whole view.
    let mut outbox = Map::new();
    if names.iter().any(|name| name == "outbox") {
        let mut statement = match scope {
            Some(_) => sql(
                path,
                connection.prepare(
                    "SELECT kind, count(*) FROM outbox WHERE user_id = ?1
                     GROUP BY kind ORDER BY kind",
                ),
            )?,
            None => sql(
                path,
                connection.prepare("SELECT kind, count(*) FROM outbox GROUP BY kind ORDER BY kind"),
            )?,
        };
        let mut queried = match scope {
            Some(id) => sql(path, statement.query([id]))?,
            None => sql(path, statement.query([]))?,
        };
        while let Some(row) = sql(path, queried.next())? {
            let kind: String = sql(path, row.get(0))?;
            let entries: i64 = sql(path, row.get(1))?;
            outbox.insert(kind, json!(entries));
        }
    }
    let journal: (Option<i64>, Option<i64>) = if names.iter().any(|name| name == "journal") {
        match scope {
            Some(id) => sql(
                path,
                connection.query_row(
                    "SELECT min(seq), max(seq) FROM journal WHERE user_id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                ),
            )?,
            None => sql(
                path,
                connection.query_row("SELECT min(seq), max(seq) FROM journal", [], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                }),
            )?,
        }
    } else {
        (None, None)
    };
    let blob_files = std::fs::read_dir(blobs)
        .map(Iterator::count)
        .unwrap_or_default();
    // What MLS holds, from the crate that owns it: this one may not use
    // OpenMLS (AGENTS.md), and the shape of a group is OpenMLS's.
    let groups = if names.iter().any(|name| name == "agent_state") {
        mimid_agent_core::groups::describe_groups(path, named)
            .map_err(|source| DumpError::Groups { source })?
    } else {
        Value::Array(Vec::new())
    };
    let mut view = json!({
        "database": path.display().to_string(),
        "bytes": std::fs::metadata(path).map(|m| m.len()).unwrap_or_default(),
        "user": user,
        "agent": agent,
        "groups": groups,
        "rows": Value::Object(counts),
        "outbox": Value::Object(outbox),
        "journal": {"first_seq": journal.0, "last_seq": journal.1},
        "blobs": {"directory": blobs.display().to_string(), "files": blob_files},
        "not_saved": [
            "mimid-agent-store's State::own_did and State::own_did_keys, read from the user's own leaves at \
             each sync and kept in memory; `dump live` asks the daemon for them",
            "mimid-agent-store's State::invites, the same; the agent's own `invites` \
             under `agent` is a different one, and is saved",
        ],
        "not_here": [
            "a group's ratchet tree as TLS: `groups` gives its members, which is \
             what the tree says about who is in the room, and mimi-mls's \
             Member::ratchet_tree gives the encoding to anyone who needs the bytes",
        ],
    });
    // A user's view names the tables whose counts are not that user's.
    // Without --user the one user's output stays as it was.
    if named.is_some() {
        view["rows_global"] = json!(global);
    }
    write(out, &view)
}

/// Writes `value` and a newline.
fn write(out: &mut dyn Write, value: &Value) -> Result<(), DumpError> {
    let io = |source| DumpError::Io {
        doing: "writing",
        path: PathBuf::from("the dump"),
        source,
    };
    serde_json::to_writer(&mut *out, value)
        .map_err(std::io::Error::other)
        .map_err(io)?;
    out.write_all(b"\n").map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `dump blob` tells a missing blob from one the filesystem will
    /// not give us (decision mimid-1wgh.276's distinction at the
    /// operator's diagnostic command).
    #[test]
    fn a_blob_that_cannot_be_read_is_not_a_missing_blob() {
        let dir = tempfile::tempdir().unwrap();
        let id = "sabc";
        let path = dir.path().join(id);
        std::fs::create_dir(&path).unwrap();
        let mut out = Vec::new();
        let error = blob(dir.path(), id, true, &mut out).unwrap_err();
        match &error {
            DumpError::Io {
                doing,
                path: failed,
                source,
            } => {
                assert_eq!(*doing, "reading", "{error}");
                assert_eq!(failed, &path, "{error}");
                assert_ne!(source.kind(), std::io::ErrorKind::NotFound, "{error}");
            }
            other => panic!("an unreadable blob was reported as {other}"),
        }
        assert!(out.is_empty(), "nothing was written");

        let missing = "s0000000000000000000000000000000000000000000000000000000000000000";
        let error = blob(dir.path(), missing, true, &mut out).unwrap_err();
        assert!(
            matches!(&error, DumpError::NoBlob { id } if id.as_str() == missing),
            "{error}"
        );
    }
}
