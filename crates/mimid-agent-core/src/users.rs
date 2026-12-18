//! The users of the agent's database (docs/design/multi-user-agent.md
//! §2.2; bead mimid-vc8m.3). INVENTED, NOT FROM SPEC as a whole: MIMI says
//! nothing about how many users one client process serves.
//!
//! The database is laid out for many users of one provider: a `users`
//! table, one row per user ([`SCHEMA`]), and a `user_id` column first in
//! the key of every table whose rows belong to a user, mimid-agent-store's
//! as well as this crate's. OpenMLS's tables carry the user as their
//! `owner` instead ([`UserId::mls_owner`]; note §2.1). What is shared by
//! every user (`schema_version`, `users` itself, the operator's `edits`)
//! has no `user_id`; mimid-agent-store's schema test lists those.
//!
//! The daemon runs either the one user its configuration names
//! ([`single_user`]: it makes that user's row on a fresh database and
//! refuses a database of any other user, or of more than one), or, with
//! no user in its configuration, every enabled user of the table
//! ([`enabled_at`]; bead mimid-vc8m.6, docs/design/multi-user-agent.md §5).
//!
//! The operator enrols users into the table (`mimid-agent <config> users
//! ...`; note §6, bead mimid-vc8m.7.1) through [`add_at`], disables or
//! enables them through [`set_disabled_at`] and deletes a removed one's
//! rows through [`remove_at`], each a transaction of its own, so that the daemon's handler of the same commands writes the same
//! way.
//!
//! The multi-user schema is a fresh one: a database of the single-user
//! layout is refused with [`OldSchema`] and left as it is, not converted
//! (Mark, 2026-12-10, on epic mimid-vc8m).
//!
//! # Limitations
//!
//! - `user_id` is declared `REFERENCES users(id)` with no `ON DELETE`
//!   action, and the SQLite rusqlite bundles enforces foreign keys by
//!   default: a per-user row needs its user's row first, and a user's row
//!   cannot be deleted while any row of theirs is left ([`remove_at`]
//!   deletes them all in one transaction). A later user may get the `id`
//!   of one removed, whose rows are all gone.
//! - A [`Tenant`] proves only that a row was read or made, or that a
//!   credential matched (see [`tenant`]); whoever holds a connection to
//!   the file can still read any user's rows with SQL of its own.

use rusqlite::{Connection, OptionalExtension, params};

pub mod tenant;

pub use tenant::Tenant;

use crate::uri::{normalized_uri, user_uri_domain};

/// The `users` table (note §2.2). Made only if missing, by whichever part
/// of the database is made first, so that every `user_id` column refers to
/// a table that exists.
pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    user_uri TEXT NOT NULL UNIQUE,
    live_token TEXT NOT NULL,
    scram_salt BLOB NOT NULL,
    created_ms INTEGER NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    -- Bead mimid-9pkw: an operator may run the operator's user-management
    -- commands from IRC and JMAP's system Chat. INVENTED, NOT FROM SPEC;
    -- set only by `mimid-agent <config> users operator`.
    operator INTEGER NOT NULL DEFAULT 0
);
";

/// Adds the `operator` column to a `users` table made before bead
/// mimid-9pkw. `CREATE TABLE IF NOT EXISTS` does not add a column, and the
/// multi-user schema stays version 5: a column with a default is read by
/// an older agent just as it reads any other column it does not name, and
/// carries no meaning for it. Called wherever the users table is opened
/// for writing.
pub(crate) fn ensure_operator_column(connection: &Connection) -> rusqlite::Result<()> {
    let present: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info('users') WHERE name = 'operator')",
        [],
        |row| row.get(0),
    )?;
    if !present {
        connection
            .execute_batch("ALTER TABLE users ADD COLUMN operator INTEGER NOT NULL DEFAULT 0")?;
    }
    Ok(())
}

/// The octets of a user's `scram_salt` (note §2.2, §4). INVENTED VALUE,
/// NOT FROM SPEC.
pub const SCRAM_SALT_LEN: usize = 16;

/// The longest `name` a user may have, in octets (docs/design/
/// multi-user-agent.md §4: the name is the `<name>` of an app password
/// `<name>.<secret>`, so a login names its user; bead mimid-vc8m.5).
/// INVENTED VALUE, NOT FROM SPEC. [`add`] refuses a longer name, and a
/// credential check reads no further than this.
pub const MAX_NAME_LEN: usize = 64;

/// Whether `name` can be a user's `name`: 1 to [`MAX_NAME_LEN`] octets
/// with no control character (`NUL` included). INVENTED, NOT FROM SPEC
/// (bead mimid-vc8m.5): what [`add`] takes, and so the only names a
/// credential check need look up.
#[must_use]
pub fn is_user_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_LEN && !name.chars().any(char::is_control)
}

/// One row of `users` as the credential checks read it (docs/design/
/// multi-user-agent.md §4; bead mimid-vc8m.5): whose it is, the name a
/// login names, the user's one SCRAM salt, and whether the user is
/// disabled. Its `Debug` output shows no salt.
#[derive(Clone)]
pub struct Account {
    tenant: Tenant,
    name: String,
    scram_salt: Vec<u8>,
    disabled: bool,
}

impl Account {
    /// The user, as a [`Tenant`]: for the credential check that matched a
    /// credential of this user's, and for nothing else.
    #[must_use]
    pub fn tenant(&self) -> &Tenant {
        &self.tenant
    }

    /// `users.name`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `users.scram_salt`: every SCRAM verifier of the user's is made
    /// with it (note §4).
    #[must_use]
    pub fn scram_salt(&self) -> &[u8] {
        &self.scram_salt
    }

    /// `users.disabled`: a disabled user logs in with nothing.
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("tenant", &self.tenant)
            .field("name", &self.name)
            .field("disabled", &self.disabled)
            .finish_non_exhaustive()
    }
}

/// Every row of `users`, by id, for mimid-agent-store's credential checks
/// (`credentials::Logins`; docs/design/multi-user-agent.md §4): a login
/// names its user, so the check reads every user's name and salt, and
/// hands on the [`Tenant`] of one only when a credential of that user's
/// matched. Empty if the table does not exist yet. Reads only.
///
/// # Errors
///
/// SQLite's.
pub fn accounts(connection: &Connection) -> rusqlite::Result<Vec<Account>> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(Vec::new());
    }
    let mut select =
        connection.prepare("SELECT id, name, scram_salt, disabled FROM users ORDER BY id")?;
    select
        .query_map([], |row| {
            Ok(Account {
                tenant: Tenant::of_row(UserId(row.get(0)?)),
                name: row.get(1)?,
                scram_salt: row.get(2)?,
                disabled: row.get::<_, i64>(3)? != 0,
            })
        })?
        .collect()
}

/// The `id` of a row of `users`: whose a per-user row is.
///
/// A value, not a permission: nothing outside this crate makes one, and
/// nothing opens a user's rows with one. A [`Tenant`] carries it
/// ([`Tenant::user_id`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserId(i64);

/// The user of the rows a front end outside the agent's process keeps in
/// a file of its own (the IRC process's `irc.sqlite`, whose push
/// subscriptions are mimid-agent-store's table; bead mimid-vc8m.3). Never a
/// row of the agent's `users` ([`add`] numbers from 1).
pub const FRONT_END_FILE_USER: UserId = UserId(0);

impl UserId {
    /// The user whose `users.id` is `id`.
    #[must_use]
    pub(crate) const fn new(id: i64) -> Self {
        Self(id)
    }

    /// The `users.id`.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }

    /// The owner under which the user's OpenMLS state is kept
    /// (`mimi_mls::Store::from_connection_for`): the id as 8 octets, big
    /// endian. INVENTED, NOT FROM SPEC (docs/design/multi-user-agent.md
    /// §2.1): any encoding that differs per id would do, and this one is
    /// fixed-length, so no owner is a prefix of another.
    #[must_use]
    pub fn mls_owner(self) -> Vec<u8> {
        self.0.to_be_bytes().to_vec()
    }
}

impl std::fmt::Display for UserId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl rusqlite::ToSql for UserId {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        self.0.to_sql()
    }
}

/// A database part of a schema older than the multi-user one: the
/// single-user layout, which this agent does not read or convert
/// (Mark, 2026-12-10). The database is left as it was.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the database's {part} schema is version {found}; this agent reads version {required}, \
     the multi-user schema, which needs a fresh database: nothing is converted, so move the \
     old database away and start again (its identity and rooms are not carried over)"
)]
pub struct OldSchema {
    /// The row of `schema_version`.
    pub part: String,
    /// Its version in the database.
    pub found: i64,
    /// The version this agent reads.
    pub required: i64,
}

/// The `<name>` of a user URI `mimi://<provider>/u/<name>`, or `None` for
/// anything else.
#[must_use]
pub fn name_of(user_uri: &str) -> Option<&str> {
    user_uri_domain(user_uri)?;
    user_uri.rsplit_once("/u/").map(|(_, name)| name)
}

/// An enabled user of the database, as the daemon runs it
/// ([`enabled_users`]; docs/design/multi-user-agent.md §5): whose it is,
/// the name a login names, the user URI and the live-stream token the
/// daemon opens the user's agent with. Its `Debug` output shows no token.
#[derive(Clone)]
pub struct LiveUser {
    tenant: Tenant,
    name: String,
    user_uri: String,
    live_token: String,
}

impl LiveUser {
    /// The user, as a [`Tenant`]: for the daemon that starts this user's
    /// own loops, and for nothing else.
    #[must_use]
    pub fn tenant(&self) -> &Tenant {
        &self.tenant
    }

    /// `users.name`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `users.user_uri`.
    #[must_use]
    pub fn user_uri(&self) -> &str {
        &self.user_uri
    }

    /// `users.live_token`: the bearer token of the user's live stream.
    /// A secret; never log it.
    #[must_use]
    pub fn live_token(&self) -> &str {
        &self.live_token
    }
}

impl std::fmt::Debug for LiveUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveUser")
            .field("tenant", &self.tenant)
            .field("name", &self.name)
            .field("user_uri", &self.user_uri)
            .finish_non_exhaustive()
    }
}

/// Every enabled user of the database, by id: the users a daemon with no
/// user in its configuration runs (docs/design/multi-user-agent.md §5;
/// bead mimid-vc8m.6). Empty if the table does not exist yet. Reads only.
///
/// # Errors
///
/// SQLite's.
pub fn enabled_users(connection: &Connection) -> rusqlite::Result<Vec<LiveUser>> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(Vec::new());
    }
    let mut select = connection.prepare(
        "SELECT id, name, user_uri, live_token FROM users WHERE disabled = 0 ORDER BY id",
    )?;
    select
        .query_map([], |row| {
            Ok(LiveUser {
                tenant: Tenant::of_row(UserId(row.get(0)?)),
                name: row.get(1)?,
                user_uri: row.get(2)?,
                live_token: row.get(3)?,
            })
        })?
        .collect()
}

/// [`enabled_users`] of the database at `path`, for the daemon before it
/// opens any agent: no file is no user. A database of the single-user
/// layout is refused, and nothing is written.
///
/// # Errors
///
/// [`crate::AgentError::OldSchema`] for a database of the single-user
/// layout; [`crate::AgentError::Database`].
pub fn enabled_at(path: &std::path::Path) -> Result<Vec<LiveUser>, crate::AgentError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let database = |what: &str, source: rusqlite::Error| crate::AgentError::Database {
        path: path.to_owned(),
        what: what.to_owned(),
        source: source.into(),
    };
    let connection = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| database("opening", e))?;
    connection
        .busy_timeout(crate::state::BUSY_TIMEOUT)
        .map_err(|e| database("configuring", e))?;
    if let Some(found) = schema_version(&connection, crate::state::SCHEMA_PART)
        .map_err(|e| database("reading the schema version", e))?
        .filter(|found| *found < crate::SCHEMA_VERSION)
    {
        return Err(crate::AgentError::OldSchema {
            path: path.to_owned(),
            old: OldSchema {
                part: crate::state::SCHEMA_PART.to_owned(),
                found,
                required: crate::SCHEMA_VERSION,
            },
        });
    }
    enabled_users(&connection).map_err(|e| database("reading the users table", e))
}

/// The user named `name`, with its user URI, for the operator's tools
/// that read a database of several users (`dump --user`, `danger
/// --user`); `None` if there is none.
///
/// # Errors
///
/// SQLite's.
pub fn named(connection: &Connection, name: &str) -> rusqlite::Result<Option<(Tenant, String)>> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(None);
    }
    connection
        .query_row(
            "SELECT id, user_uri FROM users WHERE name = ?1",
            [name],
            |row| Ok((Tenant::of_row(UserId(row.get(0)?)), row.get(1)?)),
        )
        .optional()
}

/// Why [`single_user`] refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SingleUserError {
    /// The database is another user's, or holds more than one.
    #[error("{0}")]
    Refused(String),
    /// SQLite failed.
    #[error("the users table")]
    Database(#[from] rusqlite::Error),
    /// The OS gave no random octets for the salt.
    #[error("no random octets for the user's SCRAM salt")]
    Random,
    /// [`add`]: a row has the name or the user URI already.
    #[error("the users table has a user named {0:?} already")]
    Exists(String),
    /// No row has the name.
    #[error("the users table has no user named {0:?}")]
    NoSuchUser(String),
}

/// The user of a database that serves one, for a daemon whose
/// configuration names its user (bead mimid-vc8m.3): on a database with no
/// user, the row of `user_uri` is made, its `name` the URI's `/u/<name>`,
/// its `live_token` `live_token` and a new random salt; on one whose only
/// user is `user_uri`, that user, its `live_token` set to `live_token`
/// (the configuration's is the one the stream uses). Run in the caller's
/// transaction.
///
/// # Errors
///
/// [`SingleUserError::Refused`] if `user_uri` is not a user URI, the
/// database's user is another, or it holds more than one;
/// [`SingleUserError::Database`] and [`SingleUserError::Random`].
pub fn single_user(
    connection: &Connection,
    user_uri: &str,
    live_token: &str,
) -> Result<Tenant, SingleUserError> {
    if name_of(user_uri).is_none() {
        return Err(SingleUserError::Refused(format!(
            "{user_uri} is not a mimi://<domain>/u/<name> user URI"
        )));
    }
    let mut select = connection.prepare("SELECT id, user_uri FROM users ORDER BY id LIMIT 2")?;
    let rows: Vec<(i64, String)> = select
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    drop(select);
    match rows.as_slice() {
        [] => add(connection, user_uri, live_token),
        [(id, uri)] if normalized_uri(uri) == normalized_uri(user_uri) => {
            connection.execute(
                "UPDATE users SET live_token = ?1 WHERE id = ?2 AND live_token IS NOT ?1",
                params![live_token, id],
            )?;
            Ok(Tenant::of_row(UserId(*id)))
        }
        [(_, uri)] => Err(SingleUserError::Refused(format!(
            "is for {uri}, not {user_uri}"
        ))),
        _ => Err(SingleUserError::Refused(
            "holds more than one user; a configuration that names its user runs that one \
             user only: leave user_uri and token_file out to run every user of the table"
                .to_owned(),
        )),
    }
}

/// [`single_user`] in the database at `path`, for a tool that opens the
/// database while the daemon may hold it (the `app-password` CLI): the
/// file and its directory are made private (0600 in 0700) if missing, a
/// database of the single-user layout is refused before anything is
/// written, and the row is made or read in a transaction of its own.
///
/// # Errors
///
/// [`crate::AgentError::OldSchema`] for a database of the single-user
/// layout, left as it was; [`crate::AgentError::State`] if the file cannot
/// be made or [`single_user`] refuses; [`crate::AgentError::Database`].
///
/// # Panics
///
/// As [`crate::write_gate::WriteGate::enter`], which it
/// reaches: with debug assertions it aborts the process when called
/// without a turn on a thread that drives async tasks. Call it outside
/// async code, or inside
/// [`crate::write_gate::WriteGate::with_turn`].
pub fn single_user_at(
    path: &std::path::Path,
    user_uri: &str,
    live_token: &str,
) -> Result<Tenant, crate::AgentError> {
    write_at(path, |connection| {
        single_user(connection, user_uri, live_token)
    })
}

/// [`add`] in the database at `path`, in a transaction of its own, the
/// file made as [`single_user_at`] makes it: how `mimid-agent <config>
/// users add` enrols a user (docs/design/multi-user-agent.md §6; bead
/// mimid-vc8m.7.1).
///
/// Takes a turn of the file's write gate by blocking
/// ([`crate::write_gate::WriteGate::enter`]): async code awaits a turn
/// first (`WriteGate::with_turn`), within which this does not wait.
///
/// # Errors
///
/// As [`single_user_at`], with [`add`]'s refusals as
/// [`crate::AgentError::State`]: a name or URI already there among them.
///
/// # Panics
///
/// As [`crate::write_gate::WriteGate::enter`], which it
/// reaches: with debug assertions it aborts the process when called
/// without a turn on a thread that drives async tasks. Call it outside
/// async code, or inside
/// [`crate::write_gate::WriteGate::with_turn`].
pub fn add_at(
    path: &std::path::Path,
    user_uri: &str,
    live_token: &str,
) -> Result<Tenant, crate::AgentError> {
    write_at(path, |connection| add(connection, user_uri, live_token))
}

/// [`set_disabled`] in the database at `path`, in a transaction of its
/// own, under a turn of the file's write gate as [`add_at`] takes it.
///
/// # Errors
///
/// As [`add_at`], with [`SingleUserError::NoSuchUser`] as
/// [`crate::AgentError::State`].
///
/// # Panics
///
/// As [`crate::write_gate::WriteGate::enter`], which it
/// reaches: with debug assertions it aborts the process when called
/// without a turn on a thread that drives async tasks. Call it outside
/// async code, or inside
/// [`crate::write_gate::WriteGate::with_turn`].
pub fn set_disabled_at(
    path: &std::path::Path,
    name: &str,
    disabled: bool,
) -> Result<Tenant, crate::AgentError> {
    write_at(path, |connection| set_disabled(connection, name, disabled))
}

/// Disables or enables the user named `name` (`users.disabled`;
/// docs/design/multi-user-agent.md §6): a disabled user's credentials
/// match nothing, which every credential check sees at its next read of
/// the table, and a daemon started afterwards does not run the user. Its
/// rows are kept. Setting what is already set is no change and no error.
/// Run in the caller's transaction.
///
/// # Errors
///
/// [`SingleUserError::NoSuchUser`] if no row has the name, and
/// [`SingleUserError::Database`].
pub fn set_disabled(
    connection: &Connection,
    name: &str,
    disabled: bool,
) -> Result<Tenant, SingleUserError> {
    let (tenant, _) =
        named(connection, name)?.ok_or_else(|| SingleUserError::NoSuchUser(name.to_owned()))?;
    connection.execute(
        "UPDATE users SET disabled = ?1 WHERE id = ?2",
        params![i64::from(disabled), tenant.user_id()],
    )?;
    Ok(tenant)
}

/// Whether `tenant`'s row of `users` is flagged an operator (bead
/// mimid-9pkw): the one fact every inline operator command's
/// authorization checks. Read only; false for a row without the flag.
///
/// # Errors
///
/// [`crate::AgentError::Database`].
pub fn is_operator_at(path: &std::path::Path, tenant: &Tenant) -> Result<bool, crate::AgentError> {
    if !path.exists() {
        return Ok(false);
    }
    read_at(path, "reading the users table", |connection| {
        let present: bool = connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('users') WHERE name = 'operator')",
            [],
            |row| row.get(0),
        )?;
        if !present {
            return Ok(false);
        }
        connection
            .query_row(
                "SELECT operator FROM users WHERE id = ?1",
                [tenant.user_id()],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map(|flag| flag.unwrap_or(0) != 0)
    })
}

/// [`set_operator`] in the database at `path`, in a transaction of its
/// own, under a turn of the file's write gate as [`add_at`] takes it: the
/// CLI's `users operator <name> [on|off]`, and nothing else, changes it.
///
/// # Errors
///
/// As [`set_disabled_at`].
///
/// # Panics
///
/// As [`set_disabled_at`].
pub fn set_operator_at(
    path: &std::path::Path,
    name: &str,
    operator: bool,
) -> Result<Tenant, crate::AgentError> {
    write_at(path, |connection| set_operator(connection, name, operator))
}

/// Marks the user named `name` as an operator, or no longer one
/// (`users.operator`; bead mimid-9pkw). Setting what is already set is no
/// change and no error. Run in the caller's transaction.
///
/// # Errors
///
/// [`SingleUserError::NoSuchUser`] if no row has the name, and
/// [`SingleUserError::Database`].
pub fn set_operator(
    connection: &Connection,
    name: &str,
    operator: bool,
) -> Result<Tenant, SingleUserError> {
    let (tenant, _) =
        named(connection, name)?.ok_or_else(|| SingleUserError::NoSuchUser(name.to_owned()))?;
    connection.execute(
        "UPDATE users SET operator = ?1 WHERE id = ?2",
        params![i64::from(operator), tenant.user_id()],
    )?;
    Ok(tenant)
}

/// Deletes every row of `tenant`'s in the database at `path` and the
/// user's row of `users`, in one transaction: the last step of `users
/// remove` (docs/design/multi-user-agent.md §6.1; bead mimid-vc8m.7.3).
/// Another user's rows are not touched.
///
/// The tables are read from the database itself: every one with a
/// `user_id` column, this crate's and mimid-agent-store's, and every one
/// with an `owner` ([`UserId::mls_owner`]), OpenMLS's. A table added later
/// is keyed by its user (mimid-agent-store's schema test) and so is
/// covered without a change here.
///
/// The caller has closed the user's agent and holds
/// [`crate::StateLock::take_removal`], so nothing opens it again. A user
/// who is not disabled is refused and nothing is deleted, since a daemon
/// may be running them. Takes a turn of the write gate as [`add_at`]
/// does.
///
/// # Errors
///
/// As [`add_at`]; [`crate::AgentError::State`] if the user is enabled or
/// has no row.
///
/// # Panics
///
/// As [`crate::write_gate::WriteGate::enter`], which it
/// reaches: with debug assertions it aborts the process when called
/// without a turn on a thread that drives async tasks. Call it outside
/// async code, or inside
/// [`crate::write_gate::WriteGate::with_turn`].
pub fn remove_at(path: &std::path::Path, tenant: &Tenant) -> Result<(), crate::AgentError> {
    write_at(path, |connection| {
        // Checked at the commit, whatever order the tables come in.
        connection.execute_batch("PRAGMA defer_foreign_keys = ON")?;
        let tables: Vec<(String, String)> = connection
            .prepare(
                "SELECT t.name, c.name FROM sqlite_master AS t, pragma_table_info(t.name) AS c
                 WHERE t.type = 'table' AND c.name IN ('user_id', 'owner')",
            )?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<_, _>>()?;
        let user = tenant.user_id();
        // ponytail: one transaction, which holds back a running daemon's
        // writers for as long as it takes; past BUSY_TIMEOUT they fail and
        // try again. Delete in slices if a user's history grows that far.
        for (table, column) in tables {
            let sql = format!("DELETE FROM \"{table}\" WHERE \"{column}\" = ?1");
            if column == "owner" {
                connection.execute(&sql, [user.mls_owner()])?;
            } else {
                connection.execute(&sql, [user])?;
            }
        }
        match connection.execute(
            "DELETE FROM users WHERE id = ?1 AND disabled != 0",
            [tenant.user_id()],
        )? {
            0 => Err(SingleUserError::Refused(format!(
                "user {user} is not a disabled user of the table: nothing is deleted"
            ))),
            _ => Ok(()),
        }
    })
}

/// [`named`] in the database at `path`, read only: `None` with no file,
/// no table or no such user.
///
/// # Errors
///
/// [`crate::AgentError::Database`].
pub fn named_at(
    path: &std::path::Path,
    name: &str,
) -> Result<Option<(Tenant, String)>, crate::AgentError> {
    if !path.exists() {
        return Ok(None);
    }
    read_at(path, "reading the users table", |connection| {
        named(connection, name)
    })
}

/// The live-stream token of `tenant`, disabled or not, read only: for
/// `users remove`, which opens a disabled user's agent to leave the rooms
/// the user is in (docs/design/multi-user-agent.md §6.1; bead
/// mimid-vc8m.7.3). A secret; never log it.
///
/// # Errors
///
/// [`crate::AgentError::Database`], the user having no row among them.
pub fn live_token_at(path: &std::path::Path, tenant: &Tenant) -> Result<String, crate::AgentError> {
    read_at(path, "reading the users table", |connection| {
        connection.query_row(
            "SELECT live_token FROM users WHERE id = ?1",
            [tenant.user_id()],
            |row| row.get(0),
        )
    })
}

/// Runs `read` on a connection to the database at `path`, which exists,
/// that cannot write; `what` names it in an error.
pub(crate) fn read_at<T>(
    path: &std::path::Path,
    what: &str,
    read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> Result<T, crate::AgentError> {
    Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .and_then(|connection| {
        connection.busy_timeout(crate::state::BUSY_TIMEOUT)?;
        read(&connection)
    })
    .map_err(|source| crate::AgentError::Database {
        path: path.to_owned(),
        what: what.to_owned(),
        source: source.into(),
    })
}

/// Runs `change` on the database at `path` in an `IMMEDIATE` transaction
/// of its own under a turn of the file's write gate, with the `users`
/// table made if missing: the file and its directory made private (0600
/// in 0700) if missing, and a database of the single-user layout refused
/// before anything is written. What [`single_user_at`], [`add_at`],
/// [`set_disabled_at`] and [`remove_at`] share.
fn write_at<T>(
    path: &std::path::Path,
    change: impl FnOnce(&Connection) -> Result<T, SingleUserError>,
) -> Result<T, crate::AgentError> {
    use std::os::unix::fs::DirBuilderExt;
    let state = |detail: String, source: Option<std::io::Error>| crate::AgentError::State {
        path: path.to_owned(),
        detail,
        source,
    };
    let database = |what: &str, source: rusqlite::Error| crate::AgentError::Database {
        path: path.to_owned(),
        what: what.to_owned(),
        source: source.into(),
    };
    if let Some(parent) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| state("cannot create its directory".to_owned(), Some(e)))?;
    }
    crate::create_database_file(path).map_err(|e| state("cannot create".to_owned(), Some(e)))?;
    let connection = Connection::open(path).map_err(|e| database("opening", e))?;
    connection
        .busy_timeout(crate::state::BUSY_TIMEOUT)
        // What a removed user's rows held is overwritten, as on every
        // other connection that writes the file (crate::state).
        .and_then(|()| connection.pragma_update(None, "secure_delete", true))
        .map_err(|e| database("configuring", e))?;
    if let Some(found) = schema_version(&connection, crate::state::SCHEMA_PART)
        .map_err(|e| database("reading the schema version", e))?
        .filter(|found| *found < crate::SCHEMA_VERSION)
    {
        return Err(crate::AgentError::OldSchema {
            path: path.to_owned(),
            old: OldSchema {
                part: crate::state::SCHEMA_PART.to_owned(),
                found,
                required: crate::SCHEMA_VERSION,
            },
        });
    }
    // Under the file's write gate, as every write of this process's
    // (crate::write_gate; bead mimid-vc8m.9).
    let _turn = crate::write_gate::WriteGate::of(path).enter();
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| database("starting a transaction", e))?;
    let user = connection
        .execute_batch(SCHEMA)
        .map_err(SingleUserError::from)
        .and_then(|()| ensure_operator_column(&connection).map_err(SingleUserError::from))
        .and_then(|()| change(&connection));
    match user {
        Ok(user) => {
            connection
                .execute_batch("COMMIT")
                .map_err(|e| database("committing the user", e))?;
            Ok(user)
        }
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            Err(match error {
                SingleUserError::Database(e) => database("reading the users table", e),
                other => state(other.to_string(), None),
            })
        }
    }
}

/// Adds the row of `user_uri`, its `name` the URI's `/u/<name>`, its
/// `live_token` `live_token` and a new random salt, making the table if
/// the database has none. Run in the caller's transaction.
///
/// # Errors
///
/// [`SingleUserError::Refused`] if `user_uri` is not a user URI, or its
/// name is not one [`is_user_name`] takes; [`SingleUserError::Exists`]
/// for a name or URI already there; [`SingleUserError::Database`] and
/// [`SingleUserError::Random`].
pub fn add(
    connection: &Connection,
    user_uri: &str,
    live_token: &str,
) -> Result<Tenant, SingleUserError> {
    let name = name_of(user_uri).ok_or_else(|| {
        SingleUserError::Refused(format!(
            "{user_uri} is not a mimi://<domain>/u/<name> user URI"
        ))
    })?;
    if !is_user_name(name) {
        return Err(SingleUserError::Refused(format!(
            "the name of {user_uri} is not 1 to {MAX_NAME_LEN} octets without control characters"
        )));
    }
    let mut salt = [0u8; SCRAM_SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| SingleUserError::Random)?;
    connection.execute_batch(SCHEMA)?;
    match connection.execute(
        "INSERT INTO users (name, user_uri, live_token, scram_salt, created_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![name, user_uri, live_token, &salt[..], now_ms()],
    ) {
        Ok(_) => Ok(Tenant::of_row(UserId(connection.last_insert_rowid()))),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            Err(SingleUserError::Exists(name.to_owned()))
        }
        Err(e) => Err(e.into()),
    }
}

/// The user of the row whose `user_uri` is `user_uri` (by its normalized URI), or a
/// new row for it ([`add`]) if there is none. Run in the caller's
/// transaction.
///
/// # Errors
///
/// SQLite's, and those of [`add`].
pub fn ensure(
    connection: &Connection,
    user_uri: &str,
    live_token: &str,
) -> Result<Tenant, SingleUserError> {
    connection.execute_batch(SCHEMA)?;
    match find(connection, user_uri)? {
        Some(user) => Ok(user),
        None => add(connection, user_uri, live_token),
    }
}

/// The user of the row whose `user_uri` is `user_uri`, compared
/// normalized, if there is one. Reads only. Crate-private: a lookup by
/// URI proves nothing, and is a `Tenant` only for this crate's own read
/// of the configured user's saved hello before the agent opens.
///
/// # Errors
///
/// SQLite's.
pub(crate) fn find(connection: &Connection, user_uri: &str) -> rusqlite::Result<Option<Tenant>> {
    let wanted = normalized_uri(user_uri).into_owned();
    let mut select = connection.prepare("SELECT id, user_uri FROM users ORDER BY id")?;
    let rows = select.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (id, uri) = row?;
        if normalized_uri(&uri) == wanted {
            return Ok(Some(Tenant::of_row(UserId(id))));
        }
    }
    Ok(None)
}

/// The one user of a database that serves one, with its user URI, for the
/// operator's tools that read a database without a configuration
/// (`dump`, `danger`): `None` with no user.
///
/// # Errors
///
/// [`SingleUserError::Refused`] if it holds more than one, and
/// [`SingleUserError::Database`].
pub fn only_user(connection: &Connection) -> Result<Option<(Tenant, String)>, SingleUserError> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(None);
    }
    let mut select = connection.prepare("SELECT id, user_uri FROM users ORDER BY id LIMIT 2")?;
    let rows: Vec<(i64, String)> = select
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    match rows.as_slice() {
        [] => Ok(None),
        [(id, uri)] => Ok(Some((Tenant::of_row(UserId(*id)), uri.clone()))),
        _ => Err(SingleUserError::Refused(
            "holds more than one user; name the user with --user <name>".to_owned(),
        )),
    }
}

/// The version `part` has in the database's `schema_version`, if the
/// table and the row are there. Reads only.
///
/// # Errors
///
/// SQLite's.
pub fn schema_version(connection: &Connection, part: &str) -> rusqlite::Result<Option<i64>> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_version')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(None);
    }
    connection
        .query_row(
            "SELECT version FROM schema_version WHERE part = ?1",
            [part],
            |row| row.get(0),
        )
        .optional()
}

/// Milliseconds since the UNIX epoch; 0 before it.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        connection
    }

    /// The owner is the id's 8 octets, big endian.
    #[test]
    fn the_mls_owner_is_the_id_big_endian() {
        assert_eq!(UserId::new(1).mls_owner(), [0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            UserId::new(0x0102_0304_0506_0708).mls_owner(),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
    }

    #[test]
    fn the_name_is_the_uris_last_segment() {
        assert_eq!(name_of("mimi://a.example/u/alice"), Some("alice"));
        assert_eq!(name_of("mimi://a.example/r/alice"), None);
        assert_eq!(name_of("mimi://a.example/u/a/b"), None);
    }

    /// A fresh database gets the user's row; the same user again is the
    /// same row with the configuration's token; another user, or a second
    /// row, is refused.
    #[test]
    fn one_user_is_made_kept_and_no_other_is_taken() {
        let connection = database();
        let alice = single_user(&connection, "mimi://a.example/u/alice", "t1").unwrap();
        let (name, token, salt): (String, String, Vec<u8>) = connection
            .query_row(
                "SELECT name, live_token, scram_salt FROM users WHERE id = ?1",
                [alice.user_id()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!((name.as_str(), token.as_str()), ("alice", "t1"));
        assert_eq!(salt.len(), SCRAM_SALT_LEN);
        assert_eq!(
            single_user(&connection, "mimi://A.EXAMPLE/u/alice", "t2").unwrap(),
            alice
        );
        let token: String = connection
            .query_row("SELECT live_token FROM users", [], |row| row.get(0))
            .unwrap();
        assert_eq!(token, "t2");
        assert!(matches!(
            single_user(&connection, "mimi://a.example/u/bob", "t"),
            Err(SingleUserError::Refused(_))
        ));
        add(&connection, "mimi://a.example/u/bob", "t").unwrap();
        assert!(
            matches!(
                add(&connection, "mimi://b.example/u/bob", "t"),
                Err(SingleUserError::Exists(name)) if name == "bob"
            ),
            "a name is one user's"
        );
        assert!(matches!(
            single_user(&connection, "mimi://a.example/u/alice", "t"),
            Err(SingleUserError::Refused(_))
        ));
        assert!(matches!(
            only_user(&connection),
            Err(SingleUserError::Refused(_))
        ));
    }

    /// Disabling and enabling flip `users.disabled` of the named row
    /// alone, as [`accounts`] reads it; a name with no row is refused.
    #[test]
    fn a_user_is_disabled_and_enabled_by_name() {
        let connection = database();
        let alice = add(&connection, "mimi://a.example/u/alice", "t").unwrap();
        add(&connection, "mimi://a.example/u/bob", "t").unwrap();
        let disabled = |connection: &Connection| -> Vec<(String, bool)> {
            accounts(connection)
                .unwrap()
                .iter()
                .map(|a| (a.name().to_owned(), a.is_disabled()))
                .collect()
        };
        assert_eq!(set_disabled(&connection, "alice", true).unwrap(), alice);
        assert_eq!(
            disabled(&connection),
            [("alice".to_owned(), true), ("bob".to_owned(), false)]
        );
        // Again is no change and no error.
        set_disabled(&connection, "alice", true).unwrap();
        assert_eq!(enabled_users(&connection).unwrap().len(), 1);
        set_disabled(&connection, "alice", false).unwrap();
        assert_eq!(
            disabled(&connection),
            [("alice".to_owned(), false), ("bob".to_owned(), false)]
        );
        assert!(matches!(
            set_disabled(&connection, "carol", true),
            Err(SingleUserError::NoSuchUser(name)) if name == "carol"
        ));
    }

    /// Bead mimid-9pkw: the operator flag is off by default, set and
    /// cleared by name for the named row alone, and a name with no row is
    /// refused.
    #[test]
    fn the_operator_flag_is_set_and_cleared_by_name() {
        let connection = database();
        let alice = add(&connection, "mimi://a.example/u/alice", "t").unwrap();
        add(&connection, "mimi://a.example/u/bob", "t").unwrap();
        assert!(!is_operator_at_path(&connection, &alice));
        assert_eq!(set_operator(&connection, "alice", true).unwrap(), alice);
        assert!(is_operator_at_path(&connection, &alice));
        // Again is no change and no error.
        set_operator(&connection, "alice", true).unwrap();
        assert!(is_operator_at_path(&connection, &alice));
        set_operator(&connection, "alice", false).unwrap();
        assert!(!is_operator_at_path(&connection, &alice));
        assert!(matches!(
            set_operator(&connection, "carol", true),
            Err(SingleUserError::NoSuchUser(name)) if name == "carol"
        ));
    }

    /// [`is_operator_at`] over a connection, as its test reads it.
    fn is_operator_at_path(connection: &Connection, tenant: &Tenant) -> bool {
        connection
            .query_row(
                "SELECT operator FROM users WHERE id = ?1",
                [tenant.user_id()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
            != 0
    }

    /// docs/design/multi-user-agent.md §6.1: an enabled user's rows are
    /// not deleted, whatever they are, and a disabled one's go from every
    /// table with a `user_id` or `owner`, known here or not, the other
    /// user's staying.
    #[test]
    fn a_removed_users_rows_go_from_every_table_and_an_enabled_users_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(crate::DATABASE_FILE);
        let alice = add_at(&path, "mimi://a.example/u/alice", "live-a").unwrap();
        let bob = add_at(&path, "mimi://a.example/u/bob", "live-b").unwrap();
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE later (user_id INTEGER NOT NULL REFERENCES users(id), x TEXT);
                 CREATE TABLE later_mls (owner BLOB NOT NULL, x TEXT);",
            )
            .unwrap();
        for user in [&alice, &bob] {
            connection
                .execute("INSERT INTO later VALUES (?1, 'x')", [user.user_id()])
                .unwrap();
            connection
                .execute(
                    "INSERT INTO later_mls VALUES (?1, 'x')",
                    [user.user_id().mls_owner()],
                )
                .unwrap();
        }
        let counts = || -> Vec<i64> {
            ["users", "later", "later_mls"]
                .iter()
                .map(|table| {
                    connection
                        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                        .unwrap()
                })
                .collect()
        };
        assert!(remove_at(&path, &alice).is_err());
        assert_eq!(counts(), [2, 2, 2]);
        set_disabled_at(&path, "alice", true).unwrap();
        remove_at(&path, &alice).unwrap();
        assert_eq!(counts(), [1, 1, 1]);
        assert_eq!(named_at(&path, "alice").unwrap(), None);
        assert_eq!(named_at(&path, "bob").unwrap().unwrap().0, bob);
    }
}

#[cfg(test)]
mod operator_migration_tests {
    use super::*;

    /// Bead mimid-9pkw: a `users` table made before the operator flag
    /// gains it, default 0, without the schema version moving.
    #[test]
    fn an_older_users_table_gains_the_operator_column() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE users (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    user_uri TEXT NOT NULL UNIQUE,
                    live_token TEXT NOT NULL,
                    scram_salt BLOB NOT NULL,
                    created_ms INTEGER NOT NULL,
                    disabled INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO users (name, user_uri, live_token, scram_salt, created_ms)
                VALUES ('alice', 'mimi://a.example/u/alice', 't', x'00', 0);",
            )
            .unwrap();
        ensure_operator_column(&connection).unwrap();
        // Twice is no change.
        ensure_operator_column(&connection).unwrap();
        let (tenant, _) = named(&connection, "alice").unwrap().unwrap();
        assert_eq!(set_operator(&connection, "alice", true).unwrap(), tenant);
        let flag: i64 = connection
            .query_row(
                "SELECT operator FROM users WHERE id = ?1",
                [tenant.user_id()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(flag, 1);
    }
}
