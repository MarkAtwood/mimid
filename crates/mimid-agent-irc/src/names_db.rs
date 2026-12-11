//! [`DbNames`]: the name store of an IRC front end out of process (bead
//! mimid-wmdj.1.5; docs/design/agent-frontend-protocol.md §3.3 item 1;
//! decisions mimid-1wgh.266 and mimid-1wgh.270). Its records come from
//! the agent without `ext`, so what [`crate::name_store::ExtNames`] keeps
//! in `ext["irc"]` is kept here instead, in the IRC process's own SQLite
//! database, [`DATABASE_FILE`] in its state directory, beside nothing of
//! the agent's.
//!
//! # The schema
//!
//! The database's `schema_version` table holds one row per part, as the
//! agent's own database does (`mimid_agent_store::db`): this module's
//! part is [`SCHEMA_PART`] at [`SCHEMA_VERSION`], and the push tables
//! ([`mimid_agent_store::push::PushSubscriptions`], opened on the same
//! file) are part `push` with their own version. Version 2:
//!
//! Rows are by record key, as `ext` is per record, except a catalogue
//! room's, which is no record and goes by its room URI; the push tables
//! share the file (decision mimid-1wgh.290).
//!
//! - `nicks (person, nick, since)`: a person's nick by their record key,
//!   and when it was given, in milliseconds since the epoch;
//! - `nick_history (person, position, nick, since, until)`: the nicks a
//!   person held before, `position` rising with age reversed (the newest
//!   has the highest), at most [`MAX_NICK_HISTORY`] per person;
//! - `channels (room, channel)` and `hidden (room, at)`: a room's slot by
//!   its record key, a channel name or when its query was closed, never
//!   both ([`RoomName`]);
//! - `system_shown (login, seq)`: the system Chat marks (decision
//!   mimid-1wgh.217);
//! - `catalogue_channels (uri, channel)`: the channel name held for a
//!   catalogue room the user is not in, by its room URI in normal form
//!   (docs/design/room-catalogue.md §6.1 "Names"; decision
//!   mimid-1wgh.345 item 9). Version 2 added it.
//!
//! Times and sequence numbers are `u64` here and SQLite integers are
//! `i64`; a value past `i64::MAX` is refused on the way in, and a
//! negative one read back makes the file malformed.
//!
//! # Migrations
//!
//! A file with no row for this part is new: the tables are made and the
//! row written, in one transaction. A file at [`SCHEMA_VERSION`] is read
//! as it is. A file at an older version is brought up by
//! [`MIGRATIONS`], whose entry `n - 1` takes version `n` to `n + 1`, all
//! in the same transaction, so a failed migration leaves the file as it
//! was. A file at a newer version was written by a newer front end and is
//! refused, never written: this one cannot know what it would lose.
//!
//! # Limitations
//!
//! - Everything is read into memory at [`DbNames::open`] and written
//!   through, one transaction per change; the IRC front end writes a name
//!   rarely, when it is first given.
//! - The rows of a record forgotten while this process was not
//!   connected, which no change told it of, go when a load of the
//!   records ends complete without that record's key
//!   ([`NameStore::prune`], in one transaction; bead mimid-wmdj.1.12),
//!   and so does the row of a catalogue room no longer in the catalogue.
//!   Until then they stay, not read by anything. A load that ends early
//!   prunes nothing, nor does one holding a person, room or catalogue
//!   room this build could not read.
//! - The file's rows are not bounded beyond the records that caused
//!   them: it is this process's own file, never a peer's.
//! - Two processes opening one file would both write it; the state lock
//!   of the IRC process (bead mimid-wmdj.1.7) is what keeps it to one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mimid_agent_store::State;
use mimid_agent_store::db::BUSY_TIMEOUT;
use mimid_agent_store::push::PushSubscriptions;
use mimid_agent_store::record::{CatalogueRoom, Key, Person, Room};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::name_store::{NameStore, NameStoreError, Pruned, RoomName};
use crate::names::{Had, MAX_NICK_HISTORY};

/// The database file in the IRC process's state directory.
pub const DATABASE_FILE: &str = "irc.sqlite";

/// This module's row in `schema_version`.
pub const SCHEMA_PART: &str = "irc-names";

/// This part's schema version. Version 1: nicks, their history, channel
/// names, closed queries and the system Chat marks. Version 2: the
/// catalogue rooms' channel names.
pub const SCHEMA_VERSION: i64 = 2;

/// The table of schema versions every part of the database shares.
const SCHEMA_VERSIONS: &str = "
CREATE TABLE IF NOT EXISTS schema_version (part TEXT PRIMARY KEY NOT NULL,
                                           version INTEGER NOT NULL);
";

/// The schema of this part at [`SCHEMA_VERSION`].
const SCHEMA: &str = "
CREATE TABLE nicks (person TEXT PRIMARY KEY NOT NULL,
                    nick TEXT NOT NULL,
                    since INTEGER NOT NULL);
CREATE TABLE nick_history (person TEXT NOT NULL,
                           position INTEGER NOT NULL,
                           nick TEXT NOT NULL,
                           since INTEGER,
                           until INTEGER NOT NULL,
                           PRIMARY KEY (person, position));
CREATE TABLE channels (room TEXT PRIMARY KEY NOT NULL, channel TEXT NOT NULL);
CREATE TABLE hidden (room TEXT PRIMARY KEY NOT NULL, at INTEGER NOT NULL);
CREATE TABLE system_shown (login TEXT PRIMARY KEY NOT NULL, seq INTEGER NOT NULL);
CREATE TABLE catalogue_channels (uri TEXT PRIMARY KEY NOT NULL, channel TEXT NOT NULL);
";

/// The migrations: entry `n - 1` takes this part from version `n` to
/// `n + 1`.
pub const MIGRATIONS: &[&str] = &[
    // 1 to 2: the catalogue rooms' channel names (bead mimid-7n7n.41.12).
    "CREATE TABLE catalogue_channels (uri TEXT PRIMARY KEY NOT NULL, channel TEXT NOT NULL);",
];

/// The names of one IRC instance in its own `irc.sqlite`.
pub struct DbNames {
    path: PathBuf,
    connection: Connection,
    /// Person key to nick and when it was given.
    nicks: BTreeMap<Key, (String, u64)>,
    /// Person key to the nicks they held before, oldest first.
    history: BTreeMap<Key, Vec<(u64, Had)>>,
    /// Room key to what its slot holds.
    rooms: BTreeMap<Key, RoomName>,
    /// Login to the highest system notice it was shown.
    shown: BTreeMap<String, u64>,
    /// Catalogue room URI to the channel name held for it.
    catalogue: BTreeMap<String, String>,
    /// The push tables in the same file.
    push: Arc<PushSubscriptions>,
}

impl std::fmt::Debug for DbNames {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbNames")
            .field("path", &self.path)
            .field("nicks", &self.nicks.len())
            .field("rooms", &self.rooms.len())
            .finish_non_exhaustive()
    }
}

/// The error for a SQLite failure on the file at `path`.
fn sql_error(path: &Path) -> impl Fn(rusqlite::Error) -> NameStoreError + Copy + '_ {
    move |source| NameStoreError::Database {
        path: path.to_owned(),
        source,
    }
}

/// `value` as a SQLite integer.
fn to_sql(value: u64, what: &str) -> Result<i64, NameStoreError> {
    i64::try_from(value)
        .map_err(|_| NameStoreError::Malformed(format!("{what} {value} is too large")))
}

/// A SQLite integer read back as `u64`.
fn from_sql(value: i64, what: &str) -> Result<u64, NameStoreError> {
    u64::try_from(value)
        .map_err(|_| NameStoreError::Malformed(format!("{what} {value} is negative")))
}

impl DbNames {
    /// [`DbNames::open`] from async code: opening writes the push tables
    /// under the file's write gate (`mimid_agent_core::write_gate`), so
    /// the turn is waited for here, without blocking the thread, and
    /// the open made under it.
    ///
    /// # Errors
    ///
    /// As [`DbNames::open`].
    pub async fn open_async(path: &Path) -> Result<Self, NameStoreError> {
        let _turn = mimid_agent_core::write_gate::WriteGate::of(path)
            .turn()
            .await;
        Self::open(path)
    }

    /// Opens the names in the database at `path` (an IRC process's
    /// [`DATABASE_FILE`]), making the file (mode 0600, its directory 0700
    /// if missing) and the tables if they do not exist, bringing an older
    /// schema up to date ([`MIGRATIONS`]), and opening the push tables in
    /// the same file.
    ///
    /// # Errors
    ///
    /// [`NameStoreError::Io`], [`NameStoreError::Database`],
    /// [`NameStoreError::Malformed`] for a newer schema version or a
    /// malformed row, and [`NameStoreError::Push`].
    pub fn open(path: &Path) -> Result<Self, NameStoreError> {
        let io = |source| NameStoreError::Io {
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
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)
                .map_err(io)?;
        }
        let database = |source| NameStoreError::Database {
            path: path.to_owned(),
            source,
        };
        let mut connection = Connection::open(path).map_err(database)?;
        connection
            .pragma_update(None, "secure_delete", true)
            .map_err(database)?;
        connection.busy_timeout(BUSY_TIMEOUT).map_err(database)?;
        // As every connection on the agent's database sets them (decision
        // mimid-1wgh.134): a write-ahead log, and commits not flushed to
        // the device. A name lost to a power cut is given again.
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(database)?;
        connection
            .pragma_update(None, "synchronous", "NORMAL")
            .map_err(database)?;
        migrate(&mut connection).map_err(|e| match e {
            Migrate::Sql(source) => database(source),
            Migrate::Unknown(version) => NameStoreError::Malformed(format!(
                "schema version {version}; this front end reads versions 1 to {SCHEMA_VERSION}"
            )),
        })?;
        let push = Arc::new(PushSubscriptions::open_front_end_file(path)?);
        let mut names = Self {
            path: path.to_owned(),
            connection,
            nicks: BTreeMap::new(),
            history: BTreeMap::new(),
            rooms: BTreeMap::new(),
            shown: BTreeMap::new(),
            catalogue: BTreeMap::new(),
            push,
        };
        names.read()?;
        Ok(names)
    }

    /// Reads every row into memory.
    fn read(&mut self) -> Result<(), NameStoreError> {
        let database = sql_error(&self.path);
        let c = &self.connection;
        let mut nicks = BTreeMap::new();
        let mut statement = c
            .prepare("SELECT person, nick, since FROM nicks")
            .map_err(database)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(database)?;
        for row in rows {
            let (person, nick, since) = row.map_err(database)?;
            nicks.insert(person, (nick, from_sql(since, "since")?));
        }
        let mut history: BTreeMap<Key, Vec<(u64, Had)>> = BTreeMap::new();
        let mut statement = c
            .prepare(
                "SELECT person, position, nick, since, until FROM nick_history \
                 ORDER BY person, position",
            )
            .map_err(database)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(database)?;
        for row in rows {
            let (person, position, nick, since, until) = row.map_err(database)?;
            history.entry(person).or_default().push((
                from_sql(position, "position")?,
                Had {
                    nick,
                    from: since.map(|s| from_sql(s, "since")).transpose()?,
                    to: from_sql(until, "until")?,
                },
            ));
        }
        let mut rooms = BTreeMap::new();
        let mut statement = c
            .prepare("SELECT room, channel FROM channels")
            .map_err(database)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(database)?;
        for row in rows {
            let (room, channel) = row.map_err(database)?;
            rooms.insert(room, RoomName::Channel(channel));
        }
        let mut statement = c.prepare("SELECT room, at FROM hidden").map_err(database)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(database)?;
        for row in rows {
            let (room, at) = row.map_err(database)?;
            if rooms
                .insert(room.clone(), RoomName::HiddenAt(from_sql(at, "at")?))
                .is_some()
            {
                return Err(NameStoreError::Malformed(format!(
                    "room {room} has both a channel name and a closed query"
                )));
            }
        }
        let mut shown = BTreeMap::new();
        let mut statement = c
            .prepare("SELECT login, seq FROM system_shown")
            .map_err(database)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(database)?;
        for row in rows {
            let (login, seq) = row.map_err(database)?;
            shown.insert(login, from_sql(seq, "seq")?);
        }
        let mut catalogue = BTreeMap::new();
        let mut statement = c
            .prepare("SELECT uri, channel FROM catalogue_channels")
            .map_err(database)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(database)?;
        for row in rows {
            let (uri, channel) = row.map_err(database)?;
            catalogue.insert(uri, channel);
        }
        drop(statement);
        self.nicks = nicks;
        self.history = history;
        self.rooms = rooms;
        self.shown = shown;
        self.catalogue = catalogue;
        Ok(())
    }
}

/// Why [`migrate`] failed.
enum Migrate {
    /// SQLite failed.
    Sql(rusqlite::Error),
    /// The file is at a version this module has no way from or to.
    Unknown(i64),
}

impl From<rusqlite::Error> for Migrate {
    fn from(source: rusqlite::Error) -> Self {
        Self::Sql(source)
    }
}

/// Makes or brings up this part's tables (module documentation,
/// "Migrations"), in one transaction.
fn migrate(connection: &mut Connection) -> Result<(), Migrate> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA_VERSIONS)?;
    let version: Option<i64> = tx
        .query_row(
            "SELECT version FROM schema_version WHERE part = ?1",
            [SCHEMA_PART],
            |row| row.get(0),
        )
        .optional()?;
    match version {
        None => {
            tx.execute_batch(SCHEMA)?;
            tx.execute(
                "INSERT INTO schema_version (part, version) VALUES (?1, ?2)",
                params![SCHEMA_PART, SCHEMA_VERSION],
            )?;
        }
        Some(version) if !(1..=SCHEMA_VERSION).contains(&version) => {
            return Err(Migrate::Unknown(version));
        }
        Some(mut version) => {
            while version < SCHEMA_VERSION {
                let step = usize::try_from(version - 1).map_err(|_| Migrate::Unknown(version))?;
                let Some(sql) = MIGRATIONS.get(step) else {
                    return Err(Migrate::Unknown(version));
                };
                tx.execute_batch(sql)?;
                version += 1;
            }
            tx.execute(
                "UPDATE schema_version SET version = ?2 WHERE part = ?1",
                params![SCHEMA_PART, SCHEMA_VERSION],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

impl NameStore for DbNames {
    fn nick(&self, person: &Person) -> Option<String> {
        self.nicks.get(&person.key).map(|(nick, _)| nick.clone())
    }

    fn since(&self, person: &Person) -> Option<u64> {
        self.nicks.get(&person.key).map(|(_, since)| *since)
    }

    fn had(&self, person: &Person) -> Vec<Had> {
        self.history
            .get(&person.key)
            .map(|had| had.iter().rev().map(|(_, had)| had.clone()).collect())
            .unwrap_or_default()
    }

    fn give_nick(
        &mut self,
        person: &mut Person,
        nick: &str,
        now: u64,
    ) -> Result<(), NameStoreError> {
        let key = person.key.clone();
        let mut history = self.history.get(&key).cloned().unwrap_or_default();
        // The nick held before, if another, goes to the history.
        let mut pushed = None;
        if let Some((had, since)) = self.nicks.get(&key).cloned()
            && had != nick
        {
            let position = history.last().map_or(0, |(position, _)| position + 1);
            let entry = Had {
                nick: had,
                from: Some(since),
                to: now,
            };
            history.push((position, entry.clone()));
            pushed = Some((position, entry));
            if let Some(over) = history.len().checked_sub(MAX_NICK_HISTORY) {
                history.drain(..over);
            }
        }
        let first = history.first().map_or(0, |(position, _)| *position);
        let sql = sql_error(&self.path);
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(&sql)?;
        if let Some((position, had)) = &pushed {
            tx.execute(
                "INSERT OR REPLACE INTO nick_history (person, position, nick, since, until) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    key,
                    to_sql(*position, "position")?,
                    had.nick,
                    had.from.map(|f| to_sql(f, "since")).transpose()?,
                    to_sql(had.to, "until")?,
                ],
            )
            .map_err(&sql)?;
            tx.execute(
                "DELETE FROM nick_history WHERE person = ?1 AND position < ?2",
                params![key, to_sql(first, "position")?],
            )
            .map_err(&sql)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO nicks (person, nick, since) VALUES (?1, ?2, ?3)",
            params![key, nick, to_sql(now, "since")?],
        )
        .map_err(&sql)?;
        tx.commit().map_err(&sql)?;
        self.nicks.insert(key.clone(), (nick.to_owned(), now));
        if history.is_empty() {
            self.history.remove(&key);
        } else {
            self.history.insert(key, history);
        }
        Ok(())
    }

    fn forget_person(&mut self, key: &str) -> Result<(), NameStoreError> {
        let sql = sql_error(&self.path);
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(&sql)?;
        tx.execute("DELETE FROM nicks WHERE person = ?1", [key])
            .map_err(&sql)?;
        tx.execute("DELETE FROM nick_history WHERE person = ?1", [key])
            .map_err(&sql)?;
        tx.commit().map_err(&sql)?;
        self.nicks.remove(key);
        self.history.remove(key);
        Ok(())
    }

    fn channel(&self, room: &Room) -> Option<String> {
        match self.rooms.get(&room.key)? {
            RoomName::Channel(channel) => Some(channel.clone()),
            RoomName::HiddenAt(_) => None,
        }
    }

    fn hidden_at(&self, room: &Room) -> Option<u64> {
        match self.rooms.get(&room.key)? {
            RoomName::HiddenAt(at) => Some(*at),
            RoomName::Channel(_) => None,
        }
    }

    fn set_room(&mut self, room: &mut Room, name: Option<RoomName>) -> Result<(), NameStoreError> {
        if self.rooms.get(&room.key) == name.as_ref() {
            return Ok(());
        }
        let key = room.key.clone();
        let sql = sql_error(&self.path);
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(&sql)?;
        tx.execute("DELETE FROM channels WHERE room = ?1", [&key])
            .map_err(&sql)?;
        tx.execute("DELETE FROM hidden WHERE room = ?1", [&key])
            .map_err(&sql)?;
        match &name {
            Some(RoomName::Channel(channel)) => {
                tx.execute(
                    "INSERT INTO channels (room, channel) VALUES (?1, ?2)",
                    params![key, channel],
                )
                .map_err(&sql)?;
            }
            Some(RoomName::HiddenAt(at)) => {
                tx.execute(
                    "INSERT INTO hidden (room, at) VALUES (?1, ?2)",
                    params![key, to_sql(*at, "at")?],
                )
                .map_err(&sql)?;
            }
            None => {}
        }
        tx.commit().map_err(&sql)?;
        match name {
            Some(name) => self.rooms.insert(key, name),
            None => self.rooms.remove(&key),
        };
        Ok(())
    }

    fn forget_room(&mut self, key: &str) -> Result<(), NameStoreError> {
        let sql = sql_error(&self.path);
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(&sql)?;
        tx.execute("DELETE FROM channels WHERE room = ?1", [key])
            .map_err(&sql)?;
        tx.execute("DELETE FROM hidden WHERE room = ?1", [key])
            .map_err(&sql)?;
        tx.commit().map_err(&sql)?;
        self.rooms.remove(key);
        Ok(())
    }

    fn system_shown(&self, _state: &State, login: &str) -> u64 {
        self.shown.get(login).copied().unwrap_or(0)
    }

    fn note_system_shown(
        &mut self,
        _state: &mut State,
        login: &str,
        seq: u64,
    ) -> Result<(), NameStoreError> {
        if self.shown.get(login).is_some_and(|before| *before >= seq) {
            return Ok(());
        }
        self.connection
            .execute(
                "INSERT OR REPLACE INTO system_shown (login, seq) VALUES (?1, ?2)",
                params![login, to_sql(seq, "seq")?],
            )
            .map_err(sql_error(&self.path))?;
        self.shown.insert(login.to_owned(), seq);
        Ok(())
    }

    fn push_subscriptions(&self) -> Option<Arc<PushSubscriptions>> {
        Some(Arc::clone(&self.push))
    }

    fn catalogue_channel(&self, room: &CatalogueRoom) -> Option<String> {
        self.catalogue.get(&room.uri).cloned()
    }

    fn set_catalogue_channel(
        &mut self,
        _state: &mut State,
        uri: &str,
        channel: &str,
    ) -> Result<(), NameStoreError> {
        if self.catalogue.get(uri).map(String::as_str) == Some(channel) {
            return Ok(());
        }
        self.connection
            .execute(
                "INSERT OR REPLACE INTO catalogue_channels (uri, channel) VALUES (?1, ?2)",
                params![uri, channel],
            )
            .map_err(sql_error(&self.path))?;
        self.catalogue.insert(uri.to_owned(), channel.to_owned());
        Ok(())
    }

    fn forget_catalogue_channel(&mut self, uri: &str) -> Result<(), NameStoreError> {
        if !self.catalogue.contains_key(uri) {
            return Ok(());
        }
        self.connection
            .execute("DELETE FROM catalogue_channels WHERE uri = ?1", [uri])
            .map_err(sql_error(&self.path))?;
        self.catalogue.remove(uri);
        Ok(())
    }

    fn prune(
        &mut self,
        people: &BTreeSet<Key>,
        rooms: &BTreeSet<Key>,
        catalogue: &BTreeSet<String>,
    ) -> Result<Pruned, NameStoreError> {
        let gone_people: BTreeSet<Key> = self
            .nicks
            .keys()
            .chain(self.history.keys())
            .filter(|key| !people.contains(*key))
            .cloned()
            .collect();
        let gone_rooms: Vec<Key> = self
            .rooms
            .keys()
            .filter(|key| !rooms.contains(*key))
            .cloned()
            .collect();
        let gone_catalogue: Vec<String> = self
            .catalogue
            .keys()
            .filter(|uri| !catalogue.contains(*uri))
            .cloned()
            .collect();
        let pruned = Pruned {
            people: gone_people.len(),
            rooms: gone_rooms.len(),
            catalogue: gone_catalogue.len(),
        };
        if pruned.is_empty() {
            return Ok(pruned);
        }
        let sql = sql_error(&self.path);
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(&sql)?;
        for key in &gone_people {
            tx.execute("DELETE FROM nicks WHERE person = ?1", [key])
                .map_err(&sql)?;
            tx.execute("DELETE FROM nick_history WHERE person = ?1", [key])
                .map_err(&sql)?;
        }
        for key in &gone_rooms {
            tx.execute("DELETE FROM channels WHERE room = ?1", [key])
                .map_err(&sql)?;
            tx.execute("DELETE FROM hidden WHERE room = ?1", [key])
                .map_err(&sql)?;
        }
        for uri in &gone_catalogue {
            tx.execute("DELETE FROM catalogue_channels WHERE uri = ?1", [uri])
                .map_err(&sql)?;
        }
        tx.commit().map_err(&sql)?;
        for key in &gone_people {
            self.nicks.remove(key);
            self.history.remove(key);
        }
        for key in &gone_rooms {
            self.rooms.remove(key);
        }
        for uri in &gone_catalogue {
            self.catalogue.remove(uri);
        }
        Ok(pruned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file written by a newer front end is refused, not written: its
    /// version row is left as it was.
    #[test]
    fn a_newer_schema_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DATABASE_FILE);
        drop(DbNames::open(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE schema_version SET version = ?2 WHERE part = ?1",
                params![SCHEMA_PART, SCHEMA_VERSION + 1],
            )
            .unwrap();
        let refused = DbNames::open(&path).unwrap_err();
        assert!(
            matches!(&refused, NameStoreError::Malformed(why)
                if why.contains(&format!("schema version {}", SCHEMA_VERSION + 1))),
            "{refused:?}"
        );
        let version: i64 = Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT version FROM schema_version WHERE part = ?1",
                [SCHEMA_PART],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION + 1);
    }

    /// A new file gets this part's row and the push part's, and is mode
    /// 0600.
    #[test]
    fn a_new_file_is_private_and_versioned() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join(DATABASE_FILE);
        drop(DbNames::open(&path).unwrap());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let parts: Vec<(String, i64)> = Connection::open(&path)
            .unwrap()
            .prepare("SELECT part, version FROM schema_version ORDER BY part")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            parts,
            vec![
                (SCHEMA_PART.to_owned(), SCHEMA_VERSION),
                ("push".to_owned(), mimid_agent_store::push::SCHEMA_VERSION),
            ]
        );
    }

    /// A row that cannot be a `u64` makes the file malformed at open,
    /// rather than read as a wrapped value.
    #[test]
    fn a_negative_value_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DATABASE_FILE);
        drop(DbNames::open(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO system_shown (login, seq) VALUES ('credential:1', -1)",
                [],
            )
            .unwrap();
        let refused = DbNames::open(&path).unwrap_err();
        assert!(
            matches!(refused, NameStoreError::Malformed(_)),
            "{refused:?}"
        );
    }

    /// The version 1 schema, as bead mimid-wmdj.1.5 wrote it.
    const SCHEMA_1: &str = "
CREATE TABLE schema_version (part TEXT PRIMARY KEY NOT NULL, version INTEGER NOT NULL);
CREATE TABLE nicks (person TEXT PRIMARY KEY NOT NULL, nick TEXT NOT NULL,
                    since INTEGER NOT NULL);
CREATE TABLE nick_history (person TEXT NOT NULL, position INTEGER NOT NULL,
                           nick TEXT NOT NULL, since INTEGER, until INTEGER NOT NULL,
                           PRIMARY KEY (person, position));
CREATE TABLE channels (room TEXT PRIMARY KEY NOT NULL, channel TEXT NOT NULL);
CREATE TABLE hidden (room TEXT PRIMARY KEY NOT NULL, at INTEGER NOT NULL);
CREATE TABLE system_shown (login TEXT PRIMARY KEY NOT NULL, seq INTEGER NOT NULL);
INSERT INTO schema_version (part, version) VALUES ('irc-names', 1);
INSERT INTO channels (room, channel) VALUES ('R1', '#kept');
";

    fn catalogue_room(uri: &str) -> CatalogueRoom {
        CatalogueRoom {
            uri: uri.to_owned(),
            first_met: 1,
            last_met: 1,
            ext: BTreeMap::new(),
        }
    }

    /// A version 1 file gains the catalogue table at open, keeping its
    /// rows, and is then at version 2; a catalogue room's channel name
    /// written there is read back after a reopen and gone once
    /// forgotten (decision mimid-1wgh.345 item 9).
    #[test]
    fn a_version_1_file_gains_the_catalogue_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DATABASE_FILE);
        Connection::open(&path)
            .unwrap()
            .execute_batch(SCHEMA_1)
            .unwrap();
        let mut names = DbNames::open(&path).unwrap();
        let version: i64 = Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT version FROM schema_version WHERE part = ?1",
                [SCHEMA_PART],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, 2);
        assert_eq!(
            names.rooms.get("R1"),
            Some(&RoomName::Channel("#kept".to_owned()))
        );

        const CLUB: &str = "mimi://b.example/r/club";
        let mut state = State::new("mimi://a.example/u/alice");
        names
            .set_catalogue_channel(&mut state, CLUB, "#ClubHouse")
            .unwrap();
        assert!(state.catalogue.is_empty(), "nothing is kept in the state");
        drop(names);
        let mut names = DbNames::open(&path).unwrap();
        assert_eq!(
            names.catalogue_channel(&catalogue_room(CLUB)).as_deref(),
            Some("#ClubHouse")
        );
        assert_eq!(
            names.catalogue_channel(&catalogue_room("mimi://b/r/x")),
            None
        );
        names.forget_catalogue_channel(CLUB).unwrap();
        drop(names);
        let names = DbNames::open(&path).unwrap();
        assert_eq!(names.catalogue_channel(&catalogue_room(CLUB)), None);
    }

    /// Pruning drops every row of a person, room or catalogue room not
    /// among those given (a nick and its history, a channel and a closed
    /// query), keeps the others' rows and the system Chat marks, and
    /// says how many went; the file read anew agrees (bead
    /// mimid-wmdj.1.12).
    #[test]
    fn pruning_drops_the_rows_of_what_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DATABASE_FILE);
        drop(DbNames::open(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "INSERT INTO nicks (person, nick, since) VALUES ('P-gone', 'gone', 1), \
                 ('P-kept', 'kept', 1);
                 INSERT INTO nick_history (person, position, nick, since, until) VALUES \
                 ('P-gone', 0, 'old', NULL, 1), ('P-history', 0, 'older', NULL, 1), \
                 ('P-kept', 0, 'was', NULL, 1);
                 INSERT INTO channels (room, channel) VALUES ('R-gone', '#gone'), \
                 ('R-kept', '#kept');
                 INSERT INTO hidden (room, at) VALUES ('R-hidden', 5);
                 INSERT INTO system_shown (login, seq) VALUES ('credential:1', 3);
                 INSERT INTO catalogue_channels (uri, channel) VALUES \
                 ('mimi://b/r/gone', '#cgone'), ('mimi://b/r/kept', '#ckept');",
            )
            .unwrap();
        let mut names = DbNames::open(&path).unwrap();
        let set = |keys: &[&str]| {
            keys.iter()
                .map(|k| (*k).to_owned())
                .collect::<BTreeSet<_>>()
        };
        let pruned = names
            .prune(
                &set(&["P-kept", "P-absent"]),
                &set(&["R-kept"]),
                &set(&["mimi://b/r/kept"]),
            )
            .unwrap();
        assert_eq!(
            pruned,
            Pruned {
                people: 2,
                rooms: 2,
                catalogue: 1
            }
        );
        let again = names.prune(
            &set(&["P-kept"]),
            &set(&["R-kept"]),
            &set(&["mimi://b/r/kept"]),
        );
        assert!(again.unwrap().is_empty());
        drop(names);
        let names = DbNames::open(&path).unwrap();
        assert_eq!(names.nicks.keys().collect::<Vec<_>>(), ["P-kept"]);
        assert_eq!(names.history.keys().collect::<Vec<_>>(), ["P-kept"]);
        assert_eq!(
            names.rooms.into_iter().collect::<Vec<_>>(),
            [("R-kept".to_owned(), RoomName::Channel("#kept".to_owned()))]
        );
        assert_eq!(
            names.catalogue.into_iter().collect::<Vec<_>>(),
            [("mimi://b/r/kept".to_owned(), "#ckept".to_owned())]
        );
        assert_eq!(names.shown.get("credential:1"), Some(&3));
    }

    /// A room slot holding both a channel and a closed query was not
    /// written by this module, and is refused.
    #[test]
    fn a_room_with_two_names_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DATABASE_FILE);
        drop(DbNames::open(&path).unwrap());
        let c = Connection::open(&path).unwrap();
        c.execute(
            "INSERT INTO channels (room, channel) VALUES ('R1', '#a')",
            [],
        )
        .unwrap();
        c.execute("INSERT INTO hidden (room, at) VALUES ('R1', 5)", [])
            .unwrap();
        drop(c);
        let refused = DbNames::open(&path).unwrap_err();
        assert!(
            matches!(refused, NameStoreError::Malformed(_)),
            "{refused:?}"
        );
    }
}
