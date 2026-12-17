//! Every table of this provider's database, read generically (bead
//! mimid-1wgh.172.3). INVENTED, NOT FROM SPEC.
//!
//! The other store modules each know one table's columns and give back
//! the type behind them. This one knows none: it asks `sqlite_master`
//! what is there and gives back each row as JSON, so an operator can
//! look at a table no module has a method for and at one added by a
//! migration since. A column's type decides its JSON: a blob is
//! `{"blob": "<hex>"}` rather than bare hex, so a reader can tell a text
//! column from a blob one, and so can whatever writes a row back.
//!
//! Which tables hold key material is [`KEY_MATERIAL`], and the rule
//! around it is the local listener's ([`crate::local`]): this module
//! reads what it is asked for.

use serde_json::{Map, Value};
use sqlx::sqlite::SqliteConnection;
use sqlx::{AssertSqlSafe, Column, ConnectOptions, Connection, Row, TypeInfo, ValueRef};

use super::{Store, StoreError};

/// The tables whose rows are key material: the hub's own secret, the
/// provider's request-signing key, and the SHA-256 of every bearer
/// token, which is the verifier a request is checked against.
///
/// A list of what is secret and not an allowlist of what is not, unlike
/// the agent's side, because here the names are this crate's own
/// migrations and a new one is added by the same hand that would
/// classify it. The local listener refuses to serve one of these to a
/// caller that is not writing it to a file, and logs that it served it.
pub const KEY_MATERIAL: [&str; 3] = ["hub_secret", "token", "provider_signing_key"];

/// `name` as an SQLite identifier, which is the only way a name from
/// `sqlite_master` reaches a statement here.
///
/// sqlx wants [`AssertSqlSafe`] around a statement built at run time.
/// What makes it sound here is that the name is never the caller's: a
/// table is served only after `sqlite_master` named it, and the name is
/// quoted with any quote in it doubled, so a table called `a"; DROP` is
/// one identifier and not two statements.
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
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

impl Store {
    /// Every table in the database, in name order, with its rows and
    /// whether it holds key material.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be read.
    pub async fn tables(&self) -> Result<Vec<(String, i64, bool)>, StoreError> {
        let names: Vec<(String,)> =
            sqlx::query_as("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                .fetch_all(&self.reader)
                .await?;
        let mut listed = Vec::with_capacity(names.len());
        for (name,) in names {
            let rows = self.table_count(&name).await?;
            listed.push((name.clone(), rows, KEY_MATERIAL.contains(&name.as_str())));
        }
        Ok(listed)
    }

    /// `table`'s rows, or `None` where there is no such table.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be read.
    pub async fn table_rows(&self, table: &str) -> Result<Option<Vec<Value>>, StoreError> {
        if !self.has_table(table).await? {
            return Ok(None);
        }
        let rows = sqlx::query(AssertSqlSafe(format!("SELECT * FROM {}", quoted(table))))
            .fetch_all(&self.reader)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let mut object = Map::new();
            for (index, column) in row.columns().iter().enumerate() {
                let raw = row.try_get_raw(index)?;
                let value = if raw.is_null() {
                    Value::Null
                } else {
                    match raw.type_info().name() {
                        "TEXT" => Value::from(row.try_get::<String, _>(index)?),
                        "INTEGER" => Value::from(row.try_get::<i64, _>(index)?),
                        "REAL" => Value::from(row.try_get::<f64, _>(index)?),
                        "BLOB" => {
                            let bytes: Vec<u8> = row.try_get(index)?;
                            serde_json::json!({ "blob": hex(&bytes) })
                        }
                        // A type SQLite has not named here is given as
                        // its text, which is what `sqlite3` would show.
                        _ => match row.try_get::<String, _>(index) {
                            Ok(text) => Value::from(text),
                            Err(_) => Value::Null,
                        },
                    }
                };
                object.insert(column.name().to_owned(), value);
            }
            out.push(Value::Object(object));
        }
        Ok(Some(out))
    }

    /// Whether the database has a table called `table`.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be read.
    pub async fn has_table(&self, table: &str) -> Result<bool, StoreError> {
        let found: Option<(String,)> =
            sqlx::query_as("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1")
                .bind(table)
                .fetch_optional(&self.reader)
                .await?;
        Ok(found.is_some())
    }

    /// `table`'s rows.
    async fn table_count(&self, table: &str) -> Result<i64, StoreError> {
        let (rows,): (i64,) = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT count(*) FROM {}",
            quoted(table)
        )))
        .fetch_one(&self.reader)
        .await?;
        Ok(rows)
    }
}

/// What a table of this provider's costs to rewrite or drop rows from,
/// for the tables where the answer is not "this provider's own
/// bookkeeping" (bead mimid-1wgh.172.4).
///
/// Matched as a whole word in a statement's text, so it is a warning and
/// not a promise. What each says is what another provider or another
/// user cannot get back, since that is what an operator cannot see from
/// their own side.
pub const INVARIANTS: [(&str, &str); 9] = [
    (
        "room_tombstone",
        "the only record of a room the idle sweep closed, and what stops its ID being created again. \
         Deleting a row lets the ID be reused",
    ),
    (
        "peer_observation",
        "what each peer was seen doing, and the franking pins (docs/design/peer-posture.md \
         §4.1). A pin deleted here lets its peer send unfranked messages again under \
         `learn` until it franks again; `mimid admin peers forget` does the same and says so",
    ),
    (
        "outbox_depth",
        "each destination's queued rows and octets, which triggers on outbox keep and the \
         outbox cap is checked against. Change outbox instead: a count set by hand sheds \
         a destination's fanout early, or lets its queue grow past the cap",
    ),
    (
        "room_event",
        "the log a catch-up is served from. Deleting rows moves the line a follower can \
         reach, and one asking past it is refused as out of window, which it cannot tell \
         from a room where nothing happened",
    ),
    (
        "room_fanout",
        "every fanout of a room goes to every provider then in it, so a destination's \
         received sequences are contiguous and a gap is detectable. A row dropped here \
         gives that provider a gap it cannot close",
    ),
    (
        "accepted_request",
        "what answers a repeated request without relaying it. Cleared, a request replayed \
         by a peer is relayed a second time",
    ),
    (
        "key_package_claim",
        "the record that a KeyPackage was claimed, which is the one-time property MLS \
         rests on. Deleting a row lets the same KeyPackage be claimed twice",
    ),
    (
        "provider_signing_key",
        "the key peers check this provider's requests with. Replacing it makes every \
         peer's cached selector wrong until the DNS record catches up",
    ),
    (
        "hub_secret",
        "the hub's own secret, from which its franking and its external-sender identity \
         come; a room built against the old identity is no longer served by this hub",
    ),
];

/// What `statement` was warned about, one line each.
pub fn invariants(statement: &str) -> Vec<String> {
    let lower = statement.to_lowercase();
    let named = |name: &str| {
        lower
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|word| word == name)
    };
    INVARIANTS
        .iter()
        .filter(|(table, _)| named(table))
        .map(|(table, cost)| format!("{table}: {cost}"))
        .collect()
}

impl Store {
    /// Runs `statement` in one transaction and gives back the rows it
    /// changed (bead mimid-1wgh.172.4). INVENTED, NOT FROM SPEC.
    ///
    /// Whatever it is given, which may be several statements separated
    /// by `;`. The count is of all of them: SQLite's `total_changes`
    /// before and after, since a batch otherwise reports only its last
    /// statement's.
    ///
    /// What stops it being reached by anyone but the operator is the
    /// local listener's own authorization, and what keeps the hub's
    /// in-memory rooms from going stale behind it is that the hub runs
    /// it ([`crate::hub::Hub::admin_statement`]) while holding the lock
    /// every hub write holds.
    ///
    /// The statement runs on a connection of its own whose statement
    /// logging is off, because the operator may have typed a verifier or
    /// a key into it: sqlx logs every statement's text at DEBUG and a
    /// slow one at WARN, and the store's pooled connections keep both
    /// for the queries the code writes, whose values are bound and not
    /// logged (bead mimid-hehk.80). The connection is the pool's options,
    /// opened for this call and closed after it; its transaction is
    /// `BEGIN IMMEDIATE`, so a write already under way on the pool's
    /// connection is waited for (the busy timeout) rather than failing
    /// the statement midway.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the statement cannot be run. SQLite's message,
    /// which the error carries, may quote the statement.
    pub async fn run_statement(&self, statement: &str) -> Result<u64, StoreError> {
        let options = (*self.pool.connect_options())
            .clone()
            .disable_statement_logging();
        let mut conn = SqliteConnection::connect_with(&options).await?;
        let changed = Self::run_on(&mut conn, statement).await;
        // Closing reports nothing the caller can act on: the statement's
        // own outcome is what it asked for.
        let _ = conn.close().await;
        changed
    }

    async fn run_on(conn: &mut SqliteConnection, statement: &str) -> Result<u64, StoreError> {
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let (before,): (i64,) = sqlx::query_as("SELECT total_changes()")
            .fetch_one(&mut *tx)
            .await?;
        sqlx::raw_sql(AssertSqlSafe(statement.to_owned()))
            .execute(&mut *tx)
            .await?;
        let (after,): (i64,) = sqlx::query_as("SELECT total_changes()")
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(u64::try_from(after.saturating_sub(before)).unwrap_or_default())
    }
}
