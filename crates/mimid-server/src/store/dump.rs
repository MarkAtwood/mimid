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
use sqlx::{AssertSqlSafe, Column, Row, TypeInfo, ValueRef};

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
pub const KEY_MATERIAL: [&str; 3] = ["hub_secret", "jmap_token", "provider_signing_key"];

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
