//! The shared SQLite connection is usable without naming OpenMLS's
//! storage crate (bead mimid-hehk.18).

#![forbid(unsafe_code)]

use mimi_mls::{Connection, Store};

/// A caller opens the database through `mimi_mls::rusqlite`, hands it to
/// the store, and gets the same connection back for its own tables. The
/// `Connection` alias is the same type, so neither path names an OpenMLS
/// crate.
#[test]
fn a_caller_opens_a_store_through_mimi_mls_rusqlite() {
    let connection = mimi_mls::rusqlite::Connection::open_in_memory().unwrap();
    let store = Store::from_connection_for(connection, b"owner".to_vec()).unwrap();
    let connection: &Connection = store.connection();
    connection
        .execute_batch("CREATE TABLE caller_table (id INTEGER PRIMARY KEY)")
        .unwrap();
    assert!(connection.is_autocommit());

    // The `Connection` re-export is the same type, and the one-owner
    // constructor takes it too.
    let store = Store::from_connection(Connection::open_in_memory().unwrap()).unwrap();
    let _: &Connection = store.connection();
}
