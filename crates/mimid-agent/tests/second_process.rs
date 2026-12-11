//! A second process writing a running daemon's database, as `mimid-agent
//! <config> app-password add` does: the daemon's database stays sound.
//!
//! SQLite's own locks keep two processes apart, and a process that opens
//! and closes the database file itself drops them
//! (<https://sqlite.org/howtocorrupt.html> section 2.2): the second
//! process's last connection then deletes the write-ahead log under the
//! daemon's. `mimid_agent_core::create_database_file` is what never opens
//! an existing file. Oracle: SQLite, through a connection of this test's
//! own.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, Running, config_at, server};
use rusqlite::Connection;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_daemons_write_ahead_log_outlives_another_process() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let (config, file) = config_at(&server, ALICE, dir.path(), "any", "");
    let database = config.state_dir.join(mimid_agent_core::DATABASE_FILE);
    let daemon = Running::start(&config).await;
    for device in ["phone", "laptop"] {
        let file = file.clone();
        let added = tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_mimid-agent"))
                .arg(file)
                .args(["app-password", "add", device])
                .env("RUST_LOG", "off")
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(added.status.success(), "{added:?}");
        // What the daemon writes next is what another connection reads.
        let room = daemon
            .store
            .create_room(daemon.store.new_key(), device, &[])
            .await
            .unwrap();
        let reader = Connection::open(&database).unwrap();
        let record: String = reader
            .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
            .unwrap();
        assert!(record.contains(&room.uri), "{device}");
        let sound: String = reader
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(sound, "ok", "{device}");
    }
    daemon.stop().await;
}
