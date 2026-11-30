//! `mimid-agent <config> danger ...` against a real agent's state
//! directory (bead mimid-1wgh.172.2).
//!
//! The store's own tests make the database with `Database`, which has no
//! `agent_state` row and no daemon to exclude. These two need both: the
//! lock a running daemon holds, and the row the out-of-sync mark is
//! written into.
//!
//! Oracle: the dump this is the other half of, which reads the row back
//! through the crate that owns its shape.

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::{ALICE, Running, Server, server};
use mimid_agent::Config;
use mimid_agent_store::edit::EditError;
use serde_json::Value;

/// A daemon's configuration, with no front end but the local endpoint.
fn config(server: &Server, dir: &Path) -> Config {
    let token_file = dir.join("alice-server-token");
    std::fs::write(&token_file, format!("{}\n", server.tokens[ALICE])).unwrap();
    Config::parse(&format!(
        r#"
        server_url = "{}"
        user_uri = "{ALICE}"
        token_file = "{}"
        state_dir = "{}"
        listen = "127.0.0.1:0"
        sync_interval_ms = 100
        key_packages = 3
        "#,
        server.base,
        token_file.display(),
        dir.join("alice-state").display(),
    ))
    .unwrap()
}

/// `danger <words>`, as the lines it wrote.
fn ran(config: &Config, words: &[&str]) -> Vec<String> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    mimid_agent::danger::danger(config, &words, &mut out).unwrap();
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// `dump state`'s view of the agent's own row.
async fn state(config: &Config) -> Value {
    let words = ["state".to_owned()];
    let mut out = Vec::new();
    mimid_agent::dump::dump(config, &words, &mut out)
        .await
        .unwrap();
    serde_json::from_slice(&out).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_waits_for_the_daemon_to_stop() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let config = config(&server, dir);
    let alice = Running::start(&config).await;

    // The daemon holds the state directory's lock, so a write into the
    // database underneath it is refused rather than overwritten later.
    let words = ["sql".to_owned(), "DELETE FROM people".to_owned()];
    let mut out = Vec::new();
    let error = mimid_agent::danger::danger(&config, &words, &mut out).expect_err("refused");
    assert!(
        matches!(error, EditError::DaemonRunning(_)),
        "{error}: {error:?}"
    );
    assert!(out.is_empty(), "and wrote nothing");

    // Once it stops, the same command runs.
    alice.stop().await;
    let said = ran(&config, &["sql", "DELETE FROM people"]);
    assert!(said[0].ends_with("row(s) changed"), "{said:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_is_marked_out_of_sync_where_deleting_its_state_is_what_not_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let config = config(&server, dir);
    // The daemon writes the row the mark goes into.
    let alice = Running::start(&config).await;
    alice.stop().await;
    let before = state(&config).await;
    assert_eq!(
        before["agent"]["out_of_sync"],
        serde_json::json!([]),
        "{before:#?}"
    );

    let room = "mimi://a.example/r/stuck";
    let said = ran(
        &config,
        &[
            "out-of-sync",
            room,
            "7",
            "a",
            "Commit",
            "would",
            "not",
            "apply",
        ],
    );
    assert_eq!(said[0], "1 row(s) changed", "{said:#?}");
    assert!(
        said.iter()
            .any(|line| line.contains("stops sending in it and waits")),
        "it says what the mark does: {said:#?}"
    );

    // And the dump reads it back through the crate that owns the row.
    let after = state(&config).await;
    let agent = &after["agent"];
    assert_eq!(
        agent["out_of_sync"],
        serde_json::json!([room]),
        "{agent:#?}"
    );
    assert_eq!(
        agent["rooms"][room]["out_of_sync"]["epoch"], 7,
        "{agent:#?}"
    );
    assert_eq!(
        agent["rooms"][room]["out_of_sync"]["reason"], "a Commit would not apply",
        "{agent:#?}"
    );

    // Nothing of the identity moved: the mark is a note, not surgery.
    assert_eq!(
        agent["signature_public_key"], before["agent"]["signature_public_key"],
        "{agent:#?}"
    );
}
