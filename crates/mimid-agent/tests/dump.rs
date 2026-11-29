//! `mimid-agent <config> dump ...` against a database a daemon made
//! (bead mimid-1wgh.172.1).
//!
//! The store's own tests make the tables with `Database` and
//! `Credentials`, which is every table but OpenMLS's: those are made by
//! openmls_sqlite_storage and named by it, so a test that wants their
//! real names has to let an agent run. What this pins is that the
//! allowlist is closed over them -- every table a real agent's file
//! holds and the dump has not classified needs a file -- and that the
//! view of the agent's own row reads a row an agent wrote.
//!
//! Oracle: the database a daemon leaves behind, and `sqlite_master`'s
//! idea of what is in it.

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::{ALICE, Running, Server, server};
use mimid_agent::Config;
use mimid_agent_store::dump::{PLAIN, dump};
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

/// `dump <words>` for `config`, as a line per JSON value.
fn ran(config: &Config, words: &[&str]) -> Vec<Value> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    mimid_agent::dump::dump(config, &words, &mut out).unwrap();
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_agents_file_has_no_table_that_prints_key_material_unasked() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let config = config(&server, dir);
    // The daemon mints the identity and publishes its KeyPackages, so
    // the file holds OpenMLS's tables as well as the agent's.
    let alice = Running::start(&config).await;
    alice.stop().await;

    let listed = ran(&config, &["tables"]);
    let tables = listed[0]["tables"].as_array().unwrap();
    let names: Vec<&str> = tables
        .iter()
        .map(|t| t["table"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"agent_state") && names.contains(&"journal"),
        "the agent's own tables: {names:?}"
    );
    assert!(
        names.iter().any(|name| name.contains("openmls")),
        "and OpenMLS's, whose names are its own: {names:?}"
    );

    // The rule, over every table this file actually holds: one the
    // dump has not classified is written to a file and not a terminal.
    for table in tables {
        let name = table["table"].as_str().unwrap();
        assert_eq!(
            table["needs_to_file"],
            !PLAIN.contains(&name),
            "{name} is classified either way: {table:#?}"
        );
        if table["needs_to_file"] == true {
            let words = [name.to_owned()];
            let mut out = Vec::new();
            let database = config.state_dir.join(mimid_agent_core::DATABASE_FILE);
            let error = dump(&database, &config.state_dir.join("blobs"), &words, &mut out)
                .expect_err("refused")
                .to_string();
            assert!(error.contains("--to"), "{name}: {error}");
            assert!(out.is_empty(), "{name} wrote nothing");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_view_reads_the_row_a_running_agent_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let config = config(&server, dir);
    let alice = Running::start(&config).await;
    alice.stop().await;

    let said = ran(&config, &["state"]);
    let state = &said[0];
    assert_eq!(state["user"], ALICE, "{state:#?}");
    let agent = &state["agent"];
    assert_eq!(agent["user"], ALICE, "{agent:#?}");

    // The identity's public half, as `Identity::load` needs it.
    let key = agent["signature_public_key"].as_str().unwrap();
    assert_eq!(key.len(), 64, "32 octets of hex: {key}");
    assert!(key.chars().all(|c| c.is_ascii_hexdigit()), "{key}");

    // Nothing is broken in a daemon that just started, and the view
    // says so with empty lists rather than by leaving them out.
    assert_eq!(agent["out_of_sync"], serde_json::json!([]), "{agent:#?}");
    assert_eq!(agent["gaps"], serde_json::json!([]), "{agent:#?}");

    // The KeyPackages it published, which the configuration asked for.
    assert!(
        agent["key_packages"].as_u64().unwrap() <= 3,
        "at most what was asked for: {agent:#?}"
    );
    assert_eq!(state["journal"]["first_seq"], Value::Null, "{state:#?}");
}
