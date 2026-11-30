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
    config_with(server, dir, "")
}

/// The same, with `extra` appended.
fn config_with(server: &Server, dir: &Path, extra: &str) -> Config {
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
        {extra}
        "#,
        server.base,
        token_file.display(),
        dir.join("alice-state").display(),
    ))
    .unwrap()
}

/// `dump <words>` for `config`, as a line per JSON value.
async fn ran(config: &Config, words: &[&str]) -> Vec<Value> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    mimid_agent::dump::dump(config, &words, &mut out)
        .await
        .unwrap();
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

    let listed = ran(&config, &["tables"]).await;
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

    let said = ran(&config, &["state"]).await;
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

/// `dump live` asks the running daemon, which is the only way to see
/// what it never saves (bead mimid-1wgh.172.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_live_view_answers_what_the_database_cannot() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let config = config(&server, dir);
    let alice = Running::start(&config).await;

    // The configuration's port is 0 here, which is the daemon's to
    // choose, so the address is given: a dump cannot guess it.
    let words = ["live".to_owned(), "--at".to_owned(), alice.addr.to_string()];
    let mut out = Vec::new();
    mimid_agent::dump::dump(&config, &words, &mut out)
        .await
        .unwrap();
    let live: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(live["live"], true, "{live:#?}");
    assert_eq!(live["user"], ALICE, "{live:#?}");

    // The two the database never holds, answered rather than named:
    // this agent's leaves carry a BasicCredential, so there is no DID,
    // and nothing has invited it.
    assert!(live["own_did"].is_null(), "{live:#?}");
    assert_eq!(live["invites"], serde_json::json!([]), "{live:#?}");
    assert_eq!(live["rooms"], 0, "{live:#?}");

    // And a dump of the file says only that it cannot see them, which
    // is the pair this bead is about.
    let said = ran(&config, &["state"]).await;
    let text = serde_json::to_string(&said[0]["not_saved"]).unwrap();
    assert!(
        text.contains("own_did") && text.contains("invites"),
        "{text}"
    );

    alice.stop().await;

    // With the daemon stopped there is nothing to ask, and the error
    // says so rather than reporting an empty state.
    let mut out = Vec::new();
    let error = mimid_agent::dump::dump(&config, &words, &mut out)
        .await
        .expect_err("no daemon")
        .to_string();
    assert!(error.contains("no running agent"), "{error}");
    assert!(out.is_empty(), "and wrote nothing");
}

/// The live view is a path on the endpoint the agent already serves, so
/// the credential that guards every other path guards this one too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_live_view_is_refused_without_the_local_credential() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let config = config(&server, dir);
    let alice = Running::start(&config).await;
    let url = format!(
        "http://127.0.0.1:{}{}",
        alice.addr.port(),
        mimid_agent::control::STATE_PATH
    );
    let client = reqwest::Client::new();

    // No credential at all.
    let answer = client.get(&url).send().await.unwrap();
    assert_eq!(answer.status(), 401, "no token");

    // And one that is not this agent's.
    let answer = client
        .get(&url)
        .bearer_auth("not-the-token")
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 401, "a wrong token");

    // The agent's own token is taken.
    let answer = client
        .get(&url)
        .bearer_auth(alice.token())
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200, "the agent's own token");
    alice.stop().await;
}

/// The state is not a JMAP route, so it answers where `[jmap] enabled =
/// false` leaves nothing else but the did:webvh log: the store is there
/// whether or not a JMAP account is. Such a daemon serves IRC, since the
/// configuration refuses one that serves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_live_view_answers_with_the_jmap_front_end_off() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let config = config_with(
        &server,
        dir,
        "[jmap]\nenabled = false\n[irc]\nlisten = \"127.0.0.1:0\"\n",
    );
    let alice = Running::start(&config).await;
    let client = reqwest::Client::new();
    let at = |path: &str| format!("http://127.0.0.1:{}{path}", alice.addr.port());

    // A JMAP route is gone.
    let answer = client
        .get(at("/.well-known/jmap"))
        .bearer_auth(alice.token())
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 404, "no JMAP account");

    // The state is not one.
    let answer = client
        .get(at(mimid_agent::control::STATE_PATH))
        .bearer_auth(alice.token())
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200, "{:?}", answer.status());
    let live: Value = serde_json::from_str(&answer.text().await.unwrap()).unwrap();
    assert_eq!(live["user"], ALICE, "{live:#?}");
    alice.stop().await;
}
