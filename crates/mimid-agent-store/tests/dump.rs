//! `mimid-agent <config> dump ...`: the agent's own database read out
//! (bead mimid-1wgh.172.1).
//!
//! Oracle: the database itself. A dump has no outside format to match;
//! what it must do is name every table the file holds, give back what
//! each row holds, and keep key material off a terminal. So the tables
//! here are made by the code that owns them -- `Database` for the
//! records, `Credentials` for the credential tables -- and never by SQL
//! this test writes, which would only prove the test's own fixture.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mimid_agent_core::users;
use mimid_agent_core::{Agent, AgentConfig, DATABASE_FILE, StateLock, WorldAccess};
use mimid_agent_store::State;
use mimid_agent_store::credentials::Credentials;
use mimid_agent_store::db::Database;
use mimid_agent_store::dump::{PLAIN, dump};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::stream::{self, StreamOptions};
use serde_json::{Value, json};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";

/// A database with this user's row, and the credential tables beside
/// it with one app password, as an agent's file has them.
fn agent(dir: &Path) -> PathBuf {
    let path = dir.join("mimid.sqlite");
    let user =
        mimid_agent_core::users::ensure(&rusqlite::Connection::open(&path).unwrap(), BOB, "token")
            .unwrap();
    let mut database = Database::open(&path, &user).unwrap();
    database.save(&mut State::new(BOB)).unwrap();
    drop(database);
    let credentials = Credentials::open(&path, &user).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(credentials.add("laptop", "a test"))
        .unwrap();
    drop(credentials);
    path
}

/// `dump <words>` against `path`, as a line per JSON value.
fn ran(path: &Path, words: &[&str]) -> Vec<Value> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    dump(path, &path.with_file_name("blobs"), &words, &mut out).unwrap();
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// A provider with an account for each of `users`, for a test that needs
/// the database a real `Agent` writes.
struct TestServer {
    base: String,
    tokens: BTreeMap<String, String>,
}

impl TestServer {
    async fn start(dir: &Path, users: &[&str]) -> Self {
        let domain = Domain::try_from("a.example".to_owned()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_text = format!("http://{}", listener.local_addr().unwrap());
        let base = BaseUrl::try_from(base_text.clone()).unwrap();
        let store =
            mimid_server::store::Store::open_without_fsync(&dir.join("server.sqlite"), &domain)
                .await
                .unwrap();
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let peers = || PeerClient::new(&domain, BTreeMap::new()).unwrap();
        let key_packages = Arc::new(KeyPackages::new(
            store.clone(),
            domain.clone(),
            Arc::clone(&clock),
        ));
        let follower = Arc::new(
            Follower::new(domain.clone(), store.clone(), Arc::clone(&clock))
                .with_peers(peers())
                .with_key_packages(Arc::clone(&key_packages)),
        );
        let fanout = Fanout::new(
            store.clone(),
            domain.clone(),
            peers(),
            Arc::clone(&follower),
            Arc::clone(&clock),
        )
        .spawn();
        let hub = Arc::new(
            Hub::open(store.clone(), domain.clone(), Arc::clone(&clock))
                .await
                .unwrap()
                .with_fanout(fanout)
                .with_peers(peers())
                .with_local_key_material(Arc::clone(&key_packages) as _),
        );
        follower
            .set_relay(Relay::new(Arc::clone(&hub), peers()))
            .unwrap();
        let mut tokens = BTreeMap::new();
        for user in users {
            let account = store.create_account(&domain, user, 1).await.unwrap();
            let token = store.issue_token(&account, 2).await.unwrap();
            tokens.insert((*user).to_owned(), token.expose_secret());
        }
        let stream_routes = stream::router(
            &base,
            store,
            Arc::clone(&hub),
            Arc::clone(&follower),
            StreamOptions::default(),
        )
        .unwrap();
        let app = router(directory(&base), hub, follower).merge(stream_routes);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            base: base_text,
            tokens,
        }
    }

    fn config(&self, user: &str, state_dir: PathBuf) -> AgentConfig {
        AgentConfig {
            server_url: self.base.clone(),
            token: self.tokens[user].clone(),
            user_uri: user.to_owned(),
            state_dir,
            full_tree_hubs: Vec::new(),
            did_webvh: Default::default(),
            world_access: Default::default(),
            server_roots: Vec::new(),
        }
    }
}

/// What `dump <words>` refused.
fn refused(path: &Path, words: &[&str]) -> String {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    let error = dump(path, &path.with_file_name("blobs"), &words, &mut out)
        .expect_err("refused")
        .to_string();
    assert!(out.is_empty(), "and wrote nothing: {out:?}");
    error
}

#[test]
fn every_table_is_listed_with_its_rows_and_whether_it_needs_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());
    let listed = ran(&path, &["tables"]);
    assert_eq!(listed.len(), 1, "one object: {listed:#?}");
    let tables = listed[0]["tables"].as_array().unwrap().clone();
    let named = |name: &str| {
        tables
            .iter()
            .find(|t| t["table"] == name)
            .unwrap_or_else(|| panic!("{name} in {tables:#?}"))
            .clone()
    };

    // Every table the two schemas make, whichever crate owns it.
    for name in [
        "meta",
        "rooms",
        "people",
        "clients",
        "messages",
        "bans",
        "read_positions",
        "pending_attachments",
        "tombstones",
        "schema_version",
        "credentials",
        "operator_token",
        "credential_secrets",
        "uploads",
    ] {
        let _ = named(name);
    }
    assert!(
        named("meta")["rows"].as_i64().unwrap() >= 1,
        "the user's row among them: {:#?}",
        named("meta")
    );
    assert_eq!(named("credentials")["rows"], 1, "one app password");
    assert_eq!(named("rooms")["rows"], 0);

    // And which of them a terminal may see.
    assert_eq!(named("messages")["needs_to_file"], false);
    assert_eq!(named("uploads")["needs_to_file"], false);
    assert_eq!(
        named("credentials")["needs_to_file"],
        true,
        "the verifiers are key material"
    );
    assert_eq!(
        named("credential_secrets")["needs_to_file"],
        true,
        "the key of the fake salts is a secret"
    );
    assert_eq!(named("operator_token")["needs_to_file"], true);
}

#[test]
fn a_rows_text_comes_back_as_text_and_its_blob_tagged() {
    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());

    // A text column, which is this user's URI.
    let rows = ran(&path, &["meta"]);
    let user = rows
        .iter()
        .find(|row| row["key"] == "user")
        .unwrap_or_else(|| panic!("{rows:#?}"));
    assert!(user["record"].as_str().unwrap().contains(BOB), "{user:#?}");

    // And a blob column, which is the app password's SCRAM salt (to a
    // file, since its table holds key material): tagged, so that a dump
    // says which of a text column and a blob column it read.
    let to = dir.path().join("credentials.jsonl");
    let _ = ran(&path, &["credentials", "--to", &to.display().to_string()]);
    let rows: Vec<Value> = std::fs::read_to_string(&to)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let salt = &rows[0];
    let hex = salt["salt"]["blob"]
        .as_str()
        .unwrap_or_else(|| panic!("{salt:#?}"));
    assert!(
        hex.len() >= 16 && hex.chars().all(|c| c.is_ascii_hexdigit()),
        "lowercase hex of the salt: {hex}"
    );
    assert!(hex.chars().all(|c| !c.is_ascii_uppercase()), "{hex}");
}

#[test]
fn key_material_is_not_written_to_a_terminal_but_to_a_file_only_its_owner_reads() {
    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());
    let error = refused(&path, &["credentials"]);
    assert!(
        error.contains("--to") && error.contains("credentials"),
        "it says which table and what to do: {error}"
    );

    // With a file it is written, and the file is the owner's alone.
    let to = dir.path().join("verifiers.jsonl");
    let written = to.display().to_string();
    let _ = ran(&path, &["credentials", "--to", &written]);
    let text = std::fs::read_to_string(&to).unwrap();
    let rows: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 1, "the one app password: {rows:#?}");
    assert!(
        rows[0]["name"] == "laptop" || text.contains("laptop"),
        "{:#?}",
        rows[0]
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&to).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "0600, since a dump may carry key material");
}

#[cfg(unix)]
#[test]
fn a_new_to_file_is_created_0600() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());
    let to = dir.path().join("credentials.jsonl");
    let _ = ran(&path, &["credentials", "--to", &to.display().to_string()]);
    let mode = std::fs::metadata(&to).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "a new file is its owner's alone");
}

#[test]
fn an_existing_to_file_is_refused_and_left_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());
    let to = dir.path().join("credentials.jsonl");
    std::fs::write(&to, b"an earlier dump\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let error = refused(&path, &["credentials", "--to", &to.display().to_string()]);
    assert!(
        error.contains("writing") && error.contains(&to.display().to_string()),
        "the existing file is why it stopped: {error}"
    );
    assert_eq!(
        std::fs::read(&to).unwrap(),
        b"an earlier dump\n",
        "not truncated"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&to).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "and its mode is not changed");
    }
}

#[cfg(unix)]
#[test]
fn a_symlinked_to_file_is_refused_and_its_target_left_alone() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());
    let target = dir.path().join("target.jsonl");
    std::fs::write(&target, b"keep me\n").unwrap();
    let to = dir.path().join("credentials.jsonl");
    symlink(&target, &to).unwrap();

    let error = refused(&path, &["credentials", "--to", &to.display().to_string()]);
    assert!(
        error.contains("writing") && error.contains(&to.display().to_string()),
        "the existing path is why it stopped: {error}"
    );
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"keep me\n",
        "the target is not truncated"
    );
    assert!(
        std::fs::symlink_metadata(&to)
            .unwrap()
            .file_type()
            .is_symlink(),
        "and the link itself is left"
    );
}

#[test]
fn a_bad_table_does_not_destroy_an_existing_to_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());
    let to = dir.path().join("backup.jsonl");
    std::fs::write(&to, b"an earlier dump\n").unwrap();

    let error = refused(&path, &["no_such_table", "--to", &to.display().to_string()]);
    assert!(
        error.contains("writing") && error.contains(&to.display().to_string()),
        "the existing file is why it stopped: {error}"
    );
    assert_eq!(
        std::fs::read(&to).unwrap(),
        b"an earlier dump\n",
        "the bad table did not empty the earlier dump"
    );
}

#[test]
fn a_table_this_code_has_not_heard_of_needs_the_file_by_default() {
    // The allowlist is the whole rule: a table that is not in it needs
    // a file, so a new one of OpenMLS's cannot reach a terminal before
    // someone has looked at it.
    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute_batch("CREATE TABLE openmls_signature_keys (id BLOB, private BLOB);")
        .unwrap();
    drop(connection);
    assert!(!PLAIN.contains(&"openmls_signature_keys"));
    let error = refused(&path, &["openmls_signature_keys"]);
    assert!(error.contains("--to"), "{error}");
}

#[test]
fn a_blob_is_written_to_a_file_alone_and_its_id_cannot_be_a_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());
    let blobs = dir.path().join("blobs");
    std::fs::create_dir(&blobs).unwrap();
    let id = format!("s{}", "ab".repeat(32));
    std::fs::write(blobs.join(&id), b"the attachment's bytes").unwrap();

    // Listed with its size.
    let listed = ran(&path, &["blobs"]);
    assert_eq!(listed.len(), 1, "{listed:#?}");
    assert_eq!(listed[0]["blob"], id.as_str(), "{:#?}", listed[0]);
    assert_eq!(listed[0]["bytes"], 22, "{:#?}", listed[0]);

    // Its bytes need a file: they are not JSON and a terminal keeps
    // them in its scrollback.
    let error = refused(&path, &["blob", &id]);
    assert!(error.contains("--to"), "{error}");
    let to = dir.path().join("out.bin");
    let words = [
        "blob".to_owned(),
        id.clone(),
        "--to".to_owned(),
        to.display().to_string(),
    ];
    let mut out = Vec::new();
    dump(&path, &blobs, &words, &mut out).unwrap();
    assert_eq!(std::fs::read(&to).unwrap(), b"the attachment's bytes");

    // And an id with a path in it reads nothing: a blob's id is its
    // file's name, so this would otherwise read any file this user can.
    let secret = dir.path().join("elsewhere");
    std::fs::write(&secret, b"not a blob").unwrap();
    // A path that does not exist: `dump` refuses a `--to` file that
    // does, before it looks at the id.
    let rejected = dir.path().join("rejected.bin");
    let error = refused(
        &path,
        &[
            "blob",
            "../elsewhere",
            "--to",
            &rejected.display().to_string(),
        ],
    );
    assert!(error.contains("no blob"), "{error}");
    assert_eq!(
        std::fs::read(&secret).unwrap(),
        b"not a blob",
        "and left it where it was"
    );
}

#[test]
fn what_no_dump_can_see_is_named_rather_than_reported_empty() {
    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());
    let said = ran(&path, &["state"]);
    assert_eq!(said.len(), 1, "{said:#?}");
    let state = &said[0];
    assert_eq!(state["user"], BOB, "{state:#?}");
    assert!(
        state["rows"]["meta"].as_i64().unwrap() >= 1,
        "a count for every table: {state:#?}"
    );
    assert_eq!(state["rows"]["credentials"], 1, "{state:#?}");
    assert_eq!(state["blobs"]["files"], 0, "{state:#?}");

    // With one user the view is as it was: no global-label field is
    // needed, and the output is unchanged.
    assert!(state.get("rows_global").is_none(), "{state:#?}");

    // own_did and invites are in a running agent's memory and never
    // saved, so a dump that reported them empty would be lying.
    let absent = state["not_saved"].as_array().unwrap();
    let text = absent
        .iter()
        .map(|line| line.as_str().unwrap())
        .collect::<Vec<&str>>()
        .join(" ");
    assert!(text.contains("own_did"), "{text}");
    assert!(text.contains("invites"), "{text}");
}

#[test]
fn a_database_that_is_not_there_is_an_error_and_not_a_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let error = refused(&path, &["tables"]);
    assert!(error.contains("nothing to dump"), "{error}");
    assert!(!path.exists(), "and made no database");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_is_the_named_users_and_global_counts_are_named() {
    let dir = tempfile::tempdir().unwrap();
    let server = TestServer::start(dir.path(), &[ALICE, BOB]).await;
    let state_dir = dir.path().join("state");
    let lock = Arc::new(StateLock::take_dir(&state_dir, WorldAccess::default()).unwrap());
    let path = state_dir.join(DATABASE_FILE);
    // Two agents of one database, as a multi-user daemon holds them:
    // each writes its own agent_state row, so the state view has a real
    // one to choose and a real one to leave out.
    let gate = mimid_agent_core::write_gate::WriteGate::of(&path);
    let alice = gate
        .with_turn(|| users::single_user_at(&path, ALICE, &server.tokens[ALICE]))
        .await
        .unwrap();
    let bob = gate
        .with_turn(|| users::add_at(&path, BOB, &server.tokens[BOB]))
        .await
        .unwrap();
    let mut alice_agent = Agent::open_for_held(
        server.config(ALICE, state_dir.clone()),
        &alice,
        Arc::clone(&lock),
    )
    .await
    .unwrap();
    let mut bob_agent = Agent::open_for_held(
        server.config(BOB, state_dir.clone()),
        &bob,
        Arc::clone(&lock),
    )
    .await
    .unwrap();
    bob_agent.close().await;
    alice_agent.close().await;
    drop(bob_agent);
    drop(alice_agent);
    drop(lock);

    // One user's queued message and journal entry, and the other's
    // queued Commit and journal entry. The tables are the agent's own,
    // made above; only the rows of this scenario are written here.
    let alice_id = alice.user_id().get();
    let bob_id = bob.user_id().get();
    let connection = rusqlite::Connection::open(&path).unwrap();
    for (user, kind) in [(alice_id, "message"), (bob_id, "commit")] {
        connection
            .execute(
                "INSERT INTO outbox (user_id, room, kind, wire, removed)
                 VALUES (?1, 'mimi://a.example/r/room', ?2, x'00', 'none')",
                rusqlite::params![user, kind],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO journal (user_id, entry) VALUES (?1, '{}')",
                [user],
            )
            .unwrap();
    }
    let (alice_first, alice_last): (Option<i64>, Option<i64>) = connection
        .query_row(
            "SELECT min(seq), max(seq) FROM journal WHERE user_id = ?1",
            [alice_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let alice_outbox: i64 = connection
        .query_row(
            "SELECT count(*) FROM outbox WHERE user_id = ?1",
            [alice_id],
            |row| row.get(0),
        )
        .unwrap();
    let alice_journal: i64 = connection
        .query_row(
            "SELECT count(*) FROM journal WHERE user_id = ?1",
            [alice_id],
            |row| row.get(0),
        )
        .unwrap();
    drop(connection);

    // A database of two users' state needs its user named.
    let error = refused(&path, &["state"]);
    assert!(error.contains("--user"), "{error}");

    let said = ran(&path, &["state", "--user", "alice"]);
    let state = &said[0];
    assert_eq!(state["user"], ALICE, "{state:#?}");
    // Neither bob's queued Commit nor his journal's sequence.
    assert_eq!(state["outbox"], json!({"message": 1}), "{state:#?}");
    assert_eq!(
        state["journal"],
        json!({"first_seq": alice_first, "last_seq": alice_last}),
        "{state:#?}"
    );
    assert_eq!(state["rows"]["agent_state"], 1, "{state:#?}");
    assert_eq!(state["rows"]["outbox"], alice_outbox, "{state:#?}");
    assert_eq!(state["rows"]["journal"], alice_journal, "{state:#?}");

    // A table with no user_id counts the whole database, and says so.
    assert_eq!(state["rows"]["users"], 2, "{state:#?}");
    let global: Vec<&str> = state["rows_global"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    for name in ["users", "schema_version", "sqlite_sequence"] {
        assert!(global.contains(&name), "{name} is global: {state:#?}");
    }
    for name in ["agent_state", "outbox", "journal"] {
        assert!(!global.contains(&name), "{name} is a user's: {state:#?}");
    }

    // The other user's view is the other user's, not this one's.
    let bobs = ran(&path, &["state", "--user", "bob"]);
    assert_eq!(bobs[0]["user"], BOB, "{:#?}", bobs[0]);
    assert_eq!(bobs[0]["outbox"], json!({"commit": 1}), "{:#?}", bobs[0]);
}

#[test]
fn the_usage_line_names_every_command() {
    let dir = tempfile::tempdir().unwrap();
    let path = agent(dir.path());
    for words in [vec!["nonsense", "extra"], vec![], vec!["--to"]] {
        let error = refused(&path, &words);
        assert!(error.contains("usage:"), "{words:?}: {error}");
    }
    let error = refused(&path, &["no_such_table"]);
    assert!(
        error.contains("dump tables"),
        "it says what lists them: {error}"
    );
}
