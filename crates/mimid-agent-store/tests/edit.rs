//! `mimid-agent <config> danger ...`: writing anything in the agent's
//! own database (bead mimid-1wgh.172.2).
//!
//! Oracle: the database, read back with the dump this is the other half
//! of. What these pin is the three rules the namespace stands on -- the
//! daemon's lock, a row per invocation, and an invariant said out loud
//! -- rather than SQLite's ability to run a statement.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use mimid_agent_core::{StateLock, WorldAccess};
use mimid_agent_store::State;
use mimid_agent_store::db::Database;
use mimid_agent_store::edit::{EditError, edit, invariants};
use serde_json::Value;

const BOB: &str = "mimi://a.example/u/bob";

/// A state directory with a database in it, as an agent leaves it.
fn agent(dir: &Path) -> PathBuf {
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let path = state.join("mimid.sqlite");
    let user =
        mimid_agent_core::users::ensure(&rusqlite::Connection::open(&path).unwrap(), BOB, "token")
            .unwrap();
    let mut database = Database::open(&path, &user).unwrap();
    database.save(&mut State::new(BOB)).unwrap();
    state
}

/// `danger <words>`, as the lines it wrote.
fn ran(state: &Path, words: &[&str]) -> Vec<String> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    edit(
        state,
        &state.join("blobs"),
        WorldAccess::Refuse,
        &words,
        &mut out,
    )
    .unwrap();
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// What `danger <words>` refused.
fn refused(state: &Path, words: &[&str]) -> EditError {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    let error = edit(
        state,
        &state.join("blobs"),
        WorldAccess::Refuse,
        &words,
        &mut out,
    )
    .expect_err("refused");
    assert!(out.is_empty(), "and wrote nothing: {out:?}");
    error
}

/// Every row of `edits`, read with the dump this is the other half of.
///
/// Through `--to`, because `edits` is not on the dump's allowlist and
/// must not be: a recorded command quotes what the operator typed, and
/// what they typed may have been a secret.
fn edits(state: &Path) -> Vec<Value> {
    // A dump creates its `--to` file new and refuses one that exists,
    // so every read gets a name of its own.
    let dir = tempfile::tempdir().unwrap();
    let to = dir.path().join("edits.jsonl");
    let words = [
        "edits".to_owned(),
        "--to".to_owned(),
        to.display().to_string(),
    ];
    let mut out = Vec::new();
    mimid_agent_store::dump::dump(
        &state.join("mimid.sqlite"),
        &state.join("blobs"),
        &words,
        &mut out,
    )
    .unwrap();
    std::fs::read_to_string(&to)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// That the dump refuses `edits` to a terminal is the rule working, and
/// not an accident of the allowlist: the command it records may quote a
/// secret.
#[test]
fn the_record_of_an_edit_is_not_written_to_a_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let state = agent(dir.path());
    let _ = ran(&state, &["sql", "DELETE FROM rooms"]);
    let mut out = Vec::new();
    let error = mimid_agent_store::dump::dump(
        &state.join("mimid.sqlite"),
        &state.join("blobs"),
        &["edits".to_owned()],
        &mut out,
    )
    .expect_err("refused");
    assert!(error.to_string().contains("--to"), "{error}");
    assert!(out.is_empty());
    assert_eq!(edits(&state).len(), 1, "and --to reads it");
}

#[test]
fn a_write_is_refused_while_the_state_directory_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let state = agent(dir.path());

    // What a running daemon holds, held here by the same call it makes.
    let held = StateLock::acquire(&state).expect("the lock");
    let error = refused(&state, &["sql", "DELETE FROM rooms"]);
    assert!(
        matches!(error, EditError::DaemonRunning(_)),
        "{error}: {error:?}"
    );
    let said = error.to_string();
    assert!(
        said.contains("stop it first") && said.contains("overwritten"),
        "it says why, not just no: {said}"
    );

    // And once it is let go, the same command runs.
    held.release();
    drop(held);
    let said = ran(&state, &["sql", "DELETE FROM rooms"]);
    assert!(said[0].starts_with("0 row(s) changed"), "{said:#?}");
}

#[test]
fn a_statement_runs_and_its_rows_and_its_command_are_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let state = agent(dir.path());
    let said = ran(
        &state,
        &[
            "sql",
            "INSERT INTO rooms (user_id, key, uri, record) VALUES (1, 'R1', 'mimi://a.example/r/one', '{}')",
        ],
    );
    assert_eq!(said[0], "1 row(s) changed", "{said:#?}");

    // The row it wrote is there, and so is the record of writing it.
    let rows = edits(&state);
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert!(
        rows[0]["command"]
            .as_str()
            .unwrap()
            .contains("INSERT INTO rooms"),
        "{:#?}",
        rows[0]
    );
    assert_eq!(rows[0]["rows"], 1, "{:#?}", rows[0]);
    assert!(
        rows[0]["at"].as_i64().unwrap() > 1_700_000_000_000,
        "{:#?}",
        rows[0]
    );

    // A second command does not lose the first.
    let said = ran(&state, &["sql", "DELETE FROM rooms"]);
    assert_eq!(said[0], "1 row(s) changed", "{said:#?}");
    assert_eq!(edits(&state).len(), 2);
}

#[test]
fn what_a_statement_costs_is_said_before_it_is_believed() {
    // The warning is matched from the statement's text, so what it must
    // do is name the table it saw and admit what it cannot know.
    let outbox = invariants("DELETE FROM outbox WHERE id = 3");
    assert_eq!(outbox.len(), 1, "{outbox:#?}");
    assert!(outbox[0].contains("lost for good"), "{outbox:#?}");

    let mls = invariants("DROP TABLE openmls_group_data");
    assert!(
        mls.iter().any(|line| line.contains("cannot be undone")),
        "{mls:#?}"
    );
    assert!(
        mls.iter().any(|line| line.contains("out-of-sync")),
        "and says what to do instead: {mls:#?}"
    );

    // A word that merely contains a table's name is not that table.
    assert!(invariants("SELECT 1 FROM outboxes").is_empty());
    assert!(invariants("UPDATE meta SET record = '1'").is_empty());

    let dir = tempfile::tempdir().unwrap();
    let state = agent(dir.path());
    let said = ran(&state, &["sql", "DELETE FROM messages WHERE seq < 5"]);
    assert!(
        said.iter()
            .any(|line| line.starts_with("WARNING messages:")),
        "{said:#?}"
    );
    let rows = edits(&state);
    assert!(
        rows[0]["warned"].as_str().unwrap().contains("messages:"),
        "and the warning is kept with the command: {:#?}",
        rows[0]
    );

    // A statement naming nothing known says so rather than nothing.
    let said = ran(
        &state,
        &[
            "sql",
            "UPDATE meta SET record = '\"x\"' WHERE key = 'nothing'",
        ],
    );
    assert!(
        said.iter().any(|line| line.contains("not a promise")),
        "{said:#?}"
    );
}

#[test]
fn a_blob_is_written_by_content_and_removed_whoever_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let state = agent(dir.path());
    let file = dir.path().join("attachment.bin");
    std::fs::write(&file, b"the attachment's bytes").unwrap();

    let said = ran(&state, &["blob", "put", file.to_str().unwrap()]);
    let id = said[0].clone();
    assert!(
        id.starts_with('s') && id.len() == 65,
        "its content's id: {id}"
    );
    assert_eq!(
        std::fs::read(state.join("blobs").join(&id)).unwrap(),
        b"the attachment's bytes"
    );

    // Removed although a message may still name it, which is what
    // `delete_if_unreferenced` refuses and this is for.
    let said = ran(&state, &["blob", "rm", &id]);
    assert_eq!(said[0], "removed", "{said:#?}");
    assert!(!state.join("blobs").join(&id).exists());
    let said = ran(&state, &["blob", "rm", &id]);
    assert_eq!(said[0], "no such blob", "{said:#?}");

    // And an id with a path in it removes nothing.
    let elsewhere = dir.path().join("elsewhere");
    std::fs::write(&elsewhere, b"not a blob").unwrap();
    let error = refused(&state, &["blob", "rm", "../elsewhere"]);
    assert!(matches!(error, EditError::NotABlob(_)), "{error:?}");
    assert_eq!(std::fs::read(&elsewhere).unwrap(), b"not a blob");
}

#[test]
fn the_usage_line_names_every_command() {
    let dir = tempfile::tempdir().unwrap();
    let state = agent(dir.path());
    for words in [
        vec!["nonsense"],
        vec![],
        vec!["sql"],
        vec!["blob"],
        vec!["out-of-sync", "r"],
    ] {
        let error = refused(&state, &words);
        assert!(matches!(error, EditError::Usage), "{words:?}: {error:?}");
    }
}

#[test]
fn a_directory_with_no_database_is_not_given_one() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("never-ran");
    std::fs::create_dir_all(&state).unwrap();
    let error = refused(&state, &["sql", "DELETE FROM rooms"]);
    assert!(matches!(error, EditError::NoDatabase(_)), "{error:?}");
    assert!(!state.join("mimid.sqlite").exists(), "and made none");
}
