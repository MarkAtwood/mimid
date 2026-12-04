//! The `mimid-irc` binary as a process (bead mimid-wmdj.1.7), for what
//! needs no agent: its usage, its state lock, its credential file's mode,
//! and an agent that is not there. Serving against a running agent is
//! crates/mimid-agent/tests/irc_program.rs, through the same
//! `Program::start` and `Program::serve` that `main` calls.
//!
//! Oracles: the process's exit status and what it wrote to standard
//! error; the lock is held by this test through the agent's own
//! `StateLock`, the type the program takes it with.

#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A credential no line may show.
const SECRET: &str = "not-a-real-token-but-secret";

/// Runs the binary with `args`, with no log on standard output.
fn run(args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mimid-irc"))
        .args(args)
        .env("RUST_LOG", "off")
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A configuration file under `dir` naming a socket that does not
/// exist, and a credential file of mode `mode`.
fn config(dir: &Path, mode: u32) -> (PathBuf, PathBuf) {
    let credential = dir.join("credential");
    std::fs::write(&credential, format!("{SECRET}\n")).unwrap();
    std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(mode)).unwrap();
    let state = dir.join("state");
    let path = dir.join("mimid-irc.toml");
    std::fs::write(
        &path,
        format!(
            "state_dir = \"{}\"\nsocket = \"{}\"\ncredential_file = \"{}\"\n\
             [irc]\nlisten = \"127.0.0.1:0\"\n",
            state.display(),
            dir.join("no-agent/frontend.sock").display(),
            credential.display(),
        ),
    )
    .unwrap();
    (path, state)
}

#[test]
fn without_a_configuration_file_it_says_how_to_run_it() {
    let output = run(&[]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("usage: mimid-irc <config.toml>"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_state_directory_another_holds_stops_it_before_anything_else() {
    let dir = tempfile::tempdir().unwrap();
    let (path, state) = config(dir.path(), 0o600);
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let held = mimid_agent_core::StateLock::acquire(&state).unwrap();
    let output = run(&[&path]);
    assert!(!output.status.success());
    let said = stderr(&output);
    assert!(said.contains("in use by another mimid-irc"), "{said}");
    assert!(
        !state.join("irc.sqlite").exists(),
        "the name store was not opened"
    );
    drop(held);
}

#[test]
fn a_credential_file_others_can_read_is_refused_unread() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = config(dir.path(), 0o644);
    let output = run(&[&path]);
    assert!(!output.status.success());
    let said = stderr(&output);
    assert!(
        said.contains("must not be accessible to group or others"),
        "{said}"
    );
    assert!(!said.contains(SECRET), "{said}");
}

#[test]
fn an_agent_that_is_not_there_is_named_and_the_lock_let_go() {
    let dir = tempfile::tempdir().unwrap();
    let (path, state) = config(dir.path(), 0o600);
    let output = run(&[&path]);
    assert!(!output.status.success());
    let said = stderr(&output);
    assert!(said.contains("no-agent/frontend.sock"), "{said}");
    assert!(!said.contains(SECRET), "{said}");
    // The process ended, and with it the lock.
    drop(mimid_agent_core::StateLock::acquire(&state).unwrap());
}
