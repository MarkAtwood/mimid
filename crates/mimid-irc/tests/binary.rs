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

/// Runs the binary with JSON logs at INFO on standard output.
fn run_logged(args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mimid-irc"))
        .args(args)
        .env("RUST_LOG", "info")
        .env("MIMID_LOG_FORMAT", "json")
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
fn a_credential_file_others_can_read_is_warned_about_but_read() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = config(dir.path(), 0o644);
    let output = run_logged(&[&path]);
    assert!(!output.status.success());
    let said = stderr(&output);
    // The credential was usable, so startup got as far as the agent's
    // socket; the warning says its mode without the credential.
    assert!(said.contains("no-agent/frontend.sock"), "{said}");
    assert!(!said.contains("must not be accessible"), "{said}");
    let logged = String::from_utf8_lossy(&output.stdout);
    assert!(logged.contains("irc_credential_world_access"), "{logged}");
    assert!(!logged.contains(SECRET), "{logged}");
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

/// Bead mimid-hehk.224: a `RUST_LOG` that does not parse is reported
/// rather than silently becoming `info`, and a start that fails after
/// the subscriber is installed leaves an event in the log and not only
/// the runtime's print on stderr.
///
/// Both in one run, because the run that fails to start is the one that
/// shows the second: there is no agent at the configured socket.
#[test]
fn an_unparsable_rust_log_and_a_failed_start_are_both_logged() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _state) = config(dir.path(), 0o600);
    let output = Command::new(env!("CARGO_BIN_EXE_mimid-irc"))
        .arg(&path)
        .env("RUST_LOG", "mimid_irc=verbose")
        .env("MIMID_LOG_FORMAT", "json")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let logged = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<serde_json::Value> = logged
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("not JSON: {line}")))
        .collect();

    let invalid = lines
        .iter()
        .find(|line| line["event"] == "irc_log_filter_invalid")
        .unwrap_or_else(|| panic!("no irc_log_filter_invalid line:\n{logged}"));
    assert_eq!(invalid["level"], "WARN");
    assert_eq!(invalid["fields"]["filter"], "mimid_irc=verbose");

    // The default filter took over, so the INFO lines are there at all.
    let stopped = lines
        .iter()
        .find(|line| line["event"] == "irc_program_stopped_with_error")
        .unwrap_or_else(|| panic!("no irc_program_stopped_with_error line:\n{logged}"));
    assert_eq!(stopped["level"], "ERROR");
    assert!(
        stopped["fields"]["error"]
            .as_str()
            .unwrap_or_default()
            .contains("starting mimid-irc"),
        "{stopped}"
    );
    assert!(!logged.contains(SECRET), "{logged}");
}

/// An agent that accepts the front-end connection and says nothing must
/// not keep SIGTERM unread: the signal handlers are installed before
/// `Program::start`, and `main` races the start against them (bead
/// mimid-hehk.139, a duplicate of mimid-hehk.189). The process exits
/// successfully, promptly, with no answer from the agent.
#[test]
fn a_silent_agent_does_not_keep_sigterm_waiting() {
    use std::io::Read as _;
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("frontend.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let acceptor = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accepted_tx.send(()).unwrap();
        let mut buffer = [0u8; 1024];
        loop {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    let credential = dir.path().join("credential");
    std::fs::write(&credential, format!("{SECRET}\n")).unwrap();
    std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o600)).unwrap();
    let state = dir.path().join("state");
    let path = dir.path().join("mimid-irc.toml");
    std::fs::write(
        &path,
        format!(
            "state_dir = \"{}\"\nsocket = \"{}\"\ncredential_file = \"{}\"\n\
             [irc]\nlisten = \"127.0.0.1:0\"\n",
            state.display(),
            socket.display(),
            credential.display(),
        ),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mimid-irc"))
        .arg(&path)
        .env("RUST_LOG", "off")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    if accepted_rx.recv_timeout(Duration::from_secs(30)).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("the program never connected to the silent agent");
    }
    let killed = Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .unwrap();
    assert!(killed.success(), "kill -TERM failed");

    let (done_tx, done_rx) = mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _ = done_tx.send(child.wait());
    });
    match done_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(status)) => assert!(status.success(), "the program failed: {status}"),
        Ok(Err(error)) => panic!("waiting for the program: {error}"),
        Err(_) => {
            let _ = Command::new("kill")
                .arg("-KILL")
                .arg(pid.to_string())
                .status();
            let _ = waiter.join();
            panic!("the program ignored SIGTERM while connecting to a silent agent");
        }
    }
    let _ = acceptor.join();
}
