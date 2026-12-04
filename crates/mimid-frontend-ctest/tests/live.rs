//! A front end in C against a running daemon: `mfe-live` connects to the
//! agent's front-end socket (bead mimid-wmdj.1.3) on a temporary state
//! directory with the agent's token, loads, subscribes, makes a room,
//! sends a message and sees it come back as `Changed MessageAdded`, with
//! its text and without `ext`. With a wrong credential the hello is
//! refused `unauthorized`.
//!
//! The daemon and its provider are started by mimid-agent's own test
//! helpers (crates/mimid-agent/tests/common), as its frontend_socket test
//! starts them.

#![forbid(unsafe_code)]

#[path = "../../mimid-agent/tests/common/mod.rs"]
mod common;

use std::time::Duration;

use common::{ALICE, Running, config_toml, server};
use mimid_agent::Config;
use mimid_frontend::flow;
use mimid_frontend_ctest::{LIVE, SANITIZERS, command};

async fn run_live(path: &std::path::Path, token: &str) -> std::process::Output {
    eprintln!("mfe-live; sanitizers: {SANITIZERS}");
    let mut live = tokio::process::Command::from(command(LIVE));
    live.arg(path).env("MFE_TOKEN", token).kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(60), live.output())
        .await
        .expect("mfe-live ends within its own 30 s")
        .expect("mfe-live runs")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_c_front_end_loads_subscribes_sends_and_sees_its_message() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        "[frontend_socket]\nenabled = true\n",
    ))
    .unwrap();
    let alice = Running::start(&config).await;
    let path = config.state_dir.join(flow::SOCKET_NAME);

    let output = run_live(&path, &alice.token()).await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stderr.is_empty(),
        "{}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 7, "{stdout}");
    assert_eq!(lines[0], format!("hello {ALICE}"));
    assert!(
        lines[1].starts_with("loaded ") && lines[1].ends_with(" records"),
        "{stdout}"
    );
    assert_eq!(
        lines[2..],
        [
            "subscribed",
            "room made",
            "sent ok",
            "changed MessageAdded body ok room ok ext absent",
            "done",
        ]
    );

    // A wrong credential: the hello is refused and the program says so.
    let output = run_live(&path, "not-the-token").await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert_eq!(stdout, "error unauthorized for the hello\n");
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    alice.stop().await;
}
