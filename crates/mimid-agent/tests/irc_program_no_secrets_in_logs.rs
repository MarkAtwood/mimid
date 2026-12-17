//! The canary of AGENTS.md's "secrets never reach logs" for the
//! `mimid-irc` program (bead mimid-wmdj.1.7), run in this process as its
//! `main` runs it: the whole `tracing` output, at TRACE for `mimid_irc`
//! and `mimid_agent_irc`, through a start whose configuration carries
//! the agent token as its front-end credential and IRC logins by PASS
//! and SASL (PLAIN, right and wrong, and SCRAM-SHA-256), holds none of
//! those credentials or the exact PASS/SASL payloads sent, and has the
//! program's start and stop and each accepted IRC login.
//!
//! Its own test binary, because the capture is a process-wide
//! `tracing` subscriber.

#![forbid(unsafe_code)]

mod common;

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use common::irc::Irc;
use common::{ALICE, Running, b64, config_toml, scram_client, server};
use mimid_agent::Config;
use mimid_frontend::flow;
use mimid_irc::Program;
use tokio::sync::watch;

/// The program's `[irc]` table: a free loopback port and no Web Push.
const IRC: &str = "[irc]\nlisten = \"127.0.0.1:0\"\nwebpush = false\n";

/// A `tracing` writer into a shared buffer.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The program's configuration file for `agent`'s daemon, whose agent
/// token is its front-end credential.
fn program_file(dir: &Path, agent: &Config) -> PathBuf {
    let path = dir.join("mimid-irc.toml");
    std::fs::write(
        &path,
        format!(
            "state_dir = \"{}\"\nsocket = \"{}\"\ncredential_file = \"{}\"\n\
             instance = \"canary\"\n{IRC}",
            dir.join("mimid-irc-state").display(),
            agent.state_dir.join(flow::SOCKET_NAME).display(),
            agent
                .state_dir
                .join(mimid_agent::token::TOKEN_FILE)
                .display(),
        ),
    )
    .unwrap();
    path
}

/// The next of `numerics`, after any other line.
async fn until_numeric(irc: &mut Irc, numerics: &[&str]) -> String {
    loop {
        let line = irc.line().await;
        if numerics.contains(&line.command.as_str()) {
            return line.command;
        }
    }
}

/// Registers with `PASS password`, returning the connection and the exact
/// line sent.
async fn pass_login(addr: SocketAddr, password: &str) -> (Irc, String) {
    let payload = format!("PASS {password}");
    let mut irc = Irc::connect(addr).await;
    irc.send(&payload).await;
    irc.send("NICK alice").await;
    irc.send("USER alice 0 * :a canary").await;
    (irc, payload)
}

/// A SASL PLAIN exchange with `authcid` and `presented`, returning the
/// connection, the exact payload sent and its 903 or 904.
async fn plain_login(addr: SocketAddr, authcid: &str, presented: &str) -> (Irc, String, String) {
    let payload = b64(format!("\0{authcid}\0{presented}").as_bytes());
    let mut irc = Irc::connect(addr).await;
    irc.send("CAP REQ :sasl").await;
    irc.send("AUTHENTICATE PLAIN").await;
    irc.until_command("AUTHENTICATE").await;
    irc.send(&format!("AUTHENTICATE {payload}")).await;
    let numeric = until_numeric(&mut irc, &["903", "904"]).await;
    (irc, payload, numeric)
}

/// A whole SASL SCRAM-SHA-256 exchange as `username` with `password`:
/// every value sent or received, and the final numeric.
async fn scram_login(addr: SocketAddr, username: &str, password: &str) -> (Vec<String>, String) {
    use base64::Engine;

    let mut irc = Irc::connect(addr).await;
    irc.send("CAP REQ :sasl").await;
    irc.send("AUTHENTICATE SCRAM-SHA-256").await;
    irc.until_command("AUTHENTICATE").await;
    let bare = format!("n={username},r=ircprogramcanarynonce");
    let client_first = b64(format!("n,,{bare}").as_bytes());
    irc.send(&format!("AUTHENTICATE {client_first}")).await;
    let server_first_text = irc.until_command("AUTHENTICATE").await.text().to_owned();
    let server_first = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(&server_first_text)
            .unwrap(),
    )
    .unwrap();
    let nonce = server_first.split(',').next().unwrap().to_owned();
    let without_proof = format!("c=biws,{nonce}");
    let (proof, expected) = scram_client(password, &bare, &server_first, &without_proof);
    let client_final = b64(format!("{without_proof},p={proof}").as_bytes());
    irc.send(&format!("AUTHENTICATE {client_final}")).await;
    let server_final = irc.until_command("AUTHENTICATE").await.text().to_owned();
    irc.send("AUTHENTICATE +").await;
    let numeric = until_numeric(&mut irc, &["903", "904"]).await;
    let parts = vec![
        client_first,
        server_first_text,
        server_first,
        nonce,
        without_proof,
        proof,
        expected,
        client_final,
        server_final,
    ];
    (parts, numeric)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_credential_or_pass_or_sasl_payload_of_mimid_irc_reaches_the_log() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_env_filter(
            "mimid_irc=trace,mimid_agent_irc=trace,mimid_frontend_client=trace,\
             mimid_agent=trace,mimid_agent_store=trace",
        )
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap();
    let alice = Running::start(&config).await;
    // The credential the program reads from `credential_file` and sends
    // in its front-end hello.
    let frontend_credential = alice.token();
    let (_, app_password) = alice.credentials.add("canary", "test").await.unwrap();
    let password = app_password.shown().to_owned();
    let wrong = format!("{password}x");

    let program = Program::start(
        &mimid_irc::config::Config::load(&program_file(dir.path(), &config)).unwrap(),
    )
    .await
    .unwrap();
    let addr = program.irc_addr();
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(program.serve(stopped));

    // PASS: right, then wrong.
    let (mut pass, pass_payload) = pass_login(addr, &password).await;
    assert_eq!(until_numeric(&mut pass, &["001"]).await, "001");
    drop(pass);
    let (mut failed_pass, failed_pass_payload) = pass_login(addr, &wrong).await;
    assert_eq!(until_numeric(&mut failed_pass, &["464"]).await, "464");
    drop(failed_pass);

    // SASL PLAIN: right, then wrong.
    let (plain, plain_payload, numeric) = plain_login(addr, "alice", &password).await;
    assert_eq!(numeric, "903");
    drop(plain);
    let (failed_plain, failed_plain_payload, numeric) = plain_login(addr, "alice", &wrong).await;
    assert_eq!(numeric, "904");
    drop(failed_plain);

    // SASL SCRAM-SHA-256, a whole exchange.
    let (scram_parts, numeric) = scram_login(addr, "alice", &password).await;
    assert_eq!(numeric, "903");

    stop.send_replace(true);
    task.await.unwrap();
    alice.stop().await;

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("mimid-irc is connected to the agent and listening"),
        "{log}"
    );
    assert!(log.contains("mimid-irc stopped"), "{log}");
    assert!(
        log.lines()
            .any(|line| line.contains("TRACE") && line.contains("IRC command")),
        "the mimid_agent_irc trace was not captured: {log}"
    );
    for mechanism in ["PASS", "PLAIN", "SCRAM-SHA-256"] {
        assert!(
            log.lines().any(|line| line.contains("IRC login")
                && line.contains(&format!("mechanism=\"{mechanism}\""))),
            "no accepted IRC {mechanism} login: {log}"
        );
    }
    for (what, secret) in [
        ("the front-end credential", &frontend_credential),
        ("the app password", &password),
        ("the wrong app password", &wrong),
    ] {
        assert!(!log.contains(secret), "{what} is in the log");
        assert!(
            !log.contains(&secret.replace('-', "")),
            "{what} without dashes is in the log"
        );
        assert!(
            !log.contains(&b64(secret.as_bytes())),
            "the base64 of {what} is in the log"
        );
    }
    for payload in [
        &pass_payload,
        &failed_pass_payload,
        &plain_payload,
        &failed_plain_payload,
    ] {
        assert!(
            !log.contains(payload),
            "a PASS or SASL PLAIN payload is in the log"
        );
    }
    for part in &scram_parts {
        assert!(!log.contains(part), "a SASL SCRAM value is in the log");
    }
}
