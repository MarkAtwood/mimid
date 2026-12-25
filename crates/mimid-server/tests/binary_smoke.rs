//! Smoke test of the `mimid` binary (bead mimid-1wgh.7.23): started from a
//! configuration file with two peers, it serves the directory, accepts
//! `/notify` from the room's hub once per FanoutMessage, refuses it from
//! anyone else, answers keyMaterial for its own users, and exits cleanly on
//! SIGINT.
//!
//! Oracles: the mls-rs Commit fixture of `tests/fixtures/notify` (see its
//! PROVENANCE) framed by hand (`common/notify.rs`), the statuses of
//! decisions mimid-1wgh.6.8 and mimid-1wgh.7.4, a `noConsent` response
//! hand-encoded from the protocol-07 §5.2 text, and the database read
//! directly after the process exits.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/notify.rs"]
mod common_notify;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;
#[path = "common/port.rs"]
mod port;

use std::path::Path;
use std::process::Stdio;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};

use common::problem_kind;
use common_notify::{COMMIT_CAROL, ROOM, ROOM_ENCODED, T1, commit_fanout};
use key_packages::{Ask, NO_REQUIREMENTS, opaque, request};
use port::{Port, free_port};
use reqwest::StatusCode;

const CAROL: &str = "mimi://b.example/u/carol";
const CAROL_ENCODED: &str = "mimi%3A%2F%2Fb.example%2Fu%2Fcarol";
const ALICE: &str = "mimi://a.example/u/alice";

/// The lines a stream has produced, and a signal for each arrival.
///
/// The signal is what makes waiting for a line an await rather than a
/// poll: a reader thread pushes a line and wakes whoever is waiting,
/// and wakes them once more when its stream closes, so a waiter also
/// learns that no further line is coming.
#[derive(Clone, Default)]
struct Lines {
    seen: Arc<Mutex<Vec<String>>>,
    arrived: Arc<tokio::sync::Notify>,
}

impl Lines {
    fn joined(&self) -> String {
        self.seen.lock().unwrap().join("\n")
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

/// The `mimid` process, with what it wrote to standard output and
/// standard error. Kills the server if the test fails before stopping it.
struct Server {
    child: Child,
    stdout: Lines,
    stderr: Lines,
    readers: Vec<tokio::task::JoinHandle<()>>,
    /// The ports of its [`Addrs`], held while it runs (bead
    /// mimid-hehk.337).
    _ports: [Port; 2],
}

// No Drop: the command sets kill_on_drop, so the runtime signals the
// child and reaps it. A Drop could only start the kill, never await the
// exit, and would leave a zombie for the runtime to collect anyway.

/// The loopback addresses of one start of the server: its listener and
/// its local control listener.
struct Addrs {
    listen: String,
    local: String,
}

impl Addrs {
    /// Fresh addresses, and the ports in them, which no other socket gets
    /// while they are held.
    fn new() -> (Self, [Port; 2]) {
        let ports = [free_port(), free_port()];
        let addrs = Self {
            listen: format!("127.0.0.1:{}", ports[0]),
            local: format!("127.0.0.1:{}", ports[1]),
        };
        (addrs, ports)
    }

    fn base(&self) -> String {
        format!("http://{}", self.listen)
    }
}

/// Copies `stream` into `lines`, one line at a time, until it closes.
/// Reads `stream` into `lines`, waking a waiter on every line.
///
/// The pipe is registered with the reactor, so the task is woken by
/// epoll when the kernel says there is something to read. Nothing here
/// polls or sleeps, and there is no thread per stream.
fn read_lines(
    stream: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    lines: &Lines,
) -> tokio::task::JoinHandle<()> {
    let lines = lines.clone();
    tokio::spawn(async move {
        let mut reader = tokio::io::BufReader::new(stream).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            lines.seen.lock().unwrap().push(line);
            lines.arrived.notify_waiters();
        }
        // End of stream: the process is finishing or gone. Wake the
        // waiter to look again, or it would wait for a line that is
        // never coming.
        lines.arrived.notify_waiters();
    })
}

impl Server {
    /// Writes `config` of fresh [`Addrs`] to `mimid.toml` in `dir`, starts
    /// the binary on it with `env`, and waits until it serves (see
    /// [`Server::wait_for`]). The ports are held from before the
    /// configuration is written until the server is dropped
    /// ([`free_port`]), so no other process can take one first. `env`
    /// must let the binary log `mimid listening` (INFO, target `mimid`).
    async fn start(
        dir: &Path,
        env: &[(&str, &str)],
        config: impl Fn(&Addrs) -> String,
    ) -> (Self, Addrs) {
        Self::start_until(dir, env, config, "mimid listening", true).await
    }

    /// [`Server::start`], but returning as soon as the binary has written a
    /// line containing `line`, and without the request when `serve_check`
    /// is false, so a test can act at that point of startup.
    async fn start_until(
        dir: &Path,
        env: &[(&str, &str)],
        config: impl Fn(&Addrs) -> String,
        line: &str,
        serve_check: bool,
    ) -> (Self, Addrs) {
        let (addrs, ports) = Addrs::new();
        let path = dir.join("mimid.toml");
        std::fs::write(&path, config(&addrs)).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_mimid"))
            .kill_on_drop(true)
            .arg(&path)
            .envs(env.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = Lines::default();
        let stderr = Lines::default();
        let readers = vec![
            read_lines(child.stdout.take().unwrap(), &stdout),
            read_lines(child.stderr.take().unwrap(), &stderr),
        ];
        let mut server = Self {
            child,
            stdout,
            stderr,
            readers,
            _ports: ports,
        };
        if let Err(logs) = server.wait_for(line).await {
            panic!("the server exited at startup:\n{logs}");
        }
        if serve_check {
            // Served, so the binary is in its serving loop.
            let directory = format!("{}/.well-known/mimi-protocol-directory", addrs.base());
            reqwest::get(&directory).await.unwrap();
        }
        (server, addrs)
    }

    /// Waits for a line containing `line` from the binary. For
    /// `mimid listening`, which it logs after binding its listener and,
    /// before that, its local control listener, [`Server::start`] then
    /// waits for an answer to one request: waiting for one listener to
    /// answer says nothing of the other, since the binary binds them one
    /// after another with other startup work between them (`main.rs`;
    /// bead mimid-fchx); and only this process's own line shows that the
    /// port is not another process's. An error holds what the server
    /// wrote, if it exited first.
    ///
    /// Both outcomes are events: a line arriving wakes the reader task
    /// through epoll, and the process exiting wakes `Child::wait`
    /// through SIGCHLD. So there is no deadline to pick and nothing to
    /// poll. A binary that neither logs nor exits hangs the test, which
    /// is what it is: no timeout here could tell that apart from a
    /// loaded machine, and guessing one is what made this test fail at
    /// 30 seconds while a passing run of it took 81 (bead mimid-zr08).
    async fn wait_for(&mut self, line: &str) -> Result<(), String> {
        self.wait_for_line(|l| l.contains(line)).await
    }

    /// [`Server::wait_for`], for a line `wanted` accepts: one that names
    /// more than an event, which an earlier request, such as the one
    /// [`Server::start`] sends, may have logged already.
    async fn wait_for_line(&mut self, wanted: impl Fn(&str) -> bool) -> Result<(), String> {
        loop {
            // Registered before the check below, so a line that arrives
            // between the two still wakes this.
            let arrived = self.stdout.arrived.notified();
            let also = self.stderr.arrived.notified();
            if self.logs().lines().any(&wanted) {
                return Ok(());
            }
            tokio::select! {
                status = self.child.wait() => {
                    status.unwrap();
                    // Drained first: the error the binary wrote as it
                    // exited may still be in the pipe when the exit is
                    // seen, and was missing from the panic without this.
                    return Err(self.exited_logs().await);
                }
                () = arrived => {}
                () = also => {}
            }
        }
    }

    /// Sends SIGINT and waits for the process to exit.
    async fn interrupt(&mut self) -> std::process::ExitStatus {
        self.signal_number("-INT").await
    }

    /// Sends `signal` by name and waits for the exit.
    ///
    /// SIGCHLD, through tokio: `wait` returns when the child exits, so
    /// a server that ignores the signal hangs the test and says which
    /// signal it was, where a deadline would have blamed the machine.
    /// The grace-period tests measure how long the exit took and assert
    /// on that themselves.
    async fn signal_number(&mut self, signal: &str) -> std::process::ExitStatus {
        let pid = self.child.id().expect("the child is running").to_string();
        let killed = std::process::Command::new("kill")
            .args([signal, &pid])
            .status()
            .unwrap();
        assert!(killed.success());
        eprintln!("waiting for the server to exit on {signal}");
        self.child.wait().await.unwrap()
    }

    /// Everything the server wrote so far: standard output, then standard
    /// error.
    fn logs(&self) -> String {
        format!("{}\n{}", self.stdout.joined(), self.stderr.joined())
    }

    /// Standard output once the server has exited: all of it.
    ///
    /// Awaits the reader tasks, so every line the kernel had buffered
    /// has been drained before this reads them.
    async fn exited_stdout(&mut self) -> Vec<String> {
        self.drain().await;
        self.stdout.take()
    }

    /// [`Server::logs`] once the server has exited: all of it, read as
    /// [`Server::exited_stdout`] reads standard output.
    async fn exited_logs(&mut self) -> String {
        self.drain().await;
        self.logs()
    }

    /// Awaits the reader tasks, which end when the process's output does.
    async fn drain(&mut self) {
        for reader in self.readers.drain(..) {
            reader.await.unwrap();
        }
    }
}

/// The hand-encoded `noConsent` response for `user` (protocol-07 §5.2):
/// protocol mls10 (1), userStatus noConsent (5), userUri, empty clients.
fn no_consent(user: &str) -> Vec<u8> {
    [&[0x01, 0x05][..], &opaque(user.as_bytes()), &[0x00]].concat()
}

async fn post(
    http: &reqwest::Client,
    url: &str,
    from: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let response = http
        .post(url)
        .header(reqwest::header::FROM, from)
        .body(body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.bytes().await.unwrap().to_vec())
}

#[tokio::test]
async fn binary_serves_with_two_peers_and_stops_on_sigint() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("mimid.sqlite");
    // Neither peer is contacted: nothing here makes the server send.
    let config = |addrs: &Addrs| {
        format!(
            "domain = \"b.example\"\n\
         listen = \"{listen}\"\n\
         base_url = \"{base}\"\n\
         database = \"{database}\"\n\
         \n\
         [peers]\n\
         \"a.example\" = \"http://127.0.0.1:9\"\n\
         \"c.example\" = \"http://127.0.0.1:9\"\n\
         \n\
         # These requests are unsigned: this test is about the follower's\n\
         # peer rules, not provider authentication (tests/provider_auth.rs).\n\
         [provider_auth]\n\
         mode = \"observe\"\n\
         dns_keys = false\ndane = false\n",
            listen = addrs.listen,
            base = addrs.base(),
            database = database.display(),
        )
    };
    let (mut server, addrs) =
        Server::start(dir.path(), &[("RUST_LOG", "warn,mimid=info")], config).await;
    let base = addrs.base();

    let http = reqwest::Client::new();
    let directory = format!("{base}/.well-known/mimi-protocol-directory");
    let response = http.get(&directory).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // The follower has its peers (decision mimid-1wgh.7.4): the room's hub
    // is accepted, twice, and stored once (decision mimid-1wgh.7.3).
    let notify = format!("{base}/v1/notify/{ROOM_ENCODED}");
    let fanout = commit_fanout(T1, COMMIT_CAROL);
    for attempt in 0..2 {
        let (status, body) = post(&http, &notify, "mimi@a.example", fanout.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "attempt {attempt}");
        assert!(body.is_empty());
    }
    let (status, body) = post(&http, &notify, "mimi@c.example", fanout.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem_kind(&body), "not-room-hub");
    let (status, body) = post(&http, &notify, "mimi@z.example", fanout).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem_kind(&body), "not-a-peer");

    // keyMaterial for a user of this provider is served by the follower's
    // KeyPackages: carol has none, so she is unknown (decision
    // mimid-1wgh.7.9).
    let key_material = format!("{base}/v1/keyMaterial/{CAROL_ENCODED}");
    let ask = Ask {
        requesting_user: ALICE,
        credential_identity: ALICE,
        target_user: CAROL,
        room_id: ROOM,
        required_capabilities: NO_REQUIREMENTS,
    };
    let (status, body) = post(&http, &key_material, "mimi@a.example", request(&ask)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, no_consent(CAROL));

    let pid = server.child.id().expect("the child is running").to_string();
    let killed = std::process::Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .unwrap();
    assert!(killed.success());
    // SIGCHLD, through tokio: `wait` returns when the child exits, so a
    // server that ignores SIGINT hangs here rather than failing on a
    // loaded machine.
    eprintln!("waiting for the server to stop on SIGINT");
    let exit = server.child.wait().await.unwrap();
    assert!(exit.success(), "{exit:?}");

    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&database)
            .read_only(true),
    )
    .await
    .unwrap();
    let stored: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT room_id, bytes FROM follower_event ORDER BY seq")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(stored, [(ROOM.to_owned(), commit_fanout(T1, COMMIT_CAROL))]);
    db.close().await;
}

/// With `MIMID_LOG_FORMAT=json` the binary writes one JSON object per line
/// to standard output, and its startup and shutdown events carry their
/// stable names (bead mimid-bfzm).
#[tokio::test]
async fn json_log_format_writes_named_events() {
    let dir = tempfile::tempdir().unwrap();
    let config = |addrs: &Addrs| {
        format!(
            "domain = \"b.example\"\n\
         listen = \"{listen}\"\n\
         base_url = \"{base}\"\n\
         database = \"{database}\"\n\
         \n\
         # No DNS lookups in tests: the DNSSEC check at start would log\n\
         # an event of its own, whenever the network answers.\n\
         [provider_auth]\n\
         dns_keys = false\ndane = false\n",
            listen = addrs.listen,
            base = addrs.base(),
            database = dir.path().join("mimid.sqlite").display(),
        )
    };
    let (mut server, _) = Server::start(
        dir.path(),
        &[("RUST_LOG", "info"), ("MIMID_LOG_FORMAT", "json")],
        config,
    )
    .await;
    let pid = server.child.id().expect("the child is running").to_string();
    assert!(
        std::process::Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .unwrap()
            .success()
    );
    // SIGCHLD, so no blocking thread parked on waitpid.
    let status = server.child.wait().await.unwrap();
    let stdout = server.exited_stdout().await;
    assert!(status.success());
    let text = stdout.join("\n");

    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("not JSON: {line}")))
        .collect();
    let events: Vec<&str> = lines
        .iter()
        .filter_map(|line| line["event"].as_str())
        .collect();
    // The did:webvh log cache's share, sized at start from the host's
    // available memory: a quarter of it (beads mimid-hehk.289,
    // mimid-hehk.321, mimid-hehk.328).
    let sized = lines
        .iter()
        .find(|line| line["event"] == "did_webvh_cache_sized")
        .expect("the did:webvh log cache's share is logged");
    if sized["level"] == "INFO" {
        let available = sized["fields"]["available"].as_u64().expect("available");
        assert_eq!(sized["fields"]["share"].as_u64(), Some(available / 4));
    }
    assert_eq!(
        events,
        [
            "did_webvh_cache_sized",
            "hub_rooms_rebuilt",
            "connection_budget",
            "provider_auth_configured",
            "server_listening",
            "shutdown_requested",
            "server_stopped"
        ],
        "{text}"
    );
    let listening = lines
        .iter()
        .find(|line| line["event"] == "server_listening")
        .unwrap();
    assert_eq!(listening["level"], "INFO");
    assert_eq!(listening["message"], "mimid listening");
    assert_eq!(listening["fields"]["domain"], "b.example");
}

/// Bead mimid-hehk.224: a `RUST_LOG` that does not parse is reported
/// rather than silently becoming `info`, and a start that fails after
/// the subscriber is installed leaves an event in the log, where before
/// it left only the runtime's print on stderr and skipped the telemetry
/// flush.
///
/// Both in one run: the database is under a directory that does not
/// exist, so opening it fails, which is the first fallible step after
/// the subscriber is installed.
#[test]
fn an_unparsable_rust_log_and_a_failed_start_are_both_logged() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("mimid.toml");
    std::fs::write(
        &config_path,
        format!(
            "domain = \"b.example\"\n\
             listen = \"127.0.0.1:0\"\n\
             base_url = \"https://b.example\"\n\
             database = \"{database}\"\n\
             \n\
             [provider_auth]\n\
             dns_keys = false\ndane = false\n",
            database = dir.path().join("no-such-directory/mimid.sqlite").display(),
        ),
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_mimid"))
        .arg(&config_path)
        .env("RUST_LOG", "mimid_server=verbose")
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
        .find(|line| line["event"] == "log_filter_invalid")
        .unwrap_or_else(|| panic!("no log_filter_invalid line:\n{logged}"));
    assert_eq!(invalid["level"], "WARN");
    assert_eq!(invalid["fields"]["filter"], "mimid_server=verbose");

    let stopped = lines
        .iter()
        .find(|line| line["event"] == "server_stopped_with_error")
        .unwrap_or_else(|| panic!("no server_stopped_with_error line:\n{logged}"));
    assert_eq!(stopped["level"], "ERROR");
    assert!(
        stopped["fields"]["error"]
            .as_str()
            .unwrap_or_default()
            .contains("opening database"),
        "{stopped}"
    );
    // The shutdown still ran: the line after it is there.
    assert!(
        lines.iter().any(|line| line["event"] == "server_stopped"),
        "the flush and the final line were skipped:\n{logged}"
    );
}

/// A `MIMID_LOG_FORMAT` that names no format stops the binary at startup
/// with a message naming the variable.
#[test]
fn unknown_log_format_stops_startup() {
    // A one-shot run with nothing to wait on, so no reactor is needed.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_mimid"))
        .arg("unused.toml")
        .env("MIMID_LOG_FORMAT", "yaml")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("MIMID_LOG_FORMAT"), "{stderr}");
    assert!(output.stdout.is_empty());
}

/// With `[telemetry]` configured, the binary starts in both log formats,
/// sends OTLP log records and metrics to the collector's endpoint, and
/// stops cleanly on SIGINT (bead mimid-ndov). Oracle: the OTLP/HTTP signal
/// paths a stand-in collector receives.
#[tokio::test]
async fn telemetry_exports_to_the_collector() {
    use std::sync::{Arc, Mutex};

    for format in ["text", "json"] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let collector = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let record = Arc::clone(&seen);
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let record = Arc::clone(&record);
            async move {
                record.lock().unwrap().push(uri.path().to_owned());
                StatusCode::OK
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let config = |addrs: &Addrs| {
            format!(
                "domain = \"b.example\"\n\
             listen = \"{listen}\"\n\
             base_url = \"{base}\"\n\
             database = \"{database}\"\n\
             \n\
             [provider_auth]\n\
             dns_keys = false\ndane = false\n\
             \n\
             [telemetry]\n\
             endpoint = \"{collector}\"\n\
             metrics_interval_secs = 1\n",
                listen = addrs.listen,
                base = addrs.base(),
                database = dir.path().join("mimid.sqlite").display(),
            )
        };
        // Starting makes one request, so there are request metrics and a
        // trace to export.
        let (mut server, _) = Server::start(
            dir.path(),
            &[("RUST_LOG", "debug"), ("MIMID_LOG_FORMAT", format)],
            config,
        )
        .await;
        let pid = server.child.id().expect("the child is running").to_string();
        assert!(
            std::process::Command::new("kill")
                .args(["-INT", &pid])
                .status()
                .unwrap()
                .success()
        );
        let status = server.child.wait().await.unwrap();
        assert!(status.success(), "{format}: {status}");
        // Shutdown flushes every signal, so all three have arrived.
        let seen = seen.lock().unwrap().clone();
        for path in ["/v1/logs", "/v1/metrics", "/v1/traces"] {
            assert!(
                seen.iter().any(|p| p == path),
                "{format}: {path} not in {seen:?}"
            );
        }
    }
}

/// The configuration of one provider with a local control listener, in
/// `dir`.
fn one_provider(dir: &Path) -> impl Fn(&Addrs) -> String + '_ {
    move |addrs: &Addrs| {
        format!(
            "domain = \"a.example\"\n\
         listen = \"{listen}\"\n\
         base_url = \"{base}\"\n\
         database = \"{database}\"\n\
         local_listen = \"{local}\"\n",
            listen = addrs.listen,
            base = addrs.base(),
            local = addrs.local,
            database = dir.join("mimid.sqlite").display(),
        )
    }
}

/// Creates Alice's account through the local control listener and
/// returns a bearer token for it.
async fn alice_token(http: &reqwest::Client, addrs: &Addrs) -> String {
    let local_base = format!("http://{}/local/v1", addrs.local);
    let response = http
        .post(format!("{local_base}/users"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::json!({"user": ALICE}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let token = http
        .post(format!(
            "{local_base}/users/{}/tokens",
            "mimi%3A%2F%2Fa.example%2Fu%2Falice"
        ))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let token: serde_json::Value = serde_json::from_slice(&token).unwrap();
    token["token"].as_str().unwrap().to_owned()
}

impl Server {
    /// Sends `signal` (`INT` or `TERM`) and waits for the process to
    /// exit.
    async fn signal(&mut self, signal: &str) -> std::process::ExitStatus {
        self.signal_number(&format!("-{signal}")).await
    }
}

/// Opens the live stream at `addrs`' protocol listener with `token`, the
/// address the MIMI protocol routes answer on, without a client
/// certificate: the `ProviderHello`.
async fn open_live(
    addrs: &Addrs,
    token: &str,
) -> (
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    mimid_live::ProviderHello,
) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let url = format!("ws://{}{}", addrs.listen, mimid_live::PATH);
    let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let hello = mimid_live::ClientMessage::Hello(mimid_live::ClientHello {
        versions: vec![mimid_live::VERSION],
        token: token.to_owned(),
        keepalive: Some(mimid_live::Keepalive::default()),
        extra: Vec::new(),
    });
    socket
        .send(Message::Binary(hello.encode().into()))
        .await
        .unwrap();
    // The socket is the event: `next` is an await on the connection.
    let frame = socket.next().await;
    let Some(Ok(Message::Binary(bytes))) = frame else {
        panic!("no answer: {frame:?}");
    };
    match mimid_live::ProviderMessage::decode(&bytes, |_| None).unwrap() {
        mimid_live::ProviderMessage::Hello(hello) => (socket, hello),
        other => panic!("{other:?}"),
    }
}

/// An open live stream, subscribed, ends on `signal` and the binary exits
/// within a few seconds. The clean-room client found SIGTERM ignored while
/// a push stream was open (bead mimid-9q1u).
///
/// Oracle: the exit status, and the socket closing after the hello and
/// the Subscribe answer, written out from docs/design/binary-live-stream.md.
async fn an_open_live_stream_does_not_block(signal: &str) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let dir = tempfile::tempdir().unwrap();
    let (mut server, addrs) = Server::start(
        dir.path(),
        &[("RUST_LOG", "warn,mimid=info")],
        one_provider(dir.path()),
    )
    .await;
    let http = reqwest::Client::new();
    let token = alice_token(&http, &addrs).await;
    let (mut socket, _) = open_live(&addrs, &token).await;
    let subscribe = mimid_live::ClientMessage::Request(mimid_live::Request {
        v: mimid_live::VERSION,
        id: 1,
        op: mimid_live::Op::Subscribe {
            since: None,
            after: None,
            from_now: None,
        },
        extra: Vec::new(),
    });
    socket
        .send(Message::Binary(subscribe.encode().into()))
        .await
        .unwrap();
    let frame = socket.next().await;
    let Some(Ok(Message::Binary(bytes))) = frame else {
        panic!("no answer: {frame:?}");
    };
    let answer =
        mimid_live::ProviderMessage::decode(&bytes, |_| Some(mimid_live::OpKind::Subscribe))
            .unwrap();
    assert!(
        matches!(answer, mimid_live::ProviderMessage::Ack(_)),
        "{answer:?}"
    );

    let exit = server.signal(signal).await;
    assert!(exit.success(), "{exit:?}");
    assert!(server.logs().contains("mimid stopped"), "{}", server.logs());
    // The socket is closed: a close frame, an error or the end. The
    // server has already exited above, so nothing can send on it again
    // and these reads end rather than waiting.
    loop {
        let frame = socket.next().await;
        match frame {
            Some(Ok(Message::Binary(_) | Message::Ping(_) | Message::Pong(_))) => {}
            _ => break,
        }
    }
}

#[tokio::test]
async fn an_open_live_stream_does_not_block_sigint() {
    an_open_live_stream_does_not_block("INT").await;
}

#[tokio::test]
async fn an_open_live_stream_does_not_block_sigterm() {
    an_open_live_stream_does_not_block("TERM").await;
}

/// A request in flight that never completes holds up shutdown no longer
/// than the binary's grace period (`SHUTDOWN_GRACE` in main.rs, 10
/// seconds). Before the fix a client that sent a request's headers and
/// part of its body kept the process running after SIGTERM until the
/// client left (bead mimid-9q1u).
///
/// Oracle: the exit status within the grace period plus a margin, and the
/// binary's warning that it abandoned requests.
#[tokio::test]
async fn a_stuck_request_delays_sigterm_only_by_the_grace_period() {
    use tokio::io::AsyncWriteExt;

    let dir = tempfile::tempdir().unwrap();
    // `mimid_server=debug` for the request-start event this test waits
    // on: it is in mimid-server, where the binary's own events are
    // target `mimid` (bead mimid-67e0.2).
    let (mut server, addrs) = Server::start(
        dir.path(),
        &[("RUST_LOG", "warn,mimid=info,mimid_server=debug")],
        one_provider(dir.path()),
    )
    .await;
    let mut stuck = tokio::net::TcpStream::connect(&addrs.listen).await.unwrap();
    stuck
        .write_all(
            format!(
                "POST /v1/identifierQuery/a.example HTTP/1.1\r\nHost: {}\r\n\
                 Content-Type: application/octet-stream\r\nContent-Length: 1000\r\n\r\n\x00",
                addrs.listen
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stuck.flush().await.unwrap();
    // The server says when it has taken the request, so this waits on
    // that line rather than on a guess at how long reading headers off
    // loopback takes (bead mimid-67e0.2). The line must name the stuck
    // request's route: `Server::start`'s own request logged one already,
    // and waiting for any let SIGTERM go before the stuck request was
    // taken, so the server stopped at once (bead mimid-1wgh.204).
    // `wait_for_line` also watches the child, so a server that never
    // takes it fails here with the log instead of waiting.
    server
        .wait_for_line(|line| {
            line.contains("request started") && line.contains("/v1/identifierQuery/")
        })
        .await
        .expect("the server took the stuck request");

    let started = Instant::now();
    let exit = server.signal("TERM").await;
    assert!(exit.success(), "{exit:?}");
    assert!(
        started.elapsed() >= Duration::from_secs(9),
        "stopped before the grace period: {:?}",
        started.elapsed()
    );
    // Read to the end: the last lines can still be in the pipe when the
    // exit is seen.
    let logs = server.exited_logs().await;
    assert!(
        logs.contains("abandoned") && logs.contains("mimid stopped"),
        "{logs}"
    );
    drop(stuck);
}

/// The `ProviderHello`'s `assetLifetime` is the config file's
/// `blob_lifetime_secs` (docs/design/binary-live-stream.md §4.2, §12.1;
/// bead mimid-1wgh.14.6). The stream answers on the `listen` address,
/// beside the MIMI directory and protocol routes, and needs no client
/// certificate (decision mimid-1wgh.177: no listener of its own).
///
/// Oracle: the value written into the config file.
#[tokio::test]
async fn the_hello_states_the_configured_blob_lifetime_on_the_protocol_listener() {
    let dir = tempfile::tempdir().unwrap();
    let config = |addrs: &Addrs| {
        format!(
            "domain = \"a.example\"\n\
         listen = \"{listen}\"\n\
         base_url = \"{base}\"\n\
         database = \"{database}\"\n\
         local_listen = \"{local}\"\n\
         blob_lifetime_secs = 7201\n",
            listen = addrs.listen,
            base = addrs.base(),
            local = addrs.local,
            database = dir.path().join("mimid.sqlite").display(),
        )
    };
    let (_server, addrs) =
        Server::start(dir.path(), &[("RUST_LOG", "warn,mimid=info")], config).await;
    let http = reqwest::Client::new();
    let directory = http
        .get(format!(
            "{}/.well-known/mimi-protocol-directory",
            addrs.base()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(directory.status(), StatusCode::OK);
    let token = alice_token(&http, &addrs).await;
    let (_socket, hello) = open_live(&addrs, &token).await;
    assert_eq!(hello.user_uri, ALICE);
    assert_eq!(hello.asset_lifetime, Some(7201));
    assert!(hello.stores_assets);
}

/// SIGINT at any point once startup has logged something stops the binary
/// cleanly: exit status 0 and the `mimid stopped` line (bead mimid-8jsy).
/// Before the fix the handler was installed only when the serving loop
/// first polled it, after `mimid listening`, so a SIGINT during startup
/// took the default action and killed the process. One start for each
/// of three lines, the signal sent the moment the binary writes it: the
/// did:webvh cache line, before the database is opened, so the signal
/// lands while most of startup is still to come however fast the test
/// reacts; `local control listener on`, the middle; and `mimid
/// listening`, the last line before the serving loop, with no request in
/// between.
///
/// Each start is one ordering, forced by the line, not a sample: this ran
/// each line 25 times, fifty starts of the binary in a row, and on a
/// loaded machine took past nextest's ten minutes (bead mimid-hehk.337).
///
/// Oracle: the exit status and the binary's own shutdown line.
#[tokio::test]
async fn sigint_during_startup_stops_cleanly() {
    for line in [
        "did:webvh log cache",
        "local control listener on",
        "mimid listening",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let config = |addrs: &Addrs| {
            format!(
                "domain = \"a.example\"\n\
             listen = \"{listen}\"\n\
             base_url = \"{base}\"\n\
             database = \"{database}\"\n\
             local_listen = \"{local}\"\n",
                listen = addrs.listen,
                base = addrs.base(),
                local = addrs.local,
                database = dir.path().join("mimid.sqlite").display(),
            )
        };
        let (mut server, _addrs) = Server::start_until(
            dir.path(),
            &[("RUST_LOG", "warn,mimid=info")],
            config,
            line,
            false,
        )
        .await;
        let exit = server.interrupt().await;
        let stdout = server.exited_stdout().await.join("\n");
        assert!(exit.success(), "SIGINT at {line:?}: {exit:?}\n{stdout}");
        assert!(
            stdout.contains("mimid stopped"),
            "SIGINT at {line:?}: no shutdown line\n{stdout}"
        );
    }
}

/// How long one wait for a line of the SIGUSR1 and SIGUSR2 tests may
/// take before the test fails rather than hangs: far beyond any start on
/// a loaded machine (bead mimid-zr08 saw 81 seconds for a whole test).
const SIGNAL_WAIT: Duration = Duration::from_secs(300);

impl Server {
    /// Sends `signal` by name (`-USR1`) without waiting for anything.
    fn send(&self, signal: &str) {
        let pid = self.child.id().expect("the child is running").to_string();
        let sent = std::process::Command::new("kill")
            .args([signal, &pid])
            .status()
            .unwrap();
        assert!(sent.success());
    }

    /// The JSON lines of standard output so far.
    fn json_lines(&self) -> Vec<serde_json::Value> {
        self.stdout
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("not JSON: {line}")))
            .collect()
    }

    /// Waits until standard output holds `count` events named `event`,
    /// and returns the index of the last of them. Fails if the process
    /// exits first, or after [`SIGNAL_WAIT`].
    async fn wait_for_event(&mut self, event: &str, count: usize) -> usize {
        let waited = tokio::time::timeout(SIGNAL_WAIT, async {
            loop {
                let arrived = self.stdout.arrived.notified();
                let found: Vec<usize> = self
                    .json_lines()
                    .iter()
                    .enumerate()
                    .filter(|(_, line)| line["event"] == event)
                    .map(|(index, _)| index)
                    .collect();
                if found.len() >= count {
                    return found[count - 1];
                }
                tokio::select! {
                    status = self.child.wait() => {
                        panic!("mimid exited ({status:?}) waiting for {event}:\n{}", self.logs());
                    }
                    () = arrived => {}
                }
            }
        })
        .await;
        waited.unwrap_or_else(|_| panic!("no {count} x {event} in time:\n{}", self.logs()))
    }

    /// Asserts the process is still running.
    fn assert_running(&mut self) {
        assert!(
            self.child.try_wait().unwrap().is_none(),
            "mimid exited:\n{}",
            self.logs()
        );
    }
}

/// A SIGUSR1 whose database count fails puts the cause in
/// `query_error.sources`, not only `StoreError::Sqlx`'s "database error"
/// (bead mimid-hehk.120).
#[tokio::test]
async fn state_dump_query_error_carries_its_source() {
    let dir = tempfile::tempdir().unwrap();
    let (mut server, _) = Server::start(
        dir.path(),
        &[("RUST_LOG", "info"), ("MIMID_LOG_FORMAT", "json")],
        one_provider(dir.path()),
    )
    .await;

    // The first count the dump asks for reads `account`.
    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("mimid.sqlite")),
    )
    .await
    .unwrap();
    sqlx::query("DROP TABLE account")
        .execute(&db)
        .await
        .unwrap();
    db.close().await;

    server.send("-USR1");
    let dump = server.wait_for_event("state_dump", 1).await;
    let dump = server.json_lines()[dump].clone();
    let fields = &dump["fields"];
    assert_eq!(fields["query_error"], "database error", "{dump}");
    let sources = fields["query_error.sources"]
        .as_array()
        .unwrap_or_else(|| panic!("no source chain: {dump}"));
    assert!(
        sources.iter().any(|source| source
            .as_str()
            .is_some_and(|source| source.contains("no such table") && source.contains("account"))),
        "the query's cause is missing: {dump}"
    );

    assert!(server.interrupt().await.success());
}

/// SIGUSR1 logs one `state_dump` event of counts and leaves the server
/// running; SIGUSR2 turns DEBUG events on (`log_level_changed`, level
/// `debug`) and the next one turns them off again (bead mimid-1wgh.196).
///
/// The DEBUG event is the local control listener's `local room list
/// read`, asked for with a request. That the second SIGUSR2 turned it off
/// is shown by asking again after a later dump, which the binary handles
/// only once the filter is back, and finding no DEBUG line after that
/// dump.
///
/// Oracles: the binary's own event names, the account made through the
/// local control listener, and the `RUST_LOG` the test sets.
#[tokio::test]
async fn sigusr1_dumps_state_and_sigusr2_toggles_debug() {
    let dir = tempfile::tempdir().unwrap();
    let (mut server, addrs) = Server::start(
        dir.path(),
        &[("RUST_LOG", "info"), ("MIMID_LOG_FORMAT", "json")],
        one_provider(dir.path()),
    )
    .await;
    let http = reqwest::Client::new();
    let token = alice_token(&http, &addrs).await;
    let rooms = format!("http://{}/local/v1/rooms", addrs.local);

    server.send("-USR1");
    let dump = server.wait_for_event("state_dump", 1).await;
    let dump = server.json_lines()[dump].clone();
    assert_eq!(dump["level"], "INFO");
    let fields = &dump["fields"];
    assert_eq!(fields["signal"], "SIGUSR1");
    assert_eq!(fields["serving"], true);
    assert!(fields["uptime_secs"].is_u64(), "{dump}");
    assert_eq!(fields["peers"], 0);
    assert_eq!(fields["peers_skewed"], 0);
    assert_eq!(fields["local_accounts"], 1);
    assert_eq!(fields["hub_rooms"], 0);
    assert!(fields["hub_events"].is_u64(), "{dump}");
    assert!(fields["follower_events"].is_u64(), "{dump}");
    assert!(fields.get("query_error").is_none(), "{dump}");
    server.assert_running();

    server.send("-USR2");
    let on = server.wait_for_event("log_level_changed", 1).await;
    let on = server.json_lines()[on].clone();
    assert_eq!(on["level"], "INFO");
    assert_eq!(on["fields"]["level"], "debug");
    assert_eq!(
        on["fields"]["filter"],
        "debug,tungstenite=debug,tokio_tungstenite=debug"
    );
    let response = http.get(&rooms).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    server.wait_for(r#""level":"DEBUG""#).await.unwrap();
    server.wait_for("local room list read").await.unwrap();
    server.assert_running();

    server.send("-USR2");
    let off = server.wait_for_event("log_level_changed", 2).await;
    let off = server.json_lines()[off].clone();
    assert_eq!(off["fields"]["level"], "configured");
    assert_eq!(
        off["fields"]["filter"],
        "info,tungstenite=debug,tokio_tungstenite=debug"
    );
    // Handled after the toggle has returned, so after the filter is back.
    server.send("-USR1");
    let back = server.wait_for_event("state_dump", 2).await;
    let response = http.get(&rooms).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The request was answered before this signal was sent, and its
    // DEBUG event is written before the answer.
    server.send("-USR1");
    server.wait_for_event("state_dump", 3).await;
    let after: Vec<serde_json::Value> = server.json_lines().split_off(back);
    assert!(
        after.iter().all(|line| line["level"] != "DEBUG"),
        "a DEBUG line after the second SIGUSR2:\n{}",
        server.logs()
    );
    server.assert_running();

    let status = server.interrupt().await;
    assert!(status.success(), "{status:?}\n{}", server.logs());
    let text = server.exited_stdout().await.join("\n");
    assert!(!text.contains(&token), "a token reached the log");
}

/// A SIGUSR1 at the first line `mimid` writes, while it is still
/// starting, does not end it: the handlers go in before the
/// configuration is read. The dump of that signal comes once the
/// process gets to it, and the server goes on to serve (bead
/// mimid-1wgh.196).
///
/// `[telemetry]`, with every signal off, is there to put a line in the
/// log before the database is opened.
#[tokio::test]
async fn sigusr1_during_startup_does_not_end_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let config = |addrs: &Addrs| {
        format!(
            "{}\n[telemetry]\n\
             endpoint = \"http://127.0.0.1:4318\"\n\
             traces = false\nlogs = false\nmetrics = false\n",
            one_provider(dir.path())(addrs)
        )
    };
    let (mut server, addrs) = Server::start_until(
        dir.path(),
        &[("RUST_LOG", "info"), ("MIMID_LOG_FORMAT", "json")],
        config,
        "telemetry_configured",
        false,
    )
    .await;
    server.send("-USR1");
    server.send("-USR2");
    server.wait_for_event("server_listening", 1).await;
    server.wait_for_event("state_dump", 1).await;
    server.wait_for_event("log_level_changed", 1).await;
    let directory = format!("{}/.well-known/mimi-protocol-directory", addrs.base());
    assert_eq!(
        reqwest::get(&directory).await.unwrap().status(),
        StatusCode::OK
    );
    server.assert_running();
    let status = server.interrupt().await;
    assert!(status.success(), "{status:?}\n{}", server.logs());
}

/// A port from [`free_port`] is still taken when the server it is for
/// binds it later, so a test running beside this one cannot take it in
/// between (bead mimid-hehk.337: `mimid` exited with "Address already in
/// use" when the port was picked and let go). A socket without
/// `SO_REUSEADDR`, as an outgoing connection's or another program's,
/// cannot bind it while it is held.
///
/// Oracle: the kernel's refusal of the bind.
#[tokio::test]
async fn a_picked_port_is_held_until_the_server_binds_it() {
    let port = free_port();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let other = tokio::net::TcpSocket::new_v4().unwrap();
    assert!(
        other.bind(addr).is_err(),
        "another socket bound the picked port {port}"
    );
    drop(port);
}

/// The local control listener answers only a request whose Host is a
/// loopback name for its port, against DNS rebinding: a web page in the
/// operator's browser whose own name now resolves to 127.0.0.1 sends its
/// own name as Host, and is refused before any route runs. Without
/// `local_token` the binary warns at startup that nothing else guards the
/// listener (bead mimid-hehk.55).
///
/// Oracle: RFC 9110 §15.5.20 (421 for a request the server is not
/// configured to answer at that authority) and the binary's own log.
#[tokio::test]
async fn the_local_listener_refuses_a_foreign_host() {
    let dir = tempfile::tempdir().unwrap();
    let (server, addrs) = Server::start(
        dir.path(),
        &[("RUST_LOG", "warn,mimid=info")],
        one_provider(dir.path()),
    )
    .await;
    let http = reqwest::Client::new();
    let users = format!("http://{}/local/v1/users", addrs.local);
    let port = addrs.local.rsplit(':').next().unwrap();
    let status = |host: String| {
        let request = http.get(&users).header(reqwest::header::HOST, host).send();
        async move { request.await.unwrap().status() }
    };
    for bad in [
        "evil.example".to_owned(),
        format!("evil.example:{port}"),
        "127.0.0.1".to_owned(),
        "127.0.0.1:1".to_owned(),
    ] {
        assert_eq!(
            status(bad.clone()).await,
            StatusCode::MISDIRECTED_REQUEST,
            "{bad}"
        );
    }
    for good in [
        addrs.local.clone(),
        format!("localhost:{port}"),
        format!("LOCALHOST:{port}"),
    ] {
        assert_eq!(status(good.clone()).await, StatusCode::OK, "{good}");
    }
    assert!(
        server
            .logs()
            .contains("local_listen is set without local_token"),
        "no startup warning:\n{}",
        server.logs()
    );
}
