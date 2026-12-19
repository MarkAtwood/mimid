//! Mutually authenticated TLS between real `mimid` binaries on loopback
//! (bead mimid-6x2f), each configured from TOML as an operator would
//! configure it, in enforce mode, with no other mechanism on: request
//! signatures are sent but no key is trusted, and DNS keys and DANE are off
//! unless a test turns DANE on.
//!
//! - **PKIX, both directions, mimid terminating TLS.** a.example and
//!   b.example each serve HTTPS (`[tls]`), present a client certificate
//!   (`[peer_tls.identity]`, with the other named in
//!   `[peer_tls.peers]`) and trust the test CA for the other's
//!   (a.example per peer, b.example for every peer). A room driven over
//!   each binary's live stream, on its `listen` address with no client
//!   certificate,
//!   exercises b → a `updateConsent`, `submitMessage`, `groupInfo` and
//!   `update`, and a → b `keyMaterial` and `notify`. Each side logs every
//!   request as authenticated by `pkix` with the other's certificate.
//! - **PKIX refusals.** a.example refuses `requestConsent` from b.example
//!   without a certificate, with a.example's certificate (wrong domain),
//!   with a b.example certificate from an unknown CA, and with an expired
//!   one; then accepts it with the right one.
//! - **A trusted proxy.** a.example serves plain HTTP behind a
//!   TLS-terminating proxy (this test's, standing in for Caddy) that
//!   forwards the client certificate in `X-Client-Cert` from 127.0.0.2,
//!   the configured `[trusted_proxy]` address. b.example's binary reaches
//!   it through the proxy. The header from any other address is ignored.
//! - **DANE, b → a only.** The binary's resolver is hickory's validating
//!   stub resolver, which validates from the IANA root trust anchor and
//!   asks port 53, so no local zone can be DNSSEC-secure for it without a
//!   code change. a.example is therefore the library's server, wired as
//!   `main.rs` wires it and served by [`tls::serve`], with a stub
//!   [`TlsaResolver`] that answers what each step says; b.example is the
//!   real binary presenting its certificate chain.
//!
//! Oracles: the statuses of protocol-07 §5 and draft-atwood-mimi-provider-auth-00
//! §11 (`403`); the stored consent rows and room epochs read back through
//! each server's local control listener; MLS agreement (each Member
//! decrypts exactly what the other sent; the KeyPackage a.example fetched
//! is the one bob published); and the certificate key ids and TLSA
//! association data computed with openssl outside mimid
//! (`fixtures/mtls/PROVENANCE`).

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/group_info.rs"]
mod group_info;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;
#[path = "common/port.rs"]
mod port;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::io::BufRead;
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Extension, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::{
    ALICE, APP_COMPONENTS, BOB, FRANK_AAD_ONLY, HUB_IDENTITY, ROOM_APP_COMPONENTS, SAFE_AAD,
    base_room_policy, franking_agent, no_components,
};
use futures_util::{SinkExt, StreamExt};
use key_packages::{Ask, NO_REQUIREMENTS};
use mimi_mls::member::{AppDataUpdate, ComponentOp, ExternalSender, Incoming, Member};
use mimi_mls::tls_codec::Serialize;
use mimi_mls::wire::AppDataDictionary;
use mimi_mls::{ErrorSource, Identity, KeyPackageKind};
use mimi_protocol::component_id::{FRANK_AAD, FRANKING_AGENT, PARTICIPANT_LIST};
use mimi_protocol::{
    ConsentEntry, ConsentOperation, FanoutEvent, FanoutMessage, IdentifierUri, ParticipantListData,
    ParticipantListUpdate, UserRolePair, franking_tag,
};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};
use mimi_room_policy::{Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::http::router;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::provider_auth::{
    self, AuthenticatedProvider, BoxFuture, DnssecStatus, Mechanism, ProviderAuth,
    ProviderAuthConfig, TlsaRecord, TlsaResolver, TxtLookupError,
};
use mimid_server::store::{NewKeyPackage, Store};
use mimid_server::tls::{self, ClientCertificate, TlsConfig};
use port::{Port, free_port};
use serde_json::{Value, json};

const TLS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");
const MTLS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mtls");

/// `sha256:` and the SHA-256 of `tls/client.pem`'s DER, a.example's client
/// certificate (openssl; `fixtures/mtls/PROVENANCE`).
const A_KEY_ID: &str = "sha256:b25e4c0d7f17277edae982750eedb3a6c7a459b1a517b28adde03faf89888dad";
/// The same for `mtls/b-client.pem`, b.example's.
const B_KEY_ID: &str = "sha256:49fc05cb362c5a414a68e335d22d82ca5ab385fc6f52a45fb1908a02b5439c7b";
/// TLSA 3 1 1 data for `mtls/b-client.pem` (openssl).
const B_SPKI_SHA256: &str = "2d371a122bedf8c01e856e304588ed26f2606bbfb1fe775529415eee1a58f34a";
/// TLSA 3 1 1 data for `mtls/b-untrusted.pem` (openssl).
const UNTRUSTED_SPKI_SHA256: &str =
    "7f7b540ce0b61be168014237d6f5231fa27b7c2fe74665693fa92d3e02ec1f23";
/// TLSA 2 0 1 data for `tls/ca.pem` (openssl).
const CA_SHA256: &str = "bb95af8387a45662ae338174ef803406bbf75d29e7475143016ea3e3fbfba9c2";

/// The bound on `Agent::next`, the one wait in this file that has
/// nothing to wait on (bead mimid-67e0.2). Generous: fanout retries use
/// the real backoff (1 s, then 2 s), and this test runs two binaries.
const WAIT: Duration = Duration::from_secs(60);

/// The bound on a wait for a `mimid` child's output (bead
/// mimid-1wgh.177.1.42). The line or the child's exit is the event; this
/// only ends a wait on a live child that never logs the line, which no
/// event can. Generous enough for a start on a loaded machine: the
/// readiness deadline this replaces failed at 10 and 30 seconds under
/// load (the bead's 2026-12-03 note), and binary_smoke's bead
/// mimid-zr08 saw 81 seconds for one whole test.
const START_WAIT: Duration = Duration::from_secs(300);
/// How long a diagnostic waits for the readers to drain after the child
/// is gone. The pipes close with the child, so this is only a backstop.
const DRAIN: Duration = Duration::from_secs(5);

/// The log message of a successful provider authentication.
const AUTHENTICATED: &str = "provider authenticated";
/// The log message of an enforce-mode refusal.
const REFUSED: &str = "request refused: provider not authenticated";

/// Role 2: listed users may add participants and their own clients, and
/// send.
const ROLE_MEMBER: u32 = 2;

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

fn unb64(value: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(value.as_str().expect("a base64url string"))
        .unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Percent-encodes a user URI for a path segment.
fn encode(uri: &[u8]) -> String {
    text(uri).replace(':', "%3A").replace('/', "%2F")
}

fn domain(name: &str) -> Domain {
    Domain::try_from(name.to_owned()).unwrap()
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

/// The DER of the first certificate in a PEM file.
fn der(path: &str) -> Vec<u8> {
    let text = String::from_utf8(read(path)).unwrap();
    let body: String = text
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    STANDARD.decode(body).unwrap()
}

/// An HTTP client trusting the test CA, presenting `identity` (a
/// certificate file and its key) if given.
fn client(identity: Option<(&str, &str)>) -> reqwest::Client {
    let ca = reqwest::Certificate::from_pem(&read(&format!("{TLS}/ca.pem"))).unwrap();
    let mut builder = reqwest::Client::builder().tls_certs_only([ca]);
    if let Some((cert, key)) = identity {
        let both = [read(cert), read(key)].concat();
        builder = builder.identity(reqwest::Identity::from_pem(&both).unwrap());
    }
    builder.build().unwrap()
}

/// GETs `url` over plain HTTP; the JSON body.
async fn get_json(url: &str) -> Value {
    let body = reqwest::Client::new()
        .get(url)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

/// POSTs `body` as JSON to `url` over plain HTTP; the status and the JSON
/// body (`null` if empty).
async fn post_json(url: &str, body: &Value) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(url)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.bytes().await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// A one-shot "it happened", awaited without losing a notification that
/// arrives between the check and the wait.
struct Done {
    done: AtomicBool,
    notify: tokio::sync::Notify,
}

impl Done {
    fn new() -> Self {
        Self {
            done: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn set(&self) {
        self.done.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register before the look: `notify_waiters` keeps no permit
            // for a `Notified` that is not enabled yet.
            let _ = notified.as_mut().enable();
            if self.is_done() {
                return;
            }
            notified.await;
        }
    }
}

type ExitOutcome = Result<ExitStatus, String>;

/// The child's exit, published by the thread that reaps it.
struct Exit {
    outcome: Mutex<Option<ExitOutcome>>,
    changed: tokio::sync::Notify,
}

impl Exit {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            changed: tokio::sync::Notify::new(),
        }
    }

    fn outcome(&self) -> Option<ExitOutcome> {
        self.outcome.lock().unwrap().clone()
    }

    async fn wait(&self) -> ExitOutcome {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // Register before the look, as in `Done::wait`.
            let _ = changed.as_mut().enable();
            if let Some(outcome) = self.outcome() {
                return outcome;
            }
            changed.await;
        }
    }
}

/// A `mimid` child and the thread that reaps it.
///
/// The reaper calls `Child::wait` as soon as the child is spawned, so an
/// early exit is both noticed and reaped: the 8.5-hour hang of bead
/// mimid-1wgh.177.1.42 was a wait on a child that had already exited and
/// nobody reaped or reported. `kill_and_reap` is the only way to end a
/// wait that has nothing else to end it, and it leaves no zombie.
struct ChildProcess {
    pid: u32,
    exit: Arc<Exit>,
    reaper: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl ChildProcess {
    /// Starts `command` with its stdout and stderr as pipes.
    fn spawn(command: &mut Command) -> (Self, ChildStdout, ChildStderr) {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        // The guard exists before any later step can fail.
        let child = Self::new(child);
        let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
            child.kill_and_reap();
            panic!("mimid's stdout and stderr are pipes");
        };
        (child, stdout, stderr)
    }

    fn new(mut child: Child) -> Self {
        let pid = child.id();
        let exit = Arc::new(Exit::new());
        let reaper = {
            let exit = Arc::clone(&exit);
            std::thread::spawn(move || {
                let outcome = child.wait().map_err(|error| error.to_string());
                *exit.outcome.lock().unwrap() = Some(outcome);
                exit.changed.notify_waiters();
            })
        };
        Self {
            pid,
            exit,
            reaper: Mutex::new(Some(reaper)),
        }
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn outcome(&self) -> Option<ExitOutcome> {
        self.exit.outcome()
    }

    async fn wait_exit(&self) -> ExitOutcome {
        self.exit.wait().await
    }

    /// Kills the child if its reaper has not collected it, and waits for
    /// the reaper. Idempotent, so a timeout's cleanup and the `Drop` that
    /// follows it do not race.
    fn kill_and_reap(&self) {
        let reaper = self.reaper.lock().unwrap().take();
        if !matches!(self.outcome(), Some(Ok(_)))
            && let Some(pid) = rustix::process::Pid::from_raw(self.pid as i32)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
        if let Some(reaper) = reaper {
            let _ = reaper.join();
        }
    }
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// Reads `mimid`'s JSON lines, then marks stdout ended.
fn read_json(
    stdout: ChildStdout,
    logs: Arc<Mutex<Vec<Value>>>,
    logged: Arc<tokio::sync::Notify>,
    done: Arc<Done>,
    error: Arc<Mutex<Option<String>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut failure = None;
        for line in std::io::BufReader::new(stdout).lines() {
            let line = match line {
                Ok(line) => line,
                Err(e) => {
                    failure = Some(format!("reading mimid's stdout: {e}"));
                    break;
                }
            };
            match serde_json::from_str(&line) {
                Ok(value) => {
                    logs.lock().unwrap().push(value);
                    logged.notify_waiters();
                }
                Err(e) => {
                    failure = Some(format!("not a JSON log line: {line}: {e}"));
                    break;
                }
            }
        }
        if let Some(failure) = failure {
            *error.lock().unwrap() = Some(failure);
        }
        done.set();
        logged.notify_waiters();
    })
}

/// Reads `mimid`'s stderr, then marks it ended.
fn read_stderr(
    stderr: ChildStderr,
    lines: Arc<Mutex<Vec<String>>>,
    done: Arc<Done>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr).lines() {
            match line {
                Ok(line) => lines.lock().unwrap().push(line),
                Err(_) => break,
            }
        }
        done.set();
    })
}

/// A running `mimid` and the JSON lines it has logged.
struct Mimid {
    child: ChildProcess,
    logs: Arc<Mutex<Vec<Value>>>,
    /// Notified as each log line is read, so a test waits for one
    /// instead of looking at the sink again every so often.
    logged: Arc<tokio::sync::Notify>,
    /// Plain stderr lines, for a failure's diagnostics.
    stderr: Arc<Mutex<Vec<String>>>,
    /// Why the JSON reader stopped, if it failed.
    reader_error: Arc<Mutex<Option<String>>>,
    /// Set when stdout ends: no ready line can follow.
    stdout_done: Arc<Done>,
    /// Set when stderr ends, so a diagnostic can wait for its last line.
    stderr_done: Arc<Done>,
    readers: Vec<std::thread::JoinHandle<()>>,
    domain: String,
    /// The local control listener's base URL.
    local: String,
    /// The protocol and local listeners' ports, held while the process
    /// runs.
    _ports: [Port; 2],
}

impl Drop for Mimid {
    fn drop(&mut self) {
        self.child.kill_and_reap();
        for reader in self.readers.drain(..) {
            if reader.is_finished() {
                let _ = reader.join();
            }
        }
    }
}

impl Mimid {
    /// Starts `mimid` for `domain` with `listen_port` and `base_url`, a
    /// database and a local listener in `dir`, and `tables` after the
    /// top-level keys; waits until its local listener answers.
    async fn start(
        dir: &Path,
        domain: &str,
        listen_port: Port,
        base_url: &str,
        tables: &str,
    ) -> Self {
        let local_port = free_port();
        let local = format!("127.0.0.1:{local_port}");
        let config = format!(
            "domain = \"{domain}\"\n\
             listen = \"127.0.0.1:{listen_port}\"\n\
             base_url = \"{base_url}\"\n\
             database = \"{database}\"\n\
             local_listen = \"{local}\"\n\
             \n{tables}",
            database = dir.join(format!("{domain}.sqlite")).display(),
        );
        let path = dir.join(format!("{domain}.toml"));
        std::fs::write(&path, config).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_mimid"));
        command
            .arg(&path)
            .env("RUST_LOG", "info,mimid_server::provider_auth=debug")
            .env("MIMID_LOG_FORMAT", "json");
        let (child, stdout, stderr) = ChildProcess::spawn(&mut command);
        let mimid = Self::watch(
            child,
            stdout,
            stderr,
            domain.to_owned(),
            format!("http://{local}/local/v1"),
            [listen_port, local_port],
        );
        // The binary logs its local listener's bind, so the first line
        // of that name says the socket is there to connect to. One
        // request then confirms it answers; a process that died says so
        // instead, because its reaper reports the exit.
        eprintln!("waiting for {domain}'s local listener");
        mimid.await_events("local control listener on", 1).await;
        let http = reqwest::Client::new();
        mimid
            .bounded(
                "the local control listener's answer",
                http.get(format!("{}/users", mimid.local)).send(),
            )
            .await
            .unwrap_or_else(|e| panic!("{domain}'s local listener answers: {e}"));
        // The local listener is bound first, the protocol listener after
        // other startup work (`main.rs`), so the local one answering says
        // nothing of the other (bead mimid-fchx). Its log line comes
        // right after its bind.
        assert!(
            !mimid.await_events("mimid listening", 1).await.is_empty(),
            "{domain}: the protocol listener did not start"
        );
        mimid
    }

    /// A `Mimid` watching `child`'s piped output: the child of
    /// [`Mimid::start`], or a harness self-check's.
    fn watch(
        child: ChildProcess,
        stdout: ChildStdout,
        stderr: ChildStderr,
        domain: String,
        local: String,
        ports: [Port; 2],
    ) -> Self {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let logged = Arc::new(tokio::sync::Notify::new());
        let stderr_lines = Arc::new(Mutex::new(Vec::new()));
        let reader_error = Arc::new(Mutex::new(None));
        let stdout_done = Arc::new(Done::new());
        let stderr_done = Arc::new(Done::new());
        let readers = vec![
            read_json(
                stdout,
                Arc::clone(&logs),
                Arc::clone(&logged),
                Arc::clone(&stdout_done),
                Arc::clone(&reader_error),
            ),
            read_stderr(stderr, Arc::clone(&stderr_lines), Arc::clone(&stderr_done)),
        ];
        Self {
            child,
            logs,
            logged,
            stderr: stderr_lines,
            reader_error,
            stdout_done,
            stderr_done,
            readers,
            domain,
            local,
            _ports: ports,
        }
    }

    /// The fields of every logged event with `message`.
    fn events(&self, message: &str) -> Vec<Value> {
        self.logs
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line["message"] == message)
            .map(|line| line["fields"].clone())
            .collect()
    }

    /// Waits until `count` events with `message` are logged; their
    /// fields. See [`Mimid::await_events_within`].
    async fn await_events(&self, message: &str, count: usize) -> Vec<Value> {
        self.await_events_within(message, count, START_WAIT).await
    }

    /// [`Mimid::await_events`], bounded by `bound`.
    ///
    /// The log reader notifies as each line arrives, and the child's
    /// reaper notifies when it exits. The wait is registered before the
    /// look (a `Notified` is enabled first, since `notify_waiters` keeps
    /// no permit), so a line or exit between the two is not missed. It
    /// ends on the line, on the child's exit, on the end of stdout, or on
    /// `bound`; each path names what was being waited for and kills and
    /// reaps the child if it is still there.
    async fn await_events_within(
        &self,
        message: &str,
        count: usize,
        bound: Duration,
    ) -> Vec<Value> {
        let wait = async {
            loop {
                let logged = self.logged.notified();
                tokio::pin!(logged);
                // Register before the look, as in `Done::wait`.
                let _ = logged.as_mut().enable();
                let exited = self.child.wait_exit();
                let stdout_done = self.stdout_done.wait();
                let events = self.events(message);
                if events.len() >= count {
                    return events;
                }
                let error = self.reader_error.lock().unwrap().clone();
                if let Some(error) = error {
                    self.reader_failure(error).await;
                }
                if let Some(outcome) = self.child.outcome() {
                    self.exit_failure(&format!("{count} x {message:?}"), outcome)
                        .await;
                }
                if self.stdout_done.is_done() {
                    self.output_ended_failure(&format!("{count} x {message:?}"))
                        .await;
                }
                eprintln!(
                    "waiting for {count} {message:?} events, have {}",
                    events.len()
                );
                tokio::select! {
                    () = logged => {}
                    _outcome = exited => {}
                    () = stdout_done => {}
                }
            }
        };
        match Self::within(wait, bound).await {
            Some(events) => events,
            None => {
                self.timeout_failure(&format!("{count} x {message:?}"), bound)
                    .await
            }
        }
    }

    /// `future`, bounded: its value, or a failure naming `what` if the
    /// child exits or [`START_WAIT`] passes first.
    async fn bounded<T>(&self, what: &str, future: impl Future<Output = T>) -> T {
        let wait = async {
            tokio::select! {
                value = future => value,
                outcome = self.child.wait_exit() => {
                    self.exit_failure(what, outcome).await
                }
            }
        };
        match Self::within(wait, START_WAIT).await {
            Some(value) => value,
            None => self.timeout_failure(what, START_WAIT).await,
        }
    }

    /// A wait on a child, bounded. The `clock is the event:` comment is
    /// here, on the only timer a wait on the child uses.
    async fn within<T>(wait: impl Future<Output = T>, bound: Duration) -> Option<T> {
        // clock is the event: a live child that never produces the line
        // or the answer has no event that ends the wait, so only the
        // bound can.
        tokio::time::timeout_at((Instant::now() + bound).into(), wait)
            .await
            .ok()
    }

    /// Waits for the readers to take the last lines from the pipes.
    async fn drain_readers(&self) {
        let both = async {
            self.stdout_done.wait().await;
            self.stderr_done.wait().await;
        };
        let _ = Self::within(both, DRAIN).await;
    }

    /// The stdout and stderr collected so far.
    fn diagnostics(&self) -> String {
        let stdout = self
            .logs
            .lock()
            .unwrap()
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let stderr = self.stderr.lock().unwrap().join("\n");
        format!("stdout:\n{stdout}\nstderr:\n{stderr}")
    }

    async fn exit_failure(&self, what: &str, outcome: ExitOutcome) -> ! {
        self.child.kill_and_reap();
        self.drain_readers().await;
        match outcome {
            Ok(status) => panic!(
                "{}: mimid exited ({status}) while waiting for {what}\n{}",
                self.domain,
                self.diagnostics()
            ),
            Err(error) => panic!(
                "{}: waiting for mimid failed: {error} while waiting for {what}\n{}",
                self.domain,
                self.diagnostics()
            ),
        }
    }

    async fn reader_failure(&self, error: String) -> ! {
        self.child.kill_and_reap();
        self.drain_readers().await;
        panic!(
            "{}: the log reader failed: {error}\n{}",
            self.domain,
            self.diagnostics()
        )
    }

    async fn output_ended_failure(&self, what: &str) -> ! {
        // stdout ends as the process exits, but the reaper may not have
        // collected the status yet. Give it a moment so the failure says
        // why the child exited rather than only that its output ended.
        if let Some(outcome) = Self::within(self.child.wait_exit(), DRAIN).await {
            self.exit_failure(what, outcome).await;
        }
        self.child.kill_and_reap();
        self.drain_readers().await;
        panic!(
            "{}: mimid's stdout ended before {what}\n{}",
            self.domain,
            self.diagnostics()
        )
    }

    async fn timeout_failure(&self, what: &str, bound: Duration) -> ! {
        self.child.kill_and_reap();
        self.drain_readers().await;
        panic!(
            "{}: no {what} within {bound:?}\n{}",
            self.domain,
            self.diagnostics()
        )
    }

    /// The consent rows this server received from `from`.
    async fn consent_from(&self, from: &str) -> Vec<Value> {
        let rows = get_json(&format!("{}/consent", self.local)).await;
        rows["consent"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["from"] == from)
            .map(|row| {
                json!({
                    "requester": row["requester"],
                    "target": row["target"],
                    "decision": row["decision"],
                })
            })
            .collect()
    }

    /// The hub's external sender key.
    async fn hub_key(&self) -> [u8; 32] {
        let sender = get_json(&format!("{}/hub-sender", self.local)).await;
        unb64(&sender["signatureKey"]).try_into().unwrap()
    }

    /// The epoch of a room hosted here.
    async fn epoch(&self, room_id: &str) -> u64 {
        let room = get_json(&format!(
            "{}/rooms/{}",
            self.local,
            encode(room_id.as_bytes())
        ))
        .await;
        room["epoch"].as_u64().unwrap()
    }
}

/// Gives alice@a.example an account and a KeyPackage, so a.example knows
/// her (decision mimid-1wgh.7.36).
async fn publish_alice(a: &Mimid, a_base: &str) {
    let alice = Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    Agent::open(a, a_base, ALICE).await.publish(&alice).await;
}

/// Unpadded lowercase RFC 4648 §6 base32.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The (endpoint, mechanism, key id) of each authentication of `peer`
/// that `mimid` logged.
fn authentications(mimid: &Mimid, peer: &str) -> BTreeSet<(String, String, String)> {
    mimid
        .events(AUTHENTICATED)
        .iter()
        .filter(|fields| fields["peer"] == peer)
        .map(|fields| {
            (
                fields["endpoint"].as_str().unwrap().to_owned(),
                fields["mechanism"].as_str().unwrap().to_owned(),
                fields["key_id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// What a live stream connection runs over: TCP, or TLS on TCP.
trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

type Socket = tokio_tungstenite::WebSocketStream<Box<dyn Io>>;

/// One account at one binary, as its agent reaches it: the live stream
/// at `/mimid/live` on the binary's `listen` address (HTTPS when the
/// binary terminates TLS), with no client certificate, subscribed from
/// the start; and the FanoutMessages delivered so far and not yet read.
struct Agent {
    socket: Socket,
    next_id: u64,
    queue: VecDeque<FanoutMessage>,
}

/// Connects to `base_url`'s live stream: TLS trusting the test CA for an
/// `https` base, plain TCP for an `http` one.
async fn connect_live(base_url: &str) -> Socket {
    use tokio_rustls::rustls;

    let (tls, authority) = match base_url.split_once("://") {
        Some(("https", authority)) => (true, authority),
        Some(("http", authority)) => (false, authority),
        _ => panic!("not an http or https base: {base_url}"),
    };
    let tcp = tokio::net::TcpStream::connect(authority).await.unwrap();
    let io: Box<dyn Io> = if tls {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(der(&format!(
                "{TLS}/ca.pem"
            ))))
            .unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let host = authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host);
        let name = rustls::pki_types::ServerName::try_from(host.to_owned()).unwrap();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .unwrap();
        Box::new(stream)
    } else {
        Box::new(tcp)
    };
    let scheme = if tls { "wss" } else { "ws" };
    let url = format!("{scheme}://{authority}{}", mimid_live::PATH);
    tokio_tungstenite::client_async(url, io).await.unwrap().0
}

impl Agent {
    /// A new account for `user` at `mimid`, whose protocol listener is at
    /// `base_url`, with a bearer token from the local listener; its
    /// stream is open and subscribed.
    async fn open(mimid: &Mimid, base_url: &str, user: &[u8]) -> Self {
        let (status, created) = post_json(
            &format!("{}/users", mimid.local),
            &json!({"user": text(user)}),
        )
        .await;
        assert_eq!(status, 201, "{created}");
        let (status, token) = post_json(
            &format!("{}/users/{}/tokens", mimid.local, encode(user)),
            &Value::Null,
        )
        .await;
        assert_eq!(status, 201, "{token}");
        let mut agent = Self {
            socket: connect_live(base_url).await,
            next_id: 1,
            queue: VecDeque::new(),
        };
        let hello = mimid_live::ClientMessage::Hello(mimid_live::ClientHello {
            versions: vec![mimid_live::VERSION],
            token: token["token"].as_str().unwrap().to_owned(),
            keepalive: None,
            extra: Vec::new(),
        });
        agent.write(&hello).await;
        match agent.read(None).await {
            mimid_live::ProviderMessage::Hello(hello) => assert_eq!(hello.user_uri, text(user)),
            other => panic!("no ProviderHello: {other:?}"),
        }
        agent
            .ok(mimid_live::Op::Subscribe {
                since: None,
                after: None,
                from_now: None,
            })
            .await;
        agent
    }

    async fn write(&mut self, message: &mimid_live::ClientMessage) {
        self.socket
            .send(tokio_tungstenite::tungstenite::Message::Binary(
                message.encode().into(),
            ))
            .await
            .unwrap();
    }

    /// The next message, an `Ack` decoded as `kind`. A `Deliver`'s
    /// FanoutMessages are queued as they pass.
    async fn read(&mut self, kind: Option<mimid_live::OpKind>) -> mimid_live::ProviderMessage {
        use tokio_tungstenite::tungstenite::Message;
        loop {
            match self.socket.next().await {
                Some(Ok(Message::Binary(bytes))) => {
                    let message = mimid_live::ProviderMessage::decode(&bytes, |_| kind).unwrap();
                    if let mimid_live::ProviderMessage::Deliver(deliver) = &message {
                        self.queue.extend(
                            FanoutMessage::decode_all(&deliver.fanout)
                                .expect("a FanoutMessage body"),
                        );
                    }
                    return message;
                }
                Some(Ok(_)) => {}
                other => panic!("the stream ended: {other:?}"),
            }
        }
    }

    /// Runs `op`: its `Ack`'s result, or the `Error`.
    #[allow(
        clippy::result_large_err,
        reason = "a test's one refusal, read at once"
    )]
    async fn call(
        &mut self,
        op: mimid_live::Op,
    ) -> Result<mimid_live::AckResult, mimid_live::ErrorMessage> {
        let id = self.next_id;
        self.next_id += 1;
        let kind = op.kind();
        self.write(&mimid_live::ClientMessage::Request(mimid_live::Request {
            v: mimid_live::VERSION,
            id,
            op,
            extra: Vec::new(),
        }))
        .await;
        loop {
            match self.read(Some(kind)).await {
                mimid_live::ProviderMessage::Ack(ack) if ack.id == id => return Ok(ack.result),
                mimid_live::ProviderMessage::Error(error) if error.id == Some(id) => {
                    return Err(error);
                }
                mimid_live::ProviderMessage::Error(error) => panic!("{error:?}"),
                _ => {}
            }
        }
    }

    async fn ok(&mut self, op: mimid_live::Op) -> mimid_live::AckResult {
        let kind = op.kind();
        match self.call(op).await {
            Ok(result) => result,
            Err(error) => panic!("{kind:?} failed: {error:?}"),
        }
    }

    async fn publish(&mut self, identity: &Identity) -> Vec<u8> {
        let key_package = identity.key_package(KeyPackageKind::OneTime).unwrap();
        self.ok(mimid_live::Op::PublishKeyPackage {
            key_package: key_package.clone(),
            last_resort: None,
        })
        .await;
        key_package
    }

    /// `CreateConsent` granting `requester`: `Ok` once the record is
    /// made, or the `Error`'s code.
    async fn grant(&mut self, requester: &[u8], target: &[u8]) -> Result<(), String> {
        self.call(mimid_live::Op::CreateConsent {
            requester_uri: text(requester).to_owned(),
            target_uri: text(target).to_owned(),
            room: None,
            requested: None,
            decision: Some("grant".to_owned()),
        })
        .await
        .map(drop)
        .map_err(|error| error.code)
    }

    async fn update(&mut self, room_id: &str, request: &[u8]) {
        match self
            .ok(mimid_live::Op::Update {
                room: room_id.to_owned(),
                request: request.to_vec(),
            })
            .await
        {
            mimid_live::AckResult::Update { .. } => {}
            other => panic!("{other:?}"),
        }
    }

    async fn send(&mut self, room_id: &str, message: &[u8]) {
        match self
            .ok(mimid_live::Op::Send {
                room: room_id.to_owned(),
                message: message.to_vec(),
                silent: None,
            })
            .await
        {
            mimid_live::AckResult::Send { .. } => {}
            other => panic!("{other:?}"),
        }
    }

    /// The next FanoutMessage stored for this account: one queued, or
    /// the next the subscription delivers.
    ///
    /// The socket is the event. [`WAIT`] stays as a liveness backstop
    /// and is not a latency measurement: crossing it means the delivery
    /// never came rather than that the machine was slow. Without it a
    /// fanout that is never stored would hang the test instead of naming
    /// what did not arrive.
    async fn next(&mut self) -> FanoutMessage {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(message) = self.queue.pop_front() {
                return message;
            }
            if tokio::time::timeout_at(deadline.into(), self.read(None))
                .await
                .is_err()
            {
                panic!("no fanout was delivered within {WAIT:?}")
            }
        }
    }
}

/// `ParticipantListData` listing `users` with [`ROLE_MEMBER`].
fn participants(users: &[&[u8]]) -> Vec<u8> {
    ParticipantListData {
        participants: users
            .iter()
            .map(|user| UserRolePair {
                user: user.to_vec(),
                role_index: ROLE_MEMBER,
            })
            .collect(),
    }
    .tls_serialize_detached()
    .unwrap()
}

/// Role 1 banned; role 2 may add participants (0 -> 2) and its own
/// clients, and send.
fn roles_list() -> Vec<u8> {
    let role = |role_index, role_name: &str, role_capabilities, authorized_role_changes| Role {
        role_index,
        role_name: role_name.to_owned(),
        role_description: String::new(),
        role_capabilities,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes,
    };
    RoleData {
        roles: vec![
            role(1, "banned", vec![], vec![]),
            role(
                ROLE_MEMBER,
                "member",
                vec![
                    Capability::CAN_ADD_PARTICIPANT,
                    Capability::CAN_ADD_OWN_CLIENT,
                    Capability::CAN_SEND_MESSAGE,
                ],
                vec![SingleSourceRoleChangeTargets {
                    from_role_index: 0,
                    target_role_indexes: vec![ROLE_MEMBER],
                }],
            ),
        ],
    }
    .tls_serialize_detached()
    .unwrap()
}

fn components(hub_key: &[u8; 32]) -> Vec<(u16, Vec<u8>)> {
    let mut components = vec![
        (APP_COMPONENTS, ROOM_APP_COMPONENTS.to_vec()),
        (SAFE_AAD, FRANK_AAD_ONLY.to_vec()),
        (FRANKING_AGENT, franking_agent(hub_key, HUB_IDENTITY)),
        (PARTICIPANT_LIST, participants(&[ALICE])),
        (ROLES_LIST, roles_list()),
        (BASE_ROOM_POLICY, base_room_policy()),
    ];
    components.sort_by_key(|(component_id, _)| *component_id);
    components
}

type Applied = Result<Option<Vec<u8>>, ErrorSource>;

fn alice_and_bob(component_id: u16, _current: Option<&[u8]>, op: ComponentOp<'_>) -> Applied {
    match (component_id, op) {
        (PARTICIPANT_LIST, ComponentOp::Update(_)) => Ok(Some(participants(&[ALICE, BOB]))),
        _ => Err("unexpected AppDataUpdate".into()),
    }
}

fn add_bob() -> AppDataUpdate {
    AppDataUpdate::Update {
        component_id: PARTICIPANT_LIST,
        update: ParticipantListUpdate {
            changed_role_participants: vec![],
            removed_indices: vec![],
            added_participants: vec![UserRolePair {
                user: BOB.to_vec(),
                role_index: ROLE_MEMBER,
            }],
        }
        .tls_serialize_detached()
        .unwrap(),
    }
}

/// `identity` encrypts `data` with a `frank_aad` item over it.
fn franked(identity: &Identity, member: &mut Member, data: &[u8]) -> Vec<u8> {
    let salt = mimi_mls::label::random_array::<16>().unwrap();
    let tag = franking_tag(&salt, data);
    member
        .send(identity, data, &[(FRANK_AAD, tag.to_vec())])
        .unwrap()
}

fn mls_bytes(message: &FanoutMessage) -> &[u8] {
    match &message.event {
        FanoutEvent::Commit { message, .. }
        | FanoutEvent::Proposal { message, .. }
        | FanoutEvent::Application { message, .. } => message.as_bytes(),
        FanoutEvent::Welcome { .. } => panic!("a Welcome is not processed"),
    }
}

fn assert_decrypts(identity: &Identity, member: &mut Member, message: &FanoutMessage, data: &[u8]) {
    match member
        .process(identity, mls_bytes(message), no_components)
        .unwrap()
    {
        Incoming::Application { data: got, .. } => assert_eq!(got, data),
        other => panic!("not an application message: {other:?}"),
    }
}

/// The `[tls]`, `[peer_tls]` and `[provider_auth]` tables of a server that
/// terminates TLS with the test server certificate, presents
/// `identity` (certificate, key) to `to`, trusts the test CA for peers'
/// server certificates, and enforces with only PKIX on, anchored as
/// `anchors` says.
///
/// `to` is there because since bead mimid-75nk.14 a client certificate
/// goes only to the peers that ask for it: `[peer_tls.identity]` alone
/// is presented to nobody. These tests are the mTLS tests, so their one
/// peer asks.
fn mtls_tables(identity: (&str, &str), to: &str, anchors: &str) -> String {
    format!(
        "[tls]\n\
         cert = \"{TLS}/server.pem\"\n\
         key = \"{TLS}/server.key\"\n\
         \n\
         [peer_tls]\n\
         roots = [\"{TLS}/ca.pem\"]\n\
         \n\
         [peer_tls.identity]\n\
         cert = \"{}\"\n\
         key = \"{}\"\n\
         \n\
         [peer_tls.peers.\"{to}\"]\n\
         client_certificate = true\n\
         \n\
         [provider_auth]\n\
         mode = \"enforce\"\n\
         dns_keys = false\n\
         dane = false\n\
         {anchors}",
        identity.0, identity.1,
    )
}

/// Both halves, both directions, PKIX: each binary presents its client
/// certificate on every request it sends, and authenticates the other's
/// on every request it receives.
#[tokio::test]
async fn pkix_mtls_both_directions_between_two_binaries() {
    let dir = tempfile::tempdir().unwrap();
    let (a_port, b_port) = (free_port(), free_port());
    let a_base = format!("https://127.0.0.1:{a_port}");
    let b_base = format!("https://127.0.0.1:{b_port}");
    // a.example trusts the test CA for b.example only; b.example trusts it
    // for every peer.
    let a = Mimid::start(
        dir.path(),
        "a.example",
        a_port,
        &a_base,
        &format!(
            "[peers]\n\"b.example\" = \"{b_base}\"\n\n{}\n\
             [provider_auth.peers.\"b.example\"]\n\
             pkix_anchors = [\"{TLS}/ca.pem\"]\n",
            mtls_tables(
                (&format!("{TLS}/client.pem"), &format!("{TLS}/client.key")),
                "b.example",
                ""
            ),
        ),
    )
    .await;
    let b = Mimid::start(
        dir.path(),
        "b.example",
        b_port,
        &b_base,
        &format!(
            "[peers]\n\"a.example\" = \"{a_base}\"\n\n{}",
            mtls_tables(
                (
                    &format!("{MTLS}/b-client.pem"),
                    &format!("{MTLS}/b-client.key")
                ),
                "a.example",
                &format!("pkix_anchors = [\"{TLS}/ca.pem\"]\n"),
            ),
        ),
    )
    .await;

    // Accounts and KeyPackages; bob's consent for alice goes b -> a
    // (updateConsent).
    let mut alice_agent = Agent::open(&a, &a_base, ALICE).await;
    let mut bob_agent = Agent::open(&b, &b_base, BOB).await;
    let alice = Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let bob = Identity::generate(BOB, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    alice_agent.publish(&alice).await;
    let bob_key_package = bob_agent.publish(&bob).await;
    bob_agent.grant(ALICE, BOB).await.unwrap();
    assert_eq!(
        a.consent_from("b.example").await,
        [json!({"requester": text(ALICE), "target": text(BOB), "decision": "grant"})]
    );

    // Epoch 1: alice's room, hosted at a.
    let hub_key = a.hub_key().await;
    let room_id = format!(
        "mimi://a.example/r/{}",
        base32(&mimi_mls::label::random_array::<16>().unwrap())
    );
    let senders = [ExternalSender {
        signature_key: hub_key.to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let group_id = mimi_mls::label::random_array::<16>().unwrap();
    let mut alice_group =
        Member::create(&alice, &group_id, &senders, &components(&hub_key)).unwrap();
    let bundle = alice_group
        .commit(&alice, &[], &[], &[], no_components)
        .unwrap();
    alice_group.merge_pending_commit(&alice).unwrap();
    let created = alice_agent
        .ok(mimid_live::Op::CreateRoom {
            room: room_id.clone(),
            group_info: bundle.group_info.clone(),
            ratchet_tree: alice_group.ratchet_tree().unwrap(),
        })
        .await;
    assert!(
        matches!(created, mimid_live::AckResult::CreateRoom { .. }),
        "{created:?}"
    );

    // a -> b keyMaterial: the KeyPackage served is the one bob published.
    let request = key_packages::request(&Ask {
        requesting_user: text(ALICE),
        credential_identity: text(ALICE),
        target_user: text(BOB),
        room_id: &room_id,
        required_capabilities: NO_REQUIREMENTS,
    });
    let material = match alice_agent
        .ok(mimid_live::Op::FetchKeyMaterial {
            room: room_id.clone(),
            request,
        })
        .await
    {
        mimid_live::AckResult::FetchKeyMaterial { response } => {
            <mimi_protocol::KeyMaterialResponse as mimi_mls::tls_codec::Deserialize>::tls_deserialize_exact(&response[..])
                .unwrap()
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(
        material.user_status,
        mimi_protocol::KeyMaterialUserCode::Success
    );
    let mimi_protocol::ClientKeyMaterial::Success { key_package, .. } = &material.clients[0] else {
        panic!("{:?}", material.clients[0]);
    };
    assert_eq!(
        key_package.tls_serialize_detached().unwrap(),
        bob_key_package
    );

    // Epoch 2: the Add; a -> b notify carries bob's Welcome.
    let bundle = alice_group
        .commit(
            &alice,
            &[&bob_key_package],
            &[],
            &[add_bob()],
            alice_and_bob,
        )
        .unwrap();
    alice_group.merge_pending_commit(&alice).unwrap();
    alice_agent
        .update(
            &room_id,
            &update::commit_request(
                &bundle.commit,
                bundle.welcome.as_deref(),
                &bundle.group_info,
                &alice_group.ratchet_tree().unwrap(),
            ),
        )
        .await;
    alice_agent.next().await;
    let message = bob_agent.next().await;
    let FanoutEvent::Welcome {
        message: welcome,
        ratchet_tree_option,
    } = &message.event
    else {
        panic!("bob's first Message is not his Welcome: {message:?}");
    };
    let mut bob_group = Member::join_welcome(
        &bob,
        welcome.as_bytes(),
        Some(ratchet_tree_option.ratchet_tree().unwrap()),
    )
    .unwrap()
    .member;
    assert_eq!(a.epoch(&room_id).await, 2);
    assert_eq!(bob_group.epoch(), 2);

    // a -> b notify of alice's message; b -> a submitMessage of bob's.
    let hello = b"hello bob, over mTLS";
    let sent = franked(&alice, &mut alice_group, hello);
    alice_agent.send(&room_id, &sent).await;
    alice_agent.next().await;
    assert_decrypts(&bob, &mut bob_group, &bob_agent.next().await, hello);
    let reply = b"hi alice, from b over mTLS";
    let sent = franked(&bob, &mut bob_group, reply);
    bob_agent.send(&room_id, &sent).await;
    bob_agent.next().await;
    assert_decrypts(&alice, &mut alice_group, &alice_agent.next().await, reply);

    // b -> a groupInfo, relayed for bob.
    let requester = group_info::Requester::new(BOB);
    let fetched = bob_agent
        .ok(mimid_live::Op::FetchGroupInfo {
            room: room_id.clone(),
            request: requester.request(None),
        })
        .await;
    assert!(
        matches!(&fetched, mimid_live::AckResult::FetchGroupInfo { status, .. } if status == "success"),
        "{fetched:?}"
    );

    // Epoch 3: b -> a update, bob's empty Commit.
    let bundle = bob_group
        .commit(&bob, &[], &[], &[], no_components)
        .unwrap();
    bob_group.merge_pending_commit(&bob).unwrap();
    bob_agent
        .update(
            &room_id,
            &update::commit_request(
                &bundle.commit,
                None,
                &bundle.group_info,
                &bob_group.ratchet_tree().unwrap(),
            ),
        )
        .await;
    let commit = alice_agent.next().await;
    match alice_group
        .process(&alice, mls_bytes(&commit), no_components)
        .unwrap()
    {
        Incoming::Commit(_) => {}
        other => panic!("not a Commit: {other:?}"),
    }
    assert_eq!(a.epoch(&room_id).await, 3);
    assert_eq!(
        alice_group.epoch_authenticator(),
        bob_group.epoch_authenticator()
    );

    // Every request was authenticated by PKIX with the other's
    // certificate, and none was refused.
    let pkix =
        |endpoint: &str, key_id: &str| (endpoint.to_owned(), "pkix".to_owned(), key_id.to_owned());
    a.await_events(AUTHENTICATED, 4).await;
    assert_eq!(
        authentications(&a, "b.example"),
        BTreeSet::from([
            pkix("updateConsent", B_KEY_ID),
            pkix("submitMessage", B_KEY_ID),
            pkix("groupInfo", B_KEY_ID),
            pkix("update", B_KEY_ID),
        ])
    );
    assert_eq!(
        authentications(&b, "a.example"),
        BTreeSet::from([pkix("keyMaterial", A_KEY_ID), pkix("notify", A_KEY_ID)])
    );
    assert!(a.events(REFUSED).is_empty(), "{:?}", a.events(REFUSED));
    assert!(b.events(REFUSED).is_empty(), "{:?}", b.events(REFUSED));
}

/// A requestConsent body: bob asks alice (protocol-07 §5.7).
fn bob_asks_alice() -> Vec<u8> {
    ConsentEntry {
        consent_operation: ConsentOperation::Request,
        requester_uri: IdentifierUri::new(text(BOB)).unwrap(),
        target_uri: IdentifierUri::new(text(ALICE)).unwrap(),
        room_id: None,
        client_key_packages: Vec::new(),
        consent_extensions: AppDataDictionary::new(&[]).unwrap(),
    }
    .tls_serialize_detached()
    .unwrap()
}

/// POSTs bob's requestConsent to `base` as `mimi@b.example` with
/// `client`; the status, the `Accept-Signature` field and the problem
/// type.
async fn ask(
    client: &reqwest::Client,
    base: &str,
    extra: Option<(&str, String)>,
) -> (u16, Option<String>, String) {
    let mut request = client
        .post(format!("{base}/v1/requestConsent/a.example"))
        .header("From", "mimi@b.example")
        .header("Content-Type", "application/mimi-protocol")
        .body(bob_asks_alice());
    if let Some((name, value)) = extra {
        request = request.header(name, value);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let accept = response
        .headers()
        .get("accept-signature")
        .map(|v| v.to_str().unwrap().to_owned());
    let body = response.bytes().await.unwrap();
    let kind = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v["type"].as_str().map(str::to_owned))
        .unwrap_or_default();
    (status, accept, kind)
}

/// The reasons of a.example's refusals of `requestConsent` from b.example,
/// in order.
async fn refusal_reasons(a: &Mimid, count: usize) -> Vec<String> {
    a.await_events(REFUSED, count)
        .await
        .iter()
        .map(|fields| {
            assert_eq!(fields["peer"], "b.example");
            assert_eq!(fields["endpoint"], "requestConsent");
            assert_eq!(fields["status"], 403);
            fields["reason"].as_str().unwrap().to_owned()
        })
        .collect()
}

/// a.example, terminating TLS and enforcing PKIX for b.example, refuses
/// b.example's request without a certificate, with a.example's, with one
/// from an unknown CA and with an expired one, and accepts it with
/// b.example's.
#[tokio::test]
async fn pkix_refuses_missing_wrong_domain_untrusted_and_expired_certificates() {
    let dir = tempfile::tempdir().unwrap();
    let a_port = free_port();
    let a_base = format!("https://127.0.0.1:{a_port}");
    let a = Mimid::start(
        dir.path(),
        "a.example",
        a_port,
        &a_base,
        &format!(
            "[peers]\n\"b.example\" = \"https://127.0.0.1:9\"\n\n{}\n\
             [provider_auth.peers.\"b.example\"]\n\
             pkix_anchors = [\"{TLS}/ca.pem\"]\n",
            mtls_tables(
                (&format!("{TLS}/client.pem"), &format!("{TLS}/client.key")),
                "b.example",
                ""
            ),
        ),
    )
    .await;
    publish_alice(&a, &a_base).await;

    let a_cert = (format!("{TLS}/client.pem"), format!("{TLS}/client.key"));
    let refused = [
        client(None),
        client(Some((&a_cert.0, &a_cert.1))),
        client(Some((
            &format!("{MTLS}/b-untrusted.pem"),
            &format!("{MTLS}/b-untrusted.key"),
        ))),
        client(Some((
            &format!("{MTLS}/b-expired.pem"),
            &format!("{MTLS}/b-expired.key"),
        ))),
    ];
    for (i, http) in refused.iter().enumerate() {
        let (status, accept, kind) = ask(http, &a_base, None).await;
        assert_eq!(status, 403, "case {i}");
        assert_eq!(
            accept.as_deref(),
            Some(provider_auth::ACCEPT_SIGNATURE),
            "case {i}"
        );
        assert!(
            kind.ends_with("provider-authentication"),
            "case {i}: {kind}"
        );
    }
    let reasons = refusal_reasons(&a, 4).await;
    // The path errors are webpki's, mapped to MIMI's reasons (RFC 5280 §6.1).
    // Their source detail follows the reason, so assert the stable prefix:
    // the last one also carries the certificate's expiry time.
    assert_eq!(
        reasons[..2],
        [
            "no credentials",
            "certificate refused: no dNSName for the domain"
        ]
    );
    assert!(
        reasons[2].starts_with("certificate path refused: no path to a trusted anchor"),
        "{:?}",
        reasons
    );
    assert!(
        reasons[3]
            .starts_with("certificate path refused: validity period check failed at chain index 0"),
        "{:?}",
        reasons
    );
    assert!(a.consent_from("b.example").await.is_empty());

    let b_cert = client(Some((
        &format!("{MTLS}/b-client.pem"),
        &format!("{MTLS}/b-client.key"),
    )));
    assert_eq!(ask(&b_cert, &a_base, None).await.0, 202);
    assert_eq!(
        a.consent_from("b.example").await,
        [json!({"requester": text(BOB), "target": text(ALICE), "decision": null})]
    );
    a.await_events(AUTHENTICATED, 1).await;
    assert_eq!(
        authentications(&a, "b.example"),
        BTreeSet::from([(
            "requestConsent".to_owned(),
            "pkix".to_owned(),
            B_KEY_ID.to_owned()
        )])
    );
}

/// The proxy of the trusted-proxy test: terminates TLS with the test
/// server certificate, asking for a client certificate, and forwards each
/// request to `upstream` from 127.0.0.2 with the leaf in `X-Client-Cert`,
/// as Caddy's `header_up X-Client-Cert
/// {http.request.tls.client.certificate_der_base64}` does. A header of
/// that name from the client is dropped.
#[derive(Clone)]
struct Proxy {
    http: reqwest::Client,
    upstream: String,
}

async fn forward(
    State(proxy): State<Proxy>,
    certificate: Option<Extension<ClientCertificate>>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 1 << 24).await.unwrap();
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let mut outbound = proxy
        .http
        .request(parts.method, format!("{}{path}", proxy.upstream));
    for (name, value) in &parts.headers {
        if !matches!(
            name.as_str(),
            "x-client-cert" | "host" | "content-length" | "connection" | "transfer-encoding"
        ) {
            outbound = outbound.header(name, value);
        }
    }
    if let Some(Extension(certificate)) = certificate {
        outbound = outbound.header("x-client-cert", STANDARD.encode(&certificate.chain[0]));
    }
    let response = outbound.body(body).send().await.unwrap();
    let mut builder = Response::builder().status(response.status());
    for (name, value) in response.headers() {
        if !matches!(
            name.as_str(),
            "content-length" | "connection" | "transfer-encoding"
        ) {
            builder = builder.header(name, value);
        }
    }
    builder
        .body(Body::from(response.bytes().await.unwrap()))
        .unwrap()
}

/// Serves `app` over TLS with the test server certificate on a loopback
/// port; its base URL.
async fn serve_tls(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let config = tls::server_config(&TlsConfig {
        cert: format!("{TLS}/server.pem").into(),
        key: format!("{TLS}/server.key").into(),
    })
    .unwrap();
    tokio::spawn(tls::serve(listener, config, app, std::future::pending()));
    base
}

/// a.example serves plain HTTP behind a TLS-terminating proxy at
/// 127.0.0.2 (`[trusted_proxy]`) and authenticates b.example's binary by
/// the certificate the proxy forwards. The header is honored from the
/// proxy's address only.
#[tokio::test]
async fn pkix_through_a_trusted_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let a_port = free_port();
    let a_upstream = format!("http://127.0.0.1:{a_port}");
    let proxy = Proxy {
        http: reqwest::Client::builder()
            .local_address(std::net::IpAddr::from([127, 0, 0, 2]))
            .build()
            .unwrap(),
        upstream: a_upstream.clone(),
    };
    let a_base = serve_tls(Router::new().fallback(forward).with_state(proxy)).await;
    let a = Mimid::start(
        dir.path(),
        "a.example",
        a_port,
        &a_base,
        &format!(
            "[peers]\n\"b.example\" = \"https://127.0.0.1:9\"\n\n\
             [trusted_proxy]\n\
             addresses = [\"127.0.0.2\"]\n\
             header = \"X-Client-Cert\"\n\
             \n\
             [provider_auth]\n\
             mode = \"enforce\"\n\
             dns_keys = false\n\
             dane = false\n\
             \n\
             [provider_auth.peers.\"b.example\"]\n\
             pkix_anchors = [\"{TLS}/ca.pem\"]\n"
        ),
    )
    .await;
    // Alice's agent reaches a.example directly: this test's proxy
    // forwards plain requests through reqwest and cannot carry a
    // WebSocket upgrade, and the agent's path is not what it tests.
    publish_alice(&a, &a_upstream).await;
    let b_port = free_port();
    let b_base = format!("http://127.0.0.1:{b_port}");
    let b = Mimid::start(
        dir.path(),
        "b.example",
        b_port,
        &b_base,
        &format!(
            "[peers]\n\"a.example\" = \"{a_base}\"\n\n\
             [peer_tls]\n\
             roots = [\"{TLS}/ca.pem\"]\n\
             \n\
             [peer_tls.identity]\n\
             cert = \"{MTLS}/b-client.pem\"\n\
             key = \"{MTLS}/b-client.key\"\n\
             \n\
             [peer_tls.peers.\"a.example\"]\n\
             client_certificate = true\n\
             \n\
             [provider_auth]\n\
             dns_keys = false\n\
             dane = false\n"
        ),
    )
    .await;

    // Refused: the header straight from 127.0.0.1, which is not the
    // proxy; through the proxy without a certificate; through the proxy
    // with a certificate from an unknown CA.
    let b_der = STANDARD.encode(der(&format!("{MTLS}/b-client.pem")));
    let (status, ..) = ask(
        &reqwest::Client::new(),
        &a_upstream,
        Some(("X-Client-Cert", b_der)),
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(ask(&client(None), &a_base, None).await.0, 403);
    let untrusted = client(Some((
        &format!("{MTLS}/b-untrusted.pem"),
        &format!("{MTLS}/b-untrusted.key"),
    )));
    assert_eq!(ask(&untrusted, &a_base, None).await.0, 403);
    let reasons = refusal_reasons(&a, 3).await;
    assert_eq!(reasons[..2], ["no credentials", "no credentials"]);
    assert!(
        reasons[2].starts_with("certificate path refused: no path to a trusted anchor"),
        "{}",
        reasons[2]
    );

    // b.example's binary, through the proxy: bob's grant reaches a.
    let mut bob_agent = Agent::open(&b, &b_base, BOB).await;
    bob_agent.grant(ALICE, BOB).await.unwrap();
    assert_eq!(
        a.consent_from("b.example").await,
        [json!({"requester": text(ALICE), "target": text(BOB), "decision": "grant"})]
    );
    a.await_events(AUTHENTICATED, 1).await;
    assert_eq!(
        authentications(&a, "b.example"),
        BTreeSet::from([(
            "updateConsent".to_owned(),
            "pkix".to_owned(),
            B_KEY_ID.to_owned()
        )])
    );
}

type TlsaAnswer = Result<Vec<(TlsaRecord, DnssecStatus)>, TxtLookupError>;

/// TLSA answers for `_mimi._client.b.example.` as the test sets them; as a
/// validating resolver would report them.
#[derive(Default)]
struct Zone(Mutex<Option<TlsaAnswer>>);

impl Zone {
    fn set(&self, answer: TlsaAnswer) {
        *self.0.lock().unwrap() = Some(answer);
    }
}

impl TlsaResolver for Zone {
    fn tlsa<'a>(&'a self, name: &'a str) -> BoxFuture<'a, TlsaAnswer> {
        let answer = if name == "_mimi._client.b.example." {
            self.0
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(Err(TxtLookupError::NoRecords))
        } else {
            Err(TxtLookupError::NoRecords)
        };
        Box::pin(std::future::ready(answer))
    }
}

fn tlsa(usage: u8, selector: u8, matching: u8, data: &str, status: DnssecStatus) -> TlsaAnswer {
    Ok(vec![(
        TlsaRecord {
            usage,
            selector,
            matching,
            data: unhex(data),
        },
        status,
    )])
}

type Seen = Arc<Mutex<Vec<(String, Mechanism, String)>>>;

/// Records the provider each request was authenticated as.
async fn record(State(seen): State<Seen>, request: Request, next: Next) -> Response {
    if let Some(provider) = request.extensions().get::<AuthenticatedProvider>() {
        seen.lock().unwrap().push((
            provider.domain.as_str().to_owned(),
            provider.mechanism,
            provider.key_id.clone(),
        ));
    }
    next.run(request).await
}

/// DANE, b → a: a.example (the library's server over [`tls::serve`], with
/// a stub validating resolver) authenticates b.example's binary by its
/// TLSA records: DANE-EE matching its key, DANE-TA matching the CA in the
/// chain it presents. A record for another key, an insecure answer, or no
/// records at all leave it unauthenticated.
#[tokio::test]
async fn dane_authenticates_a_binary_by_its_tlsa_records() {
    let dir = tempfile::tempdir().unwrap();
    // a.example, as main.rs wires it, with DANE the only mechanism.
    let store = Store::open_without_fsync(&dir.path().join("a-lib.sqlite"), &domain("a.example"))
        .await
        .unwrap();
    let requesters: [&[u8]; 5] = [
        b"mimi://a.example/u/alice",
        b"mimi://a.example/u/carol",
        b"mimi://a.example/u/dave",
        b"mimi://a.example/u/erin",
        b"mimi://a.example/u/frank",
    ];
    // Known users have a client (decision mimid-1wgh.7.36).
    for (i, user) in requesters.into_iter().enumerate() {
        store
            .insert_key_package(&NewKeyPackage {
                client_id: &format!("{}/client", text(user)),
                user_uri: text(user),
                signature_key: b"signature key",
                reference: &[u8::try_from(i).unwrap(); 32],
                bytes: b"key package",
                last_resort: true,
                not_after: 4_000_000_000,
            })
            .await
            .unwrap();
    }
    let zone = Arc::new(Zone::default());
    let seen: Seen = Arc::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_base = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let base_url = BaseUrl::try_from(a_base.clone()).unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let hub = Hub::open(store.clone(), domain("a.example"), Arc::clone(&clock))
        .await
        .unwrap();
    // Consent is taken from configured peers only (decision
    // mimid-1wgh.7.41); a.example sends nothing here.
    let peers = std::collections::BTreeMap::from([(
        domain("b.example"),
        BaseUrl::try_from("http://127.0.0.1:9".to_owned()).unwrap(),
    )]);
    let follower = Follower::new(domain("a.example"), store.clone(), Arc::clone(&clock))
        .with_peers(PeerClient::new(&domain("a.example"), peers).unwrap());
    let config: ProviderAuthConfig = toml::from_str("dns_keys = false\ndane = true\n").unwrap();
    let auth =
        Arc::new(ProviderAuth::new(&config, &base_url, clock).with_dane(Arc::clone(&zone) as _));
    let app = router(directory(&base_url), Arc::new(hub), Arc::new(follower))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&seen),
            record,
        ))
        .layer(axum::middleware::from_fn_with_state(
            auth,
            provider_auth::check,
        ));
    let tls_config = tls::server_config(&TlsConfig {
        cert: format!("{TLS}/server.pem").into(),
        key: format!("{TLS}/server.key").into(),
    })
    .unwrap();
    tokio::spawn(tls::serve(
        listener,
        tls_config,
        app,
        std::future::pending(),
    ));

    // b.example's binary presents its leaf and the CA above it.
    let chain = dir.path().join("b-chain.pem");
    std::fs::write(
        &chain,
        [
            read(&format!("{MTLS}/b-client.pem")),
            read(&format!("{TLS}/ca.pem")),
        ]
        .concat(),
    )
    .unwrap();
    let b_port = free_port();
    let b_base = format!("http://127.0.0.1:{b_port}");
    let b = Mimid::start(
        dir.path(),
        "b.example",
        b_port,
        &b_base,
        &format!(
            "[peers]\n\"a.example\" = \"{a_base}\"\n\n\
             [peer_tls]\n\
             roots = [\"{TLS}/ca.pem\"]\n\
             \n\
             [peer_tls.identity]\n\
             cert = \"{}\"\n\
             key = \"{MTLS}/b-client.key\"\n\
             \n\
             [peer_tls.peers.\"a.example\"]\n\
             client_certificate = true\n\
             \n\
             [provider_auth]\n\
             dns_keys = false\n\
             dane = false\n",
            chain.display()
        ),
    )
    .await;
    let mut bob_agent = Agent::open(&b, &b_base, BOB).await;

    let cases = [
        (tlsa(3, 1, 1, B_SPKI_SHA256, DnssecStatus::Secure), true),
        (
            tlsa(3, 1, 1, UNTRUSTED_SPKI_SHA256, DnssecStatus::Secure),
            false,
        ),
        (tlsa(3, 1, 1, B_SPKI_SHA256, DnssecStatus::Insecure), false),
        (Err(TxtLookupError::NoRecords), false),
        (tlsa(2, 0, 1, CA_SHA256, DnssecStatus::Secure), true),
    ];
    let mut granted = Vec::new();
    for (i, ((answer, accepted), requester)) in cases.into_iter().zip(requesters).enumerate() {
        zone.set(answer);
        let consent = bob_agent.grant(requester, BOB).await;
        if accepted {
            assert_eq!(consent, Ok(()), "case {i}");
            granted.push((text(requester).to_owned(), "b.example".to_owned()));
        } else {
            assert_eq!(consent, Err("consentNotSent".to_owned()), "case {i}");
        }
    }
    let rows: Vec<(String, String)> = store
        .consent_rows()
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.requester_uri, row.from_domain))
        .collect();
    assert_eq!(rows, granted);
    let dane = ("b.example".to_owned(), Mechanism::Dane, B_KEY_ID.to_owned());
    assert_eq!(*seen.lock().unwrap(), [dane.clone(), dane]);
}

/// Bead mimid-5g13: a port this file picks for a `mimid` stays taken
/// until that `mimid` binds it. Released early, it went to another
/// socket while a.example started, and b.example logged its local
/// listener, failed to bind its protocol listener with "Address already
/// in use" and exited, so the test's first request was refused.
///
/// A socket that does not offer to share the address, as the automatic
/// bind of an outgoing connection does not, is refused the port; `mimid`
/// then binds it.
#[tokio::test]
async fn a_picked_port_stays_taken_until_mimid_binds_it() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let other = tokio::net::TcpSocket::new_v4().unwrap();
    other.set_reuseaddr(false).unwrap();
    let error = other
        .bind(format!("127.0.0.1:{port}").parse().unwrap())
        .expect_err("another socket took the picked port");
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    drop(other);
    let listen = format!("127.0.0.1:{port}");
    let base = format!("http://{listen}");
    let a = Mimid::start(dir.path(), "a.example", port, &base, "").await;
    assert_eq!(a.events("mimid listening")[0]["listen"], listen);
}

/// Bead mimid-1wgh.177.1.42: a `mimid` that exits at startup is
/// reported, not waited on for the life of the test process. The old
/// harness waited for a ready line from a child that had already
/// exited, so it sat there for 8.5 hours while the child stayed a
/// zombie. The panic comes from the reaper's exit report, and the
/// child is reaped before the task ends.
#[tokio::test]
async fn a_mimid_that_exits_at_startup_is_reported_not_waited_on() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let started = Instant::now();
    let start = tokio::spawn(async move {
        Mimid::start(dir.path(), "a.example", port, &base, "this is not TOML").await
    });
    // clock is the event: this is the self-check's own bound, so a
    // regression that waits forever fails here rather than hanging the
    // suite. A config parse failure exits at once.
    let joined = tokio::time::timeout(Duration::from_secs(30), start).await;
    let join_error = match joined {
        Ok(Err(join_error)) => join_error,
        Ok(Ok(_)) => panic!("a mimid with an invalid config started"),
        Err(_) => panic!("the start wait did not notice mimid's exit"),
    };
    assert!(join_error.is_panic(), "{join_error:?}");
    let panic = join_error.into_panic();
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&'static str>().copied())
        .unwrap_or("");
    assert!(message.contains("mimid exited"), "{message}");
    assert!(message.contains("a.example"), "{message}");
    assert!(started.elapsed() < Duration::from_secs(30), "{message}");
}

/// Bead mimid-1wgh.177.1.42: the bound on a wait for a child's output
/// is a real cleanup path, not just a panic: it kills the child and
/// reaps it. A short bound keeps the self-check quick; the child is a
/// plain process that writes nothing and stays alive.
#[tokio::test]
async fn a_bounded_wait_kills_and_reaps_a_silent_child() {
    let mut command = Command::new("sleep");
    command.arg("60");
    let (child, stdout, stderr) = ChildProcess::spawn(&mut command);
    let pid = child.pid();
    let mimid = Mimid::watch(
        child,
        stdout,
        stderr,
        "silent.example".to_owned(),
        "http://127.0.0.1:1/local/v1".to_owned(),
        [free_port(), free_port()],
    );
    let started = Instant::now();
    let wait = tokio::spawn(async move {
        mimid
            .await_events_within("never logged", 1, Duration::from_millis(250))
            .await;
    });
    // clock is the event: the self-check must fail rather than hang if
    // the bound does not fire.
    let joined = tokio::time::timeout(Duration::from_secs(10), wait).await;
    let join_error = match joined {
        Ok(Err(join_error)) => join_error,
        Ok(Ok(())) => panic!("the wait for a line that never comes returned"),
        Err(_) => panic!("the bounded wait did not fire"),
    };
    assert!(join_error.is_panic(), "{join_error:?}");
    assert!(started.elapsed() < Duration::from_secs(10));
    let pid = rustix::process::Pid::from_raw(pid as i32).unwrap();
    assert_eq!(
        rustix::process::test_kill_process(pid),
        Err(rustix::io::Errno::SRCH),
        "the silent child was not killed and reaped"
    );
}
