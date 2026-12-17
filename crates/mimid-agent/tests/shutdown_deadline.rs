//! Graceful shutdown with a request half sent (bead mimid-hehk.106).
//!
//! A real `mimid-agent` process gets SIGTERM while each of its HTTP
//! listeners holds a connection that will not finish its request: the
//! plain `[jmap] listen`, `[jmap] listen_tls` and the CA bootstrap
//! listener (decision mimid-1wgh.127). Before bead mimid-hehk.344 the
//! daemon waited for such a connection forever. Now each listener's
//! connection loop gives it at most `serve::REQUEST_DEADLINE` of grace
//! and then drops it, so the process must exit within that deadline.
//! The same run asks whether a second signal ends the grace early.
//!
//! The clock is the event here: the process must exit at the listener's
//! deadline. The wait is on the child's exit, with a timeout, not on a
//! sleep loop.

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{ALICE, server};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

/// `serve::REQUEST_DEADLINE`, which is private to the daemon: the grace
/// each connection gets once the daemon stops.
const GRACE: Duration = Duration::from_secs(30);
/// How long the test waits for the process after the first signal:
/// the grace plus room for a loaded machine's scheduling.
const EXIT_WITHIN: Duration = Duration::from_secs(GRACE.as_secs() + 20);
/// How long a line of the daemon's log may take to arrive.
const LOG_WITHIN: Duration = Duration::from_secs(120);

/// The lines a stream of the agent has produced, and a signal for each
/// arrival, so waiting for one is an await and not a poll.
#[derive(Clone, Default)]
struct Lines {
    seen: Arc<Mutex<Vec<String>>>,
    arrived: Arc<tokio::sync::Notify>,
}

impl Lines {
    fn events(&self) -> Vec<Value> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    fn text(&self) -> String {
        self.seen.lock().unwrap().join("\n")
    }
}

/// Reads `stream` into `lines`, waking a waiter on every line and once
/// more when the stream closes. The pipe is registered with the reactor,
/// so the task is woken by epoll; nothing here sleeps.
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
        lines.arrived.notify_waiters();
    })
}

/// The `mimid-agent` process and what it wrote.
struct Agent {
    child: Child,
    stdout: Lines,
    stderr: Lines,
    readers: Vec<tokio::task::JoinHandle<()>>,
}

// No Drop: the command sets kill_on_drop, so the runtime signals the
// child and reaps it.

impl Agent {
    /// Starts the binary on `config`, and returns once it has written the
    /// `agent_listening` event.
    async fn start(config: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mimid-agent"))
            .kill_on_drop(true)
            .arg(config)
            .env("RUST_LOG", "info")
            .env("MIMID_LOG_FORMAT", "json")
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
        let mut agent = Self {
            child,
            stdout,
            stderr,
            readers,
        };
        agent.wait_for("agent_listening").await;
        agent
    }

    /// Waits for the first event named `event`, and returns it. Fails if
    /// the agent exits first.
    async fn wait_for(&mut self, event: &str) -> Value {
        let waited = tokio::time::timeout(LOG_WITHIN, async {
            loop {
                if let Some(found) = self
                    .stdout
                    .events()
                    .into_iter()
                    .find(|line| line["event"] == event)
                {
                    return found;
                }
                // Registered before the check above, so a line that
                // arrives between the two still wakes this.
                let arrived = self.stdout.arrived.notified();
                let also = self.stderr.arrived.notified();
                tokio::select! {
                    status = self.child.wait() => {
                        panic!(
                            "the agent exited ({status:?}) before {event}:\n{}",
                            self.logs()
                        );
                    }
                    () = arrived => {}
                    () = also => {}
                }
            }
        })
        .await;
        waited.unwrap_or_else(|_| panic!("no {event} in time:\n{}", self.logs()))
    }

    /// Sends `signal` (a `kill` option, such as `-TERM`) to the agent.
    fn send(&self, signal: &str) {
        let pid = self.child.id().expect("the child is running").to_string();
        let sent = std::process::Command::new("kill")
            .args([signal, &pid])
            .status()
            .unwrap();
        assert!(sent.success());
    }

    /// Waits for the process to exit, at most `within`.
    async fn wait_exit(&mut self, within: Duration) -> Option<std::process::ExitStatus> {
        match tokio::time::timeout(within, self.child.wait()).await {
            Ok(Ok(status)) => Some(status),
            Ok(Err(error)) => panic!("waiting for the agent: {error}"),
            Err(_elapsed) => None,
        }
    }

    fn logs(&self) -> String {
        format!(
            "stdout:\n{}\nstderr:\n{}",
            self.stdout.text(),
            self.stderr.text()
        )
    }

    /// Standard output and error once the agent has exited: all of it.
    async fn exited(&mut self) -> String {
        for reader in self.readers.drain(..) {
            reader.await.unwrap();
        }
        self.logs()
    }
}

/// The address the `agent_listening` event names in `field`.
fn address(listening: &Value, field: &str) -> SocketAddr {
    listening["fields"][field]
        .as_str()
        .unwrap_or_else(|| panic!("agent_listening has no {field}: {listening}"))
        .parse()
        .unwrap_or_else(|_| panic!("agent_listening's {field} is not an address: {listening}"))
}

/// A TLS client configuration trusting the daemon's own local CA, which
/// it wrote to its state directory before it started listening.
fn tls_config(ca: &Path) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_file_iter(ca).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

/// A TLS connection to `addr` as `name`, trusting `ca`.
async fn tls_connect(
    addr: SocketAddr,
    name: &str,
    ca: &Path,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let stream = TcpStream::connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(tls_config(ca))
        .connect(
            rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap(),
            stream,
        )
        .await
        .unwrap()
}

/// Starts a daemon with all three HTTP listeners, holds a request open on
/// each, and sends SIGTERM. The plain listener has a partial request
/// head, the HTTPS listener a request body that stalls, and the CA
/// bootstrap listener a partial request head. A second SIGINT follows
/// the first signal's log line.
///
/// The process must exit successfully within the listeners' grace. What
/// the second signal did is printed: it either ended the grace early or
/// did not, which is what the bead asks to have checked.
#[tokio::test]
async fn a_half_sent_request_does_not_outlive_the_shutdown_grace() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let extra = r#"
[jmap]
listen_tls = "127.0.0.1:0"

[tls]
source = "local-ca"
names = ["localhost", "127.0.0.1"]

[tls.local-ca]
bootstrap = "127.0.0.1:0"
"#;
    let config = dir.path().join("alice.toml");
    std::fs::write(
        &config,
        common::config_toml(&server, ALICE, dir.path(), "never", extra),
    )
    .unwrap();

    let mut agent = Agent::start(&config).await;
    let listening = agent.wait_for("agent_listening").await;
    let plain = address(&listening, "listen");
    let https = address(&listening, "listen_tls");
    let bootstrap = address(&listening, "ca_bootstrap");

    // A head that never ends.
    let mut plain_conn = TcpStream::connect(plain).await.unwrap();
    plain_conn
        .write_all(b"GET / HTTP/1.1\r\nHost:")
        .await
        .unwrap();

    // A body that never ends. The token makes the request one the JMAP
    // route reads, rather than one refused before its body.
    let token = std::fs::read_to_string(
        dir.path()
            .join("alice-state")
            .join(mimid_agent::token::TOKEN_FILE),
    )
    .unwrap();
    let token = token.trim();
    let ca = dir
        .path()
        .join("alice-state")
        .join(mimid_agent::local_ca::CA_CERT_FILE);
    // A head that never ends, on TLS as well.
    let mut tls_head = tls_connect(https, "localhost", &ca).await;
    tls_head
        .write_all(b"GET / HTTP/1.1\r\nHost:")
        .await
        .unwrap();
    let mut tls_conn = tls_connect(https, "localhost", &ca).await;
    tls_conn
        .write_all(
            format!(
                "POST /jmap/api HTTP/1.1\r\nHost: localhost:{}\r\n\
                 Authorization: Bearer {token}\r\n\
                 Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n\
                 {{\"using\":[",
                https.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    // The CA setup page needs no credential, and its head never ends.
    let mut ca_conn = TcpStream::connect(bootstrap).await.unwrap();
    ca_conn
        .write_all(b"GET /mimid/ca HTTP/1.1\r\nHost:")
        .await
        .unwrap();

    let started = Instant::now();
    agent.send("-TERM");
    agent.wait_for("shutdown_requested").await;
    agent.send("-INT");
    let status = agent.wait_exit(EXIT_WITHIN).await;
    let elapsed = started.elapsed();
    if status.is_none() {
        // Do not wait for the pipes of a process that is still running.
        let _ = agent.child.start_kill();
    }
    let logs = agent.exited().await;
    let status = status.unwrap_or_else(|| {
        panic!("the daemon did not exit within {EXIT_WITHIN:?}:\n{logs}");
    });
    assert!(status.success(), "the daemon failed: {status:?}\n{logs}");
    assert!(
        elapsed <= GRACE + Duration::from_secs(10),
        "the daemon took {elapsed:?} to exit, past the listeners' {GRACE:?} grace:\n{logs}"
    );
    eprintln!(
        "the daemon exited {elapsed:?} after SIGTERM; \
         {}",
        if elapsed < GRACE - Duration::from_secs(5) {
            "the second SIGINT ended the grace early"
        } else {
            "the second SIGINT did not end the grace early; the listeners' deadline did"
        }
    );
}
