//! The `mimid-agent` binary's log (bead mimid-c90r). The daemon names its
//! INFO, WARN and ERROR events for a reader that queries them, as
//! mimid-server does, and until now printed them in the one format that
//! cannot show a name. With `MIMID_LOG_FORMAT=json` the binary writes one
//! JSON object per line, each with the event's name in `event`.
//!
//! The binary is started as a process, because what is under test is the
//! subscriber `main` installs and the signal handlers it installs beside
//! it: a test that builds a subscriber of its own would pass whatever
//! `main` did.
//!
//! One process is started, not one per property, because starting the
//! daemon is the expensive part: it opens its database and publishes
//! KeyPackages to the provider.
//!
//! Oracles: the agent's own `agent_listening` and `shutdown_requested`
//! call sites, and the event-identity policy of mimid-telemetry's
//! `logging` module -- every line of mimid's own targets above DEBUG
//! carries a name.

#![forbid(unsafe_code)]

mod common;

use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use common::{ALICE, server};
use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};

/// The lines a stream of the agent has produced, and a signal for each
/// arrival, so waiting for one is an await and not a poll.
#[derive(Clone, Default)]
struct Lines {
    seen: Arc<Mutex<Vec<String>>>,
    arrived: Arc<tokio::sync::Notify>,
}

impl Lines {
    fn joined(&self) -> String {
        self.seen.lock().unwrap().join("\n")
    }
}

/// Reads `stream` into `lines`, waking a waiter on every line and once
/// more when the stream closes, so a waiter also learns that no further
/// line is coming. The pipe is registered with the reactor, so the task
/// is woken by epoll; nothing here sleeps.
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
    /// Starts the binary on `config` with `env`, and returns once it has
    /// written a line containing `line`.
    async fn start(config: &Path, env: &[(&str, &str)], line: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mimid-agent"))
            .kill_on_drop(true)
            .arg(config)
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
        let mut agent = Self {
            child,
            stdout,
            stderr,
            readers,
        };
        agent.wait_for(line).await;
        agent
    }

    /// Waits for a line containing `line`.
    ///
    /// Both outcomes are events: a line arriving wakes the reader task
    /// through epoll, and the process exiting wakes `Child::wait`
    /// through SIGCHLD. So there is no deadline to pick and nothing to
    /// poll. An agent that neither logs nor exits hangs the test, which
    /// is what it is.
    async fn wait_for(&mut self, line: &str) {
        loop {
            if self.logs().contains(line) {
                return;
            }
            // Registered before the check below, so a line that arrives
            // between the two still wakes this.
            let arrived = self.stdout.arrived.notified();
            let also = self.stderr.arrived.notified();
            tokio::select! {
                status = self.child.wait() => {
                    status.unwrap();
                    panic!("the agent exited before writing {line:?}:\n{}", self.logs());
                }
                () = arrived => {}
                () = also => {}
            }
        }
    }

    /// Sends SIGINT and waits for the exit.
    async fn interrupt(&mut self) -> std::process::ExitStatus {
        let pid = self.child.id().expect("the child is running").to_string();
        let killed = std::process::Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .unwrap();
        assert!(killed.success());
        self.child.wait().await.unwrap()
    }

    fn logs(&self) -> String {
        format!("{}\n{}", self.stdout.joined(), self.stderr.joined())
    }

    /// Standard output once the agent has exited: all of it. Awaits the
    /// reader tasks, so every line the kernel had buffered is drained.
    async fn exited_stdout(&mut self) -> Vec<String> {
        for reader in self.readers.drain(..) {
            reader.await.unwrap();
        }
        std::mem::take(&mut *self.stdout.seen.lock().unwrap())
    }
}

/// Writes alice's configuration, against the in-process provider
/// `server_base` with `token`, and returns its path.
///
/// `[telemetry]` is there to put a line in the log before the daemon
/// starts, which is what lets the test signal the process during its
/// startup; every signal is off, so nothing is exported and nothing is
/// flushed at the exit. `extra` is more top-level keys.
fn config_file(dir: &Path, server_base: &str, token: &str, extra: &str) -> std::path::PathBuf {
    let token_file = dir.join("alice-server-token");
    std::fs::write(&token_file, format!("{token}\n")).unwrap();
    let path = dir.join("mimid-agent.toml");
    std::fs::write(
        &path,
        format!(
            "server_url = \"{server_base}\"\n\
             user_uri = \"{ALICE}\"\n\
             token_file = \"{}\"\n\
             state_dir = \"{}\"\n\
             listen = \"127.0.0.1:0\"\n\
             key_packages = 3\n\
             {extra}\
             \n\
             [telemetry]\n\
             endpoint = \"http://127.0.0.1:4318\"\n\
             traces = false\n\
             logs = false\n\
             metrics = false\n",
            token_file.display(),
            dir.join("alice-state").display(),
        ),
    )
    .unwrap();
    path
}

/// With `MIMID_LOG_FORMAT=json` every line is a JSON object, and every
/// line from the agent's own crates above DEBUG carries its event name.
/// `agent_listening` carries the user and the front ends, and SIGINT is
/// logged as `shutdown_requested`.
///
/// The SIGINT is sent at the agent's first line, while it is still
/// starting, and the daemon must still get as far as `agent_listening`
/// and then exit cleanly. That is the window in which SIGINT took its
/// default action and killed the process, because the handler was
/// installed only when the serving loop first polled for it: the signal
/// is now kept and stops the daemon as soon as it serves (bead
/// mimid-8jsy for the same window in mimid-server).
#[tokio::test]
async fn json_log_format_writes_named_events() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = config_file(dir.path(), &server.base, &server.tokens[ALICE], "");
    let mut agent = Agent::start(
        &config,
        &[("RUST_LOG", "info"), ("MIMID_LOG_FORMAT", "json")],
        "agent_telemetry_configured",
    )
    .await;
    let status = agent.interrupt().await;
    // A failure here is the daemon dying on the signal rather than
    // stopping on it.
    assert!(
        status.success(),
        "the agent did not exit cleanly on a SIGINT during startup: \
         {status:?}\n{}",
        agent.logs()
    );
    let stdout = agent.exited_stdout().await;
    let text = stdout.join("\n");

    let lines: Vec<serde_json::Value> = stdout
        .iter()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("not JSON: {line}")))
        .collect();
    for line in &lines {
        let target = line["target"].as_str().unwrap_or_default();
        let level = line["level"].as_str().unwrap_or_default();
        if target.starts_with("mimid") && level != "DEBUG" && level != "TRACE" {
            assert!(
                line["event"].is_string(),
                "an {level} event of {target} without a name: {line}"
            );
        }
    }
    let events: Vec<&str> = lines
        .iter()
        .filter_map(|line| line["event"].as_str())
        .collect();
    assert!(
        events.contains(&"agent_listening"),
        "the signal was kept, so the daemon served before it stopped:\n{text}"
    );
    assert!(events.contains(&"shutdown_requested"), "{text}");

    let listening = lines
        .iter()
        .find(|line| line["event"] == "agent_listening")
        .unwrap();
    assert_eq!(listening["level"], "INFO");
    assert_eq!(listening["message"], "mimid-agent listening");
    assert_eq!(listening["fields"]["user"], ALICE);
    assert_eq!(listening["fields"]["jmap"], true);
    assert_eq!(listening["fields"]["irc"], false);
    // No credential of any kind in the log, in either direction.
    assert!(
        !text.contains(&server.tokens[ALICE]),
        "the server token reached the log"
    );
}

/// Bead mimid-hehk.224: a `RUST_LOG` that does not parse is reported,
/// where before it silently became `info` and the operator who mistyped
/// their filter had no sign of it. The daemon still starts, on the
/// default filter: unlike `MIMID_LOG_FORMAT`, which names the whole
/// output and stops the start when it is wrong, a filter has a usable
/// default, and refusing to start would be a worse answer for an
/// operator whose daemon is already serving.
///
/// The event carries the value as typed, so the mistake is visible
/// without reading the unit file.
#[tokio::test]
async fn an_unparsable_rust_log_is_reported_and_the_agent_starts() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = config_file(dir.path(), &server.base, &server.tokens[ALICE], "");
    let mut agent = Agent::start(
        &config,
        &[
            ("RUST_LOG", "mimid_agent=verbose"),
            ("MIMID_LOG_FORMAT", "json"),
        ],
        "agent_log_filter_invalid",
    )
    .await;
    // It still serves, on the default filter: `agent_listening` is an
    // INFO event, which `info` keeps.
    agent.wait_for("agent_listening").await;
    let status = agent.interrupt().await;
    assert!(status.success(), "{status:?}\n{}", agent.logs());

    let stdout = agent.exited_stdout().await;
    let text = stdout.join("\n");
    let line: serde_json::Value = stdout
        .iter()
        .map(|line| serde_json::from_str(line).unwrap_or(serde_json::Value::Null))
        .find(|line| line["event"] == "agent_log_filter_invalid")
        .unwrap_or_else(|| panic!("no agent_log_filter_invalid line:\n{text}"));
    assert_eq!(line["level"], "WARN");
    assert_eq!(line["fields"]["filter"], "mimid_agent=verbose");
}

/// A `MIMID_LOG_FORMAT` that names no format stops the agent at startup
/// with a message naming the variable, rather than logging in the
/// default format and leaving the operator with neither.
#[test]
fn unknown_log_format_stops_startup() {
    // A one-shot run with nothing to wait on, so no reactor is needed.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_mimid-agent"))
        .arg("unused.toml")
        .env("MIMID_LOG_FORMAT", "yaml")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("MIMID_LOG_FORMAT"), "{stderr}");
    assert!(output.stdout.is_empty());
}

/// How long one wait for a line of the SIGUSR1 and SIGUSR2 tests may
/// take before the test fails rather than hangs: far beyond any start on
/// a loaded machine.
const SIGNAL_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

impl Agent {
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
    /// and returns the index of the last of them. Fails if the agent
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
                        panic!("the agent exited ({status:?}) waiting for {event}:\n{}", self.logs());
                    }
                    () = arrived => {}
                }
            }
        })
        .await;
        waited.unwrap_or_else(|_| panic!("no {count} x {event} in time:\n{}", self.logs()))
    }

    /// Waits for a line of standard output at level DEBUG, after
    /// [`SIGNAL_WAIT`] at most.
    async fn wait_for_debug(&mut self) {
        let waited = tokio::time::timeout(SIGNAL_WAIT, async {
            loop {
                let arrived = self.stdout.arrived.notified();
                if self
                    .json_lines()
                    .iter()
                    .any(|line| line["level"] == "DEBUG")
                {
                    return;
                }
                tokio::select! {
                    status = self.child.wait() => {
                        panic!("the agent exited ({status:?}) waiting for DEBUG:\n{}", self.logs());
                    }
                    () = arrived => {}
                }
            }
        })
        .await;
        waited.unwrap_or_else(|_| panic!("no DEBUG line in time:\n{}", self.logs()));
    }

    /// Asserts the process is still running.
    fn assert_running(&mut self) {
        assert!(
            self.child.try_wait().unwrap().is_none(),
            "the agent exited:\n{}",
            self.logs()
        );
    }
}

/// The 15-minute count of `instrument` in a `state_dump` line, as
/// `STATS a` prints it: `1m 3 p50 ..., 5m 3 ..., 15m 3 ...`.
fn fifteen_minute_count(dump: &serde_json::Value, instrument: &str) -> u64 {
    let report = dump["fields"][instrument]
        .as_str()
        .unwrap_or_else(|| panic!("no {instrument} in {dump}"));
    let window = report
        .split(", ")
        .find(|window| window.starts_with("15m "))
        .unwrap_or_else(|| panic!("no 15m window in {report:?}"));
    window
        .split(' ')
        .nth(1)
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("no count in {window:?}"))
}

/// SIGUSR1 logs one `state_dump` event of `STATS a`'s counts and every
/// latency instrument, and leaves the agent running; SIGUSR2 turns DEBUG
/// events on (`log_level_changed`, level `debug`) and the next one turns
/// them off again (bead mimid-1wgh.196).
///
/// The sync loop runs every 200 ms, and each sync writes a DEBUG line
/// (`sync done`) and counts one `mimid.agent.round_trip.receive`. That
/// the second SIGUSR2 turned DEBUG off is shown by dumping until two
/// more syncs have finished after a dump the agent made once the filter
/// was back, and finding no DEBUG line after that dump.
///
/// Oracles: the agent's own event names, its latency instruments'
/// names as mimid-agent-core lists them, and the `RUST_LOG` the test
/// sets.
#[tokio::test]
async fn sigusr1_dumps_state_and_sigusr2_toggles_debug() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = config_file(
        dir.path(),
        &server.base,
        &server.tokens[ALICE],
        "sync_interval_ms = 200\n",
    );
    let mut agent = Agent::start(
        &config,
        &[("RUST_LOG", "info"), ("MIMID_LOG_FORMAT", "json")],
        "agent_listening",
    )
    .await;

    agent.send("-USR1");
    let dump = agent.wait_for_event("state_dump", 1).await;
    let dump = agent.json_lines()[dump].clone();
    assert_eq!(dump["level"], "INFO");
    let fields = &dump["fields"];
    assert_eq!(fields["signal"], "SIGUSR1");
    assert_eq!(fields["serving"], true);
    assert!(fields["uptime_secs"].is_u64(), "{dump}");
    for count in [
        "rooms_active",
        "rooms_leaving",
        "rooms_left",
        "messages",
        "people",
        "invites_pending",
        "change_feed_at",
    ] {
        assert!(fields[count].is_u64(), "{count}: {dump}");
    }
    assert_eq!(fields["rooms_active"], 0);
    for instrument in mimid_agent_core::latency::all() {
        let report = fields[instrument.name()].as_str().unwrap_or_default();
        assert!(
            report.starts_with("1m ") && report.contains(", 5m ") && report.contains(", 15m "),
            "{}: {dump}",
            instrument.name()
        );
    }
    agent.assert_running();

    agent.send("-USR2");
    let on = agent.wait_for_event("log_level_changed", 1).await;
    let on = agent.json_lines()[on].clone();
    assert_eq!(on["level"], "INFO");
    assert_eq!(on["fields"]["level"], "debug");
    assert_eq!(
        on["fields"]["filter"],
        "debug,tungstenite=debug,tokio_tungstenite=debug"
    );
    agent.wait_for_debug().await;
    agent.assert_running();

    agent.send("-USR2");
    let off = agent.wait_for_event("log_level_changed", 2).await;
    let off = agent.json_lines()[off].clone();
    assert_eq!(off["fields"]["level"], "configured");
    assert_eq!(
        off["fields"]["filter"],
        "info,tungstenite=debug,tokio_tungstenite=debug"
    );
    // Handled after the toggle has returned, so after the filter is back.
    agent.send("-USR1");
    let back = agent.wait_for_event("state_dump", 2).await;
    let receive = "mimid.agent.round_trip.receive";
    let before = fifteen_minute_count(&agent.json_lines()[back], receive);
    let mut dumps = 2;
    let synced = tokio::time::timeout(SIGNAL_WAIT, async {
        loop {
            agent.send("-USR1");
            dumps += 1;
            let dump = agent.wait_for_event("state_dump", dumps).await;
            if fifteen_minute_count(&agent.json_lines()[dump], receive) >= before + 2 {
                break;
            }
        }
    })
    .await;
    assert!(synced.is_ok(), "no two syncs in time:\n{}", agent.logs());
    let after: Vec<serde_json::Value> = agent.json_lines().split_off(back);
    assert!(
        after.iter().all(|line| line["level"] != "DEBUG"),
        "a DEBUG line after the second SIGUSR2:\n{}",
        agent.logs()
    );
    agent.assert_running();

    let status = agent.interrupt().await;
    assert!(status.success(), "{status:?}\n{}", agent.logs());
    let text = agent.exited_stdout().await.join("\n");
    assert!(
        !text.contains(&server.tokens[ALICE]),
        "the server token reached the log"
    );
}

/// A SIGUSR1 and a SIGUSR2 at the agent's first line, while it is still
/// starting, do not end it: the handlers go in before the configuration
/// is read. The signals are handled at once, the dump saying the daemon
/// is not serving yet, and the agent goes on to serve (bead
/// mimid-1wgh.196).
#[tokio::test]
async fn sigusr1_during_startup_does_not_end_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = config_file(dir.path(), &server.base, &server.tokens[ALICE], "");
    let mut agent = Agent::start(
        &config,
        &[("RUST_LOG", "info"), ("MIMID_LOG_FORMAT", "json")],
        "agent_telemetry_configured",
    )
    .await;
    agent.send("-USR1");
    agent.send("-USR2");
    agent.wait_for_event("agent_listening", 1).await;
    agent.wait_for_event("state_dump", 1).await;
    agent.wait_for_event("log_level_changed", 1).await;
    agent.assert_running();
    let status = agent.interrupt().await;
    assert!(status.success(), "{status:?}\n{}", agent.logs());
}
