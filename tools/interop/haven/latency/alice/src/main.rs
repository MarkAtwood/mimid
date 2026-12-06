//! The latency run's orchestrator (tools/interop/haven/README, "Latency
//! run"). Inside the namespace run.sh makes, it starts Haven's mimihubd
//! (haven.localhost), mimid's server (mimid.localhost), alice's
//! mimid-agent and erin (../erin, a Haven-side client on mimihubd's client
//! lane), and reads every line each of them writes as it is written. It
//! drives alice through the agent's front-end socket: a room with both in
//! it, then `ping <i>` messages, each answered by erin with `pong <i>`,
//! one exchange at a time. HOST says whose hub the room is on: `mimid`
//! (the default: alice makes it on mimid's hub and invites erin) or
//! `haven` (erin makes it on mimihubd and invites alice, whose agent
//! joins it through mimid's follower).
//!
//! One clock: every timestamp is the wall clock (`CLOCK_REALTIME`) in
//! microseconds since the Unix epoch, on this one machine. mimid's JSON
//! log lines carry their own (taken when the event was emitted); erin
//! stamps her own; mimihubd's lines carry none, so each is stamped here
//! when it arrives on the pipe, which is when it was written plus the
//! pipe and this reader's wakeup.
//!
//! Environment: WORK (certificates in WORK/certs, written by run.sh; the
//! run's state goes under WORK), HUBD, MIMID, AGENT, ERIN (the four
//! binaries), HOST (`mimid` or `haven`, as above), N (measured exchanges,
//! default 200), WARMUP (discarded
//! exchanges first, default 20), OUT (where the per-exchange table and the
//! logs are copied, default WORK/out), MIMID_LOG and AGENT_LOG (RUST_LOG
//! for the server and the agent; the server's default turns on the two
//! DEBUG events the hops are read from, `fanout delivered` and `peer call
//! completed`).
//!
//! Exchanges are run one at a time, and each waits until everything it
//! set off is done before the next starts (on mimid's hub: erin has the
//! echo of her own reply, and the hub has logged its four deliveries; on
//! mimihubd: erin has answered, and mimid's follower has taken both of
//! mimihubd's notifies, alice's own message and the reply), so every line
//! between two starts belongs to one exchange. What is measured is a
//! message's latency on an idle path, not throughput.
//!
//! # Limitations
//!
//! - Which line belongs to which message is read from order, not from an
//!   id: mimid's hub logs no message id (it never decrypts), and mimihubd's
//!   `notify: 201` line names nothing. An exchange whose lines are not of
//!   the expected shape is counted, reported and left out of the table.
//! - mimihubd's lines are stamped on arrival here, so a hop ending at one
//!   includes the pipe (tens of microseconds).
//! - `F2'` and `F1''` are mimid's own `elapsed_ms`, whole milliseconds.
//! - On mimihubd the hop into it ends at its activity line, written once
//!   it has answered; it queues erin's event before it answers, so `F3`
//!   there can be negative.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mimid_agent_store::api::StoreApi;
use mimid_agent_store::record::{MessageExpiry, RoomStatus};
use mimid_frontend_client::{Client, Config};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

const HAVEN: &str = "haven.localhost";
const MIMID: &str = "mimid.localhost";
const ALICE: &str = "mimi://mimid.localhost/u/alice";
const ERIN: &str = "mimi://haven.localhost/u/erin";
/// How long any one wait may take before the run is called stuck. A
/// bound on a wait for an event, not a pause: nothing here sleeps.
const STUCK: Duration = Duration::from_secs(60);

fn now_us() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_micros()
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

/// One line a process wrote, stamped when it arrived here.
#[derive(Debug, Clone)]
struct Line {
    src: &'static str,
    at: u128,
    text: String,
}

/// Every line so far, and the channel more arrive on.
struct Lines {
    rx: mpsc::UnboundedReceiver<Line>,
    seen: Vec<Line>,
}

impl Lines {
    /// The index of the first line from `from` on that `pred` takes,
    /// waiting for it to be written.
    async fn until(
        &mut self,
        from: usize,
        what: &str,
        mut pred: impl FnMut(&Line) -> bool,
    ) -> usize {
        let mut at = from;
        loop {
            while at < self.seen.len() {
                if pred(&self.seen[at]) {
                    return at;
                }
                at += 1;
            }
            match tokio::time::timeout(STUCK, self.rx.recv()).await {
                Ok(Some(line)) => self.seen.push(line),
                Ok(None) => panic!("every process closed its output waiting for {what}"),
                Err(_) => {
                    for line in self.seen.iter().rev().take(40).rev() {
                        eprintln!("{} {}", line.src, line.text);
                    }
                    panic!("nothing in {STUCK:?} waiting for {what}");
                }
            }
        }
    }

    /// Takes in every line written so far.
    fn drain(&mut self) {
        while let Ok(line) = self.rx.try_recv() {
            self.seen.push(line);
        }
    }
}

/// Starts `program` with `args` and `envs`, its standard output and error
/// read line by line into `tx` and into `<logs>/<name>.log`.
fn spawn(
    name: &'static str,
    program: &str,
    args: &[&str],
    envs: &[(&str, String)],
    logs: &Path,
    tx: &mpsc::UnboundedSender<Line>,
) -> Child {
    let mut command = Command::new(program);
    command
        .args(args)
        .envs(envs.iter().map(|(k, v)| (*k, v.as_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().unwrap_or_else(|e| panic!("{program}: {e}"));
    let log = Arc::new(tokio::sync::Mutex::new(None::<tokio::fs::File>));
    let path = logs.join(format!("{name}.log"));
    let read = |stream: Box<dyn tokio::io::AsyncRead + Unpin + Send>| {
        let tx = tx.clone();
        let log = Arc::clone(&log);
        let path = path.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stream).lines();
            while let Ok(Some(text)) = lines.next_line().await {
                let at = now_us();
                {
                    let mut file = log.lock().await;
                    if file.is_none() {
                        *file = Some(tokio::fs::File::create(&path).await.expect("log file"));
                    }
                    let file = file.as_mut().expect("open");
                    let _ = file.write_all(format!("{at}\t{text}\n").as_bytes()).await;
                }
                let _ = tx.send(Line {
                    src: name,
                    at,
                    text,
                });
            }
        })
    };
    read(Box::new(child.stdout.take().expect("stdout")));
    read(Box::new(child.stderr.take().expect("stderr")));
    child
}

/// `2026-12-06T12:00:00.123456Z` as microseconds since the Unix epoch.
fn rfc3339_us(text: &str) -> Option<u128> {
    let (date, time) = text.strip_suffix('Z')?.split_once('T')?;
    let mut d = date.split('-').map(|p| p.parse::<i64>());
    let (y, m, day) = (d.next()?.ok()?, d.next()?.ok()?, d.next()?.ok()?);
    let (hms, frac) = time.split_once('.').unwrap_or((time, "0"));
    let mut t = hms.split(':').map(|p| p.parse::<i64>());
    let (h, min, s) = (t.next()?.ok()?, t.next()?.ok()?, t.next()?.ok()?);
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + h * 3600 + min * 60 + s;
    let mut micros = frac.chars().take(6).collect::<String>();
    while micros.len() < 6 {
        micros.push('0');
    }
    Some(u128::try_from(secs).ok()? * 1_000_000 + micros.parse::<u128>().ok()?)
}

/// A mimid JSON log line, parsed, with its own timestamp.
struct Json {
    at: u128,
    value: Value,
}

fn json(line: &Line) -> Option<Json> {
    if !matches!(line.src, "mimid" | "agent") {
        return None;
    }
    let value: Value = serde_json::from_str(&line.text).ok()?;
    let at = rfc3339_us(value.get("timestamp")?.as_str()?)?;
    Some(Json { at, value })
}

impl Json {
    fn event(&self) -> &str {
        self.value
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or("")
    }
    fn message(&self) -> &str {
        self.value
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
    }
    fn field(&self, name: &str) -> Option<&Value> {
        self.value.get("fields").and_then(|f| f.get(name))
    }
    /// A field of the innermost enclosing span named `span`.
    fn span_field(&self, span: &str, name: &str) -> Option<&Value> {
        self.value
            .get("spans")?
            .as_array()?
            .iter()
            .rev()
            .find(|s| s.get("name").and_then(Value::as_str) == Some(span))?
            .get("fields")?
            .get(name)
    }
}

fn erin_json(line: &Line) -> Option<Value> {
    (line.src == "erin")
        .then(|| serde_json::from_str::<Value>(&line.text).ok())
        .flatten()
}

fn write(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
}

/// What one exchange measured, every time in microseconds since the
/// epoch except the `_ms` fields, which are mimid's own millisecond
/// records.
#[derive(Debug, Default, Clone)]
struct Exchange {
    /// alice's front end calls send.
    t0: u128,
    /// mimid's hub logs `message_accepted` for alice's message.
    hub_accepted: u128,
    /// The send call returns to alice's front end (the agent has the
    /// hub's answer).
    send_returned: u128,
    /// mimid's hub logs the notify of alice's message to Haven complete.
    notify_done: u128,
    /// Its `peer call completed` elapsed_ms.
    notify_ms: u128,
    /// mimihubd writes `notify: 201` for it (stamped on arrival here).
    haven_notified: u128,
    /// erin: her events/wait answered, the fetch answered, decrypted.
    erin_woken: u128,
    erin_fetched: u128,
    erin_decrypted: u128,
    /// erin calls the lane's submitMessage, and it answers.
    erin_send: u128,
    erin_sent: u128,
    /// mimid's hub logs `message_accepted` for erin's reply.
    hub_accepted_reply: u128,
    /// mimid's hub logs the reply's local fanout to alice done.
    local_delivered_reply: u128,
    /// alice's front end has `pong <i>` in its mirror.
    t_end: u128,
    /// The agent's record of the reply: when it stored it.
    reply_received_at_ms: u128,
    /// The HTTP status of erin's lane submitMessage.
    lane_status: u64,
    /// HOST=haven: mimihubd's activity line for mimid's relay of alice's
    /// message (`/mimi/pl/submitMessage`, 200), stamped on arrival here.
    haven_accepted: u128,
    /// HOST=haven: mimid's `elapsed_ms` for that relay call.
    relay_ms: u128,
    /// HOST=haven: mimid's follower logs `fanout_accepted` for mimihubd's
    /// notify of alice's own message, and of erin's reply.
    echo_accepted: u128,
    reply_accepted: u128,
    /// Lines of the exchange not of the expected shape.
    anomalies: Vec<String>,
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let work = PathBuf::from(env("WORK"));
    let certs = work.join("certs");
    let logs = work.join("logs");
    std::fs::create_dir_all(&logs).expect("logs");
    let out = std::env::var("OUT").map_or_else(|_| work.join("out"), PathBuf::from);
    std::fs::create_dir_all(&out).expect("OUT");
    let n: usize = std::env::var("N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let warmup: usize = std::env::var("WARMUP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let haven_hosts = match std::env::var("HOST").as_deref() {
        Ok("haven") => true,
        Ok("mimid") | Err(_) => false,
        Ok(other) => panic!("HOST={other}: mimid or haven"),
    };
    let c = |f: &str| certs.join(f).display().to_string();
    let (tx, rx) = mpsc::unbounded_channel();
    let mut lines = Lines {
        rx,
        seen: Vec::new(),
    };

    // --- erin's lane key, for mimihubd's MIMI_LANE_KEYS.
    let erin_bin = env("ERIN");
    let seed = work.join("lane.seed").display().to_string();
    let keys = work.join("lane-keys.json").display().to_string();
    let status = std::process::Command::new(&erin_bin)
        .args(["keygen", &seed, &keys])
        .status()
        .expect("erin keygen");
    assert!(status.success());

    // --- Haven's hub.
    let peers = work.join("haven-peers.toml");
    write(&peers, &format!("\"{MIMID}\" = \"https://{MIMID}:8444\"\n"));
    let haven_env: Vec<(&str, String)> = vec![
        ("MIMI_PROVIDER_DOMAIN", HAVEN.to_owned()),
        ("MIMI_BIND_ADDR", "[::]:8443".to_owned()),
        ("MIMI_PUBLIC_BASE_URL", format!("https://{HAVEN}:8443")),
        ("MIMI_DB_PATH", work.join("hub.db").display().to_string()),
        ("MIMI_SERVER_CERT", c("hub.pem")),
        ("MIMI_SERVER_KEY", c("hub-key.pem")),
        ("MIMI_CLIENT_CA", c("ca.pem")),
        ("MIMI_CLIENT_CERT", c("haven-client.pem")),
        ("MIMI_CLIENT_KEY", c("haven-client-key.pem")),
        ("MIMI_ADMIN_BIND_ADDR", "127.0.0.1:9090".to_owned()),
        ("MIMI_PEERS", peers.display().to_string()),
        ("MIMI_OUTBOUND_ALLOW", "127.0.0.0/8,::1/128".to_owned()),
        ("MIMI_LANE_BIND_ADDR", "127.0.0.1:8445".to_owned()),
        ("MIMI_LANE_CERT", c("lane.pem")),
        ("MIMI_LANE_KEY", c("lane-key.pem")),
        ("MIMI_LANE_KEYS", keys.clone()),
        ("MIMI_LANE_DELIVERY", "events".to_owned()),
        ("MIMI_ACTIVITY_LOG", "1".to_owned()),
    ];
    let _haven = spawn("haven", &env("HUBD"), &[], &haven_env, &logs, &tx);
    lines
        .until(0, "mimihubd's mTLS listener", |l| {
            l.src == "haven" && l.text.contains("listening (mTLS)")
        })
        .await;

    // --- mimid's server.
    let mimid_dir = work.join("mimid");
    std::fs::create_dir_all(&mimid_dir).expect("mimid dir");
    set_mode(&mimid_dir, 0o700);
    let config = work.join("mimid.toml");
    write(
        &config,
        &format!(
            r#"domain = "{MIMID}"
listen = "[::]:8444"
base_url = "https://{MIMID}:8444"
database = "{db}"
local_listen = "127.0.0.1:8099"

[peers]
"{HAVEN}" = "https://{HAVEN}:8443"

[provider_auth]
mode = "enforce"
dns_keys = false
dane = false

[provider_auth.peers."{HAVEN}"]
pkix_anchors = ["{ca}"]

[tls]
cert = "{mcert}"
key = "{mkey}"

[peer_tls]
roots = ["{ca}"]

[peer_tls.identity]
cert = "{ccert}"
key = "{ckey}"

[peer_tls.peers."{HAVEN}"]
client_certificate = true
"#,
            db = mimid_dir.join("mimid.sqlite").display(),
            ca = c("ca.pem"),
            mcert = c("mimid.pem"),
            mkey = c("mimid-key.pem"),
            ccert = c("mimid-client.pem"),
            ckey = c("mimid-client-key.pem"),
        ),
    );
    let mimid_bin = env("MIMID");
    let config_s = config.display().to_string();
    let mimid_env: Vec<(&str, String)> = vec![
        ("MIMID_LOG_FORMAT", "json".to_owned()),
        (
            "RUST_LOG",
            std::env::var("MIMID_LOG").unwrap_or_else(|_| {
                "info,mimid_server::hub::fanout=debug,mimid_server::peer=debug".to_owned()
            }),
        ),
    ];
    let _mimid = spawn("mimid", &mimid_bin, &[&config_s], &mimid_env, &logs, &tx);
    for event in ["server_listening", "local_listening"] {
        lines
            .until(0, event, |l| {
                l.src == "mimid" && json(l).is_some_and(|j| j.event() == event)
            })
            .await;
    }
    let admin = |args: &[&str]| -> Value {
        let output = std::process::Command::new(&mimid_bin)
            .arg("admin")
            .arg(&config_s)
            .args(args)
            .output()
            .expect("mimid admin");
        assert!(
            output.status.success(),
            "mimid admin {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("admin JSON")
    };
    admin(&["add-user", ALICE]);
    let token = admin(&["token", ALICE, "latency"]);
    let token_file = work.join("alice.token");
    write(&token_file, token["token"].as_str().expect("token"));
    set_mode(&token_file, 0o600);

    // --- alice's agent, with only the front-end socket. It reaches its
    // server over wss at mimid's own listener, trusting the throwaway CA
    // through `[server_tls] roots` (bead mimid-9ebz).
    let state = work.join("agent");
    std::fs::create_dir_all(&state).expect("agent dir");
    set_mode(&state, 0o700);
    let agent_config = work.join("agent.toml");
    write(
        &agent_config,
        &format!(
            r#"server_url = "https://{MIMID}:8444"
user_uri = "{ALICE}"
token_file = "{token}"
state_dir = "{state}"
invites = "any"
key_packages = 2

[server_tls]
roots = ["{ca}"]

[jmap]
enabled = false

[frontend]
enabled = true
"#,
            token = token_file.display(),
            state = state.display(),
            ca = c("ca.pem"),
        ),
    );
    let agent_env: Vec<(&str, String)> = vec![
        ("MIMID_LOG_FORMAT", "json".to_owned()),
        (
            "RUST_LOG",
            std::env::var("AGENT_LOG").unwrap_or_else(|_| "info".to_owned()),
        ),
    ];
    let _agent = spawn(
        "agent",
        &env("AGENT"),
        &[&agent_config.display().to_string()],
        &agent_env,
        &logs,
        &tx,
    );
    lines
        .until(0, "the agent's front-end socket", |l| {
            json(l).is_some_and(|j| j.event() == "frontend_socket_listening")
        })
        .await;

    // --- erin.
    let tree_cmd = format!(
        "python3 -I {} {}",
        work.join("tree.py").display(),
        mimid_dir.join("mimid.sqlite").display()
    );
    write(
        &work.join("tree.py"),
        "import sqlite3, sys\n\
         c = sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True)\n\
         r = c.execute('SELECT hex(ratchet_tree) FROM room WHERE room_id = ?', (sys.argv[2],)).fetchone()\n\
         sys.exit('no such room: ' + sys.argv[2]) if r is None else print(r[0])\n",
    );
    let erin_env: Vec<(&str, String)> = vec![
        ("LANE", "https://localhost:8445".to_owned()),
        ("LANE_SEED", seed),
        ("LANE_CA", c("ca.pem")),
        ("ERIN", ERIN.to_owned()),
        ("ALICE", ALICE.to_owned()),
        ("TREE_CMD", tree_cmd),
        ("KEY_PACKAGES", "4".to_owned()),
        ("HOST", if haven_hosts { "1" } else { "0" }.to_owned()),
    ];
    if haven_hosts {
        // erin fetches alice's KeyPackage as soon as she starts: the
        // agent has to have uploaded one.
        lines
            .until(0, "alice's KeyPackage on mimid's hub", |l| {
                json(l).is_some_and(|j| j.event() == "key_package_uploaded")
            })
            .await;
    }
    let _erin = spawn("erin", &erin_bin, &["run"], &erin_env, &logs, &tx);
    lines
        .until(0, "erin ready", |l| {
            erin_json(l).is_some_and(|v| v["ev"] == "ready")
        })
        .await;

    let token = std::fs::read(state.join("agent-token")).expect("agent token");
    let client = Client::connect(
        Config::new(
            state.join("frontend.sock"),
            "latency",
            "one",
            token.trim_ascii().to_vec(),
        ),
        None,
    )
    .await
    .expect("front-end socket");
    let mut ticks = client.subscribe();
    let room_key = if haven_hosts {
        // --- the room: erin's, on mimihubd, with alice invited; the
        // agent joins it from the Welcome mimid's follower hands it.
        let hosted = lines
            .until(0, "erin's room", |l| {
                erin_json(l).is_some_and(|v| v["ev"] == "hosted")
            })
            .await;
        eprintln!("erin hosted: {}", lines.seen[hosted].text);
        let uri = erin_json(&lines.seen[hosted]).expect("JSON")["room"]
            .as_str()
            .expect("room")
            .to_owned();
        loop {
            let found = client
                .state()
                .rooms
                .values()
                .find(|r| r.uri == uri && r.status == RoomStatus::Active)
                .map(|r| r.key.clone());
            if let Some(key) = found {
                eprintln!("alice joined {uri}");
                break key;
            }
            match tokio::time::timeout(STUCK, ticks.recv()).await {
                Ok(Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
                Ok(Err(e)) => panic!("the mirror's feed closed: {e}"),
                Err(_) => {
                    lines.drain();
                    for line in lines.seen.iter().rev().take(60).rev() {
                        eprintln!("{} {} {}", line.at, line.src, line.text);
                    }
                    panic!("alice's agent did not join {uri} in {STUCK:?}");
                }
            }
        }
    } else {
        // --- the room: alice's, on mimid's hub, with erin invited.
        let room = client
            .create_room(client.new_key(), "latency", &[ERIN.to_owned()])
            .await
            .expect("create_room");
        eprintln!("room {} created", room.uri);
        let joined = lines
            .until(0, "erin's join", |l| {
                erin_json(l).is_some_and(|v| v["ev"] == "joined")
            })
            .await;
        eprintln!("erin joined: {}", lines.seen[joined].text);
        room.key
    };

    // --- the exchanges.
    let mut exchanges = Vec::new();
    for i in 0..warmup + n {
        lines.drain();
        let start = lines.seen.len();
        let text = format!("ping {i}");
        let pong = format!("pong {i}");
        let t0 = now_us();
        client
            .send_with(
                client.new_key(),
                &room_key,
                &text,
                &[],
                MessageExpiry::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("send {i}: {e}"));
        let send_returned = now_us();
        let (t_end, received_at) = loop {
            let found = client
                .state()
                .messages
                .values()
                .find(|m| m.body == pong)
                .map(|m| m.received_at);
            if let Some(received_at) = found {
                break (now_us(), received_at);
            }
            match tokio::time::timeout(STUCK, ticks.recv()).await {
                Ok(Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
                Ok(Err(e)) => panic!("the mirror's feed closed: {e}"),
                Err(_) => {
                    lines.drain();
                    for line in lines.seen[start..].iter() {
                        eprintln!("{} {} {}", line.at, line.src, line.text);
                    }
                    panic!("no {pong} in {STUCK:?}");
                }
            }
        };
        if haven_hosts {
            // Quiet before the next: erin has logged her answer (her
            // lane call returned), and mimid's follower has taken both
            // of mimihubd's notifies of the exchange, alice's own message
            // and the reply, so mimihubd's queue to mimid is empty.
            // mimihubd sends erin no echo of her own message (fanout.rs
            // skips the sender's local queue).
            lines
                .until(start, "erin's answer", |l| {
                    erin_json(l)
                        .is_some_and(|v| v["ev"] == "ping" && v["n"] == i.to_string().as_str())
                })
                .await;
            let mut notifies = 0;
            lines
                .until(start, "mimihubd's two notifies", |l| {
                    if json(l).is_some_and(|j| j.event() == "fanout_accepted") {
                        notifies += 1;
                    }
                    notifies >= 2
                })
                .await;
        } else {
            // Quiet before the next: erin has the echo of her own reply
            // (mimid's hub fans every message out to every member's
            // provider, the sender's too), so the hub's queue to Haven is
            // empty and nothing of this exchange overlaps the next.
            lines
                .until(start, "erin's echo", |l| {
                    erin_json(l).is_some_and(|v| v["ev"] == "own" || v["ev"] == "undecrypted")
                })
                .await;
            // ...and mimid's hub has logged all four deliveries of the
            // exchange done: each message to Haven and to its own provider
            // (alice's agent gets her own message back too).
            let (mut to_haven, mut local) = (0, 0);
            lines
                .until(start, "the exchange's four fanout deliveries", |l| {
                    if let Some(j) = json(l).filter(|j| j.message() == "fanout delivered") {
                        match j.field("domain").and_then(Value::as_str) {
                            Some(HAVEN) => to_haven += 1,
                            Some(MIMID) => local += 1,
                            _ => {}
                        }
                    }
                    to_haven >= 2 && local >= 2
                })
                .await;
        }
        lines.drain();
        let mut exchange = Exchange {
            t0,
            send_returned,
            t_end,
            reply_received_at_ms: u128::from(received_at),
            ..Exchange::default()
        };
        if haven_hosts {
            read_haven_exchange(&lines.seen[start..], i, &mut exchange);
        } else {
            read_exchange(&lines.seen[start..], i, &mut exchange);
        }
        exchanges.push(exchange);
        if (i + 1) % 50 == 0 {
            eprintln!("{} exchanges", i + 1);
        }
    }
    let (hops, title) = if haven_hosts {
        (HAVEN_HOPS, "Room on mimihubd (erin's), alice on mimid")
    } else {
        (HOPS, "Room on mimid's hub (alice's), erin on mimihubd")
    };
    report(&exchanges[warmup..], hops, title, &out);
    for name in ["haven", "mimid", "agent", "erin"] {
        let _ = std::fs::copy(
            logs.join(format!("{name}.log")),
            out.join(format!("{name}.log")),
        );
    }
}

/// Fills `x` from the lines of exchange `i`, in the order each source
/// wrote them.
fn read_exchange(lines: &[Line], i: usize, x: &mut Exchange) {
    let mut accepted = Vec::new();
    let mut haven_done = Vec::new();
    let mut local_done = Vec::new();
    let mut haven_lines = Vec::new();
    for line in lines {
        if let Some(j) = json(line) {
            if line.src != "mimid" {
                continue;
            }
            if j.event() == "message_accepted" {
                accepted.push(j.at);
            } else if j.message() == "fanout delivered" {
                match j.field("domain").and_then(Value::as_str) {
                    Some(HAVEN) => haven_done.push(j.at),
                    Some(MIMID) => local_done.push(j.at),
                    _ => {}
                }
            } else if j.message() == "peer call completed"
                && j.span_field("fanout_attempt", "domain")
                    .and_then(Value::as_str)
                    == Some(HAVEN)
                && x.notify_ms == 0
                && let Some(ms) = j.field("elapsed_ms").and_then(Value::as_u64)
            {
                x.notify_ms = u128::from(ms);
            }
        } else if line.src == "haven" && line.text.starts_with("[mimihubd] notify:") {
            haven_lines.push(line.at);
        } else if let Some(v) = erin_json(line)
            && v["ev"] == "ping"
            && v["n"].as_str() == Some(&i.to_string())
        {
            let t = |k: &str| v[k].as_u64().map_or(0, u128::from);
            x.erin_woken = t("t_wait");
            x.erin_fetched = t("t_fetched");
            x.erin_decrypted = t("t_decrypted");
            x.erin_send = t("t_send");
            x.erin_sent = t("t_sent");
            x.lane_status = v["status"].as_u64().unwrap_or(0);
        }
    }
    let mut take = |what: &str, list: &[u128], want: usize| -> Vec<u128> {
        if list.len() != want {
            x.anomalies
                .push(format!("{what}: {} lines, {want} expected", list.len()));
        }
        list.to_vec()
    };
    let accepted = take("message_accepted", &accepted, 2);
    let haven_done = take("fanout delivered to Haven", &haven_done, 2);
    let local_done = take("fanout delivered locally", &local_done, 2);
    let haven_lines = take("mimihubd notify", &haven_lines, 2);
    x.hub_accepted = accepted.first().copied().unwrap_or(0);
    x.hub_accepted_reply = accepted.get(1).copied().unwrap_or(0);
    x.notify_done = haven_done.first().copied().unwrap_or(0);
    x.haven_notified = haven_lines.first().copied().unwrap_or(0);
    x.local_delivered_reply = local_done.get(1).copied().unwrap_or(0);
    if x.erin_decrypted == 0 {
        x.anomalies.push("no line from erin for it".to_owned());
    }
}

/// Fills `x` from the lines of exchange `i` in a room on mimihubd.
fn read_haven_exchange(lines: &[Line], i: usize, x: &mut Exchange) {
    let mut haven_accepted = Vec::new();
    let mut notifies = Vec::new();
    for line in lines {
        if let Some(j) = json(line) {
            if line.src != "mimid" {
                continue;
            }
            if j.event() == "fanout_accepted" {
                notifies.push(j.at);
            } else if j.message() == "peer call completed"
                && j.span_field("peer_call", "endpoint")
                    .and_then(Value::as_str)
                    == Some("submitMessage")
                && x.relay_ms == 0
                && let Some(ms) = j.field("elapsed_ms").and_then(Value::as_u64)
            {
                x.relay_ms = u128::from(ms);
            }
        } else if line.src == "haven"
            && line
                .text
                .starts_with("[mimi-activity] method=POST route=/mimi/pl/submitMessage/")
        {
            if line.text.ends_with("status=200") {
                haven_accepted.push(line.at);
            } else {
                x.anomalies.push(format!("mimihubd: {}", line.text));
            }
        } else if let Some(v) = erin_json(line)
            && v["ev"] == "ping"
            && v["n"].as_str() == Some(&i.to_string())
        {
            let t = |k: &str| v[k].as_u64().map_or(0, u128::from);
            x.erin_woken = t("t_wait");
            x.erin_fetched = t("t_fetched");
            x.erin_decrypted = t("t_decrypted");
            x.erin_send = t("t_send");
            x.erin_sent = t("t_sent");
            x.lane_status = v["status"].as_u64().unwrap_or(0);
        }
    }
    if haven_accepted.len() != 1 {
        x.anomalies.push(format!(
            "mimihubd submitMessage: {} lines, 1 expected",
            haven_accepted.len()
        ));
    }
    // mimihubd's queue to mimid for the room is FIFO, one head at a time
    // (outbox.rs): alice's own message comes back first, then the reply.
    if notifies.len() != 2 {
        x.anomalies.push(format!(
            "fanout_accepted: {} lines, 2 expected",
            notifies.len()
        ));
    }
    x.haven_accepted = haven_accepted.first().copied().unwrap_or(0);
    x.echo_accepted = notifies.first().copied().unwrap_or(0);
    x.reply_accepted = notifies.get(1).copied().unwrap_or(0);
    if x.erin_decrypted == 0 {
        x.anomalies.push("no line from erin for it".to_owned());
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// Microseconds `to - from`, or `None` if either is missing or they are
/// out of order.
fn span(from: u128, to: u128) -> Option<f64> {
    (from != 0 && to != 0 && to >= from).then(|| (to - from) as f64)
}

/// Microseconds `to - from`, negative when `to` came first; `None` if
/// either is missing.
fn signed_span(from: u128, to: u128) -> Option<f64> {
    (from != 0 && to != 0).then_some(to as f64 - from as f64)
}

/// The rows of the report: a name, what it measures, and how.
type Hop = (&'static str, &'static str, fn(&Exchange) -> Option<f64>);

/// The hops of a room on mimihubd, named as in [`HOPS`] where they
/// measure the same stretch.
const HAVEN_HOPS: &[Hop] = &[
    (
        "F1",
        "alice's agent sends -> mimihubd answered mimid's relay of it (front-end call, encrypt, live stream, mimid's follower relays over HTTPS+mTLS, mimihubd checks, writes, queues) [log, stamped on read]",
        |x| span(x.t0, x.haven_accepted),
    ),
    (
        "F1'",
        "alice's agent sends -> send returns to the front end (mimihubd's answer back at the agent)",
        |x| span(x.t0, x.send_returned),
    ),
    (
        "F1''",
        "mimid's relay of it to mimihubd, request to response (peer call elapsed_ms, ms resolution)",
        |x| (x.relay_ms > 0).then(|| (x.relay_ms * 1000) as f64),
    ),
    (
        "F3",
        "mimihubd answered the relay -> erin's events/wait answered (signed: mimihubd queues the event before it answers)",
        |x| signed_span(x.haven_accepted, x.erin_woken),
    ),
    ("F4", "erin's events/fetch round trip", |x| {
        span(x.erin_woken, x.erin_fetched)
    }),
    (
        "F5",
        "erin decrypts (OpenMLS process_message, content decode)",
        |x| span(x.erin_fetched, x.erin_decrypted),
    ),
    (
        "FWD",
        "forward total: alice's agent sends -> erin has it decrypted",
        |x| span(x.t0, x.erin_decrypted),
    ),
    (
        "E",
        "mimihubd answered the relay -> mimid's follower took mimihubd's notify of alice's own message (off the path) [log]",
        |x| span(x.haven_accepted, x.echo_accepted),
    ),
    ("R1", "erin builds and encrypts the reply", |x| {
        span(x.erin_decrypted, x.erin_send)
    }),
    (
        "R2'",
        "erin's lane submitMessage round trip (mimihubd checks, writes, queues; no relay)",
        |x| span(x.erin_send, x.erin_sent),
    ),
    (
        "R3",
        "erin's lane submitMessage -> mimid's follower took mimihubd's notify of the reply (mimihubd's outbox, HTTPS+mTLS, mimid's follower stores) [log]",
        |x| span(x.erin_send, x.reply_accepted),
    ),
    (
        "R4",
        "mimid's follower took the reply -> pong in alice's front-end mirror (live stream, agent decrypts, stores, feed)",
        |x| span(x.reply_accepted, x.t_end),
    ),
    (
        "BACK",
        "reply total: erin sends -> pong in alice's front end",
        |x| span(x.erin_send, x.t_end),
    ),
    (
        "RTT",
        "round trip: alice sends -> pong in alice's front end",
        |x| span(x.t0, x.t_end),
    ),
];

const HOPS: &[Hop] = &[
    (
        "F1",
        "alice's agent sends -> mimid hub accepted (front-end call, encrypt, live stream, hub checks and write) [log]",
        |x| span(x.t0, x.hub_accepted),
    ),
    (
        "F1'",
        "alice's agent sends -> send returns to the front end (hub's answer back at the agent)",
        |x| span(x.t0, x.send_returned),
    ),
    (
        "F2",
        "mimid hub accepted -> mimihubd wrote notify 201 (fanout pickup, HTTPS+mTLS to Haven, Haven's notify) [log, stamped on read]",
        |x| span(x.hub_accepted, x.haven_notified),
    ),
    (
        "F2'",
        "mimid hub's notify to Haven, request to response (peer call elapsed_ms, ms resolution)",
        |x| (x.notify_ms > 0).then(|| (x.notify_ms * 1000) as f64),
    ),
    (
        "F2''",
        "mimihubd notify 201 -> mimid hub has the notify marked delivered (off the path to erin) [log]",
        |x| span(x.haven_notified, x.notify_done),
    ),
    (
        "F3",
        "mimihubd notify 201 -> erin's events/wait answered (event stream wakeup, long poll)",
        |x| span(x.haven_notified, x.erin_woken),
    ),
    ("F4", "erin's events/fetch round trip", |x| {
        span(x.erin_woken, x.erin_fetched)
    }),
    (
        "F5",
        "erin decrypts (OpenMLS process_message, content decode)",
        |x| span(x.erin_fetched, x.erin_decrypted),
    ),
    (
        "FWD",
        "forward total: alice's agent sends -> erin has it decrypted",
        |x| span(x.t0, x.erin_decrypted),
    ),
    ("R1", "erin builds and encrypts the reply", |x| {
        span(x.erin_decrypted, x.erin_send)
    }),
    (
        "R2",
        "erin's lane submitMessage -> mimid hub accepted (Haven's lane, Haven relays to mimid's hub) [log]",
        |x| span(x.erin_send, x.hub_accepted_reply),
    ),
    (
        "R2'",
        "erin's lane submitMessage round trip (Haven waits for mimid's answer)",
        |x| span(x.erin_send, x.erin_sent),
    ),
    (
        "R3",
        "mimid hub accepted reply -> local fanout to alice's stream done [log]",
        |x| span(x.hub_accepted_reply, x.local_delivered_reply),
    ),
    (
        "R4",
        "local fanout done -> pong in alice's front-end mirror (live stream, agent decrypts, stores, feed)",
        |x| span(x.local_delivered_reply, x.t_end),
    ),
    (
        "BACK",
        "reply total: erin sends -> pong in alice's front end",
        |x| span(x.erin_send, x.t_end),
    ),
    (
        "RTT",
        "round trip: alice sends -> pong in alice's front end",
        |x| span(x.t0, x.t_end),
    ),
];

fn quantile(sorted: &[f64], q: f64) -> f64 {
    // Nearest rank.
    let rank = ((q * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

fn report(exchanges: &[Exchange], hops: &[Hop], title: &str, out: &Path) {
    let clean: Vec<&Exchange> = exchanges
        .iter()
        .filter(|x| x.anomalies.is_empty())
        .collect();
    let mut table = format!(
        "{title}: {} exchanges measured, {} of the expected shape; times in ms\n\n| hop | min | median | p95 | max | mean | what |\n|---|---|---|---|---|---|---|\n",
        exchanges.len(),
        clean.len()
    );
    let mut csv = String::from("i");
    for (name, _, _) in hops {
        csv.push_str(&format!(",{name}_us"));
    }
    csv.push_str(",t0_us,reply_received_at_ms,lane_status\n");
    let mut statuses: BTreeMap<u64, usize> = BTreeMap::new();
    for (k, x) in exchanges.iter().enumerate() {
        csv.push_str(&k.to_string());
        for (_, _, f) in hops {
            csv.push_str(&format!(
                ",{}",
                f(x).map_or(String::new(), |v| format!("{v:.0}"))
            ));
        }
        csv.push_str(&format!(
            ",{},{},{}\n",
            x.t0, x.reply_received_at_ms, x.lane_status
        ));
        *statuses.entry(x.lane_status).or_default() += 1;
    }
    let statuses =
        format!("\nerin's lane submitMessage answered (HTTP status: exchanges): {statuses:?}\n");
    for (name, what, f) in hops {
        let mut values: Vec<f64> = clean.iter().filter_map(|x| f(x)).collect();
        if values.is_empty() {
            table.push_str(&format!("| {name} | - | - | - | - | - | {what} |\n"));
            continue;
        }
        values.sort_by(f64::total_cmp);
        let ms = |v: f64| v / 1000.0;
        let mean = values.iter().sum::<f64>() / values.len() as f64;
        table.push_str(&format!(
            "| {name} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} | {what} |\n",
            ms(values[0]),
            ms(quantile(&values, 0.5)),
            ms(quantile(&values, 0.95)),
            ms(values[values.len() - 1]),
            ms(mean),
        ));
    }
    table.push_str(&statuses);
    let mut anomalies: BTreeMap<String, usize> = BTreeMap::new();
    for x in exchanges {
        for a in &x.anomalies {
            *anomalies.entry(a.clone()).or_default() += 1;
        }
    }
    if !anomalies.is_empty() {
        table.push_str("\nExchanges left out:\n");
        for (a, count) in anomalies {
            table.push_str(&format!("- {count} x {a}\n"));
        }
    }
    println!("{table}");
    write(&out.join("latency.md"), &table);
    write(&out.join("latency.csv"), &csv);
}
