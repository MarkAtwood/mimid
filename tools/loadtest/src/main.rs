//! An offline load test against a real multi-user mimid-agent and a
//! real hub, in this process (bead mimid-q13m).
//!
//! The daemon is `mimid_agent::Daemon` with every enabled user of its
//! `users` table; the hub is `mimid_server`'s real stack over loopback,
//! wired as `mimid-server`'s `main.rs` wires it (the same components as
//! `crates/mimid-agent/tests/common/mod.rs`). No external network, no
//! listener but loopback. Setup uses the stores the daemon serves
//! directly; the measured phases run the daemon's own loops, live
//! streams, syncs and write gate, and writes go through each user's
//! store exactly as a front end's would.
//!
//! Scenarios:
//! - `one-room`: N local users, G of them in one room, `messages` at an
//!   aggregate `rate`, from `senders` of the members in turn;
//! - `mixed-rooms`: M rooms of `room-size` members (overlapping when
//!   they do not fit), the same aggregate rate spread over them;
//! - `commit-storm`: concurrent self-updates in a large room, then
//!   leaves and re-joins;
//! - `cold-start`: stop the N-user daemon, let a separate one-user
//!   agent put a backlog in the shared room, start all N and time
//!   all-caught-up;
//! - `catch-up`: only one user is in a room with a large backlog; after
//!   the restart the other users send while that user catches up.
//!
//! # Waits
//!
//! Every wait is on an event: a store's change feed, a `watch`, a
//! barrier, or a task's completion. The one clock is the send pacer
//! (`tokio::time::interval`, which schedules sends; it never stands in
//! for "the message arrived"). A generous `STUCK` timeout wraps each
//! scenario as a watchdog: it turns a lost message or a bug into a
//! failure instead of an endless run, and is not used to pace anything.
//!
//! # Limitations
//!
//! - The hub and the daemon share this process, so `/proc/self/io` and
//!   CPU figures cover both, and the process's peak RSS includes setup.
//!   The agent's own SQLite file and OpenMLS rows are measured apart.
//! - The server uses `Store::open` (synchronous = FULL), as `mimid`
//!   does; the agent's store uses its production settings. It is one
//!   host, one process, loopback: no network latency, no separate
//!   machine's page cache, no TLS.
//! - Latency is measured from just before `Store::send` to the moment
//!   the recipient's store's change feed publishes the message. It
//!   excludes a front-end transport (IRC/JMAP) and a client's render.
//! - `mimid.agent.*` instrument percentiles are read from their
//!   one-minute sliding window, which also contains setup work; their
//!   counts are deltas. Gate metrics are exact per phase.
//! - OpenMLS state bytes are `LENGTH` of its group-scoped blobs per
//!   (owner, group), not SQLite pages; the agent's file size is the
//!   physical counterpart.
//! - Cold-start timing starts before `Daemon::start` and ends when
//!   every store has the last backlog message; it includes opening
//!   every user's agent.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use mimid_agent::{Config, Daemon};
use mimid_agent_core::write_gate::{self, WriteGate};
use mimid_agent_core::{Tenant, latency};
use mimid_agent_store::Store;
use mimid_agent_store::action::RoomAccess;
use mimid_agent_store::record::RoomStatus;
use mimid_server::budget::ConnectionBudget;
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::connections::{ConnectionLimits, Connections};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::store::Store as ServerStore;
use mimid_server::stream::{self, StreamOptions};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Barrier, oneshot, watch};
use tokio::task::JoinHandle;

/// Bound on one whole scenario, so a lost message or a bug is a failure
/// rather than a run that never ends. Not a wait for an expected event:
/// those are all event-driven.
const STUCK: Duration = Duration::from_secs(30 * 60);
const DOMAIN: &str = "a.example";

/// A request whose answer identifies the accept loop that served it.
#[cfg(test)]
const ACCEPT_PROBE: &str = "/__loadtest/accept-path";

/// The answer to [`ACCEPT_PROBE`]: 204 through `mimid_server::net::serve`,
/// 500 through a bare listener.
#[cfg(test)]
async fn accept_probe(request: axum::extract::Request) -> axum::http::StatusCode {
    if request
        .extensions()
        .get::<mimid_server::connections::ConnectionHandle>()
        .is_some()
    {
        axum::http::StatusCode::NO_CONTENT
    } else {
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    }
}

/// Accepts one real connection on `listener` through production's accept
/// helper and requires Nagle's algorithm off on it. The same listener is
/// then handed to `mimid_server::net::serve`. In a test build an
/// `ACCEPT_PROBE` request checks that the server really uses that accept
/// path.
async fn assert_nodelay_on_accepted(listener: &tokio::net::TcpListener) {
    let addr = listener.local_addr().unwrap();
    let ((stream, _), client) = tokio::time::timeout(Duration::from_secs(10), async {
        let accepted = mimid_server::net::accept(listener);
        let connected = tokio::net::TcpStream::connect(addr);
        tokio::join!(accepted, connected)
    })
    .await
    .expect("the loopback nodelay probe connects");
    let _client = client.unwrap();
    assert!(
        stream.nodelay().unwrap(),
        "accepted socket does not have TCP_NODELAY"
    );
}

#[derive(Debug, Clone)]
struct Opt {
    scenario: String,
    users: Option<usize>,
    group_size: Option<usize>,
    rooms: Option<usize>,
    room_size: Option<usize>,
    messages: Option<usize>,
    rate: Option<f64>,
    senders: Option<usize>,
    backlog: Option<usize>,
    commits: Option<usize>,
    storm_users: Option<usize>,
    key_packages: u32,
    sync_ms: u64,
    shards: usize,
    work_dir: Option<PathBuf>,
    out: Option<PathBuf>,
    keep: bool,
    label: Option<String>,
}

impl Opt {
    fn parse() -> Result<Self> {
        let mut opt = Self {
            scenario: String::new(),
            users: None,
            group_size: None,
            rooms: None,
            room_size: None,
            messages: None,
            rate: None,
            senders: None,
            backlog: None,
            commits: None,
            storm_users: None,
            key_packages: 3,
            sync_ms: 100,
            shards: 1,
            work_dir: None,
            out: None,
            keep: false,
            label: None,
        };
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            if arg == "--keep" {
                opt.keep = true;
                continue;
            }
            if arg == "--help" || arg == "-h" {
                usage();
                std::process::exit(0);
            }
            if let Some(flag) = arg.strip_prefix("--") {
                let (key, value) = match flag.split_once('=') {
                    Some((key, value)) => (key.to_owned(), value.to_owned()),
                    None => (
                        flag.to_owned(),
                        args.next()
                            .with_context(|| format!("--{flag} needs a value"))?,
                    ),
                };
                let number = |what: &str| -> Result<usize> {
                    value.parse().with_context(|| format!("--{what} {value}"))
                };
                match key.as_str() {
                    "users" => opt.users = Some(number("users")?),
                    "group-size" => opt.group_size = Some(number("group-size")?),
                    "rooms" => opt.rooms = Some(number("rooms")?),
                    "room-size" => opt.room_size = Some(number("room-size")?),
                    "messages" => opt.messages = Some(number("messages")?),
                    "rate" => {
                        opt.rate = Some(value.parse().with_context(|| format!("--rate {value}"))?)
                    }
                    "senders" => opt.senders = Some(number("senders")?),
                    "backlog" => opt.backlog = Some(number("backlog")?),
                    "commits" => opt.commits = Some(number("commits")?),
                    "storm-users" => opt.storm_users = Some(number("storm-users")?),
                    "key-packages" => opt.key_packages = number("key-packages")? as u32,
                    "sync-ms" => opt.sync_ms = number("sync-ms")? as u64,
                    "shards" => opt.shards = number("shards")?,
                    "work-dir" => opt.work_dir = Some(PathBuf::from(value)),
                    "out" => opt.out = Some(PathBuf::from(value)),
                    "label" => opt.label = Some(value),
                    _ => bail!("unknown option --{key}"),
                }
                continue;
            }
            if !opt.scenario.is_empty() {
                bail!("unexpected argument {arg}");
            }
            opt.scenario = arg;
        }
        if opt.scenario.is_empty() {
            usage();
            bail!("a scenario is required");
        }
        Ok(opt)
    }

    fn users(&self) -> usize {
        self.users.unwrap_or(10)
    }

    fn group_size(&self) -> usize {
        self.group_size.unwrap_or_else(|| self.users())
    }

    fn rooms(&self) -> usize {
        self.rooms.unwrap_or(2)
    }

    fn room_size(&self) -> usize {
        self.room_size
            .unwrap_or_else(|| (self.users() / self.rooms().max(1)).max(2))
    }

    fn messages(&self) -> usize {
        self.messages.unwrap_or(100)
    }

    fn rate(&self) -> f64 {
        self.rate.unwrap_or(20.0)
    }

    fn senders(&self) -> usize {
        self.senders.unwrap_or(4)
    }

    fn backlog(&self) -> usize {
        self.backlog.unwrap_or(200)
    }

    fn shards(&self) -> usize {
        self.shards.max(1)
    }

    fn commits(&self) -> usize {
        self.commits.unwrap_or(20)
    }

    fn storm_users(&self) -> usize {
        self.storm_users.unwrap_or(8)
    }
}

fn usage() {
    eprintln!(
        "usage: mimid-loadtest <one-room|mixed-rooms|commit-storm|cold-start|catch-up> [options]\n\
         \n\
         options:\n\
           --users N           local users in the daemon (default 10)\n\
           --group-size G      members of the one room (default: users)\n\
           --rooms M           rooms in mixed-rooms (default 2)\n\
           --room-size G       members per mixed room (default: users/M)\n\
           --messages N        messages in the measured send phase (default 100)\n\
           --rate R            aggregate messages/second, 0 = as fast as possible (default 20)\n\
           --senders S         senders per room, in turn (default 4)\n\
           --backlog N         messages waiting at cold start / for the catch-up user (default 200)\n\
           --commits N         updates in the Commit storm (default 20)\n\
           --storm-users N     members making those updates at once (default 8)\n\
           --key-packages N    KeyPackages each user keeps published (default 3)\n\
           --sync-ms N         fallback sync interval (default 100)\n\
           --work-dir DIR      where state goes (default: a fresh directory in the temp dir)\n\
           --out FILE          write the JSON result here as well as stdout\n\
           --label TEXT        a label in the result\n\
           --keep              keep the work directory"
    );
}

fn main() -> Result<()> {
    let opt = Opt::parse()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(
            std::thread::available_parallelism()
                .map_or(4, |n| n.get())
                .max(4),
        )
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        tokio::time::timeout(STUCK, run(opt.clone()))
            .await
            .context("the scenario hit its STUCK watchdog")?
    });
    match result {
        Ok(value) => {
            let text = serde_json::to_string_pretty(&value)?;
            println!("{text}");
            Ok(())
        }
        Err(error) => {
            eprintln!("load test failed: {error:#}");
            std::process::exit(1);
        }
    }
}

struct WorkDir {
    path: PathBuf,
    keep: bool,
}

impl WorkDir {
    fn make(opt: &Opt) -> Result<Self> {
        let path = match &opt.work_dir {
            Some(path) => {
                std::fs::create_dir_all(path)?;
                path.clone()
            }
            None => {
                let base = std::env::temp_dir();
                let unique = format!(
                    "mimid-loadtest-{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                );
                let path = base.join(unique);
                private_dir(&path)?;
                path
            }
        };
        Ok(Self {
            path,
            keep: opt.keep,
        })
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if self.keep {
            eprintln!("kept work directory {}", self.path.display());
        } else {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

async fn run(opt: Opt) -> Result<Value> {
    let started = Instant::now();
    let work = WorkDir::make(&opt)?;
    let users = opt.users();
    if users == 0 {
        bail!("--users must be at least 1");
    }
    if opt.shards() > users {
        bail!("--shards cannot exceed --users");
    }
    let uris: Vec<String> = (0..users).map(|i| user_uri(&format!("load-{i}"))).collect();
    let loadgen_uri = user_uri("loadgen");
    let mut server_users = uris.clone();
    server_users.push(loadgen_uri.clone());
    let server_dir = work.path.join("hub");
    std::fs::create_dir_all(&server_dir)?;
    let server = Server::start(&server_dir, &server_users).await?;
    let layout = Layout::make(&work, &server, &opt, &uris).await?;
    let loadgen_state = work.path.join("loadgen");
    let loadgen = start_single(
        &loadgen_state,
        &server,
        &loadgen_uri,
        &server.tokens[users],
        &opt,
    )
    .await?;

    let outcome = match opt.scenario.as_str() {
        "one-room" => one_room(&opt, &work, &uris, &layout).await?,
        "mixed-rooms" => mixed_rooms(&opt, &work, &uris, &layout).await?,
        "commit-storm" => commit_storm(&opt, &work, &uris, &layout).await?,
        "cold-start" => cold_start(&opt, &work, &uris, &layout, &loadgen, &loadgen_uri).await?,
        "catch-up" => catch_up(&opt, &work, &uris, &layout, &loadgen, &loadgen_uri).await?,
        other => bail!("unknown scenario {other}"),
    };

    loadgen.stop().await?;
    let elapsed = started.elapsed();
    let mut result = outcome;
    result["scenario"] = json!(opt.scenario);
    result["label"] = json!(opt.label.clone().unwrap_or_else(|| opt.scenario.clone()));
    result["parameters"] = json!({
        "users": users,
        "group_size": opt.group_size(),
        "rooms": opt.rooms(),
        "room_size": opt.room_size(),
        "messages": opt.messages(),
        "rate": opt.rate(),
        "senders": opt.senders(),
        "backlog": opt.backlog(),
        "commits": opt.commits(),
        "storm_users": opt.storm_users(),
        "key_packages": opt.key_packages,
        "sync_ms": opt.sync_ms,
        "shards": opt.shards(),
    });
    result["storage_layout"] = json!(if opt.shards() == 1 {
        "single-file"
    } else {
        "prototype: one daemon per shard, each with a disjoint users table"
    });
    result["machine"] = json!({
        "logical_cpus": std::thread::available_parallelism().map_or(0, |n| n.get()),
        "mem_total_kb": mem_total_kb(),
        "work_dir": work.path.display().to_string(),
    });
    result["wall_clock_s"] = json!(elapsed.as_secs_f64());
    if let Some(path) = &opt.out {
        let text = serde_json::to_string_pretty(&result)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, text + "\n")?;
    }
    Ok(result)
}

fn user_uri(name: &str) -> String {
    format!("mimi://{DOMAIN}/u/{name}")
}

/// A directory only this user can reach, as the agent requires of a
/// state directory (0700); the work directory and every state
/// directory under it is made this way.
fn private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    Ok(())
}

/// The real hub, as `mimid-server`'s `main.rs` wires it, on loopback:
/// its protocol router, live stream, follower and fanout. Tokens are
/// issued for `users` in order.
struct Server {
    base: String,
    #[allow(dead_code)]
    addr: std::net::SocketAddr,
    tokens: Vec<String>,
    #[allow(dead_code)]
    store: ServerStore,
    #[allow(dead_code)]
    hub: Arc<Hub>,
}

impl Server {
    async fn start(dir: &Path, users: &[String]) -> Result<Self> {
        let domain = Domain::try_from(DOMAIN.to_owned())?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        assert_nodelay_on_accepted(&listener).await;
        let addr = listener.local_addr()?;
        let base_text = format!("http://{addr}");
        let base = BaseUrl::try_from(base_text.clone())?;
        let store = ServerStore::open(&dir.join(format!("{DOMAIN}.sqlite")), &domain).await?;
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let peers = || PeerClient::new(&domain, BTreeMap::new()).unwrap();
        let key_packages = Arc::new(KeyPackages::new(
            store.clone(),
            domain.clone(),
            Arc::clone(&clock),
        ));
        let follower = Arc::new(
            Follower::new(domain.clone(), store.clone(), Arc::clone(&clock))
                .with_peers(peers())
                .with_key_packages(Arc::clone(&key_packages)),
        );
        let fanout = Fanout::new(
            store.clone(),
            domain.clone(),
            peers(),
            Arc::clone(&follower),
            Arc::clone(&clock),
        )
        .spawn();
        let hub = Arc::new(
            Hub::open(store.clone(), domain.clone(), Arc::clone(&clock))
                .await?
                .with_fanout(fanout)
                .with_peers(peers())
                .with_base_url(base.clone())
                .with_local_key_material(Arc::clone(&key_packages) as _),
        );
        follower
            .set_relay(Relay::new(Arc::clone(&hub), peers()))
            .map_err(|_| anyhow::anyhow!("the follower already has a relay"))?;
        let mut tokens = Vec::with_capacity(users.len());
        for user in users {
            let account = store.create_account(&domain, user, 1).await?;
            let token = store.issue_token(&account, 2).await?;
            tokens.push(token.expose_secret());
        }
        let live = stream::router(
            &base,
            store.clone(),
            Arc::clone(&hub),
            Arc::clone(&follower),
            StreamOptions::default(),
        )?;
        let app = router(directory(&base), Arc::clone(&hub), follower).merge(live);
        #[cfg(test)]
        let app = app.route(ACCEPT_PROBE, axum::routing::get(accept_probe));
        // INVENTED, NOT FROM SPEC: every local user shares one loopback
        // source here. The production per-source ceiling is not what this
        // harness measures and would refuse the documented 300-user
        // scenario before it measures anything, so keep production's
        // accept path but no source ceiling (bead mimid-5yke).
        let source_limit = usize::MAX;
        let connections = Arc::new(Connections::new(ConnectionLimits {
            source_connections: source_limit,
            source_handshakes: source_limit,
            source_bodies: source_limit,
            boxed_peer_connections: source_limit,
            ..ConnectionLimits::default()
        }));
        tokio::spawn(mimid_server::net::serve(
            listener,
            None,
            app,
            connections,
            ConnectionBudget::with_limit(usize::MAX),
            std::future::pending(),
        ));
        Ok(Self {
            base: base_text,
            addr,
            tokens,
            store,
            hub,
        })
    }
}

fn table_config(server: &Server, state: &Path, opt: &Opt) -> Result<Config> {
    Ok(Config::parse(&format!(
        r#"
        server_url = "{}"
        state_dir = "{}"
        listen = "127.0.0.1:0"
        sync_interval_ms = {}
        key_packages = {}
        invites = "never"
        "#,
        server.base,
        state.display(),
        opt.sync_ms,
        opt.key_packages,
    ))?)
}

fn single_config(
    server: &Server,
    state: &Path,
    uri: &str,
    token: &str,
    opt: &Opt,
) -> Result<Config> {
    private_dir(state)?;
    let token_file = state.join("server-token");
    if let Some(parent) = token_file.parent() {
        private_dir(parent)?;
    }
    std::fs::write(&token_file, format!("{token}\n"))?;
    Ok(Config::parse(&format!(
        r#"
        server_url = "{}"
        user_uri = "{uri}"
        token_file = "{}"
        state_dir = "{}"
        listen = "127.0.0.1:0"
        sync_interval_ms = {}
        key_packages = {}
        invites = "never"
        "#,
        server.base,
        token_file.display(),
        state.display(),
        opt.sync_ms,
        opt.key_packages,
    ))?)
}

/// Makes the users' rows, as `mimid-agent users add` does, with their
/// global ids: the prototype gives every shard one authoritative id
/// space, as the design's root directory does. The first makes the
/// database, the rest are added beside it.
async fn enrol(state: &Path, uris: &[String], tokens: &[String], ids: &[i64]) -> Result<()> {
    let path = state.join(mimid_agent::DATABASE_FILE);
    mimid_agent_core::create_database_file(&path)?;
    let gate = WriteGate::of(&path);
    let turn = gate.turn().await;
    let connection = rusqlite::Connection::open(&path)?;
    connection.execute_batch(mimid_agent_core::users::SCHEMA)?;
    for ((uri, token), id) in uris.iter().zip(tokens).zip(ids) {
        let name = uri.rsplit('/').next().unwrap_or(uri);
        connection.execute(
            "INSERT INTO users (id, name, user_uri, live_token, scram_salt, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            rusqlite::params![id, name, uri, token, &[0u8; 16][..]],
        )?;
    }
    drop(turn);
    Ok(())
}

struct Running {
    stores: Vec<Arc<Store>>,
    stop: Vec<oneshot::Sender<()>>,
    tasks: Vec<JoinHandle<std::io::Result<()>>>,
}

impl Running {
    fn store(&self, user: usize) -> &Arc<Store> {
        &self.stores[user]
    }

    async fn stop(mut self) -> Result<()> {
        for stop in self.stop.drain(..) {
            let _ = stop.send(());
        }
        for task in self.tasks.drain(..) {
            task.await??;
        }
        Ok(())
    }
}

/// One simulated shard: a state directory with its own users table and
/// `mimid.sqlite`, opened by an existing multi-user `Daemon`.
///
/// This is a measurement prototype, not the production sharding design:
/// it uses one daemon per shard and therefore also duplicates the
/// shared auth/global tables. The hot state writers, WALs and write
/// gates are one per shard exactly as the design proposes.
struct Shard {
    state: PathBuf,
    config: Config,
    uris: Vec<String>,
}

/// The daemon(s) under test. One shard is the production single-file
/// layout at the path earlier runs used; several are the prototype.
struct Layout {
    shards: Vec<Shard>,
}

impl Layout {
    /// Enrols the users, round-robin over `opt.shards()` disjoint state
    /// directories, and builds each shard's daemon configuration.
    async fn make(work: &WorkDir, server: &Server, opt: &Opt, uris: &[String]) -> Result<Self> {
        let count = opt.shards();
        let mut shards = Vec::with_capacity(count);
        for shard in 0..count {
            let state = if count == 1 {
                work.path.join("agent")
            } else {
                work.path.join("agent-shards").join(format!("{shard:04}"))
            };
            private_dir(&state)?;
            let indices: Vec<usize> = (shard..uris.len()).step_by(count).collect();
            let shard_uris: Vec<String> = indices.iter().map(|&i| uris[i].clone()).collect();
            let tokens: Vec<String> = indices.iter().map(|&i| server.tokens[i].clone()).collect();
            let ids: Vec<i64> = indices.iter().map(|&i| i as i64 + 1).collect();
            enrol(&state, &shard_uris, &tokens, &ids).await?;
            let config = table_config(server, &state, opt)?;
            shards.push(Shard {
                state,
                config,
                uris: shard_uris,
            });
        }
        Ok(Self { shards })
    }

    /// Starts every shard and returns the stores ordered by `uris`.
    async fn start(&self, uris: &[String]) -> Result<Running> {
        let mut running = Running {
            stores: Vec::new(),
            stop: Vec::new(),
            tasks: Vec::new(),
        };
        let mut by_uri: BTreeMap<String, Arc<Store>> = BTreeMap::new();
        for shard in &self.shards {
            let daemon = Daemon::start(&shard.config).await?;
            if !daemon.not_started().is_empty() {
                bail!("users did not start: {:?}", daemon.not_started());
            }
            for uri in &shard.uris {
                let store = daemon
                    .store_of(uri)
                    .with_context(|| format!("{uri} did not start"))?;
                by_uri.insert(uri.clone(), Arc::clone(store));
            }
            let (stop, stopped) = oneshot::channel();
            running.tasks.push(tokio::spawn(daemon.serve(async move {
                let _ = stopped.await;
            })));
            running.stop.push(stop);
        }
        for uri in uris {
            let store = by_uri
                .remove(uri)
                .with_context(|| format!("{uri} has no store"))?;
            running.stores.push(store);
        }
        Ok(running)
    }

    fn state_paths(&self) -> Vec<PathBuf> {
        self.shards
            .iter()
            .map(|shard| shard.state.clone())
            .collect()
    }

    fn database_paths(&self) -> Vec<PathBuf> {
        self.state_paths()
            .into_iter()
            .map(|state| state.join(mimid_agent::DATABASE_FILE))
            .collect()
    }
}

async fn start_single(
    state: &Path,
    server: &Server,
    uri: &str,
    token: &str,
    opt: &Opt,
) -> Result<Running> {
    let config = single_config(server, state, uri, token, opt)?;
    let daemon = Daemon::start(&config).await?;
    let _addr = daemon
        .local_addr()
        .context("the load test needs the load generator's listener")?;
    let stores = vec![Arc::clone(daemon.store())];
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(daemon.serve(async move {
        let _ = stopped.await;
    }));
    Ok(Running {
        stores,
        stop: vec![stop],
        tasks: vec![task],
    })
}

#[derive(Clone)]
struct RoomSpec {
    uri: String,
    name: String,
    members: Vec<usize>,
}

/// Makes the rooms, one open-join room per member list: the first member
/// hosts, the rest join with an external Commit. Joins are sequential
/// (so each is at the hub's current epoch), then every member's store is
/// waited until it knows every participant.
async fn make_rooms(
    stores: &[Arc<Store>],
    uris: &[String],
    members: &[Vec<usize>],
    prefix: &str,
) -> Result<Vec<RoomSpec>> {
    let mut rooms = Vec::new();
    for (index, members) in members.iter().enumerate() {
        if members.is_empty() {
            continue;
        }
        let name = format!("{prefix}-{index}");
        let host = &stores[members[0]];
        let key = host.new_key();
        let room = host
            .create_room_with(
                key,
                &name,
                RoomAccess {
                    discoverable: false,
                    open_join: true,
                },
                &[],
            )
            .await
            .with_context(|| format!("hosting room {name}"))?;
        for &member in &members[1..] {
            let store = &stores[member];
            let mut agent = store.agent().lock().await;
            agent
                .join_open(&room.uri)
                .await
                .with_context(|| format!("{} joining {name}", uris[member]))?;
        }
        rooms.push(RoomSpec {
            uri: room.uri,
            name,
            members: members.clone(),
        });
    }
    // Now every member's record has caught up with every join.
    for room in &rooms {
        for &member in &room.members {
            let store = &stores[member];
            let wanted: Vec<&str> = room.members.iter().map(|&u| uris[u].as_str()).collect();
            wait_until(
                &format!("{} in {}", uris[member], room.name),
                store,
                |store| {
                    let state = store.state();
                    state.rooms().values().any(|candidate| {
                        candidate.uri == room.uri
                            && candidate.status == RoomStatus::Active
                            && wanted.iter().all(|uri| {
                                candidate
                                    .participants
                                    .iter()
                                    .any(|participant| participant.user == *uri)
                            })
                    })
                },
            )
            .await;
        }
    }
    Ok(rooms)
}

/// Waits on the store's change feed until `ready`: an event, never a
/// clock. A condition that never holds hangs here until the scenario's
/// watchdog, which is the honest outcome.
async fn wait_until(what: &str, store: &Store, ready: impl Fn(&Store) -> bool) {
    let mut changes = store.subscribe();
    let mut woken = 0u64;
    while !ready(store) {
        woken += 1;
        if woken.is_multiple_of(256) {
            eprintln!("waiting for {what}: the change feed moved {woken} times");
        }
        match changes.recv().await {
            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                assert!(ready(store), "the store closed before {what}");
                return;
            }
        }
    }
}

fn room_key(store: &Store, uri: &str) -> Result<String> {
    store
        .state()
        .room_of_uri(uri)
        .cloned()
        .with_context(|| format!("no room record for {uri}"))
}

fn room_keys(stores: &[Arc<Store>], rooms: &[RoomSpec]) -> Result<Vec<Vec<Option<String>>>> {
    let mut keys = vec![vec![None; rooms.len()]; stores.len()];
    for (r, room) in rooms.iter().enumerate() {
        for &member in &room.members {
            keys[member][r] = Some(room_key(&stores[member], &room.uri)?);
        }
    }
    Ok(keys)
}

#[derive(Clone, Copy)]
struct PlanItem {
    room: usize,
    sender: usize,
}

struct Plan {
    items: Vec<PlanItem>,
    /// The sender of each item, by item index: an observer does not
    /// count its own user's message as a received delivery.
    senders: Vec<usize>,
    expected: Vec<usize>,
}

/// `messages` items spread over `rooms`, sender rotating among the first
/// `senders` members of the room. Expected deliveries exclude the
/// sender's own copy.
fn plan(rooms: &[RoomSpec], senders: usize, messages: usize, users: usize) -> Plan {
    let mut items = Vec::with_capacity(messages);
    let mut senders_by_item = Vec::with_capacity(messages);
    let mut expected = vec![0; users];
    for i in 0..messages {
        let room = i % rooms.len();
        let members = &rooms[room].members;
        let sender = members[(i / rooms.len()) % senders.max(1).min(members.len())];
        for &member in members {
            if member != sender {
                expected[member] += 1;
            }
        }
        items.push(PlanItem { room, sender });
        senders_by_item.push(sender);
    }
    Plan {
        items,
        senders: senders_by_item,
        expected,
    }
}

struct Board {
    epoch: Instant,
    prefix: String,
    sent: Vec<AtomicU64>,
    done: watch::Sender<bool>,
}

impl Board {
    fn new(prefix: String, messages: usize) -> (Arc<Self>, watch::Receiver<bool>) {
        let (done, receiver) = watch::channel(false);
        let board = Arc::new(Self {
            epoch: Instant::now(),
            prefix,
            sent: (0..messages).map(|_| AtomicU64::new(0)).collect(),
            done,
        });
        (board, receiver)
    }

    fn now_us(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn mark_sent(&self, index: usize) -> u64 {
        let now = self.now_us();
        // 0 is the "not sent" sentinel.
        self.sent[index].store(now.saturating_add(1), Ordering::Release);
        now
    }

    fn sent_at(&self, index: usize) -> u64 {
        self.sent[index].load(Ordering::Acquire).saturating_sub(1)
    }

    fn body(&self, index: usize) -> String {
        format!("{}{index}", self.prefix)
    }

    fn index_of(&self, body: &str) -> Option<usize> {
        body.strip_prefix(&self.prefix)?.parse().ok()
    }

    fn finish(&self) {
        // `send_replace` keeps the value for a receiver that subscribes
        // later (a cold-start observer), unlike `send`, which fails and
        // stores nothing when there is no receiver yet.
        self.done.send_replace(true);
    }
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    latency_us: u64,
    seen_us: u64,
}

struct Observed {
    recipient: usize,
    samples: Vec<Sample>,
    seen: usize,
    finished_us: u64,
}

fn spawn_observers(
    board: &Arc<Board>,
    done: &watch::Receiver<bool>,
    stores: &[Arc<Store>],
    recipients: &[usize],
    barrier: &Arc<Barrier>,
    senders_by_item: &[usize],
    expected: &Arc<Vec<AtomicUsize>>,
) -> Vec<JoinHandle<Observed>> {
    let senders_by_item = senders_by_item.to_vec();
    let expected = Arc::clone(expected);
    recipients
        .iter()
        .map(|&recipient| {
            let board = Arc::clone(board);
            let mut done = done.clone();
            let store = Arc::clone(&stores[recipient]);
            let barrier = Arc::clone(barrier);
            let senders_by_item = senders_by_item.clone();
            let expected = Arc::clone(&expected);
            tokio::spawn(async move {
                let debug = std::env::var_os("LOADTEST_DEBUG").is_some();
                let mut changes = store.subscribe();
                let mut last: Option<String> = None;
                let mut samples = Vec::new();
                let mut seen = 0usize;
                let mine = |index: usize| senders_by_item.get(index) == Some(&recipient);
                // Count anything of this run already there (a cold
                // start may deliver during Daemon::start), then start
                // from the newest key.
                {
                    let state = store.state();
                    for (key, message) in state.messages().iter() {
                        if let Some(index) = board.index_of(&message.body)
                            && !mine(index)
                        {
                            let sent = board.sent_at(index);
                            if sent > 0 || message.body.starts_with(&board.prefix) {
                                seen += 1;
                                if sent > 0 {
                                    let now = board.now_us();
                                    samples.push(Sample {
                                        latency_us: now.saturating_sub(sent),
                                        seen_us: now,
                                    });
                                }
                            }
                        }
                        last = Some(key.clone());
                    }
                }
                if debug {
                    eprintln!(
                        "observer {recipient} of {} ready: seen {seen}, expected {}",
                        board.prefix,
                        expected[recipient].load(Ordering::Acquire)
                    );
                }
                barrier.wait().await;
                let mut debug_loops = 0u64;
                loop {
                    let now = board.now_us();
                    let fresh: Vec<(String, String)> = {
                        let state = store.state();
                        match &last {
                            Some(last) => state
                                .messages()
                                .range((
                                    std::ops::Bound::Excluded(last.clone()),
                                    std::ops::Bound::Unbounded,
                                ))
                                .map(|(key, message)| (key.clone(), message.body.clone()))
                                .collect(),
                            None => state
                                .messages()
                                .iter()
                                .map(|(key, message)| (key.clone(), message.body.clone()))
                                .collect(),
                        }
                    };
                    for (key, body) in fresh {
                        last = Some(key);
                        if let Some(index) = board.index_of(&body)
                            && !mine(index)
                        {
                            let sent = board.sent_at(index);
                            seen += 1;
                            if sent > 0 {
                                samples.push(Sample {
                                    latency_us: now.saturating_sub(sent),
                                    seen_us: now,
                                });
                            }
                        }
                    }
                    let finished = *done.borrow();
                    let wanted = expected[recipient].load(Ordering::Acquire);
                    debug_loops += 1;
                    if debug && (debug_loops <= 5 || debug_loops.is_multiple_of(1024)) {
                        eprintln!(
                            "observer {recipient} of {} loop {debug_loops}: seen {seen}, wanted {wanted}, done {finished}",
                            board.prefix
                        );
                    }
                    if finished && seen >= wanted {
                        break;
                    }
                    tokio::select! {
                        received = changes.recv() => match received {
                            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        },
                        changed = done.changed() => {
                            if changed.is_err() { break; }
                        }
                    }
                }
                Observed {
                    recipient,
                    samples,
                    seen,
                    finished_us: board.now_us(),
                }
            })
        })
        .collect()
}

struct SendStats {
    sent: usize,
    failed: usize,
    errors: Vec<String>,
    send_call_us: Vec<u64>,
    elapsed_s: f64,
}

#[allow(clippy::too_many_arguments)]
async fn send_plan(
    board: &Arc<Board>,
    plan: &Plan,
    rooms: &[RoomSpec],
    stores: &[Arc<Store>],
    keys: &[Vec<Option<String>>],
    rate: f64,
    expected: &[AtomicUsize],
) -> SendStats {
    let started = Instant::now();
    let mut stats = SendStats {
        sent: 0,
        failed: 0,
        errors: Vec::new(),
        send_call_us: Vec::with_capacity(plan.items.len()),
        elapsed_s: 0.0,
    };
    let mut interval = (rate > 0.0).then(|| {
        let mut interval =
            tokio::time::interval(Duration::from_secs_f64(rate.recip().max(0.000_001)));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval
    });
    let mut succeeded = vec![0usize; expected.len()];
    for (index, item) in plan.items.iter().enumerate() {
        if let Some(interval) = &mut interval {
            interval.tick().await;
        }
        let room = &rooms[item.room];
        let Some(room_key) = keys[item.sender][item.room].clone() else {
            stats.failed += 1;
            if stats.errors.len() < 5 {
                stats.errors.push(format!(
                    "sender {} has no key for room {}",
                    item.sender, item.room
                ));
            }
            continue;
        };
        let message_key = stores[item.sender].new_key();
        board.mark_sent(index);
        let call = Instant::now();
        let outcome = stores[item.sender]
            .send(message_key, &room_key, &board.body(index), &[])
            .await;
        stats
            .send_call_us
            .push(u64::try_from(call.elapsed().as_micros()).unwrap_or(u64::MAX));
        match outcome {
            Ok(_) => {
                stats.sent += 1;
                for &member in &room.members {
                    if member != item.sender {
                        succeeded[member] += 1;
                    }
                }
            }
            Err(error) => {
                stats.failed += 1;
                if stats.errors.len() < 5 {
                    stats.errors.push(format!("{error}"));
                }
            }
        }
    }
    for (slot, count) in expected.iter().zip(succeeded) {
        slot.store(count, Ordering::Release);
    }
    stats.elapsed_s = started.elapsed().as_secs_f64();
    board.finish();
    stats
}

#[derive(Clone, Copy)]
struct ProcSnapshot {
    write_bytes: u64,
    user_ticks: u64,
    system_ticks: u64,
    rss_kb: u64,
    hwm_kb: u64,
    at: Instant,
}

fn proc_snapshot() -> ProcSnapshot {
    let io = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
    let write_bytes = io
        .lines()
        .find_map(|line| line.strip_prefix("write_bytes:"))
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0);
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = stat.rsplit_once(')').map(|(_, rest)| rest).unwrap_or("");
    let fields: Vec<&str> = after.split_whitespace().collect();
    // After `comm`: state is field 3, utime field 14, stime field 15.
    let user_ticks = fields
        .get(11)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let system_ticks = fields
        .get(12)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| {
                value
                    .split_whitespace()
                    .next()
                    .and_then(|value| value.parse().ok())
            })
            .unwrap_or(0)
    };
    ProcSnapshot {
        write_bytes,
        user_ticks,
        system_ticks,
        rss_kb: kb("VmRSS:"),
        hwm_kb: kb("VmHWM:"),
        at: Instant::now(),
    }
}

fn proc_json(before: ProcSnapshot, after: ProcSnapshot) -> Value {
    let ticks_per_second = clock_ticks_per_second();
    let cpu_seconds = (after
        .user_ticks
        .saturating_sub(before.user_ticks)
        .saturating_add(after.system_ticks.saturating_sub(before.system_ticks)))
        as f64
        / ticks_per_second;
    let wall = after.at.duration_since(before.at).as_secs_f64();
    json!({
        "process_write_bytes": after.write_bytes.saturating_sub(before.write_bytes),
        "cpu_seconds": cpu_seconds,
        "cpu_percent_of_one_cpu": if wall > 0.0 { 100.0 * cpu_seconds / wall } else { 0.0 },
        "rss_kb_at_end": after.rss_kb,
        "peak_rss_kb_process_lifetime": after.hwm_kb,
        "note": "the hub shares this process; peak RSS includes setup",
    })
}

fn clock_ticks_per_second() -> f64 {
    std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(100.0)
}

fn mem_total_kb() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|value| {
            value
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok())
        })
        .unwrap_or(0)
}

#[derive(Clone, Copy)]
struct DbSnapshot {
    file_bytes: u64,
    wal_bytes: u64,
    page_bytes: u64,
}

fn db_snapshot_file(path: &Path) -> DbSnapshot {
    let size = |suffix: &str| {
        std::fs::metadata(format!("{}{suffix}", path.display()))
            .map(|metadata| metadata.len())
            .unwrap_or(0)
    };
    let page_bytes = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()
    .and_then(|connection| {
        let pages: u64 = connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .ok()?;
        let size: u64 = connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .ok()?;
        Some(pages.saturating_mul(size))
    })
    .unwrap_or(0);
    DbSnapshot {
        file_bytes: size(""),
        wal_bytes: size("-wal"),
        page_bytes,
    }
}

fn db_snapshot_all(paths: &[PathBuf]) -> DbSnapshot {
    let mut all = DbSnapshot {
        file_bytes: 0,
        wal_bytes: 0,
        page_bytes: 0,
    };
    for path in paths {
        let one = db_snapshot_file(path);
        all.file_bytes = all.file_bytes.saturating_add(one.file_bytes);
        all.wal_bytes = all.wal_bytes.saturating_add(one.wal_bytes);
        all.page_bytes = all.page_bytes.saturating_add(one.page_bytes);
    }
    all
}

fn db_json(before: DbSnapshot, after: DbSnapshot, copies: u64) -> Value {
    let before_total = before.file_bytes.saturating_add(before.wal_bytes);
    let after_total = after.file_bytes.saturating_add(after.wal_bytes);
    let delta = after_total as i128 - before_total as i128;
    json!({
        "agent_db_file_plus_wal_bytes_before": before_total,
        "agent_db_file_plus_wal_bytes_after": after_total,
        "agent_db_file_plus_wal_bytes_delta": delta,
        "agent_db_page_bytes_before": before.page_bytes,
        "agent_db_page_bytes_after": after.page_bytes,
        "agent_db_plus_wal_bytes_per_message_per_local_member": if copies > 0 {
            json!(delta as f64 / copies as f64)
        } else { Value::Null },
        "copies": copies,
    })
}

/// OpenMLS's group-scoped blobs, by owner and group, with a per-group
/// summary. Key packages, signature keys and PSKs are user-scoped and
/// not in this number.
fn openmls_groups(state: &Path, groups: &mut BTreeMap<(String, String), u64>) {
    let path = state.join(mimid_agent::DATABASE_FILE);
    let Ok(connection) = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return;
    };
    let tables = [
        ("openmls_group_data", "group_data"),
        ("openmls_epoch_keys_pairs", "key_pairs"),
        ("openmls_own_leaf_nodes", "leaf_node"),
        ("openmls_proposals", "proposal"),
        ("openmls_vc_emulation_bindings", "bindings"),
        ("openmls_vc_operation_trees", "operation_tree"),
    ];
    for (table, column) in tables {
        let exists: bool = connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                [table],
                |row| row.get(0),
            )
            .unwrap_or(false);
        if !exists {
            continue;
        }
        let sql = format!(
            "SELECT owner, group_id, SUM(LENGTH({column})) FROM {table} GROUP BY owner, group_id"
        );
        let Ok(mut statement) = connection.prepare(&sql) else {
            continue;
        };
        let rows = statement.query_map([], |row| {
            let owner: Vec<u8> = row.get(0)?;
            let group: Vec<u8> = row.get(1)?;
            let bytes: u64 = row.get(2)?;
            Ok((owner, group, bytes))
        });
        let Ok(rows) = rows else {
            continue;
        };
        for row in rows.flatten() {
            let (owner, group, bytes) = row;
            let owner = owner
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let digest = Sha256::digest(&group);
            let group = digest[..8]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            *groups.entry((owner, group)).or_default() += bytes;
        }
    }
}

fn openmls_state(states: &[PathBuf]) -> Value {
    let mut groups: BTreeMap<(String, String), u64> = BTreeMap::new();
    for state in states {
        openmls_groups(state, &mut groups);
    }
    let mut per_group: Vec<u64> = groups.values().copied().collect();
    per_group.sort_unstable();
    let total: u64 = per_group.iter().sum();
    let summary = |values: &[u64]| -> Value {
        if values.is_empty() {
            return Value::Null;
        }
        json!({
            "groups": values.len(),
            "total_bytes": values.iter().sum::<u64>(),
            "min_bytes": values[0],
            "median_bytes": percentile(values, 50),
            "max_bytes": values[values.len() - 1],
        })
    };
    json!({
        "definition": "LENGTH of group-scoped OpenMLS blobs per (owner, group); key packages, signature keys and PSKs are user-scoped and excluded",
        "all_groups": summary(&per_group),
        "total_group_scoped_bytes": total,
        "per_group_bytes": groups.iter().map(|((owner, group), bytes)| json!({
            "owner": owner,
            "group_id_sha256_first_8": group,
            "bytes": bytes,
        })).collect::<Vec<_>>(),
    })
}

fn percentile(sorted: &[u64], p: u64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (sorted.len() as u128 * u128::from(p)).div_ceil(100).max(1);
    sorted[usize::try_from(rank - 1)
        .unwrap_or(sorted.len() - 1)
        .min(sorted.len() - 1)]
}

fn latency_summary(samples: &[Sample]) -> Value {
    if samples.is_empty() {
        return json!({"deliveries": 0});
    }
    let mut values: Vec<u64> = samples.iter().map(|sample| sample.latency_us).collect();
    values.sort_unstable();
    let sum: u128 = values.iter().map(|&value| u128::from(value)).sum();
    json!({
        "deliveries": values.len(),
        "p50_us": percentile(&values, 50),
        "p99_us": percentile(&values, 99),
        "max_us": values[values.len() - 1],
        "mean_us": sum as f64 / values.len() as f64,
    })
}

fn per_recipient_summary(observed: &[Observed]) -> Value {
    let mut all = Vec::new();
    let mut p50s = Vec::new();
    let mut p99s = Vec::new();
    let mut seen = 0usize;
    for observation in observed {
        let mut values: Vec<u64> = observation
            .samples
            .iter()
            .map(|sample| sample.latency_us)
            .collect();
        values.sort_unstable();
        seen += observation.seen;
        if !values.is_empty() {
            p50s.push(percentile(&values, 50));
            p99s.push(percentile(&values, 99));
        }
        all.extend(values);
    }
    all.sort_unstable();
    p50s.sort_unstable();
    p99s.sort_unstable();
    json!({
        "deliveries": all.len(),
        "seen_records": seen,
        "p50_us": percentile(&all, 50),
        "p99_us": percentile(&all, 99),
        "max_us": all.last().copied().unwrap_or(0),
        "per_recipient": {
            "recipients_with_deliveries": p50s.len(),
            "median_of_recipient_p50_us": percentile(&p50s, 50),
            "worst_recipient_p50_us": p50s.last().copied().unwrap_or(0),
            "median_of_recipient_p99_us": percentile(&p99s, 50),
            "worst_recipient_p99_us": p99s.last().copied().unwrap_or(0),
        },
    })
}

fn send_json(stats: &SendStats) -> Value {
    let mut durations = stats.send_call_us.clone();
    durations.sort_unstable();
    json!({
        "messages_attempted": stats.sent + stats.failed,
        "messages_sent": stats.sent,
        "messages_failed": stats.failed,
        "errors": stats.errors,
        "elapsed_s": stats.elapsed_s,
        "achieved_messages_per_s": if stats.elapsed_s > 0.0 { stats.sent as f64 / stats.elapsed_s } else { 0.0 },
        "send_call_us": {
            "p50": percentile(&durations, 50),
            "p99": percentile(&durations, 99),
            "max": durations.last().copied().unwrap_or(0),
        },
    })
}

fn instruments_json() -> Value {
    let mut map = serde_json::Map::new();
    for instrument in latency::all() {
        let report = instrument.report();
        let window = report.windows[0];
        let mut entry = serde_json::Map::new();
        entry.insert("count_1m_window".to_owned(), json!(window.count));
        for (p, value) in mimid_telemetry::latency::PERCENTILES
            .iter()
            .zip(window.percentiles)
        {
            entry.insert(
                format!("p{p}_1m_window"),
                json!(value.map(|value| value.to_string())),
            );
        }
        map.insert(instrument.name().to_owned(), Value::Object(entry));
    }
    Value::Object(map)
}

fn gate_json(before: write_gate::GateMetrics, after: write_gate::GateMetrics) -> Value {
    let waits = after.waits.saturating_sub(before.waits);
    let wait_ns = after.wait_ns.saturating_sub(before.wait_ns);
    let holds = after.holds.saturating_sub(before.holds);
    let hold_ns = after.hold_ns.saturating_sub(before.hold_ns);
    json!({
        "note": "write_gate::metrics deltas: wait = time to the turn; hold = outermost turn held (the file's writer occupancy, transaction time plus the work under the same turn)",
        "waits": waits,
        "wait_total_ms": wait_ns as f64 / 1e6,
        "wait_mean_us": if waits > 0 { wait_ns as f64 / waits as f64 / 1e3 } else { 0.0 },
        "wait_max_ms_since_reset": after.wait_max_ns as f64 / 1e6,
        "holds": holds,
        "hold_total_ms": hold_ns as f64 / 1e6,
        "hold_mean_us": if holds > 0 { hold_ns as f64 / holds as f64 / 1e3 } else { 0.0 },
        "hold_max_ms_since_reset": after.hold_max_ns as f64 / 1e6,
        "sqlite_busy_waits": write_gate::busy_waits(),
    })
}

fn reset_measurements() {
    write_gate::reset_metrics();
}

fn gate_before() -> write_gate::GateMetrics {
    write_gate::metrics()
}

struct Phase {
    proc: ProcSnapshot,
    db: DbSnapshot,
    gate: write_gate::GateMetrics,
    /// The agent file's `WriteGate::commits` at the start: write
    /// transactions on its watched connections, not turns (a turn can
    /// be taken for a read).
    gate_commits: u64,
    busy: u64,
    instruments: Value,
}

fn phase_before(layout: &Layout) -> Phase {
    reset_measurements();
    let paths = layout.database_paths();
    Phase {
        proc: proc_snapshot(),
        db: db_snapshot_all(&paths),
        gate: gate_before(),
        gate_commits: paths.iter().map(|path| WriteGate::of(path).commits()).sum(),
        busy: write_gate::busy_waits(),
        instruments: instruments_json(),
    }
}

fn phase_after(layout: &Layout, before: &Phase, copies: u64) -> Value {
    let proc = proc_snapshot();
    let paths = layout.database_paths();
    let db = db_snapshot_all(&paths);
    let gate = write_gate::metrics();
    let gate_commits: u64 = paths.iter().map(|path| WriteGate::of(path).commits()).sum();
    json!({
        "process": proc_json(before.proc, proc),
        "storage": db_json(before.db, db, copies),
        "gate": {
            "busy_waits_delta": write_gate::busy_waits().saturating_sub(before.busy),
            "write_gate_commits_delta": gate_commits.saturating_sub(before.gate_commits),
            "metrics": gate_json(before.gate, gate),
        },
        "agent_latency_instruments": {
            "before": before.instruments,
            "after": instruments_json(),
            "note": "counts are 1-minute window counts, not phase deltas; p50/p99 are the window's at the end",
        },
        "openmls_state": openmls_state(&layout.state_paths()),
    })
}

async fn one_room(opt: &Opt, work: &WorkDir, uris: &[String], layout: &Layout) -> Result<Value> {
    let users = opt.users();
    let group = opt.group_size().min(users);
    let members: Vec<usize> = (0..group).collect();
    let running = layout.start(uris).await?;
    let rooms = make_rooms(&running.stores, uris, std::slice::from_ref(&members), "one").await?;
    let keys = room_keys(&running.stores, &rooms)?;
    let plan = plan(&rooms, opt.senders(), opt.messages(), users);
    let (board, done) = Board::new(unique_prefix("one"), plan.items.len());
    let expected: Arc<Vec<AtomicUsize>> =
        Arc::new(plan.expected.iter().map(|&n| AtomicUsize::new(n)).collect());
    let recipients: Vec<usize> = members.clone();
    let barrier = Arc::new(Barrier::new(recipients.len() + 1));
    let observers = spawn_observers(
        &board,
        &done,
        &running.stores,
        &recipients,
        &barrier,
        &plan.senders,
        &expected,
    );
    barrier.wait().await;
    let before = phase_before(layout);
    let stats = send_plan(
        &board,
        &plan,
        &rooms,
        &running.stores,
        &keys,
        opt.rate(),
        &expected,
    )
    .await;
    let mut observed = Vec::new();
    for observer in observers {
        observed.push(observer.await?);
    }
    let phase = phase_after(
        layout,
        &before,
        stats.sent as u64 * group.saturating_sub(1) as u64,
    );
    let result = json!({
        "scenario_detail": {
            "users": users,
            "room_members": group,
            "senders": opt.senders().min(group),
            "rooms": 1,
        },
        "latency_send_to_visible": per_recipient_summary(&observed),
        "send": send_json(&stats),
        "phase": phase,
    });
    running.stop().await?;
    let _ = work;
    Ok(result)
}

async fn mixed_rooms(opt: &Opt, work: &WorkDir, uris: &[String], layout: &Layout) -> Result<Value> {
    let users = opt.users();
    let rooms_count = opt.rooms().max(1);
    let room_size = opt.room_size().min(users).max(1);
    let mut members = Vec::new();
    for room in 0..rooms_count {
        let mut room_members = Vec::new();
        for seat in 0..room_size {
            let user = (room * room_size + seat) % users;
            if !room_members.contains(&user) {
                room_members.push(user);
            }
        }
        members.push(room_members);
    }
    let running = layout.start(uris).await?;
    let rooms = make_rooms(&running.stores, uris, &members, "mixed").await?;
    let keys = room_keys(&running.stores, &rooms)?;
    let plan = plan(&rooms, opt.senders(), opt.messages(), users);
    let (board, done) = Board::new(unique_prefix("mixed"), plan.items.len());
    let expected: Arc<Vec<AtomicUsize>> =
        Arc::new(plan.expected.iter().map(|&n| AtomicUsize::new(n)).collect());
    let recipients: Vec<usize> = {
        let mut set = BTreeSet::new();
        for room in &rooms {
            set.extend(room.members.iter().copied());
        }
        set.into_iter().collect()
    };
    let barrier = Arc::new(Barrier::new(recipients.len() + 1));
    let observers = spawn_observers(
        &board,
        &done,
        &running.stores,
        &recipients,
        &barrier,
        &plan.senders,
        &expected,
    );
    barrier.wait().await;
    let before = phase_before(layout);
    let stats = send_plan(
        &board,
        &plan,
        &rooms,
        &running.stores,
        &keys,
        opt.rate(),
        &expected,
    )
    .await;
    let mut observed = Vec::new();
    for observer in observers {
        observed.push(observer.await?);
    }
    let copies: u64 = plan
        .items
        .iter()
        .filter(|item| item.sender < running.stores.len())
        .map(|item| rooms[item.room].members.len().saturating_sub(1) as u64)
        .sum();
    let phase = phase_after(layout, &before, copies);
    let result = json!({
        "scenario_detail": {
            "users": users,
            "rooms": rooms_count,
            "room_size": room_size,
            "membership": rooms.iter().map(|room| json!({"name": room.name, "members": room.members})).collect::<Vec<_>>(),
        },
        "latency_send_to_visible": per_recipient_summary(&observed),
        "send": send_json(&stats),
        "phase": phase,
    });
    running.stop().await?;
    let _ = work;
    Ok(result)
}

async fn commit_storm(
    opt: &Opt,
    work: &WorkDir,
    uris: &[String],
    layout: &Layout,
) -> Result<Value> {
    let users = opt.users();
    let group = opt.group_size().min(users);
    let members: Vec<usize> = (0..group).collect();
    let storm_users = opt.storm_users().min(group).max(1);
    let running = layout.start(uris).await?;
    let rooms = make_rooms(
        &running.stores,
        uris,
        std::slice::from_ref(&members),
        "storm",
    )
    .await?;
    let room = rooms[0].clone();
    let before = phase_before(layout);
    let mut operation_us = Vec::new();
    let mut failures = Vec::new();
    let mut failed = 0usize;
    // Updates: as many members as `storm_users` at once, `commits`
    // rounds of them. Every one is a real Commit; the hub takes the
    // first valid one per epoch, and a member whose epoch moved sees an
    // error, which is part of what the storm measures.
    for _ in 0..opt.commits().div_ceil(storm_users) {
        let mut tasks = Vec::new();
        for &member in members.iter().take(storm_users) {
            let store = Arc::clone(&running.stores[member]);
            let uri = room.uri.clone();
            tasks.push(tokio::spawn(async move {
                let started = Instant::now();
                let mut agent = store.agent().lock().await;
                let outcome = agent.rekey(&uri).await;
                (member, started.elapsed(), outcome)
            }));
        }
        for task in tasks {
            let (member, elapsed, outcome) = task.await?;
            operation_us.push(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX));
            if let Err(error) = outcome {
                failed += 1;
                if failures.len() < 10 {
                    failures.push(format!("member {member}: {error}"));
                }
            }
        }
    }
    // Leaves, one after another, then re-joins: each is a Commit too.
    let leavers: Vec<usize> = members.iter().copied().take(storm_users).collect();
    for &member in &leavers {
        let key = room_key(&running.stores[member], &room.uri)?;
        let started = Instant::now();
        let outcome = running.stores[member].leave(&key).await;
        operation_us.push(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
        if let Err(error) = outcome {
            failed += 1;
            if failures.len() < 10 {
                failures.push(format!("leave {member}: {error}"));
            }
        }
    }
    for &member in &leavers {
        let started = Instant::now();
        let outcome = {
            let store = &running.stores[member];
            let mut agent = store.agent().lock().await;
            agent.join_open(&room.uri).await
        };
        operation_us.push(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
        if let Err(error) = outcome {
            failed += 1;
            if failures.len() < 10 {
                failures.push(format!("rejoin {member}: {error}"));
            }
        }
    }
    // Wait until every member has applied the last operation it can see:
    // each store's room is active again and has every participant.
    for &member in &members {
        let store = &running.stores[member];
        let wanted: Vec<&str> = members.iter().map(|&u| uris[u].as_str()).collect();
        wait_until(
            &format!("{} after the storm", uris[member]),
            store,
            |store| {
                let state = store.state();
                state.rooms().values().any(|candidate| {
                    candidate.uri == room.uri
                        && candidate.status == RoomStatus::Active
                        && wanted.iter().all(|uri| {
                            candidate
                                .participants
                                .iter()
                                .any(|participant| participant.user == *uri)
                        })
                })
            },
        )
        .await;
    }
    let phase = phase_after(layout, &before, 0);
    operation_us.sort_unstable();
    let result = json!({
        "scenario_detail": {
            "users": users,
            "room_members": group,
            "storm_users": storm_users,
            "update_rounds": opt.commits().div_ceil(storm_users),
            "update_attempts": opt.commits().div_ceil(storm_users) * storm_users,
            "leaves_and_rejoins": leavers.len(),
        },
        "commits": {
            "operation_us": {
                "count": operation_us.len(),
                "p50": percentile(&operation_us, 50),
                "p99": percentile(&operation_us, 99),
                "max": operation_us.last().copied().unwrap_or(0),
            },
            "operations_attempted": operation_us.len(),
            "operations_failed": failed,
            "first_errors": failures,
        },
        "phase": phase,
    });
    running.stop().await?;
    let _ = work;
    Ok(result)
}

/// Sends `count` messages from `sender` into `room`, as fast as the
/// store accepts them, for a backlog. No latency measurement.
async fn send_backlog(
    sender: &Arc<Store>,
    room: &str,
    count: usize,
    prefix: &str,
) -> Result<usize> {
    let room_key = room_key(sender, room)?;
    let mut sent = 0;
    for index in 0..count {
        let body = format!("{prefix}{index}");
        if sender
            .send(sender.new_key(), &room_key, &body, &[])
            .await
            .is_ok()
        {
            sent += 1;
        }
    }
    Ok(sent)
}

async fn cold_start(
    opt: &Opt,
    work: &WorkDir,
    uris: &[String],
    layout: &Layout,
    loadgen: &Running,
    loadgen_uri: &str,
) -> Result<Value> {
    let users = opt.users();
    let running = layout.start(uris).await?;
    // One room on the load generator's agent, which the N users join.
    let loadgen_store = loadgen.store(0);
    let key = loadgen_store.new_key();
    let room = loadgen_store
        .create_room_with(
            key,
            "cold-backlog",
            RoomAccess {
                discoverable: false,
                open_join: true,
            },
            &[],
        )
        .await?;
    for (index, store) in running.stores.iter().enumerate() {
        let mut agent = store.agent().lock().await;
        agent
            .join_open(&room.uri)
            .await
            .with_context(|| format!("{} joining the cold-start room", uris[index]))?;
    }
    for (index, store) in running.stores.iter().enumerate() {
        wait_until(
            &format!("{} in the cold-start room", uris[index]),
            store,
            |store| {
                store.state().rooms().values().any(|candidate| {
                    candidate.uri == room.uri && candidate.status == RoomStatus::Active
                })
            },
        )
        .await;
    }
    running.stop().await?;

    let (backlog_board, _backlog_done) = Board::new(unique_prefix("cold"), opt.backlog());
    let sent = send_backlog(
        loadgen_store,
        &room.uri,
        opt.backlog(),
        &backlog_board.prefix,
    )
    .await?;
    // The backlog is waiting on the hub; all senders are done.
    for slot in &backlog_board.sent {
        slot.store(1, Ordering::Release);
    }
    backlog_board.done.send_replace(true);

    let before = phase_before(layout);
    let restart = Instant::now();
    let restart_us = backlog_board.epoch.elapsed().as_micros() as u64;
    let restarted = layout.start(uris).await?;
    let start_returned = Instant::now();
    let expected: Arc<Vec<AtomicUsize>> =
        Arc::new((0..users).map(|_| AtomicUsize::new(sent)).collect());
    let barrier = Arc::new(Barrier::new(users + 1));
    let observers = spawn_observers(
        &backlog_board,
        &backlog_board.done.subscribe(),
        &restarted.stores,
        &(0..users).collect::<Vec<_>>(),
        &barrier,
        &[],
        &expected,
    );
    barrier.wait().await;
    let serve_started = Instant::now();
    let mut observed = Vec::new();
    for observer in observers {
        observed.push(observer.await?);
    }
    let last_finished_us = observed
        .iter()
        .map(|observation| observation.finished_us)
        .max()
        .unwrap_or(0);
    let all_caught_up = backlog_board.epoch + Duration::from_micros(last_finished_us);
    let phase = phase_after(layout, &before, sent as u64 * users as u64);
    let per_user: Vec<Value> = observed
        .iter()
        .map(|observation| {
            json!({
                "user": observation.recipient,
                "seen": observation.seen,
                "finished_ms_after_restart": observation
                    .finished_us
                    .saturating_sub(restart_us) as f64
                    / 1e3,
            })
        })
        .collect();
    let last = observed
        .iter()
        .map(|observation| observation.finished_us)
        .max()
        .unwrap_or(0);
    let result = json!({
        "scenario_detail": {
            "users": users,
            "backlog_messages_sent": sent,
            "backlog_per_user": sent,
            "room_members": users + 1,
            "loadgen_uri": loadgen_uri,
        },
        "cold_start": {
            "daemon_start_ms": start_returned.duration_since(restart).as_secs_f64() * 1e3,
            "time_to_all_caught_up_ms": all_caught_up
                .checked_duration_since(restart)
                .unwrap_or_default()
                .as_secs_f64()
                * 1e3,
            "time_from_serve_to_all_caught_up_ms": all_caught_up
                .checked_duration_since(serve_started)
                .unwrap_or_default()
                .as_secs_f64()
                * 1e3,
            "last_observer_finished_ms_after_board_epoch": last as f64 / 1e3,
            "per_user": per_user,
        },
        "phase": phase,
    });
    restarted.stop().await?;
    let _ = work;
    Ok(result)
}

async fn catch_up(
    opt: &Opt,
    work: &WorkDir,
    uris: &[String],
    layout: &Layout,
    loadgen: &Running,
    loadgen_uri: &str,
) -> Result<Value> {
    if std::env::var_os("LOADTEST_DEBUG").is_some() {
        eprintln!("catch: start");
    }
    let users = opt.users();
    if users < 2 {
        bail!("catch-up needs at least 2 local users");
    }
    let target = 0usize;
    let others: Vec<usize> = (1..users).collect();
    if std::env::var_os("LOADTEST_DEBUG").is_some() {
        eprintln!("catch: starting the N-user daemon");
    }
    let running = layout.start(uris).await?;
    // The shared room: every local user.
    if std::env::var_os("LOADTEST_DEBUG").is_some() {
        eprintln!("catch: making shared room");
    }
    let shared = make_rooms(
        &running.stores,
        uris,
        std::slice::from_ref(&(0..users).collect::<Vec<_>>()),
        "catch-shared",
    )
    .await?;
    if std::env::var_os("LOADTEST_DEBUG").is_some() {
        eprintln!("catch: shared room made");
    }
    // The backlog room: the load generator and the target only.
    let loadgen_store = loadgen.store(0);
    let key = loadgen_store.new_key();
    let backlog_room = loadgen_store
        .create_room_with(
            key,
            "catch-backlog",
            RoomAccess {
                discoverable: false,
                open_join: true,
            },
            &[],
        )
        .await?;
    {
        let store = &running.stores[target];
        let mut agent = store.agent().lock().await;
        agent.join_open(&backlog_room.uri).await?;
    }
    wait_until(
        "the target in the backlog room",
        &running.stores[target],
        |store| {
            store.state().rooms().values().any(|candidate| {
                candidate.uri == backlog_room.uri && candidate.status == RoomStatus::Active
            })
        },
    )
    .await;
    if std::env::var_os("LOADTEST_DEBUG").is_some() {
        eprintln!("catch: stopping N-user daemon");
    }
    running.stop().await?;
    if std::env::var_os("LOADTEST_DEBUG").is_some() {
        eprintln!("catch: sending backlog");
    }

    // Only the target is in this room, so only the target has a backlog.
    let (backlog_board, _) = Board::new(unique_prefix("catchup"), opt.backlog());
    let backlog_sent = send_backlog(
        loadgen_store,
        &backlog_room.uri,
        opt.backlog(),
        &backlog_board.prefix,
    )
    .await?;
    for slot in &backlog_board.sent {
        slot.store(1, Ordering::Release);
    }
    backlog_board.done.send_replace(true);

    if std::env::var_os("LOADTEST_DEBUG").is_some() {
        eprintln!("catch: backlog sent; restarting");
    }
    let before = phase_before(layout);
    let restart = Instant::now();
    let restarted = layout.start(uris).await?;
    if std::env::var_os("LOADTEST_DEBUG").is_some() {
        eprintln!("catch: restarted");
    }
    let keys = room_keys(&restarted.stores, &shared)?;
    let ongoing = plan(
        &shared,
        opt.senders().min(others.len()),
        opt.messages(),
        users,
    );
    // The ongoing plan may name sender 0 (the target); move every send
    // to a non-target member of the shared room.
    let mut ongoing_items = Vec::new();
    let mut senders_by_item = Vec::new();
    let mut expected = vec![0usize; users];
    for (index, item) in ongoing.items.iter().enumerate() {
        let room = &shared[item.room];
        let sender = 1 + (index % opt.senders().min(others.len()).max(1));
        for &member in &room.members {
            if member != sender {
                expected[member] += 1;
            }
        }
        ongoing_items.push(PlanItem {
            room: item.room,
            sender,
        });
        senders_by_item.push(sender);
    }
    let ongoing = Plan {
        items: ongoing_items,
        senders: senders_by_item,
        expected: expected.clone(),
    };
    let (shared_board, shared_done) = Board::new(unique_prefix("catchshared"), ongoing.items.len());
    let shared_expected: Arc<Vec<AtomicUsize>> =
        Arc::new(expected.into_iter().map(AtomicUsize::new).collect());
    let backlog_expected: Arc<Vec<AtomicUsize>> = Arc::new(
        (0..users)
            .map(|user| AtomicUsize::new(if user == target { backlog_sent } else { 0 }))
            .collect(),
    );
    // Observers: the target for its backlog; every other user for the
    // messages sent while the target catches up. Both sets share one
    // barrier with this task, so all baselines are taken before the
    // sends start.
    let barrier = Arc::new(Barrier::new(users + 1));
    let backlog_observers = spawn_observers(
        &backlog_board,
        &backlog_board.done.subscribe(),
        &restarted.stores,
        &[target],
        &barrier,
        &[],
        &backlog_expected,
    );
    let shared_observers = spawn_observers(
        &shared_board,
        &shared_done,
        &restarted.stores,
        &others,
        &barrier,
        &ongoing.senders,
        &shared_expected,
    );
    barrier.wait().await;
    let mut observed_shared = Vec::new();
    let serve_started = Instant::now();
    let send_stats = send_plan(
        &shared_board,
        &ongoing,
        &shared,
        &restarted.stores,
        &keys,
        opt.rate(),
        &shared_expected,
    )
    .await;
    for observer in shared_observers {
        observed_shared.push(observer.await?);
    }
    let mut observed_backlog = Vec::new();
    for observer in backlog_observers {
        observed_backlog.push(observer.await?);
    }
    let target_done_us = observed_backlog
        .first()
        .map(|observation| observation.finished_us)
        .unwrap_or(0);
    let target_finished = backlog_board.epoch + Duration::from_micros(target_done_us);
    let target_catch_up_ms = target_finished
        .checked_duration_since(serve_started)
        .unwrap_or_default()
        .as_secs_f64()
        * 1e3;
    // The shared messages are stamped on the shared board's epoch, not
    // the backlog board's: compare their visibility with the target's
    // finish on the same clock.
    let target_done_shared_us = u64::try_from(
        target_finished
            .checked_duration_since(shared_board.epoch)
            .unwrap_or_default()
            .as_micros(),
    )
    .unwrap_or(u64::MAX);
    let phase = phase_after(layout, &before, 0);
    let during_catch_up: Vec<Sample> = observed_shared
        .iter()
        .flat_map(|observation| observation.samples.iter().copied())
        .filter(|sample| sample.seen_us <= target_done_shared_us)
        .collect();
    let result = json!({
        "scenario_detail": {
            "users": users,
            "target_user": target,
            "backlog_messages_for_target": backlog_sent,
            "other_users": others.len(),
            "shared_room_members": users,
            "ongoing_messages_attempted": ongoing.items.len(),
            "loadgen_uri": loadgen_uri,
        },
        "catch_up": {
            "target_backlog_messages_seen": observed_backlog.first().map(|o| o.seen).unwrap_or(0),
            "target_finished_ms_after_board_epoch": target_done_us as f64 / 1e3,
            "target_catch_up_ms_from_serve": target_catch_up_ms,
            "note": "the target's backlog observer finished when the last backlog message was visible; other users' sends ran from the same serve start",
        },
        "latency_during_catch_up": latency_summary(&during_catch_up),
        "latency_other_users_whole_phase": per_recipient_summary(&observed_shared),
        "send": send_json(&send_stats),
        "phase": phase,
        "restart_to_serve_started_ms": serve_started.duration_since(restart).as_secs_f64() * 1e3,
    });
    restarted.stop().await?;
    let _ = work;
    Ok(result)
}

static PREFIX_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_prefix(kind: &str) -> String {
    let n = PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("lt-{}-{kind}-{n}-", std::process::id())
}

#[allow(dead_code)]
fn tenant_name(tenant: &Tenant) -> String {
    tenant.user_id().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn harness_listener_sets_nodelay_and_uses_production_accept_path() -> Result<()> {
        let unique = format!(
            "mimid-loadtest-nodelay-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let work = WorkDir {
            path: std::env::temp_dir().join(unique),
            keep: false,
        };
        std::fs::create_dir_all(&work.path)?;
        let server = Server::start(&work.path, &[]).await?;
        let mut stream = tokio::net::TcpStream::connect(server.addr).await?;
        let request =
            format!("GET {ACCEPT_PROBE} HTTP/1.1\r\nHost: {DOMAIN}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        let mut response = String::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            stream.read_to_string(&mut response),
        )
        .await
        .context("the harness server answered")?
        .context("reading the harness server's answer")?;
        assert!(
            response.starts_with("HTTP/1.1 204"),
            "the harness listener is not mimid_server::net::serve: {response:?}"
        );
        Ok(())
    }
}
