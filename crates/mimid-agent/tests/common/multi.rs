//! What the tests of a daemon of several users share
//! (docs/design/multi-user-agent.md §5; bead mimid-vc8m.6): the
//! configuration with no user in it, the users' rows made as enrolment
//! will make them, and a daemon of alice and bob serving in a task.
//!
//! Not part of `common`, which mimid-frontend-ctest includes by path
//! without this crate's dev-dependencies: a test binary that wants it
//! declares it beside `mod common` with `#[path = "common/multi.rs"]`.

// Each test binary that includes this uses part of it.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mimid_agent::{Config, Daemon};
use mimid_agent_core::Tenant;
use mimid_agent_store::Store;
use mimid_agent_store::credentials::Credentials;
use rusqlite::Connection;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::common::irc::Irc;
use crate::common::{ALICE, BOB, Server};
use tokio_tungstenite::tungstenite;

/// The configuration of a daemon of every user of its table: no
/// `user_uri`, no `token_file`, and `extra` after the rest.
pub fn table_config(server: &Server, dir: &Path, extra: &str) -> Config {
    Config::parse(&table_toml(server, dir, "127.0.0.1:0", "never", extra)).unwrap()
}

/// The TOML of such a configuration, serving at `listen` and joining the
/// `invites` it says.
pub fn table_toml(server: &Server, dir: &Path, listen: &str, invites: &str, extra: &str) -> String {
    format!(
        r#"
        server_url = "{}"
        state_dir = "{}"
        listen = "{listen}"
        sync_interval_ms = 100
        key_packages = 3
        invites = "{invites}"
        {extra}
        "#,
        server.base,
        state_dir(dir).display(),
    )
}

pub fn state_dir(dir: &Path) -> PathBuf {
    dir.join("state")
}

pub fn database(dir: &Path) -> PathBuf {
    state_dir(dir).join(mimid_agent::DATABASE_FILE)
}

/// One enrolled user: whose rows, and an app password of theirs.
pub struct Enrolled {
    pub tenant: Tenant,
    /// The app password, `<name>.<secret>`.
    pub password: String,
}

/// Makes the rows of `users` in the database under `dir`, as enrolment
/// will: the first as a database of one user is made, the rest added
/// beside it; each with an app password.
pub async fn enrol(server: &Server, dir: &Path, users: &[&str]) -> Vec<Enrolled> {
    let path = database(dir);
    let gate = mimid_agent_core::write_gate::WriteGate::of(&path);
    let mut enrolled = Vec::new();
    for (i, user) in users.iter().enumerate() {
        let turn = gate.turn().await;
        let tenant = if i == 0 {
            mimid_agent_core::users::single_user_at(&path, user, &server.tokens[*user]).unwrap()
        } else {
            mimid_agent_core::users::add(
                &Connection::open(&path).unwrap(),
                user,
                &server.tokens[*user],
            )
            .unwrap()
        };
        let credentials = Credentials::open(&path, &tenant).unwrap();
        drop(turn);
        let (_, secret) = credentials.add("phone", "test").await.unwrap();
        enrolled.push(Enrolled {
            tenant,
            password: secret.shown().to_owned(),
        });
    }
    enrolled
}

/// A daemon of several users serving in a task.
pub struct Multi {
    pub addr: SocketAddr,
    pub https: Option<SocketAddr>,
    pub irc: Option<SocketAddr>,
    pub state_dir: PathBuf,
    pub alice: Arc<Store>,
    /// The first user's push subscriptions, with a front end that
    /// pushes: what a test of that user's pushes reads.
    pub pushes: Option<Arc<mimid_agent_store::push::PushSubscriptions>>,
    pub bob: Option<Arc<Store>>,
    pub users: usize,
    /// The daemon's credential checks, and with them its limiter.
    pub logins: Arc<mimid_agent_store::credentials::Logins>,
    /// The users of the table the daemon could not start.
    pub not_started: Vec<String>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Multi {
    pub async fn start(config: &Config) -> Self {
        crate::common::logs();
        let daemon = Daemon::start(config).await.unwrap();
        let alice = Arc::clone(daemon.store_of(ALICE).expect("alice runs"));
        let pushes = daemon.push_subscriptions().cloned();
        let bob = daemon.store_of(BOB).map(Arc::clone);
        let users = daemon.stores().count();
        let logins = Arc::clone(daemon.logins());
        let not_started = daemon.not_started().to_vec();
        let addr = daemon.local_addr().unwrap();
        let https = daemon.https_addr();
        let irc = daemon.irc_addr();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(daemon.serve(async move {
            let _ = stopped.await;
        }));
        Self {
            addr,
            https,
            irc,
            state_dir: config.state_dir.clone(),
            alice,
            pushes,
            bob,
            users,
            logins,
            not_started,
            stop,
            task,
        }
    }

    pub fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The operator's local token.
    pub fn token(&self) -> String {
        std::fs::read_to_string(self.state_dir.join(mimid_agent::token::TOKEN_FILE)).unwrap()
    }

    pub fn bob(&self) -> &Arc<Store> {
        self.bob.as_ref().expect("bob runs")
    }

    /// Stops the daemon; its task finishing is the event.
    pub async fn stop(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

/// The status of `GET /.well-known/jmap` with `credential` as bearer.
pub async fn session_status(base: &str, credential: &str) -> u16 {
    reqwest::Client::new()
        .get(format!("{base}/.well-known/jmap"))
        .bearer_auth(credential)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// Registers on `addr` with `password` as PASS and `nick`; the first of
/// 001 and 464 it is answered with.
pub async fn irc_answer(addr: SocketAddr, password: &str, nick: &str) -> String {
    let mut irc = Irc::connect(addr).await;
    irc.send(&format!("PASS {password}")).await;
    irc.send(&format!("NICK {nick}")).await;
    irc.send(&format!("USER {nick} 0 * :a test client")).await;
    irc.until("001 or 464", |m| m.command == "001" || m.command == "464")
        .await
        .command
}

/// Serves `server`'s loopback admin API (`mimid_server::local::router`)
/// on a port of its own, requiring `token` if given: what `[provider]
/// admin` names. Its address.
pub async fn serve_admin(server: &Server, token: Option<&str>) -> SocketAddr {
    let token = token.map(|t| mimid_server::local::LocalToken::try_from(t.to_owned()).unwrap());
    let app = mimid_server::local::router(Arc::clone(&server.hub), server.store.clone(), token);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

/// A JMAP WebSocket.
pub type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Opens a JMAP WebSocket at `base` with `credential`: the socket, or
/// the HTTP response it was refused with.
pub async fn websocket(
    base: &str,
    credential: &str,
) -> Result<Socket, Box<tungstenite::http::Response<Option<Vec<u8>>>>> {
    let url = base.replacen("http://", "ws://", 1) + "/jmap/ws";
    let request = tungstenite::http::Request::builder()
        .uri(&url)
        .header(
            "Host",
            url.trim_start_matches("ws://").split('/').next().unwrap(),
        )
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tungstenite::handshake::client::generate_key(),
        )
        .header("Sec-WebSocket-Protocol", "jmap")
        .header("Authorization", format!("Bearer {credential}"))
        .body(())
        .unwrap();
    match tokio_tungstenite::connect_async(request).await {
        Ok((socket, _)) => Ok(socket),
        Err(tungstenite::Error::Http(response)) => Err(response),
        Err(other) => panic!("the WebSocket failed otherwise: {other}"),
    }
}

/// Every row of the user `name`'s in the agent's database under `dir`: each table
/// keyed by `user_id`, and OpenMLS's by `owner`, as text. Read beside the
/// running daemon, as `dump` reads.
pub fn rows_of(dir: &Path, name: &str) -> Vec<String> {
    let (tenant, _) = mimid_agent_core::users::named_at(&database(dir), name)
        .unwrap()
        .unwrap();
    rows_of_id(dir, tenant.user_id())
}

/// [`rows_of`] the user whose `users.id` is, or was, `id`.
pub fn rows_of_id(dir: &Path, id: mimid_agent_core::UserId) -> Vec<String> {
    let connection =
        Connection::open_with_flags(database(dir), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let tables: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut rows = Vec::new();
    for table in tables {
        let columns: Vec<String> = connection
            .prepare(&format!("PRAGMA table_info(\"{table}\")"))
            .unwrap()
            .query_map([], |row| row.get(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let (column, key): (&str, Box<dyn rusqlite::ToSql>) =
            if columns.iter().any(|c| c == "user_id") {
                ("user_id", Box::new(id))
            } else if columns.iter().any(|c| c == "owner") {
                ("owner", Box::new(id.mls_owner()))
            } else {
                continue;
            };
        let mut statement = connection
            .prepare(&format!(
                "SELECT * FROM \"{table}\" WHERE {column} = ?1 ORDER BY rowid"
            ))
            .or_else(|_| {
                connection.prepare(&format!("SELECT * FROM \"{table}\" WHERE {column} = ?1"))
            })
            .unwrap();
        let width = statement.column_count();
        let mut found = statement.query(&[&*key][..]).unwrap();
        while let Some(row) = found.next().unwrap() {
            let values: Vec<rusqlite::types::Value> =
                (0..width).map(|i| row.get(i).unwrap()).collect();
            rows.push(format!("{table}: {values:?}"));
        }
    }
    rows
}
