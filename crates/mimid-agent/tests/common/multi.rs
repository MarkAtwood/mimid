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

/// The configuration of a daemon of every user of its table: no
/// `user_uri`, no `token_file`, and `extra` after the rest.
pub fn table_config(server: &Server, dir: &Path, extra: &str) -> Config {
    Config::parse(&format!(
        r#"
        server_url = "{}"
        state_dir = "{}"
        listen = "127.0.0.1:0"
        sync_interval_ms = 100
        key_packages = 3
        invites = "never"
        {extra}
        "#,
        server.base,
        state_dir(dir).display(),
    ))
    .unwrap()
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
    pub irc: Option<SocketAddr>,
    pub state_dir: PathBuf,
    pub alice: Arc<Store>,
    pub bob: Option<Arc<Store>>,
    pub users: usize,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Multi {
    pub async fn start(config: &Config) -> Self {
        crate::common::logs();
        let daemon = Daemon::start(config).await.unwrap();
        let alice = Arc::clone(daemon.store_of(ALICE).expect("alice runs"));
        let bob = daemon.store_of(BOB).map(Arc::clone);
        let users = daemon.stores().count();
        let addr = daemon.local_addr().unwrap();
        let irc = daemon.irc_addr();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(daemon.serve(async move {
            let _ = stopped.await;
        }));
        Self {
            addr,
            irc,
            state_dir: config.state_dir.clone(),
            alice,
            bob,
            users,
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
