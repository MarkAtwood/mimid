//! The IRC front end out of process drops the names it kept in its own
//! `irc.sqlite` for people, rooms and catalogue rooms forgotten while it
//! was away, once a load of the records has ended complete (bead
//! mimid-wmdj.1.12; decision mimid-1wgh.290 item 2), and only then: a
//! connection cut during the load prunes nothing.
//!
//! Oracles: the agent's own store says what was forgotten; what the
//! front end kept is read back from its file by `DbNames`, a reader of
//! its own.
//!
//! Every wait is on an event: a line from the IRC server, a connection
//! reaching the test's proxy, or the proxy's own cut (bead mimid-67e0).

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use common::irc::Irc;
use common::{ALICE, Running, config_toml, server};
use mimid_agent::Config;
use mimid_agent_irc::name_store::NameStore;
use mimid_agent_irc::names_db::{DATABASE_FILE, DbNames};
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_store::Store;
use mimid_agent_store::catalogue::NewSighting;
use mimid_agent_store::record::{CatalogueRoom, Person, Room, SightingKind};
use mimid_frontend::{AgentMessage, flow, frame};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// What the server NOTICEs say when the agent goes and comes back
/// (decision mimid-1wgh.301).
const AGENT_GONE: &str = "mimid: the agent is not running";
const AGENT_BACK: &str = "mimid: the agent is back";

/// The catalogue rooms, on a provider no test reaches: only sighted.
const CLUB_GONE: &str = "mimi://b.example/r/club-gone";
const CLUB_KEPT: &str = "mimi://b.example/r/club-kept";

/// alice's daemon with no `[irc]` and its front-end socket on.
fn with_socket(server: &common::Server, dir: &Path) -> Config {
    Config::parse(&config_toml(
        server,
        ALICE,
        dir,
        "never",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap()
}

/// The IRC front end outside the agent's process, serving until stopped.
struct Remote {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Remote {
    /// Connects over the Unix socket `socket` with `token`, its names in
    /// `names`, and serves on a free loopback port. Returns once the
    /// first load ended and the names were set.
    async fn start(socket: &Path, token: &str, names: &Path) -> Self {
        let irc = IrcFrontEnd::connect(
            mimid_frontend_client::Config::new(socket, "irc", "prune", token.as_bytes().to_vec()),
            IrcOptions::new("127.0.0.1:0".parse().unwrap(), "mimid.invalid"),
            None,
            Box::new(DbNames::open_async(names).await.unwrap()),
        )
        .await
        .unwrap();
        let addr = irc.local_addr();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(irc.serve(stopped));
        Self { addr, stop, task }
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        self.task.await.unwrap();
    }
}

/// One of each kind of record the names are kept for, twice: the ones
/// the test forgets and the ones it keeps.
struct Records {
    person_gone: Person,
    person_kept: Person,
    room_gone: Room,
    room_kept: Room,
}

impl Records {
    /// Makes them in `store`, with the two catalogue rooms, and saves.
    async fn make(store: &Store) -> Self {
        let person_gone = store.add_person(store.new_key(), "mimi://a.example/u/bob", None);
        let person_kept = store.add_person(store.new_key(), "mimi://a.example/u/carol", None);
        let room_gone = store
            .create_room(store.new_key(), "Gone", &[])
            .await
            .unwrap();
        let room_kept = store
            .create_room(store.new_key(), "Kept", &[])
            .await
            .unwrap();
        for (uri, name) in [(CLUB_GONE, "Clubgone"), (CLUB_KEPT, "Clubkept")] {
            store
                .record_sighting(NewSighting {
                    uri: uri.to_owned(),
                    kind: SightingKind::Message,
                    at: 1_700_000_000,
                    by: Some("mimi://b.example/u/dave".to_owned()),
                    message: Some("M-test".to_owned()),
                    name: Some(name.to_owned()),
                })
                .unwrap();
        }
        store.save().await.unwrap();
        Self {
            person_gone,
            person_kept,
            room_gone,
            room_kept,
        }
    }

    /// Forgets one of each in `store`, and saves.
    async fn forget(&self, store: &Store) {
        assert!(store.forget_person(&self.person_gone.key).is_some());
        assert!(store.forget_room(&self.room_gone.key).await.is_some());
        assert!(store.forget_catalogue_room(CLUB_GONE));
        store.save().await.unwrap();
    }
}

/// What the file at `path` keeps for each of `records`, in the order
/// person gone, person kept, room gone, room kept, catalogue room gone,
/// catalogue room kept.
async fn kept(path: &Path, records: &Records) -> [Option<String>; 6] {
    let names = DbNames::open_async(path).await.unwrap();
    let catalogue = |uri: &str| {
        names.catalogue_channel(&CatalogueRoom {
            uri: uri.to_owned(),
            first_met: 0,
            last_met: 0,
            ext: Default::default(),
        })
    };
    [
        names.nick(&records.person_gone),
        names.nick(&records.person_kept),
        names.channel(&records.room_gone),
        names.channel(&records.room_kept),
        catalogue(CLUB_GONE),
        catalogue(CLUB_KEPT),
    ]
}

/// Asserts that everything in `kept` has a name.
fn all_named(kept: &[Option<String>; 6]) {
    assert!(kept.iter().all(Option::is_some), "{kept:?}");
}

/// Asserts that only what was forgotten lost its name, and that what was
/// kept has the name it had in `before`.
fn only_the_forgotten_pruned(kept: &[Option<String>; 6], before: &[Option<String>; 6]) {
    assert_eq!(
        kept,
        &[
            None,
            before[1].clone(),
            None,
            before[3].clone(),
            None,
            before[5].clone(),
        ]
    );
}

/// Forgotten while `mimid-irc` was not running: after it starts again
/// and its first load ends with `Loaded`, the rows of the person, the
/// room and the catalogue room the agent forgot are gone, and the names
/// of the others are as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_forgotten_while_the_front_end_was_down_is_pruned_after_a_load() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = with_socket(&server, dir.path());
    let alice = Running::start(&config).await;
    let socket = config.state_dir.join(flow::SOCKET_NAME);
    let names = dir.path().join("irc").join(DATABASE_FILE);
    let records = Records::make(&alice.store).await;

    // The first run names everything at its load.
    let remote = Remote::start(&socket, &alice.token(), &names).await;
    remote.stop().await;
    let before = kept(&names, &records).await;
    all_named(&before);

    records.forget(&alice.store).await;
    // Still there while the front end is away: nothing told it.
    assert_eq!(kept(&names, &records).await, before);

    let remote = Remote::start(&socket, &alice.token(), &names).await;
    remote.stop().await;
    only_the_forgotten_pruned(&kept(&names, &records).await, &before);

    alice.stop().await;
}

/// A room forgotten while the front end was away must not keep its
/// in-memory channel name after the reload: JOIN of the name finds no
/// stale room key, so it hosts a new room under the name instead of
/// answering nothing (bead mimid-hehk.188).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_room_forgotten_while_away_is_joined_again_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = with_socket(&server, dir.path());
    let alice = Running::start(&config).await;
    let token = alice.token();
    let names = dir.path().join("irc").join(DATABASE_FILE);
    let records = Records::make(&alice.store).await;
    let mut proxy = Proxy::start(
        dir.path().join("proxy.sock"),
        config.state_dir.join(flow::SOCKET_NAME),
    );

    let proxy_path = proxy.path.clone();
    let (remote, ()) = tokio::join!(
        Remote::start(&proxy_path, &token, &names),
        proxy.next(Mode::Pass)
    );
    let before = kept(&names, &records).await;
    all_named(&before);
    let channel = before[2].clone().expect("the forgotten room's channel");
    let (mut irc, _) = Irc::register(remote.addr, &token, "alice", &[]).await;
    irc.until("the first run's JOIN of the room", |m| {
        m.command == "JOIN" && m.params.first() == Some(&channel)
    })
    .await;

    // The agent forgets the room while the front end is disconnected.
    alice.stop().await;
    irc.until("the agent-gone NOTICE", |m| {
        m.command == "NOTICE" && m.text().starts_with(AGENT_GONE)
    })
    .await;
    let again = Running::start(&config).await;
    records.forget(&again.store).await;
    proxy.next(Mode::Pass).await;
    irc.until("the agent-back NOTICE", |m| {
        m.command == "NOTICE" && m.text() == AGENT_BACK
    })
    .await;
    only_the_forgotten_pruned(&kept(&names, &records).await, &before);

    // A connection after the reload: the old room is not shown, and its
    // name is free, so JOIN of it is answered with a new room's JOIN.
    let (mut fresh, _) = Irc::register(remote.addr, &token, "alice", &[]).await;
    let burst = fresh.sync().await;
    assert!(
        !burst
            .iter()
            .any(|m| m.command == "JOIN" && m.params.first() == Some(&channel)),
        "{channel} is gone: {burst:#?}"
    );
    fresh.send(&format!("JOIN {channel}")).await;
    let answered = fresh.sync().await;
    fresh.unread(answered);
    // The PONG came after the JOIN command was handled: a new room under
    // the name proves the name was free, not a stale key.
    assert!(
        again
            .store
            .state()
            .rooms()
            .values()
            .any(|room| room.name.as_deref() == Some("Gone")),
        "JOIN {channel} did not host a new room"
    );
    let join = fresh
        .until("the JOIN of the new room", |m| {
            m.command == "JOIN" && m.params.first() == Some(&channel)
        })
        .await;
    assert_eq!(join.params, [channel]);

    drop(fresh);
    drop(irc);
    remote.stop().await;
    again.stop().await;
}

/// What the test's proxy does with one connection from the front end.
enum Mode {
    /// Passes every byte both ways until either side closes.
    Pass,
    /// Passes the frames until the agent's first `Records`, passes that
    /// one, then closes both sides and says so: the load never ends.
    CutAfterRecords(oneshot::Sender<()>),
}

/// A proxy on a Unix socket of its own in front of the agent's: each
/// connection that reaches it waits for the test to say what to do with
/// it ([`Mode`]).
struct Proxy {
    path: PathBuf,
    arrivals: mpsc::UnboundedReceiver<oneshot::Sender<Mode>>,
    task: JoinHandle<()>,
}

impl Proxy {
    fn start(path: PathBuf, agent: PathBuf) -> Self {
        let listener = UnixListener::bind(&path).unwrap();
        let (arrived, arrivals) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            loop {
                let Ok((from, _)) = listener.accept().await else {
                    return;
                };
                let (tx, rx) = oneshot::channel();
                if arrived.send(tx).is_err() {
                    return;
                }
                let agent = agent.clone();
                tokio::spawn(async move {
                    let Ok(mode) = rx.await else { return };
                    let Ok(to) = UnixStream::connect(&agent).await else {
                        return;
                    };
                    match mode {
                        Mode::Pass => {
                            let (mut from, mut to) = (from, to);
                            let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
                        }
                        Mode::CutAfterRecords(cut) => {
                            cut_after_records(from, to).await;
                            let _ = cut.send(());
                        }
                    }
                });
            }
        });
        Self {
            path,
            arrivals,
            task,
        }
    }

    /// Waits for the next connection to reach the proxy and gives it
    /// `mode`.
    async fn next(&mut self, mode: Mode) {
        let arrived = self.arrivals.recv().await.expect("the proxy runs");
        assert!(arrived.send(mode).is_ok(), "the connection waits");
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Passes the front end's bytes to the agent as they come, and the
/// agent's frames back one by one up to and including its first
/// `Records`; then drops both connections.
async fn cut_after_records(from: UnixStream, to: UnixStream) {
    let (mut from_read, mut from_write) = from.into_split();
    let (mut to_read, mut to_write) = to.into_split();
    let upstream = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut from_read, &mut to_write).await;
    });
    let mut reader = frame::Reader::new();
    let mut buffer = vec![0; 64 * 1024];
    'read: loop {
        let n = to_read.read(&mut buffer).await.unwrap();
        assert!(n > 0, "the agent closed before it sent Records");
        reader.push(&buffer[..n]);
        while let Some(body) = reader.next_frame().unwrap() {
            from_write
                .write_all(&frame::encode(&body).unwrap())
                .await
                .unwrap();
            if matches!(AgentMessage::decode(&body), Ok(AgentMessage::Records(_))) {
                break 'read;
            }
        }
    }
    upstream.abort();
    drop(from_write);
    drop(to_read);
}

/// A connection that drops during a `Load` prunes nothing: the agent
/// restarts (a new run, so the front end loads anew), the person, room
/// and catalogue room are forgotten before the front end reconnects,
/// and its first connection back is cut after the agent's first
/// `Records`. Once it has connected again every row is still there; the
/// load after that, which ends with `Loaded`, prunes the forgotten ones
/// and keeps the others' names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_load_cut_short_prunes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = with_socket(&server, dir.path());
    let alice = Running::start(&config).await;
    let token = alice.token();
    let names = dir.path().join("irc").join(DATABASE_FILE);
    let records = Records::make(&alice.store).await;
    let mut proxy = Proxy::start(
        dir.path().join("proxy.sock"),
        config.state_dir.join(flow::SOCKET_NAME),
    );

    let proxy_path = proxy.path.clone();
    let (remote, ()) = tokio::join!(
        Remote::start(&proxy_path, &token, &names),
        proxy.next(Mode::Pass)
    );
    let before = kept(&names, &records).await;
    all_named(&before);
    let (mut irc, _) = Irc::register(remote.addr, &token, "alice", &[]).await;

    alice.stop().await;
    irc.until("the agent-gone NOTICE", |m| {
        m.command == "NOTICE" && m.text().starts_with(AGENT_GONE)
    })
    .await;
    // Its next connection waits at the proxy while the agent restarts
    // and forgets.
    let again = Running::start(&config).await;
    records.forget(&again.store).await;

    let (cut, was_cut) = oneshot::channel();
    proxy.next(Mode::CutAfterRecords(cut)).await;
    was_cut.await.unwrap();
    // The front end is back at the proxy: it has given that connection
    // up, and its load never ended.
    let arrived = proxy.arrivals.recv().await.expect("the proxy runs");
    assert_eq!(kept(&names, &records).await, before);

    assert!(arrived.send(Mode::Pass).is_ok());
    irc.until("the agent-back NOTICE", |m| {
        m.command == "NOTICE" && m.text() == AGENT_BACK
    })
    .await;
    only_the_forgotten_pruned(&kept(&names, &records).await, &before);

    drop(irc);
    remote.stop().await;
    again.stop().await;
}
