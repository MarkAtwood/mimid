//! The `mimid-irc` program (bead mimid-wmdj.1.7) against a daemon's
//! front-end socket: started from its own configuration file and served
//! as its `main` does (`Program::start`, then `Program::serve`), in this
//! process. What needs no agent (the lock, a missing agent) is also run
//! through the binary itself, in crates/mimid-irc/tests/binary.rs.
//!
//! - Its names and system notice marks are in its own `irc.sqlite`, and
//!   survive a restart (decision mimid-1wgh.290).
//! - Two programs and the agent's own `[irc]` name independently, and the
//!   agent refuses a second connection of one instance (decision
//!   mimid-1wgh.266).
//! - A second program on one state directory is stopped by its lock.
//! - `REHASH` reads the program's file and not the agent's, and its TLS
//!   listener serves its own certificate files (decision mimid-1wgh.270).
//! - Web Push subscriptions and the VAPID key are in `irc.sqlite`, and a
//!   push goes out signed with that key.
//! - Tailnet identity is the agent's answer to `PeerIdentify`, and `tailnet
//!   deny` is refused here (decision mimid-1wgh.303).
//! - The agent going and coming back is told, and writes go through
//!   again (decision mimid-1wgh.301).
//! - A message too large for a frame of the agent's socket is a line
//!   saying so, never missing (decision mimid-1wgh.275 item 4; decision
//!   mimid-1wgh.330).
//!
//! Oracles: the decisions named; the rows read back from `irc.sqlite` and
//! the agent's own store and database, not the program's word; the 382
//! and notice shapes of tests/rehash.rs; soju.im/webpush and RFC 8292 as
//! tests/irc_v2.rs checks them, with tests/common/webpush.rs's own
//! decryption. Every wait is on a line from a server, never on a clock
//! (bead mimid-67e0).

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use common::irc::{Irc, Msg};
use common::tailscaled::{FakeTailscaled, alices_phone, status};
use common::webpush::{ClientKeys, FakePushService, check_vapid};
use common::{ALICE, Running, Server, config_at, config_toml, fixture, server};
use mimid_agent::Config;
use mimid_agent_irc::IrcError;
use mimid_agent_irc::name_store::{NameStore as _, RoomName};
use mimid_agent_irc::names_db::{DATABASE_FILE, DbNames};
use mimid_agent_store::InvitePolicy;
use mimid_agent_store::api::AGENT_DOWN;
use mimid_agent_store::push::PushSubscriptions;
use mimid_agent_store::reachability::reachability_notice;
use mimid_agent_store::record::Room;
use mimid_frontend::flow;
use mimid_frontend_client::ConnectError;
use mimid_irc::{Program, ProgramError};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// The agent's table that turns the socket on.
const SOCKET: &str = "[frontend]\nenabled = true\n";

/// A program's `[irc]` table: a free loopback port, the defaults else.
const IRC: &str = "[irc]\nlisten = \"127.0.0.1:0\"\n";

/// What decision mimid-1wgh.301's NOTICEs start with.
const AGENT_GONE: &str = "mimid: the agent is not running";
const AGENT_BACK: &str = "mimid: the agent is back";

/// The caps a full client asks for.
const CAPS: [&str; 3] = ["message-tags", "server-time", "echo-message"];

/// alice's daemon with the front-end socket on, and `extra` after it.
fn agent(server: &Server, dir: &Path, extra: &str) -> Config {
    Config::parse(&config_toml(
        server,
        ALICE,
        dir,
        "any",
        &format!("{SOCKET}{extra}"),
    ))
    .unwrap()
}

/// Writes the program `name`'s configuration file under `dir`, for
/// `agent`'s daemon: its state directory `<name>-state`, `instance`, the
/// agent token as its credential, and `tables` after the top-level keys.
fn program_file(dir: &Path, name: &str, instance: &str, agent: &Config, tables: &str) -> PathBuf {
    let path = dir.join(format!("{name}.toml"));
    std::fs::write(
        &path,
        format!(
            "state_dir = \"{}\"\nsocket = \"{}\"\ncredential_file = \"{}\"\ninstance = \"{instance}\"\n{tables}",
            state_dir(dir, name).display(),
            agent.state_dir.join(flow::SOCKET_NAME).display(),
            agent.state_dir.join(mimid_agent::token::TOKEN_FILE).display(),
        ),
    )
    .unwrap();
    path
}

fn state_dir(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}-state"))
}

fn load(path: &Path) -> mimid_irc::config::Config {
    mimid_irc::config::Config::load(path).unwrap()
}

/// A program serving in a task.
struct Started {
    addr: SocketAddr,
    tls: Option<SocketAddr>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Started {
    async fn start(path: &Path) -> Self {
        common::logs();
        let program = Program::start(&load(path)).await.unwrap();
        let addr = program.irc_addr();
        let tls = program.tls_addr();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(program.serve(stopped));
        Self {
            addr,
            tls,
            stop,
            task,
        }
    }

    /// Stops it; the state lock is free once this returns.
    async fn stop(self) {
        self.stop.send_replace(true);
        self.task.await.unwrap();
    }
}

/// The room record named `name` in `alice`'s store.
fn room(alice: &Running, name: &str) -> Room {
    alice
        .store
        .state()
        .rooms
        .values()
        .find(|r| r.name.as_deref() == Some(name))
        .cloned()
        .unwrap_or_else(|| panic!("no room {name}"))
}

/// The channel name `name`'s `irc.sqlite` keeps for `room`.
async fn kept_channel(dir: &Path, name: &str, room: &Room) -> Option<String> {
    DbNames::open_async(&state_dir(dir, name).join(DATABASE_FILE))
        .await
        .unwrap()
        .channel(room)
}

/// Whether `m` is a NOTICE of the service holding `text`.
fn service_notice(m: &Msg, text: &str) -> bool {
    m.command == "NOTICE" && m.source.starts_with("*mimid!") && m.text().contains(text)
}

/// Registers at `addr` and reads to the end of what a connection is
/// first sent: the burst, the JOINs and any replayed notice.
async fn connect(addr: SocketAddr, token: &str) -> Irc {
    let (mut irc, _) = Irc::register(addr, token, "alice", &CAPS).await;
    irc.sync().await;
    irc
}

/// The channels a connection was joined to.
fn joined(irc: &Irc) -> Vec<String> {
    irc.seen
        .iter()
        .filter(|m| m.command == "JOIN")
        .map(|m| m.params[0].clone())
        .collect()
}

/// How many times a connection was shown the service's `text`.
fn shown(irc: &Irc, text: &str) -> usize {
    irc.seen.iter().filter(|m| service_notice(m, text)).count()
}

/// A program's channel names and its marks of the system notices shown
/// are in its `irc.sqlite`: a restart keeps both, a name put in the file
/// while it was stopped is the one it shows, and the notice it showed
/// before the restart is not shown again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_and_marks_survive_a_restart_in_irc_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = agent(&server, dir.path(), "");
    let alice = Running::start(&config).await;
    let token = alice.token();
    let unreachable = reachability_notice(false);
    alice.store.tell_reachability(false).await;
    let path = program_file(dir.path(), "p", "p", &config, IRC);

    let first = Started::start(&path).await;
    let mut irc = connect(first.addr, &token).await;
    assert_eq!(shown(&irc, unreachable), 1, "the notice stored before");
    irc.send("JOIN #lobby").await;
    irc.until("the NAMES end of #lobby", |m| m.command == "366")
        .await;
    drop(irc);
    first.stop().await;

    let lobby = room(&alice, "lobby");
    assert_eq!(
        kept_channel(dir.path(), "p", &lobby).await.as_deref(),
        Some("#lobby"),
        "the name is in irc.sqlite, not in the agent's records"
    );
    assert!(
        !lobby.ext.contains_key("irc"),
        "nothing of the program's is in the agent's record: {:?}",
        lobby.ext
    );

    let again = Started::start(&path).await;
    let irc = connect(again.addr, &token).await;
    assert_eq!(joined(&irc), ["#lobby"]);
    assert_eq!(
        shown(&irc, unreachable),
        0,
        "the mark of the notice shown survived the restart"
    );
    drop(irc);
    again.stop().await;

    // The file is what it reads: a name written there while it was
    // stopped is the one it shows.
    {
        let mut names = DbNames::open_async(&state_dir(dir.path(), "p").join(DATABASE_FILE))
            .await
            .unwrap();
        let mut lobby = lobby.clone();
        names
            .set_room(&mut lobby, Some(RoomName::Channel("#kept-here".to_owned())))
            .unwrap();
    }
    let third = Started::start(&path).await;
    let irc = connect(third.addr, &token).await;
    assert_eq!(joined(&irc), ["#kept-here"]);
    drop(irc);
    third.stop().await;
    alice.stop().await;
}

/// The agent's own `[irc]` and two programs, against one agent at once
/// (decision mimid-1wgh.266): each keeps its own names and its own marks.
/// A name one program keeps is not the other's, and a notice one of them
/// showed is still shown by the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_s_irc_and_two_programs_name_independently() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = agent(&server, dir.path(), IRC);
    let alice = Running::start(&config).await;
    let token = alice.token();
    let unreachable = reachability_notice(false);
    alice.store.tell_reachability(false).await;

    let mut inside = connect(alice.irc.unwrap(), &token).await;
    assert_eq!(shown(&inside, unreachable), 1);
    inside.send("JOIN #lobby").await;
    inside
        .until("the NAMES end of #lobby", |m| m.command == "366")
        .await;
    drop(inside);
    let lobby = room(&alice, "lobby");

    // b's file names the room before b ever runs.
    {
        let mut names = DbNames::open_async(&state_dir(dir.path(), "b").join(DATABASE_FILE))
            .await
            .unwrap();
        let mut lobby = lobby.clone();
        names
            .set_room(&mut lobby, Some(RoomName::Channel("#only-in-b".to_owned())))
            .unwrap();
    }
    let a = Started::start(&program_file(dir.path(), "a", "a", &config, IRC)).await;
    let b = Started::start(&program_file(dir.path(), "b", "b", &config, IRC)).await;

    let on_a = connect(a.addr, &token).await;
    let on_b = connect(b.addr, &token).await;
    assert_eq!(joined(&on_a), ["#lobby"]);
    assert_eq!(joined(&on_b), ["#only-in-b"]);
    assert_eq!(shown(&on_a, unreachable), 1, "a keeps its own marks");
    assert_eq!(shown(&on_b, unreachable), 1, "b keeps its own marks");
    drop((on_a, on_b));

    // The agent's own IRC is as it was: its name, and its mark.
    let inside = connect(alice.irc.unwrap(), &token).await;
    assert_eq!(joined(&inside), ["#lobby"]);
    assert_eq!(shown(&inside, unreachable), 0);
    drop(inside);
    let on_a = connect(a.addr, &token).await;
    assert_eq!(shown(&on_a, unreachable), 0);
    drop(on_a);

    a.stop().await;
    b.stop().await;
    assert_eq!(
        kept_channel(dir.path(), "a", &lobby).await.as_deref(),
        Some("#lobby")
    );
    assert_eq!(
        kept_channel(dir.path(), "b", &lobby).await.as_deref(),
        Some("#only-in-b"),
        "a did not overwrite b's name"
    );
    alice.stop().await;
}

/// The agent refuses a second connection of an instance that is
/// connected (`busy`), after the program's tries again (decision
/// mimid-1wgh.303); once the first has stopped the same instance is let
/// in again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_instance_twice_is_refused_by_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = agent(&server, dir.path(), "");
    let alice = Running::start(&config).await;
    let first = Started::start(&program_file(dir.path(), "one", "same", &config, IRC)).await;

    let second = program_file(dir.path(), "two", "same", &config, IRC);
    match Program::start(&load(&second)).await {
        Err(ProgramError::Irc(IrcError::Agent(ConnectError::Refused { code, .. }))) => {
            assert_eq!(code, "busy");
        }
        other => panic!("a second connection of one instance: {other:?}"),
    }
    // The first still serves.
    drop(connect(first.addr, &alice.token()).await);

    first.stop().await;
    let second = Started::start(&second).await;
    drop(connect(second.addr, &alice.token()).await);
    second.stop().await;
    alice.stop().await;
}

/// A second program on one state directory, under another instance name
/// so that the agent would let it in, is stopped by its lock; the first
/// goes on serving, and once it has stopped the directory is free.
/// (That the lock comes before `irc.sqlite` is opened is
/// crates/mimid-irc/tests/binary.rs.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_program_on_one_state_directory_is_stopped_by_its_lock() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = agent(&server, dir.path(), "");
    let alice = Running::start(&config).await;
    let path = program_file(dir.path(), "p", "p", &config, IRC);
    let first = Started::start(&path).await;

    // Another instance name, so only the lock can refuse it.
    let other = program_file(dir.path(), "q", "q", &config, IRC);
    std::fs::write(
        &other,
        std::fs::read_to_string(&other)
            .unwrap()
            .replace("q-state", "p-state"),
    )
    .unwrap();
    match Program::start(&load(&other)).await {
        Err(ProgramError::Locked { path }) => {
            assert_eq!(path, state_dir(dir.path(), "p").join("lock"));
        }
        other => panic!("a second program on one state directory: {other:?}"),
    }
    drop(connect(first.addr, &alice.token()).await);
    first.stop().await;
    // Free once the first has stopped.
    let other = Started::start(&other).await;
    other.stop().await;
    alice.stop().await;
}

/// REHASH at the program reads the program's file: a change there is
/// named as needing a restart, the certificate is read again from its own
/// files, and 382 names its file. A change in the agent's file is not
/// read: the agent's invite policy stays, and no notice names it. The
/// TLS listener serves the program's own certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rehash_reads_the_program_s_own_file_only() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let (config, agent_path) = config_at(&server, ALICE, dir.path(), "any", SOCKET);
    let alice = Running::start(&config).await;
    let token = alice.token();
    let tls = format!(
        "[tls]\ncert = \"{}\"\nkey = \"{}\"\n",
        fixture("server.pem").display(),
        fixture("server.key").display()
    );
    let with_tls = format!("[irc]\nlisten = \"127.0.0.1:0\"\nlisten_tls = \"127.0.0.1:0\"\n{tls}");
    let path = program_file(dir.path(), "p", "p", &config, &with_tls);
    let program = Started::start(&path).await;

    // Its own certificate, which the test CA signed for localhost.
    let mut over_tls = Irc::connect_tls(program.tls.unwrap(), "localhost").await;
    over_tls.send(&format!("PASS {token}")).await;
    over_tls.send("NICK alice").await;
    over_tls.send("USER alice 0 * :tls").await;
    over_tls.until_command("422").await;
    drop(over_tls);

    let (mut irc, _) = Irc::register(program.addr, &token, "alice", &[]).await;
    std::fs::write(
        &agent_path,
        config_toml(&server, ALICE, dir.path(), "never", SOCKET),
    )
    .unwrap();
    program_file(
        dir.path(),
        "p",
        "p",
        &config,
        &with_tls.replace("[irc]\n", "[irc]\nserver_name = \"other.invalid\"\n"),
    );
    irc.send("REHASH").await;
    let lines = irc.sync().await;
    let rehashing: Vec<&Msg> = lines.iter().filter(|m| m.command == "382").collect();
    assert_eq!(rehashing.len(), 1, "{lines:#?}");
    assert_eq!(rehashing[0].params[1], path.display().to_string());
    assert_eq!(rehashing[0].source, "mimid.invalid", "still the old name");
    let notices: Vec<&str> = lines
        .iter()
        .filter(|m| m.command == "NOTICE")
        .map(Msg::text)
        .collect();
    assert!(
        notices.contains(&"REHASH: [irc] changed in the file and needs a restart to take effect"),
        "{notices:#?}"
    );
    assert!(
        notices.contains(&"REHASH: [tls] certificate is now in use"),
        "{notices:#?}"
    );
    assert!(
        !notices.iter().any(|n| n.contains("invites")),
        "the agent's file was not read: {notices:#?}"
    );
    assert_eq!(alice.store.invite_policy(), InvitePolicy::Any);
    drop(irc);
    program.stop().await;
    alice.stop().await;
}

/// soju.im/webpush through the program: the subscription and the VAPID
/// key are kept in its `irc.sqlite` and not in the agent's database, and
/// a push goes out encrypted to the subscription and signed with the key
/// 005 announced (decision mimid-1wgh.290).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_push_lives_in_irc_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = agent(&server, dir.path(), "");
    let alice = Running::start(&config).await;
    let token = alice.token();
    let program = Started::start(&program_file(dir.path(), "p", "p", &config, IRC)).await;
    let mut service = FakePushService::start(201).await;
    let endpoint = format!("http://{}/push/phone", service.addr);
    let keys = ClientKeys::new();

    let (mut phone, burst) = Irc::register(program.addr, &token, "alice", &[]).await;
    let vapid = burst
        .iter()
        .filter(|m| m.command == "005")
        .flat_map(|m| m.params.clone())
        .find_map(|t| t.strip_prefix("VAPID=").map(str::to_owned))
        .expect("VAPID in 005");
    phone
        .send(&format!(
            "WEBPUSH REGISTER {endpoint} {}",
            keys.register_keys()
        ))
        .await;
    assert_eq!(
        phone.until_command("WEBPUSH").await.params,
        ["REGISTER", endpoint.as_str()]
    );
    drop(phone);

    // A read marker moved on another connection is pushed (tests/irc_v2.rs).
    let (mut desk, _) = Irc::register(program.addr, &token, "alice", &CAPS).await;
    desk.send("JOIN #p").await;
    desk.until_command("366").await;
    desk.send("PRIVMSG #p :read me").await;
    let echo = desk
        .until("the echo", |m| {
            m.command == "PRIVMSG" && m.text() == "read me"
        })
        .await;
    desk.send(&format!("MARKREAD #p timestamp={}", echo.tags["time"]))
        .await;
    let pushed = service.next().await;
    check_vapid(&pushed, &vapid, &format!("http://{}", service.addr));
    let line = String::from_utf8(keys.decrypt(&pushed.body)).unwrap();
    assert_eq!(Msg::parse(&line).command, "MARKREAD", "{line}");
    // `push` and `push drop` are answered by the program from its own
    // file (bead mimid-hehk.254); it holds no credential table, so the
    // credential is named by number. The endpoint's path is never shown.
    let service_texts = |seen: Vec<Msg>| -> Vec<String> {
        seen.iter()
            .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
            .map(|m| m.text().to_owned())
            .collect()
    };
    desk.send("PRIVMSG *mimid :push").await;
    let listed = service_texts(desk.sync().await);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(listed[0].starts_with("1  irc  credential "), "{listed:?}");
    assert!(
        listed[0].ends_with(&format!("  push service \"{}\"", service.addr)),
        "{listed:?}"
    );
    assert!(!listed[0].contains("/push/phone"), "{listed:?}");
    desk.send("PRIVMSG *mimid :push drop 2").await;
    assert_eq!(
        service_texts(desk.sync().await),
        ["there is no push subscription 2: push numbers 1 to 1"]
    );
    drop(desk);
    program.stop().await;
    let agent_user = alice.store.tenant().clone();
    alice.stop().await;

    let kept = mimid_agent_core::write_gate::WriteGate::of(
        &state_dir(dir.path(), "p").join(DATABASE_FILE),
    )
    .with_turn(|| {
        PushSubscriptions::open_front_end_file(&state_dir(dir.path(), "p").join(DATABASE_FILE))
    })
    .await
    .unwrap();
    let endpoints: Vec<String> = kept
        .list("irc")
        .unwrap()
        .into_iter()
        .map(|s| s.endpoint)
        .collect();
    assert_eq!(endpoints, [endpoint]);
    // The VAPID key is the process's, in the global table (docs/design/
    // multi-user-agent.md §5).
    assert!(
        kept.server_key("irc-vapid", || Err("none".to_owned()))
            .await
            .is_ok()
    );
    let agents = mimid_agent_core::write_gate::WriteGate::of(
        &config.state_dir.join(mimid_agent::DATABASE_FILE),
    )
    .with_turn(|| {
        PushSubscriptions::open(
            &config.state_dir.join(mimid_agent::DATABASE_FILE),
            &agent_user,
        )
    })
    .await
    .unwrap();
    assert!(
        agents.list("irc").unwrap().is_empty(),
        "nothing in the agent's"
    );
    assert!(
        agents
            .server_key("irc-vapid", || Err("none".to_owned()))
            .await
            .is_err(),
        "no VAPID key in the agent's"
    );
}

/// Tailnet identity through the program: with `[tailnet] identity` on
/// both sides a peer registers with no credential, because the agent,
/// asked with `PeerIdentify`, asked tailscaled; with it off at the
/// program nobody is asked and a credential is needed. `tailnet deny` is
/// refused here, the denied nodes being the agent's (decision
/// mimid-1wgh.303).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tailnet_identity_is_asked_of_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeTailscaled::start(dir.path(), status(), Some(alices_phone())).await;
    let server = server(dir.path(), &[ALICE]).await;
    let mut config = agent(&server, dir.path(), "");
    config.tailnet = mimid_agent::tailnet::TailnetSetting {
        identity: true,
        socket: fake.socket.clone(),
        recheck_s: 3600,
        ..mimid_agent::tailnet::TailnetSetting::default()
    };
    let alice = Running::start(&config).await;
    let on = Started::start(&program_file(
        dir.path(),
        "on",
        "on",
        &config,
        &format!("{IRC}[tailnet]\nidentity = true\n"),
    ))
    .await;
    let off = Started::start(&program_file(dir.path(), "off", "off", &config, IRC)).await;

    let asked = fake.whois_calls();
    let mut irc = Irc::connect(on.addr).await;
    irc.send("NICK alice").await;
    irc.send("USER alice 0 * :x").await;
    irc.until_command("001").await;
    assert!(fake.whois_calls() > asked, "the agent asked tailscaled");
    irc.send("PRIVMSG *mimid :tailnet deny pixel-8.tailnet.ts.net")
        .await;
    let said = irc
        .until("the deny answer", |m| {
            m.command == "NOTICE" && m.source.starts_with("*mimid!")
        })
        .await;
    assert!(
        said.text().ends_with(mimid_irc::tailnet::DENY_AT_THE_AGENT),
        "{}",
        said.text()
    );
    drop(irc);

    let asked = fake.whois_calls();
    let mut irc = Irc::connect(off.addr).await;
    irc.send("NICK alice").await;
    irc.send("USER alice 0 * :x").await;
    irc.until("464", |m| m.command == "464").await;
    assert_eq!(fake.whois_calls(), asked, "nobody was asked");
    drop(irc);

    on.stop().await;
    off.stop().await;
    alice.stop().await;
}

/// The agent stopped under a running program: its users stay connected
/// and are told, a write is refused with D7's text, and when the agent is
/// back they are told and writes go through (decision mimid-1wgh.301).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_going_and_coming_back_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = agent(&server, dir.path(), "");
    let alice = Running::start(&config).await;
    let token = alice.token();
    let program = Started::start(&program_file(dir.path(), "p", "p", &config, IRC)).await;
    let (mut irc, _) = Irc::register(program.addr, &token, "alice", &CAPS).await;
    irc.send("JOIN #kept").await;
    irc.until_command("366").await;

    alice.stop().await;
    irc.until("the agent-gone NOTICE", |m| {
        m.command == "NOTICE" && m.text().starts_with(AGENT_GONE)
    })
    .await;
    irc.send("PRIVMSG #kept :while down").await;
    let refused = irc.until("404", |m| m.command == "404").await;
    assert_eq!(refused.text(), format!("Cannot send: {AGENT_DOWN}"));

    let again = Running::start(&config).await;
    irc.until("the agent-back NOTICE", |m| {
        m.command == "NOTICE" && m.text() == AGENT_BACK
    })
    .await;
    irc.send("PRIVMSG #kept :back again").await;
    irc.until("the echo", |m| {
        m.command == "PRIVMSG" && m.text() == "back again"
    })
    .await;
    assert!(
        !again
            .store
            .state()
            .messages
            .values()
            .any(|m| m.body == "while down"),
        "a refused PRIVMSG was not kept"
    );
    drop(irc);
    program.stop().await;
    again.stop().await;
}

/// What the program shows for a message the agent sent it only as a
/// stub (decision mimid-1wgh.330; the text is the bead's, mimid-wmdj.1.11):
/// in the system Chat a NOTICE from the service to the user's nick, and
/// in a channel a NOTICE from the server to the channel, each with the
/// size and none of the content. Planted through the agent's own store, a
/// frame long: a notice of the system Chat (`MessageAdded`), and a message
/// of the channel grown past a frame (`MessageChanged`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_too_large_for_a_frame_is_shown_as_such() {
    const TOO_LARGE: &str = "a message too large to show here";
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = agent(&server, dir.path(), "");
    let alice = Running::start(&config).await;
    let token = alice.token();
    alice.store.tell_reachability(false).await;
    let program = Started::start(&program_file(dir.path(), "p", "p", &config, IRC)).await;
    let mut irc = connect(program.addr, &token).await;
    irc.send("JOIN #lobby").await;
    irc.until("the NAMES end of #lobby", |m| m.command == "366")
        .await;
    irc.send("PRIVMSG #lobby :small for now").await;
    irc.until("the echo", |m| {
        m.command == "PRIVMSG" && m.text() == "small for now"
    })
    .await;

    let huge = "x".repeat(mimid_frontend::MAX_FRAME_LEN);
    alice
        .store
        .answer_in_system_chat(std::slice::from_ref(&huge))
        .expect("a system Chat");
    alice.store.save().await.unwrap();
    let notice = irc
        .until("the system Chat's line", |m| service_notice(m, TOO_LARGE))
        .await;
    let me = irc
        .seen
        .iter()
        .find(|m| m.command == "JOIN")
        .map(|m| m.source.split('!').next().unwrap_or_default().to_owned())
        .expect("the user's JOIN");
    assert_eq!(notice.params[0], me, "to the user's own nick");
    assert!(notice.text().ends_with(" octets)"), "{notice:?}");

    let key = alice
        .store
        .state()
        .messages
        .values()
        .find(|m| m.body == "small for now")
        .expect("the message sent")
        .key
        .clone();
    alice
        .store
        .state()
        .messages
        .get_mut(&key)
        .expect("the message sent")
        .body = huge;
    assert!(alice.store.mark_deleted(&key, 1));
    alice.store.save().await.unwrap();
    let line = irc
        .until("the channel's line", |m| {
            m.command == "NOTICE" && m.params[0] == "#lobby" && m.text().starts_with(TOO_LARGE)
        })
        .await;
    assert!(
        !line.source.starts_with("*mimid!"),
        "from the server: {line:?}"
    );
    assert!(
        !irc.seen.iter().any(|m| m.raw.contains("xxxxxxxx")),
        "no line carries the content"
    );
    drop(irc);
    program.stop().await;
    alice.stop().await;
}
