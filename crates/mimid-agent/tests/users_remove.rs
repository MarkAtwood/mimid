//! `mimid-agent <config> users remove <name>` and `--abandon`
//! (docs/design/multi-user-agent.md §6.1; bead mimid-vc8m.7.3), with real
//! hubs on loopback and their admin APIs.
//!
//! What is driven, through `mimid_agent::users::users` as `main` calls it
//! or, where two processes on one database are the point, through the
//! `mimid-agent` program itself:
//!
//! - each kind of room: with other members, a one-to-one room, one the
//!   user is alone in, a one-to-one room whose other user has unplugged, an
//!   invite not joined, and one on another provider's hub that the user is
//!   the last member of;
//! - beside a running daemon that goes on serving and writing for another
//!   user, and with none, when the other user's rows must not change;
//! - a step the hub refuses, or whose answer is lost, at the leave, at the
//!   close and at the account's deletion: the command stops and names the
//!   room, the rows are kept, and it goes on from there when run again;
//! - an enable, a second removal and a `danger` edit while a removal is
//!   under way, with the daemon and after it has stopped;
//! - `--abandon` with the hub down, and with it up.
//!
//! Oracles: note §6.1; protocol-07 §3.5 and room-policy-04 §5 for what
//! the other members and the hub hold of each room afterwards; the hubs'
//! own stores and rooms; and the agent's database read from its schema, so
//! that a table added later is looked at too.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use common::{ALICE, BOB, BOB_B, Running, Server, server, two_providers, until_probe, until_store};
use mimi_room_policy::{Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_agent::Config;
use mimid_agent::users::{UsersError, users};
use mimid_agent_core::{
    Agent, AgentConfig, FailPoint, HostOptions, REMOVAL_LOCK_FILE, RoomStatus, StateLock, Tenant,
    UserId, WorldAccess, rooms_at,
};
use mimid_agent_store::Store;
use mimid_server::store::ConsentMode;
use multi::{Multi, database, rows_of, rows_of_id, serve_admin, session_status, state_dir};
use tokio::sync::Notify;

const CAROL: &str = "mimi://a.example/u/carol";

/// `users <words>`, as `main` runs it: what it printed, whether or not it
/// failed, and how it ended.
async fn run(config: &Config, words: &[&str]) -> (String, Result<(), UsersError>) {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    let ended = users(config, &words, &mut out).await;
    (String::from_utf8(out).unwrap(), ended)
}

/// [`run`], which must succeed.
async fn done(config: &Config, words: &[&str]) -> String {
    let (out, ended) = run(config, words).await;
    if let Err(error) = ended {
        panic!("{words:?}: {} after {out}", chain(&error));
    }
    out
}

/// `error` with its sources.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}

/// The step and the chain of a [`UsersError::NotRemoved`].
fn stopped_at((out, ended): (String, Result<(), UsersError>)) -> (String, String) {
    match ended {
        Err(error) => {
            let text = chain(&error);
            match error {
                UsersError::NotRemoved { at, .. } => (at, text),
                _ => panic!("{text}"),
            }
        }
        Ok(()) => panic!("removed: {out}"),
    }
}

/// The configuration of an agent of `server`'s users, whose `[provider]
/// admin` is at `admin`, serving at `listen`.
fn toml(server: &Server, dir: &Path, listen: &str, admin: std::net::SocketAddr) -> String {
    multi::table_toml(
        server,
        dir,
        listen,
        "any",
        &format!("[provider]\nadmin = \"{admin}\"\n"),
    )
}

/// `names` enrolled on `server` through `admin`, and a daemon running
/// them; the configuration names the address it serves at, with its
/// passwords.
async fn start(
    server: &Server,
    dir: &Path,
    admin: std::net::SocketAddr,
    names: &[&str],
) -> (Multi, Config, Vec<String>) {
    let config = Config::parse(&toml(server, dir, "127.0.0.1:0", admin)).unwrap();
    let mut passwords = Vec::new();
    for name in names {
        let out = done(&config, &["add", name]).await;
        // This fixture is about user removal, not the provider's consent
        // policy (decision mimid-1wgh.369): keep pre-0040 implicit
        // behaviour for the account the admin API just made.
        let user = format!("mimi://a.example/u/{name}");
        assert!(
            server
                .store
                .set_consent_mode(&user, ConsentMode::Implicit)
                .await
                .unwrap()
        );
        passwords.push(
            out.lines()
                .find_map(|line| line.strip_prefix("    "))
                .unwrap()
                .to_owned(),
        );
    }
    let daemon = Multi::start(&config).await;
    let mut live = config;
    live.listen = Some(daemon.addr);
    (daemon, live, passwords)
}

/// `live` serving at a port of its own choosing, for a daemon started
/// after the one it names has stopped: that one's port was let go when
/// it stopped, and another test may have bound it since (bead
/// mimid-hehk.262). A command run with `live` afterwards does not reach
/// the new daemon.
fn anywhere(live: &Config) -> Config {
    let mut config = live.clone();
    config.listen = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
    config
}

fn tenant(dir: &Path, name: &str) -> Tenant {
    mimid_agent_core::users::named_at(&database(dir), name)
        .unwrap()
        .unwrap_or_else(|| panic!("{name} has no row"))
        .0
}

/// The users who have a client in `room`'s group at `server`'s hub, and
/// its participants, each once.
async fn at_hub(server: &Server, room: &str) -> (Vec<String>, Vec<String>) {
    let summary = server
        .hub
        .room_summaries(Some(room))
        .await
        .unwrap()
        .remove(0);
    let text = |bytes: &Vec<u8>| String::from_utf8(bytes.clone()).unwrap();
    let mut members: Vec<String> = summary.members.iter().map(|(_, who)| text(who)).collect();
    members.sort();
    members.dedup();
    let participants = summary
        .participants
        .unwrap()
        .iter()
        .map(|(user, _)| text(user))
        .collect();
    (members, participants)
}

async fn is_closed(server: &Server, room: &str) -> bool {
    server.hub.room_summaries(Some(room)).await.unwrap()[0]
        .closed_at
        .is_some()
}

/// Waits until `store`'s agent is in `room`.
async fn in_room(store: &Store, room: &str) {
    until_store("the room joined", store, |s| {
        s.state().room_of_uri(room).is_some()
    })
    .await;
}

/// The key of `store`'s record of `room`.
fn key_of(store: &Store, room: &str) -> String {
    store.state().room_of_uri(room).unwrap().clone()
}

/// A room alice makes with `others`, joined by bob if he is one.
async fn room(daemon: &Multi, name: &str, others: &[&str]) -> String {
    let others: Vec<String> = others.iter().map(|o| (*o).to_owned()).collect();
    let room = daemon
        .alice
        .create_room(daemon.alice.new_key(), name, &others)
        .await
        .unwrap()
        .uri;
    if !others.is_empty() {
        in_room(daemon.bob(), &room).await;
    }
    room
}

/// Waits until only bob has a client in each of `rooms` at the hub: his
/// device has committed alice's Removes.
async fn only_bob_is_left(server: &Server, bob: &Store, rooms: &[&str]) {
    for room in rooms {
        until_probe("alice's Removes committed", bob, || async {
            (at_hub(server, room).await.0 == [BOB]).then_some(())
        })
        .await;
    }
}

/// A blob file of `content`, last stored `age` ago, named in the
/// `blob_refs` of `users`. Its path.
fn blob(dir: &Path, content: &[u8], age: Duration, users: &[UserId]) -> std::path::PathBuf {
    let blobs =
        mimid_agent_store::blobs::BlobStore::open(state_dir(dir).join(mimid_agent::BLOBS_DIR))
            .unwrap();
    let info = blobs.put(content).unwrap();
    blobs
        .touch(info.id.as_str(), SystemTime::now() - age)
        .unwrap();
    let connection = rusqlite::Connection::open(database(dir)).unwrap();
    connection.busy_timeout(Duration::from_secs(10)).unwrap();
    for user in users {
        connection
            .execute(
                "INSERT INTO blob_refs (user_id, hash) VALUES (?1, ?2)",
                rusqlite::params![user.get(), info.id.as_str().trim_start_matches('s')],
            )
            .unwrap();
    }
    state_dir(dir)
        .join(mimid_agent::BLOBS_DIR)
        .join(info.id.as_str())
}

/// The whole of §6.1 from the `mimid-agent` program, in a process of its
/// own, while the daemon here sends for bob into the same database.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_is_taken_out_of_every_kind_of_room_beside_a_running_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[CAROL]).await;
    let admin = serve_admin(&server, None).await;
    let carol = Running::start(&common::config(&server, CAROL, dir, "any")).await;
    let (daemon, live, passwords) = start(&server, dir, admin, &["alice", "bob"]).await;
    let bob = Arc::clone(daemon.bob());
    let (alice_id, bob_id) = (tenant(dir, "alice").user_id(), tenant(dir, "bob").user_id());

    let shared = room(&daemon, "shared", &[BOB]).await;
    let (direct, _) = daemon
        .alice
        .open_direct(daemon.alice.new_key(), BOB)
        .await
        .unwrap();
    let direct = direct.uri;
    in_room(&bob, &direct).await;
    let alone = room(&daemon, "alone", &[]).await;
    // A one-to-one room whose other user has unplugged: alice's client is
    // the only one, and room-policy-04 §5 does not let her leave.
    let (emptied, _) = daemon
        .alice
        .open_direct(daemon.alice.new_key(), CAROL)
        .await
        .unwrap();
    let emptied = emptied.uri;
    in_room(&carol.store, &emptied).await;
    carol
        .store
        .remove_own_clients(&key_of(&carol.store, &emptied))
        .await
        .unwrap();
    until_probe("carol unplugged", &daemon.alice, || async {
        (at_hub(&server, &emptied).await.0 == [ALICE]).then_some(())
    })
    .await;
    carol.stop().await;
    bob.send(bob.new_key(), &key_of(&bob, &shared), "for alice", &[])
        .await
        .unwrap();
    until_store("bob's message", &daemon.alice, |s| {
        s.state().messages().values().any(|m| m.body == "for alice")
    })
    .await;
    let old = Duration::from_secs(2 * 3600);
    let hers = blob(dir, b"alice's alone", old, &[alice_id]);
    let both = blob(dir, b"both users'", old, &[alice_id, bob_id]);
    // Young enough that a store of the daemon's may not have saved the
    // record that names it.
    let young = blob(dir, b"just stored", Duration::ZERO, &[alice_id]);

    // A room she is added to while disabled: an invite never joined.
    done(&live, &["disable", "alice"]).await;
    let late = bob
        .create_room(bob.new_key(), "late", &[ALICE.to_owned()])
        .await
        .unwrap()
        .uri;
    assert_eq!(at_hub(&server, &late).await.0, [ALICE, BOB]);

    let path = dir.join("agent.toml");
    std::fs::write(&path, toml(&server, dir, &daemon.addr.to_string(), admin)).unwrap();
    let removal = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_mimid-agent"))
            .arg(path)
            .args(["users", "remove", "alice"])
            .env("RUST_LOG", "off")
            .output()
            .unwrap()
    });
    // bob's own sends, each several write transactions of the daemon's,
    // for as long as the other process takes.
    let mut sent = 0;
    while !removal.is_finished() {
        bob.send(bob.new_key(), &key_of(&bob, &shared), "meanwhile", &[])
            .await
            .unwrap();
        sent += 1;
    }
    let removal = removal.await.unwrap();
    let out = String::from_utf8(removal.stdout).unwrap();
    let err = String::from_utf8(removal.stderr).unwrap();
    assert!(removal.status.success(), "{out}\n{err}");
    for room in [&shared, &direct, &alone, &emptied, &late] {
        assert!(out.contains(&format!("Left {room}.")), "{room}: {out}");
    }
    assert!(out.contains("1 of its attachment files"), "{out}");
    assert!(sent > 0);

    // Nothing of hers is left: rows, blobs, account.
    assert_eq!(rows_of_id(dir, alice_id), Vec::<String>::new());
    assert!(!done(&live, &["list"]).await.contains("alice"));
    assert!(!hers.exists() && both.exists() && young.exists());
    assert!(server.store.account_of_user(ALICE).await.unwrap().is_none());
    // The rooms nobody is left in are closed; the others are not.
    assert!(is_closed(&server, &alone).await && is_closed(&server, &emptied).await);
    for room in [&shared, &direct, &late] {
        assert!(!is_closed(&server, room).await, "{room}");
    }
    // bob commits her Removes: no leaf of hers is left in any group, and
    // in the one-to-one room alone she stays a participant.
    only_bob_is_left(&server, &bob, &[&shared, &direct, &late]).await;
    assert_eq!(at_hub(&server, &shared).await.1, [BOB]);
    assert_eq!(at_hub(&server, &late).await.1, [BOB]);
    let mut pair = at_hub(&server, &direct).await.1;
    pair.sort();
    assert_eq!(pair, [ALICE, BOB]);

    // The daemon serves bob as before, and alice no more.
    assert_eq!(session_status(&daemon.base(), &passwords[1]).await, 200);
    assert_eq!(session_status(&daemon.base(), &passwords[0]).await, 401);
    bob.send(bob.new_key(), &key_of(&bob, &shared), "after", &[])
        .await
        .unwrap();
    // The name is free again, here and at the hub.
    let out = done(&live, &["add", "alice"]).await;
    assert!(
        out.contains("The running daemon runs the user now."),
        "{out}"
    );
    daemon.stop().await;
}

/// With no daemon, the command writes the database alone: what it changes
/// of the other user's is nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_users_rows_are_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[]).await;
    let admin = serve_admin(&server, None).await;
    let (daemon, live, _) = start(&server, dir, admin, &["alice", "bob"]).await;
    let (alice_id, bob_id) = (tenant(dir, "alice").user_id(), tenant(dir, "bob").user_id());
    let shared = room(&daemon, "shared", &[BOB]).await;
    daemon.stop().await;
    let his = blob(dir, b"bob's alone", Duration::ZERO, &[bob_id]);
    let both = blob(dir, b"both users'", Duration::ZERO, &[alice_id, bob_id]);

    let before = rows_of(dir, "alice");
    assert!(!rows_of(dir, "bob").is_empty() && !before.is_empty());
    let out = done(&live, &["remove", "bob"]).await;
    assert!(out.contains(&format!("Left {shared}.")), "{out}");
    assert_eq!(rows_of(dir, "alice"), before);
    assert_eq!(rows_of_id(dir, bob_id), Vec::<String>::new());
    // Nothing else writes the directory, so a blob's age does not matter.
    assert!(!his.exists() && both.exists());
    assert!(!out.contains("attachment"), "{out}");
    assert!(matches!(
        run(&live, &["remove", "bob"]).await.1,
        Err(UsersError::NoSuchUser(name)) if name == "bob"
    ));

    let daemon = Multi::start(&anywhere(&live)).await;
    until_probe("bob's Removes committed", &daemon.alice, || async {
        (at_hub(&server, &shared).await.0 == [ALICE]).then_some(())
    })
    .await;
    daemon.stop().await;
}

/// What the admin API in front of the hub's does to one call, once.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Refuses it, the hub not asked.
    Refuse,
    /// Loses the hub's answer to it.
    LoseAnswer,
    /// Holds it until told to go on.
    Hold,
}

/// The hub's admin API behind one [`Fault`].
#[derive(Default)]
struct Faulty {
    /// The method and the end of the path it happens to.
    next: std::sync::Mutex<Option<(Fault, &'static str, &'static str)>>,
    held: Notify,
    go: Notify,
}

impl Faulty {
    async fn serve(self: &Arc<Self>, server: &Server) -> std::net::SocketAddr {
        async fn layer(
            State(faulty): State<Arc<Faulty>>,
            request: Request,
            next: Next,
        ) -> Response {
            let fault = {
                let mut armed = faulty.next.lock().unwrap();
                let hit = armed.is_some_and(|(_, method, end)| {
                    request.method() == method && request.uri().path().ends_with(end)
                });
                if hit { armed.take() } else { None }
            };
            let lost = || axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
            match fault.map(|(fault, ..)| fault) {
                None => next.run(request).await,
                Some(Fault::Refuse) => lost(),
                Some(Fault::LoseAnswer) => {
                    assert!(next.run(request).await.status().is_success());
                    lost()
                }
                Some(Fault::Hold) => {
                    faulty.held.notify_one();
                    faulty.go.notified().await;
                    next.run(request).await
                }
            }
        }
        let app =
            mimid_server::local::router(Arc::clone(&server.hub), server.store.clone(), None).layer(
                axum::middleware::from_fn_with_state(Arc::clone(self), layer),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    fn arm(&self, fault: Fault, method: &'static str, end: &'static str) {
        *self.next.lock().unwrap() = Some((fault, method, end));
    }
}

/// Roles for a room whose members, as who is invited becomes, lack
/// `canRemoveSelf` (room-policy-04 §8.1.2), and whose admin can give them
/// a role that has it.
const MEMBER: u32 = 2;
const ADMIN: u32 = 3;
const FREE: u32 = 4;

fn roles_that_hold() -> RoleData {
    let role = |role_index, name: &str, role_capabilities, changes: &[(u32, &[u32])]| Role {
        role_index,
        role_name: name.to_owned(),
        role_description: String::new(),
        role_capabilities,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: changes
            .iter()
            .map(|(from, to)| SingleSourceRoleChangeTargets {
                from_role_index: *from,
                target_role_indexes: to.to_vec(),
            })
            .collect(),
    };
    let member = vec![
        Capability::CAN_ADD_OWN_CLIENT,
        Capability::CAN_RECEIVE_MESSAGE,
        Capability::CAN_SEND_MESSAGE,
    ];
    let mut free = member.clone();
    free.push(Capability::CAN_REMOVE_SELF);
    let mut admin = free.clone();
    admin.extend([
        Capability::CAN_ADD_PARTICIPANT,
        Capability::CAN_REMOVE_PARTICIPANT,
        Capability::CAN_CHANGE_USER_ROLE,
    ]);
    RoleData {
        roles: vec![
            role(1, "banned", vec![], &[]),
            role(MEMBER, "member", member, &[]),
            role(
                ADMIN,
                "admin",
                admin,
                &[(0, &[MEMBER]), (MEMBER, &[0, FREE]), (FREE, &[0])],
            ),
            role(FREE, "free", free, &[(FREE, &[0])]),
        ],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_step_stops_it_and_running_it_again_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[]).await;
    let faulty = Arc::new(Faulty::default());
    let admin = faulty.serve(&server).await;
    let (daemon, live, _) = start(&server, dir, admin, &["alice", "bob"]).await;
    let bob = Arc::clone(daemon.bob());
    let alice_id = tenant(dir, "alice").user_id();
    let alone = room(&daemon, "alone", &[]).await;
    let held = {
        let mut agent = bob.agent().lock().await;
        let room = agent
            .host_room(&HostOptions {
                roles: Some(roles_that_hold()),
                ..HostOptions::named("held")
            })
            .await
            .unwrap();
        agent.invite(&room, ALICE).await.unwrap();
        room
    };
    in_room(&daemon.alice, &held).await;

    // Nothing is left behind by a step that stops: every row is kept, the
    // user stays, disabled, and the hub keeps the account.
    let kept = async |what: &str| {
        assert!(!rows_of_id(dir, alice_id).is_empty(), "{what}");
        let listed = done(&live, &["list"]).await;
        let row = listed.lines().find(|l| l.starts_with("alice")).unwrap();
        assert!(row.contains("disabled"), "{what}: {row}");
    };

    // The room's policy refuses the leave.
    let (at, why) = stopped_at(run(&live, &["remove", "alice"]).await);
    assert_eq!(at, format!("leaving {held}"));
    assert!(why.contains("users remove alice"), "{why}");
    assert!(
        why.contains("refused") || why.contains("NotAllowed"),
        "{why}"
    );
    kept("the leave refused").await;
    assert!(server.store.account_of_user(ALICE).await.unwrap().is_some());
    assert_eq!(at_hub(&server, &held).await.0, [ALICE, BOB]);

    // bob gives her a role that may leave; then the hub does not close
    // the room she was alone in.
    bob.agent()
        .lock()
        .await
        .change_role(&held, ALICE, FREE)
        .await
        .unwrap();
    faulty.arm(Fault::Refuse, "POST", "/close");
    let (at, why) = stopped_at(run(&live, &["remove", "alice"]).await);
    assert!(at.starts_with("closing mimi://a.example/r/"), "{at}");
    assert!(why.contains("503"), "{why}");
    kept("a close refused").await;

    // The close goes through and the account's deletion does not.
    faulty.arm(Fault::Refuse, "DELETE", "alice");
    let (at, _) = stopped_at(run(&live, &["remove", "alice"]).await);
    assert_eq!(at, "deleting its account on the hub");
    assert!(is_closed(&server, &alone).await);
    kept("the deletion refused").await;

    // The account is deleted and the answer is lost: there is nothing to
    // sign in with any more, and nothing left to leave.
    faulty.arm(Fault::LoseAnswer, "DELETE", "alice");
    let (at, _) = stopped_at(run(&live, &["remove", "alice"]).await);
    assert_eq!(at, "deleting its account on the hub");
    assert!(server.store.account_of_user(ALICE).await.unwrap().is_none());
    kept("the deletion's answer lost").await;

    let out = done(&live, &["remove", "alice"]).await;
    assert!(!out.contains("Left "), "every room was left before: {out}");
    assert_eq!(rows_of_id(dir, alice_id), Vec::<String>::new());
    only_bob_is_left(&server, &bob, &[&held]).await;
    daemon.stop().await;
}

/// The events of `room` in the log of `server`'s hub, whose database is
/// under `dir`.
fn logged(server: &Server, dir: &Path, room: &str) -> i64 {
    rusqlite::Connection::open(dir.join(format!("{}.sqlite", server.domain)))
        .unwrap()
        .query_row(
            "SELECT count(*) FROM room_event WHERE room_id = ?1",
            [room],
            |row| row.get(0),
        )
        .unwrap()
}

/// A crash between the hub's acceptance of a leave and its record here:
/// the next run sends the same proposals again, which the hub answers
/// without taking them twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_accepted_but_not_recorded_is_not_sent_as_a_second_one() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[]).await;
    let admin = serve_admin(&server, None).await;
    let (daemon, live, _) = start(&server, dir, admin, &["alice", "bob"]).await;
    let shared = room(&daemon, "shared", &[BOB]).await;
    daemon.stop().await;

    let alice = tenant(dir, "alice");
    {
        let config = || AgentConfig {
            server_url: server.base.clone(),
            token: mimid_agent_core::users::live_token_at(&database(dir), &alice).unwrap(),
            user_uri: ALICE.to_owned(),
            state_dir: state_dir(dir),
            full_tree_hubs: Vec::new(),
            did_webvh: Default::default(),
            world_access: WorldAccess::Refuse,
            server_roots: Vec::new(),
        };
        // Under a removal's lock a daemon may be running her: refused
        // while she is enabled.
        let removal = StateLock::take_removal(&state_dir(dir), WorldAccess::Refuse).unwrap();
        let Err(refused) = Agent::open_for_held(config(), &alice, Arc::new(removal)).await else {
            panic!("an enabled user's agent opened under a removal's lock");
        };
        assert!(chain(&refused).contains("enabled"), "{refused}");
        let lock = StateLock::take_dir(&state_dir(dir), WorldAccess::Refuse).unwrap();
        let mut agent = Agent::open_for_held(config(), &alice, Arc::new(lock))
            .await
            .unwrap();
        agent.poll().await.unwrap();
        agent.fail_next(FailPoint::AfterAccepted);
        agent.leave(&shared).await.unwrap_err();
        agent.close().await;
    }
    let status = || {
        rooms_at(&database(dir), &alice)
            .unwrap()
            .rooms
            .into_iter()
            .find(|room| room.uri == shared)
            .unwrap()
            .status
    };
    assert_eq!(
        status(),
        RoomStatus::Active,
        "the acceptance is not recorded"
    );
    let events = logged(&server, dir, &shared);

    done(&live, &["remove", "alice"]).await;
    assert_eq!(logged(&server, dir, &shared), events);
    assert_eq!(rows_of_id(dir, alice.user_id()), Vec::<String>::new());
}

/// While a removal is under way nothing else owns its user's MLS state:
/// an enable is refused by the daemon, and with the daemon gone by the
/// command itself, as are a second removal and `danger`, which owns the
/// whole directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enable_while_a_removal_is_under_way_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[]).await;
    let faulty = Arc::new(Faulty::default());
    let admin = faulty.serve(&server).await;
    let (daemon, live, passwords) = start(&server, dir, admin, &["alice", "bob"]).await;
    let bob_id = tenant(dir, "bob").user_id();
    daemon
        .bob()
        .create_room(daemon.bob().new_key(), "alone", &[])
        .await
        .unwrap();

    faulty.arm(Fault::Hold, "POST", "/close");
    let removal = done(&live, &["remove", "bob"]);
    let meanwhile = async {
        faulty.held.notified().await;

        let (_, ended) = run(&live, &["enable", "bob"]).await;
        let refused = ended.unwrap_err();
        let text = chain(&refused);
        assert!(matches!(refused, UsersError::Daemon(_)), "{text}");
        assert!(
            text.contains("409") && text.contains("users remove"),
            "{text}"
        );
        assert_eq!(session_status(&daemon.base(), &passwords[1]).await, 401);
        assert_eq!(session_status(&daemon.base(), &passwords[0]).await, 200);
        for words in [&["remove", "bob"][..], &["remove", "bob", "--abandon"]] {
            assert!(
                matches!(run(&live, words).await.1, Err(UsersError::Removing(_))),
                "{words:?}"
            );
        }

        // The daemon stops under it, and one starts again: it runs alice alone.
        daemon.stop().await;
        assert!(matches!(
            run(&live, &["enable", "bob"]).await.1,
            Err(UsersError::Removing(path)) if path.ends_with(REMOVAL_LOCK_FILE)
        ));
        let mut out = Vec::new();
        let edit = mimid_agent_store::edit::edit(
            &state_dir(dir),
            &state_dir(dir).join(mimid_agent::BLOBS_DIR),
            WorldAccess::Refuse,
            &["sql".to_owned(), "DELETE FROM outbox".to_owned()],
            &mut out,
        );
        assert!(
            matches!(
                edit,
                Err(mimid_agent_store::edit::EditError::DaemonRunning(_))
            ),
            "{edit:?}"
        );
        let again = Multi::start(&anywhere(&live)).await;
        assert_eq!(again.users, 1);

        faulty.go.notify_one();
        again
    };
    let (_, again) = tokio::join!(removal, meanwhile);
    assert_eq!(rows_of_id(dir, bob_id), Vec::<String>::new());
    assert_eq!(session_status(&again.base(), &passwords[0]).await, 200);
    again.stop().await;
}

/// The user is the last member of a room of another provider's hub, whose
/// admin API is not this agent's to call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_member_of_another_hubs_room_leaves_it_and_the_room_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let (a, b) = two_providers(dir, &[], &[BOB_B]).await;
    let admin = serve_admin(&a, None).await;
    let (daemon, live, _) = start(&a, dir, admin, &["alice"]).await;
    let alice_id = tenant(dir, "alice").user_id();
    let bob = Running::start(&common::config(&b, BOB_B, dir, "any")).await;
    let room = bob
        .store
        .create_room(bob.store.new_key(), "at b", &[ALICE.to_owned()])
        .await
        .unwrap();
    in_room(&daemon.alice, &room.uri).await;
    bob.store.leave(&room.key).await.unwrap();
    until_probe("bob's leave committed", &daemon.alice, || async {
        (at_hub(&b, &room.uri).await.0 == [ALICE]).then_some(())
    })
    .await;

    let (at, why) = stopped_at(run(&live, &["remove", "alice"]).await);
    assert_eq!(at, format!("closing {}", room.uri));
    assert!(
        why.contains("b.example") && why.contains("close-room"),
        "{why}"
    );
    assert!(!rows_of_id(dir, alice_id).is_empty());
    // She has left it: b.example's operator can close it now.
    b.hub.close_room(&room.uri).await.unwrap();

    done(&live, &["remove", "alice"]).await;
    assert_eq!(rows_of_id(dir, alice_id), Vec::<String>::new());
    daemon.stop().await;
    bob.stop().await;
}

/// An address nothing answers at.
async fn nothing_at() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abandon_deletes_the_user_and_says_what_it_leaves_behind() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[]).await;
    let admin = serve_admin(&server, None).await;
    let (daemon, live, _) = start(&server, dir, admin, &["alice", "bob"]).await;
    let (alice_id, bob_id) = (tenant(dir, "alice").user_id(), tenant(dir, "bob").user_id());
    let shared = room(&daemon, "shared", &[BOB]).await;
    let alone = room(&daemon, "alone", &[]).await;
    // bob has left a room nobody was left in, which no one has closed.
    let bob = Arc::clone(daemon.bob());
    let left = bob.create_room(bob.new_key(), "left", &[]).await.unwrap();
    bob.leave(&left.key).await.unwrap();
    daemon.stop().await;
    drop(bob);

    // The hub is gone: nothing is left, and nothing is deleted.
    let mut down = live.clone();
    down.provider.admin = Some(nothing_at().await);
    down.server_url = format!("http://{}", nothing_at().await);
    let (_, why) = stopped_at(run(&down, &["remove", "alice"]).await);
    assert!(why.contains("no answer"), "{why}");
    assert!(!rows_of_id(dir, alice_id).is_empty());

    let before = rows_of(dir, "bob");
    let out = done(&down, &["remove", "alice", "--abandon"]).await;
    let line = |what: &str| {
        out.lines()
            .find(|line| line.contains(what))
            .unwrap_or_else(|| panic!("no line about {what}: {out}"))
    };
    assert!(line(&shared).contains("never update its keys"), "{out}");
    assert!(line(&alone).contains("still holds the room"), "{out}");
    assert!(line("the hub's account for").contains(ALICE), "{out}");
    assert!(line("could not be asked").contains("rooms"), "{out}");
    assert_eq!(rows_of_id(dir, alice_id), Vec::<String>::new());
    assert_eq!(rows_of(dir, "bob"), before);
    // What it said is so.
    assert_eq!(at_hub(&server, &shared).await.0, [ALICE, BOB]);
    assert!(!is_closed(&server, &alone).await);
    assert!(server.store.account_of_user(ALICE).await.unwrap().is_some());

    // With the hub up and bob's account gone from it, remove can leave
    // nothing for him and says so; abandon finds the room nobody is in.
    server.store.delete_account(BOB).await.unwrap().unwrap();
    let (at, why) = stopped_at(run(&live, &["remove", "bob"]).await);
    assert_eq!(at, "leaving its rooms");
    assert!(why.contains(&shared) && why.contains("--abandon"), "{why}");
    let out = done(&live, &["remove", "--abandon", "bob"]).await;
    let says = |room: &str, what: &str| {
        assert!(
            out.lines().any(|l| l.contains(room) && l.contains(what)),
            "{room} {what}: {out}"
        );
    };
    says(&shared, "never update its keys");
    says(&left.uri, "still holds the room");
    assert!(!out.contains("the hub's account"), "{out}");
    assert_eq!(rows_of_id(dir, bob_id), Vec::<String>::new());
}
