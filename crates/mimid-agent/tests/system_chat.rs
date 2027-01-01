//! The system Chat through the daemon (bead mimid-7n7n.28, step 2;
//! draft-atwood-jmap-chat-00 §The System Chat, §Account-Level Capability
//! Object; decision mimid-1wgh.217).
//!
//! - The Session's chat capability names `systemChatId` once there is a
//!   system Chat, and its `state` moves with it.
//! - On IRC its notices are NOTICEs from `*mimid!mimid@<server>` to the
//!   user's nick: live, and at connect those stored since the login's
//!   last session, each login (credential) keeping its own mark.
//! - `CHATHISTORY` with target `*mimid` returns them, and `TARGETS` lists
//!   `*mimid`.
//!
//! Oracles: the notice texts are `mimid_agent_store::reachability`'s; the
//! source, target and batch forms are written out by hand from the bead
//! (`*mimid!mimid@<server>`, the user's nick) and
//! ~/PROJECT/IETF/specs/ircv3-chathistory.md.

#![forbid(unsafe_code)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Client, Running, config, server, until_store};
use mimid_agent_irc::name_store::{ExtNames, NameStore, NameStoreError, Pruned, RoomName};
use mimid_agent_irc::names::Had;
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_store::State;
use mimid_agent_store::push::PushSubscriptions;
use mimid_agent_store::reachability::reachability_notice;
use mimid_agent_store::record::{CatalogueRoom, Key, Person, Room};
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// The caps a history-reading client asks for.
const CAPS: [&str; 4] = ["message-tags", "server-time", "batch", "draft/chathistory"];

fn with_irc(dir: &std::path::Path, server: &common::Server) -> mimid_agent::Config {
    let mut config = config(server, ALICE, dir, "from-allowed");
    config.irc = Some(mimid_agent::config::IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..mimid_agent::config::IrcSetting::default()
    });
    config
}

/// Whether `m` is a NOTICE of the service holding `text`.
fn service_notice(m: &Msg, text: &str) -> bool {
    m.command == "NOTICE" && m.source.starts_with("*mimid!mimid@") && m.text().contains(text)
}

/// The service's NOTICEs among `seen`, by text.
fn service_texts(seen: &[Msg]) -> Vec<String> {
    seen.iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!mimid@"))
        .map(|m| m.text().to_owned())
        .collect()
}

/// The nick 001 gave.
fn nick_of(burst: &[Msg]) -> String {
    burst
        .iter()
        .find(|m| m.command == "001")
        .expect("001")
        .params[0]
        .clone()
}

/// A `NameStore` that can stop the session at the start of its system
/// notice replay, before any of the burst is written, and then let it
/// go. The other names are `inner`'s.
#[derive(Debug)]
struct GateNames {
    inner: ExtNames,
    gate: Arc<ReplayGate>,
}

/// The gate of [`GateNames`]: one thread is let through at a time, once
/// armed, and says so on `entered`.
#[derive(Debug)]
struct ReplayGate {
    entered: std::sync::mpsc::Sender<()>,
    release: Arc<Barrier>,
    armed: AtomicBool,
}

impl ReplayGate {
    fn pause(&self) {
        if !self.armed.swap(false, Ordering::SeqCst) {
            return;
        }
        let _ = self.entered.send(());
        let _ = self.release.wait();
    }
}

impl NameStore for GateNames {
    fn nick(&self, person: &Person) -> Option<String> {
        self.inner.nick(person)
    }

    fn since(&self, person: &Person) -> Option<u64> {
        self.inner.since(person)
    }

    fn had(&self, person: &Person) -> Vec<Had> {
        self.inner.had(person)
    }

    fn give_nick(
        &mut self,
        person: &mut Person,
        nick: &str,
        now: u64,
    ) -> Result<(), NameStoreError> {
        self.inner.give_nick(person, nick, now)
    }

    fn forget_person(&mut self, key: &str) -> Result<(), NameStoreError> {
        self.inner.forget_person(key)
    }

    fn channel(&self, room: &Room) -> Option<String> {
        self.inner.channel(room)
    }

    fn hidden_at(&self, room: &Room) -> Option<u64> {
        self.inner.hidden_at(room)
    }

    fn set_room(&mut self, room: &mut Room, name: Option<RoomName>) -> Result<(), NameStoreError> {
        self.inner.set_room(room, name)
    }

    fn forget_room(&mut self, key: &str) -> Result<(), NameStoreError> {
        self.inner.forget_room(key)
    }

    fn system_shown(&self, state: &State, login: &str) -> u64 {
        self.gate.pause();
        self.inner.system_shown(state, login)
    }

    fn note_system_shown(
        &mut self,
        state: &mut State,
        login: &str,
        seq: u64,
    ) -> Result<(), NameStoreError> {
        self.inner.note_system_shown(state, login, seq)
    }

    fn push_subscriptions(&self) -> Option<Arc<PushSubscriptions>> {
        self.inner.push_subscriptions()
    }

    fn catalogue_channel(&self, room: &CatalogueRoom) -> Option<String> {
        self.inner.catalogue_channel(room)
    }

    fn set_catalogue_channel(
        &mut self,
        state: &mut State,
        uri: &str,
        channel: &str,
    ) -> Result<(), NameStoreError> {
        self.inner.set_catalogue_channel(state, uri, channel)
    }

    fn forget_catalogue_channel(&mut self, uri: &str) -> Result<(), NameStoreError> {
        self.inner.forget_catalogue_channel(uri)
    }

    fn prune(
        &mut self,
        people: &std::collections::BTreeSet<Key>,
        rooms: &std::collections::BTreeSet<Key>,
        catalogue: &std::collections::BTreeSet<String>,
    ) -> Result<Pruned, NameStoreError> {
        self.inner.prune(people, rooms, catalogue)
    }
}

/// The daemon's store behind an IRC front end of its own, whose name
/// store holds the replay gate. Returns its address and how to stop it.
async fn gated_irc(
    alice: &Running,
    gate: Arc<ReplayGate>,
) -> (std::net::SocketAddr, watch::Sender<bool>, JoinHandle<()>) {
    let mut options = IrcOptions::new("127.0.0.1:0".parse().unwrap(), "irc.test");
    options.ping_after = Duration::from_secs(3600);
    let names = GateNames {
        inner: ExtNames::default(),
        gate,
    };
    let front_end = IrcFrontEnd::bind_with_names(
        Arc::clone(&alice.store),
        options,
        Arc::clone(&alice.credentials),
        None,
        Box::new(names),
    )
    .await
    .unwrap();
    let addr = front_end.local_addr();
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(front_end.serve(stopped));
    (addr, stop, task)
}

/// Lets the server replay finish, after the client has gone.
fn open_gate(gate: &ReplayGate) {
    let _ = gate.release.wait();
}

/// A TCP client that sends a registration and then never reads, ready to
/// be dropped with an RST while the server is at the replay gate.
#[allow(deprecated)] // SO_LINGER zero is the point: dropping the socket must send an RST.
async fn registering_client(addr: std::net::SocketAddr, token: &str) -> tokio::net::TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_linger(Some(Duration::ZERO)).unwrap();
    let mut stream = socket.connect(addr).await.unwrap();
    stream
        .write_all(
            format!("CAP LS 302\r\nPASS {token}\r\nNICK first\r\nUSER first 0 * :a test client\r\nCAP END\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    stream
}

/// `systemChatId` and `state` of the Session as a client fetches it now.
async fn session(alice: &Running) -> (Option<String>, String) {
    let client = Client::connect(&alice.base(), alice.token().trim()).await;
    let id = client.session["accounts"][&client.account]["accountCapabilities"]
        ["urn:ietf:params:jmap:chat"]["systemChatId"]
        .as_str()
        .map(str::to_owned);
    (id, client.session["state"].as_str().unwrap().to_owned())
}

/// Regression test for bead mimid-7n7n.28, step 2: the Session names the
/// system Chat once it exists, and a new one after it is destroyed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_names_the_system_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(dir.path(), &server)).await;
    let (none, before) = session(&alice).await;
    assert_eq!(none, None, "no system Chat before a notice");

    alice.store.tell_reachability(false).await;
    let (id, after) = session(&alice).await;
    let id = id.expect("a systemChatId");
    assert_eq!(Some(id.clone()), alice.store.system_chat().map(|c| c.key));
    assert_ne!(after, before, "the Session state moves");

    let client = alice.client().await;
    let answer = client
        .call("Chat/set", serde_json::json!({"destroy": [id]}))
        .await;
    assert_eq!(answer["destroyed"][0], id.as_str(), "{answer}");
    let (gone, _) = session(&alice).await;
    assert_eq!(gone, None);
    alice.store.tell_reachability(true).await;
    let (again, _) = session(&alice).await;
    assert!(again.is_some_and(|again| again != id), "a new id");

    alice.stop().await;
}

/// Regression test for bead mimid-7n7n.28, step 2 (Mark, 2026-12-03,
/// 1A; decision mimid-1wgh.217): a notice stored with no IRC client
/// connected is a NOTICE from the service at the next connect; a login
/// back again is shown only what came since its last session, another
/// login everything; a notice stored while connected comes live; and
/// CHATHISTORY with target `*mimid` returns them, TARGETS listing it
/// (decision mimid-1wgh.224).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn irc_replays_the_system_chats_notices_and_serves_their_history() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(dir.path(), &server)).await;
    let addr = alice.irc.unwrap();
    let token = alice.token();
    let token = token.trim();
    let unreachable = reachability_notice(false);
    let reachable = reachability_notice(true);

    // Stored with no client connected: shown at connect, after the burst,
    // to the user's nick, from the service, with its time.
    alice.store.tell_reachability(false).await;
    let (mut irc, burst) = Irc::register(addr, token, "first", &CAPS).await;
    let nick = nick_of(&burst);
    let replayed = irc
        .until("the replayed notice", |m| service_notice(m, unreachable))
        .await;
    assert_eq!(replayed.params[0], nick, "{}", replayed.raw);
    assert!(replayed.tags.contains_key("time"), "{}", replayed.raw);
    assert!(replayed.tags.contains_key("msgid"), "{}", replayed.raw);
    irc.sync().await;
    assert_eq!(service_texts(&irc.seen), [unreachable], "once");

    // Stored while connected: live.
    alice.store.tell_reachability(true).await;
    irc.until("the live notice", |m| service_notice(m, reachable))
        .await;
    // Ended at the server before the next notice is stored. Dropping the
    // connection closes the socket only once its reader task is
    // cancelled, and the session is open until it reads that close; a
    // session still open when the notice comes shows it live and moves
    // this login's mark past it, so the next session had nothing to show
    // and the wait for it hung (bead mimid-7n7n.36). The server closes
    // after QUIT only once its session loop has ended.
    irc.send("QUIT").await;
    assert!(irc.closes().await);
    drop(irc);

    // The same login again: nothing it was shown, only what came since.
    alice.store.tell_reachability(false).await;
    let (mut irc, _) = Irc::register(addr, token, "again", &CAPS).await;
    irc.until("the notice since", |m| service_notice(m, unreachable))
        .await;
    irc.sync().await;
    assert_eq!(service_texts(&irc.seen), [unreachable], "only the new one");
    drop(irc);

    // Another login (an app password): every notice the Chat holds.
    let (_, password) = alice
        .store_credentials()
        .await
        .add("phone", "cli")
        .await
        .unwrap();
    // With an app password the nick is the username, so it is the user's
    // name (bead mimid-vc8m.5).
    let (mut phone, _) = Irc::register(addr, password.shown(), "alice", &CAPS).await;
    phone
        .until("the first notice", |m| service_notice(m, unreachable))
        .await;
    phone.sync().await;
    assert_eq!(
        service_texts(&phone.seen),
        [unreachable, reachable, unreachable],
        "all three, oldest first"
    );

    // CHATHISTORY with target *mimid: the same three, in a batch.
    phone.send("CHATHISTORY LATEST *mimid * 10").await;
    let open = phone
        .until("the chathistory batch", |m| {
            m.command == "BATCH" && m.params.get(1).map(String::as_str) == Some("chathistory")
        })
        .await;
    assert_eq!(open.params[2], "*mimid", "{}", open.raw);
    let id = open.params[0].strip_prefix('+').unwrap().to_owned();
    let mut inside = Vec::new();
    loop {
        let m = phone.line().await;
        if m.command == "BATCH" && m.params[0] == format!("-{id}") {
            break;
        }
        inside.push(m);
    }
    assert_eq!(
        service_texts(&inside),
        [unreachable, reachable, unreachable],
        "{inside:#?}"
    );
    assert!(inside.iter().all(|m| m.params[0] == nick_of(&phone.seen)));

    // TARGETS lists the service.
    phone
        .send("CHATHISTORY TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2100-01-01T00:00:00.000Z 10")
        .await;
    let target = phone
        .until("the *mimid target", |m| {
            m.command == "CHATHISTORY" && m.params.first().map(String::as_str) == Some("TARGETS")
        })
        .await;
    assert_eq!(target.params[1], "*mimid", "{}", target.raw);

    drop(phone);
    alice.stop().await;
}

/// Regression test for bead mimid-hehk.200: a client that drops during
/// the connect burst has not been shown its system notices. The replay
/// gate stops the first connection at the start of the replay, before
/// its burst is written; the client goes away with an RST, the server
/// finishes the failed write, and the same login's next connection must
/// still get every notice. A successful replay is then marked shown, so
/// the connection after it does not repeat them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn system_notices_wait_for_a_successful_write_before_being_marked_shown() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "from-allowed")).await;
    let unreachable = reachability_notice(false);
    alice.store.tell_reachability(false).await;

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let gate = Arc::new(ReplayGate {
        entered: entered_tx,
        release: Arc::new(Barrier::new(2)),
        armed: AtomicBool::new(false),
    });
    let (addr, stop, serving) = gated_irc(&alice, Arc::clone(&gate)).await;
    gate.armed.store(true, Ordering::SeqCst);
    let token = alice.token();
    let token = token.trim();

    // The server reaches the replay with nothing of the burst written.
    let first = registering_client(addr, token).await;
    tokio::task::spawn_blocking(move || entered_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let mut places = alice.store.connections().changes();
    assert_eq!(alice.store.connections().open(), 1, "registered");
    // Away before the write, so the flush cannot succeed.
    drop(first);
    open_gate(&gate);
    while alice.store.connections().open() != 0 {
        places.changed().await.unwrap();
    }

    // The same login: the notice the dropped connection never got.
    let (mut irc, _) = Irc::register(addr, token, "first", &CAPS).await;
    irc.sync().await;
    assert_eq!(
        service_texts(&irc.seen),
        [unreachable],
        "replayed after the drop"
    );
    irc.send("QUIT").await;
    assert!(irc.closes().await);
    drop(irc);

    // That replay was written: the next connection is not shown it again.
    let (mut irc, _) = Irc::register(addr, token, "first", &CAPS).await;
    irc.sync().await;
    assert!(
        service_texts(&irc.seen).is_empty(),
        "shown once: {:#?}",
        irc.seen
    );
    irc.send("QUIT").await;
    assert!(irc.closes().await);
    drop(irc);

    stop.send(true).unwrap();
    serving.await.unwrap();
    alice.stop().await;
}

/// Writes `text` in the system Chat over JMAP; the created Message's id.
async fn command(client: &Client, chat: &str, text: &str) -> String {
    let created = client
        .create(
            "Message",
            serde_json::json!({"chatId": chat, "body": text,
                               "sentAt": "2026-12-03T12:00:00Z"}),
        )
        .await;
    created["id"].as_str().expect("an id").to_owned()
}

/// `consent policy` is one shared service command: IRC's `*mimid` and
/// JMAP's system Chat read and set the same provider-side account
/// policy, and `consents` shows it (decision mimid-1wgh.369).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_policy_is_the_same_on_irc_and_in_the_system_chat() {
    use mimid_server::store::ConsentMode;

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    server
        .store
        .set_consent_mode(ALICE, ConsentMode::Explicit)
        .await
        .unwrap();
    let alice = Running::start(&with_irc(dir.path(), &server)).await;
    let token = alice.token();
    let (mut irc, _) = Irc::register(alice.irc.unwrap(), token.trim(), "irc", &CAPS).await;
    alice.store.tell_reachability(false).await;
    let client = alice.client().await;
    let chat = alice.store.system_chat().unwrap().key;

    // IRC reads the explicit default.
    irc.send("PRIVMSG *mimid :consent policy").await;
    let said = service_texts(&irc.sync().await);
    assert!(
        said.iter()
            .any(|line| line.contains("consent policy: explicit")),
        "{said:?}"
    );

    // The system Chat reads the same policy.
    command(&client, &chat, "consent policy").await;
    let bodies: Vec<String> = client
        .messages(&chat)
        .await
        .iter()
        .filter_map(|m| m["body"].as_str().map(str::to_owned))
        .collect();
    assert!(
        bodies
            .iter()
            .any(|body| body.contains("consent policy: explicit")),
        "{bodies:#?}"
    );

    // Set it from the system Chat; the provider sees only this account.
    command(&client, &chat, "consent policy implicit").await;
    assert_eq!(
        server.store.consent_mode(ALICE).await.unwrap(),
        Some(ConsentMode::Implicit)
    );

    // IRC sees the change and sets it back through the same service.
    irc.send("PRIVMSG *mimid :consent policy").await;
    let said = service_texts(&irc.sync().await);
    assert!(
        said.iter()
            .any(|line| line.contains("consent policy: implicit")),
        "{said:?}"
    );
    irc.send("PRIVMSG *mimid :consent policy explicit").await;
    let said = service_texts(&irc.sync().await);
    assert!(
        said.iter()
            .any(|line| line.contains("consent policy: explicit")),
        "{said:?}"
    );
    assert_eq!(
        server.store.consent_mode(ALICE).await.unwrap(),
        Some(ConsentMode::Explicit)
    );

    drop(irc);
    alice.stop().await;
}

/// Bead mimid-7n7n.31 (decision mimid-1wgh.222): a request written in
/// the system Chat over JMAP stays as the owner's Message and is
/// answered by a notice there; IRC shows the request as the user's
/// PRIVMSG to the service and the answer as the service's NOTICE, as a
/// query to it looks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_in_the_system_chat_is_answered_there_and_shown_on_irc() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(dir.path(), &server)).await;
    let token = alice.token();
    let (mut irc, burst) = Irc::register(alice.irc.unwrap(), token.trim(), "irc", &CAPS).await;
    let nick = nick_of(&burst);
    alice.store.tell_reachability(false).await;
    irc.until("the notice", |m| {
        service_notice(m, reachability_notice(false))
    })
    .await;

    let client = alice.client().await;
    let chat = alice.store.system_chat().unwrap().key;
    let request = command(&client, &chat, "whoami").await;
    let messages = client.messages(&chat).await;
    let asked = messages
        .iter()
        .find(|m| m["id"] == request.as_str())
        .unwrap();
    assert_eq!(asked["body"], "whoami");
    assert_eq!(asked["senderId"], client.account.as_str(), "the owner's");
    let answer = messages
        .iter()
        .find(|m| {
            m["body"]
                .as_str()
                .is_some_and(|b| b.starts_with("you are "))
        })
        .unwrap_or_else(|| panic!("{messages:#?}"));
    assert_ne!(answer["senderId"], client.account.as_str(), "the server's");
    let body = answer["body"].as_str().unwrap();
    assert!(
        body.contains("\n  this front end: mimid-agent-jmap-"),
        "{body}"
    );

    let asked = irc
        .until("the request", |m| {
            m.command == "PRIVMSG" && m.text() == "whoami"
        })
        .await;
    assert!(
        asked.source.starts_with(&format!("{nick}!")),
        "{}",
        asked.raw
    );
    assert_eq!(asked.params[0], "*mimid", "{}", asked.raw);
    irc.until("the answer", |m| service_notice(m, "you are mimi://"))
        .await;

    drop(irc);
    alice.stop().await;
}

/// Bead mimid-7n7n.31 (decision mimid-1wgh.221): a secret is never in
/// the system Chat. `password add` there makes nothing and shows
/// nothing; `passwords` lists a password made at the CLI by name, and
/// after both the password is in neither the store's records nor the
/// database file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_password_is_shown_or_kept_in_the_system_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(dir.path(), &server)).await;
    let (_, password) = alice
        .store_credentials()
        .await
        .add("laptop", "cli")
        .await
        .unwrap();
    let secret = password.shown().to_owned();
    alice.store.tell_reachability(false).await;

    let client = alice.client().await;
    let chat = alice.store.system_chat().unwrap().key;
    command(&client, &chat, "password add phone").await;
    command(&client, &chat, "passwords").await;
    command(&client, &chat, "password list").await;
    let bodies: Vec<String> = client
        .messages(&chat)
        .await
        .iter()
        .filter_map(|m| m["body"].as_str().map(str::to_owned))
        .collect();
    let all = bodies.join("\n");
    assert!(all.contains("password add is not taken here"), "{all}");
    assert!(all.contains("laptop"), "listed by name: {all}");
    assert!(
        alice.credentials.list().iter().all(|c| c.name != "phone"),
        "password add made nothing"
    );

    // Saved, then looked for in the records and on disk.
    alice.store.save().await.unwrap();
    let records = format!("{:?}", *alice.store.state());
    assert!(!records.contains(&secret), "not in the records");
    let compact: String = secret.chars().filter(|c| *c != '-').collect();
    for entry in std::fs::read_dir(alice.store.database_path().parent().unwrap()).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        for needle in [secret.as_bytes(), compact.as_bytes()] {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "{} holds the password",
                path.display()
            );
        }
    }
    alice.stop().await;
}

/// Writes `text` in the system Chat over JMAP; the body of the one
/// notice that answers it.
async fn ask(client: &Client, chat: &str, text: &str) -> String {
    let before: Vec<serde_json::Value> = client.messages(chat).await;
    let request = command(client, chat, text).await;
    let new: Vec<serde_json::Value> = client
        .messages(chat)
        .await
        .into_iter()
        .filter(|m| m["id"] != request.as_str() && !before.iter().any(|b| b["id"] == m["id"]))
        .collect();
    assert_eq!(new.len(), 1, "one answer to {text:?}: {new:#?}");
    assert_ne!(new[0]["senderId"], client.account.as_str(), "the server's");
    new[0]["body"].as_str().unwrap().to_owned()
}

/// The key of `store`'s active room `uri`, which is its Chat's id.
fn active(store: &mimid_agent_store::Store, uri: &str) -> Option<String> {
    store
        .state()
        .rooms()
        .values()
        .find(|r| r.uri == uri && r.status == mimid_agent_store::record::RoomStatus::Active)
        .map(|r| r.key.clone())
}

/// Bead mimid-1wgh.138.14: the room commands IRC alone took are taken in
/// the system Chat, a room named by URI or Chat id, a message by its
/// msgid or message ID, each doing the real thing at the hub; `dcc` and
/// `xdcc` stay IRC's, with their answer.
///
/// Oracles: what bob's agent receives (the burn rule, the call), what
/// alice's store and bob's hold after each change (the expiry policy,
/// bob's devices and participation), the hub's answer to the report, and
/// the attachment's bytes fetched by the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_room_commands_work_in_the_system_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    // alice's daemon leaves bob's invites pending; bob's takes hers.
    let alice = Running::start(&config(&server, ALICE, dir.path(), "from-allowed")).await;
    let bob = Running::start(&config(&server, BOB, dir.path(), "any")).await;
    alice.store.tell_reachability(false).await;
    let client = alice.client().await;
    let chat = alice.store.system_chat().unwrap().key;

    // help lists them in this Chat's form.
    let help = ask(&client, &chat, "help").await;
    for entry in [
        "  rooms ",
        "  invites ",
        "  expire <room>",
        "  burn <room> <text>",
        "  call <room> <url>",
        "  report <room> <msgid>",
        "  remove <room> <user>",
        "  kick <room> <user>",
        "  link <room> <msgid>",
    ] {
        assert!(help.contains(entry), "{entry}: {help}");
    }
    assert!(!help.contains('#'), "{help}");

    // alice hosts a room with bob, whose daemon joins it.
    let deck = alice
        .store
        .create_room(alice.store.new_key(), "deck", &[BOB.to_owned()])
        .await
        .unwrap();
    let uri = deck.uri.clone();
    until_store("bob in deck", &bob.store, |s| active(s, &uri).is_some()).await;

    // rooms: by URI and name, with its state.
    let rooms = ask(&client, &chat, "rooms").await;
    assert!(rooms.contains(&format!("{uri} \"deck\"  in")), "{rooms}");

    // invites: bob's invite to alice waits, and is listed by number.
    let bside = bob
        .store
        .create_room(bob.store.new_key(), "bside", &[ALICE.to_owned()])
        .await
        .unwrap();
    until_store("alice's pending invite", &alice.store, |s| {
        !s.state().invites.is_empty()
    })
    .await;
    let number = alice.store.state().invites[0].number;
    let invites = ask(&client, &chat, "invites").await;
    assert!(
        invites.starts_with(&format!("invite {number} from bob@a.example ({BOB})")),
        "{invites}"
    );
    assert!(invites.contains(&bside.uri), "{invites}");
    assert!(invites.contains(&format!("decline {number}")), "{invites}");

    // expire, by the room's Chat id: the local policy is set and shown.
    assert_eq!(
        ask(&client, &chat, &format!("expire {} 2h", deck.key)).await,
        format!(
            "{uri} \"deck\": messages are deleted here 2h after they arrive; others in the room \
             keep their own copies"
        )
    );
    assert_eq!(
        alice.store.state().rooms()[&deck.key].message_expiry_seconds,
        Some(7200)
    );
    assert_eq!(
        ask(&client, &chat, &format!("expire {uri}")).await,
        format!("{uri} \"deck\": messages are deleted here 2h after they arrive")
    );
    assert_eq!(
        ask(&client, &chat, &format!("expire {uri} off")).await,
        format!("{uri} \"deck\": messages are kept")
    );
    assert_eq!(
        alice.store.state().rooms()[&deck.key].message_expiry_seconds,
        None
    );

    // burn: sent with the read rule, which bob's agent receives.
    let burned = ask(&client, &chat, &format!("burn {uri}  read  once")).await;
    assert!(
        burned.starts_with(&format!("sent to {uri} \"deck\": msgid ")),
        "{burned}"
    );
    until_store("bob's burn-on-read message", &bob.store, |s| {
        s.state()
            .messages()
            .values()
            .any(|m| m.body == "read  once" && m.expiry.burn_on_read)
    })
    .await;

    // call: a link to a call hosted elsewhere.
    let called = ask(
        &client,
        &chat,
        &format!("call {uri} https://meet.example/abc stand up"),
    )
    .await;
    assert!(called.starts_with("sent to "), "{called}");
    until_store("bob's call", &bob.store, |s| {
        s.state().messages().values().any(|m| {
            m.calls
                .iter()
                .any(|c| c.url == "https://meet.example/abc" && c.description == "stand up")
        })
    })
    .await;
    let refused = ask(&client, &chat, &format!("call {uri} http://meet.example/x")).await;
    assert!(refused.contains("not sent"), "{refused}");
    assert_eq!(
        ask(&client, &chat, &format!("call {uri}")).await,
        mimid_agent_store::service::CALL_USAGE_ROOM
    );

    // report: two of bob's messages, by msgid and by message ID, to the
    // hub, which answers.
    let bob_deck = active(&bob.store, &uri).unwrap();
    for text in ["spam one", "spam two"] {
        bob.store
            .send(bob.store.new_key(), &bob_deck, text, &[])
            .await
            .unwrap();
    }
    until_store("bob's two lines at alice", &alice.store, |s| {
        s.state()
            .messages()
            .values()
            .filter(|m| m.body.starts_with("spam ") && m.mimi_id.is_some())
            .count()
            == 2
    })
    .await;
    let (msgid, id) = {
        let state = alice.store.state();
        let of = |body: &str| {
            state
                .messages()
                .values()
                .find(|m| m.body == body)
                .unwrap()
                .clone()
        };
        (
            of("spam one").sender_msg_id,
            mimid_agent_store::blobs::hex(&of("spam two").mimi_id.unwrap().0),
        )
    };
    let reported = ask(&client, &chat, &format!("report {uri} {msgid} {id} 3 junk")).await;
    assert!(
        reported.starts_with("reported 2 message(s) to the room's hub: "),
        "{reported}"
    );
    let none = ask(&client, &chat, &format!("report {uri} nothing")).await;
    assert!(
        none.starts_with("give at least one message id of"),
        "{none}"
    );

    // link: a link the agent serves, to the attachment's bytes.
    let content = b"%PDF-1.7 not really".to_vec();
    let upload = client.session["uploadUrl"]
        .as_str()
        .unwrap()
        .replace("{accountId}", &client.account);
    let uploaded = client
        .http
        .post(upload)
        .bearer_auth(alice.token().trim())
        .header("content-type", "application/pdf")
        .body(content.clone())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let uploaded: serde_json::Value = serde_json::from_slice(&uploaded).unwrap();
    let blob = uploaded["blobId"].as_str().unwrap().to_owned();
    let sent = client
        .create(
            "Message",
            serde_json::json!({"chatId": deck.key, "body": "the file",
                "sentAt": "2026-12-06T12:00:00Z",
                "attachments": [{"blobId": blob, "filename": "deck.pdf",
                "contentType": "application/pdf", "size": content.len(),
                "sha256": blob.strip_prefix('s').unwrap()}]}),
        )
        .await;
    let sent = sent["id"].as_str().unwrap().to_owned();
    until_store("the file accepted", &alice.store, |s| {
        s.state().messages()[&sent].delivery.is_delivered()
    })
    .await;
    let file_msgid = alice.store.state().messages()[&sent].sender_msg_id.clone();
    let linked = ask(&client, &chat, &format!("link {uri} {file_msgid}")).await;
    let url = linked
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("deck.pdf: "))
        .unwrap_or_else(|| panic!("{linked}"))
        .to_owned();
    let got = reqwest::get(&url).await.unwrap();
    assert_eq!(got.status(), 200);
    assert_eq!(got.bytes().await.unwrap().to_vec(), content);
    let second = ask(&client, &chat, &format!("link {uri} {file_msgid} 2")).await;
    assert_eq!(second, "that message has no attachment 2");

    // kick: bob's devices leave; he stays a participant.
    let kicked = ask(&client, &chat, &format!("kick {uri} bob@a.example")).await;
    assert!(
        kicked.starts_with(&format!("kicked bob@a.example from {uri} \"deck\"")),
        "{kicked}"
    );
    until_store("bob kicked", &bob.store, |s| active(s, &uri).is_none()).await;
    let participant = |s: &mimid_agent_store::Store| {
        s.state().rooms()[&deck.key]
            .participants
            .iter()
            .any(|p| p.user == BOB)
    };
    assert!(participant(&alice.store), "still a participant");

    // remove: off the participant list too.
    let removed = ask(&client, &chat, &format!("remove {uri} {BOB}")).await;
    assert!(removed.starts_with("removed "), "{removed}");
    until_store("bob removed", &alice.store, |s| !participant(s)).await;

    // IRC's alone, as before.
    let dcc = format!("dcc {uri} {file_msgid}");
    for text in [dcc.as_str(), "xdcc list"] {
        let answer = ask(&client, &chat, text).await;
        assert!(
            answer.contains("is a command of the IRC front end"),
            "{text}: {answer}"
        );
    }

    bob.stop().await;
    alice.stop().await;
}

/// Bead mimid-1wgh.138.12: `edit` in the system Chat, a room by URI and
/// a message by msgid or by its message ID.
///
/// Oracles: mimi-content-10 §5.5 and §9.3, read at bob's agent, which
/// keeps each new version on the first version's record, and at alice's,
/// whose record of bob's message a refused edit leaves as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edit_works_in_the_system_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "from-allowed")).await;
    let bob = Running::start(&config(&server, BOB, dir.path(), "any")).await;
    alice.store.tell_reachability(false).await;
    let client = alice.client().await;
    let chat = alice.store.system_chat().unwrap().key;

    let help = ask(&client, &chat, "help").await;
    assert!(help.contains("  edit <room> <msgid> <text>"), "{help}");

    let notes = alice
        .store
        .create_room(alice.store.new_key(), "notes", &[BOB.to_owned()])
        .await
        .unwrap();
    let uri = notes.uri.clone();
    until_store("bob in notes", &bob.store, |s| active(s, &uri).is_some()).await;
    let mine = alice
        .store
        .send(alice.store.new_key(), &notes.key, "a draft", &[])
        .await
        .unwrap();
    let bob_notes = active(&bob.store, &uri).unwrap();
    let his = bob
        .store
        .send(bob.store.new_key(), &bob_notes, "bob's", &[])
        .await
        .unwrap();
    until_store("bob's line at alice's", &alice.store, |s| {
        s.state().messages().values().any(|m| m.body == "bob's")
    })
    .await;
    let at = |store: &mimid_agent_store::Store, msgid: &str| {
        store
            .state()
            .messages()
            .values()
            .find(|m| m.sender_msg_id == msgid)
            .cloned()
    };

    let msgid = mine.sender_msg_id.clone();
    let id = mimid_agent_store::blobs::hex(&mine.mimi_id.unwrap().0);
    for (named, text) in [(&msgid, "hello"), (&id, "hello again")] {
        let said = ask(&client, &chat, &format!("edit {uri} {named} {text}")).await;
        assert!(
            said.starts_with(&format!("{uri} \"notes\": edited your message {msgid}")),
            "{said}"
        );
        until_store("the new version at bob's", &bob.store, |s| {
            at(s, &msgid).is_some_and(|m| m.body == text && m.edited_at.is_some())
        })
        .await;
    }

    let said = ask(
        &client,
        &chat,
        &format!("edit {uri} {} rewritten", his.sender_msg_id),
    )
    .await;
    assert!(said.contains("is not yours"), "{said}");
    let kept = at(&alice.store, &his.sender_msg_id).unwrap();
    assert_eq!(kept.body, "bob's");
    assert!(kept.edited_at.is_none() && kept.aliases.is_empty());

    bob.stop().await;
    alice.stop().await;
}

/// Bead mimid-1wgh.138.13: the real-time call verbs in the system Chat:
/// `start-call`, `call-signal` and `rekey` run against the call's own
/// room, named by the URI `start-call` answers with. `media-secret` is
/// refused: the answer would be a stored notice every client reads, and
/// the secret is in neither the records nor the database afterwards
/// (decision mimid-1wgh.221).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_time_calls_work_in_the_system_chat_except_for_the_media_secret() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "from-allowed")).await;
    alice.store.tell_reachability(false).await;
    let client = alice.client().await;
    let chat = alice.store.system_chat().unwrap().key;

    let help = ask(&client, &chat, "help").await;
    for entry in [
        "  start-call <room>",
        "  call-signal <call>",
        "  rekey <call>",
    ] {
        assert!(help.contains(entry), "{entry}: {help}");
    }
    assert!(!help.contains("  media-secret"), "{help}");
    assert!(help.contains("media-secret is not taken here"), "{help}");

    let deck = alice
        .store
        .create_room(alice.store.new_key(), "deck", &[])
        .await
        .unwrap();
    let parent = deck.uri.clone();
    let said = ask(&client, &chat, &format!("start-call {parent}")).await;
    let call_uri = said
        .split_whitespace()
        .find(|word| word.starts_with("mimi://a.example/r/") && *word != parent)
        .unwrap_or_else(|| panic!("{said}"))
        .to_owned();
    assert_ne!(call_uri, parent, "{said}");
    let call = alice
        .store
        .state()
        .rooms()
        .values()
        .find(|room| room.uri == call_uri && room.call)
        .cloned()
        .expect("the call room the command made");
    assert_eq!(call.parent.as_deref(), Some(parent.as_str()));

    let said = ask(
        &client,
        &chat,
        &format!("call-signal {call_uri} offer v=0 o=- 1 1 IN IP4 127.0.0.1 s=-"),
    )
    .await;
    assert!(said.contains("sent offer call signal"), "{said}");

    let before = alice.store.agent().lock().await.epoch(&call_uri).unwrap();
    let said = ask(&client, &chat, &format!("rekey {call_uri}")).await;
    assert!(said.contains("rekeyed to a new epoch"), "{said}");
    let after = alice.store.agent().lock().await.epoch(&call_uri).unwrap();
    assert!(after > before, "{before} -> {after}");

    let said = ask(&client, &chat, &format!("media-secret {call_uri}")).await;
    assert!(said.starts_with("media-secret is not taken here"), "{said}");
    // The refusal did not export it: the store's own export is still
    // there, and its bytes appear in no stored system-Chat body or in
    // the database.
    let secret = alice.store.media_secret(&call.key).await.unwrap();
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(secret.expose_secret());
    alice.store.save().await.unwrap();
    let bodies: Vec<String> = client
        .messages(&chat)
        .await
        .iter()
        .filter_map(|m| m["body"].as_str().map(str::to_owned))
        .collect();
    let all = bodies.join("\n");
    assert!(!all.contains(&encoded), "{all}");
    for entry in std::fs::read_dir(alice.store.database_path().parent().unwrap()).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            !bytes
                .windows(encoded.len())
                .any(|window| window == encoded.as_bytes()),
            "{} holds the media secret",
            path.display()
        );
    }

    alice.stop().await;
}

/// Beads mimid-hehk.254 and mimid-hehk.326: `push` lists the user's
/// push subscriptions, every front end's, oldest first, each with its
/// short stable id, and `push drop <id>` drops the one its id names, the
/// same over IRC's `*mimid` and in the system Chat (one parser, one
/// handler: decision mimid-1wgh.220). Shown is the front end, the
/// credential that registered it, when, and the push service's host;
/// never the endpoint's path, its userinfo or the keys, and a host's
/// bidi and zero-width characters are escaped. Malformed ids, an id
/// that names nothing, and an ambiguous one are refused and drop
/// nothing.
///
/// The rows are registered in the daemon's own handle, as the front ends
/// register them; their times are fixed, so the order and the dates are
/// known. The `test` front end's row is one that neither front end
/// pushes to, so nothing drops it when its credential is revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_lists_and_drops_subscriptions_on_irc_and_in_the_system_chat() {
    use mimid_agent_store::push::Subscription;
    use mimid_agent_store::service::push::{self, short_id};
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(dir.path(), &server)).await;
    let (phone, _) = alice.credentials.add("phone", "test").await.unwrap();
    let (laptop, _) = alice.credentials.add("laptop", "test").await.unwrap();
    let (old, _) = alice.credentials.add("old", "test").await.unwrap();
    alice.credentials.revoke("old", "test").await.unwrap();
    let pushes = alice.pushes.as_ref().expect("push is on by default");
    for (front_end, endpoint, credential, at) in [
        ("irc", "https://push.example:8443/cap-irc", phone.id, 1_000),
        (
            "jmap",
            "https://u:pw@\u{202e}moc.evil\u{200b}.example/cap-jmap",
            laptop.id,
            2_000,
        ),
        ("test", "https://old.example/cap-old", old.id, 3_000),
    ] {
        let mut row = Subscription::new(
            front_end,
            endpoint,
            [("auth".to_owned(), "secret-auth".to_owned())].into(),
            serde_json::Value::Null,
            credential,
        );
        row.created_at = at;
        pushes.register(&row).await.unwrap();
    }
    let (first_id, second_id, third_id) = (
        short_id("https://push.example:8443/cap-irc"),
        short_id("https://u:pw@\u{202e}moc.evil\u{200b}.example/cap-jmap"),
        short_id("https://old.example/cap-old"),
    );
    let first = format!(
        "{first_id}  irc  phone  made 1970-01-01T00:00:01Z  push service \"push.example:8443\""
    );
    let second = format!(
        "{second_id}  jmap  laptop  made 1970-01-01T00:00:02Z  push service \
         \"\\u{{202e}}moc.evil\\u{{200b}}.example\""
    );
    let third = format!(
        "{third_id}  test  old (revoked)  made 1970-01-01T00:00:03Z  push service \"old.example\""
    );
    let no_secret = |text: &str| {
        for secret in ["cap-", "secret-auth", "u:pw", "\u{202e}", "\u{200b}"] {
            assert!(!text.contains(secret), "{secret:?} in {text}");
        }
    };

    // IRC's *mimid.
    let token = alice.token();
    let (mut irc, _) = Irc::register(alice.irc.unwrap(), token.trim(), "irc", &CAPS).await;
    irc.send("PRIVMSG *mimid :push").await;
    let listed = service_texts(&irc.sync().await);
    assert_eq!(listed, [first.clone(), second.clone(), third.clone()]);
    no_secret(&listed.join("\n"));
    for bad in ["0", "4", "-1", "x", "1 2", "gggggggg"] {
        irc.send(&format!("PRIVMSG *mimid :push drop {bad}")).await;
        let said = service_texts(&irc.sync().await);
        assert_eq!(said, [push::PUSH_USAGE], "{bad}: {said:?}");
    }
    let missing = push::full_id("https://absent.example/cap");
    irc.send(&format!("PRIVMSG *mimid :push drop {missing}"))
        .await;
    assert_eq!(
        service_texts(&irc.sync().await),
        [format!("there is no push subscription {missing}")]
    );
    assert_eq!(pushes.list_all().unwrap().len(), 3, "nothing dropped");
    irc.send(&format!("PRIVMSG *mimid :push drop {first_id}"))
        .await;
    assert_eq!(
        service_texts(&irc.sync().await),
        [format!("dropped {first}")]
    );
    // No renumbering: the two left keep the ids they had.
    let remaining = [second.clone(), third.clone()];
    irc.send("PRIVMSG *mimid :push").await;
    assert_eq!(service_texts(&irc.sync().await), remaining);

    // The system Chat: the same ids and a drop. Its notices are shown on
    // IRC too, so IRC is asked nothing after this.
    alice.store.tell_reachability(false).await;
    let client = alice.client().await;
    let chat = alice.store.system_chat().unwrap().key;
    command(&client, &chat, "push").await;
    command(&client, &chat, &format!("push drop {second_id}")).await;
    let bodies: Vec<String> = client
        .messages(&chat)
        .await
        .iter()
        .filter_map(|m| m["body"].as_str().map(str::to_owned))
        .collect();
    assert!(bodies.contains(&remaining.join("\n")), "{bodies:#?}");
    assert!(bodies.contains(&format!("dropped {second}")), "{bodies:#?}");
    no_secret(&bodies.join("\n"));
    let left: Vec<String> = pushes
        .list_all()
        .unwrap()
        .into_iter()
        .map(|s| s.front_end)
        .collect();
    assert_eq!(left, ["test"]);

    drop(irc);
    alice.stop().await;
}
