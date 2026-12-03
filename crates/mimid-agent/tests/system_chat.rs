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

use common::irc::{Irc, Msg};
use common::{ALICE, Client, Running, config, server};
use mimid_agent_store::reachability::reachability_notice;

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
    let (_, password) = alice.store_credentials().add("phone", "cli").unwrap();
    let (mut phone, _) = Irc::register(addr, password.shown(), "phone", &CAPS).await;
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
    let (_, password) = alice.store_credentials().add("laptop", "cli").unwrap();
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
