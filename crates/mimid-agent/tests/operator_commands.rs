//! The operator's `users` commands from IRC's service and JMAP's system
//! Chat (bead mimid-9pkw; docs/design/multi-user-agent.md §6).
//!
//! - A user without the operator flag is refused on both front ends,
//!   and the refusal is a service message, never a room's.
//! - An operator's `users` commands run through `*mimid`, the raw
//!   `MIMID` verb, and a message in the system Chat; their answers are
//!   service messages only. `users add`, `users password`, `users
//!   disable`, `users enable` and `users remove` do their work.
//! - A command that makes an app password is refused in the system
//!   Chat, whose answer is a stored notice (decision mimid-1wgh.221);
//!   from IRC it is shown once.
//!
//! Oracles: the users table and hub accounts after each command, the
//! service NOTICEs and the system Chat notices, and the rooms' messages,
//! which must hold none of an operator command's output.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::path::Path;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Client, server};
use mimid_agent::Config;
use mimid_agent_store::operator::{NO_STORED_SECRET, NOT_OPERATOR};
use multi::{Enrolled, Multi, database, enrol, serve_admin, session_status, table_config};

/// A configuration with IRC on a loopback port; with the hub's loopback
/// admin API when `admin` is given, which `users add` and `users remove`
/// need.
fn config(server: &common::Server, dir: &Path, admin: Option<std::net::SocketAddr>) -> Config {
    let provider = admin.map_or_else(String::new, |admin| {
        format!("[provider]\nadmin = \"{admin}\"\n")
    });
    table_config(
        server,
        dir,
        &format!("[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.test\"\n{provider}"),
    )
}

/// `mimid-agent <config> users <words>`, as `main` runs it.
async fn cli(config: &Config, words: &[&str]) -> String {
    let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
    let mut out = Vec::new();
    mimid_agent::users::users(config, &words, &mut out)
        .await
        .unwrap();
    String::from_utf8(out).unwrap()
}

/// `name` is an operator, by the only writer of the flag.
async fn make_operator(config: &Config, name: &str) {
    let out = cli(config, &["operator", name]).await;
    assert!(out.contains("is an operator"), "{out}");
}

/// The NOTICEs of the service among `lines`.
fn service_lines(lines: &[Msg]) -> Vec<String> {
    lines
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(|m| m.text().to_owned())
        .collect()
}

/// The line of an app password an answer shows.
fn shown(lines: &[String]) -> String {
    lines
        .iter()
        .find_map(|line| line.strip_prefix("    "))
        .unwrap_or_else(|| panic!("no password shown: {lines:#?}"))
        .to_owned()
}

/// Writes `text` in the system Chat over JMAP; the body of the one notice
/// that answers it.
async fn ask(client: &Client, chat: &str, text: &str) -> String {
    let before = client.messages(chat).await;
    let request = client
        .create(
            "Message",
            serde_json::json!({"chatId": chat, "body": text,
                               "sentAt": "2026-12-17T12:00:00Z"}),
        )
        .await;
    let request = request["id"].as_str().expect("an id").to_owned();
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

/// The system Chat of `store`, made if the test's first notice has not
/// made it.
async fn system_chat(store: &mimid_agent_store::Store) -> String {
    store.tell_reachability(false).await;
    store.system_chat().expect("a system Chat").key
}

/// Whether any message outside the system Chat holds `marker` in its
/// body: an operator command's answer is never a room's.
fn no_room_holds(store: &mimid_agent_store::Store, marker: &str) -> bool {
    let system = store.system_chat().map(|chat| chat.key);
    !store
        .state()
        .messages()
        .values()
        .any(|message| Some(&message.room) != system.as_ref() && message.body.contains(marker))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_operator_is_refused_on_both_front_ends() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = config(&server, dir.path(), None);
    make_operator(&config, "alice").await;
    let daemon = Multi::start(&config).await;
    let irc = daemon.irc.unwrap();

    // IRC: both forms, by a user without the flag.
    let (mut alice_irc, _) = Irc::register(irc, &alice.password, "alice", &[]).await;
    let (mut bob_irc, _) = Irc::register(irc, &bob.password, "bob", &[]).await;
    for line in [
        "PRIVMSG *mimid :users list",
        "MIMID users list",
        "PRIVMSG *mimid :users password alice",
    ] {
        bob_irc.send(line).await;
        let answer = service_lines(&bob_irc.sync().await);
        assert!(
            answer.iter().any(|line| line.contains(NOT_OPERATOR)),
            "{line}: {answer:#?}"
        );
        assert!(
            !answer.iter().any(|line| line.contains("BLOB-BYTES")),
            "{line} listed the users: {answer:#?}"
        );
    }
    // The operator's own IRC session does take it.
    alice_irc.send("MIMID users list").await;
    let answer = service_lines(&alice_irc.sync().await);
    assert!(
        answer.iter().any(|line| line.contains("BLOB-BYTES")),
        "{answer:#?}"
    );
    assert!(
        answer.iter().any(|line| line.contains("alice")),
        "{answer:#?}"
    );
    assert!(
        answer.iter().any(|line| line.contains("bob")),
        "{answer:#?}"
    );

    // JMAP's system Chat: the same refusal, and no user list.
    let alice_chat = system_chat(&daemon.alice).await;
    let alice_client = Client::connect(&daemon.base(), &alice.password).await;
    let answer = ask(&alice_client, &alice_chat, "users list").await;
    assert!(answer.contains("BLOB-BYTES"), "{answer}");

    let bob_chat = system_chat(daemon.bob()).await;
    let bob_client = Client::connect(&daemon.base(), &bob.password).await;
    for command in ["users list", "users add carol", "users remove alice"] {
        let answer = ask(&bob_client, &bob_chat, command).await;
        assert!(answer.contains(NOT_OPERATOR), "{command}: {answer}");
        assert!(!answer.contains("BLOB-BYTES"), "{command}: {answer}");
        assert!(!answer.contains("Enrolled"), "{command}: {answer}");
    }

    // The flag is read for each command, so the CLI setting it beside the
    // running daemon takes effect at once, on both front ends.
    make_operator(&config, "bob").await;
    bob_irc.send("MIMID users list").await;
    let answer = service_lines(&bob_irc.sync().await);
    assert!(
        answer.iter().any(|line| line.contains("BLOB-BYTES")),
        "{answer:#?}"
    );
    let answer = ask(&bob_client, &bob_chat, "users list").await;
    assert!(answer.contains("BLOB-BYTES"), "{answer}");

    // Nothing of those answers went to a room.
    daemon
        .alice
        .create_room(daemon.alice.new_key(), "ops", &[BOB.to_owned()])
        .await
        .unwrap();
    for store in [&daemon.alice, daemon.bob()] {
        assert!(no_room_holds(store, "BLOB-BYTES"));
        assert!(no_room_holds(store, NOT_OPERATOR));
    }
    drop((alice_irc, bob_irc, alice_client, bob_client));
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operator_commands_run_from_irc_and_the_system_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let admin = serve_admin(&server, None).await;
    let config = config(&server, dir.path(), Some(admin));
    make_operator(&config, "alice").await;
    let daemon = Multi::start(&config).await;
    let irc = daemon.irc.unwrap();
    let (mut alice_irc, _) = Irc::register(irc, &alice.password, "alice", &[]).await;
    let (mut bob_irc, _) = Irc::register(irc, &bob.password, "bob", &[]).await;

    // The raw verb and the service nick, and a password shown once.
    alice_irc.send("MIMID users list").await;
    let listed = service_lines(&alice_irc.sync().await);
    assert!(
        listed.iter().any(|l| l.contains("BLOB-BYTES")),
        "{listed:#?}"
    );
    alice_irc.send("PRIVMSG *mimid :users list").await;
    let listed = service_lines(&alice_irc.sync().await);
    assert!(
        listed.iter().any(|l| l.contains("BLOB-BYTES")),
        "{listed:#?}"
    );

    alice_irc.send("MIMID users password bob").await;
    let answer = service_lines(&alice_irc.sync().await);
    let bob_enrolment = shown(&answer);
    assert!(bob_enrolment.starts_with("bob."), "{answer:#?}");
    assert_eq!(
        session_status(&daemon.base(), &bob_enrolment).await,
        200,
        "the new enrolment password logs in"
    );

    // add, then remove: the account and the rows go, and the answer is
    // the CLI's.
    alice_irc.send("MIMID users add carol").await;
    let answer = service_lines(&alice_irc.sync().await);
    assert!(
        answer.iter().any(|line| line.contains("Enrolled carol")),
        "{answer:#?}"
    );
    let carol_password = shown(&answer);
    assert!(carol_password.starts_with("carol."), "{answer:#?}");
    assert_eq!(
        session_status(&daemon.base(), &carol_password).await,
        200,
        "the added user logs in"
    );
    alice_irc.send("MIMID users remove carol").await;
    let answer = service_lines(&alice_irc.sync().await);
    assert!(
        answer
            .iter()
            .any(|line| line.contains("Removed carol") && line.contains("every row")),
        "{answer:#?}"
    );
    assert!(
        mimid_agent_core::users::named_at(&database(dir.path()), "carol")
            .unwrap()
            .is_none()
    );

    // disable stops the user and closes their connections; enable starts
    // it again.
    alice_irc.send("MIMID users disable bob").await;
    let answer = service_lines(&alice_irc.sync().await);
    assert!(
        answer.iter().any(|line| line.contains("Disabled bob")),
        "{answer:#?}"
    );
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 401);
    assert!(bob_irc.closes().await, "bob's connection is closed");
    alice_irc.send("MIMID users enable bob").await;
    let answer = service_lines(&alice_irc.sync().await);
    assert!(
        answer.iter().any(|line| line.contains("Enabled bob")),
        "{answer:#?}"
    );
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 200);
    assert_eq!(
        multi::irc_answer(irc, &bob.password, "bob").await,
        "001",
        "bob's IRC login works again"
    );

    // JMAP's system Chat: list, disable and enable work; a command that
    // would put a new password in a stored notice is refused.
    let alice_chat = system_chat(&daemon.alice).await;
    let alice_client = Client::connect(&daemon.base(), &alice.password).await;
    let answer = ask(&alice_client, &alice_chat, "users list").await;
    assert!(answer.contains("BLOB-BYTES"), "{answer}");
    let answer = ask(&alice_client, &alice_chat, "users disable bob").await;
    assert!(answer.contains("Disabled bob"), "{answer}");
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 401);
    let answer = ask(&alice_client, &alice_chat, "users enable bob").await;
    assert!(answer.contains("Enabled bob"), "{answer}");
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 200);
    for command in ["users password bob", "users add carol"] {
        let answer = ask(&alice_client, &alice_chat, command).await;
        assert!(answer.contains(NO_STORED_SECRET), "{command}: {answer}");
        assert!(!answer.contains("app password bob."), "{command}: {answer}");
        assert!(
            !answer.contains("app password carol."),
            "{command}: {answer}"
        );
    }

    // No answer went into the room the operator is in.
    let room = daemon
        .alice
        .create_room(daemon.alice.new_key(), "ops", &[BOB.to_owned()])
        .await
        .unwrap();
    assert!(daemon.alice.state().rooms().contains_key(&room.key));
    for marker in [
        "BLOB-BYTES",
        "Enrolled carol",
        "A new app password",
        "Disabled bob",
        "Enabled bob",
        "Removed carol",
        NO_STORED_SECRET,
    ] {
        assert!(no_room_holds(&daemon.alice, marker), "{marker}");
        assert!(no_room_holds(daemon.bob(), marker), "{marker}");
    }

    drop((alice_irc, bob_irc, alice_client));
    daemon.stop().await;
}
