//! One daemon, several users (docs/design/multi-user-agent.md §5; bead
//! mimid-vc8m.6): a configuration with no `user_uri` runs every enabled
//! user of the database's `users` table, and a login binds each
//! connection to its own user's one store.
//!
//! What is driven, all through a real daemon over its sockets:
//!
//! - over HTTP, a credential of alice's gets alice's Session only, and a
//!   request naming bob's account is refused as an unknown account; the
//!   operator token, which is no user's with two users, gets nothing;
//! - over IRC, alice's credential under bob's nick is refused, as is the
//!   operator token;
//! - two connections of alice's (IRC and IRC, IRC and JMAP) are served by
//!   alice's one store: a message sent on one is seen on the other, and
//!   bob's connection, open all the while, sees none of it;
//! - alice and bob send at once, with both users' sync loops running, and
//!   no write fails for a busy database;
//! - the front-end socket, which serves an agent of one user, refuses
//!   its hello with two;
//! - a disabled user is not run, and a database with no enabled user is
//!   refused at start;
//! - a user who cannot be opened at start (the hub refuses their
//!   live-stream token) is reported and not served, and the others are;
//!   `users enable` starts them once they can be opened; a start where
//!   no user opens fails (bead mimid-hehk.101);
//! - `users list` asks the running daemon and shows such a user as
//!   `not-running`; an enable whose start fails leaves the row as it was,
//!   enabled or disabled; a token the hub says is another user's leaves
//!   only its user out, whose credentials then reach nothing (bead
//!   mimid-hehk.266); learned while serving, it stops only its user,
//!   whose connections close, and the others keep receiving (bead
//!   mimid-hehk.278);
//! - one user holding every upload permit of theirs open leaves the
//!   other user's uploads taken (bead mimid-hehk.283).
//!
//! Oracles: the users' rows are made by `mimid_agent_core::users`, as
//! enrolment will (bead mimid-vc8m.7), and their app passwords by the
//! credential table; what each connection is shown is compared with
//! marker strings only one user's data holds.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::sync::Arc;

use common::irc::Irc;
use common::{ALICE, BOB, Client, server};
use mimid_agent::{Config, Daemon, StartError};
use mimid_agent_core::Tenant;
use multi::{Enrolled, Multi, database, enrol, irc_answer, session_status, table_config};
use rusqlite::Connection;
use serde_json::{Value, json};

/// The id of the Chat named `name` in `client`'s account, once its JMAP
/// view has it: the store's records come first, and the Chat follows on
/// its feed, so each miss waits for the next Chat state change.
async fn chat_named(client: &Client, name: &str) -> String {
    let mut events = client.events().await;
    loop {
        if let Some(chat) = client
            .get("Chat", None)
            .await
            .into_iter()
            .find(|chat| chat["name"] == name)
        {
            return chat["id"].as_str().unwrap().to_owned();
        }
        events.until_changed("Chat").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_login_reaches_its_own_users_data_only() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(
        &server,
        dir.path(),
        "[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.test\"\n",
    );
    let daemon = Multi::start(&config).await;
    assert_eq!(daemon.users, 2);
    assert_eq!(daemon.alice.tenant(), &alice.tenant);
    assert_eq!(daemon.bob().tenant(), &bob.tenant);
    daemon
        .alice
        .create_room(daemon.alice.new_key(), "alice-room-marker", &[])
        .await
        .unwrap();
    daemon
        .bob()
        .create_room(daemon.bob().new_key(), "bob-room-marker", &[])
        .await
        .unwrap();

    // HTTP: each credential's Session is its own user's, with one account.
    let as_alice = Client::connect(&daemon.base(), &alice.password).await;
    let as_bob = Client::connect(&daemon.base(), &bob.password).await;
    assert_ne!(as_alice.account, as_bob.account);
    for (client, user, other) in [(&as_alice, ALICE, BOB), (&as_bob, BOB, ALICE)] {
        let accounts = client.session["accounts"].as_object().unwrap();
        assert_eq!(accounts.len(), 1, "{}", client.session);
        assert!(client.session.to_string().contains(user));
        assert!(
            !client.session.to_string().contains(other),
            "{}",
            client.session
        );
    }
    let chats = as_alice.get("Chat", None).await;
    let shown = Value::Array(chats).to_string();
    assert!(shown.contains("alice-room-marker"), "{shown}");
    assert!(!shown.contains("bob-room-marker"), "{shown}");
    // alice's credential naming bob's account: an unknown account.
    let (status, answer) = as_alice
        .post(&json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:chat"],
            "methodCalls": [["Chat/get", {"accountId": as_bob.account, "ids": null}, "c0"]],
        }))
        .await;
    assert_eq!(status, 200, "{answer}");
    let response = &answer["methodResponses"][0];
    assert_eq!(response[0], "error", "{answer}");
    assert_eq!(response[1]["type"], "accountNotFound", "{answer}");
    assert!(!answer.to_string().contains("bob-room-marker"), "{answer}");
    // The operator token is no user's when the daemon runs two, and a
    // password not in the table is nobody's.
    assert_eq!(session_status(&daemon.base(), &daemon.token()).await, 401);
    assert_eq!(
        session_status(&daemon.base(), "alice.not-the-secret").await,
        401
    );

    // IRC: the nick with PASS is the user's name; the credential must be
    // that user's.
    let irc = daemon.irc.unwrap();
    assert_eq!(irc_answer(irc, &alice.password, "alice").await, "001");
    assert_eq!(irc_answer(irc, &alice.password, "bob").await, "464");
    assert_eq!(irc_answer(irc, &bob.password, "alice").await, "464");
    assert_eq!(irc_answer(irc, &daemon.token(), "alice").await, "464");
    let (mut client, burst) = Irc::register(irc, &bob.password, "bob", &[]).await;
    let mut lines: Vec<String> = burst.into_iter().map(|m| m.raw).collect();
    client.send("LIST").await;
    lines.extend(client.sync().await.into_iter().map(|m| m.raw));
    let lines = lines.join("\n");
    assert!(lines.contains("#bob-room-marker"), "{lines}");
    assert!(!lines.contains("alice-room-marker"), "{lines}");
    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_of_one_user_share_its_store_and_no_other_user_sees_them() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(
        &server,
        dir.path(),
        "[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.test\"\n",
    );
    let daemon = Multi::start(&config).await;
    let irc = daemon.irc.unwrap();
    let caps = ["batch", "message-tags", "server-time", "echo-message"];
    // bob's connection is open before alice's room exists, and stays.
    let (mut bobs, _) = Irc::register(irc, &bob.password, "bob", &caps).await;
    let (mut first, _) = Irc::register(irc, &alice.password, "alice", &caps).await;
    let (mut second, _) = Irc::register(irc, &alice.password, "alice", &caps).await;
    daemon
        .alice
        .create_room(daemon.alice.new_key(), "shared", &[])
        .await
        .unwrap();
    for connection in [&mut first, &mut second] {
        connection
            .until("alice's room", |m| {
                m.command == "JOIN" && m.params[0] == "#shared"
            })
            .await;
    }

    // IRC and IRC: what alice says on one connection, the other shows.
    first.send("PRIVMSG #shared :said-on-the-first").await;
    second
        .until("the first connection's line", |m| {
            m.command == "PRIVMSG" && m.text() == "said-on-the-first"
        })
        .await;

    // IRC and JMAP: the same message under the one store, and a message
    // from JMAP on both IRC connections.
    let jmap = Client::connect(&format!("http://{}", daemon.addr), &alice.password).await;
    let chat = chat_named(&jmap, "shared").await;
    let bodies: Vec<String> = jmap
        .messages(&chat)
        .await
        .iter()
        .map(|m| m["body"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(
        bodies.iter().any(|b| b == "said-on-the-first"),
        "{bodies:?}"
    );
    jmap.create(
        "Message",
        json!({"chatId": chat, "body": "said-over-jmap", "sentAt": "2026-12-10T12:00:00Z"}),
    )
    .await;
    for connection in [&mut first, &mut second] {
        connection
            .until("the JMAP line", |m| {
                m.command == "PRIVMSG" && m.text() == "said-over-jmap"
            })
            .await;
    }

    // bob's connection, open throughout, was shown none of it. A room of
    // his own made now is the event that says his feed has run past
    // alice's changes.
    daemon
        .bob()
        .create_room(daemon.bob().new_key(), "bobs", &[])
        .await
        .unwrap();
    bobs.until("bob's room", |m| {
        m.command == "JOIN" && m.params[0] == "#bobs"
    })
    .await;
    bobs.send("LIST").await;
    bobs.sync().await;
    let seen: Vec<&str> = bobs.seen.iter().map(|m| m.raw.as_str()).collect();
    let seen = seen.join("\n");
    for marker in ["#shared", "said-on-the-first", "said-over-jmap"] {
        assert!(!seen.contains(marker), "bob was shown {marker}: {seen}");
    }
    drop((first, second, bobs));
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_users_writing_at_once_do_not_fail_for_a_busy_database() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(&server, dir.path(), "");
    let daemon = Multi::start(&config).await;
    let base = daemon.base();
    let mut sides = Vec::new();
    for (store, password) in [
        (Arc::clone(&daemon.alice), alice.password),
        (Arc::clone(daemon.bob()), bob.password),
    ] {
        store
            .create_room(store.new_key(), "busy", &[])
            .await
            .unwrap();
        let client = Client::connect(&base, &password).await;
        let chat = chat_named(&client, "busy").await;
        sides.push((client, chat));
    }
    // Each user's messages are sent one after another, the two users at
    // once: every send writes the outbox and the records, and each
    // user's sync loop writes the journal beside them.
    const EACH: usize = 12;
    let sends = sides.into_iter().map(|(client, chat)| {
        tokio::spawn(async move {
            for n in 0..EACH {
                let answer = client
                    .call(
                        "Message/set",
                        json!({"create": {"k": {
                            "chatId": chat,
                            "body": format!("busy {n}"),
                            "sentAt": "2026-12-10T12:00:00Z",
                        }}}),
                    )
                    .await;
                assert!(
                    answer["created"]["k"]["id"].is_string(),
                    "send {n} failed: {answer}"
                );
            }
        })
    });
    for send in sends.collect::<Vec<_>>() {
        send.await.unwrap();
    }
    for store in [&daemon.alice, daemon.bob()] {
        let sent = store
            .state()
            .messages()
            .values()
            .filter(|m| m.body.starts_with("busy "))
            .count();
        assert_eq!(sent, EACH);
    }
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_front_end_socket_refuses_its_hello_with_several_users() {
    use mimid_frontend::{AgentMessage, ErrorCode, FrontEndHello, FrontEndMessage, Secret};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, _bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(&server, dir.path(), "[frontend]\nenabled = true\n");
    let daemon = Multi::start(&config).await;
    let path = config.state_dir.join(mimid_frontend::flow::SOCKET_NAME);
    // Neither the operator's token nor a user's credential is let in.
    for credential in [daemon.token(), alice.password.clone()] {
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        let hello = FrontEndMessage::Hello(FrontEndHello {
            v: mimid_frontend::VERSION,
            front_end: "test".to_owned(),
            instance: "one".to_owned(),
            credential: Secret::new(credential.into_bytes()),
            extra: Vec::new(),
        });
        stream
            .write_all(&mimid_frontend::frame::encode(&hello.encode()).unwrap())
            .await
            .unwrap();
        let mut reader = mimid_frontend::frame::Reader::new();
        let answer = loop {
            if let Some(body) = reader.next_frame().unwrap() {
                break AgentMessage::decode(&body).unwrap();
            }
            let mut buffer = vec![0; 4096];
            let n = stream.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0, "the agent closed without an answer");
            reader.push(&buffer[..n]);
        };
        let AgentMessage::Error(error) = answer else {
            panic!("the hello was let in: {answer:?}");
        };
        assert_eq!(error.code, ErrorCode::Refused);
        let text = error.text.unwrap_or_default();
        assert!(text.contains("2 users"), "{text}");
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
    }
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disabled_user_is_not_run_and_no_enabled_user_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let path = database(dir.path());
    let disable = |tenant: &Tenant| {
        Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE users SET disabled = 1 WHERE id = ?1",
                [tenant.user_id().get()],
            )
            .unwrap();
    };
    disable(&bob.tenant);
    let config = table_config(&server, dir.path(), "");
    let daemon = Multi::start(&config).await;
    assert_eq!(daemon.users, 1);
    assert!(daemon.bob.is_none());
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 401);
    assert_eq!(session_status(&daemon.base(), &alice.password).await, 200);
    daemon.stop().await;

    disable(&alice.tenant);
    match Daemon::start(&config).await {
        Err(StartError::NoUsers { path: refused }) => assert_eq!(refused, path),
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("a daemon of no user started"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_who_cannot_be_opened_keeps_no_other_user_from_being_served() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let path = database(dir.path());
    let set_token = |tenant: &Tenant, token: &str| {
        Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE users SET live_token = ?1 WHERE id = ?2",
                rusqlite::params![token, tenant.user_id().get()],
            )
            .unwrap();
    };
    // The hub refuses bob's token, as after a revocation; bob has no
    // saved hello to start from either.
    set_token(&bob.tenant, "revoked-at-the-hub");
    let config = table_config(&server, dir.path(), "");
    let daemon = Multi::start(&config).await;
    assert_eq!(daemon.users, 1);
    assert!(daemon.bob.is_none());
    assert_eq!(daemon.not_started, vec![BOB.to_owned()]);
    assert_eq!(session_status(&daemon.base(), &alice.password).await, 200);
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 401);
    // The pool of connections not logged in is the users running times
    // `connections_per_user` (frontend-auth.md §7.1; bead
    // mimid-hehk.294): one user's worth while bob does not run.
    let per_user = mimid_agent_store::connections::MAX_CONNECTIONS_PER_USER;
    assert_eq!(daemon.logins.limiter().pool(), per_user);

    // `users list` asks the running daemon, and shows bob as enabled but
    // not running (bead mimid-hehk.266).
    let mut live = config.clone();
    live.listen = Some(daemon.addr);
    assert_eq!(state_listed(&live, "alice").await, "enabled");
    assert_eq!(state_listed(&live, "bob").await, "not-running");
    // Offline, as the table has it: a configuration with no address to
    // ask at.
    assert_eq!(state_listed(&config, "bob").await, "enabled");

    // An enable whose start fails leaves the row as it was: bob, enabled,
    // stays enabled (bead mimid-hehk.266); disabled, stays disabled.
    assert!(users(&live, &["enable", "bob"]).await.is_err());
    assert_eq!(state_listed(&live, "bob").await, "not-running");
    users(&live, &["disable", "bob"]).await.unwrap();
    assert!(users(&live, &["enable", "bob"]).await.is_err());
    assert_eq!(state_listed(&live, "bob").await, "disabled");
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 401);

    // Once bob can be opened, `users enable` starts him in the running
    // daemon.
    set_token(&bob.tenant, &server.tokens[BOB]);
    users(&live, &["enable", "bob"]).await.unwrap();
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 200);
    assert_eq!(state_listed(&live, "bob").await, "enabled");
    assert_eq!(daemon.logins.limiter().pool(), 2 * per_user);
    users(&live, &["disable", "bob"]).await.unwrap();
    assert_eq!(daemon.logins.limiter().pool(), per_user);
    daemon.stop().await;

    // No user opens: the start fails.
    set_token(&alice.tenant, "revoked-at-the-hub");
    set_token(&bob.tenant, "revoked-at-the-hub");
    assert!(
        Daemon::start(&config).await.is_err(),
        "a daemon of no user that opens started"
    );
}

/// The hub naming another user for a token at start (the token in bob's
/// row is alice's) leaves bob out, as any start failure does, and the
/// others start (bead mimid-hehk.266; docs/design/multi-user-agent.md
/// §5). bob's credentials reach nothing, and alice's identity is not
/// served to anyone but alice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_the_hub_says_is_another_users_leaves_only_that_user_out() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    Connection::open(database(dir.path()))
        .unwrap()
        .execute(
            "UPDATE users SET live_token = ?1 WHERE id = ?2",
            rusqlite::params![server.tokens[ALICE], bob.tenant.user_id().get()],
        )
        .unwrap();
    let config = table_config(
        &server,
        dir.path(),
        "[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.test\"\n",
    );
    let daemon = Multi::start(&config).await;
    assert_eq!(daemon.users, 1);
    assert!(daemon.bob.is_none());
    assert_eq!(daemon.not_started, vec![BOB.to_owned()]);
    assert_eq!(daemon.alice.tenant(), &alice.tenant);
    // bob's credentials: no route over JMAP or IRC, under either name.
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 401);
    let irc = daemon.irc.unwrap();
    assert_eq!(irc_answer(irc, &bob.password, "bob").await, "464");
    assert_eq!(irc_answer(irc, &bob.password, "alice").await, "464");
    // alice is served, as herself only.
    let as_alice = Client::connect(&daemon.base(), &alice.password).await;
    assert_eq!(
        as_alice.session["accounts"].as_object().unwrap().len(),
        1,
        "{}",
        as_alice.session
    );
    assert!(
        !as_alice.session.to_string().contains(BOB),
        "{}",
        as_alice.session
    );
    let mut live = config.clone();
    live.listen = Some(daemon.addr);
    assert_eq!(state_listed(&live, "bob").await, "not-running");
    daemon.stop().await;
}

/// A user outside the table: carol runs a daemon of her own.
const CAROL: &str = "mimi://a.example/u/carol";

/// The hub naming another user for a token while the daemon serves
/// stops that user only, as `users disable` does (Mark, 2026-12-12; bead
/// mimid-hehk.278; docs/design/multi-user-agent.md §5). Both users open
/// from the hellos they saved, with the hub down; bob's row now holds
/// alice's token, which the hub, once back, says is alice's. bob's open
/// connection is closed, his logins fail and `users list` shows him
/// `not-running`; alice's connection stays open and a room carol makes
/// with her reaches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_the_hub_says_is_another_users_while_serving_stops_only_that_user() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(
        &server,
        dir.path(),
        "[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.test\"\n",
    );
    // A first start saves each user's hello.
    Multi::start(&config).await.stop().await;
    Connection::open(database(dir.path()))
        .unwrap()
        .execute(
            "UPDATE users SET live_token = ?1 WHERE id = ?2",
            rusqlite::params![server.tokens[ALICE], bob.tenant.user_id().get()],
        )
        .unwrap();
    server.push.refuse(true);
    let daemon = Multi::start(&config).await;
    assert_eq!(daemon.users, 2, "both open from their saved hellos");
    let irc = daemon.irc.unwrap();
    let (mut alice_irc, _) = Irc::register(irc, &alice.password, "alice", &[]).await;
    let (mut bob_irc, _) = Irc::register(irc, &bob.password, "bob", &[]).await;

    // The hub is back, and names alice for the token bob's agent holds.
    server.push.refuse(false);
    assert!(bob_irc.closes().await);
    assert_eq!(session_status(&daemon.base(), &bob.password).await, 401);
    assert_eq!(irc_answer(irc, &bob.password, "bob").await, "464");
    let mut live = config.clone();
    live.listen = Some(daemon.addr);
    assert_eq!(state_listed(&live, "bob").await, "not-running");
    assert_eq!(state_listed(&live, "alice").await, "enabled");

    // alice is still served, and still receives.
    assert_eq!(session_status(&daemon.base(), &alice.password).await, 200);
    let carol = common::Running::start(&common::config(&server, CAROL, dir.path(), "any")).await;
    carol
        .store
        .create_room(carol.store.new_key(), "after-bob", &[ALICE.to_owned()])
        .await
        .unwrap();
    let invite = alice_irc.until_command("INVITE").await;
    assert!(invite.raw.contains("after-bob"), "{}", invite.raw);
    drop(alice_irc);
    carol.stop().await;
    daemon.stop().await;
}

/// `users <words>` as `main` runs it: what it printed.
async fn users(config: &Config, words: &[&str]) -> Result<String, mimid_agent::users::UsersError> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    mimid_agent::users::users(config, &words, &mut out).await?;
    Ok(String::from_utf8(out).unwrap())
}

/// The STATE column of `name`'s row in `users list`.
async fn state_listed(config: &Config, name: &str) -> String {
    let out = users(config, &["list"]).await.unwrap();
    out.lines()
        .find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some(name)).then(|| words.next().unwrap().to_owned())
        })
        .unwrap_or_else(|| panic!("{name} not listed: {out}"))
}

#[test]
fn user_uri_and_token_file_come_together_or_not_at_all() {
    let one = |line: &str| {
        Config::parse(&format!(
            "server_url = \"http://127.0.0.1:1\"\nstate_dir = \"/tmp/x\"\nlisten = \"127.0.0.1:0\"\n{line}\n"
        ))
    };
    for half in [
        "user_uri = \"mimi://a.example/u/alice\"",
        "token_file = \"/tmp/token\"",
    ] {
        let error = one(half).unwrap_err().to_string();
        assert!(error.contains("go together"), "{error}");
    }
    assert!(one("").unwrap().serves_table());
    let both = one("user_uri = \"mimi://a.example/u/alice\"\ntoken_file = \"/tmp/token\"").unwrap();
    assert!(!both.serves_table());
}

/// `dump <words>` for `config`: each line as JSON, or the error's text.
async fn dumped(config: &Config, words: &[&str]) -> Result<Vec<Value>, String> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    mimid_agent::dump::dump(config, &words, &mut out)
        .await
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dump_and_danger_name_their_user_with_several() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(&server, dir.path(), "[self_room]\nenabled = false\n");
    // The daemon writes both users' agent_state rows.
    let daemon = Multi::start(&config).await;
    daemon
        .alice
        .create_room(daemon.alice.new_key(), "alices", &[])
        .await
        .unwrap();
    daemon
        .bob()
        .create_room(daemon.bob().new_key(), "bobs", &[])
        .await
        .unwrap();
    daemon.stop().await;

    // One user's view needs its user named.
    let error = dumped(&config, &["state"]).await.unwrap_err();
    assert!(error.contains("--user"), "{error}");
    let state = dumped(&config, &["state", "--user", "bob"]).await.unwrap();
    assert_eq!(state[0]["user"], BOB, "{:#?}", state[0]);
    let error = dumped(&config, &["state", "--user", "carol"])
        .await
        .unwrap_err();
    assert!(error.contains("carol"), "{error}");
    // A table keyed by user, with --user, is that user's rows only.
    let rooms = dumped(&config, &["rooms", "--user", "alice"])
        .await
        .unwrap();
    assert!(!rooms.is_empty());
    for row in &rooms {
        assert_eq!(row["user_id"], alice.tenant.user_id().get(), "{row}");
    }
    // The users table is written without its secrets, to a terminal too.
    let users = dumped(&config, &["users"]).await.unwrap();
    assert_eq!(users.len(), 2);
    let text = Value::Array(users.clone()).to_string();
    for row in &users {
        assert!(row.get("live_token").is_none(), "{row}");
        assert!(row.get("scram_salt").is_none(), "{row}");
        assert!(row.get("name").is_some(), "{row}");
    }
    for token in server.tokens.values() {
        assert!(!text.contains(token.as_str()), "a live token in {text}");
    }

    // danger out-of-sync is one user's too.
    let words = |extra: &[&str]| -> Vec<String> {
        [
            "out-of-sync",
            "mimi://a.example/r/stuck",
            "7",
            "a",
            "reason",
        ]
        .iter()
        .chain(extra)
        .map(|w| (*w).to_owned())
        .collect()
    };
    let mut out = Vec::new();
    let error = mimid_agent::danger::danger(&config, &words(&[]), &mut out).unwrap_err();
    assert!(error.to_string().contains("--user"), "{error}");
    mimid_agent::danger::danger(&config, &words(&["--user", "bob"]), &mut out).unwrap();
    let marked = |state: &[Value]| state[0]["agent"]["out_of_sync"].clone();
    let bobs = dumped(&config, &["state", "--user", "bob"]).await.unwrap();
    assert_eq!(marked(&bobs), json!(["mimi://a.example/r/stuck"]));
    let alices = dumped(&config, &["state", "--user", "alice"])
        .await
        .unwrap();
    assert_eq!(marked(&alices), json!([]));
    let _ = bob;
}

/// One line of JSON from `dump <words>`: the answer, or its error.
async fn control_json(config: &Config, words: &[&str]) -> Result<Value, String> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    mimid_agent::dump::dump(config, &words, &mut out)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&out).map_err(|e| e.to_string())
}

/// One line of JSON from `do <words>`.
async fn do_json(config: &Config, words: &[&str]) -> Result<Value, String> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    mimid_agent::dump::drive(config, &words, &mut out)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&out).map_err(|e| e.to_string())
}

/// Bead mimid-hehk.192: the operator's token names no user while several
/// run, so the CLI's `do`, `dump live` and `dump sync` select one through
/// the operator's endpoint. A user's own credential is not an operator's,
/// and the ordinary user route still refuses the operator token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_commands_select_one_user_and_refuse_other_identities() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, _bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(&server, dir.path(), "");
    let daemon = Multi::start(&config).await;
    let mut cli = config.clone();
    cli.listen = Some(daemon.addr);
    let client = reqwest::Client::new();

    // The operator's endpoint, with the operator's token, reaches the
    // selected user's own live state.
    for (name, user) in [("alice", ALICE), ("bob", BOB)] {
        let answer = client
            .get(format!("{}/mimid/users/state?user={name}", daemon.base()))
            .bearer_auth(daemon.token())
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), 200, "{name}");
        let state: Value = serde_json::from_str(&answer.text().await.unwrap()).unwrap();
        assert_eq!(state["user"], user, "{state:#?}");
    }

    // Several users are not chosen by accident, and an unknown one is
    // no user's.
    let answer = client
        .get(format!("{}/mimid/users/state", daemon.base()))
        .bearer_auth(daemon.token())
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 400);
    let said = answer.text().await.unwrap();
    assert!(said.contains("--user"), "{said}");
    let answer = client
        .get(format!("{}/mimid/users/state?user=carol", daemon.base()))
        .bearer_auth(daemon.token())
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 404);

    // A user's app password is not an operator credential on this route,
    // and the operator token is still no user's on a user route.
    let answer = client
        .get(format!("{}/mimid/users/state?user=alice", daemon.base()))
        .bearer_auth(&alice.password)
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 401);
    let answer = client
        .get(format!("{}/mimid/state", daemon.base()))
        .bearer_auth(daemon.token())
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 401);

    // The CLI's three commands use that selection. Each user's rooms stay
    // their own, so a wrong user would show here.
    daemon
        .alice
        .create_room(daemon.alice.new_key(), "alice-only", &[])
        .await
        .unwrap();
    daemon
        .bob()
        .create_room(daemon.bob().new_key(), "bob-only", &[])
        .await
        .unwrap();
    let live = control_json(&cli, &["live", "--user", "bob"])
        .await
        .unwrap();
    assert_eq!(live["user"], BOB, "{live:#?}");
    let error = control_json(&cli, &["live"]).await.unwrap_err();
    assert!(error.contains("--user"), "{error}");
    for (name, own, other) in [
        ("alice", "alice-only", "bob-only"),
        ("bob", "bob-only", "alice-only"),
    ] {
        let rooms = do_json(&cli, &["rooms", "--user", name]).await.unwrap();
        let rooms = rooms.to_string();
        assert!(rooms.contains(own), "{name}: {rooms}");
        assert!(!rooms.contains(other), "{name}: {rooms}");
    }
    let report = control_json(&cli, &["sync", "--user", "bob"])
        .await
        .unwrap();
    assert_eq!(report["problems"], 0, "{report:#?}");

    daemon.stop().await;
}
/// `Expect: 100-continue` and its three octets held back, and the status
/// line it is first answered with. `100` means the daemon took an upload
/// permit and asked for the body: the permit is held while the stream is
/// (bead mimid-hehk.283).
async fn upload_started(
    addr: std::net::SocketAddr,
    account: &str,
    password: &str,
) -> (tokio::io::BufReader<tokio::net::TcpStream>, String) {
    use tokio::io::AsyncWriteExt;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST /jmap/upload/{account}/ HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer \
         {password}\r\nContent-Type: application/octet-stream\r\nContent-Length: 3\r\n\
         Expect: 100-continue\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut stream = tokio::io::BufReader::new(stream);
    let status = status_line(&mut stream).await;
    (stream, status)
}

/// The status line of the next response on `stream`, its headers read
/// past.
async fn status_line(stream: &mut tokio::io::BufReader<tokio::net::TcpStream>) -> String {
    use tokio::io::AsyncBufReadExt;
    let mut status = String::new();
    stream.read_line(&mut status).await.unwrap();
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line.is_empty() {
            return status;
        }
    }
}

/// Sends the held-back body of an [`upload_started`] upload; the final
/// answer's status line.
async fn upload_finished(stream: &mut tokio::io::BufReader<tokio::net::TcpStream>) -> String {
    use tokio::io::AsyncWriteExt;
    stream.get_mut().write_all(b"abc").await.unwrap();
    status_line(stream).await
}

/// RFC 8620 §2: `maxConcurrentUpload` is the Session's, so each user's.
/// alice holds every upload permit of hers open; bob's upload is still
/// taken, and alice's next is `429` until one of hers ends (bead
/// mimid-hehk.283).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_users_uploads_in_flight_do_not_take_another_users_permits() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(&server, dir.path(), "");
    let daemon = Multi::start(&config).await;
    let as_alice = Client::connect(&daemon.base(), &alice.password).await;
    let as_bob = Client::connect(&daemon.base(), &bob.password).await;
    let limit =
        as_alice.session["capabilities"]["urn:ietf:params:jmap:core"]["maxConcurrentUpload"]
            .as_u64()
            .unwrap();
    assert_eq!(
        as_bob.session["capabilities"]["urn:ietf:params:jmap:core"]["maxConcurrentUpload"],
        json!(limit)
    );

    let mut held = Vec::new();
    for _ in 0..limit {
        let (stream, status) =
            upload_started(daemon.addr, &as_alice.account, &alice.password).await;
        assert!(status.starts_with("HTTP/1.1 100"), "{status}");
        held.push(stream);
    }
    // bob's upload is not alice's to refuse.
    let (mut bobs, status) = upload_started(daemon.addr, &as_bob.account, &bob.password).await;
    assert!(status.starts_with("HTTP/1.1 100"), "bob refused: {status}");
    let status = upload_finished(&mut bobs).await;
    assert!(status.starts_with("HTTP/1.1 201"), "{status}");
    // alice's next is past her limit.
    let (_, status) = upload_started(daemon.addr, &as_alice.account, &alice.password).await;
    assert!(status.starts_with("HTTP/1.1 429"), "{status}");
    // One of hers ends, and her next is taken.
    let status = upload_finished(&mut held[0]).await;
    assert!(status.starts_with("HTTP/1.1 201"), "{status}");
    let (mut next, status) = upload_started(daemon.addr, &as_alice.account, &alice.password).await;
    assert!(status.starts_with("HTTP/1.1 100"), "{status}");
    let status = upload_finished(&mut next).await;
    assert!(status.starts_with("HTTP/1.1 201"), "{status}");
    drop(held);
    daemon.stop().await;
}
