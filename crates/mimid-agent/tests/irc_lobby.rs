//! An IRC connection that has not logged in learns nothing of any user
//! of a daemon of several (docs/design/multi-user-agent.md §5; bead
//! mimid-vc8m.11): before registration a connection is served by the
//! front end's lobby, which holds no user's store.
//!
//! What is driven, through a real daemon of alice and bob over its IRC
//! socket: every command a client may send before registration (`CAP LS
//! 302`, `CAP LIST`, `CAP REQ` of every capability and of an unknown one,
//! `CAP` with an unknown subcommand, `PING`, `PONG`, `NICK`, `USER`,
//! `PASS` with a wrong credential, `AUTHENTICATE` with PLAIN and a wrong
//! password, a SCRAM-SHA-256 start under each user's name and its abort,
//! a mechanism that does not exist), each command a registered client
//! may send, which must be 451, and a client that turned `sasl` on and
//! sent no credential; then a line that is not UTF-8 and one too long.
//!
//! Oracles: markers, as in `tenant_canary`. Each user's data carries
//! strings only that user's holds (the user URI, a room name, a contact,
//! the user's nick, which a login shows), and every line a connection is
//! sent before it registers must hold none of either user's; none of the
//! markers is sent by the test, and each holds a character outside the
//! base64 alphabet, so a SCRAM message cannot hold one by chance. That
//! the markers are reachable once logged in is checked too, so the
//! absence is not an accident of where they are kept. The 451s are
//! counted against the verbs sent: IRC's "You have not registered"
//! (RFC 2812 §5.2, ERR_NOTREGISTERED).

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::irc::{Irc, Msg};
use common::{ALICE, BOB, server};
use multi::{Enrolled, Multi, enrol, table_config};

/// The commands of a registered client, each with arguments that would
/// name one of the users' rooms or nicks if they could: before
/// registration every one is 451.
const REGISTERED_ONLY: &[&str] = &[
    "JOIN #somewhere",
    "PART #somewhere",
    "PRIVMSG *mimid :help",
    "NOTICE *mimid :help",
    "TAGMSG #somewhere",
    "MODE #somewhere",
    "TOPIC #somewhere",
    "NAMES",
    "LIST",
    "WHO *",
    "WHOIS someone",
    "WHOWAS someone",
    "ISON someone",
    "USERHOST someone",
    "MONITOR + someone",
    "MONITOR L",
    "SETNAME :someone",
    "AWAY :gone",
    "ADMIN",
    "VERSION",
    "LUSERS",
    "LINKS",
    "MOTD",
    "STATS m",
    "STATS a",
    "STATS u",
    "KICK #somewhere someone",
    "INVITE someone #somewhere",
    "CHATHISTORY TARGETS * * 10",
    "MARKREAD #somewhere",
    "WEBPUSH VAPIDKEY",
    "METADATA * LIST",
    "REDACT #somewhere 1",
    "MIMID help",
    "MIMID whoami",
    "OPER someone secret",
    "REHASH",
    "INFO",
    "TIME",
    "HELP",
];

/// Every capability the front end offers, as `register::CAPS` lists
/// them, asked for at once.
const ALL_CAPS: &str = "account-tag batch draft/chathistory draft/event-playback \
    draft/message-redaction draft/metadata-2 draft/read-marker echo-message extended-join \
    message-tags multi-prefix sasl server-time soju.im/account-required soju.im/webpush \
    standard-replies userhost-in-names";

/// `name`'s markers that the store holds: a room's name and a contact.
fn planted(name: &str) -> [String; 2] {
    [
        format!("{name}-lobby-room"),
        format!("mimi://a.example/u/{name}-lobby-friend"),
    ]
}

/// Fails if any line in `lines` holds any of `markers`.
fn none_of(what: &str, lines: &[Msg], markers: &[String]) {
    for msg in lines {
        for marker in markers {
            assert!(
                !msg.raw.contains(marker.as_str()),
                "{what}: a connection not logged in was sent {marker:?}: {}",
                msg.raw
            );
        }
    }
}

/// The user's nick, from the 001 of a registration with `password`; and
/// that the connection, logged in, reaches `room`.
async fn nick_and_room(daemon: &Multi, password: &str, name: &str, room: &str) -> String {
    let (mut irc, burst) =
        Irc::register(daemon.irc.unwrap(), password, name, &["message-tags"]).await;
    let welcome = burst.iter().find(|m| m.command == "001").unwrap();
    irc.send("LIST").await;
    let listed = irc.sync().await;
    assert!(
        listed
            .iter()
            .any(|m| m.command == "322" && m.raw.contains(room)),
        "logged in, {name} reaches the marker: {listed:#?}"
    );
    welcome.params[0].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_before_registration_reveals_a_user() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(
        &server,
        dir.path(),
        "[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.lobby\"\n",
    );
    let daemon = Multi::start(&config).await;
    assert_eq!(daemon.users, 2);
    let mut markers = vec![ALICE.to_owned(), BOB.to_owned()];
    for (store, name) in [(&daemon.alice, "alice"), (daemon.bob(), "bob")] {
        let [room, friend] = planted(name);
        store
            .create_room(store.new_key(), &room, &[])
            .await
            .unwrap();
        store.add_person(store.new_key(), &friend, Some(format!("{name} friend")));
        store.save().await.unwrap();
        markers.extend([room, friend]);
    }
    let irc = daemon.irc.unwrap();

    // One connection through every command, ending with a wrong PASS.
    let mut lobby = Irc::connect(irc).await;
    lobby.send("CAP LS 302").await;
    lobby.send("CAP LIST").await;
    lobby.send(&format!("CAP REQ :{ALL_CAPS}")).await;
    lobby.send("CAP REQ :vendor.example/unknown").await;
    lobby.send("CAP FROB").await;
    lobby.send("PONG :whatever").await;
    lobby.send("NICK visitor").await;
    let mut before = lobby.sync().await;
    let ls: Vec<&Msg> = before
        .iter()
        .filter(|m| m.command == "CAP" && m.params[1] == "LS")
        .collect();
    assert!(!ls.is_empty(), "CAP LS is answered: {before:#?}");
    assert!(
        before
            .iter()
            .any(|m| m.command == "CAP" && m.params[1] == "ACK"),
        "{before:#?}"
    );
    for verb in REGISTERED_ONLY {
        lobby.send(verb).await;
    }
    let refused = lobby.sync().await;
    let not_registered = refused.iter().filter(|m| m.command == "451").count();
    assert_eq!(
        not_registered,
        REGISTERED_ONLY.len(),
        "every command of a registered client is 451 before: {refused:#?}"
    );
    assert!(
        refused.iter().all(|m| m.command == "451"),
        "and nothing else: {refused:#?}"
    );
    before.extend(refused);

    // SASL: a mechanism that does not exist, PLAIN with a wrong password,
    // and a SCRAM start under each user's name, aborted.
    lobby.send("AUTHENTICATE NOSUCH").await;
    lobby.send("AUTHENTICATE PLAIN").await;
    lobby.until_command("AUTHENTICATE").await;
    let plain = STANDARD.encode(b"\0visitor\0not.a-password");
    lobby.send(&format!("AUTHENTICATE {plain}")).await;
    lobby.until_command("904").await;
    for name in ["alice", "bob"] {
        lobby.send("AUTHENTICATE SCRAM-SHA-256").await;
        lobby.until_command("AUTHENTICATE").await;
        let first = STANDARD.encode(format!("n,,n={name},r=clientnonce0123456789"));
        lobby.send(&format!("AUTHENTICATE {first}")).await;
        let server_first = lobby.until_command("AUTHENTICATE").await;
        let decoded = STANDARD.decode(server_first.text()).unwrap();
        let decoded = String::from_utf8(decoded).unwrap();
        for marker in &markers {
            assert!(!decoded.contains(marker.as_str()), "{decoded}");
        }
        lobby.send("AUTHENTICATE *").await;
        lobby.until_command("906").await;
    }
    // Neither UTF-8 nor short enough.
    lobby.send_raw(b"PRIVMSG x :\xff\xfe\r\n").await;
    lobby.send(&format!("PRIVMSG x :{}", "y".repeat(600))).await;
    before.extend(lobby.sync().await);
    lobby.send("PASS alice.not-the-secret").await;
    lobby.send("USER visitor 0 * :a visitor").await;
    lobby.send("CAP END").await;
    assert!(lobby.closes().await);
    assert!(
        lobby.seen.iter().any(|m| m.command == "464"),
        "a wrong PASS is 464: {:#?}",
        lobby.seen
    );

    // A client that turned `sasl` on and sent nothing.
    let mut nothing = Irc::connect(irc).await;
    nothing.send("CAP LS 302").await;
    nothing.send("CAP REQ :sasl").await;
    nothing.send("NICK visitor").await;
    nothing.send("USER visitor 0 * :a visitor").await;
    nothing.send("CAP END").await;
    assert!(nothing.closes().await);
    assert!(
        nothing.seen.iter().any(|m| m.command == "FAIL"),
        "ACCOUNT_REQUIRED: {:#?}",
        nothing.seen
    );

    // Logged in, each user reaches their own marker; the nick each is
    // given is a marker too.
    markers.push(nick_and_room(&daemon, &alice.password, "alice", &planted("alice")[0]).await);
    markers.push(nick_and_room(&daemon, &bob.password, "bob", &planted("bob")[0]).await);
    none_of("one connection", &lobby.seen, &markers);
    none_of("the sasl client", &nothing.seen, &markers);
    daemon.stop().await;
}
