//! The service's local housekeeping over IRC (bead mimid-1wgh.138.8):
//! `decline` of a pending invite, `delete-local` of a room's data here,
//! and `forget-read` of a room's read position, through `/msg *mimid`,
//! the raw verb `MIMID` and `SQUERY`, against two daemons on one
//! in-process mimid server (a.example), and from the IRC front end
//! outside the agent's process.
//!
//! Oracles: the Store's documentation of each operation, by hand.
//! `Store::decline_invite` (decision mimid-1wgh.358, after bug
//! mimid-1wgh.138.20): the invitee leaves the room its invite added it
//! to, as `leave` does (draft-ietf-mimi-arch-03 §2: an invited user "can
//! accept (join) or reject (leave)"), so alice's agent loses bob's device
//! and participant, her client sees him PART as for any leave, and bob
//! keeps no record of the room. `Store::forget_room`: the record goes with its messages
//! and read positions, nothing is sent, and "a room the agent is still
//! in is not kept out: the next sync makes a new record for it", while a
//! room the agent is out of stays gone. `Store::forget_read_position`:
//! the position goes, the messages stay.

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Running, config, config_toml, server};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_irc::names_db::{DATABASE_FILE, DbNames};
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_store::Store;
use mimid_agent_store::record::{Key, RoomStatus};
use mimid_frontend::flow;
use tokio::sync::watch;

const ALICE_NICK: &str = "alice-a-cr3p";
const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";
const BOB_MASK: &str = "bob-a-s5ov!bob@a.example";
const SERVICE: &str = "*mimid!mimid@mimid.invalid";

fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

async fn register(daemon: &Running) -> Irc {
    register_at(daemon.irc.unwrap(), &daemon.token()).await
}

async fn register_at(addr: SocketAddr, token: &str) -> Irc {
    Irc::register(addr, token.trim(), "someone", &["message-tags"])
        .await
        .0
}

/// The next NOTICE from the service.
async fn notice(irc: &mut Irc) -> Msg {
    irc.until("a NOTICE from the service", |m| {
        m.command == "NOTICE" && m.source == SERVICE
    })
    .await
}

/// Every NOTICE line of the service's answer to `command`: those before
/// the PONG of a PING sent after it. What came before it is read first
/// and dropped.
async fn answer(irc: &mut Irc, command: &str) -> Vec<String> {
    irc.sync().await;
    irc.send(command).await;
    irc.sync()
        .await
        .into_iter()
        .filter(|m| m.command == "NOTICE" && m.source == SERVICE)
        .map(|m| m.text().to_owned())
        .collect()
}

/// The status and participants of the record of room `uri`.
fn record(store: &Store, uri: &str) -> Option<(RoomStatus, Vec<String>)> {
    store
        .state()
        .rooms()
        .values()
        .find(|r| r.uri == uri)
        .map(|r| {
            let mut users: Vec<String> = r.participants.iter().map(|p| p.user.clone()).collect();
            users.sort();
            (r.status, users)
        })
}

/// The key of the record of room `uri`.
fn key_of(store: &Store, uri: &str) -> Option<Key> {
    store
        .state()
        .rooms()
        .values()
        .find(|r| r.uri == uri)
        .map(|r| r.key.clone())
}

/// The URI of the room `store` names `name` (a channel without its `#`).
fn uri_of(store: &Store, name: &str) -> Option<String> {
    store
        .state()
        .rooms()
        .values()
        .find(|r| r.name.as_deref() == Some(name))
        .map(|r| r.uri.clone())
}

/// The bodies of the messages `store` holds in the record of room `uri`.
fn bodies(store: &Store, uri: &str) -> Vec<String> {
    let Some(key) = key_of(store, uri) else {
        return Vec::new();
    };
    store
        .state()
        .messages()
        .values()
        .filter(|m| m.room == key)
        .map(|m| m.body.clone())
        .collect()
}

/// The users of the leaves `daemon`'s agent holds in `uri`.
async fn leaf_users(daemon: &Running, uri: &str) -> Vec<String> {
    let mut users: Vec<String> = daemon
        .store
        .agent()
        .lock()
        .await
        .clients(uri)
        .unwrap()
        .into_iter()
        .map(|c| c.user)
        .collect();
    users.sort();
    users
}

/// What alice's agent holds of room `uri`: her record and the leaves.
async fn alice_view(
    alice: &Running,
    uri: &str,
) -> (Option<(RoomStatus, Vec<String>)>, Vec<String>) {
    (record(&alice.store, uri), leaf_users(alice, uri).await)
}

/// `from` writes `text` to `target`; `to` receives it from `mask`.
async fn says(from: &mut Irc, target: &str, text: &str, to: &mut Irc, mask: &str) {
    from.send(&format!("PRIVMSG {target} :{text}")).await;
    to.until(&format!("{text:?} from {mask}"), |m| {
        m.command == "PRIVMSG" && m.source == mask && m.text() == text
    })
    .await;
}

/// alice hosts `channel` and invites bob, whose client is shown the
/// invite under the channel; returns the room's URI and the invite's
/// number at bob's.
async fn invited(
    a: &mut Irc,
    b: &mut Irc,
    alice: &Running,
    bob: &Running,
    channel: &str,
) -> (String, u64) {
    a.send(&format!("JOIN {channel}")).await;
    a.until("alice's JOIN", |m| {
        m.command == "JOIN" && m.source == ALICE_MASK && m.params[0] == channel
    })
    .await;
    a.send(&format!("INVITE {BOB} {channel}")).await;
    a.until_command("341").await;
    // alice's Commit adds bob's device, and her client shows him join
    // then, before he has answered.
    a.until(&format!("bob's JOIN {channel} at alice's"), |m| {
        m.command == "JOIN" && m.source == BOB_MASK && m.params[0] == channel
    })
    .await;
    let invite = b.until_command("INVITE").await;
    assert_eq!(invite.source, ALICE_MASK, "{}", invite.raw);
    assert_eq!(invite.params[1], channel, "{}", invite.raw);
    let uri = uri_of(&alice.store, channel.trim_start_matches('#')).unwrap();
    let number = bob
        .store
        .state()
        .invites
        .iter()
        .find(|i| i.room.as_deref() == Some(uri.as_str()))
        .map(|i| i.number)
        .expect("the invite pending at bob's");
    (uri, number)
}

/// alice hosts `channel` and invites bob, whose daemon joins it.
async fn shared_channel(a: &mut Irc, b: &mut Irc, alice: &Running, channel: &str) -> String {
    a.send(&format!("JOIN {channel}")).await;
    a.until("alice's JOIN", |m| {
        m.command == "JOIN" && m.source == ALICE_MASK && m.params[0] == channel
    })
    .await;
    a.send(&format!("INVITE {BOB} {channel}")).await;
    a.until_command("341").await;
    b.until(&format!("bob's JOIN {channel}"), |m| {
        m.command == "JOIN" && m.source == BOB_MASK && m.params[0] == channel
    })
    .await;
    uri_of(&alice.store, channel.trim_start_matches('#')).unwrap()
}

/// Sets bob's read position in room `uri` at the message `body`.
async fn read_up_to(bob: &Running, uri: &str, body: &str) {
    let room = key_of(&bob.store, uri).unwrap();
    let message = bob
        .store
        .state()
        .messages()
        .values()
        .find(|m| m.room == room && m.body == body)
        .map(|m| m.key.clone())
        .unwrap();
    bob.store
        .set_read_position(bob.store.new_key(), room, Some(message), Some(1));
    bob.store.save().await.unwrap();
}

/// The number of bob's read positions in room `uri`.
fn positions(bob: &Running, uri: &str) -> usize {
    let Some(room) = key_of(&bob.store, uri) else {
        return 0;
    };
    bob.store
        .state()
        .read_positions()
        .values()
        .filter(|p| p.room == room)
        .count()
}

/// Waits until alice's agent holds room `uri` without bob: not in her
/// record's participants, and no leaf of his in the group.
async fn bob_gone(alice: &Running, uri: &str) {
    common::until_store("bob out of alice's record", &alice.store, |s| {
        record(s, uri).is_some_and(|(_, users)| !users.contains(&BOB.to_owned()))
    })
    .await;
    let (record, leaves) = alice_view(alice, uri).await;
    assert_eq!(record, Some((RoomStatus::Active, vec![ALICE.to_owned()])));
    assert_eq!(leaves, [ALICE]);
}

/// bob declines alice's invites, by the channel he is shown, by
/// `&invite-<n>` and by number. Each decline is a leave of the room the
/// invite put him in (decision mimid-1wgh.358): alice's agent loses his
/// device and his place in the participant list, her client sees him
/// PART the channel her invite showed him JOIN, and nothing of the room
/// is stored at bob's, even after a sync that follows a message of
/// alice's in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decline_through_the_service() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "from-allowed"))).await;
    let mut a = register(&alice).await;
    let mut b = register(&bob).await;

    let (plans, number) = invited(&mut a, &mut b, &alice, &bob, "#plans").await;
    let before = alice_view(&alice, &plans).await;
    assert!(before.1.contains(&BOB.to_owned()), "{before:?}");
    b.send("MIMID decline #plans").await;
    let declined = notice(&mut b).await;
    assert!(
        declined
            .text()
            .starts_with(&format!("declined invite {number} to #plans"))
            && declined.text().contains(ALICE_NICK)
            && declined.text().contains("you leave the room"),
        "{}",
        declined.raw
    );
    let seen = notice(&mut b).await;
    assert!(
        seen.text().contains("the other members see it")
            && seen.text().contains("participant list"),
        "{}",
        seen.raw
    );
    let said = answer(&mut b, "MIMID invites").await;
    assert_eq!(said, ["no pending invites"]);
    assert!(bob.store.state().invites.is_empty());

    // alice's client sees bob PART, as for any leave, and her agent holds
    // neither his device nor his participant.
    a.until("bob's PART #plans at alice's", |m| {
        m.command == "PART" && m.source == BOB_MASK && m.params[0] == "#plans"
    })
    .await;
    bob_gone(&alice, &plans).await;

    // alice writes in it, and bob syncs: nothing of the room is stored.
    a.send("PRIVMSG #plans :anyone?").await;
    common::until_store("alice's message accepted", &alice.store, |s| {
        bodies(s, &plans).contains(&"anyone?".to_owned())
    })
    .await;
    bob.store.sync().await.unwrap();
    assert_eq!(record(&bob.store, &plans), None);
    let later = a.sync().await;
    assert!(!later.iter().any(|m| m.source == BOB_MASK), "{later:#?}");

    // By `&invite-<n>`, through /msg *mimid.
    let (more, number) = invited(&mut a, &mut b, &alice, &bob, "#more").await;
    b.send(&format!("PRIVMSG *mimid :decline &invite-{number}"))
        .await;
    let declined = notice(&mut b).await;
    assert!(
        declined
            .text()
            .starts_with(&format!("declined invite {number} to ")),
        "{}",
        declined.raw
    );
    a.until("bob's PART #more at alice's", |m| {
        m.command == "PART" && m.source == BOB_MASK && m.params[0] == "#more"
    })
    .await;
    bob_gone(&alice, &more).await;
    bob.store.sync().await.unwrap();
    assert_eq!(record(&bob.store, &more), None);

    // A number no invite has, by SQUERY.
    let said = answer(&mut b, &format!("SQUERY *mimid :decline {number}")).await;
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("no pending invite"), "{said:?}");
    let said = answer(&mut b, "MIMID decline #nowhere").await;
    assert!(said[0].contains("names no pending invite"), "{said:?}");

    alice.stop().await;
    bob.stop().await;
}

/// bob forgets his read position in a room, then deletes the room's
/// data here: the messages stay after the first, and go with the record
/// after the second; nothing is sent, so alice's agent holds what it
/// held, and bob, still in the room, gets a new record at the next sync
/// with what came after. A room bob has left, deleted, stays gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_local_and_forget_read_through_the_service() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut a = register(&alice).await;
    let mut b = register(&bob).await;

    let notes = shared_channel(&mut a, &mut b, &alice, "#notes").await;
    says(&mut a, "#notes", "first", &mut b, ALICE_MASK).await;
    read_up_to(&bob, &notes, "first").await;
    assert_eq!(positions(&bob, &notes), 1);

    // forget-read: the position goes, the message stays.
    b.send("MIMID forget-read #notes").await;
    let forgot = notice(&mut b).await;
    assert!(
        forgot
            .text()
            .starts_with("forgot your read position in #notes"),
        "{}",
        forgot.raw
    );
    let local = notice(&mut b).await;
    assert!(local.text().contains("nothing is sent"), "{}", local.raw);
    assert_eq!(positions(&bob, &notes), 0);
    assert_eq!(bodies(&bob.store, &notes), ["first"]);
    let said = answer(&mut b, "SQUERY *mimid :forget-read #notes").await;
    assert!(said[0].contains("has no read position here"), "{said:?}");

    // delete-local: the record and its messages go here; nothing is
    // sent.
    read_up_to(&bob, &notes, "first").await;
    let old = key_of(&bob.store, &notes).unwrap();
    let before = alice_view(&alice, &notes).await;
    b.send("PRIVMSG *mimid :delete-local #notes").await;
    let deleted = notice(&mut b).await;
    assert!(
        deleted.text().starts_with("deleted #notes") && deleted.text().contains("1 message(s)"),
        "{}",
        deleted.raw
    );
    let said = b.sync().await;
    let said: Vec<&str> = said
        .iter()
        .filter(|m| m.source == SERVICE)
        .map(Msg::text)
        .collect();
    let said = said.join("\n");
    assert!(said.contains("local only: nothing is sent"), "{said}");
    assert!(said.contains("not leaving"), "{said}");
    assert!(said.contains("not forget-room"), "{said}");
    assert!(said.contains("you are still in it"), "{said}");
    {
        let state = bob.store.state();
        assert!(!state.rooms().contains_key(&old));
        assert!(!state.messages().values().any(|m| m.room == old));
        assert!(!state.read_positions().values().any(|p| p.room == old));
    }
    assert_eq!(alice_view(&alice, &notes).await, before);
    assert!(before.1.contains(&BOB.to_owned()), "{before:?}");

    // Still in it: what comes next makes a new record, without "first".
    a.send("PRIVMSG #notes :second").await;
    common::until_store("bob's new record of #notes", &bob.store, |s| {
        bodies(s, &notes).contains(&"second".to_owned())
    })
    .await;
    assert!(
        !bodies(&bob.store, &notes).contains(&"first".to_owned()),
        "{:?}",
        bodies(&bob.store, &notes)
    );
    assert_ne!(key_of(&bob.store, &notes), Some(old));

    // A room bob has left: deleted, it stays gone.
    let other = shared_channel(&mut a, &mut b, &alice, "#other").await;
    b.send("MIMID leave #other").await;
    notice(&mut b).await;
    common::until_store("bob's #other to be left", &bob.store, |s| {
        record(s, &other).is_some_and(|(status, _)| status == RoomStatus::Left)
    })
    .await;
    let said = answer(&mut b, &format!("MIMID delete-local {other}")).await;
    let said = said.join("\n");
    assert!(said.starts_with("deleted "), "{said}");
    assert!(said.contains("you are out of it"), "{said}");
    bob.store.sync().await.unwrap();
    assert_eq!(record(&bob.store, &other), None);

    let said = answer(&mut b, "MIMID delete-local #nowhere").await;
    assert!(said[0].contains("names no room"), "{said:?}");

    alice.stop().await;
    bob.stop().await;
}

/// The same three from the IRC front end outside bob's agent, over its
/// front-end socket: an invite's channel goes as its room's URI and
/// `&invite-<n>` as typed; a channel as its room's URI.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_housekeeping_outside_the_agents_process() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob_config = Config::parse(&config_toml(
        &server,
        BOB,
        dir.path(),
        "from-allowed",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap();
    let bob = Running::start(&bob_config).await;
    let names = DbNames::open_async(&dir.path().join(DATABASE_FILE))
        .await
        .unwrap();
    let front_end = IrcFrontEnd::connect(
        mimid_frontend_client::Config::new(
            bob_config.state_dir.join(flow::SOCKET_NAME),
            "irc",
            "housekeeping",
            bob.token().trim().as_bytes().to_vec(),
        ),
        IrcOptions::new("127.0.0.1:0".parse().unwrap(), "mimid.invalid"),
        None,
        Box::new(names),
    )
    .await
    .unwrap();
    let addr = front_end.local_addr();
    let (stop, stopped) = watch::channel(false);
    let serving = tokio::spawn(front_end.serve(stopped));
    let mut a = register(&alice).await;
    let mut b = register_at(addr, &bob.token()).await;

    // The invite's channel, sent to the agent as the room's URI.
    let (plans, number) = invited(&mut a, &mut b, &alice, &bob, "#plans").await;
    let before = alice_view(&alice, &plans).await;
    b.send("MIMID decline #plans").await;
    let declined = notice(&mut b).await;
    assert!(
        declined
            .text()
            .starts_with(&format!("declined invite {number} to {plans}"))
            && declined.text().contains(ALICE),
        "{}",
        declined.raw
    );
    assert!(bob.store.state().invites.is_empty());
    assert!(before.1.contains(&BOB.to_owned()), "{before:?}");
    a.until("bob's PART #plans at alice's", |m| {
        m.command == "PART" && m.source == BOB_MASK && m.params[0] == "#plans"
    })
    .await;
    bob_gone(&alice, &plans).await;
    bob.store.sync().await.unwrap();
    assert_eq!(record(&bob.store, &plans), None);

    // `&invite-<n>`, sent as typed.
    let (more, number) = invited(&mut a, &mut b, &alice, &bob, "#more").await;
    b.send(&format!("PRIVMSG *mimid :decline &invite-{number}"))
        .await;
    let declined = notice(&mut b).await;
    assert!(
        declined
            .text()
            .starts_with(&format!("declined invite {number} to {more}")),
        "{}",
        declined.raw
    );

    // A room bob accepts: forget-read and delete-local by its channel.
    let (notes, _) = invited(&mut a, &mut b, &alice, &bob, "#notes").await;
    b.send("JOIN #notes").await;
    b.until("bob's JOIN #notes", |m| {
        m.command == "JOIN" && m.source == BOB_MASK && m.params[0] == "#notes"
    })
    .await;
    common::until_store("bob in #notes", &bob.store, |s| {
        record(s, &notes).is_some_and(|(status, _)| status == RoomStatus::Active)
    })
    .await;
    says(&mut a, "#notes", "first", &mut b, ALICE_MASK).await;
    read_up_to(&bob, &notes, "first").await;
    b.send("MIMID forget-read #notes").await;
    let forgot = notice(&mut b).await;
    assert!(
        forgot
            .text()
            .starts_with(&format!("forgot your read position in {notes}")),
        "{}",
        forgot.raw
    );
    assert_eq!(positions(&bob, &notes), 0);
    assert_eq!(bodies(&bob.store, &notes), ["first"]);

    let old = key_of(&bob.store, &notes).unwrap();
    let before = alice_view(&alice, &notes).await;
    // The rest of forget-read's answer, read and dropped.
    b.sync().await;
    b.send("PRIVMSG *mimid :delete-local #notes").await;
    let deleted = notice(&mut b).await;
    assert!(
        deleted.text().starts_with(&format!("deleted {notes}")),
        "{}",
        deleted.raw
    );
    assert!(!bob.store.state().rooms().contains_key(&old));
    assert!(!bob.store.state().messages().values().any(|m| m.room == old));
    assert_eq!(alice_view(&alice, &notes).await, before);

    stop.send_replace(true);
    serving.await.unwrap();
    alice.stop().await;
    bob.stop().await;
}
