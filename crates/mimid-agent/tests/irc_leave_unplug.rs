//! The service's `leave` and `unplug` over IRC (bead mimid-1wgh.138.2),
//! and `plug`, which undoes `unplug` (bead mimid-1wgh.138.17), through
//! `/msg *mimid` and the raw verb `MIMID`, against two daemons on one
//! in-process mimid server (a.example), whose hub decides.
//!
//! Oracles: room-policy-04 §5 ("Ordinary users cannot leave or be
//! removed, however a user can remove all its clients from the
//! associated MLS group"); §8.1.2 `canRemoveOwnClient` ("without
//! changing the Participant list") and `canRemoveSelf`; §8.1.1
//! `canAddOwnClient`, by which the hub takes bob's device back; the
//! records of both daemons' stores, the leaves alice's agent holds, and
//! messages each IRC client receives from the other after `plug`.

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
use mimid_agent_store::record::RoomStatus;
use mimid_frontend::flow;
use tokio::sync::watch;

const ALICE_NICK: &str = "alice-a-cr3p";
const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";
const BOB_NICK: &str = "bob-a-s5ov";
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

/// The URI of the room `store` shows under `channel`'s name (without
/// the `#`), or of its one one-to-one room with `direct`.
fn uri_of(store: &Store, name: Option<&str>) -> Option<String> {
    store
        .state()
        .rooms()
        .values()
        .find(|r| match name {
            Some(name) => r.name.as_deref() == Some(name),
            None => r.direct,
        })
        .map(|r| r.uri.clone())
}

/// Waits on `daemon`'s own change feed until the leaves its agent
/// holds in `uri` are exactly `users`.
///
/// The membership is `daemon`'s, so the wait is on `daemon`'s feed.
/// Waiting on the other side's store instead says that side has caught
/// up, not this one: the two moved apart under a loaded workspace run
/// and the read came too early (bead mimid-kgau). A set that never
/// converges hangs here and is reported by nextest's `terminate-after`,
/// which is the honest outcome.
async fn until_leaf_users(what: &str, daemon: &Running, uri: &str, users: &[&str]) {
    let mut changes = daemon.store.subscribe();
    let mut woken = 0u64;
    loop {
        let held = leaf_users(daemon, uri).await;
        if held == users {
            return;
        }
        if woken.is_multiple_of(32) {
            eprintln!(
                "waiting for {what}: the change feed has moved {woken} times, holding {held:?}"
            );
        }
        woken += 1;
        match changes.recv().await {
            Ok(_) => {}
            // The store dropped its sender, so no further change is
            // coming and the set will not start matching.
            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                assert_eq!(
                    leaf_users(daemon, uri).await,
                    users,
                    "the store closed before {what}"
                );
                return;
            }
            // Fell behind the log. The condition is about the leaves as
            // they are now, so look again rather than replay.
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
        }
    }
}

/// The users of the leaves alice's agent holds in `uri`.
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

/// `from` writes `text` to `target`; `to` receives it from `mask`.
async fn says(from: &mut Irc, target: &str, text: &str, to: &mut Irc, mask: &str) {
    from.send(&format!("PRIVMSG {target} :{text}")).await;
    to.until(&format!("{text:?} from {mask}"), |m| {
        m.command == "PRIVMSG" && m.source == mask && m.text() == text
    })
    .await;
}

/// alice hosts `channel` and invites bob, whose daemon joins it.
async fn shared_channel(a: &mut Irc, b: &mut Irc, alice: &Running, channel: &str) -> String {
    a.send(&format!("JOIN {channel}")).await;
    a.until("alice's JOIN", |m| {
        m.command == "JOIN" && m.source == ALICE_MASK
    })
    .await;
    a.send(&format!("INVITE {BOB_NICK} {channel}")).await;
    a.until_command("341").await;
    b.until(&format!("bob's JOIN {channel}"), |m| {
        m.command == "JOIN" && m.source == BOB_MASK && m.params[0] == channel
    })
    .await;
    uri_of(&alice.store, Some(channel.trim_start_matches('#'))).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_and_unplug_through_the_service() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut a = register(&alice).await;
    let mut b = register(&bob).await;

    // A one-to-one room: alice writes to bob, whose daemon joins it.
    a.send("PRIVMSG bob@a.example :hello").await;
    b.until("alice's message", |m| {
        m.command == "PRIVMSG" && m.source == ALICE_MASK
    })
    .await;
    let direct = uri_of(&bob.store, None).unwrap();
    let both = vec![ALICE.to_owned(), BOB.to_owned()];

    // leave is refused (§5), naming unplug; nothing is sent.
    b.send(&format!("PRIVMSG *mimid :leave {ALICE_NICK}")).await;
    let refused = notice(&mut b).await;
    assert!(
        refused.text().contains("room-policy-04 §5")
            && refused.text().contains(&format!("unplug {ALICE_NICK}")),
        "{}",
        refused.raw
    );
    assert_eq!(
        record(&bob.store, &direct),
        Some((RoomStatus::Active, both.clone()))
    );

    // unplug, by the raw verb: bob's devices leave, he stays a
    // participant, and alice's agent commits it.
    b.send(&format!("MIMID unplug {ALICE_NICK}")).await;
    let unplugged = notice(&mut b).await;
    assert!(
        unplugged.text().contains("you stay a participant")
            && unplugged.text().contains("The other members see it")
            && unplugged
                .text()
                .contains(&format!("plug {ALICE_NICK} on this device")),
        "{}",
        unplugged.raw
    );
    common::until_store("bob's one-to-one room to be left", &bob.store, |s| {
        record(s, &direct).is_some_and(|(status, _)| status == RoomStatus::Left)
    })
    .await;
    until_leaf_users(
        "bob off the one-to-one room at alice's",
        &alice,
        &direct,
        &[ALICE],
    )
    .await;
    assert_eq!(
        record(&alice.store, &direct),
        Some((RoomStatus::Active, both.clone()))
    );

    // An ordinary room: unplug through /msg *mimid, bob stays listed.
    let planning = shared_channel(&mut a, &mut b, &alice, "#planning").await;
    b.send("PRIVMSG *mimid :unplug #planning").await;
    let unplugged = notice(&mut b).await;
    // The channel goes with the room, so the answer names its URI for
    // plug.
    assert!(
        unplugged.text().starts_with("unplugging #planning")
            && unplugged
                .text()
                .contains(&format!("plug {planning} on this device")),
        "{}",
        unplugged.raw
    );
    common::until_store("bob's #planning to be left", &bob.store, |s| {
        record(s, &planning).is_some_and(|(status, _)| status == RoomStatus::Left)
    })
    .await;
    until_leaf_users("bob off #planning at alice's", &alice, &planning, &[ALICE]).await;
    assert_eq!(
        record(&alice.store, &planning),
        Some((RoomStatus::Active, both.clone()))
    );
    // plug, by the raw verb and the one-to-one room's nick: bob's device
    // rejoins it, still a participant, and the two write to each other.
    b.send(&format!("MIMID plug {ALICE_NICK}")).await;
    let plugged = notice(&mut b).await;
    assert!(
        plugged.text().starts_with("plugging")
            && plugged.text().contains("The other members see it"),
        "{}",
        plugged.raw
    );
    common::until_store("bob's one-to-one room to be active", &bob.store, |s| {
        record(s, &direct).is_some_and(|(status, _)| status == RoomStatus::Active)
    })
    .await;
    until_leaf_users(
        "bob back in the one-to-one room at alice's",
        &alice,
        &direct,
        &[ALICE, BOB],
    )
    .await;
    says(&mut a, "bob@a.example", "welcome back", &mut b, ALICE_MASK).await;
    says(&mut b, ALICE_NICK, "glad to be", &mut a, BOB_MASK).await;

    // plug through /msg *mimid, by the channel name the left room still
    // holds (decision mimid-1wgh.367; before it the name was given up
    // and the answer said it named no room, hence the URI in unplug's
    // answer).
    b.send("PRIVMSG *mimid :plug #planning").await;
    let plugged = notice(&mut b).await;
    assert!(
        plugged
            .text()
            .starts_with(&format!("plugging {planning} back in")),
        "{}",
        plugged.raw
    );
    common::until_store("bob's #planning to be active", &bob.store, |s| {
        record(s, &planning).is_some_and(|(status, _)| status == RoomStatus::Active)
    })
    .await;
    until_leaf_users(
        "bob back in #planning at alice's",
        &alice,
        &planning,
        &[ALICE, BOB],
    )
    .await;
    assert_eq!(
        record(&alice.store, &planning),
        Some((RoomStatus::Active, both.clone()))
    );
    says(&mut a, "#planning", "agenda", &mut b, ALICE_MASK).await;
    says(&mut b, "#planning", "noted", &mut a, BOB_MASK).await;

    // A room that is plugged in already says so, and sends nothing.
    b.send("MIMID plug #planning").await;
    let again = notice(&mut b).await;
    assert!(again.text().contains("is not unplugged"), "{}", again.raw);

    // leave through MIMID takes bob off the list.
    let other = shared_channel(&mut a, &mut b, &alice, "#other").await;
    b.send("MIMID leave #other").await;
    let left = notice(&mut b).await;
    assert!(
        left.text().starts_with("leaving #other")
            && left.text().contains("no longer a participant"),
        "{}",
        left.raw
    );
    common::until_store("bob off #other's list at alice's", &alice.store, |s| {
        record(s, &other).is_some_and(|(_, users)| users == [ALICE])
    })
    .await;
    // A room bob left, not unplugged, is not plugged back in.
    common::until_store("bob's #other to be left", &bob.store, |s| {
        record(s, &other).is_some_and(|(status, _)| status == RoomStatus::Left)
    })
    .await;
    b.send(&format!("MIMID plug {other}")).await;
    let refused = notice(&mut b).await;
    assert!(
        refused.text().contains("was not plugged back in")
            && refused.text().contains("did not unplug"),
        "{}",
        refused.raw
    );

    // A name that is no room, and no one-to-one room with a user.
    b.send("MIMID unplug #nowhere").await;
    let nowhere = notice(&mut b).await;
    assert!(nowhere.text().contains("names no room"), "{}", nowhere.raw);
    b.send("PRIVMSG *mimid :leave carol@a.example").await;
    let nobody = notice(&mut b).await;
    assert!(
        nobody.text().contains("no one-to-one room with"),
        "{}",
        nobody.raw
    );

    alice.stop().await;
    bob.stop().await;
}

/// The same commands from the IRC front end outside bob's agent, over
/// its front-end socket: the front end sends a channel as its room's URI
/// and a nick as its user's URI, and the agent runs them (decision
/// mimid-1wgh.343 item 10's rule, applied to these two).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_and_unplug_outside_the_agents_process() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob_config = Config::parse(&config_toml(
        &server,
        BOB,
        dir.path(),
        "any",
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
            "leave-unplug",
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

    a.send("PRIVMSG bob@a.example :hello").await;
    b.until("alice's message", |m| {
        m.command == "PRIVMSG" && m.source == ALICE_MASK
    })
    .await;
    let direct = uri_of(&bob.store, None).unwrap();

    // The nick goes to the agent as alice's URI, which the refusal names.
    b.send(&format!("PRIVMSG *mimid :leave {ALICE_NICK}")).await;
    let refused = notice(&mut b).await;
    assert!(
        refused.text().contains("room-policy-04 §5")
            && refused.text().contains(&format!("unplug {ALICE}")),
        "{}",
        refused.raw
    );
    b.send(&format!("MIMID unplug {ALICE_NICK}")).await;
    let unplugged = notice(&mut b).await;
    assert!(
        unplugged.text().contains("you stay a participant"),
        "{}",
        unplugged.raw
    );
    common::until_store("bob's one-to-one room to be left", &bob.store, |s| {
        record(s, &direct).is_some_and(|(status, _)| status == RoomStatus::Left)
    })
    .await;
    until_leaf_users(
        "bob off the one-to-one room at alice's",
        &alice,
        &direct,
        &[ALICE],
    )
    .await;

    // The channel goes as its room's URI, which the answer names.
    let planning = shared_channel(&mut a, &mut b, &alice, "#planning").await;
    b.send("PRIVMSG *mimid :unplug #planning").await;
    let unplugged = notice(&mut b).await;
    assert!(
        unplugged
            .text()
            .starts_with(&format!("unplugging {planning}")),
        "{}",
        unplugged.raw
    );
    common::until_store("bob's #planning to be left", &bob.store, |s| {
        record(s, &planning).is_some_and(|(status, _)| status == RoomStatus::Left)
    })
    .await;
    assert_eq!(
        record(&alice.store, &planning),
        Some((RoomStatus::Active, vec![ALICE.to_owned(), BOB.to_owned()]))
    );

    // plug goes the same way: the nick as alice's URI, the channel as its
    // room's URI.
    b.send(&format!("MIMID plug {ALICE_NICK}")).await;
    let plugged = notice(&mut b).await;
    assert!(plugged.text().starts_with("plugging"), "{}", plugged.raw);
    common::until_store("bob's one-to-one room to be active", &bob.store, |s| {
        record(s, &direct).is_some_and(|(status, _)| status == RoomStatus::Active)
    })
    .await;
    until_leaf_users(
        "bob back in the one-to-one room at alice's",
        &alice,
        &direct,
        &[ALICE, BOB],
    )
    .await;
    b.send(&format!("PRIVMSG *mimid :plug {planning}")).await;
    let plugged = notice(&mut b).await;
    assert!(
        plugged
            .text()
            .starts_with(&format!("plugging {planning} back in")),
        "{}",
        plugged.raw
    );
    common::until_store("bob's #planning to be active", &bob.store, |s| {
        record(s, &planning).is_some_and(|(status, _)| status == RoomStatus::Active)
    })
    .await;
    until_leaf_users(
        "bob back in #planning at alice's",
        &alice,
        &planning,
        &[ALICE, BOB],
    )
    .await;
    says(&mut a, "#planning", "agenda", &mut b, ALICE_MASK).await;

    stop.send_replace(true);
    serving.await.unwrap();
    alice.stop().await;
    bob.stop().await;
}
