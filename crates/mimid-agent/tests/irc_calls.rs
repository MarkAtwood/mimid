//! The real-time-call service verbs over IRC (bead mimid-1wgh.138.13):
//! `start-call`, `call-signal`, `rekey` and `media-secret`, through
//! `/msg *mimid`, the raw verb `MIMID` and `SQUERY`, against two daemons
//! on one in-process mimid server (a.example).
//!
//! Oracles: the call room [`mimid_agent_store::Store::start_call`] makes
//! (room-policy-04 §5's parent-dependent room and the call marker of
//! decision mimid-1wgh.205), the hub's ordering of an SDP signal into
//! that room, the epoch an empty Commit moves it to, and the media
//! secret the store's own export gives.

#![forbid(unsafe_code)]

mod common;

use base64::Engine as _;
use common::irc::Irc;
use common::{ALICE, BOB, Running, config, server, until_probe, until_store};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_core::SignalKind;
use mimid_agent_irc::names_db::DATABASE_FILE;
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_store::Change;
use mimid_agent_store::record::RoomStatus;
use mimid_frontend::flow;
use tokio::sync::watch;

const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";
const BOB_MASK: &str = "bob-a-s5ov!bob@a.example";
const SERVICE: &str = "*mimid!mimid@mimid.invalid";
const OFFER: &str = "v=0 o=- 1 1 IN IP4 127.0.0.1 s=- t=0 0";

fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

/// Every service NOTICE `line` makes.
async fn answers(irc: &mut Irc, line: &str) -> Vec<String> {
    irc.sync().await;
    irc.send(line).await;
    irc.sync()
        .await
        .into_iter()
        .filter(|m| m.command == "NOTICE" && m.source == SERVICE)
        .map(|m| m.text().to_owned())
        .collect()
}

/// The one service NOTICE `line` makes.
async fn answer(irc: &mut Irc, line: &str) -> String {
    let said = answers(irc, line).await;
    assert_eq!(said.len(), 1, "{line}: {said:#?}");
    said.into_iter().next().unwrap()
}

/// The URI of the room `store` names `name` (a channel without its `#`).
fn uri_of(store: &mimid_agent_store::Store, name: &str) -> Option<String> {
    store
        .state()
        .rooms()
        .values()
        .find(|r| r.name.as_deref() == Some(name))
        .map(|r| r.uri.clone())
}

/// alice hosts `channel` and invites bob, whose daemon joins it, and
/// whose client `b` is shown the JOIN.
async fn shared_channel(a: &mut Irc, b: &mut Irc, alice: &Running, channel: &str) -> String {
    a.send(&format!("JOIN {channel}")).await;
    a.until("alice's JOIN", |m| {
        m.command == "JOIN" && m.source == ALICE_MASK && m.params[0] == channel
    })
    .await;
    a.send(&format!("INVITE {BOB} {channel}")).await;
    a.until_command("341").await;
    b.until("bob's JOIN", |m| {
        m.command == "JOIN" && m.source == BOB_MASK && m.params[0] == channel
    })
    .await;
    uri_of(&alice.store, channel.trim_start_matches('#')).unwrap()
}

/// The epoch of `uri` at `daemon`'s agent.
async fn epoch_of(daemon: &Running, uri: &str) -> u64 {
    daemon.store.agent().lock().await.epoch(uri).unwrap()
}

/// The call room `uri` at `store`, with its record key.
fn call_room(store: &mimid_agent_store::Store, uri: &str) -> Option<String> {
    store
        .state()
        .rooms()
        .values()
        .find(|room| room.uri == uri && room.call && room.status == RoomStatus::Active)
        .map(|room| room.key.clone())
}

/// The next `Change::CallSignal` after `from`, or keeps waiting on the
/// store's own change feed. The signal is not a stored message, so the
/// feed is the only place to observe it.
async fn next_signal(
    what: &str,
    store: &mimid_agent_store::Store,
    from: &mut u64,
) -> (String, String, SignalKind, String) {
    let mut woken = 0u64;
    loop {
        let mut feed = store.subscribe();
        let batch = store.changes_since(*from).unwrap();
        for (seq, change) in batch {
            *from = seq;
            if let Change::CallSignal {
                room,
                sender,
                kind,
                sdp,
            } = change
            {
                return (room, sender, kind, sdp);
            }
        }
        if woken.is_multiple_of(32) {
            eprintln!("waiting for {what}: the change feed has moved {woken} times");
        }
        woken += 1;
        match feed.recv().await {
            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                panic!("the store closed before {what}")
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_call_verbs_reach_the_store_and_refuse_what_is_not_there() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut a = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[])
        .await
        .0;
    let mut b = Irc::register(bob.irc.unwrap(), &bob.token(), "bob", &[])
        .await
        .0;
    let parent = shared_channel(&mut a, &mut b, &alice, "#plans").await;

    // `*mimid`: start a call, among both people in the parent.
    let said = answer(&mut a, "PRIVMSG *mimid :start-call #plans").await;
    let call_uri = said
        .split_whitespace()
        .find(|word| word.starts_with("mimi://a.example/r/"))
        .unwrap_or_else(|| panic!("{said}"))
        .to_owned();
    assert_ne!(call_uri, parent, "{said}");
    let alice_call = call_room(&alice.store, &call_uri).expect("alice's call room");
    assert_eq!(
        alice.store.state().rooms()[&alice_call].parent.as_deref(),
        Some(parent.as_str())
    );
    until_store("bob's call room", &bob.store, |s| {
        call_room(s, &call_uri).is_some()
    })
    .await;
    let bob_call = call_room(&bob.store, &call_uri).unwrap();
    assert_eq!(
        bob.store.state().rooms()[&bob_call].parent.as_deref(),
        Some(parent.as_str())
    );

    // The call room is named by the URI above: it has no channel.

    // `MIMID`: an SDP offer reaches bob as a CallSignal change, not a
    // message record, from the authenticated MLS sender.
    let mut from = bob.store.last_seq();
    let said = answer(
        &mut a,
        &format!("MIMID :call-signal {call_uri} offer {OFFER}"),
    )
    .await;
    assert!(
        said.contains(&call_uri) && said.contains("sent offer call signal"),
        "{said}"
    );
    let (room, sender, kind, sdp) = next_signal("bob's call signal", &bob.store, &mut from).await;
    assert_eq!(room, bob_call);
    assert_eq!(sender, ALICE);
    assert_eq!(kind, SignalKind::Offer);
    assert_eq!(sdp, OFFER);

    // `SQUERY`: rekey moves the call to a new epoch at both members.
    let before = epoch_of(&alice, &call_uri).await;
    let said = answer(&mut a, &format!("SQUERY *mimid :rekey {call_uri}")).await;
    assert!(said.contains("rekeyed to a new epoch"), "{said}");
    let after = epoch_of(&alice, &call_uri).await;
    assert!(after > before, "{before} -> {after}");
    until_probe("bob at the new call epoch", &bob.store, || async {
        (epoch_of(&bob, &call_uri).await == after).then_some(())
    })
    .await;

    // media-secret: the answer is the store's own secret, in standard
    // base64, with the epoch it belongs to. It is a service NOTICE.
    let expected = alice.store.media_secret(&alice_call).await.unwrap();
    let encoded = base64::engine::general_purpose::STANDARD.encode(expected.expose_secret());
    let said = answers(&mut a, &format!("PRIVMSG *mimid :media-secret {call_uri}")).await;
    assert_eq!(said.len(), 2, "{said:#?}");
    assert_eq!(
        said[0],
        format!(
            "{call_uri}: media secret for epoch {}: {encoded}",
            expected.epoch()
        )
    );
    assert!(said[1].contains("not a media key"), "{said:#?}");
    let at_bob = bob.store.media_secret(&bob_call).await.unwrap();
    assert_eq!(at_bob.expose_secret(), expected.expose_secret());

    // No such call room: each command refuses, and nothing is made.
    let rooms = alice.store.state().rooms().len();
    for command in [
        "MIMID rekey mimi://a.example/r/nowhere",
        "MIMID media-secret mimi://a.example/r/nowhere",
        "MIMID call-signal mimi://a.example/r/nowhere offer v=0",
    ] {
        let said = answer(&mut a, command).await;
        assert!(said.contains("you are not in"), "{command}: {said}");
    }
    assert_eq!(alice.store.state().rooms().len(), rooms);

    // A call among someone the parent does not have is refused before
    // anything is hosted (room-policy-04 §5's subset rule).
    let said = answer(
        &mut a,
        "PRIVMSG *mimid :start-call #plans mimi://a.example/u/carol",
    )
    .await;
    assert!(
        said.contains("mimi://a.example/u/carol is not in the parent room"),
        "{said}"
    );
    assert_eq!(alice.store.state().rooms().len(), rooms);

    // The usage lines for the malformed forms.
    for (line, usage) in [
        ("PRIVMSG *mimid :start-call", "usage: start-call"),
        (
            "MIMID call-signal mimi://a.example/r/call video v=0",
            "usage: call-signal",
        ),
        ("SQUERY *mimid :rekey", "usage: rekey"),
        ("SQUERY *mimid :media-secret", "usage: media-secret"),
    ] {
        let said = answer(&mut a, line).await;
        assert!(said.starts_with(usage), "{line}: {said}");
    }

    alice.stop().await;
    bob.stop().await;
}

/// The same verbs from an IRC front end outside the agent's process, over
/// the front-end socket (decision mimid-1wgh.265): the channel is sent as
/// its room URI, the call commands' answers stay service NOTICEs, and the
/// media secret reaches only that front end's answer (decision
/// mimid-1wgh.221).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_call_verbs_work_outside_the_agents_process() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice_config = Config::parse(&common::config_toml(
        &server,
        ALICE,
        dir.path(),
        "any",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap();
    let alice = Running::start(&alice_config).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let names = mimid_agent_irc::names_db::DbNames::open_async(&dir.path().join(DATABASE_FILE))
        .await
        .unwrap();
    let front_end = IrcFrontEnd::connect(
        mimid_frontend_client::Config::new(
            alice_config.state_dir.join(flow::SOCKET_NAME),
            "irc",
            "calls",
            alice.token().trim().as_bytes().to_vec(),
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
    let mut a = Irc::register(addr, &alice.token(), "alice", &[]).await.0;
    let mut b = Irc::register(bob.irc.unwrap(), &bob.token(), "bob", &[])
        .await
        .0;
    let parent = shared_channel(&mut a, &mut b, &alice, "#plans").await;

    // The channel goes to the agent as its room URI, and the answer is
    // the same service NOTICE an in-process command gets.
    let said = answer(&mut a, "PRIVMSG *mimid :start-call #plans").await;
    assert!(said.starts_with("#plans: started call "), "{said}");
    let call_uri = said
        .split_whitespace()
        .find(|word| word.starts_with("mimi://a.example/r/") && *word != parent)
        .unwrap_or_else(|| panic!("{said}"))
        .to_owned();
    until_store("bob's call room", &bob.store, |s| {
        call_room(s, &call_uri).is_some()
    })
    .await;
    let call = call_room(&alice.store, &call_uri).unwrap();

    let said = answer(
        &mut a,
        &format!("SQUERY *mimid :call-signal {call_uri} candidate a=candidate:1 1 UDP 1 127.0.0.1 9 typ host"),
    )
    .await;
    assert!(said.contains("sent candidate call signal"), "{said}");

    let before = epoch_of(&alice, &call_uri).await;
    let said = answer(&mut a, &format!("MIMID rekey {call_uri}")).await;
    assert!(said.contains("rekeyed to a new epoch"), "{said}");
    let after = epoch_of(&alice, &call_uri).await;
    assert!(after > before, "{before} -> {after}");

    // The agent's socket caller may show a secret once; the answer is
    // one NOTICE with the store's bytes and one warning, nothing stored.
    let expected = alice.store.media_secret(&call).await.unwrap();
    let encoded = base64::engine::general_purpose::STANDARD.encode(expected.expose_secret());
    let said = answers(&mut a, &format!("PRIVMSG *mimid :media-secret {call_uri}")).await;
    assert_eq!(said.len(), 2, "{said:#?}");
    assert_eq!(
        said[0],
        format!(
            "{call_uri}: media secret for epoch {}: {encoded}",
            expected.epoch()
        )
    );

    stop.send_replace(true);
    serving.await.unwrap();
    drop(a);
    drop(b);
    alice.stop().await;
    bob.stop().await;
}
