//! A first private query over IRC, hop by hop, with the time each hop
//! took (bead mimid-604m.10).
//!
//! The path of `private_queries_are_one_to_one_rooms` in `irc_v2.rs`,
//! the test whose 349 second run opened bead mimid-604m: two daemons on
//! one provider, each with its IRC front end, and alice's first PRIVMSG
//! to bob, which opens their one-to-one room and sends into it. The
//! spans are read back in process through
//! [`mimid_telemetry::timeline`], from the IRC command that carried the
//! line down to bob's record of the message, so the front end's own
//! work shows beside the store's and the agent's.
//!
//! **No duration is asserted.** The table is printed on every run and
//! the test checks only that each hop is there, inside the hop it
//! belongs to, and about this message (bead mimid-67e0: a guessed
//! deadline turns a latency bug into an intermittent failure). Run it
//! with `--nocapture` to read the table.
//!
//! Oracles: the span names the IRC front end, the store and the agent
//! open; the message ID of the records alice's echo and bob's copy name
//! in their `msgid` tags, against the `msgid` the sender's `store_send`
//! and the receiver's `store_received` record.

#![forbid(unsafe_code)]

mod common;

use std::time::Duration;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Running, config, server};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_telemetry::timeline::{TimedSpan, Timeline};

/// alice's hostmask (agent-frontends.md §7.3).
const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";

/// The caps asked for, as `irc_v2.rs` asks.
const CAPS: [&str; 3] = ["message-tags", "server-time", "echo-message"];

/// `config` with `[irc]` on a free loopback port.
fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

/// Registers with `daemon`'s IRC front end.
async fn register(daemon: &Running) -> Irc {
    Irc::register(daemon.irc.unwrap(), daemon.token().trim(), "someone", &CAPS)
        .await
        .0
}

/// The next PRIVMSG from `mask`.
async fn privmsg_from(irc: &mut Irc, mask: &str) -> Msg {
    irc.until(&format!("a PRIVMSG from {mask}"), |m| {
        m.command == "PRIVMSG" && m.source == mask
    })
    .await
}

/// The one span named `name` under `parent`, or a panic naming what was
/// under it instead.
fn child(timeline: &Timeline, parent: &TimedSpan, name: &str) -> TimedSpan {
    let under = timeline.under(parent);
    let found: Vec<&TimedSpan> = under.iter().filter(|span| span.name == name).collect();
    match found.as_slice() {
        [one] => (*one).clone(),
        _ => panic!(
            "{} {name} spans under {}, not one; under it were {:?}",
            found.len(),
            parent.name,
            under.iter().map(|span| span.name).collect::<Vec<_>>()
        ),
    }
}

/// The table of `hops`, indented by depth, with the share of `command`
/// each hop inside it took.
fn table(timeline: &Timeline, command: &TimedSpan, hops: &[(usize, &TimedSpan)]) -> String {
    let whole = command.took().unwrap_or(Duration::ZERO).as_secs_f64();
    let inside = timeline.under(command);
    let mut text = String::from("\n  hop                            opened         took   share\n");
    for (depth, span) in hops {
        let name = format!("{}{}", "  ".repeat(*depth), span.name);
        let counted = std::ptr::eq(*span, command)
            || inside
                .iter()
                .any(|under| under.id == span.id && under.opened == span.opened);
        let (took, share) = match span.took() {
            Some(took) if counted && whole > 0.0 => (
                format!("{took:?}"),
                format!("{:>5.1}%", 100.0 * took.as_secs_f64() / whole),
            ),
            Some(took) => (format!("{took:?}"), String::new()),
            None => ("(still open)".to_owned(), String::new()),
        };
        text.push_str(&format!(
            "  {name:<30} {:>12?} {took:>12} {share:>7}\n",
            span.opened
        ));
    }
    text
}

/// alice's first PRIVMSG to bob opens their room and reaches him, and
/// every hop from her IRC command to his record is in the timeline,
/// nested where it belongs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_private_query_hop_by_hop() {
    // Global, so it is installed before anything starts and this test
    // has its own binary.
    let timeline = Timeline::install(
        "mimid_agent=debug,mimid_agent_irc=debug,mimid_agent_core=debug,\
         mimid_agent_store=debug,mimid_server=debug",
    );
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut a = register(&alice).await;
    let mut b = register(&bob).await;

    const TEXT: &str = "a first private query, followed";
    a.send(&format!("PRIVMSG bob@a.example :{TEXT}")).await;
    let echo = privmsg_from(&mut a, ALICE_MASK).await;
    let got = privmsg_from(&mut b, ALICE_MASK).await;
    assert_eq!(got.text(), TEXT);
    // The tag is the record's `sender_msg_id`; the message's own ID,
    // which the spans carry, is its `mimi_id`, and both copies hold the
    // same one only if they are the same message.
    let mimi_id = |daemon: &Running, tag: &str| {
        let id = daemon
            .store
            .state()
            .messages()
            .values()
            .find(|m| m.sender_msg_id == tag)
            .unwrap_or_else(|| panic!("no record at {} has msgid {tag}", daemon.store.user()))
            .mimi_id
            .expect("a sent or received message has its MIMI ID");
        mimid_agent_store::blobs::hex(&id.0)
    };
    let msgid = mimi_id(&alice, &echo.tags["msgid"]);
    assert_eq!(mimi_id(&bob, &got.tags["msgid"]), msgid);
    // alice's session reads its lines in order, so the PONG to a PING
    // sent now means the PRIVMSG's command has returned and its span
    // closed. An event, not a wait for time to pass.
    a.sync().await;

    // The sending side, from the line down. The PRIVMSG's own span names
    // its target, and the command span is its parent.
    let privmsg = timeline
        .named("irc_privmsg")
        .into_iter()
        .find(|span| span.field("target") == Some("bob@a.example"))
        .expect("the PRIVMSG has a span naming its target");
    let command = timeline
        .enclosing(&privmsg, "irc_command")
        .expect("a PRIVMSG is dispatched inside a command span");
    assert_eq!(command.field("verb"), Some("PRIVMSG"));
    // alice's registration, which ends before bob's begins: the PASS
    // line, where the credential is checked, and the end of
    // registration. `irc_register` opens at every line that might end
    // it and returns at once until NICK, USER and CAP END have all come,
    // so the one that did is inside alice's last CAP line, CAP END.
    let passes: Vec<TimedSpan> = timeline
        .named("irc_unregistered")
        .into_iter()
        .filter(|span| span.field("verb") == Some("PASS"))
        .collect();
    let [pass, bob_pass] = passes.as_slice() else {
        panic!("one PASS line each, not {passes:?}");
    };
    let register = timeline
        .named("irc_register")
        .into_iter()
        .rfind(|span| {
            span.opened > pass.opened
                && span.opened < bob_pass.opened
                && timeline
                    .enclosing(span, "irc_unregistered")
                    .is_some_and(|line| line.field("verb") == Some("CAP"))
        })
        .expect("CAP END ends registration under its own span");
    let opened = child(&timeline, &privmsg, "store_open_direct");
    assert_eq!(opened.field("user"), Some(ALICE));
    let hosted = child(&timeline, &opened, "store_host_room");
    let host = child(&timeline, &hosted, "agent_host_room");
    let invite = child(&timeline, &hosted, "agent_invite");
    let sent = child(&timeline, &privmsg, "store_send");
    // The message the store sent is the one both clients were shown.
    assert_eq!(sent.field("msgid"), Some(msgid.as_str()));
    // Into the room just opened: the send names its record key, the
    // opening its URI.
    let room_key = sent.field("room_id").expect("the send names its room");
    assert_eq!(
        opened.field("room_id"),
        Some(alice.store.state().rooms()[room_key].uri.as_str())
    );
    let content = child(&timeline, &sent, "agent_send_content");
    let encrypted = child(&timeline, &content, "mls_encrypt_and_stage");
    let submitted = child(&timeline, &content, "provider_submit");

    // The receiving side: bob's record of the same message, and the sync
    // that wrote it.
    let stored = timeline
        .named("store_received")
        .into_iter()
        .find(|span| {
            span.field("msgid") == Some(msgid.as_str()) && span.field("sent_here") == Some("false")
        })
        .expect("bob's store records the message under its own span");
    let sync = timeline
        .enclosing(&stored, "store_sync")
        .expect("a record is stored inside a sync");
    assert_eq!(sync.field("user"), Some(BOB));

    let hops = [
        (0, pass),
        (0, &register),
        (0, &command),
        (1, &privmsg),
        (2, &opened),
        (3, &hosted),
        (4, &host),
        (4, &invite),
        (2, &sent),
        (3, &content),
        (4, &encrypted),
        (4, &submitted),
        (0, &sync),
        (1, &stored),
    ];
    let table = table(&timeline, &command, &hops);
    let arrived = stored
        .closed
        .map(|closed| format!("{:?}", closed.saturating_sub(command.opened)))
        .unwrap_or_else(|| "(still open)".to_owned());
    // Printed on every run; `--nocapture` shows it for a passing one.
    eprintln!("the first private query {msgid}, line to bob's record {arrived}:{table}");

    // The sending side's hops all ended: the PONG above came after the
    // command returned. The receiving side's are shown, not required to
    // have: bob's client is told as the record is written, and the sync
    // goes on after that.
    for (_, span) in &hops[..12] {
        assert!(
            span.closed.is_some(),
            "the {} hop never finished:{table}",
            span.name
        );
    }

    alice.stop().await;
    bob.stop().await;
}
