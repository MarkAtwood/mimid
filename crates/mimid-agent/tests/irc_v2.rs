//! IRC v2 (epic mimid-i0id; docs/design/client-survey.md §2 and §10 S2,
//! S4): private queries, chathistory, read markers and Web Push, driven
//! over raw TCP by the test client of tests/common/irc.rs against daemons
//! on one in-process mimid server (a.example), in the shapes Goguma uses
//! (its source at codeberg.org/emersion/goguma 5aa7baa5).
//!
//! Oracles: the IRCv3 specifications named on each test, written out
//! here by hand; the exact text each side sent; the records of the
//! daemon's store.

#![forbid(unsafe_code)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::irc::{Irc, Msg};
use common::webpush::{ClientKeys, FakePushService, check_vapid};
use common::{ALICE, BOB, BOB_B, Running, config, server, two_providers};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;

/// alice's and bob's nicks and hostmasks (§7.3).
const ALICE_NICK: &str = "alice-a-cr3p";
const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";
const BOB_NICK: &str = "bob-a-s5ov";
const BOB_MASK: &str = "bob-a-s5ov!bob@a.example";

/// The caps every test asks for.
const CAPS: [&str; 3] = ["message-tags", "server-time", "echo-message"];

/// An 83-octet user URI whose account tag is 147 octets escaped: every
/// octet of its local part, 64 at most, is `;`, which tag escaping
/// doubles.
const LONG_ACCOUNT: &str =
    "mimi://a.example/u/;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;";
const _: () = assert!(LONG_ACCOUNT.len() == 83);

/// Another 83-octet user URI, its local part 64 `u`: a 64-octet user
/// part and a nick at [`mimid_agent_irc::names::NICKLEN`] in the
/// hostmask.
const LONG_MASK: &str =
    "mimi://a.example/u/uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu";
const _: () = assert!(LONG_MASK.len() == 83);

/// A channel name at [`mimid_agent_irc::names::CHANNELLEN`].
const LONG_CHANNEL: &str = "#ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const _: () = assert!(LONG_CHANNEL.len() == 64);

/// `config` with `[irc]` on a free loopback port.
fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

/// Registers with `daemon`'s IRC front end, asking for `caps`.
async fn register(daemon: &Running, caps: &[&str]) -> Irc {
    Irc::register(daemon.irc.unwrap(), daemon.token().trim(), "someone", caps)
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

/// The next reaction TAGMSG from `mask` with `reacted`, as the front
/// end shows it (`one_line_data` of the stored reaction).
async fn reaction_from(irc: &mut Irc, mask: &str, reacted: &str) -> Msg {
    irc.until("a reaction TAGMSG", |m| {
        m.command == "TAGMSG"
            && m.source == mask
            && m.tags.get("+draft/react").map(String::as_str) == Some(reacted)
    })
    .await
}

/// Checks a reaction TAGMSG against the `ordinary` one from the same
/// sender: its target whole, within 512 octets, and its optional tags a
/// suffix of the ordinary line's, because a line that does not fit
/// leaves them off in `SHED_TAGS` order (bead mimid-hehk.172).
fn assert_reaction_whole(m: &Msg, ordinary: &Msg, channel: &str) {
    assert_eq!(m.params, [channel], "the target was cut: {}", m.raw);
    assert!(
        m.raw.len() + 2 <= 512,
        "{} octets: {}",
        m.raw.len() + 2,
        m.raw
    );
    assert!(m.tags.contains_key("+draft/react"), "{}", m.raw);
    let order = ["account", "+draft/reply", "reviewcommit.com/trust", "time"];
    let had: Vec<&str> = order
        .into_iter()
        .filter(|key| ordinary.tags.contains_key(*key))
        .collect();
    let kept: Vec<&str> = had
        .iter()
        .copied()
        .filter(|key| m.tags.contains_key(*key))
        .collect();
    assert!(
        had.ends_with(&kept),
        "optional tags left {had:?}, not a suffix with {kept:?}: {}",
        m.raw
    );
}

/// The caps Goguma asks for, each in a `CAP REQ` of its own, whether
/// offered or not (goguma 5aa7baa5 `lib/client.dart:100-132`).
const GOGUMA_CAPS: [&str; 24] = [
    "away-notify",
    "batch",
    "echo-message",
    "extended-join",
    "extended-monitor",
    "labeled-response",
    "message-tags",
    "multi-prefix",
    "sasl",
    "server-time",
    "setname",
    "draft/chathistory",
    "draft/event-playback",
    "draft/extended-monitor",
    "draft/pre-away",
    "draft/message-redaction",
    "draft/metadata-2",
    "draft/read-marker",
    "soju.im/bouncer-networks",
    "soju.im/bouncer-networks-notify",
    "soju.im/no-implicit-names",
    "soju.im/webpush",
    "soju.im/account-required",
    "account-tag",
];

/// Registers the way Goguma does (goguma 5aa7baa5 `lib/client.dart:505-556`):
/// `CAP LS 302`, NICK and USER, one `CAP REQ` per cap, SASL PLAIN with
/// the nick as the user name, `CAP END`, all sent at once; then waits
/// for 422. Returns the connection and the lines of the burst.
async fn goguma(daemon: &Running, nick: &str) -> (Irc, Vec<Msg>) {
    use base64::Engine as _;
    let mut irc = Irc::connect(daemon.irc.unwrap()).await;
    let mut burst = String::from("CAP LS 302\r\n");
    burst.push_str(&format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n"));
    for cap in GOGUMA_CAPS {
        burst.push_str(&format!("CAP REQ {cap}\r\n"));
    }
    let plain = format!("\0{nick}\0{}", daemon.token().trim());
    let plain = base64::engine::general_purpose::STANDARD.encode(plain);
    burst.push_str(&format!(
        "AUTHENTICATE PLAIN\r\nAUTHENTICATE {plain}\r\nCAP END\r\n"
    ));
    irc.send_raw(burst.as_bytes()).await;
    let first = irc.seen.len();
    irc.until_command("422").await;
    let burst = irc.seen[first..].to_vec();
    (irc, burst)
}

/// Reads up to the end of the next batch of `kind`: its opening line and
/// the lines in it, each checked to name the batch.
async fn batch(irc: &mut Irc, kind: &str) -> (Msg, Vec<Msg>) {
    let open = irc
        .until(&format!("a {kind} batch"), |m| {
            m.command == "BATCH" && m.params.get(1).map(String::as_str) == Some(kind)
        })
        .await;
    let id = open.params[0].strip_prefix('+').unwrap().to_owned();
    let mut inside = Vec::new();
    loop {
        let m = irc.line().await;
        if m.command == "BATCH" && m.params[0] == format!("-{id}") {
            return (open, inside);
        }
        assert_eq!(m.tags.get("batch"), Some(&id), "{}", m.raw);
        inside.push(m);
    }
}

/// The text of each PRIVMSG of `lines`.
fn texts(lines: &[Msg]) -> Vec<String> {
    lines
        .iter()
        .filter(|m| m.command == "PRIVMSG")
        .map(|m| m.text().to_owned())
        .collect()
}

/// The one-to-one rooms of `daemon`'s store.
fn direct_rooms(daemon: &Running) -> Vec<mimid_agent_store::record::Room> {
    daemon
        .store
        .state()
        .rooms()
        .values()
        .filter(|r| r.direct)
        .cloned()
        .collect()
}

/// Oracles: client-survey.md §10 S2 (a query is the one-to-one room with
/// that user, made by `Store::open_direct`, one per pair: room-policy-04
/// §5 "Only a single fixed-membership room can exist for any unique set
/// of participants"); RFC 2812 §3.3.1 (a private message's target is the
/// recipient's nick); IRCv3 echo-message (the echo is the same line);
/// bead mimid-2vcw option B (PART of a query hides it, the room and the
/// devices stay, the next message brings it back).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_queries_are_one_to_one_rooms() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut a = register(&alice, &CAPS).await;
    let mut b = register(&bob, &CAPS).await;

    // alice writes to bob's nick: a one-to-one room opens, and bob's
    // daemon joins it (invites = "any"). No channel appears.
    // bob has no nick at alice's yet: `user@domain` names him (§7.15).
    a.send("PRIVMSG bob@a.example :hello in private é").await;
    let echo = privmsg_from(&mut a, ALICE_MASK).await;
    assert_eq!(echo.params, [BOB_NICK, "hello in private é"]);
    let got = privmsg_from(&mut b, ALICE_MASK).await;
    assert_eq!(got.params, [BOB_NICK, "hello in private é"]);
    assert_eq!(got.tags["msgid"], echo.tags["msgid"]);
    for irc in [&a, &b] {
        assert!(
            !irc.seen.iter().any(|m| m.command == "JOIN"),
            "a query is no channel: {:#?}",
            irc.seen
        );
    }

    // bob answers to alice's nick, into the same room.
    b.send(&format!("PRIVMSG {ALICE_NICK} :hi alice")).await;
    let got = privmsg_from(&mut a, BOB_MASK).await;
    assert_eq!(got.params, [ALICE_NICK, "hi alice"]);
    let echo = privmsg_from(&mut b, BOB_MASK).await;
    assert_eq!(echo.params, [ALICE_NICK, "hi alice"]);
    a.send(&format!("PRIVMSG {BOB_NICK} :\x01ACTION nods\x01"))
        .await;
    let action = privmsg_from(&mut b, ALICE_MASK).await;
    assert_eq!(action.params, [BOB_NICK, "\x01ACTION nods\x01"]);
    assert_eq!(direct_rooms(&alice).len(), 1);
    assert_eq!(direct_rooms(&bob).len(), 1);

    // WHO of the peer's nick is one 352 then 315, as Goguma counts them.
    b.send(&format!("WHO {ALICE_NICK}")).await;
    let who = b.sync().await;
    let codes: Vec<&str> = who.iter().map(|m| m.command.as_str()).collect();
    assert_eq!(codes, ["352", "315"], "{who:#?}");

    // bob closes the query: it is hidden in his store, not left.
    b.send(&format!("PART {ALICE_NICK}")).await;
    let notice = b.until_command("NOTICE").await;
    assert!(notice.text().contains("closed"), "{}", notice.raw);
    let room = direct_rooms(&bob).remove(0);
    assert!(room.ext["irc"]["hiddenAt"].as_u64().is_some(), "{room:?}");
    assert_eq!(room.status, mimid_agent_store::record::RoomStatus::Active);
    // alice's next message reaches him as before.
    a.send(&format!("PRIVMSG {BOB_NICK} :still there?")).await;
    let got = privmsg_from(&mut b, ALICE_MASK).await;
    assert_eq!(got.params, [BOB_NICK, "still there?"]);

    // A nick never given, and PRIVMSG to oneself.
    a.send("PRIVMSG nobody-x :hi").await;
    let answers = a.sync().await;
    assert!(answers.iter().any(|m| m.command == "401"), "{answers:#?}");
    a.send(&format!("PRIVMSG {ALICE_NICK} :me")).await;
    let answers = a.sync().await;
    assert!(answers.iter().any(|m| m.command == "404"), "{answers:#?}");

    alice.stop().await;
    bob.stop().await;
}

/// Oracles: client-survey.md §10 S2 with §7.5 (consent and invites for a
/// query follow the existing rules: a pending invite waits, JOIN accepts
/// it); docs/irc-lessons.md "Answer a JOIN under the name it asked for"
/// (the JOIN of the invite's name is answered with JOIN and PART, since
/// the room is a query).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_query_from_a_stranger_waits_as_an_invite() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "from-allowed"))).await;
    let mut a = register(&alice, &CAPS).await;
    let mut b = register(&bob, &CAPS).await;

    a.send(&format!("PRIVMSG {BOB} :may I?")).await;
    privmsg_from(&mut a, ALICE_MASK).await;
    let invite = b.until_command("INVITE").await;
    assert_eq!(invite.source, ALICE_MASK, "{}", invite.raw);
    let name = invite.params[1].clone();
    b.send(&format!("JOIN {name}")).await;
    let join = b.until("the JOIN answer", |m| m.command == "JOIN").await;
    assert_eq!(
        (join.source.as_str(), &join.params[..]),
        (BOB_MASK, &[name.clone()][..])
    );
    let part = b.until_command("PART").await;
    assert_eq!(part.params[0], name);
    assert!(part.text().contains(ALICE_NICK), "{}", part.raw);
    // The message that opened the room comes once it is joined.
    let got = privmsg_from(&mut b, ALICE_MASK).await;
    assert_eq!(got.params, [BOB_NICK, "may I?"]);
    a.send(&format!("PRIVMSG {BOB_NICK} :welcome")).await;
    let got = privmsg_from(&mut b, ALICE_MASK).await;
    assert_eq!(got.params, [BOB_NICK, "welcome"]);
    assert!(
        !b.seen
            .iter()
            .any(|m| m.command == "JOIN" && m.params[0] != name),
        "{:#?}",
        b.seen
    );

    alice.stop().await;
    bob.stop().await;
}

/// bob on b.example's nick and hostmask (§7.3: the label is `b`).
const BOB_B_NICK: &str = "bob-b-2ugo";
const BOB_B_MASK: &str = "bob-b-2ugo!bob@b.example";

/// Oracles: as [`private_queries_are_one_to_one_rooms`] and
/// [`chathistory_pages_channels_and_queries`], across two providers
/// (alice on a.example, bob on b.example; tests/common `two_providers`):
/// the room is hosted on the opener's provider and the other joins it
/// through theirs; each side's history holds both lines.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_queries_across_two_providers() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&with_irc(config(&a, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&b, BOB_B, dir.path(), "any"))).await;
    let mut ai = register(&alice, &CAPS).await;
    let mut bi = register(&bob, &CAPS).await;

    ai.send("PRIVMSG bob@b.example :across é").await;
    let echo = privmsg_from(&mut ai, ALICE_MASK).await;
    assert_eq!(echo.params, [BOB_B_NICK, "across é"]);
    let got = privmsg_from(&mut bi, ALICE_MASK).await;
    assert_eq!(got.params, [BOB_B_NICK, "across é"]);
    bi.send(&format!("PRIVMSG {ALICE_NICK} :back")).await;
    let got = privmsg_from(&mut ai, BOB_B_MASK).await;
    assert_eq!(got.params, [ALICE_NICK, "back"]);
    // bob's daemon records "back" only when his provider answers the
    // send, and the hub may hand it to alice first; its echo to bob is
    // shown from the record, so it is what says bob's history has it.
    let echo_back = privmsg_from(&mut bi, BOB_B_MASK).await;
    assert_eq!(echo_back.params, [ALICE_NICK, "back"]);
    assert_eq!(direct_rooms(&alice).len(), 1);
    assert_eq!(direct_rooms(&bob).len(), 1);
    assert!(direct_rooms(&alice)[0].uri.starts_with("mimi://a.example/"));
    for irc in [&ai, &bi] {
        assert!(
            !irc.seen.iter().any(|m| m.command == "JOIN"),
            "{:#?}",
            irc.seen
        );
    }

    // chathistory of the query on either side.
    let history = ["message-tags", "server-time", "batch", "draft/chathistory"];
    for (daemon, peer) in [(&bob, ALICE_NICK), (&alice, BOB_B_NICK)] {
        let mut irc = register(daemon, &history).await;
        irc.send(&format!("CHATHISTORY LATEST {peer} * 10")).await;
        let (open, lines) = batch(&mut irc, "chathistory").await;
        assert_eq!(open.params[2], peer);
        assert_eq!(texts(&lines), ["across é", "back"]);
        let far = "timestamp=2100-01-01T00:00:00.000Z";
        irc.send(&format!(
            "CHATHISTORY TARGETS timestamp=2000-01-01T00:00:00.000Z {far} 10"
        ))
        .await;
        let (_, lines) = batch(&mut irc, "draft/chathistory-targets").await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].params[1], peer);
    }
    // alice takes her first line back; bob, without the capability, is
    // told so in the query.
    let mut redacting = register(&alice, &["message-tags", "draft/message-redaction"]).await;
    redacting
        .send(&format!("REDACT {BOB_B_NICK} {}", echo.tags["msgid"]))
        .await;
    let redact = redacting.until_command("REDACT").await;
    assert_eq!(redact.params, [BOB_B_NICK, echo.tags["msgid"].as_str()]);
    let told = bi
        .until("the fallback", |m| {
            m.command == "NOTICE" && m.params[0] == BOB_B_NICK
        })
        .await;
    assert_eq!(told.text(), format!("{ALICE_NICK} retracted a message"));
    // The read marker of the query, local to each side.
    let mut marked = register(&bob, &["server-time", "draft/read-marker"]).await;
    let back = echo_back.tags["time"].clone();
    marked
        .send(&format!("MARKREAD {ALICE_NICK} timestamp={back}"))
        .await;
    let got = marked.until_command("MARKREAD").await;
    assert_eq!(got.params, [ALICE_NICK, &format!("timestamp={back}")]);
    let mut other = register(&alice, &["server-time", "draft/read-marker"]).await;
    other.send(&format!("MARKREAD {BOB_B_NICK}")).await;
    assert_eq!(
        other.until_command("MARKREAD").await.params,
        [BOB_B_NICK, "*"]
    );

    alice.stop().await;
    bob.stop().await;
}

/// alice hosts #h, bob joins it, and they write `n` lines there and `n`
/// to each other; bob's IRC connection reads them all.
async fn history_scene(alice: &Running, bob: &Running, n: usize) -> (Irc, Irc) {
    let mut a = register(alice, &CAPS).await;
    let mut b = register(bob, &CAPS).await;
    a.send("JOIN #h").await;
    a.until_command("366").await;
    a.send(&format!("INVITE {BOB} #h")).await;
    b.until("the JOIN of #h", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;
    b.until_command("366").await;
    for i in 0..n {
        a.send(&format!("PRIVMSG #h :channel {i}")).await;
        privmsg_from(&mut b, ALICE_MASK).await;
    }
    a.send("PRIVMSG bob@a.example :dm 0").await;
    privmsg_from(&mut b, ALICE_MASK).await;
    for i in 1..n {
        a.send(&format!("PRIVMSG {BOB_NICK} :dm {i}")).await;
        privmsg_from(&mut b, ALICE_MASK).await;
    }
    (a, b)
}

/// The key of the room of `daemon`'s message with body `body`, once it
/// is recorded.
fn room_of_body(daemon: &Running, body: &str) -> Option<String> {
    daemon
        .store
        .state()
        .messages()
        .values()
        .find(|m| m.body == body)
        .map(|m| m.room.clone())
}

/// The URI of `daemon`'s room `key`.
fn room_uri(daemon: &Running, key: &str) -> String {
    daemon.store.state().rooms()[key].uri.clone()
}

/// Bead mimid-7n7n.22, regression. Oracles: decision mimid-1wgh.89
/// reading 5 (a hub refuses a second one-to-one room for a pair only
/// among the rooms it hosts, so two opens on two providers make two);
/// RFC 2812 §3.3.1 (a private message's target is a nick, a channel's
/// message its channel); the records of each daemon's store, which say
/// which room a line was written in.
///
/// alice (a.example) opens a query with bob (b.example), who takes
/// invites from allowed users only, so alice's room waits at bob's as an
/// invite while bob opens one of his own, hosted on b.example. alice's
/// daemon joins bob's; bob then accepts alice's. Each now holds two
/// one-to-one rooms with the other. The query with the nick is the
/// first room each recorded; the other is a channel named after the
/// nick. Lines from each room arrive under its own target, and a line
/// sent to each target is written in that room.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_one_to_one_rooms_with_one_peer_have_two_targets() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&with_irc(config(&a, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&b, BOB_B, dir.path(), "from-allowed"))).await;
    let mut ai = register(&alice, &CAPS).await;
    let mut bi = register(&bob, &CAPS).await;

    // alice's room, hosted on a.example: an invite at bob's.
    ai.send("PRIVMSG bob@b.example :in alice's room").await;
    let echo = privmsg_from(&mut ai, ALICE_MASK).await;
    assert_eq!(echo.params, [BOB_B_NICK, "in alice's room"]);
    let invite = bi.until_command("INVITE").await;
    let invited = invite.params[1].clone();

    // bob's own room, hosted on b.example; alice's daemon joins it.
    bi.send("PRIVMSG alice@a.example :in bob's room").await;
    let echo = privmsg_from(&mut bi, BOB_B_MASK).await;
    assert_eq!(echo.params, [ALICE_NICK, "in bob's room"]);
    let second_a = format!("#{BOB_B_NICK}");
    let got = privmsg_from(&mut ai, BOB_B_MASK).await;
    assert_eq!(
        got.params,
        [second_a.as_str(), "in bob's room"],
        "the second room is not the query: {:#?}",
        ai.seen
    );
    let notice = ai
        .seen
        .iter()
        .find(|m| m.command == "NOTICE" && m.params[0] == second_a)
        .unwrap_or_else(|| panic!("no NOTICE in {second_a}: {:#?}", ai.seen));
    assert!(notice.text().contains("b.example"), "{}", notice.raw);
    assert!(notice.text().contains("a.example"), "{}", notice.raw);

    // bob accepts alice's room under the name its invite showed: it is
    // his second room with alice, so a channel under that name.
    bi.send(&format!("JOIN {invited}")).await;
    let got = privmsg_from(&mut bi, ALICE_MASK).await;
    assert_eq!(got.params, [invited.as_str(), "in alice's room"]);
    assert_eq!(direct_rooms(&alice).len(), 2);
    assert_eq!(direct_rooms(&bob).len(), 2);

    // Each target is its own room, both ways.
    ai.send(&format!("PRIVMSG {BOB_B_NICK} :to the query"))
        .await;
    let got = privmsg_from(&mut bi, ALICE_MASK).await;
    assert_eq!(got.params, [invited.as_str(), "to the query"]);
    ai.send(&format!("PRIVMSG {second_a} :to the channel"))
        .await;
    let got = privmsg_from(&mut bi, ALICE_MASK).await;
    assert_eq!(got.params, [BOB_B_NICK, "to the channel"]);
    bi.send(&format!("PRIVMSG {invited} :bob in alice's room"))
        .await;
    let got = privmsg_from(&mut ai, BOB_B_MASK).await;
    assert_eq!(got.params, [ALICE_NICK, "bob in alice's room"]);
    bi.send(&format!("PRIVMSG {ALICE_NICK} :bob in his room"))
        .await;
    let got = privmsg_from(&mut ai, BOB_B_MASK).await;
    assert_eq!(got.params, [second_a.as_str(), "bob in his room"]);

    // The records agree: each line is in the room its target names.
    for (daemon, body, hub) in [
        (&alice, "in alice's room", "mimi://a.example/"),
        (&alice, "to the query", "mimi://a.example/"),
        (&alice, "bob in alice's room", "mimi://a.example/"),
        (&alice, "in bob's room", "mimi://b.example/"),
        (&alice, "to the channel", "mimi://b.example/"),
        (&alice, "bob in his room", "mimi://b.example/"),
        (&bob, "to the query", "mimi://a.example/"),
        (&bob, "to the channel", "mimi://b.example/"),
    ] {
        let key = room_of_body(daemon, body).unwrap_or_else(|| panic!("{body} not recorded"));
        assert!(room_uri(daemon, &key).starts_with(hub), "{body}");
    }

    alice.stop().await;
    bob.stop().await;
}

/// Oracles: IRCv3 `chathistory` (draft), written out by hand: ISUPPORT
/// `CHATHISTORY` and `MSGREFTYPES`; a `chathistory` batch naming the
/// target for BEFORE, AFTER, LATEST, AROUND and BETWEEN, ascending, every
/// line with `batch`, `msgid` and `time`, `draft/chathistory-end` when no
/// more; timestamps and msgids excluding the reference; a
/// `draft/chathistory-targets` batch of `CHATHISTORY TARGETS <name>
/// <time>`; `FAIL CHATHISTORY INVALID_TARGET` and `INVALID_PARAMS`. A
/// query's lines are the private messages as they were relayed
/// (RFC 2812 §3.3.1). Bead mimid-2vcw option B for a closed query.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chathistory_pages_channels_and_queries() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (_a, b) = history_scene(&alice, &bob, 6).await;
    let live: Vec<Msg> = b
        .seen
        .iter()
        .filter(|m| m.command == "PRIVMSG")
        .cloned()
        .collect();
    drop(b);

    let mut b = register(
        &bob,
        &["message-tags", "server-time", "batch", "draft/chathistory"],
    )
    .await;
    let isupport: Vec<String> = b
        .seen
        .iter()
        .filter(|m| m.command == "005")
        .flat_map(|m| m.params.clone())
        .collect();
    assert!(
        isupport.contains(&"CHATHISTORY=1000".to_owned()),
        "{isupport:?}"
    );
    assert!(isupport.contains(&"MSGREFTYPES=timestamp,msgid".to_owned()));

    // LATEST *: the newest, oldest first, as relayed live.
    b.send("CHATHISTORY LATEST #h * 3").await;
    let (open, lines) = batch(&mut b, "chathistory").await;
    assert_eq!(open.params[2], "#h");
    assert!(
        !open.tags.contains_key("draft/chathistory-end"),
        "{}",
        open.raw
    );
    assert_eq!(texts(&lines), ["channel 3", "channel 4", "channel 5"]);
    let channel: Vec<&Msg> = live.iter().filter(|m| m.params[0] == "#h").collect();
    for (got, was) in lines.iter().zip(&channel[3..]) {
        assert_eq!(got.source, ALICE_MASK);
        assert_eq!(got.params, was.params);
        assert_eq!(got.tags["msgid"], was.tags["msgid"]);
        assert_eq!(got.tags["time"], was.tags["time"]);
    }
    // BEFORE the oldest of those by msgid: the rest, and the end.
    let oldest = lines[0].tags["msgid"].clone();
    b.send(&format!("CHATHISTORY BEFORE #h msgid={oldest} 100"))
        .await;
    let (open, lines) = batch(&mut b, "chathistory").await;
    assert!(
        open.tags.contains_key("draft/chathistory-end"),
        "{}",
        open.raw
    );
    assert_eq!(texts(&lines), ["channel 0", "channel 1", "channel 2"]);
    // AFTER by msgid and by timestamp; a timestamp excludes its own
    // millisecond.
    b.send(&format!("CHATHISTORY AFTER #h msgid={oldest} 2"))
        .await;
    let (_, lines) = batch(&mut b, "chathistory").await;
    assert_eq!(texts(&lines), ["channel 4", "channel 5"]);
    let t1 = channel[1].tags["time"].clone();
    b.send(&format!("CHATHISTORY AFTER #h timestamp={t1} 1"))
        .await;
    let (_, lines) = batch(&mut b, "chathistory").await;
    assert!(lines[0].tags["time"] > t1, "{lines:#?}");
    // AROUND a msgid: it and its neighbours.
    b.send(&format!("CHATHISTORY AROUND #h msgid={oldest} 3"))
        .await;
    let (_, lines) = batch(&mut b, "chathistory").await;
    assert_eq!(texts(&lines), ["channel 2", "channel 3", "channel 4"]);
    // BETWEEN, both ways, bounds excluded; always ascending.
    let (m0, m5) = (&channel[0].tags["msgid"], &channel[5].tags["msgid"]);
    b.send(&format!("CHATHISTORY BETWEEN #h msgid={m0} msgid={m5} 100"))
        .await;
    let (_, lines) = batch(&mut b, "chathistory").await;
    assert_eq!(
        texts(&lines),
        ["channel 1", "channel 2", "channel 3", "channel 4"]
    );
    b.send(&format!("CHATHISTORY BETWEEN #h msgid={m5} msgid={m0} 2"))
        .await;
    let (_, lines) = batch(&mut b, "chathistory").await;
    assert_eq!(texts(&lines), ["channel 3", "channel 4"]);

    // The query, by nick: both sides' lines as private messages.
    b.send(&format!("PRIVMSG {ALICE_NICK} :dm reply")).await;
    b.sync().await;
    b.send(&format!("CHATHISTORY LATEST {ALICE_NICK} * 100"))
        .await;
    let (open, lines) = batch(&mut b, "chathistory").await;
    assert_eq!(open.params[2], ALICE_NICK);
    assert_eq!(
        texts(&lines),
        ["dm 0", "dm 1", "dm 2", "dm 3", "dm 4", "dm 5", "dm reply"]
    );
    assert_eq!(
        (lines[0].source.as_str(), lines[0].params[0].as_str()),
        (ALICE_MASK, BOB_NICK)
    );
    let last = lines.last().unwrap();
    assert_eq!(
        (last.source.as_str(), last.params[0].as_str()),
        (BOB_MASK, ALICE_NICK)
    );

    // TARGETS: the channel and the query, oldest latest message first.
    let far = "timestamp=2100-01-01T00:00:00.000Z";
    b.send(&format!(
        "CHATHISTORY TARGETS timestamp=2000-01-01T00:00:00.000Z {far} 10"
    ))
    .await;
    let (_, lines) = batch(&mut b, "draft/chathistory-targets").await;
    let names: Vec<&str> = lines.iter().map(|m| m.params[1].as_str()).collect();
    assert_eq!(names, ["#h", ALICE_NICK]);
    assert!(
        lines
            .iter()
            .all(|m| m.command == "CHATHISTORY" && m.params[0] == "TARGETS")
    );
    assert_eq!(lines[1].params[2], last.tags["time"]);
    // A closed query is left out until its next message.
    b.send(&format!("PART {ALICE_NICK}")).await;
    b.until_command("NOTICE").await;
    b.send(&format!(
        "CHATHISTORY TARGETS timestamp=2000-01-01T00:00:00.000Z {far} 10"
    ))
    .await;
    let (_, lines) = batch(&mut b, "draft/chathistory-targets").await;
    let names: Vec<&str> = lines.iter().map(|m| m.params[1].as_str()).collect();
    assert_eq!(names, ["#h"]);

    // Errors.
    b.send("CHATHISTORY LATEST #nowhere * 10").await;
    let fail = b.until_command("FAIL").await;
    assert_eq!(
        fail.params[..3],
        ["CHATHISTORY", "INVALID_TARGET", "LATEST"]
    );
    b.send("CHATHISTORY BEFORE #h timestamp=yesterday 10").await;
    let fail = b.until_command("FAIL").await;
    assert_eq!(fail.params[..2], ["CHATHISTORY", "INVALID_PARAMS"]);
    b.send("CHATHISTORY LATEST #h * 0").await;
    let fail = b.until_command("FAIL").await;
    assert_eq!(fail.params[..2], ["CHATHISTORY", "INVALID_PARAMS"]);
    b.send("CHATHISTORY FOO #h").await;
    let fail = b.until_command("FAIL").await;
    assert_eq!(fail.params[..3], ["CHATHISTORY", "INVALID_PARAMS", "FOO"]);

    alice.stop().await;
    bob.stop().await;
}

/// Oracle: IRCv3 message-tags' 512-octet line and the rule that a
/// TAGMSG's parameter is a target, not text (bead mimid-hehk.172); the
/// store's reaction record and the lines the front end sends. A peer
/// with an 83-octet URI of `;` in its local part (an account tag of
/// 147 escaped octets) and one with a 64-octet user part each react with 64
/// `\x01`, which `one_line_data` shows as 192 octets of U+2401, to a
/// channel at CHANNELLEN. Live and in CHATHISTORY the target stays the
/// channel and the account tag, the first optional tag, is left off;
/// `batch` is never one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reaction_tagmsgs_never_cut_their_target_live_or_in_history() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, LONG_ACCOUNT, LONG_MASK]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let long_account =
        Running::start(&with_irc(config(&server, LONG_ACCOUNT, dir.path(), "any"))).await;
    let long_mask = Running::start(&with_irc(config(&server, LONG_MASK, dir.path(), "any"))).await;
    let caps = [
        "message-tags",
        "server-time",
        "account-tag",
        "echo-message",
        "batch",
        "draft/chathistory",
        "draft/event-playback",
    ];
    let mut a = register(&alice, &caps).await;
    let mut la = register(&long_account, &["message-tags"]).await;
    let mut lm = register(&long_mask, &["message-tags"]).await;

    a.send(&format!("JOIN {LONG_CHANNEL}")).await;
    a.until_command("366").await;
    for (uri, irc) in [(LONG_ACCOUNT, &mut la), (LONG_MASK, &mut lm)] {
        a.send(&format!("INVITE {uri} {LONG_CHANNEL}")).await;
        a.until_command("341").await;
        let join = irc
            .until("the invited user's JOIN", |m| m.command == "JOIN")
            .await;
        assert_eq!(join.params, [LONG_CHANNEL], "{}", join.raw);
        let mask = join.source.clone();
        irc.until_command("366").await;
        a.until("the invited user's JOIN", |m| {
            m.command == "JOIN" && m.source == mask
        })
        .await;
    }
    let la_mask = la
        .seen
        .iter()
        .find(|m| m.command == "JOIN")
        .map(|m| m.source.clone())
        .expect("the JOIN");
    let lm_mask = lm
        .seen
        .iter()
        .find(|m| m.command == "JOIN")
        .map(|m| m.source.clone())
        .expect("the JOIN");

    // An ordinary reaction first: its tags are the ones a line that
    // fits keeps, and the baseline for what the long ones shed.
    a.send(&format!("PRIVMSG {LONG_CHANNEL} :ordinary")).await;
    let echo = a
        .until("the echo", |m| {
            m.command == "PRIVMSG" && m.text() == "ordinary"
        })
        .await;
    let ordinary_msgid = echo.tags["msgid"].clone();
    for irc in [&mut la, &mut lm] {
        irc.until("the ordinary message", |m| {
            m.command == "PRIVMSG" && m.text() == "ordinary"
        })
        .await;
    }
    let ordinary = |reacted: &str| {
        format!("@+draft/react={reacted};+draft/reply={ordinary_msgid} TAGMSG {LONG_CHANNEL}")
    };
    la.send(&ordinary("👍")).await;
    let ordinary_la = reaction_from(&mut a, &la_mask, "👍").await;
    assert_reaction_whole(&ordinary_la, &ordinary_la, LONG_CHANNEL);
    assert!(
        ordinary_la.tags.contains_key("account"),
        "{}",
        ordinary_la.raw
    );
    assert!(
        ordinary_la.tags.contains_key("+draft/reply"),
        "{}",
        ordinary_la.raw
    );
    lm.send(&ordinary("👍")).await;
    let ordinary_lm = reaction_from(&mut a, &lm_mask, "👍").await;
    assert_reaction_whole(&ordinary_lm, &ordinary_lm, LONG_CHANNEL);
    assert!(
        ordinary_lm.tags.contains_key("account"),
        "{}",
        ordinary_lm.raw
    );

    // The worst case: 64 `\x01`, shown as 192 octets, to the longest
    // channel, from the longest mask.
    a.send(&format!("PRIVMSG {LONG_CHANNEL} :worst")).await;
    let echo = a
        .until("the echo", |m| {
            m.command == "PRIVMSG" && m.text() == "worst"
        })
        .await;
    let worst_msgid = echo.tags["msgid"].clone();
    for irc in [&mut la, &mut lm] {
        irc.until("the worst-case message", |m| {
            m.command == "PRIVMSG" && m.text() == "worst"
        })
        .await;
    }
    let reaction = "\u{1}".repeat(64);
    let shown = "\u{2401}".repeat(64);
    for (irc, mask) in [(&mut la, &la_mask), (&mut lm, &lm_mask)] {
        irc.send(&format!(
            "@+draft/react={reaction};+draft/reply={worst_msgid} TAGMSG {LONG_CHANNEL}"
        ))
        .await;
        let got = reaction_from(&mut a, mask, &shown).await;
        let ordinary = if *mask == la_mask {
            &ordinary_la
        } else {
            &ordinary_lm
        };
        assert_reaction_whole(&got, ordinary, LONG_CHANNEL);
        assert!(
            !got.tags.contains_key("account"),
            "account first: {}",
            got.raw
        );
        assert_eq!(
            got.tags.len(),
            ordinary.tags.len() - 1,
            "only account is left off: {}",
            got.raw
        );
        for key in ordinary.tags.keys().filter(|key| *key != "account") {
            assert!(
                got.tags.contains_key(key),
                "{key} is shed out of order: {}",
                got.raw
            );
        }
    }

    // CHATHISTORY plays the same reactions back, with `batch`, which is
    // never shed.
    a.send(&format!("CHATHISTORY LATEST {LONG_CHANNEL} * 10"))
        .await;
    let (_, lines) = batch(&mut a, "chathistory").await;
    let tagmsgs: Vec<&Msg> = lines.iter().filter(|m| m.command == "TAGMSG").collect();
    assert_eq!(tagmsgs.len(), 4, "{lines:#?}");
    for got in tagmsgs {
        assert!(got.tags.contains_key("batch"), "{}", got.raw);
        let ordinary = if got.source == la_mask {
            &ordinary_la
        } else {
            assert_eq!(got.source, lm_mask, "{}", got.raw);
            &ordinary_lm
        };
        if got.tags["+draft/react"] == "👍" {
            // An ordinary line is byte for byte what it was: every tag
            // it had live, and only `batch` besides.
            assert_eq!(
                got.tags.len(),
                ordinary.tags.len() + 1,
                "only batch is added: {}",
                got.raw
            );
            for (key, value) in &ordinary.tags {
                assert_eq!(got.tags.get(key), Some(value), "{}", got.raw);
            }
            assert_reaction_whole(got, ordinary, LONG_CHANNEL);
        } else {
            assert_eq!(got.tags["+draft/react"], shown, "{}", got.raw);
            assert_reaction_whole(got, ordinary, LONG_CHANNEL);
            assert!(
                !got.tags.contains_key("account"),
                "account first: {}",
                got.raw
            );
            assert_eq!(
                got.tags.len(),
                ordinary.tags.len(),
                "account shed, batch added: {}",
                got.raw
            );
            for key in ordinary.tags.keys().filter(|key| *key != "account") {
                assert!(
                    got.tags.contains_key(key),
                    "{key} is shed out of order: {}",
                    got.raw
                );
            }
        }
    }

    alice.stop().await;
    long_account.stop().await;
    long_mask.stop().await;
}

/// mimid-agent-irc's `MAX_MESSAGE_LINES`, private to that crate.
const MAX_MESSAGE_LINES: usize = 100;

/// A received message of more lines than an IRC window should hold is
/// shown as `MAX_MESSAGE_LINES` lines and a NOTICE from the server
/// saying how much was left out, live and again through CHATHISTORY
/// (bead mimid-hehk.104). Oracle: the bead's bound, and the octets left
/// out counted here by hand: 8000 lines of `a`, line breaks not counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_of_many_lines_is_cut_short_live_and_in_history() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (_a, mut b) = history_scene(&alice, &bob, 1).await;
    let room = room_of_body(&alice, "channel 0").unwrap();
    // 16000 octets, under mimid's own MAX_TEXT_LEN, so alice's agent
    // sends it; a modified peer could send 4 MiB.
    let many = "a\n".repeat(8000);
    for text in [many.as_str(), "after"] {
        alice
            .store
            .send(alice.store.new_key(), &room, text, &[])
            .await
            .unwrap();
    }
    let notice = format!(
        "the rest of this message is too long to show here ({} octets)",
        8000 - MAX_MESSAGE_LINES
    );
    let check = |lines: &[Msg]| {
        assert_eq!(lines.len(), MAX_MESSAGE_LINES + 2, "{} lines", lines.len());
        assert!(
            lines[..MAX_MESSAGE_LINES]
                .iter()
                .all(|m| m.source == ALICE_MASK && m.text() == "a")
        );
        let cut = &lines[MAX_MESSAGE_LINES];
        assert_eq!(
            (cut.command.as_str(), cut.text()),
            ("NOTICE", notice.as_str()),
            "{}",
            cut.raw
        );
        assert_eq!(lines[MAX_MESSAGE_LINES + 1].text(), "after");
    };

    // Live: everything to #h up to alice's next message.
    let mut live = Vec::new();
    loop {
        let m = b.line().await;
        if m.params.first().map(String::as_str) != Some("#h") {
            continue;
        }
        let last = m.source == ALICE_MASK && m.text() == "after";
        live.push(m);
        if last {
            break;
        }
    }
    check(&live);
    drop(b);

    let mut b = register(
        &bob,
        &["message-tags", "server-time", "batch", "draft/chathistory"],
    )
    .await;
    b.send("CHATHISTORY LATEST #h * 2").await;
    let (_, lines) = batch(&mut b, "chathistory").await;
    check(&lines);

    alice.stop().await;
    bob.stop().await;
}

/// A DCC whose leading delimiter falls at a CHATHISTORY length split is
/// inert there too: history renders through the same `text_lines` as a
/// live message (bead mimid-hehk.142; decision mimid-1wgh.169).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chathistory_makes_a_dcc_at_a_length_split_inert() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (_a, b) = history_scene(&alice, &bob, 1).await;
    drop(b);
    let room = room_of_body(&alice, "channel 0").expect("the channel's room");
    let mut b = register(
        &bob,
        &["message-tags", "server-time", "batch", "draft/chathistory"],
    )
    .await;

    // The room CHATHISTORY leaves for text: a probe through the same
    // path, since the batch tag is on every history line and not on a
    // live one.
    let probe = "p".repeat(2_000);
    alice
        .store
        .send(alice.store.new_key(), &room, &probe, &[])
        .await
        .unwrap();
    common::until_store("the probe at bob", &bob.store, |s| {
        s.state()
            .messages()
            .values()
            .any(|m| m.body == probe.as_str())
    })
    .await;
    b.send("CHATHISTORY LATEST #h * 1").await;
    let (_, lines) = batch(&mut b, "chathistory").await;
    let probe_pieces: Vec<&str> = lines
        .iter()
        .filter(|m| m.command == "PRIVMSG" && m.source == ALICE_MASK)
        .map(Msg::text)
        .filter(|text| text.bytes().all(|byte| byte == b'p'))
        .collect();
    assert!(probe_pieces.len() > 1, "{lines:#?}");
    let piece_room = probe_pieces[0].len();
    assert!(
        probe_pieces.iter().all(|piece| piece.len() <= piece_room),
        "{probe_pieces:?}"
    );

    for padding in [1, 2] {
        let body = format!(
            "{}\u{1}DCC SEND name 2130706433 9999\u{1}{}",
            "p".repeat(piece_room * padding),
            "q".repeat(piece_room)
        );
        alice
            .store
            .send(alice.store.new_key(), &room, &body, &[])
            .await
            .unwrap();
        common::until_store("the padded offer at bob", &bob.store, |s| {
            s.state()
                .messages()
                .values()
                .any(|m| m.body == body.as_str())
        })
        .await;
        b.send("CHATHISTORY LATEST #h * 1").await;
        let (_, lines) = batch(&mut b, "chathistory").await;
        let shown: Vec<&Msg> = lines
            .iter()
            .filter(|m| m.command == "PRIVMSG" && m.source == ALICE_MASK)
            .collect();
        assert!(shown.len() > padding, "{shown:#?}");
        for m in &shown {
            assert!(
                !m.text().starts_with("\u{1}DCC"),
                "a live DCC offer: {}",
                m.raw
            );
            assert!(!m.text().contains('\u{1}'), "{}", m.raw);
            assert!(m.raw.len() + 2 <= 512, "{} octets: {}", m.raw.len(), m.raw);
        }
        assert!(
            shown[padding]
                .text()
                .starts_with("\u{2401}DCC SEND name 2130706433 9999\u{2401}"),
            "{}",
            shown[padding].raw
        );
    }

    alice.stop().await;
    bob.stop().await;
}

/// Goguma's reconnect (goguma 5aa7baa5 `lib/client_controller.dart:483-581`,
/// `:1197-1289`): its CAP set and SASL PLAIN, then after 422 `CHATHISTORY
/// TARGETS` between the last message it had and the 422, and `BETWEEN`
/// each target over the same range, which must hold exactly what came
/// while it was away. Oracles: as [`chathistory_pages_channels_and_queries`];
/// Goguma's own conditions (an empty batch for an empty range, each
/// TARGETS line `CHATHISTORY TARGETS <name> <time>`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn goguma_catches_up_after_a_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (mut a, b) = history_scene(&alice, &bob, 2).await;
    let from = b
        .seen
        .iter()
        .rfind(|m| m.command == "PRIVMSG")
        .unwrap()
        .tags["time"]
        .clone();
    drop(b);
    // While bob is away.
    for text in ["while away 1", "while away 2"] {
        a.send(&format!("PRIVMSG #h :{text}")).await;
        a.send(&format!("PRIVMSG {BOB_NICK} :{text} (dm)")).await;
    }
    a.sync().await;
    // The barrier before bob connects: his store holds all four, two
    // in the channel and two as DMs. Settling for a while instead would
    // only say that nothing had arrived yet.
    common::until_store(
        "the away messages to reach bob's store",
        &bob.store,
        |store| {
            store
                .state()
                .messages()
                .values()
                .filter(|m| m.body.starts_with("while away"))
                .count()
                == 4
        },
    )
    .await;

    let (mut g, burst) = goguma(&bob, "bob").await;
    let acked: Vec<String> = burst
        .iter()
        .filter(|m| m.command == "CAP" && m.params[1] == "ACK")
        .map(|m| m.text().to_owned())
        .collect();
    for cap in [
        "batch",
        "draft/chathistory",
        "message-tags",
        "server-time",
        "sasl",
        // Goguma asks for these two in its own CAP REQ lines, so its
        // request list is the test of the answer (§7.40).
        "extended-join",
        "account-tag",
    ] {
        assert!(acked.iter().any(|c| c == cap), "{cap} in {acked:?}");
    }
    let naked: Vec<String> = burst
        .iter()
        .filter(|m| m.command == "CAP" && m.params[1] == "NAK")
        .map(|m| m.text().to_owned())
        .collect();
    for cap in ["away-notify", "labeled-response", "setname"] {
        assert!(naked.iter().any(|c| c == cap), "{cap} in {naked:?}");
        assert!(!acked.iter().any(|c| c == cap), "{cap} in {acked:?}");
    }
    assert!(burst.iter().any(|m| m.command == "903"), "{burst:#?}");
    let to = "timestamp=2100-01-01T00:00:00.000Z";
    g.send(&format!("CHATHISTORY TARGETS timestamp={from} {to} 1000"))
        .await;
    let (_, targets) = batch(&mut g, "draft/chathistory-targets").await;
    let names: Vec<String> = targets.iter().map(|m| m.params[1].clone()).collect();
    assert_eq!(names.len(), 2, "{targets:#?}");
    assert!(names.contains(&"#h".to_owned()) && names.contains(&ALICE_NICK.to_owned()));
    for name in &names {
        g.send(&format!(
            "CHATHISTORY BETWEEN {name} timestamp={from} {to} 1000"
        ))
        .await;
        let (open, lines) = batch(&mut g, "chathistory").await;
        assert_eq!(&open.params[2], name);
        assert!(open.tags.contains_key("draft/chathistory-end"));
        let want: Vec<String> = if name == "#h" {
            vec!["while away 1".into(), "while away 2".into()]
        } else {
            vec!["while away 1 (dm)".into(), "while away 2 (dm)".into()]
        };
        assert_eq!(texts(&lines), want, "{name}");
    }
    // An empty range is an empty batch.
    g.send(&format!(
        "CHATHISTORY BETWEEN #h {to} timestamp=2101-01-01T00:00:00.000Z 1000"
    ))
    .await;
    let (_, lines) = batch(&mut g, "chathistory").await;
    assert!(lines.is_empty());

    alice.stop().await;
    bob.stop().await;
}

/// Oracles: IRCv3 `read-marker` (draft), written out by hand: MARKREAD
/// after the JOIN and before 366 (`*` with no marker); a set answered
/// with MARKREAD to every connection of the user; a set older than the
/// marker answered with the marker unchanged; the get form; a query's
/// marker by nick; `FAIL MARKREAD NEED_MORE_PARAMS` and `INVALID_PARAMS`.
/// The marker is the store's read position, the one JMAP Chat's
/// ReadPosition shows (draft-atwood-jmap-chat-00 §ReadPosition), both
/// ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_markers_are_the_read_positions() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let caps = ["message-tags", "server-time", "draft/read-marker"];
    let mut a1 = register(&alice, &caps).await;
    let mut a2 = register(&alice, &caps).await;
    let mut b = register(&bob, &CAPS).await;

    a1.send("JOIN #r").await;
    let join = a1.until_command("JOIN").await;
    assert_eq!(join.params, ["#r"]);
    let marker = a1.line().await;
    assert_eq!(marker.raw, ":mimid.invalid MARKREAD #r *");
    a1.until_command("366").await;
    a2.until_command("366").await;
    a1.send(&format!("INVITE {BOB} #r")).await;
    b.until_command("366").await;
    let mut times = Vec::new();
    for i in 0..3 {
        b.send(&format!("PRIVMSG #r :line {i}")).await;
        let got = privmsg_from(&mut a1, BOB_MASK).await;
        privmsg_from(&mut a2, BOB_MASK).await;
        times.push(got.tags["time"].clone());
    }

    // A set reaches both of alice's connections.
    a1.send(&format!("MARKREAD #r timestamp={}", times[1]))
        .await;
    let want = format!(":mimid.invalid MARKREAD #r timestamp={}", times[1]);
    for irc in [&mut a1, &mut a2] {
        let got = irc.until_command("MARKREAD").await;
        assert_eq!(got.raw, want);
    }
    // An older one changes nothing and is answered with the marker.
    a1.send(&format!("MARKREAD #r timestamp={}", times[0]))
        .await;
    assert_eq!(a1.until_command("MARKREAD").await.raw, want);
    a1.send("MARKREAD #r").await;
    assert_eq!(a1.until_command("MARKREAD").await.raw, want);
    let answers = a2.sync().await;
    assert!(
        !answers.iter().any(|m| m.command == "MARKREAD"),
        "{answers:#?}"
    );

    // JMAP Chat reads the same position, and moves it.
    let jmap = alice.client().await;
    let positions = jmap.get("ReadPosition", None).await;
    assert_eq!(positions.len(), 1, "{positions:#?}");
    let chat = positions[0]["chatId"].as_str().unwrap().to_owned();
    let messages = jmap.messages(&chat).await;
    let by_text = |text: &str| -> serde_json::Value {
        messages
            .iter()
            .find(|m| m["body"] == text)
            .unwrap_or_else(|| panic!("{text} in {messages:#?}"))
            .clone()
    };
    assert_eq!(positions[0]["lastReadMessageId"], by_text("line 1")["id"]);
    let position = positions[0]["id"].as_str().unwrap().to_owned();
    let answer = jmap
        .call(
            "ReadPosition/set",
            serde_json::json!({"update": {&position: {"lastReadMessageId": by_text("line 2")["id"]}}}),
        )
        .await;
    assert!(answer["updated"].get(&position).is_some(), "{answer}");
    let got = a2.until_command("MARKREAD").await;
    assert_eq!(
        got.raw,
        format!(":mimid.invalid MARKREAD #r timestamp={}", times[2])
    );

    // A query's marker by nick; a user with no query has none.
    b.send(&format!("PRIVMSG {ALICE_NICK} :private")).await;
    let dm = privmsg_from(&mut a1, BOB_MASK).await;
    a1.send(&format!("MARKREAD {BOB_NICK}")).await;
    assert_eq!(
        a1.until_command("MARKREAD").await.raw,
        format!(":mimid.invalid MARKREAD {BOB_NICK} *")
    );
    a1.send(&format!(
        "MARKREAD {BOB_NICK} timestamp={}",
        dm.tags["time"]
    ))
    .await;
    let got = a2.until_command("MARKREAD").await;
    assert_eq!(
        got.params,
        [BOB_NICK, &format!("timestamp={}", dm.tags["time"])]
    );

    // Errors.
    a1.send("MARKREAD").await;
    let fail = a1.until_command("FAIL").await;
    assert_eq!(fail.params[..2], ["MARKREAD", "NEED_MORE_PARAMS"]);
    a1.send("MARKREAD #r yesterday").await;
    let fail = a1.until_command("FAIL").await;
    assert_eq!(fail.params[..2], ["MARKREAD", "INVALID_PARAMS"]);
    a1.send("MARKREAD #nowhere *").await;
    let fail = a1.until_command("FAIL").await;
    assert_eq!(fail.params[..2], ["MARKREAD", "INVALID_PARAMS"]);

    alice.stop().await;
    bob.stop().await;
}

/// The ISUPPORT value `token` of `irc`'s burst, if any.
fn isupport(irc: &Irc, token: &str) -> Option<String> {
    irc.seen
        .iter()
        .filter(|m| m.command == "005")
        .flat_map(|m| m.params.clone())
        .find_map(|t| t.strip_prefix(&format!("{token}=")).map(str::to_owned))
}

/// Oracles: soju.im/webpush (codeberg.org/emersion/soju
/// `doc/ext/webpush.md`), written out by hand: ISUPPORT `VAPID`; `WEBPUSH
/// REGISTER <endpoint> <keys>` answered `WEBPUSH REGISTER <endpoint>`,
/// `UNREGISTER` echoed, `FAIL WEBPUSH INVALID_PARAMS`; each push one IRC
/// line without CR-LF, `msgid` kept. RFC 8291 (decrypted here by the
/// test's own code, tests/common/webpush.rs), RFC 8292 §3 (the VAPID
/// header verifies under the ISUPPORT key, `aud` the endpoint's origin),
/// RFC 8030 §5.2 and §5.3 (`TTL`, `Urgency`), RFC 8030 §7.3 (a 410 drops
/// the subscription). Goguma's push handling (goguma 5aa7baa5
/// `lib/push.dart:33-128`): a query's PRIVMSG to the user's nick from the
/// peer, a channel PRIVMSG only for a highlight, MARKREAD to clear.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_push_reaches_a_fake_push_service() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut service = FakePushService::start(201).await;
    let endpoint = format!("http://{}/push/bob-phone", service.addr);
    let keys = ClientKeys::new();

    // Goguma registers at every connection (client_controller.dart:1291).
    let (mut g, _) = goguma(&bob, "bob").await;
    let vapid = isupport(&g, "VAPID").expect("VAPID in 005");
    assert_eq!(URL_SAFE_NO_PAD.decode(&vapid).unwrap().len(), 65);
    g.send(&format!(
        "WEBPUSH REGISTER {endpoint} {}",
        keys.register_keys()
    ))
    .await;
    let answer = g.until_command("WEBPUSH").await;
    assert_eq!(answer.params, ["REGISTER", endpoint.as_str()]);
    // Again is a refresh, not a second subscription.
    g.send(&format!(
        "WEBPUSH REGISTER {endpoint} {}",
        keys.register_keys()
    ))
    .await;
    g.until_command("WEBPUSH").await;
    drop(g);

    // A query message from alice: one push, the line Goguma reads.
    let mut a = register(&alice, &CAPS).await;
    a.send("PRIVMSG bob@a.example :wake up é").await;
    let echo = privmsg_from(&mut a, ALICE_MASK).await;
    let pushed = service.next().await;
    assert_eq!(pushed.path, "/push/bob-phone");
    assert_eq!(pushed.headers["content-encoding"], "aes128gcm");
    assert_eq!(pushed.headers["ttl"], "604800");
    assert_eq!(pushed.headers["urgency"], "high");
    check_vapid(&pushed, &vapid, &format!("http://{}", service.addr));
    let line = String::from_utf8(keys.decrypt(&pushed.body)).unwrap();
    let msg = Msg::parse(&line);
    assert_eq!(msg.source, ALICE_MASK);
    assert_eq!(msg.command, "PRIVMSG");
    assert_eq!(msg.params, [BOB_NICK, "wake up é"]);
    assert_eq!(msg.tags["msgid"], echo.tags["msgid"]);
    assert_eq!(msg.tags["time"], echo.tags["time"]);
    // Every push is the same size, whatever the text.
    let size = pushed.body.len();
    a.send(&format!("PRIVMSG {BOB_NICK} :{}", "x".repeat(300)))
        .await;
    assert_eq!(service.next().await.body.len(), size);

    // A channel message pushes only when it names bob.
    a.send("JOIN #p").await;
    a.until_command("366").await;
    a.send(&format!("INVITE {BOB} #p")).await;
    a.until_command("341").await;
    let mut b = register(&bob, &CAPS).await;
    b.until("the JOIN of #p", |m| m.command == "JOIN").await;
    a.send("PRIVMSG #p :nothing for bob here").await;
    privmsg_from(&mut b, ALICE_MASK).await;
    a.send(&format!("PRIVMSG #p :{BOB_NICK}: look")).await;
    let pushed = service.next().await;
    let msg = Msg::parse(&String::from_utf8(keys.decrypt(&pushed.body)).unwrap());
    assert_eq!(msg.params, ["#p", &format!("{BOB_NICK}: look")]);

    // A read marker moved on another device clears notifications.
    let seen = privmsg_from(&mut b, ALICE_MASK).await;
    b.send(&format!("MARKREAD #p timestamp={}", seen.tags["time"]))
        .await;
    let pushed = service.next().await;
    assert_eq!(pushed.headers["urgency"], "normal");
    let msg = Msg::parse(&String::from_utf8(keys.decrypt(&pushed.body)).unwrap());
    assert_eq!(msg.command, "MARKREAD");
    assert_eq!(
        msg.params,
        ["#p", &format!("timestamp={}", seen.tags["time"])]
    );

    // UNREGISTER: echoed, nothing pushed any more; again is still echoed.
    b.send(&format!("WEBPUSH UNREGISTER {endpoint}")).await;
    assert_eq!(
        b.until_command("WEBPUSH").await.params,
        ["UNREGISTER", endpoint.as_str()]
    );
    b.send(&format!("WEBPUSH UNREGISTER {endpoint}")).await;
    assert_eq!(
        b.until_command("WEBPUSH").await.params,
        ["UNREGISTER", endpoint.as_str()]
    );
    a.send(&format!("PRIVMSG {BOB_NICK} :no push")).await;
    privmsg_from(&mut b, ALICE_MASK).await;
    // The claim that nothing was pushed, made observable as an order, as
    // for the channel message above: bob registers again, and alice's
    // next line is pushed. A push of "no push" would have been made
    // before that, from a delivery before the REGISTER was even sent, so
    // the first push the service sees is the one that says which.
    b.send(&format!(
        "WEBPUSH REGISTER {endpoint} {}",
        keys.register_keys()
    ))
    .await;
    b.until_command("WEBPUSH").await;
    a.send(&format!("PRIVMSG {BOB_NICK} :pushed again")).await;
    let pushed = service.next().await;
    let msg = Msg::parse(&String::from_utf8(keys.decrypt(&pushed.body)).unwrap());
    assert_eq!(
        msg.params,
        [BOB_NICK, "pushed again"],
        "a line sent while unregistered was pushed"
    );
    b.send(&format!("WEBPUSH UNREGISTER {endpoint}")).await;
    b.until_command("WEBPUSH").await;

    // Refusals.
    for bad in [
        format!(
            "WEBPUSH REGISTER http://push.example/x {}",
            keys.register_keys()
        ),
        format!("WEBPUSH REGISTER {endpoint} p256dh=AAAA;auth=AAAA"),
        format!("WEBPUSH REGISTER {endpoint}"),
    ] {
        b.send(&bad).await;
        let fail = b.until_command("FAIL").await;
        assert_eq!(
            fail.params[..3],
            ["WEBPUSH", "INVALID_PARAMS", "REGISTER"],
            "{bad}"
        );
    }

    // A push service's 410 drops the subscription.
    let mut gone = FakePushService::start(410).await;
    let endpoint = format!("http://{}/push/old-phone", gone.addr);
    b.send(&format!(
        "WEBPUSH REGISTER {endpoint} {}",
        keys.register_keys()
    ))
    .await;
    b.until_command("WEBPUSH").await;
    a.send(&format!("PRIVMSG {BOB_NICK} :once")).await;
    gone.next().await;
    // The daemon's own handle, so its `changed` fires when the push
    // loop drops the subscription the service called gone. Registering
    // the waiter before the first look, because the drop may already
    // have happened: `Notify::notified` only hears later wake-ups.
    let subscriptions = bob
        .pushes
        .as_ref()
        .expect("the IRC front end pushes, so the daemon has subscriptions");
    eprintln!("waiting for the subscription a push service called gone to be dropped");
    while !subscriptions.list("irc").unwrap().is_empty() {
        let dropped = subscriptions.changed().notified();
        if subscriptions.list("irc").unwrap().is_empty() {
            break;
        }
        dropped.await;
    }

    alice.stop().await;
    bob.stop().await;
}

/// Bead mimid-hehk.131: a push service slower than the rounds gets one
/// request at a time per subscription, and the rounds in order. The
/// first answer is held while two more rounds are made: the delivery
/// loop queues them, one in flight and one waiting, rather than running
/// a task per round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_push_service_gets_the_rounds_in_order_with_bounded_work() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut service = FakePushService::start(201).await;
    service.hold();
    let endpoint = format!("http://{}/push/bob-phone", service.addr);
    let keys = ClientKeys::new();
    let (mut g, _) = goguma(&bob, "bob").await;
    g.send(&format!(
        "WEBPUSH REGISTER {endpoint} {}",
        keys.register_keys()
    ))
    .await;
    g.until_command("WEBPUSH").await;
    drop(g);

    let mut a = register(&alice, &CAPS).await;
    a.send("PRIVMSG bob@a.example :one").await;
    privmsg_from(&mut a, ALICE_MASK).await;
    let first = service.next().await;
    a.send("PRIVMSG bob@a.example :two").await;
    privmsg_from(&mut a, ALICE_MASK).await;
    a.send("PRIVMSG bob@a.example :three").await;
    privmsg_from(&mut a, ALICE_MASK).await;

    // One delivery is in flight, held; one round may wait. No third
    // request reaches the service until the first is answered.
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(10), service.next())
            .await
            .is_err(),
        "rounds piled up at the push service while the first was unanswered"
    );

    service.release();
    let second = service.next().await;
    let third = service.next().await;
    let line = |pushed: common::webpush::Pushed| {
        let line = String::from_utf8(keys.decrypt(&pushed.body)).unwrap();
        Msg::parse(&line).params
    };
    assert_eq!(line(first), [BOB_NICK, "one"]);
    assert_eq!(line(second), [BOB_NICK, "two"]);
    assert_eq!(line(third), [BOB_NICK, "three"]);

    alice.stop().await;
    bob.stop().await;
}

/// A peer's DCC is inert in the line a Web Push carries too: the push
/// path takes the body's first line directly, without the length split
/// of [`crate::render::text_lines`] (decision mimid-1wgh.169; bead
/// mimid-hehk.142).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_push_makes_a_peers_dcc_inert() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut service = FakePushService::start(201).await;
    let endpoint = format!("http://{}/push/bob-phone", service.addr);
    let keys = ClientKeys::new();
    let (mut g, _) = goguma(&bob, "bob").await;
    g.send(&format!(
        "WEBPUSH REGISTER {endpoint} {}",
        keys.register_keys()
    ))
    .await;
    g.until_command("WEBPUSH").await;
    drop(g);

    // Open the query with an ordinary line, and read the push it makes.
    let mut a = register(&alice, &CAPS).await;
    a.send("PRIVMSG bob@a.example :hello").await;
    privmsg_from(&mut a, ALICE_MASK).await;
    service.next().await;
    let room = room_of_body(&alice, "hello").expect("the query's room");

    // Through alice's store, not her IRC front end, which takes a DCC
    // SEND of her own as an attachment (bead mimid-mfl7).
    let dcc = "\u{1}DCC SEND trap 2130706433 9999\u{1}";
    alice
        .store
        .send(alice.store.new_key(), &room, dcc, &[])
        .await
        .unwrap();
    let pushed = service.next().await;
    let line = String::from_utf8(keys.decrypt(&pushed.body)).unwrap();
    let msg = Msg::parse(&line);
    assert_eq!(
        msg.params,
        [BOB_NICK, "\u{2401}DCC SEND trap 2130706433 9999\u{2401}"],
        "{line}"
    );
    assert!(!line.contains('\u{1}'), "{line}");

    // The same offer as the text of `/me` is an ACTION, and a raw
    // delimiter inside an ACTION closes it and starts a second CTCP
    // (command.rs's `errmsg` comment), so it is inert too.
    let action = "/me \u{1}DCC SEND trap 2130706433 9999\u{1}";
    alice
        .store
        .send(alice.store.new_key(), &room, action, &[])
        .await
        .unwrap();
    let pushed = service.next().await;
    let line = String::from_utf8(keys.decrypt(&pushed.body)).unwrap();
    let msg = Msg::parse(&line);
    assert_eq!(
        msg.params,
        [
            BOB_NICK,
            "\u{1}ACTION \u{2401}DCC SEND trap 2130706433 9999\u{2401}\u{1}"
        ],
        "{line}"
    );
    assert_eq!(msg.params[1].matches('\u{1}').count(), 2, "{line}");

    alice.stop().await;
    bob.stop().await;
}

/// Oracles: client-survey.md §10 S4 (each front end has its own off
/// switch): with `[irc] webpush = false` neither the capability nor
/// `VAPID` is offered, and `WEBPUSH` is an unknown command (421).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_push_can_be_switched_off() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut config = with_irc(config(&server, ALICE, dir.path(), "any"));
    config.irc.as_mut().unwrap().webpush = false;
    let alice = Running::start(&config).await;
    let (mut g, burst) = goguma(&alice, "alice").await;
    assert!(
        !burst
            .iter()
            .any(|m| m.command == "CAP" && m.raw.contains("webpush") && m.params[1] != "NAK"),
        "{burst:#?}"
    );
    assert!(isupport(&g, "VAPID").is_none());
    g.send("WEBPUSH REGISTER https://push.example/x p256dh=x;auth=y")
        .await;
    let answer = g.sync().await;
    assert!(answer.iter().any(|m| m.command == "421"), "{answer:#?}");
    alice.stop().await;
}

/// Oracles: as [`web_push_reaches_a_fake_push_service`], across two
/// providers: a private message from alice on a.example wakes bob's
/// phone, registered with his daemon on b.example, with the line his
/// connection would show.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_push_across_two_providers() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&with_irc(config(&a, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&b, BOB_B, dir.path(), "any"))).await;
    let mut service = FakePushService::start(201).await;
    let endpoint = format!("http://{}/push/bob", service.addr);
    let keys = ClientKeys::new();
    let (mut g, _) = goguma(&bob, "bob").await;
    let vapid = isupport(&g, "VAPID").expect("VAPID in 005");
    g.send(&format!(
        "WEBPUSH REGISTER {endpoint} {}",
        keys.register_keys()
    ))
    .await;
    g.until_command("WEBPUSH").await;
    drop(g);

    let mut ai = register(&alice, &CAPS).await;
    ai.send("PRIVMSG bob@b.example :from a.example").await;
    let echo = privmsg_from(&mut ai, ALICE_MASK).await;
    let pushed = service.next().await;
    check_vapid(&pushed, &vapid, &format!("http://{}", service.addr));
    let msg = Msg::parse(&String::from_utf8(keys.decrypt(&pushed.body)).unwrap());
    assert_eq!(msg.source, ALICE_MASK);
    assert_eq!(msg.params, [BOB_B_NICK, "from a.example"]);
    assert_eq!(msg.tags["msgid"], echo.tags["msgid"]);

    alice.stop().await;
    bob.stop().await;
}

/// Oracles: IRCv3 `message-redaction` (draft), written out by hand:
/// `REDACT <target> <msgid>` of one's own message relayed as `REDACT` from
/// the sender to clients with the capability, a fallback NOTICE to the
/// others; `FAIL REDACT REDACT_FORBIDDEN` for someone else's message
/// (mimi-content-10 §9.3: only the sender retracts), `UNKNOWN_MSGID`,
/// `INVALID_TARGET`; chathistory leaves a redacted message out for a
/// client with the capability. IRCv3 Message Tags "CLIENTTAGDENY": the
/// tags the server reads. Goguma's `+reply` beside `+draft/reply`
/// (goguma 5aa7baa5 `lib/client.dart:1359-1363`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redaction_and_the_tags_goguma_sends() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (mut g, _) = goguma(&alice, "alice").await;
    assert_eq!(
        isupport(&g, "CLIENTTAGDENY").as_deref(),
        Some("*,-draft/reply,-reply,-draft/react,-draft/unreact")
    );
    let mut b = register(&bob, &CAPS).await;
    g.send("JOIN #g").await;
    g.until_command("366").await;
    g.send(&format!("INVITE {BOB} #g")).await;
    b.until_command("366").await;

    g.send("PRIVMSG #g :oops").await;
    let oops = privmsg_from(&mut g, ALICE_MASK).await;
    privmsg_from(&mut b, ALICE_MASK).await;
    let msgid = oops.tags["msgid"].clone();
    g.send(&format!("REDACT #g {msgid} :typo")).await;
    let redact = g.until_command("REDACT").await;
    assert_eq!(redact.source, ALICE_MASK);
    assert_eq!(redact.params, ["#g", msgid.as_str()]);
    let fallback = b
        .until("the fallback", |m| {
            m.command == "NOTICE" && m.params[0] == "#g"
        })
        .await;
    assert_eq!(fallback.text(), format!("{ALICE_NICK} retracted a message"));
    assert_eq!(fallback.tags["+draft/reply"], msgid);

    // Someone else's message, an unknown msgid, an unknown target.
    b.send("PRIVMSG #g :mine").await;
    let mine = privmsg_from(&mut g, BOB_MASK).await;
    g.send(&format!("REDACT #g {}", mine.tags["msgid"])).await;
    let fail = g.until_command("FAIL").await;
    assert_eq!(fail.params[..3], ["REDACT", "REDACT_FORBIDDEN", "#g"]);
    g.send("REDACT #g 01ARZ3NDEKTSV4RRFFQ69G5FAV").await;
    let fail = g.until_command("FAIL").await;
    assert_eq!(fail.params[..2], ["REDACT", "UNKNOWN_MSGID"]);
    g.send(&format!("REDACT #nowhere {msgid}")).await;
    let fail = g.until_command("FAIL").await;
    assert_eq!(fail.params[..2], ["REDACT", "INVALID_TARGET"]);

    // History: left out with the capability, a NOTICE without.
    g.send("CHATHISTORY LATEST #g * 10").await;
    let (_, lines) = batch(&mut g, "chathistory").await;
    assert_eq!(texts(&lines), ["mine"]);
    assert!(!lines.iter().any(|m| m.command == "NOTICE"), "{lines:#?}");
    let mut plain = register(&bob, &["message-tags", "batch", "draft/chathistory"]).await;
    plain.send("CHATHISTORY LATEST #g * 10").await;
    let (_, lines) = batch(&mut plain, "chathistory").await;
    assert_eq!(lines[0].command, "NOTICE");
    assert_eq!(lines[0].tags["msgid"], msgid);

    // A reply with only `+reply`, as a client may send it.
    b.send(&format!(
        "@+reply={} PRIVMSG #g :answering",
        mine.tags["msgid"]
    ))
    .await;
    let answer = privmsg_from(&mut g, BOB_MASK).await;
    assert_eq!(answer.tags["+draft/reply"], mine.tags["msgid"]);

    alice.stop().await;
    bob.stop().await;
}

/// `call` without a URL says a URL is required and why, rather than only
/// showing the syntax: it sends the link kind of call, while `start-call`
/// starts the keyed one (beads mimid-1wgh.114.6 item 2 and
/// mimid-1wgh.138.13).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn call_without_a_url_names_the_link_and_the_keyed_start() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = with_irc(config(&server, ALICE, dir.path(), "from-allowed"));
    let alice = Running::start(&config).await;
    let mut irc = register(&alice, &CAPS).await;

    irc.send("PRIVMSG *mimid :call #planning").await;
    let answer = irc
        .until("the service's answer", |m| {
            m.command == "NOTICE" && m.text().contains("usage: call")
        })
        .await;
    assert!(
        answer.text().contains("a URL is required"),
        "{}",
        answer.raw
    );
    assert!(
        answer.text().contains("start-call starts one here"),
        "it must name the keyed-call command: {}",
        answer.raw
    );

    alice.stop().await;
}

/// The caps a client with the three of bead mimid-1wgh.140.6 asks for.
const TAGGED_CAPS: [&str; 6] = [
    "message-tags",
    "server-time",
    "echo-message",
    "extended-join",
    "account-tag",
    "standard-replies",
];

/// Oracles: ~/PROJECT/IETF/specs/ircv3-extended-join.md, "The JOIN
/// message is one of the following", written out by hand;
/// ircv3-account-tag.md, "The tag MUST be added by the ircd to all
/// commands sent by a user"; ircv3-message-tags.md "Capabilities", that
/// `account-tag` depends on the tag format by itself, so a client that
/// did not also ask for `message-tags` still gets the tag (HexChat's
/// shape, docs/design/client-survey.md §2).
///
/// The account is the user URI (§7.15), the string 311 `RPL_WHOISUSER`
/// and 330 `RPL_WHOISACCOUNT` already carry, and it is read from the
/// connection that asked: three connections of one user, asking for
/// different sets, see the same two JOINs differently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extended_join_and_account_tag_carry_the_user_uri() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    // Three of alice's connections: everything, nothing of the three,
    // and account-tag without message-tags.
    let mut both = register(&alice, &TAGGED_CAPS).await;
    let mut plain = register(&alice, &CAPS).await;
    let mut hexchat = register(&alice, &["server-time", "account-tag"]).await;
    let mut b = register(&bob, &CAPS).await;

    both.send("JOIN #r").await;
    for irc in [&mut both, &mut plain, &mut hexchat] {
        let join = irc
            .until("alice's own JOIN", |m| {
                m.command == "JOIN" && m.source == ALICE_MASK
            })
            .await;
        irc.until_command("366").await;
        assert_eq!(join.params[0], "#r", "{}", join.raw);
        irc.seen.push(join);
    }
    let own: Vec<Msg> = [&both, &plain, &hexchat]
        .iter()
        .map(|irc| irc.seen.last().unwrap().clone())
        .collect();
    assert_eq!(own[0].params, ["#r", ALICE, ALICE], "{}", own[0].raw);
    assert_eq!(own[0].tags["account"], ALICE, "{}", own[0].raw);
    assert_eq!(own[1].params, ["#r"], "{}", own[1].raw);
    assert!(!own[1].tags.contains_key("account"), "{}", own[1].raw);
    assert_eq!(own[2].params, ["#r"], "{}", own[2].raw);
    assert_eq!(own[2].tags["account"], ALICE, "{}", own[2].raw);

    // bob is invited and joins: the same JOIN, from another user.
    both.send(&format!("INVITE {BOB} #r")).await;
    b.until("bob's own JOIN", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;
    b.until_command("366").await;
    for irc in [&mut both, &mut plain, &mut hexchat] {
        let join = irc
            .until("bob's JOIN", |m| {
                m.command == "JOIN" && m.source == BOB_MASK
            })
            .await;
        irc.seen.push(join);
    }
    let his: Vec<Msg> = [&both, &plain, &hexchat]
        .iter()
        .map(|irc| irc.seen.last().unwrap().clone())
        .collect();
    assert_eq!(his[0].params, ["#r", BOB, BOB], "{}", his[0].raw);
    assert_eq!(his[0].tags["account"], BOB, "{}", his[0].raw);
    assert_eq!(his[1].params, ["#r"], "{}", his[1].raw);
    assert!(!his[1].tags.contains_key("account"), "{}", his[1].raw);
    assert_eq!(his[2].tags["account"], BOB, "{}", his[2].raw);

    // A message from bob, long enough to be split: every line of it
    // carries the sender's account, not only the first. It must still
    // fit one line from bob, who gets 417 for a longer one.
    let long = "x".repeat(450);
    b.send(&format!("PRIVMSG #r :{long}")).await;
    let mut pieces = Vec::new();
    while pieces.iter().map(|m: &Msg| m.text().len()).sum::<usize>() < long.len() {
        pieces.push(privmsg_from(&mut both, BOB_MASK).await);
    }
    assert!(pieces.len() > 1, "{pieces:#?}");
    for piece in &pieces {
        assert_eq!(piece.tags["account"], BOB, "{}", piece.raw);
    }
    let got = privmsg_from(&mut hexchat, BOB_MASK).await;
    assert_eq!(got.tags["account"], BOB, "{}", got.raw);
    let got = privmsg_from(&mut plain, BOB_MASK).await;
    assert!(!got.tags.contains_key("account"), "{}", got.raw);

    // alice's own line, echoed to the connection that sent it.
    both.send("PRIVMSG #r :mine").await;
    let echo = privmsg_from(&mut both, ALICE_MASK).await;
    assert_eq!(echo.params, ["#r", "mine"], "{}", echo.raw);
    assert_eq!(echo.tags["account"], ALICE, "{}", echo.raw);

    alice.stop().await;
    bob.stop().await;
}

/// Oracle: docs/irc-lessons.md "CAP", that a capability advertised and
/// not honoured is worse than one absent (meshIRCd offers
/// `account-notify`, `chghost`, `invite-notify`, `setname` and
/// `labeled-response` and sends none of them), and the close reason of
/// bead mimid-1wgh.140.6 for why each of these cannot be honoured here.
///
/// `utf8only` is in the list because it is not a capability at all:
/// ircv3-utf8-only.md defines an ISUPPORT token, which the burst sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_caps_mimid_cannot_honour_are_naked() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let offered = ["account-tag", "extended-join", "standard-replies"];
    let (mut irc, burst) = Irc::register(
        alice.irc.unwrap(),
        alice.token().trim(),
        "someone",
        &offered,
    )
    .await;

    let ls: Vec<String> = burst
        .iter()
        .filter(|m| m.command == "CAP" && m.params[1] == "LS")
        .map(|m| m.text().to_owned())
        .collect();
    assert!(!ls.is_empty(), "{burst:#?}");
    let listed: Vec<&str> = ls.iter().flat_map(|l| l.split(' ')).collect();
    for cap in offered {
        assert!(listed.contains(&cap), "{cap} in {listed:?}");
    }
    const NAKED: [&str; 8] = [
        "away-notify",
        "account-notify",
        "invite-notify",
        "chghost",
        "labeled-response",
        "utf8only",
        "setname",
        "extended-monitor",
    ];
    for cap in NAKED {
        assert!(!listed.contains(&cap), "{cap} in {listed:?}");
    }
    // Each on its own line, as Goguma asks: every one is refused.
    for cap in NAKED {
        irc.send(&format!("CAP REQ {cap}")).await;
        let answer = irc.until_command("CAP").await;
        assert_eq!(
            (answer.params[1].as_str(), answer.text()),
            ("NAK", cap),
            "{}",
            answer.raw
        );
    }
    // What was acknowledged at registration is what CAP LIST holds:
    // `soju.im/account-required` is not asked for here, since a REQ of
    // it is acknowledged and turns nothing on.
    irc.send("CAP LIST").await;
    let answer = irc.until_command("CAP").await;
    assert_eq!(answer.params[1], "LIST", "{}", answer.raw);
    let mut on: Vec<&str> = answer.text().split(' ').collect();
    on.sort_unstable();
    assert_eq!(on, offered, "{}", answer.raw);

    alice.stop().await;
}

/// Oracles: ~/PROJECT/IETF/specs/ircv3-utf8-only.md, the `INVALID_UTF8`
/// code and that a server publishing `UTF8ONLY` "MUST NOT relay content
/// ... containing non-UTF-8 data"; ircv3-standard-replies.md, "Message
/// Format": `FAIL <command> <code> [<context>...] <description>`, with
/// `*` as the command where "the client's message could not be parsed".
///
/// The NOTICE stays for a client without `standard-replies`, which has
/// no contract to show a FAIL it does not recognise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_that_is_not_utf8_fails_with_invalid_utf8() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut a = register(&alice, &TAGGED_CAPS).await;
    let mut old = register(&alice, &CAPS).await;
    let mut b = register(&bob, &CAPS).await;
    a.send("JOIN #r").await;
    a.until_command("366").await;
    a.send(&format!("INVITE {BOB} #r")).await;
    b.until("bob's own JOIN", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;
    b.until_command("366").await;

    a.send_raw(b"PRIVMSG #r :\xff\xfe\r\n").await;
    let fail = a.until_command("FAIL").await;
    assert_eq!(fail.params.len(), 3, "{}", fail.raw);
    assert_eq!(fail.params[0], "*", "{}", fail.raw);
    assert_eq!(fail.params[1], "INVALID_UTF8", "{}", fail.raw);
    assert!(!fail.text().is_empty(), "{}", fail.raw);

    // Nothing of that line reached bob: the next line he is relayed is
    // the valid one sent after it.
    a.send("PRIVMSG #r :after").await;
    let got = privmsg_from(&mut b, ALICE_MASK).await;
    assert_eq!(got.params, ["#r", "after"], "{}", got.raw);

    // The same bytes to a client without standard-replies.
    old.send_raw(b"PRIVMSG #r :\xff\xfe\r\n").await;
    let notice = old.until_command("NOTICE").await;
    assert!(notice.text().contains("UTF8ONLY"), "{}", notice.raw);
    assert!(
        !old.seen.iter().any(|m| m.command == "FAIL"),
        "{:#?}",
        old.seen
    );

    alice.stop().await;
    bob.stop().await;
}

/// The service surface in the verbs the RFC gives it: SQUERY addresses
/// the service, SERVLIST lists it, and bot mode says what it is.
///
/// Oracles: RFC 2812 §3.5.1 and §3.5.2 for SERVLIST and SQUERY, §5.2
/// for 234, 235 and 408, and ircv3-bot-mode.md for the `BOT` ISUPPORT
/// token, 335 and the `WHO` flag. 335 is in that specification and in
/// none of the RFCs, nor in Modern's numerics.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_answers_its_own_rfc_verbs() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let mut a = register(&alice, &CAPS).await;

    // The token says which character marks a bot, and the WHO flag and
    // the user mode are that same character (ircv3-bot-mode.md).
    assert_eq!(isupport(&a, "BOT").as_deref(), Some("B"));

    // SQUERY reaches the service: the same handler `MIMID` and a
    // PRIVMSG to the nick reach, so it answers in a NOTICE from it.
    a.send("SQUERY *mimid :help").await;
    let replies = a.sync().await;
    assert!(
        replies
            .iter()
            .any(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!")),
        "{replies:#?}"
    );

    // A user is not a service (§5.2 ERR_NOSUCHSERVICE), so it is
    // refused rather than delivered as a PRIVMSG would be.
    a.send("SQUERY bob@a.example :hello").await;
    let replies = a.sync().await;
    assert!(
        replies.iter().any(|m| m.command == "408"),
        "a user is no service: {replies:#?}"
    );

    // Not enough parameters, with no text to deliver.
    a.send("SQUERY *mimid").await;
    let replies = a.sync().await;
    assert!(replies.iter().any(|m| m.command == "461"), "{replies:#?}");

    // SERVLIST lists the one service and ends; both numerics echo the
    // mask and type back, which default to `*` and `0`.
    a.send("SERVLIST").await;
    let replies = a.sync().await;
    let listed = replies
        .iter()
        .find(|m| m.command == "234")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert_eq!(listed.params[1], "*mimid", "{listed:#?}");
    let end = replies
        .iter()
        .find(|m| m.command == "235")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert_eq!(end.params[1], "*", "the mask is echoed: {end:#?}");

    // A mask that names nothing lists nothing, and still ends.
    a.send("SERVLIST nosuchservice").await;
    let replies = a.sync().await;
    assert!(!replies.iter().any(|m| m.command == "234"), "{replies:#?}");
    assert!(replies.iter().any(|m| m.command == "235"), "{replies:#?}");

    // WHOIS says it is a bot, and WHO gives the flag. WHO named the
    // service and answered nothing at all before.
    a.send("WHOIS *mimid").await;
    let replies = a.sync().await;
    assert!(replies.iter().any(|m| m.command == "335"), "{replies:#?}");
    a.send("WHO *mimid").await;
    let replies = a.sync().await;
    let who = replies
        .iter()
        .find(|m| m.command == "352")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert!(
        who.params.iter().any(|p| p == "HB"),
        "the bot flag beside H: {who:#?}"
    );

    alice.stop().await;
}

/// TRACE says what is attached to this agent, and refuses another name.
///
/// Oracles: RFC 2812 §3.4.8 and the reply formats of §5.2 for 205
/// ("User <class> <nick>"), 207 ("Service <class> <name> <type> <active
/// type>"), 262 ("<server name> <version & debug level> :End of TRACE")
/// and 402. 262 is in that RFC and in none of Modern's numerics, so a
/// reader checking it against Modern alone will not find it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trace_names_this_connection_and_the_service() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let mut a = register(&alice, &CAPS).await;

    a.send("TRACE").await;
    let replies = a.sync().await;
    let user = replies
        .iter()
        .find(|m| m.command == "205")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert_eq!(user.params[1], "User", "{user:#?}");
    assert_eq!(user.params[3], ALICE_NICK, "this connection: {user:#?}");
    let service = replies
        .iter()
        .find(|m| m.command == "207")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert_eq!(service.params[1], "Service", "{service:#?}");
    assert_eq!(service.params[3], "*mimid", "{service:#?}");
    assert!(
        replies.iter().any(|m| m.command == "262"),
        "TRACE ends: {replies:#?}"
    );
    // No 206: a MIMI provider is not a server link, and 206's format has
    // no honest values for one.
    assert!(!replies.iter().any(|m| m.command == "206"), "{replies:#?}");

    // One server here, so another name is 402 and nothing is traced.
    a.send("TRACE irc.example").await;
    let replies = a.sync().await;
    assert!(replies.iter().any(|m| m.command == "402"), "{replies:#?}");
    assert!(!replies.iter().any(|m| m.command == "205"), "{replies:#?}");

    alice.stop().await;
}

/// STATS answers `u`, `m` and `a`, and ends every report, including one
/// it has nothing for.
///
/// Oracles: Modern §"STATS message" for the shape and the conventional
/// letters, RFC 2812 §5.2 for 219 "<stats letter> :End of STATS report"
/// and 242 ":Server Up %d days %d:%02d:%02d".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stats_reports_uptime_and_always_ends() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    // The self room is made in the background. It is not what this test
    // measures, and its Room/create may legitimately be in flight, so
    // leave it off and let the stats assertions see an empty outbox
    // (bead mimid-hehk.269).
    let mut config = with_irc(config(&server, ALICE, dir.path(), "any"));
    config.self_room.enabled = false;
    let alice = Running::start(&config).await;
    let mut a = register(&alice, &CAPS).await;

    a.send("STATS u").await;
    let replies = a.sync().await;
    let up = replies
        .iter()
        .find(|m| m.command == "242")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert!(
        up.text().starts_with("Server Up ") && up.text().contains(" days "),
        "the RFC's wording: {up:#?}"
    );
    let end = replies
        .iter()
        .find(|m| m.command == "219")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert_eq!(end.params[1], "u", "the letter is echoed: {end:#?}");

    // `m` counts the commands this front end parsed, over every
    // connection: RPL_STATSCOMMANDS is "<command> <count> <byte count>
    // <remote count>", and the remote count is 0 because nothing here
    // arrives from another server.
    a.send("STATS m").await;
    let replies = a.sync().await;
    let counted: Vec<&Msg> = replies.iter().filter(|m| m.command == "212").collect();
    assert!(!counted.is_empty(), "{replies:#?}");
    let stats = counted
        .iter()
        .find(|m| m.params[1] == "STATS")
        .unwrap_or_else(|| panic!("STATS counts itself: {counted:#?}"));
    assert!(
        stats.params[2].parse::<u64>().is_ok_and(|n| n >= 1),
        "a count: {stats:#?}"
    );
    assert!(
        stats.params[3].parse::<u64>().is_ok_and(|n| n > 0),
        "bytes: {stats:#?}"
    );
    assert_eq!(stats.params[4], "0", "no remote server: {stats:#?}");

    // A letter this agent has nothing for is an empty report, not 421:
    // the server knows STATS, and the query is server-defined.
    a.send("STATS k").await;
    let replies = a.sync().await;
    assert!(!replies.iter().any(|m| m.command == "421"), "{replies:#?}");
    assert!(!replies.iter().any(|m| m.command == "242"), "{replies:#?}");
    assert!(!replies.iter().any(|m| m.command == "212"), "{replies:#?}");
    let end = replies
        .iter()
        .find(|m| m.command == "219")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert_eq!(end.params[1], "k", "{end:#?}");

    // `a` is the agent's own state, one 249 RPL_STATSDEBUG per fact
    // (Mark 2026-11-29, bead mimid-ea57). The letter is server-defined,
    // which Modern allows; 249 is attested in
    // ~/PROJECT/IETF/specs/ircdocs-numerics.yaml with its Hybrid origin
    // and no format, a free-text numeric having none to give.
    a.send("STATS a").await;
    let replies = a.sync().await;
    let said: Vec<&Msg> = replies.iter().filter(|m| m.command == "249").collect();
    assert!(said.len() >= 5, "{replies:#?}");
    for line in &said {
        assert_eq!(line.params.len(), 2, "client and text: {}", line.raw);
        assert!(!line.text().is_empty(), "{}", line.raw);
    }
    let joined: Vec<&str> = said.iter().map(|m| m.text()).collect();
    for fact in [
        "rooms: ",
        "channels shown to this connection: ",
        "messages held: ",
        "people known: ",
        "nicks kept: ",
        "invites pending: ",
        "change feed at: ",
    ] {
        assert!(
            joined.iter().any(|l| l.starts_with(fact)),
            "{fact} is reported: {joined:#?}"
        );
    }
    // And one line per latency instrument, both halves, each window with
    // its count (bead mimid-604m.11). Other tests in this binary run
    // agents too, so the counts are not known here; the shape is.
    for instrument in mimid_agent_core::latency::all() {
        let line = joined
            .iter()
            .find(|l| l.starts_with(&format!("{}: ", instrument.name())))
            .unwrap_or_else(|| panic!("{} is reported: {joined:#?}", instrument.name()));
        let windows: Vec<&str> = line.split_once(": ").unwrap().1.split(", ").collect();
        assert_eq!(windows.len(), 3, "{line}");
        for (window, minutes) in windows.iter().zip(["1m ", "5m ", "15m "]) {
            assert!(window.starts_with(minutes), "{line}");
            let count = window[minutes.len()..].split(' ').next().unwrap();
            assert!(count.parse::<u64>().is_ok(), "{line}");
        }
    }
    assert!(
        joined.iter().any(|l| l.starts_with("mimid.agent.mls."))
            && joined
                .iter()
                .any(|l| l.starts_with("mimid.agent.round_trip.")),
        "both halves: {joined:#?}"
    );
    // And the `status` service command's lines, the outbox and the
    // groups out of sync (bead mimid-1wgh.138.6): nothing here waits.
    for empty in [
        "outbox: empty, nothing waits to be sent",
        "out of sync: none",
        "behind a gap: none",
    ] {
        assert!(joined.contains(&empty), "{empty}: {joined:#?}");
    }
    let end = replies
        .iter()
        .find(|m| m.command == "219")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert_eq!(end.params[1], "a", "{end:#?}");

    // No query at all, and a query for another server.
    a.send("STATS").await;
    let replies = a.sync().await;
    assert!(replies.iter().any(|m| m.command == "461"), "{replies:#?}");
    a.send("STATS u irc.example").await;
    let replies = a.sync().await;
    assert!(replies.iter().any(|m| m.command == "402"), "{replies:#?}");
    assert!(!replies.iter().any(|m| m.command == "242"), "{replies:#?}");

    alice.stop().await;
}

/// TIME gives the agent's clock, and INFO says what this is.
///
/// Oracles: Modern §"TIME message" and §"INFO message"; RFC 2812 §5.2
/// for 391 "<server> :<string showing server's local time>", 371
/// ":<string>", 374 ":End of INFO list" and 402.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn time_and_info_answer_for_this_agent() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let mut a = register(&alice, &CAPS).await;

    // The clock a message's expiry and every rendered timestamp run
    // off, as an instant a client can compare exactly.
    a.send("TIME").await;
    let replies = a.sync().await;
    let time = replies
        .iter()
        .find(|m| m.command == "391")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert!(
        time.text().starts_with("20") && time.text().ends_with('Z'),
        "an ISO-8601 instant in UTC: {time:#?}"
    );

    // INFO says what this is and where the service is.
    a.send("INFO").await;
    let replies = a.sync().await;
    let info: Vec<&str> = replies
        .iter()
        .filter(|m| m.command == "371")
        .map(|m| m.text())
        .collect();
    assert!(!info.is_empty(), "{replies:#?}");
    assert!(
        info.iter().any(|t| t.contains("MIMI")),
        "it says what it is: {info:#?}"
    );
    assert!(
        info.iter().any(|t| t.contains("/msg *mimid help")),
        "it points at the service: {info:#?}"
    );
    assert!(
        replies.iter().any(|m| m.command == "374"),
        "INFO ends: {replies:#?}"
    );

    // Another server is 402, and answers neither.
    a.send("TIME irc.example").await;
    let replies = a.sync().await;
    assert!(replies.iter().any(|m| m.command == "402"), "{replies:#?}");
    assert!(!replies.iter().any(|m| m.command == "391"), "{replies:#?}");
    a.send("INFO irc.example").await;
    let replies = a.sync().await;
    assert!(replies.iter().any(|m| m.command == "402"), "{replies:#?}");
    assert!(!replies.iter().any(|m| m.command == "371"), "{replies:#?}");

    alice.stop().await;
}

/// HELP leads a stock client to the service's commands, and answers one
/// of them on its own.
///
/// Oracles: Modern §"HELP message" -- a server MUST reply either with a
/// single ERR_HELPNOTFOUND (524) or with one RPL_HELPSTART (704), then
/// arbitrarily many RPL_HELPTXT (705), then one RPL_ENDOFHELP (706),
/// each "<client> <subject> :<line>". All four numerics are Modern's
/// and are in no RFC.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn help_lists_the_service_commands() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let mut a = register(&alice, &CAPS).await;

    // No subject: the whole list, in the MUST-ed shape.
    a.send("HELP").await;
    let replies = a.sync().await;
    let codes: Vec<&str> = replies
        .iter()
        .map(|m| m.command.as_str())
        .filter(|c| ["704", "705", "706", "524"].contains(c))
        .collect();
    assert_eq!(codes.first(), Some(&"704"), "{replies:#?}");
    assert_eq!(codes.last(), Some(&"706"), "{replies:#?}");
    assert_eq!(codes.iter().filter(|c| **c == "704").count(), 1);
    assert_eq!(codes.iter().filter(|c| **c == "706").count(), 1);
    assert!(
        codes.iter().filter(|c| **c == "705").count() > 10,
        "{codes:?}"
    );
    assert!(!codes.contains(&"524"), "one form or the other: {codes:?}");
    // The text is the service's own, so the two paths cannot drift.
    let lines: Vec<&str> = replies
        .iter()
        .filter(|m| m.command == "705")
        .map(|m| m.text())
        .collect();
    assert!(
        lines.iter().any(|t| t.trim_start().starts_with("expire ")),
        "{lines:#?}"
    );

    // One command as the subject: its own line and its continuation,
    // and not the rest of the list.
    a.send("HELP expire").await;
    let replies = a.sync().await;
    let lines: Vec<&str> = replies
        .iter()
        .filter(|m| m.command == "705")
        .map(|m| m.text())
        .collect();
    assert!(!lines.is_empty(), "{replies:#?}");
    assert!(
        lines
            .iter()
            .all(|t| t.contains("expire") || t.starts_with("     ")),
        "only that command and its continuation: {lines:#?}"
    );
    assert!(
        !lines.iter().any(|t| t.trim_start().starts_with("devices")),
        "not the whole list: {lines:#?}"
    );

    // A subject that names nothing is the other form the server MUST
    // choose between, and no help lines at all.
    a.send("HELP nosuchthing").await;
    let replies = a.sync().await;
    assert!(replies.iter().any(|m| m.command == "524"), "{replies:#?}");
    assert!(!replies.iter().any(|m| m.command == "705"), "{replies:#?}");
    assert!(!replies.iter().any(|m| m.command == "704"), "{replies:#?}");

    alice.stop().await;
}

/// The service answers the CTCP queries it claims to.
///
/// Oracles: ircdocs-ctcp.html's registry for each reply's shape, and
/// draft-oakley-irc-ctcp-02 §2 for the query being a PRIVMSG and the
/// reply a NOTICE, the verb case-insensitive, and the final delimiter
/// optional on what arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_answers_ctcp() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let mut a = register(&alice, &CAPS).await;

    // CLIENTINFO names what it answers, and every token it names is
    // answered below, which is the point of the single list.
    a.send("PRIVMSG *mimid :\x01CLIENTINFO\x01").await;
    let replies = a.sync().await;
    let infos: Vec<&Msg> = replies
        .iter()
        .filter(|m| m.command == "NOTICE" && m.text().contains("CLIENTINFO"))
        .collect();
    assert!(!infos.is_empty(), "{replies:#?}");
    let mut tokens: Vec<String> = Vec::new();
    for info in infos {
        tokens.extend(
            info.text()
                .trim_matches('\x01')
                .split_whitespace()
                .skip(1)
                .map(str::to_owned),
        );
    }
    assert!(tokens.contains(&"PING".to_owned()), "{tokens:?}");
    assert!(tokens.contains(&"VERSION".to_owned()), "{tokens:?}");
    for added in ["START-CALL", "CALL-SIGNAL", "REKEY", "MEDIA-SECRET"] {
        assert!(tokens.contains(&added.to_owned()), "{tokens:?}");
    }

    for token in &tokens {
        a.send(&format!("PRIVMSG *mimid :\x01{token}\x01")).await;
        let replies = a.sync().await;
        assert!(
            replies
                .iter()
                .any(|m| m.command == "NOTICE" && m.text().contains(token.as_str())),
            "CLIENTINFO named {token} and it is answered: {replies:#?}"
        );
        // And CLIENTINFO describes each one it names, so the advertised
        // list and the descriptions cannot drift apart.
        a.send(&format!("PRIVMSG *mimid :\x01CLIENTINFO {token}\x01"))
            .await;
        let replies = a.sync().await;
        let help = replies
            .iter()
            .find(|m| m.command == "NOTICE")
            .unwrap_or_else(|| panic!("{token} is described: {replies:#?}"));
        assert!(
            help.text().contains(token.as_str()) && !help.text().contains("ERRMSG "),
            "CLIENTINFO {token} describes it rather than failing: {help:#?}"
        );
    }

    // An unknown query is answered with an ERRMSG naming it, against
    // draft-oakley-irc-ctcp-02 §4's "produce no response" and for the
    // reason decision mimid-cr4a gives: a client cannot otherwise tell
    // "not answered" from "wedged".
    a.send("PRIVMSG *mimid :\x01NOSUCHVERB with params\x01")
        .await;
    let replies = a.sync().await;
    let failed = replies
        .iter()
        .find(|m| m.command == "NOTICE")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert!(
        failed.text().contains("ERRMSG NOSUCHVERB"),
        "the failed query comes back in the reply: {failed:#?}"
    );
    // CLIENTINFO for something it does not answer fails the same way.
    a.send("PRIVMSG *mimid :\x01CLIENTINFO NOSUCHVERB\x01")
        .await;
    let replies = a.sync().await;
    assert!(
        replies
            .iter()
            .any(|m| m.command == "NOTICE" && m.text().contains("ERRMSG NOSUCHVERB")),
        "{replies:#?}"
    );

    // A long query cannot stretch the reply: it comes back cut.
    let long = "Z".repeat(400);
    a.send(&format!("PRIVMSG *mimid :\x01{long}\x01")).await;
    let replies = a.sync().await;
    let cut = replies
        .iter()
        .find(|m| m.command == "NOTICE")
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert!(cut.text().len() < 200, "{} octets", cut.text().len());

    // A reply never answers a reply: the same body as a NOTICE, which
    // is what a reply arrives as, is not answered at all. Without this
    // two of these services would answer each other forever.
    a.send("PRIVMSG *mimid :\x01TIME\x01").await;
    assert!(!a.sync().await.is_empty(), "a query is answered");
    a.send("NOTICE *mimid :\x01NOSUCHVERB\x01").await;
    assert!(
        a.sync().await.is_empty(),
        "a NOTICE to the service is never answered"
    );

    // PING echoes exactly, which is what makes it a round trip.
    a.send("PRIVMSG *mimid :\x01PING 1473523796 918320\x01")
        .await;
    let replies = a.sync().await;
    let pong = replies
        .iter()
        .find(|m| m.command == "NOTICE" && m.text().contains("PING"))
        .unwrap_or_else(|| panic!("{replies:#?}"));
    assert!(
        pong.text().contains("1473523796 918320"),
        "the same parameters: {pong:#?}"
    );

    // A lower-case verb is the same query (§2), and the final delimiter
    // is optional on what arrives.
    a.send("PRIVMSG *mimid :\x01version").await;
    let replies = a.sync().await;
    assert!(
        replies
            .iter()
            .any(|m| m.command == "NOTICE" && m.text().contains("VERSION mimid")),
        "{replies:#?}"
    );

    // The registry calls FINGER and USERINFO "largely obsolete" and this
    // service answers both anyway (Mark 2026-11-29): a nick whose
    // purpose is to be asked should answer when asked.
    for obsolete in ["FINGER", "USERINFO"] {
        a.send(&format!("PRIVMSG *mimid :\x01{obsolete}\x01")).await;
        let replies = a.sync().await;
        assert!(
            replies
                .iter()
                .any(|m| m.command == "NOTICE" && m.text().contains(obsolete)),
            "{obsolete} is answered: {replies:#?}"
        );
    }

    // DCC is the registry's remaining message, and to the service nick
    // it is answered with an ERRMSG rather than taken: a file has to
    // land in a room and this nick is not one. The same query to a
    // channel or a contact is taken and becomes an attachment, which
    // a_clients_dcc_send_becomes_an_attachment covers.
    a.send("PRIVMSG *mimid :\x01DCC SEND x 1 2\x01").await;
    let replies = a.sync().await;
    assert!(
        replies
            .iter()
            .any(|m| m.command == "NOTICE" && m.text().contains("ERRMSG DCC")),
        "{replies:#?}"
    );

    // A CTCP to a peer that no MIMI room can carry is said rather than
    // dropped (decision mimid-cr4a as extended): §4's SHOULD is about a
    // client that receives an unexpected message, so this direction was
    // never covered by it, and a service nick that answers ERRMSG while
    // a peer target swallows the same query is the asymmetry it removes.
    // It is a NOTICE from the service, not an ERRMSG, which would
    // purport to come from the peer.
    let peer = "mimi://far.example/u/zoe";
    for query in ["VERSION", "TIME", "PING 1234", "SOURCE"] {
        a.send(&format!("PRIVMSG {peer} :\x01{query}\x01")).await;
        let said = a.sync().await;
        let told: Vec<&Msg> = said
            .iter()
            .filter(|m| m.command == "NOTICE" && m.text().contains("was not sent"))
            .collect();
        assert_eq!(told.len(), 1, "{query}: {said:#?}");
        assert!(told[0].source.starts_with("*mimid!"), "{}", told[0].raw);
        assert!(
            told[0].text().contains(query.split(' ').next().unwrap()),
            "it names the query: {}",
            told[0].raw
        );
        // Nothing was sent to the peer, and no room was opened for it.
        assert!(
            said.iter().all(|m| m.command != "PRIVMSG"),
            "{query}: {said:#?}"
        );
    }

    // A CTCP in a NOTICE is a reply already, so it is never answered:
    // answering one would loop.
    a.send(&format!("NOTICE {peer} :\x01VERSION mine\x01"))
        .await;
    let said = a.sync().await;
    assert!(
        said.iter().all(|m| !m.text().contains("was not sent")),
        "a reply is not answered: {said:#?}"
    );

    alice.stop().await;
}

/// The service hands an attachment to this client over DCC, and the
/// bytes that arrive are the bytes that were sent.
///
/// Oracles: ircdocs-dcc.md §"DCC Query Syntax" for `DCC SEND <filename>
/// <host> <port>` and for `<host>` being "the positive integer that is
/// the IP address in network byte order"; §"DCC SEND" for accepting
/// being "open a TCP connection to the given port", after which "the
/// sending client sends the raw bytes of the file".
/// draft-oakley-irc-ctcp-02 §2 for the query being a PRIVMSG.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_offers_an_attachment_over_dcc() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let jmap = alice.client().await;
    let mut a = register(&alice, &CAPS).await;

    // A room with an attachment in it, made the way attachments are.
    let chat = jmap
        .create(
            "Chat",
            serde_json::json!({"kind": "group", "name": "files", "memberIds": []}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let content = b"the bytes of the file, and nothing else".to_vec();
    let url = jmap.session["uploadUrl"]
        .as_str()
        .unwrap()
        .replace("{accountId}", &jmap.account);
    let uploaded: serde_json::Value = serde_json::from_slice(
        &jmap
            .http
            .post(url)
            .bearer_auth(alice.token())
            .header("content-type", "application/octet-stream")
            .body(content.clone())
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let blob = uploaded["blobId"].as_str().unwrap().to_owned();
    jmap.create(
        "Message",
        serde_json::json!({"chatId": chat, "body": "here it is",
               "sentAt": "2026-11-29T12:00:00Z",
               "attachments": [{"blobId": blob, "filename": "a report.bin",
               "contentType": "application/octet-stream", "size": content.len(),
               "sha256": blob.strip_prefix('s').unwrap()}]}),
    )
    .await;

    // The client sees it, and its msgid is what the service command takes.
    a.send("JOIN #files").await;
    let shown = a
        .until("the message with the attachment", |m| {
            m.command == "PRIVMSG" && m.text().contains("here it is")
        })
        .await;
    let msgid = shown.tags["msgid"].clone();

    // Ask for it over DCC. The offer is a PRIVMSG, not a NOTICE.
    a.send(&format!("MIMID dcc #files {msgid}")).await;
    // Bounded on the other outcome and not on a clock: the service
    // answers something to every command it is given, so an unknown one
    // arrives as a NOTICE from its nick. Without that, a missing `dcc`
    // command would hang here rather than fail (bead mimid-67e0).
    let offer = loop {
        let msg = a.line().await;
        if msg.command == "PRIVMSG" && msg.text().contains("DCC SEND") {
            break msg;
        }
        assert!(
            !(msg.command == "NOTICE" && msg.source.starts_with("*mimid!")),
            "the service answered instead of offering: {msg:#?}"
        );
    };
    let body = offer.text().trim_matches('\x01').to_owned();
    let mut parts = body.split_whitespace();
    assert_eq!(parts.next(), Some("DCC"));
    assert_eq!(parts.next(), Some("SEND"));
    // The space in "a report.bin" cannot survive a space-separated
    // grammar that defines no quoting, so it is replaced.
    assert_eq!(parts.next(), Some("a_report.bin"), "{body}");
    let host: u32 = parts.next().unwrap().parse().expect("a packed address");
    let port: u16 = parts.next().unwrap().parse().expect("a port");
    let address = std::net::SocketAddr::from((std::net::Ipv4Addr::from(host), port));
    assert!(address.ip().is_loopback(), "local to this host: {address}");

    // Accepting is connecting, and then the bytes arrive.
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut got = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut got)
        .await
        .unwrap();
    assert_eq!(got, content, "the file that was attached");

    alice.stop().await;
}

/// Asks for `msgid` over DCC; the next DCC SEND, or `None` if the
/// service refuses because the connection's transfers are full.
async fn next_offer(a: &mut Irc, msgid: &str) -> Option<Msg> {
    a.send(&format!("MIMID dcc #files {msgid}")).await;
    loop {
        let msg = a.line().await;
        if msg.command == "PRIVMSG" && msg.text().contains("DCC SEND") {
            return Some(msg);
        }
        if msg.command == "NOTICE"
            && msg.source.starts_with("*mimid!")
            && msg.text().contains("too many DCC transfers")
        {
            return None;
        }
    }
}

/// The address a DCC SEND offer names.
fn offer_address(offer: &Msg) -> std::net::SocketAddr {
    let body = offer.text().trim_matches('\x01').to_owned();
    let mut parts = body.split_whitespace();
    assert_eq!(parts.next(), Some("DCC"));
    assert_eq!(parts.next(), Some("SEND"));
    let _name = parts.next();
    let host: u32 = parts.next().unwrap().parse().unwrap();
    let port: u16 = parts.next().unwrap().parse().unwrap();
    std::net::SocketAddr::from((std::net::Ipv4Addr::from(host), port))
}

/// Bead mimid-hehk.131: a connection's DCC offers are capped, refused
/// before a listener is bound or a DCC line is sent, and the slot of a
/// finished transfer is free for the next offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dcc_offers_are_capped_per_connection_and_reaped() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let jmap = alice.client().await;
    let mut a = register(&alice, &CAPS).await;

    // A room with an attachment, made the way attachments are.
    let chat = jmap
        .create(
            "Chat",
            serde_json::json!({"kind": "group", "name": "files", "memberIds": []}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let content = b"the bytes of the file, and nothing else".to_vec();
    let url = jmap.session["uploadUrl"]
        .as_str()
        .unwrap()
        .replace("{accountId}", &jmap.account);
    let uploaded: serde_json::Value = serde_json::from_slice(
        &jmap
            .http
            .post(url)
            .bearer_auth(alice.token())
            .header("content-type", "application/octet-stream")
            .body(content.clone())
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let blob = uploaded["blobId"].as_str().unwrap().to_owned();
    jmap.create(
        "Message",
        serde_json::json!({"chatId": chat, "body": "here it is",
               "sentAt": "2026-11-29T12:00:00Z",
               "attachments": [{"blobId": blob, "filename": "a.bin",
               "contentType": "application/octet-stream", "size": content.len(),
               "sha256": blob.strip_prefix('s').unwrap()}]}),
    )
    .await;
    a.send("JOIN #files").await;
    let shown = a
        .until("the message with the attachment", |m| {
            m.command == "PRIVMSG" && m.text().contains("here it is")
        })
        .await;
    let msgid = shown.tags["msgid"].clone();

    // Every offer within the cap gets its listener and its line.
    let mut addresses = Vec::new();
    for _ in 0..mimid_agent_irc::MAX_DCC_TRANSFERS_PER_CONNECTION {
        let offer = next_offer(&mut a, &msgid)
            .await
            .expect("an offer within the cap");
        addresses.push(offer_address(&offer));
    }
    let listeners = common::listening_sockets();

    // Past it: a service notice, no DCC line and no listener, however
    // often the client asks.
    for _ in 0..3 {
        assert!(
            next_offer(&mut a, &msgid).await.is_none(),
            "an offer past the cap was made"
        );
        let after = a.sync().await;
        assert!(
            !after.iter().any(|m| m.text().contains("DCC SEND")),
            "a refused offer was sent: {after:#?}"
        );
    }
    assert_eq!(
        common::listening_sockets(),
        listeners,
        "a refused offer left a listener behind"
    );

    // One finishes: its slot is free for the next offer.
    let mut stream = tokio::net::TcpStream::connect(addresses[0]).await.unwrap();
    let mut got = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut got)
        .await
        .unwrap();
    assert_eq!(got, content, "the file that was attached");
    let mut freed = None;
    for _ in 0..100 {
        if let Some(offer) = next_offer(&mut a, &msgid).await {
            freed = Some(offer);
            break;
        }
        tokio::task::yield_now().await;
    }
    let offer = freed.expect("a finished transfer did not free its slot");
    assert!(offer.text().contains("DCC SEND"), "{offer:#?}");

    alice.stop().await;
}

/// A client's own DCC SEND becomes an attachment of the room, and one
/// naming any other address is refused rather than connected to.
///
/// Oracles: ircdocs-dcc.md §"DCC Query Syntax" for the query's shape
/// and the packed IPv4 host, §"DCC SEND" for the sender writing "the
/// raw bytes of the file" once connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clients_dcc_send_becomes_an_attachment() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let jmap = alice.client().await;
    let mut a = register(&alice, &CAPS).await;
    a.send("JOIN #files").await;
    a.until_command("366").await;

    // The client listens, as the sending side of a DCC SEND does.
    let content = b"what the client is sending".to_vec();
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let serving = content.clone();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::AsyncWriteExt;
            let _ = stream.write_all(&serving).await;
        }
    });
    let packed = u32::from(std::net::Ipv4Addr::LOCALHOST);
    a.send(&format!(
        "PRIVMSG #files :\x01DCC SEND sent.bin {packed} {}\x01",
        address.port()
    ))
    .await;
    let said = a
        .until("the service's word on the transfer", |m| {
            m.command == "NOTICE" && m.source.starts_with("*mimid!")
        })
        .await;
    assert!(
        said.text().contains("sent sent.bin as an attachment"),
        "{said:#?}"
    );

    // It is a real attachment of a real message, with the bytes.
    let messages = jmap.get("Message", None).await;
    let attached = messages
        .iter()
        .find_map(|m| m["attachments"].as_array().and_then(|a| a.first()))
        .unwrap_or_else(|| panic!("{messages:#?}"));
    assert_eq!(
        attached["filename"],
        serde_json::json!("sent.bin"),
        "{attached}"
    );
    assert_eq!(
        attached["size"],
        serde_json::json!(content.len()),
        "{attached}"
    );

    // An address that is neither this connection nor loopback is
    // refused: the agent does not dial what a line of text names.
    a.send("PRIVMSG #files :\x01DCC SEND evil.bin 134744072 9\x01")
        .await;
    let said = a
        .until("a refusal", |m| {
            m.command == "NOTICE" && m.source.starts_with("*mimid!")
        })
        .await;
    assert!(said.text().contains("not taken"), "{said:#?}");

    alice.stop().await;
}

/// XDCC numbers the attachments and hands over the one asked for by
/// number, which is how a file-serving bot is addressed (bead
/// mimid-kcea).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xdcc_numbers_the_attachments_and_sends_one() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let jmap = alice.client().await;
    let mut a = register(&alice, &CAPS).await;

    // Nothing to list before anything is attached.
    a.send("MIMID xdcc list").await;
    let empty = a.until("the empty list", |m| m.command == "NOTICE").await;
    assert!(empty.text().contains("no attachments"), "{empty:#?}");

    let chat = jmap
        .create(
            "Chat",
            serde_json::json!({"kind": "group", "name": "packs", "memberIds": []}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let content = b"pack one".to_vec();
    let url = jmap.session["uploadUrl"]
        .as_str()
        .unwrap()
        .replace("{accountId}", &jmap.account);
    let uploaded: serde_json::Value = serde_json::from_slice(
        &jmap
            .http
            .post(url)
            .bearer_auth(alice.token())
            .header("content-type", "application/octet-stream")
            .body(content.clone())
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let blob = uploaded["blobId"].as_str().unwrap().to_owned();
    jmap.create(
        "Message",
        serde_json::json!({"chatId": chat, "body": "a file",
               "sentAt": "2026-11-29T12:00:00Z",
               "attachments": [{"blobId": blob, "filename": "pack.bin",
               "contentType": "application/octet-stream", "size": content.len(),
               "sha256": blob.strip_prefix('s').unwrap()}]}),
    )
    .await;
    a.send("JOIN #packs").await;
    a.until_command("366").await;

    // It is numbered from one, and named.
    a.send("MIMID xdcc list").await;
    let listed = a
        .until("the pack list", |m| {
            m.command == "NOTICE" && m.text().contains("#1")
        })
        .await;
    assert!(listed.text().contains("pack.bin"), "{listed:#?}");
    assert!(listed.text().contains("#packs"), "the channel: {listed:#?}");

    // info says how big it is without offering it.
    a.send("MIMID xdcc info #1").await;
    let info = a
        .until("the pack's details", |m| {
            m.command == "NOTICE" && m.text().contains("#1")
        })
        .await;
    assert!(
        info.text().contains(&format!("{} bytes", content.len())),
        "{info:#?}"
    );

    // A number nobody listed is refused rather than guessed at.
    a.send("MIMID xdcc send #99").await;
    let refused = a.until("the refusal", |m| m.command == "NOTICE").await;
    assert!(refused.text().contains("no pack #99"), "{refused:#?}");

    // And the one asked for arrives, over the same DCC path.
    a.send("MIMID xdcc send #1").await;
    let offer = a
        .until("a DCC SEND offer", |m| {
            m.command == "PRIVMSG" && m.text().contains("DCC SEND")
        })
        .await;
    let body = offer.text().trim_matches('\x01').to_owned();
    let mut parts = body.split_whitespace().skip(2);
    assert_eq!(parts.next(), Some("pack.bin"), "{body}");
    let host: u32 = parts.next().unwrap().parse().expect("a packed address");
    let port: u16 = parts.next().unwrap().parse().expect("a port");
    let mut stream = tokio::net::TcpStream::connect(std::net::SocketAddr::from((
        std::net::Ipv4Addr::from(host),
        port,
    )))
    .await
    .unwrap();
    let mut got = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut got)
        .await
        .unwrap();
    assert_eq!(got, content, "the file the pack named");

    // `xdcc info` distinguishes a blob that cannot be read from one
    // that is no longer kept: a symlink loop is an I/O failure, and
    // removing the file altogether is the missing case.
    let path = alice.state_dir.join(mimid_agent::BLOBS_DIR).join(&blob);
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&blob, &path).unwrap();
    a.send("MIMID xdcc info #1").await;
    let info = a
        .until("the unreadable pack's details", |m| {
            m.command == "NOTICE" && m.text().contains("#1")
        })
        .await;
    assert!(
        info.text().contains("could not be read"),
        "an I/O failure is not reported as a missing blob: {info:#?}"
    );
    assert!(!info.text().contains("not kept here any more"), "{info:#?}");
    std::fs::remove_file(&path).unwrap();
    a.send("MIMID xdcc info #1").await;
    let info = a
        .until("the missing pack's details", |m| {
            m.command == "NOTICE" && m.text().contains("#1")
        })
        .await;
    assert!(info.text().contains("not kept here any more"), "{info:#?}");

    alice.stop().await;
}
