//! The service's `edit` over IRC (bead mimid-1wgh.138.12), through
//! `/msg *mimid`, the raw verb `MIMID` and `SQUERY`, against two daemons
//! on one in-process mimid server (a.example).
//!
//! Oracles: mimi-content-10 §5.5 (an edit is a new message whose
//! `replaces` names the first version) and §9.3 (receivers let only the
//! original sender edit a message), read where they land: bob's agent,
//! which decodes what reached it and keeps the new version on the first
//! version's record; and alice's records, which a refused edit must not
//! change.

#![forbid(unsafe_code)]

mod common;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Running, config, server};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_core::HostOptions;
use mimid_agent_store::Store;
use mimid_agent_store::record::Message;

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

/// The message of `store` whose msgid is `msgid`.
fn by_msgid(store: &Store, msgid: &str) -> Option<Message> {
    store
        .state()
        .messages()
        .values()
        .find(|m| m.sender_msg_id == msgid)
        .cloned()
}

/// The msgid of the message `store` holds with body `body`, once the hub
/// has taken it.
async fn msgid_of(store: &Store, body: &str) -> String {
    common::until_store(body, store, |s| {
        s.state()
            .messages()
            .values()
            .any(|m| m.body == body && m.mimi_id.is_some())
    })
    .await;
    store
        .state()
        .messages()
        .values()
        .find(|m| m.body == body)
        .unwrap()
        .sender_msg_id
        .clone()
}

/// The service's one NOTICE answering `line`, sent by `irc`.
async fn answer(irc: &mut Irc, line: &str) -> String {
    irc.send(line).await;
    let lines = irc.sync().await;
    let said: Vec<&Msg> = lines
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source == SERVICE)
        .collect();
    assert_eq!(said.len(), 1, "{line}: {lines:#?}");
    said[0].text().to_owned()
}

/// alice edits her own line three ways and bob's agent keeps each new
/// version, his IRC client shown it as an `(edited)` line; editing
/// bob's line, and naming no message, is refused with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edit_own_message_through_the_service() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let caps = ["message-tags"];
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &caps).await;
    let (mut b, _) = Irc::register(bob.irc.unwrap(), &bob.token(), "bob", &caps).await;
    {
        let mut agent = alice.store.agent().lock().await;
        let room = agent.host_room(&HostOptions::named("notes")).await.unwrap();
        agent.invite(&room, BOB).await.unwrap();
    }
    alice.store.sync().await.unwrap();
    a.until("alice's JOIN #notes", |m| {
        m.command == "JOIN" && m.source == ALICE_MASK
    })
    .await;
    b.until("bob's JOIN #notes", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;

    a.send("PRIVMSG #notes :a first draft").await;
    let mine = msgid_of(&alice.store, "a first draft").await;
    b.until("alice's line at bob's client", |m| {
        m.command == "PRIVMSG" && m.text() == "a first draft"
    })
    .await;
    b.send("PRIVMSG #notes :bob's own line").await;
    let his = msgid_of(&alice.store, "bob's own line").await;

    for (asked, text) in [
        (
            format!("PRIVMSG *mimid :edit #notes {mine} hello world"),
            "hello world",
        ),
        // MIMID's trailing form keeps the text's spaces; its separate
        // parameters would be joined by one.
        (
            format!("MIMID :edit #notes {mine} hello,  world"),
            "hello,  world",
        ),
        (
            format!("SQUERY *mimid :edit #notes {mine} hello, world!"),
            "hello, world!",
        ),
    ] {
        let said = answer(&mut a, &asked).await;
        assert!(
            said.starts_with(&format!("#notes: edited your message {mine}"))
                && said.contains("mimi-content-10 §5.5"),
            "{asked}: {said}"
        );
        common::until_store("the new version at bob's", &bob.store, |s| {
            by_msgid(s, &mine).is_some_and(|m| m.body == text && m.edited_at.is_some())
        })
        .await;
        let shown = b
            .until("the (edited) line at bob's client", |m| {
                m.command == "PRIVMSG" && m.text().starts_with("(edited) ")
            })
            .await;
        assert_eq!(
            (shown.source.as_str(), shown.text()),
            (ALICE_MASK, format!("(edited) {text}").as_str())
        );
        assert_eq!(shown.tags.get("+draft/reply"), Some(&mine));
    }
    let at_bob = by_msgid(&bob.store, &mine).unwrap();
    assert_eq!(at_bob.aliases.len(), 3, "one alias per version");

    // bob's line is his: refused before anything is sent.
    let said = answer(&mut a, &format!("MIMID edit #notes {his} rewritten")).await;
    assert!(
        said.contains("is not yours") && said.contains("mimi-content-10 §9.3"),
        "{said}"
    );
    let kept = by_msgid(&alice.store, &his).unwrap();
    assert_eq!(kept.body, "bob's own line");
    assert!(kept.aliases.is_empty() && kept.edited_at.is_none());

    let said = answer(&mut a, "PRIVMSG *mimid :edit #notes not-a-message x").await;
    assert_eq!(said, "not-a-message is no message of #notes");
    let said = answer(&mut a, "PRIVMSG *mimid :edit #nowhere x y").await;
    assert_eq!(said, "#nowhere: no such channel here");
    let said = answer(&mut a, &format!("PRIVMSG *mimid :edit #notes {mine}")).await;
    assert_eq!(said, "usage: edit #channel <msgid> <text>");

    alice.stop().await;
    bob.stop().await;
}
