//! The IRC front end's identity commands and sender-trust marks, with
//! two agents (bead mimid-7n7n.10.7; docs/design/identity-trust.md §6.1;
//! decisions mimid-1wgh.207, mimid-1wgh.208, mimid-1wgh.210).
//!
//! bob runs the daemon and an IRC client; alice is two bare agents. Her
//! first device has a did:webvh credential, bob has none, so `identity`
//! shows her half with the one-sided label, and only the check line it
//! printed verifies her. Her second device has a BasicCredential, which
//! breaks bob's pin: its message is marked `[changed identity] `, the
//! notice names the `accept` line, and `accept ... basic` warns before
//! it takes effect. A device is verified by its fingerprint's first
//! group.
//!
//! Oracles: `mimid_agent_core::fingerprint` (checked against a Python
//! reproduction of libsignal's arithmetic in mimid-agent-core's
//! tests/fixtures/fingerprint) for the half and the device fingerprint,
//! computed here from alice's own keys, not read from the front end;
//! the bead and identity-trust.md §6.1 for the prefix words;
//! ~/PROJECT/IETF/specs/ircv3-message-tags.md for the tag's form.

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::irc::{Irc, Msg};
use common::webpush::{ClientKeys, FakePushService};
use common::{ALICE, BOB, Server, server};
use mimid_agent::Config;
use mimid_agent_core::fingerprint::{device_fingerprint, user_half};
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig, HostOptions};
use mimid_agent_store::record::RoomStatus;

/// bob's daemon, with `[irc]` on a free loopback port, taking any invite.
fn config(server: &Server, dir: &Path) -> Config {
    let toml = common::config_toml(server, BOB, dir, "any", "[irc]\nlisten = \"127.0.0.1:0\"\n");
    Config::parse(&toml).unwrap()
}

/// alice's bare device whose state is in `dir/name`.
async fn device(server: &Server, dir: &Path, name: &str) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[ALICE].clone(),
        user_uri: ALICE.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

/// A did:webvh log for alice listing `device`.
fn log(device: &Agent) -> DidLog {
    let signer = UpdateKey::from_seed(&[0x11; 32]);
    let key: PublicKey = device.signature_public_key().try_into().unwrap();
    DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-12-03T12:00:00Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
            portable: false,
        },
        &signer,
        &[key],
        &[ALICE.to_owned()],
    )
    .unwrap()
}

/// `agent` hosts a room named `name` and invites bob, whose daemon
/// joins it; returns its URI once bob is in.
async fn room_with_bob(agent: &mut Agent, name: &str, bob: &common::Running) -> String {
    let room = agent.host_room(&HostOptions::named(name)).await.unwrap();
    // bob's daemon publishes its KeyPackages in its runner's rounds: the
    // top-up comes before each round is published (`Store::sync_rounds`),
    // so once one round has ended they are there, and an invite that
    // fails after it fails the test.
    bob.store
        .sync_rounds()
        .wait_for(|round| round.number > 0)
        .await
        .expect("bob's runner stopped before its first round");
    agent.invite(&room, BOB).await.unwrap();
    common::until_store("bob to join", &bob.store, |s| {
        s.state()
            .rooms
            .values()
            .any(|r| r.uri == room && r.status == RoomStatus::Active)
    })
    .await;
    room
}

/// What the service said in answer to `command`.
async fn ask(irc: &mut Irc, command: &str) -> Vec<String> {
    irc.send(&format!("PRIVMSG *mimid :{command}")).await;
    irc.sync()
        .await
        .into_iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(|m| m.text().to_owned())
        .collect()
}

/// The PRIVMSG line whose text ends with `body`.
async fn line_of(irc: &mut Irc, body: &str) -> Msg {
    irc.until(body, |m| m.command == "PRIVMSG" && m.text().ends_with(body))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_verify_accept_and_marked_lines_over_irc() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let bob = common::Running::start(&config(&server, dir)).await;

    let mut a1 = device(&server, dir, "alice-1").await;
    let alice_log = log(&a1);
    let scid = alice_log.verified().scid().to_owned();
    a1.use_did_webvh_credential(alice_log.credential().unwrap())
        .await
        .unwrap();
    let one = room_with_bob(&mut a1, "one", &bob).await;

    let (mut irc, _) = Irc::register(
        bob.irc.unwrap(),
        &bob.token(),
        "bob",
        &["message-tags", "server-time"],
    )
    .await;

    // A pinned did:webvh sender: the tag says so, and there is no mark.
    a1.send_text(&one, "pinned").await.unwrap();
    let pinned = line_of(&mut irc, "pinned").await;
    assert_eq!(pinned.text(), "pinned", "{}", pinned.raw);
    assert_eq!(
        pinned
            .tags
            .get("reviewcommit.com/trust")
            .map(String::as_str),
        Some("pinned"),
        "{}",
        pinned.raw
    );

    // One-sided: alice's half, the label, the line to type.
    let half = user_half(&scid, ALICE).unwrap();
    let check = half.first_group().to_owned();
    let said = ask(&mut irc, "identity alice-a-cr3p").await;
    let text = said.join("\n");
    assert!(said.contains(&format!("    {half}")), "{text}");
    assert!(
        text.contains(&format!("Verifies {ALICE} only. {ALICE} can't verify you")),
        "{text}"
    );
    let line = format!("verify alice-a-cr3p code {check}");
    assert!(text.contains(&line), "{text}");
    let alice_print = device_fingerprint(a1.signature_public_key(), ALICE).unwrap();
    assert!(
        text.contains(&format!("{alice_print}  did:webvh  pinned, not compared")),
        "{text}"
    );

    // Nothing verifies digits not shown: no check, or another one.
    let said = ask(&mut irc, "verify alice-a-cr3p").await;
    assert!(said[0].starts_with("compare first"), "{said:?}");
    let wrong = if check == "00000" { "11111" } else { "00000" };
    let said = ask(&mut irc, &format!("verify alice-a-cr3p code {wrong}")).await;
    assert!(said[0].contains("Nothing was verified"), "{said:?}");
    let verified = |store: &mimid_agent_store::Store| {
        store
            .state()
            .people
            .values()
            .find(|p| p.user == ALICE)
            .and_then(|p| p.verified_scid.clone())
    };
    assert_eq!(verified(&bob.store), None);

    // The line identity printed.
    let said = ask(&mut irc, &line).await;
    assert!(
        said[0].starts_with(&format!("verified alice-a-cr3p's identity (SCID {scid})")),
        "{said:?}"
    );
    assert_eq!(
        said[1],
        format!("    {half}"),
        "the code verified: {said:?}"
    );
    assert_eq!(verified(&bob.store), Some(scid.clone()));
    a1.send_text(&one, "after").await.unwrap();
    let after = line_of(&mut irc, "after").await;
    assert_eq!(after.text(), "after");
    assert_eq!(
        after.tags.get("reviewcommit.com/trust").map(String::as_str),
        Some("verified"),
        "{}",
        after.raw
    );

    // A BasicCredential device of alice's breaks the pin: marked.
    let mut basic = device(&server, dir, "alice-basic").await;
    let two = room_with_bob(&mut basic, "two", &bob).await;
    basic.send_text(&two, "from basic").await.unwrap();
    let marked = line_of(&mut irc, "from basic").await;
    assert_eq!(
        marked.text(),
        "[changed identity] from basic",
        "{}",
        marked.raw
    );
    assert_eq!(
        marked
            .tags
            .get("reviewcommit.com/trust")
            .map(String::as_str),
        Some("changed")
    );
    // The identity notice names the command that acts on it.
    let names_accept = |m: &Msg| {
        m.command == "NOTICE" && m.text().contains("/msg *mimid accept alice-a-cr3p basic")
    };
    if !irc.seen.iter().any(names_accept) {
        irc.until("the identity notice's accept line", names_accept)
            .await;
    }

    // The downgrade warns first and does nothing until confirmed.
    let said = ask(&mut irc, "accept alice-a-cr3p basic").await;
    assert!(said[0].starts_with("WARNING"), "{said:?}");
    assert_eq!(said[2], "To go ahead: accept alice-a-cr3p basic confirm");
    assert!(
        bob.store.comparison_code(ALICE).await.is_ok(),
        "still pinned"
    );
    let said = ask(&mut irc, "accept alice-a-cr3p basic confirm").await;
    assert!(
        said[0].starts_with("accepted alice-a-cr3p without a did:webvh identity"),
        "{said:?}"
    );
    // The command saves before it answers, so its notice follows the
    // answer at once rather than with some later sync (bead
    // mimid-hehk.327): `ask` reads it among these lines, and no later
    // answer starts with it.
    assert!(
        said.iter().any(|l| l.starts_with(&format!(
            "Security warning from your mimid agent: you accepted {ALICE} without"
        ))),
        "{said:?}"
    );

    // A device by its fingerprint's first group.
    common::until_store("the basic device's record", &bob.store, |s| {
        s.state()
            .clients
            .values()
            .any(|c| c.user == ALICE && c.binding == mimid_agent_core::SenderBinding::Basic)
    })
    .await;
    let basic_print = device_fingerprint(basic.signature_public_key(), ALICE).unwrap();
    let said = ask(&mut irc, "devices alice-a-cr3p").await;
    let text = said.join("\n");
    assert!(text.contains(&basic_print.to_string()), "{text}");
    let said = ask(&mut irc, "verify alice-a-cr3p 1234").await;
    assert!(
        said[0].starts_with("give at least the first 5 digits"),
        "{said:?}"
    );
    let said = ask(
        &mut irc,
        &format!("verify alice-a-cr3p {}", basic_print.first_group()),
    )
    .await;
    assert_eq!(
        said,
        [
            format!("verified the device of alice-a-cr3p with fingerprint {basic_print}"),
            format!(
                "Notice from your mimid agent: you verified the device of {ALICE} with \
                 fingerprint {} ...",
                basic_print.first_group()
            ),
        ],
        "the answer, then the notice its save published"
    );
    basic.send_text(&two, "basic again").await.unwrap();
    let again = line_of(&mut irc, "basic again").await;
    assert_eq!(again.text(), "basic again", "{}", again.raw);
    assert_eq!(
        again.tags.get("reviewcommit.com/trust").map(String::as_str),
        Some("verified")
    );

    drop(irc);
    bob.stop().await;
}

/// Has `second`, a device of alice's whose first device recorded `room`
/// as accepted, join it by external Commit.
///
/// A poll that read something is followed at once by another look; one
/// that read nothing waits for the server to change or `second`'s live
/// stream to have something. No refutation: the join has no outcome
/// that decides against it, so a join that never comes hangs, bounded
/// by the CI job (bead mimid-67e0).
async fn join_own_room(server: &Server, second: &mut Agent, room: &str) {
    let mut look = server.look().wake(second.stream_wake());
    loop {
        second.join_own_rooms().await.unwrap();
        if second
            .rooms()
            .iter()
            .any(|r| r.uri == room && r.status == mimid_agent_core::RoomStatus::Active)
        {
            return;
        }
        if second.poll().await.unwrap().is_empty() {
            look.again(&format!("alice's second device to join {room}"))
                .await;
        }
    }
}

/// Regression test for bead mimid-7n7n.28: a new device of a contact who
/// shares three rooms with bob is one NOTICE on IRC from the `mimid`
/// service, addressed to bob's nick (step 2, Mark's 1A; step 1 sent it
/// from the server), and one notice in his store, in the system Chat and
/// in none of the rooms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_in_several_shared_rooms_is_one_service_notice() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let bob = common::Running::start(&config(&server, dir)).await;

    let mut a1 = device(&server, dir, "alice-1").await;
    let mut rooms = Vec::new();
    for name in ["one", "two", "three"] {
        rooms.push(room_with_bob(&mut a1, name, &bob).await);
    }
    let (mut irc, burst) = Irc::register(
        bob.irc.unwrap(),
        &bob.token(),
        "bob",
        &["message-tags", "server-time"],
    )
    .await;
    let nick = burst
        .iter()
        .find(|m| m.command == "001")
        .expect("001")
        .params[0]
        .clone();
    a1.send_text(&rooms[0], "the latest message").await.unwrap();
    line_of(&mut irc, "the latest message").await;

    a1.join_own_rooms().await.unwrap();
    let mut a2 = device(&server, dir, "alice-2").await;
    for room in &rooms {
        join_own_room(&server, &mut a2, room).await;
    }
    let print = device_fingerprint(a2.signature_public_key(), ALICE).unwrap();
    let text = mimid_agent_store::notice::new_device_notice(ALICE, Some(print.digits()), false);
    // The notice's first line: a long text is split to fit.
    let is_notice =
        |m: &Msg| m.command == "NOTICE" && m.text().contains("has a device not seen before");
    if !irc.seen.iter().any(is_notice) {
        irc.until("the new-device notice", is_notice).await;
    }
    // Every epoch of the three joins seen by bob's daemon, then the rest
    // of what IRC was sent.
    let epochs: Vec<u64> = {
        let mut out = Vec::new();
        for room in &rooms {
            out.push(a2.epoch(room).unwrap());
        }
        out
    };
    for (room, epoch) in rooms.iter().zip(epochs) {
        common::until_probe("bob at alice's epoch", &bob.store, || async {
            (bob.store.agent().lock().await.epoch(room).unwrap() >= epoch).then_some(())
        })
        .await;
    }
    irc.sync().await;
    let shown: Vec<&Msg> = irc.seen.iter().filter(|m| is_notice(m)).collect();
    assert_eq!(shown.len(), 1, "{shown:#?}");
    assert_eq!(shown[0].params[0], nick, "to the user: {}", shown[0].raw);
    assert!(
        shown[0].source.starts_with("*mimid!mimid@"),
        "from the service: {}",
        shown[0].raw
    );
    let stored: Vec<bool> = {
        let state = bob.store.state();
        state
            .messages
            .values()
            .filter(|m| m.body == text)
            .map(|m| state.in_system_chat(m))
            .collect()
    };
    assert_eq!(stored, [true], "one, in the system Chat");

    drop(irc);
    bob.stop().await;
}

/// Regression test for bead mimid-hehk.126: the lines for an edit, a
/// reaction and a retraction from a device of alice's that bob has not
/// verified carry the mark its new message would, though the messages
/// they change came from her verified device. Without message-redaction
/// the retraction is the server's NOTICE; without the fix the edit was
/// `(edited) <text>` with no prefix and no tag. A Web Push of the same
/// device's message naming bob carries the prefix too (oracle for the
/// push: soju.im/webpush, the body one IRC line, as in irc_v2.rs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unverified_devices_edit_reaction_and_retraction_are_marked() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let bob = common::Running::start(&config(&server, dir)).await;
    let mut a1 = device(&server, dir, "alice-1").await;
    let one = room_with_bob(&mut a1, "one", &bob).await;
    let (mut irc, burst) = Irc::register(
        bob.irc.unwrap(),
        &bob.token(),
        "bob",
        &["message-tags", "server-time", "soju.im/webpush"],
    )
    .await;
    let nick = burst
        .iter()
        .find(|m| m.command == "001")
        .expect("001")
        .params[0]
        .clone();
    let mut service = FakePushService::start(201).await;
    let endpoint = format!("http://{}/push/bob-phone", service.addr);
    let keys = ClientKeys::new();
    irc.send(&format!(
        "WEBPUSH REGISTER {endpoint} {}",
        keys.register_keys()
    ))
    .await;
    irc.until_command("WEBPUSH").await;
    let trust = |m: &Msg| m.tags.get("reviewcommit.com/trust").cloned();

    let key = mimid_agent_core::fingerprint::client_id(a1.signature_public_key()).to_string();
    common::until_store("alice's first device's record", &bob.store, |s| {
        s.state().clients.contains_key(&key)
    })
    .await;
    assert!(bob.store.verify_client(&key).await.unwrap());
    let edited = a1.send_text(&one, "to edit").await.unwrap();
    let reacted = a1.send_text(&one, "to react to").await.unwrap();
    let retracted = a1.send_text(&one, "to retract").await.unwrap();
    let last = line_of(&mut irc, "to retract").await;
    assert_eq!(trust(&last).as_deref(), Some("verified"), "{}", last.raw);

    a1.join_own_rooms().await.unwrap();
    let mut a2 = device(&server, dir, "alice-2").await;
    join_own_room(&server, &mut a2, &one).await;

    a2.send_edit(&one, &edited.message_id, "edited by two", false)
        .await
        .unwrap();
    let edit = line_of(&mut irc, "edited by two").await;
    assert_eq!(
        edit.text(),
        "[unverified device] (edited) edited by two",
        "{}",
        edit.raw
    );
    assert_eq!(trust(&edit).as_deref(), Some("unverified"), "{}", edit.raw);

    a2.send_reaction(&one, &reacted.message_id, "+1")
        .await
        .unwrap();
    let react = irc
        .until("the reaction", |m| {
            m.command == "TAGMSG" && m.tags.contains_key("+draft/react")
        })
        .await;
    assert_eq!(
        trust(&react).as_deref(),
        Some("unverified"),
        "{}",
        react.raw
    );

    a2.send_retraction(&one, &retracted.message_id, false)
        .await
        .unwrap();
    let retraction = irc
        .until("the retraction", |m| {
            m.command == "NOTICE" && m.text().ends_with("retracted a message")
        })
        .await;
    assert!(
        retraction.text().starts_with("[unverified device] "),
        "{}",
        retraction.raw
    );
    assert_eq!(
        trust(&retraction).as_deref(),
        Some("unverified"),
        "{}",
        retraction.raw
    );

    // The first message pushed: nothing before named bob.
    a2.send_text(&one, &format!("{nick}: from two"))
        .await
        .unwrap();
    let pushed = service.next().await;
    let line = Msg::parse(&String::from_utf8(keys.decrypt(&pushed.body)).unwrap());
    assert_eq!(
        line.text(),
        format!("[unverified device] {nick}: from two"),
        "{}",
        line.raw
    );

    drop(irc);
    bob.stop().await;
}
