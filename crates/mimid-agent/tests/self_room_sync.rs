//! Blocks and contact names shared between two of alice's daemons through
//! her self room (docs/design/self-room.md §2.1, §5.3, §10; bead
//! mimid-7n7n.23.7), on one in-process mimid server with bob as a plain
//! agent: a block made on device A reaches device B, which drops what bob
//! sends from then on, and an unblock lets the next message through; a
//! rename on A shows on B through JMAP and IRC; a contact added on A
//! appears on B and a forget on A removes it there, and an older
//! "present" applied afterwards does not bring it back; nothing B received
//! is sent back; and a block followed by a forget on A leaves bob blocked
//! on both, with no contact for him and no Block op sent for the forget
//! (decision mimid-1wgh.251). A send refused because the self room moved
//! on goes once the daemon's runner has read the Commit, which only the
//! runner's round announces (bead mimid-67e0.3).
//!
//! Oracles: what B's front ends show, read through them as a client
//! would (JMAP `ChatContact/get`, IRC `METADATA GET`); which of bob's
//! texts B stored, bounded by a later text of A's in the same room, which
//! the journal delivers after it (binary-live-stream.md §6.3); for no
//! echo, A's registers: anything B sent back would reach A, with a newer
//! version, before B's own later change does, since B's queue is sent in
//! order.

#![forbid(unsafe_code)]

mod common;

use std::path::Path;
use std::sync::Arc;

use common::irc::Irc;
use common::{ALICE, BOB, Outcome, Running, Server, config_toml, server, until_store};
use mimid_agent::{Config, Daemon};
use mimid_agent_core::{Agent, AgentConfig, AgentError, Event};
use mimid_agent_store::Store;
use mimid_agent_store::self_state::codec::{Contact, Op, Version, VersionedEntry};
use mimid_agent_store::self_state::merge::Key;

const CAROL: &str = "mimi://a.example/u/carol";

/// The IRCv3 capabilities `METADATA` needs (ircv3-metadata.md).
const METADATA_CAPS: [&str; 5] = [
    "message-tags",
    "server-time",
    "echo-message",
    "batch",
    "draft/metadata-2",
];

/// A device of alice's whose files are under `dir`, with IRC on, every
/// invite joined and `[self_room] enabled`.
fn device_config(server: &Server, dir: &Path) -> Config {
    std::fs::create_dir_all(dir).unwrap();
    Config::parse(&config_toml(
        server,
        ALICE,
        dir,
        "any",
        "[irc]\nlisten = \"127.0.0.1:0\"\n[self_room]\nenabled = true\n",
    ))
    .unwrap()
}

/// bob's agent, its state under `dir/bob`.
async fn bob_agent(server: &Server, dir: &Path) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[BOB].clone(),
        user_uri: BOB.to_owned(),
        state_dir: dir.join("bob"),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

/// The rooms the server records as accepted by alice (decision
/// mimid-1wgh.63): what another device of hers finds and joins.
async fn accepted_rooms(server: &Server) -> Vec<String> {
    let (_, chats) = server.store.projection_chats(ALICE).await.unwrap();
    chats
        .into_iter()
        .filter(|chat| {
            chat.private_metadata.as_deref().is_some_and(|text| {
                let value: serde_json::Value = serde_json::from_str(text).unwrap();
                value["mimid.reviewcommit.com"] == serde_json::json!({"accepted": true})
            })
        })
        .map(|chat| chat.room_id)
        .collect()
}

/// Syncs each of `stores` by hand until `ready` holds: for what no
/// change of a store's feed announces (a hidden room, a self-state
/// version, a record on the server), the test's own sync does the work
/// and then reads. Woken by the server, by what the stores write and by
/// their runners' rounds that read something; not by a daemon's stream
/// or `sync_wanted`, which its runner takes (beads mimid-67e0,
/// mimid-67e0.3).
async fn settle(
    server: &Server,
    what: &str,
    stores: &[&Store],
    mut ready: impl AsyncFnMut() -> bool,
) {
    let mut look = stores
        .iter()
        .fold(server.look(), |look, store| look.feed(store).rounds(store));
    look.until(what, async || {
        for store in stores {
            store.sync().await.unwrap();
        }
        if ready().await {
            Outcome::Ready(())
        } else {
            Outcome::Waiting
        }
    })
    .await;
}

/// Polls `agent` until a poll reads nothing: one change at the server can
/// take several polls (a Commit, then what came after it), so a poll that
/// read something is followed by another at once. Gives each event to
/// `seen`.
async fn drain(agent: &mut Agent, mut seen: impl FnMut(&mut Agent, Event)) {
    loop {
        let events = agent.poll().await.unwrap();
        if events.is_empty() {
            return;
        }
        for event in events {
            seen(agent, event);
        }
    }
}

/// What a refused send means for a wait to send: `epochTooOld` is the
/// sender being behind the room (protocol-07 §5.4), which reading it
/// cures; anything else decides that the send will not go.
fn sent<T>(what: &str, outcome: Result<T, AgentError>) -> Outcome<()> {
    match outcome {
        Ok(_) => Outcome::Ready(()),
        Err(AgentError::Refused { reason, .. }) if reason == "epochTooOld" => Outcome::Waiting,
        Err(error) => Outcome::Refuted(format!("{what}: {error}")),
    }
}

/// bob says `text` in `room`, once he has read the room up to now: a
/// send in an epoch the room has left is refused, so he reads and tries
/// again, woken by the server or by his own stream.
async fn bob_says(server: &Server, bob: &mut Agent, room: &str, text: &str) {
    let wake = bob.stream_wake();
    server
        .look()
        .wake(wake)
        .until(&format!("bob to say {text:?}"), async || {
            drain(bob, |_, _| {}).await;
            sent(text, bob.send_text(room, text).await)
        })
        .await;
}

/// alice says `text` in `room` from the device of `store`, as bob does,
/// syncing the device by hand before each try.
///
/// Woken by the server, the store's feed and its runner's rounds that
/// read something, not by the daemon's stream, whose wake-ups its runner
/// takes. A Commit whose `Deliver` reaches the daemon only after this
/// sync looked is read by the runner, which may write no record for it:
/// that round is the wake-up (bead mimid-67e0.3).
async fn alice_says(server: &Server, store: &Store, room: &str, text: &str) {
    server
        .look()
        .feed(store)
        .rounds(store)
        .until(&format!("alice to say {text:?}"), async || {
            store.sync().await.unwrap();
            sent(text, store.agent().lock().await.send_text(room, text).await)
        })
        .await;
}

fn stored(store: &Store, text: &str) -> bool {
    store.state().messages.values().any(|m| m.body == text)
}

/// The person record of `user` in `store`: (key, display name, blocked).
fn person(store: &Store, user: &str) -> Option<(String, Option<String>, bool)> {
    store
        .state()
        .people
        .values()
        .find(|p| p.user == user)
        .map(|p| (p.key.clone(), p.display_name.clone(), p.blocked))
}

/// The version `store`'s register under `key` holds.
fn version(store: &Store, key: &Key) -> Option<Version> {
    store.self_state().get(key).map(VersionedEntry::version)
}

/// bob's ChatContact as a JMAP client of the daemon of `store` reads it,
/// once `ready` holds of it: the front end writes it in the save that
/// publishes the record's change.
async fn jmap_contact_when(
    client: &common::Client,
    store: &Store,
    ready: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    common::until_probe("bob's ChatContact", store, || async {
        client
            .get("ChatContact", None)
            .await
            .into_iter()
            .find(|c| c["identity"] == BOB && ready(c))
    })
    .await
}

/// bob's `display-name` as B's IRC front end answers `METADATA GET`.
async fn irc_display_name(running: &Running) -> String {
    let (mut irc, _) = Irc::register(
        running.irc.unwrap(),
        &running.token(),
        "alice",
        &METADATA_CAPS,
    )
    .await;
    irc.sync().await;
    irc.send(&format!("METADATA {BOB} GET display-name")).await;
    let said = irc.sync().await;
    let value = said
        .iter()
        .find(|m| m.command == "761")
        .unwrap_or_else(|| panic!("a 761 for display-name: {said:#?}"));
    assert_eq!(value.params[2], "display-name", "{}", value.raw);
    value.params[4].clone()
}

/// The numeric B's IRC front end answers `METADATA GET` for bob's
/// `display-name` with: `761` with a value, `766` with none.
async fn irc_display_name_reply(running: &Running) -> String {
    let (mut irc, _) = Irc::register(
        running.irc.unwrap(),
        &running.token(),
        "alice",
        &METADATA_CAPS,
    )
    .await;
    irc.sync().await;
    irc.send(&format!("METADATA {BOB} GET display-name")).await;
    let said = irc.sync().await;
    said.iter()
        .find(|m| m.command == "761" || m.command == "766")
        .unwrap_or_else(|| panic!("a 761 or 766 for display-name: {said:#?}"))
        .command
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_and_contacts_made_on_one_device_apply_on_the_other() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let mut bob = bob_agent(&server, dir).await;
    bob.publish_key_packages(2).await.unwrap();

    // Device A makes the self room, and records it accepted.
    let a = Running::start(&device_config(&server, &dir.join("a"))).await;
    let mut self_room = None;
    settle(&server, "A's self room", &[&a.store], async || {
        self_room = a.store.agent().lock().await.self_room();
        self_room.is_some()
    })
    .await;
    let self_room = self_room.unwrap();
    settle(
        &server,
        "A's self room recorded accepted",
        &[&a.store],
        async || accepted_rooms(&server).await.contains(&self_room),
    )
    .await;

    // A room of alice's with bob in it.
    let talk = a
        .store
        .create_room(a.store.new_key(), "talk", &[BOB.to_owned()])
        .await
        .unwrap()
        .uri;
    a.store.save().await.unwrap();
    let wake = bob.stream_wake();
    server
        .look()
        .wake(wake)
        .until("bob in the room", async || {
            let mut invites = Vec::new();
            drain(&mut bob, |_, event| {
                if let Event::InviteArrived { number } = event {
                    invites.push(number);
                }
            })
            .await;
            for number in invites {
                bob.join(number).await.unwrap();
            }
            if bob.rooms().iter().any(|r| r.uri == talk) {
                Outcome::Ready(())
            } else {
                Outcome::Waiting
            }
        })
        .await;
    settle(
        &server,
        "the room recorded accepted",
        &[&a.store],
        async || accepted_rooms(&server).await.contains(&talk),
    )
    .await;

    // Device B finds both rooms and joins them.
    let b = Running::start(&device_config(&server, &dir.join("b"))).await;
    settle(
        &server,
        "B in the self room and the room",
        &[&b.store],
        async || {
            b.store.agent().lock().await.self_room().as_ref() == Some(&self_room)
                && b.store.self_room_live()
                && b.store.state().room_of_uri(&talk).is_some()
        },
    )
    .await;
    bob_says(&server, &mut bob, &talk, "before the block").await;
    until_store("B to store bob's first text", &b.store, |s| {
        stored(s, "before the block")
    })
    .await;

    // A blocks bob; B drops what bob sends next.
    let (bob_on_a, _, _) = person(&a.store, BOB).expect("A has bob's record");
    assert!(a.store.block_person(&bob_on_a, true));
    a.store.save().await.unwrap();
    until_store("B to block bob", &b.store, |s| {
        person(s, BOB).is_some_and(|(_, _, blocked)| blocked)
    })
    .await;
    let client = b.client().await;
    let contact = jmap_contact_when(&client, &b.store, |c| c["blocked"] == true).await;
    assert_eq!(contact["blocked"], true, "{contact:#}");
    bob_says(&server, &mut bob, &talk, "while blocked").await;
    alice_says(&server, &a.store, &talk, "after bob's blocked text").await;
    until_store("B to store A's text after it", &b.store, |s| {
        stored(s, "after bob's blocked text")
    })
    .await;
    assert!(!stored(&b.store, "while blocked"), "B dropped it");
    assert!(
        stored(&b.store, "before the block"),
        "what came before stays"
    );

    // A unblocks; the next text reaches B.
    assert!(a.store.block_person(&bob_on_a, false));
    a.store.save().await.unwrap();
    until_store("B to unblock bob", &b.store, |s| {
        person(s, BOB).is_some_and(|(_, _, blocked)| !blocked)
    })
    .await;
    bob_says(&server, &mut bob, &talk, "after the unblock").await;
    until_store("B to store bob's text after the unblock", &b.store, |s| {
        stored(s, "after the unblock")
    })
    .await;

    // A renames bob; B's JMAP and IRC front ends show the name.
    assert!(a.store.rename_person(&bob_on_a, Some("Robert".to_owned())));
    a.store.save().await.unwrap();
    until_store("B to rename bob", &b.store, |s| {
        person(s, BOB).is_some_and(|(_, name, _)| name.as_deref() == Some("Robert"))
    })
    .await;
    let contact = jmap_contact_when(&client, &b.store, |c| c["displayName"] == "Robert").await;
    assert_eq!(contact["displayName"], "Robert", "{contact:#}");
    assert_eq!(contact["blocked"], false, "{contact:#}");
    assert_eq!(irc_display_name(&b).await, "Robert");

    // A adds carol, then forgets her; B follows both.
    let carol_on_a = a.store.new_key();
    a.store
        .add_person(carol_on_a.clone(), CAROL, Some("Carol".to_owned()));
    a.store.save().await.unwrap();
    until_store("B to add carol", &b.store, |s| {
        person(s, CAROL).is_some_and(|(_, name, _)| name.as_deref() == Some("Carol"))
    })
    .await;
    a.store.forget_person(&carol_on_a).unwrap();
    a.store.save().await.unwrap();
    until_store("B to forget carol", &b.store, |s| {
        person(s, CAROL).is_none()
    })
    .await;
    let forgotten = Key::Contact(CAROL.to_owned());
    let forget = version(&b.store, &forgotten).expect("the forget's version");
    // A "present" older than the forget, as an old device's would be.
    let older = b.store.apply_self_state(
        Version {
            accepted_at: forget.accepted_at - 1,
            message_id: forget.message_id,
        },
        &[Op::Contact(Contact {
            user: CAROL.to_owned(),
            present: true,
            name: Some("Carol".to_owned()),
            base: None,
        })],
    );
    assert_eq!(older.stale, 1, "{older:?}");
    assert_eq!(person(&b.store, CAROL), None, "not brought back");

    // No echo: B queued nothing for what it received, so A's registers
    // keep the versions of A's own ops after B's own later change has
    // reached A.
    assert!(b.store.state().self_state_queue.is_empty());
    let blocked = Key::Block(BOB.to_owned());
    let named = Key::Contact(BOB.to_owned());
    settle(
        &server,
        "A to take the echo of its own forget",
        &[&a.store],
        async || version(&a.store, &forgotten) == Some(forget),
    )
    .await;
    let on_a = [&blocked, &named, &forgotten].map(|key| version(&a.store, key));
    assert!(on_a.iter().all(Option::is_some), "{on_a:?}");
    let (bob_on_b, _, _) = person(&b.store, BOB).unwrap();
    assert!(b.store.rename_person(&bob_on_b, Some("Bob".to_owned())));
    b.store.save().await.unwrap();
    until_store("A to take B's rename", &a.store, |s| {
        person(s, BOB).is_some_and(|(_, name, _)| name.as_deref() == Some("Bob"))
    })
    .await;
    assert_eq!(version(&a.store, &blocked), on_a[0]);
    assert_eq!(version(&a.store, &forgotten), on_a[2]);
    assert!(version(&a.store, &named) > on_a[1], "B's rename is newer");

    // A blocks bob, then forgets him (decision mimid-1wgh.251): the
    // forget sends no Block op, B keeps the block with no contact for
    // him, and drops what he sends next.
    assert!(a.store.block_person(&bob_on_a, true));
    a.store.save().await.unwrap();
    until_store("B to block bob again", &b.store, |s| {
        person(s, BOB).is_some_and(|(_, _, blocked)| blocked)
    })
    .await;
    settle(
        &server,
        "A to take the echo of its block",
        &[&a.store],
        async || version(&a.store, &blocked) > on_a[0],
    )
    .await;
    let block = version(&a.store, &blocked);
    let renamed = version(&a.store, &named);
    a.store.forget_person(&bob_on_a).unwrap();
    a.store.save().await.unwrap();
    until_store("B to forget bob", &b.store, |s| person(s, BOB).is_none()).await;
    assert!(b.store.state().is_blocked(BOB), "B keeps the block");
    settle(
        &server,
        "A to take the echo of its forget",
        &[&a.store],
        async || version(&a.store, &named) > renamed,
    )
    .await;
    assert_eq!(version(&a.store, &blocked), block, "no Block op went");
    assert_eq!(version(&b.store, &blocked), block, "none reached B");
    assert!(a.store.state().is_blocked(BOB), "A keeps the block");
    bob_says(&server, &mut bob, &talk, "after the forget").await;
    alice_says(&server, &a.store, &talk, "after bob's forgotten text").await;
    until_store("B to store A's text after it", &b.store, |s| {
        stored(s, "after bob's forgotten text")
    })
    .await;
    assert!(!stored(&b.store, "after the forget"), "B dropped it");
    assert_eq!(person(&b.store, BOB), None, "and shows no contact for it");
    // Neither of B's front ends shows bob as a contact.
    common::until_probe("B's ChatContact for bob to go", &b.store, || async {
        let contacts = client.get("ChatContact", None).await;
        (!contacts.iter().any(|c| c["identity"] == BOB)).then_some(())
    })
    .await;
    assert_eq!(irc_display_name_reply(&b).await, "766", "no name kept");

    b.stop().await;
    a.stop().await;
}

/// Bead mimid-7n7n.23.19 (decision mimid-1wgh.259): alice blocks bob and
/// lifts the block before the block's own message has come back from
/// her self room. bob's next message reaches the provider after the
/// block and before the unblock, so the daemon's next sync reads the
/// block's echo, then bob's message, then sends the unblock. The echo
/// does not block bob again, and his message is kept and shown.
///
/// The daemon is started without serving for the middle, so that no sync
/// but the test's own runs until bob's message is in alice's stream: the
/// window the restart in `blocked.rs` opens by chance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unblock_made_before_the_blocks_echo_lets_the_next_message_through() {
    const AFTER: &str = "after the unblock";
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let mut bob = bob_agent(&server, dir).await;
    bob.publish_key_packages(2).await.unwrap();
    let config = device_config(&server, &dir.join("a"));

    // alice's daemon, in its self room, with a room that bob is in.
    let a = Running::start(&config).await;
    settle(
        &server,
        "A in its self room, migrated",
        &[&a.store],
        async || {
            let in_one = a.store.agent().lock().await.self_room().is_some();
            in_one
                && a.store.self_room_live()
                && a.store.state().self_room_migration.done
                && a.store.state().self_state_queue.is_empty()
        },
    )
    .await;
    let talk = a
        .store
        .create_room(a.store.new_key(), "talk", &[BOB.to_owned()])
        .await
        .unwrap()
        .uri;
    a.store.save().await.unwrap();
    let wake = bob.stream_wake();
    server
        .look()
        .wake(wake)
        .until("bob in the room", async || {
            let mut invites = Vec::new();
            drain(&mut bob, |_, event| {
                if let Event::InviteArrived { number } = event {
                    invites.push(number);
                }
            })
            .await;
            for number in invites {
                bob.join(number).await.unwrap();
            }
            if bob.rooms().iter().any(|r| r.uri == talk) {
                Outcome::Ready(())
            } else {
                Outcome::Waiting
            }
        })
        .await;
    bob_says(&server, &mut bob, &talk, "before the block").await;
    until_store("A to store bob's first text", &a.store, |s| {
        stored(s, "before the block")
    })
    .await;
    let (bob_on_a, _, _) = person(&a.store, BOB).expect("A has bob's record");
    a.stop().await;

    // The same daemon, not serving: only the test syncs it.
    let daemon = Daemon::start(&config).await.unwrap();
    let store = Arc::clone(daemon.store());
    assert!(store.self_room_live());
    assert!(store.block_person(&bob_on_a, true));
    server
        .look()
        .feed(&store)
        .until("A's block sent", async || {
            store.sync().await.unwrap();
            if store.state().self_state_queue.is_empty() {
                Outcome::Ready(())
            } else {
                Outcome::Waiting
            }
        })
        .await;
    let blocked = Key::Block(BOB.to_owned());
    assert_eq!(version(&store, &blocked), None, "its echo not merged yet");
    assert!(store.block_person(&bob_on_a, false));
    let events = |server: &Server| {
        let store = server.store.clone();
        let talk = talk.clone();
        async move {
            store
                .follower_events(ALICE, &talk, 0, 100_000)
                .await
                .unwrap()
                .len()
        }
    };
    let before = events(&server).await;
    bob_says(&server, &mut bob, &talk, AFTER).await;
    server
        .look()
        .until("bob's text in alice's stream", async || {
            if events(&server).await > before {
                Outcome::Ready(())
            } else {
                Outcome::Waiting
            }
        })
        .await;

    // Served: its runner reads the block's echo, bob's text, and sends
    // the unblock.
    let addr = daemon.local_addr().expect("the daemon listens for HTTP");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(daemon.serve(async move {
        let _ = stopped.await;
    }));
    // Kept, or the unblock's echo lifted a block its older echo put back
    // (each a change the feed announces): the latter is the bug.
    until_store("bob's text kept, or A's unblock echoed", &store, |s| {
        stored(s, AFTER)
            || (s
                .self_state()
                .get(&blocked)
                .is_some_and(|entry| matches!(&entry.entry, Op::Block(block) if !block.blocked))
                && s.state().self_state_queue.is_empty())
    })
    .await;
    assert!(!store.state().is_blocked(BOB));
    assert!(
        stored(&store, AFTER),
        "bob's text after the unblock was kept"
    );
    let token =
        std::fs::read_to_string(config.state_dir.join(mimid_agent::token::TOKEN_FILE)).unwrap();
    let client = common::Client::connect(&format!("http://{addr}"), &token).await;
    common::until_probe("bob's text through JMAP", &store, || async {
        let chat = client
            .get("Chat", None)
            .await
            .into_iter()
            .find(|c| common::bound_to(&store, c, talk.as_str()))?;
        let id = chat["id"].as_str()?.to_owned();
        client
            .messages(&id)
            .await
            .into_iter()
            .find(|m| m["body"] == AFTER)
    })
    .await;

    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Bead mimid-67e0.3: a send refused because the room moved on, then
/// read up to date by the daemon's runner alone, with nothing else
/// happening: no change at the server after the look began and none on
/// the store's feed, since the Commit is in the self room, of which no
/// record is kept. The runner's round is the only news of it, and the
/// look [`alice_says`] waits on wakes for it.
///
/// Made deterministic by holding A's agent: B's Commit reaches alice's
/// stream while it is held, so A's runner cannot read it before A's
/// first try is refused, and the tries do not sync A by hand, so only
/// the runner reads it. Without `Look::rounds` the wait after the first
/// try has nothing to wake it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_refused_as_behind_goes_after_the_runner_reads_the_commit() {
    const AFTER: &str = "after B's Commit";
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;

    // Devices A and B of alice's, both in her self room, A having read
    // B's join.
    let a = Running::start(&device_config(&server, &dir.join("a"))).await;
    let mut self_room = None;
    settle(&server, "A's self room", &[&a.store], async || {
        self_room = a.store.agent().lock().await.self_room();
        self_room.is_some()
    })
    .await;
    let self_room = self_room.unwrap();
    settle(
        &server,
        "A's self room recorded accepted",
        &[&a.store],
        async || accepted_rooms(&server).await.contains(&self_room),
    )
    .await;
    let b = Running::start(&device_config(&server, &dir.join("b"))).await;
    let epoch_of = async |store: &Store| store.agent().lock().await.epoch(&self_room).ok();
    settle(
        &server,
        "B in the self room, and A at its epoch",
        &[&a.store, &b.store],
        async || {
            b.store.self_room_live()
                && b.store.agent().lock().await.self_room().as_ref() == Some(&self_room)
                && epoch_of(&a.store).await == epoch_of(&b.store).await
        },
    )
    .await;

    // B commits while A's agent is held, and the Commit is in alice's
    // stream at the server before the look begins.
    let events = async || {
        server
            .store
            .follower_events(ALICE, &self_room, 0, 100_000)
            .await
            .unwrap()
            .len()
    };
    let agent = a.store.agent();
    let held = agent.lock().await;
    let epoch = held.epoch(&self_room).unwrap();
    let before = events().await;
    let mut at_server = server.look();
    b.store
        .agent()
        .lock()
        .await
        .rekey(&self_room)
        .await
        .unwrap();
    at_server
        .until("B's Commit in alice's stream", async || {
            if events().await > before {
                Outcome::Ready(())
            } else {
                Outcome::Waiting
            }
        })
        .await;
    let seq = a.store.last_seq();
    let mut look = server.look().feed(&a.store).rounds(&a.store);

    // As alice_says tries, without the sync by hand: the first try is
    // refused under the hold, which ends with it, and only A's runner
    // can read the Commit after.
    let mut held = Some(held);
    let mut tries = 0;
    look.until("A to say it after B's Commit", async || {
        tries += 1;
        match held.take() {
            Some(mut first) => {
                let refused = first.send_text(&self_room, AFTER).await;
                assert!(
                    matches!(&refused, Err(AgentError::Refused { reason, .. }) if reason == "epochTooOld"),
                    "{refused:?}"
                );
                Outcome::Waiting
            }
            None => sent(AFTER, agent.lock().await.send_text(&self_room, AFTER).await),
        }
    })
    .await;
    drop(held);
    assert!(tries > 1, "the first try was refused");
    assert!(agent.lock().await.epoch(&self_room).unwrap() > epoch);
    assert_eq!(
        a.store.changes_since(seq).unwrap(),
        Vec::new(),
        "the runner wrote no record, so the feed announced nothing"
    );
    b.stop().await;
    a.stop().await;
}
