//! The user's self room, as a daemon's front ends see it
//! (docs/design/self-room.md §4.1, §6.3; bead mimid-7n7n.23.6): not at
//! all. With `[self_room] enabled` the daemon makes the room in its sync;
//! JMAP Chat/get, IRC LIST and the dump of the records never show it, and
//! a self-state op is merged into the store's self-state table only when
//! it arrives in that room. With the option off, a self room the device
//! is in stays hidden and its ops are dropped (decision mimid-1wgh.245).
//!
//! Oracles: the op is CBOR written by hand from self-room.md §6.2's CDDL,
//! not encoded by the codec under test; what a front end shows is read
//! through the front end, as a client reads it; the merged table is read
//! back from the database file after the daemon stops, so it is what the
//! sync's transaction wrote.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;

use common::irc::Irc;
use common::{ALICE, BOB, Outcome, Running, config_toml, server, until_store};
use mimid_agent::Config;
use mimid_agent_core::{HostOptions, MimiContent};
use mimid_agent_store::Store;
use mimid_agent_store::db::Database;
use mimid_agent_store::self_state::merge::Key;

/// `SelfState = [1, [0, [[0, user, true]]]]`: an Ops message blocking
/// `user`, a URI of 22 octets (self-room.md §6.2).
fn block(user: &str) -> Vec<u8> {
    assert_eq!(user.len(), 22);
    let mut body = vec![
        0x82, // array(2): SelfState
        0x01, //   version 1
        0x82, //   array(2): Ops
        0x00, //     0: Ops
        0x81, //     array(1): the ops
        0x83, //       array(3): Block
        0x00, //         kind 0
        0x76, //         text(22): the user
    ];
    body.extend_from_slice(user.as_bytes());
    body.push(0xf5); //  true
    body
}

/// Users of 22 octets, for [`block`].
const BOB_22: &str = "mimi://a.example/u/bob";
const EVE_22: &str = "mimi://a.example/u/eve";

/// alice's daemon configuration with IRC on and `[self_room] enabled`.
fn config(server: &common::Server, dir: &std::path::Path, enabled: bool) -> Config {
    Config::parse(&config_toml(
        server,
        ALICE,
        dir,
        "never",
        &format!("[irc]\nlisten = \"127.0.0.1:0\"\n[self_room]\nenabled = {enabled}\n"),
    ))
    .unwrap()
}

/// A mimi-content-10 message whose one part is the self-state body
/// `body`, from alice in `room` (self-room.md §6.2).
fn self_state_message(room: &str, body: &[u8], salt: u8) -> MimiContent {
    MimiContent {
        salt: [salt; 16],
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: mimi_content::Extensions {
            sender_uri: Some(ALICE.to_owned()),
            room_uri: Some(room.to_owned()),
            other: BTreeMap::new(),
        },
        nested_part: mimi_content::NestedPart {
            disposition: mimi_content::Disposition::UNSPECIFIED,
            language: String::new(),
            part: mimi_content::Part::Single {
                content_type: "application/vnd.mimid.self-state+cbor".to_owned(),
                content: body.to_vec(),
            },
        },
    }
}

/// Sends `content` in `room` as alice's agent.
async fn send(store: &Store, room: &str, content: &MimiContent) {
    store
        .agent()
        .lock()
        .await
        .send_content(room, content)
        .await
        .unwrap();
}

/// Sends a text in `room`, which has a record, and waits until the store
/// has its record: every message sent before it has been through the
/// sync too, since the journal delivers in the hub's order. The
/// daemon's sync stores it, and the save that does publishes it on the
/// store's change feed.
async fn barrier(store: &Store, room: &str, text: &str) {
    let id = store
        .agent()
        .lock()
        .await
        .send_text(room, text)
        .await
        .unwrap()
        .message_id;
    until_store(&format!("the record of {text:?}"), store, |store| {
        store
            .state()
            .messages()
            .values()
            .any(|m| m.mimi_id.map(|o| o.0) == Some(id.0))
    })
    .await;
}

/// The Chats a JMAP client sees, each as its room URI then its JSON.
async fn jmap_chats(running: &Running) -> Vec<String> {
    running
        .client()
        .await
        .get("Chat", None)
        .await
        .into_iter()
        .map(|chat| {
            // A Chat carries no roomId (jmap-chat-spec ff79fbd); the
            // store's record under its id names the room.
            let room = common::room_of_chat(&running.store, chat["id"].as_str().unwrap());
            format!("{} {chat}", room.unwrap_or_default())
        })
        .collect()
}

/// The channels an IRC client's LIST shows.
async fn irc_channels(running: &Running) -> Vec<String> {
    let (mut irc, _) = Irc::register(running.irc.unwrap(), &running.token(), "alice", &[]).await;
    irc.send("LIST").await;
    let mut channels = Vec::new();
    loop {
        let line = irc.line().await;
        match line.command.as_str() {
            "322" => channels.push(line.params[1].clone()),
            "323" => return channels,
            _ => {}
        }
    }
}

/// The `rooms` rows of the dump of `config`'s database, as text.
async fn dumped_rooms(config: &Config) -> String {
    let mut out = Vec::new();
    mimid_agent::dump::dump(config, &["rooms".to_owned()], &mut out)
        .await
        .unwrap();
    String::from_utf8(out).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_self_room_is_hidden_and_takes_self_state_ops_only_there() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let config = config(&server, dir.path(), true);
    let running = Running::start(&config).await;
    let store = &running.store;

    // The sync makes the self room once its own-rooms pass is clean. A
    // hidden room publishes nothing on the store's feed, so the test
    // syncs too and reads the agent; making it is a membership the
    // server announces.
    let self_room = server
        .look()
        .feed(store)
        .until("the sync to make the self room", async || {
            store.sync().await.unwrap();
            match store.agent().lock().await.self_room() {
                Some(room) => Outcome::Ready(room),
                None => Outcome::Waiting,
            }
        })
        .await;
    let ordinary = store
        .agent()
        .lock()
        .await
        .host_room(&HostOptions::named("ordinary"))
        .await
        .unwrap();
    store.sync().await.unwrap();

    // §6.3: an op in an ordinary room changes no register; the same
    // kind of op in the self room is merged.
    send(
        store,
        &ordinary,
        &self_state_message(&ordinary, &block(EVE_22), 1),
    )
    .await;
    send(
        store,
        &self_room,
        &self_state_message(&self_room, &block(BOB_22), 2),
    )
    .await;
    barrier(store, &ordinary, "after both ops").await;
    {
        let table = store.self_state();
        let keys: Vec<&Key> = table.entries().map(|(key, _)| key).collect();
        assert_eq!(keys, [&Key::Block(BOB_22.to_owned())]);
    }

    // No record of the self room, so no front end shows it; the
    // ordinary room is shown, so each front end is looked at.
    {
        let state = store.state();
        assert!(state.room_of_uri(&self_room).is_none());
        assert!(state.room_of_uri(&ordinary).is_some());
    }
    let chats = jmap_chats(&running).await;
    assert!(chats.iter().any(|c| c.contains(&ordinary)), "{chats:?}");
    assert!(!chats.iter().any(|c| c.contains(&self_room)), "{chats:?}");
    let channels = irc_channels(&running).await;
    assert_eq!(channels, ["#ordinary"], "only the ordinary room");

    let user = running.store.tenant().clone();
    running.stop().await;
    let rooms = dumped_rooms(&config).await;
    assert!(rooms.contains(&ordinary), "{rooms}");
    assert!(!rooms.contains(&self_room), "{rooms}");
    // What the sync's transaction wrote.
    let database = mimid_agent_core::write_gate::WriteGate::of(
        &config.state_dir.join(mimid_agent_core::DATABASE_FILE),
    )
    .with_turn(|| {
        Database::open(
            &config.state_dir.join(mimid_agent_core::DATABASE_FILE),
            &user,
        )
    })
    .await
    .unwrap();
    let table = database.load_self_state().unwrap();
    assert_eq!(table.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_self_room_off_one_already_joined_stays_hidden_and_its_ops_are_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let config = config(&server, dir.path(), false);
    let running = Running::start(&config).await;
    let store = &running.store;

    // A self room this device is in, from a time the option was on.
    let self_room = store
        .agent()
        .lock()
        .await
        .host_room(&HostOptions::self_room())
        .await
        .unwrap();
    assert!(store.agent().lock().await.is_self_room(&self_room).unwrap());
    let ordinary = store
        .agent()
        .lock()
        .await
        .host_room(&HostOptions::named("ordinary"))
        .await
        .unwrap();
    store.sync().await.unwrap();
    send(
        store,
        &self_room,
        &self_state_message(&self_room, &block(BOB_22), 3),
    )
    .await;
    barrier(store, &ordinary, "after the op").await;
    assert!(store.self_state().is_empty(), "dropped, not merged");
    assert!(store.state().room_of_uri(&self_room).is_none());
    let chats = jmap_chats(&running).await;
    assert!(chats.iter().any(|c| c.contains(&ordinary)), "{chats:?}");
    assert!(!chats.iter().any(|c| c.contains(&self_room)), "{chats:?}");
    assert_eq!(irc_channels(&running).await, ["#ordinary"]);
    // No second self room was made either.
    assert_eq!(
        store.agent().lock().await.self_rooms(),
        std::slice::from_ref(&self_room)
    );
    running.stop().await;
    assert!(!dumped_rooms(&config).await.contains(&self_room));
}
