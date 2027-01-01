//! `mimid-agent <config> do ...`: two local people driven directly
//! (bead mimid-1wgh.176).
//!
//! This is the interop driver's own proof: one person hosts a room,
//! invites another, they talk, the host kicks them, and both sides see
//! what happened. Every command goes the way an operator would send it,
//! through the endpoint and not through the store.

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::{ALICE, BOB, Running, Server, server};
use mimid_agent::Config;
use serde_json::{Value, json};

/// A daemon's configuration for `user` in `<dir>/<name>-state`.
fn config(server: &Server, user: &'static str, dir: &Path, name: &str, extra: &str) -> Config {
    config_with_token(server, user, dir, name, &server.tokens[user], extra)
}

/// [`config`] for a token of `user`'s that `server.tokens` does not hold:
/// a second device of the same account (bead mimid-3e9z).
fn config_with_token(
    server: &Server,
    user: &'static str,
    dir: &Path,
    name: &str,
    token: &str,
    extra: &str,
) -> Config {
    let token_file = dir.join(format!("{name}-server-token"));
    std::fs::write(&token_file, format!("{token}\n")).unwrap();
    Config::parse(&format!(
        r#"
        server_url = "{}"
        user_uri = "{user}"
        token_file = "{}"
        state_dir = "{}"
        listen = "127.0.0.1:0"
        sync_interval_ms = 100
        key_packages = 3
        {extra}
        "#,
        server.base,
        token_file.display(),
        dir.join(format!("{name}-state")).display(),
    ))
    .unwrap()
}

/// `do <words>` for `config`, against the daemon at `at`.
async fn did(config: &Config, at: std::net::SocketAddr, words: &[&str]) -> Value {
    let mut said: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    said.push("--at".to_owned());
    said.push(at.to_string());
    let mut out = Vec::new();
    mimid_agent::dump::drive(config, &said, &mut out)
        .await
        .unwrap_or_else(|error| panic!("{words:?}: {error}"));
    serde_json::from_slice(&out).unwrap()
}

/// `do <words>` for `config`, which the daemon at `at` must refuse: what
/// the operator is shown.
async fn refused(config: &Config, at: std::net::SocketAddr, words: &[&str]) -> String {
    let mut said: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    said.push("--at".to_owned());
    said.push(at.to_string());
    let mut out = Vec::new();
    match mimid_agent::dump::drive(config, &said, &mut out).await {
        Ok(()) => panic!("{words:?} was done: {}", String::from_utf8_lossy(&out)),
        Err(error) => error.to_string(),
    }
}

/// `do kick` leaves the user a participant, so `do invite` refuses them;
/// `do remove` takes them off the participant list, and `do invite` then
/// brings them back (bead mimid-8ln4: erin's stale leaf at the interop
/// table).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_user_can_be_invited_again_and_a_kicked_one_cannot() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let alice_config = config(&server, ALICE, dir, "alice", "");
    let bob_config = config(&server, BOB, dir, "bob", "invites = \"any\"\n");
    let alice = Running::start(&alice_config).await;
    let bob = Running::start(&bob_config).await;
    let a = alice.addr;
    let active = |store: &mimid_agent_store::Store| {
        store
            .state()
            .rooms()
            .values()
            .any(|room| room.status == mimid_agent_store::record::RoomStatus::Active)
    };
    let members = |rooms: &Value| -> Vec<String> {
        rooms[0]["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap().to_owned())
            .collect()
    };

    did(&alice_config, a, &["create", "table", BOB]).await;
    common::until_store("bob to be in the room", &bob.store, active).await;

    // Kicked: his devices are out, and he is still a participant.
    did(&alice_config, a, &["kick", "table", BOB]).await;
    common::until_store("bob to be out", &bob.store, |store| !active(store)).await;
    let rooms = did(&alice_config, a, &["rooms"]).await;
    assert!(members(&rooms).iter().any(|m| m == BOB), "{rooms:#?}");
    let said = refused(&alice_config, a, &["invite", "table", BOB]).await;
    assert!(said.contains("already a participant"), "{said}");

    // Removed: off the list, and invited again.
    let removed = did(&alice_config, a, &["remove", "table", BOB]).await;
    assert_eq!(removed["removed"], true, "{removed:#?}");
    let rooms = did(&alice_config, a, &["rooms"]).await;
    assert!(!members(&rooms).iter().any(|m| m == BOB), "{rooms:#?}");
    did(&alice_config, a, &["invite", "table", BOB]).await;
    common::until_store("bob to be back in the room", &bob.store, active).await;
    let rooms = did(&alice_config, a, &["rooms"]).await;
    assert!(members(&rooms).iter().any(|m| m == BOB), "{rooms:#?}");

    bob.stop().await;
    alice.stop().await;
}

/// A refused command shows the daemon's reason and not only its status
/// (bead mimid-8ln4: the CLI printed "422 Unprocessable Entity" and
/// nothing else).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_command_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let alice_config = config(&server, ALICE, dir, "alice", "");
    let alice = Running::start(&alice_config).await;

    let said = refused(&alice_config, alice.addr, &["send", "nowhere", "hi"]).await;
    assert!(said.contains("422"), "{said}");
    assert!(said.contains("no room called nowhere"), "{said}");

    alice.stop().await;
}

/// Two agents of one user are two devices of one account: `do devices`
/// lists both and marks the one asked, and `do forget-device <old>`
/// destroys the other's Client record and removes its leaves, so the
/// old agent is out of the room and the new one stays (bead mimid-3e9z).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_device_replaces_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let old_config = config(
        &server,
        ALICE,
        dir,
        "alice",
        "[self_room]\nenabled = false\n",
    );
    let old = Running::start(&old_config).await;
    // A second token for the same account; the user is not added again.
    let account = server.store.account_of_user(ALICE).await.unwrap().unwrap();
    let second = server
        .store
        .issue_named_token(&account, Some("laptop"), 3)
        .await
        .unwrap();
    let new_config = config_with_token(
        &server,
        ALICE,
        dir,
        "alice-laptop",
        &second.token.expose_secret(),
        "[self_room]\nenabled = false\n",
    );
    let new = Running::start(&new_config).await;
    let (old_at, new_at) = (old.addr, new.addr);
    let active = |store: &mimid_agent_store::Store| {
        store
            .state()
            .rooms()
            .values()
            .any(|room| room.status == mimid_agent_store::record::RoomStatus::Active)
    };

    let made = did(&old_config, old_at, &["create", "replacement"]).await;
    let room = made["uri"].as_str().unwrap().to_owned();
    // The new device joins the user's room by itself, as Store::sync's
    // join_known_own_rooms does.
    common::until_store("the second device to join the room", &new.store, active).await;

    let devices = did(&new_config, new_at, &["devices"]).await;
    let listed = devices.as_array().unwrap();
    assert_eq!(listed.len(), 2, "{devices:#?}");
    for device in listed {
        assert!(
            device["id"].as_str().is_some_and(|id| !id.is_empty()),
            "{device:#?}"
        );
        let key = device["signatureKey"].as_str().unwrap();
        assert_eq!(hex::decode(key).unwrap().len(), 32, "{device:#?}");
    }
    let this = listed
        .iter()
        .find(|device| device["thisDevice"] == true)
        .expect("this device");
    let old_device = listed
        .iter()
        .find(|device| device["thisDevice"] == false)
        .expect("the old device");
    assert_ne!(this["id"], old_device["id"], "{devices:#?}");
    let old_id = old_device["id"].as_str().unwrap().to_owned();

    // The device doing the forgetting cannot forget itself.
    let own = this["id"].as_str().unwrap();
    let said = refused(&new_config, new_at, &["forget-device", own]).await;
    assert!(said.contains("this is this device"), "{said}");

    let forgotten = did(&new_config, new_at, &["forget-device", &old_id]).await;
    assert_eq!(forgotten["id"], old_id.as_str(), "{forgotten:#?}");
    assert_eq!(forgotten["removedFrom"], json!([room]), "{forgotten:#?}");
    assert_eq!(forgotten["failed"], json!([]), "{forgotten:#?}");

    // The new device is still the account's device. The old agent is
    // still running, so its KeyPackage top-up may bind its Client record
    // again; that does not put its leaf back in the room.
    let devices = did(&new_config, new_at, &["devices"]).await;
    let listed = devices.as_array().unwrap();
    assert!(
        listed
            .iter()
            .any(|device| device["id"] == this["id"] && device["thisDevice"] == true),
        "{devices:#?}"
    );

    // The old agent sees the Commit that removed its leaf.
    common::until_store(
        "the old device to be out of the room",
        &old.store,
        |store| {
            !store.state().rooms().is_empty()
                && store
                    .state()
                    .rooms()
                    .values()
                    .all(|room| room.status != mimid_agent_store::record::RoomStatus::Active)
        },
    )
    .await;
    let rooms = did(&old_config, old_at, &["rooms"]).await;
    assert_eq!(rooms[0]["status"], "left", "{rooms:#?}");
    let rooms = did(&new_config, new_at, &["rooms"]).await;
    assert_eq!(rooms[0]["status"], "active", "{rooms:#?}");

    new.stop().await;
    old.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_people_join_talk_and_are_kicked() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let alice_config = config(&server, ALICE, dir, "alice", "");
    // bob takes invites, so joining is one command on alice's side.
    let bob_config = config(&server, BOB, dir, "bob", "invites = \"any\"\n");
    let alice = Running::start(&alice_config).await;
    let bob = Running::start(&bob_config).await;
    let (a, b) = (alice.addr, bob.addr);

    // Nobody is anywhere yet.
    assert_eq!(
        did(&alice_config, a, &["rooms"]).await,
        serde_json::json!([])
    );

    // alice hosts a room and invites bob.
    let made = did(&alice_config, a, &["create", "interop", BOB]).await;
    assert_eq!(made["name"], "interop", "{made:#?}");

    // bob is in it once his agent has taken the invite.
    common::until_store("bob to be in the room", &bob.store, |store| {
        !store.state().rooms().is_empty()
    })
    .await;
    let rooms = did(&bob_config, b, &["rooms"]).await;
    assert_eq!(rooms.as_array().unwrap().len(), 1, "{rooms:#?}");
    assert!(
        rooms[0]["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m == ALICE),
        "{rooms:#?}"
    );

    // They talk, each naming the room the way they know it: alice by
    // the name she gave it, bob by its URI.
    let sent = did(&alice_config, a, &["send", "interop", "hello", "bob"]).await;
    assert!(sent["seq"].as_u64().is_some(), "{sent:#?}");
    let uri = rooms[0]["uri"].as_str().unwrap().to_owned();
    did(&bob_config, b, &["send", &uri, "hello", "alice"]).await;

    // And each sees both messages.
    for (config, at, who) in [(&alice_config, a, "alice"), (&bob_config, b, "bob")] {
        let store = if who == "alice" {
            &alice.store
        } else {
            &bob.store
        };
        common::until_store("both messages", store, |store| {
            store.state().messages().len() >= 2
        })
        .await;
        let room = if who == "alice" {
            "interop"
        } else {
            uri.as_str()
        };
        let messages = did(config, at, &["messages", room]).await;
        let texts: Vec<&str> = messages
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["text"].as_str().unwrap())
            .collect();
        assert!(texts.contains(&"hello bob"), "{who}: {texts:?}");
        assert!(texts.contains(&"hello alice"), "{who}: {texts:?}");
        let from: Vec<&str> = messages
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["from"].as_str().unwrap())
            .collect();
        assert!(
            from.contains(&ALICE) && from.contains(&BOB),
            "{who}: {from:?}"
        );
    }

    // alice kicks bob, and his side sees that he is out.
    did(&alice_config, a, &["kick", "interop", BOB]).await;
    common::until_store("bob to be out", &bob.store, |store| {
        store
            .state()
            .rooms()
            .values()
            .all(|room| room.status != mimid_agent_store::record::RoomStatus::Active)
    })
    .await;

    // The change feed is how a driver listens, and it has numbered
    // everything that happened.
    let changes = did(&alice_config, a, &["changes", "--since", "0"]).await;
    assert!(
        changes["at"].as_u64().unwrap() > 0,
        "something happened: {changes:#?}"
    );
    assert!(
        !changes["changes"].as_array().unwrap().is_empty(),
        "{changes:#?}"
    );

    bob.stop().await;
    alice.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dm_is_one_command_with_its_first_message() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let alice_config = config(&server, ALICE, dir, "alice", "");
    let bob_config = config(&server, BOB, dir, "bob", "invites = \"any\"\n");
    let alice = Running::start(&alice_config).await;
    let bob = Running::start(&bob_config).await;

    // Opening a DM and saying something is one command, because saying
    // something is why one opens a DM.
    let dm = did(
        &alice_config,
        alice.addr,
        &["dm", BOB, "are", "you", "there"],
    )
    .await;
    assert_eq!(dm["made"], true, "{dm:#?}");
    assert!(dm["sent"].as_u64().is_some(), "{dm:#?}");

    // bob's side has the room and the message.
    common::until_store("bob to have the message", &bob.store, |store| {
        !store.state().messages().is_empty()
    })
    .await;
    let rooms = did(&bob_config, bob.addr, &["rooms"]).await;
    let uri = rooms[0]["uri"].as_str().unwrap().to_owned();
    let messages = did(&bob_config, bob.addr, &["messages", &uri]).await;
    assert_eq!(messages[0]["text"], "are you there", "{messages:#?}");
    assert_eq!(messages[0]["from"], ALICE, "{messages:#?}");

    // And opening it again is the same room, not a second one.
    let again = did(&alice_config, alice.addr, &["dm", BOB]).await;
    assert_eq!(again["made"], false, "{again:#?}");
    assert_eq!(again["key"], dm["key"], "{again:#?}");

    bob.stop().await;
    alice.stop().await;
}

/// A subject, an edit, a retraction and a reaction, each named by the
/// message's sequence number (bead mimid-1wgh.176).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_is_edited_retracted_and_reacted_to_by_its_number() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let alice_config = config(&server, ALICE, dir, "alice", "");
    let bob_config = config(&server, BOB, dir, "bob", "invites = \"any\"\n");
    let alice = Running::start(&alice_config).await;
    let bob = Running::start(&bob_config).await;
    let (a, b) = (alice.addr, bob.addr);

    did(&alice_config, a, &["create", "room", BOB]).await;
    common::until_store("bob to be in the room", &bob.store, |store| {
        !store.state().rooms().is_empty()
    })
    .await;

    // The subject, which both sides then carry.
    did(
        &alice_config,
        a,
        &["subject", "room", "the", "interop", "table"],
    )
    .await;
    common::until_store("bob to see the subject", &bob.store, |store| {
        store
            .state()
            .rooms()
            .values()
            .any(|room| room.subject.as_deref() == Some("the interop table"))
    })
    .await;

    // A message, then an edit of it by its number.
    let sent = did(&alice_config, a, &["send", "room", "before"]).await;
    let seq = sent["seq"].as_u64().unwrap().to_string();
    let edited = did(&alice_config, a, &["edit", "room", &seq, "after"]).await;
    assert_eq!(edited["text"], "after", "{edited:#?}");
    common::until_store("bob to see the edit", &bob.store, |store| {
        store
            .state()
            .messages()
            .values()
            .any(|message| message.body == "after")
    })
    .await;

    // bob reacts to it, by the same number on his side.
    let rooms = did(&bob_config, b, &["rooms"]).await;
    let uri = rooms[0]["uri"].as_str().unwrap().to_owned();
    let reacted = did(&bob_config, b, &["react", &uri, &seq, "👍"]).await;
    assert_eq!(reacted["reacted"], "👍", "{reacted:#?}");
    common::until_store("alice to see the reaction", &alice.store, |store| {
        store
            .state()
            .messages()
            .values()
            .any(|message| !message.reactions.is_empty())
    })
    .await;
    let messages = did(&alice_config, a, &["messages", "room"]).await;
    let reactions = messages[0]["reactions"].as_array().unwrap();
    assert_eq!(reactions.len(), 1, "{messages:#?}");
    assert_eq!(reactions[0]["by"], BOB, "{reactions:#?}");
    assert_eq!(reactions[0]["is"], "👍", "{reactions:#?}");

    // And bob takes it back.
    did(&bob_config, b, &["unreact", &uri, &seq, "👍"]).await;
    common::until_store("alice to see it taken back", &alice.store, |store| {
        store
            .state()
            .messages()
            .values()
            .all(|message| message.reactions.is_empty())
    })
    .await;

    // alice retracts her message, which both sides mark deleted.
    let gone = did(&alice_config, a, &["retract", "room", &seq]).await;
    assert_eq!(gone["retracted"], true, "{gone:#?}");
    let messages = did(&alice_config, a, &["messages", "room"]).await;
    assert_eq!(messages[0]["deleted"], true, "{messages:#?}");

    bob.stop().await;
    alice.stop().await;
}

/// A file sent and written out again on the other side (bead
/// mimid-1wgh.176).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_is_sent_and_written_out_on_the_other_side() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let alice_config = config(&server, ALICE, dir, "alice", "");
    let bob_config = config(&server, BOB, dir, "bob", "invites = \"any\"\n");
    let alice = Running::start(&alice_config).await;
    let bob = Running::start(&bob_config).await;
    let (a, b) = (alice.addr, bob.addr);

    did(&alice_config, a, &["create", "room", BOB]).await;
    common::until_store("bob to be in the room", &bob.store, |store| {
        !store.state().rooms().is_empty()
    })
    .await;

    // A file on the machine the daemon runs on, sent with text beside
    // it. The media type is guessed from the name.
    let file = dir.join("notes.txt");
    std::fs::write(&file, b"the interop table's notes").unwrap();
    let sent = did(
        &alice_config,
        a,
        &["attach", "room", file.to_str().unwrap(), "have", "these"],
    )
    .await;
    assert_eq!(sent["name"], "notes.txt", "{sent:#?}");
    assert_eq!(sent["type"], "text/plain", "{sent:#?}");
    assert_eq!(sent["bytes"], 25, "{sent:#?}");
    let seq = sent["seq"].as_u64().unwrap().to_string();

    // bob's side shows it beside the text, with its size and type.
    common::until_store("bob to have the message", &bob.store, |store| {
        store
            .state()
            .messages()
            .values()
            .any(|message| !message.attachments.is_empty())
    })
    .await;
    let rooms = did(&bob_config, b, &["rooms"]).await;
    let uri = rooms[0]["uri"].as_str().unwrap().to_owned();
    let messages = did(&bob_config, b, &["messages", &uri]).await;
    let attachments = messages[0]["attachments"].as_array().unwrap();
    assert_eq!(attachments.len(), 1, "{messages:#?}");
    assert_eq!(attachments[0]["name"], "notes.txt", "{attachments:#?}");
    assert_eq!(attachments[0]["type"], "text/plain", "{attachments:#?}");
    assert_eq!(attachments[0]["bytes"], 25, "{attachments:#?}");
    assert_eq!(messages[0]["text"], "have these", "{messages:#?}");

    // And he writes it out. A received message is recorded with an
    // attachment only once its content is in the blob store (the sync
    // fetches it before the round that writes the record), so the wait
    // above for the attachment is the wait for the bytes: one fetch.
    let out = dir.join("got.txt");
    let wrote = did(
        &bob_config,
        b,
        &["fetch", &uri, &seq, out.to_str().unwrap()],
    )
    .await;
    assert_eq!(wrote["bytes"], 25, "{wrote:#?}");
    assert_eq!(
        std::fs::read(&out).unwrap(),
        b"the interop table's notes",
        "the bytes alice sent"
    );

    bob.stop().await;
    alice.stop().await;
}

/// `body` posted to `/mimid/do` of the daemon at `at` with `credential`:
/// the status and the answer's text.
async fn posted(at: std::net::SocketAddr, credential: &str, body: &Value) -> (u16, String) {
    let answer = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("http://127.0.0.1:{}/mimid/do", at.port()))
        .header("Content-Type", "application/json")
        .bearer_auth(credential)
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    (answer.status().as_u16(), answer.text().await.unwrap())
}

/// No request to `/mimid/do` makes the daemon open a file the request
/// names (bead mimid-hehk.94): any user's app password passes the
/// endpoint's check, and the daemon's account can read every user's keys.
///
/// Oracle: the file itself. A canary beside the daemon's state is in no
/// blob and no answer after `attach` names it, and is unchanged after
/// `fetch` names it as the place to write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_password_cannot_have_the_daemon_open_a_file() {
    const CANARY: &[u8] = b"canary: a file of the agent's account";
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let config = config(&server, ALICE, dir, "alice", "");
    let alice = Running::start(&config).await;
    did(&config, alice.addr, &["create", "room"]).await;
    // A real attachment, for `fetch` to find.
    let mine = dir.join("mine.txt");
    std::fs::write(&mine, b"mine").unwrap();
    let sent = did(
        &config,
        alice.addr,
        &["attach", "room", mine.to_str().unwrap()],
    )
    .await;

    let cli_config = config.clone();
    let password = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        let words = ["add".to_owned(), "phone".to_owned()];
        mimid_agent::cli::app_password(&cli_config, &words, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    })
    .await
    .unwrap()
    .lines()
    .map(str::trim)
    .find(|line| line.starts_with("alice.") && line.matches('-').count() == 3)
    .unwrap()
    .to_owned();

    let (status, rooms) = posted(alice.addr, &password, &serde_json::json!({"do": "rooms"})).await;
    assert_eq!(status, 200, "the app password is good here: {rooms}");

    let secret = dir.join("alice-state").join("secret.txt");
    std::fs::write(&secret, CANARY).unwrap();
    let blobs = dir.join("alice-state").join("blobs");
    let holds_canary = || {
        std::fs::read_dir(&blobs)
            .unwrap()
            .any(|entry| std::fs::read(entry.unwrap().path()).unwrap() == CANARY)
    };

    let (status, answer) = posted(
        alice.addr,
        &password,
        &serde_json::json!({"do": "attach", "room": "room", "file": secret}),
    )
    .await;
    assert!(!holds_canary(), "the daemon read the file: {answer}");
    assert_eq!(status, 422, "{answer}");

    let (status, answer) = posted(
        alice.addr,
        &password,
        &serde_json::json!({"do": "fetch", "room": "room", "seq": sent["seq"], "to": secret}),
    )
    .await;
    assert_eq!(
        std::fs::read(&secret).unwrap(),
        CANARY,
        "the daemon wrote the file: {answer}"
    );
    assert_eq!(status, 422, "{answer}");

    // What the endpoint does take: the octets, and a name that is only a
    // name. The attachment is the octets sent.
    let (status, answer) = posted(
        alice.addr,
        &password,
        &serde_json::json!({
            "do": "attach",
            "room": "room",
            "name": "../secret.txt",
            "content": "b2N0ZXRz",
        }),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    let sent: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(sent["bytes"], 6, "{sent:#?}");
    // A name is made safe as every attachment name is
    // (mimid_agent_store::content::safe_filename): no separator left.
    assert_eq!(sent["name"], ".._secret.txt", "{sent:#?}");
    let (status, answer) = posted(
        alice.addr,
        &password,
        &serde_json::json!({"do": "fetch", "room": "room", "seq": sent["seq"]}),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    let fetched: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(fetched["content"], "b2N0ZXRz", "{fetched:#?}");
    assert_eq!(std::fs::read(&secret).unwrap(), CANARY);

    // The path's own body limit holds, over the endpoint's 10 MB: a body
    // past that reaches the command, whose refusal is the content's; one
    // past the path's limit is 413.
    let past_endpoint = "!".repeat(mimid_agent::MAX_SIZE_REQUEST + 1);
    let (status, answer) = posted(
        alice.addr,
        &password,
        &serde_json::json!({"do": "attach", "room": "room", "name": "x", "content": past_endpoint}),
    )
    .await;
    assert_eq!(status, 422, "{answer}");
    assert!(answer.contains("not base64"), "{answer}");
    let largest = mimid_agent_store::blobs::MAX_ATTACHMENT_LEN.div_ceil(3) * 4;
    let past_path = "A".repeat(largest + 2 * 1024 * 1024);
    let (status, answer) = posted(
        alice.addr,
        &password,
        &serde_json::json!({"do": "attach", "room": "room", "name": "x", "content": past_path}),
    )
    .await;
    assert_eq!(status, 413, "{answer}");

    alice.stop().await;
}

/// `do attach` reads its file where the command runs, so a file over the
/// largest attachment is refused there, before the daemon is asked and
/// before it is read whole.
///
/// Oracle: MAX_ATTACHMENT_LEN, from the blob store; the daemon's address
/// is one nothing answers on, so a request sent would fail otherwise.
#[tokio::test]
async fn do_attach_refuses_a_file_over_the_largest_attachment_itself() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let config = Config::parse(&format!(
        r#"
        server_url = "http://127.0.0.1:9"
        user_uri = "{ALICE}"
        token_file = "{token}"
        state_dir = "{state}"
        listen = "127.0.0.1:0"
        "#,
        token = dir.join("token").display(),
        state = dir.join("state").display(),
    ))
    .unwrap();
    let large = dir.join("large.bin");
    std::fs::File::create(&large)
        .unwrap()
        .set_len(mimid_agent_store::blobs::MAX_ATTACHMENT_LEN as u64 + 1)
        .unwrap();
    let said: Vec<String> = [
        "attach",
        "room",
        large.to_str().unwrap(),
        "--at",
        "127.0.0.1:9",
    ]
    .iter()
    .map(|w| (*w).to_owned())
    .collect();
    let refused = mimid_agent::dump::drive(&config, &said, &mut Vec::new())
        .await
        .unwrap_err();
    assert!(
        matches!(refused, mimid_agent::dump::DumpError::TooLarge { .. }),
        "{refused}"
    );
}
