//! The identity-trust properties of draft-atwood-jmap-chat-00 through the
//! daemon (bead mimid-7n7n.10.9; docs/design/identity-trust.md §6.2):
//! ChatContact `comparisonCode`, `comparisonCodeCovers`, `trust`,
//! `verified` and `devices`; `ChatContact/set` verifying with the echo
//! (§Verifying a Contact); Message `senderDeviceId` and `senderTrust`;
//! the account capability's `ownIdentity` (§OwnIdentity).
//!
//! - Two daemons, alice's and bob's, each with a did:webvh log: both see
//!   the same code, covering both; bob verifies alice with it and not
//!   with other digits; `ownIdentity` lists bob's devices, his daemon's
//!   marked `isThisDevice`.
//! - bob's daemon and alice's bare devices under two did:webvh
//!   controllers: a stale echo after her identity changed is refused,
//!   verifying the new code accepts it and the summary is `verified`
//!   again, and each Message keeps the trust it arrived with.
//! - bob's daemon and alice's bare BasicCredential devices: a device is
//!   verified by its fingerprint, every refusal names its property, and
//!   a new device drops the summary to `unverified`.
//! - The same, with alice's first device verified: an edit and a
//!   retraction by her second, unverified device move the Message's
//!   `senderDeviceId` and `senderTrust`, and `Message/changes` lists it.
//! - A Reaction by that second device carries its own
//!   `senderDeviceId` and `senderTrust`, independent of the Message's,
//!   of verification, of an edit and of a retraction (decision
//!   mimid-islt).
//!
//! Oracles: each code and fingerprint is computed here from the users'
//! own SCIDs and keys with `mimid_agent_core::fingerprint` (checked
//! against a Python reproduction of libsignal's arithmetic, its
//! tests/fixtures/fingerprint), not read from the daemon, and grouped
//! here by hand into the display form draft-atwood-mls-didwebvh-credential-01
//! §Comparing Identities gives (five digits, one space). The Trust words
//! and the property names are written out from
//! draft-atwood-jmap-chat-00 §Trust, §ChatContact, §ChatContactDevice,
//! §Verifying a Contact and §OwnIdentity (jmap-chat-spec 026bcc0), and
//! §Reaction (37b6cf2, decision mimid-islt), and the mapping from the
//! table in the bead's draft text.

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::{ALICE, BOB, Client, Outcome, Running, Server, server};
use mimid_agent::Config;
use mimid_agent_core::fingerprint::{client_id, comparison_code, device_fingerprint, user_half};
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig, HostOptions, RoomStatus};
use serde_json::{Value, json};

/// The capability the identity and trust properties belong to, whose
/// account capability carries `ownIdentity` (draft-atwood-jmap-chat-00
/// §End-to-End Identity and Trust; bead mimid-1wgh.279).
const TRUST: &str = "urn:ietf:params:jmap:chat:trust";

/// `digits` in groups of five separated by single spaces, written here
/// rather than taken from the code under test.
fn display(digits: &str) -> String {
    digits
        .as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A daemon's configuration under `dir/<name>-state`, taking any invite,
/// with `extra` appended.
fn config(server: &Server, user: &'static str, dir: &Path, name: &str, extra: &str) -> Config {
    let token_file = dir.join(format!("{name}-server-token"));
    std::fs::write(&token_file, format!("{}\n", server.tokens[user])).unwrap();
    Config::parse(&format!(
        r#"
        server_url = "{}"
        user_uri = "{user}"
        token_file = "{}"
        state_dir = "{}"
        listen = "127.0.0.1:0"
        sync_interval_ms = 100
        key_packages = 3
        invites = "any"
        {extra}
        "#,
        server.base,
        token_file.display(),
        dir.join(format!("{name}-state")).display(),
    ))
    .unwrap()
}

/// `user`'s bare device whose state is in `dir/<name>-state`: the one a
/// daemon there will find, or a device of its own.
async fn device(server: &Server, user: &'static str, dir: &Path, name: &str) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir: dir.join(format!("{name}-state")),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

/// A did:webvh controller for `user` (path segment `id`) under update
/// key `seed`, listing `device`.
fn controller(seed: u8, id: &str, user: &str, device: &[u8]) -> DidLog {
    let signer = UpdateKey::from_seed(&[seed; 32]);
    let key: PublicKey = device.try_into().unwrap();
    DidLog::create_also_known_as(
        "a.example",
        id,
        "2026-12-04T12:00:00Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key],
        &[user.to_owned()],
    )
    .unwrap()
}

/// `log` written to `path` as a controller should, and the `[did_webvh]`
/// table naming it.
fn log_table(log: &DidLog, path: &Path) -> String {
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, log.did_log()).unwrap();
    std::fs::rename(&temporary, path).unwrap();
    format!("[did_webvh]\nlog_file = \"{}\"\n", path.display())
}

/// A device's Client key and fingerprint in display form, from its key.
fn device_of(key: &[u8], user: &str) -> (String, String) {
    (
        client_id(key).to_string(),
        display(device_fingerprint(key, user).unwrap().digits()),
    )
}

/// `agent` hosts a room named `name` and invites `user`, whose daemon
/// `daemon` takes it; the room's URI once that daemon is in. The invite
/// is tried again at each change at the server until `user`'s
/// KeyPackages are there.
async fn room_with(
    agent: &mut Agent,
    name: &str,
    user: &str,
    server: &Server,
    daemon: &Running,
) -> String {
    let room = agent.host_room(&HostOptions::named(name)).await.unwrap();
    let mut look = server.look();
    look.until("the invite to go through", async || {
        match agent.invite(&room, user).await {
            Ok(_) => Outcome::Ready(()),
            Err(_) => Outcome::Waiting,
        }
    })
    .await;
    common::until_store("the daemon to join", &daemon.store, |s| {
        s.state()
            .rooms()
            .values()
            .any(|r| r.uri == room && r.status == mimid_agent_store::record::RoomStatus::Active)
    })
    .await;
    room
}

/// Has `second`, a further device of a user already in `room`, join it
/// by external Commit, waking at each change at the server.
async fn join_own_room(second: &mut Agent, room: &str, server: &Server) {
    let mut look = server.look();
    look.until("the device to join its user's room", async || {
        second.join_own_rooms().await.unwrap();
        if second
            .rooms()
            .iter()
            .any(|r| r.uri == room && r.status == RoomStatus::Active)
        {
            return Outcome::Ready(());
        }
        let _ = second.poll().await.unwrap();
        Outcome::Waiting
    })
    .await;
}

/// The ChatContact of `user` as `client` reads it, if there is one.
async fn contact(client: &Client, user: &str) -> Option<Value> {
    client
        .get("ChatContact", None)
        .await
        .into_iter()
        .find(|c| c["identity"] == user)
}

/// Waits, woken by `daemon`'s change feed, until `client`'s ChatContact
/// of `user` satisfies `ready`, and returns it.
async fn contact_until(
    what: &str,
    daemon: &Running,
    client: &Client,
    user: &str,
    ready: impl Fn(&Value) -> bool,
) -> Value {
    common::until_probe(what, &daemon.store, || async {
        contact(client, user).await.filter(|c| ready(c))
    })
    .await
}

/// Every Message `client` reads, Chat by Chat.
async fn all_messages(client: &Client) -> Vec<Value> {
    let mut all = Vec::new();
    for chat in client.get("Chat", None).await {
        all.extend(client.messages(chat["id"].as_str().unwrap()).await);
    }
    all
}

/// Waits until `client` reads a Message whose body is `body`, and returns
/// it.
async fn message_until(daemon: &Running, client: &Client, body: &str) -> Value {
    common::until_probe(body, &daemon.store, || async {
        all_messages(client)
            .await
            .into_iter()
            .find(|m| m["body"] == body)
    })
    .await
}

/// The Message whose body is `body`, as `client` reads it now, if there
/// is one.
async fn find_message(client: &Client, body: &str) -> Option<Value> {
    all_messages(client)
        .await
        .into_iter()
        .find(|m| m["body"] == body)
}

/// The Message whose body is `body`, as `client` reads it now.
async fn message(client: &Client, body: &str) -> Value {
    find_message(client, body)
        .await
        .unwrap_or_else(|| panic!("no Message {body}"))
}

/// One `ChatContact/set` update of `id` with `patch`; the answer.
async fn update(client: &Client, id: &str, patch: Value) -> Value {
    client
        .call("ChatContact/set", json!({"update": {id: patch}}))
        .await
}

/// That `answer` refused the update of `id` with `invalidProperties`
/// naming exactly `properties`.
fn assert_refused(answer: &Value, id: &str, properties: &[&str]) {
    assert!(
        answer["updated"].get(id).is_none(),
        "updated though refused: {answer}"
    );
    let error = &answer["notUpdated"][id];
    assert_eq!(error["type"], "invalidProperties", "{answer}");
    let mut named: Vec<String> = serde_json::from_value(error["properties"].clone()).unwrap();
    named.sort();
    let mut want: Vec<String> = properties.iter().map(|p| (*p).to_owned()).collect();
    want.sort();
    assert_eq!(named, want, "{answer}");
}

/// The `ownIdentity` of the Session `daemon` serves now, and the
/// Session's state.
async fn own_identity(daemon: &Running) -> (Value, String) {
    let client = daemon.client().await.using(&[TRUST]);
    let own =
        client.session["accounts"][&client.account]["accountCapabilities"][TRUST]["ownIdentity"]
            .clone();
    (own, client.session["state"].as_str().unwrap().to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_see_one_code_and_it_alone_verifies_and_own_identity_marks_this_device() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;

    let alice_key = device(&server, ALICE, dir, "alice")
        .await
        .signature_public_key()
        .to_vec();
    let bob_key = device(&server, BOB, dir, "bob")
        .await
        .signature_public_key()
        .to_vec();
    let alice_log = controller(0x5a, "alice", ALICE, &alice_key);
    let bob_log = controller(0x7b, "bob", BOB, &bob_key);
    let alice = Running::start(&config(
        &server,
        ALICE,
        dir,
        "alice",
        &log_table(&alice_log, &dir.join("alice.jsonl")),
    ))
    .await;
    let bob = Running::start(&config(
        &server,
        BOB,
        dir,
        "bob",
        &log_table(&bob_log, &dir.join("bob.jsonl")),
    ))
    .await;

    // The oracle: both halves from the SCIDs the controllers wrote.
    let alice_half = user_half(alice_log.verified().scid(), ALICE).unwrap();
    let bob_half = user_half(bob_log.verified().scid(), BOB).unwrap();
    let code = display(comparison_code(&alice_half, &bob_half).digits());
    assert_eq!(code.len(), 60 + 11);

    let b = bob.client().await.using(&[TRUST]);
    let a = alice.client().await.using(&[TRUST]);
    let alice_id = b.create("ChatContact", json!({"identity": ALICE})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    b.create(
        "Chat",
        json!({"kind": "group", "name": "codes", "memberIds": [alice_id]}),
    )
    .await;

    // The code appears on both sides, and it is the same code.
    let of_alice = contact_until("bob's code for alice", &bob, &b, ALICE, |c| {
        c["comparisonCode"].is_string() && c["devices"].as_object().is_some_and(|d| !d.is_empty())
    })
    .await;
    let of_bob = contact_until("alice's code for bob", &alice, &a, BOB, |c| {
        c["comparisonCode"].is_string()
    })
    .await;
    assert_eq!(of_alice["comparisonCode"], json!(code), "{of_alice}");
    assert_eq!(of_bob["comparisonCode"], json!(code), "{of_bob}");
    assert_eq!(of_alice["comparisonCodeCovers"], "both");
    assert_eq!(of_bob["comparisonCodeCovers"], "both");
    // Pinned, nothing compared: `unverified` (the mapping's `pinned`),
    // the summary's rule 4 (a code covering the contact).
    let (alice_device, alice_fingerprint) = device_of(&alice_key, ALICE);
    assert_eq!(
        of_alice["devices"],
        json!({alice_device.as_str(): {
            "fingerprint": alice_fingerprint,
            "trust": "unverified",
            "verified": false,
        }}),
        "{of_alice}"
    );
    assert_eq!(of_alice["trust"], "unverified");
    assert_eq!(of_alice["verified"], false);

    // Digits that are not the code are refused, naming the echo; so is a
    // verify with none (crate-jmap's handler).
    let other = code.replacen(|c: char| c.is_ascii_digit(), "x", 1);
    let answer = update(
        &b,
        &alice_id,
        json!({"verified": true, "verifiedComparisonCode": other}),
    )
    .await;
    assert_refused(&answer, &alice_id, &["verifiedComparisonCode"]);
    let answer = update(&b, &alice_id, json!({"verified": true})).await;
    assert_refused(&answer, &alice_id, &["verifiedComparisonCode"]);
    // A patch to a device's server-set `isThisDevice` is refused.
    let answer = update(
        &b,
        &alice_id,
        json!({format!("devices/{alice_device}/isThisDevice"): true}),
    )
    .await;
    assert_refused(
        &answer,
        &alice_id,
        &[&format!("devices/{alice_device}/isThisDevice")],
    );
    let unchanged = contact(&b, ALICE).await.unwrap();
    assert_eq!(unchanged["verified"], false, "{unchanged}");
    assert_eq!(unchanged["trust"], "unverified", "{unchanged}");

    // The code itself verifies her, and the answer carries the trust it
    // moved: her device is covered by the code.
    let answer = update(
        &b,
        &alice_id,
        json!({"verified": true, "verifiedComparisonCode": code}),
    )
    .await;
    let updated = &answer["updated"][&alice_id];
    assert_eq!(updated["verified"], true, "{answer}");
    assert_eq!(updated["trust"], "verified", "{answer}");
    assert_eq!(
        updated["devices"][&alice_device]["trust"], "verified",
        "{answer}"
    );
    // A device verified by the code is not one verified by its own
    // fingerprint (§ChatContactDevice `verified`).
    assert_eq!(updated["devices"][&alice_device]["verified"], false);
    // The echo is not kept.
    let read = contact(&b, ALICE).await.unwrap();
    assert!(read.get("verifiedComparisonCode").is_none(), "{read}");
    assert_eq!(read["trust"], "verified", "{read}");

    // The capability gates them (bead mimid-1wgh.279): the Session
    // advertises it, with `ownIdentity` in the account's and not in the
    // chat capability; a request whose `using` does not name it sees none
    // of the trust properties, and its patch naming one is refused.
    assert_eq!(b.session["capabilities"][TRUST], json!({}), "{}", b.session);
    let account = &b.session["accounts"][&b.account]["accountCapabilities"];
    assert!(account[TRUST]["ownIdentity"].is_object(), "{account}");
    assert!(
        account["urn:ietf:params:jmap:chat"]
            .get("ownIdentity")
            .is_none(),
        "{account}"
    );
    let plain = bob.client().await;
    let without = contact(&plain, ALICE).await.unwrap();
    for property in [
        "comparisonCode",
        "comparisonCodeCovers",
        "trust",
        "verified",
        "devices",
    ] {
        assert!(without.get(property).is_none(), "{property}: {without}");
    }
    assert_eq!(without["identity"], ALICE, "{without}");
    let answer = update(&plain, &alice_id, json!({"verified": false})).await;
    assert_refused(&answer, &alice_id, &["verified"]);
    assert_eq!(contact(&b, ALICE).await.unwrap()["verified"], true);

    // A code covering only bob verifies nothing about dave, whom no
    // device of bob's has seen.
    let dave = b
        .create(
            "ChatContact",
            json!({"identity": "mimi://a.example/u/dave"}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let of_dave = contact(&b, "mimi://a.example/u/dave").await.unwrap();
    assert_eq!(of_dave["comparisonCode"], json!(display(bob_half.digits())));
    assert_eq!(of_dave["comparisonCodeCovers"], "owner");
    assert!(of_dave.get("devices").is_none(), "{of_dave}");
    let answer = update(
        &b,
        &dave,
        json!({"verified": true, "verifiedComparisonCode": display(bob_half.digits())}),
    )
    .await;
    assert_refused(&answer, &dave, &["verified"]);

    // Withdrawing the verification needs no echo.
    let answer = update(&b, &alice_id, json!({"verified": false})).await;
    assert_eq!(answer["updated"][&alice_id]["verified"], false, "{answer}");
    assert_eq!(
        answer["updated"][&alice_id]["trust"], "unverified",
        "{answer}"
    );

    // ownIdentity: bob's half, and his daemon's device, this one.
    let (bob_device, bob_fingerprint) = device_of(&bob_key, BOB);
    let (own, state) = own_identity(&bob).await;
    assert_eq!(own["comparisonCode"], json!(display(bob_half.digits())));
    assert_eq!(
        own["devices"],
        json!({bob_device.as_str(): {
            "fingerprint": bob_fingerprint,
            "trust": "unverified",
            "verified": false,
            "isThisDevice": true,
        }}),
        "{own}"
    );

    // A second device of bob's joins his room: both are listed, only the
    // daemon's is this device, and the Session's state moved.
    let room = bob
        .store
        .state()
        .rooms()
        .values()
        .find(|r| r.name.as_deref() == Some("codes"))
        .unwrap()
        .uri
        .clone();
    let mut second = device(&server, BOB, dir, "bob-2").await;
    join_own_room(&mut second, &room, &server).await;
    let (second_device, _) = device_of(second.signature_public_key(), BOB);
    let own = common::until_probe("bob's second device in ownIdentity", &bob.store, || async {
        let (own, state) = own_identity(&bob).await;
        own["devices"]
            .get(&second_device)
            .is_some()
            .then_some((own, state))
    })
    .await;
    let (own, moved) = own;
    assert_ne!(moved, state, "the Session's state moves with ownIdentity");
    let devices = own["devices"].as_object().unwrap();
    assert_eq!(devices.len(), 2, "{own}");
    assert_eq!(devices[&bob_device]["isThisDevice"], true, "{own}");
    assert_eq!(devices[&second_device]["isThisDevice"], false, "{own}");

    drop(second);
    bob.stop().await;
    alice.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_echo_is_refused_and_the_new_code_accepts_and_messages_keep_their_trust() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let bob = Running::start(&config(&server, BOB, dir, "bob", "")).await;
    let b = bob.client().await.using(&[TRUST]);

    // alice's first device, under her first controller.
    let mut a1 = device(&server, ALICE, dir, "alice-1").await;
    let first = controller(0x11, "alice", ALICE, a1.signature_public_key());
    a1.use_did_webvh_credential(first.credential().unwrap())
        .await
        .unwrap();
    let one = room_with(&mut a1, "one", BOB, &server, &bob).await;
    let (a1_device, a1_fingerprint) = device_of(a1.signature_public_key(), ALICE);

    // bob has no did:webvh: the code is alice's half, covering her.
    let first_code = display(user_half(first.verified().scid(), ALICE).unwrap().digits());
    a1.send_text(&one, "before").await.unwrap();
    let before = message_until(&bob, &b, "before").await;
    assert_eq!(before["senderDeviceId"], json!(a1_device), "{before}");
    assert_eq!(before["senderTrust"], "unverified", "{before}");
    let of_alice = contact(&b, ALICE).await.unwrap();
    let alice_id = of_alice["id"].as_str().unwrap().to_owned();
    assert_eq!(of_alice["comparisonCode"], json!(first_code), "{of_alice}");
    assert_eq!(of_alice["comparisonCodeCovers"], "contact");
    assert_eq!(
        of_alice["devices"][&a1_device]["fingerprint"],
        json!(a1_fingerprint)
    );

    // bob verifies her; the message keeps the trust it arrived with.
    let answer = update(
        &b,
        &alice_id,
        json!({"verified": true, "verifiedComparisonCode": first_code}),
    )
    .await;
    assert_eq!(
        answer["updated"][&alice_id]["trust"], "verified",
        "{answer}"
    );
    assert_eq!(message(&b, "before").await["senderTrust"], "unverified");
    a1.send_text(&one, "after").await.unwrap();
    let after = message_until(&bob, &b, "after").await;
    assert_eq!(after["senderTrust"], "verified", "{after}");

    // Her first device leaves: it is no longer one of her devices, and
    // she is still verified.
    a1.leave(&one).await.unwrap();
    let left = contact_until("a1 to leave alice's devices", &bob, &b, ALICE, |c| {
        c["devices"]
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
    })
    .await;
    assert_eq!(left["trust"], "verified", "{left}");
    assert_eq!(left["verified"], true, "{left}");

    // bob's client fetched the code; then alice turns up under another
    // controller, another SCID, before bob confirms.
    let fetched = contact(&b, ALICE).await.unwrap()["comparisonCode"].clone();
    assert_eq!(fetched, json!(first_code));
    let mut a2 = device(&server, ALICE, dir, "alice-2").await;
    let second = controller(0x22, "alice", ALICE, a2.signature_public_key());
    assert_ne!(first.verified().scid(), second.verified().scid());
    a2.use_did_webvh_credential(second.credential().unwrap())
        .await
        .unwrap();
    let two = room_with(&mut a2, "two", BOB, &server, &bob).await;
    let (a2_device, _) = device_of(a2.signature_public_key(), ALICE);
    let second_code = display(user_half(second.verified().scid(), ALICE).unwrap().digits());
    let changed = contact_until("alice's identity to change", &bob, &b, ALICE, |c| {
        c["trust"] == "changed"
    })
    .await;
    assert_eq!(changed["comparisonCode"], json!(second_code), "{changed}");
    assert_eq!(changed["devices"][&a2_device]["trust"], "changed");
    a2.send_text(&two, "changed").await.unwrap();
    let marked = message_until(&bob, &b, "changed").await;
    assert_eq!(marked["senderTrust"], "changed", "{marked}");

    // The digits fetched before the change are refused, and nothing
    // moves.
    let answer = update(
        &b,
        &alice_id,
        json!({"verified": true, "verifiedComparisonCode": fetched}),
    )
    .await;
    assert_refused(&answer, &alice_id, &["verifiedComparisonCode"]);
    assert_eq!(contact(&b, ALICE).await.unwrap()["trust"], "changed");

    // The new code accepts the new identity: her device on it is
    // verified, and so is she.
    let answer = update(
        &b,
        &alice_id,
        json!({"verified": true, "verifiedComparisonCode": second_code}),
    )
    .await;
    let updated = &answer["updated"][&alice_id];
    assert_eq!(updated["trust"], "verified", "{answer}");
    assert_eq!(updated["verified"], true, "{answer}");
    assert_eq!(updated["comparisonCode"], json!(second_code), "{answer}");
    assert_eq!(
        updated["devices"],
        json!({a2_device.as_str(): {
            "fingerprint": device_of(a2.signature_public_key(), ALICE).1,
            "trust": "verified",
            "verified": false,
        }}),
        "{answer}"
    );
    // Every message keeps the trust it arrived with.
    assert_eq!(message(&b, "before").await["senderTrust"], "unverified");
    assert_eq!(message(&b, "after").await["senderTrust"], "verified");
    assert_eq!(message(&b, "changed").await["senderTrust"], "changed");
    // A request whose `using` leaves out the trust capability sees
    // neither Message property (§End-to-End Identity and Trust).
    let plain = bob.client().await;
    let without = message(&plain, "changed").await;
    assert!(without.get("senderTrust").is_none(), "{without}");
    assert!(without.get("senderDeviceId").is_none(), "{without}");

    drop((a1, a2));
    bob.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_verify_by_fingerprint_and_a_new_one_drops_the_summary() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let bob = Running::start(&config(&server, BOB, dir, "bob", "")).await;
    let b = bob.client().await.using(&[TRUST]);

    // alice's BasicCredential device, and nothing per-user to compare.
    let mut a1 = device(&server, ALICE, dir, "alice-1").await;
    let room = room_with(&mut a1, "basic", BOB, &server, &bob).await;
    let (a1_device, a1_fingerprint) = device_of(a1.signature_public_key(), ALICE);
    let of_alice = contact_until("alice's device", &bob, &b, ALICE, |c| {
        c["devices"].get(&a1_device).is_some()
    })
    .await;
    let alice_id = of_alice["id"].as_str().unwrap().to_owned();
    assert!(of_alice.get("comparisonCode").is_none(), "{of_alice}");
    assert!(of_alice.get("comparisonCodeCovers").is_none(), "{of_alice}");
    assert_eq!(of_alice["trust"], "providerVouched", "{of_alice}");
    assert_eq!(
        of_alice["devices"][&a1_device],
        json!({"fingerprint": a1_fingerprint, "trust": "providerVouched", "verified": false})
    );

    // Refused, each naming its property: a contact with no code; a
    // fingerprint that is not the device's; a device she does not have.
    let answer = update(
        &b,
        &alice_id,
        json!({"verified": true, "verifiedComparisonCode": "12345"}),
    )
    .await;
    assert_refused(&answer, &alice_id, &["verified"]);
    let verified = format!("devices/{a1_device}/verified");
    let echo = format!("devices/{a1_device}/verifiedFingerprint");
    let answer = update(
        &b,
        &alice_id,
        json!({&verified: true, &echo: a1_fingerprint.replace(' ', "")}),
    )
    .await;
    assert_refused(&answer, &alice_id, &[&echo]);
    let answer = update(
        &b,
        &alice_id,
        json!({"devices/nosuchdevice/verified": true,
               "devices/nosuchdevice/verifiedFingerprint": a1_fingerprint}),
    )
    .await;
    assert_refused(
        &answer,
        &alice_id,
        &[
            "devices/nosuchdevice/verified",
            "devices/nosuchdevice/verifiedFingerprint",
        ],
    );
    // A refusal of one part refuses the whole update.
    let answer = update(
        &b,
        &alice_id,
        json!({"displayName": "A.", "verified": true, "verifiedComparisonCode": "1"}),
    )
    .await;
    assert_refused(&answer, &alice_id, &["verified"]);
    assert!(contact(&b, ALICE).await.unwrap()["displayName"].is_null());

    // Her fingerprint verifies her device, and with every device
    // verified, her.
    let answer = update(
        &b,
        &alice_id,
        json!({&verified: true, &echo: a1_fingerprint}),
    )
    .await;
    let updated = &answer["updated"][&alice_id];
    assert_eq!(
        updated["devices"][&a1_device],
        json!({"fingerprint": a1_fingerprint, "trust": "verified", "verified": true}),
        "{answer}"
    );
    assert_eq!(updated["trust"], "verified", "{answer}");
    let read = contact(&b, ALICE).await.unwrap();
    assert!(
        read["devices"][&a1_device]
            .get("verifiedFingerprint")
            .is_none(),
        "the echo is not kept: {read}"
    );

    // A second device of hers joins: not covered by what bob verified,
    // it is `unverified`, and so is she.
    a1.join_own_rooms().await.unwrap();
    let mut a2 = device(&server, ALICE, dir, "alice-2").await;
    join_own_room(&mut a2, &room, &server).await;
    let (a2_device, _) = device_of(a2.signature_public_key(), ALICE);
    let two = contact_until("alice's second device", &bob, &b, ALICE, |c| {
        c["devices"].get(&a2_device).is_some()
    })
    .await;
    assert_eq!(two["devices"][&a2_device]["trust"], "unverified", "{two}");
    assert_eq!(two["devices"][&a1_device]["trust"], "verified", "{two}");
    assert_eq!(two["trust"], "unverified", "{two}");

    // Withdrawing the first device's verification: nothing of hers is
    // verified, and her provider's word is all there is.
    let answer = update(&b, &alice_id, json!({&verified: false})).await;
    let updated = &answer["updated"][&alice_id];
    assert_eq!(updated["trust"], "providerVouched", "{answer}");
    assert_eq!(updated["devices"][&a1_device]["verified"], false);
    assert_eq!(updated["devices"][&a2_device]["trust"], "providerVouched");

    drop((a1, a2));
    bob.stop().await;
}

/// Regression test for bead mimid-hehk.270: an edit and a retraction
/// from a device of alice's that bob has not verified move the Message's
/// `senderDeviceId` and `senderTrust` to that device, as the store's
/// record does (bead mimid-hehk.126), and `Message/changes` lists the
/// Message, so a client that already had it sees the mark. alice's
/// first device is verified by its fingerprint and sends both messages;
/// her second, `unverified` (as in the test above), edits one and
/// retracts the other. Without the fix the Message kept `verified` and
/// the first device's Id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unverified_devices_edit_or_retraction_moves_the_messages_trust() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let bob = Running::start(&config(&server, BOB, dir, "bob", "")).await;
    let b = bob.client().await.using(&[TRUST]);

    let mut a1 = device(&server, ALICE, dir, "alice-1").await;
    let room = room_with(&mut a1, "edits", BOB, &server, &bob).await;
    let (a1_device, a1_fingerprint) = device_of(a1.signature_public_key(), ALICE);
    let of_alice = contact_until("alice's device", &bob, &b, ALICE, |c| {
        c["devices"].get(&a1_device).is_some()
    })
    .await;
    let alice_id = of_alice["id"].as_str().unwrap().to_owned();
    let verified = format!("devices/{a1_device}/verified");
    let echo = format!("devices/{a1_device}/verifiedFingerprint");
    let answer = update(
        &b,
        &alice_id,
        json!({&verified: true, &echo: a1_fingerprint}),
    )
    .await;
    assert_eq!(
        answer["updated"][&alice_id]["trust"], "verified",
        "{answer}"
    );

    let edited = a1.send_text(&room, "to edit").await.unwrap();
    let retracted = a1.send_text(&room, "to retract").await.unwrap();
    message_until(&bob, &b, "to edit").await;
    let to_retract = message_until(&bob, &b, "to retract").await;
    let retract_id = to_retract["id"].as_str().unwrap().to_owned();
    for body in ["to edit", "to retract"] {
        let m = message(&b, body).await;
        assert_eq!(m["senderTrust"], "verified", "{m}");
        assert_eq!(m["senderDeviceId"], json!(a1_device), "{m}");
    }

    a1.join_own_rooms().await.unwrap();
    let mut a2 = device(&server, ALICE, dir, "alice-2").await;
    join_own_room(&mut a2, &room, &server).await;
    let (a2_device, _) = device_of(a2.signature_public_key(), ALICE);
    let two = contact_until("alice's second device", &bob, &b, ALICE, |c| {
        c["devices"].get(&a2_device).is_some()
    })
    .await;
    assert_eq!(two["devices"][&a2_device]["trust"], "unverified", "{two}");
    let since = b.call("Message/get", json!({"ids": []})).await["state"].clone();

    // The edit: the text shown is the second device's, so is the trust.
    a2.send_edit(&room, &edited.message_id, "edited by two", false)
        .await
        .unwrap();
    let m = message_until(&bob, &b, "edited by two").await;
    assert_eq!(m["senderTrust"], "unverified", "{m}");
    assert_eq!(m["senderDeviceId"], json!(a2_device), "{m}");
    let changes = b
        .call("Message/changes", json!({"sinceState": since}))
        .await;
    assert!(
        changes["updated"]
            .as_array()
            .unwrap()
            .contains(&m["id"].clone()),
        "{changes}"
    );

    // The retraction.
    let since = changes["newState"].clone();
    a2.send_retraction(&room, &retracted.message_id, false)
        .await
        .unwrap();
    let m = common::until_probe("the retraction", &bob.store, || async {
        b.get("Message", Some(vec![retract_id.as_str()]))
            .await
            .into_iter()
            .find(|m| m["deletedForAll"] == true)
    })
    .await;
    assert_eq!(m["senderTrust"], "unverified", "{m}");
    assert_eq!(m["senderDeviceId"], json!(a2_device), "{m}");
    let changes = b
        .call("Message/changes", json!({"sinceState": since}))
        .await;
    assert!(
        changes["updated"]
            .as_array()
            .unwrap()
            .contains(&json!(retract_id)),
        "{changes}"
    );

    drop((a1, a2));
    bob.stop().await;
}

/// A Reaction projects the reacting device's own `senderDeviceId` and
/// `senderTrust` (decision mimid-islt), independent of the Message's:
/// alice's second, unverified device reacts to a Message her verified
/// first device sent, so the two snapshots differ; verifying the second
/// device, editing the Message and retracting another Message change
/// neither reaction property; the owner's own reaction has neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reaction_projects_its_own_device_and_trust_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;
    let bob = Running::start(&config(&server, BOB, dir, "bob", "")).await;
    let b = bob.client().await.using(&[TRUST]);

    let mut a1 = device(&server, ALICE, dir, "alice-1").await;
    let room = room_with(&mut a1, "reactions", BOB, &server, &bob).await;
    let (a1_device, a1_fingerprint) = device_of(a1.signature_public_key(), ALICE);
    let of_alice = contact_until("alice's device", &bob, &b, ALICE, |c| {
        c["devices"].get(&a1_device).is_some()
    })
    .await;
    let alice_id = of_alice["id"].as_str().unwrap().to_owned();
    let verified = format!("devices/{a1_device}/verified");
    let echo = format!("devices/{a1_device}/verifiedFingerprint");
    let answer = update(
        &b,
        &alice_id,
        json!({&verified: true, &echo: a1_fingerprint}),
    )
    .await;
    assert_eq!(
        answer["updated"][&alice_id]["trust"], "verified",
        "{answer}"
    );

    let reacted = a1.send_text(&room, "react to me").await.unwrap();
    let other = a1.send_text(&room, "retract me").await.unwrap();
    message_until(&bob, &b, "react to me").await;
    let retract_id = message_until(&bob, &b, "retract me").await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    a1.join_own_rooms().await.unwrap();
    let mut a2 = device(&server, ALICE, dir, "alice-2").await;
    join_own_room(&mut a2, &room, &server).await;
    let (a2_device, a2_fingerprint) = device_of(a2.signature_public_key(), ALICE);
    contact_until("alice's second device", &bob, &b, ALICE, |c| {
        c["devices"].get(&a2_device).is_some()
    })
    .await;

    a2.send_reaction(&room, &reacted.message_id, "+1")
        .await
        .unwrap();
    let m = common::until_probe("alice's reaction", &bob.store, || async {
        let m = find_message(&b, "react to me").await?;
        let has = m["reactions"]
            .as_object()
            .is_some_and(|r| r.values().any(|v| v["senderId"] == json!(alice_id)));
        has.then_some(m)
    })
    .await;
    assert_eq!(m["senderDeviceId"], json!(a1_device), "{m}");
    assert_eq!(m["senderTrust"], "verified", "{m}");
    let reaction_of = |m: &Value, sender: &str| -> Value {
        m["reactions"]
            .as_object()
            .unwrap()
            .values()
            .find(|r| r["senderId"] == json!(sender))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let reaction = reaction_of(&m, &alice_id);
    assert_eq!(reaction["senderDeviceId"], json!(a2_device), "{m}");
    assert_eq!(reaction["senderTrust"], "unverified", "{m}");

    // A request that does not name the trust capability gets neither
    // property, on the Message or on its Reactions, though the agent
    // has both snapshots.
    let plain = bob.client().await;
    let hidden = message(&plain, "react to me").await;
    assert!(hidden.get("senderDeviceId").is_none(), "{hidden}");
    let reaction = reaction_of(&hidden, &alice_id);
    assert!(reaction.get("senderDeviceId").is_none(), "{hidden}");
    assert!(reaction.get("senderTrust").is_none(), "{hidden}");

    // The owner's own reaction is a different peer's, and carries
    // neither property: the agent has no end-to-end view of its own
    // reacting device here.
    let id = m["id"].as_str().unwrap().to_owned();
    let answer = b
        .call(
            "Message/set",
            json!({"update": {&id: {"reactions/bob-1": {"emoji": "🎉"}}}}),
        )
        .await;
    assert!(answer["updated"].get(&id).is_some(), "{answer}");
    let m = common::until_probe("the owner's reaction", &bob.store, || async {
        let m = find_message(&b, "react to me").await?;
        reaction_of(&m, &b.account).is_object().then_some(m)
    })
    .await;
    let own = reaction_of(&m, &b.account);
    assert!(own.get("senderDeviceId").is_none(), "{m}");
    assert!(own.get("senderTrust").is_none(), "{m}");
    let reaction = reaction_of(&m, &alice_id);
    assert_eq!(reaction["senderDeviceId"], json!(a2_device), "{m}");
    assert_eq!(reaction["senderTrust"], "unverified", "{m}");

    // Verifying the reacting device changes the contact's trust now,
    // never the snapshot taken when the reaction arrived.
    let verified = format!("devices/{a2_device}/verified");
    let echo = format!("devices/{a2_device}/verifiedFingerprint");
    let answer = update(
        &b,
        &alice_id,
        json!({&verified: true, &echo: a2_fingerprint}),
    )
    .await;
    assert_eq!(
        answer["updated"][&alice_id]["trust"], "verified",
        "{answer}"
    );
    let m = message(&b, "react to me").await;
    let reaction = reaction_of(&m, &alice_id);
    assert_eq!(reaction["senderTrust"], "unverified", "{m}");
    assert_eq!(reaction["senderDeviceId"], json!(a2_device), "{m}");

    // An edit of the Message by the first device moves only the
    // Message's pair.
    a1.poll().await.unwrap();
    a1.send_edit(&room, &reacted.message_id, "react to me, edited", false)
        .await
        .unwrap();
    let m = message_until(&bob, &b, "react to me, edited").await;
    assert_eq!(m["senderDeviceId"], json!(a1_device), "{m}");
    assert_eq!(m["senderTrust"], "verified", "{m}");
    let reaction = reaction_of(&m, &alice_id);
    assert_eq!(reaction["senderDeviceId"], json!(a2_device), "{m}");
    assert_eq!(reaction["senderTrust"], "unverified", "{m}");

    // A retraction of another Message leaves it alone too.
    a2.send_retraction(&room, &other.message_id, false)
        .await
        .unwrap();
    common::until_probe("the retraction", &bob.store, || async {
        b.get("Message", Some(vec![retract_id.as_str()]))
            .await
            .into_iter()
            .find(|m| m["deletedForAll"] == true)
    })
    .await;
    let m = message(&b, "react to me, edited").await;
    let reaction = reaction_of(&m, &alice_id);
    assert_eq!(reaction["senderDeviceId"], json!(a2_device), "{m}");
    assert_eq!(reaction["senderTrust"], "unverified", "{m}");

    drop((a1, a2));
    bob.stop().await;
}
