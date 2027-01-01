//! The IRC front end shown a user who has a did:webvh DID (bead
//! mimid-i0id.14).
//!
//! Every other IRC test builds users with BasicCredential leaves, so
//! `Person::did` is `None` throughout and what those tests pin is the
//! branch beside each DID line: 320 saying there is none, 766 for the
//! `identity` key, an empty metadata batch in the registration burst.
//! The lines that carry a DID were written and never driven.
//!
//! Here bob's daemon reads a did:webvh log naming its own device, so
//! bob's leaves carry the credential and alice's agent sets his
//! `Person::did` when it verifies them. alice runs the IRC front end and
//! asks about him.
//!
//! Oracles: `mls_didwebvh::controller` builds the log, whose output the
//! mls-didwebvh tests check against an independent did:webvh verifier;
//! ~/PROJECT/IETF/specs/ircv3-metadata.md for 761's parameters and for
//! the registration burst's `metadata` batch; meshIRCd's 320 shapes for
//! the WHOIS lines (bead mimid-i0id.11), and bead mimid-i0id.12 for the
//! value being a minimal DID document.

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::irc::Irc;
use common::{ALICE, BOB, Running, Server, server};
use mimid_agent::Config;
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig};
use serde_json::json;

/// A daemon's configuration, with `extra` appended; `[irc]` on a free
/// loopback port when `irc`.
fn config(
    server: &Server,
    user: &'static str,
    dir: &Path,
    name: &str,
    irc: bool,
    extra: &str,
) -> Config {
    let token_file = dir.join(format!("{name}-server-token"));
    std::fs::write(&token_file, format!("{}\n", server.tokens[user])).unwrap();
    let irc = if irc {
        "[irc]\nlisten = \"127.0.0.1:0\"\n"
    } else {
        ""
    };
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
        {irc}
        {extra}
        "#,
        server.base,
        token_file.display(),
        dir.join(format!("{name}-state")).display(),
    ))
    .unwrap()
}

/// The signature key of the identity in `<dir>/<name>-state`, minted now
/// as the daemon will find it.
async fn device_key(server: &Server, user: &'static str, dir: &Path, name: &str) -> PublicKey {
    let agent = Agent::open(AgentConfig {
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
    .unwrap();
    agent.signature_public_key().try_into().unwrap()
}

/// A controller for `user`, listing `devices` and `did_keys` in
/// `alsoKnownAs`, and the log written into place at `path` as a
/// controller should.
fn write_controller(
    seed: u8,
    id: &str,
    user: &str,
    devices: &[PublicKey],
    did_keys: &[&str],
    path: &Path,
) {
    let signer = UpdateKey::from_seed(&[seed; 32]);
    let mut also_known_as = vec![user.to_owned()];
    also_known_as.extend(did_keys.iter().map(|key| (*key).to_owned()));
    let log = DidLog::create_also_known_as(
        "a.example",
        id,
        "2026-11-20T12:00:01Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        devices,
        &also_known_as,
    )
    .unwrap();
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, log.did_log()).unwrap();
    std::fs::rename(&temporary, path).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dids_lines_are_what_irc_shows_of_a_verified_user() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;

    // Each user's controller lists that user's one device, so both
    // carry a did:webvh credential: bob's is what alice is shown, and
    // alice's own is what her registration burst carries.
    let alice_key = device_key(&server, ALICE, dir, "alice").await;
    let bob_key = device_key(&server, BOB, dir, "bob").await;
    let alice_log = dir.join("alice.jsonl");
    let bob_log = dir.join("bob.jsonl");
    let alice_keys = ["did:key:z6MkAlice"];
    let bob_keys = ["did:key:z6MkBobOne", "did:key:z6MkBobTwo"];
    write_controller(0x5a, "alice", ALICE, &[alice_key], &alice_keys, &alice_log);
    write_controller(0x7b, "bob", BOB, &[bob_key], &bob_keys, &bob_log);
    let table = |file: &Path| format!("[did_webvh]\nlog_file = \"{}\"\n", file.display());
    let alice = Running::start(&config(
        &server,
        ALICE,
        dir,
        "alice",
        true,
        &table(&alice_log),
    ))
    .await;
    let bob = Running::start(&config(&server, BOB, dir, "bob", false, &table(&bob_log))).await;

    // bob hosts a room and invites alice, whose daemon takes any invite:
    // her agent then verifies his leaf and records his DID.
    let b = bob.client().await;
    let alice_contact = b.create("ChatContact", json!({"identity": ALICE})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    b.create(
        "Chat",
        json!({"kind": "group", "name": "dids", "memberIds": [alice_contact]}),
    )
    .await;
    common::until_store("alice to know bob's DID", &alice.store, |store| {
        store
            .state()
            .people()
            .values()
            .any(|person| person.user == BOB && person.did.is_some())
    })
    .await;
    let bob_did = alice
        .store
        .state()
        .people()
        .values()
        .find(|person| person.user == BOB)
        .and_then(|person| person.did.clone())
        .expect("bob's DID");
    assert!(bob_did.starts_with("did:webvh:"), "{bob_did}");
    let bob_did_keys = alice
        .store
        .state()
        .people()
        .values()
        .find(|person| person.user == BOB)
        .map(|person| person.did_keys.clone())
        .expect("bob's person");
    assert_eq!(
        bob_did_keys,
        bob_keys.map(str::to_owned),
        "bob's did:key names, in his log's order"
    );

    let (mut a, burst) = Irc::register(
        alice.irc.unwrap(),
        &alice.token(),
        "alice",
        &["message-tags", "server-time", "batch", "draft/metadata-2"],
    )
    .await;

    // WHOIS: 320 carries the DID and that it was verified, in meshIRCd's
    // shapes, where every other test sees the line saying there is none.
    a.send(&format!("WHOIS {BOB}")).await;
    let said = a.sync().await;
    let special: Vec<&common::irc::Msg> = said.iter().filter(|m| m.command == "320").collect();
    let texts: Vec<&str> = special.iter().map(|m| m.text()).collect();
    assert!(
        texts.contains(&format!("DID {bob_did}").as_str()),
        "the DID itself: {texts:#?}"
    );
    assert!(
        texts.contains(&"Verified true"),
        "and that it was verified: {texts:#?}"
    );
    for key in bob_keys {
        assert!(
            texts.contains(&format!("AKA {key}").as_str()),
            "the did:key name {key}: {texts:#?}"
        );
    }
    let nick = said
        .iter()
        .find(|m| m.command == "311")
        .map(|m| m.params[1].clone())
        .expect("a 311");

    // 760 RPL_WHOISKEYVALUE carries it too, to this client, which took
    // the capability (bead mimid-i0id.13).
    let document = format!(
        "{{\"id\":\"{bob_did}\",\"alsoKnownAs\":[\"{}\",\"{}\"]}}",
        bob_keys[0], bob_keys[1]
    );
    let keys: Vec<&common::irc::Msg> = said.iter().filter(|m| m.command == "760").collect();
    assert_eq!(keys.len(), 1, "{said:#?}");
    assert_eq!(
        keys[0].params,
        [
            "alice-a-cr3p".to_owned(),
            nick.clone(),
            "identity".to_owned(),
            "*".to_owned(),
            document.clone(),
        ],
        "{}",
        keys[0].raw
    );

    // METADATA GET: 761 with the target, the key, the visibility and a
    // minimal DID document, where every other test sees 766.
    a.send(&format!("METADATA {nick} GET identity")).await;
    let said = a.sync().await;
    let value = said
        .iter()
        .find(|m| m.command == "761")
        .unwrap_or_else(|| panic!("{said:#?}"));
    assert_eq!(
        value.params,
        [
            "alice-a-cr3p".to_owned(),
            nick.clone(),
            "identity".to_owned(),
            "*".to_owned(),
            document.clone(),
        ],
        "{}",
        value.raw
    );
    assert!(
        said.iter().all(|m| m.command != "766"),
        "set, not unset: {said:#?}"
    );

    // The service's `identity` is the long form of the same facts (bead
    // mimid-i0id.11): it names the did:key aliases as names, not as
    // credentials (decision mimid-1wgh.97).
    a.send(&format!("PRIVMSG *mimid :identity {nick}")).await;
    let said = a.sync().await;
    let identity: Vec<&str> = said
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(|m| m.text())
        .collect();
    for key in bob_keys {
        assert!(
            identity.contains(&format!("  also known as: {key}").as_str()),
            "the service's identity line for {key}: {identity:#?}"
        );
    }

    // The registration burst carries alice's own identity, which is not
    // on a person record of hers -- a person record is a contact -- but
    // on `State::own_did`, read from her own leaves at each sync (bead
    // mimid-i0id.16).
    let own: Vec<&common::irc::Msg> = burst.iter().filter(|m| m.command == "METADATA").collect();
    assert_eq!(own.len(), 1, "{burst:#?}");
    assert_eq!(own[0].params[1], "identity", "{}", own[0].raw);
    assert!(
        own[0].params[3].starts_with("{\"id\":\"did:webvh:"),
        "{}",
        own[0].raw
    );
    let mine = own[0].params[3].clone();
    assert_ne!(mine, document, "her own DID, not bob's");
    assert!(
        mine.contains("\"alsoKnownAs\":[\"did:key:z6MkAlice\"]"),
        "her own did:key names: {}",
        own[0].raw
    );

    // And `METADATA * GET identity` answers it rather than 766.
    a.send("METADATA * GET identity").await;
    let said = a.sync().await;
    let value = said
        .iter()
        .find(|m| m.command == "761")
        .unwrap_or_else(|| panic!("{said:#?}"));
    assert_eq!(value.params[4], mine, "{}", value.raw);
    assert!(
        said.iter().all(|m| m.command != "766"),
        "set, not unset: {said:#?}"
    );

    // WHOIS of her own nick says the DID and that it was verified, where
    // it used to say there was none.
    a.send("WHOIS alice-a-cr3p").await;
    let said = a.sync().await;
    let hers: Vec<&str> = said
        .iter()
        .filter(|m| m.command == "320")
        .map(|m| m.text())
        .collect();
    assert!(
        hers.iter().any(|line| line.starts_with("DID did:webvh:")),
        "{hers:#?}"
    );
    assert!(hers.contains(&"Verified true"), "{hers:#?}");
    assert!(
        hers.contains(&"AKA did:key:z6MkAlice"),
        "her own did:key name: {hers:#?}"
    );

    // A channel SYNC carries one line per member who has a DID, which
    // is the case the subscription list was built to bound. The channel
    // is bob's room name through `names::new_channel`, which keeps the
    // channel characters of "dids" and adds nothing.
    a.send("METADATA * SUB identity").await;
    let said = a.sync().await;
    assert_eq!(
        said.iter().filter(|m| m.command == "770").count(),
        1,
        "{said:#?}"
    );
    a.send("METADATA #dids SYNC").await;
    let said = a.sync().await;
    assert!(
        said.iter().all(|m| m.command != "FAIL"),
        "#dids is a channel this connection shows: {said:#?}"
    );
    let synced: Vec<&common::irc::Msg> = said.iter().filter(|m| m.command == "METADATA").collect();
    // Both members: each daemon's own leaves carry a DID, and alice's
    // own is hers from `State::own_did`.
    assert_eq!(synced.len(), 2, "both members: {said:#?}");
    for line in &synced {
        assert_eq!(line.params[1], "identity", "{}", line.raw);
        assert!(
            line.params[3].starts_with("{\"id\":\"did:webvh:"),
            "{}",
            line.raw
        );
    }

    drop(a);
    bob.stop().await;
    alice.stop().await;
}
