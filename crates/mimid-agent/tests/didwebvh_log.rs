//! A running daemon takes a newer did:webvh log (bead mimid-1wgh.4.81.28):
//! alice has two daemons, d1 and d2, with a did_webvh credential listing
//! both, in a room with bob. Her controller's next log revokes d2 and is
//! POSTed to d1's endpoint: d1 commits it, d2 (still running, never
//! restarted) finds itself out of the room. A log that names another user,
//! or does not extend the current one, is refused with the reason and
//! changes nothing. A log written to d1's `log_file` is taken without a
//! request.
//!
//! Oracles: the logs come from `mls_didwebvh::controller`, whose output the
//! mls-didwebvh tests check against an independent did:webvh verifier;
//! which device each log lists is set here. d2's removal is what d2's own
//! JMAP account shows (its Chat without its owner), and the refusals are
//! the HTTP status and reason, with the agent's state probed afterwards.

#![forbid(unsafe_code)]

mod common;

use std::path::{Path, PathBuf};

use common::{ALICE, BOB, Client, Running, Server, server};
use mimid_agent::Config;
use mimid_agent::didwebvh::DID_WEBVH_LOG_PATH;
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig};
use serde_json::{Value, json};

/// How long a wait for a sync round may take before the test fails.
/// Not a guess at when the round has come: each wait ends on the round
/// itself, and this bound only turns a round that never comes (a sync
/// task that died, a turn never given back) into a failure that names
/// what was awaited, where it would otherwise hang the run (bead
/// mimid-vc8m.12, whose sync task once died on a blocking wait for the
/// write gate's turn).
const NO_ROUND: std::time::Duration = std::time::Duration::from_secs(120);

/// The next sync round of a runner whose `rounds` are followed, or a
/// failure naming `what` once [`NO_ROUND`] has passed without one.
async fn next_round(
    what: &str,
    rounds: &mut tokio::sync::watch::Receiver<mimid_agent_store::runner::SyncRound>,
) {
    match tokio::time::timeout(NO_ROUND, rounds.changed()).await {
        Ok(changed) => changed.unwrap(),
        Err(_) => panic!("no sync round in {NO_ROUND:?} while waiting for {what}"),
    }
}

/// The configuration of a daemon named `name` for `user`, as
/// `common::config`, with `extra` appended (a `[did_webvh]` table).
fn config(server: &Server, user: &'static str, dir: &Path, name: &str, extra: &str) -> Config {
    config_every(server, user, dir, name, extra, 100)
}

/// [`config`] with a sync turn every `sync_interval_ms` without a
/// wake-up.
fn config_every(
    server: &Server,
    user: &'static str,
    dir: &Path,
    name: &str,
    extra: &str,
    sync_interval_ms: u64,
) -> Config {
    let token_file = dir.join(format!("{name}-server-token"));
    std::fs::write(&token_file, format!("{}\n", server.tokens[user])).unwrap();
    Config::parse(&format!(
        r#"
        server_url = "{}"
        user_uri = "{user}"
        token_file = "{}"
        state_dir = "{}"
        listen = "127.0.0.1:0"
        sync_interval_ms = {sync_interval_ms}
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

fn time(s: u32) -> String {
    format!("2026-11-20T12:00:{s:02}Z")
}

/// A controller for `user`: an update key from `seed`, `user` in
/// `alsoKnownAs`.
fn controller(seed: u8, id: &str, user: &str, devices: &[PublicKey]) -> (DidLog, UpdateKey) {
    let signer = UpdateKey::from_seed(&[seed; 32]);
    let log = DidLog::create_also_known_as(
        "a.example",
        id,
        &time(1),
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
            portable: false,
        },
        &signer,
        devices,
        &[user.to_owned()],
    )
    .unwrap();
    (log, signer)
}

/// Writes `log` to `path` and renames it into place, as a controller
/// should.
fn write_log(path: &Path, log: &DidLog) {
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, log.did_log()).unwrap();
    std::fs::rename(&temporary, path).unwrap();
}

/// POSTs `log` to `daemon`'s did:webvh endpoint: the status and answer.
async fn post_log(daemon: &Running, log: &DidLog) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(format!("{}{DID_WEBVH_LOG_PATH}", daemon.base()))
        .bearer_auth(daemon.token())
        .header("content-type", "application/json")
        .body(json!({"didLog": String::from_utf8(log.did_log()).unwrap()}).to_string())
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (
        status,
        serde_json::from_slice(&response.bytes().await.unwrap()).unwrap(),
    )
}

/// Waits until `client`'s account has a Chat of `room` of which `ready`
/// holds; that Chat. A Chat of any other room fails the test at once:
/// `room` is the only conversation here, and alice's self rooms, the one
/// kept and any left for it, are none (docs/design/self-room.md §4.1,
/// §4.3; bead mimid-z4hm).
async fn chat_of(
    daemon: &Running,
    client: &Client,
    room: &str,
    ready: impl Fn(&Value) -> bool,
) -> Value {
    // The daemon says when a Chat moves, so wait for that rather than
    // asking again on a timer.
    let mut events = client.events().await;
    loop {
        // Only Chats of a room: the system Chat, which a notice about the
        // user's own devices in the self room makes, is bound to none.
        let chats: Vec<Value> = client
            .get("Chat", None)
            .await
            .into_iter()
            .filter(|chat| {
                common::room_of_chat(&daemon.store, chat["id"].as_str().unwrap()).is_some()
            })
            .collect();
        if let Some(other) = chats
            .iter()
            .find(|chat| !common::bound_to(&daemon.store, chat, room))
        {
            panic!("a Chat of a room other than {room}: {other}");
        }
        if let Some(chat) = chats.into_iter().find(|chat| ready(chat)) {
            return chat;
        }
        events.until_changed("Chat").await;
    }
}

fn has_member(chat: &Value, id: &str) -> bool {
    chat["members"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["id"] == id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_daemon_takes_a_newer_log_from_its_endpoint_and_its_file() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB]).await;

    // alice's controller lists d1 and d2; each daemon reads the log from
    // its file at start.
    let k1 = device_key(&server, ALICE, dir, "d1").await;
    let k2 = device_key(&server, ALICE, dir, "d2").await;
    let (mut log, signer) = controller(0x5a, "alice", ALICE, &[k1, k2]);
    let v1 = log.clone();
    let file1: PathBuf = dir.join("d1.jsonl");
    let file2: PathBuf = dir.join("d2.jsonl");
    write_log(&file1, &log);
    write_log(&file2, &log);
    let table = |file: &Path| format!("[did_webvh]\nlog_file = \"{}\"\n", file.display());
    let d1 = Running::start(&config(&server, ALICE, dir, "d1", &table(&file1))).await;
    let d2 = Running::start(&config(&server, ALICE, dir, "d2", &table(&file2))).await;
    let bob = Running::start(&config(&server, BOB, dir, "bob", "")).await;

    // bob makes a group Chat with alice: both of her devices are added and
    // join.
    let b = bob.client().await;
    let alice_contact = b.create("ChatContact", json!({"identity": ALICE})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let created = b
        .create(
            "Chat",
            json!({"kind": "group", "name": "devices", "memberIds": [alice_contact]}),
        )
        .await;
    let room = common::room_of_chat(&bob.store, created["id"].as_str().unwrap()).unwrap();
    let c1 = d1.client().await;
    let c2 = d2.client().await;
    chat_of(&d1, &c1, &room, |_| true).await;
    let chat2 = chat_of(&d2, &c2, &room, |_| true).await;
    assert!(has_member(&chat2, &c2.account), "{chat2}");
    // Both devices in alice's self room too ([self_room] is on by
    // default), as d1 sees it: the revocation below removes d2 there as
    // well (docs/design/self-room.md §8.1). d1 and d2 may each have made
    // one at start; d1 is in the kept one alone once they converge
    // (§4.3), so the revocation reaches two rooms, not three.
    let self_room = common::until_probe("d1 to see d2 in the self room", &d1.store, || async {
        let agent = d1.store.agent().lock().await;
        let [room] = <[String; 1]>::try_from(agent.self_rooms()).ok()?;
        (agent.clients(&room).map_or(0, |c| c.len()) == 2).then_some(room)
    })
    .await;

    // The endpoint is behind the local token.
    let unauthorized = reqwest::Client::new()
        .post(format!("{}{DID_WEBVH_LOG_PATH}", d1.base()))
        .header("content-type", "application/json")
        .body(json!({"didLog": ""}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), 401);

    // The controller revokes d2; the log goes to d1's endpoint.
    log.append(&time(2), &Parameters::default(), &signer, &[k1])
        .unwrap();
    let v2 = log.clone();
    let (status, answer) = post_log(&d1, &v2).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["applied"], json!(true));
    assert_eq!(answer["unchanged"], json!(false));
    assert_eq!(answer["version"], json!(2));
    assert_eq!(answer["rooms"], json!(2));
    let mut committed: Vec<String> = serde_json::from_value(answer["committed"].clone()).unwrap();
    committed.sort();
    let mut both = vec![room.clone(), self_room];
    both.sort();
    assert_eq!(committed, both);
    assert_eq!(answer["proposed"], json!([]));
    assert_eq!(answer["failed"], json!([]));

    // d2, still running, finds itself out of the room.
    chat_of(&d2, &c2, &room, |chat| !has_member(chat, &c2.account)).await;

    // The same log again changes nothing.
    let (status, answer) = post_log(&d1, &v2).await;
    assert_eq!((status, answer["unchanged"].clone()), (200, json!(true)));

    // Refused: a log that names another user, and one that does not
    // extend the current one (the older v1). Nothing changes: v2 is still
    // the current log.
    let (bobs, _) = controller(0x6b, "bob", BOB, &[k1]);
    let (status, answer) = post_log(&d1, &bobs).await;
    assert_eq!(status, 422, "{answer}");
    assert_eq!(answer["applied"], json!(false));
    assert!(
        answer["reason"].as_str().unwrap().contains("does not name"),
        "{answer}"
    );
    let (status, answer) = post_log(&d1, &v1).await;
    assert_eq!(status, 422, "{answer}");
    assert!(
        answer["reason"].as_str().unwrap().contains("successor"),
        "{answer}"
    );
    let (status, answer) = post_log(&d1, &v2).await;
    assert_eq!((status, answer["unchanged"].clone()), (200, json!(true)));

    // A malformed body is refused before the agent sees it.
    let malformed = reqwest::Client::new()
        .post(format!("{}{DID_WEBVH_LOG_PATH}", d1.base()))
        .bearer_auth(d1.token())
        .header("content-type", "application/json")
        .body(r#"{"didLog": "x", "extra": 1}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), 400);

    // The controller writes v3 to d1's file; d1 takes it without a
    // request. Probe: v2 is unchanged until then, and no longer a
    // successor after.
    log.append(&time(3), &Parameters::default(), &signer, &[k1])
        .unwrap();
    write_log(&file1, &log);
    // The file is looked at before each sync, so the end of a round is
    // what says the watch has run. The change feed is not: it moves
    // only when the take commits in a room, and a credential offered as
    // a proposal, or refused by the hub, records nothing.
    until_round("d1 to take the file's log", &d1, || moved_past(&d1, &v2)).await;
    let (status, answer) = post_log(&d1, &log).await;
    assert_eq!((status, answer["unchanged"].clone()), (200, json!(true)));

    d1.stop().await;
    d2.stop().await;
    bob.stop().await;
}

/// Waits until `probe` holds, looking again at the end of each sync
/// round of `daemon`'s runner. The rounds are followed from before the
/// first look, so a round that ends after it is not missed. With an hour
/// between turns, a round is what something woke the loop for: in the
/// test below, the file watch.
async fn until_round<F, Fut>(what: &str, daemon: &Running, probe: F)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut rounds = daemon.store.sync_rounds();
    loop {
        if probe().await {
            return;
        }
        let number = rounds.borrow().number;
        eprintln!("waiting for {what}: {number} sync rounds so far");
        next_round(what, &mut rounds).await;
    }
}

/// Whether `daemon` holds a newer log than `older`: it refuses `older`
/// as not a successor. Changes nothing either way, since `older` is
/// the current log or behind it.
async fn moved_past(daemon: &Running, older: &DidLog) -> bool {
    post_log(daemon, older).await.0 == 422
}

/// Bead mimid-67e0.1: with an hour between sync turns, each change to
/// the log file is taken at once, because inotify wakes the sync loop:
/// a write and close in place, a write cut off inside an entry (refused,
/// and the next write taken), a rename into place, and a write after the
/// file's directory was removed and made again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_log_file_is_taken_when_written_without_waiting_for_a_turn() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let key = device_key(&server, ALICE, dir, "d").await;
    let (mut log, signer) = controller(0x5a, "alice", ALICE, &[key]);
    let controller_dir = dir.join("controller");
    std::fs::create_dir(&controller_dir).unwrap();
    let file = controller_dir.join("did.jsonl");
    write_log(&file, &log);
    let table = format!("[did_webvh]\nlog_file = \"{}\"\n", file.display());
    let d = Running::start(&config_every(&server, ALICE, dir, "d", &table, 3_600_000)).await;
    // The log as it was, and the next version appended.
    let next = |log: &mut DidLog, s: u32| {
        let older = log.clone();
        log.append(&time(s), &Parameters::default(), &signer, &[key])
            .unwrap();
        older
    };

    // Written and closed in place.
    let v1 = next(&mut log, 2);
    std::fs::write(&file, log.did_log()).unwrap();
    until_round("the log written in place", &d, || moved_past(&d, &v1)).await;

    // Cut off inside its last entry, as a reader racing an in-place
    // write sees it: it does not verify, and v2 stays the log. A round
    // ends once the cut file is written, the one its write wakes or one
    // already under way; whether that round saw it or not, the whole
    // write after it must be taken. The rounds are followed from before
    // the write: the round it wakes can end before the next line runs,
    // and with an hour between turns no other comes (bead mimid-awnp).
    let v2 = next(&mut log, 3);
    let whole = log.did_log();
    let mut rounds = d.store.sync_rounds();
    std::fs::write(&file, &whole[..whole.len() - 10]).unwrap();
    next_round("the round the cut log wakes", &mut rounds).await;
    let (status, answer) = post_log(&d, &v2).await;
    assert_eq!((status, answer["unchanged"].clone()), (200, json!(true)));
    std::fs::write(&file, &whole).unwrap();
    until_round("the whole log after the cut one", &d, || {
        moved_past(&d, &v2)
    })
    .await;

    // Renamed into place.
    let v3 = next(&mut log, 4);
    write_log(&file, &log);
    until_round("the log renamed into place", &d, || moved_past(&d, &v3)).await;

    // The directory removed and made again, then the log written.
    let v4 = next(&mut log, 5);
    std::fs::remove_dir_all(&controller_dir).unwrap();
    std::fs::create_dir(&controller_dir).unwrap();
    write_log(&file, &log);
    until_round("the log in the directory made again", &d, || {
        moved_past(&d, &v4)
    })
    .await;
    let (status, answer) = post_log(&d, &log).await;
    assert_eq!((status, answer["unchanged"].clone()), (200, json!(true)));

    d.stop().await;
}

/// `mimid-agent <config> device-key` gives the key a did:webvh controller
/// must list, before the daemon first starts: the same key each time,
/// nothing published by asking, and a daemon started afterwards takes a
/// log naming it as its first credential, which an identity that had
/// published a KeyPackage could not.
#[tokio::test]
async fn device_key_is_the_key_the_daemon_takes_its_first_log_with() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;
    let file = dir.join("d.jsonl");
    let table = format!("[did_webvh]\nlog_file = \"{}\"\n", file.display());
    let config = config(&server, ALICE, dir, "d", &table);

    let printed = mimid_agent::device_key(&config).await.unwrap();
    assert_eq!(
        mimid_agent::device_key(&config).await.unwrap(),
        printed,
        "the identity minted by the first call is the one kept"
    );
    let key: PublicKey = hex::decode(&printed).unwrap().try_into().unwrap();

    let (log, _) = controller(0x5a, "alice", ALICE, &[key]);
    write_log(&file, &log);
    let d = Running::start(&config).await;
    let (status, answer) = post_log(&d, &log).await;
    assert_eq!(
        (status, answer["unchanged"].clone()),
        (200, json!(true)),
        "the daemon holds the log as its credential: {answer}"
    );
}
