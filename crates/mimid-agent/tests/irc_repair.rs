//! The service's diagnostic and repair verbs over IRC (bead
//! mimid-1wgh.138.11): `key-packages [publish <n>]`, `did-webvh refresh`,
//! `epoch <room>` and `resync <room>`, and the KeyPackage stock at the end
//! of `status`, through `/msg *mimid`, the raw verb `MIMID` and `SQUERY`,
//! against daemons on one in-process mimid server (a.example), and from
//! the IRC front end outside the agent's process.
//!
//! Oracles: the server's own table of KeyPackages (one-time ones of the
//! user's clients); the agents' MLS epoch and epoch authenticator read
//! from each daemon's agent; for `resync`, the group mark as the
//! operator's `danger out-of-sync` wrote it, the hub's acceptance of the
//! external Commit (alice's agent reaching the epoch bob's is at), and
//! messages read both ways after it; for `did-webvh refresh`, logs from
//! `mls_didwebvh::controller` (checked by the mls-didwebvh tests against
//! an independent verifier) and the daemon's did:webvh endpoint, which
//! answers `unchanged` for the log the agent holds.

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::path::Path;

use common::irc::Irc;
use common::{ALICE, BOB, Running, Server, config, config_toml, server};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent::didwebvh::DID_WEBVH_LOG_PATH;
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig};
use mimid_agent_irc::names_db::{DATABASE_FILE, DbNames};
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_store::Store;
use mimid_frontend::flow;
use serde_json::{Value, json};
use tokio::sync::watch;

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

async fn register(daemon: &Running) -> Irc {
    register_at(daemon.irc.unwrap(), &daemon.token()).await
}

async fn register_at(addr: SocketAddr, token: &str) -> Irc {
    Irc::register(addr, token.trim(), "someone", &["message-tags"])
        .await
        .0
}

/// Every NOTICE line of the service's answer to `command`: those before
/// the PONG of a PING sent after it. What came before it is read first
/// and dropped.
async fn answer(irc: &mut Irc, command: &str) -> Vec<String> {
    irc.sync().await;
    irc.send(command).await;
    irc.sync()
        .await
        .into_iter()
        .filter(|m| m.command == "NOTICE" && m.source == SERVICE)
        .map(|m| m.text().to_owned())
        .collect()
}

/// `from` writes `text` to `target`; `to` receives it from `mask`.
async fn says(from: &mut Irc, target: &str, text: &str, to: &mut Irc, mask: &str) {
    from.send(&format!("PRIVMSG {target} :{text}")).await;
    to.until(&format!("{text:?} from {mask}"), |m| {
        m.command == "PRIVMSG" && m.source == mask && m.text() == text
    })
    .await;
}

/// The URI of the room `store` names `name` (a channel without its `#`).
fn uri_of(store: &Store, name: &str) -> Option<String> {
    store
        .state()
        .rooms
        .values()
        .find(|r| r.name.as_deref() == Some(name))
        .map(|r| r.uri.clone())
}

/// alice hosts `channel` and invites bob, whose daemon joins it, and
/// whose client `b` is shown the JOIN.
async fn shared_channel(a: &mut Irc, b: &mut Irc, alice: &Running, channel: &str) -> String {
    a.send(&format!("JOIN {channel}")).await;
    a.until("alice's JOIN", |m| {
        m.command == "JOIN" && m.source == ALICE_MASK && m.params[0] == channel
    })
    .await;
    a.send(&format!("INVITE {BOB} {channel}")).await;
    a.until_command("341").await;
    b.until(&format!("bob's JOIN {channel}"), |m| {
        m.command == "JOIN" && m.source == BOB_MASK && m.params[0] == channel
    })
    .await;
    uri_of(&alice.store, channel.trim_start_matches('#')).unwrap()
}

/// The one-time KeyPackages of `user`'s clients the server holds.
async fn one_time_key_packages(server: &Server, user: &str) -> usize {
    server
        .store
        .key_packages_of_user(user)
        .await
        .unwrap()
        .iter()
        .filter(|kp| !kp.last_resort)
        .count()
}

/// The epoch and epoch authenticator of `uri` at `daemon`'s agent.
async fn epoch_of(daemon: &Running, uri: &str) -> (u64, Vec<u8>) {
    let agent = daemon.store.agent().lock().await;
    (
        agent.epoch(uri).unwrap(),
        agent.epoch_authenticator(uri).unwrap(),
    )
}

/// `authenticator` as `epoch` prints it: hex in groups of eight.
fn grouped(authenticator: &[u8]) -> String {
    let hex: String = authenticator.iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes()
        .chunks(8)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The stock of KeyPackages before and after `key-packages publish`, at
/// the server and as `key-packages` and `status` say it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_packages_are_counted_and_published_on_request() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    // key_packages = 3 (common::config_toml).
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    // The first round of the runner ends with its top-up.
    alice
        .store
        .sync_rounds()
        .wait_for(|round| round.number >= 1)
        .await
        .unwrap();
    let mut a = register(&alice).await;
    assert_eq!(one_time_key_packages(&server, ALICE).await, 3);

    let said = answer(&mut a, "MIMID status").await;
    assert_eq!(
        said.last().map(String::as_str),
        Some(
            "key packages: 3 of this device's at the provider, as last counted; key-packages \
             counts again"
        ),
        "{said:?}"
    );
    let said = answer(&mut a, "MIMID key-packages").await;
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("key packages: 3 of this device's at the provider, not yet handed out"),
        "{said:?}"
    );

    let said = answer(&mut a, "PRIVMSG *mimid :key-packages publish 2").await;
    assert_eq!(said[0], "published 2 KeyPackages", "{said:?}");
    assert!(
        said[1].starts_with("key packages: 5 of this device's"),
        "{said:?}"
    );
    assert_eq!(one_time_key_packages(&server, ALICE).await, 5);
    let said = answer(&mut a, "SQUERY *mimid :key-packages").await;
    assert!(said[0].starts_with("key packages: 5 "), "{said:?}");

    // Past the limit, or not a number: the usage, and nothing published.
    for command in [
        "MIMID key-packages publish 65",
        "MIMID key-packages publish -1",
    ] {
        let said = answer(&mut a, command).await;
        assert!(said[0].starts_with("usage: key-packages"), "{said:?}");
    }
    assert_eq!(one_time_key_packages(&server, ALICE).await, 5);

    alice.stop().await;
}

/// alice and bob read the same epoch and the same epoch authenticator of
/// a room they share, and it is the one their agents hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn epoch_and_its_authenticator_match_across_members() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut a = register(&alice).await;
    let mut b = register(&bob).await;

    let uri = shared_channel(&mut a, &mut b, &alice, "#plans").await;
    // bob reads alice's message, so his group is at the epoch hers was.
    says(&mut a, "#plans", "hello", &mut b, ALICE_MASK).await;
    let (epoch, authenticator) = epoch_of(&alice, &uri).await;
    assert_eq!(epoch_of(&bob, &uri).await, (epoch, authenticator.clone()));

    let at_alice = answer(&mut a, "MIMID epoch #plans").await;
    let at_bob = answer(&mut b, "SQUERY *mimid :epoch #plans").await;
    assert_eq!(
        at_alice[0],
        format!("#plans {uri}: epoch {epoch}"),
        "{at_alice:?}"
    );
    assert_eq!(
        at_alice[1],
        format!("  epoch authenticator {}", grouped(&authenticator)),
        "{at_alice:?}"
    );
    assert!(at_alice[2].contains("RFC 9420 §8.7"), "{at_alice:?}");
    assert_eq!(at_alice, at_bob);
    let said = answer(&mut b, "PRIVMSG *mimid :epoch #nowhere").await;
    assert!(said[0].contains("names no room"), "{said:?}");
    // In sync, there is nothing to resync.
    let said = answer(&mut b, "MIMID resync #plans").await;
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with(&format!("#plans {uri} was not resynced"))
            && said[0].contains(&format!("in sync at epoch {epoch}")),
        "{said:?}"
    );
    assert_eq!(epoch_of(&bob, &uri).await.0, epoch);

    alice.stop().await;
    bob.stop().await;
}

/// bob's group of a room is marked out of sync with the operator's
/// `danger out-of-sync` while his daemon is stopped; started again, it
/// holds the group as it is (`status` says so). `resync` rejoins it by
/// external Commit: the hub accepts it, alice's agent reaches the epoch
/// bob's is at, the mark is gone, and messages are read both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resync_brings_a_group_out_of_sync_back() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob_config = with_irc(config(&server, BOB, dir.path(), "any"));
    let bob = Running::start(&bob_config).await;
    let mut a = register(&alice).await;
    let mut b = register(&bob).await;

    let uri = shared_channel(&mut a, &mut b, &alice, "#fix").await;
    says(&mut a, "#fix", "before", &mut b, ALICE_MASK).await;
    let (before, _) = epoch_of(&bob, &uri).await;
    drop(b);
    bob.stop().await;
    let words: Vec<String> = ["out-of-sync", uri.as_str(), &before.to_string(), "test"]
        .iter()
        .map(|w| (*w).to_owned())
        .collect();
    // On a thread of the blocking pool, as the CLI runs it.
    let config = bob_config.clone();
    tokio::task::spawn_blocking(move || {
        mimid_agent::danger::danger(&config, &words, &mut Vec::new()).unwrap();
    })
    .await
    .unwrap();

    let bob = Running::start(&bob_config).await;
    let mut b = register(&bob).await;
    let said = answer(&mut b, "MIMID status").await;
    assert!(
        said.contains(&"out of sync: 1 group, waiting as they are".to_owned())
            && said.contains(&format!("  #fix {uri}: at epoch {before}: \"test\"")),
        "{said:?}"
    );

    let said = answer(&mut b, "MIMID resync #fix").await;
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with(&format!(
            "resynced #fix {uri}: this device rejoined it by external Commit at epoch"
        )),
        "{said:?}"
    );
    let (after, authenticator) = epoch_of(&bob, &uri).await;
    assert!(after > before, "{after} after {before}");
    let backlog = bob.store.backlog().unwrap();
    assert!(
        backlog.out_of_sync.is_empty() && backlog.gaps.is_empty(),
        "{backlog:?}"
    );
    // alice's agent reads bob's external Commit and is at his epoch.
    common::until_probe("alice at bob's epoch", &alice.store, || async {
        let agent = alice.store.agent().lock().await;
        (agent.epoch(&uri).ok() == Some(after)).then_some(())
    })
    .await;
    assert_eq!(epoch_of(&alice, &uri).await, (after, authenticator));

    says(&mut a, "#fix", "after", &mut b, ALICE_MASK).await;
    says(&mut b, "#fix", "back", &mut a, BOB_MASK).await;
    let said = answer(&mut b, "MIMID status").await;
    assert!(said.contains(&"out of sync: none".to_owned()), "{said:?}");

    alice.stop().await;
    bob.stop().await;
}

fn time(s: u32) -> String {
    format!("2026-11-20T12:00:{s:02}Z")
}

/// A controller for `user`: an update key from `seed`, `user` in
/// `alsoKnownAs`, the devices `devices`.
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

/// `did-webvh refresh` reads the configured log file: the log the agent
/// holds is unchanged, one naming another user is refused with the reason,
/// and a successor is taken, which the daemon's endpoint then calls the
/// log it holds. A daemon with no log file says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn did_webvh_refresh_reads_the_configured_log() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    // The identity the daemon will find, made first, for the log to list.
    let key: PublicKey = {
        let agent = Agent::open(AgentConfig {
            server_url: server.base.clone(),
            token: server.tokens[ALICE].clone(),
            user_uri: ALICE.to_owned(),
            state_dir: dir.path().join("alice-state"),
            full_tree_hubs: Vec::new(),
            did_webvh: Default::default(),
            world_access: Default::default(),
            server_roots: Vec::new(),
        })
        .await
        .unwrap();
        agent.signature_public_key().try_into().unwrap()
    };
    let (mut log, signer) = controller(0x5a, "alice", ALICE, &[key]);
    let file = dir.path().join("alice.jsonl");
    write_log(&file, &log);
    let alice_config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "any",
        &format!("[did_webvh]\nlog_file = \"{}\"\n", file.display()),
    ))
    .unwrap();
    let alice = Running::start(&with_irc(alice_config)).await;
    let mut a = register(&alice).await;

    let said = answer(&mut a, "MIMID did-webvh refresh").await;
    assert_eq!(
        said,
        ["the did:webvh log file holds version 1, the log this agent holds: nothing changed"]
    );

    // A log of bob's in alice's file: refused, whether or not the watch
    // of the file saw it first.
    let (bobs, _) = controller(0x6b, "bob", BOB, &[key]);
    write_log(&file, &bobs);
    let said = answer(&mut a, "PRIVMSG *mimid :did-webvh refresh").await;
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("the did:webvh log file was not taken, and nothing changed")
            && said[0].contains("does not name"),
        "{said:?}"
    );

    // The successor: taken by the command, or by the watch just before it.
    log.append(&time(2), &Parameters::default(), &signer, &[key])
        .unwrap();
    write_log(&file, &log);
    let said = answer(&mut a, "SQUERY *mimid :did-webvh refresh").await;
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("took the did:webvh log file at version 2")
            || said[0].starts_with("the did:webvh log file holds version 2"),
        "{said:?}"
    );
    let response = reqwest::Client::new()
        .post(format!("{}{DID_WEBVH_LOG_PATH}", alice.base()))
        .bearer_auth(alice.token().trim())
        .header("content-type", "application/json")
        .body(json!({"didLog": String::from_utf8(log.did_log()).unwrap()}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let held: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(held["unchanged"], json!(true), "{held}");
    assert_eq!(held["version"], json!(2), "{held}");

    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut b = register(&bob).await;
    let said = answer(&mut b, "MIMID did-webvh refresh").await;
    assert!(
        said[0].starts_with("no did:webvh log file is configured"),
        "{said:?}"
    );
    let said = answer(&mut b, "MIMID did-webvh").await;
    assert!(said[0].starts_with("usage: did-webvh refresh"), "{said:?}");

    alice.stop().await;
    bob.stop().await;
}

/// The same verbs from the IRC front end outside bob's agent, over its
/// front-end socket: a channel goes as its room's URI, the rest as typed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repair_verbs_outside_the_agents_process() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob_config = Config::parse(&config_toml(
        &server,
        BOB,
        dir.path(),
        "any",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap();
    let bob = Running::start(&bob_config).await;
    let names = DbNames::open_async(&dir.path().join(DATABASE_FILE))
        .await
        .unwrap();
    let front_end = IrcFrontEnd::connect(
        mimid_frontend_client::Config::new(
            bob_config.state_dir.join(flow::SOCKET_NAME),
            "irc",
            "repair",
            bob.token().trim().as_bytes().to_vec(),
        ),
        IrcOptions::new("127.0.0.1:0".parse().unwrap(), "mimid.invalid"),
        None,
        Box::new(names),
    )
    .await
    .unwrap();
    let addr = front_end.local_addr();
    let (stop, stopped) = watch::channel(false);
    let serving = tokio::spawn(front_end.serve(stopped));
    let mut a = register(&alice).await;
    let mut b = register_at(addr, &bob.token()).await;

    let uri = shared_channel(&mut a, &mut b, &alice, "#plans").await;
    says(&mut a, "#plans", "hello", &mut b, ALICE_MASK).await;
    let (epoch, authenticator) = epoch_of(&bob, &uri).await;
    let said = answer(&mut b, "MIMID epoch #plans").await;
    assert_eq!(said[0], format!("{uri}: epoch {epoch}"), "{said:?}");
    assert_eq!(
        said[1],
        format!("  epoch authenticator {}", grouped(&authenticator)),
        "{said:?}"
    );
    let said = answer(&mut b, "PRIVMSG *mimid :resync #plans").await;
    assert!(
        said[0].starts_with(&format!("{uri} was not resynced")),
        "{said:?}"
    );
    let said = answer(&mut b, "SQUERY *mimid :key-packages").await;
    assert!(
        said[0].starts_with("key packages: ") && said[0].contains("listed now"),
        "{said:?}"
    );
    let said = answer(&mut b, "MIMID did-webvh refresh").await;
    assert!(
        said[0].starts_with("no did:webvh log file is configured"),
        "{said:?}"
    );
    let said = answer(&mut b, "MIMID status").await;
    assert!(
        said.last().is_some_and(|l| l.starts_with("key packages: ")),
        "{said:?}"
    );

    stop.send_replace(true);
    serving.await.unwrap();
    drop(b);
    alice.stop().await;
    bob.stop().await;
}
