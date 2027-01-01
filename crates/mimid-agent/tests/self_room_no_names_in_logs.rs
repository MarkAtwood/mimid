//! The self room's log canary (docs/design/self-room.md §10 "Logs"; bead
//! mimid-7n7n.23.12): whom the user blocked and what the user calls
//! people are personal data of the kind AGENTS.md keeps out of logs, and
//! the self room carries nothing else. Two of alice's daemons, with every
//! mimid crate at TRACE and IRC on, go through a whole exchange:
//!
//! - each first runs with `[self_room] enabled` false and holds state of
//!   its own: A a block and a contact name, B another name for the same
//!   contact;
//! - A, switched on, makes the self room and migrates;
//! - B, switched on, joins, migrates, and takes A's snapshot, which holds
//!   A's migrated block; B's name wins, and A is told its name lost;
//! - on A, a block, a new named contact, a rename and a forget, each
//!   applied on B, whose JMAP front end then serves the renamed contact.
//!
//! The captured log holds none of the users blocked or named there, by
//! the distinctive local part of each URI, and none of the names, in any
//! case. A line the test writes itself with one such token is found, so
//! a leak would be; and the log holds the events of the migration, the
//! snapshot and the merge, so the exchange ran under the capture.

#![forbid(unsafe_code)]

mod common;

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{ALICE, Outcome, Running, Server, config_toml, server, until_store};
use mimid_agent::Config;
use mimid_agent_store::Store;
use mimid_agent_store::record::NoticeKind;

/// A `tracing` writer into a shared buffer.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
}

/// Blocked on A before it had a self room; reaches B only in A's
/// snapshot.
const MIGRATED_BLOCK: &str = "mimi://a.example/u/zqmigblock";
/// Named on both devices before either had a self room, differently.
const NAMED: &str = "mimi://a.example/u/zqnamed";
const A_NAME: &str = "Quorvath";
const B_NAME: &str = "Brindlemoor";
/// Blocked on A once the self room runs.
const LIVE_BLOCK: &str = "mimi://a.example/u/zqliveblock";
/// Added with a name on A once the self room runs, renamed, forgotten.
const LIVE_NAMED: &str = "mimi://a.example/u/zqlivenamed";
const LIVE_NAME: &str = "Tasselwick";
const RENAMED: &str = "Ombrevane";

/// What must not reach the log: each URI's local part, which no other
/// text of the test or the daemons contains, and each name.
const SECRETS: [&str; 8] = [
    "zqmigblock",
    "zqnamed",
    "zqliveblock",
    "zqlivenamed",
    A_NAME,
    B_NAME,
    LIVE_NAME,
    RENAMED,
];

/// A device of alice's whose files are under `dir`, with IRC on and
/// `[self_room] enabled` as `enabled`.
fn device_config(server: &Server, dir: &Path, enabled: bool) -> Config {
    std::fs::create_dir_all(dir).unwrap();
    Config::parse(&config_toml(
        server,
        ALICE,
        dir,
        "any",
        &format!("[irc]\nlisten = \"127.0.0.1:0\"\n[self_room]\nenabled = {enabled}\n"),
    ))
    .unwrap()
}

/// Syncs each of `stores` by hand until `ready` holds, woken by the
/// server, by what the stores write and by their runners' rounds that
/// read something (as self_room_sync.rs).
async fn settle(server: &Server, what: &str, stores: &[&Store], mut ready: impl FnMut() -> bool) {
    let mut look = stores
        .iter()
        .fold(server.look(), |look, store| look.feed(store).rounds(store));
    look.until(what, async || {
        for store in stores {
            store.sync().await.unwrap();
        }
        if ready() {
            Outcome::Ready(())
        } else {
            Outcome::Waiting
        }
    })
    .await;
}

fn name_of(store: &Store, user: &str) -> Option<String> {
    let state = store.state();
    let key = state.person_of_user(user)?;
    state.people().get(key)?.display_name.clone()
}

fn key_of(store: &Store, user: &str) -> String {
    store.state().person_of_user(user).unwrap().clone()
}

fn told_name_replaced(store: &Store) -> bool {
    store.state().messages().values().any(|m| {
        m.notice
            .as_ref()
            .is_some_and(|k| matches!(k, NoticeKind::NameReplaced { .. }))
    })
}

/// Runs a daemon of alice's with the self room off, has `held` set its
/// state, and stops it.
async fn before_the_switch(server: &Server, dir: &Path, held: impl FnOnce(&Store)) {
    let device = Running::start(&device_config(server, dir, false)).await;
    held(&device.store);
    device.store.save().await.unwrap();
    device.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_blocked_user_or_contact_name_reaches_the_log() {
    let capture = Capture::default();
    let writer = capture.clone();
    // The JSON format, which names each event (`event`), so the log can
    // be shown to hold the exchange's events, and which writes an error
    // field's source chain, which the text format leaves out
    // (mimid-telemetry's `logging`).
    let subscriber = mimid_telemetry::logging::json_subscriber(
        tracing_subscriber::EnvFilter::new(
            "info,mimid_agent=trace,mimid_agent_core=trace,mimid_agent_jmap=trace,\
             mimid_agent_store=trace,mimid_agent_irc=trace,mimid_server=trace,\
             mimid_live=trace,mimid_telemetry=trace,mimi_mls=trace,mimi_content=trace,\
             mimi_protocol=trace,mimi_room_policy=trace,mls_didwebvh=trace",
        ),
        move || writer.clone(),
    );
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE]).await;

    // Each device's state from before it had a self room.
    before_the_switch(&server, &dir.join("a"), |a| {
        let blocked = a.add_person(a.new_key(), MIGRATED_BLOCK, None);
        assert!(a.block_person(&blocked.key, true));
        a.add_person(a.new_key(), NAMED, Some(A_NAME.to_owned()));
    })
    .await;
    before_the_switch(&server, &dir.join("b"), |b| {
        b.add_person(b.new_key(), NAMED, Some(B_NAME.to_owned()));
    })
    .await;

    // A, switched on, makes the self room and migrates; its echo back.
    let a = Running::start(&device_config(&server, &dir.join("a"), true)).await;
    a.store.set_snapshot_jitter(Duration::ZERO);
    settle(&server, "A's self room and migration", &[&a.store], || {
        let state = a.store.state();
        state.self_room_migration.done && state.self_state_queue.is_empty()
    })
    .await;

    // B, switched on, joins and migrates, and takes A's snapshot: A's
    // migrated block reaches B only in it, since B joined after it was
    // sent. B migrated last, so its name wins, and A is told.
    let b = Running::start(&device_config(&server, &dir.join("b"), true)).await;
    settle(
        &server,
        "B to take A's snapshot, and A B's name",
        &[&b.store, &a.store],
        || {
            b.store.state().is_blocked(MIGRATED_BLOCK)
                && b.store.state().self_room_migration.done
                && name_of(&a.store, NAMED).as_deref() == Some(B_NAME)
                && told_name_replaced(&a.store)
        },
    )
    .await;
    assert_eq!(name_of(&b.store, NAMED).as_deref(), Some(B_NAME));

    // Live operations on A, each applied on B.
    let live = a.store.add_person(a.store.new_key(), LIVE_BLOCK, None);
    assert!(a.store.block_person(&live.key, true));
    a.store.save().await.unwrap();
    until_store("B to block the live user", &b.store, |s| {
        s.state().is_blocked(LIVE_BLOCK)
    })
    .await;
    let named = a
        .store
        .add_person(a.store.new_key(), LIVE_NAMED, Some(LIVE_NAME.to_owned()));
    a.store.save().await.unwrap();
    until_store("B to add the named contact", &b.store, |s| {
        name_of(s, LIVE_NAMED).as_deref() == Some(LIVE_NAME)
    })
    .await;
    assert!(a.store.rename_person(&named.key, Some(RENAMED.to_owned())));
    a.store.save().await.unwrap();
    until_store("B to rename the contact", &b.store, |s| {
        name_of(s, LIVE_NAMED).as_deref() == Some(RENAMED)
    })
    .await;
    // B's JMAP front end serves the renamed contact to a client.
    let client = b.client().await;
    common::until_probe("B's ChatContact renamed", &b.store, || async {
        let contacts = client.get("ChatContact", None).await;
        contacts
            .iter()
            .any(|c| c["identity"] == LIVE_NAMED && c["displayName"] == RENAMED)
            .then_some(())
    })
    .await;
    a.store
        .forget_person(&key_of(&a.store, LIVE_NAMED))
        .unwrap();
    a.store.save().await.unwrap();
    until_store("B to forget the contact", &b.store, |s| {
        s.state().person_of_user(LIVE_NAMED).is_none()
    })
    .await;

    b.stop().await;
    a.stop().await;

    // The probe: a token written to the log is found there.
    tracing::info!(target: "mimid_agent", probe = "zqprobe", "the canary's own line");
    let log = capture.text();
    assert!(log.contains("zqprobe"), "the capture works");
    for event in [
        "self_state_migrated",
        "self_state_snapshot_sent",
        "self_state_name_replaced",
    ] {
        assert!(log.contains(event), "the exchange logged {event}");
    }
    // A DEBUG event has no name (mimid-telemetry's policy), so the
    // merge is found by its message.
    assert!(
        log.contains("merged a self-state message"),
        "the exchange logged the merge"
    );
    let lower = log.to_lowercase();
    for secret in SECRETS {
        let secret = secret.to_lowercase();
        let found: Vec<&str> = log
            .lines()
            .filter(|line| line.to_lowercase().contains(&secret))
            .take(5)
            .collect();
        assert!(
            !lower.contains(&secret),
            "{secret} reached the log:\n{}",
            found.join("\n")
        );
    }
}
