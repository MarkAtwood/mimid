//! The regression tests for a user started while a configuration
//! reload applies an invite-policy change (bead mimid-hehk.137). They
//! share the integration tests' server and clients.

use super::test_hooks::BeforeStore;
use super::*;
use std::sync::PoisonError;

use crate::test_common as common;

#[derive(Clone, Copy, Debug)]
enum Start {
    Add,
    Enable,
}

struct Started {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    store: Arc<Store>,
    roster: Arc<Roster>,
}

/// Starts `start`'s user while the build is stopped after reading the
/// invite policy, then reloads `any` to `from-allowed` in that window:
/// the exact interleaving of bead mimid-hehk.137.
async fn user_started_during_reload(start: Start) -> Started {
    let dir = tempfile::tempdir().unwrap();
    let server = common::server(dir.path(), &[common::ALICE, common::BOB]).await;
    let state_dir = dir.path().join("state");
    let database = state_dir.join(mimid_agent_core::DATABASE_FILE);
    let gate = WriteGate::of(&database);
    gate.with_turn(|| {
        mimid_agent_core::users::single_user_at(
            &database,
            common::ALICE,
            &server.tokens[common::ALICE],
        )
    })
    .await
    .unwrap();
    if matches!(start, Start::Enable) {
        gate.with_turn(|| {
            mimid_agent_core::users::add_at(&database, common::BOB, &server.tokens[common::BOB])
        })
        .await
        .unwrap();
        gate.with_turn(|| mimid_agent_core::users::set_disabled_at(&database, "bob", true))
            .await
            .unwrap();
    }
    let config_text = |invites: &str| {
        format!(
            r#"
            server_url = "{}"
            state_dir = "{}"
            listen = "127.0.0.1:0"
            sync_interval_ms = 100
            key_packages = 3
            invites = "{invites}"
            "#,
            server.base,
            state_dir.display(),
        )
    };
    let path = dir.path().join("agent.toml");
    std::fs::write(&path, config_text("any")).unwrap();
    let config = Config::load(&path).unwrap();
    let daemon = Daemon::start(&config).await.unwrap();
    let roster = Arc::clone(&daemon.roster);
    let reload = Arc::clone(daemon.reload.as_ref().expect("a file to reload"));

    let barrier = BeforeStore::new();
    *roster.before_store.lock().await = Some(Arc::clone(&barrier));
    let live_token = server.tokens[common::BOB].clone();
    let starting = tokio::spawn({
        let roster = Arc::clone(&roster);
        async move {
            let result = match start {
                Start::Add => roster
                    .add_user("bob", common::BOB, &live_token)
                    .await
                    .map(|_| ()),
                Start::Enable => roster.set_disabled("bob", false).await,
            };
            result.map_err(|error| error.to_string())
        }
    });
    // The build has read `any` and has not made or attached its store.
    barrier.reached.wait().await;
    std::fs::write(&path, config_text("from-allowed")).unwrap();
    let reloaded = mimid_agent_irc::Reload::reload(reload.as_ref(), "REHASH").await;
    assert_eq!(reloaded.failed, None, "{reloaded:?}");
    // This is the answer REHASH formats for the operator.
    assert!(
        reloaded.applied.iter().any(|name| name == "invites"),
        "the reload reports it: {reloaded:?}"
    );
    // The reload's store pass did not include this user: it has not been
    // attached yet, which is the window the bug is in.
    assert!(
        !roster
            .stores
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|store| store.user() == common::BOB),
        "the reload ran before the new store was published"
    );
    barrier.release.wait().await;
    let started = starting.await.unwrap();
    started.unwrap();
    roster.before_store.lock().await.take();

    let stores = roster.stores.read().unwrap_or_else(PoisonError::into_inner);
    let store = Arc::clone(
        stores
            .iter()
            .find(|store| store.user() == common::BOB)
            .expect("the started user is in the reload's stores"),
    );
    drop(stores);
    Started {
        _dir: dir,
        path,
        store,
        roster,
    }
}

/// A user started across the change, by `users add` or `users enable`,
/// enforces the reloaded invite policy at once, and a later reload of
/// the same file needs to repair nothing (bead mimid-hehk.137).
async fn assert_started_during_reload_gets_the_new_policy(start: Start) {
    let started = user_started_during_reload(start).await;
    assert_eq!(
        started.store.invite_policy(),
        mimid_agent_store::InvitePolicy::FromAllowed,
        "{start:?}: the store the daemon runs enforces the policy the reload applied"
    );
    // The file is unchanged: this reload says so and is not what
    // repairs a store attached after the first one.
    let reload = started
        .roster
        .reload
        .as_ref()
        .expect("a file to reload")
        .as_ref();
    let again = mimid_agent_irc::Reload::reload(reload, "REHASH").await;
    assert!(
        !again.applied.iter().any(|name| name == "invites"),
        "{start:?}: {again:?}"
    );
    assert_eq!(
        started.store.invite_policy(),
        mimid_agent_store::InvitePolicy::FromAllowed,
        "{start:?}: no later reload had to repair it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_added_user_started_during_a_reload_gets_the_new_invite_policy() {
    assert_started_during_reload_gets_the_new_policy(Start::Add).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enabled_user_started_during_a_reload_gets_the_new_invite_policy() {
    assert_started_during_reload_gets_the_new_policy(Start::Enable).await;
}

/// The other half of the invariant: a reload still reaches every
/// store that was already running, including one started earlier.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_still_updates_users_started_earlier() {
    let started = user_started_during_reload(Start::Enable).await;
    let text = std::fs::read_to_string(&started.path)
        .unwrap()
        .replace("invites = \"from-allowed\"", "invites = \"never\"");
    std::fs::write(&started.path, text).unwrap();
    let reload = started.roster.reload.as_ref().expect("a file to reload");
    let reloaded = mimid_agent_irc::Reload::reload(reload.as_ref(), "REHASH").await;
    assert_eq!(reloaded.failed, None, "{reloaded:?}");
    assert!(
        reloaded.applied.iter().any(|name| name == "invites"),
        "{reloaded:?}"
    );
    let stores = started
        .roster
        .stores
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    assert_eq!(stores.len(), 2, "alice and bob");
    for store in stores.iter() {
        assert_eq!(
            store.invite_policy(),
            mimid_agent_store::InvitePolicy::Never,
            "{}",
            store.user()
        );
    }
}
