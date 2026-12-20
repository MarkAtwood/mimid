//! The fallback of [`Agent::use_did_webvh_credential`] (bead
//! mimid-1wgh.4.81.28 (c)) through a real mimid server: when this device
//! cannot build the Commit that carries its new credential, it sends an
//! Update proposal, the hub accepts it, and another member's agent commits
//! it with the record change.
//!
//! The Commit's failure is injected (`fail_credential_commits`). With the
//! record an `app_data_dictionary` component (decision mimid-1wgh.4.81.33),
//! a pending GroupContextExtensions proposal no longer makes the Commit
//! fail, and what still does (a pending record update for an SCID with no
//! leaf, decision mimid-1wgh.4.65) would make the other member's Commit
//! fail too; mimi-mls's `didwebvh_appdata` tests run the fallback with a
//! pending GroupContextExtensions proposal.
//!
//! Oracles: the did:webvh logs come from `mls_didwebvh::controller`, whose
//! output the mls-didwebvh tests check against an independent verifier;
//! the record bob's group holds after his Commit names the head version
//! the controller wrote; MLS agreement (same epoch and epoch
//! authenticator, RFC 9420 §8.7) between the proposer and the committer.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimi_mls::mls_didwebvh::PublicKey;
use mimi_mls::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::store::{ConsentMode, Store};
use mimid_server::stream::{self, StreamOptions};

use super::{Agent, AgentConfig, Event, HostOptions};
use crate::DidWebvhConfig;

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";

/// a.example's stack as `main.rs` wires it; the server's base URL and a
/// token per user.
async fn server(dir: &Path, users: &[&'static str]) -> (String, BTreeMap<&'static str, String>) {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = Store::open_without_fsync(&dir.join("mimid.sqlite"), &domain)
        .await
        .unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let peers = || PeerClient::new(&domain, BTreeMap::new()).unwrap();
    let key_packages = Arc::new(KeyPackages::new(
        store.clone(),
        domain.clone(),
        Arc::clone(&clock),
    ));
    let follower = Arc::new(
        Follower::new(domain.clone(), store.clone(), Arc::clone(&clock))
            .with_peers(peers())
            .with_key_packages(Arc::clone(&key_packages)),
    );
    let fanout = Fanout::new(
        store.clone(),
        domain.clone(),
        peers(),
        Arc::clone(&follower),
        Arc::clone(&clock),
    )
    .spawn();
    let hub = Arc::new(
        Hub::open(store.clone(), domain.clone(), Arc::clone(&clock))
            .await
            .unwrap()
            .with_fanout(fanout)
            .with_peers(peers())
            .with_local_key_material(Arc::clone(&key_packages) as _),
    );
    follower
        .set_relay(Relay::new(Arc::clone(&hub), peers()))
        .unwrap();
    let mut tokens = BTreeMap::new();
    for user in users {
        let account = store.create_account(&domain, user, 1).await.unwrap();
        // This fixture is about credential handling, not the provider's
        // consent policy (decision mimid-1wgh.369): keep pre-0040
        // implicit behaviour so invitations need no consent exchange.
        store
            .set_consent_mode(user, ConsentMode::Implicit)
            .await
            .unwrap();
        let token = store.issue_token(&account, 2).await.unwrap();
        tokens.insert(*user, token.expose_secret());
    }
    let stream_routes = stream::router(
        &base,
        store,
        Arc::clone(&hub),
        Arc::clone(&follower),
        StreamOptions::default(),
    )
    .unwrap();
    let app = router(directory(&base), hub, follower).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base_text, tokens)
}

async fn agent(
    (base, tokens): &(String, BTreeMap<&'static str, String>),
    user: &'static str,
    dir: &Path,
    name: &str,
) -> Agent {
    agent_with_did_webvh(
        &(base.clone(), tokens.clone()),
        user,
        dir,
        name,
        DidWebvhConfig::default(),
    )
    .await
}

/// [`agent`] with the did:webvh settings `did_webvh`.
async fn agent_with_did_webvh(
    (base, tokens): &(String, BTreeMap<&'static str, String>),
    user: &'static str,
    dir: &Path,
    name: &str,
    did_webvh: DidWebvhConfig,
) -> Agent {
    Agent::open(AgentConfig {
        server_url: base.clone(),
        token: tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh,
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

fn key(agent: &Agent) -> PublicKey {
    agent.signature_public_key().try_into().unwrap()
}

/// Polls `agent` until `found` picks an event. Problems fail the test.
///
/// A poll that read events is repeated at once; one that read nothing
/// waits for the agent's live stream to have something
/// (`Agent::stream_wake`, whose `notify_one` keeps a permit, so a
/// `Deliver` that came during the poll is not missed). No deadline: an
/// event that never comes hangs, and the CI job's limit bounds it (bead
/// mimid-67e0).
async fn poll_until<T>(agent: &mut Agent, mut found: impl FnMut(&Event) -> Option<T>) -> T {
    let wake = agent.stream_wake();
    loop {
        let events = agent.poll().await.unwrap();
        let read = !events.is_empty();
        for event in events {
            if let Event::Problem { room, description } = &event {
                panic!("{}: problem in {room:?}: {description}", agent.user());
            }
            if let Some(value) = found(&event) {
                return value;
            }
        }
        if !read {
            wake.notified().await;
        }
    }
}

#[tokio::test]
async fn a_credential_that_cannot_be_committed_is_proposed_and_another_member_commits_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path(), "alice").await;
    let mut bob = agent(&server, BOB, dir.path(), "bob").await;
    let signer = UpdateKey::from_seed(&[0x5a; 32]);
    let mut log = DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-11-20T12:00:01Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key(&alice)],
        &[ALICE.to_owned()],
    )
    .unwrap();
    alice
        .use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = bob.host_room(&HostOptions::named("r")).await.unwrap();
    bob.invite(&room, ALICE).await.unwrap();
    let number = poll_until(&mut alice, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    alice.join(number).await.unwrap();
    let epoch = bob.epoch(&room).unwrap();

    // alice's controller writes a newer log; her Commit cannot be built.
    log.append(
        "2026-11-20T12:00:02Z",
        &Parameters::default(),
        &signer,
        &[key(&alice)],
    )
    .unwrap();
    alice.fail_credential_commits = true;
    let applied = alice
        .use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    assert_eq!(applied.committed, Vec::<String>::new());
    assert_eq!(applied.proposed, std::slice::from_ref(&room));
    assert!(applied.failed.is_empty(), "{applied:?}");
    assert_eq!(applied.version, 2);
    assert_eq!(alice.epoch(&room).unwrap(), epoch, "nothing committed");

    // bob receives the Update proposal and commits it with the record
    // change; the hub accepts it.
    let changed = poll_until(&mut bob, |e| match e {
        Event::MembersChanged { epoch, .. } => Some(*epoch),
        _ => None,
    })
    .await;
    assert_eq!(changed, epoch + 1);
    let heads = bob.members[&room]
        .did_webvh_heads(&bob.identity)
        .unwrap()
        .expect("the room has a did_webvh record");
    let head = heads.get(log.verified().scid()).expect("alice's entry");
    assert_eq!(head.version_id(), log.verified().head_version_id());
    poll_until(&mut alice, |e| match e {
        Event::MembersChanged { epoch: e, .. } if *e == epoch + 1 => Some(()),
        _ => None,
    })
    .await;
    assert_eq!(
        alice.epoch_authenticator(&room).unwrap(),
        bob.epoch_authenticator(&room).unwrap()
    );
}

/// Decision mimid-1wgh.4.81.31: a revocation alice's device cannot commit
/// itself goes out as an Update proposal, and bob, who has no kick
/// permission in the default roles, commits it with the Remove of alice's
/// revoked device. The hub accepts that Remove because alice's own Update
/// in the same Commit vouches for it.
///
/// Oracles: the room's leaves before and after, from bob's MLS state (two
/// alice leaves, then only a1's key); a1 and bob agree on the epoch
/// authenticator; and a2, whose leaf is gone, sees `Left`.
#[tokio::test]
async fn a_revocation_proposed_by_the_user_is_committed_by_another_member() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut a1 = agent(&server, ALICE, dir.path(), "alice1").await;
    let mut a2 = agent(&server, ALICE, dir.path(), "alice2").await;
    let mut bob = agent(&server, BOB, dir.path(), "bob").await;
    let signer = UpdateKey::from_seed(&[0x5b; 32]);
    let mut log = DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-11-20T12:00:01Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key(&a1), key(&a2)],
        &[ALICE.to_owned()],
    )
    .unwrap();
    for device in [&mut a1, &mut a2] {
        device
            .use_did_webvh_credential(log.credential().unwrap())
            .await
            .unwrap();
        device.publish_key_packages(1).await.unwrap();
    }
    bob.publish_key_packages(1).await.unwrap();
    let room = bob.host_room(&HostOptions::named("r")).await.unwrap();
    bob.invite(&room, ALICE).await.unwrap();
    for device in [&mut a1, &mut a2] {
        let number = poll_until(device, |e| match e {
            Event::InviteArrived { number } => Some(*number),
            _ => None,
        })
        .await;
        device.join(number).await.unwrap();
    }
    let alice_keys = |bob: &Agent| -> Vec<Option<String>> {
        bob.clients(&room)
            .unwrap()
            .into_iter()
            .filter(|c| c.user == ALICE)
            .map(|c| c.scid)
            .collect()
    };
    assert_eq!(alice_keys(&bob).len(), 2, "both of alice's devices joined");
    let epoch = bob.epoch(&room).unwrap();

    // alice's controller drops a2; a1 cannot commit and proposes instead.
    log.append(
        "2026-11-20T12:00:02Z",
        &Parameters::default(),
        &signer,
        &[key(&a1)],
    )
    .unwrap();
    a1.fail_credential_commits = true;
    let applied = a1
        .use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    assert_eq!(applied.proposed, std::slice::from_ref(&room), "{applied:?}");

    // bob commits it, removing a2; the hub accepts it without canKick.
    let changed = poll_until(&mut bob, |e| match e {
        Event::MembersChanged { epoch, .. } => Some(*epoch),
        _ => None,
    })
    .await;
    assert_eq!(changed, epoch + 1);
    assert_eq!(alice_keys(&bob).len(), 1, "a2 was removed");
    poll_until(&mut a1, |e| match e {
        Event::MembersChanged { epoch: e, .. } if *e == epoch + 1 => Some(()),
        _ => None,
    })
    .await;
    assert_eq!(
        a1.epoch_authenticator(&room).unwrap(),
        bob.epoch_authenticator(&room).unwrap()
    );
    poll_until(&mut a2, |e| match e {
        Event::Left { room: left } if *left == room => Some(()),
        _ => None,
    })
    .await;
}

/// Bead mimid-hehk.190: the first save of a new credential fails after
/// the identity took it. The credential and the state are put back, so a
/// retry with the same log is not `unchanged` and commits it to the room.
#[cfg(feature = "fail-points")]
#[tokio::test]
async fn a_failed_first_save_restores_the_credential_and_a_retry_offers_it() {
    use crate::{AgentError, FailPoint};

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path(), "alice").await;
    let mut bob = agent(&server, BOB, dir.path(), "bob").await;
    let signer = UpdateKey::from_seed(&[0x5c; 32]);
    let mut log = DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-11-20T12:00:01Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key(&alice)],
        &[ALICE.to_owned()],
    )
    .unwrap();
    alice
        .use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = bob.host_room(&HostOptions::named("r")).await.unwrap();
    bob.invite(&room, ALICE).await.unwrap();
    let number = poll_until(&mut alice, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    alice.join(number).await.unwrap();

    log.append(
        "2026-11-20T12:00:02Z",
        &Parameters::default(),
        &signer,
        &[key(&alice)],
    )
    .unwrap();
    let credential = log.credential().unwrap();
    let old_state = alice.state.did_webvh_credential.clone();
    alice.fail_next(FailPoint::Save(0));
    let error = alice
        .use_did_webvh_credential(credential.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, AgentError::Database { what, .. } if what == "writing the state"),
        "{error:?}"
    );
    // The database holds the old credential.
    assert_eq!(
        crate::state::read(alice.db(), ALICE)
            .unwrap()
            .did_webvh_credential,
        old_state
    );

    // The same log again is a change, and the Commit carries it: the
    // failed save did not leave the new credential in memory.
    let epoch = bob.epoch(&room).unwrap();
    let applied = alice
        .use_did_webvh_credential(credential.clone())
        .await
        .unwrap();
    assert!(!applied.unchanged, "{applied:?}");
    assert_eq!(
        applied.committed,
        std::slice::from_ref(&room),
        "{applied:?}"
    );
    assert!(applied.failed.is_empty(), "{applied:?}");
    assert_eq!(alice.epoch(&room).unwrap(), epoch + 1);
    let expected = Some(hex::encode(credential.encode().unwrap()));
    assert_eq!(alice.state.did_webvh_credential, expected);
    assert_eq!(
        crate::state::read(alice.db(), ALICE)
            .unwrap()
            .did_webvh_credential,
        expected
    );
    poll_until(&mut bob, |e| match e {
        Event::MembersChanged { epoch: e, .. } if *e == epoch + 1 => Some(()),
        _ => None,
    })
    .await;

    // A restart reads the new credential back.
    drop(alice);
    let alice = agent(&server, ALICE, dir.path(), "alice").await;
    assert_eq!(
        alice
            .identity
            .did_webvh_log()
            .unwrap()
            .head_version_number(),
        2
    );
    assert_eq!(
        alice.epoch_authenticator(&room).unwrap(),
        bob.epoch_authenticator(&room).unwrap()
    );
}

/// Bead mimid-hehk.190: the same failure through
/// [`Agent::refresh_did_webvh_log`], which reads the configured file.
#[cfg(feature = "fail-points")]
#[tokio::test]
async fn a_failed_first_save_restores_the_credential_read_from_the_log_file() {
    use crate::{AgentError, FailPoint};

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut bob = agent(&server, BOB, dir.path(), "bob").await;
    let first = agent(&server, ALICE, dir.path(), "alice").await;
    let signer = UpdateKey::from_seed(&[0x5d; 32]);
    let mut log = DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-11-20T12:00:01Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key(&first)],
        &[ALICE.to_owned()],
    )
    .unwrap();
    drop(first);
    let log_file = dir.path().join("did.jsonl");
    std::fs::write(&log_file, log.did_log()).unwrap();
    let config = DidWebvhConfig {
        log_file: Some(log_file.clone()),
        ..DidWebvhConfig::default()
    };
    let mut alice = agent_with_did_webvh(&server, ALICE, dir.path(), "alice", config).await;
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = bob.host_room(&HostOptions::named("r")).await.unwrap();
    bob.invite(&room, ALICE).await.unwrap();
    let number = poll_until(&mut alice, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    alice.join(number).await.unwrap();

    log.append(
        "2026-11-20T12:00:02Z",
        &Parameters::default(),
        &signer,
        &[key(&alice)],
    )
    .unwrap();
    std::fs::write(&log_file, log.did_log()).unwrap();
    let credential = log.credential().unwrap();
    let old_state = alice.state.did_webvh_credential.clone();
    alice.fail_next(FailPoint::Save(0));
    let error = alice.refresh_did_webvh_log().await.unwrap_err();
    assert!(
        matches!(&error, AgentError::Database { what, .. } if what == "writing the state"),
        "{error:?}"
    );
    // The database holds the old credential.
    assert_eq!(
        crate::state::read(alice.db(), ALICE)
            .unwrap()
            .did_webvh_credential,
        old_state
    );

    // The same file again is a change, not `unchanged`.
    let applied = alice
        .refresh_did_webvh_log()
        .await
        .unwrap()
        .expect("a log file is configured");
    assert!(!applied.unchanged, "{applied:?}");
    assert_eq!(
        applied.committed,
        std::slice::from_ref(&room),
        "{applied:?}"
    );
    let expected = Some(hex::encode(credential.encode().unwrap()));
    assert_eq!(alice.state.did_webvh_credential, expected);

    // A restart reads the new credential back.
    drop(alice);
    let alice = agent(&server, ALICE, dir.path(), "alice").await;
    assert_eq!(
        alice
            .identity
            .did_webvh_log()
            .unwrap()
            .head_version_number(),
        2
    );
}

/// Bead mimid-hehk.190: the last save can fail after the Commits went
/// out. The credential and the Commit stay; this call's events wait in
/// memory for the next save, and a retry reports the credential
/// unchanged.
#[cfg(feature = "fail-points")]
#[tokio::test]
async fn a_failed_last_save_keeps_the_credential_and_the_commits() {
    use crate::{AgentError, FailPoint};

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path(), "alice").await;
    let mut bob = agent(&server, BOB, dir.path(), "bob").await;
    let signer = UpdateKey::from_seed(&[0x5e; 32]);
    let mut log = DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-11-20T12:00:01Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key(&alice)],
        &[ALICE.to_owned()],
    )
    .unwrap();
    alice
        .use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = bob.host_room(&HostOptions::named("r")).await.unwrap();
    bob.invite(&room, ALICE).await.unwrap();
    let number = poll_until(&mut alice, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    alice.join(number).await.unwrap();

    log.append(
        "2026-11-20T12:00:02Z",
        &Parameters::default(),
        &signer,
        &[key(&alice)],
    )
    .unwrap();
    let credential = log.credential().unwrap();
    let epoch = bob.epoch(&room).unwrap();
    // The first save_now succeeds; the second, after the offers, fails.
    alice.fail_next(FailPoint::Save(1));
    let error = alice
        .use_did_webvh_credential(credential.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, AgentError::Database { what, .. } if what == "writing the state"),
        "{error:?}"
    );
    // The new credential is in memory and in the database, and the
    // Commit went out.
    assert_eq!(
        alice
            .identity
            .did_webvh_log()
            .unwrap()
            .head_version_number(),
        2
    );
    let expected = Some(hex::encode(credential.encode().unwrap()));
    assert_eq!(alice.state.did_webvh_credential, expected);
    assert_eq!(
        crate::state::read(alice.db(), ALICE)
            .unwrap()
            .did_webvh_credential,
        expected
    );
    assert_eq!(alice.epoch(&room).unwrap(), epoch + 1);
    assert!(
        !alice.undelivered.is_empty(),
        "the events wait for the next save"
    );
    poll_until(&mut bob, |e| match e {
        Event::MembersChanged { epoch: e, .. } if *e == epoch + 1 => Some(()),
        _ => None,
    })
    .await;

    // The credential is already held, so a retry changes nothing; the
    // next save writes the events the failed one kept.
    let again = alice.use_did_webvh_credential(credential).await.unwrap();
    assert!(again.unchanged, "{again:?}");
    alice.save_now().await.unwrap();
    assert!(alice.undelivered.is_empty());
}

/// Bead mimid-hehk.190: the first credential of a BasicCredential
/// identity, whose failed save leaves no did:webvh credential at all.
#[cfg(feature = "fail-points")]
#[tokio::test]
async fn a_failed_first_credential_save_restores_the_basic_identity() {
    use crate::{AgentError, FailPoint};

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = agent(&server, ALICE, dir.path(), "alice").await;
    let signer = UpdateKey::from_seed(&[0x5f; 32]);
    let log = DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-11-20T12:00:01Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key(&alice)],
        &[ALICE.to_owned()],
    )
    .unwrap();
    let credential = log.credential().unwrap();
    assert!(alice.identity.did_webvh_credential().is_none());
    alice.fail_next(FailPoint::Save(0));
    let error = alice
        .use_did_webvh_credential(credential.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, AgentError::Database { what, .. } if what == "writing the state"),
        "{error:?}"
    );
    // The identity is BasicCredential again, and neither memory nor the
    // database holds the log.
    assert!(alice.identity.did_webvh_credential().is_none());
    assert_eq!(alice.did_webvh_scid(), None);
    assert_eq!(alice.state.did_webvh_credential, None);
    assert_eq!(
        crate::state::read(alice.db(), ALICE)
            .unwrap()
            .did_webvh_credential,
        None
    );

    let applied = alice.use_did_webvh_credential(credential).await.unwrap();
    assert!(!applied.unchanged, "{applied:?}");
    assert_eq!(applied.version, 1);
    assert!(applied.committed.is_empty(), "{applied:?}");
    assert!(applied.proposed.is_empty(), "{applied:?}");
    assert!(applied.failed.is_empty(), "{applied:?}");
    assert_eq!(alice.did_webvh_scid(), Some(log.verified().scid()));

    // A restart reads the credential back.
    drop(alice);
    let alice = agent(&server, ALICE, dir.path(), "alice").await;
    assert_eq!(alice.did_webvh_scid(), Some(log.verified().scid()));
}
