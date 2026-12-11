//! What an embedder that is its own agent needs from agent-core
//! (docs/design/purple-mimi.md §13 step 3a, bead mimid-s4oy.9): a typed
//! error when the provider does not serve the live stream (§7.1), a
//! refusal of another user's token (§7.2), the state directory's lock
//! (§6.2), an explicit close of the stream (§6.4), and declining an
//! invite (§8.11).
//!
//! Oracles: a provider without the stream route, which user each token
//! was issued to, and the agent's state and errors as documented.

mod common;

use common::{ALICE, BOB, Server, poll_until, server_with};
use mimid_agent_core::{
    Agent, AgentConfig, AgentError, DATABASE_FILE, Declined, DidWebvhConfig, Event, HostOptions,
    LOCK_FILE,
};
use mimid_server::stream::StreamOptions;

async fn stream_server(dir: &std::path::Path) -> Server {
    server_with(dir, &[ALICE, BOB], StreamOptions::default()).await
}

fn config(
    server: &Server,
    user: &'static str,
    token_of: &'static str,
    state_dir: std::path::PathBuf,
) -> AgentConfig {
    AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[token_of].clone(),
        user_uri: user.to_owned(),
        state_dir,
        full_tree_hubs: Vec::new(),
        did_webvh: DidWebvhConfig::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    }
}

/// §7.1: a provider that does not serve the stream (here a listener with
/// no routes, as a server that is not mimid, or one from before the
/// stream was its only protocol) answers the upgrade with `404`, which is
/// `StreamOff` naming the stream's URL, and nothing is written to the
/// state directory.
#[tokio::test]
async fn a_provider_without_the_stream_is_stream_off() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bare = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, axum::Router::new()).await.unwrap() });
    let state = dir.path().join("alice");
    let mut without = config(&server, ALICE, ALICE, state.clone());
    without.server_url = bare.clone();
    match Agent::open(without).await {
        Err(AgentError::StreamOff { url }) => {
            assert_eq!(
                url,
                format!("{}{}", bare.replacen("http", "ws", 1), mimid_live::PATH)
            );
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert!(!state.join(DATABASE_FILE).exists(), "no state was made");
    // A server with the stream takes the same state directory.
    Agent::open(config(&server, ALICE, ALICE, state))
        .await
        .unwrap();
}

/// §7.2: bob's token configured for alice is refused, by the hello's
/// `userUri`, before any state is made.
#[tokio::test]
async fn another_users_token_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let state = dir.path().join("alice");
    match Agent::open(config(&server, ALICE, BOB, state.clone())).await {
        Err(AgentError::WrongUser {
            configured,
            provider,
        }) => {
            assert_eq!((configured.as_str(), provider.as_str()), (ALICE, BOB));
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert!(!state.join(DATABASE_FILE).exists());
    // The percent-encoding of an unreserved character does not make
    // another user (RFC 3986 §6.2.2.2).
    let mut spelled = config(&server, ALICE, ALICE, state);
    spelled.user_uri = ALICE.replace("alice", "%61lice");
    Agent::open(spelled).await.unwrap();
}

/// §6.2: a second agent on one state directory is refused while the first
/// is open, in the same process; the lock goes with the agent, and the
/// lock file stays.
#[tokio::test]
async fn one_agent_per_state_directory() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let state = dir.path().join("alice");
    let first = Agent::open(config(&server, ALICE, ALICE, state.clone()))
        .await
        .unwrap();
    let lock = first.state_lock();
    assert!(lock.intact());
    match Agent::open(config(&server, ALICE, ALICE, state.clone())).await {
        Err(AgentError::Locked { path }) => assert_eq!(path, state.join(LOCK_FILE)),
        other => panic!("{:?}", other.map(|_| ())),
    }
    drop(first);
    // A clone of the lock keeps it: an embedder's own connection to the
    // database holds one until it is closed.
    assert!(matches!(
        Agent::open(config(&server, ALICE, ALICE, state.clone())).await,
        Err(AgentError::Locked { .. })
    ));
    drop(lock);
    let again = Agent::open(config(&server, ALICE, ALICE, state.clone()))
        .await
        .unwrap();
    assert!(state.join(LOCK_FILE).exists());
    drop(again);
}

/// §6.4: after `close` the stream does not connect again: a call that
/// needs it fails, and the wake-up has stopped.
#[tokio::test]
async fn a_closed_stream_stays_closed() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let mut alice = Agent::open(config(&server, ALICE, ALICE, dir.path().join("alice")))
        .await
        .unwrap();
    alice.publish_key_packages(1).await.unwrap();
    alice.poll().await.unwrap();
    // The tasks ending is the event, so awaiting `close` is the
    // assertion: one that never ends hangs here and says so.
    alice.close().await;
    match alice.poll().await {
        Err(AgentError::Stream { detail, .. }) => assert!(detail.contains("closed"), "{detail}"),
        other => panic!("{other:?}"),
    }
    match alice.publish_key_packages(1).await {
        Err(AgentError::Stream { .. }) => {}
        other => panic!("{other:?}"),
    }
    // A second close does nothing.
    alice.close().await;
}

/// §8.11: a declined invite is gone, is not joined, and does not come back
/// after a restart; declining it again is `NoSuchInvite`. Declining is a
/// leave (decision mimid-1wgh.358, bug mimid-1wgh.138.20): alice's
/// Commit takes bob off the participant list and his device out of the
/// group, and bob's agent delivers no event of the room.
#[tokio::test]
async fn a_declined_invite_is_gone_for_good() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let open = |user: &'static str| {
        Agent::open(config(
            &server,
            user,
            user,
            dir.path().join(user.rsplit('/').next().unwrap()),
        ))
    };
    let mut alice = open(ALICE).await.unwrap();
    let mut bob = open(BOB).await.unwrap();
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("declined"))
        .await
        .unwrap();
    bob.allow(ALICE).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    let clients = |agent: &Agent| -> Vec<String> {
        let mut users: Vec<String> = agent
            .clients(&room)
            .unwrap()
            .into_iter()
            .map(|c| c.user)
            .collect();
        users.sort();
        users
    };
    assert_eq!(clients(&alice), [ALICE, BOB]);
    assert_eq!(
        bob.decline_invite(number).await.unwrap(),
        Declined::Leaving {
            room: room.clone(),
            queued: false
        }
    );
    assert!(bob.invites().is_empty());
    assert!(bob.rooms().iter().all(|r| r.uri != room), "not shown");
    assert!(matches!(
        bob.decline_invite(number).await,
        Err(AgentError::NoSuchInvite(n)) if n == number
    ));
    assert!(matches!(
        bob.join(number).await,
        Err(AgentError::NoSuchInvite(_))
    ));
    // alice commits bob's leave: he is off the list, his device gone.
    let left = poll_until(&mut alice, &server, |e| match e {
        Event::MembersChanged { participants, .. } => Some(participants.clone()),
        _ => None,
    })
    .await;
    assert_eq!(left, [ALICE]);
    assert_eq!(clients(&alice), [ALICE]);
    // bob reads that Commit, and nothing of the room comes out of it.
    loop {
        let events = bob.poll().await.unwrap();
        if events.is_empty() {
            break;
        }
        assert!(
            events.iter().all(|e| !format!("{e:?}").contains(&room)),
            "{events:?}"
        );
    }
    drop(bob);
    let mut bob = open(BOB).await.unwrap();
    // Drain: poll until one reads nothing, so "not back after a
    // restart" is about every poll there is rather than the first
    // three.
    while !bob.poll().await.unwrap().is_empty() {}
    assert!(bob.invites().is_empty(), "not back after a restart");
    assert!(bob.rooms().iter().all(|r| r.uri != room), "not joined");
}
