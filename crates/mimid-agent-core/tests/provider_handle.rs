//! The provider handle (bead mimid-1wgh.177.1.40.2): the requests that
//! change no MLS state, made over the agent's live stream without the
//! agent.
//!
//! Oracles:
//!
//! - A call through the handle answers while another task holds the
//!   agent, and fails once the agent is closed, as the stream does
//!   (docs/design/binary-live-stream.md; `Stream::close`).
//! - A KeyPackage published while a list was on its way is not dropped
//!   by that list (bead mimid-1wgh.177.1.40, invariant I3); the list does
//!   not hold it, so only the publish order can keep it.
//! - The fail points count each request sent and park the one held until
//!   it is released.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ALICE, device, server};
use mimid_agent_core::{AgentError, ProviderHandle};

/// A hang bound, not a latency assertion: a call that never answers
/// fails after this long, while a loaded machine is not held to a short
/// deadline.
const HANG_BOUND: Duration = Duration::from_secs(60);

/// Every read the handle offers, each within [`HANG_BOUND`].
async fn every_read(handle: &ProviderHandle) {
    for (what, done) in [
        (
            "ListChats",
            tokio::time::timeout(HANG_BOUND, handle.chats())
                .await
                .map(|r| r.map(drop)),
        ),
        (
            "ListKeyPackages",
            tokio::time::timeout(HANG_BOUND, handle.key_package_ids())
                .await
                .map(|r| r.map(drop)),
        ),
        (
            "ListConsent",
            tokio::time::timeout(HANG_BOUND, handle.consents())
                .await
                .map(|r| r.map(drop)),
        ),
        (
            "ListClients",
            tokio::time::timeout(HANG_BOUND, handle.clients())
                .await
                .map(|r| r.map(drop)),
        ),
        (
            "Barrier",
            tokio::time::timeout(HANG_BOUND, handle.barrier()).await,
        ),
    ] {
        done.unwrap_or_else(|_| panic!("{what} did not answer"))
            .unwrap_or_else(|e| panic!("{what}: {e}"));
    }
}

/// A call through the handle answers while another task holds the agent
/// by `&mut` behind the lock a store keeps it in (`Store::agent`).
#[tokio::test]
async fn a_handle_call_completes_while_another_task_holds_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let agent = device(&server, ALICE, dir.path(), "alice").await;
    let handle = agent.provider_handle();
    let agent = Arc::new(tokio::sync::Mutex::new(agent));
    let (held, holding) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let holder = {
        let agent = Arc::clone(&agent);
        tokio::spawn(async move {
            let mut agent = agent.lock().await;
            let agent: &mut mimid_agent_core::Agent = &mut agent;
            held.send(()).unwrap();
            let _ = released.await;
            agent.key_packages_outstanding()
        })
    };
    holding.await.unwrap();
    assert!(agent.try_lock().is_err(), "the agent is not held");
    every_read(&handle).await;
    release.send(()).unwrap();
    holder.await.unwrap();
    agent.lock().await.close().await;
}

/// Once the agent is closed, a call through a handle taken before fails
/// rather than opening the stream again.
#[tokio::test]
async fn a_handle_call_fails_after_the_agent_is_closed() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut agent = device(&server, ALICE, dir.path(), "alice").await;
    let handle = agent.provider_handle();
    handle.chats().await.unwrap();
    agent.close().await;
    match handle.chats().await {
        Err(AgentError::Stream { .. }) => {}
        other => panic!("{other:?}"),
    }
    match handle.key_package_ids().await {
        Err(AgentError::Stream { .. }) => {}
        other => panic!("{other:?}"),
    }
}

/// Invariant I3: a list asked for before a KeyPackage was published, and
/// applied after it was recorded, does not drop it; a list asked for
/// after keeps what it lists.
#[tokio::test]
async fn a_key_package_published_after_the_list_was_asked_for_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut agent = device(&server, ALICE, dir.path(), "alice").await;
    let handle = agent.provider_handle();
    agent.publish_key_packages(2).await.unwrap();
    let before = handle.key_package_ids().await.unwrap();
    assert_eq!(before.ids().len(), 2);
    for bytes in agent.mint_key_packages(1).await.unwrap() {
        let published = handle.publish_key_package(&bytes).await.unwrap();
        assert_eq!(published.sequence, 3);
        assert!(!before.ids().contains(&published.id));
        agent
            .record_published(published.id, published.sequence)
            .await
            .unwrap();
    }
    assert_eq!(agent.apply_key_package_list(before).await.unwrap(), 3);
    let after = handle.key_package_ids().await.unwrap();
    assert_eq!(after.ids().len(), 3);
    assert_eq!(agent.apply_key_package_list(after).await.unwrap(), 3);
    agent.close().await;
}

/// The fail points: a held request is not sent until it is released,
/// and each request sent is counted by kind, the agent's and the
/// handle's alike.
#[cfg(feature = "fail-points")]
#[tokio::test]
async fn a_held_request_waits_for_its_release_and_every_request_is_counted() {
    use mimid_live::OpKind;

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut agent = device(&server, ALICE, dir.path(), "alice").await;
    let handle = agent.provider_handle();
    let chats = handle.requests(OpKind::ListChats);
    let key_packages = handle.requests(OpKind::ListKeyPackages);
    let mut held = handle.hold_next(OpKind::ListChats);
    let call = {
        let handle = handle.clone();
        tokio::spawn(async move { handle.chats().await })
    };
    tokio::time::timeout(HANG_BOUND, held.reached())
        .await
        .expect("the request never came");
    // Other kinds go on meanwhile.
    tokio::time::timeout(HANG_BOUND, handle.key_package_ids())
        .await
        .expect("ListKeyPackages did not answer")
        .unwrap();
    // A bounded negative, with no refutation to race: the held request
    // is parked inside the stream before it is sent, and the only sign
    // of it going early would be its answer. That has no order against
    // the ListKeyPackages answered above, because mimid-server answers
    // each request on a task of its own, and nothing else on the stream
    // or at the server marks it. So this wait is a clock: it can let a
    // broken hold pass, never fail a working one.
    tokio::time::sleep(Duration::from_millis(100)).await; // clock is the event: a bounded negative, argued above
    assert!(!call.is_finished(), "the held request was answered");
    held.release();
    tokio::time::timeout(HANG_BOUND, call)
        .await
        .expect("the released request was not answered")
        .unwrap()
        .unwrap();
    agent.join_own_rooms().await.unwrap();
    assert_eq!(handle.requests(OpKind::ListChats), chats + 2);
    assert_eq!(handle.requests(OpKind::ListKeyPackages), key_packages + 1);
    agent.close().await;
}
