//! Per-provider recovery in the agent (bead mimid-1wgh.6.98; decision
//! mimid-1wgh.6.98.1): a provider that keeps failing is paused and then
//! sent one probe, failures spread through its traffic open the retry
//! budget, and a provider that answers again is ramped back from one
//! in-flight request.
//!
//! The provider's answers are the agent's fail points (feature
//! `fail-points`): `ProviderHandle::answer_requests` answers a request
//! with an `Error` in place of the provider, and `requests` counts what
//! was actually sent. A `serverUnavailable` is a failure for now; an
//! `invalidArguments` is a definite refusal, which shows the provider is
//! up (decision mimid-1wgh.349). The runtime's clock is paused after
//! the agent is open, and no request reaches the network, so the tests
//! wait on the breaker's clock alone.

#![forbid(unsafe_code)]
#![cfg(feature = "fail-points")]

mod common;

use std::time::Duration;

use common::{ALICE, device, server};
use mimid_agent_core::{Agent, ProviderHandle};
use mimid_live::{OpKind, code};

/// `ALICE`'s agent on `server`, in `dir`.
async fn agent(server: &common::Server, dir: &std::path::Path) -> Agent {
    device(server, ALICE, dir, "alice").await
}

/// The most a test waits for a held request or a woken caller. A
/// failure here is a lost wakeup, not a slow provider.
const HANG: Duration = Duration::from_secs(1);

/// Answers every `ListChats` with `code` until cleared.
fn answer(agent: &Agent, kind: &str, times: u32) {
    agent
        .provider_handle()
        .answer_requests(OpKind::ListChats, None, kind, times);
}

/// Three transient failures in a row open the breaker: the next call
/// sends nothing. Once the backoff has passed, one request is the probe;
/// when the provider answers it, the breaker closes and the slow-start
/// window doubles on each success back to the limit.
#[tokio::test]
async fn a_failing_provider_is_paused_probed_once_and_ramped_back() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let agent = agent(&server, dir.path()).await;
    let handle = agent.provider_handle();
    tokio::time::pause();

    answer(&agent, code::SERVER_UNAVAILABLE, u32::MAX);
    for _ in 0..3 {
        assert!(handle.chats().await.is_err());
    }
    assert!(handle.recovery_paused(), "three failures in a row");
    assert_eq!(handle.requests(OpKind::ListChats), 3);

    // The open breaker refuses without sending anything.
    assert!(handle.chats().await.is_err());
    assert_eq!(
        handle.requests(OpKind::ListChats),
        3,
        "a request was sent while the breaker was open"
    );

    // Past the longest backoff, one request goes as the probe. The
    // provider answers it with a definite refusal, which shows it is up.
    tokio::time::advance(Duration::from_secs(31)).await;
    answer(&agent, code::SERVER_UNAVAILABLE, 0);
    answer(&agent, code::INVALID_ARGUMENTS, u32::MAX);
    assert!(handle.chats().await.is_err(), "the probe's refusal");
    assert_eq!(handle.requests(OpKind::ListChats), 4, "one probe");
    assert!(!handle.recovery_paused());
    assert_eq!(handle.recovery_window(), 1, "slow start begins at one");

    // Success doubles the window: 2, 4, 8, 16, and it stays at the
    // live stream's outstanding-request limit.
    for expected in [2, 4, 8, 16, 16] {
        assert!(handle.chats().await.is_err(), "a definite refusal");
        assert_eq!(handle.recovery_window(), expected);
    }
}

/// Drives `agent`'s provider to a successful probe, which leaves the
/// slow-start window at one, with every later `ListChats` answered by a
/// definite refusal (an answer, with no network).
async fn window_of_one(agent: &Agent) -> ProviderHandle {
    let handle = agent.provider_handle();
    answer(agent, code::SERVER_UNAVAILABLE, u32::MAX);
    for _ in 0..3 {
        assert!(handle.chats().await.is_err());
    }
    assert!(handle.recovery_paused());
    tokio::time::advance(Duration::from_secs(31)).await;
    answer(agent, code::SERVER_UNAVAILABLE, 0);
    answer(agent, code::INVALID_ARGUMENTS, u32::MAX);
    assert!(handle.chats().await.is_err(), "the probe's refusal");
    assert!(!handle.recovery_paused());
    assert_eq!(handle.recovery_window(), 1);
    handle
}

/// With the slow-start window at one, a request made while another is
/// in flight is not sent: it stays pending. When the first ends, the
/// second is woken, sent and completed. This is the wait arm of
/// `Recovery::admit` (bead mimid-1wgh.6.98); it fails if the second is
/// refused at once, or if its wakeup is lost.
#[tokio::test]
async fn a_request_waits_for_a_place_in_the_slow_start_window() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let agent = agent(&server, dir.path()).await;
    tokio::time::pause();
    let handle = window_of_one(&agent).await;

    // The first request takes the one place and is held before it is
    // sent. The second must wait for it.
    let mut first_hold = handle.hold_next(OpKind::ListChats);
    let first = {
        let handle = handle.clone();
        tokio::spawn(async move { handle.chats().await })
    };
    tokio::time::timeout(HANG, first_hold.reached())
        .await
        .expect("the first request did not reach the provider");
    let sent = handle.requests(OpKind::ListChats);
    let mut second_hold = handle.hold_next(OpKind::ListChats);
    let second = {
        let handle = handle.clone();
        tokio::spawn(async move { handle.chats().await })
    };
    // Let the second run to its wait. It is not sent, and it has not
    // finished: a refusal would finish it, and a send would count.
    tokio::task::yield_now().await;
    assert_eq!(
        handle.requests(OpKind::ListChats),
        sent,
        "the second request was sent while the window was full"
    );
    assert!(!second.is_finished(), "the second request did not wait");

    // The first answer frees the place and doubles the window; the
    // second is woken, sent, and answered.
    first_hold.release();
    let first = tokio::time::timeout(HANG, first)
        .await
        .expect("the first request did not complete");
    assert!(first.unwrap().is_err(), "the provider's definite refusal");
    tokio::time::timeout(HANG, second_hold.reached())
        .await
        .expect("the second request was not woken");
    second_hold.release();
    let second = tokio::time::timeout(HANG, second)
        .await
        .expect("the second request did not complete");
    assert!(second.unwrap().is_err(), "the provider's definite refusal");
}

/// Failures that never come three in a row still open the breaker once
/// they pass the retry budget: ten failures a minute are the floor, and
/// the eleventh opens it.
#[tokio::test]
async fn failures_spread_through_the_traffic_open_the_retry_budget() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let agent = agent(&server, dir.path()).await;
    let handle = agent.provider_handle();
    tokio::time::pause();

    for _ in 0..10 {
        answer(&agent, code::SERVER_UNAVAILABLE, 1);
        assert!(handle.chats().await.is_err());
        // A definite refusal is an answer: it breaks the run of
        // failures, and the breaker stays shut at the floor.
        answer(&agent, code::INVALID_ARGUMENTS, 1);
        assert!(handle.chats().await.is_err());
    }
    assert!(!handle.recovery_paused(), "the floor is ten");

    answer(&agent, code::SERVER_UNAVAILABLE, 1);
    assert!(handle.chats().await.is_err());
    assert!(handle.recovery_paused(), "the eleventh failure");
    let sent = handle.requests(OpKind::ListChats);
    assert!(handle.chats().await.is_err());
    assert_eq!(
        handle.requests(OpKind::ListChats),
        sent,
        "a request was sent while the breaker was open"
    );
}
