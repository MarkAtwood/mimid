//! Fanout recovery (bead mimid-1wgh.6.91; decision mimid-1wgh.366): a
//! peer that keeps failing is paused and then sent one row as a probe,
//! not one request per room; after the probe its batches grow 1, 2, 4,
//! ... to the limit; a failure or a `429` halves them; and a peer that
//! fails more than its retry budget is paused although no failures came
//! in a row.
//!
//! Oracle: an in-process axum follower that records each `/notify`
//! request as received and answers from a script. Each body must be the
//! enqueued bodies of the rows it carries, concatenated in enqueue order
//! (protocol-07 §5.5), so the number of rows a request carried is its
//! count of FanoutMessages. Expected sizes are worked out by hand from
//! the rules in the decision: halve on a failure, one row when the
//! breaker opens, double on a `201`, never above the limit. Time is a
//! manual clock, set to each time delivery says it next has work.

#[allow(dead_code, reason = "shared helpers; this test binary uses a subset")]
mod common;
#[allow(dead_code, reason = "shared helpers; this test binary uses a subset")]
#[path = "common/fanout.rs"]
mod common_fanout;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use common::*;
use common_fanout::*;
use mimi_protocol::{IdentifierUri, NotifyRequest};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::hub::Hub;
use mimid_server::hub::fanout::{BatchLimits, Batching, Fanout, RetryPolicy};
use mimid_server::peer::PeerClient;
use mimid_server::store::Store;

/// 2023-11-14T22:13:20Z.
const T: u64 = 1_700_000_000_000;

/// The peer that takes batches.
const BATCHING: &str = "b.example";
/// The peer that takes one row a request.
const SINGLE: &str = "c.example";

/// The most steps [`drain`] takes: far more than any test needs, so a
/// fanout that never finishes fails the test instead of hanging it.
const MAX_STEPS: usize = 200;

fn dom(name: &str) -> Domain {
    Domain::try_from(name.to_owned()).unwrap()
}

/// The room `n`: [`ROOM_ID`] for 0, another hosted room for each other.
fn room(n: usize) -> String {
    if n == 0 {
        ROOM_ID.to_owned()
    } else {
        format!("mimi://a.example/r/recovery-{n}")
    }
}

/// A store hosting rooms 0 to `rooms - 1`, which outbox rows reference.
async fn hub_with_rooms(path: &Path, rooms: usize) -> (Store, Hub) {
    capture_logs();
    let (store, hub) = open_hub(path).await;
    for n in 0..rooms {
        let group = build_group(
            &GroupSpec::valid_for(&hub),
            format!("fanout-recovery-{n}").as_bytes(),
        );
        hub.create_room(&room(n), ALICE, &group.group_info, &group.ratchet_tree)
            .await
            .unwrap();
    }
    (store, hub)
}

/// Fanout to `peer` at `base`, batching to [`BATCHING`] with at most
/// `max_messages` rows, holding back as `retry` says.
fn fanout(
    store: &Store,
    peer: &str,
    base: &BaseUrl,
    clock: &Arc<ManualClock>,
    max_messages: usize,
    retry: RetryPolicy,
) -> Fanout<RecordingLocal> {
    let peers = BTreeMap::from([(dom(peer), base.clone())]);
    Fanout::new(
        store.clone(),
        domain(),
        PeerClient::new(&domain(), peers).unwrap(),
        RecordingLocal::default(),
        clock.clone(),
    )
    .with_batching(Batching {
        limits: BatchLimits {
            max_messages,
            max_bytes: 1 << 20,
        },
        peers: BTreeSet::from([dom(BATCHING)]),
    })
    .with_retry_policy(retry)
}

/// Enqueues `count` Commit bodies to `to` in room `n`, and returns them.
async fn enqueue(store: &Store, n: usize, to: &str, count: u64) -> Vec<Vec<u8>> {
    let commit = commit_message();
    let mut sent = Vec::new();
    for timestamp in 1..=count {
        let (_, body) = notify_body(&room(n), timestamp, &commit);
        store
            .enqueue_fanout(&room(n), &dom(to), &body, T)
            .await
            .unwrap();
        sent.push(body);
    }
    sent
}

/// Steps delivery until nothing is left: each time it says when it next
/// has work, the clock is set to that time.
async fn drain(worker: &mut Fanout<RecordingLocal>, clock: &ManualClock) {
    for _ in 0..MAX_STEPS {
        match worker.deliver_due().await.unwrap() {
            None => return,
            Some(at) => clock.set(at),
        }
    }
    panic!("fanout still had work after {MAX_STEPS} steps");
}

/// The number of FanoutMessages in each request `follower` received.
fn sizes(follower: &Follower) -> Vec<usize> {
    follower
        .received()
        .iter()
        .map(|got| {
            NotifyRequest::decode(IdentifierUri::new(&got.room_id).unwrap(), &got.body)
                .unwrap()
                .fanout_messages
                .len()
        })
        .collect()
}

/// A batching peer fails three requests in a row: each failure halves
/// its window (8, then 4, then 2 rows, the pinned batch cut each time),
/// and the third opens its breaker. After the backoff it is probed with
/// one row alone, the queue's head with its sequence bare, and on that
/// `201` its batches grow 2, 4, 8 and stay at the limit: 1 + 2 + 4 + 8
/// + 5 = 20 rows.
#[tokio::test]
async fn a_failing_peer_is_probed_with_one_row_and_its_batches_grow_back() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_rooms(&dir.path().join("db"), 1).await;
    let follower =
        Follower::start(&[Reply::status(503), Reply::status(503), Reply::status(503)]).await;
    let sent = enqueue(&store, 0, BATCHING, 20).await;
    let clock = ManualClock::new(T);
    let mut worker = fanout(
        &store,
        BATCHING,
        &follower.base,
        &clock,
        8,
        RetryPolicy::default(),
    );

    drain(&mut worker, &clock).await;
    assert_eq!(sizes(&follower), [8, 4, 2, 1, 2, 4, 8, 5]);
    let received = follower.received();
    // Each retry is the first rows of the batch that failed.
    assert_eq!(received[0].body, sent[..8].concat());
    assert_eq!(received[1].body, sent[..4].concat());
    assert_eq!(received[2].body, sent[..2].concat());
    // The probe: the head alone, as an unbatched request.
    assert_eq!(received[3].body, sent[0]);
    assert_eq!(received[3].fanout_sequence, ["1"]);
    // Then the rest, in order, every row once.
    let delivered: Vec<u8> = received[3..]
        .iter()
        .flat_map(|got| got.body.clone())
        .collect();
    assert_eq!(delivered, sent.concat());
    let headers: Vec<&str> = received[4..]
        .iter()
        .map(|got| got.fanout_sequence[0].as_str())
        .collect();
    assert_eq!(headers, ["2;last=3", "4;last=7", "8;last=15", "16;last=20"]);
    let logs = capture_logs().contents();
    assert!(
        logs.contains("reason=\"failures\""),
        "fanout_destination_paused"
    );
    assert!(logs.contains("fanout destination answered its probe"));
}

/// A `429` halves a batching peer's window: 8 rows go, 8 more are
/// refused `429`, their retry carries the first 4, and on its `201` the
/// window doubles back to 8. One failure does not open the breaker, so
/// there is no probe.
#[tokio::test]
async fn a_429_halves_the_window_and_a_success_doubles_it() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_rooms(&dir.path().join("db"), 1).await;
    let follower = Follower::start(&[Reply::status(201), Reply::status(429)]).await;
    let sent = enqueue(&store, 0, BATCHING, 24).await;
    let clock = ManualClock::new(T);
    let mut worker = fanout(
        &store,
        BATCHING,
        &follower.base,
        &clock,
        8,
        RetryPolicy::default(),
    );

    drain(&mut worker, &clock).await;
    assert_eq!(sizes(&follower), [8, 8, 4, 8, 4]);
    let received = follower.received();
    assert_eq!(received[1].body, sent[8..16].concat(), "refused 429");
    assert_eq!(received[2].body, sent[8..12].concat(), "its first half");
    assert_eq!(received[3].body, sent[12..20].concat());
}

/// A peer that takes one row a request and fails for every room: three
/// requests fail, one per room, and its breaker opens, so rooms 3 and 4
/// are not tried at all. Every time the breaker's backoff runs out one
/// request goes, one row; the first such probe fails and the breaker
/// opens again, the second is accepted and the other rooms follow.
#[tokio::test]
async fn a_dead_peer_is_sent_one_probe_not_a_request_per_room() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_rooms(&dir.path().join("db"), 5).await;
    let follower = Follower::start(&[
        Reply::status(503),
        Reply::status(503),
        Reply::status(503),
        Reply::status(503), // the first probe
    ])
    .await;
    for n in 0..5 {
        enqueue(&store, n, SINGLE, 1).await;
    }
    let clock = ManualClock::new(T);
    let mut worker = fanout(
        &store,
        SINGLE,
        &follower.base,
        &clock,
        8,
        RetryPolicy::default(),
    );

    // The first pass: three rooms tried, then nothing; two rooms wait.
    let mut next = worker.deliver_due().await.unwrap().expect("rows wait");
    assert_eq!(follower.received().len(), 3);
    // Until the first probe, each step sends nothing.
    let mut steps = 0;
    while follower.received().len() == 3 {
        clock.set(next);
        next = worker.deliver_due().await.unwrap().expect("rows wait");
        steps += 1;
        assert!(steps < MAX_STEPS);
    }
    assert_eq!(follower.received().len(), 4, "one probe, not one per room");
    // The probe failed: again nothing until the next probe, which is
    // accepted, and then every room's row goes.
    drain(&mut worker, &clock).await;
    let received = follower.received();
    assert_eq!(received.len(), 4 + 5, "the second probe, then the rest");
    assert!(sizes(&follower).iter().all(|&rows| rows == 1));
    let rooms: BTreeSet<&str> = received[4..]
        .iter()
        .map(|got| got.room_id.as_str())
        .collect();
    assert_eq!(rooms.len(), 5, "every room delivered once");
}

/// A peer that fails part of its requests, never `breaker_failures` in a
/// row, is paused once its failures in the window pass its budget. With
/// a 10% budget and a floor of 2: after 30 requests accepted, the fourth
/// failure is past 10% of 34 requests (3), so rooms 5 and 6 are not
/// tried; with no traffic before, the third failure is past the floor.
#[tokio::test]
async fn failures_past_the_retry_budget_pause_the_peer() {
    for (earlier, failures) in [(30, 4), (0, 3)] {
        let dir = tempfile::tempdir().unwrap();
        let (store, _hub) = hub_with_rooms(&dir.path().join("db"), 7).await;
        let mut script = vec![Reply::status(201); earlier];
        script.extend(vec![Reply::status(503); 6]);
        let follower = Follower::start(&script).await;
        let clock = ManualClock::new(T);
        let retry = RetryPolicy {
            breaker_failures: 100,
            budget_percent: 10,
            budget_min_retries: 2,
            budget_window_ms: 60_000,
        };
        let mut worker = fanout(&store, SINGLE, &follower.base, &clock, 8, retry);
        enqueue(&store, 0, SINGLE, u64::try_from(earlier).unwrap()).await;
        assert_eq!(worker.deliver_due().await.unwrap(), None);
        assert_eq!(follower.received().len(), earlier);

        // Then, in the same window, each of rooms 1 to 6 has a row the
        // peer fails.
        for n in 1..=6 {
            enqueue(&store, n, SINGLE, 1).await;
        }
        let next = worker.deliver_due().await.unwrap().expect("rows wait");
        assert_eq!(
            follower.received().len() - earlier,
            failures,
            "after {earlier} requests accepted"
        );
        assert!(next > T, "the rest wait");
    }
    assert!(capture_logs().contents().contains("reason=\"budget\""));
}
