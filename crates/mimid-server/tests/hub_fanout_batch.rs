//! Fanout batches (bead mimid-1wgh.6.84; decision mimid-1wgh.363): a
//! queue's rows from its head as one `/notify`, within the destination's
//! limits, in order; only for the hub's own domain and the peers named;
//! a refused batch sent again one row per request; a failed batch sent
//! again as it was.
//!
//! Oracle: an in-process axum follower that records each `/notify`
//! request as received. Each body must be the enqueued bodies of the
//! rows it carries, concatenated in enqueue order (protocol-07 §5.5:
//! "multiple concatenated FanoutMessage objects"), and decode to their
//! FanoutMessages; the sequence header is written here by hand from the
//! rows' sequences, 1 up, one per row.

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
use mimi_mls::wire::MLSMessage;
use mimi_protocol::{IdentifierUri, NotifyRequest};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::fanout_sequence::Sequences;
use mimid_server::hub::Hub;
use mimid_server::hub::fanout::{BatchLimits, Batching, Fanout};
use mimid_server::peer::PeerClient;
use mimid_server::store::{EventKind, NewEvent, OutboxEntry, Store};

/// 2023-11-14T22:13:20Z.
const T: u64 = 1_700_000_000_000;

/// The peer that takes batches.
const BATCHING: &str = "b.example";
/// The peer that does not.
const SINGLE: &str = "c.example";

fn dom(name: &str) -> Domain {
    Domain::try_from(name.to_owned()).unwrap()
}

async fn hub_with_room(path: &Path) -> (Store, Hub) {
    capture_logs();
    let (store, hub) = open_hub(path).await;
    let group = build_group(&GroupSpec::valid_for(&hub), b"fanout-batch-room");
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .unwrap();
    (store, hub)
}

/// Fanout to `peers`, batching to [`BATCHING`] and the hub's own domain
/// with `limits`.
fn fanout(
    store: &Store,
    peers: &[(&str, &BaseUrl)],
    local: &RecordingLocal,
    clock: &Arc<ManualClock>,
    limits: BatchLimits,
) -> Fanout<RecordingLocal> {
    let peers: BTreeMap<_, _> = peers
        .iter()
        .map(|(name, base)| (dom(name), (*base).clone()))
        .collect();
    Fanout::new(
        store.clone(),
        domain(),
        PeerClient::new(&domain(), peers).unwrap(),
        local.clone(),
        clock.clone(),
    )
    .with_batching(Batching {
        limits,
        peers: BTreeSet::from([dom(BATCHING)]),
    })
}

fn limits(max_messages: usize, max_bytes: u64) -> BatchLimits {
    BatchLimits {
        max_messages,
        max_bytes,
    }
}

/// Enqueues `count` Commit bodies for `to`, stamped `first`, `first + 1`,
/// ..., and returns the bodies.
async fn enqueue(
    store: &Store,
    to: &str,
    first: u64,
    count: u64,
    commit: &MLSMessage,
) -> Vec<Vec<u8>> {
    let mut sent = Vec::new();
    for timestamp in first..first + count {
        let (_, body) = notify_body(ROOM_ID, timestamp, commit);
        store
            .enqueue_fanout(ROOM_ID, &dom(to), &body, T)
            .await
            .unwrap();
        sent.push(body);
    }
    sent
}

/// The number of FanoutMessages in `body`, which must decode.
fn messages_in(body: &[u8]) -> usize {
    NotifyRequest::decode(IdentifierUri::new(ROOM_ID).unwrap(), body)
        .unwrap()
        .fanout_messages
        .len()
}

async fn queued(store: &Store) -> usize {
    store
        .outbox_depths()
        .await
        .unwrap()
        .iter()
        .map(|depth| usize::try_from(depth.queued_rows).unwrap())
        .sum()
}

/// A backlog of 10 rows to a batching peer, 4 to a request, goes in
/// ceil(10 / 4) = 3 requests: rows 1-4, 5-8, 9-10, each body their
/// bodies concatenated in order, each header `first;last=N`.
#[tokio::test]
async fn a_backlog_goes_in_ceil_n_over_batch_requests_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[]).await;
    let sent = enqueue(&store, BATCHING, 1, 10, &commit_message()).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(
        &store,
        &[(BATCHING, &follower.base)],
        &local,
        &clock,
        limits(4, 1 << 20),
    );

    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    assert_eq!(received.len(), 3, "ceil(10 / 4) requests");
    for (got, (rows, header)) in
        received
            .iter()
            .zip([(0..4, "1;last=4"), (4..8, "5;last=8"), (8..10, "9;last=10")])
    {
        assert_eq!(got.room_id, ROOM_ID);
        assert_eq!(
            got.body,
            sent[rows.clone()].concat(),
            "rows {rows:?} in order"
        );
        assert_eq!(messages_in(&got.body), rows.len());
        assert_eq!(got.fanout_sequence, [header]);
    }
    assert_eq!(queued(&store).await, 0);
}

/// A batch refused for good is sent again one row per request, at once:
/// the row the peer refuses is dropped, the rows it accepts are
/// removed, and a row that fails for now stops there, the rows behind
/// it kept and retried in order.
#[tokio::test]
async fn a_refused_batch_is_split_and_only_what_was_accepted_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[
        Reply::status(400), // the batch of rows 1-4
        Reply::status(201), // row 1
        Reply::status(422), // row 2: refused for good, dropped
        Reply::status(503), // row 3: retried later
    ])
    .await;
    let sent = enqueue(&store, BATCHING, 1, 4, &commit_message()).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(
        &store,
        &[(BATCHING, &follower.base)],
        &local,
        &clock,
        limits(8, 1 << 20),
    );

    let due = worker.deliver_due().await.unwrap().expect("row 3 waits");
    let received = follower.received();
    let bodies: Vec<&[u8]> = received.iter().map(|got| &got.body[..]).collect();
    let batch = sent.concat();
    assert_eq!(bodies, [&batch[..], &sent[0], &sent[1], &sent[2]]);
    let headers: Vec<&str> = received
        .iter()
        .map(|got| got.fanout_sequence[0].as_str())
        .collect();
    assert_eq!(headers, ["1;last=4", "1", "2", "3"]);
    let left: Vec<u64> = store
        .outbox_heads()
        .await
        .unwrap()
        .iter()
        .map(|row| row.fanout_seq)
        .collect();
    assert_eq!(left, [3], "row 3 is the head");
    assert_eq!(queued(&store).await, 2, "rows 3 and 4 kept");

    // Row 3's retry is the request that failed: row 3 alone.
    clock.set(due);
    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    assert_eq!(received.len(), 6);
    assert_eq!(received[4].body, sent[2], "the same request again");
    assert_eq!(received[4].fanout_sequence, ["3"]);
    assert_eq!(received[5].body, sent[3]);
    assert_eq!(received[5].fanout_sequence, ["4"]);
    assert_eq!(queued(&store).await, 0);
    let logs = capture_logs().contents();
    assert!(logs.contains("refused a batch; its rows are sent again one per request"));
}

/// A batch that fails for now is retried as it was: the same rows, the
/// same body byte for byte, though rows that would have fit arrived
/// meanwhile (§5.5: "retry the request"; its deduplication is
/// byte-exact).
#[tokio::test]
async fn a_failed_batch_is_retried_byte_for_byte() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[Reply::status(503)]).await;
    let commit = commit_message();
    let mut sent = enqueue(&store, BATCHING, 1, 2, &commit).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(
        &store,
        &[(BATCHING, &follower.base)],
        &local,
        &clock,
        limits(8, 1 << 20),
    );

    let due = worker.deliver_due().await.unwrap().expect("a retry waits");
    sent.extend(enqueue(&store, BATCHING, 3, 2, &commit).await);
    clock.set(due);
    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    assert_eq!(received.len(), 3);
    assert_eq!(received[0].body, sent[..2].concat());
    assert_eq!(
        received[1].body, received[0].body,
        "the retry is the same request"
    );
    assert_eq!(received[1].fanout_sequence, ["1;last=2"]);
    assert_eq!(received[2].body, sent[2..].concat());
    assert_eq!(received[2].fanout_sequence, ["3;last=4"]);
}

/// A batch never carries more than `max_bytes` of body, and a row
/// larger than that goes alone.
#[tokio::test]
async fn a_batch_never_exceeds_the_byte_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[]).await;
    let sent = enqueue(&store, BATCHING, 1, 7, &commit_message()).await;
    let size = u64::try_from(sent[0].len()).unwrap();
    assert!(sent.iter().all(|body| body.len() == sent[0].len()));
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();

    // Room for two and a half rows: two to a request.
    let max_bytes = size * 5 / 2;
    let mut worker = fanout(
        &store,
        &[(BATCHING, &follower.base)],
        &local,
        &clock,
        limits(64, max_bytes),
    );
    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    let counts: Vec<usize> = received.iter().map(|got| messages_in(&got.body)).collect();
    assert_eq!(counts, [2, 2, 2, 1]);
    for got in &received {
        assert!(u64::try_from(got.body.len()).unwrap() <= max_bytes);
    }
    assert_eq!(
        received
            .iter()
            .map(|got| got.body.clone())
            .collect::<Vec<_>>()
            .concat(),
        sent.concat()
    );

    // Less than one row: each row alone, never refused for its size.
    let more = enqueue(&store, BATCHING, 8, 2, &commit_message()).await;
    let mut worker = fanout(
        &store,
        &[(BATCHING, &follower.base)],
        &local,
        &clock,
        limits(64, size - 1),
    );
    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    assert_eq!(received.len(), 6);
    assert_eq!(received[4].body, more[0]);
    assert_eq!(received[5].body, more[1]);
}

/// A peer not named as taking batches gets one row per request, each the
/// body as enqueued with its sequence bare, exactly as without batching;
/// the batching peer and the hub's own domain get theirs in one.
#[tokio::test]
async fn a_peer_not_named_gets_one_row_per_request() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let batching = Follower::start(&[]).await;
    let single = Follower::start(&[]).await;
    let commit = commit_message();
    // Each fanout of the room to all three, as the hub enqueues them:
    // one sequence each, the same for every destination.
    let mut to_single = Vec::new();
    let mut to_batching = Vec::new();
    let mut to_own = Vec::new();
    for timestamp in 1..=3 {
        let (_, body) = notify_body(ROOM_ID, timestamp, &commit);
        let entries: Vec<_> = [SINGLE, BATCHING, DOMAIN]
            .iter()
            .map(|to| (dom(to), body.clone()))
            .collect();
        enqueue_together(&store, u8::try_from(timestamp).unwrap(), &entries).await;
        to_single.push(body.clone());
        to_batching.push(body.clone());
        to_own.push(body);
    }
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(
        &store,
        &[(BATCHING, &batching.base), (SINGLE, &single.base)],
        &local,
        &clock,
        BatchLimits::default(),
    );

    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = single.received();
    assert_eq!(received.len(), 3, "one request per row");
    for (index, got) in received.iter().enumerate() {
        assert_eq!(got.body, to_single[index], "byte-identical to the row");
        assert_eq!(got.fanout_sequence, [(index + 1).to_string()]);
    }
    let received = batching.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].body, to_batching.concat());
    assert_eq!(received[0].fanout_sequence, ["1;last=3"]);
    assert_eq!(local.attempts(), [(ROOM_ID.to_owned(), to_own.concat())]);
    assert_eq!(local.ranges(), [Sequences { first: 1, last: 3 }]);
}

/// A hole in a destination's sequences (a fanout it was not sent) ends a
/// batch, so the follower still sees the hole as a gap.
#[tokio::test]
async fn a_hole_in_the_sequences_ends_a_batch() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[]).await;
    let commit = commit_message();
    let mut sent = enqueue(&store, BATCHING, 1, 2, &commit).await; // 1, 2
    enqueue(&store, DOMAIN, 3, 1, &commit).await; // 3, not to the peer
    sent.extend(enqueue(&store, BATCHING, 4, 2, &commit).await); // 4, 5
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(
        &store,
        &[(BATCHING, &follower.base)],
        &local,
        &clock,
        BatchLimits::default(),
    );

    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    let headers: Vec<&str> = received
        .iter()
        .map(|got| got.fanout_sequence[0].as_str())
        .collect();
    assert_eq!(headers, ["1;last=2", "4;last=5"]);
    assert_eq!(received[0].body, sent[..2].concat());
    assert_eq!(received[1].body, sent[2..].concat());
}

/// Enqueues one fanout of the room, event `n`, for each of `entries`'
/// destinations, at one sequence, as the hub does for an accepted
/// message.
async fn enqueue_together(store: &Store, n: u8, entries: &[(Domain, Vec<u8>)]) {
    let outbox: Vec<OutboxEntry<'_>> = entries
        .iter()
        .map(|(domain, body)| OutboxEntry {
            domain: domain.as_str(),
            body,
        })
        .collect();
    store
        .append_event(
            &NewEvent {
                room_id: ROOM_ID,
                epoch: 1,
                accepted_at: T,
                kind: EventKind::Application,
                hash: &[n; 32],
            },
            &outbox,
        )
        .await
        .unwrap();
}
