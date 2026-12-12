//! Hub fanout delivery (mimid-1wgh.6.28): per-(room, domain) FIFO with
//! head-of-line retry, backoff and Retry-After, parking of unknown peers,
//! resume after restart, local delivery, and no bodies in logs.
//!
//! Oracle: an in-process axum follower that records each `/notify` request
//! as received. Bodies must be byte-identical to the enqueued bytes and
//! decode, with the room ID from the request path, to the NotifyRequest
//! they were built from; the path is compared to the room ID
//! percent-encoded by hand. Expected retry times are computed by hand from
//! the documented backoff (1 s doubling) and the Retry-After values.

#[allow(dead_code, reason = "shared helpers; this test binary uses a subset")]
mod common;
#[allow(dead_code, reason = "shared helpers; this test binary uses a subset")]
#[path = "common/fanout.rs"]
mod common_fanout;

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::Arc;

use common::*;
use common_fanout::*;
use mimi_mls::wire::MLSMessage;
use mimi_protocol::{IdentifierUri, NotifyRequest};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::hub::Hub;
use mimid_server::hub::fanout::{Fanout, FanoutHandle};
use mimid_server::peer::{MAX_DIRECTORY_LEN, PeerClient};
use mimid_server::store::{OutboxRow, Store};

/// 2023-11-14T22:13:20Z.
const T: u64 = 1_700_000_000_000;

fn dom(name: &str) -> Domain {
    Domain::try_from(name.to_owned()).unwrap()
}

/// Installs the log capture and opens a store with the hosted room
/// [`ROOM_ID`], which outbox rows reference.
async fn hub_with_room(path: &Path) -> (Store, Hub) {
    capture_logs();
    let (store, hub) = open_hub(path).await;
    let group = build_group(&GroupSpec::valid_for(&hub), b"fanout-room");
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .unwrap();
    (store, hub)
}

fn fanout(
    store: &Store,
    peers: &[(&str, &BaseUrl)],
    local: &RecordingLocal,
    clock: &Arc<ManualClock>,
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
}

/// Enqueues `count` Commit bodies for `to`, stamped 1, 2, ..., due at `T`.
async fn enqueue(
    store: &Store,
    to: &str,
    count: u64,
    commit: &MLSMessage,
) -> Vec<(NotifyRequest, Vec<u8>)> {
    let mut sent = Vec::new();
    for timestamp in 1..=count {
        let (request, body) = notify_body(ROOM_ID, timestamp, commit);
        store
            .enqueue_fanout(ROOM_ID, &dom(to), &body, T)
            .await
            .unwrap();
        sent.push((request, body));
    }
    sent
}

/// Checks one received request against what was enqueued for `host`.
fn assert_request(received: &Received, host: &str, expected: &(NotifyRequest, Vec<u8>)) {
    assert_eq!(received.raw_path, format!("/v1/notify/{ROOM_ID_ENCODED}"));
    assert_eq!(received.room_id, ROOM_ID);
    assert_eq!(received.from, ["mimi@a.example"], "protocol-07 §4.1 From");
    assert_eq!(received.host, [host], "protocol-07 §4.1 Host");
    assert_eq!(
        received.content_type,
        ["application/mimi-protocol"],
        "protocol-07 §10.6"
    );
    assert_eq!(received.body, expected.1, "body byte-identical");
    let decoded = NotifyRequest::decode(
        IdentifierUri::new(&received.room_id).unwrap(),
        &received.body,
    )
    .unwrap();
    assert_eq!(decoded, expected.0);
    assert_eq!(decoded.to_body().unwrap(), received.body);
}

async fn heads(store: &Store) -> Vec<OutboxRow> {
    store.outbox_heads().await.unwrap()
}

/// When a head whose `attempts`-th attempt failed at `at` may be due
/// again: the upper half of the backoff's ceiling, 1 s doubled per
/// earlier failure (`hub::fanout`'s equal jitter, bead mimid-1wgh.6.90).
fn backoff_due(at: u64, attempts: u32) -> RangeInclusive<u64> {
    let ceiling = 1_000_u64 << (attempts - 1);
    at + ceiling / 2..=at + ceiling
}

/// [`Fanout::deliver_due`]'s answer when a head is waiting, checked to
/// be in `range`.
fn due_in(next: Option<u64>, range: RangeInclusive<u64>) -> u64 {
    let next = next.expect("a head is waiting");
    assert!(range.contains(&next), "{next} not in {range:?}");
    next
}

#[tokio::test]
async fn order_kept_across_503_then_201() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[Reply::status(503)]).await;
    let sent = enqueue(&store, "b.example", 3, &commit_message()).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(&store, &[("b.example", &follower.base)], &local, &clock);

    let due = due_in(worker.deliver_due().await.unwrap(), backoff_due(T, 1));
    let received = follower.received();
    assert_eq!(received.len(), 1, "head of line: rows 2 and 3 wait");
    assert_request(&received[0], "b.example", &sent[0]);
    let head = &heads(&store).await[0];
    assert_eq!((head.attempts, head.next_attempt_at), (1, due));

    clock.set(due - 1);
    assert_eq!(worker.deliver_due().await.unwrap(), Some(due));
    assert_eq!(follower.received().len(), 1, "not retried early");

    clock.set(due);
    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    assert_eq!(received.len(), 4);
    for (got, want) in received[1..].iter().zip(&sent) {
        assert_request(got, "b.example", want);
    }
    assert!(heads(&store).await.is_empty());
    assert_eq!(follower.directory_gets(), 1, "directory cached");
    assert!(local.attempts().is_empty());
}

#[tokio::test]
async fn retry_after_is_honoured() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[
        // T + 90 s, written by hand: 2023-11-14T22:14:50Z, a Tuesday.
        Reply::retry_after(429, "Tue, 14 Nov 2023 22:14:50 GMT"),
        Reply::retry_after(503, "120"),
    ])
    .await;
    let sent = enqueue(&store, "b.example", 1, &commit_message()).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(&store, &[("b.example", &follower.base)], &local, &clock);

    // HTTP-date: 90 s beats the 1 s backoff.
    assert_eq!(worker.deliver_due().await.unwrap(), Some(T + 90_000));
    clock.set(T + 89_999);
    assert_eq!(worker.deliver_due().await.unwrap(), Some(T + 90_000));
    assert_eq!(follower.received().len(), 1);

    // delay-seconds: 120 s beats the 2 s backoff.
    clock.set(T + 90_000);
    assert_eq!(worker.deliver_due().await.unwrap(), Some(T + 210_000));
    clock.set(T + 209_999);
    assert_eq!(worker.deliver_due().await.unwrap(), Some(T + 210_000));
    assert_eq!(follower.received().len(), 2);

    clock.set(T + 210_000);
    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    assert_eq!(received.len(), 3);
    for got in &received {
        assert_request(got, "b.example", &sent[0]);
    }
}

#[tokio::test]
async fn stalled_queue_does_not_block_other_destinations() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let stalled = Follower::start(&[Reply::status(500), Reply::status(500)]).await;
    let healthy = Follower::start(&[]).await;
    let commit = commit_message();
    let to_b = enqueue(&store, "b.example", 2, &commit).await;
    let to_c = enqueue(&store, "c.example", 2, &commit).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(
        &store,
        &[("b.example", &stalled.base), ("c.example", &healthy.base)],
        &local,
        &clock,
    );

    due_in(worker.deliver_due().await.unwrap(), backoff_due(T, 1));
    let received = healthy.received();
    assert_eq!(received.len(), 2);
    for (got, want) in received.iter().zip(&to_c) {
        assert_request(got, "c.example", want);
    }
    assert_eq!(stalled.received().len(), 1);

    // Second failure: the ceiling doubles to 2 s.
    clock.set(T + 1_000);
    due_in(
        worker.deliver_due().await.unwrap(),
        backoff_due(T + 1_000, 2),
    );
    clock.set(T + 3_000);
    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = stalled.received();
    assert_eq!(received.len(), 4);
    for (got, want) in received
        .iter()
        .zip([&to_b[0], &to_b[0], &to_b[0], &to_b[1]])
    {
        assert_request(got, "b.example", want);
    }
}

#[tokio::test]
async fn unreachable_peer_and_bad_directories_are_retried() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    // Port 1 on loopback: nothing listens, so the connection is refused.
    let unreachable = BaseUrl::try_from("http://127.0.0.1:1".to_owned()).unwrap();
    let oversized =
        Follower::start_with_directory(&[], |_| " ".repeat(MAX_DIRECTORY_LEN + 1)).await;
    let not_a_directory = Follower::start_with_directory(&[], |_| "{}".to_owned()).await;
    let commit = commit_message();
    for to in ["b.example", "c.example", "d.example"] {
        enqueue(&store, to, 1, &commit).await;
    }
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(
        &store,
        &[
            ("b.example", &unreachable),
            ("c.example", &oversized.base),
            ("d.example", &not_a_directory.base),
        ],
        &local,
        &clock,
    );

    due_in(worker.deliver_due().await.unwrap(), backoff_due(T, 1));
    clock.set(T + 1_000);
    due_in(
        worker.deliver_due().await.unwrap(),
        backoff_due(T + 1_000, 2),
    );
    for head in heads(&store).await {
        assert_eq!(head.attempts, 2, "{head:?}");
        assert!(
            backoff_due(T + 1_000, 2).contains(&head.next_attempt_at),
            "{head:?}"
        );
    }
    assert!(oversized.received().is_empty());
    assert!(not_a_directory.received().is_empty());
    assert_eq!(oversized.directory_gets(), 2, "failed fetch not cached");
}

#[tokio::test]
async fn unknown_peer_is_parked_and_logged_once() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[]).await;
    let commit = commit_message();
    let parked = enqueue(&store, "parked.example", 2, &commit).await;
    let to_b = enqueue(&store, "b.example", 1, &commit).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(&store, &[("b.example", &follower.base)], &local, &clock);

    assert_eq!(worker.deliver_due().await.unwrap(), None, "parked not due");
    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    assert_eq!(received.len(), 1);
    assert_request(&received[0], "b.example", &to_b[0]);

    let left = heads(&store).await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].domain.as_str(), "parked.example");
    assert_eq!(left[0].body, parked[0].1, "never skipped");
    assert_eq!((left[0].attempts, left[0].next_attempt_at), (0, T));

    let logs = capture_logs().contents();
    let lines: Vec<_> = logs
        .lines()
        .filter(|line| line.contains("parked.example") && line.contains("parked"))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert!(lines[0].contains(" WARN "), "{}", lines[0]);
    assert!(lines[0].contains(ROOM_ID), "{}", lines[0]);
}

#[tokio::test]
async fn resume_after_restart_delivers_pending_rows_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let (store, hub) = hub_with_room(&path).await;
    let follower = Follower::start(&[Reply::status(503)]).await;
    let sent = enqueue(&store, "b.example", 3, &commit_message()).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(&store, &[("b.example", &follower.base)], &local, &clock);
    let due = due_in(worker.deliver_due().await.unwrap(), backoff_due(T, 1));
    drop(worker);
    close_hub(store, hub).await;

    let (store, _hub) = open_hub(&path).await;
    let head = &heads(&store).await[0];
    assert_eq!((head.attempts, head.next_attempt_at), (1, due), "persisted");
    let mut worker = fanout(&store, &[("b.example", &follower.base)], &local, &clock);
    assert_eq!(worker.deliver_due().await.unwrap(), Some(due));
    clock.set(due);
    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    assert_eq!(received.len(), 4);
    for (got, want) in received
        .iter()
        .zip([&sent[0], &sent[0], &sent[1], &sent[2]])
    {
        assert_request(got, "b.example", want);
    }
}

#[tokio::test]
async fn own_domain_goes_to_local_delivery_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let sent = enqueue(&store, DOMAIN, 2, &commit_message()).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::failing(1);
    let mut worker = fanout(&store, &[], &local, &clock);

    due_in(worker.deliver_due().await.unwrap(), backoff_due(T, 1));
    assert_eq!(local.attempts().len(), 1, "one batch");
    clock.set(T + 1_000);
    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let attempts = local.attempts();
    // The hub's own domain takes batches (decision mimid-1wgh.363): both
    // rows, concatenated in order, and the retry is the same batch.
    let batch = [sent[0].1.clone(), sent[1].1.clone()].concat();
    let expected = [&batch, &batch];
    assert_eq!(attempts.len(), expected.len());
    for ((room_id, body), want) in attempts.iter().zip(expected) {
        assert_eq!(room_id, ROOM_ID);
        assert_eq!(body, want, "body byte-identical");
    }
    // The room's fanout sequences travel with each local delivery, so a
    // hub tracks its own position exactly as a remote follower does
    // (docs/design/mimi-catchup.md §4; bead mimid-1wgh.37.104.4).
    //
    // A RETRY carries the same numbers, which is what keeps a
    // redelivery from reading as a jump.
    let both = mimid_server::fanout_sequence::Sequences { first: 1, last: 2 };
    assert_eq!(
        local.ranges(),
        vec![both, both],
        "each delivery carries its rows' sequences, a retry included"
    );
    assert!(heads(&store).await.is_empty());
}

#[tokio::test]
async fn spawned_worker_delivers_after_wake() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[]).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let handle = fanout(&store, &[("b.example", &follower.base)], &local, &clock).spawn();

    let sent = enqueue(&store, "b.example", 2, &commit_message()).await;
    handle.wake();
    follower.wait_for(2).await;
    let received = follower.received();
    for (got, want) in received.iter().zip(&sent) {
        assert_request(got, "b.example", want);
    }
    handle.stop().await;
}

/// Lines a deployment would see at the default `info` filter, plus every
/// line from this crate at any level.
fn visible_lines(logs: &str) -> String {
    logs.lines()
        .filter(|line| {
            matches!(
                line.split_whitespace().nth(1),
                Some("INFO" | "WARN" | "ERROR")
            ) || line.contains("mimid_server")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn logs_never_contain_request_bodies() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[Reply::status(503)]).await;
    let commit = commit_message();
    let mut bodies = enqueue(&store, "b.example", 1, &commit).await;
    bodies.extend(enqueue(&store, DOMAIN, 1, &commit).await);
    bodies.extend(enqueue(&store, "canary.example", 1, &commit).await);
    let clock = ManualClock::new(T);
    let local = RecordingLocal::failing(1);
    let mut worker = fanout(&store, &[("b.example", &follower.base)], &local, &clock);
    worker.deliver_due().await.unwrap();
    clock.set(T + 1_000);
    worker.deliver_due().await.unwrap();
    assert_eq!(follower.received().len(), 2);
    assert_eq!(local.attempts().len(), 2);

    let logs = visible_lines(&capture_logs().contents());
    assert!(
        logs.contains("fanout delivery failed"),
        "failure was logged"
    );
    for (_, body) in &bodies {
        assert_secret_absent(&logs, body, "fanout body");
        // Every slice is BODY_SLICE_LEN octets, the last one ending at the
        // body's end: a short tail (two octets of a 530-octet body) matched
        // the log by chance as "9000" (bead mimid-fdy5).
        let mut starts: Vec<usize> = (0..body.len().saturating_sub(BODY_SLICE_LEN))
            .step_by(BODY_SLICE_LEN)
            .collect();
        starts.push(body.len().saturating_sub(BODY_SLICE_LEN));
        for start in starts {
            let window = &body[start..body.len().min(start + BODY_SLICE_LEN)];
            assert_secret_absent(&logs, window, &format!("fanout body bytes {start}.."));
        }
    }
}

/// The length of the body slices [`logs_never_contain_request_bodies`]
/// looks for in the log. A slice this long, in any of
/// [`assert_secret_absent`]'s renderings (32 hex digits at the least), is
/// in log text by chance with negligible probability. A 2-octet slice is
/// 4 hex digits: 240 of the 65536 values matched one run's log.
const BODY_SLICE_LEN: usize = 16;

/// A peer that refuses a delivery for good (a `4xx` other than 408 and
/// 429) does not hold up the room: the row is dropped and logged, and the
/// rows behind it go out in the same pass (decision mimid-1wgh.6.19,
/// amended 2026-11-15). Oracle: the follower's record of requests.
#[tokio::test]
async fn a_definite_4xx_drops_the_row_and_the_queue_moves_on() {
    for status in [400_u16, 403, 404, 409, 422] {
        let dir = tempfile::tempdir().unwrap();
        let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
        let follower = Follower::start(&[Reply::status(status)]).await;
        let sent = enqueue(&store, "b.example", 3, &commit_message()).await;
        let clock = ManualClock::new(T);
        let local = RecordingLocal::default();
        let mut worker = fanout(&store, &[("b.example", &follower.base)], &local, &clock);

        assert_eq!(worker.deliver_due().await.unwrap(), None, "{status}");
        let received = follower.received();
        assert_eq!(received.len(), 3, "{status}: refused once, then two");
        for (got, want) in received.iter().zip(&sent) {
            assert_request(got, "b.example", want);
        }
        assert!(heads(&store).await.is_empty(), "{status}");
    }
    let logs = visible_lines(&capture_logs().contents());
    assert!(logs.contains("fanout delivery refused by the peer; dropped"));
}

/// `408`, `429` and `5xx` ask for a retry: the row stays at the head and
/// nothing behind it is sent.
#[tokio::test]
async fn retryable_statuses_keep_the_row() {
    for status in [408_u16, 429, 500, 502, 503] {
        let dir = tempfile::tempdir().unwrap();
        let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
        let follower = Follower::start(&[Reply::status(status)]).await;
        enqueue(&store, "b.example", 2, &commit_message()).await;
        let clock = ManualClock::new(T);
        let local = RecordingLocal::default();
        let mut worker = fanout(&store, &[("b.example", &follower.base)], &local, &clock);

        due_in(worker.deliver_due().await.unwrap(), backoff_due(T, 1));
        assert_eq!(follower.received().len(), 1, "{status}");
        let heads = heads(&store).await;
        assert_eq!(heads.len(), 1, "{status}");
        assert_eq!(heads[0].attempts, 1, "{status}");
    }
}

/// Each `/notify` carries its fanout's per-room sequence beside the
/// message, and the body is unchanged by it
/// (docs/design/mimi-catchup.md §4; decision mimid-1wgh.104; bead
/// mimid-1wgh.37.104.1).
///
/// Oracles:
///
/// - §4: the sequence starts at 1 for a room's first fanout and
///   increases by one. Three fanouts of one room arrive as 1, 2, 3.
/// - Decision mimid-1wgh.104 chose "beside the message" so that a
///   structure other implementations already parse stays unchanged. So
///   every body here must still decode as a `NotifyRequest` and be
///   byte-identical to what was enqueued, which `assert_request`
///   already checks. If the sequence had gone inside `FanoutMessage`
///   instead, that is the assertion that would break.
#[tokio::test]
async fn each_notify_carries_its_fanout_sequence_beside_the_message() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[]).await;
    let sent = enqueue(&store, "b.example", 3, &commit_message()).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let mut worker = fanout(&store, &[("b.example", &follower.base)], &local, &clock);

    assert_eq!(worker.deliver_due().await.unwrap(), None);
    let received = follower.received();
    assert_eq!(received.len(), 3, "three fanouts delivered");
    for (index, got) in received.iter().enumerate() {
        assert_request(got, "b.example", &sent[index]);
        assert_eq!(
            got.fanout_sequence,
            vec![(index + 1).to_string()],
            "the room's fanouts are numbered from 1, by one"
        );
    }
}

/// Waits until the outbox heads satisfy `done`, looking again after each
/// pass of any fanout worker. The waiter is registered before the look,
/// so a pass that ends in between is waiting rather than missed. No
/// deadline: a state that never comes hangs the test.
async fn until(
    store: &Store,
    handle: &FanoutHandle,
    what: &str,
    done: impl Fn(&[OutboxRow]) -> bool,
) {
    eprintln!("waiting until {what}");
    let passed = handle.passed().clone();
    loop {
        let next_pass = passed.notified();
        if done(&heads(store).await) {
            return;
        }
        next_pass.await;
    }
}

/// Enqueues `rounds` Commit bodies for each of `to` in turn (the first
/// destination's first row, the second's first row, ...), stamped by
/// round, all due at `T`, and returns each destination's bodies in
/// enqueue order.
async fn enqueue_interleaved(
    store: &Store,
    to: &[&str],
    rounds: u64,
    commit: &MLSMessage,
) -> Vec<Vec<(NotifyRequest, Vec<u8>)>> {
    let mut sent = vec![Vec::new(); to.len()];
    for timestamp in 1..=rounds {
        for (index, name) in to.iter().enumerate() {
            let (request, body) = notify_body(ROOM_ID, timestamp, commit);
            store
                .enqueue_fanout(ROOM_ID, &dom(name), &body, T)
                .await
                .unwrap();
            sent[index].push((request, body));
        }
    }
    sent
}

/// The bodies `local` was given, in order, for the room [`ROOM_ID`].
fn local_bodies(local: &RecordingLocal) -> Vec<Vec<u8>> {
    local
        .attempts()
        .into_iter()
        .map(|(room_id, body)| {
            assert_eq!(room_id, ROOM_ID);
            body
        })
        .collect()
}

/// A peer that does not answer delays only its own queue (decision
/// mimid-1wgh.359): in the same room, the hub's own delivery and a
/// delivery to a second peer, both enqueued behind the silent peer's row,
/// complete while that peer still holds its request.
///
/// Oracle: the silent peer's head row. While its request is held it has
/// no failed attempt recorded; a single worker serving every queue in
/// turn reaches the other two only after the request times out
/// ([`mimid_server::peer::REQUEST_TIMEOUT`]) and records that failure
/// first, so `attempts` would read 1.
#[tokio::test]
async fn a_peer_that_does_not_answer_delays_only_itself() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let silent = Follower::start_held(&[]).await;
    let other = Follower::start(&[]).await;
    let sent = enqueue_interleaved(
        &store,
        &["b.example", DOMAIN, "c.example"],
        1,
        &commit_message(),
    )
    .await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let handle = fanout(
        &store,
        &[("b.example", &silent.base), ("c.example", &other.base)],
        &local,
        &clock,
    )
    .spawn();
    handle.wake();

    silent.wait_for(1).await;
    until(&store, &handle, "only b.example's row is left", |heads| {
        heads.len() == 1 && heads[0].domain.as_str() == "b.example"
    })
    .await;
    let head = &heads(&store).await[0];
    assert_eq!(head.attempts, 0, "b.example's request is still in flight");
    assert_eq!(local_bodies(&local), [sent[1][0].1.clone()]);
    let received = other.received();
    assert_eq!(received.len(), 1);
    assert_request(&received[0], "c.example", &sent[2][0]);

    silent.release(1);
    until(
        &store,
        &handle,
        "the outbox is empty",
        <[OutboxRow]>::is_empty,
    )
    .await;
    let received = silent.received();
    assert_eq!(received.len(), 1, "answered once, never sent again");
    assert_request(&received[0], "b.example", &sent[0][0]);
    handle.stop().await;
}

/// With a worker per destination, each (room, domain) queue still goes
/// out in enqueue order, head first, and one destination's backoff holds
/// only that destination: b.example's first answer is `503`, and while
/// its head waits out the backoff, the hub's own rows and c.example's
/// rows, enqueued interleaved with b.example's, are all delivered.
/// Oracle: each destination's record of what it was sent, against the
/// enqueue order; the expected retry time is within the documented 1 s
/// backoff.
#[tokio::test]
async fn each_destination_keeps_its_order_and_its_own_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let backing_off = Follower::start(&[Reply::status(503)]).await;
    let other = Follower::start(&[]).await;
    let sent = enqueue_interleaved(
        &store,
        &["b.example", DOMAIN, "c.example"],
        3,
        &commit_message(),
    )
    .await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let handle = fanout(
        &store,
        &[("b.example", &backing_off.base), ("c.example", &other.base)],
        &local,
        &clock,
    )
    .spawn();
    handle.wake();

    until(
        &store,
        &handle,
        "only b.example's failed head is left",
        |heads| {
            heads.len() == 1 && heads[0].domain.as_str() == "b.example" && heads[0].attempts == 1
        },
    )
    .await;
    let head = &heads(&store).await[0];
    assert!(
        backoff_due(T, 1).contains(&head.next_attempt_at),
        "1 s backoff, b.example's own: {head:?}"
    );
    let received = backing_off.received();
    assert_eq!(
        received.len(),
        1,
        "head of line: b.example's rows 2 and 3 wait"
    );
    assert_request(&received[0], "b.example", &sent[0][0]);
    let own: Vec<Vec<u8>> = sent[1].iter().map(|(_, body)| body.clone()).collect();
    assert_eq!(local_bodies(&local), own, "own rows in enqueue order");
    let received = other.received();
    assert_eq!(received.len(), 3);
    for (got, want) in received.iter().zip(&sent[2]) {
        assert_request(got, "c.example", want);
    }

    clock.set(T + 1_000);
    handle.wake();
    until(
        &store,
        &handle,
        "the outbox is empty",
        <[OutboxRow]>::is_empty,
    )
    .await;
    let received = backing_off.received();
    assert_eq!(received.len(), 4);
    for (got, want) in received
        .iter()
        .zip([&sent[0][0], &sent[0][0], &sent[0][1], &sent[0][2]])
    {
        assert_request(got, "b.example", want);
    }
    assert_eq!(local.attempts().len(), 3, "own rows delivered once each");
    assert_eq!(
        other.received().len(),
        3,
        "c.example's rows delivered once each"
    );
    handle.stop().await;
}

/// A definite `4xx` drops a row for that destination only: b.example
/// refuses its first row, and its later rows, the hub's own and
/// c.example's all go out, each queue in order (decision mimid-1wgh.6.19,
/// amended 2026-11-15; decision mimid-1wgh.359).
#[tokio::test]
async fn a_4xx_drop_on_one_destination_leaves_the_others_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let refusing = Follower::start(&[Reply::status(403)]).await;
    let other = Follower::start(&[]).await;
    let sent = enqueue_interleaved(
        &store,
        &["b.example", DOMAIN, "c.example"],
        3,
        &commit_message(),
    )
    .await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let handle = fanout(
        &store,
        &[("b.example", &refusing.base), ("c.example", &other.base)],
        &local,
        &clock,
    )
    .spawn();
    handle.wake();

    until(
        &store,
        &handle,
        "the outbox is empty",
        <[OutboxRow]>::is_empty,
    )
    .await;
    let received = refusing.received();
    assert_eq!(received.len(), 3, "refused once, then the next two");
    for (got, want) in received.iter().zip(&sent[0]) {
        assert_request(got, "b.example", want);
    }
    let own: Vec<Vec<u8>> = sent[1].iter().map(|(_, body)| body.clone()).collect();
    assert_eq!(local_bodies(&local), own);
    let received = other.received();
    assert_eq!(received.len(), 3);
    for (got, want) in received.iter().zip(&sent[2]) {
        assert_request(got, "c.example", want);
    }
    handle.stop().await;
}

/// The dispatcher starts no worker for a domain that is not a peer: its
/// rows stay untried, logged as parked once however often fanout is
/// woken, while a peer's rows go out.
#[tokio::test]
async fn spawned_fanout_parks_an_unknown_domain() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
    let follower = Follower::start(&[]).await;
    let commit = commit_message();
    let parked = enqueue(&store, "elsewhere.example", 2, &commit).await;
    let to_b = enqueue(&store, "b.example", 1, &commit).await;
    let clock = ManualClock::new(T);
    let local = RecordingLocal::default();
    let handle = fanout(&store, &[("b.example", &follower.base)], &local, &clock).spawn();
    handle.wake();
    until(&store, &handle, "only the parked row is left", |heads| {
        heads.len() == 1 && heads[0].domain.as_str() == "elsewhere.example"
    })
    .await;
    // A second look: b.example's queue is empty, so the pass that ends it
    // is the dispatcher's, which finds the parked row again.
    let next_pass = handle.passed().notified();
    handle.wake();
    next_pass.await;
    handle.stop().await;

    let received = follower.received();
    assert_eq!(received.len(), 1);
    assert_request(&received[0], "b.example", &to_b[0]);
    let left = heads(&store).await;
    assert_eq!(left[0].body, parked[0].1, "never skipped");
    assert_eq!((left[0].attempts, left[0].next_attempt_at), (0, T));
    let logs = capture_logs().contents();
    let lines: Vec<_> = logs
        .lines()
        .filter(|line| line.contains("elsewhere.example") && line.contains("parked"))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:#?}");
}

/// docs/design/peer-posture.md §6 `commit_refused_before_welcome`: a
/// peer that refuses a room's Commit with `404` and then takes its
/// Welcome is observed as *surprising*; one that refuses with `403` is
/// not.
#[tokio::test]
async fn a_commit_refused_404_then_a_welcome_taken_is_observed() {
    use mimi_mls::member::Member;
    use mimi_mls::tls_codec::Deserialize;
    use mimi_mls::{Identity, KeyPackageKind};
    use mimi_protocol::{FanoutEvent, FanoutMessage};
    use mimid_server::peer_posture::PeerPosture;

    let alice = Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let bob = Identity::generate(BOB, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let mut group = Member::create(&alice, b"refused-commit", &[], &[]).unwrap();
    let key_package = bob.key_package(KeyPackageKind::OneTime).unwrap();
    let bundle = group
        .commit(&alice, &[&key_package], &[], &[], no_components)
        .unwrap();
    let commit = MLSMessage::tls_deserialize_exact(&bundle.commit).unwrap();
    let welcome = FanoutMessage {
        timestamp: 2,
        event: FanoutEvent::Welcome {
            message: MLSMessage::tls_deserialize_exact(bundle.welcome.clone().unwrap()).unwrap(),
            ratchet_tree_option: mimi_mls::wire::RatchetTreeOption::distribution_service(),
        },
    };
    let welcome = mimi_mls::tls_codec::Serialize::tls_serialize_detached(&welcome).unwrap();

    for (refusal, observed) in [(404_u16, true), (403, false)] {
        let dir = tempfile::tempdir().unwrap();
        let (store, _hub) = hub_with_room(&dir.path().join("db")).await;
        let clock = ManualClock::new(T);
        let posture = Arc::new(
            PeerPosture::open_default(store.clone(), domain(), clock.clone())
                .await
                .unwrap(),
        );
        let follower = Follower::start(&[Reply::status(refusal), Reply::status(201)]).await;
        let (_, body) = notify_body(ROOM_ID, 1, &commit);
        store
            .enqueue_fanout(ROOM_ID, &dom("b.example"), &body, T)
            .await
            .unwrap();
        store
            .enqueue_fanout(ROOM_ID, &dom("b.example"), &welcome, T)
            .await
            .unwrap();
        let local = RecordingLocal::default();
        let mut worker = fanout(&store, &[("b.example", &follower.base)], &local, &clock)
            .with_posture(Arc::clone(&posture));
        assert_eq!(worker.deliver_due().await.unwrap(), None);
        assert_eq!(follower.received().len(), 2);
        let rows: Vec<_> = posture
            .view()
            .await
            .unwrap()
            .into_iter()
            .flat_map(|view| view.rows)
            .map(|row| (row.kind, row.class))
            .collect();
        if observed {
            assert_eq!(
                rows,
                [(
                    "commit_refused_before_welcome".to_owned(),
                    "surprising".to_owned()
                )]
            );
        } else {
            assert!(rows.is_empty(), "{refusal}: {rows:?}");
        }
    }
}

/// Bead mimid-hehk.5: draining a destination with several rooms'
/// backlogs takes, each round, the head of each room's queue in ID
/// order, as before the heads were found by a seek per room; and the
/// destinations listed are those with rows queued. Oracle: the rounds
/// worked out by hand from the order of enqueue, and `outbox_heads`
/// (a separate query over every destination) filtered to the one.
#[tokio::test]
async fn a_destinations_backlogs_drain_one_head_per_room_in_id_order() {
    const TWO: &str = "mimi://a.example/r/two";
    const THREE: &str = "mimi://a.example/r/three";
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = hub_with_room(&dir.path().join("mimid.sqlite")).await;
    for (room_id, group_id) in [(TWO, b"fanout-2"), (THREE, b"fanout-3")] {
        let group = build_group(&GroupSpec::valid_for(&hub), group_id);
        hub.create_room(room_id, ALICE, &group.group_info, &group.ratchet_tree)
            .await
            .unwrap();
    }
    // Room IDs sort one < three < two, the reverse of the order their
    // first rows are queued in, so an order by room would show.
    for (room_id, to, body) in [
        (TWO, "b.example", "b0"),
        (ROOM_ID, "b.example", "b1"),
        (THREE, "b.example", "b2"),
        (ROOM_ID, "b.example", "b3"),
        (TWO, "b.example", "b4"),
        (ROOM_ID, "c.example", "c0"),
        (ROOM_ID, "b.example", "b5"),
        (THREE, "b.example", "b6"),
    ] {
        store
            .enqueue_fanout(room_id, &dom(to), body.as_bytes(), T)
            .await
            .unwrap();
    }
    let domains = |list: Vec<Domain>| -> Vec<String> {
        list.into_iter().map(|d| d.as_str().to_owned()).collect()
    };
    assert_eq!(
        domains(store.outbox_domains().await.unwrap()),
        ["b.example", "c.example"]
    );
    let b = dom("b.example");
    let mut rounds = Vec::new();
    loop {
        let heads = store.outbox_heads_to(&b).await.unwrap();
        let all: Vec<OutboxRow> = heads_of(&store, &b).await;
        assert_eq!(
            heads.iter().map(|row| row.id).collect::<Vec<_>>(),
            all.iter().map(|row| row.id).collect::<Vec<_>>()
        );
        if heads.is_empty() {
            break;
        }
        rounds.push(
            heads
                .iter()
                .map(|row| String::from_utf8(row.body.clone()).unwrap())
                .collect::<Vec<_>>(),
        );
        let ids: Vec<u64> = heads.iter().map(|row| row.id).collect();
        store.mark_all_delivered(&ids).await.unwrap();
    }
    assert_eq!(
        rounds,
        [vec!["b0", "b1", "b2"], vec!["b3", "b4", "b6"], vec!["b5"]]
    );
    assert_eq!(
        domains(store.outbox_domains().await.unwrap()),
        ["c.example"]
    );
    let c = store.outbox_heads_to(&dom("c.example")).await.unwrap();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].body, b"c0");
    store.mark_delivered(c[0].id).await.unwrap();
    assert!(store.outbox_domains().await.unwrap().is_empty());
}

/// [`Store::outbox_heads`] for `domain` alone.
async fn heads_of(store: &Store, domain: &Domain) -> Vec<OutboxRow> {
    heads(store)
        .await
        .into_iter()
        .filter(|row| row.domain == *domain)
        .collect()
}
