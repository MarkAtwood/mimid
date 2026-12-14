//! The cap on each destination's share of the fanout outbox (bead
//! mimid-1wgh.6.89; decision mimid-1wgh.360): a destination at its cap
//! has fanout shed (accepted, kept for catch-up, not queued), the
//! room's other destinations are not affected, the hub's own domain is
//! never shed, a destination drained below its cap is queued for again,
//! the counts survive deletes of every kind and a restart, concurrent
//! enqueues cannot pass the cap, and `views outbox` reports it; a
//! destination nearing its cap is warned of once per crossing (bead
//! mimid-1wgh.6.93). The cap is a share of free space among the
//! destinations with rows queued, and the message sweep drops rows a
//! retention old (bead mimid-hehk.303).
//!
//! Oracle: the `outbox` and `room_fanout` tables read with SQL of the
//! test's own, which does not go through the triggers or the counts the
//! cap is checked against; and limits small enough to count by hand.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/submit.rs"]
mod submit;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use common::*;
use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::{SubmitMessageResponse, SubmitResult};
use mimid_server::config::Domain;
use mimid_server::fanout_sequence::Sequences;
use mimid_server::hub::fanout::{Fanout, FanoutHandle, LocalDelivery};
use mimid_server::hub::{Clock, Hub};
use mimid_server::peer::PeerClient;
use mimid_server::store::{
    AppendedEvent, EventKind, FreeSpace, NewEvent, OutboxDepth, OutboxEntry, OutboxLimits, Store,
};
use mimid_telemetry::refusals::Refusal;
use submit::*;
use tower::ServiceExt;

/// The hub's acceptance stamp for the events these tests append by hand.
const T: u64 = 1_700_000_000_000;

/// Room events need distinct hashes; `n` makes one.
fn hash(n: u32) -> [u8; 32] {
    let mut hash = [0u8; 32];
    hash[..4].copy_from_slice(&n.to_be_bytes());
    hash
}

/// Appends event `n` of [`ROOM_ID`], accepted at `T + n`, with `body` for
/// each of `to`.
async fn accept(store: &Store, n: u32, to: &[&str], body: &[u8]) -> AppendedEvent {
    let outbox: Vec<_> = to
        .iter()
        .map(|domain| OutboxEntry { domain, body })
        .collect();
    store
        .append_event(
            &NewEvent {
                room_id: ROOM_ID,
                epoch: 1,
                accepted_at: T + u64::from(n),
                kind: EventKind::Application,
                hash: &hash(n),
            },
            &outbox,
        )
        .await
        .unwrap()
}

/// The destinations an event was shed for.
fn shed(appended: &AppendedEvent) -> Vec<&str> {
    appended
        .shed
        .iter()
        .map(|shed| shed.domain.as_str())
        .collect()
}

/// A store hosting [`ROOM_ID`] at `path`, enforcing `limits`.
async fn store_with_room(path: &Path, limits: OutboxLimits) -> (Store, Hub) {
    let (store, hub) = open_hub(path).await;
    let group = build_group(&GroupSpec::valid_for(&hub), b"outbox-cap");
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .unwrap();
    (store.with_outbox_limits(limits), hub)
}

/// Rows and body octets per destination, counted from `outbox` itself.
async fn queued(path: &Path) -> BTreeMap<String, (u64, u64)> {
    let db = inspect(path).await;
    let rows: Vec<(String, i64, i64)> =
        sqlx::query_as("SELECT domain, count(*), sum(length(body)) FROM outbox GROUP BY domain")
            .fetch_all(&db)
            .await
            .unwrap();
    db.close().await;
    rows.into_iter()
        .map(|(domain, rows, bytes)| {
            (
                domain,
                (u64::try_from(rows).unwrap(), u64::try_from(bytes).unwrap()),
            )
        })
        .collect()
}

/// [`Store::outbox_depths`] as (rows, octets) per destination.
fn depths(depths: &[OutboxDepth]) -> BTreeMap<String, (u64, u64)> {
    depths
        .iter()
        .filter(|depth| depth.queued_rows > 0)
        .map(|depth| {
            (
                depth.domain.clone(),
                (depth.queued_rows, depth.queued_bytes),
            )
        })
        .collect()
}

fn depth<'a>(depths: &'a [OutboxDepth], domain: &str) -> &'a OutboxDepth {
    depths
        .iter()
        .find(|depth| depth.domain == domain)
        .unwrap_or_else(|| panic!("no depth for {domain}: {depths:#?}"))
}

/// The fanout sequences kept for catch-up for `domain`.
async fn kept(store: &Store, domain: &str) -> Vec<u64> {
    store
        .fanout_since(ROOM_ID, domain, 0, 100, usize::MAX, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|(seq, _)| seq)
        .collect()
}

/// A destination at its row cap is shed and the others of the same
/// fanout are queued; the shed fanout is still kept for catch-up; after
/// a delivery takes it below its cap it is queued for again.
#[tokio::test]
async fn a_destination_at_its_cap_is_shed_alone_and_resumes_when_drained() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let limits = OutboxLimits {
        max_rows: 2,
        max_bytes: 1 << 20,
        ..OutboxLimits::default()
    };
    let (store, _hub) = store_with_room(&path, limits).await;
    let to = ["a.example", "b.example", "c.example"];

    // b.example takes two rows on its own; the room's next fanout finds
    // it full.
    for n in 1..=2 {
        assert!(shed(&accept(&store, n, &["b.example"], b"bb").await).is_empty());
    }
    let third = accept(&store, 3, &to, b"xyz").await;
    assert_eq!(shed(&third), ["b.example"], "only b.example is full");
    assert_eq!(third.shed[0].fanout_seq, 3);
    assert_eq!(
        (third.shed[0].queued_rows, third.shed[0].queued_bytes),
        (2, 4)
    );
    assert_eq!(
        queued(&path).await,
        BTreeMap::from([
            ("a.example".to_owned(), (1, 3)),
            ("b.example".to_owned(), (2, 4)),
            ("c.example".to_owned(), (1, 3)),
        ]),
        "c.example and the hub's own domain were queued for"
    );
    assert_eq!(kept(&store, "b.example").await, [1, 2, 3], "kept to fetch");

    let view = store.outbox_depths().await.unwrap();
    let b = depth(&view, "b.example");
    assert!(b.at_cap);
    assert_eq!((b.shed_rows, b.last_shed_at), (1, Some(T + 3)));
    assert_eq!(b.oldest_enqueued_at, Some(T + 1));
    assert!(!depth(&view, "c.example").at_cap);

    // One delivery to b.example: below its cap, queued for again.
    let head = store
        .outbox_heads_to(&Domain::try_from("b.example".to_owned()).unwrap())
        .await
        .unwrap();
    store.mark_delivered(head[0].id).await.unwrap();
    assert!(!depth(&store.outbox_depths().await.unwrap(), "b.example").at_cap);
    let fourth = accept(&store, 4, &to, b"four").await;
    assert!(shed(&fourth).is_empty(), "{fourth:?}");
    assert_eq!(
        queued(&path).await["b.example"],
        (2, 6),
        "row 2 and row 4: row 3 was shed and does not come back by push"
    );
    let view = store.outbox_depths().await.unwrap();
    assert_eq!(depth(&view, "b.example").oldest_enqueued_at, Some(T + 2));
    assert_eq!(depth(&view, "b.example").shed_rows, 1);
}

/// The byte cap counts body octets, and an empty queue takes a row of
/// any size, so no message is shed for its size alone.
#[tokio::test]
async fn the_byte_cap_counts_octets_and_an_empty_queue_takes_anything() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let limits = OutboxLimits {
        max_rows: 100,
        max_bytes: 100,
        ..OutboxLimits::default()
    };
    let (store, _hub) = store_with_room(&path, limits).await;

    assert!(shed(&accept(&store, 1, &["b.example"], &[1; 150]).await).is_empty());
    assert_eq!(
        shed(&accept(&store, 2, &["b.example"], &[2; 1]).await),
        ["b.example"]
    );
    let row = store
        .outbox_heads_to(&Domain::try_from("b.example".to_owned()).unwrap())
        .await
        .unwrap()[0]
        .id;
    store.drop_refused(row).await.unwrap();

    // 60 + 40 is exactly the cap; one octet more is not.
    assert!(shed(&accept(&store, 3, &["b.example"], &[3; 60]).await).is_empty());
    assert!(shed(&accept(&store, 4, &["b.example"], &[4; 40]).await).is_empty());
    assert_eq!(
        shed(&accept(&store, 5, &["b.example"], &[5; 1]).await),
        ["b.example"]
    );
    assert_eq!(queued(&path).await["b.example"], (2, 100));
    let view = store.outbox_depths().await.unwrap();
    assert!(depth(&view, "b.example").at_cap);
    assert_eq!(depth(&view, "b.example").shed_rows, 2);
}

/// The hub's own domain is delivered in process and cannot be recovered
/// by catch-up, so it is never shed and never reported at its cap.
#[tokio::test]
async fn the_hubs_own_domain_is_never_shed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let limits = OutboxLimits {
        max_rows: 1,
        max_bytes: 1,
        ..OutboxLimits::default()
    };
    let (store, _hub) = store_with_room(&path, limits).await;
    for n in 1..=3 {
        assert!(shed(&accept(&store, n, &["a.example"], b"own").await).is_empty());
    }
    assert_eq!(queued(&path).await["a.example"], (3, 9));
    let view = store.outbox_depths().await.unwrap();
    let own = depth(&view, "a.example");
    assert!(!own.at_cap);
    assert_eq!(own.shed_rows, 0);
}

/// `enqueue_fanout`, the path with no event of its own, keeps the same
/// cap: `None` for a shed row, which is still kept for catch-up.
#[tokio::test]
async fn enqueue_fanout_sheds_at_the_cap_too() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let limits = OutboxLimits {
        max_rows: 1,
        max_bytes: 1 << 20,
        ..OutboxLimits::default()
    };
    let (store, _hub) = store_with_room(&path, limits).await;
    let b = Domain::try_from("b.example".to_owned()).unwrap();
    assert!(
        store
            .enqueue_fanout(ROOM_ID, &b, b"one", T)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store.enqueue_fanout(ROOM_ID, &b, b"two", T).await.unwrap(),
        None
    );
    assert_eq!(queued(&path).await["b.example"], (1, 3));
    assert_eq!(kept(&store, "b.example").await, [1, 2]);
}

/// The counts follow every way a row leaves -- delivery, a refusal for
/// good, an operator's statement -- and read back the same after a
/// restart, matching the rows themselves.
#[tokio::test]
async fn counts_follow_every_delete_and_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let limits = OutboxLimits {
        max_rows: 4,
        max_bytes: 1 << 20,
        ..OutboxLimits::default()
    };
    let (store, hub) = store_with_room(&path, limits).await;
    for n in 1..=4 {
        accept(&store, n, &["b.example", "c.example"], &vec![0; n as usize]).await;
    }
    assert_eq!(
        shed(&accept(&store, 5, &["b.example", "c.example"], b"x").await),
        ["b.example", "c.example"]
    );
    let b = Domain::try_from("b.example".to_owned()).unwrap();
    let c = Domain::try_from("c.example".to_owned()).unwrap();
    store
        .mark_delivered(store.outbox_heads_to(&b).await.unwrap()[0].id)
        .await
        .unwrap();
    store
        .drop_refused(store.outbox_heads_to(&c).await.unwrap()[0].id)
        .await
        .unwrap();
    // What `mimid admin danger sql` runs. Its count is SQLite's
    // total_changes, which includes the trigger's update of the count,
    // so it is not asserted here; the oracle below is.
    store
        .run_statement("DELETE FROM outbox WHERE domain = 'c.example' AND length(body) = 2")
        .await
        .unwrap();
    let expected = BTreeMap::from([
        ("b.example".to_owned(), (3, 2 + 3 + 4)),
        ("c.example".to_owned(), (2, 3 + 4)),
    ]);
    assert_eq!(queued(&path).await, expected, "the oracle");
    assert_eq!(depths(&store.outbox_depths().await.unwrap()), expected);

    close_hub(store, hub).await;
    let store = Store::open_without_fsync(&path, &domain())
        .await
        .unwrap()
        .with_outbox_limits(limits);
    let view = store.outbox_depths().await.unwrap();
    assert_eq!(depths(&view), expected, "the same after a restart");
    assert_eq!(depth(&view, "b.example").shed_rows, 1);
    assert_eq!(depth(&view, "c.example").shed_rows, 1);
    // And the cap holds against the counts read back: b.example has room
    // for one more, then is full again.
    assert!(shed(&accept(&store, 6, &["b.example"], b"six").await).is_empty());
    assert_eq!(
        shed(&accept(&store, 7, &["b.example"], b"seven").await),
        ["b.example"]
    );
    store.close().await;
}

/// Many enqueues at once cannot pass the cap: the check and the insert
/// are one transaction on the store's one writer.
#[tokio::test]
async fn concurrent_enqueues_never_pass_the_cap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let limits = OutboxLimits {
        max_rows: 5,
        max_bytes: 1 << 20,
        ..OutboxLimits::default()
    };
    let (store, _hub) = store_with_room(&path, limits).await;
    let mut tasks = tokio::task::JoinSet::new();
    for n in 1..=40 {
        let store = store.clone();
        tasks.spawn(async move { accept(&store, n, &["b.example"], b"race").await });
    }
    let mut shed_count = 0;
    while let Some(appended) = tasks.join_next().await {
        shed_count += appended.unwrap().shed.len();
    }
    assert_eq!(shed_count, 35);
    assert_eq!(queued(&path).await["b.example"], (5, 20));
    assert_eq!(kept(&store, "b.example").await.len(), 40);
}

fn decode(response: &[u8]) -> SubmitResult {
    SubmitMessageResponse::tls_deserialize_exact(response)
        .unwrap()
        .result
}

async fn outbox_view(app: &axum::Router) -> serde_json::Value {
    let response = app
        .clone()
        .oneshot(
            Request::get("/local/v1/views/outbox")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

/// Through the hub: a message whose fanout is shed for a full
/// destination is still accepted, the shed is logged naming the
/// destination, and `views outbox` shows the destination at its cap,
/// with its oldest row's age by the hub's clock.
///
/// The only test in this binary that goes through the hub, and so the
/// only one to log `fanout_outbox_full`, whose line is rate limited
/// process-wide (mimid-telemetry's `refusals`).
#[tokio::test]
async fn the_hub_accepts_logs_the_shed_and_the_admin_view_shows_it() {
    let logs = capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let limits = OutboxLimits {
        max_rows: 1,
        max_bytes: 1 << 20,
        ..OutboxLimits::default()
    };
    let store = Store::open_without_fsync(&path, &domain())
        .await
        .unwrap()
        .with_outbox_limits(limits);
    let hub = Arc::new(
        Hub::open(
            store.clone(),
            domain(),
            Arc::new(SteppingClock::new(1_800_000_000_000)),
        )
        .await
        .unwrap(),
    );
    let mut alice = create_room(&hub, ROOM_ID, b"group-outbox-cap").await;
    let app = mimid_server::local::router(Arc::clone(&hub), store.clone(), None);
    let from = Domain::try_from("a.example".to_owned()).unwrap();

    let mut accepted = Vec::new();
    for n in 0..2u8 {
        let (message, _) = alice.franked(&[n], &[n; 16]);
        let response = hub
            .submit_message(ROOM_ID, &from, &submit_request(&message, ALICE))
            .await
            .unwrap();
        let SubmitResult::Accepted {
            accepted_timestamp, ..
        } = decode(&response)
        else {
            panic!("message {n} not accepted");
        };
        accepted.push(accepted_timestamp);
    }
    // a.example is the hub's own domain and bob's provider b.example is
    // full after the first.
    let rows: Vec<(String, u64)> = queued(&path)
        .await
        .into_iter()
        .map(|(domain, (rows, _))| (domain, rows))
        .collect();
    assert_eq!(
        rows,
        [("a.example".to_owned(), 2), ("b.example".to_owned(), 1)]
    );
    assert_eq!(kept(&store, "b.example").await, [1, 2]);

    let lines: Vec<_> = logs
        .contents()
        .lines()
        .filter(|line| line.contains("is at its outbox cap"))
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert!(lines[0].contains(" WARN "), "{}", lines[0]);
    assert!(lines[0].contains("domain=b.example"), "{}", lines[0]);
    assert!(lines[0].contains("fanout_seq=2"), "{}", lines[0]);
    assert!(lines[0].contains(ROOM_ID), "{}", lines[0]);

    let view = outbox_view(&app).await;
    let now = view["now"].as_u64().unwrap();
    assert_eq!(view["limits"]["maxRows"], 1);
    assert_eq!(view["limits"]["maxBytes"], 1 << 20);
    let destinations = view["destinations"].as_array().unwrap();
    assert_eq!(destinations.len(), 2, "{view:#}");
    let (own, b) = (&destinations[0], &destinations[1]);
    assert_eq!(own["domain"], "a.example");
    assert_eq!(own["own"], true);
    assert_eq!(own["queuedRows"], 2);
    assert_eq!(own["atCap"], false, "the own domain is never at its cap");
    assert_eq!(b["domain"], "b.example");
    assert_eq!(b["own"], false);
    assert_eq!(b["queuedRows"], 1);
    assert_eq!(b["atCap"], true);
    assert_eq!(b["shedRows"], 1);
    assert_eq!(b["lastShedAt"], accepted[1]);
    assert_eq!(b["oldestEnqueuedAt"], accepted[0]);
    assert_eq!(b["oldestAgeMs"], now - accepted[0]);

    // b.example takes its row: the view says it is no longer at its cap,
    // and the next message is queued for it.
    let b_domain = Domain::try_from("b.example".to_owned()).unwrap();
    store
        .mark_delivered(store.outbox_heads_to(&b_domain).await.unwrap()[0].id)
        .await
        .unwrap();
    let view = outbox_view(&app).await;
    let b = &view["destinations"][1];
    assert_eq!((&b["queuedRows"], &b["atCap"]), (&0.into(), &false.into()));
    assert_eq!(b["oldestEnqueuedAt"], serde_json::Value::Null);
    assert_eq!(b["shedRows"], 1, "the shed is remembered");
    let (message, _) = alice.franked(b"third", &[3; 16]);
    hub.submit_message(ROOM_ID, &from, &submit_request(&message, ALICE))
        .await
        .unwrap();
    assert_eq!(queued(&path).await["b.example"].0, 1);
}

/// A `LocalDelivery` that takes everything; the near-full test enqueues
/// nothing for the hub's own domain.
struct Accepting;

impl LocalDelivery for Accepting {
    type Error = Infallible;

    async fn deliver(&self, _: &str, _: &[u8], _: Sequences) -> Result<(), Infallible> {
        Ok(())
    }
}

/// A clock standing still at `T + 1_000`.
struct Still;

impl Clock for Still {
    fn now_ms(&self) -> u64 {
        T + 1_000
    }
}

/// Makes the fanout dispatcher look at the outbox, and returns once a
/// look that began after this call has ended.
///
/// A look already under way when the wake is given may report the first
/// pass; the second pass reported ended after that one was heard, so it
/// is a later look, which began after the wake. With no peers and
/// nothing for the hub's own domain there are no workers, so every pass
/// reported is the dispatcher's.
async fn look(handle: &FanoutHandle) {
    for _ in 0..2 {
        let passed = handle.passed().notified();
        handle.wake();
        passed.await;
    }
}

/// The rows queued for `domain`, by the store's counts.
async fn queued_rows(store: &Store, domain: &str) -> u64 {
    store
        .outbox_depths()
        .await
        .unwrap()
        .iter()
        .find(|depth| depth.domain == domain)
        .map_or(0, |depth| depth.queued_rows)
}

/// Brings `to`'s queue to `rows` rows of 100 octets, enqueuing or
/// delivering its head one row at a time, then has the dispatcher look
/// and checks that `warned` near-full warnings have been counted since
/// `before`.
async fn step(store: &Store, handle: &FanoutHandle, before: u64, rows: u64, warned: u64) {
    let to = Domain::try_from("parked.example".to_owned()).unwrap();
    loop {
        let queued = queued_rows(store, to.as_str()).await;
        if queued == rows {
            break;
        }
        if queued < rows {
            store
                .enqueue_fanout(ROOM_ID, &to, &[0; 100], T)
                .await
                .unwrap()
                .expect("under the cap");
        } else {
            let head = store.outbox_heads_to(&to).await.unwrap()[0].id;
            store.mark_delivered(head).await.unwrap();
        }
    }
    look(handle).await;
    assert_eq!(
        Refusal::FanoutOutboxNearFull.total() - before,
        warned,
        "at {rows} rows"
    );
}

/// Bead mimid-1wgh.6.93, through the spawned dispatcher: a destination
/// crossing 80% of its row cap is warned of once, as WARN
/// `fanout_outbox_near_full` naming it with its depth and its oldest
/// row's age; staying above, or falling back only to 70%, does not warn
/// again; falling under 70% and crossing again does, counted in
/// `mimid.refusals` though its line falls in the first one's rate-limit
/// window. `views outbox` shows `nearFull`.
///
/// Oracle: rows counted by hand against a cap of 10, and the event's
/// count ([`Refusal::total`]) after each look. The only test in this
/// binary that runs the dispatcher, and so the only one to count or log
/// `fanout_outbox_near_full`, whose window and count are process-wide.
#[tokio::test]
async fn a_destination_nearing_its_cap_is_warned_of_once_per_crossing() {
    let logs = capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let limits = OutboxLimits {
        max_rows: 10,
        max_bytes: 1 << 20,
        ..OutboxLimits::default()
    };
    let (store, hub) = store_with_room(&dir.path().join("mimid.sqlite"), limits).await;
    let app = mimid_server::local::router(Arc::new(hub), store.clone(), None);
    // parked.example is not a configured peer, so its queue is parked:
    // nothing drains it but this test.
    let handle = Fanout::new(
        store.clone(),
        domain(),
        PeerClient::new(&domain(), BTreeMap::new()).unwrap(),
        Accepting,
        Arc::new(Still),
    )
    .spawn();
    let before = Refusal::FanoutOutboxNearFull.total();

    step(&store, &handle, before, 7, 0).await; // 70%: below the threshold
    step(&store, &handle, before, 8, 1).await; // 80%: crosses it
    let view = outbox_view(&app).await;
    assert_eq!(view["limits"]["warnPercent"], 80);
    let parked = &view["destinations"][0];
    assert_eq!(parked["domain"], "parked.example");
    assert_eq!(parked["nearFull"], true);
    assert_eq!(parked["atCap"], false);
    step(&store, &handle, before, 9, 1).await; // staying above
    step(&store, &handle, before, 7, 1).await; // 70%: not re-armed
    step(&store, &handle, before, 8, 1).await; // so no flap
    step(&store, &handle, before, 6, 1).await; // 60%: re-armed
    assert_eq!(
        outbox_view(&app).await["destinations"][0]["nearFull"],
        false
    );
    step(&store, &handle, before, 8, 2).await; // crosses again

    let lines: Vec<_> = logs
        .contents()
        .lines()
        .filter(|line| line.contains("nearing its outbox cap"))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "the second crossing is in the first one's window: {lines:#?}"
    );
    let line = &lines[0];
    assert!(line.contains(" WARN "), "{line}");
    for field in [
        "domain=parked.example",
        "queued_rows=8",
        "queued_bytes=800",
        "oldest_age_ms=1000",
        "max_rows=10",
        "warn_percent=80",
    ] {
        assert!(line.contains(field), "{field}: {line}");
    }
    handle.stop().await;
}

/// Bead mimid-hehk.303, decision mimid-1wgh.6.19 as amended 2026-12-12:
/// the message sweep drops outbox rows enqueued a retention or longer
/// ago, so a peer that never returns does not pin its queue for good;
/// a destination's rows within the window stay, whatever its other
/// rows' age. Its events, and the fanout catch-up would serve, expire
/// in the same sweep.
///
/// Oracle: the `outbox` table counted with the test's own SQL, and the
/// enqueue times of [`accept`] (`T + n`) against a cutoff worked by hand.
#[tokio::test]
async fn the_message_sweep_drops_rows_older_than_the_retention() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let (store, _hub) = store_with_room(&path, OutboxLimits::default()).await;
    accept(&store, 1, &["dead.example", "live.example"], b"one").await;
    accept(&store, 2, &["dead.example"], b"two").await;
    accept(&store, 1_000, &["live.example"], b"new").await;

    // At T + 500 + the window, rows enqueued at T + 500 or before are a
    // window old: T + 1 and T + 2 go, T + 1000 stays.
    let window = std::time::Duration::from_secs(3600);
    let now = T + 500 + 3_600_000;
    let swept = mimid_server::retention::MessageSweeper::new(
        store.clone(),
        Arc::new(FixedClock(now)),
        window,
    )
    .sweep()
    .await
    .unwrap();
    assert_eq!(swept.outbox, 3, "{swept:?}");
    assert_eq!(
        queued(&path).await,
        BTreeMap::from([("live.example".to_owned(), (1, 3))]),
        "live.example's newer row stays"
    );
    assert_eq!(
        depths(&store.outbox_depths().await.unwrap()),
        BTreeMap::from([("live.example".to_owned(), (1, 3))]),
        "the counts follow the deletes"
    );
    assert!(kept(&store, "dead.example").await.is_empty());
}

/// Bead mimid-hehk.303: with no fixed ceiling, a destination's cap is
/// the free space divided among the destinations other than the hub's
/// own with rows queued: that many body octets, and that many over
/// `OUTBOX_ROW_OVERHEAD` (512) rows. It rises when another destination's
/// queue drains, falls as the disk fills, is 0 when the free space
/// cannot be read, and a lower fixed ceiling wins.
///
/// Oracle: free-space figures the test injects, and the shares worked
/// out by hand from them.
#[tokio::test]
async fn the_cap_is_a_share_of_free_space_among_queued_destinations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let (store, _hub) = store_with_room(&path, OutboxLimits::default()).await;
    let free = Arc::new(AtomicU64::new(20_480));
    let store = store.with_free_space(FreeSpace::new({
        let free = Arc::clone(&free);
        move || Ok(free.load(Ordering::Relaxed))
    }));
    let body = [0u8; 2_000];
    let limits = |rows, bytes| OutboxLimits {
        max_rows: rows,
        max_bytes: bytes,
        ..OutboxLimits::default()
    };

    // 20 480 free between b and c: 10 240 octets each, and 20 rows.
    assert!(shed(&accept(&store, 1, &["b.example", "c.example"], &body).await).is_empty());
    assert_eq!(store.outbox_limits().await.unwrap(), limits(20, 10_240));
    for n in 2..=5 {
        assert!(shed(&accept(&store, n, &["b.example"], &body).await).is_empty());
    }
    // b holds 10 000; 2 000 more would pass 10 240.
    assert_eq!(
        shed(&accept(&store, 6, &["b.example"], &body).await),
        ["b.example"]
    );
    assert!(depth(&store.outbox_depths().await.unwrap(), "b.example").near_full);

    // c drained, b has the whole 20 480.
    let c = store
        .outbox_heads_to(&Domain::try_from("c.example".to_owned()).unwrap())
        .await
        .unwrap()[0]
        .id;
    store.mark_delivered(c).await.unwrap();
    assert_eq!(store.outbox_limits().await.unwrap(), limits(40, 20_480));
    assert!(shed(&accept(&store, 7, &["b.example"], &body).await).is_empty());

    // The disk fills to 4 096 free: 8 rows, and b's 12 000 is past it.
    free.store(4_096, Ordering::Relaxed);
    assert_eq!(store.outbox_limits().await.unwrap(), limits(8, 4_096));
    assert_eq!(
        shed(&accept(&store, 8, &["b.example"], &[8; 1]).await),
        ["b.example"]
    );
    assert!(depth(&store.outbox_depths().await.unwrap(), "b.example").at_cap);

    // A fixed ceiling under the share wins.
    free.store(1 << 40, Ordering::Relaxed);
    let ceiling = store.clone().with_outbox_limits(limits(3, 1 << 20));
    assert_eq!(ceiling.outbox_limits().await.unwrap(), limits(3, 1 << 20));

    // Free space that cannot be read sheds: fail closed.
    let unknown = store.with_free_space(FreeSpace::new(|| Err(std::io::Error::other("statvfs"))));
    assert_eq!(
        shed(&accept(&unknown, 9, &["b.example"], &[9; 1]).await),
        ["b.example"]
    );
    assert_eq!(queued(&path).await["b.example"], (6, 12_000));
}
