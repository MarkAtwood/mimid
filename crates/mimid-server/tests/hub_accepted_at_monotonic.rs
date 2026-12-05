//! A room's `accepted_at` does not go back when the hub's wall clock does
//! and is never repeated within a room (bug mimid-7n7n.35; decision
//! mimid-1wgh.244 B; bead mimid-7n7n.37).
//!
//! mimi-content-10 §3.4 gives clients the hub's accepted timestamp "for
//! fine grain sorting of messages into a consistent order", and the self
//! room orders state by (accepted_at, MessageId) (docs/design/self-room.md
//! §5.1). The tests step a manual clock backwards between two events, or
//! hold it still, and check that the later event still carries the later
//! timestamp, on every path that stamps one: submitMessage, a Commit and a
//! proposal bundle.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/submit.rs"]
mod submit;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::*;
use mimi_mls::member::AppDataUpdate;
use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::component_id::ROOM_METADATA;
use mimi_protocol::{FanoutMessage, SubmitMessageResponse, SubmitResult, UpdateResult};
use mimid_server::config::Domain;
use mimid_server::hub::{Clock, Hub};
use mimid_server::store::Store;
use sqlx::SqlitePool;

/// Where the clock starts: an ordinary 2027 time.
const T: u64 = 1_800_000_000_000;
/// How far the clock steps back: one minute, as an NTP step might.
const STEP_BACK: u64 = 60_000;
/// protocol-07 §7.6 RoomMetaData with all six fields empty (room_uri,
/// room_name, room_descriptions, room_avatar, room_subject, room_mood),
/// each a zero length of one byte.
const EMPTY_ROOM_METADATA: [u8; 6] = [0x00; 6];
/// A second room on the same hub.
const OTHER_ROOM: &str = "mimi://a.example/r/two";

/// A clock the test sets.
struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(now_ms)))
    }

    fn set(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

async fn open(path: &Path, clock: Arc<ManualClock>) -> (Store, Hub) {
    let store = Store::open_without_fsync(path, &domain()).await.unwrap();
    let hub = Hub::open(store.clone(), domain(), clock).await.unwrap();
    (store, hub)
}

fn from(domain: &str) -> Domain {
    Domain::try_from(domain.to_owned()).unwrap()
}

/// alice sends `text` to `room_id`; returns its accepted timestamp.
async fn send(hub: &Hub, room_id: &str, alice: &mut submit::Sender, text: &[u8]) -> u64 {
    let (message, _) = alice.franked(text, &[7; 16]);
    let request = submit::submit_request(&message, ALICE);
    let response = hub
        .submit_message(room_id, &from(DOMAIN), &request)
        .await
        .unwrap();
    match SubmitMessageResponse::tls_deserialize_exact(&response)
        .unwrap()
        .result
    {
        SubmitResult::Accepted {
            accepted_timestamp, ..
        } => accepted_timestamp,
        other => panic!("not accepted: {other:?}"),
    }
}

/// The `accepted_at` the hub logged for `room_id`, in log order.
async fn logged(db: &SqlitePool, room_id: &str) -> Vec<u64> {
    sqlx::query_scalar::<_, i64>(
        "SELECT accepted_at FROM room_event WHERE room_id = ? ORDER BY seq",
    )
    .bind(room_id)
    .fetch_all(db)
    .await
    .unwrap()
    .into_iter()
    .map(|at| u64::try_from(at).unwrap())
    .collect()
}

/// The FanoutMessage `timestamp`s enqueued for `room_id`, in order.
async fn fanned_out(db: &SqlitePool, room_id: &str) -> Vec<u64> {
    sqlx::query_scalar::<_, Vec<u8>>("SELECT body FROM outbox WHERE room_id = ? ORDER BY id")
        .bind(room_id)
        .fetch_all(db)
        .await
        .unwrap()
        .iter()
        .map(|body| {
            FanoutMessage::tls_deserialize_exact(body)
                .unwrap()
                .timestamp
        })
        .collect()
}

fn success(bytes: &[u8]) -> u64 {
    match update::response(bytes) {
        (UpdateResult::Success { accepted_timestamp }, _) => accepted_timestamp,
        other => panic!("not accepted: {other:?}"),
    }
}

/// The regression test for bug mimid-7n7n.35: the clock steps back a
/// minute between two messages in one room, and the second message is
/// still dated after the first, in the response, the log and the fanout.
#[tokio::test]
async fn a_clock_step_back_does_not_date_a_later_message_earlier() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let clock = ManualClock::new(T);
    let (store, hub) = open(&path, clock.clone()).await;
    let mut alice = submit::create_room(&hub, ROOM_ID, b"group-one").await;

    let first = send(&hub, ROOM_ID, &mut alice, b"before the step").await;
    assert_eq!(first, T, "an undisturbed clock is used as it reads");
    clock.set(T - STEP_BACK);
    let second = send(&hub, ROOM_ID, &mut alice, b"after the step").await;
    assert!(second >= first, "{second} is before {first}");
    // Decision mimid-1wgh.244: one millisecond on, not the same stamp, so
    // the stamps still order the two.
    assert_eq!(second, first + 1);
    let third = send(&hub, ROOM_ID, &mut alice, b"still behind").await;
    assert_eq!(third, second + 1, "held at no one stamp while behind");

    let db = submit::inspect(&path).await;
    assert_eq!(logged(&db, ROOM_ID).await, [first, second, third]);
    let fanouts = fanned_out(&db, ROOM_ID).await;
    assert!(!fanouts.is_empty());
    assert!(
        fanouts.windows(2).all(|pair| pair[0] <= pair[1]),
        "{fanouts:?}"
    );
    assert_eq!(fanouts.last(), Some(&third));

    // Once the clock is past the room's last stamp it is used again.
    clock.set(T + 5_000);
    assert_eq!(
        send(&hub, ROOM_ID, &mut alice, b"caught up").await,
        T + 5_000
    );
    db.close().await;
    close_hub(store, hub).await;
}

/// The room's last stamp is read back from the store when the hub starts,
/// so a restart onto a clock that stepped back does not lose it.
#[tokio::test]
async fn the_last_stamp_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let clock = ManualClock::new(T);
    let (store, hub) = open(&path, clock.clone()).await;
    let mut alice = submit::create_room(&hub, ROOM_ID, b"group-one").await;
    let first = send(&hub, ROOM_ID, &mut alice, b"before the restart").await;
    assert_eq!(first, T);
    close_hub(store, hub).await;

    let clock = ManualClock::new(T - STEP_BACK);
    let (store, hub) = open(&path, clock).await;
    let second = send(&hub, ROOM_ID, &mut alice, b"after the restart").await;
    assert_eq!(second, first + 1);
    close_hub(store, hub).await;
}

/// The floor is per room: a room whose last stamp is ahead of the clock
/// does not hold back another room's.
#[tokio::test]
async fn rooms_are_stamped_independently() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let clock = ManualClock::new(T);
    let (store, hub) = open(&path, clock.clone()).await;
    let mut one = submit::create_room(&hub, ROOM_ID, b"group-one").await;
    let mut two = submit::create_room(&hub, OTHER_ROOM, b"group-two").await;

    assert_eq!(send(&hub, ROOM_ID, &mut one, b"one, before").await, T);
    clock.set(T - STEP_BACK);
    assert_eq!(
        send(&hub, OTHER_ROOM, &mut two, b"two, after").await,
        T - STEP_BACK,
        "room two has no stamp ahead of the clock"
    );
    assert_eq!(send(&hub, ROOM_ID, &mut one, b"one, after").await, T + 1);
    // A clock that reads the room's last stamp again still moves the
    // room on by one millisecond (decision mimid-1wgh.244 B).
    assert_eq!(
        send(&hub, OTHER_ROOM, &mut two, b"two, again").await,
        T - STEP_BACK + 1
    );
    close_hub(store, hub).await;
}

/// A Commit and a proposal bundle are stamped by the same rule as an
/// application message, and share the room's floor with it.
#[tokio::test]
async fn commits_and_proposals_share_the_room_floor() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let clock = ManualClock::new(T);
    let (store, hub) = open(&path, clock.clone()).await;
    let mut room = update::member_room(&hub, ROOM_ID, b"group-update").await;

    // alice commits nothing: a Commit at T.
    let bundle = room
        .alice_group
        .commit(&room.alice, &[], &[], &[], no_components)
        .unwrap();
    room.alice_group.merge_pending_commit(&room.alice).unwrap();
    let tree = room.alice_group.ratchet_tree().unwrap();
    let request = update::commit_request(&bundle.commit, None, &bundle.group_info, &tree);
    let commit = success(&hub.update(ROOM_ID, &from(DOMAIN), &request).await.unwrap());
    assert_eq!(commit, T);

    // The clock steps back; alice proposes new room metadata.
    clock.set(T - STEP_BACK);
    let rename = |name: &[u8]| AppDataUpdate::Update {
        component_id: ROOM_METADATA,
        update: name.to_vec(),
    };
    let first = room
        .alice_group
        .propose_app_data_update(&room.alice, &rename(&EMPTY_ROOM_METADATA))
        .unwrap();
    let request = update::proposal_request(&first, &[]);
    let proposals = success(&hub.update(ROOM_ID, &from(DOMAIN), &request).await.unwrap());
    assert_eq!(proposals, commit + 1);

    let db = submit::inspect(&path).await;
    assert_eq!(logged(&db, ROOM_ID).await, [commit, proposals]);
    db.close().await;
    close_hub(store, hub).await;
}

/// The regression test for bead mimid-7n7n.37: two events in one room in
/// the same millisecond get distinct stamps, the later one after the
/// earlier, in the response and the log (decision mimid-1wgh.244 B: a
/// room's stamps are unique). Oracle: the clock never moves, so any
/// difference comes from the hub.
#[tokio::test]
async fn two_events_in_one_millisecond_get_distinct_increasing_stamps() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let clock = ManualClock::new(T);
    let (store, hub) = open(&path, clock).await;
    let mut alice = submit::create_room(&hub, ROOM_ID, b"group-one").await;

    let first = send(&hub, ROOM_ID, &mut alice, b"first").await;
    let second = send(&hub, ROOM_ID, &mut alice, b"second, same ms").await;
    assert_eq!(first, T);
    assert_eq!(second, T + 1, "a room's stamps are unique");

    let db = submit::inspect(&path).await;
    assert_eq!(logged(&db, ROOM_ID).await, [first, second]);
    db.close().await;
    close_hub(store, hub).await;
}
