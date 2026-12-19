//! Catch-up for a room this provider's own hub hosts (bead mimid-2gln;
//! decision mimid-1wgh.373).
//!
//! The follower takes a room's hub from the room URI's authority, and
//! for a room hosted here that is this provider's own domain, which is
//! not a configured peer. Its fills and probes ask that hub in process,
//! through the relay, as every other request for its own rooms does.
//!
//! One provider stack as `main.rs` builds it: hub, follower, relay and
//! fanout worker on one store. The fanout the follower misses is made
//! the way a shed or a crash makes it: the outbox row bound for this
//! provider's own domain is deleted before it is delivered, leaving the
//! hub's `room_fanout` record of it, which is what catch-up serves.
//!
//! Oracle: the bodies the test handed the hub, against what the
//! follower's log holds.

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/fanout.rs"]
mod fanout;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/providers.rs"]
mod providers;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::{ALICE, FixedClock, GroupSpec, build_group, capture_logs};
use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::FanoutMessage;
use mimid_server::fanout_sequence::Sequences;
use mimid_server::follower::Follower;
use mimid_server::hub::SystemClock;
use mimid_server::hub::fanout::{Fanout, LocalDelivery};
use mimid_server::peer::PeerClient;
use mimid_server::store::{EventKind, NewEvent, OutboxEntry, Store};
use providers::Provider;

/// Appends one accepted event of `room_id` with one outbox row, for the
/// hub's own domain, as the hub does when it accepts a message.
///
/// Through `append_event`, which writes the `room_event` and
/// `room_fanout` rows `Store::fanout_window` and `Store::fanout_since`
/// read, so the hub holds what it is later asked for.
async fn accept(provider: &Provider, room_id: &str, body: &[u8], n: u8) {
    let mut hash = [0u8; 32];
    hash[0] = n;
    provider
        .stack()
        .store
        .append_event(
            &NewEvent {
                room_id,
                epoch: 1,
                accepted_at: 1_000 + u64::from(n),
                kind: EventKind::Application,
                hash: &hash,
            },
            &[OutboxEntry {
                domain: provider.domain.as_str(),
                body,
            }],
        )
        .await
        .unwrap();
}

/// Delivers every due outbox row, in this task: for the hub's own
/// domain, into its own follower.
///
/// The stack's worker is woken only by fanout the hub itself enqueued,
/// and these rows are put in the outbox directly, so the test runs the
/// same worker over the same store when it wants a delivery.
async fn deliver(provider: &Provider) {
    Fanout::new(
        provider.stack().store.clone(),
        provider.domain.clone(),
        PeerClient::new(&provider.domain, BTreeMap::new()).unwrap(),
        Arc::clone(&provider.stack().follower),
        Arc::new(SystemClock),
    )
    .deliver_due()
    .await
    .unwrap();
}

/// Drops every undelivered outbox row, as the hub's outbox cap sheds
/// them: the follower never receives them, and the hub still holds
/// them for catch-up.
async fn lose_undelivered(provider: &Provider) {
    let db = update::connect(&provider.path).await;
    let dropped = sqlx::query("DELETE FROM outbox")
        .execute(&db)
        .await
        .unwrap()
        .rows_affected();
    db.close().await;
    assert_eq!(dropped, 1, "one row lost");
}

/// A distinct fanout body.
fn body(room_id: &str, n: u8) -> Vec<u8> {
    let commit = fanout::commit_message();
    fanout::notify_body(room_id, u64::from(n), &commit).1
}

/// The hub timestamp of a stored fanout.
fn timestamp_of(bytes: &[u8]) -> u64 {
    FanoutMessage::tls_deserialize_exact(bytes)
        .expect("a stored fanout decodes")
        .timestamp
}

/// One provider, a.example, with no peers, hosting `room_id`.
async fn hosting(dir: &std::path::Path, room_id: &str) -> Provider {
    let mut provider = Provider::bind("a.example", dir).await;
    provider.boot(&BTreeMap::new()).await;
    let group = build_group(&GroupSpec::valid_for(&provider.stack().hub), b"own-room");
    provider
        .stack()
        .hub
        .create_room(room_id, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .unwrap();
    provider
        .stack()
        .store
        .add_follower_member(
            room_id,
            &provider.domain,
            std::str::from_utf8(ALICE).unwrap(),
            0,
            0,
        )
        .await
        .unwrap();
    provider
}

/// The follower's log of `room_id`, sorted by hub timestamp.
async fn held(provider: &Provider, room_id: &str) -> Vec<Vec<u8>> {
    let mut held: Vec<Vec<u8>> = provider
        .raw_log(room_id)
        .await
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    held.sort_by_key(|bytes| timestamp_of(bytes));
    held
}

/// Every captured log line naming `room_id` and the event `name`.
fn logged(room_id: &str, name: &str) -> Vec<String> {
    capture_logs()
        .contents()
        .lines()
        .filter(|line| line.contains(room_id) && line.contains(name))
        .map(str::to_owned)
        .collect()
}

/// The regression of bead mimid-2gln: the most recent fanout of a room
/// this provider hosts never reached its own follower, and the room went
/// quiet. The probe asks the provider's own hub and recovers it.
#[tokio::test]
async fn a_probe_recovers_own_hub_fanout_the_follower_missed() {
    capture_logs();
    let room_id = "mimi://a.example/r/own-probe";
    let dir = tempfile::tempdir().unwrap();
    let provider = hosting(dir.path(), room_id).await;
    let bodies = [body(room_id, 1), body(room_id, 2)];

    accept(&provider, room_id, &bodies[0], 1).await;
    deliver(&provider).await;
    accept(&provider, room_id, &bodies[1], 2).await;
    lose_undelivered(&provider).await;
    assert_eq!(held(&provider, room_id).await, bodies[..1], "2 was lost");

    let recovered = provider.follower().probe_all().await.unwrap();

    assert_eq!(recovered, 1, "the probe found the lost fanout");
    assert_eq!(held(&provider, room_id).await, bodies, "once, in order");
    assert_eq!(
        logged(room_id, "catch_up_probe_failed"),
        Vec::<String>::new()
    );
}

/// A probe of a room this provider hosts, with nothing missed, asks and
/// finds nothing, and logs no failure.
#[tokio::test]
async fn an_own_hub_probe_with_nothing_new_finds_nothing() {
    capture_logs();
    let room_id = "mimi://a.example/r/own-quiet";
    let dir = tempfile::tempdir().unwrap();
    let provider = hosting(dir.path(), room_id).await;
    let first = body(room_id, 1);
    accept(&provider, room_id, &first, 1).await;
    deliver(&provider).await;

    assert_eq!(provider.follower().probe(room_id, 1).await.unwrap(), 0);
    assert_eq!(provider.follower().probe_all().await.unwrap(), 0);
    assert_eq!(held(&provider, room_id).await, [first]);
    assert_eq!(
        logged(room_id, "catch_up_probe_failed"),
        Vec::<String>::new()
    );
}

/// A gap in a room this provider hosts, revealed by a later delivery from
/// its own hub, is filled from that hub.
#[tokio::test]
async fn a_gap_in_own_hub_fanout_is_filled() {
    capture_logs();
    let room_id = "mimi://a.example/r/own-fill";
    let dir = tempfile::tempdir().unwrap();
    let provider = hosting(dir.path(), room_id).await;
    let bodies = [body(room_id, 1), body(room_id, 2), body(room_id, 3)];

    accept(&provider, room_id, &bodies[0], 1).await;
    deliver(&provider).await;
    accept(&provider, room_id, &bodies[1], 2).await;
    lose_undelivered(&provider).await;

    // Sequence 3 reveals the gap at 2. The follower announces the gap
    // when it records it and again when the fill it starts has finished,
    // so the second announcement for this room is the fill's outcome.
    let mut positions = provider.follower().subscribe_positions();
    accept(&provider, room_id, &bodies[2], 3).await;
    deliver(&provider).await;
    let mut announced = 0;
    while announced < 2 {
        if positions.recv().await.unwrap() == room_id {
            announced += 1;
        }
    }

    let at = provider
        .stack()
        .store
        .follower_position(room_id)
        .await
        .unwrap()
        .expect("the room is followed");
    assert_eq!((at.highest, at.gap_from), (3, None), "{at:?}");
    assert_eq!(held(&provider, room_id).await, bodies, "each once");
    assert_eq!(logged(room_id, "catch_up_failed"), Vec::<String>::new());
}

/// With no relay, an own-hub room has no route to its hub: the probe and
/// the fill ask nothing and recover nothing, as with no peers.
#[tokio::test]
async fn without_a_relay_an_own_hub_room_is_not_asked() {
    let room_id = "mimi://a.example/r/own-norelay";
    let dir = tempfile::tempdir().unwrap();
    let domain = mimid_server::config::Domain::try_from("a.example".to_owned()).unwrap();
    let store = Store::open_without_fsync(&dir.path().join("a.sqlite"), &domain)
        .await
        .unwrap();
    let follower = Arc::new(Follower::new(
        domain,
        store.clone(),
        Arc::new(FixedClock(1_000)),
    ));
    follower
        .deliver(room_id, &body(room_id, 1), Sequences::one(1))
        .await
        .unwrap();

    assert_eq!(follower.probe(room_id, 1).await.unwrap(), 0);
    assert_eq!(follower.fill_gap(room_id).await.unwrap(), 0);
    drop(follower);
    store.close().await;
}
