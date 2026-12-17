//! `mimid admin close-room` (bead mimid-2pwx; decision mimid-1wgh.374,
//! INVENTED, NOT FROM SPEC): an operator closes an abandoned room, one
//! whose pending proposals remove every member. The oracle for "closed"
//! is the hub's own answer for a room it never hosted: each endpoint is
//! asked the same request for both and must answer the same.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/fanout.rs"]
mod common_fanout;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use common::*;
use common_fanout::RecordingLocal;
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_protocol::{CatchUpRequest, CatchUpResponse};
use mimi_room_policy::{Capability, Role, RoleData};
use mimid_server::config::Domain;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Hub, HubError};
use mimid_server::peer::PeerClient;
use mimid_server::store::{
    AcceptedKind, FanoutKind, MetadataUpdate, NewFanout, RoomSnapshot, Store,
};
use tower::ServiceExt;
use update::*;

/// The room made abandoned.
const ABANDONED: &str = "mimi://a.example/r/abandoned";
/// A room this hub never hosted, for the answer to compare with.
const NEVER: &str = "mimi://a.example/r/never";

fn from(domain: &str) -> Domain {
    Domain::try_from(domain.to_owned()).unwrap()
}

/// A room listing alice and bob, whose member role may remove its own
/// client, as mimid's own rooms grant it, hosted as `room_id`.
async fn hosted(hub: &Hub, room_id: &str, group_id: &[u8]) -> MemberRoom {
    let mut roles = RoleData::tls_deserialize_exact(roles_list()).unwrap();
    let member: &mut Role = roles
        .roles
        .iter_mut()
        .find(|role| role.role_index == ROLE_MEMBER)
        .unwrap();
    member
        .role_capabilities
        .push(Capability::CAN_REMOVE_OWN_CLIENT);
    let (room, group_info, tree) = member_group_with(
        hub,
        group_id,
        &members_list(&[ALICE, BOB]),
        roles.tls_serialize_detached().unwrap(),
        base_room_policy(),
    );
    hub.create_room(room_id, ALICE, &group_info, &tree)
        .await
        .unwrap();
    room
}

/// [`hosted`], then bob and alice each propose their own removal, which
/// leaves no member to commit: the room is abandoned. Returns alice's
/// proposal request, for asking again.
async fn abandoned(hub: &Hub, room_id: &str) -> Vec<u8> {
    let mut room = hosted(hub, room_id, b"group-abandoned").await;
    let bobs = room.bob_group.propose_self_remove(&room.bob).unwrap();
    let alices = room.alice_group.propose_self_remove(&room.alice).unwrap();
    for (request, domain) in [
        (proposal_request(&bobs, &[]), "b.example"),
        (proposal_request(&alices, &[]), "a.example"),
    ] {
        let answer = hub.update(room_id, &from(domain), &request).await.unwrap();
        assert!(
            matches!(
                response(&answer).0,
                mimi_protocol::UpdateResult::Success { .. }
            ),
            "{:?}",
            response(&answer)
        );
    }
    proposal_request(&alices, &[])
}

/// What the store holds of the room, so a refusal can be shown to have
/// changed nothing.
async fn rows(store: &Store, room_id: &str) -> (Option<Option<u64>>, String) {
    let view = store.room_view(room_id).await.unwrap();
    (
        store.room_closed_at(room_id).await.unwrap(),
        format!("{view:?}"),
    )
}

/// The rows each room table holds for `room_id`, and its tombstone.
async fn room_row_counts(db: &sqlx::SqlitePool, room_id: &str) -> Vec<(&'static str, i64)> {
    let mut counts = Vec::new();
    for table in [
        "room",
        "room_event",
        "pending_proposal",
        "outbox",
        "room_fanout",
        "accepted_request",
        "follower_room",
        "follower_event",
        "follower_member",
        "follower_chat",
        "room_tombstone",
    ] {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE room_id = ?"
        )))
        .bind(room_id)
        .fetch_one(db)
        .await
        .unwrap();
        counts.push((table, count));
    }
    counts
}

/// The `chat_private_metadata` rows of the Chat `chat_id`.
async fn metadata_rows(db: &sqlx::SqlitePool, chat_id: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM chat_private_metadata WHERE chat_id = ?")
        .bind(chat_id)
        .fetch_one(db)
        .await
        .unwrap()
}

/// `welcome_ref` rows whose event is gone: a foreign key would refuse
/// them, and the idle close must leave none behind.
async fn orphan_welcome_refs(db: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM welcome_ref w LEFT JOIN follower_event e ON e.seq = w.event_seq WHERE e.seq IS NULL",
    )
    .fetch_one(db)
    .await
    .unwrap()
}

/// The outbox rows queued for this provider's own domain.
async fn own_queued(store: &Store) -> u64 {
    store
        .outbox_depths()
        .await
        .unwrap()
        .iter()
        .find(|depth| depth.domain == DOMAIN)
        .map_or(0, |depth| depth.queued_rows)
}

/// A room with a member left who could commit is refused, and nothing
/// changes: not its rows, not what the hub serves.
#[tokio::test]
async fn closing_a_room_with_a_member_left_is_refused_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let mut room = hosted(&hub, ROOM_ID, b"group-live").await;
    // bob leaves; alice is still there to commit.
    let bobs = room.bob_group.propose_self_remove(&room.bob).unwrap();
    hub.update(ROOM_ID, &from("b.example"), &proposal_request(&bobs, &[]))
        .await
        .unwrap();
    let before = rows(&store, ROOM_ID).await;
    let state = hub.public_state(ROOM_ID).await.unwrap();

    let refused = hub.close_room(ROOM_ID).await.unwrap_err();
    assert!(matches!(refused, HubError::NotAbandoned), "{refused:?}");

    assert_eq!(rows(&store, ROOM_ID).await, before);
    assert_eq!(before.0, Some(None), "still hosted");
    let after = hub.public_state(ROOM_ID).await.unwrap();
    assert_eq!(after.epoch, state.epoch);
    assert_eq!(after.ratchet_tree, state.ratchet_tree);
    let summary = hub.room_summaries(Some(ROOM_ID)).await.unwrap();
    assert_eq!(summary.len(), 1);
    assert_eq!(summary[0].closed_at, None);
    close_hub(store, hub).await;
}

/// Once closed, each protocol endpoint answers a request for the room
/// exactly as it answers the same request for a room never hosted here,
/// and nothing new is enqueued for it.
#[tokio::test]
async fn a_closed_room_is_answered_as_a_room_not_hosted_here() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let again = abandoned(&hub, ABANDONED).await;
    let queued = store.outbox_depths().await.unwrap();

    let closed_at = hub.close_room(ABANDONED).await.unwrap();
    assert_eq!(closed_at, 1_700_000_000_000, "the hub's clock");

    let b = from("b.example");
    let a = from("a.example");
    for room_id in [ABANDONED, NEVER] {
        let error = hub.update(room_id, &a, &again).await.unwrap_err();
        assert!(
            matches!(error, HubError::NoSuchRoom),
            "update {room_id}: {error:?}"
        );
        let error = hub.submit_message(room_id, &a, &[0]).await.unwrap_err();
        assert!(
            matches!(error, HubError::NoSuchRoom),
            "submit {room_id}: {error:?}"
        );
        let error = hub.group_info(room_id, &b, &[0]).await.unwrap_err();
        assert!(
            matches!(error, HubError::NoSuchRoom),
            "groupInfo {room_id}: {error:?}"
        );
        let error = hub.report_abuse(room_id, &b, &[0]).await.unwrap_err();
        assert!(
            matches!(error, HubError::NoSuchRoom),
            "reportAbuse {room_id}: {error:?}"
        );
        let error = hub.public_state(room_id).await.unwrap_err();
        assert!(
            matches!(error, HubError::NoSuchRoom),
            "state {room_id}: {error:?}"
        );
        let ask = key_packages::Ask {
            requesting_user: std::str::from_utf8(BOB).unwrap(),
            credential_identity: std::str::from_utf8(BOB).unwrap(),
            target_user: "mimi://c.example/u/cathy",
            room_id,
            required_capabilities: &[0x00, 0x00, 0x00],
        };
        let error = hub
            .key_material(ask.target_user, &b, &key_packages::request(&ask))
            .await
            .unwrap_err();
        assert!(
            matches!(error, HubError::NoSuchRoom),
            "keyMaterial {room_id}: {error:?}"
        );
    }
    // catchUp answers in its body (bead mimid-1wgh.37.104.14): the same
    // body for both.
    let ask = CatchUpRequest { from: 0, limit: 10 }.to_body().unwrap();
    let closed = hub.catch_up(ABANDONED, &b, &ask).await.unwrap();
    let never = hub.catch_up(NEVER, &b, &ask).await.unwrap();
    assert_eq!(closed, never);
    assert!(matches!(
        CatchUpResponse::decode(&closed).unwrap().result,
        mimi_protocol::CatchUpResult::NoSuchRoom
    ));

    // Nothing was enqueued by any of it.
    assert_eq!(store.outbox_depths().await.unwrap(), queued);
    close_hub(store, hub).await;
}

/// A closed room stays closed when the hub is opened again on the same
/// store: it is not rebuilt, it is listed with when it was closed, its ID
/// is not created again, and closing it again says so.
#[tokio::test]
async fn a_closed_room_stays_closed_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    abandoned(&hub, ABANDONED).await;
    let live = hosted(&hub, ROOM_ID, b"group-live").await;
    let user = std::str::from_utf8(ALICE).unwrap();
    store
        .add_follower_member(ABANDONED, &domain(), user, 1, 0)
        .await
        .unwrap();
    store
        .append_fanout_at(
            ABANDONED,
            &domain(),
            0,
            &[NewFanout {
                bytes: &[4, 5, 6],
                hash: [7; 32],
                message_hash: [8; 32],
                sender_msg_id: [0; 16],
                hub_timestamp: 0,
                kind: FanoutKind::Application,
                group_id: Some(b"group-abandoned"),
                welcome_refs: Vec::new(),
            }],
            0,
        )
        .await
        .unwrap();
    store
        .record_accepted(user, ABANDONED, AcceptedKind::Send, &[9; 32], b"ok", 0)
        .await
        .unwrap();
    let db = connect(&path).await;
    let chat_id: String = sqlx::query_scalar("SELECT chat_id FROM follower_chat WHERE room_id = ?")
        .bind(ABANDONED)
        .fetch_one(&db)
        .await
        .unwrap();
    let updated = store
        .update_chat_private_metadata(user, &chat_id, |_| {
            Ok::<_, std::convert::Infallible>(Some(r#"{"mimid.test":{}}"#.to_owned()))
        })
        .await
        .unwrap();
    assert!(matches!(updated, MetadataUpdate::Written), "{updated:?}");
    let before = room_row_counts(&db, ABANDONED).await;
    assert_eq!(metadata_rows(&db, &chat_id).await, 1);

    let closed_at = hub.close_room(ABANDONED).await.unwrap();
    // The operator's close keeps every row, including the local
    // projection and the replay cache (decision mimid-1wgh.374).
    assert_eq!(room_row_counts(&db, ABANDONED).await, before);
    assert_eq!(metadata_rows(&db, &chat_id).await, 1);
    drop(db);
    close_hub(store, hub).await;

    let (store, hub) = open_hub(&path).await;
    let db = connect(&path).await;
    assert_eq!(room_row_counts(&db, ABANDONED).await, before);
    assert_eq!(metadata_rows(&db, &chat_id).await, 1);
    drop(db);
    let error = hub.public_state(ABANDONED).await.unwrap_err();
    assert!(matches!(error, HubError::NoSuchRoom), "{error:?}");
    hub.public_state(ROOM_ID)
        .await
        .expect("the other room is hosted");
    assert_eq!(store.rooms().await.unwrap().len(), 1);
    assert_eq!(
        store.room_closed_at(ABANDONED).await.unwrap(),
        Some(Some(closed_at))
    );

    let summaries = hub.room_summaries(None).await.unwrap();
    let ids: Vec<(&str, Option<u64>)> = summaries
        .iter()
        .map(|room| (room.room_id.as_str(), room.closed_at))
        .collect();
    assert_eq!(
        ids,
        [(ABANDONED, Some(closed_at)), (ROOM_ID, None)],
        "ordered by room ID"
    );
    // The closed room's summary is of the state it was closed in.
    assert_eq!(summaries[0].epoch, 1);
    assert_eq!(summaries[0].members.len(), 2);

    let error = hub.close_room(ABANDONED).await.unwrap_err();
    assert!(matches!(error, HubError::RoomClosed), "{error:?}");

    // Its ID stays taken, since its log is kept under it.
    let (_, group_info, tree) = member_group_with(
        &hub,
        b"group-reuse",
        &members_list(&[ALICE, BOB]),
        roles_list(),
        base_room_policy(),
    );
    let error = hub
        .create_room(ABANDONED, ALICE, &group_info, &tree)
        .await
        .unwrap_err();
    assert!(matches!(error, HubError::RoomExists), "{error:?}");
    drop(live);
    close_hub(store, hub).await;
}

/// Fanout already queued for the room when it is closed is left to drain:
/// the rows stay, and a fanout worker started afterwards delivers them.
#[tokio::test]
async fn fanout_queued_before_the_close_still_drains() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    // No fanout worker yet, so the proposals' rows stay queued.
    let (store, hub) = open_hub(&path).await;
    abandoned(&hub, ABANDONED).await;
    let queued = own_queued(&store).await;
    assert!(queued > 0, "the proposals are queued for alice's provider");

    hub.close_room(ABANDONED).await.unwrap();
    assert_eq!(own_queued(&store).await, queued, "not dropped at close");

    let local = RecordingLocal::default();
    let clock = common_fanout::ManualClock::new(1_700_000_000_000);
    let _worker = Fanout::new(
        store.clone(),
        domain(),
        PeerClient::new(&domain(), BTreeMap::new()).unwrap(),
        local.clone(),
        clock,
    )
    .spawn();
    local.wait_for(1).await;
    assert_eq!(local.attempts()[0].0, ABANDONED);
    close_hub(store, hub).await;
}

async fn call(app: &Router, request: Request<Body>) -> (StatusCode, Vec<u8>) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, body.to_vec())
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}

fn close(room_segment: &str) -> Request<Body> {
    Request::post(format!("/local/v1/rooms/{room_segment}/close"))
        .body(Body::empty())
        .unwrap()
}

/// The local listener's route: refusals with their problem types, a
/// hostile room ID refused cleanly, and the listing showing the room
/// closed.
#[tokio::test]
async fn the_local_route_closes_lists_and_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let hub = Arc::new(hub);
    let app = mimid_server::local::router(Arc::clone(&hub), store.clone(), None);
    abandoned(&hub, ABANDONED).await;
    hosted(&hub, ROOM_ID, b"group-live").await;

    let (status, body) = call(&app, close(ROOM_ID_ENCODED)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem_kind(&body), "room-not-abandoned");

    // Not hosted, not a URI, another domain's, a NUL, bidi and
    // zero-width characters, and one far too long: none is a room here.
    let long = "x".repeat(16 * 1024);
    for hostile in [
        "mimi%3A%2F%2Fa.example%2Fr%2Fnope",
        "not%20a%20uri",
        "mimi%3A%2F%2Fb.example%2Fr%2Fabandoned",
        "%00",
        "mimi%3A%2F%2Fa.example%2Fr%2F%E2%80%AEabandoned",
        "mimi%3A%2F%2Fa.example%2Fr%2Fabandoned%E2%80%8B",
        long.as_str(),
    ] {
        let (status, body) = call(&app, close(hostile)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{:.40}", hostile);
        assert_eq!(problem_kind(&body), "no-such-room", "{:.40}", hostile);
    }

    let abandoned_segment = "mimi%3A%2F%2Fa.example%2Fr%2Fabandoned";
    let (status, body) = call(&app, close(abandoned_segment)).await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["roomId"], ABANDONED);
    let closed_at = value["closedAt"].as_u64().unwrap();

    let (status, body) = call(&app, close(abandoned_segment)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem_kind(&body), "room-closed");

    let (status, body) = call(&app, get("/local/v1/rooms")).await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let listed: Vec<(&str, &serde_json::Value)> = value["rooms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|room| (room["roomId"].as_str().unwrap(), &room["closedAt"]))
        .collect();
    assert_eq!(
        listed,
        [
            (ABANDONED, &serde_json::json!(closed_at)),
            (ROOM_ID, &serde_json::Value::Null)
        ]
    );
    let (status, body) = call(&app, get(&format!("/local/v1/rooms/{abandoned_segment}"))).await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["closedAt"], closed_at);

    // The rows are kept for inspection.
    let (status, _) = call(
        &app,
        get(&format!("/local/v1/views/rooms/{abandoned_segment}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    drop(app);
    let hub = Arc::into_inner(hub).unwrap();
    close_hub(store, hub).await;
}

/// A room alice alone is in, hosted as `room_id`; with `marker`, it
/// carries the self-room marker (docs/design/self-room.md §3.4) in its
/// GroupContext. Returns alice and her member of the group.
async fn alone(
    hub: &Hub,
    room_id: &str,
    group_id: &[u8],
    marker: bool,
) -> (mimi_mls::Identity, mimi_mls::member::Member) {
    use mimi_mls::member::{ExternalSender, Member};
    let mut components = components(hub, &members_list(&[ALICE]));
    let leaf: &[u16] = if marker {
        // ComponentsList with 0xF023 appended (mls-extensions-11 §5), and
        // the marker `MimidSelfRoom { uint8 version = 1; }` last, since
        // component ids ascend.
        let mut list = vec![ROOM_APP_COMPONENTS[0] + 2];
        list.extend_from_slice(&ROOM_APP_COMPONENTS[1..]);
        list.extend_from_slice(&[0xF0, 0x23]);
        components[0].1 = list;
        components.push((mimi_protocol::component_id::MIMID_SELF_ROOM, vec![0x01]));
        &[mimi_protocol::component_id::MIMID_SELF_ROOM]
    } else {
        &[]
    };
    let senders = [ExternalSender {
        signature_key: hub.signature_public_key().to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let alice =
        mimi_mls::Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let mut group =
        Member::create_with_leaf_components(&alice, group_id, &senders, &components, leaf).unwrap();
    let bundle = group.commit(&alice, &[], &[], &[], no_components).unwrap();
    group.merge_pending_commit(&alice).unwrap();
    let tree = group.ratchet_tree().unwrap();
    hub.create_room(room_id, ALICE, &bundle.group_info, &tree)
        .await
        .unwrap();
    (alice, group)
}

/// Whether the hub still hosts `room_id`, checked against both the hub
/// and the store.
async fn is_hosted(store: &Store, hub: &Hub, room_id: &str) -> bool {
    let hosted = hub.public_state(room_id).await.is_ok();
    let open = store.room_closed_at(room_id).await.unwrap() == Some(None);
    assert_eq!(hosted, open, "{room_id}: hub and store agree");
    hosted
}

/// An abandoned room, and one its creator is alone in, are closed once
/// they have been idle for the retention window (bead mimid-hehk.302;
/// decision mimid-1wgh.374 as amended), answered as a room not hosted
/// and not rebuilt at start. Their rows are deleted and only a tombstone
/// is kept (bead mimid-hehk.335). A room with someone besides its
/// creator, one its creator was active in within the window, the user's
/// self room, and a room whose creator the hub did not record are kept.
#[tokio::test]
async fn idle_rooms_left_to_their_creator_or_to_no_one_are_closed() {
    const T0: u64 = 1_700_000_000_000;
    const WINDOW: std::time::Duration = std::time::Duration::from_secs(3600);
    const WINDOW_MS: u64 = 3_600_000;
    const SOLO: &str = "mimi://a.example/r/solo";
    const BUSY: &str = "mimi://a.example/r/busy";
    const SELF: &str = "mimi://a.example/r/self";
    // Created before the hub recorded creators (migration 0035).
    const OLD: &str = "mimi://a.example/r/old";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let store = Store::open_without_fsync(&path, &domain()).await.unwrap();
    let clock = common_fanout::ManualClock::new(T0);
    let hub = Hub::open(store.clone(), domain(), clock.clone())
        .await
        .unwrap();
    alone(&hub, SOLO, b"group-solo", false).await;
    let (alice, mut busy) = alone(&hub, BUSY, b"group-busy", false).await;
    alone(&hub, SELF, b"group-self", true).await;
    alone(&hub, OLD, b"group-old", false).await;
    sqlx::query("UPDATE room SET creator = NULL WHERE room_id = ?")
        .bind(OLD)
        .execute(&connect(&path).await)
        .await
        .unwrap();
    let shared = hosted(&hub, ROOM_ID, b"group-shared").await;
    abandoned(&hub, ABANDONED).await;

    // Half a window in, alice commits in BUSY.
    clock.set(T0 + WINDOW_MS / 2);
    let bundle = busy.commit(&alice, &[], &[], &[], no_components).unwrap();
    busy.merge_pending_commit(&alice).unwrap();
    let request = commit_request(
        &bundle.commit,
        None,
        &bundle.group_info,
        &busy.ratchet_tree().unwrap(),
    );
    let answer = hub.update(BUSY, &from(DOMAIN), &request).await.unwrap();
    assert!(
        matches!(
            response(&answer).0,
            mimi_protocol::UpdateResult::Success { .. }
        ),
        "{:?}",
        response(&answer)
    );

    // A millisecond short of the window: nothing is idle long enough.
    clock.set(T0 + WINDOW_MS - 1);
    assert_eq!(hub.close_idle_rooms(WINDOW).await.unwrap(), 0);
    for room in [SOLO, BUSY, SELF, OLD, ROOM_ID, ABANDONED] {
        assert!(is_hosted(&store, &hub, room).await, "{room}");
    }

    // The window: the solo room and the abandoned one close. The
    // abandoned room's second proposal was stamped a millisecond after
    // its first (decision mimid-1wgh.244), so its window ends then.
    clock.set(T0 + 1 + WINDOW_MS);
    assert_eq!(hub.close_idle_rooms(WINDOW).await.unwrap(), 2);
    for (room, hosted) in [
        (SOLO, false),
        (ABANDONED, false),
        (BUSY, true),
        (SELF, true),
        (OLD, true),
        (ROOM_ID, true),
    ] {
        assert_eq!(is_hosted(&store, &hub, room).await, hosted, "{room}");
    }
    assert_eq!(
        store.room_closed_at(SOLO).await.unwrap(),
        None,
        "the idle close deleted the room row"
    );
    let tombstone = store.room_tombstone(SOLO).await.unwrap().unwrap();
    assert_eq!(
        tombstone.closed_at,
        T0 + 1 + WINDOW_MS,
        "closed at the hub's clock"
    );

    // A window after alice's commit, BUSY closes too, through the
    // message sweep that the server runs.
    clock.set(T0 + WINDOW_MS / 2 + WINDOW_MS);
    mimid_server::retention::MessageSweeper::new(store.clone(), clock.clone(), WINDOW)
        .with_hub(std::sync::Arc::new(hub))
        .sweep()
        .await
        .unwrap();
    store.close().await;

    // Restarted, the closed rooms are not rebuilt.
    let store = Store::open_without_fsync(&path, &domain()).await.unwrap();
    let hub = Hub::open(store.clone(), domain(), clock).await.unwrap();
    for (room, hosted) in [
        (SOLO, false),
        (ABANDONED, false),
        (BUSY, false),
        (SELF, true),
        (OLD, true),
        (ROOM_ID, true),
    ] {
        assert_eq!(is_hosted(&store, &hub, room).await, hosted, "{room}");
    }
    drop(shared);
    close_hub(store, hub).await;
}

/// An idle close deletes every row of the room and keeps only its
/// tombstone, so the room ID cannot be created again (bead
/// mimid-hehk.335; decision mimid-1wgh.374 as amended 2026-12-13).
#[tokio::test]
async fn an_idle_close_deletes_the_rooms_rows_and_keeps_a_tombstone() {
    const T0: u64 = 1_700_000_000_000;
    const WINDOW: std::time::Duration = std::time::Duration::from_secs(3600);
    const WINDOW_MS: u64 = 3_600_000;
    const SOLO: &str = "mimi://a.example/r/solo-delete";
    const ABANDONED_IDLE: &str = "mimi://a.example/r/abandoned-delete";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let store = Store::open_without_fsync(&path, &domain()).await.unwrap();
    let clock = common_fanout::ManualClock::new(T0);
    let hub = Hub::open(store.clone(), domain(), clock.clone())
        .await
        .unwrap();
    alone(&hub, SOLO, b"group-solo-delete", false).await;
    abandoned(&hub, ABANDONED_IDLE).await;

    // The local projection and replay rows a hosted room can have.
    let user = std::str::from_utf8(ALICE).unwrap();
    store
        .add_follower_member(SOLO, &domain(), user, 1, T0)
        .await
        .unwrap();
    store
        .append_fanout_at(
            SOLO,
            &domain(),
            T0,
            &[NewFanout {
                bytes: &[1, 2, 3],
                hash: [1; 32],
                message_hash: [2; 32],
                sender_msg_id: [0; 16],
                hub_timestamp: T0,
                kind: FanoutKind::Welcome,
                group_id: Some(b"group-solo-delete"),
                welcome_refs: vec![b"ref"],
            }],
            1,
        )
        .await
        .unwrap();
    store
        .record_accepted(user, SOLO, AcceptedKind::Send, &[3; 32], b"accepted", T0)
        .await
        .unwrap();
    let db = connect(&path).await;
    let chat_id: String = sqlx::query_scalar("SELECT chat_id FROM follower_chat WHERE room_id = ?")
        .bind(SOLO)
        .fetch_one(&db)
        .await
        .unwrap();
    let updated = store
        .update_chat_private_metadata(user, &chat_id, |_| {
            Ok::<_, std::convert::Infallible>(Some(r#"{"mimid.test":{}}"#.to_owned()))
        })
        .await
        .unwrap();
    assert!(matches!(updated, MetadataUpdate::Written), "{updated:?}");
    assert_eq!(metadata_rows(&db, &chat_id).await, 1);
    for room in [SOLO, ABANDONED_IDLE] {
        let counts = room_row_counts(&db, room).await;
        assert!(
            counts
                .iter()
                .any(|(table, count)| *table == "room" && *count == 1),
            "{room}: {counts:?}"
        );
        assert!(
            counts
                .iter()
                .all(|(table, count)| *table != "room_tombstone" || *count == 0),
            "{room}: {counts:?}"
        );
    }

    clock.set(T0 + 1 + WINDOW_MS);
    assert_eq!(hub.close_idle_rooms(WINDOW).await.unwrap(), 2);

    for room in [SOLO, ABANDONED_IDLE] {
        let counts = room_row_counts(&db, room).await;
        for (table, count) in &counts {
            let expected = if *table == "room_tombstone" { 1 } else { 0 };
            assert_eq!(*count, expected, "{room}: {table} after the idle close");
        }
        let tombstone = store.room_tombstone(room).await.unwrap().unwrap();
        assert_eq!(tombstone.room_id, room);
        assert_eq!(tombstone.closed_at, T0 + 1 + WINDOW_MS);
        let error = hub.public_state(room).await.unwrap_err();
        assert!(matches!(error, HubError::NoSuchRoom), "{room}: {error:?}");
        assert!(hub.room_summaries(Some(room)).await.unwrap().is_empty());
    }
    assert_eq!(metadata_rows(&db, &chat_id).await, 0);
    assert_eq!(orphan_welcome_refs(&db).await, 0);

    // A delivery or an accepted-request record already in flight when
    // the room was closed must not leave rows behind either.
    store
        .append_fanout_at(
            SOLO,
            &domain(),
            T0 + 2,
            &[NewFanout {
                bytes: &[9, 9, 9],
                hash: [9; 32],
                message_hash: [9; 32],
                sender_msg_id: [0; 16],
                hub_timestamp: T0 + 2,
                kind: FanoutKind::Application,
                group_id: Some(b"group-solo-delete"),
                welcome_refs: Vec::new(),
            }],
            2,
        )
        .await
        .unwrap();
    store
        .record_accepted(user, SOLO, AcceptedKind::Send, &[10; 32], b"late", T0 + 2)
        .await
        .unwrap();
    store.follow(SOLO, &domain(), T0 + 3).await.unwrap();
    assert!(
        !store
            .add_follower_member(SOLO, &domain(), user, 2, T0 + 3)
            .await
            .unwrap()
    );
    for room in [SOLO, ABANDONED_IDLE] {
        let counts = room_row_counts(&db, room).await;
        for (table, count) in &counts {
            let expected = if *table == "room_tombstone" { 1 } else { 0 };
            assert_eq!(*count, expected, "{room}: {table} after late writes");
        }
    }

    // The ID cannot be created again, and an operator close sees it as
    // closed already.
    let (_, group_info, tree) = member_group_with(
        &hub,
        b"group-reuse-deleted",
        &members_list(&[ALICE, BOB]),
        roles_list(),
        base_room_policy(),
    );
    let error = hub
        .create_room(SOLO, ALICE, &group_info, &tree)
        .await
        .unwrap_err();
    assert!(matches!(error, HubError::RoomExists), "{error:?}");
    let error = hub.close_room(SOLO).await.unwrap_err();
    assert!(matches!(error, HubError::RoomClosed), "{error:?}");
    // The store itself refuses the ID too, for a writer that goes
    // around the hub (migration 0038's trigger).
    let reuse = RoomSnapshot {
        room_id: SOLO.to_owned(),
        group_id: vec![0xaa],
        epoch: 0,
        group_info: Vec::new(),
        ratchet_tree: Vec::new(),
        created_at: 0,
    };
    let error = store.insert_room(&reuse, ALICE).await.unwrap_err();
    assert!(
        matches!(error, mimid_server::store::StoreError::Sqlx(_)),
        "{error:?}"
    );

    drop(db);
    close_hub(store, hub).await;

    // Restarted, the tombstone is all that remains, and the ID stays
    // taken.
    let (store, hub) = open_hub(&path).await;
    let db = connect(&path).await;
    for room in [SOLO, ABANDONED_IDLE] {
        let counts = room_row_counts(&db, room).await;
        for (table, count) in &counts {
            let expected = if *table == "room_tombstone" { 1 } else { 0 };
            assert_eq!(*count, expected, "{room}: {table} after a restart");
        }
    }
    drop(db);
    let error = hub
        .create_room(SOLO, ALICE, &group_info, &tree)
        .await
        .unwrap_err();
    assert!(matches!(error, HubError::RoomExists), "{error:?}");
    close_hub(store, hub).await;
}
