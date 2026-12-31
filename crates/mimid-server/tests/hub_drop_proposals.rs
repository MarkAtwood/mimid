//! `mimid admin drop-proposals` (bead mimid-hehk.46, step 3; decision
//! mimid-1wgh.378, INVENTED, NOT FROM SPEC): the operator drops every
//! pending proposal of a room's current epoch, the way out for a room
//! whose pending proposals no Commit can carry.
//!
//! Oracle: the stuck room's proposals and its Commits come from mls-rs
//! clients, independent of mimid's MLS code; a Commit that includes a
//! proposal the hub dropped is refused, and one from a client that
//! discarded it (`Group::clear_proposal_cache`) is accepted. The removal
//! test commits with a mimi-mls Member, the only test client here that
//! takes the hub's AppDataUpdate.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use common::*;
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_protocol::UpdateResult;
use mimi_protocol::components::apply_commit_op;
use mimi_room_policy::{Capability, RoleData};
use mimid_server::config::Domain;
use mimid_server::hub::{Hub, HubError, Removal};
use mls_rs::MlsMessage;
use tower::ServiceExt;
use update::*;

const LEAF_BOB: u32 = 1;

fn from(domain: &str) -> Domain {
    Domain::try_from(domain.to_owned()).unwrap()
}

/// [`roles_list`], with the member role also holding `canKick` and
/// `canRemoveOwnClient` (room-policy-04 §8.1.2).
fn roles() -> Vec<u8> {
    let mut roles = RoleData::tls_deserialize_exact(roles_list()).unwrap();
    for role in &mut roles.roles {
        if role.role_index == ROLE_MEMBER {
            role.role_capabilities
                .extend([Capability::CAN_KICK, Capability::CAN_REMOVE_OWN_CLIENT]);
        }
    }
    roles.tls_serialize_detached().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The room's next Commit is refused or accepted; returns its
/// `errorDescription`.
async fn commit(hub: &Hub, request: &[u8], accepted: bool) -> String {
    let answer = hub
        .update(ROOM_ID, &from("a.example"), request)
        .await
        .unwrap();
    let (result, description) = response(&answer);
    assert_eq!(
        matches!(result, UpdateResult::Success { .. }),
        accepted,
        "{description}"
    );
    description
}

/// A room stuck as one stored before the hub refused such proposals on
/// arrival (bead mimid-hehk.46, steps 1 and 2): bob's Remove of his own
/// client and alice's Remove of it, which no Commit can carry together
/// (RFC 9420 §12.2). alice's is written past the hub's checks, as an
/// older server would have stored it. Every Commit is refused; after the
/// drop, a Commit that still includes bob's dropped proposal is refused
/// as not valid MLS, and alice's, once her client discards its cached
/// proposals, is accepted.
#[tokio::test]
async fn dropping_frees_a_room_stuck_behind_its_pending_proposals() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room =
        mls_rs_room_with(&hub, ROOM_ID, b"group-stuck", roles(), base_room_policy()).await;
    let bobs = room
        .bob
        .propose_remove(LEAF_BOB, EMPTY_SAFE_AAD.to_vec())
        .unwrap()
        .to_bytes()
        .unwrap();
    let accepted = hub
        .update(ROOM_ID, &from("b.example"), &proposal_request(&bobs, &[]))
        .await
        .unwrap();
    assert!(matches!(
        response(&accepted).0,
        UpdateResult::Success { .. }
    ));
    let alices = room
        .alice
        .clone()
        .propose_remove(LEAF_BOB, EMPTY_SAFE_AAD.to_vec())
        .unwrap()
        .to_bytes()
        .unwrap();
    hub.admin_statement(&format!(
        "INSERT INTO pending_proposal (room_id, epoch, proposal, hub_accepted_time) \
         VALUES ('{ROOM_ID}', 1, X'{}', 0)",
        hex(&alices)
    ))
    .await
    .unwrap();
    assert_eq!(store.pending_proposals(ROOM_ID, 1).await.unwrap().len(), 2);

    room.alice
        .process_incoming_message(MlsMessage::from_bytes(&bobs).unwrap())
        .unwrap();
    let stuck = prepare_commit(&mut room.alice);
    let refused = commit(&hub, &stuck.request, false).await;
    assert!(refused.contains("every pending proposal"), "{refused}");

    let logs = capture_logs();
    assert_eq!(hub.drop_pending_proposals(ROOM_ID).await.unwrap(), (1, 2));
    assert!(
        logs.contents()
            .contains("pending proposals dropped by the operator")
    );
    assert!(
        store
            .pending_proposals(ROOM_ID, 1)
            .await
            .unwrap()
            .is_empty()
    );

    let refused = commit(&hub, &stuck.request, false).await;
    assert!(
        refused.starts_with("the commit is not valid MLS"),
        "{refused}"
    );
    room.alice.clear_pending_commit();
    room.alice.clear_proposal_cache();
    let freed = prepare_commit(&mut room.alice);
    commit(&hub, &freed.request, true).await;
    assert_eq!(hub.public_state(ROOM_ID).await.unwrap().epoch, 2);
    close_hub(store, hub).await;
}

/// The operator's way out of step 2's refusal (bead mimid-hehk.46): the
/// hub's removal of bob is refused while bob's own leave is pending; after
/// the drop it is accepted, and alice's Commit of the hub's proposals
/// takes bob out. alice's client never stored bob's dropped leave (a
/// mimi-mls Member cannot discard one yet; bead mimid-hehk.252).
#[tokio::test]
async fn remove_user_after_dropping_a_pending_leave() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let (mut room, group_info, tree) = member_group_with(
        &hub,
        b"group-way-out",
        &members_list(&[ALICE, BOB]),
        roles(),
        base_room_policy(),
    );
    hub.create_room(ROOM_ID, ALICE, &group_info, &tree)
        .await
        .unwrap();
    let leave = room.bob_group.propose_self_remove(&room.bob).unwrap();
    let accepted = hub
        .update(ROOM_ID, &from("b.example"), &proposal_request(&leave, &[]))
        .await
        .unwrap();
    assert!(matches!(
        response(&accepted).0,
        UpdateResult::Success { .. }
    ));

    let refused = hub
        .remove_user(ROOM_ID, BOB, Removal::Remove)
        .await
        .unwrap();
    assert_eq!(response(&refused).0, UpdateResult::NotAllowed);
    assert_eq!(hub.drop_pending_proposals(ROOM_ID).await.unwrap(), (1, 1));
    let proposed = hub
        .remove_user(ROOM_ID, BOB, Removal::Remove)
        .await
        .unwrap();
    assert!(matches!(
        response(&proposed).0,
        UpdateResult::Success { .. }
    ));

    let proposals = store.pending_proposals(ROOM_ID, 1).await.unwrap();
    assert_eq!(proposals.len(), 2, "bob's client, and the list change");
    for proposal in &proposals {
        room.alice_group
            .process(&room.alice, proposal, apply_commit_op)
            .unwrap();
    }
    let bundle = room
        .alice_group
        .commit(&room.alice, &[], &[], &[], apply_commit_op)
        .unwrap();
    room.alice_group.merge_pending_commit(&room.alice).unwrap();
    let tree = room.alice_group.ratchet_tree().unwrap();
    commit(
        &hub,
        &commit_request(&bundle.commit, None, &bundle.group_info, &tree),
        true,
    )
    .await;
    let members = hub
        .room_summaries(Some(ROOM_ID))
        .await
        .unwrap()
        .remove(0)
        .members;
    assert_eq!(members.len(), 1, "bob is out");
    close_hub(store, hub).await;
}

/// With nothing pending the drop changes nothing; a room not hosted here
/// is `NoSuchRoom`.
#[tokio::test]
async fn an_empty_pending_set_and_an_unknown_room() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    member_room(&hub, ROOM_ID, b"group-empty").await;
    let logs = capture_logs();
    assert_eq!(hub.drop_pending_proposals(ROOM_ID).await.unwrap(), (1, 0));
    assert!(
        !logs
            .contents()
            .contains("pending proposals dropped by the operator")
    );
    assert_eq!(hub.public_state(ROOM_ID).await.unwrap().epoch, 1);
    assert!(matches!(
        hub.drop_pending_proposals("mimi://a.example/r/never").await,
        Err(HubError::NoSuchRoom)
    ));
    close_hub(store, hub).await;
}

/// The local route: the configured `local_token` is required (decision 2
/// of bead mimid-1wgh.47), as on every route; a room not hosted here is
/// `404`; the answer names the room, the epoch and the count.
#[tokio::test]
async fn the_local_route_needs_the_token_and_answers() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    member_room(&hub, ROOM_ID, b"group-route").await;
    let hub = Arc::new(hub);
    let token = "t".repeat(mimid_server::local::MIN_LOCAL_TOKEN_LEN);
    let app = mimid_server::local::router(
        Arc::clone(&hub),
        store.clone(),
        Some(mimid_server::local::LocalToken::try_from(token.clone()).unwrap()),
    );
    let call = |segment: &str, authorization: Option<String>| {
        let mut request = Request::post(format!("/local/v1/rooms/{segment}/drop-proposals"));
        if let Some(value) = authorization {
            request = request.header(header::AUTHORIZATION, value);
        }
        let (app, request) = (app.clone(), request.body(Body::empty()).unwrap());
        async move {
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            (status, body.to_vec())
        }
    };
    for wrong in [None, Some(format!("Bearer {token}x")), Some(token.clone())] {
        let (status, _) = call(ROOM_ID_ENCODED, wrong).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let bearer = Some(format!("Bearer {token}"));
    let (status, body) = call("mimi%3A%2F%2Fa.example%2Fr%2Fnever", bearer.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem_kind(&body), "no-such-room");
    let (status, body) = call(ROOM_ID_ENCODED, bearer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"roomId": ROOM_ID, "epoch": 1, "dropped": 0})
    );
    drop(app);
    let hub = Arc::into_inner(hub).unwrap();
    close_hub(store, hub).await;
}
