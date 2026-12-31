//! The hub refuses, on arrival, a standalone proposal that no Commit could
//! include together with the epoch's pending ones (bead mimid-hehk.46,
//! step 2). Every pending proposal must be in the next Commit (protocol-07
//! §2; decision mimid-1wgh.6.5), so once accepted such a proposal would
//! stop the room's Commits for good:
//!
//! - two Removes of one leaf, or an Update and a Remove of one leaf (RFC
//!   9420 §12.2): OpenMLS's committer keeps one and leaves the other out
//!   (mimi-mls `observer_hub_detail.rs`,
//!   `openmls_committer_keeps_one_proposal_per_leaf`);
//! - a ReInit with any other proposal (RFC 9420 §12.2);
//! - an Add of a client that takes the room past `max_clients`, or gives a
//!   user a second client where `multi_device` is false (room-policy-04
//!   §5).
//!
//! Each test also shows the room's next Commit accepted.
//!
//! Oracle: the proposals and Commits come from mls-rs clients (decision
//! mimid-1wgh.4.13), independent of mimid's MLS code. A proposal the hub
//! is expected to refuse is built on a copy of its sender's group, so that
//! the sender's own state does not hold it when it later commits.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/refusal.rs"]
mod refusal;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::path::Path;

use common::*;
use mimi_mls::tls_codec::Serialize;
use mimi_protocol::UpdateResult;
use mimi_room_policy::{BaseRoomPolicy, Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_server::hub::{Hub, Removal};
use mimid_server::store::Store;
use mls_rs::client_builder::MlsConfig;
use mls_rs::{Group, MlsMessage};
use update::*;

const NOW: u64 = 1_700_000_000_000;

/// The leaves of [`mls_rs_room_with`]: alice, then bob.
const LEAF_BOB: u32 = 1;

fn a() -> mimid_server::config::Domain {
    mimid_server::config::Domain::try_from("a.example".to_owned()).unwrap()
}

fn b() -> mimid_server::config::Domain {
    mimid_server::config::Domain::try_from("b.example".to_owned()).unwrap()
}

/// The refusal of a proposal list RFC 9420 §12.2 makes invalid, and its
/// reason (decision mimid-1wgh.354).
const LIST_INVALID: (&str, &str) = ("a proposal is not valid MLS", "invalid-mls");
const TOO_MANY_CLIENTS: (&str, &str) = ("a proposal is refused by room policy", "too-many-clients");
const MULTI_DEVICE: (&str, &str) = ("a proposal is refused by room policy", "multi-device");

/// Roles: 1 `banned`; 2 `member`, which may add participants and its own
/// clients, remove its own clients, kick, and send ReInit (room-policy-04
/// §8.1, §8.6).
fn roles() -> Vec<u8> {
    let role = |role_index, role_name: &str, role_capabilities, authorized_role_changes| Role {
        role_index,
        role_name: role_name.to_owned(),
        role_description: String::new(),
        role_capabilities,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes,
    };
    RoleData {
        roles: vec![
            role(1, "banned", vec![], vec![]),
            role(
                ROLE_MEMBER,
                "member",
                vec![
                    Capability::CAN_ADD_PARTICIPANT,
                    Capability::CAN_ADD_OWN_CLIENT,
                    Capability::CAN_REMOVE_OWN_CLIENT,
                    Capability::CAN_KICK,
                    Capability::CAN_SEND_MESSAGE,
                    Capability::CAN_SEND_MLS_REINIT_PROPOSAL,
                ],
                vec![SingleSourceRoleChangeTargets {
                    from_role_index: 0,
                    target_role_indexes: vec![ROLE_MEMBER],
                }],
            ),
        ],
    }
    .tls_serialize_detached()
    .unwrap()
}

/// [`roles`], with the member role's `minimum_participants_constraint`
/// and `minimum_active_participants_constraint` set (room-policy-04 §8.6).
fn roles_with_minimums(minimum: u32, minimum_active: u32) -> Vec<u8> {
    use mimi_mls::tls_codec::Deserialize;
    let mut data = RoleData::tls_deserialize_exact(roles()).unwrap();
    for role in &mut data.roles {
        if role.role_index == ROLE_MEMBER {
            role.minimum_participants_constraint = minimum;
            role.minimum_active_participants_constraint = minimum_active;
        }
    }
    data.tls_serialize_detached().unwrap()
}

/// [`base_policy`] with `max_clients` and `multi_device` set, encoded.
fn base(max_clients: Option<u32>, multi_device: bool) -> Vec<u8> {
    BaseRoomPolicy {
        max_clients,
        multi_device: multi_device.into(),
        ..base_policy()
    }
    .tls_serialize_detached()
    .unwrap()
}

fn bytes(message: &MlsMessage) -> Vec<u8> {
    message.to_bytes().unwrap()
}

/// Sends `proposals` from `from` as one request; asserts it is refused
/// with `reason`, names `code` to a #190 peer (decision mimid-1wgh.354),
/// and wrote nothing.
async fn assert_refused(
    hub: &Hub,
    store: &Store,
    path: &Path,
    from: &mimid_server::config::Domain,
    proposals: &[&[u8]],
    (reason, code): (&str, &str),
) {
    let request = proposal_request(proposals[0], &proposals[1..]);
    let logs = capture_logs();
    let db = connect(path).await;
    let before = counts(&db).await;
    let refused = hub.update(ROOM_ID, from, &request).await.unwrap();
    assert_not_allowed(logs, &refused, reason);
    refusal::assert_reason(store, ROOM_ID, from, &request, code).await;
    assert_eq!(counts(&db).await, before, "nothing stored");
    db.close().await;
}

async fn assert_accepted(
    hub: &Hub,
    from: &mimid_server::config::Domain,
    proposals: &[&[u8]],
    accepted_timestamp: u64,
) {
    let request = proposal_request(proposals[0], &proposals[1..]);
    let accepted = hub.update(ROOM_ID, from, &request).await.unwrap();
    assert_eq!(
        response(&accepted).0,
        UpdateResult::Success { accepted_timestamp }
    );
}

/// alice receives `proposals` and commits every proposal she holds; the
/// hub must accept the Commit at `accepted_timestamp`.
async fn alice_commits<C: MlsConfig>(
    hub: &Hub,
    alice: &mut Group<C>,
    proposals: &[&[u8]],
    accepted_timestamp: u64,
) {
    for proposal in proposals {
        alice
            .process_incoming_message(MlsMessage::from_bytes(proposal).unwrap())
            .unwrap();
    }
    let prepared = prepare_commit(alice);
    let accepted = hub.update(ROOM_ID, &a(), &prepared.request).await.unwrap();
    let (result, description) = response(&accepted);
    assert_eq!(
        result,
        UpdateResult::Success { accepted_timestamp },
        "{description}"
    );
    assert_eq!(hub.public_state(ROOM_ID).await.unwrap().epoch, 2);
}

/// Way 2 of bead mimid-hehk.46: bob's Remove of his own client is pending,
/// so alice's kick of the same client is refused (RFC 9420 §12.2: two
/// Removes of one leaf). alice's Commit of bob's Remove is accepted.
#[tokio::test]
async fn second_remove_of_one_leaf_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = mls_rs_room_with(
        &hub,
        ROOM_ID,
        b"group-remove-twice",
        roles(),
        base_room_policy(),
    )
    .await;
    let bobs = bytes(
        &room
            .bob
            .propose_remove(LEAF_BOB, EMPTY_SAFE_AAD.to_vec())
            .unwrap(),
    );
    assert_accepted(&hub, &b(), &[&bobs], NOW).await;
    let alices = bytes(
        &room
            .alice
            .clone()
            .propose_remove(LEAF_BOB, EMPTY_SAFE_AAD.to_vec())
            .unwrap(),
    );
    assert_refused(&hub, &store, &path, &a(), &[&alices], LIST_INVALID).await;
    alice_commits(&hub, &mut room.alice, &[&bobs], NOW + 1).await;
    close_hub(store, hub).await;
}

/// Way 2 of bead mimid-hehk.46: an Update and a Remove of one leaf (RFC
/// 9420 §12.2) are refused in one request, and a Remove of a leaf whose
/// Update is pending is refused. alice's Commit of bob's Update is
/// accepted.
#[tokio::test]
async fn update_and_remove_of_one_leaf_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = mls_rs_room_with(
        &hub,
        ROOM_ID,
        b"group-update-remove",
        roles(),
        base_room_policy(),
    )
    .await;
    let mut copy = room.bob.clone();
    let update = bytes(&copy.propose_update(EMPTY_SAFE_AAD.to_vec()).unwrap());
    let remove = bytes(
        &copy
            .propose_remove(LEAF_BOB, EMPTY_SAFE_AAD.to_vec())
            .unwrap(),
    );
    assert_refused(&hub, &store, &path, &b(), &[&update, &remove], LIST_INVALID).await;

    let update = bytes(&room.bob.propose_update(EMPTY_SAFE_AAD.to_vec()).unwrap());
    assert_accepted(&hub, &b(), &[&update], NOW).await;
    let kick = bytes(
        &room
            .alice
            .clone()
            .propose_remove(LEAF_BOB, EMPTY_SAFE_AAD.to_vec())
            .unwrap(),
    );
    assert_refused(&hub, &store, &path, &a(), &[&kick], LIST_INVALID).await;
    alice_commits(&hub, &mut room.alice, &[&update], NOW + 1).await;
    close_hub(store, hub).await;
}

/// `group` (alice's or bob's, from `from`) receives `proposals` and
/// commits every proposal it holds; the hub must accept the Commit at
/// `accepted_timestamp`.
async fn commits<C: MlsConfig>(
    hub: &Hub,
    from: &mimid_server::config::Domain,
    group: &mut Group<C>,
    proposals: &[&[u8]],
    accepted_timestamp: u64,
) {
    for proposal in proposals {
        group
            .process_incoming_message(MlsMessage::from_bytes(proposal).unwrap())
            .unwrap();
    }
    let prepared = prepare_commit(group);
    let accepted = hub.update(ROOM_ID, from, &prepared.request).await.unwrap();
    assert_eq!(
        response(&accepted).0,
        UpdateResult::Success { accepted_timestamp }
    );
}

/// A ReInit proposal from `group` for the same version and suite.
fn reinit<C: MlsConfig>(group: &mut Group<C>) -> Vec<u8> {
    let version = group.protocol_version();
    let suite = group.cipher_suite();
    bytes(
        &group
            .propose_reinit(
                None,
                version,
                suite,
                Default::default(),
                EMPTY_SAFE_AAD.to_vec(),
            )
            .unwrap(),
    )
}

/// Way 6 of bead mimid-hehk.46: a ReInit "together with any other
/// proposal" makes a Commit invalid (RFC 9420 §12.2), so alice's ReInit is
/// refused while bob's Update is pending; alice's Commit of the Update is
/// accepted.
#[tokio::test]
async fn reinit_while_another_proposal_is_pending_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = mls_rs_room_with(
        &hub,
        ROOM_ID,
        b"group-reinit-after",
        roles(),
        base_room_policy(),
    )
    .await;
    let update = bytes(&room.bob.propose_update(EMPTY_SAFE_AAD.to_vec()).unwrap());
    assert_accepted(&hub, &b(), &[&update], NOW).await;
    let refused = reinit(&mut room.alice.clone());
    assert_refused(&hub, &store, &path, &a(), &[&refused], LIST_INVALID).await;
    alice_commits(&hub, &mut room.alice, &[&update], NOW + 1).await;
    close_hub(store, hub).await;
}

/// Way 6 of bead mimid-hehk.46: while alice's ReInit is pending, bob's
/// Update is refused (RFC 9420 §12.2), and so is a request carrying a
/// ReInit with another proposal. bob's Commit of the ReInit alone is
/// accepted.
#[tokio::test]
async fn proposal_while_a_reinit_is_pending_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = mls_rs_room_with(
        &hub,
        ROOM_ID,
        b"group-reinit-first",
        roles(),
        base_room_policy(),
    )
    .await;
    let mut copy = room.alice.clone();
    let batch = [
        reinit(&mut copy),
        bytes(&copy.propose_update(EMPTY_SAFE_AAD.to_vec()).unwrap()),
    ];
    assert_refused(
        &hub,
        &store,
        &path,
        &a(),
        &[&batch[0], &batch[1]],
        LIST_INVALID,
    )
    .await;

    let pending = reinit(&mut room.alice);
    assert_accepted(&hub, &a(), &[&pending], NOW).await;
    let update = bytes(
        &room
            .bob
            .clone()
            .propose_update(EMPTY_SAFE_AAD.to_vec())
            .unwrap(),
    );
    assert_refused(&hub, &store, &path, &b(), &[&update], LIST_INVALID).await;
    commits(&hub, &b(), &mut room.bob, &[&pending], NOW + 1).await;
    close_hub(store, hub).await;
}

/// bob's second client: an mls-rs KeyPackage for bob, its leaf as the room
/// requires.
fn bobs_second_client() -> MlsMessage {
    mls_rs_client(BOB)
        .generate_key_package_message(Default::default(), mls_rs_leaf_extensions(), None)
        .unwrap()
}

/// Way 6 of bead mimid-hehk.46: with `max_clients` 2 and alice's and bob's
/// clients in the room, bob's Add of his own second client would put
/// every Commit over the maximum (room-policy-04 §5), and where
/// `multi_device` is false it would give bob two clients. Each is refused
/// on arrival, and alice's next Commit is accepted. With room for the
/// client, the same Add is accepted.
#[tokio::test]
async fn own_client_add_past_the_client_limits_is_refused() {
    for (base, expected) in [
        (base(Some(2), true), Some(TOO_MANY_CLIENTS)),
        (base(None, false), Some(MULTI_DEVICE)),
        (base(Some(3), true), None),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let (store, hub) = open_hub(&path).await;
        let mut room = mls_rs_room_with(&hub, ROOM_ID, b"group-clients", roles(), base).await;
        let add = bytes(
            &room
                .bob
                .clone()
                .propose_add(bobs_second_client(), EMPTY_SAFE_AAD.to_vec())
                .unwrap(),
        );
        match expected {
            Some(refusal) => {
                assert_refused(&hub, &store, &path, &b(), &[&add], refusal).await;
                alice_commits(&hub, &mut room.alice, &[], NOW).await;
            }
            // mls-rs, as a committer, takes a leaf's identity to be its
            // credential and refuses two leaves with one, so it cannot
            // commit this Add; the hub's acceptance is the control.
            None => assert_accepted(&hub, &b(), &[&add], NOW).await,
        }
        close_hub(store, hub).await;
    }
}

const CONSTRAINT: (&str, &str) = (
    "a proposal is refused by room policy",
    "participant-constraint",
);

/// Bead mimid-hehk.46, step 2: the member role needs two active
/// participants and alice and bob are its only ones, so bob's removal of
/// his own client and alice's kick of it are each refused on arrival
/// (room-policy-04 §8.1.2: authorized only "if the
/// minimum_active_participants_constraint is satisfied"). alice's next
/// Commit is accepted.
#[tokio::test]
async fn removal_below_a_role_minimum_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = mls_rs_room_with(
        &hub,
        ROOM_ID,
        b"group-minimum",
        roles_with_minimums(0, 2),
        base_room_policy(),
    )
    .await;
    let own = bytes(
        &room
            .bob
            .clone()
            .propose_remove(LEAF_BOB, EMPTY_SAFE_AAD.to_vec())
            .unwrap(),
    );
    assert_refused(&hub, &store, &path, &b(), &[&own], CONSTRAINT).await;
    let kick = bytes(
        &room
            .alice
            .clone()
            .propose_remove(LEAF_BOB, EMPTY_SAFE_AAD.to_vec())
            .unwrap(),
    );
    assert_refused(&hub, &store, &path, &a(), &[&kick], CONSTRAINT).await;
    alice_commits(&hub, &mut room.alice, &[], NOW).await;
    close_hub(store, hub).await;
}

/// Bead mimid-hehk.46, step 2; decision mimid-1wgh.377: the member role
/// needs one active participant. bob's leave keeps it, alone and with
/// nothing pending, and is accepted; alice's removal of her own client
/// would keep it too if bob's were not pending, but with it the role has
/// none, so it is refused. alice's Commit of bob's removal is accepted.
#[tokio::test]
async fn removal_below_a_role_minimum_with_the_pending_ones_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = mls_rs_room_with(
        &hub,
        ROOM_ID,
        b"group-minimum-pending",
        roles_with_minimums(0, 1),
        base_room_policy(),
    )
    .await;
    let bobs = bytes(
        &room
            .bob
            .propose_remove(LEAF_BOB, EMPTY_SAFE_AAD.to_vec())
            .unwrap(),
    );
    assert_accepted(&hub, &b(), &[&bobs], NOW).await;
    let alices = bytes(
        &room
            .alice
            .clone()
            .propose_remove(0, EMPTY_SAFE_AAD.to_vec())
            .unwrap(),
    );
    assert_refused(&hub, &store, &path, &a(), &[&alices], CONSTRAINT).await;
    alice_commits(&hub, &mut room.alice, &[&bobs], NOW + 1).await;
    close_hub(store, hub).await;
}

/// Decision mimid-1wgh.377: the member role needs three active
/// participants and has two, so the room is outside the limit before any
/// proposal. Arrival judges only what a request breaks, so bob's removal
/// of his own client is accepted; every Commit is still held to the
/// limit, and alice's Commit of it is refused.
#[tokio::test]
async fn removal_in_a_room_already_below_a_minimum_is_left_to_the_commit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = mls_rs_room_with(
        &hub,
        ROOM_ID,
        b"group-already-below",
        roles_with_minimums(0, 3),
        base_room_policy(),
    )
    .await;
    let own = bytes(
        &room
            .bob
            .propose_remove(LEAF_BOB, EMPTY_SAFE_AAD.to_vec())
            .unwrap(),
    );
    assert_accepted(&hub, &b(), &[&own], NOW).await;
    room.alice
        .process_incoming_message(MlsMessage::from_bytes(&own).unwrap())
        .unwrap();
    let prepared = prepare_commit(&mut room.alice);
    let refused = hub.update(ROOM_ID, &a(), &prepared.request).await.unwrap();
    assert_eq!(response(&refused).0, UpdateResult::NotAllowed);
    close_hub(store, hub).await;
}

/// Bead mimid-hehk.46, step 2: the hub's own removal of bob
/// ([`Hub::remove_user`]) is judged as a member's would be, so where the
/// member role needs two active participants it is refused, and nothing
/// is pending; with no minimum it is accepted.
#[tokio::test]
async fn operator_removal_below_a_role_minimum_is_refused() {
    for (minimum_active, accepted) in [(2, false), (0, true)] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let (store, hub) = open_hub(&path).await;
        let _room = mls_rs_room_with(
            &hub,
            ROOM_ID,
            b"group-operator-minimum",
            roles_with_minimums(0, minimum_active),
            base_room_policy(),
        )
        .await;
        let answer = hub
            .remove_user(ROOM_ID, BOB, Removal::Remove)
            .await
            .unwrap();
        let (result, description) = response(&answer);
        assert_eq!(
            matches!(result, UpdateResult::Success { .. }),
            accepted,
            "{description}"
        );
        let pending = store.pending_proposals(ROOM_ID, 1).await.unwrap();
        assert_eq!(pending.is_empty(), !accepted);
        close_hub(store, hub).await;
    }
}
