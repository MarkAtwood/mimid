//! One end-to-end test per refusal reason of decision mimid-1wgh.354
//! (bead mimid-1wgh.55.10): the hub refuses a real MLS request, a peer on
//! the #190 profile gets the reason's URI, and a protocol-07 peer gets
//! the same response in protocol-07's bytes (`common/refusal.rs`).
//!
//! Oracle: the reason names of decision mimid-1wgh.354, written out here;
//! each request is built by a mimi-mls Member, by mls-rs, or by the hub's
//! own key as the room's external sender, and breaks the rule its case
//! names (room-policy-04, protocol-07 §5.3, or the decision cited).
//!
//! Where each reason is tested:
//!
//! - wrong-group, safe-aad-malformed, invalid-mls, from-domain-mismatch:
//!   `wire_profile_update.rs`.
//! - policy-with-participant-change, pending-proposals-omitted:
//!   `joint_mls_vectors.rs`.
//! - external-commit-with-pending-proposals, frank-aad-dropped,
//!   group-info-embeds-ratchet-tree, client-not-authorized:
//!   `hub_update.rs`.
//! - field-too-long: `hub_field_limits.rs`.
//! - ratchet-tree-unreachable: `hub_welcome_tree.rs`.
//! - app-data-update-unknown-component, app-data-update-remove-absent,
//!   app-data-update-conflict, room-uri-not-room-id:
//!   `hub_app_data_update_proposals.rs`.
//! - component-removal: `hub_room_policy_required.rs`.
//! - group-context-extensions: `hub_didwebvh.rs`.
//! - Every other reachable reason: here.
//!
//! Not reachable from the wire, so not tested end to end; each is a
//! guard against a state or input that MLS validation or an earlier check
//! already excludes:
//!
//! - not-a-commit: the UpdateRequest decoder refuses a bundle whose
//!   Commit arm holds anything but a PublicMessage commit (decision
//!   mimid-1wgh.5.51), so the request never reaches the Observer.
//! - room-policy-unusable: `Hub::create_room` refuses a malformed policy
//!   component, and a Commit that would write one is refused by room
//!   policy (`decode_policy`) before it is merged.
//! - unexpected-sender: OpenMLS takes a Commit only from a member or a
//!   `new_member_commit` sender, and a `new_member_proposal` sender only
//!   for an Add (RFC 9420 §12.1.8.2; OpenMLS `new_member_credential`),
//!   so neither arm of the check sees anything else.
//! - unknown-proposal-type: every `ProposalKind` the Observer reports is
//!   mapped; the arm is for a variant a later mimi-mls adds.
//! - proposal-ref-missing: the Observer reports a ProposalRef for every
//!   proposal sent on its own (OpenMLS queues it by reference).
//! - unknown-member: room policy finds a leaf's user among the
//!   Observer's members, and MLS refuses a sender or Remove that names a
//!   blank leaf.
//! - self-remove-not-member: a SelfRemove comes only from a member (OpenMLS
//!   validation; an external Commit may not carry one inline).
//! - not-participant, join-code: room policy denies these only for
//!   submitMessage, keyMaterial and groupInfo requests, never for an
//!   update.

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/refusal.rs"]
mod refusal;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use common::*;
use mimi_mls::member::{AppDataUpdate, ExternalSender, Member};
use mimi_mls::observer::Observer;
use mimi_mls::tls_codec::Serialize;
use mimi_mls::{Identity, KeyPackageKind};
use mimi_protocol::component_id::{FRANKING_AGENT, PARTICIPANT_LIST, ROOM_METADATA};
use mimi_protocol::components::apply_commit_op;
use mimi_protocol::{
    IdentifierUri, ParticipantListData, ParticipantListUpdate, RoomMetaData, UpdateResult,
    UserRolePair, Utf8String,
};
use mimi_room_policy::component_id::BASE_ROOM_POLICY;
use mimi_room_policy::{BaseRoomPolicy, Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_server::config::Domain;
use mimid_server::hub::Hub;
use mimid_server::store::Store;
use refusal::assert_reason;
use update::*;

/// A second room on the same hub.
const ROOM_TWO: &str = "mimi://a.example/r/two";
/// A room this hub does not host.
const ELSEWHERE: &str = "mimi://a.example/r/elsewhere";

fn a() -> Domain {
    Domain::try_from("a.example".to_owned()).unwrap()
}

fn b() -> Domain {
    Domain::try_from("b.example".to_owned()).unwrap()
}

/// The capabilities of [`roles_list`]'s role 2, `member`.
const MEMBER: [Capability; 6] = [
    Capability::CAN_ADD_PARTICIPANT,
    Capability::CAN_ADD_OWN_CLIENT,
    Capability::CAN_SEND_MESSAGE,
    Capability::CAN_CHANGE_ROOM_NAME,
    Capability::CAN_CHANGE_ROOM_DESCRIPTION,
    Capability::CAN_CHANGE_ROOM_AVATAR,
];

/// A roles list as [`roles_list`]'s: role 1 `banned` with nothing, role
/// 2 `member` with `capabilities`, taking users from no role to role 2
/// and, with `may_remove`, from role 2 to none, and at most
/// `maximum_participants` participants in role 2.
fn roles(
    capabilities: &[Capability],
    may_remove: bool,
    maximum_participants: Option<u32>,
) -> Vec<u8> {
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
    let mut changes = vec![SingleSourceRoleChangeTargets {
        from_role_index: 0,
        target_role_indexes: vec![ROLE_MEMBER],
    }];
    if may_remove {
        changes.push(SingleSourceRoleChangeTargets {
            from_role_index: ROLE_MEMBER,
            target_role_indexes: vec![0],
        });
    }
    let mut member = role(ROLE_MEMBER, "member", capabilities.to_vec(), changes);
    member.maximum_participants_constraint = maximum_participants;
    RoleData {
        roles: vec![role(1, "banned", vec![], vec![]), member],
    }
    .tls_serialize_detached()
    .unwrap()
}

/// An AppDataUpdate of `participant_list` adding `added` in role 2 and
/// removing the entries at `removed` (protocol-07 §7.5).
fn list_update(added: &[&[u8]], removed: &[u32]) -> AppDataUpdate {
    AppDataUpdate::Update {
        component_id: PARTICIPANT_LIST,
        update: ParticipantListUpdate {
            changed_role_participants: vec![],
            removed_indices: removed.to_vec(),
            added_participants: added
                .iter()
                .map(|user| UserRolePair {
                    user: user.to_vec(),
                    role_index: ROLE_MEMBER,
                })
                .collect(),
        }
        .tls_serialize_detached()
        .unwrap(),
    }
}

/// An AppDataUpdate replacing the `base_room_policy` with `base`.
fn base_update(base: &BaseRoomPolicy) -> AppDataUpdate {
    AppDataUpdate::Update {
        component_id: BASE_ROOM_POLICY,
        update: base.tls_serialize_detached().unwrap(),
    }
}

/// A KeyPackage of a new client of `user`.
fn key_package(user: &[u8]) -> Vec<u8> {
    Identity::generate(user, mimi_mls::Store::open_in_memory().unwrap())
        .unwrap()
        .key_package(KeyPackageKind::OneTime)
        .unwrap()
}

/// `identity`'s Commit in `group`, adding `adds`, removing the leaves at
/// `removes` and applying `updates`, as an UpdateRequest. The Commit is
/// left pending: the caller merges or clears it.
fn commit(
    group: &mut Member,
    identity: &Identity,
    adds: &[&[u8]],
    removes: &[u32],
    updates: &[AppDataUpdate],
) -> Vec<u8> {
    let bundle = group
        .commit(identity, adds, removes, updates, apply_commit_op)
        .unwrap();
    let tree = group.ratchet_tree().unwrap();
    commit_request(
        &bundle.commit,
        bundle.welcome.as_deref(),
        &bundle.group_info,
        &tree,
    )
}

/// A store and the hub on it, in a directory that lives as long as they.
struct Hosted {
    _dir: tempfile::TempDir,
    store: Store,
    hub: Hub,
}

async fn hosted() -> Hosted {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    Hosted {
        _dir: dir,
        store,
        hub,
    }
}

/// Commits and proposals from members of an ordinary room, listing alice
/// and bob in role 2 ([`roles_list`]).
#[tokio::test]
async fn refusals_in_an_ordinary_room() {
    let Hosted { _dir, store, hub } = hosted().await;
    let (mut room, group_info, tree) = member_group(
        &hub,
        b"group-reasons",
        &members_list(&[ALICE, BOB]),
        base_room_policy(),
    );
    hub.create_room(ROOM_ID, ALICE, &group_info, &tree)
        .await
        .unwrap();
    let MemberRoom {
        alice,
        alice_group,
        bob,
        bob_group,
    } = &mut room;

    // room-policy-04 §8.1.2: removing bob's client without removing bob
    // is a kick, and role 2 lacks canKick.
    let kick = commit(alice_group, alice, &[], &[1], &[]);
    alice_group.clear_pending_commit(alice).unwrap();
    assert_reason(&store, ROOM_ID, &a(), &kick, "membership-not-authorized").await;

    // room-policy-04 §8.2: a new room_subject needs canChangeRoomSubject,
    // which role 2 lacks; room_uri is the room's ID (decision
    // mimid-1wgh.351).
    let metadata = RoomMetaData {
        room_uri: IdentifierUri::new(ROOM_ID).unwrap(),
        room_name: Utf8String::default(),
        room_descriptions: vec![],
        room_avatar: IdentifierUri::new("").unwrap(),
        room_subject: Utf8String::new("lunch").unwrap(),
        room_mood: Utf8String::default(),
    };
    let subject = AppDataUpdate::Update {
        component_id: ROOM_METADATA,
        update: metadata.tls_serialize_detached().unwrap(),
    };
    let request = commit(alice_group, alice, &[], &[], &[subject]);
    alice_group.clear_pending_commit(alice).unwrap();
    assert_reason(&store, ROOM_ID, &a(), &request, "capability-missing").await;

    // The GroupInfo of epoch 1, which the room was created with, sent
    // with a Commit to epoch 2: valid MLS, but not the merged group's.
    let bundle = alice_group
        .commit(alice, &[], &[], &[], apply_commit_op)
        .unwrap();
    alice_group.clear_pending_commit(alice).unwrap();
    let request = commit_request(&bundle.commit, None, &group_info, &tree);
    assert_reason(&store, ROOM_ID, &a(), &request, "group-info-invalid").await;

    // A participant_list update that is not a ParticipantListUpdate.
    let garbled = bob_group
        .propose_app_data_update(
            bob,
            &AppDataUpdate::Update {
                component_id: PARTICIPANT_LIST,
                update: vec![0xff],
            },
        )
        .unwrap();
    let request = proposal_request(&garbled, &[]);
    assert_reason(&store, ROOM_ID, &b(), &request, "component-update-invalid").await;

    // Decision mimid-1wgh.6.3: franking_agent stays the hub's.
    let franking = bob_group
        .propose_app_data_update(
            bob,
            &AppDataUpdate::Update {
                component_id: FRANKING_AGENT,
                update: franking_agent(hub.signature_public_key(), HUB_IDENTITY),
            },
        )
        .unwrap();
    let request = proposal_request(&franking, &[]);
    assert_reason(&store, ROOM_ID, &b(), &request, "hub-component").await;

    // Decision mimid-1wgh.6.46: the hub, the room's only external sender,
    // proposes a Remove or a participant_list update for its operator,
    // nothing else. Here an AppDataUpdate of room_metadata, signed with
    // the hub's key.
    let secret = store.hub_secret().await.unwrap().unwrap();
    let signer = mimi_mls::label::SignatureKeyPair::from_raw(
        &secret.signature_private_key,
        &secret.signature_public_key,
    )
    .unwrap();
    let mls = mimi_mls::Store::open_in_memory().unwrap();
    let observer = Observer::from_group_info(&mls, &group_info, Some(&tree))
        .unwrap()
        .observer;
    let external = observer
        .external_app_data_update(
            &signer,
            0,
            &AppDataUpdate::Update {
                component_id: ROOM_METADATA,
                update: ROOM_ID_METADATA.to_vec(),
            },
        )
        .unwrap();
    let request = proposal_request(&external, &[]);
    assert_reason(&store, ROOM_ID, &a(), &request, "external-sender-proposal").await;

    // The test's own hub still accepts alice's next Commit: nothing above
    // was written.
    let request = commit(alice_group, alice, &[], &[], &[]);
    let answer = hub.update(ROOM_ID, &a(), &request).await.unwrap();
    assert!(matches!(response(&answer).0, UpdateResult::Success { .. }));
    close_hub(store, hub).await;
}

/// alice adds a client of her own, or carol, to a room whose base policy
/// or roles limit the room's size (room-policy-04 §3, §5).
#[tokio::test]
async fn refusals_for_the_size_of_the_room() {
    let base = |change: fn(&mut BaseRoomPolicy)| {
        let mut base = base_policy();
        change(&mut base);
        base.tls_serialize_detached().unwrap()
    };
    let cases = [
        // Three clients, two allowed.
        (
            "too-many-clients",
            roles_list(),
            base(|base| base.max_clients = Some(2)),
            ALICE,
        ),
        // alice's second client.
        (
            "multi-device",
            roles_list(),
            base(|base| base.multi_device = false.into()),
            ALICE,
        ),
        // Three users, two allowed.
        (
            "too-many-users",
            roles_list(),
            base(|base| base.max_users = Some(2)),
            CAROL,
        ),
        // Three participants in role 2, whose maximum is two.
        (
            "participant-constraint",
            roles(&MEMBER, false, Some(2)),
            base_room_policy(),
            CAROL,
        ),
    ];
    for (code, roles, base, user) in cases {
        let Hosted { _dir, store, hub } = hosted().await;
        let (mut room, group_info, tree) = member_group_with(
            &hub,
            b"group-size",
            &members_list(&[ALICE, BOB]),
            roles,
            base,
        );
        hub.create_room(ROOM_ID, ALICE, &group_info, &tree)
            .await
            .unwrap();
        let key_package = key_package(user);
        let updates = if user == CAROL {
            vec![list_update(&[CAROL], &[])]
        } else {
            vec![]
        };
        let request = commit(
            &mut room.alice_group,
            &room.alice,
            &[&key_package],
            &[],
            &updates,
        );
        assert_reason(&store, ROOM_ID, &a(), &request, code).await;
        close_hub(store, hub).await;
    }
}

/// Commits that change the room's roles, membership style or participants
/// where role 2 may remove participants and change the policy
/// (room-policy-04 §3, §5, §8.1, §8.6).
#[tokio::test]
async fn refusals_of_policy_changes() {
    let Hosted { _dir, store, hub } = hosted().await;
    let capabilities = [
        &MEMBER[..],
        &[
            Capability::CAN_REMOVE_PARTICIPANT,
            Capability::CAN_CHANGE_ROLE_DEFINITIONS,
            Capability::CAN_CHANGE_ROOM_MEMBERSHIP_STYLE,
        ],
    ]
    .concat();
    let (mut room, group_info, tree) = member_group_with(
        &hub,
        b"group-policy",
        &members_list(&[ALICE, BOB]),
        roles(&capabilities, true, None),
        base_room_policy(),
    );
    hub.create_room(ROOM_ID, ALICE, &group_info, &tree)
        .await
        .unwrap();
    let MemberRoom {
        alice, alice_group, ..
    } = &mut room;

    // room-policy-04 §8.1.2: bob leaves the list, his client stays.
    let request = commit(alice_group, alice, &[], &[], &[list_update(&[], &[1])]);
    alice_group.clear_pending_commit(alice).unwrap();
    assert_reason(
        &store,
        ROOM_ID,
        &a(),
        &request,
        "removed-user-keeps-clients",
    )
    .await;

    // room-policy-04 §5: a fixed-membership room's roles may not hold
    // canAddParticipant, and role 2 does.
    let fixed = BaseRoomPolicy {
        fixed_membership: true.into(),
        ..base_policy()
    };
    let request = commit(alice_group, alice, &[], &[], &[base_update(&fixed)]);
    alice_group.clear_pending_commit(alice).unwrap();
    assert_reason(&store, ROOM_ID, &a(), &request, "roles-list-invalid").await;

    // room-policy-04 §5: a parent-dependent room "is always hosted on the
    // same Hub as the parent room", whether it was created so or became
    // so by a Commit (bead mimid-cx3l).
    let child = BaseRoomPolicy {
        parent_dependant: true.into(),
        parent_room: vec![mimi_room_policy::Uri::new(ELSEWHERE).unwrap()],
        ..base_policy()
    };
    let request = commit(alice_group, alice, &[], &[], &[base_update(&child)]);
    alice_group.clear_pending_commit(alice).unwrap();
    assert_reason(&store, ROOM_ID, &a(), &request, "parent-room-not-hosted").await;

    // Nor is a room its own parent.
    let own = BaseRoomPolicy {
        parent_room: vec![mimi_room_policy::Uri::new(ROOM_ID).unwrap()],
        ..child
    };
    let request = commit(alice_group, alice, &[], &[], &[base_update(&own)]);
    alice_group.clear_pending_commit(alice).unwrap();
    assert_reason(&store, ROOM_ID, &a(), &request, "parent-room-not-hosted").await;
    close_hub(store, hub).await;
}

/// The roles of a room whose role 2 may also change its membership
/// style, so that a Commit can make it parent-dependent (room-policy-04
/// §5, §8.6).
fn style_roles() -> Vec<u8> {
    let capabilities = [&MEMBER[..], &[Capability::CAN_CHANGE_ROOM_MEMBERSHIP_STYLE]].concat();
    roles(&capabilities, false, None)
}

/// A room listing alice, bob and carol becomes parent-dependent on a
/// hosted room that lists only alice and bob (room-policy-04 §5;
/// decision mimid-1wgh.110; bead mimid-cx3l).
#[tokio::test]
async fn refusal_of_becoming_dependent_on_a_parent_without_a_participant() {
    let Hosted { _dir, store, hub } = hosted().await;
    let _parent = member_room(&hub, ROOM_ID, b"group-parent").await;
    let (mut room, group_info, tree) = member_group_with(
        &hub,
        b"group-child",
        &members_list(&[ALICE, BOB, CAROL]),
        style_roles(),
        base_room_policy(),
    );
    hub.create_room(ROOM_TWO, ALICE, &group_info, &tree)
        .await
        .unwrap();
    let request = commit(
        &mut room.alice_group,
        &room.alice,
        &[],
        &[],
        &[base_update(&child_policy(ROOM_ID))],
    );
    assert_reason(&store, ROOM_TWO, &a(), &request, "not-in-parent").await;
    close_hub(store, hub).await;
}

/// A room listing alice and bob becomes parent-dependent on a hosted
/// room that lists them both, which room-policy-04 §5 allows (decision
/// mimid-1wgh.110); and the parent's rules then hold for it as for a
/// room created so (bead mimid-cx3l).
#[tokio::test]
async fn a_room_may_become_dependent_on_a_hosted_parent() {
    let Hosted { _dir, store, hub } = hosted().await;
    let _parent = member_room(&hub, ROOM_ID, b"group-parent").await;
    let (mut room, group_info, tree) = member_group_with(
        &hub,
        b"group-child",
        &members_list(&[ALICE, BOB]),
        style_roles(),
        base_room_policy(),
    );
    hub.create_room(ROOM_TWO, ALICE, &group_info, &tree)
        .await
        .unwrap();
    let MemberRoom {
        alice, alice_group, ..
    } = &mut room;
    let request = commit(
        alice_group,
        alice,
        &[],
        &[],
        &[base_update(&child_policy(ROOM_ID))],
    );
    let answer = hub.update(ROOM_TWO, &a(), &request).await.unwrap();
    assert!(
        matches!(response(&answer).0, UpdateResult::Success { .. }),
        "{:?}",
        response(&answer)
    );
    alice_group.merge_pending_commit(alice).unwrap();

    let carol = key_package(CAROL);
    let request = commit(
        alice_group,
        alice,
        &[&carol],
        &[],
        &[list_update(&[CAROL], &[])],
    );
    assert_reason(&store, ROOM_TWO, &a(), &request, "not-in-parent").await;
    close_hub(store, hub).await;
}

/// [`base_policy`] for a room dependent on `parent_id`
/// (room-policy-04 §5).
fn child_policy(parent_id: &str) -> BaseRoomPolicy {
    BaseRoomPolicy {
        parent_dependant: true.into(),
        parent_room: vec![mimi_room_policy::Uri::new(parent_id).unwrap()],
        ..base_policy()
    }
}

/// A parent-dependent room adds carol, whom its parent does not list
/// (room-policy-04 §5; decision mimid-1wgh.110).
#[tokio::test]
async fn refusal_of_a_participant_outside_the_parent() {
    let Hosted { _dir, store, hub } = hosted().await;
    let _parent = member_room(&hub, ROOM_ID, b"group-parent").await;
    let mut child =
        member_room_with_base(&hub, ROOM_TWO, b"group-child", child_room_policy(ROOM_ID)).await;
    let carol = key_package(CAROL);
    let request = commit(
        &mut child.alice_group,
        &child.alice,
        &[&carol],
        &[],
        &[list_update(&[CAROL], &[])],
    );
    assert_reason(&store, ROOM_TWO, &a(), &request, "not-in-parent").await;
    close_hub(store, hub).await;
}

/// alice, alone in a fixed-membership room she is creating, as
/// `Room/create` makes one (room-policy-04 §5; decision mimid-1wgh.89):
/// her group in epoch 1, hosted as `room_id`.
async fn fixed_room(hub: &Hub, room_id: &str, group_id: &[u8]) -> (Identity, Member) {
    let alice = Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let senders = [ExternalSender {
        signature_key: hub.signature_public_key().to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let base = BaseRoomPolicy {
        fixed_membership: true.into(),
        ..base_policy()
    };
    // §5: no role of a fixed-membership room holds canAddParticipant.
    let components = components_with(
        hub,
        &members_list(&[ALICE]),
        roles(&MEMBER[1..], false, None),
        base.tls_serialize_detached().unwrap(),
    );
    let mut group = Member::create(&alice, group_id, &senders, &components).unwrap();
    let bundle = group.commit(&alice, &[], &[], &[], no_components).unwrap();
    group.merge_pending_commit(&alice).unwrap();
    let tree = group.ratchet_tree().unwrap();
    hub.create_room(room_id, ALICE, &bundle.group_info, &tree)
        .await
        .unwrap();
    (alice, group)
}

/// room-policy-04 §5's fixed-membership rules: once alice has added bob,
/// no one joins and no one leaves, and a second room for alice and bob
/// cannot be made.
#[tokio::test]
async fn refusals_in_fixed_membership_rooms() {
    let Hosted { _dir, store, hub } = hosted().await;
    let (alice, mut group) = fixed_room(&hub, ROOM_ID, b"group-fixed-one").await;
    let bob = key_package(BOB);
    let request = commit(
        &mut group,
        &alice,
        &[&bob],
        &[],
        &[list_update(&[BOB], &[])],
    );
    let answer = hub.update(ROOM_ID, &a(), &request).await.unwrap();
    assert!(
        matches!(response(&answer).0, UpdateResult::Success { .. }),
        "{:?}",
        response(&answer)
    );
    group.merge_pending_commit(&alice).unwrap();

    let carol = key_package(CAROL);
    let request = commit(
        &mut group,
        &alice,
        &[&carol],
        &[],
        &[list_update(&[CAROL], &[])],
    );
    group.clear_pending_commit(&alice).unwrap();
    assert_reason(&store, ROOM_ID, &a(), &request, "fixed-membership-add").await;

    // bob is participant 1 and leaf 1.
    let request = commit(&mut group, &alice, &[], &[1], &[list_update(&[], &[1])]);
    group.clear_pending_commit(&alice).unwrap();
    assert_reason(&store, ROOM_ID, &a(), &request, "fixed-membership-removal").await;

    let (alice, mut group) = fixed_room(&hub, ROOM_TWO, b"group-fixed-two").await;
    let bob = key_package(BOB);
    let request = commit(
        &mut group,
        &alice,
        &[&bob],
        &[],
        &[list_update(&[BOB], &[])],
    );
    assert_reason(
        &store,
        ROOM_TWO,
        &a(),
        &request,
        "fixed-membership-room-exists",
    )
    .await;
    close_hub(store, hub).await;
}

/// bob, listed in the banned role 1, commits (protocol-07 §5.3: "MUST
/// prevent any of those clients from sending Commit messages").
#[tokio::test]
async fn refusal_of_a_banned_users_commit() {
    let Hosted { _dir, store, hub } = hosted().await;
    let participants = ParticipantListData {
        participants: vec![
            UserRolePair {
                user: ALICE.to_vec(),
                role_index: ROLE_MEMBER,
            },
            UserRolePair {
                user: BOB.to_vec(),
                role_index: 1,
            },
        ],
    };
    let (mut room, group_info, tree) =
        member_group(&hub, b"group-banned", &participants, base_room_policy());
    hub.create_room(ROOM_ID, ALICE, &group_info, &tree)
        .await
        .unwrap();
    let request = commit(&mut room.bob_group, &room.bob, &[], &[], &[]);
    assert_reason(&store, ROOM_ID, &b(), &request, "removed-or-banned").await;
    close_hub(store, hub).await;
}

/// bob proposes an Update whose credential names another user (decision
/// mimid-1wgh.6.1). His identity is reloaded under the other name from
/// the same key store, as `Identity::load` allows.
#[tokio::test]
async fn refusal_of_an_identity_change() {
    let Hosted {
        _dir: dir,
        store,
        hub,
    } = hosted().await;
    let keys = dir.path().join("bob-keys.sqlite");
    let alice = Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let bob = Identity::generate(BOB, mimi_mls::Store::open(&keys).unwrap()).unwrap();
    let senders = [ExternalSender {
        signature_key: hub.signature_public_key().to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let components = components(&hub, &members_list(&[ALICE, BOB]));
    let mut alice_group = Member::create(&alice, b"group-rename", &senders, &components).unwrap();
    let bundle = alice_group
        .commit(
            &alice,
            &[&bob.key_package(KeyPackageKind::OneTime).unwrap()],
            &[],
            &[],
            no_components,
        )
        .unwrap();
    alice_group.merge_pending_commit(&alice).unwrap();
    let tree = alice_group.ratchet_tree().unwrap();
    let mut bob_group = Member::join_welcome(&bob, bundle.welcome.as_deref().unwrap(), Some(&tree))
        .unwrap()
        .member;
    hub.create_room(ROOM_ID, ALICE, &bundle.group_info, &tree)
        .await
        .unwrap();

    let renamed = Identity::load(
        b"mimi://b.example/u/mallory",
        bob.signature_public_key(),
        mimi_mls::Store::open(&keys).unwrap(),
    )
    .unwrap();
    let update = bob_group.propose_credential_update(&renamed).unwrap();
    let request = proposal_request(&update, &[]);
    assert_reason(&store, ROOM_ID, &b(), &request, "identity-change").await;
    close_hub(store, hub).await;
}

/// Proposals mls-rs makes that the hub never accepts: a PreSharedKey
/// (decision mimid-1wgh.6.2) and a proposal type it does not know.
#[tokio::test]
async fn refusals_of_proposal_types() {
    let Hosted { _dir, store, hub } = hosted().await;
    let mut room = mls_rs_room(&hub, ROOM_ID, b"group-types").await;
    let psk = room
        .bob
        .propose_resumption_psk(1, EMPTY_SAFE_AAD.to_vec())
        .unwrap()
        .to_bytes()
        .unwrap();
    let request = proposal_request(&psk, &[]);
    assert_reason(&store, ROOM_ID, &b(), &request, "pre-shared-key").await;

    // A private-use ProposalType (RFC 9420 §17.4).
    let custom = mls_rs::group::proposal::CustomProposal::new(
        mls_rs::group::proposal::ProposalType::new(0xf0f0),
        vec![],
    );
    let custom = room
        .bob
        .propose_custom(custom, EMPTY_SAFE_AAD.to_vec())
        .unwrap()
        .to_bytes()
        .unwrap();
    let request = proposal_request(&custom, &[]);
    assert_reason(&store, ROOM_ID, &b(), &request, "unsupported-proposal").await;
    close_hub(store, hub).await;
}
