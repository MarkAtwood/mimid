//! The default room policy of [`Agent::host_room`] (decision
//! mimid-1wgh.56), and the self room's (decision mimid-1wgh.230), under
//! the hub's own authorization
//! (`mimid_server::hub::policy`, the hub's single authorization point).
//!
//! The room is the one `host_room` makes: the `roles_list` and the
//! creator's `participant_list` entry are the bytes it encodes, decoded
//! again as the hub decodes them, with a second user added as
//! [`Agent::invite`] adds one (role 2).
//!
//! Oracle: each expected outcome is worked by hand from the room-policy-04
//! section named in the test, not computed from the code under test: who
//! holds which capability is read off decision mimid-1wgh.56, and the
//! denial is the one §8.1, §8.2 or §8.6 gives for a role without it.
//!
//! [`Agent::host_room`]: super::Agent::host_room
//! [`Agent::invite`]: super::Agent::invite

use std::collections::{BTreeMap, BTreeSet};

use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_protocol::component_id::{PARTICIPANT_LIST, ROOM_METADATA};
use mimi_protocol::{
    ParticipantListData, ParticipantListUpdate, RoomMetaData, UserRolePair, Utf8String,
};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};
use mimi_room_policy::{
    BaseRoomPolicy, Capability, Denied as RoomDenied, MembershipAction, PreAuthData, RoleData,
};
use mimid_server::hub::policy::{
    AppDataOp, Commit, Committer, Denied, Origin, Proposal, ProposalKind, ProposalSender,
    RoomState, authorize_commit, authorize_proposal,
};

use super::{
    ADMIN_ROLE, ROLE, closed, default_base_policy, default_roles, open_join_role, opened,
    participant_list, room_metadata, self_base_policy, self_roles,
};

const ALICE: &[u8] = b"mimi://a.example/u/alice";
const BOB: &[u8] = b"mimi://b.example/u/bob";
const CAROL: &[u8] = b"mimi://c.example/u/carol";
/// Leaves and participant-list indexes: alice created the room (leaf 0,
/// index 0), bob was invited (leaf 1, index 1), carol too (leaf 2, index
/// 2).
const L_ALICE: u32 = 0;
const L_BOB: u32 = 1;
const L_CAROL: u32 = 2;
const I_ALICE: u32 = 0;
const I_BOB: u32 = 1;
const ROOM: &str = "mimi://a.example/r/lunch";

/// The room `host_room` makes, named "Lunch", after alice invited bob and
/// carol.
fn hosted_room() -> RoomState {
    let roles =
        RoleData::tls_deserialize_exact(default_roles().tls_serialize_detached().unwrap()).unwrap();
    let base = BaseRoomPolicy::tls_deserialize_exact(
        default_base_policy().tls_serialize_detached().unwrap(),
    )
    .unwrap();
    let alice = std::str::from_utf8(ALICE).unwrap();
    let mut participants =
        ParticipantListData::tls_deserialize_exact(participant_list(alice, ADMIN_ROLE).unwrap())
            .unwrap();
    for user in [BOB, CAROL] {
        participants.participants.push(UserRolePair {
            user: user.to_vec(),
            role_index: ROLE,
        });
    }
    RoomState {
        room_id: ROOM.to_owned(),
        roles,
        preauth: PreAuthData::default(),
        base,
        participants,
        members: BTreeMap::from([
            (L_ALICE, ALICE.to_vec()),
            (L_BOB, BOB.to_vec()),
            (L_CAROL, CAROL.to_vec()),
        ]),
        room_metadata: Some(room_metadata(ROOM, "Lunch").unwrap()),
        open: false,
    }
}

fn commit_by(leaf_index: u32, kinds: Vec<ProposalKind>) -> Commit {
    Commit {
        committer: Committer::Member { leaf_index },
        path_identity_changed: false,
        proposals: kinds
            .into_iter()
            .map(|kind| Proposal {
                kind,
                origin: Origin::Inline,
            })
            .collect(),
        did_webvh_required_removes: BTreeSet::new(),
    }
}

fn participant_update(removed: &[u32], changed: &[(u32, u32)]) -> ProposalKind {
    let update = ParticipantListUpdate {
        changed_role_participants: changed
            .iter()
            .map(
                |&(user_index, role_index)| mimi_protocol::UserindexRolePair {
                    user_index,
                    role_index,
                },
            )
            .collect(),
        removed_indices: removed.to_vec(),
        added_participants: vec![],
    };
    ProposalKind::AppDataUpdate {
        component_id: PARTICIPANT_LIST,
        op: AppDataOp::Update(update.tls_serialize_detached().unwrap()),
    }
}

fn missing(role_index: u32, capability: Capability) -> RoomDenied {
    RoomDenied::MissingCapability {
        role_index,
        capability,
    }
}

/// The creator is listed with the admin role, and the roles are 1
/// "banned", 2 "member" and 3 "admin" (decision mimid-1wgh.56).
#[test]
fn the_creator_is_the_admin() {
    let room = hosted_room();
    assert_eq!(room.participants.participants[0].user, ALICE);
    assert_eq!(room.participants.participants[0].role_index, 3);
    let names: Vec<(u32, &str)> = room
        .roles
        .roles
        .iter()
        .map(|r| (r.role_index, r.role_name.as_str()))
        .collect();
    assert_eq!(names, [(1, "banned"), (2, "member"), (3, "admin")]);
}

/// room-policy-04 §8.1.2 canKick: removing another participant's client
/// without changing the participant list. The admin holds it; a member
/// does not, whether it kicks the admin or another member, in a Commit or
/// in a standalone proposal.
#[test]
fn the_creator_can_kick_and_a_member_cannot() {
    let room = hosted_room();
    let kick = |leaf_index| ProposalKind::Remove { leaf_index };
    authorize_commit(&room, &commit_by(L_ALICE, vec![kick(L_BOB)])).unwrap();
    authorize_proposal(
        &room,
        &kick(L_BOB),
        &ProposalSender::Member { leaf_index: 0 },
    )
    .unwrap();
    for target in [L_ALICE, L_CAROL] {
        let denied = Denied::Membership {
            action: MembershipAction::Kick,
            reason: missing(2, Capability::CAN_KICK),
        };
        assert_eq!(
            authorize_commit(&room, &commit_by(L_BOB, vec![kick(target)])),
            Err(denied.clone()),
            "bob kicks leaf {target}"
        );
        assert_eq!(
            authorize_proposal(
                &room,
                &kick(target),
                &ProposalSender::Member { leaf_index: L_BOB }
            ),
            Err(denied),
            "bob proposes to kick leaf {target}"
        );
    }
}

/// room-policy-04 §8.1.2 canRemoveParticipant and §8.1.3 canBan: the admin
/// removes or bans a member (its list entry and its client, in one Commit);
/// a member can do neither to the admin.
#[test]
fn the_creator_can_remove_and_ban_and_a_member_cannot() {
    let room = hosted_room();
    let remove_bob = vec![
        participant_update(&[I_BOB], &[]),
        ProposalKind::Remove { leaf_index: L_BOB },
    ];
    authorize_commit(&room, &commit_by(L_ALICE, remove_bob)).unwrap();
    let ban_bob = vec![
        participant_update(&[], &[(I_BOB, 1)]),
        ProposalKind::Remove { leaf_index: L_BOB },
    ];
    authorize_commit(&room, &commit_by(L_ALICE, ban_bob)).unwrap();

    let remove_alice = vec![
        participant_update(&[I_ALICE], &[]),
        ProposalKind::Remove {
            leaf_index: L_ALICE,
        },
    ];
    assert_eq!(
        authorize_commit(&room, &commit_by(L_BOB, remove_alice)),
        Err(Denied::Membership {
            action: MembershipAction::RemoveParticipant { from_role_index: 3 },
            reason: missing(2, Capability::CAN_REMOVE_PARTICIPANT),
        })
    );
    let ban_alice = vec![
        participant_update(&[], &[(I_ALICE, 1)]),
        ProposalKind::Remove {
            leaf_index: L_ALICE,
        },
    ];
    // §8.1.3: a ban is a role change to 1, authorized by canChangeUserRole
    // or canBan; the member holds neither (decision mimid-1wgh.3.26).
    assert_eq!(
        authorize_commit(&room, &commit_by(L_BOB, ban_alice)),
        Err(Denied::Membership {
            action: MembershipAction::ChangeUserRole {
                from_role_index: 3,
                target_role_index: 1
            },
            reason: missing(2, Capability::CAN_CHANGE_USER_ROLE),
        })
    );
}

/// room-policy-04 §8.1.2 canRemoveSelf consults the holder's own role's
/// transitions: the admin's (3, [0, ...]) entry lets the creator leave, as
/// mimid-agent's protocol-07 §3.5 leave does (SelfRemove and the list
/// removal, committed by another member by reference).
#[test]
fn the_creator_can_leave() {
    let room = hosted_room();
    let by_alice = |kind| Proposal {
        kind,
        origin: Origin::ByReference(ProposalSender::Member {
            leaf_index: L_ALICE,
        }),
    };
    let leave = Commit {
        committer: Committer::Member { leaf_index: L_BOB },
        path_identity_changed: false,
        proposals: vec![
            by_alice(ProposalKind::SelfRemove),
            by_alice(participant_update(&[I_ALICE], &[])),
        ],
        did_webvh_required_removes: BTreeSet::new(),
    };
    authorize_commit(&room, &leave).unwrap();
}

/// room-policy-04 §3: a `roles_list` update replaces the role list, and
/// §8.6 canChangeRoleDefinitions authorizes it. The update here is the one
/// a member would send to give itself canKick: the default roles with
/// canKick added to role 2. The admin may send it.
#[test]
fn the_creator_can_change_role_definitions() {
    let room = hosted_room();
    authorize_commit(&room, &commit_by(L_ALICE, vec![member_gets_kick()])).unwrap();
}

/// Bug mimid-y2hi: room-policy-04 §8.6 canChangeRoleDefinitions is the
/// admin's alone. A member's Commit or proposal that gives the member role
/// canKick is refused for lacking it; the same Commit from the admin is
/// accepted (above). The member then still cannot kick (§8.1.2).
#[test]
fn a_member_cannot_change_role_definitions() {
    let room = hosted_room();
    let denied = Err(Denied::Capability(missing(
        2,
        Capability::CAN_CHANGE_ROLE_DEFINITIONS,
    )));
    assert_eq!(
        authorize_commit(&room, &commit_by(L_BOB, vec![member_gets_kick()])).map(drop),
        denied
    );
    assert_eq!(
        authorize_proposal(
            &room,
            &member_gets_kick(),
            &ProposalSender::Member { leaf_index: L_BOB }
        ),
        denied
    );
}

/// Bug mimid-y2hi: the member role holds none of the admin-grade
/// capabilities of room-policy-04 §8.1.2, §8.1.3, §8.2 and §8.6.
#[test]
fn the_member_role_holds_no_admin_capability() {
    let room = hosted_room();
    let member = room.roles.role(ROLE).unwrap();
    for capability in [
        Capability::CAN_REMOVE_PARTICIPANT,
        Capability::CAN_KICK,
        Capability::CAN_BAN,
        Capability::CAN_UN_BAN,
        Capability::CAN_CHANGE_USER_ROLE,
        Capability::CAN_CHANGE_OWN_ROLE,
        Capability::CAN_CHANGE_ROOM_NAME,
        Capability::CAN_CHANGE_ROOM_DESCRIPTION,
        Capability::CAN_CHANGE_ROOM_AVATAR,
        Capability::CAN_CHANGE_ROOM_SUBJECT,
        Capability::CAN_CHANGE_ROOM_MOOD,
        Capability::CAN_CHANGE_ROOM_MEMBERSHIP_STYLE,
        Capability::CAN_CHANGE_ROLE_DEFINITIONS,
        Capability::CAN_CHANGE_PREAUTHORIZED_USER_LIST,
        Capability::CAN_DESTROY_ROOM,
        Capability::CAN_SEND_MLS_REINIT_PROPOSAL,
    ] {
        assert!(
            !member.role_capabilities.contains(&capability),
            "member holds {capability:?}"
        );
    }
}

/// Bead mimid-14bu: room-policy-04 §8.3 canReportAbuse ("the holder can
/// report a franked instant message as abusive") is held by both the
/// member and the admin role, so any participant of a default room may
/// report.
#[test]
fn members_and_the_admin_may_report_abuse() {
    let room = hosted_room();
    for role_index in [ROLE, ADMIN_ROLE] {
        room.roles
            .authorize_capability(role_index, Capability::CAN_REPORT_ABUSE)
            .unwrap_or_else(|e| panic!("role {role_index}: {e}"));
    }
}

/// The default roles with canKick added to the member role, as a
/// `roles_list` AppDataUpdate.
fn member_gets_kick() -> ProposalKind {
    let mut roles = default_roles();
    roles
        .roles
        .iter_mut()
        .find(|r| r.role_index == ROLE)
        .unwrap()
        .role_capabilities
        .push(Capability::CAN_KICK);
    ProposalKind::AppDataUpdate {
        component_id: ROLES_LIST,
        op: AppDataOp::Update(roles.tls_serialize_detached().unwrap()),
    }
}

/// A `room_metadata` update to the hosted room's metadata, renamed to
/// `name`.
fn rename(room: &RoomState, name: &str) -> ProposalKind {
    let mut metadata =
        RoomMetaData::tls_deserialize_exact(room.room_metadata.as_deref().unwrap()).unwrap();
    metadata.room_name = Utf8String::new(name.to_owned()).unwrap();
    ProposalKind::AppDataUpdate {
        component_id: ROOM_METADATA,
        op: AppDataOp::Update(metadata.tls_serialize_detached().unwrap()),
    }
}

/// room-policy-04 §8.2 canChangeRoomName: the admin holds it and a member
/// does not (decision mimid-1wgh.56 items 2 and 3), so the admin's rename
/// is accepted and a member's refused, in a Commit or a standalone
/// proposal. Rewriting the name it already has changes no field and needs
/// no capability (decision mimid-1wgh.64).
#[test]
fn the_creator_can_rename_the_room_and_a_member_cannot() {
    let room = hosted_room();
    let dinner = rename(&room, "Dinner");
    authorize_commit(&room, &commit_by(L_ALICE, vec![dinner.clone()])).unwrap();
    authorize_proposal(
        &room,
        &dinner,
        &ProposalSender::Member {
            leaf_index: L_ALICE,
        },
    )
    .unwrap();
    let denied = Denied::Capability(missing(2, Capability::CAN_CHANGE_ROOM_NAME));
    assert_eq!(
        authorize_commit(&room, &commit_by(L_BOB, vec![dinner.clone()])),
        Err(denied.clone())
    );
    assert_eq!(
        authorize_proposal(
            &room,
            &dinner,
            &ProposalSender::Member { leaf_index: L_BOB }
        ),
        Err(denied)
    );
    authorize_commit(&room, &commit_by(L_BOB, vec![rename(&room, "Lunch")])).unwrap();
}

/// Decision mimid-1wgh.351: the room_metadata `host_room` encodes names
/// the room's ID as its room_uri, so the hub accepts it as a room's first
/// RoomMetaData (here added to a room that had none) and refuses the
/// same bytes for any other room.
#[test]
fn the_agents_room_metadata_names_the_room() {
    let encoded = room_metadata(ROOM, "Lunch").unwrap();
    let metadata = RoomMetaData::tls_deserialize_exact(&encoded).unwrap();
    assert_eq!(metadata.room_uri.as_str(), ROOM);
    let first = ProposalKind::AppDataUpdate {
        component_id: ROOM_METADATA,
        op: AppDataOp::Update(encoded),
    };
    let mut room = hosted_room();
    room.room_metadata = None;
    authorize_commit(&room, &commit_by(L_ALICE, vec![first.clone()])).unwrap();
    room.room_id = "mimi://a.example/r/dinner".to_owned();
    assert_eq!(
        authorize_commit(&room, &commit_by(L_ALICE, vec![first])),
        Err(Denied::RoomUriNotRoomId)
    );
}

// --- The self room (HostOptions::self_room; decision mimid-1wgh.230) ---

/// alice's self room as `host_room` makes it, with two of her devices in
/// it (leaves 0 and 1).
fn self_room(roles: RoleData, base: BaseRoomPolicy) -> RoomState {
    let roles = RoleData::tls_deserialize_exact(roles.tls_serialize_detached().unwrap()).unwrap();
    let base =
        BaseRoomPolicy::tls_deserialize_exact(base.tls_serialize_detached().unwrap()).unwrap();
    let alice = std::str::from_utf8(ALICE).unwrap();
    RoomState {
        room_id: ROOM.to_owned(),
        roles,
        preauth: PreAuthData::default(),
        base,
        participants: ParticipantListData::tls_deserialize_exact(
            participant_list(alice, ROLE).unwrap(),
        )
        .unwrap(),
        members: BTreeMap::from([(0, ALICE.to_vec()), (1, ALICE.to_vec())]),
        room_metadata: None,
        open: false,
    }
}

/// A Commit by alice's first device that adds bob in role 2: his list
/// entry and his client, as [`Agent::invite`] would.
///
/// [`Agent::invite`]: super::Agent::invite
fn add_bob() -> Commit {
    let update = ParticipantListUpdate {
        changed_role_participants: vec![],
        removed_indices: vec![],
        added_participants: vec![UserRolePair {
            user: BOB.to_vec(),
            role_index: ROLE,
        }],
    };
    commit_by(
        0,
        vec![
            ProposalKind::AppDataUpdate {
                component_id: PARTICIPANT_LIST,
                op: AppDataOp::Update(update.tls_serialize_detached().unwrap()),
            },
            ProposalKind::Add { user: BOB.to_vec() },
        ],
    )
}

/// `self_roles` with role 2 given canAddParticipant and the (0, [2])
/// transition §8.1.1 asks of it, so that only max_users stands in the way.
fn self_roles_that_could_add() -> RoleData {
    let mut roles = self_roles();
    let own = roles
        .roles
        .iter_mut()
        .find(|role| role.role_index == ROLE)
        .unwrap();
    own.role_capabilities.push(Capability::CAN_ADD_PARTICIPANT);
    own.authorized_role_changes
        .push(mimi_room_policy::SingleSourceRoleChangeTargets {
            from_role_index: 0,
            target_role_indexes: vec![ROLE],
        });
    roles
}

/// The self room's policy is self-room.md §3.3's: one role besides
/// "banned", named "self", with the four capabilities and no transitions;
/// not fixed-membership, several devices, max_users 1.
#[test]
fn the_self_room_policy_is_section_3_3s() {
    let room = self_room(self_roles(), self_base_policy());
    let names: Vec<(u32, &str)> = room
        .roles
        .roles
        .iter()
        .map(|r| (r.role_index, r.role_name.as_str()))
        .collect();
    assert_eq!(names, [(1, "banned"), (2, "self")]);
    assert_eq!(
        room.roles.roles[1].role_capabilities,
        [
            Capability::CAN_ADD_OWN_CLIENT,
            Capability::CAN_REMOVE_OWN_CLIENT,
            Capability::CAN_SEND_MESSAGE,
            Capability::CAN_RECEIVE_MESSAGE,
        ]
    );
    assert!(
        room.roles
            .roles
            .iter()
            .all(|r| r.authorized_role_changes.is_empty())
    );
    assert!(room.roles.roles[0].role_capabilities.is_empty());
    assert!(!bool::from(room.base.fixed_membership));
    assert!(bool::from(room.base.multi_device));
    assert_eq!(room.base.max_users, Some(1));
    assert_eq!(room.base.max_clients, None);
    assert_eq!(room.participants.participants[0].role_index, 2);
}

/// room-policy-04 §5 max_users: "the room MUST NOT have more non-banned
/// entries in the participant list than that value". With max_users 1 the
/// hub refuses a second user even from a role that may add one; with no
/// max_users the same Commit passes, so max_users is what refuses it.
#[test]
fn the_hub_refuses_a_second_user_in_a_self_room() {
    let room = self_room(self_roles_that_could_add(), self_base_policy());
    assert_eq!(
        authorize_commit(&room, &add_bob()),
        Err(Denied::TooManyUsers {
            maximum: 1,
            actual: 2
        })
    );
    let unlimited = BaseRoomPolicy {
        max_users: None,
        ..self_base_policy()
    };
    let room = self_room(self_roles_that_could_add(), unlimited);
    authorize_commit(&room, &add_bob()).unwrap();
}

/// The self room as built refuses bob on §8.1.1 already: role 2 has no
/// canAddParticipant.
#[test]
fn the_self_role_cannot_add_a_participant() {
    let room = self_room(self_roles(), self_base_policy());
    let refused = authorize_commit(&room, &add_bob());
    assert!(
        matches!(
            &refused,
            Err(Denied::Membership { reason, .. })
                if *reason == missing(2, Capability::CAN_ADD_PARTICIPANT)
        ),
        "{refused:?}"
    );
}

/// §8.1.1 canAddOwnClient: another device of alice's joins by external
/// Commit, as each of her devices does (self-room.md §4.2).
#[test]
fn an_own_device_joins_the_self_room() {
    let room = self_room(self_roles(), self_base_policy());
    let join = Commit {
        committer: Committer::External {
            user: ALICE.to_vec(),
        },
        path_identity_changed: false,
        proposals: vec![Proposal {
            kind: ProposalKind::ExternalInit,
            origin: Origin::Inline,
        }],
        did_webvh_required_removes: BTreeSet::new(),
    };
    authorize_commit(&room, &join).unwrap();
}

/// A base_room_policy update of the hosted room with `discoverable`.
fn discoverable_update(discoverable: bool) -> ProposalKind {
    let mut base = default_base_policy();
    base.discoverable = mimi_room_policy::Bool::from(discoverable);
    ProposalKind::AppDataUpdate {
        component_id: BASE_ROOM_POLICY,
        op: AppDataOp::Update(base.tls_serialize_detached().unwrap()),
    }
}

/// A roles_list update to `roles`.
fn roles_update(roles: &RoleData) -> ProposalKind {
    ProposalKind::AppDataUpdate {
        component_id: ROLES_LIST,
        op: AppDataOp::Update(roles.tls_serialize_detached().unwrap()),
    }
}

/// Decisions mimid-1wgh.321 and mimid-1wgh.326: opening the default
/// roles puts `open_join_role` first and leaves the default roles after
/// it unchanged, and closing them gives the default roles back; opening
/// an open room and closing a closed one change nothing.
#[test]
fn opening_and_closing_the_default_roles_round_trip() {
    let open = opened(&default_roles()).unwrap().unwrap();
    assert_eq!(open.roles[0], open_join_role());
    assert_eq!(open.roles[1..], default_roles().roles[..]);
    open.validate(false).unwrap();
    assert_eq!(closed(&open), Some(default_roles()));
    assert_eq!(opened(&open), Ok(None));
    assert_eq!(closed(&default_roles()), None);
}

/// Decision mimid-1wgh.326 for roles this agent did not write. A role 0
/// that has an entry from 0 gains `canOpenJoin` alone, and closing takes
/// the entry too; role 0's other capabilities stay through both, so it
/// is not removed. Roles that are not the default and a role 0 with no
/// entry from 0 are refused: no target role is known. The default roles
/// with a bare role 0 of their own gain the entry to the member role.
#[test]
fn opening_and_closing_other_roles() {
    let mut roles = default_roles();
    roles.roles[1].role_name = "participant".to_owned();
    let mut zero = open_join_role();
    zero.role_name = "outsider".to_owned();
    zero.role_capabilities = vec![Capability::CAN_JOIN_IF_PREAUTHORIZED];
    zero.authorized_role_changes[0].target_role_indexes = vec![ADMIN_ROLE];
    roles.roles.push(zero.clone());

    let open = opened(&roles).unwrap().unwrap();
    let open_zero = open.role(0).unwrap();
    assert_eq!(
        open_zero.role_capabilities,
        [
            Capability::CAN_JOIN_IF_PREAUTHORIZED,
            Capability::CAN_OPEN_JOIN
        ]
    );
    assert_eq!(
        open_zero.authorized_role_changes,
        zero.authorized_role_changes
    );
    let shut = closed(&open).unwrap();
    let shut_zero = shut.role(0).unwrap();
    assert_eq!(
        shut_zero.role_capabilities,
        [Capability::CAN_JOIN_IF_PREAUTHORIZED]
    );
    assert!(shut_zero.authorized_role_changes.is_empty());
    assert_eq!(shut.roles.len(), roles.roles.len(), "role 0 stays");

    let mut no_entry = roles.clone();
    no_entry
        .roles
        .last_mut()
        .unwrap()
        .authorized_role_changes
        .clear();
    assert!(opened(&no_entry).unwrap_err().contains("role 0"));
    let mut no_zero = roles;
    no_zero.roles.pop();
    assert!(opened(&no_zero).unwrap_err().contains("role 0"));

    // Decision mimid-1wgh.341: an entry from 0 that names only role 0
    // declares no role a joiner would take, even in the default roles,
    // which gain the built-in entry only when role 0 has none.
    let mut to_zero = default_roles();
    let mut zero_only = open_join_role();
    zero_only.role_capabilities.clear();
    zero_only.authorized_role_changes[0].target_role_indexes = vec![0];
    to_zero.roles.push(zero_only);
    assert!(
        opened(&to_zero)
            .unwrap_err()
            .contains("role 0 has no entry from role 0 to a non-zero role")
    );

    let mut bare = default_roles();
    let mut bare_zero = open_join_role();
    bare_zero.role_capabilities.clear();
    bare_zero.authorized_role_changes.clear();
    bare.roles.push(bare_zero);
    let open = opened(&bare).unwrap().unwrap();
    assert_eq!(open.role(0), Some(&open_join_role()));
    assert_eq!(closed(&open), Some(default_roles()), "a bare role 0 goes");
}

/// Decision mimid-1wgh.325 under the hub's own check (room-policy-04
/// §8.6; decisions mimid-1wgh.6.2, mimid-1wgh.6.43): the admin's Commit
/// carrying both updates is accepted; a member's is refused for
/// `canChangeRoomMembershipStyle` with the base policy update and for
/// `canChangeRoleDefinitions` with the roles update. With an add in the
/// same Commit even the admin's roles update is refused (§3), which is
/// why the access Commit carries nothing else.
#[test]
fn the_admin_may_change_the_access_and_a_member_may_not() {
    let room = hosted_room();
    let open = opened(&default_roles()).unwrap().unwrap();
    authorize_commit(
        &room,
        &commit_by(
            L_ALICE,
            vec![discoverable_update(true), roles_update(&open)],
        ),
    )
    .unwrap();
    assert_eq!(
        authorize_commit(&room, &commit_by(L_BOB, vec![discoverable_update(true)])).map(drop),
        Err(Denied::Capability(missing(
            ROLE,
            Capability::CAN_CHANGE_ROOM_MEMBERSHIP_STYLE
        )))
    );
    assert_eq!(
        authorize_commit(&room, &commit_by(L_BOB, vec![roles_update(&open)])).map(drop),
        Err(Denied::Capability(missing(
            ROLE,
            Capability::CAN_CHANGE_ROLE_DEFINITIONS
        )))
    );
    assert_eq!(
        authorize_commit(
            &room,
            &commit_by(
                L_ALICE,
                vec![roles_update(&open), participant_update(&[I_BOB], &[])]
            )
        )
        .map(drop),
        Err(Denied::PolicyMixedWithParticipantChange(ROLES_LIST))
    );
}
