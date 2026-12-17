//! A room's access at creation (docs/design/room-catalogue.md §7.1; bead
//! mimid-7n7n.41.7): `HostOptions::discoverable` sets room-policy-04 §5
//! `base_room_policy.discoverable`, `HostOptions::open_join` gives role 0
//! `canOpenJoin` with an entry from 0 to the member role (§8.1.1;
//! decision mimid-1wgh.321), and either is refused with `direct`,
//! `self_room`, `call` and `open` (decision mimid-1wgh.320). With the
//! caller's own `roles`, `open_join` gives their role 0 `canOpenJoin` if
//! it has an entry from 0 to a non-zero role, by the rule
//! `Agent::set_room_access` opens a room by, and is refused otherwise
//! (decision mimid-1wgh.341, reading (c); bead mimid-7n7n.41.19).
//!
//! Oracles: the fixtures in tests/fixtures/room_access, hand-encoded from
//! the TLS presentation language of room-policy-04 §3 and §5 (see their
//! PROVENANCE), and the GroupContext the hub holds for each room it
//! accepted, decoded by hand (RFC 9420 §8.1, mls-extensions-11 §4.6).

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;

use common::{ALICE, BOB, device, group_context_components, hex_fixture, server};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};
use mimi_room_policy::tls_codec::{Deserialize, Serialize};
use mimi_room_policy::{
    BaseRoomPolicy, Bool, Capability, Role, RoleData, SingleSourceRoleChangeTargets,
};
use mimid_agent_core::{Agent, AgentError, HostOptions};

const BASE_FIXTURE: &str = "room_access/base-room-policy-discoverable.hex";
const ROLE_ZERO_FIXTURE: &str = "room_access/role-zero-open-join.hex";

/// What base-room-policy-discoverable.hex says, field by field
/// (room-policy-04 §5).
fn discoverable_base_policy() -> BaseRoomPolicy {
    BaseRoomPolicy {
        fixed_membership: Bool::False,
        parent_dependant: Bool::False,
        parent_room: vec![],
        multi_device: Bool::True,
        max_clients: None,
        max_users: None,
        pseudonyms_allowed: Bool::False,
        persistent_room: Bool::True,
        discoverable: Bool::True,
        policy_component_ids: vec![ROLES_LIST],
    }
}

/// What role-zero-open-join.hex says, field by field (room-policy-04 §3,
/// §8.1.1).
fn open_join_role_zero() -> Role {
    Role {
        role_index: 0,
        role_name: "no_role".to_owned(),
        role_description: String::new(),
        role_capabilities: vec![Capability::CAN_OPEN_JOIN],
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: vec![SingleSourceRoleChangeTargets {
            from_role_index: 0,
            target_role_indexes: vec![2],
        }],
    }
}

/// The components the hub holds for `room`, which it accepted.
async fn hub_components(server: &common::Server, room: &str) -> BTreeMap<u16, Vec<u8>> {
    let state = server
        .hub
        .public_state(room)
        .await
        .expect("the hub hosts it");
    group_context_components(&state.group_context)
}

async fn host(alice: &mut Agent, discoverable: bool, open_join: bool) -> String {
    alice
        .host_room(&HostOptions {
            discoverable,
            open_join,
            ..HostOptions::named("access")
        })
        .await
        .unwrap()
}

#[test]
fn the_fixtures_decode_and_encode_byte_for_byte() {
    let base = hex_fixture(BASE_FIXTURE);
    let decoded = BaseRoomPolicy::tls_deserialize_exact(&base[..]).unwrap();
    assert_eq!(decoded, discoverable_base_policy());
    assert_eq!(decoded.tls_serialize_detached().unwrap(), base);

    let role = hex_fixture(ROLE_ZERO_FIXTURE);
    let decoded = Role::tls_deserialize_exact(&role[..]).unwrap();
    assert_eq!(decoded, open_join_role_zero());
    assert_eq!(decoded.tls_serialize_detached().unwrap(), role);
}

/// A room hosted discoverable and open to join: the hub accepts it, and
/// its GroupContext carries the fixtures' octets, the base policy whole
/// and role 0 first in the roles list, followed by the default roles
/// exactly as a room with neither flag has them.
#[tokio::test]
async fn a_discoverable_open_room_carries_the_fixtures() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;

    let room = host(&mut alice, true, true).await;
    let plain = host(&mut alice, false, false).await;
    let components = hub_components(&server, &room).await;
    let plain_components = hub_components(&server, &plain).await;

    assert_eq!(components[&BASE_ROOM_POLICY], hex_fixture(BASE_FIXTURE));

    let roles = RoleData::tls_deserialize_exact(&components[&ROLES_LIST][..]).unwrap();
    roles.validate(false).unwrap();
    let (zero, rest) = roles.roles.split_first().unwrap();
    assert_eq!(
        zero.tls_serialize_detached().unwrap(),
        hex_fixture(ROLE_ZERO_FIXTURE)
    );
    let default = RoleData::tls_deserialize_exact(&plain_components[&ROLES_LIST][..]).unwrap();
    assert_eq!(rest, &default.roles[..], "the default roles, unchanged");
    assert!(default.roles.iter().all(|role| role.role_index != 0));

    assert!(alice.is_discoverable(&room).unwrap());
    assert_eq!(alice.open_join_targets(&room).unwrap(), [2]);
}

/// The two flags are independent (decision mimid-1wgh.320): each of the
/// four rooms says what it was made with and nothing of the other flag.
#[tokio::test]
async fn each_flag_alone_sets_only_itself() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;

    for (discoverable, open_join) in [(false, false), (true, false), (false, true), (true, true)] {
        let room = host(&mut alice, discoverable, open_join).await;
        let components = hub_components(&server, &room).await;
        let base =
            BaseRoomPolicy::tls_deserialize_exact(&components[&BASE_ROOM_POLICY][..]).unwrap();
        assert_eq!(
            base,
            BaseRoomPolicy {
                discoverable: Bool::from(discoverable),
                ..discoverable_base_policy()
            }
        );
        let roles = RoleData::tls_deserialize_exact(&components[&ROLES_LIST][..]).unwrap();
        let zero = roles.roles.iter().find(|role| role.role_index == 0);
        assert_eq!(
            zero,
            open_join.then(open_join_role_zero).as_ref(),
            "({discoverable}, {open_join})"
        );
        assert_eq!(alice.is_discoverable(&room).unwrap(), discoverable);
    }
}

/// decision mimid-1wgh.320: each refused combination fails before
/// anything is hosted, and names the reason.
#[tokio::test]
async fn contradictory_options_are_refused_before_anything_is_hosted() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let parent = alice
        .host_room(&HostOptions::named("parent"))
        .await
        .unwrap();
    let rooms = alice.rooms().len();

    let kinds = [
        (
            HostOptions {
                open: true,
                ..HostOptions::named("open")
            },
            "an open room has no room policy",
        ),
        (HostOptions::direct(), "a one-to-one room"),
        (HostOptions::self_room(), "a self room"),
        (HostOptions::call_in(parent.clone()), "a call's room"),
    ];
    for (kind, reason) in &kinds {
        for (discoverable, open_join) in [(true, false), (false, true), (true, true)] {
            let options = HostOptions {
                discoverable,
                open_join,
                ..kind.clone()
            };
            let refused = alice.host_room(&options).await;
            assert!(
                matches!(&refused, Err(AgentError::Invalid(why)) if why.starts_with(reason)),
                "{options:?}: {refused:?}"
            );
        }
    }

    assert_eq!(alice.rooms().len(), rooms, "nothing was hosted");
}

/// The caller's own roles (`common::roles_without_add_own_client`, whose
/// member role 2 and admin role 3 the creator and the participants it
/// adds need), the admin given `canChangeRoleDefinitions` so it may open
/// the room later (room-policy-04 §8.6), with a role "guest", index 4,
/// that may send, receive and leave, and with `zero` as role 0 if given.
fn caller_roles(zero: Option<Role>) -> RoleData {
    let mut roles = common::roles_without_add_own_client();
    for role in &mut roles.roles {
        if role.role_index == 3 {
            role.role_capabilities
                .push(Capability::CAN_CHANGE_ROLE_DEFINITIONS);
        }
    }
    roles.roles.push(Role {
        role_index: 4,
        role_name: "guest".to_owned(),
        role_description: String::new(),
        role_capabilities: vec![
            Capability::CAN_REMOVE_SELF,
            Capability::CAN_SEND_MESSAGE,
            Capability::CAN_RECEIVE_MESSAGE,
        ],
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: vec![SingleSourceRoleChangeTargets {
            from_role_index: 4,
            target_role_indexes: vec![0],
        }],
    });
    roles.roles.extend(zero);
    roles
}

/// A role 0 named "outsider" with no capability and one entry from 0, to
/// `targets`.
fn outsider(targets: &[u32]) -> Role {
    Role {
        role_index: 0,
        role_name: "outsider".to_owned(),
        role_description: String::new(),
        role_capabilities: vec![],
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: vec![SingleSourceRoleChangeTargets {
            from_role_index: 0,
            target_role_indexes: targets.to_vec(),
        }],
    }
}

fn open_join_with(roles: RoleData) -> HostOptions {
    HostOptions {
        open_join: true,
        roles: Some(roles),
        ..HostOptions::named("own roles")
    }
}

/// decision mimid-1wgh.341, reading (c): the caller's role 0 says what
/// an open joiner becomes, here the guest role 4, and open join adds
/// `canOpenJoin` to it and changes nothing else. The hub accepts the
/// room, and bob, who was never invited, joins it by external Commit
/// into role 4.
#[tokio::test]
async fn caller_roles_with_an_entry_from_zero_open_into_their_target() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;

    let room = alice
        .host_room(&open_join_with(caller_roles(Some(outsider(&[4])))))
        .await
        .unwrap();
    let components = hub_components(&server, &room).await;
    let roles = RoleData::tls_deserialize_exact(&components[&ROLES_LIST][..]).unwrap();
    let mut expected = outsider(&[4]);
    expected.role_capabilities = vec![Capability::CAN_OPEN_JOIN];
    assert_eq!(roles, caller_roles(Some(expected)));
    assert_eq!(alice.open_join_targets(&room).unwrap(), [4]);

    bob.join_open(&room).await.unwrap();
    let summary = server
        .hub
        .room_summaries(Some(&room))
        .await
        .unwrap()
        .remove(0);
    let participants: Vec<(String, u32)> = summary
        .participants
        .unwrap()
        .into_iter()
        .map(|(user, role)| (String::from_utf8(user).unwrap(), role))
        .collect();
    assert!(
        participants.contains(&(BOB.to_owned(), 4)),
        "{participants:?}"
    );
}

/// decision mimid-1wgh.341, reading (c): caller roles that declare no
/// role for an open joiner are refused, naming the missing entry, and
/// nothing is hosted: without a role 0, with a role 0 that has no entry
/// from 0, and with one whose entry from 0 names only role 0.
#[tokio::test]
async fn caller_roles_without_an_entry_from_zero_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.host_room(&HostOptions::named("first")).await.unwrap();
    let rooms = alice.rooms().len();

    let mut no_entry = outsider(&[]);
    no_entry.authorized_role_changes.clear();
    for roles in [
        caller_roles(None),
        caller_roles(Some(no_entry)),
        caller_roles(Some(outsider(&[0]))),
    ] {
        let refused = alice.host_room(&open_join_with(roles.clone())).await;
        assert!(
            matches!(
                &refused,
                Err(AgentError::Invalid(why))
                    if why.contains("role 0 has no entry from role 0 to a non-zero role")
            ),
            "{roles:?}: {refused:?}"
        );
    }
    assert_eq!(alice.rooms().len(), rooms, "nothing was hosted");
}

/// decision mimid-1wgh.341: creation and change apply one rule. For the
/// same roles, a room hosted open to join and a room hosted closed and
/// then opened with `Agent::set_room_access` end with the same
/// `roles_list` octets at the hub, both for the default roles and for
/// the caller's own with an entry from 0.
#[tokio::test]
async fn creation_and_change_open_the_same_roles_alike() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;

    for roles in [None, Some(caller_roles(Some(outsider(&[4]))))] {
        let opened_at_creation = alice
            .host_room(&HostOptions {
                open_join: true,
                roles: roles.clone(),
                ..HostOptions::named("at creation")
            })
            .await
            .unwrap();
        let opened_later = alice
            .host_room(&HostOptions {
                roles: roles.clone(),
                ..HostOptions::named("later")
            })
            .await
            .unwrap();
        alice
            .set_room_access(&opened_later, None, Some(true))
            .await
            .unwrap();
        assert_eq!(
            hub_components(&server, &opened_at_creation).await[&ROLES_LIST],
            hub_components(&server, &opened_later).await[&ROLES_LIST],
            "{roles:?}"
        );
    }
}
