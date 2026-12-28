//! A room's access changed after creation (docs/design/room-catalogue.md
//! §7.2; bead mimid-7n7n.41.8): `Agent::set_room_access` sends one Commit
//! carrying a `base_room_policy` update for `discoverable` (room-policy-04
//! §5) and a `roles_list` update for role 0's `canOpenJoin` (§3, §8.1.1),
//! and nothing else (decision mimid-1wgh.326); the user's role is checked
//! first (§8.6; decision mimid-1wgh.325) and again by the hub; every
//! member's agent reports `Event::RoomAccessChanged` with the committer
//! (decision mimid-1wgh.328); members who joined while the room was open
//! stay when it closes (decision mimid-1wgh.327).
//!
//! Oracles: the fixtures in tests/fixtures/room_access, hand-encoded from
//! the TLS presentation language of room-policy-04 §3 and §5 (see their
//! PROVENANCE), against the GroupContext the hub holds after each Commit,
//! decoded by hand (RFC 9420 §8.1, mls-extensions-11 §4.6); the hub's
//! epoch and participant list, which say whether a Commit was accepted
//! and what it changed; and room-policy-04 §8.1.1, under which the hub
//! serves the GroupInfo of a room to a non-participant only while role 0
//! holds `canOpenJoin`.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;

use common::{
    ALICE, BOB, CAROL, device, group_context_components, hex_fixture, poll_until, server,
};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};
use mimi_room_policy::tls_codec::{Deserialize, Serialize};
use mimi_room_policy::{
    BaseRoomPolicy, Bool, Capability, Role, RoleData, SingleSourceRoleChangeTargets,
};
use mimid_agent_core::{Agent, AgentError, Event, HostOptions};

const DAVE: &str = "mimi://a.example/u/dave";

const DISCOVERABLE: &str = "room_access/base-room-policy-discoverable.hex";
const NOT_DISCOVERABLE: &str = "room_access/base-room-policy-not-discoverable.hex";
const OPEN_ROLES: &str = "room_access/roles-list-open-join.hex";

/// What base-room-policy-not-discoverable.hex says, field by field
/// (room-policy-04 §5).
fn not_discoverable_base_policy() -> BaseRoomPolicy {
    BaseRoomPolicy {
        fixed_membership: Bool::False,
        parent_dependant: Bool::False,
        parent_room: vec![],
        multi_device: Bool::True,
        max_clients: None,
        max_users: None,
        pseudonyms_allowed: Bool::False,
        persistent_room: Bool::True,
        discoverable: Bool::False,
        policy_component_ids: vec![ROLES_LIST],
    }
}

/// What roles-list-open-join.hex says, role by role (room-policy-04 §3,
/// capability values §10.2).
fn open_roles() -> RoleData {
    let role = |role_index: u32, name: &str, caps: &[u16], changes: &[(u32, &[u32])]| Role {
        role_index,
        role_name: name.to_owned(),
        role_description: String::new(),
        role_capabilities: caps.iter().copied().map(Capability).collect(),
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: changes
            .iter()
            .map(|(from, to)| SingleSourceRoleChangeTargets {
                from_role_index: *from,
                target_role_indexes: to.to_vec(),
            })
            .collect(),
    };
    let ordinary: &[u16] = &[
        0x0000, 0x0002, 0x0006, 0x0003, 0x0100, 0x0101, 0x0104, 0x0105, 0x0103,
    ];
    let admin: Vec<u16> = ordinary
        .iter()
        .copied()
        .chain([
            0x0001, 0x000c, 0x000a, 0x000b, 0x000f, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0x0502,
            0x0503, 0x0504,
        ])
        .collect();
    RoleData {
        roles: vec![
            role(0, "no_role", &[0x0004], &[(0, &[2])]),
            role(1, "banned", &[], &[]),
            role(2, "member", ordinary, &[(0, &[2]), (2, &[0])]),
            role(
                3,
                "admin",
                &admin,
                &[
                    (0, &[1, 2, 3]),
                    (1, &[0, 2, 3]),
                    (2, &[0, 1, 3]),
                    (3, &[0, 1, 2]),
                ],
            ),
        ],
    }
}

/// `roles` without role 0: the roles of a closed room.
fn without_role_zero(mut roles: RoleData) -> RoleData {
    roles.roles.retain(|role| role.role_index != 0);
    roles
}

/// The hub's epoch of `room`, and the components of its GroupContext.
async fn hub_state(server: &common::Server, room: &str) -> (u64, BTreeMap<u16, Vec<u8>>) {
    let state = server.hub.public_state(room).await.unwrap();
    (state.epoch, group_context_components(&state.group_context))
}

/// The hub's participant list of `room`, as (user, role index).
async fn hub_participants(server: &common::Server, room: &str) -> Vec<(String, u32)> {
    server
        .hub
        .room_summaries(Some(room))
        .await
        .unwrap()
        .remove(0)
        .participants
        .unwrap()
        .into_iter()
        .map(|(user, role)| (String::from_utf8(user).unwrap(), role))
        .collect()
}

/// `agent` polls until it reports an access change of `room`, which it
/// returns as (discoverable, open join, by).
async fn access_changed(
    agent: &mut Agent,
    server: &common::Server,
    room: &str,
) -> (bool, bool, Option<String>) {
    poll_until(agent, server, |event| match event {
        Event::RoomAccessChanged {
            room: r,
            discoverable,
            open_join,
            by,
            ..
        } if r == room => Some((*discoverable, *open_join, by.clone())),
        _ => None,
    })
    .await
}

/// alice hosts a room named "access" with neither flag; bob is invited
/// and joins as a member.
async fn room_with_bob(
    server: &common::Server,
    alice: &mut Agent,
    bob: &mut Agent,
    options: HostOptions,
) -> String {
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(&options).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(bob, server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    bob.join(number).await.unwrap();
    room
}

#[test]
fn the_fixtures_decode_and_encode_byte_for_byte() {
    let base = hex_fixture(NOT_DISCOVERABLE);
    let decoded = BaseRoomPolicy::tls_deserialize_exact(&base[..]).unwrap();
    assert_eq!(decoded, not_discoverable_base_policy());
    assert_eq!(decoded.tls_serialize_detached().unwrap(), base);

    let roles = hex_fixture(OPEN_ROLES);
    let decoded = RoleData::tls_deserialize_exact(&roles[..]).unwrap();
    assert_eq!(decoded, open_roles());
    assert_eq!(decoded.tls_serialize_detached().unwrap(), roles);
    // Its role 0 is the creation fixture's.
    assert_eq!(
        decoded.roles[0].tls_serialize_detached().unwrap(),
        hex_fixture("room_access/role-zero-open-join.hex")
    );
}

/// The admin opens a room and makes it discoverable in one Commit, then
/// closes it and makes it not discoverable in another, then changes each
/// flag alone: each Commit moves the hub's epoch by one, leaves the
/// participant list as it was, and leaves the GroupContext carrying the
/// fixtures' octets. bob, a member, and alice's own agent each report
/// every change, with alice as its committer.
#[tokio::test]
async fn the_admin_changes_the_access_and_every_member_sees_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = room_with_bob(&server, &mut alice, &mut bob, HostOptions::named("access")).await;
    let participants = hub_participants(&server, &room).await;
    let (mut epoch, components) = hub_state(&server, &room).await;
    assert_eq!(components[&BASE_ROOM_POLICY], hex_fixture(NOT_DISCOVERABLE));
    let closed_roles = without_role_zero(open_roles())
        .tls_serialize_detached()
        .unwrap();
    assert_eq!(components[&ROLES_LIST], closed_roles);

    let steps = [
        (Some(true), Some(true), (true, true)),
        (Some(false), Some(false), (false, false)),
        (None, Some(true), (false, true)),
        (Some(true), None, (true, true)),
    ];
    for (discoverable, open_join, after) in steps {
        alice
            .set_room_access(&room, discoverable, open_join)
            .await
            .unwrap();
        let (now, components) = hub_state(&server, &room).await;
        assert_eq!(now, epoch + 1, "one Commit for {after:?}");
        epoch = now;
        assert_eq!(
            hub_participants(&server, &room).await,
            participants,
            "no participant list change"
        );
        let base = if after.0 {
            DISCOVERABLE
        } else {
            NOT_DISCOVERABLE
        };
        assert_eq!(components[&BASE_ROOM_POLICY], hex_fixture(base));
        if after.1 {
            assert_eq!(components[&ROLES_LIST], hex_fixture(OPEN_ROLES));
        } else {
            assert_eq!(components[&ROLES_LIST], closed_roles);
        }
        assert_eq!(alice.is_discoverable(&room).unwrap(), after.0);
        assert_eq!(alice.is_open_join(&room).unwrap(), after.1);

        let by = Some(ALICE.to_owned());
        assert_eq!(
            access_changed(&mut alice, &server, &room).await,
            (after.0, after.1, by.clone())
        );
        assert_eq!(
            access_changed(&mut bob, &server, &room).await,
            (after.0, after.1, by)
        );
        assert_eq!(bob.is_discoverable(&room).unwrap(), after.0);
        assert_eq!(bob.is_open_join(&room).unwrap(), after.1);
    }

    // Asking for what the room has already sends nothing.
    alice
        .set_room_access(&room, Some(true), Some(true))
        .await
        .unwrap();
    assert_eq!(hub_state(&server, &room).await.0, epoch);
}

/// bob, a member, holds neither `canChangeRoomMembershipStyle` nor
/// `canChangeRoleDefinitions` (decision mimid-1wgh.56; bug mimid-y2hi):
/// each change is refused naming the capability, and nothing reaches the
/// hub.
#[tokio::test]
async fn a_member_is_refused_before_anything_is_sent() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = room_with_bob(&server, &mut alice, &mut bob, HostOptions::named("access")).await;
    let (epoch, _) = hub_state(&server, &room).await;

    for (discoverable, open_join, capability) in [
        (Some(true), None, "canChangeRoomMembershipStyle"),
        (None, Some(true), "canChangeRoleDefinitions"),
        (Some(true), Some(true), "canChangeRoomMembershipStyle"),
    ] {
        let refused = bob.set_room_access(&room, discoverable, open_join).await;
        assert!(
            matches!(
                &refused,
                Err(AgentError::NotPermitted { room: r, capability: c })
                    if *r == room && *c == capability
            ),
            "{refused:?}"
        );
    }
    assert_eq!(hub_state(&server, &room).await.0, epoch, "nothing sent");
    assert!(!bob.is_discoverable(&room).unwrap());
    assert!(!bob.is_open_join(&room).unwrap());
}

/// A member's agent that does not check (the `RoleCheck` fail point)
/// sends the Commit, and the hub refuses it by the room's policy
/// (room-policy-04 §8.6): the room's epoch and access stay as they were.
#[cfg(feature = "fail-points")]
#[tokio::test]
async fn the_hub_refuses_a_member_that_does_not_check() {
    use mimid_agent_core::FailPoint;

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = room_with_bob(&server, &mut alice, &mut bob, HostOptions::named("access")).await;
    let (epoch, components) = hub_state(&server, &room).await;

    for (discoverable, open_join) in [(Some(true), None), (None, Some(true))] {
        bob.fail_next(FailPoint::RoleCheck);
        let refused = bob.set_room_access(&room, discoverable, open_join).await;
        // The code is the protocol-07 §5.3 name on its own. The hub's
        // errorDescription goes in `description`, so a caller may
        // compare the code without parsing a sentence (bead
        // mimid-hehk.187).
        assert!(
            matches!(&refused, Err(AgentError::Refused { code, .. }) if code == "notAllowed"),
            "{refused:?}"
        );
        assert_eq!(hub_state(&server, &room).await, (epoch, components.clone()));
        assert!(!bob.is_discoverable(&room).unwrap());
        assert!(!bob.is_open_join(&room).unwrap());
    }
}

/// carol joins while the room is open; alice closes it; carol is still a
/// participant, in the member role she joined with, and dave, who tries
/// after, is refused by the hub (room-policy-04 §8.1.1). Opened again,
/// dave can join.
#[tokio::test]
async fn members_who_joined_while_open_stay_after_it_closes() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, CAROL, DAVE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut carol = device(&server, CAROL, dir.path(), "carol").await;
    let mut dave = device(&server, DAVE, dir.path(), "dave").await;
    let room = alice
        .host_room(&HostOptions::named("access"))
        .await
        .unwrap();

    alice
        .set_room_access(&room, None, Some(true))
        .await
        .unwrap();
    carol.join_open(&room).await.unwrap();
    access_changed(&mut alice, &server, &room).await;
    alice
        .set_room_access(&room, None, Some(false))
        .await
        .unwrap();
    assert_eq!(
        access_changed(&mut carol, &server, &room).await,
        (false, false, Some(ALICE.to_owned()))
    );
    let participants = hub_participants(&server, &room).await;
    assert!(
        participants.contains(&(CAROL.to_owned(), 2)),
        "{participants:?}"
    );
    assert!(
        carol
            .participants(&room)
            .unwrap()
            .contains(&ALICE.to_owned())
    );

    let refused = dave.join_open(&room).await;
    assert!(
        matches!(&refused, Err(AgentError::Refused { code, .. }) if code == "notAuthorized"),
        "{refused:?}"
    );
    assert!(dave.epoch(&room).is_err());
    assert_eq!(hub_participants(&server, &room).await, participants);

    alice
        .set_room_access(&room, None, Some(true))
        .await
        .unwrap();
    dave.join_open(&room).await.unwrap();
    assert!(
        hub_participants(&server, &room)
            .await
            .contains(&(DAVE.to_owned(), 2))
    );
}

/// The refusals before anything is built (decisions mimid-1wgh.320 and
/// mimid-1wgh.326): neither flag; a room with roles of its own whose
/// role 0 has no entry from role 0, opened; a one-to-one room; a self
/// room; a call's room. (An open room, with no policy to change, cannot
/// be hosted at a mimid hub, which requires room policy.)
#[tokio::test]
async fn changes_a_room_cannot_take_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let plain = alice.host_room(&HostOptions::named("plain")).await.unwrap();
    let own_roles = alice
        .host_room(&HostOptions {
            roles: Some(common::roles_without_add_own_client()),
            ..HostOptions::named("own roles")
        })
        .await
        .unwrap();
    let direct = alice.host_room(&HostOptions::direct()).await.unwrap();
    let self_room = alice.host_room(&HostOptions::self_room()).await.unwrap();
    let call = alice
        .host_room(&HostOptions::call_in(plain.clone()))
        .await
        .unwrap();
    let mut epochs = Vec::new();
    for room in [&plain, &own_roles, &direct, &self_room, &call] {
        epochs.push(hub_state(&server, room).await.0);
    }

    let refusals = [
        (&plain, None, None, "an access change names"),
        (&own_roles, None, Some(true), "role 0 has no entry"),
        (&direct, Some(true), None, "a one-to-one room"),
        (&self_room, None, Some(true), "a self room"),
        (&call, Some(true), Some(true), "a call's room"),
    ];
    for (room, discoverable, open_join, why) in refusals {
        let refused = alice.set_room_access(room, discoverable, open_join).await;
        assert!(
            matches!(&refused, Err(AgentError::Invalid(text)) if text.contains(why)),
            "{room}: {refused:?}"
        );
    }
    for (room, epoch) in [&plain, &own_roles, &direct, &self_room, &call]
        .into_iter()
        .zip(epochs)
    {
        assert_eq!(hub_state(&server, room).await.0, epoch, "{room}");
    }
}
