//! A room looked up across two providers (docs/design/room-catalogue.md
//! §8 "Agent and protocol"; bead mimid-7n7n.41.5): bob of b.example, in
//! no room at a.example, looks up two rooms alice hosts there. His agent's
//! GroupInfo request goes over his live stream to b.example, which relays
//! it to a.example's hub (protocol-07 §5.6 case (c); bead
//! mimid-1wgh.12.46), and the answer comes back encrypted to his key.
//!
//! Oracles: what alice made each room with; room-policy-04 §8.1.1, under
//! which a.example's hub serves a non-participant the GroupInfo of a room
//! whose role 0 holds `canOpenJoin` and answers `notAuthorized` for one
//! whose role 0 does not (mimid-server tests/stream_two_providers.rs
//! `a_stranger_joins_an_open_room_through_her_own_provider`).

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB_B, Running, config, two_providers};
use mimi_room_policy::{Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_agent_core::HostOptions;
use mimid_agent_store::catalogue::NewSighting;
use mimid_agent_store::record::{
    DetailsRecord, DetailsSource, LookupRefusal, RoomFacts, SightingKind,
};

/// The role an open joiner takes.
const MEMBER: u32 = 2;

/// Role 0 holds `canOpenJoin` with a (0 -> [2]) entry; the creator is
/// role 3.
fn open_join_roles() -> RoleData {
    let change = |from: u32, to: &[u32]| SingleSourceRoleChangeTargets {
        from_role_index: from,
        target_role_indexes: to.to_vec(),
    };
    let role = |role_index: u32, name: &str, caps: Vec<Capability>, changes| Role {
        role_index,
        role_name: name.to_owned(),
        role_description: String::new(),
        role_capabilities: caps,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: changes,
    };
    let member = vec![
        Capability::CAN_REMOVE_SELF,
        Capability::CAN_SEND_MESSAGE,
        Capability::CAN_RECEIVE_MESSAGE,
    ];
    let mut admin = member.clone();
    admin.push(Capability::CAN_ADD_PARTICIPANT);
    RoleData {
        roles: vec![
            role(
                0,
                "no_role",
                vec![Capability::CAN_OPEN_JOIN],
                vec![change(0, &[MEMBER])],
            ),
            role(1, "banned", vec![], vec![]),
            role(MEMBER, "member", member, vec![change(MEMBER, &[0])]),
            role(3, "admin", admin, vec![change(0, &[MEMBER])]),
        ],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_of_another_provider_looks_up_an_open_room_and_a_closed_one() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;

    let (open, closed, epoch) = {
        let mut agent = alice.store.agent().lock().await;
        let open = agent
            .host_room(&HostOptions {
                discoverable: true,
                roles: Some(open_join_roles()),
                ..HostOptions::named("Open house")
            })
            .await
            .unwrap();
        let closed = agent
            .host_room(&HostOptions::named("Back office"))
            .await
            .unwrap();
        let epoch = agent.epoch(&open).unwrap();
        (open, closed, epoch)
    };
    for uri in [&open, &closed] {
        bob.store
            .record_sighting(NewSighting {
                uri: uri.clone(),
                kind: SightingKind::Message,
                at: 1_765_000_000,
                by: Some(ALICE.to_owned()),
                message: None,
                name: None,
            })
            .unwrap();
    }

    let entry = bob.store.lookup_room(&open, false).await.unwrap();
    let details = entry.details.expect("details");
    assert_eq!(details.epoch, epoch);
    assert_eq!(details.source, DetailsSource::Fetched);
    assert_eq!(
        details.record,
        DetailsRecord::Room(RoomFacts {
            room_name: Some("Open house".to_owned()),
            room_subject: None,
            description: None,
            users: 1,
            leaves: 1,
            discoverable: true,
            open_join: true,
            open_join_targets: vec![MEMBER],
            room_policy: true,
        })
    );
    assert!(!entry.joined, "a look-up joins nothing");

    let entry = bob.store.lookup_room(&closed, false).await.unwrap();
    let details = entry.details.expect("details");
    assert_eq!((details.epoch, details.source), (0, DetailsSource::Fetched));
    assert_eq!(
        details.record,
        DetailsRecord::Refused {
            refusal: LookupRefusal::NotAuthorized
        }
    );
}
