//! The hub hosts a room whose GroupContext holds a component the hub does
//! not know (docs/design/self-room.md §3.4; bead mimid-7n7n.23.1): a
//! component the creator set once and that no AppDataUpdate ever names.
//! It accepts the room at creation and a device's external join, whose
//! leaf lists the component although its KeyPackages do not.
//!
//! Oracle: the room's other components are those every hub test uses; the
//! extra component's id and data are hand-encoded below, from mimid's
//! self-room marker, and nothing in the hub names that id.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use common::*;
use mimi_mls::Identity;
use mimi_mls::member::{ExternalSender, Member};
use mimid_server::config::Domain;
use update::*;

const NOW: u64 = 1_700_000_000_000;

/// The self-room marker, a private-use component id (mls-extensions-11
/// §7.5) that the hub does not know.
const MARKER: u16 = 0xF023;

/// The marker's data, `MimidSelfRoom { uint8 version = 1; }`.
const MARKER_DATA: [u8; 1] = [
    0x01, // version
];

/// [`ROOM_APP_COMPONENTS`] with the marker appended (mls-extensions-11 §5
/// ComponentsList).
fn app_components_with_marker() -> Vec<u8> {
    let mut list = vec![ROOM_APP_COMPONENTS[0] + 2]; // component_ids<V>: 2 bytes more
    list.extend_from_slice(&ROOM_APP_COMPONENTS[1..]);
    list.extend_from_slice(&[0xF0, 0x23]); // ComponentID 0xF023
    list
}

#[tokio::test]
async fn hub_hosts_a_room_with_an_unknown_component_and_its_external_joins() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;

    let mut room = components(&hub, &members_list(&[ALICE]));
    assert_eq!(room[0].0, APP_COMPONENTS);
    room[0].1 = app_components_with_marker();
    // Last: component ids ascend in the dictionary.
    room.push((MARKER, MARKER_DATA.to_vec()));
    let senders = [ExternalSender {
        signature_key: hub.signature_public_key().to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];

    let d1 = Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let mut group =
        Member::create_with_leaf_components(&d1, b"group-unknown", &senders, &room, &[MARKER])
            .unwrap();
    let bundle = group.commit(&d1, &[], &[], &[], no_components).unwrap();
    group.merge_pending_commit(&d1).unwrap();
    let tree = group.ratchet_tree().unwrap();
    hub.create_room(ROOM_ID, ALICE, &bundle.group_info, &tree)
        .await
        .expect("the hub hosts the room");

    let d2 = Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let join = Member::join_external_with_leaf_components(
        &d2,
        &bundle.group_info,
        Some(&tree),
        &[],
        &[MARKER],
        no_components,
    )
    .unwrap();
    let request = commit_request(
        &join.commit_bundle.commit,
        None,
        &join.commit_bundle.group_info,
        &join.member.ratchet_tree().unwrap(),
    );
    let accepted = hub
        .update(
            ROOM_ID,
            &Domain::try_from(DOMAIN.to_owned()).unwrap(),
            &request,
        )
        .await
        .unwrap();
    assert_eq!(
        response(&accepted),
        (
            mimi_protocol::UpdateResult::Success {
                accepted_timestamp: NOW
            },
            String::new()
        )
    );
    let state = hub.public_state(ROOM_ID).await.unwrap();
    assert_eq!(state.epoch, 2);
    close_hub(store, hub).await;
}
