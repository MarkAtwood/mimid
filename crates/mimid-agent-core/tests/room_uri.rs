//! mimid's own agents write the room's ID as `room_metadata.room_uri`, in
//! the first RoomMetaData when they create a room and in every
//! RoomMetaUpdate they send, so a hub that refuses anything else (decision
//! mimid-1wgh.351) accepts them.
//!
//! Oracles: the hub's acceptance, which checks the rule itself, and the
//! `room_metadata` the hub then holds, read off its GroupContext by hand
//! and compared with the room ID the agent was given, byte for byte; and
//! the room a second agent names on joining, which it takes from that
//! `room_uri`.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, Server, device, group_context_components, poll_until, server};
use mimi_protocol::RoomMetaData;
use mimi_protocol::component_id::ROOM_METADATA;
use mimi_protocol::tls_codec::Deserialize;
use mimid_agent_core::{Event, HostOptions};

/// The `room_metadata` the hub holds for `room`.
async fn hub_metadata(server: &Server, room: &str) -> RoomMetaData {
    let state = server.hub.public_state(room).await.unwrap();
    let components = group_context_components(&state.group_context);
    RoomMetaData::tls_deserialize_exact(&components[&ROOM_METADATA][..]).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_writes_the_room_id_as_room_uri() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;

    // The first RoomMetaData, in the group the hub agreed to host.
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    assert_eq!(hub_metadata(&server, &room).await.room_uri.as_str(), room);

    // A RoomMetaUpdate, in a Commit the hub accepted.
    alice.set_room_subject(&room, "agenda").await.unwrap();
    let metadata = hub_metadata(&server, &room).await;
    assert_eq!(metadata.room_uri.as_str(), room);
    assert_eq!(metadata.room_subject.as_str(), "agenda");

    // bob names the room by the room_uri he joins with.
    bob.publish_key_packages(1).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(bob.join(number).await.unwrap(), room);
    assert_eq!(bob.room_subject(&room).unwrap().as_deref(), Some("agenda"));
}
