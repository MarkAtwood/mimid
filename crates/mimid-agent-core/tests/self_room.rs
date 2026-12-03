//! The self room (docs/design/self-room.md §3; bead mimid-7n7n.23.5),
//! hosted through a real mimid server: `HostOptions::self_room` makes a
//! room the hub agrees to host and the agent recognizes, and the agent's
//! other one-user rooms are not taken for it.
//!
//! Oracles: decision mimid-1wgh.229's four conditions, read off the
//! decision, not the code: a room made without the marker fails
//! condition 1 whatever its shape. The hub's refusal of a second user is
//! `agent_policy_tests`'s, against the hub's own authorization function;
//! each condition failing on its own is the recognition module's unit
//! tests, over hand-encoded components.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, device, server};
use mimid_agent_core::self_room::NotSelfRoom;
use mimid_agent_core::{AgentError, HostOptions};

#[tokio::test]
async fn the_hub_hosts_a_self_room_and_the_agent_recognizes_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();

    let room = alice.host_room(&HostOptions::self_room()).await.unwrap();
    assert_eq!(alice.self_room_check(&room).unwrap(), Ok(()));
    assert!(alice.is_self_room(&room).unwrap());
    assert_eq!(alice.participants(&room).unwrap(), vec![ALICE.to_owned()]);
    assert_eq!(alice.room_name(&room).unwrap(), None, "no room_metadata");
    assert!(!alice.is_fixed_membership(&room).unwrap());

    // Nobody else gets in: role 2 holds no canAddParticipant, and the
    // hub's max_users 1 stands behind it. The room stays a self room.
    assert!(alice.invite(&room, BOB).await.is_err());
    assert_eq!(alice.participants(&room).unwrap(), vec![ALICE.to_owned()]);
    assert!(alice.is_self_room(&room).unwrap());
}

#[tokio::test]
async fn a_one_user_room_without_the_marker_is_not_the_self_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;

    // A note-to-self room has the self room's shape: one user, alone.
    let notes = alice.host_room(&HostOptions::named("notes")).await.unwrap();
    assert_eq!(alice.participants(&notes).unwrap(), vec![ALICE.to_owned()]);
    assert_eq!(
        alice.self_room_check(&notes).unwrap(),
        Err(NotSelfRoom::NoMarker)
    );
    let direct = alice.host_room(&HostOptions::direct()).await.unwrap();
    assert!(!alice.is_self_room(&direct).unwrap());
}

#[tokio::test]
async fn a_self_room_takes_no_other_option() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let chat = alice.host_room(&HostOptions::named("chat")).await.unwrap();

    let variants = [
        HostOptions {
            metadata: true,
            ..HostOptions::self_room()
        },
        HostOptions {
            name: "mine".to_owned(),
            ..HostOptions::self_room()
        },
        HostOptions {
            direct: true,
            ..HostOptions::self_room()
        },
        HostOptions {
            open: true,
            ..HostOptions::self_room()
        },
        HostOptions {
            parent: Some(chat.clone()),
            ..HostOptions::self_room()
        },
    ];
    for options in variants {
        let refused = alice.host_room(&options).await;
        assert!(
            matches!(&refused, Err(AgentError::Invalid(_))),
            "{options:?}: {refused:?}"
        );
    }
    assert_eq!(alice.rooms().len(), 1, "nothing was hosted");
}
