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
//!
//! The lifecycle (self-room.md §4.1, §4.2, §4.4; bead mimid-7n7n.23.6):
//! the room a device makes after its own-rooms pass, and a second device
//! joining it, are read back from the real server (the Chat's acceptance
//! record) and from the other device's group (its leaves, the epoch both
//! agree on); the KeyPackages are decoded and verified by mimi-mls's wire
//! type, not by the agent that made them.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, Server, assert_agreement, catch_up, device, server};
use mimi_mls::tls_codec::Deserialize;
use mimid_agent_core::self_room::NotSelfRoom;
use mimid_agent_core::{Agent, AgentError, HostOptions};

/// The self-room marker's component id (decision mimid-1wgh.229), written
/// out rather than taken from the code under test.
const MARKER: u16 = 0xF023;

/// The rooms the server records as accepted by `user` (decision
/// mimid-1wgh.63): what another device's `join_own_rooms` reads.
async fn accepted_rooms(server: &Server, user: &str) -> Vec<String> {
    let (_, chats) = server.store.projection_chats(user).await.unwrap();
    let mut rooms: Vec<String> = chats
        .into_iter()
        .filter(|chat| {
            chat.private_metadata.as_deref().is_some_and(|text| {
                let value: serde_json::Value = serde_json::from_str(text).unwrap();
                value["mimid.reviewcommit.com"] == serde_json::json!({"accepted": true})
            })
        })
        .map(|chat| chat.room_id)
        .collect();
    rooms.sort();
    rooms
}

/// a1, with the self room on, makes it in its first own-rooms pass and
/// records it as accepted in the next; returns the room.
async fn first_device_makes_it(a1: &mut Agent, server: &Server) -> String {
    a1.set_self_room_enabled(true);
    let made = a1.join_own_rooms().await.unwrap();
    let room = made.self_room_created.clone().expect("a self room made");
    assert!(made.failed.is_empty() && made.joined.is_empty(), "{made:?}");
    assert_eq!(a1.self_room_check(&room).unwrap(), Ok(()));
    assert_eq!(a1.self_room(), Some(room.clone()));
    // The next pass makes no second one, and records the first accepted.
    let again = a1.join_own_rooms().await.unwrap();
    assert_eq!(again.self_room_created, None, "{again:?}");
    assert_eq!(a1.self_rooms(), std::slice::from_ref(&room));
    assert_eq!(
        accepted_rooms(server, ALICE).await,
        std::slice::from_ref(&room)
    );
    room
}

/// a2, a second device of alice with the self room `enabled`, after its
/// first poll.
async fn second_device(server: &Server, dir: &std::path::Path, enabled: bool) -> Agent {
    let mut a2 = device(server, ALICE, dir, "a2").await;
    a2.set_self_room_enabled(enabled);
    a2.poll().await.unwrap();
    a2
}

/// The `app_components` list of each of `n` KeyPackages `agent` mints, as
/// a peer that fetched them would decode and verify them.
fn key_package_lists(agent: &mut Agent, n: u32) -> Vec<Vec<u16>> {
    agent
        .mint_key_packages(n)
        .unwrap()
        .into_iter()
        .map(|bytes| {
            mimi_mls::wire::KeyPackage::tls_deserialize_exact(&bytes[..])
                .unwrap()
                .verify(std::time::SystemTime::now())
                .unwrap()
                .app_components()
                .to_vec()
        })
        .collect()
}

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

#[tokio::test]
async fn with_the_self_room_off_none_is_made() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    assert!(!alice.self_room_enabled(), "off unless set");
    // A negative, and no wait: a device with the self room on makes it
    // in its first pass and records it in its second, so two passes are
    // where either would show.
    for _ in 0..2 {
        assert_eq!(alice.join_own_rooms().await.unwrap(), Default::default());
    }
    assert!(alice.rooms().is_empty());
    assert_eq!(alice.self_room(), None);
    assert!(accepted_rooms(&server, ALICE).await.is_empty());
}

#[tokio::test]
async fn a_second_device_finds_the_self_room_and_joins_it_by_external_commit() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut a1 = device(&server, ALICE, dir.path(), "a1").await;
    let room = first_device_makes_it(&mut a1, &server).await;

    let mut a2 = second_device(&server, dir.path(), true).await;
    let joined = a2.join_own_rooms().await.unwrap();
    assert_eq!(joined.joined, std::slice::from_ref(&room), "{joined:?}");
    assert_eq!(joined.self_room_created, None, "found, not made again");
    assert_eq!(a2.self_room_check(&room).unwrap(), Ok(()));
    assert_eq!(a2.self_room(), Some(room.clone()));
    catch_up(&mut a1, &a2, &server, &room).await;
    assert_agreement(&room, &a1, &a2);
    // Two leaves of alice's, one participant; still a self room on both.
    assert_eq!(a1.clients(&room).unwrap().len(), 2);
    assert_eq!(a1.participants(&room).unwrap(), vec![ALICE.to_owned()]);
    assert!(a1.is_self_room(&room).unwrap());

    // The marker went in the leaf of the external Commit only: no
    // KeyPackage of either device lists it (self-room.md §3.4).
    for lists in [key_package_lists(&mut a1, 2), key_package_lists(&mut a2, 2)] {
        for list in lists {
            assert!(!list.is_empty(), "the lists are read");
            assert!(!list.contains(&MARKER), "{list:x?}");
        }
    }
}

#[tokio::test]
async fn a_device_with_the_self_room_off_does_not_join_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut a1 = device(&server, ALICE, dir.path(), "a1").await;
    let room = first_device_makes_it(&mut a1, &server).await;

    // Decision mimid-1wgh.245: off, a device neither makes one nor joins
    // the one another device made.
    let mut a2 = second_device(&server, dir.path(), false).await;
    let outcome = a2.join_own_rooms().await.unwrap();
    assert!(
        outcome.joined.is_empty() && outcome.failed.is_empty(),
        "{outcome:?}"
    );
    let [(skipped, why)] = outcome.skipped.as_slice() else {
        panic!("{outcome:?}");
    };
    assert_eq!(skipped, &room);
    assert!(why.contains("self room"), "{why}");
    assert_eq!(outcome.self_room_created, None);
    assert!(a2.rooms().is_empty());
    assert_eq!(a1.clients(&room).unwrap().len(), 1, "no second leaf");
}

#[tokio::test]
async fn a_forgotten_device_leaves_the_self_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut a1 = device(&server, ALICE, dir.path(), "a1").await;
    let room = first_device_makes_it(&mut a1, &server).await;
    let mut a2 = second_device(&server, dir.path(), true).await;
    let joined = a2.join_own_rooms().await.unwrap();
    assert_eq!(joined.joined, std::slice::from_ref(&room), "{joined:?}");
    catch_up(&mut a1, &a2, &server, &room).await;
    assert_eq!(a1.clients(&room).unwrap().len(), 2);

    // self-room.md §4.4: forgetting a2 takes its leaf out of the self room.
    let lost = a1
        .devices()
        .await
        .unwrap()
        .into_iter()
        .find(|d| !d.this_device)
        .unwrap();
    assert_eq!(lost.signature_key, a2.signature_public_key());
    let forgotten = a1.forget_device(&lost.id).await.unwrap();
    assert_eq!(forgotten.removed_from, std::slice::from_ref(&room));
    assert!(forgotten.failed.is_empty(), "{forgotten:?}");
    let left = a1.clients(&room).unwrap();
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].signature_key, a1.signature_public_key());
    assert!(a1.is_self_room(&room).unwrap(), "still the self room");
}

/// self-room.md §4.1, decision mimid-1wgh.246 item 1: a pass in which a
/// room failed to join makes no self room, since the room that failed may
/// be the self room another device made. Here the room is one alice
/// accepted on a1 whose GroupInfo still carries a1's leave proposals,
/// which bob, the one member who could commit them, has not read: the hub
/// refuses an external Commit then, so a2's join of it fails, and fails
/// again at the next pass (carried from step 6; bead mimid-7n7n.23.7).
#[tokio::test]
async fn a_failed_join_in_the_pass_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut a1 = device(&server, ALICE, dir.path(), "a1").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(1).await.unwrap();
    let room = a1.host_room(&HostOptions::named("busy")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();
    let number = common::poll_until(&mut bob, &server, |e| match e {
        mimid_agent_core::Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(bob.join(number).unwrap(), room);
    // a1, with the self room off, records the room accepted and makes
    // no self room.
    assert_eq!(a1.join_own_rooms().await.unwrap(), Default::default());
    assert_eq!(
        accepted_rooms(&server, ALICE).await,
        std::slice::from_ref(&room)
    );
    // Proposals bob would commit if he read them.
    a1.leave(&room).await.unwrap();

    let mut a2 = second_device(&server, dir.path(), true).await;
    // No wait: each pass fails the join at once, and the second shows
    // the failure is not the first pass's alone.
    for pass in 0..2 {
        let outcome = a2.join_own_rooms().await.unwrap();
        assert!(
            outcome.failed.iter().any(|(r, _)| *r == room),
            "pass {pass}: {outcome:?}"
        );
        assert_eq!(outcome.self_room_created, None, "pass {pass}");
        assert!(a2.rooms().is_empty(), "pass {pass}");
        assert_eq!(a2.self_room(), None, "pass {pass}");
    }
    assert_eq!(
        accepted_rooms(&server, ALICE).await,
        std::slice::from_ref(&room),
        "no self room was made, so none is recorded"
    );
}
