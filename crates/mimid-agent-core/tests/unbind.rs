//! The agent unbinds its account's Chat when the last of the account's
//! clients leaves a room's group (docs/design/binary-live-stream.md
//! Section 8.1: "a client that processes a Commit removing the last of
//! its account's clients SHOULD then send `Unbind`", Section 8.7; bead
//! mimid-1wgh.177.1.7), or leaves a room as its last participant, when
//! no Commit will ever remove it (bead mimid-1wgh.177.1.20), through a
//! real mimid server.
//!
//! Oracles:
//!
//! - The server's own record of the Chat (`bound` in its database, which
//!   is what `ListChats` reports), read without the agent.
//! - The draft's rule that it is the account's LAST client: removing one
//!   of two devices leaves the Chat bound, though the removed device
//!   processed the Commit that removed it.
//! - Section 8.7: `Unbind` of a Chat already unbound is answered with an
//!   `Ack`, so two devices that both unbind raise no problem.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, Server, catch_up, device, poll_until, server};
use mimid_agent_core::{Agent, Event, HostOptions};

/// `agent` joins `room` from the invite it got.
async fn accept(agent: &mut Agent, server: &Server, room: &str) {
    let number = poll_until(agent, server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(agent.join(number).await.unwrap(), room);
}

/// `agent` reads Commits until it is out of `room`.
async fn left(agent: &mut Agent, server: &Server, room: &str) {
    poll_until(agent, server, |e| match e {
        Event::Left { room: r } if r == room => Some(()),
        _ => None,
    })
    .await;
}

/// Whether `user`'s Chat for `room` is bound, as the server's database
/// holds it.
async fn bound(server: &Server, user: &str, room: &str) -> bool {
    let (_, chats) = server.store.projection_chats(user).await.unwrap();
    let chats: Vec<_> = chats.into_iter().filter(|c| c.room_id == room).collect();
    assert_eq!(chats.len(), 1, "{user} has one Chat for {room}");
    chats[0].bound
}

/// bob removes alice, whose only device is in the room: once that device
/// has processed the Commit, alice's Chat is unbound.
#[tokio::test]
async fn removing_the_accounts_only_device_unbinds_its_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = bob.host_room(&HostOptions::named("r")).await.unwrap();
    bob.invite(&room, ALICE).await.unwrap();
    accept(&mut alice, &server, &room).await;
    catch_up(&mut alice, &bob, &server, &room).await;
    assert!(bound(&server, ALICE, &room).await);

    bob.remove(&room, ALICE).await.unwrap();
    left(&mut alice, &server, &room).await;
    assert!(!bound(&server, ALICE, &room).await);
    // bob's Chat is untouched.
    assert!(bound(&server, BOB, &room).await);
}

/// alice has two devices in the room and forgets one: the forgotten
/// device processes the Commit that removes it, but alice still has a
/// client in the group, so her Chat stays bound.
#[tokio::test]
async fn removing_one_of_two_devices_keeps_the_chat_bound() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut a1 = device(&server, ALICE, dir.path(), "a1").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    a1.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();
    accept(&mut bob, &server, &room).await;
    // Records the room as accepted, so a2 joins it.
    a1.join_own_rooms().await.unwrap();
    let mut a2 = device(&server, ALICE, dir.path(), "a2").await;
    a2.poll().await.unwrap();
    let joined = a2.join_own_rooms().await.unwrap();
    assert_eq!(joined.joined, std::slice::from_ref(&room), "{joined:?}");
    catch_up(&mut a1, &a2, &server, &room).await;
    catch_up(&mut bob, &a2, &server, &room).await;

    let lost = a1
        .devices()
        .await
        .unwrap()
        .into_iter()
        .find(|d| !d.this_device)
        .unwrap();
    let forgotten = a1.forget_device(&lost.id).await.unwrap();
    assert_eq!(forgotten.removed_from, std::slice::from_ref(&room));
    left(&mut a2, &server, &room).await;
    catch_up(&mut bob, &a1, &server, &room).await;
    assert!(bound(&server, ALICE, &room).await);
}

/// alice leaves with both her devices in the room: bob commits the
/// leave, each device processes it and unbinds, and the second `Unbind`
/// of an unbound Chat is harmless.
#[tokio::test]
async fn leaving_with_every_device_unbinds_the_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut a1 = device(&server, ALICE, dir.path(), "a1").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    a1.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();
    accept(&mut bob, &server, &room).await;
    a1.join_own_rooms().await.unwrap();
    let mut a2 = device(&server, ALICE, dir.path(), "a2").await;
    a2.poll().await.unwrap();
    let joined = a2.join_own_rooms().await.unwrap();
    assert_eq!(joined.joined, std::slice::from_ref(&room), "{joined:?}");
    catch_up(&mut a1, &a2, &server, &room).await;
    catch_up(&mut bob, &a2, &server, &room).await;

    a1.leave(&room).await.unwrap();
    poll_until(&mut bob, &server, |e| match e {
        Event::MembersChanged { room: r, .. } if *r == room => Some(()),
        _ => None,
    })
    .await;
    left(&mut a1, &server, &room).await;
    assert!(!bound(&server, ALICE, &room).await);
    // a2 unbinds the unbound Chat again; poll_until fails on a problem.
    left(&mut a2, &server, &room).await;
    assert!(!bound(&server, ALICE, &room).await);
}

/// alice is the room's only participant and leaves it: no one is left to
/// commit her Remove, so no Commit ever removes her, and she unbinds her
/// Chat once the hub has accepted her leave (bead mimid-1wgh.177.1.20).
#[tokio::test]
async fn leaving_a_room_alone_unbinds_the_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    assert!(bound(&server, ALICE, &room).await);

    alice.leave(&room).await.unwrap();
    assert!(!bound(&server, ALICE, &room).await);
    // A later receive has nothing left to unbind and raises no problem.
    let events = alice.poll().await.unwrap();
    assert!(
        !events.iter().any(|e| matches!(e, Event::Problem { .. })),
        "{events:?}"
    );
    assert!(!bound(&server, ALICE, &room).await);
}

/// alice leaves a room bob is still in, and bob has not committed her
/// leave yet: her clients are still in the group, so her Chat stays
/// bound, however often she polls.
#[tokio::test]
async fn an_uncommitted_leave_keeps_the_chat_bound() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = bob.host_room(&HostOptions::named("r")).await.unwrap();
    bob.invite(&room, ALICE).await.unwrap();
    accept(&mut alice, &server, &room).await;
    catch_up(&mut alice, &bob, &server, &room).await;

    alice.leave(&room).await.unwrap();
    alice.poll().await.unwrap();
    alice.poll().await.unwrap();
    assert!(bound(&server, ALICE, &room).await);
}
