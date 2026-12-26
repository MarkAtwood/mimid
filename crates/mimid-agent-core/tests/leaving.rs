//! Leaving a room, as mls-extensions-11 §6.3 leaves it to the members:
//! the leaver cannot commit its own removal, so the leave depends on
//! another member's Commit (bead mimid-1wgh.198), through a mimid server
//! on loopback.
//!
//! - The leave is real at once: once the hub accepts alice's leave
//!   proposals, her stored group cannot follow a Commit that keeps her,
//!   which a hub that let a Commit leave her proposals out would order.
//!   mimid's hub refuses such a Commit (decision mimid-1wgh.6.5), so the
//!   Commit is bob's, built from his stored group outside the hub.
//! - Another member commits it: with bob, the member ranked first, away,
//!   carol commits alice's leave after her stagger (decision
//!   mimid-1wgh.214), and alice, who forgot the later epochs, still sees
//!   the Commit that removes her.
//! - The room is `Leaving` until that Commit, then `Left`.
//!
//! Oracles: bob's stored group follows his own Commit (it is valid), and
//! alice's did before the fix; the participant lists the hub's members
//! read from their groups; alice's `Left` only after the Commit.

#![forbid(unsafe_code)]
// The stagger is set through the test hook of the `fail-points` feature,
// which `--all-features` turns on.
#![cfg(feature = "fail-points")]

mod common;

use std::path::Path;
use std::time::Duration;

use common::{ALICE, BOB, CAROL, device, poll_until, server};
use mimi_mls::member::{ComponentOp, Member, MemberError};
use mimi_mls::{ErrorSource, Identity, Store};
use mimid_agent_core::{Agent, Event, HostOptions, RoomStatus};

/// `agent`'s group of `room` as stored in its database, with the identity
/// that owns it. The agent is dropped first, so nothing else writes the
/// database meanwhile.
fn stored_group(agent: Agent, room: &str) -> (Identity, Member) {
    let path = agent.database_path().to_owned();
    let user = agent.user().to_owned();
    let key = agent.signature_public_key().to_vec();
    let owner = agent.user_id().mls_owner();
    drop(agent);
    let group_id = group_id(&path, room);
    let store =
        Store::from_connection_for(rusqlite::Connection::open(&path).unwrap(), owner).unwrap();
    let identity = Identity::load(user.as_bytes(), &key, store).unwrap();
    let member = Member::load(&identity, &group_id).unwrap();
    (identity, member)
}

fn group_id(path: &Path, room: &str) -> Vec<u8> {
    let groups = mimid_agent_core::groups::describe_groups(path, None).unwrap();
    let id = groups
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["room"] == room)
        .and_then(|group| group["groupId"].as_str())
        .unwrap_or_else(|| panic!("no group of {room} in {groups}"));
    hex::decode(id).unwrap()
}

/// The Commits here carry no AppDataUpdate.
fn no_components(
    component_id: u16,
    _current: Option<&[u8]>,
    _op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    Err(format!("no component {component_id:#06x} here").into())
}

/// `host` hosts a room and invites each of `guests`, who join; every one
/// of them has caught up.
async fn room_of(server: &common::Server, host: &mut Agent, guests: &mut [&mut Agent]) -> String {
    let room = host
        .host_room(&HostOptions::named("leaving"))
        .await
        .unwrap();
    for guest in guests.iter_mut() {
        guest.publish_key_packages(1).await.unwrap();
        host.invite(&room, guest.user()).await.unwrap();
        let number = poll_until(guest, server, |e| match e {
            Event::InviteArrived { number } => Some(*number),
            _ => None,
        })
        .await;
        guest.join(number).await.unwrap();
    }
    for guest in guests.iter_mut() {
        common::catch_up(guest, host, server, &room).await;
    }
    room
}

#[tokio::test]
async fn once_the_hub_has_the_leave_the_leaver_cannot_follow_a_later_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = room_of(&server, &mut alice, &mut [&mut bob]).await;

    alice.leave(&room).await.unwrap();
    assert_eq!(alice.rooms()[0].status, RoomStatus::Leaving);

    // bob never read alice's proposals, so his Commit leaves them out.
    let (bob_identity, mut bob_group) = stored_group(bob, &room);
    let (alice_identity, mut alice_group) = stored_group(alice, &room);
    let epoch = alice_group.epoch();
    let bundle = bob_group
        .commit(&bob_identity, &[], &[], &[], no_components)
        .unwrap();
    bob_group.merge_pending_commit(&bob_identity).unwrap();
    assert_eq!(bob_group.epoch(), epoch + 1);
    assert_eq!(bob_group.members().len(), 2, "the Commit keeps alice");

    let result = alice_group.process(&alice_identity, &bundle.commit, no_components);
    // `InvalidCommit`: alice forgot her secrets when she left, so the
    // signature verifies and the UpdatePath does not.
    assert!(
        matches!(result, Err(MemberError::InvalidCommit(_))),
        "alice followed bob into epoch {}: {result:?}",
        alice_group.epoch()
    );
    assert_eq!(alice_group.epoch(), epoch);
}

#[tokio::test]
async fn the_next_member_commits_a_leave_the_first_has_not() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let mut carol = device(&server, CAROL, dir.path(), "carol").await;
    let room = room_of(&server, &mut alice, &mut [&mut bob, &mut carol]).await;
    let leaf = |agent: &Agent, user: &str| {
        agent
            .clients(&room)
            .unwrap()
            .into_iter()
            .find(|c| c.user == user)
            .unwrap()
            .leaf
    };
    assert!(
        leaf(&carol, BOB) < leaf(&carol, CAROL),
        "bob is ranked before carol"
    );
    let stagger = Duration::from_millis(200);
    carol.set_leave_commit_stagger(stagger);

    alice.leave(&room).await.unwrap();
    assert_eq!(alice.rooms()[0].status, RoomStatus::Leaving);

    // bob is away. carol stores the proposals and, ranked second, waits.
    poll_until(&mut carol, &server, |e| {
        matches!(e, Event::Proposal { room: r, .. } if *r == room).then_some(())
    })
    .await;
    assert_eq!(carol.participants(&room).unwrap(), [ALICE, BOB, CAROL]);
    tokio::time::sleep(stagger * 2).await; // clock is the event: carol's commit stagger runs out
    let committed = carol.poll().await.unwrap();
    assert!(
        committed.iter().any(|e| matches!(
            e,
            Event::MembersChanged { room: r, committer: Some(c), .. } if *r == room && c == CAROL
        )),
        "{committed:?}"
    );
    assert_eq!(carol.participants(&room).unwrap(), [BOB, CAROL]);

    // alice is leaving until she reads that Commit, and then left.
    assert_eq!(alice.rooms()[0].status, RoomStatus::Leaving);
    poll_until(&mut alice, &server, |e| {
        matches!(e, Event::Left { room: r } if *r == room).then_some(())
    })
    .await;
    assert_eq!(alice.rooms()[0].status, RoomStatus::Left);

    // bob, back, reads carol's Commit; whether he first tried his own,
    // which the hub refused, is no Problem.
    poll_until(&mut bob, &server, |e| match e {
        Event::MembersChanged { participants, .. } if participants == &[BOB, CAROL] => Some(()),
        _ => None,
    })
    .await;
    common::assert_agreement(&room, &bob, &carol);
}

/// An operator drops the room's pending proposals at the hub (decision
/// mimid-1wgh.378) after bob's agent stored them. bob's Commit of them is
/// refused, as one including a proposal the hub no longer holds; his
/// agent then asks the hub for the epoch's pending proposals
/// (protocol-07 §5.6) and discards the ones the hub does not list, so
/// his next change is accepted. Before the fix every later Commit of
/// his included them and was refused (bead mimid-hehk.252).
#[tokio::test]
async fn after_the_hub_drops_the_pending_proposals_the_next_change_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = room_of(&server, &mut alice, &mut [&mut bob]).await;
    let epoch = bob.epoch(&room).unwrap();

    alice.leave(&room).await.unwrap();
    let (_, dropped) = server.hub.drop_pending_proposals(&room).await.unwrap();
    assert!(dropped > 0, "alice's leave was pending");

    // bob stores alice's proposals and, the first eligible committer,
    // commits them at once; the hub refuses that Commit.
    poll_until(&mut bob, &server, |e| {
        matches!(e, Event::Proposal { room: r, .. } if *r == room).then_some(())
    })
    .await;
    assert_eq!(bob.epoch(&room).unwrap(), epoch, "the hub refused it");

    bob.rekey(&room).await.unwrap();
    assert_eq!(bob.epoch(&room).unwrap(), epoch + 1);
    assert_eq!(
        bob.participants(&room).unwrap(),
        [ALICE, BOB],
        "the dropped leave is not committed"
    );
}
