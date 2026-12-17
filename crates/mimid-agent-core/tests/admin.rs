//! Room moderation from mimid-agent (bead mimid-90cd; decision
//! mimid-1wgh.62) through a real mimid server: alice hosts a room and is
//! its admin (decision mimid-1wgh.56); bob and carol are members.
//!
//! Oracles:
//!
//! - The hub's room policy (room-policy-04 §8.1.2, §8.1.3): what it
//!   accepts reaches every member; what it refuses (a member kicking,
//!   removing, banning or changing a role) changes nothing, and the hub
//!   still holds the participant list it held before.
//! - The participant list and roles the hub holds after each Commit
//!   (`Hub::room_summaries`), and the leaves each member sees.
//! - MLS agreement among the remaining members (RFC 9420 §8.7), and the
//!   target's own `Event::Left`.
//! - A banned user cannot come back: an invite is refused while banned,
//!   and its new device's GroupInfo request is refused by the hub.
//! - A kicked user comes back by asking (`Agent::join_open`), never by
//!   itself (room-policy-04 §2.1: "The user is allowed to re-enter the
//!   room at any time"; decision mimid-1wgh.364; bead
//!   mimid-1wgh.138.26): the others see the device return, and the
//!   user's other kicked device stays out until it asks too. A removed
//!   or banned user who asks is refused by the hub.

#![forbid(unsafe_code)]

mod common;

use common::{
    ALICE, BOB, CAROL, Server, assert_agreement, catch_up, device, leaves, poll_until, sends,
    server,
};
use mimid_agent_core::{Agent, AgentError, Event, HostOptions};

/// `agent` joins `room` from the invite it got.
async fn accept(agent: &mut Agent, server: &Server, room: &str) {
    let number = poll_until(agent, server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(agent.join(number).await.unwrap(), room);
}

/// The participant list the hub holds for `room`, as (user, role).
async fn hub_list(server: &Server, room: &str) -> Vec<(String, u32)> {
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

fn list(entries: &[(&str, u32)]) -> Vec<(String, u32)> {
    entries.iter().map(|(u, r)| ((*u).to_owned(), *r)).collect()
}

/// `agent` reads Commits until it is out of `room`.
async fn left(agent: &mut Agent, server: &Server, room: &str) {
    poll_until(agent, server, |e| match e {
        Event::Left { room: r } if r == room => Some(()),
        _ => None,
    })
    .await;
}

fn refused(result: Result<(), AgentError>) {
    assert!(
        matches!(&result, Err(AgentError::Refused { .. })),
        "{result:?}"
    );
}

/// alice's room with bob and carol in it.
async fn room_of_three(server: &Server, dir: &std::path::Path) -> (String, Agent, Agent, Agent) {
    let mut alice = device(server, ALICE, dir, "alice").await;
    let mut bob = device(server, BOB, dir, "bob").await;
    let mut carol = device(server, CAROL, dir, "carol").await;
    for agent in [&mut alice, &mut bob, &mut carol] {
        agent.publish_key_packages(2).await.unwrap();
    }
    let room = alice
        .host_room(&HostOptions::named("moderated"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    accept(&mut bob, server, &room).await;
    alice.invite(&room, CAROL).await.unwrap();
    accept(&mut carol, server, &room).await;
    catch_up(&mut bob, &alice, server, &room).await;
    assert_eq!(
        hub_list(server, &room).await,
        list(&[(ALICE, 3), (BOB, 2), (CAROL, 2)])
    );
    // Each records the room as accepted (decision mimid-1wgh.63), so a
    // new device is held back by the group and the hub, not by that.
    for agent in [&mut alice, &mut bob, &mut carol] {
        assert_eq!(agent.join_own_rooms().await.unwrap(), Default::default());
    }
    (room, alice, bob, carol)
}

#[tokio::test]
async fn a_member_cannot_moderate() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let (room, alice, mut bob, carol) = room_of_three(&server, dir.path()).await;
    let epoch = alice.epoch(&room).unwrap();
    refused(bob.kick(&room, CAROL).await);
    refused(bob.remove(&room, CAROL).await);
    refused(bob.ban(&room, CAROL).await);
    refused(bob.change_role(&room, CAROL, 3).await);
    // Nor promote himself: a role change acts on another user.
    assert!(matches!(
        bob.change_role(&room, BOB, 3).await,
        Err(AgentError::Invalid(_))
    ));
    assert_eq!(bob.epoch(&room).unwrap(), epoch);
    assert_eq!(
        hub_list(&server, &room).await,
        list(&[(ALICE, 3), (BOB, 2), (CAROL, 2)])
    );
    assert_agreement(&room, &alice, &bob);
    assert_agreement(&room, &alice, &carol);
}

#[tokio::test]
async fn an_admin_kicks_and_removes() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let (room, mut alice, mut bob, mut carol) = room_of_three(&server, dir.path()).await;

    // A kick removes carol's client and keeps her in the list.
    alice.kick(&room, CAROL).await.unwrap();
    left(&mut carol, &server, &room).await;
    catch_up(&mut bob, &alice, &server, &room).await;
    assert_eq!(
        hub_list(&server, &room).await,
        list(&[(ALICE, 3), (BOB, 2), (CAROL, 2)])
    );
    assert_eq!(
        leaves(&bob, &room),
        [(ALICE.to_owned(), None), (BOB.to_owned(), None)]
    );
    // A kicked user's new device does not come back by external Commit:
    // the group holds no client of hers (decision mimid-1wgh.61 item 3).
    let mut carol2 = device(&server, CAROL, dir.path(), "carol2").await;
    let own = carol2.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty(), "{own:?}");
    assert_eq!(own.skipped.len(), 1, "{own:?}");

    // A removal takes bob out of the list and the group.
    alice.remove(&room, BOB).await.unwrap();
    left(&mut bob, &server, &room).await;
    assert_eq!(
        hub_list(&server, &room).await,
        list(&[(ALICE, 3), (CAROL, 2)])
    );
    assert_eq!(leaves(&alice, &room), [(ALICE.to_owned(), None)]);

    // A removed user can be invited again.
    alice.invite(&room, BOB).await.unwrap();
    accept(&mut bob, &server, &room).await;
    assert_agreement(&room, &alice, &bob);
    sends(
        &mut alice,
        &server,
        &room,
        "welcome back",
        ALICE,
        &mut [&mut bob],
    )
    .await;
}

#[tokio::test]
async fn an_admin_bans_unbans_and_changes_roles() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let (room, mut alice, mut bob, mut carol) = room_of_three(&server, dir.path()).await;

    alice.ban(&room, CAROL).await.unwrap();
    left(&mut carol, &server, &room).await;
    catch_up(&mut bob, &alice, &server, &room).await;
    assert_eq!(
        hub_list(&server, &room).await,
        list(&[(ALICE, 3), (BOB, 2), (CAROL, 1)])
    );
    assert_eq!(
        bob.participant_roles(&room).unwrap(),
        list(&[(ALICE, 3), (BOB, 2), (CAROL, 1)])
    );
    // Banned carol cannot be added again, and her new device is refused
    // the GroupInfo by the hub.
    assert!(matches!(
        alice.invite(&room, CAROL).await,
        Err(AgentError::Invalid(_))
    ));
    let mut carol2 = device(&server, CAROL, dir.path(), "carol2").await;
    let own = carol2.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty(), "{own:?}");
    let [(_, why)] = own.skipped.as_slice() else {
        panic!("{own:?}");
    };
    assert!(why.contains("NotAuthorized"), "{why}");

    // alice makes bob an admin; bob, now holding canUnban, unbans carol.
    alice.change_role(&room, BOB, 3).await.unwrap();
    catch_up(&mut bob, &alice, &server, &room).await;
    bob.unban(&room, CAROL).await.unwrap();
    catch_up(&mut alice, &bob, &server, &room).await;
    assert_eq!(
        hub_list(&server, &room).await,
        list(&[(ALICE, 3), (BOB, 3), (CAROL, 2)])
    );
    // Unbanned, carol is a participant without clients; removed and
    // invited again, she is back.
    bob.remove(&room, CAROL).await.unwrap();
    bob.invite(&room, CAROL).await.unwrap();
    catch_up(&mut alice, &bob, &server, &room).await;
    accept(&mut carol, &server, &room).await;
    assert_agreement(&room, &alice, &carol);
    sends(
        &mut carol,
        &server,
        &room,
        "back",
        CAROL,
        &mut [&mut alice, &mut bob],
    )
    .await;
}

/// A kick (room-policy-04 §8.1.2 `canKick`) takes both of carol's
/// devices out and leaves her listed. No automatic pass brings either
/// back; her explicit join does, as §2.1 allows ("The user is allowed to
/// re-enter the room at any time"; §8.1.1 `canAddOwnClient`): the hub
/// accepts it, the others see her device return with the participant
/// list unchanged, and messages go both ways. Her other device, which
/// the kick also took out, still does not come back by itself (decision
/// mimid-1wgh.364; bead mimid-1wgh.138.26), only when it asks too.
#[tokio::test]
async fn a_kicked_user_comes_back_by_asking_never_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let (room, mut alice, mut bob, mut carol) = room_of_three(&server, dir.path()).await;
    let mut carol2 = device(&server, CAROL, dir.path(), "carol2").await;
    let own = carol2.join_own_rooms().await.unwrap();
    assert_eq!(own.joined, std::slice::from_ref(&room), "{own:?}");
    catch_up(&mut alice, &carol2, &server, &room).await;
    catch_up(&mut bob, &carol2, &server, &room).await;
    catch_up(&mut carol, &carol2, &server, &room).await;
    let three = [
        (ALICE.to_owned(), None),
        (BOB.to_owned(), None),
        (CAROL.to_owned(), None),
    ];

    alice.kick(&room, CAROL).await.unwrap();
    left(&mut carol, &server, &room).await;
    left(&mut carol2, &server, &room).await;
    catch_up(&mut bob, &alice, &server, &room).await;
    let listed = list(&[(ALICE, 3), (BOB, 2), (CAROL, 2)]);
    assert_eq!(hub_list(&server, &room).await, listed);
    assert_eq!(leaves(&alice, &room), three[..2]);
    // Nothing automatic brings her back.
    for agent in [&mut carol, &mut carol2] {
        let own = agent.join_own_rooms().await.unwrap();
        assert!(own.joined.is_empty(), "{own:?}");
    }
    assert_eq!(leaves(&alice, &room), three[..2]);

    // She asks: alice sees the Commit that adds her device, and the list
    // is as it was.
    carol.join_open(&room).await.unwrap();
    poll_until(&mut alice, &server, |e| match e {
        Event::MembersChanged {
            room: r,
            committer: Some(c),
            ..
        } if *r == room && c == CAROL => Some(()),
        _ => None,
    })
    .await;
    catch_up(&mut bob, &carol, &server, &room).await;
    assert_agreement(&room, &alice, &carol);
    assert_eq!(leaves(&alice, &room), three);
    assert_eq!(hub_list(&server, &room).await, listed);
    sends(
        &mut alice,
        &server,
        &room,
        "welcome back",
        ALICE,
        &mut [&mut bob, &mut carol],
    )
    .await;
    sends(
        &mut carol,
        &server,
        &room,
        "thanks",
        CAROL,
        &mut [&mut alice, &mut bob],
    )
    .await;

    // Her other device does not follow by itself, though the group holds
    // a client of hers again and the room is accepted again.
    carol.join_own_rooms().await.unwrap();
    let own = carol2.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty(), "{own:?}");
    assert_eq!(leaves(&alice, &room), three);
    // Asked, it comes back too.
    carol2.join_open(&room).await.unwrap();
    catch_up(&mut alice, &carol2, &server, &room).await;
    let mut four = three.to_vec();
    four.push((CAROL.to_owned(), None));
    assert_eq!(leaves(&alice, &room), four);
    assert_eq!(hub_list(&server, &room).await, listed);
}

/// Asking does not bring back a user the room no longer lists (removed,
/// §8.1.2 `canRemoveParticipant`) nor one it bans (role 1, which holds
/// no `canAddOwnClient`, §8.1.2 `canBan`): the hub refuses each the
/// GroupInfo, so nothing is sent and the group is unchanged (decision
/// mimid-1wgh.364).
#[tokio::test]
async fn a_removed_or_banned_user_does_not_come_back_by_asking() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let (room, mut alice, mut bob, mut carol) = room_of_three(&server, dir.path()).await;

    alice.remove(&room, BOB).await.unwrap();
    left(&mut bob, &server, &room).await;
    alice.ban(&room, CAROL).await.unwrap();
    left(&mut carol, &server, &room).await;
    let listed = list(&[(ALICE, 3), (CAROL, 1)]);
    assert_eq!(hub_list(&server, &room).await, listed);
    let epoch = alice.epoch(&room).unwrap();

    for agent in [&mut bob, &mut carol] {
        let refused = agent.join_open(&room).await;
        assert!(
            matches!(&refused, Err(AgentError::Refused { reason, .. }) if reason == "NotAuthorized"),
            "{refused:?}"
        );
    }
    assert_eq!(hub_list(&server, &room).await, listed);
    assert_eq!(leaves(&alice, &room), [(ALICE.to_owned(), None)]);
    assert_eq!(alice.epoch(&room).unwrap(), epoch);
}
