//! Removing all of this user's clients from a room while staying a
//! participant (bead mimid-1wgh.138.2), through a mimid server on
//! loopback: room-policy-04 §5, "Ordinary users cannot leave or be
//! removed, however a user can remove all its clients from the
//! associated MLS group", by §8.1.2 `canRemoveOwnClient`, which "cannot
//! be committed by the leaving user".
//!
//! Oracles:
//!
//! - The hub's room policy: it accepts the proposals and the other
//!   user's Commit of them, and the participant list it holds afterwards
//!   still names the user, in the role it had.
//! - The leaves the other member sees: none of the user's.
//! - Each of the user's devices gets `Event::Left`.
//! - The room does not come back by itself: `Agent::join_own_rooms` on
//!   each of the user's devices, and on a new one, joins nothing
//!   (decision mimid-1wgh.63 item 6: a device that left withdraws the
//!   record of the user's acceptance). The user's own request,
//!   `Agent::join_open`, would bring any device back, as after a kick
//!   (decision mimid-1wgh.364; tests/admin.rs), and is not made here.
//! - The way back (bead mimid-1wgh.138.17): `Agent::rejoin_unplugged` on
//!   the device that unplugged joins by external Commit (§8.1.1
//!   `canAddOwnClient`, the user still a participant); the hub accepts
//!   it, the other member sees the leaf, and messages go both ways. It
//!   is refused on a device that did not unplug the room, so a kicked
//!   user, whom the group shows the same way, does not come back by it.

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::{ALICE, BOB, Server, catch_up, device, leaves, poll_until, sends, server};
use mimi_mls::member::{Member, PendingProposal};
use mimi_mls::{Identity, Store};
use mimid_agent_core::{Agent, AgentError, Declined, Event, HostOptions, NotSent, RoomStatus};

/// `agent` joins `room` from the invite it got.
async fn accept(agent: &mut Agent, server: &Server, room: &str) {
    let number = poll_until(agent, server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(agent.join(number).await.unwrap(), room);
}

/// The users of the participant list the hub holds for `room`, in order.
async fn hub_users(server: &Server, room: &str) -> Vec<String> {
    server
        .hub
        .room_summaries(Some(room))
        .await
        .unwrap()
        .remove(0)
        .participants
        .unwrap()
        .into_iter()
        .map(|(user, _)| String::from_utf8(user).unwrap())
        .collect()
}

/// `agent` reads Commits until it is out of `room`.
async fn left(agent: &mut Agent, server: &Server, room: &str) {
    poll_until(agent, server, |e| match e {
        Event::Left { room: r } if r == room => Some(()),
        _ => None,
    })
    .await;
}

/// The proposals stored in `agent`'s group of `room` in its database.
/// The agent is dropped first, so nothing else writes the database
/// meanwhile; the caller opens the device again to go on.
fn stored_proposals(agent: Agent, room: &str) -> Vec<PendingProposal> {
    let path = agent.database_path().to_owned();
    let user = agent.user().to_owned();
    let key = agent.signature_public_key().to_vec();
    let owner = agent.user_id().mls_owner();
    drop(agent);
    let group_id = group_id(&path, room);
    let store =
        Store::from_connection_for(rusqlite::Connection::open(&path).unwrap(), owner).unwrap();
    let identity = Identity::load(user.as_bytes(), &key, store).unwrap();
    Member::load(&identity, &group_id)
        .unwrap()
        .pending_proposals()
        .unwrap()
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

/// alice hosts a room with `options` and adds bob; bob has a second
/// device, which joins by external Commit. Then bob removes all his
/// clients, alice commits it, and the room stays out of bob's devices
/// until bob's first device rejoins it, which only that device can. With
/// `kick`, alice then kicks bob, and nothing brings him back.
async fn bob_unplugs(options: &HostOptions, kick: bool) {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(options).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    accept(&mut bob, &server, &room).await;
    catch_up(&mut bob, &alice, &server, &room).await;
    // bob records the room as accepted, so his second device joins it.
    bob.join_own_rooms().await.unwrap();
    let mut bob2 = device(&server, BOB, dir.path(), "bob2").await;
    let own = bob2.join_own_rooms().await.unwrap();
    assert_eq!(own.joined, std::slice::from_ref(&room), "{own:?}");
    catch_up(&mut alice, &bob2, &server, &room).await;
    catch_up(&mut bob, &bob2, &server, &room).await;
    assert_eq!(
        leaves(&alice, &room),
        [
            (ALICE.to_owned(), None),
            (BOB.to_owned(), None),
            (BOB.to_owned(), None)
        ]
    );
    let before = server
        .hub
        .room_summaries(Some(&room))
        .await
        .unwrap()
        .remove(0)
        .participants;

    bob.remove_own_clients(&room).await.unwrap();
    assert_eq!(bob.rooms()[0].status, RoomStatus::Leaving);
    // alice, the one client of another user, commits it.
    poll_until(&mut alice, &server, |e| match e {
        Event::MembersChanged {
            room: r,
            committer: Some(c),
            participants,
            ..
        } if *r == room && c == ALICE => Some(participants.clone()),
        _ => None,
    })
    .await;
    left(&mut bob, &server, &room).await;
    left(&mut bob2, &server, &room).await;
    for agent in [&bob, &bob2] {
        let state = agent.rooms().into_iter().find(|r| r.uri == room).unwrap();
        assert_eq!(state.status, RoomStatus::Left);
    }

    // bob is still a participant, in the role he had; none of his
    // clients is in the group.
    assert_eq!(
        server
            .hub
            .room_summaries(Some(&room))
            .await
            .unwrap()
            .remove(0)
            .participants,
        before
    );
    assert_eq!(hub_users(&server, &room).await, [ALICE, BOB]);
    assert_eq!(alice.participants(&room).unwrap(), [ALICE, BOB]);
    assert_eq!(leaves(&alice, &room), [(ALICE.to_owned(), None)]);

    // Nothing brings the room back: not the next pass of either device,
    // nor a new device of bob's.
    for agent in [&mut bob, &mut bob2] {
        let own = agent.join_own_rooms().await.unwrap();
        assert!(own.joined.is_empty(), "{own:?}");
        assert!(own.failed.is_empty(), "{own:?}");
    }
    let mut bob3 = device(&server, BOB, dir.path(), "bob3").await;
    let own = bob3.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty(), "{own:?}");
    assert!(own.failed.is_empty(), "{own:?}");
    assert_eq!(leaves(&alice, &room), [(ALICE.to_owned(), None)]);

    // The way back is the device that unplugged: bob's second device,
    // whose client bob's first removed, has no record of an unplug, nor
    // has alice, who is in the room.
    for agent in [&mut bob2, &mut alice] {
        let refused = agent.rejoin_unplugged(&room).await;
        assert!(
            matches!(&refused, Err(AgentError::Invalid(_))),
            "{refused:?}"
        );
    }
    assert_eq!(leaves(&alice, &room), [(ALICE.to_owned(), None)]);

    // bob's first device rejoins by external Commit: the hub accepts it,
    // the participant list is as it was, and alice sees his leaf.
    bob.rejoin_unplugged(&room).await.unwrap();
    let state = bob.rooms().into_iter().find(|r| r.uri == room).unwrap();
    assert_eq!(state.status, RoomStatus::Active);
    catch_up(&mut alice, &bob, &server, &room).await;
    assert_eq!(
        leaves(&alice, &room),
        [(ALICE.to_owned(), None), (BOB.to_owned(), None)]
    );
    assert_eq!(hub_users(&server, &room).await, [ALICE, BOB]);
    sends(
        &mut alice,
        &server,
        &room,
        "welcome back",
        ALICE,
        &mut [&mut bob],
    )
    .await;
    sends(&mut bob, &server, &room, "thanks", BOB, &mut [&mut alice]).await;
    // Plugged in, there is nothing to plug back.
    let refused = bob.rejoin_unplugged(&room).await;
    assert!(
        matches!(&refused, Err(AgentError::Invalid(_))),
        "{refused:?}"
    );
    // bob's next pass records the room accepted again, so his device
    // that was never in it joins; his second device, which the unplug
    // took out, does not (bead mimid-1wgh.138.19).
    bob.join_own_rooms().await.unwrap();
    let own = bob3.join_own_rooms().await.unwrap();
    assert_eq!(own.joined, std::slice::from_ref(&room), "{own:?}");
    let own = bob2.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty(), "{own:?}");
    catch_up(&mut alice, &bob3, &server, &room).await;
    catch_up(&mut bob, &bob3, &server, &room).await;
    assert_eq!(
        leaves(&alice, &room),
        [
            (ALICE.to_owned(), None),
            (BOB.to_owned(), None),
            (BOB.to_owned(), None)
        ]
    );

    if !kick {
        return;
    }
    // A kick leaves bob listed with no client, as the unplug did, but no
    // device of his unplugged the room since: no sync brings him back,
    // and neither does a rejoin (decision mimid-1wgh.61 item 3).
    alice.kick(&room, BOB).await.unwrap();
    left(&mut bob, &server, &room).await;
    assert_eq!(hub_users(&server, &room).await, [ALICE, BOB]);
    let own = bob.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty(), "{own:?}");
    assert!(own.failed.is_empty(), "{own:?}");
    let refused = bob.rejoin_unplugged(&room).await;
    assert!(
        matches!(&refused, Err(AgentError::Invalid(_))),
        "{refused:?}"
    );
    assert_eq!(leaves(&alice, &room), [(ALICE.to_owned(), None)]);
    // bob's other device has not read the kick yet, so its pass records
    // the room accepted again, and a new device of bob's then tries it:
    // the GroupInfo's tree holds no client of bob's, so it does not join
    // (decisions mimid-1wgh.61 item 3, mimid-1wgh.364; bead mimid-xd9l).
    bob3.join_own_rooms().await.unwrap();
    let mut bob4 = device(&server, BOB, dir.path(), "bob4").await;
    let own = bob4.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty(), "{own:?}");
    assert!(
        own.skipped
            .iter()
            .any(|(r, why)| *r == room && why.contains("no client of")),
        "{own:?}"
    );
    left(&mut bob3, &server, &room).await;
    assert_eq!(leaves(&alice, &room), [(ALICE.to_owned(), None)]);
}

/// A one-to-one room (room-policy-04 §5): bob cannot leave it, and can
/// remove his clients from it.
#[tokio::test]
async fn a_user_removes_all_its_clients_from_a_one_to_one_room() {
    bob_unplugs(&HostOptions::direct(), false).await;
}

/// An ordinary room: the same, and bob stays a participant.
#[tokio::test]
async fn a_user_removes_all_its_clients_from_an_ordinary_room() {
    bob_unplugs(&HostOptions::named("ordinary"), true).await;
}

/// In a one-to-one room, `leave` is refused (§5) and nothing is sent.
#[tokio::test]
async fn leaving_a_one_to_one_room_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(&HostOptions::direct()).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    accept(&mut bob, &server, &room).await;
    catch_up(&mut bob, &alice, &server, &room).await;
    let epoch = bob.epoch(&room).unwrap();
    let refused = bob.leave(&room).await;
    assert!(
        matches!(&refused, Err(AgentError::Invalid(why)) if why.contains("room-policy-04 §5")),
        "{refused:?}"
    );
    assert_eq!(bob.rooms()[0].status, RoomStatus::Active);
    assert_eq!(bob.epoch(&room).unwrap(), epoch);
    assert_eq!(hub_users(&server, &room).await, [ALICE, BOB]);
}

/// With no client of another user in the group, nobody could commit the
/// removal, so it is refused and nothing is sent.
#[tokio::test]
async fn removing_ones_clients_with_nobody_to_commit_it_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let room = alice.host_room(&HostOptions::named("alone")).await.unwrap();
    let refused = alice.remove_own_clients(&room).await;
    assert!(
        matches!(&refused, Err(AgentError::Invalid(_))),
        "{refused:?}"
    );
    assert_eq!(alice.rooms()[0].status, RoomStatus::Active);
    assert!(matches!(
        alice.remove_own_clients("mimi://a.example/r/nowhere").await,
        Err(AgentError::NoSuchRoom(_))
    ));
}

/// Declining an invite to a one-to-one room (decision mimid-1wgh.358,
/// bug mimid-1wgh.138.20): bob cannot leave it (§5), so his devices
/// leave the group as with `remove_own_clients`, and he stays in the
/// participant list. The room is not shown at bob's, and it is no room
/// he unplugged: `rejoin_unplugged` does not bring it back.
#[tokio::test]
async fn declining_a_one_to_one_invite_removes_the_users_clients() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(&HostOptions::direct()).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    assert_eq!(
        leaves(&alice, &room),
        [(ALICE.to_owned(), None), (BOB.to_owned(), None)]
    );
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(
        bob.decline_invite(number).await.unwrap(),
        Declined::Unplugging {
            room: room.clone(),
            queued: false
        }
    );
    assert!(bob.invites().is_empty());
    assert!(bob.rooms().is_empty(), "{:?}", bob.rooms());
    // alice, the one client of another user, commits it.
    poll_until(&mut alice, &server, |e| match e {
        Event::MembersChanged {
            room: r,
            committer: Some(c),
            ..
        } if *r == room && c == ALICE => Some(()),
        _ => None,
    })
    .await;
    assert_eq!(leaves(&alice, &room), [(ALICE.to_owned(), None)]);
    assert_eq!(alice.participants(&room).unwrap(), [ALICE, BOB]);
    assert_eq!(hub_users(&server, &room).await, [ALICE, BOB]);
    // bob reads that Commit; nothing of the room comes out of it.
    loop {
        let events = bob.poll().await.unwrap();
        if events.is_empty() {
            break;
        }
        assert!(
            events.iter().all(|e| !format!("{e:?}").contains(&room)),
            "{events:?}"
        );
    }
    assert!(bob.rooms().is_empty(), "{:?}", bob.rooms());
    let refused = bob.rejoin_unplugged(&room).await;
    assert!(
        matches!(&refused, Err(AgentError::Invalid(_))),
        "{refused:?}"
    );
}

/// Declining an invite to a room whose policy lets no participant leave
/// (no `canRemoveSelf`, room-policy-04 §8.1.2): the hub refuses the
/// leave, so only the invite here goes (decision mimid-1wgh.358). bob's
/// device stays in the group and he in the participant list, and this
/// device follows the room no further: nothing of it comes out, even
/// after alice writes in it.
#[tokio::test]
async fn a_declined_invite_whose_leave_is_refused_is_dropped_here() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(1).await.unwrap();
    let options = HostOptions {
        roles: Some(common::roles_without_leaving()),
        ..HostOptions::named("no exit")
    };
    let room = alice.host_room(&options).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    let declined = bob.decline_invite(number).await.unwrap();
    assert!(
        matches!(
            &declined,
            Declined::Kept { room: Some(r), why: NotSent::Refused(_) } if *r == room
        ),
        "{declined:?}"
    );
    assert!(bob.invites().is_empty());
    assert!(bob.rooms().is_empty(), "{:?}", bob.rooms());
    assert_eq!(hub_users(&server, &room).await, [ALICE, BOB]);
    assert_eq!(
        leaves(&alice, &room),
        [(ALICE.to_owned(), None), (BOB.to_owned(), None)]
    );
    alice.send_text(&room, "still there?").await.unwrap();
    loop {
        let events = bob.poll().await.unwrap();
        if events.is_empty() {
            break;
        }
        assert!(
            events.iter().all(|e| !format!("{e:?}").contains(&room)),
            "{events:?}"
        );
    }
    assert!(bob.rooms().is_empty(), "{:?}", bob.rooms());
}

/// alice hosts a room with `options` and invites bob, whose phone and
/// laptop both get its Welcome. The phone accepts and records it; the
/// laptop learns that from the account's Chats and then declines.
/// Returns alice, the phone, the laptop, the room and what the laptop's
/// decline did.
async fn bob_declines_on_his_laptop(
    dir: &std::path::Path,
    server: &Server,
    options: &HostOptions,
) -> (Agent, Agent, Agent, String, Declined) {
    let mut alice = device(server, ALICE, dir, "alice").await;
    let mut phone = device(server, BOB, dir, "phone").await;
    let mut laptop = device(server, BOB, dir, "laptop").await;
    phone.publish_key_packages(1).await.unwrap();
    laptop.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(options).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    assert_eq!(
        leaves(&alice, &room),
        [
            (ALICE.to_owned(), None),
            (BOB.to_owned(), None),
            (BOB.to_owned(), None)
        ]
    );
    accept(&mut phone, server, &room).await;
    catch_up(&mut phone, &alice, server, &room).await;
    // The phone records the room as accepted (decision mimid-1wgh.63).
    phone.join_own_rooms().await.unwrap();
    let number = poll_until(&mut laptop, server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    // The laptop reads the account's Chats, which say so; its pending
    // invite keeps it from joining the room by external Commit.
    let own = laptop.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty(), "{own:?}");
    let declined = laptop.decline_invite(number).await.unwrap();
    assert!(laptop.invites().is_empty());
    assert!(laptop.rooms().is_empty(), "{:?}", laptop.rooms());
    (alice, phone, laptop, room, declined)
}

/// Reads everything `agent` has; nothing of `room` comes out of it.
async fn nothing_of(agent: &mut Agent, room: &str) {
    loop {
        let events = agent.poll().await.unwrap();
        if events.is_empty() {
            break;
        }
        assert!(
            events.iter().all(|e| !format!("{e:?}").contains(room)),
            "{events:?}"
        );
    }
}

/// Declining on one device when another device of the user accepted the
/// room (bead mimid-1wgh.138.25; decision mimid-1wgh.358 as Mark revised
/// its exception 1): only the declining device leaves the group, by a
/// Remove of its own leaf that alice commits. bob stays a participant,
/// his phone still reads the room, the record of his acceptance stands
/// (a new device of his joins), and the laptop records no unplug, so
/// `rejoin_unplugged` refuses it as after any single-device removal
/// (bead mimid-1wgh.138.19, 2b).
#[tokio::test]
async fn declining_on_one_device_after_another_accepted_removes_only_that_device() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let (mut alice, mut phone, mut laptop, room, declined) =
        bob_declines_on_his_laptop(dir.path(), &server, &HostOptions::named("ordinary")).await;
    assert_eq!(
        declined,
        Declined::RemovingThisDevice {
            room: room.clone(),
            queued: false
        }
    );
    // alice, the one client of another user, commits it.
    poll_until(&mut alice, &server, |e| match e {
        Event::MembersChanged {
            room: r,
            committer: Some(c),
            ..
        } if *r == room && c == ALICE => Some(()),
        _ => None,
    })
    .await;
    assert_eq!(
        leaves(&alice, &room),
        [(ALICE.to_owned(), None), (BOB.to_owned(), None)]
    );
    assert_eq!(alice.participants(&room).unwrap(), [ALICE, BOB]);
    assert_eq!(hub_users(&server, &room).await, [ALICE, BOB]);
    // The phone follows the Commit and still reads the room.
    catch_up(&mut phone, &alice, &server, &room).await;
    assert_eq!(phone.rooms()[0].status, RoomStatus::Active);
    sends(
        &mut alice,
        &server,
        &room,
        "just the phone now",
        ALICE,
        &mut [&mut phone],
    )
    .await;
    sends(&mut phone, &server, &room, "yes", BOB, &mut [&mut alice]).await;
    // The laptop reads its removal; nothing of the room comes out.
    nothing_of(&mut laptop, &room).await;
    assert!(laptop.rooms().is_empty(), "{:?}", laptop.rooms());
    let refused = laptop.rejoin_unplugged(&room).await;
    assert!(
        matches!(&refused, Err(AgentError::Invalid(_))),
        "{refused:?}"
    );
    // The laptop's next pass neither rejoins the room nor withdraws the
    // phone's acceptance: a new device of bob's joins it.
    let own = laptop.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty(), "{own:?}");
    let mut tablet = device(&server, BOB, dir.path(), "tablet").await;
    let own = tablet.join_own_rooms().await.unwrap();
    assert_eq!(own.joined, std::slice::from_ref(&room), "{own:?}");
}

/// As above in a room whose roles lack `canRemoveOwnClient`
/// (room-policy-04 §8.1.2): the hub refuses the Remove, so only the
/// invite here goes, with the honest answer of decision mimid-1wgh.358
/// exception 2. The laptop's leaf stays in the group, the phone is
/// untouched, and the phone's acceptance stands.
#[tokio::test]
async fn declining_on_one_device_in_a_room_refusing_it_drops_it_here() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let options = HostOptions {
        roles: Some(common::roles_without_leaving()),
        ..HostOptions::named("no exit")
    };
    let (mut alice, mut phone, mut laptop, room, declined) =
        bob_declines_on_his_laptop(dir.path(), &server, &options).await;
    assert!(
        matches!(
            &declined,
            Declined::Kept { room: Some(r), why: NotSent::Refused(_) } if *r == room
        ),
        "{declined:?}"
    );
    assert_eq!(
        leaves(&alice, &room),
        [
            (ALICE.to_owned(), None),
            (BOB.to_owned(), None),
            (BOB.to_owned(), None)
        ]
    );
    assert_eq!(hub_users(&server, &room).await, [ALICE, BOB]);
    sends(
        &mut alice,
        &server,
        &room,
        "still there?",
        ALICE,
        &mut [&mut phone],
    )
    .await;
    nothing_of(&mut laptop, &room).await;
    assert!(laptop.rooms().is_empty(), "{:?}", laptop.rooms());
    let own = laptop.join_own_rooms().await.unwrap();
    assert!(own.joined.is_empty(), "{own:?}");
    let mut tablet = device(&server, BOB, dir.path(), "tablet").await;
    let own = tablet.join_own_rooms().await.unwrap();
    assert_eq!(own.joined, std::slice::from_ref(&room), "{own:?}");
}

/// The hub refuses bob's leave in a room whose roles let nobody leave
/// (room-policy-04 §8.1.2). His proposals stay in his group, and no
/// other member has them to commit, so they must go when the refusal
/// ends the outbox entry: otherwise OpenMLS refuses his next message
/// with PendingProposal for good (bead mimid-hehk.167).
#[tokio::test]
async fn a_refused_leave_leaves_no_proposal_that_blocks_sending() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(1).await.unwrap();
    let options = HostOptions {
        roles: Some(common::roles_without_leaving()),
        ..HostOptions::named("no exit")
    };
    let room = alice.host_room(&options).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    accept(&mut bob, &server, &room).await;
    catch_up(&mut bob, &alice, &server, &room).await;

    let refused = bob.leave(&room).await;
    assert!(
        matches!(&refused, Err(AgentError::Refused { .. })),
        "{refused:?}"
    );
    assert_eq!(bob.rooms()[0].status, RoomStatus::Active);
    drop(bob);
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    sends(
        &mut bob,
        &server,
        &room,
        "still here",
        BOB,
        &mut [&mut alice],
    )
    .await;
    assert!(stored_proposals(bob, &room).is_empty());
}

/// The same for the other way out: the hub refuses the Remove of this
/// user's clients (room-policy-04 §8.1.2 `canRemoveOwnClient`), and the
/// refused proposals must not stop the user's next message (bead
/// mimid-hehk.167).
#[tokio::test]
async fn a_refused_own_client_removal_leaves_no_proposal_that_blocks_sending() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(1).await.unwrap();
    let options = HostOptions {
        roles: Some(common::roles_without_leaving()),
        ..HostOptions::named("no exit")
    };
    let room = alice.host_room(&options).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    accept(&mut bob, &server, &room).await;
    catch_up(&mut bob, &alice, &server, &room).await;

    let refused = bob.remove_own_clients(&room).await;
    assert!(
        matches!(&refused, Err(AgentError::Refused { .. })),
        "{refused:?}"
    );
    assert_eq!(bob.rooms()[0].status, RoomStatus::Active);
    drop(bob);
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    sends(
        &mut bob,
        &server,
        &room,
        "still here",
        BOB,
        &mut [&mut alice],
    )
    .await;
    assert!(stored_proposals(bob, &room).is_empty());
}
