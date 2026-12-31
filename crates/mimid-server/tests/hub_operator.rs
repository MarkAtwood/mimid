//! Operator remove and ban (bead mimid-1wgh.47.5; decision mimid-1wgh.6.46
//! as amended 2026-11-15): the hub proposes, as the room's external
//! sender, the Remove of a user's clients and the participant_list change;
//! a member commits them; the user is gone, or listed as banned.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use mimi_protocol::UpdateResult;
use mimi_protocol::components::apply_commit_op;
use mimid_server::hub::{HubError, Removal};

use common::*;
use update::{commit_request, member_room, response};

/// The room's participant list, as (user, role).
async fn participants(hub: &mimid_server::hub::Hub) -> Vec<(Vec<u8>, u32)> {
    hub.room_summaries(Some(ROOM_ID)).await.unwrap()[0]
        .participants
        .clone()
        .unwrap()
}

/// The hub removes (or bans) bob; alice processes the hub's proposals and
/// commits them; the hub accepts the Commit. Returns the room's members and
/// participants after it.
async fn remove_bob(removal: Removal) -> (Vec<(u32, Vec<u8>)>, Vec<(Vec<u8>, u32)>) {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let mut room = member_room(&hub, ROOM_ID, b"operator-group").await;
    assert_eq!(
        hub.room_summaries(Some(ROOM_ID)).await.unwrap()[0]
            .members
            .len(),
        2
    );

    let answer = hub.remove_user(ROOM_ID, BOB, removal).await.unwrap();
    assert!(
        matches!(response(&answer).0, UpdateResult::Success { .. }),
        "the hub accepts its own proposals"
    );
    let proposals = store.pending_proposals(ROOM_ID, 1).await.unwrap();
    assert_eq!(proposals.len(), 2, "bob's one client, and the list change");

    for proposal in &proposals {
        room.alice_group
            .process(&room.alice, proposal, apply_commit_op)
            .unwrap();
    }
    let bundle = room
        .alice_group
        .commit(&room.alice, &[], &[], &[], apply_commit_op)
        .unwrap();
    room.alice_group.merge_pending_commit(&room.alice).unwrap();
    let tree = room.alice_group.ratchet_tree().unwrap();
    let answer = hub
        .update(
            ROOM_ID,
            &domain(),
            &commit_request(&bundle.commit, None, &bundle.group_info, &tree),
        )
        .await
        .unwrap();
    assert!(
        matches!(response(&answer).0, UpdateResult::Success { .. }),
        "alice's Commit of the hub's proposals is accepted"
    );
    let summary = hub.room_summaries(Some(ROOM_ID)).await.unwrap().remove(0);
    let after = participants(&hub).await;
    close_hub(store, hub).await;
    (summary.members, after)
}

#[tokio::test]
async fn an_operator_removal_takes_effect_at_the_next_commit() {
    let (members, participants) = remove_bob(Removal::Remove).await;
    assert_eq!(
        members
            .iter()
            .map(|(_, id)| id.as_slice())
            .collect::<Vec<_>>(),
        [ALICE]
    );
    assert_eq!(
        participants
            .iter()
            .map(|(u, _)| u.as_slice())
            .collect::<Vec<_>>(),
        [ALICE]
    );
}

#[tokio::test]
async fn an_operator_ban_leaves_the_user_listed_as_banned() {
    let (members, participants) = remove_bob(Removal::Ban).await;
    assert_eq!(
        members
            .iter()
            .map(|(_, id)| id.as_slice())
            .collect::<Vec<_>>(),
        [ALICE]
    );
    assert!(
        participants.contains(&(BOB.to_vec(), 1)),
        "{participants:?}"
    );
}

#[tokio::test]
async fn only_listed_users_in_hosted_rooms_can_be_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let _room = member_room(&hub, ROOM_ID, b"operator-refusals").await;
    assert!(matches!(
        hub.remove_user(ROOM_ID, b"mimi://b.example/u/nobody", Removal::Remove)
            .await,
        Err(HubError::NotListed)
    ));
    assert!(matches!(
        hub.remove_user("mimi://a.example/r/elsewhere", BOB, Removal::Remove)
            .await,
        Err(HubError::NoSuchRoom)
    ));
    close_hub(store, hub).await;
}

/// Bead mimid-hehk.353: a user's identity is bytes a peer can choose.
/// A removal logs its participant-list index, not that text, so a
/// newline or terminal escape in it cannot forge a log line or field.
#[tokio::test]
async fn a_removed_users_identity_cannot_forge_log_lines() {
    let logs = capture_logs();
    let forged =
        b"mimi://b.example/u/mallory\n2026-12-16T00:00:00Z  INFO forged=yes\x1b[2J\xe2\x80\xae";
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let mut spec = GroupSpec::valid_for(&hub);
    spec.participant_list = Some(participant_list(&[ALICE, BOB, forged]));
    let group = build_group(&spec, b"forged-user-log");
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .unwrap();

    let answer = hub
        .remove_user(ROOM_ID, forged, Removal::Remove)
        .await
        .unwrap();
    assert!(
        matches!(response(&answer).0, UpdateResult::Success { .. }),
        "the hub accepts its own proposals"
    );
    close_hub(store, hub).await;

    let text = logs.contents();
    let line = text
        .lines()
        .find(|line| line.contains("hub proposed a user's removal"))
        .unwrap_or_else(|| panic!("the removal is logged: {text}"));
    assert!(line.contains("user_index=2"), "{line}");
    assert!(!line.contains("user="), "{line}");
    assert!(!text.contains("forged=yes"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
    assert!(!text.contains('\u{202e}'), "{text}");
    assert!(!text.contains("mimi://b.example/u/mallory"), "{text}");
}

/// Bead mimid-hehk.301: the users of a domain who share a hosted room
/// with a user, counted from the rooms' participant lists, which bound
/// that domain's open consent requests for the user.
#[tokio::test]
async fn users_sharing_a_hosted_room_are_counted_by_domain() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let mut spec = GroupSpec::valid_for(&hub);
    spec.participant_list = Some(participant_list(&[
        ALICE,
        BOB,
        b"mimi://b.example/u/carol",
        b"mimi://c.example/u/dave",
    ]));
    let group = build_group(&spec, b"sharing-room");
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .unwrap();
    let rooms = [
        ROOM_ID.to_owned(),
        "mimi://a.example/r/elsewhere".to_owned(),
    ];
    let alice = std::str::from_utf8(ALICE).unwrap();
    let count = |user: &'static str, domain: &'static str| {
        let rooms = &rooms;
        let hub = &hub;
        async move {
            hub.users_sharing_room(
                rooms,
                user,
                &mimid_server::config::Domain::try_from(domain.to_owned()).unwrap(),
            )
            .await
        }
    };
    assert_eq!(count(alice, "b.example").await, 2);
    assert_eq!(count(alice, "c.example").await, 1);
    assert_eq!(count(alice, "d.example").await, 0);
    // A user the room does not list shares it with nobody.
    assert_eq!(count("mimi://a.example/u/erin", "b.example").await, 0);
    // A room not hosted here adds nobody.
    assert_eq!(
        hub.users_sharing_room(
            &rooms[1..],
            alice,
            &mimid_server::config::Domain::try_from("b.example".to_owned()).unwrap()
        )
        .await,
        0
    );
    close_hub(store, hub).await;
}
