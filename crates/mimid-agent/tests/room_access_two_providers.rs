//! A room's access changed across two providers (docs/design/room-catalogue.md
//! §7.2, §8 "Agent and protocol", Access; bead mimid-7n7n.41.8): alice of
//! a.example hosts a room, bob of b.example is in it, and alice opens and
//! closes it and makes it discoverable and not through her store
//! (`Store::set_room_access`). Each of their stores keeps
//! `Room::discoverable`, `Room::open_join` and who changed them
//! (`Room::access_set`) from the `Event::RoomAccessChanged` its agent
//! reports (decision mimid-1wgh.328), and bob's catalogue gets a `Member`
//! sighting when the room becomes discoverable and a `Member` details row
//! at each change's epoch (§3.1, §4.1). bob, a member, is refused naming
//! the capability (decision mimid-1wgh.325). carol of b.example, who
//! joined while the room was open, stays when it closes (decision
//! mimid-1wgh.327).
//!
//! Oracles: what alice asked for at each step; the room-policy-04 §8.6
//! capabilities of mimid's default roles (decision mimid-1wgh.56), under
//! which the admin may change either flag and a member neither; and the
//! epoch each agent reports, against which the details row is keyed.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB_B, Running, config, two_providers, until_store};
use mimid_agent_core::AgentError;
use mimid_agent_store::action::{Outcome, RoomAccess};
use mimid_agent_store::record::{
    DetailsRecord, DetailsSource, Room, RoomFacts, SightingKind, SubjectSet,
};
use mimid_agent_store::{ActionError, Store};

const CAROL_B: &str = "mimi://b.example/u/carol";

/// `store`'s record of room `uri`, if it has one.
fn record(store: &Store, uri: &str) -> Option<Room> {
    store
        .state()
        .rooms()
        .values()
        .find(|room| room.uri == uri)
        .cloned()
}

/// Whether `store`'s record of `uri` has the access `(discoverable,
/// open_join)`, set by alice's Commit.
fn shows(store: &Store, uri: &str, access: (bool, bool)) -> bool {
    record(store, uri).is_some_and(|room| {
        (room.discoverable, room.open_join) == access
            && room
                .access_set
                .as_ref()
                .is_some_and(|set| set.by.as_deref() == Some(ALICE))
    })
}

/// The facts of `store`'s catalogue details of `uri` and their epoch, if
/// they are a member's.
fn member_details(store: &Store, uri: &str) -> Option<(u64, RoomFacts)> {
    let details = store.catalogue_room(uri)?.details?;
    match (details.source, details.record) {
        (DetailsSource::Member, DetailsRecord::Room(facts)) => Some((details.epoch, facts)),
        _ => None,
    }
}

/// The kinds of `store`'s catalogue sightings of `uri`.
fn sightings(store: &Store, uri: &str) -> Vec<SightingKind> {
    store
        .catalogue_room(uri)
        .map(|entry| entry.sightings.iter().map(|s| s.kind).collect())
        .unwrap_or_default()
}

/// The epoch `store`'s agent is at in `uri`.
async fn epoch(store: &Store, uri: &str) -> u64 {
    store.agent().lock().await.epoch(uri).unwrap()
}

/// alice changes `uri`'s access to `to`, and both stores show it, with
/// alice as who changed it; bob's catalogue, if the room is in it (it is
/// or was discoverable), holds details at the epoch alice's Commit made,
/// saying the same.
async fn change(alice: &Running, bob: &Running, uri: &str, to: (bool, bool)) {
    let key = record(&alice.store, uri).unwrap().key;
    let outcome = alice
        .store
        .set_room_access(&key, Some(to.0), Some(to.1))
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Accepted);
    let at = epoch(&alice.store, uri).await;
    for store in [&alice.store, &bob.store] {
        until_store("the access in the record", store, |s| shows(s, uri, to)).await;
    }
    // A room that was never discoverable is not in the catalogue (§3.1).
    if !to.0 && bob.store.catalogue_room(uri).is_none() {
        return;
    }
    until_store("bob's details at the new epoch", &bob.store, |s| {
        member_details(s, uri).is_some_and(|(epoch, _)| epoch == at)
    })
    .await;
    let (_, facts) = member_details(&bob.store, uri).unwrap();
    assert_eq!((facts.discoverable, facts.open_join), to);
    assert_eq!(facts.open_join_targets, if to.1 { vec![2] } else { vec![] });
}

/// alice's room, open or closed: alice opens and makes discoverable,
/// then closes and makes not discoverable, a room she made with neither
/// flag; and the reverse with one she made with both. bob sees each
/// change, and his catalogue keeps the room from its first discoverable
/// epoch on, with one `Member` sighting, and details that follow it. bob
/// may change neither flag.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_then_close_and_the_reverse_across_two_providers() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;

    for made in [(false, false), (true, true)] {
        let access = RoomAccess {
            discoverable: made.0,
            open_join: made.1,
        };
        let uri = alice
            .store
            .create_room_with(alice.store.new_key(), "Access", access, &[BOB_B.to_owned()])
            .await
            .unwrap()
            .uri;
        until_store("bob's record of the room", &bob.store, |s| {
            record(s, &uri).is_some()
        })
        .await;
        let first = record(&bob.store, &uri).unwrap();
        assert_eq!((first.discoverable, first.open_join), made);
        assert_eq!(first.access_set, None, "as made, not changed");
        assert_eq!(
            record(&alice.store, &uri).map(|r| (r.discoverable, r.open_join)),
            Some(made)
        );

        let refused = bob
            .store
            .set_room_access(&first.key, Some(!made.0), None)
            .await;
        assert!(
            matches!(
                &refused,
                Err(ActionError::Agent(AgentError::NotPermitted { capability, .. }))
                    if *capability == "canChangeRoomMembershipStyle"
            ),
            "{refused:?}"
        );
        let refused = bob
            .store
            .set_room_access(&first.key, None, Some(!made.1))
            .await;
        assert!(
            matches!(
                &refused,
                Err(ActionError::Agent(AgentError::NotPermitted { capability, .. }))
                    if *capability == "canChangeRoleDefinitions"
            ),
            "{refused:?}"
        );

        let (other, back) = ((!made.0, !made.1), made);
        change(&alice, &bob, &uri, other).await;
        change(&alice, &bob, &uri, back).await;
        assert_eq!(
            sightings(&bob.store, &uri),
            [SightingKind::Member],
            "one Member sighting, kept when the room stops being discoverable"
        );
    }
}

/// carol of b.example joins alice's room from her catalogue while it is
/// open; alice closes it; carol is still a participant in every record,
/// in the member role, and her own record shows the room closed, with
/// alice as who closed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_joined_while_open_stays_after_it_closes() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B, CAROL_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let carol = Running::start(&config(&b, CAROL_B, dir.path(), "any")).await;

    let uri = alice
        .store
        .create_room_with(
            alice.store.new_key(),
            "Drop in",
            RoomAccess::default(),
            &[BOB_B.to_owned()],
        )
        .await
        .unwrap()
        .uri;
    until_store("bob's record of the room", &bob.store, |s| {
        record(s, &uri).is_some()
    })
    .await;
    change(&alice, &bob, &uri, (false, true)).await;

    carol.store.join_catalogue_room(&uri).await.unwrap();
    until_store("carol in alice's record", &alice.store, |s| {
        record(s, &uri).is_some_and(|r| r.participants.iter().any(|p| p.user == CAROL_B))
    })
    .await;

    change(&alice, &bob, &uri, (false, false)).await;
    until_store("carol's record closed", &carol.store, |s| {
        shows(s, &uri, (false, false))
    })
    .await;
    for store in [&alice.store, &bob.store, &carol.store] {
        let room = record(store, &uri).unwrap();
        assert!(
            room.participants
                .iter()
                .any(|p| p.user == CAROL_B && p.role == Some(2)),
            "{:?}",
            room.participants
        );
    }
    assert!(
        carol
            .store
            .agent()
            .lock()
            .await
            .participants(&uri)
            .unwrap()
            .contains(&CAROL_B.to_owned())
    );
    let set = record(&carol.store, &uri).unwrap().access_set.unwrap();
    assert!(matches!(set, SubjectSet { by: Some(by), .. } if by == ALICE));
}
