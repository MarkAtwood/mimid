//! A catalogue room joined across two providers (docs/design/room-catalogue.md
//! §5.3, §8 "Agent and protocol"; bead mimid-7n7n.41.6): bob of b.example,
//! in no room at a.example and never invited, joins a room alice hosts
//! there straight from his catalogue. `Store::join_catalogue_room` asks
//! the room's hub for its GroupInfo through b.example (protocol-07 §5.6
//! case (c)) and sends an external Commit that adds bob to the
//! participant list in role 0's target role (room-policy-04 §8.1.1
//! `canOpenJoin`; decision mimid-1wgh.322), with no confirmation step
//! (decision mimid-1wgh.317).
//!
//! Oracles: what alice made each room with; room-policy-04 §8.1.1 and §3,
//! under which a.example's hub serves a non-participant the GroupInfo of
//! a room whose role 0 holds `canOpenJoin`, answers `notAuthorized` for
//! one whose role 0 does not, and refuses a Commit that leaves a role
//! with more participants than its `maximum_participants_constraint`
//! (mimid-server tests/stream_two_providers.rs
//! `a_stranger_joins_an_open_room_through_her_own_provider`, and
//! mimi-room-policy's constraint check); and the outbox and groups the
//! agent's own database shows (`dump state`).

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB_B, Running, config, two_providers, until_store};
use mimi_room_policy::{Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_agent_core::{AgentError, HostOptions};
use mimid_agent_store::action::RoomAccess;
use mimid_agent_store::catalogue::NewSighting;
use mimid_agent_store::record::{Participant, Sender, SightingKind};
use mimid_agent_store::{ActionError, Store};
use serde_json::Value;

/// The role an open joiner takes: the member role of mimid's default
/// roles (decision mimid-1wgh.321).
const MEMBER: u32 = 2;

/// The roles of an open-join room whose member role takes no
/// participant: role 0 holds `canOpenJoin` with a (0 -> [2]) entry, the
/// creator is role 3, and role 2's `maximum_participants_constraint` is
/// 0, which `HostOptions::open_join` cannot say.
fn full_roles() -> RoleData {
    let change = |from: u32, to: &[u32]| SingleSourceRoleChangeTargets {
        from_role_index: from,
        target_role_indexes: to.to_vec(),
    };
    let role = |role_index: u32, name: &str, caps: Vec<Capability>, changes| Role {
        role_index,
        role_name: name.to_owned(),
        role_description: String::new(),
        role_capabilities: caps,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: changes,
    };
    let member = vec![
        Capability::CAN_REMOVE_SELF,
        Capability::CAN_SEND_MESSAGE,
        Capability::CAN_RECEIVE_MESSAGE,
    ];
    let mut admin = member.clone();
    admin.push(Capability::CAN_ADD_PARTICIPANT);
    let mut member_role = role(MEMBER, "member", member, vec![change(MEMBER, &[0])]);
    member_role.maximum_participants_constraint = Some(0);
    RoleData {
        roles: vec![
            role(
                0,
                "no_role",
                vec![Capability::CAN_OPEN_JOIN],
                vec![change(0, &[MEMBER])],
            ),
            role(1, "banned", vec![], vec![]),
            member_role,
            role(3, "admin", admin, vec![change(0, &[MEMBER])]),
        ],
    }
}

/// alice makes a discoverable room named `name` through her store, open
/// to join if `open_join` (`Store::create_room_with`, which hosts it with
/// `HostOptions::open_join`; bead mimid-7n7n.41.7).
async fn create(alice: &Running, name: &str, open_join: bool) -> String {
    let access = RoomAccess {
        discoverable: true,
        open_join,
    };
    alice
        .store
        .create_room_with(alice.store.new_key(), name, access, &[])
        .await
        .unwrap()
        .uri
}

/// alice hosts a discoverable room named `name` with `roles`.
async fn host(alice: &Running, name: &str, roles: RoleData) -> String {
    alice
        .store
        .agent()
        .lock()
        .await
        .host_room(&HostOptions {
            discoverable: true,
            roles: Some(roles),
            ..HostOptions::named(name)
        })
        .await
        .unwrap()
}

/// bob met `uri` in a message of alice's.
fn met(bob: &Store, uri: &str) {
    bob.record_sighting(NewSighting {
        uri: uri.to_owned(),
        kind: SightingKind::Message,
        at: 1_765_000_000,
        by: Some(ALICE.to_owned()),
        message: None,
        name: None,
    })
    .unwrap();
}

/// The key of `store`'s record of room `uri`, if it has one.
fn room_key(store: &Store, uri: &str) -> Option<String> {
    store
        .state()
        .rooms
        .values()
        .find(|room| room.uri == uri)
        .map(|room| room.key.clone())
}

/// The participants of `store`'s record of room `uri`.
fn participants(store: &Store, uri: &str) -> Vec<Participant> {
    store
        .state()
        .rooms
        .values()
        .find(|room| room.uri == uri)
        .map(|room| room.participants.clone())
        .unwrap_or_default()
}

/// Whether `store` holds a message from `sender` reading `body`.
fn has_message(store: &Store, sender: &str, body: &str) -> bool {
    store
        .state()
        .messages
        .values()
        .any(|m| m.body == body && m.sender == Sender::User(sender.to_owned()))
}

/// Waits until `store`'s catalogue holds a `Member` sighting of `uri`:
/// the sync that first sees the user in a discoverable room records one
/// (room-catalogue.md §3.1), before or after the join that put them
/// there returns, and after it no sighting is coming (bead
/// mimid-hehk.268).
async fn member_sighted(store: &Store, uri: &str) {
    until_store("a Member sighting of the room", store, |s| {
        s.catalogue_room(uri)
            .is_some_and(|e| e.sightings.iter().any(|s| s.kind == SightingKind::Member))
    })
    .await;
}

/// What `dump state` says of `running`'s database: the outbox by kind,
/// and the groups the agent has joined.
fn dumped(running: &Running) -> Value {
    let mut out = Vec::new();
    mimid_agent_store::dump::dump(
        &running.state_dir.join(mimid_agent::DATABASE_FILE),
        &running.state_dir.join(mimid_agent::BLOBS_DIR),
        &["state".to_owned()],
        &mut out,
    )
    .unwrap();
    serde_json::from_slice(&out).unwrap()
}

/// Whether `running`'s agent holds a group for `room`.
fn has_group(running: &Running, room: &str) -> bool {
    dumped(running)["groups"]
        .as_array()
        .unwrap()
        .iter()
        .any(|group| group["room"] == room)
}

/// bob joins alice's open room from the catalogue, at once: his agent is
/// in it, his store makes its record at the next sync with him in it as
/// a member, the catalogue entry becomes a joined room, alice's store
/// sees him join, and each then reads the other's message. Nothing is
/// left in bob's outbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_of_another_provider_joins_an_open_room_from_the_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;

    let open = create(&alice, "Open house", true).await;
    met(&bob.store, &open);
    assert!(!bob.store.catalogue_room(&open).unwrap().joined);

    let joined = bob.store.join_catalogue_room(&open).await.unwrap();
    assert_eq!(joined, open);
    assert!(
        bob.store.agent().lock().await.epoch(&open).is_ok(),
        "bob's agent is in the room as soon as the join returns"
    );
    assert!(has_group(&bob, &open));
    assert_eq!(
        dumped(&bob)["outbox"],
        serde_json::json!({}),
        "nothing left"
    );

    until_store("bob's record of the room", &bob.store, |s| {
        room_key(s, &open).is_some()
    })
    .await;
    let bob_room = room_key(&bob.store, &open).unwrap();
    assert!(bob.store.catalogue_room(&open).unwrap().joined);
    assert!(
        participants(&bob.store, &open).contains(&Participant {
            user: BOB_B.to_owned(),
            role: Some(MEMBER),
        }),
        "{:?}",
        participants(&bob.store, &open)
    );
    until_store("bob in alice's record of the room", &alice.store, |s| {
        participants(s, &open).iter().any(|p| p.user == BOB_B)
    })
    .await;
    let alice_room = room_key(&alice.store, &open).unwrap();

    bob.store
        .send(bob.store.new_key(), &bob_room, "hello from b", &[])
        .await
        .unwrap();
    until_store("bob's message at alice's", &alice.store, |s| {
        has_message(s, BOB_B, "hello from b")
    })
    .await;
    alice
        .store
        .send(alice.store.new_key(), &alice_room, "welcome, bob", &[])
        .await
        .unwrap();
    until_store("alice's message at bob's", &bob.store, |s| {
        has_message(s, ALICE, "welcome, bob")
    })
    .await;
}

/// Rooms that refuse bob. A room whose role 0 lacks `canOpenJoin`: its
/// hub will not give him the GroupInfo (`notAuthorized`), and no Commit
/// is made. An open room whose member role is full: the hub serves the
/// GroupInfo, and refuses the external Commit for the participant
/// constraint (room-policy-04 §3), so the group the Commit made is
/// dropped with its outbox entry. Each time bob is told, joins nothing,
/// has nothing in the outbox and no group for the room; asked again, the
/// same answer comes back. A URI that names no room is refused before
/// anything is recorded, and a room bob never met that refuses him is
/// not recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_room_that_refuses_leaves_nothing_joined() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;

    let closed = create(&alice, "Back office", false).await;
    let full = host(&alice, "Full house", full_roles()).await;
    met(&bob.store, &closed);
    met(&bob.store, &full);

    for _ in 0..2 {
        let refused = bob.store.join_catalogue_room(&closed).await;
        assert!(
            matches!(
                &refused,
                Err(ActionError::Agent(AgentError::Refused { reason, .. }))
                    if reason == "NotAuthorized"
            ),
            "{refused:?}"
        );
        let refused = bob.store.join_catalogue_room(&full).await;
        assert!(
            matches!(
                &refused,
                Err(ActionError::Agent(AgentError::Refused { what, .. }))
                    if what.starts_with("external join")
            ),
            "{refused:?}"
        );
        for room in [&closed, &full] {
            assert!(bob.store.agent().lock().await.epoch(room).is_err());
            assert!(!has_group(&bob, room), "no group for {room}");
            assert!(!bob.store.catalogue_room(room).unwrap().joined);
        }
        assert_eq!(
            dumped(&bob)["outbox"],
            serde_json::json!({}),
            "nothing left"
        );
    }

    // No room URI: refused before anything is recorded or sent.
    assert!(matches!(
        bob.store.join_catalogue_room(ALICE).await,
        Err(ActionError::NotARoomUri(_))
    ));
    assert_eq!(bob.store.catalogue().len(), 2);

    // The same rooms, forgotten, are URIs bob never met: refused the same
    // ways, and nothing is recorded (decision mimid-1wgh.339 item 3, as
    // Mark adjusted it for decision mimid-1wgh.338 item 3).
    for room in [&closed, &full] {
        assert!(bob.store.forget_catalogue_room(room));
    }
    let refused = bob.store.join_catalogue_room(&closed).await;
    assert!(
        matches!(
            &refused,
            Err(ActionError::Agent(AgentError::Refused { reason, .. }))
                if reason == "NotAuthorized"
        ),
        "{refused:?}"
    );
    let refused = bob.store.join_catalogue_room(&full).await;
    assert!(
        matches!(
            &refused,
            Err(ActionError::Agent(AgentError::Refused { what, .. }))
                if what.starts_with("external join")
        ),
        "{refused:?}"
    );
    assert!(bob.store.catalogue().is_empty(), "nothing recorded");
    assert_eq!(
        dumped(&bob)["outbox"],
        serde_json::json!({}),
        "nothing left"
    );

    // A sync after the refusals makes no record of either room.
    bob.store.sync().await.unwrap();
    assert_eq!(room_key(&bob.store, &closed), None);
    assert_eq!(room_key(&bob.store, &full), None);
    until_store("alice's record of the full room", &alice.store, |s| {
        room_key(s, &full).is_some()
    })
    .await;
    assert_eq!(participants(&alice.store, &full).len(), 1, "alice alone");
}

/// A room bob only typed: he looks it up, which records it with a
/// `Requested` sighting (bead mimid-7n7n.41.17), and joins it as he
/// would a room he was shown, which adds no sighting of its own. A room
/// he joins without looking it up first is recorded the same way once
/// the join succeeds (decision mimid-1wgh.339 item 3; bead
/// mimid-7n7n.41.18). The sync after each join adds the `Member`
/// sighting every discoverable room bob is in gets (room-catalogue.md
/// §3.1), whenever it runs, so the test waits for that sighting before
/// it counts them (bead mimid-hehk.268).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_room_from_a_requested_sighting_joins_the_same_way() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;

    let typed = create(&alice, "Typed in", true).await;
    let unseen = create(&alice, "Never shown", true).await;

    let entry = bob.store.lookup_room(&typed, false).await.unwrap();
    // The kinds of `uri`'s sightings, by kind: sightings are kept by
    // time, and the sync's `Member` may fall in the look-up's second.
    let kinds = |uri: &str| -> Vec<SightingKind> {
        let mut kinds: Vec<SightingKind> = bob
            .store
            .catalogue_room(uri)
            .unwrap()
            .sightings
            .iter()
            .map(|s| s.kind)
            .collect();
        kinds.sort();
        kinds
    };
    assert_eq!(kinds(&typed), [SightingKind::Requested]);
    assert!(!entry.joined);
    bob.store
        .join_catalogue_room(&typed.replacen("mimi://", "MIMI://", 1))
        .await
        .unwrap();
    member_sighted(&bob.store, &typed).await;
    assert_eq!(
        kinds(&typed),
        [SightingKind::Member, SightingKind::Requested],
        "no second sighting"
    );

    assert!(bob.store.catalogue_room(&unseen).is_none());
    bob.store.join_catalogue_room(&unseen).await.unwrap();
    member_sighted(&bob.store, &unseen).await;
    assert_eq!(
        kinds(&unseen),
        [SightingKind::Member, SightingKind::Requested]
    );

    for room in [&typed, &unseen] {
        until_store("bob's record of the room", &bob.store, |s| {
            room_key(s, room).is_some()
        })
        .await;
        assert!(bob.store.catalogue_room(room).unwrap().joined);
        until_store("bob in alice's record", &alice.store, |s| {
            participants(s, room).iter().any(|p| p.user == BOB_B)
        })
        .await;
    }
    assert_eq!(dumped(&bob)["outbox"], serde_json::json!({}));
}
