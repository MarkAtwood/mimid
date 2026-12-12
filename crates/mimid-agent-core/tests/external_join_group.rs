//! A join by external Commit takes its group ID from the GroupInfo the
//! room's hub answers with. The join refuses a group ID this device holds
//! for another room, before anything is stored or queued, so a hostile
//! hub of one room cannot write over another room's group, have it
//! deleted when the Commit is refused, or have it mapped to its own room
//! when the Commit is accepted (bead mimid-hehk.122). Group IDs are in the
//! clear in MLS framing, so any hub, provider or member of a room can
//! know its group ID.
//!
//! The hostile GroupInfo comes from a group no mimid agent made: a bare
//! `mimi_mls::member::Member` of a third identity, mallory, created under
//! the group ID of a room bob holds, listing the hub as its external
//! sender, naming the room it is served for in its `room_metadata` and
//! bob in its participant list, so that it passes every check a join makes
//! of the answer. It is written by hand over the snapshot the hub serves
//! for that room, as a hostile hub would serve it.
//!
//! Oracles:
//!
//! - the refusal itself: the join's error, and an empty outbox;
//! - the room bob holds is still alice's group after bob's agent is
//!   reopened from its state: the same epoch authenticator as alice's
//!   (RFC 9420 §8.7), the same participants, and a message each way
//!   decrypted under its sender's URI;
//! - the honest path still joins: a rejoin by external Commit of a room
//!   whose group is out of sync, which deletes its own old group first.

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::{ALICE, BOB, Server, catch_up, device, poll_until, server};
use mimi_mls::member::{ComponentOp, ExternalSender, Member};
use mimi_mls::tls_codec::Serialize;
use mimi_mls::{ErrorSource, Identity, Store as MlsStore};
use mimi_protocol::component_id::{PARTICIPANT_LIST, ROOM_METADATA};
use mimi_protocol::{IdentifierUri, ParticipantListData, RoomMetaData, UserRolePair, Utf8String};
use mimid_agent_core::{Agent, AgentError, DATABASE_FILE, Event, HostOptions, mark_out_of_sync};

const MALLORY: &str = "mimi://a.example/u/mallory";

/// mls-extensions-11 §7.5: `app_components`.
const APP_COMPONENTS: u16 = 0x0001;

fn no_components(
    component_id: u16,
    _current: Option<&[u8]>,
    _op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    Err(format!("unexpected AppDataUpdate for {component_id:#06x}").into())
}

/// A room alice hosts named `name` with bob in it, joined, and caught up.
async fn shared_room(server: &Server, alice: &mut Agent, bob: &mut Agent, name: &str) -> String {
    bob.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(&HostOptions::named(name)).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(bob, server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(bob.join(number).await.unwrap(), room);
    catch_up(bob, alice, server, &room).await;
    room
}

/// Two rooms alice hosts with bob in them: `held`, which bob holds, and
/// `asked`, from which alice has kicked bob, so that bob, still a
/// participant, may ask its hub for its GroupInfo and join it again
/// (room-policy-04 §2.1; decision mimid-1wgh.364).
async fn held_and_asked(server: &Server, alice: &mut Agent, bob: &mut Agent) -> (String, String) {
    let held = shared_room(server, alice, bob, "held").await;
    let asked = shared_room(server, alice, bob, "asked").await;
    alice.kick(&asked, BOB).await.unwrap();
    poll_until(bob, server, |e| match e {
        Event::Left { room } if *room == asked => Some(()),
        _ => None,
    })
    .await;
    (held, asked)
}

/// Has the hub serve, for `room`, mallory's GroupInfo and tree of a group
/// whose group ID is the group ID of `stolen`: the hub its external
/// sender, `room` its `room_uri`, bob a participant.
async fn forge_group_info(server: &Server, dir: &Path, room: &str, stolen: &str) {
    let group_id = server.store.room(stolen).await.unwrap().unwrap().group_id;
    let mallory =
        Identity::generate(MALLORY.as_bytes(), MlsStore::open_in_memory().unwrap()).unwrap();
    let text = |t: &str| Utf8String::new(t.to_owned()).unwrap();
    let metadata = RoomMetaData {
        room_uri: IdentifierUri::new(room).unwrap(),
        room_name: text("asked"),
        room_descriptions: vec![],
        room_avatar: IdentifierUri::default(),
        room_subject: text(""),
        room_mood: text(""),
    }
    .tls_serialize_detached()
    .unwrap();
    let participants = ParticipantListData {
        participants: vec![UserRolePair {
            user: BOB.as_bytes().to_vec(),
            role_index: 2,
        }],
    }
    .tls_serialize_detached()
    .unwrap();
    let components = [
        // ComponentsList component_ids<V>: 4 bytes, 0x0022 and 0x0023.
        (APP_COMPONENTS, vec![0x04, 0x00, 0x22, 0x00, 0x23]),
        (PARTICIPANT_LIST, participants),
        (ROOM_METADATA, metadata),
    ];
    let hub = ExternalSender {
        signature_key: server.hub.signature_public_key().to_vec(),
        identity: b"mimi://a.example".to_vec(),
    };
    let mut group = Member::create(&mallory, &group_id, &[hub], &components).unwrap();
    // An empty Commit, for a GroupInfo with external_pub.
    let bundle = group
        .commit(&mallory, &[], &[], &[], no_components)
        .unwrap();
    group.merge_pending_commit(&mallory).unwrap();
    let tree = group.ratchet_tree().unwrap();
    let db = rusqlite::Connection::open(dir.join("mimid.sqlite")).unwrap();
    db.busy_timeout(std::time::Duration::from_secs(30)).unwrap();
    let changed = db
        .execute(
            "UPDATE room SET group_info = ?1, ratchet_tree = ?2 WHERE room_id = ?3",
            rusqlite::params![bundle.group_info, tree, room],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

/// `room` is still the group alice and bob share: one epoch authenticator,
/// the same participants, and a message each way.
async fn still_alices_room(server: &Server, alice: &mut Agent, bob: &mut Agent, room: &str) {
    assert_eq!(
        bob.epoch_authenticator(room).unwrap(),
        alice.epoch_authenticator(room).unwrap(),
        "bob's {room} is not alice's group"
    );
    assert_eq!(
        bob.participants(room).unwrap(),
        alice.participants(room).unwrap()
    );
    alice.send_text(room, "from alice").await.unwrap();
    let got = poll_until(bob, server, |e| match e {
        Event::Message(m) if m.text.as_deref() == Some("from alice") => Some(m.clone()),
        _ => None,
    })
    .await;
    assert_eq!((got.room.as_str(), got.sender.as_str()), (room, ALICE));
    bob.send_text(room, "from bob").await.unwrap();
    let got = poll_until(alice, server, |e| match e {
        Event::Message(m) if m.text.as_deref() == Some("from bob") => Some(m.clone()),
        _ => None,
    })
    .await;
    assert_eq!((got.room.as_str(), got.sender.as_str()), (room, BOB));
}

/// A GroupInfo carrying the group ID of a room bob holds is refused
/// before anything is stored or sent. Unrefused, the hub refused the
/// Commit, and the refusal deleted the held room's group.
#[tokio::test]
async fn a_group_info_with_a_held_rooms_group_id_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let (held, asked) = held_and_asked(&server, &mut alice, &mut bob).await;
    forge_group_info(&server, dir.path(), &asked, &held).await;

    let refused = bob.join_open(&asked).await;
    assert!(
        matches!(&refused, Err(AgentError::Malformed { .. })),
        "{refused:?}"
    );
    assert!(bob.backlog().unwrap().outbox.is_empty());
    // What is stored, not what bob's agent holds in memory.
    drop(bob);
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    assert!(bob.backlog().unwrap().outbox.is_empty());
    still_alices_room(&server, &mut alice, &mut bob, &held).await;
}

/// Without an answer from the hub (as a crash before sending), nothing of
/// the hostile join is kept: no external Commit waits in the outbox for
/// the hub to accept and map to its room, and the held room's group is
/// as it was. Unrefused, the join wrote over it.
#[cfg(feature = "fail-points")]
#[tokio::test]
async fn a_group_info_with_a_held_rooms_group_id_queues_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let (held, asked) = held_and_asked(&server, &mut alice, &mut bob).await;
    forge_group_info(&server, dir.path(), &asked, &held).await;

    bob.fail_next(mimid_agent_core::FailPoint::BeforeSend);
    let refused = bob.join_open(&asked).await;
    assert!(
        matches!(&refused, Err(AgentError::Malformed { .. })),
        "{refused:?}"
    );
    // Reopened, which also drops the unused fail point.
    drop(bob);
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    assert_eq!(
        bob.epoch_authenticator(&held).unwrap(),
        alice.epoch_authenticator(&held).unwrap(),
        "bob's stored group of {held} was written over"
    );
    let backlog = bob.backlog().unwrap();
    assert!(backlog.outbox.is_empty(), "{backlog:?}");
    still_alices_room(&server, &mut alice, &mut bob, &held).await;
}

/// The honest rejoin of a room whose group is out of sync deletes its own
/// old group and joins the same group ID again.
#[tokio::test]
async fn a_rejoin_of_a_held_room_still_joins() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = shared_room(&server, &mut alice, &mut bob, "held").await;

    let epoch = bob.epoch(&room).unwrap();
    drop(bob);
    let db = rusqlite::Connection::open(dir.path().join("bob").join(DATABASE_FILE)).unwrap();
    let record: String = db
        .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
        .unwrap();
    let amended = mark_out_of_sync(&record, &room, epoch, "test").unwrap();
    db.execute(
        "UPDATE agent_state SET record = ?1",
        rusqlite::params![amended],
    )
    .unwrap();
    drop(db);
    let mut bob = device(&server, BOB, dir.path(), "bob").await;

    bob.resync(&room).await.unwrap();
    catch_up(&mut alice, &bob, &server, &room).await;
    still_alices_room(&server, &mut alice, &mut bob, &room).await;
}
