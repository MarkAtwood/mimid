//! A device that joins by Welcome skips, quietly, the events it is shown
//! from epochs before the one the Welcome put it in (bead
//! mimid-1wgh.177.1.37).
//!
//! A membership a Welcome grants starts just after the Commit it
//! accompanies (decision mimid-1wgh.181), so an event of the old epoch
//! stored between that Commit and the Welcome is shown to the joiner,
//! who holds no secret of that epoch. The agent holds what it is shown
//! for a group it has not joined and replays it at the join; such an
//! event must be skipped as from before the join, as it is for a device
//! that joined by external Commit (decision mimid-1wgh.61 item 6), and
//! not reported as a message it cannot process.
//!
//! The old-epoch event is put into bob's view by hand, through the
//! provider's store: the hub refuses a message of an old epoch, and the
//! order of the hub's fanout and its sender's own copy cannot be chosen
//! from here. It is alice's message of the epoch before the Add with one
//! octet of its ciphertext changed, so the provider does not take it for
//! the copy it already holds; bob could not decrypt either one.
//!
//! Oracles:
//!
//! - the epoch of each message, read from its MLSMessage header;
//! - the agent's state row, through `describe_state`, for the number of
//!   events bob holds before he joins;
//! - no problem notice at any poll, and the text alice sent in the join
//!   epoch decrypted under her URI.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, device, look_again, poll_until, server};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::MLSMessage;
use mimi_protocol::{FanoutEvent, FanoutMessage};
use mimid_agent_core::{Agent, Event, HostOptions, describe_state};
use mimid_server::config::Domain;
use mimid_server::store::{FanoutKind, NewFanout};
use sha2::{Digest, Sha256};

/// How many events `agent` holds for groups it has not joined, from its
/// state row as its database has it.
fn held(agent: &Agent) -> u64 {
    let database = rusqlite::Connection::open(agent.database_path()).unwrap();
    let record: String = database
        .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
        .unwrap();
    describe_state(&record).unwrap()["held"].as_u64().unwrap()
}

/// `stored`, an application FanoutMessage, with the last octet of its
/// MLSMessage changed: the same group and epoch, other bytes.
fn altered(stored: &[u8]) -> (Vec<u8>, MLSMessage) {
    let fanout = FanoutMessage::tls_deserialize_exact(stored).unwrap();
    let FanoutEvent::Application { message, frank } = fanout.event else {
        panic!("not an application message");
    };
    // The last octet of a PrivateMessage is its ciphertext's.
    let mut bytes = message.as_bytes().to_vec();
    *bytes.last_mut().unwrap() ^= 0x01;
    let message = MLSMessage::tls_deserialize_exact(&bytes[..]).unwrap();
    let fanout = FanoutMessage {
        timestamp: fanout.timestamp,
        event: FanoutEvent::Application {
            message: message.clone(),
            frank,
        },
    }
    .tls_serialize_detached()
    .unwrap();
    (fanout, message)
}

#[tokio::test]
async fn old_epoch_event_before_welcome_join_is_skipped_quietly() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("late joiner"))
        .await
        .unwrap();

    // A message of the epoch before bob's.
    alice.send_text(&room, "before bob").await.unwrap();
    let before_epoch = alice.epoch(&room).unwrap();
    let stored = server
        .store
        .follower_events(ALICE, &room, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.kind == FanoutKind::Application)
        .expect("alice's message, stored at once")
        .bytes;

    alice.invite(&room, BOB).await.unwrap();
    let join_epoch = alice.epoch(&room).unwrap();
    assert_eq!(join_epoch, before_epoch + 1);
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;

    // The old-epoch event bob is shown, then alice's message of the epoch
    // the Welcome puts him in.
    let (stale, stale_message) = altered(&stored);
    assert_eq!(stale_message.epoch(), Some(before_epoch));
    let hash: [u8; 32] = Sha256::digest(&stale).into();
    let timestamp = FanoutMessage::tls_deserialize_exact(&stale[..])
        .unwrap()
        .timestamp;
    let mut sender_msg_id = [0; 16];
    sender_msg_id[..6].copy_from_slice(&timestamp.to_be_bytes()[2..]);
    sender_msg_id[6..].copy_from_slice(&hash[..10]);
    let appended = server
        .store
        .append_fanout(
            &room,
            &Domain::try_from("a.example".to_owned()).unwrap(),
            timestamp,
            &[NewFanout {
                bytes: &stale,
                hash,
                message_hash: Sha256::digest(stale_message.as_bytes()).into(),
                sender_msg_id,
                hub_timestamp: timestamp,
                kind: FanoutKind::Application,
                group_id: stale_message.group_id(),
                welcome_refs: Vec::new(),
            }],
        )
        .await
        .unwrap();
    let [seq] = appended.new_seqs.as_slice() else {
        panic!("the altered copy was taken for a duplicate: {appended:?}");
    };
    let _ = server.follower.appended_sender().send((room.clone(), *seq));
    alice.send_text(&room, "after bob").await.unwrap();

    // bob reads both before he joins, and holds them.
    let mut changed = server.changed();
    while held(&bob) < 2 {
        for event in bob.poll().await.unwrap() {
            assert!(!matches!(event, Event::Problem { .. }), "{event:?}");
        }
        if held(&bob) < 2 {
            look_again(
                "bob holding two events",
                &mut changed,
                Some(&bob.stream_wake()),
            )
            .await;
        }
    }

    assert_eq!(bob.join(number).await.unwrap(), room);
    assert_eq!(bob.epoch(&room).unwrap(), join_epoch);
    // The join's replay: the old-epoch event is skipped without a
    // problem notice (poll_until fails on one), and the join epoch's
    // message decrypts.
    let got = poll_until(&mut bob, &server, |e| match e {
        Event::Message(m) if m.text.as_deref() == Some("after bob") => Some(m.clone()),
        _ => None,
    })
    .await;
    assert_eq!(
        (got.room.as_str(), got.sender.as_str()),
        (room.as_str(), ALICE)
    );
    assert_eq!(held(&bob), 0);
}
