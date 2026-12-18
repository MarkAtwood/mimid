//! What a running agent does with a peer's message it cannot take
//! (AGENTS.md: "The envelope's sender must match the authenticated MLS
//! sender, checked before any write", "Never delete group state because
//! decryption fails. Mark the group out of sync and wait", "Test hostile
//! input"). One bad message is an `Event::Problem`, not an error that
//! rolls back the delivery: the message is dropped, the agent goes on,
//! and the group stays.
//!
//! - A `mimi-content` envelope whose `senderUri` names another user is
//!   refused by the receiver's check, before anything is stored; the
//!   sender's next good message arrives whole.
//! - A Commit whose AppDataUpdate the receiver's component logic refuses
//!   (mimi-mls/tests/member_out_of_sync.rs's `reject_all` shape) marks
//!   the room out of sync. The mark and the group survive a restart, and
//!   another room's messages are still read.
//!
//! Oracles:
//!
//! - `Agent::poll` events: exactly one `Event::Problem` for the forged
//!   sender, and no `Event::Message` for it; the following good message
//!   intact (mimi-content-10 §3.3; protocol-07 §5.4.1.3's frank check is
//!   not reached for a bad envelope).
//! - `Agent::backlog`: the room's `out_of_sync` entry, the same after
//!   reopening the state directory, and the OpenMLS group rows still in
//!   `mimid.sqlite` (the group is kept, not deleted).
//! - A message in another room read after the mark and the restart.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use common::{ALICE, BOB, CAROL, Server, device, server};
use mimi_content::{Disposition, Extensions, NestedPart, Part};
use mimi_mls::member::{AppDataUpdate, ComponentOp, Member, WelcomeJoin};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::MLSMessage;
use mimi_mls::{ErrorSource, Identity, KeyPackageKind, Store as MlsStore};
use mimi_protocol::component_id::ROOM_METADATA;
use mimi_protocol::{FanoutEvent, FanoutMessage};
use mimid_agent_core::{Agent, DATABASE_FILE, Event, HostOptions, MimiContent};
use mimid_server::store::FanoutKind;

/// A text `mimi-content` message (mimi-content-10 §4.1) whose envelope
/// names `sender_uri` and `room`, as a caller can make through
/// `Agent::send_content`.
fn content(sender_uri: &str, room: &str, text: &str, salt: [u8; 16]) -> MimiContent {
    MimiContent {
        salt,
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: Extensions {
            sender_uri: Some(sender_uri.to_owned()),
            room_uri: Some(room.to_owned()),
            other: BTreeMap::new(),
        },
        nested_part: NestedPart {
            disposition: Disposition::RENDER,
            language: String::new(),
            part: Part::Single {
                content_type: "text/plain;charset=utf-8".to_owned(),
                content: text.as_bytes().to_vec(),
            },
        },
    }
}

/// The next non-empty batch of `agent`'s events, woken by `server`.
async fn next_events(
    agent: &mut Agent,
    changed: &mut tokio::sync::broadcast::Receiver<()>,
) -> Vec<Event> {
    loop {
        let events = agent.poll().await.unwrap();
        if !events.is_empty() {
            return events;
        }
        let stream = agent.stream_wake();
        common::look_again("an event", changed, Some(&stream)).await;
    }
}

/// Polls `agent` until it joins `room`, and returns.
async fn joins(agent: &mut Agent, server: &Server, room: &str) {
    let number = common::poll_until(agent, server, |event| match event {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(agent.join(number).await.unwrap(), room);
}

/// The first FanoutMessage of `kind` the follower holds for `user` in
/// `room`, as stored, once there is one.
async fn stored_fanout(
    server: &Server,
    user: &'static str,
    room: &str,
    kind: FanoutKind,
) -> Vec<u8> {
    let mut appended = server.follower.subscribe();
    loop {
        let events = server
            .store
            .follower_events(user, room, 0, 100)
            .await
            .unwrap();
        if let Some(event) = events.into_iter().find(|event| event.kind == kind) {
            return event.bytes;
        }
        eprintln!("waiting for a stored {kind:?} for {user}");
        let _ = appended.recv().await;
    }
}

/// Every Commit FanoutMessage the follower holds for `user` in `room`,
/// in order, once the hub's fanout has drained.
async fn stored_commits(server: &Server, user: &'static str, room: &str) -> Vec<(u64, Vec<u8>)> {
    server.drained().await;
    server
        .store
        .follower_events(user, room, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .filter(|event| event.kind == FanoutKind::Commit)
        .map(|event| (event.seq, event.bytes))
        .collect()
}

/// The rows of Bob's OpenMLS group state in `dir`.
fn group_rows(dir: &Path) -> i64 {
    let db = rusqlite::Connection::open(dir.join(DATABASE_FILE)).unwrap();
    db.query_row("SELECT count(*) FROM openmls_group_data", [], |row| {
        row.get(0)
    })
    .unwrap()
}

/// Carol forges `senderUri` = alice; Bob's running agent reports one
/// Problem, drops the forged message, and takes Carol's next message
/// whole.
#[tokio::test]
async fn a_forged_sender_uri_is_one_problem_and_no_message() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let mut carol = device(&server, CAROL, dir.path(), "carol").await;
    for agent in [&mut alice, &mut bob, &mut carol] {
        agent.publish_key_packages(2).await.unwrap();
    }
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    joins(&mut bob, &server, &room).await;
    alice.invite(&room, CAROL).await.unwrap();
    joins(&mut carol, &server, &room).await;
    common::poll_until(&mut bob, &server, |event| match event {
        Event::MembersChanged {
            room: r, epoch: 3, ..
        } if r == &room => Some(()),
        _ => None,
    })
    .await;

    let forged = content(ALICE, &room, "forged", [0x42; 16]);
    carol.send_content(&room, &forged).await.unwrap();
    let good = carol.send_text(&room, "good").await.unwrap();

    let mut changed = server.changed();
    let mut events = Vec::new();
    loop {
        let batch = next_events(&mut bob, &mut changed).await;
        let done = batch
            .iter()
            .any(|event| matches!(event, Event::Message(m) if m.text.as_deref() == Some("good")));
        events.extend(batch);
        if done {
            break;
        }
    }
    let problems: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Event::Problem { room, description } => Some((room.clone(), description.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(problems.len(), 1, "{events:#?}");
    assert_eq!(problems[0].0.as_deref(), Some(room.as_str()));
    assert!(
        problems[0].1.contains("the senderUri does not match"),
        "{problems:?}"
    );
    let messages: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Event::Message(message) => Some(message),
            _ => None,
        })
        .collect();
    assert_eq!(messages.len(), 1, "{events:#?}");
    let received = messages[0];
    assert_eq!(received.sender, CAROL);
    assert_eq!(received.text.as_deref(), Some("good"));
    assert_eq!(received.message_id, good.message_id);
    assert_eq!(
        received.content.mimi_extensions.sender_uri.as_deref(),
        Some(CAROL)
    );
}

/// Accepts every AppDataUpdate, as a peer with different component logic
/// does, so `Member::commit` can build a Commit the receiving agent's
/// `apply_commit_op` refuses.
fn accept_all(
    _component_id: u16,
    _current: Option<&[u8]>,
    op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    Ok(match op {
        ComponentOp::Update(updates) => Some(updates.concat()),
        ComponentOp::Remove => None,
    })
}

/// A Commit the agent cannot process marks the room out of sync, not
/// deleted: the mark is the same after a restart, the group rows are
/// still there, and a message in another room is still read.
///
/// The bad Commit is built with mimi-mls, as
/// mimi-mls/tests/member_out_of_sync.rs builds one: Carol's member
/// accepts an AppDataUpdate that Bob's agent refuses (an invalid
/// `room_metadata` value), so the Commit is MLS-valid but fails the
/// receiver's component logic. The hub would refuse it too, so the
/// stored fanout of a valid Commit is replaced by it before Bob's agent
/// fetches it: the path a peer's bad Commit takes once stored.
#[tokio::test]
async fn an_unprocessable_commit_marks_the_room_out_of_sync_and_keeps_the_group() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("planning"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    joins(&mut bob, &server, &room).await;

    // Carol's member, made with mimi-mls rather than a second Agent:
    // its KeyPackage is published to Carol's account, Alice's invite adds
    // it, and its own group comes from the Welcome the hub fans out.
    let carol_identity = Identity::generate_with_components(
        CAROL.as_bytes(),
        MlsStore::open_in_memory().unwrap(),
        &[],
    )
    .unwrap();
    let key_package = carol_identity.key_package(KeyPackageKind::OneTime).unwrap();
    let carol_agent = device(&server, CAROL, dir.path(), "carol-publisher").await;
    carol_agent
        .provider_handle()
        .publish_key_package(&key_package)
        .await
        .unwrap();
    alice.invite(&room, CAROL).await.unwrap();
    common::poll_until(&mut bob, &server, |event| match event {
        Event::MembersChanged {
            room: r, epoch: 3, ..
        } if r == &room => Some(()),
        _ => None,
    })
    .await;
    let tree = bob.ratchet_tree(&room).unwrap();
    let welcome = stored_fanout(&server, CAROL, &room, FanoutKind::Welcome).await;
    let FanoutEvent::Welcome { message, .. } = FanoutMessage::tls_deserialize_exact(&welcome)
        .unwrap()
        .event
    else {
        panic!("not a Welcome");
    };
    let welcome = message.tls_serialize_detached().unwrap();
    let WelcomeJoin {
        member: mut carol, ..
    } = Member::join_welcome(&carol_identity, &welcome, Some(&tree)).unwrap();
    assert_eq!(carol.epoch(), 3);
    drop(carol_agent);

    // Bob's other room, where a message is read after the mark.
    let other = alice.host_room(&HostOptions::named("other")).await.unwrap();
    alice.invite(&other, BOB).await.unwrap();
    joins(&mut bob, &server, &other).await;
    common::sends(
        &mut alice,
        &server,
        &other,
        "before",
        ALICE,
        &mut [&mut bob],
    )
    .await;

    // The bad Commit, at the epoch Bob is in: `room_metadata` is a
    // component the room lists, so only the receiving application's
    // decoding refuses it.
    let bundle = carol
        .commit(
            &carol_identity,
            &[],
            &[],
            &[AppDataUpdate::Update {
                component_id: ROOM_METADATA,
                update: b"not a RoomMetaData".to_vec(),
            }],
            accept_all,
        )
        .unwrap();
    let bad = MLSMessage::tls_deserialize_exact(&bundle.commit[..]).unwrap();
    assert_eq!(bad.epoch(), Some(3));
    drop(bob);

    // A valid Commit of Alice's takes the epoch at the hub; Bob, offline,
    // has not seen it. Its stored fanout is replaced by the bad Commit,
    // which is an alternative for the same epoch.
    alice.set_room_subject(&room, "after").await.unwrap();
    let commits = stored_commits(&server, BOB, &room).await;
    let (seq, stored) = commits.last().unwrap();
    let stored = FanoutMessage::tls_deserialize_exact(stored).unwrap();
    let FanoutEvent::Commit { message, .. } = &stored.event else {
        panic!("not a Commit");
    };
    assert_eq!(message.epoch(), Some(3));
    let replaced = FanoutMessage {
        timestamp: stored.timestamp,
        event: FanoutEvent::Commit {
            message: bad,
            external_proposals: Vec::new(),
        },
    }
    .tls_serialize_detached()
    .unwrap();
    let db = rusqlite::Connection::open(dir.path().join("mimid.sqlite")).unwrap();
    db.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE follower_event SET bytes = ?1 WHERE seq = ?2",
            rusqlite::params![replaced, i64::try_from(*seq).unwrap()],
        )
        .unwrap(),
        1
    );
    drop(db);

    // Bob fetches the bad Commit: one Problem, and the room marked out
    // of sync with its group still present.
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let mut changed = server.changed();
    let problems = loop {
        let events = next_events(&mut bob, &mut changed).await;
        let found: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                Event::Problem {
                    room: r,
                    description,
                } if r.as_deref() == Some(&room) => Some(description.clone()),
                _ => None,
            })
            .collect();
        if !found.is_empty() {
            break found;
        }
    };
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].starts_with("cannot process a message"),
        "{problems:?}"
    );
    // The cause is kept with the problem, not only logged: the component
    // error and the codec's reason beneath it (bead mimid-hehk.124).
    assert!(
        problems[0].contains("component 0x0023 data does not decode"),
        "{problems:?}"
    );
    assert!(problems[0].contains("EndOfStream"), "{problems:?}");
    let marked = bob.backlog().unwrap().out_of_sync;
    assert_eq!(marked.len(), 1, "{marked:?}");
    assert_eq!(marked[0].room, room);
    assert_eq!(marked[0].epoch, 3);
    assert!(marked[0].reason.contains("0x0023"), "{}", marked[0].reason);
    assert_eq!(bob.epoch(&room).unwrap(), 3, "the group is still there");
    let rows = group_rows(&dir.path().join("bob"));
    assert!(rows > 0, "the group's rows were deleted");
    drop(bob);

    // The same mark after a restart, with the group rows still there.
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    assert_eq!(bob.backlog().unwrap().out_of_sync, marked);
    assert_eq!(bob.epoch(&room).unwrap(), 3);
    assert_eq!(group_rows(&dir.path().join("bob")), rows);

    // And the agent goes on: a message in the other room is read.
    let sent = alice.send_text(&other, "still read").await.unwrap();
    let mut changed = server.changed();
    let received = loop {
        let events = next_events(&mut bob, &mut changed).await;
        if let Some(message) = events.into_iter().find_map(|event| match event {
            Event::Message(message) if message.text.as_deref() == Some("still read") => {
                Some(message)
            }
            _ => None,
        }) {
            break message;
        }
    };
    assert_eq!(received.sender, ALICE);
    assert_eq!(received.message_id, sent.message_id);
    assert_eq!(received.room, other);
}
