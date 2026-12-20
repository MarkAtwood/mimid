//! A Welcome names the room it joins twice: in its group's
//! `room_metadata.room_uri`, and by the Chat the provider stored it in.
//! The join refuses one whose two names differ, and one that names a room
//! this device already holds under another group, so a hostile provider
//! or peer cannot put a group of its own in place of a room the user is in
//! (bead mimid-hehk.114; decision mimid-1wgh.351 has room_uri be the
//! room's ID byte for byte).
//!
//! The hostile Welcomes come from a group no mimid agent made: a bare
//! `mimi_mls::member::Member` of a third identity, mallory, with whatever
//! room metadata the test gives it, added to with one of bob's KeyPackages
//! claimed from the server's store, and stored by hand in the Chat of the
//! test's choosing (an honest hub refuses the room_uri, decision
//! mimid-1wgh.351, and stores a Welcome only in its own room's Chat).
//!
//! Oracles:
//!
//! - the refusal itself: the join's error, the invite gone, a problem
//!   notice;
//! - the room bob holds is still alice's group: the same epoch
//!   authenticator as alice's (RFC 9420 §8.7), the same participants,
//!   and a message each way decrypted under its sender's URI;
//! - the honest path still joins: a user removed from a room joins it
//!   again from a new invite to the same group.
//!
//! The same forged Welcomes stand for a stranger's invites where a full
//! list of pending invites evicts the oldest from a non-contact (bead
//! mimid-hehk.318).

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, Server, catch_up, device, look_again, poll_until, server};
use mimi_mls::member::{ComponentOp, Member};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::{MLSMessage, RatchetTreeOption};
use mimi_mls::{ErrorSource, Identity, Store as MlsStore};
use mimi_protocol::component_id::ROOM_METADATA;
use mimi_protocol::{FanoutEvent, FanoutMessage, IdentifierUri, RoomMetaData, Utf8String};
use mimid_agent_core::{
    Agent, AgentError, Declined, Event, HostOptions, MAX_PENDING_INVITES, NotSent, RoomStatus,
};
use mimid_server::config::Domain;
use mimid_server::store::{ClaimCandidate, FanoutKind, KeyPackageClaim, NewFanout};
use sha2::{Digest, Sha256};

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

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// How many MLSMessages `agent` holds for groups it has not joined, from
/// its `held_message` rows as its database has them.
fn held(agent: &Agent) -> u64 {
    let database = rusqlite::Connection::open(agent.database_path()).unwrap();
    database
        .query_row("SELECT count(*) FROM held_message", [], |row| row.get(0))
        .unwrap()
}

/// A room alice hosts with bob in it, joined, and caught up.
async fn shared_room(server: &Server, alice: &mut Agent, bob: &mut Agent) -> String {
    bob.publish_key_packages(1).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("shared"))
        .await
        .unwrap();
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

/// mallory's Welcome for bob into a group `group_id` of her own, whose
/// `room_metadata.room_uri` is `room_uri` (no room metadata if `None`),
/// stored in bob's Chat bound to `chat_room` as a hostile provider would;
/// the number of the invite bob sees.
async fn forged_invite(
    server: &Server,
    bob: &mut Agent,
    group_id: &[u8],
    room_uri: Option<&str>,
    chat_room: &str,
) -> u64 {
    forged_invite_with(server, bob, group_id, room_uri, chat_room, false, false).await
}

/// [`forged_invite`], whose Welcome carries, if `stale_tree`, the tree of
/// mallory's group from before she added bob: one whose hash is not the
/// GroupInfo's `tree_hash`, so staging the Welcome fails verification
/// (RFC 9420 §12.4.3.1). With `with_message`, mallory's application
/// message of the new epoch is stored just before the Welcome, so bob
/// holds it for a group he has not joined.
async fn forged_invite_with(
    server: &Server,
    bob: &mut Agent,
    group_id: &[u8],
    room_uri: Option<&str>,
    chat_room: &str,
    stale_tree: bool,
    with_message: bool,
) -> u64 {
    bob.publish_key_packages(1).await.unwrap();
    let stored = server
        .store
        .key_packages_of_user(BOB)
        .await
        .unwrap()
        .into_iter()
        .find(|kp| !kp.last_resort)
        .expect("bob's one-time KeyPackage");
    // Claimed, so that the provider routes the Welcome to bob's account
    // (binary-live-stream.md §6.1 rule 2).
    let claimed = server
        .store
        .claim_key_packages(
            &KeyPackageClaim {
                user_uri: BOB,
                requester: MALLORY,
                room_id: chat_room,
                claimed_at: now_ms(),
                reuse_last_resort: false,
            },
            &[vec![ClaimCandidate {
                reference: &stored.reference,
                client_id: &stored.client_id,
                last_resort: false,
            }]],
            false,
        )
        .await
        .unwrap();
    assert_eq!(claimed, [Some(0)]);

    let mallory =
        Identity::generate(MALLORY.as_bytes(), MlsStore::open_in_memory().unwrap()).unwrap();
    let components = match room_uri {
        Some(uri) => {
            let text = |t: &str| Utf8String::new(t.to_owned()).unwrap();
            let metadata = RoomMetaData {
                room_uri: IdentifierUri::new(uri).unwrap(),
                room_name: text("shared"),
                room_descriptions: vec![],
                room_avatar: IdentifierUri::default(),
                room_subject: text(""),
                room_mood: text(""),
            }
            .tls_serialize_detached()
            .unwrap();
            vec![
                (APP_COMPONENTS, vec![0x02, 0x00, 0x23]),
                (ROOM_METADATA, metadata),
            ]
        }
        None => Vec::new(),
    };
    let mut group = Member::create(&mallory, group_id, &[], &components).unwrap();
    let before = group.ratchet_tree().unwrap();
    let bundle = group
        .commit(&mallory, &[&stored.bytes], &[], &[], no_components)
        .unwrap();
    group.merge_pending_commit(&mallory).unwrap();
    let welcome = MLSMessage::tls_deserialize_exact(&bundle.welcome.unwrap()[..]).unwrap();
    let tree = if stale_tree {
        before
    } else {
        group.ratchet_tree().unwrap()
    };

    if with_message {
        let message = group.send(&mallory, b"held", &[]).unwrap();
        let message = MLSMessage::tls_deserialize_exact(&message[..]).unwrap();
        let timestamp = now_ms();
        let fanout = FanoutMessage {
            timestamp,
            event: FanoutEvent::Application {
                message: message.clone(),
                frank: None,
            },
        };
        store_fanout(server, chat_room, &fanout, &message, &[]).await;
    }

    let timestamp = now_ms();
    let fanout = FanoutMessage {
        timestamp,
        event: FanoutEvent::Welcome {
            message: welcome.clone(),
            ratchet_tree_option: RatchetTreeOption::full(&tree).unwrap(),
        },
    };
    store_fanout(server, chat_room, &fanout, &welcome, &[&stored.reference]).await;
    poll_until(bob, server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await
}

/// Stores `fanout`, which carries `message`, in `chat_room` as a hostile
/// provider would, and wakes the follower: a Welcome if `welcome_refs`
/// name its KeyPackages, else an application message.
async fn store_fanout(
    server: &Server,
    chat_room: &str,
    fanout: &FanoutMessage,
    message: &MLSMessage,
    welcome_refs: &[&[u8]],
) {
    let (kind, group_id) = if welcome_refs.is_empty() {
        (FanoutKind::Application, message.group_id())
    } else {
        (FanoutKind::Welcome, None)
    };
    let timestamp = fanout.timestamp;
    let fanout = fanout.tls_serialize_detached().unwrap();
    let hash: [u8; 32] = Sha256::digest(&fanout).into();
    let mut sender_msg_id = [0; 16];
    sender_msg_id[..6].copy_from_slice(&timestamp.to_be_bytes()[2..]);
    sender_msg_id[6..].copy_from_slice(&hash[..10]);
    let appended = server
        .store
        .append_fanout(
            chat_room,
            &Domain::try_from("a.example".to_owned()).unwrap(),
            timestamp,
            &[NewFanout {
                bytes: &fanout,
                hash,
                message_hash: Sha256::digest(message.as_bytes()).into(),
                sender_msg_id,
                hub_timestamp: timestamp,
                kind,
                group_id,
                welcome_refs: welcome_refs.to_vec(),
            }],
        )
        .await
        .unwrap();
    let [seq] = appended.new_seqs.as_slice() else {
        panic!("the fanout was not stored: {appended:?}");
    };
    let _ = server
        .follower
        .appended_sender()
        .send((chat_room.to_owned(), *seq));
}

/// Polls `bob` until the problem notice of a refused Welcome; fails on
/// any other problem.
async fn refusal_notice(bob: &mut Agent, server: &Server) {
    let mut changed = server.changed();
    loop {
        let events = bob.poll().await.unwrap();
        let progressed = !events.is_empty();
        for event in events {
            if let Event::Problem { description, .. } = &event {
                assert!(
                    description.contains("refused"),
                    "another problem: {description}"
                );
                return;
            }
        }
        if !progressed {
            look_again(
                "the refused Welcome's notice",
                &mut changed,
                Some(&bob.stream_wake()),
            )
            .await;
        }
    }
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

/// A Welcome in the Chat of one room whose room_uri names another is
/// refused: the invite is dropped and nothing is joined.
#[tokio::test]
async fn a_welcome_whose_room_uri_is_not_its_chats_room_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = shared_room(&server, &mut alice, &mut bob).await;

    let elsewhere = "mimi://a.example/r/elsewhere";
    let number = forged_invite(
        &server,
        &mut bob,
        b"forged-elsewhere",
        Some(elsewhere),
        &room,
    )
    .await;
    let refused = bob.join(number).await;
    assert!(
        matches!(&refused, Err(AgentError::Invalid(_))),
        "{refused:?}"
    );
    assert!(bob.invites().is_empty());
    assert!(bob.rooms().iter().all(|r| r.uri != elsewhere));
    refusal_notice(&mut bob, &server).await;
    still_alices_room(&server, &mut alice, &mut bob, &room).await;
}

/// A Welcome naming a room bob is in, under a group ID other than that
/// room's, is refused, whether the room comes from its room_uri or, with
/// no room metadata, from the Chat it was stored in; and whether that
/// Chat is the room's own or another's.
#[tokio::test]
async fn a_welcome_for_a_room_held_under_another_group_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = shared_room(&server, &mut alice, &mut bob).await;
    let other = alice.host_room(&HostOptions::named("other")).await.unwrap();

    for (group_id, room_uri, chat_room) in [
        (&b"forged-uri"[..], Some(room.as_str()), room.as_str()),
        (b"forged-no-metadata", None, room.as_str()),
        (b"forged-other-chat", Some(room.as_str()), other.as_str()),
    ] {
        let number = forged_invite(&server, &mut bob, group_id, room_uri, chat_room).await;
        let refused = bob.join(number).await;
        assert!(
            matches!(&refused, Err(AgentError::Invalid(_))),
            "{refused:?}"
        );
        assert!(bob.invites().is_empty());
        refusal_notice(&mut bob, &server).await;
        still_alices_room(&server, &mut alice, &mut bob, &room).await;
    }
    assert!(bob.rooms().iter().all(|r| r.uri != other));
}

/// Declining such a Welcome joins nothing and sends nothing: the invite
/// goes, and the room bob is in stays alice's group.
#[tokio::test]
async fn declining_a_welcome_for_a_held_room_keeps_the_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = shared_room(&server, &mut alice, &mut bob).await;

    let number = forged_invite(&server, &mut bob, b"forged-decline", Some(&room), &room).await;
    let declined = bob.decline_invite(number).await.unwrap();
    assert!(
        matches!(
            &declined,
            Declined::Kept {
                why: NotSent::Unusable(_),
                ..
            }
        ),
        "{declined:?}"
    );
    assert!(bob.invites().is_empty());
    let status = bob
        .rooms()
        .into_iter()
        .find(|r| r.uri == room)
        .unwrap()
        .status;
    assert_eq!(status, RoomStatus::Active);
    refusal_notice(&mut bob, &server).await;
    still_alices_room(&server, &mut alice, &mut bob, &room).await;
}

/// The check leaves the honest rejoin alone: a user removed from a room
/// holds no group for it, and joins it again from a new invite.
#[tokio::test]
async fn a_removed_user_joins_the_room_again_by_invite() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = shared_room(&server, &mut alice, &mut bob).await;

    alice.remove(&room, BOB).await.unwrap();
    poll_until(&mut bob, &server, |e| match e {
        Event::Left { room: r } if *r == room => Some(()),
        _ => None,
    })
    .await;
    bob.publish_key_packages(1).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(bob.join(number).await.unwrap(), room);
    catch_up(&mut bob, &alice, &server, &room).await;
    still_alices_room(&server, &mut alice, &mut bob, &room).await;
}

/// Bead mimid-hehk.279 (Mark 2026-12-12): a pending invite whose Welcome
/// fails verification, here a ratchet tree whose hash is not the signed
/// GroupInfo's `tree_hash`, is discarded at its first staging: the invite
/// is gone, the user is told once, and the call says it was discarded.
#[tokio::test]
async fn a_welcome_failing_verification_is_discarded_with_one_problem() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = shared_room(&server, &mut alice, &mut bob).await;

    let number = forged_invite_with(
        &server,
        &mut bob,
        b"forged-stale-tree",
        Some(&room),
        &room,
        true,
        false,
    )
    .await;
    let discarded = bob.invite_details(number).await;

    assert!(
        matches!(&discarded, Err(AgentError::InviteDiscarded { number: n, .. }) if *n == number),
        "{discarded:?}"
    );
    assert!(bob.invites().is_empty());
    let again = bob.invite_details(number).await;
    assert!(
        matches!(again, Err(AgentError::NoSuchInvite(n)) if n == number),
        "{again:?}"
    );
    // The Problem is journaled with the discard, so the next poll has it.
    let problems: Vec<String> = bob
        .poll()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|event| match event {
            Event::Problem {
                room: at,
                description,
            } => {
                assert_eq!(at.as_deref(), Some(room.as_str()), "in the Chat it came in");
                Some(description)
            }
            _ => None,
        })
        .collect();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("could not be verified and was discarded"),
        "{problems:?}"
    );
    still_alices_room(&server, &mut alice, &mut bob, &room).await;
}

/// Bead mimid-hehk.284: the messages held for the group of an invite
/// that is dropped, here declined and refused because it names a room
/// bob holds under another group, are deleted with the invite, not left
/// for later eviction to push out.
#[tokio::test]
async fn a_dropped_invite_s_held_messages_are_deleted_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = shared_room(&server, &mut alice, &mut bob).await;
    let before = held(&bob);

    let number = forged_invite_with(
        &server,
        &mut bob,
        b"forged-held",
        Some(&room),
        &room,
        false,
        true,
    )
    .await;
    assert_eq!(held(&bob), before + 1, "mallory's message is held");
    let declined = bob.decline_invite(number).await.unwrap();
    assert!(matches!(&declined, Declined::Kept { .. }), "{declined:?}");
    assert!(bob.invites().is_empty());
    assert_eq!(held(&bob), before, "the dropped invite's message is gone");
}

/// Bead mimid-hehk.284: an invite discarded because its Welcome fails
/// verification (bead mimid-hehk.279) takes its group's held messages
/// with it.
#[tokio::test]
async fn a_discarded_invite_s_held_messages_are_deleted_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = shared_room(&server, &mut alice, &mut bob).await;
    let before = held(&bob);

    let number = forged_invite_with(
        &server,
        &mut bob,
        b"forged-held-stale",
        Some(&room),
        &room,
        true,
        true,
    )
    .await;
    assert_eq!(held(&bob), before + 1, "mallory's message is held");
    let discarded = bob.invite_details(number).await;
    assert!(
        matches!(&discarded, Err(AgentError::InviteDiscarded { number: n, .. }) if *n == number),
        "{discarded:?}"
    );
    assert_eq!(held(&bob), before, "the discarded invite's message is gone");
}

/// The `group` the agent's state row keeps for its first pending
/// invite.
fn first_invite_group(agent: &Agent) -> Option<String> {
    let database = rusqlite::Connection::open(agent.database_path()).unwrap();
    database
        .query_row(
            "SELECT json_extract(record, '$.invites[0].group') FROM agent_state",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// Bead mimid-hehk.325: the group a Welcome names, whose held messages
/// get a share of their own, is read once when the Welcome comes and
/// kept with the invite; and read at the opening for an invite a state
/// saved before kept without it.
#[tokio::test]
async fn an_invites_group_is_learned_when_it_comes_and_at_the_opening() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = shared_room(&server, &mut alice, &mut bob).await;
    let number = forged_invite(&server, &mut bob, b"forged-group", None, &room).await;
    let group = Some(hex::encode(b"forged-group"));
    assert_eq!(first_invite_group(&bob), group);

    // As a state saved before the field: the row without it.
    let path = bob.database_path().to_owned();
    drop(bob);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE agent_state SET record = json_remove(record, '$.invites[0].group')",
            [],
        )
        .unwrap();
    let bob = device(&server, BOB, dir.path(), "bob").await;
    assert_eq!(
        first_invite_group(&bob),
        group,
        "the opening reads and saves it"
    );
    assert_eq!(bob.invites()[0].number, number);
}

/// Adds pending invites to `bob`'s database while his agent is closed,
/// each numbered after the last, until he has `MAX_PENDING_INVITES`:
/// copies of invite `copy_of`'s row (its Welcome and tree, so each stages
/// as that invite does), or, with `None`, Welcomes no group has, whose
/// inviter cannot be read. Returns bob's agent opened again.
async fn fill_invites_by_hand(
    server: &Server,
    dir: &std::path::Path,
    bob: Agent,
    copy_of: Option<u64>,
) -> Agent {
    let path = bob.database_path().to_owned();
    let have = bob.invites().len();
    drop(bob);
    let database = rusqlite::Connection::open(&path).unwrap();
    let next: u64 = database
        .query_row(
            "SELECT json_extract(record, '$.next_invite') FROM agent_state",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let room: Option<String> = copy_of.map(|number| {
        database
            .query_row(
                "SELECT json_extract(value, '$.room') FROM agent_state,
                   json_each(json_extract(record, '$.invites'))
                 WHERE json_extract(value, '$.number') = ?1",
                [number],
                |row| row.get(0),
            )
            .unwrap()
    });
    let added = MAX_PENDING_INVITES - have;
    for number in next..next + u64::try_from(added).unwrap() {
        let entry = match copy_of {
            Some(source) => {
                database
                    .execute(
                        "INSERT INTO pending_invite (user_id, number, welcome, ratchet_tree)
                         SELECT user_id, ?1, welcome, ratchet_tree FROM pending_invite
                         WHERE number = ?2",
                        [number, source],
                    )
                    .unwrap();
                serde_json::json!({"number": number, "room": room})
            }
            None => serde_json::json!({
                "welcome": format!("{number:04x}"), "ratchet_tree": null, "number": number
            }),
        };
        database
            .execute(
                "UPDATE agent_state SET record = json_insert(record, '$.invites[#]', json(?1))",
                [entry.to_string()],
            )
            .unwrap();
    }
    database
        .execute(
            "UPDATE agent_state SET record = json_set(record, '$.next_invite', ?1)",
            [next + u64::try_from(added).unwrap()],
        )
        .unwrap();
    drop(database);
    let bob = device(server, BOB, dir, "bob").await;
    assert_eq!(
        bob.invites().len(),
        MAX_PENDING_INVITES,
        "the invites given by hand"
    );
    bob
}

/// alice invites bob to a new room `name`; bob polls until the invite is
/// either kept or refused, and returns the events of that poll.
async fn one_more_invite(
    server: &Server,
    alice: &mut Agent,
    bob: &mut Agent,
    name: &str,
) -> Vec<Event> {
    let room = alice.host_room(&HostOptions::named(name)).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let mut changed = server.changed();
    loop {
        let events = bob.poll().await.unwrap();
        if events
            .iter()
            .any(|event| matches!(event, Event::Problem { .. } | Event::InviteArrived { .. }))
        {
            return events;
        }
        if events.is_empty() {
            let stream = bob.stream_wake();
            look_again("the invite past the limit", &mut changed, Some(&stream)).await;
        }
    }
}

/// Bead mimid-hehk.318 (Mark 2026-12-12 on mimid-hehk.274): with
/// `MAX_PENDING_INVITES` pending, a new invite evicts the oldest one from
/// an inviter who is not a contact (no room bob is in has them), with a
/// Problem naming it, and is kept. The evicted invite ends whole: its
/// row and its group's held messages go with it. Before, the new invite
/// was refused and the strangers' invites stayed.
///
/// mallory's invite is the oldest, with a message held for her group;
/// the rest are Welcomes no group has, given by hand, whose inviter
/// cannot be read and so is no contact either. Oracle: bob's events, his
/// invites, and his `held_message` rows.
#[tokio::test]
async fn a_full_list_evicts_the_oldest_invite_from_a_non_contact() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let room = shared_room(&server, &mut alice, &mut bob).await;
    let before = held(&bob);
    let stranger = forged_invite_with(
        &server,
        &mut bob,
        b"stranger-held",
        None,
        &room,
        false,
        true,
    )
    .await;
    assert_eq!(held(&bob), before + 1, "mallory's message is held");
    let mut bob = fill_invites_by_hand(&server, dir.path(), bob, None).await;
    bob.publish_key_packages(1).await.unwrap();

    let events = one_more_invite(&server, &mut alice, &mut bob, "past-limit").await;
    let problems: Vec<&str> = events
        .iter()
        .filter_map(|event| match event {
            Event::Problem {
                room: at,
                description,
            } => {
                assert_eq!(
                    at.as_deref(),
                    Some(room.as_str()),
                    "in the evicted invite's Chat"
                );
                Some(description.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(problems.len(), 1, "{events:?}");
    assert!(
        problems[0].contains(&format!("invite {stranger}")) && problems[0].contains(MALLORY),
        "{problems:?}"
    );
    let arrived: Vec<u64> = events
        .iter()
        .filter_map(|event| match event {
            Event::InviteArrived { number } => Some(*number),
            _ => None,
        })
        .collect();
    assert_eq!(arrived.len(), 1, "the new invite is kept: {events:?}");
    let numbers: Vec<u64> = bob.invites().iter().map(|invite| invite.number).collect();
    assert_eq!(numbers.len(), MAX_PENDING_INVITES);
    assert!(!numbers.contains(&stranger), "{numbers:?}");
    assert!(numbers.contains(&arrived[0]), "{numbers:?}");
    assert_eq!(held(&bob), before, "the evicted invite's message is gone");
    let database = rusqlite::Connection::open(bob.database_path()).unwrap();
    let row: i64 = database
        .query_row(
            "SELECT count(*) FROM pending_invite WHERE number = ?1",
            [stranger],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(row, 0, "the evicted invite's row is gone");
}

/// Bead mimid-hehk.318: when every pending invite is from a contact (a
/// user bob shares a room with), a new invite is refused with a Problem
/// and not kept, as before the bead: a contact's invite is never evicted.
///
/// The full list is alice's one invite copied by hand, each copy staging
/// to alice. Oracle: bob's events and his invites.
#[tokio::test]
async fn a_full_list_of_contacts_invites_refuses_the_newest() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    shared_room(&server, &mut alice, &mut bob).await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("contact"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let contact = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    let mut bob = fill_invites_by_hand(&server, dir.path(), bob, Some(contact)).await;
    let listed: Vec<u64> = bob.invites().iter().map(|invite| invite.number).collect();

    let events = one_more_invite(&server, &mut alice, &mut bob, "past-limit").await;
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::InviteArrived { .. })),
        "the invite past the limit was kept: {events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Problem { description, .. } if description.contains("refused")
        )),
        "{events:?}"
    );
    let numbers: Vec<u64> = bob.invites().iter().map(|invite| invite.number).collect();
    assert_eq!(numbers, listed, "no contact's invite was evicted");
}

/// Bead mimid-hehk.324 (Mark 2026-12-13): a contact is anyone the user
/// has ever shared a room with, which the agent, knowing only the rooms
/// of now, learns from `Agent::set_contacts`. alice shares no room with
/// bob here; her invite is the oldest pending, the rest are Welcomes no
/// group has, whose inviter cannot be read. Given alice as a contact, a
/// new invite past the limit evicts the oldest of the others and keeps
/// hers; without, hers would be the one evicted (as the test above shows
/// for mallory). Oracle: bob's invites and the Problem's text.
#[tokio::test]
async fn a_contact_the_caller_names_keeps_her_invite_without_a_shared_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    let room = alice.host_room(&HostOptions::named("hers")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let hers = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    let mut bob = fill_invites_by_hand(&server, dir.path(), bob, None).await;
    let oldest_other = bob
        .invites()
        .iter()
        .map(|invite| invite.number)
        .filter(|number| *number != hers)
        .min()
        .unwrap();
    bob.set_contacts([ALICE.to_owned()]);

    let events = one_more_invite(&server, &mut alice, &mut bob, "past-limit").await;
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Problem { description, .. }
                if description.starts_with(&format!("invite {oldest_other} was dropped"))
        )),
        "{events:?}"
    );
    let numbers: Vec<u64> = bob.invites().iter().map(|invite| invite.number).collect();
    assert_eq!(numbers.len(), MAX_PENDING_INVITES);
    assert!(
        numbers.contains(&hers),
        "alice's invite was kept: {numbers:?}"
    );
    assert!(!numbers.contains(&oldest_other), "{numbers:?}");
}
