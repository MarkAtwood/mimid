//! What `Agent::in_transaction` writes to the `agent_state` row before
//! it begins a transaction (bead mimid-604m.7): nothing, when the row
//! already holds the state and the journal is empty, and the row, when
//! the state changed in memory before the call.
//!
//! The write under test has no effect on the row -- it puts back the
//! bytes already there -- so nothing read from the row afterwards can
//! show whether it ran. SQLite can: an `AFTER UPDATE` trigger fires per
//! UPDATE statement that matches the row, whatever the values, and sees
//! both `OLD.record` and `NEW.record`. That trigger, installed on a
//! second connection as a front end reaches the agent's database, is the
//! observation here; its rows commit with the agent's transaction, so a
//! rolled-back attempt leaves none.
//!
//! Oracle: SQLite's own report of each UPDATE and of whether it changed
//! the record. The counts follow from `in_transaction`'s two saves: the
//! one after the step is unconditional, so two calls of the same code
//! path write the row the same number of times after their steps, and
//! any difference between them is a difference in their pre-saves.
//!
//! The same trigger also records each write's length and the length of
//! its `handled` list, for the catch-up tests (bead mimid-hehk.7): a
//! backlog's writes do not grow with it, and a restart part way through
//! one delivers every Message once.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use common::{ALICE, BOB, Server, device, look_again, poll_until, server};
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, Event, HostOptions, MAX_PENDING_INVITES};

/// Every write of an agent's `agent_state` row, as SQLite reports it.
struct StateWrites {
    database: rusqlite::Connection,
    /// The last trigger row read, so [`StateWrites::take`] returns each
    /// write once.
    read: i64,
}

impl StateWrites {
    /// Watches `agent`'s database from a second connection. The trigger
    /// and its table are made there and the agent never reads them; its
    /// own connection picks up the new trigger with its next statement.
    fn watch(agent: &Agent) -> Self {
        let database = rusqlite::Connection::open(agent.database_path()).unwrap();
        database
            .execute_batch(
                "CREATE TABLE state_write (
                   changed INTEGER NOT NULL,
                   octets INTEGER NOT NULL,
                   handled INTEGER
                 );
                 CREATE TRIGGER state_written AFTER UPDATE ON agent_state
                 BEGIN
                   INSERT INTO state_write (changed, octets, handled)
                     VALUES (OLD.record <> NEW.record, length(NEW.record),
                             json_array_length(NEW.record, '$.handled'));
                 END;",
            )
            .unwrap();
        Self { database, read: 0 }
    }

    /// The writes since the last call, oldest first: `true` for a write
    /// that changed the record's bytes, `false` for one that put back
    /// what the row already held.
    fn take(&mut self) -> Vec<bool> {
        self.take_written()
            .into_iter()
            .map(|write| write.changed)
            .collect()
    }

    /// [`StateWrites::take`], with what each write put in the row.
    fn take_written(&mut self) -> Vec<Written> {
        let mut statement = self
            .database
            .prepare(
                "SELECT rowid, changed, octets, handled FROM state_write
                 WHERE rowid > ?1 ORDER BY rowid",
            )
            .unwrap();
        let writes: Vec<(i64, Written)> = statement
            .query_map([self.read], |row| {
                Ok((
                    row.get(0)?,
                    Written {
                        changed: row.get(1)?,
                        octets: row.get(2)?,
                        handled: row.get(3)?,
                    },
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        if let Some((last, _)) = writes.last() {
            self.read = *last;
        }
        writes.into_iter().map(|(_, write)| write).collect()
    }
}

/// One write of the `agent_state` row.
#[derive(Debug)]
struct Written {
    /// Whether it changed the record's bytes.
    changed: bool,
    /// The length of the record it wrote.
    octets: i64,
    /// The entries of the record's `handled` list.
    handled: Option<i64>,
}

/// A `did_webvh` log for alice with `key` as her one device key, as
/// `didwebvh_agents.rs` builds one: her user URI in `alsoKnownAs`, one
/// update key from a fixed seed.
fn alice_log(key: PublicKey) -> DidLog {
    let signer = UpdateKey::from_seed(&[0x5a; 32]);
    DidLog::create_also_known_as(
        "a.example",
        "alice",
        "2026-11-20T12:00:01Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
            portable: false,
        },
        &signer,
        &[key],
        &[ALICE.to_owned()],
    )
    .unwrap()
}

/// alice and bob, each a device in `dir`, in a room alice hosts, in the
/// steady state: the room is joined and a first message has been
/// through, so the next poll has nothing to set up.
async fn joined(dir: &Path) -> (Server, Agent, Agent, String) {
    let server = server(dir, &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir, "alice").await;
    let mut bob = device(&server, BOB, dir, "bob").await;
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = alice
        .host_room(&HostOptions::named("writes"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |event| match event {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    assert_eq!(bob.join(number).await.unwrap(), room);
    alice.send_text(&room, "first").await.unwrap();
    poll_until(&mut bob, &server, |event| {
        matches!(event, Event::Message(_)).then_some(())
    })
    .await;
    (server, alice, bob, room)
}

/// alice sends `count` messages to `room`, `<prefix>-<n>`, and waits
/// until the server has stored each one: one announcement of a new event
/// of the room per message. Returns their texts.
async fn backlog(server: &Server, alice: &mut Agent, room: &str, prefix: &str) -> Vec<String> {
    let texts: Vec<String> = (0..BACKLOG).map(|n| format!("{prefix}-{n}")).collect();
    let mut announced = server.follower.subscribe();
    for text in &texts {
        alice.send_text(room, text).await.unwrap();
    }
    // The room's own events only: bob's self room has events of its own.
    let mut seen = 0;
    while seen < texts.len() {
        let (room_id, _seq) = announced.recv().await.unwrap();
        if room_id == room {
            seen += 1;
        }
    }
    texts
}

/// Polls `bob` until each of `texts` has come as a message, woken
/// between polls by the server or bob's live stream, and returns how
/// many times each came. Problems fail the test.
async fn receive_all(
    bob: &mut Agent,
    server: &Server,
    texts: &[String],
) -> BTreeMap<String, usize> {
    let mut changed = server.changed();
    let mut came = BTreeMap::new();
    while !texts.iter().all(|text| came.contains_key(text)) {
        let events = bob.poll().await.unwrap();
        for event in &events {
            match event {
                Event::Problem { room, description } => {
                    panic!("problem in {room:?}: {description}")
                }
                Event::Message(message) => {
                    let text = message.text.clone().unwrap_or_default();
                    *came.entry(text).or_insert(0) += 1;
                }
                _ => {}
            }
        }
        if events.is_empty() {
            let stream = bob.stream_wake();
            look_again("bob's backlog", &mut changed, Some(&stream)).await;
        }
    }
    came
}

/// The messages of a catch-up: more than one delivery adds to a list of
/// all of them, few enough for one batch.
const BACKLOG: usize = 32;

/// The octets a state write may differ by from the row before a
/// catch-up: less than one entry of `handled` (about 80 octets of JSON:
/// two ULIDs and the member names), more than a new Message state.
const SLACK: i64 = 64;

/// A poll that takes in a message enters one transaction, and the state
/// it enters with is the state the row holds: the row is not written
/// again before the transaction begins.
///
/// The write before the transaction is the first write of the poll, so
/// the first write changing the record is the whole of the claim. The
/// writes after it are the transaction's own: the save after the
/// delivery records the Message as handled with its journal entry, and
/// the poll's last save records the Message state read up to.
/// The polls that found nothing are discarded; one of those ends in a
/// save of an unchanged state as well, outside any transaction.
#[tokio::test]
async fn an_unchanged_state_is_not_written_before_a_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let (server, mut alice, mut bob, room) = joined(dir.path()).await;

    let mut writes = StateWrites::watch(&bob);
    let mut changed = server.changed();
    alice.send_text(&room, "second").await.unwrap();
    let measured = loop {
        // Only the poll that handles the message is measured.
        writes.take();
        let events = bob.poll().await.unwrap();
        for event in &events {
            if let Event::Problem { room, description } = event {
                panic!("problem in {room:?}: {description}");
            }
        }
        if events
            .iter()
            .any(|event| matches!(event, Event::Message(_)))
        {
            break writes.take();
        }
        if events.is_empty() {
            // The stream's wake-up too: the server's announcement may
            // have come before a poll that found the stream had not yet
            // delivered, and then it alone never wakes this (look_again).
            let stream = bob.stream_wake();
            look_again("the second message", &mut changed, Some(&stream)).await;
        }
    };
    assert_eq!(
        measured.first(),
        Some(&true),
        "the first state write of the poll changed the record: {measured:?}"
    );
}

/// An invite that learns the contact's SCID changes the state in memory
/// and leaves it to the next transaction's pre-save to put on disk
/// (`Agent::invite`'s KeyMaterial/fetch loop). That pre-save still runs,
/// so a failed Commit cannot lose the pin.
///
/// Two invites of the same contact, into two rooms, by the same code
/// path: the first learns alice's SCID, the second finds it pinned
/// already and changes nothing. The save after each transaction's step
/// is unconditional and both invites make the same transactions, so the
/// first invite writes the row exactly once more than the second -- the
/// pre-save that carries the pin. A guard that looked only at the
/// journal would skip it and the two counts would be equal.
#[tokio::test]
async fn a_state_changed_before_a_transaction_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let log = alice_log(alice.signature_public_key().try_into().unwrap());
    alice
        .use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    alice.publish_key_packages(2).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();

    let one = bob.host_room(&HostOptions::named("one")).await.unwrap();
    let mut writes = StateWrites::watch(&bob);
    bob.invite(&one, ALICE).await.unwrap();
    let first = writes.take();
    assert_eq!(
        bob.pinned_scid(ALICE),
        Some(log.verified().scid()),
        "the invite pinned alice's SCID"
    );

    let two = bob.host_room(&HostOptions::named("two")).await.unwrap();
    // The second room's own writes are not the invite's.
    writes.take();
    bob.invite(&two, ALICE).await.unwrap();
    let second = writes.take();

    assert_eq!(
        first.len(),
        second.len() + 1,
        "the invite that pinned the SCID wrote the state row once more than the invite that \
         changed nothing: {first:?} against {second:?}"
    );
}

/// Every write of the state row while catching up a backlog is the same
/// size whatever the backlog's length (bead
/// mimid-hehk.7). A Message of a Chat is recorded handled by its Chat's
/// last handled id, so nothing is added per Message to a list that
/// lives until the end of the poll: before, `handled` took an entry per
/// Message and each save wrote all of them, twice, so a catch-up of n
/// Messages wrote O(n^2) octets.
///
/// Oracle: SQLite's report of each UPDATE of bob's row, its length and
/// the length of its `handled` list as SQLite's JSON functions read the
/// stored record, against the row's length before the backlog.
#[tokio::test]
async fn a_catch_up_writes_a_state_that_does_not_grow_with_the_backlog() {
    let dir = tempfile::tempdir().unwrap();
    let (server, mut alice, mut bob, room) = joined(dir.path()).await;
    let mut writes = StateWrites::watch(&bob);
    let before: i64 = writes
        .database
        .query_row("SELECT length(record) FROM agent_state", [], |row| {
            row.get(0)
        })
        .unwrap();
    let texts = backlog(&server, &mut alice, &room, "backlog").await;
    let came = receive_all(&mut bob, &server, &texts).await;
    for text in &texts {
        assert_eq!(came.get(text), Some(&1), "{text}");
    }
    let written = writes.take_written();
    for write in &written {
        assert_eq!(
            write.handled,
            Some(0),
            "a list of handled Messages: {written:?}"
        );
        assert!(
            (write.octets - before).abs() < SLACK,
            "a write of {} octets after a row of {before}: {written:?}",
            write.octets
        );
    }
}

/// A delivery that fails part way through a catch-up, then a restart:
/// the Messages delivered before it commit, and the next poll, which
/// reads the backlog again from the position before it, skips them by
/// their Chat's last handled id and delivers every Message once (bead
/// mimid-hehk.7; `FailPoint::BatchFailure`, bead mimid-vc8m.9).
#[cfg(feature = "fail-points")]
#[tokio::test]
async fn a_restart_mid_catch_up_delivers_every_message_once() {
    use mimid_agent_core::FailPoint;

    let dir = tempfile::tempdir().unwrap();
    let (server, mut alice, mut bob, room) = joined(dir.path()).await;
    let texts = backlog(&server, &mut alice, &room, "restart").await;
    bob.fail_next(FailPoint::BatchFailure(4));
    bob.poll()
        .await
        .expect_err("the fifth delivery of the batch fails");
    // The process dies and starts again from its state directory.
    drop(bob);
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    let came = receive_all(&mut bob, &server, &texts).await;
    for text in &texts {
        assert_eq!(came.get(text), Some(&1), "{text}");
    }
    assert_eq!(came.len(), texts.len(), "nothing else came: {came:?}");
}

/// The octets a state write may differ by from the row before an invite
/// arrived: the invite's number and room, a Chat's last handled id and
/// a KeyPackage fewer, far less than a Welcome and its ratchet tree.
const INVITE_SLACK: i64 = 512;

/// alice invites bob to a room of hers, `name`, and bob polls until the
/// invite arrives; he does not join it. Returns its number.
async fn pending_invite(server: &Server, alice: &mut Agent, bob: &mut Agent, name: &str) -> u64 {
    let room = alice.host_room(&HostOptions::named(name)).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    poll_until(bob, server, |event| match event {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await
}

/// A pending invite, its Welcome and ratchet tree, is not in the state
/// row, so the writes of every message after it are the size they were
/// before it came, and it is still there to join after a restart (bead
/// mimid-hehk.8). Before, the Welcome and the room's whole ratchet tree
/// were hex in the row and every save wrote them again.
///
/// Oracle: SQLite's report of each UPDATE of bob's row and its length,
/// against the row's length before the invite; SQLite's JSON functions
/// on the stored row for the invite's entry; the join after a restart,
/// which needs the Welcome and the tree.
#[tokio::test]
async fn a_pending_invite_is_not_written_with_every_message() {
    let dir = tempfile::tempdir().unwrap();
    let (server, mut alice, mut bob, room) = joined(dir.path()).await;
    bob.publish_key_packages(1).await.unwrap();
    let mut writes = StateWrites::watch(&bob);
    let before: i64 = writes
        .database
        .query_row("SELECT length(record) FROM agent_state", [], |row| {
            row.get(0)
        })
        .unwrap();
    let number = pending_invite(&server, &mut alice, &mut bob, "pending").await;
    assert!(
        bob.invites()
            .iter()
            .any(|invite| invite.number == number && invite.has_ratchet_tree),
        "the invite is pending with its tree: {:?}",
        bob.invites()
    );
    let welcome_in_row: bool = writes
        .database
        .query_row(
            "SELECT json_extract(record, '$.invites[0].welcome') IS NOT NULL
               OR json_extract(record, '$.invites[0].ratchet_tree') IS NOT NULL
             FROM agent_state",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!welcome_in_row, "the row holds the invite's octets");

    let texts = backlog(&server, &mut alice, &room, "after-invite").await;
    let came = receive_all(&mut bob, &server, &texts).await;
    for text in &texts {
        assert_eq!(came.get(text), Some(&1), "{text}");
    }
    let written = writes.take_written();
    assert!(!written.is_empty(), "the messages wrote the state");
    for write in &written {
        assert!(
            (write.octets - before).abs() < INVITE_SLACK,
            "a write of {} octets after a row of {before}: {written:?}",
            write.octets
        );
    }

    // The process dies and starts again: the invite is still joinable.
    drop(bob);
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    assert!(
        bob.invites()
            .iter()
            .any(|invite| invite.number == number && invite.has_ratchet_tree),
        "the invite survived the restart: {:?}",
        bob.invites()
    );
    bob.join(number).await.unwrap();
    assert!(bob.invites().is_empty());
}

/// An agent keeps at most `MAX_PENDING_INVITES` pending invites: the one
/// that reaches the limit is taken, and the one past it takes the place
/// of the oldest invite from a non-contact, here the first given by
/// hand, whose Welcome no group has, with a Problem (bead mimid-hehk.8;
/// bead mimid-hehk.318 for the eviction, which tests/welcome_room.rs
/// covers with real invites).
///
/// bob's row is given all but one of the limit's invites by hand while
/// his agent is closed (Welcomes no group has, which only count), in the
/// row's layout before the bead: his agent moves them to their table at
/// its next start. Oracle: the events of bob's polls and his list of
/// invites.
#[tokio::test]
async fn an_invite_past_the_limit_evicts_the_oldest() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    alice.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(2).await.unwrap();
    let path = bob.database_path().to_owned();
    drop(bob);

    let filled = MAX_PENDING_INVITES - 1;
    let invites: Vec<serde_json::Value> = (1..=filled)
        .map(|n| serde_json::json!({"welcome": format!("{n:04x}"), "ratchet_tree": null, "number": n}))
        .collect();
    let database = rusqlite::Connection::open(&path).unwrap();
    database
        .execute(
            "UPDATE agent_state SET record =
               json_set(record, '$.invites', json(?1), '$.next_invite', ?2)",
            rusqlite::params![
                serde_json::Value::from(invites).to_string(),
                i64::try_from(filled + 1).unwrap()
            ],
        )
        .unwrap();
    drop(database);
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    assert_eq!(bob.invites().len(), filled, "the invites given by hand");

    let at_limit = pending_invite(&server, &mut alice, &mut bob, "at-limit").await;
    assert_eq!(bob.invites().len(), MAX_PENDING_INVITES);
    assert!(bob.invites().iter().any(|invite| invite.number == at_limit));

    let past_room = alice
        .host_room(&HostOptions::named("past-limit"))
        .await
        .unwrap();
    alice.invite(&past_room, BOB).await.unwrap();
    let mut changed = server.changed();
    let events = loop {
        let events = bob.poll().await.unwrap();
        if events
            .iter()
            .any(|event| matches!(event, Event::Problem { .. } | Event::InviteArrived { .. }))
        {
            break events;
        }
        if events.is_empty() {
            let stream = bob.stream_wake();
            look_again("the invite past the limit", &mut changed, Some(&stream)).await;
        }
    };
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Problem { description, .. } if description.contains("invite 1 ")
        )),
        "the oldest invite's eviction is told: {events:?}"
    );
    let past = events
        .iter()
        .find_map(|event| match event {
            Event::InviteArrived { number } => Some(*number),
            _ => None,
        })
        .expect("the invite past the limit is kept");
    let numbers: Vec<u64> = bob.invites().iter().map(|invite| invite.number).collect();
    assert_eq!(numbers.len(), MAX_PENDING_INVITES);
    assert!(!numbers.contains(&1), "{numbers:?}");
    assert!(
        numbers.contains(&at_limit) && numbers.contains(&past),
        "{numbers:?}"
    );
}
