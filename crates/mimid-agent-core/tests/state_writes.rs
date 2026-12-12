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
use mimid_agent_core::{Agent, Event, HostOptions};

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
