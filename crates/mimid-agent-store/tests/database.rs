//! The store's SQLite database (docs/design/agent-frontends.md §7.10):
//! every record reads back as it was written, including users and rooms
//! that are not known and tombstones; a save writes only what changed; a
//! database of another user or any other schema version is refused, one
//! of the single-user layout (version 15 and before) with
//! `FileError::OldSchema`, left as it was (bead mimid-vc8m.3).
//!
//! Oracle: the records written. The database is the store's own format,
//! with no outside source; what it must do is give back what it was given.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use mimid_agent_store::FileError;
use mimid_agent_store::State;
use mimid_agent_store::content::BodyType;
use mimid_agent_store::db::{Database, SCHEMA_VERSION};
use mimid_agent_store::record::{
    Attachment, Ban, Client, Deletion, Message, NoticeKind, Octets, Participant, Person,
    ReadPosition, Reply, Revision, Room, RoomStatus, Sender, SubjectSet, Tombstone,
};
use mimid_agent_store::self_state::merge::Key;
use serde_json::json;

const BOB: &str = "mimi://a.example/u/bob";
const ALICE: &str = "mimi://a.example/u/alice";
const CAROL: &str = "mimi://a.example/u/carol";

/// A ULID `senderMsgId` whose reference octets are all `n`.
fn sender_msg_id(n: u8) -> String {
    let mut random = [n; 16];
    random[..6].fill(0);
    ulid::Ulid::from_parts(
        1_700_000_000_000 + u64::from(n),
        u128::from_be_bytes(random),
    )
    .to_string()
}

fn message(key: &str, room: &str, seq: u64, sender: Sender, n: u8) -> Message {
    Message {
        key: key.to_owned(),
        room: room.to_owned(),
        seq,
        sender,
        mimi_id: Some(Octets([n; 32])),
        aliases: vec![Octets([n + 100; 32])],
        accepted_at: 1_700_000_000_000 + u64::from(n),
        received_at: 1_700_000_000_500 + u64::from(n),
        sender_msg_id: sender_msg_id(n),
        body: format!("message {n}"),
        body_type: BodyType::Plain,
        in_reply_to: None,
        in_reply_to_id: None,
        topic_id: None,
        attachments: Vec::new(),
        extensions: Vec::new(),
        reactions: Vec::new(),
        calls: Vec::new(),
        edit_history: Vec::new(),
        edited_at: None,
        deleted: None,
        kept_frank: None,
        sender_client: None,
        sender_trust: None,
        notice: None,
        withheld: None,
        expiry: Default::default(),
        read_at: None,
        read_disposition: None,
        delivery: Default::default(),
        delivery_receipts: Default::default(),
        ext: BTreeMap::new(),
    }
}

/// A store with a record of every kind, and the cases a running agent
/// makes: a sender without a person record (a ChatContact a client
/// destroyed), a participant whose role is not read yet, a message and a
/// ban naming a room that is not held, a notice, a reply to a message not stored, a retraction,
/// tombstones of both kinds, an expiring message read and a room's
/// expiry policy, and front-end extensions.
fn state() -> State {
    let mut state = State::new(BOB);
    state
        .ext
        .insert("jmap".to_owned(), json!({"account": "bob"}));
    state.next_seq = 6;
    state.insert_room(Room {
        key: "R1".to_owned(),
        uri: "mimi://a.example/r/one".to_owned(),
        name: Some("one".to_owned()),
        subject: Some("plans".to_owned()),
        subject_set: Some(SubjectSet {
            by: Some(ALICE.to_owned()),
            at: 1_700_000_000_000,
        }),
        status: RoomStatus::Active,
        participants: vec![
            Participant {
                user: BOB.to_owned(),
                role: Some(2),
            },
            Participant {
                user: ALICE.to_owned(),
                role: None,
            },
        ],
        role_names: BTreeMap::from([(1, "banned".to_owned()), (2, "member".to_owned())]),
        role_capabilities: BTreeMap::from([(1, vec![]), (2, vec![0x0100, 0x0101])]),
        message_expiry_seconds: Some(86_400),
        direct: true,
        pending_direct_peer: None,
        parent: None,
        call: false,
        discoverable: true,
        open_join: true,
        access_set: Some(SubjectSet {
            by: Some(BOB.to_owned()),
            at: 1_700_000_100_000,
        }),
        ext: BTreeMap::from([("jmap".to_owned(), json!({"members": [], "unreadCount": 3}))]),
    });
    state.insert_person(Person {
        key: "P1".to_owned(),
        user: ALICE.to_owned(),
        display_name: Some("Alice A.".to_owned()),
        did: Some("did:webvh:x:a.example".to_owned()),
        did_keys: vec![
            "did:key:z6MkFirst".to_owned(),
            "did:key:z6MkSecond".to_owned(),
        ],
        did_changed_at: Some(1_700_000_000_123),
        clients: Some(2),
        blocked: false,
        verified_scid: None,
        verified_at: None,
        first_seen: 1_700_000_000_000,
        ext: BTreeMap::new(),
    });
    state.insert_client(Client {
        key: "aaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        user: ALICE.to_owned(),
        signature_key: "00ff".to_owned(),
        fingerprint: Some("0".repeat(30)),
        binding: serde_json::from_value(json!({"kind": "x509Unverified",
                                                   "certificate": "ab", "expired": true,
                                                   "problem": "p"}))
        .unwrap(),
        first_seen: 1_700_000_000_000,
        last_seen: 1_700_000_000_100,
        verified_at: None,
        left_at: Some(1_700_000_000_200),
        ext: BTreeMap::from([("irc".to_owned(), json!({"n": 1}))]),
    });
    let mut first = message("M1", "R1", 1, Sender::User(ALICE.to_owned()), 1);
    first.expiry = mimid_agent_store::record::MessageExpiry {
        sender_expires_at: Some(1_800_000_000_000),
        burn_on_read: false,
        expires_after_read_seconds: Some(30),
    };
    first.read_at = Some(1_700_000_001_000);
    first.in_reply_to_id = Some(mimid_agent_store::record::Octets([7; 32]));
    first.reactions.push(mimid_agent_store::record::Reaction {
        key: "01M7VA1QTK2Y4V6ER4Z3A3V6QN".to_owned(),
        sender: BOB.to_owned(),
        reaction: "\u{2764}".to_owned(),
        mimi_id: mimid_agent_store::record::Octets([8; 32]),
        in_reply_to: mimid_agent_store::record::Octets([7; 32]),
        accepted_at: 1_700_000_002_000,
        sender_client: Some("00ff".to_owned()),
        sender_trust: Some(mimid_agent_store::record::SenderTrust::Verified),
    });
    first.attachments.push(Attachment {
        blob_id: format!("s{}", "ab".repeat(32)),
        file_name: "a.txt".to_owned(),
        media_type: "text/plain".to_owned(),
        size: 3,
        sha256: "ab".repeat(32),
        width: None,
        height: None,
        duration: None,
        alt: None,
    });
    first.edit_history.push(Revision {
        body: "before".to_owned(),
        body_type: BodyType::Markdown,
        edited_at: 1_700_000_000_500,
    });
    first.edited_at = Some(1_700_000_000_500);
    first.kept_frank = Some(
        serde_json::from_value(json!({"room": "mimi://a.example/r/one", "message": "00",
                                      "unverified": true}))
        .unwrap(),
    );
    let mut unknown = message("M2", "R1", 2, Sender::User(CAROL.to_owned()), 2);
    unknown.in_reply_to = Some(Reply::Reference(Octets([9; 10])));
    unknown
        .ext
        .insert("jmap".to_owned(), json!({"senderId": "gone"}));
    let mut gone_room = message("M3", "GONE", 3, Sender::User(BOB.to_owned()), 3);
    gone_room.deleted = Some(Deletion {
        at: 1_700_000_001_000,
        for_all: true,
    });
    gone_room.in_reply_to = Some(Reply::Message("M1".to_owned()));
    let mut notice = message("M4", "R1", 4, Sender::Agent, 4);
    notice.mimi_id = None;
    notice.notice = Some(NoticeKind::RemovedWithoutAppDataUpdate {
        user: ALICE.to_owned(),
        epoch: 7,
    });
    let mut device = message("M5", "R1", 5, Sender::Agent, 5);
    device.mimi_id = None;
    device.notice = Some(NoticeKind::NewDevice {
        user: ALICE.to_owned(),
        client: "aaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        fingerprint: Some("0".repeat(30)),
        devices: Some(2),
    });
    for m in [first, unknown, gone_room, notice, device] {
        state.insert_message(m);
    }
    state.insert_ban(Ban {
        key: "B1".to_owned(),
        room: "GONE".to_owned(),
        user: CAROL.to_owned(),
        banned_by: BOB.to_owned(),
        reason: Some("spam".to_owned()),
        expires_at: Some(1_800_000_000_000),
        ext: BTreeMap::new(),
    });
    state.insert_read_position(ReadPosition {
        key: "C1".to_owned(),
        room: "R1".to_owned(),
        message: Some("M1".to_owned()),
        at: Some(1_700_000_002_000),
        ext: BTreeMap::new(),
    });
    for pending in serde_json::from_value::<Vec<_>>(json!([
        {"message": "M1", "room": "mimi://a.example/r/one", "number": 1,
         "part": {"contentType": "text/plain", "url": "https://a.example/x", "expires": 0,
                  "size": 3, "encAlg": 1, "key": "00", "nonce": "00", "aad": "",
                  "hashAlg": 1, "contentHash": "00", "description": "",
                  "filename": "b.txt"},
         "attempts": 1, "nextTry": 5},
    ]))
    .unwrap()
    {
        state.push_pending_attachment(pending);
    }
    state.insert_tombstone(Tombstone::Message {
        room: "R1".to_owned(),
        reference: Octets([5; 10]),
        generation: 0,
    });
    state.insert_tombstone(Tombstone::Room {
        key: "R9".to_owned(),
        uri: "mimi://a.example/r/nine".to_owned(),
    });
    state.reindex();
    state
}

fn database(dir: &tempfile::TempDir) -> Database {
    database_at(&dir.path().join("chat.sqlite"))
}

/// Bob's row of the `users` table of the database at `path`, made if
/// missing, as the agent makes it before the store opens.
fn bob_at(path: &std::path::Path) -> mimid_agent_core::Tenant {
    use std::os::unix::fs::OpenOptionsExt;
    // Private, as the agent makes the file.
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    let connection = rusqlite::Connection::open(path).unwrap();
    mimid_agent_core::users::ensure(&connection, BOB, "token").unwrap()
}

#[test]
fn every_record_reads_back_as_written() {
    let dir = tempfile::tempdir().unwrap();
    let mut written = state();
    let mut db = database(&dir);
    assert_eq!(db.load(BOB).unwrap(), None, "a new database holds no store");
    db.save(&mut written).unwrap();
    drop(db);
    let read = database(&dir).load(BOB).unwrap().unwrap();
    assert_eq!(read, written);
    // The indexes are rebuilt too.
    let reference = mimid_agent_store::reference_of(&sender_msg_id(1)).unwrap();
    assert_eq!(
        read.message_of_ref("R1", &reference).map(String::as_str),
        Some("M1")
    );
    assert_eq!(
        read.message_of_ref("R1", &[101; 10]).map(String::as_str),
        Some("M1")
    );
    assert!(read.is_deleted("R1", &[5; 10]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.path().join("chat.sqlite");
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn a_save_writes_only_what_changed() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = state();
    let mut db = database(&dir);
    let first = db.save(&mut state).unwrap();
    // meta (4), one room, one person, one client, five messages, one
    // ban, one read position, one pending attachment, two tombstones.
    assert_eq!(first, 17);
    assert_eq!(db.save(&mut state).unwrap(), 0, "nothing changed");

    state.message_mut("M2").unwrap().body = "changed".to_owned();
    assert_eq!(db.save(&mut state).unwrap(), 1);
    // A local delete: the message row goes with its pending attachment
    // (bead mimid-hehk.291), two tombstone rows come (its first version
    // and its alias), and the tombstone generation moves.
    state.delete_message("M1").unwrap();
    assert_eq!(db.save(&mut state).unwrap(), 5);
    state.clear_message_tombstones(state.tombstone_generation);
    assert_eq!(
        db.save(&mut state).unwrap(),
        3,
        "three message tombstones go"
    );
    drop(db);

    // Reopened, it reads what was saved, and writes nothing more for it.
    let mut db = database(&dir);
    let mut read = db.load(BOB).unwrap().unwrap();
    assert_eq!(read, state);
    assert_eq!(db.save(&mut read).unwrap(), 0);
}

/// A state saved to a database it was not read from writes every row,
/// marked or not.
///
/// Its marks say what changed since the database it came from, which
/// is no account at all of what another one holds. Without this, the
/// rows that database holds and the state does not would stay in the
/// file for ever: nothing marks a record that was never in this state
/// to begin with, so nothing would ever delete it (bead
/// mimid-hehk.260.1.3).
#[test]
fn a_state_from_another_database_writes_every_row() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = database(&dir);
    let mut state = state();
    db.save(&mut state).unwrap();
    assert!(state.rooms().contains_key("R1"));
    drop(db);

    // A second Database over the same file, which has read the rows
    // and so knows what is there to delete, and a state that never
    // met it: one room, and none of the records the file holds.
    let mut again = database(&dir);
    again.load(BOB).unwrap().unwrap();
    let mut fresh = State::new(BOB);
    fresh.insert_room(state.rooms()["R1"].clone());
    assert!(
        again.save(&mut fresh).unwrap() > 0,
        "a full reconcile, not the marks of a state from elsewhere"
    );

    let read = database(&dir).load(BOB).unwrap().unwrap();
    assert_eq!(
        read.rooms().keys().collect::<Vec<_>>(),
        vec!["R1"],
        "the room it holds stays"
    );
    assert!(
        read.messages().is_empty(),
        "and the messages it does not hold are gone, not left behind"
    );
    assert!(read.people().is_empty() && read.bans().is_empty());
}

/// Bead mimid-7n7n.30: the changes queued and the bans an unban queued
/// lifted read back as written, each one meta row while it has any, and
/// the row goes when they do.
#[test]
fn queued_changes_and_lifted_bans_read_back_and_go() {
    use mimid_agent_store::queued::{Content, QueuedChange, Undo};
    let dir = tempfile::tempdir().unwrap();
    let mut state = state();
    let mut db = database(&dir);
    db.save(&mut state).unwrap();
    let before = state.messages()["M1"].clone();
    let pending = state.pending_attachments()[0].clone();
    state.queue_change(QueuedChange {
        mimi_id: Octets([7; 32]),
        message: "M1".to_owned(),
        undo: Undo::Retraction {
            before: Box::new(Content::of(&before)),
            pending_attachments: vec![pending],
        },
    });
    state.queue_change(QueuedChange {
        mimi_id: Octets([8; 32]),
        message: "M1".to_owned(),
        undo: Undo::Edit {
            edited_at: Some(1_700_000_000_000),
        },
    });
    state.lifted_bans = state.bans().values().cloned().collect();
    assert_eq!(db.save(&mut state).unwrap(), 2, "two meta rows");
    drop(db);
    let mut db = database(&dir);
    let read = db.load(BOB).unwrap().unwrap();
    assert_eq!(read, state);
    state.queued_changes.clear();
    state.lifted_bans.clear();
    assert_eq!(db.save(&mut state).unwrap(), 2, "both rows go");
    drop(db);
    assert_eq!(database(&dir).load(BOB).unwrap().unwrap(), state);
}

/// Decision mimid-1wgh.251: the blocks of forgotten people read back as
/// written, one meta row while there are any, and the row goes when they
/// do.
#[test]
fn forgotten_blocks_read_back_and_go() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = state();
    let mut db = database(&dir);
    db.save(&mut state).unwrap();
    state
        .forgotten_blocks
        .insert("mimi://a.example/u/dave".to_owned());
    assert_eq!(db.save(&mut state).unwrap(), 1, "one meta row");
    drop(db);
    let mut db = database(&dir);
    let read = db.load(BOB).unwrap().unwrap();
    assert_eq!(read, state);
    assert!(read.is_blocked("mimi://a.example/u/dave"));
    state.forgotten_blocks.clear();
    assert_eq!(db.save(&mut state).unwrap(), 1, "the row goes");
    drop(db);
    assert_eq!(database(&dir).load(BOB).unwrap().unwrap(), state);
}

/// Decisions mimid-1wgh.258, mimid-1wgh.259: the ops sent and not yet
/// echoed read back as written, one meta row while there are any, and
/// the row goes when they do; a key read back is still pending.
#[test]
fn unechoed_ops_read_back_and_go() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = state();
    let mut db = database(&dir);
    db.save(&mut state).unwrap();
    state.unechoed_ops.insert(
        "contact/mimi://a.example/u/dave".to_owned(),
        "ab".repeat(32),
    );
    state
        .unechoed_ops
        .insert("block/mimi://a.example/u/erin".to_owned(), "cd".repeat(32));
    assert_eq!(db.save(&mut state).unwrap(), 1, "one meta row");
    drop(db);
    let mut db = database(&dir);
    let read = db.load(BOB).unwrap().unwrap();
    assert_eq!(read, state);
    assert!(read.op_pending(&Key::Contact("mimi://a.example/u/dave".to_owned())));
    assert!(read.op_pending(&Key::Block("mimi://a.example/u/erin".to_owned())));
    assert!(!read.op_pending(&Key::Block("mimi://a.example/u/dave".to_owned())));
    state.unechoed_ops.clear();
    assert_eq!(db.save(&mut state).unwrap(), 1, "the row goes");
    drop(db);
    assert_eq!(database(&dir).load(BOB).unwrap().unwrap(), state);
}

/// Decision mimid-1wgh.259: a row written before it, holding bare user
/// URIs whose blocks waited for their echo (decision mimid-1wgh.258),
/// reads back as those users' `block/` keys.
#[test]
fn unechoed_blocks_of_the_earlier_form_read_as_block_keys() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = state();
    let mut db = database(&dir);
    // The earlier form: the user URI alone, as that build wrote it.
    state
        .unechoed_ops
        .insert("mimi://a.example/u/dave".to_owned(), "ab".repeat(32));
    db.save(&mut state).unwrap();
    drop(db);
    let mut db = database(&dir);
    let read = db.load(BOB).unwrap().unwrap();
    assert_eq!(
        read.unechoed_ops,
        BTreeMap::from([("block/mimi://a.example/u/dave".to_owned(), "ab".repeat(32))])
    );
    assert!(read.op_pending(&Key::Block("mimi://a.example/u/dave".to_owned())));
    // Gone once empty, whichever form the row was in.
    let mut emptied = read.clone();
    emptied.unechoed_ops.clear();
    assert_eq!(db.save(&mut emptied).unwrap(), 1, "the row goes");
    drop(db);
    assert!(
        database(&dir)
            .load(BOB)
            .unwrap()
            .unwrap()
            .unechoed_ops
            .is_empty()
    );
}

/// Bead mimid-7n7n.28, step 2: the system Chat reads back as written,
/// with its notices and both its front-end extensions, as one meta row
/// while there is one; deleting it takes the row and its notices, and
/// leaves a tombstone for each notice.
#[test]
fn the_system_chat_reads_back_and_goes() {
    use mimid_agent_store::record::SystemChat;
    let dir = tempfile::tempdir().unwrap();
    let mut state = state();
    let mut db = database(&dir);
    db.save(&mut state).unwrap();
    state.system_chat = Some(SystemChat {
        key: "S1".to_owned(),
        contact: "S2".to_owned(),
        created_at: 1_700_000_003_000,
        ext: BTreeMap::from([("jmap".to_owned(), json!({"muted": true}))]),
        contact_ext: BTreeMap::from([("jmap".to_owned(), json!({"displayName": "agent"}))]),
    });
    let mut notice = message("M6", "S1", 6, Sender::Agent, 6);
    notice.mimi_id = None;
    notice.aliases.clear();
    notice.notice = Some(NoticeKind::ProviderUnreachable);
    state.insert_message(notice);
    state.next_seq = 7;
    // The meta row, the message, and the next sequence number.
    assert_eq!(db.save(&mut state).unwrap(), 3);
    drop(db);
    let mut db = database(&dir);
    let read = db.load(BOB).unwrap().unwrap();
    assert_eq!(read, state);
    assert!(read.is_system_chat("S1"));
    assert_eq!(read.system_messages().len(), 1);

    let (chat, messages) = state.remove_system_chat().unwrap();
    assert_eq!((chat.key.as_str(), messages), ("S1", vec!["M6".to_owned()]));
    assert!(state.is_deleted("S1", &[6; 10]));
    assert!(state.remove_system_chat().is_none());
    // The meta row and the message go; a tombstone comes, and the
    // tombstone generation moves.
    assert_eq!(db.save(&mut state).unwrap(), 4);
    drop(db);
    assert_eq!(database(&dir).load(BOB).unwrap().unwrap(), state);
}

/// Bead mimid-1wgh.177.1.40.9: a store saved before message tombstones
/// had generations, with no `tombstoneGeneration` in its meta and none
/// in its tombstones, reads back with generation 0 for both, and the
/// next save writes them in the new form.
#[test]
fn tombstones_saved_without_generations_read_as_generation_zero() {
    let dir = tempfile::tempdir().unwrap();
    let mut written = state();
    written.delete_message("M1").unwrap();
    database(&dir).save(&mut written).unwrap();
    let connection = rusqlite::Connection::open(dir.path().join("chat.sqlite")).unwrap();
    connection
        .execute("DELETE FROM meta WHERE key = 'tombstoneGeneration'", [])
        .unwrap();
    let rows: Vec<(String, String)> = connection
        .prepare("SELECT key, record FROM tombstones")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (key, record) in rows {
        let mut value: serde_json::Value = serde_json::from_str(&record).unwrap();
        if let Some(message) = value.get_mut("message") {
            message.as_object_mut().unwrap().remove("generation");
            let old = value.to_string();
            connection
                .execute(
                    "UPDATE tombstones SET key = ?1, record = ?1 WHERE key = ?2",
                    [&old, &key],
                )
                .unwrap();
        }
    }
    drop(connection);

    let mut db = database(&dir);
    let mut read = db.load(BOB).unwrap().unwrap();
    assert_eq!(read.tombstone_generation, 0);
    let message_tombstones = |state: &State| {
        state
            .tombstones()
            .iter()
            .filter(|t| matches!(t, Tombstone::Message { generation: 0, .. }))
            .count()
    };
    assert_eq!(message_tombstones(&read), 3);
    assert!(read.is_deleted("R1", &[5; 10]));
    // Three tombstones and the meta row, in the new form.
    assert_eq!(db.save(&mut read).unwrap(), 7);
    let mut cleared = read;
    cleared.clear_message_tombstones(0);
    assert_eq!(message_tombstones(&cleared), 0);
}

#[test]
fn another_users_store_and_another_schema_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    database(&dir).save(&mut state()).unwrap();
    match database(&dir).load(ALICE) {
        Err(FileError::Malformed(why)) => assert!(why.contains("is not this one"), "{why}"),
        other => panic!("not refused: {other:?}"),
    }

    let path = dir.path().join("chat.sqlite");
    // Another user of the same database holds no store: bob's rows are
    // not theirs.
    let carol = {
        let connection = rusqlite::Connection::open(&path).unwrap();
        mimid_agent_core::users::ensure(&connection, CAROL, "token").unwrap()
    };
    let mut theirs = Database::open(&path, &carol).unwrap();
    assert!(!theirs.holds_store().unwrap());
    assert_eq!(theirs.load(CAROL).unwrap(), None);

    let version = |connection: &rusqlite::Connection| -> i64 {
        connection
            .query_row(
                "SELECT version FROM schema_version WHERE part = 'store'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    let connection = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(version(&connection), SCHEMA_VERSION);
    drop(connection);
    let bob = bob_at(&path);
    for other in [SCHEMA_VERSION - 1, SCHEMA_VERSION + 1] {
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE schema_version SET version = ?1 WHERE part = 'store'",
                [other],
            )
            .unwrap();
        drop(connection);
        match Database::open(&path, &bob) {
            Err(FileError::OldSchema { old, .. }) if other < SCHEMA_VERSION => {
                assert_eq!((old.found, old.required), (other, SCHEMA_VERSION));
            }
            Err(FileError::Malformed(why)) if other > SCHEMA_VERSION => {
                assert!(why.contains(&format!("schema version {other}")), "{why}");
            }
            other => panic!("not refused as it should be: {other:?}"),
        }
    }
}

/// The single-user store of version 15, as its `db.rs` made it, written
/// here by hand with a record in it.
const SCHEMA_15: &str = "
CREATE TABLE schema_version (part TEXT PRIMARY KEY NOT NULL, version INTEGER NOT NULL);
INSERT INTO schema_version (part, version) VALUES ('store', 15);
CREATE TABLE meta (key TEXT PRIMARY KEY NOT NULL, record TEXT NOT NULL);
CREATE TABLE rooms (key TEXT PRIMARY KEY NOT NULL, uri TEXT NOT NULL, record TEXT NOT NULL);
CREATE TABLE people (key TEXT PRIMARY KEY NOT NULL, user TEXT NOT NULL, record TEXT NOT NULL);
CREATE TABLE clients (key TEXT PRIMARY KEY NOT NULL, user TEXT NOT NULL, record TEXT NOT NULL);
CREATE TABLE messages (key TEXT PRIMARY KEY NOT NULL, room TEXT NOT NULL,
                       seq INTEGER NOT NULL, record TEXT NOT NULL);
CREATE TABLE bans (key TEXT PRIMARY KEY NOT NULL, room TEXT NOT NULL, record TEXT NOT NULL);
CREATE TABLE read_positions (key TEXT PRIMARY KEY NOT NULL, room TEXT NOT NULL,
                             record TEXT NOT NULL);
CREATE TABLE pending_attachments (key TEXT PRIMARY KEY NOT NULL, record TEXT NOT NULL);
CREATE TABLE tombstones (key TEXT PRIMARY KEY NOT NULL, record TEXT NOT NULL);
INSERT INTO meta (key, record) VALUES ('user', '\"mimi://a.example/u/bob\"');
INSERT INTO meta (key, record) VALUES ('nextSeq', '3');
";

/// Bead mimid-vc8m.3 (Mark, 2026-12-10: no migration): a store of the
/// single-user layout is refused with `FileError::OldSchema`, which
/// names the version found and the one read and says a fresh database
/// is needed, and the file is left byte for byte as it was. The
/// conversions of versions 12 to 14 are gone with it.
#[test]
fn a_single_user_store_is_refused_and_left_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chat.sqlite");
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection.execute_batch(SCHEMA_15).unwrap();
    drop(connection);
    let before = std::fs::read(&path).unwrap();

    // A user of another database: this one has no users table to make
    // one in without writing to it.
    let elsewhere = dir.path().join("elsewhere.sqlite");
    let err = Database::open(&path, &bob_at(&elsewhere)).unwrap_err();
    match &err {
        FileError::OldSchema { old, .. } => {
            assert_eq!((old.found, old.required), (15, SCHEMA_VERSION));
        }
        other => panic!("not refused as old: {other:?}"),
    }
    let said = std::error::Error::source(&err).unwrap().to_string();
    assert!(said.contains("version 15"), "{said}");
    assert!(said.contains("fresh database"), "{said}");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the database changed"
    );
}

fn database_at(path: &std::path::Path) -> Database {
    Database::open(path, &bob_at(path)).unwrap()
}

/// Bead mimid-hehk.297: a room removed here takes the bans a queued
/// unban of it lifted, and this device's queued changes of its messages,
/// with it. The next save deletes those meta rows, and a reopened
/// database writes nothing for them again.
#[test]
fn a_removed_rooms_queued_records_are_not_saved_again() {
    use mimid_agent_store::queued::{QueuedChange, Undo};
    let dir = tempfile::tempdir().unwrap();
    let mut state = State::new(BOB);
    state.insert_room(Room {
        key: "R1".to_owned(),
        uri: "mimi://a.example/r/one".to_owned(),
        name: None,
        subject: None,
        subject_set: None,
        status: RoomStatus::Active,
        participants: Vec::new(),
        role_names: BTreeMap::new(),
        role_capabilities: BTreeMap::new(),
        message_expiry_seconds: None,
        direct: false,
        pending_direct_peer: None,
        parent: None,
        call: false,
        discoverable: false,
        open_join: false,
        access_set: None,
        ext: BTreeMap::new(),
    });
    state.insert_message(message("M1", "R1", 1, Sender::User(ALICE.to_owned()), 1));
    state.insert_ban(Ban {
        key: "B1".to_owned(),
        room: "R1".to_owned(),
        user: CAROL.to_owned(),
        banned_by: ALICE.to_owned(),
        reason: Some("spam".to_owned()),
        expires_at: None,
        ext: BTreeMap::new(),
    });
    state.lifted_bans = state.bans().values().cloned().collect();
    state.queue_change(QueuedChange {
        mimi_id: Octets([7; 32]),
        message: "M1".to_owned(),
        undo: Undo::Edit {
            edited_at: Some(1_700_000_000_000),
        },
    });
    let mut db = database(&dir);
    db.save(&mut state).unwrap();

    state.remove_room("R1").unwrap();
    assert!(state.lifted_bans.is_empty());
    assert!(state.queued_changes.is_empty());
    db.save(&mut state).unwrap();
    drop(db);

    let mut db = database(&dir);
    let mut read = db.load(BOB).unwrap().unwrap();
    assert_eq!(read, state);
    assert!(read.lifted_bans.is_empty());
    assert!(read.queued_changes.is_empty());
    assert_eq!(db.save(&mut read).unwrap(), 0, "the meta rows stay gone");
}

#[test]
fn a_damaged_row_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    database(&dir).save(&mut state()).unwrap();
    let connection = rusqlite::Connection::open(dir.path().join("chat.sqlite")).unwrap();
    connection
        .execute(
            "UPDATE messages SET record = '{\"extra\": 1}' WHERE key = 'M1'",
            [],
        )
        .unwrap();
    drop(connection);
    match database(&dir).load(BOB) {
        Err(FileError::Malformed(why)) => assert!(why.contains("messages M1"), "{why}"),
        other => panic!("not refused: {other:?}"),
    }
}
