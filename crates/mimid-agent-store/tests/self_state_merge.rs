//! The self-state table in the store's database (docs/design/self-room.md
//! §5.4, §5.5; bead mimid-7n7n.23.4): what the merge holds reads back as
//! it was, the eviction watermark included (decision mimid-1wgh.239); a
//! write goes in the caller's transaction and is undone with it; a row not
//! under its own key is refused.
//!
//! Oracle: the table written. The rows are the store's own format, with
//! no outside source; what they must do is give back what they were given.

#![forbid(unsafe_code)]

use mimi_content::MessageId;
use mimid_agent_store::FileError;
use mimid_agent_store::State;
use mimid_agent_store::db::{Database, write_self_state};
use mimid_agent_store::self_state::codec::{
    Block, Contact, Op, Read, Snapshot, UnknownOp, Version, VersionedEntry,
};
use mimid_agent_store::self_state::merge::{Key, MAX_SELF_STATE_ENTRIES, SelfStateTable};

const BOB: &str = "mimi://a.example/u/bob";

/// Bob's rows of the database at `path`, his `users` row made first if
/// missing, as the agent makes it before the store opens.
fn open(path: &std::path::Path) -> Database {
    let user =
        mimid_agent_core::users::ensure(&rusqlite::Connection::open(path).unwrap(), BOB, "token")
            .unwrap();
    Database::open(path, user).unwrap()
}

fn v(accepted_at: u64, n: u8) -> Version {
    Version {
        accepted_at,
        message_id: MessageId([n; 32]),
    }
}

fn block(user: &str, blocked: bool) -> Op {
    Op::Block(Block {
        user: user.to_owned(),
        blocked,
        base: None,
    })
}

fn user(n: usize) -> String {
    format!("mimi://a.example/u/{n}")
}

fn contents(table: &SelfStateTable) -> (Vec<(Key, VersionedEntry)>, Option<Version>) {
    (
        table
            .entries()
            .map(|(k, e)| (k.clone(), e.clone()))
            .collect(),
        table.watermark(),
    )
}

/// One of each register, an unknown op and a value at the top of `u64`.
fn small_table() -> SelfStateTable {
    let mut table = SelfStateTable::new();
    let _ = table.apply_ops(
        v(u64::MAX, 1),
        &[
            block(BOB, true),
            Op::Contact(Contact {
                user: BOB.to_owned(),
                present: true,
                name: Some("Bob \u{202e}".to_owned()),
                base: None,
            }),
            Op::Read(Read {
                room: "mimi://a.example/r/team".to_owned(),
                accepted_at: 5,
                message_id: MessageId([9; 32]),
                read_at: u64::MAX,
            }),
            Op::Unknown(UnknownOp::new(&[0x83, 0x18, 0xff, 0xa0, 0x80]).unwrap()),
        ],
    );
    table
}

#[test]
fn the_table_reads_back_as_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let mut table = small_table();
    let mut db = open(&path);
    assert_eq!(db.save_self_state(&mut table).unwrap(), 4);
    assert!(table.changes().0.is_empty());
    drop(db);
    let back = open(&path).load_self_state().unwrap();
    assert_eq!(contents(&back), contents(&table));
    assert_eq!(back, table, "nothing is marked changed after a load");

    // A forget overwrites the row; nothing else is written.
    let mut db = open(&path);
    let _ = table.apply_ops(
        v(u64::MAX, 2),
        &[Op::Contact(Contact {
            user: BOB.to_owned(),
            present: false,
            name: None,
            base: None,
        })],
    );
    assert_eq!(db.save_self_state(&mut table).unwrap(), 1);
    assert_eq!(contents(&db.load_self_state().unwrap()), contents(&table));
}

/// Decision mimid-1wgh.239: the watermark is persisted, so after a
/// restart an older `true` for an evicted tombstone's key is still
/// ignored; a rejoin's discard clears it on disk too.
#[test]
fn the_watermark_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let mut table = SelfStateTable::new();
    let ops: Vec<Op> = (0..MAX_SELF_STATE_ENTRIES)
        .map(|n| block(&user(n), false))
        .collect();
    for (i, chunk) in ops.chunks(1000).enumerate() {
        let _ = table.apply_ops(v(1000 + i as u64, 0), chunk);
    }
    let merged = table.apply_ops(
        v(1_000_000, 0),
        &[block(&user(MAX_SELF_STATE_ENTRIES), false)],
    );
    assert_eq!(merged.evicted, 1);
    let watermark = table.watermark().expect("one tombstone evicted");
    let mut db = open(&path);
    db.save_self_state(&mut table).unwrap();
    drop(db);

    let mut back = open(&path).load_self_state().unwrap();
    assert_eq!(back.watermark(), Some(watermark));
    assert_eq!(back.len(), MAX_SELF_STATE_ENTRIES);
    let evicted = (0..MAX_SELF_STATE_ENTRIES)
        .find(|n| back.get(&Key::of(&block(&user(*n), true))).is_none())
        .expect("one key evicted");
    let older_true = Snapshot {
        entries: vec![VersionedEntry {
            accepted_at: 999,
            message_id: MessageId([7; 32]),
            entry: block(&user(evicted), true),
        }],
        watermark: None,
    };
    assert_eq!(back.apply_snapshot(&older_true).below_watermark, 1);

    let discarded = back.discard_before_horizon(u64::MAX, Some(1));
    assert_eq!(discarded, MAX_SELF_STATE_ENTRIES);
    let mut db = open(&path);
    db.save_self_state(&mut back).unwrap();
    let empty = db.load_self_state().unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.watermark(), None);
}

/// A write in the caller's transaction commits with it and is undone with
/// it, leaving the table's changes to write again.
#[test]
fn a_write_goes_in_the_callers_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let mut db = open(&path);
    let db_user = db.user();
    let state = State::new(BOB);
    let table = small_table();
    let failed = db.save_with(&state, |tx| {
        write_self_state(tx, db_user, &table)?;
        Err(FileError::Malformed("the caller's own failure".to_owned()))
    });
    assert!(matches!(failed, Err(FileError::Malformed(_))));
    assert!(db.load_self_state().unwrap().is_empty());
    assert_eq!(table.changes().0.len(), 4);

    let mut table = table;
    db.save_with(&state, |tx| {
        write_self_state(tx, db_user, &table).map(|_| ())
    })
    .unwrap();
    table.written();
    assert_eq!(contents(&db.load_self_state().unwrap()), contents(&table));
}

/// A row whose key or version is not its entry's is refused, as is one
/// whose entry does not decode.
#[test]
fn a_damaged_row_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let mut table = small_table();
    open(&path).save_self_state(&mut table).unwrap();
    let damage = [
        "UPDATE self_state SET key = x'00' WHERE kind = 0",
        "UPDATE self_state SET accepted_at = 1 WHERE kind = 0",
        "UPDATE self_state SET entry = x'00' WHERE kind = 0",
    ];
    for sql in damage {
        let copy = dir.path().join("copy.sqlite");
        std::fs::copy(&path, &copy).unwrap();
        let connection = rusqlite::Connection::open(&copy).unwrap();
        connection.execute(sql, []).unwrap();
        drop(connection);
        match open(&copy).load_self_state() {
            Err(FileError::Malformed(why)) => assert!(why.contains("self_state"), "{sql}: {why}"),
            other => panic!("{sql}: not refused: {other:?}"),
        }
    }
}
