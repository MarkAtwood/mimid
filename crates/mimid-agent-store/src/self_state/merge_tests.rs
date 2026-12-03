//! The merge rules of docs/design/self-room.md §5 and its §10 property
//! tests. The generator is a fixed-seed xorshift, so a failure repeats.

use mimi_content::MessageId;

use super::*;
use crate::self_state::codec::{Block, Contact, Read, SelfState, UnknownOp};

/// A fixed-seed xorshift64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn id(&mut self) -> MessageId {
        let mut id = [0u8; 32];
        for chunk in id.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_be_bytes());
        }
        MessageId(id)
    }
}

fn id(n: u8) -> MessageId {
    MessageId([n; 32])
}

fn v(accepted_at: u64, n: u8) -> Version {
    Version {
        accepted_at,
        message_id: id(n),
    }
}

fn block(user: &str, blocked: bool) -> Op {
    Op::Block(Block {
        user: user.to_owned(),
        blocked,
    })
}

fn contact(user: &str, name: Option<&str>) -> Op {
    Op::Contact(Contact {
        user: user.to_owned(),
        present: name.is_some(),
        name: name.map(str::to_owned),
    })
}

fn read(room: &str, accepted_at: u64, n: u8, read_at: u64) -> Op {
    Op::Read(Read {
        room: room.to_owned(),
        accepted_at,
        message_id: id(n),
        read_at,
    })
}

/// `[kind, n]`, an op of a kind this version does not know.
fn unknown(kind: u8, n: u8) -> Op {
    assert!((3..24).contains(&kind) && n < 24);
    Op::Unknown(UnknownOp::new(&[0x82, kind, n]).unwrap())
}

fn entry(version: Version, op: Op) -> VersionedEntry {
    VersionedEntry {
        accepted_at: version.accepted_at,
        message_id: version.message_id,
        entry: op,
    }
}

fn snapshot(entries: Vec<VersionedEntry>) -> Snapshot {
    Snapshot {
        entries,
        watermark: None,
    }
}

/// What a table holds, without its record of changes.
fn state(table: &SelfStateTable) -> (Vec<(Key, VersionedEntry)>, Option<Version>) {
    (
        table
            .entries()
            .map(|(k, e)| (k.clone(), e.clone()))
            .collect(),
        table.watermark(),
    )
}

const USERS: [&str; 3] = [
    "mimi://a.example/u/alice",
    "mimi://b.example/u/bob",
    // Bob again, not normalized: the same key (§5.2).
    "MIMI://B.EXAMPLE/u/bob",
];
const ROOMS: [&str; 2] = ["mimi://a.example/r/one", "mimi://b.example/r/two"];

fn random_op(rng: &mut Rng) -> Op {
    let user = USERS[rng.below(3) as usize];
    let room = ROOMS[rng.below(2) as usize];
    match rng.below(6) {
        0 => block(user, rng.below(2) == 0),
        1 => contact(user, None),
        2 => contact(user, Some(["Al", "Bo", "Cy"][rng.below(3) as usize])),
        // Few positions and read times, so equal ones occur.
        3 | 4 => read(room, rng.below(4), rng.below(3) as u8, 100 + rng.below(3)),
        _ => unknown(3 + rng.below(2) as u8, rng.below(2) as u8),
    }
}

/// One thing a device can receive.
#[derive(Debug, Clone)]
enum Delivery {
    Ops(Version, Vec<Op>),
    Snapshot(Snapshot),
}

fn deliver(table: &mut SelfStateTable, d: &Delivery) -> Merged {
    match d {
        Delivery::Ops(version, ops) => table.apply_ops(*version, ops),
        Delivery::Snapshot(s) => table.apply_snapshot(s),
    }
}

/// A history of Ops messages, a few of them sharing an `accepted_at` so
/// the MessageId breaks the tie, and snapshot chunks a device sent after
/// some prefix of it.
fn history(rng: &mut Rng) -> Vec<Delivery> {
    let mut out = Vec::new();
    let messages = 1 + rng.below(12);
    for _ in 0..messages {
        let version = Version {
            accepted_at: rng.below(8),
            message_id: rng.id(),
        };
        let ops = (0..1 + rng.below(3)).map(|_| random_op(rng)).collect();
        out.push(Delivery::Ops(version, ops));
    }
    // A sender that saw a random prefix, in order, snapshots its state in
    // chunks of random size (§6.2: any subset is a valid snapshot).
    let mut sender = SelfStateTable::new();
    let seen = rng.below(out.len() as u64 + 1) as usize;
    for d in &out[..seen] {
        let _ = deliver(&mut sender, d);
    }
    let mut entries: Vec<VersionedEntry> = sender.entries().map(|(_, e)| e.clone()).collect();
    while !entries.is_empty() {
        let take = 1 + rng.below(entries.len() as u64) as usize;
        let chunk = entries.drain(..take).collect();
        out.push(Delivery::Snapshot(snapshot(chunk)));
    }
    out
}

/// §10: any permutation and any duplication of a set of operations and
/// snapshot chunks gives the same state.
#[test]
fn any_order_and_duplication_gives_one_state() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for case in 0..2000 {
        let history = history(&mut rng);
        let mut reference = SelfStateTable::new();
        for d in &history {
            let _ = deliver(&mut reference, d);
        }
        for _ in 0..4 {
            // A shuffled copy with some deliveries repeated.
            let mut order: Vec<&Delivery> = history.iter().collect();
            for _ in 0..rng.below(4) {
                let again = order[rng.below(order.len() as u64) as usize];
                order.push(again);
            }
            for i in (1..order.len()).rev() {
                order.swap(i, rng.below(i as u64 + 1) as usize);
            }
            let mut table = SelfStateTable::new();
            for d in order {
                let _ = deliver(&mut table, d);
            }
            assert_eq!(state(&table), state(&reference), "case {case}");
        }
        // Delivering everything again changes nothing (idempotent).
        let before = state(&reference);
        for d in &history {
            let merged = deliver(&mut reference, d);
            assert!(merged.applied.is_empty(), "case {case}: {merged:?}");
        }
        assert_eq!(state(&reference), before, "case {case}");
    }
}

/// §10, §4.3: two self rooms' operations merged in either order agree.
#[test]
fn two_rooms_ops_merged_in_either_order_agree() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for case in 0..500 {
        let first = history(&mut rng);
        let second = history(&mut rng);
        let mut a = SelfStateTable::new();
        let mut b = SelfStateTable::new();
        for d in first.iter().chain(&second) {
            let _ = deliver(&mut a, d);
        }
        for d in second.iter().chain(&first) {
            let _ = deliver(&mut b, d);
        }
        assert_eq!(state(&a), state(&b), "case {case}");
    }
}

/// §10, §5.2: a `false` with a newer version beats a `true` in a
/// snapshot, whichever arrives first; so does "absent" over a name.
#[test]
fn a_newer_tombstone_beats_an_older_true_from_a_snapshot() {
    let user = USERS[0];
    let old = snapshot(vec![
        entry(v(10, 1), block(user, true)),
        entry(v(10, 1), contact(user, Some("Al"))),
    ]);
    let new = (v(20, 2), vec![block(user, false), contact(user, None)]);

    let mut first_old = SelfStateTable::new();
    let _ = first_old.apply_snapshot(&old);
    let merged = first_old.apply_ops(new.0, &new.1);
    assert_eq!(merged.applied.len(), 2);

    let mut first_new = SelfStateTable::new();
    let _ = first_new.apply_ops(new.0, &new.1);
    let merged = first_new.apply_snapshot(&old);
    assert_eq!((merged.applied.len(), merged.stale), (0, 2));

    assert_eq!(state(&first_old), state(&first_new));
    let blocked = first_new.get(&Key::of(&block(user, true))).unwrap();
    assert_eq!(blocked.entry, block(user, false));
    assert!(is_tombstone(blocked));
}

/// §5.2: last writer wins by version, the MessageId breaking a tie in
/// `accepted_at`; an older write loses whatever its value.
#[test]
fn last_writer_wins_by_version() {
    let user = USERS[1];
    let key = Key::of(&contact(user, None));
    let mut table = SelfStateTable::new();
    let _ = table.apply_ops(v(5, 9), &[contact(user, Some("Bo"))]);
    let _ = table.apply_ops(v(5, 3), &[contact(user, Some("Cy"))]);
    assert_eq!(table.get(&key).unwrap().entry, contact(user, Some("Bo")));
    let _ = table.apply_ops(v(4, 255), &[contact(user, None)]);
    assert_eq!(table.get(&key).unwrap().entry, contact(user, Some("Bo")));
    let _ = table.apply_ops(v(6, 0), &[contact(user, Some("Cy"))]);
    assert_eq!(table.get(&key).unwrap().entry, contact(user, Some("Cy")));
}

/// Of several ops for one key in one message, the last is what the
/// sender kept, and a snapshot of it agrees (decision mimid-1wgh.242).
#[test]
fn the_last_op_for_a_key_in_a_message_wins() {
    let user = USERS[0];
    let ops = [block(user, true), block(user, false)];
    let mut table = SelfStateTable::new();
    let merged = table.apply_ops(v(1, 1), &ops);
    assert_eq!(merged.applied, vec![entry(v(1, 1), block(user, false))]);
    let mut other = SelfStateTable::new();
    let _ = other.apply_snapshot(&snapshot(vec![entry(v(1, 1), block(user, false))]));
    assert_eq!(state(&table), state(&other));
}

/// User URIs are compared normalized (§5.2), so one block covers both
/// spellings.
#[test]
fn user_uris_are_compared_normalized() {
    let mut table = SelfStateTable::new();
    let _ = table.apply_ops(v(1, 1), &[block(USERS[1], true)]);
    let _ = table.apply_ops(v(2, 1), &[block(USERS[2], false)]);
    assert_eq!(table.len(), 1);
    assert_eq!(
        table.get(&Key::of(&block(USERS[1], true))).unwrap().entry,
        block(USERS[2], false)
    );
    // Room URIs too, as rooms are looked up (decision mimid-1wgh.52).
    let _ = table.apply_ops(v(3, 1), &[read("mimi://a.example/r/one", 1, 1, 1)]);
    let _ = table.apply_ops(v(4, 1), &[read("mimi://A.EXAMPLE/r/one", 2, 1, 1)]);
    assert_eq!(table.len(), 2);
}

/// §10, §5.2: a read register never moves backwards, whatever order and
/// versions its ops come in; on the same message the earliest read time
/// is kept.
#[test]
fn a_read_register_never_moves_backwards() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let key = Key::of(&read(ROOMS[0], 0, 0, 0));
    let position = |table: &SelfStateTable| match table.get(&key).map(|e| &e.entry) {
        Some(Op::Read(r)) => Some((r.accepted_at, r.message_id)),
        _ => None,
    };
    for _ in 0..200 {
        let mut table = SelfStateTable::new();
        let mut furthest = None;
        for step in 0..30u64 {
            let op = read(ROOMS[0], rng.below(50), rng.below(4) as u8, rng.below(1000));
            let Op::Read(r) = &op else { unreachable!() };
            let candidate = Some((r.accepted_at, r.message_id));
            furthest = furthest.max(candidate);
            // Newer op versions with any position, older ones too.
            let _ = table.apply_ops(
                Version {
                    accepted_at: step * 7 % 13,
                    message_id: rng.id(),
                },
                &[op],
            );
            assert_eq!(position(&table), furthest);
        }
    }
    let mut table = SelfStateTable::new();
    let _ = table.apply_ops(v(1, 1), &[read(ROOMS[0], 9, 9, 500)]);
    let _ = table.apply_ops(v(2, 2), &[read(ROOMS[0], 9, 9, 400)]);
    let _ = table.apply_ops(v(3, 3), &[read(ROOMS[0], 9, 9, 450)]);
    assert_eq!(table.get(&key).unwrap().entry, read(ROOMS[0], 9, 9, 400));
}

/// §5.5, §10: an entry of a kind this version does not know is kept
/// through merges with snapshots that lack it, and goes out again byte
/// for byte.
#[test]
fn unknown_entries_survive_a_merge() {
    let op = unknown(7, 4);
    let raw = match &op {
        Op::Unknown(u) => u.as_bytes().to_vec(),
        _ => unreachable!(),
    };
    let mut table = SelfStateTable::new();
    let _ = table.apply_ops(v(1, 1), &[op.clone(), block(USERS[0], true)]);
    // An older device's snapshot, newer in version, without the entry.
    let _ = table.apply_snapshot(&snapshot(vec![entry(v(9, 9), block(USERS[0], false))]));
    let key = Key::of(&op);
    assert_eq!(key.kind(), 7);
    assert_eq!(table.get(&key).unwrap().entry, op);
    // Sent again in this device's snapshot, unchanged.
    let entries: Vec<VersionedEntry> = table.entries().map(|(_, e)| e.clone()).collect();
    let encoded = SelfState::Snapshot(snapshot(entries)).encode().unwrap();
    let Ok(SelfState::Snapshot(back)) = SelfState::decode(&encoded) else {
        panic!("decodes");
    };
    let unknowns: Vec<&[u8]> = back
        .entries
        .iter()
        .filter_map(|e| match &e.entry {
            Op::Unknown(u) => Some(u.as_bytes()),
            _ => None,
        })
        .collect();
    assert_eq!(unknowns, vec![raw.as_slice()]);
}

fn user(n: usize) -> String {
    format!("mimi://a.example/u/{n}")
}

/// A table at the cap, every entry an unblock tombstone; user `n`'s at
/// version `(1000 + n, n)`.
fn full_of_tombstones() -> SelfStateTable {
    let entries = (0..MAX_SELF_STATE_ENTRIES)
        .map(|n| entry(v(1000 + n as u64, (n % 256) as u8), block(&user(n), false)));
    SelfStateTable::from_stored(entries, None).unwrap()
}

/// Decision mimid-1wgh.239, the regression of bead mimid-7n7n.23.4: a
/// tombstone evicted past the cap, then an older `true` for its key from
/// a snapshot. Without the watermark it would block the user again.
#[test]
fn an_older_true_after_its_tombstone_was_evicted_is_ignored() {
    let mut table = full_of_tombstones();
    // One more key: the oldest tombstone, user 0's, goes.
    let merged = table.apply_ops(
        v(500_000, 1),
        &[block(&user(MAX_SELF_STATE_ENTRIES), false)],
    );
    assert_eq!((merged.applied.len(), merged.evicted), (1, 1));
    assert_eq!(table.len(), MAX_SELF_STATE_ENTRIES);
    let evicted = Key::of(&block(&user(0), true));
    assert!(table.get(&evicted).is_none());
    assert_eq!(table.watermark(), Some(v(1000, 0)));

    // An old laptop's snapshot still holds user 0 blocked, from before
    // the unblock.
    let merged = table.apply_snapshot(&snapshot(vec![entry(v(999, 7), block(&user(0), true))]));
    assert_eq!((merged.applied.len(), merged.below_watermark), (0, 1));
    assert!(table.get(&evicted).is_none());
    // At the watermark itself: ignored too.
    let merged = table.apply_snapshot(&snapshot(vec![entry(v(1000, 0), block(&user(0), true))]));
    assert_eq!(merged.below_watermark, 1);

    // A block made after the watermark applies (evicting the next oldest).
    let merged = table.apply_ops(v(600_000, 1), &[block(&user(0), true)]);
    assert_eq!(merged.applied.len(), 1);
    assert_eq!(table.get(&evicted).unwrap().entry, block(&user(0), true));
    assert_eq!(table.watermark(), Some(v(1001, 1)));
}

/// The watermark guards only keys that hold tombstones: a read mark for a
/// room with no entry applies at any version (decision mimid-1wgh.242).
#[test]
fn the_watermark_does_not_drop_read_marks() {
    let mut table = SelfStateTable::from_stored([], Some(v(100, 0))).unwrap();
    let merged = table.apply_ops(v(5, 5), &[read(ROOMS[0], 1, 1, 1), block(USERS[0], true)]);
    assert_eq!((merged.applied.len(), merged.below_watermark), (1, 1));
}

/// A new tombstone older than every kept one, at the cap, is itself the
/// one evicted: it raises the watermark and takes no slot.
#[test]
fn an_incoming_tombstone_older_than_all_is_the_one_evicted() {
    let mut table = full_of_tombstones();
    let merged = table.apply_ops(v(5, 5), &[contact(USERS[0], None)]);
    assert_eq!((merged.applied.len(), merged.evicted), (1, 1));
    assert!(table.get(&Key::of(&contact(USERS[0], None))).is_none());
    assert_eq!(table.watermark(), Some(v(5, 5)));
}

/// At the cap with no tombstone, a new key is refused and the state kept
/// (decision mimid-1wgh.242); a change to a kept key still applies.
#[test]
fn a_full_table_of_live_entries_refuses_new_keys() {
    let entries =
        (0..MAX_SELF_STATE_ENTRIES).map(|n| entry(v(1000 + n as u64, 0), block(&user(n), true)));
    let mut table = SelfStateTable::from_stored(entries, None).unwrap();
    let merged = table.apply_ops(v(1_000_000, 1), &[block(USERS[0], true)]);
    assert_eq!(merged.refused_full, 1);
    assert_eq!(table.len(), MAX_SELF_STATE_ENTRIES);
    // An unblock as a new key has nothing to displace: it is evicted at
    // once, its effect reported.
    let merged = table.apply_ops(v(1_000_001, 1), &[block(USERS[1], false)]);
    assert_eq!((merged.applied.len(), merged.evicted), (1, 1));
    let merged = table.apply_ops(v(1_000_002, 1), &[block(&user(3), false)]);
    assert_eq!(merged.applied.len(), 1);
    assert!(is_tombstone(
        table.get(&Key::of(&block(&user(3), true))).unwrap()
    ));
}

/// More stored entries than the cap, or two under one key, are refused.
#[test]
fn stored_entries_past_the_cap_or_repeated_are_refused() {
    let entries = (0..=MAX_SELF_STATE_ENTRIES).map(|n| entry(v(1, 0), block(&user(n), true)));
    assert!(matches!(
        SelfStateTable::from_stored(entries, None),
        Err(TableError::TooManyEntries { .. })
    ));
    let twice = [
        entry(v(1, 0), block(USERS[1], true)),
        entry(v(2, 0), block(USERS[2], true)),
    ];
    assert_eq!(
        SelfStateTable::from_stored(twice, None),
        Err(TableError::DuplicateKey)
    );
}

/// §5.4: on a rejoin, entries older than `messageRetention` plus 7 days
/// go, newer ones stay, and the watermark is cleared so the next snapshot
/// is taken whole; without `messageRetention` nothing goes (§11 item 7).
#[test]
fn a_rejoin_discards_entries_past_the_horizon() {
    let day = 24 * 60 * 60 * 1000;
    let retention_s = 30 * 24 * 60 * 60;
    let now = 1_000 * day;
    let horizon = tombstone_horizon_ms(Some(retention_s)).unwrap();
    assert_eq!(horizon, 37 * day);
    let cutoff = now - horizon;
    let stored = [
        entry(v(cutoff - 1, 1), contact(USERS[0], None)),
        entry(v(cutoff, 2), block(USERS[0], true)),
        entry(v(cutoff - day, 3), read(ROOMS[0], 1, 1, 1)),
        entry(v(cutoff - day, 4), unknown(5, 1)),
    ];
    let mut table = SelfStateTable::from_stored(stored.clone(), Some(v(cutoff - 2, 0))).unwrap();

    let mut forever = table.clone();
    assert_eq!(forever.discard_before_horizon(now, None), 0);
    assert_eq!(state(&forever), state(&table));
    // Too early for any horizon: nothing older than time zero.
    assert_eq!(
        table
            .clone()
            .discard_before_horizon(horizon - 1, Some(retention_s)),
        0
    );

    assert_eq!(table.discard_before_horizon(now, Some(retention_s)), 3);
    assert_eq!(table.len(), 1);
    assert!(table.get(&Key::of(&block(USERS[0], true))).is_some());
    assert_eq!(table.watermark(), None);
    assert_eq!(table.changes().0.len(), 3);
    assert!(table.changes().1);

    // The forgotten contact does not come back from the old laptop by
    // this device sending it: it is gone from what a snapshot would carry.
    assert!(table.entries().all(|(_, e)| e.accepted_at >= cutoff));
}

/// The table records which keys changed, for the database to write, and
/// forgets them once written.
#[test]
fn changes_are_recorded_until_written() {
    let mut table = SelfStateTable::new();
    let _ = table.apply_ops(v(1, 1), &[block(USERS[0], true), read(ROOMS[0], 1, 1, 1)]);
    assert_eq!(
        table.changes(),
        (
            &[
                Key::of(&block(USERS[0], true)),
                Key::of(&read(ROOMS[0], 1, 1, 1))
            ]
            .into_iter()
            .collect(),
            false
        )
    );
    table.written();
    let _ = table.apply_ops(v(0, 1), &[block(USERS[0], false)]);
    assert!(table.changes().0.is_empty(), "a stale op changes nothing");
}

/// Two entries for one key with one version and different values, which
/// only a faulty device can send, still end the same in either order: the
/// register keeps the maximum of a total order (decision mimid-1wgh.242).
#[test]
fn one_version_with_two_values_converges() {
    let pairs = [
        (block(USERS[0], true), block(USERS[0], false)),
        (contact(USERS[0], Some("Al")), contact(USERS[0], None)),
        (contact(USERS[0], Some("Al")), contact(USERS[0], Some("Bo"))),
    ];
    for (a, b) in pairs {
        let a = snapshot(vec![entry(v(7, 7), a)]);
        let b = snapshot(vec![entry(v(7, 7), b)]);
        let mut a_then_b = SelfStateTable::new();
        let _ = a_then_b.apply_snapshot(&a);
        let _ = a_then_b.apply_snapshot(&b);
        let mut b_then_a = SelfStateTable::new();
        let _ = b_then_a.apply_snapshot(&b);
        let _ = b_then_a.apply_snapshot(&a);
        assert_eq!(state(&a_then_b), state(&b_then_a), "{a:?} {b:?}");
    }
}
