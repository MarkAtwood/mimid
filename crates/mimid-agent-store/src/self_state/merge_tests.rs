//! The merge rules of docs/design/self-room.md §5 and its §10 property
//! tests. The generator is a fixed-seed xorshift, so a failure repeats.

use mimi_content::MessageId;

use super::*;
use crate::self_state::codec::{Base, Block, Contact, Read, SelfState, UnknownOp};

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
        base: None,
    })
}

/// `op`, a block or contact, with `base`.
fn based(mut op: Op, base: Option<Base>) -> Op {
    match &mut op {
        Op::Block(b) => b.base = base,
        Op::Contact(c) => c.base = base,
        _ => unreachable!("only blocks and contacts carry a base"),
    }
    op
}

fn contact(user: &str, name: Option<&str>) -> Op {
    Op::Contact(Contact {
        user: user.to_owned(),
        present: name.is_some(),
        name: name.map(str::to_owned),
        base: None,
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

/// A base an op may carry: absent (an older device's), `null`, or one
/// of few versions, so that equal and crossing ones occur (decision
/// mimid-1wgh.350).
fn random_base(rng: &mut Rng) -> Option<Base> {
    match rng.below(4) {
        0 => None,
        1 => Some(Base::NoEntry),
        _ => Some(Base::Held(v(rng.below(8), rng.below(3) as u8))),
    }
}

fn random_op(rng: &mut Rng) -> Op {
    let user = USERS[rng.below(3) as usize];
    let room = ROOMS[rng.below(2) as usize];
    match rng.below(6) {
        0 => based(block(user, rng.below(2) == 0), random_base(rng)),
        1 => based(contact(user, None), random_base(rng)),
        2 => based(
            contact(user, Some(["Al", "Bo", "Cy"][rng.below(3) as usize])),
            random_base(rng),
        ),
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

// Decision mimid-1wgh.350: each op carries the version it was made
// against; a block wins over every unblock concurrent with it, and a
// rename that did not see the name it replaces is reported.

const X: &str = "mimi://b.example/u/x";

fn held(version: Version) -> Option<Base> {
    Some(Base::Held(version))
}

fn ops(version: Version, op: Op) -> Delivery {
    Delivery::Ops(version, vec![op])
}

/// The snapshot a device sends after merging `seen`, in that order, as
/// one message.
fn snapshot_after(seen: &[&Delivery]) -> Delivery {
    let mut sender = SelfStateTable::new();
    for d in seen {
        let _ = deliver(&mut sender, d);
    }
    Delivery::Snapshot(snapshot(sender.entries().map(|(_, e)| e.clone()).collect()))
}

/// Calls `visit` with every permutation of `items`.
fn permute(items: &mut [usize], k: usize, visit: &mut impl FnMut(&[usize])) {
    if k == items.len() {
        visit(items);
        return;
    }
    for i in k..items.len() {
        items.swap(k, i);
        permute(items, k + 1, visit);
        items.swap(k, i);
    }
}

/// Merges `deliveries` in every order there is, checks that each ends in
/// the same table, and returns that table.
fn every_order_agrees(deliveries: &[Delivery]) -> SelfStateTable {
    let mut reference: Option<SelfStateTable> = None;
    let mut order: Vec<usize> = (0..deliveries.len()).collect();
    let mut orders = 0usize;
    permute(&mut order, 0, &mut |order| {
        let mut table = SelfStateTable::new();
        for &i in order {
            let _ = deliver(&mut table, &deliveries[i]);
        }
        match &reference {
            None => reference = Some(table),
            Some(r) => assert_eq!(state(&table), state(r), "order {order:?}"),
        }
        orders += 1;
    });
    assert_eq!(orders, (1..=deliveries.len()).product::<usize>());
    reference.expect("at least one order")
}

/// Whether `table` holds `user` blocked.
fn blocked(table: &SelfStateTable, user: &str) -> bool {
    match table.get(&Key::of(&block(user, true))).map(|e| &e.entry) {
        Some(Op::Block(b)) => b.blocked,
        _ => false,
    }
}

/// The decision's case. A block from 07:00 both devices saw; the phone
/// goes offline and at 09:30 unblocks, against 07:00, queued; the laptop
/// unblocks at 09:45 and blocks again at 10:00; the phone comes back at
/// 11:00 and the hub stamps its unblock then. The phone's unblock saw
/// neither of the laptop's changes, so the 10:00 block wins. Snapshots
/// of the laptop's table before the phone's op, and of a third device's
/// after it, arrive in every order too.
#[test]
fn an_offline_unblock_arriving_last_loses_to_a_later_block() {
    let b0700 = ops(v(700, 1), based(block(X, true), Some(Base::NoEntry)));
    let u0945 = ops(v(945, 2), based(block(X, false), held(v(700, 1))));
    let b1000 = ops(v(1000, 3), based(block(X, true), held(v(945, 2))));
    let u1100 = ops(v(1100, 4), based(block(X, false), held(v(700, 1))));
    let laptop = snapshot_after(&[&b0700, &u0945, &b1000]);
    let third = snapshot_after(&[&b0700, &u0945, &b1000, &u1100]);
    let table = every_order_agrees(&[b0700, u0945, b1000, u1100, laptop, third]);
    assert!(blocked(&table, X), "the 10:00 block holds");
    // The register's version is the newest op's, the base a new op here
    // is made against; the block that decides is kept beside it.
    assert_eq!(
        table.get(&Key::of(&block(X, true))),
        Some(&entry(v(1100, 4), based(block(X, true), held(v(1000, 3)))))
    );

    // Under last-writer-wins, which an op without a base still gets,
    // the phone's unblock would have won.
    let mut lww = SelfStateTable::new();
    for (at, value) in [(700, true), (945, false), (1000, true), (1100, false)] {
        let _ = lww.apply_ops(v(at, 0), &[block(X, value)]);
    }
    assert!(!blocked(&lww, X));

    // Once a device that saw it all unblocks, against 11:00, it is lifted.
    let mut after = table.clone();
    let merged = after.apply_ops(v(1200, 5), &[based(block(X, false), held(v(1100, 4)))]);
    assert_eq!(merged.applied.len(), 1);
    assert!(!blocked(&after, X));
}

/// The mirror: a block made without seeing an unblock wins over it,
/// whichever of the two the hub stamps first.
#[test]
fn a_concurrent_block_wins_over_an_unblock_either_way() {
    let u0600 = ops(v(600, 1), based(block(X, false), Some(Base::NoEntry)));
    let b0700 = ops(v(700, 2), based(block(X, true), held(v(600, 1))));
    // The laptop lifts its own block.
    let u0800 = ops(v(800, 3), based(block(X, false), held(v(700, 2))));
    // The phone, which saw only 06:00, blocks: stamped after the
    // laptop's unblock, or before it.
    for phone in [v(900, 4), v(750, 4)] {
        let b_phone = ops(phone, based(block(X, true), held(v(600, 1))));
        let snap = snapshot_after(&[&u0600, &b0700, &u0800]);
        let table =
            every_order_agrees(&[u0600.clone(), b0700.clone(), u0800.clone(), b_phone, snap]);
        assert!(blocked(&table, X), "phone's block at {phone:?}");
    }
    // The same unblock made after seeing the phone's block lifts it.
    let b_phone = ops(v(750, 4), based(block(X, true), held(v(600, 1))));
    let u_seen = ops(v(800, 3), based(block(X, false), held(v(750, 4))));
    let table = every_order_agrees(&[u0600, b0700, b_phone, u_seen]);
    assert!(!blocked(&table, X));
}

/// A rename made without seeing the name it replaces wins as last
/// writer, in every order, and is reported once when merged in hub
/// order; a rename made against the current version, an op without a
/// base and a snapshot entry are not reported.
#[test]
fn a_concurrent_rename_wins_and_is_reported() {
    let c0700 = ops(
        v(700, 1),
        based(contact(X, Some("Bob")), Some(Base::NoEntry)),
    );
    let c0800 = ops(v(800, 2), based(contact(X, Some("Bobby")), held(v(700, 1))));
    let c0900 = ops(
        v(900, 3),
        based(contact(X, Some("Robert")), held(v(700, 1))),
    );
    let snap = snapshot_after(&[&c0700, &c0800]);
    let table = every_order_agrees(&[c0700.clone(), c0800.clone(), c0900.clone(), snap]);
    // Kept without its base: a contact's base matters only to the merge
    // of its own op.
    assert_eq!(
        table.get(&Key::of(&contact(X, None))),
        Some(&entry(v(900, 3), contact(X, Some("Robert"))))
    );

    let mut hub_order = SelfStateTable::new();
    for d in [&c0700, &c0800] {
        let merged = deliver(&mut hub_order, d);
        assert!(merged.replaced_concurrently.is_empty());
    }
    let merged = deliver(&mut hub_order, &c0900);
    assert_eq!(
        merged.replaced_concurrently,
        [ReplacedConcurrently {
            replaced: entry(v(800, 2), contact(X, Some("Bobby"))),
            by: entry(v(900, 3), contact(X, Some("Robert"))),
        }]
    );
    // Again: stale, nothing reported.
    let merged = deliver(&mut hub_order, &c0900);
    assert!(merged.replaced_concurrently.is_empty() && merged.applied.is_empty());
    // Made against the current version: a plain rename.
    let sequential = ops(v(1000, 4), based(contact(X, Some("Rob")), held(v(900, 3))));
    assert!(
        deliver(&mut hub_order, &sequential)
            .replaced_concurrently
            .is_empty()
    );
    // From an older device, no base: as last-writer-wins, unreported.
    let legacy = ops(v(1100, 5), contact(X, Some("Bert")));
    assert!(
        deliver(&mut hub_order, &legacy)
            .replaced_concurrently
            .is_empty()
    );
    // A snapshot entry carries no op's base: unreported.
    let mut from_snapshot = SelfStateTable::new();
    let _ = deliver(&mut from_snapshot, &c0800);
    let late = Delivery::Snapshot(snapshot(vec![entry(v(900, 3), contact(X, Some("Robert")))]));
    let merged = deliver(&mut from_snapshot, &late);
    assert_eq!(merged.applied.len(), 1);
    assert!(merged.replaced_concurrently.is_empty());
}

/// Ops each made against the version current when it was made, applied
/// in hub order, end as last-writer-wins by version would: the last op of
/// each key wins, and none is reported. So do the same ops without a
/// base, from older devices.
#[test]
fn sequential_and_baseless_ops_are_last_writer_wins() {
    let mut rng = Rng(0x5eed_0f5e_9000_0001);
    for case in 0..500 {
        let mut sequential = SelfStateTable::new();
        let mut baseless = SelfStateTable::new();
        let mut last: BTreeMap<Key, Op> = BTreeMap::new();
        let mut deliveries = Vec::new();
        for step in 0..1 + rng.below(10) {
            let user = USERS[rng.below(3) as usize];
            let op = match rng.below(3) {
                0 => block(user, rng.below(2) == 0),
                1 => contact(user, None),
                _ => contact(user, Some(["Al", "Bo"][rng.below(2) as usize])),
            };
            let key = Key::of(&op);
            let base = Some(match sequential.get(&key) {
                Some(e) => Base::Held(e.version()),
                None => Base::NoEntry,
            });
            let version = v(10 * step, rng.below(4) as u8);
            let made = based(op.clone(), base);
            let merged = sequential.apply_ops(version, std::slice::from_ref(&made));
            assert!(merged.replaced_concurrently.is_empty(), "case {case}");
            let _ = baseless.apply_ops(version, std::slice::from_ref(&op));
            deliveries.push(Delivery::Ops(version, vec![made]));
            last.insert(key, op);
        }
        let value = |op: &Op| match op {
            Op::Block(b) => (Some(b.blocked), None),
            Op::Contact(c) => (None, Some((c.present, c.name.clone()))),
            _ => unreachable!(),
        };
        for (key, op) in &last {
            assert_eq!(
                value(&sequential.get(key).unwrap().entry),
                value(op),
                "case {case}"
            );
            assert_eq!(
                value(&baseless.get(key).unwrap().entry),
                value(op),
                "case {case}"
            );
        }
        // And in the reverse order.
        let mut reversed = SelfStateTable::new();
        for d in deliveries.iter().rev() {
            let _ = deliver(&mut reversed, d);
        }
        assert_eq!(state(&reversed), state(&sequential), "case {case}");
    }
}

/// Ops without a base keep today's behaviour beside ones with: a
/// baseless unblock covers every block before it, and a baseless block
/// is a block.
#[test]
fn an_op_without_a_base_is_made_against_everything_before_it() {
    let b1000 = ops(v(1000, 3), based(block(X, true), held(v(945, 2))));
    let legacy_unblock = ops(v(1100, 4), block(X, false));
    let table = every_order_agrees(&[b1000.clone(), legacy_unblock]);
    assert!(!blocked(&table, X));
    let based_unblock = ops(v(1100, 4), based(block(X, false), held(v(945, 2))));
    let legacy_block = ops(v(1200, 5), block(X, true));
    let table = every_order_agrees(&[b1000, based_unblock, legacy_block]);
    assert!(blocked(&table, X));
}

/// The rule over the set, written out directly: blocked if and only if
/// some block is newer than every unblock's base (an absent base being
/// the unblock's own version, `null` none). Random block histories,
/// merged in random orders with snapshots of random subsets among them,
/// agree with it and with one another.
#[test]
fn the_block_register_is_the_rule_over_the_set() {
    let mut rng = Rng(0x0bad_cafe_1234_5678);
    for case in 0..3000 {
        let mut made: Vec<(Version, Op)> = Vec::new();
        for _ in 0..1 + rng.below(6) {
            let version = Version {
                accepted_at: rng.below(10),
                message_id: rng.id(),
            };
            let base = match rng.below(4) {
                0 => None,
                1 => Some(Base::NoEntry),
                _ => held(v(rng.below(10), rng.below(3) as u8)),
            };
            made.push((version, based(block(X, rng.below(2) == 0), base)));
        }
        let cover = |version: &Version, op: &Op| match op {
            Op::Block(b) if !b.blocked => match b.base {
                None => Some(*version),
                Some(Base::NoEntry) => None,
                Some(Base::Held(base)) => Some(base.min(*version)),
            },
            _ => None,
        };
        let oracle = made.iter().any(|(kv, k)| {
            matches!(k, Op::Block(b) if b.blocked)
                && made.iter().all(|(uv, u)| cover(uv, u) < Some(*kv))
        });
        let mut deliveries: Vec<Delivery> = made
            .iter()
            .map(|(version, op)| Delivery::Ops(*version, vec![op.clone()]))
            .collect();
        for _ in 0..rng.below(3) {
            let seen: Vec<&Delivery> = deliveries.iter().filter(|_| rng.below(2) == 0).collect();
            if !seen.is_empty() {
                let snap = snapshot_after(&seen);
                deliveries.push(snap);
            }
        }
        let top = made.iter().map(|(version, _)| *version).max();
        let mut reference: Option<SelfStateTable> = None;
        for _ in 0..4 {
            for i in (1..deliveries.len()).rev() {
                deliveries.swap(i, rng.below(i as u64 + 1) as usize);
            }
            let mut table = SelfStateTable::new();
            for d in &deliveries {
                let _ = deliver(&mut table, d);
            }
            assert_eq!(blocked(&table, X), oracle, "case {case}: {made:?}");
            assert_eq!(
                table
                    .get(&Key::of(&block(X, true)))
                    .map(VersionedEntry::version),
                top,
                "case {case}"
            );
            match &reference {
                None => reference = Some(table),
                Some(r) => assert_eq!(state(&table), state(r), "case {case}"),
            }
        }
    }
}

/// A snapshot entry of a block register whose deciding block is older
/// than its version goes through the codec unchanged, and a device that
/// takes it decides as the sender does, then and after.
#[test]
fn a_block_register_survives_a_snapshot_round_trip() {
    let b1000 = ops(v(1000, 3), based(block(X, true), held(v(945, 2))));
    let u1100 = ops(v(1100, 4), based(block(X, false), held(v(700, 1))));
    let Delivery::Snapshot(sent) = snapshot_after(&[&b1000, &u1100]) else {
        unreachable!()
    };
    let encoded = SelfState::Snapshot(sent.clone()).encode().unwrap();
    let Ok(SelfState::Snapshot(back)) = SelfState::decode(&encoded) else {
        panic!("decodes");
    };
    assert_eq!(back, sent);
    let mut receiver = SelfStateTable::new();
    let _ = receiver.apply_snapshot(&back);
    let mut sender = SelfStateTable::new();
    let _ = deliver(&mut sender, &b1000);
    let _ = deliver(&mut sender, &u1100);
    assert!(blocked(&receiver, X));
    assert_eq!(state(&receiver), state(&sender));
    // An unblock made against 10:00 lifts it on both.
    let lift = [based(block(X, false), held(v(1000, 3)))];
    let _ = sender.apply_ops(v(1200, 5), &lift);
    let _ = receiver.apply_ops(v(1200, 5), &lift);
    assert!(!blocked(&sender, X));
    assert_eq!(state(&receiver), state(&sender));
}
