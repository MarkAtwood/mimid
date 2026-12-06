//! A sender's snapshot messages judged together (docs/design/self-room.md
//! §4.5; bead mimid-7n7n.23.17; decisions mimid-1wgh.253 B and
//! mimid-1wgh.257). INVENTED, NOT FROM SPEC.
//!
//! A snapshot too large for one message goes in several (§6.2). Whether
//! another device's snapshot cancels this device's due one is decided on
//! the union of the messages of the sender's series, not on one message.
//!
//! - **A series** is one sending leaf's snapshot messages in one self
//!   room, in the order processed, since the last Commit in a self room.
//!   The leaf is the sender's signature key (`ReceivedMessage::sender_key`).
//!   A sender writes a table's entries in key order, so a message whose
//!   first key is not after the last key of the series so far starts a
//!   new series from that sender, and the earlier one is dropped
//!   unfinished. A Commit drops every series: the leaf it adds cannot read
//!   what came before it.
//! - **Its end** is not on the wire. Only a sender holding an eviction
//!   watermark marks its last message (decision mimid-1wgh.241), and no
//!   message says how many follow. So the series is judged after each of
//!   its messages, on what it has carried so far: it cancels once that
//!   union holds every entry of this device's table, as held here (its
//!   version, and for a block register the base that decides it;
//!   decision mimid-1wgh.350), and a watermark at least this device's. Every message of a
//!   series came after the last Commit, so the new leaf has had each one;
//!   the messages still to come could only add entries this device does
//!   not hold, which its own snapshot would not carry either.
//! - **An incomplete series** (the sender left or stopped, a message was
//!   lost, a newer series from the same sender started) cancels nothing
//!   unless what did come already held everything this device holds.
//!
//! # Limitations
//!
//! - Kept in memory only. A restart mid-series forgets the messages
//!   processed before it: the rest is judged as a series of its own and
//!   cancels only if it alone holds this device's table, else this
//!   device sends its snapshot when due.
//! - A series larger than [`MAX_SELF_STATE_ENTRIES`] keys, which no
//!   sender's table can be, is dropped and cancels nothing.

use std::collections::BTreeMap;

use crate::self_state::codec::{Op, Version, VersionedEntry};
use crate::self_state::merge::{Key, MAX_SELF_STATE_ENTRIES, SelfStateTable};

/// The snapshot series in progress, by self room and sending leaf.
#[derive(Debug, Default)]
pub(crate) struct SnapshotSeries {
    series: BTreeMap<(String, Vec<u8>), Series>,
}

/// What one sender's series has carried so far.
#[derive(Debug)]
struct Series {
    /// The greatest key in it; the next message starts after it.
    last: Key,
    /// Each entry it carried, by key, as it carried it.
    entries: BTreeMap<Key, VersionedEntry>,
    /// The watermark it carried, if any.
    watermark: Option<Version>,
}

impl SnapshotSeries {
    /// A Commit came in a self room: no series before it counts.
    pub(crate) fn clear(&mut self) {
        self.series.clear();
    }

    /// Adds one snapshot message from leaf `sender` in self room `room`:
    /// `entries` as received, of which those `kept` are merged here (the
    /// rest, read entries while reads are not shared, are not), and its
    /// `watermark`. Then returns whether the sender's series so far holds
    /// `table`, which has merged this message: every entry as held here,
    /// and a watermark at least `table`'s. A series
    /// that does is ended, so the next message from that sender starts
    /// another.
    pub(crate) fn add(
        &mut self,
        room: &str,
        sender: &[u8],
        entries: &[VersionedEntry],
        kept: impl Fn(&Op) -> bool,
        watermark: Option<Version>,
        table: &SelfStateTable,
    ) -> bool {
        let keys: Vec<Key> = entries.iter().map(|e| Key::of(&e.entry)).collect();
        let (Some(first), Some(last)) = (keys.iter().min(), keys.iter().max()) else {
            return false;
        };
        let id = (room.to_owned(), sender.to_vec());
        let continues = self.series.get(&id).is_some_and(|s| *first > s.last);
        if !continues {
            self.series.insert(
                id.clone(),
                Series {
                    last: last.clone(),
                    entries: BTreeMap::new(),
                    watermark: None,
                },
            );
        }
        let Some(series) = self.series.get_mut(&id) else {
            return false;
        };
        series.last = last.clone();
        for (key, entry) in keys.into_iter().zip(entries) {
            if kept(&entry.entry) {
                series.entries.insert(key, entry.clone());
            }
        }
        if watermark.is_some() {
            series.watermark = series.watermark.max(watermark);
        }
        if series.entries.len() > MAX_SELF_STATE_ENTRIES {
            self.series.remove(&id);
            return false;
        }
        let holds = series.watermark >= table.watermark()
            && table
                .entries()
                .all(|(key, held)| series.entries.get(key) == Some(held));
        if holds {
            self.series.remove(&id);
        }
        holds
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::self_state::codec::{Block, Read};
    use mimi_content::MessageId;

    const ROOM: &str = "mimi://a.example/r/self";

    fn entry(n: u32, accepted_at: u64) -> VersionedEntry {
        VersionedEntry {
            accepted_at,
            message_id: MessageId([1; 32]),
            entry: Op::Block(Block {
                user: format!("mimi://a.example/u/{n:05}"),
                blocked: true,
                base: None,
            }),
        }
    }

    fn table(n: u32) -> SelfStateTable {
        SelfStateTable::from_stored((0..n).map(|i| entry(i, 1_000)), None).unwrap()
    }

    /// The table's entries cut into messages of `per` entries, in key
    /// order, as the sender cuts them.
    fn messages(table: &SelfStateTable, per: usize) -> Vec<Vec<VersionedEntry>> {
        let all: Vec<VersionedEntry> = table.entries().map(|(_, e)| e.clone()).collect();
        all.chunks(per).map(<[VersionedEntry]>::to_vec).collect()
    }

    fn add(
        series: &mut SnapshotSeries,
        sender: u8,
        message: &[VersionedEntry],
        table: &SelfStateTable,
    ) -> bool {
        series.add(ROOM, &[sender], message, |_| true, None, table)
    }

    /// The whole series holds the table; no message before its last does.
    #[test]
    fn a_whole_series_holds_the_table_and_no_part_of_it_does() {
        let here = table(10);
        let sent = messages(&here, 3);
        assert_eq!(sent.len(), 4);
        let mut series = SnapshotSeries::default();
        for message in &sent[..3] {
            assert!(!add(&mut series, 1, message, &here));
        }
        assert!(add(&mut series, 1, &sent[3], &here));
    }

    /// The sender stopped, or its last message was lost: what came does
    /// not hold the table, and a series from another sender that brings
    /// the rest does not complete it.
    #[test]
    fn an_incomplete_series_does_not_hold_the_table() {
        let here = table(10);
        let sent = messages(&here, 3);
        let mut series = SnapshotSeries::default();
        for message in &sent[..3] {
            assert!(!add(&mut series, 1, message, &here));
        }
        assert!(!add(&mut series, 2, &sent[3], &here), "another sender's");
        assert!(
            !add(&mut series, 1, &sent[3][..0], &here),
            "an empty message"
        );
    }

    /// A newer series from the same sender drops the unfinished one: its
    /// first message does not join the earlier messages.
    #[test]
    fn a_newer_series_from_the_same_sender_starts_afresh() {
        let here = table(10);
        let sent = messages(&here, 3);
        let mut series = SnapshotSeries::default();
        assert!(!add(&mut series, 1, &sent[0], &here));
        assert!(!add(&mut series, 1, &sent[1], &here));
        // The sender starts over; then, before that series ends, the tail
        // of the first cannot complete it either.
        assert!(!add(&mut series, 1, &sent[0], &here));
        assert!(!add(&mut series, 1, &sent[2], &here), "skips message 1");
        assert!(!add(&mut series, 1, &sent[3], &here));
        // Started again, in order, it holds the table.
        for message in &sent[..3] {
            assert!(!add(&mut series, 1, message, &here));
        }
        assert!(add(&mut series, 1, &sent[3], &here));
    }

    /// A Commit drops every series: what came before it is not something
    /// the new leaf has.
    #[test]
    fn a_commit_drops_the_series_in_progress() {
        let here = table(10);
        let sent = messages(&here, 5);
        let mut series = SnapshotSeries::default();
        assert!(!add(&mut series, 1, &sent[0], &here));
        series.clear();
        assert!(!add(&mut series, 1, &sent[1], &here));
    }

    /// An entry held here at another version than the series carried, or
    /// held here and missing from it, keeps it from holding the table.
    #[test]
    fn a_series_holds_the_table_only_at_the_versions_held_here() {
        let mut here = table(6);
        let sent = messages(&here, 3);
        let _ = here.apply_snapshot(&crate::self_state::codec::Snapshot {
            entries: vec![entry(4, 2_000)],
            watermark: None,
        });
        let mut series = SnapshotSeries::default();
        assert!(!add(&mut series, 1, &sent[0], &here));
        assert!(!add(&mut series, 1, &sent[1], &here), "an older version");

        let here = table(7);
        let mut series = SnapshotSeries::default();
        assert!(!add(&mut series, 1, &sent[0], &here));
        assert!(!add(&mut series, 1, &sent[1], &here), "one held here only");
    }

    /// A watermark held here and not carried by the series keeps it from
    /// holding the table; one carried at least as high does not.
    #[test]
    fn a_series_holds_the_table_only_with_a_watermark_as_high() {
        let w = |accepted_at| Version {
            accepted_at,
            message_id: MessageId([9; 32]),
        };
        let entries: Vec<VersionedEntry> = (0..4).map(|i| entry(i, 9_000)).collect();
        let here = SelfStateTable::from_stored(entries.clone(), Some(w(5_000))).unwrap();
        let mut series = SnapshotSeries::default();
        let add = |series: &mut SnapshotSeries, message: &[VersionedEntry], mark| {
            series.add(ROOM, &[1], message, |_| true, mark, &here)
        };
        assert!(!add(&mut series, &entries[..2], None));
        assert!(!add(&mut series, &entries[2..], None), "no watermark");
        assert!(!add(&mut series, &entries[..2], None));
        assert!(!add(&mut series, &entries[2..], Some(w(4_000))), "lower");
        assert!(!add(&mut series, &entries[..2], None));
        assert!(add(&mut series, &entries[2..], Some(w(5_000))));
    }

    /// Entries not merged here (read entries while reads are not shared)
    /// are not counted as carried, but still mark where the series is.
    #[test]
    fn entries_not_kept_are_not_counted() {
        let read = VersionedEntry {
            accepted_at: 1_000,
            message_id: MessageId([2; 32]),
            entry: Op::Read(Read {
                room: "mimi://a.example/r/x".to_owned(),
                accepted_at: 1,
                message_id: MessageId([3; 32]),
                read_at: 2,
            }),
        };
        let here = SelfStateTable::from_stored([entry(0, 1_000), read.clone()], None).unwrap();
        let sent: Vec<VersionedEntry> = here.entries().map(|(_, e)| e.clone()).collect();
        let mut series = SnapshotSeries::default();
        let no_reads = |op: &Op| !matches!(op, Op::Read(_));
        assert!(!series.add(ROOM, &[1], &sent, no_reads, None, &here));
        let blocks = SelfStateTable::from_stored([entry(0, 1_000)], None).unwrap();
        assert!(series.add(ROOM, &[1], &sent, no_reads, None, &blocks));
    }
}
