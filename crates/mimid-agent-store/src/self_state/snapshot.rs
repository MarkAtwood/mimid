//! Snapshots of the self-state table, two self rooms, and a device that
//! rejoins or is switched back on (docs/design/self-room.md §4.3, §4.5,
//! §5.4; bead mimid-7n7n.23.8). All of it is INVENTED, NOT FROM SPEC.
//!
//! A device that joins the self room by external Commit cannot read what
//! was sent before it joined (RFC 9420; decision mimid-1wgh.19), so
//! another device sends it the whole table as a snapshot (§4.5):
//!
//! - **What starts one.** Each sync round compares the HPKE encryption
//!   keys of the self room's leaves other than this device's
//!   (`Agent::other_leaf_encryption_keys`) with those the round before
//!   saw, kept in [`SnapshotWatch::leaves`] with the records. A key not
//!   seen before is a leaf of the user's that joined, rejoined, or was
//!   replaced by a Commit (decision mimid-1wgh.250). The first time a
//!   device sees a self room, after it made or joined it, it only learns
//!   the keys.
//! - **When.** The device then waits a random delay up to
//!   [`SNAPSHOT_JITTER`] (decision mimid-1wgh.234), kept as a wall-clock
//!   deadline in [`SnapshotWatch::due`], and sends at the first sync round
//!   past it; the runner wakes the sync loop then
//!   ([`crate::runner`]). A snapshot from another device that arrives
//!   after the Commit, in the same round or a later one, cancels it if
//!   it held everything this device holds: merging twice does no harm,
//!   but one is enough (§4.5). A snapshot of several messages is judged
//!   on what its messages carried together (`series`; decision
//!   mimid-1wgh.257). One that did not hold everything, such as the
//!   snapshot of a device that just folded two self rooms, leaves it due
//!   (decision mimid-1wgh.253).
//! - **How.** The table's entries in key order, cut into messages of at
//!   most [`super::codec::MAX_OPS_PER_MESSAGE`] entries and
//!   [`snapshot_budget`] octets, sent into `Agent::self_room` through the
//!   outbox, in order. Only the last carries the eviction watermark
//!   (decision mimid-1wgh.241), and the receiver takes it only after
//!   merging that message's entries ([`super::merge::SelfStateTable::adopt_watermark`]),
//!   as the greater of its own and the sender's: by then it holds every
//!   entry the sender holds, so no live entry at or below the watermark
//!   is dropped for arriving after it (decision mimid-1wgh.242 item 7).
//!
//! Two self rooms (§4.3): a device in more than one keeps the one whose
//! URI is octet-smallest (`Agent::self_room`; decision mimid-1wgh.232),
//! sends a snapshot into it, and leaves each other with
//! `Agent::abandon_self_room` (`SetChatAccepted` false, `Unbind`, its
//! group state deleted). A device that is only in the other room still
//! joins the kept one, since it is an accepted Chat of the account, and
//! then does the same. An entry merged from a room other than the kept
//! one afterwards, such as the echo of an op this device sent there
//! before it joined the kept one, is sent on into the kept one by a
//! snapshot ([`SnapshotWatch::forward`]; decision mimid-1wgh.253).
//!
//! A device that rejoined its self room after a gap past the provider's
//! `messageRetention` (`Event::MessagesLost` for it) discards its entries
//! older than `TOMBSTONE_HORIZON`
//! ([`super::merge::SelfStateTable::discard_before_horizon`]; decision
//! mimid-1wgh.233) and waits for a snapshot: its rejoin is a new leaf to
//! the other devices. A device that dropped self-state messages while
//! `[self_room] enabled` was false (decision mimid-1wgh.245) sends an
//! empty Commit into the self room when it is on again (`Agent::rekey`),
//! which replaces its leaf, so the other devices send it a snapshot
//! (decision mimid-1wgh.250). Either waits ([`SnapshotWatch::awaiting`])
//! and sends no snapshot of its own until another device's arrives, so
//! that its partial table does not stand in for theirs.
//!
//! No snapshot is sent while a leaf of the self room lacks this device's
//! did:webvh SCID (decision mimid-1wgh.249 A; [`super::own_leaves`]): a
//! due one stays due, without waking the sync loop, and goes at the first
//! sync round after the leaf has left.
//!
//! # Limitations
//!
//! - If no other device is online, the new device has nothing until one
//!   comes (§4.5, §11 item 8).
//! - Any Commit of another device that replaces its leaf, not only a join,
//!   starts a snapshot: one more snapshot of the table, which changes
//!   nothing (decision mimid-1wgh.250).
//! - A device that has a snapshot due and is stopped sends it when it
//!   runs again, unless another device's came meanwhile.
//! - A snapshot whose last message is lost (its sender stopped between
//!   them) leaves the receiver with the entries but not the watermark;
//!   the next snapshot brings it.
//! - The series of snapshot messages that may cancel a due snapshot is
//!   kept in memory: after a restart in the middle of one, the rest of it
//!   cancels only if it alone holds this device's table (`series`).
//! - The snapshot of two self rooms is sent at every sync round until the
//!   losing room can be left, which waits while the agent's outbox holds
//!   something for it.

pub(crate) mod series;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::time::Duration;

use mimid_agent_core::self_room::SELF_STATE_PAD_BUCKET;
use mimid_agent_core::{Agent, AgentError, with_causes};
use serde::{Deserialize, Serialize};

use super::codec::{MAX_OPS_PER_MESSAGE, SelfState, Snapshot, VersionedEntry};
use super::merge::SelfStateTable;
use crate::store::Store;
use crate::sync::{SyncReport, now_ms};

/// The longest a device waits before it sends a snapshot to a new leaf
/// (§4.5; INVENTED, decision mimid-1wgh.234).
pub const SNAPSHOT_JITTER: Duration = Duration::from_secs(30);

/// The most octets of encoded `SelfState` in one snapshot message
/// (INVENTED, NOT FROM SPEC; decision mimid-1wgh.250): a quarter of
/// [`super::codec::MAX_SELF_STATE_MESSAGE_BYTES`], so that a message is far below what
/// a receiver decodes and the live stream carries.
pub const SNAPSHOT_MESSAGE_BYTES: usize = 64 * 1024;

/// What a snapshot message leaves of the provider's `maxMlsObjectSize`
/// for the mimi-content-10 container and the MLS PrivateMessage around
/// the `SelfState` (INVENTED, NOT FROM SPEC; decision mimid-1wgh.250).
pub const SNAPSHOT_FRAMING_ALLOWANCE: usize = 4096;

/// What a device knows of its self rooms' leaves, and the snapshot it
/// owes or waits for; kept with the records (meta row `selfRoomWatch`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotWatch {
    /// Each self room's leaves other than this device's, as their HPKE
    /// encryption keys in lowercase hex, as the last sync round saw them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub leaves: BTreeMap<String, BTreeSet<String>>,
    /// When this device sends a snapshot, in milliseconds since the UNIX
    /// epoch, unless another device's arrives first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due: Option<u64>,
    /// This device waits for another device's snapshot and sends none of
    /// its own: it rejoined after a gap, or was switched back on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub awaiting: bool,
    /// This device dropped self-state messages while `[self_room]
    /// enabled` was false (decision mimid-1wgh.245), and asks for a
    /// snapshot when it is on again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub missed: bool,
    /// This device merged entries that came in a self room other than
    /// the kept one (`Agent::self_room`), and sends a snapshot into the
    /// kept one: the devices there cannot read the other room, and
    /// another device's snapshot does not carry what came that way, so
    /// none cancels it (bead mimid-7n7n.23.16; decision mimid-1wgh.253).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward: bool,
}

/// The most octets of `SelfState` one self-state message carries, given
/// the provider's `maxMlsObjectSize` (binary-live-stream.md §3.5) if it
/// said: [`SNAPSHOT_MESSAGE_BYTES`], or less to leave
/// [`SNAPSHOT_FRAMING_ALLOWANCE`] and the most padding the self room adds
/// ([`SELF_STATE_PAD_BUCKET`] less one, rounded up to the bucket) under
/// that size, so that a message cut to it is not padded past the limit
/// (RFC 9420 §15.1; decisions mimid-1wgh.236, mimid-1wgh.254 item 5).
/// Never under 1.
#[must_use]
pub fn snapshot_budget(max_mls_object_size: Option<u64>) -> usize {
    let provider = max_mls_object_size
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
        .map_or(usize::MAX, |n| {
            n.saturating_sub(SNAPSHOT_FRAMING_ALLOWANCE + SELF_STATE_PAD_BUCKET)
        });
    SNAPSHOT_MESSAGE_BYTES.min(provider).max(1)
}

/// The encoded messages of a snapshot of `table`: its entries in key
/// order, at most [`MAX_OPS_PER_MESSAGE`] entries and about `budget`
/// octets each (an entry larger than `budget` goes alone), the watermark
/// in the last. Empty for an empty table. An entry that cannot be
/// encoded even alone (an unknown op near [`super::codec::MAX_SELF_STATE_MESSAGE_BYTES`]
/// with its version added) is left out and counted in the second value.
#[must_use]
pub fn snapshot_messages(table: &SelfStateTable, budget: usize) -> (Vec<Vec<u8>>, usize) {
    snapshot_messages_of(table, budget, true)
}

/// [`snapshot_messages`], leaving out the read entries unless `reads`:
/// with `[self_room] share_reads` off nothing read-related is sent
/// (decision mimid-1wgh.226).
fn snapshot_messages_of(
    table: &SelfStateTable,
    budget: usize,
    reads: bool,
) -> (Vec<Vec<u8>>, usize) {
    let mut chunks: Vec<Vec<VersionedEntry>> = Vec::new();
    let mut current: Vec<VersionedEntry> = Vec::new();
    let mut size = 0usize;
    let mut skipped = 0usize;
    for (_, entry) in table.entries() {
        if !reads && matches!(entry.entry, super::codec::Op::Read(_)) {
            continue;
        }
        let alone = SelfState::Snapshot(Snapshot {
            entries: vec![entry.clone()],
            watermark: None,
        })
        .encode();
        let Ok(alone) = alone else {
            skipped += 1;
            continue;
        };
        if !current.is_empty()
            && (current.len() == MAX_OPS_PER_MESSAGE || size + alone.len() > budget)
        {
            chunks.push(std::mem::take(&mut current));
            size = 0;
        }
        size += alone.len();
        current.push(entry.clone());
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    let last = chunks.len().saturating_sub(1);
    let mut messages = Vec::with_capacity(chunks.len());
    for (i, entries) in chunks.into_iter().enumerate() {
        let snapshot = SelfState::Snapshot(Snapshot {
            entries,
            watermark: if i == last { table.watermark() } else { None },
        });
        match snapshot.encode() {
            Ok(body) => messages.push(body),
            // Each entry encoded alone, and the message is far below the
            // limit; only a broken invariant reaches here.
            Err(_) => skipped += 1,
        }
    }
    (messages, skipped)
}

/// The keys of `keys` in lowercase hex.
fn hex_set(keys: Vec<Vec<u8>>) -> BTreeSet<String> {
    keys.iter().map(|k| crate::blobs::hex(k)).collect()
}

impl Store {
    /// The longest a snapshot waits ([`SNAPSHOT_JITTER`] unless set). For
    /// tests, which cannot wait half a minute.
    #[doc(hidden)]
    pub fn set_snapshot_jitter(&self, jitter: Duration) {
        self.snapshot_jitter_ms.store(
            u64::try_from(jitter.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// The most octets of `SelfState` in one snapshot message, in place of
    /// [`snapshot_budget`]'s; `0` goes back to it. For tests, which need a
    /// table over one message without a thousand entries.
    #[doc(hidden)]
    pub fn set_snapshot_budget(&self, octets: usize) {
        self.snapshot_budget_override
            .store(octets, Ordering::Relaxed);
    }

    /// The most octets of `SelfState` one message into the self room
    /// carries, a snapshot's or a coalesced queue's
    /// ([`super::queue::coalesce`]): [`snapshot_budget`] for `agent`'s
    /// provider, or [`Store::set_snapshot_budget`]'s.
    pub(crate) fn message_budget(&self, agent: &Agent) -> usize {
        match self.snapshot_budget_override.load(Ordering::Relaxed) {
            0 => snapshot_budget(agent.max_mls_object_size()),
            octets => octets,
        }
    }

    /// How long until this device's snapshot is due, `None` if none is
    /// (the runner's sync loop wakes then). `None` also while sending
    /// into the self room is paused (decision mimid-1wgh.249 A): the
    /// snapshot waits for the Commit that ends the pause, which a sync
    /// round reads anyway.
    #[must_use]
    pub fn snapshot_wait(&self) -> Option<Duration> {
        if self.self_room_was_paused() {
            return None;
        }
        let due = self.state().self_room_watch.due?;
        Some(Duration::from_millis(due.saturating_sub(now_ms())))
    }

    /// A sync round begins: no snapshot seen yet in it.
    pub(crate) fn snapshot_round_begins(&self) {
        self.snapshot_seen.store(false, Ordering::Relaxed);
    }

    /// A Commit came in a self room: a snapshot before it in the round
    /// does not answer it, nor does a series of snapshot messages begun
    /// before it ([`series`]).
    pub(crate) fn self_room_committed(&self) {
        self.snapshot_seen.store(false, Ordering::Relaxed);
        self.snapshot_series().clear();
    }

    /// The snapshot series in progress ([`series`]).
    pub(crate) fn snapshot_series(&self) -> std::sync::MutexGuard<'_, series::SnapshotSeries> {
        self.snapshot_series
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A snapshot message came in a self room, from another device if not
    /// `own`: one this device waited for has come, and if its sender's
    /// series so far `covers` everything this device holds ([`series`]),
    /// this device's own due snapshot is not needed now.
    ///
    /// One that does not cover it leaves this device's snapshot due: the
    /// snapshot a device sends when it folds two self rooms is of its own
    /// table, and that device, new in the kept room, cannot read what was
    /// sent there before it joined (bead mimid-7n7n.23.16; decision
    /// mimid-1wgh.253).
    pub(crate) fn snapshot_arrived(&self, own: bool, covers: bool) {
        if own {
            return;
        }
        let mut state = self.state();
        state.self_room_watch.awaiting = false;
        if covers {
            self.snapshot_seen.store(true, Ordering::Relaxed);
            state.self_room_watch.due = None;
        }
    }

    /// Entries that came in self room `room` were merged: if `room` is not
    /// the kept one, they are sent on into it by a snapshot
    /// ([`SnapshotWatch::forward`]).
    pub(crate) fn self_state_merged_in(&self, agent: &Agent, room: &str) {
        if agent.self_room().as_deref() != Some(room) {
            self.state().self_room_watch.forward = true;
            self.want_sync();
        }
    }

    /// A self-state message was dropped because `[self_room] enabled` is
    /// false: a snapshot is asked for when it is on again.
    pub(crate) fn self_state_missed(&self) {
        self.state().self_room_watch.missed = true;
    }

    /// This device rejoined self room `room` after a gap
    /// (`Event::MessagesLost`): its entries older than `TOMBSTONE_HORIZON`
    /// go, and it waits for another device's snapshot (§5.4).
    pub(crate) fn self_room_rejoined(&self, agent: &Agent, room: &str) {
        let discarded = self
            .self_state()
            .discard_before_horizon(now_ms(), agent.message_retention());
        let mut state = self.state();
        state.self_room_watch.awaiting = true;
        state.self_room_watch.due = None;
        // The leaves as this rejoin found them are learned afresh.
        state.self_room_watch.leaves.remove(room);
        drop(state);
        tracing::info!(
            name: "self_room_rejoined",
            discarded,
            "rejoined the self room after a gap; waiting for another device's snapshot"
        );
    }

    /// The self room's part of a sync round, after this device's queued
    /// ops are sent (module documentation): fold a second self room into
    /// the kept one, ask for a snapshot after being switched back on, see
    /// which leaves are new, and send a snapshot that is due.
    pub(crate) async fn tend_self_rooms(&self, agent: &mut Agent, report: &mut SyncReport) {
        if agent.self_room_enabled() {
            self.converge_self_rooms(agent, report).await;
            self.ask_after_missing(agent, report).await;
        }
        let rooms = agent.self_rooms();
        let mut new_leaf = false;
        {
            let mut state = self.state();
            let watch = &mut state.self_room_watch;
            watch.leaves.retain(|room, _| rooms.contains(room));
            for room in &rooms {
                let Ok(keys) = agent.other_leaf_encryption_keys(room) else {
                    continue;
                };
                let keys = hex_set(keys);
                if let Some(seen) = watch.leaves.get(room) {
                    new_leaf |= !keys.is_subset(seen);
                }
                watch.leaves.insert(room.clone(), keys);
            }
        }
        if !agent.self_room_enabled() {
            self.state().self_room_watch.due = None;
            return;
        }
        self.forward_to_kept_room(agent, report).await;
        if new_leaf && !self.snapshot_seen.load(Ordering::Relaxed) {
            self.schedule_snapshot();
        }
        let due = {
            let state = self.state();
            let watch = &state.self_room_watch;
            match watch.due {
                Some(_) if watch.awaiting => None,
                due => due,
            }
        };
        match due {
            Some(due) if due <= now_ms() => {}
            Some(_) => return,
            None => {
                self.state().self_room_watch.due = None;
                return;
            }
        }
        let Some(room) = agent.self_room() else {
            return;
        };
        if self.send_snapshot(agent, &room, report).await {
            self.state().self_room_watch.due = None;
        }
    }

    /// Sets the snapshot due after a random delay up to the jitter, unless
    /// one is due already.
    fn schedule_snapshot(&self) {
        let jitter = self.snapshot_jitter_ms.load(Ordering::Relaxed);
        let delay = match jitter {
            0 => 0,
            j => getrandom::u64().map_or(j, |r| r % (j + 1)),
        };
        let mut state = self.state();
        if state.self_room_watch.awaiting {
            return;
        }
        let due = state
            .self_room_watch
            .due
            .get_or_insert(now_ms().saturating_add(delay));
        let due = *due;
        drop(state);
        tracing::debug!(
            due_in_ms = due.saturating_sub(now_ms()),
            "a new leaf in the self room; a snapshot is due"
        );
        self.want_sync();
    }

    /// Entries merged from a self room other than the kept one go into
    /// the kept one by a snapshot ([`SnapshotWatch::forward`]): an op of
    /// this device's sent into the other room before it joined the kept
    /// one, whose echo came after the snapshot that folded the rooms, is
    /// otherwise in no room the other devices read (bead
    /// mimid-7n7n.23.16). Not while this device waits for a snapshot,
    /// whose partial table would stand in for another's (module
    /// documentation).
    async fn forward_to_kept_room(&self, agent: &mut Agent, report: &mut SyncReport) {
        {
            let state = self.state();
            if !state.self_room_watch.forward || state.self_room_watch.awaiting {
                return;
            }
        }
        let Some(room) = agent.self_room() else {
            return;
        };
        if self.send_snapshot(agent, &room, report).await {
            self.state().self_room_watch.forward = false;
        }
    }

    /// Two self rooms or more (§4.3): a snapshot into the kept one, then
    /// each other is left.
    async fn converge_self_rooms(&self, agent: &mut Agent, report: &mut SyncReport) {
        let Some(keep) = agent.self_room() else {
            return;
        };
        let others: Vec<String> = agent
            .self_rooms()
            .into_iter()
            .filter(|room| *room != keep)
            .collect();
        if others.is_empty() {
            return;
        }
        if !self.send_snapshot(agent, &keep, report).await {
            return;
        }
        // The snapshot carries whatever came in the other rooms so far.
        self.state().self_room_watch.forward = false;
        for room in &others {
            match agent.abandon_self_room(room).await {
                Ok(true) => {
                    self.state().self_room_watch.leaves.remove(room);
                }
                Ok(false) => {}
                Err(error) => report.problems.push(format!(
                    "leaving the other self room: {}",
                    with_causes(&error)
                )),
            }
        }
    }

    /// Switched back on after dropping self-state messages: an empty
    /// Commit in the self room replaces this device's leaf, which starts
    /// the other devices' snapshots (decision mimid-1wgh.250).
    async fn ask_after_missing(&self, agent: &mut Agent, report: &mut SyncReport) {
        if !self.state().self_room_watch.missed {
            return;
        }
        let Some(room) = agent.self_room() else {
            return;
        };
        match agent.rekey(&room).await {
            Ok(()) => {
                let mut state = self.state();
                state.self_room_watch.missed = false;
                state.self_room_watch.awaiting = true;
                state.self_room_watch.due = None;
                drop(state);
                tracing::info!(
                    name: "self_state_snapshot_asked",
                    "switched back on after missing self-state messages; asked for a snapshot"
                );
            }
            Err(error) => report.problems.push(format!(
                "asking the other devices for a snapshot: {}",
                with_causes(&error)
            )),
        }
    }

    /// Sends a snapshot of the table into `room`, every message in order.
    /// Returns whether all of them went to the outbox (or there was
    /// nothing to send); a refusal or failure is a problem of the round,
    /// and the snapshot is sent whole again later.
    async fn send_snapshot(&self, agent: &mut Agent, room: &str, report: &mut SyncReport) -> bool {
        // A leaf without this device's SCID is in the room: the snapshot
        // stays due until it goes (decision mimid-1wgh.249 A).
        if self.self_room_paused(agent, room) {
            return false;
        }
        let budget = self.message_budget(agent);
        let (messages, skipped) =
            snapshot_messages_of(&self.self_state(), budget, self.share_reads());
        if skipped > 0 {
            tracing::warn!(
                name: "self_state_snapshot_entry_skipped",
                skipped,
                "self-state entries too large to send in a snapshot were left out"
            );
        }
        let count = messages.len();
        for body in messages {
            let content = match super::queue::self_state_content(agent.user(), room, body) {
                Ok(content) => content,
                Err(error) => {
                    report.problems.push(format!(
                        "sending a snapshot to the self room: {}",
                        with_causes(&error)
                    ));
                    return false;
                }
            };
            match agent.send_content(room, &content).await {
                Ok(_) | Err(AgentError::Queued { .. }) => {}
                Err(AgentError::Refused { code, .. })
                    if code == mimid_agent_core::code::EPOCH_TOO_OLD =>
                {
                    self.want_sync();
                    return false;
                }
                Err(error) => {
                    report.problems.push(format!(
                        "sending a snapshot to the self room: {}",
                        with_causes(&error)
                    ));
                    return false;
                }
            }
        }
        if count > 0 {
            tracing::info!(
                name: "self_state_snapshot_sent",
                messages = count,
                "sent a snapshot of the shared state into the self room"
            );
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::self_state::codec::{Block, Op, UnknownOp, Version};
    use mimi_content::MessageId;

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

    fn decode(body: &[u8]) -> Snapshot {
        match SelfState::decode(body).unwrap() {
            SelfState::Snapshot(snapshot) => snapshot,
            SelfState::Ops(_) => panic!("a snapshot"),
        }
    }

    fn watermark(accepted_at: u64) -> Version {
        Version {
            accepted_at,
            message_id: MessageId([9; 32]),
        }
    }

    #[test]
    fn an_empty_table_makes_no_message() {
        let (messages, skipped) = snapshot_messages(&SelfStateTable::new(), 1 << 16);
        assert!(messages.is_empty());
        assert_eq!(skipped, 0);
    }

    /// §6.2: a table over MAX_OPS_PER_MESSAGE entries goes in several
    /// messages, every entry once, the watermark in the last only.
    #[test]
    fn a_large_table_spans_messages_with_the_watermark_last() {
        let n = MAX_OPS_PER_MESSAGE * 2 + 5;
        let table = SelfStateTable::from_stored(
            (0..n).map(|i| entry(u32::try_from(i).unwrap(), 1_000)),
            Some(watermark(5_000)),
        )
        .unwrap();
        let (messages, skipped) = snapshot_messages(&table, usize::MAX);
        assert_eq!(skipped, 0);
        assert_eq!(messages.len(), 3);
        let decoded: Vec<Snapshot> = messages.iter().map(|m| decode(m)).collect();
        assert_eq!(decoded[0].entries.len(), MAX_OPS_PER_MESSAGE);
        assert_eq!(decoded[1].entries.len(), MAX_OPS_PER_MESSAGE);
        assert_eq!(decoded[2].entries.len(), 5);
        assert_eq!(decoded[0].watermark, None);
        assert_eq!(decoded[1].watermark, None);
        assert_eq!(decoded[2].watermark, Some(watermark(5_000)));
        let all: Vec<VersionedEntry> = decoded.into_iter().flat_map(|s| s.entries).collect();
        let want: Vec<VersionedEntry> = table.entries().map(|(_, e)| e.clone()).collect();
        assert_eq!(all, want);
    }

    /// The octet budget cuts messages too, and no message is over it by
    /// more than one entry's framing.
    #[test]
    fn the_octet_budget_cuts_messages() {
        let table = SelfStateTable::from_stored((0..100).map(|i| entry(i, 1_000)), None).unwrap();
        let (messages, _) = snapshot_messages(&table, 1_000);
        assert!(messages.len() > 1, "{}", messages.len());
        for m in &messages {
            assert!(m.len() <= 1_000 + 16, "{}", m.len());
        }
        let total: usize = messages.iter().map(|m| decode(m).entries.len()).sum();
        assert_eq!(total, 100);
    }

    #[test]
    fn the_budget_leaves_room_under_the_providers_limit() {
        assert_eq!(snapshot_budget(None), SNAPSHOT_MESSAGE_BYTES);
        assert_eq!(snapshot_budget(Some(1 << 30)), SNAPSHOT_MESSAGE_BYTES);
        assert_eq!(
            snapshot_budget(Some(20_000)),
            20_000 - SNAPSHOT_FRAMING_ALLOWANCE - SELF_STATE_PAD_BUCKET
        );
        assert_eq!(snapshot_budget(Some(10)), 1);
    }

    /// RFC 9420 §15.1, decision mimid-1wgh.236: a message cut to the
    /// budget, with everything around it inside the framing allowance,
    /// stays under the provider's limit once padded to the bucket.
    #[test]
    fn a_message_cut_to_the_budget_is_not_padded_past_the_limit() {
        for max in [8_192u64, 9_999, 20_000, 70_000, 1 << 20] {
            let budget = snapshot_budget(Some(max));
            let framed = budget + SNAPSHOT_FRAMING_ALLOWANCE;
            let padded = framed.div_ceil(SELF_STATE_PAD_BUCKET) * SELF_STATE_PAD_BUCKET;
            assert!(padded as u64 <= max, "{max}: {padded}");
        }
    }

    /// Decision mimid-1wgh.242 item 7: the receiver merges the messages in
    /// order and takes the watermark after the last. Live entries of the
    /// sender at or below its watermark, in earlier messages and in the
    /// last, all arrive; the receiver keeps the greater watermark.
    #[test]
    fn the_watermark_is_taken_after_the_whole_snapshot_as_the_max() {
        let n = MAX_OPS_PER_MESSAGE + 10;
        // Every entry older than the sender's watermark.
        let sender = SelfStateTable::from_stored(
            (0..n).map(|i| entry(u32::try_from(i).unwrap(), 1_000)),
            Some(watermark(5_000)),
        )
        .unwrap();
        let (messages, _) = snapshot_messages(&sender, usize::MAX);
        assert_eq!(messages.len(), 2);

        for (own, want) in [
            (None, watermark(5_000)),
            (Some(watermark(4_000)), watermark(5_000)),
            (Some(watermark(6_000)), watermark(6_000)),
        ] {
            let mut receiver = SelfStateTable::from_stored([], own).unwrap();
            for body in &messages {
                let snapshot = decode(body);
                let merged = receiver.apply_snapshot(&snapshot);
                if let Some(w) = snapshot.watermark {
                    receiver.adopt_watermark(w);
                }
                if own.is_none() {
                    assert_eq!(merged.below_watermark, 0, "nothing dropped mid-snapshot");
                }
            }
            assert_eq!(receiver.watermark(), Some(want));
            if own.is_none() || own < Some(watermark(1_000)) {
                assert_eq!(receiver.len(), n);
            }
        }
    }

    /// §5.5: an entry of a kind this version does not know, from a newer
    /// device, survives an older device's snapshot: one that lacks it,
    /// and one that carries an older version of it.
    #[test]
    fn an_unknown_entry_survives_an_older_snapshot() {
        let raw = [0x82, 0x07, 0x01];
        let unknown = |accepted_at| VersionedEntry {
            accepted_at,
            message_id: MessageId([3; 32]),
            entry: Op::Unknown(UnknownOp::new(&raw).unwrap()),
        };
        let mut table = SelfStateTable::new();
        let _ = table.apply_snapshot(&Snapshot {
            entries: vec![unknown(2_000)],
            watermark: None,
        });
        let older = SelfStateTable::from_stored([entry(1, 1_500), unknown(1_000)], None).unwrap();
        let (messages, _) = snapshot_messages(&older, usize::MAX);
        for body in &messages {
            let _ = table.apply_snapshot(&decode(body));
        }
        let kept: Vec<&VersionedEntry> = table
            .entries()
            .filter(|(_, e)| matches!(e.entry, Op::Unknown(_)))
            .map(|(_, e)| e)
            .collect();
        assert_eq!(kept, [&unknown(2_000)]);
        // Sent on unchanged, byte for byte.
        let (messages, _) = snapshot_messages(&table, usize::MAX);
        let sent = decode(&messages[0]);
        let Some(Op::Unknown(op)) = sent
            .entries
            .iter()
            .map(|e| &e.entry)
            .find(|op| matches!(op, Op::Unknown(_)))
        else {
            panic!("the unknown entry is sent");
        };
        assert_eq!(op.as_bytes(), raw);
    }

    #[test]
    fn the_watch_serializes_empty_as_nothing() {
        assert_eq!(
            serde_json::to_string(&SnapshotWatch::default()).unwrap(),
            "{}"
        );
        let watch = SnapshotWatch {
            leaves: BTreeMap::from([("r".to_owned(), BTreeSet::from(["ab".to_owned()]))]),
            due: Some(7),
            awaiting: true,
            missed: true,
            forward: true,
        };
        let text = serde_json::to_string(&watch).unwrap();
        assert_eq!(serde_json::from_str::<SnapshotWatch>(&text).unwrap(), watch);
    }
}
