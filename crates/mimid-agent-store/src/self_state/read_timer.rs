//! Read positions shared through the self room, coalesced
//! (docs/design/self-room.md §2.4, §7.2; bead mimid-7n7n.23.9). All of it
//! is INVENTED, NOT FROM SPEC: decisions mimid-1wgh.226,
//! mimid-1wgh.235 and, for the readings here, mimid-1wgh.254.
//!
//! Reads are shared only with `[self_room] share_reads`
//! ([`Store::set_share_reads`]), off by default (decision
//! mimid-1wgh.226). Off, a read sends nothing, a read op or snapshot read
//! entry received is neither merged nor applied
//! ([`super::receive`], [`super::apply`]), no snapshot carries a read
//! entry ([`super::snapshot`]), and a read mark merged earlier no longer
//! reads arrivals ([`Store::read_mark_covers`]). The cost of the default:
//! decision mimid-1wgh.225 (read on any device expires everywhere) does
//! not apply, and a view-once message read on one device stays on the
//! others until it is read there. Blocks and contact names are shared
//! either way.
//!
//! On, [`Store::set_read_position`] holds the read op of its room here,
//! the latest per room, in [`PendingReads`], kept with the records, and
//! moves the deadline to [`READ_SYNC_DELAY`] after this read, but never
//! past [`READ_SYNC_MAX_DELAY`] after the first read still held
//! (decision mimid-1wgh.254), whose time is kept with them. The first
//! sync round past the deadline puts every held read into the self-state
//! queue as one Ops message (more only past
//! [`super::codec::MAX_OPS_PER_MESSAGE`] rooms or
//! [`super::snapshot::snapshot_budget`] octets), coalesced with what is
//! already queued (bead mimid-hehk.297), and the queue sends it
//! ([`super::queue`]). The runner's sync loop wakes at the deadline
//! ([`Store::read_sync_wait`]; [`crate::runner`]). So the provider sees
//! one message some two minutes after the user stopped reading, or ten
//! minutes after the first read of a user who has not stopped, not one
//! per read, and, padded (`mimid_agent_core::self_room::SELF_STATE_PAD_BUCKET`),
//! the same size whether it covers one room or ten.
//!
//! # Limitations
//!
//! - A burn-on-read message read on one device lasts up to
//!   [`READ_SYNC_DELAY`] longer on the others (decision mimid-1wgh.235).
//! - What the provider still learns: that the user read something in
//!   roughly the two minutes before each such message, and, from
//!   messages ten minutes apart, that the user kept reading (§7.2).
//! - Reads held in a `pendingReads` row written before the cap have no
//!   first-held time; the cap counts from the next read held, so they
//!   wait at most [`READ_SYNC_DELAY`] or, if reading goes on, until
//!   [`READ_SYNC_MAX_DELAY`] after that read.
//! - A read made while the device has no self room, or with
//!   `[self_room] enabled` off, is not sent, as for blocks and names
//!   (decision mimid-1wgh.248 item 2).
//! - The setting is the device's own. Two devices that disagree share in
//!   one direction only: a device with it off neither sends nor takes
//!   reads, whatever the other does.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mimi_content::MessageId;
use mimid_agent_core::Agent;
use mimid_agent_core::uri::normalized_uri;
use serde::{Deserialize, Serialize};

use super::codec::{MAX_OPS_PER_MESSAGE, Op, Read, SelfState};
use super::queue::QueuedSelfState;
use super::snapshot::snapshot_budget;
use crate::store::Store;
use crate::sync::now_ms;

/// How long held reads wait after the last read before they go
/// (self-room.md §7.2; INVENTED, decision mimid-1wgh.235).
pub const READ_SYNC_DELAY: Duration = Duration::from_secs(120);

/// How long held reads wait at most after the first of them still held,
/// however often the user goes on reading (self-room.md §7.2; INVENTED,
/// NOT FROM SPEC, decision mimid-1wgh.254).
pub const READ_SYNC_MAX_DELAY: Duration = Duration::from_secs(600);

/// The reads this device holds for the self room until
/// [`PendingReads::due`]; kept with the records (meta row
/// `pendingReads`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PendingReads {
    /// The latest read of each room, by the room's URI normalized.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reads: BTreeMap<String, PendingRead>,
    /// When they go, in milliseconds since the UNIX epoch: the earlier
    /// of [`READ_SYNC_DELAY`] after the last read and
    /// [`READ_SYNC_MAX_DELAY`] after [`PendingReads::first_held`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due: Option<u64>,
    /// When the first read still held was held, in milliseconds since
    /// the UNIX epoch, which the cap counts from. Saved with the rest,
    /// so a restart keeps it. A row written before the cap has none:
    /// the next read held starts the cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_held: Option<u64>,
}

/// One held read: the fields of the read op (`super::codec::Read`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PendingRead {
    /// The room URI.
    pub room: String,
    /// `accepted_at` of the message read up to.
    pub accepted_at: u64,
    /// Its MIMI MessageId, in lowercase hex.
    pub message_id: String,
    /// When it was read, in milliseconds since the UNIX epoch.
    pub read_at: u64,
}

impl PendingRead {
    fn of(read: &Read) -> Self {
        Self {
            room: read.room.clone(),
            accepted_at: read.accepted_at,
            message_id: crate::blobs::hex(&read.message_id.0),
            read_at: read.read_at,
        }
    }

    /// The read op, `None` for a MessageId that is not 32 octets of hex
    /// (only a hand-edited database holds one).
    fn op(&self) -> Option<Op> {
        let id: [u8; 32] = crate::blobs::unhex(&self.message_id)?.try_into().ok()?;
        Some(Op::Read(Read {
            room: self.room.clone(),
            accepted_at: self.accepted_at,
            message_id: MessageId(id),
            read_at: self.read_at,
        }))
    }
}

impl Store {
    /// Whether this device shares read positions through the self room:
    /// the daemon's `[self_room] share_reads`, false by default (module
    /// documentation; decision mimid-1wgh.226). Set it before the first
    /// sync; not stored.
    pub fn set_share_reads(&self, share: bool) {
        self.share_reads.store(share, Ordering::Relaxed);
    }

    /// See [`Store::set_share_reads`].
    #[must_use]
    pub fn share_reads(&self) -> bool {
        self.share_reads.load(Ordering::Relaxed)
    }

    /// How long held reads wait after the last read
    /// ([`READ_SYNC_DELAY`] unless set). For tests, which cannot wait two
    /// minutes. Reads held already keep their deadline.
    #[doc(hidden)]
    pub fn set_read_sync_delay(&self, delay: Duration) {
        self.read_sync_delay_ms.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// How long held reads wait at most after the first of them
    /// ([`READ_SYNC_MAX_DELAY`] unless set). For tests, which cannot wait
    /// ten minutes. Reads held already keep their deadline.
    #[doc(hidden)]
    pub fn set_read_sync_max_delay(&self, delay: Duration) {
        self.read_sync_max_delay_ms.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// How long until the held reads are due, `None` if none are held
    /// (the runner's sync loop wakes then).
    #[must_use]
    pub fn read_sync_wait(&self) -> Option<Duration> {
        let state = self.state();
        if state.pending_reads.reads.is_empty() {
            return None;
        }
        let due = state.pending_reads.due?;
        Some(Duration::from_millis(due.saturating_sub(now_ms())))
    }

    /// Holds `read` until the earlier of [`READ_SYNC_DELAY`] after this,
    /// the last read, and [`READ_SYNC_MAX_DELAY`] after the first read
    /// still held (decision mimid-1wgh.254), if reads are shared and
    /// [`Store::self_room_live`]; otherwise drops it.
    pub(crate) fn hold_read(&self, read: &Read) {
        if !self.share_reads() || !self.self_room_live() {
            return;
        }
        let delay = self.read_sync_delay_ms.load(Ordering::Relaxed);
        let cap = self.read_sync_max_delay_ms.load(Ordering::Relaxed);
        let now = now_ms();
        let mut state = self.state();
        let pending = &mut state.pending_reads;
        let first = pending.reads.is_empty();
        if first {
            pending.first_held = None;
        }
        pending.reads.insert(
            normalized_uri(&read.room).into_owned(),
            PendingRead::of(read),
        );
        // A row saved before the cap has reads but no first_held: the
        // cap counts from this read.
        let first_held = *pending.first_held.get_or_insert(now);
        pending.due = Some(
            now.saturating_add(delay)
                .min(first_held.saturating_add(cap)),
        );
        drop(state);
        // The runner learns of the deadline at its next turn; a later
        // read only moves it later, never past the cap, which a wake-up
        // at the earlier deadline finds and waits out.
        if first {
            self.want_sync();
        }
    }

    /// Once the held reads are due, moves them into the self-state queue
    /// as one Ops message, or as few as fit [`MAX_OPS_PER_MESSAGE`] and
    /// the snapshot budget for `agent`'s provider; with reads not shared,
    /// or no live self room, drops them. Called by each sync round before
    /// the queue is sent.
    pub(crate) fn release_reads(&self, agent: &Agent) {
        let reads = {
            let mut state = self.state();
            if state.pending_reads.reads.is_empty() {
                state.pending_reads = PendingReads::default();
                return;
            }
            if state.pending_reads.due.is_some_and(|due| due > now_ms()) {
                return;
            }
            std::mem::take(&mut state.pending_reads).reads
        };
        if !self.share_reads() || !self.self_room_live() {
            return;
        }
        let ops: Vec<Op> = reads.values().filter_map(PendingRead::op).collect();
        let budget = snapshot_budget(agent.max_mls_object_size());
        let mut messages: Vec<Vec<u8>> = Vec::new();
        let mut current: Vec<Op> = Vec::new();
        let mut size = 0usize;
        for op in ops {
            let Ok(alone) = SelfState::Ops(vec![op.clone()]).encode() else {
                continue;
            };
            if !current.is_empty()
                && (current.len() == MAX_OPS_PER_MESSAGE || size + alone.len() > budget)
            {
                if let Some(body) = encode_ops(std::mem::take(&mut current)) {
                    messages.push(body);
                }
                size = 0;
            }
            size += alone.len();
            current.push(op);
        }
        if let Some(body) = encode_ops(current) {
            messages.push(body);
        }
        let count = messages.len();
        let mut state = self.state();
        for body in messages {
            state
                .self_state_queue
                .push(QueuedSelfState::new(&body, false));
        }
        drop(state);
        if count > 0 {
            // Reads join the queue coalesced, so a queue waiting out a
            // pause does not grow by one message per release (bead
            // mimid-hehk.297).
            self.coalesce_self_state_queue(budget);
        }
        tracing::debug!(
            name: "self_state_reads_released",
            rooms = reads.len(),
            messages = count,
            "held reads queued for the self room"
        );
    }
}

/// `ops` as one encoded Ops message, `None` if empty or it does not
/// encode (each op encoded alone, so only a broken invariant).
fn encode_ops(ops: Vec<Op>) -> Option<Vec<u8>> {
    if ops.is_empty() {
        return None;
    }
    match SelfState::Ops(ops).encode() {
        Ok(body) => Some(body),
        Err(error) => {
            // EncodeError carries lengths and field names only.
            tracing::warn!(
                name: "self_state_not_queued",
                error = &error as &dyn std::error::Error,
                "held reads could not be encoded and stay on this device"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_read_round_trips_to_its_op() {
        let read = Read {
            room: "mimi://a.example/r/one".to_owned(),
            accepted_at: 7,
            message_id: MessageId([0xab; 32]),
            read_at: 9,
        };
        assert_eq!(PendingRead::of(&read).op(), Some(Op::Read(read)));
        let mut bad = PendingRead::of(&Read {
            room: "r".to_owned(),
            accepted_at: 1,
            message_id: MessageId([0; 32]),
            read_at: 1,
        });
        bad.message_id.pop();
        assert_eq!(bad.op(), None, "not 32 octets");
    }
}
