//! The self-state ops this device's user makes, on their way to the self
//! room (docs/design/self-room.md §5.3, §6.2; bead mimid-7n7n.23.7;
//! INVENTED, NOT FROM SPEC: decision mimid-1wgh.248).
//!
//! A user action that changes shared state ([`Store::block_person`],
//! [`Store::add_person`], [`Store::rename_person`],
//! [`Store::forget_person`]) changes the record at once, as before, and
//! queues one Ops message holding its one op in
//! [`crate::State::self_state_queue`], saved with the records. The next
//! [`Store::sync`] round, once it has read the agent's delivery,
//! coalesces the queue ([`coalesce`]: each key's last op only, packed
//! into as few messages as [`MAX_OPS_PER_MESSAGE`] and the snapshot
//! budget allow; bug mimid-pdcx, decision mimid-1wgh.260), then sends
//! each queued message, oldest first, into the self room through the
//! agent's outbox (`Agent::send_content`), and drops it from the queue
//! once the outbox has it; the round's saves write the queue. The message comes back
//! through the journal as this device's own, and the merge records its
//! hub version against the key ([`crate::self_state::receive`]).
//!
//! While sending is paused, the queue is coalesced as each op is added,
//! and again before the pause is checked, so it stays bounded rather
//! than growing by one message per change (bead mimid-hehk.297).
//!
//! Once the runner's stop signal is up ([`Store::stopping`]), no further
//! message is sent: what is left stays in the queue, which is saved, and
//! goes at the next start (decision mimid-1wgh.260).
//!
//! An op is queued only while `[self_room] enabled` is on and the device
//! is in a self room (`Agent::self_room`), as the store last saw at
//! [`Store::new`] or a sync round ([`Store::self_room_live`]). A change
//! made before the device has a self room is not sent here; the device's
//! migration sends what it holds then ([`crate::self_state::migrate`]).
//!
//! A self-state op received from the self room is applied through the
//! `*_here` halves of the same actions ([`crate::self_state::apply`]),
//! which queue nothing, so nothing received is sent back.
//!
//! Each Block and Contact op carries its `base`, the version the
//! self-state table held for its key when the user made the change
//! ([`with_base`]; decision mimid-1wgh.350), fixed then: a queued op
//! sent after other devices' ops were merged still says what the user
//! had seen.
//!
//! # Limitations
//!
//! - An op made while this device's earlier op for the same key is
//!   queued, or sent and not yet back, goes without a base, and is merged
//!   as last-writer-wins merges it: concurrent ops from other devices
//!   that the hub stamped between the two do not win over it
//!   ([`with_base`]; decision mimid-1wgh.350).
//! - A read op ([`read_op`], built by [`Store::set_read_position`]) is
//!   not queued at once: with `[self_room] share_reads` it is held and
//!   sent with the others after `READ_SYNC_DELAY` (or the cap,
//!   `READ_SYNC_MAX_DELAY`), and without it, it is dropped
//!   ([`crate::self_state::read_timer`]; decisions mimid-1wgh.226,
//!   mimid-1wgh.235, mimid-1wgh.254).
//! - A crash after the agent's outbox has a queued message and before the
//!   store's next save sends it again after the restart, with a new
//!   version. If another device changed the same key in between, this
//!   older change wins again.
//! - A display name over [`super::codec::MAX_DISPLAY_NAME_BYTES`] octets
//!   cannot be encoded, and is kept on this device only, with a warning
//!   in the log.
//! - The hub refusing a coalesced message (other than for an old epoch)
//!   loses every op it carried, not one: they stay on this device, as a
//!   refused single op did.
//! - Coalescing does not cross a migration message
//!   ([`QueuedSelfState::migration`]), whose MessageId the migration
//!   notes: the ordinary ops before and after one are coalesced apart.

use std::collections::BTreeMap;

use mimi_content::{Disposition, Extensions, MimiContent, NestedPart, Part};
use mimid_agent_core::{Agent, AgentError, with_causes};
use serde::{Deserialize, Serialize};

use super::codec::{Base, MAX_OPS_PER_MESSAGE, Op, Read, SELF_STATE_MEDIA_TYPE, SelfState};
use super::merge::{Key, SelfStateTable};
use crate::record::ReadPosition;
use crate::state::State;
use crate::store::Store;
use crate::sync::SyncReport;

/// One Ops message waiting to be sent into the self room, with the keys
/// its ops write, decoded once when it is made or loaded: a lookup of
/// [`crate::State::op_pending`] for each op queued would otherwise decode
/// the whole queue, quadratic in a bulk change (bead mimid-67e0.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredSelfState", into = "StoredSelfState")]
pub struct QueuedSelfState {
    body: String,
    migration: bool,
    keys: Vec<Key>,
}

/// [`QueuedSelfState`] as the database keeps it: without its keys.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredSelfState {
    body: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    migration: bool,
}

impl QueuedSelfState {
    /// The message whose encoded `SelfState` (§6.2) is `body`, a
    /// migration message if `migration`.
    #[must_use]
    pub fn new(body: &[u8], migration: bool) -> Self {
        Self::from(StoredSelfState {
            body: crate::blobs::hex(body),
            migration,
        })
    }

    /// The encoded `SelfState` (§6.2), in lowercase hex.
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    /// A message of this device's migration ([`super::migrate`]), whose
    /// MessageId is noted when sent, so that its echo is known.
    #[must_use]
    pub fn migration(&self) -> bool {
        self.migration
    }

    /// The key of each op the message carries; none if its body is not
    /// an Ops message (only a hand-edited database holds one).
    #[must_use]
    pub fn keys(&self) -> &[Key] {
        &self.keys
    }
}

impl From<StoredSelfState> for QueuedSelfState {
    fn from(stored: StoredSelfState) -> Self {
        let keys = match crate::blobs::unhex(&stored.body).map(|body| SelfState::decode(&body)) {
            Some(Ok(SelfState::Ops(ops))) => ops.iter().map(Key::of).collect(),
            _ => Vec::new(),
        };
        Self {
            body: stored.body,
            migration: stored.migration,
            keys,
        }
    }
}

impl From<QueuedSelfState> for StoredSelfState {
    fn from(queued: QueuedSelfState) -> Self {
        Self {
            body: queued.body,
            migration: queued.migration,
        }
    }
}

/// The read op for `position`, read at `read_at` (§2.1, §5.2): its room
/// by URI and the message by its hub `accepted_at` and MIMI MessageId,
/// never by store key, which means nothing on another device. A position
/// on a message without a MessageId (a notice of the agent's) names the
/// last message of the room before it that has one. `None` if the room is
/// not a room record, or no message up to the position has a MessageId.
#[must_use]
pub fn read_op(state: &State, position: &ReadPosition, read_at: u64) -> Option<Read> {
    let room = state.rooms().get(&position.room)?;
    let last = state.messages().get(position.message.as_ref()?)?;
    let upto = (last.accepted_at, last.seq);
    // The last message up to the position that has one, found by walking
    // the room's history index back from the position rather than every
    // message the store holds (bead mimid-hehk.208).
    let named = state
        .messages_in(&position.room, ..=upto)
        .rev()
        .find_map(|m| m.mimi_id.map(|id| (m.accepted_at, id)))?;
    Some(Read {
        room: room.uri.clone(),
        accepted_at: named.0,
        message_id: mimi_content::MessageId(named.1.0),
        read_at,
    })
}

/// `op`, a change the user makes now, with its `base`: the version
/// `table` holds for its key, or `null` if it holds none (§5.2; INVENTED,
/// NOT FROM SPEC: decision mimid-1wgh.350). A read op takes none: its
/// register keeps a maximum, which cannot conflict.
///
/// `in_flight`: this device has an op for the key queued, or sent and not
/// yet back from the self room ([`crate::State::op_pending`]). The table
/// does not hold that op's version yet, and a base from the table would
/// make the new op concurrent with this device's own earlier one, so
/// that an unblock right after a block would not lift it. The op then
/// goes without a base, which the merge reads as last-writer-wins does.
#[must_use]
pub fn with_base(mut op: Op, table: &SelfStateTable, in_flight: bool) -> Op {
    let base = if in_flight {
        None
    } else {
        Some(match table.get(&Key::of(&op)) {
            Some(held) => Base::Held(held.version()),
            None => Base::NoEntry,
        })
    };
    match &mut op {
        Op::Block(block) => block.base = base,
        Op::Contact(contact) => contact.base = base,
        Op::Read(_) | Op::Unknown(_) => {}
    }
    op
}

/// `ops` as encoded `Ops` messages, in order, each at most
/// [`MAX_OPS_PER_MESSAGE`] ops and about `budget` octets (an op larger
/// than `budget` goes alone), and the ops that could not be encoded even
/// alone (a display name over [`super::codec::MAX_DISPLAY_NAME_BYTES`]),
/// which stay on this device.
#[must_use]
pub fn ops_messages(ops: Vec<Op>, budget: usize) -> (Vec<Vec<u8>>, Vec<Op>) {
    let mut chunks: Vec<Vec<Op>> = Vec::new();
    let mut current: Vec<Op> = Vec::new();
    let mut size = 0usize;
    let mut skipped = Vec::new();
    for op in ops {
        let Ok(alone) = SelfState::Ops(vec![op.clone()]).encode() else {
            skipped.push(op);
            continue;
        };
        if !current.is_empty()
            && (current.len() == MAX_OPS_PER_MESSAGE || size + alone.len() > budget)
        {
            chunks.push(std::mem::take(&mut current));
            size = 0;
        }
        size += alone.len();
        current.push(op);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    let mut messages = Vec::with_capacity(chunks.len());
    for ops in chunks {
        match SelfState::Ops(ops.clone()).encode() {
            Ok(body) => messages.push(body),
            // Each op encoded alone and the message is within the
            // budget; only a broken invariant reaches here.
            Err(_) => skipped.extend(ops),
        }
    }
    (messages, skipped)
}

/// `queue` as it is sent (bug mimid-pdcx; INVENTED, NOT FROM SPEC:
/// decision mimid-1wgh.260). Each run of ordinary entries becomes the
/// last op of each key the run writes ([`Key::of`]), in the order of
/// those last ops, packed by [`ops_messages`] into as few messages as
/// [`MAX_OPS_PER_MESSAGE`] and `budget` allow. An earlier op for a key
/// is superseded by the later one: under last-writer-wins (decision
/// mimid-1wgh.232) the later op would replace it on every device, and
/// this device's record already shows the later one.
///
/// A migration's message, and an entry that does not decode as `Ops`
/// (only a hand-edited database holds one), stays as it is and ends the
/// run: the ordinary entries on either side of it are coalesced apart,
/// so no op moves across it.
#[must_use]
pub fn coalesce(queue: Vec<QueuedSelfState>, budget: usize) -> Vec<QueuedSelfState> {
    let mut coalesced = Vec::new();
    let mut run: Vec<Op> = Vec::new();
    for entry in queue {
        let ops = if entry.migration {
            None
        } else {
            crate::blobs::unhex(&entry.body).and_then(|body| match SelfState::decode(&body) {
                Ok(SelfState::Ops(ops)) => Some(ops),
                _ => None,
            })
        };
        match ops {
            Some(ops) => run.extend(ops),
            None => {
                pack_run(std::mem::take(&mut run), budget, &mut coalesced);
                coalesced.push(entry);
            }
        }
    }
    pack_run(run, budget, &mut coalesced);
    coalesced
}

/// Pushes the run of ordinary ops `run`, each key's last op only, onto
/// `queue` as packed messages ([`coalesce`]).
fn pack_run(run: Vec<Op>, budget: usize, queue: &mut Vec<QueuedSelfState>) {
    if run.is_empty() {
        return;
    }
    let keys: Vec<Key> = run.iter().map(Key::of).collect();
    let mut last: BTreeMap<&Key, usize> = BTreeMap::new();
    for (index, key) in keys.iter().enumerate() {
        last.insert(key, index);
    }
    let kept: Vec<Op> = run
        .into_iter()
        .zip(&keys)
        .enumerate()
        .filter(|(index, (_, key))| last.get(key) == Some(index))
        .map(|(_, (op, _))| op)
        .collect();
    let (messages, skipped) = ops_messages(kept, budget);
    if !skipped.is_empty() {
        // Each op came from a message that encoded; only a broken
        // invariant reaches here.
        tracing::warn!(
            name: "self_state_not_queued",
            skipped = skipped.len(),
            "changes to shared state could not be encoded and stay on this device"
        );
    }
    queue.extend(
        messages
            .into_iter()
            .map(|body| QueuedSelfState::new(&body, false)),
    );
}

impl Store {
    /// Whether a user action queues its op: `[self_room] enabled` is on
    /// and the device is in a self room, as of [`Store::new`] or the last
    /// sync round.
    #[must_use]
    pub fn self_room_live(&self) -> bool {
        self.self_room_live
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Sets [`Store::self_room_live`] from `agent`.
    pub(crate) fn note_self_room(&self, agent: &Agent) {
        let live = agent.self_room_enabled() && agent.self_room().is_some();
        self.self_room_live
            .store(live, std::sync::atomic::Ordering::Relaxed);
    }

    /// Queues `op` as one Ops message for the self room, if
    /// [`Store::self_room_live`], and wakes the sync that sends it.
    pub(crate) fn queue_self_state(&self, op: Op) {
        if !self.self_room_live() {
            return;
        }
        let op = self.with_base(op);
        let body = match SelfState::Ops(vec![op]).encode() {
            Ok(body) => body,
            Err(error) => {
                // EncodeError carries lengths and field names only.
                tracing::warn!(
                    name: "self_state_not_queued",
                    error = &error as &dyn std::error::Error,
                    "a change to shared state could not be encoded and stays on this device"
                );
                return;
            }
        };
        self.state()
            .self_state_queue
            .push(QueuedSelfState::new(&body, false));
        // A queue being sent is coalesced by the sync that sends it; one
        // waiting out a pause has no such send, so it is coalesced now,
        // before the pause check of the next round (bead
        // mimid-hehk.297).
        if self.self_room_was_paused() {
            self.coalesce_self_state_queue(self.queue_budget());
        }
        self.want_sync();
    }

    /// The budget [`Store::queue_self_state`] coalesces with while the
    /// agent is not at hand ([`Store::message_budget`] is the sending
    /// one): the test override, else the most a self-state message
    /// carries before the provider's own limit, which sending re-packs
    /// to ([`super::snapshot::snapshot_budget`]).
    fn queue_budget(&self) -> usize {
        match self
            .snapshot_budget_override
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            0 => super::snapshot::snapshot_budget(None),
            octets => octets,
        }
    }

    /// The queued self-state messages, coalesced for `budget` octets
    /// (module documentation), so a queue whose sending is paused does
    /// not grow by one message per op (bead mimid-hehk.297).
    pub(crate) fn coalesce_self_state_queue(&self, budget: usize) {
        let mut state = self.state();
        if state.self_state_queue.is_empty() {
            return;
        }
        let queue = std::mem::take(&mut state.self_state_queue);
        state.self_state_queue = coalesce(queue, budget);
    }

    /// `op` with its `base` ([`with_base`]), from the self-state table and
    /// this device's ops for the key still queued or not yet back
    /// ([`State::op_pending`]). A queued op counts as a sent one does: the
    /// sending loop keeps the queue's first message there until the
    /// outbox has it, so an op queued meanwhile goes in a message of its
    /// own after it (bead mimid-c8du).
    fn with_base(&self, op: Op) -> Op {
        let in_flight = self.state().op_pending(&Key::of(&op));
        with_base(op, &self.self_state(), in_flight)
    }

    /// What [`Store::set_read_position`] does with its read op: holds it
    /// for the next release with `[self_room] share_reads`, drops it
    /// without ([`crate::self_state::read_timer`]; decisions
    /// mimid-1wgh.226, mimid-1wgh.235).
    pub(crate) fn queue_read(&self, read: &Read) {
        self.hold_read(read);
    }

    /// Coalesces the queued self-state messages ([`coalesce`]) and sends
    /// them, oldest first, into the self room (module documentation). One
    /// that the outbox took, or the hub refused, leaves the queue, except
    /// a refusal for an epoch the room has left, which waits for the next
    /// sync to read the room again; any other error stops the sending,
    /// and the rest waits for the next sync, as does what is left once
    /// [`Store::stopping`]. With `[self_room] enabled` off
    /// the queue is dropped (decision mimid-1wgh.245); with no self room,
    /// or while sending there is paused (`Store::self_room_paused`;
    /// decision mimid-1wgh.249 A), it waits, coalesced before the pause
    /// is checked (bead mimid-hehk.297).
    pub(crate) async fn send_self_state(&self, agent: &mut Agent, report: &mut SyncReport) {
        if self.state().self_state_queue.is_empty() {
            return;
        }
        if !agent.self_room_enabled() {
            let mut state = self.state();
            state.self_state_queue.clear();
            // Nothing merged from the self room while off: no echo comes.
            state.unechoed_ops.clear();
            return;
        }
        let Some(room) = agent.self_room() else {
            return;
        };
        // Coalesced before the pause check: a queue waiting out a pause
        // is bounded too (bead mimid-hehk.297).
        let budget = self.message_budget(agent);
        self.coalesce_self_state_queue(budget);
        // A leaf without this device's SCID is in the room: the queue
        // waits for it to go (decision mimid-1wgh.249 A).
        if self.self_room_paused(agent, &room) {
            return;
        }
        loop {
            // The queue is saved: what is left goes at the next start
            // (decision mimid-1wgh.260).
            if self.stopping() {
                return;
            }
            let Some(next) = self.state().self_state_queue.first().cloned() else {
                return;
            };
            let Some(body) = crate::blobs::unhex(&next.body) else {
                // Only a hand-edited database holds this; it cannot be sent.
                self.state().self_state_queue.remove(0);
                continue;
            };
            let content = match self_state_content(agent.user(), &room, body.clone()) {
                Ok(content) => content,
                Err(error) => {
                    report
                        .problems
                        .push(format!("sending to the self room: {}", with_causes(&error)));
                    return;
                }
            };
            match agent.send_content(&room, &content).await {
                Ok(mimid_agent_core::Sent { message_id, .. })
                | Err(AgentError::Queued { message_id, .. }) => {
                    if next.migration {
                        self.migration_sent(&message_id);
                    }
                    // Its keys hold until it comes back (decisions
                    // mimid-1wgh.258, mimid-1wgh.259).
                    self.state().ops_sent(&body, &message_id);
                }
                // protocol-07 §5.4: the room moved on since this device
                // last read it. Encrypted again at the next sync, after
                // its delivery (mimid_live::code::EPOCH_TOO_OLD).
                Err(AgentError::Refused { code, .. })
                    if code == mimid_agent_core::code::EPOCH_TOO_OLD =>
                {
                    self.want_sync();
                    return;
                }
                Err(refused @ AgentError::Refused { .. }) => report.problems.push(format!(
                    "the self room refused a change: {}",
                    with_causes(&refused)
                )),
                Err(error) => {
                    report
                        .problems
                        .push(format!("sending to the self room: {}", with_causes(&error)));
                    return;
                }
            }
            self.state().self_state_queue.remove(0);
        }
    }
}

/// The mimi-content-10 message carrying the self-state `body` from `me`
/// in `room` (self-room.md §6.2): one part of the self-state media type,
/// disposition `unspecified`, no language, `expires`, `inReplyTo` or
/// topic, and a random salt (§3.3).
pub(crate) fn self_state_content(
    me: &str,
    room: &str,
    body: Vec<u8>,
) -> Result<MimiContent, AgentError> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt)
        .map_err(|_| AgentError::Invalid("no randomness for the salt".to_owned()))?;
    Ok(MimiContent {
        salt,
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: Extensions {
            sender_uri: Some(me.to_owned()),
            room_uri: Some(room.to_owned()),
            other: std::collections::BTreeMap::new(),
        },
        nested_part: NestedPart {
            disposition: Disposition::UNSPECIFIED,
            language: String::new(),
            part: Part::Single {
                content_type: SELF_STATE_MEDIA_TYPE.to_owned(),
                content: body,
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Message, Octets, Room, RoomStatus, Sender};
    use std::collections::BTreeMap;

    fn room(key: &str, uri: &str) -> Room {
        Room {
            key: key.into(),
            uri: uri.into(),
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
        }
    }

    fn message(key: &str, room: &str, seq: u64, accepted_at: u64, id: Option<u8>) -> Message {
        Message {
            key: key.into(),
            room: room.into(),
            seq,
            sender: Sender::User("mimi://a.example/u/bob".into()),
            mimi_id: id.map(|b| Octets([b; 32])),
            aliases: Vec::new(),
            accepted_at,
            received_at: accepted_at,
            sender_msg_id: ulid::Ulid::from_parts(accepted_at, u128::from(seq)).to_string(),
            body: "x".into(),
            body_type: crate::content::BodyType::Plain,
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
            delivery_receipts: BTreeMap::new(),
            ext: BTreeMap::new(),
        }
    }

    fn position(room: &str, message: &str) -> ReadPosition {
        ReadPosition {
            key: "p".to_owned(),
            room: room.to_owned(),
            message: Some(message.to_owned()),
            at: Some(7),
            ext: BTreeMap::new(),
        }
    }

    /// §2.1: a read ending on a notice names the last message before it
    /// with a MessageId, by MessageId and accepted_at; never a store key.
    #[test]
    fn a_read_names_the_last_message_with_a_message_id() {
        let mut state = State::new("mimi://a.example/u/alice");
        state.insert_room(room("R", "mimi://a.example/r/one"));
        state.insert_message(message("m1", "R", 1, 100, Some(1)));
        state.insert_message(message("m2", "R", 2, 200, Some(2)));
        // A notice: no MessageId, later than m2.
        state.insert_message(message("n3", "R", 3, 300, None));
        state.insert_message(message("m4", "R", 4, 400, Some(4)));

        let read = read_op(&state, &position("R", "n3"), 9).unwrap();
        assert_eq!(read.room, "mimi://a.example/r/one");
        assert_eq!(read.accepted_at, 200);
        assert_eq!(read.message_id.0, [2; 32]);
        assert_eq!(read.read_at, 9);

        let read = read_op(&state, &position("R", "m4"), 9).unwrap();
        assert_eq!((read.accepted_at, read.message_id.0), (400, [4; 32]));
    }

    #[test]
    fn no_read_op_without_a_room_record_or_a_named_message() {
        let mut state = State::new("mimi://a.example/u/alice");
        state.insert_message(message("m1", "R", 1, 100, Some(1)));
        assert_eq!(read_op(&state, &position("R", "m1"), 9), None, "no room");
        state.insert_room(room("R", "mimi://a.example/r/one"));
        state.insert_message(message("n0", "R", 0, 50, None));
        assert_eq!(
            read_op(&state, &position("R", "n0"), 9),
            None,
            "only a notice"
        );
    }

    // Bug mimid-pdcx; decision mimid-1wgh.260.

    use crate::self_state::codec::{Block, Contact};

    fn block(user: &str, blocked: bool) -> Op {
        Op::Block(Block {
            user: user.to_owned(),
            blocked,
            base: None,
        })
    }

    fn named(user: &str, name: &str) -> Op {
        Op::Contact(Contact {
            user: user.to_owned(),
            present: true,
            name: Some(name.to_owned()),
            base: None,
        })
    }

    /// One queue entry per op, as the actions queue them.
    fn queued(ops: &[Op], migration: bool) -> Vec<QueuedSelfState> {
        ops.iter()
            .map(|op| {
                QueuedSelfState::new(
                    &SelfState::Ops(vec![op.clone()]).encode().unwrap(),
                    migration,
                )
            })
            .collect()
    }

    fn ops_of(entry: &QueuedSelfState) -> Vec<Op> {
        match SelfState::decode(&crate::blobs::unhex(&entry.body).unwrap()).unwrap() {
            SelfState::Ops(ops) => ops,
            SelfState::Snapshot(_) => panic!("a snapshot"),
        }
    }

    const BOB: &str = "mimi://a.example/u/bob";

    /// Block, rename, unblock: one message, the rename and the unblock,
    /// in the order of each key's last op. A key is matched normalized.
    #[test]
    fn each_keys_last_op_goes_in_one_message() {
        let queue = queued(
            &[
                block(BOB, true),
                named(BOB, "X"),
                block("mimi://A.EXAMPLE/u/bob", false),
            ],
            false,
        );
        let coalesced = coalesce(queue, usize::MAX);
        assert_eq!(coalesced.len(), 1);
        assert!(!coalesced[0].migration);
        assert_eq!(
            ops_of(&coalesced[0]),
            [named(BOB, "X"), block("mimi://A.EXAMPLE/u/bob", false)]
        );
    }

    /// A bulk change: ceil(N / MAX_OPS_PER_MESSAGE) messages, every op
    /// kept in order; and cut at the budget.
    #[test]
    fn a_bulk_change_is_packed() {
        let ops: Vec<Op> = (0..2 * MAX_OPS_PER_MESSAGE + 10)
            .map(|n| named(&format!("mimi://a.example/u/{n:05}"), "Person"))
            .collect();
        let coalesced = coalesce(queued(&ops, false), usize::MAX);
        assert_eq!(coalesced.len(), 3);
        let sent: Vec<Op> = coalesced.iter().flat_map(ops_of).collect();
        assert_eq!(sent, ops);
        assert_eq!(ops_of(&coalesced[0]).len(), MAX_OPS_PER_MESSAGE);

        let small = coalesce(queued(&ops[..10], false), 1);
        assert_eq!(small.len(), 10, "each op over the budget goes alone");
        assert_eq!(
            coalesce(small.clone(), 1),
            small,
            "coalescing again changes nothing"
        );
    }

    /// A migration message is left whole, and no op moves across it.
    #[test]
    fn a_migration_message_ends_a_run() {
        let mut queue = queued(&[block(BOB, true), named(BOB, "X")], false);
        let migration = queued(&[block(BOB, true)], true);
        queue.extend(migration.clone());
        queue.extend(queued(&[block(BOB, false), named(BOB, "Y")], false));
        let coalesced = coalesce(queue, usize::MAX);
        assert_eq!(coalesced.len(), 3);
        assert_eq!(ops_of(&coalesced[0]), [block(BOB, true), named(BOB, "X")]);
        assert_eq!(coalesced[1], migration[0]);
        assert_eq!(ops_of(&coalesced[2]), [block(BOB, false), named(BOB, "Y")]);
        assert!(coalesce(Vec::new(), usize::MAX).is_empty());
    }
}
