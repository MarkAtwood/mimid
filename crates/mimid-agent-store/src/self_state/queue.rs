//! The self-state ops this device's user makes, on their way to the self
//! room (docs/design/self-room.md §5.3, §6.2; bead mimid-7n7n.23.7;
//! INVENTED, NOT FROM SPEC: decision mimid-1wgh.248).
//!
//! A user action that changes shared state ([`Store::block_person`],
//! [`Store::add_person`], [`Store::rename_person`],
//! [`Store::forget_person`]) changes the record at once, as before, and
//! queues one Ops message holding its one op in
//! [`crate::State::self_state_queue`], saved with the records. The next
//! [`Store::sync`] round, once it has read the agent's delivery, sends
//! each queued message, oldest first, into the self room through the
//! agent's outbox (`Agent::send_content`), and drops it from the queue
//! once the outbox has it; the round's save writes the queue. The message comes back
//! through the journal as this device's own, and the merge records its
//! hub version against the key ([`crate::self_state::receive`]).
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
//! # Limitations
//!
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

use mimi_content::{Disposition, Extensions, MimiContent, NestedPart, Part};
use mimid_agent_core::{Agent, AgentError};
use serde::{Deserialize, Serialize};

use super::codec::{Op, Read, SELF_STATE_MEDIA_TYPE, SelfState};
use crate::record::ReadPosition;
use crate::state::State;
use crate::store::Store;
use crate::sync::SyncReport;

/// One Ops message waiting to be sent into the self room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueuedSelfState {
    /// The encoded `SelfState` (§6.2), in lowercase hex.
    pub body: String,
    /// A message of this device's migration ([`super::migrate`]), whose
    /// MessageId is noted when sent, so that its echo is known.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub migration: bool,
}

/// The read op for `position`, read at `read_at` (§2.1, §5.2): its room
/// by URI and the message by its hub `accepted_at` and MIMI MessageId,
/// never by store key, which means nothing on another device. A position
/// on a message without a MessageId (a notice of the agent's) names the
/// last message of the room before it that has one. `None` if the room is
/// not a room record, or no message up to the position has a MessageId.
#[must_use]
pub fn read_op(state: &State, position: &ReadPosition, read_at: u64) -> Option<Read> {
    let room = state.rooms.get(&position.room)?;
    let last = state.messages.get(position.message.as_ref()?)?;
    let upto = (last.accepted_at, last.seq);
    let named = state
        .messages
        .values()
        .filter(|m| m.room == position.room && (m.accepted_at, m.seq) <= upto)
        .filter_map(|m| m.mimi_id.map(|id| (m.accepted_at, m.seq, id)))
        .max_by_key(|(accepted_at, seq, _)| (*accepted_at, *seq))?;
    Some(Read {
        room: room.uri.clone(),
        accepted_at: named.0,
        message_id: mimi_content::MessageId(named.2.0),
        read_at,
    })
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
        self.state().self_state_queue.push(QueuedSelfState {
            body: crate::blobs::hex(&body),
            migration: false,
        });
        self.want_sync();
    }

    /// What [`Store::set_read_position`] does with its read op: holds it
    /// for the next release with `[self_room] share_reads`, drops it
    /// without ([`crate::self_state::read_timer`]; decisions
    /// mimid-1wgh.226, mimid-1wgh.235).
    pub(crate) fn queue_read(&self, read: &Read) {
        self.hold_read(read);
    }

    /// Sends the queued self-state messages, oldest first, into the self
    /// room (module documentation). One that the outbox took, or the hub
    /// refused, leaves the queue, except a refusal for an epoch the room
    /// has left, which waits for the next sync to read the room again; any
    /// other error stops the sending, and the rest waits for the next
    /// sync. With `[self_room] enabled` off
    /// the queue is dropped (decision mimid-1wgh.245); with no self room,
    /// or while sending there is paused (`Store::self_room_paused`;
    /// decision mimid-1wgh.249 A), it waits.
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
        // A leaf without this device's SCID is in the room: the queue
        // waits for it to go (decision mimid-1wgh.249 A).
        if self.self_room_paused(agent, &room) {
            return;
        }
        loop {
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
                        .push(format!("sending to the self room: {error}"));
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
                Err(AgentError::Refused { reason, .. }) if reason == "epochTooOld" => {
                    self.want_sync();
                    return;
                }
                Err(refused @ AgentError::Refused { .. }) => report
                    .problems
                    .push(format!("the self room refused a change: {refused}")),
                Err(error) => {
                    report
                        .problems
                        .push(format!("sending to the self room: {error}"));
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
            parent: None,
            call: false,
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
            expiry: Default::default(),
            read_at: None,
            delivery: Default::default(),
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
}
