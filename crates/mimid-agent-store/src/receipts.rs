//! MIMI message status reports: read receipts and delivery receipts
//! (draft-mahy-mimi-message-status-02; draft-atwood-jmap-chat-mimi-00
//! §Message Status; decision mimid-1wgh.11.11.4).
//!
//! A status report is not a chat message: the store's receive path
//! hands it here before ordinary message storage, and no
//! [`Message`](crate::record::Message) record is made for it. A report from another member about a message this user
//! sent fills that message's
//! [`delivery_receipts`](crate::record::Message::delivery_receipts);
//! a report from another of the user's clients sets the owner's
//! [`read_at`](crate::record::Message::read_at) on a received message;
//! the device's own echo is ignored.
//!
//! Reading a received message queues a `read` report in
//! [`State::pending_receipts`]. [`Store::sync`] sends each room's queue
//! as one silent `application/mimi-message-status` message, after the
//! Chat's `receiptSharing` and the room's `status_notification_policy`
//! allow it.
//!
//! # Limitations
//!
//! - Delivered reports (status 1) are applied when received but are not
//!   generated in this milestone (decision mimid-1wgh.11.11.4).
//! - The account-level `PresenceStatus.receiptSharing` preference is not
//!   implemented; absent the Chat's own override, it is the JMAP
//!   default true (decision mimid-1wgh.11.11.4).
//! - A status report carries no timestamp, so the time recorded is when
//!   it arrived here (draft-atwood-jmap-chat-mimi-00 §Message Status).
//! - Reports are applied in arrival order; a later report for the same
//!   message and member replaces the earlier state (decision
//!   mimid-1wgh.11.11.4).
//! - An own-client report is the cross-device read signal, so it is
//!   applied whatever `[self_room] share_reads` says, and it runs the
//!   same read-rule processing as a read made here. It queues no new
//!   MIMI report: the client that read the message already sent one.

use std::collections::BTreeMap;

use mimi_content::{
    Extensions, MESSAGE_STATUS_CONTENT_TYPE, MessageId, MessageStatus, MessageStatusReport,
    MimiContent, NestedPart, Part,
};
use mimi_room_policy::Optionality;
use mimid_agent_core::{Agent, AgentError, ReceivedMessage, RequestOutcome, with_causes};

use crate::change::Change;
use crate::record::{PendingReceipt, Sender};
use crate::state::State;
use crate::store::Store;
use crate::sync::{SyncReport, now_ms};

/// The most read receipts waiting to be sent, across all rooms. A
/// device that reads faster than its provider sends is bounded here:
/// past it, the oldest pending receipt is dropped for the newest.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.11.11.4).
pub const MAX_PENDING_RECEIPTS: usize = 1024;

/// The status of a read report (draft-mahy-mimi-message-status-02 §3).
const READ: u8 = 2;

/// A `pendingReceipts` meta row as a bounded vector: the deserialiser
/// stops keeping entries at [`MAX_PENDING_RECEIPTS`], so a row written
/// by another build cannot make the store allocate without bound.
#[derive(Debug)]
pub(crate) struct BoundedPendingReceipts(pub Vec<PendingReceipt>);

impl<'de> serde::Deserialize<'de> for BoundedPendingReceipts {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Bounded(core::marker::PhantomData<PendingReceipt>);
        impl<'de> serde::de::Visitor<'de> for Bounded {
            type Value = Vec<PendingReceipt>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("an array of pending read receipts")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut kept = Vec::new();
                while let Some(pending) = seq.next_element::<PendingReceipt>()? {
                    if kept.len() < MAX_PENDING_RECEIPTS {
                        kept.push(pending);
                    }
                }
                Ok(kept)
            }
        }
        deserializer
            .deserialize_seq(Bounded(core::marker::PhantomData))
            .map(Self)
    }
}

/// Whether `room` shares read receipts: its Chat's JMAP `receiptSharing`
/// override, default true (the account-level PresenceStatus preference
/// is not implemented; decision mimid-1wgh.11.11.4).
#[must_use]
pub fn receipt_sharing(room: &crate::record::Room) -> bool {
    room.ext
        .get("jmap")
        .and_then(|jmap| jmap.get("receiptSharing"))
        .and_then(serde_json::Value::as_bool)
        != Some(false)
}

impl Store {
    /// Handles `received` if it is a message status report. Returns
    /// whether it was one; a status report is never stored as a
    /// [`Message`](crate::record::Message), and a malformed one is a
    /// problem of the sync.
    pub(crate) fn take_status_report(
        &self,
        received: &ReceivedMessage,
        sent_here: bool,
        report: &mut SyncReport,
        changes: &mut Vec<Change>,
    ) -> bool {
        let Some(decoded) = received.status_report() else {
            return false;
        };
        let statuses = match decoded {
            Ok(report) => report,
            Err(error) => {
                // The content is not kept, not even as a message: the
                // sender may be trying to make a malformed report look
                // like content (draft-mahy-mimi-message-status-02 §6).
                report.problems.push(format!(
                    "{}: a malformed message status report: {error}",
                    received.room
                ));
                return true;
            }
        };
        // This device's own report coming back through the fanout is
        // not another client's read and must not be applied twice.
        if sent_here {
            return true;
        }
        if received.sender == self.user {
            self.apply_own_read_report(received, &statuses);
        } else {
            self.apply_member_report(received, &statuses, changes);
        }
        true
    }

    /// A report from another of the user's clients: only `read` is the
    /// owner's own read state (draft-atwood-jmap-chat-mimi-00 §Message
    /// Status). Other statuses change nothing. The MIMI report is itself
    /// the cross-device read signal, so it does not depend on
    /// `[self_room] share_reads`, which governs the separate self-state
    /// mechanism; and it queues no new report, since the client that
    /// read the message already sent one.
    fn apply_own_read_report(&self, received: &ReceivedMessage, statuses: &MessageStatusReport) {
        let now = now_ms();
        let mut keys = {
            let state = self.state();
            let Some(room) = state.room_of_uri(&received.room).cloned() else {
                return;
            };
            statuses
                .statuses
                .iter()
                .filter(|entry| entry.status == MessageStatus::Read)
                .filter_map(|entry| {
                    let reference = crate::convert::message_ref(&entry.message_id);
                    state.message_of_ref(&room, &reference).cloned()
                })
                .filter(|key| {
                    state.messages().get(key).is_some_and(|message| {
                        matches!(&message.sender, Sender::User(sender) if *sender != self.user)
                            && message.read_at.is_none()
                    })
                })
                .collect::<Vec<_>>()
        };
        keys.sort();
        keys.dedup();
        for key in keys {
            // The read rule is the same as for a read made here: a
            // burn-on-read message is deleted now, and one that expires
            // after reading gets its deadline (decision
            // mimid-1wgh.11.11.4).
            self.mark_read_without_receipt(&key, now, "displayed");
        }
    }

    /// A report from another member: only messages the user sent get a
    /// `deliveryReceipts` entry. Delivered is a delivery acknowledgement,
    /// not a read receipt, so it is applied whether or not the Chat's
    /// `receiptSharing` is false; the read state is applied only when it
    /// is true (decision mimid-1wgh.11.11.4 notes).
    fn apply_member_report(
        &self,
        received: &ReceivedMessage,
        statuses: &MessageStatusReport,
        changes: &mut Vec<Change>,
    ) {
        let now = now_ms();
        let mut state = self.state();
        let Some(room) = state.room_of_uri(&received.room).cloned() else {
            return;
        };
        let shares_read_state = state.rooms().get(&room).is_none_or(receipt_sharing);
        let mut reporter: Option<crate::record::Key> = None;
        let mut changed = Vec::new();
        for entry in &statuses.statuses {
            if !matches!(
                entry.status,
                MessageStatus::Delivered | MessageStatus::Read | MessageStatus::Unread
            ) {
                continue;
            }
            // An unread changes only the read state, which the Chat
            // does not share.
            if entry.status == MessageStatus::Unread && !shares_read_state {
                continue;
            }
            let reference = crate::convert::message_ref(&entry.message_id);
            let Some(key) = state.message_of_ref(&room, &reference).cloned() else {
                // Unresolved, or another room's message: ignored
                // (draft-atwood-jmap-chat-mimi-00 §Message Status;
                // wg bead mimid-1wgh.44.33).
                continue;
            };
            let sender_is_owner = state.messages().get(&key).is_some_and(
                |message| matches!(&message.sender, Sender::User(sender) if *sender == self.user),
            );
            if !sender_is_owner {
                continue;
            }
            let reporter = match &reporter {
                Some(key) => key.clone(),
                None => {
                    let key = self.person_for(&mut state, &received.sender, changes);
                    reporter = Some(key.clone());
                    key
                }
            };
            let Some(message) = state.message_mut(&key) else {
                continue;
            };
            // An unread with no earlier receipt has nothing to clear
            // and does not make an empty entry.
            if entry.status == MessageStatus::Unread
                && !message.delivery_receipts.contains_key(&reporter)
            {
                continue;
            }
            let receipt = message.delivery_receipts.entry(reporter).or_default();
            let before = receipt.clone();
            match entry.status {
                // The report carries no time: the receipt says when
                // the report arrived (jmap-chat-mimi §Message Status).
                // A later delivered does not move the first delivery.
                MessageStatus::Delivered => {
                    if receipt.delivered_at.is_none() {
                        receipt.delivered_at = Some(now);
                    }
                }
                MessageStatus::Read => {
                    if receipt.delivered_at.is_none() {
                        receipt.delivered_at = Some(now);
                    }
                    if shares_read_state {
                        receipt.read_at = Some(now);
                        receipt.read_disposition = Some("displayed".to_owned());
                    }
                }
                MessageStatus::Unread => {
                    receipt.read_at = None;
                    receipt.read_disposition = None;
                }
                _ => unreachable!("filtered above"),
            }
            if *receipt != before {
                changed.push(key);
            }
        }
        drop(state);
        self.record(changed.into_iter().map(Change::MessageChanged));
    }

    /// Queues a read receipt for the message `message_key`, if it is one
    /// the user received, it has a MIMI ID, this is its first read, and
    /// the Chat shares receipts. Returns whether anything was queued.
    ///
    /// `state` is the store's state with the message in it, and the
    /// message's first read has just been recorded.
    pub(crate) fn enqueue_read_receipt(&self, state: &mut State, message_key: &str) -> bool {
        let Some(message) = state.messages().get(message_key) else {
            return false;
        };
        if !matches!(&message.sender, Sender::User(sender) if *sender != self.user) {
            return false;
        }
        let Some(mimi_id) = message.mimi_id else {
            return false;
        };
        let room_key = message.room.clone();
        let Some(room) = state.rooms().get(&room_key) else {
            return false;
        };
        if !receipt_sharing(room) {
            return false;
        }
        let room_uri = room.uri.clone();
        if state.pending_receipts.iter().any(|pending| {
            pending.room == room_uri && pending.message == mimi_id && pending.status == READ
        }) {
            return false;
        }
        let mut salt = [0u8; 16];
        if let Err(error) = getrandom::fill(&mut salt) {
            tracing::warn!(
                name: "agent_receipt_random_failed",
                error = %error,
                "no read receipt was queued: no randomness for its salt"
            );
            return false;
        }
        // The bound counts every room: the oldest goes first.
        if state.pending_receipts.len() >= MAX_PENDING_RECEIPTS {
            state.pending_receipts.remove(0);
        }
        state.pending_receipts.push(PendingReceipt {
            room: room_uri,
            message: mimi_id,
            status: READ,
            salt: crate::record::Octets(salt),
        });
        true
    }

    /// Sends the pending read receipts, one silent MIMI status message
    /// per room. A room whose Chat has `receiptSharing` false or whose
    /// `status_notification_policy` forbids read receipts drops its
    /// queue. A send the agent accepted, or that is queued in its
    /// outbox, removes its entries; a refusal or missing room drops
    /// them; a transient failure leaves them for the next sync.
    ///
    /// Returns whether any entry was removed, for the caller to save.
    pub(crate) async fn send_pending_receipts(
        &self,
        agent: &mut Agent,
        report: &mut SyncReport,
    ) -> bool {
        let mut by_room: BTreeMap<String, Vec<PendingReceipt>> = BTreeMap::new();
        for pending in self.state().pending_receipts.clone() {
            by_room
                .entry(pending.room.clone())
                .or_default()
                .push(pending);
        }
        let mut removed = false;
        for (room_uri, batch) in by_room {
            let Some(room_key) = self.state().room_of_uri(&room_uri).cloned() else {
                self.drop_pending_receipts(&batch);
                removed = true;
                continue;
            };
            if self
                .state()
                .rooms()
                .get(&room_key)
                .is_none_or(|room| !receipt_sharing(room))
            {
                self.drop_pending_receipts(&batch);
                removed = true;
                continue;
            }
            if agent
                .status_notification_policy(&room_uri)
                .is_some_and(|policy| policy.read_receipts == Optionality::Forbidden)
            {
                self.drop_pending_receipts(&batch);
                removed = true;
                continue;
            }
            let statuses = batch
                .iter()
                .map(|pending| mimi_content::PerMessageStatus {
                    message_id: MessageId(pending.message.0),
                    status: MessageStatus::from_u8(pending.status),
                })
                .collect();
            let content = MimiContent {
                // A salt made when the first entry was queued: fresh
                // for this report, and stable while this batch waits.
                salt: batch[0].salt.0,
                replaces: None,
                topic_id: Vec::new(),
                expires: None,
                in_reply_to: None,
                mimi_extensions: Extensions {
                    sender_uri: Some(self.user.clone()),
                    room_uri: Some(room_uri.clone()),
                    other: BTreeMap::new(),
                },
                nested_part: NestedPart {
                    disposition: mimi_content::Disposition::UNSPECIFIED,
                    language: String::new(),
                    part: Part::Single {
                        content_type: MESSAGE_STATUS_CONTENT_TYPE.to_owned(),
                        content: MessageStatusReport::new(statuses).encode(),
                    },
                },
            };
            match agent.send_content_with(&room_uri, &content, true).await {
                Ok(_) | Err(AgentError::Queued { .. }) => {
                    // Accepted by the agent: its outbox owns the report
                    // now, even when the hub has not accepted it yet.
                    self.drop_pending_receipts(&batch);
                    removed = true;
                }
                Err(AgentError::NoSuchRoom(_)) => {
                    self.drop_pending_receipts(&batch);
                    removed = true;
                }
                Err(error) if error.request_outcome() == RequestOutcome::Refused => {
                    report.problems.push(format!(
                        "{room_uri}: the read receipt was refused: {}",
                        with_causes(&error)
                    ));
                    self.drop_pending_receipts(&batch);
                    removed = true;
                }
                Err(error) => {
                    // It may have reached the provider: keep the whole
                    // batch, so the next sync sends it again rather
                    // than losing the receipt.
                    report.problems.push(format!(
                        "{room_uri}: sending the read receipt: {}",
                        with_causes(&error)
                    ));
                }
            }
        }
        removed
    }

    /// Removes exactly `batch` from the pending receipts, leaving any
    /// entries a front end queued while the send was in flight.
    fn drop_pending_receipts(&self, batch: &[PendingReceipt]) {
        self.state()
            .pending_receipts
            .retain(|pending| !batch.contains(pending));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_pending_receipts_row_is_bounded_while_it_is_read() {
        let rows: Vec<serde_json::Value> = (0..MAX_PENDING_RECEIPTS + 5)
            .map(|n| {
                json!({
                    "room": format!("mimi://a.example/r/{n}"),
                    "message": "01".repeat(32),
                    "status": 2,
                    "salt": "02".repeat(16),
                })
            })
            .collect();
        let bounded: BoundedPendingReceipts =
            serde_json::from_value(serde_json::Value::Array(rows)).unwrap();
        assert_eq!(bounded.0.len(), MAX_PENDING_RECEIPTS);
    }
}
