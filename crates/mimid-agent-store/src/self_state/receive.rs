//! What [`crate::Store::sync`] does with a message in the user's self room
//! (docs/design/self-room.md §4.2, §6.2, §6.3; bead mimid-7n7n.23.6).
//!
//! A message in a room the agent recognizes as the user's self room
//! (`Agent::is_self_room`) never reaches the record path: no Room record
//! and no Message record is made for it, so no front end and no dump
//! shows it. If `[self_room] enabled` is true (`Agent::self_room_enabled`),
//! its body is decoded ([`super::codec`]) and merged ([`super::merge`])
//! into the store's self-state table, which the sync's save writes in the
//! transaction that acknowledges the delivery. Otherwise it is dropped
//! (decision mimid-1wgh.245).
//!
//! What the merge took is then applied to the records
//! ([`super::apply`]), without queueing anything, so nothing received is
//! sent back. While read positions are not shared (`[self_room]
//! share_reads` off, [`crate::Store::share_reads`]; decision
//! mimid-1wgh.226), read ops and snapshot read entries are left out
//! before the merge: neither merged nor applied.
//!
//! A self-state body in any other room is not looked at here: it goes the
//! record path as a message whose body the device cannot render, and
//! changes no register (§6.3).
//!
//! # Limitations
//!
//! - Ops are taken from every self room the device is in, not only the
//!   one `Agent::self_room` picks: the merge is per entry and does not
//!   depend on order (§4.3, §5; decision mimid-1wgh.246), until the
//!   device leaves the other room ([`super::snapshot`]).
//! - Whether the room is a self room is judged at its current epoch, not
//!   at the epoch the message was sent in. Whether its sender may write
//!   (under did:webvh, its leaf carries this device's SCID:
//!   `mimid_agent_core::self_room::leaf_may_write`; self-room.md §8.1,
//!   decision mimid-1wgh.249) is judged by the sender's binding when the
//!   message was decrypted.

use mimi_content::Part;
use mimid_agent_core::self_room::leaf_may_write;
use mimid_agent_core::uri::normalized_uri;
use mimid_agent_core::{Agent, ReceivedMessage};

use super::codec::{Op, SELF_STATE_MEDIA_TYPE, SelfState, Snapshot, Version, VersionedEntry};
use crate::Store;

/// Which way a self-room message reached the store (bead
/// mimid-hehk.235: this was a `bool`, passed as `false` and `true` on
/// adjacent lines of [`Store::sync`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrived {
    /// `Event::Message`: another of the user's devices sent it.
    FromAnotherDevice,
    /// `Event::Sent`: this device sent it.
    SentHere,
}

impl Store {
    /// Takes `message` if it came in one of the user's self rooms, and
    /// returns whether it did: then the caller makes no record of it. A
    /// self-state body from the user is merged into the self-state table
    /// and applied to the records when the agent has `[self_room]
    /// enabled`, if its leaf may write; anything else is dropped.
    pub(crate) fn take_self_room_message(
        &self,
        agent: &Agent,
        message: &ReceivedMessage,
        arrived: Arrived,
    ) -> bool {
        let sent_here = arrived == Arrived::SentHere;
        if !agent.is_self_room(&message.room).unwrap_or(false) {
            return false;
        }
        // §6.3 and §3.4 item 4: from the user's own leaf only. Recognition
        // has every leaf name the user; this is the sender the agent
        // authenticated.
        if normalized_uri(&message.sender) != normalized_uri(&self.user) {
            dropped("sender_not_user");
            return true;
        }
        // §8.1: under did:webvh, only from a leaf of this device's SCID
        // (decision mimid-1wgh.249). This device's own leaf is one. A
        // received message with no binding (journaled before bindings
        // were kept) is not taken under did:webvh: fail closed.
        let may_write = sent_here
            || match &message.sender_binding {
                Some(binding) => leaf_may_write(agent.did_webvh_scid(), binding),
                None => agent.did_webvh_scid().is_none(),
            };
        if !may_write {
            dropped("leaf_may_not_write");
            return true;
        }
        if !agent.self_room_enabled() {
            dropped("self_room_disabled");
            // Asked for again once switched on (self_state::snapshot).
            self.self_state_missed();
            return true;
        }
        let Some(body) = self_state_body(&message.content.nested_part.part) else {
            dropped("not_self_state");
            return true;
        };
        let decoded = match SelfState::decode(body) {
            Ok(decoded) => decoded,
            Err(error) => {
                // §6.2: dropped whole, logged by kind and not by content;
                // DecodeError carries offsets and counts only.
                tracing::warn!(
                    name: "self_state_not_decoded",
                    error = &error as &dyn std::error::Error,
                    "a self-state message did not decode and was dropped"
                );
                return true;
            }
        };
        let reads = self.share_reads();
        let shared = |op: &Op| reads || !matches!(op, Op::Read(_));
        let merged = match &decoded {
            SelfState::Ops(ops) => {
                let ops: Vec<Op> = ops.iter().filter(|op| shared(op)).cloned().collect();
                self.self_state().apply_ops(
                    Version {
                        accepted_at: message.accepted_at,
                        message_id: message.message_id,
                    },
                    &ops,
                )
            }
            SelfState::Snapshot(snapshot) => {
                let mut table = self.self_state();
                let entries: Vec<VersionedEntry> = snapshot
                    .entries
                    .iter()
                    .filter(|entry| shared(&entry.entry))
                    .cloned()
                    .collect();
                let merged = table.apply_snapshot(&Snapshot {
                    entries: entries.clone(),
                    watermark: snapshot.watermark,
                });
                // Only a snapshot's last message carries the watermark,
                // taken once its entries are in, as the greater of the
                // two (self_state::snapshot; decision mimid-1wgh.242 item
                // 7).
                if let Some(watermark) = snapshot.watermark {
                    table.adopt_watermark(watermark);
                }
                // Judged with the sender's earlier messages of the same
                // series (self_state::snapshot::series; decision
                // mimid-1wgh.257). This device's own are not judged.
                let covers = !sent_here
                    && self.snapshot_series().add(
                        &message.room,
                        &message.sender_key,
                        &snapshot.entries,
                        shared,
                        snapshot.watermark,
                        &table,
                    );
                drop(table);
                self.snapshot_arrived(sent_here, covers);
                merged
            }
        };
        if !merged.applied.is_empty() {
            self.self_state_merged_in(agent, &message.room);
        }
        // If it is this device's, the keys it carried the last op of
        // settle (decisions mimid-1wgh.258, mimid-1wgh.259).
        self.apply_merged(&merged, &message.message_id);
        tracing::debug!(
            applied = merged.applied.len(),
            stale = merged.stale,
            below_watermark = merged.below_watermark,
            refused_full = merged.refused_full,
            evicted = merged.evicted,
            "merged a self-state message"
        );
        true
    }
}

/// The octets of `part` if it is the one part of a self-state message:
/// a single part of media type [`SELF_STATE_MEDIA_TYPE`] (§6.2). Media
/// types compare without case (RFC 2045 §5.1); none takes parameters.
fn self_state_body(part: &Part) -> Option<&[u8]> {
    match part {
        Part::Single {
            content_type,
            content,
        } if content_type.eq_ignore_ascii_case(SELF_STATE_MEDIA_TYPE) => Some(content),
        _ => None,
    }
}

/// Logs a self-room message dropped unmerged, by why.
fn dropped(reason: &'static str) {
    tracing::debug!(reason, "a message in the self room was dropped unmerged");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_self_state_part_is_a_body() {
        let single = |content_type: &str| Part::Single {
            content_type: content_type.to_owned(),
            content: vec![0x82],
        };
        assert_eq!(
            self_state_body(&single(SELF_STATE_MEDIA_TYPE)),
            Some(&[0x82][..])
        );
        assert_eq!(
            self_state_body(&single("Application/VND.mimid.Self-State+CBOR")),
            Some(&[0x82][..])
        );
        assert_eq!(self_state_body(&single("text/plain")), None);
        assert_eq!(
            self_state_body(&single("application/vnd.mimid.self-state+cbor; x=1")),
            None
        );
        assert_eq!(self_state_body(&Part::Null), None);
    }
}
