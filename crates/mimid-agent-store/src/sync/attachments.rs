//! Received attachments (bead mimid-1wgh.14): fetched through the user's
//! server and decrypted (`ProviderHandle::fetch_part`), put in the blob
//! store, and listed in their message with the part's file name (made
//! safe) and media type and the plaintext's size and SHA-256. A fetch
//! that may pass later is kept and retried ([`crate::retry`]).
//!
//! # Limitations
//!
//! - Without a blob store every received attachment is left out.
//! - A received attachment's media type is not checked against its
//!   content, and an invalid one becomes [`FALLBACK_CONTENT_TYPE`].
//! - Attachments are fetched one at a time, without the agent's lock and
//!   over the live stream's connection for attachments (decision
//!   mimid-1wgh.184), so a large one delays no answer on the agent's: a
//!   received attachment between a sync round's two phases
//!   (`Store::prefetch`), a retry after the sync's rounds
//!   (`Store::retry_attachments`). Only an attachment the first phase
//!   did not foresee (`Store::attachments_wanted`) is fetched under the
//!   lock, in the second.
//! - An attachment fetched for a message the second phase does not keep
//!   (one deleted, or a room deleted, between the phases) leaves its blob
//!   unreferenced in the blob store until the sweep, an hour after the
//!   fetch at the earliest ([`crate::Store::sweep_blobs`]); a retry that
//!   arrives after its message was deleted or retracted has its blob
//!   deleted after the save (beads mimid-hehk.291, mimid-hehk.23). A blob fetched is named by
//!   no saved record until the round's save, and is held as in use
//!   (`Store::blobs_in_use`) until a save that writes its records has
//!   succeeded, so neither a chat's deletion, an expiry nor an upload's
//!   eviction by any user's store in the process takes it meanwhile
//!   (bead mimid-hehk.66).

use std::collections::BTreeMap;

use mimi_content::ExternalPart;
use mimid_agent_core::{CallSignal, Event, ReceivedMessage, with_causes};

use super::{SyncReport, now_ms};
use crate::blobs::{hex, is_media_type};
use crate::change::Change;
use crate::content::safe_filename;
use crate::convert::message_ref;
use crate::record::Attachment;
use crate::retry::{MAX_ATTEMPTS, MAX_RETRIES_PER_SYNC, PendingAttachment, delay_after, now_secs};
use crate::store::Store;

/// The most attachments one message carries, sent or received.
/// INVENTED, NOT FROM SPEC.
pub const MAX_ATTACHMENTS_PER_MESSAGE: usize = 8;

/// The media type of a received attachment whose own is not one.
pub const FALLBACK_CONTENT_TYPE: &str = "application/octet-stream";

/// What one fetch gave: the attachment, stored in the blob store, or why
/// not, whether that may pass ([`crate::retry`]), and the server's
/// `retryAfter` in seconds, if it gave one.
pub(crate) type Fetched = Result<Attachment, (String, bool, Option<u64>)>;

/// Attachments fetched between a sync round's two phases, without the
/// agent's lock ([`Store::prefetch`]), by the index of their event in the
/// round's delivery and their number in their message, from 1.
pub(crate) type Prefetched = BTreeMap<(usize, u32), Fetched>;

/// An attachment to fetch before the second phase: its event's index,
/// its number, its room's URI and its part.
pub(crate) type Wanted = (usize, u32, String, ExternalPart);

/// The parts of `received` to fetch when it is stored as a new message:
/// its attachments (session parts are calls, never fetched), and none
/// for an edit, a retraction, a reaction or a call signal, which are
/// never stored as one. The store fetches these when it stores the
/// message (`Store::store_message`), and [`Store::attachments_wanted`]
/// reads them before the round's records are written, so the two agree
/// on which parts a message has to fetch.
pub(crate) fn attachment_parts(received: &ReceivedMessage) -> Vec<&ExternalPart> {
    if received.content.replaces.is_some()
        || received.reactions().is_some()
        || CallSignal::of_content(&received.content).is_some()
    {
        return Vec::new();
    }
    received.attachments()
}

impl Store {
    /// Fetches, opens and stores the attachments `parts` of a message in
    /// `room`. Also returns, by position, the ones whose fetch failed in a
    /// way that may pass, for [`crate::retry`]. Any other failure is
    /// reported in `report.problems` and left out, as are those past
    /// [`MAX_ATTACHMENTS_PER_MESSAGE`] and all of them without a blob
    /// store.
    ///
    /// An attachment fetched before the round's second phase is taken
    /// from `prefetched`, under its event's `index`; one not there is
    /// fetched now.
    pub(crate) async fn fetch_attachments(
        &self,
        room: &str,
        parts: &[&ExternalPart],
        (index, prefetched): (usize, &mut Prefetched),
        report: &mut SyncReport,
    ) -> (Vec<Attachment>, Vec<(u32, ExternalPart, Option<u64>)>) {
        if parts.is_empty() {
            return (Vec::new(), Vec::new());
        }
        if self.blobs.get().is_none() {
            report.problems.push(format!(
                "{room}: {} attachments left out: no blob store",
                parts.len()
            ));
            return (Vec::new(), Vec::new());
        }
        if parts.len() > MAX_ATTACHMENTS_PER_MESSAGE {
            report.problems.push(format!(
                "{room}: {} attachments past the first {MAX_ATTACHMENTS_PER_MESSAGE} left out",
                parts.len() - MAX_ATTACHMENTS_PER_MESSAGE
            ));
        }
        let mut attachments = Vec::with_capacity(parts.len().min(MAX_ATTACHMENTS_PER_MESSAGE));
        let mut retry = Vec::new();
        // Problems name an attachment by its position, not its file name:
        // the daemon logs them, and a file name is message content.
        for (number, part) in (1..).zip(parts.iter().take(MAX_ATTACHMENTS_PER_MESSAGE)) {
            let fetched = match prefetched.remove(&(index, number)) {
                Some(fetched) => fetched,
                None => self.fetch_one(room, part).await,
            };
            match fetched {
                Ok(attachment) => attachments.push(attachment),
                Err((e, true, after)) => {
                    report.problems.push(format!(
                        "{room}: attachment {number} not fetched yet, will retry: {e}"
                    ));
                    retry.push((number, (*part).clone(), after));
                }
                Err((e, false, _)) => report
                    .problems
                    .push(format!("{room}: attachment {number} left out: {e}")),
            }
        }
        (attachments, retry)
    }

    /// The attachments of `events`, a round's delivery, that its second
    /// phase would fetch ([`attachment_parts`]), at most
    /// [`MAX_ATTACHMENTS_PER_MESSAGE`] a message: none without a blob
    /// store, and none of a message the store would not keep as a new
    /// one: from a user this user blocks, in a room deleted here, already
    /// stored or deleted here, or discarded or past its expiry on
    /// arrival (`Store::store_message`).
    ///
    /// Read before the round's records are written, so it may be wrong
    /// either way. An attachment fetched and then not kept leaves its blob
    /// unreferenced in the blob store, for the sweep; one not fetched here is fetched
    /// under the agent's lock in the second phase.
    pub(crate) fn attachments_wanted(&self, events: &[Event]) -> Vec<Wanted> {
        if self.blobs.get().is_none() {
            return Vec::new();
        }
        let now = now_ms();
        let state = self.state();
        let mut wanted = Vec::new();
        for (index, event) in events.iter().enumerate() {
            let (received, sent_here) = match event {
                Event::Message(message) => (&**message, false),
                Event::Sent(message) => (&**message, true),
                _ => continue,
            };
            let parts = attachment_parts(received);
            if parts.is_empty()
                || (!sent_here && state.is_blocked(&received.sender))
                || (state.is_forgotten(&received.room) && !state.is_hidden(&received.room))
            {
                continue;
            }
            if let Some(room) = state.room_of_uri(&received.room) {
                let reference = message_ref(&received.message_id);
                if state.message_of_ref(room, &reference).is_some()
                    || state.reaction_of_ref(room, &reference).is_some()
                    || state.is_deleted(room, &reference)
                {
                    continue;
                }
            }
            let kept = match crate::expiry::received(&received.content, now) {
                crate::expiry::Received::Expiry(expiry, _) => {
                    !expiry.sender_expires_at.is_some_and(|at| at <= now)
                }
                crate::expiry::Received::Discard(_) => false,
            };
            if !kept {
                continue;
            }
            for (number, part) in (1..).zip(parts.into_iter().take(MAX_ATTACHMENTS_PER_MESSAGE)) {
                wanted.push((index, number, received.room.clone(), part.clone()));
            }
        }
        wanted
    }

    /// Fetches `wanted` one at a time into the blob store, without the
    /// agent's lock (bead mimid-1wgh.177.1.40, plan C2): what the round's
    /// second phase then puts in its messages.
    pub(crate) async fn prefetch(&self, wanted: Vec<Wanted>) -> Prefetched {
        let mut prefetched = Prefetched::new();
        for (index, number, room, part) in wanted {
            let fetched = self.fetch_one(&room, &part).await;
            prefetched.insert((index, number), fetched);
        }
        prefetched
    }

    /// Fetches, opens and stores one attachment. The error says whether it
    /// may pass ([`crate::retry`]; a blob store write failure may).
    async fn fetch_one(&self, room: &str, part: &ExternalPart) -> Fetched {
        let Some(blobs) = self.blobs.get().cloned() else {
            return Err(("no blob store".to_owned(), false, None));
        };
        let plaintext = self.provider().fetch_part(room, part).await.map_err(|e| {
            (
                with_causes(&e),
                crate::retry::may_pass(&e),
                crate::retry::retry_after(&e),
            )
        })?;
        let (info, held) = crate::store::offload(move || blobs.put_held(&plaintext))
            .await
            .map_err(|e| (with_causes(&e), true, None))?;
        self.fetched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(held);
        let media_type = if is_media_type(&part.content_type) {
            part.content_type.clone()
        } else {
            FALLBACK_CONTENT_TYPE.to_owned()
        };
        Ok(Attachment {
            blob_id: info.id.to_string(),
            file_name: safe_filename(&part.filename),
            media_type,
            size: info.size,
            sha256: hex(&info.sha256),
        })
    }

    /// Fetches again up to [`MAX_RETRIES_PER_SYNC`] pending attachments
    /// that are due; one that arrives is added to its message. Returns
    /// whether the pending list or a message changed.
    ///
    /// Runs without the agent's lock (bead mimid-1wgh.177.1.40, plan C1):
    /// each fetch goes through the provider handle, and what it brings is
    /// recorded under the state lock against the records as they are
    /// then: what a fetch brings is used only if its entry is still on
    /// the list, so a message deleted or retracted while the fetch was on
    /// its way stays without the file (bead mimid-hehk.23), and the file
    /// goes after the save (`Store::drop_blobs`).
    pub(crate) async fn retry_attachments(
        &self,
        report: &mut SyncReport,
        changes: &mut Vec<Change>,
    ) -> bool {
        let now = now_secs();
        let due: Vec<PendingAttachment> = self
            .state()
            .pending_attachments
            .iter()
            .filter(|p| p.next_try <= now)
            .take(MAX_RETRIES_PER_SYNC)
            .cloned()
            .collect();
        if due.is_empty() {
            return false;
        }
        for entry in due {
            let (room, number) = (entry.room.clone(), entry.number);
            let outcome = match entry.part.external_part() {
                None => Err(("the kept part is damaged".to_owned(), false, None)),
                Some(part) => self.fetch_one(&room, &part).await,
            };
            let mut state = self.state();
            // Gone from the list meanwhile (the message retracted or
            // deleted, bead mimid-hehk.23): the outcome is dropped, a
            // fetched file after the save (bead mimid-hehk.291).
            let Some(index) = state.pending_attachments.iter().position(|p| *p == entry) else {
                if let Ok(attachment) = outcome {
                    self.drop_blobs(
                        crate::store::blobs_of(std::slice::from_ref(&attachment)),
                        std::time::SystemTime::now(),
                    );
                }
                continue;
            };
            // The entry leaves the list unless it is kept for another try.
            let mut keep = None;
            match outcome {
                Ok(attachment) => {
                    // None: the message went without taking its entry,
                    // and the file goes after the save.
                    if let Some(message) = state.messages.get_mut(&entry.message) {
                        message.attachments.push(attachment);
                        changes.push(Change::MessageChanged(entry.message.clone()));
                        report.attachments_retried += 1;
                    } else {
                        self.drop_blobs(
                            crate::store::blobs_of(std::slice::from_ref(&attachment)),
                            std::time::SystemTime::now(),
                        );
                    }
                }
                Err((e, true, after)) if entry.attempts + 1 < MAX_ATTEMPTS => {
                    let attempts = entry.attempts + 1;
                    keep = Some(PendingAttachment {
                        attempts,
                        next_try: now.saturating_add(delay_after(attempts, after)),
                        ..entry.clone()
                    });
                    report.problems.push(format!(
                        "{room}: attachment {number} still not fetched, will retry: {e}"
                    ));
                }
                Err((e, _, _)) => report
                    .problems
                    .push(format!("{room}: attachment {number} given up: {e}")),
            }
            match keep {
                Some(updated) => state.pending_attachments[index] = updated,
                None => {
                    state.pending_attachments.remove(index);
                }
            }
        }
        true
    }
}
