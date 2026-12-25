//! Received attachments (bead mimid-1wgh.14): fetched through the user's
//! server and decrypted (`ProviderHandle::fetch_part`), put in the blob
//! store, and listed in their message with the part's file name (made
//! safe) and media type and the plaintext's size and SHA-256. A fetch
//! that may pass later is kept and retried ([`crate::retry`]).
//!
//! An emoji reaction (text at disposition `reaction`) is kept on its
//! target message, not stored as a message. A MIMI media reaction
//! (mimi-content-10 §5.3: a reaction of any other media type) is stored
//! as a reply with its media as attachments
//! (draft-atwood-jmap-chat-mimi-00 §Reactions; decision mimid-1wgh.388).
//! Its external media takes the fetch path above; its inline non-text
//! media is put in the blob store in the round's second phase, held
//! until the save that writes the message.
//!
//! # Limitations
//!
//! - Without a blob store every received attachment, and every inline
//!   media part of a media reaction, is left out.
//! - A received attachment's media type is not checked against its
//!   content, and an invalid one becomes [`FALLBACK_CONTENT_TYPE`].
//! - Inline media of a media reaction is stored under the agent's lock
//!   in the second phase, because it needs no fetch; a large inline
//!   part delays that save, though one over [`crate::blobs::MAX_ATTACHMENT_LEN`]
//!   is left out with a problem rather than written.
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
//!   no saved record until its batch's save, and is held as in use
//!   (`Store::blobs_in_use`) until a save that writes its records has
//!   succeeded, so neither a chat's deletion, an expiry nor an upload's
//!   eviction by any user's store in the process takes it meanwhile
//!   (bead mimid-hehk.66).

use std::collections::BTreeMap;

use mimi_content::{AvMetadataEntry, ExternalPart, MimiContent, NestedPart, Part};
use mimid_agent_core::{CallSignal, Event, ReceivedMessage, with_causes};

use super::{SyncReport, now_ms};
use crate::blobs::{BlobInfo, hex, is_media_type};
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

/// The AV metadata hints of one attachment (draft-mahy-mimi-av-metadata
/// -02 §3), as the sender claimed them. They are presentation hints
/// only: never used to fetch or allocate. `alt` is the entry's
/// accessibility text (decision mimid-1wgh.387).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AttachmentHints {
    pub(crate) width: Option<u64>,
    pub(crate) height: Option<u64>,
    pub(crate) duration: Option<u64>,
    pub(crate) alt: Option<String>,
}

impl AttachmentHints {
    fn of_entry(entry: &AvMetadataEntry) -> Self {
        Self {
            width: entry.width,
            height: entry.height,
            duration: entry.duration,
            alt: entry.accessibility_text.clone(),
        }
    }

    fn of_pending(entry: &PendingAttachment) -> Self {
        Self {
            width: entry.width,
            height: entry.height,
            duration: entry.duration,
            alt: entry.alt.clone(),
        }
    }

    /// Puts the hints on a fetched attachment.
    fn apply(&self, attachment: &mut Attachment) {
        attachment.width = self.width;
        attachment.height = self.height;
        attachment.duration = self.duration;
        attachment.alt = self.alt.clone();
    }

    /// Puts the hints on a retry entry.
    pub(crate) fn apply_to_pending(&self, entry: &mut PendingAttachment) {
        entry.width = self.width;
        entry.height = self.height;
        entry.duration = self.duration;
        entry.alt = self.alt.clone();
    }
}

/// The AV metadata hints of `content`, by the part index each entry
/// names. Invalid AV metadata is ignored: it never fails the message
/// (decision mimid-1wgh.44.46). The first entry for a part wins.
pub(crate) fn av_hints(content: &MimiContent) -> BTreeMap<u16, AttachmentHints> {
    let mut hints = BTreeMap::new();
    let Ok(Some(metadata)) = content.av_metadata() else {
        return hints;
    };
    for entry in &metadata.entries {
        hints
            .entry(entry.part_index)
            .or_insert_with(|| AttachmentHints::of_entry(entry));
    }
    hints
}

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
/// its attachments with their depth-first part indices (session parts
/// are calls, never fetched), and none for an edit, a retraction, an
/// emoji reaction or a call signal, which are never stored as one. A
/// media reaction is stored as a reply, so its external media is here.
/// The store fetches these when it stores the message
/// (`Store::store_message`),
/// and [`Store::attachments_wanted`] reads them before the round's
/// records are written, so the two agree on which parts a message has
/// to fetch. The indices name the AV metadata entries that apply.
pub(crate) fn attachment_parts(received: &ReceivedMessage) -> Vec<(u16, &ExternalPart)> {
    if received.content.replaces.is_some()
        || received.reactions().is_some()
        || CallSignal::of_content(&received.content).is_some()
    {
        return Vec::new();
    }
    received.attachments_with_indices()
}

/// The inline media parts of a media reaction, stored in `blobs` and
/// held in `fetched` until the save that writes their message. Split
/// from [`Store::store_inline_media`] so the failure paths (no blob
/// store, a part over the blob cap) are testable without a store.
async fn store_inline_parts(
    blobs: Option<&crate::blobs::BlobStore>,
    fetched: &std::sync::Mutex<Vec<crate::blobs::Held>>,
    room: &str,
    parts: &[(u16, &NestedPart)],
    already: usize,
    hints: &BTreeMap<u16, AttachmentHints>,
    report: &mut SyncReport,
) -> Vec<Attachment> {
    let inline: Vec<(u16, &str, &[u8])> = parts
        .iter()
        .filter_map(|(index, part)| match &part.part {
            Part::Single {
                content_type,
                content,
            } if !content_type.to_ascii_lowercase().starts_with("text/") => {
                Some((*index, content_type.as_str(), content.as_slice()))
            }
            _ => None,
        })
        .collect();
    if inline.is_empty() {
        return Vec::new();
    }
    let Some(blobs) = blobs else {
        report.problems.push(format!(
            "{room}: {} inline media parts left out: no blob store",
            inline.len()
        ));
        return Vec::new();
    };
    let room_for = MAX_ATTACHMENTS_PER_MESSAGE.saturating_sub(already);
    if inline.len() > room_for {
        report.problems.push(format!(
            "{room}: {} inline media parts past the first {MAX_ATTACHMENTS_PER_MESSAGE} left out",
            inline.len() - room_for
        ));
    }
    let mut attachments = Vec::with_capacity(inline.len().min(room_for));
    for (number, (part_index, content_type, content)) in
        (already + 1..).zip(inline.into_iter().take(room_for))
    {
        let part_hints = hints.get(&part_index).cloned().unwrap_or_default();
        let stored = {
            let blobs = blobs.clone();
            let content = content.to_vec();
            crate::store::offload(move || blobs.put_held(&content)).await
        };
        match stored {
            Ok((info, held)) => {
                // A `Vec` push leaves the vector valid if it panics,
                // so a poisoned lock still guards a usable hold list.
                fetched
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(held);
                let mut attachment = Attachment {
                    blob_id: info.id.to_string(),
                    file_name: safe_filename(""),
                    media_type: if is_media_type(content_type) {
                        content_type.to_owned()
                    } else {
                        FALLBACK_CONTENT_TYPE.to_owned()
                    },
                    size: info.size,
                    sha256: hex(&info.sha256),
                    width: None,
                    height: None,
                    duration: None,
                    alt: None,
                };
                part_hints.apply(&mut attachment);
                attachments.push(attachment);
            }
            Err(error) => report.problems.push(format!(
                "{room}: inline media {number} left out: {}",
                with_causes(&error)
            )),
        }
    }
    attachments
}

/// The Attachment `info` names for `part`: its file name made safe, its
/// media type (or the fallback), and the plaintext's size and digest.
/// Whether the plaintext came from the network or the receiver index.
fn attachment_of(part: &ExternalPart, info: &BlobInfo) -> Attachment {
    let media_type = if is_media_type(&part.content_type) {
        part.content_type.clone()
    } else {
        FALLBACK_CONTENT_TYPE.to_owned()
    };
    Attachment {
        blob_id: info.id.to_string(),
        file_name: safe_filename(&part.filename),
        media_type,
        size: info.size,
        sha256: hex(&info.sha256),
        // The hints are applied by the caller, which knows the part's
        // index; a fetch on its own has none.
        width: None,
        height: None,
        duration: None,
        alt: None,
    }
}

impl Store {
    /// Stores the inline media parts of a MIMI media reaction
    /// (`received.media_reaction_parts`) in the blob store, each held
    /// until the save that writes the message, as a fetched attachment
    /// is (`Store::fetch_one`). Returns their [`Attachment`] records.
    ///
    /// `already` is how many external attachment parts the message has,
    /// which with these counts towards [`MAX_ATTACHMENTS_PER_MESSAGE`].
    /// A part that cannot be stored is reported and left out; the
    /// message is still stored (decision mimid-1wgh.388).
    pub(crate) async fn store_inline_media(
        &self,
        room: &str,
        parts: &[(u16, &NestedPart)],
        already: usize,
        hints: &BTreeMap<u16, AttachmentHints>,
        report: &mut SyncReport,
    ) -> Vec<Attachment> {
        store_inline_parts(
            self.blobs.get(),
            &self.fetched,
            room,
            parts,
            already,
            hints,
            report,
        )
        .await
    }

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
        parts: &[(u16, &ExternalPart)],
        hints: &BTreeMap<u16, AttachmentHints>,
        (index, prefetched): (usize, &mut Prefetched),
        report: &mut SyncReport,
    ) -> (
        Vec<Attachment>,
        Vec<(u32, ExternalPart, AttachmentHints, Option<u64>)>,
    ) {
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
        for (number, (part_index, part)) in
            (1..).zip(parts.iter().copied().take(MAX_ATTACHMENTS_PER_MESSAGE))
        {
            let part_hints = hints.get(&part_index).cloned().unwrap_or_default();
            let fetched = match prefetched.remove(&(index, number)) {
                Some(fetched) => fetched,
                None => self.fetch_one(room, part).await,
            };
            match fetched {
                Ok(mut attachment) => {
                    part_hints.apply(&mut attachment);
                    attachments.push(attachment);
                }
                Err((e, true, after)) => {
                    report.problems.push(format!(
                        "{room}: attachment {number} not fetched yet, will retry: {e}"
                    ));
                    retry.push((number, part.clone(), part_hints, after));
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
            for (number, (_, part)) in
                (1..).zip(parts.into_iter().take(MAX_ATTACHMENTS_PER_MESSAGE))
            {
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
        // A repeated ExternalPart (bead mimid-1wgh.177.1.45): the
        // ciphertext and keying material were fetched before, and its
        // plaintext blob is still held. An expired part is not fetched at
        // all, as ProviderHandle::fetch_part enforces, so it is not
        // reused either.
        let now = crate::retry::now_secs();
        let unexpired = part.expires == 0 || u64::from(part.expires) >= now;
        if unexpired && let Some((info, held)) = self.reuse_fetched(part) {
            // Held like a fresh fetch until the save that names it.
            self.fetched
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(held);
            return Ok(attachment_of(part, &info));
        }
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
        // Only after the content checked and decrypted: the index maps
        // the ciphertext hash to the plaintext it gave.
        self.record_fetched(part, info.id.as_ref()).await;
        Ok(attachment_of(part, &info))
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
                Ok(mut attachment) => {
                    // None: the message went without taking its entry,
                    // and the file goes after the save.
                    if let Some(message) = state.messages.get_mut(&entry.message) {
                        AttachmentHints::of_pending(&entry).apply(&mut attachment);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blobs::{BlobStore, MAX_ATTACHMENT_LEN};
    use mimi_content::{
        AV_METADATA_KEY, AvMediaType, AvMetadata, AvMetadataEntry, Disposition, ExtensionKey,
        Extensions, NestedPart, Part, PartSemantics,
    };

    fn external() -> ExternalPart {
        ExternalPart {
            content_type: "video/mp4".to_owned(),
            url: "https://a.example/asset".to_owned(),
            expires: 0,
            size: 12,
            enc_alg: 0,
            key: Vec::new(),
            nonce: Vec::new(),
            aad: Vec::new(),
            hash_alg: 0,
            content_hash: Vec::new(),
            description: String::new(),
            filename: "puppies.mp4".to_owned(),
        }
    }

    /// A processAll root (0) with a text part (1) and a video (2).
    fn content_with(av: Option<AvMetadata>) -> MimiContent {
        let mut other = BTreeMap::new();
        if let Some(av) = av {
            other.insert(ExtensionKey::Uint(AV_METADATA_KEY), av.encode().unwrap());
        }
        MimiContent {
            salt: [0; 16],
            replaces: None,
            topic_id: Vec::new(),
            expires: None,
            in_reply_to: None,
            mimi_extensions: Extensions {
                sender_uri: None,
                room_uri: None,
                other,
            },
            nested_part: NestedPart {
                disposition: Disposition::RENDER,
                language: String::new(),
                part: Part::Multi {
                    part_semantics: PartSemantics::ProcessAll,
                    parts: vec![
                        NestedPart {
                            disposition: Disposition::RENDER,
                            language: String::new(),
                            part: Part::Single {
                                content_type: "text/plain".to_owned(),
                                content: b"a video".to_vec(),
                            },
                        },
                        NestedPart {
                            disposition: Disposition::ATTACHMENT,
                            language: String::new(),
                            part: Part::External(external()),
                        },
                    ],
                },
            },
        }
    }

    fn entry(part_index: u16) -> AvMetadataEntry {
        AvMetadataEntry {
            part_index,
            media_type: AvMediaType::Video,
            width: Some(1920),
            height: Some(1080),
            duration: Some(37_000),
            preview_index: None,
            accessibility_text: Some("two puppies".to_owned()),
            rotation: None,
            other: BTreeMap::new(),
        }
    }

    /// Hints are read by the part index and applied to the fetched
    /// attachment, and invalid AV metadata is ignored whole.
    #[test]
    fn av_hints_follow_the_part_index_and_invalid_metadata_is_ignored() {
        let content = content_with(Some(AvMetadata {
            entries: vec![entry(2)],
        }));
        let hints = av_hints(&content);
        assert_eq!(hints.len(), 1);
        let hint = hints.get(&2).expect("the video's hints");
        assert_eq!(
            (hint.width, hint.height, hint.duration, hint.alt.as_deref()),
            (Some(1920), Some(1080), Some(37_000), Some("two puppies"))
        );

        let mut attachment = Attachment {
            blob_id: "b".to_owned(),
            file_name: "puppies.mp4".to_owned(),
            media_type: "video/mp4".to_owned(),
            size: 12,
            sha256: "00".to_owned(),
            width: None,
            height: None,
            duration: None,
            alt: None,
        };
        hint.apply(&mut attachment);
        assert_eq!(
            (
                attachment.width,
                attachment.height,
                attachment.duration,
                attachment.alt.as_deref()
            ),
            (Some(1920), Some(1080), Some(37_000), Some("two puppies"))
        );

        // The entry names a part that does not exist: the whole value is
        // invalid, the message is not, and it gets no hints.
        let invalid = content_with(Some(AvMetadata {
            entries: vec![entry(9)],
        }));
        assert!(invalid.av_metadata().is_err());
        assert!(av_hints(&invalid).is_empty());
        let decoded = MimiContent::decode(&invalid.encode().expect("the message itself is valid"))
            .expect("the message itself decodes");
        assert!(
            decoded.av_metadata().is_err(),
            "invalid AV metadata survives as opaque extension bytes"
        );
        assert!(av_hints(&decoded).is_empty());
    }

    /// A retry entry keeps the hints and puts them on the attachment it
    /// eventually fetches.
    #[test]
    fn retry_entries_keep_the_hints() {
        let hints = AttachmentHints {
            width: Some(640),
            height: Some(480),
            duration: Some(9450),
            alt: Some("laughter".to_owned()),
        };
        let mut pending = PendingAttachment::new("m".into(), "r".into(), 1, &external());
        hints.apply_to_pending(&mut pending);
        assert_eq!(
            (
                pending.width,
                pending.height,
                pending.duration,
                pending.alt.as_deref()
            ),
            (Some(640), Some(480), Some(9450), Some("laughter"))
        );
        let mut attachment = Attachment {
            blob_id: "b".to_owned(),
            file_name: "laugh.mp3".to_owned(),
            media_type: "audio/mpeg".to_owned(),
            size: 12,
            sha256: "00".to_owned(),
            width: None,
            height: None,
            duration: None,
            alt: None,
        };
        AttachmentHints::of_pending(&pending).apply(&mut attachment);
        assert_eq!(
            (
                attachment.width,
                attachment.height,
                attachment.duration,
                attachment.alt.as_deref()
            ),
            (Some(640), Some(480), Some(9450), Some("laughter"))
        );
    }

    fn inline(content_type: &str, content: Vec<u8>) -> NestedPart {
        NestedPart {
            disposition: Disposition::REACTION,
            language: String::new(),
            part: Part::Single {
                content_type: content_type.to_owned(),
                content,
            },
        }
    }

    #[tokio::test]
    async fn an_inline_part_without_a_blob_store_is_reported_not_fatal() {
        let part = inline("image/png", b"png".to_vec());
        let parts = [(0, &part)];
        let mut report = SyncReport::default();
        let attachments = store_inline_parts(
            None,
            &std::sync::Mutex::new(Vec::new()),
            "mimi://a.example/r/room",
            &parts,
            0,
            &BTreeMap::new(),
            &mut report,
        )
        .await;
        assert!(attachments.is_empty());
        assert!(
            report
                .problems
                .iter()
                .any(|problem| problem.contains("no blob store")),
            "{:?}",
            report.problems
        );
    }

    #[tokio::test]
    async fn an_inline_part_over_the_blob_cap_is_reported_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let blobs = BlobStore::open(dir.path()).unwrap();
        let fetched = std::sync::Mutex::new(Vec::new());
        let part = inline("image/png", vec![7; MAX_ATTACHMENT_LEN + 1]);
        let parts = [(0, &part)];
        let mut report = SyncReport::default();
        let attachments = store_inline_parts(
            Some(&blobs),
            &fetched,
            "mimi://a.example/r/room",
            &parts,
            0,
            &BTreeMap::new(),
            &mut report,
        )
        .await;
        assert!(attachments.is_empty());
        assert!(
            report
                .problems
                .iter()
                .any(|problem| problem.contains("left out")),
            "{:?}",
            report.problems
        );
        assert!(fetched.lock().unwrap().is_empty());
    }
}
