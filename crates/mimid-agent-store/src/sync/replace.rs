//! Received edits and retractions (mimi-content-10 §5.5, §5.6;
//! draft-atwood-jmap-chat-mimi-00 §Edits; decision mimid-1wgh.65): a
//! received message with `replaces` changes the message it names, and its
//! own reference octets become an alias of that message, so a reply to
//! any version resolves to it.
//!
//! # Limitations
//!
//! - Only the original sender may edit or retract a message (content-10
//!   §9.3). room-policy-04 §8.3 `canDeleteOtherMessage` (a moderator's
//!   retraction) is not honored, and `canEditOwnMessage` and
//!   `canDeleteOwnMessage` are not checked: the agent evaluates no message
//!   capability on receive.
//! - An edit's attachments are not applied (a message's attachments are
//!   set when it is stored); they are reported in
//!   [`super::SyncReport::problems`].
//! - An edit or retraction of a message not stored here (sent before this
//!   device joined, skipped, or deleted here) is dropped and listed in
//!   [`super::SyncReport::skipped`]; it is not held.
//! - An edit whose text is past
//!   [`crate::content::MAX_RECEIVED_TEXT_LEN`] leaves the message without
//!   text ([`crate::record::Message::withheld`]; decision mimid-1wgh.381),
//!   and a later edit's revision of that version has an empty body.
//! - A retracted message's kept report record is dropped with its
//!   content, so it cannot be reported. Its attachment blobs stay in the
//!   blob store.

use mimi_content::{MessageId, Part};
use mimid_agent_core::ReceivedMessage;

use super::{SyncReport, keep_reportable};
use crate::change::Change;
use crate::content::BodyType;
use crate::convert::message_ref;
use crate::record::Sender;
use crate::store::Store;

/// The most revisions a message's edit history keeps; past it the oldest
/// is dropped (draft-atwood-jmap-chat-00 §Message: "Servers MAY limit the
/// number of retained revisions"). INVENTED, NOT FROM SPEC: the value.
pub const MAX_EDIT_HISTORY: usize = 32;

/// The most aliases one message has; an edit or retraction past it is
/// refused (decision mimid-1wgh.65). INVENTED, NOT FROM SPEC.
pub const MAX_ALIASES: usize = 256;

/// What a received replacement does.
enum Replacement {
    /// A NullPart body: the message is retracted.
    Retraction,
    /// The new text and body type, and how many attachments are left out.
    Edit(String, BodyType, usize),
}

impl Store {
    /// Applies `received`, whose `replaces` is set, in room `room`
    /// (decision mimid-1wgh.65): an edit or retraction by the original
    /// sender changes the message `replaces` resolves to; one by anyone
    /// else is refused and reported in `report.problems`; one of a message
    /// not stored here, or already deleted, is listed in `report.skipped`.
    /// Unless `sent_here`, the message then names the edit's device and
    /// its trust where that is marked no less than the message's
    /// ([`crate::action::identity::changed_by`]; bead mimid-hehk.126).
    pub(crate) fn apply_replacement(
        &self,
        room: &str,
        replaces: &MessageId,
        received: &ReceivedMessage,
        sent_here: bool,
        report: &mut SyncReport,
        changes: &mut Vec<Change>,
    ) {
        let uri = &received.room;
        let mut state = self.state();
        let target = state.message_of_ref(room, &message_ref(replaces)).cloned();
        let Some(stored) = target.and_then(|key| state.messages.get(&key).cloned()) else {
            report.skipped.push(format!(
                "{uri}: an edit or retraction of a message not stored here"
            ));
            return;
        };
        // A notice is the account's own message to a JMAP client, as it
        // was before the store.
        let original_sender = match &stored.sender {
            Sender::User(user) => user.as_str(),
            Sender::Agent => self.user.as_str(),
        };
        // content-10 §9.3: "Receiving clients MUST NOT allow parties other
        // than the original sender of a message to edit or delete that
        // message"; jmap-chat-mimi-00 §Security: verify before recording
        // the alias.
        if original_sender != received.sender {
            report.problems.push(format!(
                "{uri}: refused an edit or retraction by {} of a message it did not send",
                received.sender
            ));
            return;
        }
        if stored.deleted.is_some() {
            report.skipped.push(format!(
                "{uri}: an edit or retraction of a retracted message"
            ));
            return;
        }
        if stored.aliases.len() >= MAX_ALIASES {
            report.problems.push(format!(
                "{uri}: refused an edit or retraction: the message has {MAX_ALIASES} versions"
            ));
            return;
        }
        let content = &received.content;
        // An edit's text past the receive limit is never cut, and not
        // copied, as a new message's (decision mimid-1wgh.381).
        let withheld = received
            .text
            .as_ref()
            .map(String::len)
            .filter(|&len| len > crate::content::MAX_RECEIVED_TEXT_LEN)
            .map(|len| len as u64);
        let replacement = match (&content.nested_part.part, &received.text) {
            (Part::Null, _) => Replacement::Retraction,
            (_, text) => {
                let attachments = received.attachments().len();
                match text {
                    Some(text) => {
                        let text = if withheld.is_some() {
                            String::new()
                        } else {
                            text.clone()
                        };
                        Replacement::Edit(text, crate::content::body_type(content), attachments)
                    }
                    None if attachments > 0 => {
                        Replacement::Edit(String::new(), BodyType::Plain, attachments)
                    }
                    None => {
                        report
                            .skipped
                            .push(format!("{uri}: an edit with neither text nor attachments"));
                        return;
                    }
                }
            }
        };
        let at = received.accepted_at;
        let key = stored.key.clone();
        // What a front end marks the message with is now the edit's or
        // retraction's device too, not only the first version's
        // (docs/design/identity-trust.md §5.3; bead mimid-hehk.126).
        if !sent_here {
            let edit = crate::action::identity::snapshot(
                &state,
                &received.sender,
                &received.sender_key,
                received.sender_binding.as_ref(),
            );
            let (client, trust) = crate::action::identity::changed_by(
                (stored.sender_client.clone(), stored.sender_trust),
                edit,
            );
            if let Some(message) = state.messages.get_mut(&key) {
                message.sender_client = client;
                message.sender_trust = trust;
            }
        }
        match replacement {
            Replacement::Retraction => {
                let taken = state
                    .messages
                    .get(&key)
                    .map(|m| crate::store::blobs_of(&m.attachments))
                    .unwrap_or_default();
                state.retract_message(&key, at);
                // Gone everywhere: its files go after the save (bead
                // mimid-hehk.291).
                self.drop_blobs(taken, std::time::SystemTime::now());
            }
            Replacement::Edit(text, body_type, attachments) => {
                if attachments > 0 {
                    report.problems.push(format!(
                        "{uri}: {attachments} attachments of an edit left out: \
                         a Message's attachments are set when it is created"
                    ));
                }
                // An edit's new text is scanned as a new message is, and
                // its rooms are met now (room-catalogue.md §3.2).
                crate::catalogue::sight_links(
                    &mut state,
                    uri,
                    &text,
                    &content.nested_part,
                    &received.sender,
                    &key,
                    crate::catalogue::seconds(super::now_ms()),
                    changes,
                    &mut report.problems,
                );
                // What is reported is what is shown: the latest version.
                let kept = keep_reportable(received, report);
                state.edit_message(&key, text, body_type, at);
                if let Some(message) = state.messages.get_mut(&key) {
                    message.withheld = withheld;
                    if kept.is_some() {
                        message.kept_frank = kept;
                    }
                }
                if let Some(octets) = withheld {
                    self.store_too_long_notice(
                        &mut state,
                        &stored.room,
                        uri,
                        &key,
                        &received.message_id,
                        &received.sender,
                        octets,
                        true,
                        changes,
                    );
                }
            }
        }
        state.add_alias(&key, &received.message_id);
        changes.push(Change::MessageChanged(key));
        report.edits += 1;
    }
}
