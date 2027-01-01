//! Changes of this device's that the agent queued, kept until the hub
//! takes or refuses them (bead mimid-7n7n.30; INVENTED, NOT FROM SPEC).
//!
//! An edit, a reaction, the take-back of a reaction and a retraction
//! whose send left them in the agent's outbox are applied to the record
//! at once (bead mimid-7n7n.26; [`crate::action`]). Each is kept here, as
//! a [`QueuedChange`], with what undoes it. The sync that reads the
//! agent's `Event::Sent` for it drops it; the sync that reads
//! `Event::Unsent` for it, the hub having refused it when the agent sent
//! it again, undoes it on the record and stores a notice of the agent's
//! that says so ([`crate::notice::change_refused_notice`]). Front ends
//! see the undoing as any other change of the record.
//!
//! A take-back of a reaction, or a retraction of the message it is on,
//! can be queued before the sync has read the agent's `Event::Sent` for
//! the reaction itself. That sync does not add the reaction again while
//! the change is queued ([`State::reactions_kept_for_undo`]): if the hub
//! takes the change, the reaction stays gone, as it is for the peers; if
//! it refuses, the undo restores it under the key the user gave it, and
//! a copy under the key the sync derives would make it two (beads
//! mimid-oxwl, mimid-fl60). An edit, a reaction and a retraction of a
//! message whose own `Event::Sent` is read late need no such check: the
//! record keeps its index entry, so that sync only settles it.
//!
//! A retraction takes the message's content and the entries of its
//! attachments waiting for a retry ([`State::retract_message`]). The
//! undo keeps both, so a retraction the hub refuses gives back what it
//! took, and the retry of that sync fetches the attachment (bead
//! mimid-hehk.336).
//!
//! A retracted message holds no reactions, and a peer's reaction to one
//! is dropped whenever it is read ([`crate::sync`]; decision
//! mimid-1wgh.347). A peer's reaction read while this device's
//! retraction of the message is still queued, as in the sync that reads
//! the hub's refusal of it, is kept: the undo comes after every event of
//! that sync, and the message it restores holds the reaction, as the
//! peers' does. A retraction the hub takes is retracted again once the
//! sync reads its `Event::Sent` ([`State::change_sent`]): at the hub's
//! time, which is the `deletedAt` the peers have (decision
//! mimid-1wgh.65), and without any reaction kept while it was queued.
//!
//! An unban queued so removes the ban record at once. Its record is kept
//! here too ([`crate::State::lifted_bans`]): if the room still holds the
//! user banned when the sync mirrors its bans, the hub refused the unban
//! and the record comes back as it was, with its key, banner, reason and
//! expiry, instead of a mirrored ban without them; if it no longer does,
//! the kept record goes ([`crate::sync::bans`]). The agent's own notice
//! of the refusal tells the user.
//!
//! # Limitations
//!
//! - The refusals one sync reads are undone newest first, so changes
//!   that were all refused (an edit, then the retraction of the same
//!   message) end where they started. An edit or retraction refused
//!   while a later version of the same message was taken is not undone
//!   on the text: the record shows that later version, as the peers do,
//!   and keeps the refused edit's text as a revision; only its ID goes.
//! - A queued change whose message is deleted, expires or is removed
//!   with its room here is dropped then, with what it kept and no
//!   notice: there is no record to undo it on. The agent's outbox still
//!   sends it (bead mimid-hehk.26).
//! - A queued unban's kept record is dropped with its room
//!   ([`State::remove_room`]); only the sync that mirrors that room's
//!   bans would otherwise end it, and a removed room's bans are never
//!   mirrored again (bead mimid-hehk.297).

use mimi_content::MessageId;
use mimid_agent_core::Agent;
use serde::{Deserialize, Serialize};

use crate::change::Change;
use crate::content::BodyType;
use crate::convert::message_ref;
use crate::notice::change_refused_notice_ref;
use crate::record::{
    Attachment, Call, Deletion, Key, Message, NoticeKind, Octets, Reaction, RefusedChange, Revision,
};
use crate::report::KeptFrank;
use crate::retry::PendingAttachment;
use crate::state::State;
use crate::store::Store;

/// A change of this device's to a message that the agent queued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueuedChange {
    /// The MIMI message ID of the change's message, all 32 octets.
    pub mimi_id: Octets<32>,
    /// The key of the message it changed.
    pub message: Key,
    /// What undoes it.
    pub undo: Undo,
}

/// What undoes a [`QueuedChange`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub enum Undo {
    /// An edit: the revision it made goes back to being the text, and
    /// the message's `edited_at` becomes this again.
    #[serde(rename_all = "camelCase")]
    Edit {
        /// The message's `edited_at` before the edit.
        edited_at: Option<u64>,
    },
    /// A retraction: the content it took.
    #[serde(rename_all = "camelCase")]
    Retraction {
        /// The message's content before it.
        before: Box<Content>,
        /// The attachments waiting for a retry that it took from
        /// [`State::pending_attachments`], put back with the content if
        /// the hub refuses it (bead mimid-hehk.336).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pending_attachments: Vec<PendingAttachment>,
    },
    /// A reaction: it is taken off the message.
    Reaction,
    /// The take-back of a reaction: the reactions it took.
    #[serde(rename_all = "camelCase")]
    Unreaction {
        /// The reactions it took off the message.
        reactions: Vec<Reaction>,
    },
}

/// What a retraction takes from a message ([`State::retract_message`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Content {
    /// [`Message::body`].
    pub body: String,
    /// [`Message::body_type`].
    pub body_type: BodyType,
    /// [`Message::attachments`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    /// [`Message::calls`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<Call>,
    /// [`Message::reactions`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reactions: Vec<Reaction>,
    /// [`Message::edit_history`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edit_history: Vec<Revision>,
    /// [`Message::edited_at`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_at: Option<u64>,
    /// [`Message::deleted`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<Deletion>,
    /// [`Message::kept_frank`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_frank: Option<KeptFrank>,
}

impl Content {
    /// What `message` holds that a retraction takes.
    #[must_use]
    pub fn of(message: &Message) -> Self {
        Self {
            body: message.body.clone(),
            body_type: message.body_type,
            attachments: message.attachments.clone(),
            calls: message.calls.clone(),
            reactions: message.reactions.clone(),
            edit_history: message.edit_history.clone(),
            edited_at: message.edited_at,
            deleted: message.deleted,
            kept_frank: message.kept_frank.clone(),
        }
    }
}

/// A refusal undone: what the notice of it says.
#[derive(Debug)]
pub(crate) struct Undone {
    /// The room's key.
    pub room: Key,
    /// The refused change's message ID.
    pub mimi_id: Octets<32>,
    /// The notice's kind.
    pub kind: NoticeKind,
    /// The notice's text.
    pub body: String,
}

impl Store {
    /// Undoes this device's queued changes whose messages are among
    /// `refused`, the messages one sync read `Event::Unsent` for, and
    /// stores a notice of each in its room (module documentation).
    pub(crate) fn undo_refused(
        &self,
        agent: &Agent,
        refused: &[MessageId],
        changes: &mut Vec<Change>,
    ) {
        if refused.is_empty() {
            return;
        }
        let undone = self.state().undo_refused(refused, changes);
        for done in undone {
            let Some(uri) = self.state().rooms().get(&done.room).map(|r| r.uri.clone()) else {
                continue;
            };
            let reference = change_refused_notice_ref(&uri, &crate::blobs::hex(&done.mimi_id.0));
            tracing::info!(
                name: "store_queued_change_undone",
                room_id = %uri,
                "a queued change the hub refused is undone"
            );
            let body = done.body;
            self.store_notice(agent, &uri, "", reference, done.kind, changes, |_| body);
        }
    }
}

impl State {
    /// Keeps `change`, which the agent queued.
    pub fn queue_change(&mut self, change: QueuedChange) {
        self.queued_changes.push(change);
    }

    /// Whether a queued change took reactions of the reaction message
    /// `id` off their message and keeps them for its undo: a take-back of
    /// them, or a retraction of the message they are on. The sync that
    /// reads `id` itself afterwards must not add them again under other
    /// keys.
    #[must_use]
    pub fn reactions_kept_for_undo(&self, id: &MessageId) -> bool {
        self.queued_changes.iter().any(|q| {
            let kept = match &q.undo {
                Undo::Unreaction { reactions } => reactions.as_slice(),
                Undo::Retraction { before, .. } => before.reactions.as_slice(),
                Undo::Edit { .. } | Undo::Reaction => &[],
            };
            kept.iter().any(|r| r.mimi_id.0 == id.0)
        })
    }

    /// Drops the queued change whose message is `id`: the hub took it, at
    /// `accepted_at`. A retraction's record is then retracted again at
    /// the hub's time, as the peers have it, not at the time it was
    /// queued, and loses any reaction kept while it was queued (module
    /// documentation); its key is returned if the record changed.
    pub fn change_sent(&mut self, id: &MessageId, accepted_at: u64) -> Option<Key> {
        let mut retracted = None;
        self.queued_changes.retain(|q| {
            if q.mimi_id.0 != id.0 {
                return true;
            }
            if matches!(q.undo, Undo::Retraction { .. }) {
                retracted = Some(q.message.clone());
            }
            false
        });
        let key = retracted?;
        let message = self.messages().get(&key)?;
        let changed = match message.deleted {
            Some(deletion) if deletion.for_all => {
                deletion.at != accepted_at || !message.reactions.is_empty()
            }
            _ => false,
        };
        (changed && self.retract_message(&key, accepted_at)).then_some(key)
    }

    /// Whether a retraction of message `key` is queued.
    #[must_use]
    pub fn retraction_queued(&self, key: &str) -> bool {
        self.queued_changes
            .iter()
            .any(|q| q.message == key && matches!(q.undo, Undo::Retraction { .. }))
    }

    /// Undoes the queued changes whose messages are among `refused`,
    /// newest first (module documentation), and drops them. Each change
    /// of a record is in `changes`; what each notice is to say is
    /// returned, oldest first.
    pub(crate) fn undo_refused(
        &mut self,
        refused: &[MessageId],
        changes: &mut Vec<Change>,
    ) -> Vec<Undone> {
        let mut taken = Vec::new();
        self.queued_changes.retain(|q| {
            if refused.iter().any(|id| id.0 == q.mimi_id.0) {
                taken.push(q.clone());
                false
            } else {
                true
            }
        });
        let mut undone: Vec<Undone> = taken
            .into_iter()
            .rev()
            .filter_map(|change| {
                let done = self.undo(&change)?;
                changes.push(Change::MessageChanged(change.message.clone()));
                Some(done)
            })
            .collect();
        undone.reverse();
        undone
    }

    /// Undoes `change` on its record; `None` if the record is gone.
    fn undo(&mut self, change: &QueuedChange) -> Option<Undone> {
        let id = MessageId(change.mimi_id.0);
        let key = change.message.as_str();
        let message = self.message_mut(key)?;
        let latest = message.aliases.last() == Some(&change.mimi_id);
        let (refused, reaction) = match &change.undo {
            Undo::Edit { edited_at } => {
                if latest && let Some(revision) = message.edit_history.pop() {
                    message.body = revision.body;
                    message.body_type = revision.body_type;
                    message.edited_at = *edited_at;
                }
                self.remove_alias(key, &id);
                (RefusedChange::Edit, None)
            }
            Undo::Retraction {
                before,
                pending_attachments,
            } => {
                if latest {
                    let before = (**before).clone();
                    message.body = before.body;
                    message.body_type = before.body_type;
                    message.attachments = before.attachments;
                    message.calls = before.calls;
                    message.edit_history = before.edit_history;
                    message.edited_at = before.edited_at;
                    message.deleted = before.deleted;
                    message.kept_frank = before.kept_frank;
                    for reaction in before.reactions {
                        self.add_reaction(key, reaction);
                    }
                    // The retraction took these with the content
                    // (State::retract_message); give them back with it.
                    // An entry already on the list is not put there twice.
                    for pending in pending_attachments {
                        if !self.pending_attachments().contains(pending) {
                            self.push_pending_attachment(pending.clone());
                        }
                    }
                }
                self.remove_alias(key, &id);
                (RefusedChange::Retraction, None)
            }
            Undo::Reaction => {
                let taken = self.remove_reactions(key, &message_ref(&id));
                let text = taken.first().map(|r| r.reaction.clone());
                (RefusedChange::Reaction, text)
            }
            Undo::Unreaction { reactions } => {
                let retracted = message.deleted.is_some_and(|d| d.for_all);
                if !retracted {
                    for reaction in reactions {
                        self.add_reaction(key, reaction.clone());
                    }
                }
                let text = reactions.first().map(|r| r.reaction.clone());
                (RefusedChange::Unreaction, text)
            }
        };
        let message = self.messages().get(key)?;
        // A change-refused notice has no expiry of its own, so a
        // disappearing message's text must not be quoted into it: the
        // quote would outlive the message. The empty body takes the
        // same "message without text" path as a message with no text
        // (bead mimid-hehk.28).
        let body = if message.expiry.is_none() {
            message.body.as_str()
        } else {
            ""
        };
        Some(Undone {
            room: message.room.clone(),
            mimi_id: change.mimi_id,
            body: crate::notice::change_refused_notice(refused, reaction.as_deref(), body),
            kind: NoticeKind::ChangeRefused {
                change: refused,
                message: change.message.clone(),
            },
        })
    }
}
