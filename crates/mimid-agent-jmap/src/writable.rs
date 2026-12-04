//! Which client-settable property of each object this front end
//! implements, which it keeps for the client, and which it refuses
//! (bead mimid-1wgh.156).
//!
//! A record's `ext["jmap"]` holds every property of an object that the
//! record's rendering does not give ([`crate::render::not_rendered`]),
//! and every read lays it over the rendering again
//! ([`crate::render::laid_over`]). For a property this front end stores
//! on the client's behalf, that is the whole implementation. For a
//! property the specification gives behaviour to that mimid has not
//! built, it is a report of success with nothing behind it that survives
//! every restart: the case found for `ChatContact.blocked`, a privacy
//! control that read back `true` and dropped no message (bead
//! mimid-1wgh.155).
//!
//! The classification is only of what crate-jmap lets through. It
//! refuses a create that carries a `SetObject::SERVER_SET` property
//! and an update that changes a `SERVER_SET` or
//! `SetObject::IMMUTABLE` one, with `invalidProperties` of its own
//! (RFC 8620 §5.3), so a ChatContact's `presence`, `lastActiveAt`,
//! `statusText`, `statusEmoji` and `endpoints` never reach this crate
//! from a client: they are server-set, and mimid has no source for
//! them.
//!
//! Each type's three lists partition its
//! `SetObject::CLIENT_SETTABLE`, which `every_property_is_classified`
//! tests. A property crate-jmap adds fails that test until someone
//! classifies it, which is the part of this that lasts: the lists below
//! are today's answer, and the test is why the next property gets an
//! answer at all rather than being kept and echoed because nobody
//! looked.

use jmap_server::{SetError, SetErrorType};
use serde_json::{Map, Value};

use crate::backend::set_error;

/// How a type's client-settable properties divide.
pub(crate) struct Writable {
    /// The type's name, for the refusal's description.
    type_name: &'static str,
    /// Properties this front end acts on: it renders them from a record
    /// and a write changes that record.
    ///
    /// Read by `every_property_is_classified`, which is what the two
    /// lists below are for: the refusal itself needs only
    /// [`Self::refused`].
    ///
    /// [`Self::refused`]: Writable::refused
    // Read only by `every_property_is_classified`, which is what the
    // list is for.
    #[cfg_attr(not(test), allow(dead_code))]
    implemented: &'static [&'static str],
    /// Properties kept in `ext["jmap"]` and nothing else. Keeping them
    /// is the implementation: the specification gives them no behaviour
    /// a server owes beyond storing what the client wrote and giving it
    /// back.
    // Read only by `every_property_is_classified`, which is what the
    // list is for.
    #[cfg_attr(not(test), allow(dead_code))]
    kept: &'static [&'static str],
    /// Properties with behaviour mimid has not built, refused so the
    /// client learns instead of being told the write succeeded.
    refused: &'static [&'static str],
}

impl Writable {
    /// The first property of [`Self::refused`] that `object` carries,
    /// skipping the names in `except`.
    ///
    /// A key is a JSON Pointer path in a patch (RFC 8620 §5.3), so
    /// `metadata/a` writes `metadata`. A property is carried only when
    /// its value is not [`empty`]: serde writes `mentions` into every
    /// Message, and a null in a patch asks for the removal of something
    /// that was never there.
    ///
    /// [`Self::refused`]: Writable::refused
    pub(crate) fn carried(
        &self,
        object: &Map<String, Value>,
        except: &[&str],
    ) -> Option<&'static str> {
        self.refused.iter().copied().find(|name| {
            !except.contains(name)
                && object
                    .iter()
                    .any(|(k, v)| k.split('/').next().unwrap_or(k) == *name && !empty(v))
        })
    }

    /// The `invalidProperties` error for what [`Self::carried`] finds.
    ///
    /// [`Self::carried`]: Writable::carried
    pub(crate) fn refusal(&self, object: &Map<String, Value>) -> Option<SetError> {
        let carried = self.carried(object, &[])?;
        Some(
            set_error(
                SetErrorType::InvalidProperties,
                format!(
                    "{}.{carried} is not implemented by this server, \
                     which would otherwise store it and give it back \
                     without acting on it",
                    self.type_name
                ),
            )
            .with_properties([carried]),
        )
    }
}

/// Whether `value` leaves a property unset: a null, or the empty array
/// or object that a type with no entries serializes to.
fn empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// `blocked` drops the sender's messages on receive (bead
/// mimid-1wgh.155) and suppresses their pushes through crate-jmap's
/// `is_contact_blocked`; `displayName` is the record's. `identity` is
/// the MIMI user URI the record is for. `verified` with
/// `verifiedComparisonCode`, and a device's `verified` with its
/// `verifiedFingerprint` under `devices`, are the store's verifications
/// (draft-atwood-jmap-chat-00 §Verifying a Contact; bead
/// mimid-7n7n.10.9).
pub(crate) const CHAT_CONTACT: Writable = Writable {
    type_name: "ChatContact",
    implemented: &[
        "identity",
        "displayName",
        "blocked",
        "verified",
        "verifiedComparisonCode",
        "devices",
    ],
    kept: &[],
    refused: &[],
};

/// Both are the record's ([`mimid_agent_store::Store::set_read_position`]).
pub(crate) const READ_POSITION: Writable = Writable {
    type_name: "ReadPosition",
    implemented: &["chatId", "lastReadMessageId"],
    kept: &[],
    refused: &[],
};

/// All four are the ban's ([`crate::moderate`]).
pub(crate) const CHAT_BAN: Writable = Writable {
    type_name: "ChatBan",
    implemented: &["chatId", "userId", "reason", "expiresAt"],
    kept: &[],
    refused: &[],
};

/// `muted` and `muteUntil` suppress a push through crate-jmap's
/// `should_push`. `receiveTypingIndicators` and `receiptSharing` are
/// honoured by a front end that sends neither typing indicators nor
/// receipts (crate Limitations), so storing them is all they ask for.
/// `metadata` and `privateMetadata` are stored and given back by
/// draft-ietf-jmap-metadata-05 §3.2, and `pinnedMessageIds` is the
/// client's own display state.
///
/// `description` and `avatarBlobId` are refused because they are MLS
/// group state that the agent does not set: accepted here they would
/// show a description to this client that no other member of the room
/// can see. `Chat/set` update refuses them on a room-bound Chat already
/// (`AgentChat::may_update_chat`); this is the create.
pub(crate) const CHAT: Writable = Writable {
    type_name: "Chat",
    implemented: &[
        "kind",
        "contactId",
        "name",
        "messageExpirySeconds",
        "muted",
        "muteUntil",
    ],
    kept: &[
        "pinnedMessageIds",
        "receiveTypingIndicators",
        "receiptSharing",
        "metadata",
        "privateMetadata",
    ],
    refused: &["description", "avatarBlobId"],
};

/// `bodyType` is implemented for `text/plain` alone and refused
/// otherwise, by `unsupported_message_property`, which also refuses the
/// rest of `refused` on a create; `Message/set` update admits seven
/// properties and refuses every other
/// (`AgentChat::may_update_message`).
///
/// `topicId` is sent as the MIMI `topicId`, exactly as the client gives
/// it or none (draft-atwood-jmap-chat-mimi-00 §Topics; decision
/// mimid-1wgh.212: a reply inherits no topic here). crate-jmap has
/// already refused an empty one or one over 255 bytes. `subject` is
/// refused: MIMI has no topic name.
/// `mentions` and `broadcastMentions` are not sent over MIMI by this
/// front end, and `metadata` is shared with the room's other members,
/// who would never receive it.
///
/// `actions` is implemented for one action, a call
/// (`crate::project::VTC`), which is what a MIMI message can carry;
/// `requested_call` refuses a second action, another type, a call with
/// metadata or attachments, and an unreadable `expiresAt`, each with
/// `invalidProperties` naming `actions`. Like `bodyType` that is a
/// condition on the value, so it is not in the refused list below.
///
/// `readDisposition` is kept rather than refused because a client does
/// not write it: crate-jmap refuses one set without `readAt`, and
/// inserts `displayed` into a patch that sets `readAt` without it
/// (draft-atwood-jmap-chat-00 §Message `readDisposition`: "Absent ...
/// defaults to displayed"). So the value this front end keeps is the
/// one the specification derives, for a receipt it does not send at all
/// (crate Limitations). A client that writes it directly is refused by
/// `may_update_message`, which admits seven properties and this is not
/// one.
pub(crate) const MESSAGE: Writable = Writable {
    type_name: "Message",
    implemented: &[
        "chatId",
        "body",
        "bodyType",
        "attachments",
        "reactions",
        "replyTo",
        "sentAt",
        "senderExpiresAt",
        "burnOnRead",
        "expiresAfterReadSeconds",
        "readAt",
        "deletedAt",
        "deletedForAll",
        "actions",
        "topicId",
    ],
    kept: &["privateMetadata", "readDisposition"],
    refused: &[
        "mentions",
        "broadcastMentions",
        "threadRootId",
        "subject",
        "metadata",
    ],
};

/// The classification of the type `type_name`, or `None` for a type
/// this front end does not serve.
pub(crate) fn for_type(type_name: &str) -> Option<&'static Writable> {
    match type_name {
        "ChatContact" => Some(&CHAT_CONTACT),
        "ReadPosition" => Some(&READ_POSITION),
        "ChatBan" => Some(&CHAT_BAN),
        "Chat" => Some(&CHAT),
        "Message" => Some(&MESSAGE),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jmap_chat_types::{Chat, ChatBan, ChatContact, Message, ReadPosition};
    use jmap_server::SetObject;
    use serde_json::json;

    /// Every client-settable property of each served type is in exactly
    /// one of the three lists, and the lists name nothing else.
    ///
    /// This is the test the fix is for. A property crate-jmap adds is
    /// otherwise laid over the rendering, written to the plaintext store
    /// and given back at every read, whether or not anything implements
    /// it, and nothing says so.
    #[test]
    fn every_property_is_classified() {
        for (settable, w) in [
            (ChatContact::CLIENT_SETTABLE, &CHAT_CONTACT),
            (ReadPosition::CLIENT_SETTABLE, &READ_POSITION),
            (ChatBan::CLIENT_SETTABLE, &CHAT_BAN),
            (Chat::CLIENT_SETTABLE, &CHAT),
            (Message::CLIENT_SETTABLE, &MESSAGE),
        ] {
            let mut classified: Vec<&str> = w
                .implemented
                .iter()
                .chain(w.kept)
                .chain(w.refused)
                .copied()
                .collect();
            classified.sort_unstable();
            let before = classified.len();
            classified.dedup();
            assert_eq!(
                before,
                classified.len(),
                "{}: a property is in two of the lists",
                w.type_name
            );
            let mut expected: Vec<&str> = settable.to_vec();
            expected.sort_unstable();
            assert_eq!(
                classified, expected,
                "{}: the lists and CLIENT_SETTABLE differ. A property \
                 crate-jmap added belongs in implemented, kept or \
                 refused; see this module's documentation for which.",
                w.type_name
            );
        }
    }

    /// The refusal names the property and nothing else of the object.
    #[test]
    fn a_refused_property_is_named_and_the_rest_pass() {
        let object = json!({"kind": "group", "name": "room", "description": "no"});
        let error = CHAT
            .refusal(object.as_object().expect("an object"))
            .expect("a refusal");
        assert_eq!(error.error_type, SetErrorType::InvalidProperties);
        assert_eq!(
            error.properties.as_deref(),
            Some(["description".to_owned()].as_slice())
        );

        let fine = json!({"kind": "group", "name": "room", "muted": true,
                          "metadata": {"a": 1}, "description": null});
        assert!(CHAT.refusal(fine.as_object().expect("an object")).is_none());
    }

    /// A patch path writes the property it starts at, and a path into an
    /// implemented property is left alone.
    #[test]
    fn a_patch_path_is_refused_by_its_first_segment() {
        let patch = json!({"reactions/01ABC": {"emoji": "ok"}, "metadata/a": 1});
        let error = MESSAGE
            .refusal(patch.as_object().expect("an object"))
            .expect("a refusal");
        assert_eq!(
            error.properties.as_deref(),
            Some(["metadata".to_owned()].as_slice())
        );

        let reaction = json!({"reactions/01ABC": {"emoji": "ok"}});
        assert!(
            MESSAGE
                .refusal(reaction.as_object().expect("an object"))
                .is_none()
        );
    }
}
