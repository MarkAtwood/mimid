//! The JMAP projection of the store (docs/design/agent-frontends.md §2,
//! "The JMAP projection"): what the store's change feed publishes, from a
//! sync or from any front end's write, written into the `MemoryBackend`
//! as JMAP objects under the records' keys. It runs in every save, before
//! the records are written (`JmapExt`, the JMAP front end's
//! [`mimid_agent_store::Frontend`]), so a record is never saved without
//! the JMAP object it should have, whoever made it.
//!
//! Each record is written as the JMAP object it is now: one record-to-
//! object function per type, merged over the object the backend holds,
//! so the JMAP-only properties it has (`unreadCount`, `readAt`,
//! `privateMetadata` and the rest) stay as they are. Only the properties
//! the store owns are written, and only those that differ, so a change
//! the backend already shows writes nothing. A record named several times
//! in one commit is written once. People come first, then rooms,
//! messages and bans, so a Chat's members and a Message's sender name
//! ChatContacts that exist; deleted records go last.
//!
//! The JMAP front end's own writes come through the feed too. A record
//! added whose object exists was made by a JMAP write hook, which shows
//! it already: nothing is written, and the same when the hook stores it
//! between this save's look and its insert, a save other than the
//! write's own having taken the write's changes (bead mimid-hehk.307).
//! A changed record writes only what
//! differs, which for a JMAP write is nothing, except a Chat's `members`,
//! which a member change shows again from the room's participants, as the
//! sync that follows it would.
//!
//! | Record | JMAP object | Properties the store owns |
//! |---|---|---|
//! | Person, and the Client records of their devices | ChatContact | `identity`, `login`, `firstSeenAt`, `lastSeenAt` (made only), `did`, `didChangedAt`, `comparisonCode`, `comparisonCodeCovers`, `trust`, `verified`, `devices` ([`crate::trust`]) |
//! | Room | Chat, kind `group`, or `direct` with `contactId` for a one-to-one room (§7.29) | `name`, `members` (a group Chat), `messageExpirySeconds`; the Chat's id is the room record's key |
//! | Message | Message | `senderId`, `chatId`, `replyTo`, `topicId`, `senderExpiresAt`, `burnOnRead`, `expiresAfterReadSeconds` (made only); `senderMsgId`, `sentAt`, `receivedAt`, `deliveryState`, `deliveredAt` (made, and again when the record's delivery changes: bead mimid-7n7n.19); `reactions` (each with its reacting device's `senderDeviceId` and `senderTrust`, decision mimid-islt), `body`, `bodyType`, `attachments` (each with its AV hints, when a MIMI AV metadata entry named it: `mimid.invalid:avWidth`, `mimid.invalid:avHeight`, `mimid.invalid:avDuration` in milliseconds and `mimid.invalid:avAlt`, absent when the entry has no such hint; decision mimid-1wgh.387), `actions` (the calls, §7.24), `editedAt`, `editHistory`, `deletedAt`, `deletedForAll`, `senderDeviceId`, `senderTrust` (the record's snapshot, which an edit or retraction from another device moves: docs/design/identity-trust.md §5.3, bead mimid-hehk.270), `readAt` and `readDisposition` (the owner's read state, decision mimid-1wgh.11.11.4), `deliveryReceipts` (on a message the owner sent, keyed by the reporter's ChatContact id; draft-atwood-jmap-chat-mimi-00 §Message Status), `mimid.invalid:withheld` (the octet count of a received text the store did not keep; `body` is then the placeholder `[message too long to show: N KiB]`, decision mimid-1wgh.385) |
//! | System Chat (bead mimid-7n7n.28) | Chat, kind `direct`, and the ChatContact it names, the server (`identity` the provider URI, `reachable` false) | all, made only; both destroyed with the record |
//! | Pending invite (decision mimid-1wgh.333) | Chat, kind `group`, under `record::invite_key`, the owner its one member with `membership` `invited` | all, made only; destroyed when the invite is gone, unless accepting it made the room whose Chat it becomes |
//! | Ban | ChatBan | all, made only; destroyed when the record is gone |
//! | Read position | ReadPosition | `chatId` (made only), `lastReadMessageId`, `lastReadAt`; destroyed when the record is gone |
//!
//! A MIMI media reaction (mimi-content-10 §5.3) is a Message carrying
//! its media as `attachments`, and `replyTo` when its `inReplyTo`
//! resolves, never an entry in the target Message's `reactions`: that
//! map holds only emoji and custom emoji Reactions
//! (draft-atwood-jmap-chat-mimi-00 §Reactions; decision
//! mimid-1wgh.388). A JMAP reply with `replyTo` and attachments is sent
//! as a MIMI media reaction.
//!
//! A record deleted (a forgotten person, a deleted message, a room
//! deleted with its messages and bans) destroys its object, if there is
//! one; a message deleted at its expiry is hard-deleted
//! (`ChatMessageLifecycle::expire_message`). A Client record (a device) is
//! no object of its own: a change of one is a change of its
//! person's ChatContact, whose `devices` and `trust` show it, or, for the
//! user's own, of the Session's `ownIdentity`, which is computed when the
//! Session is (bead mimid-7n7n.10.9). A read position
//! another front end moved (IRC's `MARKREAD`,
//! docs/design/agent-frontends.md §7.34) is the ReadPosition of the same
//! key, made if there is none.
//!
//! An identity-trust notice's `body` is the store's text and then a
//! paragraph naming the system Chat line that acts on it (`notice_hint`):
//! a client can verify through `ChatContact/set`, but accepting a changed
//! identity without verifying it has no property
//! (draft-atwood-jmap-chat-00 §Verifying a Contact), and a client that
//! shows nothing of the identity properties has only the notice.
//!
//! # Limitations
//!
//! - A Chat's `createdAt` and a ChatContact's `firstSeenAt` are when the
//!   object is made here, as before the store. A Message's `receivedAt`
//!   is the record's arrival time (docs/design/agent-frontends.md §7.18).
//! - Dates the store owns are compared to the millisecond, so an object
//!   whose date text differs (a client's, or one with more digits) is not
//!   rewritten for that alone.
//! - Destroying a Chat destroys each of its Messages, one Message change
//!   each, so a long history can push a client's state out of the change
//!   log ([`crate::CHANGE_LOG_LIMIT`]): its next `/changes` is then
//!   `cannotCalculateChanges` and it resyncs.

use jmap_chat_server::{ChatMessageLifecycle, ChatStore};

/// What [`JmapExt::project`] lists for a Message hard-deleted at its
/// expiry, beside the type names of the objects it destroys.
const EXPIRED: &str = "expired Message";
use jmap_chat_types::{BodyType, Chat, ChatBan, ChatContact, DeliveryState, Message, ReadPosition};
use jmap_server::{
    BackendSetError, GetObject, Id, JmapObject, JmapReads, SetErrorType, SetObject, now_utc_string,
};
use mimid_agent_store::convert::{parse_utc_date, utc_date};
use mimid_agent_store::record::{self, Sender};
use mimid_agent_store::{Change, State, Store};
use serde_json::{Map, Value, json};

use mimid_agent_store::service::one_line_data;

use crate::command::address_of;
use crate::edits::retraction_patch;
use crate::persist::JmapExt;
use crate::render::Render;
use crate::sync::SyncError;

/// The records one commit names, each once, in the order first named.
#[derive(Default)]
struct Named {
    keys: Vec<String>,
    added: std::collections::BTreeSet<String>,
    changed: std::collections::BTreeSet<String>,
    left: std::collections::BTreeSet<String>,
}

impl Named {
    fn name(&mut self, key: String) -> String {
        if !self.keys.contains(&key) {
            self.keys.push(key.clone());
        }
        key
    }

    fn added(&mut self, key: String) {
        let key = self.name(key);
        self.added.insert(key);
    }

    fn changed(&mut self, key: String) {
        let key = self.name(key);
        self.changed.insert(key);
    }

    fn left(&mut self, key: String) {
        let key = self.name(key);
        self.left.insert(key);
    }
}

fn now() -> jmap_server::UTCDate {
    now_utc_string()
}

/// `value` as a JMAP `T`, through serde (crate-jmap's types are
/// `#[non_exhaustive]`, AGENTS.md).
fn from_json<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, SyncError> {
    serde_json::from_value(value).map_err(|e| SyncError::Store(format!("building an object: {e}")))
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<Value, SyncError> {
    serde_json::to_value(value).map_err(|e| SyncError::Store(format!("reading an object: {e}")))
}

/// Whether two values of property `key` say the same: an absent value is
/// null, `deletedForAll` false is null, an empty `editHistory` is null,
/// and two strings that are both UTCDates are the same if they name the
/// same millisecond.
fn same(key: &str, a: Option<&Value>, b: Option<&Value>) -> bool {
    fn norm<'v>(key: &str, v: Option<&'v Value>) -> Option<&'v Value> {
        match (key, v) {
            (_, None | Some(Value::Null)) => None,
            ("deletedForAll", Some(Value::Bool(false))) => None,
            ("editHistory", Some(Value::Array(a))) if a.is_empty() => None,
            ("reactions", Some(Value::Object(m))) if m.is_empty() => None,
            (_, v) => v,
        }
    }
    fn equal(a: &Value, b: &Value) -> bool {
        match (a, b) {
            (Value::String(a), Value::String(b)) => {
                a == b || parse_utc_date(a).is_some_and(|ms| parse_utc_date(b) == Some(ms))
            }
            (Value::Array(a), Value::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(a, b)| equal(a, b))
            }
            (Value::Object(a), Value::Object(b)) => {
                a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| equal(v, w)))
            }
            (a, b) => a == b,
        }
    }
    match (norm(key, a), norm(key, b)) {
        (None, None) => true,
        (Some(a), Some(b)) => equal(a, b),
        _ => false,
    }
}

/// The properties of `desired` (a whole object, as JSON) named in `keys`
/// that `existing` does not already say.
fn patch_of(existing: &Value, desired: &Value, keys: &[&str]) -> Map<String, Value> {
    let mut patch = Map::new();
    for key in keys {
        let want = desired.get(*key);
        if !same(key, existing.get(*key), want) {
            patch.insert((*key).to_owned(), want.cloned().unwrap_or(Value::Null));
        }
    }
    patch
}

/// The Message property carrying the octet count of a received text
/// the store did not keep (decision mimid-1wgh.385). RFC 8620 §1.8 names
/// an extension property with a domain and a colon, the convention
/// [`crate::render::ON_BEHALF_OF`] follows. The `body` is then the
/// placeholder [`mimid_agent_store::content::withheld_placeholder`];
/// this property tells a client that it is a placeholder and gives the
/// exact size. Absent when the record's `withheld` is `None`. INVENTED,
/// NOT FROM SPEC.
pub(crate) const WITHHELD: &str = "mimid.invalid:withheld";

/// The JMAP Attachment vendor properties for the AV metadata hints
/// (draft-mahy-mimi-av-metadata-02 §3; decision mimid-1wgh.387). They
/// are local presentation metadata: never sent over MIMI, never used to
/// allocate or fetch, and the sender's claims.
pub(crate) const AV_WIDTH: &str = "mimid.invalid:avWidth";
/// AV hint: image or video height in pixels.
pub(crate) const AV_HEIGHT: &str = "mimid.invalid:avHeight";
/// AV hint: audio or video duration in milliseconds.
pub(crate) const AV_DURATION: &str = "mimid.invalid:avDuration";
/// AV hint: accessibility text.
pub(crate) const AV_ALT: &str = "mimid.invalid:avAlt";

/// The Message properties the store owns after the message is made:
/// the content, the sending device and its trust, which an edit or
/// a retraction from another device moves (bead mimid-hehk.270;
/// docs/design/identity-trust.md §5.3, §6.2), the owner's read state
/// (`readAt`, `readDisposition`) and a sent message's per-member
/// `deliveryReceipts` (decision mimid-1wgh.11.11.4). `reactions`
/// carries each reaction's own device and trust, which those changes do
/// not move (decision mimid-islt).
const MESSAGE_CONTENT: [&str; 15] = [
    "reactions",
    "body",
    "bodyType",
    "attachments",
    "actions",
    "editedAt",
    "editHistory",
    "deletedAt",
    "deletedForAll",
    "senderDeviceId",
    "senderTrust",
    "readAt",
    "readDisposition",
    "deliveryReceipts",
    WITHHELD,
];

/// The Message properties a sent message's delivery owns: rewritten when
/// its `deliveryState` is not the record's, as when a send that was
/// queued reaches the hub (bead mimid-7n7n.19).
const MESSAGE_DELIVERY: [&str; 5] = [
    "deliveryState",
    "deliveredAt",
    "senderMsgId",
    "sentAt",
    "receivedAt",
];

/// The `deliveryState` of a message whose record says `delivery`
/// (draft-atwood-jmap-chat-00 §Message): a send queued in the agent's
/// outbox is `pending` ("enqueued but not yet acknowledged"), one the hub
/// then refused `failed`, anything else `delivered` (bead mimid-7n7n.19).
pub(crate) fn delivery_state(delivery: record::Delivery) -> DeliveryState {
    match delivery {
        record::Delivery::Pending => DeliveryState::Pending,
        record::Delivery::Failed => DeliveryState::Failed,
        _ => DeliveryState::Delivered,
    }
}

/// The `deliveredAt` of the user's own message `message`: the hub's
/// acceptance time once it is delivered, none before.
pub(crate) fn delivered_at(message: &record::Message) -> Option<jmap_server::UTCDate> {
    (message.delivery == record::Delivery::Delivered)
        .then(|| crate::convert::utc_date(message.accepted_at))
}

/// The [`MESSAGE_DELIVERY`] properties of `message`.
pub(crate) fn delivery_json(message: &record::Message) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert(
        "deliveryState".to_owned(),
        json!(delivery_state(message.delivery)),
    );
    fields.insert(
        "deliveredAt".to_owned(),
        delivered_at(message).map_or(Value::Null, |at| json!(at)),
    );
    fields.insert("senderMsgId".to_owned(), json!(message.sender_msg_id));
    fields.insert("sentAt".to_owned(), json!(utc_date(message.accepted_at)));
    fields.insert(
        "receivedAt".to_owned(),
        json!(utc_date(message.received_at)),
    );
    fields
}

/// The ChatContact properties the store owns after the contact is made.
/// `displayName` and `blocked` are the user's own, written by
/// `ChatContact/set` into the record; the record is also changed by the
/// user's other devices through the self room (docs/design/self-room.md
/// §5.3; bead mimid-7n7n.23.7), so they are written back from it.
///
/// The identity properties (bead mimid-7n7n.10.9; [`crate::trust`]) are
/// the store's too, `verified` among them, which is written apart
/// ([`JmapExt::write_contact`]).
const CONTACT_PROJECTED: [&str; 9] = [
    "did",
    "didChangedAt",
    "reachable",
    "displayName",
    "blocked",
    "comparisonCode",
    "comparisonCodeCovers",
    "trust",
    "devices",
];

/// The ReadPosition properties the store owns after it is made.
const POSITION: [&str; 2] = ["lastReadMessageId", "lastReadAt"];

/// The JSON of a record's attachment as a JMAP Attachment, with the AV
/// metadata hints that are present (decision mimid-1wgh.387). Absent
/// hints are omitted, never written as null or 0; the unprefixed names
/// are not JMAP's.
fn attachment_json(a: &record::Attachment) -> Value {
    let mut fields = Map::new();
    fields.insert("blobId".to_owned(), json!(a.blob_id));
    fields.insert("filename".to_owned(), json!(a.file_name));
    fields.insert("contentType".to_owned(), json!(a.media_type));
    fields.insert("size".to_owned(), json!(a.size));
    fields.insert("sha256".to_owned(), json!(a.sha256));
    if let Some(width) = a.width {
        fields.insert(AV_WIDTH.to_owned(), json!(width));
    }
    if let Some(height) = a.height {
        fields.insert(AV_HEIGHT.to_owned(), json!(height));
    }
    if let Some(duration) = a.duration {
        fields.insert(AV_DURATION.to_owned(), json!(duration));
    }
    if let Some(alt) = &a.alt {
        fields.insert(AV_ALT.to_owned(), json!(alt));
    }
    Value::Object(fields)
}

/// The MessageAction and Endpoint `type` of a video or voice call
/// (draft-atwood-jmap-chat-00 §Endpoint): a call to join is shown as a
/// MessageAction of this type (docs/design/agent-frontends.md §7.24).
pub(crate) const VTC: &str = "urn:ietf:params:jmap:chat:cap:vtc";

/// The JSON of a record's call as a JMAP MessageAction
/// (draft-atwood-jmap-chat-00 §MessageAction): `type` [`VTC`], `uri` the
/// URL, `label` the description if it has one, `expiresAt` the part's
/// `expires` if it has one. Only for a call that [`record::Call::is_link`].
fn action_json(call: &record::Call) -> Value {
    let mut action = Map::new();
    action.insert("type".to_owned(), json!(VTC));
    action.insert("uri".to_owned(), json!(call.url));
    if !call.description.is_empty() {
        action.insert("label".to_owned(), json!(call.description));
    }
    if let Some(at) = call.expires {
        action.insert(
            "expiresAt".to_owned(),
            json!(utc_date(u64::from(at) * 1000)),
        );
    }
    Value::Object(action)
}

/// A Message's `body` for `message`: its text, then a line of
/// [`record::Call::text`] for each call that is no link, which is shown
/// as text and never as a MessageAction (docs/design/agent-frontends.md
/// §7.24). A received text the store did not keep is the placeholder
/// [`mimid_agent_store::content::withheld_placeholder`] (decision
/// mimid-1wgh.385), so a client shows that rather than an empty message.
/// An identity notice gains a paragraph, [`notice_hint`].
fn body_json(message: &record::Message) -> Value {
    let mut body = match message.withheld {
        Some(octets) => mimid_agent_store::content::withheld_placeholder(octets),
        None => message.body.clone(),
    };
    for call in message.calls.iter().filter(|c| !c.is_link()) {
        if !body.is_empty() {
            body.push('\n');
        }
        body.push_str(&call.text());
    }
    if let Some(hint) = message.notice.as_ref().and_then(notice_hint) {
        body.push_str("\n\n");
        body.push_str(&hint);
    }
    json!(body)
}

/// What a JMAP client is told after the store's text of an identity
/// notice (docs/design/identity-trust.md §6.2): the line that acts on it,
/// to write in the system Chat, which runs the `*mimid` service's commands
/// (bead mimid-7n7n.31). IRC names its own `/msg *mimid` lines instead
/// (mimid-agent-irc `identity::notice_hint`; bead mimid-7n7n.33). The
/// contact is named as the commands here take them, `name@domain` where
/// that stands for the user URI, else the URI
/// ([`crate::command::address_of`]), each value as one line of data. A
/// notice of no other kind gets none. INVENTED, NOT FROM SPEC: the texts.
fn notice_hint(kind: &record::NoticeKind) -> Option<String> {
    use record::NoticeKind;
    const HERE: &str = "write in the system Chat:";
    let who = |user: &str| one_line_data(&address_of(user));
    Some(match kind {
        NoticeKind::IdentityChanged {
            user,
            presented: Some(scid),
            ..
        } => format!(
            "To compare the comparison code with them, {HERE} identity {who} ; to accept the \
             new identity unverified, {HERE} accept {who} {scid}",
            who = who(user),
            scid = one_line_data(scid)
        ),
        NoticeKind::IdentityChanged {
            user,
            presented: None,
            ..
        } => format!(
            "To see their devices and fingerprints, {HERE} identity {who} ; to accept them \
             without did:webvh, which warns first, {HERE} accept {who} basic",
            who = who(user)
        ),
        NoticeKind::CertificateUnverified { user, .. } if !user.is_empty() => format!(
            "To see the device's fingerprint and verify it, {HERE} identity {}",
            who(user)
        ),
        NoticeKind::CertificateUnverified { .. } => {
            format!("To list a contact's devices with their fingerprints, {HERE} identity <user>")
        }
        // The store's text names the IRC line, the user's own (`devices`,
        // for a new device of theirs and for one without their SCID)
        // or the contact's (`identity`); `devices <user>` serves both
        // here: the user's own devices with the id that forget-device
        // takes, a contact's with the line that verifies each.
        NoticeKind::NewDevice { user, .. } | NoticeKind::OwnIdentityChanged { user, .. } => {
            format!(
                "The line above is for IRC. To see the devices and their fingerprints, {HERE} \
             devices {}",
                who(user)
            )
        }
        NoticeKind::IdentityAccepted {
            user,
            scid: Some(_),
            ..
        } => format!(
            "To compare the comparison code with them, {HERE} identity {}",
            who(user)
        ),
        NoticeKind::IdentityAccepted {
            user, scid: None, ..
        } => format!(
            "To see each device's fingerprint and verify it, {HERE} identity {}",
            who(user)
        ),
        NoticeKind::VerificationChanged { user, .. } => {
            format!("To see what is verified, {HERE} identity {}", who(user))
        }
        // The removal, lost-messages and reachability notices, and any
        // later kind (NoticeKind is #[non_exhaustive]).
        _ => return None,
    })
}

fn body_type_json(body_type: mimid_agent_store::content::BodyType) -> Value {
    match body_type {
        mimid_agent_store::content::BodyType::Markdown => json!(BodyType::Markdown),
        _ => json!(BodyType::Plain),
    }
}

/// The content properties ([`MESSAGE_CONTENT`]) of `message` as JMAP
/// shows them: a retraction as [`retraction_patch`] makes it.
pub(crate) fn message_content(message: &record::Message) -> Map<String, Value> {
    let date = |ms: Option<u64>| ms.map_or(Value::Null, |ms| json!(utc_date(ms)));
    let mut fields = Map::new();
    fields.insert("body".to_owned(), body_json(message));
    fields.insert("bodyType".to_owned(), body_type_json(message.body_type));
    if let Some(octets) = message.withheld {
        fields.insert(WITHHELD.to_owned(), json!(octets));
    }
    fields.insert(
        "attachments".to_owned(),
        Value::Array(message.attachments.iter().map(attachment_json).collect()),
    );
    fields.insert(
        "actions".to_owned(),
        Value::Array(
            message
                .calls
                .iter()
                .filter(|c| c.is_link())
                .map(action_json)
                .collect(),
        ),
    );
    fields.insert("editedAt".to_owned(), date(message.edited_at));
    // The owner's own read state, for a received message
    // (draft-atwood-jmap-chat-00 §Message). Null clears it, and an
    // empty value is absent on the wire.
    fields.insert("readAt".to_owned(), date(message.read_at));
    fields.insert(
        "readDisposition".to_owned(),
        message
            .read_disposition
            .as_deref()
            .map_or(Value::Null, |disposition| json!(disposition)),
    );
    // draft-atwood-jmap-chat-mimi-00 §Message Status: only a message
    // the owner sent has deliveryReceipts, and the store writes them
    // only on such messages. The key is the reporter's Person key,
    // which is their ChatContact id.
    let receipts: Map<String, Value> = message
        .delivery_receipts
        .iter()
        .map(|(contact, receipt)| {
            let mut entry = Map::new();
            entry.insert("deliveredAt".to_owned(), date(receipt.delivered_at));
            entry.insert("readAt".to_owned(), date(receipt.read_at));
            entry.insert(
                "readDisposition".to_owned(),
                receipt
                    .read_disposition
                    .as_deref()
                    .map_or(Value::Null, |disposition| json!(disposition)),
            );
            (contact.clone(), Value::Object(entry))
        })
        .collect();
    fields.insert(
        "deliveryReceipts".to_owned(),
        if receipts.is_empty() {
            Value::Null
        } else {
            Value::Object(receipts)
        },
    );
    let history: Vec<Value> = message
        .edit_history
        .iter()
        .map(|r| {
            json!({
                "body": r.body,
                "bodyType": body_type_json(r.body_type),
                "editedAt": utc_date(r.edited_at),
            })
        })
        .collect();
    fields.insert(
        "editHistory".to_owned(),
        if history.is_empty() {
            Value::Null
        } else {
            Value::Array(history)
        },
    );
    match message.deleted {
        Some(record::Deletion { at, for_all: true }) => {
            if let Value::Object(retraction) =
                retraction_patch(&jmap_server::UTCDate::from(utc_date(at).as_str()))
            {
                fields.extend(retraction);
            }
        }
        Some(record::Deletion { at, .. }) => {
            fields.insert("deletedAt".to_owned(), json!(utc_date(at)));
            fields.insert("deletedForAll".to_owned(), Value::Null);
        }
        None => {
            fields.insert("deletedAt".to_owned(), Value::Null);
            fields.insert("deletedForAll".to_owned(), Value::Null);
        }
    }
    fields
}

/// A Message's content properties as the projection writes them: as
/// [`message_content`] renders them, but for a message deleted here alone
/// emptied as crate-jmap empties it (draft-atwood-jmap-chat-00 §Message
/// `deletedAt`: empty `body` and `attachments`, no `editHistory`; and no
/// `actions`, docs/design/agent-frontends.md §7.24), while
/// the record keeps its content for reports.
pub(crate) fn shown_content(message: &record::Message) -> Map<String, Value> {
    let mut content = message_content(message);
    if matches!(
        message.deleted,
        Some(record::Deletion { for_all: false, .. })
    ) {
        content.insert("body".to_owned(), json!(""));
        content.insert("attachments".to_owned(), json!([]));
        content.insert("actions".to_owned(), json!([]));
        content.insert("editHistory".to_owned(), Value::Null);
    }
    content
}

impl JmapExt {
    /// Writes the records `changes` name into the backend (see the module
    /// documentation).
    pub(crate) async fn project(&self, store: &Store, changes: &[Change]) -> Result<(), SyncError> {
        let (mut people, mut rooms, mut messages, mut bans, mut positions) = (
            Named::default(),
            Named::default(),
            Named::default(),
            Named::default(),
            Named::default(),
        );
        let mut gone: Vec<(&'static str, String)> = Vec::new();
        let mut system_added = false;
        let (mut invites_pending, mut invites_gone) = (Vec::new(), Vec::new());
        for change in changes.iter().cloned() {
            match change {
                Change::PersonAdded(key) => people.added(key),
                Change::PersonChanged(key) => people.changed(key),
                Change::PersonForgotten(key) => gone.push((ChatContact::TYPE_NAME, key)),
                Change::RoomAdded(key) => rooms.added(key),
                Change::RoomChanged(key) => rooms.changed(key),
                Change::RoomLeft(key) => rooms.left(key),
                Change::RoomForgotten {
                    key,
                    messages,
                    bans,
                } => {
                    gone.push((Chat::TYPE_NAME, key));
                    gone.extend(messages.into_iter().map(|m| (Message::TYPE_NAME, m)));
                    gone.extend(bans.into_iter().map(|b| (ChatBan::TYPE_NAME, b)));
                }
                Change::SystemChatAdded(_) => system_added = true,
                Change::SystemChatForgotten {
                    key,
                    contact,
                    messages,
                } => {
                    gone.push((Chat::TYPE_NAME, key));
                    gone.extend(messages.into_iter().map(|m| (Message::TYPE_NAME, m)));
                    gone.push((ChatContact::TYPE_NAME, contact));
                }
                Change::MessageAdded(key) => messages.added(key),
                Change::MessageChanged(key) => messages.changed(key),
                Change::MessageDeleted(key) => gone.push((Message::TYPE_NAME, key)),
                Change::MessageExpired(key) => gone.push((EXPIRED, key)),
                Change::BanAdded(key) => bans.added(key),
                Change::BanChanged(key) | Change::BanLifted(key) => bans.changed(key),
                Change::ReadPositionMoved(key) => positions.changed(key),
                Change::ReadPositionForgotten(key) => gone.push((ReadPosition::TYPE_NAME, key)),
                // A device is its person's ChatContact's `devices` and
                // `trust` (bead mimid-7n7n.10.9). The user's own are the
                // Session's `ownIdentity`, computed when the Session is;
                // one forgotten went with its person.
                Change::ClientAdded(key) | Change::ClientChanged(key) => {
                    let person = {
                        let state = store.state();
                        state
                            .clients()
                            .get(&key)
                            .and_then(|c| state.person_of_user(&c.user).cloned())
                    };
                    if let Some(person) = person {
                        people.changed(person);
                    }
                }
                Change::ClientForgotten(_) => {}
                Change::InvitePending(number) => invites_pending.push(number),
                Change::InviteGone(number) => invites_gone.push(number),
                // Change is #[non_exhaustive].
                _ => {}
            }
        }
        for key in &people.keys {
            self.project_person(store, key, people.added.contains(key))
                .await?;
        }
        if system_added {
            self.project_system_chat(store).await?;
        }
        for key in &rooms.keys {
            self.project_room(
                store,
                key,
                rooms.added.contains(key),
                rooms.changed.contains(key),
                rooms.left.contains(key),
            )
            .await?;
        }
        for key in &messages.keys {
            self.project_message(store, key, messages.added.contains(key))
                .await?;
        }
        for key in &bans.keys {
            self.project_ban(store, key).await?;
        }
        for key in &positions.keys {
            self.project_read_position(store, key).await?;
        }
        self.project_invites(store, &invites_pending, &invites_gone)
            .await?;
        for (type_name, key) in gone {
            match type_name {
                "ChatContact" => self.destroy_unheld::<ChatContact>(&key).await,
                "Chat" => self.destroy_unheld::<Chat>(&key).await,
                "ChatBan" => self.destroy_unheld::<ChatBan>(&key).await,
                "ReadPosition" => self.destroy_unheld::<ReadPosition>(&key).await,
                EXPIRED => self.expire(&key).await,
                _ => self.destroy_unheld::<Message>(&key).await,
            }
        }
        Ok(())
    }

    /// A read position as its ReadPosition: made if absent, else its
    /// `lastReadMessageId` and `lastReadAt` written where they differ. A
    /// JMAP write shows it already, so writes nothing.
    async fn project_read_position(&self, store: &Store, key: &str) -> Result<(), SyncError> {
        let Some(position) = store.state().read_positions().get(key).cloned() else {
            return Ok(());
        };
        let rendered = self
            .render(&store.state())
            .read_position(&position)
            .map_err(SyncError::Store)?;
        let id = Id::from(key);
        match self.stored::<ReadPosition>(&id).await? {
            None => {
                self.inner
                    .insert_object(
                        &self.account,
                        from_json::<ReadPosition>(Value::Object(rendered))?,
                    )
                    .await?;
            }
            Some(existing) => {
                let patch = patch_of(&to_json(&existing)?, &Value::Object(rendered), &POSITION);
                if !patch.is_empty() {
                    self.inner
                        .update_object::<ReadPosition>(
                            &self.account,
                            &self.account,
                            &id,
                            from_json(Value::Object(patch))?,
                        )
                        .await?;
                }
            }
        }
        Ok(())
    }

    /// The stored object `id` of type `O`.
    async fn stored<O: GetObject + Send + Sync>(&self, id: &Id) -> Result<Option<O>, SyncError> {
        let (mut found, _) = self
            .inner
            .get_objects::<O>(
                &self.account,
                &self.account,
                Some(std::slice::from_ref(id)),
                None,
            )
            .await?;
        Ok(found.pop())
    }

    /// Stores `object`, made for a record added whose object
    /// [`Self::stored`] did not find, unless a JMAP write hook stored it
    /// since ([`crate::AgentChat::insert_shown`]): a save that is not the
    /// write's own can take the write's changes between the hook's
    /// record and its object, and the hook's object, which the `/set`
    /// response shows, is then kept. Failing on it would leave the rest
    /// of the save's changes unshown (bead mimid-hehk.307).
    async fn insert_unshown<O: SetObject + Send + Sync>(&self, object: O) -> Result<(), SyncError> {
        match self.inner.insert_object(&self.account, object).await {
            Err(BackendSetError::SetError(e)) if e.error_type == SetErrorType::AlreadyExists => {
                Ok(())
            }
            inserted => inserted.map(drop).map_err(SyncError::from),
        }
    }

    /// Pending invites as invited Chats (draft-atwood-jmap-chat-00
    /// §Invitations; bead mimid-1wgh.298, decision mimid-1wgh.333): each
    /// invite in `pending` that is still pending gets its Chat if it has
    /// none ([`crate::render::Render::invited_chat`]); each in `gone`
    /// loses it, unless its key now is, or is kept for, the record of the
    /// room accepting it joined ([`Store::accept_invite_as`]), whose
    /// Chat it becomes.
    async fn project_invites(
        &self,
        store: &Store,
        pending: &[u64],
        gone: &[u64],
    ) -> Result<(), SyncError> {
        for number in pending {
            let chat = {
                let state = store.state();
                let Some(invite) = state.invites.iter().find(|i| i.number == *number) else {
                    continue;
                };
                self.render(&state).invited_chat(invite, now())
            };
            let Some(chat) = chat else { continue };
            if self.stored::<Chat>(&chat.id).await?.is_none() {
                self.inner.insert_object(&self.account, chat).await?;
            }
        }
        for number in gone {
            let key = record::invite_key(*number);
            let joined = {
                let state = store.state();
                state.rooms().contains_key(&key)
                    || state.invite_room_keys.values().any(|k| *k == key)
            };
            if !joined {
                self.destroy_unheld::<Chat>(&key).await;
            }
        }
        Ok(())
    }

    /// Destroys object `key` of type `O`, whose record is gone, if the
    /// backend holds it; a failure is logged, since the record is gone
    /// already.
    async fn destroy_unheld<O: SetObject + Send + Sync>(&self, key: &str) {
        match self
            .inner
            .destroy_object::<O>(&self.account, &self.account, &Id::from(key))
            .await
        {
            Ok(()) => {}
            Err(BackendSetError::SetError(e)) if e.error_type == SetErrorType::NotFound => {}
            Err(error) => tracing::error!(
                name: "agent_chat_destroy_failed",
                type_name = O::TYPE_NAME,
                error = &error as &dyn std::error::Error,
                "an object whose record was deleted was not destroyed"
            ),
        }
    }

    /// Hard-deletes Message `key`, whose record expired
    /// (draft-atwood-jmap-chat-00 §Message: "A hard-deleted message appears
    /// in the `destroyed` list of subsequent `Message/changes` responses";
    /// crate-jmap's `expire_message` also unpins it, §Chat
    /// `pinnedMessageIds`); nothing if the backend has no such Message.
    async fn expire(&self, key: &str) {
        if let Err(error) = self
            .inner
            .expire_message(&self.account, &self.account, &Id::from(key))
            .await
        {
            tracing::error!(
                name: "agent_chat_expire_failed",
                error = &error as &dyn std::error::Error,
                "a Message whose record expired was not destroyed"
            );
        }
    }

    /// The records of `state` rendered as this front end names users.
    fn render<'a>(&'a self, state: &'a State) -> Render<'a> {
        Render {
            state,
            account: &self.account,
            user: &self.user,
        }
    }

    /// Whether `user` has a JMAP id: the user, or a person with a
    /// ChatContact.
    fn names(&self, store: &Store, user: &str) -> bool {
        self.render(&store.state()).known_id(user).is_some()
    }

    /// A person record as its ChatContact: made when `added` and absent,
    /// else its `did`, `didChangedAt`, `reachable`, `displayName` and
    /// `blocked` written where they differ.
    async fn project_person(&self, store: &Store, key: &str, added: bool) -> Result<(), SyncError> {
        let Some(person) = store.state().people().get(key).cloned() else {
            return Ok(());
        };
        let id = Id::from(key);
        let existing = self.stored::<ChatContact>(&id).await?;
        let mut projected = json!({
            "did": person.did,
            "didChangedAt": person.did_changed_at.map(utc_date),
            "reachable": crate::render::reachable(&person),
            "displayName": person.display_name,
            "blocked": person.blocked,
        });
        if let Value::Object(map) = &mut projected {
            map.extend(crate::trust::contact_props(&store.state(), &person));
        }
        match existing {
            None if added => {
                let contact = self
                    .render(&store.state())
                    .person(&person)
                    .map_err(SyncError::Store)?;
                self.inner
                    .insert_object(
                        &self.account,
                        from_json::<ChatContact>(Value::Object(contact))?,
                    )
                    .await?;
            }
            None => {}
            Some(contact) => self.write_contact(&id, &contact, &projected).await?,
        }
        Ok(())
    }

    /// Writes into ChatContact `id`, now `contact`, the [`CONTACT_PROJECTED`]
    /// properties and `verified` of `projected` that differ, as one patch.
    ///
    /// crate-jmap's `MemoryBackend` holds to draft-atwood-jmap-chat-00
    /// §Verifying a Contact only the owner's verification patches, those
    /// naming `verified` and no server-set trust property; one naming
    /// `trust` is the backend's own write of what its end-to-end layer
    /// computed and is stored as given. A change of `verified` therefore
    /// carries the record's `trust` with it, whether or not that changed,
    /// so that the backend records the store's view rather than
    /// recomputing its own (bead mimid-1wgh.291).
    async fn write_contact(
        &self,
        id: &Id,
        contact: &ChatContact,
        projected: &Value,
    ) -> Result<(), SyncError> {
        let mut patch = patch_of(&to_json(contact)?, projected, &CONTACT_PROJECTED);
        let verified = projected.get("verified").cloned().unwrap_or(json!(false));
        if contact.verified != (verified == json!(true)) {
            patch.insert("verified".to_owned(), verified);
            let trust = projected.get("trust").cloned().unwrap_or(Value::Null);
            patch.insert("trust".to_owned(), trust);
        }
        if patch.is_empty() {
            return Ok(());
        }
        self.inner
            .update_object::<ChatContact>(
                &self.account,
                &self.account,
                id,
                from_json(Value::Object(patch))?,
            )
            .await
            .map_err(SyncError::from)?;
        Ok(())
    }

    /// The system Chat and its contact (bead mimid-7n7n.28, step 2), each
    /// made if absent: an object that exists was shown already.
    async fn project_system_chat(&self, store: &Store) -> Result<(), SyncError> {
        let Some(chat) = store.state().system_chat.clone() else {
            return Ok(());
        };
        let (contact, object) = {
            let state = store.state();
            let render = self.render(&state);
            (
                render.system_contact(&chat).map_err(SyncError::Store)?,
                render.system_chat(&chat).map_err(SyncError::Store)?,
            )
        };
        if self
            .stored::<ChatContact>(&Id::from(chat.contact.as_str()))
            .await?
            .is_none()
        {
            self.inner
                .insert_object(
                    &self.account,
                    from_json::<ChatContact>(Value::Object(contact))?,
                )
                .await?;
        }
        if self
            .stored::<Chat>(&Id::from(chat.key.as_str()))
            .await?
            .is_none()
        {
            self.inner
                .insert_object(&self.account, from_json::<Chat>(Value::Object(object))?)
                .await?;
        }
        Ok(())
    }

    /// A room record as its Chat: made when `added` and absent, named by
    /// the room's name; else, when `changed`, its `members` shown again
    /// from the participants, and, when `left`, the accountId taken out of
    /// them. An added room whose Chat exists was made by a JMAP write,
    /// which shows it.
    async fn project_room(
        &self,
        store: &Store,
        key: &str,
        added: bool,
        changed: bool,
        left: bool,
    ) -> Result<(), SyncError> {
        let Some(room) = store.state().rooms().get(key).cloned() else {
            return Ok(());
        };
        // A call's own room gets no Chat and no object of its own: the
        // call IS the room, derived on read (Render::new_call), so
        // there is nothing to project.
        if crate::render::Render::is_call_room(&room) {
            return Ok(());
        }
        let id = Id::from(key);
        let existing = self.stored::<Chat>(&id).await?;
        // The room's local expiry policy, which another front end may set
        // (docs/design/agent-frontends.md §7.21).
        if let Some(chat) = &existing
            && changed
            && chat.message_expiry_seconds != room.message_expiry_seconds
        {
            self.inner
                .update_object::<Chat>(
                    &self.account,
                    &self.account,
                    &id,
                    from_json(json!({ "messageExpirySeconds": room.message_expiry_seconds }))?,
                )
                .await?;
        }
        let members = match existing {
            None if added => {
                let mut chat = self.render(&store.state()).new_chat(&room, now());
                if left && let Some(members) = &mut chat.members {
                    members.retain(|m| m.id != self.account);
                }
                self.insert_unshown(chat).await?;
                return Ok(());
            }
            // A Chat a client is destroying.
            None => return Ok(()),
            // A direct Chat has no members (draft-atwood-jmap-chat-00
            // §Chat `members`: "Group chats only").
            Some(chat) if chat.kind == jmap_chat_types::ChatKind::Direct => return Ok(()),
            Some(chat) => {
                // A group Chat made before it had one (bead mimid-1wgh.294).
                if chat.history_visibility.is_none() {
                    self.inner
                        .update_object::<Chat>(
                            &self.account,
                            &self.account,
                            &id,
                            from_json(json!({
                                "historyVisibility": crate::render::HISTORY_VISIBILITY,
                            }))?,
                        )
                        .await?;
                }
                chat.members.unwrap_or_default()
            }
        };
        // `added` with a Chat already there: the invited Chat of an invite
        // accepted here, which becomes the room's (decision mimid-1wgh.333).
        let mut after = if changed || (added && record::invite_number(key).is_some()) {
            self.render(&store.state()).members(&room, &members, &now())
        } else {
            members.clone()
        };
        if left {
            after.retain(|m| m.id != self.account);
        }
        if after != members {
            self.inner
                .update_object::<Chat>(
                    &self.account,
                    &self.account,
                    &id,
                    from_json(json!({ "members": after }))?,
                )
                .await?;
        }
        Ok(())
    }

    /// A message record as its Message: made when `added` and absent;
    /// else, unless `added` (a JMAP write made the object), its content
    /// written where it differs.
    async fn project_message(
        &self,
        store: &Store,
        key: &str,
        added: bool,
    ) -> Result<(), SyncError> {
        let Some(message) = store.state().messages().get(key).cloned() else {
            return Ok(());
        };
        // A room with no Chat has nowhere to put a Message
        // (crate::render::Render::is_call_room).
        if store
            .state()
            .rooms()
            .get(&message.room)
            .is_some_and(crate::render::Render::is_call_room)
        {
            return Ok(());
        }
        let id = Id::from(key);
        match self.stored::<Message>(&id).await? {
            None if added => {
                if let Sender::User(user) = &message.sender
                    && !self.names(store, user)
                {
                    return Err(SyncError::Store(format!(
                        "message {key} names a sender with no ChatContact"
                    )));
                }
                let mut jmap = self
                    .render(&store.state())
                    .new_message(&message)
                    .map_err(SyncError::Store)?;
                jmap.delivery_state = delivery_state(message.delivery);
                self.insert_unshown(jmap).await?;
            }
            // A Message a client is destroying.
            None => {}
            Some(_) if added => {}
            Some(existing) => {
                let existing = to_json(&existing)?;
                // The content as the type writes it, merged over the
                // object, so only what really differs is written.
                let mut desired = existing.clone();
                let reactions = self.render(&store.state()).reactions(&message);
                // A send that was queued and has now reached the hub, or
                // been refused (bead mimid-7n7n.19).
                let settled = !same(
                    "deliveryState",
                    existing.get("deliveryState"),
                    Some(&json!(delivery_state(message.delivery))),
                );
                if let Value::Object(desired) = &mut desired {
                    desired.extend(shown_content(&message));
                    desired.extend(crate::trust::sender_props(&message));
                    desired.insert("reactions".to_owned(), reactions);
                    // A Message that was a stub and is not any more (an
                    // edit within the limit) loses the property: the
                    // JSON merge patch takes a null out.
                    if message.withheld.is_none() {
                        desired.insert(WITHHELD.to_owned(), Value::Null);
                    }
                    if settled {
                        desired.extend(delivery_json(&message));
                    }
                }
                let desired = to_json(&from_json::<Message>(desired)?)?;
                let mut patch = patch_of(&existing, &desired, &MESSAGE_CONTENT);
                if settled {
                    patch.extend(patch_of(&existing, &desired, &MESSAGE_DELIVERY));
                }
                if !patch.is_empty() {
                    self.inner
                        .update_object::<Message>(
                            &self.account,
                            &self.account,
                            &id,
                            from_json(Value::Object(patch))?,
                        )
                        .await?;
                }
            }
        }
        Ok(())
    }

    /// A ban record as its ChatBan: made when absent, destroyed when the
    /// record is gone.
    async fn project_ban(&self, store: &Store, key: &str) -> Result<(), SyncError> {
        let ban = store.state().bans().get(key).cloned();
        let id = Id::from(key);
        let existing = self.stored::<ChatBan>(&id).await?;
        match (ban, existing) {
            (Some(ban), None) => {
                if !(self.names(store, &ban.user) && self.names(store, &ban.banned_by)) {
                    return Err(SyncError::Store(format!(
                        "ban {key} names a user with no ChatContact"
                    )));
                }
                let chat_ban = self.render(&store.state()).new_ban(&ban, now());
                self.insert_unshown(chat_ban).await?;
            }
            (None, Some(_)) => {
                self.inner
                    .destroy_object::<ChatBan>(&self.account, &self.account, &id)
                    .await?;
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use mimid_agent_store::content::BodyType as Body;
    use mimid_agent_store::notice;
    use mimid_agent_store::record::{Message as MessageRecord, NoticeKind, Sender};

    use jmap_chat_types::ChatBan;
    use jmap_server::Id;
    use serde_json::json;

    use super::{AV_ALT, AV_DURATION, AV_HEIGHT, AV_WIDTH, WITHHELD, message_content};
    const ALICE: &str = "mimi://a.example/u/alice";
    /// [`ALICE`] as the system Chat's commands take her.
    const ADDRESS: &str = "alice@a.example";
    const SCID: &str = "QmPinnedScid";
    const NEW_SCID: &str = "QmPresentedScid";
    const FINGERPRINT: &str = "123456789012345678901234567890";

    /// A save that is not a JMAP write's own can take the write's
    /// changes between the write hook's record and its object
    /// ([`crate::AgentChat::insert_shown`]): the save then finds no
    /// object, and by the time it stores one the hook has. The hook's
    /// object stays, and the save goes on to the rest of its changes,
    /// where it used to fail and leave them unshown: the system Chat's
    /// answer to a request, here (bead mimid-hehk.307).
    #[tokio::test]
    async fn an_object_a_write_hook_stored_since_the_save_looked_is_kept() {
        let inner = jmap_chat_server::memory::MemoryBackend::new();
        let account = Id::from("A1");
        inner.register_account(&account);
        let ext = crate::persist::JmapExt {
            inner,
            account,
            user: ALICE.to_owned(),
        };
        let ban = |reason: &str| {
            let mut ban = ChatBan::new(
                Id::from("B1"),
                Id::from("R1"),
                Id::from("P1"),
                Id::from("P2"),
                super::now(),
            );
            ban.reason = Some(reason.to_owned());
            ban
        };
        assert!(
            ext.stored::<ChatBan>(&Id::from("B1"))
                .await
                .unwrap()
                .is_none()
        );
        ext.inner
            .insert_object(&ext.account, ban("the hook's"))
            .await
            .unwrap();
        ext.insert_unshown(ban("the save's")).await.unwrap();
        let kept = ext.stored::<ChatBan>(&Id::from("B1")).await.unwrap();
        assert_eq!(kept.unwrap().reason.as_deref(), Some("the hook's"));
    }

    /// A notice of the agent's as the store keeps it: `text` from
    /// `mimid_agent_store::notice`, `kind` what it says.
    fn notice_record(text: String, kind: NoticeKind) -> MessageRecord {
        MessageRecord {
            key: "N1".into(),
            room: "R1".into(),
            seq: 1,
            sender: Sender::Agent,
            mimi_id: None,
            aliases: Vec::new(),
            accepted_at: 1_764_000_000_000,
            received_at: 1_764_000_000_000,
            sender_msg_id: "N1".into(),
            body: text,
            body_type: Body::Plain,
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
            notice: Some(kind),
            withheld: None,
            expiry: Default::default(),
            read_at: None,
            read_disposition: None,
            delivery: Default::default(),
            delivery_receipts: Default::default(),
            ext: Default::default(),
        }
    }

    /// The `body` a JMAP client reads for `record`.
    fn body(record: &MessageRecord) -> String {
        message_content(record)["body"].as_str().unwrap().to_owned()
    }

    /// Regression test for bead mimid-7n7n.33: each identity notice's
    /// body is the store's text, unchanged, then one paragraph naming the
    /// line to write in the system Chat, which takes the service's
    /// commands (bead mimid-7n7n.31), with the contact as `name@domain`,
    /// and no IRC `/msg *mimid` line. The expectations are written out
    /// here from mimid-agent-store's service command table, not taken
    /// from the code under test.
    #[test]
    fn an_identity_notice_names_the_line_to_write_in_the_system_chat() {
        let cases = [
            (
                notice::identity_notice(ALICE, SCID, Some(NEW_SCID)),
                NoticeKind::IdentityChanged {
                    user: ALICE.into(),
                    pinned: SCID.into(),
                    presented: Some(NEW_SCID.into()),
                },
                vec![
                    format!("identity {ADDRESS}"),
                    format!("accept {ADDRESS} {NEW_SCID}"),
                ],
            ),
            (
                notice::identity_notice(ALICE, SCID, None),
                NoticeKind::IdentityChanged {
                    user: ALICE.into(),
                    pinned: SCID.into(),
                    presented: None,
                },
                vec![
                    format!("identity {ADDRESS}"),
                    format!("accept {ADDRESS} basic"),
                ],
            ),
            (
                notice::certificate_notice(ALICE, true, "", "ab12", Some(FINGERPRINT)),
                NoticeKind::CertificateUnverified {
                    user: ALICE.into(),
                    certificate: "ab12".into(),
                    expired: true,
                    problem: String::new(),
                },
                vec![format!("identity {ADDRESS}")],
            ),
            (
                notice::new_device_notice(ALICE, Some(FINGERPRINT), false),
                NoticeKind::NewDevice {
                    user: ALICE.into(),
                    client: "C1".into(),
                    fingerprint: Some(FINGERPRINT.into()),
                    devices: None,
                },
                vec![format!("devices {ADDRESS}")],
            ),
            (
                notice::own_new_device_notice(Some(FINGERPRINT), 2),
                NoticeKind::NewDevice {
                    user: ALICE.into(),
                    client: "C1".into(),
                    fingerprint: Some(FINGERPRINT.into()),
                    devices: Some(2),
                },
                vec![format!("devices {ADDRESS}")],
            ),
            (
                notice::own_identity_notice("QmOwn", None, Some(FINGERPRINT)),
                NoticeKind::OwnIdentityChanged {
                    user: ALICE.into(),
                    client: "C1".into(),
                    scid: "QmOwn".into(),
                    presented: None,
                },
                vec![format!("devices {ADDRESS}")],
            ),
            (
                notice::certificate_notice("a member", false, "bad", "ab12", None),
                NoticeKind::CertificateUnverified {
                    user: String::new(),
                    certificate: "ab12".into(),
                    expired: false,
                    problem: "bad".into(),
                },
                vec!["identity <user>".to_owned()],
            ),
            (
                notice::identity_accepted_notice(ALICE, Some(NEW_SCID)),
                NoticeKind::IdentityAccepted {
                    user: ALICE.into(),
                    previous: Some(SCID.into()),
                    scid: Some(NEW_SCID.into()),
                },
                vec![format!("identity {ADDRESS}")],
            ),
            (
                notice::identity_accepted_notice(ALICE, None),
                NoticeKind::IdentityAccepted {
                    user: ALICE.into(),
                    previous: Some(SCID.into()),
                    scid: None,
                },
                vec![format!("identity {ADDRESS}")],
            ),
            (
                notice::verification_notice(ALICE, Some("12345"), true),
                NoticeKind::VerificationChanged {
                    user: ALICE.into(),
                    client: Some("C1".into()),
                    verified: true,
                },
                vec![format!("identity {ADDRESS}")],
            ),
            (
                notice::verification_notice(ALICE, None, false),
                NoticeKind::VerificationChanged {
                    user: ALICE.into(),
                    client: None,
                    verified: false,
                },
                vec![format!("identity {ADDRESS}")],
            ),
        ];
        for (text, kind, wanted) in cases {
            let shown = body(&notice_record(text.clone(), kind.clone()));
            let (first, hint) = shown
                .split_once("\n\n")
                .unwrap_or_else(|| panic!("no paragraph for {kind:?}: {shown}"));
            assert_eq!(first, text, "the store's text, unchanged");
            if let NoticeKind::IdentityAccepted { scid: None, .. } = kind {
                assert!(first.contains("Security warning"), "{first}");
            }
            assert!(!hint.contains('\n'), "one paragraph: {hint}");
            assert!(hint.contains("system Chat"), "{kind:?}: {hint}");
            assert!(!hint.contains("/msg"), "{kind:?} names IRC's line: {hint}");
            for part in wanted {
                let line = format!("write in the system Chat: {part}");
                assert!(hint.contains(&line), "{kind:?} lacks {line:?}: {hint}");
            }
        }
    }

    /// A notice of another kind, and a message, are shown as stored.
    #[test]
    fn other_notices_and_messages_get_no_paragraph() {
        let removal = notice_record(
            notice::removal_notice(ALICE),
            NoticeKind::RemovedWithoutAppDataUpdate {
                user: ALICE.into(),
                epoch: 3,
            },
        );
        assert_eq!(body(&removal), notice::removal_notice(ALICE));
        let mut message = notice_record("hello\n\nthere".into(), NoticeKind::ProviderReachable);
        message.notice = None;
        message.sender = Sender::User(ALICE.into());
        assert_eq!(body(&message), "hello\n\nthere");
    }

    /// Decision mimid-1wgh.387: an attachment with AV metadata hints
    /// carries exactly the four vendor properties that have a value,
    /// and an ordinary attachment carries none. No unprefixed
    /// width/height/duration/alt is invented.
    #[test]
    fn av_hints_are_projected_as_vendor_properties_only_when_present() {
        let mut message = notice_record("a video".into(), NoticeKind::ProviderReachable);
        message.notice = None;
        message.sender = Sender::User(ALICE.into());
        message
            .attachments
            .push(mimid_agent_store::record::Attachment {
                blob_id: "b1".into(),
                file_name: "puppies.mp4".into(),
                media_type: "video/mp4".into(),
                size: 12345,
                sha256: "ab".repeat(32),
                width: Some(1920),
                height: Some(1080),
                duration: Some(37000),
                alt: Some("two puppies".into()),
            });
        let content = message_content(&message);
        assert_eq!(
            content["attachments"],
            json!([{
                "blobId": "b1",
                "filename": "puppies.mp4",
                "contentType": "video/mp4",
                "size": 12345,
                "sha256": "ab".repeat(32),
                AV_WIDTH: 1920,
                AV_HEIGHT: 1080,
                AV_DURATION: 37000,
                AV_ALT: "two puppies",
            }])
        );

        let mut ordinary = notice_record("a file".into(), NoticeKind::ProviderReachable);
        ordinary.notice = None;
        ordinary.sender = Sender::User(ALICE.into());
        ordinary
            .attachments
            .push(mimid_agent_store::record::Attachment {
                blob_id: "b2".into(),
                file_name: "a.txt".into(),
                media_type: "text/plain".into(),
                size: 3,
                sha256: "cd".repeat(32),
                width: None,
                height: None,
                duration: None,
                alt: None,
            });
        let content = message_content(&ordinary);
        let attachment = &content["attachments"][0];
        assert_eq!(
            attachment,
            &json!({
                "blobId": "b2",
                "filename": "a.txt",
                "contentType": "text/plain",
                "size": 3,
                "sha256": "cd".repeat(32),
            })
        );
        for property in ["width", "height", "duration", "alt"] {
            assert!(
                !attachment
                    .as_object()
                    .expect("an Attachment object")
                    .contains_key(property),
                "unprefixed {property}: {attachment:?}"
            );
        }

        // One present hint is one property: absent hints stay absent.
        let mut partial = ordinary.clone();
        partial.attachments[0].duration = Some(9450);
        let content = message_content(&partial);
        let attachment = content["attachments"][0].as_object().unwrap();
        assert_eq!(attachment.get(AV_DURATION), Some(&json!(9450)));
        assert!(!attachment.contains_key(AV_WIDTH));
        assert!(!attachment.contains_key(AV_HEIGHT));
        assert!(!attachment.contains_key(AV_ALT));
    }

    /// A received text past the store's limit is shown as the
    /// placeholder, with its size, and never as an empty message; the
    /// vendor property says it is a placeholder and how large the text
    /// was (decision mimid-1wgh.385). An ordinary message is unchanged
    /// and has no such property.
    #[test]
    fn a_withheld_text_is_a_placeholder_and_carries_its_size() {
        let mut message = notice_record(String::new(), NoticeKind::ProviderReachable);
        message.notice = None;
        message.sender = Sender::User(ALICE.into());
        message.withheld = Some(mimid_agent_store::content::MAX_RECEIVED_TEXT_LEN as u64 + 1);
        let content = message_content(&message);
        assert_eq!(content["body"], "[message too long to show: 257 KiB]");
        assert_ne!(content["body"], "", "not an empty message");
        assert_eq!(
            content[WITHHELD],
            mimid_agent_store::content::MAX_RECEIVED_TEXT_LEN as u64 + 1
        );

        let mut ordinary = notice_record("hello".into(), NoticeKind::ProviderReachable);
        ordinary.notice = None;
        ordinary.sender = Sender::User(ALICE.into());
        let content = message_content(&ordinary);
        assert_eq!(content["body"], "hello");
        assert!(
            !content.contains_key(WITHHELD),
            "an ordinary message has no withheld property: {content:?}"
        );
    }
    /// draft-atwood-jmap-chat-mimi-00 §Message Status and
    /// draft-atwood-jmap-chat-00 §Message `readAt`, `readDisposition`,
    /// `deliveryReceipts`: the store's read state and receipts are
    /// projected, and cleared when the record clears them.
    #[test]
    fn read_state_and_delivery_receipts_are_projected() {
        use mimid_agent_store::record::DeliveryReceipt;
        let at = |ms| mimid_agent_store::convert::utc_date(ms);
        let mut message = notice_record("hello".into(), NoticeKind::ProviderReachable);
        message.notice = None;
        message.sender = Sender::User(ALICE.into());
        message.read_at = Some(1_764_000_000_123);
        message.read_disposition = Some("voice-listened".into());
        message.delivery_receipts.insert(
            "C1".into(),
            DeliveryReceipt {
                delivered_at: Some(1_764_000_000_100),
                read_at: Some(1_764_000_000_123),
                read_disposition: Some("displayed".into()),
            },
        );
        let content = message_content(&message);
        assert_eq!(content["readAt"], json!(at(1_764_000_000_123)));
        assert_eq!(content["readDisposition"], json!("voice-listened"));
        assert_eq!(
            content["deliveryReceipts"],
            json!({"C1": {
                "deliveredAt": at(1_764_000_000_100),
                "readAt": at(1_764_000_000_123),
                "readDisposition": "displayed",
            }})
        );
        // No deviceDeliveredAt is invented for MIMI, which has no
        // device-delivery signal (decision mimid-1wgh.11.11.4).
        let entry = content["deliveryReceipts"]["C1"].as_object().unwrap();
        assert_eq!(entry.len(), 3, "{entry:?}");
        assert!(!entry.contains_key("deviceDeliveredAt"));

        message.read_at = None;
        message.read_disposition = None;
        message.delivery_receipts.clear();
        let content = message_content(&message);
        assert_eq!(content["readAt"], json!(null));
        assert_eq!(content["readDisposition"], json!(null));
        assert_eq!(content["deliveryReceipts"], json!(null));
    }
}
