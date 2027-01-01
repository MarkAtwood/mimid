//! The results of an [`crate::Answer`] whose shape this protocol defines
//! (docs/design/agent-frontend-protocol.md §4.4). Each reads a
//! [`Payload`] strictly, as the messages are read, and writes one.
//!
//! Which request gets which:
//!
//! | Request | Result |
//! |---|---|
//! | `Subscribe`, `Ping`, `HideRoom`, `Allow`, `Deny`, `DeclineInvite`, `SendCallSignal` | none |
//! | `History` | [`HistoryPage`]: images, a stub in place of one too large for a frame |
//! | `AttachmentLink` | [`Link`] |
//! | `BlobPut` not `last` | [`BlobUpload`] |
//! | `BlobPut` `last`, `BlobInfo` | [`BlobInfo`] |
//! | `BlobGet` | [`BlobChunk`] |
//! | `Service` | [`ServiceReply`] |
//! | `Login` | [`Credential`] |
//! | `ScramStart` | [`ScramChallenge`] |
//! | `ScramFinish` | [`ScramFinal`] |
//! | `RecordCounts` | [`RecordCounts`] |
//! | every other Store action | [`ActionResult`] |

use mimid_live::cbor::Value;

use crate::fields::{Extra, Fields, Writer};
use crate::message::{RecordStub, RecordType, names};
use crate::payload::{Payload, RecordImage};
use crate::{BLOB_CHUNK_LEN, DecodeError};

/// A result whose shape the protocol defines.
pub trait AnswerResult: Sized {
    /// Reads `payload`.
    ///
    /// # Errors
    ///
    /// The [`DecodeError`] of a payload that is not this result.
    fn from_payload(payload: Payload) -> Result<Self, DecodeError>;

    /// The payload.
    fn to_payload(&self) -> Payload;
}

/// Implements [`AnswerResult`] from a reader of its fields and a writer
/// of its members.
macro_rules! answer_result {
    ($name:ident, $what:literal, |$f:ident| $read:expr, |$s:ident, $w:ident| $write:expr) => {
        impl AnswerResult for $name {
            fn from_payload(payload: Payload) -> Result<Self, DecodeError> {
                let mut $f = $crate::fields::Fields::of($what, payload.into_value())?;
                let mut value: Self = $read?;
                value.extra = $f.rest();
                Ok(value)
            }

            fn to_payload(&self) -> Payload {
                let $s = self;
                let mut $w = Writer::default();
                $write;
                Payload::read($w.finish(&$s.extra))
            }
        }
    };
}

/// The result of `History`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPage {
    /// The messages, oldest first: each its image, or its stub if the
    /// image does not fit in a frame (decision mimid-1wgh.275 item 4;
    /// decision mimid-1wgh.346).
    pub messages: Vec<HistoryEntry>,
    /// Whether there are more beyond the page, in its direction.
    pub more: bool,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// One message of a [`HistoryPage`]: its image, or the stub of one too
/// large for a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HistoryEntry {
    /// The message's image.
    Message(RecordImage),
    /// `{type, key, tooLarge, size, ? room}`, in place of the image; its
    /// `type` is always `Message`.
    Stub(RecordStub),
}

impl HistoryEntry {
    /// An entry: a stub if it is a map with a `tooLarge` member, as a
    /// `Records` entry is; else an image (decision mimid-1wgh.346). A
    /// page holds only messages, so a stub's `type` must be `Message`,
    /// checked before its other members (decision mimid-1wgh.346 item 2).
    fn read(value: Value) -> Result<Self, DecodeError> {
        let stub = matches!(&value, Value::Map(entries)
            if entries.iter().any(|(k, _)| matches!(k, Value::Text(t) if t == "tooLarge")));
        if stub {
            let mut f = Fields::of("messages", value)?;
            if RecordType::read(&mut f, "type")? != RecordType::Message {
                return Err(DecodeError::Invalid("type"));
            }
            RecordStub::read_rest(RecordType::Message, f).map(Self::Stub)
        } else {
            RecordImage::new(value).map(Self::Message)
        }
    }

    fn value(&self) -> Value {
        match self {
            Self::Message(image) => image.value().clone(),
            Self::Stub(stub) => stub.value(),
        }
    }

    /// The message's key: the image's `key` if it is text, or the
    /// stub's.
    #[must_use]
    pub fn key(&self) -> Option<&str> {
        match self {
            Self::Message(image) => image.key(),
            Self::Stub(stub) => Some(&stub.key),
        }
    }
}

impl From<RecordImage> for HistoryEntry {
    fn from(image: RecordImage) -> Self {
        Self::Message(image)
    }
}

impl From<RecordStub> for HistoryEntry {
    fn from(stub: RecordStub) -> Self {
        Self::Stub(stub)
    }
}

answer_result!(
    HistoryPage,
    "result",
    |f| Ok::<_, DecodeError>(HistoryPage {
        messages: f
            .array("messages")?
            .into_iter()
            .map(HistoryEntry::read)
            .collect::<Result<_, _>>()?,
        more: f.bool("more")?,
        extra: Vec::new(),
    }),
    |s, w| w
        .put(
            "messages",
            Value::Array(s.messages.iter().map(HistoryEntry::value).collect()),
        )
        .bool("more", s.more)
);

/// The result of `AttachmentLink`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The link.
    pub url: String,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

answer_result!(
    Link,
    "result",
    |f| Ok::<_, DecodeError>(Link {
        url: f.text("url")?,
        extra: Vec::new(),
    }),
    |s, w| w.text("url", &s.url)
);

/// The result of a `BlobPut` that is not the last chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobUpload {
    /// The upload the next chunk names.
    pub upload: u64,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

answer_result!(
    BlobUpload,
    "result",
    |f| Ok::<_, DecodeError>(BlobUpload {
        upload: f.uint("upload")?,
        extra: Vec::new(),
    }),
    |s, w| w.uint("upload", s.upload)
);

/// The result of the last `BlobPut` and of `BlobInfo`
/// (mimid-agent-store `blobs::BlobInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobInfo {
    /// The blob id.
    pub blob_id: String,
    /// Its length in octets.
    pub size: u64,
    /// The SHA-256 of its content.
    pub sha256: [u8; 32],
    /// Members the CDDL does not name.
    pub extra: Extra,
}

answer_result!(
    BlobInfo,
    "result",
    |f| Ok::<_, DecodeError>(BlobInfo {
        blob_id: f.key("blobId")?,
        size: f.uint("size")?,
        sha256: f
            .bytes("sha256")?
            .try_into()
            .map_err(|_| DecodeError::BadLength {
                member: "sha256",
                max: 32,
            })?,
        extra: Vec::new(),
    }),
    |s, w| w
        .text("blobId", &s.blob_id)
        .uint("size", s.size)
        .bytes("sha256", &s.sha256)
);

/// The result of `BlobGet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobChunk {
    /// At most [`BLOB_CHUNK_LEN`] octets from the request's `offset`;
    /// empty at or past the end.
    pub data: Vec<u8>,
    /// The blob's whole length.
    pub size: u64,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

answer_result!(
    BlobChunk,
    "result",
    |f| {
        let data = f.bytes("data")?;
        if data.len() > BLOB_CHUNK_LEN {
            return Err(DecodeError::BadLength {
                member: "data",
                max: BLOB_CHUNK_LEN,
            });
        }
        Ok::<_, DecodeError>(BlobChunk {
            data,
            size: f.uint("size")?,
            extra: Vec::new(),
        })
    },
    |s, w| w.bytes("data", &s.data).uint("size", s.size)
);

/// The result of `Service`: the lines the command answered.
///
/// Its `Debug` shows the number of lines and their octets, never their
/// content: `password add` answers with the new app password in clear,
/// shown once (AGENTS.md "Secrets never reach logs"; bead
/// mimid-hehk.14).
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceReply {
    /// The lines.
    pub lines: Vec<String>,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

impl std::fmt::Debug for ServiceReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bytes: usize = self.lines.iter().map(String::len).sum();
        f.debug_struct("ServiceReply")
            .field("lines", &self.lines.len())
            .field("bytes", &bytes)
            .finish_non_exhaustive()
    }
}

answer_result!(
    ServiceReply,
    "result",
    |f| Ok::<_, DecodeError>(ServiceReply {
        lines: f
            .array("lines")?
            .into_iter()
            .map(|v| crate::fields::as_text("lines", v))
            .collect::<Result<_, _>>()?,
        extra: Vec::new(),
    }),
    |s, w| w.texts("lines", &s.lines)
);

/// The result of `Login`: the credential that matched
/// (mimid-agent-store `credentials::Login`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// Its id, which `CredentialRevoked` names.
    pub id: i64,
    /// Its name.
    pub name: String,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

impl Credential {
    fn read(f: &mut Fields) -> Result<Self, DecodeError> {
        Ok(Self {
            id: f.int("id")?,
            name: f.text("name")?,
            extra: Vec::new(),
        })
    }
}

answer_result!(
    Credential,
    "result",
    |f| Credential::read(&mut f),
    |s, w| w.int("id", s.id).text("name", &s.name)
);

/// The result of `ScramStart`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScramChallenge {
    /// The exchange, which `ScramFinish` names.
    pub session: u64,
    /// The server-first message.
    pub server_first: Vec<u8>,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

answer_result!(
    ScramChallenge,
    "result",
    |f| Ok::<_, DecodeError>(ScramChallenge {
        session: f.uint("session")?,
        server_first: f.bounded_bytes("serverFirst", crate::MAX_SCRAM_LEN)?,
        extra: Vec::new(),
    }),
    |s, w| w
        .uint("session", s.session)
        .bytes("serverFirst", &s.server_first)
);

/// The result of `ScramFinish`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScramFinal {
    /// The credential that matched.
    pub credential: Credential,
    /// The server-final message.
    pub server_final: Vec<u8>,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

answer_result!(
    ScramFinal,
    "result",
    |f| {
        let mut c = Fields::of("credential", f.need("credential")?)?;
        let mut credential = Credential::read(&mut c)?;
        credential.extra = c.rest();
        Ok::<_, DecodeError>(ScramFinal {
            credential,
            server_final: f.bounded_bytes("serverFinal", crate::MAX_SCRAM_LEN)?,
            extra: Vec::new(),
        })
    },
    |s, w| w
        .put("credential", s.credential.to_payload().into_value())
        .bytes("serverFinal", &s.server_final)
);

/// The result of `RecordCounts` (mimid-agent-store `RecordCounts`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    missing_docs,
    reason = "each mirrors the store's field of the same name"
)]
pub struct RecordCounts {
    pub rooms_active: u64,
    pub rooms_leaving: u64,
    pub rooms_left: u64,
    pub messages: u64,
    pub people: u64,
    pub invites_pending: u64,
    pub change_feed_at: u64,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

answer_result!(
    RecordCounts,
    "result",
    |f| Ok::<_, DecodeError>(RecordCounts {
        rooms_active: f.uint("roomsActive")?,
        rooms_leaving: f.uint("roomsLeaving")?,
        rooms_left: f.uint("roomsLeft")?,
        messages: f.uint("messages")?,
        people: f.uint("people")?,
        invites_pending: f.uint("invitesPending")?,
        change_feed_at: f.uint("changeFeedAt")?,
        extra: Vec::new(),
    }),
    |s, w| w
        .uint("roomsActive", s.rooms_active)
        .uint("roomsLeaving", s.rooms_leaving)
        .uint("roomsLeft", s.rooms_left)
        .uint("messages", s.messages)
        .uint("people", s.people)
        .uint("invitesPending", s.invites_pending)
        .uint("changeFeedAt", s.change_feed_at)
);

names! {
    /// `outcome` of an [`ActionResult`] (mimid-agent-store
    /// `action::Outcome`).
    pub enum Outcome {
        /// The hub accepted it, or there was nothing to send.
        Accepted = "accepted",
        /// The agent keeps it in its outbox and sends it later.
        Queued = "queued",
        /// The invite waits for the target's consent, and a room-scoped
        /// request is pending (decision mimid-1wgh.369).
        ConsentRequested = "consentRequested",
    }
}

/// One pending consent request in an [`ActionResult`]'s `value`
/// (decision mimid-1wgh.369): `{user, room, alreadyPending}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRequest {
    /// The invited user.
    pub user: String,
    /// The room the request is for.
    pub room: String,
    /// Whether the request was already pending before the invite.
    pub already_pending: bool,
}

impl ConsentRequest {
    /// Reads one from its `value` map. Unknown members are allowed, as in
    /// every result.
    #[must_use]
    pub fn from_value(value: &Value) -> Option<Self> {
        let Value::Map(entries) = value else {
            return None;
        };
        let mut user = None;
        let mut room = None;
        let mut already_pending = None;
        for (key, value) in entries {
            let Value::Text(key) = key else {
                return None;
            };
            match (key.as_str(), value) {
                ("user", Value::Text(text)) => user = Some(text.clone()),
                ("room", Value::Text(text)) => room = Some(text.clone()),
                ("alreadyPending", Value::Bool(value)) => already_pending = Some(*value),
                _ => {}
            }
        }
        Some(Self {
            user: user?,
            room: room?,
            already_pending: already_pending?,
        })
    }

    /// Its `value` map.
    #[must_use]
    pub fn to_value(&self) -> Value {
        // Core deterministic order (RFC 8949 §4.2.1): the encoded
        // keys sort by length, then bytewise.
        Value::Map(vec![
            (
                Value::Text("room".to_owned()),
                Value::Text(self.room.clone()),
            ),
            (
                Value::Text("user".to_owned()),
                Value::Text(self.user.clone()),
            ),
            (
                Value::Text("alreadyPending".to_owned()),
                Value::Bool(self.already_pending),
            ),
        ])
    }
}

/// The result of a Store action. Which members each action fills is in
/// the note's §4.4.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ActionResult {
    /// Whether the hub accepted the change or it waits in the outbox.
    pub outcome: Option<Outcome>,
    /// The image of the record the action made or changed. Absent too if
    /// that image does not fit in a frame: an image only, never a stub,
    /// since the action's `Changed` carries the stub (decision
    /// mimid-1wgh.346 item 3).
    pub record: Option<RecordImage>,
    /// Whether the Store method changed anything, and for `OpenDirect`
    /// whether it made a room.
    ///
    /// `MarkRead` used to be narrower here, reporting whether the read
    /// started the message's expiry rather than whether it recorded a
    /// read, because one `bool` carried both facts for the JMAP front
    /// end's read-and-burn. The Store now answers the two separately,
    /// so an ordinary message -- one with no read rule -- is no longer
    /// recorded and reported as `changed: false` (bead mimid-hehk.238
    /// item 1).
    pub changed: Option<bool>,
    /// Anything else the Store method returned, as the image of its serde
    /// JSON form (decision mimid-1wgh.261's rule), or text.
    pub value: Option<Payload>,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

answer_result!(
    ActionResult,
    "result",
    |f| Ok::<_, DecodeError>(ActionResult {
        outcome: Outcome::opt_read(&mut f, "outcome")?,
        record: f.take("record").map(RecordImage::new).transpose()?,
        changed: f.opt_bool("changed")?,
        value: f.take("value").map(Payload::read),
        extra: Vec::new(),
    }),
    |s, w| w
        .opt_text("outcome", s.outcome.map(Outcome::name))
        .opt_put("record", s.record.as_ref().map(|r| r.value().clone()))
        .opt_bool("changed", s.changed)
        .opt_put("value", s.value.as_ref().map(|v| v.value().clone()))
);
