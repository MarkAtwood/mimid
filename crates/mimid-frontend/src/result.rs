//! The results of an [`crate::Answer`] whose shape this protocol defines
//! (docs/design/agent-frontend-protocol.md §4.4). Each reads a
//! [`Payload`] strictly, as the messages are read, and writes one.
//!
//! Which request gets which:
//!
//! | Request | Result |
//! |---|---|
//! | `Subscribe`, `Ping`, `HideRoom`, `Allow`, `Deny`, `DeclineInvite`, `SendCallSignal` | none |
//! | `History` | [`HistoryPage`] |
//! | `AttachmentLink` | [`Link`] |
//! | `BlobPut` not `last` | [`BlobUpload`] |
//! | `BlobPut` `last`, `BlobInfo` | [`BlobInfo`] |
//! | `BlobGet` | [`BlobChunk`] |
//! | `Service` | [`ServiceReply`] |
//! | `Login` | [`Credential`] |
//! | `ScramStart` | [`ScramChallenge`] |
//! | `ScramFinish` | [`ScramFinal`] |
//! | `PeerIdentify` | [`PeerName`], or none for a peer the password rules apply to |
//! | `RecordCounts` | [`RecordCounts`] |
//! | every other Store action | [`ActionResult`] |

use mimid_live::cbor::Value;

use crate::fields::{Extra, Fields, Writer};
use crate::message::names;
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
    /// The messages' images, oldest first.
    pub messages: Vec<RecordImage>,
    /// Whether there are more beyond the page, in its direction.
    pub more: bool,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

answer_result!(
    HistoryPage,
    "result",
    |f| Ok::<_, DecodeError>(HistoryPage {
        messages: f
            .array("messages")?
            .into_iter()
            .map(RecordImage::new)
            .collect::<Result<_, _>>()?,
        more: f.bool("more")?,
        extra: Vec::new(),
    }),
    |s, w| w
        .put(
            "messages",
            Value::Array(s.messages.iter().map(|m| m.value().clone()).collect()),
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceReply {
    /// The lines.
    pub lines: Vec<String>,
    /// Members the CDDL does not name.
    pub extra: Extra,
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

/// The result of `PeerIdentify` for a peer let in by its node
/// (mimid-agent-irc `PeerName`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerName {
    /// The node's name.
    pub node: String,
    /// What matched it: a login name, a node name or a tag.
    pub matched: String,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

answer_result!(
    PeerName,
    "result",
    |f| Ok::<_, DecodeError>(PeerName {
        node: f.text("node")?,
        matched: f.text("matched")?,
        extra: Vec::new(),
    }),
    |s, w| w.text("node", &s.node).text("matched", &s.matched)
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
    }
}

/// The result of a Store action. Which members each action fills is in
/// the note's §4.4.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ActionResult {
    /// Whether the hub accepted the change or it waits in the outbox.
    pub outcome: Option<Outcome>,
    /// The image of the record the action made or changed.
    pub record: Option<RecordImage>,
    /// The `bool` the Store method returned: whether it found or changed
    /// anything, or for `OpenDirect` whether it made a room.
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
