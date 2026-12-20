//! The messages of the protocol between the mimid agent and a front end
//! that runs as its own program, their framing and their strict CBOR
//! codec (docs/design/agent-frontend-protocol.md; decision
//! mimid-1wgh.173).
//!
//! The front end connects to the agent's Unix socket, says
//! [`FrontEndHello`] and is answered [`AgentHello`]. It then loads the
//! records ([`Op::Load`], answered by [`Records`] frames and [`Loaded`]),
//! subscribes to the change feed from the sequence number `Loaded` gave
//! ([`Op::Subscribe`], then [`Changed`] frames, or [`TooOld`]), and sends
//! the user's actions as requests, each answered by an [`Answer`] or an
//! [`ErrorMessage`] with the same `id`. The CDDL is the note's §4.3 and §4.4.
//!
//! Nothing here binds a draft: every name and value is INVENTED, NOT FROM
//! SPEC (decisions mimid-1wgh.261 to mimid-1wgh.272).
//!
//! - [`frame`] cuts a byte stream into frames, each a 4-octet big-endian
//!   length then one CBOR map, and refuses a length over
//!   [`MAX_FRAME_LEN`] before reading the body (decision mimid-1wgh.272).
//! - [`FrontEndMessage::decode`] and [`AgentMessage::decode`] read one
//!   frame body; `encode` writes it. The CBOR is `mimid_live::cbor`'s
//!   (decision mimid-1wgh.262), with key order checked as well.
//! - Records travel as [`RecordImage`]s: the CBOR image of the record's
//!   serde JSON form in mimid-agent-store, `ext` removed (decision
//!   mimid-1wgh.261). This crate checks that an image is one and carries
//!   it whole; the two ends give it its type. A record whose image does
//!   not fit in a frame travels as a [`RecordStub`] instead: its type,
//!   key, size and room, no image (decision mimid-1wgh.275 item 4).
//!
//! The crate is synchronous and pure: no I/O.
//!
//! # The C profile
//!
//! What a front end written in C must read and write (decision
//! mimid-1wgh.200), and so what the C library of the plan's step 6
//! implements. Every frame is:
//!
//! - a length, 4 octets big-endian, of at most [`MAX_FRAME_LEN`], not 0,
//!   then that many octets holding exactly one CBOR data item (RFC 8949),
//!   which is a map;
//! - in the core deterministic encoding (RFC 8949 §4.2.1): every
//!   integer, length and count in its shortest form, and every map's keys
//!   sorted by their encoded bytes, which for text keys is shorter first,
//!   then bytewise. A writer emits its fixed keys in that order;
//! - definite lengths only: no indefinite-length string, array or map;
//! - text keys only, in every map, and no key twice;
//! - of major types 0 to 5 and the simple values `false`, `true` and
//!   `null` only: no tag, no float of any width, no `undefined`, no
//!   other simple value;
//! - nested at most [`mimid_live::cbor::MAX_DEPTH`] arrays and maps deep,
//!   the frame's own map counted;
//! - UTF-8 in every text string. Text is data: NUL, bidi controls and
//!   zero-width characters are carried, never interpreted or removed.
//!
//! A reader that meets anything else drops the connection; the agent
//! answers [`ErrorCode::BadMessage`] first if it can. Integers are
//! unsigned unless the CDDL says `int`; a record image may hold negative
//! ones. Members the CDDL does not name may appear in any message map and
//! a C reader ignores them; inside a record image the same holds.
//!
//! # Limitations
//!
//! - The flow limits ([`flow`]) are the agent's to enforce on a
//!   connection; the codec sees one frame at a time.
//! - A record image is checked for its shape ([`RecordImage`]), not for
//!   its content: whether it is a valid `Room` or `Message` is for the
//!   end that types it.
//! - Answers carry their result as a [`Payload`]; the result types in
//!   [`result`] read the ones this protocol defines, and the CDDL says
//!   which request gets which. Decoding an `Answer` does not need the
//!   request it answers.
//! - [`Payload`] and [`result::ServiceReply`] have `Debug` output that
//!   shows their shape (kind, counts and octets) and no content: a
//!   `Service` answer can carry a new app password in its lines, and a
//!   result's members are otherwise arbitrary (bead mimid-hehk.14).
//! - A record whose image does not fit in [`MAX_FRAME_LEN`] with its
//!   frame cannot be sent; the agent sends its [`RecordStub`] in
//!   `Records`, in `Changed` and in a History page
//!   ([`result::HistoryEntry`]), and the front end never sees its
//!   content. An action's [`result::ActionResult`] leaves it out: its
//!   `Changed` carries the stub (decision mimid-1wgh.346 item 3).
//! - `Send` carries no mimi-content-10 §4.3 extensions besides those the
//!   store adds itself (`SendOptions::extensions` in mimid-agent-store):
//!   no front end out of process needs one yet. Its `bodyType` is
//!   absent for plain text, so a front end that predates GFM-MIMI
//!   mentions reads the member only when a newer front end sends
//!   Markdown (bead mimid-1wgh.168).
//! - The decoder reads a request of any version it speaks whatever the
//!   connection's version is: [`Op::since`] says which version a request
//!   came in, and the agent refuses one newer than its connection's.
//! - Floats, tags and the other refused items are refused inside unknown
//!   members too, so a later version cannot add one without a new
//!   version number.
//! - Decoding is mimid-live's [`cbor::decode`], which builds a tree of
//!   values of 32 octets each: a frame of one-octet items takes tens of
//!   times its size in memory while it is decoded, bounded by the items
//!   it holds (nothing is reserved for a declared count; bead
//!   mimid-hehk.11) and, before the hello, by [`flow::MAX_HELLO_LEN`].
//!   mimid-live's item cap, [`mimid_live::cbor::MAX_ITEMS`], is no
//!   tighter than [`MAX_FRAME_LEN`] here: every item takes an octet.

#![forbid(unsafe_code)]

mod fields;
pub mod frame;
mod message;
mod payload;
pub mod result;

/// The strict CBOR codec the protocol uses: mimid-live's (decision
/// mimid-1wgh.262).
pub use mimid_live::cbor;

pub use fields::Extra;
pub use message::{
    AgentHello, AgentMessage, Answer, BodyType, Change, Changed, CredentialRevoked, Direction,
    ErrorCode, ErrorMessage, FrontEndHello, FrontEndMessage, Loaded, MessageExpiry, Op,
    OutgoingFile, Record, RecordEntry, RecordStub, RecordType, Records, Request, Role, RoleChange,
    Secret, SignalKind, TooOld, Topic,
};
pub use payload::{Payload, RecordImage};

/// The newest protocol version this crate speaks (`v`, in both hellos):
/// 2 added [`Op::CredentialActive`] (decision mimid-1wgh.382); 3 added
/// the `consentRequested` action outcome (decision mimid-1wgh.369).
/// INVENTED, NOT FROM SPEC.
pub const VERSION: u64 = 3;

/// The oldest protocol version this crate still speaks. A hello of any
/// `v` from this to [`VERSION`] is read, and the connection speaks the
/// one the front end's hello said, which the agent's echoes; a request
/// newer than that version ([`Op::since`]) is no message of it.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.382).
pub const OLDEST_VERSION: u64 = 1;

/// The octets of a frame's length prefix (decision mimid-1wgh.272).
pub const FRAME_PREFIX_LEN: usize = 4;

/// The largest frame body, the prefix not counted: 1 MiB. INVENTED, NOT
/// FROM SPEC (decision mimid-1wgh.272).
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// The most octets of blob content one `BlobPut` carries or one
/// `BlobGet` answers: 256 KiB. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.272).
pub const BLOB_CHUNK_LEN: usize = 256 * 1024;

/// The octets of `boot` in [`AgentHello`]: 16 random octets made at each
/// start of the store (decision mimid-1wgh.263).
pub const BOOT_LEN: usize = 16;

/// The most octets of `instance` in [`FrontEndHello`] (decision
/// mimid-1wgh.266). INVENTED, NOT FROM SPEC.
pub const MAX_INSTANCE_LEN: usize = 64;

/// The most octets of `frontEnd` in [`FrontEndHello`], the same as
/// [`MAX_INSTANCE_LEN`]. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.266, which bounds `instance` only).
pub const MAX_FRONT_END_LEN: usize = 64;

/// The most octets of a presented secret: the hello's `credential` and
/// `Login`'s `secret`. The credential table refuses a longer one
/// unchecked (mimid-agent-store `Logins::check_plain`), so this
/// refuses it before it reaches the table.
pub const MAX_SECRET_LEN: usize = 256;

/// The most octets of a SCRAM message in `ScramStart` or `ScramFinish`:
/// mimid-agent-store's `credentials::scram::MAX_MESSAGE`.
pub const MAX_SCRAM_LEN: usize = 1024;

/// The most octets of a store key named in a request (`key`, `room`,
/// `message`, `ban`, `person`, `parent`, `inReplyTo`): RFC 8620 §1.2's
/// longest `Id`, which the JMAP front end hands its clients. The store
/// makes 26-octet ULIDs. INVENTED, NOT FROM SPEC.
pub const MAX_KEY_LEN: usize = 255;

/// The most items of an array in a request (`invite`, `remove`, `roles`,
/// `users`, `among`, `messages`, `files`). INVENTED, NOT FROM SPEC.
pub const MAX_LIST_LEN: usize = 1024;

/// The most octets of an `Error`'s `capability`: a room-policy-04
/// capability name, the longest of which (`canChangeRoomMembershipStyle`)
/// has 28. INVENTED, NOT FROM SPEC (decision mimid-1wgh.348).
pub const MAX_CAPABILITY_LEN: usize = 64;

/// How deep a [`RecordImage`] may nest: [`mimid_live::cbor::MAX_DEPTH`]
/// less the three levels a record sits under in `Records` (the frame, its
/// `records` array, the entry's map), so every image fits in every frame
/// that carries one. INVENTED, NOT FROM SPEC.
pub const MAX_RECORD_DEPTH: usize = mimid_live::cbor::MAX_DEPTH - 3;

/// The limits of a connection, which the agent enforces on it (step 3 of
/// the plan in bead mimid-wmdj.1): the codec sees one frame at a time and
/// cannot. All INVENTED, NOT FROM SPEC (decision mimid-1wgh.272).
pub mod flow {
    use std::time::Duration;

    /// The most requests a front end may have outstanding on one
    /// connection, as mimid-live's `MAX_OUTSTANDING`.
    pub const MAX_OUTSTANDING: usize = 16;

    /// The largest `FrontEndHello` body: 8 KiB, far under
    /// [`MAX_FRAME_LEN`](crate::MAX_FRAME_LEN). The agent refuses a larger
    /// one `tooLarge` before decoding it, since over TCP, TLS and the
    /// WebSocket its sender is not yet authenticated (beads
    /// mimid-hehk.11, mimid-hehk.277). The largest hello with no unknown
    /// members is under 500 octets (`frontEnd` and `instance` of 64
    /// octets, a `credential` of [`MAX_SECRET_LEN`](crate::MAX_SECRET_LEN),
    /// `v`, `t` and the keys); the rest is room for members a later
    /// version adds.
    pub const MAX_HELLO_LEN: usize = 8 * 1024;

    /// The most front-end connections past their hello that one agent
    /// holds at once in each of its pools: one for its Unix socket, one
    /// for its network transports together (decision mimid-1wgh.275 as
    /// amended by bead mimid-hehk.295). Connections still waiting for
    /// their hello are not counted here.
    pub const MAX_CONNECTIONS: usize = 8;

    /// How long a connection may wait before its `FrontEndHello`.
    pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

    /// The most SCRAM exchanges open at once on one connection.
    pub const MAX_SCRAM_SESSIONS: usize = 4;

    /// How long a SCRAM exchange stays open after `ScramStart`.
    pub const SCRAM_SESSION_LIFETIME: Duration = Duration::from_secs(60);

    /// The socket's file name in the agent's state directory.
    pub const SOCKET_NAME: &str = "frontend.sock";
}

/// Why a frame body is not a message of this version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// Not one accepted CBOR item.
    #[error(transparent)]
    Cbor(#[from] mimid_live::cbor::CborError),
    /// The item is accepted CBOR, but a map's keys are not in the core
    /// deterministic order (RFC 8949 §4.2.1).
    #[error("map keys are not in the core deterministic order")]
    NotCanonical,
    /// The body is longer than [`MAX_FRAME_LEN`].
    #[error("a frame body of {0} octets is over the limit")]
    TooLarge(usize),
    /// The item, or a member that must be one, is not a map.
    #[error("{0} is not a map")]
    NotAMap(&'static str),
    /// `v` names a version this crate does not speak.
    #[error("unknown version {0}")]
    UnknownVersion(u64),
    /// `t` names no message of this version, or no message that end
    /// sends.
    #[error("unknown message type {0:?}")]
    UnknownType(String),
    /// A required member is absent.
    #[error("{0} is missing")]
    MissingMember(&'static str),
    /// A member has the wrong CBOR type.
    #[error("{0} has the wrong type")]
    WrongType(&'static str),
    /// A member names a value outside its closed set.
    #[error("{member} has the unknown value {value:?}")]
    UnknownValue {
        /// The member.
        member: &'static str,
        /// What it held.
        value: String,
    },
    /// A text or byte string is longer than its limit, or empty where it
    /// may not be.
    #[error("{member} is not 1 to {max} octets")]
    BadLength {
        /// The member.
        member: &'static str,
        /// Its limit.
        max: usize,
    },
    /// An array has more items than its limit.
    #[error("{member} has more than {max} items")]
    TooMany {
        /// The member.
        member: &'static str,
        /// Its limit.
        max: usize,
    },
    /// A record image is not the image of a record (decision
    /// mimid-1wgh.261): not a map, has `ext`, holds a byte string, or
    /// nests deeper than [`MAX_RECORD_DEPTH`].
    #[error("not a record image: {0}")]
    NotARecordImage(&'static str),
    /// A member's value is not allowed.
    #[error("{0}")]
    Invalid(&'static str),
}

/// A [`DecodeError`] and the request `id`, if it was read before the
/// error, so that the agent can answer the request it refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the frame is not a valid message")]
pub struct MessageError {
    /// The request's `id`, if known.
    pub id: Option<u64>,
    /// What is wrong.
    #[source]
    pub error: DecodeError,
}

impl MessageError {
    pub(crate) fn new(id: Option<u64>, error: DecodeError) -> Self {
        Self { id, error }
    }
}
