//! The messages of mimid's live stream between an agent and its provider,
//! and their strict CBOR codec (docs/design/binary-live-stream.md; epic
//! mimid-e64f).
//!
//! The stream is the only protocol between a mimid agent and its
//! provider (decision mimid-1wgh.177). Its operations began as a binding
//! of draft-atwood-jmap-chat-mimi-00's provider capability (decision
//! mimid-1wgh.72), which jmap-chat-spec ff79fbd removed from that draft,
//! and keep its names where it had them (the note's Appendix C.6). Each
//! frame is one CBOR map (RFC 8949) as the note's CDDL defines. Every name and value here is INVENTED, NOT FROM
//! SPEC (decisions mimid-1wgh.77, mimid-1wgh.78, mimid-1wgh.79).
//!
//! - [`ClientMessage::decode`] and [`ProviderMessage::decode`] read one
//!   frame; [`cbor`] does the strict part (decision mimid-1wgh.76).
//! - `encode` writes the core deterministic encoding, so a frame decoded
//!   and encoded again gives the same bytes when its map keys were in
//!   that order.
//! - Members the CDDL does not name are kept in each message's `extra`
//!   and written back.
//! - [`keepalive`] carries the two intervals each end states in its hello
//!   and the pacing both ends probe by (draft-atwood-mimi-keepalive-00
//!   §4.1, §4.3; decision mimid-1wgh.137). The probe itself is the
//!   caller's: a WebSocket Ping (decision mimid-1wgh.133).
//!
//! The crate is synchronous and pure: no I/O.
//!
//! # Limitations
//!
//! - A prober holds one pair for the life of a carrier: nothing here
//!   restates it, as draft-atwood-mimi-keepalive-00 §4.3 lets a responder
//!   do, because the live stream has no message that could.
//! - [`keepalive::Prober`] counts the quiet periods it was told elapsed;
//!   it reads no clock, so a caller that arms it with one wait and sleeps
//!   another gets the idle tolerance it slept.
//! - Floats, tags, `undefined`, other simple values and map keys that
//!   are not text are refused even inside unknown members, so a later
//!   version cannot add one without a new version number.
//! - Frame size limits ([`MAX_MESSAGE_BYTES`], [`MAX_REQUEST_BYTES`],
//!   [`MAX_HELLO_BYTES`]) are checked by the caller, before decoding: the
//!   codec sees only whole frames.
//! - Decoding builds a tree of [`cbor::Value`]s, each 32 octets, so a
//!   frame of one-octet items takes tens of times its size in memory
//!   while it is decoded. Nothing is reserved for a count before its
//!   items are read (bead mimid-hehk.11), and a frame holds at most
//!   [`cbor::MAX_ITEMS`] items (bead mimid-hehk.277), so the tree stays
//!   near 32 MiB. A legitimate `ListChats` or `ListConsent` answer of
//!   more than about 70 000 entries would pass that cap before
//!   `maxMessageBytes`, and is refused.
//! - Decoding an `Ack` needs the kind of the request it answers, which
//!   only the caller knows.

#![forbid(unsafe_code)]

pub mod cbor;
mod fields;
pub mod keepalive;
mod message;

pub use fields::Extra;
pub use keepalive::{Keepalive, KeepaliveError};
pub use message::{
    Ack, AckResult, Changed, ChatEntry, ClientEntry, ClientHello, ClientMessage, ConsentEntry,
    Deliver, ErrorMessage, KeyPackageEntry, Op, OpKind, Position, ProviderHello, ProviderMessage,
    Request,
};

use std::time::Duration;

/// The stream version this crate speaks (`v`). Version 2 carries the
/// keepalive's two intervals in the hello (bead mimid-mm42; decision
/// mimid-1wgh.137); version 1 baked one constant into both ends and is
/// not spoken.
pub const VERSION: u64 = 2;

/// The largest frame in either direction: 16 MiB, mimid's largest blob,
/// plus 64 KiB (decision mimid-1wgh.78). INVENTED, NOT FROM SPEC.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024 + 64 * 1024;

/// The largest client request other than `Upload`: two MLS objects of
/// 4 MiB each, more than two of mimid's `maxMlsObjectSize` (4 MiB less
/// 64 KiB; a `CreateRoom` carries a GroupInfo and a ratchet tree), plus
/// 64 KiB (decision mimid-1wgh.78, as
/// updated for findings log F10: the per-object limit, which both
/// bindings enforce, is the one a client meets). INVENTED, NOT FROM SPEC.
pub const MAX_REQUEST_BYTES: usize = 2 * 4 * 1024 * 1024 + 64 * 1024;

/// The largest `ClientHello` mimid's provider decodes: 8 KiB. It
/// refuses a larger one `tooLarge` before decoding it, as
/// docs/design/binary-live-stream.md §3.5 lets a provider do (MAY; bead
/// mimid-hehk.277), so what anyone who can reach the endpoint makes it
/// decode before authentication is bounded by this, not by
/// [`MAX_REQUEST_BYTES`]. The protocol fixes no limit: a client learns
/// this one only by being refused.
///
/// Sized from the largest legitimate hello: mimid's is about 120 octets
/// (`v`, `t`, `versions` `[2]`, the keepalive pair, and a token of 43
/// characters, 32 octets in base64url). 8 KiB leaves room for a
/// provider's longer bearer token (a signed JWT of a few KiB) and for
/// unknown members a later version adds. INVENTED, NOT FROM SPEC.
pub const MAX_HELLO_BYTES: usize = 8 * 1024;

/// The most requests a client may have outstanding on one connection
/// (decision mimid-1wgh.78). INVENTED, NOT FROM SPEC.
pub const MAX_OUTSTANDING: usize = 16;

/// The `minIntervalSeconds` mimid offers by default: the shortest
/// interval between probes it undertakes to answer
/// (draft-atwood-mimi-keepalive-00 §4.1). What either end probes on is
/// the pair the far end stated in its hello ([`Keepalive`]), not this;
/// this is what mimid states when it is the responder (decision
/// mimid-1wgh.137). INVENTED, NOT FROM SPEC: the draft states no default,
/// and the probe itself is the transport's (RFC 6455 §5.5.2; decision
/// mimid-1wgh.133), which proves the far end's read loop is turning and
/// nothing more.
///
/// Chosen under 60 seconds because that is where deployed NATs and load
/// balancers reap an idle TCP connection, whatever RFC 5382 §5 asked
/// for.
pub const PING_AFTER: Duration = Duration::from_secs(30);

/// The `maxIdleSeconds` mimid offers by default: the longest it leaves an
/// idle carrier open (draft-atwood-mimi-keepalive-00 §4.1). INVENTED, NOT
/// FROM SPEC.
///
/// Two minutes, because the idle tolerance must hold two probes and the
/// second answer, and must leave a prober a base period it may legally
/// pace itself by: [`keepalive::PACING_FLOOR_NUMERATOR`] times
/// [`PING_AFTER`] is 450, under the 480 that is
/// [`keepalive::PACING_FLOOR_DENOMINATOR`] times this, so a dead carrier
/// is noticed 120 to 168 seconds after it was last heard (the arithmetic
/// is in docs/design/binary-live-stream.md §13.4). The probe
/// cadence stays under the 60 seconds where a NAT reaps an idle carrier:
/// the period [`Keepalive::period`] picks here is just under 40 seconds
/// and the jitter takes it to at most 48.
pub const MAX_IDLE: Duration = Duration::from_secs(120);

/// The endpoint path, relative to the provider's base URL (decision
/// mimid-1wgh.77). INVENTED, NOT FROM SPEC.
pub const PATH: &str = "/mimid/live";

/// The `Error` codes (decision mimid-1wgh.79). The stream's own codes, and
/// those named as in RFC 8620 or draft-ietf-mimi-protocol-07
/// (docs/design/binary-live-stream.md §5.4).
pub mod code {
    #![allow(missing_docs, reason = "each is the code of the same name")]
    pub const BAD_MESSAGE: &str = "badMessage";
    /// A hello whose keepalive pair is not usable
    /// (draft-atwood-mimi-keepalive-00 §4.1; bead mimid-mm42).
    pub const BAD_KEEPALIVE: &str = "badKeepalive";
    pub const UNSUPPORTED_VERSION: &str = "unsupportedVersion";
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const CANNOT_RESUME: &str = "cannotResume";
    pub const TOO_LARGE: &str = "tooLarge";
    pub const RATE_LIMITED: &str = "rateLimited";
    pub const SERVER_FAIL: &str = "serverFail";
    pub const INVALID_ARGUMENTS: &str = "invalidArguments";
    pub const SERVER_UNAVAILABLE: &str = "serverUnavailable";
    pub const FORBIDDEN: &str = "forbidden";
    pub const NOT_FOUND: &str = "notFound";
    pub const NOT_ALLOWED: &str = "notAllowed";
    pub const EPOCH_TOO_OLD: &str = "epochTooOld";
    pub const WRONG_EPOCH: &str = "wrongEpoch";
    pub const INVALID_PROPOSAL: &str = "invalidProposal";
    pub const UNVERIFIED_MESSAGE: &str = "unverifiedMessage";
    pub const REFUSED: &str = "refused";
}

/// Why a frame is not a message of this version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// Not one accepted CBOR item.
    #[error(transparent)]
    Cbor(#[from] cbor::CborError),
    /// The item is not a map.
    #[error("the frame is not a map")]
    NotAMap,
    /// `v` names a version this crate does not speak.
    #[error("unknown version {0}")]
    UnknownVersion(u64),
    /// `t` names no message of this version.
    #[error("unknown message type {0:?}")]
    UnknownType(String),
    /// A required member is absent.
    #[error("{0} is missing")]
    MissingMember(&'static str),
    /// A member has the wrong CBOR type.
    #[error("{0} has the wrong type")]
    WrongType(&'static str),
    /// A member's value is not allowed.
    #[error("{0}")]
    Invalid(&'static str),
    /// A hello's keepalive pair is not usable, so the hello is not a
    /// message of this version (draft-atwood-mimi-keepalive-00 §4.1;
    /// bead mimid-mm42). The provider answers this one
    /// [`code::BAD_KEEPALIVE`].
    #[error(transparent)]
    Keepalive(#[from] KeepaliveError),
    /// An `Ack` of no outstanding request.
    #[error("an Ack of request {0}, which is not outstanding")]
    UnknownRequest(u64),
}

/// A [`DecodeError`] and the request `id`, if it was read before the
/// error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the frame is not a valid message")]
pub struct FrameError {
    /// The request's `id`, if known.
    pub id: Option<u64>,
    /// What is wrong.
    #[source]
    pub error: DecodeError,
}

impl FrameError {
    pub(crate) fn new(id: Option<u64>, error: DecodeError) -> Self {
        Self { id, error }
    }
}
