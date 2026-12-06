//! The self-state payload: the body part of media type
//! [`SELF_STATE_MEDIA_TYPE`] that a user's devices send one another in the
//! self room (docs/design/self-room.md §6.2). All of it is INVENTED, NOT
//! FROM SPEC (decision mimid-1wgh.231).
//!
//! ```cddl
//! SelfState = [
//!   version: 1,
//!   body: Ops / Snapshot,
//! ]
//!
//! Ops = [0, [+ Op]]                     ; versioned by the carrying message
//!
//! Snapshot = [1, [+ VersionedEntry], ? watermark: Version]
//!                                       ; decision mimid-1wgh.241
//!
//! Version = [accepted_at: uint, message_id: bstr .size 32]
//!
//! VersionedEntry = [
//!   accepted_at: uint,                  ; version of the op that set it
//!   message_id: bstr .size 32,
//!   entry: Op,
//! ]
//!
//! Op = Block / Contact / Read / UnknownOp
//!
//! Block   = [0, user: tstr, blocked: bool, ? base: Base]
//! Contact = [1, user: tstr, present: bool, name: tstr / null,
//!            ? base: Base]
//! Read    = [2, room: tstr, accepted_at: uint,
//!            message_id: bstr .size 32, read_at: uint]
//! UnknownOp = [uint .gt 2, * any]       ; kept and sent back (§5.5)
//!
//! Base = Version / null                 ; decision mimid-1wgh.350
//! ```
//!
//! `base` is INVENTED, NOT FROM SPEC (decision mimid-1wgh.350). In an
//! `Ops` op it is the version the sending device's register held for the
//! op's key when the user made the op, or `null` if it held none; an op
//! without it comes from a device built before the field, and is read as
//! made against the version current when it arrived (§5.2). In a snapshot
//! entry it is part of the register's state, which [`super::merge`]
//! defines. [`Base`] is the type.
//!
//! [`SelfState::decode`] accepts only the RFC 8949 §4.2.1 deterministic
//! encoding that mimi-content-10 §6.1 requires: shortest heads, definite
//! lengths, map keys in bytewise order without repeats. It rejects
//! trailing bytes, values outside the enumerations above, URIs that are not
//! RFC 3986 URIs, and anything past a limit. Each limit is checked as soon
//! as the value that could break it is read, before the data it guards is
//! copied. An [`UnknownOp`] keeps its exact bytes, and
//! [`SelfState::encode`] writes them back unchanged (§5.5).
//!
//! The decoder reads CBOR heads itself, as mimi-content's does, because
//! minicbor's decoder accepts heads that are not in shortest form. The
//! encoder is minicbor's, which always writes the shortest form.
//!
//! # Limitations
//!
//! - User URIs are kept as received, not normalized. Comparing them
//!   normalized (§5.2) is the merge's job.
//! - Display names are checked only for UTF-8 and length. NUL, bidi
//!   controls and zero-width characters pass through unchanged; rendering
//!   them safely is the front end's job.
//! - The values inside an [`UnknownOp`] are checked only for deterministic
//!   encoding and depth ([`MAX_UNKNOWN_OP_DEPTH`]); what they mean is for
//!   the version that knows the kind.
//! - Times (`accepted_at`, `read_at`) are carried as integers; the codec
//!   does not judge them, nor whether a `base` is older than the op.
//! - A device built before `base` refuses a `Block` or `Contact` that
//!   carries one, and with it the whole message: ops from such a device
//!   are read here, but it reads none of this version's that carry a base
//!   (decision mimid-1wgh.350).

use core::cmp::Ordering;
use core::convert::Infallible;

use iri_string::types::UriStr;
use mimi_content::MessageId;
use minicbor::Encoder;

/// The media type of the body part that carries a [`SelfState`]
/// (§6.2; decision mimid-1wgh.231). Proprietary and unregistered, as
/// mimi-content-10 §7.2 allows between same-vendor clients.
pub const SELF_STATE_MEDIA_TYPE: &str = "application/vnd.mimid.self-state+cbor";

/// The only `version` this codec reads and writes (§6.2).
pub const SELF_STATE_VERSION: u64 = 1;

/// Longest encoded [`SelfState`] accepted or produced, in octets (§6.2;
/// decision mimid-1wgh.231).
pub const MAX_SELF_STATE_MESSAGE_BYTES: usize = 256 * 1024;

/// Most ops in one `Ops` message, and most entries in one `Snapshot`
/// message (§6.2; decisions mimid-1wgh.231, mimid-1wgh.240).
pub const MAX_OPS_PER_MESSAGE: usize = 1024;

/// Longest `Contact` display name, in octets (§6.2; decision
/// mimid-1wgh.231).
pub const MAX_DISPLAY_NAME_BYTES: usize = 256;

/// Longest user or room URI, in octets: the user URI limit of decision
/// mimid-1wgh.206 (decision mimid-1wgh.240).
pub const MAX_SELF_STATE_URI_BYTES: usize = mimid_agent_core::fingerprint::MAX_USER_URI_LEN;

/// Deepest nesting of arrays, maps and tags in an [`UnknownOp`]; the op's
/// own array is level 1 (decision mimid-1wgh.240).
pub const MAX_UNKNOWN_OP_DEPTH: usize = 8;

/// `body` kinds (§6.2).
const BODY_OPS: u64 = 0;
const BODY_SNAPSHOT: u64 = 1;

/// `Op` kinds (§6.2). Every larger kind is an [`UnknownOp`].
const OP_BLOCK: u64 = 0;
const OP_CONTACT: u64 = 1;
const OP_READ: u64 = 2;
/// The largest kind this version knows.
const MAX_KNOWN_OP: u64 = OP_READ;

/// Array lengths (§6.2).
const SELF_STATE_LEN: u64 = 2;
const OPS_LEN: u64 = 2;
const SNAPSHOT_LEN: u64 = 2;
const SNAPSHOT_WITH_WATERMARK_LEN: u64 = 3;
const VERSION_LEN: u64 = 2;
const VERSIONED_ENTRY_LEN: u64 = 3;
const BLOCK_LEN: u64 = 3;
const BLOCK_WITH_BASE_LEN: u64 = 4;
const CONTACT_LEN: u64 = 4;
const CONTACT_WITH_BASE_LEN: u64 = 5;
const READ_LEN: u64 = 5;

/// CBOR major types (RFC 8949 §3.1).
const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_NEGATIVE: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE: u8 = 7;

/// The one-byte encodings of `false`, `true` and `null` (RFC 8949 §3.3).
const SIMPLE_FALSE: u8 = 0xf4;
const SIMPLE_TRUE: u8 = 0xf5;
const SIMPLE_NULL: u8 = 0xf6;
/// Smallest simple value that may use the two-byte form (RFC 8949 §3.3).
const MIN_TWO_BYTE_SIMPLE: u8 = 32;
/// The only NaN encoding allowed: half-width quiet NaN, `0xf97e00`
/// (mimi-content-10 §6.2; decision mimid-1wgh.240).
const HALF_QUIET_NAN: u16 = 0x7e00;
/// Tags for unsigned and negative bignums (RFC 8949 §3.4.3).
const TAG_POSITIVE_BIGNUM: u64 = 2;
const TAG_NEGATIVE_BIGNUM: u64 = 3;
/// Longest bignum content that still fits a plain integer, in octets.
const MAX_PLAIN_INTEGER_LEN: usize = 8;

/// One self-state message (`SelfState`, §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfState {
    /// `Ops`: changes made on the sending device, each versioned by the
    /// message that carries them (§5.1).
    Ops(Vec<Op>),
    /// `Snapshot`: current values with the versions that set them (§4.5).
    Snapshot(Snapshot),
}

/// The `Snapshot` body (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// The entries; any subset of a device's state is a valid snapshot.
    pub entries: Vec<VersionedEntry>,
    /// The newest version among the sender's evicted tombstones, if any
    /// (§5.4; decisions mimid-1wgh.239, mimid-1wgh.241).
    pub watermark: Option<Version>,
}

/// A version: the hub's accepted timestamp and the MessageId of the
/// message that carried an op, compared in that order (§5.1; decision
/// mimid-1wgh.232).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Version {
    /// `accepted_at`, in milliseconds (mimi-content-10 §3.4).
    pub accepted_at: u64,
    /// `message_id` (mimi-content-10 §3.3).
    pub message_id: MessageId,
}

/// A `VersionedEntry` of a snapshot (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedEntry {
    /// `accepted_at` of the op that set the entry.
    pub accepted_at: u64,
    /// `message_id` of the op that set the entry.
    pub message_id: MessageId,
    /// `entry`: the op itself.
    pub entry: Op,
}

impl VersionedEntry {
    /// The entry's version (§5.1).
    pub fn version(&self) -> Version {
        Version {
            accepted_at: self.accepted_at,
            message_id: self.message_id,
        }
    }
}

/// An `Op` (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// `Block`, kind 0.
    Block(Block),
    /// `Contact`, kind 1.
    Contact(Contact),
    /// `Read`, kind 2.
    Read(Read),
    /// An op of a kind this version does not know (§5.5).
    Unknown(UnknownOp),
}

/// `Block = [0, user: tstr, blocked: bool, ? base: Base]` (§5.2, §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// The user URI, as received.
    pub user: String,
    /// `false` is the unblock tombstone.
    pub blocked: bool,
    /// `base`; `None` when the element is absent (decision
    /// mimid-1wgh.350; module documentation).
    pub base: Option<Base>,
}

/// `Contact = [1, user: tstr, present: bool, name: tstr / null, ? base:
/// Base]` (§5.2, §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// The user URI, as received.
    pub user: String,
    /// `false` is the "absent" tombstone that forgetting writes.
    pub present: bool,
    /// The display name; `None` unless `present` (decision
    /// mimid-1wgh.240).
    pub name: Option<String>,
    /// `base`; `None` when the element is absent (decision
    /// mimid-1wgh.350; module documentation).
    pub base: Option<Base>,
}

/// `Base = Version / null`: what an op was made against (§5.2).
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.350).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Base {
    /// `null`: the sending device's register held no entry for the key.
    NoEntry,
    /// The version the sending device's register held.
    Held(Version),
}

/// `Read = [2, room, accepted_at, message_id, read_at]` (§5.2, §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The room URI, as received.
    pub room: String,
    /// `accepted_at` of the read message (mimi-content-10 §3.4).
    pub accepted_at: u64,
    /// `message_id` of the read message (mimi-content-10 §3.3).
    pub message_id: MessageId,
    /// When it was read, carried and not compared (§5.2).
    pub read_at: u64,
}

/// An op of a kind above 2: its kind and its exact bytes, re-encoded
/// unchanged (§5.5). Built only by [`UnknownOp::new`] or the decoder,
/// which check those bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnknownOp {
    kind: u64,
    raw: Vec<u8>,
}

impl UnknownOp {
    /// Checks that `raw` is exactly one `UnknownOp` and copies it.
    ///
    /// # Errors
    ///
    /// A [`DecodeError`] if `raw` is not one deterministically encoded
    /// array whose first element is an unsigned integer above 2, nested no
    /// deeper than [`MAX_UNKNOWN_OP_DEPTH`], with nothing after it.
    pub fn new(raw: &[u8]) -> Result<Self, DecodeError> {
        if raw.len() > MAX_SELF_STATE_MESSAGE_BYTES {
            return Err(DecodeError::TooLarge { len: raw.len() });
        }
        let mut r = Reader { input: raw, pos: 0 };
        let op = read_op(&mut r)?;
        r.finish()?;
        match op {
            Op::Unknown(op) => Ok(op),
            _ => Err(DecodeError::KnownOpKind),
        }
    }

    /// The op's kind.
    pub fn kind(&self) -> u64 {
        self.kind
    }

    /// The op's exact encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }
}

/// Why bytes could not be decoded as a [`SelfState`].
///
/// No variant carries content from the input, only offsets, lengths and
/// enumeration values, so that a refusal can be logged by kind (§6.2).
/// Offsets count octets from the start of the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input is longer than [`MAX_SELF_STATE_MESSAGE_BYTES`].
    #[error("{len} octets; at most {MAX_SELF_STATE_MESSAGE_BYTES} are allowed")]
    TooLarge {
        /// Length of the input.
        len: usize,
    },
    /// The input ended inside a data item.
    #[error("input ended inside a CBOR data item")]
    Truncated,
    /// Bytes follow the item.
    #[error("{count} bytes follow the item")]
    TrailingBytes {
        /// Number of bytes after the item.
        count: usize,
    },
    /// A CBOR head is not well-formed: reserved additional information
    /// 28 to 30, a break outside an indefinite-length item, or a simple
    /// value below 32 in the two-byte form (RFC 8949 §3, §3.3).
    #[error("malformed CBOR head at offset {offset}")]
    Malformed {
        /// Offset of the head.
        offset: usize,
    },
    /// A string, array or map has indefinite length (mimi-content-10
    /// §6.1).
    #[error("indefinite-length item at offset {offset}")]
    IndefiniteLength {
        /// Offset of the head.
        offset: usize,
    },
    /// An integer, length, tag or float is not in its shortest form, or a
    /// bignum fits a plain integer or has leading zero octets (RFC 8949
    /// §4.2.1).
    #[error("CBOR item at offset {offset} is not in shortest form")]
    NotShortestForm {
        /// Offset of the item.
        offset: usize,
    },
    /// A NaN other than `0xf97e00` (decision mimid-1wgh.240).
    #[error("disallowed NaN encoding at offset {offset}")]
    DisallowedNaN {
        /// Offset of the item.
        offset: usize,
    },
    /// A map key sorts before the key preceding it (RFC 8949 §4.2.1).
    #[error("map key at offset {offset} is out of order")]
    MapKeysNotSorted {
        /// Offset of the key.
        offset: usize,
    },
    /// A map key repeats the key preceding it (mimi-content-10 §6.1).
    #[error("map key at offset {offset} is a duplicate")]
    DuplicateMapKey {
        /// Offset of the key.
        offset: usize,
    },
    /// A field has a CBOR type the schema does not allow there.
    #[error("{field} at offset {offset} has the wrong CBOR type")]
    UnexpectedType {
        /// CDDL name of the field.
        field: &'static str,
        /// Offset of the item.
        offset: usize,
    },
    /// An array has the wrong number of elements, or a byte string the
    /// wrong number of octets.
    #[error("{field} has length {found}; {expected} is required")]
    WrongLength {
        /// CDDL name of the field.
        field: &'static str,
        /// Length the schema requires.
        expected: u64,
        /// Length found.
        found: u64,
    },
    /// `version` is not [`SELF_STATE_VERSION`].
    #[error("unsupported self-state version {version}")]
    UnsupportedVersion {
        /// Version found.
        version: u64,
    },
    /// The body's kind is neither `Ops` (0) nor `Snapshot` (1).
    #[error("unknown self-state body kind {kind}")]
    UnknownBodyKind {
        /// Kind found.
        kind: u64,
    },
    /// An `Ops` list or `Snapshot` entry list is empty (`+` in the CDDL).
    #[error("{field} is empty")]
    Empty {
        /// CDDL name of the field.
        field: &'static str,
    },
    /// More than [`MAX_OPS_PER_MESSAGE`] ops or entries.
    #[error("{count} ops or entries; at most {MAX_OPS_PER_MESSAGE} are allowed")]
    TooManyOps {
        /// Number declared.
        count: u64,
    },
    /// A display name is longer than [`MAX_DISPLAY_NAME_BYTES`].
    #[error("display name of {len} octets; at most {MAX_DISPLAY_NAME_BYTES} are allowed")]
    DisplayNameTooLong {
        /// Declared length, in octets.
        len: u64,
    },
    /// A URI is longer than [`MAX_SELF_STATE_URI_BYTES`].
    #[error("{field} of {len} octets; at most {MAX_SELF_STATE_URI_BYTES} are allowed")]
    UriTooLong {
        /// CDDL name of the field.
        field: &'static str,
        /// Declared length, in octets.
        len: u64,
    },
    /// A URI field is not an RFC 3986 URI (decision mimid-1wgh.240).
    #[error("{field} at offset {offset} is not a URI")]
    InvalidUri {
        /// CDDL name of the field.
        field: &'static str,
        /// Offset of the item.
        offset: usize,
    },
    /// A text string is not valid UTF-8.
    #[error("{field} at offset {offset} is not valid UTF-8")]
    InvalidUtf8 {
        /// CDDL name of the field.
        field: &'static str,
        /// Offset of the item.
        offset: usize,
    },
    /// A `Contact` with `present` false has a name (decision
    /// mimid-1wgh.240).
    #[error("absent Contact at offset {offset} has a name")]
    ContactAbsentWithName {
        /// Offset of the `Contact` array.
        offset: usize,
    },
    /// An [`UnknownOp`] nests deeper than [`MAX_UNKNOWN_OP_DEPTH`].
    #[error("unknown op nesting exceeds {MAX_UNKNOWN_OP_DEPTH} levels at offset {offset}")]
    UnknownOpTooDeep {
        /// Offset of the first item past the limit.
        offset: usize,
    },
    /// [`UnknownOp::new`] was given an op of a kind this version knows.
    #[error("op kind is known; it is not an UnknownOp")]
    KnownOpKind,
}

/// Why a [`SelfState`] could not be encoded. Each variant is a value the
/// decoder would refuse, so whatever encodes also decodes.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EncodeError {
    /// An `Ops` list or `Snapshot` entry list is empty.
    #[error("{field} is empty")]
    Empty {
        /// CDDL name of the field.
        field: &'static str,
    },
    /// More than [`MAX_OPS_PER_MESSAGE`] ops or entries.
    #[error("{count} ops or entries; at most {MAX_OPS_PER_MESSAGE} are allowed")]
    TooManyOps {
        /// Number found.
        count: usize,
    },
    /// A display name is longer than [`MAX_DISPLAY_NAME_BYTES`].
    #[error("display name of {len} octets; at most {MAX_DISPLAY_NAME_BYTES} are allowed")]
    DisplayNameTooLong {
        /// Length, in octets.
        len: usize,
    },
    /// A URI is longer than [`MAX_SELF_STATE_URI_BYTES`].
    #[error("{field} of {len} octets; at most {MAX_SELF_STATE_URI_BYTES} are allowed")]
    UriTooLong {
        /// CDDL name of the field.
        field: &'static str,
        /// Length, in octets.
        len: usize,
    },
    /// A URI field is not an RFC 3986 URI.
    #[error("{field} is not a URI")]
    InvalidUri {
        /// CDDL name of the field.
        field: &'static str,
    },
    /// A `Contact` with `present` false has a name.
    #[error("absent Contact has a name")]
    ContactAbsentWithName,
    /// The encoding is longer than [`MAX_SELF_STATE_MESSAGE_BYTES`].
    #[error("{len} octets; at most {MAX_SELF_STATE_MESSAGE_BYTES} are allowed")]
    TooLarge {
        /// Length of the encoding.
        len: usize,
    },
    /// The CBOR writer failed. Writing into a `Vec` cannot, so this is
    /// never returned; it exists because minicbor's encoder returns a
    /// result (as mimi-content's `EncodeError::Cbor`).
    #[error("CBOR encoding failed")]
    Cbor(#[from] minicbor::encode::Error<Infallible>),
}

type DecodeResult<T> = Result<T, DecodeError>;

impl SelfState {
    /// Decodes one deterministically encoded `SelfState` that fills all of
    /// `input`.
    ///
    /// # Errors
    ///
    /// A [`DecodeError`] if `input` is longer than
    /// [`MAX_SELF_STATE_MESSAGE_BYTES`], is not exactly one item in the
    /// deterministic encoding, does not match the CDDL of §6.2, or breaks
    /// a limit of this module.
    pub fn decode(input: &[u8]) -> Result<Self, DecodeError> {
        if input.len() > MAX_SELF_STATE_MESSAGE_BYTES {
            return Err(DecodeError::TooLarge { len: input.len() });
        }
        let mut r = Reader { input, pos: 0 };
        let state = read_self_state(&mut r)?;
        r.finish()?;
        Ok(state)
    }

    /// Encodes the message deterministically (mimi-content-10 §6.1).
    ///
    /// # Errors
    ///
    /// An [`EncodeError`] if the message breaks a rule the decoder
    /// enforces: an empty or too long list of ops or entries, a URI that is
    /// not one or is too long, a name that is too long or on an absent
    /// `Contact`, or an encoding longer than
    /// [`MAX_SELF_STATE_MESSAGE_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut e = Encoder::new(Vec::new());
        write_self_state(&mut e, self)?;
        let out = e.into_writer();
        if out.len() > MAX_SELF_STATE_MESSAGE_BYTES {
            return Err(EncodeError::TooLarge { len: out.len() });
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- decode

/// A cursor over the input that reads CBOR items strictly.
struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn finish(&self) -> DecodeResult<()> {
        let count = self.input.len() - self.pos;
        if count != 0 {
            return Err(DecodeError::TrailingBytes { count });
        }
        Ok(())
    }

    fn peek(&self) -> DecodeResult<u8> {
        self.input
            .get(self.pos)
            .copied()
            .ok_or(DecodeError::Truncated)
    }

    fn byte(&mut self) -> DecodeResult<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Ok(b)
    }

    /// Takes the next `len` octets, failing before copying anything if the
    /// input is shorter.
    fn take(&mut self, len: u64) -> DecodeResult<&'a [u8]> {
        let end = usize::try_from(len)
            .ok()
            .and_then(|len| self.pos.checked_add(len))
            .ok_or(DecodeError::Truncated)?;
        let taken = self
            .input
            .get(self.pos..end)
            .ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(taken)
    }

    fn take_array<const N: usize>(&mut self) -> DecodeResult<[u8; N]> {
        let taken = self.take(N as u64)?;
        <[u8; N]>::try_from(taken).map_err(|_| DecodeError::Truncated)
    }

    /// Reads the head of an item of major type `major` and returns its
    /// argument. Rejects reserved and indefinite additional information,
    /// and arguments not in shortest form (RFC 8949 §3, §4.2.1).
    fn head(&mut self, major: u8, field: &'static str) -> DecodeResult<u64> {
        let offset = self.pos;
        let initial = self.peek()?;
        if initial >> 5 != major {
            return Err(DecodeError::UnexpectedType { field, offset });
        }
        self.pos += 1;
        let (arg, shortest_min) = match initial & 0x1f {
            info @ 0..=23 => (u64::from(info), 0),
            24 => (u64::from(self.byte()?), 24),
            25 => (u64::from(u16::from_be_bytes(self.take_array()?)), 0x100),
            26 => (u64::from(u32::from_be_bytes(self.take_array()?)), 0x1_0000),
            27 => (u64::from_be_bytes(self.take_array()?), 0x1_0000_0000),
            31 if matches!(major, MAJOR_BYTES | MAJOR_TEXT | MAJOR_ARRAY | MAJOR_MAP) => {
                return Err(DecodeError::IndefiniteLength { offset });
            }
            _ => return Err(DecodeError::Malformed { offset }),
        };
        if arg < shortest_min {
            return Err(DecodeError::NotShortestForm { offset });
        }
        Ok(arg)
    }

    fn uint(&mut self, field: &'static str) -> DecodeResult<u64> {
        self.head(MAJOR_UNSIGNED, field)
    }

    fn message_id(&mut self, field: &'static str) -> DecodeResult<MessageId> {
        let len = self.head(MAJOR_BYTES, field)?;
        if len != 32 {
            return Err(DecodeError::WrongLength {
                field,
                expected: 32,
                found: len,
            });
        }
        self.take_array().map(MessageId)
    }

    /// Reads a text string of at most `max` octets, checking the declared
    /// length before reading the octets.
    fn text(
        &mut self,
        field: &'static str,
        max: usize,
        too_long: impl FnOnce(u64) -> DecodeError,
    ) -> DecodeResult<&'a str> {
        let offset = self.pos;
        let len = self.head(MAJOR_TEXT, field)?;
        if len > max as u64 {
            return Err(too_long(len));
        }
        let raw = self.take(len)?;
        core::str::from_utf8(raw).map_err(|_| DecodeError::InvalidUtf8 { field, offset })
    }

    /// Reads a user or room URI (decision mimid-1wgh.240).
    fn uri(&mut self, field: &'static str) -> DecodeResult<String> {
        let offset = self.pos;
        let text = self.text(field, MAX_SELF_STATE_URI_BYTES, |len| {
            DecodeError::UriTooLong { field, len }
        })?;
        if !is_uri(text) {
            return Err(DecodeError::InvalidUri { field, offset });
        }
        Ok(text.to_owned())
    }

    fn array(&mut self, field: &'static str) -> DecodeResult<u64> {
        self.head(MAJOR_ARRAY, field)
    }

    fn array_of_len(&mut self, expected: u64, field: &'static str) -> DecodeResult<()> {
        let found = self.array(field)?;
        check_len(field, expected, found)
    }

    fn bool(&mut self, field: &'static str) -> DecodeResult<bool> {
        let offset = self.pos;
        match self.byte()? {
            SIMPLE_FALSE => Ok(false),
            SIMPLE_TRUE => Ok(true),
            _ => Err(DecodeError::UnexpectedType { field, offset }),
        }
    }

    /// Reads past a major type 7 item: a simple value or a float. Floats
    /// must be in shortest form (RFC 8949 §4.2.1), and the only NaN
    /// allowed is half-width quiet NaN (decision mimid-1wgh.240).
    fn simple_or_float(&mut self) -> DecodeResult<()> {
        let offset = self.pos;
        let not_shortest = || Err(DecodeError::NotShortestForm { offset });
        let nan = || Err(DecodeError::DisallowedNaN { offset });
        match self.byte()? & 0x1f {
            0..=23 => Ok(()),
            24 => {
                if self.byte()? < MIN_TWO_BYTE_SIMPLE {
                    return Err(DecodeError::Malformed { offset });
                }
                Ok(())
            }
            25 => {
                let bits = u16::from_be_bytes(self.take_array()?);
                let is_nan = bits & 0x7c00 == 0x7c00 && bits & 0x03ff != 0;
                if is_nan && bits != HALF_QUIET_NAN {
                    return nan();
                }
                Ok(())
            }
            26 => {
                let value = f32::from_be_bytes(self.take_array()?);
                if value.is_nan() {
                    nan()
                } else if fits_f16(f64::from(value)) {
                    not_shortest()
                } else {
                    Ok(())
                }
            }
            27 => {
                let value = f64::from_be_bytes(self.take_array()?);
                if value.is_nan() {
                    nan()
                } else if f64::from(value as f32) == value {
                    // Every half float is also a single float, so this
                    // catches values that fit either.
                    not_shortest()
                } else {
                    Ok(())
                }
            }
            // 28 to 30 are reserved; 31 is a break outside an
            // indefinite-length item.
            _ => Err(DecodeError::Malformed { offset }),
        }
    }
}

fn check_len(field: &'static str, expected: u64, found: u64) -> DecodeResult<()> {
    if found != expected {
        return Err(DecodeError::WrongLength {
            field,
            expected,
            found,
        });
    }
    Ok(())
}

/// Whether `text` is an RFC 3986 `URI`: a scheme is required, relative
/// references and the empty string are not (decision mimid-1wgh.240).
fn is_uri(text: &str) -> bool {
    UriStr::new(text).is_ok()
}

fn read_self_state(r: &mut Reader<'_>) -> DecodeResult<SelfState> {
    let len = r.array("SelfState")?;
    if len == 0 {
        return Err(DecodeError::WrongLength {
            field: "SelfState",
            expected: SELF_STATE_LEN,
            found: 0,
        });
    }
    // The version first, so that another version's shape is reported as
    // that (decision mimid-1wgh.240).
    let version = r.uint("version")?;
    if version != SELF_STATE_VERSION {
        return Err(DecodeError::UnsupportedVersion { version });
    }
    check_len("SelfState", SELF_STATE_LEN, len)?;
    let body_len = r.array("body")?;
    if body_len == 0 {
        return Err(DecodeError::WrongLength {
            field: "body",
            expected: OPS_LEN,
            found: 0,
        });
    }
    match r.uint("body kind")? {
        BODY_OPS => {
            check_len("Ops", OPS_LEN, body_len)?;
            let count = read_list_head(r, "Ops")?;
            let mut ops = Vec::with_capacity(count);
            for _ in 0..count {
                ops.push(read_op(r)?);
            }
            Ok(SelfState::Ops(ops))
        }
        BODY_SNAPSHOT => {
            if body_len != SNAPSHOT_LEN && body_len != SNAPSHOT_WITH_WATERMARK_LEN {
                return Err(DecodeError::WrongLength {
                    field: "Snapshot",
                    expected: SNAPSHOT_LEN,
                    found: body_len,
                });
            }
            let count = read_list_head(r, "Snapshot")?;
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                entries.push(read_versioned_entry(r)?);
            }
            let watermark = if body_len == SNAPSHOT_WITH_WATERMARK_LEN {
                r.array_of_len(VERSION_LEN, "watermark")?;
                Some(Version {
                    accepted_at: r.uint("accepted_at")?,
                    message_id: r.message_id("message_id")?,
                })
            } else {
                None
            };
            Ok(SelfState::Snapshot(Snapshot { entries, watermark }))
        }
        kind => Err(DecodeError::UnknownBodyKind { kind }),
    }
}

/// Reads the head of an `Ops` or `Snapshot` list: one to
/// [`MAX_OPS_PER_MESSAGE`] elements, checked before any is read.
fn read_list_head(r: &mut Reader<'_>, field: &'static str) -> DecodeResult<usize> {
    let count = r.array(field)?;
    if count == 0 {
        return Err(DecodeError::Empty { field });
    }
    if count > MAX_OPS_PER_MESSAGE as u64 {
        return Err(DecodeError::TooManyOps { count });
    }
    // At most MAX_OPS_PER_MESSAGE, so it fits.
    usize::try_from(count).map_err(|_| DecodeError::TooManyOps { count })
}

fn read_versioned_entry(r: &mut Reader<'_>) -> DecodeResult<VersionedEntry> {
    r.array_of_len(VERSIONED_ENTRY_LEN, "VersionedEntry")?;
    Ok(VersionedEntry {
        accepted_at: r.uint("accepted_at")?,
        message_id: r.message_id("message_id")?,
        entry: read_op(r)?,
    })
}

fn read_op(r: &mut Reader<'_>) -> DecodeResult<Op> {
    let start = r.pos;
    let len = r.array("Op")?;
    if len == 0 {
        return Err(DecodeError::WrongLength {
            field: "Op",
            expected: 1,
            found: 0,
        });
    }
    match r.uint("Op kind")? {
        OP_BLOCK => {
            if len != BLOCK_WITH_BASE_LEN {
                check_len("Block", BLOCK_LEN, len)?;
            }
            Ok(Op::Block(Block {
                user: r.uri("user")?,
                blocked: r.bool("blocked")?,
                base: read_base(r, len == BLOCK_WITH_BASE_LEN)?,
            }))
        }
        OP_CONTACT => {
            if len != CONTACT_WITH_BASE_LEN {
                check_len("Contact", CONTACT_LEN, len)?;
            }
            let user = r.uri("user")?;
            let present = r.bool("present")?;
            let name = if r.peek()? == SIMPLE_NULL {
                r.pos += 1;
                None
            } else {
                let name = r.text("name", MAX_DISPLAY_NAME_BYTES, |len| {
                    DecodeError::DisplayNameTooLong { len }
                })?;
                Some(name.to_owned())
            };
            if !present && name.is_some() {
                return Err(DecodeError::ContactAbsentWithName { offset: start });
            }
            Ok(Op::Contact(Contact {
                user,
                present,
                name,
                base: read_base(r, len == CONTACT_WITH_BASE_LEN)?,
            }))
        }
        OP_READ => {
            check_len("Read", READ_LEN, len)?;
            Ok(Op::Read(Read {
                room: r.uri("room")?,
                accepted_at: r.uint("accepted_at")?,
                message_id: r.message_id("message_id")?,
                read_at: r.uint("read_at")?,
            }))
        }
        kind => {
            // `* any` after the kind, at level 2 of MAX_UNKNOWN_OP_DEPTH.
            // Each element consumes input or fails, so a huge declared
            // count only runs until the input ends.
            for _ in 1..len {
                validate_any(r, 2)?;
            }
            let raw = r.input.get(start..r.pos).ok_or(DecodeError::Truncated)?;
            Ok(Op::Unknown(UnknownOp {
                kind,
                raw: raw.to_vec(),
            }))
        }
    }
}

/// Reads an op's `base` if `present` (decision mimid-1wgh.350): `null`
/// or a `Version`.
fn read_base(r: &mut Reader<'_>, present: bool) -> DecodeResult<Option<Base>> {
    if !present {
        return Ok(None);
    }
    if r.peek()? == SIMPLE_NULL {
        r.pos += 1;
        return Ok(Some(Base::NoEntry));
    }
    r.array_of_len(VERSION_LEN, "base")?;
    Ok(Some(Base::Held(Version {
        accepted_at: r.uint("accepted_at")?,
        message_id: r.message_id("message_id")?,
    })))
}

/// Reads past one item inside an [`UnknownOp`], checking the
/// deterministic encoding (decision mimid-1wgh.240). `depth` is the level
/// a map, array or tag at this position occupies; one past
/// [`MAX_UNKNOWN_OP_DEPTH`] fails before its contents are read, which
/// bounds the recursion.
fn validate_any(r: &mut Reader<'_>, depth: usize) -> DecodeResult<()> {
    const FIELD: &str = "UnknownOp value";
    let offset = r.pos;
    let major = r.peek()? >> 5;
    if major == MAJOR_SIMPLE {
        return r.simple_or_float();
    }
    let arg = r.head(major, FIELD)?;
    if matches!(major, MAJOR_ARRAY | MAJOR_MAP | MAJOR_TAG) && depth > MAX_UNKNOWN_OP_DEPTH {
        return Err(DecodeError::UnknownOpTooDeep { offset });
    }
    match major {
        MAJOR_BYTES => {
            r.take(arg)?;
        }
        MAJOR_TEXT => {
            let raw = r.take(arg)?;
            core::str::from_utf8(raw).map_err(|_| DecodeError::InvalidUtf8 {
                field: FIELD,
                offset,
            })?;
        }
        MAJOR_ARRAY => {
            for _ in 0..arg {
                validate_any(r, depth + 1)?;
            }
        }
        MAJOR_MAP => {
            let mut previous: Option<&[u8]> = None;
            for _ in 0..arg {
                let key_offset = r.pos;
                validate_any(r, depth + 1)?;
                let key = r
                    .input
                    .get(key_offset..r.pos)
                    .ok_or(DecodeError::Truncated)?;
                if let Some(previous) = previous {
                    match key.cmp(previous) {
                        Ordering::Less => {
                            return Err(DecodeError::MapKeysNotSorted { offset: key_offset });
                        }
                        Ordering::Equal => {
                            return Err(DecodeError::DuplicateMapKey { offset: key_offset });
                        }
                        Ordering::Greater => {}
                    }
                }
                previous = Some(key);
                validate_any(r, depth + 1)?;
            }
        }
        MAJOR_TAG if matches!(arg, TAG_POSITIVE_BIGNUM | TAG_NEGATIVE_BIGNUM) => {
            // RFC 8949 §3.4.3 preferred serialization, which §4.2.1
            // requires: no leading zeros, and a value that fits major type
            // 0 or 1 is written that way.
            let content_offset = r.pos;
            let len = r.head(MAJOR_BYTES, "bignum")?;
            let content = r.take(len)?;
            if content.len() <= MAX_PLAIN_INTEGER_LEN || content.first() == Some(&0) {
                return Err(DecodeError::NotShortestForm {
                    offset: content_offset,
                });
            }
        }
        MAJOR_TAG => validate_any(r, depth + 1)?,
        // Integers carry their value in the head.
        MAJOR_UNSIGNED | MAJOR_NEGATIVE => {}
        _ => return Err(DecodeError::Malformed { offset }),
    }
    Ok(())
}

/// Whether `value`, which is not NaN, is exactly representable as an IEEE
/// 754 half float. Finite half floats are the multiples of 2^-24 up to
/// 65504 in magnitude whose odd part, in units of 2^-24, is below 2^11
/// (the 11-bit significand). Infinities are representable.
fn fits_f16(value: f64) -> bool {
    /// 2^24: scales the smallest half-float subnormal to 1.
    const SCALE: f64 = 16_777_216.0;
    /// The largest finite half float.
    const MAX_HALF: f64 = 65_504.0;
    /// 2^11: one past the largest half-float significand.
    const SIGNIFICAND_LIMIT: u64 = 2048;
    if value.is_infinite() {
        return true;
    }
    let scaled = value.abs() * SCALE;
    if scaled > MAX_HALF * SCALE || scaled.fract() != 0.0 {
        return false;
    }
    // Exact: `scaled` is a whole number no larger than 2^40.
    let units = scaled as u64;
    units == 0 || units >> units.trailing_zeros() < SIGNIFICAND_LIMIT
}

// ---------------------------------------------------------------- encode

type Enc = Encoder<Vec<u8>>;
type EncodeResult = Result<(), EncodeError>;

fn write_self_state(e: &mut Enc, state: &SelfState) -> EncodeResult {
    e.array(SELF_STATE_LEN)?;
    e.u64(SELF_STATE_VERSION)?;
    match state {
        SelfState::Ops(ops) => {
            check_count("Ops", ops.len())?;
            e.array(OPS_LEN)?;
            e.u64(BODY_OPS)?;
            e.array(ops.len() as u64)?;
            for op in ops {
                write_op(e, op)?;
            }
        }
        SelfState::Snapshot(snapshot) => {
            check_count("Snapshot", snapshot.entries.len())?;
            let len = if snapshot.watermark.is_some() {
                SNAPSHOT_WITH_WATERMARK_LEN
            } else {
                SNAPSHOT_LEN
            };
            e.array(len)?;
            e.u64(BODY_SNAPSHOT)?;
            e.array(snapshot.entries.len() as u64)?;
            for entry in &snapshot.entries {
                e.array(VERSIONED_ENTRY_LEN)?;
                e.u64(entry.accepted_at)?;
                e.bytes(&entry.message_id.0)?;
                write_op(e, &entry.entry)?;
            }
            if let Some(watermark) = &snapshot.watermark {
                e.array(VERSION_LEN)?;
                e.u64(watermark.accepted_at)?;
                e.bytes(&watermark.message_id.0)?;
            }
        }
    }
    Ok(())
}

fn check_count(field: &'static str, count: usize) -> Result<(), EncodeError> {
    if count == 0 {
        return Err(EncodeError::Empty { field });
    }
    if count > MAX_OPS_PER_MESSAGE {
        return Err(EncodeError::TooManyOps { count });
    }
    Ok(())
}

fn check_uri(field: &'static str, uri: &str) -> Result<(), EncodeError> {
    if uri.len() > MAX_SELF_STATE_URI_BYTES {
        return Err(EncodeError::UriTooLong {
            field,
            len: uri.len(),
        });
    }
    if !is_uri(uri) {
        return Err(EncodeError::InvalidUri { field });
    }
    Ok(())
}

fn write_op(e: &mut Enc, op: &Op) -> EncodeResult {
    match op {
        Op::Block(block) => {
            check_uri("user", &block.user)?;
            e.array(if block.base.is_some() {
                BLOCK_WITH_BASE_LEN
            } else {
                BLOCK_LEN
            })?;
            e.u64(OP_BLOCK)?;
            e.str(&block.user)?;
            e.bool(block.blocked)?;
            write_base(e, block.base.as_ref())?;
        }
        Op::Contact(contact) => {
            check_uri("user", &contact.user)?;
            if !contact.present && contact.name.is_some() {
                return Err(EncodeError::ContactAbsentWithName);
            }
            e.array(if contact.base.is_some() {
                CONTACT_WITH_BASE_LEN
            } else {
                CONTACT_LEN
            })?;
            e.u64(OP_CONTACT)?;
            e.str(&contact.user)?;
            e.bool(contact.present)?;
            match &contact.name {
                Some(name) if name.len() > MAX_DISPLAY_NAME_BYTES => {
                    return Err(EncodeError::DisplayNameTooLong { len: name.len() });
                }
                Some(name) => e.str(name)?,
                None => e.null()?,
            };
            write_base(e, contact.base.as_ref())?;
        }
        Op::Read(read) => {
            check_uri("room", &read.room)?;
            e.array(READ_LEN)?;
            e.u64(OP_READ)?;
            e.str(&read.room)?;
            e.u64(read.accepted_at)?;
            e.bytes(&read.message_id.0)?;
            e.u64(read.read_at)?;
        }
        Op::Unknown(unknown) => {
            debug_assert!(unknown.kind > MAX_KNOWN_OP);
            e.writer_mut().extend_from_slice(&unknown.raw);
        }
    }
    Ok(())
}

/// Writes an op's `base`, if it has one (decision mimid-1wgh.350).
fn write_base(e: &mut Enc, base: Option<&Base>) -> EncodeResult {
    match base {
        None => {}
        Some(Base::NoEntry) => {
            e.null()?;
        }
        Some(Base::Held(version)) => {
            e.array(VERSION_LEN)?;
            e.u64(version.accepted_at)?;
            e.bytes(&version.message_id.0)?;
        }
    }
    Ok(())
}
