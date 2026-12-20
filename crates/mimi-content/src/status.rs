//! Message status reports (draft-mahy-mimi-message-status-02 §3-§5).
//!
//! The media type [`MESSAGE_STATUS_CONTENT_TYPE`] carries one CBOR
//! `MessageStatusReport`: an array of `[MessageId, status]` pairs. The
//! status values `unread` (0) through `error` (6) are named;
//! `unknown` (7 through 255) is kept as received so an implementation
//! can pass an extension status through without understanding it
//! (draft-mahy-mimi-message-status-02 §4, §6).
//!
//! Decoding uses the crate's strict deterministic-CBOR reader: shortest
//! form, no indefinite lengths, no trailing bytes. An entry has a fixed
//! minimum encoded size, so the input length bounds the number of
//! entries before any allocation.
//!
//! # Limitations
//!
//! - No ordering or state-transition rule is applied. The draft allows
//!   `read` then `unread`, and says nothing about reports arriving out
//!   of order; the caller applies entries in the order it receives them
//!   (decision mimid-1wgh.11.11.4).
//! - There is no state beyond the pairs: which transitions make sense is
//!   the caller's policy (draft-mahy-mimi-message-status-02 §3).

use crate::content::MessageId;
use crate::decode::{DecodeError, MAJOR_ARRAY, MAJOR_BYTES, MAJOR_UNSIGNED, Reader};
use crate::extension::encode_head;

/// The media type of a message status report
/// (draft-mahy-mimi-message-status-02 §3).
pub const MESSAGE_STATUS_CONTENT_TYPE: &str = "application/mimi-message-status";

/// The shortest encoded `PerMessageStatus`: an array head (1 octet), a
/// `bstr .size 32` head (2), the 32 message-ID octets, and a status
/// head (1).
const MIN_ENTRY_LEN: usize = 1 + 2 + 32 + 1;

/// An extension or future status value, 7 through 255
/// (draft-mahy-mimi-message-status-02 §4). The named statuses 0 through
/// 6 cannot be held here; [`UnknownStatus::new`] refuses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnknownStatus(u8);

impl UnknownStatus {
    /// The extension status `value`, or `None` for one of the named
    /// statuses 0 through 6.
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        if value < 7 { None } else { Some(Self(value)) }
    }

    /// The value on the wire.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

/// The `status` of one `PerMessageStatus`
/// (draft-mahy-mimi-message-status-02 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MessageStatus {
    /// `unread` (0): the reporter has not read the message.
    Unread,
    /// `delivered` (1): a client of the reporter received it.
    Delivered,
    /// `read` (2): the reporter read it.
    Read,
    /// `expired` (3): it expired before it could be read.
    Expired,
    /// `deleted` (4): it was deleted.
    Deleted,
    /// `hidden` (5): the reporter's client hid it.
    Hidden,
    /// `error` (6): the reporter knows the ID but reception failed.
    Error,
    /// `unknown` (7 through 255): an extension or future status, kept
    /// as received.
    Unknown(UnknownStatus),
}

impl MessageStatus {
    /// The status for the wire value `value`.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Unread,
            1 => Self::Delivered,
            2 => Self::Read,
            3 => Self::Expired,
            4 => Self::Deleted,
            5 => Self::Hidden,
            6 => Self::Error,
            // The private field is reachable here, and the match arm
            // is 7 through 255.
            other => Self::Unknown(UnknownStatus(other)),
        }
    }

    /// The value on the wire.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Unread => 0,
            Self::Delivered => 1,
            Self::Read => 2,
            Self::Expired => 3,
            Self::Deleted => 4,
            Self::Hidden => 5,
            Self::Error => 6,
            Self::Unknown(status) => status.as_u8(),
        }
    }
}

/// One `PerMessageStatus` (draft-mahy-mimi-message-status-02 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PerMessageStatus {
    /// The message this status is about (`messageId`).
    pub message_id: MessageId,
    /// Its status.
    pub status: MessageStatus,
}

/// A `MessageStatusReport` (draft-mahy-mimi-message-status-02 §4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct MessageStatusReport {
    /// The statuses, in the order the reporter wrote them.
    pub statuses: Vec<PerMessageStatus>,
}

impl MessageStatusReport {
    /// A report of `statuses`.
    #[must_use]
    pub fn new(statuses: Vec<PerMessageStatus>) -> Self {
        Self { statuses }
    }

    /// Decodes a report that fills all of `input`.
    ///
    /// # Errors
    ///
    /// Returns a [`MessageStatusError`] if the input is not one
    /// strictly deterministic CBOR array of `[MessageId, status]`
    /// pairs, a message ID is not 32 octets, a status is above 255,
    /// the declared entry count cannot fit in the input, or bytes
    /// follow the report.
    pub fn decode(input: &[u8]) -> Result<Self, MessageStatusError> {
        let mut r = Reader { input, pos: 0 };
        let count = r.array("MessageStatusReport")?;
        // Each entry is at least MIN_ENTRY_LEN octets, so an array
        // longer than the input can hold is refused before allocating.
        let max = input.len() / MIN_ENTRY_LEN;
        if count > max as u64 {
            return Err(MessageStatusError::TooManyEntries { count, max });
        }
        let mut statuses = Vec::with_capacity(count as usize);
        for _ in 0..count {
            r.array_of_len(2, "PerMessageStatus")?;
            let message_id = MessageId(r.fixed_bytes("messageId")?);
            let status_offset = r.pos;
            let value = r.uint("status")?;
            let status = u8::try_from(value).map_err(|_| MessageStatusError::StatusOutOfRange {
                value,
                offset: status_offset,
            })?;
            statuses.push(PerMessageStatus {
                message_id,
                status: MessageStatus::from_u8(status),
            });
        }
        let trailing = input.len() - r.pos;
        if trailing != 0 {
            return Err(MessageStatusError::TrailingBytes { count: trailing });
        }
        Ok(Self { statuses })
    }

    /// The report's deterministic CBOR encoding
    /// (draft-mahy-mimi-message-status-02 §4, RFC 8949 §4.2.1).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_head(MAJOR_ARRAY, self.statuses.len() as u64);
        for entry in &self.statuses {
            out.extend_from_slice(&encode_head(MAJOR_ARRAY, 2));
            out.extend_from_slice(&encode_head(MAJOR_BYTES, 32));
            out.extend_from_slice(&entry.message_id.0);
            out.extend_from_slice(&encode_head(
                MAJOR_UNSIGNED,
                u64::from(entry.status.as_u8()),
            ));
        }
        out
    }
}

impl From<Vec<PerMessageStatus>> for MessageStatusReport {
    fn from(statuses: Vec<PerMessageStatus>) -> Self {
        Self { statuses }
    }
}

/// Why a message status report could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MessageStatusError {
    /// The report is not strict deterministic CBOR of its CDDL shape.
    #[error("invalid message status CBOR: {0}")]
    Cbor(#[from] DecodeError),
    /// Bytes follow the report.
    #[error("{count} bytes follow the message status report")]
    TrailingBytes {
        /// Number of bytes after the report.
        count: usize,
    },
    /// The report declares more entries than the input can hold.
    #[error("message status report has {count} entries; at most {max} fit the input")]
    TooManyEntries {
        /// Number of entries declared.
        count: u64,
        /// The bound the input length gives.
        max: usize,
    },
    /// A `status` is outside the CDDL's `0..255`.
    #[error("status value {value} at offset {offset} is above 255")]
    StatusOutOfRange {
        /// The value found.
        value: u64,
        /// Offset of the status.
        offset: usize,
    },
}

/// Whether `content_type`'s media type essence is
/// [`MESSAGE_STATUS_CONTENT_TYPE`], ignoring parameters and ASCII case.
#[must_use]
pub fn is_message_status_content_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case(MESSAGE_STATUS_CONTENT_TYPE)
}
