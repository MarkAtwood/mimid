//! Which encoding of the messages the #190 extension points and PR
//! #203's `GroupInfoOption` payload change (beads mimid-1wgh.55.5,
//! mimid-1wgh.55.8; decisions mimid-1wgh.353, mimid-1wgh.389).
//!
//! INVENTED, NOT FROM SPEC. Draft PR ietf-wg-mimi/mimi-protocol#220 (for
//! mimi-protocol issue 190, not adopted) adds an `AppDataDictionary`
//! extension point (mls-extensions-11 §4.6) to four protocol-07 messages:
//!
//! | Message | Field | Where |
//! |---|---|---|
//! | `KeyMaterialRequest` (§5.2) | `key_material_request_extensions` | after the signature, outside its TBS |
//! | `ClientKeyMaterial` (§5.2) | `client_key_material_extensions` | after `clientUri` |
//! | `UpdateRequest` (§5.3) | `update_extensions` | after the bundle |
//! | `UpdateRoomResponse` (§5.3) | `update_response_extensions` | after `errorDescription` |
//!
//! That is a wire change, so each of those messages has a profile-aware
//! encoder and decoder, taking the extensions beside the message on the
//! way out and returning them as [`ReceivedExtensions`] on the way in; the
//! `tls_codec` traits stay protocol-07. Which profile a peer speaks is
//! the caller's configuration, protocol-07 unless the peer opted in: the
//! two encodings cannot be told apart from the bytes (decision
//! mimid-1wgh.353).
//!
//! PR #203 changes protocol-07 §5.3's `GroupInfoOption` to
//! `representation` followed by `opaque payload<V>` for both `full` and
//! `partial`, so a receiver can skip a representation it does not
//! implement. [`WireProfile::Extensions190`] carries that form. Haven's
//! mimi-core implements only the option-3 variant, length-prefixing
//! `partial` and leaving `full` bare (its DIV-12), which
//! [`WireProfile::HavenDiv12`] selects; that profile has none of the #190
//! extension dictionaries (decision mimid-1wgh.389). Neither encoding is
//! auto-detected: a length prefix can also be a valid first field of the
//! bare structure.
//!
//! A receiver ignores any component it does not recognize (PR #220), and
//! the decoder keeps every entry it reads, so unknown entries round-trip
//! unchanged. A dictionary over [`MAX_EXTENSIONS_LEN`] or
//! [`MAX_EXTENSION_ENTRIES`], or malformed inside, is dropped without
//! failing the message that carries it, and [`ReceivedExtensions::dropped`]
//! says why.
//!
//! # Adding an entry
//!
//! An entry is a `component_id` from the private-use range
//! 0x8000–0xFFFF (mls-extensions-11 §7.5) until the WG registers one,
//! named as a constant in this module and marked INVENTED with its own
//! decision. The sender puts it in the dictionary it passes to a
//! message's `encode`; the receiver reads it with
//! `received.dictionary().get(id)` and ignores the rest.
//!
//! The entries so far:
//!
//! | Constant | Field | Data |
//! |---|---|---|
//! | [`REFUSAL_REASON`] (0xF024) | `update_response_extensions` | [`RefusalReason`] (decision mimid-1wgh.354) |
//! | [`REQUIRED_COMPONENTS`] (0xF025) | `key_material_request_extensions` | [`RequiredComponents`] (decision mimid-1wgh.355) |
//! | [`RETRY_HINT`] (0xF026) | `client_key_material_extensions` | [`RetryHint`] (decision mimid-1wgh.356) |

use std::io::Read;

use mimi_mls::wire::AppDataDictionary;
use tls_codec::{Deserialize, Serialize};

use crate::{Error, IdentifierUri};

/// The most bytes of `component_data` one extensions dictionary may carry
/// (INVENTED, NOT FROM SPEC; decision mimid-1wgh.353). A received
/// dictionary over it is dropped; an outgoing one is refused.
pub const MAX_EXTENSIONS_LEN: usize = 4096;

/// The most entries one extensions dictionary may carry (INVENTED, NOT
/// FROM SPEC; decision mimid-1wgh.353). A received dictionary over it is
/// dropped; an outgoing one is refused.
pub const MAX_EXTENSION_ENTRIES: usize = 32;

/// `refusal_reason`, the `update_response_extensions` entry that names
/// why a hub refused an update, carrying a [`RefusalReason`].
///
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.354): a value in the
/// private-use range 0x8000 to 0xFFFF of mls-extensions-11 §7.5, next
/// after mimid's 0xF023; PR #220 defines the field but no entries.
pub const REFUSAL_REASON: u16 = 0xf024;

/// The most bytes a [`RefusalReason`]'s URI may have (INVENTED, NOT FROM
/// SPEC; decision mimid-1wgh.354). A received one over it is ignored; one
/// over it cannot be built.
pub const MAX_REFUSAL_REASON_LEN: usize = 255;

/// The data of a [`REFUSAL_REASON`] entry: a URI naming the condition
/// that made a hub refuse an update, never text for people (decisions
/// mimid-1wgh.55.2, mimid-1wgh.354).
///
/// ```text
/// struct { IdentifierUri reason; } RefusalReason;
/// ```
///
/// The URI is not empty, is an RFC 3986 `URI` and is at most
/// [`MAX_REFUSAL_REASON_LEN`] bytes. A receiver that does not know it
/// acts on the response code alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RefusalReason {
    reason: IdentifierUri,
}

impl RefusalReason {
    /// Wraps `uri` after checking it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRefusalReason`] if `uri` is empty, not an RFC 3986
    /// `URI`, or longer than [`MAX_REFUSAL_REASON_LEN`].
    pub fn new(uri: &str) -> Result<Self, Error> {
        if uri.is_empty() || uri.len() > MAX_REFUSAL_REASON_LEN {
            return Err(Error::InvalidRefusalReason);
        }
        let reason = IdentifierUri::new(uri).map_err(|_| Error::InvalidRefusalReason)?;
        Ok(Self { reason })
    }

    /// The URI, exactly as received or given.
    pub fn as_str(&self) -> &str {
        self.reason.as_str()
    }

    /// The `update_response_extensions` dictionary carrying this reason
    /// alone.
    ///
    /// # Errors
    ///
    /// A tls_codec error if the entry cannot be encoded.
    pub fn to_dictionary(&self) -> Result<AppDataDictionary, tls_codec::Error> {
        let data = self.reason.tls_serialize_detached()?;
        AppDataDictionary::new(&[(REFUSAL_REASON, &data)])
    }

    /// The reason in `dictionary`'s [`REFUSAL_REASON`] entry: `None` if
    /// there is none, and an error if its data is not a
    /// [`RefusalReason`]. A caller ignores a malformed entry rather than
    /// the response that carries it (decision mimid-1wgh.354).
    ///
    /// # Errors
    ///
    /// A tls_codec error if the data does not decode as exactly one
    /// `IdentifierUri`, or the URI is empty or over
    /// [`MAX_REFUSAL_REASON_LEN`].
    pub fn from_dictionary(
        dictionary: &AppDataDictionary,
    ) -> Option<Result<Self, tls_codec::Error>> {
        let data = dictionary.get(REFUSAL_REASON)?;
        Some(exact(data, |reader| {
            // The entry is within MAX_EXTENSIONS_LEN, so the decode
            // allocates no more than that before the length check.
            let reason = IdentifierUri::tls_deserialize(reader)?;
            Self::new(reason.as_str())
                .map_err(|error| tls_codec::Error::DecodingError(error.to_string()))
        }))
    }
}

/// `required_components`, the `key_material_request_extensions` entry
/// that names the components a KeyPackage's LeafNode must list in its
/// `app_components` (mls-extensions-11 §5) to be served, carrying a
/// [`RequiredComponents`].
///
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.355; mimi-protocol issue
/// 194): a value in the private-use range 0x8000 to 0xFFFF of
/// mls-extensions-11 §7.5, next after [`REFUSAL_REASON`].
pub const REQUIRED_COMPONENTS: u16 = 0xf025;

/// The most component IDs a [`RequiredComponents`] may list (INVENTED,
/// NOT FROM SPEC; decision mimid-1wgh.355). A received entry over it is
/// ignored; a list over it cannot be built.
pub const MAX_REQUIRED_COMPONENTS: usize = 64;

/// The data of a [`REQUIRED_COMPONENTS`] entry: the components every
/// KeyPackage served must support, because the room requires them in its
/// GroupContext `app_components` list (mls-extensions-11 §5; decision
/// mimid-1wgh.355).
///
/// ```text
/// struct { ComponentID components<V>; } RequiredComponents;
/// ```
///
/// The layout of mls-extensions-11 §5 `ComponentsList`. The list is not
/// empty (no requirement is no entry), has at most
/// [`MAX_REQUIRED_COMPONENTS`] IDs, and is strictly ascending, so each
/// set has one encoding. A target provider that finds the entry
/// malformed ignores it and serves the request as protocol-07 would.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RequiredComponents {
    components: Vec<u16>,
}

impl RequiredComponents {
    /// The set of `components`, sorted and without repeats.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRequiredComponents`] if `components` is empty or
    /// holds more than [`MAX_REQUIRED_COMPONENTS`] distinct IDs.
    pub fn new(components: impl IntoIterator<Item = u16>) -> Result<Self, Error> {
        let set: std::collections::BTreeSet<u16> = components.into_iter().collect();
        if set.is_empty() || set.len() > MAX_REQUIRED_COMPONENTS {
            return Err(Error::InvalidRequiredComponents);
        }
        Ok(Self {
            components: set.into_iter().collect(),
        })
    }

    /// The component IDs, in ascending order.
    pub fn components(&self) -> &[u16] {
        &self.components
    }

    /// The `key_material_request_extensions` dictionary carrying this
    /// list alone.
    ///
    /// # Errors
    ///
    /// A tls_codec error if the entry cannot be encoded.
    pub fn to_dictionary(&self) -> Result<AppDataDictionary, tls_codec::Error> {
        AppDataDictionary::new(&[(REQUIRED_COMPONENTS, &self.to_data())])
    }

    /// The entry's data: the vector's length in bytes as an RFC 9420
    /// §2.1.2 varint, then each ID as a big-endian `uint16`.
    fn to_data(&self) -> Vec<u8> {
        let len = 2 * self.components.len();
        // At most 2 * MAX_REQUIRED_COMPONENTS = 128 bytes, so one or two
        // varint bytes, each value below 256.
        let [high, low] = u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes();
        let mut data = if len <= 0x3f {
            vec![low]
        } else {
            vec![0x40 | high, low]
        };
        for id in &self.components {
            data.extend(id.to_be_bytes());
        }
        data
    }

    /// The list in `dictionary`'s [`REQUIRED_COMPONENTS`] entry: `None` if
    /// there is none, and an error if its data is not a
    /// [`RequiredComponents`]. A caller ignores a malformed entry rather
    /// than the request that carries it (decision mimid-1wgh.355).
    ///
    /// # Errors
    ///
    /// A tls_codec error if the data is not exactly one vector of
    /// `uint16` with a minimum-size length, or the list is empty, over
    /// [`MAX_REQUIRED_COMPONENTS`] or not strictly ascending.
    pub fn from_dictionary(
        dictionary: &AppDataDictionary,
    ) -> Option<Result<Self, tls_codec::Error>> {
        let data = dictionary.get(REQUIRED_COMPONENTS)?;
        Some(exact(data, |reader| {
            let (len, _) = read_varint(reader)?;
            if len == 0 || len % 2 != 0 || len / 2 > MAX_REQUIRED_COMPONENTS {
                return Err(tls_codec::Error::DecodingError(format!(
                    "components<V> of {len} bytes is not 1 to \
                     {MAX_REQUIRED_COMPONENTS} uint16"
                )));
            }
            // Within the cap: at most 128 bytes allocated.
            let mut bytes = vec![0u8; len];
            read_exact(reader, &mut bytes)?;
            let components: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
            if components.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(tls_codec::Error::DecodingError(
                    "components are not strictly ascending".to_owned(),
                ));
            }
            Ok(Self { components })
        }))
    }
}

/// `retry_hint`, the `client_key_material_extensions` entry that says
/// how long a requester waits before asking again for a client with no
/// key material left, carrying a [`RetryHint`].
///
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.356; mimi-protocol issue
/// 184, beside draft PR #201, which gives the code but no time): a value
/// in the private-use range 0x8000 to 0xFFFF of mls-extensions-11 §7.5,
/// next after [`REQUIRED_COMPONENTS`].
pub const RETRY_HINT: u16 = 0xf026;

/// The longest wait, in seconds, a [`RetryHint`] may ask for: one day
/// (INVENTED, NOT FROM SPEC; decision mimid-1wgh.356). A received hint
/// over it is ignored, not clamped; one over it cannot be built.
pub const MAX_RETRY_AFTER: u32 = 86_400;

/// The data of a [`RETRY_HINT`] entry on a `keyMaterialExhausted`
/// client: the seconds after the response is sent before the requester
/// asks again for that client (decision mimid-1wgh.356).
///
/// ```text
/// struct { uint32 retry_after; } RetryHint;
/// ```
///
/// Exactly four bytes, 1 to [`MAX_RETRY_AFTER`]. No entry, not zero,
/// means "ask whenever you like", so that meaning has one encoding. A
/// requester that finds the entry malformed ignores it and treats the
/// client as protocol-07 would.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RetryHint {
    retry_after: u32,
}

impl RetryHint {
    /// A hint to wait `retry_after` seconds.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRetryHint`] if `retry_after` is zero or over
    /// [`MAX_RETRY_AFTER`].
    pub fn new(retry_after: u32) -> Result<Self, Error> {
        if retry_after == 0 || retry_after > MAX_RETRY_AFTER {
            return Err(Error::InvalidRetryHint);
        }
        Ok(Self { retry_after })
    }

    /// The seconds to wait, counted from when the response was sent.
    pub fn retry_after(&self) -> u32 {
        self.retry_after
    }

    /// The `client_key_material_extensions` dictionary carrying this hint
    /// alone.
    ///
    /// # Errors
    ///
    /// A tls_codec error if the entry cannot be encoded.
    pub fn to_dictionary(&self) -> Result<AppDataDictionary, tls_codec::Error> {
        AppDataDictionary::new(&[(RETRY_HINT, &self.retry_after.to_be_bytes())])
    }

    /// The hint in `dictionary`'s [`RETRY_HINT`] entry: `None` if there is
    /// none, and an error if its data is not a [`RetryHint`]. A caller
    /// ignores a malformed entry rather than the response that carries it
    /// (decision mimid-1wgh.356).
    ///
    /// # Errors
    ///
    /// A tls_codec error if the data is not exactly one big-endian
    /// `uint32`, or the value is zero or over [`MAX_RETRY_AFTER`].
    pub fn from_dictionary(
        dictionary: &AppDataDictionary,
    ) -> Option<Result<Self, tls_codec::Error>> {
        let data = dictionary.get(RETRY_HINT)?;
        Some(exact(data, |reader| {
            let mut bytes = [0u8; 4];
            read_exact(reader, &mut bytes)?;
            Self::new(u32::from_be_bytes(bytes))
                .map_err(|error| tls_codec::Error::DecodingError(error.to_string()))
        }))
    }
}

/// The encoding a peer speaks for the messages #190 extends and for
/// §5.3's `GroupInfoOption`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum WireProfile {
    /// draft-ietf-mimi-protocol-07 as published: no extension fields,
    /// and a bare `GroupInfo`/`PartialGroupInfo` in `GroupInfoOption`.
    #[default]
    Draft07,
    /// protocol-07 with the #190 extension points of PR #220 and PR
    /// #203's `opaque payload<V>` for both `GroupInfoOption` arms.
    /// INVENTED, NOT FROM SPEC: neither draft change is adopted
    /// (decisions mimid-1wgh.353, mimid-1wgh.389).
    Extensions190,
    /// protocol-07 with Haven DIV-12's length-prefixed `partial`
    /// `GroupInfoOption` and its `full` left bare, with no #190
    /// extension dictionaries (decision mimid-1wgh.389).
    HavenDiv12,
}

impl WireProfile {
    /// Whether this profile carries the #190 extension dictionaries.
    /// Haven's DIV-12 profile does not (decision mimid-1wgh.389).
    #[must_use]
    pub fn has_extension_fields(self) -> bool {
        matches!(self, Self::Extensions190)
    }
}

/// Why a received extensions dictionary was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DroppedExtensions {
    /// Its `component_data` is `len` bytes, over [`MAX_EXTENSIONS_LEN`].
    TooLong {
        /// The length the dictionary claimed.
        len: usize,
    },
    /// It has `entries` entries, over [`MAX_EXTENSION_ENTRIES`].
    TooManyEntries {
        /// How many entries it has.
        entries: usize,
    },
    /// An entry runs past the end of the dictionary or has a malformed
    /// length, or the entries are not strictly sorted by `component_id`
    /// (mls-extensions-11 §4.6).
    Malformed,
}

/// An extensions field as received: the dictionary, every entry kept as
/// sent, or the empty dictionary and why the one sent was dropped.
///
/// Under a profile with no extension field ([`WireProfile::Draft07`],
/// [`WireProfile::HavenDiv12`]) it is always empty, with nothing
/// dropped.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReceivedExtensions {
    dictionary: AppDataDictionary,
    dropped: Option<DroppedExtensions>,
}

impl ReceivedExtensions {
    /// The dictionary received, or the empty one if it was dropped.
    pub fn dictionary(&self) -> &AppDataDictionary {
        &self.dictionary
    }

    /// Why the dictionary sent was dropped, if it was.
    pub fn dropped(&self) -> Option<DroppedExtensions> {
        self.dropped
    }

    /// Whether the field carried nothing: an empty dictionary, and none
    /// dropped.
    pub fn is_empty(&self) -> bool {
        self.dictionary.is_empty() && self.dropped.is_none()
    }

    fn dropped_for(reason: DroppedExtensions) -> Self {
        Self {
            dictionary: AppDataDictionary::default(),
            dropped: Some(reason),
        }
    }
}

impl From<AppDataDictionary> for ReceivedExtensions {
    /// A dictionary received whole.
    fn from(dictionary: AppDataDictionary) -> Self {
        Self {
            dictionary,
            dropped: None,
        }
    }
}

impl WireProfile {
    /// Writes `extensions` where the profile has the field; under
    /// [`WireProfile::Draft07`] and [`WireProfile::HavenDiv12`] writes
    /// nothing and refuses non-empty extensions, which those encodings
    /// cannot carry. Refuses a dictionary over [`MAX_EXTENSIONS_LEN`] or
    /// [`MAX_EXTENSION_ENTRIES`], which a receiver would drop.
    pub(crate) fn write_extensions<W: std::io::Write>(
        self,
        extensions: &AppDataDictionary,
        writer: &mut W,
    ) -> Result<usize, tls_codec::Error> {
        match self {
            Self::Draft07 | Self::HavenDiv12 if extensions.is_empty() => Ok(0),
            Self::Draft07 | Self::HavenDiv12 => Err(tls_codec::Error::EncodingError(
                "this wire profile has no field for extensions".to_owned(),
            )),
            Self::Extensions190 => {
                let entries = extensions.entries().count();
                if entries > MAX_EXTENSION_ENTRIES {
                    return Err(tls_codec::Error::EncodingError(format!(
                        "{entries} extensions, more than {MAX_EXTENSION_ENTRIES}"
                    )));
                }
                let len = content_len(extensions);
                if len > MAX_EXTENSIONS_LEN {
                    return Err(tls_codec::Error::EncodingError(format!(
                        "{len} bytes of extensions, more than {MAX_EXTENSIONS_LEN}"
                    )));
                }
                extensions.tls_serialize(writer)
            }
        }
    }

    /// Reads the extensions where the profile has the field; empty under
    /// a profile with no extension field.
    ///
    /// The dictionary's own length is read here, without allocating more
    /// than [`MAX_EXTENSIONS_LEN`]: a malformed one (a non-minimal
    /// varint, the invalid 0b11 prefix; RFC 9420 §2.1.2) or one running
    /// past the end of `bytes` fails the message, whose framing is then
    /// unknown. Inside that length, anything over the caps or malformed
    /// is dropped (decision mimid-1wgh.353).
    pub(crate) fn read_extensions<R: Read>(
        self,
        bytes: &mut R,
    ) -> Result<ReceivedExtensions, tls_codec::Error> {
        match self {
            Self::Draft07 | Self::HavenDiv12 => Ok(ReceivedExtensions::default()),
            Self::Extensions190 => read_dictionary(bytes),
        }
    }
}

/// The length of the `component_data` vector's content in `dictionary`'s
/// encoding.
fn content_len(dictionary: &AppDataDictionary) -> usize {
    dictionary
        .entries()
        .map(|(_, data)| 2 + varint_len(data.len()) + data.len())
        .sum()
}

/// The size of the RFC 9420 §2.1.2 varint encoding `value`.
fn varint_len(value: usize) -> usize {
    match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        _ => 4,
    }
}

/// Reads one RFC 9420 §2.1.2 varint, refusing the 0b11 prefix and any
/// encoding longer than the minimum. Returns the value and its bytes.
fn read_varint<R: Read>(bytes: &mut R) -> Result<(usize, Vec<u8>), tls_codec::Error> {
    let mut first = [0u8; 1];
    read_exact(bytes, &mut first)?;
    let prefix = first[0] >> 6;
    if prefix == 3 {
        return Err(tls_codec::Error::DecodingError(
            "invalid variable length integer prefix".to_owned(),
        ));
    }
    let len = 1usize << prefix;
    let mut encoded = vec![first[0]];
    encoded.resize(len, 0);
    read_exact(bytes, &mut encoded[1..])?;
    let value = encoded[1..]
        .iter()
        .fold(usize::from(first[0] & 0x3f), |value, &byte| {
            (value << 8) | usize::from(byte)
        });
    if varint_len(value) != len {
        return Err(tls_codec::Error::DecodingError(
            "minimum encoding was not used".to_owned(),
        ));
    }
    Ok((value, encoded))
}

fn read_exact<R: Read>(bytes: &mut R, buf: &mut [u8]) -> Result<(), tls_codec::Error> {
    bytes
        .read_exact(buf)
        .map_err(|_| tls_codec::Error::EndOfStream)
}

/// Reads one #190 extensions dictionary (decision mimid-1wgh.353).
fn read_dictionary<R: Read>(bytes: &mut R) -> Result<ReceivedExtensions, tls_codec::Error> {
    let (len, mut encoded) = read_varint(bytes)?;
    if len > MAX_EXTENSIONS_LEN {
        // Skip it without holding it: a claim of up to 2^30 bytes must not
        // allocate.
        let wanted = u64::try_from(len).map_err(|_| tls_codec::Error::EndOfStream)?;
        let skipped = std::io::copy(&mut bytes.take(wanted), &mut std::io::sink())
            .map_err(|_| tls_codec::Error::EndOfStream)?;
        if skipped != wanted {
            return Err(tls_codec::Error::EndOfStream);
        }
        return Ok(ReceivedExtensions::dropped_for(
            DroppedExtensions::TooLong { len },
        ));
    }
    let start = encoded.len();
    encoded.resize(start + len, 0);
    read_exact(bytes, &mut encoded[start..])?;

    // Walk the entries before the parser sees them, so that no entry's
    // claimed length (which the parser would allocate) exceeds what is
    // there, and count them.
    let mut rest = &encoded[start..];
    let mut entries = 0usize;
    while !rest.is_empty() {
        let Some(after_id) = rest.get(2..) else {
            return Ok(ReceivedExtensions::dropped_for(
                DroppedExtensions::Malformed,
            ));
        };
        rest = after_id;
        let Ok((data_len, _)) = read_varint(&mut rest) else {
            return Ok(ReceivedExtensions::dropped_for(
                DroppedExtensions::Malformed,
            ));
        };
        let Some(after_data) = rest.get(data_len..) else {
            return Ok(ReceivedExtensions::dropped_for(
                DroppedExtensions::Malformed,
            ));
        };
        rest = after_data;
        entries += 1;
    }
    if entries > MAX_EXTENSION_ENTRIES {
        return Ok(ReceivedExtensions::dropped_for(
            DroppedExtensions::TooManyEntries { entries },
        ));
    }
    // Order and uniqueness (mls-extensions-11 §4.6), and canonical form.
    match AppDataDictionary::tls_deserialize_exact(&encoded) {
        Ok(dictionary) => Ok(dictionary.into()),
        Err(_) => Ok(ReceivedExtensions::dropped_for(
            DroppedExtensions::Malformed,
        )),
    }
}

/// Decodes all of `bytes` with `read`, refusing trailing bytes.
pub(crate) fn exact<T>(
    bytes: &[u8],
    read: impl FnOnce(&mut &[u8]) -> Result<T, tls_codec::Error>,
) -> Result<T, tls_codec::Error> {
    let mut reader = bytes;
    let value = read(&mut reader)?;
    if reader.is_empty() {
        Ok(value)
    } else {
        Err(tls_codec::Error::TrailingData)
    }
}
