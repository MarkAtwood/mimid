//! AV metadata for audio, video and image parts
//! (draft-mahy-mimi-av-metadata-02 §3), extension key 6.
//!
//! The draft's CDDL names the extension with the text key
//! `"av_metadata"`, while its §6.1 registration asks for integer key 6
//! and content-10 §8.2.1 reserves text keys for private use. mimid uses
//! integer key 6 (wg bead mimid-1wgh.44.47). The value stays in
//! [`Extensions::other`](crate::Extensions::other) like every other
//! extension, so generic messages
//! round-trip it without knowing this module; [`MimiContent::av_metadata`]
//! decodes and validates it on demand.
//!
//! A metadata entry names a body part by its depth-first `part_index`
//! (content-10 §4.4). The part must be a SinglePart or ExternalPart. A
//! preview must be an image SinglePart or ExternalPart with disposition
//! `preview`, or a `chooseOne` MultiPart whose direct children are all
//! such parts (draft-mahy-mimi-av-metadata-02 §3).
//!
//! Decoding uses the same strict reader as the rest of the crate: no
//! indefinite lengths, no duplicate or misordered map keys, shortest-form
//! integers, valid UTF-8, and the extension depth limit. Unknown entry
//! keys and unknown media type values are kept and re-encoded exactly.
//!
//! # Limitations
//!
//! - At most [`MAX_AV_ENTRIES`] entries are encoded or decoded, because a
//!   body has at most [`MAX_PARTS`] parts; decoding also bounds the count
//!   by the input length.
//! - The hints are the sender's claims. They are not checked against the
//!   media and must not be used to allocate or fetch it.
//! - The draft leaves the effect of `rotation` on width and height
//!   unclear (wg bead mimid-1wgh.44.47); this module keeps the values as
//!   received and defines no relationship between them.

use core::cmp::Ordering;

use crate::content::{Disposition, MimiContent, NestedPart, Part, PartSemantics};
use crate::decode::{
    self, DecodeError, MAJOR_ARRAY, MAJOR_BYTES, MAJOR_MAP, MAJOR_NEGATIVE, MAJOR_TEXT,
    MAJOR_UNSIGNED, NestedKey, Reader, read_nested_key,
};
use crate::encode::{MAX_PARTS, MIN_MULTIPART_PARTS};
use crate::extension::{ExtensionKey, RawValue, encode_head};

/// The MIMI Content Extension key of AV metadata
/// (draft-mahy-mimi-av-metadata-02 §6.1, suggested value 6).
pub const AV_METADATA_KEY: u64 = 6;

/// The most AV metadata entries decoded from one message. INVENTED, NOT
/// FROM SPEC: a body has at most [`MAX_PARTS`] parts (content-10 §9.1),
/// so an entry past that can only repeat a part.
pub const MAX_AV_ENTRIES: usize = MAX_PARTS;

/// The AV metadata extension value: an array of metadata entries
/// (`av_metadata_array`, draft-mahy-mimi-av-metadata-02 §3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AvMetadata {
    /// The entries, in the order the sender wrote them.
    pub entries: Vec<AvMetadataEntry>,
}

/// One AV metadata entry (`metadata_entry`,
/// draft-mahy-mimi-av-metadata-02 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvMetadataEntry {
    /// The depth-first index of the part this entry describes
    /// (`part_index`, content-10 §4.4).
    pub part_index: u16,
    /// The media type, or an extension value kept as received (`type`).
    pub media_type: AvMediaType,
    /// The width of the image or video in pixels (`width`).
    pub width: Option<u64>,
    /// The height of the image or video in pixels (`height`).
    pub height: Option<u64>,
    /// The duration of the audio or video in milliseconds (`duration`).
    pub duration: Option<u64>,
    /// The part holding this video's image preview (`preview_index`).
    pub preview_index: Option<u16>,
    /// Text to render in place of the media (`accessibility_text`).
    pub accessibility_text: Option<String>,
    /// Clockwise rotation needed to view the image or video
    /// (`rotation`).
    pub rotation: Option<Rotation>,
    /// Every other entry key, with its value as received. Keys 1 to 8
    /// belong to the fields above and are rejected here by the encoder.
    pub other: std::collections::BTreeMap<AvMetadataKey, RawValue>,
}

/// The `type` enumeration of an AV metadata entry
/// (draft-mahy-mimi-av-metadata-02 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AvMediaType {
    /// `audio` (1).
    Audio,
    /// `image` (2).
    Image,
    /// `video` (3).
    Video,
    /// An extension value. The draft defines the socket but does not
    /// anticipate its use; the value is kept as received.
    Other(u64),
}

impl AvMediaType {
    /// The integer value on the wire.
    #[must_use]
    pub fn as_u64(self) -> u64 {
        match self {
            Self::Audio => 1,
            Self::Image => 2,
            Self::Video => 3,
            Self::Other(value) => value,
        }
    }

    /// Reads the `type` value, keeping anything outside the three named
    /// values as [`AvMediaType::Other`].
    #[must_use]
    pub fn from_u64(value: u64) -> Self {
        match value {
            1 => Self::Audio,
            2 => Self::Image,
            3 => Self::Video,
            other => Self::Other(other),
        }
    }
}

/// The `rotation` value of an AV metadata entry
/// (draft-mahy-mimi-av-metadata-02 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rotation {
    /// No rotation.
    Deg0,
    /// 90 degrees clockwise.
    Deg90,
    /// 180 degrees clockwise.
    Deg180,
    /// 270 degrees clockwise.
    Deg270,
}

impl Rotation {
    /// The clockwise degrees on the wire.
    #[must_use]
    pub fn degrees(self) -> u64 {
        match self {
            Self::Deg0 => 0,
            Self::Deg90 => 90,
            Self::Deg180 => 180,
            Self::Deg270 => 270,
        }
    }

    /// The rotation for `degrees`, or `None` for any value but 0, 90,
    /// 180 or 270.
    #[must_use]
    pub fn from_degrees(degrees: u64) -> Option<Self> {
        match degrees {
            0 => Some(Self::Deg0),
            90 => Some(Self::Deg90),
            180 => Some(Self::Deg180),
            270 => Some(Self::Deg270),
            _ => None,
        }
    }
}

/// A key of an AV metadata entry other than the defined fields 1 to 8.
///
/// Nested extension map keys may be integers, text or byte strings
/// (content-10 §6.2). Ordering is the RFC 8949 §4.2.1 order of the
/// encoded keys, the order the encoder writes them in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AvMetadataKey {
    /// A non-negative integer key (major type 0).
    Uint(u64),
    /// A negative integer key (major type 1), as the CBOR argument `n`
    /// (the key's value is `-1 - n`).
    Nint(u64),
    /// A text key (major type 3).
    Text(String),
    /// A byte-string key (major type 2).
    Bytes(Vec<u8>),
}

impl AvMetadataKey {
    /// The key's deterministic CBOR encoding.
    fn encoded(&self) -> Vec<u8> {
        match self {
            Self::Uint(value) => encode_head(MAJOR_UNSIGNED, *value),
            Self::Nint(n) => encode_head(MAJOR_NEGATIVE, *n),
            Self::Text(text) => {
                let mut encoded = encode_head(MAJOR_TEXT, text.len() as u64);
                encoded.extend_from_slice(text.as_bytes());
                encoded
            }
            Self::Bytes(bytes) => {
                let mut encoded = encode_head(MAJOR_BYTES, bytes.len() as u64);
                encoded.extend_from_slice(bytes);
                encoded
            }
        }
    }

    fn from_nested(key: NestedKey<'_>) -> Self {
        match key {
            NestedKey::Uint(value) => Self::Uint(value),
            NestedKey::Nint(n) => Self::Nint(n),
            NestedKey::Text(text) => Self::Text(text.to_owned()),
            NestedKey::Bytes(bytes) => Self::Bytes(bytes.to_vec()),
        }
    }
}

impl Ord for AvMetadataKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.encoded().cmp(&other.encoded())
    }
}

impl PartialOrd for AvMetadataKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Why AV metadata could not be decoded, validated or encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AvMetadataError {
    /// The value is not one strict deterministic CBOR item of the shape
    /// the draft's CDDL requires.
    #[error("invalid AV metadata CBOR: {0}")]
    Cbor(#[from] DecodeError),
    /// Bytes follow the AV metadata value.
    #[error("{count} bytes follow the AV metadata value")]
    TrailingBytes {
        /// Number of bytes after the value.
        count: usize,
    },
    /// The value holds more entries than the body can name.
    #[error("AV metadata has {count} entries; at most {max} are allowed")]
    TooManyEntries {
        /// Number of entries declared.
        count: u64,
        /// The limit applied.
        max: usize,
    },
    /// An entry lacks a required field (`part_index` or `type`).
    #[error("AV metadata entry {entry} has no {field}")]
    MissingField {
        /// The entry's position, from 0.
        entry: usize,
        /// The CDDL field name.
        field: &'static str,
    },
    /// An entry repeats a field.
    #[error("AV metadata entry {entry} repeats {field}")]
    DuplicateField {
        /// The entry's position, from 0.
        entry: usize,
        /// The CDDL field name.
        field: &'static str,
    },
    /// `rotation` is not 0, 90, 180 or 270.
    #[error("AV metadata entry {entry} has rotation {value}, not 0, 90, 180 or 270")]
    InvalidRotation {
        /// The entry's position, from 0.
        entry: usize,
        /// The value found.
        value: u64,
    },
    /// `part_index` names no part, or names a NullPart or MultiPart.
    #[error(
        "AV metadata entry {entry} has part_index {part_index}, which does not name a SinglePart or ExternalPart"
    )]
    InvalidPartIndex {
        /// The entry's position, from 0.
        entry: usize,
        /// The index found.
        part_index: u16,
    },
    /// `preview_index` names no part, a part of the wrong kind, or a
    /// MultiPart that is not a `chooseOne` of image previews.
    #[error(
        "AV metadata entry {entry} has preview_index {preview_index}, which does not name a SinglePart, ExternalPart or chooseOne of image previews"
    )]
    InvalidPreviewIndex {
        /// The entry's position, from 0.
        entry: usize,
        /// The index found.
        preview_index: u16,
    },
    /// An unknown entry key repeats a defined field key.
    #[error("AV metadata entry {entry} uses defined key {key} as an unknown key")]
    DefinedKeyInOther {
        /// The entry's position, from 0.
        entry: usize,
        /// The key, 1 to 8.
        key: u64,
    },
}

impl AvMetadata {
    /// Decodes the AV metadata value `value`.
    ///
    /// `value` is the bytes of extension key 6. They are checked again
    /// here, so this is safe for a value that did not come through
    /// [`MimiContent::decode`].
    ///
    /// # Errors
    ///
    /// Returns an [`AvMetadataError`] if the value is not an array of
    /// entries with the required fields, if an entry's fields have the
    /// wrong type or range, if `rotation` is not a quarter turn, if the
    /// array has more than [`MAX_AV_ENTRIES`] entries, or if bytes follow
    /// the value. It does not check part indices: call
    /// [`AvMetadata::validate`] for that.
    pub fn decode(value: &RawValue) -> Result<Self, AvMetadataError> {
        decode::validate_raw_value(value.as_bytes())?;
        let mut r = Reader {
            input: value.as_bytes(),
            pos: 0,
        };
        let count = r.array("avMetadata")?;
        // A body names at most MAX_PARTS parts, and the input itself
        // bounds any array. The first entry needs at least a map head,
        // so an array longer than the input cannot be read.
        let max = MAX_AV_ENTRIES.min(value.as_bytes().len());
        if count > max as u64 {
            return Err(AvMetadataError::TooManyEntries { count, max });
        }
        let mut entries = Vec::with_capacity(count as usize);
        for entry in 0..count as usize {
            entries.push(read_entry(&mut r, entry)?);
        }
        let trailing = r.input.len() - r.pos;
        if trailing != 0 {
            return Err(AvMetadataError::TrailingBytes { count: trailing });
        }
        Ok(Self { entries })
    }

    /// Encodes the value in deterministic CBOR (content-10 §6.1).
    ///
    /// Map keys are written in RFC 8949 §4.2.1 order, and unknown entry
    /// keys and values keep their exact bytes.
    ///
    /// # Errors
    ///
    /// Returns an [`AvMetadataError`] if there are more than
    /// [`MAX_AV_ENTRIES`] entries, if an unknown key is one of the
    /// defined field keys, or if the result is not a valid extension
    /// value (which valid entries make impossible).
    pub fn encode(&self) -> Result<RawValue, AvMetadataError> {
        if self.entries.len() > MAX_AV_ENTRIES {
            return Err(AvMetadataError::TooManyEntries {
                count: self.entries.len() as u64,
                max: MAX_AV_ENTRIES,
            });
        }
        let mut out = encode_head(MAJOR_ARRAY, self.entries.len() as u64);
        for (entry_index, entry) in self.entries.iter().enumerate() {
            let mut fields: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            fields.push(uint_field(1, u64::from(entry.part_index)));
            fields.push(uint_field(2, entry.media_type.as_u64()));
            if let Some(width) = entry.width {
                fields.push(uint_field(3, width));
            }
            if let Some(height) = entry.height {
                fields.push(uint_field(4, height));
            }
            if let Some(duration) = entry.duration {
                fields.push(uint_field(5, duration));
            }
            if let Some(preview_index) = entry.preview_index {
                fields.push(uint_field(6, u64::from(preview_index)));
            }
            if let Some(text) = &entry.accessibility_text {
                let mut value = encode_head(MAJOR_TEXT, text.len() as u64);
                value.extend_from_slice(text.as_bytes());
                fields.push((encode_head(MAJOR_UNSIGNED, 7), value));
            }
            if let Some(rotation) = entry.rotation {
                fields.push(uint_field(8, rotation.degrees()));
            }
            for (key, value) in &entry.other {
                if let AvMetadataKey::Uint(key @ 1..=8) = key {
                    return Err(AvMetadataError::DefinedKeyInOther {
                        entry: entry_index,
                        key: *key,
                    });
                }
                fields.push((key.encoded(), value.as_bytes().to_vec()));
            }
            fields.sort_by(|a, b| a.0.cmp(&b.0));
            out.extend_from_slice(&encode_head(MAJOR_MAP, fields.len() as u64));
            for (key, value) in fields {
                out.extend_from_slice(&key);
                out.extend_from_slice(&value);
            }
        }
        Ok(RawValue::new(&out)?)
    }

    /// Checks every entry's `part_index` and `preview_index` against
    /// `body` (draft-mahy-mimi-av-metadata-02 §3).
    ///
    /// # Errors
    ///
    /// Returns an [`AvMetadataError`] when `part_index` names no part or
    /// names a NullPart or MultiPart, or when `preview_index` names no
    /// part, a part of the wrong kind, or one that is not an image
    /// SinglePart or ExternalPart with disposition `preview`, or a
    /// MultiPart that is not a `chooseOne` whose direct children are all
    /// such parts.
    pub fn validate(&self, body: &NestedPart) -> Result<(), AvMetadataError> {
        for (entry_index, entry) in self.entries.iter().enumerate() {
            let part =
                part_at_index(body, entry.part_index).ok_or(AvMetadataError::InvalidPartIndex {
                    entry: entry_index,
                    part_index: entry.part_index,
                })?;
            if !matches!(part.part, Part::Single { .. } | Part::External(_)) {
                return Err(AvMetadataError::InvalidPartIndex {
                    entry: entry_index,
                    part_index: entry.part_index,
                });
            }
            let Some(preview_index) = entry.preview_index else {
                continue;
            };
            let preview =
                part_at_index(body, preview_index).ok_or(AvMetadataError::InvalidPreviewIndex {
                    entry: entry_index,
                    preview_index,
                })?;
            let valid = match &preview.part {
                Part::Single { .. } | Part::External(_) => is_preview_image(preview),
                Part::Multi {
                    part_semantics: PartSemantics::ChooseOne,
                    parts,
                } => parts.len() >= MIN_MULTIPART_PARTS && parts.iter().all(is_preview_image),
                _ => false,
            };
            if !valid {
                return Err(AvMetadataError::InvalidPreviewIndex {
                    entry: entry_index,
                    preview_index,
                });
            }
        }
        Ok(())
    }
}

impl MimiContent {
    /// The AV metadata of extension key 6, decoded and checked against
    /// this message's body.
    ///
    /// Returns `Ok(None)` when the message carries no AV metadata. The
    /// key stays in [`Extensions::other`](crate::Extensions::other), so
    /// generic decoding and re-encoding are unchanged.
    ///
    /// # Errors
    ///
    /// Returns an [`AvMetadataError`] if the value is malformed or an
    /// index does not name a part the draft allows. Callers that treat
    /// the hints as optional should ignore the error: the message itself
    /// remains valid.
    pub fn av_metadata(&self) -> Result<Option<AvMetadata>, AvMetadataError> {
        let Some(value) = self
            .mimi_extensions
            .other
            .get(&ExtensionKey::Uint(AV_METADATA_KEY))
        else {
            return Ok(None);
        };
        let metadata = AvMetadata::decode(value)?;
        metadata.validate(&self.nested_part)?;
        Ok(Some(metadata))
    }
}

/// A defined unsigned integer field and its value.
fn uint_field(key: u64, value: u64) -> (Vec<u8>, Vec<u8>) {
    (
        encode_head(MAJOR_UNSIGNED, key),
        encode_head(MAJOR_UNSIGNED, value),
    )
}

/// Reads one `metadata_entry` map at the reader's position.
fn read_entry(r: &mut Reader<'_>, entry: usize) -> Result<AvMetadataEntry, AvMetadataError> {
    let fields = r.map("avMetadataEntry")?;
    // Every field is a key and a value, at least one octet each, so a
    // declared count the remaining input cannot hold fails now instead
    // of running a long empty loop. The input itself bounds the loop.
    let remaining = (r.input.len() - r.pos) as u64;
    if fields > remaining / 2 {
        return Err(DecodeError::Truncated.into());
    }
    let (mut part_index, mut media_type) = (None, None);
    let (mut width, mut height, mut duration) = (None, None, None);
    let (mut preview_index, mut accessibility_text, mut rotation) = (None, None, None);
    let mut other = std::collections::BTreeMap::new();
    for _ in 0..fields {
        let key = read_nested_key(r)?;
        match key {
            NestedKey::Uint(1) => set_once(
                &mut part_index,
                r.sized_uint("part_index")?,
                entry,
                "part_index",
            )?,
            NestedKey::Uint(2) => set_once(
                &mut media_type,
                AvMediaType::from_u64(r.uint("type")?),
                entry,
                "type",
            )?,
            NestedKey::Uint(3) => {
                set_once(&mut width, r.uint("width")?, entry, "width")?;
            }
            NestedKey::Uint(4) => {
                set_once(&mut height, r.uint("height")?, entry, "height")?;
            }
            NestedKey::Uint(5) => {
                set_once(&mut duration, r.uint("duration")?, entry, "duration")?;
            }
            NestedKey::Uint(6) => set_once(
                &mut preview_index,
                r.sized_uint("preview_index")?,
                entry,
                "preview_index",
            )?,
            NestedKey::Uint(7) => set_once(
                &mut accessibility_text,
                r.text("accessibility_text")?.to_owned(),
                entry,
                "accessibility_text",
            )?,
            NestedKey::Uint(8) => {
                let value = r.uint("rotation")?;
                let rotation_value = Rotation::from_degrees(value)
                    .ok_or(AvMetadataError::InvalidRotation { entry, value })?;
                set_once(&mut rotation, rotation_value, entry, "rotation")?;
            }
            key => {
                let key = AvMetadataKey::from_nested(key);
                let start = r.pos;
                decode::validate_item(r, 4)?;
                let value = RawValue::from_validated(
                    r.input.get(start..r.pos).ok_or(DecodeError::Truncated)?,
                );
                if other.insert(key, value).is_some() {
                    return Err(AvMetadataError::DuplicateField {
                        entry,
                        field: "unknown key",
                    });
                }
            }
        }
    }
    Ok(AvMetadataEntry {
        part_index: part_index.ok_or(AvMetadataError::MissingField {
            entry,
            field: "part_index",
        })?,
        media_type: media_type.ok_or(AvMetadataError::MissingField {
            entry,
            field: "type",
        })?,
        width,
        height,
        duration,
        preview_index,
        accessibility_text,
        rotation,
        other,
    })
}

/// Stores `value` in `slot`, rejecting a repeated field.
fn set_once<T>(
    slot: &mut Option<T>,
    value: T,
    entry: usize,
    field: &'static str,
) -> Result<(), AvMetadataError> {
    if slot.is_some() {
        return Err(AvMetadataError::DuplicateField { entry, field });
    }
    *slot = Some(value);
    Ok(())
}

/// The part with depth-first index `target` (the root is 0), if any.
fn part_at_index(root: &NestedPart, target: u16) -> Option<&NestedPart> {
    fn walk<'a>(part: &'a NestedPart, next: &mut u32, target: u32) -> Option<&'a NestedPart> {
        let index = *next;
        *next += 1;
        if index == target {
            return Some(part);
        }
        if let Part::Multi { parts, .. } = &part.part {
            for child in parts {
                if let Some(found) = walk(child, next, target) {
                    return Some(found);
                }
            }
        }
        None
    }
    walk(root, &mut 0, u32::from(target))
}

/// Whether `part` is an image SinglePart or ExternalPart with
/// disposition `preview` (draft-mahy-mimi-av-metadata-02 §3).
fn is_preview_image(part: &NestedPart) -> bool {
    if part.disposition != Disposition::PREVIEW {
        return false;
    }
    let content_type = match &part.part {
        Part::Single { content_type, .. } => content_type,
        Part::External(external) => &external.content_type,
        _ => return false,
    };
    content_type.split(';').next().is_some_and(|essence| {
        essence
            .trim()
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("image/"))
    })
}
