//! The `mimi-fanout-sequence` header's value, read as RFC 9651 defines
//! it (draft-atwood-mimi-catchup "Where it travels"; decision
//! mimid-1wgh.37.104.16).
//!
//! The field is an Item Structured Header Field whose value is an
//! Integer from 1 to [`MAX_SEQUENCE`]. Parameters are its point of
//! extension (a later hash-chain entry is expected to ride as one), so
//! a receiver ignores every parameter it does not understand, and this
//! one understands none. Everything else fails: RFC 9651 §1.1 makes
//! strictness the point, and §4.2 says a parser must behave as its
//! algorithms do. [`parse`] follows RFC 9651 §4.2, §4.2.3 and
//! §4.2.3.1 to §4.2.10 step by step, so that a parameter it skips is
//! still checked to be well formed: a malformed one fails the whole
//! field, exactly as it would for a parser that knew the parameter.
//!
//! The writer is `u64::to_string` in [`crate::peer`]: a bare Integer,
//! the same bytes the header carried before it was a Structured Field.
//!
//! # Limitations
//!
//! - RFC 9651 §4.2 lets a receiver whose field fails to parse either
//!   ignore the field or treat the message as malformed, and the draft
//!   does not choose (decision bead mimid-1wgh.37.104.19, Mark's to
//!   answer). The caller in [`crate::http`] ignores it, which is what an
//!   unreadable value meant before.
//! - A field value longer than [`MAX_FIELD_VALUE_LEN`] fails without
//!   being read, as does any parameter past the minimums RFC 9651 §3
//!   requires a parser to support ([`MAX_PARAMETERS`], [`MAX_KEY_LEN`],
//!   [`MAX_STRING_LEN`], [`MAX_TOKEN_LEN`], [`MAX_BYTE_SEQUENCE_LEN`]).
//! - Leading zeros are accepted (`007` is 7) because RFC 9651 §4.2.4
//!   accepts them; only the bare form round-trips byte for byte.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

/// The highest sequence the field can carry: the largest RFC 9651
/// Integer (§3.3.1, fifteen digits), which draft-atwood-mimi-catchup
/// takes as the field's upper bound.
pub const MAX_SEQUENCE: u64 = 999_999_999_999_999;

/// The longest field value read, in octets, before any parsing. Enough
/// for one Byte Sequence parameter of [`MAX_BYTE_SEQUENCE_LEN`] octets
/// (21,848 base64 characters) with room left; mimid's own choice.
pub const MAX_FIELD_VALUE_LEN: usize = 32 * 1024;

/// The most parameters read on the Item: RFC 9651 §3.1.2's minimum.
pub const MAX_PARAMETERS: usize = 256;

/// The longest parameter key: RFC 9651 §3.1.2's minimum.
pub const MAX_KEY_LEN: usize = 64;

/// The longest String parameter value, in characters after decoding:
/// RFC 9651 §3.3.3's minimum. mimid applies it to a Display String's
/// decoded octets too, for which RFC 9651 sets no minimum.
pub const MAX_STRING_LEN: usize = 1024;

/// The longest Token parameter value: RFC 9651 §3.3.4's minimum.
pub const MAX_TOKEN_LEN: usize = 512;

/// The longest Byte Sequence parameter value, in octets after decoding:
/// RFC 9651 §3.3.5's minimum.
pub const MAX_BYTE_SEQUENCE_LEN: usize = 16384;

/// Why a `mimi-fanout-sequence` value was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// RFC 9651 §4.2 failed: the value is not a Structured Field Item,
    /// or one of its parameters is malformed. The `&str` names the
    /// step that failed.
    #[error("not an RFC 9651 Item: {0}")]
    Syntax(&'static str),
    /// The value, or one of its parameters, is past a limit of this
    /// module.
    #[error("past a parsing limit: {0}")]
    TooLarge(&'static str),
    /// The Item parsed, but its bare item is not an Integer.
    #[error("the Item is not an Integer")]
    NotInteger,
    /// The Integer is outside 1 to [`MAX_SEQUENCE`].
    #[error("the Integer is outside 1..={MAX_SEQUENCE}")]
    OutOfRange,
}

/// Reads the field from its field lines, in the order received: RFC
/// 9651 §4.2 combines them into one value, separated by `", "`, before
/// parsing. Returns `Ok(None)` when there are none.
///
/// # Errors
///
/// As [`parse`]. Two or more lines always fail, because the comma that
/// joins them cannot follow an Item.
pub fn parse_lines<'a>(
    lines: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Option<u64>, ParseError> {
    let mut combined: Option<Vec<u8>> = None;
    for line in lines {
        match &mut combined {
            None => combined = Some(line.to_vec()),
            Some(value) => {
                value.extend_from_slice(b", ");
                value.extend_from_slice(line);
            }
        }
        if combined
            .as_ref()
            .is_some_and(|v| v.len() > MAX_FIELD_VALUE_LEN)
        {
            return Err(ParseError::TooLarge("field value"));
        }
    }
    combined.map(|value| parse(&value)).transpose()
}

/// Reads one `mimi-fanout-sequence` field value (RFC 9651 §4.2 with
/// field_type "item"), returning the sequence.
///
/// # Errors
///
/// [`ParseError::Syntax`] when RFC 9651 parsing fails,
/// [`ParseError::TooLarge`] past a limit of this module,
/// [`ParseError::NotInteger`] when the Item is another type, and
/// [`ParseError::OutOfRange`] when the Integer is not a sequence.
pub fn parse(field_value: &[u8]) -> Result<u64, ParseError> {
    if field_value.len() > MAX_FIELD_VALUE_LEN {
        return Err(ParseError::TooLarge("field value"));
    }
    // §4.2 step 1: the value must be ASCII.
    if !field_value.is_ascii() {
        return Err(ParseError::Syntax("not ASCII"));
    }
    let mut input = Input(field_value);
    // §4.2 step 2.
    input.skip_sp();
    // §4.2 step 5 and §4.2.3: a bare item, then its parameters.
    let bare = input.bare_item()?;
    input.parameters()?;
    // §4.2 steps 6 and 7.
    input.skip_sp();
    if !input.0.is_empty() {
        return Err(ParseError::Syntax("characters after the Item"));
    }
    // Field-specific constraints (RFC 9651 §2.2).
    let BareItem::Integer(value) = bare else {
        return Err(ParseError::NotInteger);
    };
    u64::try_from(value)
        .ok()
        .filter(|sequence| (1..=MAX_SEQUENCE).contains(sequence))
        .ok_or(ParseError::OutOfRange)
}

/// The bare item types RFC 9651 §3.3 defines, kept only as far as the
/// field needs them: the Integer's value, and that anything else was
/// something else.
enum BareItem {
    Integer(i64),
    Other,
}

/// The unparsed remainder of the field value, consumed from the front
/// as RFC 9651 §4.2's `input_string` is.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn first(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn advance(&mut self, n: usize) {
        self.0 = &self.0[n.min(self.0.len())..];
    }

    fn skip_sp(&mut self) {
        let n = self.0.iter().take_while(|&&c| c == b' ').count();
        self.advance(n);
    }

    /// §4.2.3.1.
    fn bare_item(&mut self) -> Result<BareItem, ParseError> {
        match self.first() {
            Some(b'-' | b'0'..=b'9') => self.integer_or_decimal(),
            Some(b'"') => self.string().map(|()| BareItem::Other),
            Some(c) if c.is_ascii_alphabetic() || c == b'*' => {
                self.token().map(|()| BareItem::Other)
            }
            Some(b':') => self.byte_sequence().map(|()| BareItem::Other),
            Some(b'?') => self.boolean().map(|()| BareItem::Other),
            Some(b'@') => self.date().map(|()| BareItem::Other),
            Some(b'%') => self.display_string().map(|()| BareItem::Other),
            _ => Err(ParseError::Syntax("unrecognized item type")),
        }
    }

    /// §4.2.3.2. Every key and value is checked and then dropped: no
    /// parameter is defined yet (decision mimid-1wgh.37.104.16).
    fn parameters(&mut self) -> Result<(), ParseError> {
        let mut count = 0usize;
        while self.first() == Some(b';') {
            self.advance(1);
            self.skip_sp();
            self.key()?;
            if self.first() == Some(b'=') {
                self.advance(1);
                self.bare_item()?;
            }
            // A repeated key overwrites (step 7) and is not a new
            // parameter, but counting it is the stricter bound.
            count += 1;
            if count > MAX_PARAMETERS {
                return Err(ParseError::TooLarge("parameters"));
            }
        }
        Ok(())
    }

    /// §4.2.3.3.
    fn key(&mut self) -> Result<(), ParseError> {
        match self.first() {
            Some(c) if c.is_ascii_lowercase() || c == b'*' => {}
            _ => return Err(ParseError::Syntax("key does not start with lcalpha or *")),
        }
        let n = self
            .0
            .iter()
            .take_while(|&&c| {
                c.is_ascii_lowercase()
                    || c.is_ascii_digit()
                    || matches!(c, b'_' | b'-' | b'.' | b'*')
            })
            .count();
        if n > MAX_KEY_LEN {
            return Err(ParseError::TooLarge("key"));
        }
        self.advance(n);
        Ok(())
    }

    /// §4.2.4.
    fn integer_or_decimal(&mut self) -> Result<BareItem, ParseError> {
        let mut sign = 1i64;
        if self.first() == Some(b'-') {
            self.advance(1);
            sign = -1;
        }
        match self.first() {
            None => return Err(ParseError::Syntax("empty integer")),
            Some(c) if !c.is_ascii_digit() => {
                return Err(ParseError::Syntax("number does not start with a digit"));
            }
            Some(_) => {}
        }
        let mut digits = 0usize;
        let mut decimal = false;
        let mut fraction = 0usize;
        let mut value = 0i64;
        while let Some(c) = self.first() {
            if c.is_ascii_digit() {
                if decimal {
                    fraction += 1;
                } else {
                    // At most 15 digits (checked below), so no overflow.
                    value = value * 10 + i64::from(c - b'0');
                }
            } else if c == b'.' && !decimal {
                if digits > 12 {
                    return Err(ParseError::Syntax("more than 12 digits before '.'"));
                }
                decimal = true;
            } else {
                break;
            }
            self.advance(1);
            digits += 1;
            if !decimal && digits > 15 {
                return Err(ParseError::Syntax("integer longer than 15 digits"));
            }
            if decimal && digits > 16 {
                return Err(ParseError::Syntax("decimal longer than 16 characters"));
            }
        }
        if !decimal {
            return Ok(BareItem::Integer(sign * value));
        }
        if fraction == 0 {
            return Err(ParseError::Syntax("decimal ends in '.'"));
        }
        if fraction > 3 {
            return Err(ParseError::Syntax("more than 3 digits after '.'"));
        }
        Ok(BareItem::Other)
    }

    /// §4.2.5.
    fn string(&mut self) -> Result<(), ParseError> {
        self.advance(1);
        let mut len = 0usize;
        while let Some(c) = self.first() {
            self.advance(1);
            match c {
                b'\\' => match self.first() {
                    None => return Err(ParseError::Syntax("string ends in '\\'")),
                    Some(b'"' | b'\\') => self.advance(1),
                    Some(_) => return Err(ParseError::Syntax("bad escape in string")),
                },
                b'"' => return Ok(()),
                0x00..=0x1f | 0x7f..=0xff => {
                    return Err(ParseError::Syntax("control character in string"));
                }
                _ => {}
            }
            len += 1;
            if len > MAX_STRING_LEN {
                return Err(ParseError::TooLarge("string"));
            }
        }
        Err(ParseError::Syntax("unterminated string"))
    }

    /// §4.2.6.
    fn token(&mut self) -> Result<(), ParseError> {
        let n = self
            .0
            .iter()
            .take_while(|&&c| is_tchar(c) || c == b':' || c == b'/')
            .count();
        if n > MAX_TOKEN_LEN {
            return Err(ParseError::TooLarge("token"));
        }
        self.advance(n);
        Ok(())
    }

    /// §4.2.7. Padding is optional and non-zero pad bits are accepted,
    /// as its two SHOULD NOTs ask.
    fn byte_sequence(&mut self) -> Result<(), ParseError> {
        const ENGINE: GeneralPurpose = GeneralPurpose::new(
            &alphabet::STANDARD,
            GeneralPurposeConfig::new()
                .with_decode_padding_mode(DecodePaddingMode::Indifferent)
                .with_decode_allow_trailing_bits(true),
        );
        self.advance(1);
        let Some(end) = self.0.iter().position(|&c| c == b':') else {
            return Err(ParseError::Syntax("unterminated byte sequence"));
        };
        let content = &self.0[..end];
        self.advance(end + 1);
        if !content
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
        {
            return Err(ParseError::Syntax("byte sequence outside base64"));
        }
        let decoded = ENGINE
            .decode(content)
            .map_err(|_| ParseError::Syntax("byte sequence is not base64"))?;
        if decoded.len() > MAX_BYTE_SEQUENCE_LEN {
            return Err(ParseError::TooLarge("byte sequence"));
        }
        Ok(())
    }

    /// §4.2.8.
    fn boolean(&mut self) -> Result<(), ParseError> {
        self.advance(1);
        match self.first() {
            Some(b'0' | b'1') => {
                self.advance(1);
                Ok(())
            }
            _ => Err(ParseError::Syntax("boolean is not ?0 or ?1")),
        }
    }

    /// §4.2.9.
    fn date(&mut self) -> Result<(), ParseError> {
        self.advance(1);
        match self.integer_or_decimal()? {
            BareItem::Integer(_) => Ok(()),
            BareItem::Other => Err(ParseError::Syntax("date is a decimal")),
        }
    }

    /// §4.2.10.
    fn display_string(&mut self) -> Result<(), ParseError> {
        if self.0.get(1) != Some(&b'"') {
            return Err(ParseError::Syntax("display string does not start with %\""));
        }
        self.advance(2);
        let mut bytes = Vec::new();
        while let Some(c) = self.first() {
            self.advance(1);
            match c {
                0x00..=0x1f | 0x7f..=0xff => {
                    return Err(ParseError::Syntax("control character in display string"));
                }
                b'%' => {
                    let hex = self
                        .0
                        .get(..2)
                        .ok_or(ParseError::Syntax("display string ends inside an escape"))?;
                    let (Some(high), Some(low)) = (lower_hex(hex[0]), lower_hex(hex[1])) else {
                        return Err(ParseError::Syntax("bad escape in display string"));
                    };
                    self.advance(2);
                    bytes.push(high << 4 | low);
                }
                b'"' => {
                    return std::str::from_utf8(&bytes)
                        .map(|_| ())
                        .map_err(|_| ParseError::Syntax("display string is not UTF-8"));
                }
                _ => bytes.push(c),
            }
            if bytes.len() > MAX_STRING_LEN {
                return Err(ParseError::TooLarge("display string"));
            }
        }
        Err(ParseError::Syntax("unterminated display string"))
    }
}

/// RFC 9110 §5.6.2 `tchar`.
fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// A digit of RFC 9651 §4.2.10's lowercase hex, `0-9` or `a-f`.
fn lower_hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}
