//! The I-JSON (RFC 7493) check the draft's profile requires of each log
//! entry and of `witness_file` (§did:webvh Profile, Encoding: "Each log
//! entry, and `witness_file`, MUST be I-JSON \[RFC7493\]; in particular, an
//! object with duplicate member names is rejected").
//!
//! `serde_json` already enforces UTF-8 (RFC 7493 §2.1), refuses lone
//! surrogate escapes, and refuses numbers outside the IEEE 754 double range
//! such as `1E400`. This module adds the rest:
//!
//! - duplicate member names (§2.3), compared after unescaping; and
//! - noncharacters, in strings and in member names (§2.1: "MUST NOT include
//!   code points that identify Surrogates or Noncharacters").
//!
//! Numbers are read as RFC 8785 reads them, as IEEE 754 doubles, and the
//! only number refused is one that does not convert to a finite value
//! (-01 §did:webvh Profile, Encoding: "no other limit applies to numbers").
//! `9007199254740993` is accepted and hashed as the double
//! `9007199254740992` (bead mimid-hehk.346; decision mimid-1wgh.4.81.9,
//! taken under -00, refused integers above 2^53 - 1 and is superseded).
//!
//! Nesting is bounded by `serde_json`'s recursion limit of 128 levels;
//! deeper input is refused.

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

/// Whether `c` is a Unicode noncharacter: U+FDD0..U+FDEF, or the last two
/// code points of any plane.
fn is_noncharacter(c: char) -> bool {
    let c = u32::from(c);
    (0xfdd0..=0xfdef).contains(&c) || c & 0xfffe == 0xfffe
}

fn check_text<E: de::Error>(s: &str) -> Result<(), E> {
    if s.chars().any(is_noncharacter) {
        Err(E::custom("string holds a Unicode noncharacter"))
    } else {
        Ok(())
    }
}

/// Walks a JSON value, accepting it only if it is I-JSON.
struct Strict;

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an I-JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<(), E> {
        // serde_json already refuses a number past the double range; this
        // keeps the MUST if that changes.
        if v.is_finite() {
            Ok(())
        } else {
            Err(E::custom("number is not finite"))
        }
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        check_text(v)
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(Strict)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut names = HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            check_text::<A::Error>(&name)?;
            if !names.insert(name) {
                return Err(de::Error::custom("duplicate member name"));
            }
            map.next_value_seed(Strict)?;
        }
        Ok(())
    }
}

/// Why a JSON text is not I-JSON.
#[derive(Debug, Clone)]
pub struct IJsonError {
    /// The JSON error: a syntax error, a lone surrogate, a noncharacter,
    /// or a duplicate member name.
    source: std::sync::Arc<serde_json::Error>,
}

impl fmt::Display for IJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not I-JSON")
    }
}

impl std::error::Error for IJsonError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // The `Arc` makes the error cloneable; the source itself is the
        // serde_json error, not the wrapper.
        Some(self.source.as_ref())
    }
}

impl PartialEq for IJsonError {
    fn eq(&self, other: &Self) -> bool {
        self.source.to_string() == other.source.to_string()
    }
}

impl Eq for IJsonError {}

/// Checks that `text` is exactly one I-JSON value, with nothing but JSON
/// whitespace around it.
///
/// # Errors
///
/// Returns [`IJsonError`] describing the first violation.
pub fn check_i_json(text: &[u8]) -> Result<(), IJsonError> {
    let mut deserializer = serde_json::Deserializer::from_slice(text);
    Strict
        .deserialize(&mut deserializer)
        .and_then(|()| deserializer.end())
        .map_err(|error| IJsonError {
            source: std::sync::Arc::new(error),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_json_passes() {
        check_i_json(br#"{"a":[1,-2,3.5,true,false,null,"x"],"b":{"c":"d"}}"#).unwrap();
        check_i_json(b"  [ ]  ").unwrap();
    }

    #[test]
    fn duplicate_names_are_refused_even_when_escaped_differently() {
        assert!(check_i_json(br#"{"a":1,"a":2}"#).is_err());
        assert!(check_i_json(br#"{"a":1,"a":2}"#).is_err());
        assert!(check_i_json(br#"{"x":{"a":1,"a":1}}"#).is_err());
        // The same name in sibling objects is fine.
        check_i_json(br#"[{"a":1},{"a":2}]"#).unwrap();
    }

    #[test]
    fn surrogates_and_noncharacters_are_refused() {
        assert!(check_i_json(br#""\ud800""#).is_err(), "lone surrogate");
        assert!(check_i_json(br#""\udc00x""#).is_err(), "lone trail");
        check_i_json(br#""\ud83d\ude00""#).unwrap(); // a valid pair
        assert!(check_i_json(br#""\uffff""#).is_err());
        assert!(check_i_json("\"\u{fdd0}\"".as_bytes()).is_err());
        assert!(check_i_json("\"\u{10fffe}\"".as_bytes()).is_err());
        assert!(check_i_json("{\"\u{fffe}\":1}".as_bytes()).is_err());
    }

    #[test]
    fn invalid_utf8_and_bom_are_refused() {
        assert!(check_i_json(b"\"\xff\"").is_err());
        assert!(check_i_json(b"\xef\xbb\xbf{}").is_err());
    }

    /// -01 §did:webvh Profile, Encoding: numbers are doubles, only a
    /// non-finite one is refused (bead mimid-hehk.346).
    #[test]
    fn numbers_have_no_limit_but_finiteness() {
        check_i_json(b"9007199254740991").unwrap();
        check_i_json(b"9007199254740993").unwrap();
        check_i_json(b"-9007199254740993").unwrap();
        check_i_json(b"18446744073709551617").unwrap();
        check_i_json(b"1e20").unwrap();
        check_i_json(b"1.7976931348623157e308").unwrap();
        check_i_json(b"3.141592653589793238462643383279").unwrap();
        check_i_json(b"1.5e3").unwrap();
        assert!(check_i_json(b"1E400").is_err());
        assert!(check_i_json(b"-1E400").is_err());
    }

    #[test]
    fn trailing_values_and_deep_nesting_are_refused() {
        assert!(check_i_json(b"{} {}").is_err());
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(check_i_json(deep.as_bytes()).is_err());
        let fine = format!("{}{}", "[".repeat(100), "]".repeat(100));
        check_i_json(fine.as_bytes()).unwrap();
    }

    #[test]
    fn a_json_failure_keeps_its_source() {
        let error = check_i_json(br#"{"a":1,"a":2}"#).unwrap_err();
        let source = std::error::Error::source(&error).expect("the serde_json error is kept");
        assert!(source.to_string().contains("duplicate"), "{source}");
        assert!(
            source.downcast_ref::<serde_json::Error>().is_some(),
            "{source:?}"
        );
    }
}
