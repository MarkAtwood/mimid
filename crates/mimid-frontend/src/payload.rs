//! What the protocol carries without typing it: records (decision
//! mimid-1wgh.261) and answers' results.

use mimid_live::cbor::{MAX_DEPTH, Value};

use crate::{DecodeError, MAX_RECORD_DEPTH};

/// How many arrays and maps deep `value` nests: 0 for a scalar.
fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Map(entries) => {
            1 + entries
                .iter()
                .map(|(k, v)| depth(k).max(depth(v)))
                .max()
                .unwrap_or(0)
        }
        _ => 0,
    }
}

fn has_bytes(value: &Value) -> bool {
    match value {
        Value::Bytes(_) => true,
        Value::Array(items) => items.iter().any(has_bytes),
        Value::Map(entries) => entries.iter().any(|(k, v)| has_bytes(k) || has_bytes(v)),
        _ => false,
    }
}

fn has_non_text_key(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(has_non_text_key),
        Value::Map(entries) => entries
            .iter()
            .any(|(k, v)| !matches!(k, Value::Text(_)) || has_non_text_key(v)),
        _ => false,
    }
}

/// Any accepted CBOR item, as an answer's `result`: what a request's
/// answer holds, in the shape the CDDL gives for that request.
///
/// Built from a decoded frame it is what the frame held. Built with
/// [`Payload::new`] it is checked to nest no deeper than a frame allows
/// under its `result` member and to use text keys only, so that a frame
/// carrying it decodes.
///
/// Its `Debug` shows only its shape: a result can carry a credential (the
/// answer to `Service` may hold a new app password in
/// [`crate::result::ServiceReply::lines`]), so no content is printed
/// (AGENTS.md "Secrets never reach logs"; bead mimid-hehk.14).
#[derive(Clone, PartialEq, Eq)]
pub struct Payload(Value);

impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match &self.0 {
            Value::Uint(_) => "uint",
            Value::Nint(_) => "nint",
            Value::Bytes(_) => "bytes",
            Value::Text(_) => "text",
            Value::Array(_) => "array",
            Value::Map(_) => "map",
            Value::Bool(_) => "bool",
            Value::Null => "null",
        };
        let mut shown = f.debug_struct("Payload");
        shown.field("kind", &kind);
        match &self.0 {
            Value::Array(items) => {
                shown.field("items", &items.len());
            }
            Value::Map(entries) => {
                shown.field("members", &entries.len());
            }
            _ => {}
        }
        shown
            .field("bytes", &crate::cbor::encode(&self.0).len())
            .finish()
    }
}

impl Payload {
    /// `value`, if a frame can carry it as a member.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if it nests deeper than
    /// [`MAX_DEPTH`] less one, or has a map key that is not text.
    pub fn new(value: Value) -> Result<Self, DecodeError> {
        if depth(&value) > MAX_DEPTH - 1 {
            return Err(DecodeError::Invalid("result nests too deep"));
        }
        if has_non_text_key(&value) {
            return Err(DecodeError::Invalid(
                "result has a map key that is not text",
            ));
        }
        Ok(Self(value))
    }

    /// From a decoded frame, which the CBOR decoder has checked already.
    pub(crate) fn read(value: Value) -> Self {
        Self(value)
    }

    /// The item.
    #[must_use]
    pub fn value(&self) -> &Value {
        &self.0
    }

    /// The item, taken.
    #[must_use]
    pub fn into_value(self) -> Value {
        self.0
    }
}

/// The CBOR image of one record's serde JSON form in mimid-agent-store,
/// `ext` removed (decision mimid-1wgh.261).
///
/// The JSON form holds no floats (the store's records have none and the
/// image refuses one, as every frame does), no byte strings (JSON has
/// none) and text keys only; its numbers are integers, written as major
/// type 0 or 1. So an image is checked to be:
///
/// - a map;
/// - with no member `ext` at its top level: a front end's `ext` is its
///   own and stays in its own process;
/// - with no byte string anywhere in it;
/// - nested at most [`MAX_RECORD_DEPTH`] arrays and maps deep, itself
///   counted.
///
/// Its members are carried as they are, those this version does not know
/// included: the end that types the image decides what to do with them.
/// mimid's Rust client reads it with the store's own types, which refuse
/// an unknown member, so it speaks only its own build's records; a C
/// client reads members by key and ignores the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordImage(Value);

impl RecordImage {
    /// `value`, if it is the image of a record.
    ///
    /// # Errors
    ///
    /// [`DecodeError::NotARecordImage`] saying which rule it breaks.
    pub fn new(value: Value) -> Result<Self, DecodeError> {
        let Value::Map(entries) = &value else {
            return Err(DecodeError::NotARecordImage("not a map"));
        };
        if entries
            .iter()
            .any(|(k, _)| matches!(k, Value::Text(t) if t == "ext"))
        {
            return Err(DecodeError::NotARecordImage("has ext"));
        }
        if has_bytes(&value) {
            return Err(DecodeError::NotARecordImage("holds a byte string"));
        }
        if depth(&value) > MAX_RECORD_DEPTH {
            return Err(DecodeError::NotARecordImage("nests too deep"));
        }
        if has_non_text_key(&value) {
            return Err(DecodeError::NotARecordImage(
                "has a map key that is not text",
            ));
        }
        Ok(Self(value))
    }

    /// The image's map.
    #[must_use]
    pub fn value(&self) -> &Value {
        &self.0
    }

    /// The image's map, taken.
    #[must_use]
    pub fn into_value(self) -> Value {
        self.0
    }

    /// The top-level member `name`, if the image has one.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Value> {
        let Value::Map(entries) = &self.0 else {
            return None;
        };
        entries
            .iter()
            .find(|(k, _)| matches!(k, Value::Text(t) if t == name))
            .map(|(_, v)| v)
    }

    /// The record's key: its top-level `key` member, if that is text.
    #[must_use]
    pub fn key(&self) -> Option<&str> {
        match self.get("key") {
            Some(Value::Text(t)) => Some(t),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(t: &str) -> Value {
        Value::Text(t.to_owned())
    }

    #[test]
    fn depth_counts_containers_only() {
        assert_eq!(depth(&Value::Uint(1)), 0);
        assert_eq!(depth(&Value::Array(vec![])), 1);
        assert_eq!(
            depth(&Value::Map(vec![(
                text("a"),
                Value::Array(vec![Value::Array(vec![])])
            )])),
            3
        );
    }

    #[test]
    fn an_image_with_ext_or_bytes_or_a_scalar_is_refused() {
        let ext = Value::Map(vec![(text("ext"), Value::Map(vec![]))]);
        assert_eq!(
            RecordImage::new(ext),
            Err(DecodeError::NotARecordImage("has ext"))
        );
        let bytes = Value::Map(vec![(text("k"), Value::Array(vec![Value::Bytes(vec![])]))]);
        assert_eq!(
            RecordImage::new(bytes),
            Err(DecodeError::NotARecordImage("holds a byte string"))
        );
        assert_eq!(
            RecordImage::new(text("x")),
            Err(DecodeError::NotARecordImage("not a map"))
        );
        // `ext` below the top level is a member of the record's content,
        // not the record's ext, and is kept.
        let nested = Value::Map(vec![(
            text("a"),
            Value::Map(vec![(text("ext"), Value::Null)]),
        )]);
        assert!(RecordImage::new(nested).is_ok());
    }

    #[test]
    fn an_image_nesting_one_past_the_limit_is_refused() {
        let mut value = Value::Map(vec![]);
        for _ in 1..MAX_RECORD_DEPTH {
            value = Value::Map(vec![(text("a"), value)]);
        }
        assert!(RecordImage::new(value.clone()).is_ok());
        let deeper = Value::Map(vec![(text("a"), value)]);
        assert_eq!(
            RecordImage::new(deeper),
            Err(DecodeError::NotARecordImage("nests too deep"))
        );
    }

    #[test]
    fn payload_debug_shows_its_shape_and_not_its_content() {
        let payload = Payload::new(Value::Map(vec![
            (
                text("lines"),
                Value::Array(vec![text("app password: canary")]),
            ),
            (text("count"), Value::Uint(300)),
        ]))
        .unwrap();
        let shown = format!("{payload:?}");
        assert_eq!(
            shown,
            format!(
                "Payload {{ kind: \"map\", members: 2, bytes: {} }}",
                crate::cbor::encode(payload.value()).len()
            )
        );
        assert!(!shown.contains("canary"), "{shown}");
    }
}
