//! Reading and writing the members of a message map.

use mimid_live::cbor::Value;

use crate::{DecodeError, MAX_KEY_LEN, MAX_LIST_LEN};

/// Map members the CDDL does not name, kept as read so that they are
/// written back unchanged (AGENTS.md "Unknown extensions and fields
/// round-trip"; decision mimid-1wgh.261's note).
pub type Extra = Vec<(Value, Value)>;

/// The members of a map still to be read.
pub(crate) struct Fields(Vec<(Value, Value)>);

impl Fields {
    pub(crate) fn of(what: &'static str, value: Value) -> Result<Self, DecodeError> {
        match value {
            Value::Map(entries) => Ok(Self(entries)),
            _ => Err(DecodeError::NotAMap(what)),
        }
    }

    pub(crate) fn take(&mut self, key: &'static str) -> Option<Value> {
        let at = self
            .0
            .iter()
            .position(|(k, _)| matches!(k, Value::Text(t) if t == key))?;
        Some(self.0.remove(at).1)
    }

    /// Whether the map has member `key` still to be read.
    pub(crate) fn has(&self, key: &'static str) -> bool {
        self.0
            .iter()
            .any(|(k, _)| matches!(k, Value::Text(t) if t == key))
    }

    pub(crate) fn need(&mut self, key: &'static str) -> Result<Value, DecodeError> {
        self.take(key).ok_or(DecodeError::MissingMember(key))
    }

    pub(crate) fn uint(&mut self, key: &'static str) -> Result<u64, DecodeError> {
        as_uint(key, self.need(key)?)
    }

    pub(crate) fn opt_uint(&mut self, key: &'static str) -> Result<Option<u64>, DecodeError> {
        self.take(key).map(|v| as_uint(key, v)).transpose()
    }

    /// A signed integer: major type 0 or 1, within `i64`.
    pub(crate) fn int(&mut self, key: &'static str) -> Result<i64, DecodeError> {
        match self.need(key)? {
            Value::Uint(n) => i64::try_from(n).map_err(|_| DecodeError::Invalid(key)),
            Value::Nint(n) => i64::try_from(n)
                .map(|n| -1 - n)
                .map_err(|_| DecodeError::Invalid(key)),
            _ => Err(DecodeError::WrongType(key)),
        }
    }

    pub(crate) fn text(&mut self, key: &'static str) -> Result<String, DecodeError> {
        as_text(key, self.need(key)?)
    }

    pub(crate) fn opt_text(&mut self, key: &'static str) -> Result<Option<String>, DecodeError> {
        self.take(key).map(|v| as_text(key, v)).transpose()
    }

    /// Text of 1 to `max` octets.
    pub(crate) fn bounded(&mut self, key: &'static str, max: usize) -> Result<String, DecodeError> {
        let text = self.text(key)?;
        check_len(key, text.len(), max)?;
        Ok(text)
    }

    /// A store key: text of 1 to [`MAX_KEY_LEN`] octets.
    pub(crate) fn key(&mut self, key: &'static str) -> Result<String, DecodeError> {
        self.bounded(key, MAX_KEY_LEN)
    }

    pub(crate) fn opt_key(&mut self, key: &'static str) -> Result<Option<String>, DecodeError> {
        let text = self.opt_text(key)?;
        if let Some(t) = &text {
            check_len(key, t.len(), MAX_KEY_LEN)?;
        }
        Ok(text)
    }

    pub(crate) fn bytes(&mut self, key: &'static str) -> Result<Vec<u8>, DecodeError> {
        as_bytes(key, self.need(key)?)
    }

    pub(crate) fn opt_bytes(&mut self, key: &'static str) -> Result<Option<Vec<u8>>, DecodeError> {
        self.take(key).map(|v| as_bytes(key, v)).transpose()
    }

    /// Bytes of 1 to `max` octets.
    pub(crate) fn bounded_bytes(
        &mut self,
        key: &'static str,
        max: usize,
    ) -> Result<Vec<u8>, DecodeError> {
        let bytes = self.bytes(key)?;
        check_len(key, bytes.len(), max)?;
        Ok(bytes)
    }

    pub(crate) fn bool(&mut self, key: &'static str) -> Result<bool, DecodeError> {
        as_bool(key, self.need(key)?)
    }

    pub(crate) fn opt_bool(&mut self, key: &'static str) -> Result<Option<bool>, DecodeError> {
        self.take(key).map(|v| as_bool(key, v)).transpose()
    }

    /// An array of at most [`MAX_LIST_LEN`] items.
    pub(crate) fn list(&mut self, key: &'static str) -> Result<Vec<Value>, DecodeError> {
        as_list(key, self.need(key)?)
    }

    pub(crate) fn opt_list(
        &mut self,
        key: &'static str,
    ) -> Result<Option<Vec<Value>>, DecodeError> {
        self.take(key).map(|v| as_list(key, v)).transpose()
    }

    /// An array of any length: one the frame alone bounds.
    pub(crate) fn array(&mut self, key: &'static str) -> Result<Vec<Value>, DecodeError> {
        match self.need(key)? {
            Value::Array(items) => Ok(items),
            _ => Err(DecodeError::WrongType(key)),
        }
    }

    /// An array of store keys.
    pub(crate) fn keys(&mut self, key: &'static str) -> Result<Vec<String>, DecodeError> {
        self.list(key)?
            .into_iter()
            .map(|v| {
                let t = as_text(key, v)?;
                check_len(key, t.len(), MAX_KEY_LEN)?;
                Ok(t)
            })
            .collect()
    }

    /// An array of text, each of any length.
    pub(crate) fn texts(&mut self, key: &'static str) -> Result<Vec<String>, DecodeError> {
        texts(key, self.list(key)?)
    }

    pub(crate) fn opt_texts(
        &mut self,
        key: &'static str,
    ) -> Result<Option<Vec<String>>, DecodeError> {
        self.opt_list(key)?
            .map(|items| texts(key, items))
            .transpose()
    }

    /// What is left: the members the CDDL does not name.
    pub(crate) fn rest(self) -> Extra {
        self.0
    }
}

pub(crate) fn check_len(key: &'static str, len: usize, max: usize) -> Result<(), DecodeError> {
    if len == 0 || len > max {
        return Err(DecodeError::BadLength { member: key, max });
    }
    Ok(())
}

pub(crate) fn as_uint(key: &'static str, v: Value) -> Result<u64, DecodeError> {
    match v {
        Value::Uint(n) => Ok(n),
        _ => Err(DecodeError::WrongType(key)),
    }
}

pub(crate) fn as_text(key: &'static str, v: Value) -> Result<String, DecodeError> {
    match v {
        Value::Text(t) => Ok(t),
        _ => Err(DecodeError::WrongType(key)),
    }
}

pub(crate) fn as_bytes(key: &'static str, v: Value) -> Result<Vec<u8>, DecodeError> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(DecodeError::WrongType(key)),
    }
}

pub(crate) fn as_bool(key: &'static str, v: Value) -> Result<bool, DecodeError> {
    match v {
        Value::Bool(b) => Ok(b),
        _ => Err(DecodeError::WrongType(key)),
    }
}

fn as_list(key: &'static str, v: Value) -> Result<Vec<Value>, DecodeError> {
    match v {
        Value::Array(items) if items.len() > MAX_LIST_LEN => Err(DecodeError::TooMany {
            member: key,
            max: MAX_LIST_LEN,
        }),
        Value::Array(items) => Ok(items),
        _ => Err(DecodeError::WrongType(key)),
    }
}

fn texts(key: &'static str, items: Vec<Value>) -> Result<Vec<String>, DecodeError> {
    items.into_iter().map(|v| as_text(key, v)).collect()
}

pub(crate) fn text_array(items: &[String]) -> Value {
    Value::Array(items.iter().map(|t| Value::Text(t.clone())).collect())
}

/// The members of a map being written.
#[derive(Default)]
pub(crate) struct Writer(Vec<(Value, Value)>);

impl Writer {
    pub(crate) fn put(&mut self, key: &str, value: Value) -> &mut Self {
        self.0.push((Value::Text(key.to_owned()), value));
        self
    }

    pub(crate) fn uint(&mut self, key: &str, n: u64) -> &mut Self {
        self.put(key, Value::Uint(n))
    }

    pub(crate) fn int(&mut self, key: &str, n: i64) -> &mut Self {
        let value = match u64::try_from(n) {
            Ok(u) => Value::Uint(u),
            // -1 - m == n, so m == -1 - n, which is in range for n < 0.
            Err(_) => Value::Nint((-1 - n).unsigned_abs()),
        };
        self.put(key, value)
    }

    pub(crate) fn text(&mut self, key: &str, t: &str) -> &mut Self {
        self.put(key, Value::Text(t.to_owned()))
    }

    pub(crate) fn bytes(&mut self, key: &str, b: &[u8]) -> &mut Self {
        self.put(key, Value::Bytes(b.to_vec()))
    }

    pub(crate) fn bool(&mut self, key: &str, b: bool) -> &mut Self {
        self.put(key, Value::Bool(b))
    }

    pub(crate) fn texts(&mut self, key: &str, items: &[String]) -> &mut Self {
        self.put(key, text_array(items))
    }

    pub(crate) fn opt_texts(&mut self, key: &str, items: Option<&[String]>) -> &mut Self {
        if let Some(items) = items {
            self.texts(key, items);
        }
        self
    }

    pub(crate) fn opt_uint(&mut self, key: &str, n: Option<u64>) -> &mut Self {
        if let Some(n) = n {
            self.uint(key, n);
        }
        self
    }

    pub(crate) fn opt_text(&mut self, key: &str, t: Option<&str>) -> &mut Self {
        if let Some(t) = t {
            self.text(key, t);
        }
        self
    }

    pub(crate) fn opt_bytes(&mut self, key: &str, b: Option<&[u8]>) -> &mut Self {
        if let Some(b) = b {
            self.bytes(key, b);
        }
        self
    }

    pub(crate) fn opt_bool(&mut self, key: &str, b: Option<bool>) -> &mut Self {
        if let Some(b) = b {
            self.bool(key, b);
        }
        self
    }

    pub(crate) fn opt_put(&mut self, key: &str, v: Option<Value>) -> &mut Self {
        if let Some(v) = v {
            self.put(key, v);
        }
        self
    }

    pub(crate) fn finish(&mut self, extra: &Extra) -> Value {
        let mut entries = std::mem::take(&mut self.0);
        entries.extend(extra.iter().cloned());
        Value::Map(entries)
    }
}
