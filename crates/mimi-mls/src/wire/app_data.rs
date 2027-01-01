//! mls-extensions-11 §4.6 `AppDataDictionary`.

use std::io::Read;

use emls_extensions::AppDataDictionary as Dictionary;
use tls_codec::Deserialize;

use super::{decode_emls, impl_encoding_from_bytes};

/// mls-extensions-11 §4.6: `AppDataDictionary`, the content of an
/// app_data_dictionary extension.
///
/// Its `component_data` entries are strictly sorted by `component_id`
/// (sorted, and at most one per `component_id`); decoding and
/// [`AppDataDictionary::new`] reject anything else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppDataDictionary {
    bytes: Vec<u8>,
    dictionary: Dictionary,
}

impl_encoding_from_bytes!(AppDataDictionary);

impl AppDataDictionary {
    /// Builds a dictionary from `(component_id, data)` entries, which must
    /// already be strictly sorted by `component_id`.
    ///
    /// # Errors
    ///
    /// Returns [`tls_codec::Error::DecodingError`] if the entries are out of
    /// order or repeat a `component_id`, and a tls_codec error if an entry
    /// is too large to encode.
    pub fn new(entries: &[(u16, &[u8])]) -> Result<Self, tls_codec::Error> {
        // The order is checked here, on the caller's slice, not by
        // decoding what this builds. A `BTreeMap` sorts and deduplicates
        // as it is filled, so an out-of-order or repeated entry would be
        // quietly put right and this constructor would accept what it
        // documents that it refuses.
        //
        // The two MUSTs of mls-extensions-11 §4.6 are reported apart
        // here because the caller built these entries and can be told
        // which of its own invariants slipped. On the decoding path
        // they are emls's to report, and it gives one message for both.
        if let Some(fault) = entries
            .windows(2)
            .find_map(|pair| match pair[0].0.cmp(&pair[1].0) {
                std::cmp::Ordering::Less => None,
                std::cmp::Ordering::Equal => {
                    Some("AppDataDictionary has duplicate entries for one component_id")
                }
                std::cmp::Ordering::Greater => {
                    Some("AppDataDictionary entries are out of order by component_id")
                }
            })
        {
            return Err(tls_codec::Error::DecodingError(fault.to_owned()));
        }
        let dictionary = Dictionary(
            entries
                .iter()
                .map(|&(component_id, data)| {
                    (::emls::messages::ComponentId(component_id), data.to_vec())
                })
                .collect(),
        );
        let encoded = emls_codec::Encode::to_bytes(&dictionary).map_err(|_| {
            tls_codec::Error::EncodingError("an AppDataDictionary too long".to_owned())
        })?;
        Self::tls_deserialize_exact(encoded)
    }

    /// Whether the dictionary has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries().next().is_none()
    }

    /// Returns the `data` of the entry for `component_id`, if present.
    pub fn get(&self, component_id: u16) -> Option<&[u8]> {
        self.dictionary
            .0
            .get(&::emls::messages::ComponentId(component_id))
            .map(Vec::as_slice)
    }

    /// Returns the `(component_id, data)` entries in order.
    pub fn entries(&self) -> impl Iterator<Item = (u16, &[u8])> {
        self.dictionary
            .0
            .iter()
            .map(|(id, data)| (id.0, data.as_slice()))
    }
}

impl std::hash::Hash for AppDataDictionary {
    /// Hashes the encoding, which is canonical (decoding refuses any
    /// other), so equal dictionaries hash equally.
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl Default for AppDataDictionary {
    /// The empty dictionary.
    fn default() -> Self {
        Self::new(&[]).expect("an empty dictionary encodes")
    }
}

impl Deserialize for AppDataDictionary {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        // emls's decode enforces mls-extensions-11 §4.6's two MUSTs --
        // it refuses an id that is not greater than the one before, so
        // both out of order and repeated -- but reports them as one
        // fault. mimid reports them apart, because a reader told only
        // that the entries are not ascending cannot tell which of its
        // own invariants slipped, so a refusal is classified here.
        let mut recorder = crate::wire::Recorder {
            inner: bytes,
            consumed: Vec::new(),
        };
        match decode_emls::<Dictionary, _>(&mut recorder) {
            Ok((dictionary, bytes)) => Ok(Self { bytes, dictionary }),
            Err(error) => Err(ordering_fault(&recorder.consumed).map_or(error, |fault| {
                tls_codec::Error::DecodingError(fault.to_owned())
            })),
        }
    }
}

/// Which of mls-extensions-11 §4.6's two MUSTs `bytes` breaks, if either:
/// the entries sorted by `component_id`, and at most one entry per
/// `component_id`.
///
/// Only for the message on a refusal emls has already made, so it runs
/// off the common path and may give up: `None` means "emls refused it
/// for some other reason, use emls's own message". It reads the entry
/// ids with emls's reader rather than a codec of mimid's, so there is
/// no second opinion here about what the bytes are.
fn ordering_fault(bytes: &[u8]) -> Option<&'static str> {
    let mut entries = emls_codec::Reader::new(bytes).vector().ok()?;
    let mut last: Option<u16> = None;
    while !entries.is_empty() {
        let id = entries.u16().ok()?;
        entries.opaque().ok()?;
        match last.map(|last| id.cmp(&last)) {
            Some(std::cmp::Ordering::Equal) => {
                return Some("AppDataDictionary has duplicate entries for one component_id");
            }
            Some(std::cmp::Ordering::Less) => {
                return Some("AppDataDictionary entries are out of order by component_id");
            }
            _ => {}
        }
        last = Some(id);
    }
    None
}
