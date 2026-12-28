//! mls-extensions-11 §4.6 `AppDataDictionary`.

use std::io::Read;

use tls_codec::{Deserialize, Serialize, VLBytes};

use super::rfc9420::spec::{AppDataDictionary as Dictionary, ComponentData};
use super::{decode_canonical, impl_encoding_from_bytes};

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
        let dictionary = Dictionary {
            component_data: entries
                .iter()
                .map(|&(component_id, data)| ComponentData {
                    component_id,
                    data: VLBytes::new(data.to_vec()),
                })
                .collect(),
        };
        Self::tls_deserialize_exact(dictionary.tls_serialize_detached()?)
    }

    /// Whether the dictionary has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries().next().is_none()
    }

    /// Returns the `data` of the entry for `component_id`, if present.
    pub fn get(&self, component_id: u16) -> Option<&[u8]> {
        self.dictionary.get(component_id)
    }

    /// Returns the `(component_id, data)` entries in order.
    pub fn entries(&self) -> impl Iterator<Item = (u16, &[u8])> {
        self.dictionary
            .component_data
            .iter()
            .map(|entry| (entry.component_id, entry.data.as_slice()))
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
        let (dictionary, bytes) = decode_canonical::<Dictionary, R>(bytes)?;
        // mls-extensions-11 §4.6's two MUSTs. `decode_canonical` proves
        // the encoding canonical, not that the entries are ordered, and
        // the type this replaced checked them on deserialization.
        if let Some(fault) = dictionary.ordering_fault() {
            return Err(tls_codec::Error::DecodingError(fault.to_owned()));
        }
        Ok(Self { bytes, dictionary })
    }
}
