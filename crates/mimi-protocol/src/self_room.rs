//! The `mimid_self_room` component's data (docs/design/self-room.md §3.4).
//!
//! INVENTED, NOT FROM SPEC (decision mimid-1wgh.229): mimid's own
//! GroupContext component, under the private-use id
//! [`component_id::MIMID_SELF_ROOM`](crate::component_id::MIMID_SELF_ROOM),
//! which marks the room a user's own devices share their user-level state
//! in:
//!
//! ```text
//! struct {
//!     uint8 version;          // 1
//! } MimidSelfRoom;
//! ```

use std::io::Read;

use tls_codec::{Deserialize, Serialize, Size};

/// `MimidSelfRoom`, the data of the
/// [`MIMID_SELF_ROOM`](crate::component_id::MIMID_SELF_ROOM) component.
///
/// Version 1 is the whole struct above: one octet, and decoding rejects
/// anything after it. A later version may add fields after `version`; one
/// this crate does not know keeps every octet after `version` as it came,
/// so it re-encodes byte for byte (decision mimid-1wgh.243). Only
/// [`MimidSelfRoom::is_known`] values mark a self room.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MimidSelfRoom {
    version: u8,
    unknown: Vec<u8>,
}

impl MimidSelfRoom {
    /// The `version` this crate implements.
    pub const VERSION: u8 = 1;

    /// `MimidSelfRoom { version = 1 }`, as a self room's creator sets it.
    pub fn new() -> Self {
        Self {
            version: Self::VERSION,
            unknown: Vec::new(),
        }
    }

    /// `uint8 version`.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The octets after `version` in a version this crate does not know;
    /// empty for [`MimidSelfRoom::VERSION`].
    pub fn unknown(&self) -> &[u8] {
        &self.unknown
    }

    /// Whether `version` is [`MimidSelfRoom::VERSION`], the one version
    /// whose meaning this crate knows.
    pub fn is_known(&self) -> bool {
        self.version == Self::VERSION
    }
}

impl Default for MimidSelfRoom {
    fn default() -> Self {
        Self::new()
    }
}

impl Size for MimidSelfRoom {
    fn tls_serialized_len(&self) -> usize {
        1 + self.unknown.len()
    }
}

impl Serialize for MimidSelfRoom {
    fn tls_serialize<W: std::io::Write>(&self, writer: &mut W) -> Result<usize, tls_codec::Error> {
        let written = self.version.tls_serialize(writer)?;
        writer.write_all(&self.unknown)?;
        Ok(written + self.unknown.len())
    }
}

impl Deserialize for MimidSelfRoom {
    /// Reads `version`; for [`MimidSelfRoom::VERSION`] that is the whole
    /// struct, and for any other version the rest of `bytes` is its
    /// unknown fields. The component's data is the whole of an
    /// `opaque data<V>` (mls-extensions-11 §4.6), so there is nothing
    /// after the struct to leave unread.
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        let version = u8::tls_deserialize(bytes)?;
        let mut unknown = Vec::new();
        if version != Self::VERSION {
            bytes.read_to_end(&mut unknown)?;
        }
        Ok(Self { version, unknown })
    }
}
