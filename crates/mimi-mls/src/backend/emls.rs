//! The emls backend (bead mimid-xhtb.3), behind the `emls` feature.
//!
//! emls is a second, independent MLS implementation: sans-I/O, `no_std`
//! with alloc, storing its state as a list of record writes and deletes
//! the caller applies, which is what lets it write inside the caller's
//! SQLite transaction as [`super::MlsState`] requires. Building mimid's
//! MLS layer on two libraries and running the same fixtures through both
//! is the independent oracle AGENTS.md asks for: a difference between
//! them is either a bug in one or a place where mimid relied on OpenMLS
//! behaviour rather than on RFC 9420 and the drafts.
//!
//! # This backend holds no group yet
//!
//! [`Emls`] implements none of [`super::Mls`]: it has a state
//! ([`EmlsState`], bead mimid-xhtb.3.2) but no member, so there is
//! nothing to associate the types of [`super::Mls`] with. The codec
//! bridge, the observer and the member are beads mimid-xhtb.3.3 through
//! mimid-xhtb.3.5.
//!
//! # How the state is stored
//!
//! emls computes a new [`GroupState`](::emls::state::GroupState) and a
//! [`Changes`] naming the parts that differ; the
//! caller writes those parts. So this backend's storage is a key-value
//! table of parts, written by [`EmlsState`]'s `apply` on the caller's
//! connection, and that is the whole of it: there is no storage trait to
//! implement and no library-owned schema, as there is for OpenMLS.
//!
//! Three rules of emls's part store are enforced here, because emls
//! cannot see the store and says so:
//!
//! - **Erased parts are deleted**, not left behind, for forward secrecy.
//! - **A new group's ID must be free.** With no
//!   [`base_version`](::emls::state::Changes::base_version) the changes
//!   are a whole new group, and RFC 9420 §12.4.3.1 has a joiner refuse a
//!   group ID it already holds.
//! - **A write names the version it was prepared from.** Two operations
//!   prepared from the same state and both written would have the second
//!   undo the first, and the group's next message would reuse a key and
//!   nonce. [`VersionConflict`] is that refusal.

use std::collections::BTreeMap;

use ::emls::state::{Changes, PartKey};
use rusqlite::OptionalExtension as _;

use super::MlsState;
use crate::{Connection, Error, store::StoredKeyPackage, wire::KeyPackageRef};

/// The emls backend.
///
/// A marker, as [`super::OpenMls`] is: it names the library, and the
/// associated types of [`super::Mls`] are where the library appears.
/// Those arrive with beads mimid-xhtb.3.2 and mimid-xhtb.3.5, so this
/// type cannot yet be used to build a [`crate::StoreOf`] or a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Emls;

/// A write refused because the group's stored state moved since the
/// changes were prepared.
///
/// Reached as the source of [`Error::StoreWrite`]. emls prepares a set
/// of changes against the state it read and records the version it was
/// prepared from; if another task wrote the group in between, applying
/// them would undo that write, and the group's next message would reuse
/// a key and a nonce. Both halves of a two-phase operation see this: the
/// caller writes the changes first and applies the transaction only once
/// the write succeeded, so a refusal here leaves the in-memory group as
/// it was.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VersionConflict {
    /// The changes were prepared from a version the store no longer
    /// holds. `stored` is `None` when the group has parts but no
    /// `Version` part, which is version 0 by emls's rule for state
    /// written before that part existed.
    #[error(
        "the group is at version {stored:?}, not the version {expected} these changes were prepared from"
    )]
    Stale {
        /// The version the changes were prepared from.
        expected: u64,
        /// The version the store holds.
        stored: u64,
    },
    /// The changes are a whole new group, but this owner already holds
    /// parts under that group ID.
    #[error("a new group cannot be written under a group ID this owner already holds")]
    GroupIdTaken,
}

/// emls's state in the caller's database: the `emls_group_parts` and
/// `emls_key_packages` tables.
///
/// Empty, because emls is sans-I/O and keeps nothing: every operation
/// takes the state it needs and hands back the parts to write. A caller
/// keeps its own tables in the same database and leaves these to this
/// backend ([`crate::StoreOf::connection`]).
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct EmlsState;

impl MlsState for EmlsState {
    /// Creates this backend's two tables if the database does not hold
    /// them, leaving every other table alone: the caller's, and
    /// OpenMLS's when a build has both backends.
    fn open(connection: &mut Connection) -> Result<Self, Error> {
        connection
            .execute_batch(SCHEMA)
            .map_err(|e| Error::StoreOpen(e.into()))?;
        Ok(Self)
    }

    /// Read from the parts table, whose group IDs are stored as the
    /// bytes they are: emls names a group by its ID and this backend
    /// does not encode it, so unlike OpenMLS's there is nothing to
    /// decode here and no way for this to fail on a malformed key.
    fn group_ids(&self, connection: &Connection, owner: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let mut statement = connection
            .prepare("SELECT DISTINCT group_id FROM emls_group_parts WHERE owner = ?1")
            .map_err(|e| Error::StoreRead(e.into()))?;
        statement
            .query_map([owner], |row| row.get::<_, Vec<u8>>(0))
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|e| Error::StoreRead(e.into()))
    }

    /// Read from the KeyPackage table, taking each lifetime from the
    /// stored KeyPackage rather than from columns beside it, so the two
    /// cannot drift: the KeyPackage is what a joiner verifies, and its
    /// own leaf is where the lifetime it is judged by lives.
    fn key_packages(
        &self,
        connection: &Connection,
        owner: &[u8],
    ) -> Result<Vec<StoredKeyPackage>, Error> {
        use ::emls::messages::{KeyPackage, LeafNodeSourceData};
        use tls_codec::Deserialize as _;

        let mut statement = connection
            .prepare("SELECT reference, key_package FROM emls_key_packages WHERE owner = ?1")
            .map_err(|e| Error::StoreRead(e.into()))?;
        let rows = statement
            .query_map([owner], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|e| Error::StoreRead(e.into()))?;
        rows.into_iter()
            .map(|(reference, key_package)| {
                let reference = KeyPackageRef::tls_deserialize_exact(&reference).map_err(|e| {
                    Error::StoreRead(
                        format!("a stored KeyPackage reference does not decode: {e}").into(),
                    )
                })?;
                let key_package: KeyPackage = ::emls::emls_codec::decode_exact(&key_package)
                    .map_err(|e| {
                        Error::StoreRead(
                            format!("a stored KeyPackage does not decode: {e:?}").into(),
                        )
                    })?;
                let LeafNodeSourceData::KeyPackage(lifetime) = key_package.leaf_node.source else {
                    // RFC 9420 §7.2: a KeyPackage's leaf has source
                    // key_package and therefore a lifetime. A stored one
                    // without it was not written by this backend.
                    return Err(Error::StoreRead(
                        "a stored KeyPackage's leaf has no lifetime".into(),
                    ));
                };
                Ok(StoredKeyPackage {
                    reference,
                    not_before: lifetime.not_before,
                    not_after: lifetime.not_after,
                })
            })
            .collect()
    }

    /// Deleting a reference this owner does not hold is not an error,
    /// as it is not for OpenMLS: the caller is saying the KeyPackage
    /// must be gone, and it is.
    fn delete_key_package(
        &self,
        connection: &Connection,
        owner: &[u8],
        reference: &KeyPackageRef,
    ) -> Result<(), Error> {
        connection
            .execute(
                "DELETE FROM emls_key_packages WHERE owner = ?1 AND reference = ?2",
                (owner, reference.as_bytes()),
            )
            .map(|_| ())
            .map_err(|e| Error::StoreWrite(e.into()))
    }
}

/// The schema this backend's two tables are created with.
///
/// `CREATE TABLE IF NOT EXISTS`, with no migration history, because
/// nothing has ever written these tables: the backend has no member yet
/// (bead mimid-xhtb.3.5), so no deployment holds an older shape to
/// migrate from. The part values need no migration of their own at any
/// point: each starts with emls's `PART_FORMAT` byte and is rewritten in
/// the current format the next time it changes, so a store may hold
/// several formats at once by design.
///
/// ponytail: the ceiling is a change to these three columns once state
/// exists in the field. The upgrade path is the one
/// `openmls_sqlite_storage` uses beside it, a migration table keyed by
/// version, and it is owed before the first release that writes here.
const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS emls_group_parts (
    owner BLOB NOT NULL,
    group_id BLOB NOT NULL,
    part BLOB NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY (owner, group_id, part)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS emls_key_packages (
    owner BLOB NOT NULL,
    reference BLOB NOT NULL,
    key_package BLOB NOT NULL,
    PRIMARY KEY (owner, reference)
) WITHOUT ROWID;";

/// The stored `Version` part as a number, `None` if the group holds no
/// parts at all.
///
/// A group with parts but no `Version` part is at version 0: emls wrote
/// state that way before the part existed, and says to read it so.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the member that calls these is bead mimid-xhtb.3.5; this fires as unfulfilled once it lands, which is the reminder to remove it"
    )
)]
fn stored_version(
    connection: &Connection,
    owner: &[u8],
    group_id: &[u8],
) -> Result<Option<u64>, Error> {
    let version = connection
        .query_row(
            "SELECT value FROM emls_group_parts \
             WHERE owner = ?1 AND group_id = ?2 AND part = ?3",
            (owner, group_id, PartKey::Version.to_bytes()),
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(|e| Error::StoreRead(e.into()))?;
    if let Some(bytes) = version {
        let bytes: [u8; 8] = bytes.as_slice().try_into().map_err(|_| {
            Error::StoreRead(
                format!("the stored version part is {} bytes, not 8", bytes.len()).into(),
            )
        })?;
        return Ok(Some(u64::from_be_bytes(bytes)));
    }
    let any: Option<i64> = connection
        .query_row(
            "SELECT 1 FROM emls_group_parts WHERE owner = ?1 AND group_id = ?2 LIMIT 1",
            (owner, group_id),
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| Error::StoreRead(e.into()))?;
    Ok(any.map(|_| 0))
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the member that calls these is bead mimid-xhtb.3.5; this fires as unfulfilled once it lands, which is the reminder to remove it"
    )
)]
impl EmlsState {
    /// Every part `owner` holds for `group_id`, as
    /// [`GroupState::from_parts`](::emls::state::GroupState::from_parts)
    /// takes them.
    ///
    /// An empty map means no such group, which is what a caller gets for
    /// a group ID it does not hold rather than an error.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreRead`] if the table cannot be read or holds
    /// a part whose key does not decode, which means another writer put
    /// rows in this backend's table.
    pub(crate) fn parts(
        &self,
        connection: &Connection,
        owner: &[u8],
        group_id: &[u8],
    ) -> Result<BTreeMap<PartKey, Vec<u8>>, Error> {
        let mut statement = connection
            .prepare("SELECT part, value FROM emls_group_parts WHERE owner = ?1 AND group_id = ?2")
            .map_err(|e| Error::StoreRead(e.into()))?;
        let rows = statement
            .query_map((owner, group_id), |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|e| Error::StoreRead(e.into()))?;
        rows.into_iter()
            .map(|(key, value)| {
                let key = PartKey::from_bytes(&key).map_err(|e| {
                    Error::StoreRead(format!("a stored part key does not decode: {e:?}").into())
                })?;
                Ok((key, value))
            })
            .collect()
    }

    /// Writes `changes` for `owner`'s `group_id` on the caller's
    /// connection, so they join whatever transaction the caller has open
    /// and a rollback undoes them.
    ///
    /// The version check and the writes are one unit only if the caller
    /// has a transaction open. A caller that writes group state outside
    /// one gets the check against a version another task may change
    /// before the write lands, which is the race the check exists to
    /// stop, so [`crate::StoreOf`]'s callers open one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreWrite`] with a [`VersionConflict`] source if
    /// the group moved since `changes` were prepared, or if they are a
    /// new group and this owner already holds that group ID; and
    /// [`Error::StoreRead`] or [`Error::StoreWrite`] if the table cannot
    /// be read or written.
    pub(crate) fn apply(
        &self,
        connection: &Connection,
        owner: &[u8],
        group_id: &[u8],
        changes: &Changes,
    ) -> Result<(), Error> {
        if changes.is_empty() {
            return Ok(());
        }
        let stored = stored_version(connection, owner, group_id)?;
        match (changes.base_version, stored) {
            // A whole new group: RFC 9420 §12.4.3.1, and emls leaves the
            // check here because it cannot see the store.
            (None, Some(_)) => {
                return Err(Error::StoreWrite(VersionConflict::GroupIdTaken.into()));
            }
            (None, None) => {}
            (Some(expected), stored) => {
                let stored = stored.unwrap_or(0);
                if stored != expected {
                    return Err(Error::StoreWrite(
                        VersionConflict::Stale { expected, stored }.into(),
                    ));
                }
            }
        }
        if changes.replace {
            connection
                .execute(
                    "DELETE FROM emls_group_parts WHERE owner = ?1 AND group_id = ?2",
                    (owner, group_id),
                )
                .map_err(|e| Error::StoreWrite(e.into()))?;
        }
        for key in &changes.erase {
            connection
                .execute(
                    "DELETE FROM emls_group_parts \
                     WHERE owner = ?1 AND group_id = ?2 AND part = ?3",
                    (owner, group_id, key.to_bytes()),
                )
                .map_err(|e| Error::StoreWrite(e.into()))?;
        }
        for (key, value) in &changes.put {
            connection
                .execute(
                    "INSERT OR REPLACE INTO emls_group_parts (owner, group_id, part, value) \
                     VALUES (?1, ?2, ?3, ?4)",
                    (owner, group_id, key.to_bytes(), value),
                )
                .map_err(|e| Error::StoreWrite(e.into()))?;
        }
        Ok(())
    }
}

/// The bridge from this crate's wire newtypes to emls's decoders (bead
/// mimid-xhtb.3.3).
///
/// [`crate::wire`]'s newtypes hold the bytes they were decoded from and
/// use a library's decoder only to prove those bytes canonical: decode,
/// re-encode, and require the same bytes back. This module says which
/// emls type proves which newtype, so the same bytes can be put to both
/// libraries and their answers compared, which is what epic mimid-xhtb
/// exists to do.
///
/// It is a mapping and a check, not a second set of wire types. Nothing
/// here holds a decoded emls value: a difference between the two
/// libraries shows up as one accepting bytes the other refuses, or as a
/// different re-encoding, and both are visible without keeping the
/// value.
pub mod codec {
    use ::emls_codec::{
        Decode, Encode,
        read::{ReadDecodeError, decode_from_read},
    };

    /// Why emls refused bytes that this crate's wire newtype holds or
    /// was offered.
    #[derive(Debug, thiserror::Error)]
    pub enum CodecError {
        /// emls could not decode the bytes, they were truncated, or
        /// re-encoding the value did not reproduce them.
        #[error("emls did not accept the bytes as a canonical {type_name}")]
        Refused {
            /// The emls type the bytes were offered to.
            type_name: &'static str,
            /// emls's own reason.
            #[source]
            source: ReadDecodeError,
        },
        /// emls decoded a value from the front of the bytes and left
        /// some over. A wire newtype holds one whole structure, so
        /// bytes after it are not part of it.
        #[error("emls decoded a {type_name} from the first {used} of {offered} bytes")]
        Trailing {
            /// The emls type the bytes were offered to.
            type_name: &'static str,
            /// How many bytes the value took.
            used: usize,
            /// How many were offered.
            offered: usize,
        },
    }

    /// The emls type that proves one of this crate's wire newtypes
    /// canonical.
    ///
    /// Implemented on the newtype rather than carried as a parameter so
    /// that the pairing is written once, here, and a caller comparing
    /// the two libraries names only the mimid type it already has.
    pub trait ProvedBy {
        /// emls's structure for the same RFC 9420 or draft definition.
        type Emls: Decode + Encode;

        /// Its name, for an error that says what the bytes were offered
        /// to.
        const EMLS_TYPE: &'static str;
    }

    /// Decodes `bytes` as the emls structure that proves `W`, requiring
    /// them to be exactly one canonical value.
    ///
    /// The byte budget is `bytes.len()`: the limit this decode needs is
    /// the input it was given, which is known here and not at compile
    /// time, so this takes the run-time limit of
    /// [`decode_from_read`] rather than the compile-time bound of
    /// `emls_codec`'s `TlsValue`. AGENTS.md asks for a limit computed
    /// from what it guards in preference to a fixed number, and the
    /// bytes in hand are what this one guards.
    ///
    /// emls checks canonicality itself: `decode_from_read` re-encodes
    /// every value and refuses input its encoding does not reproduce,
    /// which is the same rule [`crate::wire`] applies with OpenMLS.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError::Refused`] if emls does not accept the bytes
    /// as one canonical value of its type, and [`CodecError::Trailing`]
    /// if it accepts a value shorter than the bytes offered.
    pub fn canonical<W: ProvedBy>(bytes: &[u8]) -> Result<(), CodecError> {
        let mut reader = bytes;
        let decoded =
            decode_from_read::<W::Emls, _>(&mut reader, bytes.len()).map_err(|source| {
                CodecError::Refused {
                    type_name: W::EMLS_TYPE,
                    source,
                }
            })?;
        let used = decoded.bytes().len();
        if used != bytes.len() {
            return Err(CodecError::Trailing {
                type_name: W::EMLS_TYPE,
                used,
                offered: bytes.len(),
            });
        }
        Ok(())
    }

    /// Pairs a wire newtype with the emls structure for the same
    /// definition.
    macro_rules! proved_by {
        ($(#[$meta:meta])* $wire:ty => $emls:ty) => {
            $(#[$meta])*
            impl ProvedBy for $wire {
                type Emls = $emls;
                const EMLS_TYPE: &'static str = stringify!($emls);
            }
        };
    }

    proved_by! {
        /// RFC 9420 §6: `MLSMessage`.
        crate::wire::MLSMessage => ::emls::messages::MlsMessage
    }
    proved_by! {
        /// RFC 9420 §10: `KeyPackage`.
        crate::wire::KeyPackage => ::emls::messages::KeyPackage
    }
    proved_by! {
        /// RFC 9420 §12.4.3.1: `Welcome`.
        crate::wire::Welcome => ::emls::messages::Welcome
    }
    proved_by! {
        /// RFC 9420 §12.4.3.2: `GroupInfo`.
        crate::wire::GroupInfo => ::emls::messages::GroupInfo
    }
    proved_by! {
        /// RFC 9420 §7.1: `Credential`.
        crate::wire::Credential => ::emls::messages::Credential
    }
    proved_by! {
        /// RFC 9420 §7.2: `Capabilities`.
        crate::wire::Capabilities => ::emls::messages::Capabilities
    }
    proved_by! {
        /// RFC 9420 §12.4.3.1: `ExternalSender`.
        crate::wire::ExternalSender => ::emls::messages::ExternalSender
    }
    proved_by! {
        /// RFC 9420 §11.1: `RequiredCapabilities`.
        crate::wire::RequiredCapabilities => ::emls::messages::RequiredCapabilities
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ::emls::{
        emls_codec::Encode as _,
        messages::{
            Capabilities, CipherSuite, Credential, Extensions, KeyPackage, LeafNode,
            LeafNodeSourceData, Lifetime, ProtocolVersion,
        },
        state::{Changes, PartKey},
    };
    use rusqlite::Connection;
    use tls_codec::Deserialize as _;

    use super::{EmlsState, VersionConflict};
    use crate::{Error, backend::MlsState, identity::CIPHERSUITE, wire::KeyPackageRef};

    /// An open in-memory database with this backend's tables.
    fn state() -> (EmlsState, Connection) {
        let mut connection = Connection::open_in_memory().expect("in-memory database");
        let state = EmlsState::open(&mut connection).expect("open");
        (state, connection)
    }

    /// The `Version` part's value for `version`, as emls writes it: 8
    /// big-endian bytes.
    fn version_part(version: u64) -> (PartKey, Vec<u8>) {
        (PartKey::Version, version.to_be_bytes().to_vec())
    }

    /// A KeyPackage whose leaf carries `lifetime`, encoded as it is
    /// stored. Signed by nothing: this backend stores KeyPackages and
    /// reads their lifetimes, and verifying one is the member's job.
    fn key_package_bytes(lifetime: Lifetime) -> Vec<u8> {
        KeyPackage {
            version: ProtocolVersion::MLS10,
            cipher_suite: CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
            init_key: vec![1; 32],
            leaf_node: LeafNode {
                encryption_key: vec![2; 32],
                signature_key: vec![3; 32],
                credential: Credential::Basic {
                    identity: b"alice".to_vec(),
                },
                capabilities: Capabilities::default(),
                source: LeafNodeSourceData::KeyPackage(lifetime),
                extensions: Extensions::default(),
                signature: vec![4; 64],
            },
            extensions: Extensions::default(),
            signature: vec![5; 64],
        }
        .to_bytes()
        .expect("encode a KeyPackage")
    }

    /// A `KeyPackageRef` over a 32-byte hash of `byte`.
    fn key_package_ref(byte: u8) -> KeyPackageRef {
        let mut encoded = vec![32];
        encoded.extend_from_slice(&[byte; 32]);
        KeyPackageRef::tls_deserialize_exact(&encoded).expect("a 32-byte HashReference")
    }

    /// Opening a database that already holds these tables leaves them
    /// as they are, so a second `Store` over the same file works.
    #[test]
    fn open_is_idempotent() {
        let (_, mut connection) = state();
        EmlsState::open(&mut connection).expect("open a second time");
        let (state, _) = (EmlsState, ());
        assert!(
            state
                .group_ids(&connection, b"alice")
                .expect("read")
                .is_empty()
        );
    }

    /// Applying changes to the table leaves the same parts a caller
    /// that kept them in a map would hold.
    ///
    /// emls documents its part store by
    /// [`Changes::apply_to`](::emls::state::Changes::apply_to) over a
    /// `BTreeMap`, so this compares the SQL store against that rather
    /// than against an expectation written out here: a rule this
    /// backend got wrong shows up as a difference from emls's own
    /// answer, and a rule emls changes shows up too.
    #[test]
    fn the_table_holds_what_emls_says_a_part_store_holds() {
        let (state, connection) = state();
        let mut map: BTreeMap<PartKey, Vec<u8>> = BTreeMap::new();

        let create = Changes {
            put: vec![
                (PartKey::Core, b"core-v0".to_vec()),
                (PartKey::Epoch(0), b"epoch-0".to_vec()),
                (PartKey::GroupInfo, b"info-v0".to_vec()),
                version_part(7),
            ],
            erase: vec![],
            replace: true,
            base_version: None,
        };
        state
            .apply(&connection, b"alice", b"room", &create)
            .expect("write a new group");
        create.apply_to(&mut map);
        assert_eq!(state.parts(&connection, b"alice", b"room").unwrap(), map);

        // A commit: one part rewritten, one erased for forward secrecy,
        // one added, and the version advanced.
        let commit = Changes {
            put: vec![
                (PartKey::Core, b"core-v1".to_vec()),
                (PartKey::Epoch(1), b"epoch-1".to_vec()),
                version_part(8),
            ],
            erase: vec![PartKey::Epoch(0)],
            replace: false,
            base_version: Some(7),
        };
        state
            .apply(&connection, b"alice", b"room", &commit)
            .expect("write a commit");
        commit.apply_to(&mut map);
        assert_eq!(state.parts(&connection, b"alice", b"room").unwrap(), map);
        assert!(
            !map.contains_key(&PartKey::Epoch(0)),
            "the erased epoch must be gone from both, or this proves nothing"
        );

        // A resync: replace with a base version, which clears first.
        let resync = Changes {
            put: vec![(PartKey::Core, b"core-v2".to_vec()), version_part(9)],
            erase: vec![],
            replace: true,
            base_version: Some(8),
        };
        state
            .apply(&connection, b"alice", b"room", &resync)
            .expect("write a resync");
        resync.apply_to(&mut map);
        assert_eq!(state.parts(&connection, b"alice", b"room").unwrap(), map);
        assert_eq!(map.len(), 2, "replace must have cleared the earlier parts");
    }

    /// Changes prepared from a version the store has moved past are
    /// refused, rather than undoing the write that moved it.
    #[test]
    fn a_write_prepared_from_a_stale_version_is_refused() {
        let (state, connection) = state();
        state
            .apply(
                &connection,
                b"alice",
                b"room",
                &Changes {
                    put: vec![(PartKey::Core, b"core-v0".to_vec()), version_part(4)],
                    erase: vec![],
                    replace: true,
                    base_version: None,
                },
            )
            .expect("write a new group");

        let stale = Changes {
            put: vec![
                (PartKey::Core, b"from-the-other-task".to_vec()),
                version_part(5),
            ],
            erase: vec![],
            replace: false,
            base_version: Some(3),
        };
        let error = state
            .apply(&connection, b"alice", b"room", &stale)
            .expect_err("a stale write must be refused");
        let Error::StoreWrite(source) = &error else {
            panic!("expected StoreWrite, got {error:?}");
        };
        assert_eq!(
            source.downcast_ref::<VersionConflict>(),
            Some(&VersionConflict::Stale {
                expected: 3,
                stored: 4
            })
        );
        assert_eq!(
            state.parts(&connection, b"alice", b"room").unwrap()[&PartKey::Core],
            b"core-v0",
            "a refused write must leave the stored state alone"
        );
    }

    /// A whole new group cannot be written under a group ID this owner
    /// already holds (RFC 9420 §12.4.3.1).
    #[test]
    fn a_new_group_cannot_take_a_group_id_this_owner_holds() {
        let (state, connection) = state();
        let create = Changes {
            put: vec![(PartKey::Core, b"core-v0".to_vec()), version_part(1)],
            erase: vec![],
            replace: true,
            base_version: None,
        };
        state
            .apply(&connection, b"alice", b"room", &create)
            .expect("write a new group");
        let error = state
            .apply(&connection, b"alice", b"room", &create)
            .expect_err("a second new group under the same ID must be refused");
        let Error::StoreWrite(source) = &error else {
            panic!("expected StoreWrite, got {error:?}");
        };
        assert_eq!(
            source.downcast_ref::<VersionConflict>(),
            Some(&VersionConflict::GroupIdTaken)
        );
        // Another owner's group of the same ID is a different group.
        state
            .apply(&connection, b"bob", b"room", &create)
            .expect("another owner may hold the same group ID");
    }

    /// Two owners in one database see only their own parts, groups and
    /// KeyPackages.
    #[test]
    fn owners_do_not_see_each_other() {
        let (state, connection) = state();
        for owner in [b"alice".as_slice(), b"bob".as_slice()] {
            state
                .apply(
                    &connection,
                    owner,
                    b"room",
                    &Changes {
                        put: vec![(PartKey::Core, owner.to_vec()), version_part(1)],
                        erase: vec![],
                        replace: true,
                        base_version: None,
                    },
                )
                .expect("write");
        }
        assert_eq!(
            state.parts(&connection, b"alice", b"room").unwrap()[&PartKey::Core],
            b"alice"
        );
        assert_eq!(
            state.group_ids(&connection, b"alice").unwrap(),
            vec![b"room".to_vec()]
        );
        state
            .apply(
                &connection,
                b"bob",
                b"other",
                &Changes {
                    put: vec![(PartKey::Core, b"x".to_vec()), version_part(1)],
                    erase: vec![],
                    replace: true,
                    base_version: None,
                },
            )
            .expect("write");
        let mut bob = state.group_ids(&connection, b"bob").unwrap();
        bob.sort();
        assert_eq!(bob, vec![b"other".to_vec(), b"room".to_vec()]);
        assert_eq!(
            state.group_ids(&connection, b"alice").unwrap().len(),
            1,
            "bob's second group must not reach alice"
        );
    }

    /// A stored KeyPackage's lifetime is read from the KeyPackage
    /// itself, and deleting it by reference removes only that one.
    #[test]
    fn a_key_package_reports_the_lifetime_its_own_leaf_carries() {
        let (state, connection) = state();
        for (byte, not_before, not_after) in [(1u8, 100u64, 200u64), (2, 300, 400)] {
            connection
                .execute(
                    "INSERT INTO emls_key_packages (owner, reference, key_package) \
                     VALUES (?1, ?2, ?3)",
                    (
                        b"alice".as_slice(),
                        key_package_ref(byte).as_bytes(),
                        key_package_bytes(Lifetime {
                            not_before,
                            not_after,
                        }),
                    ),
                )
                .expect("insert");
        }
        let mut stored = state.key_packages(&connection, b"alice").expect("read");
        stored.sort_by_key(|k| k.not_before);
        assert_eq!(stored.len(), 2);
        assert_eq!((stored[0].not_before, stored[0].not_after), (100, 200));
        assert_eq!((stored[1].not_before, stored[1].not_after), (300, 400));
        assert_eq!(stored[0].reference, key_package_ref(1));

        state
            .delete_key_package(&connection, b"alice", &key_package_ref(1))
            .expect("delete");
        let left = state.key_packages(&connection, b"alice").expect("read");
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].reference, key_package_ref(2));

        // Deleting one that is not there is not an error.
        state
            .delete_key_package(&connection, b"alice", &key_package_ref(1))
            .expect("deleting an absent KeyPackage is not an error");
    }

    /// A KeyPackage row this backend did not write is reported as an
    /// unreadable store, not decoded as whatever it happens to parse as.
    #[test]
    fn a_key_package_that_does_not_decode_is_a_read_error() {
        let (state, connection) = state();
        connection
            .execute(
                "INSERT INTO emls_key_packages (owner, reference, key_package) \
                 VALUES (?1, ?2, ?3)",
                (
                    b"alice".as_slice(),
                    key_package_ref(1).as_bytes(),
                    b"not a KeyPackage".as_slice(),
                ),
            )
            .expect("insert");
        assert!(matches!(
            state.key_packages(&connection, b"alice"),
            Err(Error::StoreRead(_))
        ));
    }

    /// Changes that change nothing are a no-op, version check included:
    /// emls gives them no base version, and they must not be read as a
    /// new group.
    #[test]
    fn empty_changes_write_nothing_and_are_not_a_new_group() {
        let (state, connection) = state();
        state
            .apply(
                &connection,
                b"alice",
                b"room",
                &Changes {
                    put: vec![(PartKey::Core, b"core".to_vec()), version_part(1)],
                    erase: vec![],
                    replace: true,
                    base_version: None,
                },
            )
            .expect("write a new group");
        state
            .apply(&connection, b"alice", b"room", &Changes::default())
            .expect("empty changes over a stored group must not be refused");
        assert_eq!(
            state.parts(&connection, b"alice", b"room").unwrap().len(),
            2
        );
    }

    /// Both backends name RFC 9420 suite 1 with the code point mimid
    /// fixes, so the ciphersuite survives the move between them.
    ///
    /// mimid fixes one suite, and the two libraries spell its constant
    /// differently (`Ed25519` against `ED25519`). The code point is what
    /// goes on the wire, and it is what a KeyPackage one backend wrote
    /// and the other reads is required to agree on, so that is what this
    /// compares rather than the names.
    #[test]
    fn both_backends_fix_the_same_ciphersuite() {
        assert_eq!(
            emls::messages::CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519.0,
            u16::from(CIPHERSUITE),
            "emls and OpenMLS disagree on RFC 9420 suite 1's code point"
        );
        assert_eq!(u16::from(CIPHERSUITE), 1, "mimid is fixed to suite 1");
    }
}
