//! The emls backend (bead mimid-xhtb.3), compiled in every build.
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
//! ([`EmlsState`], bead mimid-xhtb.3.2), a codec bridge ([`codec`], bead
//! mimid-xhtb.3.3) and the views mimid's policy checks read a group
//! through ([`view`], bead mimid-xhtb.3.4.1), but no member, so there is
//! nothing to associate the types of [`super::Mls`] with. The observer
//! and the member are beads mimid-xhtb.3.4.2 and mimid-xhtb.3.5.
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

/// What mimid's policy checks read out of an emls group: the leaves,
/// the GroupContext and the dictionaries on both (bead mimid-xhtb.3.4.1).
///
/// # Why this is a projection and not a borrow of emls's own types
///
/// The OpenMLS backend implements [`super::LeafView`] and the rest on
/// the library's own types, borrowed straight out of the group. That is
/// not available here, and the reason is one method:
/// [`credential_content`](super::CredentialView::credential_content),
/// which returns the credential's bytes *as received*, because mimid
/// signs and hashes what it was given and never a re-encoding
/// (AGENTS.md). OpenMLS keeps those bytes — its `Credential` is a type
/// code and an opaque `serialized_content` it never looks inside. emls
/// keeps the decoded value instead: its
/// `Credential` is an enum of `Basic`, `X509` and `Other`, and neither
/// its `LeafNode` nor its `PublicTree` retains the encoding any of them
/// came from. So there are no received bytes here to borrow, and a
/// re-encoding cannot be returned as a `&[u8]` from `&self` because it
/// is a temporary. Something has to own it, and that is this module.
///
/// # Why a re-encoding is the received bytes here
///
/// The guarantee changes shape, and it is worth being exact about how.
/// On OpenMLS it is *we kept them*. Here it is *the decoder refuses
/// anything else*: emls's `messages` module documents its decoding as
/// lossless, re-encoding any value it decoded to exactly the input
/// bytes, and names computing signatures and hashes over received
/// structures by re-encoding as what that is for. It is not a claim
/// made only in prose, either. Every value emls reads through
/// `emls_codec`'s `read` is re-encoded during decoding and refused if
/// the encoding does not reproduce the input, which bead mimid-xhtb.3.3
/// put to all 21 MLS working-group vectors
/// (`crates/mimi-mls/tests/wire_emls.rs`).
///
/// # Where that guarantee holds, exactly
///
/// It is the `read` module's, not every entry point's, and the
/// distinction is load-bearing rather than pedantic (the emls agent,
/// 2026-12-31). `check_canonical` lives only in
/// `emls-codec/src/read.rs`; `decode_exact` decodes and requires full
/// consumption and never re-encodes, so it accepts a non-canonical
/// encoding and returns a value that re-encodes to different bytes.
///
/// So a re-encoding is the received bytes only where the value came
/// from the `read` path. [`codec::canonical`] uses
/// `decode_from_read` and is on the right side of that line. This
/// module's own `decode_exact` calls are not, and each is sound for
/// its own reason rather than by this guarantee: `credential_parts`
/// parses a length prefix off an encoding emls has just produced, and
/// `external_senders_of`'s bytes are read for a credential type code
/// and never signed.
///
/// # The one dependency, and where it stands
///
/// What this module cannot see is which entry point emls used to build
/// the `LeafNode` it is handed, and so whether `credential.to_bytes()`
/// reproduces what arrived.
///
/// `check_canonical` lives only in `emls-codec`'s `read` module, and
/// `decode_from_read` appears nowhere in emls's own library source:
/// every decode emls does internally is `decode_exact`. The check also
/// does not propagate inward through opaque extension data, which is
/// where leaves come from. `Extensions::decode_ext`
/// (`messages/extension.rs:52`) runs `decode_exact` over an
/// extension's `extension_data`, and that is how a `ratchet_tree`
/// extension becomes `LeafNode`s; decoding the outer `GroupInfo`
/// through `decode_from_read` re-encodes and compares the outer value
/// only, where `extension_data` is opaque `Bytes` that reproduces
/// verbatim, so the check passes without looking inside. There is
/// therefore no entry point mimid can pick that puts a *checked*
/// guarantee on a leaf's credential.
///
/// It does not need one. `emls/tests/messages.rs` takes each
/// `messages.json` vector's received bytes, decodes with
/// `decode_exact`, re-encodes and requires the input back, over 300
/// cases, and `RatchetTree` and `LeafNode` are among the structures it
/// does this to. That is the same operation as the inner decode above,
/// so the slice path is proven lossless over the working-group corpus
/// (verified here by reading that test, 2026-12-31).
///
/// Say it at that strength and no higher. Only the `read` path is
/// lossless *by construction*. The slice path is **proven over the WG
/// corpus, with non-minimal encodings rejected at the `Reader`** (RFC
/// 9420 §2.1.2). What is not established is that no `Decode` impl
/// anywhere would normalise some input outside that corpus. This is
/// the same standard of evidence mimid accepted when bead
/// mimid-xhtb.3.3 checked 21 vectors itself, so Mark's decision of
/// 2026-12-27 stands.
///
/// # The residual: mimid's own credential type is not in that corpus
///
/// `messages.json` carries basic and x509 credentials. mimid's
/// did:webvh credential (`0xF013` by default, and an operator may set
/// another value) appears in no working-group vector, so nothing above
/// covers the arm mimid actually ships.
///
/// Inspection says it is the safe arm: an add-on type decodes to
/// `Credential::Other { credential_type, body }` with `body` the
/// opaque taken verbatim, length header included, so re-encoding
/// writes back what it read and there is nothing parsed that could
/// normalise. That is reasoning, not a test, and bead mimid-xhtb.3.8
/// holds the test.
///
/// It cannot be written yet, which is why it is a bead and not a line
/// of code here: against the pinned emls 0.4.0 an unregistered
/// credential type is *refused* at decode rather than kept as an
/// opaque, so there is no way to round-trip one until either the
/// release carrying emls's `e04ca35` lands or mimid can build a
/// Registry and register a parser (bead mimid-xhtb.3.4.3).
///
/// Nothing is exposed meanwhile: `Group::new` is constructed only from
/// this module's own tests, checked 2026-12-31.
pub mod view {
    use std::collections::BTreeMap;

    use ::emls::{
        messages::{Bytes, Credential, ExtensionType, Extensions, ExternalSender, LeafNode},
        tree::PublicTree,
    };
    use ::emls_codec::{Encode as _, decode_exact};
    use ::emls_extensions::AppDataDictionary;

    use crate::{
        ComponentId,
        backend::{AppData, ContextView, CredentialView, GroupView, LeafView},
    };

    /// One leaf of an emls tree, as [`LeafView`] reads it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Leaf {
        /// The leaf's `signature_key` octets.
        signature_key: Vec<u8>,
        /// The leaf's HPKE `encryption_key` octets, which
        /// [`GroupView::encryption_keys`] reports rather than this trait.
        encryption_key: Vec<u8>,
        /// The credential's type code.
        credential_type: u16,
        /// The credential's content, as [`credential_parts`] takes it
        /// apart.
        credential_content: Vec<u8>,
        /// The `proposal_type`s the leaf's `capabilities` list, which
        /// RFC 9420 §7.2 makes the ones beyond the defaults.
        proposals: Vec<u16>,
        /// The leaf's `app_data_dictionary`, empty where it has none or
        /// one that does not decode.
        app_data: BTreeMap<ComponentId, Vec<u8>>,
    }

    impl Leaf {
        /// The view over `leaf`.
        #[must_use]
        pub fn new(leaf: &LeafNode) -> Self {
            let (credential_type, credential_content) = credential_parts(&leaf.credential);
            Self {
                signature_key: leaf.signature_key.clone(),
                encryption_key: leaf.encryption_key.clone(),
                credential_type,
                credential_content,
                proposals: leaf.capabilities.proposals.iter().map(|p| p.0).collect(),
                app_data: app_data_of(&leaf.extensions),
            }
        }
    }

    impl AppData for Leaf {
        fn app_data(&self, component_id: ComponentId) -> Option<&[u8]> {
            self.app_data.get(&component_id).map(Vec::as_slice)
        }

        fn app_data_ids(&self) -> Vec<ComponentId> {
            self.app_data.keys().copied().collect()
        }
    }

    impl CredentialView for Leaf {
        fn credential_type(&self) -> u16 {
            self.credential_type
        }

        fn credential_content(&self) -> &[u8] {
            &self.credential_content
        }
    }

    impl LeafView for Leaf {
        fn signature_key(&self) -> &[u8] {
            &self.signature_key
        }

        fn supports_proposal_type(&self, proposal_type: u16) -> bool {
            self.proposals.contains(&proposal_type)
        }
    }

    /// A GroupContext's extensions, as [`ContextView`] reads them.
    ///
    /// Separate from [`Group`] for the reason [`ContextView`] is separate
    /// from [`GroupView`]: a staged Commit's resulting context and a
    /// GroupInfo a joiner is checking have one of these and no tree.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Context {
        /// The extensions, as received: emls keeps every extension's
        /// `extension_data` opaque, known types included, so these are
        /// the bytes and not a re-encoding.
        extensions: Extensions,
        /// The `external_senders` entries, each re-encoded.
        external_senders: Vec<Vec<u8>>,
        /// The GroupContext's `app_data_dictionary`, empty where it has
        /// none or one that does not decode.
        app_data: BTreeMap<ComponentId, Vec<u8>>,
    }

    impl Context {
        /// The view over `extensions`, a GroupContext's.
        #[must_use]
        pub fn new(extensions: &Extensions) -> Self {
            Self {
                extensions: extensions.clone(),
                external_senders: external_senders_of(extensions),
                app_data: app_data_of(extensions),
            }
        }
    }

    impl AppData for Context {
        fn app_data(&self, component_id: ComponentId) -> Option<&[u8]> {
            self.app_data.get(&component_id).map(Vec::as_slice)
        }

        fn app_data_ids(&self) -> Vec<ComponentId> {
            self.app_data.keys().copied().collect()
        }
    }

    impl ContextView for Context {
        fn external_senders(&self) -> Vec<Vec<u8>> {
            self.external_senders.clone()
        }

        fn group_extension(&self, extension_type: u16) -> Option<&[u8]> {
            self.extensions.get(ExtensionType(extension_type))
        }
    }

    /// An emls group's tree and GroupContext, as [`GroupView`] reads them.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Group {
        /// The non-blank leaves with their indices, ascending, as
        /// emls's tree yields them.
        leaves: Vec<(u32, Leaf)>,
        /// The GroupContext's extensions.
        context: Context,
    }

    impl Group {
        /// The view over `tree` and the GroupContext extensions
        /// `extensions`.
        ///
        /// The two rather than a
        /// [`GroupState`](::emls::state::GroupState), which holds both,
        /// because a joiner checks a ratchet tree against a GroupInfo's
        /// context before there is any state to hold them.
        #[must_use]
        pub fn new(tree: &PublicTree, extensions: &Extensions) -> Self {
            Self {
                leaves: tree
                    .leaves()
                    .map(|(index, leaf)| (index.0, Leaf::new(leaf)))
                    .collect(),
                context: Context::new(extensions),
            }
        }
    }

    impl AppData for Group {
        fn app_data(&self, component_id: ComponentId) -> Option<&[u8]> {
            self.context.app_data(component_id)
        }

        fn app_data_ids(&self) -> Vec<ComponentId> {
            self.context.app_data_ids()
        }
    }

    impl ContextView for Group {
        fn external_senders(&self) -> Vec<Vec<u8>> {
            self.context.external_senders()
        }

        fn group_extension(&self, extension_type: u16) -> Option<&[u8]> {
            self.context.group_extension(extension_type)
        }
    }

    impl GroupView for Group {
        fn leaf(&self, index: u32) -> Option<&dyn LeafView> {
            let at = self
                .leaves
                .binary_search_by_key(&index, |(at, _)| *at)
                .ok()?;
            self.leaves.get(at).map(|(_, leaf)| leaf as &dyn LeafView)
        }

        fn leaves(&self) -> Vec<(u32, &dyn LeafView)> {
            self.leaves
                .iter()
                .map(|(index, leaf)| (*index, leaf as &dyn LeafView))
                .collect()
        }

        fn encryption_keys(&self) -> Vec<(u32, Vec<u8>)> {
            self.leaves
                .iter()
                .map(|(index, leaf)| (*index, leaf.encryption_key.clone()))
                .collect()
        }
    }

    /// `credential`'s type code and the content [`CredentialView`]
    /// promises: the bytes after `credential_type`, with the length of
    /// the `select` stripped.
    ///
    /// One path for all three of emls's variants, by re-encoding the
    /// whole credential and reading it as OpenMLS models one: a type
    /// code and an `opaque<V>` body. That is not a convenience. It is
    /// the only way the two backends can be required to answer the same
    /// thing, because OpenMLS has no other model of a credential — it
    /// decodes every credential, known type or not, as those two fields
    /// — and `credential_content`'s contract is written in those terms.
    /// For `basic` the body is `identity<V>`, so the content is the
    /// identity; for `x509` it is `Certificate chain<V>`, so the content
    /// is the chain without its length, which is what
    /// `x509::X509Credential::from_content` parses.
    ///
    /// An empty content where there should be bytes is possible twice,
    /// and both fail closed: a credential too large to re-encode, which
    /// one emls decoded cannot be, and a credential whose body is not an
    /// `opaque<V>`. The second is reachable only for an add-on type
    /// whose registered emls parser reads some other shape, which is
    /// also a credential OpenMLS could not have read at all.
    fn credential_parts(credential: &Credential) -> (u16, Vec<u8>) {
        /// The width of the leading `credential_type`, a `uint16`.
        const TYPE_CODE: usize = size_of::<u16>();

        let content = credential
            .to_bytes()
            .ok()
            .and_then(|encoded| decode_exact::<Bytes>(encoded.get(TYPE_CODE..)?).ok());
        (credential.credential_type().0, content.unwrap_or_default())
    }

    /// The `external_senders` entries of `extensions`, each re-encoded,
    /// or none where there is no such extension or it does not decode.
    ///
    /// Re-encoded because [`ContextView::external_senders`] is defined
    /// that way, which is OpenMLS's restriction and not emls's: emls's
    /// `ExternalSender` has a public `signature_key` and `credential`
    /// and could be taken apart here. One trait serves both backends
    /// and OpenMLS cannot offer the parts, so this re-encodes to match.
    ///
    /// Sound despite `decode_exact` not checking canonicality (see the
    /// module's note on where losslessness holds), because these bytes
    /// are never signed or hashed: their one production reader takes a
    /// credential type code out of them, and a canonical re-encoding
    /// carries the same type code as the bytes it came from.
    fn external_senders_of(extensions: &Extensions) -> Vec<Vec<u8>> {
        extensions
            .get(ExtensionType::EXTERNAL_SENDERS)
            .and_then(|data| decode_exact::<Vec<ExternalSender>>(data).ok())
            .unwrap_or_default()
            .iter()
            .filter_map(|sender| sender.to_bytes().ok())
            .collect()
    }

    /// The `app_data_dictionary` of `extensions` (mls-extensions-11 §5),
    /// empty where there is none or one that does not decode.
    ///
    /// Empty rather than an error because that is mimid's rule for an
    /// untrusted list: one member's malformed dictionary must not become
    /// a refusal for the group ([`AppData`]).
    fn app_data_of(extensions: &Extensions) -> BTreeMap<ComponentId, Vec<u8>> {
        AppDataDictionary::from_extensions(extensions)
            .ok()
            .flatten()
            .map(|dictionary| {
                dictionary
                    .0
                    .into_iter()
                    .map(|(id, data)| (id.0, data))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[cfg(test)]
    mod tests {
        // emls's ComponentId, aliased: `ComponentId` in this module is
        // the crate's own, which is the u16 the views report.
        use ::emls::messages::{
            Capabilities, Certificate, ComponentId as EmlsComponentId, Extension,
            LeafNodeSourceData, Lifetime, Node, ProposalType, RatchetTree,
        };
        use tls_codec::Deserialize as _;

        use super::*;

        /// The `app_data_dictionary` extension holding `entries`.
        fn dictionary(entries: &[(u16, &[u8])]) -> Extension {
            AppDataDictionary(
                entries
                    .iter()
                    .map(|(id, data)| (EmlsComponentId(*id), data.to_vec()))
                    .collect(),
            )
            .to_extension()
            .expect("encode a dictionary")
        }

        /// A leaf with `credential`, keys derived from `seed` so two
        /// leaves differ, the proposal types `proposals` and the
        /// extensions `extensions`.
        fn leaf_node(
            seed: u8,
            credential: Credential,
            proposals: &[u16],
            extensions: Vec<Extension>,
        ) -> LeafNode {
            LeafNode {
                encryption_key: vec![seed; 32],
                signature_key: vec![seed.wrapping_add(128); 32],
                credential,
                capabilities: Capabilities {
                    proposals: proposals.iter().map(|p| ProposalType(*p)).collect(),
                    ..Capabilities::default()
                },
                source: LeafNodeSourceData::KeyPackage(Lifetime {
                    not_before: 0,
                    not_after: u64::MAX,
                }),
                extensions: Extensions(extensions),
                signature: vec![seed; 64],
            }
        }

        /// A basic credential naming `identity`.
        fn basic(identity: &[u8]) -> Credential {
            Credential::Basic {
                identity: identity.to_vec(),
            }
        }

        /// The tree `nodes` make, taken the way one arrives: encoded as
        /// a `ratchet_tree` extension body, decoded, and required to
        /// re-encode to the same bytes.
        fn tree_of(nodes: Vec<Option<Node>>) -> PublicTree {
            let encoded = RatchetTree(nodes)
                .to_bytes()
                .expect("encode a ratchet tree");
            let decoded: RatchetTree = decode_exact(&encoded).expect("decode a ratchet tree");
            assert_eq!(
                decoded.to_bytes().expect("re-encode"),
                encoded,
                "emls's ratchet tree codec is lossless"
            );
            PublicTree::from_message(&decoded).expect("a complete tree")
        }

        /// A ratchet tree of a leaf, a blank and a parent is the same
        /// bytes for emls and for OpenMLS, in both directions.
        ///
        /// The blank is the point: a blank node is the null optional,
        /// one zero byte, and getting its presence flag wrong would
        /// shift every node after it while still decoding.
        ///
        /// Moved here from mimid's own `RatchetTree`, which emls's
        /// replaced (bead mimid-xhtb.11.6.3). The oracle is what gives
        /// the test its value, so it outlives the type it was written
        /// for.
        #[test]
        fn a_ratchet_tree_is_the_same_bytes_as_openmls_reads() {
            let tree = RatchetTree(vec![
                Some(Node::Leaf(Box::new(leaf_node(
                    1,
                    basic(b"alice"),
                    &[],
                    Vec::new(),
                )))),
                None,
                Some(Node::Parent(Box::new(::emls::messages::ParentNode {
                    encryption_key: vec![9; 32],
                    parent_hash: vec![8; 32],
                    unmerged_leaves: vec![::emls::tree::LeafIndex(0), ::emls::tree::LeafIndex(2)],
                }))),
            ]);
            let mine = tree.to_bytes().expect("encode");

            let theirs = openmls::treesync::RatchetTreeIn::tls_deserialize_exact(&mine)
                .expect("OpenMLS reads the tree emls wrote");
            assert_eq!(
                tls_codec::Serialize::tls_serialize_detached(&theirs).expect("re-encode"),
                mine,
                "and writes the same bytes back"
            );
            let back: RatchetTree = decode_exact(&mine).expect("and emls reads its own");
            assert_eq!(back, tree);
        }

        /// RFC 9420 §8.1: `NodeType` is `reserved(0)`, `leaf(1)`,
        /// `parent(2)`. It governs a `select`, so anything else is
        /// refused rather than skipped.
        #[test]
        fn a_node_type_outside_the_select_is_refused() {
            let parent = ::emls::messages::ParentNode {
                encryption_key: vec![9; 32],
                parent_hash: vec![8; 32],
                unmerged_leaves: Vec::new(),
            };
            let good = RatchetTree(vec![Some(Node::Parent(Box::new(parent.clone())))])
                .to_bytes()
                .expect("encode");

            // The parent's body runs to the end, and `node_type` is the
            // byte before it.
            let type_at = good.len() - parent.to_bytes().expect("encode").len() - 1;
            assert_eq!(good[type_at], 2, "the parent node_type sits here");

            for bad in [0u8, 3, 255] {
                let mut encoded = good.clone();
                encoded[type_at] = bad;
                assert!(
                    decode_exact::<RatchetTree>(&encoded).is_err(),
                    "node_type {bad} must be refused"
                );
            }
        }

        /// A leaf's view answers every question from the leaf it was
        /// built from.
        #[test]
        fn a_leaf_reports_what_its_leaf_node_carries() {
            let node = leaf_node(
                7,
                basic(b"mimi://a.example/u/alice"),
                &[0xf00d],
                vec![dictionary(&[(3, b"three"), (1, b"one")])],
            );
            let leaf = Leaf::new(&node);

            assert_eq!(leaf.signature_key(), &[135; 32]);
            assert_eq!(leaf.credential_type(), 1);
            assert_eq!(leaf.credential_content(), b"mimi://a.example/u/alice");
            assert!(leaf.supports_proposal_type(0xf00d));
            assert!(!leaf.supports_proposal_type(0xf00e));
            assert_eq!(leaf.app_data(1), Some(&b"one"[..]));
            assert_eq!(leaf.app_data(3), Some(&b"three"[..]));
            assert_eq!(leaf.app_data(2), None);
            // Ascending, which is the dictionary's own order.
            assert_eq!(leaf.app_data_ids(), vec![1, 3]);
        }

        /// A `basic` credential's content is the identity, which is what
        /// OpenMLS reports for the same bytes.
        #[test]
        fn a_basic_credentials_content_is_what_openmls_reads() {
            let credential = basic(b"mimi://a.example/u/alice");
            let encoded = credential.to_bytes().expect("encode");
            let openmls = ::openmls::prelude::Credential::tls_deserialize_exact(&encoded)
                .expect("OpenMLS reads the credential emls wrote");

            let (credential_type, content) = credential_parts(&credential);

            assert_eq!(content, b"mimi://a.example/u/alice");
            assert_eq!(content, openmls.serialized_content());
            assert_eq!(credential_type, u16::from(openmls.credential_type()));
        }

        /// An `x509` credential's content is the chain without its
        /// length, which is what OpenMLS reports for the same bytes and
        /// what `x509::X509Credential::from_content` parses.
        #[test]
        fn an_x509_credentials_content_is_what_openmls_reads() {
            let credential = Credential::X509 {
                certificates: vec![
                    Certificate {
                        cert_data: b"leaf der".to_vec(),
                    },
                    Certificate {
                        cert_data: b"issuer der".to_vec(),
                    },
                ],
            };
            let encoded = credential.to_bytes().expect("encode");
            let openmls = ::openmls::prelude::Credential::tls_deserialize_exact(&encoded)
                .expect("OpenMLS reads the credential emls wrote");

            let (credential_type, content) = credential_parts(&credential);

            assert_eq!(credential_type, 2);
            assert_eq!(content, openmls.serialized_content());
            // Each certificate with its own length, and no length over
            // the pair of them.
            assert_eq!(content, b"\x08leaf der\x0aissuer der");
        }

        /// The type and content a credential view reports re-encode to
        /// the bytes the credential was decoded from.
        ///
        /// This is the property the whole projection rests on: emls
        /// keeps no received bytes, so `credential_content` is a
        /// re-encoding, and it is the received bytes only because emls
        /// refuses to decode anything its re-encoding would not
        /// reproduce.
        #[test]
        fn the_type_and_content_re_encode_to_the_credential_received() {
            for received in [
                basic(b"").to_bytes().expect("encode"),
                basic(b"mimi://a.example/u/alice")
                    .to_bytes()
                    .expect("encode"),
                Credential::X509 {
                    certificates: vec![Certificate {
                        cert_data: vec![0xab; 300],
                    }],
                }
                .to_bytes()
                .expect("encode"),
            ] {
                let decoded: Credential = decode_exact(&received).expect("emls reads it");
                let (credential_type, content) = credential_parts(&decoded);

                let mut rebuilt = credential_type.to_be_bytes().to_vec();
                rebuilt.extend_from_slice(&content.to_bytes().expect("encode the content"));

                assert_eq!(rebuilt, received);
            }
        }

        /// A credential whose body is not an `opaque<V>` reports no
        /// content rather than the wrong content.
        ///
        /// Unreachable through emls today, which has no registered
        /// parser for an add-on credential type, and built here by hand
        /// so the fail-closed branch of `credential_parts` is covered
        /// before one exists.
        #[test]
        fn a_credential_body_that_is_not_opaque_reports_no_content() {
            let credential = Credential::Other {
                credential_type: ::emls::messages::CredentialType(0x0bad),
                // A length that claims more than the body holds.
                body: vec![0x40, 0xff, 1, 2, 3],
            };

            assert_eq!(credential_parts(&credential), (0x0bad, Vec::new()));
        }

        /// The tree's leaves come back in index order with the blanks
        /// left out, and each index names its own leaf.
        #[test]
        fn the_tree_reports_its_leaves_in_order_with_blanks_left_out() {
            let tree = tree_of(vec![
                Some(Node::Leaf(Box::new(leaf_node(
                    0,
                    basic(b"alice"),
                    &[],
                    vec![],
                )))),
                None,
                None,
                None,
                Some(Node::Leaf(Box::new(leaf_node(
                    2,
                    basic(b"carol"),
                    &[],
                    vec![],
                )))),
            ]);
            let group = Group::new(&tree, &Extensions::default());

            let leaves = group.leaves();
            assert_eq!(
                leaves.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
                vec![0, 2],
                "leaf 1 is blank"
            );
            assert_eq!(leaves[0].1.credential_content(), b"alice");
            assert_eq!(leaves[1].1.credential_content(), b"carol");

            assert_eq!(
                group.leaf(0).expect("leaf 0").credential_content(),
                b"alice"
            );
            assert_eq!(
                group.leaf(2).expect("leaf 2").credential_content(),
                b"carol"
            );
            assert!(group.leaf(1).is_none(), "leaf 1 is blank");
            assert!(group.leaf(3).is_none(), "the tree holds four leaf slots");
            assert!(group.leaf(u32::MAX).is_none());
        }

        /// Every leaf's encryption key comes back with its index, which
        /// is how the one caller tells a leaf that was replaced from one
        /// that was not.
        #[test]
        fn encryption_keys_report_the_key_of_every_leaf() {
            let tree = tree_of(vec![
                Some(Node::Leaf(Box::new(leaf_node(
                    1,
                    basic(b"alice"),
                    &[],
                    vec![],
                )))),
                None,
                Some(Node::Leaf(Box::new(leaf_node(
                    2,
                    basic(b"bob"),
                    &[],
                    vec![],
                )))),
            ]);
            let group = Group::new(&tree, &Extensions::default());

            assert_eq!(
                group.encryption_keys(),
                vec![(0, vec![1; 32]), (1, vec![2; 32])]
            );
        }

        /// The context reports its `external_senders` entries encoded,
        /// an extension body as received, and its own dictionary rather
        /// than any leaf's.
        #[test]
        fn the_context_reports_external_senders_and_an_extension_body() {
            let senders = vec![
                ExternalSender {
                    signature_key: vec![9; 32],
                    credential: basic(b"mimi://a.example/hub"),
                },
                ExternalSender {
                    signature_key: vec![8; 32],
                    credential: basic(b"mimi://b.example/hub"),
                },
            ];
            let extensions = Extensions(vec![
                Extension {
                    extension_type: ExtensionType::EXTERNAL_SENDERS,
                    extension_data: senders.to_bytes().expect("encode the senders"),
                },
                Extension {
                    extension_type: ExtensionType(crate::wire::REQUIRED_WIRE_FORMATS_EXTENSION),
                    extension_data: b"the body mimid wrote".to_vec(),
                },
                dictionary(&[(5, b"five")]),
            ]);
            let context = Context::new(&extensions);

            assert_eq!(
                context.external_senders(),
                senders
                    .iter()
                    .map(|sender| sender.to_bytes().expect("encode"))
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                context.group_extension(crate::wire::REQUIRED_WIRE_FORMATS_EXTENSION),
                Some(&b"the body mimid wrote"[..])
            );
            assert_eq!(context.group_extension(0xdead), None);
            assert_eq!(context.app_data(5), Some(&b"five"[..]));
            assert_eq!(context.app_data_ids(), vec![5]);
        }

        /// A context with no `external_senders` extension has no
        /// entries, and one whose extension does not decode has none
        /// either.
        #[test]
        fn external_senders_that_do_not_decode_read_as_none() {
            assert!(
                Context::new(&Extensions::default())
                    .external_senders()
                    .is_empty()
            );
            assert!(
                Context::new(&Extensions(vec![Extension {
                    extension_type: ExtensionType::EXTERNAL_SENDERS,
                    extension_data: vec![0xff; 3],
                }]))
                .external_senders()
                .is_empty()
            );
        }

        /// A malformed `app_data_dictionary` reads as having no
        /// entries, on a leaf and on a context alike, because one
        /// member's bad leaf must not become a refusal for the group.
        #[test]
        fn a_malformed_app_data_dictionary_reads_as_empty() {
            // Entries out of order, which mls-extensions-11 §5 forbids.
            let mut unsorted = Vec::new();
            for (id, data) in [(3u16, &b"three"[..]), (1, &b"one"[..])] {
                unsorted.extend_from_slice(&id.to_be_bytes());
                unsorted.push(u8::try_from(data.len()).expect("short"));
                unsorted.extend_from_slice(data);
            }
            let mut body = vec![u8::try_from(unsorted.len()).expect("short")];
            body.extend_from_slice(&unsorted);
            let malformed = Extension {
                extension_type: ::emls_extensions::APP_DATA_DICTIONARY,
                extension_data: body,
            };

            let sorted = dictionary(&[(1, b"one"), (3, b"three")]);
            assert_ne!(
                malformed.extension_data, sorted.extension_data,
                "the malformed dictionary is the unsorted one, not the same bytes"
            );

            let leaf = Leaf::new(&leaf_node(0, basic(b"alice"), &[], vec![malformed.clone()]));
            assert_eq!(leaf.app_data_ids(), Vec::<ComponentId>::new());
            assert_eq!(leaf.app_data(1), None);

            let context = Context::new(&Extensions(vec![malformed]));
            assert_eq!(context.app_data_ids(), Vec::<ComponentId>::new());
            assert_eq!(context.app_data(1), None);
        }

        /// A group answers the context's questions as the context does,
        /// which is what lets one check run over a group and over a
        /// staged Commit's resulting context alike.
        #[test]
        fn a_group_answers_for_its_context() {
            let extensions = Extensions(vec![
                Extension {
                    extension_type: ExtensionType(crate::wire::REQUIRED_WIRE_FORMATS_EXTENSION),
                    extension_data: b"the body mimid wrote".to_vec(),
                },
                dictionary(&[(5, b"five")]),
            ]);
            let tree = tree_of(vec![Some(Node::Leaf(Box::new(leaf_node(
                0,
                basic(b"alice"),
                &[],
                vec![dictionary(&[(6, b"the leaf's, not the group's")])],
            ))))]);
            let group = Group::new(&tree, &extensions);
            let context = Context::new(&extensions);

            assert_eq!(group.app_data_ids(), context.app_data_ids());
            assert_eq!(group.app_data(5), context.app_data(5));
            assert_eq!(group.app_data(6), None, "the dictionary is the context's");
            assert_eq!(group.external_senders(), context.external_senders());
            assert_eq!(
                group.group_extension(crate::wire::REQUIRED_WIRE_FORMATS_EXTENSION),
                context.group_extension(crate::wire::REQUIRED_WIRE_FORMATS_EXTENSION)
            );
        }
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
