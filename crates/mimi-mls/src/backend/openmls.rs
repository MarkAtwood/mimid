//! OpenMLS behind [`super::Mls`] (bead mimid-xhtb.2).
//!
//! The library this crate was written on and the one every build uses
//! today ([`crate::DefaultBackend`]). It keeps its state in the caller's
//! SQLite database as `openmls_*` tables, through
//! `openmls_sqlite_storage`, and runs its crypto through RustCrypto.

use ::openmls::prelude::OpenMlsProvider;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};

use super::{Mls, MlsState};
use crate::{Connection, Error, store::StoredKeyPackage, wire::KeyPackageRef};

/// Serializes OpenMLS storage entities as JSON.
#[derive(Default)]
pub(crate) struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// The OpenMLS provider: RustCrypto for crypto and randomness, SQLite for
/// storage. Kept private so OpenMLS traits stay out of the public API
/// (bead mimid-hehk.18).
///
/// It borrows the store's connection and is made for each use
/// ([`OpenMlsState::provider`]), so the connection stays the store's own
/// and the caller can run its own statements and transactions on it
/// ([`crate::StoreOf::connection`]): openmls_sqlite_storage opens no
/// transaction of its own, so OpenMLS's writes join the caller's, as
/// [`MlsState`] requires. A `&Connection` is not `Send` (`Connection` is
/// not `Sync`); the provider never outlives the synchronous call that
/// made it.
pub(crate) struct Provider<'a> {
    crypto: &'a RustCrypto,
    storage: SqliteStorageProvider<JsonCodec, &'a Connection>,
}

impl<'a> OpenMlsProvider for Provider<'a> {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, &'a Connection>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        self.crypto
    }
}

/// OpenMLS, the MLS library this build uses.
///
/// Named only to compare backends; [`crate::Store`] and the other
/// aliases already mean this one.
#[derive(Debug)]
#[non_exhaustive]
pub struct OpenMls;

impl Mls for OpenMls {
    type State = OpenMlsState;
}

/// OpenMLS's state in the caller's database: its `openmls_*` and `vc_*`
/// tables, its migration history, and the RustCrypto provider its
/// operations run through.
///
/// A caller keeps its own tables in the same database and leaves these to
/// OpenMLS ([`crate::StoreOf::connection`]).
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct OpenMlsState {
    crypto: RustCrypto,
}

impl OpenMlsState {
    /// The provider for one operation on `owner`'s state, writing through
    /// `connection` so the writes join the caller's transaction.
    pub(crate) fn provider<'a>(
        &'a self,
        connection: &'a Connection,
        owner: &'a [u8],
    ) -> Provider<'a> {
        Provider {
            crypto: &self.crypto,
            storage: SqliteStorageProvider::with_owner(connection, owner),
        }
    }
}

impl MlsState for OpenMlsState {
    fn open(connection: &mut Connection) -> Result<Self, Error> {
        SqliteStorageProvider::<JsonCodec, &mut Connection>::new(connection)
            .run_migrations()
            .map_err(|e| Error::StoreOpen(e.into()))?;
        Ok(Self::default())
    }

    /// Read from OpenMLS's group table, whose keys are the group IDs as
    /// this backend's codec writes them.
    fn group_ids(&self, connection: &Connection, owner: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let mut statement = connection
            .prepare("SELECT DISTINCT group_id FROM openmls_group_data WHERE owner = ?1")
            .map_err(|e| Error::StoreRead(e.into()))?;
        let keys = statement
            .query_map([owner], |row| row.get::<_, Vec<u8>>(0))
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|e| Error::StoreRead(e.into()))?;
        keys.iter()
            .map(|key| {
                <JsonCodec as Codec>::from_slice::<::openmls::prelude::GroupId>(key)
                    .map(|id| id.as_slice().to_vec())
                    .map_err(|e| Error::StoreRead(e.into()))
            })
            .collect()
    }

    /// Read from OpenMLS's KeyPackage table, as [`Self::group_ids`] reads
    /// its group table.
    fn key_packages(
        &self,
        connection: &Connection,
        owner: &[u8],
    ) -> Result<Vec<StoredKeyPackage>, Error> {
        use ::openmls::prelude::{KeyPackageBundle, KeyPackageRef as OpenMlsKeyPackageRef};
        use tls_codec::{Deserialize as _, Serialize as _};

        let mut statement = connection
            .prepare(
                "SELECT key_package_ref, key_package FROM openmls_key_packages WHERE owner = ?1",
            )
            .map_err(|e| Error::StoreRead(e.into()))?;
        let rows = statement
            .query_map([owner], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|e| Error::StoreRead(e.into()))?;
        rows.iter()
            .map(|(key, bundle)| {
                let reference = <JsonCodec as Codec>::from_slice::<OpenMlsKeyPackageRef>(key)
                    .map_err(|e| Error::StoreRead(e.into()))?
                    .tls_serialize_detached()
                    .and_then(KeyPackageRef::tls_deserialize_exact)
                    .map_err(|e| Error::StoreRead(e.into()))?;
                let bundle = <JsonCodec as Codec>::from_slice::<KeyPackageBundle>(bundle)
                    .map_err(|e| Error::StoreRead(e.into()))?;
                let lifetime = bundle.key_package().life_time();
                Ok(StoredKeyPackage {
                    reference,
                    not_before: lifetime.not_before(),
                    not_after: lifetime.not_after(),
                })
            })
            .collect()
    }

    fn delete_key_package(
        &self,
        connection: &Connection,
        owner: &[u8],
        reference: &KeyPackageRef,
    ) -> Result<(), Error> {
        use ::openmls::prelude::KeyPackageRef as OpenMlsKeyPackageRef;
        use openmls_traits::storage::StorageProvider as _;
        use tls_codec::Deserialize as _;

        let reference = OpenMlsKeyPackageRef::tls_deserialize_exact(reference.as_bytes())
            .map_err(|e| Error::StoreWrite(e.into()))?;
        self.provider(connection, owner)
            .storage()
            .delete_key_package(&reference)
            .map_err(|e| Error::StoreWrite(e.into()))
    }
}
