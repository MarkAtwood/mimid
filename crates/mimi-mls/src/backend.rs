//! Which MLS library holds the group (bead mimid-xhtb.2).
//!
//! MIMI is always MLS, so this is not an abstraction over group
//! messaging: it names the library behind this crate, and nothing more.
//! The types crossing it are this crate's own
//! ([`crate::wire`], [`StoredKeyPackage`]), whose names mirror RFC 9420
//! and the drafts, so neither side invents a vocabulary for them.
//! Everything that is the spec rather than the library stays outside it:
//! [`crate::label`]'s labelled crypto, [`crate::wire`]'s codecs,
//! [`crate::didwebvh`] and [`crate::x509`] decide nothing a library
//! knows about.
//!
//! The design, the shape's rationale and what each stage adds are in
//! `docs/design/mls-backend-interface.md`. [`OpenMls`] is the only
//! implementation today and the default; a second one is bead
//! mimid-xhtb.3.

pub mod openmls;

use crate::{Connection, Error, store::StoredKeyPackage, wire::KeyPackageRef};

pub use openmls::OpenMls;

/// An MLS library this crate can be built on.
///
/// Callers name a backend only to compare two of them: every public type
/// has an alias for the one this build chose, [`crate::Store`] for
/// [`crate::StoreOf`] among them.
pub trait Mls {
    /// The library's own state in the caller's database.
    type State: MlsState;
}

/// An MLS library's state in the caller's SQLite database.
///
/// Every method takes the caller's [`Connection`] rather than holding
/// one, because the agent keeps its journal, outbox and records in that
/// same database and writes them in one transaction with the MLS state:
/// a library that opened a transaction of its own, or kept a connection
/// of its own, would split that commit in two (bead mimid-hehk.30).
/// Implementations therefore run each statement on the connection as it
/// comes, so whatever transaction the caller has open takes the write in
/// and a rollback undoes it.
///
/// `owner` scopes every method to one client's rows, so several clients
/// can share one database and two of them in the same group keep
/// separate state (docs/design/multi-user-agent.md §2.1). An
/// implementation that cannot scope its rows cannot implement this
/// trait.
///
/// # Limitations
///
/// Nothing here erases a group's state: that belongs to the operation
/// that ends a membership, and arrives with `MlsMember` (stage 2 of bead
/// mimid-xhtb.2).
pub trait MlsState: Sized {
    /// Opens the library's state in `connection`, applying whatever
    /// schema migrations it needs.
    ///
    /// Called once per [`crate::StoreOf`], before any other method, and
    /// takes the connection mutably because a migration may need its own
    /// transaction. It configures nothing about the connection: the
    /// caller's pragmas are in force, the migrations included (bead
    /// mimid-y2rs).
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreOpen`] if the migrations fail.
    fn open(connection: &mut Connection) -> Result<Self, Error>;

    /// The IDs of the groups `owner` holds state for, in no particular
    /// order: what a caller compares with its own record of the groups it
    /// uses, to find state nothing names any more (bead mimid-hehk.107).
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreRead`] if the state cannot be read or holds a
    /// group ID that does not decode.
    fn group_ids(&self, connection: &Connection, owner: &[u8]) -> Result<Vec<Vec<u8>>, Error>;

    /// The KeyPackages whose private keys `owner` holds, in no particular
    /// order: every one [`crate::Identity::key_package`] minted that no
    /// join has consumed and [`Self::delete_key_package`] has not deleted,
    /// published or not. What a caller weighs to delete those no Welcome
    /// can use any more (RFC 9420 §16.8; bead mimid-hehk.285).
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreRead`] if the state cannot be read or holds a
    /// KeyPackage that does not decode.
    fn key_packages(
        &self,
        connection: &Connection,
        owner: &[u8],
    ) -> Result<Vec<StoredKeyPackage>, Error>;

    /// Deletes the private keys of `owner`'s KeyPackage `reference` (its
    /// init and leaf encryption keys), so no Welcome to it can be read any
    /// more. Deleting one that is not held does nothing, and any
    /// KeyPackage may be deleted, a last-resort one too: which ones is the
    /// caller's choice ([`Self::key_packages`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreWrite`] if `reference` does not decode or the
    /// keys cannot be deleted.
    fn delete_key_package(
        &self,
        connection: &Connection,
        owner: &[u8],
        reference: &KeyPackageRef,
    ) -> Result<(), Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreOf;

    /// A backend that holds no MLS state at all, written from
    /// [`MlsState`] alone: the proof that the trait is a seam and not
    /// OpenMLS's shape under another name, and the stand-in for the emls
    /// backend (bead mimid-xhtb.3) until it exists. It records what
    /// [`StoreOf`] hands it in a table of its own, so a test can read
    /// back which connection, owner and arguments arrived.
    struct Fake;

    impl Mls for Fake {
        type State = FakeState;
    }

    struct FakeState;

    impl MlsState for FakeState {
        fn open(connection: &mut Connection) -> Result<Self, Error> {
            connection
                .execute_batch("CREATE TABLE fake_state (owner BLOB, reference BLOB)")
                .map_err(|e| Error::StoreOpen(e.into()))?;
            Ok(Self)
        }

        fn group_ids(&self, _connection: &Connection, owner: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
            Ok(vec![owner.to_vec()])
        }

        fn key_packages(
            &self,
            _connection: &Connection,
            _owner: &[u8],
        ) -> Result<Vec<StoredKeyPackage>, Error> {
            Ok(Vec::new())
        }

        fn delete_key_package(
            &self,
            connection: &Connection,
            owner: &[u8],
            reference: &KeyPackageRef,
        ) -> Result<(), Error> {
            connection
                .execute(
                    "INSERT INTO fake_state (owner, reference) VALUES (?1, ?2)",
                    rusqlite::params![owner, reference.as_bytes()],
                )
                .map(|_| ())
                .map_err(|e| Error::StoreWrite(e.into()))
        }
    }

    /// A 32-byte HashReference (RFC 9420 §5.2), as its `opaque<V>` length
    /// prefix and 32 zero bytes.
    fn key_package_ref() -> KeyPackageRef {
        use tls_codec::Deserialize as _;

        let mut encoded = vec![0x20];
        encoded.extend_from_slice(&[0u8; 32]);
        KeyPackageRef::tls_deserialize_exact(&encoded).expect("a 32-byte hash reference decodes")
    }

    fn rows(store: &StoreOf<Fake>) -> i64 {
        store
            .connection()
            .query_row("SELECT count(*) FROM fake_state", [], |row| row.get(0))
            .unwrap()
    }

    /// [`StoreOf`] serves a backend that is not OpenMLS: it runs that
    /// backend's migrations when it opens, and hands it its connection and
    /// its owner on every call.
    #[test]
    fn a_backend_that_is_not_openmls_serves_a_store() {
        let connection = Connection::open_in_memory().unwrap();
        let store = StoreOf::<Fake>::from_connection_for(connection, b"alice".to_vec()).unwrap();

        assert_eq!(rows(&store), 0, "the backend's migrations ran on open");
        assert_eq!(
            store.group_ids().unwrap(),
            vec![b"alice".to_vec()],
            "the store hands the backend its own owner"
        );
        assert_eq!(store.key_packages().unwrap(), Vec::new());

        let reference = key_package_ref();
        store.delete_key_package(&reference).unwrap();
        let (owner, stored): (Vec<u8>, Vec<u8>) = store
            .connection()
            .query_row("SELECT owner, reference FROM fake_state", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(owner, b"alice");
        assert_eq!(stored, reference.as_bytes());
    }

    /// The contract [`MlsState`] documents, for an arbitrary backend: the
    /// store hands over the connection the caller's transaction is open
    /// on, so the backend's writes are in that transaction and a rollback
    /// undoes them. The OpenMLS backend's own proof of this is
    /// `store::tests::openmls_writes_join_the_callers_transaction`.
    #[test]
    fn a_backends_writes_join_the_callers_transaction() {
        for (end, kept) in [("ROLLBACK", 0), ("COMMIT", 1)] {
            let connection = Connection::open_in_memory().unwrap();
            let store =
                StoreOf::<Fake>::from_connection_for(connection, b"alice".to_vec()).unwrap();

            store.connection().execute_batch("BEGIN IMMEDIATE").unwrap();
            store.delete_key_package(&key_package_ref()).unwrap();
            assert!(!store.connection().is_autocommit());
            store.connection().execute_batch(end).unwrap();

            assert_eq!(rows(&store), kept, "{end}");
        }
    }

    /// Two owners in one database see only their own rows, which
    /// [`MlsState`] requires of any backend: the store never passes one
    /// owner's bytes to another's call.
    #[test]
    fn each_owner_gets_its_own_bytes() {
        let connection = Connection::open_in_memory().unwrap();
        let alice = StoreOf::<Fake>::from_connection_for(connection, b"alice".to_vec()).unwrap();
        assert_eq!(alice.group_ids().unwrap(), vec![b"alice".to_vec()]);

        let connection = Connection::open_in_memory().unwrap();
        let bob = StoreOf::<Fake>::from_connection_for(connection, b"bob".to_vec()).unwrap();
        assert_eq!(bob.group_ids().unwrap(), vec![b"bob".to_vec()]);
    }
}
