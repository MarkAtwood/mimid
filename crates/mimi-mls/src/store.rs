//! Durable MLS key and group state (decision mimid-1wgh.4.14).

use std::path::Path;

use openmls::prelude::OpenMlsProvider;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};

use crate::{Connection, Error};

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
/// storage. Kept private so OpenMLS traits stay out of the public API.
///
/// It borrows the [`Store`]'s connection and is made for each use
/// ([`Store::provider`]), so the connection stays the `Store`'s own and the
/// caller can run its own statements and transactions on it
/// ([`Store::connection`]): openmls_sqlite_storage opens no transaction of
/// its own, so OpenMLS's writes join the caller's. A `&Connection` is not
/// `Send` (`Connection` is not `Sync`); the provider never outlives the
/// synchronous call that made it.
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

/// An SQLite database holding a client's MLS private state.
///
/// The database holds private keys in the clear; see the crate-level
/// `# Limitations`. The caller may keep its own tables in the same
/// database and wrap OpenMLS's writes in its own transactions
/// ([`Store::connection`]).
///
/// One database can hold several clients' state, each under its own
/// **owner**, an opaque byte string ([`Store::from_connection_for`]): a
/// `Store` reads, writes and deletes only its owner's rows, so two
/// owners in the same group keep separate state. Every other constructor
/// is the empty owner (docs/design/multi-user-agent.md §2.1).
pub struct Store {
    connection: Connection,
    crypto: RustCrypto,
    owner: Vec<u8>,
}

impl Store {
    /// Opens (creating if needed) the database at `path` and applies the
    /// OpenMLS schema migrations.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreOpen`] if the file cannot be opened as an SQLite
    /// database or the migrations fail.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let connection = Connection::open(path).map_err(|e| Error::StoreOpen(e.into()))?;
        Self::from_connection(connection)
    }

    /// Opens a fresh database that lives only in memory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreOpen`] if SQLite cannot create the database or
    /// the migrations fail.
    pub fn open_in_memory() -> Result<Self, Error> {
        let connection = Connection::open_in_memory().map_err(|e| Error::StoreOpen(e.into()))?;
        Self::from_connection(connection)
    }

    /// A store over `connection`, which the caller has already opened and
    /// configured.
    ///
    /// The type is this crate's [`Connection`] ([`rusqlite::Connection`],
    /// re-exported), so the caller's own tables can share the database
    /// without pinning a second SQLite version.
    ///
    /// [`Store::open`] configures nothing, so its migrations run under
    /// SQLite's defaults: a rollback journal at `synchronous = FULL`,
    /// whatever the database is set to afterwards. A caller that sets
    /// `journal_mode` or `synchronous` wants them in force for the
    /// migrations too, and can only have that by opening the connection
    /// itself and passing it here (bead mimid-y2rs).
    ///
    /// # Errors
    ///
    /// As [`Store::open`], less what opening the file can fail at: the
    /// migrations, and the pragmas this sets on top of the caller's.
    pub fn from_connection(connection: Connection) -> Result<Self, Error> {
        Self::from_connection_for(connection, Vec::new())
    }

    /// As [`Store::from_connection`], for one `owner` among several in the
    /// same database: everything this `Store` and the identities and
    /// groups over it store is under `owner`, and nothing under another
    /// owner is visible to it. The empty owner is the one every other
    /// constructor uses.
    ///
    /// Each owner's `Store` has a connection of its own, to the same
    /// file; a transaction the caller opens on one takes in only that
    /// owner's writes.
    ///
    /// # Errors
    ///
    /// As [`Store::from_connection`].
    pub fn from_connection_for(mut connection: Connection, owner: Vec<u8>) -> Result<Self, Error> {
        SqliteStorageProvider::<JsonCodec, &mut Connection>::new(&mut connection)
            .run_migrations()
            .map_err(|e| Error::StoreOpen(e.into()))?;
        Ok(Self {
            connection,
            crypto: RustCrypto::default(),
            owner,
        })
    }

    /// The database connection OpenMLS writes through, for the caller's
    /// own tables and transactions in the same database (bead
    /// mimid-1vul.10). OpenMLS runs each statement on it as it comes and
    /// opens no transaction of its own, so a transaction the caller has
    /// open takes in OpenMLS's writes too, and a rollback undoes them.
    /// Leave OpenMLS's tables (`openmls_*`, `vc_*` and the migration
    /// history) to it.
    ///
    /// This is [`crate::Connection`], the re-exported
    /// [`crate::rusqlite::Connection`]; use that path in the caller so
    /// the connection it opens is the same type without pinning a
    /// second `rusqlite` version.
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// The IDs of the groups this store's owner holds state for, in no
    /// particular order: what a caller compares with its own record of
    /// the groups it uses, to find state nothing names any more (bead
    /// mimid-hehk.107). Read from OpenMLS's group table, whose keys are
    /// the group IDs as this store's codec writes them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreRead`] if the table cannot be read or holds a
    /// key that does not decode as a group ID.
    pub fn group_ids(&self) -> Result<Vec<Vec<u8>>, Error> {
        let mut statement = self
            .connection
            .prepare("SELECT DISTINCT group_id FROM openmls_group_data WHERE owner = ?1")
            .map_err(|e| Error::StoreRead(e.into()))?;
        let keys = statement
            .query_map([self.owner.as_slice()], |row| row.get::<_, Vec<u8>>(0))
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|e| Error::StoreRead(e.into()))?;
        keys.iter()
            .map(|key| {
                <JsonCodec as Codec>::from_slice::<openmls::prelude::GroupId>(key)
                    .map(|id| id.as_slice().to_vec())
                    .map_err(|e| Error::StoreRead(e.into()))
            })
            .collect()
    }

    /// The KeyPackages whose private keys this store's owner holds, in no
    /// particular order: every one [`crate::Identity::key_package`] minted
    /// that no join has consumed and [`Store::delete_key_package`] has not
    /// deleted, published or not. What a caller weighs to delete those no
    /// Welcome can use any more (RFC 9420 §16.8; bead mimid-hehk.285).
    /// Read from OpenMLS's KeyPackage table, as [`Store::group_ids`] reads
    /// its group table.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreRead`] if the table cannot be read or holds a
    /// row that does not decode.
    pub fn key_packages(&self) -> Result<Vec<StoredKeyPackage>, Error> {
        use openmls::prelude::{KeyPackageBundle, KeyPackageRef};
        use tls_codec::{Deserialize as _, Serialize as _};

        let mut statement = self
            .connection
            .prepare(
                "SELECT key_package_ref, key_package FROM openmls_key_packages WHERE owner = ?1",
            )
            .map_err(|e| Error::StoreRead(e.into()))?;
        let rows = statement
            .query_map([self.owner.as_slice()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|e| Error::StoreRead(e.into()))?;
        rows.iter()
            .map(|(key, bundle)| {
                let reference = <JsonCodec as Codec>::from_slice::<KeyPackageRef>(key)
                    .map_err(|e| Error::StoreRead(e.into()))?
                    .tls_serialize_detached()
                    .and_then(crate::wire::KeyPackageRef::tls_deserialize_exact)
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

    /// Deletes the private keys of this store's owner's KeyPackage
    /// `reference` (its init and leaf encryption keys), so no Welcome to it
    /// can be read any more. Deleting one the store does not hold does
    /// nothing. Any KeyPackage may be deleted, a last-resort one too: which
    /// ones to delete is the caller's choice ([`Store::key_packages`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreWrite`] if `reference` does not decode or the
    /// row cannot be deleted.
    pub fn delete_key_package(&self, reference: &crate::wire::KeyPackageRef) -> Result<(), Error> {
        use openmls::prelude::KeyPackageRef;
        use openmls_traits::storage::StorageProvider as _;
        use tls_codec::Deserialize as _;

        let reference = KeyPackageRef::tls_deserialize_exact(reference.as_bytes())
            .map_err(|e| Error::StoreWrite(e.into()))?;
        self.provider()
            .storage()
            .delete_key_package(&reference)
            .map_err(|e| Error::StoreWrite(e.into()))
    }

    pub(crate) fn provider(&self) -> Provider<'_> {
        Provider {
            crypto: &self.crypto,
            storage: SqliteStorageProvider::with_owner(&self.connection, self.owner.as_slice()),
        }
    }
}

/// A KeyPackage whose private keys a [`Store`] holds
/// ([`Store::key_packages`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredKeyPackage {
    /// Its `KeyPackageRef` (RFC 9420 §5.2), by which a Welcome names it
    /// ([`crate::wire::Welcome::new_member_refs`]) and
    /// [`Store::delete_key_package`] deletes it.
    pub reference: crate::wire::KeyPackageRef,
    /// Its LeafNode's `lifetime.not_before` (RFC 9420 §7.2), seconds since
    /// the Unix epoch: the first second at which a member may add it.
    pub not_before: u64,
    /// Its LeafNode's `lifetime.not_after` (RFC 9420 §7.2), seconds since
    /// the Unix epoch: the last second at which a member may add it.
    pub not_after: u64,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;
    use crate::member::Member;

    /// The migrations leave the caller's `synchronous` as it was, which
    /// is what lets a caller configure a connection before handing it
    /// over (bead mimid-y2rs).
    ///
    /// A contract test and not a reproduction: what that bead measured
    /// is a count of flushes, which no unit test can see. This pins the
    /// property the caller relies on, so a migration step that raised
    /// `synchronous` would fail here rather than quietly cost every open
    /// its flushes again. `synchronous` is the one that matters, being
    /// per connection; `journal_mode` belongs to the database and
    /// survives the connection that set it.
    #[test]
    fn from_connection_keeps_the_pragmas_it_was_given() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "synchronous", "NORMAL")
            .unwrap();
        let store = Store::from_connection(connection).unwrap();
        let synchronous: i64 = store
            .connection()
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 1, "the migrations raised synchronous");
    }

    fn signature_keys(store: &Store) -> i64 {
        store
            .connection()
            .query_row("SELECT count(*) FROM openmls_signature_keys", [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    /// OpenMLS's writes join a transaction the caller opened on
    /// [`Store::connection`]: a rollback undoes them, a commit keeps them.
    #[test]
    fn openmls_writes_join_the_callers_transaction() {
        for (end, kept) in [("ROLLBACK", 0), ("COMMIT", 1)] {
            let store = Store::open_in_memory().unwrap();
            store.connection().execute_batch("BEGIN IMMEDIATE").unwrap();
            let identity = Identity::generate(b"alice", store).unwrap();
            assert!(!identity.store().connection().is_autocommit());
            identity.store().connection().execute_batch(end).unwrap();
            assert_eq!(signature_keys(identity.store()), kept, "{end}");
        }
    }

    /// A database file under the system's temp directory, removed when
    /// dropped: two owners need two connections to one database, which an
    /// in-memory database cannot give.
    struct TempDb(std::path::PathBuf);

    impl TempDb {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "mimi-mls-{name}-{}-{:?}.sqlite",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_file(&path);
            Self(path)
        }

        fn store_for(&self, owner: &[u8]) -> Store {
            Store::from_connection_for(Connection::open(&self.0).unwrap(), owner.to_vec()).unwrap()
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            for suffix in ["", "-journal", "-wal", "-shm"] {
                let mut path = self.0.clone().into_os_string();
                path.push(suffix);
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// A KeyPackage of `kind` just minted for `identity`, and what
    /// [`Store::key_packages`] reports for it.
    fn minted(identity: &Identity, kind: crate::KeyPackageKind) -> (Vec<u8>, StoredKeyPackage) {
        use tls_codec::Deserialize as _;

        let bytes = identity.key_package(kind).unwrap();
        let info = crate::wire::KeyPackage::tls_deserialize_exact(&bytes)
            .unwrap()
            .verify(std::time::SystemTime::now())
            .unwrap();
        (
            bytes,
            StoredKeyPackage {
                reference: info.reference().clone(),
                not_before: info.not_before(),
                not_after: info.not_after(),
            },
        )
    }

    /// A Welcome from `adder`'s fresh one-member group in `group_id`,
    /// which adds `key_package`, and the ratchet tree to join it with.
    fn welcome_adding(adder: &Identity, group_id: &[u8], key_package: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use crate::member::ComponentOp;

        let mut group = Member::create(adder, group_id, &[], &[]).unwrap();
        let bundle = group
            .commit(
                adder,
                &[key_package],
                &[],
                &[],
                |id, _: Option<&[u8]>, _: ComponentOp<'_>| {
                    Err::<Option<Vec<u8>>, crate::ErrorSource>(format!("{id:#06x}").into())
                },
            )
            .unwrap();
        group.merge_pending_commit(adder).unwrap();
        let tree = group.ratchet_tree().unwrap();
        (bundle.welcome.unwrap(), tree)
    }

    /// Two owners in one database, both members of a group with the same
    /// id: each loads its own group and identity, and neither sees the
    /// other's (docs/design/multi-user-agent.md §2.1).
    #[test]
    fn owners_in_one_database_keep_their_own_state() {
        let db = TempDb::new("owners");
        let group_id = b"one-room-two-owners";
        let alice = Identity::generate(b"alice", db.store_for(b"alice")).unwrap();
        let bob = Identity::generate(b"bob", db.store_for(b"bob")).unwrap();
        let alice_group = Member::create(&alice, group_id, &[], &[]).unwrap();
        let bob_group = Member::create(&bob, group_id, &[], &[]).unwrap();
        assert_ne!(
            alice_group.epoch_authenticator(),
            bob_group.epoch_authenticator()
        );

        // Reopened, as after a restart: each owner finds its own group.
        let alice_key = alice.signature_public_key().to_vec();
        let bob_key = bob.signature_public_key().to_vec();
        drop((alice_group, bob_group, alice, bob));
        let alice = Identity::load(b"alice", &alice_key, db.store_for(b"alice")).unwrap();
        let bob = Identity::load(b"bob", &bob_key, db.store_for(b"bob")).unwrap();
        let alice_group = Member::load(&alice, group_id).unwrap();
        let bob_group = Member::load(&bob, group_id).unwrap();
        assert_ne!(
            alice_group.epoch_authenticator(),
            bob_group.epoch_authenticator()
        );

        // Another owner, the empty one included, sees neither.
        for owner in [&b"carol"[..], b"", b"alic", b"alice\0"] {
            assert!(
                Identity::load(b"alice", &alice_key, db.store_for(owner)).is_err(),
                "owner {owner:?} loaded alice's identity"
            );
        }
        let carol = Identity::generate(b"carol", db.store_for(b"carol")).unwrap();
        assert!(
            Member::load(&carol, group_id).is_err(),
            "carol loaded a group"
        );
    }

    /// [`Member::delete`] given another owner's identity fails with
    /// `WrongIdentity` and deletes nothing: neither that owner's state of
    /// the same group, which the identity's store would reach, nor the
    /// member's own (bead mimid-hehk.16).
    #[test]
    fn delete_with_another_identity_deletes_nothing() {
        let db = TempDb::new("delete-wrong-identity");
        let group_id = b"one-room-two-owners";
        let alice = Identity::generate(b"alice", db.store_for(b"alice")).unwrap();
        let bob = Identity::generate(b"bob", db.store_for(b"bob")).unwrap();
        let alice_group = Member::create(&alice, group_id, &[], &[]).unwrap();
        let bob_group = Member::create(&bob, group_id, &[], &[]).unwrap();
        let bob_epoch = bob_group.epoch_authenticator().to_vec();
        drop(bob_group);

        let result = alice_group.delete(&bob);
        assert!(
            matches!(result, Err(crate::member::MemberError::WrongIdentity)),
            "{result:?}"
        );
        assert_eq!(
            Member::load(&bob, group_id).unwrap().epoch_authenticator(),
            bob_epoch
        );
        assert!(Member::load(&alice, group_id).is_ok());
    }

    /// [`Store::group_ids`] lists each group of its owner once, whatever
    /// the number of rows OpenMLS keeps for it, none of another owner's,
    /// and not a group once it is deleted.
    #[test]
    fn group_ids_lists_the_owners_groups() {
        let db = TempDb::new("group-ids");
        let alice = Identity::generate(b"alice", db.store_for(b"alice")).unwrap();
        let bob = Identity::generate(b"bob", db.store_for(b"bob")).unwrap();
        assert!(alice.store().group_ids().unwrap().is_empty());
        let first = Member::create(&alice, b"first group", &[], &[]).unwrap();
        let _second = Member::create(&alice, &[0xff, 0x00, 0x7f], &[], &[]).unwrap();
        let _bobs = Member::create(&bob, b"first group", &[], &[]).unwrap();
        let _only_bobs = Member::create(&bob, b"bob alone", &[], &[]).unwrap();
        let mut ids = alice.store().group_ids().unwrap();
        ids.sort();
        assert_eq!(ids, vec![b"first group".to_vec(), vec![0xff, 0x00, 0x7f]]);
        first.delete(&alice).unwrap();
        assert_eq!(
            alice.store().group_ids().unwrap(),
            vec![vec![0xff, 0x00, 0x7f]]
        );
        let mut bobs = bob.store().group_ids().unwrap();
        bobs.sort();
        assert_eq!(bobs, vec![b"bob alone".to_vec(), b"first group".to_vec()]);
    }

    /// [`Store::key_packages`] lists each KeyPackage its owner holds, a
    /// last-resort one too, with the reference and lifetime that
    /// verifying it reports, and none of another owner's;
    /// [`Store::delete_key_package`] deletes the one it names and only
    /// that one, after which a Welcome to it cannot be joined (bead
    /// mimid-hehk.285). Deleting it again, or deleting another owner's,
    /// does nothing.
    #[test]
    fn key_packages_are_listed_and_deleted_by_reference() {
        use tls_codec::Deserialize as _;

        use crate::KeyPackageKind;
        use crate::member::ComponentOp;

        fn verified(identity: &Identity, kind: KeyPackageKind) -> StoredKeyPackage {
            minted(identity, kind).1
        }
        fn sorted(mut held: Vec<StoredKeyPackage>) -> Vec<StoredKeyPackage> {
            held.sort_by(|a, b| a.reference.as_bytes().cmp(b.reference.as_bytes()));
            held
        }

        let db = TempDb::new("key-packages");
        let alice = Identity::generate(b"alice", db.store_for(b"alice")).unwrap();
        let bob = Identity::generate(b"bob", db.store_for(b"bob")).unwrap();
        assert!(bob.store().key_packages().unwrap().is_empty());
        let one_time = verified(&bob, KeyPackageKind::OneTime);
        let last_resort = verified(&bob, KeyPackageKind::LastResort);
        let alices = verified(&alice, KeyPackageKind::OneTime);
        assert_eq!(
            sorted(bob.store().key_packages().unwrap()),
            sorted(vec![one_time.clone(), last_resort.clone()])
        );
        assert_eq!(
            alice.store().key_packages().unwrap(),
            std::slice::from_ref(&alices)
        );

        // A Welcome to the one-time KeyPackage, made before it is deleted.
        let mut group = Member::create(&alice, b"key-package-room", &[], &[]).unwrap();
        let bundle = group
            .commit(
                &alice,
                &[&bob.key_package(KeyPackageKind::OneTime).unwrap()],
                &[],
                &[],
                |id, _: Option<&[u8]>, _: ComponentOp<'_>| {
                    Err::<Option<Vec<u8>>, crate::ErrorSource>(format!("{id:#06x}").into())
                },
            )
            .unwrap();
        group.merge_pending_commit(&alice).unwrap();
        let tree = group.ratchet_tree().unwrap();
        let welcome = bundle.welcome.unwrap();
        // RFC 9420 §6: the MLSMessage header, mls10 and mls_welcome(3).
        let bare = welcome.strip_prefix(&[0x00, 0x01, 0x00, 0x03]).unwrap();
        let invited = crate::wire::Welcome::tls_deserialize_exact(bare)
            .unwrap()
            .new_member_refs()
            .to_vec();
        assert_eq!(invited.len(), 1);
        bob.store().delete_key_package(&invited[0]).unwrap();
        assert!(
            Member::join_welcome(&bob, &welcome, Some(&tree)).is_err(),
            "a Welcome to a deleted KeyPackage was joined"
        );

        for _ in 0..2 {
            bob.store().delete_key_package(&one_time.reference).unwrap();
            assert_eq!(
                bob.store().key_packages().unwrap(),
                std::slice::from_ref(&last_resort)
            );
        }
        bob.store().delete_key_package(&alices.reference).unwrap();
        assert_eq!(alice.store().key_packages().unwrap(), [alices]);
        bob.store()
            .delete_key_package(&last_resort.reference)
            .unwrap();
        assert!(bob.store().key_packages().unwrap().is_empty());
    }

    /// A last-resort KeyPackage is marked with the mls-extensions-11 §6.4
    /// component, which OpenMLS's `StagedWelcome::into_group` does not know:
    /// it deletes the KeyPackage unless OpenMLS's pre-standard type-10
    /// marker is set. `Member::join_welcome` therefore puts the bundle back
    /// after a successful join, so the same KeyPackage joins further
    /// Welcomes (decision mimid-1wgh.12.16; bug mimid-hehk.313).
    #[test]
    fn last_resort_key_package_survives_joins() {
        let db = TempDb::new("last-resort-join");
        let alice = Identity::generate(b"alice", db.store_for(b"alice")).unwrap();
        let bob = Identity::generate(b"bob", db.store_for(b"bob")).unwrap();
        let (key_package, stored) = minted(&bob, crate::KeyPackageKind::LastResort);
        assert_eq!(
            bob.store().key_packages().unwrap(),
            std::slice::from_ref(&stored)
        );

        for group_id in [b"first-room".as_slice(), b"second-room".as_slice()] {
            let (welcome, tree) = welcome_adding(&alice, group_id, &key_package);
            Member::join_welcome(&bob, &welcome, Some(&tree)).unwrap();
            assert_eq!(
                bob.store().key_packages().unwrap(),
                std::slice::from_ref(&stored),
                "joining {group_id:?} consumed the last-resort KeyPackage"
            );
        }
    }

    /// A one-time KeyPackage is still consumed by the join that accepts it
    /// (bead mimid-1wgh.4.73): the last-resort repair must not keep it.
    #[test]
    fn one_time_key_package_is_consumed_by_a_join() {
        let db = TempDb::new("one-time-join");
        let alice = Identity::generate(b"alice", db.store_for(b"alice")).unwrap();
        let bob = Identity::generate(b"bob", db.store_for(b"bob")).unwrap();
        let (key_package, stored) = minted(&bob, crate::KeyPackageKind::OneTime);
        assert_eq!(
            bob.store().key_packages().unwrap(),
            std::slice::from_ref(&stored)
        );

        let (welcome, tree) = welcome_adding(&alice, b"one-room", &key_package);
        Member::join_welcome(&bob, &welcome, Some(&tree)).unwrap();
        assert!(bob.store().key_packages().unwrap().is_empty());
    }

    /// [`Store::from_connection`] is the empty owner: what it stores,
    /// a `Store` for the empty owner loads.
    #[test]
    fn from_connection_is_the_empty_owner() {
        let db = TempDb::new("empty-owner");
        let store = Store::from_connection(Connection::open(&db.0).unwrap()).unwrap();
        let alice = Identity::generate(b"alice", store).unwrap();
        let key = alice.signature_public_key().to_vec();
        drop(alice);
        Identity::load(b"alice", &key, db.store_for(b"")).unwrap();
        assert!(Identity::load(b"alice", &key, db.store_for(b"x")).is_err());
    }
}
