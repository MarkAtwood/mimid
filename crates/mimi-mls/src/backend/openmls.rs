//! OpenMLS behind [`super::Mls`] (bead mimid-xhtb.2).
//!
//! The library this crate was written on and the one every build uses
//! today ([`crate::DefaultBackend`]). It keeps its state in the caller's
//! SQLite database as `openmls_*` tables, through
//! `openmls_sqlite_storage`, and runs its crypto through RustCrypto.

use std::borrow::BorrowMut;
use std::collections::BTreeMap;

use ::openmls::component::ComponentData;
use ::openmls::group::AppDataDictionaryUpdater;
use ::openmls::messages::proposals::ProposalType;
use ::openmls::prelude::LeafNodeIndex;
use ::openmls::prelude::{
    AppDataDictionary, AppDataDictionaryExtension, Capabilities, Credential, CredentialType,
    CredentialWithKey, Extension, ExtensionType, Extensions, ExternalProposal, ExternalSender,
    GroupId, LeafNode, OpenMlsProvider, OpenMlsRand, SenderExtensionIndex,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::types::Ciphersuite;
use tls_codec::{Deserialize as _, Serialize as _};

use super::{
    AppData, AppDataOp, CachedProposal, Committed, ContextView, CredentialView, ExternalJoinView,
    ExternalProposalKind, ExternalProposalSpec, GroupSpec, GroupView, LeafSpec, LeafView, Mls,
    MlsMember, MlsObserver, MlsState, PendingCommit, ProcessedContent, ProposalKind, ProposalSpec,
    Resolved, ResultingLeaf, Session, StagedView, Watch, WelcomeView,
};
use crate::backend::ExternalReceiver;
use crate::observer::ObserverError;
use crate::{
    ComponentId, Connection, Error,
    member::{MemberError, Sender},
    store::StoredKeyPackage,
    wire::{KeyPackageRef, ProposalRef},
};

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
    type Signer = SignatureKeyPair;
    type Member = OpenMlsMember;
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

/// OpenMLS's LeafNode as a [`LeafView`].
///
/// On the library's own type rather than a newtype over it, which the
/// orphan rule allows because `mimi-mls` owns the trait. A wrapper would
/// have to be stored somewhere to be borrowed, and the tree is walked as
/// `&dyn LeafView` borrowed straight from the group
/// ([`GroupView::leaves`]), so a newtype would mean a Box per leaf for
/// nothing.
impl AppData for ::openmls::prelude::LeafNode {
    fn app_data(&self, component_id: ComponentId) -> Option<&[u8]> {
        self.extensions()
            .app_data_dictionary()?
            .dictionary()
            .get(&component_id)
    }

    fn app_data_ids(&self) -> Vec<ComponentId> {
        self.extensions()
            .app_data_dictionary()
            .map(|extension| {
                extension
                    .dictionary()
                    .entries()
                    .map(::openmls::component::ComponentData::id)
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// A GroupContext's `app_data_dictionary` (mls-extensions-11 §4.6).
///
/// On the extensions rather than only on [`::openmls::prelude::PublicGroup`]
/// because mimid reads the same dictionary where there is no group yet:
/// out of a GroupInfo before joining, out of a StagedCommit's resulting
/// context, and out of the extensions it has just built for a group it
/// is creating.
impl AppData for Extensions<::openmls::prelude::GroupContext> {
    fn app_data(&self, component_id: ComponentId) -> Option<&[u8]> {
        self.app_data_dictionary()?.dictionary().get(&component_id)
    }

    fn app_data_ids(&self) -> Vec<ComponentId> {
        self.app_data_dictionary()
            .map(|extension| {
                extension
                    .dictionary()
                    .entries()
                    .map(::openmls::component::ComponentData::id)
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// The library's public group — its tree and GroupContext — is what
/// mimid's checks read, for a member and an observer alike.
impl AppData for ::openmls::prelude::PublicGroup {
    fn app_data(&self, component_id: ComponentId) -> Option<&[u8]> {
        self.group_context().extensions().app_data(component_id)
    }

    fn app_data_ids(&self) -> Vec<ComponentId> {
        self.group_context().extensions().app_data_ids()
    }
}

impl ContextView for Extensions<::openmls::prelude::GroupContext> {
    fn external_senders(&self) -> Vec<Vec<u8>> {
        self.external_senders().map_or_else(Vec::new, |senders| {
            senders
                .iter()
                .filter_map(|sender| sender.tls_serialize_detached().ok())
                .collect()
        })
    }

    fn group_extension(&self, extension_type: u16) -> Option<&[u8]> {
        self.iter().find_map(|extension| match extension {
            Extension::Unknown(id, body) if *id == extension_type => Some(body.0.as_slice()),
            _ => None,
        })
    }
}

impl ContextView for ::openmls::prelude::PublicGroup {
    fn external_senders(&self) -> Vec<Vec<u8>> {
        // Not `.external_senders()`: that is the library's own inherent
        // method on the extensions, which hands back its private type.
        ContextView::external_senders(self.group_context().extensions())
    }

    fn group_extension(&self, extension_type: u16) -> Option<&[u8]> {
        self.group_context()
            .extensions()
            .group_extension(extension_type)
    }
}

impl GroupView for ::openmls::prelude::PublicGroup {
    fn leaf(&self, index: u32) -> Option<&dyn LeafView> {
        self.leaf(LeafNodeIndex::new(index))
            .map(|leaf| leaf as &dyn LeafView)
    }

    fn leaves(&self) -> Vec<(u32, &dyn LeafView)> {
        self.members()
            .filter_map(|member| {
                ::openmls::prelude::PublicGroup::leaf(self, member.index)
                    .map(|leaf| (member.index.u32(), leaf as &dyn LeafView))
            })
            .collect()
    }

    fn encryption_keys(&self) -> Vec<(u32, Vec<u8>)> {
        // From the member listing: the library keeps the octets private
        // on a LeafNode and public here.
        self.members()
            .map(|member| (member.index.u32(), member.encryption_key))
            .collect()
    }
}

/// The library's own credential type, for the places mimid still reads
/// one that is not a leaf's: the member listing of a group
/// (`MlsGroup::members`), which stage 2b of bead mimid-xhtb.2 replaces
/// with [`GroupView::leaves`].
impl CredentialView for ::openmls::prelude::Credential {
    fn credential_type(&self) -> u16 {
        self.credential_type().into()
    }

    fn credential_content(&self) -> &[u8] {
        self.serialized_content()
    }
}

impl CredentialView for ::openmls::prelude::LeafNode {
    fn credential_type(&self) -> u16 {
        self.credential().credential_type().into()
    }

    fn credential_content(&self) -> &[u8] {
        self.credential().serialized_content()
    }
}

impl LeafView for ::openmls::prelude::LeafNode {
    fn signature_key(&self) -> &[u8] {
        self.signature_key().as_slice()
    }

    fn supports_proposal_type(&self, proposal_type: u16) -> bool {
        self.capabilities().proposals().contains(
            &::openmls::messages::proposals::ProposalType::from(proposal_type),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{APP_COMPONENTS, SAFE_AAD};
    use crate::{Identity, KeyPackageKind, Store};

    /// The LeafNode of a KeyPackage `identity` minted, as the view over
    /// it. A KeyPackage rather than a group's leaf because it is the one
    /// leaf a test can build without a group, and mimid validates an
    /// Add's KeyPackage leaf through exactly this path.
    fn leaf_of(identity: &Identity) -> ::openmls::key_packages::KeyPackage {
        let encoded = identity
            .key_package(KeyPackageKind::OneTime)
            .expect("a key package");
        ::openmls::prelude::KeyPackageIn::tls_deserialize_exact(&encoded)
            .expect("the key package decodes")
            .validate(
                &RustCrypto::default(),
                ::openmls::versions::ProtocolVersion::Mls10,
            )
            .expect("the key package validates")
    }

    /// The octets a proposal carries for a leaf's `encryption_key` are
    /// the bare HPKE public key, in the same form as a group's member
    /// listing gives ([`GroupView::encryption_keys`]) and as a
    /// KeyPackage's `init_key`, because RFC 9420 §12.2 compares all
    /// three against each other: a length prefix left on one of them
    /// would make every comparison miss and the uniqueness rule pass
    /// whatever it was given.
    ///
    /// The oracle is the KeyPackage's own `init_key`, which OpenMLS
    /// hands over as octets through a public accessor rather than
    /// through [`encryption_key_octets`]'s round trip. Both are HPKE
    /// public keys of the same ciphersuite, so they are the same
    /// length, and a prefix on either would show.
    #[test]
    fn a_leaf_encryption_key_is_bare_octets() {
        let identity =
            Identity::generate(b"alice", Store::open_in_memory().expect("store")).expect("alice");
        let key_package = leaf_of(&identity);
        let init_key = key_package.hpke_init_key().as_slice();
        let encryption_key =
            encryption_key_octets(key_package.leaf_node()).expect("the leaf's encryption key");

        assert_eq!(
            encryption_key.len(),
            init_key.len(),
            "the encryption key is not the bare octets the init key is"
        );
        // RFC 9420 §10: a KeyPackage's init_key and its leaf's
        // encryption_key are two different keys.
        assert_ne!(encryption_key.as_slice(), init_key);
    }

    /// The view reports the leaf's own signature key and credential, and
    /// reports them as the leaf holds them rather than as a re-encoding:
    /// the credential content is what the identity put there.
    #[test]
    fn the_view_reports_a_leaf_key_and_credential() {
        let identity =
            Identity::generate(b"alice", Store::open_in_memory().expect("store")).expect("alice");
        let key_package = leaf_of(&identity);
        let leaf = key_package.leaf_node();

        assert_eq!(
            LeafView::signature_key(leaf),
            identity.signature_public_key(),
            "the leaf's signature key is the identity's"
        );
        // RFC 9420 §5.3: `basic` is credential type 1, and OpenMLS holds
        // a BasicCredential's `identity<V>` content as the credential's
        // serialized content.
        assert_eq!(leaf.credential_type(), 1);
        assert_eq!(leaf.credential_content(), b"alice");
    }

    /// The view reads the leaf's `app_data_dictionary`
    /// (mls-extensions-11 §5): every id the identity declared is listed,
    /// in ascending order, and each one's value is readable.
    #[test]
    fn the_view_reads_a_leaf_app_data_dictionary() {
        let identity = Identity::generate_with_components(
            b"alice",
            Store::open_in_memory().expect("store"),
            &[0x1234, 0x5678],
        )
        .expect("alice");
        let key_package = leaf_of(&identity);
        let leaf = key_package.leaf_node();

        let ids = leaf.app_data_ids();
        assert!(
            ids.windows(2).all(|pair| pair[0] < pair[1]),
            "ascending, as the trait promises: {ids:?}"
        );
        for required in [APP_COMPONENTS, SAFE_AAD] {
            assert!(ids.contains(&required), "{required:#06x} in {ids:?}");
            assert!(leaf.app_data(required).is_some());
        }
        assert_eq!(
            leaf.app_data(0x0b0b),
            None,
            "an id the leaf does not carry reads as absent"
        );
    }

    /// An owner, its state and its signing key, as a [`Session`] wants
    /// them.
    struct Fixture {
        connection: Connection,
        state: OpenMlsState,
        signer: SignatureKeyPair,
    }

    impl Fixture {
        fn new() -> Self {
            let mut connection = Connection::open_in_memory().expect("a database");
            let state = OpenMlsState::open(&mut connection).expect("the migrations run");
            let signer = SignatureKeyPair::new(crate::identity::CIPHERSUITE.signature_algorithm())
                .expect("a signature key pair");
            signer
                .store(state.provider(&connection, b"alice").storage())
                .expect("the key pair is stored");
            Self {
                connection,
                state,
                signer,
            }
        }

        fn session(&self) -> Session<'_, OpenMlsState, SignatureKeyPair> {
            Session {
                state: &self.state,
                connection: &self.connection,
                owner: b"alice",
                signer: &self.signer,
            }
        }
    }

    /// A leaf spec naming `identity`, with the capabilities and the
    /// dictionary mimid gives its own leaves.
    fn leaf_spec<'a>(
        identity: &'a [u8],
        app_data: &'a [(ComponentId, Vec<u8>)],
        ciphersuites: &'a [u16],
    ) -> LeafSpec<'a> {
        LeafSpec {
            // RFC 9420 §5.3: `basic` is credential type 1.
            credential_type: 1,
            credential_content: identity,
            ciphersuites,
            credential_types: &[1],
            // mls-extensions-11 §7.2.1: AppDataUpdate is 0x0008.
            proposal_types: &[0x0008],
            // app_data_dictionary (mls-extensions-11 §5).
            extension_types: &[0x0005],
            app_data,
            grease: false,
        }
    }

    /// The trait builds a real group: mimid's spec goes in and the
    /// library's group comes out, with the leaf mimid asked for.
    #[test]
    fn the_backend_creates_a_group_from_a_spec() {
        let fixture = Fixture::new();
        let suites = [u16::from(crate::identity::CIPHERSUITE)];
        let app_data = vec![(0x0001u16, vec![0x00, 0x00])];
        let spec = GroupSpec {
            group_id: b"room",
            external_senders: &[],
            app_data: &app_data,
            extensions: &[],
            leaf: leaf_spec(b"alice", &[], &suites),
        };
        let member = OpenMlsMember::create(fixture.session(), &spec).expect("create");

        assert_eq!(member.group_id(), b"room");
        assert_eq!(member.epoch(), 0);
        assert_eq!(member.own_leaf_index(), 0);
        assert!(member.is_active());
        assert_eq!(
            member.ciphersuite(),
            u16::from(crate::identity::CIPHERSUITE)
        );
        assert_eq!(
            member.group().app_data(0x0001),
            Some([0x00, 0x00].as_slice()),
            "the GroupContext carries the entry the spec asked for"
        );
        assert_eq!(member.group().app_data_ids(), vec![0x0001]);
        assert_eq!(
            member.external_senders().expect("senders"),
            Vec::<Vec<u8>>::new()
        );

        let leaves = member.group().leaves();
        assert_eq!(leaves.len(), 1);
        let (index, leaf) = leaves[0];
        assert_eq!(index, 0);
        assert_eq!(leaf.credential_content(), b"alice");
        assert!(
            leaf.supports_proposal_type(0x0008),
            "the leaf lists what the spec listed"
        );
        assert_eq!(member.pending_commit(), PendingCommit::None);
    }

    /// A group the trait made is a group the trait can load again: the
    /// library wrote it to the caller's connection, so the state is
    /// there to be read back.
    #[test]
    fn a_created_group_loads_back() {
        let fixture = Fixture::new();
        let suites = [u16::from(crate::identity::CIPHERSUITE)];
        let spec = GroupSpec {
            group_id: b"room",
            external_senders: &[],
            app_data: &[],
            extensions: &[],
            leaf: leaf_spec(b"alice", &[], &suites),
        };
        OpenMlsMember::create(fixture.session(), &spec).expect("create");

        let loaded = OpenMlsMember::load(&fixture.state, &fixture.connection, b"alice", b"room")
            .expect("load")
            .expect("the group is stored");
        assert_eq!(loaded.group_id(), b"room");
        assert!(
            OpenMlsMember::load(&fixture.state, &fixture.connection, b"alice", b"other")
                .expect("load")
                .is_none(),
            "a group that was never created is absent, not an error"
        );
    }

    /// A Commit that adds a member: the trait builds it, reports the
    /// leaves the new epoch would have before anything is applied, and
    /// merging it moves the group on.
    #[test]
    fn a_commit_adds_a_member_and_reports_its_leaf() {
        let fixture = Fixture::new();
        let suites = [u16::from(crate::identity::CIPHERSUITE)];
        let spec = GroupSpec {
            group_id: b"room",
            external_senders: &[],
            app_data: &[],
            extensions: &[],
            leaf: leaf_spec(b"alice", &[], &suites),
        };
        let mut member = OpenMlsMember::create(fixture.session(), &spec).expect("create");

        let bob = Identity::generate(b"bob", Store::open_in_memory().expect("store")).expect("bob");
        let bob_key_package = bob.key_package(KeyPackageKind::OneTime).expect("bob kp");

        let committed = member
            .commit(
                fixture.session(),
                &[&bob_key_package],
                &[],
                &[],
                None,
                |_| unreachable!("the Commit carries no AppDataUpdate"),
            )
            .expect("commit");
        assert!(!committed.commit.is_empty());
        assert!(
            committed.welcome.is_some(),
            "a Commit that adds a member carries a Welcome"
        );
        assert!(!committed.group_info.is_empty());

        // Pending: the group has not moved, and the leaves of the epoch
        // it would move to are already readable.
        assert_eq!(member.pending_commit(), PendingCommit::Staged);
        assert_eq!(member.epoch(), 0);
        let pending = member.pending_view().expect("a Commit is pending");
        assert_eq!(
            pending.leaves.len(),
            2,
            "alice's leaf and the one bob is added at"
        );
        let added: Vec<&[u8]> = pending
            .leaves
            .iter()
            .filter(|leaf| leaf.index.is_none())
            .map(|leaf| leaf.leaf.credential_content())
            .collect();
        assert_eq!(added, vec![b"bob".as_slice()], "the added leaf is bob's");
        assert!(
            pending
                .leaves
                .iter()
                .all(|leaf| leaf.index.is_some() || leaf.changed),
            "an added leaf is a changed leaf"
        );
        assert!(
            pending.removes.is_empty() && pending.app_data.is_empty(),
            "the Commit only adds"
        );

        member
            .merge_pending_commit(fixture.session())
            .expect("merge");
        assert_eq!(member.epoch(), 1);
        assert_eq!(member.pending_commit(), PendingCommit::None);
        let mut identities: Vec<&[u8]> = member
            .group()
            .leaves()
            .into_iter()
            .map(|(_, leaf)| leaf.credential_content())
            .collect();
        identities.sort_unstable();
        assert_eq!(identities, vec![b"alice".as_slice(), b"bob".as_slice()]);
    }

    /// Decision mimid-krmn.10: a Welcome the caller refuses leaves no
    /// group behind. The trait's `check` runs before the library
    /// stores anything, so there is no state to undo and no
    /// half-joined group to find after a crash.
    ///
    /// At the trait, not through `Member`: this is what a second
    /// backend has to satisfy, and `Member`'s own test
    /// (`member_mls_rs.rs`) cannot say whether the property comes from
    /// the interface or from the caller staging the join itself.
    #[test]
    fn a_refused_welcome_stores_no_group() {
        let alice = Fixture::new();
        let suites = [u16::from(crate::identity::CIPHERSUITE)];
        let spec = GroupSpec {
            group_id: b"room",
            external_senders: &[],
            app_data: &[],
            extensions: &[],
            leaf: leaf_spec(b"alice", &[], &suites),
        };
        let mut group = OpenMlsMember::create(alice.session(), &spec).expect("create");

        let bob = Identity::generate(b"bob", Store::open_in_memory().expect("store")).expect("bob");
        let key_package = bob.key_package(KeyPackageKind::OneTime).expect("bob kp");
        let committed = group
            .commit(alice.session(), &[&key_package], &[], &[], None, |_| {
                unreachable!("no AppDataUpdate")
            })
            .expect("commit");
        group.merge_pending_commit(alice.session()).expect("merge");
        let welcome = committed.welcome.expect("an Add carries a Welcome");
        let tree = group.ratchet_tree().expect("tree");

        // Bob refuses what he is shown.
        let lists = bob.leaf_lists(&[]).expect("lists");
        let refused = OpenMlsMember::join_welcome(
            bob.session(),
            &welcome,
            Some(&tree),
            &lists.spec(),
            |view| {
                assert_eq!(view.group_id, b"room");
                assert_eq!(view.leaves.len(), 2, "the view shows the whole tree");
                assert_eq!(
                    view.inviter.credential_content(),
                    b"alice",
                    "the inviter is the leaf that signed the GroupInfo"
                );
                Err::<(), _>(MemberError::Join("bob says no".into()))
            },
        );
        assert!(
            matches!(refused, Err(MemberError::Join(_))),
            "the caller's refusal is the error"
        );

        // Nothing was stored: the group is not there, and the
        // KeyPackage the Welcome was addressed to is still usable, so
        // bob can be invited again.
        let session = bob.session();
        let loaded = OpenMlsMember::load(session.state, session.connection, session.owner, b"room")
            .expect("load");
        assert!(loaded.is_none(), "a refused Welcome stores no group");

        // The same Welcome joins once bob accepts it, which proves the
        // refusal consumed nothing.
        let (joined, inviter) = OpenMlsMember::join_welcome(
            bob.session(),
            &welcome,
            Some(&tree),
            &lists.spec(),
            |view| Ok(view.inviter.credential_content().to_vec()),
        )
        .expect("bob joins");
        assert_eq!(inviter, b"alice");
        assert_eq!(joined.group_id(), b"room");
        assert_eq!(joined.epoch(), 1);
    }

    /// Decision mimid-krmn.10 for the other joining path: an external
    /// join the caller refuses leaves no group behind. `build_group`
    /// writes nothing and `finalize` is the write, so `plan` runs
    /// between them.
    ///
    /// Also pins what `plan` is given, since nothing else can: the
    /// verified GroupContext, the tree, and the joiner's own earlier
    /// leaf when the tree has one.
    #[test]
    fn a_refused_external_join_stores_no_group() {
        let alice = Fixture::new();
        let suites = [u16::from(crate::identity::CIPHERSUITE)];
        let spec = GroupSpec {
            group_id: b"room",
            external_senders: &[],
            app_data: &[],
            extensions: &[],
            leaf: leaf_spec(b"alice", &[], &suites),
        };
        let mut group = OpenMlsMember::create(alice.session(), &spec).expect("create");
        let committed = group
            .commit(alice.session(), &[], &[], &[], None, |_| unreachable!())
            .expect("commit");
        group.merge_pending_commit(alice.session()).expect("merge");
        let group_info = committed.group_info;
        let tree = group.ratchet_tree().expect("tree");

        let bob = Identity::generate(b"bob", Store::open_in_memory().expect("store")).expect("bob");
        let lists = bob.leaf_lists(&[]).expect("lists");

        let refused = OpenMlsMember::join_external(
            bob.session(),
            &group_info,
            Some(&tree),
            &[],
            &lists.spec(),
            |view| {
                assert_eq!(view.group_id, b"room");
                assert_eq!(view.leaves.len(), 1, "alice alone");
                assert_eq!(view.leaves[0].1.credential_content(), b"alice");
                assert_eq!(view.resync, None, "bob has no earlier leaf in this tree");
                Err::<(Vec<(ComponentId, AppDataOp)>, ()), _>(MemberError::Join(
                    "bob says no".into(),
                ))
            },
            |_| unreachable!("the plan refused, so nothing resolves"),
        );
        assert!(
            matches!(refused, Err(MemberError::Join(_))),
            "the caller's refusal is the error"
        );

        let session = bob.session();
        let loaded = OpenMlsMember::load(session.state, session.connection, session.owner, b"room")
            .expect("load");
        assert!(loaded.is_none(), "a refused external join stores no group");

        // Accepting works from the same GroupInfo, so the refusal
        // consumed nothing.
        let (joined, _, planned) = OpenMlsMember::join_external(
            bob.session(),
            &group_info,
            Some(&tree),
            &[],
            &lists.spec(),
            |view| Ok((Vec::new(), view.leaves.len())),
            |_| Ok(Vec::new()),
        )
        .expect("bob joins");
        assert_eq!(planned, 1, "the plan's answer comes back with the group");
        assert_eq!(joined.group_id(), b"room");
    }

    /// An incoming proposal is readable before it is stored, which is
    /// what [`MlsMember::proposal`] is for: mimid checks a proposal's
    /// leaf and its did:webvh rules and drops a duplicate, and
    /// [`MlsMember::store_proposal`] consumes the processed message, so
    /// there is no second chance to look.
    #[test]
    fn an_incoming_proposal_is_read_before_it_is_stored() {
        const LOG: ComponentId = 0xf00d;

        let fixture = Fixture::new();
        let suites = [u16::from(crate::identity::CIPHERSUITE)];
        let app_data = [(LOG, b"before".to_vec())];
        let spec = GroupSpec {
            group_id: b"room",
            external_senders: &[],
            app_data: &app_data,
            extensions: &[],
            leaf: leaf_spec(b"alice", &[], &suites),
        };
        let mut alice = OpenMlsMember::create(fixture.session(), &spec).expect("create");

        let message = alice
            .propose(
                fixture.session(),
                &ProposalSpec {
                    removes: &[],
                    app_updates: &[(LOG, AppDataOp::Update(vec![b"after".to_vec()]))],
                    self_remove: false,
                    credential: None,
                },
            )
            .expect("propose");

        let processed = alice
            .process(fixture.session(), &message, |_| {
                unreachable!("a proposal is not a Commit, so nothing resolves")
            })
            .expect("process");
        let view = alice
            .proposal(&processed)
            .expect("read")
            .expect("the message is a proposal");
        match &view.kind {
            ProposalKind::AppDataUpdate(component_id, AppDataOp::Update(updates)) => {
                assert_eq!(*component_id, LOG);
                assert_eq!(
                    updates,
                    &vec![b"after".to_vec()],
                    "the operation is the proposal's own single update"
                );
            }
            _ => panic!("an AppDataUpdate proposal reads back as one"),
        }
        assert_eq!(view.removes(), None, "an AppDataUpdate removes no leaf");
        assert_eq!(view.app_data_component(), Some(LOG));
        let reference = view.reference.clone();

        // Nothing was applied: reading a proposal is not processing it.
        assert_eq!(
            AppData::app_data(alice.group(), LOG),
            Some(b"before".as_slice()),
            "reading a proposal must not apply it"
        );

        // This is the echo: the library stored alice's proposal when
        // she made it, and the hub has now sent it back to her. The
        // view's reference is the stored one's, which is how the caller
        // recognises the repeat and declines to store a second copy.
        // Two copies would make a Commit reference one AppDataUpdate
        // and apply it twice.
        let stored = alice.cached_proposals();
        assert_eq!(stored.len(), 1, "the library stored alice's own proposal");
        assert_eq!(
            stored[0].reference, reference,
            "the echoed proposal is recognised as the stored one"
        );
        assert_eq!(stored[0].app_data_component(), Some(LOG));

        // Storing it anyway is what the caller must not do, and the
        // library does not stop it: the duplicate is the caller's to
        // prevent, which is why reading comes first.
        alice
            .store_proposal(fixture.session(), processed)
            .expect("store");
        assert_eq!(
            alice.cached_proposals().len(),
            2,
            "the library keeps duplicates, so the caller checks first"
        );
    }

    /// A Commit this member does not want is cleared, and the group is
    /// as it was: the trait promises the group changes at the merge and
    /// not before.
    #[test]
    fn a_cleared_commit_leaves_the_group_alone() {
        let fixture = Fixture::new();
        let suites = [u16::from(crate::identity::CIPHERSUITE)];
        let spec = GroupSpec {
            group_id: b"room",
            external_senders: &[],
            app_data: &[],
            extensions: &[],
            leaf: leaf_spec(b"alice", &[], &suites),
        };
        let mut member = OpenMlsMember::create(fixture.session(), &spec).expect("create");
        let bob = Identity::generate(b"bob", Store::open_in_memory().expect("store")).expect("bob");
        let bob_key_package = bob.key_package(KeyPackageKind::OneTime).expect("bob kp");
        member
            .commit(
                fixture.session(),
                &[&bob_key_package],
                &[],
                &[],
                None,
                |_| unreachable!("the Commit carries no AppDataUpdate"),
            )
            .expect("commit");

        member
            .clear_pending_commit(fixture.session())
            .expect("clear");
        assert_eq!(member.pending_commit(), PendingCommit::None);
        assert_eq!(member.epoch(), 0);
        assert_eq!(member.group().leaves().len(), 1, "bob was never added");
        assert!(member.pending_view().is_none());
    }

    /// The padding a group pads its PrivateMessages to is the caller's
    /// to set, and setting it changes nothing else about the group.
    #[test]
    fn padding_is_set_and_read_back() {
        let fixture = Fixture::new();
        let suites = [u16::from(crate::identity::CIPHERSUITE)];
        let spec = GroupSpec {
            group_id: b"room",
            external_senders: &[],
            app_data: &[],
            extensions: &[],
            leaf: leaf_spec(b"alice", &[], &suites),
        };
        let mut member = OpenMlsMember::create(fixture.session(), &spec).expect("create");
        assert_eq!(member.padding(), 0);

        member.set_padding(fixture.session(), 64).expect("set");
        assert_eq!(member.padding(), 64);
        assert_eq!(member.epoch(), 0, "padding is not a group change");
        assert!(member.is_active());
    }

    /// The leaf's `capabilities` answer by proposal type, which is what
    /// mimid asks of `app_data_update` before a Commit that changes a
    /// record (decision mimid-1wgh.4.81.37). 0x0008 is AppDataUpdate
    /// (mls-extensions-11 §7.2.1) and 0xf0f0 is no proposal type at all.
    #[test]
    fn the_view_answers_for_a_leaf_capabilities() {
        let identity =
            Identity::generate(b"alice", Store::open_in_memory().expect("store")).expect("alice");
        let key_package = leaf_of(&identity);
        let leaf = key_package.leaf_node();

        assert!(leaf.supports_proposal_type(0x0008));
        assert!(!leaf.supports_proposal_type(0xf0f0));
    }
}

/// An OpenMLS group as one member holds it.
///
/// A thin handle: every method is the library call `member.rs` used to
/// make directly, with the arguments mimid's policy decided. The
/// translation it does is between mimid's spec-named values and
/// OpenMLS's types, and nothing else — no rule of the drafts is checked
/// here, because every one of them is mimid's (bead mimid-xhtb.2).
#[derive(Debug)]
pub struct OpenMlsMember {
    group: ::openmls::group::MlsGroup,
}

impl OpenMlsMember {
    /// Wraps `group`, which stops checking the `lifetime` of leaves it
    /// receives in Proposals and Commits (RFC 9420 §7.3; decision
    /// mimid-1wgh.4.56: mimid judges a leaf's lifetime itself, or not at
    /// all, and never lets the library refuse one for it).
    ///
    /// OpenMLS does not store the policy, so every constructor and every
    /// reload comes through here. It is the backend's to set and not a
    /// field of a spec, because the contract above says no library
    /// refuses a leaf for its lifetime: a backend with no such check has
    /// nothing to do here.
    fn from_group(mut group: ::openmls::group::MlsGroup) -> Self {
        group.set_leaf_node_lifetime_policy(::openmls::group::LeafNodeLifetimePolicy::Skip);
        Self { group }
    }
}

/// The provider a session's state, connection and owner make.
fn provider<'a>(session: &Session<'a, OpenMlsState, SignatureKeyPair>) -> Provider<'a> {
    session.state.provider(session.connection, session.owner)
}

/// `spec` as OpenMLS's leaf capabilities.
fn capabilities(spec: &LeafSpec<'_>, rand: &impl OpenMlsRand) -> Capabilities {
    let built = Capabilities::builder()
        .ciphersuites(
            spec.ciphersuites
                .iter()
                .copied()
                .map(Ciphersuite::try_from)
                .filter_map(Result::ok)
                .collect(),
        )
        .credentials(
            spec.credential_types
                .iter()
                .copied()
                .map(CredentialType::from)
                .collect(),
        )
        .extensions(
            spec.extension_types
                .iter()
                .copied()
                .map(ExtensionType::from)
                .collect(),
        )
        .proposals(
            spec.proposal_types
                .iter()
                .copied()
                .map(ProposalType::from)
                .collect(),
        )
        .build();
    if spec.grease {
        built.with_grease(rand)
    } else {
        built
    }
}

/// `spec` as the leaf's extensions: its `app_data_dictionary`
/// (mls-extensions-11 §5) and nothing else, because that is all mimid
/// puts in a leaf.
pub(crate) fn leaf_extensions(
    entries: &[(ComponentId, Vec<u8>)],
) -> Result<Extensions<LeafNode>, MemberError> {
    let Some(extension) = dictionary(entries) else {
        return Ok(Extensions::empty());
    };
    Extensions::from_vec(vec![Extension::AppDataDictionary(extension)])
        .map_err(|e| MemberError::Create(e.into()))
}

/// `spec`'s credential, bound to the key `signer` holds.
fn credential_with_key(spec: &LeafSpec<'_>, signer: &SignatureKeyPair) -> CredentialWithKey {
    CredentialWithKey {
        credential: Credential::new(
            CredentialType::from(spec.credential_type),
            spec.credential_content.to_vec(),
        ),
        signature_key: signer.to_public_vec().into(),
    }
}

/// `entries` as an OpenMLS `app_data_dictionary` extension, or `None`
/// when there are none.
fn dictionary(entries: &[(ComponentId, Vec<u8>)]) -> Option<AppDataDictionaryExtension> {
    (!entries.is_empty()).then(|| {
        let mut dictionary = AppDataDictionary::new();
        for (component_id, data) in entries {
            dictionary.insert(*component_id, data.clone());
        }
        AppDataDictionaryExtension::new(dictionary)
    })
}

impl MlsMember for OpenMlsMember {
    type State = OpenMlsState;
    type Signer = SignatureKeyPair;
    type Processed = ::openmls::prelude::ProcessedMessage;
    type Staged = Box<::openmls::group::StagedCommit>;

    fn create(
        session: Session<'_, Self::State, Self::Signer>,
        spec: &GroupSpec<'_>,
    ) -> Result<Self, MemberError> {
        let provider = provider(&session);
        let mut extensions = Vec::new();
        if !spec.external_senders.is_empty() {
            extensions.push(Extension::ExternalSenders(
                spec.external_senders
                    .iter()
                    .map(|(credential_type, content, signature_key)| {
                        ExternalSender::new(
                            signature_key.clone().into(),
                            Credential::new(
                                CredentialType::from(*credential_type),
                                content.clone(),
                            ),
                        )
                    })
                    .collect(),
            ));
        }
        if let Some(extension) = dictionary(spec.app_data) {
            extensions.push(Extension::AppDataDictionary(extension));
        }
        for (extension_type, body) in spec.extensions {
            extensions.push(Extension::Unknown(
                *extension_type,
                ::openmls::extensions::UnknownExtension(body.clone()),
            ));
        }
        let extensions =
            Extensions::from_vec(extensions).map_err(|e| MemberError::Create(e.into()))?;
        let leaf_extensions = leaf_extensions(spec.leaf.app_data)?;
        let group = ::openmls::group::MlsGroup::builder()
            .with_group_id(GroupId::from_slice(spec.group_id))
            .ciphersuite(crate::identity::CIPHERSUITE)
            // RFC 9420 §6: handshake messages in the clear so the hub can
            // order Commits, application messages encrypted. mimid's
            // choice, not the library's (decision mimid-1wgh.4.3).
            .with_wire_format_policy(::openmls::group::MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .with_capabilities(capabilities(&spec.leaf, provider.rand()))
            .with_leaf_node_extensions(leaf_extensions)
            .map_err(|e| MemberError::Create(e.into()))?
            .with_group_context_extensions(extensions)
            .build(
                &provider,
                session.signer,
                credential_with_key(&spec.leaf, session.signer),
            )
            .map_err(|e| MemberError::Create(e.into()))?;
        Ok(Self::from_group(group))
    }

    fn load(
        state: &Self::State,
        connection: &Connection,
        owner: &[u8],
        group_id: &[u8],
    ) -> Result<Option<Self>, MemberError> {
        let provider = state.provider(connection, owner);
        ::openmls::group::MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id))
            .map_err(|e| MemberError::Load(e.into()))
            .map(|group| group.map(Self::from_group))
    }

    fn group_id(&self) -> &[u8] {
        self.group.group_id().as_slice()
    }

    fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    fn own_leaf_index(&self) -> u32 {
        self.group.own_leaf_index().u32()
    }

    fn is_active(&self) -> bool {
        self.group.is_active()
    }

    fn ciphersuite(&self) -> u16 {
        self.group.ciphersuite().into()
    }

    fn epoch_authenticator(&self) -> &[u8] {
        self.group.epoch_authenticator().as_slice()
    }

    fn own_leaf(&self) -> Option<&dyn LeafView> {
        self.group.own_leaf().map(|leaf| leaf as &dyn LeafView)
    }

    fn group(&self) -> &dyn GroupView {
        self.group.public_group()
    }

    fn external_senders(&self) -> Result<Vec<Vec<u8>>, MemberError> {
        self.group.extensions().external_senders().map_or_else(
            || Ok(Vec::new()),
            |senders| {
                senders
                    .iter()
                    .map(|sender| {
                        sender
                            .tls_serialize_detached()
                            .map_err(|e| MemberError::Encode(e.into()))
                    })
                    .collect()
            },
        )
    }

    fn ratchet_tree(&self) -> Result<Vec<u8>, MemberError> {
        self.group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|e| MemberError::Storage(e.into()))
    }

    fn padding(&self) -> usize {
        self.group.configuration().padding_size()
    }

    fn pending_commit(&self) -> PendingCommit {
        // OpenMLS keeps the staged Commit itself, in its storage, so a
        // reload finds it whole: never PendingCommit::EchoOnly.
        if self.group.pending_commit().is_some() {
            PendingCommit::Staged
        } else {
            PendingCommit::None
        }
    }

    fn set_padding(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        block: usize,
    ) -> Result<(), MemberError> {
        // Only the padding changes: every other field keeps what the
        // group was made or joined with, so this is not a way to change
        // the wire format policy behind mimid's back.
        let current = self.group.configuration();
        let config = ::openmls::group::MlsGroupJoinConfig::builder()
            .wire_format_policy(current.wire_format_policy())
            .sender_ratchet_configuration(*current.sender_ratchet_configuration())
            .padding_size(block)
            .build();
        self.group
            .set_configuration(provider(&session).storage(), &config)
            .map_err(|e| MemberError::Storage(e.into()))
    }

    fn merge_pending_commit(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
    ) -> Result<(), MemberError> {
        self.group
            .merge_pending_commit(&provider(&session))
            .map_err(|e| MemberError::Commit(e.into()))
    }

    fn clear_pending_commit(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
    ) -> Result<(), MemberError> {
        self.group
            .clear_pending_commit(provider(&session).storage())
            .map_err(|e| MemberError::Commit(e.into()))
    }

    fn remove_proposal(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        reference: &ProposalRef,
    ) -> Result<(), MemberError> {
        let reference = proposal_ref(reference)?;
        match self
            .group
            .remove_pending_proposal(provider(&session).storage(), &reference)
        {
            Ok(()) => Ok(()),
            // The trait promises that removing one that is not cached
            // does nothing, so OpenMLS's "not found" is not an error
            // here.
            Err(::openmls::group::RemoveProposalError::ProposalNotFound) => Ok(()),
            Err(e) => Err(MemberError::Storage(e.into())),
        }
    }

    fn sender(&self, processed: &Self::Processed) -> Result<Sender, MemberError> {
        sender_of(processed.sender())
    }

    fn send(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        data: &[u8],
        safe_aad: &[(ComponentId, Vec<u8>)],
    ) -> Result<Vec<u8>, MemberError> {
        let provider = provider(&session);
        // mls-extensions-11 §4.9: Safe AAD is on for a group exactly
        // when its dictionary holds the `safe_aad` component. Items are
        // staged whenever it is on, empty list included, so a previous
        // message's items cannot carry over.
        let required =
            AppData::app_data(self.group.public_group(), crate::identity::SAFE_AAD).is_some();
        if required {
            let items = safe_aad
                .iter()
                .map(|(component_id, item)| {
                    ::openmls::framing::SafeAadItem::new(*component_id, item.clone())
                })
                .collect::<Vec<_>>();
            self.group
                .set_safe_aad(items)
                .map_err(|e| MemberError::InvalidSafeAad(e.into()))?;
        } else if !safe_aad.is_empty() {
            return Err(MemberError::SafeAadNotEnabled);
        }
        match self.group.create_message(&provider, session.signer, data) {
            Ok(message) => message
                .tls_serialize_detached()
                .map_err(|e| MemberError::Encode(e.into())),
            Err(e) => {
                // The library keeps staged items after a failure. Clear
                // them so they cannot leak into a later message.
                if required {
                    self.group
                        .set_safe_aad(Vec::new())
                        .map_err(|e| MemberError::InvalidSafeAad(e.into()))?;
                }
                Err(MemberError::Send(e.into()))
            }
        }
    }

    fn export_secret(
        &self,
        session: Session<'_, Self::State, Self::Signer>,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>, MemberError> {
        self.group
            .export_secret(provider(&session).crypto(), label, context, length)
            .map_err(|e| MemberError::Export(e.into()))
    }

    fn safe_export_secret(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        component_id: ComponentId,
    ) -> Result<Vec<u8>, MemberError> {
        let provider = provider(&session);
        self.group
            .safe_export_secret(provider.crypto(), provider.storage(), component_id)
            .map(|secret| secret.as_slice().to_vec())
            .map_err(|e| match e {
                // §4.4's puncture, told apart from every other failure
                // because it is the one a new epoch fixes (bead
                // mimid-1wgh.129).
                ::openmls::prelude::SafeExportSecretError::ApplicationExportTree(
                    ::openmls::schedule::PprfError::PuncturedInput,
                ) => MemberError::SecretConsumed,
                other => MemberError::Export(other.into()),
            })
    }

    fn inspect_welcome<T>(
        session: Session<'_, Self::State, Self::Signer>,
        welcome: &[u8],
        ratchet_tree: Option<&[u8]>,
        read: impl FnOnce(&WelcomeView<'_>) -> Result<T, MemberError>,
    ) -> Result<T, MemberError> {
        let provider = provider(&session);
        let (staged, tree, _) = stage_welcome(&provider, welcome, ratchet_tree)?;
        // As in `join_welcome`, and for the same reason: the library
        // exposes no leaf but this member's own.
        let tree = tree
            .ok_or_else(|| MemberError::Join("the library staged no ratchet tree".into()))?
            .into_verified(
                staged.group_context().ciphersuite(),
                provider.crypto(),
                staged.group_context().group_id(),
            )
            .map_err(|e| MemberError::Join(e.into()))?;
        let inviter = staged
            .welcome_sender()
            .map_err(|e| MemberError::Join(e.into()))?;
        read(&WelcomeView {
            context: staged.group_context().extensions(),
            group_id: staged.group_context().group_id().as_slice(),
            epoch: staged.group_context().epoch().as_u64(),
            leaves: tree.leaves().map(|leaf| leaf as &dyn LeafView).collect(),
            inviter,
        })
        // `staged` is dropped here: nothing was written, and the
        // KeyPackage the Welcome was addressed to is still stored.
    }

    fn join_welcome<T>(
        session: Session<'_, Self::State, Self::Signer>,
        welcome: &[u8],
        ratchet_tree: Option<&[u8]>,
        leaf: &LeafSpec<'_>,
        check: impl FnOnce(&WelcomeView<'_>) -> Result<T, MemberError>,
    ) -> Result<(Self, T), MemberError> {
        // The leaf the Welcome admits is the one this member's
        // KeyPackage carried, so there is nothing to materialize here:
        // `leaf` is taken only so that a backend which does build a leaf
        // on joining has it, and so that the trait reads the same at
        // every constructor.
        let _ = leaf;
        let provider = provider(&session);
        let (staged, tree, key_package) = stage_welcome(&provider, welcome, ratchet_tree)?;

        // The tree the staging just verified against the signed
        // GroupInfo, verified again to reach its leaves.
        //
        // ponytail: OpenMLS's StagedWelcome exposes no leaf but this
        // member's own, so there is no other way in. Ceiling: every
        // Welcome join checks the leaf signatures twice. Upgrade: a
        // StagedWelcome tree accessor, which is a change to the openmls
        // fork and needs Mark's approval (bead mimid-ksrh).
        let tree = tree
            .ok_or_else(|| MemberError::Join("the library staged no ratchet tree".into()))?
            .into_verified(
                staged.group_context().ciphersuite(),
                provider.crypto(),
                staged.group_context().group_id(),
            )
            .map_err(|e| MemberError::Join(e.into()))?;
        let inviter = staged
            .welcome_sender()
            .map_err(|e| MemberError::Join(e.into()))?;
        let view = WelcomeView {
            context: staged.group_context().extensions(),
            group_id: staged.group_context().group_id().as_slice(),
            epoch: staged.group_context().epoch().as_u64(),
            leaves: tree.leaves().map(|leaf| leaf as &dyn LeafView).collect(),
            inviter,
        };
        // Nothing has been stored yet: `into_group` below is the write,
        // so a refusal here leaves no group behind (decision
        // mimid-krmn.10).
        let checked = check(&view)?;
        drop(view);

        // The library keeps a KeyPackage through `into_group` only when
        // it carries the pre-standard type-10 last-resort marker. mimid
        // marks a last-resort KeyPackage with the mls-extensions-11 §6.4
        // component instead, so its bundle is saved here and put back
        // after a successful join (decision mimid-1wgh.12.16; bug
        // mimid-hehk.313).
        let last_resort = last_resort_bundle(&provider, key_package.as_ref())?;
        let group = staged.into_group(&provider).map_err(welcome_error)?;
        if let Some((reference, bundle)) = last_resort {
            use openmls_traits::storage::StorageProvider as _;

            // Same connection as `into_group`, so a caller's transaction
            // covers the delete it just did and this write together.
            provider
                .storage()
                .write_key_package(&reference, &bundle)
                .map_err(|e| MemberError::Storage(e.into()))?;
        }
        Ok((Self::from_group(group), checked))
    }

    fn join_external<T>(
        session: Session<'_, Self::State, Self::Signer>,
        group_info: &[u8],
        ratchet_tree: Option<&[u8]>,
        app_updates: &[(ComponentId, AppDataOp)],
        leaf: &LeafSpec<'_>,
        plan: impl FnOnce(
            &ExternalJoinView<'_>,
        ) -> Result<(Vec<(ComponentId, AppDataOp)>, T), MemberError>,
        resolve: impl FnOnce(&[(ComponentId, AppDataOp)]) -> Result<Resolved, MemberError>,
    ) -> Result<(Self, Committed, T), MemberError> {
        let provider = provider(&session);
        let message = ::openmls::prelude::MlsMessageIn::tls_deserialize_exact(group_info)
            .map_err(|e| MemberError::Decode(e.into()))?;
        let ::openmls::prelude::MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
            return Err(MemberError::UnexpectedMessage);
        };
        // Decision mimid-1wgh.23: this backend's key and leaf are suite 1.
        if group_info.ciphersuite() != crate::identity::CIPHERSUITE {
            return Err(MemberError::InvalidGroupInfo(
                "the group does not use ciphersuite 1".into(),
            ));
        }
        let tree = ratchet_tree
            .map(|bytes| {
                ::openmls::prelude::RatchetTreeIn::tls_deserialize_exact(bytes)
                    .map_err(|e| MemberError::Decode(e.into()))
            })
            .transpose()?;
        // The library refuses a group id its store holds when creating a
        // group and when joining by Welcome, but not here, and `finalize`
        // writes the new group over the stored one (bead mimid-hehk.122).
        if ::openmls::group::MlsGroup::load(
            provider.storage(),
            group_info.group_context().group_id(),
        )
        .map_err(|e| MemberError::Load(e.into()))?
        .is_some()
        {
            return Err(MemberError::GroupAlreadyExists);
        }
        // The tree `build_group` will use: the GroupInfo's own, else the
        // one given. Kept for the view, which needs the leaves.
        let view_tree = group_info
            .extensions()
            .ratchet_tree()
            .map(|extension| extension.ratchet_tree().clone())
            .or_else(|| tree.clone())
            .map(|tree| (tree, group_info.clone()));

        let config = ::openmls::group::MlsGroupJoinConfig::builder()
            .wire_format_policy(::openmls::group::MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut builder = ::openmls::group::MlsGroup::external_commit_builder()
            .with_config(config)
            // RFC 9420 §7.3; decision mimid-1wgh.4.56.
            .skip_lifetime_validation();
        if let Some(tree) = tree {
            builder = builder.with_ratchet_tree(tree);
        }
        // build_group writes nothing to storage; finalize does.
        let builder = builder
            .build_group(
                &provider,
                group_info,
                credential_with_key(leaf, session.signer),
            )
            .map_err(|e| match e {
                ::openmls::prelude::ExternalCommitBuilderError::MissingRatchetTree => {
                    MemberError::MissingRatchetTree
                }
                ::openmls::prelude::ExternalCommitBuilderError::MissingExternalPub => {
                    MemberError::MissingExternalPub
                }
                ::openmls::prelude::ExternalCommitBuilderError::PublicGroupError(e) => {
                    MemberError::InvalidGroupInfo(e.into())
                }
                e => MemberError::Join(e.into()),
            })?;

        // Decision mimid-1wgh.4.54: the library gives no access to the
        // staged external Commit before `finalize` stores it, so the
        // group is read from a scratch `PublicGroup` built from the same
        // verified GroupInfo and tree. Nothing of it is kept.
        //
        // ponytail: this verifies the tree a second time. Ceiling: every
        // external join pays for two tree builds. Upgrade: an accessor on
        // the external commit builder, a change to the openmls fork that
        // needs Mark's approval (bead mimid-ksrh).
        let (tree, info) = view_tree.ok_or(MemberError::MissingRatchetTree)?;
        let scratch = ::openmls_rust_crypto::OpenMlsRustCrypto::default();
        // RFC 9420 §7.3; decision mimid-1wgh.4.56.
        let (scratch_group, _) = ::openmls::group::PublicGroup::from_external_with_lifetime_policy(
            provider.crypto(),
            scratch.storage(),
            tree,
            info,
            ::openmls::group::ProposalStore::new(),
            ::openmls::group::LeafNodeLifetimePolicy::Skip,
        )
        .map_err(|e| MemberError::Join(e.into()))?;
        let own_key = session.signer.public();
        let view = ExternalJoinView {
            context: scratch_group.group_context().extensions(),
            group_id: scratch_group.group_context().group_id().as_slice(),
            epoch: scratch_group.group_context().epoch().as_u64(),
            leaves: scratch_group
                .members()
                .filter_map(|member| {
                    Some((
                        member.index.u32(),
                        scratch_group.leaf(member.index)? as &dyn LeafView,
                    ))
                })
                .collect(),
            resync: scratch_group
                .members()
                .find(|member| member.signature_key == own_key)
                .map(|member| member.index.u32()),
        };
        // Nothing is stored yet: `finalize` below is the write, so a
        // refusal here leaves no group behind (decision mimid-krmn.10).
        let (extra, planned) = plan(&view)?;
        drop(view);
        drop(scratch_group);

        let mut all: Vec<(ComponentId, AppDataOp)> = app_updates.to_vec();
        all.extend(extra);
        let mut builder = builder;
        for proposal in app_data_update_proposals(&all)? {
            builder = builder.add_app_data_update_proposal(proposal);
        }
        let leaf_parameters = ::openmls::prelude::LeafNodeParameters::builder()
            .with_capabilities(capabilities(leaf, provider.rand()))
            .with_extensions(leaf_extensions(leaf.app_data)?)
            .build();
        let mut builder = builder
            .leaf_node_parameters(leaf_parameters)
            .load_psks(provider.storage())
            .map_err(|e| MemberError::Commit(e.into()))?
            // Without a ratchet_tree extension, as in `commit`.
            .create_group_info(true);
        apply_app_data(&mut builder, resolve)?;
        let (group, bundle) = builder
            .build(provider.rand(), provider.crypto(), session.signer, |_| true)
            .map_err(|e| MemberError::Commit(e.into()))?
            .finalize(&provider)
            .map_err(|e| MemberError::Merge(e.into()))?;
        Ok((Self::from_group(group), committed(bundle)?, planned))
    }

    fn commit(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        adds: &[&[u8]],
        removes: &[u32],
        app_updates: &[(ComponentId, AppDataOp)],
        credential: Option<&dyn CredentialView>,
        resolve: impl FnOnce(&[(ComponentId, AppDataOp)]) -> Result<Resolved, MemberError>,
    ) -> Result<Committed, MemberError> {
        let provider = provider(&session);
        let key_packages = adds
            .iter()
            .map(|bytes| {
                ::openmls::prelude::KeyPackageIn::tls_deserialize_exact(bytes)
                    .map_err(|e| MemberError::InvalidKeyPackage(e.into()))?
                    .validate(
                        provider.crypto(),
                        ::openmls::versions::ProtocolVersion::Mls10,
                    )
                    .map_err(|e| MemberError::InvalidKeyPackage(e.into()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut builder =
            self.group
                .commit_builder()
                .propose_adds(key_packages)
                .propose_removals(removes.iter().copied().map(LeafNodeIndex::new))
                .add_proposals(app_data_update_proposals(app_updates)?.into_iter().map(
                    |proposal| {
                        ::openmls::messages::proposals::Proposal::AppDataUpdate(Box::new(proposal))
                    },
                ));
        if let Some(credential) = credential {
            builder = builder.leaf_node_parameters(
                ::openmls::prelude::LeafNodeParameters::builder()
                    .with_credential_with_key(::openmls::prelude::CredentialWithKey {
                        credential: ::openmls::prelude::Credential::new(
                            credential.credential_type().into(),
                            credential.credential_content().to_vec(),
                        ),
                        signature_key: session.signer.public().into(),
                    })
                    .build(),
            );
        }
        let mut builder = builder
            .load_psks(provider.storage())
            .map_err(|e| MemberError::Commit(e.into()))?
            // Without a ratchet_tree extension: the group's config leaves
            // use_ratchet_tree_extension off (protocol-07 §5.3).
            .create_group_info(true);
        apply_app_data(&mut builder, resolve)?;
        let bundle = builder
            .build(provider.rand(), provider.crypto(), session.signer, |_| true)
            .map_err(|e| MemberError::Commit(e.into()))?
            .stage_commit(&provider)
            .map_err(|e| MemberError::Commit(e.into()))?;
        committed(bundle)
    }

    fn propose(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        proposal: &ProposalSpec<'_>,
    ) -> Result<Vec<u8>, MemberError> {
        let provider = provider(&session);
        let message = if proposal.self_remove {
            self.group
                .leave_group_via_self_remove(&provider, session.signer)
                .map_err(|e| MemberError::Propose(e.into()))?
        } else if let Some(credential) = proposal.credential {
            let parameters = ::openmls::prelude::LeafNodeParameters::builder()
                .with_credential_with_key(::openmls::prelude::CredentialWithKey {
                    credential: ::openmls::prelude::Credential::new(
                        credential.credential_type().into(),
                        credential.credential_content().to_vec(),
                    ),
                    signature_key: session.signer.public().into(),
                })
                .build();
            self.group
                .propose_self_update(&provider, session.signer, parameters)
                .map_err(|e| MemberError::Propose(e.into()))?
                .0
        } else if let Some((component_id, operation)) = proposal.app_updates.first() {
            let operation = match operation {
                AppDataOp::Update(updates) => {
                    let update = updates
                        .first()
                        .ok_or(MemberError::InvalidAppDataUpdate(*component_id))?;
                    ::openmls::messages::proposals::AppDataUpdateOperation::Update(
                        update.clone().into(),
                    )
                }
                AppDataOp::Remove => ::openmls::messages::proposals::AppDataUpdateOperation::Remove,
                AppDataOp::Conflict => {
                    return Err(MemberError::InvalidAppDataUpdate(*component_id));
                }
            };
            self.group
                .propose_app_data_update(&provider, session.signer, *component_id, operation)
                .map_err(|e| MemberError::Propose(e.into()))?
                .0
        } else if let Some(&index) = proposal.removes.first() {
            // A member's Remove of its own leaf is the library's
            // `leave_group`, which every MLS library spells separately
            // from removing somebody else (protocol-07 §3.5 step 1).
            if index == self.group.own_leaf_index().u32() {
                self.group
                    .leave_group(&provider, session.signer)
                    .map_err(|e| MemberError::Propose(e.into()))?
            } else {
                self.group
                    .propose_remove_member(&provider, session.signer, LeafNodeIndex::new(index))
                    .map_err(|e| MemberError::Propose(e.into()))?
                    .0
            }
        } else {
            return Err(MemberError::UnexpectedMessage);
        };
        message
            .tls_serialize_detached()
            .map_err(|e| MemberError::Encode(e.into()))
    }

    fn pending_ratchet_tree(
        &self,
        session: Session<'_, Self::State, Self::Signer>,
    ) -> Result<Vec<u8>, MemberError> {
        self.group
            .pending_commit()
            .ok_or_else(|| MemberError::Commit("no Commit is pending".into()))?
            .export_ratchet_tree(
                provider(&session).crypto(),
                self.group.export_ratchet_tree(),
            )
            .map_err(|e| MemberError::Commit(e.into()))?
            .ok_or_else(|| MemberError::Commit("the pending Commit has no tree".into()))?
            .tls_serialize_detached()
            .map_err(|e| MemberError::Encode(e.into()))
    }

    fn pending_view(&self) -> Option<StagedView<'_>> {
        let own = self.group.own_leaf_index().u32();
        self.group
            .pending_commit()
            .map(|staged| staged_view(staged, self.group.public_group(), Some(own), Some(own)))
    }

    fn cached_proposals(&self) -> Vec<CachedProposal<'_>> {
        self.group
            .pending_proposals()
            .filter_map(|queued| {
                Some(CachedProposal {
                    reference: wire_proposal_ref(queued).ok()?,
                    inline: is_inline(queued),
                    sender: sender_of(queued.sender()).ok()?,
                    kind: proposal_kind(queued.proposal()).ok()?,
                })
            })
            .collect()
    }

    fn proposal<'a>(
        &self,
        processed: &'a Self::Processed,
    ) -> Result<Option<CachedProposal<'a>>, MemberError> {
        let (::openmls::prelude::ProcessedMessageContent::ProposalMessage(queued)
        | ::openmls::prelude::ProcessedMessageContent::ExternalJoinProposalMessage(queued)) =
            processed.content()
        else {
            return Ok(None);
        };
        Ok(Some(CachedProposal {
            reference: wire_proposal_ref(queued)?,
            inline: is_inline(queued),
            sender: sender_of(processed.sender())?,
            kind: proposal_kind(queued.proposal())?,
        }))
    }

    fn store_proposal(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        processed: Self::Processed,
    ) -> Result<(), MemberError> {
        let (::openmls::prelude::ProcessedMessageContent::ProposalMessage(proposal)
        | ::openmls::prelude::ProcessedMessageContent::ExternalJoinProposalMessage(proposal)) =
            processed.into_content()
        else {
            return Err(MemberError::UnexpectedMessage);
        };
        self.group
            .store_pending_proposal(provider(&session).storage(), *proposal)
            .map_err(|e| MemberError::Storage(e.into()))
    }

    fn process(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        message: &[u8],
        resolve: impl FnOnce(&[(ComponentId, AppDataOp)]) -> Result<Resolved, MemberError>,
    ) -> Result<Self::Processed, MemberError> {
        let provider = provider(&session);
        let message = ::openmls::prelude::MlsMessageIn::tls_deserialize_exact(message)
            .map_err(|e| MemberError::Decode(e.into()))?
            .try_into_protocol_message()
            .map_err(|_| MemberError::UnexpectedMessage)?;
        let processed = self
            .group
            .process_message(&provider, message)
            .map_err(|e| {
                // The library returns InvalidCommit only after verifying the
                // signature; every earlier failure has another variant, and
                // mimid marks a member out of sync only for the former
                // (decision mimid-1wgh.4.60).
                if matches!(e, ::openmls::prelude::ProcessMessageError::InvalidCommit(_)) {
                    MemberError::InvalidCommit(e.into())
                } else {
                    MemberError::Process(e.into())
                }
            })?;
        let ::openmls::prelude::ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) =
            processed.content()
        else {
            return Ok(processed);
        };
        let updates = app_data_ops(unresolved.app_data_update_proposals());
        let resolved = resolve(&updates)?;
        let mut updater = self.group.app_data_dictionary_updater();
        write_resolved(&mut updater, resolved);
        let changes = updater.changes();
        self.group
            .resolve_app_data_commit(&provider, processed, changes)
            .map_err(|e| MemberError::Process(e.into()))
    }

    fn sender_credential(&self, processed: &Self::Processed) -> Option<(u16, Vec<u8>)> {
        let credential = processed.credential();
        Some((
            credential.credential_type().into(),
            credential.serialized_content().to_vec(),
        ))
    }

    fn safe_aad(&self, processed: &Self::Processed) -> Option<Vec<(ComponentId, Vec<u8>)>> {
        processed.safe_aad().map(|aad| {
            aad.items()
                .iter()
                .map(|item| (item.component_id(), item.data().to_vec()))
                .collect()
        })
    }

    fn tail_aad<'a>(&self, processed: &'a Self::Processed) -> &'a [u8] {
        processed.tail_aad()
    }

    fn content(&self, processed: Self::Processed) -> ProcessedContent<Self::Staged> {
        match processed.into_content() {
            ::openmls::prelude::ProcessedMessageContent::ApplicationMessage(message) => {
                ProcessedContent::Application(message.into_bytes())
            }
            ::openmls::prelude::ProcessedMessageContent::ProposalMessage(_)
            | ::openmls::prelude::ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                ProcessedContent::Proposal
            }
            ::openmls::prelude::ProcessedMessageContent::StagedCommitMessage(staged) => {
                ProcessedContent::Commit(staged)
            }
            _ => ProcessedContent::OwnMessage,
        }
    }

    fn staged_view<'a>(
        &'a self,
        staged: &'a Self::Staged,
        committer: Option<u32>,
    ) -> StagedView<'a> {
        staged_view(
            staged,
            self.group.public_group(),
            committer,
            Some(self.group.own_leaf_index().u32()),
        )
    }

    fn merge_staged(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        staged: Self::Staged,
    ) -> Result<(), MemberError> {
        self.group
            .merge_staged_commit(&provider(&session), *staged)
            .map_err(|e| MemberError::Storage(e.into()))
    }

    fn forget_later_epochs(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
    ) -> Result<(), MemberError> {
        use openmls_traits::storage::StorageProvider as _;

        if self.group.pending_commit().is_some() {
            return Err(MemberError::Merge(
                "a Commit of this member is pending; it would reach the next epoch".into(),
            ));
        }
        let provider = provider(&session);
        let storage = provider.storage();
        let group_id = self.group.group_id().clone();
        let load = |e: Box<dyn std::error::Error + Send + Sync>| MemberError::Load(e);
        storage
            .delete_encryption_epoch_key_pairs(
                &group_id,
                &self.group.epoch(),
                self.group.own_leaf_index().u32(),
            )
            .map_err(|e| load(e.into()))?;
        // The key pairs of this member's own Update proposals of the
        // epoch, which a Commit applying one encrypts its path to.
        let own_leaf_nodes: Vec<::openmls::prelude::LeafNode> = storage
            .own_leaf_nodes(&group_id)
            .map_err(|e| load(e.into()))?;
        for leaf in own_leaf_nodes.iter().chain(self.group.own_leaf()) {
            storage
                .delete_encryption_key_pair(leaf.encryption_key())
                .map_err(|e| load(e.into()))?;
        }
        storage
            .delete_own_leaf_nodes(&group_id)
            .map_err(|e| load(e.into()))?;
        let mut secrets: forget::StoredEpochSecrets = storage
            .group_epoch_secrets(&group_id)
            .map_err(|e| load(e.into()))?
            .ok_or_else(|| load("the group has no stored epoch secrets".into()))?;
        forget::overwrite_init_secret(&mut secrets, |n| {
            openmls_traits::random::OpenMlsRand::random_vec(provider.rand(), n)
                .map_err(|e| format!("{e:?}"))
        })
        .map_err(|e| load(e.into()))?;
        storage
            .write_group_epoch_secrets(&group_id, &secrets)
            .map_err(|e| load(e.into()))?;
        // The group holds its epoch secrets in memory too.
        *self = Self::from_group(
            ::openmls::group::MlsGroup::load(storage, &group_id)
                .map_err(|e| load(e.into()))?
                .ok_or(MemberError::GroupNotFound)?,
        );
        Ok(())
    }

    fn delete(
        mut self,
        session: Session<'_, Self::State, Self::Signer>,
    ) -> Result<(), MemberError> {
        self.group
            .delete(provider(&session).storage())
            .map_err(|e| MemberError::Storage(e.into()))
    }
}

/// The stored `GroupEpochSecrets` as data, for
/// [`MlsMember::forget_later_epochs`]. OpenMLS's own type is private to
/// it; the store keeps it as JSON ([`JsonCodec`]).
mod forget {
    use openmls_traits::storage::{CURRENT_VERSION, Entity, traits};

    /// The fewest octets an `init_secret` has: `Nh` of the smallest hash
    /// any ciphersuite uses (SHA-256, RFC 9420 §17.1). Fewer means the
    /// stored shape is not the one this module knows, and nothing is
    /// written.
    const MIN_INIT_SECRET_LEN: usize = 32;

    /// The stored `GroupEpochSecrets` as JSON data.
    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(transparent)]
    pub(crate) struct StoredEpochSecrets(serde_json::Value);

    impl Entity<CURRENT_VERSION> for StoredEpochSecrets {}
    impl traits::GroupEpochSecrets<CURRENT_VERSION> for StoredEpochSecrets {}

    /// Replaces the octets of `secrets`' `init_secret` with as many from
    /// `random`, keeping the shape around them.
    ///
    /// # Errors
    ///
    /// The shape is not the one OpenMLS 0.9 stores (an object with an
    /// `init_secret` holding one array of at least
    /// [`MIN_INIT_SECRET_LEN`] octets), or `random` fails.
    pub(super) fn overwrite_init_secret(
        secrets: &mut StoredEpochSecrets,
        random: impl FnOnce(usize) -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        let init = secrets
            .0
            .get_mut("init_secret")
            .ok_or("the stored epoch secrets have no init_secret")?;
        let octets = octet_array(init).ok_or("the stored init_secret is not one octet array")?;
        if octets.len() < MIN_INIT_SECRET_LEN {
            return Err("the stored init_secret is too short".to_owned());
        }
        let fresh = random(octets.len())?;
        if fresh.len() != octets.len() {
            return Err("too few random octets".to_owned());
        }
        for (slot, octet) in octets.iter_mut().zip(fresh) {
            *slot = serde_json::Value::from(octet);
        }
        Ok(())
    }

    /// The one array of octets inside `value`, through any objects of one
    /// field (`{"secret":{"value":{"vec":[...]}}}`); `None` for any other
    /// shape.
    fn octet_array(value: &mut serde_json::Value) -> Option<&mut Vec<serde_json::Value>> {
        match value {
            serde_json::Value::Array(items)
                if items
                    .iter()
                    .all(|item| item.as_u64().is_some_and(|n| n <= 0xff)) =>
            {
                Some(items)
            }
            serde_json::Value::Object(fields) if fields.len() == 1 => {
                fields.values_mut().next().and_then(octet_array)
            }
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// `n` octets of `octet`, as JSON numbers.
        fn octets(octet: u16, n: usize) -> serde_json::Value {
            serde_json::Value::from(vec![octet; n])
        }

        fn secrets(init: serde_json::Value) -> StoredEpochSecrets {
            StoredEpochSecrets(serde_json::json!({
                "init_secret": init,
                "exporter_secret": {"secret": {"value": {"vec": [1, 2, 3]}}},
            }))
        }

        #[test]
        fn the_init_secret_octets_are_replaced_and_nothing_else() {
            let mut stored =
                secrets(serde_json::json!({"secret": {"value": {"vec": octets(7, 32)}}}));
            overwrite_init_secret(&mut stored, |n| Ok(vec![9; n])).unwrap();
            assert_eq!(
                stored.0,
                serde_json::json!({
                    "init_secret": {"secret": {"value": {"vec": octets(9, 32)}}},
                    "exporter_secret": {"secret": {"value": {"vec": [1, 2, 3]}}},
                })
            );
        }

        /// The shape OpenMLS stores comes from OpenMLS itself, not a
        /// hand-written copy: the exact shape is pinned, so any change to it
        /// fails this test (bead mimid-1wgh.215).
        #[test]
        fn the_shape_openmls_stores_is_known() {
            use openmls::prelude::OpenMlsProvider as _;
            use openmls_traits::storage::StorageProvider as _;

            use crate::member::Member;
            use crate::{Identity, Store};

            let identity = Identity::generate(b"shape", Store::open_in_memory().expect("store"))
                .expect("identity");
            let member = Member::create(&identity, b"room", &[], &[]).expect("group");
            let group_id = openmls::prelude::GroupId::from_slice(member.group_id());
            let provider = identity.provider();
            let mut stored: StoredEpochSecrets = provider
                .storage()
                .group_epoch_secrets(&group_id)
                .expect("read epoch secrets")
                .expect("the new group has epoch secrets");
            let init = stored
                .0
                .get("init_secret")
                .expect("the stored epoch secrets have an init_secret");
            let octets = init
                .pointer("/secret/value/vec")
                .and_then(serde_json::Value::as_array)
                .expect("init_secret is {secret: {value: {vec: [...]}}}");
            assert_eq!(
                init,
                &serde_json::json!({"secret": {"value": {"vec": octets}}}),
                "OpenMLS's stored init_secret shape changed"
            );
            overwrite_init_secret(&mut stored, |n| Ok(vec![9; n]))
                .expect("OpenMLS's stored init_secret shape is the one known here");
        }

        #[test]
        fn an_unknown_shape_is_refused() {
            for init in [
                serde_json::json!({"secret": {"value": {"vec": octets(7, 31)}}}),
                serde_json::json!({"a": octets(7, 32), "b": octets(7, 32)}),
                serde_json::json!({"secret": {"value": {"vec": octets(7, 32), "extra": []}}}),
                serde_json::json!({"secret": {"value": {"vec": octets(256, 32)}}}),
                serde_json::json!("secret"),
            ] {
                let mut stored = secrets(init);
                let before = stored.0.clone();
                assert!(overwrite_init_secret(&mut stored, |n| Ok(vec![9; n])).is_err());
                assert_eq!(stored.0, before);
            }
            let mut stored = StoredEpochSecrets(serde_json::json!({}));
            let before = stored.0.clone();
            assert!(overwrite_init_secret(&mut stored, |n| Ok(vec![9; n])).is_err());
            assert_eq!(stored.0, before);
        }
    }
}

/// `sender` as mimid's own [`Sender`].
fn sender_of(sender: &::openmls::prelude::Sender) -> Result<Sender, MemberError> {
    Ok(match sender {
        ::openmls::prelude::Sender::Member(index) => Sender::Member(index.u32()),
        ::openmls::prelude::Sender::External(index) => {
            // OpenMLS keeps the u32 sender_index private; its TLS
            // encoding is the four big-endian bytes (RFC 9420 §6).
            let bytes: [u8; 4] = index
                .tls_serialize_detached()
                .map_err(|e| MemberError::Encode(e.into()))?
                .try_into()
                .map_err(|_| MemberError::UnexpectedMessage)?;
            Sender::External(u32::from_be_bytes(bytes))
        }
        ::openmls::prelude::Sender::NewMemberProposal => Sender::NewMemberProposal,
        ::openmls::prelude::Sender::NewMemberCommit => Sender::NewMemberCommit,
    })
}

/// `reference` as OpenMLS's `ProposalRef`.
fn proposal_ref(
    reference: &ProposalRef,
) -> Result<::openmls::ciphersuite::hash_ref::ProposalRef, MemberError> {
    ::openmls::ciphersuite::hash_ref::ProposalRef::tls_deserialize_exact(reference.as_bytes())
        .map_err(|e| MemberError::Decode(e.into()))
}

/// What `staged` does, read against `current`, the group before it.
///
/// Also a free function, and not only [`MlsMember::staged_view`],
/// because `member.rs` and `observer.rs` still hold the library's own
/// `StagedCommit` and `PublicGroup`; both call sites become the trait
/// method when they hold an [`OpenMlsMember`] instead, and this goes
/// back to being private (bead mimid-xhtb.2, stage 2b).
pub(crate) fn staged_view<'a>(
    staged: &'a ::openmls::group::StagedCommit,
    current: &'a ::openmls::group::PublicGroup,
    committer: Option<u32>,
    own_leaf: Option<u32>,
) -> StagedView<'a> {
    // Collected first: the library yields each queued proposal by value
    // and the proposal borrows from it.
    let app_data: Vec<_> = staged
        .app_data_update_proposals()
        .map(|queued| queued.app_data_update_proposal().clone())
        .collect();
    let removes: Vec<u32> = staged
        .remove_proposals()
        .map(|remove| remove.remove_proposal().removed().u32())
        .collect();
    StagedView {
        leaves: resulting_leaves(staged, current, committer),
        app_data: app_data_ops(app_data.iter()),
        context: staged.group_context().extensions(),
        epoch: staged.group_context().epoch().as_u64(),
        // From `removes` and the reader's own leaf, not the library's
        // `self_removed()`, which answers for the group the staging
        // ran against: an observer has no leaf of its own.
        self_removed: own_leaf.is_some_and(|own| removes.contains(&own)),
        removes,
        // From the queued proposals, not `add_proposals()`: the
        // library yields that one by value and the leaf borrows from it.
        adds: staged
            .queued_proposals()
            .filter_map(|queued| match queued.proposal() {
                ::openmls::messages::proposals::Proposal::Add(add) => {
                    Some(add.key_package().leaf_node() as &dyn LeafView)
                }
                _ => None,
            })
            .collect(),
        path_leaf: staged
            .update_path_leaf_node()
            .map(|leaf| leaf as &dyn LeafView),
    }
}

/// The leaves of the epoch `staged` leads to, from `current` (the group
/// before it) and the Commit's proposals and UpdatePath.
///
/// Moved here from `didwebvh.rs`, where it was the only reason mimid's
/// rules needed OpenMLS's `StagedCommit` and `PublicGroup`: this is the
/// one place either type is walked, and it hands back [`LeafView`]s
/// (`docs/design/mls-backend-interface.md` §5).
fn resulting_leaves<'a>(
    staged: &'a ::openmls::group::StagedCommit,
    current: &'a ::openmls::group::PublicGroup,
    committer: Option<u32>,
) -> Vec<ResultingLeaf<'a>> {
    use ::openmls::messages::proposals::Proposal;

    let committer = committer.map(LeafNodeIndex::new);
    let mut leaves: BTreeMap<LeafNodeIndex, ResultingLeaf<'a>> = current
        .members()
        .filter_map(|member| {
            let leaf = current.leaf(member.index)?;
            Some((
                member.index,
                ResultingLeaf {
                    leaf,
                    index: Some(member.index.u32()),
                    replaces: None,
                    changed: false,
                },
            ))
        })
        .collect();
    let mut added = Vec::new();
    // RFC 9420 §12.2: an external Commit's Remove removes an old version
    // of the joiner, and its UpdatePath leaf replaces that leaf.
    // `committer` is None for an external Commit, so the removed leaf is
    // remembered here for the path leaf below.
    let mut external_removed = None;
    for queued in staged.queued_proposals() {
        let sender = match queued.sender() {
            ::openmls::prelude::Sender::Member(index) => Some(*index),
            _ => None,
        };
        match queued.proposal() {
            Proposal::Remove(remove) => {
                leaves.remove(&remove.removed());
                if committer.is_none() {
                    external_removed.get_or_insert(remove.removed());
                }
            }
            Proposal::SelfRemove => {
                if let Some(index) = sender {
                    leaves.remove(&index);
                }
            }
            Proposal::Update(update) => {
                if let Some(index) = sender
                    && let Some(slot) = leaves.get_mut(&index)
                {
                    slot.replaces = Some(slot.leaf);
                    slot.leaf = update.leaf_node();
                    slot.changed = true;
                }
            }
            Proposal::Add(add) => added.push(ResultingLeaf {
                leaf: add.key_package().leaf_node(),
                index: None,
                replaces: None,
                changed: true,
            }),
            _ => {}
        }
    }
    if let Some(path_leaf) = staged.update_path_leaf_node() {
        match committer.and_then(|index| leaves.get_mut(&index)) {
            Some(slot) => {
                slot.replaces.get_or_insert(slot.leaf);
                slot.leaf = path_leaf;
                slot.changed = true;
            }
            None => added.push(ResultingLeaf {
                leaf: path_leaf,
                index: None,
                replaces: external_removed
                    .and_then(|index| current.leaf(index))
                    .map(|leaf| leaf as &dyn LeafView),
                changed: true,
            }),
        }
    }
    leaves.into_values().chain(added).collect()
}

/// `proposals` as mimid's [`AppDataOp`]s, by component in ascending
/// order: a component's updates in the order the Commit holds them, or
/// its single remove (mls-extensions-11 §4.7).
///
/// A component with both is reported as it arrived, with the remove
/// winning the entry, because §4.7 forbids the combination and refusing
/// it is mimid's job, not this one's.
fn app_data_ops<'a>(
    proposals: impl Iterator<Item = &'a ::openmls::messages::proposals::AppDataUpdateProposal>,
) -> Vec<(ComponentId, AppDataOp)> {
    use ::openmls::messages::proposals::AppDataUpdateOperation;

    AppDataOp::merge(proposals.map(|proposal| {
        let op = match proposal.operation() {
            AppDataUpdateOperation::Update(update) => {
                AppDataOp::Update(vec![update.as_slice().to_vec()])
            }
            AppDataUpdateOperation::Remove => AppDataOp::Remove,
        };
        (proposal.component_id(), op)
    }))
}

/// `proposals` as mimid's [`AppDataOp`]s, for `observer.rs`, which still
/// resolves an incoming Commit's AppDataUpdates itself (stage 3 of bead
/// mimid-xhtb.2).
pub(crate) fn app_data_ops_of<'a>(
    proposals: impl Iterator<Item = &'a ::openmls::messages::proposals::AppDataUpdateProposal>,
) -> Vec<(ComponentId, AppDataOp)> {
    app_data_ops(proposals)
}

/// mimid's [`Resolved`] written into `updater`.
pub(crate) fn write_resolved(updater: &mut AppDataDictionaryUpdater<'_>, resolved: Resolved) {
    for (component_id, data) in resolved {
        match data {
            Some(data) => updater.set(ComponentData::from_parts(component_id, data.into())),
            None => updater.remove(&component_id),
        }
    }
}

/// `app_updates` as the by-value AppDataUpdate proposals a Commit
/// carries, in the order the caller gave them.
fn app_data_update_proposals(
    app_updates: &[(ComponentId, AppDataOp)],
) -> Result<Vec<::openmls::messages::proposals::AppDataUpdateProposal>, MemberError> {
    use ::openmls::messages::proposals::AppDataUpdateProposal;

    let mut proposals = Vec::new();
    for (component_id, op) in app_updates {
        match op {
            AppDataOp::Update(updates) => proposals.extend(
                updates
                    .iter()
                    .map(|update| AppDataUpdateProposal::update(*component_id, update.clone())),
            ),
            AppDataOp::Remove => proposals.push(AppDataUpdateProposal::remove(*component_id)),
            // mls-extensions-11 §4.7: refused here, so a contradictory
            // list never reaches the wire. The resolver refuses it too;
            // whichever runs first, the Commit does not go out.
            AppDataOp::Conflict => {
                return Err(MemberError::InvalidAppDataUpdate(*component_id));
            }
        }
    }
    Ok(proposals)
}

/// Asks `resolve` what the Commit's dictionary becomes and gives the
/// answer to `builder`.
///
/// The builder reports every AppDataUpdate the Commit will carry, the
/// caller's by-value ones and the cached ones together, which is what
/// mls-extensions-11 §4.7's rules are about. A Commit with none does not
/// call `resolve`.
fn apply_app_data<G: BorrowMut<::openmls::group::MlsGroup>>(
    builder: &mut ::openmls::group::CommitBuilder<'_, ::openmls::group::LoadedPsks, G>,
    resolve: impl FnOnce(&[(ComponentId, AppDataOp)]) -> Result<Resolved, MemberError>,
) -> Result<(), MemberError> {
    let updates = app_data_ops(builder.app_data_update_proposals());
    if updates.is_empty() {
        return Ok(());
    }
    let resolved = resolve(&updates)?;
    let mut updater = builder.app_data_dictionary_updater();
    write_resolved(&mut updater, resolved);
    let changes = updater.changes();
    builder.with_app_data_dictionary_updates(changes);
    Ok(())
}

/// A commit bundle's messages as [`Committed`].
fn committed(bundle: ::openmls::group::CommitMessageBundle) -> Result<Committed, MemberError> {
    // `into_messages`, not `into_contents`: [`Committed`] promises each
    // is a whole `MLSMessage` (RFC 9420 §6), and `into_contents` hands
    // back the bare Commit, Welcome and GroupInfo without the header.
    let (commit, welcome, group_info) = bundle.into_messages();
    Ok(Committed {
        commit: commit
            .tls_serialize_detached()
            .map_err(|e| MemberError::Encode(e.into()))?,
        welcome: welcome
            .map(|welcome| {
                welcome
                    .tls_serialize_detached()
                    .map_err(|e| MemberError::Encode(e.into()))
            })
            .transpose()?,
        group_info: group_info
            .ok_or_else(|| MemberError::Commit("the library exported no GroupInfo".into()))?
            .tls_serialize_detached()
            .map_err(|e| MemberError::Encode(e.into()))?,
    })
}

/// Stages a TLS-encoded Welcome `MLSMessage` (RFC 9420 §12.4.3.1) and
/// returns it with the ratchet tree the build used: the GroupInfo's
/// `ratchet_tree` extension, else `ratchet_tree`, and the KeyPackage
/// the Welcome was addressed to. Stores nothing; the library consumes
/// the KeyPackage only in `into_group`.
fn stage_welcome(
    provider: &Provider,
    welcome: &[u8],
    ratchet_tree: Option<&[u8]>,
) -> Result<
    (
        ::openmls::group::StagedWelcome,
        Option<::openmls::treesync::RatchetTreeIn>,
        Option<::openmls::prelude::KeyPackage>,
    ),
    MemberError,
> {
    let message = ::openmls::prelude::MlsMessageIn::tls_deserialize_exact(welcome)
        .map_err(|e| MemberError::Decode(e.into()))?;
    let ::openmls::prelude::MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
        return Err(MemberError::UnexpectedMessage);
    };
    let ratchet_tree = ratchet_tree
        .map(::openmls::treesync::RatchetTreeIn::tls_deserialize_exact)
        .transpose()
        .map_err(|e| MemberError::Decode(e.into()))?;
    let config = ::openmls::group::MlsGroupJoinConfig::builder()
        .wire_format_policy(::openmls::group::MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut builder =
        ::openmls::group::StagedWelcome::build_from_welcome(provider, &config, welcome)
            .map_err(welcome_error)?
            // RFC 9420 §7.3; decision mimid-1wgh.4.56.
            .skip_lifetime_validation();
    // The tree build stages, chosen as OpenMLS chooses it: the
    // GroupInfo's ratchet_tree extension, else the one given.
    let tree = builder
        .processed_welcome()
        .unverified_group_info()
        .extensions()
        .ratchet_tree()
        .map(|extension| extension.ratchet_tree().clone())
        .or_else(|| ratchet_tree.clone());
    if let Some(ratchet_tree) = ratchet_tree {
        builder = builder.with_ratchet_tree(ratchet_tree);
    }
    // Only a Welcome staged for a join needs the KeyPackage back: joining
    // consumes it (see last_resort_bundle). Read it from the processed
    // Welcome, which owns the stored bundle until into_group.
    let key_package = builder.processed_welcome().own_key_package().cloned();
    let staged = builder.build().map_err(welcome_error)?;
    Ok((staged, tree, key_package))
}

/// A library Welcome error as a [`MemberError`]: [`MemberError::Storage`]
/// when the storage provider failed, [`MemberError::Join`] for the rest,
/// which are failures of the Welcome itself (or OpenMLS's own
/// `LibraryError`).
pub(crate) fn welcome_error<E: std::error::Error + Send + Sync + 'static>(
    error: ::openmls::prelude::WelcomeError<E>,
) -> MemberError {
    match error {
        ::openmls::prelude::WelcomeError::StorageError(_)
        | ::openmls::prelude::WelcomeError::PublicGroupError(
            ::openmls::prelude::CreationFromExternalError::WriteToStorageError(_),
        ) => MemberError::Storage(error.into()),
        error => MemberError::Join(error.into()),
    }
}

/// The stored bundle of the KeyPackage a staged Welcome was built with,
/// when mimid marked it last-resort: its KeyPackage extensions carry an
/// `app_data_dictionary` with an empty `last_resort_key_package` component
/// (mls-extensions-11 §6.4). `StagedWelcome::into_group` deletes such a
/// KeyPackage because it checks only OpenMLS's pre-standard type-10
/// marker, so the caller re-stores the bundle after a successful join.
/// Returns nothing for a KeyPackage OpenMLS keeps by itself (type 10) or
/// for an ordinary one-time KeyPackage.
fn last_resort_bundle(
    provider: &Provider<'_>,
    key_package: Option<&openmls::prelude::KeyPackage>,
) -> Result<
    Option<(
        openmls::prelude::KeyPackageRef,
        openmls::prelude::KeyPackageBundle,
    )>,
    MemberError,
> {
    use openmls::prelude::{KeyPackageBundle, KeyPackageRef};
    use openmls_traits::storage::StorageProvider as _;

    let Some(key_package) = key_package else {
        return Ok(None);
    };
    if key_package.last_resort()
        || !key_package
            .extensions()
            .app_data_dictionary()
            .and_then(|extension| {
                extension
                    .dictionary()
                    .get(&crate::identity::LAST_RESORT_KEY_PACKAGE)
            })
            .is_some_and(<[u8]>::is_empty)
    {
        return Ok(None);
    }
    let reference = key_package
        .hash_ref(provider.crypto())
        .map_err(|e| MemberError::Storage(e.into()))?;
    let bundle = provider
        .storage()
        .key_package::<KeyPackageRef, KeyPackageBundle>(&reference)
        .map_err(|e| MemberError::Storage(e.into()))?;
    Ok(bundle.map(|bundle| (reference, bundle)))
}

/// The OpenMLS public group an [`Observer`] keeps.
///
/// [`Observer`]: crate::observer::Observer
pub struct OpenMlsObserver {
    group: ::openmls::group::PublicGroup,
}

impl MlsObserver for OpenMlsObserver {
    type State = OpenMlsState;
    type Processed = ::openmls::prelude::ProcessedMessage;
    type Staged = Box<::openmls::group::StagedCommit>;

    fn from_group_info<T>(
        watch: Watch<'_, Self::State>,
        group_info: &[u8],
        ratchet_tree: Option<&[u8]>,
        check: impl FnOnce(&dyn GroupView) -> Result<T, ObserverError>,
    ) -> Result<(Self, T), ObserverError> {
        let provider = watch.state.provider(watch.connection, watch.owner);
        let message = ::openmls::prelude::MlsMessageIn::tls_deserialize_exact(group_info)
            .map_err(|e| ObserverError::Decode(e.into()))?;
        let ::openmls::prelude::MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
            return Err(ObserverError::UnexpectedMessage);
        };
        let ratchet_tree = match ratchet_tree {
            Some(bytes) => ::openmls::prelude::RatchetTreeIn::tls_deserialize_exact(bytes)
                .map_err(|e| ObserverError::Decode(e.into()))?,
            None => group_info
                .extensions()
                .ratchet_tree()
                .map(|extension| extension.ratchet_tree().clone())
                .ok_or(ObserverError::MissingRatchetTree)?,
        };
        // RFC 9420 §7.3; decision mimid-1wgh.4.38. The policy stays on
        // the group, covering later Add, Update and UpdatePath leaves
        // too. It is not persisted: a reload must set Skip again.
        let (group, _) = ::openmls::group::PublicGroup::from_external_with_lifetime_policy(
            provider.crypto(),
            provider.storage(),
            ratchet_tree,
            group_info,
            ::openmls::group::ProposalStore::new(),
            ::openmls::group::LeafNodeLifetimePolicy::Skip,
        )
        .map_err(|e| ObserverError::InvalidGroupInfo(e.into()))?;
        // `from_external` has stored the group already, so a refused
        // one is deleted again. The trait promises the end state, and
        // this is how the library lets it be reached.
        match check(&group) {
            Ok(checked) => Ok((Self { group }, checked)),
            Err(error) => {
                ::openmls::group::PublicGroup::delete(provider.storage(), group.group_id())
                    .map_err(|e| ObserverError::InvalidGroupInfo(e.into()))?;
                Err(error)
            }
        }
    }

    fn group(&self) -> &dyn GroupView {
        &self.group
    }

    fn group_id(&self) -> &[u8] {
        self.group.group_context().group_id().as_slice()
    }

    fn epoch(&self) -> u64 {
        self.group.group_context().epoch().as_u64()
    }

    fn confirmation_tag(&self) -> Result<Vec<u8>, ObserverError> {
        self.group
            .confirmation_tag()
            .tls_serialize_detached()
            .map_err(|e| ObserverError::Encode(e.into()))
    }

    fn group_context(&self) -> Result<Vec<u8>, ObserverError> {
        self.group
            .group_context()
            .tls_serialize_detached()
            .map_err(|e| ObserverError::Encode(e.into()))
    }

    fn ratchet_tree(&self) -> Result<Vec<u8>, ObserverError> {
        self.group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|e| ObserverError::Encode(e.into()))
    }

    fn process(
        &mut self,
        watch: Watch<'_, Self::State>,
        message: &[u8],
        receiver: Option<ExternalReceiver<'_>>,
        resolve: impl FnOnce(&[(ComponentId, AppDataOp)]) -> Result<Resolved, ObserverError>,
    ) -> Result<Self::Processed, ObserverError> {
        let provider = watch.state.provider(watch.connection, watch.owner);
        let body = ::openmls::prelude::MlsMessageIn::tls_deserialize_exact(message)
            .map_err(|e| ObserverError::Decode(e.into()))?
            .extract();
        // A PrivateMessage, and a SemiPrivateMessage with no key to
        // read it, are refused before the SafeAAD check.
        let receiver = match (&body, receiver) {
            (::openmls::prelude::MlsMessageBodyIn::PublicMessage(_), _) => None,
            (::openmls::prelude::MlsMessageBodyIn::SemiPrivateMessage(_), Some(receiver)) => {
                Some(receiver)
            }
            _ => return Err(ObserverError::UnexpectedMessage),
        };
        // Bug mimid-1wgh.33: checked before the library parses the
        // SafeAAD, as in `MlsMember::process`.
        if AppData::app_data(&self.group, crate::identity::SAFE_AAD).is_some() {
            crate::wire::check_safe_aad(message)
                .map_err(|e| ObserverError::InvalidSafeAad(e.into()))?;
        }
        let crypto = provider.crypto();
        let processed = match (body, receiver) {
            (::openmls::prelude::MlsMessageBodyIn::PublicMessage(message), _) => self
                .group
                .process_message(crypto, ::openmls::framing::ProtocolMessage::from(message))
                .map_err(|e| ObserverError::Process(e.into()))?,
            // semiprivatemessage-08 §3.3; bead mimid-1wgh.4.79.13.
            (::openmls::prelude::MlsMessageBodyIn::SemiPrivateMessage(frame), Some(receiver)) => {
                self.group
                    .process_semiprivate_message(
                        crypto,
                        frame,
                        receiver.reference,
                        &::openmls_traits::types::HpkePrivateKey::from(
                            receiver.private_key.to_vec(),
                        ),
                    )
                    .map_err(|e| ObserverError::Process(e.into()))?
            }
            _ => return Err(ObserverError::UnexpectedMessage),
        };
        // mls-extensions-11 §4.9: the whole authenticated_data is
        // SafeAAD, as in `MlsMember::process`.
        if processed.safe_aad().is_some() && !processed.tail_aad().is_empty() {
            return Err(ObserverError::TrailingAad);
        }
        let ::openmls::prelude::ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) =
            processed.content()
        else {
            return Ok(processed);
        };
        let proposals = app_data_ops_of(unresolved.app_data_update_proposals());
        let resolved = resolve(&proposals)?;
        let mut updater = self.group.app_data_dictionary_updater();
        write_resolved(&mut updater, resolved);
        let changes = updater.changes();
        self.group
            .resolve_app_data_commit(provider.crypto(), processed, changes)
            .map_err(|e| ObserverError::Process(e.into()))
    }

    fn sender(&self, processed: &Self::Processed) -> Result<Sender, ObserverError> {
        sender_of(processed.sender()).map_err(|_| ObserverError::UnexpectedMessage)
    }

    fn safe_aad(&self, processed: &Self::Processed) -> Option<Vec<(ComponentId, Vec<u8>)>> {
        processed.safe_aad().map(|aad| {
            aad.items()
                .iter()
                .map(|item| (item.component_id(), item.data().to_vec()))
                .collect()
        })
    }

    fn content(&self, processed: Self::Processed) -> ProcessedContent<Self::Staged> {
        match processed.into_content() {
            ::openmls::prelude::ProcessedMessageContent::ApplicationMessage(message) => {
                ProcessedContent::Application(message.into_bytes())
            }
            ::openmls::prelude::ProcessedMessageContent::ProposalMessage(_)
            | ::openmls::prelude::ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                ProcessedContent::Proposal
            }
            ::openmls::prelude::ProcessedMessageContent::StagedCommitMessage(staged) => {
                ProcessedContent::Commit(staged)
            }
            // `process` resolved any AppDataUpdates before it returned.
            _ => ProcessedContent::OwnMessage,
        }
    }

    fn staged_view<'a>(
        &'a self,
        staged: &'a Self::Staged,
        committer: Option<u32>,
    ) -> StagedView<'a> {
        // An observer has no leaf of its own, so no Commit can remove
        // it: `own_leaf` is None.
        staged_view(staged, &self.group, committer, None)
    }

    fn external_commit_sender(&self, staged: &Self::Staged) -> Result<u32, ObserverError> {
        self.group
            .ext_commit_sender_index(staged)
            .map(|index| index.u32())
            .map_err(|e| ObserverError::Process(e.into()))
    }

    fn proposal<'a>(
        &self,
        processed: &'a Self::Processed,
    ) -> Result<Option<CachedProposal<'a>>, ObserverError> {
        let (::openmls::prelude::ProcessedMessageContent::ProposalMessage(proposal)
        | ::openmls::prelude::ProcessedMessageContent::ExternalJoinProposalMessage(proposal)) =
            processed.content()
        else {
            return Ok(None);
        };
        cached_proposal(proposal)
            .map(Some)
            .map_err(|e| ObserverError::Encode(e.into()))
    }

    fn staged_proposals<'a>(
        &self,
        staged: &'a Self::Staged,
    ) -> Result<Vec<CachedProposal<'a>>, ObserverError> {
        staged
            .queued_proposals()
            .map(|queued| cached_proposal(queued).map_err(|e| ObserverError::Encode(e.into())))
            .collect()
    }

    fn store_proposal(
        &mut self,
        watch: Watch<'_, Self::State>,
        proposal: Self::Processed,
    ) -> Result<(), ObserverError> {
        let provider = watch.state.provider(watch.connection, watch.owner);
        let (::openmls::prelude::ProcessedMessageContent::ProposalMessage(proposal)
        | ::openmls::prelude::ProcessedMessageContent::ExternalJoinProposalMessage(proposal)) =
            proposal.into_content()
        else {
            return Err(ObserverError::UnexpectedMessage);
        };
        self.group
            .add_proposal(provider.storage(), *proposal)
            .map_err(|e| ObserverError::Merge(e.into()))
    }

    fn cached_proposals<T>(
        &self,
        watch: Watch<'_, Self::State>,
        read: impl FnOnce(&[CachedProposal<'_>]) -> Result<T, ObserverError>,
    ) -> Result<T, ObserverError> {
        let provider = watch.state.provider(watch.connection, watch.owner);
        let queued = self
            .group
            .queued_proposals(provider.storage())
            .map_err(|e| ObserverError::Merge(e.into()))?;
        let views = queued
            .iter()
            .map(|(_, queued)| cached_proposal(queued).map_err(|e| ObserverError::Encode(e.into())))
            .collect::<Result<Vec<_>, _>>()?;
        read(&views)
    }

    fn merge_staged(
        &mut self,
        watch: Watch<'_, Self::State>,
        staged: Self::Staged,
    ) -> Result<(), ObserverError> {
        let provider = watch.state.provider(watch.connection, watch.owner);
        self.group
            .merge_commit(provider.storage(), *staged)
            .map_err(|e| ObserverError::Merge(e.into()))
    }

    fn external_proposal(
        &self,
        proposal: &ExternalProposalSpec<'_>,
    ) -> Result<Vec<u8>, ObserverError> {
        use ::openmls::messages::proposals::AppDataUpdateOperation;

        let signer = SignatureKeyPair::from_raw(
            crate::identity::CIPHERSUITE.signature_algorithm(),
            proposal.private_key.to_vec(),
            proposal.public_key.to_vec(),
        );
        let context = self.group.group_context();
        let (group_id, epoch) = (context.group_id().clone(), context.epoch());
        let sender = SenderExtensionIndex::new(proposal.sender_index);
        let authenticated_data = proposal.authenticated_data.to_vec();
        // The two builders refuse in error types of their own, so each
        // arm maps its own rather than the match mapping one.
        let message = match &proposal.proposal {
            ExternalProposalKind::Remove(removed) => {
                ExternalProposal::new_remove_with_aad::<Provider>(
                    LeafNodeIndex::new(*removed),
                    group_id,
                    epoch,
                    &signer,
                    sender,
                    authenticated_data,
                )
                .map_err(|e| ObserverError::Propose(e.into()))?
            }
            ExternalProposalKind::AppDataUpdate(component_id, operation) => {
                let operation = match operation {
                    AppDataOp::Update(updates) => AppDataUpdateOperation::Update(
                        updates
                            .first()
                            .ok_or(ObserverError::InvalidAppDataUpdate(*component_id))?
                            .clone()
                            .into(),
                    ),
                    AppDataOp::Remove => AppDataUpdateOperation::Remove,
                    AppDataOp::Conflict => {
                        return Err(ObserverError::InvalidAppDataUpdate(*component_id));
                    }
                };
                ExternalProposal::new_app_data_update::<Provider>(
                    *component_id,
                    operation,
                    group_id,
                    epoch,
                    &signer,
                    sender,
                    authenticated_data,
                )
                .map_err(|e| ObserverError::Propose(e.into()))?
            }
        };
        message
            .tls_serialize_detached()
            .map_err(|e| ObserverError::Encode(e.into()))
    }
}

/// `queued` as the neutral view mimid's rules read, for `observer.rs`,
/// which holds a `PublicGroup` and not an [`OpenMlsMember`], so it
/// cannot reach [`MlsMember::proposal`].
///
/// # Errors
///
/// Returns [`MemberError::Encode`] if the reference or an external
/// sender's index cannot be read.
pub(crate) fn cached_proposal(
    queued: &::openmls::group::QueuedProposal,
) -> Result<CachedProposal<'_>, MemberError> {
    Ok(CachedProposal {
        reference: wire_proposal_ref(queued)?,
        inline: is_inline(queued),
        sender: sender_of(queued.sender())?,
        kind: proposal_kind(queued.proposal())?,
    })
}

/// What `proposal` is, as mimid's rules read it.
///
/// # Errors
///
/// Returns [`crate::Error`] if an Add's KeyPackage does not hash.
fn proposal_kind(
    proposal: &::openmls::messages::proposals::Proposal,
) -> Result<ProposalKind<'_>, MemberError> {
    use ::openmls::messages::proposals::{AppDataUpdateOperation, Proposal};

    Ok(match proposal {
        Proposal::Add(add) => {
            let key_package = add.key_package();
            let reference = key_package
                .hash_ref(&::openmls_rust_crypto::RustCrypto::default())
                .map_err(|e| MemberError::Encode(e.into()))?
                .tls_serialize_detached()
                .map_err(|e| MemberError::Encode(e.into()))?;
            let reference = KeyPackageRef::tls_deserialize_exact(&reference)
                .map_err(|e| MemberError::Decode(e.into()))?;
            ProposalKind::Add(crate::backend::AddedKeyPackage {
                leaf: key_package.leaf_node(),
                reference,
                init_key: key_package.hpke_init_key().as_slice().to_vec(),
                encryption_key: encryption_key_octets(key_package.leaf_node())?,
            })
        }
        Proposal::Update(update) => ProposalKind::Update(
            update.leaf_node(),
            encryption_key_octets(update.leaf_node())?,
        ),
        Proposal::Remove(remove) => ProposalKind::Remove(remove.removed().u32()),
        Proposal::SelfRemove => ProposalKind::SelfRemove,
        Proposal::AppDataUpdate(update) => ProposalKind::AppDataUpdate(
            update.component_id(),
            match update.operation() {
                AppDataUpdateOperation::Update(data) => {
                    AppDataOp::Update(vec![data.as_slice().to_vec()])
                }
                AppDataUpdateOperation::Remove => AppDataOp::Remove,
            },
        ),
        Proposal::GroupContextExtensions(gce) => {
            ProposalKind::GroupContextExtensions(ContextView::external_senders(gce.extensions()))
        }
        other => ProposalKind::Other(other.proposal_type().into()),
    })
}

/// A leaf's `encryption_key` octets (RFC 9420 §7.2).
///
/// ponytail: through a TLS round trip. `EncryptionKey::as_slice` and
/// `::key` are `pub(crate)` in OpenMLS, and the octets are public only
/// in a group's member listing, which a proposal's leaf is not in.
/// Ceiling: two short allocations per proposal leaf, on the audit path
/// alone. Upgrade: a public accessor on the fork (bead mimid-ksrh).
fn encryption_key_octets(leaf: &::openmls::prelude::LeafNode) -> Result<Vec<u8>, MemberError> {
    let encoded = leaf
        .encryption_key()
        .tls_serialize_detached()
        .map_err(|e| MemberError::Encode(e.into()))?;
    Ok(::tls_codec::VLBytes::tls_deserialize_exact(&encoded)
        .map_err(|e| MemberError::Decode(e.into()))?
        .into())
}

/// The RFC 9420 §5.2 ProposalRef of `queued`, as mimid's own type.
///
/// Read from the queued proposal, never recomputed: §5.2 hashes the
/// proposal's whole `AuthenticatedContent`, not the `Proposal` struct,
/// so a reference hashed again from `queued.proposal()` would be a
/// different value and would match nothing the hub holds.
/// Whether a Commit carried `queued` inline (RFC 9420 §12.4).
fn is_inline(queued: &::openmls::group::QueuedProposal) -> bool {
    matches!(
        queued.proposal_or_ref_type(),
        ::openmls::messages::proposals::ProposalOrRefType::Proposal
    )
}

fn wire_proposal_ref(
    queued: &::openmls::group::QueuedProposal,
) -> Result<ProposalRef, MemberError> {
    let encoded = queued
        .proposal_reference_ref()
        .tls_serialize_detached()
        .map_err(|e| MemberError::Encode(e.into()))?;
    ProposalRef::tls_deserialize_exact(&encoded).map_err(|e| MemberError::Decode(e.into()))
}
