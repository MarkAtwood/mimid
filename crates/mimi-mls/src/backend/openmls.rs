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
    CredentialWithKey, Extension, ExtensionType, Extensions, ExternalSender, GroupId, LeafNode,
    OpenMlsProvider, OpenMlsRand,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::types::Ciphersuite;
use tls_codec::{Deserialize as _, Serialize as _};

use super::{
    AppData, AppDataOp, CachedProposal, Committed, ContextView, CredentialView, GroupSpec,
    GroupView, LeafSpec, LeafView, Mls, MlsMember, MlsState, ProcessedContent, ProposalSpec,
    Resolved, ResultingLeaf, Session, StagedView,
};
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
        assert!(!member.has_pending_commit());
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
            .commit(fixture.session(), &[&bob_key_package], &[], &[], |_| {
                unreachable!("the Commit carries no AppDataUpdate")
            })
            .expect("commit");
        assert!(!committed.commit.is_empty());
        assert!(
            committed.welcome.is_some(),
            "a Commit that adds a member carries a Welcome"
        );
        assert!(!committed.group_info.is_empty());

        // Pending: the group has not moved, and the leaves of the epoch
        // it would move to are already readable.
        assert!(member.has_pending_commit());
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
        assert!(!member.has_pending_commit());
        let mut identities: Vec<&[u8]> = member
            .group()
            .leaves()
            .into_iter()
            .map(|(_, leaf)| leaf.credential_content())
            .collect();
        identities.sort_unstable();
        assert_eq!(identities, vec![b"alice".as_slice(), b"bob".as_slice()]);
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
            .commit(fixture.session(), &[&bob_key_package], &[], &[], |_| {
                unreachable!("the Commit carries no AppDataUpdate")
            })
            .expect("commit");

        member
            .clear_pending_commit(fixture.session())
            .expect("clear");
        assert!(!member.has_pending_commit());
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
        Ok(Self { group })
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
            .map(|group| group.map(|group| Self { group }))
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

    fn has_pending_commit(&self) -> bool {
        self.group.pending_commit().is_some()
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
        if !safe_aad.is_empty() {
            let items = safe_aad
                .iter()
                .map(|(component_id, item)| {
                    ::openmls::framing::SafeAadItem::new(*component_id, item.clone())
                })
                .collect::<Vec<_>>();
            self.group
                .set_safe_aad(items)
                .map_err(|e| MemberError::InvalidSafeAad(e.into()))?;
        }
        self.group
            .create_message(&provider, session.signer, data)
            .map_err(|e| MemberError::Storage(e.into()))?
            .tls_serialize_detached()
            .map_err(|e| MemberError::Encode(e.into()))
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

    fn join_welcome(
        session: Session<'_, Self::State, Self::Signer>,
        welcome: &[u8],
        ratchet_tree: Option<&[u8]>,
        leaf: &LeafSpec<'_>,
    ) -> Result<Self, MemberError> {
        let provider = provider(&session);
        let message = ::openmls::prelude::MlsMessageIn::tls_deserialize_exact(welcome)
            .map_err(|e| MemberError::Decode(e.into()))?;
        let ::openmls::prelude::MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            return Err(MemberError::UnexpectedMessage);
        };
        let tree = ratchet_tree
            .map(|bytes| {
                ::openmls::prelude::RatchetTreeIn::tls_deserialize_exact(bytes)
                    .map_err(|e| MemberError::Decode(e.into()))
            })
            .transpose()?;
        let config = ::openmls::group::MlsGroupJoinConfig::builder()
            .wire_format_policy(::openmls::group::MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let group =
            ::openmls::group::StagedWelcome::new_from_welcome(&provider, &config, welcome, tree)
                .map_err(|e| match e {
                    ::openmls::prelude::WelcomeError::MissingRatchetTree => {
                        MemberError::MissingRatchetTree
                    }
                    e => MemberError::Join(e.into()),
                })?
                .into_group(&provider)
                .map_err(|e| MemberError::Join(e.into()))?;
        // The leaf the Welcome admits is the one this member's KeyPackage
        // carried, so there is nothing to materialize here: `leaf` is
        // taken only so that a backend which does build a leaf on joining
        // has it, and so that the trait reads the same at every
        // constructor.
        let _ = leaf;
        Ok(Self { group })
    }

    fn join_external(
        session: Session<'_, Self::State, Self::Signer>,
        group_info: &[u8],
        ratchet_tree: Option<&[u8]>,
        app_updates: &[(ComponentId, AppDataOp)],
        leaf: &LeafSpec<'_>,
        resolve: impl FnOnce(&[(ComponentId, AppDataOp)]) -> Result<Resolved, MemberError>,
    ) -> Result<(Self, Committed), MemberError> {
        let provider = provider(&session);
        let message = ::openmls::prelude::MlsMessageIn::tls_deserialize_exact(group_info)
            .map_err(|e| MemberError::Decode(e.into()))?;
        let ::openmls::prelude::MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
            return Err(MemberError::UnexpectedMessage);
        };
        let tree = ratchet_tree
            .map(|bytes| {
                ::openmls::prelude::RatchetTreeIn::tls_deserialize_exact(bytes)
                    .map_err(|e| MemberError::Decode(e.into()))
            })
            .transpose()?;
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
        let mut builder = builder;
        for proposal in app_data_update_proposals(app_updates) {
            builder = builder.add_app_data_update_proposal(proposal);
        }
        let mut builder = builder
            .load_psks(provider.storage())
            .map_err(|e| MemberError::Commit(e.into()))?
            .create_group_info(true);
        apply_app_data(&mut builder, resolve)?;
        let (group, bundle) = builder
            .build(provider.rand(), provider.crypto(), session.signer, |_| true)
            .map_err(|e| MemberError::Commit(e.into()))?
            .finalize(&provider)
            .map_err(|e| MemberError::Commit(e.into()))?;
        Ok((Self { group }, committed(bundle)?))
    }

    fn commit(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        adds: &[&[u8]],
        removes: &[u32],
        app_updates: &[(ComponentId, AppDataOp)],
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
        let mut builder = self
            .group
            .commit_builder()
            .propose_adds(key_packages)
            .propose_removals(removes.iter().copied().map(LeafNodeIndex::new))
            .add_proposals(
                app_data_update_proposals(app_updates)
                    .into_iter()
                    .map(|proposal| {
                        ::openmls::messages::proposals::Proposal::AppDataUpdate(Box::new(proposal))
                    }),
            )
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
        } else if let Some(leaf) = proposal.update {
            let parameters = ::openmls::prelude::LeafNodeParameters::builder()
                .with_credential_with_key(credential_with_key(leaf, session.signer))
                .with_capabilities(capabilities(leaf, provider.rand()))
                .with_extensions(leaf_extensions(leaf.app_data)?)
                .build();
            self.group
                .propose_self_update(&provider, session.signer, parameters)
                .map_err(|e| MemberError::Propose(e.into()))?
                .0
        } else if let Some((component_id, AppDataOp::Update(updates))) =
            proposal.app_updates.first()
        {
            let update = updates
                .first()
                .ok_or(MemberError::InvalidAppDataUpdate(*component_id))?;
            self.group
                .propose_app_data_update(
                    &provider,
                    session.signer,
                    *component_id,
                    ::openmls::messages::proposals::AppDataUpdateOperation::Update(
                        update.clone().into(),
                    ),
                )
                .map_err(|e| MemberError::Propose(e.into()))?
                .0
        } else if let Some(&index) = proposal.removes.first() {
            self.group
                .propose_remove_member(&provider, session.signer, LeafNodeIndex::new(index))
                .map_err(|e| MemberError::Propose(e.into()))?
                .0
        } else {
            return Err(MemberError::UnexpectedMessage);
        };
        message
            .tls_serialize_detached()
            .map_err(|e| MemberError::Encode(e.into()))
    }

    fn pending_view(&self) -> Option<StagedView<'_>> {
        let own = self.group.own_leaf_index().u32();
        self.group
            .pending_commit()
            .map(|staged| staged_view(staged, self.group.public_group(), Some(own)))
    }

    fn cached_proposals(&self) -> Vec<CachedProposal<'_>> {
        self.group
            .pending_proposals()
            .filter_map(|queued| {
                let sender = sender_of(queued.sender()).ok()?;
                let removes = match (queued.proposal(), sender) {
                    (::openmls::messages::proposals::Proposal::Remove(remove), _) => {
                        Some(remove.removed().u32())
                    }
                    (
                        ::openmls::messages::proposals::Proposal::SelfRemove,
                        Sender::Member(index),
                    ) => Some(index),
                    _ => None,
                };
                let leaf: Option<&dyn LeafView> = match queued.proposal() {
                    ::openmls::messages::proposals::Proposal::Add(add) => {
                        Some(add.key_package().leaf_node())
                    }
                    ::openmls::messages::proposals::Proposal::Update(update) => {
                        Some(update.leaf_node())
                    }
                    _ => None,
                };
                Some(CachedProposal {
                    reference: wire_proposal_ref(queued, self.group.ciphersuite()).ok()?,
                    sender,
                    removes,
                    leaf,
                })
            })
            .collect()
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
            .map_err(|e| MemberError::Process(e.into()))?;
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
        staged_view(staged, self.group.public_group(), committer)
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
        let provider = provider(&session);
        self.group
            .clear_pending_commit(provider.storage())
            .map_err(|e| MemberError::Commit(e.into()))?;
        // Reload from storage: the library keeps nothing of a later epoch
        // that the stored state does not have, so re-reading it is what
        // forgetting them means here.
        let group = ::openmls::group::MlsGroup::load(provider.storage(), self.group.group_id())
            .map_err(|e| MemberError::Load(e.into()))?
            .ok_or(MemberError::GroupNotFound)?;
        self.group = group;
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
) -> StagedView<'a> {
    // Collected first: the library yields each queued proposal by value
    // and the proposal borrows from it.
    let app_data: Vec<_> = staged
        .app_data_update_proposals()
        .map(|queued| queued.app_data_update_proposal().clone())
        .collect();
    StagedView {
        leaves: resulting_leaves(staged, current, committer),
        removes: staged
            .remove_proposals()
            .map(|remove| remove.remove_proposal().removed().u32())
            .collect(),
        app_data: app_data_ops(app_data.iter()),
        context: staged.group_context().extensions(),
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

    let mut by_component: BTreeMap<ComponentId, AppDataOp> = BTreeMap::new();
    for proposal in proposals {
        let component_id = proposal.component_id();
        match proposal.operation() {
            AppDataUpdateOperation::Update(update) => match by_component.entry(component_id) {
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    if let AppDataOp::Update(updates) = entry.get_mut() {
                        updates.push(update.as_slice().to_vec());
                    }
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(AppDataOp::Update(vec![update.as_slice().to_vec()]));
                }
            },
            AppDataUpdateOperation::Remove => {
                by_component.insert(component_id, AppDataOp::Remove);
            }
        }
    }
    by_component.into_iter().collect()
}

/// mimid's [`Resolved`] written into `updater`.
fn write_resolved(updater: &mut AppDataDictionaryUpdater<'_>, resolved: Resolved) {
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
) -> Vec<::openmls::messages::proposals::AppDataUpdateProposal> {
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
        }
    }
    proposals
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
    let (commit, welcome, group_info) = bundle.into_contents();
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

/// The RFC 9420 §5.2 ProposalRef of `queued`, as mimid's own type.
///
/// Computed rather than read: OpenMLS keeps a queued proposal's own
/// reference private, so it is hashed again here from the proposal and
/// the ciphersuite, which is what §5.2 defines it to be.
fn wire_proposal_ref(
    queued: &::openmls::group::QueuedProposal,
    ciphersuite: Ciphersuite,
) -> Result<ProposalRef, MemberError> {
    let encoded_proposal = queued
        .proposal()
        .tls_serialize_detached()
        .map_err(|e| MemberError::Encode(e.into()))?;
    let reference = ::openmls::ciphersuite::hash_ref::make_proposal_ref(
        &encoded_proposal,
        ciphersuite,
        &RustCrypto::default(),
    )
    .map_err(|e| MemberError::Encode(e.into()))?;
    let encoded = reference
        .tls_serialize_detached()
        .map_err(|e| MemberError::Encode(e.into()))?;
    ProposalRef::tls_deserialize_exact(&encoded).map_err(|e| MemberError::Decode(e.into()))
}
