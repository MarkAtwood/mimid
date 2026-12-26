//! A group's public state, as the hub and followers track it.
//!
//! An [`Observer`] is a non-member's view of one MLS group (RFC 9420). It
//! wraps an OpenMLS `PublicGroup`: the ratchet tree, the GroupContext and the
//! pending proposals, and no secrets. It validates PublicMessage proposals
//! and Commits, and Commits sent as a SemiPrivateMessage to an external
//! receiver whose key it is given ([`Observer::process_as`]), so that the
//! hub can decide which Commit wins an epoch.
//!
//! A Commit is staged by [`Observer::process`] and applied only by
//! [`Observer::merge_pending_commit`]. Between the two, the hub checks room
//! policy: MLS validity picks the winning Commit, and policy is checked
//! afterwards.
//!
//! # Limitations
//!
//! - The `membership_tag` of a member's PublicMessage (RFC 9420 §6.2) is not
//!   checked, because computing it needs the epoch's `membership_key`, which
//!   an [`Observer`] does not have. The sender's signature is verified.
//! - The `lifetime` of received leaves (RFC 9420 §7.3, RECOMMENDED only) is
//!   not checked: not in the ratchet tree given to
//!   [`Observer::from_group_info`], nor in Add (KeyPackage), Update or
//!   UpdatePath leaves (decision mimid-1wgh.4.38). A leaf that is never
//!   updated would otherwise lock the hub out of its group once the
//!   lifetime ends. Signatures, the tree hash and all other leaf checks
//!   still apply.
//! - The required-components check is [`crate::member`]'s: Commits,
//!   standalone Add and Update proposals, and the tree given to
//!   [`Observer::from_group_info`] are refused if a leaf misses a required
//!   component (decisions mimid-krmn.6, mimid-krmn.7).
//! - [`Observer::process_proposal`] validates a standalone proposal alone.
//!   The rules RFC 9420 §12.2 sets for a Commit's proposal list, and the
//!   key uniqueness OpenMLS checks a Commit for, are judged over the
//!   stored proposals only by [`Observer::check_stored_proposals`], which
//!   the caller runs; written out here, since OpenMLS's own check is not
//!   public, so it can drift from OpenMLS's.
//! - PrivateMessages cannot be processed; the hub forwards them unread.
//! - A SemiPrivateMessage is read only by [`Observer::process_as`];
//!   [`Observer::process_proposal`] takes PublicMessages alone. As for a
//!   PublicMessage, a Commit's confirmation tag is not checked, since that
//!   needs the epoch's confirmation key.
//! - Proposals from external senders are accepted only for the types OpenMLS
//!   supports there: Add, Remove, GroupContextExtensions and AppDataUpdate.
//! - An [`Observer`] cannot be reloaded from the [`Store`] after a restart.
//!   OpenMLS does not persist the lifetime policy, so a future reload must
//!   set it to Skip again.
//! - [`Observer::group_info`] works only after this Observer has merged a
//!   Commit, since the GroupInfo signer is the committer. It cannot rebuild
//!   the GroupInfo of the epoch the Observer started in.
//! - [`Observer::group_info`] puts a rebuilt ratchet_tree extension last in
//!   the extension list, as ratchet-tree-options-02 §4 requires. A committer
//!   that put it elsewhere signed different bytes, and the signature check
//!   fails.
//! - An external Commit is held to RFC 9420 §12.2: at most one Remove,
//!   and it must remove an old leaf of the joiner; the
//!   UpdatePath leaf must be a valid successor of the removed leaf, as an
//!   Update's leaf must be (the same member identity, the same credential
//!   type, decisions mimid-1wgh.192 and mimid-1wgh.4.81.15). A resync
//!   that changes the credential type is refused.
//! - [`Observer::group_info`] does not check the previous-epoch half of
//!   `ratchet_tree_presence` (whether the previous GroupInfo had a
//!   ratchet_tree extension). It uses only the current-epoch half, which the
//!   signature covers (decision mimid-1wgh.4.47).
//! - [`Observer::group_info`] and [`Observer::verify_group_info`] require
//!   the GroupInfo's `signer` to be the committer of the merged Commit,
//!   since protocol-07 §5.3 has the committer send it with the Commit.
//! - [`ProposalKind::AppDataUpdate`] reports the `update` bytes of a
//!   proposal as it carries them, without decoding or checking them against
//!   the component's semantics. [`Observer::process_proposal`] stores such a
//!   proposal whatever its bytes; only the `apply` function of a later
//!   [`Observer::process`] judges them, and the caller must decode them
//!   itself to authorize the proposal.
//! - [`ProposalDetail::reference`] is `None` for a proposal a Commit carries
//!   inline: RFC 9420 §5.2 defines a ProposalRef only for proposals sent on
//!   their own, and OpenMLS does not compute one for inline proposals.
//! - [`UpdatePathDetail::identity_changed`] is always `false` in an
//!   external Commit: the joiner has no earlier leaf to compare with. In a
//!   resync, compare [`UpdatePathDetail::identity`] with the identity of the
//!   leaf its Remove proposal removes.
//! - [`Observer::external_senders`] returns an empty list both when the
//!   GroupContext has no `external_senders` extension and when the
//!   extension lists no sender. It does not check that an entry's
//!   credential is a BasicCredential; [`crate::wire::Credential::identity`]
//!   is `None` for any other type.

use openmls::group::{
    LeafNodeLifetimePolicy, ProposalStore, PublicGroup, QueuedProposal, StagedCommit,
};
use openmls::messages::group_info::{GroupInfo as OpenMlsGroupInfo, VerifiableGroupInfo};
use openmls::messages::proposals::{
    AppDataUpdateOperation, Proposal as OpenMlsProposal, ProposalOrRefType,
};
use openmls::prelude::{
    Extension, Extensions, ExternalProposal, LeafNodeIndex, MlsMessageBodyIn, MlsMessageIn,
    OpenMlsProvider, ProcessedMessage, ProcessedMessageContent, ProtocolMessage,
    RatchetTreeExtension, RatchetTreeIn, SenderExtensionIndex,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use tls_codec::{Deserialize, Serialize, VLBytes};

use crate::backend::openmls::Provider;
use crate::identity::{CIPHERSUITE, SAFE_AAD};
use crate::member::{
    AppDataUpdate, CommitSummary, ComponentOp, RequiredLists, Sender, SharedError,
    check_proposal_leaf, check_staged_leaves_with_code_points, check_tree, convert_sender,
    decode_components_list, member_identity, member_leaf, required_lists, resolve_app_data_updates,
    summarize,
};
use crate::wire::{
    ExternalSender, GroupInfo, KeyPackageRef, PartialGroupInfo, ProposalRef, RatchetTreePresence,
    WireFormats, check_safe_aad,
};
use crate::{ComponentId, ErrorSource, Store, label};

/// RFC 9420 §6: the MLSMessage header for a GroupInfo, `version` mls10
/// (0x0001) and `wire_format` mls_group_info (0x0004).
const GROUP_INFO_MESSAGE_HEADER: [u8; 4] = [0x00, 0x01, 0x00, 0x04];

/// mls-extensions-11 §4.9: a SafeAAD struct with an empty `aad_items<V>`.
const EMPTY_SAFE_AAD: [u8; 1] = [0x00];

/// RFC 9420 §12.4.3: the SignWithLabel label of a GroupInfo signature.
const GROUP_INFO_LABEL: &str = "GroupInfoTBS";

/// One of a group's external receivers, as an [`Observer`] reads
/// SemiPrivateMessage handshakes with it (semiprivatemessage-08 §3.3).
#[derive(Clone, Copy, Debug)]
pub struct ExternalReceiverKey<'a> {
    /// The receiver's `ExternalReceiverRef`: the hash of its
    /// `ExternalReceiver` entry ([`crate::wire::ExternalReceiver::reference`]),
    /// which is how a sender names the receiver's copy of the keys.
    pub reference: &'a [u8],
    /// The private key for that entry's `external_receiver_public_key`.
    pub private_key: &'a label::HpkePrivateKey,
}

/// The result of [`Observer::process`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Observed {
    /// A proposal, now stored until a Commit covers it.
    Proposal {
        /// Who sent the proposal.
        sender: Sender,
    },
    /// A valid Commit, now pending. Merge it with
    /// [`Observer::merge_pending_commit`] or drop it with
    /// [`Observer::clear_pending_commit`].
    ///
    /// [`CommitSummary::self_removed`] is always `false`, since an
    /// [`Observer`] has no leaf.
    Commit(CommitSummary),
}

/// One proposal, from [`Observer::process_proposal`] or in a
/// [`CommitDetail`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProposalDetail {
    /// Who sent the proposal. For a proposal a Commit carries inline, this
    /// is the committer.
    pub sender: Sender,
    /// The RFC 9420 §5.2 ProposalRef of a proposal sent on its own: one
    /// [`Observer::process_proposal`] stored, or one a Commit includes by
    /// reference (`ProposalOrRefType` `reference`, RFC 9420 §12.4). `None`
    /// for a proposal a Commit carries inline.
    pub reference: Option<ProposalRef>,
    /// What the proposal does.
    pub proposal: ProposalKind,
}

/// RFC 9420 §12.1 `Proposal`, by `ProposalType`, with the fields the hub
/// checks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProposalKind {
    /// `add` (RFC 9420 §12.1.1).
    Add {
        /// The member identity ([`Observer::members`]) of the KeyPackage's LeafNode.
        identity: Vec<u8>,
        /// The KeyPackageRef of the added KeyPackage (RFC 9420 §5.2).
        key_package_ref: KeyPackageRef,
    },
    /// `update` (RFC 9420 §12.1.2).
    Update {
        /// The member identity of the new LeafNode.
        identity: Vec<u8>,
        /// Whether `identity` differs from the identity of the sender's
        /// current leaf. Always `true` if the sender is not a member, which
        /// MLS validation does not allow.
        identity_changed: bool,
    },
    /// `remove` (RFC 9420 §12.1.3).
    Remove {
        /// The leaf index to remove, in the current epoch.
        removed: u32,
        /// The member identity of that leaf, or empty if the leaf
        /// is blank, which MLS validation does not allow.
        identity: Vec<u8>,
    },
    /// `psk` (RFC 9420 §12.1.4).
    PreSharedKey,
    /// `reinit` (RFC 9420 §12.1.5).
    ReInit,
    /// `external_init` (RFC 9420 §12.1.6).
    ExternalInit,
    /// `group_context_extensions` (RFC 9420 §12.1.7).
    GroupContextExtensions,
    /// `app_data_update` (mls-extensions-11 §4.7).
    AppDataUpdate {
        /// The component whose data it changes.
        component_id: ComponentId,
        /// The `op` and its body: `Some` with the `update` field's bytes,
        /// exactly as the proposal carries them, for `op = update`; `None`
        /// for `op = remove`. The bytes are not interpreted (see the
        /// module's `# Limitations`).
        update: Option<Vec<u8>>,
    },
    /// `self_remove` (mls-extensions-11 §6.3).
    SelfRemove,
    /// `app_ephemeral` (mls-extensions-11 §4.8).
    AppEphemeral,
    /// Any other proposal type, by its RFC 9420 §17.4 `ProposalType` value.
    Custom(u16),
}

/// The UpdatePath of a pending Commit (RFC 9420 §12.4).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UpdatePathDetail {
    /// The member identity of the UpdatePath's LeafNode.
    pub identity: Vec<u8>,
    /// Whether `identity` differs from the identity of the committer's
    /// current leaf. Always `false` in an external Commit (see the module's
    /// `# Limitations`).
    pub identity_changed: bool,
}

/// What a pending Commit does, from [`Observer::pending_commit_detail`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommitDetail {
    /// Who sent the Commit: a member, or a new member joining by external
    /// Commit.
    pub committer: Sender,
    /// The committer's leaf index in the new epoch. For an external Commit,
    /// the leaf the joiner takes (RFC 9420 §12.4.3.2).
    pub committer_leaf: u32,
    /// The member identity whose signature key signed the Commit:
    /// the committer's current leaf for a member, the UpdatePath's LeafNode
    /// for an external joiner.
    pub committer_identity: Vec<u8>,
    /// The epoch the group is in after the Commit.
    pub epoch: u64,
    /// The proposals the Commit covers, in the order the Commit lists them.
    pub proposals: Vec<ProposalDetail>,
    /// The UpdatePath, if the Commit carries one.
    pub path: Option<UpdatePathDetail>,
    /// The leaf indices (in the current epoch) of the Commit's Remove
    /// proposals that the `did_webvh` group rules require of this
    /// committer: the removed leaf has the committer's SCID, and the record
    /// the same Commit sets does not authorize its key (a revoked device;
    /// draft-atwood-mls-didwebvh-credential-01 §Revoking a Device). Empty
    /// unless the rules are enforced ([`Observer::enforce_did_webvh`]) and
    /// a member commits.
    ///
    /// A hub may authorize these Removes without a room-policy capability
    /// (decision mimid-1wgh.4.81.26). The leaf may also share the SCID of
    /// an Update proposal the Commit includes, when another member commits
    /// a user's own revocation (decision mimid-1wgh.4.81.31).
    pub did_webvh_required_removes: Vec<u32>,
    /// The leaf indices (in the current epoch) of the Commit's Remove
    /// proposals of leaves whose `capabilities.proposals` lack the
    /// AppDataUpdate proposal type, when the Commit carries an
    /// AppDataUpdate of the `did_webvh` record component: a Commit that
    /// changes the record must remove such members (mls-extensions-11
    /// §4.7; decision mimid-1wgh.4.81.37). Empty under the same conditions
    /// as `did_webvh_required_removes`, and for a Commit that does not
    /// change the record.
    ///
    /// A hub may authorize these Removes without a room-policy capability
    /// too. INVENTED, NOT FROM SPEC.
    pub did_webvh_removes_without_app_data_update: Vec<u32>,
}

/// The result of [`Observer::from_group_info`].
#[derive(Debug)]
#[non_exhaustive]
pub struct ObserverStart {
    /// The new Observer.
    pub observer: Observer,
}

/// Errors returned by [`Observer`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ObserverError {
    /// The input is not a well-formed TLS encoding of the expected type.
    #[error("cannot decode the MLS input")]
    Decode(#[source] ErrorSource),
    /// The input decoded, but is not the kind of message this call takes.
    #[error("unexpected MLS message type")]
    UnexpectedMessage,
    /// No ratchet tree was given, and the GroupInfo has no `ratchet_tree`
    /// extension (RFC 9420 §12.4.3.3).
    #[error("no ratchet tree was given and the GroupInfo carries none")]
    MissingRatchetTree,
    /// The GroupInfo or ratchet tree failed validation, for example its
    /// signature or tree hash (RFC 9420 §12.4.3.1). From
    /// [`Observer::verify_group_info`]: the GroupInfo does not match the
    /// current epoch, or its signature does not verify.
    #[error("invalid GroupInfo or ratchet tree")]
    InvalidGroupInfo(#[source] ErrorSource),
    /// The message failed MLS validation. The group state is unchanged.
    #[error("the MLS message is invalid")]
    Process(#[source] ErrorSource),
    /// `authenticated_data` has bytes after the SafeAAD struct
    /// (mls-extensions-11 §4.9, decision mimid-1wgh.4.17). The group state
    /// is unchanged.
    #[error("bytes follow the SafeAAD struct")]
    TrailingAad,
    /// The GroupContext lists `safe_aad` and the message's
    /// `authenticated_data` is not a canonical SafeAAD struct
    /// (mls-extensions-11 §4.9; bug mimid-1wgh.33). Told apart from
    /// [`ObserverError::Process`] so that a hub can say which (bead
    /// mimid-1wgh.55.6). The group state is unchanged.
    #[error("authenticated_data is not a SafeAAD")]
    InvalidSafeAad(#[source] ErrorSource),
    /// The AppDataUpdate proposals for a component are invalid under
    /// mls-extensions-11 §4.7.
    #[error("invalid AppDataUpdate proposals for component {0:#06x}")]
    InvalidAppDataUpdate(ComponentId),
    /// The `apply` function rejected the AppDataUpdate proposals for a
    /// component.
    #[error("component {component_id:#06x} rejected its AppDataUpdate")]
    AppDataRejected {
        /// The component.
        component_id: ComponentId,
        /// Why `apply` rejected it.
        #[source]
        source: ErrorSource,
    },
    /// The data of the `safe_aad` (0x0002) or `app_components` (0x0001)
    /// component in the GroupContext is not a canonical `ComponentsList`
    /// (mls-extensions-11 §5).
    #[error("component {component_id:#06x} is not a valid ComponentsList")]
    InvalidComponentsList {
        /// The component whose data is malformed.
        component_id: ComponentId,
        /// Why decoding failed.
        #[source]
        source: ErrorSource,
    },
    /// A new or updated leaf's `safe_aad` list does not name a component
    /// that the GroupContext `safe_aad` list requires (decision
    /// mimid-1wgh.4.45). The group state is unchanged.
    #[error("a leaf does not support required Safe AAD component {0:#06x}")]
    MissingSafeAadComponent(ComponentId),
    /// A new or updated leaf's `app_components` list does not name a
    /// component that the GroupContext `app_components` list requires
    /// (decision mimid-1wgh.4.45). The group state is unchanged.
    #[error("a leaf does not support required component {0:#06x}")]
    MissingAppComponent(ComponentId),
    /// The GroupContext `app_data_dictionary` holds state for a component
    /// (other than app_components and safe_aad) that its `app_components`
    /// list does not name (mls-extensions-11 §5;
    /// decision mimid-krmn.6). The group state is unchanged.
    #[error("the GroupContext holds state for component {0:#06x} but does not list it")]
    ComponentNotListed(ComponentId),
    /// A LeafNode's `app_data_dictionary` holds an entry for a component
    /// (other than app_components and safe_aad) that the same leaf's
    /// `app_components` list does not name, so the LeafNode is invalid
    /// (mls-extensions-11 §5). The group state is unchanged.
    #[error("a leaf holds an entry for component {0:#06x} but does not list it")]
    LeafComponentNotListed(ComponentId),
    /// A Commit is pending; merge or clear it before processing more
    /// messages.
    #[error("a Commit is pending")]
    PendingCommit,
    /// [`Observer::merge_pending_commit`] was called with no Commit pending.
    #[error("no Commit is pending")]
    NoPendingCommit,
    /// [`Observer::group_info`] was called before this Observer merged any
    /// Commit, so the GroupInfo signer is unknown.
    #[error("no Commit has been merged")]
    NoMergedCommit,
    /// The GroupInfo rebuilt from a PartialGroupInfo is invalid: its
    /// signature does not verify under the committer's leaf signature key
    /// (RFC 9420 §12.4.3), or its extensions are not valid in a GroupInfo.
    #[error("the rebuilt GroupInfo is invalid")]
    InvalidPartialGroupInfo(#[source] ErrorSource),
    /// The proposal could not be built: `sender_index` names no entry of
    /// the `external_senders` extension, or the signature key is malformed.
    #[error("cannot build the proposal")]
    Propose(#[source] ErrorSource),
    /// The group state could not be stored.
    #[error("cannot update the group state")]
    Merge(#[source] ErrorSource),
    /// A structure could not be TLS-encoded.
    #[error("cannot encode an MLS structure")]
    Encode(#[source] ErrorSource),
    /// The proposals stored in this epoch make every Commit that includes
    /// them all invalid (RFC 9420 §12.2), for the reason given
    /// ([`Observer::check_stored_proposals`]).
    #[error("the pending proposals cannot all be committed: {0}")]
    ProposalListInvalid(&'static str),
    /// The draft-atwood-mls-didwebvh-credential-01 rules refused the input
    /// (see [`Observer::enforce_did_webvh`]). The group state is unchanged.
    #[error("refused by the did_webvh rules")]
    DidWebvh(#[source] crate::didwebvh::DidWebvhError),
    /// An `x509` credential in a leaf does not decode, its end entity's key
    /// is not the leaf's `signature_key` (RFC 9420 §5.3), or it is not a
    /// valid successor (§5.3.1; decision mimid-1wgh.192). The group state
    /// is unchanged. Chains are not validated: the Observer has no anchors.
    #[error("an x509 credential is invalid")]
    X509(#[source] crate::x509::X509Error),
    /// An external Commit's proposal list is not the one RFC 9420 §12.2
    /// allows: at most one Remove, of the joiner's own old leaf. The group
    /// state is unchanged.
    #[error("invalid external Commit: {0}")]
    InvalidExternalCommit(&'static str),
}

impl From<SharedError> for ObserverError {
    fn from(error: SharedError) -> Self {
        match error {
            SharedError::Encode(source) => Self::Encode(source),
            SharedError::UnexpectedMessage => Self::UnexpectedMessage,
            SharedError::InvalidAppDataUpdate(component_id) => {
                Self::InvalidAppDataUpdate(component_id)
            }
            SharedError::AppDataRejected {
                component_id,
                source,
            } => Self::AppDataRejected {
                component_id,
                source,
            },
            SharedError::InvalidComponentsList {
                component_id,
                source,
            } => Self::InvalidComponentsList {
                component_id,
                source,
            },
            SharedError::MissingSafeAadComponent(component_id) => {
                Self::MissingSafeAadComponent(component_id)
            }
            SharedError::MissingAppComponent(component_id) => {
                Self::MissingAppComponent(component_id)
            }
            SharedError::ComponentNotListed(component_id) => Self::ComponentNotListed(component_id),
            SharedError::LeafComponentNotListed(component_id) => {
                Self::LeafComponentNotListed(component_id)
            }
            SharedError::X509(error) => Self::X509(error),
            SharedError::InvalidExternalCommit(reason) => Self::InvalidExternalCommit(reason),
        }
    }
}

/// The public state of one MLS group, without membership.
///
/// Every method that reads or writes storage takes the [`Store`] holding
/// this group's state. Use a [`Store`] that no
/// [`Member`](crate::member::Member) of the same group uses: OpenMLS keys
/// both by group ID.
pub struct Observer {
    group: PublicGroup,
    /// The Commit staged by [`Observer::process`], not yet merged, with its
    /// sender and its committer's leaf index in the new epoch.
    pending_commit: Option<(StagedCommit, Sender, LeafNodeIndex)>,
    /// The leaf index of the committer of the last merged Commit.
    committer: Option<LeafNodeIndex>,
    /// The code points under which the draft-atwood-mls-didwebvh-credential-01
    /// rules are enforced, once [`Observer::enforce_did_webvh`] is called.
    did_webvh: Option<mls_didwebvh::CodePoints>,
    /// The `did_webvh` credentials of the tree, counted toward the shared
    /// log cache's capacity while rules are enforced (bead mimid-hehk.289).
    held: crate::didwebvh::Holding,
}

impl Observer {
    /// Starts tracking a group from a TLS-encoded `MLSMessage` carrying a
    /// GroupInfo (RFC 9420 §12.4.3).
    ///
    /// `ratchet_tree` is a TLS-encoded ratchet tree (RFC 9420 §12.4.3.3).
    /// When it is `None`, the tree comes from the GroupInfo's `ratchet_tree`
    /// extension. When both are present, `ratchet_tree` is used; either way
    /// its tree hash must match the GroupContext.
    ///
    /// The GroupInfo signature is verified against the signer's leaf, the
    /// tree hash is checked, and every leaf in the tree is validated except
    /// for its `lifetime` (see the module's `# Limitations`).
    ///
    /// A tree with a leaf that misses a required component is refused, and
    /// nothing is stored (mls-extensions-11 §5;
    /// decision mimid-krmn.7).
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Decode`] for malformed input,
    /// [`ObserverError::UnexpectedMessage`] if the message is not a
    /// GroupInfo, [`ObserverError::MissingRatchetTree`] if there is no tree,
    /// [`ObserverError::InvalidComponentsList`] if the GroupContext's
    /// `safe_aad` or `app_components` data is malformed (decisions
    /// mimid-1wgh.4.57, mimid-1wgh.4.59),
    /// [`ObserverError::MissingSafeAadComponent`] or
    /// [`ObserverError::MissingAppComponent`] if a leaf in the tree misses a
    /// required component, [`ObserverError::ComponentNotListed`] if the
    /// GroupContext holds state for a component its `app_components` list
    /// does not name, and
    /// [`ObserverError::InvalidGroupInfo`] if validation fails or the state
    /// cannot be stored.
    pub fn from_group_info(
        store: &Store,
        group_info: &[u8],
        ratchet_tree: Option<&[u8]>,
    ) -> Result<ObserverStart, ObserverError> {
        let message = MlsMessageIn::tls_deserialize_exact(group_info)
            .map_err(|e| ObserverError::Decode(e.into()))?;
        let MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
            return Err(ObserverError::UnexpectedMessage);
        };
        let ratchet_tree = match ratchet_tree {
            Some(bytes) => RatchetTreeIn::tls_deserialize_exact(bytes)
                .map_err(|e| ObserverError::Decode(e.into()))?,
            None => group_info
                .extensions()
                .ratchet_tree()
                .map(|extension| extension.ratchet_tree().clone())
                .ok_or(ObserverError::MissingRatchetTree)?,
        };
        // Decoded before anything is stored, and fails closed (decisions
        // mimid-1wgh.4.57, mimid-1wgh.4.59). Used only after the GroupInfo signature, which
        // covers the GroupContext, has been verified below.
        let required = required_lists(group_info.group_context().extensions())?;
        let provider = &store.provider();
        // RFC 9420 §7.3; decision mimid-1wgh.4.38. The policy stays on the
        // group, covering later Add, Update and UpdatePath leaves too. It is
        // not persisted: a future reload must set Skip again.
        let (group, _group_info) = PublicGroup::from_external_with_lifetime_policy(
            provider.crypto(),
            provider.storage(),
            ratchet_tree,
            group_info,
            ProposalStore::new(),
            LeafNodeLifetimePolicy::Skip,
        )
        .map_err(|e| ObserverError::InvalidGroupInfo(e.into()))?;
        // mls-extensions-11 §5: a tree with a leaf that misses a required component is
        // invalid (mls-extensions-11 §5; decision
        // mimid-krmn.7). from_external has stored the group already, so a
        // refused one is deleted again.
        if let Err(error) = check_tree(&group, &required, None) {
            PublicGroup::delete(provider.storage(), group.group_id())
                .map_err(|e| ObserverError::InvalidGroupInfo(e.into()))?;
            return Err(error.into());
        }
        Ok(ObserverStart {
            observer: Self {
                group,
                pending_commit: None,
                committer: None,
                did_webvh: None,
                held: crate::didwebvh::Holding::new(crate::didwebvh::shared()),
            },
        })
    }

    /// From now on, applies the rules of draft-atwood-mls-didwebvh-credential-01
    /// to this group under `code_points`, as a [`Member`] whose identity
    /// uses `did_webvh` does: every `did_webvh` leaf in Proposals and
    /// Commits is verified and bound, and every Commit is checked against
    /// the epoch it leads to (§Group Consistency Rules). The current tree
    /// and GroupContext are checked first, as a joiner checks a GroupInfo.
    ///
    /// [`Member`]: crate::member::Member
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::DidWebvh`] if the current state fails the
    /// rules; nothing is enforced then.
    pub fn enforce_did_webvh(
        &mut self,
        code_points: mls_didwebvh::CodePoints,
    ) -> Result<(), ObserverError> {
        let leaves: Vec<_> = self
            .group
            .members()
            .filter_map(|member| self.group.leaf(member.index))
            .collect();
        crate::didwebvh::check_join(
            code_points,
            crate::didwebvh::shared(),
            self.group.group_context().extensions(),
            leaves
                .into_iter()
                .map(|leaf| leaf as &dyn crate::backend::LeafView),
        )
        .map_err(ObserverError::DidWebvh)?;
        self.did_webvh = Some(code_points);
        self.hold_leaves();
        Ok(())
    }

    /// Counts the tree's `did_webvh` credentials toward the shared log
    /// cache's capacity, when the rules are enforced.
    fn hold_leaves(&mut self) {
        if let Some(code_points) = self.did_webvh {
            self.held.set(
                code_points,
                crate::backend::GroupView::leaves(&self.group)
                    .into_iter()
                    .map(|(_, leaf)| leaf as &dyn crate::backend::CredentialView),
            );
        }
    }

    /// Processes one TLS-encoded `MLSMessage` carrying a PublicMessage
    /// proposal or Commit for this group.
    ///
    /// A valid proposal is stored. A valid Commit is staged, not merged: see
    /// [`Observed::Commit`]. A Commit carrying AppDataUpdate proposals is
    /// resolved with `apply`, exactly as [`Member::process`] does; see
    /// [`ComponentOp`].
    ///
    /// On any error the group state is left as it was.
    ///
    /// [`Member::process`]: crate::member::Member::process
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::PendingCommit`] while a Commit is pending,
    /// [`ObserverError::Decode`] for malformed input,
    /// [`ObserverError::UnexpectedMessage`] for anything but a PublicMessage
    /// proposal or Commit (a PrivateMessage included),
    /// [`ObserverError::Process`] if MLS validation fails,
    /// [`ObserverError::InvalidSafeAad`] if a required SafeAAD is
    /// malformed,
    /// [`ObserverError::TrailingAad`] if bytes follow the SafeAAD struct,
    /// [`ObserverError::InvalidAppDataUpdate`] or
    /// [`ObserverError::AppDataRejected`] for invalid AppDataUpdate
    /// proposals, [`ObserverError::MissingSafeAadComponent`],
    /// [`ObserverError::MissingAppComponent`],
    /// [`ObserverError::ComponentNotListed`] or
    /// [`ObserverError::InvalidComponentsList`] if a Commit or an Add or
    /// Update proposal fails the required-components check of
    /// [`crate::member`] (decisions mimid-1wgh.4.45, mimid-krmn.7,
    /// mimid-krmn.9), and
    /// [`ObserverError::Merge`] if a proposal cannot be stored.
    pub fn process<E>(
        &mut self,
        store: &Store,
        message: &[u8],
        apply: impl FnMut(ComponentId, Option<&[u8]>, ComponentOp<'_>) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<Observed, ObserverError>
    where
        E: Into<ErrorSource>,
    {
        self.process_as(store, message, None, apply)
    }

    /// [`Observer::process`], also taking a SemiPrivateMessage proposal or
    /// Commit when `receiver` is one of the group's external receivers
    /// (semiprivatemessage-08 §3.3).
    ///
    /// The receiver's copy of the per-message keys is unsealed, both
    /// hashes are checked and the content is decrypted, and the handshake
    /// is then validated exactly as a PublicMessage one is. Its signature
    /// covers a FramedContentTBS carrying the semiprivate wire format
    /// (decision mimid-1wgh.4.79.9), and the sender is the leaf the
    /// sealed keys name, looked up in this Observer's own tree. With
    /// `receiver` `None` this is [`Observer::process`].
    ///
    /// # Errors
    ///
    /// As [`Observer::process`]; a SemiPrivateMessage that is not
    /// addressed to `receiver`, does not decrypt, or fails either hash is
    /// [`ObserverError::Process`], and one with no `receiver` is
    /// [`ObserverError::UnexpectedMessage`].
    pub fn process_as<E>(
        &mut self,
        store: &Store,
        message: &[u8],
        receiver: Option<ExternalReceiverKey<'_>>,
        mut apply: impl FnMut(ComponentId, Option<&[u8]>, ComponentOp<'_>) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<Observed, ObserverError>
    where
        E: Into<ErrorSource>,
    {
        let processed = self.validate(store, message, receiver)?;
        let provider = &store.provider();
        let sender = convert_sender(processed.sender())?;

        let processed = if let ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) =
            processed.content()
        {
            // The dictionary the resolver reads, as in `Member::process`.
            let current: Vec<(ComponentId, Vec<u8>)> =
                crate::backend::AppData::app_data_ids(&self.group)
                    .into_iter()
                    .filter_map(|id| {
                        Some((
                            id,
                            crate::backend::AppData::app_data(&self.group, id)?.to_vec(),
                        ))
                    })
                    .collect();
            let proposals =
                crate::backend::openmls::app_data_ops_of(unresolved.app_data_update_proposals());
            let resolved =
                resolve_app_data_updates(&current, &proposals, self.did_webvh, &mut apply)?;
            let mut updater = self.group.app_data_dictionary_updater();
            crate::backend::openmls::write_resolved(&mut updater, resolved);
            let changes = updater.changes();
            self.group
                .resolve_app_data_commit(provider.crypto(), processed, changes)
                .map_err(|e| ObserverError::Process(e.into()))?
        } else {
            processed
        };

        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(proposal)
            | ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                let view = crate::backend::openmls::cached_proposal(&proposal)
                    .map_err(|e| ObserverError::Encode(e.into()))?;
                check_proposal_leaf(&view, &self.group)?;
                self.check_did_webvh_proposal(&view)?;
                drop(view);
                self.group
                    .add_proposal(provider.storage(), *proposal)
                    .map_err(|e| ObserverError::Merge(e.into()))?;
                Ok(Observed::Proposal { sender })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // No own leaf: an observer is not a member of the
                // group it follows, so no Commit removes it.
                let view = crate::backend::openmls::staged_view(
                    &staged,
                    &self.group,
                    member_leaf(&sender),
                    None,
                );
                check_staged_leaves_with_code_points(
                    &view,
                    &self.group,
                    member_leaf(&sender),
                    self.did_webvh,
                )?;
                if let Some(code_points) = self.did_webvh {
                    crate::didwebvh::check_staged(
                        code_points,
                        crate::didwebvh::shared(),
                        &view,
                        &self.group,
                    )
                    .map_err(ObserverError::DidWebvh)?;
                }
                let committer = match sender {
                    Sender::Member(index) => LeafNodeIndex::new(index),
                    // RFC 9420 §12.4.3.2: the joiner takes the leftmost
                    // leaf left free after the Commit's Removes.
                    Sender::NewMemberCommit => self
                        .group
                        .ext_commit_sender_index(&staged)
                        .map_err(|e| ObserverError::Process(e.into()))?,
                    Sender::External(_) | Sender::NewMemberProposal => {
                        return Err(ObserverError::UnexpectedMessage);
                    }
                };
                let summary = summarize(sender, &view, &self.group, self.did_webvh);
                self.pending_commit = Some((*staged, sender, committer));
                Ok(Observed::Commit(summary))
            }
            _ => Err(ObserverError::UnexpectedMessage),
        }
    }

    /// Processes one TLS-encoded `MLSMessage` carrying a PublicMessage
    /// proposal for this group, stores it as [`Observer::process`] does, and
    /// describes it, with its ProposalRef (RFC 9420 §5.2).
    ///
    /// On any error the group state is left as it was.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::PendingCommit`] while a Commit is pending,
    /// [`ObserverError::Decode`] for malformed input,
    /// [`ObserverError::UnexpectedMessage`] for anything but a PublicMessage
    /// proposal (a Commit included),
    /// [`ObserverError::Process`] if MLS validation fails,
    /// [`ObserverError::InvalidSafeAad`] if a required SafeAAD is
    /// malformed,
    /// [`ObserverError::TrailingAad`] if bytes follow the SafeAAD struct,
    /// [`ObserverError::MissingSafeAadComponent`],
    /// [`ObserverError::MissingAppComponent`] or
    /// [`ObserverError::InvalidComponentsList`] if an Add or Update
    /// proposal's leaf fails the required-components check (decisions
    /// mimid-krmn.7, mimid-krmn.9),
    /// [`ObserverError::Encode`] if a reference cannot be computed, and
    /// [`ObserverError::Merge`] if the proposal cannot be stored.
    pub fn process_proposal(
        &mut self,
        store: &Store,
        message: &[u8],
    ) -> Result<ProposalDetail, ObserverError> {
        let processed = self.validate(store, message, None)?;
        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(proposal)
            | ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                let view = crate::backend::openmls::cached_proposal(&proposal)
                    .map_err(|e| ObserverError::Encode(e.into()))?;
                check_proposal_leaf(&view, &self.group)?;
                self.check_did_webvh_proposal(&view)?;
                drop(view);
                let detail = self.proposal_detail(&proposal)?;
                self.group
                    .add_proposal(store.provider().storage(), *proposal)
                    .map_err(|e| ObserverError::Merge(e.into()))?;
                Ok(detail)
            }
            _ => Err(ObserverError::UnexpectedMessage),
        }
    }

    /// Builds an AppDataUpdate proposal (mls-extensions-11 §4.7) from the
    /// external sender at `sender_index` in the GroupContext
    /// `external_senders` extension (RFC 9420 §12.1.8.1), such as the hub
    /// (decision mimid-1wgh.4.21). Returns it as a TLS-encoded `MLSMessage`
    /// carrying a PublicMessage for the current epoch. Its
    /// `authenticated_data` is an empty SafeAAD struct if the GroupContext
    /// carries the `safe_aad` component (mls-extensions-11 §4.9), and empty
    /// otherwise.
    ///
    /// `signer` is the external sender's key pair; its private key must
    /// match the `external_senders` entry at `sender_index`.
    ///
    /// The proposal is verified against the `external_senders` entry and
    /// stored, as [`Observer::process_proposal`] would store it, so that a
    /// Commit that covers it by reference can be processed. Do not pass
    /// the returned message back to this Observer. Whether the application
    /// knows the component, and what the `update` means, is judged by the
    /// `apply` function when a Commit covers the proposal.
    ///
    /// On any error the group state is left as it was.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::PendingCommit`] while a Commit is pending,
    /// [`ObserverError::InvalidAppDataUpdate`] for a remove of a component
    /// that has no data (§4.7), [`ObserverError::Propose`] if `sender_index`
    /// names no `external_senders` entry or the proposal cannot be signed,
    /// [`ObserverError::Process`] if `signer` does not match that
    /// entry's key, [`ObserverError::Encode`] if the message cannot be
    /// encoded, and [`ObserverError::Merge`] if it cannot be stored.
    pub fn propose_app_data_update(
        &mut self,
        store: &Store,
        signer: &crate::label::SignatureKeyPair,
        sender_index: u32,
        update: &AppDataUpdate,
    ) -> Result<Vec<u8>, ObserverError> {
        if self.pending_commit.is_some() {
            return Err(ObserverError::PendingCommit);
        }
        let message = self.external_app_data_update(signer, sender_index, update)?;
        self.process_proposal(store, &message)?;
        Ok(message)
    }

    /// The external AppDataUpdate of [`Observer::propose_app_data_update`],
    /// built and signed but not stored, for a caller that feeds it through
    /// its own proposal handling.
    ///
    /// # Errors
    ///
    /// [`ObserverError::InvalidAppDataUpdate`] for a removal of absent
    /// state, [`ObserverError::Propose`] for a sender index with no
    /// `external_senders` entry or a key that cannot sign, and
    /// [`ObserverError::Encode`].
    pub fn external_app_data_update(
        &self,
        signer: &crate::label::SignatureKeyPair,
        sender_index: u32,
        update: &AppDataUpdate,
    ) -> Result<Vec<u8>, ObserverError> {
        let context = self.group.group_context();
        // mls-extensions-11 §4.9: with safe_aad present, the whole
        // authenticated_data is a SafeAAD struct, here with no items.
        let authenticated_data = if context.safe_aad_required() {
            EMPTY_SAFE_AAD.to_vec()
        } else {
            Vec::new()
        };
        let proposal = update.to_proposal();
        let component_id = proposal.component_id();
        // §4.7: "invalid if ... it specifies the removal of state for a
        // component_id that has no state present".
        if matches!(proposal.operation(), AppDataUpdateOperation::Remove)
            && self.component(component_id).is_none()
        {
            return Err(ObserverError::InvalidAppDataUpdate(component_id));
        }
        let senders = self.external_senders()?;
        let sender = senders.get(sender_index as usize).ok_or_else(|| {
            ObserverError::Propose(
                format!("no external_senders entry at index {sender_index}").into(),
            )
        })?;
        let signer = SignatureKeyPair::from_raw(
            CIPHERSUITE.signature_algorithm(),
            signer.expose_signature_key().to_vec(),
            sender.signature_key().to_vec(),
        );
        let message = ExternalProposal::new_app_data_update::<Provider>(
            component_id,
            proposal.operation().clone(),
            self.group.group_id().clone(),
            context.epoch(),
            &signer,
            SenderExtensionIndex::new(sender_index),
            authenticated_data,
        )
        .map_err(|e| ObserverError::Propose(e.into()))?;
        encode(&message)
    }

    /// Builds a Remove proposal (RFC 9420 §12.1.3) for the member at leaf
    /// `removed`, from the external sender at `sender_index` (RFC 9420
    /// §12.1.8.1), such as the hub removing a user for its operator
    /// (decision mimid-1wgh.6.46 as amended 2026-11-15). Returns it as a
    /// TLS-encoded `MLSMessage` carrying a PublicMessage for the current
    /// epoch, and stores it as pending, as
    /// [`Observer::propose_app_data_update`] does. Its `authenticated_data`
    /// is an empty SafeAAD struct when the GroupContext requires Safe AAD.
    ///
    /// # Errors
    ///
    /// As [`Observer::propose_app_data_update`]: [`ObserverError::PendingCommit`]
    /// while a Commit is pending, [`ObserverError::Propose`] for a sender
    /// index with no `external_senders` entry or a key that cannot sign,
    /// [`ObserverError::Encode`] and [`ObserverError::Merge`].
    pub fn propose_remove(
        &mut self,
        store: &Store,
        signer: &crate::label::SignatureKeyPair,
        sender_index: u32,
        removed: u32,
    ) -> Result<Vec<u8>, ObserverError> {
        if self.pending_commit.is_some() {
            return Err(ObserverError::PendingCommit);
        }
        let message = self.external_remove(signer, sender_index, removed)?;
        self.process_proposal(store, &message)?;
        Ok(message)
    }

    /// The external Remove of [`Observer::propose_remove`], built and
    /// signed but not stored, for a caller that feeds it through its own
    /// proposal handling.
    ///
    /// # Errors
    ///
    /// [`ObserverError::Propose`] for a sender index with no
    /// `external_senders` entry or a key that cannot sign, and
    /// [`ObserverError::Encode`].
    pub fn external_remove(
        &self,
        signer: &crate::label::SignatureKeyPair,
        sender_index: u32,
        removed: u32,
    ) -> Result<Vec<u8>, ObserverError> {
        let context = self.group.group_context();
        let authenticated_data = if context.safe_aad_required() {
            EMPTY_SAFE_AAD.to_vec()
        } else {
            Vec::new()
        };
        let senders = self.external_senders()?;
        let sender = senders.get(sender_index as usize).ok_or_else(|| {
            ObserverError::Propose(
                format!("no external_senders entry at index {sender_index}").into(),
            )
        })?;
        let signer = SignatureKeyPair::from_raw(
            CIPHERSUITE.signature_algorithm(),
            signer.expose_signature_key().to_vec(),
            sender.signature_key().to_vec(),
        );
        let message = ExternalProposal::new_remove_with_aad::<Provider>(
            LeafNodeIndex::new(removed),
            self.group.group_id().clone(),
            context.epoch(),
            &signer,
            SenderExtensionIndex::new(sender_index),
            authenticated_data,
        )
        .map_err(|e| ObserverError::Propose(e.into()))?;
        encode(&message)
    }

    /// Checks that `message` is a PublicMessage for this group, or a
    /// SemiPrivateMessage `receiver` can read, and passes MLS validation.
    /// Changes nothing.
    fn validate(
        &self,
        store: &Store,
        message: &[u8],
        receiver: Option<ExternalReceiverKey<'_>>,
    ) -> Result<ProcessedMessage, ObserverError> {
        if self.pending_commit.is_some() {
            return Err(ObserverError::PendingCommit);
        }
        let bytes = message;
        let body = MlsMessageIn::tls_deserialize_exact(bytes)
            .map_err(|e| ObserverError::Decode(e.into()))?
            .extract();
        // PrivateMessages, and SemiPrivateMessages with no key to read
        // them, are refused before the SafeAAD check, as before.
        let receiver = match (&body, receiver) {
            (MlsMessageBodyIn::PublicMessage(_), _) => None,
            (MlsMessageBodyIn::SemiPrivateMessage(_), Some(receiver)) => Some(receiver),
            _ => return Err(ObserverError::UnexpectedMessage),
        };
        // Bug mimid-1wgh.33: checked before OpenMLS parses the SafeAAD, as
        // in Member::process.
        if self.group.group_context().safe_aad_required() {
            check_safe_aad(bytes).map_err(|e| ObserverError::InvalidSafeAad(e.into()))?;
        }
        let provider = store.provider();
        let crypto = provider.crypto();
        let processed = match (body, receiver) {
            (MlsMessageBodyIn::PublicMessage(message), _) => self
                .group
                .process_message(crypto, ProtocolMessage::from(message))
                .map_err(|e| ObserverError::Process(e.into()))?,
            // semiprivatemessage-08 §3.3; bead mimid-1wgh.4.79.13.
            (MlsMessageBodyIn::SemiPrivateMessage(frame), Some(receiver)) => self
                .group
                .process_semiprivate_message(
                    crypto,
                    frame,
                    receiver.reference,
                    &openmls_traits::types::HpkePrivateKey::from(
                        receiver.private_key.expose_private_key(),
                    ),
                )
                .map_err(|e| ObserverError::Process(e.into()))?,
            _ => return Err(ObserverError::UnexpectedMessage),
        };
        // mls-extensions-11 §4.9: the whole authenticated_data is SafeAAD,
        // as in Member::process.
        if processed.safe_aad().is_some() && !processed.tail_aad().is_empty() {
            return Err(ObserverError::TrailingAad);
        }
        Ok(processed)
    }

    /// Describes the pending Commit: its committer, every proposal it
    /// covers, and its UpdatePath. Identities are compared with the leaves
    /// of the current epoch, before the Commit is merged.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::NoPendingCommit`] if no Commit is pending,
    /// and [`ObserverError::Encode`] if a reference cannot be computed.
    pub fn pending_commit_detail(&self) -> Result<CommitDetail, ObserverError> {
        let (staged, committer, committer_leaf) = self
            .pending_commit
            .as_ref()
            .ok_or(ObserverError::NoPendingCommit)?;
        let path_identity = staged
            .update_path_leaf_node()
            .map(|leaf| member_identity(self.did_webvh, leaf));
        let committer_identity = match committer {
            Sender::Member(index) => self
                .leaf_identity(LeafNodeIndex::new(*index))
                .unwrap_or_default(),
            // RFC 9420 §12.4.3.2: an external Commit is signed with the key
            // of the joiner's UpdatePath leaf, which it must carry.
            _ => path_identity.clone().unwrap_or_default(),
        };
        let path = path_identity.map(|identity| UpdatePathDetail {
            identity_changed: matches!(committer, Sender::Member(_))
                && identity != committer_identity,
            identity,
        });
        let proposals = staged
            .queued_proposals()
            .map(|queued| self.proposal_detail(queued))
            .collect::<Result<_, _>>()?;
        let view =
            crate::backend::openmls::staged_view(staged, &self.group, member_leaf(committer), None);
        let did_webvh_required_removes = match (self.did_webvh, committer) {
            (Some(code_points), Sender::Member(index)) => {
                crate::didwebvh::required_removes(code_points, &view, &self.group, *index)
            }
            _ => Vec::new(),
        };
        let did_webvh_removes_without_app_data_update = match (self.did_webvh, committer) {
            (Some(code_points), Sender::Member(_)) => {
                crate::didwebvh::removes_without_app_data_update(code_points, &view, &self.group)
            }
            _ => Vec::new(),
        };
        Ok(CommitDetail {
            did_webvh_required_removes,
            did_webvh_removes_without_app_data_update,
            committer: *committer,
            committer_leaf: committer_leaf.u32(),
            committer_identity,
            epoch: staged.epoch().as_u64(),
            proposals,
            path,
        })
    }

    /// The member identity of a leaf in the current epoch (see
    /// [`Observer::members`]), or `None` if the leaf is blank.
    fn leaf_identity(&self, index: LeafNodeIndex) -> Option<Vec<u8>> {
        self.group
            .leaf(index)
            .map(|leaf| member_identity(self.did_webvh, leaf))
    }

    /// Describes a proposal against the current epoch's leaves.
    fn proposal_detail(&self, queued: &QueuedProposal) -> Result<ProposalDetail, ObserverError> {
        let sender = convert_sender(queued.sender())?;
        let reference = match queued.proposal_or_ref_type() {
            ProposalOrRefType::Reference => Some(to_wire(queued.proposal_reference_ref())?),
            // OpenMLS gives an inline proposal an internal hash, not an
            // RFC 9420 §5.2 ProposalRef, so it is not reported.
            ProposalOrRefType::Proposal => None,
        };
        let proposal = match queued.proposal() {
            OpenMlsProposal::Add(add) => {
                let key_package = add.key_package();
                let key_package_ref = key_package
                    .hash_ref(&RustCrypto::default())
                    .map_err(|e| ObserverError::Encode(e.into()))?;
                ProposalKind::Add {
                    identity: member_identity(self.did_webvh, key_package.leaf_node()),
                    key_package_ref: to_wire(&key_package_ref)?,
                }
            }
            OpenMlsProposal::Update(update) => {
                let identity = member_identity(self.did_webvh, update.leaf_node());
                let current = match sender {
                    Sender::Member(index) => self.leaf_identity(LeafNodeIndex::new(index)),
                    _ => None,
                };
                ProposalKind::Update {
                    identity_changed: current.as_deref() != Some(identity.as_slice()),
                    identity,
                }
            }
            OpenMlsProposal::Remove(remove) => ProposalKind::Remove {
                removed: remove.removed().u32(),
                identity: self.leaf_identity(remove.removed()).unwrap_or_default(),
            },
            OpenMlsProposal::PreSharedKey(_) => ProposalKind::PreSharedKey,
            OpenMlsProposal::ReInit(_) => ProposalKind::ReInit,
            OpenMlsProposal::ExternalInit(_) => ProposalKind::ExternalInit,
            OpenMlsProposal::GroupContextExtensions(_) => ProposalKind::GroupContextExtensions,
            OpenMlsProposal::AppDataUpdate(proposal) => ProposalKind::AppDataUpdate {
                component_id: proposal.component_id(),
                update: match proposal.operation() {
                    AppDataUpdateOperation::Update(update) => Some(update.as_slice().to_vec()),
                    AppDataUpdateOperation::Remove => None,
                },
            },
            OpenMlsProposal::SelfRemove => ProposalKind::SelfRemove,
            OpenMlsProposal::AppEphemeral(_) => ProposalKind::AppEphemeral,
            OpenMlsProposal::Custom(custom) => ProposalKind::Custom(custom.proposal_type()),
        };
        Ok(ProposalDetail {
            sender,
            reference,
            proposal,
        })
    }

    /// Merges the pending Commit, moving the group to the next epoch.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::NoPendingCommit`] if no Commit is pending,
    /// and [`ObserverError::Merge`] if the new state cannot be stored.
    pub fn merge_pending_commit(&mut self, store: &Store) -> Result<(), ObserverError> {
        let (staged, _, committer) = self
            .pending_commit
            .take()
            .ok_or(ObserverError::NoPendingCommit)?;
        self.group
            .merge_commit(store.provider().storage(), staged)
            .map_err(|e| ObserverError::Merge(e.into()))?;
        self.committer = Some(committer);
        self.hold_leaves();
        Ok(())
    }

    /// Drops the pending Commit, if any. Stored proposals are kept.
    pub fn clear_pending_commit(&mut self) {
        self.pending_commit = None;
    }

    /// The group ID.
    pub fn group_id(&self) -> &[u8] {
        self.group.group_id().as_slice()
    }

    /// draft-atwood-mls-didwebvh-credential-01 §When the Rules Apply: a
    /// proposal's leaf is checked on its own, when the rules are enforced.
    fn check_did_webvh_proposal(
        &mut self,
        proposal: &crate::backend::CachedProposal<'_>,
    ) -> Result<(), ObserverError> {
        match self.did_webvh {
            Some(code_points) => {
                crate::didwebvh::check_proposal(code_points, crate::didwebvh::shared(), proposal)
                    .map_err(ObserverError::DidWebvh)
            }
            None => Ok(()),
        }
    }

    /// The current epoch.
    pub fn epoch(&self) -> u64 {
        self.group.group_context().epoch().as_u64()
    }

    /// The current members as (leaf index, member identity): the
    /// BasicCredential identity, or, while the `did_webvh` rules are
    /// enforced, the MIMI user URI a `did_webvh` leaf's log names (empty if
    /// it names none; decision mimid-1wgh.4.81.21).
    pub fn members(&self) -> Vec<(u32, Vec<u8>)> {
        self.group
            .members()
            .map(|member| {
                (
                    member.index.u32(),
                    member_identity(self.did_webvh, &member.credential),
                )
            })
            .collect()
    }

    /// Whether the proposals pending in this epoch remove every member
    /// leaf, by a Remove naming it or a SelfRemove it sent, so that no
    /// member is left who could commit them (RFC 9420 §12.4: a Commit is
    /// sent by a member, and its committer cannot remove itself). Such a
    /// room is abandoned; nothing in protocol-07 closes it (bead
    /// mimid-2pwx).
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Merge`] if the pending proposals cannot be
    /// read from `store`.
    pub fn pending_removes_every_member(&self, store: &Store) -> Result<bool, ObserverError> {
        let queued = self
            .group
            .queued_proposals(store.provider().storage())
            .map_err(|e| ObserverError::Merge(e.into()))?;
        let mut removed = std::collections::BTreeSet::new();
        for (_, proposal) in &queued {
            match proposal.proposal() {
                OpenMlsProposal::Remove(remove) => {
                    removed.insert(remove.removed().u32());
                }
                OpenMlsProposal::SelfRemove => {
                    if let openmls::prelude::Sender::Member(leaf) = proposal.sender() {
                        removed.insert(leaf.u32());
                    }
                }
                _ => {}
            }
        }
        let mut members = self.group.members().peekable();
        Ok(members.peek().is_some() && members.all(|member| removed.contains(&member.index.u32())))
    }

    /// Checks the proposals stored in this epoch as the validation of a
    /// Commit that includes them all by reference would, for the rules a
    /// standalone proposal is not checked by when it arrives (bead
    /// mimid-hehk.46; RFC 9420 §12.2):
    ///
    /// - no two Update, Remove or SelfRemove proposals apply to one leaf
    ///   ("multiple Update and/or Remove proposals that apply to the same
    ///   leaf"). OpenMLS's committer keeps one of them and leaves the
    ///   other out, so a Commit cannot include both;
    /// - a ReInit is the only proposal ("a ReInit proposal together with
    ///   any other proposal");
    /// - the keys that must be unique: the signature keys of Adds against
    ///   each other and the members a Remove among them does not remove,
    ///   the encryption keys of Adds and Updates against each other and
    ///   those members, and the init keys of Adds against each other and
    ///   every encryption key. This is OpenMLS's own Commit check
    ///   (`validate_key_uniqueness`, ValSem101 to ValSem104 and ValSem110),
    ///   which is not public, written out over the same sets;
    /// - while the `did_webvh` rules are enforced, each Update's leaf is a
    ///   valid successor of the leaf it replaces, as a Commit's leaves are.
    ///
    /// A hub that requires every stored proposal in the next Commit
    /// (protocol-07 §2) calls this after storing new ones, and drops them
    /// if it fails.
    ///
    /// # Errors
    ///
    /// [`ObserverError::ProposalListInvalid`] for a broken list rule,
    /// [`ObserverError::DidWebvh`] for an Update that is not a successor,
    /// and [`ObserverError::Merge`] if the proposals cannot be read from
    /// `store`.
    pub fn check_stored_proposals(&self, store: &Store) -> Result<(), ObserverError> {
        let queued = self
            .group
            .queued_proposals(store.provider().storage())
            .map_err(|e| ObserverError::Merge(e.into()))?;
        let invalid = |rule| Err(ObserverError::ProposalListInvalid(rule));
        if queued.len() > 1
            && queued
                .iter()
                .any(|(_, queued)| matches!(queued.proposal(), OpenMlsProposal::ReInit(_)))
        {
            return invalid("a ReInit with another proposal");
        }
        let mut touched = std::collections::HashSet::new();
        let mut removed = std::collections::HashSet::new();
        for (_, queued) in &queued {
            let leaf = match (queued.proposal(), queued.sender()) {
                (OpenMlsProposal::Remove(remove), _) => {
                    removed.insert(remove.removed());
                    remove.removed()
                }
                (
                    OpenMlsProposal::Update(_) | OpenMlsProposal::SelfRemove,
                    openmls::prelude::Sender::Member(index),
                ) => *index,
                _ => continue,
            };
            if !touched.insert(leaf) {
                return invalid("two Update or Remove proposals for one leaf");
            }
        }
        let mut signature_keys = std::collections::HashSet::new();
        let mut encryption_keys = std::collections::HashSet::new();
        let mut init_keys = std::collections::HashSet::new();
        for member in self.group.members() {
            if !removed.contains(&member.index) {
                signature_keys.insert(member.signature_key);
                encryption_keys.insert(openmls::treesync::EncryptionKey::from(
                    member.encryption_key,
                ));
            }
        }
        let adds = queued
            .iter()
            .filter_map(|(_, queued)| match queued.proposal() {
                OpenMlsProposal::Add(add) => Some(add.key_package()),
                _ => None,
            });
        for key_package in adds.clone() {
            if !signature_keys.insert(key_package.leaf_node().signature_key().as_slice().to_vec()) {
                return invalid("a signature key is not unique");
            }
        }
        let new_encryption_keys = adds
            .clone()
            .map(|key_package| key_package.leaf_node().encryption_key().clone())
            .chain(
                queued
                    .iter()
                    .filter_map(|(_, queued)| match queued.proposal() {
                        OpenMlsProposal::Update(update) => {
                            Some(update.leaf_node().encryption_key().clone())
                        }
                        _ => None,
                    }),
            );
        for key in new_encryption_keys {
            if !encryption_keys.insert(key) {
                return invalid("a encryption key is not unique");
            }
        }
        for key_package in adds {
            let key =
                openmls::treesync::EncryptionKey::from(key_package.hpke_init_key().key().clone());
            if encryption_keys.contains(&key) || !init_keys.insert(key) {
                return invalid("a init key is not unique");
            }
        }
        if let Some(code_points) = self.did_webvh {
            for (_, queued) in &queued {
                if let (OpenMlsProposal::Update(update), openmls::prelude::Sender::Member(index)) =
                    (queued.proposal(), queued.sender())
                    && let Some(old) = self.group.leaf(*index)
                {
                    crate::didwebvh::check_update_successor(
                        code_points,
                        crate::didwebvh::shared(),
                        old,
                        update.leaf_node(),
                        index.u32(),
                    )
                    .map_err(ObserverError::DidWebvh)?;
                }
            }
        }
        Ok(())
    }

    /// The current members whose credential is `did_webvh`, as (leaf index,
    /// SCID), while the rules are enforced; empty otherwise.
    pub fn did_webvh_members(&self) -> Vec<(u32, String)> {
        let Some(code_points) = self.did_webvh else {
            return Vec::new();
        };
        self.group
            .members()
            .filter_map(|member| {
                crate::didwebvh::scid_of(code_points, &member.credential)
                    .map(|scid| (member.index.u32(), scid))
            })
            .collect()
    }

    /// The current members' leaf signature keys, as (leaf index, key), for
    /// binding a leaf to the account that published KeyPackages with that
    /// key (docs/design/binary-live-stream.md §8.4 condition 2).
    pub fn member_signature_keys(&self) -> Vec<(u32, Vec<u8>)> {
        self.group
            .members()
            .map(|member| (member.index.u32(), member.signature_key.clone()))
            .collect()
    }

    /// The component ids the current GroupContext requires as Safe AAD
    /// components (mls-extensions-11 §5 `safe_aad` list), without GREASE
    /// ids and without app_components and safe_aad, whose support is
    /// implied (decision mimid-krmn.6). Empty when the GroupContext has no
    /// `safe_aad` list.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::InvalidComponentsList`] if the
    /// GroupContext's `safe_aad` or `app_components` list is not a canonical
    /// ComponentsList.
    pub fn required_safe_aad(&self) -> Result<Vec<ComponentId>, ObserverError> {
        Ok(required_lists(self.group.group_context().extensions())?.required_safe_aad())
    }

    /// The component ids the current GroupContext requires every member's
    /// LeafNode to list in its `app_components` (mls-extensions-11 §5),
    /// without GREASE ids and without app_components and safe_aad, whose
    /// support is implied. Empty when the GroupContext has no
    /// `app_components` list. A hub asks a target provider for KeyPackages
    /// that list them (decision mimid-1wgh.355).
    ///
    /// # Errors
    ///
    /// As [`Observer::required_safe_aad`].
    pub fn required_app_components(&self) -> Result<Vec<ComponentId>, ObserverError> {
        Ok(required_lists(self.group.group_context().extensions())?.required_app_components())
    }

    /// As [`Observer::required_safe_aad`], for the GroupContext of the epoch
    /// the pending Commit leads to, or `None` if no Commit is pending. Under
    /// mls-extensions-11 §5.1 an AppDataUpdate can change `safe_aad`, so a
    /// hub that requires a Safe AAD component checks it here before merging
    /// (decision mimid-1wgh.4.76.2).
    ///
    /// # Errors
    ///
    /// As [`Observer::required_safe_aad`].
    pub fn pending_required_safe_aad(&self) -> Result<Option<Vec<ComponentId>>, ObserverError> {
        match &self.pending_commit {
            Some((staged, _, _)) => Ok(Some(
                required_lists(staged.group_context().extensions())?.required_safe_aad(),
            )),
            None => Ok(None),
        }
    }

    /// As [`Observer::pending_required_safe_aad`], for a Commit whose only
    /// AppDataUpdate is one of `component_id` with `update` (`None` for a
    /// remove): the required Safe AAD components it sets if `component_id`
    /// is `safe_aad`, whose `update` is the whole new list and whose remove
    /// leaves none (mls-extensions-11 §4.7, §5.1), decoded and filtered as
    /// a Commit's are; `None` for any other component, which leaves the
    /// list as it is. A hub that requires a Safe AAD component judges a
    /// standalone AppDataUpdate proposal here (bead mimid-hehk.46).
    ///
    /// # Errors
    ///
    /// [`ObserverError::InvalidComponentsList`] if `update` is not a
    /// canonical `ComponentsList`.
    pub fn proposed_required_safe_aad(
        component_id: ComponentId,
        update: Option<&[u8]>,
    ) -> Result<Option<Vec<ComponentId>>, ObserverError> {
        if component_id != SAFE_AAD {
            return Ok(None);
        }
        let safe_aad = update
            .map(|update| decode_components_list(SAFE_AAD, update))
            .transpose()?
            .unwrap_or_default();
        let lists = RequiredLists {
            safe_aad,
            app_components: Vec::new(),
        };
        Ok(Some(lists.required_safe_aad()))
    }

    /// The data of a component in the GroupContext `app_data_dictionary`
    /// (mls-extensions-11 §4.6).
    pub fn component(&self, component_id: ComponentId) -> Option<&[u8]> {
        self.group
            .group_context()
            .extensions()
            .app_data_dictionary()
            .and_then(|extension| extension.dictionary().get(&component_id))
    }

    /// The entries of the current GroupContext's `external_senders`
    /// extension (RFC 9420 §12.1.8.1), in the order the extension lists
    /// them. Empty if the extension is absent (see the module's
    /// `# Limitations`).
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Encode`] if an entry cannot be encoded.
    pub fn external_senders(&self) -> Result<Vec<ExternalSender>, ObserverError> {
        self.group
            .group_context()
            .extensions()
            .external_senders()
            .map_or_else(
                || Ok(Vec::new()),
                |senders| senders.iter().map(to_wire).collect(),
            )
    }

    /// The current GroupContext's `required_wire_formats`
    /// (mls-extensions-11 §7.1.3): the non-default wire formats every
    /// member of this group must support.
    ///
    /// `None` when the extension is absent, which is a group using only
    /// RFC 9420's own wire formats. That is distinct from an extension
    /// present but empty, which says the same thing explicitly.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Decode`] if the extension is present but
    /// malformed, or lists more formats than
    /// [`mimi_mls::wire::MAX_WIRE_FORMATS`](crate::wire::MAX_WIRE_FORMATS).
    pub fn required_wire_formats(&self) -> Result<Option<WireFormats>, ObserverError> {
        let Some(bytes) = self
            .group
            .group_context()
            .extensions()
            .iter()
            .find_map(|extension| match extension {
                Extension::Unknown(id, data)
                    if *id == crate::wire::REQUIRED_WIRE_FORMATS_EXTENSION =>
                {
                    Some(&data.0)
                }
                _ => None,
            })
        else {
            return Ok(None);
        };
        WireFormats::decode(bytes)
            .map(Some)
            .map_err(|e| ObserverError::Decode(e.into()))
    }

    /// The TLS-encoded GroupContext (RFC 9420 §8.1) of the current epoch.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Encode`] if it cannot be encoded.
    pub fn group_context(&self) -> Result<Vec<u8>, ObserverError> {
        self.group
            .group_context()
            .tls_serialize_detached()
            .map_err(|e| ObserverError::Encode(e.into()))
    }

    /// The TLS-encoded ratchet tree (RFC 9420 §12.4.3.3) of the current
    /// epoch.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Encode`] if it cannot be encoded.
    pub fn ratchet_tree(&self) -> Result<Vec<u8>, ObserverError> {
        self.group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|e| ObserverError::Encode(e.into()))
    }

    /// Rebuilds the GroupInfo of the current epoch from a PartialGroupInfo
    /// (ratchet-tree-options-02 §4) and returns it as a TLS-encoded
    /// `MLSMessage` (RFC 9420 §6, §12.4.3).
    ///
    /// Call it after [`Observer::merge_pending_commit`] has merged the
    /// Commit that `partial` came with. The GroupInfo is built from this
    /// Observer's state in the new epoch (decision mimid-1wgh.4.20):
    ///
    /// - `group_context`: the current GroupContext;
    /// - `extensions`: `partial`'s `group_info_extensions`, followed by a
    ///   ratchet_tree extension carrying the current tree when
    ///   `ratchet_tree_presence` is `present` or `added`;
    /// - `confirmation_tag`: the merged Commit's;
    /// - `signer`: the merged Commit's committer;
    /// - `signature`: `partial`'s.
    ///
    /// The signature is verified with the committer's leaf signature key
    /// before anything is returned.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::PendingCommit`] while a Commit is pending,
    /// [`ObserverError::NoMergedCommit`] if this Observer has not merged a
    /// Commit, [`ObserverError::InvalidPartialGroupInfo`] if the signature
    /// does not verify (for example, because `partial` belongs to another
    /// epoch), and [`ObserverError::Encode`] if a structure cannot be
    /// encoded.
    pub fn group_info(&self, partial: &PartialGroupInfo) -> Result<Vec<u8>, ObserverError> {
        if self.pending_commit.is_some() {
            return Err(ObserverError::PendingCommit);
        }
        let committer = self.committer.ok_or(ObserverError::NoMergedCommit)?;
        // PartialGroupInfo decoding has already checked the list.
        let mut extensions =
            Extensions::<OpenMlsGroupInfo>::tls_deserialize_exact(partial.group_info_extensions())
                .map_err(|e| ObserverError::InvalidPartialGroupInfo(e.into()))?;
        // Only the current-epoch half of ratchet_tree_presence is used; the
        // previous-epoch half is not checked. ratchet-tree-options-02 §4;
        // decision mimid-1wgh.4.47.
        if matches!(
            partial.ratchet_tree_presence(),
            RatchetTreePresence::Present | RatchetTreePresence::Added
        ) {
            // The extension goes last. ratchet-tree-options-02 §4
            let mut list: Vec<Extension> = extensions.iter().cloned().collect();
            list.push(Extension::RatchetTree(RatchetTreeExtension::new(
                self.group.export_ratchet_tree(),
            )));
            extensions = Extensions::from_vec(list)
                .map_err(|e| ObserverError::InvalidPartialGroupInfo(e.into()))?;
        }

        let tbs = self.group_info_tbs(&extensions, committer)?;
        let leaf = self.group.leaf(committer).ok_or_else(|| {
            ObserverError::InvalidPartialGroupInfo("the committer's leaf is blank".into())
        })?;
        label::verify_with_label(
            leaf.signature_key().as_slice(),
            GROUP_INFO_LABEL,
            &tbs,
            partial.signature(),
        )
        .map_err(|e| ObserverError::InvalidPartialGroupInfo(e.into()))?;

        let mut message = GROUP_INFO_MESSAGE_HEADER.to_vec();
        message.extend(tbs);
        message.extend(encode(&VLBytes::new(partial.signature().to_vec()))?);
        Ok(message)
    }

    /// Verifies a full GroupInfo (RFC 9420 §12.4.3), as a Commit carries it
    /// in protocol-07's `GroupInfoOption` `full`, against the current epoch.
    ///
    /// Call it after [`Observer::merge_pending_commit`] has merged the
    /// Commit the GroupInfo came with. The GroupInfo's bytes, as received,
    /// must be exactly a GroupInfoTBS with this Observer's current
    /// GroupContext, the merged Commit's confirmation tag and its committer
    /// as `signer`, followed by a signature that verifies under the
    /// committer's leaf signature key. The extensions are the GroupInfo's
    /// own; a `ratchet_tree` extension among them is not compared with the
    /// tree.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::PendingCommit`] while a Commit is pending,
    /// [`ObserverError::NoMergedCommit`] if this Observer has not merged a
    /// Commit, [`ObserverError::Decode`] if the extensions cannot be read,
    /// [`ObserverError::InvalidGroupInfo`] if the GroupInfo does not match
    /// the current epoch or its signature does not verify, and
    /// [`ObserverError::Encode`] if a structure cannot be encoded.
    pub fn verify_group_info(&self, group_info: &GroupInfo) -> Result<(), ObserverError> {
        if self.pending_commit.is_some() {
            return Err(ObserverError::PendingCommit);
        }
        let committer = self.committer.ok_or(ObserverError::NoMergedCommit)?;
        let received = group_info.as_bytes();
        let decoded = VerifiableGroupInfo::tls_deserialize_exact(received)
            .map_err(|e| ObserverError::Decode(e.into()))?;
        let tbs = self.group_info_tbs(decoded.extensions(), committer)?;
        let signature = received.strip_prefix(tbs.as_slice()).ok_or_else(|| {
            ObserverError::InvalidGroupInfo(
                "the GroupInfo's GroupContext, confirmation tag or signer is not the current epoch's"
                    .into(),
            )
        })?;
        let signature = VLBytes::tls_deserialize_exact(signature)
            .map_err(|e| ObserverError::InvalidGroupInfo(e.into()))?;
        let leaf = self.group.leaf(committer).ok_or_else(|| {
            ObserverError::InvalidGroupInfo("the committer's leaf is blank".into())
        })?;
        label::verify_with_label(
            leaf.signature_key().as_slice(),
            GROUP_INFO_LABEL,
            &tbs,
            signature.as_slice(),
        )
        .map_err(|e| ObserverError::InvalidGroupInfo(e.into()))
    }

    /// RFC 9420 §12.4.3: the GroupInfoTBS of the current epoch with
    /// `extensions`, signed by `signer`.
    fn group_info_tbs(
        &self,
        extensions: &Extensions<OpenMlsGroupInfo>,
        signer: LeafNodeIndex,
    ) -> Result<Vec<u8>, ObserverError> {
        let mut tbs = encode(self.group.group_context())?;
        tbs.extend(encode(extensions)?);
        tbs.extend(encode(self.group.confirmation_tag())?);
        tbs.extend(encode(&signer)?);
        Ok(tbs)
    }
}

/// Converts an OpenMLS value to the [`crate::wire`] type with the same TLS
/// encoding.
fn to_wire<T: Deserialize>(value: &impl Serialize) -> Result<T, ObserverError> {
    T::tls_deserialize_exact(encode(value)?).map_err(|e| ObserverError::Encode(e.into()))
}

/// TLS-encodes `value`.
fn encode(value: &impl Serialize) -> Result<Vec<u8>, ObserverError> {
    value
        .tls_serialize_detached()
        .map_err(|e| ObserverError::Encode(e.into()))
}

impl std::fmt::Debug for Observer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observer")
            .field("group_id", &self.group_id())
            .field("epoch", &self.epoch())
            .field("pending_commit", &self.pending_commit.is_some())
            .finish_non_exhaustive()
    }
}
