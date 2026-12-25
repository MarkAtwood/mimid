//! Group membership for a client: create, join, commit, process and send.
//!
//! A [`Member`] is one client's view of one MLS group (RFC 9420). It wraps
//! an OpenMLS group, and every MLS message crosses its API as TLS-encoded
//! bytes.
//!
//! The [`Member`] does not own the [`Identity`] whose leaf it is. Every
//! method that needs keys or storage takes that [`Identity`] as an argument,
//! so one client can be a member of many groups. Passing an identity that
//! does not own the group's leaf fails with [`MemberError::WrongIdentity`].
//!
//! # Wire formats
//!
//! Commits and proposals go out as PublicMessage, so that the hub can
//! validate them. Application data always goes out as PrivateMessage.
//! Incoming messages may use either wire format. SemiPrivateMessage is not
//! supported (design for mimid-1wgh.4, decision DR-7).
//!
//! # Application data
//!
//! The group's `app_data_dictionary` GroupContext extension
//! (mls-extensions-11 §4.6) is set by [`Member::create`] and changed only
//! through AppDataUpdate proposals (§4.7). This module enforces the §4.7
//! validity rules. What a component's data means, and how an update changes
//! it, is up to the caller's `apply` function (see [`ComponentOp`]).
//!
//! # Safe AAD
//!
//! When the GroupContext carries the `safe_aad` component, the whole
//! `authenticated_data` of every message is a SafeAAD struct
//! (mls-extensions-11 §4.9, decision mimid-1wgh.4.17). This module never
//! sends raw authenticated data, and rejects incoming messages with bytes
//! after the SafeAAD struct.
//!
//! # Required components
//!
//! The GroupContext `safe_aad` and `app_components` lists name the
//! components every member must support, enforced "in the same way as the
//! required_capabilities extension" (mls-extensions-11 §5; decisions
//! mimid-1wgh.4.45, mimid-krmn.6, mimid-krmn.7, which -11 now confirms):
//!
//! - A Commit this module builds or receives is refused if any member of
//!   the epoch it leads to lacks one of the resulting GroupContext's
//!   required components in its own list: a leaf the Commit adds or
//!   updates, or a member it keeps unchanged (§5: "A Commit is invalid if
//!   the GroupContext of the resulting epoch requires a component that a
//!   member of the resulting epoch does not list").
//! - The LeafNodes of Add (KeyPackage) and Update proposals and of a
//!   Commit's UpdatePath must also meet the GroupContext before the Commit
//!   (§5: such a LeafNode "is therefore checked against the GroupContext
//!   before the Commit"; decision mimid-krmn.9). A standalone Add or Update proposal is
//!   checked when it arrives and refused unstored.
//! - [`Member::create`], [`Member::join_welcome`],
//!   [`Member::join_external`] and
//!   [`Observer::from_group_info`](crate::observer::Observer::from_group_info)
//!   refuse a group whose tree has a leaf, this identity's own included,
//!   that does not meet the lists (§5: a client "MUST NOT join a group whose
//!   GroupContext requires a component that the client does not
//!   support"), and store nothing.
//! - Every one of these refuses a GroupContext whose `app_data_dictionary`
//!   holds state for a component, other than `app_components` and
//!   `safe_aad`, that its `app_components` list does not name, with
//!   [`MemberError::ComponentNotListed`] (§5). A Commit may list a
//!   component and set its state at once.
//! - Every LeafNode checked above, in proposals, UpdatePaths and trees and
//!   this identity's own, is also refused with
//!   [`MemberError::LeafComponentNotListed`] if its `app_data_dictionary`
//!   holds an entry, other than app_components and safe_aad, that its own
//!   `app_components` list does not name (mls-extensions-11 §5).
//!   [`KeyPackage::verify`](crate::wire::KeyPackage::verify) applies the
//!   same check to a KeyPackage's LeafNode.
//!
//! The [`Observer`](crate::observer::Observer) applies the same checks.
//!
//! # Out of sync
//!
//! The hub orders Commits, and the first valid Commit of an epoch wins.
//! Suppose MLS has authenticated a Commit for this member's current epoch,
//! but the member then refuses it or cannot apply it. The hub and the other
//! members have then moved on without this member. [`Member::process`]
//! returns the error as usual, keeps all group state as it was, and marks
//! the member out of sync ([`Member::out_of_sync`]). From then on every call
//! that would change the group state fails with [`MemberError::OutOfSync`].
//! The way back is a fresh [`Member`], from [`Member::join_external`] (a
//! resync) or [`Member::join_welcome`].
//!
//! The mark is not written to the [`Store`](crate::Store). The caller (the
//! agent) persists the [`OutOfSync`] it reads from [`Member::out_of_sync`],
//! and hands it back through [`Member::restore_out_of_sync`] after
//! [`Member::load`] (decision mimid-1wgh.4.61).
//!
//! Which failures mark the member is decision mimid-1wgh.4.60. Input that
//! fails before MLS authenticates it never marks the member: it
//! may come from anyone, and could otherwise wedge the group. This covers
//! undecodable input, another group's messages, messages from another epoch
//! (stale replays, and messages from epochs this member has not reached),
//! and failed signatures, membership tags or decryption. Only Commits mark
//! the member; a refused proposal or application message does not.
//!
//! # Limitations
//!
//! - Messages from an earlier epoch cannot be decrypted once a Commit has
//!   been merged (OpenMLS keeps no past epoch secrets by default).
//! - While a proposal received through [`Member::process`] or sent with
//!   [`Member::propose_app_data_update`] is pending, OpenMLS refuses to
//!   [`send`](Member::send) until a Commit covers it. One no Commit will
//!   cover, such as this member's proposal the hub refused, must be
//!   removed with [`Member::discard_own_proposals`] first (bead
//!   mimid-hehk.167).
//! - [`Member::commit`] covers every stored proposal. If a stored
//!   AppDataUpdate proposal is invalid (mls-extensions-11 §4.7), or `apply`
//!   rejects it, every Commit this member tries in that epoch fails. It does
//!   not leave the proposal out, although RFC 9420 §12.4 lets a committer
//!   include only the proposals that form a valid list (decision
//!   mimid-1wgh.4.65).
//! - [`Member::discard_proposals_not_held`] can read only PublicMessage
//!   proposals of the current epoch, so a hub's list with any other entry
//!   discards nothing.
//! - A member holds one pending Commit: [`Member::commit`] refuses while
//!   one is pending, and the caller merges or clears it first (bead
//!   mimid-hehk.90).
//! - The only size limit on an AppDataUpdate `update` or on component data
//!   is tls_codec's: at most 2^30 - 1 bytes per vector. The caller bounds
//!   the size of each message it passes in. mls-extensions-11 §4.7 notes
//!   that large data may hurt performance; hashing it instead (MAY) is not
//!   offered (decision mimid-1wgh.4.67).
//! - OpenMLS's StagedWelcome exposes no other leaf than this identity's,
//!   so [`Member::join_welcome`] verifies the leaf signatures of the tree a
//!   second time to check its leaves before anything is stored (decision
//!   mimid-krmn.10). This crate's leaves list only
//!   `frank_aad` (0x0020) as a Safe AAD component (decision
//!   mimid-1wgh.4.52), so it cannot create or join, by Welcome or
//!   externally, a group whose `safe_aad` list requires any other.
//! - A member does not check the `lifetime` of leaves it receives: in the
//!   tree of a group it joins, and in the Add, Update and UpdatePath leaves
//!   of Proposals and Commits it processes (RFC 9420 §7.3, decision
//!   mimid-1wgh.4.56). Signatures, the tree hash and every other leaf check
//!   still apply. It checks the lifetime of the KeyPackages it adds itself,
//!   but not of one in an Add proposal another member sent, even when its
//!   own Commit includes that proposal by reference (decision
//!   mimid-1wgh.4.58).
//! - [`Member::join_external`] checks its own leaf before building the
//!   Commit, and merges the Commit at once, so it cannot be rolled back if
//!   the hub rejects it (decision mimid-1wgh.4.54). It sends no
//!   PreSharedKey proposals. A join by an identity already in the group
//!   becomes a resync, allowed but reported to the caller (RFC 9420
//!   §12.4.3.2, decision mimid-1wgh.4.55). Finding the removed leaf
//!   verifies the GroupInfo and tree a second time.
//! - An external Commit is held to RFC 9420 §12.2: at most
//!   one Remove, and it must remove an old leaf of the joiner; the
//!   UpdatePath leaf must be a valid successor of the removed leaf, as an
//!   Update's leaf must be (the same member identity, the same credential
//!   type, decisions mimid-1wgh.192 and mimid-1wgh.4.81.15). A resync
//!   that changes the credential type is refused.
//! - [`Member::forget_later_epochs`] overwrites the `init_secret` inside
//!   OpenMLS's stored `GroupEpochSecrets` by its JSON shape, since
//!   OpenMLS offers no call for it. A new OpenMLS that stores it another
//!   way makes the call fail, and nothing is written; it is not tried with
//!   a guess. It sends nothing: a leave stays the plain Remove proposals
//!   of protocol-07 §3.5, not the SelfRemove of mls-extensions-11 §6.3.
//! - mimid does not store the out-of-sync mark. The caller persists it, and
//!   can use [`crate::Store::connection`] to write it in the same transaction
//!   as OpenMLS's writes, then restores it with
//!   [`Member::restore_out_of_sync`] after [`Member::load`]; a member loaded
//!   without that is not marked (decision mimid-1wgh.4.61).
//! - A Commit whose membership tag (RFC 9420 §6.2) fails does not mark the
//!   member, because the tag is checked before the signature. The hub
//!   cannot check membership tags, so it may accept such a Commit. Nor does
//!   a Commit from an epoch this member has not reached, which it cannot
//!   authenticate (decision mimid-1wgh.4.60).

use std::collections::BTreeSet;

use openmls::ciphersuite::hash_ref::make_proposal_ref;
use openmls::component::{ComponentData, ComponentsList};
use openmls::framing::SafeAadItem;
use openmls::grease::random_grease_value;
use openmls::group::QueuedProposal;
use openmls::group::{
    AppDataDictionaryUpdater, LeafNodeLifetimePolicy, MIXED_PLAINTEXT_WIRE_FORMAT_POLICY, MlsGroup,
    MlsGroupJoinConfig, StagedCommit, StagedWelcome,
};
use openmls::messages::group_info::VerifiableGroupInfo;
use openmls::messages::proposals::{AppDataUpdateOperation, AppDataUpdateProposal, Proposal};
use openmls::prelude::{
    AppDataDictionary, AppDataDictionaryExtension, BasicCredential, ContentType,
    CreationFromExternalError, Credential, Extension, Extensions, ExternalCommitBuilderError,
    GroupContext, GroupId, KeyPackageIn, LeafNode, LeafNodeIndex, LeafNodeParameters,
    MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider, ProcessMessageError, ProcessedMessage,
    ProcessedMessageContent, ProposalStore, ProtocolMessage, ProtocolVersion, PublicGroup,
    RatchetTreeIn, Sender as OpenMlsSender, WelcomeError, WireFormat,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{crypto::OpenMlsCrypto, types::Ciphersuite};
use tls_codec::{Deserialize, Serialize, Size, VLBytes};

use crate::backend::openmls::Provider;
use crate::didwebvh::{self, DidWebvhError};
use crate::identity::{
    APP_COMPONENTS, CIPHERSUITE, COMPONENT_GREASE, CONTENT_MEDIA_TYPES, LAST_RESORT_KEY_PACKAGE,
    SAFE_AAD, leaf_capabilities, leaf_extensions,
};
use crate::wire::check_safe_aad;
use crate::x509::{ChainProblem, TrustStore, X509Credential, X509Error};
use crate::{ComponentId, ErrorSource, Identity};

/// One current member whose credential is `x509`, as
/// [`Member::x509_members`] found it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct X509Member {
    /// The leaf index.
    pub leaf: u32,
    /// The user URI its end entity presents
    /// ([`X509Credential::user_uri`]), unverified unless `problem` is
    /// `None`.
    pub user: Option<String>,
    /// The SHA-256 of its end-entity certificate's DER, which names the
    /// certificate in reports.
    pub end_entity_sha256: [u8; 32],
    /// Why its chain does not validate, or `None` if it does.
    pub problem: Option<ChainProblem>,
}

/// One current member as [`Member::leaves`] found it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Leaf {
    /// The leaf index.
    pub leaf: u32,
    /// The member identity, as [`Member::members`] gives it.
    pub identity: Vec<u8>,
    /// The leaf's SignaturePublicKey octets, as
    /// [`Member::member_signature_keys`] gives them.
    pub signature_key: Vec<u8>,
    /// The SCID of a `did_webvh` leaf, as [`Member::did_webvh_members`]
    /// gives it; `None` for another credential, or for an identity that
    /// does not use `did_webvh`.
    pub scid: Option<String>,
    /// The DID of a `did_webvh` leaf, as [`Member::did_webvh_member_dids`]
    /// gives it; `None` where `scid` is.
    pub did: Option<String>,
    /// The `did:key` entries of the leaf's head DID document's
    /// `alsoKnownAs`, in document order, as
    /// [`crate::didwebvh::did_keys`] reads them; empty for another
    /// credential, for an identity that does not use `did_webvh`, and
    /// for a log that publishes none. Display names only: the log is the
    /// authority (decision mimid-1wgh.97).
    pub did_keys: Vec<String>,
}

/// An external sender for the GroupContext `external_senders` extension
/// (RFC 9420 §12.1.8.1), with a BasicCredential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalSender {
    /// The sender's signature public key.
    pub signature_key: Vec<u8>,
    /// The BasicCredential `identity` (RFC 9420 §5.3).
    pub identity: Vec<u8>,
}

/// One operation on a component's data, carried in an AppDataUpdate proposal
/// (mls-extensions-11 §4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppDataUpdate {
    /// `op = update`: the opaque `update` is interpreted by the component.
    Update {
        /// The component whose data changes.
        component_id: ComponentId,
        /// The component-defined update.
        update: Vec<u8>,
    },
    /// `op = remove`: the component's data is removed.
    Remove {
        /// The component whose data is removed.
        component_id: ComponentId,
    },
}

impl AppDataUpdate {
    pub(crate) fn to_proposal(&self) -> AppDataUpdateProposal {
        match self {
            Self::Update {
                component_id,
                update,
            } => AppDataUpdateProposal::update(*component_id, update.clone()),
            Self::Remove { component_id } => AppDataUpdateProposal::remove(*component_id),
        }
    }

    /// The component whose data it changes.
    pub(crate) fn component_id(&self) -> ComponentId {
        match self {
            Self::Update { component_id, .. } | Self::Remove { component_id } => *component_id,
        }
    }
}

/// The operation the `apply` function of [`Member::commit`] and
/// [`Member::process`] is asked to judge, for one component.
///
/// `apply(component_id, current_data, op)` must return:
/// - for [`ComponentOp::Update`], `Ok(Some(new_data))`;
/// - for [`ComponentOp::Remove`], `Ok(None)`;
/// - `Err(_)` if the component is unknown or the update is invalid.
///
/// Any other answer makes the proposal list invalid
/// (mls-extensions-11 §4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentOp<'a> {
    /// The `update` fields of every update proposal for the component, in
    /// the order they appear in the Commit.
    Update(&'a [&'a [u8]]),
    /// A single remove proposal. The component has data at this point.
    Remove,
}

/// Who sent a message (RFC 9420 §6, `Sender`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Sender {
    /// A member, by leaf index.
    Member(u32),
    /// An external sender, by index into `external_senders`.
    External(u32),
    /// A new member proposing to join.
    NewMemberProposal,
    /// A new member joining by external Commit.
    NewMemberCommit,
}

/// A proposal stored for the next Commit ([`Member::pending_proposals`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingProposal {
    /// Who sent it.
    pub sender: Sender,
    /// The leaf it removes: a Remove's `removed` (RFC 9420 §12.1.3), or a
    /// SelfRemove's sender (mls-extensions-11 §6.3). `None` for any
    /// other proposal.
    pub removes: Option<u32>,
}

/// What a merged Commit changed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommitSummary {
    /// Who sent the Commit.
    pub committer: Sender,
    /// The committer's identity, as [`Member::members`] gives it: that of
    /// the committer's leaf before the Commit, or for an external Commit
    /// (RFC 9420 §12.4.3.2) that of the joiner's leaf in its path. `None`
    /// for any other sender, which RFC 9420 §6.1 does not let send a
    /// Commit.
    pub committer_identity: Option<Vec<u8>>,
    /// The epoch the group is in after the Commit.
    pub epoch: u64,
    /// BasicCredential identities of the members added.
    pub added: Vec<Vec<u8>>,
    /// Leaf indices, in the previous epoch, of the members removed.
    pub removed: Vec<u32>,
    /// Whether this member was removed. The group is then inactive.
    pub self_removed: bool,
    /// Components whose data an AppDataUpdate proposal changed, ascending.
    pub components: Vec<ComponentId>,
    /// The subset of `removed` whose leaves lack the AppDataUpdate proposal
    /// type, in a Commit that changes the `did_webvh` record: removed so
    /// the record could change (mls-extensions-11 §4.7; decision
    /// mimid-1wgh.4.81.37), not by anyone's choice. Empty unless the
    /// identity uses `did_webvh`. INVENTED, NOT FROM SPEC.
    pub removed_without_app_data_update: Vec<u32>,
}

/// The result of [`Member::process`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Incoming {
    /// Decrypted application data.
    Application {
        /// The sender's leaf index.
        sender: u32,
        /// The sender's member identity, as [`Member::members`] gives it:
        /// the BasicCredential identity, a `did_webvh` leaf's user URI, or
        /// an `x509` leaf's URI SAN, bound to the leaf's key but not
        /// validated against a trust store until [`Member::x509_members`]
        /// reports no problem for that leaf (decision mimid-1wgh.190).
        sender_identity: Vec<u8>,
        /// The application data.
        data: Vec<u8>,
        /// The SafeAAD items (mls-extensions-11 §4.9), in ascending
        /// component order. Empty when the group does not use Safe AAD.
        safe_aad: Vec<(ComponentId, Vec<u8>)>,
    },
    /// A proposal, now stored until a Commit covers it.
    Proposal {
        /// Who sent the proposal.
        sender: Sender,
    },
    /// A Commit, now merged.
    Commit(CommitSummary),
    /// A PrivateMessage this member sent itself. It cannot be decrypted and
    /// needs no action.
    OwnMessage,
}

/// The messages produced by [`Member::commit`], each a TLS-encoded
/// `MLSMessage` (RFC 9420 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommitBundle {
    /// The Commit, as a PublicMessage.
    pub commit: Vec<u8>,
    /// The Welcome for added members, if any were added.
    pub welcome: Option<Vec<u8>>,
    /// The signed GroupInfo for the new epoch (RFC 9420 §12.4.3), with
    /// signer this member's leaf. Its extensions are exactly
    /// `[external_pub]`: no ratchet_tree, which protocol-07 §5.3 sends
    /// separately. A PartialGroupInfo (ratchet-tree-options-02 §4) is this
    /// GroupInfo's extensions and signature.
    pub group_info: Vec<u8>,
    /// Leaf indices, before the Commit, of the members it removes because
    /// their leaves lack the AppDataUpdate proposal type and the Commit
    /// changes the `did_webvh` record (mls-extensions-11 §4.7; decision
    /// mimid-1wgh.4.81.37), whether [`Member::commit`] added the Remove or
    /// the caller asked for it. They can rejoin. Empty for a Commit that
    /// does not change the record. INVENTED, NOT FROM SPEC.
    pub removed_without_app_data_update: Vec<u32>,
}

/// The result of [`Member::join_welcome`].
#[derive(Debug)]
#[non_exhaustive]
pub struct WelcomeJoin {
    /// The new member.
    pub member: Member,
    /// The member identity of the member that sent the Welcome, the signer
    /// of its GroupInfo (RFC 9420 §12.4.3.1), as [`Member::welcome_sender`]
    /// gives it. For an `x509` signer it is not validated against a trust
    /// store until [`Member::x509_members`] reports no problem for it.
    pub inviter: Vec<u8>,
}

/// What a Welcome says of its group. From [`Member::welcome_group`],
/// before the ratchet tree is at hand: read from the GroupInfo the Welcome
/// carries, which is decrypted but not verified, since its signer's leaf is
/// in the tree. From [`Member::welcome_details`]: verified by the
/// GroupInfo's signature over a tree whose hash and leaf signatures were
/// checked; the rest of what [`Member::join_welcome`] checks of the tree
/// is not checked (see [`Member::welcome_sender`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WelcomeGroup {
    /// The GroupContext's `group_id`.
    pub group_id: Vec<u8>,
    /// The GroupContext's `epoch`: the epoch the Welcome joins.
    pub epoch: u64,
    /// The GroupContext's `app_data_dictionary` entries (mls-extensions-11
    /// §4.6), by component id.
    pub components: std::collections::BTreeMap<ComponentId, Vec<u8>>,
}

/// What one staging of a Welcome says ([`Member::welcome_details`]),
/// without joining. Its sender and GroupContext are checked as
/// [`Member::welcome_sender`] says; a join checks more.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WelcomeDetails {
    /// The member identity of the leaf that signed the Welcome's
    /// GroupInfo, as [`Member::welcome_sender`] gives it.
    pub sender: Vec<u8>,
    /// The Welcome's GroupContext: the group it joins.
    pub group: WelcomeGroup,
}

/// What a GroupInfo says of its group, from [`Member::inspect_group_info`]:
/// verified against its ratchet tree, without joining.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GroupInfoDetails {
    /// The GroupContext's `group_id`, `epoch` and `app_data_dictionary`
    /// entries.
    pub group: WelcomeGroup,
    /// How many leaves of the ratchet tree are not blank: the group's
    /// clients.
    pub leaves: usize,
    /// The GroupContext's `external_senders` entries (RFC 9420
    /// §12.1.8.1), each TLS-encoded, as [`Member::external_senders`]
    /// gives them.
    pub external_senders: Vec<Vec<u8>>,
}

/// The result of [`Member::join_external`].
#[derive(Debug)]
#[non_exhaustive]
pub struct ExternalJoin {
    /// The new member, already in the new epoch.
    pub member: Member,
    /// The external Commit and the new epoch's GroupInfo, for the hub. It
    /// has no Welcome.
    pub commit_bundle: CommitBundle,
    /// For a resync, the leaf index, in the previous epoch, of the old
    /// leaf the Commit removes; `None` for a plain join (decision
    /// mimid-1wgh.4.55).
    pub resync_removed: Option<u32>,
}

/// Why a [`Member`] is out of sync (see the module's `# Out of sync`).
///
/// The caller persists it and restores it with
/// [`Member::restore_out_of_sync`] (decision mimid-1wgh.4.61).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutOfSync {
    /// The epoch of the refused Commit. The member is still in it.
    pub epoch: u64,
    /// The error [`Member::process`] returned for the Commit, followed by
    /// its causes, as text.
    pub reason: String,
}

impl OutOfSync {
    /// Rebuilds a saved [`OutOfSync`] from its fields.
    pub fn new(epoch: u64, reason: String) -> Self {
        Self { epoch, reason }
    }
}

/// Errors returned by [`Member`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MemberError {
    /// The [`Identity`] passed in does not own this member's leaf.
    #[error("the identity does not own this group member's leaf")]
    WrongIdentity,
    /// Building the identity's LeafNode material failed.
    #[error("cannot build the LeafNode")]
    Identity(#[source] crate::Error),
    /// Two initial components share an id (mls-extensions-11 §4.6).
    #[error("component {0:#06x} is given more than once")]
    DuplicateComponent(ComponentId),
    /// The store holds no group with the requested group id.
    #[error("no stored group has this group id")]
    GroupNotFound,
    /// The store holds a group with the group ID of the GroupInfo given
    /// to an external join, which storing the join would write over (bead
    /// mimid-hehk.122).
    #[error("a stored group has this group id already")]
    GroupAlreadyExists,
    /// The stored group could not be read or decoded.
    #[error("cannot load the group from the MLS state database")]
    Load(#[source] ErrorSource),
    /// The group could not be created.
    #[error("cannot create the group")]
    Create(#[source] ErrorSource),
    /// The input is not a well-formed TLS encoding of the expected type.
    #[error("cannot decode the MLS input")]
    Decode(#[source] ErrorSource),
    /// The input decoded, but is not the kind of message this call takes.
    #[error("unexpected MLS message type")]
    UnexpectedMessage,
    /// A KeyPackage failed validation (RFC 9420 §10.1).
    #[error("invalid KeyPackage")]
    InvalidKeyPackage(#[source] ErrorSource),
    /// The Welcome, or the GroupInfo for an external join, could not be
    /// processed.
    #[error("cannot join the group")]
    Join(#[source] ErrorSource),
    /// Processing a Welcome failed in this identity's MLS state database
    /// (reading its KeyPackage, or storing the group), not in the
    /// Welcome: the same call may pass once the database reads and writes
    /// again (bead mimid-hehk.279).
    #[error("cannot read or write the MLS state database")]
    Storage(#[source] ErrorSource),
    /// No ratchet tree was given, and the GroupInfo has no `ratchet_tree`
    /// extension (RFC 9420 §12.4.3.3).
    #[error("no ratchet tree was given and the GroupInfo carries none")]
    MissingRatchetTree,
    /// The GroupInfo has no `external_pub` extension, so the group cannot
    /// be joined by external Commit (RFC 9420 §12.4.3.2).
    #[error("the GroupInfo has no external_pub extension")]
    MissingExternalPub,
    /// The GroupInfo or ratchet tree failed validation, for example its
    /// signature or tree hash (RFC 9420 §12.4.3.1), or the group does not
    /// use ciphersuite 1.
    #[error("invalid GroupInfo or ratchet tree")]
    InvalidGroupInfo(#[source] ErrorSource),
    /// The Commit could not be built.
    #[error("cannot build the Commit")]
    Commit(#[source] ErrorSource),
    /// The proposal could not be built or stored.
    #[error("cannot build the proposal")]
    Propose(#[source] ErrorSource),
    /// The message failed MLS validation or decryption. The group state is
    /// unchanged.
    #[error("the MLS message is invalid")]
    Process(#[source] ErrorSource),
    /// `authenticated_data` has bytes after the SafeAAD struct
    /// (mls-extensions-11 §4.9, decision mimid-1wgh.4.17). The group state
    /// is unchanged.
    #[error("bytes follow the SafeAAD struct")]
    TrailingAad,
    /// SafeAAD items were given, but the group does not use Safe AAD.
    #[error("the group does not use Safe AAD")]
    SafeAadNotEnabled,
    /// SafeAAD items are not in strictly ascending component order.
    #[error("invalid SafeAAD items")]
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
    /// The application message could not be created.
    #[error("cannot create the application message")]
    Send(#[source] ErrorSource),
    /// A Commit or proposal could not be stored or merged. After
    /// [`Member::join_external`], part of the new state may have been
    /// stored (decision mimid-1wgh.4.54).
    #[error("cannot update the group state")]
    Merge(#[source] ErrorSource),
    /// The member is out of sync, and the call would change group state
    /// that no longer matches the hub's (see the module's `# Out of sync`).
    /// Nothing was changed.
    #[error("the group is out of sync")]
    OutOfSync,
    /// A secret could not be exported.
    #[error("cannot export a secret")]
    Export(#[source] ErrorSource),
    /// This component's exported secret for the current epoch was
    /// already read. draft-ietf-mls-extensions-11 §4.4's exporter gives
    /// it once: the Exporter Tree leaf is punctured when it is read, and
    /// the puncture is in the store, so a restart does not bring it
    /// back. The caller that needs the secret for the life of the epoch
    /// keeps what it read; one that lost it must move the epoch to get
    /// another (bead mimid-1wgh.129).
    #[error("this component's secret for the current epoch was already exported")]
    SecretConsumed,
    /// A structure could not be TLS-encoded.
    #[error("cannot encode an MLS structure")]
    Encode(#[source] ErrorSource),
    /// A `did_webvh` credential, or the group rules of
    /// draft-atwood-mls-didwebvh-credential-01, refused the input. The group
    /// state is unchanged.
    #[error("refused by the did_webvh rules")]
    DidWebvh(#[source] DidWebvhError),
    /// An `x509` credential in a leaf does not decode, its end entity's key
    /// is not the leaf's `signature_key` (RFC 9420 §5.3), or it is not a
    /// valid successor (§5.3.1; decision mimid-1wgh.192). The group state
    /// is unchanged. A chain that does not validate is not this error
    /// (decision mimid-1wgh.190).
    #[error("an x509 credential is invalid")]
    X509(#[source] X509Error),
    /// An external Commit's proposal list is not the one RFC 9420 §12.2
    /// allows: at most one Remove, of the joiner's own old leaf. The group
    /// state is unchanged.
    #[error("invalid external Commit: {0}")]
    InvalidExternalCommit(&'static str),
}

/// One client's membership in one MLS group.
pub struct Member {
    group: MlsGroup,
    /// The signature public key of the [`Identity`] that owns this member.
    /// Kept here because the leaf is gone from the tree after a removal.
    owner_signature_key: Vec<u8>,
    /// Set when this member refuses a Commit for its current epoch that MLS
    /// authenticated.
    out_of_sync: Option<OutOfSync>,
    /// The owner identity's `did_webvh` code points when the member was
    /// built, for reporting `did_webvh` leaves by their user URI.
    code_points: Option<mls_didwebvh::CodePoints>,
    /// The `did_webvh` credentials of the tree, counted toward the shared
    /// log cache's capacity while the owner uses `did_webvh` (bead
    /// mimid-hehk.289).
    held: didwebvh::Holding,
}

impl Member {
    /// Wraps `group`, whose own leaf belongs to `identity`. The group stops
    /// checking the `lifetime` of leaves it receives in Proposals and
    /// Commits (RFC 9420 §7.3; decision mimid-1wgh.4.56). OpenMLS does not
    /// store this policy, so every constructor, including
    /// [`Member::load`], comes through here.
    fn from_group(mut group: MlsGroup, identity: &Identity) -> Self {
        group.set_leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip);
        let mut member = Self {
            group,
            owner_signature_key: identity.signature_public_key().to_vec(),
            out_of_sync: None,
            code_points: identity.did_webvh_code_points(),
            held: didwebvh::Holding::new(didwebvh::shared()),
        };
        member.hold_leaves();
        member
    }

    /// Counts the tree's `did_webvh` credentials toward the shared log
    /// cache's capacity, when the owner uses `did_webvh`.
    fn hold_leaves(&mut self) {
        if let Some(code_points) = self.code_points {
            self.held
                .set(code_points, self.group.members().map(|m| m.credential));
        }
    }

    /// Creates a group with `group_id`, with this identity as its only
    /// member, in epoch 0.
    ///
    /// The GroupContext carries `external_senders` (RFC 9420 §12.1.8.1) if
    /// any are given, and an `app_data_dictionary` holding `components`
    /// (mls-extensions-11 §4.6) if any are given. Including the `safe_aad`
    /// component (0x0002) turns on Safe AAD framing for the group (§4.9).
    /// The data of `safe_aad` and `app_components` (0x0001) must be a
    /// canonical `ComponentsList` (§5): the components every member must
    /// support. This identity's own leaf must support them too (decision
    /// mimid-1wgh.4.57).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::DuplicateComponent`] if a component id repeats,
    /// [`MemberError::InvalidComponentsList`] if the `safe_aad` or
    /// `app_components` data is not a canonical `ComponentsList`,
    /// [`MemberError::MissingSafeAadComponent`] or
    /// [`MemberError::MissingAppComponent`] if this identity's leaf does not
    /// list a non-GREASE component one of them requires,
    /// [`MemberError::ComponentNotListed`] if a component with state is not
    /// in the `app_components` list,
    /// [`MemberError::Identity`] if the LeafNode material cannot be built,
    /// and [`MemberError::Create`] if OpenMLS rejects the group.
    pub fn create(
        identity: &Identity,
        group_id: &[u8],
        external_senders: &[ExternalSender],
        components: &[(ComponentId, Vec<u8>)],
    ) -> Result<Self, MemberError> {
        Self::create_requiring(identity, group_id, external_senders, components, &[])
    }

    /// As [`Member::create`], with `leaf_components` listed in this group's
    /// own leaf beside the identity's (mls-extensions-11 §5): a component
    /// that this group's `app_components` requires and that the identity's
    /// KeyPackages leave out, so that peers in other groups do not learn of
    /// it (docs/design/self-room.md §3.4). Later Commits and Update
    /// proposals keep the leaf's list (OpenMLS reuses the leaf's
    /// extensions unless given new ones).
    ///
    /// # Errors
    ///
    /// As [`Member::create`], and [`MemberError::Identity`] if an id in
    /// `leaf_components` is one [`Identity::generate_with_components`]
    /// refuses.
    pub fn create_with_leaf_components(
        identity: &Identity,
        group_id: &[u8],
        external_senders: &[ExternalSender],
        components: &[(ComponentId, Vec<u8>)],
        leaf_components: &[ComponentId],
    ) -> Result<Self, MemberError> {
        Self::create_inner(
            identity,
            group_id,
            external_senders,
            components,
            &[],
            leaf_components,
        )
    }

    /// As [`Member::create`], with `required_wire_formats` in the
    /// GroupContext (mls-extensions-11 §7.1.3): the non-default wire
    /// formats every member of the group must support.
    ///
    /// An empty slice leaves the extension out, which is a group using
    /// only RFC 9420's own formats.
    ///
    /// # Errors
    ///
    /// As [`Member::create`], and [`MemberError::Create`] if the list
    /// cannot be encoded.
    pub fn create_requiring(
        identity: &Identity,
        group_id: &[u8],
        external_senders: &[ExternalSender],
        components: &[(ComponentId, Vec<u8>)],
        required_wire_formats: &[u16],
    ) -> Result<Self, MemberError> {
        Self::create_inner(
            identity,
            group_id,
            external_senders,
            components,
            required_wire_formats,
            &[],
        )
    }

    /// [`Member::create_requiring`], with `leaf_components` as for
    /// [`Member::create_with_leaf_components`].
    fn create_inner(
        identity: &Identity,
        group_id: &[u8],
        external_senders: &[ExternalSender],
        components: &[(ComponentId, Vec<u8>)],
        required_wire_formats: &[u16],
        leaf_components: &[ComponentId],
    ) -> Result<Self, MemberError> {
        let provider = &identity.provider();
        let rand = provider.rand();

        // required_capabilities is left to the protocol layer (decision
        // mimid-1wgh.4.33).
        let mut extensions = Vec::with_capacity(2);
        if !external_senders.is_empty() {
            let senders = external_senders
                .iter()
                .map(|sender| {
                    openmls::prelude::ExternalSender::new(
                        sender.signature_key.clone().into(),
                        BasicCredential::new(sender.identity.clone()).into(),
                    )
                })
                .collect();
            extensions.push(Extension::ExternalSenders(senders));
        }
        if !components.is_empty() {
            let mut dictionary = AppDataDictionary::new();
            for (component_id, data) in components {
                if dictionary.contains(component_id) {
                    return Err(MemberError::DuplicateComponent(*component_id));
                }
                dictionary.insert(*component_id, data.clone());
            }
            extensions.push(Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(dictionary),
            ));
        }
        if !required_wire_formats.is_empty() {
            let formats = crate::wire::WireFormats::from_slice(required_wire_formats)
                .and_then(|formats| formats.tls_serialize_detached())
                .map_err(|e| MemberError::Create(e.into()))?;
            extensions.push(Extension::Unknown(
                crate::wire::REQUIRED_WIRE_FORMATS_EXTENSION,
                openmls::extensions::UnknownExtension(formats),
            ));
        }
        let mut extensions =
            Extensions::from_vec(extensions).map_err(|e| MemberError::Create(e.into()))?;
        // draft-atwood-mls-didwebvh-credential-01 §The Heads Component: a
        // group whose tree holds a did_webvh credential carries the record,
        // an app_data_dictionary entry that app_components lists.
        if let (Some(code_points), Some(log)) =
            (identity.did_webvh_code_points(), identity.did_webvh_log())
        {
            let mut heads = mls_didwebvh::DidWebvhHeads::new();
            heads.insert(mls_didwebvh::DidWebvhHead::from_log(log));
            let mut dictionary = extensions
                .app_data_dictionary()
                .map(|extension| extension.dictionary().clone())
                .unwrap_or_default();
            for update in didwebvh::record_updates(code_points, &extensions, &heads)
                .map_err(MemberError::DidWebvh)?
            {
                if let AppDataUpdate::Update {
                    component_id,
                    update,
                } = update
                {
                    dictionary.insert(component_id, update);
                }
            }
            extensions
                .add_or_replace(Extension::AppDataDictionary(
                    AppDataDictionaryExtension::new(dictionary),
                ))
                .map_err(|e| MemberError::Create(e.into()))?;
        }
        // mls-extensions-11 §5: the lists are decoded strictly (decision
        // mimid-1wgh.4.45), and our own leaf must meet them before anything
        // is stored (decision mimid-1wgh.4.57).
        let leaf_components = identity
            .group_leaf_components(leaf_components)
            .map_err(MemberError::Identity)?;
        let leaf_extensions =
            leaf_extensions(rand, &leaf_components).map_err(MemberError::Identity)?;
        check_leaf(&leaf_extensions, &required_lists(&extensions)?)?;

        let group = MlsGroup::builder()
            .with_group_id(GroupId::from_slice(group_id))
            .ciphersuite(CIPHERSUITE)
            .with_wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .with_capabilities(leaf_capabilities(
                rand,
                random_grease_value(rand),
                identity.did_webvh_code_points(),
                identity.x509_trust().is_some(),
            ))
            .with_leaf_node_extensions(leaf_extensions)
            .map_err(|e| MemberError::Create(e.into()))?
            .with_group_context_extensions(extensions)
            .build(
                provider,
                identity.signer(),
                identity.credential_with_key().clone(),
            )
            .map_err(|e| MemberError::Create(e.into()))?;
        Ok(Self::from_group(group, identity))
    }

    /// Reloads this identity's membership in the group `group_id` from the
    /// identity's [`Store`](crate::Store), for example after a restart.
    /// OpenMLS writes the group state to the store on every change, so the
    /// member is as it was after the last call that changed it.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::GroupNotFound`] if the store holds no group
    /// `group_id`, [`MemberError::Load`] if the stored group cannot be read
    /// or decoded, and [`MemberError::WrongIdentity`] if the group is active
    /// and its own leaf has another signature key. A removed member's own
    /// leaf is not checked: the Commit that removed it may have given its
    /// leaf index to a member it added (RFC 9420 §12.4.2), so its owner
    /// cannot be checked from the tree, and it must stay loadable so that
    /// the caller can delete the group (bead mimid-hehk.93).
    ///
    /// The loaded member is not out of sync, because that mark is not
    /// stored. A caller that saved one restores it with
    /// [`Member::restore_out_of_sync`] (decision mimid-1wgh.4.61).
    pub fn load(identity: &Identity, group_id: &[u8]) -> Result<Self, MemberError> {
        let group = MlsGroup::load(
            identity.provider().storage(),
            &GroupId::from_slice(group_id),
        )
        .map_err(|e| MemberError::Load(e.into()))?
        .ok_or(MemberError::GroupNotFound)?;
        if group.is_active()
            && group.own_leaf().is_some_and(|leaf| {
                leaf.signature_key().as_slice() != identity.signature_public_key()
            })
        {
            return Err(MemberError::WrongIdentity);
        }
        Ok(Self::from_group(group, identity))
    }

    /// Joins a group from a TLS-encoded `MLSMessage` carrying a Welcome
    /// (RFC 9420 §12.4.3.1), using a KeyPackage this identity published.
    ///
    /// `ratchet_tree` is a TLS-encoded ratchet tree (RFC 9420 §12.4.3.3),
    /// needed when the Welcome's GroupInfo has no `ratchet_tree` extension.
    ///
    /// This identity's own leaf must list every component the GroupContext
    /// requires, or the join is refused before anything about the group is
    /// stored (mls-extensions-11 §5; decision
    /// mimid-krmn.6). So must every other leaf in the tree, or the join is
    /// refused, again before anything is stored (decisions mimid-krmn.7,
    /// mimid-krmn.10). A one-time KeyPackage is consumed only by an
    /// accepted join, so a refused Welcome leaves it usable (bead
    /// mimid-1wgh.4.73). A last-resort KeyPackage, marked with the
    /// mls-extensions-11 §6.4 component, is not consumed: OpenMLS's
    /// `into_group` recognizes only its own pre-standard type-10 marker,
    /// so the stored bundle is put back after a successful join (decision
    /// mimid-1wgh.12.16; bug mimid-hehk.313).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Decode`] for malformed input,
    /// [`MemberError::UnexpectedMessage`] if the message is not a Welcome,
    /// [`MemberError::Join`] if the Welcome cannot be processed,
    /// [`MemberError::Storage`] if the MLS state database fails meanwhile,
    /// [`MemberError::MissingSafeAadComponent`] or
    /// [`MemberError::MissingAppComponent`] if a leaf in the tree, this
    /// identity's included, does not list a component the GroupContext
    /// requires, [`MemberError::ComponentNotListed`] if the GroupContext
    /// holds state for a component its `app_components` list does not name,
    /// [`MemberError::InvalidComponentsList`] if the GroupContext's
    /// `safe_aad` or `app_components` data is malformed (decisions
    /// mimid-1wgh.4.57, mimid-1wgh.4.59), [`MemberError::X509`] if a
    /// leaf's `x509` credential does not decode or its end entity is not
    /// the leaf's key (RFC 9420 §5.3), and [`MemberError::DidWebvh`] if the
    /// `did_webvh` rules refuse the signer or the group.
    pub fn join_welcome(
        identity: &Identity,
        welcome: &[u8],
        ratchet_tree: Option<&[u8]>,
    ) -> Result<WelcomeJoin, MemberError> {
        let (staged, tree, key_package) = stage_welcome(identity, welcome, ratchet_tree)?;
        let provider = &identity.provider();
        let inviter = welcome_signer(identity, &staged)?;
        // Decoded before into_group stores the group; fails closed
        // (decisions mimid-1wgh.4.57, mimid-1wgh.4.59).
        let required = required_lists(staged.group_context().extensions())?;
        // mls-extensions-11 §5: never join a
        // group whose tree has a leaf, this identity's included, that misses
        // a required component (decisions mimid-krmn.6, mimid-krmn.7).
        // Checked before into_group, so a refused group is never stored
        // (decision mimid-krmn.10).
        //
        // ponytail: StagedWelcome exposes no leaf but this identity's, so
        // the tree build has just verified against the signed GroupInfo is
        // verified again here to reach its leaves. Ceiling: every Welcome
        // join checks the leaf signatures twice. Upgrade: an OpenMLS
        // StagedWelcome tree accessor (an openmls fork change, which needs
        // Mark's approval).
        let tree = tree
            .ok_or_else(|| MemberError::Join("OpenMLS staged no ratchet tree".into()))?
            .into_verified(
                staged.group_context().ciphersuite(),
                provider.crypto(),
                staged.group_context().group_id(),
            )
            .map_err(|e| MemberError::Join(e.into()))?;
        for leaf in tree.leaves() {
            check_credential(leaf)?;
            check_leaf(leaf.extensions(), &required)?;
        }
        // draft-atwood-mls-didwebvh-credential-01 §Group Consistency Rules:
        // a joiner by Welcome checks the tree and GroupContext it receives.
        if let Some(code_points) = identity.did_webvh_code_points() {
            didwebvh::check_join(
                code_points,
                didwebvh::shared(),
                staged.group_context().extensions(),
                tree.leaves(),
            )
            .map_err(MemberError::DidWebvh)?;
        }
        // OpenMLS keeps a KeyPackage through into_group only when it
        // carries OpenMLS's pre-standard type-10 last-resort marker.
        // mimid marks a last-resort KeyPackage with the mls-extensions-11
        // §6.4 component instead, so its bundle is saved here and put back
        // after a successful join (decision mimid-1wgh.12.16; bug
        // mimid-hehk.313).
        let last_resort = last_resort_bundle(provider, key_package.as_ref())?;
        let group = staged.into_group(provider).map_err(welcome_error)?;
        if let Some((reference, bundle)) = last_resort {
            use openmls_traits::storage::StorageProvider as _;

            // Same connection as into_group: a caller's transaction covers
            // the delete OpenMLS just did and this write together.
            provider
                .storage()
                .write_key_package(&reference, &bundle)
                .map_err(|e| MemberError::Storage(e.into()))?;
        }
        // The Welcome was decrypted with this identity's KeyPackage, so the
        // new leaf belongs to it.
        let member = Self::from_group(group, identity);
        Ok(WelcomeJoin { member, inviter })
    }

    /// The member identity of the member that sent a Welcome (the signer
    /// of its GroupInfo, RFC 9420 §12.4.3.1), found by staging the Welcome
    /// as [`Member::join_welcome`] does, without joining: nothing is stored
    /// and the KeyPackage stays usable. Lets a client decide whether to
    /// join from who invited it.
    ///
    /// The identity is the BasicCredential identity (a claim, as any
    /// BasicCredential is), a `did_webvh` signer's user URI from its log,
    /// verified and bound to the leaf here, or an `x509` signer's URI SAN,
    /// whose end entity must be bound to the leaf's signature key (RFC
    /// 9420 §5.3), checked here as the join checks it (bead
    /// mimid-hehk.15). The `x509` chain is not validated: that is reported
    /// by [`Member::x509_members`] once joined (decision mimid-1wgh.190).
    /// The GroupInfo signature and the tree's hash and leaf signatures are
    /// verified by the staging. The join's other checks are not run here:
    /// the other leaves' credentials, the components the GroupContext
    /// requires, and the `did_webvh` group rules, so a Welcome this names
    /// a sender for can still be refused by [`Member::join_welcome`].
    ///
    /// # Errors
    ///
    /// As [`Member::join_welcome`] for a Welcome that cannot be staged:
    /// [`MemberError::Decode`], [`MemberError::UnexpectedMessage`],
    /// [`MemberError::Join`] and [`MemberError::Storage`];
    /// [`MemberError::X509`] if the signer's `x509`
    /// credential does not decode or its end entity is not the leaf's key;
    /// [`MemberError::DidWebvh`] if the signer's `did_webvh` log does not
    /// verify or bind.
    pub fn welcome_sender(
        identity: &Identity,
        welcome: &[u8],
        ratchet_tree: Option<&[u8]>,
    ) -> Result<Vec<u8>, MemberError> {
        let (staged, _, _) = stage_welcome(identity, welcome, ratchet_tree)?;
        welcome_signer(identity, &staged)
    }

    /// The group ID of the group a Welcome is for, found by staging it as
    /// [`Member::welcome_sender`] does, without joining. Lets a client
    /// tell which group a pending invite is for.
    ///
    /// # Errors
    ///
    /// As [`Member::welcome_sender`].
    pub fn welcome_group_id(
        identity: &Identity,
        welcome: &[u8],
        ratchet_tree: Option<&[u8]>,
    ) -> Result<Vec<u8>, MemberError> {
        let (staged, _, _) = stage_welcome(identity, welcome, ratchet_tree)?;
        Ok(staged.group_context().group_id().as_slice().to_vec())
    }

    /// The sender of a Welcome, as [`Member::welcome_sender`] gives it,
    /// and what the Welcome's verified GroupContext says of its group (the
    /// room metadata among its components), from one staging of the
    /// Welcome without joining: nothing is stored and the KeyPackage stays
    /// usable for a later [`Member::join_welcome`], since OpenMLS consumes
    /// it only when a staged Welcome becomes a group. Lets a client show a
    /// pending invite under the room's name.
    ///
    /// # Errors
    ///
    /// As [`Member::welcome_sender`].
    pub fn welcome_details(
        identity: &Identity,
        welcome: &[u8],
        ratchet_tree: Option<&[u8]>,
    ) -> Result<WelcomeDetails, MemberError> {
        let (staged, _, _) = stage_welcome(identity, welcome, ratchet_tree)?;
        Ok(WelcomeDetails {
            sender: welcome_signer(identity, &staged)?,
            group: group_of_context(staged.group_context()),
        })
    }
}

impl Member {
    /// What the Welcome `welcome` (a TLS-encoded `MLSMessage`) says of its
    /// group, without the ratchet tree and without joining: nothing is
    /// stored and the KeyPackage stays usable. For a Welcome whose
    /// RatchetTreeOption is not `full`, so that the joiner can ask the
    /// room's hub for the tree of that group and epoch (decision
    /// mimid-1wgh.81). The values are not verified: a wrong tree fetched on
    /// their strength fails [`Member::join_welcome`].
    ///
    /// # Errors
    ///
    /// [`MemberError::Decode`] for malformed input,
    /// [`MemberError::UnexpectedMessage`] if the message is not a Welcome,
    /// [`MemberError::Join`] if this identity cannot decrypt it, and
    /// [`MemberError::Storage`] if its KeyPackage cannot be read.
    pub fn welcome_group(identity: &Identity, welcome: &[u8]) -> Result<WelcomeGroup, MemberError> {
        let message = MlsMessageIn::tls_deserialize_exact(welcome)
            .map_err(|e| MemberError::Decode(e.into()))?;
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            return Err(MemberError::UnexpectedMessage);
        };
        let config = MlsGroupJoinConfig::builder()
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let provider = &identity.provider();
        let builder =
            StagedWelcome::build_from_welcome(provider, &config, welcome).map_err(welcome_error)?;
        let group_info = builder.processed_welcome().unverified_group_info();
        Ok(group_of_context(group_info.group_context()))
    }
}

/// What `context` says of its group: its ID, epoch and components.
fn group_of_context(context: &GroupContext) -> WelcomeGroup {
    WelcomeGroup {
        group_id: context.group_id().as_slice().to_vec(),
        epoch: context.epoch().as_u64(),
        components: context
            .extensions()
            .app_data_dictionary()
            .map(|extension| {
                extension
                    .dictionary()
                    .entries()
                    .map(|entry| (entry.id(), entry.data().to_vec()))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// The member identity ([`member_identity`]) of the leaf that signed a
/// staged Welcome's GroupInfo. The leaf's credential is checked here as
/// [`Member::join_welcome`] checks every leaf, since nothing else has
/// checked it yet on the preview paths: an `x509` end entity must be bound
/// to the leaf's key ([`check_credential`]; bead mimid-hehk.15), and a
/// `did_webvh` log is verified and bound to the leaf.
fn welcome_signer(identity: &Identity, staged: &StagedWelcome) -> Result<Vec<u8>, MemberError> {
    let leaf = staged
        .welcome_sender()
        .map_err(|e| MemberError::Join(e.into()))?;
    check_credential(leaf)?;
    if let Some(code_points) = identity.did_webvh_code_points()
        && let Some(log) = didwebvh::shared()
            .verify_leaf(code_points, leaf)
            .map_err(MemberError::DidWebvh)?
    {
        return Ok(didwebvh::mimi_user_uri(&log)
            .map(|uri| uri.as_bytes().to_vec())
            .unwrap_or_default());
    }
    Ok(presented_identity(leaf.credential()))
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
            .and_then(|extension| extension.dictionary().get(&LAST_RESORT_KEY_PACKAGE))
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

/// Stages a TLS-encoded Welcome `MLSMessage` for `identity` (RFC 9420
/// §12.4.3.1) and returns it with the ratchet tree the build used: the
/// GroupInfo's `ratchet_tree` extension, else `ratchet_tree`. Stores
/// nothing; OpenMLS consumes the KeyPackage only in `into_group`.
fn stage_welcome(
    identity: &Identity,
    welcome: &[u8],
    ratchet_tree: Option<&[u8]>,
) -> Result<
    (
        StagedWelcome,
        Option<RatchetTreeIn>,
        Option<openmls::prelude::KeyPackage>,
    ),
    MemberError,
> {
    let message =
        MlsMessageIn::tls_deserialize_exact(welcome).map_err(|e| MemberError::Decode(e.into()))?;
    let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
        return Err(MemberError::UnexpectedMessage);
    };
    let ratchet_tree = ratchet_tree
        .map(RatchetTreeIn::tls_deserialize_exact)
        .transpose()
        .map_err(|e| MemberError::Decode(e.into()))?;
    let config = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let provider = &identity.provider();
    let mut builder = StagedWelcome::build_from_welcome(provider, &config, welcome)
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

/// An OpenMLS Welcome error as a [`MemberError`]: [`MemberError::Storage`]
/// when the storage provider failed, [`MemberError::Join`] for the rest,
/// which are failures of the Welcome itself (or OpenMLS's own
/// `LibraryError`).
fn welcome_error<E: std::error::Error + Send + Sync + 'static>(
    error: WelcomeError<E>,
) -> MemberError {
    match error {
        WelcomeError::StorageError(_)
        | WelcomeError::PublicGroupError(CreationFromExternalError::WriteToStorageError(_)) => {
            MemberError::Storage(error.into())
        }
        error => MemberError::Join(error.into()),
    }
}

impl Member {
    /// The components the GroupContext of `group_info`, a TLS-encoded
    /// `MLSMessage` carrying a GroupInfo as [`Member::join_external`]
    /// takes it, lists in `app_components`: those every leaf of the group
    /// must list (mls-extensions-11 §5). An absent list is empty.
    ///
    /// The GroupInfo's signature is not verified here; the join verifies
    /// it. A caller reads this only to choose the `leaf_components` it
    /// passes to [`Member::join_external_with_leaf_components`], which
    /// refuses a leaf that misses a required component anyway.
    ///
    /// # Errors
    ///
    /// [`MemberError::Decode`] for malformed input,
    /// [`MemberError::UnexpectedMessage`] if the message is not a
    /// GroupInfo, and [`MemberError::InvalidComponentsList`] or
    /// [`MemberError::ComponentNotListed`] if the GroupContext's lists are
    /// malformed, as the join would refuse them.
    pub fn group_info_app_components(group_info: &[u8]) -> Result<Vec<ComponentId>, MemberError> {
        let message = MlsMessageIn::tls_deserialize_exact(group_info)
            .map_err(|e| MemberError::Decode(e.into()))?;
        let MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
            return Err(MemberError::UnexpectedMessage);
        };
        Ok(required_lists(group_info.group_context().extensions())?.app_components)
    }

    /// What the GroupInfo `group_info` (a TLS-encoded `MLSMessage`, as
    /// [`Member::join_external`] takes it) says of its group, verified
    /// without joining: the ratchet tree (the GroupInfo's `ratchet_tree`
    /// extension, else `ratchet_tree`) is checked leaf by leaf, the
    /// GroupInfo's signature is verified against the key of its signer's
    /// leaf in that tree (RFC 9420 §12.4.3.1), and the tree's hash must be
    /// the GroupContext's `tree_hash`. The GroupContext's values are read
    /// only after both checks, so they are what a member signed.
    ///
    /// Nothing is stored: the group is built in a throwaway in-memory
    /// store, never the identity's, and no identity is needed. For a look
    /// at a room one is not in (docs/design/room-catalogue.md §5). Leaf
    /// lifetimes are not checked, as for a join (RFC 9420 §7.3; decision
    /// mimid-1wgh.4.56).
    ///
    /// # Errors
    ///
    /// [`MemberError::Decode`] for malformed input,
    /// [`MemberError::UnexpectedMessage`] if the message is not a
    /// GroupInfo, [`MemberError::MissingRatchetTree`] if no tree is
    /// available, and [`MemberError::InvalidGroupInfo`] if the group does
    /// not use ciphersuite 1, a leaf or the tree is invalid, the signature
    /// does not verify, or the tree hash is not the GroupContext's.
    pub fn inspect_group_info(
        group_info: &[u8],
        ratchet_tree: Option<&[u8]>,
    ) -> Result<GroupInfoDetails, MemberError> {
        let message = MlsMessageIn::tls_deserialize_exact(group_info)
            .map_err(|e| MemberError::Decode(e.into()))?;
        let MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
            return Err(MemberError::UnexpectedMessage);
        };
        let given = ratchet_tree
            .map(RatchetTreeIn::tls_deserialize_exact)
            .transpose()
            .map_err(|e| MemberError::Decode(e.into()))?;
        // Decision mimid-1wgh.23.
        if group_info.ciphersuite() != CIPHERSUITE {
            return Err(MemberError::InvalidGroupInfo(
                "the group does not use ciphersuite 1".into(),
            ));
        }
        // The tree a join uses: the GroupInfo's own, else the one given.
        let tree = group_info
            .extensions()
            .ratchet_tree()
            .map(|extension| extension.ratchet_tree().clone())
            .or(given)
            .ok_or(MemberError::MissingRatchetTree)?;
        let scratch = OpenMlsRustCrypto::default();
        // valn1402 (the signature against the signer's leaf) and valn1405
        // (the tree hash) are OpenMLS's, in from_external.
        let (group, _) = PublicGroup::from_external_with_lifetime_policy(
            scratch.crypto(),
            scratch.storage(),
            tree,
            group_info,
            ProposalStore::new(),
            LeafNodeLifetimePolicy::Skip,
        )
        .map_err(|e| MemberError::InvalidGroupInfo(e.into()))?;
        let context = group.group_context();
        let external_senders = context.extensions().external_senders().map_or_else(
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
        )?;
        Ok(GroupInfoDetails {
            group: group_of_context(context),
            leaves: group.members().count(),
            external_senders,
        })
    }

    /// Joins a group by external Commit (RFC 9420 §12.4.3.2), from a
    /// TLS-encoded `MLSMessage` carrying the group's current GroupInfo.
    ///
    /// The GroupInfo must have an `external_pub` extension. `ratchet_tree`
    /// is a TLS-encoded ratchet tree (RFC 9420 §12.4.3.3), needed when the
    /// GroupInfo has no `ratchet_tree` extension; it is ignored when it
    /// does. The new leaf is built exactly as [`Member::create`] builds the
    /// creator's, and goes at the leftmost free leaf. If the group already
    /// has a leaf with this identity's signature key, the Commit also
    /// removes it (a "resync" Commit, RFC 9420 §12.4.3.2). The store must
    /// not hold the group: a member resyncing deletes its old state first
    /// ([`Member::delete`]), since storing the join would write over it
    /// (bead mimid-hehk.122).
    ///
    /// A resync is allowed but reported (decision mimid-1wgh.4.55): RFC 9420
    /// §12.4.3.2 notes that it lets anyone holding a member's signature
    /// private key replace that member in a single Commit:
    /// [`ExternalJoin::resync_removed`] names the old leaf.
    ///
    /// Every existing leaf that stays in the group, and this identity's new
    /// leaf, must list the components the GroupContext requires, or the
    /// join is refused before anything is stored (decision mimid-krmn.7).
    ///
    /// [`ExternalJoin::commit_bundle`] holds the external Commit (as a
    /// PublicMessage, with an empty SafeAAD as its `authenticated_data` when
    /// the group uses Safe AAD) and the new epoch's GroupInfo, for the hub.
    /// Unlike [`Member::commit`], the Commit is already merged: the member
    /// is in the new epoch. If the hub rejects the Commit, drop the member.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Decode`] for malformed input,
    /// [`MemberError::UnexpectedMessage`] if the message is not a GroupInfo,
    /// [`MemberError::MissingRatchetTree`] if no tree is available,
    /// [`MemberError::InvalidGroupInfo`] if the GroupInfo or tree fails
    /// validation or the group does not use ciphersuite 1,
    /// [`MemberError::GroupAlreadyExists`] if the store holds a group with
    /// the GroupInfo's group ID, [`MemberError::Load`] if the store cannot
    /// be read for it,
    /// [`MemberError::MissingExternalPub`] if the GroupInfo lacks
    /// `external_pub`, [`MemberError::InvalidComponentsList`],
    /// [`MemberError::MissingSafeAadComponent`] or
    /// [`MemberError::MissingAppComponent`] if this identity's new leaf or a
    /// leaf that stays in the tree fails the required-components check (see
    /// the module's `# Required components`),
    /// [`MemberError::ComponentNotListed`] if the GroupContext holds state
    /// for a component its `app_components` list does not name,
    /// [`MemberError::Identity`] if the LeafNode material
    /// cannot be built, [`MemberError::Join`] or [`MemberError::Commit`] if
    /// OpenMLS cannot build the Commit, and [`MemberError::Merge`] if the new
    /// state cannot be stored. Nothing is stored unless the call succeeds,
    /// except after [`MemberError::Merge`].
    pub fn join_external(
        identity: &Identity,
        group_info: &[u8],
        ratchet_tree: Option<&[u8]>,
    ) -> Result<ExternalJoin, MemberError> {
        Self::join_external_with(
            identity,
            group_info,
            ratchet_tree,
            &[],
            |_, _, _| -> Result<Option<Vec<u8>>, std::convert::Infallible> {
                unreachable!("no AppDataUpdate to apply")
            },
        )
    }

    /// [`Member::join_external`] with `app_updates` inline in the external
    /// Commit, which mls-extensions-11 allows ("AppDataUpdate proposals can
    /// be included in an external Commit", -11 txt L753). A joiner of an
    /// open room or by a join link adds itself to the MIMI participant list
    /// this way (room-policy-04 §8.1.1, §6.2; bead mimid-1wgh.4.80).
    ///
    /// `apply` computes the new component data, as for [`Member::commit`].
    /// The MLS built-in components (`app_components`, `safe_aad`,
    /// `content_media_types`) cannot be changed by a joiner: the
    /// required-components check below assumes the Commit leaves them as
    /// the GroupInfo has them.
    ///
    /// # Errors
    ///
    /// As [`Member::join_external`], and
    /// [`MemberError::InvalidAppDataUpdate`] for an update to a built-in
    /// component or an invalid set of updates (-11 §4.7), or
    /// [`MemberError::AppDataRejected`] if `apply` rejects one.
    pub fn join_external_with<E>(
        identity: &Identity,
        group_info: &[u8],
        ratchet_tree: Option<&[u8]>,
        app_updates: &[AppDataUpdate],
        apply: impl FnMut(ComponentId, Option<&[u8]>, ComponentOp<'_>) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<ExternalJoin, MemberError>
    where
        E: Into<ErrorSource>,
    {
        Self::join_external_with_leaf_components(
            identity,
            group_info,
            ratchet_tree,
            app_updates,
            &[],
            apply,
        )
    }

    /// As [`Member::join_external_with`], with `leaf_components` listed in
    /// the new leaf beside the identity's, as for
    /// [`Member::create_with_leaf_components`]. An external joiner's leaf
    /// comes from no KeyPackage (RFC 9420 §12.4.3.2), so the identity's
    /// KeyPackages need not list them.
    ///
    /// # Errors
    ///
    /// As [`Member::join_external_with`], and [`MemberError::Identity`] if
    /// an id in `leaf_components` is one
    /// [`Identity::generate_with_components`] refuses.
    pub fn join_external_with_leaf_components<E>(
        identity: &Identity,
        group_info: &[u8],
        ratchet_tree: Option<&[u8]>,
        app_updates: &[AppDataUpdate],
        leaf_components: &[ComponentId],
        mut apply: impl FnMut(ComponentId, Option<&[u8]>, ComponentOp<'_>) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<ExternalJoin, MemberError>
    where
        E: Into<ErrorSource>,
    {
        for update in app_updates {
            let component_id = match update {
                AppDataUpdate::Update { component_id, .. }
                | AppDataUpdate::Remove { component_id } => *component_id,
            };
            if [APP_COMPONENTS, SAFE_AAD, CONTENT_MEDIA_TYPES].contains(&component_id) {
                return Err(MemberError::InvalidAppDataUpdate(component_id));
            }
        }
        let message = MlsMessageIn::tls_deserialize_exact(group_info)
            .map_err(|e| MemberError::Decode(e.into()))?;
        let MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
            return Err(MemberError::UnexpectedMessage);
        };
        let ratchet_tree = ratchet_tree
            .map(RatchetTreeIn::tls_deserialize_exact)
            .transpose()
            .map_err(|e| MemberError::Decode(e.into()))?;
        // Decision mimid-1wgh.23: the identity's key and leaf are suite 1.
        if group_info.ciphersuite() != CIPHERSUITE {
            return Err(MemberError::InvalidGroupInfo(
                "the group does not use ciphersuite 1".into(),
            ));
        }
        // Read only after build_group has verified the GroupInfo signature,
        // which covers the GroupContext.
        let group_context = group_info.group_context().clone();
        // The tree build_group uses: the GroupInfo's own, else the one given.
        let resync_lookup = group_info
            .extensions()
            .ratchet_tree()
            .map(|extension| extension.ratchet_tree().clone())
            .or_else(|| ratchet_tree.clone())
            .map(|tree| (tree, group_info.clone()));

        let provider = &identity.provider();
        // OpenMLS refuses a group ID its store holds when creating a group
        // and when joining by Welcome, but not here, and finalize writes
        // the new group over the stored one (bead mimid-hehk.122).
        if MlsGroup::load(provider.storage(), group_info.group_context().group_id())
            .map_err(|e| MemberError::Load(e.into()))?
            .is_some()
        {
            return Err(MemberError::GroupAlreadyExists);
        }
        let rand = provider.rand();
        let config = MlsGroupJoinConfig::builder()
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut builder = MlsGroup::external_commit_builder()
            .with_config(config)
            // RFC 9420 §7.3; decision mimid-1wgh.4.56.
            .skip_lifetime_validation();
        if let Some(ratchet_tree) = ratchet_tree {
            builder = builder.with_ratchet_tree(ratchet_tree);
        }
        // build_group writes nothing to storage; finalize does.
        let mut builder = builder
            .build_group(provider, group_info, identity.credential_with_key().clone())
            .map_err(|e| match e {
                ExternalCommitBuilderError::MissingRatchetTree => MemberError::MissingRatchetTree,
                ExternalCommitBuilderError::MissingExternalPub => MemberError::MissingExternalPub,
                ExternalCommitBuilderError::PublicGroupError(e) => {
                    MemberError::InvalidGroupInfo(e.into())
                }
                e => MemberError::Join(e.into()),
            })?;

        // A malformed list fails closed (decisions mimid-1wgh.4.57,
        // mimid-1wgh.4.59).
        let required = required_lists(group_context.extensions())?;
        // Decision mimid-1wgh.4.55, and mls-extensions-11 §5 for the existing leaves
        // (decision mimid-krmn.7). Without a tree, build_group has failed.
        let (resync_removed, record) = match resync_lookup {
            Some((tree, group_info)) => {
                inspect_tree(provider.crypto(), tree, group_info, identity, &required)?
            }
            None => (None, None),
        };
        // An external Commit can set the record (mls-extensions-11 §4.7:
        // AppDataUpdate "can be included in an external Commit"; decision
        // mimid-1wgh.4.81.33). The joiner does not change app_components,
        // so the record must already be listed.
        let mut app_updates = app_updates.to_vec();
        if let Some(heads) = record
            && let Some(code_points) = identity.did_webvh_code_points()
        {
            for update in didwebvh::record_updates(code_points, group_context.extensions(), &heads)
                .map_err(MemberError::DidWebvh)?
            {
                if matches!(&update, AppDataUpdate::Update { component_id, .. } if *component_id == APP_COMPONENTS)
                {
                    return Err(MemberError::DidWebvh(DidWebvhError::HeadsNotListed));
                }
                app_updates.push(update);
            }
        }

        // Decision mimid-1wgh.4.54: OpenMLS gives no access to the staged
        // external Commit before finalize stores it, so the new leaf is
        // checked here. The Commit
        // holds only ExternalInit and possibly a Remove, so the GroupContext
        // extensions it leads to are these (decision mimid-1wgh.4.49).
        let leaf_components = identity
            .group_leaf_components(leaf_components)
            .map_err(MemberError::Identity)?;
        let leaf_extensions =
            leaf_extensions(rand, &leaf_components).map_err(MemberError::Identity)?;
        check_leaf(&leaf_extensions, &required)?;
        let leaf = LeafNodeParameters::builder()
            .with_capabilities(leaf_capabilities(
                rand,
                random_grease_value(rand),
                identity.did_webvh_code_points(),
                identity.x509_trust().is_some(),
            ))
            .with_extensions(leaf_extensions)
            .build();

        for update in &app_updates {
            builder = builder.add_app_data_update_proposal(update.to_proposal());
        }
        let mut builder = builder
            .leaf_node_parameters(leaf)
            .load_psks(provider.storage())
            .map_err(|e| MemberError::Commit(e.into()))?
            // Without a ratchet_tree extension, as in Member::commit.
            .create_group_info(true);
        // As in Member::commit: OpenMLS takes the resulting dictionary from
        // the committer (mls-extensions-11 §4.7).
        let app_data_proposals: Vec<AppDataUpdateProposal> =
            builder.app_data_update_proposals().cloned().collect();
        if !app_data_proposals.is_empty() {
            let mut updater = builder.app_data_dictionary_updater();
            resolve_app_data_updates(
                &mut updater,
                &app_data_proposals,
                identity.did_webvh_code_points(),
                &mut apply,
            )?;
            let changes = updater.changes();
            builder.with_app_data_dictionary_updates(changes);
        }
        let (group, bundle) = builder
            .build(rand, provider.crypto(), identity.signer(), |_| true)
            .map_err(|e| MemberError::Commit(e.into()))?
            .finalize(provider)
            .map_err(|e| MemberError::Merge(e.into()))?;
        let (commit, welcome, group_info) = bundle.into_messages();
        let group_info = group_info
            .ok_or_else(|| MemberError::Commit("OpenMLS exported no GroupInfo".into()))?;
        let commit_bundle = CommitBundle {
            commit: encode(&commit)?,
            welcome: welcome.as_ref().map(encode).transpose()?,
            group_info: encode(&group_info)?,
            // An external Commit removes no one for lacking AppDataUpdate
            // (decision mimid-1wgh.4.81.37; see `# Limitations`).
            removed_without_app_data_update: Vec::new(),
        };
        Ok(ExternalJoin {
            member: Self::from_group(group, identity),
            commit_bundle,
            resync_removed,
        })
    }

    /// Builds a Commit that adds the TLS-encoded `KeyPackage`s in `adds`
    /// (without an `MLSMessage` wrapper, as [`Identity::key_package`]
    /// returns them), removes the members at leaf indices `removes`, applies
    /// `app_updates`, and covers any stored proposals.
    ///
    /// `apply` computes the new component data for `app_updates` and any
    /// stored AppDataUpdate proposals; see [`ComponentOp`]. Proposals for one
    /// component are given to `apply` in the order OpenMLS puts them in the
    /// Commit: stored proposals, then `app_updates` in order (decision
    /// mimid-1wgh.4.34).
    ///
    /// With a `did_webvh` identity, the Commit also carries the record
    /// change and the Removes the group rules require, and, when it
    /// changes the record, a Remove of every other member whose leaf does
    /// not list the AppDataUpdate proposal type (decision
    /// mimid-1wgh.4.81.37), reported in
    /// [`CommitBundle::removed_without_app_data_update`].
    ///
    /// The returned [`CommitBundle`] always carries the new epoch's signed
    /// GroupInfo, for the hub (protocol-07 §5.3).
    ///
    /// The Commit is pending until [`Member::process`] sees it come back
    /// from the hub, or [`Member::merge_pending_commit`] is called. If the
    /// hub rejects it, call [`Member::clear_pending_commit`]. While one is
    /// pending no other is built: staging a second would discard the
    /// first, which the hub may have accepted already (bead
    /// mimid-hehk.90).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::WrongIdentity`] if `identity` does not own this
    /// member's leaf, [`MemberError::InvalidKeyPackage`] if a KeyPackage is
    /// malformed or invalid, [`MemberError::InvalidAppDataUpdate`] or
    /// [`MemberError::AppDataRejected`] if the AppDataUpdate proposals are
    /// invalid, [`MemberError::MissingSafeAadComponent`] or
    /// [`MemberError::MissingAppComponent`] if a new or updated leaf lacks a
    /// required component (see the module's `# Required components`),
    /// [`MemberError::ComponentNotListed`] if the new GroupContext holds
    /// state for a component its `app_components` list does not name,
    /// [`MemberError::InvalidComponentsList`] if the new GroupContext's
    /// `safe_aad` or `app_components` data is malformed,
    /// [`MemberError::X509`] if a new or updated leaf's `x509` credential
    /// does not decode or is not bound to its key, or a credential change
    /// violates RFC 9420 §5.3.1, [`MemberError::DidWebvh`] if the
    /// `did_webvh` rules refuse a leaf, the Commit or its record,
    /// [`MemberError::Commit`] if OpenMLS cannot build the Commit or a
    /// Commit of this member's is pending, and
    /// [`MemberError::OutOfSync`] if the member is out of sync. The group
    /// state is unchanged on error.
    pub fn commit<E>(
        &mut self,
        identity: &Identity,
        adds: &[&[u8]],
        removes: &[u32],
        app_updates: &[AppDataUpdate],
        mut apply: impl FnMut(ComponentId, Option<&[u8]>, ComponentOp<'_>) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<CommitBundle, MemberError>
    where
        E: Into<ErrorSource>,
    {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        // OpenMLS's commit builder replaces a pending Commit without a word
        // (bead mimid-hehk.90).
        if self.group.pending_commit().is_some() {
            return Err(MemberError::Commit(
                "a Commit of this member is pending; it is merged or cleared first".into(),
            ));
        }
        let provider = &identity.provider();

        let key_packages = adds
            .iter()
            .map(|bytes| {
                KeyPackageIn::tls_deserialize_exact(bytes)
                    .map_err(|e| MemberError::InvalidKeyPackage(e.into()))?
                    .validate(provider.crypto(), ProtocolVersion::Mls10)
                    .map_err(|e| MemberError::InvalidKeyPackage(e.into()))
            })
            .collect::<Result<Vec<_>, _>>()?;

        // draft-atwood-mls-didwebvh-credential-01: an identity whose
        // credential is newer than its leaf's carries it in the UpdatePath
        // (§Revoking a Device, step 2).
        let leaf_parameters = self
            .group
            .own_leaf()
            .filter(|own| own.credential() != &identity.credential_with_key().credential)
            .map(|_| {
                LeafNodeParameters::builder()
                    .with_credential_with_key(identity.credential_with_key().clone())
                    .build()
            });
        let code_points = identity.did_webvh_code_points();
        // The rules can require a record change and Removes that the caller
        // did not ask for (draft §Group Consistency Rules). The Commit is
        // staged, judged, and staged again with those added; removing
        // leaves never changes the expected record, so two rounds suffice,
        // and a third catches a removed leaf that carried the newest log.
        let mut removes: Vec<u32> = removes.to_vec();
        // The record change is AppDataUpdates after the caller's (decision
        // mimid-1wgh.4.81.33).
        let mut record_updates: Vec<AppDataUpdate> = Vec::new();
        // A Commit that changes the record also removes the members whose
        // leaves lack AppDataUpdate, which mls-extensions-11 §4.7 exempts
        // only when removed (decision mimid-1wgh.4.81.37). The caller's or a
        // stored proposal may already change it.
        if let Some(code_points) = code_points
            && (app_updates
                .iter()
                .any(|update| update.component_id() == code_points.heads_component())
                || didwebvh::stored_proposals_change_record(
                    code_points,
                    self.group.pending_proposals(),
                ))
        {
            self.remove_members_without_app_data_update(&mut removes);
        }
        for _round in 0..3 {
            let all_updates: Vec<AppDataUpdate> =
                app_updates.iter().chain(&record_updates).cloned().collect();
            let (commit, welcome, group_info) = self.stage_commit(
                identity,
                &key_packages,
                &removes,
                &all_updates,
                leaf_parameters.clone(),
                &mut apply,
            )?;
            let own_index = self.group.own_leaf_index();
            // The staged Commit shows every new or updated leaf, including
            // those of stored proposals, and the GroupContext it leads to.
            let mut checked = match self.group.pending_commit() {
                Some(staged) => {
                    check_staged_leaves(staged, self.group.public_group(), Some(own_index))
                        .map_err(MemberError::from)
                }
                None => Err(MemberError::Commit("OpenMLS left no Commit pending".into())),
            };
            let mut replan = None;
            if checked.is_ok()
                && let Some(code_points) = code_points
                && let Some(staged) = self.group.pending_commit()
            {
                checked = match didwebvh::plan(
                    code_points,
                    didwebvh::shared(),
                    staged,
                    self.group.public_group(),
                    own_index,
                ) {
                    Ok(plan) if plan.heads.is_none() && plan.removes.is_empty() => {
                        didwebvh::check_staged(
                            code_points,
                            didwebvh::shared(),
                            staged,
                            self.group.public_group(),
                            Some(own_index),
                        )
                        .map_err(MemberError::DidWebvh)
                    }
                    Ok(plan) => {
                        replan = Some(plan);
                        Ok(())
                    }
                    Err(e) => Err(MemberError::DidWebvh(e)),
                };
            }
            let checked = checked.and_then(|()| {
                group_info
                    .ok_or_else(|| MemberError::Commit("OpenMLS exported no GroupInfo".into()))
            });
            let group_info = match checked {
                Ok(group_info) if replan.is_none() => group_info,
                result => {
                    self.group
                        .clear_pending_commit(provider.storage())
                        .map_err(|e| MemberError::Merge(e.into()))?;
                    result?;
                    let (Some(plan), Some(code_points)) = (replan, code_points) else {
                        return Err(MemberError::Commit("no Commit plan".into()));
                    };
                    for index in plan.removes {
                        if !removes.contains(&index.u32()) {
                            removes.push(index.u32());
                        }
                    }
                    if let Some(heads) = &plan.heads {
                        // No GroupContextExtensions proposal, so a pending
                        // one from another member does not block this
                        // Commit: it is covered by reference and the
                        // AppDataUpdates are applied after it
                        // (mls-extensions-11 §4.7).
                        record_updates =
                            didwebvh::record_updates(code_points, self.group.extensions(), heads)
                                .map_err(MemberError::DidWebvh)?;
                        self.remove_members_without_app_data_update(&mut removes);
                    }
                    continue;
                }
            };
            let removed_without_app_data_update = match (code_points, self.group.pending_commit()) {
                (Some(code_points), Some(staged)) => didwebvh::removes_without_app_data_update(
                    code_points,
                    staged,
                    self.group.public_group(),
                ),
                _ => Vec::new(),
            };
            return Ok(CommitBundle {
                commit: encode(&commit)?,
                welcome: welcome.as_ref().map(encode).transpose()?,
                group_info: encode(&group_info)?,
                removed_without_app_data_update,
            });
        }
        Err(MemberError::Commit(
            "the did_webvh rules did not settle in three rounds".into(),
        ))
    }

    /// Adds to `removes` every other member whose leaf lacks AppDataUpdate,
    /// for a Commit that changes the `did_webvh` record (decision
    /// mimid-1wgh.4.81.37).
    fn remove_members_without_app_data_update(&self, removes: &mut Vec<u32>) {
        let own_index = self.group.own_leaf_index();
        for index in didwebvh::members_without_app_data_update(self.group.public_group(), own_index)
        {
            if !removes.contains(&index.u32()) {
                removes.push(index.u32());
            }
        }
    }

    /// Builds and stages one Commit for [`Member::commit`] and returns its
    /// messages. The Commit is left pending.
    #[allow(clippy::too_many_arguments)]
    fn stage_commit<E: Into<ErrorSource>>(
        &mut self,
        identity: &Identity,
        key_packages: &[openmls::prelude::KeyPackage],
        removes: &[u32],
        app_updates: &[AppDataUpdate],
        leaf_parameters: Option<LeafNodeParameters>,
        apply: &mut impl FnMut(
            ComponentId,
            Option<&[u8]>,
            ComponentOp<'_>,
        ) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<
        (
            openmls::prelude::MlsMessageOut,
            Option<openmls::prelude::MlsMessageOut>,
            Option<openmls::prelude::MlsMessageOut>,
        ),
        MemberError,
    > {
        let provider = &identity.provider();
        let proposals = app_updates
            .iter()
            .map(|update| Proposal::AppDataUpdate(Box::new(update.to_proposal())));

        let mut builder = self
            .group
            .commit_builder()
            .propose_adds(key_packages.to_vec())
            .propose_removals(removes.iter().copied().map(LeafNodeIndex::new))
            .add_proposals(proposals);
        if let Some(parameters) = leaf_parameters {
            builder = builder.leaf_node_parameters(parameters);
        }
        let mut builder = builder
            .load_psks(provider.storage())
            .map_err(|e| MemberError::Commit(e.into()))?
            // Without a ratchet_tree extension: the group's config leaves
            // use_ratchet_tree_extension off (protocol-07 §5.3).
            .create_group_info(true);

        // An invalid stored AppDataUpdate fails the whole Commit instead of
        // being left out, although RFC 9420 §12.4 says a committer SHOULD
        // include the valid proposals that form a valid list (decision
        // mimid-1wgh.4.65).
        let app_data_proposals: Vec<AppDataUpdateProposal> =
            builder.app_data_update_proposals().cloned().collect();
        if !app_data_proposals.is_empty() {
            let mut updater = builder.app_data_dictionary_updater();
            resolve_app_data_updates(
                &mut updater,
                &app_data_proposals,
                identity.did_webvh_code_points(),
                apply,
            )?;
            let changes = updater.changes();
            builder.with_app_data_dictionary_updates(changes);
        }

        let bundle = builder
            .build(
                provider.rand(),
                provider.crypto(),
                identity.signer(),
                |_| true,
            )
            .map_err(|e| MemberError::Commit(e.into()))?
            .stage_commit(provider)
            .map_err(|e| MemberError::Commit(e.into()))?;
        Ok(bundle.into_messages())
    }

    /// Builds a standalone AppDataUpdate proposal (mls-extensions-11 §4.7),
    /// as a TLS-encoded `MLSMessage` carrying a PublicMessage, for example
    /// the AppDataUpdate proposal a leaving client sends the hub (protocol-07
    /// §3.5, decision mimid-1wgh.4.16).
    ///
    /// The proposal is also stored, as a received one would be: this
    /// member's next [`Member::commit`] covers it by reference, and `apply`
    /// judges it then. Until a Commit covers it, OpenMLS refuses to
    /// [`send`](Member::send).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::InvalidAppDataUpdate`] for a remove of a
    /// component that has no data (§4.7), [`MemberError::Propose`] if
    /// OpenMLS cannot build or store the proposal, and
    /// [`MemberError::OutOfSync`] if the member is out of sync. The group
    /// state is unchanged on error.
    pub fn propose_app_data_update(
        &mut self,
        identity: &Identity,
        update: &AppDataUpdate,
    ) -> Result<Vec<u8>, MemberError> {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        let proposal = update.to_proposal();
        let component_id = proposal.component_id();
        // §4.7: "invalid if ... it specifies the removal of state for a
        // component_id that has no state present". Whether the application
        // knows the component is judged by `apply` at Commit time.
        if matches!(proposal.operation(), AppDataUpdateOperation::Remove)
            && self.component(component_id).is_none()
        {
            return Err(MemberError::InvalidAppDataUpdate(component_id));
        }
        let (message, _) = self
            .group
            .propose_app_data_update(
                &identity.provider(),
                identity.signer(),
                component_id,
                proposal.operation().clone(),
            )
            .map_err(|e| MemberError::Propose(e.into()))?;
        encode(&message)
    }

    /// Builds an Update proposal (RFC 9420 §12.1.2) whose LeafNode carries
    /// `identity`'s current credential, as a TLS-encoded `MLSMessage`
    /// carrying a PublicMessage, and stores it as
    /// [`Member::propose_app_data_update`] stores its proposal.
    ///
    /// This is how a device hands a newer `did_webvh` log to the group when
    /// it cannot commit the change itself, for example a log that revokes
    /// the device that would otherwise commit, or one sent while another
    /// member is the one to commit (draft-atwood-mls-didwebvh-credential-01
    /// §Rules: "committing an Update proposal, sent by one of the user's
    /// other devices, that carries the new log"). The committer's
    /// [`Member::commit`] then adds the record change and the Removes.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::WrongIdentity`] if `identity` does not own
    /// this member, [`MemberError::Propose`] if OpenMLS cannot build or
    /// store the proposal, and [`MemberError::OutOfSync`] if the member is
    /// out of sync. The group state is unchanged on error.
    pub fn propose_credential_update(
        &mut self,
        identity: &Identity,
    ) -> Result<Vec<u8>, MemberError> {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        let leaf = LeafNodeParameters::builder()
            .with_credential_with_key(identity.credential_with_key().clone())
            .build();
        let (message, _) = self
            .group
            .propose_self_update(&identity.provider(), identity.signer(), leaf)
            .map_err(|e| MemberError::Propose(e.into()))?;
        encode(&message)
    }

    /// Builds a Remove proposal for this member's own leaf (RFC 9420
    /// §12.1.3), as a TLS-encoded `MLSMessage` carrying a PublicMessage: the
    /// Remove a leaving client sends the hub beside its participant_list
    /// AppDataUpdate (protocol-07 §3.5, step 1), so that the next committer
    /// includes both by reference and adds no change of its own.
    ///
    /// The proposal is also stored, as [`Member::propose_app_data_update`]
    /// stores its proposal. This member cannot commit it: another member's
    /// Commit removes it.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::WrongIdentity`] if `identity` does not own
    /// this member, [`MemberError::Propose`] if OpenMLS cannot build or
    /// store the proposal, and [`MemberError::OutOfSync`] if the member is
    /// out of sync. The group state is unchanged on error.
    pub fn propose_self_remove(&mut self, identity: &Identity) -> Result<Vec<u8>, MemberError> {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        let message = self
            .group
            .leave_group(&identity.provider(), identity.signer())
            .map_err(|e| MemberError::Propose(e.into()))?;
        encode(&message)
    }

    /// Builds a Remove proposal for the leaf at `leaf_index` (RFC 9420
    /// §12.1.3), as a TLS-encoded `MLSMessage` carrying a PublicMessage,
    /// and stores it like [`Member::propose_self_remove`]. A leaving
    /// client sends one for each other client of its user, beside its own
    /// Remove (room-policy-04 §8.1.2 `canRemoveSelf`: "MUST simultaneously
    /// propose to remove all of its remaining clients").
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::WrongIdentity`] if `identity` does not own
    /// this member, [`MemberError::Propose`] if OpenMLS cannot build or
    /// store the proposal (for example, no member is at `leaf_index`), and
    /// [`MemberError::OutOfSync`] if the member is out of sync. The group
    /// state is unchanged on error.
    pub fn propose_remove(
        &mut self,
        identity: &Identity,
        leaf_index: u32,
    ) -> Result<Vec<u8>, MemberError> {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        let (message, _) = self
            .group
            .propose_remove_member(
                &identity.provider(),
                identity.signer(),
                LeafNodeIndex::new(leaf_index),
            )
            .map_err(|e| MemberError::Propose(e.into()))?;
        encode(&message)
    }

    /// Deletes what would let this member follow the group into any later
    /// epoch, for a member whose removal is proposed and accepted but not
    /// yet committed: the leave is then real at once, not only when
    /// another member's Commit lands (bead mimid-1wgh.198).
    ///
    /// The next epoch's `joiner_secret` comes from an `init_secret` and the
    /// Commit's `commit_secret` (RFC 9420 §8), so two things go:
    ///
    /// - This epoch's `init_secret`, which every member's Commit builds on,
    ///   with an UpdatePath or without one (only Adds, PSKs or ReInit,
    ///   §12.4, whose `commit_secret` is zero). OpenMLS keeps it inside a
    ///   private type, so it is overwritten with random bytes in the
    ///   stored state, which is then loaded again.
    /// - The HPKE private keys of this leaf, its direct path and any
    ///   Update this member proposed. An external Commit brings its own
    ///   `init_secret`, encapsulated to the epoch's external key (§8.3),
    ///   but always an UpdatePath, whose path secret is encrypted to these
    ///   keys (§12.4.2, §12.4.3.2).
    ///
    /// What processing the Commit that removes this member needs stays:
    /// the tree, the stored proposals, and the epoch's message secrets
    /// (the `membership_key` a PublicMessage Commit is checked with; RFC
    /// 9420 §6.2). OpenMLS stages a Commit that removes its own member
    /// without decrypting the path. This epoch's application messages and
    /// exported secrets also stay readable: this member already had them.
    ///
    /// It cannot be undone, and the member cannot usefully commit again:
    /// any Commit it built would lead the others to an epoch it does not
    /// share. A caller does this only once the hub has accepted the leave.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::WrongIdentity`] if `identity` does not own
    /// this member, [`MemberError::Merge`] if a Commit of this member's is
    /// pending (merging it would reach the next epoch), and
    /// [`MemberError::Load`] if the stored state cannot be read, changed
    /// or loaded again. A caller wraps this in a transaction
    /// ([`Store::connection`](crate::Store::connection)) to undo a partial
    /// change.
    pub fn forget_later_epochs(&mut self, identity: &Identity) -> Result<(), MemberError> {
        use openmls_traits::storage::StorageProvider as _;
        self.check_identity(identity)?;
        if self.group.pending_commit().is_some() {
            return Err(MemberError::Merge(
                "a Commit of this member is pending; it would reach the next epoch".into(),
            ));
        }
        let provider = identity.provider();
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
        let own_leaf_nodes: Vec<LeafNode> = storage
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
        let group = MlsGroup::load(storage, &group_id)
            .map_err(|e| load(e.into()))?
            .ok_or(MemberError::GroupNotFound)?;
        let out_of_sync = self.out_of_sync.take();
        *self = Self::from_group(group, identity);
        self.out_of_sync = out_of_sync;
        Ok(())
    }

    /// The proposals stored for the next Commit, oldest first: who sent
    /// each, and the leaf it removes, if it is a Remove (RFC 9420
    /// §12.1.3) or a SelfRemove (mls-extensions-11 §6.3, which removes its
    /// sender). The agent picks a committer from them (bead
    /// mimid-1wgh.198).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Encode`] if an external sender's index
    /// cannot be read.
    pub fn pending_proposals(&self) -> Result<Vec<PendingProposal>, MemberError> {
        self.group
            .pending_proposals()
            .map(|queued| {
                let sender = convert_sender(queued.sender()).map_err(MemberError::from)?;
                let removes = match queued.proposal() {
                    Proposal::Remove(remove) => Some(remove.removed().u32()),
                    Proposal::SelfRemove => member_leaf(&sender).map(|leaf| leaf.u32()),
                    _ => None,
                };
                Ok(PendingProposal { sender, removes })
            })
            .collect()
    }

    /// Whether a Commit of this member's is pending: built by
    /// [`Member::commit`] and not yet merged or cleared.
    #[must_use]
    pub fn has_pending_commit(&self) -> bool {
        self.group.pending_commit().is_some()
    }

    /// The member identities the pending Commit adds, in the order of its
    /// Add proposals, as [`Member::members`] gives them: the
    /// BasicCredential identity, a `did_webvh` leaf's user URI, or an
    /// `x509` leaf's URI SAN. Empty if no Commit is pending.
    ///
    /// This reads the pending Commit OpenMLS keeps with the group, which
    /// [`Member::load`] loads again, so it names the users a Commit that
    /// is still waiting after a restart adds. It touches no storage.
    #[must_use]
    pub fn pending_commit_added(&self) -> Vec<Vec<u8>> {
        let Some(staged) = self.group.pending_commit() else {
            return Vec::new();
        };
        staged
            .add_proposals()
            .map(|add| {
                member_identity(
                    self.code_points,
                    add.add_proposal().key_package().leaf_node().credential(),
                )
            })
            .collect()
    }

    /// Merges this member's pending Commit, after the hub accepted it.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Merge`] if no Commit is pending (OpenMLS
    /// would merge nothing and succeed, and the caller record a Commit it
    /// lost as made; bead mimid-hehk.90) or the merge fails, for example
    /// after this member was removed, and [`MemberError::OutOfSync`] if
    /// the member is out of sync: the hub then ordered another Commit in
    /// its place.
    pub fn merge_pending_commit(&mut self, identity: &Identity) -> Result<(), MemberError> {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        if self.group.pending_commit().is_none() {
            return Err(MemberError::Merge(
                "no Commit of this member is pending".into(),
            ));
        }
        self.group
            .merge_pending_commit(&identity.provider())
            .map_err(|e| MemberError::Merge(e.into()))?;
        self.hold_leaves();
        Ok(())
    }

    /// Discards this member's pending Commit, after the hub rejected it.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Merge`] if the state cannot be stored, and
    /// [`MemberError::OutOfSync`] if the member is out of sync.
    pub fn clear_pending_commit(&mut self, identity: &Identity) -> Result<(), MemberError> {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        self.group
            .clear_pending_commit(identity.provider().storage())
            .map_err(|e| MemberError::Merge(e.into()))
    }

    /// Discards every stored proposal that is not among `held`, the
    /// TLS-encoded `MLSMessage`s of the proposals the hub says are pending
    /// in this epoch (protocol-07 §5.6 `pending_proposals`), so that the
    /// next [`Member::commit`] does not include by reference a proposal
    /// the hub has dropped (decisions mimid-1wgh.379 and
    /// mimid-1wgh.378). Returns how many were discarded.
    ///
    /// Each of `held` is validated as [`Member::process`] would, to learn
    /// its ProposalRef (RFC 9420 §5.2), and nothing is stored or merged.
    /// Only PublicMessage proposals of the current epoch can be validated
    /// again: a PrivateMessage cannot be decrypted twice. If any of `held`
    /// fails, nothing is discarded, since a stored proposal that matches
    /// it could not be told apart from one the hub dropped.
    ///
    /// A hub that leaves out a proposal it still holds makes this member
    /// discard it; its next Commit then omits it, which the hub could
    /// refuse anyway, and which RFC 9420 §12.4 lets a committer do.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Decode`] or [`MemberError::UnexpectedMessage`]
    /// for an entry of `held` that is not a PublicMessage proposal,
    /// [`MemberError::Process`] for one that fails MLS validation, for
    /// example one of another epoch, [`MemberError::Merge`] if the
    /// proposal store cannot be written, and [`MemberError::OutOfSync`] if
    /// the member is out of sync.
    pub fn discard_proposals_not_held(
        &mut self,
        identity: &Identity,
        held: &[&[u8]],
    ) -> Result<usize, MemberError> {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        let provider = &identity.provider();
        let mut kept = Vec::with_capacity(held.len());
        for bytes in held {
            let message = match MlsMessageIn::tls_deserialize_exact(bytes)
                .map_err(|e| MemberError::Decode(e.into()))?
                .try_into_protocol_message()
            {
                // A PublicMessage is validated without any change to the
                // group: no secret is used up.
                Ok(message @ ProtocolMessage::PublicMessage(_))
                    if message.content_type() == ContentType::Proposal =>
                {
                    message
                }
                _ => return Err(MemberError::UnexpectedMessage),
            };
            let processed = self
                .group
                .process_message(provider, message)
                .map_err(|e| MemberError::Process(e.into()))?;
            match processed.into_content() {
                ProcessedMessageContent::ProposalMessage(proposal)
                | ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                    kept.push(proposal.proposal_reference_ref().clone());
                }
                _ => return Err(MemberError::UnexpectedMessage),
            }
        }
        let dropped: Vec<_> = self
            .group
            .pending_proposals()
            .map(|stored| stored.proposal_reference_ref().clone())
            .filter(|reference| !kept.contains(reference))
            .collect();
        for reference in &dropped {
            self.group
                .remove_pending_proposal(provider.storage(), reference)
                .map_err(|e| MemberError::Merge(e.into()))?;
        }
        Ok(dropped.len())
    }

    /// Removes this member's own stored proposals that were sent in
    /// `sent`, except those that `still_pending` also carries, and returns
    /// how many were removed (bead mimid-hehk.167). A caller whose
    /// proposal the hub refused uses it: no other member has that
    /// proposal, so no Commit will ever cover it, and OpenMLS refuses to
    /// [`send`](Member::send) while it is stored.
    ///
    /// `sent` holds the TLS-encoded `MLSMessage`s of the refused outbox
    /// entry's proposal bundle, and `still_pending` those of the same
    /// room's other outbox entries, so a proposal two entries share is
    /// removed only with the last of them. Each must carry a
    /// PublicMessage proposal sent by this member's leaf. The proposals
    /// are found by their RFC 9420 §5.2 ProposalRef without being
    /// processed against the group. Only stored proposals whose
    /// sender is this member's own leaf are considered, so a proposal
    /// another member sent is never removed here, even if `sent` names
    /// it. One already gone, because a Commit covered it, is not an
    /// error.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::WrongIdentity`] if `identity` does not own
    /// this member, [`MemberError::Decode`] or
    /// [`MemberError::UnexpectedMessage`] for an entry of `sent` or
    /// `still_pending` that is not a PublicMessage proposal of this
    /// group sent by this member's leaf, [`MemberError::Merge`] if the
    /// proposal store cannot be written, and [`MemberError::OutOfSync`]
    /// if the member is out of sync.
    pub fn discard_own_proposals(
        &mut self,
        identity: &Identity,
        sent: &[&[u8]],
        still_pending: &[&[u8]],
    ) -> Result<usize, MemberError> {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        let ciphersuite = self.group.ciphersuite();
        let provider = identity.provider();
        let own = OpenMlsSender::Member(self.group.own_leaf_index());
        let reference = |bytes: &[u8]| {
            let message = MlsMessageIn::tls_deserialize_exact(bytes)
                .map_err(|e| MemberError::Decode(e.into()))?;
            let MlsMessageBodyIn::PublicMessage(public) = message.extract() else {
                return Err(MemberError::UnexpectedMessage);
            };
            if public.content_type() != ContentType::Proposal
                || public.sender() != &own
                || public.group_id() != self.group.group_id()
            {
                return Err(MemberError::UnexpectedMessage);
            }
            proposal_reference(&public, ciphersuite, provider.crypto())
        };
        let mut keep = Vec::with_capacity(still_pending.len());
        for bytes in still_pending {
            keep.push(reference(bytes)?);
        }
        let mut refs = Vec::with_capacity(sent.len());
        for bytes in sent {
            let reference = reference(bytes)?;
            if !keep.contains(&reference) {
                refs.push(reference);
            }
        }
        let dropped: Vec<_> = self
            .group
            .pending_proposals()
            .filter(|stored| stored.sender() == &own)
            .filter(|stored| refs.contains(stored.proposal_reference_ref()))
            .map(|stored| stored.proposal_reference_ref().clone())
            .collect();
        for reference in &dropped {
            self.group
                .remove_pending_proposal(provider.storage(), reference)
                .map_err(|e| MemberError::Merge(e.into()))?;
        }
        Ok(dropped.len())
    }

    /// Processes one TLS-encoded `MLSMessage` carrying a PublicMessage or
    /// PrivateMessage for this group.
    ///
    /// Commits are merged and proposals are stored before this returns. A
    /// Commit carrying AppDataUpdate proposals is resolved with `apply`; see
    /// [`ComponentOp`]. When this member's own pending Commit comes back, it
    /// is merged.
    ///
    /// On any error the group state is left as it was: a message that fails
    /// to decrypt or validate never deletes group state. If the message is a
    /// Commit for the current epoch that MLS authenticated, the error also
    /// marks the member out of sync (see the module's `# Out of sync`).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::WrongIdentity`] if `identity` does not own this
    /// member's leaf, [`MemberError::Decode`] or
    /// [`MemberError::UnexpectedMessage`] for input that is not a group
    /// message, [`MemberError::Process`] if MLS validation or decryption
    /// fails or a required SafeAAD is malformed,
    /// [`MemberError::TrailingAad`] if bytes follow the SafeAAD struct,
    /// [`MemberError::InvalidAppDataUpdate`] or
    /// [`MemberError::AppDataRejected`] for invalid AppDataUpdate proposals,
    /// [`MemberError::X509`] if a new or updated leaf's `x509` credential
    /// does not decode or is not bound to its key, or the change fails the
    /// `x509` successor rules (RFC 9420 §5.3.1), [`MemberError::DidWebvh`]
    /// if a proposal or Commit fails the `did_webvh` rules,
    /// [`MemberError::MissingSafeAadComponent`],
    /// [`MemberError::MissingAppComponent`],
    /// [`MemberError::ComponentNotListed`] or
    /// [`MemberError::InvalidComponentsList`] if a Commit or an Add or
    /// Update proposal fails the required-components check (see the module's
    /// `# Required components`), [`MemberError::Merge`] if the new state cannot be
    /// stored, and [`MemberError::OutOfSync`] if the member was already out
    /// of sync.
    pub fn process<E>(
        &mut self,
        identity: &Identity,
        message: &[u8],
        mut apply: impl FnMut(ComponentId, Option<&[u8]>, ComponentOp<'_>) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<Incoming, MemberError>
    where
        E: Into<ErrorSource>,
    {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        let provider = &identity.provider();
        let bytes = message;
        let message = MlsMessageIn::tls_deserialize_exact(bytes)
            .map_err(|e| MemberError::Decode(e.into()))?
            .try_into_protocol_message()
            .map_err(|_| MemberError::UnexpectedMessage)?;
        // Bug mimid-1wgh.33: checked before OpenMLS parses the SafeAAD. Like
        // the decode above, the refusal leaves the group, and the out-of-sync
        // mark, untouched: the message is not yet authenticated.
        if self
            .group
            .public_group()
            .group_context()
            .safe_aad_required()
        {
            check_safe_aad(bytes).map_err(|e| MemberError::Process(e.into()))?;
        }
        // Decision mimid-1wgh.4.60. Read from the unauthenticated header, so
        // it counts only once OpenMLS has verified the message. OpenMLS also
        // rejects other groups and epochs before that; the epoch is compared
        // here too.
        let current_epoch_commit =
            message.content_type() == ContentType::Commit && message.epoch() == self.group.epoch();
        let processed = match self.group.process_message(provider, message) {
            Ok(processed) => processed,
            Err(e) => {
                // OpenMLS returns InvalidCommit only after verifying the
                // signature; every earlier failure has another variant.
                let authenticated = matches!(e, ProcessMessageError::InvalidCommit(_));
                let error = MemberError::Process(e.into());
                return Err(if current_epoch_commit && authenticated {
                    self.mark_out_of_sync(error)
                } else {
                    error
                });
            }
        };
        match self.apply_processed(
            provider,
            identity.did_webvh_code_points(),
            processed,
            &mut apply,
        ) {
            Err(error) if current_epoch_commit => Err(self.mark_out_of_sync(error)),
            result => result,
        }
    }

    /// Finishes [`Member::process`] for a message OpenMLS has verified.
    fn apply_processed<E: Into<ErrorSource>>(
        &mut self,
        provider: &crate::backend::openmls::Provider,
        code_points: Option<mls_didwebvh::CodePoints>,
        processed: ProcessedMessage,
        apply: &mut impl FnMut(
            ComponentId,
            Option<&[u8]>,
            ComponentOp<'_>,
        ) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<Incoming, MemberError> {
        // mls-extensions-11 §4.9: the whole authenticated_data is SafeAAD.
        // Checked before anything is stored or merged.
        // OpenMLS parses a SafeAAD prefix exactly when the group requires it.
        // Without Safe AAD, authenticated_data is accepted but not surfaced
        // (decision mimid-1wgh.4.32).
        if processed.safe_aad().is_some() && !processed.tail_aad().is_empty() {
            return Err(MemberError::TrailingAad);
        }

        let sender = convert_sender(processed.sender())?;
        let safe_aad: Vec<(ComponentId, Vec<u8>)> = processed
            .safe_aad()
            .map(|aad| {
                aad.items()
                    .iter()
                    .map(|item| (item.component_id(), item.data().to_vec()))
                    .collect()
            })
            .unwrap_or_default();
        let sender_identity = member_identity(code_points, processed.credential());
        let processed = self.resolve(provider, processed, apply)?;

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => {
                let Sender::Member(sender) = sender else {
                    return Err(MemberError::UnexpectedMessage);
                };
                Ok(Incoming::Application {
                    sender,
                    sender_identity,
                    data: message.into_bytes(),
                    safe_aad,
                })
            }
            ProcessedMessageContent::ProposalMessage(proposal)
            | ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                check_proposal_leaf(&proposal, self.group.public_group())?;
                // draft-atwood-mls-didwebvh-credential-01 §When the Rules
                // Apply: a proposal's leaf is checked on its own.
                if let Some(code_points) = code_points {
                    didwebvh::check_proposal(code_points, didwebvh::shared(), proposal.proposal())
                        .map_err(MemberError::DidWebvh)?;
                }
                // A proposal that arrives again, such as this member's own
                // proposal echoed by the hub, is stored once. OpenMLS keeps
                // duplicates, and a Commit built over them would reference
                // an AppDataUpdate once but apply it twice.
                let reference = proposal.proposal_reference_ref();
                if !self
                    .group
                    .pending_proposals()
                    .any(|stored| stored.proposal_reference_ref() == reference)
                {
                    self.group
                        .store_pending_proposal(provider.storage(), *proposal)
                        .map_err(|e| MemberError::Merge(e.into()))?;
                }
                Ok(Incoming::Proposal { sender })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                check_staged_leaves_with_code_points(
                    &staged,
                    self.group.public_group(),
                    member_leaf(&sender),
                    code_points,
                )?;
                // draft-atwood-mls-didwebvh-credential-01 §Group Consistency
                // Rules, once per Commit, against the epoch it leads to.
                if let Some(code_points) = code_points {
                    didwebvh::check_staged(
                        code_points,
                        didwebvh::shared(),
                        &staged,
                        self.group.public_group(),
                        member_leaf(&sender),
                    )
                    .map_err(MemberError::DidWebvh)?;
                }
                let summary = summarize(
                    sender,
                    &staged,
                    self.group.public_group(),
                    staged.self_removed(),
                    code_points,
                );
                self.group
                    .merge_staged_commit(provider, *staged)
                    .map_err(|e| MemberError::Merge(e.into()))?;
                self.hold_leaves();
                Ok(Incoming::Commit(summary))
            }
            ProcessedMessageContent::OwnPendingCommit => {
                let summary = self
                    .group
                    .pending_commit()
                    .map(|staged| {
                        summarize(
                            sender,
                            staged,
                            self.group.public_group(),
                            staged.self_removed(),
                            code_points,
                        )
                    })
                    .ok_or(MemberError::UnexpectedMessage)?;
                self.group
                    .merge_pending_commit(provider)
                    .map_err(|e| MemberError::Merge(e.into()))?;
                self.hold_leaves();
                Ok(Incoming::Commit(summary))
            }
            ProcessedMessageContent::OwnPrivateMessage => Ok(Incoming::OwnMessage),
            _ => Err(MemberError::UnexpectedMessage),
        }
    }

    /// Encrypts `data` as an application message (a TLS-encoded `MLSMessage`
    /// carrying a PrivateMessage).
    ///
    /// When the group uses Safe AAD, `safe_aad` becomes the message's
    /// `authenticated_data`, as a SafeAAD struct (mls-extensions-11 §4.9);
    /// its items must be in strictly ascending component order. Otherwise
    /// `safe_aad` must be empty, and `authenticated_data` is empty.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::WrongIdentity`] if `identity` does not own this
    /// member's leaf, [`MemberError::SafeAadNotEnabled`] or
    /// [`MemberError::InvalidSafeAad`] for unusable `safe_aad`, and
    /// [`MemberError::Send`] if OpenMLS refuses, for example while a
    /// proposal or Commit is pending, and [`MemberError::OutOfSync`] if the
    /// member is out of sync.
    pub fn send(
        &mut self,
        identity: &Identity,
        data: &[u8],
        safe_aad: &[(ComponentId, Vec<u8>)],
    ) -> Result<Vec<u8>, MemberError> {
        self.check_identity(identity)?;
        self.check_in_sync()?;
        let safe_aad_required = self
            .group
            .public_group()
            .group_context()
            .safe_aad_required();
        if safe_aad_required {
            let items = safe_aad
                .iter()
                .map(|(component_id, data)| SafeAadItem::new(*component_id, data.clone()))
                .collect();
            self.group
                .set_safe_aad(items)
                .map_err(|e| MemberError::InvalidSafeAad(e.into()))?;
        } else if !safe_aad.is_empty() {
            return Err(MemberError::SafeAadNotEnabled);
        }
        // Raw authenticated data is never set: with Safe AAD the SafeAAD
        // struct is all of it (decision mimid-1wgh.4.17).
        let result = self
            .group
            .create_message(&identity.provider(), identity.signer(), data);
        match result {
            Ok(message) => encode(&message),
            Err(e) => {
                // OpenMLS keeps staged items after a failure. Clear them so
                // they cannot leak into a later Commit.
                if safe_aad_required {
                    self.group
                        .set_safe_aad(Vec::new())
                        .map_err(|e| MemberError::InvalidSafeAad(e.into()))?;
                }
                Err(MemberError::Send(e.into()))
            }
        }
    }

    /// The padding block of this member's PrivateMessages, in octets: 0
    /// (the default) for none.
    #[must_use]
    pub fn padding(&self) -> usize {
        self.group.configuration().padding_size()
    }

    /// Pads every PrivateMessage this member encrypts from now on, so
    /// that its `PrivateMessageContent` with the AEAD tag is a multiple of
    /// `block` octets (RFC 9420 §6.3.1: `padding` is all zero octets,
    /// chosen by the sender; §15.1). 0 pads nothing. Kept with the group
    /// state, so a reload keeps it. A no-op if `block` is already set.
    ///
    /// Only what this member sends as a PrivateMessage is padded: with
    /// the mixed wire format policy every group here has, that is its
    /// application messages, and Commits and proposals go as
    /// PublicMessages, unpadded. A receiver needs nothing: padding is
    /// stripped by any RFC 9420 decryption, whatever its size.
    ///
    /// # Errors
    ///
    /// [`MemberError::WrongIdentity`] if `identity` does not own this
    /// member's leaf, and [`MemberError::Load`] if the group state
    /// cannot be written.
    pub fn set_padding(&mut self, identity: &Identity, block: usize) -> Result<(), MemberError> {
        self.check_identity(identity)?;
        if self.padding() == block {
            return Ok(());
        }
        // OpenMLS reads back only these two of the join config; the rest
        // (past epochs kept, resumption PSKs, the ratchet tree extension)
        // are its defaults in every group made or joined here, which
        // set the wire format policy alone.
        let current = self.group.configuration();
        let config = MlsGroupJoinConfig::builder()
            .wire_format_policy(current.wire_format_policy())
            .sender_ratchet_configuration(*current.sender_ratchet_configuration())
            .padding_size(block)
            .build();
        self.group
            .set_configuration(identity.provider().storage(), &config)
            .map_err(|e| MemberError::Load(e.into()))
    }

    /// The data of a component in the GroupContext `app_data_dictionary`.
    pub fn component(&self, component_id: ComponentId) -> Option<&[u8]> {
        self.group
            .extensions()
            .app_data_dictionary()
            .and_then(|extension| extension.dictionary().get(&component_id))
    }

    /// Deletes this member's group state from the store: for a group joined
    /// by [`Member::join_external`] whose Commit is not sent or not
    /// accepted, so that a later join of the same group (a Welcome, which
    /// OpenMLS refuses for a group it holds) can still be made. The
    /// identity's keys stay.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::WrongIdentity`] if `identity` does not own
    /// this member's leaf, and deletes nothing: the state is reached
    /// through `identity`'s store by group ID alone, so another identity's
    /// would be that identity's own state of the same group, lost for
    /// good (bead mimid-hehk.16). Returns [`MemberError::Merge`] if the
    /// store fails; part of the state may then remain.
    pub fn delete(mut self, identity: &Identity) -> Result<(), MemberError> {
        self.check_identity(identity)?;
        self.group
            .delete(identity.provider().storage())
            .map_err(|e| MemberError::Merge(e.into()))
    }

    /// The TLS-encoded entries of the GroupContext's `external_senders`
    /// extension (RFC 9420 §12.1.8.1), in the order it lists them; empty
    /// if the group has none. A joiner compares them with the hub's
    /// `hub_sender` (docs/design/binary-live-stream.md §4.2 `hubSender`,
    /// §8.9).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Encode`] if an entry cannot be encoded.
    pub fn external_senders(&self) -> Result<Vec<Vec<u8>>, MemberError> {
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

    /// The group ID.
    pub fn group_id(&self) -> &[u8] {
        self.group.group_id().as_slice()
    }

    /// The current epoch.
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// This member's leaf index.
    pub fn own_leaf_index(&self) -> u32 {
        self.group.own_leaf_index().u32()
    }

    /// Whether this member is still in the group.
    pub fn is_active(&self) -> bool {
        self.group.is_active()
    }

    /// Why this member is out of sync, or `None` if it is not (see the
    /// module's `# Out of sync`). The other accessors describe the last
    /// epoch it applied.
    pub fn out_of_sync(&self) -> Option<&OutOfSync> {
        self.out_of_sync.as_ref()
    }

    /// Marks this member out of sync with `state`, which the caller saved
    /// from [`Member::out_of_sync`] for this group before a restart, after
    /// [`Member::load`] (decision mimid-1wgh.4.61). It replaces any mark
    /// already set.
    pub fn restore_out_of_sync(&mut self, state: OutOfSync) {
        self.out_of_sync = Some(state);
    }

    /// The current members as (leaf index, member identity): the
    /// BasicCredential identity, for a `did_webvh` leaf the MIMI user URI
    /// its log names ([`crate::didwebvh::mimi_user_uri`]; empty if none),
    /// or for an `x509` leaf the URI SAN its end entity presents (empty if
    /// none), bound to the leaf's key but not validated against a trust
    /// store until [`Member::x509_members`] reports no problem for that
    /// leaf (decision mimid-1wgh.190).
    pub fn members(&self) -> Vec<(u32, Vec<u8>)> {
        self.group
            .members()
            .map(|member| {
                (
                    member.index.u32(),
                    member_identity(self.code_points, &member.credential),
                )
            })
            .collect()
    }

    /// Every current member whose credential is `x509`, its chain
    /// validated against `trust` at `now`, seconds since the UNIX epoch
    /// (RFC 9420 §5.3, §5.3.1). A member whose chain does not validate is
    /// still a member: its problem is reported for the caller to show the
    /// user, never acted on here (decisions mimid-1wgh.189, mimid-1wgh.190).
    /// Its binding to the leaf was checked when it entered the group, so a
    /// leaf that fails to decode here cannot occur; it would be skipped.
    pub fn x509_members(&self, trust: &TrustStore, now: u64) -> Vec<X509Member> {
        self.group
            .members()
            .filter(|member| {
                member.credential.credential_type() == openmls::prelude::CredentialType::X509
            })
            .filter_map(|member| {
                let x509 =
                    X509Credential::from_content(member.credential.serialized_content()).ok()?;
                Some(X509Member {
                    leaf: member.index.u32(),
                    user: x509.user_uri(),
                    end_entity_sha256: x509.end_entity_sha256(),
                    problem: x509.validate(trust, now).err(),
                })
            })
            .collect()
    }

    /// The current members as (leaf index, leaf signature key): the
    /// SignaturePublicKey octets of each leaf, without the length prefix,
    /// which name the client (docs/design/binary-live-stream.md §10).
    pub fn member_signature_keys(&self) -> Vec<(u32, Vec<u8>)> {
        self.group
            .members()
            .map(|member| (member.index.u32(), member.signature_key.clone()))
            .collect()
    }

    /// The current members as (leaf index, leaf HPKE encryption key): the
    /// `encryption_key` octets of each LeafNode (RFC 9420 §7.2), without
    /// the length prefix. A leaf's encryption key is new whenever its
    /// LeafNode is: a join, an external rejoin (§12.4.3.2) or a Commit or
    /// Update that carries a path for it (§7.5, §12.1.2), so a change of
    /// it says that leaf was replaced.
    pub fn member_encryption_keys(&self) -> Vec<(u32, Vec<u8>)> {
        self.group
            .members()
            .map(|member| (member.index.u32(), member.encryption_key.clone()))
            .collect()
    }

    /// The current members whose credential is `did_webvh`, as (leaf index,
    /// SCID), for an identity that uses `did_webvh`
    /// (draft-atwood-mls-didwebvh-credential-01 §Reference Identifiers: the
    /// SCID is the presented identifier). Empty for a BasicCredential
    /// identity.
    pub fn did_webvh_members(&self, identity: &Identity) -> Vec<(u32, String)> {
        let Some(code_points) = identity.did_webvh_code_points() else {
            return Vec::new();
        };
        self.group
            .members()
            .filter_map(|member| {
                didwebvh::scid_of(code_points, &member.credential)
                    .map(|scid| (member.index.u32(), scid))
            })
            .collect()
    }

    /// The current members whose credential is `did_webvh`, as (leaf index,
    /// DID): the `id` of the head DID document of each leaf's log, the DID
    /// string draft-atwood-mls-didwebvh-credential-01 §Reference
    /// Identifiers says applications SHOULD display. Empty for a
    /// BasicCredential identity, as [`Member::did_webvh_members`].
    pub fn did_webvh_member_dids(&self, identity: &Identity) -> Vec<(u32, String)> {
        let Some(code_points) = identity.did_webvh_code_points() else {
            return Vec::new();
        };
        self.group
            .members()
            .filter_map(|member| {
                didwebvh::did_of(code_points, &member.credential)
                    .map(|did| (member.index.u32(), did))
            })
            .collect()
    }

    /// Every current member with what [`Member::members`],
    /// [`Member::member_signature_keys`], [`Member::did_webvh_members`] and
    /// [`Member::did_webvh_member_dids`] each say of it, in leaf order,
    /// reading each `did_webvh` credential once where those would read it
    /// three times (bead mimid-7n7n.24).
    pub fn leaves(&self, identity: &Identity) -> Vec<Leaf> {
        let wanted = identity.did_webvh_code_points();
        self.group
            .members()
            .map(|member| {
                let index = member.index.u32();
                let signature_key = member.signature_key.clone();
                // One decode when the identity and the member read the
                // credential under the same code points, as they do
                // unless the identity changed after this member was made.
                if let Some(code_points) = wanted
                    && self.code_points == wanted
                    && let Some(read) = didwebvh::identifiers_of(code_points, &member.credential)
                {
                    return Leaf {
                        leaf: index,
                        identity: read.user.map(String::into_bytes).unwrap_or_default(),
                        signature_key,
                        scid: read.scid,
                        did: read.did,
                        did_keys: read.did_keys,
                    };
                }
                let read = wanted.and_then(|cp| didwebvh::identifiers_of(cp, &member.credential));
                Leaf {
                    leaf: index,
                    identity: member_identity(self.code_points, &member.credential),
                    signature_key,
                    scid: read.as_ref().and_then(|read| read.scid.clone()),
                    did: read.as_ref().and_then(|read| read.did.clone()),
                    did_keys: read.map(|read| read.did_keys).unwrap_or_default(),
                }
            })
            .collect()
    }

    /// The GroupContext's `did_webvh_heads` record, strictly decoded, or
    /// `None` when the group has none or the identity does not use
    /// `did_webvh`.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::DidWebvh`] if the record does not decode.
    pub fn did_webvh_heads(
        &self,
        identity: &Identity,
    ) -> Result<Option<mls_didwebvh::DidWebvhHeads>, MemberError> {
        match identity.did_webvh_code_points() {
            Some(code_points) => {
                didwebvh::heads(code_points, self.group.extensions()).map_err(MemberError::DidWebvh)
            }
            None => Ok(None),
        }
    }

    /// The current epoch's `epoch_authenticator` (RFC 9420 §8.7).
    pub fn epoch_authenticator(&self) -> &[u8] {
        self.group.epoch_authenticator().as_slice()
    }

    /// `MLS-Exporter(label, context, length)` for the current epoch
    /// (RFC 9420 §8.5).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Export`] if the export fails, for example
    /// after this member was removed.
    pub fn export_secret(
        &self,
        identity: &Identity,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>, MemberError> {
        self.check_identity(identity)?;
        self.group
            .export_secret(identity.provider().crypto(), label, context, length)
            .map_err(|e| MemberError::Export(e.into()))
    }

    /// `SafeExportSecret(component_id)` for the current epoch
    /// (draft-ietf-mls-extensions-11 §4.4), the forward-secure exporter.
    ///
    /// Prefer this to [`Member::export_secret`] for anything a component
    /// keeps or derives from. §4.4 exists because RFC 9420 §8.5 "does not
    /// provide forward security for exported secrets, because the
    /// exporter_secret is not deleted after a secret has been derived":
    /// this one is consumed, and the source key material goes with it.
    ///
    /// The secret belongs to the whole group. Every member can compute
    /// it, so it confines nothing to a subset of the group; see
    /// draft-atwood-mimi-calls §3, where that decides the shape of a
    /// call.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::WrongIdentity`] if `identity` does not own this
    /// member's leaf, [`MemberError::SecretConsumed`] if this component's
    /// secret for the epoch was already consumed, and
    /// [`MemberError::Export`] for any other export failure, for example
    /// after this member was removed or if the group has no Exporter Tree
    /// because it does not carry the extension.
    pub fn safe_export_secret(
        &mut self,
        identity: &Identity,
        component_id: u16,
    ) -> Result<Vec<u8>, MemberError> {
        self.check_identity(identity)?;
        let provider = identity.provider();
        self.group
            .safe_export_secret(provider.crypto(), provider.storage(), component_id)
            .map(|secret| secret.as_slice().to_vec())
            .map_err(|e| match e {
                // §4.4's puncture, told apart from every other failure
                // because it is the one a new epoch fixes: a removed
                // member, a group with no Exporter Tree and a storage
                // failure are all unchanged by one (bead mimid-1wgh.129).
                openmls::prelude::SafeExportSecretError::ApplicationExportTree(
                    openmls::schedule::PprfError::PuncturedInput,
                ) => MemberError::SecretConsumed,
                other => MemberError::Export(other.into()),
            })
    }

    /// The TLS-encoded ratchet tree (RFC 9420 §12.4.3.3), for joiners whose
    /// Welcome has no `ratchet_tree` extension.
    ///
    /// This is the current epoch's tree. It is not the tree to send with a
    /// pending Commit's GroupInfo, which describes the next epoch: use
    /// [`Member::pending_ratchet_tree`] for that. A hub accepts either
    /// without complaint, because it applies the Commit to its own copy of
    /// the tree; the mistake shows only when a joiner uses the tree.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Encode`] if the tree cannot be encoded.
    pub fn ratchet_tree(&self) -> Result<Vec<u8>, MemberError> {
        self.group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|e| MemberError::Encode(e.into()))
    }

    /// The TLS-encoded ratchet tree of the epoch this member's pending
    /// Commit leads to: the tree that goes with that Commit's GroupInfo, for
    /// a CommitBundle whose RatchetTreeOption is `full`
    /// (draft-ietf-mls-ratchet-tree-options-02 §3, protocol-07 §5.3).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Commit`] if no Commit is pending or OpenMLS
    /// cannot build its tree, and [`MemberError::Encode`] if the tree cannot
    /// be encoded.
    pub fn pending_ratchet_tree(&self, identity: &Identity) -> Result<Vec<u8>, MemberError> {
        self.check_identity(identity)?;
        let staged = self
            .group
            .pending_commit()
            .ok_or_else(|| MemberError::Commit("no Commit is pending".into()))?;
        staged
            .export_ratchet_tree(
                identity.provider().crypto(),
                self.group.export_ratchet_tree(),
            )
            .map_err(|e| MemberError::Commit(e.into()))?
            .ok_or_else(|| MemberError::Commit("the pending Commit has no tree".into()))?
            .tls_serialize_detached()
            .map_err(|e| MemberError::Encode(e.into()))
    }

    /// Fails while this member is out of sync.
    fn check_in_sync(&self) -> Result<(), MemberError> {
        match self.out_of_sync {
            Some(_) => Err(MemberError::OutOfSync),
            None => Ok(()),
        }
    }

    /// Marks this member out of sync because of `error`, which refused a
    /// Commit for the current epoch, and returns `error`.
    fn mark_out_of_sync(&mut self, error: MemberError) -> MemberError {
        let mut reason = error.to_string();
        let mut source = std::error::Error::source(&error);
        while let Some(cause) = source {
            reason.push_str(": ");
            reason.push_str(&cause.to_string());
            source = cause.source();
        }
        self.out_of_sync = Some(OutOfSync {
            epoch: self.epoch(),
            reason,
        });
        error
    }

    /// Fails unless `identity` owns this member.
    fn check_identity(&self, identity: &Identity) -> Result<(), MemberError> {
        if self.owner_signature_key == identity.signature_public_key() {
            Ok(())
        } else {
            Err(MemberError::WrongIdentity)
        }
    }

    /// Stages a Commit that carries AppDataUpdate proposals, after `apply`
    /// has resolved them. Any other message is returned unchanged.
    fn resolve<E: Into<ErrorSource>>(
        &self,
        provider: &crate::backend::openmls::Provider,
        processed: ProcessedMessage,
        apply: &mut impl FnMut(
            ComponentId,
            Option<&[u8]>,
            ComponentOp<'_>,
        ) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<ProcessedMessage, MemberError> {
        let ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) = processed.content()
        else {
            return Ok(processed);
        };
        let proposals: Vec<AppDataUpdateProposal> =
            unresolved.app_data_update_proposals().cloned().collect();
        let mut updater = self.group.app_data_dictionary_updater();
        resolve_app_data_updates(&mut updater, &proposals, self.code_points, apply)?;
        let changes = updater.changes();
        self.group
            .resolve_app_data_commit(provider, processed, changes)
            .map_err(|e| MemberError::Process(e.into()))
    }
}

/// The leaf index of `identity`'s existing leaf in the group that
/// `group_info` and `tree` describe: the leaf OpenMLS's external Commit
/// builder removes for a resync, the first with the same signature key.
/// Also checks every other leaf against `required` (mls-extensions-11 §5; decision
/// mimid-krmn.7), so a refused join stores nothing.
///
/// ponytail: OpenMLS exposes neither the staged external Commit nor the
/// leaf positions of a `RatchetTreeIn`, so the GroupInfo and tree, already
/// verified by `build_group`, are loaded again into a throwaway in-memory
/// PublicGroup (never the identity's Store). Ceiling: every external join
/// verifies the tree twice. Upgrade: an OpenMLS accessor for the staged
/// external Commit (an openmls fork change, which needs Mark's approval).
fn inspect_tree(
    crypto: &impl openmls::prelude::OpenMlsCrypto,
    tree: RatchetTreeIn,
    group_info: VerifiableGroupInfo,
    identity: &Identity,
    required: &RequiredLists,
) -> Result<(Option<u32>, Option<mls_didwebvh::DidWebvhHeads>), MemberError> {
    let scratch = OpenMlsRustCrypto::default();
    // RFC 9420 §7.3; decision mimid-1wgh.4.56.
    let (group, _) = PublicGroup::from_external_with_lifetime_policy(
        crypto,
        scratch.storage(),
        tree,
        group_info,
        ProposalStore::new(),
        LeafNodeLifetimePolicy::Skip,
    )
    .map_err(|e| MemberError::Join(e.into()))?;
    let key = identity.signature_public_key();
    let resync = group
        .members()
        .find(|member| member.signature_key == key)
        .map(|member| member.index);
    // The resync's old leaf leaves the group in the Commit, so only the
    // leaves that stay are judged.
    check_tree(&group, required, resync)?;
    // draft-atwood-mls-didwebvh-credential-01 §Rules: the GroupInfo's tree
    // and GroupContext are checked as a Welcome's are; then the tree after
    // the external Commit, which cannot change the record, must satisfy the
    // rules with the record unchanged.
    if let Some(code_points) = identity.did_webvh_code_points() {
        let cache = didwebvh::shared();
        let extensions = group.group_context().extensions();
        let leaves: Vec<&LeafNode> = group
            .members()
            .filter_map(|member| group.leaf(member.index))
            .collect();
        didwebvh::check_join(code_points, cache, extensions, leaves.iter().copied())
            .map_err(MemberError::DidWebvh)?;
        let own = identity.credential_with_key();
        let after = group
            .members()
            .filter(|member| Some(member.index) != resync)
            .filter_map(|member| group.leaf(member.index))
            .map(|leaf| (leaf.signature_key().as_slice(), leaf.credential()))
            .chain(std::iter::once((
                own.signature_key.as_slice(),
                &own.credential,
            )));
        let record = didwebvh::check_external_join(code_points, cache, extensions, after)
            .map_err(MemberError::DidWebvh)?;
        return Ok((resync.map(|index| index.u32()), record));
    }
    Ok((resync.map(|index| index.u32()), None))
}

impl std::fmt::Debug for Member {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The OpenMLS group holds epoch secrets, so it is not printed.
        f.debug_struct("Member")
            .field("group_id", &self.group_id())
            .field("epoch", &self.epoch())
            .field("own_leaf_index", &self.own_leaf_index())
            .field("out_of_sync", &self.out_of_sync.is_some())
            .finish_non_exhaustive()
    }
}

/// Describes a staged Commit, before it is merged. `self_removed` says
/// whether the Commit removes the caller's own leaf.
pub(crate) fn summarize(
    committer: Sender,
    staged: &StagedCommit,
    current: &PublicGroup,
    self_removed: bool,
    code_points: Option<mls_didwebvh::CodePoints>,
) -> CommitSummary {
    let removed_without_app_data_update = code_points
        .map(|code_points| didwebvh::removes_without_app_data_update(code_points, staged, current))
        .unwrap_or_default();
    let added = staged
        .add_proposals()
        .map(|add| {
            member_identity(
                code_points,
                add.add_proposal().key_package().leaf_node().credential(),
            )
        })
        .collect();
    let removed = staged
        .remove_proposals()
        .map(|remove| remove.remove_proposal().removed().u32())
        .collect();
    let committer_leaf = match committer {
        Sender::Member(leaf) => current.leaf(LeafNodeIndex::new(leaf)),
        Sender::NewMemberCommit => staged.update_path_leaf_node(),
        Sender::External(_) | Sender::NewMemberProposal => None,
    };
    let committer_identity =
        committer_leaf.map(|leaf| member_identity(code_points, leaf.credential()));
    let mut components: Vec<ComponentId> = staged
        .app_data_update_proposals()
        .map(|queued| queued.app_data_update_proposal().component_id())
        .collect();
    components.sort_unstable();
    components.dedup();
    CommitSummary {
        committer,
        committer_identity,
        epoch: staged.epoch().as_u64(),
        added,
        removed,
        self_removed,
        components,
        removed_without_app_data_update,
    }
}

/// Errors from the helpers that [`Member`] and
/// [`Observer`](crate::observer::Observer) share. Each converts into the
/// public error variant of the same name.
pub(crate) enum SharedError {
    Encode(ErrorSource),
    UnexpectedMessage,
    InvalidAppDataUpdate(ComponentId),
    AppDataRejected {
        component_id: ComponentId,
        source: ErrorSource,
    },
    InvalidComponentsList {
        component_id: ComponentId,
        source: ErrorSource,
    },
    MissingSafeAadComponent(ComponentId),
    MissingAppComponent(ComponentId),
    ComponentNotListed(ComponentId),
    LeafComponentNotListed(ComponentId),
    X509(X509Error),
    InvalidExternalCommit(&'static str),
}

impl From<SharedError> for MemberError {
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

/// Strictly decodes `data`, the GroupContext data of `component_id`, as a
/// canonical mls-extensions-11 §5 `ComponentsList`.
pub(crate) fn decode_components_list(
    component_id: ComponentId,
    data: &[u8],
) -> Result<Vec<ComponentId>, SharedError> {
    ComponentsList::tls_deserialize_exact(data)
        .map(ComponentsList::into_ids)
        .map_err(|e| SharedError::InvalidComponentsList {
            component_id,
            source: e.into(),
        })
}

/// Checks the leaves of the epoch `staged` leads to against the `safe_aad`
/// and `app_components` lists of its GroupContext (mls-extensions-11 §5):
/// every leaf it adds or updates (Add, Update and the UpdatePath leaf) and,
/// per §5, every member of `current` (the pre-Commit group) that the Commit
/// keeps unchanged (decision mimid-krmn.6). `committer` is the committer's leaf in
/// `current`, if it has one; its UpdatePath leaf replaces it.
///
/// mls-extensions-11 §5 (confirming decision mimid-1wgh.4.45, wg
/// mimid-1wgh.37.39): the rule mirrors RFC 9420 §11.1
/// `required_capabilities`. A leaf's list must name every id in the
/// GroupContext's list except GREASE and unknown ids (§5.2) and the implied
/// 0x0001/0x0002; an absent list is empty. Add, Update and UpdatePath leaves
/// are judged against the pre-Commit GroupContext (decisions mimid-krmn.7,
/// mimid-krmn.9); every member of the resulting epoch against the
/// post-Commit one. The GroupContext lists are decoded strictly and fail
/// closed (INTERPRETATION, decision mimid-1wgh.4.49: -11 is silent).
pub(crate) fn check_staged_leaves(
    staged: &StagedCommit,
    current: &PublicGroup,
    committer: Option<LeafNodeIndex>,
) -> Result<(), SharedError> {
    check_staged_leaves_with_code_points(staged, current, committer, None)
}

/// [`check_staged_leaves`], with the `did_webvh` code points the caller
/// enforces, for the external Commit's Remove check.
pub(crate) fn check_staged_leaves_with_code_points(
    staged: &StagedCommit,
    current: &PublicGroup,
    committer: Option<LeafNodeIndex>,
    code_points: Option<mls_didwebvh::CodePoints>,
) -> Result<(), SharedError> {
    // RFC 9420 §12.2: an external Commit's Remove, and the
    // leaf that replaces it. `committer` is None for an external Commit;
    // every other caller names the committer.
    if committer.is_none() {
        check_external_commit(staged, current, code_points)?;
    }
    // §5, before the Commit: the LeafNodes of Add (KeyPackage) and Update proposals and of
    // the UpdatePath against the GroupContext before the Commit
    // (mls-extensions-11 §5; decisions mimid-krmn.7,
    // mimid-krmn.9).
    let before = required_lists(current.group_context().extensions())?;
    for add in staged.add_proposals() {
        let leaf = add.add_proposal().key_package().leaf_node();
        check_credential(leaf)?;
        check_leaf(leaf.extensions(), &before)?;
    }
    for update in staged.update_proposals() {
        let leaf = update.update_proposal().leaf_node();
        check_credential(leaf)?;
        if let openmls::prelude::Sender::Member(index) = update.sender()
            && let Some(old) = current.leaf(*index)
        {
            check_credential_successor(old, leaf)?;
        }
        check_leaf(leaf.extensions(), &before)?;
    }
    if let Some(leaf) = staged.update_path_leaf_node() {
        check_credential(leaf)?;
        if let Some(old) = committer.and_then(|index| current.leaf(index)) {
            check_credential_successor(old, leaf)?;
        }
        check_leaf(leaf.extensions(), &before)?;
    }

    // §5, after the Commit: every member of the resulting epoch against the GroupContext
    // after the Commit (decision mimid-1wgh.4.49).
    let required = required_lists(staged.group_context().extensions())?;
    for add in staged.add_proposals() {
        check_leaf(
            add.add_proposal().key_package().leaf_node().extensions(),
            &required,
        )?;
    }
    for update in staged.update_proposals() {
        check_leaf(update.update_proposal().leaf_node().extensions(), &required)?;
    }
    if let Some(leaf) = staged.update_path_leaf_node() {
        check_leaf(leaf.extensions(), &required)?;
    }

    // §5, after the Commit: the members the Commit neither removes nor gives a new leaf.
    let mut replaced = BTreeSet::new();
    for queued in staged.queued_proposals() {
        match queued.proposal() {
            Proposal::Remove(remove) => {
                replaced.insert(remove.removed());
            }
            Proposal::Update(_) | Proposal::SelfRemove => {
                if let openmls::prelude::Sender::Member(index) = queued.sender() {
                    replaced.insert(*index);
                }
            }
            _ => {}
        }
    }
    if staged.update_path_leaf_node().is_some() {
        replaced.extend(committer);
    }
    for member in current.members() {
        if replaced.contains(&member.index) {
            continue;
        }
        if let Some(leaf) = current.leaf(member.index) {
            check_leaf(leaf.extensions(), &required)?;
        }
    }
    Ok(())
}

/// The components that a GroupContext requires every leaf to support: the
/// strictly decoded `safe_aad` and `app_components` lists of its
/// `app_data_dictionary`, each empty when absent.
pub(crate) struct RequiredLists {
    pub(crate) safe_aad: Vec<ComponentId>,
    pub(crate) app_components: Vec<ComponentId>,
}

impl RequiredLists {
    /// The required Safe AAD component ids, without GREASE ids and without
    /// app_components and safe_aad, whose support is implied, so that it
    /// names exactly what [`first_unsupported`] checks (decision
    /// mimid-krmn.6).
    pub(crate) fn required_safe_aad(&self) -> Vec<ComponentId> {
        self.safe_aad
            .iter()
            .copied()
            .filter(|id| !COMPONENT_GREASE.contains(id) && ![APP_COMPONENTS, SAFE_AAD].contains(id))
            .collect()
    }

    /// The required app_components ids, filtered as
    /// [`RequiredLists::required_safe_aad`] is, so that it names exactly
    /// what [`first_unsupported`] checks.
    pub(crate) fn required_app_components(&self) -> Vec<ComponentId> {
        self.app_components
            .iter()
            .copied()
            .filter(|id| !COMPONENT_GREASE.contains(id) && ![APP_COMPONENTS, SAFE_AAD].contains(id))
            .collect()
    }
}

/// Decodes the [`RequiredLists`] of the GroupContext `extensions`; a
/// malformed list fails closed (decision mimid-1wgh.4.49).
///
/// It also refuses a GroupContext whose `app_data_dictionary` holds state
/// for a component, other than app_components and safe_aad, that its
/// `app_components` list does not name (mls-extensions-11 §5; decision mimid-krmn.6). Every caller judges a GroupContext
/// through here: group creation, the epoch a Commit leads to, and the
/// GroupContext a joiner receives.
pub(crate) fn required_lists(
    extensions: &Extensions<GroupContext>,
) -> Result<RequiredLists, SharedError> {
    let dictionary = extensions
        .app_data_dictionary()
        .map(AppDataDictionaryExtension::dictionary);
    let required = |component_id| match dictionary.and_then(|d| d.get(&component_id)) {
        Some(data) => decode_components_list(component_id, data),
        None => Ok(Vec::new()),
    };
    let lists = RequiredLists {
        safe_aad: required(SAFE_AAD)?,
        app_components: required(APP_COMPONENTS)?,
    };
    let unlisted = dictionary
        .into_iter()
        .flat_map(|dictionary| dictionary.entries().map(ComponentData::id))
        .find(|id| ![APP_COMPONENTS, SAFE_AAD].contains(id) && !lists.app_components.contains(id));
    match unlisted {
        Some(component_id) => Err(SharedError::ComponentNotListed(component_id)),
        None => Ok(lists),
    }
}

/// Checks every leaf of `group`'s tree against `required`, except the
/// leaf at `skip` (mls-extensions-11 §5: a LeafNode
/// in a group that misses a required component is invalid; decision
/// mimid-krmn.7).
pub(crate) fn check_tree(
    group: &PublicGroup,
    required: &RequiredLists,
    skip: Option<LeafNodeIndex>,
) -> Result<(), SharedError> {
    for member in group.members() {
        if Some(member.index) == skip {
            continue;
        }
        if let Some(leaf) = group.leaf(member.index) {
            check_credential(leaf)?;
            check_leaf(leaf.extensions(), required)?;
        }
    }
    Ok(())
}

/// Checks the LeafNode of a standalone Add (its KeyPackage's) or Update
/// proposal against the GroupContext of `current`, before the proposal is
/// stored (mls-extensions-11 §5; decisions
/// mimid-krmn.7, mimid-krmn.9). Other proposals carry no LeafNode.
pub(crate) fn check_proposal_leaf(
    proposal: &QueuedProposal,
    current: &PublicGroup,
) -> Result<(), SharedError> {
    let leaf = match proposal.proposal() {
        Proposal::Add(add) => add.key_package().leaf_node(),
        Proposal::Update(update) => update.leaf_node(),
        _ => return Ok(()),
    };
    check_credential(leaf)?;
    if let Proposal::Update(_) = proposal.proposal()
        && let openmls::prelude::Sender::Member(index) = proposal.sender()
        && let Some(old) = current.leaf(*index)
    {
        check_credential_successor(old, leaf)?;
    }
    let required = required_lists(current.group_context().extensions())?;
    check_leaf(leaf.extensions(), &required)
}

/// Checks the extensions of one leaf: its own dictionary entries
/// (mls-extensions-11 §5, [`first_unlisted_entry`]), then `required`.
/// Every LeafNode a [`Member`] or [`Observer`](crate::observer::Observer)
/// validates passes through here.
fn check_leaf(
    extensions: &Extensions<LeafNode>,
    required: &RequiredLists,
) -> Result<(), SharedError> {
    if let Some(id) = first_unlisted_entry(extensions) {
        return Err(SharedError::LeafComponentNotListed(id));
    }
    if let Some(id) = first_unsupported(extensions, SAFE_AAD, &required.safe_aad) {
        return Err(SharedError::MissingSafeAadComponent(id));
    }
    if let Some(id) = first_unsupported(extensions, APP_COMPONENTS, &required.app_components) {
        return Err(SharedError::MissingAppComponent(id));
    }
    Ok(())
}

/// The first id in `required` that the `component_id` list of a leaf's
/// `app_data_dictionary` (in `extensions`) does not name. A leaf's list is
/// untrusted input: an absent or malformed one counts as empty. GREASE ids
/// in `required` are skipped (decision mimid-1wgh.4.49), and so are
/// app_components and safe_aad, whose support is implied and whose entries
/// in a list are ignored (mls-extensions-11 §5; decision
/// mimid-krmn.6).
fn first_unsupported(
    extensions: &Extensions<LeafNode>,
    component_id: ComponentId,
    required: &[ComponentId],
) -> Option<ComponentId> {
    let supported = leaf_list(extensions, component_id);
    required.iter().copied().find(|id| {
        !COMPONENT_GREASE.contains(id)
            && ![APP_COMPONENTS, SAFE_AAD].contains(id)
            && !supported.contains(id)
    })
}

/// The ids in the `component_id` list of a leaf's `app_data_dictionary` (in
/// `extensions`). A leaf's list is untrusted input: an absent or malformed
/// one counts as empty.
pub(crate) fn leaf_list(
    extensions: &Extensions<LeafNode>,
    component_id: ComponentId,
) -> BTreeSet<ComponentId> {
    extensions
        .app_data_dictionary()
        .and_then(|extension| extension.dictionary().get(&component_id))
        .and_then(|data| ComponentsList::tls_deserialize_exact(data).ok())
        .map(|list| list.into_ids().into_iter().collect())
        .unwrap_or_default()
}

/// The first component, other than app_components and safe_aad, that a
/// leaf's `app_data_dictionary` (in `extensions`) holds an entry for but
/// the same leaf's `app_components` list does not name. Such a LeafNode is
/// invalid wherever it is validated, including in a KeyPackage
/// (mls-extensions-11 §5). An absent or malformed list counts as empty
/// (§5: "absent ... is equivalent to one with an empty list"). GREASE
/// entries are not exempt: §5.2 says a GREASE entry is listed too.
pub(crate) fn first_unlisted_entry(extensions: &Extensions<LeafNode>) -> Option<ComponentId> {
    let dictionary = extensions.app_data_dictionary()?.dictionary();
    let listed = leaf_list(extensions, APP_COMPONENTS);
    dictionary
        .entries()
        .map(ComponentData::id)
        .find(|id| ![APP_COMPONENTS, SAFE_AAD].contains(id) && !listed.contains(id))
}

/// Applies mls-extensions-11 §4.7 to `proposals` (sorted by component id,
/// in Commit order within a component) and records the resulting
/// dictionary changes in `updater`.
///
/// OpenMLS checks only part of §4.7, so every rule is checked here: a
/// component gets either a single remove, of data that exists, or one or
/// more updates, which `apply` turns into new data.
///
/// For app_components, safe_aad and content_media_types, mimi-mls is the
/// application logic (§5.1) and `apply` is not asked: each update carries
/// the complete new value and must decode as a ComponentsList or a
/// MediaTypeList, the last update in the Commit wins, and a remove deletes
/// the entry (bead mimid-1wgh.4.76.7). With `did_webvh`, so is it for the
/// record component [`CodePoints::heads_component`]: each update's entries
/// replace or add entries by SCID ([`didwebvh::apply_heads_updates`]), and
/// a remove is invalid (decision mimid-1wgh.4.81.33).
///
/// [`CodePoints::heads_component`]: mls_didwebvh::CodePoints::heads_component
pub(crate) fn resolve_app_data_updates<E: Into<ErrorSource>>(
    updater: &mut AppDataDictionaryUpdater<'_>,
    proposals: &[AppDataUpdateProposal],
    did_webvh: Option<mls_didwebvh::CodePoints>,
    apply: &mut impl FnMut(ComponentId, Option<&[u8]>, ComponentOp<'_>) -> Result<Option<Vec<u8>>, E>,
) -> Result<(), SharedError> {
    for group in proposals.chunk_by(|a, b| a.component_id() == b.component_id()) {
        let Some(first) = group.first() else {
            continue;
        };
        let component_id = first.component_id();
        let rejected = |e: E| SharedError::AppDataRejected {
            component_id,
            source: e.into(),
        };
        let updates: Vec<&[u8]> = group
            .iter()
            .filter_map(|proposal| match proposal.operation() {
                AppDataUpdateOperation::Update(update) => Some(update.as_slice()),
                AppDataUpdateOperation::Remove => None,
            })
            .collect();
        let current = updater.old_value(component_id).map(<[u8]>::to_vec);

        if [APP_COMPONENTS, SAFE_AAD, CONTENT_MEDIA_TYPES].contains(&component_id) {
            let decodes = |update: &[u8]| match component_id {
                CONTENT_MEDIA_TYPES => crate::media_type::check_media_type_list(update).is_ok(),
                _ => ComponentsList::tls_deserialize_exact(update).is_ok(),
            };
            match updates.last() {
                Some(last) if updates.len() == group.len() => {
                    if !updates.iter().all(|update| decodes(update)) {
                        return Err(SharedError::InvalidAppDataUpdate(component_id));
                    }
                    updater.set(ComponentData::from_parts(
                        component_id,
                        last.to_vec().into(),
                    ));
                }
                None if group.len() == 1 && current.is_some() => updater.remove(&component_id),
                _ => return Err(SharedError::InvalidAppDataUpdate(component_id)),
            }
            continue;
        }

        // The did_webvh record (decision mimid-1wgh.4.81.33): this crate
        // is its application logic, as it is for the built-ins above. It is
        // never removed.
        if did_webvh.is_some_and(|code_points| code_points.heads_component() == component_id) {
            if updates.len() != group.len() {
                return Err(SharedError::InvalidAppDataUpdate(component_id));
            }
            let new_data = crate::didwebvh::apply_heads_updates(current.as_deref(), &updates)
                .map_err(|e| SharedError::AppDataRejected {
                    component_id,
                    source: e.into(),
                })?;
            updater.set(ComponentData::from_parts(component_id, new_data.into()));
            continue;
        }

        if updates.len() == group.len() {
            match apply(
                component_id,
                current.as_deref(),
                ComponentOp::Update(&updates),
            ) {
                Ok(Some(new_data)) => {
                    updater.set(ComponentData::from_parts(component_id, new_data.into()));
                }
                Ok(None) => return Err(SharedError::InvalidAppDataUpdate(component_id)),
                Err(e) => return Err(rejected(e)),
            }
        } else if group.len() == 1 && current.is_some() {
            match apply(component_id, current.as_deref(), ComponentOp::Remove) {
                Ok(None) => updater.remove(&component_id),
                Ok(Some(_)) => return Err(SharedError::InvalidAppDataUpdate(component_id)),
                Err(e) => return Err(rejected(e)),
            }
        } else {
            // A remove mixed with other proposals, or a remove of a
            // component that has no data.
            return Err(SharedError::InvalidAppDataUpdate(component_id));
        }
    }
    Ok(())
}

/// The leaf of a member sender, or `None` for any other sender.
pub(crate) fn member_leaf(sender: &Sender) -> Option<LeafNodeIndex> {
    match sender {
        Sender::Member(index) => Some(LeafNodeIndex::new(*index)),
        _ => None,
    }
}

/// The RFC 9420 §5.2 ProposalRef of `public`, a PublicMessage proposal
/// sent by a member. The reference hashes the AuthenticatedContent, whose
/// encoding is the PublicMessage without its trailing membership tag
/// behind the wire format; OpenMLS exposes no conversion for it, so the
/// tag is taken off here. The tag is a `MAC<V>` (a `VLBytes`), its length
/// the ciphersuite's hash size.
fn proposal_reference(
    public: &openmls::prelude::PublicMessageIn,
    ciphersuite: Ciphersuite,
    crypto: &impl OpenMlsCrypto,
) -> Result<openmls::ciphersuite::hash_ref::ProposalRef, MemberError> {
    let mut content = public
        .tls_serialize_detached()
        .map_err(|e| MemberError::Encode(e.into()))?;
    let tag_len = VLBytes::new(vec![0; ciphersuite.hash_algorithm().size()]).tls_serialized_len();
    let content_len = content
        .len()
        .checked_sub(tag_len)
        .ok_or(MemberError::UnexpectedMessage)?;
    content.truncate(content_len);
    let mut authenticated = WireFormat::PublicMessage
        .tls_serialize_detached()
        .map_err(|e| MemberError::Encode(e.into()))?;
    authenticated.extend_from_slice(&content);
    make_proposal_ref(&authenticated, ciphersuite, crypto)
        .map_err(|e| MemberError::Process(e.into()))
}

pub(crate) fn convert_sender(sender: &openmls::prelude::Sender) -> Result<Sender, SharedError> {
    Ok(match sender {
        openmls::prelude::Sender::Member(index) => Sender::Member(index.u32()),
        openmls::prelude::Sender::External(index) => {
            // OpenMLS keeps the u32 sender_index private; its TLS encoding
            // is the four big-endian bytes (RFC 9420 §6).
            let bytes: [u8; 4] = index
                .tls_serialize_detached()
                .map_err(|e| SharedError::Encode(e.into()))?
                .try_into()
                .map_err(|_| SharedError::UnexpectedMessage)?;
            Sender::External(u32::from_be_bytes(bytes))
        }
        openmls::prelude::Sender::NewMemberProposal => Sender::NewMemberProposal,
        openmls::prelude::Sender::NewMemberCommit => Sender::NewMemberCommit,
    })
}

/// The identity a member is known by: the BasicCredential identity, or,
/// under `code_points`, the MIMI user URI a `did_webvh` credential's log
/// names (decision mimid-1wgh.4.81.21, [`didwebvh::mimi_user_uri`]); empty
/// for a `did_webvh` credential that names none, and for any other type.
/// The `did_webvh` log is read without verifying it again: it was verified
/// when the leaf entered the group, since the rules are enforced whenever
/// `code_points` is `Some`.
pub(crate) fn member_identity(
    code_points: Option<mls_didwebvh::CodePoints>,
    credential: &Credential,
) -> Vec<u8> {
    if let Some(code_points) = code_points
        && credential.credential_type()
            == openmls::prelude::CredentialType::from(code_points.credential_type())
    {
        return didwebvh::user_uri_of(code_points, credential)
            .map(String::into_bytes)
            .unwrap_or_default();
    }
    presented_identity(credential)
}

/// The BasicCredential identity, or the user URI an `x509` credential's
/// end entity presents ([`X509Credential::user_uri`]; decision
/// mimid-1wgh.187), unverified; empty for any other credential type and
/// for an `x509` credential that names no user.
pub(crate) fn presented_identity(credential: &Credential) -> Vec<u8> {
    if credential.credential_type() == openmls::prelude::CredentialType::X509 {
        return X509Credential::from_content(credential.serialized_content())
            .ok()
            .and_then(|x509| x509.user_uri())
            .map(String::into_bytes)
            .unwrap_or_default();
    }
    BasicCredential::try_from(credential.clone())
        .map(|basic| basic.identity().to_vec())
        .unwrap_or_default()
}

/// RFC 9420 §5.3: an `x509` credential in `leaf` decodes strictly and its
/// end entity's key is the leaf's `signature_key` (decisions
/// mimid-1wgh.190, mimid-1wgh.191). Every LeafNode that enters a group
/// passes through here; one that fails is invalid. Its chain is not
/// validated here: that is reported, not refused ([`Member::x509_members`]).
pub(crate) fn check_credential(leaf: &LeafNode) -> Result<(), SharedError> {
    let credential = leaf.credential();
    if credential.credential_type() != openmls::prelude::CredentialType::X509 {
        return Ok(());
    }
    X509Credential::from_content(credential.serialized_content())
        .and_then(|x509| x509.check_binding(leaf.signature_key().as_slice()))
        .map_err(SharedError::X509)
}

/// RFC 9420 §12.2 for an external Commit: its one Remove,
/// if any, must remove an old leaf of the joiner, and the UpdatePath
/// LeafNode must meet the same criteria as an Update's LeafNode for the
/// removed leaf: the same member identity, the same credential type, the
/// `x509` successor rules (decision mimid-1wgh.192) and the `did_webvh`
/// ones (decision mimid-1wgh.4.81.15). `code_points` are the `did_webvh`
/// code points the caller enforces.
///
/// OpenMLS already refuses more than one inline Remove
/// (`ExternalCommitValidationError::MultipleExternalInitProposals`), and
/// refuses Remove proposals by reference; the count here states the
/// RFC's rule where an application must (RFC 9420 §12.2).
pub(crate) fn check_external_commit(
    staged: &StagedCommit,
    current: &PublicGroup,
    code_points: Option<mls_didwebvh::CodePoints>,
) -> Result<(), SharedError> {
    // RFC 9420 §12.4.3.2: an external Commit has a path.
    let Some(path_leaf) = staged.update_path_leaf_node() else {
        return Ok(());
    };
    let mut removes = staged.remove_proposals();
    let Some(remove) = removes.next() else {
        return Ok(());
    };
    if removes.next().is_some() {
        return Err(SharedError::InvalidExternalCommit(
            "more than one Remove proposal",
        ));
    }
    let removed = remove.remove_proposal().removed();
    let Some(old) = current.leaf(removed) else {
        return Err(SharedError::InvalidExternalCommit(
            "the Remove names a blank leaf",
        ));
    };
    if !is_joiners_old_leaf(code_points, path_leaf, old) {
        return Err(SharedError::InvalidExternalCommit(
            "the Remove is not of the joiner's old leaf",
        ));
    }
    check_credential_successor(old, path_leaf)
}

/// Whether `removed` is an old leaf of the member whose new leaf is
/// `path`: the same MIMI user URI (BasicCredential identity, x509 user URI
/// or `did_webvh` user URI), or, for a `did_webvh` log with no user URI,
/// the same SCID.
fn is_joiners_old_leaf(
    code_points: Option<mls_didwebvh::CodePoints>,
    path: &LeafNode,
    removed: &LeafNode,
) -> bool {
    let path_identity = member_identity(code_points, path.credential());
    let removed_identity = member_identity(code_points, removed.credential());
    if !path_identity.is_empty() && path_identity == removed_identity {
        return true;
    }
    if let Some(code_points) = code_points
        && let (Some(path_scid), Some(removed_scid)) = (
            didwebvh::scid_of(code_points, path.credential()),
            didwebvh::scid_of(code_points, removed.credential()),
        )
    {
        return path_scid == removed_scid;
    }
    false
}

/// RFC 9420 §5.3.1: `new`, an Update or UpdatePath leaf, is a valid
/// successor of `old`, the leaf it replaces, where either is `x509`
/// (decision mimid-1wgh.192).
pub(crate) fn check_credential_successor(
    old: &LeafNode,
    new: &LeafNode,
) -> Result<(), SharedError> {
    let parts = |leaf: &LeafNode| {
        let credential = leaf.credential();
        (
            u16::from(credential.credential_type()),
            credential.serialized_content().to_vec(),
        )
    };
    let (old_type, old_content) = parts(old);
    let (new_type, new_content) = parts(new);
    crate::x509::check_successor((old_type, &old_content), (new_type, &new_content))
        .map_err(SharedError::X509)
}

fn encode(message: &impl Serialize) -> Result<Vec<u8>, MemberError> {
    message
        .tls_serialize_detached()
        .map_err(|e| MemberError::Encode(e.into()))
}

/// The stored `GroupEpochSecrets` as data, for
/// [`Member::forget_later_epochs`]. OpenMLS's own type is private to it;
/// the store keeps it as JSON (`store::JsonCodec`).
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
    pub(super) struct StoredEpochSecrets(serde_json::Value);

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

#[cfg(test)]
mod external_commit_tests {
    use super::*;
    use crate::{KeyPackageKind, Store};

    fn no_components(
        component_id: u16,
        _current: Option<&[u8]>,
        _op: ComponentOp<'_>,
    ) -> Result<Option<Vec<u8>>, ErrorSource> {
        Err(format!("unexpected AppDataUpdate for {component_id:#06x}").into())
    }

    /// RFC 9420 §12.2: an external Commit's list holds at most one Remove.
    /// OpenMLS rejects two inline Removes before it stages an external
    /// Commit, so the shared check is exercised on a staged Commit with
    /// two Removes, as an external Commit's list would reach it.
    #[test]
    fn a_staged_commit_with_two_removes_is_refused() {
        let alice =
            Identity::generate(b"alice", Store::open_in_memory().expect("store")).expect("alice");
        let bob = Identity::generate(b"bob", Store::open_in_memory().expect("store")).expect("bob");
        let carol =
            Identity::generate(b"carol", Store::open_in_memory().expect("store")).expect("carol");
        let mut alice_group = Member::create(&alice, b"room", &[], &[]).expect("create");
        let bob_kp = bob.key_package(KeyPackageKind::OneTime).expect("bob kp");
        let carol_kp = carol
            .key_package(KeyPackageKind::OneTime)
            .expect("carol kp");
        alice_group
            .commit(&alice, &[&bob_kp, &carol_kp], &[], &[], no_components)
            .expect("add bob and carol");
        alice_group.merge_pending_commit(&alice).expect("merge");
        let bob_leaf = alice_group
            .members()
            .into_iter()
            .find(|(_, identity)| identity == b"bob")
            .map(|(index, _)| index)
            .expect("bob's leaf");
        let carol_leaf = alice_group
            .members()
            .into_iter()
            .find(|(_, identity)| identity == b"carol")
            .map(|(index, _)| index)
            .expect("carol's leaf");
        alice_group
            .commit(&alice, &[], &[bob_leaf, carol_leaf], &[], no_components)
            .expect("remove both");
        let staged = alice_group
            .group
            .pending_commit()
            .expect("the Commit is pending");
        let refused = check_staged_leaves(staged, alice_group.group.public_group(), None);
        assert!(
            refused.is_err(),
            "a staged Commit with two Removes must be refused"
        );
    }
}
