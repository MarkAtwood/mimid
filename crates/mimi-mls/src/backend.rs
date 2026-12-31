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
//! `docs/design/mls-backend-interface.md`.
//!
//! # Which backend a build runs on
//!
//! OpenMLS, always. [`OpenMls`] is the only implementation of [`Mls`],
//! and [`crate::DefaultBackend`] names it.
//!
//! Both backends are compiled in every build. [`emls`] (bead
//! mimid-xhtb.3) used to sit behind an `emls` feature, off by default;
//! decision mimid-1wgh.405 made emls the parser for every MLS
//! structure mimid reads, and [`crate::wire`], which reads them, is in
//! every build and cannot be feature gated. So the feature went rather
//! than becoming a lie. Holding both is what that costs, and it was
//! always the shape here: cargo features are additive, so a feature
//! could only ever have added emls beside OpenMLS, never in place of
//! it.
//!
//! A build still cannot run *on* emls, and the reason is not this
//! module: OpenMLS is still named directly by [`crate::wire`]'s
//! codecs, [`crate::label`], the identity module and
//! [`crate::didwebvh`], which are the parts of this crate that are the
//! spec rather than the library and should name no library at all.
//! Bead mimid-xhtb.11.6 moves `wire` over. Until that is done,
//! choosing emls would choose a backend for the group while the codecs
//! and the credential rules around it stayed on OpenMLS.

pub mod openmls;

pub mod emls;

use crate::{
    ComponentId, Connection, Error,
    member::{MemberError, Sender},
    observer::ObserverError,
    store::StoredKeyPackage,
    wire::{KeyPackageRef, ProposalRef},
};

pub use openmls::OpenMls;

pub use emls::Emls;

/// An MLS library this crate can be built on.
///
/// Callers name a backend only to compare two of them: every public type
/// has an alias for the one this build chose, [`crate::Store`] for
/// [`crate::StoreOf`] among them.
pub trait Mls {
    /// The library's own state in the caller's database.
    ///
    /// [`crate::StoreOf`] is parameterized by this and not by the
    /// library, because a store touches nothing else; a library's state
    /// can therefore be implemented and tested without a member.
    type State: MlsState;

    /// The private signature key the library signs with, held by
    /// `crate::IdentityOf` and handed to every operation that signs
    /// ([`Session::signer`]).
    ///
    /// Opaque here: mimid never reads it, because a library that keeps
    /// its keys in a device's secure element has nothing to hand over.
    type Signer;

    /// One group this client is a member of, which
    /// `crate::MemberOf` wraps. (Both arrive with the struct conversion
    /// of stage 2b; they are named here because they are what these two
    /// types exist for.)
    type Member: MlsMember<State = Self::State, Signer = Self::Signer>;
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

/// An `app_data_dictionary` (mls-extensions-11 §5), to be read without
/// knowing whose it is.
///
/// mimid's leaf checks run over this rather than over a leaf, because
/// they run twice over different things: on a leaf the library holds,
/// when a Commit or a proposal arrives, and on the [`LeafSpec`] mimid is
/// about to ask a library to build, before anything is stored. The
/// second is why mimid checks the spec rather than the leaf made from it
/// (docs/design/mls-backend-interface.md §5; bead mimid-xhtb.2): the two
/// carry the same entries, and checking the spec is what keeps a leaf
/// from being encoded and parsed back in order to be checked.
///
/// A malformed dictionary reads as having no entries. That is mimid's
/// rule for a leaf's untrusted list, not a convenience: one member's bad
/// leaf must not become a refusal for the group.
pub trait AppData {
    /// The value of the entry `component_id`, or `None` when there is no
    /// such entry, no dictionary, or one that does not decode.
    fn app_data(&self, component_id: ComponentId) -> Option<&[u8]>;

    /// The `component_id`s of the dictionary, in ascending order; empty
    /// where there is no dictionary or one that does not decode.
    fn app_data_ids(&self) -> Vec<ComponentId>;
}

/// A credential, as its type and its content (RFC 9420 §5.3).
///
/// Separate from [`LeafView`] because mimid reads a credential from two
/// places: a leaf, which is most of them, and the sender of a message it
/// has processed ([`MlsMember::sender_credential`]), which has no leaf to
/// offer. A leaf satisfies this trait, so the did:webvh and X.509 checks
/// take a leaf unchanged.
pub trait CredentialView {
    /// The `credential_type`.
    fn credential_type(&self) -> u16;

    /// The content: the bytes after `credential_type`, as received. For
    /// a `basic` credential this is the `identity<V>` content, for
    /// `x509` the certificate chain, and for `did_webvh` the encoded
    /// credential (draft-atwood-mls-didwebvh-credential-01).
    ///
    /// mimid signs and hashes what it was given, never a re-encoding
    /// (AGENTS.md), so this returns the stored bytes and not a value the
    /// backend rebuilt.
    fn credential_content(&self) -> &[u8];
}

impl CredentialView for (u16, Vec<u8>) {
    fn credential_type(&self) -> u16 {
        self.0
    }

    fn credential_content(&self) -> &[u8] {
        &self.1
    }
}

/// One leaf of a group's ratchet tree, as the backend presents it.
///
/// mimid's leaf policy — the credential checks, the
/// `app_data_dictionary` checks of mls-extensions-11 §5, and the
/// did:webvh group rules — reads leaves through this trait and never
/// names the library's own LeafNode. That is the point of the trait: the
/// four files that hold that policy make 105 references to OpenMLS's
/// `LeafNode` and 99 to its `Credential` against 13 to `MlsGroup`, so
/// the leaf is the interface and the group handle is the small part
/// (`docs/design/mls-backend-interface.md` §5).
///
/// It is used behind `&dyn`, deliberately. A short-lived read-only
/// window over a leaf the library already holds costs one indirect call
/// per question, on a path that also parses X.509 and verifies did:webvh
/// logs, and in exchange mimid's policy stays non-generic. The choice
/// against `Box<dyn Mls>` for the engine itself (§2) was about keeping
/// two engines distinguishable in one build, which this does not touch.
///
/// A leaf's `encryption_key` is deliberately absent, and lives on
/// [`GroupView::encryption_keys`] instead. No caller wants one leaf's
/// key: `Member::member_encryption_keys` reports the set of them and
/// `Observer` compares the set for the uniqueness rule of RFC 9420
/// §7.2, while the one place that deletes a key pair is inside the
/// backend. OpenMLS keeps the octets private on a LeafNode and public
/// in the group's member listing, so the tree is also the only place
/// they can be read without re-encoding a key to read it back, which is
/// what this interface exists to avoid.
///
/// Every method answers from the leaf as received. An implementation
/// neither validates nor normalizes: a malformed `app_data_dictionary`
/// reads as having no entries, because mimid's rule for a leaf's
/// untrusted list is that an absent or malformed one counts as empty
/// (`member::first_unsupported`), and a backend that failed instead
/// would turn one member's bad leaf into a refusal for the group.
pub trait LeafView: AppData + CredentialView {
    /// The leaf's `signature_key` octets (RFC 9420 §7.2).
    fn signature_key(&self) -> &[u8];

    /// Whether the leaf's `capabilities` list `proposal_type`
    /// (RFC 9420 §7.2). mimid asks this of `app_data_update` before a
    /// Commit that changes a record the leaf would have to be able to
    /// propose a change to (mls-extensions-11 §4.7; decision
    /// mimid-1wgh.4.81.37).
    fn supports_proposal_type(&self, proposal_type: u16) -> bool;
}

/// A leaf of the epoch a Commit leads to, with what it replaces.
///
/// These are the `leaves` of a [`StagedView`], and they are the hinge of
/// the whole interface: one call gives mimid the whole tree a Commit
/// would produce, so the backend is the only code that walks a
/// StagedCommit and a PublicGroup, and `didwebvh.rs` and the leaf checks
/// above it read nothing but [`LeafView`].
pub struct ResultingLeaf<'a> {
    /// The leaf.
    pub leaf: &'a dyn LeafView,
    /// Its index before the Commit, for a leaf that was already there,
    /// unchanged or replaced; `None` for one the Commit adds.
    pub index: Option<u32>,
    /// The leaf it replaces, for an Update or UpdatePath leaf.
    pub replaces: Option<&'a dyn LeafView>,
    /// Whether the Commit changes this leaf — adds it, updates it, or
    /// gives it as its UpdatePath leaf — rather than keeping it as it
    /// was.
    pub changed: bool,
}

/// What mimid's rules read out of a Commit that is staged but not yet
/// merged.
///
/// One value rather than a method each, because every caller wants
/// several of these at once and the library computes them from one walk
/// of the Commit: the did:webvh rules want the leaves, the record the
/// Commit sets and the leaves it removes together, and the leaf policy
/// of mls-extensions-11 §5 wants the leaves and the context.
///
/// It describes the Commit alone. A rule that compares the Commit with
/// the group before it — and most do — also takes that group's
/// [`GroupView`], because a leaf the Commit removes is no longer here.
pub struct StagedView<'a> {
    /// The leaves of the epoch the Commit leads to, with what each
    /// replaces.
    pub leaves: Vec<ResultingLeaf<'a>>,
    /// The leaf indices the Commit's Remove proposals take out, as they
    /// were before it. A SelfRemove is not one of these.
    pub removes: Vec<u32>,
    /// The AppDataUpdates the Commit carries, by component, in ascending
    /// component order (mls-extensions-11 §4.7). mimid applies them: the
    /// library reports them and changes nothing.
    pub app_data: Vec<(ComponentId, AppDataOp)>,
    /// The GroupContext the Commit leads to.
    pub context: &'a dyn ContextView,
    /// The epoch the Commit leads to (RFC 9420 §8.1).
    pub epoch: u64,
    /// Whether the Commit removes the reader's own leaf. Always false
    /// for a reader that has none, such as an observer following a
    /// group it is not in.
    pub self_removed: bool,
    /// The leaves of the Commit's Add proposals, in the order it holds
    /// them (RFC 9420 §12.1.1).
    ///
    /// Not the same as the leaves of `leaves` that have no index: an
    /// external Commit's joiner has no Add proposal, and its leaf
    /// arrives as `path_leaf` (§12.4.3.2).
    pub adds: Vec<&'a dyn LeafView>,
    /// The Commit's UpdatePath leaf, when it carries a path (§12.4.2).
    pub path_leaf: Option<&'a dyn LeafView>,
}

/// What the caller holds open while a backend works.
///
/// Every operation that reads or writes the library's state takes one of
/// these rather than four arguments, and it is the whole of what
/// [`MlsState`] promises: the caller's connection, with whatever
/// transaction the caller has open on it, the owner whose rows the call
/// is scoped to, and the signing key for an operation that signs.
///
/// It is a borrowed bundle and never stored, so a backend cannot keep a
/// connection past the call that was given one.
/// A verified Welcome, before the library has stored anything.
///
/// What [`MlsMember::join_welcome`] hands its `check`: the group the
/// Welcome admits this member to, as mimid must judge it *before* it
/// exists on disk. Decision mimid-krmn.10: a group mimid refuses is
/// never stored, so there is no state to undo and no half-joined group
/// to find after a crash.
pub struct WelcomeView<'a> {
    /// The GroupContext the Welcome carries.
    pub context: &'a dyn ContextView,
    /// The group's id (RFC 9420 §8.1).
    pub group_id: &'a [u8],
    /// The epoch the Welcome admits this member at.
    pub epoch: u64,
    /// Every leaf of the ratchet tree, verified against the signed
    /// GroupInfo, in leaf order.
    pub leaves: Vec<&'a dyn LeafView>,
    /// The leaf that signed the GroupInfo: whoever invited this member
    /// (RFC 9420 §12.4.3.1).
    pub inviter: &'a dyn LeafView,
}

/// The group a GroupInfo describes, before an external Commit joins it.
///
/// What [`MlsMember::join_external`] hands its `plan`, after the
/// library has verified the GroupInfo's signature and the tree against
/// it, and before anything is built or stored.
///
/// `plan`, not `check`, because this one answers: an external Commit
/// may carry AppDataUpdates (mls-extensions-11 §4.7), and mimid adds
/// some of its own that the caller never asked for — the did:webvh
/// record a joining device must set. So the closure returns the
/// proposals to add, not just a verdict.
pub struct ExternalJoinView<'a> {
    /// The GroupContext the GroupInfo carries, verified.
    pub context: &'a dyn ContextView,
    /// The group's id (RFC 9420 §8.1).
    pub group_id: &'a [u8],
    /// The epoch the GroupInfo describes, which the Commit leaves.
    pub epoch: u64,
    /// The tree the GroupInfo describes, each leaf with its index.
    pub leaves: Vec<(u32, &'a dyn LeafView)>,
    /// An earlier leaf of this same joiner, found by its signature
    /// key: the one leaf an external Commit may remove (RFC 9420
    /// §12.2). `None` when the joiner is not already in the tree.
    pub resync: Option<u32>,
}

/// A GroupContext, as mimid's policy checks read it.
///
/// A group's own context, the context a staged Commit leads to and the
/// context of a GroupInfo a joiner is checking all answer this, and only
/// one of the three has a tree: that is why it is not part of
/// [`GroupView`], which adds the tree to it.
///
/// The [`AppData`] it carries is the GroupContext's
/// `app_data_dictionary` (mls-extensions-11 §4.6), not any leaf's.
pub trait ContextView: AppData {
    /// The `external_senders` extension's entries (RFC 9420 §12.1.8.1),
    /// each TLS-encoded as an `ExternalSender`; empty when the context
    /// carries no such extension.
    ///
    /// Encoded rather than taken apart because OpenMLS keeps an
    /// `ExternalSender`'s credential and signature key private, so for
    /// the backend mimid ships the bytes are the whole of what can be
    /// handed over, and mimid reads the credential type out of them
    /// (`didwebvh::external_sender_credential_type`). An entry the
    /// library cannot encode is left out, which is what an entry mimid
    /// cannot parse already came to.
    ///
    /// Not every library: emls's `ExternalSender` has a public
    /// `signature_key` and `credential` (the emls agent, 2026-12-31;
    /// `emls/src/messages/extension.rs:147`). This doc said that MLS
    /// libraries in general keep them private, and that was OpenMLS's
    /// restriction carried across untested. The encoded shape is kept
    /// anyway, because one trait serves both backends and the OpenMLS
    /// one cannot offer the parts — but it is now a choice, not a
    /// limit. Bead mimid-xhtb.3.4.1's successor may take the parts
    /// once OpenMLS is gone.
    ///
    /// These bytes are never signed or hashed. Their one production
    /// reader takes a credential type code out of them, so a backend
    /// that re-encodes rather than retaining what it received is sound
    /// here, which is not true of
    /// [`CredentialView::credential_content`].
    fn external_senders(&self) -> Vec<Vec<u8>>;

    /// The body of the GroupContext extension `extension_type`, as
    /// received, for an extension mimid encodes itself
    /// ([`GroupSpec::extensions`]); `None` when the context has none.
    fn group_extension(&self, extension_type: u16) -> Option<&[u8]>;
}

/// A group's tree and GroupContext, as mimid's policy checks read them.
///
/// Everything mimid checks about a group it reaches through here: the
/// leaf checks of mls-extensions-11 §5, the did:webvh group consistency
/// rules, and the X.509 credential rules. That is a small surface —
/// a leaf by index, the leaves, the GroupContext's dictionary and one
/// extension body — because the checks are about leaves and the
/// context, and the rest of a group is the library's business.
///
/// Separate from [`MlsMember`] because three different things have one:
/// the group a member holds, the group an observer follows without
/// being in it ([`crate::observer::Observer`]), and the tree a joiner
/// checks before it is a member. A check written against this runs over
/// all three.
pub trait GroupView: ContextView {
    /// The leaf at `index`, or `None` for a blank or out-of-range one.
    fn leaf(&self, index: u32) -> Option<&dyn LeafView>;

    /// Every leaf in the tree with its index, in ascending index order,
    /// blanks left out.
    ///
    /// One method for what mimid presents half a dozen ways: the member
    /// list, the signature keys, the did:webvh members and the X.509
    /// members are all this, read differently, and reading them is
    /// mimid's own code.
    fn leaves(&self) -> Vec<(u32, &dyn LeafView)>;

    /// Each leaf's HPKE `encryption_key` octets with its index, in
    /// ascending index order, blanks left out (RFC 9420 §7.2).
    ///
    /// Here and not on [`LeafView`] for two reasons. A library may hold
    /// the key as an opaque handle on a leaf and the octets only in its
    /// member listing, as OpenMLS does, so the tree is where they can be
    /// read; and no caller wants one leaf's key, only the set of them.
    ///
    /// The octets, not a hash of them, because the one caller persists
    /// what it reads and compares it after a restart: a leaf's
    /// encryption key is new whenever its LeafNode is — a join, an
    /// external rejoin (§12.4.3.2), or a Commit or Update carrying a
    /// path for it (§7.5, §12.1.2) — so an unfamiliar key means that
    /// leaf was replaced. A token minted per process would say every
    /// leaf changed on every restart.
    fn encryption_keys(&self) -> Vec<(u32, Vec<u8>)>;
}

pub struct Session<'a, S, K> {
    /// The library's state, as [`MlsState::open`] returned it.
    pub state: &'a S,
    /// The caller's connection, inside the caller's transaction.
    pub connection: &'a Connection,
    /// Whose rows this call may touch.
    pub owner: &'a [u8],
    /// The key this member signs with.
    pub signer: &'a K,
}

/// What an observer works through: a [`Session`] with no signing key,
/// because an observer holds none. It reads a group and validates what
/// others send; it never signs (`observer.rs`).
pub type Watch<'a, S> = Session<'a, S, ()>;

/// A non-member's view of one MLS group, as the hub and followers keep
/// it: the ratchet tree, the GroupContext and the cached proposals, and
/// no secrets (RFC 9420 §12.4.3.2 calls this the public state).
///
/// Its errors are [`ObserverError`], as a member's are [`MemberError`]:
/// the two roles refuse different things, and a shared vocabulary would
/// have to carry a member's Commit and send failures into code that
/// cannot reach them.
///
/// Read through [`GroupView`], as a member's group is: everything the
/// rules ask of a tree and a context is the same question here, so
/// there is no second set of readers. What this trait adds is what only
/// a non-member does — build from a GroupInfo, and validate without
/// being able to decrypt.
pub trait MlsObserver: Sized {
    /// The library's state ([`MlsState`]).
    type State;
    /// A message this observer has validated, not yet applied. Same
    /// role as [`MlsMember::Processed`].
    type Processed;
    /// A Commit this observer has staged, not yet applied.
    type Staged;

    /// Builds the group `group_info` describes, from `ratchet_tree` or
    /// the GroupInfo's own `ratchet_tree` extension, and stores it.
    ///
    /// `check` sees the group before it is kept, and a refusal leaves
    /// nothing stored (decision mimid-krmn.10). A library that must
    /// write before it can expose the tree is free to write and then
    /// delete; what the caller is promised is the end state, not how it
    /// is reached.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Decode`] if `group_info` or
    /// `ratchet_tree` does not decode,
    /// [`ObserverError::UnexpectedMessage`] if the message is not a
    /// GroupInfo, [`ObserverError::MissingRatchetTree`] if neither
    /// source has a tree, [`ObserverError::InvalidGroupInfo`] if the
    /// GroupInfo does not verify against the tree, and whatever
    /// `check` returns.
    fn from_group_info<T>(
        watch: Watch<'_, Self::State>,
        group_info: &[u8],
        ratchet_tree: Option<&[u8]>,
        check: impl FnOnce(&dyn GroupView) -> Result<T, ObserverError>,
    ) -> Result<(Self, T), ObserverError>;

    /// The group as the rules read it.
    fn group(&self) -> &dyn GroupView;

    /// The current GroupContext's `group_id` (RFC 9420 §8.1).
    fn group_id(&self) -> &[u8];

    /// The current GroupContext's `epoch` (RFC 9420 §8.1).
    fn epoch(&self) -> u64;

    /// The TLS-encoded `confirmation_tag` of the current epoch (RFC
    /// 9420 §8.1), as it appears in a GroupInfo's signed content.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Encode`] if the tag does not encode.
    fn confirmation_tag(&self) -> Result<Vec<u8>, ObserverError>;

    /// The TLS-encoded GroupContext of the current epoch (RFC 9420
    /// §8.1).
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Encode`] if the context does not
    /// encode.
    fn group_context(&self) -> Result<Vec<u8>, ObserverError>;

    /// The TLS-encoded ratchet tree of the current epoch (RFC 9420
    /// §12.4.3.3).
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Encode`] if the tree does not encode.
    fn ratchet_tree(&self) -> Result<Vec<u8>, ObserverError>;

    /// Validates `message`, a PublicMessage or, with `receiver`, a
    /// SemiPrivateMessage (semiprivatemessage-08 §3.3), against the
    /// current epoch. Nothing is applied.
    ///
    /// `resolve` settles a Commit's AppDataUpdates, as
    /// [`MlsMember::process`]'s does; it is not called for a message
    /// that carries none.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Decode`] if `message` does not decode,
    /// [`ObserverError::UnexpectedMessage`] for any other body or a
    /// SemiPrivateMessage with no key, [`ObserverError::Process`] if
    /// the library refuses it, and whatever `resolve` returns.
    fn process(
        &mut self,
        watch: Watch<'_, Self::State>,
        message: &[u8],
        receiver: Option<ExternalReceiver<'_>>,
        resolve: impl FnOnce(&[(ComponentId, AppDataOp)]) -> Result<Resolved, ObserverError>,
    ) -> Result<Self::Processed, ObserverError>;

    /// Who sent `processed`, as the library authenticated it.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::UnexpectedMessage`] if the sender is
    /// one this group cannot have.
    fn sender(&self, processed: &Self::Processed) -> Result<Sender, ObserverError>;

    /// `processed`'s SafeAAD components (mls-extensions-11 §4.9), or
    /// `None` if it carries none.
    fn safe_aad(&self, processed: &Self::Processed) -> Option<Vec<(ComponentId, Vec<u8>)>>;

    /// What `processed` turned out to be.
    fn content(&self, processed: Self::Processed) -> ProcessedContent<Self::Staged>;

    /// `staged` as the rules read it, against the current epoch.
    fn staged_view<'a>(
        &'a self,
        staged: &'a Self::Staged,
        committer: Option<u32>,
    ) -> StagedView<'a>;

    /// The leaf index an external Commit's sender joined at.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Process`] if `staged` is not an
    /// external Commit.
    fn external_commit_sender(&self, staged: &Self::Staged) -> Result<u32, ObserverError>;

    /// `processed` as a proposal, or `None` if it is not one. Read
    /// before anything is stored, as [`MlsMember::proposal`] is.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Encode`] if its reference cannot be
    /// computed.
    fn proposal<'a>(
        &self,
        processed: &'a Self::Processed,
    ) -> Result<Option<CachedProposal<'a>>, ObserverError>;

    /// The proposals `staged` covers, inline and by reference, in the
    /// Commit's own order.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Encode`] if a reference cannot be
    /// computed.
    fn staged_proposals<'a>(
        &self,
        staged: &'a Self::Staged,
    ) -> Result<Vec<CachedProposal<'a>>, ObserverError>;

    /// Stores `proposal` for a later Commit to include by reference.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Merge`] if the store refuses it.
    fn store_proposal(
        &mut self,
        watch: Watch<'_, Self::State>,
        proposal: Self::Processed,
    ) -> Result<(), ObserverError>;

    /// Calls `read` with the proposals stored against the current
    /// epoch, in the order they arrived (decision mimid-1wgh.4.65).
    ///
    /// A callback, not a returned list, because a library may hold
    /// these in its store rather than in the group: it reads them into
    /// memory for the call, and the views borrow from that.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Merge`] if the store cannot be read,
    /// [`ObserverError::Encode`] if a proposal reference cannot be
    /// computed, and whatever `read` returns.
    fn cached_proposals<T>(
        &self,
        watch: Watch<'_, Self::State>,
        read: impl FnOnce(&[CachedProposal<'_>]) -> Result<T, ObserverError>,
    ) -> Result<T, ObserverError>;

    /// Applies `staged`, moving the group to the next epoch.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::Merge`] if the library or the store
    /// refuses it.
    fn merge_staged(
        &mut self,
        watch: Watch<'_, Self::State>,
        staged: Self::Staged,
    ) -> Result<(), ObserverError>;

    /// Builds and signs `proposal` as a PublicMessage of the current
    /// epoch, from the external sender it names (RFC 9420 §12.1.8.1),
    /// and returns it TLS-encoded as an `MLSMessage`.
    ///
    /// The one thing an observer does that signs, which is why the key
    /// arrives in the spec rather than in a [`Watch`]: [`Watch`] is a
    /// [`Session`] whose signer is `()`, because the role holds no key
    /// of its own. Nothing is stored either, so no state is touched at
    /// all; a caller that wants the proposal cached feeds the message
    /// back through [`Self::process`] and [`Self::store_proposal`].
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::InvalidAppDataUpdate`] if the operation
    /// is not one proposal's
    /// ([`ExternalProposalKind::AppDataUpdate`]),
    /// [`ObserverError::Propose`] if the library refuses the proposal
    /// or cannot sign it, and [`ObserverError::Encode`] if the message
    /// cannot be encoded.
    fn external_proposal(
        &self,
        proposal: &ExternalProposalSpec<'_>,
    ) -> Result<Vec<u8>, ObserverError>;
}

/// The key an external receiver reads a SemiPrivateMessage with
/// (semiprivatemessage-08 §3.3).
pub struct ExternalReceiver<'a> {
    /// Which external receiver this is: the hash reference the group
    /// lists it under.
    pub reference: &'a [u8],
    /// Its HPKE private key.
    pub private_key: &'a [u8],
}

/// What a backend holds for a Commit of this member's own that was
/// built and not merged.
///
/// A Commit's UpdatePath is encrypted to the *other* members and never
/// to the committer, so a member applies its own Commit only from
/// secrets it kept when it built it. A backend that keeps those
/// secrets over a reload can reach the Commit's epoch; one that kept
/// nothing cannot, by any route. That is why there are three states
/// here and not two (decision mimid-1wgh.391).
///
/// OpenMLS only ever reports [`Self::None`] or [`Self::Staged`]: it
/// keeps the staged Commit itself, in storage, so a reload finds it
/// whole. [`Self::EchoOnly`] is for a backend that persists the
/// Commit's secrets without the staged next epoch, which is what emls
/// does: its `UnmergedCommit` holds the confirmation tag, the seed and
/// the echo key, enough to follow the Commit back and no more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingCommit {
    /// No Commit of this member's own is waiting.
    None,
    /// A staged Commit with the next epoch it leads to: it can be read
    /// ([`MlsMember::pending_view`]), its tree built
    /// ([`MlsMember::pending_ratchet_tree`]) and it can be merged
    /// ([`MlsMember::merge_pending_commit`]).
    Staged,
    /// The Commit's secrets without its staged next epoch: enough to
    /// reach that epoch by processing the delivery service's echo of
    /// the Commit through [`MlsMember::process`], and nothing else.
    ///
    /// [`MlsMember::pending_view`] is `None` here,
    /// [`MlsMember::pending_ratchet_tree`] refuses and
    /// [`MlsMember::merge_pending_commit`] refuses. A Commit in this
    /// state is still unmerged, so a caller that refuses to build a
    /// second Commit while one waits must refuse here too (bead
    /// mimid-hehk.90).
    EchoOnly,
}

impl PendingCommit {
    /// Whether a Commit of this member's own is waiting, in either
    /// state: what a caller asks before building another one.
    #[must_use]
    pub fn is_waiting(self) -> bool {
        self != Self::None
    }

    /// Whether the waiting Commit can be merged here, rather than
    /// reached by its echo: what a caller asks before merging.
    #[must_use]
    pub fn is_mergeable(self) -> bool {
        self == Self::Staged
    }
}

/// What mimid asks a library to send as an external sender
/// ([`MlsObserver::external_proposal`]).
///
/// mimid reads the `external_senders` entry out of the GroupContext and
/// builds the `authenticated_data` itself, so what the library adds is
/// the framing and the signature: a PublicMessage of the current epoch
/// whose `sender` is `external(sender_index)` (RFC 9420 §6.1,
/// §12.1.8.1).
pub struct ExternalProposalSpec<'a> {
    /// Which `external_senders` entry sends it: its index in the
    /// GroupContext extension (RFC 9420 §12.1.8.1).
    pub sender_index: u32,
    /// That entry's private signature key, which mimid holds for the
    /// sender it is acting as.
    ///
    /// Octets, and not the [`MlsMember::Signer`] a member signs
    /// through: an external sender's key reaches mimid from its own
    /// configuration and never passes through a library, so there is no
    /// library value to hand over. The backend builds its own key type
    /// from the pair.
    pub private_key: &'a [u8],
    /// That entry's `signature_key`, as the GroupContext lists it.
    ///
    /// mimid passes the public half rather than letting the library
    /// read it back out of the group, because the library is given the
    /// index and mimid is the side that has already resolved it: a
    /// library that looked it up again could resolve it differently,
    /// and the signature would then claim a sender mimid did not mean.
    pub public_key: &'a [u8],
    /// The proposal's `authenticated_data` (RFC 9420 §6.1): an empty
    /// SafeAAD struct where the group carries the `safe_aad` component
    /// and empty where it does not (mls-extensions-11 §4.9). mimid
    /// builds every SafeAAD it sends.
    pub authenticated_data: &'a [u8],
    /// What it proposes.
    pub proposal: ExternalProposalKind<'a>,
}

/// A proposal mimid sends as an external sender
/// ([`ExternalProposalSpec`]).
///
/// RFC 9420 §12.1.8.1 lets an external sender send Add, Remove, PSK,
/// ReInit and GroupContextExtensions, and mls-extensions-11 §4.7 adds
/// AppDataUpdate. mimid sends the two below: a Remove, for a hub taking
/// a user out for its operator (decision mimid-1wgh.6.46 as amended
/// 2026-11-15), and an AppDataUpdate, for a hub changing a room
/// component (decision mimid-1wgh.4.21).
pub enum ExternalProposalKind<'a> {
    /// RFC 9420 §12.1.3: remove the member at this leaf index.
    Remove(u32),
    /// mls-extensions-11 §4.7: change one component's data.
    ///
    /// One proposal's operation, as [`ProposalSpec::app_updates`] holds
    /// one per component: an [`AppDataOp::Update`] carries exactly one
    /// update, and an [`AppDataOp::Conflict`] is not something to send.
    AppDataUpdate(ComponentId, &'a AppDataOp),
}

/// What mimid asks a library to put in a leaf (RFC 9420 §7.2).
///
/// The library materializes the leaf from this and mimid never names the
/// result: the alternative, mimid encoding a leaf and the library parsing
/// it back, would make every check re-read what mimid just wrote
/// (`docs/design/mls-backend-interface.md` §5).
///
/// mimid checks this spec against the group's required lists before the
/// call, rather than checking the leaf the library built from it. The
/// spec is the dictionary mimid intends, so the two carry the same
/// information, and checking the spec is what keeps the round trip out.
pub struct LeafSpec<'a> {
    /// The leaf credential's `credential_type` (RFC 9420 §5.3).
    pub credential_type: u16,
    /// The leaf credential's content, which mimid encoded: a `basic`
    /// credential's `identity<V>` content, an `x509` chain, or a
    /// `did_webvh` credential.
    pub credential_content: &'a [u8],
    /// `capabilities.ciphersuites` (RFC 9420 §7.2), as §17.1 code
    /// points.
    pub ciphersuites: &'a [u16],
    /// `capabilities.credentials`, the credential types this leaf's
    /// owner can validate, including its own.
    pub credential_types: &'a [u16],
    /// `capabilities.proposals`, the proposal types it understands.
    pub proposal_types: &'a [u16],
    /// `capabilities.extensions`, the extension types it understands.
    pub extension_types: &'a [u16],
    /// The leaf's `app_data_dictionary` entries (mls-extensions-11 §5),
    /// in ascending `component_id` order and without duplicates. mimid
    /// builds the `app_components` and `safe_aad` lists among them, so
    /// the library adds nothing of its own here.
    pub app_data: &'a [(ComponentId, Vec<u8>)],
    /// Whether to scatter GREASE values through the capability lists
    /// (RFC 9420 §13.2), so that peers who ignore unknown values are
    /// distinguishable from peers who reject them.
    ///
    /// The lists above already hold whatever GREASE ids mimid chose
    /// itself; this asks the library for its own, which is the one piece
    /// of a leaf mimid does not want to be the only source of. A library
    /// that has no GREASE of its own satisfies this by leaving the lists
    /// as they are: the interface asks for GREASE, not for a particular
    /// value.
    pub grease: bool,
}

/// The value of `entries`' entry `component_id`.
fn entry(entries: &[(ComponentId, Vec<u8>)], component_id: ComponentId) -> Option<&[u8]> {
    entries
        .iter()
        .find(|(id, _)| *id == component_id)
        .map(|(_, data)| data.as_slice())
}

/// `entries`' ids, ascending.
fn entry_ids(entries: &[(ComponentId, Vec<u8>)]) -> Vec<ComponentId> {
    let mut ids: Vec<ComponentId> = entries.iter().map(|(id, _)| *id).collect();
    ids.sort_unstable();
    ids
}

/// The entries themselves, so that mimid can check a dictionary it has
/// built before handing it to a library. On `Vec` and not `[_]` because
/// only a sized type coerces to `&dyn AppData`.
impl AppData for Vec<(ComponentId, Vec<u8>)> {
    fn app_data(&self, component_id: ComponentId) -> Option<&[u8]> {
        entry(self, component_id)
    }

    fn app_data_ids(&self) -> Vec<ComponentId> {
        entry_ids(self)
    }
}

impl AppData for LeafSpec<'_> {
    fn app_data(&self, component_id: ComponentId) -> Option<&[u8]> {
        entry(self.app_data, component_id)
    }

    fn app_data_ids(&self) -> Vec<ComponentId> {
        entry_ids(self.app_data)
    }
}

/// What mimid asks a library to put in a new group's GroupContext.
pub struct GroupSpec<'a> {
    /// The `group_id` (RFC 9420 §8.1).
    pub group_id: &'a [u8],
    /// The `external_senders` extension (RFC 9420 §12.1.8.1), each a
    /// signature key with the credential that authorizes it, as
    /// `(credential_type, credential_content, signature_key)`.
    pub external_senders: &'a [(u16, Vec<u8>, Vec<u8>)],
    /// The GroupContext's `app_data_dictionary` entries
    /// (mls-extensions-11 §5), in ascending order and without
    /// duplicates.
    pub app_data: &'a [(ComponentId, Vec<u8>)],
    /// GroupContext extensions mimid encodes itself, as
    /// `(extension_type, body)`: today the `required_wire_formats`
    /// extension (ratchet-tree-options-02). The library stores and
    /// round-trips each one without reading it, which is what
    /// AGENTS.md requires of an unknown GroupContext extension.
    pub extensions: &'a [(u16, Vec<u8>)],
    /// This member's own leaf.
    pub leaf: LeafSpec<'a>,
}

/// The messages a Commit produced, each a TLS-encoded `MLSMessage`.
///
/// The Commit it describes is pending until
/// [`MlsMember::merge_pending_commit`]: nothing here is applied to the
/// group.
pub struct Committed {
    /// The Commit, as a PublicMessage.
    pub commit: Vec<u8>,
    /// The Welcome for the members the Commit adds, if it adds any.
    pub welcome: Option<Vec<u8>>,
    /// The signed GroupInfo for the epoch the Commit leads to
    /// (RFC 9420 §12.4.3).
    pub group_info: Vec<u8>,
}

/// One AppDataUpdate a Commit carries for a component
/// (mls-extensions-11 §4.7), as the backend read it from the Commit's
/// proposals.
#[derive(Clone)]
pub enum AppDataOp {
    /// The `update` fields of the component's update proposals, in the
    /// order the Commit holds them.
    Update(Vec<Vec<u8>>),
    /// The component's single remove proposal.
    Remove,
    /// A combination mls-extensions-11 §4.7 forbids: a remove together
    /// with any other proposal for the same component, or more than one
    /// remove. Carried as its own case rather than dropped, because the
    /// Commit must be refused, not quietly reduced to its last proposal.
    Conflict,
}

impl AppDataOp {
    /// Gathers one proposal per item, in the Commit's order, into one
    /// operation per component, keyed by component id.
    ///
    /// Each item is a component and the single proposal for it:
    /// `Update` with exactly one update, or `Remove`. Several updates
    /// for one component become one [`AppDataOp::Update`] in that
    /// order (mls-extensions-11 §4.7); anything else that repeats a
    /// component becomes [`AppDataOp::Conflict`].
    pub fn merge(
        proposals: impl IntoIterator<Item = (ComponentId, Self)>,
    ) -> Vec<(ComponentId, Self)> {
        use std::collections::btree_map::{BTreeMap, Entry};
        let mut by_component: BTreeMap<ComponentId, Self> = BTreeMap::new();
        for (component_id, op) in proposals {
            match (by_component.entry(component_id), op) {
                (Entry::Vacant(entry), op) => {
                    entry.insert(op);
                }
                (Entry::Occupied(mut entry), Self::Update(mut more))
                    if matches!(entry.get(), Self::Update(_)) =>
                {
                    if let Self::Update(updates) = entry.get_mut() {
                        updates.append(&mut more);
                    }
                }
                (Entry::Occupied(mut entry), _) => {
                    entry.insert(Self::Conflict);
                }
            }
        }
        by_component.into_iter().collect()
    }
}

/// What an incoming message turned out to be, once the library has
/// decrypted and authenticated it but before anything is applied.
pub enum ProcessedContent<S> {
    /// Decrypted application data. Its SafeAAD is read separately
    /// ([`MlsMember::safe_aad`]), because mimid checks that before it
    /// looks at the content.
    Application(Vec<u8>),
    /// A proposal, which [`MlsMember::store_proposal`] keeps for a later
    /// Commit if mimid accepts it.
    Proposal,
    /// A Commit, staged and not applied: mimid checks it through
    /// [`MlsMember::staged_view`] and then merges it with
    /// [`MlsMember::merge_staged`] or drops it.
    Commit(S),
    /// A PrivateMessage this member sent itself, which it cannot decrypt
    /// and needs no action on.
    OwnMessage,
}

/// What mimid makes of the AppDataUpdates a Commit carries: the new
/// state of each component, `None` where the Commit removes it.
///
/// The library asks for this in the middle of building or applying a
/// Commit, because the resulting dictionary is part of the Commit and
/// mimid is the only side that can compute it: mls-extensions-11 §4.7's
/// rules are mimid's (a component gets either one remove of data that
/// exists or one or more updates), and the new value comes from the
/// caller's own `apply` closure, which borrows the caller's state and
/// cannot be a registry of `'static` handlers. So the library reports
/// the proposals it is about to commit, mimid answers with the result,
/// and the library stores that. Nothing of §4.7 is checked by the
/// library.
pub type Resolved = Vec<(ComponentId, Option<Vec<u8>>)>;

/// A group as one member holds it: the library's side of
/// [`crate::member::Member`].
///
/// mimid's own policy is not here and does not belong here. What a room
/// requires, which credentials are acceptable, what a leaf must list, the
/// did:webvh rules, the order cached proposals commit in: all of that
/// stays in `member.rs`, and this trait is what that code calls to make
/// the library act. The split was drawn from the call sites rather than
/// from the public API, and it is written out in
/// `docs/design/mls-backend-interface.md` §5.
///
/// Leaves cross as [`LeafView`], never as the library's own type, so
/// mimid's leaf policy reads every engine's tree the same way.
///
/// # Limitations
///
/// Nothing here is proven until a second backend implements it: a
/// contract with one implementation describes that implementation (bead
/// mimid-xhtb.3). It says nothing about concurrency, because every call
/// is made under the agent's write gate or the hub's per-room turn.
pub trait MlsMember: Sized {
    /// The library's state, as [`Mls::State`].
    type State: MlsState;

    /// The key an identity signs with, which the library makes and keeps
    /// in [`Self::State`]. mimid names it only to pass it back, so a
    /// library may hold a key pair, a handle to one, or a reference to a
    /// key it never gives out.
    type Signer;

    /// A message the library has decrypted and authenticated, held until
    /// mimid decides what to do with it. Opaque: mimid reads it only
    /// through this trait.
    type Processed;

    /// A Commit the library has staged and not applied. Opaque, and
    /// dropped without a trace if mimid refuses the Commit.
    type Staged;

    /// Creates the group `spec` describes, with this member its only
    /// leaf, and stores it.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::GroupAlreadyExists`] if the state already
    /// holds a group with that id, and [`MemberError::Create`] if the
    /// library refuses the spec or cannot build the group.
    fn create(
        session: Session<'_, Self::State, Self::Signer>,
        spec: &GroupSpec<'_>,
    ) -> Result<Self, MemberError>;

    /// Joins the group a Welcome invites this member to, with
    /// `ratchet_tree` the tree the Welcome does not carry (protocol-07
    /// §5.3 sends it separately), and stores it.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::MissingRatchetTree`] if the Welcome needs a
    /// tree and none was given, [`MemberError::Decode`] if the Welcome
    /// does not decode and [`MemberError::Join`] if the library refuses
    /// it, which includes a Welcome this member holds no KeyPackage for.
    /// Stages `welcome` and hands `read` the group it describes,
    /// without joining and without storing anything: the KeyPackage it
    /// was addressed to stays usable for a later
    /// [`MlsMember::join_welcome`].
    ///
    /// For showing a pending invite before accepting it. Same view as
    /// `join_welcome`'s `check`, because the questions are the same
    /// ones; only the outcome differs.
    ///
    /// # Errors
    ///
    /// As [`MlsMember::join_welcome`], short of the storing, and
    /// whatever `read` returns.
    fn inspect_welcome<T>(
        session: Session<'_, Self::State, Self::Signer>,
        welcome: &[u8],
        ratchet_tree: Option<&[u8]>,
        read: impl FnOnce(&WelcomeView<'_>) -> Result<T, MemberError>,
    ) -> Result<T, MemberError>;

    fn join_welcome<T>(
        session: Session<'_, Self::State, Self::Signer>,
        welcome: &[u8],
        ratchet_tree: Option<&[u8]>,
        leaf: &LeafSpec<'_>,
        check: impl FnOnce(&WelcomeView<'_>) -> Result<T, MemberError>,
    ) -> Result<(Self, T), MemberError>;

    /// Joins the group `group_info` describes by external Commit
    /// (RFC 9420 §12.4.3.2), carrying `app_updates` by value, and stores
    /// it.
    ///
    /// There is no list of members to remove. RFC 9420 §12.2 allows an
    /// external Commit at most one Remove, of an earlier leaf of the
    /// joiner itself, and finding that leaf is the library's own work
    /// because only it has the tree the GroupInfo describes. A joiner
    /// cannot remove anyone else.
    ///
    /// The Commit is pending on return, as after [`Self::commit`]: the
    /// caller sends it and merges when the hub accepts it.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::MissingRatchetTree`] or
    /// [`MemberError::MissingExternalPub`] if the GroupInfo lacks what an
    /// external Commit needs, [`MemberError::InvalidGroupInfo`] if it
    /// does not decode or verify or is not this backend's ciphersuite,
    /// [`MemberError::GroupAlreadyExists`] if the state already holds
    /// the group (the library does not refuse this one, and `finalize`
    /// would write over it; bead mimid-hehk.122),
    /// [`MemberError::Commit`] if the library cannot build the Commit,
    /// [`MemberError::Merge`] if it cannot be stored, and whatever
    /// `plan` or `resolve` returns.
    ///
    /// Nothing is stored unless this returns `Ok`: `plan` and `resolve`
    /// both run before the write (decision mimid-krmn.10).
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
    ) -> Result<(Self, Committed, T), MemberError>;

    /// Loads the stored group `group_id`, or `None` if the state holds
    /// none.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Load`] if the stored group cannot be read
    /// or decoded.
    fn load(
        state: &Self::State,
        connection: &Connection,
        owner: &[u8],
        group_id: &[u8],
    ) -> Result<Option<Self>, MemberError>;

    /// The group's `group_id` (RFC 9420 §8.1).
    fn group_id(&self) -> &[u8];

    /// The group's current epoch.
    fn epoch(&self) -> u64;

    /// This member's own leaf index.
    fn own_leaf_index(&self) -> u32;

    /// Whether this member is still in the group: false once a Commit
    /// that removed it has been merged.
    fn is_active(&self) -> bool;

    /// The group's ciphersuite, as its RFC 9420 §17.1 code point.
    fn ciphersuite(&self) -> u16;

    /// The group's `epoch_authenticator` for the current epoch
    /// (RFC 9420 §8.2).
    fn epoch_authenticator(&self) -> &[u8];

    /// This member's own leaf, or `None` once it has been removed.
    fn own_leaf(&self) -> Option<&dyn LeafView>;

    /// The group's tree and GroupContext, as mimid's policy checks read
    /// them ([`GroupView`]).
    ///
    /// One accessor rather than a tree method and a context method on
    /// this trait, because the checks do not run only against the group
    /// a member holds: an observer follows a group it is not in, and a
    /// joiner checks a tree before there is a member at all. Each of
    /// those has a [`GroupView`] and no [`MlsMember`].
    fn group(&self) -> &dyn GroupView;

    /// The GroupContext's `external_senders` (RFC 9420 §12.1.8.1), in
    /// order, each TLS-encoded as the spec writes it.
    ///
    /// Encoded, where [`GroupSpec::external_senders`] gives the parts,
    /// because the two directions are not the same problem. mimid builds
    /// a sender and the library materializes it, as it does a leaf; but
    /// mimid reads one with its own [`crate::wire::ExternalSender`]
    /// codec, so bytes here mean one spec-named decoder instead of an
    /// accessor per field. OpenMLS keeps that type's accessors private,
    /// which is why `didwebvh.rs` hand-parses a length prefix today
    /// (`external_sender_credential_type`); reading them back through
    /// `wire` ends that.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Encode`] if a sender cannot be encoded.
    fn external_senders(&self) -> Result<Vec<Vec<u8>>, MemberError>;

    /// The group's ratchet tree, TLS-encoded as the `ratchet_tree`
    /// extension's content (RFC 9420 §12.4.3.3).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Storage`] if the tree cannot be encoded.
    fn ratchet_tree(&self) -> Result<Vec<u8>, MemberError>;

    /// The number of bytes each PrivateMessage is padded to a multiple of
    /// (RFC 9420 §6.3.1); 0 for none.
    fn padding(&self) -> usize;

    /// Sets [`Self::padding`].
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Storage`] if the change cannot be stored.
    fn set_padding(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        block: usize,
    ) -> Result<(), MemberError>;

    /// Commits `adds` (each a TLS-encoded KeyPackage), `removes` (leaf
    /// indices) and `app_updates` by value, together with every cached
    /// proposal, by reference and in the order the library holds them.
    ///
    /// A Commit covers the whole proposal store: which cached proposals
    /// it covers is decided before the call, by leaving in the store
    /// exactly those it should cover ([`Self::cached_proposals`],
    /// [`Self::remove_proposal`]). mimid curates the store because it is
    /// the side that knows which proposals it holds the sender for and
    /// which it has judged; a "commit these references" argument would
    /// read as though the library filtered, and neither side does.
    ///
    /// One proposal the library refuses fails the whole Commit rather
    /// than being dropped from it, which RFC 9420 §12.4 permits a
    /// committer to do instead; mimid does not, because a Commit that
    /// quietly covers less than the caller believed is worse than one
    /// that fails (decision mimid-1wgh.4.65).
    ///
    /// `resolve` is called once with every AppDataUpdate the Commit
    /// covers, by value and cached together, in ascending component
    /// order, and its answer becomes the Commit's dictionary
    /// ([`Resolved`]). It is called before the Commit is signed, so a
    /// refusal from it leaves the group as it was.
    ///
    /// The Commit is pending on return and changes nothing until
    /// [`Self::merge_pending_commit`]. Whether a pending Commit may be
    /// replaced is mimid's question, not the library's: mimid refuses
    /// before calling (bead mimid-hehk.90).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::InvalidKeyPackage`] if a KeyPackage in
    /// `adds` does not decode or validate, and [`MemberError::Commit`] if
    /// the library refuses the Commit or cannot store it.
    /// `credential` replaces the credential of the committer's own
    /// UpdatePath leaf, for an identity whose credential is newer than
    /// its leaf's (draft-atwood-mls-didwebvh-credential-01 §Revoking a
    /// Device, step 2); `None` keeps the leaf's. The signature key is
    /// not part of it: the leaf keeps signing with [`Session::signer`].
    fn commit(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        adds: &[&[u8]],
        removes: &[u32],
        app_updates: &[(ComponentId, AppDataOp)],
        credential: Option<&dyn CredentialView>,
        resolve: impl FnOnce(&[(ComponentId, AppDataOp)]) -> Result<Resolved, MemberError>,
    ) -> Result<Committed, MemberError>;

    /// Proposes `app_updates` and `removes` in a single Proposal message,
    /// or this member's own credential in `leaf` as an Update, and
    /// caches it as the group's own proposals are cached.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Propose`] if the library refuses the
    /// proposal or cannot store it.
    fn propose(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        proposal: &ProposalSpec<'_>,
    ) -> Result<Vec<u8>, MemberError>;

    /// What this member holds for a Commit of its own that it has
    /// built and not merged.
    ///
    /// Replaces a boolean, because "unmerged" and "mergeable here" are
    /// not the same question and a backend can be in a state that
    /// answers them differently (decision mimid-1wgh.391). Asking
    /// which one is meant is the point: `Member::commit` refuses while
    /// any Commit is unmerged, and `Member::merge_pending_commit`
    /// needs a mergeable one.
    fn pending_commit(&self) -> PendingCommit;

    /// The TLS-encoded ratchet tree of the epoch this member's own
    /// pending Commit leads to, which goes with that Commit's GroupInfo
    /// (draft-ietf-mls-ratchet-tree-options-02 §3).
    ///
    /// Separate from [`Self::ratchet_tree`], which is the current
    /// epoch's: a hub takes either, because it applies the Commit to its
    /// own copy, and the mistake shows only when a joiner uses the tree.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Commit`] if no Commit is pending or the
    /// library cannot build its tree, and [`MemberError::Encode`] if the
    /// tree cannot be encoded. The tree is part of the staged next
    /// epoch, so [`PendingCommit::EchoOnly`] has none and this refuses
    /// with [`MemberError::Commit`] there too.
    fn pending_ratchet_tree(
        &self,
        session: Session<'_, Self::State, Self::Signer>,
    ) -> Result<Vec<u8>, MemberError>;

    /// This member's own pending Commit, as [`Self::staged_view`]
    /// describes an incoming one; `None` when none is pending.
    ///
    /// Also `None` in [`PendingCommit::EchoOnly`]: the view describes
    /// the next epoch, which that state does not hold.
    fn pending_view(&self) -> Option<StagedView<'_>>;

    /// Applies this member's own pending Commit, moving the group to the
    /// next epoch. Does nothing when none is pending.
    ///
    /// Only [`PendingCommit::Staged`] can be merged. In
    /// [`PendingCommit::EchoOnly`] the backend must refuse rather than
    /// succeed quietly: the caller would record an epoch the group is
    /// not in, which is what bead mimid-hehk.90 was filed for. That
    /// Commit is reached by processing the delivery service's echo of
    /// it instead.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Commit`] if the merge cannot be stored,
    /// or if the state is [`PendingCommit::EchoOnly`].
    fn merge_pending_commit(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
    ) -> Result<(), MemberError>;

    /// Discards this member's own pending Commit and the key material it
    /// staged. Does nothing when none is pending.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Commit`] if the state cannot be written.
    fn clear_pending_commit(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
    ) -> Result<(), MemberError>;

    /// The proposals cached for the next Commit, in the order the
    /// library holds them.
    fn cached_proposals(&self) -> Vec<CachedProposal<'_>>;

    /// Caches `processed`, a proposal mimid has accepted, for a later
    /// Commit.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Storage`] if it cannot be stored, and
    /// [`MemberError::UnexpectedMessage`] if `processed` is not a
    /// proposal.
    fn store_proposal(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        processed: Self::Processed,
    ) -> Result<(), MemberError>;

    /// The proposal `processed` carries, read without storing it, or
    /// `None` if `processed` is not a proposal.
    ///
    /// [`MlsMember::store_proposal`] consumes the processed message,
    /// and mimid checks a proposal's leaf and its did:webvh rules and
    /// drops a duplicate before it stores one, so there has to be a way
    /// to look first. The answer is the same shape as a stored
    /// proposal's, so one set of rules reads both.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Encode`] if the proposal's reference or
    /// an external sender's index cannot be read.
    fn proposal<'a>(
        &self,
        processed: &'a Self::Processed,
    ) -> Result<Option<CachedProposal<'a>>, MemberError>;

    /// Drops the cached proposal `reference`. Dropping one that is not
    /// cached does nothing.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Storage`] if the state cannot be written.
    fn remove_proposal(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        reference: &ProposalRef,
    ) -> Result<(), MemberError>;

    /// Decrypts and authenticates `message`, a TLS-encoded `MLSMessage`,
    /// without applying it.
    ///
    /// # Errors
    ///
    /// A Commit carrying AppDataUpdates is resolved here, before it is
    /// staged: `resolve` is called with them as [`Self::commit`] calls
    /// it, and the dictionary it returns becomes the staged Commit's. A
    /// Commit with none does not call it. Resolution happens on the way
    /// in rather than at the merge because the resolved dictionary is
    /// part of what mimid then checks.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Decode`] if the message does not decode,
    /// [`MemberError::UnexpectedMessage`] if it is not one a member
    /// processes, and [`MemberError::Process`] if the library refuses it,
    /// which includes a message of an epoch this member cannot decrypt.
    fn process(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        message: &[u8],
        resolve: impl FnOnce(&[(ComponentId, AppDataOp)]) -> Result<Resolved, MemberError>,
    ) -> Result<Self::Processed, MemberError>;

    /// Who sent `processed`, as the library authenticated it. The one
    /// sender mimid trusts: the envelope's claim is checked against it
    /// (AGENTS.md).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::UnexpectedMessage`] if the library cannot
    /// say, which for a message it has already authenticated means its
    /// own state is inconsistent.
    fn sender(&self, processed: &Self::Processed) -> Result<Sender, MemberError>;

    /// The credential of `processed`'s sender, as the library
    /// authenticated it, as `(credential_type, content)`; `None` for a
    /// sender that has no leaf.
    fn sender_credential(&self, processed: &Self::Processed) -> Option<(u16, Vec<u8>)>;

    /// The SafeAAD items `processed` carried (mls-extensions-11 §4.9),
    /// in ascending component order, or `None` when the group does not
    /// use Safe AAD, which is not the same as an empty list: a group
    /// without it accepts `authenticated_data` and surfaces none
    /// (decision mimid-1wgh.4.32).
    fn safe_aad(&self, processed: &Self::Processed) -> Option<Vec<(ComponentId, Vec<u8>)>>;

    /// The bytes of `processed`'s `authenticated_data` after its SafeAAD.
    /// mimid refuses a message that has any where Safe AAD is in use;
    /// the rule is mimid's, so the library reports the bytes and judges
    /// nothing.
    fn tail_aad<'a>(&self, processed: &'a Self::Processed) -> &'a [u8];

    /// What `processed` turned out to be.
    fn content(&self, processed: Self::Processed) -> ProcessedContent<Self::Staged>;

    /// What `staged` does, read against this member's current tree.
    ///
    /// `committer` is the committer's leaf index, and `None` for an
    /// external Commit, whose one Remove takes out an old leaf of the
    /// joiner that its UpdatePath leaf then replaces (RFC 9420 §12.2).
    ///
    /// This is the one call that needs the library's object model, and
    /// having it here is why mimid's leaf policy needs none: the backend
    /// walks the staged Commit and the current tree, and mimid reads
    /// [`LeafView`]s and a [`ContextView`].
    fn staged_view<'a>(
        &'a self,
        staged: &'a Self::Staged,
        committer: Option<u32>,
    ) -> StagedView<'a>;

    /// Applies `staged`, moving the group to the next epoch.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Storage`] if the new epoch cannot be
    /// stored.
    fn merge_staged(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        staged: Self::Staged,
    ) -> Result<(), MemberError>;

    /// Encrypts `data` as a PrivateMessage carrying `safe_aad`
    /// (mls-extensions-11 §4.9), ascending by component id.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Storage`] if the message cannot be
    /// encrypted or its key material stored, and
    /// [`MemberError::SafeAadNotEnabled`] if `safe_aad` is not empty and
    /// the group does not use Safe AAD.
    fn send(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        data: &[u8],
        safe_aad: &[(ComponentId, Vec<u8>)],
    ) -> Result<Vec<u8>, MemberError>;

    /// Exports a secret of `length` bytes for `label` and `context`
    /// (RFC 9420 §8.5).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Export`] if the secret cannot be derived.
    fn export_secret(
        &self,
        session: Session<'_, Self::State, Self::Signer>,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>, MemberError>;

    /// `SafeExportSecret(component_id)` for the current epoch
    /// (mls-extensions-11 §4.4), the forward-secure exporter.
    ///
    /// Takes `&mut self` and no length because §4.4's exporter is
    /// consumed: the source key material goes with the secret, so a
    /// second call for the same component and epoch has nothing to
    /// return.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::SecretConsumed`] if this component's
    /// secret for the epoch was already consumed, which is the one
    /// failure a new epoch fixes, and [`MemberError::Export`] for any
    /// other (bead mimid-1wgh.129).
    fn safe_export_secret(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
        component_id: ComponentId,
    ) -> Result<Vec<u8>, MemberError>;

    /// Deletes this group's state, including the key material of every
    /// epoch it holds.
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Storage`] if the state cannot be deleted.
    fn delete(self, session: Session<'_, Self::State, Self::Signer>) -> Result<(), MemberError>;

    /// Deletes the state of every epoch after the current one, for a
    /// member that has to go back to an epoch it already had: the key
    /// material of the later epochs, and any pending Commit
    /// (decision mimid-1wgh.4.61).
    ///
    /// # Errors
    ///
    /// Returns [`MemberError::Storage`] if the state cannot be written.
    fn forget_later_epochs(
        &mut self,
        session: Session<'_, Self::State, Self::Signer>,
    ) -> Result<(), MemberError>;
}

/// What mimid asks a library to propose ([`MlsMember::propose`]).
///
/// One message carries whichever of these the caller set, because mimid
/// sends a proposal list as one message rather than one message each.
pub struct ProposalSpec<'a> {
    /// Leaf indices to remove (RFC 9420 §12.1.3).
    pub removes: &'a [u32],
    /// AppDataUpdates, in ascending component order
    /// (mls-extensions-11 §4.7).
    pub app_updates: &'a [(ComponentId, AppDataOp)],
    /// A SelfRemove for this member (mls-extensions-11 §6.3).
    ///
    /// Not the same as naming this member's own leaf in `removes`, which
    /// is an ordinary Remove of it (RFC 9420 §12.1.3).
    pub self_remove: bool,
    /// An Update (RFC 9420 §12.1.2) carrying this credential, for a
    /// member whose credential has changed.
    ///
    /// The credential alone: the leaf keeps its capabilities and its
    /// `app_data_dictionary`, because an Update that rebuilt them would
    /// give the leaf a new GREASE component on every credential change.
    pub credential: Option<&'a dyn CredentialView>,
}

/// A proposal the library holds for the next Commit
/// ([`MlsMember::cached_proposals`]).
pub struct CachedProposal<'a> {
    /// Its `ProposalRef` (RFC 9420 §5.2), which names it in
    /// [`MlsMember::commit`] and [`MlsMember::remove_proposal`].
    ///
    /// For a proposal a Commit carries inline this is the value the
    /// library computes over it, which is not a ProposalRef anything
    /// else will match: see `inline`.
    pub reference: ProposalRef,
    /// Whether a Commit carried this proposal inline (RFC 9420 §12.4,
    /// `ProposalOrRef`) rather than by reference. An inline proposal
    /// was never stored, so no `reference` names it.
    pub inline: bool,
    /// Who sent it, as the library authenticated it.
    pub sender: Sender,
    /// Which proposal it is, and what mimid reads from it.
    pub kind: ProposalKind<'a>,
}

impl CachedProposal<'_> {
    /// The leaf this proposal removes: a Remove's `removed`
    /// (RFC 9420 §12.1.3), or a SelfRemove's sender, which is why this
    /// is here and not on [`ProposalKind`]. `None` for any other
    /// proposal.
    #[must_use]
    pub fn removes(&self) -> Option<u32> {
        match (&self.kind, self.sender) {
            (ProposalKind::Remove(index), _) => Some(*index),
            (ProposalKind::SelfRemove, Sender::Member(index)) => Some(index),
            _ => None,
        }
    }

    /// The component an AppDataUpdate proposal names
    /// (mls-extensions-11 §4.7); `None` for any other proposal.
    #[must_use]
    pub fn app_data_component(&self) -> Option<ComponentId> {
        match &self.kind {
            ProposalKind::AppDataUpdate(component_id, _) => Some(*component_id),
            _ => None,
        }
    }
}

/// The KeyPackage an Add proposal carries (RFC 9420 §12.1.1), as
/// mimid's rules read one.
///
/// The two keys are octets this struct owns rather than something
/// [`LeafView`] answers, for the reason [`GroupView::encryption_keys`]
/// gives: a library may keep an HPKE key behind a type of its own and
/// give up the octets only where it builds a value, which is what a
/// backend does here. The `init_key` is the KeyPackage's and not the
/// leaf's at all.
pub struct AddedKeyPackage<'a> {
    /// The KeyPackage's `leaf_node`.
    pub leaf: &'a dyn LeafView,
    /// Its `KeyPackageRef` (RFC 9420 §5.2), which a hub reports so a
    /// client can match the Add to the KeyPackage it published.
    pub reference: KeyPackageRef,
    /// Its `init_key` octets (RFC 9420 §10), which RFC 9420 §12.2
    /// requires to differ from every other init key and from every
    /// encryption key in the tree.
    pub init_key: Vec<u8>,
    /// Its leaf's `encryption_key` octets (RFC 9420 §7.2), under the
    /// same uniqueness rule.
    pub encryption_key: Vec<u8>,
}

/// Which proposal a [`CachedProposal`] is, carrying what mimid's rules
/// read from it and nothing else.
///
/// One field rather than a `leaf`, a `removes` and an `app_data` beside
/// each other, because those could be set together and mean nothing: a
/// proposal is one of these.
pub enum ProposalKind<'a> {
    /// RFC 9420 §12.1.1, with the KeyPackage it adds.
    Add(AddedKeyPackage<'a>),
    /// RFC 9420 §12.1.2, with the leaf that replaces the sender's and
    /// that leaf's `encryption_key` octets, which [`AddedKeyPackage`]
    /// says why it carries rather than reads.
    Update(&'a dyn LeafView, Vec<u8>),
    /// RFC 9420 §12.1.3, with the leaf index it removes.
    Remove(u32),
    /// The sender removes its own leaf (mls-extensions-11 §4.4).
    SelfRemove,
    /// mls-extensions-11 §4.7: the component and the operation.
    ///
    /// Never [`AppDataOp::Conflict`], which only a merge of several
    /// proposals can produce, and an [`AppDataOp::Update`] here holds
    /// exactly this proposal's one update.
    AppDataUpdate(ComponentId, AppDataOp),
    /// RFC 9420 §12.1.8, with the `external_senders` of the extensions
    /// it proposes, each TLS-encoded as [`ContextView::external_senders`]
    /// gives them. Empty when it proposes none.
    GroupContextExtensions(Vec<Vec<u8>>),
    /// Any other proposal, by its `proposal_type` (RFC 9420 §17.4):
    /// PreSharedKey, ReInit, ExternalInit, an mls-extensions type this
    /// backend does not read, or one it does not know. mimid's rules
    /// do not read these; a hub reports that one was there.
    Other(u16),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreOf;

    /// A library's state that holds no MLS state at all, written from
    /// [`MlsState`] alone: the proof that the trait is a seam and not
    /// OpenMLS's shape under another name, and the stand-in for the emls
    /// backend (bead mimid-xhtb.3) until it exists. It records what
    /// [`StoreOf`] hands it in a table of its own, so a test can read
    /// back which connection, owner and arguments arrived.
    ///
    /// It implements [`MlsState`] and not [`Mls`], which is the point of
    /// [`StoreOf`] taking a state: a library's storage stands on its own,
    /// so proving the store seam costs no member implementation.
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

    fn rows(store: &StoreOf<FakeState>) -> i64 {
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
        let store =
            StoreOf::<FakeState>::from_connection_for(connection, b"alice".to_vec()).unwrap();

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
                StoreOf::<FakeState>::from_connection_for(connection, b"alice".to_vec()).unwrap();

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
        let alice =
            StoreOf::<FakeState>::from_connection_for(connection, b"alice".to_vec()).unwrap();
        assert_eq!(alice.group_ids().unwrap(), vec![b"alice".to_vec()]);

        let connection = Connection::open_in_memory().unwrap();
        let bob = StoreOf::<FakeState>::from_connection_for(connection, b"bob".to_vec()).unwrap();
        assert_eq!(bob.group_ids().unwrap(), vec![b"bob".to_vec()]);
    }
}
