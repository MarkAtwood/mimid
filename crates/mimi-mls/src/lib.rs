//! MLS layer for mimid.
//!
//! All OpenMLS usage is confined to this crate so that OpenMLS API churn
//! stays out of the MIMI protocol, content, and server crates.
//!
//! Which MLS library holds the group is [`backend`]: OpenMLS today
//! ([`DefaultBackend`]), behind [`backend::Mls`] so that a second library
//! can be built against the same contract and compared with it in one
//! test (bead mimid-xhtb.2; `docs/design/mls-backend-interface.md`).
//! Every public type names the backend this build chose through an
//! alias, [`Store`] for [`StoreOf`] among them, so a caller writes the
//! alias and never the backend.
//!
//! A client is an [`Identity`]: an MLS BasicCredential plus an Ed25519
//! signature key, fixed to ciphersuite
//! `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (RFC 9420 suite 1). An
//! identity can instead carry a `did_webvh` credential
//! (draft-atwood-mls-didwebvh-credential-01, [`Identity::set_did_webvh_credential`]):
//! the user's own did:webvh log authorizes each device, and the groups it
//! joins enforce the draft's rules ([`didwebvh`]). An
//! [`Identity`] publishes KeyPackages through [`Identity::key_package`]. The
//! private halves of each KeyPackage are kept in a [`Store`], an SQLite
//! database, so that a later Welcome can be processed. OpenMLS writes
//! through the store's one connection with no transaction of its own, so
//! a caller that keeps its own tables in the same database can make its
//! writes and OpenMLS's commit together ([`Store::connection`]).
//!
//! A client joins groups as a [`member::Member`]. The hub, which is not a
//! member, tracks each hosted group's public state as an
//! [`observer::Observer`]. Followers run no Observer: they cannot bootstrap
//! one, since the GroupContext travels only inside encrypted Welcome and
//! GroupInfo messages (decision mimid-1wgh.7.2).
//!
//! # Limitations
//!
//! - BasicCredential (decision mimid-1wgh.16), the `did_webvh`
//!   credential of draft-atwood-mls-didwebvh-credential-01 and the `x509`
//!   credential of RFC 9420 §5.3 ([`x509`]) are supported. These are MLS
//!   credentials: this crate authenticates no provider transport. In the
//!   `mimid` binary, `mimid-server`'s `provider_auth` does that with RFC
//!   9421 request signatures (keys configured per peer or published in
//!   DNS), DANE client certificates checked against DNSSEC-secure TLSA
//!   records, or PKIX client certificates validated to configured
//!   anchors. That does not bind a BasicCredential identity to its MLS
//!   signature key: a malicious provider can still claim any identity
//!   for its own users, and substitute their MLS signature keys. With
//!   `did_webvh` it cannot authorize a key without one of the user's
//!   update keys; the draft's own gaps (first contact, custody, stale
//!   logs) remain. With `x509` it cannot without the CA, but nothing is
//!   revoked (decision mimid-1wgh.188), and another member's chain that
//!   does not validate is only reported (decision mimid-1wgh.190).
//! - `x509` (see [`x509`]): an identity lists it only with a
//!   [`x509::TrustStore`] ([`Identity::support_x509`]). The member's user
//!   is the one MIMI user URI among its end entity's URI SANs (decision mimid-1wgh.187, INVENTED,
//!   NOT FROM SPEC). A leaf may not change to or from `x509` (decision
//!   mimid-1wgh.192). An [`observer::Observer`] checks the binding of an
//!   `x509` leaf to its key, not its chain. The user URI a
//!   [`member::Member`] names for an `x509` leaf (in
//!   [`member::Member::members`], as an inviter or as a sender) is bound
//!   to the leaf's key, but its chain may not validate until
//!   [`member::Member::x509_members`] reports no problem for that leaf.
//! - [`member::Member::welcome_sender`] and
//!   [`member::Member::welcome_details`] check the Welcome's signer's
//!   credential and the tree's signatures, not the rest of what
//!   [`member::Member::join_welcome`] checks (the other leaves'
//!   credentials, required components, the `did_webvh` group rules), so a
//!   Welcome they read can still be refused at the join.
//! - `did_webvh` (see [`didwebvh`]): only identities that hold such a
//!   credential, or BasicCredential identities that
//!   [`Identity::support_did_webvh`] (decision mimid-1wgh.4.81.23), list it
//!   in their capabilities and enforce its rules; any other identity cannot
//!   share a group with `did_webvh` leaves. A `did_webvh` member is known by
//!   the MIMI user URI its log lists in `alsoKnownAs`
//!   ([`didwebvh::mimi_user_uri`]; decision mimid-1wgh.4.81.21, INVENTED,
//!   NOT FROM SPEC), and is reported with an empty identity when it lists
//!   none or several. The `did:key` entries the same `alsoKnownAs` may
//!   list are read only for display ([`didwebvh::did_keys`]): the log
//!   remains the only authority and a `did:key` conveys no MLS authority
//!   (decision mimid-1wgh.97). The credential is carried inside an
//!   `opaque<V>`, and
//!   the `did_webvh_heads` record is an `app_data_dictionary` component
//!   changed by AppDataUpdate proposals, as -01 specifies (-00 had neither,
//!   and a peer implementing -00 does not interoperate); the default
//!   credential type and component ID are both -01's interim private-use
//!   0xF013 ([`CodePoints::DEFAULT`](mls_didwebvh::CodePoints::DEFAULT)),
//!   and a peer still sending -00's 0x0008 needs matching configuration
//!   on one side. [`member::Member::commit`] adds
//!   the record change and the Removes the rules require by itself
//!   (decision mimid-1wgh.4.81.17), and a Commit that changes the record
//!   also removes every member whose leaf does not list the AppDataUpdate
//!   proposal type (decision mimid-1wgh.4.81.37), such as a stock mls-rs
//!   member, which cannot parse that Commit and learns of its removal only
//!   when later messages fail. An external Commit removes no such member,
//!   so an external join that changes the record fails while one is in the
//!   group, and so does any other AppDataUpdate (participant_list, room
//!   policy). An [`observer::Observer`] enforces the
//!   rules only after [`observer::Observer::enforce_did_webvh`]; without
//!   it, the record component is handed to `apply` like any other. Update
//!   and UpdatePath leaves
//!   may not switch between `did_webvh` and BasicCredential (decision
//!   mimid-1wgh.4.81.15). Neither ReInit nor a branch carries the record
//!   (the draft's Open Issue 2).
//! - Every client of a user carries the same BasicCredential identity, the
//!   user URI (decision mimid-1wgh.6.1). Stock mls-rs clients reject two
//!   leaves with the same identity, so a user with two devices cannot share
//!   a group with mls-rs-based members.
//! - Only ciphersuite 1 is supported (decision mimid-1wgh.23).
//! - [`Identity::load`] needs the BasicCredential identity and the signature
//!   public key from the caller: OpenMLS storage keys signature key pairs by
//!   public key and has no place for the credential. It checks that the
//!   stored key pair is an Ed25519 pair for that public key, but not that
//!   its private half matches its public half.
//! - The [`Store`] keeps the signature private key, KeyPackage private keys
//!   and group secrets unencrypted. Protecting the database file (for
//!   example mode 0600) is the caller's job.
//! - KeyPackages use OpenMLS's default lifetime: valid from one hour in the
//!   past until 84 days in the future.
//! - A one-time KeyPackage is consumed only when
//!   [`member::Member::join_welcome`] accepts the join. A refused Welcome
//!   leaves it usable. This relies on the openmls fork, whose
//!   `StagedWelcome::into_group` deletes the KeyPackage once the group is
//!   stored; upstream OpenMLS deletes it as soon as it decrypts the Welcome
//!   (bead mimid-1wgh.4.73). The fork keeps a KeyPackage only when it
//!   carries OpenMLS's pre-standard last-resort extension, type 10, which
//!   mimid never sets: mimid marks a last-resort KeyPackage with the
//!   mls-extensions-11 §6.4 `last_resort_key_package` component instead.
//!   [`member::Member::join_welcome`] therefore reads that KeyPackage's
//!   stored bundle before `into_group` and writes it back after a
//!   successful one, on the same connection, so a caller's transaction
//!   covers both. A last-resort KeyPackage thus stays usable for further
//!   Welcomes (decision mimid-1wgh.12.16; bug mimid-hehk.313). Apart from a
//!   join, nothing deletes a KeyPackage's private keys but
//!   [`Store::delete_key_package`], which the caller calls for those it
//!   judges unusable ([`Store::key_packages`] lists them with their
//!   `not_after`; bead mimid-hehk.285).
//! - The `app_components` list in each LeafNode names mimid's built-in
//!   components, `last_resort_key_package` (0x0004), protocol-07's
//!   `frank_aad` (0x0020), the MIMI components 0x0021 to 0x0029 and
//!   mimid's own `call_room` (0xF022, INVENTED, NOT FROM SPEC; decision
//!   mimid-1wgh.205), plus any extra components the application declared with
//!   [`Identity::generate_with_components`] (decisions mimid-1wgh.4.52,
//!   mimid-krmn.12), never `app_components` or
//!   `safe_aad` themselves, whose support is implied (mls-extensions-11 §5; decision mimid-krmn.6). The `safe_aad` list
//!   names `frank_aad` (see [`Identity::key_package`]). A group whose
//!   GroupContext requires any other component cannot add these clients,
//!   and a client that does not implement every listed component must not
//!   use these leaves.
//! - A GroupContext whose `app_data_dictionary` holds state for a component
//!   (other than app_components and safe_aad) that its `app_components`
//!   list does not name is refused at creation, after every Commit and on
//!   joining (mls-extensions-11 §5).
//! - Required `safe_aad` and `app_components` lists are enforced "in the
//!   same way as the required_capabilities extension" (mls-extensions-11
//!   §5, which now states what decision mimid-1wgh.4.45 had to choose): an
//!   absent leaf list is empty, GREASE and other unknown ids are ignored
//!   (§5.2), proposal and UpdatePath leaves are judged against the
//!   GroupContext before the Commit, and every member against the one
//!   after it. Two choices remain mimid's own, since -11 is silent on them:
//!   a malformed leaf list counts as empty (decisions mimid-1wgh.4.49,
//!   mimid-1wgh.4.76.10), and a malformed GroupContext list fails closed
//!   (INTERPRETATION, decision mimid-1wgh.4.49).
//! - In a group that uses Safe AAD, OpenMLS parses each message's SafeAAD
//!   with tls_codec's `DeserializeBytes`, which panics in debug builds on a
//!   truncated item (bug mimid-1wgh.33). [`member::Member::process`] and
//!   [`observer::Observer`] check the SafeAAD with the Read-based decoders
//!   first and refuse the message, unauthenticated and with no state
//!   change, so OpenMLS never sees such input. A malformed SafeAAD on a
//!   current-epoch Commit therefore does not mark the member out of sync.
//! - A [`member::Member`] does not check the `lifetime` of leaves it
//!   receives, in the tree of a group it joins or in Proposals and Commits
//!   (RFC 9420 §7.3, decision mimid-1wgh.4.56). It checks the KeyPackages
//!   it adds itself.
//! - A [`member::Member`] that refuses an authenticated Commit for its
//!   current epoch is marked out of sync (decision mimid-1wgh.4.60). The
//!   mark is not stored: the caller persists it and restores it with
//!   [`member::Member::restore_out_of_sync`] after [`member::Member::load`]
//!   (decision mimid-1wgh.4.61).
//! - An [`observer::Observer`] does not check the `membership_tag` of
//!   members' PublicMessages (RFC 9420 §6.2): it has no `membership_key`.
//!   Signatures are verified. It does not check the `lifetime` of received
//!   leaves (RFC 9420 §7.3, decision mimid-1wgh.4.38). It cannot process
//!   PrivateMessages, accepts the external proposal types listed in
//!   [`observer`], and cannot be reloaded after a restart.
#![forbid(unsafe_code)]

pub mod backend;
pub mod didwebvh;
mod identity;
pub mod label;
mod media_type;
pub mod member;
pub mod observer;
mod store;
pub mod wire;
pub mod x509;
#[cfg(test)]
mod x509_tests;

pub use identity::{CredentialSnapshot, Identity, KeyPackageKind};
pub use mls_didwebvh;

/// An MLS component id (mls-extensions-11 §3), the 16-bit `ComponentId`
/// of the MLS backend.
///
/// Exported so a caller can name the component ids in [`member`] and
/// [`observer`]'s public API without a dependency on OpenMLS.
pub type ComponentId = u16;

/// The SQLite library of the connection [`Store`] shares with its callers.
///
/// A caller that opens the database itself and hands the connection to
/// [`Store::from_connection`] (or takes one from [`Store::connection`])
/// must use this exact crate, not a `rusqlite` it pins separately. Naming
/// `mimi_mls::rusqlite` is what keeps it the same type when the MLS
/// backend's SQLite storage moves version. The version is otherwise an
/// implementation detail of the backend.
pub use rusqlite;
pub use store::{StoreOf, StoredKeyPackage};

/// The MLS library this build is on (bead mimid-xhtb.2).
///
/// OpenMLS, the one this crate was written against, and OpenMLS whatever
/// the features say: the `emls` feature adds a second backend beside it
/// rather than in place of it, for the reason [`backend`]'s
/// documentation gives. The aliases below are what would move with a
/// change of backend: a caller writes [`Store`], not [`StoreOf`], unless
/// it is comparing two backends in one test.
pub type DefaultBackend = backend::OpenMls;

/// The MLS state database, on the backend this build is on: what a
/// caller means by a store.
pub type Store = StoreOf<<DefaultBackend as backend::Mls>::State>;

/// The TLS presentation language the drafts are written in, re-exported
/// for the same reason as [`rusqlite`]: [`wire`]'s types implement its
/// traits, so a caller decoding one needs that exact version, and naming
/// it here keeps them on it without a pin of their own. It is not an MLS
/// backend's choice, and both backends agree on it (emls-pzqw.25).
pub use tls_codec;

/// The SQLite connection type [`Store`] and its callers share.
///
/// This is [`rusqlite::Connection`], re-exported so the caller need not
/// name the backend's storage crate.
pub use rusqlite::Connection;

/// The boxed underlying cause carried by [`Error`] variants.
///
/// The causes come from OpenMLS and SQLite. They are boxed so that their
/// types do not become part of this crate's API.
pub type ErrorSource = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The MLS state database could not be opened or migrated.
    #[error("cannot open the MLS state database")]
    StoreOpen(#[source] ErrorSource),
    /// A signature key pair could not be generated.
    #[error("cannot generate a signature key pair")]
    KeyGeneration(#[source] ErrorSource),
    /// The MLS state database could not be written.
    #[error("cannot write to the MLS state database")]
    StoreWrite(#[source] ErrorSource),
    /// The MLS state database could not be read, or held data that cannot
    /// be decoded.
    #[error("cannot read from the MLS state database")]
    StoreRead(#[source] ErrorSource),
    /// The MLS state database holds no signature key pair for the requested
    /// public key.
    #[error("no stored identity has this signature public key")]
    IdentityNotFound,
    /// The stored signature key pair is not an Ed25519 key pair for the
    /// requested public key.
    #[error("the stored signature key pair does not match the requested public key")]
    InvalidStoredKey,
    /// A KeyPackage could not be built or stored.
    #[error("cannot build a KeyPackage")]
    KeyPackage(#[source] ErrorSource),
    /// A structure could not be TLS-encoded.
    #[error("cannot encode an MLS structure")]
    Encode(#[source] ErrorSource),
    /// An extra component passed to [`Identity::generate_with_components`]
    /// is app_components or safe_aad (implied), a GREASE value, one of
    /// mimid's built-in components, or a duplicate (decision mimid-krmn.12).
    #[error("{0:#06x} cannot be declared as an extra component")]
    InvalidExtraComponent(u16),
    /// A `did_webvh` credential failed verification, does not authorize
    /// the identity's key, or is not a valid successor
    /// (draft-atwood-mls-didwebvh-credential-01).
    #[error("the did_webvh credential is unusable")]
    DidWebvh(#[source] didwebvh::DidWebvhError),
    /// An `x509` credential does not bind the identity's key (RFC 9420
    /// §5.3) or does not validate against the identity's trust store
    /// ([`x509::X509Error::Chain`]), or the identity has no
    /// [`x509::TrustStore`] to check other members' with.
    #[error("the x509 credential is unusable")]
    X509(#[source] x509::X509Error),
}
