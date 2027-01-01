//! RFC 9420 structures.

use std::io::{Read, Write};
use std::time::SystemTime;

pub(crate) mod spec;

use openmls::ciphersuite::hash_ref::make_key_package_ref;
use openmls::key_packages::KeyPackageIn;
use openmls::key_packages::errors::KeyPackageVerifyError;
use openmls::versions::ProtocolVersion;
use openmls_rust_crypto::RustCrypto;
use tls_codec::{Deserialize, Serialize, Size, VLBytes};

use super::{decode_emls, emls_wire_type, impl_encoding_from_bytes, opaque_wire_type};
use crate::{ComponentId, ErrorSource};

/// RFC 9420 §17.1: `uint16 CipherSuite`.
///
/// Any value decodes, including GREASE and unregistered values, since the
/// type is a plain `uint16` drawn from an open registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CipherSuite(u16);

impl From<u16> for CipherSuite {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<CipherSuite> for u16 {
    fn from(suite: CipherSuite) -> Self {
        suite.0
    }
}

impl Size for CipherSuite {
    fn tls_serialized_len(&self) -> usize {
        self.0.tls_serialized_len()
    }
}

impl Serialize for CipherSuite {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, tls_codec::Error> {
        self.0.tls_serialize(writer)
    }
}

impl Deserialize for CipherSuite {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        u16::tls_deserialize(bytes).map(Self)
    }
}

opaque_wire_type! {
    /// RFC 9420 §5.1.1: `opaque HPKEPublicKey<V>`.
    HPKEPublicKey => tls_codec::VLBytes
}

opaque_wire_type! {
    /// RFC 9420 §5.1.1: `opaque SignaturePublicKey<V>`.
    SignaturePublicKey => tls_codec::VLBytes
}

opaque_wire_type! {
    /// RFC 9420 §5.2: `HashReference ProposalRef`, where
    /// `opaque HashReference<V>`.
    ProposalRef => spec::HashReference
}

opaque_wire_type! {
    /// RFC 9420 §5.2: `HashReference KeyPackageRef`, where
    /// `opaque HashReference<V>`.
    KeyPackageRef => spec::HashReference
}

/// RFC 9420 §5.3: `Credential`.
///
/// The credential content is kept as received; credential types other
/// than basic and x509 are accepted.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Credential {
    bytes: Vec<u8>,
    identity: Option<Vec<u8>>,
}

impl_encoding_from_bytes!(Credential);

impl Credential {
    /// Returns the `identity` of a `basic` credential, or `None` for any
    /// other `credential_type`.
    pub fn identity(&self) -> Option<&[u8]> {
        self.identity.as_deref()
    }
}

impl Deserialize for Credential {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        let (credential, bytes) = decode_emls::<::emls::messages::Credential, R>(bytes)?;
        // RFC 9420 §5.3: a basic credential's body is its `identity<V>`.
        let identity = match &credential {
            ::emls::messages::Credential::Basic { identity } => {
                Some(AsRef::<[u8]>::as_ref(identity).to_vec())
            }
            _ => None,
        };
        Ok(Self { bytes, identity })
    }
}

opaque_wire_type! {
    /// RFC 9420 §7.6: `HPKECiphertext`.
    HPKECiphertext => spec::HpkeCiphertext
}

impl HPKECiphertext {
    /// This value as OpenMLS's type, rebuilt from the bytes it keeps.
    pub(crate) fn as_openmls(&self) -> openmls_traits::types::HpkeCiphertext {
        let mut reader = self.as_bytes();
        // Cannot fail: an `opaque_wire_type!` value is built only by
        // `decode_canonical`, so the stored bytes decoded as an
        // `HpkeCiphertext` once already and decode again.
        openmls_traits::types::HpkeCiphertext::tls_deserialize(&mut reader)
            .expect("the stored bytes decoded once already")
    }

    /// The `kem_output` and `ciphertext` of RFC 9420 §7.6, split out of
    /// the verbatim encoding this type keeps.
    ///
    /// The type stores the bytes as received, because a signature or a
    /// hash may cover them; this reads the two fields back out for the
    /// HPKE call that needs them separately.
    ///
    /// # Errors
    ///
    /// [`tls_codec::Error`] if the stored bytes are not two `opaque <V>`
    /// fields, which [`tls_codec::Deserialize`] has already ruled out
    /// for a value that was decoded rather than built.
    pub fn parts(&self) -> Result<(Vec<u8>, Vec<u8>), tls_codec::Error> {
        let mut reader = self.as_bytes();
        let kem_output = VLBytes::tls_deserialize(&mut reader)?;
        let ciphertext = VLBytes::tls_deserialize(&mut reader)?;
        if !reader.is_empty() {
            return Err(tls_codec::Error::TrailingData);
        }
        Ok((kem_output.into(), ciphertext.into()))
    }
}

emls_wire_type! {
    /// RFC 9420 §7.2: `Capabilities`.
    Capabilities => ::emls::messages::Capabilities
}

emls_wire_type! {
    /// RFC 9420 §11.1: `RequiredCapabilities`.
    RequiredCapabilities => ::emls::messages::RequiredCapabilities
}

/// RFC 9420 §12.1.8.1: `ExternalSender`, one entry of the
/// `external_senders` GroupContext extension.
///
/// That extension's `extension_data` is `ExternalSender
/// external_senders<V>`: decode it as a `Vec<ExternalSender>` with
/// [`tls_codec::Deserialize::tls_deserialize_exact`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExternalSender {
    bytes: Vec<u8>,
    signature_key: Vec<u8>,
    credential: Credential,
}

impl_encoding_from_bytes!(ExternalSender);

impl ExternalSender {
    /// Returns the `signature_key`'s bytes, without their length prefix.
    pub fn signature_key(&self) -> &[u8] {
        &self.signature_key
    }

    /// Returns the `credential`.
    pub fn credential(&self) -> &Credential {
        &self.credential
    }
}

impl Deserialize for ExternalSender {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        let (sender, bytes) = decode_emls::<::emls::messages::ExternalSender, R>(bytes)?;
        // `Credential` is this crate's newtype, which keeps its own
        // bytes, so it is read from the canonical bytes just checked
        // rather than rebuilt from `sender.credential`. The key is an
        // `opaque<V>`, so its encoding is its length header plus its
        // bytes, and the credential starts after it.
        let key_len = emls_codec::Encode::to_bytes(&sender.signature_key)
            .map_err(|_| tls_codec::Error::EncodingError("a re-encoded key".to_owned()))?
            .len();
        let credential = Credential::tls_deserialize_exact(
            bytes.get(key_len..).ok_or(tls_codec::Error::EndOfStream)?,
        )?;
        Ok(Self {
            signature_key: AsRef::<[u8]>::as_ref(&sender.signature_key).to_vec(),
            credential,
            bytes,
        })
    }
}

emls_wire_type! {
    /// RFC 9420 §10: `KeyPackage`.
    ///
    /// Decoding checks structure only. [`KeyPackage::verify`] checks the
    /// signatures, ciphersuite and lifetime.
    KeyPackage => ::emls::messages::KeyPackage
}

/// RFC 9420 suite 1, the only suite mimid supports (decision mimid-1wgh.23).
const SUITE_1: CipherSuite = CipherSuite(0x0001);

/// The longest `not_after - not_before` span, in seconds, that
/// [`KeyPackage::verify`] accepts: 365 days plus one hour.
///
/// RFC 9420 §7.2 requires applications to define a maximum total lifetime
/// for a LeafNode and to reject longer ones. One year plus an hour of clock
/// skew accepts mls-rs's default one-year KeyPackages as well as the 84-day
/// ones [`crate::Identity::key_package`] builds (decision mimid-1wgh.7.25).
pub const MAX_KEY_PACKAGE_LIFETIME_SECONDS: u64 = 365 * 24 * 60 * 60 + 60 * 60;

/// RFC 9420 §7.2: the default extension types, which clients support
/// without listing them in `capabilities`.
const DEFAULT_EXTENSION_TYPES: std::ops::RangeInclusive<u16> = 0x0001..=0x0005;

/// RFC 9420 §7.2: the default proposal types, which clients support
/// without listing them in `capabilities`.
const DEFAULT_PROPOSAL_TYPES: std::ops::RangeInclusive<u16> = 0x0001..=0x0007;

/// mls-extensions-11 §7.5 component registry: `last_resort_key_package`.
const LAST_RESORT_KEY_PACKAGE: u16 = 0x0004;

/// Why [`KeyPackage::verify`] refused a KeyPackage.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyPackageError {
    /// The KeyPackage's `cipher_suite` is not suite 1 (decision
    /// mimid-1wgh.23).
    #[error("the KeyPackage uses ciphersuite {0:?}, not suite 1")]
    UnsupportedCipherSuite(CipherSuite),
    /// The KeyPackage's signature or its LeafNode's signature does not
    /// verify with the LeafNode's `signature_key` (RFC 9420 §7.3, §10.1).
    #[error("a KeyPackage or LeafNode signature does not verify")]
    InvalidSignature,
    /// The current time is outside the LeafNode's `lifetime` (RFC 9420
    /// §7.3).
    #[error("the KeyPackage is outside its lifetime")]
    OutsideLifetime,
    /// The LeafNode's `lifetime` spans more than
    /// [`MAX_KEY_PACKAGE_LIFETIME_SECONDS`] (RFC 9420 §7.2).
    #[error("the KeyPackage lifetime is longer than allowed")]
    LifetimeTooLong,
    /// The LeafNode's `app_data_dictionary` holds an entry for a component
    /// (other than app_components and safe_aad) that the same leaf's
    /// `app_components` list does not name, so the LeafNode is invalid
    /// (mls-extensions-11 §5).
    #[error("the LeafNode holds an entry for component {0:#06x} but does not list it")]
    LeafComponentNotListed(ComponentId),
    /// The KeyPackage fails another RFC 9420 §7.3 or §10.1 check.
    #[error("the KeyPackage is invalid")]
    Invalid(#[source] ErrorSource),
}

impl KeyPackage {
    /// Verifies this KeyPackage as RFC 9420 §10.1 and §7.3 require of a
    /// KeyPackage that is about to be used, with the lifetime checked at
    /// `now`, and returns what a provider serving it needs.
    ///
    /// The checks are: `cipher_suite` is suite 1 and `version` is mls10;
    /// the LeafNode's and the KeyPackage's signatures verify with the
    /// LeafNode's `signature_key`; `init_key` differs from the LeafNode's
    /// `encryption_key`; every non-default extension in the KeyPackage and
    /// its LeafNode, and the LeafNode's credential type, are listed in the
    /// LeafNode's `capabilities`; every entry in the LeafNode's
    /// `app_data_dictionary`, other than app_components and safe_aad, is
    /// named in its `app_components` list (mls-extensions-11 §5); `now`
    /// falls within the LeafNode's `lifetime`; and that lifetime spans at
    /// most [`MAX_KEY_PACKAGE_LIFETIME_SECONDS`].
    ///
    /// The credential itself is not validated (RFC 9420 §5.3.1): a basic
    /// credential's identity is returned for the caller to check.
    ///
    /// # Errors
    ///
    /// Returns [`KeyPackageError::UnsupportedCipherSuite`] for any suite but
    /// suite 1, [`KeyPackageError::InvalidSignature`] if a signature does
    /// not verify, [`KeyPackageError::OutsideLifetime`] if `now` or the
    /// system clock is outside the lifetime,
    /// [`KeyPackageError::LifetimeTooLong`] if the lifetime is too long,
    /// [`KeyPackageError::LeafComponentNotListed`] if the LeafNode holds an
    /// entry its `app_components` list does not name, and
    /// [`KeyPackageError::Invalid`] for any other failed check.
    pub fn verify(&self, now: SystemTime) -> Result<VerifiedKeyPackageInfo, KeyPackageError> {
        // RFC 9420 §10: a KeyPackage starts with `ProtocolVersion version`
        // and `CipherSuite cipher_suite`. The suite is checked first, so no
        // crypto runs for a suite mimid does not support.
        let mut fields = self.bytes.as_slice();
        u16::tls_deserialize(&mut fields).map_err(|e| KeyPackageError::Invalid(e.into()))?;
        let cipher_suite = CipherSuite::tls_deserialize(&mut fields)
            .map_err(|e| KeyPackageError::Invalid(e.into()))?;
        if cipher_suite != SUITE_1 {
            return Err(KeyPackageError::UnsupportedCipherSuite(cipher_suite));
        }

        let crypto = RustCrypto::default();
        // KeyPackageIn::validate also checks the lifetime against the
        // system clock; there is no public way to skip that.
        let key_package = KeyPackageIn::tls_deserialize_exact(&self.bytes)
            .map_err(|e| KeyPackageError::Invalid(e.into()))?
            .validate(&crypto, ProtocolVersion::Mls10)
            .map_err(|e| match e {
                KeyPackageVerifyError::InvalidSignature
                | KeyPackageVerifyError::InvalidLeafNodeSignature => {
                    KeyPackageError::InvalidSignature
                }
                KeyPackageVerifyError::LifetimeError(_) => KeyPackageError::OutsideLifetime,
                other => KeyPackageError::Invalid(other.into()),
            })?;

        // Every field below this line is read from mimid's own decode of
        // the same bytes, not from OpenMLS's (bead mimid-xhtb.11.2).
        // OpenMLS is kept above for the two things that need crypto, the
        // signatures and the reference hash, which bead mimid-xhtb.11 job
        // 3 covers.
        let mine = spec::KeyPackage::tls_deserialize_exact(&self.bytes)
            .map_err(|e| KeyPackageError::Invalid(e.into()))?;
        let leaf_node = &mine.leaf_node;
        check_leaf_node_capabilities(leaf_node)?;
        // mls-extensions-11 §5: part of LeafNode validation, so it applies
        // to the LeafNode in a KeyPackage.
        let dictionary = leaf_node.dictionary();
        if let Some(id) = crate::member::first_unlisted_entry(&dictionary) {
            return Err(KeyPackageError::LeafComponentNotListed(id));
        }

        let lifetime = key_package.life_time();
        lifetime
            .validate_with_time(now)
            .map_err(|_| KeyPackageError::OutsideLifetime)?;
        if lifetime.not_after().saturating_sub(lifetime.not_before())
            > MAX_KEY_PACKAGE_LIFETIME_SECONDS
        {
            return Err(KeyPackageError::LifetimeTooLong);
        }

        // RFC 9420 §5.2: the reference hashes the KeyPackage exactly as
        // received.
        let reference = make_key_package_ref(&self.bytes, key_package.ciphersuite(), &crypto)
            .map_err(|e| KeyPackageError::Invalid(e.into()))?
            .tls_serialize_detached()
            .and_then(KeyPackageRef::tls_deserialize_exact)
            .map_err(|e| KeyPackageError::Invalid(e.into()))?;

        // mls-extensions-11 §6.4.2: the component's data is empty. An entry
        // with data is malformed and is ignored rather than failing the
        // KeyPackage, which then counts as an ordinary one-time KeyPackage
        // (decision mimid-1wgh.7.26). The KeyPackage's own dictionary, not
        // its LeafNode's.
        let last_resort = mine
            .extension(spec::APP_DATA_DICTIONARY)
            .and_then(spec::AppDataDictionary::read)
            .and_then(|dictionary| {
                dictionary
                    .get(LAST_RESORT_KEY_PACKAGE)
                    .map(<[u8]>::is_empty)
            })
            .unwrap_or(false);

        let credential_type = leaf_node.credential.credential_type;
        let content = leaf_node.credential.content.as_slice().to_vec();
        Ok(VerifiedKeyPackageInfo {
            identity: (credential_type == spec::CREDENTIAL_TYPE_BASIC).then(|| content.clone()),
            credential: (credential_type, content),
            signature_key: leaf_node.signature_key.as_slice().to_vec(),
            reference,
            last_resort,
            cipher_suite,
            not_before: lifetime.not_before(),
            not_after: lifetime.not_after(),
            capabilities: leaf_node.capabilities.clone(),
            app_components: crate::member::leaf_list(&dictionary, crate::identity::APP_COMPONENTS)
                .into_iter()
                .collect(),
        })
    }
}

/// RFC 9420 §7.2 and §7.3: every non-default extension in the LeafNode's
/// `extensions`, and the LeafNode's credential type, must be listed in its
/// `capabilities`.
fn check_leaf_node_capabilities(leaf_node: &spec::LeafNode) -> Result<(), KeyPackageError> {
    let capabilities = &leaf_node.capabilities;
    let unlisted = leaf_node
        .extensions
        .iter()
        .map(|extension| extension.extension_type)
        .find(|extension_type| {
            !DEFAULT_EXTENSION_TYPES.contains(extension_type)
                && !capabilities.extensions.contains(extension_type)
        });
    if let Some(extension_type) = unlisted {
        return Err(KeyPackageError::Invalid(
            format!("LeafNode extension {extension_type:#06x} is not in its capabilities").into(),
        ));
    }
    let credential_type = leaf_node.credential.credential_type;
    if !capabilities.credentials.contains(&credential_type) {
        return Err(KeyPackageError::Invalid(
            format!("LeafNode credential type {credential_type:#06x} is not in its capabilities")
                .into(),
        ));
    }
    Ok(())
}

impl RequiredCapabilities {
    /// The three lists this extension carries, or `None` when its bytes
    /// are not exactly one whole `RequiredCapabilities`.
    ///
    /// The newtype already decoded through this type when it was built,
    /// so `None` means that type changed under it; each caller says what
    /// it does then, and they do not agree, which is why this reports
    /// rather than decides. [`VerifiedKeyPackageInfo::satisfies`] refuses
    /// the KeyPackage, while
    /// [`crate::didwebvh::key_package_lists_record`] accepts it and
    /// leaves the refusal to `satisfies`.
    pub(crate) fn lists(&self) -> Option<spec::RequiredCapabilities> {
        spec::RequiredCapabilities::tls_deserialize_exact(self.as_bytes()).ok()
    }
}

/// What [`KeyPackage::verify`] learned from a KeyPackage that passed it.
///
/// Only [`KeyPackage::verify`] builds this.
#[derive(Clone, Debug)]
pub struct VerifiedKeyPackageInfo {
    identity: Option<Vec<u8>>,
    /// The credential as its type and content, which is
    /// [`crate::backend::CredentialView`] (bead mimid-xhtb.11.2): the
    /// did:webvh and X.509 checks take it through that trait.
    credential: (u16, Vec<u8>),
    signature_key: Vec<u8>,
    reference: KeyPackageRef,
    last_resort: bool,
    cipher_suite: CipherSuite,
    not_before: u64,
    not_after: u64,
    capabilities: spec::Capabilities,
    app_components: Vec<u16>,
}

impl VerifiedKeyPackageInfo {
    /// Returns the component IDs the LeafNode's `app_components` lists
    /// (mls-extensions-11 §5), in ascending order. An absent or malformed
    /// list is empty, as it counts in a group (decision mimid-1wgh.4.49).
    pub fn app_components(&self) -> &[u16] {
        &self.app_components
    }

    /// Returns the `identity` of the LeafNode's `basic` credential, or
    /// `None` for any other `credential_type`.
    pub fn identity(&self) -> Option<&[u8]> {
        self.identity.as_deref()
    }

    /// For a LeafNode whose credential is `did_webvh` under `code_points`
    /// (draft-atwood-mls-didwebvh-credential-01): the log, verified
    /// (§Log Verification) and bound to the LeafNode's `signature_key`
    /// (§Binding to the LeafNode). `None` for any other credential type.
    /// Its SCID is [`VerifiedLog::scid`](crate::mls_didwebvh::VerifiedLog::scid)
    /// and its MIMI user URI [`crate::didwebvh::mimi_user_uri`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::didwebvh::DidWebvhError`] if the credential does not
    /// decode or verify, or does not authorize the `signature_key`.
    pub fn did_webvh(
        &self,
        code_points: crate::mls_didwebvh::CodePoints,
    ) -> Result<Option<crate::mls_didwebvh::VerifiedLog>, crate::didwebvh::DidWebvhError> {
        // The process-wide cache (bead mimid-1wgh.4.81.41): a KeyPackage
        // carries the log its user's leaves in every room carry.
        let Some(log) = crate::didwebvh::shared().verify(code_points, &self.credential)? else {
            return Ok(None);
        };
        crate::mls_didwebvh::rules::check_binding(&self.signature_key, &log)
            .map_err(crate::didwebvh::DidWebvhError::Rule)?;
        Ok(Some(crate::mls_didwebvh::VerifiedLog::clone(&log)))
    }

    /// For a LeafNode whose credential is `x509` (RFC 9420 §5.3): the
    /// credential, its end entity bound to the LeafNode's `signature_key`
    /// and its chain validated against `trust` at `now` (seconds since the
    /// UNIX epoch), naming a user ([`crate::x509::X509Credential::user_uri`]).
    /// `None` for any other credential type.
    ///
    /// This is the check for a KeyPackage the caller is about to add: one
    /// whose chain does not validate is refused here, unlike another
    /// member's leaf already in a group (decision mimid-1wgh.190).
    ///
    /// # Errors
    ///
    /// [`crate::x509::X509Error`] if the credential does not decode or is
    /// not bound to the `signature_key`, and
    /// [`crate::x509::X509Error::Chain`] if the chain does not validate.
    pub fn x509(
        &self,
        trust: &crate::x509::TrustStore,
        now: u64,
    ) -> Result<Option<crate::x509::X509Credential>, crate::x509::X509Error> {
        if self.credential.0 != crate::x509::CREDENTIAL_TYPE_X509 {
            return Ok(None);
        }
        let x509 = crate::x509::X509Credential::from_content(&self.credential.1)?;
        x509.check_binding(&self.signature_key)?;
        x509.validate(trust, now)
            .map_err(crate::x509::X509Error::Chain)?;
        Ok(Some(x509))
    }

    /// Returns the LeafNode's `signature_key`, without its length prefix.
    pub fn signature_key(&self) -> &[u8] {
        &self.signature_key
    }

    /// Returns the KeyPackage's `KeyPackageRef` (RFC 9420 §5.2), computed
    /// over the KeyPackage exactly as received.
    pub fn reference(&self) -> &KeyPackageRef {
        &self.reference
    }

    /// Returns whether the KeyPackage's `extensions` carry an
    /// `app_data_dictionary` with an empty `last_resort_key_package`
    /// component (mls-extensions-11 §6.4).
    pub fn is_last_resort(&self) -> bool {
        self.last_resort
    }

    /// Returns the LeafNode's `lifetime.not_before`, in seconds since the
    /// Unix epoch.
    pub fn not_before(&self) -> u64 {
        self.not_before
    }

    /// Returns the LeafNode's `lifetime.not_after`, in seconds since the
    /// Unix epoch.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// Returns whether this KeyPackage suits a protocol-07 §5.2
    /// `KeyMaterialRequest`: its `cipher_suite` is in `acceptable_suites`
    /// and its LeafNode's `capabilities` meet `required_capabilities` as
    /// RFC 9420 §11.1 defines.
    ///
    /// Every required credential type, and every required extension and
    /// proposal type that is not one of RFC 9420 §7.2's defaults, must be
    /// listed in the `capabilities`. GREASE values get no special
    /// treatment (RFC 9420 §13.5).
    pub fn satisfies(
        &self,
        required_capabilities: &RequiredCapabilities,
        acceptable_suites: &[CipherSuite],
    ) -> bool {
        // Refusing is the fail-closed answer when the lists do not read
        // ([`RequiredCapabilities::lists`]).
        let Some(required) = required_capabilities.lists() else {
            return false;
        };
        let capabilities = &self.capabilities;
        acceptable_suites.contains(&self.cipher_suite)
            && required.extension_types.iter().all(|extension_type| {
                DEFAULT_EXTENSION_TYPES.contains(extension_type)
                    || capabilities.extensions.contains(extension_type)
            })
            && required.proposal_types.iter().all(|proposal_type| {
                DEFAULT_PROPOSAL_TYPES.contains(proposal_type)
                    || capabilities.proposals.contains(proposal_type)
            })
            && required
                .credential_types
                .iter()
                .all(|credential_type| capabilities.credentials.contains(credential_type))
    }

    /// Returns whether the LeafNode's `app_components` lists every
    /// component in `required`, judged as a group judges a joining leaf
    /// against its GroupContext's required list (mls-extensions-11 §5):
    /// GREASE IDs (§5.2) and app_components and safe_aad, whose support is
    /// implied, are not looked for.
    ///
    /// For a keyMaterial request's required components (INVENTED, NOT
    /// FROM SPEC; decision mimid-1wgh.355), which RequiredCapabilities
    /// cannot name; a target provider applies it next to
    /// [`VerifiedKeyPackageInfo::satisfies`].
    pub fn lists_components(&self, required: &[u16]) -> bool {
        required.iter().all(|id| {
            crate::identity::COMPONENT_GREASE.contains(id)
                || [crate::identity::APP_COMPONENTS, crate::identity::SAFE_AAD].contains(id)
                || self.app_components.contains(id)
        })
    }
}

/// RFC 9420 §12.4.3.1: `Welcome`.
///
/// Decoding checks structure only. Nothing is decrypted.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Welcome {
    bytes: Vec<u8>,
    new_member_refs: Vec<KeyPackageRef>,
}

impl_encoding_from_bytes!(Welcome);

impl Welcome {
    /// Returns the `new_member` of each entry of `secrets`, in order: the
    /// KeyPackageRefs of the KeyPackages this Welcome adds (RFC 9420
    /// §12.4.3.1).
    ///
    /// They are read from the clear part of each `EncryptedGroupSecrets`.
    /// Nothing is decrypted or authenticated, so they show where the sender
    /// says the Welcome goes, not that it is valid.
    pub fn new_member_refs(&self) -> &[KeyPackageRef] {
        &self.new_member_refs
    }
}

impl Deserialize for Welcome {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        let (welcome, bytes) = decode_emls::<::emls::messages::Welcome, R>(bytes)?;
        let new_member_refs = welcome
            .secrets
            .iter()
            .map(|secrets| {
                let encoded = emls_codec::Encode::to_bytes(&secrets.new_member).map_err(|_| {
                    tls_codec::Error::EncodingError("a re-encoded KeyPackageRef".to_owned())
                })?;
                KeyPackageRef::tls_deserialize_exact(encoded)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            bytes,
            new_member_refs,
        })
    }
}

/// RFC 9420 §7.2: the `ratchet_tree` extension type.
const RATCHET_TREE_EXTENSION: u16 = 0x0002;

/// RFC 9420 §12.4.3: a GroupInfo's `extensions` field, the
/// `Extension extensions<V>` vector of §7.2 with its length prefix
/// (a single `0x00` byte for an empty list).
///
/// Decoding rejects a duplicate extension type and an extension
/// type RFC 9420 does not allow in a GroupInfo. A known extension
/// must be well formed; an unknown one is kept as received.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GroupInfoExtensions {
    bytes: Vec<u8>,
}

crate::wire::impl_encoding_from_bytes!(GroupInfoExtensions);

impl Deserialize for GroupInfoExtensions {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        let (extensions, bytes) = decode_emls::<::emls::messages::Extensions, R>(bytes)?;
        check_group_info_extensions(&extensions)?;
        Ok(Self { bytes })
    }
}

/// The rules RFC 9420 puts on a GroupInfo's extension list, which
/// emls's `Extensions` decode does not apply: its `Decode` reads the
/// encoding and leaves every rule to the caller, and each extension's
/// body stays opaque bytes (bead mimid-xhtb.11.6.6).
///
/// Placement comes from the registry rather than a table of mimid's
/// own. `Registry::extension_messages` answers for an add-on type
/// whose handler declares where it belongs as well as for the five
/// RFC 9420 rows, so a copy of those rows would be wrong the first
/// time mimid registered a handler with a placement. A type the
/// registry does not place is unrecognized, and §13 has the client
/// ignore it, so it passes.
fn check_group_info_extensions(
    extensions: &::emls::messages::Extensions,
) -> Result<(), tls_codec::Error> {
    use ::emls::messages::{ExtensionMessages, ExtensionType, ExternalPub, RatchetTree};

    // §13.4: a list "MUST NOT have more than one extension of any
    // given type".
    if extensions.has_duplicates() {
        return Err(tls_codec::Error::DecodingError(
            "duplicate extension type in a GroupInfo".to_owned(),
        ));
    }
    // §17.3: `application_id` is leaf-node only; `required_capabilities`
    // and `external_senders` are group-context only. MUST-ignore is
    // scoped to unrecognized types (decision mimid-1wgh.394), so a
    // recognized type in the wrong message is a protocol violation and
    // a parse-time refusal fails closed.
    for ty in extensions.types() {
        if crate::wire::emls_registry()
            .extension_messages(ty)
            .is_some_and(|where_it_goes| !where_it_goes.contains(ExtensionMessages::GROUP_INFO))
        {
            return Err(tls_codec::Error::DecodingError(format!(
                "extension type {:#06x} may not appear in a GroupInfo (RFC 9420 §17.3)",
                ty.0
            )));
        }
    }
    // The two bodies this list may carry are parsed, so that a known
    // extension must be well formed: §12.4.3.2's `external_pub`, one
    // HPKEPublicKey `opaque<V>`, and §12.4.3.3's `ratchet_tree`. Both
    // go through `decode_exact`, which refuses trailing bytes.
    extensions
        .decode_ext::<ExternalPub>(ExtensionType::EXTERNAL_PUB)
        .map_err(|_| {
            tls_codec::Error::DecodingError(
                "external_pub is not one HPKEPublicKey opaque<V>".to_owned(),
            )
        })?;
    extensions
        .decode_ext_with::<RatchetTree>(ExtensionType::RATCHET_TREE, crate::wire::emls_registry())
        .map_err(|_| {
            tls_codec::Error::DecodingError("ratchet_tree is not a RatchetTree".to_owned())
        })?;
    Ok(())
}

impl GroupInfoExtensions {
    /// This list with a `ratchet_tree` extension (RFC 9420 §12.4.3.3)
    /// carrying `ratchet_tree`, a TLS-encoded `RatchetTree`, appended
    /// last, which is where ratchet-tree-options-02 §4 puts it when a
    /// GroupInfo is rebuilt.
    ///
    /// # Errors
    ///
    /// Returns a tls_codec error if this list already carries a
    /// `ratchet_tree` extension, if `ratchet_tree` is not one, or if
    /// the result is too long to encode.
    pub fn with_ratchet_tree(&self, ratchet_tree: &[u8]) -> Result<Self, tls_codec::Error> {
        // A `<V>` vector is framed exactly as `opaque<V>` is: one
        // length prefix over its items run together. So the list's
        // items are its encoding read as VLBytes, and re-framing the
        // longer run gives the new list. Decoding it again is what
        // checks it: a second ratchet_tree extension is a duplicate,
        // and `ratchet_tree` must parse as a RatchetTree.
        let mut items: Vec<u8> = VLBytes::tls_deserialize_exact(&self.bytes)?.into();
        items.extend(RATCHET_TREE_EXTENSION.to_be_bytes());
        items.extend(VLBytes::new(ratchet_tree.to_vec()).tls_serialize_detached()?);
        Self::tls_deserialize_exact(VLBytes::new(items).tls_serialize_detached()?)
    }
}

/// RFC 9420 §12.4.3: `GroupInfo`.
///
/// Decoding checks structure only; the signature is not verified.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GroupInfo {
    bytes: Vec<u8>,
    extensions: GroupInfoExtensions,
    has_ratchet_tree_extension: bool,
}

impl_encoding_from_bytes!(GroupInfo);

impl GroupInfo {
    /// Returns whether the GroupInfo's `extensions` include a `ratchet_tree`
    /// extension (RFC 9420 §12.4.3.3).
    ///
    /// Only the extension list is read. The signature is not verified, and
    /// the tree is not compared with any group state.
    pub fn has_ratchet_tree_extension(&self) -> bool {
        self.has_ratchet_tree_extension
    }

    /// Returns the GroupInfo's `extensions` field, as received: a caller
    /// rebuilding the GroupInfoTBS it was signed over writes these bytes
    /// back unchanged (RFC 9420 §12.4.3).
    pub fn extensions(&self) -> &GroupInfoExtensions {
        &self.extensions
    }
}

impl Deserialize for GroupInfo {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        let (group_info, bytes) = decode_emls::<::emls::messages::GroupInfo, R>(bytes)?;
        let has_ratchet_tree_extension = group_info
            .extensions
            .get(::emls::messages::ExtensionType::RATCHET_TREE)
            .is_some();
        // The list is decoded again through its own type rather than
        // taken from the GroupInfo: emls reads an extension's body as
        // opaque bytes, so decoding the GroupInfo says nothing about
        // whether a ratchet_tree inside it is well formed, whether a
        // type appears twice, or whether it belongs in a GroupInfo at
        // all. `GroupInfoExtensions` is where those three checks live.
        //
        // The whole GroupInfo round-tripped above, so re-encoding the
        // list reproduces the bytes it arrived in.
        let extensions = GroupInfoExtensions::tls_deserialize_exact(
            emls_codec::Encode::to_bytes(&group_info.extensions).map_err(|_| {
                tls_codec::Error::EncodingError("a re-encoded extension list".to_owned())
            })?,
        )?;
        Ok(Self {
            bytes,
            extensions,
            has_ratchet_tree_extension,
        })
    }
}

/// RFC 9420 §6: `uint16 WireFormat`, limited to the values RFC 9420
/// defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WireFormat {
    /// `mls_public_message(1)`.
    MlsPublicMessage,
    /// `mls_private_message(2)`.
    MlsPrivateMessage,
    /// `mls_welcome(3)`.
    MlsWelcome,
    /// `mls_group_info(4)`.
    MlsGroupInfo,
    /// `mls_key_package(5)`.
    MlsKeyPackage,
    /// `mls_semiprivate_message`, provisionally 0x0011.
    ///
    /// semiprivatemessage-08 §5.1 requests TBD1 and suggests this
    /// value; IANA has assigned none.
    MlsSemiPrivateMessage,
}

/// RFC 9420 §6: `ContentType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContentType {
    /// `application(1)`.
    Application,
    /// `proposal(2)`.
    Proposal,
    /// `commit(3)`.
    Commit,
}

impl Size for ContentType {
    fn tls_serialized_len(&self) -> usize {
        1
    }
}

impl Serialize for ContentType {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, tls_codec::Error> {
        let value: u8 = match self {
            Self::Application => 1,
            Self::Proposal => 2,
            Self::Commit => 3,
        };
        value.tls_serialize(writer)
    }
}

impl Deserialize for ContentType {
    /// Decoding rejects `reserved(0)` and every value above `commit(3)`
    /// with [`tls_codec::Error::UnknownValue`], since RFC 9420 §6 defines
    /// no others and a sender using one is not speaking this protocol.
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        match u8::tls_deserialize(bytes)? {
            1 => Ok(Self::Application),
            2 => Ok(Self::Proposal),
            3 => Ok(Self::Commit),
            other => Err(tls_codec::Error::UnknownValue(u64::from(other))),
        }
    }
}

impl ContentType {
    /// This content type as the MLS backend's. Private so the backend's
    /// type does not enter the public API.
    pub(crate) fn to_openmls(self) -> openmls::framing::ContentType {
        match self {
            Self::Application => openmls::framing::ContentType::Application,
            Self::Proposal => openmls::framing::ContentType::Proposal,
            Self::Commit => openmls::framing::ContentType::Commit,
        }
    }

    /// The MLS backend's content type as this crate's.
    pub(crate) fn from_openmls(content_type: openmls::framing::ContentType) -> Self {
        match content_type {
            openmls::framing::ContentType::Application => Self::Application,
            openmls::framing::ContentType::Proposal => Self::Proposal,
            openmls::framing::ContentType::Commit => Self::Commit,
        }
    }

    /// emls's content type as this crate's.
    fn from_emls(content_type: emls::messages::ContentType) -> Self {
        match content_type {
            emls::messages::ContentType::Application => Self::Application,
            emls::messages::ContentType::Proposal => Self::Proposal,
            emls::messages::ContentType::Commit => Self::Commit,
        }
    }
}

/// RFC 9420 §6: `MLSMessage`.
///
/// Decoding rejects any `version` other than `mls10`, and a KeyPackage
/// whose version differs from the message's.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MLSMessage {
    bytes: Vec<u8>,
    wire_format: WireFormat,
    content_type: Option<ContentType>,
    group_id: Option<Vec<u8>>,
    epoch: Option<u64>,
    authenticated_data: Option<Vec<u8>>,
    external_commit_identity: Option<Vec<u8>>,
    external_commit_signature_key: Option<Vec<u8>>,
    commit_path_signature_key: Option<Vec<u8>>,
}

impl_encoding_from_bytes!(MLSMessage);

impl MLSMessage {
    /// Returns the message's `wire_format`.
    pub fn wire_format(&self) -> WireFormat {
        self.wire_format
    }

    /// Returns the `content_type` of a PublicMessage or PrivateMessage, or
    /// `None` for the other wire formats, which carry no content type.
    ///
    /// A PrivateMessage carries its `content_type` in the clear (RFC 9420
    /// §6.3), so this does not require decryption.
    pub fn content_type(&self) -> Option<ContentType> {
        self.content_type
    }

    /// Returns the `group_id` of a PublicMessage (from its `FramedContent`)
    /// or PrivateMessage, or `None` for the other wire formats.
    ///
    /// Both carry it in the clear (RFC 9420 §6.2, §6.3); nothing is
    /// decrypted or authenticated.
    pub fn group_id(&self) -> Option<&[u8]> {
        self.group_id.as_deref()
    }

    /// Returns the `epoch` of a PublicMessage (from its `FramedContent`) or
    /// PrivateMessage, or `None` for the other wire formats.
    ///
    /// Both carry it in the clear (RFC 9420 §6.2, §6.3); nothing is
    /// decrypted or authenticated.
    pub fn epoch(&self) -> Option<u64> {
        self.epoch
    }

    /// Returns the `authenticated_data` of a PrivateMessage, exactly as
    /// received, or `None` for the other wire formats.
    ///
    /// A PrivateMessage carries it in the clear (RFC 9420 §6.3). It is not
    /// authenticated here: only a member that decrypts the message can
    /// check it.
    pub fn authenticated_data(&self) -> Option<&[u8]> {
        self.authenticated_data.as_deref()
    }

    /// For an external Commit (a PublicMessage whose sender is
    /// `new_member_commit`, RFC 9420 §12.4.3.2), the `identity` of the
    /// BasicCredential in its UpdatePath's leaf: the user who is joining.
    /// `None` for any other message, or when that credential is not a
    /// BasicCredential.
    ///
    /// Read from the clear bytes, without group state. Nothing is
    /// authenticated here: the hub's MLS validation checks the Commit, and
    /// this only tells a provider which user a client is joining as.
    pub fn external_commit_identity(&self) -> Option<&[u8]> {
        self.external_commit_identity.as_deref()
    }

    /// For an external Commit whose UpdatePath leaf has a BasicCredential
    /// (when [`MLSMessage::external_commit_identity`] is `Some`), that
    /// leaf's `signature_key`: the joining client's SignaturePublicKey
    /// octets, without the length prefix. Read from the clear bytes, as
    /// the identity is; nothing is authenticated here.
    pub fn external_commit_signature_key(&self) -> Option<&[u8]> {
        self.external_commit_signature_key.as_deref()
    }

    /// For a Commit in a PublicMessage, from a member or an external
    /// joiner, that carries an UpdatePath, the `signature_key` of the
    /// path's LeafNode: the committing client's SignaturePublicKey octets,
    /// without the length prefix, whatever its credential type. `None`
    /// for any other message, including a Commit without a path.
    ///
    /// Read from the clear bytes, without group state; nothing is
    /// authenticated here. A provider uses it only to tell which of its
    /// users' clients sent a Commit the hub accepted.
    pub fn commit_path_signature_key(&self) -> Option<&[u8]> {
        self.commit_path_signature_key.as_deref()
    }
}

impl Deserialize for MLSMessage {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        use emls::messages::{Content, MlsMessageBody, Sender};

        let (message, bytes) = decode_emls::<emls::messages::MlsMessage, R>(bytes)?;
        let mut this = Self {
            bytes,
            wire_format: WireFormat::MlsPublicMessage,
            content_type: None,
            group_id: None,
            epoch: None,
            authenticated_data: None,
            external_commit_identity: None,
            external_commit_signature_key: None,
            commit_path_signature_key: None,
        };
        match message.body {
            MlsMessageBody::PublicMessage(public) => {
                let content = public.content;
                let sender = content.sender;
                this.content_type = Some(ContentType::from_emls(content.content.content_type()));
                this.group_id = Some(content.group_id);
                this.epoch = Some(content.epoch);
                // RFC 9420 §6.2: a PublicMessage's FramedContent is in
                // the clear, so a Commit's UpdatePath leaf is readable
                // here, without group state. Nothing in it is
                // authenticated: the hub's MLS validation checks the
                // Commit, and these fields only tell a provider which
                // of its users' clients sent it, and which user an
                // external joiner is joining as (RFC 9420 §12.4.3.2).
                if matches!(sender, Sender::Member(_) | Sender::NewMemberCommit)
                    && let Content::Commit(commit) = content.content
                    && let Some(path) = commit.path
                {
                    let leaf = path.leaf_node;
                    this.commit_path_signature_key = Some(leaf.signature_key.clone());
                    if sender == Sender::NewMemberCommit
                        && let emls::messages::Credential::Basic { identity } = leaf.credential
                    {
                        this.external_commit_identity = Some(identity);
                        this.external_commit_signature_key = Some(leaf.signature_key);
                    }
                }
            }
            MlsMessageBody::PrivateMessage(private) => {
                this.wire_format = WireFormat::MlsPrivateMessage;
                this.content_type = Some(ContentType::from_emls(private.content_type));
                this.group_id = Some(private.group_id);
                this.epoch = Some(private.epoch);
                this.authenticated_data = Some(private.authenticated_data);
            }
            MlsMessageBody::Welcome(_) => this.wire_format = WireFormat::MlsWelcome,
            MlsMessageBody::GroupInfo(_) => this.wire_format = WireFormat::MlsGroupInfo,
            MlsMessageBody::KeyPackage(_) => this.wire_format = WireFormat::MlsKeyPackage,
            // An add-on wire format, which emls accepts only when a
            // parser for it is registered, so this crate's registry
            // decides the set: today, SemiPrivateMessage and nothing
            // else. Its parser kept the body's bytes rather than its
            // value, so the clear header fields are read back from
            // them.
            MlsMessageBody::Other { wire_format, body } => {
                if wire_format != emls_semiprivate::WIRE_FORMAT {
                    return Err(tls_codec::Error::UnknownValue(wire_format.0.into()));
                }
                let frame: emls_semiprivate::SemiPrivateMessage =
                    emls_codec::decode_exact_with(&body, super::emls_registry())
                        .map_err(|e| tls_codec::Error::DecodingError(e.to_string()))?;
                this.wire_format = WireFormat::MlsSemiPrivateMessage;
                this.content_type = Some(ContentType::from_emls(frame.content_type));
                this.group_id = Some(frame.group_id);
                this.epoch = Some(frame.epoch);
                this.authenticated_data = Some(frame.authenticated_data);
            }
            // `MlsMessageBody` is `#[non_exhaustive]`: a later emls adds
            // a body this crate has never seen, and a wire type that
            // reports fields it did not read would be worse than one
            // that refuses the message.
            _ => {
                return Err(tls_codec::Error::DecodingError(
                    "an MLSMessage body this crate does not know".to_owned(),
                ));
            }
        }
        Ok(this)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A LeafNode listing `extensions` and `credentials` in its
    /// capabilities, carrying `extension_types` and a credential of
    /// `credential_type`.
    fn leaf_node(
        extension_types: &[u16],
        credential_type: u16,
        extensions: Vec<u16>,
        credentials: Vec<u16>,
    ) -> spec::LeafNode {
        spec::LeafNode {
            encryption_key: vec![1; 32].into(),
            signature_key: vec![2; 32].into(),
            credential: spec::Credential {
                credential_type,
                content: b"alice".to_vec().into(),
            },
            capabilities: spec::Capabilities {
                versions: vec![1],
                cipher_suites: vec![1],
                extensions,
                proposals: Vec::new(),
                credentials,
            },
            leaf_node_source: spec::LeafNodeSource::Update,
            extensions: extension_types
                .iter()
                .map(|extension_type| spec::Extension {
                    extension_type: *extension_type,
                    extension_data: Vec::new().into(),
                })
                .collect(),
            signature: vec![3; 64].into(),
        }
    }

    /// The newtype hands back the three lists the extension carries,
    /// each the one RFC 9420 §11.1 puts at that position.
    ///
    /// A different value in each, because all three are `uint16 v<V>`
    /// and a swap would survive any round trip.
    #[test]
    fn required_capabilities_reports_its_three_lists() {
        let encoded = spec::RequiredCapabilities {
            extension_types: vec![0x0303],
            proposal_types: vec![0x0404],
            credential_types: vec![0x0505],
        }
        .tls_serialize_detached()
        .expect("encode");

        let required = RequiredCapabilities::tls_deserialize_exact(&encoded)
            .expect("the newtype decodes what spec wrote");
        let lists = required.lists().expect("and reads its lists back");

        assert_eq!(lists.extension_types, vec![0x0303]);
        assert_eq!(lists.proposal_types, vec![0x0404]);
        assert_eq!(lists.credential_types, vec![0x0505]);
    }

    /// RFC 9420 §7.2: a non-default extension in a LeafNode's
    /// `extensions` that its `capabilities` does not list is refused.
    #[test]
    fn a_leaf_nodes_extensions_must_be_in_its_capabilities() {
        const UNLISTED: u16 = 0xf00d;

        let leaf = leaf_node(
            &[UNLISTED],
            spec::CREDENTIAL_TYPE_BASIC,
            Vec::new(),
            vec![spec::CREDENTIAL_TYPE_BASIC],
        );
        assert!(matches!(
            check_leaf_node_capabilities(&leaf),
            Err(KeyPackageError::Invalid(_))
        ));

        let leaf = leaf_node(
            &[UNLISTED],
            spec::CREDENTIAL_TYPE_BASIC,
            vec![UNLISTED],
            vec![spec::CREDENTIAL_TYPE_BASIC],
        );
        assert!(
            check_leaf_node_capabilities(&leaf).is_ok(),
            "and is accepted once the capabilities list it"
        );
    }

    /// RFC 9420 §7.2: the default extension types are supported without
    /// being listed, so one of those is accepted unlisted.
    #[test]
    fn a_default_extension_type_need_not_be_listed() {
        let leaf = leaf_node(
            &[*DEFAULT_EXTENSION_TYPES.end()],
            spec::CREDENTIAL_TYPE_BASIC,
            Vec::new(),
            vec![spec::CREDENTIAL_TYPE_BASIC],
        );

        assert!(check_leaf_node_capabilities(&leaf).is_ok());
    }

    /// RFC 9420 §7.3: a LeafNode's `credential_type` must be in its
    /// `capabilities`, and no credential type is default.
    #[test]
    fn a_leaf_nodes_credential_type_must_be_in_its_capabilities() {
        let leaf = leaf_node(
            &[],
            crate::x509::CREDENTIAL_TYPE_X509,
            Vec::new(),
            vec![spec::CREDENTIAL_TYPE_BASIC],
        );
        assert!(matches!(
            check_leaf_node_capabilities(&leaf),
            Err(KeyPackageError::Invalid(_))
        ));

        let leaf = leaf_node(
            &[],
            crate::x509::CREDENTIAL_TYPE_X509,
            Vec::new(),
            vec![crate::x509::CREDENTIAL_TYPE_X509],
        );
        assert!(
            check_leaf_node_capabilities(&leaf).is_ok(),
            "and is accepted once the capabilities list it"
        );

        let leaf = leaf_node(&[], spec::CREDENTIAL_TYPE_BASIC, Vec::new(), Vec::new());
        assert!(
            matches!(
                check_leaf_node_capabilities(&leaf),
                Err(KeyPackageError::Invalid(_))
            ),
            "basic is not exempt: RFC 9420 §7.2 makes no credential type default"
        );
    }
}
