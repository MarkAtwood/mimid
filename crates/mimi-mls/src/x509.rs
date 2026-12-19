//! The `x509` credential of RFC 9420 §5.3: its codec, its binding to the
//! LeafNode, and its validation against anchors the caller configures.
//!
//! ```text
//! struct {
//!     opaque cert_data<V>;
//! } Certificate;
//!
//! case x509:
//!     Certificate certificates<V>;
//! ```
//!
//! Each `cert_data` is one DER-encoded X.509 certificate, end entity first.
//! What this module checks, and what happens when a check fails:
//!
//! - **Encoding** ([`X509Credential::decode`]): at most
//!   [`MAX_CERTIFICATES`] certificates of at most [`MAX_CERTIFICATE_LEN`]
//!   octets each, minimal RFC 9420 §2.1.2 lengths, no trailing bytes, and
//!   each certificate canonical DER (it decodes and re-encodes to the same
//!   octets). A credential that fails is an invalid leaf.
//! - **Binding** ([`X509Credential::check_binding`]): "The public key
//!   encoded in the subjectPublicKeyInfo of the end-entity certificate MUST
//!   be identical to the signature_key in the LeafNode". Read as the
//!   suite's signature algorithm and the key's octets (decision
//!   mimid-1wgh.191). A leaf that fails is invalid wherever a
//!   [`Member`](crate::member::Member) or
//!   [`Observer`](crate::observer::Observer) meets it: this MUST is not
//!   softened (decision mimid-1wgh.190).
//! - **Successor** ([`check_successor`]): an Update or UpdatePath leaf that
//!   replaces an `x509` leaf presents the same URI SANs, and no leaf
//!   changes between `x509` and another type (RFC 9420 §5.3.1; decision
//!   mimid-1wgh.192). A leaf that fails is invalid.
//! - **Validation** ([`X509Credential::validate`]): an RFC 5280 path from
//!   the end entity to an anchor of the caller's [`TrustStore`], through
//!   the credential's own certificates and the store's intermediates (a
//!   chain "MAY omit any non-leaf certificates that supported peers are
//!   known to already possess"), valid at a time the caller gives; then
//!   exactly one MIMI user URI among its URI SANs, which names the member
//!   (decision mimid-1wgh.187, [`X509Credential::user_uri`]). A failure here
//!   is a [`ChainProblem`],
//!   not an invalid leaf: another member's leaf is kept and the problem
//!   reported (decisions mimid-1wgh.189, mimid-1wgh.190), through
//!   [`Member::x509_members`](crate::member::Member::x509_members). Only a
//!   KeyPackage the caller itself adds is refused for it, by the caller
//!   ([`crate::wire::VerifiedKeyPackageInfo::x509`]).
//!
//! # Limitations
//!
//! - No revocation: neither CRLs nor OCSP are consulted, so a stolen
//!   device's certificate stays valid until it expires (decision
//!   mimid-1wgh.188). Where revocation matters, `did_webvh`, whose log is
//!   its own revocation mechanism, is the credential to use.
//! - Certificates are signed with RSA PKCS #1 v1.5 (SHA-256, -384, -512;
//!   moduli of at least [`MIN_RSA_BITS`] bits) or ECDSA P-256/SHA-256 or
//!   P-384/SHA-384, the algorithms MIMI's rustls-webpki configuration
//!   verifies with ring. A CA that signs with Ed25519, RSA-PSS, P-521 or
//!   another curve or digest does not validate. The end entity's own key
//!   is Ed25519, the signature scheme of the one suite mimid supports.
//! - ring names its RSA algorithms for moduli of 2048 through 8192 bits,
//!   so an RSA key above 8192 bits is refused although [`MIN_RSA_BITS`]
//!   names no maximum. `rsa_modulus_bits` reports it explicitly.
//! - A URI SAN names the member only when it is the end entity's only MIMI
//!   user URI SAN (other URI SANs, such as a client URI, are ignored),
//!   and only as the octets it holds: matching it to a user URI (mimid's URI
//!   normalization) is the caller's. That an X.509 credential
//!   names its MIMI user this way is INVENTED, NOT FROM SPEC (decision
//!   mimid-1wgh.187; wg bead mimid-1wgh.37.121).
//! - No certificate policy is required (RFC 5280 `initial-policy-set` is
//!   any policy), and no extended key usage.
//! - Path building is a bounded depth-first search by issuer name: at most
//!   [`MAX_PATH_ATTEMPTS`] candidate paths are validated, so a store with
//!   many cross-certified intermediates of one name may miss a path.
//! - webpki refuses an empty EKU extension before the accepting validator
//!   runs, and the validator rejects a malformed KeyPurposeId, although
//!   MIMI has no EKU requirement of its own.
//! - An intermediate CA's KeyUsage, when present, must include
//!   keyCertSign (the previous `enforce_key_usage` policy). webpki ignores
//!   KeyUsage, so MIMI checks it on the path webpki validated, below the
//!   end entity and excluding the separately supplied anchors. If webpki
//!   itself refuses a key first (for example an RSA modulus below its
//!   2048-bit floor), MIMI's check does not run and the reason is
//!   webpki's.
//! - `ChainProblem::Untrusted` carries webpki's error as its source for
//!   path validation failures other than validity, and
//!   `ChainProblem::UntrustedPolicy` the wording of MIMI's own key
//!   checks.

use std::borrow::Cow;
use std::cell::RefCell;

use der::asn1::{ObjectIdentifier, UintRef};
use der::{Any, Decode, DecodePem, Encode, Tag};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use sha2::{Digest, Sha256};
use webpki::{ExtendedKeyUsageValidator, KeyPurposeIdIter, anchor_from_trusted_cert};
use x509_cert::Certificate as X509Certificate;
use x509_cert::ext::pkix::KeyUsage;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::Name;

/// The RFC 9420 §17.4 credential type `x509`.
pub const CREDENTIAL_TYPE_X509: u16 = 0x0002;

/// The most certificates a credential may carry, end entity included.
/// INVENTED, NOT FROM SPEC; the same as mimid-server's limit on a peer's
/// client certificate chain.
pub const MAX_CERTIFICATES: usize = 5;

/// The longest `cert_data` accepted, in octets. INVENTED, NOT FROM SPEC:
/// a certificate with an RSA-4096 key and the usual extensions is under
/// 2 KiB (bead mimid-7yn7.4.1.1).
pub const MAX_CERTIFICATE_LEN: usize = 16 * 1024;

/// The smallest RSA modulus accepted anywhere in a path. INVENTED, NOT
/// FROM SPEC; the same as mimid-server's.
pub const MIN_RSA_BITS: u32 = 2048;

/// The most candidate paths one validation tries. INVENTED, NOT FROM
/// SPEC: it bounds the work a credential can cause with certificates that
/// share an issuer name.
pub const MAX_PATH_ATTEMPTS: usize = 16;

/// The most anchors or intermediates one [`TrustStore`] holds. INVENTED,
/// NOT FROM SPEC.
pub const MAX_TRUST_STORE_CERTIFICATES: usize = 1024;

/// RFC 8410 §3 id-Ed25519.
const ID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// RFC 5280 §4.2.1.6 id-ce-subjectAltName.
const ID_CE_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

/// RFC 5280 §4.2.1.3 id-ce-keyUsage.
const ID_CE_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

/// RFC 8017 §A.1 rsaEncryption.
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// The signature algorithms MIMI accepts: RSA PKCS#1 v1.5 with SHA-256,
/// SHA-384 or SHA-512, and ECDSA P-256/SHA-256 or P-384/SHA-384. Both the
/// parameters-present and parameters-absent RSA AlgorithmIdentifiers are
/// here (RFC 4055 §5). No Ed25519, RSA-PSS or P-521: the suite's own
/// algorithms and the ones the previous pkix-path configuration accepted.
const MIMI_SIG_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::ring::RSA_PKCS1_2048_8192_SHA256,
    webpki::ring::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    webpki::ring::RSA_PKCS1_2048_8192_SHA384,
    webpki::ring::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    webpki::ring::RSA_PKCS1_2048_8192_SHA512,
    webpki::ring::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    webpki::ring::ECDSA_P256_SHA256,
    webpki::ring::ECDSA_P384_SHA384,
];

/// webpki applies its EKU validator to every certificate of a path; MIMI
/// has no EKU requirement for an X.509 credential (the caller decides what
/// the credential names), so accept every well-formed EKU and an absent
/// one. A malformed KeyPurposeId is rejected, and webpki rejects an empty
/// EKU extension before this validator runs.
struct AcceptAnyEku;

impl ExtendedKeyUsageValidator for AcceptAnyEku {
    fn validate(&self, iter: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        for purpose in iter {
            purpose?;
        }
        Ok(())
    }
}

/// RFC 8017 §A.1.1 RSAPublicKey, for the modulus size check.
#[derive(der::Sequence)]
struct RsaPublicKey<'a> {
    modulus: UintRef<'a>,
    _public_exponent: UintRef<'a>,
}

/// The modulus size in bits of `spki` when it is an RSA public key:
/// `Ok(None)` for a non-RSA key, `Err(())` for a malformed RSA public key.
fn rsa_modulus_bits(spki: &x509_cert::SubjectPublicKeyInfo) -> Result<Option<u32>, ()> {
    if spki.algorithm.oid != RSA_ENCRYPTION {
        return Ok(None);
    }
    let key_bytes = spki.subject_public_key.as_bytes().ok_or(())?;
    let key = RsaPublicKey::from_der(key_bytes).map_err(|_der| ())?;
    let bytes = key.modulus.as_bytes();
    let first = *bytes.first().ok_or(())?;
    Ok(Some(
        u32::try_from(bytes.len()).unwrap_or(u32::MAX) * 8 - first.leading_zeros(),
    ))
}

/// MIMI's RSA size policy over the path webpki actually validated, which
/// webpki does not check for keys it does not use (notably the end
/// entity's own key). `None` if every RSA key is in range.
fn rsa_size_problem(path: &[X509Certificate], min_bits: u32) -> Option<String> {
    for (index, cert) in path.iter().enumerate() {
        match rsa_modulus_bits(cert.tbs_certificate().subject_public_key_info()) {
            Ok(None) => continue,
            Ok(Some(bits)) if bits < min_bits => {
                return Some(format!("RSA key too small at chain index {index}"));
            }
            Ok(Some(bits)) if bits > 8192 => {
                return Some(format!(
                    "RSA key of {bits} bits at chain index {index} exceeds ring's 8192-bit limit"
                ));
            }
            Ok(Some(_)) => {}
            Err(()) => {
                return Some(format!("malformed RSA public key at chain index {index}"));
            }
        }
    }
    None
}

/// MIMI's previous `enforce_key_usage = true`: an intermediate CA whose
/// KeyUsage extension is present must include keyCertSign. webpki ignores
/// KeyUsage, so apply this to the path webpki validated, below the end
/// entity and excluding the separately supplied anchor.
fn ca_key_usage_problem(path: &[X509Certificate]) -> Option<String> {
    for (index, cert) in path.iter().enumerate().skip(1) {
        let extensions = cert
            .tbs_certificate()
            .extensions()
            .map_or(&[][..], Vec::as_slice);
        let Some(extension) = extensions.iter().find(|e| e.extn_id == ID_CE_KEY_USAGE) else {
            continue;
        };
        let Ok(usage) = KeyUsage::from_der(extension.extn_value.as_bytes()) else {
            return Some(format!("malformed key usage at chain index {index}"));
        };
        if !usage.key_cert_sign() {
            return Some(format!("keyCertSign missing at chain index {index}"));
        }
    }
    None
}

/// Whether two distinguished names match, the rule path building uses to
/// decide that one certificate may issue another. This is the RFC 4518
/// subset (ASCII case and insignificant spaces, BMPString transcoded to
/// UTF-8, other string types by their octets) of the names_match in the
/// pkix-path revision MIMI used before rustls-webpki, so a path that
/// candidate generation found then is still found now.
fn names_match(a: &Name, b: &Name) -> bool {
    let a_rdns: Vec<_> = a.iter_rdn().collect();
    let b_rdns: Vec<_> = b.iter_rdn().collect();
    if a_rdns.len() != b_rdns.len() {
        return false;
    }
    for (a_rdn, b_rdn) in a_rdns.iter().zip(&b_rdns) {
        let a_avas: Vec<_> = a_rdn.iter().collect();
        let b_avas: Vec<_> = b_rdn.iter().collect();
        if a_avas.len() != b_avas.len() {
            return false;
        }
        // Bijective AVA matching, as an RDN is a set: every AVA of each
        // side matches some AVA of the other.
        for a_ava in &a_avas {
            if !b_avas
                .iter()
                .any(|b_ava| b_ava.oid == a_ava.oid && ava_values_match(&a_ava.value, &b_ava.value))
            {
                return false;
            }
        }
        for b_ava in &b_avas {
            if !a_avas
                .iter()
                .any(|a_ava| a_ava.oid == b_ava.oid && ava_values_match(&a_ava.value, &b_ava.value))
            {
                return false;
            }
        }
    }
    true
}

/// Compare two `AttributeTypeAndValue` values after RFC 4518
/// normalization, as the previous pkix-path did.
fn ava_values_match(a: &Any, b: &Any) -> bool {
    match (any_to_str_bytes(a), any_to_str_bytes(b)) {
        (Some(a), Some(b)) => normalized_eq(&a, &b),
        (None, None) => a.header().tag() == b.header().tag() && a.value() == b.value(),
        _ => false,
    }
}

/// The string content bytes of a `DirectoryString` value, transcoding
/// BMPString from UCS-2-BE to UTF-8. TeletexString and non-string types
/// are compared by tag and raw content.
fn any_to_str_bytes(a: &Any) -> Option<Cow<'_, [u8]>> {
    match a.header().tag() {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::VisibleString => {
            Some(Cow::Borrowed(a.value()))
        }
        Tag::BmpString => bmp_string_to_utf8(a.value()).map(Cow::Owned),
        _ => None,
    }
}

/// UCS-2 big-endian (the encoding of a BMPString) to UTF-8. Surrogates
/// and an odd octet count are malformed and match nothing.
fn bmp_string_to_utf8(bytes: &[u8]) -> Option<Vec<u8>> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 2) * 3);
    let mut buf = [0u8; 4];
    for chunk in bytes.as_chunks::<2>().0 {
        let ch = char::from_u32(u32::from(u16::from_be_bytes([chunk[0], chunk[1]])))?;
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
    Some(out)
}

/// Compare after ASCII case folding and collapsing insignificant spaces
/// (the RFC 4518 §2.4 step 6 subset the previous pkix-path applied).
fn normalized_eq(a: &[u8], b: &[u8]) -> bool {
    NormalizedIter::new(a).eq(NormalizedIter::new(b))
}

struct NormalizedIter<'a> {
    bytes: &'a [u8],
    pos: usize,
    pending_space: bool,
}

impl<'a> NormalizedIter<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        let start = bytes.iter().position(|&b| b != b' ').unwrap_or(bytes.len());
        let end = bytes[start..]
            .iter()
            .rposition(|&b| b != b' ')
            .map_or(start, |i| start + i + 1);
        Self {
            bytes: &bytes[start..end],
            pos: 0,
            pending_space: false,
        }
    }
}

impl Iterator for NormalizedIter<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        if self.pending_space {
            self.pending_space = false;
            while self.pos < self.bytes.len() && self.bytes[self.pos] == b' ' {
                self.pos += 1;
            }
        }
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        if b == b' ' {
            self.pending_space = true;
            Some(b' ')
        } else {
            Some(b.to_ascii_lowercase())
        }
    }
}

/// Why an `x509` credential is invalid, or a [`TrustStore`] cannot be
/// built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum X509Error {
    /// The `Credential` is not of type `x509`.
    #[error("the credential type is {0:#06x}, not x509")]
    NotX509(u16),
    /// The TLS encoding ends inside a value.
    #[error("the credential ends inside a value")]
    Truncated,
    /// A vector length is not minimally encoded, or uses the reserved
    /// prefix 0b11 (RFC 9420 §2.1.2: "MUST be treated as malformed").
    #[error("a vector length is not minimally encoded")]
    NonMinimalLength,
    /// Bytes follow the credential.
    #[error("bytes follow the credential")]
    TrailingBytes,
    /// `certificates` is empty: there is no end-entity certificate.
    #[error("the credential holds no certificate")]
    Empty,
    /// More than [`MAX_CERTIFICATES`] certificates.
    #[error("the credential holds more than {MAX_CERTIFICATES} certificates")]
    TooManyCertificates,
    /// A `cert_data` longer than [`MAX_CERTIFICATE_LEN`].
    #[error("certificate {index} is {length} octets, more than {MAX_CERTIFICATE_LEN}")]
    CertificateTooLong {
        /// Its position, 0 for the end entity.
        index: usize,
        /// Its length.
        length: usize,
    },
    /// A `cert_data` is not a DER X.509 certificate.
    #[error("certificate {index} is not a DER X.509 certificate")]
    NotDer {
        /// Its position, 0 for the end entity.
        index: usize,
    },
    /// A `cert_data` decodes but is not canonical DER: it does not
    /// re-encode to the same octets.
    #[error("certificate {index} is not canonical DER")]
    NonCanonicalDer {
        /// Its position, 0 for the end entity.
        index: usize,
    },
    /// The end entity's key is not an Ed25519 key with absent parameters
    /// and no unused bits (RFC 8410 §3), the signature algorithm of the
    /// suite (decision mimid-1wgh.191).
    #[error("the end-entity key is not an Ed25519 key")]
    NotEd25519,
    /// The end entity's key is not the LeafNode's `signature_key` (RFC
    /// 9420 §5.3).
    #[error("the end-entity key is not the LeafNode's signature_key")]
    KeyMismatch,
    /// An Update or UpdatePath leaf is not a valid successor of the `x509`
    /// leaf it replaces, or changes to or from `x509` (RFC 9420 §5.3.1;
    /// decision mimid-1wgh.192).
    #[error("the new credential is not a valid successor of the leaf's x509 credential")]
    NotASuccessor,
    /// A trust store input holds no certificate, too many, or one that is
    /// not X.509 (PEM or DER).
    #[error("a trust store certificate is unusable: {0}")]
    TrustStore(&'static str),
    /// The chain does not validate. Only where the caller refuses for it:
    /// a KeyPackage it adds itself, or its own credential.
    #[error("the x509 credential does not validate")]
    Chain(#[source] ChainProblem),
}

/// Why an `x509` credential whose encoding and binding are valid does not
/// validate: kept and reported, never a reason to refuse another member's
/// leaf (decisions mimid-1wgh.189, mimid-1wgh.190).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ChainProblem {
    /// A certificate of the path had expired at the time given.
    #[error("certificate {index} of the path has expired")]
    Expired {
        /// Its position in the path, 0 for the end entity.
        index: usize,
    },
    /// A certificate of the path was not yet valid at the time given.
    #[error("certificate {index} of the path is not yet valid")]
    NotYetValid {
        /// Its position in the path, 0 for the end entity.
        index: usize,
    },
    /// A path reached an anchor but fails RFC 5280 validation for a reason
    /// other than the dates.
    #[error("no valid path to a configured anchor: {reason}")]
    Untrusted {
        /// MIMI's wording for the failure.
        reason: String,
        /// What webpki said.
        #[source]
        source: webpki::Error,
    },
    /// The path fails one of MIMI's own checks: no path, a malformed
    /// extension, or an RSA key or KeyUsage local policy refuses.
    #[error("no valid path to a configured anchor: {0}")]
    UntrustedPolicy(String),
    /// The path validates, but no URI SAN of the end entity is a MIMI user
    /// URI, two differ, or the subjectAltName does not decode (decision mimid-1wgh.187).
    #[error("the certificate does not name exactly one user URI")]
    NoUserUri,
}

/// RFC 9420 §5.3 `Certificate`: one DER certificate, `cert_data`.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificate {
    cert_data: Vec<u8>,
}

impl Certificate {
    /// `cert_data`: the DER encoding, exactly as received.
    pub fn cert_data(&self) -> &[u8] {
        &self.cert_data
    }
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("cert_data_len", &self.cert_data.len())
            .finish()
    }
}

/// An `x509` credential whose encoding passed every check of the module
/// documentation. Only its checked constructors build one.
#[derive(Clone)]
pub struct X509Credential {
    certificates: Vec<Certificate>,
    /// `certificates`, decoded, in the same order.
    decoded: Vec<X509Certificate>,
}

impl PartialEq for X509Credential {
    fn eq(&self, other: &Self) -> bool {
        self.certificates == other.certificates
    }
}

impl Eq for X509Credential {}

impl std::fmt::Debug for X509Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X509Credential")
            .field("certificates", &self.certificates.len())
            .field("user_uri", &self.user_uri())
            .finish()
    }
}

impl X509Credential {
    /// An `x509` credential of `certificates`, DER, end entity first.
    ///
    /// # Errors
    ///
    /// As [`X509Credential::decode`], for the certificates and their count.
    pub fn new(certificates: Vec<Vec<u8>>) -> Result<Self, X509Error> {
        if certificates.is_empty() {
            return Err(X509Error::Empty);
        }
        if certificates.len() > MAX_CERTIFICATES {
            return Err(X509Error::TooManyCertificates);
        }
        let mut decoded = Vec::with_capacity(certificates.len());
        for (index, cert_data) in certificates.iter().enumerate() {
            decoded.push(decode_certificate(index, cert_data)?);
        }
        Ok(Self {
            certificates: certificates
                .into_iter()
                .map(|cert_data| Certificate { cert_data })
                .collect(),
            decoded,
        })
    }

    /// Decodes a whole RFC 9420 §5.3 `Credential` of type `x509`:
    /// `credential_type` (0x0002), then `Certificate certificates<V>`.
    ///
    /// # Errors
    ///
    /// [`X509Error::NotX509`] for another type, and the errors of the
    /// encoding checks in the module documentation.
    pub fn decode(credential: &[u8]) -> Result<Self, X509Error> {
        let mut reader = Reader { input: credential };
        let [high, low] = [reader.byte()?, reader.byte()?];
        let credential_type = u16::from_be_bytes([high, low]);
        if credential_type != CREDENTIAL_TYPE_X509 {
            return Err(X509Error::NotX509(credential_type));
        }
        let length = reader.varint()?;
        let content = reader.take(length)?;
        if !reader.input.is_empty() {
            return Err(X509Error::TrailingBytes);
        }
        Self::from_content(content)
    }

    /// Decodes the content of `certificates<V>` without its length: what
    /// OpenMLS keeps as an `x509` credential's serialized content.
    pub(crate) fn from_content(content: &[u8]) -> Result<Self, X509Error> {
        let mut reader = Reader { input: content };
        let mut certificates = Vec::new();
        while !reader.input.is_empty() {
            if certificates.len() == MAX_CERTIFICATES {
                return Err(X509Error::TooManyCertificates);
            }
            let index = certificates.len();
            let length = reader.varint()?;
            if length > MAX_CERTIFICATE_LEN {
                return Err(X509Error::CertificateTooLong { index, length });
            }
            certificates.push(reader.take(length)?.to_vec());
        }
        Self::new(certificates)
    }

    /// The whole `Credential`: `credential_type` 0x0002 and
    /// `certificates<V>`.
    pub fn encode(&self) -> Vec<u8> {
        let content = self.content();
        let mut out = Vec::with_capacity(content.len() + 6);
        out.extend_from_slice(&CREDENTIAL_TYPE_X509.to_be_bytes());
        write_varint(&mut out, content.len());
        out.extend_from_slice(&content);
        out
    }

    /// The content of `certificates<V>` without its length, as OpenMLS
    /// keeps it.
    pub(crate) fn content(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for certificate in &self.certificates {
            write_varint(&mut out, certificate.cert_data.len());
            out.extend_from_slice(&certificate.cert_data);
        }
        out
    }

    /// `certificates`, end entity first.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The SHA-256 of the end entity's `cert_data`, which names this
    /// certificate in reports.
    pub fn end_entity_sha256(&self) -> [u8; 32] {
        let end_entity = self
            .certificates
            .first()
            .map_or(&[][..], |c| c.cert_data.as_slice());
        Sha256::digest(end_entity).into()
    }

    /// The end entity, which [`X509Credential::new`] guarantees.
    fn end_entity(&self) -> Option<&X509Certificate> {
        self.decoded.first()
    }

    /// RFC 9420 §5.3: the end entity's subjectPublicKeyInfo must be
    /// `signature_key`. Read as an Ed25519 key, parameters absent and no
    /// unused bits (RFC 8410 §3), whose octets are `signature_key`
    /// (decision mimid-1wgh.191).
    ///
    /// # Errors
    ///
    /// [`X509Error::NotEd25519`] or [`X509Error::KeyMismatch`].
    pub fn check_binding(&self, signature_key: &[u8]) -> Result<(), X509Error> {
        let spki = &self
            .end_entity()
            .ok_or(X509Error::Empty)?
            .tbs_certificate()
            .subject_public_key_info();
        if spki.algorithm.oid != ID_ED25519 || spki.algorithm.parameters.is_some() {
            return Err(X509Error::NotEd25519);
        }
        let key = spki
            .subject_public_key
            .as_bytes()
            .ok_or(X509Error::NotEd25519)?;
        if key != signature_key {
            return Err(X509Error::KeyMismatch);
        }
        Ok(())
    }

    /// The end entity's URI SANs, or `None` if its subjectAltName
    /// extension does not decode (a URI SAN that is not ASCII, which
    /// IA5String cannot carry, is such a case) or appears more than once
    /// (RFC 5280 §4.2: "A certificate MUST NOT include more than one
    /// instance of a particular extension"). An untrusted extension that
    /// is malformed is dropped, not the certificate.
    fn uri_sans(&self) -> Option<Vec<String>> {
        let extensions = self
            .end_entity()?
            .tbs_certificate()
            .extensions()
            .map_or(&[][..], Vec::as_slice);
        let mut sans = extensions
            .iter()
            .filter(|e| e.extn_id == ID_CE_SUBJECT_ALT_NAME);
        let Some(san) = sans.next() else {
            return Some(Vec::new());
        };
        if sans.next().is_some() {
            return None;
        }
        let names = SubjectAltName::from_der(san.extn_value.as_bytes()).ok()?;
        Some(
            names
                .0
                .iter()
                .filter_map(|name| match name {
                    GeneralName::UniformResourceIdentifier(uri) => Some(uri.as_str().to_owned()),
                    _ => None,
                })
                .collect(),
        )
    }

    /// The user URI this credential presents: among the end entity's URI
    /// SANs, the one MIMI user URI (`mimi://<domain>/u/<id>`,
    /// [`is_user_uri`]), as its octets (decision mimid-1wgh.187, as refined
    /// on 2026-12-02). Other URI SANs, such as a client URI
    /// `mimi://<domain>/d/...`, are allowed and play no part:
    /// draft-mahy-mimi-identity-05 §6.1 shows a client certificate with
    /// both a client URI and the user's handle, and warns that "the
    /// correct semantics are applied to a URI, as they may be referring to
    /// different objects (ex: a handle versus a client identifier)".
    ///
    /// `None` when there is no user URI SAN, two that differ (one repeated
    /// octet for octet counts once), or a subjectAltName that does not
    /// decode. A user URI SAN with a character outside printable ASCII is
    /// no user URI: RFC 5280 §4.2.1.6 makes a URI SAN an RFC 3986 URI,
    /// which has no space, control or other character, though IA5String
    /// admits them. Comparing it with a user URI, after normalizing both,
    /// is the caller's.
    ///
    /// This is a claim until [`X509Credential::validate`] succeeds.
    pub fn user_uri(&self) -> Option<String> {
        let mut users: Vec<String> = self
            .uri_sans()?
            .into_iter()
            .filter(|uri| is_user_uri(uri))
            .collect();
        users.dedup();
        users.sort();
        users.dedup();
        match users.as_slice() {
            [uri] if uri.bytes().all(|b| b.is_ascii_graphic()) => Some(uri.clone()),
            _ => None,
        }
    }

    /// RFC 9420 §5.3 and §5.3.1, against `trust` at `now` (seconds since
    /// the UNIX epoch): an RFC 5280 path from the end entity to one of the
    /// store's anchors, through this credential's other certificates and
    /// the store's intermediates, every certificate of it valid at `now`;
    /// then [`X509Credential::user_uri`] names a user. The binding
    /// ([`X509Credential::check_binding`]) is a separate check.
    ///
    /// # Errors
    ///
    /// The [`ChainProblem`]. Of several candidate paths, the problem of
    /// the first one tried that reached an anchor is returned.
    pub fn validate(&self, trust: &TrustStore, now: u64) -> Result<(), ChainProblem> {
        let Some(end_entity) = self.decoded.first() else {
            return Err(ChainProblem::UntrustedPolicy(
                "no end-entity certificate".to_owned(),
            ));
        };
        let anchor_ders = trust
            .anchors
            .iter()
            .map(|cert| {
                cert.to_der().map(CertificateDer::from).map_err(|_| {
                    ChainProblem::UntrustedPolicy("a trust anchor does not encode".into())
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let anchors = anchor_ders
            .iter()
            .map(anchor_from_trusted_cert)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| ChainProblem::Untrusted {
                reason: "a trust anchor is not usable".to_owned(),
                source,
            })?;
        let mut pool: Vec<&X509Certificate> = self.decoded.iter().skip(1).collect();
        pool.extend(trust.intermediates.iter());
        let mut search = PathSearch {
            trust,
            anchors: &anchors,
            pool: &pool,
            now,
            attempts: 0,
            first_problem: None,
        };
        let mut path = vec![end_entity.clone()];
        if !search.extend(&mut path) {
            return Err(search.first_problem.unwrap_or_else(|| {
                ChainProblem::UntrustedPolicy("no path to a configured anchor".into())
            }));
        }
        if self.uri_sans().is_none() {
            return Err(ChainProblem::UntrustedPolicy(
                "the subjectAltName extension is malformed or repeated".into(),
            ));
        }
        if self.user_uri().is_none() {
            return Err(ChainProblem::NoUserUri);
        }
        Ok(())
    }
}

/// A bounded depth-first search for a path that validates.
struct PathSearch<'a, 'b> {
    trust: &'a TrustStore,
    anchors: &'a [TrustAnchor<'b>],
    pool: &'a [&'a X509Certificate],
    now: u64,
    attempts: usize,
    first_problem: Option<ChainProblem>,
}

impl PathSearch<'_, '_> {
    /// Whether `path` (end entity first) can be completed to a path that
    /// validates. `path` is left as it was given.
    fn extend(&mut self, path: &mut Vec<X509Certificate>) -> bool {
        let Some(tip) = path.last() else {
            return false;
        };
        let issuer = tip.tbs_certificate().issuer().clone();
        if self
            .trust
            .anchors
            .iter()
            .any(|anchor| names_match(anchor.tbs_certificate().subject(), &issuer))
        {
            if self.attempts >= MAX_PATH_ATTEMPTS {
                return false;
            }
            self.attempts += 1;
            match validate_webpki(path, self.anchors, self.now) {
                Ok(validated) => {
                    let problem = rsa_size_problem(&validated, MIN_RSA_BITS)
                        .or_else(|| ca_key_usage_problem(&validated));
                    match problem {
                        None => return true,
                        Some(problem) => {
                            if self.first_problem.is_none() {
                                self.first_problem = Some(ChainProblem::UntrustedPolicy(problem));
                            }
                        }
                    }
                }
                Err(error) => {
                    if self.first_problem.is_none() {
                        self.first_problem = Some(problem(path, &error));
                    }
                }
            }
        }
        if path.len() >= MAX_CERTIFICATES {
            return false;
        }
        for candidate in self.pool {
            if self.attempts >= MAX_PATH_ATTEMPTS {
                return false;
            }
            if !names_match(candidate.tbs_certificate().subject(), &issuer)
                || path.iter().any(|c| c == *candidate)
            {
                continue;
            }
            path.push((*candidate).clone());
            let found = self.extend(path);
            path.pop();
            if found {
                return true;
            }
        }
        false
    }
}

/// Validates `path` (end entity first, anchor excluded) under MIMI's
/// algorithm and EKU policy, with `anchors` as the trust anchors. Returns
/// the path webpki actually selected, which may be a subset of `path`.
fn validate_webpki(
    path: &[X509Certificate],
    anchors: &[TrustAnchor<'_>],
    now: u64,
) -> Result<Vec<X509Certificate>, webpki::Error> {
    let Some((end, _)) = path.split_first() else {
        return Err(webpki::Error::UnknownIssuer);
    };
    let end_der = CertificateDer::from(end.to_der().map_err(|_| webpki::Error::BadDer)?);
    let intermediate_ders = path[1..]
        .iter()
        .map(|cert| {
            cert.to_der()
                .map(CertificateDer::from)
                .map_err(|_| webpki::Error::BadDer)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let end_entity = webpki::EndEntityCert::try_from(&end_der)?;
    let observed = RefCell::new(None);
    {
        let observed = &observed;
        let verify = |verified: &webpki::VerifiedPath<'_>| -> Result<(), webpki::Error> {
            let mut certificates = Vec::new();
            certificates.push(verified.end_entity().der().into_owned());
            certificates.extend(
                verified
                    .intermediate_certificates()
                    .map(|certificate| certificate.der().into_owned()),
            );
            *observed.borrow_mut() = Some(certificates);
            Ok(())
        };
        end_entity.verify_for_usage(
            MIMI_SIG_ALGS,
            anchors,
            &intermediate_ders,
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(now)),
            AcceptAnyEku,
            None,
            Some(&verify),
        )?;
    }
    let actual_ders = observed.into_inner().ok_or(webpki::Error::UnknownIssuer)?;
    let mut actual = Vec::with_capacity(actual_ders.len());
    for der in actual_ders {
        let bytes = der.as_ref();
        let Some(cert) = path.iter().find(|candidate| {
            candidate
                .to_der()
                .is_ok_and(|encoded| encoded.as_slice() == bytes)
        }) else {
            return Err(webpki::Error::BadDer);
        };
        actual.push(cert.clone());
    }
    Ok(actual)
}

/// The [`ChainProblem`] of `error` from validating `path`.
///
/// webpki reports an expired or not-yet-valid certificate without its
/// index, so find the certificate whose matching validity boundary is the
/// one in the error.
fn problem(path: &[X509Certificate], error: &webpki::Error) -> ChainProblem {
    let find = |at: u64, not_after: bool| {
        path.iter()
            .position(|cert| {
                let validity = cert.tbs_certificate().validity();
                let boundary = if not_after {
                    validity.not_after
                } else {
                    validity.not_before
                };
                boundary.to_unix_duration().as_secs() == at
            })
            .unwrap_or(0)
    };
    match *error {
        webpki::Error::CertExpired { not_after, .. } => ChainProblem::Expired {
            index: find(not_after.as_secs(), true),
        },
        webpki::Error::CertNotValidYet { not_before, .. } => ChainProblem::NotYetValid {
            index: find(not_before.as_secs(), false),
        },
        _ => ChainProblem::Untrusted {
            reason: "the certificate path does not validate".to_owned(),
            source: error.clone(),
        },
    }
}

/// RFC 9420 §5.3.1: whether `new`, an Update or UpdatePath leaf's
/// credential, may replace `old`, the leaf's current one, when either is
/// `x509` (decision mimid-1wgh.192, the conservative reading while it is
/// open): both are `x509`, and the new end entity's URI SANs are the old
/// one's, as a set. Credentials of other types are not judged here.
///
/// # Errors
///
/// [`X509Error::NotASuccessor`].
pub fn check_successor(old: (u16, &[u8]), new: (u16, &[u8])) -> Result<(), X509Error> {
    match (old.0 == CREDENTIAL_TYPE_X509, new.0 == CREDENTIAL_TYPE_X509) {
        (false, false) => Ok(()),
        (true, true) => {
            let sans = |content| {
                X509Credential::from_content(content)
                    .ok()
                    .and_then(|c| c.uri_sans())
                    .map(|mut sans| {
                        sans.sort();
                        sans.dedup();
                        sans
                    })
            };
            match (sans(old.1), sans(new.1)) {
                (Some(old), Some(new)) if old == new => Ok(()),
                _ => Err(X509Error::NotASuccessor),
            }
        }
        _ => Err(X509Error::NotASuccessor),
    }
}

/// The anchors and intermediates an `x509` credential is validated
/// against, which the caller configures. Anchors are trusted as given
/// (RFC 5280 §6.1.1(d)); intermediates are only candidates for a path.
#[derive(Clone)]
pub struct TrustStore {
    anchors: Vec<X509Certificate>,
    intermediates: Vec<X509Certificate>,
}

impl std::fmt::Debug for TrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustStore")
            .field("anchors", &self.anchors.len())
            .field("intermediates", &self.intermediates.len())
            .finish()
    }
}

impl TrustStore {
    /// A store of `anchors` and `intermediates`, each a DER certificate.
    ///
    /// # Errors
    ///
    /// [`X509Error::TrustStore`] if there is no anchor, more than
    /// [`MAX_TRUST_STORE_CERTIFICATES`] of either, or a certificate that
    /// is not DER X.509.
    pub fn new(anchors: &[Vec<u8>], intermediates: &[Vec<u8>]) -> Result<Self, X509Error> {
        if anchors.is_empty() {
            return Err(X509Error::TrustStore("no anchor"));
        }
        if anchors.len() > MAX_TRUST_STORE_CERTIFICATES
            || intermediates.len() > MAX_TRUST_STORE_CERTIFICATES
        {
            return Err(X509Error::TrustStore("too many certificates"));
        }
        let decode = |der: &Vec<u8>| {
            X509Certificate::from_der(der).map_err(|_| X509Error::TrustStore("not DER X.509"))
        };
        Ok(Self {
            anchors: anchors.iter().map(decode).collect::<Result<_, _>>()?,
            intermediates: intermediates.iter().map(decode).collect::<Result<_, _>>()?,
        })
    }

    /// The DER certificates of `pem`, the text of PEM files the caller has
    /// read: every `CERTIFICATE` block, in order.
    ///
    /// # Errors
    ///
    /// [`X509Error::TrustStore`] if a block does not decode, or there are
    /// more than [`MAX_TRUST_STORE_CERTIFICATES`].
    pub fn pem_certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>, X509Error> {
        const END: &[u8] = b"-----END CERTIFICATE-----";
        let mut ders = Vec::new();
        let mut rest = pem;
        while let Some(at) = rest.windows(END.len()).position(|w| w == END) {
            let (block, after) = rest.split_at(at + END.len());
            if ders.len() == MAX_TRUST_STORE_CERTIFICATES {
                return Err(X509Error::TrustStore("too many certificates"));
            }
            let start = block
                .windows(11)
                .position(|w| w == b"-----BEGIN ")
                .ok_or(X509Error::TrustStore("a PEM block has no BEGIN line"))?;
            let certificate = X509Certificate::from_pem(&block[start..])
                .map_err(|_| X509Error::TrustStore("a PEM block is not an X.509 certificate"))?;
            ders.push(
                certificate
                    .to_der()
                    .map_err(|_| X509Error::TrustStore("a PEM certificate does not encode"))?,
            );
            rest = after;
        }
        Ok(ders)
    }

    /// How many anchors the store holds.
    pub fn anchor_count(&self) -> usize {
        self.anchors.len()
    }

    /// How many intermediates the store holds.
    pub fn intermediate_count(&self) -> usize {
        self.intermediates.len()
    }
}

/// Whether `uri` is a MIMI user URI, `mimi://<domain>/u/<id>`
/// (protocol-07 §2.1): the shape `mimid_agent_core::uri::user_uri_domain`
/// accepts, copied here because this crate sits below that one. Keep the
/// two in step.
pub fn is_user_uri(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("mimi://") else {
        return false;
    };
    let Some((domain, path)) = rest.split_once('/') else {
        return false;
    };
    let Some(id) = path.strip_prefix("u/") else {
        return false;
    };
    !domain.is_empty() && !id.is_empty() && !id.contains(['/', '?', '#'])
}

/// Reads a TLS `certificates<V>` body or `Credential`.
struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], X509Error> {
        if n > self.input.len() {
            return Err(X509Error::Truncated);
        }
        let (head, rest) = self.input.split_at(n);
        self.input = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, X509Error> {
        match self.take(1)? {
            [b] => Ok(*b),
            _ => Err(X509Error::Truncated),
        }
    }

    /// RFC 9420 §2.1.2 variable-length integer, minimal encoding only.
    fn varint(&mut self) -> Result<usize, X509Error> {
        let first = self.byte()?;
        let (value, min) = match first >> 6 {
            0 => (u32::from(first), 0),
            1 => (
                u32::from(first & 0x3f) << 8 | u32::from(self.byte()?),
                1 << 6,
            ),
            2 => {
                let mut value = u32::from(first & 0x3f);
                for _ in 0..3 {
                    value = value << 8 | u32::from(self.byte()?);
                }
                (value, 1 << 14)
            }
            _ => return Err(X509Error::NonMinimalLength),
        };
        if value < min {
            return Err(X509Error::NonMinimalLength);
        }
        usize::try_from(value).map_err(|_| X509Error::Truncated)
    }
}

/// Appends an RFC 9420 §2.1.2 length in its minimal encoding. Every
/// length written here is at most [`MAX_CERTIFICATES`] times
/// [`MAX_CERTIFICATE_LEN`] plus their lengths, well under 2^30.
fn write_varint(out: &mut Vec<u8>, length: usize) {
    let length = u32::try_from(length).unwrap_or(u32::MAX) & 0x3fff_ffff;
    if length < 1 << 6 {
        out.push(length.to_be_bytes()[3]);
    } else if length < 1 << 14 {
        let [_, _, high, low] = length.to_be_bytes();
        out.extend_from_slice(&[0x40 | high, low]);
    } else {
        let [b0, b1, b2, b3] = length.to_be_bytes();
        out.extend_from_slice(&[0x80 | b0, b1, b2, b3]);
    }
}

/// Decodes `cert_data` as a canonical DER certificate.
fn decode_certificate(index: usize, cert_data: &[u8]) -> Result<X509Certificate, X509Error> {
    if cert_data.len() > MAX_CERTIFICATE_LEN {
        return Err(X509Error::CertificateTooLong {
            index,
            length: cert_data.len(),
        });
    }
    let certificate =
        X509Certificate::from_der(cert_data).map_err(|_| X509Error::NotDer { index })?;
    match certificate.to_der() {
        Ok(again) if again == cert_data => Ok(certificate),
        _ => Err(X509Error::NonCanonicalDer { index }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_path_is_refused_without_panicking() {
        assert!(matches!(
            validate_webpki(&[], &[], 0),
            Err(webpki::Error::UnknownIssuer)
        ));
    }

    #[test]
    fn a_malformed_rsa_public_key_is_a_problem_not_a_non_rsa_key() {
        let spki = x509_cert::SubjectPublicKeyInfo {
            algorithm: x509_cert::AlgorithmIdentifier {
                oid: RSA_ENCRYPTION,
                parameters: Some(der::Any::null()),
            },
            subject_public_key: der::asn1::BitString::from_bytes(&[0x30, 0x00]).unwrap(),
        };
        assert!(matches!(rsa_modulus_bits(&spki), Err(())));
    }

    fn fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/x509/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
    }

    /// A fixture of mimid-server's, whose PKIX tests already carry an
    /// RSA-1024 certificate (bead mimid-hehk.246).
    fn server_fixture(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/../mimid-server/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
    }

    #[test]
    fn rsa_moduli_below_the_minimum_are_refused_and_2048_bits_is_accepted() {
        let small = X509Certificate::from_pem(server_fixture("pkix/rsa1024.pem")).unwrap();
        assert_eq!(
            rsa_modulus_bits(small.tbs_certificate().subject_public_key_info()),
            Ok(Some(1024))
        );
        assert_eq!(
            rsa_size_problem(std::slice::from_ref(&small), MIN_RSA_BITS).as_deref(),
            Some("RSA key too small at chain index 0")
        );
        // The public path: a 1024-bit end entity is refused for its size.
        let ca = TrustStore::pem_certificates(&server_fixture("tls/ca.pem")).unwrap();
        let trust = TrustStore::new(&ca, &[]).unwrap();
        let credential = X509Credential::new(vec![small.to_der().unwrap()]).unwrap();
        assert_eq!(
            credential.validate(&trust, 1_794_787_200),
            Err(ChainProblem::UntrustedPolicy(
                "RSA key too small at chain index 0".to_owned()
            ))
        );
        let error = credential.validate(&trust, 1_794_787_200).unwrap_err();
        assert!(
            std::error::Error::source(&error).is_none(),
            "a local policy problem has no external cause"
        );

        // Exactly MIN_RSA_BITS: the RSA-2048 intermediate of the sizing
        // chain is accepted.
        let at = X509Certificate::from_der(&fixture("rsa-int.der")).unwrap();
        assert_eq!(
            rsa_modulus_bits(at.tbs_certificate().subject_public_key_info()),
            Ok(Some(MIN_RSA_BITS))
        );
        assert_eq!(rsa_size_problem(&[at], MIN_RSA_BITS), None);
    }

    /// `count` distinct, invalidly signed certificates with ec-int's
    /// subject and issuer: flipping a signature octet keeps the DER
    /// canonical and the names, and changes what path validation tries.
    fn fake_intermediates(real: &[u8], count: usize) -> Vec<Vec<u8>> {
        (1..=count)
            .map(|mask| {
                let mut fake = real.to_vec();
                let last = fake.len() - 1;
                fake[last] ^= u8::try_from(mask).unwrap();
                X509Certificate::from_der(&fake).expect("canonical DER");
                fake
            })
            .collect()
    }

    #[test]
    fn path_search_stops_at_the_attempt_limit() {
        const NOW: u64 = 1_780_272_000; // 2026-06-01, inside every fixture
        let leaf = fixture("alice.der");
        let int = fixture("ec-int.der");
        let credential = X509Credential::new(vec![leaf]).unwrap();
        let trust_with = |mut intermediates: Vec<Vec<u8>>| {
            intermediates.push(int.clone());
            TrustStore::new(&[fixture("ec-root.der")], &intermediates).unwrap()
        };

        // MAX_PATH_ATTEMPTS - 1 failed candidates and the real
        // intermediate: the 16th path tried validates.
        let trust = trust_with(fake_intermediates(&int, MAX_PATH_ATTEMPTS - 1));
        assert_eq!(credential.validate(&trust, NOW), Ok(()));

        // One more failed candidate: the real intermediate is the 17th
        // path, which the bound does not reach.
        let trust = trust_with(fake_intermediates(&int, MAX_PATH_ATTEMPTS));
        assert!(matches!(
            credential.validate(&trust, NOW),
            Err(ChainProblem::Untrusted { .. } | ChainProblem::UntrustedPolicy(_))
        ));
    }

    #[test]
    fn a_trust_store_holds_at_most_the_limit_of_each_kind() {
        let root = fixture("ec-root.der");
        let int = fixture("ec-int.der");
        let at_anchors = TrustStore::new(&vec![root.clone(); MAX_TRUST_STORE_CERTIFICATES], &[])
            .expect("MAX_TRUST_STORE_CERTIFICATES anchors");
        assert_eq!(at_anchors.anchor_count(), MAX_TRUST_STORE_CERTIFICATES);
        assert!(matches!(
            TrustStore::new(&vec![root.clone(); MAX_TRUST_STORE_CERTIFICATES + 1], &[]),
            Err(X509Error::TrustStore("too many certificates"))
        ));
        let at_intermediates = TrustStore::new(
            std::slice::from_ref(&root),
            &vec![int.clone(); MAX_TRUST_STORE_CERTIFICATES],
        )
        .expect("MAX_TRUST_STORE_CERTIFICATES intermediates");
        assert_eq!(
            at_intermediates.intermediate_count(),
            MAX_TRUST_STORE_CERTIFICATES
        );
        assert!(matches!(
            TrustStore::new(
                std::slice::from_ref(&root),
                &vec![int; MAX_TRUST_STORE_CERTIFICATES + 1]
            ),
            Err(X509Error::TrustStore("too many certificates"))
        ));

        let pem = fixture("ec-root.pem");
        let at = TrustStore::pem_certificates(&pem.repeat(MAX_TRUST_STORE_CERTIFICATES))
            .expect("MAX_TRUST_STORE_CERTIFICATES PEM certificates");
        assert_eq!(at.len(), MAX_TRUST_STORE_CERTIFICATES);
        assert!(matches!(
            TrustStore::pem_certificates(&pem.repeat(MAX_TRUST_STORE_CERTIFICATES + 1)),
            Err(X509Error::TrustStore("too many certificates"))
        ));
    }
}
