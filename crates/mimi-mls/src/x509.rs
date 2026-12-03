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
//!   moduli of at least [`MIN_RSA_BITS`] bits) or ECDSA P-256 or P-384,
//!   the algorithms crate-pkix's pkix-path verifies. A CA that signs with
//!   Ed25519 or RSA-PSS does not validate. The end entity's own key is
//!   Ed25519, the signature scheme of the one suite mimid supports.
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

use der::asn1::ObjectIdentifier;
use der::{Decode, DecodePem, Encode};
use pkix_path::{DefaultVerifier, TrustAnchor, ValidationPolicy, names_match, validate_path};
use sha2::{Digest, Sha256};
use x509_cert::Certificate as X509Certificate;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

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
    /// No path to a configured anchor was found, or every path found fails
    /// RFC 5280 validation for a reason other than the dates.
    #[error("no valid path to a configured anchor: {0}")]
    Untrusted(String),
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
            .tbs_certificate
            .subject_public_key_info;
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
            .tbs_certificate
            .extensions
            .as_deref()
            .unwrap_or_default();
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
            return Err(ChainProblem::Untrusted(
                "no end-entity certificate".to_owned(),
            ));
        };
        let mut pool: Vec<&X509Certificate> = self.decoded.iter().skip(1).collect();
        pool.extend(trust.intermediates.iter());
        let mut policy = ValidationPolicy::new(now);
        policy.min_rsa_key_bits = Some(MIN_RSA_BITS);
        policy.max_path_len = u8::try_from(MAX_CERTIFICATES - 1).unwrap_or(u8::MAX);
        let mut search = PathSearch {
            trust,
            pool: &pool,
            policy: &policy,
            attempts: 0,
            first_problem: None,
        };
        let mut path = vec![end_entity.clone()];
        if !search.extend(&mut path) {
            return Err(search.first_problem.unwrap_or_else(|| {
                ChainProblem::Untrusted("no path to a configured anchor".into())
            }));
        }
        if self.user_uri().is_none() {
            return Err(ChainProblem::NoUserUri);
        }
        Ok(())
    }
}

/// A bounded depth-first search for a path that validates.
struct PathSearch<'a> {
    trust: &'a TrustStore,
    pool: &'a [&'a X509Certificate],
    policy: &'a ValidationPolicy,
    attempts: usize,
    first_problem: Option<ChainProblem>,
}

impl PathSearch<'_> {
    /// Whether `path` (end entity first) can be completed to a path that
    /// validates. `path` is left as it was given.
    fn extend(&mut self, path: &mut Vec<X509Certificate>) -> bool {
        let Some(tip) = path.last() else {
            return false;
        };
        let issuer = tip.tbs_certificate.issuer.clone();
        if self
            .trust
            .anchors
            .iter()
            .any(|anchor| names_match(&anchor.subject, &issuer))
        {
            if self.attempts >= MAX_PATH_ATTEMPTS {
                return false;
            }
            self.attempts += 1;
            match validate_path(path, &self.trust.anchors, self.policy, &DefaultVerifier) {
                Ok(_) => return true,
                Err(error) => {
                    if self.first_problem.is_none() {
                        self.first_problem = Some(problem(path, self.policy, &error));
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
            if !names_match(&candidate.tbs_certificate.subject, &issuer)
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

/// The [`ChainProblem`] of `error` from validating `path` under `policy`.
fn problem(
    path: &[X509Certificate],
    policy: &ValidationPolicy,
    error: &pkix_path::Error,
) -> ChainProblem {
    if let pkix_path::Error::ValidityPeriod { index } = error {
        let index = *index;
        let expired = path.get(index).is_some_and(|c| {
            c.tbs_certificate
                .validity
                .not_after
                .to_unix_duration()
                .as_secs()
                < policy.current_time_unix
        });
        return if expired {
            ChainProblem::Expired { index }
        } else {
            ChainProblem::NotYetValid { index }
        };
    }
    ChainProblem::Untrusted(error.to_string())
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
    anchors: Vec<TrustAnchor>,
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
            anchors: anchors
                .iter()
                .map(|der| decode(der).map(TrustAnchor::from_cert))
                .collect::<Result<_, _>>()?,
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
