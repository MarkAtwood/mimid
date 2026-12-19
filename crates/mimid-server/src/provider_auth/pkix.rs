//! Mechanism 3 of mimid-75nk (bead mimid-75nk.5): a PKIX client
//! certificate from configured trust anchors
//! (draft-atwood-mimi-provider-auth-00 §7).
//!
//! The certificate is the one the request's connection presented
//! ([`ClientCertificate`](crate::tls::ClientCertificate), from mimid's own TLS listener or a trusted
//! proxy; [`crate::tls`]). It authenticates the `From` domain when:
//!
//! - its path validates per RFC 5280 against the anchors configured for
//!   that domain (`[provider_auth.peers."<domain>"] pkix_anchors`) or for
//!   every domain (`[provider_auth] pkix_anchors`), at the current time,
//!   with RSA keys of at least [`MIN_RSA_BITS`] bits;
//! - an extended key usage extension, if the leaf has one, includes
//!   id-kp-clientAuth (§7); and
//! - a subjectAltName dNSName of the leaf matches the `From` domain as a
//!   DNS-ID (RFC 9525, through rustls-webpki); the subject common name is
//!   never used.
//!
//! The check runs on every request, against that request's `From`, so a
//! connection authenticated for one domain cannot send as another.
//!
//! An anchor configured for one peer is used only for that peer, so a CA
//! a peer runs for itself cannot vouch for anyone else.
//!
//! # Limitations
//!
//! - No revocation checking (CRL or OCSP).
//! - No certificate-policy constraints are applied (RFC 5280
//!   `initial-policy-set` is any policy).
//! - A wildcard dNSName matches one leftmost label, as RFC 9525 §6.3
//!   allows, but not over a single-label suffix (`*.example`;
//!   rustls-webpki requires at least two labels after the wildcard). The
//!   draft does not say whether MIMI allows wildcards.
//! - RSA keys are verified by ring for moduli of 2048 through 8192 bits:
//!   an RSA key above 8192 bits is refused although [`MIN_RSA_BITS`] names
//!   no maximum.
//! - A CA certificate on the path webpki validated whose KeyUsage
//!   extension is present must include keyCertSign; webpki ignores
//!   KeyUsage, so mimid checks it. Presented certificates webpki does not
//!   put on that path are not checked.
//! - Through a proxy only the leaf arrives, so an intermediate CA must be
//!   configured as an anchor itself.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use der::Decode;
use der::asn1::ObjectIdentifier;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::{Error as PemError, PemObject};
use sha2::{Digest, Sha256};
use webpki::anchor_from_trusted_cert;
use x509_cert::Certificate;
use x509_cert::ext::pkix::ExtendedKeyUsage;

use super::path;
use super::{
    AuthenticatedProvider, BoxFuture, InboundRequest, Mechanism, Outcome, ProviderAuthConfig,
    ProviderAuthenticator, Refusal,
};
use crate::config::Domain;

/// The smallest RSA modulus accepted anywhere in a path. INVENTED, NOT
/// FROM SPEC: the draft leaves algorithms to local policy.
pub const MIN_RSA_BITS: u32 = 2048;

/// The most certificates a presented chain may hold, leaf included.
/// INVENTED, NOT FROM SPEC.
pub const MAX_CHAIN_LEN: usize = 5;

/// RFC 5280 §4.2.1.12 id-kp-clientAuth.
const CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");

/// RFC 5280 §4.2.1.12 id-ce-extKeyUsage.
const EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");

/// A configured anchor file that cannot be used.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PkixConfigError {
    /// The file cannot be read as PEM.
    #[error("cannot read a PEM certificate from {}", path.display())]
    Pem {
        /// The file.
        path: PathBuf,
        /// Why the PEM reader failed: a missing file, its permissions, a
        /// malformed section, or an I/O error partway through.
        #[source]
        source: PemError,
    },
    /// The file holds no PEM certificate.
    #[error("{} holds no PEM certificate", path.display())]
    Empty {
        /// The file.
        path: PathBuf,
    },
    /// A certificate in the file is not DER X.509.
    #[error("{} holds a certificate that is not X.509", path.display())]
    Certificate {
        /// The file.
        path: PathBuf,
        /// What the DER decoder said.
        #[source]
        source: der::Error,
    },
    /// A certificate in the file cannot be read as a trust anchor.
    #[error("{} holds a certificate that cannot be a trust anchor: {reason}", path.display())]
    Anchor {
        /// The file.
        path: PathBuf,
        /// What webpki said.
        reason: String,
    },
}

/// One configured anchor: its DER, to recognize it in a presented chain,
/// and the certificate webpki derives the anchor from.
struct Anchor {
    der: Vec<u8>,
    certificate: CertificateDer<'static>,
}

/// Mechanism 3: client certificates checked against configured anchors.
pub struct PkixCertificates {
    global: Vec<Anchor>,
    peers: BTreeMap<Domain, Vec<Anchor>>,
}

impl std::fmt::Debug for PkixCertificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkixCertificates")
            .field("global", &self.global.len())
            .field("peers", &self.peers.keys().collect::<Vec<_>>())
            .finish()
    }
}

fn load(path: &Path) -> Result<Vec<Anchor>, PkixConfigError> {
    let ders: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect)
        .map_err(|source| PkixConfigError::Pem {
            path: path.to_owned(),
            source,
        })?;
    if ders.is_empty() {
        return Err(PkixConfigError::Empty {
            path: path.to_owned(),
        });
    }
    ders.into_iter()
        .map(|der| {
            Certificate::from_der(&der).map_err(|source| PkixConfigError::Certificate {
                path: path.to_owned(),
                source,
            })?;
            anchor_from_trusted_cert(&der).map_err(|reason| PkixConfigError::Anchor {
                path: path.to_owned(),
                reason: reason.to_string(),
            })?;
            Ok(Anchor {
                der: der.to_vec(),
                certificate: der,
            })
        })
        .collect()
}

fn load_all(paths: &[PathBuf]) -> Result<Vec<Anchor>, PkixConfigError> {
    let mut anchors = Vec::new();
    for path in paths {
        anchors.extend(load(path)?);
    }
    Ok(anchors)
}

impl PkixCertificates {
    /// The anchors `config` names, or `None` if it names none.
    ///
    /// # Errors
    ///
    /// A file that cannot be read as PEM, holds no certificate, or holds a
    /// certificate that is not usable as a trust anchor.
    pub fn new(config: &ProviderAuthConfig) -> Result<Option<Self>, PkixConfigError> {
        let global = load_all(&config.pkix_anchors)?;
        let mut peers = BTreeMap::new();
        for (domain, peer) in &config.peers {
            if !peer.pkix_anchors.is_empty() {
                peers.insert(domain.clone(), load_all(&peer.pkix_anchors)?);
            }
        }
        Ok((!global.is_empty() || !peers.is_empty()).then_some(Self { global, peers }))
    }

    /// How many anchors are configured, for every domain and per peer.
    pub fn counts(&self) -> (usize, usize) {
        (self.global.len(), self.peers.values().map(Vec::len).sum())
    }

    /// The §7 check of `chain` (leaf first, DER) for `from` at `now`.
    fn check(&self, chain: &[Vec<u8>], from: &Domain, now: i64) -> Outcome {
        let anchors: Vec<&Anchor> = self
            .global
            .iter()
            .chain(self.peers.get(from).into_iter().flatten())
            .collect();
        if anchors.is_empty() {
            return Outcome::NotApplicable;
        }
        if chain.is_empty() || chain.len() > MAX_CHAIN_LEN {
            return Outcome::Refused(Refusal::Certificate("chain length"));
        }
        // A client may send the anchor itself at the end of its chain.
        let mut presented = chain;
        while let [rest @ .., last] = presented
            && !rest.is_empty()
            && anchors.iter().any(|a| a.der == *last)
        {
            presented = rest;
        }
        let Ok(certs) = presented
            .iter()
            .map(|der| Certificate::from_der(der))
            .collect::<Result<Vec<_>, _>>()
        else {
            return Outcome::Refused(Refusal::Certificate("not X.509"));
        };
        let cert_ders: Vec<CertificateDer<'_>> = presented
            .iter()
            .map(|der| CertificateDer::from_slice(der))
            .collect();
        let anchor_ders: Vec<&CertificateDer<'_>> =
            anchors.iter().map(|anchor| &anchor.certificate).collect();
        let validated = match path::validate(&cert_ders, &anchor_ders, now) {
            Ok(validated) => validated,
            Err(error) => {
                return Outcome::Refused(Refusal::CertificatePath {
                    reason: path::error_string(&error, &cert_ders),
                    source: error,
                });
            }
        };
        if let Some(problem) = path::rsa_size_problem(&validated.certificates, MIN_RSA_BITS) {
            return Outcome::Refused(Refusal::CertificatePathPolicy(problem));
        }
        if let Some(problem) = path::ca_key_usage_problem(&validated.certificates) {
            return Outcome::Refused(Refusal::CertificatePathPolicy(problem));
        }
        let leaf = &certs[0];
        match client_auth(leaf) {
            Ok(true) => {}
            Ok(false) => return Outcome::Refused(Refusal::Certificate("no clientAuth")),
            Err(()) => return Outcome::Refused(Refusal::Certificate("malformed extKeyUsage")),
        }
        let name = match path::dns_name(from.as_str()) {
            Ok(name) => name,
            Err(()) => return Outcome::Refused(Refusal::Certificate("domain is not a DNS-ID")),
        };
        if path::verify_dns_name(&cert_ders[0], &name).is_err() {
            return Outcome::Refused(Refusal::Certificate("no dNSName for the domain"));
        }
        Outcome::Authenticated(AuthenticatedProvider {
            domain: from.clone(),
            mechanism: Mechanism::Pkix,
            key_id: leaf_key_id(&chain[0]),
            dnssec: None,
        })
    }
}

/// The key id of a certificate-authenticated provider: `sha256:` and the
/// hex SHA-256 of the leaf's DER.
pub(super) fn leaf_key_id(leaf: &[u8]) -> String {
    let mut key_id = String::from("sha256:");
    for b in Sha256::digest(leaf) {
        let _ = write!(key_id, "{b:02x}");
    }
    key_id
}

/// Whether the leaf may authenticate a client: it has no extended key
/// usage extension, or one that lists id-kp-clientAuth (§7). `Err` if the
/// extension does not decode.
pub(super) fn client_auth(leaf: &Certificate) -> Result<bool, ()> {
    let Some(ext) = leaf
        .tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .find(|e| e.extn_id == EXT_KEY_USAGE)
    else {
        return Ok(true);
    };
    let usage = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes()).map_err(drop)?;
    Ok(usage.0.contains(&CLIENT_AUTH))
}

impl ProviderAuthenticator for PkixCertificates {
    fn authenticate<'a>(&'a self, request: &'a InboundRequest<'a>) -> BoxFuture<'a, Outcome> {
        let outcome = match request.certificate {
            None => Outcome::NotApplicable,
            Some(certificate) => self.check(&certificate.chain, request.from, request.now),
        };
        Box::pin(std::future::ready(outcome))
    }
}

#[cfg(test)]
#[path = "pkix_tests.rs"]
mod tests;
