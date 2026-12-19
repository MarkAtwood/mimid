//! The RFC 5280 path validation the provider-authentication mechanisms
//! share: rustls-webpki with ring, under MIMI's algorithm, key-size and
//! EKU policy (Mark 2026-12-16).
//!
//! webpki applies an EKU validator to every certificate of a path, while
//! MIMI checks EKU only on the leaf (`pkix::client_auth`) or not at all
//! (DANE-EE, and X.509 MLS credentials). The validator here therefore
//! accepts every well-formed EKU and an absent one; the mechanism's own
//! leaf rule is applied afterwards.
//!
//! webpki also ignores KeyUsage. MIMI's previous pkix-path configuration
//! required a CA's KeyUsage, when present, to include keyCertSign, so the
//! caller applies [`ca_key_usage_problem`] to the path webpki validated,
//! below the anchor.
//!
//! # Limitations
//!
//! - ring's RSA constants verify moduli of 2048 through 8192 bits only.
//!   MIMI's policy names a minimum (`MIN_RSA_BITS`) and no maximum, so an
//!   RSA key above 8192 bits is now refused where pkix-path accepted it.
//! - EKU is checked only as MIMI needs it: webpki refuses an empty EKU
//!   extension before the custom validator runs, and the validator
//!   rejects a malformed KeyPurposeId. MIMI's previous path validator did
//!   not inspect EKU content, so a path with such a malformed extension
//!   is now refused.
//! - MIMI's RSA and KeyUsage checks run on the path webpki returns. If
//!   webpki itself refuses a key first (for example an RSA modulus below
//!   its 2048-bit floor), the reason is webpki's, not MIMI's.
//! - Refusal reasons other than the mapped no-path, validity, RSA-size
//!   and KeyUsage cases use webpki's wording, not pkix-path's.
//! - No revocation: callers pass no CRLs.

use std::cell::RefCell;

use der::Decode;
use der::asn1::{ObjectIdentifier, UintRef};
use rustls::pki_types::{
    CertificateDer, ServerName, SignatureVerificationAlgorithm, TrustAnchor, UnixTime,
};
use webpki::{ExtendedKeyUsageValidator, KeyPurposeIdIter, anchor_from_trusted_cert};
use x509_cert::Certificate;
use x509_cert::ext::pkix::KeyUsage;

/// RFC 8017 §A.1 rsaEncryption.
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// RFC 5280 §4.2.1.3 id-ce-keyUsage.
const ID_CE_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

/// The signature algorithms MIMI accepts: RSA PKCS#1 v1.5 with SHA-256,
/// SHA-384 or SHA-512, and ECDSA P-256/SHA-256 or P-384/SHA-384. Both the
/// parameters-present and parameters-absent RSA AlgorithmIdentifiers are
/// here (RFC 4055 §5). No Ed25519, RSA-PSS or P-521: the suite's own
/// algorithms and the ones the previous pkix-path configuration accepted.
pub(super) const MIMI_SIG_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::ring::RSA_PKCS1_2048_8192_SHA256,
    webpki::ring::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    webpki::ring::RSA_PKCS1_2048_8192_SHA384,
    webpki::ring::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    webpki::ring::RSA_PKCS1_2048_8192_SHA512,
    webpki::ring::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    webpki::ring::ECDSA_P256_SHA256,
    webpki::ring::ECDSA_P384_SHA384,
];

/// Accepts every well-formed EKU and an absent one. A malformed
/// KeyPurposeId is rejected; webpki rejects an empty EKU extension before
/// it calls this validator (see the module docs).
pub(super) struct AcceptAnyEku;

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

/// Whether any certificate's RSA key is outside the size MIMI's policy
/// names: below `min_bits`, or above ring's 8192-bit ceiling (the named
/// limitation of this module). Returns the reason and the chain index.
pub(super) fn rsa_size_problem(
    certificates: &[CertificateDer<'_>],
    min_bits: u32,
) -> Option<String> {
    for (index, der) in certificates.iter().enumerate() {
        let cert = Certificate::from_der(der.as_ref()).ok()?;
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

/// Whether a path certificate's KeyUsage, if present, allows certificate
/// signing. MIMI's previous pkix-path policy applied this to every CA in
/// the path and not to the end entity; webpki ignores KeyUsage.
pub(super) fn ca_key_usage_problem(path: &[CertificateDer<'_>]) -> Option<String> {
    for (index, der) in path.iter().enumerate().skip(1) {
        let Ok(cert) = Certificate::from_der(der.as_ref()) else {
            return Some("certificate is not X.509".to_owned());
        };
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

/// The chain index whose validity boundary webpki reported. webpki's
/// error carries the boundary but no index.
fn validity_index(certificates: &[CertificateDer<'_>], at: u64, not_after: bool) -> usize {
    certificates
        .iter()
        .position(|der| {
            let Ok(cert) = Certificate::from_der(der.as_ref()) else {
                return false;
            };
            let validity = cert.tbs_certificate().validity();
            let boundary = if not_after {
                validity.not_after
            } else {
                validity.not_before
            };
            boundary.to_unix_duration().as_secs() == at
        })
        .unwrap_or(0)
}

/// `error` in the words MIMI's provider-authentication refusals have
/// always used, so the mechanism's callers see the same stable reasons.
/// The cases without a wording of MIMI's own get a generic one; the
/// webpki error is kept as the refusal's source, so the detail is in the
/// source chain and is not repeated in this text.
pub(super) fn error_string(error: &webpki::Error, certificates: &[CertificateDer<'_>]) -> String {
    match *error {
        webpki::Error::UnknownIssuer => "no path to a trusted anchor".to_owned(),
        webpki::Error::CertExpired { not_after, .. } => format!(
            "validity period check failed at chain index {}",
            validity_index(certificates, not_after.as_secs(), true)
        ),
        webpki::Error::CertNotValidYet { not_before, .. } => format!(
            "validity period check failed at chain index {}",
            validity_index(certificates, not_before.as_secs(), false)
        ),
        _ => "the certificate path does not validate".to_owned(),
    }
}

/// The path webpki actually validated: the end entity first, then the
/// intermediates it chose, in order. Trust anchors are not in it.
pub(super) struct ValidatedPath {
    pub(super) certificates: Vec<CertificateDer<'static>>,
}

/// Validates `certificates` (end entity first) against `anchors`, with
/// MIMI's algorithms and no EKU requirement, at `now` (seconds since the
/// UNIX epoch). No revocation.
///
/// The returned path is the one webpki selected, not necessarily every
/// certificate the caller presented: a caller with extra presented
/// certificates applies MIMI's policy checks to this path only.
pub(super) fn validate(
    certificates: &[CertificateDer<'_>],
    anchors: &[&CertificateDer<'_>],
    now: i64,
) -> Result<ValidatedPath, webpki::Error> {
    let Some((end, _)) = certificates.split_first() else {
        return Err(webpki::Error::UnknownIssuer);
    };
    let trust = anchors
        .iter()
        .map(|anchor| anchor_from_trusted_cert(anchor))
        .collect::<Result<Vec<TrustAnchor<'_>>, _>>()?;
    let end_entity = webpki::EndEntityCert::try_from(end)?;
    let observed = RefCell::new(None);
    {
        let observed = &observed;
        let verify = |path: &webpki::VerifiedPath<'_>| -> Result<(), webpki::Error> {
            let mut certificates = Vec::new();
            certificates.push(path.end_entity().der().into_owned());
            certificates.extend(
                path.intermediate_certificates()
                    .map(|certificate| certificate.der().into_owned()),
            );
            *observed.borrow_mut() = Some(certificates);
            Ok(())
        };
        end_entity.verify_for_usage(
            MIMI_SIG_ALGS,
            &trust,
            &certificates[1..],
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(
                u64::try_from(now).unwrap_or(0),
            )),
            AcceptAnyEku,
            None,
            Some(&verify),
        )?;
    }
    let certificates = observed.into_inner().ok_or(webpki::Error::UnknownIssuer)?;
    Ok(ValidatedPath { certificates })
}

/// The DNS-ID the leaf must name, as a webpki `ServerName`.
pub(super) fn dns_name(name: &str) -> Result<ServerName<'static>, ()> {
    ServerName::try_from(name.to_owned()).map_err(|_| ())
}

/// Whether `certificate` names `name` as a DNS-ID (RFC 9525, as webpki
/// implements it).
pub(super) fn verify_dns_name(
    certificate: &CertificateDer<'_>,
    name: &ServerName<'_>,
) -> Result<(), ()> {
    let end_entity = webpki::EndEntityCert::try_from(certificate).map_err(|_| ())?;
    end_entity
        .verify_is_valid_for_subject_name(name)
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_chain_is_refused_without_panicking() {
        assert!(matches!(
            validate(&[], &[], 0),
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
}
