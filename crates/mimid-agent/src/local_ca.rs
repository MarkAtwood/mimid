//! `[tls] source = "local-ca"`: a certificate authority of the agent's
//! own, for a user with no domain of their own
//! (docs/design/frontend-auth.md §5.2 rank 3, §6.6; bead mimid-e13m.9).
//!
//! It is the last resort of §5.2's ranking, and the most upsetting path in
//! that note, because the user installs the CA on every device. What it
//! buys is a certificate their clients then trust for good: Element X
//! reads Android's user CA store, iOS trusts it once the profile is fully
//! trusted, and the desktop clients take it in the system store. The
//! alternative mimid does **not** offer is a self-signed certificate with
//! a warning on every new device, which Element X, Monal and Dino refuse
//! outright (§5.1).
//!
//! # What is made, and where
//!
//! In the state directory, all INVENTED names:
//!
//! | File | Mode | What |
//! |---|---|---|
//! | [`CA_KEY_FILE`] | 0600 | the CA's private key |
//! | [`CA_CERT_FILE`] | 0644 | the CA certificate, which the user installs |
//! | [`LEAF_KEY_FILE`] | 0600 | the listener's private key |
//! | [`LEAF_CERT_FILE`] | 0644 | the listener's certificate and the CA above it |
//! | [`NAMES_FILE`] | 0644 | the names both were made for |
//!
//! **The CA is name-constrained** (RFC 5280 §4.2.1.10) to exactly the
//! `[tls] names`, as DNS-name and IP-address permitted subtrees, with the
//! forms the names lack excluded whole (no DNS name among them excludes
//! every DNS name; no IPv4 or IPv6 address, all of that family), because
//! a permitted subtree constrains only its own form (bead mimid-hehk.69).
//! So a device that trusts it trusts nothing else it might sign for a
//! TLS server. Its extended key usage is serverAuth alone, so a verifier
//! that applies a CA's key usage to what it signs (Windows, Apple,
//! OpenSSL's purpose checks; *from their documentation and sources, not
//! run*) does not take it for S/MIME or code signing either (bead
//! mimid-hehk.265). Whether every client honours name constraints is
//! *unverified* (webpki does, tested below); the constraint costs nothing
//! and the clients that do honour it are the point.
//!
//! The leaf lasts [`LEAF_VALID_DAYS`] days and is made again once it is
//! [`RENEW_AFTER_DAYS`] days into that life, well inside Apple's limit
//! for a TLS server certificate (*from memory*; whether that limit
//! applies under a user-installed root is *unverified*). The leaf is **kept** rather than
//! made at each start, because Goguma and Conversations pin the leaf they
//! first saw (§5.1) and would ask again on every restart.
//!
//! Changing `[tls] names` remakes both: the CA's constraints and the
//! leaf's subject alternative names both have to cover what the listeners
//! answer to. [`NAMES_FILE`] is how that is noticed, and the user installs
//! the new CA.
//!
//! # Limitations
//!
//! - **A CA made before the excluded subtrees were added lacks them**,
//!   and is remade only when `[tls] names` changes: delete [`NAMES_FILE`]
//!   to remake it, then install the new one on each device. The agent
//!   says so in a WARN at each start (`warn_if_unexcluded`) and never
//!   remakes it by itself (bead mimid-hehk.265). Such a CA also lacks the
//!   extended key usage, and nothing warns about that alone.
//! - **Only the DNS-name and IP-address forms are excluded**; see
//!   `excluded` for why the mailbox and URI forms are not.
//! - **Renewal looks at the leaf's `notAfter`** ([`crate::validity`]),
//!   falling back to the file's age for a leaf that cannot be read. A
//!   leaf copied in with an old timestamp is therefore judged by what it
//!   says, but one written by a tool this agent cannot parse is still
//!   judged by its file.
//! - **No CRL.** Nothing revokes a leaf early; it expires. For one
//!   listener on one host there is nothing to revoke it to.
//! - The key is ECDSA P-256, as rcgen's default and what every client in
//!   §5.1 accepts; there is no option for RSA, which an old client might
//!   want.
//! - The CA lasts [`CA_VALID_DAYS`] days and is not renewed: once its own
//!   `notAfter` has passed, [`ensure`] makes a new CA and leaf, and the
//!   user installs the new authority on each device.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints, SanType,
};
use serde::Deserialize;

use crate::tls::TlsError;

/// The CA's private key, mode 0600.
pub const CA_KEY_FILE: &str = "local-ca.key";

/// The CA certificate the user installs on each device.
pub const CA_CERT_FILE: &str = "local-ca.pem";

/// The listener's private key, mode 0600.
pub const LEAF_KEY_FILE: &str = "local-ca-leaf.key";

/// The listener's certificate, with the CA above it.
pub const LEAF_CERT_FILE: &str = "local-ca-leaf.pem";

/// The names the CA and leaf were made for, one a line: a change remakes
/// both.
pub const NAMES_FILE: &str = "local-ca.names";

/// How long the CA lasts. INVENTED.
pub const CA_VALID_DAYS: i64 = 3650;

/// How long a leaf lasts (§5.2 rank 3). INVENTED.
pub const LEAF_VALID_DAYS: i64 = 90;

/// How old a leaf file may be before a new leaf is made (§5.2 rank 3).
/// INVENTED.
pub const RENEW_AFTER_DAYS: u64 = 60;

/// The path on the HTTPS listener, and on the bootstrap listener, that
/// serves the CA for installing (§6.6). INVENTED.
pub const CA_PATH: &str = "/mimid/ca";

/// `[tls.local-ca]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCaSetting {
    /// A plain-HTTP address serving [`CA_PATH`] and nothing else, so a
    /// device that does not yet trust the CA can fetch it (§6.6; decision
    /// mimid-1wgh.127). Off by default.
    #[serde(default)]
    pub bootstrap: Option<std::net::SocketAddr>,
}

/// The PEM the TLS listeners need, and the CA for the setup page.
#[derive(Clone)]
pub struct LocalCa {
    /// The leaf certificate and the CA above it, PEM, leaf first.
    pub chain_pem: Vec<u8>,
    /// The leaf's private key, PEM.
    pub key_pem: Vec<u8>,
    /// The CA certificate alone, PEM: what the user installs.
    pub ca_pem: Vec<u8>,
    /// The CA certificate alone, DER: what an iOS profile carries.
    pub ca_der: Vec<u8>,
}

impl std::fmt::Debug for LocalCa {
    /// The certificates' lengths, and the leaf key's presence but never
    /// its bytes: this type is secret-bearing (AGENTS.md's "secrets
    /// never reach logs").
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCa")
            .field("chain_pem", &format_args!("{} bytes", self.chain_pem.len()))
            .field(
                "key_pem",
                &format_args!("<redacted, {} bytes>", self.key_pem.len()),
            )
            .field("ca_pem", &format_args!("{} bytes", self.ca_pem.len()))
            .field("ca_der", &format_args!("{} bytes", self.ca_der.len()))
            .finish()
    }
}

impl LocalCa {
    /// The CA's SHA-256 fingerprint, uppercase hex in colon-separated
    /// pairs, as every client and `openssl x509 -fingerprint` show it.
    /// The user compares this with what the setup page says (§6.6).
    #[must_use]
    pub fn fingerprint(&self) -> String {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(&self.ca_der);
        digest
            .iter()
            .map(|octet| format!("{octet:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// Loads the CA and leaf for `names` from `state_dir`, making either when
/// it is missing, older than it should be, for other names, or when the
/// CA's own `notAfter` has passed.
///
/// # Errors
///
/// [`TlsError::Read`] or [`TlsError::Write`] for the files, and
/// [`TlsError::LocalCa`] if a certificate cannot be made.
pub fn ensure(state_dir: &Path, names: &[String]) -> Result<LocalCa, TlsError> {
    if names.is_empty() {
        return Err(TlsError::LocalCa(
            "[tls] source = \"local-ca\" needs names: the CA is constrained to them".to_owned(),
        ));
    }
    let at = |file: &str| state_dir.join(file);
    let wanted = names.join("\n");
    let same_names = read(&at(NAMES_FILE))
        .ok()
        .and_then(|text| String::from_utf8(text).ok())
        .is_some_and(|text| text.trim() == wanted);

    // The CA first: a leaf is only as good as the CA that signed it, so a
    // new CA always means a new leaf. An expired CA is not kept, because
    // every leaf it signs is one clients reject too.
    let ca_expired = same_names
        && certificate_validity(&at(CA_CERT_FILE))
            .is_some_and(|validity| validity.not_after <= SystemTime::now());
    let have_ca =
        same_names && !ca_expired && at(CA_KEY_FILE).exists() && at(CA_CERT_FILE).exists();
    let (ca_key_pem, ca_pem) = if have_ca {
        (read(&at(CA_KEY_FILE))?, read(&at(CA_CERT_FILE))?)
    } else {
        let (key, cert) = make_ca(names)?;
        write_secret(&at(CA_KEY_FILE), key.as_bytes())?;
        write_public(&at(CA_CERT_FILE), cert.as_bytes())?;
        tracing::info!(
            name: "agent_local_ca_made",
            names = %names.join(", "),
            "a local certificate authority was made; install it on each device \
             (`mimid-agent <config> setup ca`)"
        );
        (key.into_bytes(), cert.into_bytes())
    };

    let fresh_leaf = have_ca
        && at(LEAF_KEY_FILE).exists()
        && at(LEAF_CERT_FILE).exists()
        && !needs_renewal(&at(LEAF_CERT_FILE), RENEW_AFTER_DAYS);
    let (leaf_key_pem, leaf_pem) = if fresh_leaf {
        (read(&at(LEAF_KEY_FILE))?, read(&at(LEAF_CERT_FILE))?)
    } else {
        let (key, cert) = make_leaf(names, &ca_key_pem, &ca_pem)?;
        write_secret(&at(LEAF_KEY_FILE), key.as_bytes())?;
        write_public(&at(LEAF_CERT_FILE), cert.as_bytes())?;
        tracing::info!(
            name: "agent_local_ca_leaf",
            names = %names.join(", "),
            days = LEAF_VALID_DAYS,
            "a certificate was made from the local authority"
        );
        (key.into_bytes(), cert.into_bytes())
    };
    write_public(&at(NAMES_FILE), wanted.as_bytes())?;

    // The chain the listener serves: the leaf, then the CA, so a client
    // that already trusts the CA needs nothing else.
    let mut chain_pem = leaf_pem;
    chain_pem.extend_from_slice(&ca_pem);
    let ca_der = der_of(&ca_pem)?;
    Ok(LocalCa {
        chain_pem,
        key_pem: leaf_key_pem,
        ca_pem,
        ca_der,
    })
}

/// The CA: name-constrained to `names`, for TLS servers only (its extended
/// key usage), allowed to sign certificates and nothing else, with a path
/// length of 0 so it cannot make another CA.
fn make_ca(names: &[String]) -> Result<(String, String), TlsError> {
    let (not_before, not_after) = validity(CA_VALID_DAYS)?;
    make_ca_with_validity(names, not_before, not_after)
}

/// [`make_ca`] with an explicit validity period, so a test can make the
/// CA that is at the end of its life.
fn make_ca_with_validity(
    names: &[String],
    not_before: time::OffsetDateTime,
    not_after: time::OffsetDateTime,
) -> Result<(String, String), TlsError> {
    let key = KeyPair::generate().map_err(ca_failed)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = {
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            format!("mimid local CA for {}", names[0]),
        );
        dn.push(DnType::OrganizationName, "mimid-agent");
        dn
    };
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    // RFC 5280 §4.2.1.10: the whole point of a CA the user installs is
    // that it can sign only these names.
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: names.iter().map(|name| subtree(name)).collect(),
        excluded_subtrees: excluded(names),
    });
    // RFC 5280 §4.2.1.12 puts an extended key usage in end-entity
    // certificates; on a CA it is the constraint Windows, Apple and
    // OpenSSL's purpose checks apply to everything under it, so a stolen
    // key cannot vouch for an S/MIME or code-signing certificate there
    // (bead mimid-hehk.265). webpki ignores it on a trust anchor.
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = false;
    params.not_before = not_before;
    params.not_after = not_after;
    let cert = params.self_signed(&key).map_err(ca_failed)?;
    Ok((key.serialize_pem(), cert.pem()))
}

/// The listener's certificate: a server certificate for `names`, signed by
/// the CA.
fn make_leaf(
    names: &[String],
    ca_key_pem: &[u8],
    ca_pem: &[u8],
) -> Result<(String, String), TlsError> {
    let ca_key = KeyPair::from_pem(&String::from_utf8_lossy(ca_key_pem)).map_err(ca_failed)?;
    // The issuer's distinguished name and key usages have to match the CA
    // certificate's, so they are built the same way; `Issuer::new` takes
    // them from the parameters rather than from the certificate.
    let mut ca_params = CertificateParams::default();
    ca_params.distinguished_name = {
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            format!("mimid local CA for {}", names[0]),
        );
        dn.push(DnType::OrganizationName, "mimid-agent");
        dn
    };
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let _ = ca_pem;
    let issuer = Issuer::new(ca_params, ca_key);

    let key = KeyPair::generate().map_err(ca_failed)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, names[0].clone());
        dn
    };
    params.subject_alt_names = names
        .iter()
        .map(|name| san(name))
        .collect::<Result<Vec<_>, _>>()?;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let (not_before, not_after) = validity(LEAF_VALID_DAYS)?;
    params.not_before = not_before;
    params.not_after = not_after;
    let cert = params.signed_by(&key, &issuer).map_err(ca_failed)?;
    Ok((key.serialize_pem(), cert.pem()))
}

/// `name` as a subject alternative name: an IP address if it parses as
/// one, else a DNS name.
fn san(name: &str) -> Result<SanType, TlsError> {
    match name.parse::<IpAddr>() {
        Ok(ip) => Ok(SanType::IpAddress(ip)),
        Err(_) => SanType::DnsName(
            name.to_owned()
                .try_into()
                .map_err(|_| TlsError::LocalCa(format!("{name:?} is not a usable DNS name")))?,
        )
        .pipe(Ok),
    }
}

/// `name` as a permitted subtree of the CA's name constraints.
fn subtree(name: &str) -> GeneralSubtree {
    match name.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => GeneralSubtree::IpAddress(CidrSubnet::V4(ip.octets(), [255; 4])),
        Ok(IpAddr::V6(ip)) => GeneralSubtree::IpAddress(CidrSubnet::V6(ip.octets(), [255; 16])),
        // RFC 5280 §4.2.1.10: a DNS-name subtree matches the name and
        // everything under it, which is what a certificate for exactly
        // this name needs.
        Err(_) => GeneralSubtree::DnsName(name.to_owned()),
    }
}

/// The name forms `names` lacks, excluded whole (bead mimid-hehk.69).
///
/// RFC 5280 §4.2.1.10: a permitted subtree constrains only its own form,
/// and "if no name of the type is in the certificate, the certificate is
/// acceptable", so a CA permitted only addresses could sign for any DNS
/// name, and one permitted only DNS names for any address. An empty
/// dNSName matches every DNS name, and 0.0.0.0/0 and ::/0 every address.
/// Address families are excluded separately: RFC 5280 makes iPAddress one
/// form, and webpki, Go and OpenSSL refuse an address of the family no
/// permitted subtree names, but excluding the other family costs nothing
/// for a verifier that does not.
///
/// ponytail: rfc822Name, URI and the other forms are not excluded. A TLS
/// client checks only DNS names and addresses, and RFC 5280 gives no
/// "every mailbox" or "every URI" subtree to exclude. The CA's extended
/// key usage (serverAuth only) is what keeps an S/MIME client from
/// trusting it, in the verifiers that apply a CA's key usage to its
/// leaves; one that does not is the ceiling.
fn excluded(names: &[String]) -> Vec<GeneralSubtree> {
    let ips: Vec<IpAddr> = names.iter().filter_map(|n| n.parse().ok()).collect();
    let mut excluded = Vec::new();
    if ips.len() == names.len() {
        excluded.push(GeneralSubtree::DnsName(String::new()));
    }
    if !ips.iter().any(IpAddr::is_ipv4) {
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])));
    }
    if !ips.iter().any(IpAddr::is_ipv6) {
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])));
    }
    excluded
}

/// Whether the CA certificate `ca_der` lacks an exclusion [`excluded`]
/// gives a CA made today for `names`, or name constraints at all: a CA
/// made before bead mimid-hehk.69 (bead mimid-hehk.265). A certificate
/// that cannot be read counts as lacking them, since nothing shows it
/// has them.
///
/// Read with x509-cert rather than by comparing with what rcgen writes,
/// so the question is what the stored certificate says.
fn lacks_exclusions(ca_der: &[u8], names: &[String]) -> bool {
    use x509_cert::der::Decode;
    use x509_cert::ext::pkix::constraints::name::NameConstraints as Nc;
    use x509_cert::ext::pkix::name::GeneralName;

    // Each subtree as its GeneralName tag (RFC 5280 §4.2.1.6: dNSName
    // [2], iPAddress [7]) and its content octets.
    let wanted = excluded(names).into_iter().map(|tree| match tree {
        GeneralSubtree::DnsName(name) => (2, name.into_bytes()),
        GeneralSubtree::IpAddress(CidrSubnet::V4(addr, mask)) => (7, [addr, mask].concat()),
        GeneralSubtree::IpAddress(CidrSubnet::V6(addr, mask)) => (7, [addr, mask].concat()),
        // `excluded` makes only the two forms above.
        other => (0, format!("{other:?}").into_bytes()),
    });
    let Some(nc) = x509_cert::Certificate::from_der(ca_der)
        .ok()
        .and_then(|cert| cert.tbs_certificate().extensions().cloned())
        .and_then(|exts| {
            exts.into_iter()
                .find(|e| e.extn_id == x509_cert::der::oid::db::rfc5280::ID_CE_NAME_CONSTRAINTS)
        })
        .and_then(|e| Nc::from_der(e.extn_value.as_bytes()).ok())
    else {
        return true;
    };
    let stored: Vec<(u8, Vec<u8>)> = nc
        .excluded_subtrees
        .unwrap_or_default()
        .into_iter()
        .filter_map(|tree| match tree.base {
            GeneralName::DnsName(name) => Some((2, name.as_str().as_bytes().to_vec())),
            GeneralName::IpAddress(ip) => Some((7, ip.as_bytes().to_vec())),
            _ => None,
        })
        .collect();
    wanted.into_iter().any(|tree| !stored.contains(&tree))
}

/// Logs a WARN when the stored CA in `ca` lacks the exclusions a CA made
/// today for `names` carries ([`lacks_exclusions`]; bead mimid-hehk.265).
/// The agent asks once, at startup ([`crate::tls::Tls::start`]), and does
/// not remake the CA: that would make every device install it again.
pub(crate) fn warn_if_unexcluded(ca: &LocalCa, names: &[String]) {
    if lacks_exclusions(&ca.ca_der, names) {
        tracing::warn!(
            name: "agent_local_ca_unexcluded",
            names = %names.join(", "),
            "the local certificate authority was made before the name forms its names lack \
             were excluded, so it can sign for any website in those forms; if local-ca.key \
             leaks, every device that installed it trusts such a certificate. To remake it, \
             delete local-ca.names in the state directory and restart, then install the new \
             authority on each device (`mimid-agent <config> setup ca`)"
        );
    }
}

/// Now, and `days` from now, as rcgen wants them.
fn validity(days: i64) -> Result<(time::OffsetDateTime, time::OffsetDateTime), TlsError> {
    let now = time::OffsetDateTime::now_utc();
    // An hour of slack before, for a client whose clock is behind.
    let not_before = now - time::Duration::hours(1);
    let not_after = now
        .checked_add(time::Duration::days(days))
        .ok_or_else(|| TlsError::LocalCa("the validity period does not fit".to_owned()))?;
    Ok((not_before, not_after))
}

/// The DER of the first certificate in `pem`.
fn der_of(pem: &[u8]) -> Result<Vec<u8>, TlsError> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::from_pem_slice(pem)
        .map(|der| der.as_ref().to_vec())
        .map_err(|error| TlsError::LocalCa(format!("the CA certificate cannot be read: {error}")))
}

/// The iOS configuration profile that installs the CA (§6.6): a plist
/// carrying the certificate, which Safari offers to download and
/// Settings then installs. INVENTED, NOT FROM SPEC; the keys are
/// Apple's `com.apple.security.root` payload (*from memory*: the payload
/// type that puts a certificate in the trust store, which still needs the
/// user to turn on full trust in Certificate Trust Settings).
///
/// # Errors
///
/// [`TlsError::LocalCa`] if the OS random number generator fails, since
/// a profile needs two identifiers of its own.
pub fn mobileconfig(ca_der: &[u8], name: &str) -> Result<String, TlsError> {
    use base64::Engine;
    let certificate = base64::engine::general_purpose::STANDARD.encode(ca_der);
    let profile = uuid()?;
    let payload = uuid()?;
    // The certificate is base64 in a <data> element, as every .mobileconfig
    // carries it. `name` reaches the display strings only, and is a DNS
    // name from the configuration, so it carries no XML metacharacters;
    // it is escaped anyway.
    let name = escape(name);
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>mimid-local-ca.crt</string>
      <key>PayloadContent</key>
      <data>{certificate}</data>
      <key>PayloadDescription</key>
      <string>Installs the mimid agent's certificate authority for {name}.</string>
      <key>PayloadDisplayName</key>
      <string>mimid local CA for {name}</string>
      <key>PayloadIdentifier</key>
      <string>com.reviewcommit.mimid.ca.{payload}</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>{payload}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>mimid agent ({name})</string>
  <key>PayloadIdentifier</key>
  <string>com.reviewcommit.mimid.{profile}</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{profile}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    ))
}

/// The page at [`CA_PATH`] (§6.6): the two downloads and the fingerprint
/// to compare with what `setup` printed.
///
/// It is plain HTML with no script and no external reference, because it
/// is served over plain HTTP on the bootstrap listener (decision
/// mimid-1wgh.127) to a device that trusts nothing here yet.
#[must_use]
pub fn setup_page(fingerprint: &str, names: &[String]) -> String {
    let name = escape(names.first().map_or("this agent", String::as_str));
    let covered = names
        .iter()
        .map(|n| format!("<li><code>{}</code></li>", escape(n)))
        .collect::<String>();
    let fingerprint = escape(fingerprint);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Install the mimid certificate</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ font: 16px/1.5 system-ui, sans-serif; margin: 0 auto; max-width: 42rem; padding: 16px; }}
code {{ word-break: break-all; }}
.fp {{ font-size: 0.9rem; }}
a.dl {{ display: inline-block; margin: 0.25rem 0.5rem 0.25rem 0; padding: 0.5rem 0.9rem;
        border: 1px solid currentColor; border-radius: 0.4rem; text-decoration: none; }}
</style>
</head>
<body>
<h1>Install the mimid certificate</h1>
<p>This installs the certificate authority of the mimid agent for
<code>{name}</code>, so your chat client trusts it without a warning. It
signs certificates for these names and no others:</p>
<ul>{covered}</ul>
<h2>Check this first</h2>
<p class="fp">The authority's SHA-256 fingerprint is:</p>
<p class="fp"><code>{fingerprint}</code></p>
<p class="fp">Compare it with what <code>mimid-agent &lt;config&gt; setup ca</code>
printed on the machine running the agent. <strong>If they differ, stop:</strong>
this page may not be your agent's.</p>
<h2>Download</h2>
<p>
<a class="dl" href="{CA_PATH}/mimid-local-ca.crt">Certificate (.crt)</a>
<a class="dl" href="{CA_PATH}/mimid-local-ca.mobileconfig">Apple profile (.mobileconfig)</a>
</p>
<h2>iPhone and iPad</h2>
<p>Open this page in Safari, tap the Apple profile, and allow the download.
Then Settings &rarr; General &rarr; VPN &amp; Device Management, and install
it. Then Settings &rarr; General &rarr; About &rarr; Certificate Trust
Settings, and turn it on there too. It is not trusted until that last
step.</p>
<h2>Android</h2>
<p>Download the .crt, then Settings &rarr; Security &rarr; Encryption
&amp; credentials &rarr; Install a certificate &rarr; CA certificate, and
accept the warning. Some apps do not use certificates you install;
Goguma and Conversations do not need this, because they ask about the
certificate once and remember it.</p>
<h2>Computers</h2>
<p>Add the .crt to the system certificate store, or point your client at
it: WeeChat <code>tls_fingerprint</code>, Halloy
<code>root_cert_path</code>.</p>
</body>
</html>
"#
    )
}

/// A version-4 UUID from the OS random number generator, which is all an
/// Apple profile needs its identifiers to be.
fn uuid() -> Result<String, TlsError> {
    let mut octets = [0u8; 16];
    getrandom::fill(&mut octets)
        .map_err(|_| TlsError::LocalCa("the OS random number generator failed".to_owned()))?;
    // RFC 9562 §5.4: version 4, variant 10.
    octets[6] = (octets[6] & 0x0f) | 0x40;
    octets[8] = (octets[8] & 0x3f) | 0x80;
    let hex: String = octets.iter().map(|o| format!("{o:02X}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// `text` with the five XML metacharacters escaped, so a configured name
/// cannot break the plist or the page.
fn escape(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&#39;".to_owned(),
            other => other.to_string(),
        })
        .collect()
}

fn ca_failed(error: rcgen::Error) -> TlsError {
    TlsError::LocalCa(error.to_string())
}

/// Whether the leaf at `path` should be made again, a leaf being renewed
/// once it is `days` days into its [`LEAF_VALID_DAYS`] life. A leaf that
/// cannot be read at all wants a new one.
fn needs_renewal(path: &Path, days: u64) -> bool {
    let renew_within = Duration::from_secs(
        u64::try_from(LEAF_VALID_DAYS)
            .unwrap_or(0)
            .saturating_sub(days)
            * 24
            * 60
            * 60,
    );
    // The certificate's own `notAfter` when it can be read, so a leaf
    // copied in with an old timestamp, or written by hand, is judged by
    // what it says rather than by its file (the `validity` module). A
    // leaf with less than `LEAF_VALID_DAYS - days` left is as old as one
    // whose file is `days` old.
    if let Some(validity) = certificate_validity(path) {
        return !validity
            .not_after
            .duration_since(SystemTime::now())
            .is_ok_and(|left| left > renew_within);
    }
    let Ok(modified) = std::fs::metadata(path).and_then(|meta| meta.modified()) else {
        return true;
    };
    SystemTime::now()
        .duration_since(modified)
        .is_ok_and(|age| age > Duration::from_secs(days * 24 * 60 * 60))
}

/// The validity of the first certificate in the PEM file at `path`, or
/// `None` if the file or the certificate cannot be read.
fn certificate_validity(path: &Path) -> Option<crate::validity::Validity> {
    use rustls::pki_types::pem::PemObject;

    let pem = std::fs::read(path).ok()?;
    let leaf = rustls::pki_types::CertificateDer::from_pem_slice(&pem).ok()?;
    crate::validity::validity(&leaf).ok()
}

fn read(path: &Path) -> Result<Vec<u8>, TlsError> {
    std::fs::read(path).map_err(|source| TlsError::Read {
        path: path.to_owned(),
        source,
    })
}

/// Writes `bytes` to `path` with mode 0600: a private key. Shared with
/// the [`crate::acme`] module, which keeps its files beside these.
///
/// # Errors
///
/// [`TlsError::Write`].
pub(crate) fn write_secret(path: &PathBuf, bytes: &[u8]) -> Result<(), TlsError> {
    write_with_mode(path, bytes, 0o600)
}

/// Writes `bytes` to `path` with mode 0644: a certificate, which is
/// public (decision mimid-1wgh.127).
///
/// # Errors
///
/// [`TlsError::Write`].
pub(crate) fn write_public(path: &PathBuf, bytes: &[u8]) -> Result<(), TlsError> {
    write_with_mode(path, bytes, 0o644)
}

/// Writes a private key and its certificate through temporary siblings,
/// then renames the key and the certificate into place in that order.
///
/// Both complete temporary files are written before either final path is
/// touched, so a failure while writing leaves the old pair usable. The
/// temporary files are left on failure: in particular, once the key has
/// been written, the only copy of that newly issued key is not discarded.
/// The key's rename is synced before the certificate's, so a power cut
/// cannot leave the new certificate with the old key either.
///
/// # Errors
///
/// [`TlsError::Write`].
pub(crate) fn write_pair(
    key_path: &Path,
    key: &[u8],
    cert_path: &Path,
    cert: &[u8],
) -> Result<(), TlsError> {
    let key_tmp = temporary_sibling(key_path);
    let cert_tmp = temporary_sibling(cert_path);
    write_with_mode(&key_tmp, key, 0o600)?;
    write_with_mode(&cert_tmp, cert, 0o644)?;
    // local-ca writes its key first for the same reason: an interruption
    // between the renames leaves the old certificate, which is still due
    // and is remade, not a new certificate with the old key.
    std::fs::rename(&key_tmp, key_path).map_err(|source| TlsError::Write {
        path: key_path.to_owned(),
        source,
    })?;
    sync_parent(key_path)?;
    std::fs::rename(&cert_tmp, cert_path).map_err(|source| TlsError::Write {
        path: cert_path.to_owned(),
        source,
    })?;
    sync_parent(cert_path)?;
    Ok(())
}

/// `path` with `.tmp` appended, in the same directory.
fn temporary_sibling(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

/// Syncs the directory holding `path`, so a rename is durable before the
/// next step (a power cut, not only a process crash).
pub(crate) fn sync_parent(path: &Path) -> Result<(), TlsError> {
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::File::open(dir)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| TlsError::Write {
            path: dir.to_owned(),
            source,
        })
}

fn write_with_mode(path: &PathBuf, bytes: &[u8], mode: u32) -> Result<(), TlsError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    // local-ca uses this directly, key before certificate: an
    // interruption leaves the old certificate, which is still due and is
    // remade. ACME cannot rely on that, since its new certificate would
    // look fresh, so it uses `write_pair` (bead mimid-hehk.100).
    let fail = |source| TlsError::Write {
        path: path.clone(),
        source,
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .map_err(fail)?;
    file.write_all(bytes).map_err(fail)?;
    // An existing file keeps its mode, so it is set again.
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))
        .map_err(fail)?;
    file.sync_all().map_err(fail)?;
    Ok(())
}

/// A tiny helper so `san` reads top to bottom.
trait Pipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T {
        f(self)
    }
}

impl<T> Pipe for T {}

/// A CA as `make_ca` made it before bead mimid-hehk.69: the permitted
/// subtrees with no excluded ones, and no extended key usage. For the
/// tests here and in [`crate::tls`] that a stored one is noticed.
#[cfg(test)]
pub(crate) fn make_ca_before_exclusions(names: &[String]) -> (String, String) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = {
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            format!("mimid local CA for {}", names[0]),
        );
        dn.push(DnType::OrganizationName, "mimid-agent");
        dn
    };
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: names.iter().map(|name| subtree(name)).collect(),
        excluded_subtrees: Vec::new(),
    });
    params.use_authority_key_identifier_extension = false;
    let (not_before, not_after) = validity(CA_VALID_DAYS).unwrap();
    params.not_before = not_before;
    params.not_after = not_after;
    let cert = params.self_signed(&key).unwrap();
    (key.serialize_pem(), cert.pem())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Oracle: AGENTS.md's "secrets never reach logs": a [`LocalCa`]
    /// can be formatted without its leaf private key, and the public
    /// certificate material stays visible.
    #[test]
    fn local_ca_debug_redacts_the_leaf_key() {
        let ca = LocalCa {
            chain_pem: b"leaf and CA".to_vec(),
            key_pem: b"the leaf's private key".to_vec(),
            ca_pem: b"the CA".to_vec(),
            ca_der: vec![1, 2, 3],
        };
        let key_debug = format!("{:?}", ca.key_pem);
        let printed = format!("{ca:?}");
        assert!(!printed.contains(&key_debug), "{printed}");
        assert!(!printed.contains("the leaf's private key"), "{printed}");
        assert!(printed.contains("key_pem: <redacted"), "{printed}");
        for field in ["LocalCa", "chain_pem", "ca_pem", "ca_der"] {
            assert!(printed.contains(field), "{field} is missing: {printed}");
        }
    }

    /// Oracle: AGENTS.md's "secrets never reach logs": `Tls` derives
    /// `Debug` over its `local_ca`, so its output reaches the CA without
    /// the CA's leaf key.
    #[tokio::test]
    async fn tls_debug_redacts_the_local_ca_key() {
        let dir = tempfile::tempdir().unwrap();
        let setting = crate::tls::TlsSetting {
            source: crate::tls::TlsSource::LocalCa,
            names: vec!["mimid.example".to_owned()],
            files: None,
            local_ca: None,
            acme: None,
        };
        let tls = crate::tls::Tls::start(&setting, dir.path())
            .await
            .expect("TLS starts");
        let key_debug = format!("{:?}", tls.local_ca().expect("a local CA").key_pem);
        let printed = format!("{tls:?}");
        assert!(printed.contains("local_ca: Some(LocalCa"), "{printed}");
        assert!(printed.contains("key_pem: <redacted"), "{printed}");
        assert!(!printed.contains(&key_debug), "{printed}");
    }

    /// Verifies `chain_pem`'s leaf for `name` against `anchor_pem` as a
    /// client's path verifier does, so the test asks the same question a
    /// phone asks.
    fn verifies(anchor_pem: &[u8], chain_pem: &[u8], name: &str) -> bool {
        use rustls::pki_types::pem::PemObject;
        let anchor_der = rustls::pki_types::CertificateDer::from_pem_slice(anchor_pem).unwrap();
        let anchor = webpki::anchor_from_trusted_cert(&anchor_der)
            .unwrap()
            .to_owned();
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(chain_pem)
                .map(Result::unwrap)
                .collect();
        let (leaf, rest) = certs.split_first().unwrap();
        let cert = webpki::EndEntityCert::try_from(leaf).unwrap();
        cert.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            rest,
            rustls::pki_types::UnixTime::now(),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .is_ok()
            && cert
                .verify_is_valid_for_subject_name(
                    &rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap(),
                )
                .is_ok()
    }

    /// A leaf for `name`, signed with the key of the CA `ensure` made in
    /// `dir` for `names`, followed by that CA: what a thief of
    /// [`CA_KEY_FILE`] could serve. Signing with the real CA key is the
    /// point: a leaf from another CA would be refused for having the wrong
    /// issuer, which proves nothing about the constraint.
    fn rogue_leaf(
        dir: &Path,
        names: &[String],
        ca_pem: &[u8],
        name: &str,
        eku: ExtendedKeyUsagePurpose,
    ) -> Vec<u8> {
        let ca_key_pem = std::fs::read(dir.join(CA_KEY_FILE)).unwrap();
        let ca_key = KeyPair::from_pem(&String::from_utf8_lossy(&ca_key_pem)).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(
                DnType::CommonName,
                format!("mimid local CA for {}", names[0]),
            );
            dn.push(DnType::OrganizationName, "mimid-agent");
            dn
        };
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let issuer = Issuer::new(ca_params, ca_key);
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, name);
            dn
        };
        params.subject_alt_names = vec![san(name).unwrap()];
        params.extended_key_usages = vec![eku];
        params.use_authority_key_identifier_extension = true;
        let (not_before, not_after) = validity(LEAF_VALID_DAYS).unwrap();
        params.not_before = not_before;
        params.not_after = not_after;
        let cert = params.signed_by(&key, &issuer).unwrap();
        let mut chain = cert.pem().into_bytes();
        chain.extend_from_slice(ca_pem);
        chain
    }

    /// Oracle: docs/design/frontend-auth.md §5.2 rank 3: "The CA carries
    /// an X.509 name constraint for exactly those names, so a phone that
    /// trusts it trusts nothing else it might sign."
    ///
    /// The test signs a leaf for a name the CA was NOT made for, using
    /// the CA's own key, and a path verifier must refuse it.
    #[test]
    fn the_authority_cannot_vouch_for_a_name_outside_its_constraint() {
        let dir = tempfile::tempdir().unwrap();
        let names = vec!["chat.example.org".to_owned()];
        let ca = ensure(dir.path(), &names).unwrap();
        assert!(
            verifies(&ca.ca_pem, &ca.chain_pem, "chat.example.org"),
            "the permitted name verifies"
        );

        // A rogue leaf: the same authority, a name it must not vouch for.
        let rogue = rogue_leaf(
            dir.path(),
            &names,
            &ca.ca_pem,
            "bank.example",
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        assert!(
            !verifies(&ca.ca_pem, &rogue, "bank.example"),
            "the name constraint refuses a name the authority was not made for"
        );
    }

    /// Oracle: RFC 5280 §4.2.1.10: a permitted subtree restricts only
    /// its own name form ("If no name of the type is in the certificate,
    /// the certificate is acceptable"), so a CA made for addresses alone
    /// must exclude every DNS name, and one made for DNS names alone
    /// every address, or a stolen CA key signs for any website (bead
    /// mimid-hehk.69). webpki, the path verifier, must refuse both.
    #[test]
    fn the_authority_cannot_vouch_for_a_name_form_it_was_not_made_for() {
        for (made_for, rogue) in [
            ("192.168.1.5", "bank.example"),
            ("192.168.1.5", "2001:db8::1"),
            ("2001:db8::5", "bank.example"),
            ("2001:db8::5", "10.0.0.1"),
            ("chat.example.org", "10.0.0.1"),
            ("chat.example.org", "2001:db8::1"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let names = vec![made_for.to_owned()];
            let ca = ensure(dir.path(), &names).unwrap();
            assert!(
                verifies(&ca.ca_pem, &ca.chain_pem, made_for),
                "{made_for}: the permitted name verifies"
            );
            let leaf = rogue_leaf(
                dir.path(),
                &names,
                &ca.ca_pem,
                rogue,
                ExtendedKeyUsagePurpose::ServerAuth,
            );
            assert!(
                !verifies(&ca.ca_pem, &leaf, rogue),
                "a CA made for {made_for} vouched for {rogue}"
            );
        }
    }

    /// The name constraints extension the CA carries, read by x509-cert
    /// rather than by rcgen, which wrote it: critical, `names` as
    /// permitted subtrees, and the forms `names` lacks excluded whole
    /// (RFC 5280 §4.2.1.10: an empty dNSName matches every DNS name,
    /// 0.0.0.0/0 and ::/0 every address).
    #[test]
    fn the_constraint_excludes_exactly_the_forms_the_names_lack() {
        use x509_cert::der::{Decode, DecodePem};
        use x509_cert::ext::pkix::constraints::name::NameConstraints as Nc;
        use x509_cert::ext::pkix::name::GeneralName;

        fn read(names: &[&str]) -> (Vec<String>, Vec<String>) {
            let dir = tempfile::tempdir().unwrap();
            let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
            let ca = ensure(dir.path(), &names).unwrap();
            let cert = x509_cert::Certificate::from_pem(&ca.ca_pem).unwrap();
            let ext = cert
                .tbs_certificate()
                .extensions()
                .unwrap()
                .iter()
                .find(|e| e.extn_id == x509_cert::der::oid::db::rfc5280::ID_CE_NAME_CONSTRAINTS)
                .expect("the CA carries name constraints");
            assert!(ext.critical, "the name constraints are critical");
            let nc = Nc::from_der(ext.extn_value.as_bytes()).unwrap();
            let show =
                |trees: Option<Vec<x509_cert::ext::pkix::constraints::name::GeneralSubtree>>| {
                    trees
                        .unwrap_or_default()
                        .into_iter()
                        .map(|t| {
                            assert_eq!(t.minimum, 0);
                            assert!(t.maximum.is_none());
                            match t.base {
                                GeneralName::DnsName(d) => format!("dns:{}", d.as_str()),
                                GeneralName::IpAddress(ip) => format!("ip:{}", hex(ip.as_bytes())),
                                other => panic!("unexpected form {other:?}"),
                            }
                        })
                        .collect()
                };
            (show(nc.permitted_subtrees), show(nc.excluded_subtrees))
        }
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }
        let v4_all = format!("ip:{}", "00".repeat(8));
        let v6_all = format!("ip:{}", "00".repeat(32));

        let (permitted, excluded) = read(&["chat.example.org"]);
        assert_eq!(permitted, ["dns:chat.example.org"]);
        assert_eq!(excluded, [v4_all.clone(), v6_all.clone()]);

        let (permitted, excluded) = read(&["192.168.1.5"]);
        assert_eq!(permitted, [format!("ip:c0a80105{}", "ff".repeat(4))]);
        assert_eq!(excluded, ["dns:".to_owned(), v6_all.clone()]);

        let (permitted, excluded) = read(&["chat.example.org", "192.168.1.5", "::1"]);
        assert_eq!(permitted.len(), 3);
        assert!(excluded.is_empty(), "every form is listed: {excluded:?}");
    }

    /// The extended key usages of the first certificate in `pem`, as
    /// dotted OIDs, read by x509-cert rather than by rcgen, which wrote
    /// them; empty when it has none.
    fn ekus(pem: &[u8]) -> Vec<String> {
        use rustls::pki_types::pem::PemObject;
        use x509_cert::der::Decode;
        let der = rustls::pki_types::CertificateDer::from_pem_slice(pem).unwrap();
        let cert = x509_cert::Certificate::from_der(&der).unwrap();
        cert.tbs_certificate()
            .extensions()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .find(|e| e.extn_id == x509_cert::der::oid::db::rfc5280::ID_CE_EXT_KEY_USAGE)
            .map(|e| {
                x509_cert::ext::pkix::ExtendedKeyUsage::from_der(e.extn_value.as_bytes())
                    .unwrap()
                    .0
                    .iter()
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Oracle: bead mimid-hehk.265 (Mark, 2026-12-12): new CAs carry
    /// ExtendedKeyUsage serverAuth (RFC 5280 §4.2.1.12,
    /// id-kp-serverAuth 1.3.6.1.5.5.7.3.1), and so does the leaf. webpki
    /// still accepts the agent's own leaf under it, and refuses a leaf
    /// the CA's key signed, for a name the CA covers, for another
    /// purpose: what a server verifier asks of a leaf.
    #[test]
    fn the_authority_and_its_leaf_are_for_tls_servers_only() {
        const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
        let dir = tempfile::tempdir().unwrap();
        let names = vec!["chat.example.org".to_owned()];
        let ca = ensure(dir.path(), &names).unwrap();
        assert_eq!(ekus(&ca.ca_pem), [SERVER_AUTH], "the CA's purposes");
        assert_eq!(ekus(&ca.chain_pem), [SERVER_AUTH], "the leaf's purposes");
        assert!(
            verifies(&ca.ca_pem, &ca.chain_pem, "chat.example.org"),
            "the agent's leaf verifies under a CA limited to serverAuth"
        );
        for other in [
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::EmailProtection,
            ExtendedKeyUsagePurpose::CodeSigning,
        ] {
            let leaf = rogue_leaf(
                dir.path(),
                &names,
                &ca.ca_pem,
                "chat.example.org",
                other.clone(),
            );
            assert!(
                !verifies(&ca.ca_pem, &leaf, "chat.example.org"),
                "a {other:?} leaf was taken for a server"
            );
        }
    }

    /// Oracle: bead mimid-hehk.265: a stored CA from before bead
    /// mimid-hehk.69 lacks the exclusions for the forms its names lack,
    /// and is noticed; a CA made now is not, nor an old one whose names
    /// cover every form, which never needed an exclusion; and one with
    /// no name constraints at all is.
    #[test]
    fn a_ca_made_before_the_exclusions_is_noticed() {
        use rustls::pki_types::pem::PemObject;
        let der = |pem: &str| {
            rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes())
                .unwrap()
                .as_ref()
                .to_vec()
        };
        for made_for in [
            &["chat.example.org"][..],
            &["192.168.1.5"],
            &["2001:db8::5"],
            &["chat.example.org", "192.168.1.5"],
        ] {
            let names: Vec<String> = made_for.iter().map(|n| (*n).to_owned()).collect();
            let dir = tempfile::tempdir().unwrap();
            let now = ensure(dir.path(), &names).unwrap();
            assert!(
                !lacks_exclusions(&now.ca_der, &names),
                "{names:?}: made now"
            );
            let (_, old) = make_ca_before_exclusions(&names);
            assert!(
                lacks_exclusions(&der(&old), &names),
                "{names:?}: made before"
            );
        }

        let every_form: Vec<String> = ["chat.example.org", "192.168.1.5", "::1"]
            .iter()
            .map(|n| (*n).to_owned())
            .collect();
        let (_, old) = make_ca_before_exclusions(&every_form);
        assert!(
            !lacks_exclusions(&der(&old), &every_form),
            "nothing to exclude"
        );

        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let unconstrained = params.self_signed(&key).unwrap();
        assert!(
            lacks_exclusions(unconstrained.der(), &every_form),
            "no name constraints at all"
        );
        assert!(lacks_exclusions(b"not a certificate", &every_form));
    }

    /// Oracle: §5.2 rank 3: an IP address among the names becomes an
    /// address subtree and an address SAN, so a listener reached by
    /// address works too.
    #[test]
    fn an_address_among_the_names_is_covered() {
        let dir = tempfile::tempdir().unwrap();
        let ca = ensure(
            dir.path(),
            &["chat.example.org".to_owned(), "192.168.1.5".to_owned()],
        )
        .unwrap();
        // webpki checks an address SAN against the address form, which is
        // what a client connecting to https://192.168.1.5 sends.
        assert!(verifies(&ca.ca_pem, &ca.chain_pem, "192.168.1.5"));
        assert!(verifies(&ca.ca_pem, &ca.chain_pem, "chat.example.org"));
    }

    /// Oracle: the module's own rules: no names means nothing to make.
    #[test]
    fn no_names_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ensure(dir.path(), &[]).is_err());
    }

    /// Oracle: §6.6: the profile is a plist carrying the certificate, and
    /// a configured name reaches it escaped, so a name cannot break it.
    #[test]
    fn the_profile_carries_the_certificate_and_escapes_the_name() {
        let profile = mobileconfig(&[1, 2, 3, 4], "chat.example.org").unwrap();
        use base64::Engine;
        assert!(
            profile.contains(&base64::engine::general_purpose::STANDARD.encode([1u8, 2, 3, 4]))
        );
        assert!(profile.contains("com.apple.security.root"));
        let nasty = mobileconfig(&[0], "a<b&c\"d").unwrap();
        assert!(nasty.contains("a&lt;b&amp;c&quot;d"), "{nasty}");
        assert!(!nasty.contains("a<b&c"), "{nasty}");
        // Two profiles get different identifiers.
        let one = mobileconfig(&[0], "x").unwrap();
        let two = mobileconfig(&[0], "x").unwrap();
        assert_ne!(one, two);
    }

    /// Oracle: the module's limitation and `docs/agent.md`: a CA lasts
    /// [`CA_VALID_DAYS`] days; once its own `notAfter` has passed, `ensure`
    /// makes a new authority and a leaf under it. The old leaf can still be
    /// fresh, but a client cannot accept its chain while the authority
    /// that signed it is expired.
    #[test]
    fn an_expired_authority_is_made_again_with_its_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let names = vec!["chat.example.org".to_owned()];
        let at = |file: &str| dir.path().join(file);
        let now = time::OffsetDateTime::now_utc();
        let (ca_key, ca_pem) = make_ca_with_validity(
            &names,
            now - time::Duration::days(2),
            now - time::Duration::days(1),
        )
        .unwrap();
        let (leaf_key, leaf_pem) = make_leaf(&names, ca_key.as_bytes(), ca_pem.as_bytes()).unwrap();
        std::fs::write(at(CA_KEY_FILE), &ca_key).unwrap();
        std::fs::write(at(CA_CERT_FILE), &ca_pem).unwrap();
        std::fs::write(at(LEAF_KEY_FILE), &leaf_key).unwrap();
        std::fs::write(at(LEAF_CERT_FILE), &leaf_pem).unwrap();
        std::fs::write(at(NAMES_FILE), names.join("\n")).unwrap();
        let old_ca = ca_pem.into_bytes();
        let old_leaf = leaf_pem.into_bytes();

        let made = ensure(dir.path(), &names).unwrap();
        assert_ne!(made.ca_pem, old_ca, "the expired CA was replaced");
        assert_ne!(
            std::fs::read(at(LEAF_CERT_FILE)).unwrap(),
            old_leaf,
            "the fresh leaf under the expired CA was replaced too"
        );
        assert_eq!(made.ca_pem, std::fs::read(at(CA_CERT_FILE)).unwrap());
        assert!(
            verifies(&made.ca_pem, &made.chain_pem, "chat.example.org"),
            "the new leaf chains to the new authority"
        );
        let valid = crate::validity::validity(&made.ca_der).unwrap();
        assert!(
            valid.not_after > SystemTime::now(),
            "the replacement authority is not expired"
        );
    }

    /// Oracle: §5.2 rank 3's renewal, and the limitation this replaced:
    /// a leaf is judged by its own `notAfter`, so a leaf copied in with a
    /// fresh timestamp is still renewed when it is due. The file-age rule
    /// this had before would have called the last case fresh.
    #[test]
    fn a_leaf_is_renewed_on_its_own_notafter_not_its_file_s_age() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leaf.pem");
        let write = |left_days: i64| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["chat.example.org".to_owned()]).unwrap();
            let now = time::OffsetDateTime::now_utc();
            params.not_after = now + time::Duration::days(left_days);
            params.not_before = params.not_after - time::Duration::days(LEAF_VALID_DAYS);
            std::fs::write(&path, params.self_signed(&key).unwrap().pem()).unwrap();
        };
        // A leaf is renewed once it is RENEW_AFTER_DAYS into its
        // LEAF_VALID_DAYS life, so with 30 days left of 90 it is due.
        let keep = LEAF_VALID_DAYS - i64::try_from(RENEW_AFTER_DAYS).unwrap();
        write(keep + 1);
        assert!(
            !needs_renewal(&path, RENEW_AFTER_DAYS),
            "{} days left",
            keep + 1
        );
        write(keep);
        assert!(needs_renewal(&path, RENEW_AFTER_DAYS), "{keep} days left");
        // The case the file's age got wrong: the file was written a
        // moment ago, but the certificate in it has already expired.
        write(-1);
        assert!(
            needs_renewal(&path, RENEW_AFTER_DAYS),
            "an expired leaf in a brand-new file is still renewed"
        );
    }

    /// Oracle: bead mimid-hehk.100: the pair is written through temporary
    /// siblings and renamed key first, so a failure before the renames
    /// leaves the old pair exactly as it was. The new key is not thrown
    /// away: its temporary file is what a retry or a human can recover
    /// it from.
    #[test]
    fn an_interrupted_pair_write_keeps_the_old_pair_and_the_issued_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key.pem");
        let cert = dir.path().join("cert.pem");
        write_secret(&key, b"old key").unwrap();
        write_public(&cert, b"old certificate").unwrap();
        // The certificate's temporary path cannot be written, so the
        // failure lands after the key's temporary file and before either
        // rename.
        std::fs::create_dir(temporary_sibling(&cert)).unwrap();

        let failed = write_pair(&key, b"new key", &cert, b"new certificate");
        assert!(failed.is_err(), "the blocked temporary file fails");
        assert_eq!(std::fs::read(&key).unwrap(), b"old key");
        assert_eq!(std::fs::read(&cert).unwrap(), b"old certificate");
        assert_eq!(
            std::fs::read(temporary_sibling(&key)).unwrap(),
            b"new key",
            "the issued key was not discarded"
        );
    }

    /// The renames are key first, so a failure at the certificate's
    /// rename leaves the new key in place rather than the old key under
    /// the new certificate.
    #[test]
    fn a_pair_write_renames_the_key_before_the_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key.pem");
        let cert = dir.path().join("cert.pem");
        write_secret(&key, b"old key").unwrap();
        // A directory cannot be replaced by the certificate file, which
        // fails the second rename after the first has happened.
        std::fs::create_dir(&cert).unwrap();

        let failed = write_pair(&key, b"new key", &cert, b"new certificate");
        assert!(failed.is_err(), "the certificate's rename fails");
        assert_eq!(
            std::fs::read(&key).unwrap(),
            b"new key",
            "the key was renamed first"
        );
        assert_eq!(
            std::fs::read(temporary_sibling(&cert)).unwrap(),
            b"new certificate"
        );
    }

    /// A successful pair write leaves both files with the modes their
    /// readers expect and no temporary file behind.
    #[test]
    fn a_pair_write_sets_the_modes_and_leaves_no_temporary_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key.pem");
        let cert = dir.path().join("cert.pem");
        write_pair(&key, b"key", &cert, b"certificate").unwrap();
        assert_eq!(std::fs::read(&key).unwrap(), b"key");
        assert_eq!(std::fs::read(&cert).unwrap(), b"certificate");
        for (path, mode) in [(&key, 0o600), (&cert, 0o644)] {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                mode,
                "{}",
                path.display()
            );
            assert!(!temporary_sibling(path).exists(), "{}", path.display());
        }
    }

    /// A leaf this agent cannot parse falls back to the file's age, and a
    /// leaf that is not there at all wants a new one.
    #[test]
    fn an_unreadable_leaf_falls_back_to_the_file_s_age() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leaf.pem");
        assert!(needs_renewal(&path, RENEW_AFTER_DAYS), "no file at all");
        std::fs::write(&path, b"not a certificate").unwrap();
        assert!(
            !needs_renewal(&path, RENEW_AFTER_DAYS),
            "a file written a moment ago is young"
        );
        let old = SystemTime::now() - Duration::from_secs((RENEW_AFTER_DAYS + 1) * 24 * 60 * 60);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(
            needs_renewal(&path, RENEW_AFTER_DAYS),
            "an old file is renewed"
        );
    }
}
