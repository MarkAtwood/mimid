//! `[tls] source = "acme"`: a certificate from an ACME certificate
//! authority, for a user who has a domain
//! (docs/design/frontend-auth.md §5.2 rank 1; bead mimid-e13m.8).
//!
//! It is rank 1 of §5.2's three sources, above the certificate files a
//! user already has, because what it buys is a publicly trusted
//! certificate with nothing to install on any device and nothing to
//! renew by hand.
//!
//! # Why DNS-01 and nothing else
//!
//! HTTP-01 and TLS-ALPN-01 need the agent reachable on port 80 or 443
//! from the internet, which a personal agent on a laptop behind NAT is
//! not. **DNS-01 needs no inbound connection at all**, so it works for a
//! name that resolves to a private address. The cost is that something
//! has to write a TXT record at
//! `_acme-challenge.<name>`, which is what `[tls.acme] dns` picks.
//!
//! # What is here, and what is not
//!
//! `dns = "hook"` runs a command of the operator's, the way lego, acme.sh
//! and certbot's manual hooks do: the agent calls it with the record's
//! name and value, waits for it to exit, and takes a zero exit as "the
//! record is live". It covers everyone who can script their own DNS, and
//! it needs nothing of mimid's beyond running a process.
//!
//! `dns = "acme-dns"` posts the value to an acme-dns instance instead:
//! the user registers there once and points a CNAME from
//! `_acme-challenge.<name>` at the subdomain it gave them, after which
//! the agent never touches the real zone and the credentials it holds can
//! write nothing else. §5.2 calls this the one that "turns any provider
//! into one that works, after one CNAME by hand".
//!
//! §5.2 names one more, and it is deliberately not here: an **RFC 2136**
//! dynamic update with a TSIG key. It is a DNS wire-format
//! implementation of its own rather than a flag on this module, and a
//! hook calling `nsupdate` drives the same protocol with a tool that is
//! already installed and already correct, so it would buy not needing a
//! three-line hook (bead mimid-e13m.8.1, closed 2026-11-24 — Mark's
//! call; the design and test plan are on the bead if a user ever needs
//! it).
//!
//! # The order, step by step
//!
//! 1. The account. Its credentials live in [`ACCOUNT_FILE`] in the state
//!    directory, mode 0600, so the same account is used at every start;
//!    the first start registers one with the contact `[tls.acme] contact`
//!    gives, if any. A directory change uses the account for that
//!    directory instead, in its own 0600 file keyed by the directory URL,
//!    and never the old directory's account.
//! 2. An order for the `[tls] names`, all of them in one certificate.
//! 3. For each authorization, the DNS-01 challenge's value
//!    (`KeyAuthorization::dns_value`), written by the configured method,
//!    then `set_ready`.
//! 4. Poll until the order is ready, finalize (which makes the key and
//!    the CSR), and poll for the certificate.
//! 5. The chain and key are written beside the ones `local-ca` keeps
//!    ([`CERT_FILE`], [`KEY_FILE`]) and used by every TLS listener. Both
//!    go to temporary siblings first and are renamed key first, so an
//!    interruption cannot leave a new certificate with the old key.
//!    [`CERT_META_FILE`] records the names and directory and is written
//!    after them; it is removed before the pair is replaced, so an
//!    interrupted renewal leaves no sidecar and is ordered again rather
//!    than trusting a new certificate under old names.
//!
//! Renewal is the certificate's own schedule: the agent asks again once
//! the certificate is past [`RENEW_AFTER`] of its lifetime, which is Let's
//! Encrypt's advice. The lifetime is the
//! certificate's own, read from its leaf ([`crate::validity`]), so a
//! short-lived profile renews on its own schedule; [`ASSUMED_LIFETIME`]
//! against the file's age is only the fallback for a certificate whose
//! dates cannot be read. A stored certificate is reused only while its
//! sidecar names the configured names and directory: changing either
//! makes a new order due at once, and a state directory made by an older
//! agent has no sidecar, so its first start under this code orders once
//! before settling back into that schedule (bead mimid-hehk.85).
//!
//! # Limitations
//!
//! - **No RFC 2136**, by decision rather than for now (bead
//!   mimid-e13m.8.1): `hook` and `acme-dns` are the methods, and a hook
//!   calling `nsupdate` is how an operator with their own nameserver
//!   does what RFC 2136 would have done.
//! - **The acme-dns update is not read back either.** A 2xx is taken as
//!   proof the record is live, as a hook's zero exit is. acme-dns serves
//!   the record itself, so there is no provider to propagate through, but
//!   the CNAME the user set up by hand is not checked and a missing one
//!   shows only as the authority failing the challenge.
//! - **No ARI** (`instant-acme`'s `renewal_info`, which needs its `time`
//!   feature): renewal is at [`RENEW_AFTER`] of the certificate's own
//!   lifetime, not at the window the authority suggests. A failed order
//!   is tried again on [`RETRY`]'s schedule (an hour, doubling with each
//!   failure in a row up to a day, reset by a success; bead
//!   mimid-hehk.267), not at RFC 8555's `Retry-After`, and without
//!   jitter.
//! - **A failed order at start is not fatal while the stored certificate
//!   has not expired** (bead mimid-hehk.98): the agent serves it, says so
//!   at WARN, and tries again on [`RETRY`]'s schedule. With no stored
//!   certificate, or an expired one, the start is refused, as
//!   frontend-auth.md §5.4 says. When the order was needed because the
//!   names or directory changed, that fallback can still be a certificate
//!   for the old ones; it lasts until an order succeeds (bead
//!   mimid-hehk.85).
//! - **Accounts are per exact directory URL.** An account made at one
//!   directory is never offered to another. Changing the URL's spelling,
//!   even only a trailing slash, is a different account. The account
//!   file for the first directory stays [`ACCOUNT_FILE`], so an existing
//!   file is reused when its own recorded directory matches; accounts
//!   for other directories are named by a hash of the URL and kept when
//!   the directory changes back. Nothing deletes them: trying several
//!   authorities leaves one 0600 file for each.
//! - **An interrupted renewal costs an extra order.** The sidecar is
//!   removed before the pair is replaced, so a crash between the pair and
//!   the sidecar leaves no sidecar; the next start orders again even if
//!   the new pair is for the configured names and directory. That is the
//!   price of never trusting a certificate whose provenance was not
//!   recorded (bead mimid-hehk.85).
//! - **The hook is trusted completely.** It runs as the agent, with the
//!   record name and value as arguments, and its zero exit is taken as
//!   proof the record is live. The agent does not look up the record to
//!   confirm, so a hook that exits before its provider has published
//!   leaves the authority to fail the challenge, and the order is retried
//!   from the start.
//! - **No DNS-01 record is removed by the agent.** The hook is only ever
//!   called with a record's name and value, never to remove one, and it
//!   is not called again after validation. With `dns = "hook"` the
//!   operator must therefore remove old records from the zone, or arrange
//!   for the hook to do so after validation. With `acme-dns` an update
//!   replaces the value on its subdomain; the agent makes no delete call,
//!   and the CNAME the operator made stays until they remove it.
//! - **One certificate for every name**, as the other sources do; there is
//!   no per-listener certificate and no SNI routing.
//! - **A stored pair must load as a pair.** The certificate and key are
//!   checked together, not just the certificate's dates. A mismatch,
//!   malformed file or missing file is ordered again even when the
//!   certificate is not due (bead mimid-hehk.100). If the order then
//!   fails, only an unexpired pair that loads can be served; an old
//!   certificate whose key was replaced is not a fallback.
//! - **An interrupted pair write can leave `.tmp` files**, mode 0600 for
//!   the key and 0644 for the certificate. The next write replaces them.
//!   They are not removed on failure: the key's temporary file may be
//!   the only copy of the key the authority issued.
//! - Nothing revokes a certificate. `instant-acme` has `Account::revoke`,
//!   and no caller here.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use instant_acme::{
    Account, AccountCredentials, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};
use mimid_agent_core::backoff::Backoff;
use mimid_agent_core::with_causes;
use serde::{Deserialize, Serialize};

use crate::tls::TlsError;

/// The ACME account's credentials, mode 0600. This is the account of
/// the first directory used, or of the configured directory when that
/// is the one. Other directories have their own files, keyed by the
/// directory URL.
pub const ACCOUNT_FILE: &str = "acme-account.json";

/// The certificate chain the authority issued.
pub const CERT_FILE: &str = "acme-cert.pem";

/// Its private key, mode 0600.
pub const KEY_FILE: &str = "acme-key.pem";

/// What the certificate was ordered for, mode 0644: the `[tls] names` and
/// the `[tls.acme] directory`. It is removed before the pair is replaced
/// and written after it, so its absence means that the pair cannot be
/// trusted to belong to the configured names and directory (bead
/// mimid-hehk.85).
pub const CERT_META_FILE: &str = "acme-cert.json";

/// The account file used for `directory` when [`ACCOUNT_FILE`] holds an
/// account made at another one. The exact directory URL is already in
/// the credentials; the file name is keyed by it too, so a change of
/// authority cannot accidentally reuse the old account (bead
/// mimid-hehk.85).
fn account_file_for(directory: &str) -> String {
    use sha2::{Digest as _, Sha256};

    format!(
        "acme-account-{}.json",
        hex::encode(Sha256::digest(directory.as_bytes()))
    )
}

/// [`CERT_META_FILE`]'s contents. It holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateRecord {
    /// The `[tls] names`, in their configured order.
    names: Vec<String>,
    /// The `[tls.acme] directory`, exactly as configured.
    directory: String,
}

/// How much of a certificate's life passes before a new one is asked for:
/// two thirds, which is Let's Encrypt's advice (§5.2).
pub const RENEW_AFTER: f64 = 2.0 / 3.0;

/// The lifetime a certificate is assumed to have when its own dates
/// cannot be read. Let's Encrypt's classic profile issues 90 days.
/// INVENTED.
pub const ASSUMED_LIFETIME: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// How long after a failed order the next attempt is made, whether it
/// failed at start or in [`crate::tls::Tls::reload_loop`]; each further
/// failure in a row doubles the wait, up to [`RETRY_MAX`] ([`RETRY`]).
/// INVENTED (Mark, 2026-12-12; bead mimid-hehk.267).
pub const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

/// The longest wait between failed orders: a day, the reload loop's own
/// cadence. INVENTED (Mark, 2026-12-12; bead mimid-hehk.267).
pub const RETRY_MAX: Duration = Duration::from_secs(24 * 60 * 60);

/// The schedule of retries after failed orders: the wait after `n`
/// failures in a row is `RETRY.ceiling(n)`, [`RETRY_AFTER`] doubled
/// `n - 1` times, at most [`RETRY_MAX`].
// ponytail: the ceiling, not `Backoff::delay`'s jitter: one agent asks
// its own authority for its own names, so there is no herd to spread.
pub const RETRY: Backoff = Backoff::new(RETRY_AFTER, RETRY_MAX);

/// How long a DNS hook may take before it is given up on and killed.
/// INVENTED.
pub const HOOK_WITHIN: Duration = Duration::from_secs(120);

/// How long an acme-dns update may take. INVENTED; it is one small POST,
/// so this is generous.
pub const ACME_DNS_WITHIN: Duration = Duration::from_secs(30);

/// `[tls.acme]`. INVENTED names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeSetting {
    /// The authority's directory URL, e.g. Let's Encrypt's
    /// `https://acme-v02.api.letsencrypt.org/directory`.
    pub directory: String,
    /// A contact URI for the account, e.g. `mailto:alice@example.org`.
    /// Optional, as RFC 8555 §7.3 allows.
    #[serde(default)]
    pub contact: Option<String>,
    /// How the TXT record is written.
    #[serde(default)]
    pub dns: DnsMethod,
    /// The command `dns = "hook"` runs, with the record's name and value
    /// as its two arguments.
    #[serde(default)]
    pub hook: Option<PathBuf>,
    /// `[tls.acme.acme-dns]`, required with `dns = "acme-dns"`.
    #[serde(default, rename = "acme-dns")]
    pub acme_dns: Option<AcmeDnsSetting>,
    /// A PEM root to trust for the directory instead of the system roots,
    /// for a private authority (Boulder, Pebble or step-ca behind a CA of
    /// your own). Absent means the usual public roots.
    #[serde(default)]
    pub root: Option<PathBuf>,
}

/// `[tls.acme] dns`: how the DNS-01 TXT record is written (§5.2 rank 1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DnsMethod {
    /// A command of the operator's, called with the name and the value.
    #[default]
    Hook,
    /// An acme-dns instance, which serves the record on the agent's
    /// behalf (§5.2 rank 1; bead mimid-e13m.8.2).
    #[serde(rename = "acme-dns")]
    AcmeDns,
}

/// `[tls.acme.acme-dns]`: an acme-dns instance and the credentials its
/// registration gave (§5.2 rank 1). INVENTED names.
///
/// acme-dns is a small DNS server made for this one job. The user
/// registers once, puts a CNAME from `_acme-challenge.<name>` at the
/// subdomain it gave them, and from then on the agent posts the challenge
/// value here. **The agent never touches the real zone**, and these
/// credentials can write nothing but that one subdomain, which is why
/// §5.2 ranks it where it does.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeDnsSetting {
    /// The instance, e.g. `https://auth.acme-dns.io`.
    pub url: String,
    /// `X-Api-User`, from the registration.
    pub username: String,
    /// `X-Api-Key`, from the registration. A secret: it is redacted in
    /// [`Debug`] output and never logged (AGENTS.md).
    pub password: String,
    /// The subdomain the registration gave, which the CNAME points at.
    pub subdomain: String,
}

impl std::fmt::Debug for AcmeDnsSetting {
    /// Redacted: `password` is a secret, and this struct is printed
    /// whenever `[tls]` is (AGENTS.md's "secrets never reach logs").
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeDnsSetting")
            .field("url", &self.url)
            .field("username", &self.username)
            .field("password", &"..")
            .field("subdomain", &self.subdomain)
            .finish()
    }
}

impl AcmeSetting {
    /// What [`crate::Config::parse`] checks.
    ///
    /// # Errors
    ///
    /// A directory that is not an `https` URL, and a `hook` method with
    /// no `hook` command.
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        // RFC 8555 §6.1: the directory is reached over HTTPS, and the
        // client this uses refuses anything else anyway.
        if !self.directory.starts_with("https://") || self.directory.len() <= "https://".len() {
            return Err("[tls.acme] directory must be an https URL");
        }
        match self.dns {
            DnsMethod::Hook if self.hook.is_none() => {
                Err("[tls.acme] dns = \"hook\" needs a hook command")
            }
            DnsMethod::Hook => Ok(()),
            DnsMethod::AcmeDns => match &self.acme_dns {
                None => Err("[tls.acme] dns = \"acme-dns\" needs [tls.acme.acme-dns]"),
                Some(acme_dns) if !acme_dns.url.starts_with("https://") => {
                    Err("[tls.acme.acme-dns] url must be an https URL")
                }
                Some(acme_dns) if acme_dns.subdomain.is_empty() => {
                    Err("[tls.acme.acme-dns] needs the subdomain the registration gave")
                }
                Some(_) => Ok(()),
            },
        }
    }
}

/// A certificate from the authority: the chain and its key, as the TLS
/// listeners want them.
#[derive(Clone)]
pub struct AcmeCertificate {
    /// The chain, PEM, leaf first.
    pub chain_pem: Vec<u8>,
    /// Its private key, PEM.
    pub key_pem: Vec<u8>,
}

impl std::fmt::Debug for AcmeCertificate {
    /// The chain's length, and the key's presence but never its bytes:
    /// this type is secret-bearing (AGENTS.md's "secrets never reach
    /// logs").
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeCertificate")
            .field("chain_pem", &format_args!("{} bytes", self.chain_pem.len()))
            .field(
                "key_pem",
                &format_args!("<redacted, {} bytes>", self.key_pem.len()),
            )
            .finish()
    }
}

/// Loads the certificate for `names` from `state_dir`, asking the
/// authority for a new one when there is none, when it is past
/// [`RENEW_AFTER`] of its lifetime, or when [`CERT_META_FILE`] does not
/// name this exact set of names and this directory.
///
/// # Errors
///
/// [`TlsError::Acme`] for anything the authority or the hook refused,
/// [`TlsError::Read`] and [`TlsError::Write`] for the files.
pub async fn ensure(
    setting: &AcmeSetting,
    state_dir: &Path,
    names: &[String],
) -> Result<AcmeCertificate, TlsError> {
    ensure_using(state_dir, names, &setting.directory, || {
        order(setting, state_dir, names)
    })
    .await
}

/// [`ensure`], with the order itself supplied by `request`, so a test can
/// put a known pair on disk without an authority.
async fn ensure_using<F, Fut>(
    state_dir: &Path,
    names: &[String],
    directory: &str,
    request: F,
) -> Result<AcmeCertificate, TlsError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<AcmeCertificate, TlsError>>,
{
    if names.is_empty() {
        return Err(TlsError::Acme(
            "[tls] source = \"acme\" needs names: they are what the order is for".to_owned(),
        ));
    }
    install_provider();
    let chain = state_dir.join(CERT_FILE);
    let key = state_dir.join(KEY_FILE);
    let recorded = certificate_record(state_dir);
    let current = recorded
        .is_some_and(|record| record.names.as_slice() == names && record.directory == directory);
    if current
        && !past_renewal(&chain)
        && let Some(stored) = stored_pair(&chain, &key)
    {
        return Ok(stored);
    }
    let fresh = request().await?;
    // The sidecar is the proof that the pair belongs to this
    // configuration. Take it away before the pair is replaced, and do
    // not put it back until both new files are durable: a crash in
    // between leaves no proof, which makes one more order due rather
    // than letting a new certificate pass as the old one (bead
    // mimid-hehk.85).
    remove_certificate_record(state_dir)?;
    crate::local_ca::write_pair(&key, &fresh.key_pem, &chain, &fresh.chain_pem)?;
    write_certificate_record(state_dir, names, directory)?;
    tracing::info!(
        name: "agent_acme_certificate",
        names = %names.join(", "),
        directory = %directory,
        "a certificate was issued by the ACME authority"
    );
    Ok(fresh)
}

/// The parsed [`CERT_META_FILE`], or `None` when it is missing or
/// malformed. Both mean the same to [`ensure_using`]: no proof, so the
/// certificate is ordered again.
fn certificate_record(state_dir: &Path) -> Option<CertificateRecord> {
    let bytes = std::fs::read(state_dir.join(CERT_META_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Removes the sidecar before a pair is replaced, syncing the directory
/// so the removal is durable first. A missing sidecar is already the
/// state a failed or interrupted write leaves.
fn remove_certificate_record(state_dir: &Path) -> Result<(), TlsError> {
    let path = state_dir.join(CERT_META_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => crate::local_ca::sync_parent(&path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(TlsError::Write { path, source }),
    }
}

/// Writes the names and directory a new pair was made for, after the
/// pair itself. The directory entry is synced too: a power cut must not
/// leave the pair without the proof that goes with it.
fn write_certificate_record(
    state_dir: &Path,
    names: &[String],
    directory: &str,
) -> Result<(), TlsError> {
    let record = CertificateRecord {
        names: names.to_vec(),
        directory: directory.to_owned(),
    };
    let bytes = serde_json::to_vec(&record).map_err(|error| {
        TlsError::Acme(format!(
            "the certificate's sidecar could not be written: {error}"
        ))
    })?;
    let path = state_dir.join(CERT_META_FILE);
    crate::local_ca::write_public(&path, &bytes)?;
    crate::local_ca::sync_parent(&path)
}

/// The stored pair, if both files can be read and TLS can use them
/// together. A certificate that does not match its key is not a pair:
/// it is treated as needing a new order even when its dates are fresh
/// (bead mimid-hehk.100).
fn stored_pair(chain: &Path, key: &Path) -> Option<AcmeCertificate> {
    let chain_pem = read(chain).ok()?;
    let key_pem = read(key).ok()?;
    crate::tls::certified_key(&chain_pem, &key_pem, "the stored ACME certificate").ok()?;
    Some(AcmeCertificate { chain_pem, key_pem })
}

/// The stored certificate and key in `state_dir`, if both can be read, the
/// key belongs to the certificate, and the leaf has not expired: what
/// [`crate::tls::Tls::start`] serves when [`ensure`]'s order fails, so that
/// an agent restarted while renewal is failing starts on a certificate
/// that is still good (frontend-auth.md §5.4: only "a failed start (no
/// certificate at all) refuses to start"; bead mimid-hehk.98). A leaf whose
/// dates cannot be read is not served: nothing says it has not expired.
/// Nor is a pair TLS cannot load, which could not be served anyway (bead
/// mimid-hehk.100).
pub(crate) fn unexpired(state_dir: &Path) -> Option<AcmeCertificate> {
    let chain = state_dir.join(CERT_FILE);
    let validity = leaf_validity(&chain)?;
    // RFC 5280 §4.1.2.5: valid through `notAfter`, inclusive.
    if SystemTime::now() > validity.not_after {
        return None;
    }
    stored_pair(&chain, &state_dir.join(KEY_FILE))
}

/// Whether `path`'s certificate is far enough through its lifetime to ask
/// for another, or cannot be read, which also wants a new one.
///
/// The lifetime is the certificate's own, from the `notBefore` and
/// `notAfter` of its leaf ([`crate::validity`]), so a short-lived
/// certificate renews on its own schedule rather than a 90-day one. Let's
/// Encrypt's six-day profile is the case that matters: measured against
/// [`ASSUMED_LIFETIME`] it would renew 54 days after it had expired.
/// The file's age against [`ASSUMED_LIFETIME`] stays as the fallback for
/// a certificate whose dates cannot be read.
fn past_renewal(path: &Path) -> bool {
    let now = SystemTime::now();
    if let Some(validity) = leaf_validity(path) {
        // Past `notAfter` is past renewal whatever the lifetime says.
        let Ok(left) = validity.not_after.duration_since(now) else {
            return true;
        };
        if let Some(lifetime) = validity.lifetime() {
            // `RENEW_AFTER` of the way through is the same as having
            // less than the remaining fraction left, and comparing what
            // is left avoids trusting the clock against `notBefore`,
            // which a certificate issued with backdating moves.
            return left.as_secs_f64() < lifetime.as_secs_f64() * (1.0 - RENEW_AFTER);
        }
        // `notAfter` before `notBefore`: nothing sensible to measure
        // against, so fall through to the file's age.
    }
    let Ok(modified) = std::fs::metadata(path).and_then(|meta| meta.modified()) else {
        return true;
    };
    let Ok(age) = now.duration_since(modified) else {
        // A file from the future: leave it alone rather than churn.
        return false;
    };
    age.as_secs_f64() > ASSUMED_LIFETIME.as_secs_f64() * RENEW_AFTER
}

/// The validity of the leaf in the PEM chain at `path`, or `None` if the
/// file or the certificate cannot be read.
fn leaf_validity(path: &Path) -> Option<crate::validity::Validity> {
    use rustls::pki_types::pem::PemObject;

    let pem = std::fs::read(path).ok()?;
    // The leaf is first in the chain (RFC 8555 §7.4.2 hands it back that
    // way, as does every authority).
    let leaf = rustls::pki_types::CertificateDer::from_pem_slice(&pem).ok()?;
    crate::validity::validity(&leaf).ok()
}

/// The whole order, from the account to the certificate.
async fn order(
    setting: &AcmeSetting,
    state_dir: &Path,
    names: &[String],
) -> Result<AcmeCertificate, TlsError> {
    let account = account(setting, state_dir).await?;
    let identifiers: Vec<Identifier> = names
        .iter()
        .map(|name| Identifier::Dns(name.clone()))
        .collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|error| failed("the order could not be made", &error))?;

    // Each authorization's DNS-01 challenge, written and then readied.
    // `written` holds their names for the error below. Nothing removes
    // the records from DNS: the hook is only called to write one, so
    // cleanup is the operator's (module Limitations).
    let mut written: Vec<(String, String)> = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(handle) = authorizations.next().await {
        let mut handle =
            handle.map_err(|error| failed("an authorization could not be read", &error))?;
        let Some(mut challenge) = handle.challenge(ChallengeType::Dns01) else {
            return Err(TlsError::Acme(
                "the authority offered no dns-01 challenge, which is the only one \
                 mimid can answer"
                    .to_owned(),
            ));
        };
        let value = challenge.key_authorization().dns_value();
        // RFC 8555 §8.4: the record is at `_acme-challenge` under the
        // identifier, and a wildcard's is under the base name.
        let record = format!("_acme-challenge.{}", challenge.identifier());
        write_record(setting, &record, &value).await?;
        written.push((record, value));
        challenge
            .set_ready()
            .await
            .map_err(|error| failed("the challenge could not be readied", &error))?;
    }
    // `authorizations` borrows the order, and the borrow ends here with
    // its last use, which is what lets `poll_ready` take it again.

    let status = order
        .poll_ready(&RetryPolicy::default())
        .await
        .map_err(|error| failed("the order was not ready", &error))?;
    if status != OrderStatus::Ready {
        return Err(TlsError::Acme(format!(
            "the authority left the order {status:?}; the dns-01 records it checked \
             were {}",
            written
                .iter()
                .map(|(record, _)| record.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    // `finalize` makes the key and the CSR for the order's own names, so
    // there is nothing to keep in step by hand.
    let key_pem = order
        .finalize()
        .await
        .map_err(|error| failed("the order could not be finalized", &error))?;
    let chain_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .map_err(|error| failed("the certificate did not arrive", &error))?;
    Ok(AcmeCertificate {
        chain_pem: chain_pem.into_bytes(),
        key_pem: key_pem.into_bytes(),
    })
}

/// Installs aws-lc-rs as rustls's process-wide default provider, unless
/// something already has.
///
/// Everything else in mimid names its provider explicitly
/// (`builder_with_provider`, decision mimid-1wgh.26), so this would not
/// be needed; but the HTTPS client inside `instant-acme` builds its
/// configuration from the process default and **panics** when there is
/// none. An embedder that installed its own keeps it: this only fills an
/// empty slot, and only once ACME is actually used.
fn install_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            // The error case is another thread winning the race, which
            // leaves a provider installed either way.
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
    });
}

/// One stored account and the directory instant-acme recorded in it.
///
/// `AccountCredentials` keeps its `directory` private, so it is read
/// from the serialized form before the opaque value is deserialized.
/// Version 0.8.5's `from_credentials` builds its client from that
/// directory (or from the legacy `urls` when it is absent), and never
/// from the directory the caller configured; using credentials for
/// another directory would therefore send the order to the old
/// authority (bead mimid-hehk.85).
struct StoredAccount {
    credentials: AccountCredentials,
    directory: Option<String>,
}

fn read_account(path: &Path) -> Result<StoredAccount, TlsError> {
    let text = read(path)?;
    let malformed = |error: serde_json::Error| {
        TlsError::Acme(format!(
            "{} is not an ACME account: {error}. Delete it to register again.",
            path.display()
        ))
    };
    let json: serde_json::Value = serde_json::from_slice(&text).map_err(malformed)?;
    let directory = json
        .get("directory")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let credentials = serde_json::from_value(json).map_err(malformed)?;
    Ok(StoredAccount {
        credentials,
        directory,
    })
}

/// The account for `setting.directory` from the file that records that
/// exact directory, or a new account registered there and written to
/// that file.
///
/// [`ACCOUNT_FILE`] is where the first account goes. If a later
/// directory differs, its account goes to [`account_file_for`] instead
/// and the old file is left alone, so switching back finds the old
/// account. The credentials' own directory is checked before they are
/// used: instant-acme ignores the configured directory on
/// `from_credentials` and follows the one in the credentials.
async fn account(setting: &AcmeSetting, state_dir: &Path) -> Result<Account, TlsError> {
    let legacy = state_dir.join(ACCOUNT_FILE);
    let keyed = state_dir.join(account_file_for(&setting.directory));
    let builder = || match &setting.root {
        Some(root) => Account::builder_with_root(root).map_err(|error| {
            failed(
                &format!("the root {} could not be read", root.display()),
                &error,
            )
        }),
        None => Account::builder().map_err(|error| failed("no HTTP client could be built", &error)),
    };

    if keyed.exists() {
        let stored = read_account(&keyed)?;
        if stored.directory.as_deref() != Some(setting.directory.as_str()) {
            return Err(TlsError::Acme(format!(
                "{} is not an account for {}; move it aside to register again",
                keyed.display(),
                setting.directory
            )));
        }
        return builder()?
            .from_credentials(stored.credentials)
            .await
            .map_err(|error| failed("the stored ACME account was refused", &error));
    }

    if legacy.exists() {
        let stored = read_account(&legacy)?;
        if stored.directory.as_deref() == Some(setting.directory.as_str()) {
            return builder()?
                .from_credentials(stored.credentials)
                .await
                .map_err(|error| failed("the stored ACME account was refused", &error));
        }
        tracing::info!(
            name: "agent_acme_account_other_directory",
            directory = %setting.directory,
            path = %legacy.display(),
            "the stored ACME account belongs to another directory and is kept"
        );
    }

    // Keep a legacy account that belongs to another directory; a fresh
    // state has no legacy file, and its first account stays where it has
    // always been.
    let path = if legacy.exists() { keyed } else { legacy };
    let contact: Vec<&str> = setting.contact.as_deref().into_iter().collect();
    let (account, credentials) = builder()?
        .create(
            &NewAccount {
                contact: &contact,
                // RFC 8555 §7.3.1: the server may require this, and a
                // user who configured an authority has agreed to it.
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            setting.directory.clone(),
            None,
        )
        .await
        .map_err(|error| failed("no ACME account could be registered", &error))?;
    let written = serde_json::to_vec(&credentials)
        .map_err(|error| TlsError::Acme(format!("the account could not be written: {error}")))?;
    // Fail closed if the library ever stops recording the directory in
    // new credentials: the next start could not prove where this
    // account belongs, and would have to refuse it anyway.
    let recorded = serde_json::from_slice::<serde_json::Value>(&written)
        .ok()
        .and_then(|json| {
            json.get("directory")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        });
    if recorded.as_deref() != Some(setting.directory.as_str()) {
        return Err(TlsError::Acme(format!(
            "the ACME account for {} does not record its directory",
            setting.directory
        )));
    }
    crate::local_ca::write_secret(&path, &written)?;
    tracing::info!(
        name: "agent_acme_account",
        directory = %setting.directory,
        path = %path.display(),
        "an ACME account was registered"
    );
    Ok(account)
}

/// Writes the TXT record `record` with `value` by the configured method.
async fn write_record(setting: &AcmeSetting, record: &str, value: &str) -> Result<(), TlsError> {
    match setting.dns {
        DnsMethod::Hook => {
            let Some(hook) = &setting.hook else {
                return Err(TlsError::Acme(
                    "[tls.acme] dns = \"hook\" needs a hook command".to_owned(),
                ));
            };
            run_hook(hook, record, value).await
        }
        DnsMethod::AcmeDns => {
            let Some(acme_dns) = &setting.acme_dns else {
                return Err(TlsError::Acme(
                    "[tls.acme] dns = \"acme-dns\" needs [tls.acme.acme-dns]".to_owned(),
                ));
            };
            update_acme_dns(acme_dns, setting.root.as_deref(), record, value).await
        }
    }
}

/// Posts `value` to the acme-dns instance, which then serves the TXT
/// record the authority will look up.
///
/// The record's own name is not sent: acme-dns serves the subdomain the
/// registration gave, and the user's CNAME is what points
/// `_acme-challenge.<name>` at it. `record` is logged so an operator can
/// see which challenge this was for.
async fn update_acme_dns(
    setting: &AcmeDnsSetting,
    root: Option<&Path>,
    record: &str,
    value: &str,
) -> Result<(), TlsError> {
    let mut client = reqwest::Client::builder();
    if let Some(root) = root {
        let pem = read(root)?;
        let certificate = reqwest::Certificate::from_pem(&pem).map_err(|error| {
            TlsError::Acme(format!(
                "the root {} could not be read: {error}",
                root.display()
            ))
        })?;
        client = client.add_root_certificate(certificate);
    }
    let client = client.timeout(ACME_DNS_WITHIN).build().map_err(|error| {
        TlsError::Acme(format!(
            "no HTTP client could be built: {}",
            with_causes(&error)
        ))
    })?;
    let url = format!("{}/update", setting.url.trim_end_matches('/'));
    // acme-dns's own API: the two headers from the registration, and a
    // body of the subdomain and the value (*unverified* against a
    // running instance; its README is the source).
    let answer = client
        .post(&url)
        .header("X-Api-User", &setting.username)
        .header("X-Api-Key", &setting.password)
        // Built by hand rather than with reqwest's `json` feature, so
        // the dependency's surface stays as mimid-agent-core has it.
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(
            serde_json::json!({
                "subdomain": setting.subdomain,
                "txt": value,
            })
            .to_string(),
        )
        .send()
        .await
        .map_err(|error| {
            // The error may carry the URL but never a header, so there is
            // no credential in it.
            TlsError::Acme(format!(
                "acme-dns at {url} could not be reached: {}",
                with_causes(&error)
            ))
        })?;
    let status = answer.status();
    if !status.is_success() {
        // The body says what acme-dns objected to, usually a value that
        // is not 43 characters or a subdomain the credentials cannot
        // write. It carries no credential of ours.
        let said = answer.text().await.unwrap_or_default();
        return Err(TlsError::Acme(format!(
            "acme-dns at {url} refused the record for {record}: {status} {}",
            said.trim()
        )));
    }
    tracing::debug!(record, subdomain = %setting.subdomain, "a dns-01 record was given to acme-dns");
    Ok(())
}

/// Runs the operator's hook with the record's name and value, and takes a
/// zero exit as "the record is live".
async fn run_hook(hook: &Path, record: &str, value: &str) -> Result<(), TlsError> {
    let mut command = tokio::process::Command::new(hook);
    command.arg(OsString::from(record));
    command.arg(OsString::from(value));
    // A hook given up on (HOOK_WITHIN) is killed, not left to write the
    // record beside the next try's (bead mimid-hehk.169).
    // ponytail: SIGKILL to the hook's own process only; a process the
    // hook started lives on. A process group killed whole is the upgrade.
    command.kill_on_drop(true);
    // Nothing is read from the hook's output; it goes wherever the
    // agent's does, so an operator can see what it said.
    let run = command.status();
    let status = match tokio::time::timeout(HOOK_WITHIN, run).await {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => {
            return Err(TlsError::Acme(format!(
                "the hook {} could not be run: {error}",
                hook.display()
            )));
        }
        Err(_) => {
            return Err(TlsError::Acme(format!(
                "the hook {} did not finish within {} seconds",
                hook.display(),
                HOOK_WITHIN.as_secs()
            )));
        }
    };
    if !status.success() {
        return Err(TlsError::Acme(format!(
            "the hook {} refused {record}: {status}",
            hook.display()
        )));
    }
    tracing::debug!(record, "a dns-01 record was written by the hook");
    Ok(())
}

/// One ACME failure as a line, with what mimid was doing. The authority's
/// own problem document is the useful part, and `instant_acme::Error`
/// carries it.
fn failed(doing: &str, error: &dyn std::error::Error) -> TlsError {
    TlsError::Acme(format!("{doing}: {}", with_causes(error)))
}

fn read(path: &Path) -> Result<Vec<u8>, TlsError> {
    std::fs::read(path).map_err(|source| TlsError::Read {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting() -> AcmeSetting {
        AcmeSetting {
            directory: "https://acme.example/directory".to_owned(),
            contact: None,
            dns: DnsMethod::Hook,
            hook: Some(PathBuf::from("/bin/true")),
            acme_dns: None,
            root: None,
        }
    }

    /// A PEM leaf with `days` of life left, written to `path`. rcgen
    /// encodes it, so the dates the parser reads back come from another
    /// implementation.
    fn leaf_with(path: &Path, lifetime_days: i64, left_days: i64) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["mimid.example".to_owned()]).unwrap();
        let now = time::OffsetDateTime::now_utc();
        params.not_after = now + time::Duration::days(left_days);
        params.not_before = params.not_after - time::Duration::days(lifetime_days);
        let issued = params.self_signed(&key).unwrap();
        std::fs::write(path, issued.pem()).unwrap();
    }

    /// A matching certificate and key, the certificate with `left_days`
    /// of its `lifetime_days` left.
    fn pair(lifetime_days: i64, left_days: i64) -> AcmeCertificate {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["mimid.example".to_owned()]).unwrap();
        let now = time::OffsetDateTime::now_utc();
        params.not_after = now + time::Duration::days(left_days);
        params.not_before = params.not_after - time::Duration::days(lifetime_days);
        let issued = params.self_signed(&key).unwrap();
        AcmeCertificate {
            chain_pem: issued.pem().into_bytes(),
            key_pem: key.serialize_pem().into_bytes(),
        }
    }

    /// Writes `pair`'s files in `state_dir`, as an earlier start left
    /// them. The order here is deliberately the old, unsafe one: it is
    /// how a test makes the state an interrupted write leaves.
    fn store_certificate_then_key(state_dir: &Path, pair: &AcmeCertificate) {
        std::fs::write(state_dir.join(CERT_FILE), &pair.chain_pem).unwrap();
        std::fs::write(state_dir.join(KEY_FILE), &pair.key_pem).unwrap();
    }

    fn names() -> Vec<String> {
        vec!["mimid.example".to_owned()]
    }

    fn test_directory() -> &'static str {
        "https://acme.example/directory"
    }

    /// Records a pair as an order made for [`names`] and
    /// [`test_directory`], the state the current code reuses.
    fn record_current_pair(state_dir: &Path) {
        write_certificate_record(state_dir, &names(), test_directory())
            .expect("the certificate sidecar");
    }

    /// Oracle: Mark's decision of 2026-12-12 (bead mimid-hehk.267): an
    /// hour, doubling, at most a day. The first wait is
    /// [`RETRY_AFTER`], not the loop's daily tick.
    #[test]
    fn failed_orders_wait_an_hour_doubling_up_to_a_day() {
        assert_eq!(RETRY.ceiling(1), RETRY_AFTER, "the first wait");
        let hours: Vec<u64> = (1..=7)
            .map(|failures| RETRY.ceiling(failures).as_secs() / 3600)
            .collect();
        assert_eq!(hours, [1, 2, 4, 8, 16, 24, 24]);
        assert_eq!(RETRY.ceiling(u32::MAX), RETRY_MAX);
    }

    /// Oracle: §5.2 rank 1 and §5.4: renewal at [`RENEW_AFTER`] of the
    /// certificate's **own** lifetime. Measured against
    /// [`ASSUMED_LIFETIME`] instead, a short-lived certificate would be
    /// renewed long after it had expired, which is the bug this reads
    /// the dates to avoid: Let's Encrypt's six-day profile needs renewing
    /// after four days, not after sixty.
    #[test]
    fn renewal_is_two_thirds_through_the_certificate_s_own_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert.pem");

        // The classic 90-day profile: due with 20 days left, not with 40.
        leaf_with(&path, 90, 40);
        assert!(!past_renewal(&path), "40 of 90 days left is not yet due");
        leaf_with(&path, 90, 20);
        assert!(past_renewal(&path), "20 of 90 days left is past two thirds");

        // The six-day profile, whose whole life is inside the 60 days a
        // file-age rule would have waited.
        leaf_with(&path, 6, 3);
        assert!(!past_renewal(&path), "3 of 6 days left is not yet due");
        leaf_with(&path, 6, 1);
        assert!(past_renewal(&path), "1 of 6 days left is past two thirds");

        // Already expired: due, however new the file is.
        leaf_with(&path, 90, -1);
        assert!(
            past_renewal(&path),
            "an expired certificate is past renewal"
        );
    }

    /// Oracle: bead mimid-hehk.100: a renewal used to write the new
    /// certificate first and then its key. Cut short between the two,
    /// the disk holds a certificate that is not due and a key from the
    /// old pair; the next start must order again rather than hand that
    /// pair to TLS.
    #[tokio::test]
    async fn an_interrupted_certificate_write_is_ordered_again() {
        use std::cell::Cell;

        let dir = tempfile::tempdir().unwrap();
        let old = pair(90, 80);
        let new = pair(90, 85);
        store_certificate_then_key(dir.path(), &old);
        // The old order: the new chain in place, then a crash before the
        // key. The certificate is fresh, so only the pair check can
        // notice.
        std::fs::write(dir.path().join(CERT_FILE), &new.chain_pem).unwrap();
        record_current_pair(dir.path());
        assert!(
            stored_pair(&dir.path().join(CERT_FILE), &dir.path().join(KEY_FILE)).is_none(),
            "the old key does not belong to the new leaf"
        );
        let asked = Cell::new(false);
        let got = ensure_using(dir.path(), &names(), test_directory(), || {
            asked.set(true);
            std::future::ready(Ok(new.clone()))
        })
        .await
        .expect("the mismatched pair is replaced");
        assert!(asked.get(), "the authority was asked for a matching pair");
        assert_eq!(got.chain_pem, new.chain_pem);
        assert_eq!(got.key_pem, new.key_pem);
        assert!(
            crate::tls::certified_key(&got.chain_pem, &got.key_pem, "the ordered pair").is_ok(),
            "no mismatched pair is returned"
        );
        assert_eq!(
            std::fs::read(dir.path().join(CERT_FILE)).unwrap(),
            new.chain_pem
        );
        assert_eq!(
            std::fs::read(dir.path().join(KEY_FILE)).unwrap(),
            new.key_pem
        );
    }

    /// The other half of an interrupted pair write: the key made it and
    /// the certificate did not. The old certificate can still be fresh
    /// if the pair was being made for another reason, so the pair check
    /// is what notices.
    #[tokio::test]
    async fn an_interrupted_key_write_is_ordered_again() {
        use std::cell::Cell;

        let dir = tempfile::tempdir().unwrap();
        let old = pair(90, 80);
        let new = pair(90, 85);
        store_certificate_then_key(dir.path(), &old);
        // Key first, as local-ca writes: the new key in place and a crash
        // before the certificate.
        std::fs::write(dir.path().join(KEY_FILE), &new.key_pem).unwrap();
        record_current_pair(dir.path());
        assert!(
            stored_pair(&dir.path().join(CERT_FILE), &dir.path().join(KEY_FILE)).is_none(),
            "the new key does not belong to the old leaf"
        );
        let asked = Cell::new(false);
        let got = ensure_using(dir.path(), &names(), test_directory(), || {
            asked.set(true);
            std::future::ready(Ok(new.clone()))
        })
        .await
        .expect("the mismatched pair is replaced");
        assert!(asked.get(), "the authority was asked for a matching pair");
        assert_eq!(got.chain_pem, new.chain_pem);
        assert_eq!(got.key_pem, new.key_pem);
        assert!(
            crate::tls::certified_key(&got.chain_pem, &got.key_pem, "the ordered pair").is_ok(),
            "no mismatched pair is returned"
        );
        assert_eq!(
            std::fs::read(dir.path().join(CERT_FILE)).unwrap(),
            new.chain_pem
        );
        assert_eq!(
            std::fs::read(dir.path().join(KEY_FILE)).unwrap(),
            new.key_pem
        );
    }

    /// Oracle: bead mimid-hehk.100: if the certificate's half of the pair
    /// write fails, the old pair is still there and the newly issued key
    /// is kept in its temporary file rather than discarded.
    #[tokio::test]
    async fn a_failed_pair_write_keeps_the_issued_key() {
        use std::cell::Cell;

        let dir = tempfile::tempdir().unwrap();
        let old = pair(90, 20);
        let new = pair(90, 85);
        store_certificate_then_key(dir.path(), &old);
        record_current_pair(dir.path());
        let cert_tmp = dir.path().join(format!("{CERT_FILE}.tmp"));
        std::fs::create_dir(&cert_tmp).unwrap();
        let asked = Cell::new(false);
        let result = ensure_using(dir.path(), &names(), test_directory(), || {
            asked.set(true);
            std::future::ready(Ok(new.clone()))
        })
        .await;
        assert!(result.is_err(), "the blocked certificate write fails");
        assert!(asked.get(), "an order was made");
        assert!(
            !dir.path().join(CERT_META_FILE).exists(),
            "the old pair's sidecar was invalidated before the write"
        );
        assert_eq!(
            std::fs::read(dir.path().join(CERT_FILE)).unwrap(),
            old.chain_pem,
            "the old certificate was not truncated"
        );
        assert_eq!(
            std::fs::read(dir.path().join(KEY_FILE)).unwrap(),
            old.key_pem,
            "the old key was not replaced"
        );
        assert_eq!(
            std::fs::read(dir.path().join(format!("{KEY_FILE}.tmp"))).unwrap(),
            new.key_pem,
            "the issued key was kept"
        );
    }

    /// Oracle: AGENTS.md's "secrets never reach logs": an
    /// [`AcmeCertificate`] can be formatted without its private key.
    #[test]
    fn the_certificate_debug_does_not_include_the_key() {
        let pair = pair(90, 80);
        let key_debug = format!("{:?}", pair.key_pem);
        let printed = format!("{pair:?}");
        assert!(!printed.contains(&key_debug), "{printed}");
        assert!(printed.contains("chain_pem"), "{printed}");
        assert!(printed.contains("key_pem: <redacted"), "{printed}");
        assert!(printed.contains("redacted"), "{printed}");
    }

    /// Oracle: a pair that is fresh and matches is left alone, not
    /// ordered again (Goguma and Conversations pin the leaf they saw).
    #[tokio::test]
    async fn a_fresh_matching_pair_is_left_alone() {
        use std::cell::Cell;

        let dir = tempfile::tempdir().unwrap();
        let stored = pair(90, 80);
        store_certificate_then_key(dir.path(), &stored);
        record_current_pair(dir.path());
        let cert = dir.path().join(CERT_FILE);
        let key = dir.path().join(KEY_FILE);
        let before = (
            std::fs::metadata(&cert).unwrap().modified().unwrap(),
            std::fs::metadata(&key).unwrap().modified().unwrap(),
        );
        let asked = Cell::new(false);
        let got = ensure_using(dir.path(), &names(), test_directory(), || {
            asked.set(true);
            std::future::ready(Ok(pair(90, 85)))
        })
        .await
        .expect("the stored pair is used");
        assert!(!asked.get(), "nothing was ordered");
        assert_eq!(got.chain_pem, stored.chain_pem);
        assert_eq!(got.key_pem, stored.key_pem);
        assert_eq!(
            std::fs::metadata(&cert).unwrap().modified().unwrap(),
            before.0,
            "the certificate was not written again"
        );
        assert_eq!(
            std::fs::metadata(&key).unwrap().modified().unwrap(),
            before.1,
            "the key was not written again"
        );
    }

    /// Oracle: the fallback `Tls::start` serves when an order fails must be
    /// a pair TLS can load, not merely a certificate that has not
    /// expired (bead mimid-hehk.100).
    #[test]
    fn a_stored_pair_is_served_only_when_it_loads_together() {
        let dir = tempfile::tempdir().unwrap();
        let stored = pair(90, 80);
        store_certificate_then_key(dir.path(), &stored);
        assert!(unexpired(dir.path()).is_some(), "a matching pair");

        std::fs::write(dir.path().join(KEY_FILE), pair(90, 85).key_pem).unwrap();
        assert!(
            unexpired(dir.path()).is_none(),
            "the key of another certificate"
        );
    }

    /// Oracle: malformed or missing files cannot be served, so they are
    /// treated as needing a new pair even when the certificate file
    /// looks fresh by its timestamp.
    #[tokio::test]
    async fn a_malformed_or_missing_pair_is_ordered_again() {
        use std::cell::Cell;

        #[derive(Clone, Copy, Debug)]
        enum Broken {
            Certificate,
            Key,
            NoCertificate,
            NoKey,
        }

        for broken in [
            Broken::Certificate,
            Broken::Key,
            Broken::NoCertificate,
            Broken::NoKey,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let old = pair(90, 80);
            let new = pair(90, 85);
            let cert = dir.path().join(CERT_FILE);
            let key = dir.path().join(KEY_FILE);
            match broken {
                Broken::Certificate => {
                    std::fs::write(&cert, b"not a certificate").unwrap();
                    std::fs::write(&key, &old.key_pem).unwrap();
                }
                Broken::Key => {
                    std::fs::write(&cert, &old.chain_pem).unwrap();
                    std::fs::write(&key, b"not a private key").unwrap();
                }
                Broken::NoCertificate => {
                    std::fs::write(&key, &old.key_pem).unwrap();
                }
                Broken::NoKey => {
                    std::fs::write(&cert, &old.chain_pem).unwrap();
                }
            }
            // With the sidecar current and the certificate fresh, only the
            // pair check can make this an order.
            record_current_pair(dir.path());
            let asked = Cell::new(false);
            let got = ensure_using(dir.path(), &names(), test_directory(), || {
                asked.set(true);
                std::future::ready(Ok(new.clone()))
            })
            .await
            .expect("the unusable pair is replaced");
            assert!(asked.get(), "{broken:?}: the authority was asked");
            assert_eq!(got.chain_pem, new.chain_pem, "{broken:?}");
            assert_eq!(got.key_pem, new.key_pem, "{broken:?}");
            assert!(
                crate::tls::certified_key(&got.chain_pem, &got.key_pem, "the ordered pair").is_ok(),
                "{broken:?}: no mismatched pair is returned"
            );
            assert_eq!(std::fs::read(&cert).unwrap(), new.chain_pem, "{broken:?}");
            assert_eq!(std::fs::read(&key).unwrap(), new.key_pem, "{broken:?}");
        }
    }

    /// Oracle: the `[tls.acme]` table: a directory has to be https, and
    /// the hook method has to have a hook.
    #[test]
    fn the_setting_is_checked() {
        assert!(setting().check().is_ok());
        for bad in [
            AcmeSetting {
                directory: "http://acme.example/directory".to_owned(),
                ..setting()
            },
            AcmeSetting {
                directory: "https://".to_owned(),
                ..setting()
            },
            AcmeSetting {
                hook: None,
                ..setting()
            },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
    }

    /// Oracle: §5.2 rank 1: the hook is called with the record's name and
    /// its value, and a non-zero exit is a failure rather than a silent
    /// pass, since the whole challenge rests on the record being live.
    #[tokio::test]
    async fn the_hook_is_called_with_the_record_and_fails_loudly() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("written");
        let hook = dir.path().join("hook.sh");
        std::fs::write(
            &hook,
            format!(
                "#!/bin/sh\nprintf '%s %s' \"$1\" \"$2\" > {}\n",
                out.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        run_hook(&hook, "_acme-challenge.chat.example.org", "abc123")
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "_acme-challenge.chat.example.org abc123"
        );

        let refusing = dir.path().join("no.sh");
        std::fs::write(&refusing, "#!/bin/sh\nexit 3\n").unwrap();
        std::fs::set_permissions(
            &refusing,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let refused = run_hook(&refusing, "_acme-challenge.x", "v").await;
        assert!(refused.is_err(), "a hook that exits non-zero is a failure");
        // A hook that is not there is a failure too, not a pass.
        assert!(
            run_hook(&dir.path().join("absent"), "_acme-challenge.x", "v")
                .await
                .is_err()
        );
    }

    /// Oracle: the fallback for a certificate whose own dates cannot be
    /// read, which is the file's age against [`ASSUMED_LIFETIME`]. The
    /// `b"x"` here is deliberately not a certificate, so the `validity`
    /// path gives up and this one is what runs.
    #[test]
    fn renewal_falls_back_to_the_file_s_age_for_a_certificate_it_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert.pem");
        std::fs::write(&path, b"x").unwrap();
        assert!(!past_renewal(&path), "a certificate just written is kept");
        // Backdated past two thirds of 90 days.
        let old =
            SystemTime::now() - ASSUMED_LIFETIME.mul_f64(RENEW_AFTER) - Duration::from_secs(60);
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(old).unwrap();
        assert!(past_renewal(&path), "an old certificate is renewed");
        assert!(
            past_renewal(&dir.path().join("absent")),
            "a certificate that cannot be read is asked for"
        );
    }

    /// A hook given up on is killed, not left running beside the next
    /// try (bead mimid-hehk.169). The timeout gives up by dropping the
    /// run, as this test does. The hook holds a FIFO's write end open
    /// for as long as it lives, so the reader's end of file is its
    /// death.
    #[tokio::test]
    async fn a_hook_given_up_on_is_killed() {
        use std::io::Read as _;
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("alive");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success(), "mkfifo: {made}");
        let hook = dir.path().join("hook");
        std::fs::write(
            &hook,
            format!("#!/bin/sh\nexec 3>'{}'\nexec sleep 600\n", fifo.display()),
        )
        .unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700)).unwrap();

        let (opened, started) = tokio::sync::oneshot::channel();
        let (closed, ended) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let mut alive = std::fs::File::open(&fifo).unwrap();
            let _ = opened.send(());
            let mut rest = Vec::new();
            let _ = closed.send(alive.read_to_end(&mut rest));
        });
        {
            let run = run_hook(&hook, "_acme-challenge.mimid.example", "token");
            tokio::pin!(run);
            tokio::select! {
                result = &mut run => panic!("the hook ended by itself: {result:?}"),
                _ = started => {}
            }
        }
        // Not a wait for the kill to happen by now: the end of file is
        // the event, and the bound only turns a hook that lives on
        // (`sleep 600`) into a failure rather than a hang.
        let read = tokio::time::timeout(Duration::from_secs(60), ended)
            .await
            .expect("the hook was still running a minute after it was given up on")
            .unwrap();
        read.unwrap();
    }
}
