//! Provider authentication (epic mimid-75nk; bead mimid-75nk.1): how mimid
//! decides that a protocol request really comes from the provider its
//! `From` header names, and how it proves its own identity to peers.
//!
//! Inbound, [`check`] runs on every `/v1/` request. It takes the source
//! domain from `From` (protocol-07 §4.1), reads the body, and asks each
//! [`ProviderAuthenticator`] in turn. The first that authenticates the
//! source wins; the [`AuthenticatedProvider`] goes into the request's
//! extensions. If none does, the source's [`AuthMode`] decides: `enforce`
//! (the default; decision of mimid-75nk) answers `403` with an
//! `Accept-Signature` field naming the signature it requires ([`refuse`]), `observe` logs the
//! failure and lets the request through, for rollout with peers that do not
//! authenticate yet.
//!
//! Mechanisms (decision of mimid-75nk), numbered and tried in this order
//! (docs/operating.md lists them the same way):
//!
//! 1. [`Mechanism::TrustList`] (bead mimid-75nk.1): RFC 9421 request
//!    signatures ([`crate::httpsig`]) with Ed25519 keys configured per
//!    peer, by selector, in `[provider_auth.peers."<domain>"] keys`.
//! 2. [`Mechanism::DnsKey`] (bead mimid-75nk.3): the same signatures with
//!    keys published at `<selector>._mimi.<domain>`
//!    (draft-atwood-mimi-provider-auth-00 §5; [`dns`]), looked up with a
//!    DNSSEC-validating resolver. On unless `dns_keys = false`.
//! 3. [`Mechanism::Dane`] (bead mimid-75nk.6): the client certificate of
//!    the request's connection ([`crate::tls::ClientCertificate`]),
//!    checked against DNSSEC-secure TLSA records at
//!    `_mimi._client.<domain>` (draft-atwood-mimi-provider-auth-00 §6;
//!    [`dane`]). On unless `dane = false`; tried before PKIX, so that a
//!    provider with TLSA records is checked against them first.
//! 4. [`Mechanism::Pkix`] (bead mimid-75nk.5): the client certificate,
//!    validated per RFC 5280 against configured anchors and matched to the
//!    `From` domain as a DNS-ID (draft-atwood-mimi-provider-auth-00 §7;
//!    [`pkix`]). On when `pkix_anchors` names any.
//!
//! A signature counts only if it follows draft-atwood-mimi-provider-auth-00
//! §5.2 and §5.3: it covers `@method`, `@target-uri` and `from`
//! ([`REQUIRED_COMPONENTS`]), and `content-digest` when the request has a
//! body, with `created` and `keyid`; and `Content-Digest`, when the body
//! is not empty, matches it (RFC 9530). Signatures tagged `mimi` are tried
//! first. Since the key is chosen by the `From` domain and `from` is
//! covered, the authenticated domain is the `From` domain.
//!
//! Outbound, [`RequestSigner`] signs each request the
//! [`crate::peer::PeerClient`] sends with this server's own key, under the
//! label [`SIGNATURE_LABEL`], tagged `mimi`, with the configured selector
//! as `keyid`, covering `@method`, `@target-uri`, `content-digest` and
//! `from` (draft-atwood-mimi-provider-auth-00 §5.2), with a random
//! `nonce` (-01 §13.2).
//!
//! # Logging
//!
//! A refusal in `enforce` mode is a correct refusal: one DEBUG event with
//! the reason. In `observe` mode each failure is a DEBUG event, and the
//! first failure of each provider since start an INFO event, so an
//! operator sees which peers do not authenticate without one event per
//! request. The INFO lines stop at [`MAX_OBSERVED_PROVIDERS`] distinct
//! providers: a sender invents the `From` domain of an unauthenticated
//! request, so neither the set nor the INFO log may grow at its choice
//! (bead mimid-hehk.60). Past the cap a first failure is DEBUG, like a
//! repeat. A success is a DEBUG event. Each of these events names the
//! peer, the protocol endpoint (`endpoint`, the path segment after `/v1/`)
//! and the mechanism or the reason.
//!
//! Each of those outcomes also opens a `provider_auth` span at INFO over
//! the authentication, with `peer`, `endpoint`, `outcome`
//! (`authenticated`, `refused` or `observed`) and then `mechanism` or
//! `reason` (bead mimid-1wgh.46.20.1.1). The span, not the event, is what
//! an OpenTelemetry collector receives: this layer runs outside the
//! router's `http_request` span and a refusal returns from here, so
//! without it a refused request produced no span at all, and the refusals
//! are the events an interop exchange is read from. INFO because a server
//! started with no `RUST_LOG` filters at `info`; the events stay at DEBUG,
//! so a flood of correct refusals still logs nothing (bead mimid-bfzm).
//! The span covers this layer, so its duration is the cost of reading the
//! body and of the mechanisms (a DNS or TLSA lookup, when one happens) and
//! not the handler's. A body past
//! [`MAX_BODY_LEN`](crate::http::MAX_BODY_LEN) is `refused` in it too
//! (`413`), as is one not received within
//! [`REQUEST_DEADLINE`](crate::net::REQUEST_DEADLINE) (`408`, problem type
//! `request-timeout`; bead mimid-hehk.31), so every refusal this layer makes after it starts reading is in a span.
//! The refusals it makes before that, cheaply and with a DEBUG event, are
//! not:
//!
//! - a `From` domain in `[admission] blocked_peers`, `403` with the
//!   problem type `blocked-provider` (decision mimid-1wgh.365);
//! - a request whose source address has
//!   [`source_bodies`](crate::connections::ConnectionLimits::source_bodies)
//!   bodies being read before authentication already, `429`
//!   ([`crate::connections`]; by the source, never by the `From` claim);
//! - a peer in the penalty box presenting the certificate it last
//!   authenticated with, `429` ([`crate::admission`]), whose connection
//!   is closed if the request is a violation.
//!
//! # Limitations
//!
//! - A signature without a `nonce` can be replayed within
//!   [`MAX_SIGNATURE_AGE_SECS`]: -01 §13.2 asks signers for one, and a
//!   nonce-less signature is still accepted. One with a nonce is refused
//!   the second time ([`nonce`]). The nonces live in memory, so a restart
//!   forgets them.
//! - `@target-uri` is rebuilt from this server's configured `base_url`
//!   and the request path, so a peer must sign the URL from this server's
//!   directory.
//! - The observe-mode INFO line is once per provider only while the
//!   observation set has room for it. Once [`MAX_OBSERVED_PROVIDERS`]
//!   distinct unauthenticated domains have been seen, a new provider's
//!   first failure is DEBUG like a repeat, so a sender inventing domains
//!   cannot grow the set or the INFO log. A restart forgets the set and
//!   the cap applies again.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;
use tracing::Instrument;

use crate::config::{BaseUrl, Domain};
use crate::connections::{ConnectionHandle, request_source};
use crate::httpsig::{self, SignatureParams, SigningKey, TimePolicy, VerifyingKey};
use crate::hub::Clock;
use crate::store::{GROUP_ACCESS, WORLD_ACCESS, WorldAccess};
use crate::tls::ClientCertificate;
use nonce::{NonceCache, NonceRefusal};

/// The label of mimid's own request signatures. INVENTED, NOT FROM SPEC:
/// no MIMI document names one yet. Received signatures may use any label.
pub const SIGNATURE_LABEL: &str = "mimi";

/// The components a signature must cover to authenticate a provider
/// (draft-atwood-mimi-provider-auth-00 §5.2); `content-digest` too when
/// the request has a body.
pub const REQUIRED_COMPONENTS: [&str; 3] = ["@method", "@target-uri", "from"];

/// The `tag` of a MIMI provider signature (draft-atwood-mimi-provider-auth-00
/// §5.2).
pub const SIGNATURE_TAG: &str = "mimi";

/// The components mimid's own signatures cover.
const SIGNED_COMPONENTS: [&str; 4] = ["@method", "@target-uri", "content-digest", "from"];

/// How far in the future a signature's `created` may be. INVENTED, NOT
/// FROM SPEC.
pub const SIGNATURE_SKEW_SECS: i64 = 60;

/// How old a signature's `created` may be. INVENTED, NOT FROM SPEC.
pub const MAX_SIGNATURE_AGE_SECS: i64 = 300;

/// The default `keyid` of mimid's own signatures.
pub const DEFAULT_SELECTOR: &str = "mimid1";

/// The most signatures on one request that are tried. INVENTED, NOT FROM
/// SPEC.
const MAX_SIGNATURES_TRIED: usize = 4;

/// The most providers whose first observe-mode failure is logged at INFO
/// and remembered in the observation set. INVENTED, NOT FROM SPEC: an
/// unauthenticated sender chooses the `From` domain, so both the set's
/// memory and the INFO log need a bound. A [`Domain`] is at most
/// [`MAX_DOMAIN_LEN`](crate::config::MAX_DOMAIN_LEN) (253) octets, so 1024
/// entries plus the `BTreeSet`'s node overhead keep the set below a few
/// hundred KiB for the life of the process, while an honest rollout still
/// sees each of its providers once. Past the cap a first failure is DEBUG,
/// like a repeat (bead mimid-hehk.60).
pub const MAX_OBSERVED_PROVIDERS: usize = 1024;

/// protocol-07 §4.1: the local-part of the `From` address.
const FROM_PREFIX: &str = "mimi@";

/// What happens to a request whose source does not authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// Refuse it with `403` ([`refuse`]).
    #[default]
    Enforce,
    /// Log the failure and accept it.
    Observe,
}

/// An Ed25519 public key from the configuration: 32 bytes, standard
/// base64 (as in a DKIM `p=` tag).
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct TrustedKey(VerifyingKey);

impl TrustedKey {
    /// The key.
    pub fn key(&self) -> VerifyingKey {
        self.0
    }
}

impl fmt::Debug for TrustedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A configured key that is not 32 bytes of standard base64 naming a
/// valid Ed25519 point.
#[derive(Debug, thiserror::Error)]
#[error("not a base64 Ed25519 public key: {0:?}")]
pub struct InvalidTrustedKey(String);

impl TryFrom<String> for TrustedKey {
    type Error = InvalidTrustedKey;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        STANDARD
            .decode(text.trim())
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .and_then(|bytes| VerifyingKey::from_bytes(&bytes))
            .map(Self)
            .ok_or(InvalidTrustedKey(text))
    }
}

/// `[provider_auth]` in the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderAuthConfig {
    /// The mode for a provider with no `mode` of its own.
    #[serde(default)]
    pub mode: AuthMode,
    /// The `keyid` of this server's request signatures, and the selector
    /// of its DNS key record (`<selector>._mimi.<domain>`).
    #[serde(default = "default_selector")]
    pub selector: String,
    /// A file holding this provider's request-signing key: the 32-byte
    /// RFC 8032 seed, either raw or as 64 hex characters (bead
    /// mimid-75nk.13). The operator holds, backs up and rotates it with
    /// ordinary file tools, and mimid never writes it to the database.
    ///
    /// When unset, mimid generates a key on first start and keeps it in
    /// its own database, which is what every existing deployment does.
    /// Either way `provider-key --private` can read it back out.
    #[serde(default)]
    pub key_file: Option<std::path::PathBuf>,
    /// Whether to look up keys in DNS (mechanism 2, mimid-75nk.3). On by
    /// default: an open provider accepts DNS keys from anyone
    /// (draft-atwood-mimi-provider-auth-00 §10).
    #[serde(default = "default_true")]
    pub dns_keys: bool,
    /// Refuse a DNS key whose record is not DNSSEC-secure. Off by default:
    /// the draft makes this local policy (§5.3).
    #[serde(default)]
    pub require_dnssec: bool,
    /// The resolvers DNS key records are looked up through, validating
    /// DNSSEC; the system's when empty. They must pass DNSSEC records
    /// through (AWS's VPC resolver does not).
    #[serde(default)]
    pub dns_servers: Vec<std::net::IpAddr>,
    /// Whether to check client certificates against TLSA records
    /// (mechanism 3, mimid-75nk.6). On by default, like `dns_keys`; it
    /// needs the same validating resolvers.
    #[serde(default = "default_true")]
    pub dane: bool,
    /// PEM files of trust anchors for PKIX client certificates from any
    /// provider (mechanism 4, mimid-75nk.5): a federation's CA, say. Not a
    /// Web PKI root store (draft-atwood-mimi-provider-auth-00 §7).
    #[serde(default)]
    pub pkix_anchors: Vec<std::path::PathBuf>,
    /// Per-provider settings.
    #[serde(default)]
    pub peers: BTreeMap<Domain, PeerAuthConfig>,
}

fn default_true() -> bool {
    true
}

impl Default for ProviderAuthConfig {
    fn default() -> Self {
        Self {
            mode: AuthMode::default(),
            selector: default_selector(),
            key_file: None,
            dns_keys: true,
            dane: true,
            require_dnssec: false,
            dns_servers: Vec::new(),
            pkix_anchors: Vec::new(),
            peers: BTreeMap::new(),
        }
    }
}

fn default_selector() -> String {
    DEFAULT_SELECTOR.to_owned()
}

/// `[provider_auth.peers."<domain>"]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAuthConfig {
    /// This provider's mode, overriding the default.
    #[serde(default)]
    pub mode: Option<AuthMode>,
    /// Trusted request-signing keys, by selector (`keyid`).
    #[serde(default)]
    pub keys: BTreeMap<String, TrustedKey>,
    /// PEM files of trust anchors for this provider's client certificates
    /// only (mechanism 3, mimid-75nk.5).
    #[serde(default)]
    pub pkix_anchors: Vec<std::path::PathBuf>,
}

/// How a provider was authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mechanism {
    /// An RFC 9421 signature with a key configured for the provider.
    TrustList,
    /// An RFC 9421 signature with a key published in the provider's DNS
    /// (draft-atwood-mimi-provider-auth-00 §5).
    DnsKey,
    /// A client certificate from a configured trust anchor (-00 §7).
    Pkix,
    /// A client certificate matching the provider's DNSSEC-signed TLSA
    /// records (-00 §6).
    Dane,
}

impl Mechanism {
    /// The name used in logs.
    pub fn name(self) -> &'static str {
        match self {
            Self::TrustList => "trust_list",
            Self::DnsKey => "dns_key",
            Self::Pkix => "pkix",
            Self::Dane => "dane",
        }
    }
}

/// A provider that proved who it is, as put in the request's extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedProvider {
    /// The provider's domain, equal to the `From` domain.
    pub domain: Domain,
    /// How it proved it.
    pub mechanism: Mechanism,
    /// The key it used: the `keyid`, or for a certificate
    /// `sha256:<hex>` of the leaf.
    pub key_id: String,
    /// For a key from DNS, the DNSSEC status of its record.
    pub dnssec: Option<DnssecStatus>,
}

/// Why a provider was not authenticated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Refusal {
    /// The request carries no credential any mechanism takes.
    #[error("no credentials")]
    NoCredentials,
    /// The request is signed, but no key is configured for the provider.
    #[error("no trusted key for the provider")]
    NoTrustedKey,
    /// A signature's `keyid` names no key of the provider's.
    #[error("unknown keyid")]
    UnknownKey,
    /// A signature has no `keyid` (draft-atwood-mimi-provider-auth-00
    /// §5.2).
    #[error("signature has no keyid")]
    NoKeyId,
    /// The `keyid` is not a selector: one DNS label, not starting with
    /// `_` (§5.1).
    #[error("keyid is not a selector")]
    BadSelector,
    /// No MIMI key record at `<keyid>._mimi.<domain>` (§5.3 step 5).
    #[error("no MIMI key record")]
    NoKeyRecord,
    /// The key record's `p` is empty: the key is revoked (§5.1).
    #[error("the key is revoked")]
    KeyRevoked,
    /// The key record is not usable: no or unknown `k`, or a malformed
    /// `p`.
    #[error("unusable key record: {0}")]
    BadKeyRecord(&'static str),
    /// The key record's DNSSEC validation failed ("bogus"; §5.3).
    #[error("DNSSEC validation of the key record failed")]
    DnssecBogus,
    /// DNSSEC is required by local policy and the answer was not secure.
    #[error("the key record is not DNSSEC-secure")]
    NotSecure,
    /// The DNS lookup failed.
    #[error("DNS lookup failed")]
    DnsFailure,
    /// A signature does not cover [`REQUIRED_COMPONENTS`].
    #[error("signature does not cover {0}")]
    NotCovered(&'static str),
    /// `Content-Digest` is missing or does not match the body.
    #[error("content-digest does not match the body")]
    Digest,
    /// The signature is malformed, unsupported, expired or wrong.
    #[error("signature refused")]
    Signature(#[source] httpsig::Error),
    /// The signature verifies but its `nonce` was already used by the same
    /// key, or is too long ([`nonce`]; provider-auth -01 §13.2).
    #[error(transparent)]
    Nonce(NonceRefusal),
    /// The client certificate's path does not validate against the
    /// anchors for the provider (RFC 5280).
    #[error("certificate path refused: {reason}")]
    CertificatePath {
        /// MIMI's wording for the failure.
        reason: String,
        /// What webpki said.
        #[source]
        source: webpki::Error,
    },
    /// The client certificate's path validates, but MIMI's own policy
    /// refuses a key on it (its RSA size or a CA's KeyUsage).
    #[error("certificate path refused: {0}")]
    CertificatePathPolicy(String),
    /// The client certificate is unusable for the provider: the reason.
    #[error("certificate refused: {0}")]
    Certificate(&'static str),
}

impl Refusal {
    /// A stable token for the `reason` member of the 403's problem
    /// details, or `None` to say nothing beyond the problem type.
    ///
    /// draft-atwood-mimi-provider-auth-00 §9 lets a target provider
    /// "include a problem details body saying why authentication
    /// failed", and limits that to "what the source provider needs to
    /// fix its configuration". So this reports only what is the SOURCE
    /// provider's own configuration -- its DNS key record, its
    /// signature, its certificate -- and never what is the target's,
    /// such as whether a key or anchor is configured for that peer.
    /// Withholding the latter is also what keeps this from being an
    /// oracle for probing a target's trust list.
    ///
    /// The tokens are a stable part of the wire contract: add, but do
    /// not rename. The match has no catch-all, so a new
    /// [`Refusal`] variant does not compile until it is classified.
    pub fn public_reason(&self) -> Option<&'static str> {
        match self {
            // Nothing was presented. The peer knows what it sent, so
            // this tells it only that nothing was recognised.
            Self::NoCredentials => Some("no-credentials"),

            // The peer's own DNS, which it can read and fix.
            Self::NoKeyRecord => Some("no-key-record"),
            Self::KeyRevoked => Some("key-revoked"),
            Self::BadKeyRecord(_) => Some("unusable-key-record"),
            Self::DnssecBogus => Some("key-record-dnssec-bogus"),
            Self::NotSecure => Some("key-record-not-dnssec-secure"),

            // The peer's own signature.
            Self::NoKeyId => Some("signature-no-keyid"),
            Self::BadSelector => Some("keyid-not-a-selector"),
            Self::UnknownKey => Some("unknown-keyid"),
            Self::NotCovered(_) => Some("signature-incomplete"),
            Self::Digest => Some("content-digest-mismatch"),
            Self::Signature(_) => Some("signature-invalid"),
            Self::Nonce(_) => Some("nonce-refused"),

            // The peer's own certificate. This is the case that
            // prompted the change: a certificate without a dNSName for
            // its domain is one line away from working, and the peer
            // could not previously learn that.
            Self::Certificate(_) => Some("certificate-rejected"),
            Self::CertificatePath { .. } | Self::CertificatePathPolicy(_) => {
                Some("certificate-path-rejected")
            }

            // The TARGET's configuration: that no key is configured for
            // this peer is ours to know, not theirs. Say nothing.
            Self::NoTrustedKey => None,

            // A transient fault here, not the peer's configuration.
            Self::DnsFailure => None,
            // Deliberately no catch-all: a new Refusal variant must fail
            // to compile here until someone decides which side's
            // configuration it is about.
        }
    }
}

/// What an authenticator makes of a request.
#[derive(Debug)]
pub enum Outcome {
    /// It authenticates the source.
    Authenticated(AuthenticatedProvider),
    /// The request carries nothing this mechanism checks.
    NotApplicable,
    /// The request carries this mechanism's credential, and it fails.
    Refused(Refusal),
}

/// A request as the authenticators see it.
#[derive(Debug, Clone, Copy)]
pub struct InboundRequest<'a> {
    /// The source domain, from `From`.
    pub from: &'a Domain,
    /// The method.
    pub method: &'a Method,
    /// The absolute URI the source addressed.
    pub uri: &'a Uri,
    /// The header fields.
    pub headers: &'a HeaderMap,
    /// The body.
    pub body: &'a [u8],
    /// Now, in seconds since the UNIX epoch.
    pub now: i64,
    /// The client certificate the connection presented, if any.
    pub certificate: Option<&'a ClientCertificate>,
}

/// A boxed future, for the mechanisms that wait on the network.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One authentication mechanism.
pub trait ProviderAuthenticator: Send + Sync {
    /// Checks `request`.
    fn authenticate<'a>(&'a self, request: &'a InboundRequest<'a>) -> BoxFuture<'a, Outcome>;
}

/// What a [`KeySource`] found for a source domain and `keyid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyLookup {
    /// The key, and the DNSSEC status of the answer it came in, if from
    /// DNS.
    Found {
        /// The public key.
        key: VerifyingKey,
        /// The DNSSEC status, for a key from DNS.
        dnssec: Option<DnssecStatus>,
    },
    /// No usable key, and why.
    Missing(Refusal),
}

/// Where a signature mechanism finds a source's keys.
pub trait KeySource: Send + Sync {
    /// The mechanism this source stands for.
    fn mechanism(&self) -> Mechanism;
    /// The key `domain` signs with under `keyid`.
    fn key<'a>(&'a self, domain: &'a Domain, keyid: &'a str) -> BoxFuture<'a, KeyLookup>;
}

/// An RFC 9421 signature mechanism over a [`KeySource`]
/// (draft-atwood-mimi-provider-auth-00 §5.3), refusing a replayed nonce
/// ([`nonce`]).
#[derive(Debug)]
pub struct Signatures<K> {
    source: K,
    nonces: Arc<NonceCache>,
}

impl<K> Signatures<K> {
    /// The mechanism with keys from `source`, recording nonces in
    /// `nonces`, which every signature mechanism of a server shares so a
    /// nonce cannot be replayed through another key source.
    pub fn new(source: K, nonces: Arc<NonceCache>) -> Self {
        Self { source, nonces }
    }
}

impl<K: KeySource> ProviderAuthenticator for Signatures<K> {
    fn authenticate<'a>(&'a self, request: &'a InboundRequest<'a>) -> BoxFuture<'a, Outcome> {
        Box::pin(verify_signatures(&self.source, &self.nonces, request))
    }
}

/// draft-atwood-mimi-provider-auth-00 §5.3, steps 2 to 7, with keys from
/// `source`, then the nonce check of -01 §13.2.
async fn verify_signatures(
    source: &dyn KeySource,
    nonces: &NonceCache,
    request: &InboundRequest<'_>,
) -> Outcome {
    let mut signatures = match httpsig::signatures(request.headers) {
        Ok(signatures) if signatures.is_empty() => return Outcome::NotApplicable,
        Ok(signatures) => signatures,
        Err(error) => return Outcome::Refused(Refusal::Signature(error)),
    };
    // Step 6: the digest is checked when there is content.
    if !request.body.is_empty()
        && httpsig::check_content_digest(request.headers, request.body).is_err()
    {
        return Outcome::Refused(Refusal::Digest);
    }
    // Step 2: signatures tagged `mimi` first.
    signatures.sort_by_key(|(_, params)| params.tag.as_deref() != Some(SIGNATURE_TAG));
    let parts = httpsig::RequestParts {
        method: request.method,
        uri: request.uri,
        headers: request.headers,
    };
    let time = TimePolicy {
        now: request.now,
        skew: SIGNATURE_SKEW_SECS,
        max_age: MAX_SIGNATURE_AGE_SECS,
    };
    let mut refusal = Refusal::UnknownKey;
    for (label, params) in signatures.iter().take(MAX_SIGNATURES_TRIED) {
        // Step 3: coverage, created and keyid, before any lookup.
        let covers = |c: &str| params.components.iter().any(|have| have == c);
        if let Some(missing) = REQUIRED_COMPONENTS.into_iter().find(|c| !covers(c)) {
            refusal = Refusal::NotCovered(missing);
            continue;
        }
        if !request.body.is_empty() && !covers(httpsig::CONTENT_DIGEST) {
            refusal = Refusal::NotCovered(httpsig::CONTENT_DIGEST);
            continue;
        }
        let Some(keyid) = params.keyid.as_deref() else {
            refusal = Refusal::NoKeyId;
            continue;
        };
        // Step 5.
        let (key, dnssec) = match source.key(request.from, keyid).await {
            KeyLookup::Found { key, dnssec } => (key, dnssec),
            KeyLookup::Missing(why) => {
                refusal = why;
                continue;
            }
        };
        // Steps 4 and 7.
        match httpsig::verify(&parts, label, time, |_| Some(key)) {
            Ok(verified) => {
                // -01 §13.2: a nonce counts once per key in the window.
                // verify checked created, so it is present.
                if let (Some(nonce), Some(created)) = (&verified.nonce, verified.created)
                    && let Err(why) =
                        nonces.check_and_record(request.from, keyid, nonce, created, request.now)
                {
                    refusal = Refusal::Nonce(why);
                    continue;
                }
                return Outcome::Authenticated(AuthenticatedProvider {
                    domain: request.from.clone(),
                    mechanism: source.mechanism(),
                    key_id: keyid.to_owned(),
                    dnssec,
                });
            }
            Err(error) => refusal = Refusal::Signature(error),
        }
    }
    Outcome::Refused(refusal)
}

/// Mechanism 4 of mimid-75nk: keys configured per provider.
#[derive(Debug, Default)]
pub struct TrustList {
    keys: BTreeMap<Domain, BTreeMap<String, VerifyingKey>>,
}

impl TrustList {
    /// The keys of `config`.
    pub fn new(config: &ProviderAuthConfig) -> Self {
        Self {
            keys: config
                .peers
                .iter()
                .filter(|(_, peer)| !peer.keys.is_empty())
                .map(|(domain, peer)| {
                    (
                        domain.clone(),
                        peer.keys
                            .iter()
                            .map(|(selector, key)| (selector.clone(), key.key()))
                            .collect(),
                    )
                })
                .collect(),
        }
    }
}

impl KeySource for TrustList {
    fn mechanism(&self) -> Mechanism {
        Mechanism::TrustList
    }

    fn key<'a>(&'a self, domain: &'a Domain, keyid: &'a str) -> BoxFuture<'a, KeyLookup> {
        let found = match self.keys.get(domain) {
            None => KeyLookup::Missing(Refusal::NoTrustedKey),
            Some(keys) => match keys.get(keyid) {
                Some(key) => KeyLookup::Found {
                    key: *key,
                    dnssec: None,
                },
                None => KeyLookup::Missing(Refusal::UnknownKey),
            },
        };
        Box::pin(std::future::ready(found))
    }
}

/// The inbound policy: the mechanisms in order and each provider's mode.
pub struct ProviderAuth {
    authenticators: Vec<Box<dyn ProviderAuthenticator>>,
    dns_keys: bool,
    dane: bool,
    require_dnssec: bool,
    default_mode: AuthMode,
    modes: BTreeMap<Domain, AuthMode>,
    base_url: String,
    clock: Arc<dyn Clock>,
    /// Providers whose observe-mode failure has been logged at INFO, at most
    /// [`MAX_OBSERVED_PROVIDERS`].
    observed: Mutex<BTreeSet<Domain>>,
    /// Nonces seen on verified signatures, shared by the signature
    /// mechanisms.
    nonces: Arc<NonceCache>,
    /// The peers' admission, whose penalty box refuses a boxed peer's
    /// known client certificate before the body is read
    /// ([`ProviderAuth::with_admission`]).
    admission: Option<Arc<crate::admission::Peers>>,
}

impl fmt::Debug for ProviderAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderAuth")
            .field("default_mode", &self.default_mode)
            .field("modes", &self.modes)
            .finish_non_exhaustive()
    }
}

impl ProviderAuth {
    /// The policy of `config` for a server reachable at `base_url`, with
    /// the mechanisms built so far.
    pub fn new(config: &ProviderAuthConfig, base_url: &BaseUrl, clock: Arc<dyn Clock>) -> Self {
        let nonces = Arc::new(NonceCache::new(
            MAX_SIGNATURE_AGE_SECS.saturating_add(SIGNATURE_SKEW_SECS),
        ));
        Self {
            authenticators: vec![Box::new(Signatures::new(
                TrustList::new(config),
                Arc::clone(&nonces),
            ))],
            nonces,
            dns_keys: config.dns_keys,
            dane: config.dane,
            require_dnssec: config.require_dnssec,
            default_mode: config.mode,
            modes: config
                .peers
                .iter()
                .filter_map(|(domain, peer)| peer.mode.map(|mode| (domain.clone(), mode)))
                .collect(),
            base_url: base_url.to_string().trim_end_matches('/').to_owned(),
            clock,
            observed: Mutex::new(BTreeSet::new()),
            admission: None,
        }
    }

    /// Refuses a request whose client certificate is the one a peer in
    /// `peers`' penalty box last authenticated with, before its body is
    /// read (`crate::admission`; decision mimid-1wgh.361). `peers` is the
    /// one the router admits through
    /// ([`crate::http::router_with_admission`]).
    #[must_use]
    pub fn with_admission(mut self, peers: Arc<crate::admission::Peers>) -> Self {
        self.admission = Some(peers);
        self
    }

    /// Adds mechanism 2, DNS-published keys looked up with `resolver`
    /// (mimid-75nk.3), after the trust list, unless the configuration
    /// turned it off (`dns_keys = false`).
    #[must_use]
    pub fn with_dns(mut self, resolver: Arc<dyn TxtResolver>) -> Self {
        if self.dns_keys {
            self.authenticators.push(Box::new(Signatures::new(
                DnsKeys::new(resolver, self.require_dnssec),
                Arc::clone(&self.nonces),
            )));
        }
        self
    }

    /// Adds mechanism 3, DANE client certificates (mimid-75nk.6), with
    /// TLSA records from `resolver`, unless `dane = false`. Call it before
    /// [`ProviderAuth::with_pkix`], so TLSA records are checked first.
    #[must_use]
    pub fn with_dane(mut self, resolver: Arc<dyn TlsaResolver>) -> Self {
        if self.dane {
            self.authenticators
                .push(Box::new(DaneCertificates::new(resolver)));
        }
        self
    }

    /// Adds mechanism 4, PKIX client certificates (mimid-75nk.5), after
    /// the signature mechanisms.
    #[must_use]
    pub fn with_pkix(mut self, pkix: PkixCertificates) -> Self {
        self.authenticators.push(Box::new(pkix));
        self
    }

    /// `domain`'s mode.
    pub fn mode(&self, domain: &Domain) -> AuthMode {
        self.modes.get(domain).copied().unwrap_or(self.default_mode)
    }

    /// Runs the mechanisms in order on `request`.
    ///
    /// # Errors
    ///
    /// The refusal of the last mechanism that refused, or
    /// [`Refusal::NoCredentials`] if none applied.
    pub async fn authenticate(
        &self,
        request: &InboundRequest<'_>,
    ) -> Result<AuthenticatedProvider, Refusal> {
        let mut refusal = Refusal::NoCredentials;
        for authenticator in &self.authenticators {
            match authenticator.authenticate(request).await {
                Outcome::Authenticated(provider) => return Ok(provider),
                Outcome::NotApplicable => {}
                Outcome::Refused(why) => refusal = why,
            }
        }
        Err(refusal)
    }

    /// Whether this is the first observe-mode failure of `domain` and the
    /// set has room to remember it. A domain past
    /// [`MAX_OBSERVED_PROVIDERS`] is not remembered, so it reads as a
    /// repeat and its failures stay at DEBUG (bead mimid-hehk.60).
    fn first_observed(&self, domain: &Domain) -> bool {
        // The set is valid after any panic: inserting is its only change.
        let mut observed = self.observed.lock().unwrap_or_else(PoisonError::into_inner);
        if observed.len() >= MAX_OBSERVED_PROVIDERS {
            return false;
        }
        observed.insert(domain.clone())
    }
}

/// The source domain of `headers`' single `From` header, `mimi@<domain>`
/// (protocol-07 §4.1).
fn from_domain(headers: &HeaderMap) -> Option<Domain> {
    let mut values = headers.get_all(header::FROM).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let domain = value.to_str().ok()?.strip_prefix(FROM_PREFIX)?;
    Domain::try_from(domain.to_owned()).ok()
}

/// Whether `error`, or an error it wraps, is [`std::io::ErrorKind::TimedOut`].
fn timed_out(error: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(error), |error| error.source()).any(|error| {
        error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
    })
}

/// The protocol endpoint of a `/v1/` path, for logs: the segment after
/// `/v1/` (`keyMaterial`, `notify`, ...). The rest of the path names
/// rooms and users, which these events leave out.
fn endpoint_name(path: &str) -> &str {
    let rest = path.strip_prefix("/v1/").unwrap_or(path);
    rest.split('/').next().unwrap_or(rest)
}

/// The middleware: authenticates the source of every `/v1/` request
/// (see the module documentation). A request without a well-formed `From`
/// header goes through untouched, for its handler to refuse with `400`.
pub async fn check(
    State(auth): State<Arc<ProviderAuth>>,
    request: Request,
    next: Next,
) -> Response {
    if !request.uri().path().starts_with("/v1/") {
        return next.run(request).await;
    }
    let from = from_domain(request.headers());
    // A provider the operator blocked is refused before anything is read.
    // By the claim: refusing every claim of a blocked domain harms only
    // that domain (decision mimid-1wgh.365).
    if let (Some(peers), Some(from)) = (&auth.admission, &from)
        && peers.is_blocked(from.as_str())
    {
        tracing::debug!(
            peer = from.as_str(),
            status = StatusCode::FORBIDDEN.as_u16(),
            "request refused: the provider is blocked in [admission] blocked_peers"
        );
        return crate::http::problem(StatusCode::FORBIDDEN, "blocked-provider");
    }
    // Until it authenticates, a request is limited by its source address
    // only, never by its claim: at most so many bodies of one source
    // read at once, held until authentication has answered (decision
    // mimid-1wgh.365) and given back before the handler runs, so a
    // request waiting in admission or its handler does not count (bead
    // mimid-hehk.53). A request with no `From` keeps it until answered:
    // its handler reads the body to refuse it.
    let body_slot = match (&auth.admission, request_source(request.extensions())) {
        (Some(peers), Some(source)) => match peers.connections().read_body(source) {
            Ok(slot) => Some(slot),
            Err(refused) => {
                tracing::debug!(
                    remote = %source,
                    retry_after_s = refused.retry_after_s,
                    status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    "request refused before its body: its source has too many bodies being read"
                );
                return crate::http::too_many_requests(refused.retry_after_s);
            }
        },
        _ => None,
    };
    let Some(from) = from else {
        return next.run(request).await;
    };
    // A peer in the penalty box presenting the certificate it last
    // authenticated with is refused before its body is read: presenting
    // the certificate proved its key, which a `From` claim cannot
    // (decision mimid-1wgh.361). A violation closes the connection
    // (decision mimid-1wgh.365).
    if let Some(peers) = &auth.admission
        && let Some(leaf) = request
            .extensions()
            .get::<ClientCertificate>()
            .and_then(|certificate| certificate.chain.first())
        && let Some(refused) = peers.boxed_certificate(from.as_str(), &pkix::leaf_key_id(leaf))
    {
        crate::metrics::instruments()
            .admission_refusals
            .add(1, &[opentelemetry::KeyValue::new("queue", "peer")]);
        if refused.violation
            && let Some(connection) = request.extensions().get::<ConnectionHandle>()
        {
            peers.connections().close(connection);
        }
        tracing::debug!(
            peer = from.as_str(),
            retry_after_s = refused.retry_after_s,
            violation = refused.violation,
            "request refused before its body: the peer is in the penalty box"
        );
        return crate::http::too_many_requests(refused.retry_after_s);
    }
    let (mut parts, body) = request.into_parts();
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let endpoint = endpoint_name(parts.uri.path());
    // Every outcome of this layer is a span, including the refusals,
    // because it sits outside the router's `http_request` span and a
    // refusal returns from here: without one, the event a trace most needs
    // -- a peer turned away, and why -- has no span at all (bead
    // mimid-1wgh.46.20.1.1). At INFO, so a server started with no
    // `RUST_LOG` still exports it; the events inside it stay at DEBUG, so
    // the log of a refusal flood stays quiet (bead mimid-bfzm). Opened
    // before the body is read, so an oversized body is a refusal with a
    // span like any other.
    let span = tracing::info_span!(
        "provider_auth",
        peer = from.as_str(),
        endpoint,
        outcome = tracing::field::Empty,
        mechanism = tracing::field::Empty,
        reason = tracing::field::Empty,
    );
    let read = to_bytes(body, crate::http::MAX_BODY_LEN)
        .instrument(span.clone())
        .await;
    let body = match read {
        Ok(body) => body,
        Err(error) => {
            // The deadline of `crate::net` ends a body with `TimedOut`
            // (bead mimid-hehk.31); any other failure is the length limit
            // or a body cut short, answered as before.
            let (status, kind, reason) = if timed_out(&error) {
                (
                    StatusCode::REQUEST_TIMEOUT,
                    "request-timeout",
                    "request body not received in time",
                )
            } else {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "too-large",
                    "request body too large",
                )
            };
            let _entered = span.enter();
            span.record("outcome", "refused");
            span.record("reason", reason);
            tracing::debug!(reason, status = status.as_u16(), "request refused");
            return crate::http::problem(status, kind);
        }
    };
    let Ok(uri) = format!("{}{path}", auth.base_url).parse::<Uri>() else {
        let _entered = span.enter();
        span.record("outcome", "refused");
        span.record("reason", "target URI not absolute");
        return crate::http::problem(StatusCode::BAD_REQUEST, "bad-target");
    };
    let now = i64::try_from(auth.clock.now_ms() / 1_000).unwrap_or(i64::MAX);
    let certificate = parts.extensions.get::<ClientCertificate>().cloned();
    let request = InboundRequest {
        from: &from,
        method: &parts.method,
        uri: &uri,
        headers: &parts.headers,
        body: &body,
        now,
        certificate: certificate.as_ref(),
    };
    let outcome = auth.authenticate(&request).instrument(span.clone()).await;
    // Entered for the events below, so each carries the span: a log line
    // names it, and an exported log record carries its trace id, which is
    // what correlates a refusal with the peer's own view. Dropped before
    // the handler runs, since a span guard must not be held across an
    // `await`, and the handler has `protocol_request` of its own.
    let entered = span.enter();
    match outcome {
        Ok(provider) => {
            span.record("outcome", "authenticated");
            span.record("mechanism", provider.mechanism.name());
            // No peer label: a provider with a DNS key can be anyone.
            crate::metrics::instruments().provider_auth.add(
                1,
                &[
                    opentelemetry::KeyValue::new("outcome", "authenticated"),
                    opentelemetry::KeyValue::new("mechanism", provider.mechanism.name()),
                ],
            );
            tracing::debug!(
                peer = provider.domain.as_str(),
                endpoint,
                mechanism = provider.mechanism.name(),
                key_id = provider.key_id,
                dnssec = provider.dnssec.map(DnssecStatus::name),
                "provider authenticated"
            );
            parts.extensions.insert(provider);
        }
        Err(refusal) => {
            // The refusal with its causes: `Signature` leaves its reason to
            // its source (bead mimid-hehk.128).
            let reason = crate::stream::error_chain(&refusal);
            match auth.mode(&from) {
                AuthMode::Enforce => {
                    span.record("outcome", "refused");
                    span.record("reason", reason.as_str());
                    crate::metrics::instruments()
                        .provider_auth
                        .add(1, &[opentelemetry::KeyValue::new("outcome", "refused")]);
                    tracing::debug!(
                        peer = from.as_str(),
                        endpoint,
                        reason,
                        status = StatusCode::FORBIDDEN.as_u16(),
                        "request refused: provider not authenticated"
                    );
                    return refuse(Some(&refusal));
                }
                AuthMode::Observe => {
                    span.record("outcome", "observed");
                    span.record("reason", reason.as_str());
                    crate::metrics::instruments()
                        .provider_auth
                        .add(1, &[opentelemetry::KeyValue::new("outcome", "observed")]);
                    if auth.first_observed(&from) {
                        tracing::info!(
                            name: "provider_auth_observed",
                            peer = from.as_str(),
                            endpoint,
                            reason,
                            "provider not authenticated; accepted in observe mode"
                        );
                    } else {
                        tracing::debug!(
                            peer = from.as_str(),
                            endpoint,
                            reason,
                            "provider not authenticated; accepted in observe mode"
                        );
                    }
                }
            }
        }
    }
    drop(entered);
    drop(body_slot);
    next.run(Request::from_parts(parts, Body::from(body))).await
}

/// The `Accept-Signature` field of a refusal (RFC 9421 §5.1): one
/// signature labeled [`SIGNATURE_LABEL`], covering `@method`,
/// `@target-uri`, `content-digest` and `from`, with `created`, tagged
/// `mimi`, by Ed25519.
pub const ACCEPT_SIGNATURE: &str = "mimi=(\"@method\" \"@target-uri\" \"content-digest\" \"from\");created;tag=\"mimi\";alg=\"ed25519\"";

/// The answer to a request whose source does not authenticate:
/// `403 Forbidden`, as draft-atwood-mimi-provider-auth-00 §11 says, with
/// [`ACCEPT_SIGNATURE`] and the RFC 9457 problem type
/// `provider-authentication`. Not `401`: RFC 9110 §15.5.2 requires a 401
/// to carry a `WWW-Authenticate` challenge, and RFC 9421 is not an HTTP
/// authentication scheme.
///
/// The body carries a `reason` member when
/// [`Refusal::public_reason`] gives one. An earlier version of this
/// function sent no reason at all, reading the draft's SHOULD NOT on
/// saying why each mechanism failed as a blanket prohibition. It is
/// not: §9 says a target provider "MAY include a problem details body
/// saying why authentication failed", and the SHOULD NOT is bounded by
/// "beyond what the source provider needs to fix its configuration".
/// Without a reason a peer whose certificate is one dNSName away from
/// working reads the `Accept-Signature` field as "use signatures
/// instead" and never learns the certificate was nearly right
/// (bead mimid-75nk.12).
pub fn refuse(why: Option<&Refusal>) -> Response {
    let reason = why.and_then(Refusal::public_reason);
    let mut response = match reason {
        Some(reason) => crate::http::problem_with(
            StatusCode::FORBIDDEN,
            "provider-authentication",
            &[("reason", reason.into())],
        ),
        None => crate::http::problem(StatusCode::FORBIDDEN, "provider-authentication"),
    };
    response.headers_mut().insert(
        HeaderName::from_static("accept-signature"),
        HeaderValue::from_static(ACCEPT_SIGNATURE),
    );
    response
}

/// The 32-byte request-signing seed in `path`: either the raw 32 octets
/// or 64 hex characters, with surrounding whitespace ignored so a file
/// written by `echo` works (`[provider_auth] key_file`, bead
/// mimid-75nk.13).
///
/// The seed never reaches the log, and an error says only what shape was
/// wrong, never the contents. The file follows the database's mode rule:
/// others' access is refused, and its group's access is warned about
/// (bead mimid-hehk.82).
///
/// # Errors
///
/// [`SeedFileError::Read`] if the file cannot be read,
/// [`SeedFileError::InsecurePermissions`] if others can access it, and
/// [`SeedFileError::Shape`] if it is neither 32 raw octets nor 64 hex
/// characters.
pub fn read_signing_seed(
    path: &std::path::Path,
) -> Result<zeroize::Zeroizing<[u8; 32]>, SeedFileError> {
    read_signing_seed_with_access(path, WorldAccess::Refuse)
}

/// [`read_signing_seed`] with the database's override: when `world_access`
/// is [`WorldAccess::Allow`], a file others can access is read with a
/// warning. `allow_world_access_to_state` is what chooses it in `mimid`'s
/// configuration.
///
/// # Errors
///
/// As [`read_signing_seed`].
pub fn read_signing_seed_with_access(
    path: &std::path::Path,
    world_access: WorldAccess,
) -> Result<zeroize::Zeroizing<[u8; 32]>, SeedFileError> {
    check_signing_seed_mode(path, world_access)?;
    let bytes = zeroize::Zeroizing::new(std::fs::read(path).map_err(SeedFileError::Read)?);
    if let Ok(raw) = <[u8; 32]>::try_from(bytes.as_slice()) {
        return Ok(zeroize::Zeroizing::new(raw));
    }
    let text = std::str::from_utf8(&bytes)
        .map(str::trim)
        .map_err(|_| SeedFileError::Shape(bytes.len()))?;
    if text.len() != 64 {
        return Err(SeedFileError::Shape(bytes.len()));
    }
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    debug_assert!(rest.is_empty(), "64 characters is 32 pairs");
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    for (byte, pair) in seed.iter_mut().zip(pairs) {
        let pair = std::str::from_utf8(pair).map_err(|_| SeedFileError::Shape(bytes.len()))?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| SeedFileError::Shape(bytes.len()))?;
    }
    Ok(seed)
}

/// `path`'s mode under the database's rule. A missing file or one that is
/// not a regular file is left for the read, which reports it; a regular
/// file others can access is refused unless `world_access` allows it.
fn check_signing_seed_mode(
    path: &std::path::Path,
    world_access: WorldAccess,
) -> Result<(), SeedFileError> {
    let metadata = std::fs::metadata(path).map_err(SeedFileError::Read)?;
    if !metadata.is_file() {
        return Ok(());
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & WORLD_ACCESS != 0 {
        if world_access == WorldAccess::Refuse {
            return Err(SeedFileError::InsecurePermissions {
                path: path.to_owned(),
                mode,
            });
        }
        tracing::warn!(
            name: "provider_auth_key_file_world_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            fix = format!("chmod o-rwx {}", path.display()),
            "every user of this host can read the provider's request-signing key; read because \
             allow_world_access_to_state is set"
        );
    } else if mode & GROUP_ACCESS != 0 {
        tracing::warn!(
            name: "provider_auth_key_file_group_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            fix = format!("chmod g-rwx {}", path.display()),
            "the key file's group can read the provider's request-signing key; read anyway; if \
             anything else runs under that group, remove its access"
        );
    }
    Ok(())
}

/// Why `[provider_auth] key_file` could not be used.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SeedFileError {
    /// The file could not be read.
    #[error("reading the key file")]
    Read(#[source] std::io::Error),
    /// The file is accessible to others, and the configuration did not
    /// allow it (`allow_world_access_to_state`).
    #[error(
        "key file {path} has mode {mode:#o}, so every user of this host can read the provider's \
         request-signing key; run `chmod o-rwx {path}`, or set \
         allow_world_access_to_state = true if that is meant",
        path = path.display()
    )]
    InsecurePermissions {
        /// The key file.
        path: std::path::PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The contents are neither 32 raw octets nor 64 hex characters. The
    /// field is the length found, never the contents.
    #[error("expected 32 raw octets or 64 hex characters, found {0} octets")]
    Shape(usize),
}

/// Signs outbound requests with this server's key (see the module
/// documentation).
#[derive(Debug)]
pub struct RequestSigner {
    key: SigningKey,
    selector: String,
}

impl RequestSigner {
    /// A signer with `key`, whose `keyid` is `selector`.
    pub fn new(key: SigningKey, selector: String) -> Self {
        Self { key, selector }
    }

    /// The public key, for peers to configure or for DNS.
    pub fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// The selector.
    pub fn selector(&self) -> &str {
        &self.selector
    }

    /// The signing key's 32-byte seed, for backing up or moving this
    /// provider's identity (bead mimid-75nk.13). See
    /// [`SigningKey::seed`] for what it is and is not.
    pub fn seed(&self) -> zeroize::Zeroizing<[u8; 32]> {
        self.key.seed()
    }

    /// Adds `Content-Digest` for `body` and the signature to `headers`,
    /// which must hold the `From` header, for a request of `method` to
    /// `uri` at `now` (seconds since the UNIX epoch).
    ///
    /// # Errors
    ///
    /// As [`httpsig::sign`]: for example [`httpsig::Error::MissingField`]
    /// if `From` is absent, or [`httpsig::Error::BadValue`] if `uri` is
    /// not absolute.
    pub fn sign(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &mut HeaderMap,
        body: &[u8],
        now: i64,
    ) -> Result<(), httpsig::Error> {
        // -01 §13.2: a nonce on every request, so a replayed keyMaterial
        // (or anything else that hands out what runs out) is refused by a
        // verifier that tracks them. 16 random bytes, base64url.
        let nonce = mimi_mls::label::random_array::<16>()
            .map_err(|source| httpsig::Error::Random(httpsig::RandomError::new(source)))?;
        self.sign_with_nonce(
            method,
            uri,
            headers,
            body,
            now,
            Some(&URL_SAFE_NO_PAD.encode(nonce)),
        )
    }

    /// [`RequestSigner::sign`] with the given `nonce`, or none: for
    /// reproducing published examples.
    ///
    /// # Errors
    ///
    /// As [`RequestSigner::sign`], except [`httpsig::Error::Random`].
    pub fn sign_with_nonce(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &mut HeaderMap,
        body: &[u8],
        now: i64,
        nonce: Option<&str>,
    ) -> Result<(), httpsig::Error> {
        headers.insert(httpsig::CONTENT_DIGEST, httpsig::content_digest(body));
        // A header mimid sends, mimid signs. The fanout sequence is the
        // only one of these so far: it rides beside the message on
        // `/notify` (decision mimid-1wgh.104), and covering it means a
        // proxy that strips or rewrites it fails the signature instead
        // of silently renumbering a room. It cannot go in
        // SIGNED_COMPONENTS unconditionally, because every other
        // endpoint's request lacks it and `httpsig::sign` refuses to
        // cover a field that is not there.
        let mut components = SIGNED_COMPONENTS.map(str::to_owned).to_vec();
        if headers.contains_key(crate::peer::FANOUT_SEQUENCE_HEADER) {
            components.push(crate::peer::FANOUT_SEQUENCE_HEADER.to_owned());
        }
        let params = SignatureParams {
            components,
            created: Some(now),
            nonce: nonce.map(str::to_owned),
            keyid: Some(self.selector.clone()),
            tag: Some(SIGNATURE_TAG.to_owned()),
            ..SignatureParams::default()
        };
        httpsig::sign_headers(method, uri, headers, SIGNATURE_LABEL, &params, &self.key)
    }

    /// The DNS TXT record value (draft-atwood-mimi-provider-auth-00 §5.1)
    /// for
    /// `<selector>._mimi.<domain>`.
    pub fn dns_record(&self) -> String {
        format!(
            "v=MIMI1; k=ed25519; p={}",
            STANDARD.encode(self.public_key().to_bytes())
        )
    }
}

pub mod dane;
pub mod dns;
pub mod nonce;
mod path;
pub mod pkix;
pub use dane::{DaneCertificates, TlsaRecord, TlsaResolver};
pub use pkix::{PkixCertificates, PkixConfigError};

pub use dns::{
    DnsKeys, DnssecStatus, HickoryTxtResolver, KeyRecord, TxtAnswer, TxtLookupError, TxtResolver,
    VALIDATION_CHECK_NAME, check_validation, parse_key_record, valid_selector,
};

#[cfg(test)]
mod tests;
