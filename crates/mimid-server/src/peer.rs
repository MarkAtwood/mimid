//! Client for peer providers: directory fetch and cache, and outbound
//! `/notify`, `/keyMaterial`, `/update`, `/submitMessage`, `/groupInfo`,
//! `/requestConsent`, `/updateConsent`, `/identifierQuery` and `/reportAbuse`
//! requests and `GET /proxyDownload` (bead mimid-1wgh.14) over reqwest
//! (plans of mimid-1wgh.6 and mimid-1wgh.7; mimid-1wgh.7.32,
//! mimid-1wgh.7.33, mimid-1wgh.7.34).
//!
//! A peer's base URL comes from the configured peer map, which replaces DNS
//! discovery (decision mimid-1wgh.17). Its directory (protocol-07 §5.1) is
//! fetched from `<base>/.well-known/mimi-protocol-directory` on first use
//! and cached; [`PeerClient::reachable`] fetches it again, uncached, as
//! the fanout's check of a paused peer. Every request carries `From: mimi@<own domain>` and
//! `Host: <peer domain>` (protocol-07 §4.1).
//!
//! # Limitations
//!
//! - Requests are signed with RFC 9421 when the client has a signer
//!   ([`PeerClient::with_signer`]; bead mimid-75nk.1), and a client
//!   certificate is presented only to peers configured for one
//!   ([`crate::tls::PeerTlsConfig::identity_for`]; beads mimid-75nk.5 and
//!   mimid-75nk.14). Provider authentication as a whole, and the status
//!   of protocol-07 §4.1's mutually authenticated TLS, are in
//!   [`crate::provider_auth`] and [`crate`]'s `# Limitations`. `http` base
//!   URLs are accepted (decision mimid-1wgh.34).
//! - The endpoint URLs in a peer's directory are used as given (decision
//!   mimid-1wgh.6.48). A misconfigured or hostile peer can therefore direct
//!   every POST to arbitrary hosts, including ones on this provider's
//!   internal network. Peers are configured by the operator, so only list
//!   peers you trust with this.
//! - Redirects are not followed; a redirect counts as a failed request.
//! - A rejection's body ([`RejectedResponse`]) is decoded only for the five
//!   endpoints whose protocol-07 response carries a result code.
//!
//! # Logging
//!
//! Each public request method runs in a `peer_call` span at DEBUG with the
//! fields `peer` and `endpoint`, and `room_id` or `target_user` where the
//! endpoint's path takes one.
//! Each request that gets a response emits one DEBUG event, `peer call
//! completed`, with `status`, `elapsed_ms`, `request_len` and, when known,
//! `response_len`; for a rejection it adds `response_preview`, the start of
//! the body with bytes outside printable ASCII escaped. The client never
//! logs above DEBUG: it returns every failure, and the caller logs it.

use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::AppDataDictionary;
use mimi_protocol::{
    Directory, GroupInfoCode, GroupInfoResponse, IdentifierQueryCode, IdentifierResponse,
    KeyMaterialRequest, KeyMaterialResponse, KeyMaterialUserCode, SubmitMessageResponse,
    SubmitResponseCode, UpdateRequest, UpdateResponseCode, UpdateRoomResponse, UriTemplate,
    WireProfile,
};
use reqwest::header::{
    CONTENT_TYPE, DATE, FROM, HOST, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER,
};
use reqwest::{StatusCode, redirect};

use mimid_telemetry::refusals::Refusal;

use crate::config::{BaseUrl, Domain};
use crate::directory::DIRECTORY_PATH;
use crate::fanout_sequence::Sequences;
use crate::http::{MAX_BODY_LEN, PROTOCOL_CONTENT_TYPE};
use crate::hub::Clock;
use crate::hub::assets::{ASSET_TIMEOUT, MAX_ASSET_LEN};
use crate::peer_clock::PeerClocks;
use crate::retry_hint::RetryHolds;

/// The directory member naming a hub's catchUp endpoint.
///
/// INVENTED, NOT FROM SPEC: protocol-07 §5.1 names ten members and this
/// is not one, so it travels in the directory's unknown members, which
/// round-trip unchanged. Publishing it is the whole of catch-up's
/// capability negotiation (docs/design/mimi-catchup.md §5).
pub const CATCH_UP_ENDPOINT: &str = "catchUp";

/// The request header carrying a fanout's per-room sequence on
/// `POST /notify/{roomId}` (docs/design/mimi-catchup.md §4; decision
/// mimid-1wgh.104 put the sequence beside the message rather than inside
/// `FanoutMessage`).
///
/// INVENTED, NOT FROM SPEC: protocol-07 has no follower catch-up and so
/// names no such header. Proposing one is bead mimid-1wgh.37.104, and
/// this name is mimid's until that lands. A peer that does not know it
/// ignores it, and nothing here depends on a peer echoing it.
///
/// [`crate::provider_auth::RequestSigner`] covers it when the request
/// carries it, so a proxy that strips or rewrites the sequence fails the
/// signature rather than silently renumbering a room.
///
/// Its value is an RFC 9651 Integer: [`PeerClient::notify`] writes it bare
/// for one fanout, and with a `last` parameter for a batch (decision
/// mimid-1wgh.363), and [`crate::fanout_sequence`] reads it with any
/// other parameter skipped (decision mimid-1wgh.37.104.16).
pub const FANOUT_SEQUENCE_HEADER: &str = "mimi-fanout-sequence";

/// The longest directory document accepted, in bytes. INVENTED, NOT FROM
/// SPEC: protocol-07 §5.1 sets no limit, and a ten-entry document of
/// [`mimi_protocol::MAX_URL_LEN`]-byte templates fits.
pub const MAX_DIRECTORY_LEN: usize = 128 * 1024;

/// How long a whole request to a peer may take. INVENTED, NOT FROM SPEC.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long connecting to a peer may take. INVENTED, NOT FROM SPEC.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long [`PeerClient::reachable`]'s whole request may take, connect
/// included. INVENTED, NOT FROM SPEC (decision mimid-1wgh.372): long
/// enough for a TLS handshake across the Internet, short against the
/// fanout reachability check's interval, so a peer whose address drops
/// packets ties up its fanout worker for no more than this.
pub const REACHABILITY_TIMEOUT: Duration = Duration::from_secs(5);

/// The most bytes of a rejected response's body kept in
/// [`RejectedResponse::preview`]. INVENTED, NOT FROM SPEC (bead
/// mimid-bfzm).
pub const MAX_PREVIEW_LEN: usize = 4 * 1024;

/// The most bytes of a decoded `errorDescription` that
/// [`RejectionFields`] passes to a log event. INVENTED, NOT FROM SPEC
/// (bead mimid-bfzm).
const MAX_LOGGED_DESCRIPTION_LEN: usize = 256;

/// A protocol-07 §5.1 directory endpoint that [`PeerClient`] posts to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    /// §5.2 `POST /keyMaterial/{targetUser}`.
    KeyMaterial,
    /// §5.3 `POST /update/{roomId}`.
    Update,
    /// §5.4 `POST /submitMessage/{roomId}`.
    SubmitMessage,
    /// §5.5 `POST /notify/{roomId}`.
    Notify,
    /// §5.6 `POST /groupInfo/{roomId}`.
    GroupInfo,
    /// §5.7 `POST /requestConsent/{targetDomain}` (decision
    /// mimid-1wgh.5.16).
    RequestConsent,
    /// §5.7 `POST /updateConsent/{requesterDomain}` (decision
    /// mimid-1wgh.5.16).
    UpdateConsent,
    /// §5.8 `POST /identifierQuery/{domain}`.
    IdentifierQuery,
    /// §5.9 `POST /reportAbuse/{roomId}`.
    ReportAbuse,
    /// §5.10.2 `GET /proxyDownload/{downloadUrl}` (bead mimid-1wgh.14).
    ProxyDownload,
    /// `POST /catchUp/{roomId}`: the fanout a follower missed.
    ///
    /// INVENTED, NOT FROM SPEC (docs/design/mimi-catchup.md §5, bead
    /// mimid-1wgh.37.104). protocol-07 §5.1 defines ten endpoints and
    /// this is not one of them, so its template comes from the
    /// directory's unknown members rather than a typed field. A hub
    /// that publishes none does not support catch-up, which is the
    /// whole of the negotiation.
    CatchUp,
}

impl Endpoint {
    /// The endpoint's name in the directory.
    fn name(self) -> &'static str {
        match self {
            Self::KeyMaterial => "keyMaterial",
            Self::Update => "update",
            Self::SubmitMessage => "submitMessage",
            Self::Notify => "notify",
            Self::GroupInfo => "groupInfo",
            Self::RequestConsent => "requestConsent",
            Self::UpdateConsent => "updateConsent",
            Self::IdentifierQuery => "identifierQuery",
            Self::ReportAbuse => "reportAbuse",
            Self::ProxyDownload => "proxyDownload",
            Self::CatchUp => CATCH_UP_ENDPOINT,
        }
    }

    /// The endpoint's HTTP method: `GET` for proxyDownload, `POST` for
    /// every other (protocol-07 §5).
    fn method(self) -> reqwest::Method {
        match self {
            Self::ProxyDownload => reqwest::Method::GET,
            _ => reqwest::Method::POST,
        }
    }

    /// The longest response body read: [`MAX_ASSET_LEN`] for an asset,
    /// [`MAX_BODY_LEN`] with one catch-up entry's framing for catchUp,
    /// whose hub may serve one fanout as large as `/notify` takes alone
    /// (bead mimid-hehk.49), and [`MAX_BODY_LEN`] for every other
    /// (decision mimid-1wgh.6.67).
    fn response_limit(self) -> usize {
        match self {
            Self::ProxyDownload => MAX_ASSET_LEN,
            Self::CatchUp => crate::hub::MAX_CATCH_UP_RESPONSE_LEN,
            _ => MAX_BODY_LEN,
        }
    }

    /// How long the whole request may take: the hub's own asset fetch
    /// ([`ASSET_TIMEOUT`]) and [`REQUEST_TIMEOUT`] for proxyDownload,
    /// [`REQUEST_TIMEOUT`] for every other.
    fn timeout(self) -> Duration {
        match self {
            Self::ProxyDownload => ASSET_TIMEOUT + REQUEST_TIMEOUT,
            _ => REQUEST_TIMEOUT,
        }
    }

    /// The template variable the endpoint's URL is expanded with.
    fn variable(self) -> &'static str {
        match self {
            Self::KeyMaterial => "targetUser",
            Self::Update
            | Self::SubmitMessage
            | Self::Notify
            | Self::GroupInfo
            | Self::ReportAbuse => "roomId",
            Self::RequestConsent => "targetDomain",
            Self::UpdateConsent => "requesterDomain",
            Self::IdentifierQuery => "domain",
            Self::ProxyDownload => "downloadUrl",
            Self::CatchUp => "roomId",
        }
    }

    /// `body` decoded as the endpoint's protocol-07 response, or `None` if
    /// the endpoint's response carries no result code or `body` does not
    /// decode as one.
    fn decode_response(self, body: &[u8]) -> Option<ErrorResponse> {
        match self {
            // protocol-07 only: a refusal from a peer on another profile
            // stays bytes, since the encodings cannot be told apart
            // (protocol-07 with a trailing 0x00 reads as an empty #190
            // dictionary).
            Self::Update => UpdateRoomResponse::tls_deserialize_exact(body)
                .ok()
                .map(ErrorResponse::Update),
            Self::SubmitMessage => SubmitMessageResponse::tls_deserialize_exact(body)
                .ok()
                .map(ErrorResponse::SubmitMessage),
            Self::KeyMaterial => KeyMaterialResponse::tls_deserialize_exact(body)
                .ok()
                .map(|response| ErrorResponse::KeyMaterial(Box::new(response))),
            Self::GroupInfo => GroupInfoResponse::tls_deserialize_exact(body)
                .ok()
                .map(|response| ErrorResponse::GroupInfo(Box::new(response))),
            Self::IdentifierQuery => IdentifierResponse::tls_deserialize_exact(body)
                .ok()
                .map(|response| ErrorResponse::IdentifierQuery(Box::new(response))),
            // catchUp's refusals are RFC 9457 problem details and its
            // success is a CatchUpResponse, so there is no
            // protocol-07 result code to read here.
            Self::Notify
            | Self::RequestConsent
            | Self::UpdateConsent
            | Self::ReportAbuse
            | Self::ProxyDownload
            | Self::CatchUp => None,
        }
    }

    /// The endpoint's URL template in `directory`, or `None` if the peer
    /// does not offer it (decision mimid-1wgh.5.75).
    ///
    /// Owned rather than borrowed because [`Endpoint::CatchUp`]'s
    /// template is not a field: it is parsed out of the directory's
    /// unknown members, which protocol-07 §5.1 keeps for exactly this.
    fn template(self, directory: &Directory) -> Option<UriTemplate> {
        match self {
            Self::KeyMaterial => directory.key_material.clone(),
            Self::Update => directory.update.clone(),
            Self::SubmitMessage => directory.submit_message.clone(),
            Self::Notify => directory.notify.clone(),
            Self::GroupInfo => directory.group_info.clone(),
            Self::RequestConsent => directory.request_consent.clone(),
            Self::UpdateConsent => directory.update_consent.clone(),
            Self::IdentifierQuery => directory.identifier_query.clone(),
            Self::ReportAbuse => directory.report_abuse.clone(),
            Self::ProxyDownload => directory.proxy_download.clone(),
            // A malformed template is the same as none: this hub does
            // not offer catch-up we can use, and a request we cannot
            // build is not worth an error of its own.
            Self::CatchUp => directory
                .unknown
                .get(CATCH_UP_ENDPOINT)
                .and_then(serde_json::Value::as_str)
                .and_then(|text| UriTemplate::new(text).ok()),
        }
    }
}

/// The guidance of a `Retry-After` header (RFC 9110 §10.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryAfter {
    /// `delay-seconds`. A value too large for a `u64` reads as `u64::MAX`
    /// seconds.
    Delay(Duration),
    /// `HTTP-date`.
    At(SystemTime),
}

/// Sends requests to the configured peer providers.
#[derive(Debug)]
pub struct PeerClient {
    /// The client used for every peer that gets no client certificate,
    /// which is every peer unless `[peer_tls.peers."<domain>"]` asks for
    /// one (bead mimid-75nk.14).
    http: reqwest::Client,
    /// A client per peer that does get one. Offering a certificate a peer
    /// does not trust is fatal to the whole connection, so this is never
    /// the default: see [`crate::tls::PeerTlsConfig::identity`].
    identified: BTreeMap<Domain, reqwest::Client>,
    from: HeaderValue,
    peers: BTreeMap<Domain, BaseUrl>,
    /// ponytail: a directory is cached for the life of the process; the
    /// ceiling is that a peer's moved endpoints are seen only after a
    /// restart. Upgrade path: refetch after a failed request or a TTL.
    directories: Mutex<BTreeMap<Domain, Directory>>,
    /// Checks each response's `Date` against this server's clock
    /// ([`crate::peer_clock`]); none in tools that do not care.
    clocks: Option<Arc<PeerClocks>>,
    /// Signs each protocol request (bead mimid-75nk.1); none sends them
    /// unsigned.
    signer: Option<Arc<crate::provider_auth::RequestSigner>>,
    /// Peers that speak an encoding other than protocol-07 for the
    /// messages #190 extends or for `GroupInfoOption` (beads
    /// mimid-1wgh.55.5, mimid-1wgh.55.8).
    profiles: BTreeMap<Domain, WireProfile>,
    /// keyMaterial answers held until a #190 peer's retry hint runs out
    /// (decision mimid-1wgh.356).
    retry_holds: RetryHolds,
    /// Where what a peer's answers show of it is recorded
    /// ([`crate::peer_posture`]; decision mimid-1wgh.371); none in tools
    /// that do not care.
    posture: Option<Arc<crate::peer_posture::PeerPosture>>,
}

/// The certificates of every `[peer_tls] roots` file, for the peer
/// client and the hub's asset client
/// ([`crate::hub::assets::client_builder`]).
///
/// # Errors
///
/// [`PeerError::TlsFile`] if a file cannot be read, [`PeerError::Http`]
/// if one is not a PEM bundle.
pub fn read_roots(tls: &crate::tls::PeerTlsConfig) -> Result<Vec<reqwest::Certificate>, PeerError> {
    let mut roots = Vec::new();
    for path in &tls.roots {
        roots.extend(reqwest::Certificate::from_pem_bundle(&read(path)?).map_err(PeerError::Http)?);
    }
    Ok(roots)
}

/// The contents of a `[peer_tls]` file.
fn read(path: &Path) -> Result<Vec<u8>, PeerError> {
    std::fs::read(path).map_err(|source| PeerError::TlsFile {
        path: path.to_owned(),
        source,
    })
}

/// Logs the component IDs of extensions a peer sent (bead
/// mimid-1wgh.55.5; decision mimid-1wgh.353), and why a dictionary was
/// dropped; mimid acts on none of them yet.
fn log_extensions(endpoint: &'static str, extensions: &mimi_protocol::ReceivedExtensions) {
    if !extensions.is_empty() {
        let components: Vec<u16> = extensions
            .dictionary()
            .entries()
            .map(|(id, _)| id)
            .collect();
        let dropped = extensions.dropped();
        tracing::debug!(
            endpoint,
            ?components,
            ?dropped,
            "peer sent extensions; ignored"
        );
    }
}

/// Logs the reason a peer's hub gave for refusing an update, as received
/// (decision mimid-1wgh.354): any URI, mimid's or another
/// implementation's, never interpreted. A malformed entry is logged as
/// such and ignored, and the response stands.
fn log_refusal_reason(
    peer: &Domain,
    room_id: &str,
    response: &UpdateRoomResponse,
    extensions: &mimi_protocol::ReceivedExtensions,
) {
    match mimi_protocol::RefusalReason::from_dictionary(extensions.dictionary()) {
        None => {}
        Some(Ok(reason)) => tracing::debug!(
            peer = %peer,
            room_id,
            response_code = ?response.result.response_code(),
            reason = reason.as_str(),
            "peer hub gave a refusal reason"
        ),
        Some(Err(error)) => tracing::debug!(
            peer = %peer,
            room_id,
            error = &error as &dyn std::error::Error,
            "peer hub sent a malformed refusal reason; ignored"
        ),
    }
}

impl PeerClient {
    /// A client that identifies itself as `own_domain` and reaches the
    /// peers in `peers`, the configuration's peer map.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::Http`] if the HTTP client cannot be built, and
    /// [`PeerError::Header`] if `own_domain` is not a valid header value.
    pub fn new(own_domain: &Domain, peers: BTreeMap<Domain, BaseUrl>) -> Result<Self, PeerError> {
        Self::with_tls(own_domain, peers, &crate::tls::PeerTlsConfig::default())
    }

    /// [`PeerClient::new`], trusting `tls.roots` for peers' server
    /// certificates besides the system's, and presenting a client
    /// certificate **only** to the peers that ask for one in
    /// `[peer_tls.peers."<domain>"]` (beads mimid-75nk.5 and
    /// mimid-75nk.14).
    ///
    /// Naming `[peer_tls.identity]` alone presents it to nobody. That is
    /// deliberate and was found the hard way against a live peer: a peer
    /// that asks for a client certificate without requiring one rejects
    /// an untrusted one at the TLS layer, so the handshake dies before
    /// HTTP and the RFC 9421 signature that would have authenticated the
    /// request is never seen. Offering an untrusted certificate is
    /// strictly worse than offering none, and only the operator knows
    /// which peers trust the issuer.
    ///
    /// One `reqwest::Client` is built per distinct certificate, not per
    /// peer, so peers sharing `[peer_tls.identity]` share a connection
    /// pool.
    ///
    /// # Errors
    ///
    /// As [`PeerClient::new`], and [`PeerError::TlsFile`] if a file cannot
    /// be read; [`PeerError::Http`] if one does not hold what it should.
    pub fn with_tls(
        own_domain: &Domain,
        peers: BTreeMap<Domain, BaseUrl>,
        tls: &crate::tls::PeerTlsConfig,
    ) -> Result<Self, PeerError> {
        // The roots are the same for every client; only the identity
        // differs, so they are read once.
        let roots = read_roots(tls)?;
        let build = |identity: Option<&crate::tls::TlsConfig>| -> Result<_, PeerError> {
            let mut builder = reqwest::Client::builder()
                .redirect(redirect::Policy::none())
                .timeout(REQUEST_TIMEOUT)
                .connect_timeout(CONNECT_TIMEOUT);
            if !roots.is_empty() {
                builder = builder.tls_certs_merge(roots.clone());
            }
            if let Some(identity) = identity {
                let pem = [read(&identity.cert)?, read(&identity.key)?].join(&b"\n"[..]);
                builder =
                    builder.identity(reqwest::Identity::from_pem(&pem).map_err(PeerError::Http)?);
            }
            builder.build().map_err(PeerError::Http)
        };
        let http = build(None)?;
        // One client per distinct certificate, keyed by its two paths.
        let mut by_identity: BTreeMap<(PathBuf, PathBuf), reqwest::Client> = BTreeMap::new();
        let mut identified = BTreeMap::new();
        for domain in tls.presenting_to() {
            let Some(identity) = tls.identity_for(domain) else {
                continue;
            };
            let key = (identity.cert.clone(), identity.key.clone());
            let client = match by_identity.get(&key) {
                Some(client) => client.clone(),
                None => {
                    let client = build(Some(identity))?;
                    by_identity.insert(key, client.clone());
                    client
                }
            };
            identified.insert(domain.clone(), client);
        }
        if tls.identity.is_some() && identified.is_empty() {
            tracing::warn!(
                name: "peer_tls_identity_unused",
                "[peer_tls.identity] names a client certificate that is presented to no peer;                  add `client_certificate = true` under [peer_tls.peers.\"<domain>\"] for each                  peer that has confirmed it trusts the issuer (bead mimid-75nk.14)"
            );
        }
        Ok(Self {
            http,
            identified,
            from: header_value(&format!("mimi@{own_domain}"))?,
            peers,
            directories: Mutex::new(BTreeMap::new()),
            clocks: None,
            signer: None,
            profiles: BTreeMap::new(),
            retry_holds: RetryHolds::default(),
            posture: None,
        })
    }

    /// The HTTP client for `domain`: the one carrying a client
    /// certificate if the operator asked for one for this peer, else the
    /// one carrying none (bead mimid-75nk.14).
    fn client(&self, domain: &Domain) -> &reqwest::Client {
        self.identified.get(domain).unwrap_or(&self.http)
    }

    /// Whether a client certificate is presented to `domain`.
    #[must_use]
    pub fn presents_certificate_to(&self, domain: &Domain) -> bool {
        self.identified.contains_key(domain)
    }

    /// Checks the clock of each peer that answers a call against `clocks`
    /// ([`crate::peer_clock`]).
    #[must_use]
    pub fn with_clocks(mut self, clocks: Arc<PeerClocks>) -> Self {
        self.clocks = Some(clocks);
        self
    }

    /// Records in `posture` what a peer's refusals show of it
    /// (docs/design/peer-posture.md §6): a keyMaterial `429` with no
    /// `Retry-After` (`rate_limited_without_retry_after`), and a problem
    /// body whose `status` is not the response's
    /// (`problem_status_mismatch`).
    #[must_use]
    pub fn with_posture(mut self, posture: Arc<crate::peer_posture::PeerPosture>) -> Self {
        self.posture = Some(posture);
        self
    }

    /// Signs every protocol request with `signer` (RFC 9421; bead
    /// mimid-75nk.1). The directory fetch is not signed.
    #[must_use]
    pub fn with_signer(mut self, signer: Arc<crate::provider_auth::RequestSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Speaks `profiles`' encodings to those peers for the messages #190
    /// extends and for `GroupInfoOption` (beads mimid-1wgh.55.5,
    /// mimid-1wgh.55.8); protocol-07 to every other.
    #[must_use]
    pub fn with_wire_profiles(mut self, profiles: BTreeMap<Domain, WireProfile>) -> Self {
        self.profiles = profiles;
        self
    }

    /// Times the keyMaterial retry hints of #190 peers by `clock`
    /// (decision mimid-1wgh.356); the system clock otherwise.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.retry_holds = RetryHolds::new(clock);
        self
    }

    /// The encoding `domain` speaks.
    fn profile(&self, domain: &Domain) -> WireProfile {
        self.profiles.get(domain).copied().unwrap_or_default()
    }

    /// Whether `domain` is in the peer map.
    pub fn knows(&self, domain: &Domain) -> bool {
        self.peers.contains_key(domain)
    }

    /// protocol-07 §5.5 `POST /notify/{roomId}`: sends `body`, the
    /// concatenated FanoutMessages, for the room `room_id` to `domain`,
    /// at the room's fanout `sequences` ([`FANOUT_SEQUENCE_HEADER`]: one
    /// sequence as a bare Integer, several as `first;last=N`, decision
    /// mimid-1wgh.363; [`Sequences::NONE`] sends no header). Only a
    /// `201` response counts as accepted, for every FanoutMessage of the
    /// body; its body is not read.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::UnknownPeer`] if `domain` is not a configured
    /// peer, any error from fetching its directory,
    /// [`PeerError::NotOffered`] if its directory has no `notify` endpoint,
    /// [`PeerError::Url`] if the `notify` template cannot be expanded with `room_id`,
    /// [`PeerError::Http`] if the request fails, and [`PeerError::Rejected`]
    /// for any status other than `201`.
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(
            peer = %domain,
            endpoint = "notify",
            room_id = room_id,
        )
    )]
    pub async fn notify(
        &self,
        domain: &Domain,
        room_id: &str,
        body: Vec<u8>,
        sequences: Sequences,
    ) -> Result<(), PeerError> {
        // The sequence goes BESIDE the message, not inside FanoutMessage
        // (decision mimid-1wgh.104): a structure other implementations
        // already parse stays unchanged, a proxy cannot strip the
        // sequence without its absence being visible, and the number
        // models the delivery rather than the content.
        let extra = sequences
            .field_value()
            .and_then(|value| HeaderValue::from_str(&value).ok())
            .map(|value| (FANOUT_SEQUENCE_HEADER, value));
        // protocol-07 §5.5; decision mimid-1wgh.5.15
        self.call_with(
            domain,
            Endpoint::Notify,
            room_id,
            body,
            &[StatusCode::CREATED],
            false,
            extra,
        )
        .await
        .map(drop)
    }

    /// `POST /catchUp/{roomId}`: asks `domain` for the fanout of
    /// `room_id` this provider missed, and returns the answer's body.
    ///
    /// INVENTED, NOT FROM SPEC (docs/design/mimi-catchup.md §5; bead
    /// mimid-1wgh.37.104).
    ///
    /// `Ok(None)` when the hub publishes no `catchUp` template, which is
    /// the whole of the capability negotiation: a provider that does not
    /// publish it does not support catch-up, the requester learns that
    /// without a failed request, and nothing needs a version number. A
    /// caller treats it as "this hub cannot help" and does not retry,
    /// because nothing will change until the hub's directory does.
    ///
    /// # Errors
    ///
    /// [`PeerError::UnknownPeer`] if `domain` is not a configured peer,
    /// any error from fetching its directory, [`PeerError::Url`] if the
    /// template cannot be expanded, [`PeerError::Http`] if the request
    /// fails, and [`PeerError::Rejected`] for any status but `200`.
    ///
    /// A catch-up refusal is not an HTTP error but an answer: the hub sends
    /// a `200` carrying a `CatchUpResponse` whose result is the response
    /// code. In particular, §5.1's out-of-window refusal is
    /// [`CatchUpResult::OutOfWindow`](mimi_protocol::CatchUpResult::OutOfWindow)
    /// with `oldest_held`, so it comes back as `Ok(Some(body))` for the
    /// caller to decode, not as [`PeerError::Rejected`] (decision
    /// mimid-1wgh.37.104.14).
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(
            peer = %domain,
            endpoint = CATCH_UP_ENDPOINT,
            room_id = room_id,
        )
    )]
    pub async fn catch_up(
        &self,
        domain: &Domain,
        room_id: &str,
        body: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, PeerError> {
        // Asked before the call so that a hub without the template
        // costs one cached directory read and no request at all.
        if Endpoint::CatchUp
            .template(&self.directory(domain).await?)
            .is_none()
        {
            return Ok(None);
        }
        self.call(
            domain,
            Endpoint::CatchUp,
            room_id,
            body,
            &[StatusCode::OK],
            true,
        )
        .await
        .map(Some)
    }

    /// protocol-07 §5.7 `POST /requestConsent/{targetDomain}`: sends `body`,
    /// a ConsentEntry carrying `request` or `cancel`, to `domain`, the target
    /// user's provider, with `domain` as the template's value. Only a `202`
    /// response counts as accepted (protocol-07 §5.7; decision
    /// mimid-1wgh.7.42); its body is not read.
    ///
    /// # Errors
    ///
    /// As for [`PeerClient::notify`], with `requestConsent` in place of
    /// `notify` and `202` in place of `201`.
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(
            peer = %domain,
            endpoint = "requestConsent",
        )
    )]
    pub async fn request_consent(&self, domain: &Domain, body: Vec<u8>) -> Result<(), PeerError> {
        self.call(
            domain,
            Endpoint::RequestConsent,
            domain.as_str(),
            body,
            // protocol-07 §5.7; decision mimid-1wgh.7.42
            &[StatusCode::ACCEPTED],
            false,
        )
        .await
        .map(drop)
    }

    /// protocol-07 §5.7 `POST /updateConsent/{requesterDomain}`: sends
    /// `body`, a ConsentEntry carrying `grant` or `revoke`, to `domain`, the
    /// requester's provider, with `domain` as the template's value. Only a
    /// `202` response counts as accepted (protocol-07 §5.7; decision
    /// mimid-1wgh.7.42); its body is not read.
    ///
    /// # Errors
    ///
    /// As for [`PeerClient::notify`], with `updateConsent` in place of
    /// `notify` and `202` in place of `201`.
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(
            peer = %domain,
            endpoint = "updateConsent",
        )
    )]
    pub async fn update_consent(&self, domain: &Domain, body: Vec<u8>) -> Result<(), PeerError> {
        self.call(
            domain,
            Endpoint::UpdateConsent,
            domain.as_str(),
            body,
            // protocol-07 §5.7; decision mimid-1wgh.7.42
            &[StatusCode::ACCEPTED],
            false,
        )
        .await
        .map(drop)
    }

    /// protocol-07 §5.8 `POST /identifierQuery/{domain}`: sends `body`, an
    /// IdentifierRequest, to `domain`, the target user's provider, with
    /// `domain` as the template's value, and returns the response body (an
    /// IdentifierResponse) as received. Only a `200` response counts, and
    /// its body may be at most [`MAX_BODY_LEN`] bytes (decision
    /// mimid-1wgh.6.67).
    ///
    /// # Errors
    ///
    /// As for [`PeerClient::update`], with `domain` in place of the room ID.
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(
            peer = %domain,
            endpoint = "identifierQuery",
        )
    )]
    pub async fn identifier_query(
        &self,
        domain: &Domain,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, PeerError> {
        let result = self
            .post_read(domain, Endpoint::IdentifierQuery, domain.as_str(), body)
            .await;
        // §5.8 puts notFound in the body of the answer, not in the HTTP
        // status. A 404 whose whole body is an IdentifierResponse with
        // notFound means the same thing, so it is read as that answer and
        // logged (decision mimid-1wgh.52 point 3; Haven's hub answers so).
        if let Err(PeerError::Rejected {
            status: 404,
            response,
            ..
        }) = &result
            && let Some(ErrorResponse::IdentifierQuery(answer)) = &response.decoded
            && answer.response_code == IdentifierQueryCode::NotFound
            && response.len == Some(response.preview.len())
        {
            // One line per window: a peer can answer any number of queries
            // this way (bead mimid-hehk.199).
            if let Some(suppressed) = Refusal::IdentifierQueryNotFoundAs404.count() {
                tracing::warn!(
                    name: "identifier_query_not_found_as_404",
                    peer = %domain,
                    suppressed,
                    "peer answered notFound with HTTP 404; read as a notFound answer"
                );
            }
            return Ok(response.preview.clone());
        }
        result
    }

    /// protocol-07 §5.9 `POST /reportAbuse/{roomId}`: sends `body`, an
    /// AbuseReport about the room `room_id`, to `domain`, the room's hub,
    /// and returns the response body as received (empty from a mimid hub,
    /// decision mimid-1wgh.6.65). §5.9 names no success code, so `200` and
    /// `201` both count (bead mimid-1wgh.46.6.2); the body may be at most
    /// [`MAX_BODY_LEN`] bytes. The relay calls it for a user's
    /// `Room/reportAbuse` (decision mimid-1wgh.58).
    ///
    /// # Errors
    ///
    /// As for [`PeerClient::update`].
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(
            peer = %domain,
            endpoint = "reportAbuse",
            room_id = room_id,
        )
    )]
    pub async fn report_abuse(
        &self,
        domain: &Domain,
        room_id: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, PeerError> {
        // protocol-07 §5.9 names no success code: mimid's hub answers 200
        // (decision mimid-1wgh.6.65), Haven's 201, so both count (bead
        // mimid-1wgh.46.6.2).
        self.call(
            domain,
            Endpoint::ReportAbuse,
            room_id,
            body,
            &[StatusCode::OK, StatusCode::CREATED],
            true,
        )
        .await
    }

    /// protocol-07 §5.2 `POST /keyMaterial/{targetUser}`: sends `body`, a
    /// KeyMaterialRequest for `target_user`, to `domain` and returns the
    /// response body as received. Only a `200` response counts, and its
    /// body may be at most [`MAX_BODY_LEN`] bytes (decision mimid-1wgh.6.67).
    ///
    /// `required_components`, if not empty, goes in the request's
    /// required components entry for a peer on the #190 profile (INVENTED,
    /// NOT FROM SPEC; decision mimid-1wgh.355); a protocol-07 peer gets
    /// `body` unchanged.
    ///
    /// When a #190 peer's answer lists only `keyMaterialExhausted`
    /// clients, each with a retry hint, the same request (same peer,
    /// `targetUser`, `requestingUser` and `roomId`) gets that answer again
    /// without the peer being asked until the earliest hint runs out
    /// (INVENTED, NOT FROM SPEC; decision mimid-1wgh.356;
    /// [`crate::retry_hint`]).
    ///
    /// # Errors
    ///
    /// As for [`PeerClient::update`], with `target_user` in place of the
    /// room ID.
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(
            peer = %domain,
            endpoint = "keyMaterial",
            target_user = target_user,
        )
    )]
    pub async fn key_material(
        &self,
        domain: &Domain,
        target_user: &str,
        body: Vec<u8>,
        required_components: &[u16],
    ) -> Result<Vec<u8>, PeerError> {
        let profile = self.profile(domain);
        // HavenDiv12 has no #190 extension dictionaries, so its
        // keyMaterial encoding is protocol-07's (decision
        // mimid-1wgh.389).
        if !profile.has_extension_fields() {
            return self
                .post_read(domain, Endpoint::KeyMaterial, target_user, body)
                .await;
        }
        // The callers speak protocol-07: translate both ways, keeping the
        // client's signed request as it is. The answer is only re-encoded,
        // not checked, so the caller still sees any departure from §5.2.
        let extensions = if required_components.is_empty() {
            AppDataDictionary::default()
        } else {
            // Decision mimid-1wgh.355.
            mimi_protocol::RequiredComponents::new(required_components.iter().copied())
                .map_err(|error| {
                    PeerError::Wire(mimi_mls::tls_codec::Error::EncodingError(error.to_string()))
                })?
                .to_dictionary()
                .map_err(PeerError::Wire)?
        };
        let request =
            KeyMaterialRequest::tls_deserialize_exact(&body[..]).map_err(PeerError::Wire)?;
        // The peer said when to ask again (decision mimid-1wgh.356).
        if let Some(held) = self.retry_holds.held(domain, &request) {
            tracing::debug!(
                "keyMaterial answered from the peer's last answer until its retry hint runs out"
            );
            return Ok(held);
        }
        let body = request
            .encode(profile, &extensions)
            .map_err(PeerError::Wire)?;
        let answer = self
            .post_read(domain, Endpoint::KeyMaterial, target_user, body)
            .await?;
        let (answer, extensions) =
            KeyMaterialResponse::transcode(profile, WireProfile::Draft07, &answer)
                .map_err(PeerError::Wire)?;
        for client in &extensions {
            if mimi_protocol::RetryHint::from_dictionary(client.dictionary()).is_none() {
                log_extensions("keyMaterial", client);
            }
        }
        if let Some(seconds) = self
            .retry_holds
            .record(domain, &request, &answer, &extensions)
        {
            tracing::debug!(
                retry_after_s = seconds,
                "peer's clients are all exhausted; not asking again until its retry hint runs out"
            );
        }
        Ok(answer)
    }

    /// protocol-07 §5.3 `POST /update/{roomId}`: sends `body`, an
    /// UpdateRequest for the room `room_id`, to `domain`, the room's hub,
    /// and returns the response body as received. Only a `200` response
    /// counts, and its body may be at most [`MAX_BODY_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::UnknownPeer`] if `domain` is not a configured
    /// peer, any error from fetching its directory,
    /// [`PeerError::NotOffered`] if its directory has no such endpoint,
    /// [`PeerError::Url`] if the template cannot be expanded with `room_id`, [`PeerError::Http`]
    /// if the request fails, [`PeerError::Rejected`] for any status other
    /// than `200`, and [`PeerError::ResponseTooLarge`] for an oversized
    /// body.
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(
            peer = %domain,
            endpoint = "update",
            room_id = room_id,
        )
    )]
    pub async fn update(
        &self,
        domain: &Domain,
        room_id: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, PeerError> {
        let profile = self.profile(domain);
        if profile == WireProfile::Draft07 {
            return self
                .post_read(domain, Endpoint::Update, room_id, body)
                .await;
        }
        // The callers speak protocol-07: translate both ways. The
        // extensions are empty going out; any coming back are logged.
        let body = UpdateRequest::tls_deserialize_exact(&body[..])
            .and_then(|request| request.encode(profile, &AppDataDictionary::default()))
            .map_err(PeerError::Wire)?;
        let answer = self
            .post_read(domain, Endpoint::Update, room_id, body)
            .await?;
        let (response, extensions) =
            UpdateRoomResponse::decode(profile, &answer).map_err(PeerError::Wire)?;
        log_extensions("update", &extensions);
        log_refusal_reason(domain, room_id, &response, &extensions);
        response.tls_serialize_detached().map_err(PeerError::Wire)
    }

    /// protocol-07 §5.4 `POST /submitMessage/{roomId}`: as
    /// [`PeerClient::update`], for a SubmitMessageRequest.
    ///
    /// # Errors
    ///
    /// As for [`PeerClient::update`].
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(
            peer = %domain,
            endpoint = "submitMessage",
            room_id = room_id,
        )
    )]
    pub async fn submit_message(
        &self,
        domain: &Domain,
        room_id: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, PeerError> {
        self.post_read(domain, Endpoint::SubmitMessage, room_id, body)
            .await
    }

    /// protocol-07 §5.6 `POST /groupInfo/{roomId}`: as
    /// [`PeerClient::update`], for a GroupInfoRequest.
    ///
    /// # Errors
    ///
    /// As for [`PeerClient::update`].
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(
            peer = %domain,
            endpoint = "groupInfo",
            room_id = room_id,
        )
    )]
    pub async fn group_info(
        &self,
        domain: &Domain,
        room_id: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, PeerError> {
        self.post_read(domain, Endpoint::GroupInfo, room_id, body)
            .await
    }

    /// protocol-07 §5.10.2 `GET /proxyDownload/{downloadUrl}`: asks the
    /// hub `domain` to fetch the asset at `download_url` for this provider
    /// (bead mimid-1wgh.14), and returns its body, at most
    /// [`MAX_ASSET_LEN`] octets. The URL is percent-encoded into one path
    /// segment by the directory template's expansion.
    ///
    /// # Errors
    ///
    /// As for [`PeerClient::update`]; [`PeerError::ResponseTooLarge`] if
    /// the asset exceeds [`MAX_ASSET_LEN`].
    #[tracing::instrument(
        name = "peer_call",
        level = "debug",
        skip_all,
        fields(peer = %domain, endpoint = "proxyDownload")
    )]
    pub async fn proxy_download(
        &self,
        domain: &Domain,
        download_url: &str,
    ) -> Result<Vec<u8>, PeerError> {
        self.proxy_download_up_to(domain, download_url, MAX_ASSET_LEN)
            .await
    }

    /// [`PeerClient::proxy_download`] reading at most `limit` octets.
    ///
    /// A `FetchAsset` answer has to fit one live-stream frame, so its
    /// caller lowers the limit (bead mimid-hehk.305); the HTTP
    /// proxyDownload keeps [`MAX_ASSET_LEN`].
    ///
    /// # Errors
    ///
    /// As [`PeerClient::proxy_download`], with `limit` for
    /// [`MAX_ASSET_LEN`].
    pub(crate) async fn proxy_download_up_to(
        &self,
        domain: &Domain,
        download_url: &str,
        limit: usize,
    ) -> Result<Vec<u8>, PeerError> {
        self.call_with_limit(
            domain,
            Endpoint::ProxyDownload,
            download_url,
            Vec::new(),
            &[StatusCode::OK],
            true,
            None,
            Some(limit),
        )
        .await
    }

    /// Sends `body` to `endpoint` of `domain` with the endpoint's method
    /// (a `GET` has no body), with the endpoint's template expanded with
    /// `value` (decision mimid-1wgh.5.18). If the response's status is one
    /// of `expect`, returns its body when `read_body` is set (at most the
    /// endpoint's response limit: for every endpoint but proxyDownload
    /// [`MAX_BODY_LEN`] bytes, since the request body cap bounds responses
    /// too, decision mimid-1wgh.6.67), or nothing without reading it.
    async fn call(
        &self,
        domain: &Domain,
        endpoint: Endpoint,
        value: &str,
        body: Vec<u8>,
        expect: &[StatusCode],
        read_body: bool,
    ) -> Result<Vec<u8>, PeerError> {
        self.call_with_limit(domain, endpoint, value, body, expect, read_body, None, None)
            .await
    }

    /// [`PeerClient::call`] with one more request header, set before the
    /// request is signed so the signature covers it
    /// ([`crate::provider_auth::RequestSigner`]).
    #[allow(clippy::too_many_arguments)]
    async fn call_with(
        &self,
        domain: &Domain,
        endpoint: Endpoint,
        value: &str,
        body: Vec<u8>,
        expect: &[StatusCode],
        read_body: bool,
        extra: Option<(&'static str, HeaderValue)>,
    ) -> Result<Vec<u8>, PeerError> {
        self.call_with_limit(
            domain, endpoint, value, body, expect, read_body, extra, None,
        )
        .await
    }

    /// [`PeerClient::call_with`] with `response_limit` in place of the
    /// endpoint's own response limit when it is `Some`.
    #[allow(clippy::too_many_arguments)]
    async fn call_with_limit(
        &self,
        domain: &Domain,
        endpoint: Endpoint,
        value: &str,
        body: Vec<u8>,
        expect: &[StatusCode],
        read_body: bool,
        extra: Option<(&'static str, HeaderValue)>,
        response_limit: Option<usize>,
    ) -> Result<Vec<u8>, PeerError> {
        let started = Instant::now();
        // A peer whose directory cannot be fetched is as unreachable as one
        // whose endpoint does not answer.
        let directory = self.directory(domain).await.inspect_err(|_| {
            record_peer_call(domain, endpoint.name(), "error", started);
        })?;
        let url = endpoint
            .template(&directory)
            .ok_or(PeerError::NotOffered {
                endpoint: endpoint.name(),
            })?
            .expand(endpoint.variable(), value)
            .map_err(|source| PeerError::Url {
                endpoint: endpoint.name(),
                source,
            })?;
        let request_len = body.len();
        let mut headers = self.headers(domain, &url)?;
        if let Some((name, value)) = extra {
            headers.insert(HeaderName::from_static(name), value);
        }
        if let Some(signer) = &self.signer {
            let uri = url
                .parse::<axum::http::Uri>()
                .map_err(|_| PeerError::Sign {
                    endpoint: endpoint.name(),
                    source: crate::httpsig::Error::BadValue("@target-uri".to_owned()),
                })?;
            let now = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            signer
                .sign(&endpoint.method(), &uri, &mut headers, &body, now)
                .map_err(|source| PeerError::Sign {
                    endpoint: endpoint.name(),
                    source,
                })?;
        }
        let sent = SystemTime::now();
        let mut request = self
            .client(domain)
            .request(endpoint.method(), url)
            .headers(headers)
            .timeout(endpoint.timeout());
        if endpoint.method() == reqwest::Method::POST {
            request = request
                .header(CONTENT_TYPE, PROTOCOL_CONTENT_TYPE)
                .body(body);
        }
        let response = request.send().await.map_err(|error| {
            record_peer_call(domain, endpoint.name(), "error", started);
            PeerError::Http(error)
        })?;
        if let Some(clocks) = &self.clocks {
            let date = response.headers().get(DATE).and_then(|v| v.to_str().ok());
            clocks.observe(domain, date, sent, SystemTime::now());
        }
        let status = response.status();
        if !expect.contains(&status) {
            let retry_after = retry_after(response.headers());
            let problem = is_problem(response.headers());
            let body = read_rejected(response).await;
            // RFC 9457 §3.1.2: "Generators MUST use the same status code
            // in the actual HTTP response".
            let mismatch = problem
                && body
                    .as_deref()
                    .and_then(problem_status)
                    .is_some_and(|said| said != status.as_u16());
            self.observe_refusal(domain, endpoint, status, retry_after.is_none(), mismatch)
                .await;
            let rejected = RejectedResponse::new(endpoint, body);
            completed(
                (domain, endpoint.name()),
                status,
                started,
                request_len,
                rejected.len,
                Some(&rejected.preview),
            );
            // Whether the refusal said when to try again, `None` included,
            // so an operator can tell (bead mimid-1014).
            tracing::debug!(
                status = status.as_u16(),
                retry_after = ?retry_after,
                "peer refused the request"
            );
            return Err(PeerError::Rejected {
                status: status.as_u16(),
                retry_after,
                response: Box::new(rejected),
            });
        }
        if !read_body {
            let response_len = response
                .content_length()
                .and_then(|len| usize::try_from(len).ok());
            completed(
                (domain, endpoint.name()),
                status,
                started,
                request_len,
                response_len,
                None,
            );
            return Ok(Vec::new());
        }
        let limit = response_limit.unwrap_or_else(|| endpoint.response_limit());
        let read = read_capped(response, limit).await?;
        completed(
            (domain, endpoint.name()),
            status,
            started,
            request_len,
            read.as_ref().map(Vec::len),
            None,
        );
        read.ok_or(PeerError::ResponseTooLarge)
    }

    /// Records what a refusal from `domain` showed of it, with
    /// [`PeerClient::with_posture`].
    async fn observe_refusal(
        &self,
        domain: &Domain,
        endpoint: Endpoint,
        status: StatusCode,
        no_retry_after: bool,
        mismatch: bool,
    ) {
        use mimid_telemetry::peer_deviation::Kind;
        let Some(posture) = &self.posture else {
            return;
        };
        // RFC 6585 §4 (not among the texts kept locally; unchecked):
        // a 429 MAY include a Retry-After header.
        if endpoint == Endpoint::KeyMaterial
            && status == StatusCode::TOO_MANY_REQUESTS
            && no_retry_after
        {
            let kind = Kind::RateLimitedWithoutRetryAfter;
            posture.observe(domain, kind, kind.class(), None).await;
        }
        if mismatch {
            let kind = Kind::ProblemStatusMismatch;
            posture.observe(domain, kind, kind.class(), None).await;
        }
    }

    /// [`PeerClient::call`] expecting `200` and returning the body.
    async fn post_read(
        &self,
        domain: &Domain,
        endpoint: Endpoint,
        value: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, PeerError> {
        self.call(domain, endpoint, value, body, &[StatusCode::OK], true)
            .await
    }

    /// Whether `domain` answers: one `GET` of its directory, bypassing
    /// the cache, that must answer `200` within [`REACHABILITY_TIMEOUT`].
    /// The body is not read, and nothing is signed or cached: this is
    /// the fanout's check of a paused peer between probes (decision
    /// mimid-1wgh.372), which asks only whether the peer's server is
    /// back, at the cost of one unauthenticated request.
    ///
    /// # Errors
    ///
    /// [`PeerError::UnknownPeer`] if `domain` is not a configured peer,
    /// [`PeerError::Http`] if no response came in time, and
    /// [`PeerError::DirectoryStatus`] for a status other than `200`.
    #[tracing::instrument(
        level = "debug",
        name = "peer_call",
        skip_all,
        fields(peer = %domain, endpoint = "directory")
    )]
    pub async fn reachable(&self, domain: &Domain) -> Result<(), PeerError> {
        let base = self
            .peers
            .get(domain)
            .ok_or_else(|| PeerError::UnknownPeer(domain.clone()))?;
        let url = format!("{base}{DIRECTORY_PATH}");
        let headers = self.headers(domain, &url)?;
        let response = self
            .client(domain)
            .get(url)
            .headers(headers)
            .timeout(REACHABILITY_TIMEOUT)
            .send()
            .await
            .map_err(PeerError::Http)?;
        match response.status() {
            StatusCode::OK => Ok(()),
            status => Err(PeerError::DirectoryStatus(status.as_u16())),
        }
    }

    /// The directory of `domain`, from the cache or fetched.
    async fn directory(&self, domain: &Domain) -> Result<Directory, PeerError> {
        if let Some(directory) = self.cache().get(domain) {
            return Ok(directory.clone());
        }
        let base = self
            .peers
            .get(domain)
            .ok_or_else(|| PeerError::UnknownPeer(domain.clone()))?;
        let url = format!("{base}{DIRECTORY_PATH}");
        let headers = self.headers(domain, &url)?;
        let response = self
            .client(domain)
            .get(url)
            .headers(headers)
            .send()
            .await
            .map_err(PeerError::Http)?;
        if response.status() != StatusCode::OK {
            return Err(PeerError::DirectoryStatus(response.status().as_u16()));
        }
        let text = read_capped(response, MAX_DIRECTORY_LEN)
            .await?
            .ok_or(PeerError::DirectoryTooLarge)?;
        let directory: Directory =
            mimi_protocol::serde_json::from_slice(&text).map_err(PeerError::InvalidDirectory)?;
        self.cache().insert(domain.clone(), directory.clone());
        Ok(directory)
    }

    /// The protocol-07 §4.1 headers for a request to `domain` at `url`.
    ///
    /// `Host` names the target provider, `domain`. When `url`'s host is that
    /// domain, `Host` is `url`'s authority, port included, as RFC 9112 §3.2
    /// requires ("identical to that authority component"); §4.1 only says a
    /// receiver ignores the port. When the peer is configured at another
    /// address (a proxy, or a test server), `Host` stays the bare domain
    /// (bead mimid-1wgh.46.6.7, amending the earlier "no port" choice).
    fn headers(&self, domain: &Domain, url: &str) -> Result<HeaderMap, PeerError> {
        let mut headers = HeaderMap::new();
        headers.insert(FROM, self.from.clone());
        // RFC 9110 §6.6.1 lets a client send Date; a peer can check our
        // clock with it as we check theirs.
        headers.insert(
            DATE,
            header_value(&httpdate::fmt_http_date(SystemTime::now()))?,
        );
        // An unparsable URL fails in the request itself; Host is then moot.
        let port = reqwest::Url::parse(url).ok().and_then(|url| {
            let same_host = url
                .host_str()
                .is_some_and(|host| host.eq_ignore_ascii_case(domain.as_str()));
            // `port()` is None for the scheme's default port.
            url.port().filter(|_| same_host)
        });
        let host = match port {
            Some(port) => format!("{domain}:{port}"),
            None => domain.as_str().to_owned(),
        };
        headers.insert(HOST, header_value(&host)?);
        Ok(headers)
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, BTreeMap<Domain, Directory>> {
        // The map is valid after any panic: every update is one insert.
        self.directories
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Counts a request to `peer`'s `endpoint` and its duration (bead
/// mimid-ndov). `status` is the HTTP status, or `error` when no response
/// arrived. `peer` is a configured peer, so the label set is bounded.
fn record_peer_call(peer: &Domain, endpoint: &'static str, status: &str, started: Instant) {
    let metrics = crate::metrics::instruments();
    let peer = opentelemetry::KeyValue::new("peer", peer.as_str().to_owned());
    let endpoint = opentelemetry::KeyValue::new("endpoint", endpoint);
    metrics.peer_calls.add(
        1,
        &[
            peer.clone(),
            endpoint.clone(),
            opentelemetry::KeyValue::new("status", status.to_owned()),
        ],
    );
    metrics
        .peer_duration
        .record(started.elapsed().as_secs_f64(), &[peer, endpoint]);
}

/// Emits the DEBUG event of a request to a peer that got a response with
/// `status`, and counts it; `preview` is the start of a rejected
/// response's body.
fn completed(
    (peer, endpoint): (&Domain, &'static str),
    status: StatusCode,
    started: Instant,
    request_len: usize,
    response_len: Option<usize>,
    preview: Option<&[u8]>,
) {
    record_peer_call(peer, endpoint, status.as_str(), started);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::debug!(
        status = status.as_u16(),
        elapsed_ms,
        request_len,
        response_len,
        response_preview = preview.map(|bytes| tracing::field::display(bytes.escape_ascii())),
        "peer call completed"
    );
}

/// Reads the whole body of a rejected response, or returns `None` if it
/// exceeds [`MAX_BODY_LEN`] bytes or cannot be read. The rejection is the
/// error to report, so a failure to read its body is only logged.
async fn read_rejected(response: reqwest::Response) -> Option<Vec<u8>> {
    match read_capped(response, MAX_BODY_LEN).await {
        Ok(body) => body,
        Err(error) => {
            tracing::debug!(
                error = &error as &dyn StdError,
                "rejected response body unreadable"
            );
            None
        }
    }
}

/// Whether `headers` say the body is an RFC 9457 problem
/// (`application/problem+json`, parameters ignored).
fn is_problem(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/problem+json")
        })
}

/// The `status` member of a problem body (RFC 9457 §3.1.2), if it is a
/// JSON object with a number there that is an HTTP status.
fn problem_status(body: &[u8]) -> Option<u16> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    u16::try_from(value.get("status")?.as_u64()?).ok()
}

/// Reads `response`'s body, or returns `None` once it exceeds `limit`
/// bytes.
async fn read_capped(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Option<Vec<u8>>, PeerError> {
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(PeerError::Http)? {
        if body.len() + chunk.len() > limit {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

fn header_value(text: &str) -> Result<HeaderValue, PeerError> {
    HeaderValue::from_str(text).map_err(|_| PeerError::Header)
}

/// Parses the single `Retry-After` header of a response (RFC 9110
/// §10.2.3). A missing, repeated or malformed header gives `None`.
fn retry_after(headers: &HeaderMap) -> Option<RetryAfter> {
    let mut values = headers.get_all(RETRY_AFTER).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let text = value.to_str().ok()?;
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        // All digits, so parsing fails only on overflow.
        let seconds = text.parse().unwrap_or(u64::MAX);
        return Some(RetryAfter::Delay(Duration::from_secs(seconds)));
    }
    httpdate::parse_http_date(text).ok().map(RetryAfter::At)
}

/// An error from a request to a peer provider.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PeerError {
    /// The domain is not in the configured peer map.
    #[error("{0} is not a configured peer")]
    UnknownPeer(Domain),
    /// The HTTP client could not be built, or a request failed before a
    /// response arrived.
    #[error("HTTP request failed")]
    Http(#[source] reqwest::Error),
    /// A domain is not a valid HTTP header value.
    #[error("invalid header value")]
    Header,
    /// A message could not be translated to or from a peer's wire profile
    /// (bead mimid-1wgh.55.5).
    #[error("cannot translate the message for the peer's wire profile")]
    Wire(#[source] mimi_mls::tls_codec::Error),
    /// A `[peer_tls]` file cannot be read.
    #[error("cannot read {}", path.display())]
    TlsFile {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The request could not be signed (bead mimid-75nk.1).
    #[error("cannot sign the {endpoint} request")]
    Sign {
        /// The endpoint's directory key.
        endpoint: &'static str,
        /// Why.
        #[source]
        source: crate::httpsig::Error,
    },
    /// The directory request answered with a status other than `200`.
    #[error("directory request answered {0}")]
    DirectoryStatus(u16),
    /// The directory document exceeds [`MAX_DIRECTORY_LEN`].
    #[error("directory document too large")]
    DirectoryTooLarge,
    /// The directory document is not a valid protocol-07 §5.1 directory.
    #[error("invalid directory document")]
    InvalidDirectory(#[source] mimi_protocol::serde_json::Error),
    /// The peer's directory has no URL for the endpoint, so the peer does
    /// not offer it (decision mimid-1wgh.5.75). Nothing was sent.
    #[error("the peer does not offer {endpoint}")]
    NotOffered {
        /// The endpoint's name in the directory.
        endpoint: &'static str,
    },
    /// An endpoint's template could not be expanded with the room ID or
    /// target user.
    #[error("cannot build the {endpoint} URL")]
    Url {
        /// The endpoint's name in the directory.
        endpoint: &'static str,
        /// Why the expansion failed.
        #[source]
        source: mimi_protocol::Error,
    },
    /// A response body exceeds [`MAX_BODY_LEN`].
    #[error("response body too large")]
    ResponseTooLarge,
    /// The peer answered with a status other than the one the request
    /// expects: `201` for `/notify`, `202` for the consent endpoints, `200` for
    /// every other endpoint. The message shows the status only; the body is
    /// in `response`.
    #[error("peer answered {status}")]
    Rejected {
        /// The response status code.
        status: u16,
        /// The response's `Retry-After` guidance, if any.
        retry_after: Option<RetryAfter>,
        /// What the response's body held.
        response: Box<RejectedResponse>,
    },
}

/// The body of a response that [`PeerError::Rejected`] reports, kept for
/// diagnosis (bead mimid-bfzm). Its `Debug` output shows the preview with
/// bytes outside printable ASCII escaped.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RejectedResponse {
    /// The body's length in bytes, or `None` if it was not read whole: it
    /// exceeded [`MAX_BODY_LEN`], or reading it failed.
    pub len: Option<usize>,
    /// The first at most [`MAX_PREVIEW_LEN`] bytes of the body, as
    /// received; empty if the body was not read whole.
    pub preview: Vec<u8>,
    /// The whole body decoded as the endpoint's protocol-07 response, if
    /// the endpoint has one with a result code and the body decodes as it.
    /// Decoding is strict and best-effort: a body that does not decode
    /// leaves this `None`.
    pub decoded: Option<ErrorResponse>,
}

impl RejectedResponse {
    /// The record of `body`, the whole body of a response from `endpoint`,
    /// or of an unread body when `body` is `None`.
    fn new(endpoint: Endpoint, body: Option<Vec<u8>>) -> Self {
        let Some(mut body) = body else {
            return Self {
                len: None,
                preview: Vec::new(),
                decoded: None,
            };
        };
        let decoded = endpoint.decode_response(&body);
        let len = body.len();
        body.truncate(MAX_PREVIEW_LEN);
        Self {
            len: Some(len),
            preview: body,
            decoded,
        }
    }
}

/// A [`PeerError::Rejected`] for `/update` with `status` and `body`, for
/// this crate's unit tests.
#[cfg(test)]
pub(crate) fn rejected_update(status: u16, body: Vec<u8>) -> PeerError {
    PeerError::Rejected {
        status,
        retry_after: None,
        response: Box::new(RejectedResponse::new(Endpoint::Update, Some(body))),
    }
}

impl std::fmt::Debug for RejectedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RejectedResponse")
            .field("len", &self.len)
            .field(
                "preview",
                &format_args!("\"{}\"", self.preview.escape_ascii()),
            )
            .field("decoded", &self.decoded)
            .finish()
    }
}

/// A rejected response's body decoded as the endpoint's protocol-07
/// response: the evidence of why a peer refused a request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorResponse {
    /// An `UpdateRoomResponse` (protocol-07 §5.3), from `/update`.
    Update(UpdateRoomResponse),
    /// A `SubmitMessageResponse` (protocol-07 §5.4), from `/submitMessage`.
    SubmitMessage(SubmitMessageResponse),
    /// A `KeyMaterialResponse` (protocol-07 §5.2), from `/keyMaterial`.
    KeyMaterial(Box<KeyMaterialResponse>),
    /// A `GroupInfoResponse` (protocol-07 §5.6), from `/groupInfo`.
    GroupInfo(Box<GroupInfoResponse>),
    /// An `IdentifierResponse` (protocol-07 §5.8), from `/identifierQuery`.
    IdentifierQuery(Box<IdentifierResponse>),
}

impl ErrorResponse {
    /// The response's result code by its protocol-07 name, e.g.
    /// `notAllowed`: `responseCode` for update and identifierQuery,
    /// `statusCode` for submitMessage, `userStatus` for keyMaterial and
    /// `status` for groupInfo.
    pub fn response_code(&self) -> &'static str {
        match self {
            Self::Update(response) => match response.result.response_code() {
                UpdateResponseCode::Success => "success",
                UpdateResponseCode::WrongEpoch => "wrongEpoch",
                UpdateResponseCode::NotAllowed => "notAllowed",
                UpdateResponseCode::InvalidProposal => "invalidProposal",
            },
            Self::SubmitMessage(response) => match response.result.status_code() {
                SubmitResponseCode::Accepted => "accepted",
                SubmitResponseCode::NotAllowed => "notAllowed",
                SubmitResponseCode::EpochTooOld => "epochTooOld",
            },
            Self::KeyMaterial(response) => match response.user_status {
                KeyMaterialUserCode::Success => "success",
                KeyMaterialUserCode::PartialSuccess => "partialSuccess",
                KeyMaterialUserCode::IncompatibleProtocol => "incompatibleProtocol",
                KeyMaterialUserCode::NoCompatibleMaterial => "noCompatibleMaterial",
                KeyMaterialUserCode::UserUnknown => "userUnknown",
                KeyMaterialUserCode::NoConsent => "noConsent",
                KeyMaterialUserCode::NoConsentForThisRoom => "noConsentForThisRoom",
                KeyMaterialUserCode::UserDeleted => "userDeleted",
            },
            Self::GroupInfo(response) => match response.status() {
                GroupInfoCode::Success => "success",
                GroupInfoCode::NotAuthorized => "notAuthorized",
                GroupInfoCode::NoSuchRoom => "noSuchRoom",
            },
            Self::IdentifierQuery(response) => match response.response_code {
                IdentifierQueryCode::Success => "success",
                IdentifierQueryCode::NotFound => "notFound",
                IdentifierQueryCode::Ambiguous => "ambiguous",
                IdentifierQueryCode::Forbidden => "forbidden",
                IdentifierQueryCode::UnsupportedField => "unsupportedField",
            },
        }
    }

    /// The response's `errorDescription`, which only an
    /// `UpdateRoomResponse` carries.
    pub fn error_description(&self) -> Option<&str> {
        match self {
            Self::Update(response) => Some(response.error_description.as_str()),
            Self::SubmitMessage(_)
            | Self::KeyMaterial(_)
            | Self::GroupInfo(_)
            | Self::IdentifierQuery(_) => None,
        }
    }
}

/// The structured fields a disposition event records for the first
/// [`PeerError::Rejected`] in an error's source chain (bead mimid-bfzm).
/// Every field is `None` when the chain holds no rejection.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct RejectionFields<'a> {
    /// The response status code.
    pub status: Option<u16>,
    /// The response body's length in bytes, if read whole.
    pub response_len: Option<usize>,
    /// [`ErrorResponse::response_code`] of the decoded body.
    pub response_code: Option<&'static str>,
    /// [`ErrorResponse::error_description`] of the decoded body, cut to at
    /// most [`MAX_LOGGED_DESCRIPTION_LEN`] bytes at a character boundary.
    pub error_description: Option<&'a str>,
}

impl<'a> RejectionFields<'a> {
    /// The fields of the first [`PeerError::Rejected`] in the source chain
    /// that starts at `error`.
    pub(crate) fn of(error: &'a (dyn StdError + 'static)) -> Self {
        let mut next = Some(error);
        while let Some(current) = next {
            if let Some(PeerError::Rejected {
                status, response, ..
            }) = current.downcast_ref::<PeerError>()
            {
                let decoded = response.decoded.as_ref();
                return Self {
                    status: Some(*status),
                    response_len: response.len,
                    response_code: decoded.map(ErrorResponse::response_code),
                    error_description: decoded
                        .and_then(ErrorResponse::error_description)
                        .map(|text| truncate(text, MAX_LOGGED_DESCRIPTION_LEN)),
                };
            }
            next = current.source();
        }
        Self::default()
    }
}

/// The longest prefix of `text` of at most `max` bytes that ends at a
/// character boundary.
fn truncate(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::Router;
    use axum::http::{HeaderMap, header};
    use axum::routing::{any, get};

    use super::*;
    use crate::httpsig::SigningKey;
    use crate::provider_auth::RequestSigner;

    #[test]
    fn host_carries_the_port_only_for_the_peers_own_authority() {
        // bead mimid-1wgh.46.6.7: RFC 9112 §3.2 when the URL names the peer;
        // the bare domain for a peer configured at another address.
        let own = Domain::try_from("a.example".to_owned()).unwrap();
        let client = PeerClient::new(&own, BTreeMap::new()).unwrap();
        let peer = Domain::try_from("b.example".to_owned()).unwrap();
        let host = |url: &str| {
            client.headers(&peer, url).unwrap()[HOST]
                .to_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(
            host("https://b.example:8443/mimi/v1/update/r"),
            "b.example:8443"
        );
        assert_eq!(host("https://B.Example:8443/x"), "b.example:8443");
        assert_eq!(host("https://b.example/x"), "b.example");
        assert_eq!(host("https://b.example:443/x"), "b.example");
        assert_eq!(host("http://127.0.0.1:41234/x"), "b.example");
        assert_eq!(host("not a url"), "b.example");
    }

    /// The signed request `with_tls` sends follows no redirect: the peer's
    /// 302 is the answer, and the signed body is not carried to the other
    /// authority it names.
    #[tokio::test]
    async fn a_signed_request_does_not_follow_a_redirect() {
        let target_hit = Arc::new(AtomicBool::new(false));
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target = Router::new().fallback(any({
            let target_hit = Arc::clone(&target_hit);
            move || {
                let target_hit = Arc::clone(&target_hit);
                async move {
                    target_hit.store(true, Ordering::SeqCst);
                    StatusCode::ACCEPTED
                }
            }
        }));
        tokio::spawn(async move { axum::serve(target_listener, target).await.unwrap() });

        let peer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        let location = format!("http://127.0.0.1:{}/stolen", target_addr.port());
        let directory = format!(
            r#"{{"requestConsent":"http://127.0.0.1:{}/requestConsent/{{targetDomain}}"}}"#,
            peer_addr.port()
        );
        let signed = Arc::new(AtomicBool::new(false));
        let peer_app = Router::new()
            .route(
                crate::directory::DIRECTORY_PATH,
                get({
                    let directory = directory.clone();
                    move || {
                        let directory = directory.clone();
                        async move { directory }
                    }
                }),
            )
            .route(
                "/requestConsent/b.example",
                any({
                    let signed = Arc::clone(&signed);
                    let location = location.clone();
                    move |headers: HeaderMap| {
                        let signed = Arc::clone(&signed);
                        let location = location.clone();
                        async move {
                            signed.store(
                                headers.contains_key(crate::httpsig::SIGNATURE),
                                Ordering::SeqCst,
                            );
                            (StatusCode::FOUND, [(header::LOCATION, location)])
                        }
                    }
                }),
            );
        tokio::spawn(async move {
            axum::serve(peer_listener, peer_app).await.unwrap();
        });

        let peer = Domain::try_from("b.example".to_owned()).unwrap();
        let peers = BTreeMap::from([(
            peer.clone(),
            BaseUrl::try_from(format!("http://127.0.0.1:{}", peer_addr.port())).unwrap(),
        )]);
        let client = PeerClient::with_tls(
            &Domain::try_from("a.example".to_owned()).unwrap(),
            peers,
            &crate::tls::PeerTlsConfig::default(),
        )
        .unwrap()
        .with_signer(Arc::new(RequestSigner::new(
            SigningKey::from_seed(&[0x51; 32]),
            "a1".to_owned(),
        )));

        let result = client.request_consent(&peer, b"signed body".to_vec()).await;
        assert!(signed.load(Ordering::SeqCst), "the request was not signed");
        assert!(
            !target_hit.load(Ordering::SeqCst),
            "the redirect target was requested"
        );
        assert!(
            matches!(result, Err(PeerError::Rejected { status: 302, .. })),
            "{result:?}"
        );
    }

    /// `UpdateRoomResponse` notAllowed (protocol-07 §5.3), hand-encoded:
    /// responseCode 2, then errorDescription `opaque<V>` with a one-byte
    /// length (RFC 9420 §2.1.2).
    fn update_not_allowed(description: &str) -> Vec<u8> {
        let len = u8::try_from(description.len()).unwrap();
        assert!(len < 64, "one-byte varint length");
        [&[0x02, len][..], description.as_bytes()].concat()
    }

    /// A rejected `/update` body that decodes is kept whole as the preview
    /// and decoded, with its result code by its protocol-07 name.
    #[test]
    fn rejected_update_body_is_kept_and_decoded() {
        let body = update_not_allowed("epoch closed");
        let rejected = RejectedResponse::new(Endpoint::Update, Some(body.clone()));
        assert_eq!(rejected.len, Some(body.len()));
        assert_eq!(rejected.preview, body);
        let decoded = rejected.decoded.expect("an UpdateRoomResponse");
        assert_eq!(decoded.response_code(), "notAllowed");
        assert_eq!(decoded.error_description(), Some("epoch closed"));
    }

    /// Decoding is strict: a trailing byte leaves the body undecoded, and
    /// an endpoint without a result code never decodes, even bytes that
    /// are another endpoint's valid response.
    #[test]
    fn undecodable_or_codeless_bodies_stay_bytes() {
        let mut trailing = update_not_allowed("x");
        trailing.push(0x00);
        let rejected = RejectedResponse::new(Endpoint::Update, Some(trailing.clone()));
        assert_eq!(rejected.decoded, None);
        assert_eq!(rejected.preview, trailing);
        let rejected = RejectedResponse::new(Endpoint::Notify, Some(update_not_allowed("x")));
        assert_eq!(rejected.decoded, None);
    }

    /// The preview holds at most [`MAX_PREVIEW_LEN`] bytes, while `len`
    /// counts the whole body; an unread body has no length or preview.
    #[test]
    fn preview_is_bounded_and_len_is_whole() {
        let body: Vec<u8> = (0..=u8::MAX).cycle().take(MAX_PREVIEW_LEN + 1).collect();
        let rejected = RejectedResponse::new(Endpoint::Update, Some(body.clone()));
        assert_eq!(rejected.len, Some(MAX_PREVIEW_LEN + 1));
        assert_eq!(rejected.preview, body[..MAX_PREVIEW_LEN]);
        let unread = RejectedResponse::new(Endpoint::Update, None);
        assert_eq!((unread.len, unread.preview.len()), (None, 0));
    }

    #[derive(Debug, thiserror::Error)]
    #[error("outer")]
    struct Outer(#[source] PeerError);

    /// [`RejectionFields::of`] finds a rejection below the top of the
    /// chain, cuts a long description at a character boundary within
    /// the bound, and is empty for a chain without a rejection.
    #[test]
    fn rejection_fields_walk_the_chain() {
        let description = "é".repeat(20);
        let error = Outer(rejected_update(400, update_not_allowed(&description)));
        let fields = RejectionFields::of(&error);
        assert_eq!(fields.status, Some(400));
        assert_eq!(fields.response_code, Some("notAllowed"));
        assert_eq!(fields.error_description, Some(description.as_str()));

        let long = "é".repeat(200);
        let mut body = vec![0x02];
        body.extend_from_slice(&(0x4000_u16 | 400).to_be_bytes()); // 2-byte varint
        body.extend_from_slice(long.as_bytes());
        let error = rejected_update(400, body);
        let cut = RejectionFields::of(&error).error_description.unwrap();
        assert_eq!(cut, "é".repeat(MAX_LOGGED_DESCRIPTION_LEN / 2));

        let fields = RejectionFields::of(&Outer(PeerError::Header));
        assert_eq!(
            (fields.status, fields.response_len, fields.response_code),
            (None, None, None)
        );
    }

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(RETRY_AFTER, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn retry_after_delay_seconds() {
        assert_eq!(
            retry_after(&headers(&["120"])),
            Some(RetryAfter::Delay(Duration::from_secs(120)))
        );
        assert_eq!(
            retry_after(&headers(&["0"])),
            Some(RetryAfter::Delay(Duration::ZERO))
        );
        assert_eq!(
            retry_after(&headers(&["99999999999999999999999"])),
            Some(RetryAfter::Delay(Duration::from_secs(u64::MAX)))
        );
    }

    #[test]
    fn retry_after_http_date() {
        // RFC 9110 §10.2.3 example; 1999-12-31T23:59:59Z is UNIX time
        // 946684799.
        assert_eq!(
            retry_after(&headers(&["Fri, 31 Dec 1999 23:59:59 GMT"])),
            Some(RetryAfter::At(
                SystemTime::UNIX_EPOCH + Duration::from_secs(946_684_799)
            ))
        );
    }

    #[test]
    fn retry_after_missing_repeated_or_malformed_is_ignored() {
        for values in [
            &[][..],
            &["1", "2"],
            &[""],
            &["-1"],
            &["+5"],
            &["1.5"],
            &[" 5"],
            &["soon"],
        ] {
            assert_eq!(retry_after(&headers(values)), None, "{values:?}");
        }
    }
}
