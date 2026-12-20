//! The server's TOML configuration file.
//!
//! ```toml
//! domain = "a.example"
//! listen = "127.0.0.1:8080"
//! base_url = "https://mimi.a.example"
//! database = "/var/lib/mimid/mimid.sqlite"
//! allow_world_access_to_state = false  # optional; true opens state files others can read
//! max_key_packages = 97   # optional
//! reuse_last_resort_key_packages = false  # optional; true serves a last-resort KeyPackage again
//! blob_lifetime_secs = 2592000  # optional; uploads are deleted this long after upload (at least 3600)
//! catch_up_probe_secs = 900       # optional; ask each room's hub for fanout missed
//! message_retention_secs = 604800  # optional; messages are deleted this long after the hub
//!                                  # accepted them (at least 3600), or "unlimited"
//! client_idle_unbind_secs = 7776000  # optional; a signature key idle this long is unbound
//!                                    # (at least 86400), or "unlimited"
//!
//! [peers]
//! "b.example" = "http://127.0.0.1:9080"
//!
//! # Optional: how often an account may ask for key material on the live
//! # stream (crate::stream::rate): a burst, then one request each
//! # refill_ms. burst = 0 sets no limit. These are the defaults.
//! [key_material_rate]
//! burst = 30
//! refill_ms = 1000
//!
//! # Optional: inbound keyMaterial limits for requests from other
//! # providers (From domain) and target user (bead mimid-7yn7.10). The
//! # local domain is not charged; its accounts use [key_material_rate].
//! # burst = 0 turns one off.
//! [inbound_key_material_rate]
//! per_target_burst = 5
//! per_target_refill_ms = 720000
//! per_from_burst = 60
//! per_from_refill_ms = 60000
//!
//! # Optional: fixed ceilings on how much the hub queues for one
//! # destination before it sheds fanout for it (crate::store, decision
//! # mimid-1wgh.360). Without them, each destination's share of the free
//! # disk space alone caps its queue (bead mimid-hehk.303).
//! [fanout_outbox]
//! max_rows = 1000000
//! max_bytes = 1073741824
//! warn_percent = 80       # warn of a destination at 80% of either cap
//!
//! # Optional: fanout batches (crate::hub::fanout, decision
//! # mimid-1wgh.363): a room's queued FanoutMessages in one /notify, for
//! # this provider's own users always and for the peers named here. Name
//! # a peer only if its /notify reads every FanoutMessage of a body
//! # (mimid does; Haven's mimihubd reads the first and drops the rest).
//! # The limits are the defaults.
//! [fanout_batch]
//! peers = ["b.example"]   # default: none
//! max_messages = 64
//! max_bytes = 1048576     # at most 4194304, what a mimid peer takes
//!
//! # Optional: how fanout holds back from a peer that fails
//! # (crate::hub::fanout's Recovery, decision mimid-1wgh.366): its
//! # breaker opens after breaker_failures failures in a row, or once its
//! # failures in a window of budget_window_ms pass budget_percent of its
//! # requests (and budget_min_retries); then one row is sent as a probe
//! # after the backoff. These are the defaults.
//! [fanout_retry]
//! breaker_failures = 3
//! budget_percent = 10
//! budget_min_retries = 10
//! budget_window_ms = 60000
//!
//! # Optional: when the hub refuses work 429 (crate::admission, decision
//! # mimid-1wgh.361): a queue whose requests have all waited over
//! # target_ms for interval_ms refuses until it has drained. These are
//! # the defaults.
//! [admission]
//! target_ms = 500
//! interval_ms = 2000
//! peer_in_flight = 32     # one peer's requests worked on at once
//! peer_waiting = 4096     # ceiling on one peer's waiting requests
//! room_waiting = 1024     # ceiling on one room's waiting writes
//! account_in_flight = 8   # one local account's live stream requests at once
//! # account_waiting = 64  # ceiling on one local account's waiting requests;
//! #                       # left out, its connection cap x 16 (bead mimid-hehk.299)
//! retry_after_s = 2       # Retry-After drawn from [2, 4) seconds
//! # Before authentication, by source address (crate::connections,
//! # decision mimid-1wgh.365); an IPv6 source is its /64.
//! source_connections = 256   # open connections of one source
//! source_handshakes = 128    # TLS handshakes of one source per window
//! handshake_window_ms = 10000
//! source_bodies = 64         # bodies of one source read before authentication
//! boxed_peer_connections = 2 # connections of a peer with violations on record
//! blocked_peers = []         # refused 403; the operator's decision only
//!
//! # Optional: more (or fewer) places for some local users' accounts,
//! # by user URI, instead of account_in_flight (bead mimid-1wgh.6.95).
//! [admission.accounts]
//! "mimi://example.com/u/newsbot" = 64
//!
//! # Optional: how peers prove who they are (crate::provider_auth).
//! [provider_auth]
//! mode = "enforce"        # the default for every provider
//! selector = "mimid1"     # the keyid of this server's request signatures
//! key_file = "/etc/mimid/provider-key"  # the signing key, 32 raw octets
//!                         # or 64 hex characters; generated into the
//!                         # database on first start when absent. Read it
//!                         # back with `mimid admin <config> provider-key
//!                         # --private`.
//! dns_keys = true         # look up <selector>._mimi.<domain> keys in DNS
//! dane = true             # check client certificates against _mimi._client.<domain> TLSA
//! require_dnssec = false  # accept a key from an unsigned zone
//! dns_servers = ["1.1.1.1", "9.9.9.9"]  # must pass DNSSEC; default: system
//! pkix_anchors = []       # PEM CA files for any peer's client certificate
//! [provider_auth.peers."b.example"]
//! mode = "observe"        # log a failure but accept the request
//! keys = { "b1" = "<base64 Ed25519 public key>" }
//! pkix_anchors = ["/etc/mimid/peers/b-root.pem"]  # this peer's CA only
//!
//! # Optional: serve HTTPS, asking peers for client certificates
//! # (crate::tls), or take them from a proxy in front.
//! [tls]
//! cert = "/etc/mimid/tls/fullchain.pem"
//! key = "/etc/mimid/tls/key.pem"
//! [trusted_proxy]
//! addresses = ["127.0.0.1", "::1"]
//! header = "x-client-cert"   # base64 DER of the leaf certificate
//!
//! # Optional: peers that opted in to the mimi-protocol #190 extension
//! # points (draft PR #220) for keyMaterial and update, or to Haven's
//! # DIV-12 length-prefixed partial GroupInfoOption; every other peer
//! # gets protocol-07 bytes (decisions mimid-1wgh.353, mimid-1wgh.389).
//! [wire_profiles]
//! "b.example" = "extensions190"   # default: "draft07"
//! "haven.example" = "haven-div12"
//!
//! # Optional: OpenTelemetry export over OTLP/HTTP (mimid_telemetry).
//! [telemetry]
//! endpoint = "http://127.0.0.1:4318"  # /v1/traces, /v1/logs, /v1/metrics
//! service_name = "mimid"              # the default
//! traces = true                       # each signal defaults to true
//! logs = true
//! metrics = true
//! metrics_interval_secs = 60
//!
//! # Optional: the code points of draft-atwood-mls-didwebvh-credential,
//! # which IANA has not assigned (bead mimid-1wgh.4.81.18). Without the
//! # table both take the values below; with it, both keys are required.
//! [did_webvh]
//! credential_type = 0xf013        # -01's interim private-use value
//! heads_component = 0xf013        # the record's app_data_dictionary
//!                                 # component; private use too
//!
//! # Optional: TLS toward peers.
//! [peer_tls]
//! roots = ["/etc/mimid/peer-roots.pem"]  # CAs for peers' servers, plus the system's
//! [peer_tls.identity]                    # this provider's client certificate
//! cert = "/etc/mimid/client.pem"          # SAN dNSName: this provider's domain
//! key = "/etc/mimid/client-key.pem"
//! # Naming it presents it to nobody. Name each peer that has confirmed
//! # it trusts the issuer (bead mimid-75nk.14): offering a certificate a
//! # peer does not trust kills the handshake before HTTP, and the
//! # signature that would have worked is never seen.
//! [peer_tls.peers."haven.example"]
//! client_certificate = true
//! ```
//!
//! Parsing is strict: unknown keys, malformed domains and malformed base
//! URLs are all rejected rather than ignored.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use axum::http::Uri;
use serde::Deserialize;

use crate::stream::DEFAULT_MAX_KEY_PACKAGES;

/// The longest domain name accepted (RFC 1035 §2.3.4, without the root dot).
pub const MAX_DOMAIN_LEN: usize = 253;

/// The longest DNS label accepted (RFC 1035 §2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// A parsed configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// This provider's own domain, as in `mimi://<domain>`.
    pub domain: Domain,
    /// The socket address the HTTP listener binds to.
    pub listen: SocketAddr,
    /// The public base URL other providers use to reach this server. The
    /// directory document's endpoint URLs are built from it.
    pub base_url: BaseUrl,
    /// Path of the SQLite database file, created if missing. Uploaded
    /// attachments are files in the directory `blobs` beside it
    /// ([`crate::store::BLOBS_DIR`]), also created if missing.
    pub database: PathBuf,
    /// Open a database file, blobs directory or `[provider_auth] key_file`
    /// that others on the host can access. Off by default: such a path is
    /// refused, and one its group can access only warns (bead
    /// mimid-ed63; [`crate::store::WorldAccess`]).
    #[serde(default)]
    pub allow_world_access_to_state: bool,
    /// Peer providers, mapping each domain to the base URL used to reach it.
    /// It replaces DNS discovery (decision mimid-1wgh.17).
    #[serde(default)]
    pub peers: BTreeMap<Domain, BaseUrl>,
    /// The most KeyPackage records the server stores per account, advertised
    /// as `maxKeyPackages` in the live stream's `ProviderHello`
    /// (docs/design/binary-live-stream.md §4.2). Defaults to
    /// [`DEFAULT_MAX_KEY_PACKAGES`].
    #[serde(default = "default_max_key_packages")]
    pub max_key_packages: u64,
    /// Serve a last-resort KeyPackage in more than one keyMaterial
    /// response. Off by default: it is served once, as protocol-07 §5.2
    /// asks and as Mark promised the editors (bead mimid-gunw). On, it is
    /// served again whenever its client has no other, as mls-extensions-11
    /// §6.4 allows and docs/design/binary-live-stream.md §9.4 rule 4
    /// permits (a provider MAY return it again; bead mimid-fl1i).
    #[serde(default = "default_reuse_last_resort")]
    pub reuse_last_resort_key_packages: bool,
    /// The loopback address of the local control listener
    /// ([`crate::local`]), or none to leave it off. The server refuses to
    /// start if it is not a loopback address.
    #[serde(default)]
    pub local_listen: Option<SocketAddr>,
    /// The bearer token the local control listener requires
    /// ([`crate::local::LocalToken`]), or none for loopback-only access.
    #[serde(default)]
    pub local_token: Option<crate::local::LocalToken>,
    /// Refuse to host a room that does not require `frank_aad`. Off by
    /// default: franking is a SHOULD (decision mimid-1wgh.52).
    #[serde(default)]
    pub require_franking: bool,
    /// Refuse to host a room without a `base_room_policy`. On by default
    /// (bead mimid-jf20): in a room without one every participant holds
    /// every capability (decision mimid-1wgh.52), so such open rooms are
    /// hosted only if the operator sets this to false. It applies to rooms
    /// this provider hosts; a room another provider hosts follows that
    /// provider's choice.
    #[serde(default = "default_require_room_policy")]
    pub require_room_policy: bool,
    /// The stopgap of bead mimid-dcha: peers whose unfranked messages in a
    /// franked room are accepted. Read for one release as `[franking.peers.
    /// "<domain>"] mode = "allow"` for each, with a warning at start
    /// (`franking_legacy_key`), unless `[franking]` names the peer itself.
    /// INVENTED, NOT FROM SPEC.
    #[serde(default)]
    pub unfranked_peers: Vec<Domain>,
    /// `[franking]`: each peer's franking mode, `learn` by default
    /// ([`crate::peer_posture`]; docs/design/peer-posture.md §4, §7;
    /// decision mimid-1wgh.371). INVENTED, NOT FROM SPEC.
    #[serde(default)]
    pub franking: crate::peer_posture::FrankingConfig,
    /// How far, in seconds, a configured peer's clock may be from this
    /// server's before mimid logs a warning ([`crate::peer_clock`]).
    /// Defaults to [`crate::peer_clock::DEFAULT_TOLERANCE_SECS`].
    #[serde(default = "default_peer_clock_tolerance_secs")]
    pub peer_clock_tolerance_secs: u64,
    /// The longest name (role name, room name, subject, mood) accepted, in
    /// octets ([`crate::limits`]).
    #[serde(default = "default_max_name_octets")]
    pub max_name_octets: usize,
    /// The longest description or note accepted, in octets.
    #[serde(default = "default_max_description_octets")]
    pub max_description_octets: usize,
    /// The longest URI accepted, in octets.
    #[serde(default = "default_max_uri_octets")]
    pub max_uri_octets: usize,
    /// How providers authenticate (bead mimid-75nk.1). Without the table,
    /// every provider is held to `enforce` with no trusted keys.
    #[serde(default)]
    pub provider_auth: crate::provider_auth::ProviderAuthConfig,
    /// mimid serves HTTPS itself, asking for client certificates (bead
    /// mimid-75nk.4). Without it, `listen` speaks plain HTTP behind a
    /// proxy.
    #[serde(default)]
    pub tls: Option<crate::tls::TlsConfig>,
    /// A proxy in front of mimid that forwards client certificates in a
    /// header (bead mimid-75nk.4).
    #[serde(default)]
    pub trusted_proxy: Option<crate::tls::TrustedProxyConfig>,
    /// TLS toward peers: extra roots, and this provider's client
    /// certificate (bead mimid-75nk.5).
    #[serde(default)]
    pub peer_tls: crate::tls::PeerTlsConfig,
    /// Peers that speak an encoding other than protocol-07 for the
    /// messages mimi-protocol #190 extends or for `GroupInfoOption`
    /// (beads mimid-1wgh.55.5, mimid-1wgh.55.8). Each must be in
    /// `peers`. Off for any peer not named: opting in is per peer,
    /// because the encodings cannot be told apart from the bytes
    /// (decisions mimid-1wgh.353, mimid-1wgh.389).
    #[serde(default)]
    pub wire_profiles: BTreeMap<Domain, WireProfileSetting>,
    /// OpenTelemetry export (bead mimid-ndov); off when absent.
    pub telemetry: Option<mimid_telemetry::TelemetryConfig>,
    /// The `did_webvh` credential type (draft-atwood-mls-didwebvh-credential-01
    /// §IANA Considerations) and the `app_data_dictionary` component that
    /// carries the `did_webvh_heads` record (decision mimid-1wgh.4.81.33),
    /// used by the hub to enforce the draft's rules, on KeyPackage upload
    /// and in keyMaterial. Defaults to -01's interim private-use 0xF013
    /// for both (decision mimid-1wgh.4.81.35 for the component); a value
    /// RFC 9420 or mls-extensions-11 already uses is refused.
    #[serde(default, deserialize_with = "did_webvh_code_points")]
    pub did_webvh: mimi_mls::mls_didwebvh::CodePoints,
    /// How long an uploaded blob is kept, in seconds, before the sweep
    /// deletes it (decision mimid-1wgh.67;
    /// [`crate::stream::blobs::BlobSweeper`]). Defaults to
    /// [`crate::store::DEFAULT_BLOB_LIFETIME_SECS`]; under
    /// [`crate::store::MIN_BLOB_LIFETIME_SECS`] is refused.
    #[serde(default = "default_blob_lifetime_secs")]
    pub blob_lifetime_secs: u64,
    /// How long the server keeps a message, in seconds after the hub
    /// accepted it, or `"unlimited"` (decision mimid-1wgh.82;
    /// [`crate::retention`]). Defaults to 7 days
    /// ([`crate::retention::DEFAULT_MESSAGE_RETENTION_SECS`]); under
    /// [`crate::retention::MIN_MESSAGE_RETENTION_SECS`] is refused. The
    /// live stream's `ProviderHello` states it as `messageRetention`, and
    /// leaves that out when it is unlimited.
    #[serde(default)]
    pub message_retention_secs: crate::retention::MessageRetention,
    /// How often this provider asks each followed room's hub whether
    /// anything followed the fanout it holds, in seconds, or 0 to never
    /// ask (decision mimid-1wgh.37.104.11;
    /// [`crate::follower::DEFAULT_CATCH_UP_PROBE_SECS`]).
    ///
    /// A follower notices most gaps from a jump in live fanout, but not
    /// one in the fanout it missed MOST RECENTLY: with no later fanout
    /// to arrive, nothing reveals it. The probe asks rather than infers.
    ///
    /// Minutes, not seconds, is the right scale: a client resyncs when
    /// the gap is recorded regardless, so nothing waits on it. Costs one
    /// request per followed room per interval, almost always returning
    /// nothing. 0 turns it off and leaves jump detection alone, which is
    /// what a provider following no rooms wants.
    #[serde(default = "default_catch_up_probe_secs")]
    pub catch_up_probe_secs: u64,
    /// How long a client's signature key may be idle, in seconds, before
    /// it is unbound from its account, or `"unlimited"` (clean-room
    /// finding C6; [`crate::client_idle`]). Defaults to 90 days
    /// ([`crate::client_idle::DEFAULT_CLIENT_IDLE_SECS`]); under
    /// [`crate::client_idle::MIN_CLIENT_IDLE_SECS`] is refused.
    #[serde(default)]
    pub client_idle_unbind_secs: crate::client_idle::ClientIdle,
    /// How often an account may call `KeyMaterial/fetch` (bead
    /// mimid-e64f.21; [`crate::stream::rate`]). Defaults to
    /// [`crate::stream::rate::DEFAULT_KEY_MATERIAL_LIMIT`]; a `burst` of 0
    /// sets no limit.
    #[serde(default = "default_key_material_rate")]
    pub key_material_rate: KeyMaterialRate,
    /// How much inbound keyMaterial a provider other than this one may ask
    /// for (bead mimid-7yn7.10; [`crate::follower::key_packages`]): per
    /// (From domain, `targetUser`) and per From domain alone. Requests from
    /// this provider's own domain are not charged; its accounts use
    /// [`Config::key_material_rate`] instead. Defaults to
    /// [`InboundKeyMaterialRate::default`].
    #[serde(default = "default_inbound_key_material_rate")]
    pub inbound_key_material_rate: InboundKeyMaterialRate,
    /// Fixed ceilings on each fanout destination's outbox queue, under
    /// its share of free space (bead mimid-1wgh.6.89, bead
    /// mimid-hehk.303; decision mimid-1wgh.360). Defaults to
    /// [`crate::store::OutboxLimits::default`], no ceiling.
    #[serde(default)]
    pub fanout_outbox: FanoutOutbox,
    /// When the hub refuses work `429` (bead mimid-1wgh.6.85; decision
    /// mimid-1wgh.361). Defaults to
    /// [`crate::admission::AdmissionLimits::default`].
    #[serde(default)]
    pub admission: Admission,
    /// Which destinations get a room's queued FanoutMessages in one
    /// `/notify`, and how many (bead mimid-1wgh.6.84; decision
    /// mimid-1wgh.363). Defaults to no peer, and
    /// [`crate::hub::fanout::BatchLimits::default`] for this provider's
    /// own users.
    #[serde(default)]
    pub fanout_batch: FanoutBatch,
    /// How fanout holds back from a peer that fails (bead
    /// mimid-1wgh.6.91; decision mimid-1wgh.366). Defaults to
    /// [`crate::hub::fanout::RetryPolicy::default`].
    #[serde(default)]
    pub fanout_retry: FanoutRetry,
}

/// The `[fanout_retry]` table (`crate::hub::fanout`'s Recovery; decision
/// mimid-1wgh.366). Each key may be left out for its default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FanoutRetry {
    /// Failures in a row that open a peer's breaker, at least 1
    /// ([`crate::hub::fanout::DEFAULT_BREAKER_FAILURES`]).
    pub breaker_failures: u32,
    /// The share of a window's requests, in percent, that may fail
    /// ([`crate::hub::fanout::DEFAULT_RETRY_BUDGET_PERCENT`]).
    pub budget_percent: u32,
    /// The failures a window allows whatever the share
    /// ([`crate::hub::fanout::DEFAULT_RETRY_BUDGET_MIN_RETRIES`]).
    pub budget_min_retries: u32,
    /// The budget window in milliseconds, at least 1
    /// ([`crate::hub::fanout::DEFAULT_RETRY_BUDGET_WINDOW_MS`]).
    pub budget_window_ms: u64,
}

impl Default for FanoutRetry {
    fn default() -> Self {
        let policy = crate::hub::fanout::RetryPolicy::default();
        Self {
            breaker_failures: policy.breaker_failures,
            budget_percent: policy.budget_percent,
            budget_min_retries: policy.budget_min_retries,
            budget_window_ms: policy.budget_window_ms,
        }
    }
}

impl FanoutRetry {
    /// The setting for [`crate::hub::fanout::Fanout::with_retry_policy`].
    #[must_use]
    pub fn policy(&self) -> crate::hub::fanout::RetryPolicy {
        crate::hub::fanout::RetryPolicy {
            breaker_failures: self.breaker_failures,
            budget_percent: self.budget_percent,
            budget_min_retries: self.budget_min_retries,
            budget_window_ms: self.budget_window_ms,
        }
    }
}

/// The `[fanout_batch]` table (`crate::hub::fanout`'s Batches; decision
/// mimid-1wgh.363). Each key may be left out for its default.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FanoutBatch {
    /// The peers whose `/notify` takes several FanoutMessages; each must
    /// be in `peers`. None by default: a peer that reads only the first
    /// would lose the rest.
    pub peers: std::collections::BTreeSet<Domain>,
    /// The most FanoutMessages in one request, at least 1
    /// ([`crate::hub::fanout::DEFAULT_BATCH_MAX_MESSAGES`]).
    pub max_messages: usize,
    /// The most body octets in one request, from 1 to
    /// [`crate::http::MAX_BODY_LEN`]
    /// ([`crate::hub::fanout::DEFAULT_BATCH_MAX_BYTES`]).
    pub max_bytes: u64,
}

impl Default for FanoutBatch {
    fn default() -> Self {
        let limits = crate::hub::fanout::BatchLimits::default();
        Self {
            peers: std::collections::BTreeSet::new(),
            max_messages: limits.max_messages,
            max_bytes: limits.max_bytes,
        }
    }
}

impl FanoutBatch {
    /// The setting for [`crate::hub::fanout::Fanout::with_batching`].
    #[must_use]
    pub fn batching(&self) -> crate::hub::fanout::Batching {
        crate::hub::fanout::Batching {
            limits: crate::hub::fanout::BatchLimits {
                max_messages: self.max_messages,
                max_bytes: self.max_bytes,
            },
            peers: self.peers.clone(),
        }
    }
}

/// The `[admission]` table (`crate::admission`; decision
/// mimid-1wgh.361). Each key may be left out for its default.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Admission {
    /// [`crate::admission::DEFAULT_TARGET_MS`].
    pub target_ms: u64,
    /// [`crate::admission::DEFAULT_INTERVAL_MS`].
    pub interval_ms: u64,
    /// [`crate::admission::DEFAULT_PEER_IN_FLIGHT`], at least 1.
    pub peer_in_flight: usize,
    /// [`crate::admission::DEFAULT_PEER_WAITING`], at least 1.
    pub peer_waiting: usize,
    /// [`crate::admission::DEFAULT_ROOM_WAITING`], at least 1.
    pub room_waiting: usize,
    /// [`crate::admission::DEFAULT_ACCOUNT_IN_FLIGHT`], at least 1.
    pub account_in_flight: usize,
    /// [`crate::admission::AdmissionLimits::account_waiting`], at least 1
    /// when set; left out, computed from the account's connection cap
    /// (bead mimid-hehk.299).
    pub account_waiting: Option<usize>,
    /// `[admission.accounts]`: places for the account of each user URI
    /// named, instead of `account_in_flight`
    /// ([`crate::admission::Accounts::with_places_by_user`]). Each URI
    /// must be a user of this domain, each count at least 1.
    pub accounts: BTreeMap<String, usize>,
    /// [`crate::admission::DEFAULT_RETRY_AFTER_S`], at least 1.
    pub retry_after_s: u64,
    /// [`crate::connections::DEFAULT_SOURCE_CONNECTIONS`], at least 1.
    pub source_connections: usize,
    /// [`crate::connections::DEFAULT_SOURCE_HANDSHAKES`], at least 1.
    pub source_handshakes: usize,
    /// [`crate::connections::DEFAULT_HANDSHAKE_WINDOW_MS`], at least 1.
    pub handshake_window_ms: u64,
    /// [`crate::connections::DEFAULT_SOURCE_BODIES`], at least 1.
    pub source_bodies: usize,
    /// [`crate::connections::DEFAULT_BOXED_PEER_CONNECTIONS`], at least 1.
    pub boxed_peer_connections: usize,
    /// Providers whose every request is refused `403`
    /// ([`crate::admission::Peers::with_blocked`]; decision
    /// mimid-1wgh.365). None by default: blocking a provider is the
    /// operator's decision, never made automatically.
    pub blocked_peers: std::collections::BTreeSet<Domain>,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            target_ms: crate::admission::DEFAULT_TARGET_MS,
            interval_ms: crate::admission::DEFAULT_INTERVAL_MS,
            peer_in_flight: crate::admission::DEFAULT_PEER_IN_FLIGHT,
            peer_waiting: crate::admission::DEFAULT_PEER_WAITING,
            room_waiting: crate::admission::DEFAULT_ROOM_WAITING,
            account_in_flight: crate::admission::DEFAULT_ACCOUNT_IN_FLIGHT,
            account_waiting: None,
            accounts: BTreeMap::new(),
            retry_after_s: crate::admission::DEFAULT_RETRY_AFTER_S,
            source_connections: crate::connections::DEFAULT_SOURCE_CONNECTIONS,
            source_handshakes: crate::connections::DEFAULT_SOURCE_HANDSHAKES,
            handshake_window_ms: crate::connections::DEFAULT_HANDSHAKE_WINDOW_MS,
            source_bodies: crate::connections::DEFAULT_SOURCE_BODIES,
            boxed_peer_connections: crate::connections::DEFAULT_BOXED_PEER_CONNECTIONS,
            blocked_peers: std::collections::BTreeSet::new(),
        }
    }
}

impl Admission {
    /// The limits for the router and the hub.
    #[must_use]
    pub fn limits(&self) -> crate::admission::AdmissionLimits {
        crate::admission::AdmissionLimits {
            target: std::time::Duration::from_millis(self.target_ms),
            interval: std::time::Duration::from_millis(self.interval_ms),
            peer_in_flight: self.peer_in_flight,
            peer_waiting: self.peer_waiting,
            room_waiting: self.room_waiting,
            account_in_flight: self.account_in_flight,
            account_waiting: self.account_waiting,
            retry_after_s: self.retry_after_s,
        }
    }

    /// The limits by source and on boxed peers' connections, for the
    /// protocol listener (`crate::connections`).
    #[must_use]
    pub fn connection_limits(&self) -> crate::connections::ConnectionLimits {
        crate::connections::ConnectionLimits {
            source_connections: self.source_connections,
            source_handshakes: self.source_handshakes,
            handshake_window: std::time::Duration::from_millis(self.handshake_window_ms),
            source_bodies: self.source_bodies,
            boxed_peer_connections: self.boxed_peer_connections,
            retry_after_s: self.retry_after_s,
        }
    }

    /// The blocked providers, as [`crate::admission::Peers::with_blocked`]
    /// takes them.
    #[must_use]
    pub fn blocked(&self) -> std::collections::BTreeSet<String> {
        self.blocked_peers
            .iter()
            .map(|domain| domain.as_str().to_owned())
            .collect()
    }
}

/// The `[fanout_outbox]` table: fixed ceilings on how much the hub
/// queues for one destination before it sheds fanout for it, under the
/// destination's share of free space, which caps it whatever they are
/// (`crate::store`'s outbox; decision mimid-1wgh.360, bead
/// mimid-hehk.303). Any key may be left out for its default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanoutOutbox {
    /// The most rows queued for one destination, at least 1; no
    /// ceiling of its own by default
    /// ([`crate::store::DEFAULT_OUTBOX_MAX_ROWS`]).
    #[serde(default = "default_outbox_max_rows")]
    pub max_rows: u64,
    /// The most body octets queued for one destination, at least
    /// [`crate::store::MIN_OUTBOX_MAX_BYTES`]; no ceiling of its own by
    /// default ([`crate::store::DEFAULT_OUTBOX_MAX_BYTES`]).
    #[serde(default = "default_outbox_max_bytes")]
    pub max_bytes: u64,
    /// The share of either cap in force, in percent from 1 to 100, at
    /// which a destination is warned of as near full
    /// ([`crate::store::DEFAULT_OUTBOX_WARN_PERCENT`] by default; bead
    /// mimid-1wgh.6.93).
    #[serde(default = "default_outbox_warn_percent")]
    pub warn_percent: u8,
}

impl Default for FanoutOutbox {
    fn default() -> Self {
        let limits = crate::store::OutboxLimits::default();
        Self {
            max_rows: limits.max_rows,
            max_bytes: limits.max_bytes,
            warn_percent: limits.warn_percent,
        }
    }
}

impl FanoutOutbox {
    /// The limits for [`crate::store::Store::with_outbox_limits`].
    #[must_use]
    pub fn limits(self) -> crate::store::OutboxLimits {
        crate::store::OutboxLimits {
            max_rows: self.max_rows,
            max_bytes: self.max_bytes,
            warn_percent: self.warn_percent,
        }
    }
}

fn default_outbox_max_rows() -> u64 {
    crate::store::DEFAULT_OUTBOX_MAX_ROWS
}

fn default_outbox_max_bytes() -> u64 {
    crate::store::DEFAULT_OUTBOX_MAX_BYTES
}

fn default_outbox_warn_percent() -> u8 {
    crate::store::DEFAULT_OUTBOX_WARN_PERCENT
}

/// The `[key_material_rate]` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyMaterialRate {
    /// Calls an account may make at once; 0 for no limit.
    pub burst: u32,
    /// Milliseconds after which one more call is allowed.
    pub refill_ms: u64,
}

impl KeyMaterialRate {
    /// The limit for [`crate::stream::StreamOptions::key_material_limit`].
    #[must_use]
    pub fn limit(self) -> Option<crate::stream::rate::RateLimit> {
        (self.burst > 0).then_some(crate::stream::rate::RateLimit {
            burst: self.burst,
            refill_ms: self.refill_ms,
        })
    }
}

fn default_key_material_rate() -> KeyMaterialRate {
    let limit = crate::stream::rate::DEFAULT_KEY_MATERIAL_LIMIT;
    KeyMaterialRate {
        burst: limit.burst,
        refill_ms: limit.refill_ms,
    }
}

/// The `[inbound_key_material_rate]` table (bead mimid-7yn7.10): the
/// token buckets that limit what one external provider asks of local
/// users' KeyPackages. The local provider's own domain is not charged;
/// its accounts have the live-stream [`KeyMaterialRate`] limit instead.
/// Each key may be left out for its default. A `burst` of 0 turns that
/// bucket off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct InboundKeyMaterialRate {
    /// Requests for one target user from one external From domain allowed
    /// at once
    /// ([`crate::follower::key_packages::DEFAULT_INBOUND_KEY_MATERIAL_TARGET_BURST`]).
    pub per_target_burst: u32,
    /// Milliseconds after which that pair may make one more request
    /// ([`crate::follower::key_packages::DEFAULT_INBOUND_KEY_MATERIAL_TARGET_REFILL_MS`]).
    pub per_target_refill_ms: u64,
    /// Requests for all target users from one external From domain allowed
    /// at once
    /// ([`crate::follower::key_packages::DEFAULT_INBOUND_KEY_MATERIAL_FROM_BURST`]).
    pub per_from_burst: u32,
    /// Milliseconds after which that domain may make one more request
    /// ([`crate::follower::key_packages::DEFAULT_INBOUND_KEY_MATERIAL_FROM_REFILL_MS`]).
    pub per_from_refill_ms: u64,
}

impl Default for InboundKeyMaterialRate {
    fn default() -> Self {
        Self {
            per_target_burst:
                crate::follower::key_packages::DEFAULT_INBOUND_KEY_MATERIAL_TARGET_BURST,
            per_target_refill_ms:
                crate::follower::key_packages::DEFAULT_INBOUND_KEY_MATERIAL_TARGET_REFILL_MS,
            per_from_burst: crate::follower::key_packages::DEFAULT_INBOUND_KEY_MATERIAL_FROM_BURST,
            per_from_refill_ms:
                crate::follower::key_packages::DEFAULT_INBOUND_KEY_MATERIAL_FROM_REFILL_MS,
        }
    }
}

impl InboundKeyMaterialRate {
    /// The limits for
    /// [`crate::follower::key_packages::KeyPackages::with_inbound_key_material_limits`].
    #[must_use]
    pub fn limits(self) -> crate::follower::key_packages::InboundKeyMaterialLimits {
        crate::follower::key_packages::InboundKeyMaterialLimits {
            per_target: (self.per_target_burst > 0).then_some(
                crate::follower::key_packages::RateLimit {
                    burst: self.per_target_burst,
                    refill_ms: self.per_target_refill_ms,
                },
            ),
            per_from: (self.per_from_burst > 0).then_some(
                crate::follower::key_packages::RateLimit {
                    burst: self.per_from_burst,
                    refill_ms: self.per_from_refill_ms,
                },
            ),
        }
    }
}

fn default_inbound_key_material_rate() -> InboundKeyMaterialRate {
    InboundKeyMaterialRate::default()
}

/// The `[did_webvh]` table.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DidWebvhSetting {
    credential_type: u16,
    heads_component: u16,
}

fn did_webvh_code_points<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<mimi_mls::mls_didwebvh::CodePoints, D::Error> {
    let setting = DidWebvhSetting::deserialize(deserializer)?;
    mimi_mls::mls_didwebvh::CodePoints::new(setting.credential_type, setting.heads_component)
        .map_err(serde::de::Error::custom)
}

impl Config {
    /// The size limits the configuration sets ([`crate::limits`]).
    #[must_use]
    pub fn field_limits(&self) -> crate::limits::FieldLimits {
        crate::limits::FieldLimits {
            name: self.max_name_octets,
            description: self.max_description_octets,
            uri: self.max_uri_octets,
        }
    }
}

fn default_reuse_last_resort() -> bool {
    false
}

fn default_max_key_packages() -> u64 {
    DEFAULT_MAX_KEY_PACKAGES
}

fn default_max_name_octets() -> usize {
    crate::limits::DEFAULT_MAX_NAME_OCTETS
}

fn default_max_description_octets() -> usize {
    crate::limits::DEFAULT_MAX_DESCRIPTION_OCTETS
}

fn default_max_uri_octets() -> usize {
    crate::limits::DEFAULT_MAX_URI_OCTETS
}

fn default_require_room_policy() -> bool {
    true
}

fn default_catch_up_probe_secs() -> u64 {
    crate::follower::DEFAULT_CATCH_UP_PROBE_SECS
}

fn default_blob_lifetime_secs() -> u64 {
    crate::store::DEFAULT_BLOB_LIFETIME_SECS
}

fn default_peer_clock_tolerance_secs() -> u64 {
    crate::peer_clock::DEFAULT_TOLERANCE_SECS
}

impl Config {
    /// Reads and parses the configuration file at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Read`] if the file cannot be read, and any
    /// error [`Config::parse`] returns.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text)
    }

    /// Parses configuration from TOML text.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Parse`] for malformed TOML, unknown or missing
    /// keys, or an invalid domain, address or base URL, and
    /// [`ConfigError::OwnDomainInPeers`] if the peer map lists this
    /// provider's own domain, [`ConfigError::WireProfileForUnknownPeer`]
    /// if `[wire_profiles]` names a domain not in `peers`, and
    /// [`ConfigError::PeerTlsForUnknownPeer`] if `[peer_tls.peers]` does,
    /// and
    /// [`ConfigError::BlobLifetimeTooShort`] for a `blob_lifetime_secs`
    /// under [`crate::store::MIN_BLOB_LIFETIME_SECS`], and
    /// [`ConfigError::MessageRetentionTooShort`] for a
    /// `message_retention_secs` under
    /// [`crate::retention::MIN_MESSAGE_RETENTION_SECS`], and
    /// [`ConfigError::ClientIdleTooShort`] for a `client_idle_unbind_secs`
    /// under [`crate::client_idle::MIN_CLIENT_IDLE_SECS`], and
    /// [`ConfigError::FanoutOutboxMaxRowsZero`] or
    /// [`ConfigError::FanoutOutboxMaxBytesTooSmall`] for a
    /// `[fanout_outbox]` that could not hold one message, and
    /// [`ConfigError::FanoutOutboxWarnPercent`] for a `warn_percent`
    /// outside 1 to 100, and [`ConfigError::FanoutBatchForUnknownPeer`]
    /// or [`ConfigError::FanoutBatchLimit`] for a `[fanout_batch]` that
    /// names a domain not in `peers` or a limit out of range, and
    /// [`ConfigError::FanoutRetryZero`] for a `[fanout_retry]`
    /// `breaker_failures` or `budget_window_ms` of 0.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text)?;
        if config.blob_lifetime_secs < crate::store::MIN_BLOB_LIFETIME_SECS {
            return Err(ConfigError::BlobLifetimeTooShort(config.blob_lifetime_secs));
        }
        if let Some(seconds) = config.message_retention_secs.seconds()
            && seconds < crate::retention::MIN_MESSAGE_RETENTION_SECS
        {
            return Err(ConfigError::MessageRetentionTooShort(seconds));
        }
        if let Some(seconds) = config.client_idle_unbind_secs.seconds()
            && seconds < crate::client_idle::MIN_CLIENT_IDLE_SECS
        {
            return Err(ConfigError::ClientIdleTooShort(seconds));
        }
        if config.fanout_outbox.max_rows == 0 {
            return Err(ConfigError::FanoutOutboxMaxRowsZero);
        }
        if config.fanout_outbox.max_bytes < crate::store::MIN_OUTBOX_MAX_BYTES {
            return Err(ConfigError::FanoutOutboxMaxBytesTooSmall(
                config.fanout_outbox.max_bytes,
            ));
        }
        if !(1..=100).contains(&config.fanout_outbox.warn_percent) {
            return Err(ConfigError::FanoutOutboxWarnPercent(
                config.fanout_outbox.warn_percent,
            ));
        }
        for (key, value) in [
            ("peer_in_flight", config.admission.peer_in_flight),
            ("peer_waiting", config.admission.peer_waiting),
            ("room_waiting", config.admission.room_waiting),
            ("account_in_flight", config.admission.account_in_flight),
            (
                "account_waiting",
                config.admission.account_waiting.unwrap_or(1),
            ),
            (
                "retry_after_s",
                usize::try_from(config.admission.retry_after_s).unwrap_or(usize::MAX),
            ),
            ("source_connections", config.admission.source_connections),
            ("source_handshakes", config.admission.source_handshakes),
            (
                "handshake_window_ms",
                usize::try_from(config.admission.handshake_window_ms).unwrap_or(usize::MAX),
            ),
            ("source_bodies", config.admission.source_bodies),
            (
                "boxed_peer_connections",
                config.admission.boxed_peer_connections,
            ),
        ] {
            if value == 0 {
                return Err(ConfigError::AdmissionZero(key));
            }
        }
        for (user, places) in &config.admission.accounts {
            if *places == 0 {
                return Err(ConfigError::AdmissionZero("accounts"));
            }
            if crate::hub::user_uri_domain(user).as_ref() != Some(&config.domain) {
                return Err(ConfigError::AdmissionAccountNotLocal(user.clone()));
            }
        }
        if config.peers.contains_key(&config.domain)
            || config.admission.blocked_peers.contains(&config.domain)
        {
            return Err(ConfigError::OwnDomainInPeers(config.domain));
        }
        if config.provider_auth.peers.contains_key(&config.domain) {
            return Err(ConfigError::OwnDomainInPeers(config.domain));
        }
        if let Some(domain) = config
            .wire_profiles
            .keys()
            .find(|domain| !config.peers.contains_key(*domain))
        {
            return Err(ConfigError::WireProfileForUnknownPeer(domain.clone()));
        }
        // As `[wire_profiles]`: a typo would leave a peer meant to get
        // batches without them, silently.
        if let Some(domain) = config
            .fanout_batch
            .peers
            .iter()
            .find(|domain| !config.peers.contains_key(*domain))
        {
            return Err(ConfigError::FanoutBatchForUnknownPeer(domain.clone()));
        }
        if config.fanout_batch.max_messages == 0 {
            return Err(ConfigError::FanoutBatchLimit("max_messages"));
        }
        if !(1..=crate::http::MAX_BODY_LEN as u64).contains(&config.fanout_batch.max_bytes) {
            return Err(ConfigError::FanoutBatchLimit("max_bytes"));
        }
        if config.fanout_retry.breaker_failures == 0 {
            return Err(ConfigError::FanoutRetryZero("breaker_failures"));
        }
        if config.fanout_retry.budget_window_ms == 0 {
            return Err(ConfigError::FanoutRetryZero("budget_window_ms"));
        }
        // A typo here would mean "present no client certificate to that
        // peer", which is silent and looks exactly like the peer being
        // down — the failure bead mimid-75nk.14 is about. So it is a
        // refusal to start, as `[wire_profiles]` already is.
        if let Some(domain) = config
            .peer_tls
            .peers
            .keys()
            .find(|domain| !config.peers.contains_key(*domain))
        {
            return Err(ConfigError::PeerTlsForUnknownPeer(domain.clone()));
        }
        Ok(config)
    }
}

/// `[wire_profiles]` values: the encoding a peer speaks for the
/// messages mimi-protocol #190 extends and for §5.3's
/// `GroupInfoOption`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WireProfileSetting {
    /// protocol-07 as published.
    Draft07,
    /// protocol-07 with the #190 extension points (draft PR #220) and
    /// PR #203's `opaque payload<V>` GroupInfoOption arms.
    Extensions190,
    /// Haven's DIV-12: protocol-07 with only a length-prefixed partial
    /// GroupInfoOption, and no #190 extension dictionaries.
    #[serde(rename = "haven-div12")]
    HavenDiv12,
}

impl From<WireProfileSetting> for mimi_protocol::WireProfile {
    fn from(setting: WireProfileSetting) -> Self {
        match setting {
            WireProfileSetting::Draft07 => Self::Draft07,
            WireProfileSetting::Extensions190 => Self::Extensions190,
            WireProfileSetting::HavenDiv12 => Self::HavenDiv12,
        }
    }
}

/// An error loading the configuration file.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read config file {}", path.display())]
    Read {
        /// The path that was being read.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not a valid configuration.
    #[error("invalid config file")]
    Parse(#[from] toml::de::Error),
    /// The peer map, the provider authentication peers or
    /// `[admission] blocked_peers` contains this provider's own domain.
    #[error("peer map lists the provider's own domain {0}")]
    OwnDomainInPeers(Domain),
    /// `[wire_profiles]` names a domain that is not in `peers`.
    #[error("wire_profiles names {0}, which is not a configured peer")]
    WireProfileForUnknownPeer(Domain),
    /// `[fanout_batch] peers` names a domain that is not in `peers`.
    #[error("fanout_batch.peers names {0}, which is not a configured peer")]
    FanoutBatchForUnknownPeer(Domain),
    /// A `[fanout_batch]` limit is out of range: `max_messages` 0, or
    /// `max_bytes` 0 or over [`crate::http::MAX_BODY_LEN`].
    #[error(
        "fanout_batch.{0} is out of range: max_messages at least 1, max_bytes from 1 to {max}",
        max = crate::http::MAX_BODY_LEN
    )]
    FanoutBatchLimit(&'static str),
    /// A `[fanout_retry]` value that must be at least 1 is 0:
    /// `breaker_failures` or `budget_window_ms`.
    #[error("fanout_retry.{0} must be at least 1")]
    FanoutRetryZero(&'static str),
    /// `[peer_tls.peers]` names a domain that is not in `peers`.
    #[error("peer_tls.peers names {0}, which is not a configured peer")]
    PeerTlsForUnknownPeer(Domain),
    /// `blob_lifetime_secs` is under RFC 8620 §6's one hour.
    #[error(
        "blob_lifetime_secs = {0} is under {min}: RFC 8620 §6 keeps a blob at least an hour",
        min = crate::store::MIN_BLOB_LIFETIME_SECS
    )]
    BlobLifetimeTooShort(u64),
    /// `message_retention_secs` is under
    /// [`crate::retention::MIN_MESSAGE_RETENTION_SECS`].
    #[error(
        "message_retention_secs = {0} is under {min}; use \"unlimited\" to keep messages",
        min = crate::retention::MIN_MESSAGE_RETENTION_SECS
    )]
    MessageRetentionTooShort(u64),
    /// `client_idle_unbind_secs` is under
    /// [`crate::client_idle::MIN_CLIENT_IDLE_SECS`].
    #[error(
        "client_idle_unbind_secs = {0} is under {min}; use \"unlimited\" to keep idle clients",
        min = crate::client_idle::MIN_CLIENT_IDLE_SECS
    )]
    ClientIdleTooShort(u64),
    /// `[fanout_outbox] max_rows` is 0, which would shed every fanout to
    /// a peer.
    #[error("fanout_outbox.max_rows = 0 would queue nothing for any peer; it must be at least 1")]
    FanoutOutboxMaxRowsZero,
    /// An `[admission]` count or `retry_after_s` is 0, which would refuse
    /// every request (decision mimid-1wgh.361).
    #[error("admission.{0} = 0 would refuse every request; it must be at least 1")]
    AdmissionZero(&'static str),
    /// An `[admission.accounts]` key is not a user URI of this server's
    /// domain: no local account could have it.
    #[error("admission.accounts names {0:?}, which is not a user of this domain")]
    AdmissionAccountNotLocal(String),
    /// `[fanout_outbox] max_bytes` is under
    /// [`crate::store::MIN_OUTBOX_MAX_BYTES`].
    #[error(
        "fanout_outbox.max_bytes = {0} is under {min}, the largest request body the server takes",
        min = crate::store::MIN_OUTBOX_MAX_BYTES
    )]
    FanoutOutboxMaxBytesTooSmall(u64),
    /// `[fanout_outbox] warn_percent` is 0, which would warn of every
    /// destination with a row queued, or over 100, which would never
    /// warn.
    #[error("fanout_outbox.warn_percent = {0} must be from 1 to 100")]
    FanoutOutboxWarnPercent(u8),
}

/// A lowercase DNS domain name.
///
/// Uppercase is rejected rather than folded, so the peer map cannot hold two
/// keys that name the same domain.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Domain(String);

impl Domain {
    /// Returns the domain as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Domain {
    type Error = InvalidDomain;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let label_ok = |label: &str| {
            (1..=MAX_LABEL_LEN).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        if (1..=MAX_DOMAIN_LEN).contains(&s.len()) && s.split('.').all(label_ok) {
            Ok(Self(s))
        } else {
            Err(InvalidDomain(s))
        }
    }
}

/// A string that is not a valid lowercase domain name.
#[derive(Debug, thiserror::Error)]
#[error("invalid domain {0:?}: expected lowercase ASCII DNS labels")]
pub struct InvalidDomain(String);

/// An absolute `http` or `https` URL with a host and no path, query or
/// user info, stored without a trailing slash.
///
/// `http` is accepted because TLS is terminated in front of mimid and tests
/// run without certificates (decision mimid-1wgh.34).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct BaseUrl(String);

impl fmt::Display for BaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for BaseUrl {
    type Error = InvalidBaseUrl;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let uri: Uri = s.parse().map_err(|_| InvalidBaseUrl(s.clone()))?;
        let scheme_ok = matches!(uri.scheme_str(), Some("http" | "https"));
        let path_ok = uri.path_and_query().is_none_or(|pq| pq.as_str() == "/");
        match (uri.scheme_str(), uri.authority()) {
            (Some(scheme), Some(authority))
                if scheme_ok && path_ok && !authority.as_str().contains('@') =>
            {
                Ok(Self(format!("{scheme}://{authority}")))
            }
            _ => Err(InvalidBaseUrl(s)),
        }
    }
}

/// A string that is not a valid base URL.
#[derive(Debug, thiserror::Error)]
#[error("invalid base URL {0:?}: expected http(s)://host[:port] with no path")]
pub struct InvalidBaseUrl(String);

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
        domain = "a.example"
        listen = "127.0.0.1:8080"
        base_url = "https://mimi.a.example/"
        database = "/var/lib/mimid/mimid.sqlite"

        [peers]
        "b.example" = "http://127.0.0.1:9080"
        "c.example" = "https://mimi.c.example:8443"
    "#;

    fn domain(s: &str) -> Domain {
        Domain(s.to_owned())
    }

    fn base(s: &str) -> BaseUrl {
        BaseUrl(s.to_owned())
    }

    /// Parses `VALID` with one line replaced, for rejection tests.
    fn parse_with(from: &str, to: &str) -> Result<Config, ConfigError> {
        assert!(VALID.contains(from), "test bug: {from:?} not in VALID");
        Config::parse(&VALID.replace(from, to))
    }

    #[test]
    fn parses_valid_config() {
        let config = Config::parse(VALID).unwrap();
        let expected = Config {
            domain: domain("a.example"),
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            base_url: base("https://mimi.a.example"),
            database: PathBuf::from("/var/lib/mimid/mimid.sqlite"),
            allow_world_access_to_state: false,
            peers: BTreeMap::from([
                (domain("b.example"), base("http://127.0.0.1:9080")),
                (domain("c.example"), base("https://mimi.c.example:8443")),
            ]),
            max_key_packages: 97,
            reuse_last_resort_key_packages: false,
            local_listen: None,
            local_token: None,
            require_franking: false,
            require_room_policy: true,
            unfranked_peers: Vec::new(),
            franking: crate::peer_posture::FrankingConfig::default(),
            peer_clock_tolerance_secs: 5,
            max_name_octets: 1024,
            max_description_octets: 4096,
            max_uri_octets: 2048,
            provider_auth: crate::provider_auth::ProviderAuthConfig::default(),
            tls: None,
            trusted_proxy: None,
            peer_tls: crate::tls::PeerTlsConfig::default(),
            wire_profiles: BTreeMap::new(),
            telemetry: None,
            did_webvh: mimi_mls::mls_didwebvh::CodePoints::DEFAULT,
            blob_lifetime_secs: 30 * 24 * 3600,
            message_retention_secs: crate::retention::MessageRetention::default(),
            catch_up_probe_secs: crate::follower::DEFAULT_CATCH_UP_PROBE_SECS,
            client_idle_unbind_secs: crate::client_idle::ClientIdle::default(),
            key_material_rate: default_key_material_rate(),
            inbound_key_material_rate: default_inbound_key_material_rate(),
            fanout_outbox: FanoutOutbox::default(),
            admission: Admission::default(),
            fanout_batch: FanoutBatch::default(),
            fanout_retry: FanoutRetry::default(),
        };
        assert_eq!(config, expected);
    }

    #[test]
    fn allow_world_access_to_state_is_off_unless_set() {
        assert!(!Config::parse(VALID).unwrap().allow_world_access_to_state);
        for (value, expected) in [("true", true), ("false", false)] {
            let config =
                Config::parse(&format!("allow_world_access_to_state = {value}\n{VALID}")).unwrap();
            assert_eq!(config.allow_world_access_to_state, expected);
        }
    }

    #[test]
    fn reuse_last_resort_key_packages_is_off_unless_set() {
        assert!(!Config::parse(VALID).unwrap().reuse_last_resort_key_packages);
        for (value, expected) in [("true", true), ("false", false)] {
            let config = Config::parse(&format!(
                "reuse_last_resort_key_packages = {value}\n{VALID}"
            ))
            .unwrap();
            assert_eq!(config.reuse_last_resort_key_packages, expected, "{value}");
        }
    }

    #[test]
    fn did_webvh_code_points_parse_and_collisions_are_refused() {
        let config = Config::parse(&format!(
            "{VALID}\n[did_webvh]\ncredential_type = 0xf008\nheads_component = 0xf014\n"
        ))
        .unwrap();
        assert_eq!(config.did_webvh.credential_type(), 0xf008);
        assert_eq!(config.did_webvh.heads_component(), 0xf014);
        for table in [
            // basic, and the app_components component.
            "credential_type = 0x0001\nheads_component = 0xf013",
            "credential_type = 0xf013\nheads_component = 0x0001",
            // 65536 is not a u16.
            "credential_type = 65536\nheads_component = 0xf013",
            "credential_type = 0xf013",
            // The extension form's setting is gone (bead mimid-1wgh.4.81.34).
            "credential_type = 0xf013\nheads_extension_type = 0x0013",
        ] {
            let err = Config::parse(&format!("{VALID}\n[did_webvh]\n{table}\n")).unwrap_err();
            assert!(matches!(err, ConfigError::Parse(_)), "{table}: {err:?}");
        }
    }

    #[test]
    fn wire_profiles_parse_and_must_name_a_peer() {
        // VALID's [peers] table is last, so the profiles table follows it.
        let config = Config::parse(&format!(
            "{VALID}\n[wire_profiles]\n\"b.example\" = \"extensions190\"\n"
        ))
        .unwrap();
        assert_eq!(
            config.wire_profiles[&domain("b.example")],
            WireProfileSetting::Extensions190
        );
        assert_eq!(
            mimi_protocol::WireProfile::from(WireProfileSetting::Draft07),
            mimi_protocol::WireProfile::Draft07
        );
        let haven = Config::parse(&format!(
            "{VALID}\n[wire_profiles]\n\"b.example\" = \"haven-div12\"\n"
        ))
        .unwrap();
        assert_eq!(
            haven.wire_profiles[&domain("b.example")],
            WireProfileSetting::HavenDiv12
        );
        assert_eq!(
            mimi_protocol::WireProfile::from(WireProfileSetting::HavenDiv12),
            mimi_protocol::WireProfile::HavenDiv12
        );
        let unknown = format!("{VALID}\n[wire_profiles]\n\"z.example\" = \"draft07\"\n");
        assert!(matches!(
            Config::parse(&unknown),
            Err(ConfigError::WireProfileForUnknownPeer(d)) if d.as_str() == "z.example"
        ));
        let bad = format!("{VALID}\n[wire_profiles]\n\"b.example\" = \"draft08\"\n");
        assert!(Config::parse(&bad).is_err());
    }

    /// Decision mimid-1wgh.366: `[fanout_retry]` defaults to the named
    /// constants, takes each key alone, and refuses a breaker or a
    /// budget window of 0.
    #[test]
    fn fanout_retry_defaults_overrides_and_zeros() {
        let config = Config::parse(VALID).unwrap();
        assert_eq!(
            config.fanout_retry.policy(),
            crate::hub::fanout::RetryPolicy {
                breaker_failures: 3,
                budget_percent: 10,
                budget_min_retries: 10,
                budget_window_ms: 60_000,
            }
        );
        let config = Config::parse(&format!(
            "{VALID}\n[fanout_retry]\nbreaker_failures = 5\nbudget_percent = 0\n"
        ))
        .unwrap();
        let policy = config.fanout_retry.policy();
        assert_eq!(policy.breaker_failures, 5);
        assert_eq!(policy.budget_percent, 0);
        assert_eq!(policy.budget_min_retries, 10);
        for key in ["breaker_failures", "budget_window_ms"] {
            assert!(
                matches!(
                    Config::parse(&format!("{VALID}\n[fanout_retry]\n{key} = 0\n")),
                    Err(ConfigError::FanoutRetryZero(k)) if k == key
                ),
                "{key}"
            );
        }
        assert!(Config::parse(&format!("{VALID}\n[fanout_retry]\nbreaker = 1\n")).is_err());
    }

    /// Decision mimid-1wgh.363: no peer gets batches unless named, a
    /// named one must be a peer, and the limits stay within what a mimid
    /// peer takes.
    #[test]
    fn fanout_batch_is_off_for_peers_unless_named() {
        let config = Config::parse(VALID).unwrap();
        assert!(config.fanout_batch.peers.is_empty());
        assert_eq!(
            config.fanout_batch.batching().limits,
            crate::hub::fanout::BatchLimits::default()
        );
        let config = Config::parse(&format!(
            "{VALID}\n[fanout_batch]\npeers = [\"b.example\"]\nmax_messages = 8\n"
        ))
        .unwrap();
        let batching = config.fanout_batch.batching();
        assert!(batching.peers.contains(&domain("b.example")));
        assert_eq!(batching.limits.max_messages, 8);
        assert_eq!(
            batching.limits.max_bytes,
            crate::hub::fanout::DEFAULT_BATCH_MAX_BYTES
        );
        let unknown = format!("{VALID}\n[fanout_batch]\npeers = [\"z.example\"]\n");
        assert!(matches!(
            Config::parse(&unknown),
            Err(ConfigError::FanoutBatchForUnknownPeer(d)) if d.as_str() == "z.example"
        ));
        let max = crate::http::MAX_BODY_LEN;
        for (table, key) in [
            ("max_messages = 0", "max_messages"),
            ("max_bytes = 0", "max_bytes"),
            (&*format!("max_bytes = {}", max + 1), "max_bytes"),
        ] {
            assert!(
                matches!(
                    Config::parse(&format!("{VALID}\n[fanout_batch]\n{table}\n")),
                    Err(ConfigError::FanoutBatchLimit(k)) if k == key
                ),
                "{table}"
            );
        }
        assert!(Config::parse(&format!("{VALID}\n[fanout_batch]\nmax_bytes = {max}\n")).is_ok());
    }

    #[test]
    fn peer_tls_parses() {
        let config = Config::parse(&format!(
            "{VALID}\n[peer_tls]\nroots = [\"/etc/r.pem\"]\n\
             [peer_tls.identity]\ncert = \"/etc/c.pem\"\nkey = \"/etc/k.pem\"\n"
        ))
        .unwrap();
        assert_eq!(config.peer_tls.roots, [PathBuf::from("/etc/r.pem")]);
        let identity = config.peer_tls.identity.clone().unwrap();
        assert_eq!(identity.cert, PathBuf::from("/etc/c.pem"));
        assert_eq!(identity.key, PathBuf::from("/etc/k.pem"));
        assert_eq!(
            Config::parse(VALID).unwrap().peer_tls,
            crate::tls::PeerTlsConfig::default()
        );
        // The identity goes only to the peers that ask (bead
        // mimid-75nk.14), so the per-peer table is what decides.
        assert!(config.peer_tls.presenting_to().is_empty());
        let asked = Config::parse(&format!(
            "{VALID}\n[peer_tls.identity]\ncert = \"/etc/c.pem\"\nkey = \"/etc/k.pem\"\n\
             [peer_tls.peers.\"b.example\"]\nclient_certificate = true\n"
        ))
        .unwrap();
        assert_eq!(asked.peer_tls.presenting_to(), [&domain("b.example")]);
        // A typo in the domain would silently mean "no certificate", so
        // it is a refusal to start, as `[wire_profiles]` already is.
        let unknown =
            format!("{VALID}\n[peer_tls.peers.\"z.example\"]\nclient_certificate = true\n");
        assert!(matches!(
            Config::parse(&unknown),
            Err(ConfigError::PeerTlsForUnknownPeer(domain)) if domain.as_str() == "z.example"
        ));
    }

    #[test]
    fn provider_auth_parses_and_refuses_the_own_domain() {
        // A table after [peers] would be read as a peer, so it goes last.
        let key = "JrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=";
        let text = format!(
            "{VALID}\n[provider_auth]\nmode = \"observe\"\nselector = \"s1\"\n\
             dns_keys = false\ndane = false\nrequire_dnssec = true\ndns_servers = [\"1.1.1.1\", \"2606:4700:4700::1111\"]\n\
             pkix_anchors = [\"/etc/fed.pem\"]\n\
             [provider_auth.peers.\"b.example\"]\nmode = \"enforce\"\nkeys = {{ \"b1\" = \"{key}\" }}\n\
             pkix_anchors = [\"/etc/b.pem\"]\n"
        );
        let config = Config::parse(&text).unwrap();
        let auth = &config.provider_auth;
        assert_eq!(auth.mode, crate::provider_auth::AuthMode::Observe);
        assert_eq!(auth.selector, "s1");
        assert!(!auth.dns_keys && !auth.dane && auth.require_dnssec);
        assert!(
            Config::parse(VALID).unwrap().provider_auth.dane,
            "on by default"
        );
        assert_eq!(auth.dns_servers.len(), 2);
        let b = &auth.peers[&domain("b.example")];
        assert_eq!(b.mode, Some(crate::provider_auth::AuthMode::Enforce));
        assert!(b.keys.contains_key("b1"));
        assert_eq!(auth.pkix_anchors, [PathBuf::from("/etc/fed.pem")]);
        assert_eq!(b.pkix_anchors, [PathBuf::from("/etc/b.pem")]);

        let own = format!("{VALID}\n[provider_auth.peers.\"a.example\"]\nmode = \"observe\"\n");
        assert!(matches!(
            Config::parse(&own),
            Err(ConfigError::OwnDomainInPeers(d)) if d.as_str() == "a.example"
        ));
    }

    #[test]
    fn blob_lifetime_defaults_parses_and_has_a_floor() {
        let with =
            |line: &str| Config::parse(&VALID.replace("[peers]", &format!("{line}\n[peers]")));
        assert_eq!(
            Config::parse(VALID).unwrap().blob_lifetime_secs,
            30 * 24 * 3600
        );
        assert_eq!(
            with("blob_lifetime_secs = 3600")
                .unwrap()
                .blob_lifetime_secs,
            3600
        );
        assert!(matches!(
            with("blob_lifetime_secs = 3599"),
            Err(ConfigError::BlobLifetimeTooShort(3599))
        ));
        assert!(matches!(
            with("blob_lifetime_secs = 0"),
            Err(ConfigError::BlobLifetimeTooShort(0))
        ));
    }

    #[test]
    fn client_idle_defaults_to_ninety_days_parses_and_has_a_floor() {
        use crate::client_idle::ClientIdle;
        let with =
            |line: &str| Config::parse(&VALID.replace("[peers]", &format!("{line}\n[peers]")));
        assert_eq!(
            Config::parse(VALID).unwrap().client_idle_unbind_secs,
            ClientIdle::Seconds(7_776_000)
        );
        assert_eq!(
            with("client_idle_unbind_secs = 86400")
                .unwrap()
                .client_idle_unbind_secs,
            ClientIdle::Seconds(86_400)
        );
        assert_eq!(
            with("client_idle_unbind_secs = \"unlimited\"")
                .unwrap()
                .client_idle_unbind_secs,
            ClientIdle::Unlimited
        );
        assert!(matches!(
            with("client_idle_unbind_secs = 86399"),
            Err(ConfigError::ClientIdleTooShort(86_399))
        ));
        for bad in [
            "client_idle_unbind_secs = \"never\"",
            "client_idle_unbind_secs = -1",
        ] {
            assert!(matches!(with(bad), Err(ConfigError::Parse(_))), "{bad}");
        }
    }

    /// `[admission]` (decision mimid-1wgh.361): each key defaults on its
    /// own, an override is taken, and a zero count is refused.
    #[test]
    fn admission_defaults_overrides_and_zeros() {
        let with = |table: &str| Config::parse(&format!("{VALID}\n[admission]\n{table}\n"));
        assert_eq!(
            Config::parse(VALID).unwrap().admission.limits(),
            crate::admission::AdmissionLimits::default()
        );
        let limits = with("target_ms = 250\npeer_in_flight = 8")
            .unwrap()
            .admission
            .limits();
        assert_eq!(limits.target, std::time::Duration::from_millis(250));
        assert_eq!(limits.peer_in_flight, 8);
        assert_eq!(
            limits.interval,
            std::time::Duration::from_millis(crate::admission::DEFAULT_INTERVAL_MS)
        );
        assert!(matches!(
            with("room_waiting = 0"),
            Err(ConfigError::AdmissionZero("room_waiting"))
        ));
        assert!(with("bogus = 1").is_err());
        // Bead mimid-1wgh.6.95: the local accounts' queue and its places
        // by user.
        let admission =
            with("account_in_flight = 4\n[admission.accounts]\n\"mimi://a.example/u/bot\" = 64")
                .unwrap()
                .admission;
        assert_eq!(admission.limits().account_in_flight, 4);
        assert_eq!(admission.limits().account_waiting, None);
        assert_eq!(
            with("account_waiting = 64")
                .unwrap()
                .admission
                .limits()
                .account_waiting,
            Some(64)
        );
        assert_eq!(admission.accounts.get("mimi://a.example/u/bot"), Some(&64));
        assert!(matches!(
            with("account_waiting = 0"),
            Err(ConfigError::AdmissionZero("account_waiting"))
        ));
        assert!(matches!(
            with("[admission.accounts]\n\"mimi://a.example/u/bot\" = 0"),
            Err(ConfigError::AdmissionZero("accounts"))
        ));
        assert!(matches!(
            with("[admission.accounts]\n\"mimi://b.example/u/bot\" = 8"),
            Err(ConfigError::AdmissionAccountNotLocal(_))
        ));
        // Bead mimid-1wgh.6.92: the limits by source, the boxed peers'
        // connections and the blocked providers.
        assert_eq!(
            Config::parse(VALID).unwrap().admission.connection_limits(),
            crate::connections::ConnectionLimits::default()
        );
        let admission = with(
            "source_connections = 16\nhandshake_window_ms = 500\nblocked_peers = [\"evil.example\"]",
        )
        .unwrap()
        .admission;
        let limits = admission.connection_limits();
        assert_eq!(limits.source_connections, 16);
        assert_eq!(
            limits.handshake_window,
            std::time::Duration::from_millis(500)
        );
        assert_eq!(
            limits.source_bodies,
            crate::connections::DEFAULT_SOURCE_BODIES
        );
        assert!(admission.blocked().contains("evil.example"));
        for key in [
            "source_connections",
            "source_handshakes",
            "handshake_window_ms",
            "source_bodies",
            "boxed_peer_connections",
        ] {
            assert!(
                matches!(with(&format!("{key} = 0")), Err(ConfigError::AdmissionZero(k)) if k == key),
                "{key}"
            );
        }
        assert!(matches!(
            with("blocked_peers = [\"a.example\"]"),
            Err(ConfigError::OwnDomainInPeers(_))
        ));
    }

    /// `[fanout_outbox]` (decision mimid-1wgh.360, bead
    /// mimid-1wgh.6.93): each key defaults on its own, a cap that could
    /// not hold one message is refused, and so is a warning threshold
    /// outside 1 to 100 percent.
    #[test]
    fn fanout_outbox_defaults_overrides_and_floors() {
        use crate::store::{MIN_OUTBOX_MAX_BYTES, OutboxLimits};
        let with = |table: &str| Config::parse(&format!("{VALID}\n[fanout_outbox]\n{table}\n"));
        assert_eq!(
            Config::parse(VALID).unwrap().fanout_outbox.limits(),
            OutboxLimits {
                max_rows: u64::MAX,
                max_bytes: u64::MAX,
                warn_percent: 80,
            },
            "no ceiling: the share of free space alone caps a queue"
        );
        assert_eq!(
            with("max_rows = 5").unwrap().fanout_outbox.limits(),
            OutboxLimits {
                max_rows: 5,
                max_bytes: u64::MAX,
                warn_percent: 80,
            }
        );
        let floor = format!("max_bytes = {MIN_OUTBOX_MAX_BYTES}");
        assert_eq!(
            with(&floor).unwrap().fanout_outbox.limits(),
            OutboxLimits {
                max_rows: u64::MAX,
                max_bytes: MIN_OUTBOX_MAX_BYTES,
                warn_percent: 80,
            }
        );
        for percent in [1_u8, 100] {
            assert_eq!(
                with(&format!("warn_percent = {percent}"))
                    .unwrap()
                    .fanout_outbox
                    .limits()
                    .warn_percent,
                percent
            );
        }
        for percent in [0_u8, 101, 255] {
            assert!(matches!(
                with(&format!("warn_percent = {percent}")),
                Err(ConfigError::FanoutOutboxWarnPercent(n)) if n == percent
            ));
        }
        for bad in [
            "warn_percent = 256",
            "warn_percent = -1",
            "warn_percent = 0.8",
        ] {
            assert!(matches!(with(bad), Err(ConfigError::Parse(_))), "{bad}");
        }
        assert!(matches!(
            with("max_rows = 0"),
            Err(ConfigError::FanoutOutboxMaxRowsZero)
        ));
        let under = MIN_OUTBOX_MAX_BYTES - 1;
        assert!(matches!(
            with(&format!("max_bytes = {under}")),
            Err(ConfigError::FanoutOutboxMaxBytesTooSmall(n)) if n == under
        ));
        for bad in ["max_rows = -1", "max_rows = \"many\"", "max_queue = 3"] {
            assert!(matches!(with(bad), Err(ConfigError::Parse(_))), "{bad}");
        }
    }

    #[test]
    fn message_retention_defaults_to_seven_days_parses_and_has_a_floor() {
        use crate::retention::MessageRetention;
        let with =
            |line: &str| Config::parse(&VALID.replace("[peers]", &format!("{line}\n[peers]")));
        assert_eq!(
            Config::parse(VALID).unwrap().message_retention_secs,
            MessageRetention::Seconds(604_800)
        );
        assert_eq!(
            with("message_retention_secs = 3600")
                .unwrap()
                .message_retention_secs,
            MessageRetention::Seconds(3600)
        );
        assert_eq!(
            with("message_retention_secs = \"unlimited\"")
                .unwrap()
                .message_retention_secs,
            MessageRetention::Unlimited
        );
        assert_eq!(MessageRetention::Unlimited.seconds(), None);
        assert!(matches!(
            with("message_retention_secs = 3599"),
            Err(ConfigError::MessageRetentionTooShort(3599))
        ));
        for bad in [
            "message_retention_secs = \"forever\"",
            "message_retention_secs = -1",
            "message_retention_secs = 1.5",
        ] {
            assert!(matches!(with(bad), Err(ConfigError::Parse(_))), "{bad}");
        }
    }

    #[test]
    fn key_material_rate_defaults_parses_and_turns_off() {
        let with = |table: &str| Config::parse(&format!("{VALID}\n[key_material_rate]\n{table}\n"));
        let default = Config::parse(VALID).unwrap().key_material_rate;
        assert_eq!(
            default.limit(),
            Some(crate::stream::rate::DEFAULT_KEY_MATERIAL_LIMIT)
        );
        let set = with("burst = 5\nrefill_ms = 200")
            .unwrap()
            .key_material_rate;
        assert_eq!(
            set.limit(),
            Some(crate::stream::rate::RateLimit {
                burst: 5,
                refill_ms: 200
            })
        );
        assert_eq!(
            with("burst = 0\nrefill_ms = 1")
                .unwrap()
                .key_material_rate
                .limit(),
            None
        );
        assert!(matches!(
            with("burst = 5\nrefill_ms = 200\nper = 1"),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn inbound_key_material_rate_defaults_overrides_and_turns_off() {
        use crate::follower::key_packages::{
            DEFAULT_INBOUND_KEY_MATERIAL_FROM_LIMIT, DEFAULT_INBOUND_KEY_MATERIAL_TARGET_LIMIT,
            InboundKeyMaterialLimits,
        };
        let with = |table: &str| {
            Config::parse(&format!("{VALID}\n[inbound_key_material_rate]\n{table}\n"))
        };
        let default = Config::parse(VALID).unwrap().inbound_key_material_rate;
        assert_eq!(default, InboundKeyMaterialRate::default());
        assert_eq!(
            default.limits(),
            InboundKeyMaterialLimits {
                per_target: Some(DEFAULT_INBOUND_KEY_MATERIAL_TARGET_LIMIT),
                per_from: Some(DEFAULT_INBOUND_KEY_MATERIAL_FROM_LIMIT),
            }
        );
        let set = with(concat!(
            "per_target_burst = 2\n",
            "per_target_refill_ms = 100\n",
            "per_from_burst = 3\n",
            "per_from_refill_ms = 200",
        ))
        .unwrap()
        .inbound_key_material_rate;
        assert_eq!(
            set.limits(),
            InboundKeyMaterialLimits {
                per_target: Some(crate::stream::rate::RateLimit {
                    burst: 2,
                    refill_ms: 100,
                }),
                per_from: Some(crate::stream::rate::RateLimit {
                    burst: 3,
                    refill_ms: 200,
                }),
            }
        );
        assert_eq!(
            with("per_target_burst = 0\nper_from_burst = 0")
                .unwrap()
                .inbound_key_material_rate
                .limits(),
            InboundKeyMaterialLimits::UNLIMITED
        );
        assert!(matches!(with("per_target = 1"), Err(ConfigError::Parse(_))));
    }

    #[test]
    fn peer_clock_tolerance_parses() {
        let text = VALID.replace("[peers]", "peer_clock_tolerance_secs = 30\n[peers]");
        assert_eq!(Config::parse(&text).unwrap().peer_clock_tolerance_secs, 30);
    }

    #[test]
    fn local_listen_is_optional_and_parses() {
        // A top-level key, so it goes before the [peers] table.
        let text = VALID.replace("[peers]", "local_listen = \"127.0.0.1:9099\"\n[peers]");
        let config = Config::parse(&text).unwrap();
        assert_eq!(
            config.local_listen,
            Some(SocketAddr::from(([127, 0, 0, 1], 9099)))
        );
    }

    #[test]
    fn local_token_is_optional_long_and_not_printed() {
        let token = "t".repeat(crate::local::MIN_LOCAL_TOKEN_LEN);
        let text = VALID.replace("[peers]", &format!("local_token = \"{token}\"\n[peers]"));
        let config = Config::parse(&text).unwrap();
        assert!(config.local_token.is_some());
        assert!(!format!("{config:?}").contains(&token));
        let short = VALID.replace("[peers]", "local_token = \"short\"\n[peers]");
        assert!(Config::parse(&short).is_err());
    }

    #[test]
    /// Franking is off by default (decision mimid-1wgh.52); a room policy
    /// is required by default, and open rooms only by the operator's
    /// choice (bead mimid-jf20).
    fn requirements_default_and_parse() {
        let config = Config::parse(VALID).unwrap();
        assert!(!config.require_franking);
        assert!(config.require_room_policy);
        let text = VALID.replace(
            "[peers]",
            "require_franking = true\nrequire_room_policy = false\n[peers]",
        );
        let config = Config::parse(&text).unwrap();
        assert!(config.require_franking);
        assert!(!config.require_room_policy);
    }

    /// Mark's choice of default (mimid-1wgh.11.2): 97.
    #[test]
    fn max_key_packages_defaults_when_absent() {
        assert!(!VALID.contains("max_key_packages"));
        assert_eq!(Config::parse(VALID).unwrap().max_key_packages, 97);
    }

    #[test]
    fn max_key_packages_is_parsed() {
        let config = parse_with("[peers]", "max_key_packages = 5\n[peers]").unwrap();
        assert_eq!(config.max_key_packages, 5);
        let err = parse_with("[peers]", "max_key_packages = -1\n[peers]").unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err:?}");
    }

    #[test]
    fn peers_table_is_optional() {
        let text = VALID.split("[peers]").next().unwrap();
        assert!(Config::parse(text).unwrap().peers.is_empty());
    }

    #[test]
    fn rejects_unknown_top_level_field() {
        let err = parse_with("[peers]", "tls = true\n[peers]").unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err:?}");
    }

    /// The live stream is always served (decision mimid-1wgh.177): a
    /// configuration that still switches it is refused, naming the key,
    /// rather than read as if the switch did something.
    #[test]
    fn rejects_the_removed_live_stream_switch() {
        for value in ["true", "false"] {
            let err =
                parse_with("[peers]", &format!("live_stream = {value}\n[peers]")).unwrap_err();
            assert!(matches!(err, ConfigError::Parse(_)), "{err:?}");
            let source = std::error::Error::source(&err).map(ToString::to_string);
            assert!(
                source.as_deref().is_some_and(|s| s.contains("live_stream")),
                "{err:?}"
            );
        }
    }

    #[test]
    fn rejects_missing_field() {
        let err = parse_with(r#"listen = "127.0.0.1:8080""#, "").unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err:?}");
    }

    #[test]
    fn rejects_malformed_listen_address() {
        let err = parse_with("127.0.0.1:8080", "localhost").unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err:?}");
    }

    #[test]
    fn rejects_malformed_peer_entries() {
        let bad_lines = [
            r#""b.example" = 9080"#,
            r#""b.example" = { url = "http://127.0.0.1:9080" }"#,
            r#""b.example" = "127.0.0.1:9080""#,
            r#""b.example" = "ftp://127.0.0.1:9080""#,
            r#""b.example" = "http://127.0.0.1:9080/mimi""#,
            r#""b.example" = "http://127.0.0.1:9080/?x=1""#,
            r#""b.example" = "http://user@127.0.0.1:9080""#,
            r#""b.example" = "http://""#,
            r#""b.example" = """#,
            r#""B.example" = "http://127.0.0.1:9080""#,
            r#""b..example" = "http://127.0.0.1:9080""#,
            r#""-b.example" = "http://127.0.0.1:9080""#,
            r#""b.example-" = "http://127.0.0.1:9080""#,
            r#""b_x.example" = "http://127.0.0.1:9080""#,
            r#""b.example." = "http://127.0.0.1:9080""#,
            r#""b.ex\u0000ample" = "http://127.0.0.1:9080""#,
            r#""b.exämple" = "http://127.0.0.1:9080""#,
            r#""" = "http://127.0.0.1:9080""#,
        ];
        for line in bad_lines {
            let err = parse_with(r#""b.example" = "http://127.0.0.1:9080""#, line).unwrap_err();
            assert!(matches!(err, ConfigError::Parse(_)), "{line}: {err:?}");
        }
    }

    #[test]
    fn rejects_duplicate_peer() {
        let err = parse_with(
            r#""c.example" = "https://mimi.c.example:8443""#,
            r#""b.example" = "https://mimi.c.example:8443""#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err:?}");
    }

    #[test]
    fn rejects_own_domain_in_peers() {
        let err = parse_with(r#""b.example" ="#, r#""a.example" ="#).unwrap_err();
        assert!(
            matches!(&err, ConfigError::OwnDomainInPeers(d) if d.as_str() == "a.example"),
            "{err:?}"
        );
    }

    #[test]
    fn domain_length_limits() {
        let label = "a".repeat(MAX_LABEL_LEN);
        assert!(Domain::try_from(format!("{label}.example")).is_ok());
        assert!(Domain::try_from(format!("a{label}.example")).is_err());

        let at_limit = [label.as_str(); 4].join(".")[..MAX_DOMAIN_LEN].to_owned();
        assert_eq!(at_limit.len(), MAX_DOMAIN_LEN);
        assert!(Domain::try_from(at_limit.clone()).is_ok());
        assert!(Domain::try_from(format!("{at_limit}a")).is_err());
    }

    #[test]
    fn rejects_bad_own_domain_and_base_url() {
        let err =
            parse_with(r#"domain = "a.example""#, r#"domain = "mimi://a.example""#).unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err:?}");
        let err = parse_with("https://mimi.a.example/", "https://mimi.a.example/v1").unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err:?}");
    }

    #[test]
    fn load_reports_missing_file() {
        let err = Config::load(Path::new("/nonexistent/mimid.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Read { .. }), "{err:?}");
    }
}
