//! The daemon's TOML configuration file.
//!
//! ```toml
//! server_url = "https://mimi.a.example"   # the user's mimid server
//! user_uri = "mimi://a.example/u/alice"
//! token_file = "/home/alice/.config/mimid-agent/server-token"
//! state_dir = "/home/alice/.local/state/mimid-agent"
//! allow_world_access_to_state = false     # optional; true opens state others can read
//! listen = "127.0.0.1:8484"               # loopback only; optional with [irc]
//! sync_interval_ms = 30000                # optional; the fallback poll
//! key_packages = 10                       # optional
//! invites = "from-allowed"                # optional: "any", "never"
//! allowed_origins = ["http://localhost:5173"]  # optional CORS origins
//! full_tree_hubs = ["mimi.hub.example"]   # optional; see below
//! creating_expiry_secs = 86400            # optional; a legacy Room/create
//!                                         # with no retryable request
//! blob_quota_bytes = 268435456            # optional; unreferenced uploads kept,
//! blob_quota_count = 256                  # optional; each user's share
//! connections_per_user = 16               # optional; IRC connections and
//!                                         # JMAP streams one user may hold
//!
//! [server_tls]                            # optional
//! roots = ["/etc/mimid-agent/server-ca.pem"]  # CAs for server_url's certificate
//!
//! [jmap]                                  # optional
//! enabled = true                          # the default
//! listen_tls = "192.168.1.2:8448"          # optional; needs [tls]
//!
//! [irc]                                   # optional; absent means no IRC
//! listen = "127.0.0.1:6667"               # the default; any address allowed
//! listen_tls = "192.168.1.2:6697"          # optional; needs [tls]
//! server_name = "mimid.invalid"           # the default
//!
//! [tls]                                   # needed by any listen_tls
//! source = "files"                        # or "acme", "local-ca"
//! names = ["chat.example.org"]            # the first is what setup prints
//! [tls.files]
//! cert = "/etc/ssl/chat/fullchain.pem"
//! key = "/etc/ssl/chat/key.pem"
//!
//! [self_room]                             # optional
//! enabled = true                          # the default
//! share_reads = false                     # the default; see below
//!
//! [frontend]                              # optional; every transport off by default
//! enabled = true                          # the Unix socket
//! path = "/run/user/1000/mimid/fe.sock"   # optional; default <state_dir>/frontend.sock
//! listen = "127.0.0.1:8486"               # optional plain TCP; loopback only
//! listen_tls = "192.168.1.2:8487"          # optional TLS; needs [tls]
//! websocket = "192.168.1.2:8488"           # optional; /mimid/frontend over TLS; needs [tls]
//!
//! [provider]                              # optional; for `users add` and `remove`
//! admin = "127.0.0.1:8081"                # the hub's local_listen; loopback only
//! admin_token_file = "/etc/mimid-agent/hub-local-token"  # optional; its local_token
//!
//! [telemetry]                             # optional; nothing is exported without it
//! endpoint = "http://127.0.0.1:4318"      # the collector's OTLP/HTTP base URL
//!
//! [did_webvh]                             # optional; see below
//! support = true                          # the default
//! credential_type = 0xf013                # the default
//! heads_component = 0xf013                # the default
//! log_file = "/home/alice/.config/mimid-agent/did.jsonl"
//! witness_file = "/home/alice/.config/mimid-agent/did-witness.json"
//!
//! [x509]                                  # optional; absent means no x509
//! anchors = ["/etc/mimid-agent/messaging-root.pem"]
//! intermediates = ["/etc/mimid-agent/messaging-ca.pem"]  # optional
//! ```
//!
//! `[x509]` turns on the `x509` credential of RFC 9420 §5.3
//! (`mimid_agent_core::x509`): `anchors` are PEM files of the CA
//! certificates other members' certificate chains must lead to, and
//! `intermediates` PEM files of CA certificates a chain may leave out. With
//! at least one anchor the agent lists `x509` in its leaves, refuses to
//! invite a user whose X.509 KeyPackage does not validate, and reports a
//! member whose certificate does not validate, or has expired, as a
//! notice in the room; the member stays (decisions mimid-1wgh.189,
//! mimid-1wgh.190). Without the table, or with no anchors, it does none
//! of that and lists no `x509`. Certificates are not checked for
//! revocation (decision mimid-1wgh.188). The files are read at start.
//!
//! `[did_webvh]` configures draft-atwood-mls-didwebvh-credential
//! (`mimid_agent_core::DidWebvhConfig`). The agent uses a BasicCredential
//! unless `log_file` is set: then, at every start, it takes that log from
//! the user's controller as its credential if it is newer than the one it
//! holds, and offers it to its rooms; while it runs, it takes the file
//! again whenever it changes (see the `didwebvh` module, which also has an
//! endpoint to hand it a log). The log must list the device's
//! signature key and the user's URI in `alsoKnownAs`. `support` (default
//! true) lets a BasicCredential agent share rooms with `did_webvh` users.
//! The credential type and the `app_data_dictionary` component that
//! carries the record both default to -01's interim private-use 0xf013
//! (decisions mimid-1wgh.4.81.33, mimid-1wgh.4.81.35), until IANA assigns
//! them. An agent built before that default sends credential type 0x0008;
//! it and this one interoperate only if one is configured with the
//! other's value. The extension form's `heads_extension_type` is
//! gone and is refused as an unknown field.
//!
//! `[telemetry]` names an OpenTelemetry collector for this agent's spans,
//! log records and metrics, with the keys and defaults docs/operating.md
//! documents for the server (`mimid_telemetry::TelemetryConfig`). Without
//! the table nothing is exported. `service.instance.id` is `user_uri`, so
//! a collector holding several agents can tell them apart; a user who
//! does not want their URI in a collector leaves the table out.
//!
//! `full_tree_hubs` lists the provider domains of hubs whose rooms get the
//! full ratchet tree with every Commit, for a hub that does not rebuild the
//! tree from the Commits it sees. Others get `distributionService`, the
//! default (`mimid_agent_core::AgentConfig::full_tree_hubs`).
//!
//! `creating_expiry_secs` is how long a legacy room whose Room/create
//! outbox entry is gone is kept when a Chat list fetched in the same pass
//! has no bound Chat for it and nothing else has happened in it (bead
//! mimid-hehk.269). It defaults to 86400 (24 hours), and 0 is allowed:
//! the first pass with a fresh list after its creating time is known
//! gives it up. A room with a message or another outbox entry is kept
//! whatever its age. A Room/create whose outbox entry still exists is
//! retried and is never expired by this timer. The value must fit the
//! agent's millisecond clock, at most [`MAX_CREATING_EXPIRY_SECS`].
//! INVENTED, NOT FROM SPEC.
//!
//! `[franking]` sets how an unfranked message in a room that requires
//! franking is treated, by the domain of its authenticated sender
//! (docs/design/peer-posture.md §4, §7; decision mimid-1wgh.371):
//! `default` is `learn` (shown, unverified, until that domain is seen
//! franking, then discarded as a downgrade), `require` (discarded) or
//! `allow` (shown); `[franking.peers."<domain>"] mode` sets one domain's.
//! `unfranked_from`, the stopgap of bead mimid-dcha, is read for one
//! release as `mode = "allow"` for each listed domain that `[franking]`
//! does not name, with a warning at start. INVENTED, NOT FROM SPEC.
//!
//! `blob_quota_bytes` and `blob_quota_count` bound the uploads no stored
//! Message names yet (RFC 8620 §6's quota of unreferenced blobs; decision
//! mimid-1wgh.68), as each user's share: an upload that would take the
//! user's own past either is refused, and the blob directory's total is
//! the share times the users running, computed while running, past which
//! an upload deletes the oldest unreferenced blobs older than an hour
//! first, or is refused (bead mimid-hehk.292; docs/design/
//! multi-user-agent.md §7). They default to
//! `mimid_agent_jmap::MAX_UNREFERENCED_BLOB_BYTES` and
//! `MAX_UNREFERENCED_BLOBS`.
//!
//! The agent reaches its server over the live stream at
//! `<server_url>/mimid/live` (docs/design/binary-live-stream.md; decision
//! mimid-1wgh.177), the only protocol between them, and syncs as soon as
//! the stream delivers something. `sync_interval_ms` is only the
//! fallback: the agent also syncs after that many milliseconds without a
//! sync. A stream that ends or is refused is opened again by the sync a
//! delay wakes: 1 s after the loss, doubling to 60 s while the stream
//! stays down, back to 1 s once a connection the server spoke on is lost
//! (`mimid_agent_core::RETRY_MIN`, `RETRY_MAX`). Any sync in between, the
//! fallback poll's or one a front end's write wakes, opens it too. The
//! default, [`DEFAULT_SYNC_INTERVAL_MS`], is 30 s; at least
//! [`MIN_SYNC_INTERVAL_MS`] is accepted. There is no `binding` key any
//! more: a file that still has one is refused as having an unknown key.
//!
//! `token_file` holds the user's bearer token at `server_url`, as issued by
//! the server (`mimid admin ... token`); surrounding whitespace is ignored.
//!
//! `user_uri` and `token_file` name the agent's one user. Left out, both
//! of them, the agent runs every enabled user of its database's `users`
//! table instead, each with the live-stream token in its row
//! (docs/design/multi-user-agent.md §5; [`Config::serves_table`]); the
//! users are enrolled into the table, not configured. Such an agent
//! refuses to start with no enabled user, and `[did_webvh] log_file`,
//! being one user's, needs `user_uri`.
//!
//! `[provider]` reaches this provider's hub through its loopback admin
//! API, for enrolment (docs/design/multi-user-agent.md §6; bead
//! mimid-vc8m.7.1): `mimid-agent <config> users add` creates the user's
//! account and live-stream token there. `admin` is the hub's
//! `local_listen`, a loopback address only, since the API is plain HTTP
//! and the agent and the hub share a host in this mode; `admin_token_file`
//! holds the hub's `local_token`, sent as a bearer token, for a hub that
//! requires one. The daemon reads neither. INVENTED, NOT FROM SPEC.
//!
//! `[server_tls] roots` lists PEM files of CA certificates trusted for the
//! certificate of an `https` `server_url`, in addition to the Web PKI
//! roots the agent trusts without it: for a server whose certificate a
//! private CA issued (bead mimid-9ebz; mimid-server's `[peer_tls] roots`
//! is the same for its peers). Each file holds one or more `CERTIFICATE`
//! blocks; one that cannot be read or holds none refuses the
//! configuration, naming the file. They are read at start.
//!
//! `allowed_origins` lists the web origins (RFC 6454 serializations:
//! lowercase `http` or `https`, a host, an optional port, no path) that may
//! call the endpoint from a browser (CORS); it defaults to none. `*` and
//! `null` are refused.
//!
//! `[jmap] listen_tls` adds an HTTPS listener for the JMAP endpoint on
//! any address the operator names, off by default (client-survey.md
//! decision S1; docs/design/frontend-auth.md §4.2, §5.3). It needs
//! `[tls]` and `enabled = true`, and serves the same routes as `listen`,
//! with the Session's URLs under the first `[tls] names` entry so that a
//! client reading the Session over TLS is given URLs it can reach. It is
//! what lets a JMAP Chat client on another device talk to the agent at
//! all: `listen` itself stays loopback only, and a credential is required
//! on either listener. A TLS listener on a public address is allowed and
//! gets a WARN at start (decision A9).
//!
//! `[jmap]` turns the JMAP Chat front end on or off (docs/design/
//! agent-frontends.md §5). It is on by default. With `enabled = false` the
//! daemon builds no JMAP Chat account: the HTTP listener at `listen` still
//! serves the did:webvh log endpoint, and answers `404` on the JMAP paths
//! (the Session, the API, EventSource, upload and download) once the
//! request has passed the Host check and a credential. `listen` may be
//! left out with JMAP off: then there is no HTTP listener at all, and no
//! did:webvh log endpoint (the log file is still watched).
//!
//! `[irc]` configures the IRC front end: an IRC server on `listen`
//! (any address, default `127.0.0.1:6667`, a port browsers refuse to
//! connect to) whose clients authenticate with an app password, or with
//! the agent's local token while the agent has one user
//! (`<state_dir>/agent-token`), by SASL PLAIN or as the server password
//! (`PASS`); SASL SCRAM-SHA-256 takes an app password
//! (docs/design/frontend-auth.md §3.4, §4.1). `server_name` is the name
//! the server gives itself, at most
//! [`MAX_IRC_SERVER_NAME_LEN`] letters, digits, `-` and `.`, with at least
//! one dot so that clients do not read it as a nick (mimid-agent-irc).
//!
//! `[self_room] enabled` has this device make, join and read the user's
//! self room, in which the user's own devices share user-level state
//! (docs/design/self-room.md). It is true by default (decision
//! mimid-1wgh.237): blocks and contact names follow the user across
//! their devices with no setup, and the provider can tell that the
//! account has a self room, though not what is in it. Off, no self
//! room is made or joined; one this device is already in stays hidden
//! from every front end and its messages are dropped (decision
//! mimid-1wgh.245). The
//! first time it is on and the device is in a self room, the device
//! sends the blocks and contact names it already holds, and, with
//! `share_reads`, its read positions; never an unblock or a forget
//! (docs/design/self-room.md §9; decisions mimid-1wgh.238,
//! mimid-1wgh.255). A change needs a restart.
//!
//! `[self_room] share_reads` has this device send what the user has read
//! to their other devices through the self room, and take what they
//! read there (docs/design/self-room.md §2.4, §7.2). It is false by
//! default (decision mimid-1wgh.226), because each shared read is a
//! message the provider sees, and its timing says the user just read
//! something; on, reads wait two minutes after the last one, at most
//! ten after the first one held, and go together, padded, which leaves
//! the provider knowing the user read something in about the last two
//! minutes (decisions mimid-1wgh.235, mimid-1wgh.236, mimid-1wgh.254). What the default costs: decision mimid-1wgh.225 (a
//! message read on any of the user's devices expires on all of them) does
//! not apply, so a view-once or delete-after-read message read on one
//! device stays on the user's other devices until it is read there. It
//! takes effect only with `enabled`, on each device that should share;
//! blocks and contact names are shared whatever it says. A change needs a
//! restart.
//!
//! `[irc] listen_tls` adds a TLS listener for IRC on any address the user
//! names, off by default (client-survey.md decision S1); it needs `[tls]`,
//! which says where the certificate comes from (the `tls` module;
//! docs/design/frontend-auth.md §5). A TLS listener on a public address is
//! allowed and gets a WARN at start (decision A9).
//!
//! The plain `[irc] listen` takes any address too (decision
//! mimid-1wgh.92, which amends S1 for IRC). Off loopback its traffic is
//! cleartext: message bodies, and the credential itself with `PASS` or
//! SASL PLAIN, though not with SASL SCRAM-SHA-256. Keeping it off the
//! wrong network is the operator's, with a firewall or a proxy. A
//! credential is still required on every listener. The agent's plain HTTP
//! listener (`listen`, for JMAP Chat) is unchanged and stays loopback
//! only; off-loopback JMAP goes over `[jmap] listen_tls`, which is TLS.
//!
//! `[frontend]` serves the front-end protocol, for a front end
//! that runs as its own program (docs/design/agent-frontend-protocol.md
//! §4; the `frontend_socket` module), over any of four transports, each
//! off by default. Over every one the hello must carry a credential,
//! the local token or an app password (decision mimid-1wgh.264), and
//! failures are slowed per source.
//!
//! - `enabled` serves it on a Unix socket, at `<state_dir>/frontend.sock`
//!   or at `path`, an absolute path whose directory must be mode 0700 and
//!   the agent user's own; the socket is mode 0600, and a connection is
//!   taken only from a process of the agent's own user. `path` needs
//!   `enabled`.
//! - `listen` serves it over plain TCP, on a loopback address only: the
//!   frames are plaintext, as on the HTTP listener `listen`.
//! - `listen_tls` serves it over TLS on any address, with the `[tls]`
//!   certificate, which it needs. A public address gets a WARN at start
//!   (decision A9).
//! - `websocket` serves it at `/mimid/frontend` on a TLS listener of its
//!   own, on any address, with the `[tls]` certificate, which it needs;
//!   that listener serves nothing else. With `[jmap] listen_tls` the
//!   path is served there too, and never on the plain HTTP listener:
//!   one frame body to a binary message, after a Host check, and only
//!   with an `Origin` in `allowed_origins` (decision mimid-1wgh.334 as
//!   Mark decided and revised it; decision mimid-1wgh.340). A public
//!   address gets a WARN at start.
//!
//! Over TCP, TLS and the WebSocket the hello's credential is the only
//! gate: there is no peer uid to check (decision mimid-1wgh.273, as Mark
//! reviewed it).
//!
//! With `[jmap] enabled = false`, no `[irc]` and no `[frontend]`
//! transport, the daemon would serve nothing, and the configuration is
//! refused.
//!
//! Parsing is strict: unknown keys are rejected rather than ignored, in
//! every table, and a top-level `listen` address that is not loopback is
//! refused, since the agent serves JMAP Chat in plaintext there.
//! `[irc] listen` is the exception and takes any address (decision
//! mimid-1wgh.92).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use mimid_agent_jmap::InvitePolicy;
use serde::Deserialize;

/// The most octets of a configuration file read, at start and at every
/// reload ([`Config::load`]). INVENTED, NOT FROM SPEC: far above any
/// configuration anyone writes, and a bound, because IRC's `REHASH`
/// lets a client have the file read again as often as it likes
/// (docs/design/agent-frontends.md §7.38).
pub const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// The default [`Config::sync_interval_ms`]: the fallback poll, for
/// after the server's live stream was down. INVENTED, NOT FROM SPEC.
pub const DEFAULT_SYNC_INTERVAL_MS: u64 = 30_000;

/// The shortest [`Config::sync_interval_ms`] accepted, so a typo cannot
/// make the daemon hammer its server. INVENTED, NOT FROM SPEC.
pub const MIN_SYNC_INTERVAL_MS: u64 = 50;

/// The default [`Config::key_packages`]. INVENTED, NOT FROM SPEC.
pub const DEFAULT_KEY_PACKAGES: u32 = 10;

/// The most [`Config::creating_expiry_secs`] accepted: the most seconds
/// whose milliseconds fit the agent's `u64` millisecond clock. A larger
/// value cannot be compared with an age (bead mimid-hehk.269).
pub const MAX_CREATING_EXPIRY_SECS: u64 = u64::MAX / 1000;

/// The most [`Config::key_packages`] accepted. INVENTED, NOT FROM SPEC:
/// below mimid-server's default `maxKeyPackages` of 97.
pub const MAX_KEY_PACKAGES: u32 = 64;

/// The default port of [`IrcSetting::listen`]: IRC's usual port, on the
/// Fetch standard's list of ports browsers refuse, which shuts out
/// HTTP-to-IRC cross-protocol requests from web pages
/// (docs/design/agent-frontends.md §4).
pub const DEFAULT_IRC_PORT: u16 = 6667;

/// The default [`IrcSetting::listen`]: [`DEFAULT_IRC_PORT`] on 127.0.0.1.
pub const DEFAULT_IRC_LISTEN: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_IRC_PORT);

/// Whether `addr` is one of the loopback addresses the HTTP endpoint's
/// Host check answers to (`127.0.0.1` and `[::1]`). Another loopback
/// address binds, but every ordinary client of it presents that address as
/// its Host and is refused `421`, so the configuration refuses it (bead
/// mimid-hehk.192).
fn has_loopback_name(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip == Ipv4Addr::LOCALHOST,
        IpAddr::V6(ip) => ip == Ipv6Addr::LOCALHOST,
    }
}

/// The default [`IrcSetting::server_name`]. INVENTED, NOT FROM SPEC: a
/// name under `.invalid` (RFC 6761 §6.4) with a dot, so clients do not
/// read the prefix as a nick.
pub const DEFAULT_IRC_SERVER_NAME: &str = "mimid.invalid";

/// The longest [`IrcSetting::server_name`] accepted: RFC 2812 §1.1's
/// limit on a server's name.
pub const MAX_IRC_SERVER_NAME_LEN: usize = 63;

/// A parsed configuration file.
///
/// Built by [`Config::parse`] or [`Config::load`] and changed through
/// its fields: it keeps the path it was read from in a private one, so
/// nothing but a load can say where the reload reads
/// (docs/design/agent-frontends.md §7.38).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The base URL of the user's mimid server; its live stream is at
    /// `<server_url>/mimid/live`.
    pub server_url: String,
    /// The user's URI, `mimi://<domain>/u/<id>`; empty (left out of the
    /// file, with `token_file`) for an agent that runs every enabled user
    /// of its `users` table ([`Config::serves_table`]).
    #[serde(default)]
    pub user_uri: String,
    /// The file holding the user's bearer token at `server_url`; empty
    /// when `user_uri` is.
    #[serde(default)]
    pub token_file: PathBuf,
    /// How the server's TLS certificate is checked; the Web PKI roots
    /// alone by default.
    #[serde(default)]
    pub server_tls: ServerTlsSetting,
    /// The agent's state directory (MLS keys, rooms, the local token).
    pub state_dir: PathBuf,
    /// Open a state directory or file that others on the machine can
    /// access. Off by default: such a one is refused, and one its group
    /// can access only warns (bead mimid-ed63;
    /// `mimid_agent_core::file_mode`).
    #[serde(default)]
    pub allow_world_access_to_state: bool,
    /// The loopback address the HTTP endpoint (JMAP, the did:webvh log
    /// endpoint) listens on: `127.0.0.1:<port>` or `[::1]:<port>`, the
    /// addresses its Host check answers to; required with JMAP on, and
    /// `None` for no HTTP listener.
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    /// Milliseconds after which the agent syncs with the server if nothing
    /// woke it sooner (the server's live stream, a front end's write): the
    /// fallback poll.
    #[serde(default = "default_sync_interval_ms")]
    pub sync_interval_ms: u64,
    /// How many one-time KeyPackages the agent keeps published (an
    /// estimate: it learns that one was used only when it joins).
    #[serde(default = "default_key_packages")]
    pub key_packages: u32,
    /// Which room invites the agent joins.
    #[serde(default)]
    pub invites: Invites,
    /// Web origins allowed cross-origin access (CORS), compared exactly
    /// with a request's `Origin`. Empty: no CORS headers at all.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Hub provider domains whose rooms get the full ratchet tree with
    /// every Commit (`mimid_agent_core::AgentConfig::full_tree_hubs`).
    #[serde(default)]
    pub full_tree_hubs: Vec<String>,
    /// How long a legacy room whose Room/create outbox entry is gone is
    /// kept when a Chat list fetched in the same pass has no bound Chat
    /// for it and nothing else happened in it
    /// (`mimid_agent_core::Agent::set_creating_expiry`; bead
    /// mimid-hehk.269). 86400 (24 hours) by default; 0 expires it at the
    /// first pass with a fresh list after its creating time is known.
    /// A retryable Room/create is not subject to this timer. INVENTED,
    /// NOT FROM SPEC.
    #[serde(default = "default_creating_expiry_secs")]
    pub creating_expiry_secs: u64,
    /// The stopgap of bead mimid-dcha: provider domains whose users'
    /// unfranked messages are taken in a room that requires franking.
    /// Read for one release as `[franking.peers."<domain>"] mode =
    /// "allow"`, with a warning at start. INVENTED, NOT FROM SPEC.
    #[serde(default)]
    pub unfranked_from: Vec<String>,
    /// `[franking]`: each sender domain's franking mode, `learn` by
    /// default (`mimid_agent_core::Agent::set_franking`; decision
    /// mimid-1wgh.371). INVENTED, NOT FROM SPEC.
    #[serde(default)]
    pub franking: FrankingSetting,
    /// draft-atwood-mls-didwebvh-credential (bead mimid-1wgh.4.81.18).
    #[serde(default)]
    pub did_webvh: DidWebvhSetting,
    /// RFC 9420 §5.3 `x509` credentials (bead mimid-7yn7.4.1.4).
    #[serde(default)]
    pub x509: X509Setting,
    /// The most octets of one user's unreferenced uploads kept, their
    /// share (decision mimid-1wgh.68; bead mimid-hehk.292).
    #[serde(default = "default_blob_quota_bytes")]
    pub blob_quota_bytes: u64,
    /// The most unreferenced uploads one user keeps, their share
    /// (decision mimid-1wgh.68; bead mimid-hehk.292).
    #[serde(default = "default_blob_quota_count")]
    pub blob_quota_count: u64,
    /// The most long-lived connections (IRC, JMAP WebSocket and
    /// EventSource) one user may have open at once
    /// (docs/design/multi-user-agent.md §7; bead mimid-vc8m.13); not 0.
    #[serde(default = "default_connections_per_user")]
    pub connections_per_user: usize,
    /// The JMAP Chat front end (docs/design/agent-frontends.md §5).
    #[serde(default)]
    pub jmap: JmapSetting,
    /// The IRC front end; `None`, the default, for no IRC.
    #[serde(default)]
    pub irc: Option<IrcSetting>,
    /// Where the TLS listeners' certificate comes from; needed by any
    /// `listen_tls`.
    #[serde(default)]
    pub tls: Option<crate::tls::TlsSetting>,
    /// The user's self room (docs/design/self-room.md); on by default
    /// (decision mimid-1wgh.237).
    #[serde(default)]
    pub self_room: SelfRoomSetting,
    /// The front-end socket (docs/design/agent-frontend-protocol.md §4);
    /// off by default.
    #[serde(default)]
    pub frontend: FrontendSetting,
    /// This provider's hub's loopback admin API, for `users add`
    /// and `users remove` (docs/design/multi-user-agent.md §6); none by default.
    #[serde(default)]
    pub provider: ProviderSetting,
    /// Where to export spans, log records and metrics
    /// (`mimid_telemetry::TelemetryConfig`, the same table mimid-server
    /// takes); `None`, the default, exports nothing. The agent runs on
    /// the user's machine, so it is off until the user names a collector
    /// (bead mimid-c90r).
    #[serde(default)]
    pub telemetry: Option<mimid_telemetry::TelemetryConfig>,
    /// The file this was read from ([`Config::loaded_from`]), which the
    /// reload reads again; never a key of the file itself, and `None`
    /// for a configuration built in code.
    #[serde(skip)]
    source: Option<PathBuf>,
}

/// The `[jmap]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JmapSetting {
    /// Whether the daemon serves JMAP Chat at `listen`; the default.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// An HTTPS listener on any address, off by default; needs `[tls]`
    /// and `enabled` (docs/design/frontend-auth.md §4.2, §5.3; bead
    /// mimid-e13m.6). It serves the same routes as `listen`, with the
    /// Session's URLs under the first `[tls] names` entry.
    #[serde(default)]
    pub listen_tls: Option<SocketAddr>,
    /// Whether a JMAP client may register for Web Push and be sent
    /// `chatPush` payloads (draft-atwood-jmap-chat-push-00; bead
    /// mimid-1wgh.99). On by default, as for the IRC front end: without
    /// it the endpoint registers no `PushSubscription` method at all, so
    /// a client sees the type as unsupported rather than present and
    /// failing. The subscriptions and the VAPID key are shared with the
    /// IRC front end, in the agent's own database.
    #[serde(default = "yes")]
    pub webpush: bool,
    /// Whether the agent offers the VTC surface: `VTCCall` and its
    /// signalling, and `VTCCall/exportMediaSecret`, which hands a client
    /// the call room's per-epoch secret as input keying material
    /// (draft-atwood-jmap-vtc-00; beads mimid-1wgh.114, mimid-1wgh.114.2).
    ///
    /// **Off by default** (decision mimid-1wgh.119), unlike every other
    /// JMAP capability here: this one hands out key material, and nothing
    /// implements the extension yet. When off, the capability is absent
    /// from the Session and no VTC method is registered, so a client is
    /// told the method is unknown rather than finding it refuse.
    #[serde(default)]
    pub vtc: bool,
}

impl Default for JmapSetting {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_tls: None,
            webpush: true,
            vtc: false,
        }
    }
}

/// The `[irc]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrcSetting {
    /// The address the IRC server listens on, loopback by default; any
    /// address is allowed (decision mimid-1wgh.92).
    #[serde(default = "default_irc_listen")]
    pub listen: SocketAddr,
    /// The name the IRC server gives itself.
    #[serde(default = "default_irc_server_name")]
    pub server_name: String,
    /// A TLS listener on any address, off by default; needs `[tls]`.
    #[serde(default)]
    pub listen_tls: Option<SocketAddr>,
    /// Whether IRC clients may register for Web Push (soju.im/webpush),
    /// on by default (docs/design/client-survey.md §10 S4; the push
    /// service sees only encrypted, fixed-size lines, docs/agent.md
    /// "Push").
    #[serde(default = "yes")]
    pub webpush: bool,
}

impl Default for IrcSetting {
    fn default() -> Self {
        Self {
            listen: DEFAULT_IRC_LISTEN,
            server_name: DEFAULT_IRC_SERVER_NAME.to_owned(),
            listen_tls: None,
            webpush: true,
        }
    }
}

fn default_irc_listen() -> SocketAddr {
    DEFAULT_IRC_LISTEN
}

fn default_irc_server_name() -> String {
    DEFAULT_IRC_SERVER_NAME.to_owned()
}

/// Whether `name` can be the IRC server's name: 1 to
/// [`MAX_IRC_SERVER_NAME_LEN`] ASCII letters, digits, `-` and `.`, with a
/// dot, and no empty label (RFC 2812 §2.3.1 `servername = hostname`).
fn is_irc_server_name(name: &str) -> bool {
    name.len() <= MAX_IRC_SERVER_NAME_LEN
        && name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// The `[self_room]` table (docs/design/self-room.md). INVENTED names
/// (decision mimid-1wgh.237).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfRoomSetting {
    /// Whether this device makes, joins and reads the user's self room
    /// (`mimid_agent_core::Agent::set_self_room_enabled`); true by
    /// default (decision mimid-1wgh.237).
    #[serde(default = "SelfRoomSetting::enabled_by_default")]
    pub enabled: bool,
    /// Whether this device sends and takes read positions through the
    /// self room (`mimid_agent_store::Store::set_share_reads`); false by
    /// default (decision mimid-1wgh.226). Off, decision mimid-1wgh.225
    /// does not apply: a view-once message read on another device stays
    /// on this one until read here, and one read here stays on the
    /// others. On, the provider learns that the user read something in
    /// about the last two minutes (docs/design/self-room.md §7.2).
    #[serde(default)]
    pub share_reads: bool,
}

impl SelfRoomSetting {
    /// [`SelfRoomSetting::enabled`] when the file does not say.
    fn enabled_by_default() -> bool {
        true
    }
}

/// With no `[self_room]` table: the self room on, reads not shared.
impl Default for SelfRoomSetting {
    fn default() -> Self {
        Self {
            enabled: Self::enabled_by_default(),
            share_reads: false,
        }
    }
}

/// `[provider]`: how enrolment reaches this provider's hub
/// (docs/design/multi-user-agent.md §6; bead mimid-vc8m.7.1). INVENTED,
/// NOT FROM SPEC.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSetting {
    /// The hub's loopback admin API (mimid-server's `local_listen`), or
    /// none, with which `users add` and `users remove` are refused. Loopback only.
    #[serde(default)]
    pub admin: Option<SocketAddr>,
    /// A file holding the hub's `local_token`, for a hub that requires
    /// one; surrounding whitespace is ignored. Needs `admin`.
    #[serde(default)]
    pub admin_token_file: Option<PathBuf>,
}

/// The `[frontend]` table (docs/design/agent-frontend-protocol.md
/// §4; the `frontend_socket` module): the front-end protocol's
/// transports, each off by default. INVENTED, NOT FROM SPEC (decisions
/// mimid-1wgh.173, mimid-1wgh.277, and mimid-1wgh.273 as Mark reviewed
/// it; the readings taken are decision mimid-1wgh.334's).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontendSetting {
    /// Whether the daemon serves the front-end protocol on a Unix
    /// socket; false by default.
    #[serde(default)]
    pub enabled: bool,
    /// The Unix socket's path, absolute; `None`, the default, for
    /// `<state_dir>/frontend.sock`. Its directory must be mode 0700 and
    /// owned by the agent's user. Needs `enabled`.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// A plain TCP listener, on a loopback address only; `None`, the
    /// default, for none.
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    /// A TLS listener on any address, with the `[tls]` certificate;
    /// `None`, the default, for none.
    #[serde(default)]
    pub listen_tls: Option<SocketAddr>,
    /// A TLS listener on any address, with the `[tls]` certificate,
    /// serving the protocol over a WebSocket at `/mimid/frontend` and
    /// nothing else; `None`, the default, for none. With it the `[jmap]
    /// listen_tls` listener serves the path too; the plain HTTP listener
    /// never does (decision mimid-1wgh.334 item 7 as Mark revised it).
    #[serde(default)]
    pub websocket: Option<SocketAddr>,
}

impl FrontendSetting {
    /// Whether any transport is on.
    #[must_use]
    pub fn serves(&self) -> bool {
        self.enabled
            || self.listen.is_some()
            || self.listen_tls.is_some()
            || self.websocket.is_some()
    }

    /// The Unix socket's path for an agent whose state directory is
    /// `state_dir`: `path`, or `<state_dir>/frontend.sock`.
    #[must_use]
    pub fn socket_path(&self, state_dir: &Path) -> PathBuf {
        self.path
            .clone()
            .unwrap_or_else(|| state_dir.join(mimid_frontend::flow::SOCKET_NAME))
    }

    /// Checks what serde cannot; `tls` is whether the agent has `[tls]`.
    fn check(&self, tls: bool) -> Result<(), ConfigError> {
        if let Some(path) = &self.path {
            if !self.enabled {
                return Err(ConfigError::Frontend(
                    "[frontend] path needs enabled = true",
                ));
            }
            if !path.is_absolute() {
                return Err(ConfigError::Frontend("[frontend] path must be absolute"));
            }
        }
        if let Some(addr) = self.listen
            && !addr.ip().is_loopback()
        {
            return Err(ConfigError::FrontendNotLoopback(addr));
        }
        if self.listen_tls.is_some() && !tls {
            return Err(ConfigError::NoTls("[frontend] listen_tls"));
        }
        if self.websocket.is_some() && !tls {
            return Err(ConfigError::NoTls("[frontend] websocket"));
        }
        Ok(())
    }
}

/// The `[did_webvh]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DidWebvhSetting {
    /// Whether a BasicCredential identity supports `did_webvh` rooms.
    #[serde(default = "yes")]
    pub support: bool,
    /// The `did_webvh` credential type.
    #[serde(default = "suggested_credential_type")]
    pub credential_type: u16,
    /// The `app_data_dictionary` component that carries the
    /// `did_webvh_heads` record.
    #[serde(default = "default_heads_component")]
    pub heads_component: u16,
    /// The controller's `did.jsonl` for this device; none for a
    /// BasicCredential.
    #[serde(default)]
    pub log_file: Option<PathBuf>,
    /// The `did-witness.json` that goes with `log_file`.
    #[serde(default)]
    pub witness_file: Option<PathBuf>,
}

impl Default for DidWebvhSetting {
    fn default() -> Self {
        Self {
            support: true,
            credential_type: suggested_credential_type(),
            heads_component: default_heads_component(),
            log_file: None,
            witness_file: None,
        }
    }
}

fn yes() -> bool {
    true
}

fn suggested_credential_type() -> u16 {
    mimid_agent_core::mls_didwebvh::CodePoints::DEFAULT.credential_type()
}

fn default_heads_component() -> u16 {
    mimid_agent_core::mls_didwebvh::CodePoints::DEFAULT.heads_component()
}

impl DidWebvhSetting {
    /// The agent's setting.
    ///
    /// # Errors
    ///
    /// A code point that RFC 9420 or mls-extensions-11 already uses.
    pub fn to_agent(
        &self,
    ) -> Result<mimid_agent_core::DidWebvhConfig, mimid_agent_core::mls_didwebvh::CodePointError>
    {
        let config = mimid_agent_core::DidWebvhConfig {
            code_points: mimid_agent_core::mls_didwebvh::CodePoints::new(
                self.credential_type,
                self.heads_component,
            )?,
            support: self.support,
            log_file: self.log_file.clone(),
            witness_file: self.witness_file.clone(),
        };
        Ok(config)
    }
}

/// The `[server_tls]` table: the certificates the agent accepts from its
/// own server (bead mimid-9ebz). INVENTED, NOT FROM SPEC: named after
/// mimid-server's `[peer_tls]`, whose `roots` does the same for peers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerTlsSetting {
    /// PEM files of CA certificates trusted for the server's certificate,
    /// in addition to the Web PKI roots
    /// (`mimid_agent_core::AgentConfig::server_roots`).
    #[serde(default)]
    pub roots: Vec<PathBuf>,
}

/// The largest `[server_tls] roots` file read, in octets. INVENTED, NOT
/// FROM SPEC: far above any CA bundle.
pub const MAX_SERVER_ROOTS_FILE_LEN: u64 = 4 * 1024 * 1024;

impl ServerTlsSetting {
    /// The DER certificates of every `roots` file, in order.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ServerRoots`], naming the file, for one that cannot
    /// be read, is larger than [`MAX_SERVER_ROOTS_FILE_LEN`], holds no PEM
    /// certificate, or holds one that is not a usable CA certificate.
    pub fn read_roots(&self) -> Result<Vec<Vec<u8>>, ConfigError> {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;

        let mut roots = Vec::new();
        for path in &self.roots {
            let refused = |detail: String| ConfigError::ServerRoots {
                path: path.clone(),
                detail,
            };
            let len = std::fs::metadata(path)
                .map_err(|e| refused(e.to_string()))?
                .len();
            if len > MAX_SERVER_ROOTS_FILE_LEN {
                return Err(refused(format!(
                    "larger than {MAX_SERVER_ROOTS_FILE_LEN} octets"
                )));
            }
            let pem = std::fs::read(path).map_err(|e| refused(e.to_string()))?;
            let found = CertificateDer::pem_slice_iter(&pem)
                .map(|der| der.map(|der| der.as_ref().to_vec()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| refused(e.to_string()))?;
            if found.is_empty() {
                return Err(refused("no PEM certificate".to_owned()));
            }
            // Each file on its own, so that the error names it.
            mimid_agent_core::ServerTls::new(&found).map_err(|e| refused(e.to_string()))?;
            roots.extend(found);
        }
        Ok(roots)
    }
}

/// The `[x509]` table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X509Setting {
    /// PEM files of the anchors other members' chains must lead to.
    #[serde(default)]
    pub anchors: Vec<PathBuf>,
    /// PEM files of intermediate CA certificates a chain may omit.
    #[serde(default)]
    pub intermediates: Vec<PathBuf>,
}

/// The largest `[x509]` PEM file read, in octets. INVENTED, NOT FROM
/// SPEC.
pub const MAX_X509_PEM_FILE_LEN: u64 = 4 * 1024 * 1024;

impl X509Setting {
    /// The trust store the files name, or `None` with no anchor files.
    ///
    /// # Errors
    ///
    /// A file that cannot be read, is larger than
    /// [`MAX_X509_PEM_FILE_LEN`], or holds no certificate or one that is
    /// not X.509; an `intermediates` list without `anchors`.
    pub fn to_trust_store(&self) -> Result<Option<mimid_agent_core::x509::TrustStore>, String> {
        if self.anchors.is_empty() {
            return if self.intermediates.is_empty() {
                Ok(None)
            } else {
                Err("intermediates without anchors".to_owned())
            };
        }
        let read_all = |paths: &[PathBuf]| -> Result<Vec<Vec<u8>>, String> {
            let mut ders = Vec::new();
            for path in paths {
                let len = std::fs::metadata(path)
                    .map_err(|e| format!("{}: {e}", path.display()))?
                    .len();
                if len > MAX_X509_PEM_FILE_LEN {
                    return Err(format!(
                        "{}: larger than {MAX_X509_PEM_FILE_LEN} octets",
                        path.display()
                    ));
                }
                let pem = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
                let found = mimid_agent_core::x509::TrustStore::pem_certificates(&pem)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                if found.is_empty() {
                    return Err(format!("{}: no PEM certificate", path.display()));
                }
                ders.extend(found);
            }
            Ok(ders)
        };
        let anchors = read_all(&self.anchors)?;
        let intermediates = read_all(&self.intermediates)?;
        mimid_agent_core::x509::TrustStore::new(&anchors, &intermediates)
            .map(Some)
            .map_err(|e| e.to_string())
    }
}

/// Which room invites the agent joins: [`InvitePolicy`] in the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Invites {
    /// Those from a user this user has allowed for this room, or for
    /// any room: the default.
    #[default]
    FromAllowed,
    /// Every invite.
    Any,
    /// None.
    Never,
}

impl From<Invites> for InvitePolicy {
    fn from(invites: Invites) -> Self {
        match invites {
            Invites::FromAllowed => Self::FromAllowed,
            Invites::Any => Self::Any,
            Invites::Never => Self::Never,
        }
    }
}

fn default_sync_interval_ms() -> u64 {
    DEFAULT_SYNC_INTERVAL_MS
}

fn default_creating_expiry_secs() -> u64 {
    mimid_agent_core::DEFAULT_CREATING_EXPIRY.as_secs()
}

fn default_key_packages() -> u32 {
    DEFAULT_KEY_PACKAGES
}

fn default_blob_quota_bytes() -> u64 {
    mimid_agent_jmap::MAX_UNREFERENCED_BLOB_BYTES
}

fn default_blob_quota_count() -> u64 {
    mimid_agent_jmap::MAX_UNREFERENCED_BLOBS
}

fn default_connections_per_user() -> usize {
    mimid_agent_store::connections::MAX_CONNECTIONS_PER_USER
}

impl Config {
    /// Reads and parses the configuration file at `path`, and remembers
    /// the path ([`Config::loaded_from`]) so that the reload can read it
    /// again (docs/design/agent-frontends.md §7.38).
    ///
    /// At most [`MAX_CONFIG_BYTES`] are read, here and at every reload,
    /// since the file is read again whenever a client asks.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Read`] if the file cannot be read,
    /// [`ConfigError::TooBig`] if it is longer than [`MAX_CONFIG_BYTES`],
    /// and the errors of [`Config::parse`].
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = read_config(path)?;
        let mut config = Self::parse(&text)?;
        config.source = Some(path.to_owned());
        Ok(config)
    }

    /// The file this configuration was read from; `None` for one built
    /// in code, which [`Config::parse`] gives and which has no file to
    /// read again.
    #[must_use]
    pub fn loaded_from(&self) -> Option<&Path> {
        self.source.as_deref()
    }

    /// Parses configuration from TOML text.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Parse`] for malformed TOML or unknown or missing
    /// keys, [`ConfigError::NotLoopback`] if `listen` is not a loopback
    /// address, [`ConfigError::NoListen`] with JMAP on and no `listen`,
    /// [`ConfigError::ServerUrl`] if `server_url` is not an `http` or
    /// `https` URL, [`ConfigError::ServerRoots`] for a `[server_tls] roots`
    /// file that cannot be used, [`ConfigError::OutOfRange`] for a
    /// `sync_interval_ms`, `key_packages`, `creating_expiry_secs` or
    /// `connections_per_user` outside its bounds, [`ConfigError::Origin`] for a bad
    /// `allowed_origins` entry, [`ConfigError::IrcServerName`] for a bad
    /// `[irc].server_name`, [`ConfigError::NothingServed`] with JMAP
    /// off, no `[irc]` and no `[frontend]`, [`ConfigError::NoTls`] for a `listen_tls`
    /// without `[tls]`, and [`ConfigError::JmapOff`] for
    /// `[jmap] listen_tls` with JMAP off.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text)?;
        config.check()?;
        Ok(config)
    }

    /// Which settings of `self`, the file as it now reads, differ from
    /// `running`, the settings in use, split by whether a running daemon
    /// can take them (docs/design/agent-frontends.md §7.38).
    ///
    /// A setting can be taken only where its value lives behind shared
    /// mutability this path can reach. `invites` does
    /// ([`mimid_agent_store::Store::set_invite_policy`], read again on
    /// each sync pass); every other setting was captured at start into a
    /// bound socket, an open database, the MLS identity, a spawned
    /// loop's local variable, a built router or the global `tracing`
    /// subscriber, so changing the file cannot move it.
    ///
    /// Written as an exhaustive destructuring on purpose: a new
    /// top-level key does not compile until someone has decided which
    /// side it falls on. No test can enforce that. A new key inside one
    /// of the tables compares with the table and so lands on the
    /// needs-restart side, which is the answer that is wrong only in
    /// being too cautious.
    pub(crate) fn changes_against(&self, running: &Self) -> Changes {
        let Self {
            server_url,
            user_uri,
            token_file,
            server_tls,
            state_dir,
            allow_world_access_to_state,
            listen,
            sync_interval_ms,
            key_packages,
            invites,
            allowed_origins,
            full_tree_hubs,
            creating_expiry_secs,
            unfranked_from,
            franking,
            did_webvh,
            x509,
            blob_quota_bytes,
            blob_quota_count,
            connections_per_user,
            jmap,
            irc,
            tls,
            self_room,
            frontend,
            telemetry,
            // Read by the `users` commands at each run, never by the
            // daemon: nothing running to change.
            provider: _,
            // Not a key of the file: two configurations of the same text
            // read from different paths have not changed.
            source: _,
        } = self;
        let mut changes = Changes::default();
        if invites != &running.invites {
            changes.applied.push("invites");
        }
        for (key, unchanged) in [
            ("server_url", server_url == &running.server_url),
            ("user_uri", user_uri == &running.user_uri),
            ("token_file", token_file == &running.token_file),
            ("[server_tls]", server_tls == &running.server_tls),
            ("state_dir", state_dir == &running.state_dir),
            (
                "allow_world_access_to_state",
                allow_world_access_to_state == &running.allow_world_access_to_state,
            ),
            ("listen", listen == &running.listen),
            (
                "sync_interval_ms",
                sync_interval_ms == &running.sync_interval_ms,
            ),
            ("key_packages", key_packages == &running.key_packages),
            (
                "allowed_origins",
                allowed_origins == &running.allowed_origins,
            ),
            ("full_tree_hubs", full_tree_hubs == &running.full_tree_hubs),
            (
                "creating_expiry_secs",
                creating_expiry_secs == &running.creating_expiry_secs,
            ),
            ("unfranked_from", unfranked_from == &running.unfranked_from),
            ("[franking]", franking == &running.franking),
            (
                "blob_quota_bytes",
                blob_quota_bytes == &running.blob_quota_bytes,
            ),
            (
                "blob_quota_count",
                blob_quota_count == &running.blob_quota_count,
            ),
            (
                "connections_per_user",
                connections_per_user == &running.connections_per_user,
            ),
            ("[did_webvh]", did_webvh == &running.did_webvh),
            ("[x509]", x509 == &running.x509),
            ("[jmap]", jmap == &running.jmap),
            ("[irc]", irc == &running.irc),
            ("[tls]", tls == &running.tls),
            ("[self_room]", self_room == &running.self_room),
            ("[frontend]", frontend == &running.frontend),
            ("[telemetry]", telemetry == &running.telemetry),
        ] {
            if !unchanged {
                changes.needs_restart.push(key);
            }
        }
        changes
    }

    /// Whether this agent runs every enabled user of its database's
    /// `users` table, the users and their live-stream tokens being rows
    /// there, rather than the one user `user_uri` names
    /// (docs/design/multi-user-agent.md §5; bead mimid-vc8m.6): the file
    /// leaves out both `user_uri` and `token_file`.
    #[must_use]
    pub fn serves_table(&self) -> bool {
        self.user_uri.is_empty() && self.token_file.as_os_str().is_empty()
    }

    /// Checks what serde cannot. [`crate::Daemon::start`] checks again, for
    /// a configuration built or changed in code.
    pub(crate) fn check(&self) -> Result<(), ConfigError> {
        // Both or neither (docs/design/multi-user-agent.md §5).
        if self.user_uri.is_empty() != self.token_file.as_os_str().is_empty() {
            return Err(ConfigError::Users(
                "user_uri and token_file go together: set both for the one user they name, \
                 or leave both out to run every enabled user of the users table",
            ));
        }
        // The did:webvh log files are one user's.
        if self.serves_table()
            && (self.did_webvh.log_file.is_some() || self.did_webvh.witness_file.is_some())
        {
            return Err(ConfigError::Users(
                "[did_webvh] log_file and witness_file are one user's: they need user_uri",
            ));
        }
        match self.listen {
            Some(listen) if !has_loopback_name(listen) => {
                return Err(ConfigError::NotLoopback(listen));
            }
            None if self.jmap.enabled => return Err(ConfigError::NoListen),
            _ => {}
        }
        let scheme_ok = ["http://", "https://"].iter().any(|scheme| {
            self.server_url
                .get(..scheme.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
                && self.server_url.len() > scheme.len()
        });
        if !scheme_ok {
            return Err(ConfigError::ServerUrl(self.server_url.clone()));
        }
        self.server_tls.read_roots()?;
        if self.sync_interval_ms < MIN_SYNC_INTERVAL_MS {
            return Err(ConfigError::OutOfRange("sync_interval_ms"));
        }
        if self.key_packages > MAX_KEY_PACKAGES {
            return Err(ConfigError::OutOfRange("key_packages"));
        }
        // 0 is allowed: a pass with a fresh Chat list after the creating
        // time is known gives a legacy room up if it has no bound Chat
        // and no activity. A retryable Room/create is never expired
        // (bead mimid-hehk.269).
        if self.creating_expiry_secs > MAX_CREATING_EXPIRY_SECS {
            return Err(ConfigError::OutOfRange("creating_expiry_secs"));
        }
        // 0 would refuse every connection of every user.
        if self.connections_per_user == 0 {
            return Err(ConfigError::OutOfRange("connections_per_user"));
        }
        if let Some(origin) = self.allowed_origins.iter().find(|o| !is_origin(o)) {
            return Err(ConfigError::Origin(origin.clone()));
        }
        if self.did_webvh.to_agent().is_err() {
            return Err(ConfigError::OutOfRange("did_webvh"));
        }
        if self.jmap.listen_tls.is_some() {
            if self.tls.is_none() {
                return Err(ConfigError::NoTls("[jmap] listen_tls"));
            }
            if !self.jmap.enabled {
                return Err(ConfigError::JmapOff("[jmap] listen_tls"));
            }
        }
        if let Some(irc) = &self.irc {
            // `[irc] listen` takes any address: the operator controls
            // exposure (decision mimid-1wgh.92, which amends
            // client-survey.md S1 for IRC). The default is still
            // loopback, so nothing moves unless it is written.
            if !is_irc_server_name(&irc.server_name) {
                return Err(ConfigError::IrcServerName(irc.server_name.clone()));
            }
            if irc.listen_tls.is_some() && self.tls.is_none() {
                return Err(ConfigError::NoTls("[irc] listen_tls"));
            }
        } else if !self.jmap.enabled && !self.frontend.serves() {
            return Err(ConfigError::NothingServed);
        }
        self.frontend.check(self.tls.is_some())?;
        // The admin API is plain HTTP and may carry the hub's
        // local_token: loopback only, as the hub's own listener is.
        match &self.provider {
            ProviderSetting {
                admin: Some(admin), ..
            } if !admin.ip().is_loopback() => {
                return Err(ConfigError::ProviderNotLoopback(*admin));
            }
            ProviderSetting {
                admin: None,
                admin_token_file: Some(_),
            } => {
                return Err(ConfigError::Users(
                    "[provider] admin_token_file needs [provider] admin",
                ));
            }
            _ => {}
        }
        if let Some(tls) = &self.tls {
            tls.check().map_err(ConfigError::Tls)?;
        }
        Ok(())
    }

    /// The `[tls] names`, or none without `[tls]`.
    #[must_use]
    pub fn tls_names(&self) -> Vec<String> {
        self.tls
            .as_ref()
            .map(|tls| tls.names.clone())
            .unwrap_or_default()
    }

    /// [`Config::sync_interval_ms`] as a duration.
    pub fn sync_interval(&self) -> Duration {
        Duration::from_millis(self.sync_interval_ms)
    }

    /// [`Config::creating_expiry_secs`] as a duration.
    #[must_use]
    pub fn creating_expiry(&self) -> Duration {
        Duration::from_secs(self.creating_expiry_secs)
    }

    /// The quota of unreferenced blobs.
    pub fn blob_quota(&self) -> mimid_agent_jmap::BlobQuota {
        mimid_agent_jmap::BlobQuota::new(self.blob_quota_bytes, self.blob_quota_count)
    }

    /// [`Config::allow_world_access_to_state`] as the state's checks take
    /// it.
    #[must_use]
    pub fn world_access(&self) -> mimid_agent_core::WorldAccess {
        if self.allow_world_access_to_state {
            mimid_agent_core::WorldAccess::Allow
        } else {
            mimid_agent_core::WorldAccess::Refuse
        }
    }
}

/// Whether `text` is the serialization of an `http` or `https` origin
/// (RFC 6454 §6.2), lowercase as browsers send it: scheme, `://`, a host
/// (a name, an IPv4 address or a bracketed IPv6 address) and an optional
/// port, nothing else.
fn is_origin(text: &str) -> bool {
    let Some(rest) = text
        .strip_prefix("http://")
        .or_else(|| text.strip_prefix("https://"))
    else {
        return false;
    };
    let (host, port) = match rest.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((address, port)) => {
                if address.is_empty()
                    || !address
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
                    || address.bytes().any(|b| b.is_ascii_uppercase())
                {
                    return false;
                }
                (address, port)
            }
            None => return false,
        },
        None => match rest.find(':') {
            Some(colon) => (&rest[..colon], &rest[colon..]),
            None => (rest, ""),
        },
    };
    let host_ok = rest.starts_with('[')
        || (!host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'));
    let port_ok = port.is_empty()
        || port.strip_prefix(':').is_some_and(|digits| {
            !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && digits.parse::<u16>().is_ok()
        });
    host_ok && port_ok
}

/// Which settings a reload found changed, and whether a running daemon
/// could take them ([`Config::changes_against`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Changes {
    /// The settings in use from now on, by the name each has in the file.
    pub(crate) applied: Vec<&'static str>,
    /// The settings that will not take effect until the daemon is
    /// started again, by the name each has in the file.
    pub(crate) needs_restart: Vec<&'static str>,
}

/// The text of the configuration file at `path`, at most
/// [`MAX_CONFIG_BYTES`] of it.
fn read_config(path: &Path) -> Result<String, ConfigError> {
    use std::io::Read;

    let read = |source| ConfigError::Read {
        path: path.to_owned(),
        source,
    };
    let file = std::fs::File::open(path).map_err(read)?;
    let mut text = String::new();
    // One octet past the limit, so a file exactly at it is read whole
    // and a longer one is refused rather than parsed as its first
    // MAX_CONFIG_BYTES, which could be valid TOML saying something the
    // operator did not write.
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(read)?;
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooBig {
            path: path.to_owned(),
            limit: MAX_CONFIG_BYTES,
        });
    }
    Ok(text)
}

/// Why a configuration was refused.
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
    /// The file is longer than [`MAX_CONFIG_BYTES`].
    #[error("config file {} is longer than {limit} octets", path.display())]
    TooBig {
        /// The path that was being read.
        path: PathBuf,
        /// [`MAX_CONFIG_BYTES`].
        limit: u64,
    },
    /// The file is not a valid configuration.
    ///
    /// The variant's own wording is all that may be shown or logged: the
    /// `toml` error it carries as its source quotes the line it stumbled
    /// on, and the file can hold `[tls.acme.acme_dns] password`
    /// (docs/design/agent-frontends.md §7.38).
    #[error("invalid config file")]
    Parse(#[from] toml::de::Error),
    /// `listen` is not one of the loopback addresses the endpoint's Host
    /// check answers to (`127.0.0.1` or `[::1]`).
    #[error(
        "listen address {0} is not 127.0.0.1 or [::1]; the agent serves plaintext only on \
         the loopback names its Host check accepts"
    )]
    NotLoopback(SocketAddr),
    /// `server_url` is not an `http` or `https` URL.
    #[error("server_url {0:?} is not an http or https URL")]
    ServerUrl(String),
    /// A `[server_tls] roots` file cannot be used.
    #[error("[server_tls] roots: {}: {detail}", path.display())]
    ServerRoots {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        detail: String,
    },
    /// A number is outside its bounds.
    #[error("{0} is out of range")]
    OutOfRange(&'static str),
    /// An `allowed_origins` entry is not a lowercase `http` or `https`
    /// origin.
    #[error("allowed_origins entry {0:?} is not an http or https origin")]
    Origin(String),
    /// `[irc].server_name` is not a usable IRC server name.
    #[error(
        "[irc] server_name {0:?} must be letters, digits, '-' and '.', with a dot, at most 63 characters"
    )]
    IrcServerName(String),
    /// JMAP is on and there is no `listen`.
    #[error("listen is required unless [jmap] enabled = false")]
    NoListen,
    /// JMAP is off and there is no `[irc]` and no `[frontend]`:
    /// the daemon would serve nothing.
    #[error(
        "[jmap] enabled = false with no [irc] and no [frontend]: the agent would serve nothing"
    )]
    NothingServed,
    /// A TLS listener is configured without `[tls]` (client-survey.md
    /// decision S1).
    #[error("{0} needs [tls], which says where the certificate comes from")]
    NoTls(&'static str),
    /// `[tls]` is incomplete.
    #[error("{0}")]
    Tls(&'static str),
    /// A JMAP listener is configured with `[jmap] enabled = false`.
    #[error("{0} needs [jmap] enabled = true")]
    JmapOff(&'static str),
    /// `[frontend] listen` is not a loopback address.
    #[error(
        "[frontend] listen address {0} is not loopback; plain TCP is served only on \
         loopback, so use listen_tls off this machine"
    )]
    FrontendNotLoopback(SocketAddr),
    /// `[frontend]` is wrong otherwise.
    #[error("{0}")]
    Frontend(&'static str),
    /// `[provider] admin` is not a loopback address.
    #[error(
        "[provider] admin address {0} is not loopback; the hub's admin API is plain HTTP \
         and served on loopback only"
    )]
    ProviderNotLoopback(SocketAddr),
    /// `user_uri` and `token_file` do not go together, or a setting that
    /// is one user's is set for an agent of several.
    #[error("{0}")]
    Users(&'static str),
}

/// `[franking]` (docs/design/peer-posture.md §7; decision
/// mimid-1wgh.371). INVENTED, NOT FROM SPEC.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrankingSetting {
    /// The mode of a domain with none of its own; `learn` by default.
    #[serde(default)]
    pub default: mimid_agent_core::peers::FrankingMode,
    /// `[franking.peers."<domain>"]`: a domain's own mode.
    #[serde(default)]
    pub peers: std::collections::BTreeMap<String, PeerFrankingSetting>,
}

/// `[franking.peers."<domain>"]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerFrankingSetting {
    /// The domain's mode.
    pub mode: mimid_agent_core::peers::FrankingMode,
}

impl FrankingSetting {
    /// The modes as the agent takes them.
    #[must_use]
    pub fn settings(&self) -> mimid_agent_core::peers::FrankingSettings {
        mimid_agent_core::peers::FrankingSettings {
            default: self.default,
            peers: self
                .peers
                .iter()
                .map(|(domain, setting)| (domain.to_ascii_lowercase(), setting.mode))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with_listen(listen: &str) -> String {
        format!(
            r#"
            server_url = "http://127.0.0.1:8080"
            user_uri = "mimi://a.example/u/alice"
            token_file = "/tmp/token"
            state_dir = "/tmp/state"
            listen = "{listen}"
            "#
        )
    }

    #[test]
    fn loopback_listen_addresses_are_accepted() {
        for listen in ["127.0.0.1:0", "127.0.0.1:8484", "[::1]:8484"] {
            let config = Config::parse(&config_with_listen(listen)).unwrap();
            assert_eq!(config.listen, Some(listen.parse().unwrap()));
            assert_eq!(config.sync_interval_ms, DEFAULT_SYNC_INTERVAL_MS);
            assert_eq!(config.key_packages, DEFAULT_KEY_PACKAGES);
            assert_eq!(config.invites, Invites::FromAllowed);
            assert!(
                config.full_tree_hubs.is_empty(),
                "distributionService by default"
            );
            assert!(config.unfranked_from.is_empty(), "none by default");
        }
        let config = Config::parse(&format!(
            "{}\nunfranked_from = [\"mimi.other.example\"]",
            config_with_listen("127.0.0.1:0")
        ))
        .unwrap();
        assert_eq!(config.unfranked_from, ["mimi.other.example"]);
        let config = Config::parse(&format!(
            "{}\n[franking]\ndefault = \"require\"\n[franking.peers.\"Peer.Example\"]\nmode = \"allow\"",
            config_with_listen("127.0.0.1:0")
        ))
        .unwrap();
        let settings = config.franking.settings();
        assert_eq!(
            settings.default,
            mimid_agent_core::peers::FrankingMode::Require
        );
        assert_eq!(
            settings.peers["peer.example"],
            mimid_agent_core::peers::FrankingMode::Allow
        );
        assert!(
            Config::parse(&format!(
                "{}\n[franking]\ndefault = \"sometimes\"",
                config_with_listen("127.0.0.1:0")
            ))
            .is_err()
        );
        let config = Config::parse(&format!(
            "{}\nfull_tree_hubs = [\"mimi.hub.example\"]",
            config_with_listen("127.0.0.1:0")
        ))
        .unwrap();
        assert_eq!(config.full_tree_hubs, ["mimi.hub.example"]);
    }

    /// The agent reaches its server over the live stream only (decision
    /// mimid-1wgh.177): a file that still chooses a binding is refused, so
    /// an operator who wrote `binding = "jmap"` learns it no longer
    /// exists, rather than having it ignored.
    #[test]
    fn the_removed_binding_key_is_refused() {
        for value in ["jmap", "stream"] {
            let text = format!(
                "{}\nbinding = \"{value}\"",
                config_with_listen("127.0.0.1:0")
            );
            let error = Config::parse(&text).unwrap_err();
            assert!(matches!(error, ConfigError::Parse(_)), "{error:?}");
            let source = std::error::Error::source(&error).map(ToString::to_string);
            assert!(
                source.as_deref().is_some_and(|s| s.contains("binding")),
                "{error:?}"
            );
        }
    }

    /// Decision mimid-1wgh.237: the self room is on unless the file
    /// turns it off, with no `[self_room]` table or with one that does
    /// not name `enabled`; and a change needs a restart.
    #[test]
    fn the_self_room_is_on_by_default() {
        let base = config_with_listen("127.0.0.1:0");
        let config = Config::parse(&base).unwrap();
        assert!(config.self_room.enabled, "no table");
        assert_eq!(config.self_room, SelfRoomSetting::default());
        let named = Config::parse(&format!("{base}\n[self_room]\nshare_reads = true\n")).unwrap();
        assert!(named.self_room.enabled, "a table without the key");
        let off = Config::parse(&format!("{base}\n[self_room]\nenabled = false\n")).unwrap();
        assert!(!off.self_room.enabled, "turned off");
        assert_eq!(
            off.changes_against(&config).needs_restart,
            ["[self_room]"],
            "read by the daemon at start only"
        );
    }

    /// Decision mimid-1wgh.226: read sharing is off unless asked for,
    /// with or without `[self_room]`, and a change needs a restart.
    #[test]
    fn share_reads_is_off_by_default() {
        let base = config_with_listen("127.0.0.1:0");
        let config = Config::parse(&base).unwrap();
        assert!(!config.self_room.share_reads);
        let config = Config::parse(&format!("{base}\n[self_room]\nenabled = true\n")).unwrap();
        assert!(config.self_room.enabled);
        assert!(
            !config.self_room.share_reads,
            "enabled alone shares no reads"
        );
        let on = Config::parse(&format!(
            "{base}\n[self_room]\nenabled = true\nshare_reads = true\n"
        ))
        .unwrap();
        assert!(on.self_room.share_reads);
        assert_eq!(
            on.changes_against(&config).needs_restart,
            ["[self_room]"],
            "read by the daemon at start only"
        );
    }

    #[test]
    fn blob_quota_defaults_and_parses() {
        let base = config_with_listen("127.0.0.1:0");
        let config = Config::parse(&base).unwrap();
        assert_eq!(
            config.blob_quota(),
            mimid_agent_jmap::BlobQuota::new(256 * 1024 * 1024, 256)
        );
        let config = Config::parse(&format!(
            "{base}\nblob_quota_bytes = 1000\nblob_quota_count = 3"
        ))
        .unwrap();
        assert_eq!(
            config.blob_quota(),
            mimid_agent_jmap::BlobQuota::new(1000, 3)
        );
        assert!(Config::parse(&format!("{base}\nblob_quota_bytes = -1")).is_err());
    }

    /// `creating_expiry_secs` defaults to the agent's 24 hours, parses with
    /// 0 allowed for legacy records, needs a restart, and refuses a value
    /// whose milliseconds the agent's clock cannot hold
    /// (bead mimid-hehk.269).
    #[test]
    fn creating_expiry_defaults_parses_and_is_bounded() {
        let base = config_with_listen("127.0.0.1:0");
        let config = Config::parse(&base).unwrap();
        assert_eq!(
            config.creating_expiry_secs,
            mimid_agent_core::DEFAULT_CREATING_EXPIRY.as_secs()
        );
        assert_eq!(config.creating_expiry_secs, 86_400);
        assert_eq!(
            config.creating_expiry(),
            mimid_agent_core::DEFAULT_CREATING_EXPIRY
        );
        let custom = Config::parse(&format!("{base}\ncreating_expiry_secs = 60")).unwrap();
        assert_eq!(custom.creating_expiry(), Duration::from_secs(60));
        assert_eq!(
            custom.changes_against(&config).needs_restart,
            ["creating_expiry_secs"]
        );
        let now = Config::parse(&format!("{base}\ncreating_expiry_secs = 0")).unwrap();
        assert_eq!(now.creating_expiry(), Duration::ZERO);
        assert!(matches!(
            Config::parse(&format!(
                "{base}\ncreating_expiry_secs = {}",
                MAX_CREATING_EXPIRY_SECS + 1
            )),
            Err(ConfigError::OutOfRange("creating_expiry_secs"))
        ));
        assert!(Config::parse(&format!("{base}\ncreating_expiry_secs = -1")).is_err());
    }

    /// `connections_per_user` defaults to the store's constant, parses,
    /// refuses 0, and needs a restart (bead mimid-vc8m.13).
    #[test]
    fn connections_per_user_defaults_parses_and_refuses_zero() {
        let base = config_with_listen("127.0.0.1:0");
        let config = Config::parse(&base).unwrap();
        assert_eq!(
            config.connections_per_user,
            mimid_agent_store::connections::MAX_CONNECTIONS_PER_USER
        );
        let two = Config::parse(&format!("{base}\nconnections_per_user = 2")).unwrap();
        assert_eq!(two.connections_per_user, 2);
        assert_eq!(
            two.changes_against(&config).needs_restart,
            ["connections_per_user"]
        );
        assert!(matches!(
            Config::parse(&format!("{base}\nconnections_per_user = 0")),
            Err(ConfigError::OutOfRange("connections_per_user"))
        ));
        assert!(Config::parse(&format!("{base}\nconnections_per_user = -1")).is_err());
    }

    /// The agent takes the server's `[telemetry]` table (bead
    /// mimid-c90r), exports nothing without it, and reads it as
    /// strictly as every other table.
    #[test]
    fn telemetry_is_off_without_the_table_and_parses_with_it() {
        let base = config_with_listen("127.0.0.1:0");
        assert!(Config::parse(&base).unwrap().telemetry.is_none());
        let config = Config::parse(&format!(
            "{base}\n[telemetry]\nendpoint = \"http://127.0.0.1:4318\"\nmetrics = false\n"
        ))
        .unwrap();
        let telemetry = config.telemetry.expect("the table was given");
        assert_eq!(telemetry.endpoint, "http://127.0.0.1:4318");
        assert_eq!(telemetry.service_name, "mimid");
        assert!(telemetry.traces);
        assert!(telemetry.logs);
        assert!(!telemetry.metrics, "metrics = false was read");
        assert!(
            Config::parse(&format!(
                "{base}\n[telemetry]\nendpoint = \"http://127.0.0.1:4318\"\nspan = \"info\"\n"
            ))
            .is_err(),
            "an unknown key in the table is refused"
        );
    }

    /// A PEM fixture of mimi-mls's x509 tests (generate.py, PROVENANCE).
    fn x509_fixture(name: &str) -> String {
        format!(
            "{}/../mimi-mls/tests/fixtures/x509/{name}",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    #[test]
    fn x509_is_off_without_anchors_and_reads_pem_files() {
        let config = Config::parse(&config_with_listen("127.0.0.1:0")).unwrap();
        assert_eq!(config.x509.to_trust_store().unwrap().map(|_| ()), None);
        let config = Config::parse(&format!(
            "{}\n[x509]\nanchors = [\"{}\"]\nintermediates = [\"{}\"]\n",
            config_with_listen("127.0.0.1:0"),
            x509_fixture("ec-root.pem"),
            x509_fixture("ec-int.pem"),
        ))
        .unwrap();
        let trust = config.x509.to_trust_store().unwrap().expect("anchors");
        assert_eq!((trust.anchor_count(), trust.intermediate_count()), (1, 1));
        // Intermediates alone, a missing file, a file with no PEM
        // certificate and an unknown key are refused.
        for table in [
            format!("intermediates = [\"{}\"]", x509_fixture("ec-int.pem")),
            "anchors = [\"/nonexistent/root.pem\"]".to_owned(),
            format!("anchors = [\"{}\"]", x509_fixture("ec-root.der")),
        ] {
            let config = Config::parse(&format!(
                "{}\n[x509]\n{table}\n",
                config_with_listen("127.0.0.1:0")
            ))
            .unwrap();
            assert!(config.x509.to_trust_store().is_err(), "{table}");
        }
        assert!(
            Config::parse(&format!(
                "{}\n[x509]\nanchor = []\n",
                config_with_listen("127.0.0.1:0")
            ))
            .is_err()
        );
    }

    #[test]
    fn did_webvh_defaults_to_basic_with_support_and_parses() {
        let config = Config::parse(&config_with_listen("127.0.0.1:0")).unwrap();
        let agent = config.did_webvh.to_agent().unwrap();
        assert!(agent.support);
        assert!(agent.log_file.is_none());
        assert_eq!(agent.code_points.credential_type(), 0xf013);
        assert_eq!(agent.code_points.heads_component(), 0xf013);
        let config = Config::parse(&format!(
            "{}\n[did_webvh]\nsupport = false\ncredential_type = 0xf008\n\
             heads_component = 0xf014\nlog_file = \"/x/did.jsonl\"\n",
            config_with_listen("127.0.0.1:0")
        ))
        .unwrap();
        let agent = config.did_webvh.to_agent().unwrap();
        assert!(!agent.support);
        assert_eq!(agent.code_points.credential_type(), 0xf008);
        assert_eq!(agent.code_points.heads_component(), 0xf014);
        assert_eq!(agent.log_file.as_deref(), Some(Path::new("/x/did.jsonl")));
        // basic (0x0001) cannot be the did_webvh credential type.
        let refused = Config::parse(&format!(
            "{}\n[did_webvh]\ncredential_type = 1\n",
            config_with_listen("127.0.0.1:0")
        ));
        assert!(
            matches!(refused, Err(ConfigError::OutOfRange("did_webvh"))),
            "{refused:?}"
        );
        // app_components (0x0001) cannot be the record's component.
        let refused = Config::parse(&format!(
            "{}\n[did_webvh]\nheads_component = 1\n",
            config_with_listen("127.0.0.1:0")
        ));
        assert!(
            matches!(refused, Err(ConfigError::OutOfRange("did_webvh"))),
            "{refused:?}"
        );
        // The extension form's setting is gone (bead mimid-1wgh.4.81.34).
        let refused = Config::parse(&format!(
            "{}\n[did_webvh]\nheads_extension_type = 0x0013\n",
            config_with_listen("127.0.0.1:0")
        ));
        assert!(refused.is_err(), "{refused:?}");
    }

    #[test]
    fn jmap_is_on_and_irc_off_by_default() {
        let config = Config::parse(&config_with_listen("127.0.0.1:0")).unwrap();
        assert!(config.jmap.enabled);
        assert_eq!(config.irc, None);
        let config = Config::parse(&format!(
            "{}\n[jmap]\nenabled = true\n",
            config_with_listen("127.0.0.1:0")
        ))
        .unwrap();
        assert!(config.jmap.enabled);
        assert_eq!(config.irc, None);
    }

    #[test]
    fn an_empty_irc_table_takes_the_defaults() {
        let config =
            Config::parse(&format!("{}\n[irc]\n", config_with_listen("127.0.0.1:0"))).unwrap();
        let irc = config.irc.unwrap();
        assert_eq!(irc.listen, "127.0.0.1:6667".parse().unwrap());
        assert_eq!(irc.server_name, "mimid.invalid");
        assert_eq!(irc, IrcSetting::default());
        assert!(config.jmap.enabled, "[irc] leaves JMAP on");
    }

    #[test]
    fn every_irc_and_jmap_key_parses() {
        let config = Config::parse(&format!(
            "{}\n[jmap]\nenabled = false\n[irc]\nlisten = \"[::1]:6697\"\n\
             server_name = \"irc.alice.example\"\nwebpush = false\n",
            config_with_listen("127.0.0.1:0")
        ))
        .unwrap();
        assert!(!config.jmap.enabled);
        assert_eq!(
            config.irc,
            Some(IrcSetting {
                listen: "[::1]:6697".parse().unwrap(),
                server_name: "irc.alice.example".to_owned(),
                listen_tls: None,
                webpush: false,
            })
        );
        for name in [
            "a.b",
            "mimid.invalid",
            "x-1.y-2.z",
            &format!("{}.b", "a".repeat(61)),
        ] {
            let config = Config::parse(&format!(
                "{}\n[irc]\nserver_name = \"{name}\"\n",
                config_with_listen("127.0.0.1:0")
            ))
            .unwrap();
            assert_eq!(config.irc.unwrap().server_name, name);
        }
    }

    /// Oracle: docs/design/agent-frontends.md §5: `listen` may be left
    /// out when `[irc]` is set and JMAP is off; JMAP needs it.
    #[test]
    fn listen_is_optional_only_with_jmap_off() {
        let without = r#"
            server_url = "http://127.0.0.1:8080"
            user_uri = "mimi://a.example/u/alice"
            token_file = "/tmp/token"
            state_dir = "/tmp/state"
        "#;
        let config =
            Config::parse(&format!("{without}\n[jmap]\nenabled = false\n[irc]\n")).unwrap();
        assert_eq!(config.listen, None);
        assert!(config.irc.is_some());
        for text in [
            format!("{without}\n[irc]\n"),
            without.to_owned(),
            format!("{without}\n[jmap]\nenabled = true\n"),
        ] {
            let refused = Config::parse(&text);
            assert!(matches!(refused, Err(ConfigError::NoListen)), "{refused:?}");
        }
        let refused = Config::parse(&format!("{without}\n[jmap]\nenabled = false\n"));
        assert!(
            matches!(refused, Err(ConfigError::NothingServed)),
            "{refused:?}"
        );
    }

    #[test]
    fn jmap_off_without_irc_is_refused() {
        let refused = Config::parse(&format!(
            "{}\n[jmap]\nenabled = false\n",
            config_with_listen("127.0.0.1:0")
        ));
        assert!(
            matches!(refused, Err(ConfigError::NothingServed)),
            "{refused:?}"
        );
    }

    /// Every front-end transport is off by default, and with any one on
    /// the daemon serves something even with JMAP off and no `[irc]`.
    #[test]
    fn the_frontend_is_off_by_default_and_counts_as_served() {
        let base = config_with_listen("127.0.0.1:0");
        let default = Config::parse(&base).unwrap().frontend;
        assert_eq!(default, FrontendSetting::default());
        assert!(!default.serves());
        assert_eq!(
            default.socket_path(Path::new("/tmp/state")),
            Path::new("/tmp/state/frontend.sock")
        );
        for table in [
            "enabled = true",
            "enabled = true\npath = \"/run/user/1000/fe.sock\"",
            "listen = \"127.0.0.1:8486\"",
            "listen = \"[::1]:8486\"",
        ] {
            let on = Config::parse(&format!(
                "{base}\n[jmap]\nenabled = false\n[frontend]\n{table}\n"
            ))
            .unwrap_or_else(|e| panic!("{table}: {e}"));
            assert!(on.frontend.serves(), "{table}");
        }
        let unknown = Config::parse(&format!("{base}\n[frontend]\nport = 1\n"));
        assert!(matches!(unknown, Err(ConfigError::Parse(_))), "{unknown:?}");
        // The table's old name is gone, not an alias (decision
        // mimid-1wgh.334 item 1 as Mark decided it).
        let old = Config::parse(&format!("{base}\n[frontend_socket]\nenabled = true\n"));
        assert!(matches!(old, Err(ConfigError::Parse(_))), "{old:?}");
    }

    /// `[frontend]`'s checks (decision mimid-1wgh.334): plain TCP on
    /// loopback only, TLS and the WebSocket only with `[tls]` (the
    /// WebSocket an address, with JMAP off too), and a path only
    /// absolute and with `enabled`.
    #[test]
    fn frontend_settings_are_checked() {
        let base = config_with_listen("127.0.0.1:0");
        let parse = |table: &str| Config::parse(&format!("{base}\n[frontend]\n{table}\n"));
        for listen in ["0.0.0.0:8486", "[::]:8486", "192.0.2.1:8486"] {
            assert!(
                matches!(
                    parse(&format!("listen = \"{listen}\"")),
                    Err(ConfigError::FrontendNotLoopback(_))
                ),
                "{listen}"
            );
        }
        assert!(matches!(
            parse("listen_tls = \"0.0.0.0:8487\""),
            Err(ConfigError::NoTls("[frontend] listen_tls"))
        ));
        for table in [
            "path = \"/run/fe.sock\"",
            "enabled = true\npath = \"fe.sock\"",
        ] {
            assert!(
                matches!(parse(table), Err(ConfigError::Frontend(_))),
                "{table}"
            );
        }
        // The WebSocket is TLS only, on a listener of its own: it needs
        // [tls] and not [jmap] listen_tls (decision mimid-1wgh.334 item
        // 7 as Mark revised it).
        assert!(matches!(
            parse("websocket = \"0.0.0.0:8488\""),
            Err(ConfigError::NoTls("[frontend] websocket"))
        ));
        // The boolean of before is no address: a clean break, no alias.
        for old in ["websocket = true", "websocket = false"] {
            assert!(matches!(parse(old), Err(ConfigError::Parse(_))), "{old}");
        }
        let tls = "[tls]\nsource = \"files\"\nnames = [\"a.example\"]\n\
                   [tls.files]\ncert = \"/x/cert.pem\"\nkey = \"/x/key.pem\"\n";
        let own = Config::parse(&format!(
            "{base}\n[jmap]\nenabled = false\n{tls}[frontend]\nwebsocket = \"0.0.0.0:8488\"\n"
        ))
        .unwrap();
        assert_eq!(
            own.frontend.websocket,
            Some("0.0.0.0:8488".parse().unwrap())
        );
        assert!(own.frontend.serves());
    }

    /// Decision mimid-1wgh.92: `[irc] listen` takes any address, the
    /// operator controlling exposure. The agent's own HTTP `listen` is
    /// unchanged and still refuses one.
    #[test]
    fn any_irc_listen_address_is_accepted() {
        for listen in [
            "127.0.0.1:6667",
            "0.0.0.0:6667",
            "[::]:6667",
            "192.168.1.10:6667",
            "[2001:db8::1]:6667",
            "[::ffff:127.0.0.1]:6667",
            "192.168.1.2:6667",
        ] {
            let config = Config::parse(&format!(
                "{}\n[irc]\nlisten = \"{listen}\"\n",
                config_with_listen("127.0.0.1:0")
            ))
            .unwrap_or_else(|e| panic!("{listen}: {e:?}"));
            assert_eq!(
                config.irc.expect("[irc] parsed").listen,
                listen.parse().unwrap()
            );
        }
        // The HTTP listener keeps its own rule.
        assert!(matches!(
            Config::parse(&config_with_listen("192.168.1.10:8484")),
            Err(ConfigError::NotLoopback(_))
        ));
    }

    /// `[provider] admin` is the hub's loopback admin API: a loopback
    /// address parses, any other is refused, and a token file without
    /// the address is refused (bead mimid-vc8m.7.1).
    #[test]
    fn the_provider_admin_address_is_loopback_only() {
        let base = config_with_listen("127.0.0.1:0");
        for admin in ["127.0.0.1:8081", "[::1]:8081"] {
            let config = Config::parse(&format!(
                "{base}\n[provider]\nadmin = \"{admin}\"\nadmin_token_file = \"/t\"\n"
            ))
            .unwrap_or_else(|e| panic!("{admin}: {e:?}"));
            assert_eq!(config.provider.admin, Some(admin.parse().unwrap()));
        }
        assert!(matches!(
            Config::parse(&format!(
                "{base}\n[provider]\nadmin = \"192.168.1.10:8081\"\n"
            )),
            Err(ConfigError::ProviderNotLoopback(_))
        ));
        assert!(matches!(
            Config::parse(&format!("{base}\n[provider]\nadmin_token_file = \"/t\"\n")),
            Err(ConfigError::Users(_))
        ));
        assert_eq!(
            Config::parse(&base).unwrap().provider,
            ProviderSetting::default()
        );
    }

    #[test]
    fn bad_irc_server_names_are_refused() {
        for name in [
            "",
            "mimid",
            ".invalid",
            "mimid.",
            "mimid..invalid",
            "mimid invalid.x",
            "nick!user@host.x",
            "m\u{00ed}mid.invalid",
            &format!("{}.b", "a".repeat(62)),
        ] {
            let refused = Config::parse(&format!(
                "{}\n[irc]\nserver_name = \"{name}\"\n",
                config_with_listen("127.0.0.1:0")
            ));
            assert!(
                matches!(&refused, Err(ConfigError::IrcServerName(n)) if n == name),
                "{name:?}: {refused:?}"
            );
        }
    }

    #[test]
    fn unknown_keys_in_jmap_and_irc_are_refused() {
        let base = config_with_listen("127.0.0.1:0");
        for table in [
            "[jmap]\nport = 1",
            "[jmap]\nenabled = \"no\"",
            "[irc]\npassword = \"x\"",
            "[irc]\nlisten = \"127.0.0.1\"",
            "[irc]\nlisten = 6667",
            "irc = true",
            "jmap = false",
        ] {
            let refused = Config::parse(&format!("{base}\n{table}\n"));
            assert!(
                matches!(refused, Err(ConfigError::Parse(_))),
                "{table}: {refused:?}"
            );
        }
    }

    #[test]
    fn non_loopback_listen_addresses_are_refused() {
        for listen in [
            "0.0.0.0:8484",
            "[::]:8484",
            "192.168.1.10:8484",
            "10.0.0.1:8484",
            "[2001:db8::1]:8484",
            // Loopback addresses, but not the names the endpoint's Host
            // check answers to: such a listener would serve nobody (bead
            // mimid-hehk.192).
            "127.0.0.2:8484",
            "127.1.2.3:8484",
            // An IPv4-mapped loopback is not ::1.
            "[::ffff:127.0.0.1]:8484",
        ] {
            match Config::parse(&config_with_listen(listen)) {
                Err(ConfigError::NotLoopback(addr)) => {
                    assert_eq!(addr, listen.parse().unwrap());
                }
                other => panic!("{listen}: {other:?}"),
            }
        }
    }

    #[test]
    fn unknown_keys_and_bad_values_are_refused() {
        let base = config_with_listen("127.0.0.1:0");
        assert!(matches!(
            Config::parse(&format!("{base}\nextra = 1")),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            Config::parse(&format!("{base}\ninvites = \"sometimes\"")),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            Config::parse(&format!("{base}\nsync_interval_ms = 1")),
            Err(ConfigError::OutOfRange("sync_interval_ms"))
        ));
        assert!(matches!(
            Config::parse(&format!("{base}\nkey_packages = 65")),
            Err(ConfigError::OutOfRange("key_packages"))
        ));
        let bad_url = base.replace("http://127.0.0.1:8080", "ftp://x");
        assert!(matches!(
            Config::parse(&bad_url),
            Err(ConfigError::ServerUrl(_))
        ));
        for good in [
            "http://localhost:5173",
            "https://app.example",
            "http://127.0.0.1:3000",
            "http://[::1]:3000",
        ] {
            let config = Config::parse(&format!("{base}\nallowed_origins = [\"{good}\"]")).unwrap();
            assert_eq!(config.allowed_origins, [good]);
        }
        for bad in [
            "*",
            "null",
            "http://",
            "localhost:5173",
            "ftp://app.example",
            "http://app.example/",
            "http://app.example/path",
            "http://App.example",
            "HTTP://app.example",
            "http://app.example:",
            "http://app.example:99999",
            "http://user@app.example",
            "http://app.example?x",
            "http://[::1",
        ] {
            assert!(
                matches!(
                    Config::parse(&format!("{base}\nallowed_origins = [\"{bad}\"]")),
                    Err(ConfigError::Origin(_))
                ),
                "{bad}"
            );
        }
        let any = Config::parse(&format!("{base}\ninvites = \"any\"")).unwrap();
        assert_eq!(InvitePolicy::from(any.invites), InvitePolicy::Any);
    }
    /// Every setting the reload names, named one at a time: the key the
    /// file holds, and the side `Config::changes_against` puts it on
    /// (docs/design/agent-frontends.md §7.38). A new top-level key is
    /// caught by that function's exhaustive destructuring instead, at
    /// compile time, which no test can do.
    #[test]
    fn changes_against_names_each_setting_that_moved() {
        let base = format!(
            "{}\ninvites = \"from-allowed\"\n\
             [irc]\nserver_name = \"mimid.invalid\"\n\
             [tls]\nsource = \"files\"\nnames = [\"a.example\"]\n\
             [tls.files]\ncert = \"/x/cert.pem\"\nkey = \"/x/key.pem\"\n\
             [telemetry]\nendpoint = \"http://127.0.0.1:4318\"\n",
            config_with_listen("127.0.0.1:8484")
        );
        let running = Config::parse(&base).unwrap();
        // The same text again: a reload of an untouched file names
        // nothing, so the user is told it has not changed.
        let changes = Config::parse(&base).unwrap().changes_against(&running);
        assert!(changes.applied.is_empty() && changes.needs_restart.is_empty());
        // The path the file was read from is not a setting of it: two
        // configurations of one text loaded from different files have
        // not changed.
        let mut loaded = Config::parse(&base).unwrap();
        loaded.source = Some(PathBuf::from("/x/agent.toml"));
        let changes = loaded.changes_against(&running);
        assert!(changes.applied.is_empty() && changes.needs_restart.is_empty());

        let moved = |from: &str, to: &str| {
            let text = base.replace(from, to);
            assert_ne!(text, base, "{from:?} is in the configuration");
            Config::parse(&text).unwrap().changes_against(&running)
        };
        // The one setting a running daemon takes.
        let changes = moved("invites = \"from-allowed\"", "invites = \"never\"");
        assert_eq!(changes.applied, ["invites"]);
        assert!(changes.needs_restart.is_empty());
        // Everything else, each by its own name, and a table by the
        // table's: no key inside one of them is reloadable, so the table
        // is what the report can name.
        for (from, to, key) in [
            (
                "server_url = \"http://127.0.0.1:8080\"",
                "server_url = \"http://127.0.0.1:9090\"",
                "server_url",
            ),
            (
                "listen = \"127.0.0.1:8484\"",
                "listen = \"127.0.0.1:8485\"",
                "listen",
            ),
            (
                "user_uri = \"mimi://a.example/u/alice\"",
                "user_uri = \"mimi://a.example/u/bob\"",
                "user_uri",
            ),
            (
                "token_file = \"/tmp/token\"",
                "token_file = \"/tmp/token2\"",
                "token_file",
            ),
            (
                "state_dir = \"/tmp/state\"",
                "state_dir = \"/tmp/state2\"",
                "state_dir",
            ),
            (
                "server_name = \"mimid.invalid\"",
                "server_name = \"other.invalid\"",
                "[irc]",
            ),
            (
                "names = [\"a.example\"]",
                "names = [\"b.example\"]",
                "[tls]",
            ),
            (
                "endpoint = \"http://127.0.0.1:4318\"",
                "endpoint = \"http://127.0.0.1:4319\"",
                "[telemetry]",
            ),
        ] {
            let changes = moved(from, to);
            assert_eq!(changes.needs_restart, [key], "{from:?} -> {to:?}");
            assert!(changes.applied.is_empty(), "{from:?} -> {to:?}");
        }
        // A setting the running configuration left at its default is
        // changed by a file that names it. Added above the tables, since
        // a key after one of them would belong to it.
        let added = |keys: &str| {
            let text = base.replace(
                "invites = \"from-allowed\"\n",
                &format!("invites = \"from-allowed\"\n{keys}\n"),
            );
            Config::parse(&text).unwrap().changes_against(&running)
        };
        assert_eq!(
            added("sync_interval_ms = 1000").needs_restart,
            ["sync_interval_ms"]
        );
        assert_eq!(
            added("key_packages = 7\nsync_interval_ms = 1000").needs_restart,
            ["sync_interval_ms", "key_packages"]
        );
    }

    /// `[server_tls] roots` (bead mimid-9ebz): a PEM CA file is read into
    /// its DER; a file that is missing, holds no certificate or holds a
    /// block that is no certificate refuses the configuration, naming the
    /// file; a change needs a restart.
    #[test]
    fn server_tls_roots_are_read_and_a_bad_file_is_refused() {
        let fixture = |name: &str| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/tls")
                .join(name)
        };
        let base = config_with_listen("127.0.0.1:8484");
        let running = Config::parse(&base).unwrap();
        assert!(running.server_tls.read_roots().unwrap().is_empty());
        let with = |path: &Path| {
            Config::parse(&format!(
                "{base}\n[server_tls]\nroots = [\"{}\"]\n",
                path.display()
            ))
        };
        let config = with(&fixture("ca.pem")).unwrap();
        // The oracle: the base64 between the PEM armour, decoded apart
        // from the parser under test.
        let pem = std::fs::read_to_string(fixture("ca.pem")).unwrap();
        let body: String = pem
            .lines()
            .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE"))
            .skip(1)
            .take_while(|l| !l.starts_with("-----END"))
            .collect();
        let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body).unwrap();
        assert_eq!(config.server_tls.read_roots().unwrap(), [der]);
        assert_eq!(
            config.changes_against(&running).needs_restart,
            ["[server_tls]"]
        );

        let dir = std::env::temp_dir().join(format!("mimid-server-roots-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let not_a_certificate = dir.join("garbage.pem");
        std::fs::write(
            &not_a_certificate,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        for path in [
            PathBuf::from("/nonexistent/server-ca.pem"),
            fixture("server.key"),
            not_a_certificate,
        ] {
            match with(&path) {
                Err(error @ ConfigError::ServerRoots { .. }) => {
                    let ConfigError::ServerRoots { path: named, .. } = &error else {
                        unreachable!()
                    };
                    assert_eq!(named, &path);
                    assert!(
                        error.to_string().contains(&path.display().to_string()),
                        "{error}"
                    );
                }
                other => panic!("{}: {other:?}", path.display()),
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(matches!(
            Config::parse(&format!("{base}\n[server_tls]\nroot = []\n")),
            Err(ConfigError::Parse(_))
        ));
    }

    /// AGENTS.md's limit rule over a file a client can have read again
    /// as often as it likes (docs/design/agent-frontends.md §7.38): the
    /// bound is at the read both the start and the reload go through, so
    /// a file the agent started from is a file it can reload.
    #[test]
    fn a_config_file_over_the_limit_is_refused() {
        let dir = std::env::temp_dir().join(format!("mimid-config-limit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.toml");
        let base = config_with_listen("127.0.0.1:8484");
        // Comment octets up to the limit exactly, then one more. The
        // padding is a marker, so the refusal can be shown to carry
        // nothing of what the file holds.
        let pad = |len: usize| format!("{base}\n# SECRET {}\n", "p".repeat(len));
        let at_limit = MAX_CONFIG_BYTES as usize - pad(0).len();
        std::fs::write(&path, pad(at_limit)).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            MAX_CONFIG_BYTES,
            "the fixture is the limit exactly"
        );
        let config = Config::load(&path).expect("a file at the limit is read");
        assert_eq!(config.loaded_from(), Some(path.as_path()));
        std::fs::write(&path, pad(at_limit + 1)).unwrap();
        let error = Config::load(&path).expect_err("one octet more is refused");
        assert!(
            matches!(error, ConfigError::TooBig { limit, .. } if limit == MAX_CONFIG_BYTES),
            "{error:?}"
        );
        // The refusal says nothing of what the file holds.
        assert!(!error.to_string().contains("SECRET"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `Config::parse` builds a configuration with no file behind it,
    /// which is what an embedder and every other test here has, and
    /// which REHASH answers with a line saying there is nothing to read.
    #[test]
    fn a_parsed_configuration_was_loaded_from_nowhere() {
        let config = Config::parse(&config_with_listen("127.0.0.1:8484")).unwrap();
        assert_eq!(config.loaded_from(), None);
    }
    /// Why a refused reload may report nothing but the variant's own
    /// wording (docs/design/agent-frontends.md §7.38): the `toml` error
    /// under it quotes the line it stumbled on, and the one secret this
    /// file carries inline is `[tls.acme.acme-dns] password`. The
    /// canary over the wire and the log is mimid-agent
    /// `tests/rehash_no_password_in_logs.rs`; this pins the two
    /// spellings apart.
    #[test]
    fn a_parse_error_says_nothing_of_the_file_though_its_source_does() {
        let secret = "acme-dns-password-5f3a1c";
        let text = format!(
            "{}\n[tls]\nsource = \"files\"\n[tls.acme.acme-dns]\npassword = \"{secret}\n",
            config_with_listen("127.0.0.1:8484")
        );
        let error = Config::parse(&text).expect_err("the string is not closed");
        assert_eq!(error.to_string(), "invalid config file");
        let source = std::error::Error::source(&error).expect("the toml error is the source");
        assert!(
            source.to_string().contains(secret),
            "the source quotes the line, which is why it is never shown: {source}"
        );
    }
}
