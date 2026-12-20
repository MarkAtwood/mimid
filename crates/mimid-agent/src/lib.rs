//! The `mimid-agent` daemon (bead mimid-1wgh.13.10): every enabled user's
//! MIMI rooms as a JMAP Chat endpoint on the loopback interface, and with
//! `[jmap] listen_tls` over TLS on any address, so a standard JMAP
//! Chat client can be a MIMI client (decision mimid-1wgh.38: mimid ships
//! no UI of its own), and with `[irc]` as an IRC server, so a stock IRC
//! client can be one too (mimid-agent-irc).
//!
//! The daemon opens a [`mimid_agent_core::Agent`] for each enabled user
//! against their mimid server, keeps one-time KeyPackages published, and serves
//! the [`mimid_agent_jmap::AgentChat`] dispatcher over HTTP: the Session at
//! `GET /.well-known/jmap`, the API at `POST /jmap/api` and EventSource
//! push at `GET /jmap/eventsource`, and upload and download at
//! `POST /jmap/upload/{accountId}/` and
//! `GET /jmap/download/{accountId}/{blobId}/{name}` (RFC 8620 §2, §3,
//! §7.3, §6.1, §6.2; see the `http` module for the request checks).
//!
//! The daemon builds the plaintext store first
//! ([`mimid_agent_store::Store`]: the agent, the records in the agent's
//! database `<state_dir>/mimid.sqlite`, the blob store, the change feed), then puts
//! the JMAP front end over it ([`mimid_agent_jmap::AgentChat::over`]),
//! unless the configuration has `[jmap] enabled = false`: then the store
//! syncs as ever, the HTTP listener still serves the routes that are not
//! JMAP's -- the did:webvh log endpoint, `/mimid/state`, `/mimid/sync`,
//! `/mimid/do`, attachment links, the CA setup page with `[tls] source =
//! "local-ca"`, and the operator's users endpoint, including its
//! `?user=<name>` selection for `do`, `sync` and live state -- and only
//! the JMAP paths answer `404`; once JMAP is on again, what the store
//! recorded
//! meanwhile is shown as JMAP objects made new from the records
//! (docs/design/agent-frontends.md §7.11; the `http` module). Without
//! `listen` there is no HTTP listener. With `[irc]` the IRC front end
//! ([`mimid_agent_irc::IrcFrontEnd`]) serves the same store on
//! `[irc].listen`: its clients authenticate with an app password, or
//! with the local token while the agent has one user, by SASL PLAIN or
//! as the server password (`PASS`), or with an app password by SASL
//! SCRAM-SHA-256 (mimid-agent-irc; docs/design/frontend-auth.md §4.1).
//! A background loop calls [`mimid_agent_store::Store::sync`], the agent's
//! only journal consumer, at once after a client's `Chat/set` or
//! `Message/set` and after any write the agent acts on
//! ([`mimid_agent_store::Store::sync_wanted`]), whenever the server's
//! live stream (`<server_url>/mimid/live`, the only protocol between
//! agent and server; decision mimid-1wgh.177) delivers something, while
//! that stream is down after a delay doubling from 1 s to 60 s
//! (`mimid_agent_core::RETRY_MIN`, `RETRY_MAX`) so the sync opens it
//! again, and after `sync_interval_ms` without a sync,
//! the fallback for while that stream is down (see [`config`]). The agent's EventSource clients get
//! a StateChange whenever the store publishes changes (each save that has
//! some) or a request moves the state of `Chat`, `Message`, `ChatContact`
//! or `ReadPosition`, and a `ping` event at the interval they asked for
//! while nothing else is sent, written only while the agent is free: a
//! client that reads pings as "the agent is working" is not told yes by
//! a timer while a wedged agent is the reason no change has come
//! (decision mimid-1wgh.132).
//!
//! Each user's Session has one account, that user's, with the
//! `urn:ietf:params:jmap:core` and `urn:ietf:params:jmap:chat`, the URNs
//! mimid-server advertises for them. Its `urn:ietf:params:jmap:chat`
//! account capability states what mimid-agent-jmap accepts: `text/plain`
//! bodies of at most [`mimid_agent_core::MAX_TEXT_LEN`] octets, up to
//! [`mimid_agent_jmap::MAX_ATTACHMENTS_PER_MESSAGE`] attachments of at most
//! [`mimid_agent_jmap::MAX_ATTACHMENT_LEN`] octets each, no threads.
//!
//! # Attachments
//!
//! Uploads and received attachments are kept in plaintext in
//! `<state_dir>/blobs` ([`BLOBS_DIR`], mimid-agent-jmap's `BlobStore`:
//! directory 0700, files 0600, each named by the SHA-256 of its content).
//! A client uploads a file ([`MAX_SIZE_UPLOAD`] octets at most, and
//! [`MAX_CONCURRENT_UPLOAD`] uploads at once) and names its `blobId` in a
//! Message's `attachments`; the agent encrypts it, uploads it to the
//! user's mimid server and sends it as a MIMI ExternalPart. A received
//! attachment is fetched and decrypted at sync, and downloads from the
//! same store.
//!
//! # Taking a newer did:webvh log
//!
//! A running daemon takes a newer log from the user's did:webvh controller
//! (draft-atwood-mls-didwebvh-credential-01; bead mimid-1wgh.4.81.28) in
//! two ways, through one check-and-apply path: `POST /mimid/did-webvh/log`
//! ([`didwebvh::DID_WEBVH_LOG_PATH`]) with the log in a JSON body, behind
//! the same Host check, CORS rules and credential check as the JMAP
//! endpoint; and by watching `[did_webvh].log_file`. The log must name this user and
//! extend the one the agent holds; it is then committed to every active
//! room (a revocation removes the revoked devices), or proposed as an
//! Update where the Commit cannot be built. The endpoint answers what
//! happened, room by room, or why the log was refused. The path, body and
//! answer are INVENTED, NOT FROM SPEC; the [`didwebvh`] module documents
//! them.
//!
//! # Configuration and the local token
//!
//! [`Config`] is the TOML file (see the `config` module). The plain HTTP
//! listen address must be loopback, or the daemon refuses to start: it
//! serves plaintext. Both front ends can also listen with TLS on any
//! address — `[jmap] listen_tls` for the HTTP endpoint and
//! `[irc] listen_tls` for IRC — with the certificate `[tls]` names
//! ([`tls`]; client-survey.md decision S1). On first start the daemon
//! makes a random local bearer token in `<state_dir>/agent-token`
//! ([`token::TOKEN_FILE`], mode 0600) and reuses it afterwards. Every
//! request must carry a credential, except where the `http` module's
//! steps 2 and 3 say it need not; that module holds the rule and its
//! exceptions. For the HTTP endpoint the credential is an app password,
//! or that token while it is a user's login (the database has exactly
//! one user, enabled), as `Authorization: Bearer <secret>` or
//! `Authorization: Basic <base64(username:secret)>`. The Basic
//! username, unless empty, must be the app password's user's name; the token names no user, so it is not
//! compared (docs/design/frontend-auth.md §3.4, §3.5, §4.2). Clients
//! running as the user read the token from the file; a client on another
//! device is given an app password.
//!
//! # The front-end socket
//!
//! With `[frontend] enabled` (off by default) the daemon serves
//! the front-end protocol (mimid-frontend;
//! docs/design/agent-frontend-protocol.md) on a Unix socket,
//! `<state_dir>/frontend.sock` or `[frontend] path`, mode 0600 in
//! a 0700 directory, for a front end that runs as its own program. A
//! connection there is taken only from a process of the agent's own uid.
//! `[frontend] listen` serves the same over plain TCP on loopback,
//! `listen_tls` over TLS on any address, and `websocket` at
//! `/mimid/frontend` over TLS, on a listener of its own on any address
//! and on the `[jmap] listen_tls` listener when that is on, each off by
//! default (beads mimid-wmdj.1.10, mimid-wmdj.1.14, mimid-wmdj.1.15).
//! Over every transport the hello must carry a
//! credential, the local token or an app password, checked by the same
//! credential table as every other listener's (decision mimid-1wgh.264).
//! The [`frontend_socket`] module documents the checks, their order and
//! what each request maps to.
//!
//! # Browsers: the Host check and CORS
//!
//! Against DNS rebinding, the HTTP guard refuses a request whose `Host`
//! is not `127.0.0.1:<port>`, `[::1]:<port>` or `localhost:<port>` for
//! the listening port with `421`, before anything else. On the HTTPS listener the `[tls]
//! names` and the listener's own address are accepted at its port as
//! well: they are what its certificate covers, which is what a rebinding
//! page cannot present. A browser client on another origin
//! (a web app served elsewhere) needs that origin in `allowed_origins`:
//! its CORS preflights are then answered without the token (methods `GET,
//! POST, OPTIONS`; headers `Authorization, Content-Type`; no credentials
//! mode), and responses to it carry `Access-Control-Allow-Origin` with
//! that exact origin and `Vary: Origin`. Never `*`. With the list empty,
//! the default, no CORS header is sent. The `http` module documents the
//! order of the checks.
//!
//! # Running
//!
//! `mimid-agent <config.toml>`. `RUST_LOG` filters the log and defaults to
//! `info`. SIGINT or SIGTERM stops it gracefully: no new connections, open
//! EventSource streams end, IRC clients get `ERROR` and are closed,
//! requests in flight and a running sync finish. SIGHUP (bead
//! mimid-1wgh.140.10), like an IRC client's `REHASH`, reads the
//! configuration file again, which puts `invites` in use and names every
//! other setting that changed as one that needs a restart
//! (docs/design/agent-frontends.md §7.38, `reload`). SIGUSR1 logs the
//! daemon's state as one `state_dump` event, and SIGUSR2 switches the
//! log to `debug` and back (bead mimid-1wgh.196).
//! INFO, WARN and ERROR events have stable names (`agent_listening`, with
//! `jmap` and `irc` saying which front ends serve, `agent_sync_failed`,
//! ...), as in mimid-server; no token is ever logged, and no IRC line.
//! `MIMID_LOG_FORMAT=json` writes the log as JSON lines, which is where a
//! name can be seen, and a `[telemetry]` table sends the spans, the
//! events `RUST_LOG` keeps and the metrics to an OpenTelemetry collector
//! as well: both are [`mimid_telemetry`], shared with the server (bead
//! mimid-c90r).
//!
//! # Limitations
//!
//! - The decrypted Chats and Messages are kept in the agent's SQLite
//!   database `<state_dir>/mimid.sqlite` ([`DATABASE_FILE`], mode 0600),
//!   beside the MLS state, what changed written after each change; see
//!   mimid-agent-jmap's `persist` limits (JMAP state strings carry the
//!   run they came from, so after a restart a client's `/changes` from
//!   before it is `cannotCalculateChanges` and the client resyncs). A
//!   `chat.json`, or a state directory
//!   of the layout before (`state.json`, `mls.sqlite`, `chat.sqlite`), is
//!   not read.
//! - While the server's live stream is down, incoming messages wait for
//!   the fallback poll, whose sync opens it again and resumes from the
//!   saved position.
//! - The endpoint serves `Message/reportAbuse` (mimid-agent-jmap's
//!   `report` module), a method no JMAP Chat draft defines (INVENTED, NOT
//!   FROM SPEC), under the JMAP Chat capability.
//! - Consent decisions are made in the system Chat with `allow <user>
//!   [room URI]` and `deny <user> [room URI]`, from IRC with
//!   `/msg *mimid allow <nick> [room URI]`, and over the front-end
//!   socket, each turned into the live stream's Consent operations to
//!   the server. A room URI answers at that scope; no room answers each
//!   outstanding request at its own scope, or any room when there is
//!   none. JMAP has no Consent methods: jmap-chat-spec ff79fbd cut them
//!   from draft-atwood-jmap-chat-mimi-00 (bead mimid-7n7n.39). Which
//!   invites are joined is set by the `invites` setting: `from-allowed`
//!   (the default) joins only invites from users with an any-room grant
//!   or a grant for the invite's room.
//! - IRC's `REHASH` and SIGHUP read the configuration file again, and of its
//!   settings only `invites` reaches a running daemon (the `reload`
//!   module, docs/design/agent-frontends.md §7.38). Every other setting
//!   is a bound socket, an open database, the MLS identity, a spawned
//!   loop's local variable, a built router or the global `tracing`
//!   subscriber, and `REHASH` says so setting by setting rather than
//!   applying half a file. `token_file` is one of them, so a rotated
//!   server token needs a restart until `mimid_agent_core::Agent` can be
//!   given one. The certificate at a `[tls]` path and the `[did_webvh]`
//!   log file are not read again either, although both are re-read
//!   elsewhere while the daemon runs (bead mimid-1wgh.140.9). A daemon
//!   with no `[irc]` reloads on SIGHUP only (bead mimid-1wgh.140.10).
//! - With `[tls] source = "acme"` the agent orders a publicly trusted
//!   certificate over DNS-01 and renews it (the [`acme`] module;
//!   docs/design/frontend-auth.md §5.2 rank 1). The TXT record is
//!   written by a hook of the operator's or by an acme-dns instance. The
//!   RFC 2136 method §5.2 also names is deliberately not built (bead
//!   mimid-e13m.8.1, closed 2026-11-24): a hook calling `nsupdate`
//!   drives the same protocol with a tool that is already installed. A
//!   hook's zero exit, and a 2xx from acme-dns, are taken as proof the
//!   record is live, with no lookup to confirm; renewal is at two thirds
//!   of the certificate's own lifetime but not at the window ARI
//!   suggests; and nothing revokes a certificate.
//! - With `[tls] source = "local-ca"` the agent is its own certificate
//!   authority (the [`local_ca`] module; docs/design/frontend-auth.md
//!   §5.2 rank 3, §6.6), name-constrained to the `[tls] names`, and
//!   serves it for installing at `/mimid/ca` with no credential (decision
//!   mimid-1wgh.127) — on every listener of the endpoint and, with
//!   `[tls.local-ca] bootstrap`, in the clear on an address of its own
//!   that answers nothing else, since a device that does not trust the
//!   authority yet cannot fetch it over TLS. There is no CRL, and the key
//!   is ECDSA P-256 with no option for RSA.
//! - An agent of its users table starts every enabled user it can open,
//!   and a user it cannot (a token the hub refuses or says is another
//!   user's, no saved hello with the hub out of reach, state that does
//!   not load) is logged as `agent_user_not_started` at ERROR and not
//!   served (beads mimid-hehk.101, mimid-hehk.266); the start fails only
//!   when no user opens. Nothing retries that user on its own: `users
//!   enable <name>` starts it on the running daemon, and if that start
//!   fails too the row stays enabled and the failure is logged as
//!   `agent_user_not_started` again, as is an add whose start fails. `users list` shows the user as
//!   `not-running` only when it can ask the daemon, at a `listen` address
//!   with a port; otherwise it shows the row's state. A hub naming
//!   another user for a token while the daemon serves stops that user
//!   only, as `users disable` does but with its row left enabled, logged
//!   as `agent_user_stopping_wrong_user` (bead mimid-hehk.278); nothing
//!   tries it again until `users enable <name>`.
//! - The operator's user-management commands run from IRC and JMAP's
//!   system Chat only for a user whose row's `operator` flag the CLI set
//!   (bead mimid-9pkw; decision mimid-oqje). They are not an IRC OPER:
//!   there is no per-connection operator state and no fresh
//!   re-authentication. `users add` and `users password` are refused in
//!   the system Chat, whose answer is a stored notice (decision
//!   mimid-1wgh.221).
//!   (an app password, or the local token while it is a user's login),
//!   not peer credentials on a Unix socket: any process that can read
//!   the token file can present it. The front-end socket of
//!   `[frontend]` (the [`frontend_socket`] module, off by
//!   default) checks both: the peer's uid, and a credential in its hello.
//! - The endpoint is plain HTTP on `listen`, which is loopback only.
//!   `[jmap] listen_tls` adds an HTTPS listener on any address, with its
//!   own Session whose URLs name the certificate's first `[tls] name`, so
//!   a client on another device has URLs it can reach; there is no ALPN
//!   or SNI routing and no HTTP/2 (the `https` module).
//! - The agent's own `AppPassword/get` and `AppPassword/set`, under the
//!   capability `tag:reviewcommit.com,2026:mimid:app-passwords`
//!   (INVENTED, NOT FROM SPEC; the [`app_password`] module, decision
//!   mimid-1wgh.126), let a JMAP client list, add and revoke credentials,
//!   as the CLI and `/msg *mimid passwords` do. `createdBy` is plain
//!   `jmap`, without the credential that asked (bead mimid-e13m.17).
//! - An allowed origin gets the same access as any holder of the token;
//!   the token, not the origin, is what authorizes. A page from an allowed
//!   origin still has to obtain the token from the user.
//! - The browser `EventSource` API cannot send an `Authorization` header,
//!   so a browser client must read the stream with `fetch` instead.
//! - `maxSizeUpload` ([`MAX_SIZE_UPLOAD`]) is under RFC 8620 §2's suggested
//!   minimum of 50,000,000, so that a sealed attachment fits what
//!   mimid-server stores.
//! - Uploads no stored object names are held to a quota, each user's
//!   share (`blob_quota_bytes`, `blob_quota_count`; decision
//!   mimid-1wgh.68; bead mimid-hehk.292), with a total of the share times
//!   the users running, and deleted, oldest first and never within an
//!   hour of upload, when an upload needs room or by the sweep; blobs
//!   Messages name have no quota. A user's share counts the uploads
//!   recorded in the user's `uploads` rows, loaded when the store opens,
//!   so a restart counts them again (bead mimid-hehk.323).
//! - Sending a file needs a mimid server that stores attachments; a
//!   received attachment whose fetch fails is retried on later syncs and
//!   left out only when it fails for good (see mimid-agent-jmap's
//!   Limitations and its `retry` module).
//! - An upload over the limit is refused as soon as its `Content-Length`
//!   or its body passes [`MAX_SIZE_UPLOAD`], without reading the rest, so
//!   a client still sending may see its connection closed rather than
//!   the `413`.
//! - Open EventSource streams are not counted against
//!   `maxConcurrentRequests`.
//! - `maxConcurrentRequests` and `maxConcurrentUpload` are each user's
//!   (bead mimid-hehk.283), with no agent-wide ceiling: an agent of N
//!   users runs up to N times each at once, so its operator sizes the
//!   host for the users they add. Downloads are bounded the same way,
//!   at most [`MAX_CONCURRENT_DOWNLOADS`] of the user's in flight from
//!   before the blob is read until its response body has gone (bead
//!   mimid-hehk.311); an attachment link, which names no user, takes the
//!   permit of the store whose live attachment names its blob when one
//!   user's store has it, and the agent's anonymous share when several
//!   do.
//! - The spans the agent opens follow one message, not one user action:
//!   `store_send`, `store_sync` and `store_received` in the store,
//!   `agent_send_content` and `agent_receive` in the agent, and under
//!   those `mls_encrypt_and_stage`, `provider_submit`,
//!   `finish_outbox`, `provider_fetch` and `handle_message` (bead
//!   mimid-604m). `store_send`, `agent_send_content` and
//!   `store_received` carry `msgid`, the message ID as lowercase hex,
//!   which is what a record keeps. An IRC `msgid` tag and a JMAP
//!   `senderMsgId` carry the ULID built from the hub's acceptance time
//!   and octets 1 through 10 of that ID, so joining a trace to either
//!   means decoding the ULID. A front end's own work -- an IRC command,
//!   a JMAP method -- has no span, so a trace starts at the store. One
//!   INFO span named `user`, with `user` the user's URI, wraps each
//!   user's sync, expiry and stream-follower loops, so an event in them
//!   names its user at the default level (bead mimid-hehk.203).
//! - Exported telemetry carries `service.instance.id` = `user_uri`, so
//!   the collector learns which user this agent is. A user who does not
//!   want that leaves `[telemetry]` out, which is the default.
//! - The IRC front end has its own limits (mimid-agent-irc): rooms are
//!   channels and one-to-one rooms private queries, the `ADMIN`, `LUSERS`
//!   and `LINKS` server queries answer the agent's own facts, attachments
//!   are not shown, and no history is played unless the client asks with
//!   `draft/chathistory` (docs/design/agent-frontends.md §7).
//! - The KeyPackages are topped up after each sync, and a hand-out
//!   (the KeyPackage StateChange, findings log F17) wakes a sync; between
//!   a hand-out and that sync, others may find none left.

#![forbid(unsafe_code)]

// The daemon's own tests share tests/common, which names the crate the
// way an integration test does.
#[cfg(test)]
extern crate self as mimid_agent;

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
pub(crate) mod test_common;

pub mod acme;
pub mod app_password;
pub mod cli;
pub mod config;
pub mod control;
mod daemon;
pub mod danger;
pub mod didwebvh;
pub mod drive;
pub mod dump;
pub mod frontend_socket;
mod http;
mod https;
pub mod local_ca;
mod reload;
mod serve;
pub use reload::log_reloaded;
mod tcp;
pub mod tls;
pub mod token;
pub mod users;
pub mod validity;

pub use config::{
    Config, ConfigError, FrontendSetting, Invites, IrcSetting, JmapSetting, ProviderSetting,
    SelfRoomSetting,
};
pub use daemon::{BLOBS_DIR, CREDENTIAL_RECHECK, Daemon, StartError, device_key};
pub use http::{
    CAPABILITIES, CHAT_CAPABILITY, CORE_CAPABILITY, MAX_CONCURRENT_DOWNLOADS,
    MAX_CONCURRENT_UPLOAD, MAX_SIZE_REQUEST, MAX_SIZE_UPLOAD,
};
pub use mimid_agent_core::DATABASE_FILE;
pub use token::{LocalToken, TokenError};
