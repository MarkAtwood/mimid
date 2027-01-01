//! The local JMAP endpoint, modelled on mimid-server's (its `jmap` module):
//!
//! - `GET /.well-known/jmap`: the Session (RFC 8620 §2);
//! - `POST /jmap/api`: the API (RFC 8620 §3);
//! - `GET /jmap/eventsource`: EventSource push (RFC 8620 §7.3);
//! - `GET /jmap/ws`: the JMAP WebSocket subprotocol (RFC 8887);
//! - `POST /jmap/upload/{accountId}/`: upload (RFC 8620 §6.1) to the
//!   account's blob store (mimid-agent-jmap's `BlobStore`);
//! - `GET /jmap/download/{accountId}/{blobId}/{name}?accept={type}`:
//!   download (RFC 8620 §6.2) from it.
//! - `GET /attachment/{blobId}/{expires}/{mac}/{name}`: an attachment
//!   link (docs/design/agent-frontends.md §7.30), which a front end hands
//!   a client that cannot send the bearer header; the link's MAC is its
//!   authorization, in place of the bearer token;
//! - `POST /mimid/did-webvh/log`: a newer did:webvh log for the agent
//!   (INVENTED, NOT FROM SPEC; see the `didwebvh` module);
//! - `GET /mimid/state`: what a dump of the database cannot see, because
//!   a running agent holds it in memory, and `POST /mimid/sync`, which
//!   makes it sync now (INVENTED, NOT FROM SPEC; see the `control`
//!   module);
//! - `POST /mimid/do`: one local person driven directly -- join, talk,
//!   kick, DM, listen -- for an operator or a test (INVENTED, NOT FROM
//!   SPEC; see the `drive` module);
//! - `POST /mimid/ws-ticket`: a single-use ticket for opening `/jmap/ws`
//!   from a browser (INVENTED, NOT FROM SPEC; decision mimid-1wgh.195;
//!   [`post_ws_ticket`]).
//! - `GET /mimid/ca`, `/mimid/ca/mimid-local-ca.crt` and
//!   `/mimid/ca/mimid-local-ca.mobileconfig`, with `[tls] source =
//!   "local-ca"`: the local CA setup page and its downloads (decision
//!   mimid-1wgh.127; the [`local_ca`] module), with no credential; on the
//!   bootstrap listener they are all it serves;
//! - `POST /mimid/users/{add,disable,enable,password}`,
//!   `GET /mimid/users/status`, `GET /mimid/users/state`,
//!   `POST /mimid/users/sync` and `POST /mimid/users/do`, each with
//!   `?user=<name>` to select a running user where the operation is one
//!   user's: the operator's users endpoint, on the plain loopback listener
//!   only, behind [`operator_guard`] rather than [`guard`]
//!   (docs/design/multi-user-agent.md §6; the [`users`](crate::users)
//!   module);
//! - `GET /mimid/frontend`, with `[frontend] websocket`: the
//!   front-end protocol over a WebSocket (INVENTED, NOT FROM SPEC; beads
//!   mimid-wmdj.1.10, mimid-wmdj.1.15; decisions mimid-1wgh.334,
//!   mimid-1wgh.340), of this endpoint's listeners on `[jmap] listen_tls` only. Its
//!   route, checks and handler are `frontend_socket::websocket`'s, the
//!   same that serve it on its own listener, and [`guard`] is not on it.
//!
//! With `[jmap] enabled = false` there is no JMAP account: the JMAP routes
//! (`/.well-known/jmap`, `/jmap/api`, `/jmap/eventsource`, `/jmap/ws`,
//! upload, download and `/mimid/ws-ticket`) answer `404` with an RFC 7807
//! body, after the checks below (docs/design/agent-frontends.md §5).
//! The other routes listed above stay: the did:webvh log, `/mimid/state`,
//! `/mimid/sync`, `/mimid/do`, attachment links, the CA setup page, the
//! operator's users endpoint and, on its own TLS listener, the front-end
//! WebSocket.
//!
//! Every request the guard sees goes through these checks, in this order:
//!
//! 1. **Host.** Against DNS rebinding (a web page on another origin whose
//!    name an attacker points at 127.0.0.1), the request's authority (its
//!    one `Host` header, or the URI's authority) must be a loopback name
//!    for the listening port: `127.0.0.1:<port>`, `[::1]:<port>` or
//!    `localhost:<port>` (`localhost` in any case; the bare names too when
//!    the port is 80). On the HTTPS listener (`[jmap] listen_tls`) the
//!    `[tls] names` are accepted at its port as well, and bare when the
//!    port is 443; they are the names the certificate covers, which a
//!    rebinding page cannot present. Anything else is `421 Misdirected
//!    Request` with an RFC 7807 body.
//! 2. **CORS preflight.** With `allowed_origins` configured, an `OPTIONS`
//!    request carrying `Access-Control-Request-Method` from an `Origin` in
//!    the list is answered `204` with `Access-Control-Allow-Origin: <that
//!    origin>`, `Access-Control-Allow-Methods: GET, POST, OPTIONS`,
//!    `Access-Control-Allow-Headers: Authorization, Content-Type` and
//!    `Access-Control-Max-Age` ([`PREFLIGHT_MAX_AGE_SECS`]), without the
//!    bearer token (a browser sends none on a preflight). Never `*`, and no
//!    `Access-Control-Allow-Credentials`: authentication is a bearer
//!    header, not cookies.
//! 3. **The credential**: every request that reaches this step, on every
//!    path but an attachment link's and the local CA's, must carry
//!    `Authorization: Bearer <secret>` or `Authorization: Basic
//!    <base64(username:secret)>`, where the secret is an active
//!    credential: an app password `<name>.<secret>`, or the agent token
//!    while the agent has one user (`mimid_agent_store::credentials`,
//!    `Logins::check_bearer`, docs/design/frontend-auth.md §3.4, §4.2,
//!    docs/design/multi-user-agent.md §4), of this endpoint's user, or it
//!    is `401` with an RFC 7807 body. Basic is there for the "username and
//!    password" clients (Pidgin-shaped, purple-mimi) that cannot send a
//!    bearer header; with an app password its username, unless empty,
//!    must be that user's name, and with the agent token, which names no
//!    user, it is not compared. The `401` carries
//!    `WWW-Authenticate: Bearer`, and
//!    `Basic realm="mimid"` as well only when the request used Basic, so
//!    a browser that did not is not given its own login box. An
//!    attachment link (`GET /attachment/...`) is authorized by its own
//!    MAC instead, which its route checks
//!    (`mimid_agent_store::links::AttachmentLinks::check`). Once that
//!    check passes, the route releases the connection's place in the
//!    unauthenticated caps; a bad MAC is refused without releasing it.
//!    The local CA setup page and its downloads (`GET /mimid/ca...`,
//!    with `[tls] source = "local-ca"`) carry no credential either
//!    (decision mimid-1wgh.127): their content is the CA certificate,
//!    which the listener already sends in every handshake, and a device
//!    that does not trust it yet cannot complete one to send a
//!    credential. AGENTS.md's boundary table has all these exceptions;
//!    `Logins::check_bearer` is the one check.
//!
//!    The WebSocket upgrade (`GET /jmap/ws`) with no `Authorization`
//!    header at all may instead carry a ticket, `?ticket=<ticket>`, which
//!    is how a browser opens it: its WebSocket API cannot set headers
//!    (bug mimid-1wgh.186; decision mimid-1wgh.195). A ticket comes from
//!    `POST /mimid/ws-ticket`, which this same check guards, so it is the
//!    credential check carried one request further and not a second way
//!    in (`mimid_agent_store::credentials::tickets`). The upgrade must
//!    then come from an `Origin` in `allowed_origins`, since a browser
//!    always sends one on a WebSocket and CORS does not apply to it; with
//!    none, or another, it is `403` before the ticket is looked at, so a
//!    refused page spends no ticket. Then the ticket is redeemed: good
//!    once, within its lifetime, while its credential is unrevoked, or it
//!    is the same `401` as a wrong credential, counted the same way.
//!
//!    On either listener a failed credential is counted against its
//!    source address and the `401` is delayed by what the shared limiter
//!    says (`mimid_agent_store::credentials::limits`,
//!    docs/design/frontend-auth.md §7.1), the same counters the IRC front
//!    end uses; a success forgets them. The attempt reserves that delay
//!    before its check (`limits::Limiter::reserve`), so parallel failed
//!    logins wait before their PBKDF2 rather than doing it all first;
//!    the answer's delay is what remains of the reservation's. The answer
//!    is always the protocol's own `401`, never a silent drop. Both
//!    listeners are served with axum's `ConnectInfo`, which is where the
//!    source address comes from; a request that somehow arrives without
//!    one is counted against no source and logged at DEBUG.
//!
//!    The listeners also hold each connection against the limiter's
//!    unauthenticated caps from accept until a request on it logs in
//!    (`serve::serve_limited`): at most 8 per source and the source
//!    class's pool, and not logged in within 30 seconds closes the
//!    connection even while it sends requests. The guard releases the
//!    connection's place when its login succeeds, so an authenticated
//!    keep-alive connection, a JMAP WebSocket and an EventSource are not
//!    held by it. The front-end WebSocket is not guarded here: its `101`
//!    ends the HTTP connection, and its own hello takes the limiter's
//!    place until it passes.
//!
//!    §7.1 counts loopback like any other address, with a higher
//!    threshold (`limits::LOOPBACK_FAILURES`), so a local script in a
//!    loop does not slow the user's own clients for long.
//!
//!    The front-end WebSocket (`GET /mimid/frontend`, with
//!    `[frontend] websocket`) does not go through this guard: its own
//!    checks (the same Host check, then a required `Origin` in
//!    `allowed_origins`) are `frontend_socket::websocket`'s, and its
//!    credential is in its hello. It is served only on the TLS listener
//!    (decision mimid-1wgh.334 item 7): on the plain one the path is not
//!    routed.
//!
//! **Whose.** The endpoint serves every user the daemon runs, each over
//! that user's one store ([`Endpoint`], one per user; [`Listener`], one per
//! listener): a request whose credential checks out is handed to the
//! endpoint of the user the credential is of ([`Listener::route`]), and
//! is served there, with that user's one account in the Session and that
//! user's store behind every method, upload, download, stream and socket
//! (docs/design/multi-user-agent.md §5; bead mimid-vc8m.6). A login of no
//! user the daemon runs is the same `401` as a wrong credential. A request
//! naming another account is answered as one naming an account that does
//! not exist: `accountNotFound` (RFC 8620 §3.6.2) from the API, `404`
//! from an upload or download. An attachment link names no user: the
//! link's MAC is the daemon's, and the blob must be live in some user's
//! store.
//!
//! A response to a request whose `Origin` is in the list, the `401`
//! included, carries `Access-Control-Allow-Origin` with that exact origin;
//! with a non-empty list every response carries `Vary: Origin`. With the
//! list empty (the default) no CORS header is ever sent, and a preflight is
//! an ordinary unauthenticated request: `401`.
//!
//! An API request passes these checks in order, and the first failure
//! answers with an RFC 7807 problem body (RFC 8620 §3.6.1):
//!
//! 1. the body size, at most [`MAX_SIZE_REQUEST`] (`limit`
//!    `maxSizeRequest`);
//! 2. `Content-Type: application/json` (`notJSON`);
//! 3. at most [`MAX_CONCURRENT_REQUESTS`] of the user's requests in
//!    flight, across both listeners (`limit` `maxConcurrentRequests`);
//! 4. nesting at most [`MAX_REQUEST_DEPTH`] deep, then a JSON parse
//!    (`notJSON`);
//! 5. the Request shape and at most [`MAX_CALLS_IN_REQUEST`] method calls
//!    (`notRequest`, `limit` `maxCallsInRequest`);
//! 6. every `using` URI is in [`CAPABILITIES`] (`unknownCapability`).
//!
//! Method calls then run through the dispatcher mimid-agent-jmap fills;
//! crate-jmap's handlers apply `maxObjectsInGet` and `maxObjectsInSet`.
//! After each request the EventSource streams recompute their states, and a
//! request with a `Chat/set` or `Message/set` call wakes the sync loop.
//!
//! An upload names the agent's account, or it is `404`. At most
//! [`MAX_CONCURRENT_UPLOAD`] of the user's run at once, across both
//! listeners (`maxConcurrentUpload`), and another is `429`. Both limits
//! are each user's, as the Session that states them is: one user's
//! requests never use up another's ([`Permits`]; bead mimid-hehk.283). The body, read with its own cap rather than the API's
//! [`MAX_SIZE_REQUEST`], is at most [`MAX_SIZE_UPLOAD`] octets
//! (`maxSizeUpload`) and otherwise `413`. Both refusals carry an RFC 7807
//! body of type `urn:ietf:params:jmap:error:limit` naming the limit, as
//! the API's do (RFC 8620 §3.6.1). The answer is `201` with `accountId`,
//! `blobId`, `type` (the request's `Content-Type` if it is a valid media
//! type, else `application/octet-stream`) and `size`. Identical content
//! gets the same `blobId` (§6.1 allows it). It is stored by
//! `Store::put_blob`, as every front end's upload is. An upload that would
//! take the user's own unreferenced uploads over their share is `403`
//! with type `urn:ietf:params:jmap:error:overQuota`; one that would take
//! the blob directory's over its total (the share times the users
//! running) deletes the oldest of them older than an hour first, and is
//! the same `403` if that is not enough (RFC 8620 §6; decision
//! mimid-1wgh.68; bead mimid-hehk.292; mimid-agent-store's `blobs`).
//!
//! A JMAP WebSocket (`/jmap/ws`) or EventSource stream
//! (`/jmap/eventsource`) takes a place under its user's connection cap,
//! shared with the user's IRC connections (`connections_per_user`,
//! [`mimid_agent_store::connections::MAX_CONNECTIONS_PER_USER`] by
//! default; beads mimid-vc8m.10, mimid-vc8m.13), held until the stream ends; with none free it is
//! `429` with `Retry-After` ([`CONNECTIONS_RETRY_AFTER_SECS`]) and an RFC
//! 7807 body. Other requests take no place.
//!
//! A download of a blob the account's store has, and the account's user
//! may read (a message of theirs names it, or they uploaded it within the
//! hour: `Store::may_read_blob`; bead mimid-hehk.67), answers its octets with
//! `Content-Type` from `accept` if that is a valid media type, else
//! `application/octet-stream`; `Content-Disposition: attachment` with
//! `name` (RFC 6266, its `filename*` in UTF-8 per RFC 8187);
//! `X-Content-Type-Options: nosniff`; `Content-Security-Policy: sandbox`,
//! so a browser that renders it anyway runs no script under this origin;
//! and the immutable caching §6.2 recommends. Any other account or blob,
//! another user's of this agent too, is `404`, with an RFC 7807 body.
//!
//! At most [`MAX_CONCURRENT_DOWNLOADS`] of the user's downloads are in
//! flight, from before the blob is read until the transport has finished
//! with the response body; another is `429` with the
//! `maxConcurrentDownloads` limit. The permits are the user's store's,
//! shared by both listeners, so one user's downloads never take another
//! user's share (bead mimid-hehk.311). An attachment link names no user:
//! its download takes the permit of the store whose live attachment
//! names the blob when only one user's store has it, and the agent's
//! one anonymous share when several do, so a link cannot spend another
//! user's share.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::rejection::BytesRejection;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use jmap_chat_types::{Chat, ChatContact, Message, ReadPosition};
use jmap_server::{
    CallContext, Dispatcher, HandlerFuture, HandlerOutput, Id, JmapError, JmapHandler, JmapObject,
    JmapReads, JmapRequest, JmapResponse, check_known_capabilities, parse_request, request_error,
};
use mimid_agent_core::MAX_TEXT_LEN;
use mimid_agent_jmap::{
    AgentChat, BlobError, MAX_ATTACHMENT_LEN, MAX_ATTACHMENTS_PER_MESSAGE, is_media_type,
};
use mimid_agent_store::Store;
use mimid_agent_store::api::BlobAccessError;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;

use mimid_agent_store::connections::{ConnectionGuard, Kind};
use mimid_agent_store::credentials::{CredentialId, Credentials, Login, Logins};
use mimid_agent_store::links::LINK_PATH;

/// Resolves once `stop` is true (or its sender is gone). The `Ref`
/// `wait_for` gives is not `Send`, so it is dropped here.
pub(crate) async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// RFC 8620 §2: the core capability.
pub const CORE_CAPABILITY: &str = "urn:ietf:params:jmap:core";

/// draft-atwood-jmap-chat-00 §3: the JMAP Chat capability, as mimid-server
/// advertises it.
pub const CHAT_CAPABILITY: &str = jmap_chat_types::JMAP_CHAT_URI;

/// draft-atwood-jmap-chat-00 §End-to-End Identity and Trust: the
/// identity and trust properties, which the agent fills because it holds
/// the MLS state (bead mimid-1wgh.279). A request sees them only when its
/// `using` names this as well as [`CHAT_CAPABILITY`].
pub const TRUST_CAPABILITY: &str = jmap_chat_types::JMAP_CHAT_TRUST_URI;

/// The account's [`TRUST_CAPABILITY`] object for `own`, the
/// `ownIdentity` mimid-agent-jmap computes, or `None` when that does not
/// decode (the same value the backend's `ChatSettings::trust_capability`
/// answers with, so the Session and the methods agree).
pub(crate) fn trust_capability(own: &Value) -> Option<jmap_chat_types::ChatTrustCapability> {
    serde_json::from_value(json!({ "ownIdentity": own })).ok()
}

/// Every capability the endpoint supports: the keys of the Session's
/// `capabilities`, and the only URIs a request may name in `using`. The
/// MIMI capability is not among them: the agent does the MLS, and its
/// clients see plaintext Chats.
///
/// RFC 8887's capability is here because the Session advertises it, and
/// so a request may name it in `using` whether it arrived over the socket
/// or not. It adds no methods: it only says `/jmap/ws` is there. The
/// agent's own app-password capability is here for the opposite reason:
/// it is nothing but its two methods (the `app_password` module).
pub const CAPABILITIES: [&str; 5] = [
    CORE_CAPABILITY,
    CHAT_CAPABILITY,
    TRUST_CAPABILITY,
    jmap_websocket::CAPABILITY,
    crate::app_password::CAPABILITY,
];

/// The `using` URIs this endpoint accepts: [`CAPABILITIES`], the VTC
/// one as well when `[jmap] vtc` turned that surface on (bead
/// mimid-1wgh.114.2), and the push one when `[jmap] webpush` gave the
/// endpoint a subscription store (draft-atwood-jmap-chat-push-00
/// §Capability).
///
/// It has to be a list built at start rather than a constant, because a
/// client naming a capability the endpoint does not serve must get RFC
/// 8620 §3.3's request-level `unknownCapability`. That is the right
/// answer for a surface that is off (decision mimid-1wgh.119): it says
/// the capability is absent, where a method-level refusal would have the
/// client guess whether it is policy or a missing feature.
#[must_use]
pub fn allowed_capabilities(vtc: bool, push: bool) -> Vec<&'static str> {
    let mut allowed = CAPABILITIES.to_vec();
    if vtc {
        allowed.push(mimid_agent_jmap::vtc::CAPABILITY);
        allowed.push(mimid_agent_jmap::vtc::WEBSOCKET_CAPABILITY);
    }
    if push {
        allowed.push(mimid_agent_jmap::push::CHAT_PUSH_CAPABILITY);
    }
    allowed
}

/// `maxSizeRequest`: RFC 8620 §2's suggested minimum.
pub const MAX_SIZE_REQUEST: usize = 10_000_000;

/// `maxConcurrentRequests`: RFC 8620 §2's suggested minimum.
pub const MAX_CONCURRENT_REQUESTS: usize = 4;

/// `maxCallsInRequest`: RFC 8620 §2's suggested minimum.
pub const MAX_CALLS_IN_REQUEST: usize = 16;

/// `maxSizeUpload`: one blob of mimid-agent-jmap's store. Under RFC 8620
/// §2's suggested minimum of 50,000,000: a sealed attachment must fit what
/// mimid-server stores.
pub const MAX_SIZE_UPLOAD: usize = MAX_ATTACHMENT_LEN;

/// `maxConcurrentUpload`: RFC 8620 §2's suggested minimum.
pub const MAX_CONCURRENT_UPLOAD: usize = 4;

/// The most of one user's blob downloads in flight at once: a JMAP
/// download (RFC 8620 §6.2) and an attachment link whose live blob is in
/// the user's store alone (bead mimid-hehk.311). INVENTED, NOT FROM SPEC:
/// RFC 8620 defines no download limit, so it is not in the Session.
/// Computed from `MAX_CONCURRENT_REQUESTS`: a download costs the agent
/// one request's IO and memory, so a user gets the share they have of
/// requests. An agent of N users runs at most N times this, and one user
/// cannot take another's share.
pub const MAX_CONCURRENT_DOWNLOADS: usize = MAX_CONCURRENT_REQUESTS;

/// How many octets of a download's body are handed to the transport at
/// a time, so a client that stops reading stops the body and holds its
/// permit (bead mimid-hehk.311).
const DOWNLOAD_CHUNK: usize = 64 * 1024;

/// `maxObjectsInGet`: RFC 8620 §2's suggested minimum, and crate-jmap's
/// default, which its handlers enforce.
pub const MAX_OBJECTS_IN_GET: usize = 500;

/// `maxObjectsInSet`: as [`MAX_OBJECTS_IN_GET`].
pub const MAX_OBJECTS_IN_SET: usize = 500;

/// The deepest nesting of JSON arrays and objects accepted in a request.
/// INVENTED, NOT FROM SPEC: mimid-server's limit (decision
/// mimid-1wgh.11.4).
pub const MAX_REQUEST_DEPTH: usize = 32;

/// The shortest EventSource ping interval honoured, in seconds. INVENTED,
/// NOT FROM SPEC; mimid-server's.
pub const MIN_PING_SECS: u64 = 10;

/// The longest EventSource ping interval honoured, in seconds. INVENTED,
/// NOT FROM SPEC; mimid-server's.
pub const MAX_PING_SECS: u64 = 3_600;

/// The types whose state EventSource reports: those mimid-agent-jmap
/// changes. Other names in `types` are ignored.
pub const PUSH_TYPES: [&str; 4] = [
    Chat::TYPE_NAME,
    Message::TYPE_NAME,
    ChatContact::TYPE_NAME,
    ReadPosition::TYPE_NAME,
];

/// Events buffered for a slow EventSource client before its stream waits.
const EVENT_BUFFER: usize = 16;

/// Change notices buffered for a slow EventSource stream; a stream that
/// falls behind recomputes its states anyway.
pub(crate) const CHANGE_BUFFER: usize = 64;

/// RFC 8620 §4: `Core/echo`.
const CORE_ECHO: &str = "Core/echo";

/// RFC 7807 media type for problem details.
const PROBLEM_CONTENT_TYPE: &str = "application/problem+json";

/// RFC 7807 §4.2: with type `about:blank`, the title is the status phrase.
const UNAUTHORIZED_BODY: &str = r#"{"type":"about:blank","title":"Unauthorized","status":401}"#;

/// RFC 7807 body of a ticket upgrade refused for its `Origin`.
pub(crate) const FORBIDDEN_BODY: &str =
    r#"{"type":"about:blank","title":"Forbidden","status":403}"#;

/// The path that mints WebSocket tickets. INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.195): under `/mimid/`, with the agent's other
/// routes of its own, because `/jmap/` is where RFC 8620's and RFC
/// 8887's URLs live and a later JMAP document could name a path there.
pub const WS_TICKET_PATH: &str = "/mimid/ws-ticket";

/// The query parameter of `/jmap/ws` that carries a ticket. INVENTED, NOT
/// FROM SPEC (decision mimid-1wgh.195).
pub const WS_TICKET_PARAM: &str = "ticket";

/// The WebSocket path, the one a ticket opens.
const WS_PATH: &str = "/jmap/ws";

/// The `Retry-After` of a WebSocket or EventSource refused because its
/// user has the most connections open at once (`connections_per_user`;
/// beads mimid-vc8m.10, mimid-vc8m.13), in seconds. INVENTED, NOT FROM SPEC: a place frees
/// when one of the user's other connections ends, which nothing here can
/// predict, so this is a pace rather than a promise. Long enough that a
/// client in a reconnect loop does not retry many times a second, short
/// enough that the user who closed a tab gets back in soon.
pub const CONNECTIONS_RETRY_AFTER_SECS: u64 = 30;

/// The body of a stream refused by the user's connection cap.
const TOO_MANY_CONNECTIONS_BODY: &str = r#"{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"this user has the most connections open at once"}"#;

/// RFC 7807 body of the Host check's refusal.
pub(crate) const MISDIRECTED_BODY: &str =
    r#"{"type":"about:blank","title":"Misdirected Request","status":421}"#;

/// `Access-Control-Max-Age` of a preflight answer, in seconds. INVENTED,
/// NOT FROM SPEC.
pub const PREFLIGHT_MAX_AGE_SECS: u32 = 600;

/// RFC 8620 §2 recommends disabling HTTP caching of the Session.
const NO_CACHE: &str = "no-cache, no-store, must-revalidate";

/// RFC 8620 §6.2's example caching for a download: a blob is immutable.
const IMMUTABLE: &str = "private, immutable, max-age=31536000";

/// The media type of a blob whose type is unknown or invalid.
const OCTET_STREAM: &str = "application/octet-stream";

/// RFC 7807 body of a refusal for an unknown account or blob.
pub(crate) const NOT_FOUND_BODY: &str =
    r#"{"type":"about:blank","title":"Not Found","status":404}"#;

/// Every user's store the daemon runs, which the users it starts and
/// stops change (bead mimid-vc8m.7.2): for what names no user, such as an
/// attachment link.
pub(crate) type Stores = Arc<std::sync::RwLock<Vec<Arc<Store>>>>;

/// What one listener's routes share, across the users it serves: the
/// checks of [`guard`], each user's [`Endpoint`] with its routes, and
/// what a user's endpoint is built from ([`Listener::add`]).
///
/// The users change while the listener serves: the daemon adds a user it
/// starts and removes one it stops (docs/design/multi-user-agent.md §6;
/// bead mimid-vc8m.7.2).
pub(crate) struct Listener {
    /// The credential checks, across users.
    pub(crate) logins: Arc<Logins>,
    /// Each user's endpoint and its routes, in the order they started.
    pub(crate) users: std::sync::RwLock<Vec<(Arc<Endpoint>, Router)>>,
    /// The Session's base URL on this listener ([`session`]).
    pub(crate) base: String,
    /// Every user's store ([`Endpoint::stores`]).
    pub(crate) stores: Stores,
    /// The downloads in flight through attachment links whose blob is
    /// live in more than one user's store: no user's, so one anonymous
    /// share for the agent, the same size as a user's (bead
    /// mimid-hehk.311).
    pub(crate) attachment_downloads: Arc<Semaphore>,
    /// The daemon's stop ([`Endpoint::stop`]).
    pub(crate) stop: watch::Receiver<bool>,
    /// Origins allowed cross-origin access (CORS), exactly as configured.
    pub(crate) allowed_origins: Vec<String>,
    /// The listening port, for the Host check.
    pub(crate) port: u16,
    /// The names `[tls] names` gives, which the Host check accepts at
    /// this listener's port besides the loopback ones; empty on the plain
    /// loopback listener (docs/design/frontend-auth.md §5.3).
    pub(crate) names: Vec<String>,
    /// The local certificate authority, with `[tls] source = "local-ca"`:
    /// the setup page at `/mimid/ca` serves it (docs/design/
    /// frontend-auth.md §6.6; decision mimid-1wgh.127).
    pub(crate) local_ca: Option<Arc<CaPage>>,
    /// The front-end WebSocket's mount, with `[frontend] websocket` and
    /// on the `[jmap] listen_tls` listener only: `/mimid/frontend` is
    /// served only then.
    pub(crate) frontend: Option<Arc<crate::frontend_socket::WebSocketMount>>,
}

fn read<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Listener {
    /// Serves `store`'s user from now on: an endpoint over `store` and
    /// `credentials`, with JMAP over `chat` when JMAP is on, and its
    /// routes. `changes` ticks when the user's JMAP states may have
    /// moved, one channel for both listeners; `permits` are the user's
    /// own, one pair for both listeners ([`Permits`]).
    ///
    /// # Errors
    ///
    /// The Session does not build (a crate-jmap type changed).
    pub(crate) fn add(
        &self,
        store: &Arc<Store>,
        credentials: &Arc<Credentials>,
        chat: Option<&Arc<AgentChat>>,
        changes: &broadcast::Sender<()>,
        permits: &Permits,
    ) -> Result<(), serde_json::Error> {
        let jmap = match chat {
            Some(chat) => {
                let push = chat.push_store().is_some();
                let account = chat.account_id().clone();
                let (session, _) = session(
                    &self.base,
                    store.user(),
                    &account,
                    Some(chat.vtc_options()),
                    push,
                )?;
                Some(Jmap {
                    chat: Arc::clone(chat),
                    session,
                    capabilities: allowed_capabilities(chat.vtc_options().enabled, push),
                })
            }
            None => None,
        };
        let endpoint = Arc::new(Endpoint {
            credentials: Arc::clone(credentials),
            store: Arc::clone(store),
            stores: Arc::clone(&self.stores),
            jmap,
            in_flight: Arc::clone(&permits.in_flight),
            uploads: Arc::clone(&permits.uploads),
            attachment_downloads: Arc::clone(&self.attachment_downloads),
            changes: changes.clone(),
            // The store's own: its write methods wake the loop too.
            sync_now: Arc::clone(store.sync_wanted()),
            stop: self.stop.clone(),
        });
        let routes = user_router(Arc::clone(&endpoint));
        write(&self.users).push((endpoint, routes));
        Ok(())
    }

    /// Serves the user of `tenant` no longer: a login of theirs finds no
    /// routes from now on. What is in flight is the caller's to wait for
    /// (the user's store's connection guards).
    pub(crate) fn remove(&self, tenant: &mimid_agent_core::Tenant) {
        write(&self.users).retain(|(endpoint, _)| endpoint.store.tenant() != tenant);
    }

    /// The endpoint and routes of `login`'s user: the one place a request
    /// is bound to its user (docs/design/multi-user-agent.md §3, §5).
    /// `None` for a login of no user this listener serves.
    pub(crate) fn route(&self, login: &Login) -> Option<(Arc<Endpoint>, Router)> {
        let tenant = login.tenant()?;
        read(&self.users)
            .iter()
            .find(|(endpoint, _)| endpoint.store.tenant() == tenant)
            .cloned()
    }

    /// The first user's endpoint and routes.
    pub(crate) fn first(&self) -> Option<(Arc<Endpoint>, Router)> {
        read(&self.users).first().cloned()
    }

    /// The running user's endpoint whose user URI is
    /// `mimi://.../u/<name>`, for the operator's `--user` (bead
    /// mimid-hehk.192).
    pub(crate) fn named_endpoint(&self, name: &str) -> Option<Arc<Endpoint>> {
        read(&self.users)
            .iter()
            .find(|(endpoint, _)| {
                mimid_agent_core::users::name_of(endpoint.store.user()) == Some(name)
            })
            .map(|(endpoint, _)| Arc::clone(endpoint))
    }

    /// The only running user's endpoint; `Ok(None)` with no user running
    /// and `Err(count)` with several, which the operator must name.
    pub(crate) fn only_endpoint(&self) -> Result<Option<Arc<Endpoint>>, usize> {
        let users = read(&self.users);
        match users.as_slice() {
            [] => Ok(None),
            [(endpoint, _)] => Ok(Some(Arc::clone(endpoint))),
            many => Err(many.len()),
        }
    }
}

/// One user's `maxConcurrentRequests` and `maxConcurrentUpload` permits,
/// shared by the user's endpoints on both listeners and by no other
/// user's: RFC 8620 §2 states both limits in the Session, which is the
/// user's, so one user's requests in flight never refuse another's (bead
/// mimid-hehk.283). The daemon makes a pair as it starts a user and drops
/// it with the user.
///
/// ponytail: no agent-wide ceiling. The total in flight is these limits
/// times the users running, which the operator bounds by the users it
/// adds; a host too small for that is the operator's to size.
pub(crate) struct Permits {
    in_flight: Arc<Semaphore>,
    uploads: Arc<Semaphore>,
}

impl Permits {
    /// A fresh pair, every permit free.
    pub(crate) fn new() -> Self {
        Self {
            in_flight: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
            uploads: Arc::new(Semaphore::new(MAX_CONCURRENT_UPLOAD)),
        }
    }
}

/// What one user's routes share.
pub(crate) struct Endpoint {
    /// The credentials a bearer token is checked against.
    pub(crate) credentials: Arc<Credentials>,
    /// The user's plaintext store, which every front end serves the user
    /// from.
    pub(crate) store: Arc<Store>,
    /// Every user's store, for an attachment link, which names no user.
    pub(crate) stores: Stores,
    /// The JMAP Chat front end; `None` with `[jmap] enabled = false`.
    pub(crate) jmap: Option<Jmap>,
    /// The user's API requests in flight, at most
    /// [`MAX_CONCURRENT_REQUESTS`] ([`Permits`]).
    pub(crate) in_flight: Arc<Semaphore>,
    /// The user's uploads in flight, at most [`MAX_CONCURRENT_UPLOAD`]
    /// ([`Permits`]).
    pub(crate) uploads: Arc<Semaphore>,
    /// Attachment links whose blob is live in more than one user's
    /// store: no user's, so one anonymous share for the agent (bead
    /// mimid-hehk.311).
    pub(crate) attachment_downloads: Arc<Semaphore>,
    /// Ticks whenever the account's states may have moved.
    pub(crate) changes: broadcast::Sender<()>,
    /// Wakes the sync loop.
    pub(crate) sync_now: Arc<Notify>,
    /// Becomes true at shutdown; open EventSource streams then end.
    pub(crate) stop: watch::Receiver<bool>,
}

/// The JMAP Chat front end's part of the endpoint.
pub(crate) struct Jmap {
    pub(crate) chat: Arc<AgentChat>,
    /// The Session as it starts, without the account's `systemChatId`
    /// and `ownIdentity`, which [`Jmap::current`] adds.
    pub(crate) session: Value,
    /// What a request may name in `using` ([`allowed_capabilities`]).
    pub(crate) capabilities: Vec<&'static str>,
}

impl Jmap {
    /// The Session as it is now, and its state: [`Jmap::session`] with
    /// the account's `systemChatId` while there is a system Chat and its
    /// `ownIdentity` ([`with_account`]).
    pub(crate) fn current(&self) -> (Value, String) {
        with_account(
            &self.session,
            self.chat.account_id(),
            self.chat.system_chat_id().as_ref(),
            &self.chat.own_identity(),
        )
    }
}

/// `session` with account `account`'s chat capability brought up to
/// date, and the state of the result, computed as [`session`] computes
/// it:
///
/// - `systemChatId` `system`, when there is a system Chat
///   (draft-atwood-jmap-chat-00 §Account-Level Capability Object; bead
///   mimid-7n7n.28). The system Chat is made at the first notice and may
///   be destroyed and made again under a new id;
/// - `ownIdentity` `own` (§OwnIdentity; bead mimid-7n7n.10.9), in the
///   account's [`TRUST_CAPABILITY`] (§End-to-End Identity and Trust;
///   bead mimid-1wgh.279): the user's own half of a comparison code and
///   their devices, which move when the user's identity or devices do.
///
/// So the Session moves with either: a client sees a new `sessionState`
/// and fetches it again (RFC 8620 §2).
///
/// The capabilities go through crate-jmap's `ChatCapability` and
/// `ChatTrustCapability`, whose typed fields write them. [`session`]
/// built the chat capability from that type, so it decodes again; if it
/// did not, the Session goes out without `systemChatId` rather than with
/// a hand-written one. An `own` that does not decode as an `OwnIdentity`
/// leaves the trust capability out of the account, as a server without
/// an end-to-end view would.
pub(crate) fn with_account(
    session: &Value,
    account: &Id,
    system: Option<&Id>,
    own: &Value,
) -> (Value, String) {
    let mut session = session.clone();
    if let Some(object) = session.as_object_mut() {
        object.remove("state");
    }
    let account: &str = account.as_ref();
    let capabilities = &mut session["accounts"][account]["accountCapabilities"];
    let slot = &mut capabilities[CHAT_CAPABILITY];
    // ChatCapability and ChatTrustCapability are #[non_exhaustive]:
    // decoded through serde (AGENTS.md), then the public fields set.
    if let Ok(mut chat) = serde_json::from_value::<jmap_chat_types::ChatCapability>(slot.clone()) {
        chat.system_chat_id = system.cloned();
        if let Ok(value) = serde_json::to_value(&chat) {
            *slot = value;
        }
    }
    let trust = trust_capability(own).and_then(|t| serde_json::to_value(t).ok());
    if let Some(object) = capabilities.as_object_mut() {
        match trust {
            Some(value) => {
                object.insert(TRUST_CAPABILITY.to_owned(), value);
            }
            None => {
                object.remove(TRUST_CAPABILITY);
            }
        }
    }
    let digest = Sha256::digest(serde_json::to_vec(&session).unwrap_or_default());
    let state: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    session["state"] = json!(state);
    (session, state)
}

/// The CA setup page and its two downloads, built once at start so the
/// routes copy bytes and nothing else (docs/design/frontend-auth.md §6.6).
pub(crate) struct CaPage {
    /// The HTML page.
    pub(crate) html: String,
    /// The CA certificate, PEM, as `.crt`.
    pub(crate) crt: Vec<u8>,
    /// The Apple configuration profile.
    pub(crate) mobileconfig: String,
}

impl CaPage {
    /// Builds the page for `ca` over `names`.
    ///
    /// # Errors
    ///
    /// The profile needs identifiers from the OS random number generator.
    pub(crate) fn new(
        ca: &crate::local_ca::LocalCa,
        names: &[String],
    ) -> Result<Self, crate::tls::TlsError> {
        let name = names.first().map_or("this agent", String::as_str);
        Ok(Self {
            html: crate::local_ca::setup_page(&ca.fingerprint(), names),
            crt: ca.ca_pem.clone(),
            mobileconfig: crate::local_ca::mobileconfig(&ca.ca_der, name)?,
        })
    }
}

/// The three CA paths, over the page itself as state: the page, the
/// certificate and the Apple profile. Used by the endpoint's router and,
/// on its own, by the bootstrap listener (decision mimid-1wgh.127).
pub(crate) fn ca_router(page: Arc<CaPage>) -> Router {
    Router::new()
        .route(
            crate::local_ca::CA_PATH,
            get(|State(page): State<Arc<CaPage>>| async move {
                (
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/html; charset=utf-8"),
                    )],
                    page.html.clone(),
                )
                    .into_response()
            }),
        )
        .route(
            &format!("{}/mimid-local-ca.crt", crate::local_ca::CA_PATH),
            get(|State(page): State<Arc<CaPage>>| async move {
                ca_download(
                    page.crt.clone(),
                    // The media type every browser and Android expect for
                    // a PEM certificate.
                    "application/x-x509-ca-cert",
                    "mimid-local-ca.crt",
                )
            }),
        )
        .route(
            &format!("{}/mimid-local-ca.mobileconfig", crate::local_ca::CA_PATH),
            get(|State(page): State<Arc<CaPage>>| async move {
                ca_download(
                    page.mobileconfig.clone().into_bytes(),
                    // What iOS opens in Settings rather than showing as
                    // text (*unverified* across iOS versions).
                    "application/x-apple-aspen-config",
                    "mimid-local-ca.mobileconfig",
                )
            }),
        )
        .with_state(page)
}

/// One CA download: the bytes, its type, and a filename, with no caching
/// so a renewed CA is not served from a browser's cache.
fn ca_download(bytes: Vec<u8>, content_type: &'static str, name: &str) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&format!("attachment; filename=\"{name}\""))
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static(NO_CACHE)),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        bytes,
    )
        .into_response()
}

/// The answer on a JMAP path with JMAP off.
fn jmap_off() -> Response {
    tracing::debug!("agent request refused: JMAP is off");
    problem_response(StatusCode::NOT_FOUND, NOT_FOUND_BODY)
}

/// A dispatcher with `Core/echo`, mimid-agent-jmap's methods over `chat`,
/// and the agent's own `AppPassword` methods over `credentials` for
/// account `account`; with `PushSubscription/*` as `credential`'s, the
/// login the request or socket came with (RFC 8620 §7.2; bead
/// mimid-hehk.118), and without them when no credential was checked.
///
/// Built for each request and each WebSocket, because the push methods
/// are the login's and the dispatcher's caller context names only the
/// account.
// ponytail: a few dozen handler registrations per JMAP request. If that
// shows in a profile, cache one dispatcher per credential and drop it on
// `Credentials::changes()`.
pub(crate) fn dispatcher(
    chat: &Arc<AgentChat>,
    credentials: &Arc<Credentials>,
    account: &Id,
    credential: Option<CredentialId>,
) -> Dispatcher<Id> {
    let mut dispatcher = Dispatcher::new();
    dispatcher.register(CORE_ECHO, Arc::new(Echo));
    AgentChat::register(chat, &mut dispatcher);
    if let Some(credential) = credential {
        AgentChat::register_push(chat, credential, &mut dispatcher);
    }
    // The agent's own methods, over the same credential table every
    // front end checks logins against (bead mimid-e13m.6).
    crate::app_password::register(credentials, account, &mut dispatcher);
    dispatcher
}

/// RFC 8620 §4: `Core/echo` returns its arguments unchanged.
struct Echo;

impl JmapHandler<Id> for Echo {
    fn call(&self, cx: CallContext<Id>) -> HandlerFuture {
        let args = cx.args;
        Box::pin(async move { Ok(HandlerOutput::new(args)) })
    }
}

/// The JMAP account id of user `user_uri`: `a` and the first 8 octets of
/// SHA-256 of the URI in hex, so it is the same on every start.
pub(crate) fn account_id(user_uri: &str) -> Id {
    let digest = Sha256::digest(user_uri.as_bytes());
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    Id::from(format!("a{hex}").as_str())
}

/// The Session (RFC 8620 §2) for `user_uri`'s account `account` on an
/// endpoint at `base` (`http://<addr>`), and its `state`: the first 8
/// octets of SHA-256 of the Session without `state`, in hex. `push` is
/// whether the endpoint has a push subscription store
/// (`AgentChat::enable_push`), and so serves `chatPush`.
///
/// # Errors
///
/// If crate-jmap's `ChatCapability` no longer accepts the fields of
/// draft-atwood-jmap-chat-00 §3.2, a dependency bug.
pub(crate) fn session(
    base: &str,
    user_uri: &str,
    account: &Id,
    vtc: Option<&mimid_agent_jmap::VtcOptions>,
    push: bool,
) -> Result<(Value, String), serde_json::Error> {
    // ChatCapability is #[non_exhaustive]: built through serde (AGENTS.md),
    // which checks the fields. What mimid-agent-jmap accepts with a blob
    // store, which the daemon always gives it: text/plain bodies the agent
    // can send, attachments, no threads.
    let chat: jmap_chat_types::ChatCapability = serde_json::from_value(json!({
        "maxBodyBytes": MAX_TEXT_LEN,
        "maxAttachmentBytes": MAX_ATTACHMENT_LEN,
        "maxAttachmentsPerMessage": MAX_ATTACHMENTS_PER_MESSAGE,
        "supportedBodyTypes": ["text/plain"],
        "supportsThreads": false,
    }))?;
    let account = account.as_ref();
    // RFC 8887 §3: "the URL MUST use the wss: scheme" for a TLS
    // endpoint, ws: otherwise. The agent's endpoint is loopback and
    // plain unless the operator configures TLS, so the scheme follows
    // the base URL it was given rather than being assumed.
    let ws_base = base
        .strip_prefix("https://")
        .map(|rest| format!("wss://{rest}"))
        .or_else(|| {
            base.strip_prefix("http://")
                .map(|rest| format!("ws://{rest}"))
        })
        .unwrap_or_else(|| base.to_owned());
    let mut session = json!({
        "capabilities": {
            CORE_CAPABILITY: {
                "maxSizeUpload": MAX_SIZE_UPLOAD,
                "maxConcurrentUpload": MAX_CONCURRENT_UPLOAD,
                "maxSizeRequest": MAX_SIZE_REQUEST,
                "maxConcurrentRequests": MAX_CONCURRENT_REQUESTS,
                "maxCallsInRequest": MAX_CALLS_IN_REQUEST,
                "maxObjectsInGet": MAX_OBJECTS_IN_GET,
                "maxObjectsInSet": MAX_OBJECTS_IN_SET,
                "collationAlgorithms": [],
            },
            CHAT_CAPABILITY: {},
            // §End-to-End Identity and Trust: "The value of this property
            // in the JMAP Session capabilities property is an empty
            // object"; the account's carries `ownIdentity`, which
            // [`with_account`] adds.
            TRUST_CAPABILITY: {},
            // RFC 8887 §3: the capability carries the URL and whether
            // the server takes a push subscription on the socket. mimid
            // does not: a client that wants StateChange push uses the
            // EventSource, and what the socket is for here is the
            // ephemeral events an EventSource cannot carry (bead
            // mimid-1wgh.100).
            jmap_websocket::CAPABILITY: {
                "url": format!("{ws_base}/jmap/ws"),
                "supportsPush": false,
            },
            // The agent's own: its credentials, managed from a JMAP
            // client as from the CLI and IRC (docs/design/
            // frontend-auth.md §3.6; the `app_password` module). It
            // carries no properties.
            crate::app_password::CAPABILITY: {},
        },
        "accounts": {
            account: {
                "name": user_uri,
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": { CHAT_CAPABILITY: chat },
            },
        },
        "primaryAccounts": { CHAT_CAPABILITY: account },
        "username": user_uri,
        "apiUrl": format!("{base}/jmap/api"),
        "downloadUrl": format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}"),
        "uploadUrl": format!("{base}/jmap/upload/{{accountId}}/"),
        "eventSourceUrl": format!("{base}/jmap/eventsource?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
        // draft-atwood-jmap-chat-00 L258, as mimid-server.
        "ownerUserId": user_uri,
    });
    // The VTC surface, with `[jmap] vtc` (draft-atwood-jmap-vtc-00;
    // beads mimid-1wgh.114, mimid-1wgh.114.2). Off by default and then
    // absent from the Session entirely, not advertised as false, which
    // is what decision mimid-1wgh.119 asked for: a client sees no
    // capability rather than one that refuses. The properties are
    // account-level, as the draft puts them, and the top-level entry is
    // the empty object RFC 8620 §2 wants for a capability whose settings
    // are all per account.
    if let Some(options) = vtc.filter(|options| options.enabled) {
        let capability = serde_json::to_value(mimid_agent_jmap::vtc::capability(options))?;
        session["capabilities"][mimid_agent_jmap::vtc::CAPABILITY] = json!({});
        // draft-atwood-jmap-vtc-wss-00 §Capability: the socket takes
        // VTCStreamEnable while the surface is on (`websocket`), and a
        // server that does "MUST add" this, as `{}`.
        session["capabilities"][mimid_agent_jmap::vtc::WEBSOCKET_CAPABILITY] = json!({});
        let id: &str = account;
        session["accounts"][id]["accountCapabilities"][mimid_agent_jmap::vtc::CAPABILITY] =
            capability;
    }
    // draft-atwood-jmap-chat-push-00 §Capability: `{}` at the session
    // level and the account's limits below it, which bound what a
    // `ChatPushConfig` may ask for. Without a subscription store
    // `PushSubscription` is not served, so the capability is absent.
    if push {
        let capability = serde_json::to_value(mimid_agent_jmap::AgentChat::chat_push_capability())?;
        let name = mimid_agent_jmap::push::CHAT_PUSH_CAPABILITY;
        session["capabilities"][name] = json!({});
        let id: &str = account;
        session["accounts"][id]["accountCapabilities"][name] = capability;
    }
    let digest = Sha256::digest(serde_json::to_vec(&session)?);
    let state: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    session["state"] = json!(state);
    Ok((session, state))
}

/// A listener's routes: [`guard`], which hands a request to the routes of
/// its login's user, and the routes that are no user's.
pub(crate) fn router(listener: Arc<Listener>) -> Router {
    let router = Router::new()
        .fallback(guard)
        .with_state(Arc::clone(&listener));
    // Beads mimid-wmdj.1.10, mimid-wmdj.1.15: the front-end protocol over
    // a WebSocket, beside the guard, so its own checks
    // (frontend_socket::websocket) are the ones on it, as on its own
    // listener.
    let router = match &listener.frontend {
        Some(mount) => router.merge(crate::frontend_socket::websocket_router(Arc::clone(mount))),
        None => router,
    };
    match &listener.local_ca {
        // docs/design/frontend-auth.md §6.6: the CA setup page, on every
        // listener of this endpoint, so it can be fetched over the HTTPS
        // listener a phone will use and read locally with curl.
        Some(page) => router.merge(ca_router(Arc::clone(page))),
        None => router,
    }
}

/// One user's routes, behind [`guard`].
fn user_router(endpoint: Arc<Endpoint>) -> Router {
    Router::new()
        .route("/.well-known/jmap", get(get_session))
        .route("/jmap/api", post(post_api))
        .route("/jmap/eventsource", get(get_eventsource))
        .route(WS_PATH, get(get_websocket))
        // The upload reads its body itself, capped at MAX_SIZE_UPLOAD;
        // DefaultBodyLimit applies only to extractors such as Bytes.
        .route("/jmap/upload/{accountId}/", post(upload))
        .route("/jmap/download/{accountId}/{blobId}/{name}", get(download))
        // docs/design/agent-frontends.md §7.30: the link is its own
        // authorization (guard).
        .route(
            "/attachment/{blobId}/{expires}/{mac}/{name}",
            get(attachment_link),
        )
        // INVENTED, NOT FROM SPEC (bead mimid-1wgh.4.81.28): see the
        // didwebvh module. It reads its body itself, capped.
        .route(
            crate::didwebvh::DID_WEBVH_LOG_PATH,
            post(crate::didwebvh::post_log),
        )
        // INVENTED, NOT FROM SPEC (bead mimid-1wgh.172.6): see the
        // control module. What a dump of the database cannot see.
        .route(crate::control::STATE_PATH, get(crate::control::get_state))
        // A forced sync, which is also how a crashed outbox is settled
        // (bead mimid-1wgh.172.2.1).
        .route(crate::control::SYNC_PATH, post(crate::control::post_sync))
        // Driving one local person directly (bead mimid-1wgh.176).
        .route(
            crate::drive::DRIVE_PATH,
            // An `attach` carries its file (bead mimid-hehk.94); the
            // innermost limit is the one that holds.
            post(crate::drive::post_do).layer(DefaultBodyLimit::max(crate::drive::MAX_REQUEST)),
        )
        // INVENTED, NOT FROM SPEC (decision mimid-1wgh.195): a browser's
        // ticket for the WebSocket.
        .route(WS_TICKET_PATH, post(post_ws_ticket))
        .layer(DefaultBodyLimit::max(MAX_SIZE_REQUEST))
        .with_state(endpoint)
}

/// The Host check, the CORS preflight and the bearer token, in that order
/// (see the module documentation), then the routes of the login's user
/// ([`Listener::route`]); the CORS headers on the response.
async fn guard(State(endpoint): State<Arc<Listener>>, request: Request) -> Response {
    if !host_allowed(
        request.headers(),
        request.uri(),
        endpoint.port,
        &endpoint.names,
    ) {
        tracing::debug!("agent request refused: Host is not a name for the port");
        return problem_response(StatusCode::MISDIRECTED_REQUEST, MISDIRECTED_BODY);
    }
    let origin = allowed_origin(request.headers(), &endpoint.allowed_origins);
    if let Some(origin) = &origin
        && request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
    {
        return preflight(origin.clone());
    }
    // An attachment link carries its own MAC, checked by the route
    // (mimid_agent_store::links); it needs no bearer token.
    let link = request.method() == Method::GET
        && request.uri().path().starts_with(&format!("{LINK_PATH}/"));
    // The CA setup page needs no credential either (decision
    // mimid-1wgh.127): its content is the CA certificate, which this
    // listener already sends in every handshake, and a device that does
    // not trust it yet cannot complete one to send a credential. The
    // Host check above still applies.
    let ca = request.method() == Method::GET
        && endpoint.local_ca.is_some()
        && request.uri().path().starts_with(crate::local_ca::CA_PATH);
    // The peer, with `into_make_service_with_connect_info`, for the
    // per-source slowdown and the logs (docs/design/frontend-auth.md §7).
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| *peer);
    let presented = if link || ca {
        None
    } else {
        credential(request.headers()).or_else(|| ws_ticket(&request))
    };
    // Decision mimid-1wgh.195: a ticket is a browser's, so it must come
    // from an allowed page. Refused before the ticket is looked at, so a
    // page that may not use it cannot spend it either.
    if matches!(presented, Some(Presented::Ticket(_))) && origin.is_none() {
        tracing::debug!("agent WebSocket ticket refused: Origin is not allowed");
        let mut response = problem_response(StatusCode::FORBIDDEN, FORBIDDEN_BODY);
        if !endpoint.allowed_origins.is_empty() {
            response
                .headers_mut()
                .append(header::VARY, HeaderValue::from_static("Origin"));
        }
        return response;
    }
    // The checks are across users (docs/design/multi-user-agent.md §4). A
    // cache hit is no new login, so the log's INFO line is only for a
    // fresh check (docs/design/frontend-auth.md §7.2).
    // §7.1: the slowdown is taken before the credential check, so
    // parallel failed logins do not all run their PBKDF2 first. The
    // reservation is in flight only across the check; a failure is
    // counted below, a success is none.
    let waiting = match (&presented, peer) {
        (Some(presented), Some(peer)) => Some(
            endpoint
                .logins
                .limiter()
                .reserve(peer.ip(), presented.login_name()),
        ),
        _ => None,
    };
    let waited = match &waiting {
        Some(pending) => {
            let delay = pending.delay();
            if !delay.is_zero() {
                // The sleep is the reservation's place in the sequence
                // of attempts; it is not a failure yet.
                tokio::time::sleep(delay).await;
            }
            delay
        }
        None => Duration::ZERO,
    };
    let (login, from_cache) = match presented.as_ref() {
        None => (None, false),
        Some(presented) => {
            let checked = match presented {
                // A ticket is spent on this request: a fresh login, not
                // one answered from the Bearer cache.
                Presented::Ticket(ticket) => endpoint
                    .logins
                    .redeem_ticket(ticket)
                    .map(|login| (login, false)),
                Presented::Bearer(secret) => {
                    endpoint
                        .logins
                        .check_bearer_with_cache_offloaded(secret, None)
                        .await
                }
                Presented::Basic { username, secret } => {
                    endpoint
                        .logins
                        .check_bearer_with_cache_offloaded(
                            secret,
                            (!username.is_empty()).then_some(username.as_slice()),
                        )
                        .await
                }
            };
            match checked {
                Some((login, from_cache)) => (Some(login), from_cache),
                None => (None, false),
            }
        }
    };
    drop(waiting);
    // docs/design/multi-user-agent.md §3, §5: a login is bound to the
    // user whose credential matched, and served by that user's routes
    // over that user's store; a login of no user served here is none.
    let routes = match &login {
        Some(login) => endpoint.route(login),
        // An attachment link and the CA page are no user's: any user's
        // routes serve them, the link checked against every store.
        None if link || ca => endpoint.first(),
        None => None,
    };
    // Bead mimid-vc8m.7.2: the request holds the user's store until it
    // is answered, so a daemon stopping the user waits for it; none once
    // the user is being stopped, which is then as no route.
    let (routes, held) = match routes {
        Some((user, routes)) => match user.store.connections().hold() {
            Some(held) => (Some(routes), Some(held)),
            None => (None, None),
        },
        None => (None, None),
    };
    let login = login.filter(|_| routes.is_some());
    if let Some(login) = &login {
        login_succeeded(
            &endpoint.logins,
            login,
            presented.as_ref(),
            peer,
            from_cache,
        );
        // The connection is no longer unauthenticated
        // (docs/design/frontend-auth.md §7.1): it stops holding one of
        // the limiter's places, though it may stay open for the user.
        if let Some(admission) = request
            .extensions()
            .get::<Arc<crate::serve::ConnectionAdmission>>()
        {
            admission.release();
        }
    }
    let mut request = request;
    if let Some(login) = login {
        request.extensions_mut().insert(login);
    }
    let mut response = if let Some(routes) = routes {
        use tower::ServiceExt as _;
        let request = match &held {
            Some(held) => request.map(|body| cut_at_close(body, held.closing())),
            None => request,
        };
        let response = match routes.oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        drop(held);
        response
    } else {
        // §7.1: the refusal is the protocol's normal one, after the
        // source's delay; never a silent drop.
        if !link && !ca {
            login_failed(&endpoint.logins, "jmap", presented.as_ref(), peer, waited).await;
        }
        let mut response = problem_response(StatusCode::UNAUTHORIZED, UNAUTHORIZED_BODY);
        let headers = response.headers_mut();
        headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        // §4.2: `Basic` is offered back only to a request that used it.
        // Sending it to a browser that did not makes the browser pop up
        // its own login box over the client's.
        if matches!(presented, Some(Presented::Basic { .. })) {
            headers.append(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(BASIC_CHALLENGE),
            );
        }
        response
    };
    let headers = response.headers_mut();
    if !endpoint.allowed_origins.is_empty() {
        headers.append(header::VARY, HeaderValue::from_static("Origin"));
    }
    if let Some(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
    response
}

/// The one check of the operator's endpoint, `/mimid/users/...` on the
/// plain loopback listener (AGENTS.md security table; bead
/// mimid-vc8m.7.2): the Host is a loopback name for the port, as
/// [`guard`] has it, and the request carries the operator's agent token
/// as `Authorization: Bearer`, compared in constant time by
/// [`Logins::check_hello`]. Nothing else is a credential here: an app
/// password (it has a dot, the token has none) is refused without being
/// checked, even its user's own, since the commands are the operator's
/// and not any user's. A refusal is `421` or `401`, slowed per source as
/// a failed login is.
pub(crate) async fn operator_guard(
    State(listener): State<Arc<Listener>>,
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    if !host_allowed(
        request.headers(),
        request.uri(),
        listener.port,
        &listener.names,
    ) {
        return problem_response(StatusCode::MISDIRECTED_REQUEST, MISDIRECTED_BODY);
    }
    let presented = credential(request.headers());
    let operator = match &presented {
        Some(Presented::Bearer(secret)) if !secret.contains(&b'.') => listener
            .logins
            .check_hello(secret)
            .filter(Login::is_operator),
        _ => None,
    };
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| *peer);
    let Some(operator) = operator else {
        login_failed(
            &listener.logins,
            "operator",
            presented.as_ref(),
            peer,
            Duration::ZERO,
        )
        .await;
        let mut response = problem_response(StatusCode::UNAUTHORIZED, UNAUTHORIZED_BODY);
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return response;
    };
    // §7.2: each call, at INFO, with what it does; the change it makes
    // may log its own line, which does not say who asked.
    tracing::info!(
        name: "agent_login",
        front_end = "operator",
        transport = "http",
        remote = peer.map(tracing::field::display),
        mechanism = "bearer",
        credential = %operator.name,
        method = %request.method(),
        operation = %request.uri().path(),
        "operator users call"
    );
    if let Some(admission) = request
        .extensions()
        .get::<Arc<crate::serve::ConnectionAdmission>>()
    {
        admission.release();
    }
    next.run(request).await
}

/// A response with RFC 7807 body `body`.
pub(crate) fn problem_response(status: StatusCode, body: &'static str) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(PROBLEM_CONTENT_TYPE),
        )],
        body,
    )
        .into_response()
}

/// The answer to a CORS preflight from allowed origin `origin`.
fn preflight(origin: HeaderValue) -> Response {
    (
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, origin),
            (
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, OPTIONS"),
            ),
            (
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("Authorization, Content-Type"),
            ),
            (
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from(PREFLIGHT_MAX_AGE_SECS),
            ),
            (header::VARY, HeaderValue::from_static("Origin")),
        ],
    )
        .into_response()
}

/// The request's one `Origin` header, if it is exactly one of `allowed`.
pub(crate) fn allowed_origin(headers: &HeaderMap, allowed: &[String]) -> Option<HeaderValue> {
    let mut values = headers.get_all(header::ORIGIN).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let text = value.to_str().ok()?;
    allowed
        .iter()
        .any(|origin| origin == text)
        .then(|| value.clone())
}

/// Whether the request's authority (its one `Host` header, else the URI's
/// authority, as in HTTP/2) is a name this listener answers to: a
/// loopback name for `port`, or one of `names` at `port`
/// (docs/design/frontend-auth.md §5.3).
///
/// This is the DNS-rebinding check, and `names` does not weaken it: they
/// are the names the listener's certificate covers, and a rebinding page
/// cannot present one.
pub(crate) fn host_allowed(
    headers: &HeaderMap,
    uri: &axum::http::Uri,
    port: u16,
    names: &[String],
) -> bool {
    let mut values = headers.get_all(header::HOST).iter();
    let host = match (values.next(), values.next()) {
        (Some(value), None) => match value.to_str() {
            Ok(host) => host.to_owned(),
            Err(_) => return false,
        },
        (None, _) => match uri.authority() {
            Some(authority) => authority.as_str().to_owned(),
            None => return false,
        },
        (Some(_), Some(_)) => return false,
    };
    let host = host.to_ascii_lowercase();
    let mut allowed = vec![
        format!("127.0.0.1:{port}"),
        format!("[::1]:{port}"),
        format!("localhost:{port}"),
    ];
    if port == 80 {
        allowed.extend(["127.0.0.1", "[::1]", "localhost"].map(str::to_owned));
    }
    for name in names {
        let name = name.to_ascii_lowercase();
        if port == 443 {
            allowed.push(name.clone());
        }
        allowed.push(format!("{name}:{port}"));
    }
    allowed.contains(&host)
}

/// The `WWW-Authenticate` challenge added to a `401` whose request used
/// HTTP Basic (docs/design/frontend-auth.md §4.2). The realm is INVENTED.
const BASIC_CHALLENGE: &str = r#"Basic realm="mimid", charset="UTF-8""#;

/// What a request put in its `Authorization` header: either scheme
/// carries the credential itself (docs/design/frontend-auth.md §4.2).
enum Presented {
    /// `Bearer <secret>`, the agent's own form and every JMAP client's.
    Bearer(Vec<u8>),
    /// `Basic <base64(username:secret)>`, which Pidgin-shaped
    /// "username and password" clients and purple-mimi want. The
    /// username, unless empty, must be the name of the credential's user
    /// (docs/design/multi-user-agent.md §4).
    Basic {
        /// The user-id, never logged: people paste passwords into
        /// username fields (§3.5, §7.2).
        username: Vec<u8>,
        /// The password.
        secret: Vec<u8>,
    },
    /// `?ticket=<ticket>` on the WebSocket upgrade, for a browser
    /// (decision mimid-1wgh.195). Not a credential: what a credential
    /// check minted (`mimid_agent_store::credentials::tickets`).
    Ticket(Vec<u8>),
}

impl Presented {
    /// The secret itself, as presented.
    #[cfg(test)]
    fn secret(&self) -> &[u8] {
        match self {
            Self::Bearer(secret) | Self::Basic { secret, .. } | Self::Ticket(secret) => secret,
        }
    }

    /// The user the login named, for the limiter's count per name: the
    /// `<name>` of an app password, else a `Basic` username. Never logged.
    fn login_name(&self) -> Option<&str> {
        match self {
            Self::Bearer(secret) => mimid_agent_store::credentials::login_name(secret),
            Self::Basic { username, secret } => mimid_agent_store::credentials::login_name(secret)
                .or_else(|| {
                    std::str::from_utf8(username)
                        .ok()
                        .filter(|name| !name.is_empty())
                }),
            Self::Ticket(_) => None,
        }
    }

    /// What to log it as. Never the secret (§7.2).
    fn mechanism(&self) -> &'static str {
        match self {
            Self::Bearer(_) => "bearer",
            Self::Basic { .. } => "basic",
            Self::Ticket(_) => "ticket",
        }
    }
}

/// The ticket a `GET /jmap/ws` with no `Authorization` header carries in
/// its query (decision mimid-1wgh.195), as given: its alphabet is
/// base64url, which a query does not escape, so nothing is decoded. Its
/// one `ticket` parameter; none for two, which a browser never sends.
fn ws_ticket(request: &Request) -> Option<Presented> {
    if request.method() != Method::GET
        || request.uri().path() != WS_PATH
        || request.headers().contains_key(header::AUTHORIZATION)
    {
        return None;
    }
    ticket_param(request.uri().query()?).map(|ticket| Presented::Ticket(ticket.to_vec()))
}

/// The value of `query`'s one [`WS_TICKET_PARAM`] parameter.
fn ticket_param(query: &str) -> Option<&[u8]> {
    let mut values = query.split('&').filter_map(|pair| {
        pair.strip_prefix(WS_TICKET_PARAM)
            .and_then(|rest| rest.strip_prefix('='))
    });
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    Some(value.as_bytes())
}

/// The credential in the request's one `Authorization` header, under
/// either scheme the agent takes.
fn credential(headers: &HeaderMap) -> Option<Presented> {
    let (scheme, rest) = authorization(headers)?;
    if scheme.eq_ignore_ascii_case(b"Bearer") {
        return (!rest.is_empty()).then(|| Presented::Bearer(rest.to_vec()));
    }
    if scheme.eq_ignore_ascii_case(b"Basic") {
        return basic_secret(rest).map(|(username, secret)| Presented::Basic { username, secret });
    }
    None
}

/// The scheme and the rest of the request's one `Authorization` header.
fn authorization(headers: &HeaderMap) -> Option<(&[u8], &[u8])> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let bytes = value.as_bytes();
    let space = bytes.iter().position(|b| *b == b' ')?;
    Some((&bytes[..space], &bytes[space + 1..]))
}

/// The user-id and password of a `Basic` credential (RFC 7617 §2): base64
/// of `user-id ":" password`, of which everything after the first colon
/// is the secret. The user-id is never logged, because people paste
/// passwords into username fields (§3.5, §7.2).
fn basic_secret(encoded: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use base64::Engine;
    // A credential is at most 64 octets as typed (`credentials::normalize`),
    // so anything far past that is not one: decode nothing.
    if encoded.len() > MAX_BASIC_LEN {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let colon = decoded.iter().position(|b| *b == b':')?;
    let secret = decoded[colon + 1..].to_vec();
    (!secret.is_empty()).then(|| (decoded[..colon].to_vec(), secret))
}

/// The most base64 octets a `Basic` header may carry before it is refused
/// without being decoded: enough for a long username and either
/// credential form, and no more.
const MAX_BASIC_LEN: usize = 512;

/// Notes a request authenticated as `login`: the limiter forgets the
/// source's failures, the credential records the use with its peer, and
/// §7.2's line is logged:
///
/// - off loopback, INFO for a fresh check of the credential only. A
///   request the Bearer cache answered keeps the cache's TRACE event
///   and is no new login;
/// - on loopback, INFO for the credential's first login this run and
///   DEBUG after ([`Logins::first_use`]), so that a client polling the
///   endpoint does not fill the log.
fn login_succeeded(
    logins: &Logins,
    login: &Login,
    presented: Option<&Presented>,
    peer: Option<SocketAddr>,
    from_cache: bool,
) {
    let mechanism = presented.map_or("bearer", Presented::mechanism);
    let first = logins.first_use(login.id);
    if let Some(peer) = peer {
        logins.limiter().succeeded(peer.ip());
        logins.note_used(login.id, &format!("jmap {peer}"));
    } else {
        logins.note_used(login.id, "jmap");
    }
    let local = peer.is_none_or(|peer| peer.ip().is_loopback());
    let peer = peer.map(tracing::field::display);
    let network_login = !local && !from_cache;
    if (local && first) || network_login {
        tracing::info!(
            name: "agent_login",
            front_end = "jmap",
            transport = "http",
            remote = peer,
            mechanism,
            credential = %login.name,
            "JMAP login"
        );
    } else if local {
        tracing::debug!(
            front_end = "jmap",
            transport = "http",
            remote = peer,
            mechanism,
            credential = %login.name,
            "JMAP login"
        );
    }
}

/// Counts a failed login and waits the source's delay before the `401`
/// (§7.1); logs it (§7.2). A request with no `Authorization` header at
/// all is counted too: it is how a wrong-password client retries.
/// `front_end` names the endpoint in the log: `jmap`, or `operator` for
/// [`operator_guard`]'s. `already_waited` is what the attempt waited
/// before its check ([`mimid_agent_store::credentials::limits::Pending`]),
/// which the answer's delay includes rather than adds to.
async fn login_failed(
    logins: &Logins,
    front_end: &'static str,
    presented: Option<&Presented>,
    peer: Option<SocketAddr>,
    already_waited: Duration,
) {
    let mechanism = presented.map_or("none", Presented::mechanism);
    let reason = match presented {
        None => "no-credential",
        // Unknown, spent, expired, or its credential revoked: one reason,
        // as a wrong secret is one.
        Some(Presented::Ticket(_)) => "no-such-ticket",
        Some(_) => "no-such-credential",
    };
    let Some(peer) = peer else {
        tracing::debug!(front_end, mechanism, reason, "HTTP login failed");
        return;
    };
    let failure = logins
        .limiter()
        .failed(peer.ip(), presented.and_then(Presented::login_name));
    if failure.slowing_starts {
        tracing::warn!(
            name: "agent_login_slowed",
            front_end,
            remote = %peer,
            failures = failure.failures,
            "failed logins from this source are now answered slowly"
        );
    }
    if failure.first {
        tracing::info!(
            name: "agent_login_failed",
            front_end,
            remote = %peer,
            mechanism,
            reason,
            "HTTP login failed"
        );
    } else {
        tracing::debug!(front_end, remote = %peer, mechanism, reason, "HTTP login failed");
    }
    let delay = failure.delay.saturating_sub(already_waited);
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

/// `POST /mimid/ws-ticket` (INVENTED, NOT FROM SPEC; decision
/// mimid-1wgh.195): a ticket for opening `/jmap/ws` from a browser,
/// minted for the credential [`guard`] just checked. `200` with
/// `{"ticket": <ticket>, "expiresInSeconds": <lifetime>}` and no caching;
/// `429` when this user has too many outstanding; `404` with JMAP off,
/// since the socket is JMAP's.
///
/// `POST`, because each call makes a new one, and so a browser asks it
/// through the same CORS preflight as the API.
async fn post_ws_ticket(
    State(endpoint): State<Arc<Endpoint>>,
    login: Option<axum::Extension<Login>>,
) -> Response {
    use mimid_agent_store::credentials::tickets::{TICKET_LIFETIME, TicketError};
    if endpoint.jmap.is_none() {
        return jmap_off();
    }
    // The guard put it there: this route is not one it lets through
    // without a credential.
    let Some(axum::Extension(login)) = login else {
        return problem_response(StatusCode::UNAUTHORIZED, UNAUTHORIZED_BODY);
    };
    match endpoint.credentials.mint_ticket(&login) {
        Ok(ticket) => {
            tracing::debug!(credential = %login.name, "WebSocket ticket minted");
            let mut response = Json(json!({
                "ticket": ticket.shown(),
                "expiresInSeconds": TICKET_LIFETIME.as_secs(),
            }))
            .into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(TicketError::TooMany) => {
            tracing::debug!("WebSocket ticket refused: too many outstanding for this user");
            problem_response(
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"type":"about:blank","title":"Too Many Requests","status":429}"#,
            )
        }
        Err(TicketError::Revoked) => problem_response(StatusCode::UNAUTHORIZED, UNAUTHORIZED_BODY),
        Err(error) => {
            tracing::error!(
                name: "agent_ws_ticket_failed",
                error = &error as &dyn std::error::Error,
                "no WebSocket ticket could be minted"
            );
            problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"type":"about:blank","title":"Internal Server Error","status":500}"#,
            )
        }
    }
}

/// `GET /.well-known/jmap`.
async fn get_session(State(endpoint): State<Arc<Endpoint>>) -> Response {
    let Some(jmap) = &endpoint.jmap else {
        return jmap_off();
    };
    let (session, _) = jmap.current();
    let mut response = Json(&session).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(NO_CACHE));
    response
}

/// An RFC 7807 `urn:ietf:params:jmap:error:limit` body (RFC 8620 §3.6.1)
/// naming `limit`, with `status`.
fn limit_response(status: StatusCode, limit: &str) -> Response {
    let body = json!({
        "type": "urn:ietf:params:jmap:error:limit",
        "limit": limit,
        "status": status.as_u16(),
        "detail": format!("the request exceeds {limit}"),
    });
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(PROBLEM_CONTENT_TYPE),
        )],
        body.to_string(),
    )
        .into_response()
}

/// The body of a download: its octets in [`DOWNLOAD_CHUNK`] chunks, with
/// the user's download permit held until the transport drops the body
/// (bead mimid-hehk.311). A client that stops reading holds its permit,
/// so one user cannot fill the agent's memory with response bodies; one
/// that goes away drops the body, and the permit with it. The octets are
/// one allocation, so the last chunk is made before the rest is let go:
/// after it, only that chunk is left.
fn download_body(content: Vec<u8>, permit: OwnedSemaphorePermit) -> Body {
    let content = Some(Bytes::from(content));
    let stream = futures_util::stream::unfold(
        (content, 0, Some(permit)),
        |(mut content, offset, permit)| async move {
            let bytes = content.as_ref()?;
            if offset == bytes.len() {
                return None;
            }
            let end = offset.saturating_add(DOWNLOAD_CHUNK).min(bytes.len());
            let chunk = bytes.slice(offset..end);
            if end == bytes.len() {
                // The last chunk shares the allocation; let the rest go.
                content = None;
            }
            Some((Ok::<_, Infallible>(chunk), (content, end, permit)))
        },
    );
    Body::from_stream(stream)
}

/// The body of an upload refused for the unreferenced-blob quota (RFC
/// 8620 §6; decision mimid-1wgh.68). `overQuota` is an RFC 8620 §5.3
/// SetError type; using it as a request-level problem type is INVENTED,
/// NOT FROM SPEC, as mimid-server does: RFC 8620 defines none.
const OVER_QUOTA_BODY: &str = r#"{"type":"urn:ietf:params:jmap:error:overQuota","status":403,"detail":"unreferenced blobs are over quota"}"#;

/// `500` with an RFC 7807 body, after logging `error`.
fn blob_store_failed(error: &(dyn std::error::Error + 'static)) -> Response {
    tracing::error!(
        name: "agent_blob_store_failed",
        error,
        "the blob store failed"
    );
    problem_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        r#"{"type":"about:blank","title":"Internal Server Error","status":500}"#,
    )
}

/// `POST /jmap/upload/{accountId}/` (RFC 8620 §6.1; see the module
/// documentation).
async fn upload(
    State(endpoint): State<Arc<Endpoint>>,
    Path(account): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(jmap) = &endpoint.jmap else {
        return jmap_off();
    };
    if jmap.chat.blobs().is_none() {
        return problem_response(StatusCode::NOT_FOUND, NOT_FOUND_BODY);
    }
    if account != jmap.chat.account_id().as_ref() {
        tracing::debug!("agent upload refused: not this agent's account");
        return problem_response(StatusCode::NOT_FOUND, NOT_FOUND_BODY);
    }
    let Ok(_admitted) = Arc::clone(&endpoint.uploads).try_acquire_owned() else {
        return limit_response(StatusCode::TOO_MANY_REQUESTS, "maxConcurrentUpload");
    };
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|len| len > MAX_SIZE_UPLOAD as u64) {
        return limit_response(StatusCode::PAYLOAD_TOO_LARGE, "maxSizeUpload");
    }
    let content = match read_capped(body, MAX_SIZE_UPLOAD).await {
        Ok(content) => content,
        Err(BodyError::TooLarge) => {
            return limit_response(StatusCode::PAYLOAD_TOO_LARGE, "maxSizeUpload");
        }
        Err(BodyError::Unreadable) => {
            tracing::debug!("agent upload refused: the body could not be read");
            return problem_response(
                StatusCode::BAD_REQUEST,
                r#"{"type":"about:blank","title":"Bad Request","status":400}"#,
            );
        }
    };
    let content_type = one_header(&headers, header::CONTENT_TYPE)
        .filter(|t| is_media_type(t))
        .unwrap_or(OCTET_STREAM)
        .to_owned();
    // Decision mimid-1wgh.68: room for an unreferenced blob is made from
    // blobs nothing names; the user's own share is theirs (bead
    // mimid-hehk.292). The one upload path of every front end.
    let store = Arc::clone(jmap.chat.store());
    let stored = tokio::task::spawn_blocking(move || store.put_blob(&content)).await;
    let info = match stored {
        Ok(Ok(info)) => info,
        Ok(Err(BlobAccessError::Blob(BlobError::OverQuota))) => {
            tracing::debug!("agent upload refused: the user's unreferenced uploads are over quota");
            return problem_response(StatusCode::FORBIDDEN, OVER_QUOTA_BODY);
        }
        Ok(Err(error)) => return blob_store_failed(&error),
        Err(error) => return blob_store_failed(&error),
    };
    tracing::debug!(size = info.size, "agent upload stored");
    (
        StatusCode::CREATED,
        Json(json!({
            "accountId": account,
            "blobId": info.id,
            "type": content_type,
            "size": info.size,
        })),
    )
        .into_response()
}

/// `body`, whose next read fails once the user's stop has begun
/// (`closing` true; `Connections::close`). The stop waits for the
/// user's requests in flight, and a request whose client sends its body
/// slowly or not at all would otherwise hold it, and the operator's
/// other commands behind it, for as long as that client chose (bead
/// mimid-hehk.102): its read now ends with an error, which the handler
/// answers 400. A body read to its end before then is not touched, so a
/// request past its body, which may be writing, is still waited for.
fn cut_at_close(body: Body, closing: watch::Receiver<bool>) -> Body {
    use axum::body::HttpBody as _;
    if body.is_end_stream() {
        return body;
    }
    let data = body.into_data_stream();
    Body::from_stream(futures_util::stream::unfold(
        Some((data, closing)),
        |state| async move {
            let (mut data, mut closing) = state?;
            let stopping = async {
                // An error means the Connections is gone, a close too.
                let _ = closing.wait_for(|closing| *closing).await;
            };
            let chunk = tokio::select! {
                biased;
                () = stopping => None,
                chunk = tokio_stream::StreamExt::next(&mut data) => Some(chunk),
            };
            match chunk {
                None => Some((Err(axum::Error::new("the user is being stopped")), None)),
                Some(chunk) => chunk.map(|chunk| (chunk, Some((data, closing)))),
            }
        },
    ))
}

/// Why [`read_capped`] read no body.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BodyError {
    /// It is over the cap.
    TooLarge,
    /// The connection failed.
    Unreadable,
}

/// `body`, if it is at most `max` octets; reading stops at the first
/// chunk past `max`, whatever `Content-Length` said.
pub(crate) async fn read_capped(body: Body, max: usize) -> Result<Vec<u8>, BodyError> {
    let mut content = Vec::new();
    let mut stream = body.into_data_stream();
    while let Some(chunk) = tokio_stream::StreamExt::next(&mut stream).await {
        let chunk = chunk.map_err(|_| BodyError::Unreadable)?;
        if content.len() + chunk.len() > max {
            return Err(BodyError::TooLarge);
        }
        content.extend_from_slice(&chunk);
    }
    Ok(content)
}

/// The value of the request's one `name` header, if it is text.
fn one_header(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    }
}

/// `GET /jmap/download/{accountId}/{blobId}/{name}?accept={type}` (RFC
/// 8620 §6.2; see the module documentation).
async fn download(
    State(endpoint): State<Arc<Endpoint>>,
    Path((account, blob_id, name)): Path<(String, String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let Some(jmap) = &endpoint.jmap else {
        return jmap_off();
    };
    // Another user's blob is not found, as one not kept (bead
    // mimid-hehk.67).
    let blobs = match jmap.chat.blobs() {
        Some(blobs)
            if account == jmap.chat.account_id().as_ref()
                && jmap.chat.store().may_read_blob(&blob_id) =>
        {
            blobs.clone()
        }
        _ => return problem_response(StatusCode::NOT_FOUND, NOT_FOUND_BODY),
    };
    // One of the user's downloads in flight, held from before the read
    // until the body has gone (bead mimid-hehk.311). Another is `429`, so
    // one user's parallel downloads cannot take the agent's IO and
    // memory from the others'.
    let Ok(permit) = Arc::clone(jmap.chat.store().download_permits()).try_acquire_owned() else {
        return limit_response(StatusCode::TOO_MANY_REQUESTS, "maxConcurrentDownloads");
    };
    let content = match tokio::task::spawn_blocking(move || blobs.get(&blob_id)).await {
        Ok(Ok(Some(content))) => content,
        Ok(Ok(None)) => return problem_response(StatusCode::NOT_FOUND, NOT_FOUND_BODY),
        Ok(Err(error)) => return blob_store_failed(&error),
        Err(error) => return blob_store_failed(&error),
    };
    let content_type = query
        .get("accept")
        .map(String::as_str)
        .filter(|t| is_media_type(t))
        .and_then(|t| HeaderValue::from_str(t).ok())
        .unwrap_or(HeaderValue::from_static(OCTET_STREAM));
    let disposition = HeaderValue::from_str(&content_disposition(&name))
        .unwrap_or(HeaderValue::from_static("attachment"));
    let length = HeaderValue::from(u64::try_from(content.len()).unwrap_or(u64::MAX));
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CONTENT_LENGTH, length),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("sandbox"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static(IMMUTABLE)),
        ],
        download_body(content, permit),
    )
        .into_response()
}

/// `GET /attachment/{blobId}/{expires}/{mac}/{name}`: an attachment link
/// (docs/design/agent-frontends.md §7.30; mimid_agent_store::links). The
/// MAC must be the store's for the blob and expiry, the expiry not past,
/// and a message that is not deleted must still name the blob; the
/// answer is then its octets, with the attachment's media type if valid,
/// and the download headers of `download`, but `no-store`. Anything else
/// is `404`, the same for each failure.
async fn attachment_link(
    State(endpoint): State<Arc<Endpoint>>,
    Path((blob_id, expires, mac, name)): Path<(String, String, String, String)>,
    request: Request,
) -> Response {
    let not_found = || problem_response(StatusCode::NOT_FOUND, NOT_FOUND_BODY);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (Some(links), Some(blobs), Ok(expires)) = (
        endpoint.store.attachment_links(),
        endpoint.store.blobs().cloned(),
        expires.parse::<u64>(),
    ) else {
        return not_found();
    };
    if !links.check(&blob_id, expires, &mac, now) {
        tracing::debug!("agent attachment link refused");
        return not_found();
    }
    // The link's own authorization has passed (AGENTS.md's attachment
    // boundary): this request is no longer an unauthenticated one, so
    // its connection stops holding a limiter place, and the response
    // may stream for as long as it needs. A bad MAC returned above
    // without releasing it.
    if let Some(admission) = request
        .extensions()
        .get::<Arc<crate::serve::ConnectionAdmission>>()
    {
        admission.release();
    }
    // The link names no user: the blob must be live in some user's store
    // (docs/design/multi-user-agent.md §5), and blobs are one store for
    // every user (§2.3). If one user's store has it, that user pays; if
    // several users' do, no user's share can fairly be charged, so the
    // agent's anonymous share pays, and a link cannot spend a user's
    // permit (bead mimid-hehk.311).
    let (owner, attachment, shared) = {
        let stores = read(&endpoint.stores);
        let mut found = stores.iter().filter_map(|store| {
            store
                .live_attachment(&blob_id)
                .map(|attachment| (Arc::clone(store), attachment))
        });
        let Some((owner, attachment)) = found.next() else {
            return not_found();
        };
        (owner, attachment, found.next().is_some())
    };
    let permits = if shared {
        &endpoint.attachment_downloads
    } else {
        owner.download_permits()
    };
    let Ok(permit) = Arc::clone(permits).try_acquire_owned() else {
        return limit_response(StatusCode::TOO_MANY_REQUESTS, "maxConcurrentDownloads");
    };
    let content = match tokio::task::spawn_blocking(move || blobs.get(&blob_id)).await {
        Ok(Ok(Some(content))) => content,
        Ok(Ok(None)) => return not_found(),
        Ok(Err(error)) => return blob_store_failed(&error),
        Err(error) => return blob_store_failed(&error),
    };
    let content_type = Some(attachment.media_type.as_str())
        .filter(|t| is_media_type(t))
        .and_then(|t| HeaderValue::from_str(t).ok())
        .unwrap_or(HeaderValue::from_static(OCTET_STREAM));
    let disposition = HeaderValue::from_str(&content_disposition(&name))
        .unwrap_or(HeaderValue::from_static("attachment"));
    let length = HeaderValue::from(u64::try_from(content.len()).unwrap_or(u64::MAX));
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CONTENT_LENGTH, length),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("sandbox"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        download_body(content, permit),
    )
        .into_response()
}

/// `attachment` with file name `name` (RFC 6266 §4.1): `filename` an ASCII
/// fallback in a quoted string, printable characters other than `"` and
/// `\` kept and the rest `_`; `filename*` the exact name, UTF-8 and
/// percent-encoded outside RFC 8187 §3.2.1 `attr-char`.
fn content_disposition(name: &str) -> String {
    let fallback: String = name
        .chars()
        .map(|c| {
            if (c == ' ' || c.is_ascii_graphic()) && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut encoded = String::with_capacity(name.len() * 3);
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

/// A request-level error (RFC 8620 §3.6.1) as an RFC 7807 response.
fn problem(error: JmapError) -> Response {
    tracing::debug!(error = %error.error_type, "agent jmap request refused");
    request_error(error).into_response().map(Body::from)
}

/// `POST /jmap/api`.
async fn post_api(
    State(endpoint): State<Arc<Endpoint>>,
    login: Option<axum::Extension<Login>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let Some(jmap) = &endpoint.jmap else {
        return jmap_off();
    };
    let body = match body {
        Ok(body) => body,
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return problem(JmapError::limit("maxSizeRequest"));
        }
        Err(rejection) => return rejection.into_response(),
    };
    if !is_json(&headers) {
        return problem(JmapError::not_json());
    }
    let Ok(_admitted) = Arc::clone(&endpoint.in_flight).try_acquire_owned() else {
        return problem(JmapError::limit("maxConcurrentRequests"));
    };
    if nests_deeper_than(&body, MAX_REQUEST_DEPTH) {
        return problem(JmapError::not_json());
    }
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return problem(JmapError::not_json());
    };
    let request = match parse_request(value, MAX_CALLS_IN_REQUEST) {
        Ok(request) => request,
        Err(error) => return problem(error),
    };
    if let Err(error) = check_known_capabilities(&request, &jmap.capabilities) {
        return problem(error);
    }
    let sends = request
        .method_calls
        .iter()
        .any(|call| call.name == "Chat/set" || call.name == "Message/set");
    let trust = request
        .using
        .iter()
        .any(|capability| capability == TRUST_CAPABILITY);
    let account = jmap.chat.account_id().clone();
    let credential = login.map(|axum::Extension(login)| login.id);
    let mut response = dispatcher(&jmap.chat, &endpoint.credentials, &account, credential)
        .dispatch(request, account, jmap.current().1.as_str().into())
        .await;
    // The pinned crate-jmap strips the trust capability's Message
    // properties; a Reaction's are mimid's extension properties and
    // need the same request-level gate (decision mimid-islt).
    if !trust {
        for call in &mut response.method_responses {
            mimid_agent_jmap::trust::strip_reaction_trust(&mut call.arguments);
        }
    }
    // No receiver only means no stream is open.
    let _ = endpoint.changes.send(());
    if sends {
        endpoint.sync_now.notify_one();
    }
    Json(response).into_response()
}

/// RFC 8620 §3.1: the request's one `Content-Type` is `application/json`,
/// parameters allowed.
pub(crate) fn is_json(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    value.to_str().is_ok_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
    })
}

/// Whether `bytes` nests arrays and objects deeper than `max`. Brackets
/// inside strings do not count. Malformed JSON is left to the parser.
fn nests_deeper_than(bytes: &[u8], max: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// The parsed query of an EventSource request (RFC 8620 §7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Params {
    types: Vec<&'static str>,
    close_after_state: bool,
    ping: Option<Duration>,
}

impl Params {
    /// Reads the query, or `None` if a parameter is malformed.
    fn parse(query: &BTreeMap<String, String>) -> Option<Self> {
        let types = match query.get("types").map(String::as_str) {
            None | Some("*") => PUSH_TYPES.to_vec(),
            Some(list) => {
                let names: Vec<&str> = list.split(',').collect();
                if names.iter().any(|name| name.is_empty()) {
                    return None;
                }
                PUSH_TYPES
                    .into_iter()
                    .filter(|name| names.contains(name))
                    .collect()
            }
        };
        let close_after_state = match query.get("closeafter").map(String::as_str) {
            None | Some("no") => false,
            Some("state") => true,
            Some(_) => return None,
        };
        let ping = match query.get("ping") {
            None => 0,
            Some(text) => text.parse::<u64>().ok()?,
        };
        let ping =
            (ping > 0).then(|| Duration::from_secs(ping.clamp(MIN_PING_SECS, MAX_PING_SECS)));
        Some(Self {
            types,
            close_after_state,
            ping,
        })
    }
}

/// `GET /jmap/ws`: the JMAP WebSocket subprotocol (RFC 8887).
///
/// What it is for, and why the EventSource is not enough: an ephemeral
/// event has no record to re-fetch, so a `StateChange` cannot carry one.
/// A call signal is the case that forced it (bead mimid-1wgh.100,
/// mimid-1wgh.114.8).
///
/// The credential was checked by the layer over every route
/// (docs/design/frontend-auth.md §3) before the upgrade, so the socket
/// is authenticated from its first frame and carries the account the
/// credential named. A non-browser client sends it in `Authorization`; a
/// browser, which cannot, sends a ticket in the query and its `Origin`,
/// both checked by [`guard`] (decision mimid-1wgh.195). RFC 8887 §4 also
/// allows a token in the subprotocol; the agent does not take one, so no
/// credential travels in a header that proxies log as routine.
///
/// The socket lasts no longer than that credential: revoking it, or
/// replacing the agent token, closes the socket with 1008 Policy
/// Violation (docs/design/frontend-auth.md §3.7; RFC 8887 §4.2). A
/// ticket's socket hangs on the credential that minted the ticket, the
/// [`Login`] [`guard`] put on the request.
async fn get_websocket(
    State(endpoint): State<Arc<Endpoint>>,
    login: Option<axum::Extension<Login>>,
    upgrade: axum::extract::WebSocketUpgrade,
) -> Response {
    let Some(jmap) = &endpoint.jmap else {
        return jmap_off();
    };
    // Bead mimid-vc8m.10: a place under the user's connection cap, held
    // until the socket's task ends, or given back with the upgrade if it
    // never completes.
    let Some(place) = admit(&endpoint, Kind::JmapWebSocket) else {
        return too_many_connections();
    };
    let chat = Arc::clone(&jmap.chat);
    let credentials = Arc::clone(&endpoint.credentials);
    // Subscribed before the upgrade, so a revocation between the check
    // that let the request in and the socket's first poll still ticks.
    let revoked = Revoked {
        credential: login.map(|axum::Extension(login)| login.id),
        changes: credentials.changes(),
    };
    let state = jmap.current().1;
    upgrade
        .protocols(["jmap"])
        .max_message_size(MAX_SIZE_REQUEST)
        .max_frame_size(MAX_SIZE_REQUEST)
        .on_upgrade(move |socket| async move {
            // Bead mimid-vc8m.7.2: the daemon stopping the user closes
            // the socket; the place goes last, after the user's chat.
            tokio::select! {
                () = websocket(chat, credentials, state, revoked, socket) => {}
                () = place.closed() => tracing::info!(
                    name: "agent_session_user_stopped",
                    front_end = "jmap",
                    transport = "websocket",
                    "a JMAP WebSocket closed: the operator stopped its user"
                ),
            }
            drop(place);
        })
}

/// What a JMAP WebSocket watches to close when its credential is revoked:
/// the credential that opened it (`None` when no credential check ran),
/// and the table's change signal, subscribed before the upgrade.
struct Revoked {
    credential: Option<CredentialId>,
    changes: watch::Receiver<u64>,
}

/// One JMAP WebSocket connection: the dispatcher behind
/// [`jmap_websocket::server::Connection`], with the call-signal stream
/// as its extension while the VTC surface is on, until the client goes
/// away or the credential in `revoked` stops being active, which sends a
/// Close of 1008 Policy Violation (docs/design/frontend-auth.md §3.7).
async fn websocket(
    chat: Arc<AgentChat>,
    credentials: Arc<Credentials>,
    state: String,
    revoked: Revoked,
    socket: axum::extract::ws::WebSocket,
) {
    use axum::extract::ws::Message;
    use futures_util::{SinkExt, StreamExt};
    use jmap_websocket::server::{CloseCode, Connection, DispatcherHandler, Inbound, Outbound};

    /// [`DispatcherHandler`] with the request-level trust-capability
    /// gate the pinned crate-jmap does not apply to Reaction properties
    /// (decision mimid-islt).
    struct TrustGated<H> {
        inner: H,
    }

    impl<H: jmap_websocket::server::RequestHandler> jmap_websocket::server::RequestHandler
        for TrustGated<H>
    {
        async fn handle(&self, request: JmapRequest) -> Result<JmapResponse, JmapError> {
            let trust = request
                .using
                .iter()
                .any(|capability| capability == TRUST_CAPABILITY);
            let mut response = self.inner.handle(request).await?;
            if !trust {
                for call in &mut response.method_responses {
                    mimid_agent_jmap::trust::strip_reaction_trust(&mut call.arguments);
                }
            }
            Ok(response)
        }
    }

    let (sink, source) = socket.split();
    // axum's frames in, the crate's frames out. A binary frame is not
    // JMAP (RFC 8887 §4.1 is text), and an oversized one is told apart
    // from a close so the crate can answer each as the RFC says.
    let inbound = source.filter_map(|frame| {
        let inbound = match frame {
            Ok(Message::Text(text)) => Some(Inbound::Text(text.to_string())),
            Ok(Message::Binary(_)) => Some(Inbound::Binary),
            Ok(Message::Close(_)) | Err(_) => Some(Inbound::Close),
            // Ping and Pong are the transport's; axum answers a Ping
            // itself, so neither reaches JMAP (bead mimid-1wgh.193).
            Ok(Message::Ping(_) | Message::Pong(_)) => None,
        };
        std::future::ready(inbound.map(Ok::<Inbound, std::convert::Infallible>))
    });
    let outbound = sink.with(|out: Outbound| async move {
        Ok::<Message, axum::Error>(match out {
            Outbound::Text(text) => Message::Text(text.into()),
            Outbound::Close { code, reason } => {
                Message::Close(Some(axum::extract::ws::CloseFrame {
                    code,
                    reason: reason.into(),
                }))
            }
            _ => Message::Close(None),
        })
    });
    // A dispatcher of this connection's own, its push methods the
    // opening credential's ([`dispatcher`]).
    let account = chat.account_id().clone();
    let handler = Arc::new(TrustGated {
        inner: DispatcherHandler::new(
            Arc::new(dispatcher(
                &chat,
                &credentials,
                &account,
                revoked.credential,
            )),
            account,
            move || state.as_str().into(),
        ),
    });
    let mut connection = Connection::new(handler);
    // The VTC stream only with the VTC surface on, when the Session names
    // urn:ietf:params:jmap:vtc:websocket: jmap-websocket registers an
    // extension "when the Session advertises the capability that defines
    // the types". Off, VTCStreamEnable is a type nobody registered, a
    // request-level error (decision mimid-1wgh.119).
    if chat.vtc_options().enabled {
        connection =
            connection.with_extension(mimid_agent_jmap::call_signal_stream(Arc::clone(&chat)));
    }
    let close = connection.close_handle();
    // Checked once now, then at every change: a revocation before the
    // upgrade finished is not missed. The Close is the connection's to
    // send, so this branch asks for it and waits for `run` to end.
    let watch_revoked = async {
        let Revoked {
            credential: Some(id),
            mut changes,
        } = revoked
        else {
            return std::future::pending().await;
        };
        while credentials.is_active(id) {
            if changes.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
        tracing::info!(
            name: "agent_session_revoked",
            front_end = "jmap",
            transport = "websocket",
            credential_id = %id,
            "a JMAP WebSocket closed: its credential was revoked"
        );
        close.close(CloseCode::POLICY_VIOLATION, "credential revoked");
        std::future::pending::<()>().await;
    };
    tokio::select! {
        // First, so a frame that arrives after a revocation finds the
        // Close already asked for rather than being answered.
        biased;
        () = watch_revoked => {}
        result = connection.run(Box::pin(inbound), Box::pin(outbound)) => {
            if let Err(error) = result {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "the JMAP WebSocket closed"
                );
            }
        }
    }
}

/// `GET /jmap/eventsource`: EventSource push (RFC 8620 §7.3).
async fn get_eventsource(
    State(endpoint): State<Arc<Endpoint>>,
    login: Option<axum::Extension<Login>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let Some(jmap) = &endpoint.jmap else {
        return jmap_off();
    };
    let chat = Arc::clone(&jmap.chat);
    let Some(params) = Params::parse(&query) else {
        tracing::debug!(?query, "agent eventsource request refused");
        return (
            StatusCode::BAD_REQUEST,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static(PROBLEM_CONTENT_TYPE),
            )],
            r#"{"type":"about:blank","title":"Bad Request","status":400}"#,
        )
            .into_response();
    };
    // Bead mimid-vc8m.10: a place under the user's connection cap, held
    // by the stream's task until the stream ends.
    let Some(place) = admit(&endpoint, Kind::JmapEventSource) else {
        return too_many_connections();
    };
    let (sender, receiver) = mpsc::channel(EVENT_BUFFER);
    let credential = login.map(|axum::Extension(login)| login.id);
    // Listening, and the states read, before the response goes out: the
    // client reads the current states once it has the response, so every
    // change from then on must find the stream subscribed. Left to the
    // stream's task, both waited for its first poll, and a change made
    // before it (a Chat moving between the client's read and that poll)
    // was in the states the task started from and was never reported
    // (bead mimid-awnp). The same holds for a revocation.
    if let Some(opened) = Opened::new(&endpoint, &chat, &params).await {
        tokio::spawn(async move {
            // Bead mimid-vc8m.7.2: the daemon stopping the user ends the
            // stream; the place goes last, after the user's endpoint.
            tokio::select! {
                () = stream(endpoint, chat, params, sender, credential, opened) => {}
                () = place.closed() => tracing::info!(
                    name: "agent_session_user_stopped",
                    front_end = "jmap",
                    transport = "eventsource",
                    "an EventSource stream closed: the operator stopped its user"
                ),
            }
            drop(place);
        });
    }
    Sse::new(ReceiverStream::new(receiver)).into_response()
}

/// A place under the user's connection cap for a stream of `kind`
/// (bead mimid-vc8m.10): the one check, in mimid-agent-store's
/// `connections`, which the IRC front end takes too. `None` once the
/// user has the most open, which it logs.
fn admit(endpoint: &Endpoint, kind: Kind) -> Option<ConnectionGuard> {
    endpoint
        .store
        .connections()
        .admit(kind, endpoint.store.user())
}

/// `429 Too Many Requests` with `Retry-After`, for a stream refused by the
/// user's connection cap: RFC 6585 §4's status for a user who has sent
/// too much, and the one this listener gives for its other per-client
/// limits, with the RFC 9110 §10.2.3 header saying when to try again
/// ([`CONNECTIONS_RETRY_AFTER_SECS`]). An RFC 7807 body, as every other
/// refusal here.
fn too_many_connections() -> Response {
    let mut response = problem_response(StatusCode::TOO_MANY_REQUESTS, TOO_MANY_CONNECTIONS_BODY);
    response.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from(CONNECTIONS_RETRY_AFTER_SECS),
    );
    response
}

/// What an EventSource stream starts from, taken before its response is
/// sent: its subscriptions, and the account's states they are changes
/// from.
struct Opened {
    changes: broadcast::Receiver<()>,
    credentials: watch::Receiver<u64>,
    last: BTreeMap<&'static str, String>,
}

impl Opened {
    /// Subscribes, then reads the states, so no change falls between;
    /// `None`, logged, when the states cannot be read, and the stream
    /// then ends at once.
    async fn new(endpoint: &Endpoint, chat: &AgentChat, params: &Params) -> Option<Self> {
        let changes = endpoint.changes.subscribe();
        // docs/design/frontend-auth.md §3.7: the stream ends once the
        // credential that opened it is revoked.
        let credentials = endpoint.credentials.changes();
        match states(chat, &params.types).await {
            Ok(last) => Some(Self {
                changes,
                credentials,
                last,
            }),
            Err(error) => {
                tracing::error!(
                    name: "agent_eventsource_state_failed",
                    error,
                    "eventsource could not read the account's states"
                );
                None
            }
        }
    }
}

/// The account's state strings for `types`.
async fn states(
    chat: &AgentChat,
    types: &[&'static str],
) -> Result<BTreeMap<&'static str, String>, String> {
    let account = chat.account_id();
    let mut states = BTreeMap::new();
    for name in types {
        let state = match *name {
            Chat::TYPE_NAME => chat.get_state::<Chat>(account, account).await,
            Message::TYPE_NAME => chat.get_state::<Message>(account, account).await,
            ChatContact::TYPE_NAME => chat.get_state::<ChatContact>(account, account).await,
            ReadPosition::TYPE_NAME => chat.get_state::<ReadPosition>(account, account).await,
            _ => continue,
        }
        .map_err(|e| e.to_string())?;
        states.insert(*name, state.as_ref().to_owned());
    }
    Ok(states)
}

/// Sends events about `chat`, as changes from the states in `opened`,
/// until the client goes away, the daemon stops, or, with
/// `closeafter=state`, the first `state` event is sent. No state is sent
/// at connection: the client reads the current states itself.
async fn stream(
    endpoint: Arc<Endpoint>,
    chat: Arc<AgentChat>,
    params: Params,
    sender: mpsc::Sender<Result<Event, Infallible>>,
    credential: Option<CredentialId>,
    opened: Opened,
) {
    let Opened {
        mut changes,
        mut credentials,
        mut last,
    } = opened;
    let mut stop = endpoint.stop.clone();
    let mut ping_due = params
        .ping
        .map(|interval| tokio::time::Instant::now() + interval);
    loop {
        let ping = async {
            match ping_due {
                Some(due) => tokio::time::sleep_until(due).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = sender.closed() => return,
            () = stopped(&mut stop) => return,
            Ok(()) = credentials.changed() => {
                if let Some(id) = credential
                    && !endpoint.credentials.is_active(id)
                {
                    tracing::info!(
                        name: "agent_session_revoked",
                        front_end = "jmap",
                        transport = "eventsource",
                        credential = %id,
                        "an EventSource stream closed: its credential was revoked"
                    );
                    return;
                }
            }
            () = ping => {
                // Only while the agent is free, as IRC's PONG is
                // (decision mimid-1wgh.132): a ping written from this
                // task alone told the client the stream was healthy
                // while a wedged agent was the reason no state event had
                // come. `try_lock`, not `lock`: a ping skipped while the
                // agent is busy is one the client tolerates, and this
                // task stays able to notice a closed stream and a
                // shutdown. An agent that never frees the lock writes no
                // further ping, which is what the client's read timeout
                // is for.
                if endpoint.store.agent().try_lock().is_err() {
                    ping_due = params.ping.map(|interval| tokio::time::Instant::now() + interval);
                    continue;
                }
                let interval = params.ping.map_or(0, |p| p.as_secs());
                let event = Event::default().event("ping").data(json!({"interval": interval}).to_string());
                if sender.send(Ok(event)).await.is_err() {
                    return;
                }
                ping_due = params.ping.map(|interval| tokio::time::Instant::now() + interval);
            }
            received = changes.recv() => {
                if matches!(received, Err(RecvError::Closed)) {
                    return;
                }
                // Coalesce what has already arrived; a lag only means the
                // states must be recomputed, which they are.
                while matches!(changes.try_recv(), Ok(()) | Err(TryRecvError::Lagged(_))) {}
                let now = match states(&chat, &params.types).await {
                    Ok(states) => states,
                    Err(error) => {
                        tracing::error!(
                            name: "agent_eventsource_state_failed",
                            error,
                            "eventsource could not read the account's states"
                        );
                        return;
                    }
                };
                let changed: BTreeMap<&str, &String> = now
                    .iter()
                    .filter(|(name, state)| last.get(*name) != Some(*state))
                    .map(|(name, state)| (*name, state))
                    .collect();
                if changed.is_empty() {
                    continue;
                }
                // RFC 8620 §7.1.
                let data = json!({
                    "@type": "StateChange",
                    "changed": { chat.account_id().as_ref(): changed },
                });
                let event = Event::default().event("state").data(data.to_string());
                if sender.send(Ok(event)).await.is_err() || params.close_after_state {
                    return;
                }
                last = now;
                ping_due = params.ping.map(|interval| tokio::time::Instant::now() + interval);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn the_eventsource_query_follows_rfc_8620_section_7_3() {
        assert_eq!(
            Params::parse(&query(&[
                ("types", "*"),
                ("closeafter", "no"),
                ("ping", "0")
            ])),
            Some(Params {
                types: PUSH_TYPES.to_vec(),
                close_after_state: false,
                ping: None
            })
        );
        assert_eq!(
            Params::parse(&query(&[
                ("types", "Message,Email,Chat"),
                ("closeafter", "state"),
                ("ping", "300")
            ])),
            Some(Params {
                types: vec!["Chat", "Message"],
                close_after_state: true,
                ping: Some(Duration::from_secs(300))
            })
        );
        let clamped = |ping: &str| Params::parse(&query(&[("ping", ping)])).unwrap().ping;
        assert_eq!(clamped("1"), Some(Duration::from_secs(MIN_PING_SECS)));
        assert_eq!(clamped("999999"), Some(Duration::from_secs(MAX_PING_SECS)));
        for bad in [
            query(&[("closeafter", "maybe")]),
            query(&[("ping", "-1")]),
            query(&[("types", "Chat,,Message")]),
        ] {
            assert_eq!(Params::parse(&bad), None, "{bad:?}");
        }
    }

    /// The secret and mechanism of one `Authorization` header, as the
    /// guard reads them.
    fn presented(values: &[&str]) -> Option<(&'static str, Vec<u8>)> {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(header::AUTHORIZATION, value.parse().unwrap());
        }
        credential(&headers).map(|presented| (presented.mechanism(), presented.secret().to_vec()))
    }

    #[test]
    fn bearer_tokens_are_read_from_one_header() {
        let with = |values: &[&str]| presented(values);
        assert_eq!(with(&["Bearer abc"]), Some(("bearer", b"abc".to_vec())));
        assert_eq!(with(&["bearer abc"]), Some(("bearer", b"abc".to_vec())));
        assert_eq!(with(&[]), None);
        assert_eq!(with(&["Bearer "]), None);
        assert_eq!(with(&["Bearerabc"]), None);
        assert_eq!(with(&["Bearer abc", "Bearer abc"]), None);
        // Neither scheme the agent takes.
        assert_eq!(with(&["Digest abc"]), None);
    }

    /// docs/design/frontend-auth.md §4.2: Basic carries a username and the
    /// credential as the password; both are read, the username for the
    /// check to compare with the credential's user
    /// (docs/design/multi-user-agent.md §4).
    #[test]
    fn basic_credentials_take_the_username_and_the_password() {
        use base64::Engine;
        let encode = |text: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(text)
            )
        };
        for (header, username, secret) in [
            (
                encode("alice:alice.kqzv-trwm-hpaf-dnye"),
                "alice",
                "alice.kqzv-trwm-hpaf-dnye",
            ),
            // None, and one that is itself a password someone pasted
            // into the wrong field.
            (
                encode(":alice.kqzv-trwm-hpaf-dnye"),
                "",
                "alice.kqzv-trwm-hpaf-dnye",
            ),
            (
                encode("kqzv-trwm-hpaf-dnye:secret"),
                "kqzv-trwm-hpaf-dnye",
                "secret",
            ),
            // RFC 7617: the password may hold colons.
            (encode("alice:a:b"), "alice", "a:b"),
        ] {
            assert_eq!(
                presented(&[&header]),
                Some(("basic", secret.as_bytes().to_vec())),
                "{header}"
            );
            let mut headers = HeaderMap::new();
            headers.append(header::AUTHORIZATION, header.parse().unwrap());
            assert!(matches!(
                credential(&headers),
                Some(Presented::Basic { username: read, .. }) if read == username.as_bytes()
            ));
        }
        assert_eq!(presented(&[&encode("alice:")]), None, "empty password");
        assert_eq!(presented(&[&encode("no-colon")]), None, "no colon");
        assert_eq!(presented(&["Basic not-base64!"]), None);
        assert_eq!(presented(&["basic "]), None);
        // Too long to be either credential form: refused undecoded.
        let long = format!("Basic {}", "A".repeat(MAX_BASIC_LEN + 1));
        assert_eq!(presented(&[&long]), None);
    }

    /// docs/design/frontend-auth.md §5.3: the HTTPS listener answers to
    /// the names its certificate covers, and the loopback names stay.
    #[test]
    fn configured_names_pass_the_host_check_at_the_tls_port() {
        let names = ["chat.example.org".to_owned(), "192.168.1.2".to_owned()];
        let check = |host: &str, port| {
            let mut headers = HeaderMap::new();
            headers.append(header::HOST, host.parse().unwrap());
            host_allowed(&headers, &"/jmap/api".parse().unwrap(), port, &names)
        };
        for good in [
            "chat.example.org:8448",
            "Chat.Example.ORG:8448",
            "192.168.1.2:8448",
            // The loopback names are still there, so a local client may
            // use the TLS port too.
            "localhost:8448",
            "127.0.0.1:8448",
        ] {
            assert!(check(good, 8448), "{good}");
        }
        for bad in [
            // A name the certificate does not cover, which is what a
            // rebinding page would present.
            "evil.example:8448",
            "chat.example.org.evil.example:8448",
            // The right name at the wrong port.
            "chat.example.org:8449",
            // Bare, which only port 443 allows.
            "chat.example.org",
        ] {
            assert!(!check(bad, 8448), "{bad}");
        }
        // RFC 3986 §3.2.3: on 443 the port is left out, so both forms
        // have to pass.
        assert!(check("chat.example.org", 443));
        assert!(check("chat.example.org:443", 443));
    }

    #[test]
    fn only_loopback_names_for_the_port_pass_the_host_check() {
        let check = |hosts: &[&str], port| {
            let mut headers = HeaderMap::new();
            for host in hosts {
                headers.append(header::HOST, host.parse().unwrap());
            }
            host_allowed(&headers, &"/jmap/api".parse().unwrap(), port, &[])
        };
        for good in [
            "127.0.0.1:8484",
            "[::1]:8484",
            "localhost:8484",
            "LocalHost:8484",
        ] {
            assert!(check(&[good], 8484), "{good}");
        }
        for bad in [
            "127.0.0.1:8485",
            "127.0.0.1",
            "localhost",
            "evil.example:8484",
            "localhost.evil.example:8484",
            // A loopback address, but one the configuration refuses
            // because this check cannot name it (bead mimid-hehk.192).
            "127.0.0.2:8484",
            "[::ffff:127.0.0.1]:8484",
            "0.0.0.0:8484",
        ] {
            assert!(!check(&[bad], 8484), "{bad}");
        }
        assert!(!check(&[], 8484));
        assert!(!check(&["localhost:8484", "localhost:8484"], 8484));
        assert!(check(&["localhost"], 80));
        // HTTP/2: the URI's authority.
        let uri = "http://localhost:8484/jmap/api".parse().unwrap();
        assert!(host_allowed(&HeaderMap::new(), &uri, 8484, &[]));
        let uri = "http://evil.example:8484/jmap/api".parse().unwrap();
        assert!(!host_allowed(&HeaderMap::new(), &uri, 8484, &[]));
    }

    /// Decision mimid-1wgh.195: the ticket is the one `ticket` parameter,
    /// read only on `GET /jmap/ws` and only with no `Authorization`
    /// header, so a header client's request is exactly what it was.
    #[test]
    fn a_ticket_is_read_from_the_websocket_query_only() {
        let read = |method: Method, uri: &str, authorization: Option<&str>| {
            let mut request = Request::builder().method(method).uri(uri);
            if let Some(value) = authorization {
                request = request.header(header::AUTHORIZATION, value);
            }
            ws_ticket(&request.body(Body::empty()).unwrap())
                .map(|presented| (presented.mechanism(), presented.secret().to_vec()))
        };
        assert_eq!(
            read(Method::GET, "/jmap/ws?ticket=abc", None),
            Some(("ticket", b"abc".to_vec()))
        );
        assert_eq!(
            read(Method::GET, "/jmap/ws?x=1&ticket=abc&y=2", None),
            Some(("ticket", b"abc".to_vec()))
        );
        for (method, uri, authorization) in [
            (Method::GET, "/jmap/ws", None),
            (Method::GET, "/jmap/ws?", None),
            (Method::GET, "/jmap/ws?tickets=abc", None),
            (Method::GET, "/jmap/ws?ticket=a&ticket=b", None),
            // Elsewhere a ticket is nothing.
            (Method::GET, "/jmap/eventsource?ticket=abc", None),
            (Method::GET, "/.well-known/jmap?ticket=abc", None),
            (Method::POST, "/jmap/ws?ticket=abc", None),
            // A header client is checked by its header alone.
            (Method::GET, "/jmap/ws?ticket=abc", Some("Bearer x")),
        ] {
            assert_eq!(read(method, uri, authorization), None, "{uri}");
        }
    }

    #[test]
    fn only_a_listed_origin_is_allowed() {
        let allowed = vec!["http://app.example:3000".to_owned()];
        let check = |origins: &[&str]| {
            let mut headers = HeaderMap::new();
            for origin in origins {
                headers.append(header::ORIGIN, origin.parse().unwrap());
            }
            allowed_origin(&headers, &allowed).map(|v| v.to_str().unwrap().to_owned())
        };
        assert_eq!(
            check(&["http://app.example:3000"]).as_deref(),
            Some("http://app.example:3000")
        );
        assert_eq!(check(&["http://app.example:3001"]), None);
        assert_eq!(check(&["https://app.example:3000"]), None);
        assert_eq!(check(&["null"]), None);
        assert_eq!(check(&[]), None);
        assert_eq!(
            check(&["http://app.example:3000", "http://app.example:3000"]),
            None
        );
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, "http://app.example:3000".parse().unwrap());
        assert_eq!(allowed_origin(&headers, &[]), None);
    }

    #[test]
    fn depth_counts_brackets_outside_strings_only() {
        assert!(!nests_deeper_than(b"[[1]]", 2));
        assert!(nests_deeper_than(b"[[[1]]]", 2));
        assert!(!nests_deeper_than(br#"["[[[[{{{{"]"#, 1));
        assert!(!nests_deeper_than(br#"["\"[[[["]"#, 1));
        assert!(nests_deeper_than(br#"["\\",[[1]]]"#, 2));
    }

    #[test]
    fn content_type_must_be_one_application_json() {
        let with = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(header::CONTENT_TYPE, value.parse().unwrap());
            }
            is_json(&headers)
        };
        assert!(with(&["application/json"]));
        assert!(with(&["Application/JSON; charset=utf-8"]));
        assert!(!with(&[]));
        assert!(!with(&["text/plain"]));
        assert!(!with(&["application/json", "application/json"]));
    }

    /// The cap holds for a body in chunks, with no length announced.
    #[tokio::test]
    async fn uploads_are_read_up_to_the_cap() {
        let chunks = |parts: &[&'static [u8]]| {
            let parts: Vec<Result<Bytes, Infallible>> =
                parts.iter().map(|p| Ok(Bytes::from_static(p))).collect();
            Body::from_stream(tokio_stream::iter(parts))
        };
        assert_eq!(
            read_capped(chunks(&[b"ab", b"c"]), 3).await,
            Ok(b"abc".to_vec())
        );
        assert_eq!(read_capped(chunks(&[]), 3).await, Ok(Vec::new()));
        assert_eq!(
            read_capped(chunks(&[b"ab", b"cd"]), 3).await,
            Err(BodyError::TooLarge)
        );
        assert_eq!(
            read_capped(chunks(&[b"abcd"]), 3).await,
            Err(BodyError::TooLarge)
        );
        let failing = Body::from_stream(tokio_stream::iter([
            Ok(Bytes::from_static(b"a")),
            Err(std::io::Error::other("reset")),
        ]));
        assert_eq!(read_capped(failing, 3).await, Err(BodyError::Unreadable));
    }

    /// RFC 6266 §5's last example: `filename*=UTF-8''%e2%82%ac%20rates`
    /// for "€ rates" (hex digits here upper case, which RFC 3986 §2.1
    /// prefers and RFC 8187 accepts).
    #[test]
    fn content_disposition_follows_rfc_6266_and_8187() {
        assert_eq!(
            content_disposition("\u{20ac} rates"),
            "attachment; filename=\"_ rates\"; filename*=UTF-8''%E2%82%AC%20rates"
        );
        assert_eq!(
            content_disposition("a\"b\\c\r\n.txt"),
            "attachment; filename=\"a_b_c__.txt\"; filename*=UTF-8''a%22b%5Cc%0D%0A.txt"
        );
        assert!(HeaderValue::from_str(&content_disposition("x\r\nSet-Cookie: a=b")).is_ok());
    }

    /// Oracle: decision mimid-1wgh.119 and draft-atwood-jmap-vtc-00
    /// §Account-Level Capability Object. The VTC surface is opt-in, and
    /// when off the Session must not name the capability at all —
    /// advertising it as `false` would have a client believe the surface
    /// is there and refusing. When on, the properties are account-level
    /// and say what this agent can actually do: room calls keyed from
    /// the call room's MLS group, and nothing that needs a media plane.
    #[test]
    fn the_vtc_capability_is_absent_until_it_is_switched_on() {
        let account = account_id("mimi://a.example/u/alice");
        let url = "http://127.0.0.1:1";
        let user = "mimi://a.example/u/alice";
        let vtc = mimid_agent_jmap::vtc::CAPABILITY;

        let id = account.to_string();
        let id = id.as_str();

        // Off, and off explicitly: both leave it out entirely.
        for options in [None, Some(mimid_agent_jmap::VtcOptions::default())] {
            let (doc, _) = session(url, user, &account, options.as_ref(), false).unwrap();
            assert!(
                doc["capabilities"].get(vtc).is_none(),
                "{options:?} must not advertise the capability"
            );
            assert!(
                doc["capabilities"]
                    .get(mimid_agent_jmap::vtc::WEBSOCKET_CAPABILITY)
                    .is_none(),
                "{options:?}"
            );
            assert!(
                doc["accounts"][id]["accountCapabilities"]
                    .get(vtc)
                    .is_none(),
                "{options:?}"
            );
        }

        let on = mimid_agent_jmap::VtcOptions::enabled();
        let (doc, state) = session(url, user, &account, Some(&on), false).unwrap();
        // RFC 8620 §2: the server-level entry is the empty object when
        // every setting is per account.
        assert_eq!(doc["capabilities"][vtc], json!({}));
        // draft-atwood-jmap-vtc-wss-00 §Capability: the socket takes
        // VTCStreamEnable, so the Session names this, as `{}`.
        assert_eq!(
            doc["capabilities"][mimid_agent_jmap::vtc::WEBSOCKET_CAPABILITY],
            json!({})
        );
        let account_level = &doc["accounts"][id]["accountCapabilities"][vtc];
        assert_eq!(account_level["mayCreateCall"], json!(true));
        assert_eq!(account_level["supportsRoomCalls"], json!(true));
        // The one that says mimid hosts and keys the call's own MIMI
        // room; jmap-vtc-00 defines no supportsMimiKeyedCalls.
        assert_eq!(account_level["supportsMimiCalls"], json!(true));
        assert!(account_level.get("supportsMimiKeyedCalls").is_none());
        // Everything needing a media plane of the server's own is off,
        // because mimid has none (decision mimid-1wgh.38).
        for absent in [
            "supportsRingCalls",
            "supportsScheduledCalls",
            "supportsRecording",
            "supportsLivestream",
            "supportsLobby",
            "supportsBreakoutRooms",
        ] {
            assert_eq!(account_level[absent], json!(false), "{absent}");
        }
        assert!(
            !account_level["iceServers"].as_array().unwrap().is_empty(),
            "the relays a client needs to gather candidates"
        );
        // The capability is inside the digest, so turning it on moves
        // the Session state and a client refetches.
        assert_eq!(doc["state"], json!(state));
        let (_, off_state) = session(url, user, &account, None, false).unwrap();
        assert_ne!(state, off_state, "the state must move when it is on");
    }

    /// draft-atwood-jmap-chat-push-00 §Capability: with a subscription
    /// store the Session names the capability, `{}` at the session level
    /// and the limits per account, and a request may name it in `using`;
    /// without one it is absent from both.
    #[test]
    fn the_push_capability_follows_the_subscription_store() {
        let account = account_id("mimi://a.example/u/alice");
        let user = "mimi://a.example/u/alice";
        let push = mimid_agent_jmap::push::CHAT_PUSH_CAPABILITY;
        let id = account.to_string();
        let (on, _) = session("http://127.0.0.1:1", user, &account, None, true).unwrap();
        assert_eq!(on["capabilities"][push], json!({}));
        let limits = &on["accounts"][id.as_str()]["accountCapabilities"][push];
        assert!(limits["maxSnippetBytes"].as_u64().is_some(), "{limits}");
        assert!(allowed_capabilities(false, true).contains(&push));

        let (off, _) = session("http://127.0.0.1:1", user, &account, None, false).unwrap();
        assert!(off["capabilities"].get(push).is_none());
        assert!(!allowed_capabilities(false, false).contains(&push));
    }

    #[test]
    fn the_session_names_one_chat_account() {
        let account = account_id("mimi://a.example/u/alice");
        assert_eq!(account, account_id("mimi://a.example/u/alice"));
        assert_ne!(account, account_id("mimi://a.example/u/bob"));
        let (session, state) = session(
            "http://127.0.0.1:1",
            "mimi://a.example/u/alice",
            &account,
            None,
            false,
        )
        .unwrap();
        assert_eq!(session["state"], json!(state));
        assert_eq!(
            session["primaryAccounts"][CHAT_CAPABILITY],
            json!(account.as_ref())
        );
        assert_eq!(session["apiUrl"], json!("http://127.0.0.1:1/jmap/api"));
        let mut keys: Vec<&str> = session["capabilities"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut expected = CAPABILITIES.to_vec();
        expected.sort_unstable();
        assert_eq!(keys, expected);
        let chat = &session["accounts"][account.as_ref()]["accountCapabilities"][CHAT_CAPABILITY];
        assert_eq!(chat["supportedBodyTypes"], json!(["text/plain"]));
        assert_eq!(chat["maxBodyBytes"], json!(MAX_TEXT_LEN));
        assert_eq!(chat["maxAttachmentBytes"], json!(MAX_ATTACHMENT_LEN));
        let core = &session["capabilities"][CORE_CAPABILITY];
        assert_eq!(core["maxSizeUpload"], json!(MAX_SIZE_UPLOAD));
        assert_eq!(core["maxConcurrentUpload"], json!(MAX_CONCURRENT_UPLOAD));
    }

    /// A provider for `user` on a.example, as mimid-server's `main.rs`
    /// wires one with no peers: its base URL and `user`'s token.
    async fn provider(dir: &std::path::Path, user: &str) -> (String, String) {
        use mimid_server::config::{BaseUrl, Domain};
        use mimid_server::follower::Follower;
        use mimid_server::follower::key_packages::KeyPackages;
        use mimid_server::follower::relay::Relay;
        use mimid_server::hub::fanout::Fanout;
        use mimid_server::hub::{Clock, Hub, SystemClock};
        use mimid_server::peer::PeerClient;
        use mimid_server::store::Store;
        use mimid_server::stream::StreamOptions;

        let domain = Domain::try_from("a.example".to_owned()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_text = format!("http://{}", listener.local_addr().unwrap());
        let base = BaseUrl::try_from(base_text.clone()).unwrap();
        let store = Store::open_without_fsync(&dir.join("a.example.sqlite"), &domain)
            .await
            .unwrap();
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let peers = || PeerClient::new(&domain, BTreeMap::new()).unwrap();
        let key_packages = Arc::new(KeyPackages::new(
            store.clone(),
            domain.clone(),
            Arc::clone(&clock),
        ));
        let follower = Arc::new(
            Follower::new(domain.clone(), store.clone(), Arc::clone(&clock))
                .with_peers(peers())
                .with_key_packages(Arc::clone(&key_packages)),
        );
        let fanout = Fanout::new(
            store.clone(),
            domain.clone(),
            peers(),
            Arc::clone(&follower),
            Arc::clone(&clock),
        )
        .spawn();
        let hub = Arc::new(
            Hub::open(store.clone(), domain.clone(), Arc::clone(&clock))
                .await
                .unwrap()
                .with_fanout(fanout)
                .with_peers(peers())
                .with_base_url(base.clone())
                .with_local_key_material(Arc::clone(&key_packages) as _),
        );
        follower
            .set_relay(Relay::new(Arc::clone(&hub), peers()))
            .unwrap();
        let account = store.create_account(&domain, user, 1).await.unwrap();
        let token = store.issue_token(&account, 2).await.unwrap();
        let live = mimid_server::stream::router(
            &base,
            store,
            Arc::clone(&hub),
            Arc::clone(&follower),
            StreamOptions::default(),
        )
        .unwrap();
        let app =
            mimid_server::http::router(mimid_server::directory::directory(&base), hub, follower)
                .merge(live);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base_text, token.expose_secret())
    }

    /// Bead mimid-awnp: an EventSource stream listens from before its
    /// response is sent. The client reads the current states once it has
    /// the response (RFC 8620 §7.3), so a change after that must be
    /// reported. When the stream subscribed in a task of its own, a
    /// change between the response and that task's first poll was in the
    /// states it started from and was never reported, and a test waiting
    /// for it hung.
    ///
    /// The runtime has one thread and the handler is called directly
    /// with nothing serving, so no task the handler spawned runs until
    /// this one waits: the change below falls in that window every time.
    #[tokio::test]
    async fn an_eventsource_stream_listens_before_its_response() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let user = "mimi://a.example/u/alice";
        let (base, token) = provider(dir, user).await;
        let token_file = dir.join("server-token");
        std::fs::write(&token_file, format!("{token}\n")).unwrap();
        let config = crate::Config::parse(&format!(
            r#"
            server_url = "{base}"
            user_uri = "{user}"
            token_file = "{}"
            state_dir = "{}"
            listen = "127.0.0.1:0"
            "#,
            token_file.display(),
            dir.join("state").display(),
        ))
        .unwrap();
        let daemon = crate::Daemon::start(&config).await.unwrap();
        let endpoint = daemon.endpoint().unwrap();
        let response = get_eventsource(
            State(Arc::clone(&endpoint)),
            None,
            Query(query(&[
                ("types", "*"),
                ("closeafter", "no"),
                ("ping", "0"),
            ])),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        // A tick sent from here on has a stream to hear it.
        assert_eq!(endpoint.changes.receiver_count(), 1);

        // A Chat made and saved now, told as the daemon's feed forwarder
        // tells each save.
        let store = &endpoint.store;
        store
            .create_room(store.new_key(), "talk", &[])
            .await
            .unwrap();
        store.save().await.unwrap();
        endpoint.changes.send(()).unwrap();
        let mut body = response.into_body().into_data_stream();
        let mut text = String::new();
        let event = loop {
            if let Some(end) = text.find("\n\n") {
                break text[..end].to_owned();
            }
            let chunk = futures::StreamExt::next(&mut body).await.unwrap().unwrap();
            text.push_str(std::str::from_utf8(&chunk).unwrap());
        };
        let (_, data) = event.split_once("data: ").expect("one data line");
        assert!(event.starts_with("event: state\n"), "{event}");
        let data: Value = serde_json::from_str(data).unwrap();
        let account = endpoint.jmap.as_ref().unwrap().chat.account_id().clone();
        assert!(
            data["changed"][account.as_ref()].get("Chat").is_some(),
            "{data}"
        );
    }
}
