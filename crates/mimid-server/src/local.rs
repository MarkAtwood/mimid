//! Local control routes: a loopback-only listener for operator and test
//! actions that have no client protocol path yet (bead mimid-1wgh.47, the
//! sideband control path). The first route is a narrow room creation
//! (bead mimid-1wgh.12.4, the interim before `Room/create`), so a
//! room hosted here can be tested against another provider.
//!
//! The listener is off unless the configuration names `local_listen`, and
//! the server refuses to start if that address is not a loopback address.
//! The binary wraps the routes in [`loopback_host_only`]: a request whose
//! `Host` is not a loopback name for the listener's port is `421`, so a web
//! page that rebinds its own name to 127.0.0.1 cannot reach them (bead
//! mimid-hehk.55), and one that carries an `Origin` header is `403`, so
//! a page that sends a blind cross-site `POST` to loopback cannot run one
//! either (bead mimid-hehk.343): a browser always sends `Origin` on such a
//! request, and `mimid admin` and `curl` never do. Without `local_token`,
//! nothing authenticates the caller: any process on the host can use it,
//! and the binary warns at startup. With it, every call
//! must carry `Authorization: Bearer <local_token>`, and any other is a
//! `401` (decision 2 of bead mimid-1wgh.47, for hosts where others have
//! shells).
//!
//! The listener is served by [`crate::net::serve_local`], which gives
//! every connection the protocol listener's deadlines (bead
//! mimid-hehk.31): a request head, a request body and an idle
//! connection each get [`crate::net::REQUEST_DEADLINE`], and a graceful
//! close is bounded by the same. It has no per-source admission: any
//! process on the host can open connections, and only those deadlines
//! bound them (bead mimid-hehk.344).
//!
//! Routes:
//!
//! - `GET /local/v1/hub-sender`: the hub's external-sender identity, as
//!   `{"signatureKey": <base64url>, "identity": "mimi://<domain>"}`. A
//!   client needs it to build a group this hub will host: the group's
//!   `external_senders` and `franking_agent` name the hub (see
//!   [`Hub::create_room`]).
//! - `POST /local/v1/rooms`: `{"roomId", "creator", "groupInfo",
//!   "ratchetTree"}`, the last two base64url without padding. Calls
//!   [`Hub::create_room`] and answers `201` with `{"roomId"}`. A room ID
//!   that is malformed or under another domain is `400`; a room or group
//!   that already exists is `409`; a group that breaks a hub rule is `422`;
//!   any other failure is `500`. Errors are RFC 9457 problem bodies with
//!   only `type` and `status`, as everywhere else in mimid; the reason is
//!   logged.
//! - `GET /local/v1/rooms`: every hosted room and every room an
//!   operator closed, as `{"rooms": [summary, ...]}` ordered by room ID
//!   (bead mimid-1wgh.47.2). A room the idle sweep closed is not listed:
//!   only its tombstone remains (bead mimid-hehk.335).
//! - `GET /local/v1/rooms/{roomId}`: one room's summary, the room ID
//!   percent-encoded as one path segment; `404` if it is neither hosted
//!   nor closed with its rows kept here.
//!
//! - `POST /local/v1/rooms/{roomId}/remove`: `{"user", "ban"}` (`ban`
//!   optional, default false). The hub proposes the user's removal, or
//!   with `ban` their change to role 1, as the room's external sender
//!   (bead mimid-1wgh.47.5; see [`Hub::remove_user`]). `200` with
//!   `{"result": "proposed"}` once the hub has accepted, stored and fanned
//!   out its own proposals; the removal takes effect when a member next
//!   commits. `404` if the room is not hosted here (`no-such-room`) or the
//!   user is not a participant (`not-a-participant`); `409` if the hub
//!   cannot propose in the room or refuses the proposals
//!   (`proposal-refused`).
//! - `POST /local/v1/rooms/{roomId}/close`: closes an abandoned room, one
//!   whose pending proposals remove every member ([`Hub::close_room`];
//!   INVENTED, NOT FROM SPEC; decision mimid-1wgh.374). Its rows are
//!   kept and every later protocol request for it is answered as for a
//!   room not hosted here. `200` with `{"roomId", "closedAt"}`; `404`
//!   (`no-such-room`) if the room is not stored here; `409`
//!   (`room-not-abandoned`) if a member is left who could commit, and
//!   nothing changes; `409` (`room-closed`) if it is closed already.
//! - `POST /local/v1/rooms/{roomId}/drop-proposals`: drops every pending
//!   proposal of the room's current epoch ([`Hub::drop_pending_proposals`];
//!   INVENTED, NOT FROM SPEC; decision mimid-1wgh.378). `200` with
//!   `{"roomId", "epoch", "dropped"}`, `dropped` 0 if none was pending;
//!   `404` (`no-such-room`) if the room is not hosted here, a closed one
//!   included.
//! - `GET /local/v1/users`: every account, as `{"users": [{"user",
//!   "accountId", "createdAt", "consentMode"}, ...]}` ordered by user
//!   URI, `createdAt` in milliseconds (bead mimid-1wgh.47.3). The
//!   consent policy is `"explicit"` or `"implicit"` (decision
//!   mimid-1wgh.369).
//! - `POST /local/v1/users`: `{"user": "mimi://<domain>/u/<id>"}` creates
//!   that local user's account; `201` with `{"user", "accountId"}`,
//!   `400` for a URI that is not a user of this provider, `409` if the user
//!   has an account. A new account's consent mode is `explicit`.
//! - `GET /local/v1/users/{user}/consent-policy`: the user's consent
//!   policy, as `{"user", "consentMode"}`; `404` (`no-such-user`) if the
//!   user has no account (decision mimid-1wgh.369).
//! - `POST /local/v1/users/{user}/consent-policy`: `{"consentMode":
//!   "explicit"|"implicit"}` changes it and answers the same shape;
//!   `400` (`invalid-consent-mode`) for any other mode, `404` if the
//!   user has no account. A successful change is logged as
//!   `local_consent_policy_changed` with user and mode; there is no
//!   audit table (bead mimid-ln78.1).
//! - `POST /local/v1/users/{user}/tokens`: issues a new bearer token
//!   for the user (URI percent-encoded as one path segment), with an
//!   optional body `{"name"}` (or `null`) naming it (1 to
//!   [`MAX_TOKEN_NAME_CHARS`](crate::store::MAX_TOKEN_NAME_CHARS)
//!   characters, no control characters); `201` with `{"token", "id",
//!   "name"}`, `400` for a bad name or body, `404` if the user has no
//!   account. The token is shown once, never stored in clear and never
//!   logged; its `id` is what lists and revokes it.
//! - `GET /local/v1/users/{user}/tokens`: the user's tokens, valid and
//!   revoked, oldest first, as `{"tokens": [{"id", "name", "createdAt",
//!   "lastUsedAt", "revokedAt"}, ...]}`, times in milliseconds,
//!   `lastUsedAt` to the minute and `null` if never used, `revokedAt`
//!   `null` while valid; `404` if the user has no account (bead
//!   mimid-v9co).
//! - `POST /local/v1/tokens/{id}/revoke`: revokes the token at once:
//!   the next request with it is refused, and its open live-stream
//!   connections close. `200` with `{"id", "result"}`,
//!   `result` `"revoked"`, or `"already-revoked"` for a token revoked
//!   before; `404` (`no-such-token`) for an unknown id (bead mimid-v9co).
//!
//! - `GET /local/v1/users/{user}`, `POST /local/v1/users/{user}/profile`
//!   and `DELETE /local/v1/users/{user}`: a local user's display name and
//!   attributes, and deleting the account with its tokens, clients,
//!   KeyPackages and uploaded blobs (INVENTED, NOT FROM SPEC; bead mimid-1wgh.172.5). The
//!   name and the attributes are the first thing in mimid that says what
//!   a user calls themselves; `0025_account_profile.sql` says why a
//!   provider has them and what they are not;
//! - `GET /local/v1/views/rooms/{room_id}`, `GET /local/v1/views/retention`
//!   and `GET /local/v1/views/followers`: the views whose answer is in
//!   the join rather than in one table -- what each destination can
//!   still fetch of a room and where its runs break, how far back each
//!   log reaches, and what this server holds as a follower (INVENTED,
//!   NOT FROM SPEC; bead mimid-1wgh.172.3.2);
//! - `GET /local/v1/views/outbox`: the fanout outbox per destination, as
//!   `{"now", "limits": {"maxRows", "maxBytes", "warnPercent"},
//!   "destinations": [{"domain", "own", "queuedRows", "queuedBytes",
//!   "oldestEnqueuedAt", "oldestAgeMs", "nearFull", "atCap", "shedRows",
//!   "lastShedAt"}, ...]}`, times in milliseconds by the hub's clock,
//!   `null` where there is none; `nearFull` when either count has
//!   reached `warnPercent` of its cap, `atCap` included; a destination
//!   is listed while it has rows queued or has ever been shed for
//!   (INVENTED, NOT FROM SPEC; beads mimid-1wgh.6.89, mimid-1wgh.6.93,
//!   decision mimid-1wgh.360);
//! - `GET /local/v1/views/peers` ([`peers_router`]): the protocol
//!   listener's admission, as `{"now", "windowS", "limits":
//!   {"sourceConnections", "sourceHandshakes", "handshakeWindowMs",
//!   "sourceBodies", "boxedPeerConnections"}, "blocked", "peers":
//!   [{"domain", "blocked", "violations", "inPenalty", "penaltyEndsAt",
//!   "penaltyRemainingMs", "connectionCap", "refusals", "connections"},
//!   ...], "sources": [{"source", "connections", "bodies", "refusals"},
//!   ...]}`, refusals counted over the last `windowS` seconds; a peer is
//!   listed by its authenticated domain, never a claimed one (INVENTED,
//!   NOT FROM SPEC; bead mimid-1wgh.6.92, decision mimid-1wgh.365);
//! - `POST /local/v1/danger/sql`: a statement run against this
//!   provider's database, after which the hub's rooms are rebuilt from
//!   what it now says, so a running server cannot be left disagreeing
//!   with its own database (INVENTED, NOT FROM SPEC; bead
//!   mimid-1wgh.172.4);
//! - `GET /local/v1/dump/tables` and
//!   `GET /local/v1/dump/tables/{table}`: every table of this
//!   provider's database and the rows of one, for an operator looking at
//!   their own provider (INVENTED, NOT FROM SPEC; bead
//!   mimid-1wgh.172.3). A table holding key material is served only with
//!   `?file=true`, and that it was served is logged;
//! - `GET /local/v1/consent`: the consent entries other providers sent
//!   (protocol-07 §5.7), as `{"consent": [{"requester", "target", "room",
//!   "decision", "from", "receivedAt"}, ...]}`: held requests first
//!   (`decision` null), then updates (`"grant"` or `"revoke"`); `room` is
//!   null for any room (bead mimid-1wgh.47.4). Read-only: consent is
//!   written by the protocol endpoints.
//!
//! Account creation, token issuance and revocation, and consent policy
//! changes log at INFO with the user or account and the token's id or
//! mode. The caller is not identified beyond reaching the loopback
//! listener (and, if set, holding `local_token`), so no peer address is
//! logged: it would always be a loopback address.
//!
//! A room summary is `{"roomId", "groupId", "epoch", "members",
//! "participants", "roles"}`: `groupId` base64url without padding;
//! `members` a list of `{"leaf", "identity"}`; `participants` a list of
//! `{"user", "role"}` from `participant_list`, and `roles` a list of
//! `{"index", "name"}` from `roles_list`, each `null` when the room has no
//! such component or it does not decode. `closedAt` is when an operator
//! closed the room, in milliseconds, and `null` while it is hosted; a
//! closed room's summary is of its stored state. A room the idle sweep
//! closed has no summary: only its tombstone remains (bead
//! mimid-hehk.335). Identities, users and role names are JSON strings
//! when they are UTF-8, else `{"base64url": ...}`; they
//! are opaque in the drafts.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{FromRef, Path, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mimi_protocol::tls_codec::Deserialize as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::http::{problem, problem_with};
use crate::hub::{Hub, HubError, RoomSummary};
use crate::store::{AccountStoreError, ConsentDecision, ConsentMode, Store, TokenRevocation};

/// The fewest characters a `local_token` may have. INVENTED, NOT FROM
/// SPEC: 32 characters of a random token are enough that guessing is not a
/// concern.
pub const MIN_LOCAL_TOKEN_LEN: usize = 32;

/// The bearer token the local control listener requires, from the
/// configuration's `local_token`. `Debug` does not print it.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct LocalToken(String);

impl std::fmt::Debug for LocalToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalToken(..)")
    }
}

/// Why a `local_token` was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("local_token must be at least {MIN_LOCAL_TOKEN_LEN} visible ASCII characters")]
pub struct InvalidLocalToken;

impl TryFrom<String> for LocalToken {
    type Error = InvalidLocalToken;

    fn try_from(token: String) -> Result<Self, Self::Error> {
        if token.len() >= MIN_LOCAL_TOKEN_LEN && token.bytes().all(|b| b.is_ascii_graphic()) {
            Ok(Self(token))
        } else {
            Err(InvalidLocalToken)
        }
    }
}

impl LocalToken {
    /// The token itself, for a client to present ([`crate::admin`]).
    pub(crate) fn secret(&self) -> &str {
        &self.0
    }

    /// Whether `presented` is this token. The digests are compared, so the
    /// comparison's time says nothing about the token.
    fn matches(&self, presented: &str) -> bool {
        Sha256::digest(presented.as_bytes()) == Sha256::digest(self.0.as_bytes())
    }
}

/// What the local routes share.
#[derive(Clone)]
struct LocalState {
    hub: Arc<Hub>,
    store: Store,
    /// This server's request signer, for `provider-key` (bead
    /// mimid-75nk.1).
    signer: Option<Arc<crate::provider_auth::RequestSigner>>,
}

impl FromRef<LocalState> for Arc<Hub> {
    fn from_ref(state: &LocalState) -> Self {
        Arc::clone(&state.hub)
    }
}

impl FromRef<LocalState> for Store {
    fn from_ref(state: &LocalState) -> Self {
        state.store.clone()
    }
}

/// The local control router over `hub` and `store`. With `token`, every
/// route requires it.
pub fn router(hub: Arc<Hub>, store: Store, token: Option<LocalToken>) -> Router {
    router_with_signer(hub, store, token, None)
}

/// [`router`], with this server's request signer for
/// `/local/v1/provider-key` (bead mimid-75nk.1).
pub fn router_with_signer(
    hub: Arc<Hub>,
    store: Store,
    token: Option<LocalToken>,
    signer: Option<Arc<crate::provider_auth::RequestSigner>>,
) -> Router {
    let routes = Router::new()
        .route("/local/v1/provider-key", get(provider_key))
        .route("/local/v1/provider-key/private", get(provider_key_private))
        .route("/local/v1/hub-sender", get(hub_sender))
        .route("/local/v1/rooms", post(create_room).get(list_rooms))
        .route("/local/v1/rooms/{room_id}", get(get_room))
        .route("/local/v1/rooms/{room_id}/remove", post(remove_user))
        .route("/local/v1/rooms/{room_id}/close", post(close_room))
        .route(
            "/local/v1/rooms/{room_id}/drop-proposals",
            post(drop_proposals),
        )
        .route("/local/v1/users", post(create_user).get(list_users))
        .route(
            "/local/v1/users/{user}/tokens",
            post(issue_token).get(list_tokens),
        )
        .route(
            "/local/v1/users/{user}/consent-policy",
            get(consent_policy).post(set_consent_policy),
        )
        .route("/local/v1/tokens/{id}/revoke", post(revoke_token))
        .route("/local/v1/consent", get(list_consent))
        // Every table of this provider's database (bead
        // mimid-1wgh.172.3). INVENTED, NOT FROM SPEC.
        .route("/local/v1/dump/tables", get(dump_tables))
        .route("/local/v1/dump/tables/{table}", get(dump_table))
        // Writing anything, through the hub so its rooms do not go stale
        // behind it (bead mimid-1wgh.172.4). INVENTED, NOT FROM SPEC.
        .route("/local/v1/danger/sql", post(danger_sql))
        // The views whose answer is in the join (bead
        // mimid-1wgh.172.3.2). INVENTED, NOT FROM SPEC.
        .route("/local/v1/views/rooms/{room_id}", get(room_view))
        .route("/local/v1/views/retention", get(retention_view))
        .route("/local/v1/views/followers", get(followers_view))
        // Each destination's share of the fanout outbox (bead
        // mimid-1wgh.6.89). INVENTED, NOT FROM SPEC.
        .route("/local/v1/views/outbox", get(outbox_view))
        // A local user's lifecycle beyond create (bead
        // mimid-1wgh.172.5). INVENTED, NOT FROM SPEC.
        .route("/local/v1/users/{user}", get(get_user).delete(delete_user))
        .route("/local/v1/users/{user}/profile", post(set_profile))
        // What each peer was seen doing, and its franking pin (decision
        // mimid-1wgh.371). INVENTED, NOT FROM SPEC.
        .route("/local/v1/peers", get(peers_posture))
        .route("/local/v1/peers/forget", post(forget_peer))
        .with_state(LocalState { hub, store, signer });
    match token {
        Some(token) => routes.layer(middleware::from_fn_with_state(
            Arc::new(token),
            require_token,
        )),
        None => routes,
    }
}

/// The route of the peers view, `GET /local/v1/views/peers`, over the
/// protocol listener's admission `peers` (bead mimid-1wgh.6.92; decision
/// mimid-1wgh.365), behind `token` as [`router`]'s routes are; for
/// merging into [`router`]'s.
pub fn peers_router(peers: Arc<crate::admission::Peers>, token: Option<LocalToken>) -> Router {
    let routes = Router::new()
        .route("/local/v1/views/peers", get(peers_view))
        .with_state(peers);
    match token {
        Some(token) => routes.layer(middleware::from_fn_with_state(
            Arc::new(token),
            require_token,
        )),
        None => routes,
    }
}

/// `GET /local/v1/views/peers`: each authenticated peer the penalty box
/// knows, holds a connection or is blocked, and each source address with
/// a connection, a body being read or a refusal in the window. INVENTED,
/// NOT FROM SPEC (decision mimid-1wgh.365).
async fn peers_view(State(peers): State<Arc<crate::admission::Peers>>) -> Response {
    use std::collections::BTreeMap;

    let now = now_ms();
    let connections = peers.connections();
    let mut open = connections.peer_connections();
    let mut rows: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let row = |domain: &str, violations: u32, remaining_ms: u64, refusals: u32, open: usize| {
        serde_json::json!({
            "domain": domain,
            "blocked": peers.is_blocked(domain),
            "violations": violations,
            "inPenalty": remaining_ms > 0,
            "penaltyEndsAt": (remaining_ms > 0).then(|| now.saturating_add(remaining_ms)),
            "penaltyRemainingMs": remaining_ms,
            "connectionCap": peers.connection_cap(domain),
            "refusals": refusals,
            "connections": open,
        })
    };
    for penalty in peers.penalties() {
        let held = open.remove(&penalty.domain).unwrap_or(0);
        rows.insert(
            penalty.domain.clone(),
            row(
                &penalty.domain,
                penalty.violations,
                penalty.remaining_ms,
                penalty.refusals,
                held,
            ),
        );
    }
    for (domain, held) in open {
        rows.insert(domain.clone(), row(&domain, 0, 0, 0, held));
    }
    for domain in peers.blocked() {
        if !rows.contains_key(domain) {
            rows.insert(domain.clone(), row(domain, 0, 0, 0, 0));
        }
    }
    let limits = connections.limits();
    Json(serde_json::json!({
        "now": now,
        "windowS": crate::connections::REFUSAL_WINDOW_S,
        "limits": {
            "sourceConnections": limits.source_connections,
            "sourceHandshakes": limits.source_handshakes,
            "handshakeWindowMs": u64::try_from(limits.handshake_window.as_millis()).unwrap_or(u64::MAX),
            "sourceBodies": limits.source_bodies,
            "boxedPeerConnections": limits.boxed_peer_connections,
        },
        "blocked": peers.blocked(),
        "peers": rows.into_values().collect::<Vec<_>>(),
        "sources": connections
            .sources()
            .into_iter()
            .map(|source| serde_json::json!({
                "source": source.source,
                "connections": source.connections,
                "bodies": source.bodies,
                "refusals": source.refusals,
            }))
            .collect::<Vec<_>>(),
    }))
    .into_response()
}

/// `routes`, refusing with `421 Misdirected Request` a request whose
/// authority (its one `Host` header, else the URI's, as in HTTP/2) is not
/// `127.0.0.1:<port>`, `[::1]:<port>` or `localhost:<port>` (`localhost`
/// in any case; the bare names too when `port` is 80). This is the
/// DNS-rebinding check (bead mimid-hehk.55): a page whose name an attacker
/// points at 127.0.0.1 sends that name as `Host`. It is the rule of
/// mimid-agent's `http::host_allowed` without its TLS names, restated here
/// because the server may not depend on the agent.
///
/// A request with the right `Host` that carries an `Origin` header, of any
/// value, is then `403` with problem type `cross-origin` (bead
/// mimid-hehk.343). A browser sends `Origin` on every cross-site `POST`,
/// and a page may send one to loopback as a simple request, with no
/// preflight, without reading the answer; without `local_token` that blind
/// call would otherwise run. `mimid admin`, `curl` and the agent's
/// `users` commands send no `Origin`. Both checks run before the token is
/// looked at, so a page learns nothing from a `401`.
pub fn loopback_host_only(routes: Router, port: u16) -> Router {
    routes.layer(middleware::from_fn_with_state(port, require_loopback_host))
}

async fn require_loopback_host(State(port): State<u16>, request: Request, next: Next) -> Response {
    let mut values = request.headers().get_all(header::HOST).iter();
    let host = match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok().map(str::to_ascii_lowercase),
        (None, _) => request
            .uri()
            .authority()
            .map(|authority| authority.as_str().to_ascii_lowercase()),
        (Some(_), Some(_)) => None,
    };
    let allowed = host.is_some_and(|host| {
        ["127.0.0.1", "[::1]", "localhost"]
            .iter()
            .any(|name| host == format!("{name}:{port}") || (port == 80 && host == *name))
    });
    if !allowed {
        // A correct refusal: DEBUG only (the server works as designed).
        tracing::debug!(
            path = request.uri().path(),
            "local control call refused: Host is not a loopback name for the port"
        );
        return problem(StatusCode::MISDIRECTED_REQUEST, "misdirected");
    }
    if request.headers().contains_key(header::ORIGIN) {
        // A correct refusal: DEBUG only (the server works as designed).
        tracing::debug!(
            path = request.uri().path(),
            "local control call refused: it carries Origin, so a browser sent it"
        );
        return problem(StatusCode::FORBIDDEN, "cross-origin");
    }
    next.run(request).await
}

/// Refuses a call without `Authorization: Bearer <token>`.
async fn require_token(
    State(token): State<Arc<LocalToken>>,
    request: Request,
    next: Next,
) -> Response {
    let presented = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if presented.is_some_and(|presented| token.matches(presented)) {
        next.run(request).await
    } else {
        // A correct refusal: DEBUG only (the server works as designed).
        tracing::debug!(
            path = request.uri().path(),
            presented = presented.is_some(),
            "local control call refused: no valid local_token"
        );
        problem(StatusCode::UNAUTHORIZED, "unauthorized")
    }
}

async fn hub_sender(State(hub): State<Arc<Hub>>) -> Response {
    Json(serde_json::json!({
        "signatureKey": URL_SAFE_NO_PAD.encode(hub.signature_public_key()),
        "identity": format!("mimi://{}", hub.domain()),
    }))
    .into_response()
}

/// This server's request-signing key: the selector (`keyid`), the public
/// key in standard base64, and the provisional DNS record of mimid-75nk.3.
/// `404` when the server signs nothing.
async fn provider_key(State(state): State<LocalState>) -> Response {
    let Some(signer) = state.signer else {
        return StatusCode::NOT_FOUND.into_response();
    };
    Json(serde_json::json!({
        "selector": signer.selector(),
        "publicKey": base64::engine::general_purpose::STANDARD.encode(signer.public_key().to_bytes()),
        "dnsName": format!("{}._mimi.{}", signer.selector(), state.hub.domain()),
        "dnsTxt": signer.dns_record(),
    }))
    .into_response()
}

/// This server's request-signing **private** key, as the 32-byte RFC 8032
/// seed in lower-case hex, so an operator can back this provider's
/// identity up, move it to another host, or sign with it outside mimid
/// (bead mimid-75nk.13; Mark 2026-11-22). `404` when the server signs
/// nothing.
///
/// mimid is a reference and prototype implementation, and Agora is being
/// built on it: the operator who runs a provider can take its identity
/// out again. The listener this is served on is loopback and takes the
/// local token, which is the same authorization as creating users or
/// minting their tokens.
///
/// The answer is deliberately not logged, and the key is the provider's
/// request-signing key: it authenticates provider-to-provider requests
/// and decrypts no message.
async fn provider_key_private(State(state): State<LocalState>) -> Response {
    let Some(signer) = state.signer else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let seed = signer.seed();
    let hex: String = seed.iter().map(|byte| format!("{byte:02x}")).collect();
    tracing::info!(
        name: "provider_key_exported",
        selector = signer.selector(),
        "the provider's private signing key was read through the local listener"
    );
    Json(serde_json::json!({
        "selector": signer.selector(),
        "privateKeyHex": hex,
        "publicKey": base64::engine::general_purpose::STANDARD.encode(signer.public_key().to_bytes()),
    }))
    .into_response()
}

/// Opaque bytes as JSON: a string when UTF-8, else base64url.
fn opaque(bytes: &[u8]) -> serde_json::Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.into(),
        Err(_) => serde_json::json!({ "base64url": URL_SAFE_NO_PAD.encode(bytes) }),
    }
}

fn summary_json(room: &RoomSummary) -> serde_json::Value {
    serde_json::json!({
        "roomId": room.room_id,
        "groupId": URL_SAFE_NO_PAD.encode(&room.group_id),
        "epoch": room.epoch,
        "members": room
            .members
            .iter()
            .map(|(leaf, identity)| serde_json::json!({ "leaf": leaf, "identity": opaque(identity) }))
            .collect::<Vec<_>>(),
        "participants": room.participants.as_ref().map(|list| {
            list.iter()
                .map(|(user, role)| serde_json::json!({ "user": opaque(user), "role": role }))
                .collect::<Vec<_>>()
        }),
        "roles": room.roles.as_ref().map(|roles| {
            roles
                .iter()
                .map(|(index, name)| serde_json::json!({ "index": index, "name": name }))
                .collect::<Vec<_>>()
        }),
        "closedAt": room.closed_at,
    })
}

async fn list_rooms(State(hub): State<Arc<Hub>>) -> Response {
    match hub.room_summaries(None).await {
        Ok(rooms) => {
            tracing::debug!(rooms = rooms.len(), "local room list read");
            Json(serde_json::json!({ "rooms": rooms.iter().map(summary_json).collect::<Vec<_>>() }))
                .into_response()
        }
        Err(error) => store_failure("list rooms", &error),
    }
}

async fn get_room(State(hub): State<Arc<Hub>>, Path(room_id): Path<String>) -> Response {
    match hub.room_summaries(Some(&room_id)).await {
        Ok(rooms) => match rooms.first() {
            Some(room) => Json(summary_json(room)).into_response(),
            None => {
                tracing::debug!(room_id, "local room read: not hosted here");
                problem(StatusCode::NOT_FOUND, "no-such-room")
            }
        },
        Err(error) => store_failure("read a room", &error),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A failed store call: logged at ERROR here, where it is disposed of.
/// `GET /local/v1/dump/tables`: every table, its rows, and whether it
/// holds key material.
async fn dump_tables(State(store): State<Store>) -> Response {
    match store.tables().await {
        Ok(tables) => Json(serde_json::json!({
            "tables": tables
                .iter()
                .map(|(table, rows, key_material)| serde_json::json!({
                    "table": table,
                    "rows": rows,
                    "keyMaterial": key_material,
                }))
                .collect::<Vec<_>>()
        }))
        .into_response(),
        Err(error) => store_failure("list tables", &error),
    }
}

/// `GET /local/v1/dump/tables/{table}`: its rows, each as an object of
/// its columns, a blob column as `{"blob": "<hex>"}`.
///
/// A table holding key material is served only to a caller that says it
/// is writing the answer to a file (`?file=true`, which `mimid admin
/// dump <table> --to <file>` sends), because a terminal keeps it in
/// scrollback and a shell keeps the command in its history. That it was
/// served is logged, as the private provider key's route logs it; the
/// answer never is.
async fn dump_table(
    State(store): State<Store>,
    Path(table): Path<String>,
    uri: axum::http::Uri,
) -> Response {
    let key_material = crate::store::dump::KEY_MATERIAL.contains(&table.as_str());
    let to_file = uri
        .query()
        .is_some_and(|query| query.split('&').any(|pair| pair == "file=true"));
    if key_material && !to_file {
        return problem_with(
            StatusCode::CONFLICT,
            "key-material",
            &[(
                "detail",
                format!("{table} holds key material: name a file with --to").into(),
            )],
        );
    }
    match store.table_rows(&table).await {
        Ok(Some(rows)) => {
            if key_material {
                tracing::info!(
                    name: "admin_table_exported",
                    table = table,
                    rows = rows.len(),
                    "a table holding key material was read through the local listener"
                );
            }
            Json(serde_json::json!({ "table": table, "rows": rows })).into_response()
        }
        Ok(None) => problem(StatusCode::NOT_FOUND, "no-such-table"),
        Err(error) => store_failure("dump a table", &error),
    }
}

/// `POST /local/v1/danger/sql`: a statement run against the database,
/// after which the hub's rooms are rebuilt from what it now says.
///
/// The answer carries the rows it changed, how many rooms the hub holds
/// afterwards, and a line for each table it named that another provider
/// or another user cannot get back the contents of. What is never
/// recorded is the statement itself: the operator may have typed a
/// verifier or a key into it, and a log is no place for one. So the
/// event says what it touched and not what it said: the statement runs
/// with sqlx's statement logging off
/// ([`crate::store::Store::run_statement`]), and a failure is logged by
/// its SQLite code while its message, which may quote the statement,
/// goes to the caller as `detail` (bead mimid-hehk.80).
async fn danger_sql(State(state): State<LocalState>, body: Json<DangerSql>) -> Response {
    let Json(DangerSql { statement }) = body;
    let warnings = crate::store::dump::invariants(&statement);
    let hub = Arc::clone(&state.hub);
    match crate::hub::to_completion(async move { hub.admin_statement(&statement).await }).await {
        Ok((rows, rooms)) => Json(serde_json::json!({
            "rows": rows,
            "rooms": rooms,
            "warnings": warnings,
        }))
        .into_response(),
        Err(error) => {
            // SQLite's message for a statement it refuses quotes the token
            // it stopped at, which may be the very literal that holds the
            // secret, so a database error is logged by its code alone and
            // its text goes only to the operator who typed the statement
            // (bead mimid-hehk.80).
            let detail = crate::stream::error_chain(&error);
            if let HubError::Store(crate::store::StoreError::Sqlx(sqlx::Error::Database(db))) =
                &error
            {
                tracing::error!(
                    name: "local_store_failed",
                    what = "run a statement",
                    sqlite_code = db.code().as_deref(),
                    "local control call failed"
                );
            } else {
                tracing::error!(
                    name: "local_store_failed",
                    what = "run a statement",
                    error = &error as &dyn std::error::Error,
                    "local control call failed"
                );
            }
            problem_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                &[("detail", detail.into())],
            )
        }
    }
}

/// `GET /local/v1/views/rooms/{room_id}`: what the room's log holds and
/// what each destination can still fetch of it.
async fn room_view(State(store): State<Store>, Path(room_id): Path<String>) -> Response {
    match store.room_view(&room_id).await {
        Ok(Some(view)) => Json(view).into_response(),
        Ok(None) => problem(StatusCode::NOT_FOUND, "no-such-room"),
        Err(error) => store_failure("read a room's view", &error),
    }
}

/// `GET /local/v1/views/retention`: how far back each log reaches.
async fn retention_view(State(store): State<Store>) -> Response {
    match store.retention_view().await {
        Ok(view) => Json(view).into_response(),
        Err(error) => store_failure("read the retention view", &error),
    }
}

/// `GET /local/v1/views/followers`: what this server holds as a
/// follower of other providers' rooms.
async fn followers_view(State(store): State<Store>) -> Response {
    match store.followers().await {
        Ok(rooms) => Json(serde_json::json!({ "followers": rooms })).into_response(),
        Err(error) => store_failure("read the follower view", &error),
    }
}

/// `GET /local/v1/views/outbox`: what each destination holds of the
/// fanout outbox, and whether it is near full or at its cap (decision
/// mimid-1wgh.360, bead mimid-1wgh.6.93).
async fn outbox_view(State(state): State<LocalState>) -> Response {
    let depths = match state.store.outbox_depths().await {
        Ok(depths) => depths,
        Err(error) => return store_failure("read the outbox view", &error),
    };
    let now = state.hub.now_ms();
    let own = state.hub.domain().as_str();
    let limits = match state.store.outbox_limits().await {
        Ok(limits) => limits,
        Err(error) => return store_failure("read the outbox view", &error),
    };
    Json(serde_json::json!({
        "now": now,
        "limits": {
            "maxRows": limits.max_rows,
            "maxBytes": limits.max_bytes,
            "warnPercent": limits.warn_percent,
        },
        "destinations": depths
            .iter()
            .map(|depth| serde_json::json!({
                "domain": depth.domain,
                "own": depth.domain == own,
                "queuedRows": depth.queued_rows,
                "queuedBytes": depth.queued_bytes,
                "oldestEnqueuedAt": depth.oldest_enqueued_at,
                "oldestAgeMs": depth.oldest_enqueued_at.map(|at| now.saturating_sub(at)),
                "nearFull": depth.near_full,
                "atCap": depth.at_cap,
                "shedRows": depth.shed_rows,
                "lastShedAt": depth.last_shed_at,
            }))
            .collect::<Vec<_>>(),
    }))
    .into_response()
}

/// The body of `POST /local/v1/users/{user}/profile`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetProfile {
    /// The display name to set; empty clears it, and absent leaves it
    /// alone.
    ///
    /// Empty rather than null, because `Option<Option<String>>` cannot
    /// tell an absent member from a null one: serde reads both as
    /// `None`. An empty display name means nothing anyway, so the two
    /// spellings are one.
    #[serde(default)]
    name: Option<String>,
    /// One attribute to set, or to remove when its value is null. A
    /// single option, so null does mean null here.
    #[serde(default)]
    attribute: Option<(String, Option<String>)>,
}

/// `GET /local/v1/users/{user}`: that user's name and attributes.
async fn get_user(State(store): State<Store>, Path(user): Path<String>) -> Response {
    match store.profile(&user).await {
        Ok(Some((name, attributes))) => {
            // Damaged attributes are the store's failure, as
            // `set_attribute` says, not an empty set (bead mimid-hehk.154).
            let Ok(attributes) =
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&attributes)
            else {
                return store_failure(
                    "read a user",
                    &crate::store::StoreError::Corrupt(
                        "an account's attributes are not a JSON object",
                    ),
                );
            };
            Json(serde_json::json!({
                "user": user,
                "displayName": name,
                "attributes": attributes,
            }))
            .into_response()
        }
        Ok(None) => problem(StatusCode::NOT_FOUND, "no-such-user"),
        Err(error) => store_failure("read a user", &error),
    }
}

/// `POST /local/v1/users/{user}/profile`: set the name, an attribute, or
/// both.
async fn set_profile(
    State(store): State<Store>,
    Path(user): Path<String>,
    body: Json<SetProfile>,
) -> Response {
    let Json(SetProfile { name, attribute }) = body;
    if let Some(name) = name {
        let name = if name.is_empty() { None } else { Some(name) };
        match store.set_display_name(&user, name.as_deref()).await {
            Ok(true) => {}
            Ok(false) => return problem(StatusCode::NOT_FOUND, "no-such-user"),
            Err(error) => return store_failure("set a display name", &error),
        }
    }
    if let Some((key, value)) = attribute {
        match store.set_attribute(&user, &key, value.as_deref()).await {
            Ok(true) => {}
            Ok(false) => return problem(StatusCode::NOT_FOUND, "no-such-user"),
            Err(error) => return store_failure("set an attribute", &error),
        }
    }
    get_user(State(store), Path(user)).await
}

/// `DELETE /local/v1/users/{user}`: delete the account, its tokens, its
/// clients, their KeyPackages, the claims made against those (bead
/// mimid-hehk.304), the blobs it uploaded, and every row keyed to the
/// user: follower memberships, Chats and privateMetadata, Consent
/// records and received consent entries, accepted requests, and
/// KeyPackage and Client change state (bead mimid-hehk.57).
///
/// The answer says what was left as well as what went, because what it
/// leaves is the part an operator has to act on separately: the open
/// rooms this provider hosts that the user was in. A new account with
/// the same URI starts with none of the old account's rows.
async fn delete_user(State(store): State<Store>, Path(user): Path<String>) -> Response {
    match store.delete_account(&user).await {
        Ok(Some(gone)) => {
            tracing::info!(
                name: "local_account_deleted",
                user,
                tokens = gone.tokens,
                clients = gone.clients,
                key_packages = gone.key_packages,
                claims = gone.claims,
                blobs = gone.blobs,
                blob_octets = gone.blob_octets,
                "a local user was deleted through the local listener"
            );
            Json(serde_json::json!({
                "user": user,
                "removed": {
                    "tokens": gone.tokens,
                    "clients": gone.clients,
                    "keyPackages": gone.key_packages,
                    "blobs": gone.blobs,
                    "blobOctets": gone.blob_octets,
                    "keyPackageClaims": gone.claims,
                },
                "left": {
                    "hostedRooms": gone.rooms_left,
                },
            }))
            .into_response()
        }
        Ok(None) => problem(StatusCode::NOT_FOUND, "no-such-user"),
        Err(error) => store_failure("delete a user", &error),
    }
}

fn store_failure(what: &'static str, error: &(dyn std::error::Error + 'static)) -> Response {
    tracing::error!(name: "local_store_failed", what, error, "local control call failed");
    problem(StatusCode::INTERNAL_SERVER_ERROR, "internal-error")
}

async fn list_users(State(store): State<Store>) -> Response {
    match store.accounts_with_consent_modes().await {
        Ok(accounts) => Json(serde_json::json!({
            "users": accounts
                .iter()
                .map(|(account_id, user, created_at, mode)| serde_json::json!({
                    "user": user,
                    "accountId": account_id,
                    "createdAt": created_at,
                    "consentMode": mode.as_str(),
                }))
                .collect::<Vec<_>>()
        }))
        .into_response(),
        Err(error) => store_failure("list accounts", &error),
    }
}

/// The body of `POST /local/v1/users/{user}/consent-policy`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetConsentPolicy {
    /// `"explicit"` or `"implicit"`; anything else is a bad request
    /// rather than a mode the store might guess at.
    consent_mode: String,
}

/// The `{"user", "consentMode"}` answer of the consent-policy routes.
fn consent_policy_json(user: &str, mode: ConsentMode) -> serde_json::Value {
    serde_json::json!({ "user": user, "consentMode": mode.as_str() })
}

/// `GET /local/v1/users/{user}/consent-policy`.
async fn consent_policy(State(store): State<Store>, Path(user): Path<String>) -> Response {
    match store.consent_mode(&user).await {
        Ok(Some(mode)) => Json(consent_policy_json(&user, mode)).into_response(),
        Ok(None) => problem(StatusCode::NOT_FOUND, "no-such-user"),
        Err(error) => store_failure("read a user's consent policy", &error),
    }
}

/// `POST /local/v1/users/{user}/consent-policy`.
async fn set_consent_policy(
    State(store): State<Store>,
    Path(user): Path<String>,
    body: Json<SetConsentPolicy>,
) -> Response {
    let Json(SetConsentPolicy { consent_mode }) = body;
    let Some(mode) = ConsentMode::parse(&consent_mode) else {
        return problem(StatusCode::BAD_REQUEST, "invalid-consent-mode");
    };
    match store.set_consent_mode(&user, mode).await {
        Ok(true) => {
            tracing::info!(
                name: "local_consent_policy_changed",
                user,
                mode = mode.as_str(),
                "a user's consent policy changed through the local control listener"
            );
            Json(consent_policy_json(&user, mode)).into_response()
        }
        Ok(false) => problem(StatusCode::NOT_FOUND, "no-such-user"),
        Err(error) => store_failure("set a user's consent policy", &error),
    }
}

async fn list_consent(State(store): State<Store>) -> Response {
    match store.consent_rows().await {
        Ok(rows) => Json(serde_json::json!({
            "consent": rows
                .iter()
                .map(|row| serde_json::json!({
                    "requester": row.requester_uri,
                    "target": row.target_uri,
                    "room": row.room_id,
                    "decision": row.decision.map(|d| match d {
                        ConsentDecision::Grant => "grant",
                        ConsentDecision::Revoke => "revoke",
                    }),
                    "from": row.from_domain,
                    "receivedAt": row.received_at,
                }))
                .collect::<Vec<_>>()
        }))
        .into_response(),
        Err(error) => store_failure("list consent", &error),
    }
}

/// `GET /local/v1/peers`: every peer with an observation, a configured
/// franking mode or a pin, each with its mode, its pin and its rows
/// (docs/design/peer-posture.md §5.5). INVENTED, NOT FROM SPEC.
async fn peers_posture(State(hub): State<Arc<Hub>>) -> Response {
    match hub.posture().view().await {
        Ok(views) => Json(serde_json::json!({
            "peers": views
                .iter()
                .map(|view| serde_json::json!({
                    "peer": view.peer,
                    "franking": view.mode.as_str(),
                    "pinned": view.pinned,
                    "observations": view
                        .rows
                        .iter()
                        .map(|row| serde_json::json!({
                            "kind": row.kind,
                            "class": row.class,
                            "firstSeen": row.first_seen_ms,
                            "lastSeen": row.last_seen_ms,
                            "count": row.count,
                        }))
                        .collect::<Vec<_>>(),
                }))
                .collect::<Vec<_>>()
        }))
        .into_response(),
        Err(error) => store_failure("list peers", &error),
    }
}

/// The body of `POST /local/v1/peers/forget`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForgetPeer {
    /// The peer's domain.
    peer: String,
    /// One kind, or every one when absent or null.
    #[serde(default)]
    kind: Option<String>,
}

/// `POST /local/v1/peers/forget`: `{"peer", "kind"}` clears the peer's
/// rows of `kind`, or all of them, a pin included, and answers
/// `{"removed": n}`. INVENTED, NOT FROM SPEC.
async fn forget_peer(State(hub): State<Arc<Hub>>, Json(body): Json<ForgetPeer>) -> Response {
    match hub
        .posture()
        .forget(&body.peer.to_ascii_lowercase(), body.kind.as_deref())
        .await
    {
        Ok(removed) => Json(serde_json::json!({ "removed": removed })).into_response(),
        Err(error) => store_failure("forget a peer", &error),
    }
}

/// The body of `POST /local/v1/rooms/{roomId}/remove`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveUser {
    user: String,
    #[serde(default)]
    ban: bool,
}

async fn remove_user(
    State(hub): State<Arc<Hub>>,
    Path(room_id): Path<String>,
    body: Json<RemoveUser>,
) -> Response {
    let Json(RemoveUser { user, ban }) = body;
    let removal = crate::hub::to_completion({
        let (hub, room_id) = (Arc::clone(&hub), room_id.clone());
        let removal = if ban {
            crate::hub::Removal::Ban
        } else {
            crate::hub::Removal::Remove
        };
        async move { hub.remove_user(&room_id, user.as_bytes(), removal).await }
    });
    match removal.await {
        Ok(answer) => {
            let accepted = mimi_protocol::UpdateRoomResponse::tls_deserialize_exact(&answer[..])
                .is_ok_and(|answer| {
                    matches!(answer.result, mimi_protocol::UpdateResult::Success { .. })
                });
            if accepted {
                Json(serde_json::json!({ "result": "proposed" })).into_response()
            } else {
                problem(StatusCode::CONFLICT, "proposal-refused")
            }
        }
        Err(HubError::NoSuchRoom) => problem(StatusCode::NOT_FOUND, "no-such-room"),
        Err(HubError::NotListed) => problem(StatusCode::NOT_FOUND, "not-a-participant"),
        Err(HubError::NotExternalSender) => problem(StatusCode::CONFLICT, "proposal-refused"),
        Err(error) => {
            tracing::error!(
                name: "local_remove_failed",
                room_id,
                error = &error as &dyn std::error::Error,
                "operator removal failed"
            );
            problem(StatusCode::INTERNAL_SERVER_ERROR, "internal-error")
        }
    }
}

/// `POST /local/v1/rooms/{roomId}/close`: closes an abandoned room
/// ([`Hub::close_room`]; decision mimid-1wgh.374). INVENTED, NOT FROM
/// SPEC.
async fn close_room(State(hub): State<Arc<Hub>>, Path(room_id): Path<String>) -> Response {
    let closing = crate::hub::to_completion({
        let (hub, room_id) = (Arc::clone(&hub), room_id.clone());
        async move { hub.close_room(&room_id).await }
    });
    match closing.await {
        Ok(at) => Json(serde_json::json!({ "roomId": room_id, "closedAt": at })).into_response(),
        Err(HubError::NoSuchRoom) => problem(StatusCode::NOT_FOUND, "no-such-room"),
        Err(HubError::NotAbandoned) => problem(StatusCode::CONFLICT, "room-not-abandoned"),
        Err(HubError::RoomClosed) => problem(StatusCode::CONFLICT, "room-closed"),
        Err(error) => {
            tracing::error!(
                name: "local_close_failed",
                room_id,
                error = &error as &dyn std::error::Error,
                "operator close failed"
            );
            problem(StatusCode::INTERNAL_SERVER_ERROR, "internal-error")
        }
    }
}

/// `POST /local/v1/rooms/{roomId}/drop-proposals`: drops the room's
/// pending proposals ([`Hub::drop_pending_proposals`]; decision
/// mimid-1wgh.378). INVENTED, NOT FROM SPEC.
async fn drop_proposals(State(hub): State<Arc<Hub>>, Path(room_id): Path<String>) -> Response {
    let dropping = crate::hub::to_completion({
        let (hub, room_id) = (Arc::clone(&hub), room_id.clone());
        async move { hub.drop_pending_proposals(&room_id).await }
    });
    match dropping.await {
        Ok((epoch, dropped)) => Json(serde_json::json!({
            "roomId": room_id,
            "epoch": epoch,
            "dropped": dropped,
        }))
        .into_response(),
        Err(HubError::NoSuchRoom) => problem(StatusCode::NOT_FOUND, "no-such-room"),
        Err(error) => {
            tracing::error!(
                name: "local_drop_proposals_failed",
                room_id,
                error = &error as &dyn std::error::Error,
                "operator drop of pending proposals failed"
            );
            problem(StatusCode::INTERNAL_SERVER_ERROR, "internal-error")
        }
    }
}

/// The body of `POST /local/v1/danger/sql`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DangerSql {
    statement: String,
}

/// The body of `POST /local/v1/users`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUser {
    user: String,
}

async fn create_user(State(state): State<LocalState>, body: Json<CreateUser>) -> Response {
    let Json(CreateUser { user }) = body;
    match state
        .store
        .create_account(state.hub.domain(), &user, now_ms())
        .await
    {
        Ok(account_id) => {
            tracing::info!(
                name: "local_account_created",
                user,
                account_id,
                "account created through the local control listener"
            );
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "user": user, "accountId": account_id })),
            )
                .into_response()
        }
        Err(AccountStoreError::NotLocalUser) => {
            tracing::debug!(user, "local account creation refused: not a local user");
            problem(StatusCode::BAD_REQUEST, "not-local-user")
        }
        Err(AccountStoreError::AccountExists) => {
            tracing::debug!(user, "local account creation refused: account exists");
            problem(StatusCode::CONFLICT, "account-exists")
        }
        Err(error) => store_failure("create account", &error),
    }
}

/// The optional body of `POST /local/v1/users/{user}/tokens`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueToken {
    name: Option<String>,
}

async fn issue_token(
    State(store): State<Store>,
    Path(user): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let name = if body.is_empty() {
        None
    } else {
        // JSON `null` is no body, as callers from before names sent it.
        match serde_json::from_slice::<Option<IssueToken>>(&body) {
            Ok(body) => body.and_then(|IssueToken { name }| name),
            Err(_) => {
                tracing::debug!(user, "local token refused: undecodable body");
                return problem(StatusCode::BAD_REQUEST, "undecodable-request");
            }
        }
    };
    let account_id = match store.account_of_user(&user).await {
        Ok(Some(account_id)) => account_id,
        Ok(None) => {
            tracing::debug!(user, "local token refused: no account");
            return problem(StatusCode::NOT_FOUND, "no-such-user");
        }
        Err(error) => return store_failure("find account", &error),
    };
    match store
        .issue_named_token(&account_id, name.as_deref(), now_ms())
        .await
    {
        Ok(issued) => {
            tracing::info!(
                name: "local_token_issued",
                user,
                account_id,
                token_id = issued.id,
                "bearer token issued through the local control listener"
            );
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "token": issued.token.expose_secret(),
                    "id": issued.id,
                    "name": name,
                })),
            )
                .into_response()
        }
        Err(AccountStoreError::BadTokenName) => {
            tracing::debug!(user, "local token refused: bad name");
            problem(StatusCode::BAD_REQUEST, "bad-token-name")
        }
        Err(error) => store_failure("issue token", &error),
    }
}

async fn list_tokens(State(store): State<Store>, Path(user): Path<String>) -> Response {
    match store.tokens_of_user(&user).await {
        Ok(Some(tokens)) => Json(serde_json::json!({
            "tokens": tokens
                .into_iter()
                .map(|token| serde_json::json!({
                    "id": token.id,
                    "name": token.name,
                    "createdAt": token.created_at,
                    "lastUsedAt": token.last_used_at,
                    "revokedAt": token.revoked_at,
                }))
                .collect::<Vec<_>>(),
        }))
        .into_response(),
        Ok(None) => {
            tracing::debug!(user, "local token list refused: no account");
            problem(StatusCode::NOT_FOUND, "no-such-user")
        }
        Err(error) => store_failure("list tokens", &error),
    }
}

async fn revoke_token(State(store): State<Store>, Path(id): Path<String>) -> Response {
    let result = match store.revoke_token_id(&id, now_ms()).await {
        Ok(TokenRevocation::Revoked) => {
            tracing::info!(
                name: "local_token_revoked",
                token_id = id,
                "bearer token revoked through the local control listener"
            );
            "revoked"
        }
        Ok(TokenRevocation::AlreadyRevoked) => "already-revoked",
        Ok(TokenRevocation::NoSuchToken) => {
            tracing::debug!(token_id = id, "local revocation refused: no such token");
            return problem(StatusCode::NOT_FOUND, "no-such-token");
        }
        Err(error) => return store_failure("revoke token", &error),
    };
    Json(serde_json::json!({ "id": id, "result": result })).into_response()
}

/// The body of `POST /local/v1/rooms`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateRoom {
    room_id: String,
    creator: String,
    group_info: String,
    ratchet_tree: String,
}

async fn create_room(State(hub): State<Arc<Hub>>, body: Json<CreateRoom>) -> Response {
    let Json(request) = body;
    let (Ok(group_info), Ok(ratchet_tree)) = (
        URL_SAFE_NO_PAD.decode(&request.group_info),
        URL_SAFE_NO_PAD.decode(&request.ratchet_tree),
    ) else {
        tracing::debug!(
            room_id = request.room_id,
            "local room creation refused: groupInfo or ratchetTree is not base64url"
        );
        return problem(StatusCode::BAD_REQUEST, "undecodable-request");
    };
    let creating = crate::hub::to_completion({
        let (hub, room_id, creator) = (
            Arc::clone(&hub),
            request.room_id.clone(),
            request.creator.clone(),
        );
        async move {
            hub.create_room(&room_id, creator.as_bytes(), &group_info, &ratchet_tree)
                .await
        }
    });
    match creating.await {
        Ok(()) => {
            tracing::info!(
                name: "local_room_created",
                room_id = request.room_id,
                creator = request.creator,
                "room created through the local control listener"
            );
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "roomId": request.room_id })),
            )
                .into_response()
        }
        Err(error) => {
            let (status, kind) = match &error {
                HubError::InvalidRoomId | HubError::ForeignRoom => {
                    (StatusCode::BAD_REQUEST, "invalid-room-id")
                }
                HubError::RoomExists | HubError::GroupExists => {
                    (StatusCode::CONFLICT, "room-exists")
                }
                // One classification of HubError for both create paths (bead
                // mimid-hehk.105): a group the hub refuses is a 422, not
                // an internal failure.
                error if error.is_group_refusal() => {
                    (StatusCode::UNPROCESSABLE_ENTITY, "group-refused")
                }
                _ => {
                    tracing::error!(
                        name: "local_room_creation_failed",
                        room_id = request.room_id,
                        error = &error as &dyn std::error::Error,
                        "local room creation failed"
                    );
                    return problem(StatusCode::INTERNAL_SERVER_ERROR, "internal-error");
                }
            };
            tracing::debug!(
                room_id = request.room_id,
                error = &error as &dyn std::error::Error,
                "local room creation refused"
            );
            problem(status, kind)
        }
    }
}
