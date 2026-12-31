//! HTTP framing for the protocol-07 endpoints: routes, body size cap, path
//! decoding and status mapping (decision mimid-1wgh.6.8).
//!
//! Routes follow the directory's layout ([`directory::directory`]): `/v1/<endpoint>/
//! {roomId}` and `/v1/keyMaterial/{targetUser}`. The placeholder is the
//! whole URI, percent-encoded (decision mimid-1wgh.5.18), so it is one path
//! segment; it reaches the hub or follower percent-decoded.
//!
//! `/v1/notify/{roomId}` goes to the [`Follower`]. A keyMaterial request
//! for a user of this provider goes to the hub when its `roomId` is under
//! this provider's domain, so the room policy check runs before the hub
//! serves it locally, and otherwise to the follower (decision
//! mimid-1wgh.7.27). Any other keyMaterial request goes to the hub, which
//! proxies it (plan of mimid-1wgh.7).
//!
//! Status mapping (decision mimid-1wgh.6.8): a protocol result is `200` with
//! an `application/mimi-protocol` body (protocol-07 §10.6); an undecodable
//! request, including a missing or malformed `From` header, is `400`; a
//! room not hosted here is `404`; a body over [`MAX_BODY_LEN`] is `413`, and one not received within
//! [`REQUEST_DEADLINE`](crate::net::REQUEST_DEADLINE) `408` (bead
//! mimid-hehk.31). An endpoint not
//! implemented yet answers `501`. An abuse report whose franks do not
//! verify is `422` (decision mimid-1wgh.6.65), and a keyMaterial request
//! the target provider fails is `502` (decision mimid-1wgh.6.64). An
//! accepted `/notify` is `201` with no body; one from a provider that is not
//! a configured peer, or not the room's hub, is `403` (decision
//! mimid-1wgh.7.4). The consent endpoints (`/v1/requestConsent/
//! {targetDomain}`, `/v1/updateConsent/{requesterDomain}`) go to the
//! follower: an accepted entry is `202` with no body, an operation the
//! endpoint does not take `422` (protocol-07 §5.7; decision
//! mimid-1wgh.7.42), an unknown local user `404` (decision mimid-1wgh.7.36),
//! and any other entry §5.7 does not allow `400` (decision mimid-1wgh.7.37).
//! `/v1/identifierQuery/{domain}` also goes to the follower: every decodable query is `200` with an IdentifierResponse
//! body, and an undecodable one or a path naming another provider is `400`
//! (decision mimid-1wgh.7.40).
//!
//! Every error status carries an RFC 9457 `application/problem+json` body
//! with only `type` (a `tag:` URI under [`PROBLEM_TYPE_PREFIX`], one per
//! kind of refusal) and `status`: no `title` or `detail`, so no English text
//! or Rust error message reaches a peer (bead mimid-1wgh.50). The reason is
//! in the log.
//!
//! # Logging
//!
//! Every request runs in an `http_request` span at DEBUG with `method` and
//! `route`, the matched route template (never the raw path). A DEBUG
//! `request started` event fires as the request is taken, so one that
//! never completes is still visible; when the response is ready, the
//! span records `status` and `elapsed_ms` and a DEBUG `request
//! completed` event carries them. Each protocol handler adds
//! a `protocol_request` span at INFO with `endpoint`, `peer` (the `From`
//! domain) and the path value under its own key (`room_id`, `target_user`,
//! `target_domain`, `requester_domain` or `domain`), so every event about
//! the request carries them. Bodies are never span fields.
//!
//! The functions that map a hub or follower result to a status own the
//! failure's disposition and emit its one event: ERROR, named, with the
//! error's source chain, for a request that failed here or at a peer; DEBUG
//! for a request correctly refused.
//!
//! # Limitations
//!
//! - The `Host` header is not checked (protocol-07 §4.1).
//! - keyMaterial for users of this provider answers `501` if the follower
//!   was not given its KeyPackages ([`Follower::with_key_packages`]).
//! - proxyDownload (protocol-07 §5.10.2) is served; Oblivious HTTP
//!   (§5.10.3) is not ([`crate::hub::assets`]).

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRef, MatchedPath, Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use tower_http::trace::TraceLayer;
use tracing::Span;

use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_protocol::{KeyMaterialRequest, KeyMaterialResponse, WireProfile};

use crate::config::Domain;
use crate::directory::{self, Directory};
use crate::fanout_sequence::Sequences;
use crate::follower::consent::ConsentViolation;
use crate::follower::key_packages::KeyMaterialError;
use crate::follower::{Follower, FollowerError};
use crate::hub::{Hub, HubError, identity_domain};
use crate::peer::RejectionFields;
use mimid_telemetry::refusals::Refusal;

/// The largest request body accepted, in bytes. INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.6.8).
pub const MAX_BODY_LEN: usize = 4 * 1024 * 1024;

/// The media type of request and response bodies (protocol-07 §4 and
/// §10.6). The directory document is `application/json` instead.
pub const PROTOCOL_CONTENT_TYPE: &str = "application/mimi-protocol";

/// protocol-07 §4.1: the local-part of the source provider's `From`
/// address.
const FROM_PREFIX: &str = "mimi@";

/// The state the protocol routes share.
#[derive(Clone)]
struct Roles {
    hub: Arc<Hub>,
    follower: Arc<Follower>,
}

impl FromRef<Roles> for Arc<Hub> {
    fn from_ref(roles: &Roles) -> Self {
        Arc::clone(&roles.hub)
    }
}

impl FromRef<Roles> for Arc<Follower> {
    fn from_ref(roles: &Roles) -> Self {
        Arc::clone(&roles.follower)
    }
}

/// Builds the server's HTTP router: the directory document and the hub's
/// and follower's protocol endpoints. `follower` must serve the hub's domain.
/// Peers are admitted under [`crate::admission::AdmissionLimits::default`].
pub fn router(directory: Directory, hub: Arc<Hub>, follower: Arc<Follower>) -> Router {
    let peers = Arc::new(crate::admission::Peers::new(
        crate::admission::AdmissionLimits::default(),
    ));
    router_with_admission(directory, hub, follower, peers)
}

/// As [`router`], with every protocol request admitted through `peers`
/// (`crate::admission`; decision mimid-1wgh.361), which the server shares
/// with [`crate::provider_auth::ProviderAuth::with_admission`].
pub fn router_with_admission(
    directory: Directory,
    hub: Arc<Hub>,
    follower: Arc<Follower>,
    peers: Arc<crate::admission::Peers>,
) -> Router {
    let protocol = Router::new()
        .route("/v1/update/{roomId}", post(update))
        .route("/v1/submitMessage/{roomId}", post(submit_message))
        .route("/v1/groupInfo/{roomId}", post(group_info))
        .route("/v1/reportAbuse/{roomId}", post(report_abuse))
        .route("/v1/catchUp/{roomId}", post(catch_up))
        .route("/v1/keyMaterial/{targetUser}", post(key_material))
        .route("/v1/notify/{roomId}", post(notify))
        .route("/v1/requestConsent/{targetDomain}", post(request_consent))
        .route("/v1/updateConsent/{requesterDomain}", post(update_consent))
        .route("/v1/identifierQuery/{domain}", post(identifier_query))
        .route("/v1/proxyDownload/{downloadUrl}", get(proxy_download))
        .layer(DefaultBodyLimit::max(MAX_BODY_LEN))
        .layer(axum::middleware::from_fn_with_state(peers, admit))
        .with_state(Roles { hub, follower });
    // Each request runs in an `http_request` span (see the module
    // documentation). The layer's request, end-of-stream and failure events
    // are off: a failure's disposition event is the result mapping's.
    let trace = TraceLayer::new_for_http()
        .make_span_with(|request: &Request| {
            let route = request
                .extensions()
                .get::<MatchedPath>()
                .map(MatchedPath::as_str);
            tracing::debug_span!(
                "http_request",
                method = %request.method(),
                route,
                status = tracing::field::Empty,
                elapsed_ms = tracing::field::Empty,
            )
        })
        // One DEBUG line when the request is taken, inside the span, so
        // a request that never completes is visible: its response event
        // cannot fire, and without this the server says nothing about a
        // request it is still holding (bead mimid-67e0.2). Unnamed, as
        // every DEBUG event is (mimid-telemetry's event-identity
        // policy); `method` and `route` come from the span.
        .on_request(|_request: &Request, _span: &Span| {
            tracing::debug!("request started");
        })
        .on_response(|response: &Response, latency: Duration, span: &Span| {
            let status = response.status().as_u16();
            let elapsed_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX);
            span.record("status", status);
            span.record("elapsed_ms", elapsed_ms);
            tracing::debug!(status, elapsed_ms, "request completed");
        })
        .on_eos(())
        .on_failure(());
    directory::router(directory)
        .merge(protocol)
        .layer(axum::middleware::from_fn(record_metrics))
        .layer(trace)
}

/// Admits a protocol request through its peer's queue
/// (`crate::admission`) before the handler reads, decodes or writes
/// anything: the authenticated provider's queue and penalty box when
/// [`crate::provider_auth::check`] put one in the request, else the
/// `From` claim's own queue, never a penalty. A request with no usable
/// `From` goes to its handler, which refuses it `400`. The peer's place
/// is held until the response is ready.
///
/// An authenticated request makes its connection the peer's; a peer with
/// violations on record holding all the connections it may is refused
/// `429` on another, and a violation of the penalty box closes the
/// connection it came on (decision mimid-1wgh.365).
async fn admit(
    State(peers): State<Arc<crate::admission::Peers>>,
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    use crate::admission::Source;
    use crate::provider_auth::{AuthenticatedProvider, Mechanism};

    let authenticated = request.extensions().get::<AuthenticatedProvider>().cloned();
    let claimed = from_domain(request.headers());
    let source = match (&authenticated, &claimed) {
        (Some(provider), _) => Source::Authenticated {
            domain: provider.domain.as_str(),
            certificate: matches!(provider.mechanism, Mechanism::Dane | Mechanism::Pkix)
                .then_some(provider.key_id.as_str()),
        },
        (None, Some(domain)) => Source::Claimed(domain.as_str()),
        (None, None) => return next.run(request).await,
    };
    let queue = match source {
        Source::Authenticated { .. } => "peer",
        Source::Claimed(_) => "claimed",
    };
    // The connection is the authenticated peer's from now on; a peer with
    // violations on record may hold only a few (decision mimid-1wgh.365).
    let connection = request
        .extensions()
        .get::<crate::connections::ConnectionHandle>()
        .cloned();
    if let (Source::Authenticated { domain, .. }, Some(connection)) = (source, &connection)
        && !peers
            .connections()
            .attach(connection, domain, peers.connection_cap(domain))
    {
        peers.note_refusal(domain);
        peers.connections().close(connection);
        crate::metrics::instruments().admission_refusals.add(
            1,
            &[opentelemetry::KeyValue::new("queue", "peer_connections")],
        );
        tracing::debug!(
            peer = domain,
            status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
            "request refused and its connection closed: the peer holds all the connections its violations allow"
        );
        return too_many_requests(crate::admission::retry_after(peers.limits().retry_after_s));
    }
    match peers.enter(source).await {
        Ok(place) => {
            let response = next.run(request).await;
            drop(place);
            response
        }
        Err(refused) => {
            crate::metrics::instruments()
                .admission_refusals
                .add(1, &[opentelemetry::KeyValue::new("queue", queue)]);
            // A violation of the penalty box closes the connection it
            // came on, once this answer is written.
            if refused.violation
                && let Some(connection) = &connection
            {
                peers.connections().close(connection);
            }
            tracing::debug!(
                queue,
                retry_after_s = refused.retry_after_s,
                violation = refused.violation,
                status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
                "request refused: the peer's queue is over its target or the peer is in the penalty box"
            );
            too_many_requests(refused.retry_after_s)
        }
    }
}

/// `429 Too Many Requests` (RFC 6585 §4) with `Retry-After` in seconds
/// (RFC 9110 §10.2.3) and the problem type `too-many-requests`
/// (decision mimid-1wgh.361).
pub(crate) fn too_many_requests(retry_after_s: u64) -> Response {
    let mut response = problem(StatusCode::TOO_MANY_REQUESTS, "too-many-requests");
    response.headers_mut().insert(
        header::RETRY_AFTER,
        axum::http::HeaderValue::from(retry_after_s),
    );
    response
}

/// Counts each request and its duration by matched route and status
/// (bead mimid-ndov; [`crate::metrics::instruments`]).
async fn record_metrics(request: Request, next: axum::middleware::Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str)
        .to_owned();
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    let metrics = crate::metrics::instruments();
    let status = i64::from(response.status().as_u16());
    metrics.http_requests.add(
        1,
        &[
            opentelemetry::KeyValue::new("route", route.clone()),
            opentelemetry::KeyValue::new("status", status),
        ],
    );
    metrics.http_duration.record(
        started.elapsed().as_secs_f64(),
        &[opentelemetry::KeyValue::new("route", route)],
    );
    response
}

#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(
        endpoint = "update",
        room_id = room_id.as_str(),
        peer = tracing::field::Empty,
    )
)]
async fn update(
    State(hub): State<Arc<Hub>>,
    Path(room_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match source_domain(&headers) {
        Some(from) => {
            let result = crate::hub::to_completion({
                let (hub, room_id, from) = (Arc::clone(&hub), room_id.clone(), from.clone());
                async move { hub.update(&room_id, &from, &body).await }
            })
            .await;
            if matches!(result, Err(HubError::InvalidRequest(_))) {
                malformed(Some(hub.posture()), &from, Some(&room_id)).await;
            }
            respond(result)
        }
        None => bad_from(),
    }
}

#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(
        endpoint = "submitMessage",
        room_id = room_id.as_str(),
        peer = tracing::field::Empty,
    )
)]
async fn submit_message(
    State(hub): State<Arc<Hub>>,
    Path(room_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match source_domain(&headers) {
        Some(from) => {
            let result = hub.submit_message(&room_id, &from, &body).await;
            if matches!(result, Err(HubError::InvalidRequest(_))) {
                malformed(Some(hub.posture()), &from, Some(&room_id)).await;
            }
            respond(result)
        }
        None => bad_from(),
    }
}

#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(
        endpoint = "groupInfo",
        room_id = room_id.as_str(),
        peer = tracing::field::Empty,
    )
)]
async fn group_info(
    State(hub): State<Arc<Hub>>,
    Path(room_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match source_domain(&headers) {
        Some(from) => {
            let result = hub.group_info(&room_id, &from, &body).await;
            if matches!(result, Err(HubError::InvalidRequest(_))) {
                malformed(Some(hub.posture()), &from, Some(&room_id)).await;
            }
            respond(result)
        }
        None => bad_from(),
    }
}

/// The room's fanout sequences for this delivery, from the
/// [`FANOUT_SEQUENCE_HEADER`](crate::peer::FANOUT_SEQUENCE_HEADER), or
/// [`Sequences::NONE`] when the request carries none
/// (docs/design/mimi-catchup.md §4): one, or a batch's first and last
/// (`41;last=48`, decision mimid-1wgh.363).
///
/// None for a hub that does not number its fanout, which is every
/// implementation but this one today, and the follower treats it as
/// "nothing to compare against" rather than as a gap. The value is an
/// RFC 9651 Integer whose unknown parameters are skipped
/// ([`crate::fanout_sequence`]; decision mimid-1wgh.37.104.16). One that
/// fails to parse or is not a sequence is also none: draft-atwood-mimi-catchup
/// says a field that fails to parse is ignored, the same as an absent
/// field, which is one of RFC 9651 §4.2's two choices (decision
/// mimid-1wgh.37.104.19); refusing the delivery over it would have the
/// hub drop the message (decision mimid-1wgh.6.19). The failure is a
/// WARN, `fanout_sequence_ignored`, at most one line a minute
/// ([`Refusal::FanoutSequenceIgnored`]), since a broken hub's numbering
/// shows nowhere else and the hub decides how many.
///
/// `None` for a header that does not parse, which the caller treats as
/// [`Sequences::NONE`] and records as the peer's malformed input.
fn fanout_sequence(headers: &HeaderMap) -> Option<Sequences> {
    let lines = headers
        .get_all(crate::peer::FANOUT_SEQUENCE_HEADER)
        .iter()
        .map(|value| value.as_bytes());
    match crate::fanout_sequence::parse_lines_sequences(lines) {
        Ok(sequences) => Some(sequences.unwrap_or(Sequences::NONE)),
        Err(error) => {
            // Decision mimid-1wgh.37.104.19: ignored as absent, logged
            // once per window (bead mimid-sami).
            if let Some(suppressed) = Refusal::FanoutSequenceIgnored.count() {
                tracing::warn!(
                    name: "fanout_sequence_ignored",
                    error = &error as &dyn Error,
                    suppressed,
                    "the delivery's fanout sequence header does not parse; it is ignored, as \
                     if absent"
                );
            }
            None
        }
    }
}

/// Records `from`'s malformed input in `posture`, as `refused_malformed`
/// (docs/design/peer-posture.md §6; decision mimid-1wgh.371): in the table
/// and the counter only, since the refusal already logged its own line.
async fn malformed(
    posture: Option<&Arc<crate::peer_posture::PeerPosture>>,
    from: &Domain,
    room_id: Option<&str>,
) {
    if let Some(posture) = posture {
        let kind = mimid_telemetry::peer_deviation::Kind::RefusedMalformed;
        posture.observe(from, kind, kind.class(), room_id).await;
    }
}

/// `POST /catchUp/{roomId}`: the fanout the `From` provider missed
/// (docs/design/mimi-catchup.md §5; INVENTED, NOT FROM SPEC, bead
/// mimid-1wgh.37.104).
#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(
        endpoint = "catchUp",
        room_id = room_id.as_str(),
        peer = tracing::field::Empty,
    )
)]
async fn catch_up(
    State(hub): State<Arc<Hub>>,
    Path(room_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match source_domain(&headers) {
        Some(from) => {
            let result = hub.catch_up(&room_id, &from, &body).await;
            if matches!(result, Err(HubError::InvalidRequest(_))) {
                malformed(Some(hub.posture()), &from, Some(&room_id)).await;
            }
            respond(result)
        }
        None => bad_from(),
    }
}

#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(
        endpoint = "reportAbuse",
        room_id = room_id.as_str(),
        peer = tracing::field::Empty,
    )
)]
async fn report_abuse(
    State(hub): State<Arc<Hub>>,
    Path(room_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match source_domain(&headers) {
        Some(from) => {
            let result = hub.report_abuse(&room_id, &from, &body).await;
            if matches!(result, Err(HubError::InvalidRequest(_))) {
                malformed(Some(hub.posture()), &from, Some(&room_id)).await;
            }
            respond(result)
        }
        None => bad_from(),
    }
}

/// Sends a request for a user of this provider to the hub if its `roomId`
/// is under this provider's domain and to the follower otherwise (decision
/// mimid-1wgh.7.27). Any other request, including one whose `targetUser`
/// names no domain, goes to the hub.
///
/// Routing goes by the `targetUser` domain alone: a URI of this provider
/// that is not a user URI (decision mimid-1wgh.6.76) is routed as local, and
/// [`KeyPackages::serve_key_material`](crate::follower::key_packages::KeyPackages::serve_key_material),
/// which both routes reach, refuses it with `noConsent`.
#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(
        endpoint = "keyMaterial",
        target_user = target_user.as_str(),
        peer = tracing::field::Empty,
    )
)]
async fn key_material(
    State(Roles { hub, follower }): State<Roles>,
    Path(target_user): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(from) = source_domain(&headers) else {
        return bad_from();
    };
    // A peer on the mimi-protocol #190 profile: translate the request to
    // protocol-07 here and the answer back below (bead mimid-1wgh.55.5),
    // keeping its required components (decision mimid-1wgh.355).
    let profile = hub.wire_profile(&from);
    let mut required = Vec::new();
    let body = if !profile.has_extension_fields() {
        body
    } else {
        let plain =
            KeyMaterialRequest::decode(profile, &body[..]).and_then(|(request, extensions)| {
                log_extensions(&extensions);
                required = required_components(&extensions);
                request.tls_serialize_detached()
            });
        match plain {
            Ok(plain) => Bytes::from(plain),
            Err(error) => {
                refused(&error, StatusCode::BAD_REQUEST);
                malformed(Some(hub.posture()), &from, None).await;
                return problem(StatusCode::BAD_REQUEST, "undecodable-request");
            }
        }
    };
    let local_target = identity_domain(target_user.as_bytes()).as_ref() == Some(follower.domain());
    let translate = |answer: Vec<u8>| -> Result<Vec<u8>, HubError> {
        if !profile.has_extension_fields() {
            return Ok(answer);
        }
        // An answer about this provider's own user says when to ask again
        // for an exhausted client (decision mimid-1wgh.356).
        if local_target {
            return crate::retry_hint::hinted(&answer, profile).map_err(HubError::Encode);
        }
        KeyMaterialResponse::transcode(WireProfile::Draft07, profile, &answer)
            .map(|(bytes, _)| bytes)
            .map_err(HubError::Encode)
    };
    if !local_target {
        return respond(
            hub.key_material_requiring(&target_user, &from, &body, &required)
                .await
                .and_then(translate),
        );
    }
    // Decision mimid-1wgh.7.27.
    let request = match KeyMaterialRequest::tls_deserialize_exact(&body[..]) {
        Ok(request) => request,
        Err(error) => {
            refused(&error, StatusCode::BAD_REQUEST);
            malformed(Some(hub.posture()), &from, None).await;
            return problem(StatusCode::BAD_REQUEST, "undecodable-request");
        }
    };
    let room_domain = identity_domain(request.tbs().room_id.as_str().as_bytes());
    if room_domain.as_ref() == Some(hub.domain()) {
        respond(
            hub.key_material_requiring(&target_user, &from, &body, &required)
                .await
                .and_then(translate),
        )
    } else {
        respond_follower(
            follower
                .key_material_requiring(&target_user, &from, &body, &required)
                .await
                .map(|answer| match translate(answer) {
                    Ok(answer) => protocol_body(answer),
                    Err(error) => respond(Err(error)),
                }),
        )
    }
}

#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(
        endpoint = "notify",
        room_id = room_id.as_str(),
        peer = tracing::field::Empty,
    )
)]
async fn notify(
    State(follower): State<Arc<Follower>>,
    Path(room_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match source_domain(&headers) {
        Some(from) => {
            let sequences = match fanout_sequence(&headers) {
                Some(sequences) => sequences,
                None => {
                    malformed(follower.posture(), &from, Some(&room_id)).await;
                    Sequences::NONE
                }
            };
            let accepted = crate::hub::to_completion({
                let (follower, room_id, from) =
                    (Arc::clone(&follower), room_id.clone(), from.clone());
                async move {
                    follower
                        .accept_fanout_sequences(&room_id, &from, &body, sequences)
                        .await
                }
            })
            .await;
            if matches!(
                accepted,
                Err(FollowerError::InvalidRequest(_) | FollowerError::TimestampOutOfRange)
            ) {
                malformed(follower.posture(), &from, Some(&room_id)).await;
            }
            // Decision mimid-1wgh.37.104.9: a delivery that revealed a
            // gap starts a fill, after the answer rather than before it.
            if let Ok(Some(_)) = &accepted {
                follower.spawn_fill(&room_id);
            }
            respond_follower(accepted.map(|_| StatusCode::CREATED.into_response()))
        }
        None => bad_from(),
    }
}

/// protocol-07 §5.10.2 proxyDownload: `200` with the asset as received
/// (its `Content-Type`, or `application/octet-stream`), `403` for a
/// requester that is not a peer or a URL that is not a peer's asset,
/// `404` for this server's own asset URL naming no blob, `502` when the
/// asset provider fails ([`crate::hub::assets`]).
#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(endpoint = "proxyDownload")
)]
async fn proxy_download(
    State(hub): State<Arc<Hub>>,
    Path(download_url): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(from) = source_domain(&headers) else {
        return bad_from();
    };
    match hub.proxy_download(&from, &download_url).await {
        Ok(asset) => (
            [(
                axum::http::header::CONTENT_TYPE,
                asset
                    .content_type
                    .unwrap_or_else(|| "application/octet-stream".to_owned()),
            )],
            asset.body,
        )
            .into_response(),
        Err(error) => respond(Err(error)),
    }
}

/// protocol-07 §5.7 requestConsent: `202` with no body when accepted, `422`
/// for an operation other than `request` or `cancel` (decision
/// mimid-1wgh.7.42), `404` for an unknown target user (decision
/// mimid-1wgh.7.36), and `400` for an undecodable entry or another violation
/// of §5.7 (decision mimid-1wgh.7.37).
#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(
        endpoint = "requestConsent",
        target_domain = target_domain.as_str(),
        peer = tracing::field::Empty,
    )
)]
async fn request_consent(
    State(follower): State<Arc<Follower>>,
    Path(target_domain): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match source_domain(&headers) {
        Some(from) => consent_response(
            follower
                .request_consent(&target_domain, &from, &body)
                .await
                // protocol-07 §5.7; decision mimid-1wgh.7.42
                .map(|()| StatusCode::ACCEPTED.into_response()),
        ),
        None => bad_from(),
    }
}

/// The response to a consent request: a non-peer source is logged as a
/// refused consent entry (decision mimid-1wgh.7.41), everything else as for
/// any follower request.
fn consent_response(result: Result<Response, FollowerError>) -> Response {
    match result {
        // A correct refusal of the source's input: DEBUG, not WARN.
        Err(error @ FollowerError::NotAPeer) => {
            tracing::debug!(error = &error as &dyn Error, "consent refused");
            problem(StatusCode::FORBIDDEN, "not-a-peer")
        }
        other => respond_follower(other),
    }
}

/// protocol-07 §5.7 updateConsent: as [`request_consent`], with the
/// requester as the local user and `grant` or `revoke` as the operations.
#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(
        endpoint = "updateConsent",
        requester_domain = requester_domain.as_str(),
        peer = tracing::field::Empty,
    )
)]
async fn update_consent(
    State(follower): State<Arc<Follower>>,
    Path(requester_domain): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match source_domain(&headers) {
        Some(from) => consent_response(
            follower
                .update_consent(&requester_domain, &from, &body)
                .await
                // protocol-07 §5.7; decision mimid-1wgh.7.42
                .map(|()| StatusCode::ACCEPTED.into_response()),
        ),
        None => bad_from(),
    }
}

/// protocol-07 §5.8 identifierQuery: `200` with an IdentifierResponse body
/// for every decodable request, `400` otherwise (decision mimid-1wgh.7.40).
/// The `From` header must be well-formed but any provider may query.
#[tracing::instrument(
    name = "protocol_request",
    skip_all,
    fields(
        endpoint = "identifierQuery",
        target_domain = domain.as_str(),
        peer = tracing::field::Empty,
    )
)]
async fn identifier_query(
    State(follower): State<Arc<Follower>>,
    Path(domain): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match source_domain(&headers) {
        Some(_) => respond_follower(
            follower
                .identifier_query(&domain, &body)
                .await
                .map(protocol_body),
        ),
        None => bad_from(),
    }
}

/// Parses the source provider's domain from the request's single `From`
/// header, which protocol-07 §4.1 fixes as `mimi@<domain>`, and records it
/// as the current span's `peer`. Whether the domain is the sender's is
/// [`crate::provider_auth::check`]'s to establish, as a layer before this
/// router in the `mimid` binary; here it is only compared with the
/// identities a request names (decision mimid-1wgh.6.9, as revised
/// 2026-12-06). Returns `None` if the header is missing, repeated or
/// malformed.
fn source_domain(headers: &HeaderMap) -> Option<Domain> {
    let domain = from_domain(headers)?;
    Span::current().record("peer", domain.as_str());
    Some(domain)
}

/// The domain of the request's single `From` header, `mimi@<domain>`
/// (protocol-07 §4.1), if it is one.
fn from_domain(headers: &HeaderMap) -> Option<Domain> {
    let mut values = headers.get_all(header::FROM).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let domain = value.to_str().ok()?.strip_prefix(FROM_PREFIX)?;
    Domain::try_from(domain.to_owned()).ok()
}

/// The `400` for a missing or malformed `From` header: a correctly refused
/// request, so logged at DEBUG only.
fn bad_from() -> Response {
    tracing::debug!(
        reason = "missing or malformed From header",
        status = StatusCode::BAD_REQUEST.as_u16(),
        "request refused"
    );
    problem(StatusCode::BAD_REQUEST, "missing-from")
}

/// A protocol result: `200` with an `application/mimi-protocol` body.
/// Logs the component IDs of extensions a peer sent with a request
/// (bead mimid-1wgh.55.5; decision mimid-1wgh.353), and why a dictionary
/// was dropped; mimid acts on none of them yet.
fn log_extensions(extensions: &mimi_protocol::ReceivedExtensions) {
    if !extensions.is_empty() {
        let components: Vec<u16> = extensions
            .dictionary()
            .entries()
            .map(|(id, _)| id)
            .collect();
        let dropped = extensions.dropped();
        tracing::debug!(?components, ?dropped, "request carries extensions");
    }
}

/// The component IDs in a KeyMaterialRequest's required components entry
/// (decision mimid-1wgh.355), or none. A malformed entry is logged and
/// ignored, and the request is served as protocol-07 would serve it.
fn required_components(extensions: &mimi_protocol::ReceivedExtensions) -> Vec<u16> {
    match mimi_protocol::RequiredComponents::from_dictionary(extensions.dictionary()) {
        None => Vec::new(),
        Some(Ok(required)) => required.components().to_vec(),
        Some(Err(error)) => {
            tracing::debug!(
                error = &error as &dyn std::error::Error,
                "request's required components are malformed; ignored"
            );
            Vec::new()
        }
    }
}

fn protocol_body(body: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, PROTOCOL_CONTENT_TYPE)],
        body,
    )
        .into_response()
}

/// Maps a follower result to a response, emitting the failure's one
/// disposition event (see the module documentation).
fn respond_follower(result: Result<Response, FollowerError>) -> Response {
    let error = match result {
        Ok(response) => return response,
        Err(error) => error,
    };
    let (status, kind): (StatusCode, &str) = match &error {
        FollowerError::InvalidRequest(_) | FollowerError::TimestampOutOfRange => {
            (StatusCode::BAD_REQUEST, "undecodable-request")
        }
        FollowerError::InvalidRoomId => (StatusCode::BAD_REQUEST, "invalid-room-id"),
        // protocol-07 §5.7; decision mimid-1wgh.7.42
        FollowerError::ConsentRefused(ConsentViolation::WrongOperation(_)) => {
            (StatusCode::UNPROCESSABLE_ENTITY, "consent-wrong-operation")
        }
        // Decision mimid-1wgh.7.37.
        FollowerError::ConsentRefused(_) => (StatusCode::BAD_REQUEST, "consent-invalid"),
        // Decision mimid-1wgh.7.36.
        FollowerError::UnknownUser => (StatusCode::NOT_FOUND, "unknown-user"),
        // Decision mimid-1wgh.7.40.
        FollowerError::PathNotThisProvider => (StatusCode::BAD_REQUEST, "path-not-this-provider"),
        FollowerError::BodyTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "body-too-large"),
        // Catch-up is this provider asking a hub, never a request
        // arriving here, so no inbound route can produce it. Mapped
        // rather than left to the catch-all so that adding such a route
        // later cannot turn it into a 500 unnoticed.
        FollowerError::Peer(_) => (StatusCode::BAD_GATEWAY, "peer-provider-failed"),
        // Decisions mimid-1wgh.7.4, mimid-1wgh.7.41. A correct refusal of
        // the source's input: DEBUG (it was WARN before bead mimid-bfzm).
        FollowerError::NotAPeer => {
            tracing::debug!(error = &error as &dyn Error, "fanout refused");
            return problem(StatusCode::FORBIDDEN, "not-a-peer");
        }
        FollowerError::NotRoomHub => {
            tracing::debug!(error = &error as &dyn Error, "fanout refused");
            return problem(StatusCode::FORBIDDEN, "not-room-hub");
        }
        FollowerError::NotImplemented(_) => (StatusCode::NOT_IMPLEMENTED, "not-implemented"),
        // Bead mimid-7yn7.10: the inbound keyMaterial rate limit, checked
        // before any KeyPackage is claimed.
        FollowerError::KeyMaterial(KeyMaterialError::RateLimited { retry_after_s }) => {
            tracing::debug!(
                retry_after_s = *retry_after_s,
                "keyMaterial refused by the inbound rate limit"
            );
            return too_many_requests(*retry_after_s);
        }
        FollowerError::Store(_)
        | FollowerError::Encode(_)
        | FollowerError::KeyMaterial(_)
        | FollowerError::Relay(_) => {
            let rejection = RejectionFields::of(&error);
            tracing::error!(
                name: "follower_request_failed",
                error = &error as &dyn Error,
                status = rejection.status,
                response_len = rejection.response_len,
                response_code = rejection.response_code,
                error_description = rejection.error_description,
                "follower request failed"
            );
            return problem(StatusCode::INTERNAL_SERVER_ERROR, "internal-error");
        }
    };
    refused(&error, status);
    problem(status, kind)
}

/// Maps a hub result to a response (decision mimid-1wgh.6.8), emitting the
/// failure's one disposition event (see the module documentation).
fn respond(result: Result<Vec<u8>, HubError>) -> Response {
    let error = match result {
        Ok(body) => return protocol_body(body),
        Err(error) => error,
    };
    let (status, kind): (StatusCode, &str) = match &error {
        // Decision mimid-1wgh.361: logged and counted where it was refused.
        HubError::Busy { retry_after_s } => return too_many_requests(*retry_after_s),
        HubError::NoSuchRoom => (StatusCode::NOT_FOUND, "no-such-room"),
        HubError::InvalidRequest(_) => (StatusCode::BAD_REQUEST, "undecodable-request"),
        HubError::NotImplemented(_) => (StatusCode::NOT_IMPLEMENTED, "not-implemented"),
        // protocol-07 §5.10.2: not an open proxy.
        HubError::AssetRefused(_) => (StatusCode::FORBIDDEN, "asset-refused"),
        // This server's own asset URL, naming no blob (bead mimid-1wgh.14).
        HubError::NoSuchAsset => (StatusCode::NOT_FOUND, "no-such-asset"),
        // The asset provider, not this hub, failed: the request is
        // refused with 502 and logged at DEBUG, since a peer can ask for
        // any URL under its own domain (bounded by the peer map).
        HubError::AssetFetch(_) | HubError::AssetStatus(_) | HubError::AssetTooLarge => {
            (StatusCode::BAD_GATEWAY, "asset-provider-failed")
        }
        // Bead mimid-1wgh.52.2.
        HubError::FieldTooLong(_) => (StatusCode::UNPROCESSABLE_ENTITY, "field-too-long"),
        // Decision mimid-1wgh.81: the room's tree is too large to send.
        HubError::GroupInfoTooLarge { .. } => {
            (StatusCode::UNPROCESSABLE_ENTITY, "group-info-too-large")
        }
        // Decision mimid-1wgh.57.
        HubError::ReportNotAllowed => (StatusCode::FORBIDDEN, "report-not-allowed"),
        // Decision mimid-1wgh.6.65.
        HubError::UnverifiedAbusiveMessage { .. } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "unverified-abusive-message",
        ),
        // Bead mimid-7yn7.10: the local target's rate limit. The
        // follower answers it directly; this is the hub's in-process
        // route to the same KeyPackages.
        HubError::LocalKeyMaterial(source) => {
            if let Some(KeyMaterialError::RateLimited { retry_after_s }) =
                source.downcast_ref::<KeyMaterialError>()
            {
                return too_many_requests(*retry_after_s);
            }
            tracing::error!(
                name: "hub_request_failed",
                error = &error as &dyn Error,
                "hub request failed"
            );
            return problem(StatusCode::INTERNAL_SERVER_ERROR, "internal-error");
        }
        // Decision mimid-1wgh.6.64. The hub could not complete the request
        // it proxied, so this operation failed: ERROR (it was WARN before
        // bead mimid-bfzm).
        HubError::Peer(_) | HubError::InvalidPeerResponse(_) => {
            let rejection = RejectionFields::of(&error);
            // One line per window: a peer that fails every proxied
            // request would otherwise write one per request (bead
            // mimid-hehk.199).
            if let Some(suppressed) = Refusal::PeerProviderFailed.count() {
                tracing::error!(
                    name: "peer_provider_failed",
                    error = &error as &dyn Error,
                    status = rejection.status,
                    response_len = rejection.response_len,
                    response_code = rejection.response_code,
                    error_description = rejection.error_description,
                    suppressed,
                    "peer provider failed"
                );
            }
            return problem(StatusCode::BAD_GATEWAY, "peer-provider-failed");
        }
        _ => {
            tracing::error!(
                name: "hub_request_failed",
                error = &error as &dyn Error,
                "hub request failed"
            );
            return problem(StatusCode::INTERNAL_SERVER_ERROR, "internal-error");
        }
    };
    refused(&error, status);
    problem(status, kind)
}

/// The prefix of the RFC 9457 problem `type` URIs mimid sends: RFC 4151
/// `tag:` URIs, stable and not dereferenced (bead mimid-1wgh.50).
pub const PROBLEM_TYPE_PREFIX: &str = "tag:reviewcommit.com,2026:mimid:problem:";

/// An RFC 9457 `application/problem+json` error response carrying only
/// `type` and `status`. No `title` or `detail`: fixed English text, or a
/// Rust error message, would reach other providers' operators and users
/// (bead mimid-1wgh.50). The reason is logged instead. `kind` is the
/// lowercase-hyphenated tail of the type URI.
pub(crate) fn problem(status: StatusCode, kind: &str) -> Response {
    problem_with(status, kind, &[])
}

/// [`problem`] with extra RFC 9457 members. A member named `type` or
/// `status` is ignored, so an extension cannot restate either.
pub(crate) fn problem_with(
    status: StatusCode,
    kind: &str,
    extra: &[(&str, serde_json::Value)],
) -> Response {
    let mut body = serde_json::Map::new();
    body.insert(
        "type".to_owned(),
        format!("{PROBLEM_TYPE_PREFIX}{kind}").into(),
    );
    body.insert("status".to_owned(), status.as_u16().into());
    for (name, value) in extra {
        if *name != "type" && *name != "status" {
            body.insert((*name).to_owned(), value.clone());
        }
    }
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        serde_json::Value::Object(body).to_string(),
    )
        .into_response()
}

/// The DEBUG event of a request correctly refused with `status` because of
/// `error`. A refusal is the server working as designed, so it is never
/// logged above DEBUG.
fn refused(error: &(dyn Error + 'static), status: StatusCode) {
    tracing::debug!(error, status = status.as_u16(), "request refused");
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;
    use serde_json::{Value, json};

    use super::*;
    use crate::follower::relay::RelayError;
    use crate::peer::{PeerError, rejected_update};
    use mimid_telemetry::logging::testing::lines;

    /// Bead mimid-7yn7.10: the hub's in-process route to a local target
    /// answers a KeyPackages rate limit as 429 with Retry-After too.
    #[test]
    fn local_key_material_rate_limit_is_429_with_retry_after() {
        let response = respond(Err(HubError::LocalKeyMaterial(Box::new(
            KeyMaterialError::RateLimited { retry_after_s: 7 },
        ))));
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .unwrap()
                .to_str()
                .unwrap(),
            "7"
        );
    }

    /// The captured lines at INFO or above.
    fn above_debug(lines: &[Value]) -> Vec<&Value> {
        lines
            .iter()
            .filter(|line| !matches!(line["level"].as_str(), Some("DEBUG" | "TRACE")))
            .collect()
    }

    fn sequence_of(lines: &[&'static str]) -> u64 {
        range_of(lines).first
    }

    fn range_of(lines: &[&'static str]) -> Sequences {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(
                crate::peer::FANOUT_SEQUENCE_HEADER,
                HeaderValue::from_static(line),
            );
        }
        fanout_sequence(&headers).unwrap_or(Sequences::NONE)
    }

    /// The `/notify` handler reads the header as an RFC 9651 Integer,
    /// skipping a parameter it does not know, such as the hash-chain
    /// entry a later hub may send (decision mimid-1wgh.37.104.16), and
    /// reading `last` as a batch's last sequence (decision
    /// mimid-1wgh.363); and a
    /// field that fails, from a bad value or from two lines, reads as
    /// no header at all (decision mimid-1wgh.37.104.19).
    ///
    /// The failure is logged as a WARN with its stable name, once per
    /// window, and every one is counted. The window is process-global,
    /// so this is the only test in this binary that provokes it.
    #[test]
    fn the_notify_sequence_header_is_a_structured_integer() {
        let before = Refusal::FanoutSequenceIgnored.total();
        let captured = lines(|| {
            assert_eq!(sequence_of(&["5"]), 5);
            assert_eq!(sequence_of(&["5;chain=:AAECAw==:"]), 5);
            assert_eq!(sequence_of(&["5; v=2; note=\"x\""]), 5);
            assert_eq!(sequence_of(&[]), 0);
            assert_eq!(sequence_of(&["5", "6"]), 0);
            assert_eq!(sequence_of(&["5.0"]), 0);
            assert_eq!(sequence_of(&["0"]), 0);
            assert_eq!(sequence_of(&["5;Chain=1"]), 0);
            // A batch (decision mimid-1wgh.363).
            let range = |first, last| Sequences { first, last };
            assert_eq!(range_of(&["5;last=9"]), range(5, 9));
            assert_eq!(range_of(&["5;last=5"]), range(5, 5));
            assert_eq!(range_of(&["5;last=3;last=9"]), range(5, 9), "the last wins");
            assert_eq!(range_of(&["5;last=4"]), Sequences::NONE);
            assert_eq!(range_of(&["5;last"]), Sequences::NONE);
        });
        assert_eq!(
            Refusal::FanoutSequenceIgnored.total(),
            before + 6,
            "every failing field counted; an absent one is not a failure"
        );
        let logged = above_debug(&captured);
        assert_eq!(logged.len(), 1, "one line in the window: {captured:#?}");
        assert_eq!(logged[0]["level"], "WARN");
        assert_eq!(logged[0]["event"], "fanout_sequence_ignored");
        assert_eq!(logged[0]["fields"]["suppressed"], 0);
    }

    /// A relayed `/update` that the peer hub answered `400` with an
    /// `UpdateRoomResponse` gives one disposition event, an ERROR with a
    /// stable name, carrying the status, the decoded result code and
    /// `errorDescription`, and the whole source chain.
    #[test]
    fn peer_rejection_is_one_error_event_with_its_evidence() {
        // UpdateRoomResponse notAllowed (protocol-07 §5.3), hand-encoded:
        // responseCode 2, errorDescription of 12 bytes.
        let body = [&[0x02, 0x0c][..], b"epoch closed"].concat();
        let error = FollowerError::Relay(RelayError::Peer(rejected_update(400, body.clone())));
        let mut status = None;
        let captured = lines(|| status = Some(respond_follower(Err(error)).status()));
        assert_eq!(status, Some(StatusCode::INTERNAL_SERVER_ERROR));
        assert_eq!(
            above_debug(&captured),
            [&json!({
                "level": "ERROR",
                "target": "mimid_server::http",
                "event": "follower_request_failed",
                "message": "follower request failed",
                "fields": {
                    "error": "relay failed",
                    "error.sources": ["peer hub request failed", "peer answered 400"],
                    "status": 400,
                    "response_len": body.len(),
                    "response_code": "notAllowed",
                    "error_description": "epoch closed",
                },
            })]
        );
        assert_eq!(captured.len(), 1, "no second event: {captured:#?}");
    }

    /// Every correctly refused request is logged at DEBUG only, so a flood
    /// of them stays out of an INFO log.
    #[test]
    fn refusals_log_only_at_debug() {
        let captured = lines(|| {
            for error in [
                HubError::NoSuchRoom,
                HubError::InvalidRequest(mimi_mls::tls_codec::Error::EndOfStream),
                HubError::NotImplemented("proxyDownload"),
                HubError::UnverifiedAbusiveMessage { index: 0 },
                HubError::ReportNotAllowed,
            ] {
                respond(Err(error));
            }
            for error in [
                FollowerError::InvalidRequest(mimi_mls::tls_codec::Error::EndOfStream),
                FollowerError::TimestampOutOfRange,
                FollowerError::InvalidRoomId,
                FollowerError::ConsentRefused(ConsentViolation::PathNotThisProvider),
                FollowerError::UnknownUser,
                FollowerError::PathNotThisProvider,
                FollowerError::BodyTooLarge,
                FollowerError::NotAPeer,
                FollowerError::NotRoomHub,
                FollowerError::NotImplemented("proxyDownload"),
            ] {
                respond_follower(Err(error));
            }
            consent_response(Err(FollowerError::NotAPeer));
            bad_from();
        });
        assert!(
            captured.len() >= 16,
            "each refusal is logged: {captured:#?}"
        );
        assert_eq!(above_debug(&captured), Vec::<&Value>::new());
    }

    /// A peer failure that is not a rejection has no rejection fields, and
    /// its event still carries the source chain.
    #[test]
    fn peer_failure_without_rejection_has_only_the_chain() {
        let error = HubError::Peer(PeerError::Header);
        let captured = lines(|| {
            assert_eq!(respond(Err(error)).status(), StatusCode::BAD_GATEWAY);
        });
        assert_eq!(
            above_debug(&captured),
            [&json!({
                "level": "ERROR",
                "target": "mimid_server::http",
                "event": "peer_provider_failed",
                "message": "peer provider failed",
                "fields": {
                    "error": "peer provider request failed",
                    "error.sources": ["invalid header value"],
                    "suppressed": 0,
                },
            })]
        );
    }

    fn headers(values: &[&[u8]]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(header::FROM, HeaderValue::from_bytes(value).unwrap());
        }
        headers
    }

    #[test]
    fn protocol_result_is_200_mimi_protocol() {
        let response = respond(Ok(vec![1, 2, 3]));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/mimi-protocol",
            "protocol-07 §10.6"
        );
    }

    #[test]
    fn undecodable_requests_are_400() {
        let error = mimi_mls::tls_codec::Error::EndOfStream;
        let response = respond(Err(HubError::InvalidRequest(error)));
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn internal_errors_are_500() {
        let response = respond(Err(HubError::CorruptHubSecret));
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn from_header_names_the_source_domain() {
        let domain = source_domain(&headers(&[b"mimi@b.example"])).unwrap();
        assert_eq!(domain.as_str(), "b.example");
    }

    #[test]
    fn from_header_must_be_one_mimi_address() {
        for values in [
            &[][..],
            &[&b"mimi@b.example"[..], b"mimi@c.example"],
            &[b"b.example"],
            &[b"admin@b.example"],
            &[b"Mimi@b.example"],
            &[b"mimi@B.example"],
            &[b"mimi@"],
            &[b"mimi@b.example "],
            &[b"<mimi@b.example>"],
            &[b"mimi@b\xff.example"],
        ] {
            assert!(source_domain(&headers(values)).is_none(), "{values:?}");
        }
    }
}
