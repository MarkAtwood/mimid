//! `GET /mimid/state`: what only a running agent knows (bead
//! mimid-1wgh.172.6). INVENTED, NOT FROM SPEC.
//!
//! `mimid-agent <config> dump ...` reads the database, which is every
//! row and every blob but not quite everything: a running agent keeps
//! `State::own_did` and `State::invites` in memory and never saves
//! them, so an offline dump can only name them. This answers them.
//!
//! It is a path on the endpoint the agent already serves and not a
//! listener of its own, so it brings no new authorization boundary with
//! it: the endpoint's `guard` has already checked that the request's
//! Host is a loopback name for the port (or a `[tls] names` entry at
//! the HTTPS listener) and that it carries the local token or an app
//! password, which is the boundary AGENTS.md names for the agent's
//! HTTP. `POST /mimid/did-webvh/log` is the same shape, and came first.
//!
//! It answers with `[jmap] enabled = false` as that route does: the
//! store is there whether or not a JMAP account is.
//!
//! In an agent of several users the agent token is the operator's and no
//! user's, so a CLI command cannot present it to a user route. The CLI's
//! `do`, `dump live` and `dump sync` therefore name a user with `--user`
//! and use the operator's routes, [`OPERATOR_STATE_PATH`],
//! [`OPERATOR_SYNC_PATH`] and [`OPERATOR_DRIVE_PATH`], on the plain
//! loopback listener only. They are behind `http::operator_guard`,
//! which accepts the operator token and refuses an app password, exactly
//! as the `users` endpoint is; the `user` query names the running user
//! whose store the command acts on, and is needed when several run. The
//! user routes above stay for that user's own credential (bead
//! mimid-hehk.192).
//!
//! # Errors of the request functions
//!
//! Every function here that asks the daemon reports the same
//! [`ControlError`], because each is one request over the same path:
//!
//! - [`ControlError::NoAddress`] if no `--at` was given and the
//!   configuration's `listen` is a wildcard or otherwise not an
//!   address a client can reach;
//! - [`ControlError::NotLoopback`] if `at` is not a loopback address,
//!   refused before the token is read, so it is never sent off this
//!   host;
//! - [`ControlError::Token`] if the token file cannot be read;
//! - [`ControlError::Unreachable`] if nothing answers at `at`, which is
//!   what a stopped daemon looks like;
//! - [`ControlError::Refused`] if the daemon answered with a status,
//!   which is where an unknown user, a wrong token and a refused
//!   command all arrive;
//! - [`ControlError::Malformed`] if the answer is not the JSON that
//!   path answers with.
//!
//! The functions below name only what they add to this.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;

use mimid_agent_core::with_causes;
use mimid_agent_store::connections::ConnectionGuard;

use crate::http::{Endpoint, Listener};

/// The path a forced sync is asked for at.
pub const SYNC_PATH: &str = "/mimid/sync";

/// The path this is served at.
pub const STATE_PATH: &str = "/mimid/state";

/// The operator's route to a selected running user's live state, on the
/// plain loopback listener only (`?user=<name>`).
pub const OPERATOR_STATE_PATH: &str = "/mimid/users/state";

/// The operator's route to a forced sync of a selected running user, on
/// the plain loopback listener only (`?user=<name>`).
pub const OPERATOR_SYNC_PATH: &str = "/mimid/users/sync";

/// The operator's route to `do` a command as a selected running user, on
/// the plain loopback listener only (`?user=<name>`).
pub const OPERATOR_DRIVE_PATH: &str = "/mimid/users/do";

/// `GET /mimid/state` (see the module documentation).
pub(crate) async fn get_state(State(endpoint): State<Arc<Endpoint>>) -> Response {
    let state = endpoint.store.state();
    // The two that no dump can see, in full, and a count of each kind
    // of record so that a reader can tell this view against one.
    let invites: Vec<serde_json::Value> = state
        .invites
        .iter()
        .map(|invite| {
            json!({
                "number": invite.number,
                "inviter": invite.inviter,
                "room": invite.room,
                "room_name": invite.room_name,
            })
        })
        .collect();
    Json(json!({
        "live": true,
        "user": state.user,
        "own_did": state.own_did,
        "own_did_keys": state.own_did_keys,
        "invites": invites,
        "rooms": state.rooms().len(),
        "people": state.people().len(),
        "messages": state.messages().len(),
        "bans": state.bans().len(),
        "read_positions": state.read_positions().len(),
        "pending_attachments": state.pending_attachments().len(),
        "tombstones": state.tombstones().len(),
        "next_seq": state.next_seq,
    }))
    .into_response()
}

/// `POST /mimid/sync` (bead mimid-1wgh.172.2.1).
///
/// A sync is the daemon's own work -- it polls, decrypts and writes --
/// so nothing offline can make one happen. It is also how an outbox
/// entry left by a crash is settled: the agent finishes what is pending
/// as part of a sync, which is why there is no separate replay command.
pub(crate) async fn post_sync(State(endpoint): State<Arc<Endpoint>>) -> Response {
    match endpoint.store.sync().await {
        Ok(report) => Json(json!({
            "messages": report.messages,
            "joined": report.joined,
            "pendingInvites": report.pending_invites,
            "signals": report.signals,
            "edits": report.edits,
            "problems": report.problems.len(),
        }))
        .into_response(),
        Err(error) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": with_causes(&error)})),
        )
            .into_response(),
    }
}

/// Which running user an operator's control request names.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectedUser {
    user: Option<String>,
}

/// The endpoint of the running user an operator's control request
/// selects, and a hold on that user's store until the answer is done.
///
/// With no name, the only running user; with several, an error naming
/// `--user`. An unknown or stopped user is not silently replaced by the
/// first one.
fn selected_endpoint(
    listener: &Listener,
    user: Option<&str>,
) -> Result<(Arc<Endpoint>, ConnectionGuard), Box<Response>> {
    let endpoint = match user {
        Some(name) => listener.named_endpoint(name).ok_or_else(|| {
            Box::new(operator_refusal(
                axum::http::StatusCode::NOT_FOUND,
                format!("no running user named {name:?}"),
            ))
        })?,
        None => match listener.only_endpoint() {
            Ok(Some(endpoint)) => endpoint,
            Ok(None) => {
                return Err(Box::new(operator_refusal(
                    axum::http::StatusCode::NOT_FOUND,
                    "no user is running in this agent",
                )));
            }
            Err(count) => {
                return Err(Box::new(operator_refusal(
                    axum::http::StatusCode::BAD_REQUEST,
                    format!("this agent runs {count} users: pass --user <name>"),
                )));
            }
        },
    };
    let Some(held) = endpoint.store.connections().hold() else {
        return Err(Box::new(operator_refusal(
            axum::http::StatusCode::NOT_FOUND,
            "the selected user is stopping",
        )));
    };
    Ok((endpoint, held))
}

/// A refusal of an operator's control request, with its reason.
fn operator_refusal(status: axum::http::StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({"error": message.into()}))).into_response()
}

/// The operator's routes to the running users' live state, forced sync
/// and `do` (bead mimid-hehk.192). They are merged into the `users`
/// endpoint's router, which puts [`crate::http::operator_guard`] in front
/// of them: the operator's token only, on the plain loopback listener,
/// never an app password and never the TLS listener.
pub(crate) fn operator_router(listener: Arc<Listener>) -> Router {
    Router::new()
        .route(OPERATOR_STATE_PATH, get(operator_state))
        .route(OPERATOR_SYNC_PATH, axum::routing::post(operator_sync))
        .route(
            OPERATOR_DRIVE_PATH,
            axum::routing::post(operator_do)
                .layer(DefaultBodyLimit::max(crate::drive::MAX_REQUEST)),
        )
        .with_state(listener)
}

/// `GET /mimid/users/state?user=<name>`.
async fn operator_state(
    State(listener): State<Arc<Listener>>,
    Query(selected): Query<SelectedUser>,
) -> Response {
    let (endpoint, held) = match selected_endpoint(&listener, selected.user.as_deref()) {
        Ok(selected) => selected,
        Err(response) => return *response,
    };
    let response = get_state(State(endpoint)).await;
    drop(held);
    response
}

/// `POST /mimid/users/sync?user=<name>`.
async fn operator_sync(
    State(listener): State<Arc<Listener>>,
    Query(selected): Query<SelectedUser>,
) -> Response {
    let (endpoint, held) = match selected_endpoint(&listener, selected.user.as_deref()) {
        Ok(selected) => selected,
        Err(response) => return *response,
    };
    let response = post_sync(State(endpoint)).await;
    drop(held);
    response
}

/// `POST /mimid/users/do?user=<name>`.
async fn operator_do(
    State(listener): State<Arc<Listener>>,
    Query(selected): Query<SelectedUser>,
    body: Json<crate::drive::Command>,
) -> Response {
    let (endpoint, held) = match selected_endpoint(&listener, selected.user.as_deref()) {
        Ok(selected) => selected,
        Err(response) => return *response,
    };
    let response = crate::drive::post_do(State(endpoint), body).await;
    drop(held);
    response
}

/// Why the live state could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ControlError {
    /// The configuration's `listen` is a wildcard or an unusable
    /// address, so this cannot say where the daemon is.
    #[error("{listen} is not an address a client can reach: pass --at <address>")]
    NoAddress {
        /// What the configuration said.
        listen: String,
    },
    /// `--at` is not a loopback address, so the local token must not be
    /// sent to it.
    #[error("{at} is not a loopback address; the agent token is not sent off this host")]
    NotLoopback {
        /// Where the command was asked to send the token.
        at: std::net::SocketAddr,
    },
    /// The local token could not be read.
    #[error("reading the agent token at {}", .path.display())]
    Token {
        /// The token file.
        path: std::path::PathBuf,
        /// What the system said.
        source: std::io::Error,
    },
    /// The daemon could not be reached.
    #[error("no running agent at {at}: it answers only while the daemon runs")]
    Unreachable {
        /// Where it was asked.
        at: String,
        /// What the client said.
        source: reqwest::Error,
    },
    /// The daemon refused.
    #[error("{at} answered {status}{}", .reason.as_deref().map(|r| format!(": {r}")).unwrap_or_default())]
    Refused {
        /// Where it was asked.
        at: String,
        /// What it answered.
        status: reqwest::StatusCode,
        /// Why, as the answer's `{"error": ...}` said it (or its text,
        /// where it was not that shape), with control characters
        /// escaped and at most [`REASON_CHARS`] of it; `None` for an
        /// empty answer.
        reason: Option<String>,
    },
    /// The daemon's answer lacks what its path answers with.
    #[error("the daemon's answer is malformed")]
    Malformed,
}

/// How much of a refusal's reason [`ControlError::Refused`] keeps: the
/// reasons the daemon gives are a line, and this is printed to a
/// terminal.
pub const REASON_CHARS: usize = 1024;

/// The reason in a refusal's body `text`, fit for a terminal: the
/// `error` string of a JSON object, or else the text itself.
fn reason(text: &str) -> Option<String> {
    let said = match serde_json::from_str::<serde_json::Value>(text) {
        Ok(serde_json::Value::Object(object)) => match object.get("error") {
            Some(serde_json::Value::String(error)) => error.clone(),
            _ => text.to_owned(),
        },
        _ => text.to_owned(),
    };
    let said = said.trim();
    if said.is_empty() {
        return None;
    }
    // The reason can carry a hub's or a peer's words, so a control
    // character is shown escaped and not sent to the terminal.
    let mut shown = String::new();
    for c in said.chars().take(REASON_CHARS) {
        if c.is_control() {
            shown.extend(c.escape_default());
        } else {
            shown.push(c);
        }
    }
    Some(shown)
}

/// Asks the daemon at `at` to sync now, authorised by the token in
/// `state_dir`.
///
/// # Errors
///
/// Those shared by this module's requests (see the module's
/// `# Errors of the request functions`).
pub async fn sync(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
) -> Result<serde_json::Value, ControlError> {
    post(at, state_dir, SYNC_PATH, None).await
}

/// Asks the operator's endpoint of the daemon at `at` to sync the user
/// `user` names now, authorised by the operator's token in `state_dir`;
/// with no name, the only user the daemon runs.
///
/// # Errors
///
/// Those shared by this module's requests (see the module's
/// `# Errors of the request functions`). `user` is the operator
/// endpoint's query, so a name no running user has comes back as
/// [`ControlError::Refused`], not as an error of its own.
pub async fn sync_for(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    user: Option<&str>,
) -> Result<serde_json::Value, ControlError> {
    with_as(at, state_dir, OPERATOR_SYNC_PATH, true, None, user).await
}

/// A POST of the JSON `body` to `path` of the daemon at `at`, with the
/// local token in `state_dir`: its JSON answer.
///
/// # Errors
///
/// Those shared by this module's requests (see the module's
/// `# Errors of the request functions`).
pub(crate) async fn post_json(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    path: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, ControlError> {
    post(at, state_dir, path, Some(body)).await
}

/// A GET of `path` of the daemon at `at`, with the local token in
/// `state_dir`: its JSON answer.
///
/// # Errors
///
/// Those shared by this module's requests (see the module's
/// `# Errors of the request functions`).
pub(crate) async fn get_json(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    path: &str,
) -> Result<serde_json::Value, ControlError> {
    ask(at, state_dir, path, false).await
}

/// A POST of `body` to `path`, as [`ask`] does a GET.
async fn post(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value, ControlError> {
    with(at, state_dir, path, true, body).await
}

/// Posts `body` to the driving path of the daemon at `at` (bead
/// mimid-1wgh.176).
///
/// # Errors
///
/// Those shared by this module's requests (see the module's
/// `# Errors of the request functions`).
pub async fn drive(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    body: &serde_json::Value,
) -> Result<serde_json::Value, ControlError> {
    post(at, state_dir, crate::drive::DRIVE_PATH, Some(body)).await
}

/// `body` as a `do` command for the user `user` names, through the
/// daemon's operator endpoint and its operator's token; with no name,
/// the only user the daemon runs.
///
/// # Errors
///
/// Those shared by this module's requests (see the module's
/// `# Errors of the request functions`). `user` is the operator
/// endpoint's query, so a name no running user has comes back as
/// [`ControlError::Refused`], not as an error of its own.
pub async fn drive_for(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    user: Option<&str>,
    body: &serde_json::Value,
) -> Result<serde_json::Value, ControlError> {
    with_as(at, state_dir, OPERATOR_DRIVE_PATH, true, Some(body), user).await
}

/// The live state of the daemon at `at`, authorised by the token in
/// `state_dir`.
///
/// # Errors
///
/// Those shared by this module's requests (see the module's
/// `# Errors of the request functions`).
pub async fn fetch(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
) -> Result<serde_json::Value, ControlError> {
    ask(at, state_dir, STATE_PATH, false).await
}

/// The live state of the user `user` names, from the daemon's operator
/// endpoint with the operator's token in `state_dir`; with no name, the
/// only user the daemon runs.
///
/// # Errors
///
/// Those shared by this module's requests (see the module's
/// `# Errors of the request functions`). `user` is the operator
/// endpoint's query, so a name no running user has comes back as
/// [`ControlError::Refused`], not as an error of its own.
pub async fn fetch_for(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    user: Option<&str>,
) -> Result<serde_json::Value, ControlError> {
    with_as(at, state_dir, OPERATOR_STATE_PATH, false, None, user).await
}

/// `path` at `at`, as a GET, with the local token.
async fn ask(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    path: &str,
    post: bool,
) -> Result<serde_json::Value, ControlError> {
    with(at, state_dir, path, post, None).await
}

/// `path` at `at`, as a POST when `post`, with `body` if any and the
/// local token.
async fn with(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    path: &str,
    post: bool,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value, ControlError> {
    with_as(at, state_dir, path, post, body, None).await
}

/// [`with`], with `user` naming the user for the operator's endpoint as
/// its one `user` query parameter.
async fn with_as(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    path: &str,
    post: bool,
    body: Option<&serde_json::Value>,
    user: Option<&str>,
) -> Result<serde_json::Value, ControlError> {
    if !at.ip().is_loopback() {
        return Err(ControlError::NotLoopback { at });
    }
    let token_file = state_dir.join(crate::token::TOKEN_FILE);
    let token =
        crate::token::read_configured_token(&token_file).map_err(|source| ControlError::Token {
            path: token_file.clone(),
            source,
        })?;
    // Connect to the address asked for, but present a loopback name the
    // daemon's Host check accepts (bead mimid-hehk.192): --at 127.0.0.2
    // reaches that address, while the Host stays 127.0.0.1.
    let destination = if at.is_ipv6() {
        format!("[{}]:{}", at.ip(), at.port())
    } else {
        format!("{}:{}", at.ip(), at.port())
    };
    let host = if at.is_ipv6() {
        format!("[::1]:{}", at.port())
    } else {
        format!("127.0.0.1:{}", at.port())
    };
    let mut url = format!("http://{destination}{path}");
    if let Some(user) = user {
        let separator = if url.contains('?') { '&' } else { '?' };
        url.push(separator);
        url.push_str("user=");
        url.push_str(&query_component(user));
    }
    // No proxy: the address is loopback, and the token must not leave
    // the host (bead mimid-hehk.56).
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|source| ControlError::Unreachable {
            at: host.clone(),
            source,
        })?;
    let request = if post {
        client.post(&url)
    } else {
        client.get(&url)
    };
    // The endpoint's extractor wants the type, not just the bytes.
    let request = match body {
        Some(body) => request
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string()),
        None => request,
    };
    let answer = request
        .header(reqwest::header::HOST, &host)
        .bearer_auth(token.trim())
        .send()
        .await
        .map_err(|source| ControlError::Unreachable {
            at: host.clone(),
            source,
        })?;
    let status = answer.status();
    let text = answer
        .text()
        .await
        .map_err(|source| ControlError::Unreachable {
            at: host.clone(),
            source,
        })?;
    if !status.is_success() {
        return Err(ControlError::Refused {
            at: host,
            status,
            reason: reason(&text),
        });
    }
    serde_json::from_str(&text).map_err(|_| ControlError::Refused {
        at: host,
        status,
        reason: Some("the answer is not JSON".to_owned()),
    })
}

/// `text` as one query parameter's value: the unreserved octets as they
/// are and every other octet `%XX`.
fn query_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_is_the_error_string_or_the_text() {
        assert_eq!(
            reason(r#"{"error": "no room called nowhere"}"#).as_deref(),
            Some("no room called nowhere")
        );
        // Not the expected shape: the text, as it came.
        assert_eq!(
            reason(r#"{"error": 7}"#).as_deref(),
            Some(r#"{"error": 7}"#)
        );
        assert_eq!(reason("Unauthorized\n").as_deref(), Some("Unauthorized"));
        assert_eq!(reason(""), None);
        assert_eq!(reason(r#"{"error": "  "}"#), None);
    }

    #[test]
    fn a_reason_reaches_the_terminal_escaped_and_bounded() {
        let hostile = json!({"error": "a\u{1b}[2Jb\u{0}c"}).to_string();
        let shown = reason(&hostile).unwrap();
        assert_eq!(shown, r"a\u{1b}[2Jb\u{0}c");
        let long = json!({"error": "x".repeat(REASON_CHARS + 1)}).to_string();
        assert_eq!(reason(&long).unwrap().chars().count(), REASON_CHARS);
        let at = json!({"error": "x".repeat(REASON_CHARS)}).to_string();
        assert_eq!(reason(&at).unwrap().chars().count(), REASON_CHARS);
    }

    #[test]
    fn a_user_name_is_one_query_value() {
        assert_eq!(query_component("alice"), "alice");
        assert_eq!(query_component("a&b = é"), "a%26b%20%3D%20%C3%A9");
    }

    /// Bead mimid-hehk.192: `--at` names the loopback address to connect
    /// to, while the Host stays a name the endpoint's Host check accepts.
    #[tokio::test]
    async fn a_loopback_at_address_is_used_with_a_canonical_host() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let alias: std::net::SocketAddr = "127.0.0.2:0".parse().unwrap();
        let on_alias = tokio::net::TcpListener::bind(alias).await.unwrap();
        let alias = on_alias.local_addr().unwrap();
        let port = alias.port();
        let canonical: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
        let on_canonical = tokio::net::TcpListener::bind(canonical).await.unwrap();
        let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        for (which, listener) in [("alias", on_alias), ("canonical", on_canonical)] {
            let seen_tx = seen_tx.clone();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let read = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..read]).into_owned();
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await
                    .unwrap();
                let _ = seen_tx.send((which, request));
            });
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(crate::token::TOKEN_FILE),
            "control-test-token",
        )
        .unwrap();
        let answer = fetch(alias, dir.path()).await.unwrap();
        assert_eq!(answer, json!({}));
        let (which, request) = seen.recv().await.unwrap();
        assert_eq!(which, "alias", "{request}");
        assert!(
            request
                .lines()
                .any(|line| line.eq_ignore_ascii_case(&format!("Host: 127.0.0.1:{port}"))),
            "{request}"
        );
        assert!(
            seen.try_recv().is_err(),
            "both loopback addresses were used"
        );
    }
}
