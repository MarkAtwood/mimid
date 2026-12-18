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

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use mimid_agent_core::with_causes;

use crate::http::Endpoint;

/// The path a forced sync is asked for at.
pub const SYNC_PATH: &str = "/mimid/sync";

/// The path this is served at.
pub const STATE_PATH: &str = "/mimid/state";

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
        "invites": invites,
        "rooms": state.rooms.len(),
        "people": state.people.len(),
        "messages": state.messages.len(),
        "bans": state.bans.len(),
        "read_positions": state.read_positions.len(),
        "pending_attachments": state.pending_attachments.len(),
        "tombstones": state.tombstones.len(),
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
/// [`ControlError`].
pub async fn sync(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
) -> Result<serde_json::Value, ControlError> {
    post(at, state_dir, SYNC_PATH, None).await
}

/// A POST of the JSON `body` to `path` of the daemon at `at`, with the
/// local token in `state_dir`: its JSON answer.
///
/// # Errors
///
/// [`ControlError`].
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
/// [`ControlError`].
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
/// [`ControlError`].
pub async fn drive(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
    body: &serde_json::Value,
) -> Result<serde_json::Value, ControlError> {
    post(at, state_dir, crate::drive::DRIVE_PATH, Some(body)).await
}

/// The live state of the daemon at `at`, authorised by the token in
/// `state_dir`.
///
/// # Errors
///
/// [`ControlError`].
pub async fn fetch(
    at: std::net::SocketAddr,
    state_dir: &std::path::Path,
) -> Result<serde_json::Value, ControlError> {
    ask(at, state_dir, STATE_PATH, false).await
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
    let token_file = state_dir.join(crate::token::TOKEN_FILE);
    let token =
        crate::token::read_configured_token(&token_file).map_err(|source| ControlError::Token {
            path: token_file.clone(),
            source,
        })?;
    // Loopback by name, because the Host check wants a loopback name for
    // the port and an address literal of ::1 is written differently.
    let host = if at.is_ipv6() {
        format!("[::1]:{}", at.port())
    } else {
        format!("127.0.0.1:{}", at.port())
    };
    let url = format!("http://{host}{path}");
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
}
