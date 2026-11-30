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

use crate::http::Endpoint;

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
    #[error("{at} answered {status}")]
    Refused {
        /// Where it was asked.
        at: String,
        /// What it answered.
        status: reqwest::StatusCode,
    },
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
    let path = state_dir.join(crate::token::TOKEN_FILE);
    let token = std::fs::read_to_string(&path).map_err(|source| ControlError::Token {
        path: path.clone(),
        source,
    })?;
    // Loopback by name, because the Host check wants a loopback name for
    // the port and an address literal of ::1 is written differently.
    let host = if at.is_ipv6() {
        format!("[::1]:{}", at.port())
    } else {
        format!("127.0.0.1:{}", at.port())
    };
    let url = format!("http://{host}{STATE_PATH}");
    let answer = reqwest::Client::new()
        .get(&url)
        .bearer_auth(token.trim())
        .send()
        .await
        .map_err(|source| ControlError::Unreachable {
            at: host.clone(),
            source,
        })?;
    let status = answer.status();
    if !status.is_success() {
        return Err(ControlError::Refused { at: host, status });
    }
    let text = answer
        .text()
        .await
        .map_err(|source| ControlError::Unreachable {
            at: host.clone(),
            source,
        })?;
    serde_json::from_str(&text).map_err(|_| ControlError::Refused { at: host, status })
}
