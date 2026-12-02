//! `FetchKeyMaterial` (draft-atwood-jmap-chat-mimi-00 §KeyMaterial/fetch;
//! bead mimid-1wgh.12.5).
//!
//! It carries `room` and `request`, a KeyMaterialRequest (protocol-07
//! §5.2) the client signed. It is `invalidArguments` if `request` does
//! not decode, if its `requestingUser` is not the account's user, if its
//! `roomId` is not `room`, or if no Chat of the account is bound to that
//! room.
//!
//! Otherwise the request goes through the follower's relay
//! ([`Follower::relay_key_material`](crate::follower::Follower::relay_key_material)):
//! to this server's hub in-process when it hosts the room, which serves a
//! local target user from the KeyPackage store and asks the target
//! provider otherwise; to the room's hub when another provider hosts it,
//! even for a local target, so that hub sees the request it will forward
//! the Welcome for. A provider that cannot be reached, or answers with a
//! 5xx, is `serverUnavailable`; one that answers with a 4xx is
//! `invalidArguments` (decision JM-6).
//!
//! The answer is the whole KeyMaterialResponse exactly as the provider
//! answered (findings log F5).
//!
//! An account that calls it more often than the server's limit allows
//! gets `rateLimited` with `retryAfter`, before anything is checked or
//! relayed (draft-atwood-jmap-chat-mimi-00 §capability and §Security
//! Considerations, "Servers SHOULD rate-limit key material requests per
//! requester"; [`crate::stream::rate`]; bead mimid-e64f.21).

use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::KeyMaterialRequest;

use crate::follower::relay::RelayError;
use crate::follower::{Follower, FollowerError};
use crate::peer::PeerError;
use crate::store::Store;
use crate::stream::OpError;
use crate::stream::auth::Account;
use crate::stream::rate::RateLimiter;

fn invalid(why: &str) -> OpError {
    OpError::invalid_arguments(why)
}

fn server_fail(error: &(dyn std::error::Error + 'static)) -> OpError {
    tracing::error!(
        name: "key_material_failed",
        error,
        "KeyMaterial/fetch failed"
    );
    OpError::server_fail("internal error")
}

/// `KeyMaterial/fetch` of the KeyMaterialRequest `request` for `room_id`,
/// with every check, the relay, and the
/// KeyMaterialResponse as received.
///
/// # Errors
///
/// The operation's `invalidArguments`, `serverUnavailable` and `serverFail`.
pub(crate) async fn fetch_core(
    follower: &Follower,
    store: &Store,
    limiter: Option<&RateLimiter>,
    caller: &Account,
    room_id: &str,
    request: &[u8],
) -> Result<Vec<u8>, OpError> {
    if let Some(limiter) = limiter {
        limiter.check("KeyMaterial/fetch", caller.account_id())?;
    }
    super::room_common::check_mls_object("KeyMaterial/fetch", "request", request)?;
    let decoded = KeyMaterialRequest::tls_deserialize_exact(request)
        .map_err(|_| invalid("request is not a KeyMaterialRequest"))?;
    let tbs = decoded.tbs();
    if tbs.requesting_user.as_str() != caller.user().as_str() {
        return Err(invalid("requestingUser is not this account's user"));
    }
    if tbs.room_id.as_str() != room_id {
        return Err(invalid("the request's roomId is not roomId"));
    }
    let (_, chats) = store
        .projection_chats(caller.user().as_str())
        .await
        .map_err(|e| server_fail(&e))?;
    if !chats
        .iter()
        .any(|chat| chat.room_id == *room_id && chat.bound)
    {
        return Err(invalid("no Chat of this account is bound to roomId"));
    }
    match follower.relay_key_material(caller.user(), request).await {
        Ok(response) => Ok(response),
        // A provider asked for the material: the room's hub (this server
        // relays) or the target's provider (this server is the hub).
        // Decision JM-6: a 4xx is invalidArguments; no answer, a 5xx or a
        // broken directory is serverUnavailable.
        Err(FollowerError::Relay(
            RelayError::Peer(error) | RelayError::Hub(crate::hub::HubError::Peer(error)),
        )) => {
            tracing::debug!(
                error = &error as &dyn std::error::Error,
                "KeyMaterial/fetch: the provider did not answer the request"
            );
            Err(match error {
                PeerError::Rejected { status, .. } if (400..500).contains(&status) => {
                    invalid(&format!("the provider refused the request (HTTP {status})"))
                }
                _ => super::room_common::unavailable(&error),
            })
        }
        Err(FollowerError::Relay(
            error @ (RelayError::WrongIdentity { .. }
            | RelayError::InvalidRoomId
            | RelayError::InvalidRequest(_)),
        )) => Err(invalid(&format!(
            "the request is not valid for this room: {}",
            crate::stream::error_chain(&error)
        ))),
        Err(error) => Err(server_fail(&error)),
    }
}
