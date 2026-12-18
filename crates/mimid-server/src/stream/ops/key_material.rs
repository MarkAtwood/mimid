//! `FetchKeyMaterial` (docs/design/binary-live-stream.md §9.5; bead
//! mimid-1wgh.12.5).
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
//! 5xx, is `serverUnavailable`; one that answers with 429 is
//! `rateLimited`, with its `Retry-After` delay or the default (bead
//! mimid-1014); one that answers with another 4xx is `invalidArguments`
//! (decision JM-6).
//!
//! The answer is the whole KeyMaterialResponse exactly as the provider
//! answered (findings log F5).
//!
//! An account that calls it more often than the server's limit allows
//! gets `rateLimited` with `retryAfter`, before anything is checked or
//! relayed (docs/design/binary-live-stream.md §5.6 and §15, "A provider
//! SHOULD rate-limit key material requests per requester";
//! [`crate::stream::rate`]; bead mimid-e64f.21).

use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::KeyMaterialRequest;

use crate::follower::key_packages::KeyMaterialError;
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

fn server_fail(
    caller: &Account,
    room_id: &str,
    error: &(dyn std::error::Error + 'static),
) -> OpError {
    tracing::error!(
        name: "key_material_failed",
        account_id = caller.account_id(),
        user = %caller.user().as_str(),
        room_id = %room_id,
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
        .map_err(|e| server_fail(caller, room_id, &e))?;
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
        // broken directory is serverUnavailable. A 429 is rateLimited, as
        // for the other relayed operations (bead mimid-1014).
        Err(FollowerError::Relay(
            RelayError::Peer(error) | RelayError::Hub(crate::hub::HubError::Peer(error)),
        )) => {
            if let Some(limited) = super::room_common::peer_rate_limited(&error) {
                return Err(limited);
            }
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
        // Bead mimid-7yn7.10: a KeyPackages rate limit from the hub's
        // in-process route is a rate limit, not a server fault. The
        // provider's own domain is not charged now (bead
        // mimid-7yn7.10.1), so the usual local request does not take this
        // arm, but another LocalKeyMaterial implementation can.
        Err(FollowerError::Relay(RelayError::Hub(crate::hub::HubError::LocalKeyMaterial(
            error,
        )))) => {
            if let Some(KeyMaterialError::RateLimited { retry_after_s }) =
                error.downcast_ref::<KeyMaterialError>()
            {
                return Err(OpError::rate_limited(*retry_after_s));
            }
            Err(server_fail(
                caller,
                room_id,
                &crate::hub::HubError::LocalKeyMaterial(error),
            ))
        }
        Err(FollowerError::Relay(
            error @ (RelayError::WrongIdentity { .. }
            | RelayError::InvalidRoomId
            | RelayError::InvalidRequest(_)),
        )) => Err(invalid(&format!(
            "the request is not valid for this room: {}",
            crate::stream::error_chain(&error)
        ))),
        Err(error) => Err(server_fail(caller, room_id, &error)),
    }
}
