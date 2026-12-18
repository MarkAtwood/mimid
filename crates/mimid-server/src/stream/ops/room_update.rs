//! `Update` (docs/design/binary-live-stream.md §8.5; bead
//! mimid-1wgh.12.6).
//!
//! It carries `room` and `request`, an UpdateRequest (protocol-07 §5.3).
//! It is `invalidArguments` if `request` does not decode, if it is an
//! external Commit whose UpdatePath credential is not the account's user,
//! or if no Chat of the account is bound to the room and the request is
//! not an external Commit (bead mimid-1wgh.12.46: an account joins a room
//! it is not in by external Commit; when the hub accepts it the follower
//! binds the account's Chat). The request goes through the follower's
//! relay ([`Follower::relay_update`]), in-process when this server is the
//! hub, which on success stores the account's own handshake in the room's
//! log (decision mimid-1wgh.7.30), so the account's other clients and the
//! room's other local users receive it.
//!
//! The answer is the UpdateRoomResponse and, on success, the ids of the
//! Messages stored for the handshake in the account (findings log F18).

use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::{HandshakeBundle, UpdateRequest, UpdateResult, UpdateRoomResponse};
use sha2::{Digest, Sha256};

use super::room_common::{
    check_mls_object, has_bound_chat, invalid, relay_error, require_room_uri, server_fail,
};
use crate::follower::Follower;
use crate::store::{ClientBinding, Store};
use crate::stream::OpError;
use crate::stream::auth::Account;

const METHOD: &str = "Room/update";

/// `Room/update` of `room_id` with the UpdateRequest `request`, as both
/// bindings call it: every check, the relay, the hub's response, and on
/// success the ids of the Messages stored for the handshake in the
/// account (findings log F18).
///
/// # Errors
///
/// The operation's `invalidArguments`, `serverUnavailable` and `serverFail`.
pub(crate) async fn update_core(
    follower: &Follower,
    store: &Store,
    caller: &Account,
    room_id: &str,
    request: &[u8],
) -> Result<(UpdateRoomResponse, Vec<String>), OpError> {
    check_mls_object(METHOD, "request", request)?;
    require_room_uri(METHOD, room_id)?;
    let decoded = UpdateRequest::tls_deserialize_exact(request)
        .map_err(|_| invalid(METHOD, "request is not an UpdateRequest"))?;
    // An external Commit must join as the account's own user, whether or
    // not the account is in the room: its leaf key is bound to no
    // KeyPackage the account published, so this is the only check that it
    // is the account's (bead mimid-1wgh.12.46).
    let joiner = match &decoded.bundle {
        HandshakeBundle::Commit {
            proposal_or_commit, ..
        } => proposal_or_commit.external_commit_identity(),
        HandshakeBundle::Proposal { .. } => None,
    };
    if let Some(identity) = joiner
        && identity != caller.user().as_str().as_bytes()
    {
        return Err(invalid(
            METHOD,
            "the external Commit joins a user other than this account's",
        ));
    }
    // binary-live-stream.md §8.5 (bead mimid-e64f.22): an
    // external Commit binds its signature key once the hub accepts it; a
    // key of another account is refused, and so is a new key past
    // maxClients, before anything is submitted.
    let joining_key = match &decoded.bundle {
        HandshakeBundle::Commit {
            proposal_or_commit, ..
        } if joiner.is_some() => proposal_or_commit.external_commit_signature_key(),
        _ => None,
    };
    if let (Some(key_packages), Some(key)) = (follower.key_packages(), joining_key) {
        match key_packages
            .check_external_join(caller.user(), key)
            .await
            .map_err(|e| {
                server_fail(
                    METHOD,
                    caller.user().as_str(),
                    caller.account_id(),
                    room_id,
                    &e,
                )
            })? {
            Ok(()) => {}
            Err(ClientBinding::OtherUser) => {
                return Err(invalid(
                    METHOD,
                    "the external Commit's signature key is bound to another account",
                ));
            }
            Err(_) => {
                tracing::debug!(
                    method = METHOD,
                    "an external Commit past maxClients refused"
                );
                let mut forbidden = OpError::forbidden();
                forbidden.description = Some(
                    "maxClients signature keys are already bound to this account, \
                     and the external Commit's key is not one of them"
                        .to_owned(),
                );
                return Err(forbidden);
            }
        }
    }
    // Without a bound Chat only an external Commit is allowed; when the hub
    // accepts it the follower makes the account a member and binds the
    // Chat (Follower::relay_update).
    if joiner.is_none() && !has_bound_chat(METHOD, store, caller, room_id).await? {
        return Err(invalid(
            METHOD,
            "no Chat of this account is bound to roomId",
        ));
    }
    let response = follower
        .relay_update(caller.user(), room_id, request)
        .await
        .map_err(|error| {
            relay_error(
                METHOD,
                caller.user().as_str(),
                caller.account_id(),
                room_id,
                error,
            )
        })?;
    let response = UpdateRoomResponse::tls_deserialize_exact(&response[..]).map_err(|e| {
        server_fail(
            METHOD,
            caller.user().as_str(),
            caller.account_id(),
            room_id,
            &e,
        )
    })?;
    if let (UpdateResult::Success { .. }, Some(key_packages), Some(key)) =
        (&response.result, follower.key_packages(), joining_key)
    {
        let bound = key_packages
            .bind_external(caller.user(), key)
            .await
            .map_err(|e| {
                server_fail(
                    METHOD,
                    caller.user().as_str(),
                    caller.account_id(),
                    room_id,
                    &e,
                )
            })?;
        if !matches!(bound, ClientBinding::Bound | ClientBinding::AlreadyBound) {
            // A race with another binding since the check: the hub has
            // the Commit, so the client is in the room unbound.
            tracing::warn!(
                name: "client_not_bound",
                method = METHOD,
                outcome = ?bound,
                "an accepted external Commit's signature key could not be bound"
            );
        }
    }
    // Clean-room finding C6: a Commit the hub accepted is activity of the
    // client whose key is in its UpdatePath leaf.
    if let (UpdateResult::Success { .. }, Some(key_packages)) =
        (&response.result, follower.key_packages())
        && let HandshakeBundle::Commit {
            proposal_or_commit, ..
        } = &decoded.bundle
        && let Some(key) = proposal_or_commit.commit_path_signature_key()
    {
        key_packages
            .record_activity(caller.user(), key)
            .await
            .map_err(|e| {
                server_fail(
                    METHOD,
                    caller.user().as_str(),
                    caller.account_id(),
                    room_id,
                    &e,
                )
            })?;
    }
    let message_ids = match response.result {
        UpdateResult::Success { .. } => {
            let handshake = match &decoded.bundle {
                HandshakeBundle::Commit {
                    proposal_or_commit, ..
                }
                | HandshakeBundle::Proposal {
                    proposal_or_commit, ..
                } => proposal_or_commit,
            };
            let hash = Sha256::digest(handshake.as_bytes()).into();
            store
                .projection_accepted_ids(caller.user().as_str(), room_id, &hash)
                .await
                .map_err(|e| {
                    server_fail(
                        METHOD,
                        caller.user().as_str(),
                        caller.account_id(),
                        room_id,
                        &e,
                    )
                })?
        }
        _ => Vec::new(),
    };
    Ok((response, message_ids))
}
