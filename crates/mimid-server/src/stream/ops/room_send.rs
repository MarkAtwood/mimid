//! `Send` (docs/design/binary-live-stream.md §8.6; bead
//! mimid-1wgh.12.7).
//!
//! It carries `room` and `message`, an MLSMessage of wire format
//! PrivateMessage. It is `invalidArguments` if `message` does not decode
//! as one or no Chat of the account is bound to the room. The server
//! wraps it in a SubmitMessageRequest with `sendingUri` the account's
//! user (protocol-07 §5.4) and relays it
//! ([`Follower::relay_submit_message`]), in-process when this server is
//! the hub; on acceptance the message is stored in the room's log
//! (decision mimid-1wgh.7.30).
//!
//! `silent` (jmap-chat-spec 43ee02c) lets the server skip push
//! notifications for the Messages it stores for the message. mimid has no
//! push notifications to skip: a subscription's `Deliver` is how a client
//! syncs, so it is sent for a silent message too, and the flag has no
//! effect. It does not reach the hub: protocol-07's SubmitMessageRequest
//! has no place for it.
//!
//! The answer is the SubmitMessageResponse's result and, for an accepted
//! message, the hub's Frank when it franked the message (findings log
//! F3), and the ids of the Messages stored for it in the account
//! (findings log F18).

use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::MLSMessage;
use mimi_protocol::{
    IdentifierUri, Protocol, SubmitMessageRequest, SubmitMessageResponse, SubmitResult,
};
use sha2::{Digest, Sha256};

use super::room_common::{check_mls_object, invalid, relay_error, require_chat, server_fail};
use crate::follower::Follower;
use crate::store::Store;
use crate::stream::OpError;
use crate::stream::auth::Account;

const METHOD: &str = "Room/send";

/// What `Room/send` did.
pub(crate) struct SendOutcome {
    /// The hub's answer, frank included.
    pub(crate) result: SubmitResult,
    /// When the hub accepted: the ids of the Messages stored for the
    /// message in the account (findings log F18).
    pub(crate) message_ids: Vec<String>,
}

/// `Room/send` of the MLSMessage `message` to `room_id` for `caller`: every
/// check, the relay, the hub's SubmitResult, frank included, and the ids
/// of the Messages stored for an accepted message. `silent` would skip
/// push notifications; mimid has none (module documentation).
///
/// # Errors
///
/// The operation's `invalidArguments`, `serverUnavailable` and `serverFail`.
pub(crate) async fn send_core(
    follower: &Follower,
    store: &Store,
    caller: &Account,
    room_id: &str,
    message: &[u8],
    silent: bool,
) -> Result<SendOutcome, OpError> {
    if silent {
        // Nothing to skip: the EventSource StateChange goes out, as the
        // client needs it to sync.
        tracing::debug!(method = METHOD, "a silent message; mimid sends no push");
    }
    check_mls_object(METHOD, "message", message)?;
    require_chat(METHOD, store, caller, room_id, true).await?;
    let app_message = MLSMessage::tls_deserialize_exact(message)
        .map_err(|_| invalid(METHOD, "message is not an MLSMessage"))?;
    let sending_uri = IdentifierUri::new(caller.user().as_str())
        .map_err(|_| invalid(METHOD, "this account's user URI is not an IdentifierUri"))?;
    let request = SubmitMessageRequest {
        protocol: Protocol::Mls10,
        app_message,
        sending_uri,
    };
    // protocol-07 §5.4: a PrivateMessage of content type application; the
    // request's own check refuses anything else when it is decoded.
    let request = request
        .tls_serialize_detached()
        .map_err(|_| invalid(METHOD, "message is not a PrivateMessage"))?;
    SubmitMessageRequest::tls_deserialize_exact(&request[..])
        .map_err(|_| invalid(METHOD, "message is not a PrivateMessage"))?;
    let response = follower
        .relay_submit_message(caller.user(), room_id, &request)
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
    let response = SubmitMessageResponse::tls_deserialize_exact(&response[..]).map_err(|e| {
        server_fail(
            METHOD,
            caller.user().as_str(),
            caller.account_id(),
            room_id,
            &e,
        )
    })?;
    let message_ids = match response.result {
        SubmitResult::Accepted { .. } => store
            .projection_accepted_ids(
                caller.user().as_str(),
                room_id,
                &Sha256::digest(message).into(),
            )
            .await
            .map_err(|e| {
                server_fail(
                    METHOD,
                    caller.user().as_str(),
                    caller.account_id(),
                    room_id,
                    &e,
                )
            })?,
        _ => Vec::new(),
    };
    Ok(SendOutcome {
        result: response.result,
        message_ids,
    })
}
