//! `FetchGroupInfo` (docs/design/binary-live-stream.md §8.9; bead
//! mimid-1wgh.12.8).
//!
//! It carries `room` and `request`, a GroupInfoRequest (protocol-07 §5.6)
//! the client signed. It is `invalidArguments` if `request` does not
//! decode, if `room` is not a MIMI room URI, or if the room's hub hosts
//! no such room. The account need not be in the room: an external join
//! reaches a room it is not in yet, and the hub decides by room policy
//! (bead mimid-1wgh.12.46). The request goes through the follower's relay
//! ([`Follower::relay_group_info`]), in-process when this server is the
//! hub, else to the room's hub; a hub that cannot be reached is
//! `serverUnavailable` (decision JM-6), and this server's hub's GroupInfo
//! too large to send is `tooLarge` (decision mimid-1wgh.81).
//!
//! The answer is the GroupInfoResponse's status and the whole response,
//! unchanged: the GroupInfo and tree in it are encrypted to the client's
//! `groupInfoPublicKey`, and the client checks the hub's signature.

use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::{GroupInfoCode, GroupInfoRequest, GroupInfoResponse};

use super::room_common::{invalid, relay_error, require_room_uri, server_fail};
use crate::follower::Follower;
use crate::stream::OpError;
use crate::stream::auth::Account;

const METHOD: &str = "GroupInfo/fetch";

/// `GroupInfo/fetch` of `room_id` with the GroupInfoRequest `request`, the
/// status and the whole GroupInfoResponse.
///
/// # Errors
///
/// The operation's `invalidArguments`, `tooLarge`, `serverUnavailable` and
/// `serverFail`.
pub(crate) async fn fetch_core(
    follower: &Follower,
    caller: &Account,
    room_id: &str,
    request: &[u8],
) -> Result<(GroupInfoCode, Vec<u8>), OpError> {
    super::room_common::check_mls_object("GroupInfo/fetch", "request", request)?;
    // Any room the client names: the room's hub decides by its policy
    // whether to answer (bead mimid-1wgh.12.46). The relay checks that the
    // request's credential is the account's user.
    require_room_uri(METHOD, room_id)?;
    let decoded = GroupInfoRequest::tls_deserialize_exact(request)
        .map_err(|_| invalid(METHOD, "request is not a GroupInfoRequest"))?;
    let response = follower
        .relay_group_info(caller.user(), room_id, request)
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
    let status = GroupInfoResponse::tls_deserialize_exact(&response[..])
        .map_err(|e| {
            server_fail(
                METHOD,
                caller.user().as_str(),
                caller.account_id(),
                room_id,
                &e,
            )
        })?
        .status();
    // Clean-room finding C6: a request the hub answered, whose signature
    // it verified, is activity of the client with its key.
    // The key is kept as its TLS encoding, `opaque<V>`; Client records
    // hold the octets inside.
    if status == GroupInfoCode::Success
        && let Some(key_packages) = follower.key_packages()
        && let Ok(key) = mimi_mls::tls_codec::VLBytes::tls_deserialize_exact(
            decoded.tbs().requesting_signature_key.as_bytes(),
        )
    {
        key_packages
            .record_activity(caller.user(), key.as_slice())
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
    Ok((status, response))
}
