//! What the room operations share (docs/design/binary-live-stream.md
//! §8): the size check, the bound-Chat rule, and how a relay failure
//! maps to an operation error (decision JM-6).

use crate::follower::FollowerError;
use crate::follower::relay::RelayError;
use crate::peer::PeerError;
use crate::store::Store;
use crate::stream::auth::Account;
use crate::stream::{MAX_MLS_OBJECT_SIZE, OpError};

pub(crate) fn invalid(method: &'static str, why: &str) -> OpError {
    tracing::debug!(method, reason = why, "room operation refused");
    OpError::invalid_arguments(why)
}

pub(super) fn server_fail(
    method: &'static str,
    user: &str,
    account_id: &str,
    room_id: &str,
    error: &(dyn std::error::Error + 'static),
) -> OpError {
    tracing::error!(
        name: "room_op_failed",
        method,
        account_id,
        user = %user,
        room_id = %room_id,
        error,
        "room operation failed"
    );
    OpError::server_fail("internal error")
}

/// Refuses `bytes`, the MLS or MIMI structure argument `name` of
/// `method`, if it is larger than `maxMlsObjectSize`
/// ([`MAX_MLS_OBJECT_SIZE`]; findings log F10).
pub(crate) fn check_mls_object(
    method: &'static str,
    name: &str,
    bytes: &[u8],
) -> Result<(), OpError> {
    if bytes.len() > MAX_MLS_OBJECT_SIZE {
        Err(invalid(
            method,
            &format!("{name} is larger than maxMlsObjectSize"),
        ))
    } else {
        Ok(())
    }
}

/// Requires a Chat of `caller`'s account with `room_id`. With `bound`, it
/// must be bound to the room; otherwise any Chat with that `roomId` will
/// do (binary-live-stream.md §8.7, §8.8).
pub(crate) async fn require_chat(
    method: &'static str,
    store: &Store,
    caller: &Account,
    room_id: &str,
    bound: bool,
) -> Result<(), OpError> {
    let (_, chats) = store
        .projection_chats(caller.user().as_str())
        .await
        .map_err(|e| {
            server_fail(
                method,
                caller.user().as_str(),
                caller.account_id(),
                room_id,
                &e,
            )
        })?;
    if chats
        .iter()
        .any(|chat| chat.room_id == room_id && (chat.bound || !bound))
    {
        Ok(())
    } else {
        Err(invalid(
            method,
            if bound {
                "no Chat of this account is bound to roomId"
            } else {
                "no Chat of this account has roomId"
            },
        ))
    }
}

/// Requires `room_id` to be a MIMI room URI, without requiring a Chat of
/// the account for it: GroupInfo/fetch and the external Commit of
/// Room/update reach a room the account is not in yet
/// (docs/design/binary-live-stream.md §8.5, §8.9; bead
/// mimid-1wgh.12.46).
pub(crate) fn require_room_uri(method: &'static str, room_id: &str) -> Result<(), OpError> {
    if crate::hub::room_uri_domain(room_id).is_some() {
        Ok(())
    } else {
        Err(invalid(method, "roomId is not a MIMI room URI"))
    }
}

/// Whether a Chat of `caller`'s account is bound to `room_id`.
pub(super) async fn has_bound_chat(
    method: &'static str,
    store: &Store,
    caller: &Account,
    room_id: &str,
) -> Result<bool, OpError> {
    let (_, chats) = store
        .projection_chats(caller.user().as_str())
        .await
        .map_err(|e| {
            server_fail(
                method,
                caller.user().as_str(),
                caller.account_id(),
                room_id,
                &e,
            )
        })?;
    Ok(chats
        .iter()
        .any(|chat| chat.room_id == room_id && chat.bound))
}

/// A provider's 429 as `rateLimited`, with its `Retry-After` delay in
/// seconds, or [`crate::admission::DEFAULT_RETRY_AFTER_S`] when it gave
/// none or gave a date (bead mimid-1014). `None` for any other error.
pub(super) fn peer_rate_limited(error: &PeerError) -> Option<OpError> {
    match error {
        PeerError::Rejected {
            status: 429,
            retry_after,
            ..
        } => Some(OpError::rate_limited(match retry_after {
            Some(crate::peer::RetryAfter::Delay(delay)) => delay.as_secs().max(1),
            _ => crate::admission::DEFAULT_RETRY_AFTER_S,
        })),
        _ => None,
    }
}

/// A relay failure as an operation error: a hub that does not answer, answers
/// 5xx or has a broken directory is `serverUnavailable`; a 4xx, or a
/// request the relay refuses as malformed, is `invalidArguments`
/// (decision JM-6); this server's hub's GroupInfo too large to send is
/// `tooLarge` (decision mimid-1wgh.81).
pub(super) fn relay_error(
    method: &'static str,
    user: &str,
    account_id: &str,
    room_id: &str,
    error: FollowerError,
) -> OpError {
    match error {
        // Decision mimid-1wgh.361: this server's hub's room, or the room's
        // hub elsewhere, is over its delay target; the client is told
        // when to try again (docs/design/binary-live-stream.md §5.6).
        FollowerError::Relay(RelayError::Hub(crate::hub::HubError::Busy { retry_after_s })) => {
            OpError::rate_limited(retry_after_s)
        }
        FollowerError::Relay(
            RelayError::Peer(error) | RelayError::Hub(crate::hub::HubError::Peer(error)),
        ) => {
            if let Some(limited) = peer_rate_limited(&error) {
                return limited;
            }
            tracing::debug!(
                method,
                error = &error as &dyn std::error::Error,
                "the hub did not answer the request"
            );
            match error {
                PeerError::Rejected { status, .. } if (400..500).contains(&status) => invalid(
                    method,
                    &format!("the hub refused the request (HTTP {status})"),
                ),
                _ => unavailable(&error),
            }
        }
        // A room this server's hub does not host: as a remote hub's 404
        // (bead mimid-1wgh.12.46: GroupInfo/fetch and an external
        // Room/update can name any room).
        FollowerError::Relay(RelayError::Hub(crate::hub::HubError::NoSuchRoom)) => {
            invalid(method, "no such room")
        }
        // Decision mimid-1wgh.81; bead mimid-7n7n.41.16. A remote hub's
        // 422 for the same is the generic refusal above.
        FollowerError::Relay(RelayError::Hub(crate::hub::HubError::GroupInfoTooLarge {
            ..
        })) => {
            let why = "the room's GroupInfo and ratchet tree are too large to send";
            tracing::debug!(method, reason = why, "room operation refused");
            OpError::too_large(why)
        }
        FollowerError::Relay(
            RelayError::WrongIdentity { .. }
            | RelayError::InvalidRoomId
            | RelayError::InvalidRequest(_)
            | RelayError::RequestTooLarge
            | RelayError::Hub(crate::hub::HubError::InvalidRequest(_)),
        )
        | FollowerError::InvalidRequest(_) => invalid(
            method,
            &format!(
                "the request is not valid for this room: {}",
                crate::stream::error_chain(&error)
            ),
        ),
        error => server_fail(method, user, account_id, room_id, &error),
    }
}

/// `serverUnavailable`, with a description saying whether the provider
/// asked (the room's hub, or the target user's provider) answered an
/// error status or could not be reached (clean-room finding C5). The
/// transport error itself stays in the log: it can name local files.
pub(crate) fn unavailable(error: &PeerError) -> OpError {
    OpError::server_unavailable(match error {
        PeerError::Rejected { status, .. } => {
            format!("the provider asked answered HTTP {status}")
        }
        _ => "the provider asked could not be reached".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_room_failure_names_its_account_and_room() {
        let token = "a-live-stream-token-that-must-not-be-logged";
        let error = std::io::Error::other("the store is unavailable");
        let captured = mimid_telemetry::logging::testing::lines(|| {
            server_fail(
                "Room/send",
                "mimi://a.example/u/alice",
                "account-1",
                "mimi://a.example/r/one",
                &error,
            );
        });
        assert_eq!(captured.len(), 1, "{captured:?}");
        let fields = &captured[0]["fields"];
        assert_eq!(captured[0]["event"], "room_op_failed");
        assert_eq!(fields["method"], "Room/send");
        assert_eq!(fields["account_id"], "account-1");
        assert_eq!(fields["user"], "mimi://a.example/u/alice");
        assert_eq!(fields["room_id"], "mimi://a.example/r/one");
        let rendered = serde_json::to_string(&captured).unwrap();
        assert!(!rendered.contains(token), "{rendered}");
    }

    /// Decision mimid-1wgh.81 and bead mimid-7n7n.41.16: a GroupInfo too
    /// large to send is the stream's `tooLarge`, not `invalidArguments`,
    /// so a client tells it apart from a room the hub does not host by
    /// its code.
    #[test]
    fn a_group_info_too_large_to_send_is_too_large() {
        let error = relay_error(
            "GroupInfo/fetch",
            "mimi://a.example/u/alice",
            "account",
            "mimi://a.example/r/one",
            FollowerError::Relay(RelayError::Hub(crate::hub::HubError::GroupInfoTooLarge {
                len: crate::http::MAX_BODY_LEN + 1,
            })),
        );
        assert_eq!(error.code, mimid_live::code::TOO_LARGE);
        assert!(error.description.is_some());
        let no_room = relay_error(
            "GroupInfo/fetch",
            "mimi://a.example/u/alice",
            "account",
            "mimi://a.example/r/one",
            FollowerError::Relay(RelayError::Hub(crate::hub::HubError::NoSuchRoom)),
        );
        assert_eq!(no_room.code, mimid_live::code::INVALID_ARGUMENTS);
    }
}
