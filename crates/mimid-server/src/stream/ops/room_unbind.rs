//! `Unbind` (docs/design/binary-live-stream.md §8.7; decision
//! mimid-1wgh.41, client-driven unbind).
//!
//! It carries `room`. It is `invalidArguments` if no Chat of the account
//! has that room; otherwise the account leaves the followed room
//! ([`Follower::leave`]), which unbinds its Chat if bound. The Chat keeps
//! its room and Messages.

use super::room_common::{require_chat, server_fail};
use crate::follower::Follower;
use crate::store::Store;
use crate::stream::OpError;
use crate::stream::auth::Account;

const METHOD: &str = "Room/unbind";

/// `Room/unbind` of `room_id` for `caller`.
///
/// # Errors
///
/// `invalidArguments` without a Chat for the room, `serverFail`.
pub(crate) async fn unbind_core(
    follower: &Follower,
    store: &Store,
    caller: &Account,
    room_id: &str,
) -> Result<(), OpError> {
    require_chat(METHOD, store, caller, room_id, false).await?;
    follower.leave(caller.user(), room_id).await.map_err(|e| {
        server_fail(
            METHOD,
            caller.user().as_str(),
            caller.account_id(),
            room_id,
            &e,
        )
    })
}
