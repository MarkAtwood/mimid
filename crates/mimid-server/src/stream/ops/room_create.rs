//! `CreateRoom` (docs/design/binary-live-stream.md §8.4; bead
//! mimid-1wgh.12.4).
//!
//! It carries `room`, `groupInfo` (an MLSMessage of wire format
//! `mls_group_info`) and `ratchetTree`. The client built the MLS group
//! alone; this server becomes its hub.
//!
//! The rules, each `invalidArguments` when broken:
//!
//! 1. the GroupInfo verifies and its suite is offered (the hub checks, in
//!    [`Hub::create_room`]);
//! 2. the tree matches the GroupInfo and has exactly one leaf, whose
//!    credential identity is the account's user and whose signature key is
//!    bound to the account: some KeyPackage the account published used it;
//! 3. `external_senders` is exactly the hub (the hub checks);
//! 4. the participant list is exactly the account's user;
//! 5. `room` is `roomIdPrefix` followed by the unpadded lowercase base32
//!    of 16 octets, not hosted here yet, and the room metadata, which is
//!    optional, names it as its `room_uri` when present, byte for byte
//!    without normalization (the hub checks, in
//!    [`Hub::create_room`]; decision mimid-1wgh.351; bead
//!    mimid-1wgh.12.45: a room with metadata requires every member to
//!    support room_metadata under mls-extensions-11 §5);
//! 6. the group ID is 16 octets, not used here yet (the hub checks it is
//!    unused);
//! 7. `franking_agent` names the hub and `base_room_policy` parses: the hub
//!    checks both when present. It requires a `base_room_policy` unless the
//!    operator sets `require_room_policy = false` (bead mimid-jf20), and
//!    franking only with `require_franking` (decision mimid-1wgh.52).
//!
//! Past the rules, a creator already alone in as many hosted rooms as
//! [`crate::hub::solo_room_cap`] allows is refused `overQuota` (the hub
//! checks; bead mimid-hehk.302).
//!
//! On success the room is hosted, the account's Chat is bound to it, and
//! the answer is the Chat's id.
//!
//! # Limitations
//!
//! - The room is hosted and then the Chat bound, in two writes: if the
//!   second fails, the room is hosted without a Chat (logged at ERROR, and
//!   the call is `serverFail`).

use mimi_mls::observer::Observer;
use mimi_protocol::ParticipantListData;
use mimi_protocol::component_id::PARTICIPANT_LIST;
use mimi_protocol::components;
use sha2::{Digest as _, Sha256};

use crate::follower::key_packages::client_uri;
use crate::hub::{Hub, HubError};
use crate::store::{AcceptedKind, Store};
use crate::stream::OpError;
use crate::stream::auth::Account;
use crate::stream::bus::{Change, ChangeBus};

/// Rules 5 and 6: the octets behind a room ID and a group ID.
const ID_OCTETS: usize = 16;

fn invalid(why: &str) -> OpError {
    tracing::debug!(reason = why, "Room/create refused");
    OpError::invalid_arguments(why)
}

fn server_fail(
    caller: &Account,
    room_id: &str,
    error: &(dyn std::error::Error + 'static),
) -> OpError {
    tracing::error!(
        name: "room_create_failed",
        account_id = caller.account_id(),
        user = %caller.user().as_str(),
        room_id = %room_id,
        error,
        "Room/create failed"
    );
    OpError::server_fail("internal error")
}

/// Whether `text` is the unpadded lowercase RFC 4648 §6 base32 of exactly
/// `octets` octets, with zero trailing bits.
fn is_base32_of(text: &str, octets: usize) -> bool {
    if text.len() != (octets * 8).div_ceil(5) {
        return false;
    }
    let mut bits: u32 = 0;
    let mut count = 0;
    let mut out = 0;
    for byte in text.bytes() {
        let value = match byte {
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return false,
        };
        bits = (bits << 5) | u32::from(value);
        count += 5;
        if count >= 8 {
            count -= 8;
            out += 1;
            bits &= (1 << count) - 1;
        }
    }
    out == octets && bits == 0
}

/// The milliseconds since the UNIX epoch, 0 before it.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// SHA-256 over `room`, `group_info` and `ratchet_tree`, each with its
/// own length. The domain label keeps it apart from the hashes of
/// Room/send and Room/update, and the length prefixes keep (room,
/// groupInfo, ratchetTree) from colliding with a different split of
/// the same octets.
fn create_request_hash(room: &str, group_info: &[u8], ratchet_tree: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"mimid-server accepted Room/create v1\0");
    for field in [room.as_bytes(), group_info, ratchet_tree] {
        hash.update(u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

/// Makes sure `caller` has a Chat bound to `room_id`, records the
/// accepted Room/create `request_hash` with the Chat's id, and returns
/// that id. Used both after a room is created and when a retry finds
/// the room the hub already made (bead mimid-hehk.269).
///
/// Binds the creator's Chat to the stored room and records the accepted
/// Room/create, then announces the membership. `recovery` uses
/// [`Store::add_creator_member`], which refuses to restore a creator
/// whose membership ended; the normal creation path uses
/// [`Store::add_follower_member`].
async fn bind_chat_and_record(
    hub: &Hub,
    store: &Store,
    bus: &ChangeBus,
    caller: &Account,
    room_id: &str,
    request_hash: &[u8; 32],
    recovery: bool,
) -> Result<String, OpError> {
    let user = caller.user().as_str();
    // The creator's Chat, bound from now (binary-live-stream.md §8.1).
    let since = store
        .follower_next_seq()
        .await
        .map_err(|e| server_fail(caller, room_id, &e))?;
    let now = now_ms();
    if recovery {
        let current = store
            .add_creator_member(room_id, hub.domain(), user, since, now)
            .await
            .map_err(|e| server_fail(caller, room_id, &e))?;
        if !current {
            // No membership, Chat or accepted-request row is written: a
            // Room/create retry must not undo the creator's leave or
            // removal (bead mimid-hehk.269).
            return Err(invalid("the room's creator is no longer a member"));
        }
    } else {
        store
            .add_follower_member(room_id, hub.domain(), user, since, now)
            .await
            .map_err(|e| server_fail(caller, room_id, &e))?;
    }
    let (_, chats) = store
        .projection_chats(user)
        .await
        .map_err(|e| server_fail(caller, room_id, &e))?;
    let chat_id = chats
        .into_iter()
        .find(|chat| chat.room_id == room_id)
        .map(|chat| chat.chat_id)
        .ok_or_else(|| {
            server_fail(
                caller,
                room_id,
                &crate::store::StoreError::Corrupt("no Chat after binding"),
            )
        })?;
    // The Chat exists: a repeat of these exact bytes is answered with
    // its id, and the hub is not asked to make the room again (findings
    // log F11; bead mimid-hehk.269).
    store
        .record_accepted(
            user,
            room_id,
            AcceptedKind::CreateRoom,
            request_hash,
            chat_id.as_bytes(),
            now,
        )
        .await
        .map_err(|e| server_fail(caller, room_id, &e))?;
    // Both the normal path and a recovery have ensured the membership
    // and its Chat before this point; the accepted-row fast path returns
    // earlier and does not announce. A concurrent recovery may announce
    // twice, which is harmless (bead mimid-hehk.269).
    bus.publish(Change::Membership {
        room_id: room_id.to_owned(),
        user_uri: user.to_owned(),
    });
    Ok(chat_id)
}

/// Whether `room_id` is closed at the hub or has been tombstoned, the
/// same closed-room check the RoomExists branch applies before it
/// recovers a room (bead mimid-hehk.269).
async fn room_closed_or_tombstoned(
    store: &Store,
    caller: &Account,
    room_id: &str,
) -> Result<bool, OpError> {
    if matches!(
        store
            .room_closed_at(room_id)
            .await
            .map_err(|e| server_fail(caller, room_id, &e))?,
        Some(Some(_))
    ) {
        return Ok(true);
    }
    Ok(store
        .room_tombstone(room_id)
        .await
        .map_err(|e| server_fail(caller, room_id, &e))?
        .is_some())
}

/// `Room/create` of `requested_room_id` from `group_info` and
/// `ratchet_tree`, with every check, the room at the
/// hub, and the creator's Chat, whose id it returns.
///
/// # Errors
///
/// The operation's `invalidArguments`, `overQuota` and `serverFail`.
pub(crate) async fn create_core(
    hub: &Hub,
    store: &Store,
    bus: &ChangeBus,
    caller: &Account,
    requested_room_id: String,
    group_info: &[u8],
    ratchet_tree: &[u8],
) -> Result<String, OpError> {
    let (group_info, ratchet_tree) = (group_info.to_vec(), ratchet_tree.to_vec());
    let user = caller.user().as_str();
    let request_hash = create_request_hash(&requested_room_id, &group_info, &ratchet_tree);

    // Findings log F11, for Room/create (bead mimid-hehk.269): an
    // identical request from this user for this room was accepted, its
    // Chat is still bound to a current membership, and the room is not
    // closed or tombstoned. Answer from the record before any MLS work,
    // so a lost answer costs no second room, Chat or group. A Chat left
    // unbound by a leave or removal is not a successful replay, and an
    // operator-closed or idle-tombstoned room stays refused: fall
    // through to the hub's RoomExists handling. Replay is safe: the key
    // is the exact bytes (length-prefixed, so no two field splits share a
    // hash) with the user, room and kind; another request for the same
    // room has another hash and is still refused as in use.
    if let Some(response) = store
        .accepted_response(
            user,
            &requested_room_id,
            AcceptedKind::CreateRoom,
            &request_hash,
            now_ms(),
        )
        .await
        .map_err(|e| server_fail(caller, &requested_room_id, &e))?
    {
        let bound = store
            .chat_bound(user, &requested_room_id)
            .await
            .map_err(|e| server_fail(caller, &requested_room_id, &e))?;
        if bound && !room_closed_or_tombstoned(store, caller, &requested_room_id).await? {
            let chat_id = String::from_utf8(response)
                .map_err(|e| server_fail(caller, &requested_room_id, &e))?;
            tracing::debug!(
                room_id = requested_room_id,
                "an accepted Room/create is answered again"
            );
            return Ok(chat_id);
        }
        tracing::debug!(
            room_id = requested_room_id,
            bound,
            "an accepted Room/create is not replayed: its Chat is not bound or its room is \
             closed or tombstoned"
        );
    }

    super::room_common::check_mls_object("Room/create", "groupInfo", &group_info)?;
    super::room_common::check_mls_object("Room/create", "ratchetTree", &ratchet_tree)?;

    // The group as the hub will see it; the hub repeats the MLS checks.
    let (room_id, requested_group_id) = {
        let mls_store = mimi_mls::Store::open_in_memory()
            .map_err(|e| server_fail(caller, &requested_room_id, &e))?;
        let mut observer = Observer::from_group_info(&mls_store, &group_info, Some(&ratchet_tree))
            .map_err(|e| {
                invalid(&format!(
                    "groupInfo and ratchetTree are not a valid group: {}",
                    crate::stream::error_chain(&e)
                ))
            })?
            .observer;
        // A did_webvh creator is known by the user URI its log names
        // (decision mimid-1wgh.4.81.21); the hub checks the rules again.
        observer
            .enforce_did_webvh(hub.did_webvh_code_points())
            .map_err(|e| {
                invalid(&format!(
                    "the group fails the did_webvh rules: {}",
                    crate::stream::error_chain(&e)
                ))
            })?;

        // Rule 6 (length; the hub checks it is unused).
        if observer.group_id().len() != ID_OCTETS {
            return Err(invalid("the group ID is not 16 octets"));
        }
        let group_id = observer.group_id().to_vec();
        // Rule 2.
        let leaves = observer.member_signature_keys();
        let [(_, signature_key)] = leaves.as_slice() else {
            return Err(invalid("the group has more than one leaf"));
        };
        if observer.members().first().map(|(_, id)| id.as_slice()) != Some(user.as_bytes()) {
            return Err(invalid("the leaf's credential identity is not userUri"));
        }
        let client = client_uri(hub.domain(), signature_key);
        let clients = store
            .clients_of_user(user)
            .await
            .map_err(|e| server_fail(caller, &requested_room_id, &e))?;
        if !clients.contains(&client) {
            return Err(invalid(
                "the leaf's signature key is not bound to this account",
            ));
        }
        // Rule 4.
        let participants = observer
            .component(PARTICIPANT_LIST)
            .and_then(|data| components::decode::<ParticipantListData>(PARTICIPANT_LIST, data).ok())
            .ok_or_else(|| invalid("the group has no participant list"))?;
        if participants.participants.len() != 1
            || participants.participants[0].user != user.as_bytes()
        {
            return Err(invalid("the participant list is not exactly userUri"));
        }
        // Rule 5 (the room metadata's room_uri: the hub checks it;
        // decision mimid-1wgh.351).
        let room_id = requested_room_id;
        let prefix = format!("mimi://{}/r/", hub.domain());
        if !room_id
            .strip_prefix(&prefix)
            .is_some_and(|rest| is_base32_of(rest, ID_OCTETS))
        {
            return Err(invalid(
                "room_uri is not roomIdPrefix and base32 of 16 octets",
            ));
        }
        (room_id, group_id)
    };

    match hub
        .create_room(&room_id, user.as_bytes(), &group_info, &ratchet_tree)
        .await
    {
        Ok(()) => {}
        Err(error @ HubError::OverQuota { .. }) => {
            tracing::debug!(
                user,
                error = &error as &dyn std::error::Error,
                "Room/create refused: the account is alone in too many rooms"
            );
            return Err(OpError::over_quota(error.to_string()));
        }
        // The room ID is reserved before the hub stores the room. A
        // concurrent first create holds that reservation with no room
        // row yet, and a crash after the store write leaves the row
        // while the slot is still filling. The first is retryable; the
        // second is recovered below when it is the same creator and
        // group (bead mimid-hehk.269).
        Err(HubError::RoomExists) => {
            if room_closed_or_tombstoned(store, caller, &room_id).await? {
                return Err(invalid("the room ID or group ID is already in use"));
            }
            let Some(snapshot) = store
                .room(&room_id)
                .await
                .map_err(|e| server_fail(caller, &room_id, &e))?
            else {
                // The hub has reserved the room ID but has not stored the
                // room yet: another create is in progress. Retrying is
                // safe; it cannot make a second room.
                return Err(OpError::server_unavailable(
                    "the room is being created; retry",
                ));
            };
            let creator = store
                .room_creator(&room_id)
                .await
                .map_err(|e| server_fail(caller, &room_id, &e))?;
            if snapshot.group_id != requested_group_id
                || creator != Some(Some(user.as_bytes().to_vec()))
            {
                return Err(invalid("the room ID or group ID is already in use"));
            }
            // A crash after the hub stored the room but before the
            // creator's Chat and accepted-request row, a concurrent
            // retry, or a repeat after the accepted row aged out: the
            // room is this caller's and this group's, so finish the
            // binding idempotently instead of making a second room.
            let chat_id =
                bind_chat_and_record(hub, store, bus, caller, &room_id, &request_hash, true)
                    .await?;
            tracing::info!(
                name: "room_create_recovered",
                room_id = room_id.as_str(),
                user,
                "Room/create found the room the hub already stored; its Chat is bound"
            );
            return Ok(chat_id);
        }
        Err(HubError::GroupExists) => {
            return Err(invalid("the room ID or group ID is already in use"));
        }
        // binary-live-stream.md §8.4: every group the hub refuses is
        // invalidArguments. One exhaustive classification in the hub
        // module (bead mimid-hehk.105), so a new HubError variant cannot
        // silently fall through to serverFail.
        Err(error)
            if error.is_group_refusal()
                || matches!(&error, HubError::InvalidRoomId | HubError::ForeignRoom) =>
        {
            tracing::debug!(
                error = &error as &dyn std::error::Error,
                "Room/create refused by the hub"
            );
            return Err(OpError::invalid_arguments(format!(
                "the hub refuses this group: {}",
                crate::stream::error_chain(&error)
            )));
        }
        Err(error) => return Err(server_fail(caller, &room_id, &error)),
    }

    let chat_id =
        bind_chat_and_record(hub, store, bus, caller, &room_id, &request_hash, false).await?;
    tracing::info!(
        name: "room_created",
        room_id,
        user,
        "room created"
    );
    Ok(chat_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_ids_are_base32_of_sixteen_octets() {
        assert!(is_base32_of(&"a".repeat(26), 16));
        // 26 characters carry 130 bits: the last two must be zero.
        assert!(is_base32_of(&format!("{}q", "a".repeat(25)), 16));
        assert!(!is_base32_of(&format!("{}b", "a".repeat(25)), 16));
        assert!(!is_base32_of(&"a".repeat(25), 16));
        assert!(!is_base32_of(&"A".repeat(26), 16));
        assert!(!is_base32_of(&"1".repeat(26), 16));
    }

    /// The replay hash separates its fields: one concatenation split
    /// differently is another request, and so is one field changed.
    #[test]
    fn the_create_hash_is_length_prefixed_and_domain_separated() {
        let room = "mimi://a.example/r/abcdefghijklmnopqrstuvwxyz";
        let hash = create_request_hash(room, b"group", b"tree");
        assert_ne!(hash, create_request_hash(room, b"grou", b"ptree"));
        assert_ne!(hash, create_request_hash(room, b"group", b"tree2"));
        assert_eq!(hash, create_request_hash(room, b"group", b"tree"));
        let other_room = "mimi://a.example/r/abcdefghijklmnopqrstuvwxy";
        assert_ne!(hash, create_request_hash(other_room, b"group", b"tree"));
    }
}
