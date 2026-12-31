//! Operator remove and ban (bead mimid-1wgh.47.5; decision mimid-1wgh.6.46
//! as amended by Mark on 2026-11-15).
//!
//! The hub is each hosted room's only MLS external sender (room creation
//! checks it). For its operator it signs, as that sender:
//!
//! - an external Remove (RFC 9420 §12.1.3, §12.1.8.1) for each of the
//!   user's clients, and
//! - an AppDataUpdate for `participant_list` (protocol-07 §7.5) that
//!   removes the user, or for a ban changes the user's role to 1, the
//!   banned role (room-policy-04 §8.1.3).
//!
//! and feeds them through [`Hub::update`] as one proposal bundle from its
//! own domain, so they are checked, stored as pending and fanned out like
//! any member's proposals. The hub is not a member and cannot commit: the
//! removal takes effect with the next Commit, which must include every
//! pending proposal (decision mimid-1wgh.6.5). Until then the user is
//! still in the room.
//!
//! This is an operator power outside the drafts: room-policy-04 gives the
//! room's own roles alone the right to kick or ban.
//!
//! room-policy-04 §5's cascade uses the same path, for the same reason:
//! when a user leaves a parent room the hub must take them out of its
//! parent-dependent rooms, and cannot (decision mimid-1wgh.111). What a
//! removal was asked for is in its log event, so an operator reading the
//! log does not find a removal nobody asked them for ([`Cause`]).
//!
//! # Dropping the pending proposals
//!
//! [`Hub::drop_pending_proposals`] drops every pending proposal of a
//! room's current epoch (INVENTED, NOT FROM SPEC; decision
//! mimid-1wgh.378), for a room whose pending proposals no Commit can
//! carry. A removal is judged with the epoch's pending proposals (bead
//! mimid-hehk.46), so it is refused while the user's own leave is
//! pending, and a leave that stops the room's Commits can block it for
//! good. The operator's way out: drop the pending set, then
//! [`Hub::remove_user`] again; or, for a room whose pending proposals
//! remove every member, [`Hub::close_room`]. A removal that takes a role
//! below its minimum participants or active participants is refused with
//! or without pending proposals (room-policy-04 §8.1.2; decision
//! mimid-1wgh.377), so the last member of a role with an active minimum
//! is not removed this way: the room's members lower the minimum first.
//!
//! # Limitations
//!
//! - Members are not told of a drop, and their clients keep the dropped
//!   proposals. A Commit that includes one is refused; a client has to
//!   discard its cached proposals for the epoch before it can commit.
//!   mimid's own agent does so after its first such Commit is refused:
//!   it fetches the epoch's pending proposals (protocol-07 §5.6) and
//!   discards the ones not listed (decision mimid-1wgh.379), so the
//!   first change a member makes after a drop is refused and the next
//!   one goes through.

use mimi_mls::member::AppDataUpdate;
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::MLSMessage;
use mimi_protocol::component_id::PARTICIPANT_LIST;
use mimi_protocol::{
    HandshakeBundle, ParticipantListData, ParticipantListUpdate, UpdateRequest, UpdateResult,
    UpdateRoomResponse, UserindexRolePair,
};

use mimi_protocol::components;

use super::{Hub, HubError};

/// room-policy-04 §8.1.3: the banned role.
const BANNED_ROLE: u32 = 1;

/// Whether a hub-proposed removal also bans the user.
///
/// The proposals that take the user out are the same either way; a ban
/// adds the change of role (bead mimid-hehk.235: this was a `bool` that
/// read as `remove_user(room, user, true)` at the call site).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// Take the user out of the room.
    Remove,
    /// Take them out and set their role to the banned role, 1
    /// (room-policy-04 §8.1.3), so they cannot be added back while it
    /// stands.
    Ban,
}

/// What a hub-proposed removal was asked for, which is all that
/// distinguishes them: the proposals are the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cause {
    /// The operator asked, through the admin API (decision
    /// mimid-1wgh.6.46 as amended 2026-11-15).
    Operator,
    /// The user left the room's parent, and room-policy-04 §5 takes them
    /// out of its parent-dependent rooms (decision mimid-1wgh.111).
    ParentDependent,
}

impl Cause {
    /// A stable token for the log.
    fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::ParentDependent => "parent_dependent",
        }
    }
}

impl Hub {
    /// Removes `user` from the hosted room `room_id`, and with
    /// [`Removal::Ban`] bans them (role 1), by the hub's own proposals:
    /// see the module docs.
    /// Returns the TLS-encoded `UpdateRoomResponse` the hub gave its own
    /// proposals, as [`Hub::update`] does. They are judged as any member's
    /// are, so the answer is `notAllowed` where the removal would take a
    /// role below its minimum (room-policy-04 §8.1.2; decision
    /// mimid-1wgh.377) or the user's leave is already pending.
    ///
    /// # Errors
    ///
    /// [`HubError::NoSuchRoom`] if the room is not hosted here,
    /// [`HubError::NotListed`] if `user` is not in its participant list,
    /// [`HubError::NotExternalSender`] if the room's `external_senders`
    /// does not name this hub, [`HubError::Mls`] if a proposal cannot be
    /// built, and [`Hub::update`]'s errors.
    pub async fn remove_user(
        &self,
        room_id: &str,
        user: &[u8],
        removal: Removal,
    ) -> Result<Vec<u8>, HubError> {
        self.propose_removal(room_id, user, removal, Cause::Operator)
            .await
    }

    /// [`Hub::remove_user`], saying what asked for it.
    ///
    /// # Errors
    ///
    /// [`Hub::remove_user`]'s.
    pub(super) async fn propose_removal(
        &self,
        room_id: &str,
        user: &[u8],
        removal: Removal,
        cause: Cause,
    ) -> Result<Vec<u8>, HubError> {
        let (request, user_index) = {
            let _gate = self.gate.read().await;
            let held = self.hold(room_id).await?;
            let room = held.get()?;
            let observer = &room.observer;
            let list = observer
                .component(PARTICIPANT_LIST)
                .and_then(|data| {
                    components::decode::<ParticipantListData>(PARTICIPANT_LIST, data).ok()
                })
                .unwrap_or_default();
            let index = list
                .participants
                .iter()
                .position(|entry| entry.user == user)
                .ok_or(HubError::NotListed)?;
            let index = u32::try_from(index).map_err(|_| HubError::NotListed)?;
            let sender_index = observer
                .external_senders()
                .map_err(HubError::Mls)?
                .iter()
                .position(|sender| sender.signature_key() == self.signing_key.public().as_slice())
                .ok_or(HubError::NotExternalSender)?;
            let sender_index =
                u32::try_from(sender_index).map_err(|_| HubError::NotExternalSender)?;
            let key = self.signing_key.pair();

            let mut messages = Vec::new();
            for (leaf_index, identity) in observer.members() {
                if identity == user {
                    messages.push(
                        observer
                            .external_remove(key, sender_index, leaf_index)
                            .map_err(HubError::Mls)?,
                    );
                }
            }
            let update = if removal == Removal::Ban {
                ParticipantListUpdate {
                    changed_role_participants: vec![UserindexRolePair {
                        user_index: index,
                        role_index: BANNED_ROLE,
                    }],
                    removed_indices: vec![],
                    added_participants: vec![],
                }
            } else {
                ParticipantListUpdate {
                    changed_role_participants: vec![],
                    removed_indices: vec![index],
                    added_participants: vec![],
                }
            };
            let update = AppDataUpdate::Update {
                component_id: PARTICIPANT_LIST,
                update: update.tls_serialize_detached().map_err(HubError::Encode)?,
            };
            messages.push(
                observer
                    .external_app_data_update(key, sender_index, &update)
                    .map_err(HubError::Mls)?,
            );
            let mut messages = messages
                .iter()
                .map(|bytes| MLSMessage::tls_deserialize_exact(bytes).map_err(HubError::Encode));
            let first = messages.next().ok_or(HubError::NotListed)??;
            let request = UpdateRequest {
                bundle: HandshakeBundle::Proposal {
                    proposal_or_commit: first,
                    more_proposals: messages.collect::<Result<_, _>>()?,
                },
            }
            .tls_serialize_detached()
            .map_err(HubError::Encode)?;
            (request, index)
        };
        let response = self.update(room_id, &self.domain, &request).await?;
        let accepted = UpdateRoomResponse::tls_deserialize_exact(&response[..])
            .is_ok_and(|answer| matches!(answer.result, UpdateResult::Success { .. }));
        if accepted {
            // `user` is outside bytes (a participant-list identity):
            // log the participant index, not the text.
            tracing::info!(
                name: "hub_removal_proposed",
                room_id,
                user_index = user_index,
                ban = removal == Removal::Ban,
                cause = cause.as_str(),
                "hub proposed a user's removal"
            );
        } else {
            // Hub::update logged the reason at DEBUG.
            tracing::debug!(
                room_id,
                ban = removal == Removal::Ban,
                cause = cause.as_str(),
                "the hub refused its own removal proposals"
            );
        }
        Ok(response)
    }

    /// Drops every pending proposal of the hosted room `room_id`'s
    /// current epoch: deletes them from the store and rebuilds the room
    /// from its snapshot, as at restart, so that the next Commit need not
    /// include them (INVENTED, NOT FROM SPEC; decision mimid-1wgh.378).
    /// This is the way out for a room stuck behind proposals no Commit
    /// can carry, those stored before the hub refused them on arrival
    /// among them (bead mimid-hehk.46). Returns the epoch and how many
    /// were dropped; with none pending, nothing changes.
    ///
    /// Members are not told. Their clients still hold the dropped
    /// proposals, and a Commit that includes one by reference is refused
    /// as not valid MLS, since the hub no longer holds it: a client must
    /// discard its cached proposals for the epoch and commit without
    /// them.
    ///
    /// # Errors
    ///
    /// [`HubError::NoSuchRoom`] if the room is not hosted here (a closed
    /// room included), [`HubError::Store`] if the store fails, and the
    /// errors of a rebuild, after which the room is out of the hub as
    /// after any failed rebuild (decision mimid-1wgh.6.58).
    pub async fn drop_pending_proposals(&self, room_id: &str) -> Result<(u64, u64), HubError> {
        let _gate = self.gate.read().await;
        let mut held = self.hold(room_id).await?;
        let room = held.get()?;
        let epoch = room.observer.epoch();
        if room.pending.is_empty() {
            return Ok((epoch, 0));
        }
        let dropped = self.store.drop_pending_proposals(room_id, epoch).await?;
        super::restore_room(self, &mut held, room_id).await?;
        tracing::info!(
            name: "pending_proposals_dropped",
            room_id,
            epoch,
            dropped,
            "pending proposals dropped by the operator"
        );
        Ok((epoch, dropped))
    }
}
