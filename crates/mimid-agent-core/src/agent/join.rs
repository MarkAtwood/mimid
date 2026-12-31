//! Getting into a room and out again: invites and the consent that
//! makes one possible, joining, rejoining, and resync.
//!
//! An invite is a Welcome another member sent, which sits in the
//! agent's state until [`Agent::join`] accepts it or
//! [`Agent::decline_invite`] refuses it; a device of this user joins
//! the user's own rooms by external Commit instead
//! ([`Agent::join_own_rooms`], protocol-07 §3.6), and an open room by
//! [`Agent::join_open`]. [`Agent::rejoin_unplugged`] is the way back
//! for a device that took itself out, and [`Agent::resync`] the way
//! back for one whose group state fell behind.
//!
//! [`Agent::invite`] is here with the reciprocal-grant machinery under
//! it: inviting a user of another provider needs that user's
//! KeyPackages, which needs their consent, so the grant that lets them
//! fetch this user's KeyPackages in return is part of inviting them
//! (decision mimid-1wgh.369).
//!
//! Split out of `agent.rs` under bead mimid-hehk.225. The methods are
//! unchanged; they are inherent methods of [`Agent`] wherever their
//! text lives, so this module adds nothing to the crate's surface and
//! rustdoc still shows them on the type.

use std::time::SystemTime;

use mimi_mls::member::{Member, MemberError};
use mimi_mls::tls_codec::Deserialize;
use mimi_mls::wire::{MLSMessage, RequiredCapabilities};
use mimi_protocol::component_id::{CALL_ROOM, MIMID_SELF_ROOM, ROOM_METADATA};
use mimi_protocol::components::apply_commit_op;
use mimi_protocol::{ClientKeyMaterial, Frank, KeyMaterialUserCode, RoomMetaData};
use mimi_room_policy::component_id::BASE_ROOM_POLICY;
use mimi_room_policy::{BaseRoomPolicy, Capability};

#[cfg(feature = "fail-points")]
use super::FailPoint;
use super::{
    Agent, Declined, DeclinedAfterJoin, Event, GROUP_INFO_HEADER, HostOptions, InviteConsent,
    InviteDetails, InviteOutcome, JoinAs, JoinedDecline, MAX_DECLINING, NotJoined, NotSent,
    OwnRoomsJoined, PendingInvite, RECIPROCAL_GRANT_RETRY_DEADLINE, RESYNC_RETRY,
    ReciprocalAttempt, ReciprocalDecision, ReciprocalGrantWarning, RequestKey, ResyncRetry,
    SELF_ROOM_RETRY, StagedInvite, commit_request, encode, forget_group, group_info_group_id,
    held_keys, key_material_request, list_change, participants, room_of_group, unix_now,
    wants_full_tree, welcome_fails_for_good,
};
use crate::didwebvh::{Pin, check_pin, required_capabilities};
use crate::error::RequestOutcome;
use crate::lookup::{FetchFailure, Opened};
use crate::provider::{ChatList, ConsentRecord};
use crate::state::{Held, HeldOctets, ReciprocalGrant, ReciprocalGrantState, Room, RoomStatus};
use crate::uri::{normalized_uri, user_uri_domain};
use crate::{AgentError, outbox, with_causes};

impl Agent {
    /// Declines pending invite `number` (decision mimid-1wgh.358): the
    /// user leaves the room the inviter's Commit added them to, as
    /// draft-ietf-mimi-arch-03 §2 has it ("can accept (join) or reject
    /// (leave)"). The invite is no longer pending, and its Welcome is not
    /// taken again if the server delivers it again; a later invite to the
    /// room is a new Welcome.
    ///
    /// This device joins the group from the Welcome without showing it:
    /// the messages held for the room are read only to reach its current
    /// epoch, no event of the room is delivered, [`Agent::rooms`] does
    /// not list it, and the user's acceptance is not recorded. It then
    /// sends the proposals [`Agent::leave`] sends, or, in a
    /// fixed-membership room the user cannot leave (room-policy-04 §5),
    /// those of [`Agent::remove_own_clients`]; a client of another user
    /// commits them (decision mimid-1wgh.214), and the other members see
    /// it as a leave or an unplug. The join and the queueing of those
    /// proposals are one transaction of the agent's database (bead
    /// mimid-hehk.157), so a crash after the join cannot leave the room
    /// joined with no leave to send: the next [`Agent::receive`] sends
    /// the queued proposals. When a device of the user accepted the
    /// room already (the account's Chats as last listed; decision
    /// mimid-1wgh.63), the user stays in it on that device: this device
    /// sends a Remove of its own leaf only (room-policy-04 §8.1.2
    /// `canRemoveOwnClient`; [`Declined::RemovingThisDevice`]; bead
    /// mimid-1wgh.138.25), the other members see one device of the user's
    /// go, and no unplug is recorded, so [`Agent::rejoin_unplugged`] does
    /// not bring it back.
    ///
    /// Nothing is sent, and only the invite here is dropped
    /// ([`Declined::Kept`]), when the Welcome cannot be joined or is
    /// refused as [`Agent::join`] refuses it, and when
    /// the provider or the hub refuses the proposals (a room whose roles
    /// lack the capability); then this device's leaf stays in the group
    /// and the participant list still names the user.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchInvite`], [`AgentError::NotReached`] while the
    /// provider has not been reached since an offline start (the invite
    /// stays pending), and the errors of saving the state.
    pub async fn decline_invite(&mut self, number: u64) -> Result<Declined, AgentError> {
        let chat_room = self
            .state
            .invites
            .iter()
            .find(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?
            .room
            .clone();
        // Leaving would take the user out of a room another device of
        // theirs accepted and still has a bound Chat for, so only this
        // device goes (INVENTED, NOT FROM SPEC; decision mimid-1wgh.358
        // as revised, bead mimid-1wgh.138.25).
        let accepted = chat_room.as_deref().is_some_and(|room| {
            self.chats.as_ref().is_some_and(|chats| {
                chats
                    .all()
                    .iter()
                    .any(|c| c.room == room && c.bound && c.accepted)
            })
        });
        self.require_provider("declining an invite")?;
        // One transaction: the join and the leave it makes are durable
        // together, so a crash cannot leave an Active room the user
        // declined with no leave in the outbox (bead mimid-hehk.157).
        let refused_room = chat_room.clone();
        let joined = self
            .transaction(|agent| {
                match agent.join_now(number, true)? {
                    Ok(room) => {
                        tracing::info!(
                            name: "invite_declining",
                            number,
                            room_id = room.as_str(),
                            "joined a declined invite's group to leave it"
                        );
                        Ok(JoinedDecline::Joined(
                            agent.queue_declined_leave(room, accepted)?,
                        ))
                    }
                    // Refused (bead mimid-hehk.114): the invite is
                    // dropped already.
                    Err(why) => Ok(JoinedDecline::Refused(Declined::Kept {
                        room: refused_room,
                        why: NotSent::Unusable(why),
                    })),
                }
            })
            .await;
        // A failed join is rolled back whole; the invite is dropped after.
        let joined = match joined {
            Ok(joined) => joined,
            Err(
                error @ (AgentError::Mls { .. }
                | AgentError::Encoding { .. }
                | AgentError::Invalid(_)),
            ) => {
                self.transaction(|agent| agent.drop_invite(number)).await?;
                return Ok(Declined::Kept {
                    room: chat_room,
                    why: NotSent::Unusable(with_causes(&error)),
                });
            }
            Err(error) => return Err(error),
        };
        let after = match joined {
            JoinedDecline::Refused(done) => return Ok(done),
            JoinedDecline::Joined(after) => after,
        };
        #[cfg(feature = "fail-points")]
        self.fail_at(FailPoint::DeclineJoined)?;
        let (room, unplug) = match after {
            DeclinedAfterJoin::Done(done) => return Ok(done),
            DeclinedAfterJoin::Send { room, unplug } => (room, unplug),
        };
        let sent = if accepted {
            self.remove_clients(&room, outbox::Finish::RemoveThisClient, true)
                .await
        } else if unplug {
            self.remove_own_clients(&room).await
        } else {
            self.leave(&room).await
        };
        let queued = match sent {
            Ok(()) => false,
            Err(AgentError::UpdateQueued { .. }) => true,
            // Sent, and waiting for an answer in the outbox: queued too.
            Err(_) if self.waiting_departure(&room)?.is_some() => true,
            Err(error) => {
                self.transaction(|agent| {
                    agent.finish_leaving(&room)?;
                    agent.save()
                })
                .await?;
                return Ok(Declined::Kept {
                    room: Some(room),
                    why: NotSent::Refused(with_causes(&error)),
                });
            }
        };
        Ok(if accepted {
            Declined::RemovingThisDevice { room, queued }
        } else if unplug {
            Declined::Unplugging { room, queued }
        } else {
            Declined::Leaving { room, queued }
        })
    }

    /// Inside the transaction that joined a declined invite's room:
    /// queues the leave (or the unplug, or the removal of this device's
    /// own leaf) in that same transaction, so the join cannot be durable
    /// without it (bead mimid-hehk.157). `accepted` is whether another
    /// device of the user accepted the room.
    ///
    /// A refusal that sends nothing drops the group here, in this
    /// transaction too, and is [`Declined::Kept`]; a Commit that already
    /// removed this device is [`Declined::Out`].
    fn queue_declined_leave(
        &mut self,
        room: String,
        accepted: bool,
    ) -> Result<DeclinedAfterJoin, AgentError> {
        // A Commit held for the room may have removed this device already.
        if self.state.rooms.get(&room).map(|r| r.status) != Some(RoomStatus::Active) {
            return Ok(DeclinedAfterJoin::Done(Declined::Out { room }));
        }
        let list = participants(self.member(&room)?)?;
        let alone = list.len() <= 1;
        let unplug = !accepted && !alone && self.is_fixed_membership(&room)?;
        // A leave of an earlier join of this room may still be waiting.
        // It is sent (or reported) as before, never queued twice.
        if self.waiting_departure(&room)?.is_some() {
            return Ok(DeclinedAfterJoin::Send { room, unplug });
        }
        let (finish, index, siblings) = if accepted {
            (outbox::Finish::RemoveThisClient, None, false)
        } else if unplug {
            (outbox::Finish::RemoveOwnClients, None, true)
        } else {
            let index = list
                .iter()
                .position(|u| *u == self.me)
                .ok_or_else(|| AgentError::Invalid(format!("not in {room}'s participant list")))
                .and_then(|index| {
                    u32::try_from(index)
                        .map_err(|_| AgentError::Invalid("participant index".to_owned()))
                });
            let index = match index {
                Ok(index) => Some(index),
                Err(error) => return self.decline_kept(room, error),
            };
            (outbox::Finish::Leave { alone }, index, true)
        };
        // RFC 9420 §12.2: no client of this user can commit the Removes,
        // so a client of another user must be there to (room-policy-04
        // §8.1.2). As `remove_clients` refuses it.
        if accepted || unplug {
            match self.has_other_users_client(&room) {
                Ok(true) => {}
                Ok(false) => {
                    let error = AgentError::Invalid(format!(
                        "no client of another user is in {room} to commit the removal of yours"
                    ));
                    return self.decline_kept(room, error);
                }
                Err(error) => return self.decline_kept(room, error),
            }
        }
        let request = match self.leave_request(&room, index, siblings) {
            Ok(request) => request,
            Err(error) => return self.decline_kept(room, error),
        };
        match self.queue_update(&room, outbox::Kind::Proposals, &request, Some(&finish)) {
            Ok(_) => Ok(DeclinedAfterJoin::Send { room, unplug }),
            Err(error) => self.decline_kept(room, error),
        }
    }

    /// Inside [`Agent::queue_declined_leave`]'s transaction: drops the
    /// joined group locally and answers [`Declined::Kept`] with `error`,
    /// as a leave or removal the provider or hub refused does (decision
    /// mimid-1wgh.358).
    fn decline_kept(
        &mut self,
        room: String,
        error: AgentError,
    ) -> Result<DeclinedAfterJoin, AgentError> {
        self.finish_leaving(&room)?;
        Ok(DeclinedAfterJoin::Done(Declined::Kept {
            room: Some(room),
            why: NotSent::Refused(with_causes(&error)),
        }))
    }

    /// Inside a transaction: pending invite `number` is no longer
    /// pending, and its Welcome is not taken again; nothing is sent.
    fn drop_invite(&mut self, number: u64) -> Result<(), AgentError> {
        let index = self
            .state
            .invites
            .iter()
            .position(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?;
        let welcome = self
            .invite_material(number)
            .ok()
            .map(|(welcome, _)| welcome);
        let declined = self.state.invites.remove(index);
        self.drop_held_of_welcome(welcome.as_deref());
        self.state.consume_welcome(declined.digest);
        self.save()?;
        tracing::info!(
            name: "invite_dropped",
            number,
            "a declined invite was dropped here only"
        );
        Ok(())
    }

    /// Inside a transaction: pending invite `number`, whose Welcome
    /// failed staging for good with `why`, is no longer pending, its
    /// Welcome is not taken again, and the user is told; nothing is sent
    /// (bead mimid-hehk.279). Its place under [`MAX_PENDING_INVITES`]
    /// is free again.
    ///
    /// [`MAX_PENDING_INVITES`]: crate::state::MAX_PENDING_INVITES
    fn discard_invite(&mut self, number: u64, why: &MemberError) -> Result<(), AgentError> {
        let index = self
            .state
            .invites
            .iter()
            .position(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?;
        let welcome = self
            .invite_material(number)
            .ok()
            .map(|(welcome, _)| welcome);
        let discarded = self.state.invites.remove(index);
        self.drop_held_of_welcome(welcome.as_deref());
        self.state.consume_welcome(discarded.digest);
        // The whole chain: MemberError::Join alone says only "cannot
        // join the group".
        let why = with_causes(why);
        tracing::warn!(
            name: "agent_invite_discarded",
            number,
            error = %why,
            "a pending invite's Welcome failed staging for good; the invite was discarded"
        );
        self.deliver(vec![Event::Problem {
            room: discarded.room,
            description: format!("an invite could not be verified and was discarded: {why}"),
        }]);
        self.save()
    }

    /// Inside a transaction, for `welcome` (the MLSMessage, or `None`
    /// when it could not be read), a Welcome no longer kept as an invite
    /// or waiting for its tree: drops the messages held for its group,
    /// which no join will replay, unless another Welcome kept is for the
    /// same group (bead mimid-hehk.284). A Welcome this device cannot
    /// open names no group; then the held messages are only held to the
    /// smaller budget ([`crate::state::State::trim_held`]). The other
    /// Welcomes are read from their rows for it (bead mimid-hehk.319).
    pub(super) fn drop_held_of_welcome(&mut self, welcome: Option<&[u8]>) {
        let Some(group_id) = welcome.and_then(|welcome| {
            Member::welcome_group(&self.identity, welcome)
                .ok()
                .map(|group| group.group_id)
        }) else {
            self.state.trim_held();
            return;
        };
        if self.invited_groups().contains(&group_id) {
            self.state.trim_held();
        } else {
            self.state.drop_held(&held_keys(&group_id));
        }
    }

    /// Whether `room` is one this device joined only to leave it, because
    /// the user declined its invite ([`Agent::decline_invite`]).
    pub(super) fn is_declining(&self, room: &str) -> bool {
        self.state.declining.iter().any(|r| r == room)
    }

    /// The Welcomes waiting for [`Agent::join`], at most
    /// [`crate::MAX_PENDING_INVITES`] with the Welcomes waiting for their
    /// tree: past it a new one evicts the oldest from a non-contact, or is
    /// refused when every one is a contact's, either with an
    /// [`Event::Problem`] (bead mimid-hehk.318).
    pub fn invites(&self) -> Vec<PendingInvite> {
        self.state
            .invites
            .iter()
            .map(|i| PendingInvite {
                number: i.number,
                has_ratchet_tree: i.ratchet_tree.is_some(),
            })
            .collect()
    }

    /// Whether this agent's own role in `room` holds
    /// `canAddParticipant` (room-policy-04 §3), or the room has no role
    /// list to say otherwise. A refusal of keyMaterial for want of this
    /// capability is the room's, not the target's, so it is not a
    /// consent request (decision mimid-1wgh.369).
    fn may_add_participant(&self, room: &str) -> bool {
        // A self room is fixed at one user, whatever its roles say.
        if self.is_self_room(room).unwrap_or(false) {
            return false;
        }
        let (Ok(participants), Ok(capabilities)) =
            (self.participant_roles(room), self.role_capabilities(room))
        else {
            return true;
        };
        let me = normalized_uri(&self.me);
        // A fixed-membership room's creator names the other participants
        // in its first Commit, while it is the only one (room-policy-04
        // §5; decision mimid-1wgh.89).
        if self.is_fixed_membership(room).unwrap_or(false) {
            return participants.len() == 1
                && participants
                    .first()
                    .is_some_and(|(user, _)| normalized_uri(user) == me);
        }
        let Some((_, role)) = participants
            .iter()
            .find(|(user, _)| normalized_uri(user) == me)
        else {
            return true;
        };
        let Some((_, capabilities)) = capabilities.iter().find(|(index, _)| index == role) else {
            return true;
        };
        capabilities.contains(&Capability::CAN_ADD_PARTICIPANT)
    }

    /// What the consent records say about inviting `user` to `room`, and
    /// the request that then exists there (decision mimid-1wgh.369).
    ///
    /// A room grant, or an any-room grant without a room revoke, needs
    /// no request. A room revoke, or an any-room revoke without a room
    /// grant, refuses the invite without one. Otherwise the request is
    /// made at the room's scope unless one is already pending there or
    /// for any room. A request-endpoint failure is returned as
    /// [`InviteConsent::Failed`], so the caller can still try
    /// KeyMaterial once.
    async fn invite_consent(
        &mut self,
        user: &str,
        room: &str,
    ) -> Result<InviteConsent, AgentError> {
        let requester = normalized_uri(&self.me).into_owned();
        let target = normalized_uri(user).into_owned();
        let room = normalized_uri(room).into_owned();
        let records = self.provider.handle().consents().await?;
        let mut room_decision = None;
        let mut any_decision = None;
        let mut room_requested = false;
        let mut any_requested = false;
        for record in records {
            if normalized_uri(&record.requester) != requester
                || normalized_uri(&record.target) != target
            {
                continue;
            }
            match record.room.as_deref().map(normalized_uri) {
                Some(scope) if scope == room => {
                    room_decision = record.decision;
                    room_requested = record.requested;
                }
                None => {
                    any_decision = record.decision;
                    any_requested = record.requested;
                }
                _ => {}
            }
        }
        if room_decision.as_deref() == Some("grant") {
            return Ok(InviteConsent::NotNeeded);
        }
        if room_decision.as_deref() == Some("revoke") {
            return Ok(InviteConsent::Refused(
                KeyMaterialUserCode::NoConsentForThisRoom,
            ));
        }
        if any_decision.as_deref() == Some("grant") {
            return Ok(InviteConsent::NotNeeded);
        }
        if any_decision.as_deref() == Some("revoke") {
            return Ok(InviteConsent::Refused(KeyMaterialUserCode::NoConsent));
        }
        if room_requested || any_requested {
            return Ok(InviteConsent::Pending {
                already_pending: true,
            });
        }
        let create_error = match self
            .provider
            .create_consent_in_room(&self.me, user, room.as_ref(), None)
            .await
        {
            Ok(()) => {
                return Ok(InviteConsent::Pending {
                    already_pending: false,
                });
            }
            Err(error) => error,
        };
        // The create may have lost a race, or its answer may have been
        // lost: look at the scope again before making a second record or
        // reporting the request undelivered.
        let Ok(records) = self.provider.handle().consents().await else {
            return Ok(InviteConsent::Failed(create_error));
        };
        let existing = records.into_iter().find(|record| {
            normalized_uri(&record.requester) == requester
                && normalized_uri(&record.target) == target
                && record.room.as_deref().map(normalized_uri).as_deref() == Some(room.as_str())
        });
        let Some(existing) = existing else {
            return Ok(InviteConsent::Failed(create_error));
        };
        if existing.requested {
            return Ok(InviteConsent::Pending {
                already_pending: true,
            });
        }
        match existing.decision.as_deref() {
            Some("grant") => return Ok(InviteConsent::NotNeeded),
            Some("revoke") => {
                return Ok(InviteConsent::Refused(
                    KeyMaterialUserCode::NoConsentForThisRoom,
                ));
            }
            _ => {}
        }
        match self
            .provider
            .update_consent(&existing.id, Some(true), None)
            .await
        {
            Ok(()) => Ok(InviteConsent::Pending {
                already_pending: false,
            }),
            Err(error) => Ok(InviteConsent::Failed(error)),
        }
    }

    /// The automatic reciprocal grant `grant` owes, from the records
    /// this account holds: whether the invitee has already granted or
    /// revoked this user at the room's scope or at any scope (decision
    /// mimid-1wgh.369). A room revoke wins over an any-room grant, and a
    /// room grant over an any-room revoke, as the consent decision does.
    fn reciprocal_decision(
        records: &[ConsentRecord],
        me: &str,
        invitee: &str,
        room: &str,
    ) -> ReciprocalDecision {
        let me = normalized_uri(me);
        let invitee = normalized_uri(invitee);
        let room = normalized_uri(room);
        let mut exact = None;
        let mut any_room = None;
        for record in records {
            if normalized_uri(&record.requester) != invitee || normalized_uri(&record.target) != me
            {
                continue;
            }
            match record.room.as_deref().map(normalized_uri) {
                Some(record_room) if record_room == room => exact = record.decision.clone(),
                None => any_room = record.decision.clone(),
                _ => {}
            }
        }
        if exact.as_deref() == Some("revoke") {
            ReciprocalDecision::Revoked
        } else if exact.as_deref() == Some("grant") {
            ReciprocalDecision::Satisfied
        } else if any_room.as_deref() == Some("revoke") {
            ReciprocalDecision::Revoked
        } else if any_room.as_deref() == Some("grant") {
            ReciprocalDecision::Satisfied
        } else {
            ReciprocalDecision::Grant
        }
    }

    /// The id of the exact room record for `invitee` and `room` in
    /// `records`, if there is one: the record an automatic grant updates
    /// rather than creates (decision mimid-1wgh.369).
    fn reciprocal_record_id(
        records: &[ConsentRecord],
        me: &str,
        invitee: &str,
        room: &str,
    ) -> Option<String> {
        let me = normalized_uri(me);
        let invitee = normalized_uri(invitee);
        let room = normalized_uri(room);
        records
            .iter()
            .find(|record| {
                normalized_uri(&record.requester) == invitee
                    && normalized_uri(&record.target) == me
                    && record.room.as_deref().map(normalized_uri).as_deref() == Some(room.as_ref())
            })
            .map(|record| record.id.clone())
    }

    fn is_already_exists(error: &AgentError) -> bool {
        matches!(error, AgentError::Method { kind, .. } if kind == "alreadyExists")
    }

    /// How an automatic grant attempt that failed for `error` ends: a
    /// refusal ends it, anything else is retried (decision
    /// mimid-1wgh.369).
    fn reciprocal_refusal(grant: &ReciprocalGrant, error: AgentError) -> ReciprocalAttempt {
        let description = format!(
            "the reciprocal consent grant for {} in {} failed: {}",
            grant.invitee,
            grant.room,
            with_causes(&error)
        );
        match error.request_outcome() {
            RequestOutcome::Refused => ReciprocalAttempt::Ended(description),
            RequestOutcome::Unknown | RequestOutcome::RetryLater => {
                ReciprocalAttempt::Retry(description)
            }
        }
    }

    /// The account's consent records, for an automatic grant's decision
    /// (decision mimid-1wgh.369). Kept as a small future of its own so
    /// the flush's loop does not carry the whole live-stream call in its
    /// state machine (AGENTS.md's stack note).
    fn reciprocal_records(
        &self,
    ) -> impl Future<Output = Result<Vec<ConsentRecord>, AgentError>> + Send {
        let provider = self.provider.handle();
        async move { provider.consents().await }
    }

    /// Creates or updates the exact-scope grant of `grant`: the
    /// operation [`Agent::allow_in_room`] performs, called directly so
    /// its future is small. `exact` is the existing record's id, if any.
    async fn write_reciprocal_grant(
        &mut self,
        grant: &ReciprocalGrant,
        exact: Option<String>,
    ) -> Result<(), AgentError> {
        let me = normalized_uri(&self.me).into_owned();
        match exact {
            Some(id) => self.provider.update_consent(&id, None, Some("grant")).await,
            None => {
                self.provider
                    .create_consent_in_room(&grant.invitee, &me, &grant.room, Some("grant"))
                    .await
            }
        }
    }

    /// Whether `grant`'s retry deadline has passed on this device's
    /// clock. The deadline runs from when it became ready, so an invite
    /// that waited in the outbox for acceptance keeps its full window
    /// (decision mimid-1wgh.369).
    fn reciprocal_deadline_passed(&self, grant: &ReciprocalGrant) -> bool {
        let ready_at = grant.ready_ms.unwrap_or(grant.created_ms);
        let deadline_ms =
            u64::try_from(RECIPROCAL_GRANT_RETRY_DEADLINE.as_millis()).unwrap_or(u64::MAX);
        self.wall_now_ms().saturating_sub(ready_at) >= deadline_ms
    }

    /// The deadline warning's text for `grant` (decision
    /// mimid-1wgh.369).
    fn reciprocal_deadline_detail(grant: &ReciprocalGrant) -> String {
        let detail = grant
            .last_error
            .clone()
            .unwrap_or_else(|| "no acknowledgement was received".to_owned());
        format!(
            "the reciprocal consent grant for {} in {} was not confirmed \
             within the retry deadline: {detail}",
            grant.invitee, grant.room
        )
    }

    /// Removes `grant`, past its retry deadline, and returns the warning
    /// that says so (decision mimid-1wgh.369).
    fn expire_reciprocal_grant(
        &mut self,
        id: i64,
        grant: &ReciprocalGrant,
    ) -> ReciprocalGrantWarning {
        self.state.reciprocal_grants.remove(&id);
        ReciprocalGrantWarning {
            room: grant.room.clone(),
            invitee: grant.invitee.clone(),
            description: Self::reciprocal_deadline_detail(grant),
        }
    }

    /// One flush of one due reciprocal grant (decision mimid-1wgh.369):
    /// whether it changed the map, and a warning to show, if any.
    async fn flush_reciprocal_grant_one(
        &mut self,
        id: i64,
        grant: ReciprocalGrant,
    ) -> (bool, Option<ReciprocalGrantWarning>) {
        if self.reciprocal_deadline_passed(&grant) {
            return (true, Some(self.expire_reciprocal_grant(id, &grant)));
        }
        // The same exact-scope operation as Agent::allow_in_room. It is
        // done here rather than by calling it so the grant's network
        // calls are not nested inside another large future: this runs
        // under a front end's request, where the stack is the runtime's
        // worker stack (AGENTS.md's stack note).
        let outcome = match self.reciprocal_records().await {
            Err(error) => ReciprocalAttempt::Retry(format!(
                "the consent records could not be read: {}",
                with_causes(&error)
            )),
            Ok(records) => {
                if self.reciprocal_deadline_passed(&grant) {
                    return (true, Some(self.expire_reciprocal_grant(id, &grant)));
                }
                let decision =
                    Self::reciprocal_decision(&records, &self.me, &grant.invitee, &grant.room);
                match decision {
                    ReciprocalDecision::Satisfied => ReciprocalAttempt::Satisfied,
                    ReciprocalDecision::Revoked => ReciprocalAttempt::Ended(format!(
                        "{} has revoked consent for this room; no automatic grant was made",
                        grant.invitee
                    )),
                    ReciprocalDecision::Grant => {
                        let exact = Self::reciprocal_record_id(
                            &records,
                            &self.me,
                            &grant.invitee,
                            &grant.room,
                        );
                        if self.reciprocal_deadline_passed(&grant) {
                            ReciprocalAttempt::Ended(Self::reciprocal_deadline_detail(&grant))
                        } else {
                            match self.write_reciprocal_grant(&grant, exact).await {
                                Ok(()) => ReciprocalAttempt::Granted,
                                Err(error) if Self::is_already_exists(&error) => {
                                    // The create may have lost a race, or its
                                    // answer may have been lost after the
                                    // server wrote it. Read the scope again
                                    // and make the same grant.
                                    match self.reciprocal_records().await {
                                        Err(error) => ReciprocalAttempt::Retry(format!(
                                            "the consent record could not be read after \
                                             alreadyExists: {}",
                                            with_causes(&error)
                                        )),
                                        Ok(records) => {
                                            if self.reciprocal_deadline_passed(&grant) {
                                                ReciprocalAttempt::Ended(
                                                    Self::reciprocal_deadline_detail(&grant),
                                                )
                                            } else {
                                                let decision = Self::reciprocal_decision(
                                                    &records,
                                                    &self.me,
                                                    &grant.invitee,
                                                    &grant.room,
                                                );
                                                match decision {
                                                    ReciprocalDecision::Satisfied => {
                                                        ReciprocalAttempt::Satisfied
                                                    }
                                                    ReciprocalDecision::Revoked => {
                                                        ReciprocalAttempt::Ended(format!(
                                                            "{} has revoked consent for this room; \
                                                             no automatic grant was made",
                                                            grant.invitee
                                                        ))
                                                    }
                                                    ReciprocalDecision::Grant => {
                                                        let exact = Self::reciprocal_record_id(
                                                            &records,
                                                            &self.me,
                                                            &grant.invitee,
                                                            &grant.room,
                                                        );
                                                        if exact.is_none() {
                                                            ReciprocalAttempt::Retry(
                                                                "the consent record exists but could not \
                                                                 be read again"
                                                                    .to_owned(),
                                                            )
                                                        } else if self
                                                            .reciprocal_deadline_passed(&grant)
                                                        {
                                                            ReciprocalAttempt::Ended(
                                                                Self::reciprocal_deadline_detail(
                                                                    &grant,
                                                                ),
                                                            )
                                                        } else {
                                                            match self
                                                                .write_reciprocal_grant(
                                                                    &grant, exact,
                                                                )
                                                                .await
                                                            {
                                                                Ok(()) => {
                                                                    ReciprocalAttempt::Granted
                                                                }
                                                                Err(error) => {
                                                                    Self::reciprocal_refusal(
                                                                        &grant, error,
                                                                    )
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(error) => Self::reciprocal_refusal(&grant, error),
                            }
                        }
                    }
                }
            }
        };
        match outcome {
            ReciprocalAttempt::Satisfied | ReciprocalAttempt::Granted => {
                self.state.reciprocal_grants.remove(&id);
                (true, None)
            }
            ReciprocalAttempt::Retry(detail) => {
                if self.reciprocal_deadline_passed(&grant) {
                    let mut overdue = grant.clone();
                    overdue.last_error = Some(detail);
                    return (true, Some(self.expire_reciprocal_grant(id, &overdue)));
                }
                let now = self.wall_now_ms();
                let Some(entry) = self.state.reciprocal_grants.get_mut(&id) else {
                    return (false, None);
                };
                let first = entry.last_error.is_none();
                entry.failures = entry.failures.saturating_add(1);
                let wait = outbox::RETRY.delay(entry.failures, None);
                entry.retry_at =
                    now.saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
                entry.last_error = Some(detail.clone());
                if !first {
                    return (true, None);
                }
                (
                    true,
                    Some(ReciprocalGrantWarning {
                        room: grant.room.clone(),
                        invitee: grant.invitee.clone(),
                        description: format!(
                            "the reciprocal consent grant for {} in {} is pending: {detail}",
                            grant.invitee, grant.room
                        ),
                    }),
                )
            }
            ReciprocalAttempt::Ended(detail) => {
                self.state.reciprocal_grants.remove(&id);
                (
                    true,
                    Some(ReciprocalGrantWarning {
                        room: grant.room.clone(),
                        invitee: grant.invitee.clone(),
                        description: detail,
                    }),
                )
            }
        }
    }

    /// Flushes the automatic reciprocal grants whose invite Commits have
    /// been accepted (decision mimid-1wgh.369), outside any database
    /// transaction. A grant is cleared only after the server's Ack, which
    /// follows its local write; an ambiguous answer leaves it for the
    /// next sync, which repeats the same idempotent create or update.
    /// Returns the warnings to show.
    pub(super) async fn flush_reciprocal_grants(&mut self) -> Vec<ReciprocalGrantWarning> {
        let ready: Vec<(i64, ReciprocalGrant)> = self
            .state
            .reciprocal_grants
            .iter()
            .filter(|(_, grant)| grant.state == ReciprocalGrantState::ReadyToGrant)
            .map(|(id, grant)| (*id, grant.clone()))
            .collect();
        let mut warnings = Vec::new();
        let mut changed = false;
        for (id, grant) in ready {
            if !self.state.reciprocal_grants.contains_key(&id) {
                continue;
            }
            // The deadline is checked before any network write: an
            // overdue obligation ends with a warning, and a success
            // after the deadline is not allowed to make the grant.
            if self.reciprocal_deadline_passed(&grant) {
                warnings.push(self.expire_reciprocal_grant(id, &grant));
                changed = true;
                continue;
            }
            if grant.retry_at > self.wall_now_ms() {
                continue;
            }
            let (changed_one, warning) = self.flush_reciprocal_grant_one(id, grant).await;
            changed |= changed_one;
            warnings.extend(warning);
        }
        if !warnings.is_empty() {
            self.deliver(
                warnings
                    .iter()
                    .map(|warning| Event::Problem {
                        room: Some(warning.room.clone()),
                        description: warning.description.clone(),
                    })
                    .collect(),
            );
        }
        if changed && let Err(error) = self.save_now().await {
            tracing::warn!(
                name: "agent_reciprocal_grants_not_saved",
                error = &error as &dyn std::error::Error,
                "the reciprocal consent grants could not be saved; the next sync tries again"
            );
        }
        warnings
    }

    /// The automatic reciprocal grants this agent still owes, for a
    /// front end's `consents` listing (decision mimid-1wgh.369).
    #[must_use]
    pub fn reciprocal_grant_status(&self) -> Vec<crate::ReciprocalGrantStatus> {
        self.state
            .reciprocal_grants
            .values()
            .map(|grant| crate::ReciprocalGrantStatus {
                invitee: grant.invitee.clone(),
                room: grant.room.clone(),
                phase: match grant.state {
                    ReciprocalGrantState::AwaitingAcceptance => {
                        crate::ReciprocalGrantPhase::AwaitingAcceptance
                    }
                    ReciprocalGrantState::ReadyToGrant => crate::ReciprocalGrantPhase::ReadyToGrant,
                },
                created_ms: grant.created_ms,
                ready_ms: grant.ready_ms,
                retry_at: grant.retry_at,
                last_error: grant.last_error.clone(),
            })
            .collect()
    }

    /// The warning of a pending reciprocal grant for `invitee` in
    /// `room`, if there is one, for [`Agent::invite`]'s outcome.
    fn reciprocal_warning(&self, room: &str, invitee: &str) -> Option<String> {
        let invitee = normalized_uri(invitee);
        self.state
            .reciprocal_grants
            .values()
            .find(|grant| grant.room == room && normalized_uri(&grant.invitee) == invitee)
            .map(|grant| {
                grant.last_error.clone().unwrap_or_else(|| {
                    format!(
                        "the reciprocal consent grant for {} in {room} is pending",
                        grant.invitee
                    )
                })
            })
    }

    /// Marks the reciprocal grant of outbox entry `entry` ready to
    /// flush, when it has one, and stamps when it became ready so its
    /// retry deadline starts then (decision mimid-1wgh.369).
    pub(super) fn mark_reciprocal_ready(&mut self, entry: i64) {
        let now = self.wall_now_ms();
        if let Some(grant) = self.state.reciprocal_grants.get_mut(&entry) {
            if grant.state != ReciprocalGrantState::ReadyToGrant {
                grant.state = ReciprocalGrantState::ReadyToGrant;
                grant.ready_ms = Some(now);
            } else if grant.ready_ms.is_none() {
                grant.ready_ms = Some(now);
            }
        }
    }

    /// Settles the reciprocal grant of outbox entry `entry` when the
    /// entry itself is going away without a definite answer. A sent
    /// entry is ambiguous, so its grant stays ready; one definitely
    /// never sent, such as an invite held behind another entry until it
    /// expired, takes its obligation with it (decision mimid-1wgh.369).
    pub(super) fn settle_reciprocal_after_outbox_loss(&mut self, entry: &outbox::Pending) {
        let Some(grant) = self.state.reciprocal_grants.get(&entry.id) else {
            return;
        };
        if grant.state == ReciprocalGrantState::ReadyToGrant {
            return;
        }
        if entry.sent {
            self.mark_reciprocal_ready(entry.id);
        } else {
            self.state.reciprocal_grants.remove(&entry.id);
        }
    }

    /// Drops the reciprocal grant of outbox entry `entry`, when it has
    /// one: the invite was definitely refused, or the entry is known
    /// never to have been sent (decision mimid-1wgh.369).
    pub(super) fn drop_reciprocal(&mut self, entry: i64) {
        self.state.reciprocal_grants.remove(&entry);
    }

    /// Adds `user` to `room`: their KeyPackages through KeyMaterial/fetch
    /// (protocol-07 §5.2), then one Commit with the Adds and one
    /// ParticipantListUpdate (§3.2). The server fans the Commit and the
    /// Welcome out.
    ///
    /// If key material is refused for want of consent, a room-scoped
    /// request is made first and the result is
    /// [`InviteOutcome::ConsentRequested`], without consuming a
    /// KeyPackage (decision mimid-1wgh.369). An explicit revoke makes no
    /// request and no KeyMaterial/fetch.
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] if the provider has not been reached since
    /// the agent started without it; [`AgentError::Invalid`] for a `user`
    /// that is not a user URI or is already a participant, for an X.509
    /// KeyPackage that does not validate, for a KeyPackage that presents
    /// another SCID than the one `user` is pinned to, or none where one is
    /// pinned (a security refusal a front end should show), and, before
    /// any KeyPackage is fetched, while an entry of `room` waits in the
    /// outbox (bead mimid-hehk.90);
    /// [`AgentError::NoKeyMaterial`] if the user has not consented or has
    /// no usable KeyPackage, [`AgentError::Refused`] if the hub refuses the
    /// Commit, [`AgentError::UpdateQueued`] if it is queued, and the
    /// errors of building it.
    #[tracing::instrument(
        level = "debug",
        name = "agent_invite",
        skip_all,
        fields(room_id = %room, user = %user)
    )]
    pub async fn invite(&mut self, room: &str, user: &str) -> Result<InviteOutcome, AgentError> {
        let (outcome, target) = self.invite_inner(room, user).await?;
        if !matches!(outcome, InviteOutcome::Invited { .. }) {
            return Ok(outcome);
        }
        // The Commit was accepted. Flush its reciprocal grant here, so a
        // caller that is not polling learns at once when it is still
        // pending; the membership stays regardless (decision
        // mimid-1wgh.369). This is outside `invite_inner`'s future so
        // that large state machine is not on the stack while the
        // provider is called (AGENTS.md's stack note).
        let warnings = Box::pin(self.flush_reciprocal_grants()).await;
        let warning = self.reciprocal_warning(room, &target).or_else(|| {
            warnings
                .into_iter()
                .find(|warning| {
                    warning.room == room
                        && normalized_uri(&warning.invitee) == normalized_uri(&target)
                })
                .map(|warning| warning.description)
        });
        Ok(InviteOutcome::Invited { warning })
    }

    /// [`Agent::invite`] up to and including the invite's Commit, with
    /// the verified identity of the invitee for the reciprocal grant.
    async fn invite_inner(
        &mut self,
        room: &str,
        user: &str,
    ) -> Result<(InviteOutcome, String), AgentError> {
        self.require_provider("inviting a user")?;
        if user_uri_domain(user).is_none() {
            return Err(AgentError::Invalid(format!("{user} is not a user URI")));
        }
        let before = participants(self.member(room)?)?;
        if before
            .iter()
            .any(|u| normalized_uri(u) == normalized_uri(user))
        {
            return Err(AgentError::Invalid(format!(
                "{user} is already a participant"
            )));
        }
        let did_webvh_room = self
            .member(room)?
            .did_webvh_heads(&self.identity)
            .ok()
            .flatten()
            .and(self.identity.did_webvh_code_points());
        let required = required_capabilities(did_webvh_room);
        let request_required = RequiredCapabilities::tls_deserialize_exact(&required)
            .map_err(|e| AgentError::encoding("own RequiredCapabilities", e))?;
        // Before the KeyPackages are fetched, so a Commit that could not
        // be built uses up none of them, and before a consent request is
        // made: at the cap the automatic invitation is refused with no
        // side effect (decision mimid-1wgh.369).
        self.nothing_waits(room)?;
        self.check_reciprocal_grant_capacity()?;
        let may_add = self.may_add_participant(room);
        // Boxed: the state machine (record lookup, create, refresh) is
        // large enough to overflow a worker's stack when it is inlined
        // into every invite's future (AGENTS.md's stack note).
        let consent = Box::pin(self.invite_consent(user, room)).await?;
        let (request_pending, request_error) = match consent {
            InviteConsent::NotNeeded => (None, None),
            InviteConsent::Refused(code) => {
                return Err(AgentError::NoKeyMaterial {
                    user: user.to_owned(),
                    code: code.name().to_owned(),
                    request_error: None,
                });
            }
            InviteConsent::Pending { already_pending } => (Some(already_pending), None),
            InviteConsent::Failed(error) => (None, Some(Box::new(error))),
        };
        let request = key_material_request(&self.me, user, room, &required)?;
        let response = self.provider.key_material(&request).await?;
        match response.user_status {
            KeyMaterialUserCode::Success | KeyMaterialUserCode::PartialSuccess => {}
            KeyMaterialUserCode::NoConsent | KeyMaterialUserCode::NoConsentForThisRoom => {
                if let Some(already_pending) = request_pending.filter(|_| may_add) {
                    return Ok((
                        InviteOutcome::ConsentRequested {
                            user: user.to_owned(),
                            room: room.to_owned(),
                            already_pending,
                        },
                        user.to_owned(),
                    ));
                }
                return Err(AgentError::NoKeyMaterial {
                    user: user.to_owned(),
                    code: response.user_status.name().to_owned(),
                    request_error,
                });
            }
            code => {
                return Err(AgentError::NoKeyMaterial {
                    user: user.to_owned(),
                    code: code.name().to_owned(),
                    request_error,
                });
            }
        }
        let mut target = user.to_owned();
        let mut key_packages = Vec::new();
        for client in &response.clients {
            if let ClientKeyMaterial::Success { key_package, .. } = client {
                let info = key_package
                    .verify(SystemTime::now())
                    .map_err(|e| AgentError::encoding("a KeyPackage does not verify", e))?;
                // In a did_webvh room the KeyPackage must also list the
                // record component, which the request could not ask for
                // (decision mimid-1wgh.4.81.36); one that does not could
                // not be added, so it is not used.
                if let Some(code_points) = did_webvh_room
                    && !mimi_mls::didwebvh::key_package_lists_record(
                        &info,
                        &request_required,
                        code_points,
                    )
                {
                    tracing::info!(
                        name: "key_package_without_did_webvh_record",
                        "a KeyPackage from a did_webvh room's keyMaterial request does not list \
                         the record component; not used"
                    );
                    continue;
                }
                // An x509 KeyPackage must validate against this agent's
                // anchors now: refused here, where the agent adds the
                // user itself, though only reported for a member already
                // in a room (decision mimid-1wgh.190; module crate::x509).
                let x509 = match self.identity.x509_trust() {
                    Some(trust) => info.x509(trust, unix_now()).map_err(|e| {
                        AgentError::Invalid(format!(
                            "an X.509 KeyPackage for {user} does not validate: {}",
                            with_causes(&e)
                        ))
                    })?,
                    None => None,
                };
                let x509_user = x509.as_ref().and_then(|x509| x509.user_uri());
                // A did_webvh KeyPackage names its user in its verified log
                // (decision mimid-1wgh.4.81.21).
                let did_webvh = match self.identity.did_webvh_code_points() {
                    Some(code_points) => info.did_webvh(code_points).map_err(|e| {
                        AgentError::malformed(
                            "KeyMaterial/fetch",
                            format!(
                                "a did_webvh KeyPackage does not verify: {}",
                                with_causes(&e)
                            ),
                        )
                    })?,
                    None => None,
                };
                // The URI as given may be another spelling of the one in
                // the credential (RFC 3986 §6.2.2; decision mimid-1wgh.52):
                // compare normal forms, then use the credential's bytes.
                // An x509 KeyPackage names its user in its one user URI SAN
                // (decision mimid-1wgh.187).
                let identity = match (&did_webvh, &x509_user) {
                    (Some(log), _) => mimi_mls::didwebvh::mimi_user_uri(log),
                    (None, Some(uri)) => Some(uri.as_str()),
                    (None, None) => info
                        .identity()
                        .and_then(|bytes| std::str::from_utf8(bytes).ok()),
                }
                .ok_or_else(|| {
                    AgentError::malformed("KeyMaterial/fetch", "a KeyPackage names no user")
                })?;
                if normalized_uri(identity) != normalized_uri(user) {
                    return Err(AgentError::malformed(
                        "KeyMaterial/fetch",
                        format!("a KeyPackage for another identity ({identity})"),
                    ));
                }
                // draft-atwood-mls-didwebvh-credential-01 §Reference
                // Identifiers: the SCID pinned for this contact.
                let mut pins = self.state.pinned_scids.clone();
                if let Pin::Changed { pinned, presented } = check_pin(
                    &mut pins,
                    &normalized_uri(identity),
                    did_webvh.as_ref().map(|log| log.scid()),
                ) {
                    // Kept for Agent::accept_identity: the contact has no
                    // leaf in a room this agent shares to read it from
                    // again (docs/design/identity-trust.md §4.2). The
                    // refusal stands if it cannot be kept.
                    if let Some(scid) = &presented {
                        self.state
                            .record_presented_scid(&normalized_uri(identity), scid);
                        if let Err(e) = self.save_now().await {
                            tracing::warn!(
                                name: "presented_scid_not_saved",
                                error = &e as &dyn std::error::Error,
                                "the SCID a refused KeyPackage presented was not saved"
                            );
                        }
                    }
                    return Err(AgentError::Invalid(format!(
                        "{identity} is pinned to SCID {pinned}, and a KeyPackage presents {}",
                        presented.as_deref().unwrap_or("a BasicCredential")
                    )));
                }
                self.state.pinned_scids = pins;
                target = identity.to_owned();
                key_packages.push(encode(key_package)?);
            }
        }
        if key_packages.is_empty() {
            return Err(AgentError::NoKeyMaterial {
                user: user.to_owned(),
                code: "no usable KeyPackage".to_owned(),
                request_error,
            });
        }
        let adds: Vec<&[u8]> = key_packages.iter().map(Vec::as_slice).collect();
        let role = self.member_role(room)?;
        let update = list_change(vec![], &[target.as_str()], role)?;
        let grant = outbox::Finish::ReciprocalGrant {
            invitee: target.clone(),
        };
        self.commit_with_finish(room, &adds, &[], &[update], "invite", Some(&grant))
            .await?;
        Ok((InviteOutcome::Invited { warning: None }, target))
    }

    /// The user URI of the member that sent pending invite `number`: the
    /// identity in the credential of the leaf that signed the Welcome's
    /// GroupInfo (RFC 9420 §12.4.3.1). Read without joining; the invite
    /// stays pending and its KeyPackage unused, so a caller can decide
    /// from it whether to [`Agent::join`].
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchInvite`], or the MLS error of staging the
    /// Welcome.
    pub fn inviter(&self, number: u64) -> Result<String, AgentError> {
        let (welcome, tree) = self.invite_material(number)?;
        let identity = Member::welcome_sender(&self.identity, &welcome, tree.as_deref())
            .map_err(|e| AgentError::mls("reading the Welcome", e))?;
        Ok(String::from_utf8_lossy(&identity).into_owned())
    }

    /// The inviter, room URI and room name of pending invite `number`,
    /// from one staging of its Welcome (RFC 9420 §12.4.3.1), checked as
    /// [`Member::welcome_details`] checks it: the GroupInfo signature, the
    /// tree, and the inviter's credential bound to its leaf; the rest of
    /// what [`Agent::join`] checks is left to the join. Read without joining, as
    /// [`Agent::inviter`] is: OpenMLS consumes the KeyPackage only when a
    /// staged Welcome becomes a group, so the invite stays pending and
    /// [`Agent::join`] can still use it.
    ///
    /// The staging is done once per invite, and once more when its ratchet
    /// tree arrives: a later call answers from what it gave (bead
    /// mimid-hehk.9), since nothing it verified can change while the
    /// invite is pending. [`Agent::join`] stages the Welcome again
    /// whatever this kept.
    ///
    /// A staging that fails for good, because of the Welcome itself
    /// (malformed, failing verification, or for none of this device's
    /// KeyPackages), discards the invite in one transaction: it leaves
    /// [`Agent::invites`] and the `pending_invite` table, its Welcome is
    /// not taken again if delivered again, and an [`Event::Problem`]
    /// tells the user (bead mimid-hehk.279, Mark 2026-12-12). One that
    /// fails in this device's storage keeps the invite, and the next call
    /// stages it again.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchInvite`]; [`AgentError::InviteDiscarded`] when
    /// the invite was discarded; the MLS error of a staging that may pass
    /// later; and the errors of saving the state.
    pub async fn invite_details(&mut self, number: u64) -> Result<InviteDetails, AgentError> {
        #[cfg(feature = "fail-points")]
        self.fail_at(FailPoint::ReadInvite)?;
        // An invite gone (joined or declined) leaves the cache here, the
        // one place that reads it.
        let invites = &self.state.invites;
        self.staged_invites
            .retain(|n, _| invites.iter().any(|i| i.number == *n));
        let has_ratchet_tree = invites
            .iter()
            .find(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?
            .ratchet_tree
            .is_some();
        // The staging is a function of the Welcome, the tree and this
        // device's KeyPackage keys, none of which changes while the
        // invite is pending under this number but the tree, which only
        // arrives (bead mimid-hehk.9). Only a staging that succeeded is
        // kept: one that failed for good discards the invite, and one
        // that failed in storage is tried again at the next call (bead
        // mimid-hehk.279).
        let cached = self
            .staged_invites
            .get(&number)
            .filter(|staged| staged.has_ratchet_tree == has_ratchet_tree);
        let details = match cached {
            Some(staged) => staged.details.clone(),
            None => {
                let (welcome, tree) = self.invite_material(number)?;
                #[cfg(feature = "fail-points")]
                {
                    self.welcome_stagings += 1;
                }
                let details =
                    match Member::welcome_details(&self.identity, &welcome, tree.as_deref()) {
                        Ok(details) => details,
                        Err(e) if welcome_fails_for_good(&e) => {
                            self.transaction(|agent| agent.discard_invite(number, &e))
                                .await?;
                            return Err(AgentError::InviteDiscarded {
                                number,
                                source: e.into(),
                            });
                        }
                        Err(e) => return Err(AgentError::mls("reading the Welcome", e)),
                    };
                self.staged_invites.insert(
                    number,
                    StagedInvite {
                        has_ratchet_tree,
                        details: details.clone(),
                    },
                );
                details
            }
        };
        let metadata = details.group.components.get(&ROOM_METADATA);
        // room-policy-04 §5, as `Agent::base_room_policy` reads it from
        // a joined room: the Welcome carries the same component.
        let parent = details
            .group
            .components
            .get(&BASE_ROOM_POLICY)
            .and_then(|data| BaseRoomPolicy::tls_deserialize_exact(data).ok())
            .and_then(|base| {
                bool::from(base.parent_dependant)
                    .then(|| base.parent_room.first().map(|uri| uri.as_str().to_owned()))
                    .flatten()
            });
        let chat_room = self
            .state
            .invites
            .iter()
            .find(|i| i.number == number)
            .and_then(|i| i.room.as_deref());
        let call = details.group.components.contains_key(&CALL_ROOM);
        Ok(InviteDetails {
            inviter: String::from_utf8_lossy(&details.sender).into_owned(),
            room: room_of_group(
                &details.group.group_id,
                metadata.map(Vec::as_slice),
                chat_room,
            ),
            room_name: metadata
                .and_then(|data| RoomMetaData::tls_deserialize_exact(data).ok())
                .map(|metadata| metadata.room_name.as_str().to_owned()),
            parent,
            call,
        })
    }

    /// The Welcome and ratchet tree (if any) of pending invite `number`,
    /// each read from its row once saved (beads mimid-hehk.274,
    /// mimid-hehk.319).
    pub(super) fn invite_material(
        &self,
        number: u64,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), AgentError> {
        use crate::state::Octets;
        let invite = self
            .state
            .invites
            .iter()
            .find(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?;
        let not_in_row = |what: &str| AgentError::State {
            path: self.dir.path().to_owned(),
            detail: format!("{what} of invite {number} is not in its row"),
            source: None,
        };
        let row = if invite.welcome == Octets::Stored || invite.ratchet_tree == Some(Octets::Stored)
        {
            crate::state::invite_octets(self.db(), number)
                .map_err(|e| self.dir.database_error("reading an invite's Welcome", e))?
        } else {
            None
        };
        let welcome = match &invite.welcome {
            Octets::Unsaved(welcome) => welcome.clone(),
            Octets::Stored => row
                .as_ref()
                .map(|(welcome, _)| welcome.clone())
                .ok_or_else(|| not_in_row("the Welcome"))?,
        };
        let tree = match &invite.ratchet_tree {
            None => None,
            Some(Octets::Unsaved(tree)) => Some(tree.clone()),
            Some(Octets::Stored) => Some(
                row.and_then(|(_, tree)| tree)
                    .ok_or_else(|| not_in_row("the ratchet tree"))?,
            ),
        };
        Ok((welcome, tree))
    }

    /// Joins the room of pending invite `number` from its Welcome, and
    /// returns the room URI. Messages for the room that arrived before the
    /// join are processed; their events come with the next
    /// [`Agent::poll`]. A message of an epoch before the one the Welcome
    /// puts this device in, now or later, is skipped without an event:
    /// the device holds no secret to read it with (decision
    /// mimid-1wgh.181).
    ///
    /// A Welcome whose group's `room_metadata.room_uri` is not the room of
    /// the Chat it came in (decision mimid-1wgh.351), or that names a room
    /// this device holds under another group, is refused (bead
    /// mimid-hehk.114): the invite is dropped, nothing is joined, and an
    /// [`Event::Problem`] says why at the next [`Agent::poll`].
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] if the provider has not been reached since
    /// the agent started without it, [`AgentError::NoSuchInvite`], the MLS
    /// error of joining (the invite stays pending), or
    /// [`AgentError::Invalid`] for a refused Welcome.
    pub async fn join(&mut self, number: u64) -> Result<String, AgentError> {
        self.require_provider("joining a room")?;
        // One transaction: the held messages the join decrypts leave the
        // state as their events enter the journal.
        self.transaction(|agent| agent.join_now(number, false))
            .await?
            .map_err(|why| AgentError::Invalid(format!("the invite was refused: {why}")))
    }

    /// Inside a transaction: joins the group of pending invite `number`
    /// from its Welcome, and returns the room URI. With `declining`, for
    /// [`Agent::decline_invite`]: the room is noted in the state's
    /// `declining` list first, so no event of it is delivered, and the
    /// contacts of its members are not checked.
    ///
    /// `Ok(Err(why))` is a Welcome refused after the MLS join (bead
    /// mimid-hehk.114): its group's `room_uri` is not the room of the Chat
    /// it came in (decision mimid-1wgh.351 has the two equal, byte for
    /// byte), or the room it names is one this device holds under another
    /// group. The invite is dropped, the new group's state deleted and an
    /// [`Event::Problem`] delivered; nothing else changes, and the caller
    /// lets the transaction commit.
    fn join_now(
        &mut self,
        number: u64,
        declining: bool,
    ) -> Result<Result<String, String>, AgentError> {
        let index = self
            .state
            .invites
            .iter()
            .position(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?;
        #[cfg(feature = "fail-points")]
        self.fail_at(FailPoint::JoinWelcome)?;
        let (welcome, tree) = self.invite_material(number)?;
        // A group this device left before, perhaps under an earlier
        // version that kept its state: OpenMLS refuses the Welcome while
        // the state is there.
        if let Ok(group_id) = Member::welcome_group_id(&self.identity, &welcome, tree.as_deref())
            && !self.members.values().any(|m| m.group_id() == group_id)
            && let Ok(stale) = Member::load(&self.identity, &group_id)
        {
            forget_group(&self.identity, stale, &self.me, None);
        }
        let timed = crate::latency::MLS_WELCOME.start();
        let member = Member::join_welcome(&self.identity, &welcome, tree.as_deref())
            .map_err(|e| AgentError::mls("joining from the Welcome", e))?
            .member;
        drop(timed);
        let used = self.state.invites.remove(index);
        let chat_room = used.room;
        self.state.consume_welcome(used.digest);
        // The room is the room metadata's room_uri when the group has one,
        // else the roomId of the Chat the Welcome came in (a Room/create
        // room, whose group ID is random; bead mimid-6vsz), else the group
        // ID.
        let room = room_of_group(
            member.group_id(),
            member.component(ROOM_METADATA),
            chat_room.as_deref(),
        )
        .ok_or_else(|| AgentError::Invalid("the group has no room URI".to_owned()))?;
        // Bead mimid-hehk.114: a hostile provider or peer must not put a
        // group of its own in place of a room the user is in. A room the
        // user has left holds no group (Agent::finish_leaving), so an
        // invite back into it still joins.
        let room_uri = member
            .component(ROOM_METADATA)
            .and_then(|data| RoomMetaData::tls_deserialize_exact(data).ok())
            .map(|metadata| metadata.room_uri.as_str().to_owned());
        let refusal = match (&room_uri, &chat_room) {
            (Some(uri), Some(chat)) if uri != chat => Some(format!(
                "its group's room_uri {uri} is not {chat}, the room it was stored for"
            )),
            _ if self
                .members
                .get(&room)
                .is_some_and(|held| held.group_id() != member.group_id()) =>
            {
                Some(format!(
                    "it names {room}, which this device holds under another group"
                ))
            }
            _ => None,
        };
        if let Some(why) = refusal {
            tracing::warn!(
                name: "welcome_refused",
                number,
                room_id = room.as_str(),
                reason = why.as_str(),
                "a Welcome naming a room it cannot be for was refused"
            );
            // Its held messages are of a group this device no longer has
            // (bead mimid-hehk.284); those under `room` are not, `room`
            // being one the forged Welcome only claims.
            let keys = held_keys(member.group_id());
            forget_group(&self.identity, member, &self.me, Some(&room));
            self.state.drop_held(&keys);
            self.deliver(vec![Event::Problem {
                room: None,
                description: format!("an invite was refused: {why}"),
            }]);
            self.save()?;
            return Ok(Err(why));
        }
        self.state
            .group_rooms
            .insert(hex::encode(member.group_id()), room.clone());
        let held_key = format!("group:{}", hex::encode(member.group_id()));
        // The epoch the Welcome put this device in: an event of an earlier
        // one, which the server may show a joiner (decision
        // mimid-1wgh.181), is skipped as from before the join.
        let epoch = member.epoch();
        self.members.insert(room.clone(), member);
        self.state.rooms.insert(
            room.clone(),
            Room {
                status: RoomStatus::Active,
                out_of_sync: None,
                auto_resync: false,
                joined_epoch: Some(epoch),
                left_self_room: false,
            },
        );
        let (replay, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.state.held)
            .into_iter()
            .partition(|held| held.room == room || held.room == held_key);
        self.state.held = keep;
        // Read before a save deletes their rows.
        let replay = crate::state::held_octets(self.db(), replay)
            .map_err(|e| self.dir.database_error("reading the held messages", e))?;
        self.state.declining.retain(|r| *r != room);
        let mut events = Vec::new();
        if declining {
            self.note_declining(&room);
        } else {
            events = self.check_contacts(&room);
        }
        self.save()?;
        self.replay(&room, replay, &mut events)?;
        self.deliver(events);
        self.save()?;
        Ok(Ok(room))
    }

    /// Adds `room` to the state's `declining` list, which keeps at most
    /// [`MAX_DECLINING`] rooms: past that, the oldest this device is out
    /// of goes.
    fn note_declining(&mut self, room: &str) {
        self.state.declining.push(room.to_owned());
        while self.state.declining.len() > MAX_DECLINING {
            let out = self.state.declining.iter().position(|r| {
                self.state
                    .rooms
                    .get(r)
                    .is_none_or(|room| room.status == RoomStatus::Left)
            });
            match out {
                Some(index) => {
                    self.state.declining.remove(index);
                }
                None => break,
            }
        }
    }

    /// Processes `held`, messages stored for `room` before this device
    /// joined it, in order, each with its octets
    /// ([`crate::state::held_octets`]).
    fn replay(
        &mut self,
        room: &str,
        held: Vec<(Held, Option<HeldOctets>)>,
        events: &mut Vec<Event>,
    ) -> Result<(), AgentError> {
        for (held, octets) in held {
            let Some(octets) = octets else {
                events.push(Event::Problem {
                    room: Some(room.to_owned()),
                    description: "a held message is no longer stored".to_owned(),
                });
                continue;
            };
            let frank = match octets
                .frank
                .as_deref()
                .map(|f| Frank::tls_deserialize_exact(f).ok())
            {
                None => None,
                Some(Some(frank)) => Some(frank),
                Some(None) => {
                    events.push(Event::Problem {
                        room: Some(room.to_owned()),
                        description: "a held message's frank no longer decodes".to_owned(),
                    });
                    continue;
                }
            };
            match MLSMessage::tls_deserialize_exact(&octets.message[..]) {
                Ok(message) => {
                    self.incoming_mls(&message, held.accepted_at, frank.as_ref(), events)?;
                }
                Err(_) => events.push(Event::Problem {
                    room: Some(room.to_owned()),
                    description: "a held message no longer decodes".to_owned(),
                }),
            }
        }
        Ok(())
    }

    /// Joins, by external Commit, every room of this user that this
    /// device is not in (decision mimid-1wgh.61): a new device of a user
    /// ends up in the user's rooms (protocol-07 §3.6). The rooms are the
    /// `roomId`s of the account's Chats (docs/design/binary-live-stream.md
    /// §8.1, §8.2); each one this device does not know gets
    /// GroupInfo/fetch (protocol-07 §5.6) and an external Commit through
    /// Room/update. A room joins only if a device of the user accepted it
    /// (bead mimid-f2rn; decision mimid-1wgh.63): its Chat's
    /// `privateMetadata` holds `{"accepted": true}` in
    /// [`crate::ACCEPTED_NAMESPACE`]. Being added by another
    /// user's Add is not acceptance: the invite policy, or the user, of a
    /// device that got the Welcome decides that ([`Agent::join`]). A room
    /// also joins only if the group already holds a client of this user,
    /// so a participant whose clients were all kicked does not come back
    /// this way, only by asking ([`Agent::join_open`]; decision
    /// mimid-1wgh.364), and never if this device has a pending invite to
    /// it. A room this device has a record of, one it left or was removed
    /// from included, is not joined either. The
    /// hub's room policy decides (room-policy-04 §8.1.1 `canAddOwnClient`).
    ///
    /// First, it records each room this device is an active member of as
    /// accepted (so a Welcome joined with [`Agent::join`], a room made
    /// with [`Agent::host_room`] and a room joined this way are all
    /// accepted, and so are rooms joined before acceptance was recorded),
    /// and removes the record of each room this device left or was
    /// removed from since the last call. Another device still in such a
    /// room records it again.
    ///
    /// A room whose GroupInfo the hub refuses, or that fails the checks,
    /// is not tried again until the agent is opened again, and the group
    /// state of a room not joined is deleted. A room with
    /// pending proposals is tried again at the next call. Each joined room
    /// gets an [`Event::MembersChanged`] at the next [`Agent::poll`];
    /// messages from before the join are skipped.
    ///
    /// # Errors
    ///
    /// The errors of reading the account's Chats, and
    /// [`AgentError::Database`] if the state cannot be saved. A room that
    /// is not joined is in [`OwnRoomsJoined::failed`] or
    /// [`OwnRoomsJoined::skipped`], not an error.
    pub async fn join_own_rooms(&mut self) -> Result<OwnRoomsJoined, AgentError> {
        let chats = self.provider.handle().chats().await?;
        self.set_chats(chats);
        // This list was fetched in this pass, so it can drive positive
        // actions; the one-shot marker is consumed here
        // (bead mimid-hehk.269).
        self.invalidate_chats();
        self.join_chats_pass(true).await
    }

    /// Keeps `chats`, the account's Chats as
    /// [`ProviderHandle::chats`] gave them with or without this agent's
    /// lock, for [`Agent::join_known_own_rooms`]. Nothing is checked
    /// here: that call applies the list against the agent's state as it
    /// is then (bead mimid-1wgh.177.1.40, invariant I3). Marks the list
    /// fresh for one join pass; [`Agent::join_known_own_rooms`] consumes
    /// that marker.
    ///
    /// [`ProviderHandle::chats`]: crate::provider::ProviderHandle::chats
    pub fn set_chats(&mut self, chats: ChatList) {
        self.chats = Some(chats);
        self.chats_fresh = true;
    }

    /// Clears the one-shot freshness marker of the Chats
    /// [`Agent::set_chats`] supplied, keeping the list itself. The next
    /// [`Agent::join_known_own_rooms`] then treats it as a cached
    /// snapshot for creating-room take-up and expiry: it may start a
    /// missing creating-room clock, but it takes up no room and expires
    /// nothing. It may still join rooms, record acceptance and make the
    /// self room, as a cached list always could (bead mimid-hehk.269).
    /// The store's sync calls this before it conditionally supplies a
    /// newly fetched list, so a list left by a sync that failed before
    /// its join pass is not treated as fresh by the next one.
    pub fn invalidate_chats(&mut self) {
        self.chats_fresh = false;
    }

    /// Keeps `users`, everyone the user has ever shared a room with as
    /// the caller's records hold them, as contacts for a full invite
    /// list's eviction (`Agent::evict_invite`; Mark 2026-12-13, bead
    /// mimid-hehk.324): their invites are kept over a stranger's. The
    /// agent keeps no such list of its own, since its rooms are only
    /// those of now; the users in those are contacts whether given here
    /// or not. Replaces the set given before.
    pub fn set_contacts(&mut self, users: impl IntoIterator<Item = String>) {
        self.contacts = users
            .into_iter()
            .map(|user| normalized_uri(&user).into_owned())
            .collect();
    }

    /// [`Agent::join_own_rooms`] from the Chats last given to
    /// [`Agent::set_chats`] or fetched, normally without asking the
    /// provider for them again: rooms this device is in, cannot join or
    /// has an external Commit waiting for are skipped, and acceptance is
    /// worked out from the state as it is now. A list supplied for this
    /// pass is fresh only once, when [`Agent::set_chats`] or
    /// [`Agent::join_own_rooms`] supplied it; afterwards it is a cached
    /// snapshot and drives no creating-room take-up or expiry. It may
    /// still join rooms, record acceptance and make the self room.
    /// Before any list was given, and with no legacy room due for
    /// expiry, it does nothing.
    ///
    /// A creating room whose Room/create outbox entry is gone is legacy:
    /// nothing retries it, so once its `creating_at` has reached
    /// [`Agent::set_creating_expiry`], a pass without a fresh list
    /// fetches one (best effort) and may expire it against that list.
    /// The fetch's failure is logged and the pass continues from the
    /// cached list without expiring. A missing `creating_at` does not
    /// fetch: a cached list can safely start that clock
    /// (bead mimid-hehk.269).
    ///
    /// # Errors
    ///
    /// As [`Agent::join_own_rooms`], less the errors of reading the
    /// Chats, except that a fresh list needed for a legacy expiry is
    /// best effort and does not fail the pass.
    pub async fn join_known_own_rooms(&mut self) -> Result<OwnRoomsJoined, AgentError> {
        // The freshness marker is one-shot: only the sync that supplied
        // the list may use it for creating-room take-up and expiry.
        let mut fresh = self.chats_fresh;
        self.chats_fresh = false;
        if !fresh && self.legacy_creating_due()? {
            match self.provider.handle().chats().await {
                Ok(chats) => {
                    // Fresh for this pass only: do not leave the
                    // one-shot marker set for the next caller.
                    self.chats = Some(chats);
                    fresh = true;
                }
                Err(error) => {
                    tracing::warn!(
                        name: "creating_expiry_chats_unavailable",
                        error = &error as &dyn std::error::Error,
                        "a legacy creating room is due for expiry, but its fresh Chat list \
                         could not be read; this pass does not expire it"
                    );
                }
            }
        }
        self.join_chats_pass(fresh).await
    }

    /// Runs one join pass over the Chats [`Agent::set_chats`] holds.
    /// `fresh` says whether that list was fetched for this pass: only
    /// [`Agent::take_up_created`] uses it, so only a fresh list may take
    /// up a hosted creating room or expire a legacy one. A cached list
    /// may still start a missing creating-room clock, join rooms,
    /// record acceptance and make the self room (bead mimid-hehk.269).
    async fn join_chats_pass(&mut self, fresh: bool) -> Result<OwnRoomsJoined, AgentError> {
        let mut outcome = OwnRoomsJoined::default();
        let Some(chats) = self.chats.as_ref().map(ChatList::own) else {
            return Ok(outcome);
        };
        self.join_chats(chats, fresh, &mut outcome).await?;
        if self.self_room_enabled {
            self.make_self_room(&mut outcome).await?;
        }
        Ok(outcome)
    }

    /// Whether a creating room with no Room/create outbox entry has
    /// reached the age at which only a Chat list fetched in this pass can
    /// expire it (bead mimid-hehk.269). A missing `creating_at` is not
    /// due: it starts at the first pass that sees it, even a cached one.
    fn legacy_creating_due(&self) -> Result<bool, AgentError> {
        let now = self.wall_now_ms();
        let expiry = u64::try_from(self.creating_expiry.as_millis()).unwrap_or(u64::MAX);
        let due: Vec<&String> = self
            .state
            .creating
            .keys()
            .filter(|room| {
                self.state
                    .creating_at
                    .get(*room)
                    .is_some_and(|at| now >= *at && now - *at >= expiry)
            })
            .collect();
        if due.is_empty() {
            return Ok(false);
        }
        let entries =
            outbox::all(self.db()).map_err(|e| self.dir.database_error("reading the outbox", e))?;
        let retryable: std::collections::BTreeSet<&str> = entries
            .iter()
            .filter(|entry| entry.kind == outbox::Kind::CreateRoom)
            .map(|entry| entry.room.as_str())
            .collect();
        Ok(due
            .into_iter()
            .any(|room| !retryable.contains(room.as_str())))
    }

    /// The pass of [`Agent::join_known_own_rooms`] over `chats`, the
    /// account's Chats, with what it did in `outcome`. `fresh` is passed
    /// to [`Agent::take_up_created`]: a cached snapshot may still join
    /// rooms and record acceptance, but it does not take up a hosted
    /// creating room or expire a legacy one (bead mimid-hehk.269).
    async fn join_chats(
        &mut self,
        chats: Vec<crate::provider::OwnChat>,
        fresh: bool,
        outcome: &mut OwnRoomsJoined,
    ) -> Result<(), AgentError> {
        self.take_up_created(&chats, fresh).await?;
        self.record_acceptance(&chats).await?;
        // A room whose external Commit is waiting in the outbox for an
        // answer is finished by the next Agent::receive, never joined again.
        let waiting: std::collections::BTreeSet<String> = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .filter(|entry| entry.kind == outbox::Kind::ExternalCommit)
            .map(|entry| entry.room)
            .collect();
        let mut rooms = Vec::new();
        for chat in chats {
            // An unbound Chat is history: the user left or was removed,
            // so it is not a room this device should join
            // (bead mimid-hehk.269).
            if !chat.bound {
                continue;
            }
            if self.state.rooms.contains_key(&chat.room)
                || self.not_joinable.contains(&chat.room)
                || waiting.contains(&chat.room)
            {
                continue;
            }
            // Decision mimid-1wgh.63; bead mimid-f2rn.
            if !self.provider.chat_metadata() {
                self.not_joinable.insert(chat.room.clone());
                outcome.skipped.push((
                    chat.room,
                    "the server keeps no record of the rooms this user accepted \
                     (Chat privateMetadata, draft-ietf-jmap-metadata-05)"
                        .to_owned(),
                ));
            } else if !chat.accepted {
                outcome.skipped.push((
                    chat.room,
                    "no device of this user has accepted the room's invite".to_owned(),
                ));
            } else {
                rooms.push(chat.room);
            }
        }
        if rooms.is_empty() {
            return Ok(());
        }
        // Joining a group this device has a pending invite to is the
        // invite's business (Agent::join), not this.
        let invited = self.invited_groups();
        // self-room.md §4.3: of the user's self rooms, only the one they
        // converge on is joined (bead mimid-36b2). In octet order, the
        // first self room of the pass is the smallest of those listed.
        rooms.sort();
        let mut kept = self.self_room();
        for room in rooms {
            match self.join_external(&room, &invited, false, &mut kept).await {
                Ok(()) => {
                    tracing::info!(
                        name: "own_room_joined",
                        room_id = room.as_str(),
                        "joined a room of this user by external Commit"
                    );
                    outcome.joined.push(room);
                }
                Err((error, why)) => {
                    tracing::info!(
                        name: "own_room_not_joined",
                        room_id = room.as_str(),
                        error = &error as &dyn std::error::Error,
                        reason = ?why,
                        "a room of this user not joined by external Commit"
                    );
                    if why != NotJoined::Later {
                        self.not_joinable.insert(room.clone());
                    }
                    if why == NotJoined::Skip {
                        outcome.skipped.push((room, with_causes(&error)));
                    } else {
                        outcome.failed.push((room, with_causes(&error)));
                    }
                }
            }
        }
        Ok(())
    }

    /// Makes the user's self room (docs/design/self-room.md §4.1) after a
    /// pass of [`Agent::join_known_own_rooms`] that left this device in
    /// none: one in which no room failed, no external Commit waits for its
    /// answer, and no Room/create of this agent's is still being made, so
    /// that a self room another device made, which this device could not
    /// join this time, is not made twice (bead mimid-hehk.269). The provider
    /// must keep the record of accepted rooms (decision mimid-1wgh.63),
    /// which is how the user's other devices find the room (§4.2); it is
    /// recorded for this room by the next pass, as for every room this
    /// device makes (`record_acceptance`). A room that cannot be made is
    /// logged and tried again at the first pass after a wait
    /// ([`SELF_ROOM_RETRY`]) that doubles with each failure in a row
    /// (bead mimid-hehk.107).
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the outbox cannot be read.
    async fn make_self_room(&mut self, outcome: &mut OwnRoomsJoined) -> Result<(), AgentError> {
        if !outcome.failed.is_empty()
            || !self.provider.chat_metadata()
            || self.self_room().is_some()
        {
            return Ok(());
        }
        let waiting = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .any(|entry| {
                matches!(
                    entry.kind,
                    outbox::Kind::ExternalCommit | outbox::Kind::CreateRoom
                )
            });
        // A Room/create of this agent's is still waiting, or a state
        // from before bead mimid-hehk.269 has one without an outbox
        // entry: making another room now could make a second self room.
        if waiting || !self.state.creating.is_empty() {
            return Ok(());
        }
        if let Some((_, not_before)) = self.self_room_retry
            && self.now() < not_before
        {
            return Ok(());
        }
        match self.host_room(&HostOptions::self_room()).await {
            Ok(room) => {
                tracing::info!(
                    name: "self_room_created",
                    room_id = room.as_str(),
                    "made this user's self room"
                );
                self.self_room_retry = None;
                outcome.self_room_created = Some(room);
            }
            Err(error) => {
                let failures = self.self_room_retry.map_or(0, |(n, _)| n).saturating_add(1);
                let wait = SELF_ROOM_RETRY.delay(failures, None);
                self.self_room_retry = Some((failures, self.now() + wait));
                tracing::warn!(
                    name: "self_room_not_created",
                    error = &error as &dyn std::error::Error,
                    failures,
                    wait_s = wait.as_secs(),
                    "could not make this user's self room; trying again after the wait"
                );
            }
        }
        Ok(())
    }

    /// Records in the account's Chats (decision mimid-1wgh.63 item 6) that
    /// the user accepted each room this device is an active member of
    /// with a bound Chat, and removes the record of each room in
    /// `withdrawn` this device is no longer in. An unbound Chat is not
    /// marked accepted: it is left by a leave or removal. A write the
    /// server refuses is logged and tried again at the next call.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the state cannot be saved.
    async fn record_acceptance(
        &mut self,
        chats: &[crate::provider::OwnChat],
    ) -> Result<(), AgentError> {
        if !self.provider.chat_metadata() {
            return Ok(());
        }
        let withdrawn = std::mem::take(&mut self.state.withdrawn);
        let mut keep = Vec::new();
        for chat in chats {
            // A room joined only to be left was not accepted (decision
            // mimid-1wgh.358).
            let active = chat.bound
                && self
                    .state
                    .rooms
                    .get(&chat.room)
                    .is_some_and(|r| r.status == RoomStatus::Active)
                && !self.is_declining(&chat.room);
            let accepted = if active && !chat.accepted {
                true
            } else if !active && chat.accepted && withdrawn.contains(&chat.room) {
                false
            } else {
                continue;
            };
            match self.provider.set_accepted(&chat.id, accepted).await {
                Ok(()) => {
                    // The list is kept until the provider says the Chats
                    // changed (Agent::set_chats), so it learns this here.
                    if let Some(list) = self.chats.as_mut() {
                        list.set_accepted(&chat.id, accepted);
                    }
                    tracing::info!(
                        name: "room_acceptance_recorded",
                        room_id = chat.room.as_str(),
                        accepted,
                        "recorded whether this user accepted a room"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        name: "room_acceptance_not_recorded",
                        room_id = chat.room.as_str(),
                        accepted,
                        error = &error as &dyn std::error::Error,
                        "could not record whether this user accepted a room; trying again later"
                    );
                    if !accepted {
                        keep.push(chat.room.clone());
                    }
                }
            }
        }
        // A withdrawn room this device is back in, or whose Chat is
        // already unmarked, needs nothing more.
        if !withdrawn.is_empty() || !keep.is_empty() {
            self.state.withdrawn = keep;
            self.save_now().await?;
        }
        Ok(())
    }

    /// Sends `Unbind` for each room in the state's `unbind` list: a Commit
    /// this device processed removed the last of the account's clients
    /// from its group, or the user left it as its last participant
    /// (binary-live-stream.md Sections 8.1, 8.7). A room
    /// the server does not answer for stays on the list for the next
    /// [`Agent::receive`]; `Unbind` of an unbound Chat is answered the
    /// same way, so sending it again, or from each of the account's
    /// devices, is harmless. A room this device is a member of again (a
    /// later Welcome bound the Chat again) is dropped from the list
    /// without a request.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the state cannot be saved.
    pub(super) async fn send_unbinds(&mut self) -> Result<(), AgentError> {
        if self.state.unbind.is_empty() {
            return Ok(());
        }
        let rooms = std::mem::take(&mut self.state.unbind);
        let mut keep = Vec::new();
        for room in rooms {
            if self
                .state
                .rooms
                .get(&room)
                .is_some_and(|r| r.status == RoomStatus::Active)
            {
                continue;
            }
            match self.provider.unbind(&room).await {
                Ok(()) => tracing::info!(
                    name: "chat_unbound",
                    room_id = room.as_str(),
                    "unbound the Chat of a room the account's last client left"
                ),
                // Section 8.7: the account has no Chat for the room, so
                // there is nothing to unbind and nothing to try again.
                Err(AgentError::Method { kind, .. })
                    if kind == mimid_live::code::INVALID_ARGUMENTS =>
                {
                    tracing::warn!(
                        name: "chat_unbind_refused",
                        room_id = room.as_str(),
                        "the server has no Chat to unbind for a room the account left"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        name: "chat_not_unbound",
                        room_id = room.as_str(),
                        error = &error as &dyn std::error::Error,
                        "could not unbind the Chat of a room the account left; trying again later"
                    );
                    keep.push(room);
                }
            }
        }
        self.state.unbind = keep;
        self.save_now().await
    }

    /// Queues `room`'s record of the user's acceptance for removal by the
    /// next [`Agent::join_own_rooms`] (decision mimid-1wgh.63 item 6).
    pub(super) fn withdraw(&mut self, room: &str) {
        if !self.state.withdrawn.iter().any(|r| r == room) {
            self.state.withdrawn.push(room.to_owned());
        }
    }

    /// One room of [`Agent::join_own_rooms`], or with `rejoin` the rejoin
    /// of a room whose group fell behind ([`Agent::recover_gaps`]): the
    /// group this device has for it is deleted in the transaction that
    /// makes the new one, and the external Commit removes this device's
    /// old leaf (a resync, RFC 9420 §12.4.3.2). `kept` is as for
    /// [`Agent::join_opened`]. The error comes with what it means for the
    /// room.
    async fn join_external(
        &mut self,
        room: &str,
        invited: &std::collections::BTreeSet<Vec<u8>>,
        rejoin: bool,
        kept: &mut Option<String>,
    ) -> Result<(), (AgentError, NotJoined)> {
        // A key of its own: the request is for a group this device is not
        // in, and needs no tie to its leaves.
        let opened = self
            .fetch_group_info(room, RequestKey::Fresh)
            .await
            .map_err(|failure| match failure {
                FetchFailure::Request(e)
                | FetchFailure::Provider(e)
                | FetchFailure::Undecodable(e) => (e, NotJoined::Later),
                FetchFailure::Refused(_, e) => (e, NotJoined::Skip),
                FetchFailure::Invalid(e) => (e, NotJoined::Never),
            })?;
        self.join_opened(
            room,
            opened,
            invited,
            JoinAs::OwnClient { rejoin },
            false,
            kept,
        )
        .await
    }

    /// Joins `room`, a room the user found in the room catalogue
    /// (docs/design/room-catalogue.md §5.3, §9 step 6; bead
    /// mimid-7n7n.41.6), by external Commit (protocol-07 §5.6, then §5.3).
    ///
    /// The room's GroupInfo is asked for as a look-up asks
    /// ([`Agent::room_details`]: a fresh signature key, the answer
    /// verified against its tree, the hub one of the group's external
    /// senders, `room_metadata` naming the room). A user not in its
    /// participant list adds itself to it in the same Commit (an
    /// AppDataUpdate inline in the external Commit, mls-extensions-11
    /// §4.7), in the first non-zero target of role 0's entry from role 0
    /// (room-policy-04 §8.1.1 `canOpenJoin`; decision mimid-1wgh.322). A
    /// user already in it joins as a new client of its own, with no
    /// change to the list (§8.1.1 `canAddOwnClient`), as
    /// [`Agent::join_own_rooms`] does (decision mimid-1wgh.339 item 1),
    /// but whether or not the group holds another client of the user's:
    /// a participant whose clients were all kicked "is allowed to re-enter
    /// the room at any time" (room-policy-04 §2.1), and this call, the
    /// user's own request, is how mimid's agent does so, never by itself
    /// (decision mimid-1wgh.364; bead mimid-1wgh.138.26). The others see
    /// the Commit that adds this device. A user removed from the list, or
    /// banned in it (a role without `canAddOwnClient`), is refused the
    /// GroupInfo by the hub unless, removed, the room is open.
    /// A user not in it, of a room whose role 0 does not hold
    /// `canOpenJoin`, is refused before any Commit is made (item 2). The
    /// Commit goes through the outbox as every external Commit does, and
    /// the room is joined when the hub accepts it: [`Event::MembersChanged`]
    /// and then [`Event::JoinOpenAccepted`] follow, the provider binds a
    /// Chat for the room, and the next [`Agent::join_own_rooms`] marks it
    /// accepted so the user's other devices join it too.
    ///
    /// No confirmation is asked (decision mimid-1wgh.317): the call is the
    /// user's request. Every member sees the user arrive, the hub records
    /// it, and the user's provider binds the room to the account (§5.3).
    ///
    /// # Errors
    ///
    /// Before anything is sent: [`AgentError::NotReached`] without the
    /// provider; [`AgentError::Invalid`] for a room this device is in or
    /// leaving, or whose external Commit is already waiting in the outbox.
    /// After the GroupInfo request, with nothing joined and nothing in the
    /// outbox: [`AgentError::Refused`] for the hub's `notAuthorized` or
    /// `noSuchRoom`; the provider's errors ([`AgentError::Method`] for a
    /// room it cannot reach); [`AgentError::Malformed`],
    /// [`AgentError::Mls`] or [`AgentError::Encoding`] for an answer that
    /// fails a check, [`AgentError::Malformed`] among them for a group ID
    /// that is another room's this device holds (bead mimid-hehk.122);
    /// [`AgentError::NotPermitted`] naming `canOpenJoin`
    /// when the user is not a participant and role 0 does not hold it, or
    /// names no non-zero target role; [`AgentError::Invalid`] for pending
    /// proposals in the room, or a pending invite of this device to its
    /// group. After the Commit is sent: [`AgentError::Refused`] if the
    /// hub refuses it, or the provider's [`AgentError::Method`] if it
    /// refuses it ([`RequestOutcome::Refused`]), and its group is then
    /// deleted and the outbox entry dropped; [`AgentError::UpdateQueued`]
    /// if its answer was lost or the provider asked for it later, and the
    /// next [`Agent::receive`] sends it again (decision mimid-1wgh.349).
    #[tracing::instrument(
        level = "debug",
        name = "agent_join_open",
        skip_all,
        fields(room_id = room)
    )]
    pub async fn join_open(&mut self, room: &str) -> Result<(), AgentError> {
        self.require_provider("joining a room")?;
        if let Some(status) = self.state.rooms.get(room).map(|r| r.status)
            && status != RoomStatus::Left
        {
            return Err(AgentError::Invalid(format!(
                "this device is in {room} already"
            )));
        }
        let waiting = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .any(|entry| entry.kind == outbox::Kind::ExternalCommit && entry.room == room);
        if waiting {
            return Err(AgentError::Invalid(format!(
                "a join of {room} is waiting for its answer"
            )));
        }
        let opened = self
            .fetch_group_info(room, RequestKey::Fresh)
            .await
            .map_err(FetchFailure::into_error)?;
        let (details, participants) = crate::lookup::verified(room, &opened)?;
        let me = normalized_uri(&self.me);
        let participant = participants
            .iter()
            .any(|pair| normalized_uri(&String::from_utf8_lossy(&pair.user)) == me);
        // Decision mimid-1wgh.339 items 1 and 2; a participant with no
        // client in the group, kicked, comes back this way on request
        // (decision mimid-1wgh.364; bead mimid-1wgh.138.26).
        let join_as = if participant {
            JoinAs::Requested
        } else {
            let role = details
                .roles_list
                .as_ref()
                .and_then(crate::lookup::open_join_target)
                .ok_or_else(|| AgentError::NotPermitted {
                    room: room.to_owned(),
                    capability: "canOpenJoin",
                })?;
            JoinAs::Open { role }
        };
        let invited = self.invited_groups();
        let mut kept = self.self_room();
        let joined = self
            .join_opened(room, opened, &invited, join_as, true, &mut kept)
            .await
            .map_err(|(error, _)| error);
        match &joined {
            Ok(()) => tracing::info!(
                name: "catalogue_room_joined",
                room_id = room,
                open = matches!(join_as, JoinAs::Open { .. }),
                "joined a room from the catalogue by external Commit"
            ),
            Err(error) => tracing::info!(
                name: "catalogue_room_not_joined",
                room_id = room,
                error = error as &dyn std::error::Error,
                "a room from the catalogue was not joined"
            ),
        }
        joined
    }

    /// Brings this device back into `room` after
    /// [`Agent::remove_own_clients`] on it took every client of the user
    /// out (bead mimid-1wgh.138.17; INVENTED, NOT FROM SPEC as a
    /// request): an external Commit adding this client, the user still a
    /// participant (room-policy-04 §8.1.1 `canAddOwnClient`, which the
    /// default and the one-to-one member roles hold), with no change to
    /// the participant list. The other members see it as the Commit that
    /// adds this device. It goes through the outbox as every external
    /// Commit does, and the room is joined when the hub accepts it, as
    /// [`Agent::join_open`] joins one; that acceptance clears the record
    /// of the unplug, and the next [`Agent::join_own_rooms`] marks the
    /// room accepted again, so a new device of the user joins it too. The
    /// user's other devices that the unplug took out do not: they hold
    /// the room as left, which [`Agent::join_own_rooms`] skips, and have
    /// no record of the unplug (bead mimid-1wgh.138.19).
    ///
    /// Only the device that unplugged the room may: a user whom another
    /// member kicked is also listed with no client, and
    /// [`Agent::join_own_rooms`] keeps that user out (decision
    /// mimid-1wgh.61 item 3), who comes back only by asking
    /// ([`Agent::join_open`]; decision mimid-1wgh.364). This device's own
    /// record of the unplug is what tells the two apart.
    ///
    /// # Errors
    ///
    /// Before anything is sent: [`AgentError::NotReached`] without the
    /// provider; [`AgentError::Invalid`] for a room this device is in, or
    /// whose removal it has not seen committed yet, or that it did not
    /// unplug, or whose external Commit is already waiting in the outbox.
    /// After the GroupInfo request, as [`Agent::join_open`], and
    /// [`AgentError::Invalid`] if the user is no longer a participant.
    #[tracing::instrument(
        level = "debug",
        name = "agent_rejoin_unplugged",
        skip_all,
        fields(room_id = room)
    )]
    pub async fn rejoin_unplugged(&mut self, room: &str) -> Result<(), AgentError> {
        self.require_provider("rejoining a room")?;
        match self.state.rooms.get(room).map(|r| r.status) {
            Some(RoomStatus::Active) => {
                return Err(AgentError::Invalid(format!(
                    "this device is in {room} already"
                )));
            }
            Some(RoomStatus::Leaving) => {
                return Err(AgentError::Invalid(format!(
                    "the removal of this user's devices from {room} is not committed yet"
                )));
            }
            Some(RoomStatus::Left) | None => {}
        }
        if !self.state.unplugged.iter().any(|r| r == room) {
            return Err(AgentError::Invalid(format!(
                "this device did not unplug {room}: only the device that unplugged a room \
                 can plug it back in, and devices another member removed do not come back so"
            )));
        }
        let waiting = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .any(|entry| entry.kind == outbox::Kind::ExternalCommit && entry.room == room);
        if waiting {
            return Err(AgentError::Invalid(format!(
                "a join of {room} is waiting for its answer"
            )));
        }
        let opened = self
            .fetch_group_info(room, RequestKey::Fresh)
            .await
            .map_err(FetchFailure::into_error)?;
        let (_, participants) = crate::lookup::verified(room, &opened)?;
        let me = normalized_uri(&self.me);
        if !participants
            .iter()
            .any(|pair| normalized_uri(&String::from_utf8_lossy(&pair.user)) == me)
        {
            return Err(AgentError::Invalid(format!(
                "{} is no longer a participant of {room}",
                self.me
            )));
        }
        let invited = self.invited_groups();
        let mut kept = self.self_room();
        let joined = self
            .join_opened(room, opened, &invited, JoinAs::Unplugged, false, &mut kept)
            .await
            .map_err(|(error, _)| error);
        match &joined {
            Ok(()) => tracing::info!(
                name: "unplugged_room_rejoined",
                room_id = room,
                "rejoined a room this device had unplugged, by external Commit"
            ),
            Err(error) => tracing::info!(
                name: "unplugged_room_not_rejoined",
                room_id = room,
                error = error as &dyn std::error::Error,
                "a room this device had unplugged was not rejoined"
            ),
        }
        joined
    }

    /// Starts the automatic resyncs the state says were in progress when
    /// the agent was opened (bead mimid-hehk.272). The failure count starts
    /// again: the backoff is in memory.
    pub(super) fn resume_resyncs(&mut self) {
        let marked: Vec<(String, u64, String)> = self
            .state
            .rooms
            .iter()
            .filter(|(_, room)| {
                room.status == RoomStatus::Active && room.auto_resync && room.out_of_sync.is_some()
            })
            .filter_map(|(uri, room)| {
                room.out_of_sync
                    .clone()
                    .map(|(epoch, reason)| (uri.clone(), epoch, reason))
            })
            .collect();
        for (room, epoch, reason) in marked {
            self.schedule_resync(&room, epoch, reason);
        }
    }

    /// Starts the automatic [`Agent::resync`] of `room`, whose accepted
    /// Commit could not be merged, after the first wait of
    /// [`RESYNC_RETRY`]. Nothing is reported: the room gets its chance to
    /// come back first (bead mimid-hehk.272; Mark 2026-12-12).
    pub(super) fn schedule_resync(&mut self, room: &str, epoch: u64, reason: String) {
        let failures = 1;
        let wait = RESYNC_RETRY.delay(failures, None);
        self.resync_retries.insert(
            room.to_owned(),
            ResyncRetry {
                failures,
                not_before: self.now() + wait,
                mark: (epoch, reason),
                told: false,
            },
        );
    }

    /// Tries the automatic [`Agent::resync`] of every room whose wait has
    /// run out. A success removes its retry and says nothing: the room was
    /// marked because its Commit could not be applied, not because the
    /// user needs to act. A failure backs off again ([`RESYNC_RETRY`]) and
    /// delivers one [`Event::Problem`] for the run of failures, not one
    /// per try (bead mimid-hehk.272). A resync whose external Commit is
    /// queued is left to the outbox, which sends its bytes again.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the outbox cannot be read. The
    /// resync's own failures are reported and retried, not returned.
    pub(super) async fn resync_out_of_sync(&mut self) -> Result<(), AgentError> {
        let now = self.now();
        let due: Vec<String> = self
            .resync_retries
            .iter()
            .filter(|(_, retry)| retry.not_before <= now)
            .map(|(room, _)| room.clone())
            .collect();
        for room in due {
            let Some(retry) = self.resync_retries.get(&room).cloned() else {
                continue;
            };
            let marked = self
                .state
                .rooms
                .get(&room)
                .filter(|r| r.status == RoomStatus::Active)
                .and_then(|r| r.out_of_sync.clone());
            if marked.as_ref() != Some(&retry.mark) {
                self.resync_retries.remove(&room);
                if let Some(held) = self.state.rooms.get_mut(&room) {
                    held.auto_resync = false;
                }
                continue;
            }
            // An entry of the room's own goes first: `resync` refuses
            // while one waits, and the outbox is already sending it.
            let waiting = outbox::all(self.db())
                .map_err(|e| self.dir.database_error("reading the outbox", e))?
                .iter()
                .any(|entry| entry.room == room);
            if waiting {
                continue;
            }
            match self.resync(&room).await {
                Ok(()) => {
                    self.resync_retries.remove(&room);
                    tracing::info!(
                        name: "room_resynced_automatically",
                        room_id = room,
                        "a room whose accepted Commit could not be merged resynced itself"
                    );
                }
                Err(AgentError::UpdateQueued { .. }) => {
                    // The resync's external Commit is in the outbox, which
                    // sends the same bytes again until it is answered.
                    self.resync_retries.remove(&room);
                    if let Some(held) = self.state.rooms.get_mut(&room) {
                        held.auto_resync = false;
                    }
                }
                Err(error) => {
                    let still = self
                        .state
                        .rooms
                        .get(&room)
                        .filter(|r| r.status == RoomStatus::Active)
                        .and_then(|r| r.out_of_sync.clone());
                    if still.as_ref() != Some(&retry.mark) {
                        // The failed attempt ended the room, or left it
                        // with a different mark, and reported it itself.
                        self.resync_retries.remove(&room);
                        if let Some(held) = self.state.rooms.get_mut(&room) {
                            held.auto_resync = false;
                        }
                        continue;
                    }
                    let failures = retry.failures.saturating_add(1);
                    let wait = RESYNC_RETRY.delay(failures, None);
                    let tell = !retry.told;
                    let not_before = self.now() + wait;
                    if let Some(scheduled) = self.resync_retries.get_mut(&room) {
                        scheduled.failures = failures;
                        scheduled.not_before = not_before;
                        scheduled.told = true;
                    }
                    if tell {
                        self.deliver(vec![Event::Problem {
                            room: Some(room.clone()),
                            description: format!(
                                "the room is out of sync after a Commit this device sent was \
                                 accepted, and its automatic resync failed ({}); it will try again \
                                 with backoff",
                                with_causes(&error)
                            ),
                        }]);
                    }
                    tracing::warn!(
                        name: "room_automatic_resync_failed",
                        room_id = room,
                        error = &error as &dyn std::error::Error,
                        failures,
                        wait_s = wait.as_secs(),
                        "the room's automatic resync failed; trying again after the wait"
                    );
                }
            }
        }
        Ok(())
    }

    /// Rejoins `room` by external Commit now, on the user's request
    /// (bead mimid-1wgh.138.11; INVENTED, NOT FROM SPEC as a request): a
    /// room whose group this device holds out of sync (decision
    /// mimid-1wgh.4.61) or that is behind a gap (decision mimid-1wgh.83).
    ///
    /// The recovery is the one decision mimid-1wgh.4.60 names for a member
    /// out of sync, "a fresh Member via join_external or join_welcome",
    /// and the one `Agent::recover_gaps` makes for a gap: an external
    /// Commit that adds this device at the room's current epoch and
    /// removes its old leaf (a resync, RFC 9420 §12.4.3.2), which every
    /// member sees. It goes through the outbox as every external Commit
    /// does, and the room is joined when the hub accepts it
    /// (`Agent::joined_externally` clears the out-of-sync mark and the
    /// gap, and reports the messages a gap lost). The old group is
    /// replaced by the new one in the transaction that queues the Commit,
    /// as for the gap's rejoin, and kept if the Commit cannot be made.
    ///
    /// Unlike `Agent::recover_gaps`, a failure does not leave a room whose
    /// group this device holds: it is the answer to the user. One before
    /// the Commit is made (no GroupInfo, pending proposals) leaves the
    /// group as it was, and a gap is tried again by the next sync, as
    /// before. A Commit the hub refuses, now or when the outbox sends it
    /// again, leaves the room marked out of sync with no group, and this
    /// is how it is tried again, from the room's GroupInfo as it is then
    /// (bead mimid-1wgh.138.23; decision mimid-1wgh.368). Such a room is
    /// left, as `Agent::recover_gaps` leaves one, if the hub refuses its
    /// GroupInfo or the tree no longer holds this device's leaf.
    ///
    /// # Errors
    ///
    /// Before anything is sent: [`AgentError::NotReached`] without the
    /// provider; [`AgentError::NoSuchRoom`] for a room this device is not
    /// in; [`AgentError::Invalid`] for a group in sync and not behind a
    /// gap, or a room with entries in the outbox, which go first. After
    /// the GroupInfo request, as [`Agent::join_open`], and
    /// [`AgentError::Invalid`] if the room's tree no longer holds this
    /// device's leaf: a Commit it could not read removed it, and a rejoin
    /// would undo that (decision mimid-1wgh.364). The group is kept as it
    /// was then too, where there is one. After the Commit is sent:
    /// [`AgentError::Refused`] or the provider's [`AgentError::Method`]
    /// if it is refused, the room then out of sync with no group;
    /// [`AgentError::UpdateQueued`] if its answer was lost.
    #[tracing::instrument(level = "debug", name = "agent_resync", skip_all, fields(room_id = room))]
    pub async fn resync(&mut self, room: &str) -> Result<(), AgentError> {
        self.require_provider("resyncing a room")?;
        if self.state.rooms.get(room).map(|r| r.status) != Some(RoomStatus::Active) {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        let marked = self
            .state
            .rooms
            .get(room)
            .is_some_and(|r| r.out_of_sync.is_some());
        // A room whose rejoin was refused has no group, and is marked
        // (Agent::rejoin_refused; bead mimid-1wgh.138.23).
        let groupless = !self.members.contains_key(room);
        if groupless && !marked {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        if let Some(member) = self.members.get(room)
            && !marked
            && member.out_of_sync().is_none()
            && !self.state.gaps.contains_key(room)
        {
            return Err(AgentError::Invalid(format!(
                "the group of {room} is in sync at epoch {} and not behind a gap",
                member.epoch()
            )));
        }
        let waiting = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .any(|entry| entry.room == room);
        if waiting {
            return Err(AgentError::Invalid(format!(
                "entries for {room} wait in the outbox and are sent first"
            )));
        }
        let invited = self.invited_groups();
        let mut kept = self.self_room();
        let joined = match self.join_external(room, &invited, true, &mut kept).await {
            Ok(()) => Ok(()),
            // With no group to keep, a room this device was removed from
            // in what it missed (decision mimid-1wgh.364), or whose
            // GroupInfo the hub no longer gives it, is left, as
            // Agent::recover_gaps leaves one.
            Err((error, why))
                if groupless
                    && (matches!(why, NotJoined::Removed { .. })
                        || (why == NotJoined::Skip
                            && matches!(error, AgentError::Refused { .. }))) =>
            {
                let _turn = self.turn().await;
                self.rejoin_failed(room, &error, why)?;
                Err(error)
            }
            Err((error, _)) => Err(error),
        };
        match &joined {
            Ok(()) => tracing::info!(
                name: "room_resynced",
                room_id = room,
                "rejoined a room by external Commit on the user's request"
            ),
            Err(error) => tracing::info!(
                name: "room_not_resynced",
                room_id = room,
                error = error as &dyn std::error::Error,
                "a room was not rejoined on the user's request"
            ),
        }
        joined
    }

    /// The MLS group IDs of this device's pending invites, and of the
    /// Welcomes waiting for their tree.
    pub(super) fn invited_groups(&self) -> std::collections::BTreeSet<Vec<u8>> {
        self.state
            .invites
            .iter()
            .filter_map(|invite| {
                let (welcome, tree) = self.invite_material(invite.number).ok()?;
                Member::welcome_group_id(&self.identity, &welcome, tree.as_deref()).ok()
            })
            .chain(self.state.awaiting.iter().filter_map(|awaiting| {
                let welcome = crate::state::awaiting_welcome(self.db(), awaiting).ok()??;
                Member::welcome_group(&self.identity, &welcome)
                    .ok()
                    .map(|group| group.group_id)
            }))
            .collect()
    }

    /// The external Commit of [`Agent::join_external`] and
    /// [`Agent::join_open`], from the answer `opened` to their GroupInfo
    /// request: made, kept in the outbox and sent. `requested` is for
    /// [`Agent::join_open`]: the outbox entry says so, and its acceptance
    /// is reported with [`Event::JoinOpenAccepted`]. `kept` is the self
    /// room of the user's the caller knows the devices converge on, this
    /// device's [`Agent::self_room`] or one an earlier join of the same
    /// pass tried: a self room the comparison of self-room.md §4.3 does
    /// not keep over it is not joined (bead mimid-36b2), and one it keeps
    /// becomes `kept`. A rejoin is of a room this device is in, and is
    /// never passed over. A GroupInfo whose group ID is that of another
    /// room this device holds, or that a join waiting in the outbox makes,
    /// is refused before anything is stored or queued (bead
    /// mimid-hehk.122). The error comes with what it means for the room.
    async fn join_opened(
        &mut self,
        room: &str,
        opened: Opened,
        invited: &std::collections::BTreeSet<Vec<u8>>,
        join_as: JoinAs,
        requested: bool,
        kept: &mut Option<String>,
    ) -> Result<(), (AgentError, NotJoined)> {
        let later = |e: AgentError| (e, NotJoined::Later);
        let never = |e: AgentError| (e, NotJoined::Never);
        let skip = |e: AgentError| (e, NotJoined::Skip);
        let Opened { tbe, hub_sender } = opened;
        let rejoin = join_as == JoinAs::OwnClient { rejoin: true };
        // The hub refuses an external Commit while proposals are pending.
        if !tbe.pending_proposals.is_empty() {
            return Err(later(AgentError::Invalid(format!(
                "{room} has pending proposals; joining later"
            ))));
        }
        let group_info = encode(&tbe.group_info).map_err(never)?;
        let group_id = group_info_group_id(&group_info).map_err(never)?;
        // Checked before joining, so a pending invite's group gets no
        // state from this.
        if invited.contains(&group_id) {
            return Err(skip(AgentError::Invalid(format!(
                "this device has a pending invite to {room}"
            ))));
        }
        // Bead mimid-hehk.122: the hub writes the GroupInfo, and another
        // room's group ID is in the clear in its MLS framing. Joined, that
        // group would be written over, deleted if the hub refused the
        // Commit and mapped to this room if it accepted it; so it is
        // refused before anything is stored or queued. A rejoin's group
        // is this room's.
        let hex_id = hex::encode(&group_id);
        let mut elsewhere = self
            .members
            .iter()
            .find(|(held, member)| held.as_str() != room && member.group_id() == group_id)
            .map(|(held, _)| held.clone())
            .or_else(|| {
                self.state
                    .group_rooms
                    .get(&hex_id)
                    .filter(|held| held.as_str() != room)
                    .cloned()
            });
        if elsewhere.is_none() {
            elsewhere = outbox::all(self.db())
                .map_err(|e| later(self.dir.database_error("reading the outbox", e)))?
                .into_iter()
                .find(|entry| {
                    entry.room != room
                        && matches!(&entry.finish,
                            Some(outbox::Finish::Join { group_id, .. }) if *group_id == hex_id)
                })
                .map(|entry| entry.room);
        }
        if let Some(held) = elsewhere {
            tracing::warn!(
                name: "external_join_refused",
                room_id = room,
                held = held.as_str(),
                "a GroupInfo carrying the group ID of another room this device holds was refused"
            );
            return Err(never(AgentError::malformed(
                "GroupInfo/fetch",
                format!("the group is that of {held}, another room this device holds"),
            )));
        }
        let group_info = [GROUP_INFO_HEADER.as_slice(), &group_info].concat();
        // self-room.md §4.2: a self room requires its marker of every leaf
        // (§3.4), and this device's KeyPackages do not list it, so the
        // leaf of the external Commit lists it for this group alone.
        let self_room = Member::group_info_app_components(&group_info)
            .map_err(|e| never(AgentError::mls("the GroupInfo's app_components", e)))?
            .contains(&MIMID_SELF_ROOM);
        // Off means off (decision mimid-1wgh.245): a device with
        // [self_room] enabled false takes no part in a self room another
        // device made. A rejoin is of a room it is in already.
        if self_room && !rejoin && !self.self_room_enabled {
            return Err(skip(AgentError::Invalid(format!(
                "{room} is this user's self room, and [self_room] enabled is false"
            ))));
        }
        // self-room.md §4.3: the user's devices are leaving a self room
        // that is not the kept one, and its Chat is unbound once they
        // have, so a join of it would be refused or left at once.
        if self_room && !rejoin {
            if let Some(other) = kept.as_deref()
                && crate::self_room::kept([other, room]) != Some(room)
            {
                return Err(skip(AgentError::Invalid(format!(
                    "{room} is a self room of this user's that its devices leave \
                     for {other}, the one with the smaller URI"
                ))));
            }
            *kept = Some(room.to_owned());
        }
        let leaf_components: &[u16] = if self_room { &[MIMID_SELF_ROOM] } else { &[] };
        // room-policy-04 §8.1.1 canOpenJoin: the joiner "can add itself",
        // which it does in its own external Commit (bead mimid-1wgh.4.80).
        let app_updates = match join_as {
            JoinAs::OwnClient { .. } | JoinAs::Unplugged | JoinAs::Requested => Vec::new(),
            JoinAs::Open { role } => {
                vec![list_change(vec![], &[self.me.as_str()], role).map_err(never)?]
            }
        };
        // One transaction: the group OpenMLS makes and keeps, and the
        // outbox entry with the external Commit and the room it joins
        // (module outbox). On an error it is rolled back, so nothing of the
        // group is kept and a later join (a Welcome, or this again) can be
        // made.
        let mut why = NotJoined::Never;
        let timed = crate::latency::MLS_EXTERNAL_JOIN.start();
        let entry = self
            .transaction(|agent| {
                // A rollback reads the groups again, the old one included.
                if rejoin && let Some(old) = agent.members.remove(room) {
                    forget_group(&agent.identity, old, &agent.me, Some(room));
                    agent.media_secrets.remove(room);
                }
                let joined = Member::join_external_with_leaf_components(
                    &agent.identity,
                    &group_info,
                    tbe.ratchet_tree_option.ratchet_tree(),
                    &app_updates,
                    leaf_components,
                    apply_commit_op,
                )
                .map_err(|e| AgentError::mls("joining by external Commit", e))?;
                let tree = agent
                    .check_external_join(
                        room,
                        &joined.member,
                        joined.resync_removed,
                        &hub_sender,
                        join_as,
                    )
                    .map_err(|(e, reason)| {
                        why = reason;
                        e
                    })?;
                let request = commit_request(&joined.commit_bundle, tree.as_deref())?;
                let finish = outbox::Finish::Join {
                    group_id: hex::encode(joined.member.group_id()),
                    requested,
                };
                agent.queue_update(room, outbox::Kind::ExternalCommit, &request, Some(&finish))
            })
            .await
            .map_err(|e| (e, why))?;
        drop(timed);
        // The room is joined in the transaction that handles the answer
        // (Agent::joined_externally); without an answer the entry stays
        // and the next sync sends the same Commit again.
        self.send_update(&entry, "external join", false)
            .await
            .map_err(|e| {
                if rejoin && e.request_outcome() == RequestOutcome::Refused {
                    (e, NotJoined::RejoinRefused)
                } else {
                    later(e)
                }
            })
    }

    /// Rejoins, by external Commit, each room whose group fell behind
    /// (decision mimid-1wgh.83; docs/design/binary-live-stream.md §6.6:
    /// such a client "MAY rejoin the room by external Commit"). A room the
    /// hub lets back in is joined at its
    /// current epoch ([`Agent::joined_externally`] reports the lost
    /// messages). One whose external Commit the hub refuses is marked out
    /// of sync with no group ([`Agent::update_refused`]): a lost race for
    /// the epoch is tried again by the next call, any other refusal waits
    /// for [`Agent::resync`] (bead mimid-1wgh.138.23; decision
    /// mimid-1wgh.368). One whose GroupInfo the hub refuses, or that
    /// cannot be joined, is left, with an [`Event::Problem`] saying it
    /// needs a new invite and an [`Event::MessagesLost`]. One whose tree
    /// no longer holds this device's leaf is left the same way, the
    /// problem saying the missed changes removed it: rejoining would undo
    /// a kick or a removal
    /// (decision mimid-1wgh.364). A room with something in the outbox, or
    /// that the server cannot be asked about now, waits for the next
    /// [`Agent::receive`].
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] or [`AgentError::State`] if the outcome
    /// cannot be written.
    pub(super) async fn recover_gaps(&mut self) -> Result<(), AgentError> {
        if self.state.gaps.is_empty() {
            return Ok(());
        }
        let waiting: std::collections::BTreeSet<String> = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .map(|entry| entry.room)
            .collect();
        let rooms: Vec<String> = self.state.gaps.keys().cloned().collect();
        for room in rooms {
            if waiting.contains(&room) {
                continue;
            }
            if self.state.rooms.get(&room).map(|r| r.status) != Some(RoomStatus::Active) {
                self.state.gaps.remove(&room);
                self.save_now().await?;
                continue;
            }
            match self
                .join_external(&room, &std::collections::BTreeSet::new(), true, &mut None)
                .await
            {
                Ok(()) => tracing::info!(
                    name: "room_rejoined",
                    room_id = room.as_str(),
                    "rejoined a room whose group fell behind, by external Commit"
                ),
                // Marked out of sync and reported (Agent::rejoin_refused).
                Err((_, NotJoined::RejoinRefused)) => {}
                Err((error, NotJoined::Later)) => {
                    tracing::info!(
                        name: "room_rejoin_deferred",
                        room_id = room.as_str(),
                        error = &error as &dyn std::error::Error,
                        "a room whose group fell behind is not rejoined yet; trying again later"
                    );
                }
                Err((error, why)) => {
                    let _turn = self.turn().await;
                    self.rejoin_failed(&room, &error, why)?;
                }
            }
        }
        Ok(())
    }

    /// A rejoin of `room` ([`Agent::recover_gaps`], or [`Agent::resync`]
    /// of a room with no group) that failed with `error` before its
    /// Commit was sent, for a reason `why` that does not pass: the room is
    /// left, with [`Event::Left`], the [`Event::MessagesLost`] of its gap
    /// if it is behind one, and an [`Event::Problem`] saying it was
    /// removed in what it missed ([`NotJoined::Removed`], decision
    /// mimid-1wgh.364) or needs a new invite.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] or [`AgentError::State`] if the outcome
    /// cannot be written.
    fn rejoin_failed(
        &mut self,
        room: &str,
        error: &AgentError,
        why: NotJoined,
    ) -> Result<(), AgentError> {
        // Decision mimid-1wgh.364 item 2: removed in the gap.
        let removed = match why {
            NotJoined::Removed { account_remains } => Some(account_remains),
            _ => None,
        };
        tracing::warn!(
            name: "room_rejoin_failed",
            room_id = room,
            error = error as &dyn std::error::Error,
            removed = removed.is_some(),
            "a room whose group fell behind cannot be rejoined"
        );
        self.in_transaction(|agent| {
            let gap = agent.state.gaps.remove(room);
            agent.finish_leaving(room)?;
            // binary-live-stream.md Section 8.1, as for a Commit that
            // removed the account's last client.
            if removed == Some(false) && !agent.state.unbind.iter().any(|r| r == room) {
                agent.state.unbind.push(room.to_owned());
            }
            let mut events = vec![Event::Left {
                room: room.to_owned(),
            }];
            if let Some(gap) = gap {
                events.push(Event::MessagesLost {
                    room: room.to_owned(),
                    from: gap.from,
                    to: gap.to,
                });
            }
            let description = if removed.is_some() {
                format!(
                    "this device missed changes to the room, and they removed it ({})",
                    with_causes(error)
                )
            } else {
                format!(
                    "this device missed changes to the room and could not rejoin it ({}); \
                     it needs a new invite",
                    with_causes(error)
                )
            };
            events.push(Event::Problem {
                room: Some(room.to_owned()),
                description,
            });
            agent.deliver(events);
            Ok(())
        })
    }

    /// Inside a transaction: the hub accepted the external Commit that
    /// made group `group_id` (hex) for `room`. The room is joined: the
    /// group is loaded, the room is active from its epoch on, the messages
    /// held for it are replayed, and its membership is journaled.
    pub(super) fn joined_externally(
        &mut self,
        room: &str,
        group_id: &str,
    ) -> Result<(), AgentError> {
        let id = hex::decode(group_id)
            .map_err(|_| AgentError::Invalid(format!("outbox group ID {group_id}")))?;
        let member = Member::load(&self.identity, &id)
            .map_err(|e| AgentError::mls("loading the group joined by external Commit", e))?;
        let epoch = member.epoch();
        self.state
            .group_rooms
            .insert(group_id.to_owned(), room.to_owned());
        self.members.insert(room.to_owned(), member);
        // Back in: the next unplug records it again, and the record of
        // the user's acceptance is set by the next Agent::join_own_rooms
        // (record_acceptance), not removed.
        self.state.unplugged.retain(|r| r != room);
        self.state.withdrawn.retain(|r| r != room);
        self.state.declining.retain(|r| r != room);
        self.state.rooms.insert(
            room.to_owned(),
            Room {
                status: RoomStatus::Active,
                out_of_sync: None,
                auto_resync: false,
                joined_epoch: Some(epoch),
                left_self_room: false,
            },
        );
        let held_key = format!("group:{group_id}");
        let (replay, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.state.held)
            .into_iter()
            .partition(|held| held.room == room || held.room == held_key);
        self.state.held = keep;
        // Read before a save deletes their rows.
        let replay = crate::state::held_octets(self.db(), replay)
            .map_err(|e| self.dir.database_error("reading the held messages", e))?;
        let mut events = self.check_contacts(room);
        events.push(Event::MembersChanged {
            room: room.to_owned(),
            epoch,
            committer: Some(self.me.clone()),
            participants: self
                .members
                .get(room)
                .map(participants)
                .transpose()
                .ok()
                .flatten()
                .unwrap_or_default(),
        });
        self.replay(room, replay, &mut events)?;
        // A rejoin after missed Commits (Agent::recover_gaps).
        if let Some(gap) = self.state.gaps.remove(room) {
            events.push(Event::MessagesLost {
                room: room.to_owned(),
                from: gap.from,
                to: gap.to,
            });
        }
        self.deliver(events);
        Ok(())
    }

    /// The checks of decision mimid-1wgh.61 item 3 on a group joined by
    /// external Commit, before the Commit is sent; the tree to send with
    /// it, if the hub wants it.
    fn check_external_join(
        &self,
        room: &str,
        member: &Member,
        old_leaf: Option<u32>,
        hub_sender: &mimi_mls::wire::ExternalSender,
        join_as: JoinAs,
    ) -> Result<Option<Vec<u8>>, (AgentError, NotJoined)> {
        let never = |e: AgentError| (e, NotJoined::Never);
        let skip = |e: AgentError| (e, NotJoined::Skip);
        let hub_sender = encode(hub_sender).map_err(never)?;
        if !member
            .external_senders()
            .map_err(|e| never(AgentError::mls("the external senders", e)))?
            .contains(&hub_sender)
        {
            return Err(never(AgentError::malformed(
                "GroupInfo/fetch",
                "the hub that answered is not the room's external sender",
            )));
        }
        if let Some(metadata) = member
            .component(ROOM_METADATA)
            .and_then(|data| RoomMetaData::tls_deserialize_exact(data).ok())
            && metadata.room_uri.as_str() != room
        {
            return Err(never(AgentError::malformed(
                "GroupInfo/fetch",
                "the group's room_uri is another room",
            )));
        }
        // Decision mimid-1wgh.61 item 3: another client of this user is
        // in the group. A rejoin replaces this device's own leaf, an open
        // join adds a user who has no client in it yet, a rejoin after an
        // unplug one whose clients this device removed (bead
        // mimid-1wgh.138.17), and a join the user asked for may bring
        // back a participant whose clients were all kicked (decision
        // mimid-1wgh.364; bead mimid-1wgh.138.26): only the automatic
        // join of JoinAs::OwnClient is held to it.
        let me = normalized_uri(&self.me);
        let own_leaf = member.own_leaf_index();
        // Decision mimid-1wgh.364 item 2: a rejoin replaces this device's
        // leaf, so the tree must still hold it. If it does not, a Commit
        // this device missed removed it (a kick, a removal, or the user's
        // own removal of this device), and rejoining would undo that.
        if join_as == (JoinAs::OwnClient { rejoin: true }) && old_leaf.is_none() {
            let account_remains = member.members().iter().any(|(leaf, user)| {
                *leaf != own_leaf && normalized_uri(&String::from_utf8_lossy(user)) == me
            });
            return Err((
                AgentError::Invalid(format!(
                    "this device was removed from {room} by a change it missed"
                )),
                NotJoined::Removed { account_remains },
            ));
        }
        if join_as == (JoinAs::OwnClient { rejoin: false })
            && !member.members().iter().any(|(leaf, user)| {
                *leaf != own_leaf && normalized_uri(&String::from_utf8_lossy(user)) == me
            })
        {
            return Err(skip(AgentError::Invalid(format!(
                "no client of {} is in {room}",
                self.me
            ))));
        }
        let tree = if wants_full_tree(&self.full_tree_hubs, room) {
            Some(
                member
                    .ratchet_tree()
                    .map_err(|e| never(AgentError::mls("the external Commit's tree", e)))?,
            )
        } else {
            None
        };
        Ok(tree)
    }
}
