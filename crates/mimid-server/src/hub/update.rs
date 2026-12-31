//! protocol-07 §5.3 `POST /update/{roomId}`: accept a Commit or proposals,
//! log them in hub order and enqueue their fanout.
//!
//! The steps, under the room's lock (`registry.rs`; bead mimid-1wgh.6.85):
//!
//! 1. Look up the room, then decode the [`UpdateRequest`]. The body size
//!    cap is [`crate::http::MAX_BODY_LEN`], enforced before the body reaches
//!    the hub.
//! 2. A request whose exact bytes were already accepted for the room gets
//!    `success` with the logged acceptance time again, and nothing is
//!    written. This runs before every other check, as for submitMessage
//!    (decision mimid-1wgh.6.50).
//! 3. The handshake message must name the room's group, and its epoch must
//!    be the current one, or the answer is `wrongEpoch` with the current
//!    epoch.
//!
//! For a Commit:
//!
//! 4. [`Observer::process_as`](mimi_mls::observer::Observer::process_as) stages it. MLS validity alone decides whether
//!    it can win the epoch (decision mimid-1wgh.6.5); the hub's `apply`
//!    function for AppDataUpdates is [`components::apply_commit_op`]
//!    (decision mimid-1wgh.6.53). A Commit sent as a SemiPrivateMessage
//!    is read with the hub's external receiver key first
//!    (semiprivatemessage-08 §3.3; bead mimid-1wgh.4.79.13).
//! 5. An external Commit is refused while proposals are pending (decision
//!    mimid-1wgh.6.4).
//! 6. The `From` domain must be the domain of the authenticated
//!    committer's user (decision mimid-1wgh.6.9).
//! 7. Room policy must allow the Commit ([`policy::authorize_commit`]).
//!    In a fixed-membership room, a Commit that specifies its participants
//!    must not give it the same set of participants as another
//!    fixed-membership room this hub hosts: "Only a single
//!    fixed-membership room can exist for any unique set of participants"
//!    (room-policy-04 §5; decision mimid-1wgh.89). Parent-dependent
//!    rooms are not counted, on either side (decision mimid-1wgh.110).
//! 8. The Commit must include every pending proposal (decision
//!    mimid-1wgh.6.5).
//! 9. The GroupInfo must not embed a ratchet_tree (decision
//!    mimid-1wgh.6.11).
//! 10. The Commit is merged. A full GroupInfo is verified as received; a
//!     PartialGroupInfo is rebuilt into one (decisions mimid-1wgh.4.46,
//!     mimid-1wgh.4.47). If the Commit changes the `base_room_policy` or
//!     the participant list, and the room it leaves is parent-dependent,
//!     room-policy-04 §5's rules for such a room are checked on the
//!     merged room by `room::check_parent`, as [`Hub::create_room`] checks
//!     them: its parent must be another room this hub hosts, and its
//!     participants a subset of the parent's (decision mimid-1wgh.110).
//!     They are rules of the room, not of its creation, so a room that
//!     becomes parent-dependent by a Commit is held to them too (bead
//!     mimid-cx3l).
//! 11. In one transaction the Commit is logged, the room's snapshot is
//!     replaced, the old epoch's pending proposals are dropped, and the
//!     fanout is enqueued: the Commit for the member domains before and
//!     after it plus the origin (decision mimid-1wgh.6.17), and the Welcome
//!     for the domains of the users its Add proposals add (decision
//!     mimid-1wgh.6.10), with the hub's own tree as
//!     `RatchetTreeOption::full` (decision mimid-1wgh.6.12), whatever the
//!     client sent. A Welcome whose FanoutMessage would then be longer than
//!     a provider takes ([`crate::http::MAX_BODY_LEN`]) goes out with
//!     `RatchetTreeOption::distributionService` instead, and its joiners
//!     fetch the tree with a groupInfo request signed with their new leaf's
//!     key (decision mimid-1wgh.81; `group_info.rs` step 4). If that
//!     FanoutMessage too, or the groupInfo response the joiners would get,
//!     is longer than that, the tree cannot reach them, and the Commit is
//!     refused before anything is written: the room has outgrown the
//!     transport.
//!
//! 12. If the Commit took a user out of the participant list, and a room
//!     hosted here names this one as its `parent_room`, the hub proposes
//!     that user's removal from the child too (room-policy-04 §5),
//!     through `operator.rs`. It cannot do more: it is not a member and
//!     cannot commit (decision mimid-1wgh.111).
//!
//! A refused Commit is dropped, and the epoch stays open for the next
//! valid and allowed Commit (decision mimid-1wgh.6.5). A refusal or failure
//! after the merge rebuilds the room from its stored state.
//!
//! For proposals, every pending one of which the next Commit must include
//! (protocol-07 §2; decision mimid-1wgh.6.5), so that the hub refuses on
//! arrival what no Commit could include (bead mimid-hehk.46):
//!
//! 4. The request may not take the epoch's pending proposals past
//!    [`pending_proposal_cap`](super::pending_proposal_cap): one for each
//!    leaf in the room's tree and each user on its `participant_list`,
//!    plus [`PENDING_PROPOSAL_SLACK`](super::PENDING_PROPOSAL_SLACK)
//!    (INVENTED, NOT FROM SPEC; decision mimid-1wgh.376). Then, for
//!    `proposalOrCommit` and each `moreProposals` entry:
//! 5. [`Observer::process_proposal`](mimi_mls::observer::Observer::process_proposal) validates and stores it.
//! 6. The `From` domain must be the domain of `proposalOrCommit`'s sender.
//! 7. An AppDataUpdate's fields must be within the hub's limits, as a
//!    Commit's are (bead mimid-1wgh.52.2).
//! 8. Room policy must allow each proposal, with its sender as the actor
//!    ([`policy::authorize_proposal`]).
//! 9. An AppDataUpdate must keep the epoch's pending proposals valid under
//!    mls-extensions-11 §4.7, since they all go into the next Commit
//!    (protocol-07 §3.5) and a committer refuses to commit an invalid one
//!    (decision mimid-1wgh.4.65): its component must be one the hub's
//!    AppDataUpdate logic knows ([`components::is_known_component`]), a
//!    remove needs data present, and no component may get two removes, or
//!    a remove and an update, across the pending proposals and the request
//!    (bead mimid-1wgh.6.73). A `safe_aad` update must decode, and in a
//!    franked room, or with [`super::HubRequirements::franking`], keep
//!    frank_aad, as a Commit must (decision mimid-1wgh.4.76.2), judged by
//!    [`Observer::proposed_required_safe_aad`](mimi_mls::observer::Observer::proposed_required_safe_aad).
//!
//! Then, for the request as a whole:
//!
//! 10. Its proposals and the pending ones must make a list a Commit can
//!     carry (RFC 9420 §12.2), as
//!     [`Observer::check_stored_proposals`](mimi_mls::observer::Observer::check_stored_proposals)
//!     judges it: no two Update, Remove or SelfRemove proposals for one
//!     leaf (OpenMLS's committer would leave one out, and the Commit be
//!     refused for omitting it), a ReInit only alone, no key of an Add or
//!     Update already in the tree or in another proposal, and with the
//!     `did_webvh` rules enforced each Update a successor of the leaf it
//!     replaces.
//! 11. Room policy must allow its proposals together with the pending
//!     ones ([`policy::authorize_pending`]): one participant-list change
//!     per user, an Add of a client of an unlisted user only with its
//!     proposer's list addition of the user, no `roles_list` or
//!     `preauth_list` update with a participant change it may not share a
//!     Commit with, and the room as they leave it within `max_clients`,
//!     `multi_device`, `max_users` and every role's minimum and maximum
//!     participants (room-policy-04 §5, §8.1.1, §8.1.2), unless the pending
//!     ones alone already break one (decision mimid-1wgh.377).
//! 12. In one transaction the request is logged, every proposal is stored
//!     as pending with its `hub_accepted_time`, and one FanoutMessage
//!     carrying them all, as received, is enqueued for the member domains
//!     and the origin (protocol-07 §5.5).
//!
//! A refusal after a proposal was stored rebuilds the room from its stored
//! state. Every refusal is `notAllowed` (decision mimid-1wgh.6.55), with
//! the check that failed in `errorDescription` (protocol-07 §5.3;
//! docs/design/binary-live-stream.md §5.3, §8.5; clean-room
//! finding C5, amending bead mimid-1wgh.49, which sent it empty). A Commit
//! or proposal that is not valid MLS is told apart from a policy refusal
//! there: its description starts "the commit is not valid MLS" or "a
//! proposal is not valid MLS", followed by the validation error.
//!
//! Each refusal also names a reason ([`super::refusal::Reason`]), which
//! the log event carries as `code` and a peer on the #190 profile gets as
//! a URI in `update_response_extensions`; a protocol-07 peer's response is
//! unchanged (INVENTED, NOT FROM SPEC; decision mimid-1wgh.354). A room
//! policy refusal names the rule, and a Commit or proposal whose
//! `authenticated_data` is not a SafeAAD has its own reason, apart from
//! other MLS failures.
//!
//! # Limitations
//!
//! - The `From` checks hold each sender to the provider that sent the
//!   request, which the `mimid` binary authenticates
//!   ([`crate::provider_auth`]); with BasicCredential the user is that
//!   provider's word (decision mimid-1wgh.6.9, as revised 2026-12-06).
//! - MLS-invalid messages are answered `notAllowed`, said so only in
//!   `errorDescription`; `invalidProposal` is never sent, since the hub cannot compute the ProposalRef of a proposal
//!   that fails validation (decision mimid-1wgh.6.55).
//! - Only `proposalOrCommit`'s sender is checked against `From`; each
//!   `moreProposals` entry is authorized for its own sender (decision
//!   mimid-1wgh.6.56).
//! - §5's cascade is a proposal, so a user who left the parent is still
//!   in its parent-dependent rooms, and can still derive their exported
//!   secrets, until a member of the child next commits (decision
//!   mimid-1wgh.111). A cascade that fails is logged and dropped: the
//!   parent's Commit is not undone for it.
//! - A room with a malformed policy component refuses every Commit and
//!   proposal; [`Hub::create_room`] already refuses such a group, so this
//!   is defence in depth (decision mimid-1wgh.6.51). A room without a
//!   `base_room_policy` is an open room (decision mimid-1wgh.52).
//! - A room whose pending proposals remove every member is abandoned: no
//!   member is left to commit them, and protocol-07 has no way to close a
//!   room. The hub keeps it as it is and logs `room_abandoned` once, when
//!   the proposals that complete it are accepted. It stays hosted until
//!   the operator closes it with `mimid admin close-room`
//!   ([`Hub::close_room`]; decision mimid-1wgh.374), which keeps its rows
//!   and answers every later request for it as for a room not hosted
//!   here, or until the idle sweep closes it, which deletes its rows and
//!   keeps only a tombstone (bead mimid-hehk.335). This is how a room
//!   ends that its creator left after an invite was refused. It is
//!   reached only where the leaves keep every role's minimums: in a
//!   room with a role whose
//!   `minimum_active_participants_constraint` is above zero, the last
//!   member's leave is refused on arrival (step 11), so the room keeps a
//!   member and is never logged abandoned. Its last members cannot leave
//!   and `close-room` refuses it, as a room with a member who could
//!   commit; it ends only if its members lower the minimum.
//! - The cap of step 4 is computed from the room as of its last Commit,
//!   so the users a pending list addition brings do not raise it until a
//!   Commit includes them: a room of 2 leaves and 2 listed users can take
//!   at most 20 list additions in one epoch, and the next is refused
//!   until a member commits (decision mimid-1wgh.376).
//! - A proposal is judged with the epoch's pending ones only by the checks
//!   above. A room already outside a limit of step 11 before the request
//!   (a role's minimum not yet met at creation, say) is not refused a
//!   proposal for it; its Commits are still held to the limit (decision
//!   mimid-1wgh.377). Proposals stored before these checks existed are
//!   not judged again at restart: a room whose stored ones break a rule
//!   of step 10 cannot commit them, and refuses every new proposal too,
//!   until the operator drops them with `mimid admin drop-proposals`
//!   ([`Hub::drop_pending_proposals`]; decision mimid-1wgh.378). Members
//!   are not told; a Commit that includes a dropped proposal is refused
//!   as not valid MLS, since the hub no longer holds it, so their clients
//!   have to discard their copies first; mimid's agent does after such a
//!   refusal, from the pending proposals of the hub's §5.6 answer.
//! - The hub's own removal of a user ([`Hub::remove_user`], and the
//!   room-policy-04 §5 cascade) goes through the same checks, so it is
//!   refused where it would take a role below its minimum, or where the
//!   user's leave is already pending. The operator's way out of the
//!   second is to drop the pending proposals and ask again; of the first
//!   there is none at the hub: the room's members lower the minimum.
//! - The hub never staples proposals to an external Commit (decision
//!   mimid-1wgh.6.4), so `externalProposals` in its fanout is always
//!   empty.
//! - The groupInfo response carries the same tree as a `full` Welcome, so
//!   `distributionService` helps only while the Welcome's
//!   `EncryptedGroupSecrets` (about 120 octets per joining client) are
//!   what tips it over the limit; past that, Commits that add members are
//!   refused (decision mimid-1wgh.81). A joiner of a `distributionService`
//!   Welcome gets the tree of the epoch current when it asks, which is
//!   useless to it once the room has moved on.
//! - ponytail: undoing a refused proposal or a failed write rebuilds the
//!   whole room from storage, which costs one GroupInfo verification and
//!   one replay of the pending proposals. Upgrade path: an Observer call
//!   that drops stored proposals.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::iter;
use std::sync::Arc;

use mimi_mls::member::Sender;
use mimi_mls::observer::{
    CommitDetail, ExternalReceiverKey, Observed, Observer, ProposalDetail,
    ProposalKind as MlsProposal,
};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::{
    MLSMessage, ProposalRef, RatchetTreeOption, RatchetTreePresence, Welcome, WireFormat,
};
use mimi_protocol::component_id::FRANK_AAD;
use mimi_protocol::{
    FanoutEvent, FanoutMessage, GroupInfoOption, HandshakeBundle, UpdateRequest, UpdateResult,
    UpdateRoomResponse, Utf8String,
};
use mimid_telemetry::refusals::Refusal;
use sha2::{Digest, Sha256};

use super::policy::{
    self, AppDataOp, Commit, Committer, Origin, Proposal, ProposalKind, ProposalSender, RoomState,
};
use super::refusal::Reason;
use super::registry::{Entry, Held, RoomFacts};
use super::room::{self, GROUP_INFO_MESSAGE_HEADER};
use super::state::{identity_domain, member_domains, room_state};
use super::{Hub, HubError, PendingAppData, Room, group_info, pending_proposal_cap, restore_room};
use crate::config::Domain;
use crate::store::{EpochSnapshot, EventKind, NewEvent, OutboxEntry};
use mimi_protocol::components;

/// RFC 9420 §6: the MLSMessage header of a Welcome, `version` mls10
/// (0x0001) and `wire_format` mls_welcome (0x0003).
const WELCOME_MESSAGE_HEADER: [u8; 4] = [0x00, 0x01, 0x00, 0x03];

/// mls-extensions-11 §7.2: the suggested `app_ephemeral` ProposalType.
/// PROVISIONAL: "(suggested)", not IANA-assigned (bead mimid-1wgh.4.76.9).
const APP_EPHEMERAL_PROPOSAL_TYPE: u16 = 0x0009;

/// Runs [`Hub::update`]: the protocol-07 response, and the reason for a
/// refusal (decision mimid-1wgh.354), which [`Hub::update`] sends to a
/// peer on the #190 profile.
pub(super) async fn update(
    hub: &Hub,
    room_id: &str,
    from: &Domain,
    request: &[u8],
) -> Result<(Vec<u8>, Option<Reason>), HubError> {
    let (answer, cascade) = {
        let _gate = hub.gate.read().await;
        update_room(hub, room_id, from, request).await?
    };
    // After the gate and the room are let go: each removal is a request
    // of its own (`registry.rs`). Boxed: this re-enters `update` for the
    // child room, where the proposal path takes no cascade of its own.
    if !cascade.is_empty() {
        Box::pin(propose_cascade(hub, room_id, cascade)).await;
    }
    Ok(answer)
}

/// The removals from parent-dependent rooms an accepted Commit leads to:
/// each child with the departed users it still lists (step 12).
type Cascade = Vec<(String, Vec<Vec<u8>>)>;

/// [`update`] under the gate: the answer, and the removals to propose
/// once the room is let go.
async fn update_room(
    hub: &Hub,
    room_id: &str,
    from: &Domain,
    request: &[u8],
) -> Result<((Vec<u8>, Option<Reason>), Cascade), HubError> {
    // A `&Room` must not live across an await: the Observer's MLS store is
    // not `Sync`. The room is borrowed from `held` again after each await.
    let mut held = hub.hold_for_write(room_id).await?;
    let decoded =
        UpdateRequest::tls_deserialize_exact(request).map_err(HubError::InvalidRequest)?;
    let hash = Sha256::digest(request);
    let kind = match decoded.bundle {
        HandshakeBundle::Commit { .. } => EventKind::Commit,
        HandshakeBundle::Proposal { .. } => EventKind::Proposal,
    };
    // Decision mimid-1wgh.6.50: retries are answered before any other check.
    if let Some(accepted_at) = hub.store.event_accepted_at(room_id, kind, &hash).await? {
        tracing::debug!(room_id, "update retry answered from the log");
        return Ok(((success(accepted_at)?, None), Vec::new()));
    }

    let room = held.room()?;
    // What the Commit changes is judged against the room as it is now;
    // only a Commit changes the facts the other rooms read.
    let facts_before = match kind {
        EventKind::Commit => Some(RoomFacts::of(&room.observer, room_id)),
        _ => None,
    };
    let fixed_elsewhere = match &facts_before {
        Some(facts) => fixed_rooms_elsewhere(&hub.rooms.map(), room_id, facts),
        None => Vec::new(),
    };
    let staged = match &decoded.bundle {
        HandshakeBundle::Commit {
            proposal_or_commit,
            welcome,
            group_info_option,
            ..
        } => stage_commit(
            hub,
            room,
            room_id,
            from,
            proposal_or_commit,
            welcome.as_ref(),
            group_info_option,
            &fixed_elsewhere,
        ),
        HandshakeBundle::Proposal {
            proposal_or_commit,
            more_proposals,
        } => stage_proposals(hub, room, room_id, from, proposal_or_commit, more_proposals),
    };
    // Step 10's rules for a parent-dependent room and room-policy-04 §5's
    // uniqueness of a fixed-membership room's participants, against the
    // other rooms, and the room's new facts published (`registry.rs`).
    let staged = staged.and_then(|staged| match (staged, &facts_before) {
        (Outcome::Accept(accepted), Some(before)) => {
            publish_commit(hub, &held, room_id, before, accepted)
        }
        (staged, _) => Ok((staged, Vec::new())),
    });
    let (accepted, cascade) = match staged {
        Ok((Outcome::Accept(accepted), cascade)) => (*accepted, cascade),
        Ok((
            Outcome::Respond {
                response,
                restore,
                reason,
            },
            _,
        )) => {
            if restore {
                restore_room(hub, &mut held, room_id).await?;
            }
            return Ok(((response, reason), Vec::new()));
        }
        Err(error) => {
            restore_after_error(hub, &mut held, room_id).await;
            return Err(error);
        }
    };

    let outbox: Vec<_> = accepted
        .outbox
        .iter()
        .map(|(domain, body)| OutboxEntry { domain, body })
        .collect();
    let event = NewEvent {
        room_id,
        epoch: accepted.epoch,
        accepted_at: accepted.accepted_at,
        kind,
        hash: &hash,
    };
    let written = match &accepted.write {
        Write::Commit {
            group_info,
            ratchet_tree,
            new_epoch,
            ..
        } => {
            let snapshot = EpochSnapshot {
                epoch: *new_epoch,
                group_info,
                ratchet_tree,
            };
            hub.store.append_commit(&event, &snapshot, &outbox).await
        }
        Write::Proposals { proposals, .. } => {
            let proposals: Vec<_> = proposals.iter().map(MLSMessage::as_bytes).collect();
            hub.store
                .append_proposals(&event, &proposals, &outbox)
                .await
        }
    };
    let seq = match written {
        Ok(appended) => {
            super::fanout::report_shed(room_id, &appended.shed);
            appended.seq
        }
        Err(error) => {
            restore_after_error(hub, &mut held, room_id).await;
            return Err(error.into());
        }
    };

    let room = held.room()?;
    match accepted.write {
        Write::Commit { new_epoch, .. } => {
            room.pending.clear();
            room.app_data = PendingAppData::default();
            room.policy_pending.clear();
            tracing::info!(
                name: "commit_accepted",
                room_id,
                seq,
                epoch = new_epoch,
                destinations = outbox.len(),
                "commit accepted"
            );
        }
        Write::Proposals {
            references,
            app_data,
            policy_pending,
            ..
        } => {
            let count = references.len();
            room.pending.extend(references);
            room.app_data = app_data;
            room.policy_pending.extend(policy_pending);
            tracing::info!(
                name: "proposals_accepted",
                room_id,
                seq,
                epoch = accepted.epoch,
                proposals = count,
                destinations = outbox.len(),
                "proposals accepted"
            );
            // Bead mimid-2pwx: with every member removed, no member is left
            // to commit, so the room stays as it is. protocol-07 has no
            // room deletion; the room is kept, and this says which, until
            // an operator's `mimid admin close-room` or the idle sweep
            // closes it (decision mimid-1wgh.374; bead
            // mimid-hehk.335).
            match room.observer.pending_removes_every_member(&room.mls_store) {
                Ok(true) => tracing::info!(
                    name: "room_abandoned",
                    room_id,
                    epoch = accepted.epoch,
                    "room abandoned: its pending proposals remove every member, \
                     so no member can commit them; the room is kept until \
                     `mimid admin close-room` or the idle sweep closes it"
                ),
                Ok(false) => {}
                Err(error) => tracing::debug!(
                    room_id,
                    error = &error as &dyn std::error::Error,
                    "pending proposals unreadable; abandonment not checked"
                ),
            }
        }
    }
    drop(held);
    hub.wake_fanout();
    Ok(((success(accepted.accepted_at)?, None), cascade))
}

/// The rooms this hub hosts that name `room_id` as their parent
/// (room-policy-04 §5), by their facts. A parent-dependent room elsewhere
/// is not one this hub can act on, and §5 forbids it anyway: such a room
/// "is always hosted on the same Hub as the parent room".
fn parent_dependent_children<'a>(
    rooms: &'a BTreeMap<String, Entry>,
    room_id: &'a str,
) -> impl Iterator<Item = (&'a String, &'a RoomFacts)> {
    rooms
        .iter()
        .filter(move |(id, _)| id.as_str() != room_id)
        .map(|(id, entry)| (id, &entry.facts))
        .filter(move |(_, facts)| {
            facts.usable && facts.parent_dependent && facts.parent_room.as_deref() == Some(room_id)
        })
}

/// For each child of `room_id`, the users among `departed` that it still
/// lists (room-policy-04 §5; decision mimid-1wgh.111). A child that lists
/// none of them needs nothing.
fn cascade_removals(
    rooms: &BTreeMap<String, Entry>,
    room_id: &str,
    departed: &BTreeSet<Vec<u8>>,
) -> Cascade {
    if departed.is_empty() {
        return Vec::new();
    }
    parent_dependent_children(rooms, room_id)
        .filter_map(|(child, facts)| {
            let users: Vec<Vec<u8>> = departed
                .intersection(&facts.participants)
                .cloned()
                .collect();
            (!users.is_empty()).then(|| (child.clone(), users))
        })
        .collect()
}

/// Proposes each cascaded removal, through the same path as an operator's
/// (`operator.rs`), and so with the same caveat: the hub is not a member
/// and cannot commit, so a departed user stays in the child room, and can
/// still derive its exported secrets, until a member of it next commits
/// (decision mimid-1wgh.111; bead mimid-1wgh.37.108.1).
///
/// A failure is logged and dropped. The parent's Commit was accepted
/// already and is not undone by it: §5's cascade is a consequence of that
/// Commit, not a condition on it.
async fn propose_cascade(hub: &Hub, parent_id: &str, cascade: Vec<(String, Vec<Vec<u8>>)>) {
    for (child, users) in cascade {
        for user in users {
            // The proposals are logged by `propose_removal`, with the
            // cause; this logs only a failure, which it does not.
            if let Err(error) = hub
                .propose_removal(
                    &child,
                    &user,
                    super::Removal::Remove,
                    super::operator::Cause::ParentDependent,
                )
                .await
            {
                tracing::warn!(
                    name: "parent_dependent_removal_failed",
                    room_id = %child,
                    parent_id,
                    error = &error as &dyn std::error::Error,
                    "the cascaded removal from a parent-dependent room failed"
                );
            }
        }
    }
}

/// The cross-room rules on the Commit `accepted` merged into the held
/// room `room_id`, whose facts were `before`, then the room's new facts
/// published, all in one hold of the map (`registry.rs`): `accepted` and
/// the removals it leads to, or the refusal, which rebuilds the room.
///
/// Room-policy-04 §5's rules for a parent-dependent room (step 10) are
/// checked only for a Commit that changes the `base_room_policy` or the
/// participant list: no other can break them. A user who leaves the
/// parent is still listed in the child until the hub's proposal to
/// remove them is committed (decision mimid-1wgh.111), and the child's
/// other Commits are not held up meanwhile.
///
/// The uniqueness of a fixed-membership room's participants (step 7) was
/// checked while staging against the facts read then; it is checked
/// again here, so that two rooms given one participant set at once
/// cannot both be accepted.
///
/// # Errors
///
/// The error of `room::check_parent` that is not one of its refusals.
fn publish_commit(
    hub: &Hub,
    held: &Held,
    room_id: &str,
    before: &RoomFacts,
    accepted: Box<Accepted>,
) -> Result<(Outcome, Cascade), HubError> {
    let Write::Commit {
        policy_or_list_changed,
        list_changed,
        ..
    } = accepted.write
    else {
        return Ok((Outcome::Accept(accepted), Vec::new()));
    };
    let room = held.get()?;
    let after = RoomFacts::of(&room.observer, room_id);
    let mut map = hub.rooms.map();
    if policy_or_list_changed {
        match room::check_parent(&map, room_id, &room.observer) {
            Ok(()) => {}
            Err(error @ HubError::ParentNotHosted { .. }) => {
                return Ok((
                    refuse_with(
                        room_id,
                        "a parent-dependent room's parent is not hosted here",
                        Reason::ParentRoomNotHosted,
                        &error,
                        true,
                    )?,
                    Vec::new(),
                ));
            }
            Err(error @ HubError::NotInParent { .. }) => {
                return Ok((
                    refuse_with(
                        room_id,
                        "a parent-dependent room's participants are not a subset of its parent's",
                        Reason::NotInParent,
                        &error,
                        true,
                    )?,
                    Vec::new(),
                ));
            }
            Err(error) => return Err(error),
        }
    }
    if list_changed
        && being_created(before)
        && fixed_rooms_elsewhere(&map, room_id, before).contains(&after.participants)
    {
        return Ok((
            refuse(
                room_id,
                "a fixed-membership room with these participants exists already",
                Reason::FixedMembershipRoomExists,
                true,
            )?,
            Vec::new(),
        ));
    }
    // room-policy-04 §5: a user who left the parent leaves its
    // parent-dependent rooms too. The hub proposes it; it cannot commit
    // (decision mimid-1wgh.111).
    let departed: BTreeSet<Vec<u8>> = before
        .participants
        .difference(&after.participants)
        .cloned()
        .collect();
    let cascade = cascade_removals(&map, room_id, &departed);
    if let Some(entry) = map.get_mut(room_id)
        && Arc::ptr_eq(&entry.slot, &held.slot)
    {
        entry.facts = after;
    }
    Ok((Outcome::Accept(accepted), cascade))
}

/// Whether a room whose facts are `facts` is a fixed-membership room
/// whose participants are not given yet (its participant list holds one
/// entry), the only kind that can take a new participant set
/// (room-policy-04 §5; decision mimid-1wgh.89).
fn being_created(facts: &RoomFacts) -> bool {
    facts.fixed_set().is_some_and(|set| set.len() == 1)
}

/// The participant sets of the fixed-membership rooms this hub hosts
/// other than `room_id`, by their facts, if `room_id`, whose facts are
/// `facts`, is [`being_created`]; empty otherwise, since only such a room
/// can take new participants (room-policy-04 §5; decision mimid-1wgh.89).
///
/// Parent-dependent rooms are left out of both sides of the comparison:
/// §5's "only a single fixed-membership room can exist for any unique
/// set of participants" does not count them (decision mimid-1wgh.110,
/// proposed as ietf-wg-mimi/mimi-room-policy#43). Counting them would
/// forbid the example §5 itself gives two paragraphs later, a call room
/// among the clients of a Group DM, since such a room has the DM's own
/// participant set; and it would let a chat have one call, ever.
fn fixed_rooms_elsewhere(
    rooms: &BTreeMap<String, Entry>,
    room_id: &str,
    facts: &RoomFacts,
) -> Vec<BTreeSet<Vec<u8>>> {
    if !being_created(facts) {
        return Vec::new();
    }
    rooms
        .iter()
        .filter(|(id, _)| id.as_str() != room_id)
        .filter_map(|(_, entry)| entry.facts.fixed_set().cloned())
        .collect()
}

/// The users of a participant list, as a set.
fn participant_set(list: &mimi_protocol::ParticipantListData) -> BTreeSet<Vec<u8>> {
    list.participants
        .iter()
        .map(|entry| entry.user.clone())
        .collect()
}

/// Rebuilds a room after an internal failure, logging a rebuild failure so
/// that the original error is the one returned.
async fn restore_after_error(hub: &Hub, held: &mut Held, room_id: &str) {
    if let Err(error) = restore_room(hub, held, room_id).await {
        tracing::error!(
            name: "room_rebuild_failed",
            room_id,
            error = &error as &dyn std::error::Error,
            "room could not be rebuilt; it is unavailable until restart"
        );
    }
}

/// The result of a staging step.
enum Outcome {
    /// Answer with `response`; first rebuild the room if `restore` is set,
    /// because the Observer holds changes that must not stay. `reason` is
    /// a refusal's (decision mimid-1wgh.354).
    Respond {
        response: Vec<u8>,
        restore: bool,
        reason: Option<Reason>,
    },
    /// Write and answer `success`.
    Accept(Box<Accepted>),
}

/// What to write for an accepted request.
struct Accepted {
    /// The epoch the message was accepted in.
    epoch: u64,
    accepted_at: u64,
    /// (destination domain, FanoutMessage) pairs, in enqueue order.
    outbox: Vec<(String, Vec<u8>)>,
    write: Write,
}

/// The rows an accepted request writes besides its log event and outbox.
enum Write {
    /// The room's new snapshot.
    Commit {
        new_epoch: u64,
        group_info: Vec<u8>,
        ratchet_tree: Vec<u8>,
        /// Whether the Commit changes the `base_room_policy` or the
        /// participant list, and so must keep room-policy-04 §5's rules
        /// for a parent-dependent room ([`publish_commit`]).
        policy_or_list_changed: bool,
        /// Whether the Commit changes the participant list.
        list_changed: bool,
    },
    /// The proposals to store as pending, as received, with their
    /// ProposalRefs.
    Proposals {
        proposals: Vec<MLSMessage>,
        references: Vec<ProposalRef>,
        /// The epoch's pending AppDataUpdate operations with these added.
        app_data: PendingAppData,
        /// These proposals as room policy sees them, in order, to append
        /// to [`Room::policy_pending`].
        policy_pending: Vec<Proposal>,
    },
}

/// The longest errorDescription the hub sends, in octets; a longer one is
/// cut at a character boundary. INVENTED, NOT FROM SPEC.
const MAX_ERROR_DESCRIPTION_LEN: usize = 1024;

/// Encodes a response with an empty errorDescription.
fn respond(result: UpdateResult) -> Result<Vec<u8>, HubError> {
    respond_with(result, String::new())
}

/// Encodes a response with `description` as its errorDescription: which
/// check failed (clean-room finding C5). A description that is not a
/// valid UTF8String is sent empty.
fn respond_with(result: UpdateResult, mut description: String) -> Result<Vec<u8>, HubError> {
    if description.len() > MAX_ERROR_DESCRIPTION_LEN {
        let mut end = MAX_ERROR_DESCRIPTION_LEN;
        while !description.is_char_boundary(end) {
            end -= 1;
        }
        description.truncate(end);
    }
    UpdateRoomResponse {
        error_description: Utf8String::new(description).unwrap_or_default(),
        result,
    }
    .tls_serialize_detached()
    .map_err(HubError::Encode)
}

/// Encodes `success`.
fn success(accepted_timestamp: u64) -> Result<Vec<u8>, HubError> {
    respond(UpdateResult::Success { accepted_timestamp })
}

/// Logs why a request is refused and answers `notAllowed` (decision
/// mimid-1wgh.6.55) with `reason` as its errorDescription (clean-room
/// finding C5) and `code` as the reason a peer on the #190 profile gets
/// (decision mimid-1wgh.354).
fn refuse(
    room_id: &str,
    reason: &'static str,
    code: Reason,
    restore: bool,
) -> Result<Outcome, HubError> {
    refuse_because(room_id, reason, code, reason.to_owned(), restore)
}

/// As [`refuse`], with `detail`, the error that made the check fail,
/// after `reason` in the errorDescription; the metric and the log event
/// keep `reason` alone.
fn refuse_with(
    room_id: &str,
    reason: &'static str,
    code: Reason,
    detail: &(dyn std::error::Error + 'static),
    restore: bool,
) -> Result<Outcome, HubError> {
    let description = format!("{reason}: {}", crate::stream::error_chain(detail));
    refuse_because(room_id, reason, code, description, restore)
}

fn refuse_because(
    room_id: &str,
    reason: &'static str,
    code: Reason,
    description: String,
    restore: bool,
) -> Result<Outcome, HubError> {
    crate::metrics::instruments()
        .update_refusals
        .add(1, &[opentelemetry::KeyValue::new("reason", reason)]);
    tracing::debug!(room_id, reason, code = code.name(), "update refused");
    Ok(Outcome::Respond {
        response: respond_with(UpdateResult::NotAllowed, description)?,
        restore,
        reason: Some(code),
    })
}

/// Checks the handshake message's group and epoch (step 3).
fn check_epoch(
    room: &Room,
    room_id: &str,
    message: &MLSMessage,
) -> Option<Result<Outcome, HubError>> {
    if message.group_id() != Some(room.observer.group_id()) {
        return Some(refuse(
            room_id,
            "group_id is not the room's group",
            Reason::WrongGroup,
            false,
        ));
    }
    let current_epoch = room.observer.epoch();
    if message.epoch() != Some(current_epoch) {
        tracing::debug!(room_id, current_epoch, "update for another epoch");
        return Some(
            respond(UpdateResult::WrongEpoch { current_epoch }).map(|response| Outcome::Respond {
                response,
                restore: false,
                reason: None,
            }),
        );
    }
    None
}

/// Runs the Commit steps 3 to 10 of the module documentation, but for
/// step 10's rules for a parent-dependent room, which need the hub's
/// other rooms and are [`publish_commit`]'s.
#[expect(
    clippy::too_many_arguments,
    reason = "the parts of one Room/update, each used once"
)]
fn stage_commit(
    hub: &Hub,
    room: &mut Room,
    room_id: &str,
    from: &Domain,
    commit: &MLSMessage,
    welcome: Option<&Welcome>,
    group_info_option: &GroupInfoOption,
    fixed_elsewhere: &[BTreeSet<Vec<u8>>],
) -> Result<Outcome, HubError> {
    if let Some(refused) = check_epoch(room, room_id, commit) {
        return refused;
    }
    let epoch = room.observer.epoch();
    // A malformed policy component is refused at creation, so this is
    // defence in depth (decision mimid-1wgh.6.51); a missing one makes an
    // open room (decision mimid-1wgh.52).
    let state = match room_state(&room.observer, room_id) {
        Ok(state) => state,
        Err(error) => {
            tracing::warn!(
                name: "commit_policy_unusable",
                room_id,
                error = &error as &dyn std::error::Error,
                "room policy state unusable; commit refused"
            );
            return refuse(
                room_id,
                "the room has no usable policy",
                Reason::RoomPolicyUnusable,
                false,
            );
        }
    };
    let domains_before = member_domains(&room.observer, room_id);

    // A Commit sent as a SemiPrivateMessage is read with the hub's own
    // external receiver key and then validated as any other
    // (semiprivatemessage-08 §3.3; bead mimid-1wgh.4.79.13). One the hub
    // cannot read fails validation below like any invalid Commit.
    let receiver_ref = match commit.wire_format() {
        WireFormat::MlsSemiPrivateMessage => Some(hub.external_receiver_ref()?),
        _ => None,
    };
    let receiver = receiver_ref
        .as_deref()
        .map(|reference| ExternalReceiverKey {
            reference,
            private_key: hub.signing_key.hpke_private(),
        });
    // Decision mimid-1wgh.6.5: MLS validity alone picks the winning Commit.
    match room.observer.process_as(
        &room.mls_store,
        commit.as_bytes(),
        receiver,
        components::apply_commit_op,
    ) {
        Ok(Observed::Commit(_)) => {}
        Ok(_) => return refuse(room_id, "not a commit", Reason::NotACommit, true),
        Err(error) => {
            tracing::debug!(
                room_id,
                error = &error as &dyn std::error::Error,
                "commit failed MLS validation"
            );
            // docs/design/binary-live-stream.md §8.5: not valid MLS,
            // rather than refused by policy (clean-room finding C5).
            return refuse_with(
                room_id,
                "the commit is not valid MLS",
                Reason::of_mls(&error),
                &error,
                false,
            );
        }
    }
    let refused = |room: &mut Room, reason, code| {
        room.observer.clear_pending_commit();
        refuse(room_id, reason, code, false)
    };
    let detail = match room.observer.pending_commit_detail() {
        Ok(detail) => detail,
        Err(error) => {
            room.observer.clear_pending_commit();
            return Err(HubError::Mls(error));
        }
    };

    // Decision mimid-1wgh.6.4.
    if detail.committer == Sender::NewMemberCommit && !room.pending.is_empty() {
        return refused(
            room,
            "external commits are refused while proposals are pending",
            Reason::ExternalCommitWithPendingProposals,
        );
    }
    // Decision mimid-1wgh.6.9: checked before any write.
    if identity_domain(&detail.committer_identity).as_ref() != Some(from) {
        return refused(
            room,
            "From domain is not the committer's domain",
            Reason::FromDomainMismatch,
        );
    }
    let summary = match commit_summary(&detail) {
        Ok(summary) => summary,
        Err((reason, code)) => return refused(room, reason, code),
    };
    // Bead mimid-1wgh.52.2: size limits on what the Commit writes.
    for proposal in &summary.proposals {
        if let ProposalKind::AppDataUpdate {
            component_id,
            op: AppDataOp::Update(bytes),
        } = &proposal.kind
            && let Err(too_long) =
                hub.limits
                    .component(*component_id, bytes, crate::limits::Shape::Update)
        {
            tracing::debug!(
                room_id,
                error = &too_long as &dyn std::error::Error,
                "commit refused: a field is over the size limit"
            );
            return refused(
                room,
                "a field is over this hub's size limit",
                Reason::FieldTooLong,
            );
        }
    }
    let outcome = match policy::authorize_commit(&state, &summary) {
        Ok(outcome) => outcome,
        Err(denied) => {
            tracing::debug!(
                room_id,
                denied = &denied as &dyn std::error::Error,
                "commit refused by room policy"
            );
            room.observer.clear_pending_commit();
            return refuse_with(
                room_id,
                "the commit is refused by room policy",
                Reason::of_policy(&denied),
                &denied,
                false,
            );
        }
    };
    // room-policy-04 §5: "Only a single fixed-membership room can exist
    // for any unique set of participants"; decision mimid-1wgh.89.
    if let Some(list) = outcome
        .new_data
        .get(&mimi_protocol::component_id::PARTICIPANT_LIST)
        && let Ok(list) = components::decode::<mimi_protocol::ParticipantListData>(
            mimi_protocol::component_id::PARTICIPANT_LIST,
            list,
        )
        && state.participants.participants.len() == 1
        && fixed_elsewhere.contains(&participant_set(&list))
    {
        return refused(
            room,
            "a fixed-membership room with these participants exists already",
            Reason::FixedMembershipRoomExists,
        );
    }
    // room-policy-04 §5's rules for a parent-dependent room are checked
    // on the merged room, by `publish_commit` (step 10).
    let list_changed = outcome
        .new_data
        .contains_key(&mimi_protocol::component_id::PARTICIPANT_LIST);
    let policy_or_list_changed = [
        mimi_room_policy::component_id::BASE_ROOM_POLICY,
        mimi_protocol::component_id::PARTICIPANT_LIST,
    ]
    .iter()
    .any(|component_id| outcome.new_data.contains_key(component_id));
    // Decision mimid-1wgh.4.76.2 (revising mimid-1wgh.6.74): under
    // mls-extensions-11 §5.1 an AppDataUpdate can change safe_aad, so a
    // room that is franked, or must be, stays franked: the epoch the Commit
    // leads to still requires frank_aad.
    let franked_now = match room::is_franked(&room.observer) {
        Ok(franked) => franked,
        Err(error) => {
            room.observer.clear_pending_commit();
            return Err(error);
        }
    };
    if franked_now || hub.requirements.franking {
        let franked_after = match room.observer.pending_required_safe_aad() {
            Ok(required) => {
                required.is_some_and(|ids| ids.contains(&mimi_protocol::component_id::FRANK_AAD))
            }
            Err(error) => {
                room.observer.clear_pending_commit();
                return Err(HubError::Mls(error));
            }
        };
        if !franked_after {
            return refused(
                room,
                "the commit stops requiring frank_aad",
                Reason::FrankAadDropped,
            );
        }
    }
    // Decision mimid-1wgh.6.5.
    let included: HashSet<&ProposalRef> = detail
        .proposals
        .iter()
        .filter_map(|proposal| proposal.reference.as_ref())
        .collect();
    if !room
        .pending
        .iter()
        .all(|pending| included.contains(pending))
    {
        return refused(
            room,
            "the commit does not include every pending proposal",
            Reason::PendingProposalsOmitted,
        );
    }
    // Decision mimid-1wgh.6.11.
    let embeds_tree = match group_info_option {
        GroupInfoOption::Full { group_info } => group_info.has_ratchet_tree_extension(),
        GroupInfoOption::Partial { partial_group_info } => matches!(
            partial_group_info.ratchet_tree_presence(),
            RatchetTreePresence::Present | RatchetTreePresence::Added
        ),
        // Only a profile that can skip it produces this arm, and
        // `Hub::update` refuses it before transcoding to protocol-07
        // (decision mimid-1wgh.389). There is no tree to inspect here.
        GroupInfoOption::Unknown { .. } => false,
    };
    if embeds_tree {
        return refused(
            room,
            "the GroupInfo embeds a ratchet_tree",
            Reason::GroupInfoEmbedsRatchetTree,
        );
    }
    // Decision mimid-1wgh.6.10: Welcomes go to the domains of added users.
    let welcome_domains: BTreeSet<String> = detail
        .proposals
        .iter()
        .filter_map(|proposal| match &proposal.proposal {
            MlsProposal::Add { identity, .. } => identity_domain(identity),
            _ => None,
        })
        .map(|domain| domain.as_str().to_owned())
        .collect();

    room.observer
        .merge_pending_commit(&room.mls_store)
        .map_err(HubError::Mls)?;
    let group_info = match group_info_option {
        GroupInfoOption::Full { group_info } => room
            .observer
            .verify_group_info(group_info)
            .map(|()| [&GROUP_INFO_MESSAGE_HEADER[..], group_info.as_bytes()].concat()),
        GroupInfoOption::Partial { partial_group_info } => {
            room.observer.group_info(partial_group_info)
        }
        // As above: `Hub::update` rejects this before it can reach the
        // staging code, but the hub needs GroupInfo and must not treat an
        // unknown representation as one.
        GroupInfoOption::Unknown { .. } => {
            return refused(
                room,
                "the GroupInfo representation is not supported",
                Reason::GroupInfoInvalid,
            );
        }
    };
    let group_info = match group_info {
        Ok(group_info) => group_info,
        Err(error) => {
            tracing::debug!(
                room_id,
                error = &error as &dyn std::error::Error,
                "GroupInfo does not match the merged commit"
            );
            return refuse_with(
                room_id,
                "the GroupInfo is not valid",
                Reason::GroupInfoInvalid,
                &error,
                true,
            );
        }
    };
    let ratchet_tree = room.observer.ratchet_tree().map_err(HubError::Mls)?;
    let new_epoch = room.observer.epoch();

    // Decision mimid-1wgh.6.17.
    let mut destinations = domains_before;
    destinations.extend(member_domains(&room.observer, room_id));
    destinations.insert(from.as_str().to_owned());
    // Bug mimid-7n7n.35, decision mimid-1wgh.244: after the room's last event.
    let accepted_at = room.stamp(hub.clock.now_ms());
    let commit_body = FanoutMessage {
        timestamp: accepted_at,
        event: FanoutEvent::Commit {
            message: commit.clone(),
            external_proposals: Vec::new(),
        },
    }
    .tls_serialize_detached()
    .map_err(HubError::Encode)?;
    let mut outbox: Vec<_> = destinations
        .into_iter()
        .map(|domain| (domain, commit_body.clone()))
        .collect();
    if let Some(welcome) = welcome
        && !welcome_domains.is_empty()
    {
        let message = MLSMessage::tls_deserialize_exact(
            [&WELCOME_MESSAGE_HEADER[..], welcome.as_bytes()].concat(),
        )
        .map_err(HubError::Encode)?;
        // Decision mimid-1wgh.6.12: the hub's own tree, whatever the client
        // sent, in the Welcome while it fits (decision mimid-1wgh.81).
        let full = welcome_fanout(
            accepted_at,
            message.clone(),
            RatchetTreeOption::full(&ratchet_tree).map_err(HubError::Encode)?,
        )?;
        let welcome_body = if full.len() <= hub.body_limit {
            full
        } else {
            let by_reference = welcome_fanout(
                accepted_at,
                message,
                RatchetTreeOption::distribution_service(),
            )?;
            let group_info_len =
                group_info::response_len(hub, room_id, &group_info, &ratchet_tree)?;
            if by_reference.len() > hub.body_limit || group_info_len > hub.body_limit {
                // One line per window, since a sender chooses how often
                // it commits (bead mimid-sami). The level and the name
                // are unchanged: docs/operating.md offers this event as
                // an example of what to alert on.
                if let Some(suppressed) = Refusal::WelcomeTooLarge.count() {
                    tracing::info!(
                        name: "welcome_too_large",
                        room_id,
                        welcome_len = full.len(),
                        welcome_without_tree_len = by_reference.len(),
                        group_info_len,
                        limit = hub.body_limit,
                        suppressed,
                        "the ratchet tree cannot reach the new members; commit refused"
                    );
                }
                return refuse(
                    room_id,
                    "the ratchet tree cannot reach the new members",
                    Reason::RatchetTreeUnreachable,
                    true,
                );
            }
            tracing::info!(
                name: "welcome_tree_by_reference",
                room_id,
                epoch = new_epoch,
                welcome_len = full.len(),
                group_info_len,
                limit = hub.body_limit,
                "Welcome sent with RatchetTreeOption distributionService"
            );
            by_reference
        };
        outbox.extend(
            welcome_domains
                .into_iter()
                .map(|domain| (domain, welcome_body.clone())),
        );
    }
    Ok(Outcome::Accept(Box::new(Accepted {
        epoch,
        accepted_at,
        outbox,
        write: Write::Commit {
            new_epoch,
            group_info,
            ratchet_tree,
            policy_or_list_changed,
            list_changed,
        },
    })))
}

/// The encoded Welcome FanoutMessage of `message` with `ratchet_tree_option`
/// (protocol-07 §5.5).
fn welcome_fanout(
    timestamp: u64,
    message: MLSMessage,
    ratchet_tree_option: RatchetTreeOption,
) -> Result<Vec<u8>, HubError> {
    FanoutMessage {
        timestamp,
        event: FanoutEvent::Welcome {
            message,
            ratchet_tree_option,
        },
    }
    .tls_serialize_detached()
    .map_err(HubError::Encode)
}

/// Runs the proposal steps 3 to 11 of the module documentation.
fn stage_proposals(
    hub: &Hub,
    room: &mut Room,
    room_id: &str,
    from: &Domain,
    proposal: &MLSMessage,
    more_proposals: &[MLSMessage],
) -> Result<Outcome, HubError> {
    if let Some(refused) = check_epoch(room, room_id, proposal) {
        return refused;
    }
    let epoch = room.observer.epoch();
    // A malformed policy component is refused at creation, so this is
    // defence in depth (decision mimid-1wgh.6.51); a missing one makes an
    // open room (decision mimid-1wgh.52).
    let state = match room_state(&room.observer, room_id) {
        Ok(state) => state,
        Err(error) => {
            tracing::warn!(
                name: "proposal_policy_unusable",
                room_id,
                error = &error as &dyn std::error::Error,
                "room policy state unusable; proposal refused"
            );
            return refuse(
                room_id,
                "the room has no usable policy",
                Reason::RoomPolicyUnusable,
                false,
            );
        }
    };
    // INVENTED, NOT FROM SPEC: decision mimid-1wgh.376; bead mimid-hehk.46.
    let count = 1 + more_proposals.len();
    // The room as it stands, from the policy state just decoded: no
    // second read of the tree or the list.
    let cap = pending_proposal_cap(state.members.len(), state.participants.participants.len());
    if room.pending.len().saturating_add(count) > cap {
        return refuse(
            room_id,
            "too many proposals are pending in this epoch",
            Reason::TooManyPendingProposals,
            false,
        );
    }
    // Decision mimid-1wgh.4.76.2, as stage_commit applies it.
    let franked = room::is_franked(&room.observer)? || hub.requirements.franking;
    let mut references = Vec::with_capacity(count);
    let mut app_data = room.app_data.clone();
    let mut policy_pending = Vec::with_capacity(count);
    for (index, message) in iter::once(proposal).chain(more_proposals).enumerate() {
        // Every proposal before this one is stored in the Observer.
        let stored = index > 0;
        let detail = match room
            .observer
            .process_proposal(&room.mls_store, message.as_bytes())
        {
            Ok(detail) => detail,
            Err(error) => {
                tracing::debug!(
                    room_id,
                    index,
                    error = &error as &dyn std::error::Error,
                    "proposal failed MLS validation"
                );
                return refuse_with(
                    room_id,
                    "a proposal is not valid MLS",
                    Reason::of_mls(&error),
                    &error,
                    stored,
                );
            }
        };
        let (sender, kind) = match (proposal_sender(&detail), proposal_kind(&detail.proposal)) {
            (Ok(sender), Ok(kind)) => (sender, kind),
            (Err((reason, code)), _) | (_, Err((reason, code))) => {
                return refuse(room_id, reason, code, true);
            }
        };
        // Decisions mimid-1wgh.6.9, mimid-1wgh.6.56: the sender of
        // proposalOrCommit only; checked before any write.
        if index == 0 && sender_domain(hub, &state, &sender) != Some(from.clone()) {
            return refuse(
                room_id,
                "From domain is not the proposer's domain",
                Reason::FromDomainMismatch,
                true,
            );
        }
        // Bead mimid-1wgh.52.2, as stage_commit applies it: a Commit that
        // includes a field over the limit is refused, and this proposal
        // would be in every one (bead mimid-hehk.46).
        if let ProposalKind::AppDataUpdate {
            component_id,
            op: AppDataOp::Update(bytes),
        } = &kind
            && let Err(too_long) =
                hub.limits
                    .component(*component_id, bytes, crate::limits::Shape::Update)
        {
            tracing::debug!(
                room_id,
                index,
                error = &too_long as &dyn std::error::Error,
                "proposal refused: a field is over the size limit"
            );
            return refuse(
                room_id,
                "a field is over this hub's size limit",
                Reason::FieldTooLong,
                true,
            );
        }
        if let Err(denied) = policy::authorize_proposal(&state, &kind, &sender) {
            tracing::debug!(
                room_id,
                index,
                denied = &denied as &dyn std::error::Error,
                "proposal refused by room policy"
            );
            return refuse_with(
                room_id,
                "a proposal is refused by room policy",
                Reason::of_policy(&denied),
                &denied,
                true,
            );
        }
        // mls-extensions-11 §4.7; decision mimid-1wgh.4.65; bead
        // mimid-1wgh.6.73.
        if let MlsProposal::AppDataUpdate {
            component_id,
            update,
        } = &detail.proposal
        {
            let remove = update.is_none();
            if !components::is_known_component(*component_id) {
                return refuse(
                    room_id,
                    "an AppDataUpdate names a component the hub does not know",
                    Reason::AppDataUpdateUnknownComponent,
                    true,
                );
            }
            if remove && room.observer.component(*component_id).is_none() {
                return refuse(
                    room_id,
                    "an AppDataUpdate removes data the room does not have",
                    Reason::AppDataUpdateRemoveAbsent,
                    true,
                );
            }
            if app_data.conflicts(*component_id, remove) {
                return refuse(
                    room_id,
                    "an AppDataUpdate conflicts with a pending proposal",
                    Reason::AppDataUpdateConflict,
                    true,
                );
            }
            // Decision mimid-1wgh.4.76.2: a Commit that stops requiring
            // frank_aad in a franked room is refused, and this proposal
            // would be in every one; one whose list does not decode makes
            // every Commit invalid (bead mimid-hehk.46).
            match Observer::proposed_required_safe_aad(*component_id, update.as_deref()) {
                Ok(Some(required)) if franked && !required.contains(&FRANK_AAD) => {
                    return refuse(
                        room_id,
                        "a proposal stops requiring frank_aad",
                        Reason::FrankAadDropped,
                        true,
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    return refuse_with(
                        room_id,
                        "a proposal is not valid MLS",
                        Reason::of_mls(&error),
                        &error,
                        true,
                    );
                }
            }
            app_data.record(*component_id, remove);
        }
        let Some(reference) = detail.reference else {
            return refuse(
                room_id,
                "a proposal has no ProposalRef",
                Reason::ProposalRefMissing,
                true,
            );
        };
        references.push(reference);
        policy_pending.push(Proposal {
            kind,
            origin: Origin::ByReference(sender),
        });
    }
    // protocol-07 §2: the next Commit must include these with the pending
    // ones (decision mimid-1wgh.6.5), so the list they make must be one a
    // Commit can carry (RFC 9420 §12.2; bead mimid-hehk.46).
    if let Err(error) = room.observer.check_stored_proposals(&room.mls_store) {
        tracing::debug!(
            room_id,
            error = &error as &dyn std::error::Error,
            "proposal refused with the pending proposals"
        );
        return refuse_with(
            room_id,
            "a proposal is not valid MLS",
            Reason::of_mls(&error),
            &error,
            true,
        );
    }
    if let Err(denied) = policy::authorize_pending(&state, &room.policy_pending, &policy_pending) {
        tracing::debug!(
            room_id,
            denied = &denied as &dyn std::error::Error,
            "proposal refused by room policy with the pending proposals"
        );
        return refuse_with(
            room_id,
            "a proposal is refused by room policy",
            Reason::of_policy(&denied),
            &denied,
            true,
        );
    }

    // Bug mimid-7n7n.35, decision mimid-1wgh.244: after the room's last event.
    let accepted_at = room.stamp(hub.clock.now_ms());
    // protocol-07 §5.5: the proposals are forwarded as received.
    let body = FanoutMessage {
        timestamp: accepted_at,
        event: FanoutEvent::Proposal {
            message: proposal.clone(),
            more_proposals: more_proposals.to_vec(),
        },
    }
    .tls_serialize_detached()
    .map_err(HubError::Encode)?;
    // Decision mimid-1wgh.6.17.
    let mut destinations = member_domains(&room.observer, room_id);
    destinations.insert(from.as_str().to_owned());
    Ok(Outcome::Accept(Box::new(Accepted {
        epoch,
        accepted_at,
        outbox: destinations
            .into_iter()
            .map(|domain| (domain, body.clone()))
            .collect(),
        write: Write::Proposals {
            proposals: iter::once(proposal)
                .chain(more_proposals)
                .cloned()
                .collect(),
            references,
            app_data,
            policy_pending,
        },
    })))
}

/// The provider domain of a proposal's sender. An external sender is this
/// hub: a hosted room's `external_senders` lists only the hub (decision
/// mimid-1wgh.6.46 as amended 2026-11-15).
fn sender_domain(hub: &Hub, state: &RoomState, sender: &ProposalSender) -> Option<Domain> {
    if matches!(sender, ProposalSender::External { .. }) {
        return Some(hub.domain().clone());
    }
    match sender {
        ProposalSender::Member { leaf_index } => {
            state.members.get(leaf_index).and_then(|identity| {
                crate::hub::note_non_user_uri("proposal sender", identity);
                identity_domain(identity)
            })
        }
        ProposalSender::NewMember { user } => {
            crate::hub::note_non_user_uri("new-member proposal sender", user);
            identity_domain(user)
        }
        ProposalSender::External { .. } => None,
    }
}

/// A refusal found while summarizing: the errorDescription and the
/// reason (decision mimid-1wgh.354).
type Refused = (&'static str, Reason);

/// Summarizes a staged Commit for room policy.
fn commit_summary(detail: &CommitDetail) -> Result<Commit, Refused> {
    let committer = match detail.committer {
        Sender::Member(leaf_index) => Committer::Member { leaf_index },
        Sender::NewMemberCommit => Committer::External {
            user: detail.committer_identity.clone(),
        },
        _ => {
            return Err((
                "the commit has an unexpected sender",
                Reason::UnexpectedSender,
            ));
        }
    };
    let proposals = detail
        .proposals
        .iter()
        .map(|proposal| {
            let origin = match proposal.reference {
                Some(_) => Origin::ByReference(proposal_sender(proposal)?),
                None => Origin::Inline,
            };
            Ok(Proposal {
                kind: proposal_kind(&proposal.proposal)?,
                origin,
            })
        })
        .collect::<Result<_, Refused>>()?;
    Ok(Commit {
        committer,
        path_identity_changed: detail
            .path
            .as_ref()
            .is_some_and(|path| path.identity_changed),
        proposals,
        // Decisions mimid-1wgh.4.81.26 (revoked devices) and
        // mimid-1wgh.4.81.37 (members lacking AppDataUpdate in a Commit
        // that changes the record): both are Removes the rules require.
        did_webvh_required_removes: detail
            .did_webvh_required_removes
            .iter()
            .chain(&detail.did_webvh_removes_without_app_data_update)
            .copied()
            .collect(),
    })
}

/// A proposal sent on its own as room policy sees it: included by
/// reference, from its sender. The room keeps one per pending proposal
/// ([`Room::policy_pending`]; bead mimid-hehk.46).
pub(super) fn pending_proposal(detail: &ProposalDetail) -> Result<Proposal, Refused> {
    Ok(Proposal {
        kind: proposal_kind(&detail.proposal)?,
        origin: Origin::ByReference(proposal_sender(detail)?),
    })
}

/// The sender of a proposal sent on its own.
fn proposal_sender(detail: &ProposalDetail) -> Result<ProposalSender, Refused> {
    match detail.sender {
        Sender::Member(leaf_index) => Ok(ProposalSender::Member { leaf_index }),
        Sender::External(sender_index) => Ok(ProposalSender::External { sender_index }),
        // A new member proposes only to add itself (RFC 9420 §12.1.8.2).
        Sender::NewMemberProposal => match &detail.proposal {
            MlsProposal::Add { identity, .. } => Ok(ProposalSender::NewMember {
                user: identity.clone(),
            }),
            _ => Err((
                "a new-member proposal is not an Add",
                Reason::UnexpectedSender,
            )),
        },
        _ => Err((
            "a proposal has an unexpected sender",
            Reason::UnexpectedSender,
        )),
    }
}

/// What a proposal does, for room policy.
fn proposal_kind(proposal: &MlsProposal) -> Result<ProposalKind, Refused> {
    Ok(match proposal {
        MlsProposal::Add { identity, .. } => ProposalKind::Add {
            user: identity.clone(),
        },
        MlsProposal::Update {
            identity_changed, ..
        } => ProposalKind::Update {
            identity_changed: *identity_changed,
        },
        MlsProposal::Remove { removed, .. } => ProposalKind::Remove {
            leaf_index: *removed,
        },
        MlsProposal::PreSharedKey => ProposalKind::PreSharedKey,
        MlsProposal::ReInit => ProposalKind::ReInit,
        MlsProposal::ExternalInit => ProposalKind::ExternalInit,
        MlsProposal::GroupContextExtensions => ProposalKind::GroupContextExtensions,
        MlsProposal::AppDataUpdate {
            component_id,
            update,
        } => ProposalKind::AppDataUpdate {
            component_id: *component_id,
            op: update.clone().map_or(AppDataOp::Remove, AppDataOp::Update),
        },
        MlsProposal::SelfRemove => ProposalKind::SelfRemove,
        MlsProposal::AppEphemeral => ProposalKind::Other {
            proposal_type: APP_EPHEMERAL_PROPOSAL_TYPE,
        },
        MlsProposal::Custom(proposal_type) => ProposalKind::Other {
            proposal_type: *proposal_type,
        },
        _ => {
            return Err((
                "a proposal has an unknown type",
                Reason::UnknownProposalType,
            ));
        }
    })
}

#[cfg(test)]
mod tests {
    use mimi_protocol::UpdateRoomResponse;

    use super::*;

    fn description_of(bytes: Vec<u8>) -> String {
        UpdateRoomResponse::tls_deserialize_exact(bytes)
            .unwrap()
            .error_description
            .as_str()
            .to_owned()
    }

    #[test]
    fn error_descriptions_are_cut_at_a_character_boundary() {
        let at = "a".repeat(MAX_ERROR_DESCRIPTION_LEN);
        assert_eq!(
            description_of(respond_with(UpdateResult::NotAllowed, at.clone()).unwrap()),
            at
        );

        let past = "a".repeat(MAX_ERROR_DESCRIPTION_LEN + 1);
        assert_eq!(
            description_of(respond_with(UpdateResult::NotAllowed, past).unwrap()),
            at
        );

        // A two-byte character is three octets: 1021 ASCII octets and the
        // character fill the limit exactly; one more ASCII octet before it
        // puts the limit inside the character.
        let exact = format!("{}€", "a".repeat(MAX_ERROR_DESCRIPTION_LEN - 3));
        assert_eq!(exact.len(), MAX_ERROR_DESCRIPTION_LEN);
        assert_eq!(
            description_of(respond_with(UpdateResult::NotAllowed, exact.clone()).unwrap()),
            exact
        );
        let crossing = format!("{}€b", "a".repeat(MAX_ERROR_DESCRIPTION_LEN - 2));
        assert_eq!(
            description_of(respond_with(UpdateResult::NotAllowed, crossing).unwrap()),
            "a".repeat(MAX_ERROR_DESCRIPTION_LEN - 2)
        );
        let crossing = format!("{}€", "a".repeat(MAX_ERROR_DESCRIPTION_LEN - 1));
        assert_eq!(
            description_of(respond_with(UpdateResult::NotAllowed, crossing).unwrap()),
            "a".repeat(MAX_ERROR_DESCRIPTION_LEN - 1)
        );

        // The same for a four-octet character.
        let crossing = format!("{}😀", "a".repeat(MAX_ERROR_DESCRIPTION_LEN - 2));
        assert_eq!(
            description_of(respond_with(UpdateResult::NotAllowed, crossing).unwrap()),
            "a".repeat(MAX_ERROR_DESCRIPTION_LEN - 2)
        );
    }
}
