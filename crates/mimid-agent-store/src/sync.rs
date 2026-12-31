//! [`Store::sync`]: what the agent received, written into the records
//! (docs/design/agent-frontends.md §2, §3 step 3).
//!
//! The store is the agent's only journal consumer. Each round of a sync
//! polls the agent, joins the invites [`InvitePolicy`] allows and the
//! user's rooms this device is not in, writes every event into the
//! records, mirrors the rooms' bans and the people's DIDs, records what
//! changed ([`Change`]), saves ([`Store::save`]: every front end is handed
//! the changes and shows them, then the records are written and the
//! changes published), acknowledging what the agent delivered in the
//! transaction that writes the records (`Agent::acknowledge_in`; bead
//! mimid-1vul.10): a message cannot be decrypted again, so the records of
//! a delivery and its acknowledgement commit together, or neither does
//! and the delivery comes again (a message already stored is skipped, and
//! so is one deleted here since: [`State::delete_message`] keeps a
//! tombstone until the next acknowledgement).
//!
//! A round is applied and saved in bounded batches
//! ([`Agent::receive_bounded`], bead mimid-vc8m.14): a catch-up's records
//! are not one transaction. Each batch's records and its acknowledgement
//! commit together, then the next batch is received, so another user's
//! write waits behind one batch, not the round.
//!
//! A round has two phases (bead mimid-1wgh.177.1.40, plan C2). The first,
//! under the agent, reads the agent's delivery, settles the tombstones of
//! rooms deleted here, and reads the tombstone generation
//! ([`State::tombstone_generation`]). If the delivery has attachments to
//! fetch ([`attachments`]), the sync then lets go of the agent and fetches
//! them one at a time through the provider handle into the blob store.
//! The second, under the agent again, is the rest of the round, taking
//! each attachment from what was fetched. So a message arrives in one
//! [`Change::MessageAdded`] whose record has its attachments. Between the
//! phases a front end may send, and delete what it sent: that message's
//! copy in the journal comes after the delivery, so the round clears only
//! the message tombstones at or below the generation it read, and the
//! later one keeps the copy out at the next round (invariant I6).
//!
//! - **The user's rooms on other devices** (decision mimid-1wgh.61): the
//!   account's Chats are listed through the provider handle
//!   ([`Store::provider`]) before the sync takes the agent, and only when
//!   the provider's notice says they may have changed: a `Changed` naming
//!   `Chat`, or a new subscription, which sets every notice
//!   (docs/design/binary-live-stream.md §7). A list that fails sets the
//!   notice again (bead mimid-1wgh.177.1.40, invariant I4). Each round
//!   then joins, under the agent, the rooms of the last list this device
//!   is not in (`Agent::join_known_own_rooms`), weighed against the
//!   agent's state as it is then (invariant I3).
//! - **Invites** ([`InvitePolicy`]): the Consent records a pending invite
//!   is weighed against come from the store's cache ([`Store::consents`]),
//!   listed through the provider handle before the sync takes the agent,
//!   when the provider's Consent notice is set.
//! - **Rooms**: every room the agent is in, and is not out of, has a
//!   record, with its participants, their role indexes and the room's
//!   role names and capabilities as the agent reports them after the
//!   round's events.
//! - **People**: a person record per user URI, made when the user is
//!   first seen as a participant who is not banned, a sender, the subject
//!   of a notice, a holder of leaves, a banned user or a banner. Each
//!   person's did:webvh DID and client count are set again whenever an
//!   active room's epoch moves ([`Store::sync`]), from each room's leaves
//!   as of its epoch, read again only for a room whose epoch moved
//!   ([`leaves`]). The users of the records not blocked are the agent's
//!   contacts (`Agent::set_contacts`), set at the start of each sync:
//!   a full invite list keeps their invites over a stranger's (bead
//!   mimid-hehk.324).
//! - **Messages**: a received message is stored once per room and
//!   reference octets, with its first MIMI message ID; a reply resolves
//!   within the room, to any version. Edits and retractions change the
//!   message they name, which keeps their whole IDs as its later versions
//!   ([`replace`]). An emoji reaction (mimi-content-10 §5.3) is kept on
//!   the message it names, and taken back by its sender's unlike (§5.7).
//!   A media reaction is stored as a reply with its media as
//!   attachments, never in the target's reactions map
//!   (draft-atwood-jmap-chat-mimi-00 §Reactions; decision
//!   mimid-1wgh.388). Attachments are fetched into the blob store
//!   between a round's phases, or kept for a retry ([`attachments`]);
//!   inline media of a media reaction is stored in the second phase. A
//!   part of disposition
//!   `session` is a call to join, kept in the message as a
//!   [`crate::record::Call`] and never fetched
//!   (docs/design/agent-frontends.md §7.24).
//! - **Notices**: the identity-change, certificate, new-device and
//!   removed-without-AppDataUpdate notices are messages from
//!   [`Sender::Agent`], once per key ([`crate::notice`]).
//! - **Bans** ([`bans`]): every participant a room holds in its "banned"
//!   role has one ban record, and an expired ban is lifted.
//! - **The self room** (docs/design/self-room.md §4, §5.3): the user's
//!   self room has no record, and its messages go to
//!   [`crate::self_state::receive`] instead of the records, so no front
//!   end shows it; what they change of blocks, contacts and read
//!   positions is applied to the records ([`crate::self_state::apply`]).
//!   Each round, after the delivery, sends the self-state ops the user's
//!   actions queued ([`crate::self_state::queue`]). A message at or below
//!   its room's shared read mark is read on arrival, and a burn-on-read
//!   one is not stored (§2.4; decision mimid-1wgh.225).
//! - **Rooms deleted here** ([`Store::forget_room`]; docs/design/agent-frontends.md
//!   §7.9): while a room's tombstone is kept, no record is made for it
//!   and its events are dropped, messages and notices included. The
//!   tombstone goes once a round that found the agent out of the room is
//!   acknowledged, or at once when the agent is in the room again.
//!
//! # Limitations
//!
//! - The sync holds the agent for its rounds, each batch's save (with
//!   every front end's part in it) included; not for the Chats and
//!   Consent lists before them, the fetch of a batch's attachments
//!   between its phases, or the attachment retries after the rounds.
//!   Syncs are one at a time (`Store::sync_lock`, taken before the agent),
//!   since a sync lets go of the agent mid-round.
//! - An attachment the first phase did not foresee
//!   ([`attachments`]'s `Store::attachments_wanted`) is fetched under the
//!   agent in the second, as is the inline media of a media reaction,
//!   which needs no fetch and is stored there directly.
//! - Nothing lists the Chats or the Consent records again on a timer: a
//!   `Changed` the provider never sends leaves a room accepted on another
//!   device unjoined here, or an invite weighed against an old grant,
//!   until the next subscription (a reconnect, a restart) sets every
//!   notice.
//! - Only when no Consent list has ever answered does a sync with an
//!   invite pending list them under the agent's lock.
//! - Events of a room deleted here and joined again before an earlier
//!   delivery of it was acknowledged (a failed save, then a new invite
//!   accepted) are stored in the new record.
//! - The save has every front end show the changes and bring its `ext` up
//!   to date first ([`crate::Frontend`]), so what a front end keeps in the
//!   records is saved with them.
//! - The tombstones, and the delivery's receipt kept across the phases,
//!   count on this being the only caller of `Agent::receive`,
//!   `Agent::acknowledge` and `Agent::acknowledge_in`, and on a front end
//!   keeping the agent until its message's record is in
//!   (docs/design/agent-frontends.md §3 step 10, invariant I7).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use mimi_content::{ExternalPart, MessageId};
use mimid_agent_core::fingerprint::{client_id, device_fingerprint};
use mimid_agent_core::uri::normalized_uri;
use mimid_agent_core::{
    Agent, AgentError, Event, Notice, ReceivedMessage, ReportedMessage, RoomClient, RoomStatus,
    SenderBinding, with_causes,
};
use mimid_telemetry::refusals::Refusal;

use crate::change::Change;
use crate::convert::{MessageRef, message_ref, sender_msg_id, topic_id};
use crate::notice::{
    certificate_notice, certificate_notice_ref, identity_notice, lost_notice, lost_notice_ref,
    new_device_notice, new_device_notice_ref, notice_ref, own_new_device_notice, removal_notice,
    removal_notice_ref,
};
use crate::record::{
    Call, Client, Delivery, Key, Message, NoticeKind, Octets, Participant, Person, Reaction, Reply,
    Room, RoomStatus as Status, Sender, SubjectSet,
};
use crate::report::KeptFrank;
use crate::self_state::receive::Arrived;
use crate::state::State;
use crate::store::Store;

pub mod attachments;
pub mod bans;
pub mod leaves;
pub mod replace;

pub use attachments::MAX_ATTACHMENTS_PER_MESSAGE;
use attachments::Prefetched;
pub use replace::{MAX_ALIASES, MAX_EDIT_HISTORY};

/// Which pending invites [`Store::sync`] joins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvitePolicy {
    /// Join when the Welcome's sender ([`Agent::inviter`]) has an
    /// effective target-side decision that covers the invite's room
    /// (decision mimid-1wgh.369): the exact room's grant or revoke comes
    /// first, then the any-room one. A grant allows, a revoke refuses,
    /// and no decision does not match. A decision for another room does
    /// not match, and an invite without a room URI is matched only by an
    /// any-room decision. The default.
    #[default]
    FromAllowed,
    /// Join every invite.
    Any,
    /// Join none; invites stay pending in the agent.
    Never,
}

/// A target-side decision, as FromAllowed weighs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsentVerdict {
    Grant,
    Revoke,
}

/// One target-side decision: the requester, the room (`None` for any
/// room), and the decision, with both URIs in RFC 3986 normal form.
type ScopedConsent = (String, Option<String>, ConsentVerdict);

/// Whether `inviter`'s invite to `room` is allowed by the target-side
/// decisions in `decisions` (decision mimid-1wgh.369), in the server's
/// order: the exact room's record first, then the any-room record, with
/// a grant allowing and a revoke refusing. An invite with no room URI
/// has only the any-room record to match. The inviter and room are
/// normalized here too, so a caller can pass what a Welcome named.
fn from_allowed(decisions: &[ScopedConsent], inviter: &str, room: Option<&str>) -> bool {
    let inviter = normalized_uri(inviter);
    let room = room.map(normalized_uri);
    let exact = room.as_deref().and_then(|room| {
        decisions
            .iter()
            .find(|(user, scope, _)| user == inviter.as_ref() && scope.as_deref() == Some(room))
    });
    let any = decisions
        .iter()
        .find(|(user, scope, _)| user == inviter.as_ref() && scope.is_none());
    let effective = if room.is_some() { exact.or(any) } else { any };
    matches!(effective, Some((_, _, ConsentVerdict::Grant)))
}

/// What one [`Store::sync`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SyncReport {
    /// Messages stored.
    pub messages: usize,
    /// Rooms joined from invites.
    pub joined: Vec<String>,
    /// Invites left pending by the invite policy, by number.
    pub pending_invites: Vec<u64>,
    /// Call signals delivered to the front ends ([`Change::CallSignal`]).
    /// Not messages: no record is kept for them.
    pub signals: usize,
    /// Edits and retractions applied to stored messages ([`replace`]).
    pub edits: usize,
    /// Received messages not stored, with why: neither text nor
    /// attachments, or an edit or retraction of a message not stored
    /// here or already retracted.
    pub skipped: Vec<String>,
    /// The agent's problems ([`Event::Problem`]), received attachments
    /// left out or waiting for a retry because they could not be fetched,
    /// opened or stored, and edits and retractions refused (not by the
    /// original sender), as text with any causes beneath them.
    pub problems: Vec<String>,
    /// Attachments fetched on a retry and added to their messages
    /// ([`crate::retry`]).
    pub attachments_retried: usize,
    /// Reactions kept and taken back (mimi-content-10 §5.3, §5.7), by
    /// message received.
    pub reactions: usize,
    /// Messages, edits, reactions and call signals dropped because the
    /// user blocks the sender ([`crate::record::Person::blocked`]; bead
    /// mimid-1wgh.155). Counted and not listed: naming them would put
    /// the sender and their content in a report the user reads, which is
    /// what blocking asked not to happen.
    pub blocked: usize,
    /// Messages the agent fetched from the provider in this pass
    /// (`Agent::messages_fetched`): what it read, whether or not any
    /// record changed, as with a Commit that only moved an epoch.
    pub fetched: u64,
}

/// A failure of [`Store::sync`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SyncError {
    /// The agent failed: the server could not be reached, or local state.
    /// Nothing is lost: the agent keeps what was not acknowledged.
    #[error(transparent)]
    Agent(#[from] AgentError),
    /// The save failed: a front end could not show the changes
    /// ([`crate::FileError::Frontend`]), or the records could not be
    /// written. What the round delivered was not acknowledged.
    #[error(transparent)]
    Save(crate::db::FileError),
}

/// A room's participants with their roles, and its role names and
/// capabilities, read from the agent.
pub(crate) struct RoomRoles {
    pub(crate) participants: Vec<(String, u32)>,
    pub(crate) names: Vec<(u32, String)>,
    pub(crate) capabilities: Vec<(u32, Vec<u16>)>,
}

impl RoomRoles {
    /// Empty for a room the agent is not in.
    pub(crate) fn of(agent: &Agent, room: &str) -> Self {
        Self {
            participants: agent.participant_roles(room).unwrap_or_default(),
            names: agent.roles(room).unwrap_or_default(),
            capabilities: agent
                .role_capabilities(room)
                .unwrap_or_default()
                .into_iter()
                .map(|(index, caps)| (index, caps.into_iter().map(|c| c.0).collect()))
                .collect(),
        }
    }

    /// Sets `room`'s participants (of `participants`, with their role
    /// indexes), role names and role capabilities.
    pub(crate) fn apply(&self, room: &mut Room, participants: &[String]) {
        room.participants = self.participants(participants);
        room.role_names = self.names();
        room.role_capabilities = self.capabilities();
        room.clear_pending_direct_peer_if_joined();
    }

    /// The role capabilities by role index (decision mimid-1wgh.203).
    pub(crate) fn capabilities(&self) -> BTreeMap<u32, Vec<u16>> {
        self.capabilities.iter().cloned().collect()
    }

    /// The role index of `user`.
    fn role_of(&self, user: &str) -> Option<u32> {
        self.participants
            .iter()
            .find(|(u, _)| u == user)
            .map(|(_, r)| *r)
    }

    /// Whether `user` holds the role room-policy-04 §8.1.3 names
    /// "banned" (index 1).
    fn is_banned(&self, user: &str) -> bool {
        self.role_of(user).is_some_and(|index| {
            index == bans::BANNED_ROLE_INDEX
                && self
                    .names
                    .iter()
                    .any(|(i, name)| *i == index && name == "banned")
        })
    }

    /// `participants` as records, with their role indexes.
    pub(crate) fn participants(&self, participants: &[String]) -> Vec<Participant> {
        participants
            .iter()
            .map(|user| Participant {
                user: user.clone(),
                role: self.role_of(user),
            })
            .collect()
    }

    pub(crate) fn names(&self) -> BTreeMap<u32, String> {
        self.names.iter().cloned().collect()
    }
}

/// Milliseconds since the UNIX epoch, to the millisecond: a message's
/// arrival time (docs/design/agent-frontends.md §7.18) is compared with
/// the hub's acceptance time, which has milliseconds.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The changes a [`Store::sync`] has made to the records and not yet
/// recorded in the feed. Dropped with any still in it, as when the
/// sync's future is dropped part way (an HTTP request whose client went
/// away; bead mimid-hehk.21) or the sync fails, it records them, for the
/// next save to publish: the records hold what they name already, and a
/// sync delivered the same events again finds them stored and makes no
/// change of its own.
struct Unrecorded<'a> {
    store: &'a Store,
    changes: Vec<Change>,
}

impl Drop for Unrecorded<'_> {
    fn drop(&mut self) {
        if !self.changes.is_empty() {
            self.store.record(std::mem::take(&mut self.changes));
        }
    }
}

impl Store {
    /// Polls the agent and writes what came into the records, then saves,
    /// which publishes the changes, and acknowledges; see the module
    /// documentation. Joined rooms become room records, received text
    /// messages, membership changes participants. Pending invites are
    /// joined as the [`InvitePolicy`] allows, then the user's rooms this
    /// device is not in are joined by external Commit
    /// (`Agent::join_known_own_rooms`; decision mimid-1wgh.61), from the
    /// account's Chats as last listed; they are listed again, before the
    /// agent is taken, only when the provider's notice says they changed.
    /// Syncs run one at a time. A round lets go of the agent while it
    /// fetches the attachments of what it received. A round that
    /// joins is followed by one more, since a join's held messages come
    /// with the next poll. Last, without the agent, attachments due for a
    /// retry are fetched, and saved if any changed.
    ///
    /// # Errors
    ///
    /// [`SyncError::Agent`] if polling fails, and [`SyncError::Save`] if
    /// the save does. Either way nothing is lost: the agent keeps what it
    /// has not had acknowledged.
    #[tracing::instrument(
        level = "debug",
        name = "store_sync",
        skip_all,
        fields(
            user = %self.user,
            messages = tracing::field::Empty,
            joined = tracing::field::Empty,
            problems = tracing::field::Empty
        )
    )]
    pub async fn sync(&self) -> Result<SyncReport, SyncError> {
        // Taking the sync lock, then the agent, is the first thing a sync
        // does, so the span starts before it: a sync that waited for
        // another sync, or for a front end's write, shows it here (bead
        // mimid-604m). Syncs are one at a time because this one lets go
        // of the agent mid-round (bead mimid-1wgh.177.1.40, invariant I5).
        let _one_at_a_time = self.sync_lock.lock().await;
        let mut report = SyncReport::default();
        let chats = self.list_chats_if_changed(&mut report).await;
        // What a pending invite is weighed against, listed now if the
        // provider says it changed, so accept_invites reads it without
        // asking under the agent (bead mimid-1wgh.177.1.40.7).
        if let Err(e) = self.list_consents().await {
            report
                .problems
                .push(format!("listing the consent records: {}", with_causes(&e)));
        }
        let mut agent = self.agent.lock().await;
        let fetched_before = agent.messages_fetched();
        // A list left by a sync that failed before its join pass is
        // not fresh now. Only a list this sync supplies below may drive
        // positive actions in it (bead mimid-hehk.269).
        agent.invalidate_chats();
        if let Some(chats) = chats {
            agent.set_chats(chats);
        }
        // Whose invites a full invite list keeps over a stranger's: anyone
        // the user has ever shared a room with, which the person records
        // keep after the rooms are left, until the user forgets them (Mark
        // 2026-12-13, bead mimid-hehk.324). A blocked person is none.
        // ponytail: the set is copied at every sync, O(people); past
        // that, hand the agent a lookup into the records instead.
        agent.set_contacts(
            self.state()
                .people
                .values()
                .filter(|person| !person.blocked)
                .map(|person| person.user.clone()),
        );
        // Into the feed if this future is dropped or fails part way: the
        // records hold what the changes name already (Unrecorded).
        let mut unrecorded = Unrecorded {
            store: self,
            changes: Vec::new(),
        };
        let changes = &mut unrecorded.changes;
        // expire_bans records each lift as it makes it, so the feed has
        // it before receive can fail (bead mimid-hehk.24).
        self.expire_bans(&mut agent, &mut report.problems).await;
        for _ in 0..2 {
            // One fetch, in bounded batches: each batch's records and its
            // acknowledgement commit together, and the turn goes to any
            // other writer between them (bead mimid-vc8m.14).
            self.snapshot_round_begins();
            let generation = self.state().tombstone_generation;
            let mut settled = Vec::new();
            let mut joined_in_round = 0usize;
            loop {
                // Phase 1, under the agent: what the agent delivered.
                let (events, receipt, more) = agent
                    .receive_bounded(
                        mimid_agent_core::write_gate::MAX_BATCH_DELIVERIES,
                        mimid_agent_core::write_gate::MAX_BATCH_OCTETS,
                    )
                    .await?;
                settled.extend(self.settle_forgotten_rooms(&agent));
                // The delivery's attachments, fetched without the agent so a
                // front end's write need not wait for them (plan C2). The
                // receipt stays good meanwhile: only this sync, which holds
                // the sync lock, reads or acknowledges the journal, and what
                // is journaled meanwhile comes after the delivery.
                let wanted = self.attachments_wanted(&events);
                let mut prefetched = Prefetched::new();
                if !wanted.is_empty() {
                    drop(agent);
                    prefetched = self.prefetch(wanted).await;
                    agent = self.agent.lock().await;
                }
                // Phase 2, under the agent: the rest of the round.
                let mut joined = self
                    .accept_invites(&mut agent, &mut report, changes)
                    .await?;
                // This user's rooms that this device is not in yet: a new
                // device joins them by external Commit (decision
                // mimid-1wgh.61). After the invites, so a room this device
                // was invited to is joined from its Welcome. From the Chats
                // as last listed, against the agent's state as it is now
                // (invariant I3).
                match agent.join_known_own_rooms().await {
                    Ok(own) => {
                        joined += own.joined.len();
                        report.joined.extend(own.joined);
                        report.problems.extend(
                            own.failed.into_iter().map(|(room, why)| {
                                format!("joining {room} from this device: {why}")
                            }),
                        );
                    }
                    Err(e) => report
                        .problems
                        .push(format!("joining this user's rooms: {}", with_causes(&e))),
                }
                // A self room made or joined in this pass lets user actions
                // queue their ops from now on.
                self.note_self_room(&agent);
                // This device's first self room: what it held before goes
                // in, read before this round applies anything that came
                // (crate::self_state::migrate; decision mimid-1wgh.255).
                self.migrate_to_self_room(&agent);
                self.fill_roles(&agent);
                self.reconcile_rooms(&agent, changes);
                let mut committers = bans::Committers::default();
                // This device's queued changes the hub refused, undone once
                // every event is in, newest first (crate::queued; bead
                // mimid-7n7n.30).
                let refused: Vec<mimi_content::MessageId> = events
                    .iter()
                    .filter_map(|event| match event {
                        Event::Unsent { message_id, .. } => Some(*message_id),
                        _ => None,
                    })
                    .collect();
                for (index, event) in events.into_iter().enumerate() {
                    if let Event::MembersChanged {
                        room, committer, ..
                    } = &event
                    {
                        committers.saw(room, committer.as_deref());
                        if agent.is_self_room(room).unwrap_or(false) {
                            self.self_room_committed();
                        }
                    }
                    self.apply(
                        &mut agent,
                        event,
                        (index, &mut prefetched),
                        &mut report,
                        changes,
                    )
                    .await;
                }
                self.undo_refused(&agent, &refused, changes);
                self.mirror_bans(&agent, &committers, changes);
                // A Commit or a join may bring or change a person's did_webvh
                // leaves, and may add or remove the leaves whose count is
                // their reachability and whose keys are the Client records.
                // All are projections of leaf state, so all are refreshed on
                // the same moved epoch. Each reads again
                // only the leaves of the rooms whose epoch moved, the others
                // coming from the cache ([`leaves`]; bead mimid-7n7n.24).
                // The agent's binding generation too: an accepted pin or an
                // x509 check that came out otherwise changes leaves' bindings
                // with no epoch moving (bead mimid-7n7n.10.5). Each epoch is
                // named by its authenticator as well, as the cache's are, so
                // a group made again under one URI at the same epoch number
                // moves it (bead mimid-7n7n.27).
                let epochs = agent
                    .rooms()
                    .into_iter()
                    .filter(|room| room.status != RoomStatus::Left)
                    .filter_map(|room| {
                        leaves::ReadAt::now(&agent, &room.uri).map(|at| (room.uri, at))
                    })
                    .collect::<BTreeMap<String, leaves::ReadAt>>();
                let moved = {
                    let mut last = self
                        .did_epochs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let moved = *last != epochs;
                    *last = epochs;
                    moved
                };
                if moved {
                    self.refresh_dids(&agent, None, changes);
                    self.refresh_clients(&agent, changes);
                    // Each room's access as its epoch now says it, for a
                    // record made before it was kept (decision mimid-1wgh.328).
                    self.refresh_access(&agent, changes);
                    // Discoverable rooms, and the catalogue's rooms the user
                    // is in, as of their epochs now (room-catalogue.md §3.1).
                    self.sight_member_rooms(&agent, changes, &mut report.problems);
                }
                // The pins and the user's own SCID move without an epoch (an
                // identity change seen, an accept), and reading them is a few
                // lookups a person, so every round reads them
                // (crate::identity_view).
                self.refresh_identities(&agent, changes);
                // This device's own changes to shared state, into the self
                // room's outbox once the agent has read this delivery, so they
                // go in the room's epoch as this device now has it; what left
                // the queue is saved below (crate::self_state::queue).
                // Held reads that are due join the queue first
                // (crate::self_state::read_timer).
                self.release_reads(&agent);
                self.send_self_state(&mut agent, &mut report).await;
                // A second self room folded into the kept one, and a snapshot
                // for a new leaf (crate::self_state::snapshot).
                self.tend_self_rooms(&mut agent, &mut report).await;
                // Shown, then saved and acknowledged in one transaction.
                self.record(std::mem::take(changes));
                self.fetched_recorded();
                self.save_acknowledging(Some((&mut agent, receipt)))
                    .await
                    .map_err(SyncError::Save)?;
                joined_in_round = joined_in_round.saturating_add(joined);
                if !more {
                    break;
                }
            }
            // Every event that stored a message deleted before the round
            // was read is acknowledged now (receive returned all those not
            // yet acknowledged), so none of them comes again. A message
            // sent and deleted since, between the phases, has its copy
            // still in the journal: its tombstone, of a later generation,
            // stays (invariant I6). With batches, this waits until the
            // last one: a later batch may still carry the copy the
            // tombstone keeps out.
            {
                let mut state = self.state();
                state.clear_message_tombstones(generation);
                state.clear_room_tombstones(&settled);
            }
            if joined_in_round == 0 {
                break;
            }
        }
        report.fetched = agent.messages_fetched().saturating_sub(fetched_before);
        // Read receipts queued by this round's reads, and by front ends
        // since the last sync, go now: one silent status message per
        // room (decision mimid-1wgh.11.11.4). The removal is saved
        // after the send, so an accepted report's queue does not come
        // back at the next sync.
        if self.send_pending_receipts(&mut agent, &mut report).await {
            self.save().await.map_err(SyncError::Save)?;
        }
        // Retries fetch without the agent's lock (plan C1); the sync lock
        // stays held, so no other sync's round runs meanwhile.
        drop(agent);
        if self.retry_attachments(&mut report, changes).await {
            self.record(std::mem::take(changes));
            self.fetched_recorded();
            self.save().await.map_err(SyncError::Save)?;
        }
        let span = tracing::Span::current();
        span.record("messages", report.messages);
        span.record("joined", report.joined.len());
        span.record("problems", report.problems.len());
        Ok(report)
    }

    /// Holds off every [`Store::sync`] until the guard is dropped: one
    /// running finishes first, and one started meanwhile waits. For a
    /// caller that changes records a sync rebuilds (a test that sets a
    /// room's participants by hand), so no sync lands between its steps.
    /// The caller must not call [`Store::sync`] while it holds the guard.
    pub async fn hold_syncs(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.sync_lock.lock().await
    }

    /// The account's Chats through the provider handle, without the
    /// agent's lock, when the provider's notice says they may have
    /// changed (docs/design/binary-live-stream.md §7: a `Changed` naming
    /// `Chat`, or a new subscription); `None` otherwise. A list that
    /// fails sets the notice again, so the next sync lists once more
    /// (invariant I4), and is a problem of this sync.
    async fn list_chats_if_changed(
        &self,
        report: &mut SyncReport,
    ) -> Option<mimid_agent_core::ChatList> {
        let provider = self.provider();
        if !provider.take_changed(Notice::Chat) {
            return None;
        }
        match provider.chats().await {
            Ok(chats) => Some(chats),
            Err(e) => {
                provider.mark_changed(Notice::Chat);
                report
                    .problems
                    .push(format!("listing this user's rooms: {}", with_causes(&e)));
                None
            }
        }
    }

    /// Joins the pending invites the policy allows; returns how many it
    /// joined or the agent discarded, each of which leaves events in the
    /// journal for another round to read (a discard's
    /// [`Event::Problem`], bead mimid-hehk.279). The rest are kept in
    /// [`State::invites`], refused.
    async fn accept_invites(
        &self,
        agent: &mut Agent,
        report: &mut SyncReport,
        changes: &mut Vec<Change>,
    ) -> Result<usize, SyncError> {
        let invites = agent.invites();
        if invites.is_empty() {
            self.set_invites(Vec::new(), changes);
            return Ok(0);
        }
        // Once, into a local: a configuration reload may set the policy
        // while this pass runs (`Store::set_invite_policy`), and a pass
        // that read it twice would weigh one invite under the old policy
        // and the next under the new.
        let policy = self.invite_policy();
        let decisions: Vec<ScopedConsent> = match policy {
            // The records listed before the sync took the agent; listed
            // here, under it, only if no list has answered yet.
            InvitePolicy::FromAllowed => match self.cached_consents() {
                Some(records) => records,
                None => self.list_consents().await?,
            }
            .into_iter()
            .filter(|record| normalized_uri(&record.target) == normalized_uri(&self.user))
            .filter_map(|record| {
                let verdict = match record.decision.as_deref() {
                    Some("grant") => ConsentVerdict::Grant,
                    Some("revoke") => ConsentVerdict::Revoke,
                    _ => return None,
                };
                Some((
                    normalized_uri(&record.requester).into_owned(),
                    record
                        .room
                        .as_deref()
                        .map(|room| normalized_uri(room).into_owned()),
                    verdict,
                ))
            })
            .collect(),
            _ => Vec::new(),
        };
        let mut settled = 0;
        let mut pending = Vec::new();
        for invite in invites {
            // One staging gives the inviter, the room's URI and name,
            // which a front end shows the invite under (bead
            // mimid-br6m), its parent when it has one (bead
            // mimid-1wgh.130), and whether it carries the call marker
            // (decision mimid-1wgh.205). The agent stages each Welcome
            // once and answers later syncs from that (bead mimid-hehk.9);
            // the policy and the call exception are weighed afresh here.
            let details = agent.invite_details(invite.number).await;
            // A Welcome that failed for good is gone, and the agent tells
            // the user (bead mimid-hehk.279); set_invites drops its record.
            if let Err(AgentError::InviteDiscarded { .. }) = details {
                settled += 1;
                continue;
            }
            // A call's own room is joined whatever the policy says
            // (decision on bead mimid-1wgh.114.16, Mark 2026-11-25).
            //
            // A CALL's: a room carrying the call marker (decision
            // mimid-1wgh.205), not any parent-dependent room. A sub-room
            // that is not a call -- a channel under a space, a private
            // thread, a second conversation with one peer -- is an
            // ordinary room whose invite the policy decides (Mark
            // 2026-12-02 on bead mimid-7n7n.12).
            // room-policy-04 §5 confines a parent-dependent room's
            // participants to the parent's and the hub enforces that at
            // creation, so joining admits nobody the parent chat has
            // not already admitted; the policy is for strangers opening
            // rooms, and this is not that. A call is live for minutes,
            // so an invite the user has to notice and accept is over
            // before they can act on it.
            //
            // The parent must be a room this user is IN, not merely one
            // the invite names. A peer's hub that does not enforce §5
            // could otherwise have itself joined by asserting any
            // parent it liked, and the agent treats what a server or
            // peer sends as untrusted (AGENTS.md). No test reaches this
            // case: Store::start_call invites only the parent's people
            // and our own hub refuses the rest, so it guards against
            // another provider's. Nor can such a Welcome take the
            // parent's place: Agent::join refuses one whose group names
            // a room this device holds under another group, or a room
            // other than its Chat's (bead mimid-hehk.114; the agent's
            // tests/welcome_room.rs).
            //
            // Asked of the AGENT and not of the store's records, which
            // lag by a pass: invites are handled before the records are
            // refreshed below, so on the very sync that first joins a
            // chat its call would be measured against a state without
            // it and wait a sync longer. The agent knows its groups as
            // soon as a join returns.
            let a_call_under_a_room_we_are_in = details
                .as_ref()
                .ok()
                .filter(|d| d.call)
                .and_then(|d| d.parent.as_deref())
                .is_some_and(|parent| {
                    agent
                        .rooms()
                        .iter()
                        .any(|room| room.uri == parent && room.status == RoomStatus::Active)
                });
            let accept = a_call_under_a_room_we_are_in
                || match policy {
                    InvitePolicy::Any => true,
                    InvitePolicy::Never => false,
                    InvitePolicy::FromAllowed => match &details {
                        Ok(details) => {
                            from_allowed(&decisions, &details.inviter, details.room.as_deref())
                        }
                        Err(e) => {
                            report.problems.push(format!(
                                "invite {}: {}",
                                invite.number,
                                with_causes(&e)
                            ));
                            false
                        }
                    },
                };
            if !accept {
                report.pending_invites.push(invite.number);
                let details = details.ok();
                pending.push(crate::record::Invite {
                    number: invite.number,
                    inviter: details.as_ref().map(|d| d.inviter.clone()),
                    room: details.as_ref().and_then(|d| d.room.clone()),
                    room_name: details.as_ref().and_then(|d| d.room_name.clone()),
                    parent: details.and_then(|d| d.parent),
                    refused: true,
                });
                continue;
            }
            match agent.join(invite.number).await {
                Ok(room) => {
                    report.joined.push(room);
                    settled += 1;
                }
                Err(e) => report.problems.push(format!(
                    "joining invite {}: {}",
                    invite.number,
                    with_causes(&e)
                )),
            }
        }
        self.set_invites(pending, changes);
        Ok(settled)
    }

    /// Replaces the pending invites with `pending`: an
    /// [`Change::InvitePending`] for each new one, an
    /// [`Change::InviteGone`] for each one gone.
    fn set_invites(&self, pending: Vec<crate::record::Invite>, changes: &mut Vec<Change>) {
        let mut state = self.state();
        let had = |list: &[crate::record::Invite], number| list.iter().any(|i| i.number == number);
        for invite in &pending {
            if !had(&state.invites, invite.number) {
                changes.push(Change::InvitePending(invite.number));
            }
        }
        for invite in &state.invites {
            if !had(&pending, invite.number) {
                changes.push(Change::InviteGone(invite.number));
            }
        }
        state.invites = pending;
    }

    /// Sets the participants, role indexes and role names of every room
    /// the agent is in whose record lacks them: one a front end made. Not a
    /// [`Change`]: the front end shows the same members.
    fn fill_roles(&self, agent: &Agent) {
        let active: Vec<String> = agent
            .rooms()
            .into_iter()
            .filter(|room| room.status == RoomStatus::Active)
            .map(|room| room.uri)
            .collect();
        let mut state = self.state();
        for uri in active {
            let Some(key) = state.room_of_uri(&uri).cloned() else {
                continue;
            };
            let Some(room) = state.rooms.get_mut(&key) else {
                continue;
            };
            // A record written before role capabilities were kept has
            // names and no capabilities (decision mimid-1wgh.203 item 1).
            let lacking = room.role_names.is_empty()
                || room.role_capabilities.is_empty()
                || room.participants.is_empty()
                || room.participants.iter().any(|p| p.role.is_none());
            if !lacking {
                continue;
            }
            let Ok(participants) = agent.participants(&uri) else {
                continue;
            };
            RoomRoles::of(agent, &uri).apply(room, &participants);
        }
    }

    /// Sets [`Room::discoverable`] and [`Room::open_join`] of every room
    /// the agent is active in to what its group says now, with a
    /// [`Change::RoomChanged`] for each record that differed. The
    /// [`Event::RoomAccessChanged`] of a change sets them already, with
    /// who made it; this keeps a record written before they were kept,
    /// which no event will ever correct, and is a no-op otherwise
    /// (decision mimid-1wgh.342 item 6).
    fn refresh_access(&self, agent: &Agent, changes: &mut Vec<Change>) {
        let mut state = self.state();
        for room in agent.rooms() {
            if room.status != RoomStatus::Active {
                continue;
            }
            let Some(key) = state.room_of_uri(&room.uri).cloned() else {
                continue;
            };
            let (Ok(discoverable), Ok(open_join)) = (
                agent.is_discoverable(&room.uri),
                agent.is_open_join(&room.uri),
            ) else {
                continue;
            };
            let Some(record) = state.rooms.get_mut(&key) else {
                continue;
            };
            if (record.discoverable, record.open_join) != (discoverable, open_join) {
                record.discoverable = discoverable;
                record.open_join = open_join;
                changes.push(Change::RoomChanged(key));
            }
        }
    }

    /// Settles the tombstones of rooms deleted here
    /// (docs/design/agent-frontends.md §7.9), right after the agent's
    /// delivery was read. A room the agent is active in again was joined
    /// again (a new invite, or [`Store::forget_room`] without leaving): its
    /// tombstone goes now, so the round stores its events. A room the
    /// agent is out of, or does not know, can send nothing more: every
    /// event of it is in this delivery or acknowledged before, so its
    /// tombstone may go once this round is acknowledged; those are
    /// returned. A room still being left keeps its tombstone.
    ///
    /// A one-to-one room hidden here ([`Store::hide_room`]) is one the
    /// agent stays active in: its tombstone stays until a new message
    /// brings the room back ([`State::reveal_hidden_room`]). Once the agent
    /// is out of it, it settles as a deleted room does.
    fn settle_forgotten_rooms(&self, agent: &Agent) -> Vec<String> {
        let (forgotten, hidden) = {
            let state = self.state();
            (state.forgotten_rooms(), state.hidden_rooms())
        };
        if forgotten.is_empty() && hidden.is_empty() {
            return forgotten;
        }
        let rooms = agent.rooms();
        let status = |uri: &str| rooms.iter().find(|r| r.uri == uri).map(|r| r.status);
        let (mut rejoined, mut settled) = (Vec::new(), Vec::new());
        for uri in forgotten {
            match status(&uri) {
                Some(RoomStatus::Active) => rejoined.push(uri),
                Some(RoomStatus::Leaving) => {}
                _ => settled.push(uri),
            }
        }
        for uri in hidden {
            if !matches!(status(&uri), Some(RoomStatus::Active | RoomStatus::Leaving)) {
                settled.push(uri);
            }
        }
        self.state().clear_room_tombstones(&rejoined);
        settled
    }

    /// Makes a record for every room the agent is in, and is not out of,
    /// that has none, unless it was deleted here. A record that is leaving
    /// or left, of a room the agent is active in, was joined again (a new
    /// invite): it becomes active, with the room's participants and roles
    /// as they are now (bead mimid-bmtk). An active record of a room the
    /// agent is leaving becomes leaving.
    fn reconcile_rooms(&self, agent: &Agent, changes: &mut Vec<Change>) {
        for room in agent.rooms() {
            if room.status == RoomStatus::Left {
                continue;
            }
            let Some(key) = self.room_for(agent, &room.uri, changes) else {
                continue;
            };
            if room.status == RoomStatus::Active {
                let inactive = self
                    .state()
                    .rooms
                    .get(&key)
                    .is_some_and(|record| record.status != Status::Active);
                if inactive {
                    self.rejoined(agent, &key, &room.uri, changes);
                }
            } else if room.status == RoomStatus::Leaving {
                // A leave the agent finished from its outbox (after a crash,
                // or a lost answer) while Store::leave returned an error
                // (docs/design/agent-frontends.md §7.19).
                let mut state = self.state();
                if let Some(record) = state.rooms.get_mut(&key)
                    && record.status == Status::Active
                {
                    record.status = Status::Leaving;
                    changes.push(Change::RoomLeft(key.clone()));
                }
            }
        }
    }

    /// Makes record `key` of room `uri`, which the agent is active in,
    /// active, with its participants, roles, name and subject as the agent
    /// has them now, a person made for each participant who is not the
    /// user and not banned, and a [`Change::RoomChanged`]. For a room
    /// joined again after the record was left (bead mimid-bmtk), or after
    /// a removal whose events came in the same delivery as the new
    /// invite (bead mimid-hehk.22): the agent's join from a Welcome
    /// journals no event of the room as it is now.
    fn rejoined(&self, agent: &Agent, key: &str, uri: &str, changes: &mut Vec<Change>) {
        let participants = agent.participants(uri).unwrap_or_default();
        let roles = RoomRoles::of(agent, uri);
        let name = agent.room_name(uri).ok().flatten();
        let subject = agent.room_subject(uri).ok().flatten();
        let mut state = self.state();
        for user in &participants {
            if *user != self.user && !roles.is_banned(user) {
                self.person_for(&mut state, user, changes);
            }
        }
        if let Some(room) = state.rooms.get_mut(key) {
            room.status = Status::Active;
            roles.apply(room, &participants);
            room.name = name;
            if room.subject != subject {
                // Who set it while the user was out is not known.
                room.subject_set = None;
                room.subject = subject;
            }
            changes.push(Change::RoomChanged(key.to_owned()));
        }
    }

    /// The key of the record of room `uri`, made if there is none: named
    /// by the room's `room_name`, with its participants and roles. A
    /// person is made for each participant who is not the user and not
    /// banned. `None` for a room deleted here ([`State::is_forgotten`]),
    /// whose events are dropped, and for the user's self room
    /// (`Agent::is_self_room`), which has none, or one this device left
    /// for the kept one (`Agent::left_self_room`).
    pub(crate) fn room_for(
        &self,
        agent: &Agent,
        uri: &str,
        changes: &mut Vec<Change>,
    ) -> Option<Key> {
        {
            let state = self.state();
            if let Some(key) = state.room_of_uri(uri) {
                return Some(key.clone());
            }
            if state.is_forgotten(uri) {
                return None;
            }
        }
        // The user's self room is not a conversation: no record, so no
        // front end shows it (docs/design/self-room.md §4.1). Nor is one
        // left for the kept room (§4.3): the event of an external Commit
        // into it, made in the sync that left it, comes at the next, after
        // its group state is gone (bead mimid-z4hm).
        if agent.is_self_room(uri).unwrap_or(false) || agent.left_self_room(uri) {
            return None;
        }
        let name = agent.room_name(uri).ok().flatten();
        let subject = agent.room_subject(uri).ok().flatten();
        let participants = agent.participants(uri).unwrap_or_default();
        let roles = RoomRoles::of(agent, uri);
        let mut state = self.state();
        for user in &participants {
            if *user != self.user && !roles.is_banned(user) {
                self.person_for(&mut state, user, changes);
            }
        }
        let key = state
            .invite_room_keys
            .remove(uri)
            .unwrap_or_else(|| self.mint());
        let participants = roles.participants(&participants);
        // room-policy-04 §5 fixed_membership with max_users 2 (§7.29).
        let direct = agent.is_direct(uri).unwrap_or(false);
        // §5 parent_dependant: a call room names the chat it is under.
        let parent = agent.parent_room(uri).unwrap_or_default();
        // The call marker (decision mimid-1wgh.205), not the parent, is
        // what makes it a call (bead mimid-7n7n.12).
        let call = agent.is_call_room(uri).unwrap_or(false);
        state.insert_room(Room {
            key: key.clone(),
            uri: uri.to_owned(),
            name,
            subject,
            subject_set: None,
            status: Status::Active,
            participants,
            role_names: roles.names(),
            role_capabilities: roles.capabilities(),
            message_expiry_seconds: None,
            direct,
            parent,
            call,
            discoverable: agent.is_discoverable(uri).unwrap_or(false),
            open_join: agent.is_open_join(uri).unwrap_or(false),
            access_set: None,
            pending_direct_peer: None,
            ext: BTreeMap::new(),
        });
        changes.push(Change::RoomAdded(key.clone()));
        Some(key)
    }

    /// The key of the person record of `user`, made if there is none,
    /// blocked if the user blocked and then forgot them (decision
    /// mimid-1wgh.251).
    pub(crate) fn person_for(
        &self,
        state: &mut State,
        user: &str,
        changes: &mut Vec<Change>,
    ) -> Key {
        if let Some(key) = state.person_of_user(user) {
            return key.clone();
        }
        let key = self.mint();
        let blocked = state.take_forgotten_block(user);
        state.insert_person(Person {
            key: key.clone(),
            user: user.to_owned(),
            display_name: None,
            did: None,
            did_keys: Vec::new(),
            did_changed_at: None,
            clients: None,
            first_seen: now_ms(),
            blocked,
            verified_scid: None,
            verified_at: None,
            ext: BTreeMap::new(),
        });
        changes.push(Change::PersonAdded(key.clone()));
        key
    }

    /// Writes `event` into the records; an attachment of it fetched before
    /// the round's second phase is in `prefetched`, under its `index` in
    /// the round's delivery.
    async fn apply(
        &self,
        agent: &mut Agent,
        event: Event,
        prefetched: (usize, &mut Prefetched),
        report: &mut SyncReport,
        changes: &mut Vec<Change>,
    ) {
        match event {
            Event::IdentityChanged {
                room,
                user,
                pinned,
                presented,
            } => {
                let reference = notice_ref(&user, &pinned, presented.as_deref());
                let kind = NoticeKind::IdentityChanged {
                    user: user.clone(),
                    pinned: pinned.clone(),
                    presented: presented.clone(),
                };
                let near = Some((&*agent, room.as_str()));
                self.store_account_notice(near, &user, reference, kind, changes, |name| {
                    identity_notice(name, &pinned, presented.as_deref())
                });
                self.refresh_dids(agent, Some((&user, presented.as_deref())), changes);
            }
            Event::CertificateUnverified {
                room,
                user,
                certificate,
                expired,
                problem,
            } => {
                let reference = certificate_notice_ref(&user, &certificate, &problem);
                let kind = NoticeKind::CertificateUnverified {
                    user: user.clone(),
                    certificate: certificate.clone(),
                    expired,
                    problem: problem.clone(),
                };
                // The device that presents the certificate, by its leaf's
                // binding, which carries the same hash
                // (docs/design/identity-trust.md §5.4).
                let device = agent.clients(&room).ok().and_then(|clients| {
                    clients.into_iter().find(|client| match &client.binding {
                        SenderBinding::X509 { certificate: c }
                        | SenderBinding::X509Unverified { certificate: c, .. } => *c == certificate,
                        _ => false,
                    })
                });
                let near = Some((&*agent, room.as_str()));
                self.store_account_notice(near, &user, reference, kind, changes, |name| {
                    let fingerprint = device.and_then(|client| {
                        device_fingerprint(&client.signature_key, &client.user).ok()
                    });
                    certificate_notice(
                        name,
                        expired,
                        &problem,
                        &certificate,
                        fingerprint.as_ref().map(|half| half.digits()),
                    )
                });
            }
            Event::RemovedWithoutAppDataUpdate { room, user, epoch } => {
                let reference = removal_notice_ref(&room, &user, epoch);
                let kind = NoticeKind::RemovedWithoutAppDataUpdate {
                    user: user.clone(),
                    epoch,
                };
                self.store_notice(
                    agent,
                    &room,
                    &user,
                    reference,
                    kind,
                    changes,
                    removal_notice,
                );
            }
            // A self room rejoined after a gap (self_state::snapshot).
            Event::MessagesLost { room, .. } if agent.is_self_room(&room).unwrap_or(false) => {
                self.self_room_rejoined(agent, &room);
            }
            Event::MessagesLost { room, from, to } => {
                let reference = lost_notice_ref(&room, to);
                let kind = NoticeKind::MessagesLost { from, to };
                self.store_notice(agent, &room, "", reference, kind, changes, |_| {
                    lost_notice(from, to)
                });
            }
            // A message this device sent is stored as a received one: a
            // record of it that Store::send made already has its MIMI
            // message ID, so it is not stored twice.
            // The self room's messages go to the self-state path, never
            // to a record (crate::self_state::receive).
            Event::Message(message)
                if self.take_self_room_message(agent, &message, Arrived::FromAnotherDevice) => {}
            Event::Sent(message)
                if self.take_self_room_message(agent, &message, Arrived::SentHere) => {}
            Event::Message(message) => {
                self.store_message(agent, *message, false, prefetched, report, changes)
                    .await;
            }
            Event::Sent(message) => {
                // A queued change the hub took is not undone
                // (crate::queued). A retraction's record takes the hub's
                // time and loses any reaction kept while it was queued.
                let retracted = self
                    .state()
                    .change_sent(&message.message_id, message.accepted_at);
                if let Some(key) = retracted {
                    changes.push(Change::MessageChanged(key));
                }
                self.store_message(agent, *message, true, prefetched, report, changes)
                    .await;
            }
            Event::Unsent { room, message_id } => {
                let mut state = self.state();
                // A self-state message refused: its keys wait for no
                // echo, and what the records hold stays (decisions
                // mimid-1wgh.258, mimid-1wgh.259).
                let _ = state.ops_echoed(&message_id);
                let Some(room) = state.room_of_uri(&room).cloned() else {
                    return;
                };
                let key = state
                    .message_of_ref(&room, &message_ref(&message_id))
                    .cloned();
                if let Some(key) = key
                    && let Some(record) = state.messages.get_mut(&key)
                    && record.delivery == Delivery::Pending
                    && record.mimi_id == Some(Octets(message_id.0))
                {
                    record.delivery = Delivery::Failed;
                    changes.push(Change::MessageChanged(key));
                }
            }
            Event::MembersChanged {
                room, participants, ..
            } => self.set_participants(agent, &room, &participants, changes),
            Event::Left { room } => {
                // A room the agent is active in again was joined again
                // after this event (bead mimid-bmtk): the events before
                // it carried the room as it was before the removal, so
                // the record takes it as it is now (bead mimid-hehk.22).
                let active = agent
                    .rooms()
                    .iter()
                    .any(|r| r.uri == room && r.status == RoomStatus::Active);
                if active {
                    let key = self.state().room_of_uri(&room).cloned();
                    if let Some(key) = key {
                        self.rejoined(agent, &key, &room, changes);
                    }
                    return;
                }
                let mut state = self.state();
                let Some(key) = state.room_of_uri(&room).cloned() else {
                    return;
                };
                if let Some(record) = state.rooms.get_mut(&key) {
                    record.status = Status::Left;
                    record.participants.retain(|p| p.user != self.user);
                }
                changes.push(Change::RoomLeft(key));
            }
            Event::RoomMetadataChanged {
                room,
                committer,
                accepted_at,
            } => self.set_metadata(agent, &room, committer, accepted_at, changes),
            Event::RoomAccessChanged {
                room,
                discoverable,
                open_join,
                by,
                accepted_at,
            } => {
                let Some(key) = self.room_for(agent, &room, changes) else {
                    return;
                };
                let mut state = self.state();
                if let Some(record) = state.rooms.get_mut(&key) {
                    record.discoverable = discoverable;
                    record.open_join = open_join;
                    record.access_set = Some(SubjectSet {
                        by,
                        at: accepted_at,
                    });
                    changes.push(Change::RoomChanged(key));
                }
            }
            // A join the user asked for, accepted after its call ended
            // (bead mimid-7n7n.41.20).
            Event::JoinOpenAccepted { room } => self.join_open_accepted(&room, changes),
            Event::Problem { room, description } => {
                report.problems.push(match room {
                    Some(room) => format!("{room}: {description}"),
                    None => description,
                });
            }
            // Invites are read from Agent::invites; proposals need nothing.
            _ => {}
        }
    }

    /// Settles record `key` if it is this user's message that a send left
    /// queued ([`Delivery::Pending`], or [`Delivery::Failed`] that the hub
    /// accepted after all) and `received` is that message as the hub
    /// accepted it: it takes the hub's acceptance time and the
    /// `senderMsgId` its recipients derive, under the same key (bead
    /// mimid-7n7n.19). Whether it changed the record.
    fn settle(&self, state: &mut State, key: &str, received: &ReceivedMessage) -> bool {
        let Some(record) = state.messages.get_mut(key) else {
            return false;
        };
        if record.delivery == Delivery::Delivered
            || received.sender != self.user
            || record.sender != Sender::User(self.user.clone())
            || record.mimi_id != Some(Octets(received.message_id.0))
        {
            return false;
        }
        record.delivery = Delivery::Delivered;
        // As for a message this device sent: its arrival is the hub's
        // acceptance (record::Message::received_at).
        record.received_at = received.accepted_at;
        record.sender_msg_id = sender_msg_id(received.accepted_at, &received.message_id);
        // The acceptance time orders history, so it is set through the
        // state, which moves the index with it (bead mimid-hehk.208).
        state.set_accepted_at(key, received.accepted_at);
        true
    }

    /// Sets the participants of room `uri` to `participants`, with their
    /// roles as the agent has them now. Always a [`Change::RoomChanged`]:
    /// the front end shows the members again, as it did before the store.
    fn set_participants(
        &self,
        agent: &Agent,
        uri: &str,
        participants: &[String],
        changes: &mut Vec<Change>,
    ) {
        let Some(key) = self.room_for(agent, uri, changes) else {
            return;
        };
        let roles = RoomRoles::of(agent, uri);
        let mut state = self.state();
        for user in participants {
            if *user != self.user && !roles.is_banned(user) {
                self.person_for(&mut state, user, changes);
            }
        }
        if let Some(room) = state.rooms.get_mut(&key) {
            roles.apply(room, participants);
        }
        changes.push(Change::RoomChanged(key));
    }

    /// Reads the name and subject of room `uri` again after a Commit by
    /// `committer`, accepted at `accepted_at`, changed its room metadata;
    /// a changed subject records who set it and when. A
    /// [`Change::RoomChanged`] if either changed. A room the agent is no
    /// longer in keeps what it had.
    fn set_metadata(
        &self,
        agent: &Agent,
        uri: &str,
        committer: Option<String>,
        accepted_at: u64,
        changes: &mut Vec<Change>,
    ) {
        let Some(key) = self.room_for(agent, uri, changes) else {
            return;
        };
        let (Ok(name), Ok(subject)) = (agent.room_name(uri), agent.room_subject(uri)) else {
            return;
        };
        let mut state = self.state();
        let Some(room) = state.rooms.get_mut(&key) else {
            return;
        };
        if room.name == name && room.subject == subject {
            return;
        }
        if room.subject != subject {
            room.subject_set = Some(SubjectSet {
                by: committer,
                at: accepted_at,
            });
        }
        room.name = name;
        room.subject = subject;
        changes.push(Change::RoomChanged(key));
    }

    /// draft-atwood-mls-didwebvh-credential-01 §Reference Identifiers
    /// ("MUST alert the user if a contact's SCID changes"), bead
    /// mimid-1wgh.4.81.27, and bead mimid-4lp4.4: stores, in room `uri`, a
    /// notice of `kind` about `user`, its text `body` of the user's
    /// display name (or URI; "a member" for an empty `user`), sent by
    /// [`Sender::Agent`], keyed by `reference` ([`crate::notice`]), unless
    /// one is there already. An event the journal delivers again, or the
    /// same mismatch reported again at a later Commit, stores nothing
    /// more.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_notice(
        &self,
        agent: &Agent,
        uri: &str,
        user: &str,
        reference: MessageRef,
        kind: NoticeKind,
        changes: &mut Vec<Change>,
        body: impl FnOnce(&str) -> String,
    ) {
        let Some(room) = self.room_for(agent, uri, changes) else {
            return;
        };
        let mut state = self.state();
        if state.message_of_ref(&room, &reference).is_some() || state.is_deleted(&room, &reference)
        {
            return;
        }
        let name = if user.is_empty() {
            "a member".to_owned()
        } else {
            let person = self.person_for(&mut state, user, changes);
            state
                .people
                .get(&person)
                .and_then(|p| p.display_name.clone())
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| user.to_owned())
        };
        let at = now_ms();
        let mut random = [0u8; 16];
        random[6..].copy_from_slice(&reference);
        let key = self.mint();
        let seq = state.take_seq();
        state.insert_message(Message {
            key: key.clone(),
            room,
            seq,
            sender: Sender::Agent,
            mimi_id: None,
            aliases: Vec::new(),
            accepted_at: at,
            received_at: at,
            sender_msg_id: ulid::Ulid::from_parts(at, u128::from_be_bytes(random)).to_string(),
            body: body(&name),
            body_type: crate::content::BodyType::Plain,
            in_reply_to: None,
            in_reply_to_id: None,
            topic_id: None,
            attachments: Vec::new(),
            extensions: Vec::new(),
            reactions: Vec::new(),
            calls: Vec::new(),
            edit_history: Vec::new(),
            edited_at: None,
            deleted: None,
            kept_frank: None,
            sender_client: None,
            sender_trust: None,
            notice: Some(kind),
            withheld: None,
            expiry: Default::default(),
            read_at: None,
            read_disposition: None,
            delivery: Delivery::Delivered,
            delivery_receipts: BTreeMap::new(),
            ext: BTreeMap::new(),
        });
        changes.push(Change::MessageAdded(key));
    }

    /// Sets each person's `did` to the DID of their `did_webvh` leaves in
    /// the agent's active rooms (the head DID document's `id`, not the
    /// bare SCID), and clears it for a user seen only with BasicCredential
    /// leaves. A user absent from every room keeps what the record has.
    /// When the user's leaves present several DIDs, `changed` (a user and
    /// the SCID an [`Event::IdentityChanged`] reported) picks the DID with
    /// that SCID, so `did` changes when the identity notice goes out;
    /// otherwise the one the record has is kept, and failing that the
    /// first in order. The `did:key` entries of the same head DID
    /// document's `alsoKnownAs` are kept beside it in `did_keys`, in the
    /// log's document order (decision mimid-1wgh.97); they are display
    /// names and carry no MLS authority. Replacing or clearing a DID the
    /// record had sets `did_changed_at`, and so does binding one to a
    /// person who had one before (the record's `did_changed_at`, set when
    /// it was cleared, says so); a person's first binding does not
    /// (draft-atwood-jmap-chat-did-00 §DID changes; decision
    /// mimid-1wgh.289).
    pub(crate) fn refresh_dids(
        &self,
        agent: &Agent,
        changed: Option<(&str, Option<&str>)>,
        changes: &mut Vec<Change>,
    ) {
        // user -> (SCID, DID, did:key aliases) of its did_webvh leaves;
        // Basic-only users map to an empty list.
        let mut seen: BTreeMap<String, Vec<(String, String, Vec<String>)>> = BTreeMap::new();
        // The user's own, which goes to `State::own_did` and
        // `State::own_did_keys`.
        let mut mine: Vec<(String, String, Vec<String>)> = Vec::new();
        for (_, clients) in self.room_leaves(agent) {
            for client in clients.iter() {
                if client.user.is_empty() {
                    continue;
                }
                // The user's own leaves go to `own` rather than to a
                // person record of their own: a person record is a
                // contact, and the JMAP front end makes a ChatContact of
                // every one (bead mimid-i0id.16).
                let own = client.user == self.user;
                let entry = if own {
                    &mut mine
                } else {
                    seen.entry(client.user.clone()).or_default()
                };
                if let (Some(scid), Some(did)) = (&client.scid, &client.did)
                    && !entry.iter().any(|(_, d, _)| d == did)
                {
                    entry.push((scid.clone(), did.clone(), client.did_keys.clone()));
                }
            }
        }
        let mut state = self.state();
        // The user's own DID, under the same rule as everyone else's:
        // the one the record holds if their leaves still carry it, else
        // the first in order. Its aliases are those of the same leaf.
        mine.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        let kept = state
            .own_did
            .clone()
            .filter(|held| mine.iter().any(|(_, did, _)| did == held));
        let own_did = kept.or_else(|| mine.first().map(|(_, did, _)| did.clone()));
        state.own_did_keys = own_did
            .as_deref()
            .and_then(|did| mine.iter().find(|(_, d, _)| d == did))
            .map(|(_, _, keys)| keys.clone())
            .unwrap_or_default();
        state.own_did = own_did;
        for (user, mut dids) in seen {
            dids.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
            let key = self.person_for(&mut state, &user, changes);
            let Some(person) = state.people.get_mut(&key) else {
                continue;
            };
            let current = person.did.clone();
            let preferred = changed
                .filter(|(u, _)| *u == user)
                .and_then(|(_, scid)| scid)
                .and_then(|scid| dids.iter().find(|(s, _, _)| s == scid))
                .cloned();
            let kept = current
                .clone()
                .filter(|c| dids.iter().any(|(_, d, _)| d == c))
                .and_then(|c| dids.iter().find(|(_, d, _)| d == &c))
                .cloned();
            let chosen = preferred.or(kept).or_else(|| dids.first().cloned());
            let wanted = chosen.as_ref().map(|(_, did, _)| did.clone());
            let wanted_keys = chosen.map(|(_, _, keys)| keys).unwrap_or_default();
            if wanted == current && wanted_keys == person.did_keys {
                continue;
            }
            if wanted != current {
                // A person without a DID who has a `did_changed_at` lost
                // the one they had; a first binding leaves it absent.
                if current.is_some() || person.did_changed_at.is_some() {
                    person.did_changed_at = Some(now_ms());
                }
                person.did = wanted;
            }
            person.did_keys = wanted_keys;
            changes.push(Change::PersonChanged(key));
        }
    }

    /// Sets each person's [`crate::record::Person::clients`] to how many
    /// of that user's clients are leaves of the MLS group of a room this
    /// user shares with them, each client counted once however many such
    /// groups it is in: the reachability MONITOR reports and JMAP's
    /// `ChatContact.reachable` shows (docs/design/agent-frontends.md
    /// §7.39, decision mimid-1wgh.146). Then keeps a
    /// [`crate::record::Client`] record of every leaf's key, the user's
    /// own devices included, and stores the new-device notices
    /// (`record_clients`).
    ///
    /// Two differences from `refresh_dids`, which walks the same rooms
    /// and the same leaves. A user absent from every room is set to `0`
    /// rather than left as the record has it, because a contact who
    /// shares no group is unreachable and that is the whole fact; and
    /// this pass has no second call site on an [`Event`], because no
    /// event reports a leaf change for this device's own Commit on its
    /// first attempt (mimid-agent-core's `agent`, `if again`). The epoch
    /// gate in [`Store::sync`] is what makes this reliable instead: every
    /// leaf added or removed moves the room's epoch, and the gate's
    /// record of epochs starts empty, so the first sync of each process
    /// counts every record again and an `Option` that was never written
    /// is repaired.
    ///
    /// A change is published whenever the stored count moves, not only
    /// when it crosses zero: the feed names a record that changed
    /// ([`Change`]), and a front end that shows reachability reads the
    /// record as it is now.
    ///
    /// Leaves and person records come from two sources -- the MLS
    /// credential identity and the participant-list URI -- so both sides
    /// are compared in RFC 3986 normal form
    /// ([`mimid_agent_core::uri::normalized_uri`]). `refresh_dids`
    /// compares them raw, which bead mimid-1wgh.147 holds.
    pub(crate) fn refresh_clients(&self, agent: &Agent, changes: &mut Vec<Change>) {
        let me = normalized_uri(&self.user).into_owned();
        let leaves = self.room_leaves(agent);
        // Normalized user URI -> the signature keys of its leaves across
        // every shared room: a device in five shared rooms is one client,
        // not five (bead mimid-1wgh.151). The leaf index names a client
        // only within its group; the signature key names it everywhere
        // (docs/design/binary-live-stream.md §10).
        let mut counted: BTreeMap<String, BTreeSet<Vec<u8>>> = BTreeMap::new();
        for (_, clients) in &leaves {
            for client in clients.iter() {
                if client.user.is_empty() {
                    continue;
                }
                let user = normalized_uri(&client.user).into_owned();
                if user == me {
                    continue;
                }
                counted
                    .entry(user)
                    .or_default()
                    .insert(client.signature_key.clone());
            }
        }
        {
            let mut state = self.state();
            let keys: Vec<Key> = state.people.keys().cloned().collect();
            for key in keys {
                let Some(person) = state.people.get_mut(&key) else {
                    continue;
                };
                let wanted = counted
                    .get(normalized_uri(&person.user).as_ref())
                    .map_or(0, |devices| {
                        u32::try_from(devices.len()).unwrap_or(u32::MAX)
                    });
                if person.clients == Some(wanted) {
                    continue;
                }
                person.clients = Some(wanted);
                changes.push(Change::PersonChanged(key));
            }
        }
        self.record_clients(agent, &leaves, changes);
        self.check_self_room_leaves(agent, &leaves, changes);
    }

    /// Upserts a [`crate::record::Client`] for each key of `leaves` (the
    /// rooms' leaves as `room_leaves` read them, so no credential is
    /// decoded again), and stores the new-device notice for each key not
    /// seen before (docs/design/identity-trust.md §5.4; decision
    /// mimid-1wgh.209), once however many rooms it is a leaf in
    /// ([`crate::notice`] "Where a notice goes"):
    ///
    /// - for a contact who had a Client record before this pass, if the
    ///   key's binding is `basic`, `x509` or `x509Unverified`. A
    ///   `did_webvh` key of the pinned SCID is not announced: the
    ///   contact's own controller listed it, and the comparison code
    ///   covers it. One that breaks the pin has its identity notice;
    /// - for the user's own, whatever its binding, `did_webvh` included,
    ///   if the user had one before this pass: a provider can mint a
    ///   leaf for its own user as for anyone, and a controller key can
    ///   be stolen. It says how many devices of the user's are leaves
    ///   of this pass's rooms, this device included
    ///   (docs/design/self-room.md §8.2; decision mimid-1wgh.249);
    /// - never for this device's own key, nor for a person's first
    ///   devices, the ones seen in the pass that makes their first
    ///   record: there is nothing yet to differ from.
    ///
    /// A key's fingerprint costs
    /// [`mimid_agent_core::fingerprint::ITERATIONS`] SHA-512 rounds, so it
    /// is computed once, when the record is made or its user changes, and
    /// outside the records' lock.
    ///
    /// Limitations:
    ///
    /// - One record per key: a key presented for two users at once is
    ///   recorded for the first in room order.
    fn record_clients(
        &self,
        agent: &Agent,
        leaves: &[(String, Arc<[RoomClient]>)],
        changes: &mut Vec<Change>,
    ) {
        /// One key as this pass found it.
        struct Seen {
            user: String,
            signature_key: Vec<u8>,
            binding: SenderBinding,
            rooms: Vec<String>,
        }
        /// A notice due: its room, user, Client key, fingerprint, and
        /// whether the device is the user's own.
        struct Due {
            room: String,
            user: String,
            client: Key,
            fingerprint: Option<String>,
            own: bool,
        }

        let me = normalized_uri(&self.user).into_owned();
        let this_device = agent.signature_public_key().to_vec();
        let mut seen: BTreeMap<Key, Seen> = BTreeMap::new();
        for (room, clients) in leaves {
            for client in clients.iter() {
                if client.user.is_empty() {
                    continue;
                }
                let key = client_id(&client.signature_key).to_string();
                let entry = seen.entry(key).or_insert_with(|| Seen {
                    user: normalized_uri(&client.user).into_owned(),
                    signature_key: client.signature_key.clone(),
                    binding: client.binding.clone(),
                    rooms: Vec::new(),
                });
                if !entry.rooms.contains(room) {
                    entry.rooms.push(room.clone());
                }
            }
        }
        // Every key a room's leaves hold now.
        let current: BTreeSet<Key> = seen.keys().cloned().collect();
        // The keys whose record is new or names another user, with their
        // fingerprints, computed without the records' lock.
        let fresh: Vec<Key> = {
            let state = self.state();
            seen.iter()
                .filter(|(key, s)| state.clients.get(*key).is_none_or(|c| c.user != s.user))
                .map(|(key, _)| key.clone())
                .collect()
        };
        let fingerprints: BTreeMap<Key, Option<String>> = fresh
            .into_iter()
            .map(|key| {
                let s = &seen[&key];
                let digits = device_fingerprint(&s.signature_key, &s.user)
                    .ok()
                    .map(|half| half.digits().to_owned());
                (key, digits)
            })
            .collect();
        // How many devices the user has in this pass's rooms, this one
        // included (docs/design/self-room.md §8.2).
        let own_devices =
            u32::try_from(seen.values().filter(|s| s.user == me).count()).unwrap_or(u32::MAX);
        let now = now_ms();
        let mut due: Vec<Due> = Vec::new();
        {
            let mut state = self.state();
            // Whose devices the store knew before this pass.
            let known: BTreeSet<String> = state.clients.values().map(|c| c.user.clone()).collect();
            for (key, s) in seen {
                let Some(fingerprint) = fingerprints.get(&key) else {
                    let Some(record) = state.clients.get_mut(&key) else {
                        continue;
                    };
                    record.last_seen = now;
                    if record.binding != s.binding || record.left_at.is_some() {
                        record.binding = s.binding;
                        record.left_at = None;
                        changes.push(Change::ClientChanged(key));
                    }
                    continue;
                };
                let own = s.user == me;
                let announced = own
                    || matches!(
                        s.binding,
                        SenderBinding::Basic
                            | SenderBinding::X509 { .. }
                            | SenderBinding::X509Unverified { .. }
                    );
                if known.contains(&s.user) && announced && s.signature_key != this_device {
                    due.extend(s.rooms.iter().map(|room| Due {
                        room: room.clone(),
                        user: s.user.clone(),
                        client: key.clone(),
                        fingerprint: fingerprint.clone(),
                        own,
                    }));
                }
                let added = !state.clients.contains_key(&key);
                state.clients.insert(
                    key.clone(),
                    Client {
                        key: key.clone(),
                        user: s.user,
                        signature_key: crate::blobs::hex(&s.signature_key),
                        fingerprint: fingerprint.clone(),
                        binding: s.binding,
                        first_seen: now,
                        last_seen: now,
                        verified_at: None,
                        left_at: None,
                        ext: BTreeMap::new(),
                    },
                );
                changes.push(if added {
                    Change::ClientAdded(key)
                } else {
                    Change::ClientChanged(key)
                });
            }
            // A key no room's leaves hold now has left every room this
            // device is in (bead mimid-7n7n.10.9): kept, as every Client
            // is, but no longer one of its person's devices now.
            for (key, record) in &mut state.clients {
                if record.left_at.is_none() && !current.contains(key) {
                    record.left_at = Some(now);
                    changes.push(Change::ClientChanged(key.clone()));
                }
            }
        }
        for notice in due {
            let reference = new_device_notice_ref(&notice.user, &notice.client);
            let kind = NoticeKind::NewDevice {
                user: notice.user.clone(),
                client: notice.client,
                fingerprint: notice.fingerprint.clone(),
                devices: notice.own.then_some(own_devices),
            };
            // The user's own notice names no one, so it makes no person
            // record of the user.
            let named = if notice.own { "" } else { notice.user.as_str() };
            let (fingerprint, own) = (notice.fingerprint, notice.own);
            self.store_account_notice(
                Some((agent, &notice.room)),
                named,
                reference,
                kind,
                changes,
                |name| {
                    if own {
                        own_new_device_notice(fingerprint.as_deref(), own_devices)
                    } else {
                        new_device_notice(name, fingerprint.as_deref(), false)
                    }
                },
            );
        }
    }

    /// Stores a received message (draft-atwood-jmap-chat-mimi-00
    /// §Message Identifiers, §Senders, §Topics), or applies it to the
    /// message it replaces ([`replace`]). `sent_here`: this device sent
    /// it (`Event::Sent`), so it arrived when the hub accepted it; any
    /// other message arrives now (docs/design/agent-frontends.md §7.18).
    /// Its attachments ([`attachments::attachment_parts`]) are taken from
    /// `prefetched` when they were fetched before the round's second
    /// phase, and fetched now otherwise.
    #[tracing::instrument(
        level = "debug",
        name = "store_received",
        skip_all,
        fields(
            room_id = %received.room,
            msgid = tracing::field::Empty,
            sent_here = sent_here
        )
    )]
    async fn store_message(
        &self,
        agent: &mut Agent,
        received: ReceivedMessage,
        sent_here: bool,
        prefetched: (usize, &mut Prefetched),
        report: &mut SyncReport,
        changes: &mut Vec<Change>,
    ) {
        // The same `msgid` the sender's `store_send` carries, so one
        // message's path joins across the two agents (bead mimid-604m).
        let span = tracing::Span::current();
        if !span.is_disabled() {
            span.record("msgid", crate::blobs::hex(&received.message_id.0).as_str());
        }
        // The user blocks the sender, so nothing they send becomes a
        // record: draft-atwood-jmap-chat-00's `ChatContact.blocked`
        // drops their messages "including messages arriving in group
        // chats" (bead mimid-1wgh.155). Before everything below, so a
        // blocked sender cannot bring a hidden room back, edit or react
        // to what is here, or ring the user with a call signal.
        //
        // `sent_here` is never dropped: that is this device's own
        // message coming back through the fanout, and the user is not a
        // person record of their own.
        //
        // The message is still decrypted, applied to the group and
        // acknowledged, because MLS state is not the user's to skip; it
        // is the plaintext record that is not written. Nothing is sent
        // and the sender learns nothing. Room membership is untouched:
        // blocking is not leaving, and MIMI has no way to say it.
        if !sent_here && self.state().is_blocked(&received.sender) {
            report.blocked += 1;
            tracing::debug!(
                room_id = %received.room,
                "a message from a blocked person was not recorded"
            );
            return;
        }
        // A MIMI status report is not content to show: it is applied to
        // the messages it names, and no Message record is made for it
        // (draft-mahy-mimi-message-status-02 §3; decision
        // mimid-1wgh.11.11.4).
        if self.take_status_report(&received, sent_here, report, changes) {
            return;
        }
        // Bead mimid-2vcw, option B: a new message (not an edit, a
        // retraction or a reaction) in a one-to-one room hidden here,
        // newer than every message it held, brings the room back at once,
        // as a new record.
        if received.content.replaces.is_none()
            && received.reactions().is_none()
            && self
                .state()
                .reveal_hidden_room(&received.room, received.accepted_at)
        {
            tracing::debug!(room_id = %received.room, "a new message brings a hidden room back");
        }
        let Some(room) = self.room_for(agent, &received.room, changes) else {
            return;
        };
        let reference = message_ref(&received.message_id);
        {
            let mut state = self.state();
            if let Some(key) = state.message_of_ref(&room, &reference).cloned() {
                // This device's own message or edit, back from the hub:
                // its room URIs are met at its acceptance, so a delivery
                // of it again adds nothing (room-catalogue.md §3.2).
                if sent_here {
                    crate::catalogue::sight_links(
                        &mut state,
                        &received.room,
                        received.text.as_deref().unwrap_or_default(),
                        &received.content.nested_part,
                        &received.sender,
                        &key,
                        crate::catalogue::seconds(received.accepted_at),
                        changes,
                        &mut report.problems,
                    );
                }
                if self.settle(&mut state, &key, &received) {
                    changes.push(Change::MessageChanged(key));
                }
                return;
            }
            // A reaction of this device's that a queued take-back or
            // retraction took before this sync read it does not come back
            // now; if the hub refuses the change, its undo restores it
            // under its key (crate::queued; beads mimid-oxwl, mimid-fl60).
            if state.reaction_of_ref(&room, &reference).is_some()
                || state.is_deleted(&room, &reference)
                || (sent_here && state.reactions_kept_for_undo(&received.message_id))
            {
                return;
            }
        }
        // Call signalling is not content: it goes to the front ends as a
        // change, and no Message record is kept for it (bead
        // mimid-1wgh.114.5). Before the edit and reaction paths, which a
        // signal never takes.
        if let Some(signal) = mimid_agent_core::CallSignal::of_content(&received.content) {
            changes.push(Change::CallSignal {
                room,
                sender: received.sender.clone(),
                kind: signal.kind,
                sdp: signal.sdp,
            });
            report.signals += 1;
            return;
        }
        if let Some(replaces) = &received.content.replaces {
            let reaction = self
                .state()
                .reaction_of_ref(&room, &message_ref(replaces))
                .cloned();
            match reaction {
                Some(target) => {
                    self.apply_unreaction(&target, replaces, &received, report, changes);
                }
                None => {
                    self.apply_replacement(&room, replaces, &received, sent_here, report, changes)
                }
            }
            return;
        }
        if let Some(reactions) = received.reactions() {
            self.store_reactions(&room, reactions, &received, sent_here, report, changes);
            return;
        }
        // docs/design/agent-frontends.md §7.20, §7.22; decision
        // mimid-1wgh.2.19: the agent checks expiry sanity.
        let expiry = match crate::expiry::received(&received.content, now_ms()) {
            crate::expiry::Received::Expiry(expiry, problem) => {
                report
                    .problems
                    .extend(problem.map(|p| format!("{}: {p}", received.room)));
                expiry
            }
            crate::expiry::Received::Discard(why) => {
                // One line per window, however many a sender submits
                // (bead mimid-sami). The user is told of every one
                // regardless, through `report.problems` below.
                if let Some(suppressed) = Refusal::AgentMessageDiscarded.count() {
                    tracing::warn!(
                        name: "agent_message_discarded",
                        room_id = %received.room,
                        reason = %why,
                        suppressed,
                        "a received message was discarded"
                    );
                }
                report
                    .problems
                    .push(format!("{}: a message was discarded: {why}", received.room));
                return;
            }
        };
        // draft-atwood-jmap-chat-00 §Message `senderExpiresAt`: "Servers
        // MUST reject a `senderExpiresAt` value that is already in the past
        // at delivery time." Not stored; a delivery of it again finds it
        // past as well.
        if expiry.sender_expires_at.is_some_and(|at| at <= now_ms()) {
            report.skipped.push(format!(
                "{}: a message whose expiry had passed",
                received.room
            ));
            return;
        }
        // Read on another of the user's devices before it arrived here: at
        // or below the room's shared read mark, it is read on arrival
        // (docs/design/self-room.md §2.4; decision mimid-1wgh.225). A
        // burn-on-read message is not stored, so no front end shows it; a
        // delivery of it again is under the same mark.
        let read_on_arrival = (!sent_here && received.sender != self.user)
            .then(|| {
                self.read_mark_covers(&received.room, received.accepted_at, &received.message_id)
            })
            .flatten();
        if read_on_arrival.is_some() && expiry.burn_on_read {
            report.skipped.push(format!(
                "{}: a burn-on-read message read on another device",
                received.room
            ));
            return;
        }
        // Session parts are calls to join, never fetched (mimi-content-10
        // §5.10; docs/design/agent-frontends.md §7.24); attachment_parts()
        // leaves them out. The parts attachments_wanted read before this
        // phase.
        let hints = attachments::av_hints(&received.content);
        let parts = attachments::attachment_parts(&received);
        let media_reaction = received.media_reaction_parts();
        let calls = calls_of(&received, report);
        // A text past the receive limit is never cut, and not copied into
        // the record: the record keeps its size and the room gets one
        // notice (decision mimid-1wgh.381). agent-core already leaves
        // `withheld` set and the text unkept (bead mimid-hehk.308); the
        // length check also catches an entry journaled before it.
        let withheld = received.withheld.or_else(|| {
            received
                .text
                .as_ref()
                .map(String::len)
                .filter(|&len| len > crate::content::MAX_RECEIVED_TEXT_LEN)
                .map(|len| len as u64)
        });
        let text = match &received.text {
            Some(_) if withheld.is_some() => String::new(),
            Some(text) => text.clone(),
            None if withheld.is_some() => String::new(),
            None if !parts.is_empty() || !media_reaction.is_empty() || !calls.is_empty() => {
                String::new()
            }
            None => {
                report.skipped.push(format!(
                    "{}: neither text nor attachments nor a call",
                    received.room
                ));
                return;
            }
        };
        let (mut attachments, retry) = self
            .fetch_attachments(&received.room, &parts, &hints, prefetched, report)
            .await;
        let mut inline = self
            .store_inline_media(&received.room, &media_reaction, parts.len(), &hints, report)
            .await;
        attachments.append(&mut inline);
        let kept_frank = keep_reportable(&received, report);
        let content = &received.content;
        let (extensions, left_out) = crate::content::kept_extensions(&content.mimi_extensions);
        if left_out > 0 {
            report.problems.push(format!(
                "{}: {left_out} extensions of a message not kept: over {} octets",
                received.room,
                crate::content::MAX_KEPT_EXTENSION_LEN
            ));
        }
        let mut state = self.state();
        if received.sender != self.user {
            self.person_for(&mut state, &received.sender, changes);
        }
        // The sending device and what was known of it now, never
        // rewritten (docs/design/identity-trust.md §5.3; decision
        // mimid-1wgh.208). This device's own message carries neither.
        let (sender_client, sender_trust) = if sent_here {
            (None, None)
        } else {
            crate::action::identity::snapshot(
                &state,
                &received.sender,
                &received.sender_key,
                received.sender_binding.as_ref(),
            )
        };
        let in_reply_to = content.in_reply_to.as_ref().map(|id| {
            let target = message_ref(id);
            match state.message_of_ref(&room, &target) {
                Some(key) => Reply::Message(key.clone()),
                None => Reply::Reference(Octets(target)),
            }
        });
        let expiring = !expiry.is_none()
            || state
                .rooms
                .get(&room)
                .is_some_and(|r| r.message_expiry_seconds.is_some());
        let key = self.mint();
        let seq = state.take_seq();
        let received_at = if sent_here {
            received.accepted_at
        } else {
            now_ms()
        };
        // The room URIs in what is stored, met when it arrived
        // (room-catalogue.md §3.2; decision mimid-1wgh.305).
        crate::catalogue::sight_links(
            &mut state,
            &received.room,
            &text,
            &content.nested_part,
            &received.sender,
            &key,
            crate::catalogue::seconds(received_at),
            changes,
            &mut report.problems,
        );
        state.insert_message(Message {
            key: key.clone(),
            room: room.clone(),
            seq,
            sender: Sender::User(received.sender.clone()),
            mimi_id: Some(Octets(received.message_id.0)),
            aliases: Vec::new(),
            accepted_at: received.accepted_at,
            received_at,
            sender_msg_id: sender_msg_id(received.accepted_at, &received.message_id),
            body: text,
            body_type: crate::content::body_type(content),
            in_reply_to,
            in_reply_to_id: content.in_reply_to.map(|id| Octets(id.0)),
            topic_id: topic_id(&content.topic_id),
            attachments,
            extensions,
            reactions: Vec::new(),
            calls,
            edit_history: Vec::new(),
            edited_at: None,
            deleted: None,
            kept_frank,
            sender_client,
            sender_trust,
            notice: None,
            withheld,
            expiry,
            read_at: read_on_arrival,
            read_disposition: read_on_arrival.map(|_| "displayed".to_owned()),
            delivery: Delivery::Delivered,
            delivery_receipts: BTreeMap::new(),
            ext: BTreeMap::new(),
        });
        changes.push(Change::MessageAdded(key.clone()));
        if let Some(octets) = withheld {
            self.store_too_long_notice(
                &mut state,
                &room,
                &received.room,
                &key,
                &received.message_id,
                &received.sender,
                octets,
                false,
                changes,
            );
        }
        keep_for_retry(&mut state, &key, &received.room, retry, report);
        report.messages += 1;
        if expiring {
            drop(state);
            self.want_expiry();
        }
    }
}

impl Store {
    /// Keeps `reactions`, those of `received`, on the message of room
    /// `room` that its `inReplyTo` names (mimi-content-10 §5.3), keyed by
    /// the reaction message's `senderMsgId` ([`Reaction::key`]). A
    /// reaction to a message not stored here, or to one retracted, is
    /// listed in `report.skipped`, and one past the room's reaction
    /// limits in `report.problems`. Each keeps the reacting device's key
    /// and trust ([`Reaction::sender_client`],
    /// [`Reaction::sender_trust`]), neither when `sent_here`.
    ///
    /// The limits are [`MAX_REACTIONS_PER_SENDER`] per sender and
    /// [`reaction_caps`] for the message: its room's members times that
    /// per-sender cap, at most [`MAX_REACTIONS_PER_MESSAGE`], so one
    /// member cannot fill every other member's reactions (bead
    /// mimid-hehk.296).
    fn store_reactions(
        &self,
        room: &str,
        reactions: Vec<String>,
        received: &ReceivedMessage,
        sent_here: bool,
        report: &mut SyncReport,
        changes: &mut Vec<Change>,
    ) {
        let uri = &received.room;
        let Some(in_reply_to) = received.content.in_reply_to else {
            return;
        };
        let mut state = self.state();
        let Some(target) = state
            .message_of_ref(room, &message_ref(&in_reply_to))
            .cloned()
        else {
            report
                .skipped
                .push(format!("{uri}: a reaction to a message not stored here"));
            return;
        };
        // A retracted message holds no reactions, whenever the hub
        // accepted them (decisions mimid-1wgh.65, mimid-1wgh.347), so
        // every device ends with none whatever order it reads them in.
        // One read while this device's own retraction of the message is
        // still queued is kept: the hub may yet refuse the retraction,
        // and its undo restores the message with the reaction, as the
        // peers have it; if the hub takes it, the reaction goes then
        // (crate::queued).
        if state
            .messages
            .get(&target)
            .is_some_and(|m| m.deleted.is_some_and(|d| d.for_all))
            && !state.retraction_queued(&target)
        {
            report
                .skipped
                .push(format!("{uri}: a reaction to a retracted message"));
            return;
        }
        if received.sender != self.user {
            self.person_for(&mut state, &received.sender, changes);
        }
        let base = sender_msg_id(received.accepted_at, &received.message_id);
        // The reacting device and its trust, as a message's (bead
        // mimid-hehk.126; decision mimid-islt): a snapshot taken here,
        // never rewritten by verification or by the target's edits or
        // retractions.
        let (sender_client, sender_trust) = if sent_here {
            (None, None)
        } else {
            crate::action::identity::snapshot(
                &state,
                &received.sender,
                &received.sender_key,
                received.sender_binding.as_ref(),
            )
        };
        let mut added = false;
        let caps = reaction_caps(state.rooms.get(room));
        for (n, reaction) in reactions.into_iter().enumerate() {
            let (held, from_sender) = state.messages.get(&target).map_or((0, 0), |m| {
                (
                    m.reactions.len(),
                    m.reactions
                        .iter()
                        .filter(|r| r.sender == received.sender)
                        .count(),
                )
            });
            if !caps.admits(held, from_sender) {
                if from_sender >= caps.per_sender {
                    report.problems.push(format!(
                        "{uri}: a reaction past the first {} of one sender left out",
                        caps.per_sender
                    ));
                } else {
                    report.problems.push(format!(
                        "{uri}: a reaction past the first {} of a message left out",
                        caps.total
                    ));
                }
                break;
            }
            let key = if n == 0 {
                base.clone()
            } else {
                format!("{base}-{n}")
            };
            added |= state.add_reaction(
                &target,
                Reaction {
                    key,
                    sender: received.sender.clone(),
                    reaction,
                    mimi_id: Octets(received.message_id.0),
                    in_reply_to: Octets(in_reply_to.0),
                    accepted_at: received.accepted_at,
                    sender_client: sender_client.clone(),
                    sender_trust,
                },
            );
        }
        if added {
            changes.push(Change::MessageChanged(target));
            report.reactions += 1;
        }
    }

    /// Applies `received`, which replaces `replaces`, the message of
    /// reactions kept on message `target` (mimi-content-10 §5.7): with a
    /// NullPart body, from the reactions' sender, they are taken back;
    /// one from anyone else is refused (§9.3), and an edit of a reaction
    /// is listed in `report.skipped`.
    fn apply_unreaction(
        &self,
        target: &str,
        replaces: &MessageId,
        received: &ReceivedMessage,
        report: &mut SyncReport,
        changes: &mut Vec<Change>,
    ) {
        let uri = &received.room;
        if !matches!(received.content.nested_part.part, mimi_content::Part::Null) {
            report
                .skipped
                .push(format!("{uri}: an edit of a reaction is not applied"));
            return;
        }
        let reference = message_ref(replaces);
        let mut state = self.state();
        let sender = state.messages.get(target).and_then(|m| {
            m.reactions
                .iter()
                .find(|r| crate::convert::message_ref(&MessageId(r.mimi_id.0)) == reference)
                .map(|r| r.sender.clone())
        });
        if sender.as_deref() != Some(received.sender.as_str()) {
            report.problems.push(format!(
                "{uri}: refused taking back a reaction by {}, who did not send it",
                received.sender
            ));
            return;
        }
        state.remove_reactions(target, &reference);
        changes.push(Change::MessageChanged(target.to_owned()));
        report.reactions += 1;
    }
}

/// The most reactions one sender keeps on one message. INVENTED, NOT
/// FROM SPEC (bead mimid-hehk.296).
pub const MAX_REACTIONS_PER_SENDER: usize = 16;

/// The most reactions one message keeps, before its room's size is
/// known: the ceiling the per-room reaction cap applies. INVENTED, NOT
/// FROM SPEC.
pub const MAX_REACTIONS_PER_MESSAGE: usize = 1024;

/// A message's reaction limits (bead mimid-hehk.296): a small share for
/// each sender, and for the message the room's members times that share,
/// never more than the existing [`MAX_REACTIONS_PER_MESSAGE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReactionCaps {
    per_sender: usize,
    total: usize,
}

impl ReactionCaps {
    /// Whether a message holding `held` reactions, `from_sender` of them
    /// the new reaction's sender's, takes one more.
    fn admits(self, held: usize, from_sender: usize) -> bool {
        held < self.total && from_sender < self.per_sender
    }
}

/// The reaction limits for the message of `room`: [`MAX_REACTIONS_PER_SENDER`]
/// for each sender, and that times the room's members in all, at least
/// one member's share and at most [`MAX_REACTIONS_PER_MESSAGE`]. A room
/// without participants, or no room record, counts as one member, so the
/// per-sender limit still holds. Banned participants are not members
/// ([`Room::is_banned`]).
fn reaction_caps(room: Option<&Room>) -> ReactionCaps {
    let members = room.map_or(1, |room| {
        room.participants
            .iter()
            .filter(|p| !room.is_banned(p))
            .count()
            .max(1)
    });
    ReactionCaps {
        per_sender: MAX_REACTIONS_PER_SENDER,
        total: MAX_REACTIONS_PER_MESSAGE.min(members.saturating_mul(MAX_REACTIONS_PER_SENDER)),
    }
}

/// The calls to join of `received` ([`crate::content::call_of`]), at most
/// [`crate::content::MAX_CALLS_PER_MESSAGE`]; a session part that names
/// no call, and each past the limit, is a problem in `report`.
fn calls_of(received: &ReceivedMessage, report: &mut SyncReport) -> Vec<Call> {
    let mut calls = Vec::new();
    for part in received.session_parts() {
        match crate::content::call_of(part) {
            Some(_) if calls.len() >= crate::content::MAX_CALLS_PER_MESSAGE => {
                report.problems.push(format!(
                    "{}: a call past the first {} left out",
                    received.room,
                    crate::content::MAX_CALLS_PER_MESSAGE
                ));
            }
            Some(call) => calls.push(call),
            None => report.problems.push(format!(
                "{}: a session part that names no URL left out",
                received.room
            )),
        }
    }
    calls
}

/// What a report of `received` needs: its frank and content, or its
/// content alone if it has no frank (decisions mimid-1wgh.59,
/// mimid-1wgh.60). `None`, with a problem in `report`, if it cannot be
/// encoded.
pub(crate) fn keep_reportable(
    received: &ReceivedMessage,
    report: &mut SyncReport,
) -> Option<KeptFrank> {
    use mimid_agent_core::frank::{encode_abusive_message, encode_unverified_message};
    // A text past the receive limit is not kept whole, so a report
    // cannot carry the content as received and its frank would not
    // verify (bead mimid-hehk.308). The message is stored as a stub, and
    // a report of it is `ActionError::NotReportable`, as for any message
    // whose report was not kept.
    if received.withheld.is_some() {
        return None;
    }
    let (encoded, unverified) = match received.reported_message() {
        ReportedMessage::Franked(message) => (encode_abusive_message(&message), false),
        ReportedMessage::Unfranked(message) => (encode_unverified_message(&message), true),
        // ReportedMessage is #[non_exhaustive]; nothing else exists.
        _ => return None,
    };
    match encoded {
        Ok(bytes) => Some(KeptFrank {
            room: received.room.clone(),
            message: crate::blobs::hex(&bytes),
            unverified,
        }),
        // Not for a message that was decoded; kept as a problem, not an
        // error, since the message itself is stored.
        Err(e) => {
            report.problems.push(format!(
                "{}: a message was not kept for reports, so it cannot be reported: {}",
                received.room,
                with_causes(&e)
            ));
            None
        }
    }
}

/// Keeps `failed`, attachments of message `message` in room `room`, each
/// with the server's `retryAfter` if it gave one, for retry. The most
/// kept is [`crate::retry::max_pending`] for the rooms the user is in;
/// past it a failed fetch of a room holding fewer entries than another
/// takes the newest entry of the room holding the most, and one of a
/// room holding the most is given up, as it is in a single room (bead
/// mimid-hehk.296).
fn keep_for_retry(
    state: &mut State,
    message: &str,
    room: &str,
    failed: Vec<(u32, ExternalPart, attachments::AttachmentHints, Option<u64>)>,
    report: &mut SyncReport,
) {
    for (number, part, hints, retry_after) in failed {
        let mut entry = crate::retry::PendingAttachment::new(
            message.to_owned(),
            room.to_owned(),
            number,
            &part,
        );
        hints.apply_to_pending(&mut entry);
        entry.next_try = crate::retry::now_secs()
            .saturating_add(crate::retry::delay_after(entry.attempts, retry_after));
        if !admit_pending(state, entry) {
            report.problems.push(format!(
                "{room}: attachment {number} left out: too many attachments waiting for retry"
            ));
        }
    }
}

/// Puts `entry` on the pending list if the room-fair limit allows, and
/// says whether it did (bead mimid-hehk.296). At the limit, a new entry
/// of a room that is not holding the most replaces the newest entry of
/// the room holding the most, so one room cannot make another's failed
/// fetch be given up. An entry of a room holding the most is given up
/// instead: with one room that is exactly the old behaviour, and with
/// several it leaves the other rooms their share.
fn admit_pending(state: &mut State, entry: crate::retry::PendingAttachment) -> bool {
    let rooms = state.joined_room_uris().len().max(1);
    let cap = crate::retry::max_pending(rooms);
    while state.pending_attachments.len() >= cap {
        let counts: BTreeMap<&str, usize> =
            state
                .pending_attachments
                .iter()
                .fold(BTreeMap::new(), |mut counts, pending| {
                    *counts.entry(pending.room.as_str()).or_insert(0) += 1;
                    counts
                });
        let Some(most) = counts.values().copied().max() else {
            break;
        };
        let target_is_most = counts.get(entry.room.as_str()).copied() == Some(most);
        if target_is_most && state.pending_attachments.len() <= cap {
            return false;
        }
        let victim = if target_is_most {
            entry.room.clone()
        } else {
            counts
                .iter()
                .find(|(_, count)| **count == most)
                .map(|(room, _)| (*room).to_owned())
                .unwrap_or_else(|| entry.room.clone())
        };
        // The newest entry is the last one added, so the oldest retry
        // progress of that room is the last to go.
        let Some(index) = state
            .pending_attachments
            .iter()
            .rposition(|pending| pending.room == victim)
        else {
            break;
        };
        state.pending_attachments.remove(index);
    }
    state.pending_attachments.push(entry);
    true
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;

    /// A daemon runs `sync` in a spawned task, which needs a `Send` future:
    /// holding `&Agent` or the state lock across an await does not give
    /// one. A compile-time check.
    #[test]
    fn the_sync_future_is_send() {
        fn sync_of(
            store: &Store,
        ) -> impl Future<Output = Result<SyncReport, SyncError>> + Send + '_ {
            store.sync()
        }
        let _ = sync_of;
    }

    fn consent(user: &str, room: Option<&str>, verdict: ConsentVerdict) -> ScopedConsent {
        (user.to_owned(), room.map(str::to_owned), verdict)
    }

    /// FromAllowed uses the server's order: the exact room's decision
    /// before the any-room one, a grant allowing and a revoke refusing.
    /// An invite without a room URI has only the any-room decision, and
    /// a decision for another room does not match (decision
    /// mimid-1wgh.369).
    #[test]
    fn from_allowed_uses_the_exact_room_decision_before_any_room() {
        let one = "mimi://a.example/r/one";
        let two = "mimi://a.example/r/two";
        let decisions = [
            // An exact revoke beats an any-room grant; the any-room grant
            // still covers other rooms and an invite with no room.
            consent("mimi://a.example/u/alice", None, ConsentVerdict::Grant),
            consent(
                "mimi://a.example/u/alice",
                Some(one),
                ConsentVerdict::Revoke,
            ),
            // An exact grant beats an any-room revoke, but only there.
            consent("mimi://b.example/u/bob", None, ConsentVerdict::Revoke),
            consent("mimi://b.example/u/bob", Some(one), ConsentVerdict::Grant),
            // A grant only for another room is not an any-room grant.
            consent("mimi://c.example/u/carol", Some(one), ConsentVerdict::Grant),
        ];
        assert!(!from_allowed(
            &decisions,
            "mimi://a.example/u/alice",
            Some(one)
        ));
        assert!(from_allowed(
            &decisions,
            "mimi://a.example/u/alice",
            Some(two)
        ));
        assert!(from_allowed(&decisions, "mimi://a.example/u/alice", None));
        assert!(from_allowed(
            &decisions,
            "mimi://b.example/u/bob",
            Some(one)
        ));
        assert!(!from_allowed(
            &decisions,
            "mimi://b.example/u/bob",
            Some(two)
        ));
        assert!(!from_allowed(&decisions, "mimi://b.example/u/bob", None));
        assert!(from_allowed(
            &decisions,
            "mimi://c.example/u/carol",
            Some(one)
        ));
        assert!(!from_allowed(
            &decisions,
            "mimi://c.example/u/carol",
            Some(two)
        ));
        assert!(!from_allowed(&decisions, "mimi://c.example/u/carol", None));
        assert!(!from_allowed(
            &decisions,
            "mimi://d.example/u/dave",
            Some(one)
        ));
    }

    /// URIs compare in RFC 3986 normal form (decision mimid-1wgh.369).
    #[test]
    fn from_allowed_normalizes_user_and_room_uris() {
        let decisions = [
            consent("mimi://a.example/u/alice", None, ConsentVerdict::Grant),
            consent(
                "mimi://b.example/u/bob",
                Some("mimi://a.example/r/one"),
                ConsentVerdict::Grant,
            ),
        ];
        assert!(from_allowed(
            &decisions,
            "MIMI://A.EXAMPLE/u/alice",
            Some("mimi://a.example/r/two")
        ));
        assert!(from_allowed(
            &decisions,
            "mimi://b.example/u/%62%6F%62",
            Some("MIMI://A.EXAMPLE/r/%6Fne")
        ));
        assert!(!from_allowed(
            &decisions,
            "mimi://b.example/u/bob",
            Some("mimi://a.example/r/two")
        ));
    }

    fn room(key: &str, uri: &str, participants: &[&str]) -> Room {
        serde_json::from_value(serde_json::json!({
            "key": key,
            "uri": uri,
            "status": "active",
            "participants": participants
                .iter()
                .map(|user| serde_json::json!({"user": user}))
                .collect::<Vec<_>>(),
        }))
        .unwrap()
    }

    fn retry_part() -> ExternalPart {
        ExternalPart {
            content_type: "text/plain".to_owned(),
            url: "https://a.example/assets/x".to_owned(),
            expires: 0,
            size: 1,
            enc_alg: 1,
            key: vec![0x11; 16],
            nonce: vec![0x22; 12],
            aad: Vec::new(),
            hash_alg: 1,
            content_hash: vec![0x33; 32],
            description: String::new(),
            filename: "x.txt".to_owned(),
        }
    }

    /// Adds one failed attachment of `message` in `room`, returning
    /// whether it was kept.
    fn fails(state: &mut State, room: &str, message: &str, report: &mut SyncReport) -> bool {
        keep_for_retry(
            state,
            message,
            room,
            vec![(
                1,
                retry_part(),
                attachments::AttachmentHints::default(),
                None,
            )],
            report,
        );
        state
            .pending_attachments
            .iter()
            .any(|pending| pending.message == message)
    }

    /// Bead mimid-hehk.296 (regression): one room's failed attachments
    /// filled the one list of 256, so a second room's first failed fetch
    /// was given up at once. The list is now fair: the second room's
    /// fetch is kept by dropping the newest entry of the room holding
    /// the most, and the total stays at the limit.
    #[test]
    fn one_rooms_retries_do_not_give_up_another_rooms_fetch() {
        let mut state = State::new("mimi://a.example/u/me");
        state.insert_room(room("R1", "mimi://a.example/r/one", &["a", "b"]));
        state.insert_room(room("R2", "mimi://a.example/r/two", &["a", "c"]));
        let mut report = SyncReport::default();
        for n in 0..crate::retry::MAX_PENDING {
            assert!(fails(
                &mut state,
                "mimi://a.example/r/one",
                &format!("A{n}"),
                &mut report
            ));
        }
        assert_eq!(state.pending_attachments.len(), 256);
        assert!(report.problems.is_empty(), "{:?}", report.problems);

        assert!(fails(
            &mut state,
            "mimi://a.example/r/two",
            "B0",
            &mut report
        ));
        let in_room = |state: &State, room: &str| {
            state
                .pending_attachments
                .iter()
                .filter(|p| p.room == room)
                .count()
        };
        assert_eq!(in_room(&state, "mimi://a.example/r/one"), 255);
        assert_eq!(in_room(&state, "mimi://a.example/r/two"), 1);
        assert_eq!(state.pending_attachments.len(), 256);
        // The newest of the largest room went, not the new room's.
        assert!(
            !state
                .pending_attachments
                .iter()
                .any(|p| p.message == "A255"),
            "the newest entry of room one is dropped"
        );
        assert!(
            state.pending_attachments.iter().any(|p| p.message == "B0"),
            "the other room's fetch is kept"
        );
        assert!(report.problems.is_empty(), "{:?}", report.problems);

        // Room two's own flood is held to its fair share; room one keeps
        // the rest, and the total never passes the limit.
        for n in 1..4 * crate::retry::MAX_PENDING {
            fails(
                &mut state,
                "mimi://a.example/r/two",
                &format!("B{n}"),
                &mut report,
            );
        }
        assert_eq!(state.pending_attachments.len(), 256);
        assert_eq!(in_room(&state, "mimi://a.example/r/one"), 128);
        assert_eq!(in_room(&state, "mimi://a.example/r/two"), 128);
    }

    /// Bead mimid-hehk.296: with one room the cap and the old behaviour
    /// are exactly what they were: a failed fetch past 256 is given up,
    /// and no entry already waiting is dropped.
    #[test]
    fn a_single_rooms_retries_keep_the_old_limit_and_entries() {
        let mut state = State::new("mimi://a.example/u/me");
        state.insert_room(room("R1", "mimi://a.example/r/one", &["a", "b"]));
        let mut report = SyncReport::default();
        for n in 0..crate::retry::MAX_PENDING {
            assert!(fails(
                &mut state,
                "mimi://a.example/r/one",
                &format!("A{n}"),
                &mut report
            ));
        }
        let before: Vec<String> = state
            .pending_attachments
            .iter()
            .map(|p| p.message.clone())
            .collect();
        assert!(!fails(
            &mut state,
            "mimi://a.example/r/one",
            "A256",
            &mut report
        ));
        let after: Vec<String> = state
            .pending_attachments
            .iter()
            .map(|p| p.message.clone())
            .collect();
        assert_eq!(after, before, "no waiting entry was dropped");
        assert_eq!(state.pending_attachments.len(), crate::retry::MAX_PENDING);
        assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
    }

    /// Bead mimid-hehk.296: the reaction limits are a small cap per
    /// sender and a total of the room's members times it, with the old
    /// total as the ceiling for a large room.
    #[test]
    fn a_senders_reactions_do_not_fill_the_rooms_limit() {
        let two = reaction_caps(Some(&room(
            "R1",
            "mimi://a.example/r/one",
            &["mimi://a.example/u/a", "mimi://a.example/u/b"],
        )));
        assert_eq!(two.per_sender, MAX_REACTIONS_PER_SENDER);
        assert_eq!(two.total, 2 * MAX_REACTIONS_PER_SENDER);

        // Sender A fills their cap; sender B's first reaction still fits.
        let (held, from_a) = (MAX_REACTIONS_PER_SENDER, MAX_REACTIONS_PER_SENDER);
        assert!(!two.admits(held, from_a), "A is at their own cap");
        assert!(two.admits(held, 0), "B is not");
        let held = held + 1;
        assert!(!two.admits(two.total, 0), "the total is bounded");
        assert_eq!(held, MAX_REACTIONS_PER_SENDER + 1);

        // A large room is held to the existing total, where that is
        // tighter, and a room with no participants still has one share.
        assert_eq!(
            reaction_caps(Some(&room(
                "R2",
                "mimi://a.example/r/two",
                &vec!["mimi://a.example/u/member"; 1024],
            )))
            .total,
            MAX_REACTIONS_PER_MESSAGE
        );
        assert_eq!(reaction_caps(None).total, MAX_REACTIONS_PER_SENDER);
        assert_eq!(
            reaction_caps(Some(&room("R3", "mimi://a.example/r/three", &[]))).total,
            MAX_REACTIONS_PER_SENDER
        );
    }

    /// The computed retry shares keep one room's limit and divide the
    /// same total among the user's rooms.
    #[test]
    fn retry_shares_are_computed_from_the_users_rooms() {
        assert_eq!(crate::retry::per_room(1), crate::retry::MAX_PENDING);
        assert_eq!(crate::retry::max_pending(1), crate::retry::MAX_PENDING);
        assert_eq!(crate::retry::per_room(2), crate::retry::MAX_PENDING / 2);
        assert_eq!(crate::retry::max_pending(2), crate::retry::MAX_PENDING);
        assert_eq!(crate::retry::per_room(3), 86);
        assert_eq!(crate::retry::max_pending(3), crate::retry::MAX_PENDING);
        assert_eq!(crate::retry::per_room(10_000), 1);
        assert_eq!(crate::retry::max_pending(10_000), crate::retry::MAX_PENDING);
        assert_eq!(crate::retry::max_pending(0), crate::retry::MAX_PENDING);
    }
}
