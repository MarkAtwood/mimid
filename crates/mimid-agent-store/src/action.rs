//! The user's own actions (docs/design/agent-frontends.md §2, "The change
//! feed"; §3 step 5): every write a front end makes is a [`Store`] method
//! that takes store keys and user URIs, makes the agent call if the
//! action means something in MIMI, and writes the result into the
//! records. A front end translates its own names to keys and URIs, calls
//! the method, shows the record it gets back, and then saves
//! ([`Store::save`]). The methods do not save by themselves, so that the
//! record and what the calling front end shows of it are saved together.
//! Each records what it changed ([`crate::Change`]); the save publishes
//! it to every front end ([`crate::Frontend`], [`Store::subscribe`]), so
//! the others learn of the write. A method the agent acts on also wakes
//! the sync loop ([`Store::sync_wanted`]).
//!
//! | Action | Method | Agent |
//! |---|---|---|
//! | Host a room and invite | [`Store::create_room`], [`Store::create_room_with`] | `host_room`, `invite` |
//! | Start a call | [`Store::start_call`] | `host_room` (`HostOptions::call_in`), `invite` |
//! | A call's media key | [`Store::media_secret`] | `media_secret` |
//! | Call signalling | [`Store::send_call_signal`] | `send_call_signal` |
//! | One-to-one rooms | [`Store::open_direct`], [`Store::direct_room`] | `host_room` (`HostOptions::direct`), `invite` |
//! | Invite, remove, change roles, leave | [`Store::change_members`] | `invite`, `remove`, `change_role`, `leave` |
//! | Give any role the room defines | [`Store::change_role`] | `change_role` |
//! | Leave a room | [`Store::leave`] | `leave` |
//! | Set a room's subject | [`Store::set_subject`] | `set_room_subject` |
//! | Set a room's access | [`Store::set_room_access`] | `set_room_access` |
//! | Delete a room here, with its messages | [`Store::forget_room`], [`Store::delete_blobs`] | none |
//! | Send, reply | [`Store::send`], [`Store::send_with`], [`Store::send_message`] | `send_message`, `send_message_with` |
//! | Disappearing messages | [`Store::mark_read`], [`Store::set_message_expiry`], [`Store::expire_due`] | none |
//! | Edit, retract | [`Store::edit`], [`Store::retract`] | `send_edit`, `send_retraction` |
//! | React, take back | [`Store::react`], [`Store::unreact`] | `send_reaction`, `send_unreaction` |
//! | Delete here | [`Store::mark_deleted`], [`Store::delete_message`] | none |
//! | Ban, unban, kick | [`Store::ban`], [`Store::unban`], [`Store::kick`] | `ban`, `unban`, `kick` |
//! | A ban's reason and expiry | [`Store::set_ban_terms`] | none |
//! | Report | [`Store::report`] | `report_abuse` |
//! | People | [`Store::add_person`], [`Store::rename_person`], [`Store::forget_person`] | none |
//! | Read positions | [`Store::set_read_position`], [`Store::forget_read_position`] | none |
//! | Consent and invites | [`Store::allow`], [`Store::deny`], [`Store::accept_invite`] | `allow`, `deny`, `join` |
//! | Devices | [`Store::devices`], [`Store::forget_device`] | `devices`, `forget_device` |
//! | Rejoin a group out of sync or behind a gap | [`Store::resync`] | `resync` |
//! | A room's epoch and epoch authenticator | [`Store::epoch`] | `epoch`, `epoch_authenticator` |
//! | Take the configured did:webvh log now | [`Store::refresh_did_webvh`] | `refresh_did_webvh_log` |
//! | Count and publish KeyPackages | [`Store::count_key_packages`], [`Store::publish_key_packages`] | `apply_key_package_list`, `mint_key_packages`, `record_published` |
//!
//! A method that makes a record takes its key: [`Store::new_key`], or a
//! front end's own id of the same form (a JMAP write keeps its JMAP id).
//!
//! # Limitations
//!
//! - A write method makes no person records. The people a write names
//!   (an invited user, say) get one at the next [`Store::sync`] that sees
//!   them in a room, as before the store.
//! - A reaction is one emoji sequence per message; several at once
//!   (mimi-content-10 Appendix B.2) are received, not sent.
//! - A send whose outcome is unknown (the provider could not be reached,
//!   or its answer was lost), or that waits in the agent's outbox behind
//!   an earlier one of its room (bead mimid-hehk.314), is not a failure
//!   (bead mimid-7n7n.19):
//!   [`Store::send_message`] and [`Store::send_call`] record it as
//!   [`Delivery::Pending`], and the sync that sends it settles that
//!   record.
//! - The other writes that send are not failures then either (bead
//!   mimid-7n7n.26); each returns [`Outcome::Queued`]. An edit, a
//!   reaction, its take-back and a retraction are applied to the record
//!   at once, at the time they were queued, as the user made them, and
//!   are not marked pending: [`Delivery`] is the first version's. The
//!   sync that sends one skips its `Event::Sent` as already recorded, so
//!   the record keeps the queued time, not the hub's. A Commit or
//!   proposals (an invite, a removal, a role or subject change, a kick,
//!   a leave) change the records when the sync reads them back, as for
//!   one an earlier attempt left; a ban is recorded and an unban's
//!   record removed at once, as when accepted. If the hub refuses one
//!   when the agent sends it again, the agent's notice says so; an edit,
//!   reaction, take-back or retraction is then undone on the record, with
//!   a notice of the store's, and an unban's record comes back as it was
//!   ([`crate::queued`]; bead mimid-7n7n.30). A refused Commit of another
//!   kind changes no record, as none was changed for it.
//! - A room made with an invite the agent queued ([`Store::create_room`],
//!   [`Store::start_call`], [`Store::open_direct`]) is recorded without
//!   the invitee, who is added when the sync reads the Commit back (bead
//!   mimid-hehk.65); the invites after it are not made, and the call says
//!   who was not invited. A one-to-one room so made is found again by
//!   [`Store::open_direct`] from the users its waiting Commit adds, read
//!   from the pending Commit in the group's store, so a restart does not
//!   lose it (bead mimid-hehk.257).
//! - An invite whose target has not consented is not a failure: it
//!   returns [`Outcome::ConsentRequested`] (or
//!   [`Outcome::ConsentRequestedBatch`] for a batch), after making the
//!   room-scoped request, and the user retries after the target answers.
//!   The invite is not replayed automatically (decision mimid-1wgh.369).
//! - Each method locks the agent for its own calls only; a front end that
//!   needs several in a row ([`Store::change_members`]) gets them under
//!   one lock, as [`Store::open_direct`] holds it over its look for the
//!   room and the hosting of a new one.

use std::collections::{BTreeMap, BTreeSet};

use mimid_agent_core::frank::{decode_abusive_message, decode_unverified_message};
use mimid_agent_core::{
    AbuseType, AgentError, Declined, HostOptions, InviteOutcome, MediaSecret, Notice,
    OutgoingAttachment, ReportOutcome, ReportedMessage, RoomStatus, with_causes,
};
use sha2::{Digest, Sha256};

use crate::blobs::{BlobError, MIN_UNREFERENCED_AGE, hex};
use crate::change::Change;
use crate::content::BodyType;
use crate::convert::{message_ref, sender_msg_id};
use crate::queued::{Content, QueuedChange, Undo};
use crate::record::{
    Attachment, Ban, Call, Deletion, Delivery, Key, Message, MessageExpiry, Octets, Person,
    Reaction, ReadPosition, Reply, Room, RoomStatus as Status, Sender, is_moderation,
};
use crate::self_state::codec::{Block, Contact, Op};
use crate::state::RemovedRoom;
use crate::store::{Store, StoreIo, blobs_of, offload};
use crate::sync::{MAX_ALIASES, RoomRoles, now_ms};

pub mod identity;

pub use identity::{Code, Comparison, Confirm, Refusal, Verification};

/// What a send of a message came to: accepted by the hub, or queued in
/// the agent's outbox with its outcome unknown (bead mimid-7n7n.19).
struct Sending {
    message_id: mimi_content::MessageId,
    /// The hub's acceptance time; for a queued message, when it was
    /// queued.
    accepted_at: u64,
    delivery: Delivery,
}

impl Sending {
    /// The outcome of an agent send: a queued message
    /// ([`AgentError::Queued`]) is not an error, as the agent sends it
    /// again; every other error is.
    fn of(sent: Result<mimid_agent_core::Sent, AgentError>) -> Result<Self, ActionError> {
        match sent {
            Ok(sent) => Ok(Self {
                message_id: sent.message_id,
                accepted_at: sent.accepted_at,
                delivery: Delivery::Delivered,
            }),
            Err(AgentError::Queued { message_id, cause }) => {
                // A provider's answer text may carry control characters:
                // record it as an escaped string value.
                let reason = with_causes(cause.as_ref());
                tracing::info!(
                    name: "store_send_queued",
                    reason = reason.as_str(),
                    "a message is queued until the provider can be reached"
                );
                Ok(Self {
                    message_id,
                    accepted_at: now_ms(),
                    delivery: Delivery::Pending,
                })
            }
            Err(e) => Err(e.into()),
        }
    }
}

impl Sending {
    /// Keeps a queued change of message `key` with what `undo` makes to
    /// undo it, for the sync that reads the hub's answer to it (bead
    /// mimid-7n7n.30; [`crate::queued`]); nothing for one accepted.
    fn keep(&self, state: &mut crate::State, key: &str, undo: impl FnOnce() -> Undo) {
        if self.delivery == Delivery::Pending {
            state.queue_change(QueuedChange {
                mimi_id: Octets(self.message_id.0),
                message: key.to_owned(),
                undo: undo(),
            });
        }
    }

    /// Whether it was accepted or queued.
    fn outcome(&self) -> Outcome {
        if self.delivery == Delivery::Pending {
            Outcome::Queued
        } else {
            Outcome::Accepted
        }
    }
}

/// One user's invite whose consent request is pending (decision
/// mimid-1wgh.369), as [`Outcome::ConsentRequestedBatch`] carries it for
/// a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingConsent {
    /// The invited user.
    pub user: String,
    /// The room whose invite needs their consent.
    pub room: String,
    /// Whether the request was already pending before this invite.
    pub already_pending: bool,
}

impl PendingConsent {
    /// The pending invite of `user` to `room`.
    #[must_use]
    pub fn new(user: String, room: String, already_pending: bool) -> Self {
        Self {
            user,
            room,
            already_pending,
        }
    }
}

/// What a write that sends to the room came to, when it was not refused
/// (bead mimid-7n7n.26): an edit, a reaction or its take-back, a
/// retraction, a membership, role or subject change, a ban, an unban, a
/// kick or a leave.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The hub accepted it, or there was nothing to send.
    Accepted,
    /// The provider could not be reached, its answer was lost, or an
    /// earlier send of its room waits (bead mimid-hehk.314): the agent
    /// keeps it in its outbox and sends the same bytes at a later sync. It is not a failure, and making it again would make it
    /// twice. A front end says it is queued.
    Queued,
    /// KeyMaterial was refused for want of this user's consent, and a
    /// room-scoped request is pending (decision mimid-1wgh.369). It is
    /// not a failure: retry after the user answers; the invite is not
    /// replayed automatically.
    ConsentRequested {
        /// The invited user.
        user: String,
        /// The room the request is for.
        room: String,
        /// Whether a request was already pending before this invite.
        already_pending: bool,
    },
    /// A batch's pending consent requests, in invite order, when more
    /// than one invite asked (decision mimid-1wgh.369). The front-end
    /// protocol carries these as `pendingConsents`.
    ConsentRequestedBatch {
        /// The users whose invites wait for consent.
        pending: Vec<PendingConsent>,
    },
}

impl Outcome {
    /// The more consequential of two outcomes: `Queued` before
    /// `ConsentRequested` before `Accepted`; two consent requests become
    /// a batch (decision mimid-1wgh.369).
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        use Outcome::*;
        match (self, other) {
            (Queued, _) | (_, Queued) => Queued,
            (Accepted, other) => other,
            (this, Accepted) => this,
            (
                ConsentRequested {
                    user,
                    room,
                    already_pending,
                },
                ConsentRequested {
                    user: other_user,
                    room: other_room,
                    already_pending: other_pending,
                },
            ) => ConsentRequestedBatch {
                pending: vec![
                    PendingConsent::new(user, room, already_pending),
                    PendingConsent::new(other_user, other_room, other_pending),
                ],
            },
            (
                ConsentRequested {
                    user,
                    room,
                    already_pending,
                },
                ConsentRequestedBatch { mut pending },
            ) => {
                pending.insert(0, PendingConsent::new(user, room, already_pending));
                ConsentRequestedBatch { pending }
            }
            (
                ConsentRequestedBatch { mut pending },
                ConsentRequested {
                    user,
                    room,
                    already_pending,
                },
            ) => {
                pending.push(PendingConsent::new(user, room, already_pending));
                ConsentRequestedBatch { pending }
            }
            (
                ConsentRequestedBatch { mut pending },
                ConsentRequestedBatch { pending: mut more },
            ) => {
                pending.append(&mut more);
                ConsentRequestedBatch { pending }
            }
        }
    }
}

/// Who may find and join a room [`Store::create_room_with`] makes
/// (docs/design/room-catalogue.md §7; decision mimid-1wgh.320): two
/// flags, all four combinations allowed. A front end that offers
/// `public` sets both. The default is neither, a room as
/// [`Store::create_room`] makes it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoomAccess {
    /// room-policy-04 §5 `base_room_policy.discoverable`
    /// ([`HostOptions::discoverable`]).
    pub discoverable: bool,
    /// room-policy-04 §8.1.1 `canOpenJoin` on role 0
    /// ([`HostOptions::open_join`]).
    pub open_join: bool,
}

/// A queued change, logged as such (the provider's answer and room may
/// carry control characters).
fn queued(what: String, cause: Box<AgentError>) -> Outcome {
    let reason = with_causes(cause.as_ref());
    tracing::info!(
        name: "store_update_queued",
        operation = what.as_str(),
        reason = reason.as_str(),
        "a change is queued until the provider can be reached"
    );
    Outcome::Queued
}

/// The outcome of an agent call that sends a Commit or proposals: one
/// left queued (`AgentError::UpdateQueued`) is not an error, as the agent
/// sends it again; every other error is.
fn update_outcome(result: Result<(), AgentError>) -> Result<Outcome, AgentError> {
    match result {
        Ok(()) => Ok(Outcome::Accepted),
        Err(AgentError::UpdateQueued { what, cause }) => Ok(queued(what, cause)),
        Err(e) => Err(e),
    }
}

/// The outcome of an invite: a consent request is not an error
/// (decision mimid-1wgh.369).
fn invite_outcome(result: Result<InviteOutcome, AgentError>) -> Result<Outcome, ActionError> {
    match result {
        Ok(InviteOutcome::Invited { .. }) => Ok(Outcome::Accepted),
        Ok(InviteOutcome::ConsentRequested {
            user,
            room,
            already_pending,
        }) => Ok(Outcome::ConsentRequested {
            user,
            room,
            already_pending,
        }),
        Err(AgentError::UpdateQueued { what, cause }) => Ok(queued(what, cause)),
        Err(e) => Err(e.into()),
        // A future non-exhaustive variant this build does not know.
        Ok(_) => Ok(Outcome::Accepted),
    }
}

/// Fails, when a change of [`Store::change_members`] was queued
/// (`outcome`), before the next change in `uri`: its Commit could not go
/// until the queued one has (bead mimid-hehk.90), and an invite would
/// first use up one of the invitee's KeyPackages.
fn after_queued(outcome: &Outcome, uri: &str) -> Result<(), ActionError> {
    if matches!(outcome, Outcome::Queued) {
        return Err(ActionError::Agent(AgentError::Invalid(format!(
            "a change to {uri} is queued until the provider can be reached; the changes after \
             it were not made"
        ))));
    }
    Ok(())
}

/// Why a write was not made. Nothing was sent, except where a variant
/// says otherwise.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ActionError {
    /// The agent failed or refused: the hub's or the room's refusal, a
    /// room it is not in, a value it does not take, or the network.
    #[error(transparent)]
    Agent(#[from] AgentError),
    /// The store holds no room of this key.
    #[error("no room {0}")]
    NoSuchRoom(Key),
    /// The store holds no message of this key.
    #[error("no message {0}")]
    NoSuchMessage(Key),
    /// A role change to `role` in a room with no role that qualifies for
    /// it (see [`Role`]; decision mimid-1wgh.203 part 3), for
    /// `reason`. Nothing is sent.
    #[error("{}", reason.text(*role))]
    NoSuchRole {
        /// The role asked for.
        role: Role,
        /// Why no role of the room qualifies.
        reason: NoRole,
    },
    /// A role change of the user themselves.
    #[error("the user's own role in a MIMI room cannot be changed")]
    OwnRole,
    /// An edit or retraction of a message whose first MIMI message ID is
    /// not kept (one stored before the IDs were kept, or a notice).
    #[error("no MIMI message ID is kept for message {0}, so it cannot be edited or retracted")]
    NotEditable(Key),
    /// A reply or reaction to a message whose MIMI message ID is not kept
    /// (a notice), or that is in another room.
    #[error("message {0} cannot be replied or reacted to here")]
    NotReferable(Key),
    /// A reaction to take back that message's reactions do not hold, or
    /// that another user sent.
    #[error("no reaction {0} of the user's")]
    NoSuchReaction(Key),
    /// A call was asked for among a user the parent room does not have,
    /// which room-policy-04 §5's subset rule forbids.
    #[error("{0} is not in the parent room")]
    NotInParent(String),
    /// A one-to-one room with the user themselves, or a room to hide
    /// ([`Store::hide_room`]) that is not an active one-to-one room.
    #[error("not a one-to-one room with someone else")]
    NotDirect,
    /// A leave of a room-policy-04 §5 fixed-membership room, a one-to-one
    /// room among them: "Ordinary users cannot leave or be removed"
    /// (decision mimid-1wgh.136). [`Store::hide_room`] takes a one-to-one
    /// room out of the user's view without leaving it.
    #[error("a participant of a fixed-membership room cannot leave it (room-policy-04 §5)")]
    FixedMembership,
    /// An edit or retraction of a message with [`MAX_ALIASES`] versions.
    #[error("the message has too many versions")]
    TooManyVersions,
    /// Attachments to send, and no blob store.
    #[error("this store keeps no attachments")]
    NoBlobStore,
    /// An attachment to send names a blob the blob store does not have.
    #[error("no blob {0}")]
    NoSuchBlob(String),
    /// The blob store failed.
    #[error(transparent)]
    Blob(#[from] BlobError),
    /// A message to report that keeps nothing to report: not stored, the
    /// user's own, or retracted.
    #[error("message {0} cannot be reported: it is not a received message")]
    NotReportable(Key),
    /// Messages to report from more than one room.
    #[error("the messages are not all in one room")]
    NotOneRoom,
    /// What a message kept for reports does not decode.
    #[error("a message kept for reports does not decode")]
    Unreadable(#[source] AgentError),
    /// The message's expiry cannot be sent ([`crate::expiry`]).
    #[error(transparent)]
    Expiry(#[from] crate::expiry::ExpiryError),
    /// A call to send whose URL is no `https` or `wss` link
    /// ([`crate::content::is_call_link`]), or whose description is over
    /// [`crate::content::MAX_CALL_DESCRIPTION_CHARS`].
    #[error("not a call to send: {0}")]
    InvalidCall(&'static str),
    /// A comparison code or a verification of a person with no did:webvh
    /// identity: there is nothing per-user to verify, only devices
    /// (docs/design/identity-trust.md §5.2). The text says so in words a
    /// front end can show ([`crate::notice::no_user_identity`]).
    #[error("{0}")]
    NoUserIdentity(String),
    /// A verification of the user's own identity, which is not a
    /// contact's to verify.
    #[error("the user's own identity is not a contact's to verify")]
    OwnIdentity,
    /// A verification of a person's SCID `compared` that is no longer the
    /// one their comparison code is over (`current`): the user compared
    /// other digits than those to confirm.
    #[error("the identity compared ({compared}) is no longer the one presented ({current})")]
    ComparedOther {
        /// The SCID the user compared the code of.
        compared: String,
        /// The SCID a code would be computed over now.
        current: String,
    },
    /// The store holds no device of this key.
    #[error("no device {0}")]
    NoSuchClient(Key),
    /// A verification of a device whose key has no fingerprint to compare.
    #[error("device {0} has no fingerprint to compare")]
    NoFingerprint(Key),
    /// A verification [`crate::Store::apply_verification`] refused, each
    /// reason once; nothing of it was done.
    #[error("not verified: {0:?}")]
    NotVerified(Vec<identity::Refusal>),
    /// A front end outside the agent's process asked the agent over the
    /// front-end socket, and the agent refused it or could not be asked
    /// ([`crate::api::RemoteError`]). A [`Store`] never returns it.
    #[error(transparent)]
    Remote(#[from] crate::api::RemoteError),
    /// A room to look up that is no room URI
    /// ([`crate::catalogue::scan::room_uri`]).
    #[error("{0:?} is not a room URI")]
    NotARoomUri(String),
    /// A room to look up that the room catalogue does not hold and
    /// cannot take, because every room it holds is one the user is in
    /// (decisions mimid-1wgh.331 item 2, mimid-1wgh.338), or that was
    /// forgotten while it was looked up.
    #[error("{0} is not in the room catalogue")]
    NotCatalogued(String),
    /// A room to look up whose last look-up was refused, or said it is
    /// not open to the user, asked without `again`
    /// (docs/design/room-catalogue.md §5.1 rule 3; decision
    /// mimid-1wgh.314). Nothing was sent.
    #[error("{0} was closed when last looked up; ask again to look it up once more")]
    ClosedWhenLookedUp(String),
    /// A look-up of a room the room catalogue did not hold that the hub,
    /// or the user's provider, refused. Nothing was kept, so asking again
    /// sends the request again (docs/design/room-catalogue.md §5.1;
    /// decision mimid-1wgh.338 item 3). A refusal of a room the catalogue
    /// holds is kept as its details row instead.
    #[error("the look-up of {room} was refused ({refusal:?})")]
    LookupRefused {
        /// The room URI, normalized.
        room: String,
        /// Why.
        refusal: crate::record::LookupRefusal,
    },
}

impl ActionError {
    /// The room-policy-04 capability the user's role lacks, if that is
    /// why the write was not made (`AgentError::NotPermitted`, or over
    /// the front-end socket the refusal that names it; decision
    /// mimid-1wgh.348): a rights problem, as against every other
    /// refusal.
    #[must_use]
    pub fn missing_capability(&self) -> Option<&str> {
        match self {
            Self::Agent(AgentError::NotPermitted { capability, .. }) => Some(capability),
            Self::Remote(crate::api::RemoteError::Refused {
                capability: Some(capability),
                ..
            }) => Some(capability),
            _ => None,
        }
    }

    /// Whether the room's hub refused the update (`AgentError::Refused`)
    /// or the user's role lacks a capability it needs
    /// (`AgentError::NotPermitted`), in process or over the front-end
    /// socket (decision mimid-1wgh.348), as against the provider out of
    /// reach, a server error or the caller's mistake: what IRC answers a
    /// refused catalogue JOIN with 473 for (decision mimid-1wgh.343
    /// item 7).
    #[must_use]
    pub fn refused_by_hub_or_policy(&self) -> bool {
        match self {
            Self::Agent(AgentError::Refused { .. } | AgentError::NotPermitted { .. }) => true,
            Self::Remote(crate::api::RemoteError::Refused { hub, .. }) => {
                *hub || self.missing_capability().is_some()
            }
            _ => false,
        }
    }
}

/// A role a user can be given in a room: draft-atwood-jmap-chat-mimi-00
/// §Moderation's "admin" and "member", which IRC's `+o` and `-o` give too
/// (decision mimid-1wgh.203 part 3, as Mark decided it 2026-12-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    /// A role that shows as admin: one holding a moderation capability
    /// ([`crate::record::MODERATION`]), the one named "admin" first.
    Admin,
    /// A role that shows as a member who may post: one holding
    /// `canSendMessage` and no moderation capability, the one named
    /// "member" first. In a room without roles, `Agent::member_role`.
    Member,
}

/// Why no role of a room qualifies for a [`Role`]
/// ([`ActionError::NoSuchRole`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoRole {
    /// The room's roles carry no capabilities (a room without a
    /// `roles_list`), so the name decides, and no role has it.
    NoName,
    /// No role but 0 and 1 holds a moderation capability.
    NoModeration,
    /// No role but 0 and 1 holds `canSendMessage` without a moderation
    /// capability.
    NoSender,
}

impl NoRole {
    /// The reason, in words a user reads: an IRC numeric's text, a JMAP
    /// SetError's description.
    fn text(self, role: Role) -> String {
        match self {
            Self::NoName => format!("the room has no role named \"{}\"", role.name()),
            Self::NoModeration => "no role in the room holds a moderation capability \
                 (canKick, canRemoveParticipant, canBan, canUnban or canChangeUserRole), \
                 so no role would make the user an admin"
                .to_owned(),
            Self::NoSender => "no role in the room holds canSendMessage without a \
                 moderation capability, so no role would make the user a member who may post"
                .to_owned(),
        }
    }
}

impl Role {
    /// The name draft-atwood-jmap-chat-mimi-00 §Moderation gives it.
    fn name(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }

    /// The index of the role this stands for among `roles` (decision
    /// mimid-1wgh.203 part 3): of the roles that qualify by capability,
    /// never role 0 or 1 (room-policy-04 §3, §8.1.3), the one named as
    /// draft-atwood-jmap-chat-mimi-00 §Moderation names this, else the
    /// lowest index. A [`Role::Admin`] qualifies by holding any of
    /// [`crate::record::MODERATION`], what shows a user as an admin
    /// ([`crate::record::Room::is_moderator`]), so the user given it is
    /// shown so; a [`Role::Member`] by holding `canSendMessage` and none
    /// of them.
    ///
    /// Roles without capabilities (a room without a `roles_list`) are
    /// chosen by name alone, as before the capabilities were kept.
    pub(crate) fn index_in(self, roles: &RoomRoles) -> Result<u32, NoRole> {
        let name = self.name();
        // Octet for octet (draft-atwood-jmap-chat-mimi-00 §Moderation).
        let named = |index: u32| {
            roles
                .names
                .iter()
                .any(|(i, n)| *i == index && n.as_bytes() == name.as_bytes())
        };
        if roles.capabilities.is_empty() {
            return roles
                .names
                .iter()
                .find(|(_, n)| n.as_bytes() == name.as_bytes())
                .map(|(index, _)| *index)
                .ok_or(NoRole::NoName);
        }
        let send = mimi_room_policy::Capability::CAN_SEND_MESSAGE.0;
        roles
            .capabilities
            .iter()
            .filter(|(index, caps)| {
                *index != 0
                    && *index != mimi_room_policy::BANNED_ROLE_INDEX
                    && match self {
                        Self::Admin => is_moderation(caps),
                        Self::Member => !is_moderation(caps) && caps.contains(&send),
                    }
            })
            .map(|(index, _)| *index)
            .min_by_key(|index| (!named(*index), *index))
            .ok_or(match self {
                Self::Admin => NoRole::NoModeration,
                Self::Member => NoRole::NoSender,
            })
    }
}

/// Changes to a room's participants, made in this order: invites,
/// removals, role changes, then the user's own leaving.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemberChanges {
    /// Users to invite.
    pub invite: Vec<String>,
    /// Users to remove from the room.
    pub remove: Vec<String>,
    /// Users whose role changes.
    pub roles: Vec<(String, Role)>,
    /// The user leaves the room.
    pub leave: bool,
}

impl MemberChanges {
    /// No changes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// A report [`Store::report`] made.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reported {
    /// The URI of the messages' room.
    pub room: String,
    /// The hub's answer.
    pub outcome: ReportOutcome,
}

impl Reported {
    /// A report of messages in room `room`, answered `outcome`: what the
    /// agent's answer says, for a front end outside its process
    /// ([`crate::api::StoreApi::report`]).
    #[must_use]
    pub fn new(room: String, outcome: ReportOutcome) -> Self {
        Self { room, outcome }
    }
}

/// A room [`Store::forget_room`] deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ForgottenRoom {
    /// What was deleted.
    pub removed: RemovedRoom,
    /// When.
    pub at: std::time::SystemTime,
}

/// An attachment to send, by blob.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutgoingFile {
    /// The blob id in the blob store.
    pub blob_id: String,
    /// Its media type.
    pub media_type: String,
    /// A suggested file name, or empty.
    pub file_name: String,
}

impl OutgoingFile {
    /// Blob `blob_id`, of `media_type`, named `file_name`.
    #[must_use]
    pub fn new(
        blob_id: impl Into<String>,
        media_type: impl Into<String>,
        file_name: impl Into<String>,
    ) -> Self {
        Self {
            blob_id: blob_id.into(),
            media_type: media_type.into(),
            file_name: file_name.into(),
        }
    }
}

/// What an edit or retraction of a message needs ([`Store::editable`]).
struct Editable {
    uri: String,
    first: mimi_content::MessageId,
    expiry: MessageExpiry,
    in_reply_to: Option<mimi_content::MessageId>,
    topic_id: Option<String>,
    extensions: BTreeMap<mimi_content::ExtensionKey, mimi_content::RawValue>,
}

/// What [`Store::send_message`] sends besides the text and attachments.
/// The default is a plain message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SendOptions {
    /// The media type of the text part and of the record's body: plain
    /// `text/plain` by default, or Markdown for a body of GFM-MIMI
    /// mention links (mimi-content-10 §5.4; [`crate::content::BodyType`]).
    pub body_type: BodyType,
    /// How the message disappears ([`Store::send_with`]).
    pub expiry: MessageExpiry,
    /// The message it replies to, by key: a message of the same room
    /// whose MIMI message ID is kept. Sent as mimi-content-10 `inReplyTo`
    /// (§5.2), naming the version of it in
    /// [`SendOptions::in_reply_to_version`].
    pub in_reply_to: Option<Key>,
    /// The version of [`SendOptions::in_reply_to`] the user saw, by its
    /// reference octets: its first version or a later one. `None`, or
    /// octets that name no version of it, is its latest version
    /// (mimi-content-10 §4.1: a reply "SHOULD refer to the most current
    /// version at the time the reply is sent").
    pub in_reply_to_version: Option<crate::convert::MessageRef>,
    /// The topic it is sent in, as mimi-content-10 `topicId` (§4.1,
    /// §5.11), kept in the record ([`Message::topic_id`]). By default a
    /// reply's topic is its target's.
    pub topic: Topic,
    /// Extensions beside `senderUri` and `roomUri` (mimi-content-10
    /// §4.3), such as a bridge's [`crate::record::ON_BEHALF_OF_KEY`];
    /// keys 1 and 2 are refused by the encoder. The record keeps them.
    pub extensions: BTreeMap<mimi_content::ExtensionKey, mimi_content::RawValue>,
    /// Sends this reply's attachments as a MIMI media reaction
    /// (mimi-content-10 §5.3; draft-atwood-jmap-chat-mimi-00
    /// §Reactions): every text and media part, and the root, carries
    /// disposition `reaction`. The default is false: the JMAP front end
    /// sets it when `replyTo` is present and at least one attachment is
    /// sent (decision mimid-1wgh.388); other front ends leave it false.
    pub media_reaction: bool,
}

/// The media type of the text part `body_type` sends as: the GFM-MIMI
/// type for Markdown, and `None` for plain, which leaves the agent's
/// long-standing `text/plain;charset=utf-8` (and therefore every plain
/// message's bytes) as it is.
fn wire_content_type(body_type: BodyType) -> Option<String> {
    match body_type {
        BodyType::Plain => None,
        BodyType::Markdown => Some(crate::content::MARKDOWN_CONTENT_TYPE.to_owned()),
    }
}

/// The topic a message is sent in ([`SendOptions::topic`]): its
/// mimi-content-10 `topicId` (§4.1: "a logical grouping of messages
/// which all share the same value"; §5.11). Whether a reply inherits its
/// target's topic is decision mimid-1wgh.212: here it does unless the
/// caller says otherwise, since a front end with no topics (IRC) cannot
/// name one; the JMAP front end, whose draft says a reply inherits none,
/// always names one or none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Topic {
    /// The topic of the message it replies to
    /// ([`SendOptions::in_reply_to`]), if that one has one; none for a
    /// message that replies to nothing.
    #[default]
    OfReply,
    /// No topic, even for a reply.
    Absent,
    /// This topic: a `topicId` for which [`crate::convert::is_sendable_topic_id`]
    /// holds, as UTF-8.
    Id(String),
}

/// What a call is started with ([`Store::start_call_with`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallOptions {
    /// Who to invite: everyone in the parent when `None`, and otherwise
    /// a subset of the parent's people.
    pub among: Option<Vec<String>>,
}

impl CallOptions {
    /// A call among `among`.
    #[must_use]
    pub fn among(among: Option<&[String]>) -> Self {
        Self {
            among: among.map(<[String]>::to_vec),
        }
    }
}

impl SendOptions {
    /// A plain message.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Store {
    /// The reply to message `target` from room `room`: the record's
    /// [`Reply`] and the `inReplyTo` to send. That is the version of the
    /// target whose reference octets are `version`, the version the user
    /// saw; without `version`, or if it names no version of the target,
    /// the target's latest version ([`Message::latest_mimi_id`]).
    /// mimi-content-10 §4.1: a reply "SHOULD refer to the most current
    /// version at the time the reply is sent" (decision mimid-1wgh.85 as
    /// revised).
    pub(crate) fn reply_to(
        &self,
        room: &str,
        target: &str,
        version: Option<&crate::convert::MessageRef>,
    ) -> Result<(Reply, mimi_content::MessageId), ActionError> {
        let state = self.state();
        let message = state
            .messages
            .get(target)
            .ok_or_else(|| ActionError::NoSuchMessage(target.to_owned()))?;
        if message.room != room {
            return Err(ActionError::NotReferable(target.to_owned()));
        }
        let named = version.and_then(|reference| message.version_of_ref(reference));
        match named.or_else(|| message.latest_mimi_id()) {
            Some(id) => Ok((
                Reply::Message(target.to_owned()),
                mimi_content::MessageId(id.0),
            )),
            None => Err(ActionError::NotReferable(target.to_owned())),
        }
    }

    /// The topic a message sent with `options` goes in ([`Topic`]):
    /// for [`Topic::OfReply`], the kept topic of the message it replies
    /// to, which [`Store::reply_to`] has already found in the room.
    fn sent_topic(&self, options: &SendOptions) -> Result<Option<String>, ActionError> {
        match &options.topic {
            Topic::OfReply => Ok(options.in_reply_to.as_ref().and_then(|target| {
                self.state()
                    .messages
                    .get(target)
                    .and_then(|message| message.topic_id.clone())
            })),
            Topic::Absent => Ok(None),
            Topic::Id(topic) if crate::convert::is_sendable_topic_id(topic) => {
                Ok(Some(topic.clone()))
            }
            Topic::Id(_) => Err(AgentError::Invalid(format!(
                "a topicId is 1 to {} octets",
                crate::convert::MAX_TOPIC_ID_LEN
            ))
            .into()),
        }
    }

    /// The URI of room `key`.
    fn room_uri(&self, key: &str) -> Result<String, ActionError> {
        self.state()
            .rooms
            .get(key)
            .map(|room| room.uri.clone())
            .ok_or_else(|| ActionError::NoSuchRoom(key.to_owned()))
    }

    /// Sets the participants, role indexes, role names and role
    /// capabilities of room `key` from the agent, if it is in the room.
    fn refresh_participants(&self, agent: &mimid_agent_core::Agent, key: &str, uri: &str) {
        let Ok(participants) = agent.participants(uri) else {
            return;
        };
        let roles = RoomRoles::of(agent, uri);
        if let Some(room) = self.state().rooms.get_mut(key) {
            roles.apply(room, &participants);
        }
    }

    /// Hosts a new room named `name`, invites `invite` to it, and records
    /// it under `key`. If an invite fails, the room is left again and
    /// nothing is recorded.
    ///
    /// An invite the agent queued (`AgentError::UpdateQueued`: the
    /// provider could not be reached, or its answer was lost) is not a
    /// failure: the room is recorded, and the invitee is added when the
    /// sync has sent the Commit and read it back (bead mimid-hehk.65). The
    /// invites after a queued one are not made, nor tried, as in
    /// [`Store::change_members`]: the agent builds no Commit for a room
    /// while one waits in its outbox (bead mimid-hehk.90).
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] if hosting or an invite fails. With an
    /// invite queued and others after it, [`ActionError::Agent`] holding
    /// [`AgentError::Invalid`], which names the room and the users not
    /// invited: the room is then made and recorded all the same, with
    /// [`Change::RoomAdded`].
    pub async fn create_room(
        &self,
        key: Key,
        name: &str,
        invite: &[String],
    ) -> Result<Room, ActionError> {
        self.create_room_with(key, name, RoomAccess::default(), invite)
            .await
    }

    /// [`Store::create_room`] with the room's `access`: whether it is
    /// discoverable and whether anyone may join it
    /// (docs/design/room-catalogue.md §7.1; decision mimid-1wgh.320),
    /// passed to the agent as [`HostOptions::discoverable`] and
    /// [`HostOptions::open_join`].
    ///
    /// # Errors
    ///
    /// Those of [`Store::create_room`].
    pub async fn create_room_with(
        &self,
        key: Key,
        name: &str,
        access: RoomAccess,
        invite: &[String],
    ) -> Result<Room, ActionError> {
        Ok(self
            .create_room_with_outcome(key, name, access, invite)
            .await?
            .0)
    }

    /// [`Store::create_room_with`] and the outcome of its invites
    /// (decision mimid-1wgh.369). A consent request is not an error: the
    /// room is still returned, and the outcome names the invitee whose
    /// consent is pending.
    ///
    /// # Errors
    ///
    /// Those of [`Store::create_room_with`].
    pub async fn create_room_with_outcome(
        &self,
        key: Key,
        name: &str,
        access: RoomAccess,
        invite: &[String],
    ) -> Result<(Room, Outcome), ActionError> {
        let options = HostOptions {
            discoverable: access.discoverable,
            open_join: access.open_join,
            ..HostOptions::named(name)
        };
        let mut agent = self.agent.lock().await;
        self.host(&mut agent, key, &options, invite).await
    }

    /// [`Store::create_room`] with `options`, under the caller's lock of
    /// the agent.
    ///
    /// The agent is the caller's because [`Store::open_direct`] looks for
    /// the room and hosts one under the same lock (bead mimid-604m.8), so
    /// the wait for the agent is in the caller's span, not this one. It
    /// is the hop a first private message spends most of itself in: the
    /// MLS group, the first Commit, the Welcome and the transactions they
    /// commit (bead mimid-604m.2).
    ///
    /// The agent stays held over `host_room` and every `invite`:
    /// [`Store::sync`]'s `reconcile_rooms` makes a record for every room
    /// the agent is in that has none, so a window here would give this
    /// room two records.
    #[tracing::instrument(
        level = "debug",
        name = "store_host_room",
        skip_all,
        fields(
            user = %self.user,
            invited = invite.len(),
            room_id = tracing::field::Empty
        )
    )]
    async fn host(
        &self,
        agent: &mut mimid_agent_core::Agent,
        key: Key,
        options: &HostOptions,
        invite: &[String],
    ) -> Result<(Room, Outcome), ActionError> {
        let uri = agent.host_room(options).await?;
        tracing::Span::current().record("room_id", uri.as_str());
        // The invite the agent queued, as its index in `invite`; none
        // after it is tried (bead mimid-hehk.65).
        let mut queued = None;
        let mut outcome = Outcome::Accepted;
        for (index, user) in invite.iter().enumerate() {
            // Boxed: the invite state machine is large enough to
            // overflow a worker's stack when inlined into this loop.
            let invited = match invite_outcome(Box::pin(agent.invite(&uri, user)).await) {
                Ok(outcome) => outcome,
                Err(e) => {
                    // Do not keep a room the caller is told was not made.
                    if let Err(leave) = agent.leave(&uri).await {
                        // The leave failed, so the room stays; the caller
                        // is still told the room was not made.
                        tracing::warn!(
                            name: "agent_half_made_room_kept",
                            room_id = %uri,
                            error = &leave as &dyn std::error::Error,
                            "a half-made room could not be left"
                        );
                    }
                    return Err(e);
                }
            };
            outcome = outcome.and(invited);
            if matches!(outcome, Outcome::Queued) {
                queued = Some(index);
                break;
            }
        }
        let participants = agent.participants(&uri).unwrap_or_default();
        let roles = RoomRoles::of(agent, &uri);
        let direct = agent.is_direct(&uri).unwrap_or(false);
        let parent = agent.parent_room(&uri).unwrap_or_default();
        let call = agent.is_call_room(&uri).unwrap_or(false);
        let discoverable = agent.is_discoverable(&uri).unwrap_or(false);
        let open_join = agent.is_open_join(&uri).unwrap_or(false);
        // A direct room made while its invite waits for consent keeps
        // its intended peer, so a later open_direct finds it (decision
        // mimid-1wgh.369).
        let pending_direct_peer = match (&outcome, direct) {
            (
                Outcome::ConsentRequested {
                    user: pending_user, ..
                },
                true,
            ) => Some(pending_user.clone()),
            _ => None,
        };
        let room = Room {
            key,
            name: agent.room_name(&uri).ok().flatten(),
            subject: agent.room_subject(&uri).ok().flatten(),
            subject_set: None,
            uri,
            status: Status::Active,
            participants: roles.participants(&participants),
            role_names: roles.names(),
            role_capabilities: roles.capabilities(),
            message_expiry_seconds: None,
            direct,
            parent,
            call,
            discoverable,
            open_join,
            access_set: None,
            pending_direct_peer,
            ext: BTreeMap::new(),
        };
        self.state().insert_room(room.clone());
        self.record([Change::RoomAdded(room.key.clone())]);
        self.want_sync();
        if let Some(index) = queued {
            let rest = &invite[index + 1..];
            if !rest.is_empty() {
                return Err(ActionError::Agent(AgentError::Invalid(format!(
                    "room {} was made, and the invite of {} is queued until the provider can \
                     be reached; not invited: {}",
                    room.uri,
                    invite[index],
                    rest.join(", ")
                ))));
            }
        }
        Ok((room, outcome))
    }

    /// Starts a call among the people in room `parent`
    /// (draft-atwood-mimi-calls §4.1; decision mimid-1wgh.113): hosts a
    /// room-policy-04 §5 parent-dependent room under `key` with `parent`
    /// as its parent, marked as a call (`HostOptions::call_in`; decision
    /// mimid-1wgh.205), and invites the others. The call's media key comes
    /// from that room's own MLS group ([`Store::media_secret`]), so the
    /// people in the call are the people in the room.
    ///
    /// `among` names whom to call, and must be participants of `parent`:
    /// §5 keeps a parent-dependent room's participants inside its
    /// parent's, and the hub refuses a room that breaks it. `None` calls
    /// everyone in `parent`, which §5 allows as mimid reads it (decision
    /// mimid-1wgh.110: a subset, not a strict one). The user themselves is
    /// left out of either: they are the one hosting it.
    ///
    /// This is the convenience of decision mimid-1wgh.113, written over
    /// the primitive rather than beside it: a client that knows what a
    /// parent-dependent room is can pass the same `HostOptions` itself
    /// and get the same room.
    ///
    /// The call room is not a `fixed_membership` room, though §5 offers
    /// that for "a room used for a multi-media call of clients in a Group
    /// DM": §5 also says "only a single fixed-membership room can exist
    /// for any unique set of participants", so a fixed-membership call
    /// room would be the only call that chat could ever have (bead
    /// mimid-1wgh.108).
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`] if `parent` is not a room of this
    /// store, [`ActionError::NotInParent`] for a user in `among` that
    /// `parent` does not have, and [`ActionError::Agent`] if hosting or
    /// an invite fails, as for [`Store::create_room`].
    pub async fn start_call(
        &self,
        key: Key,
        parent: &str,
        among: Option<&[String]>,
    ) -> Result<Room, ActionError> {
        self.start_call_with(key, parent, &CallOptions::among(among))
            .await
    }

    /// [`Store::start_call`] and the outcome of its invites (decision
    /// mimid-1wgh.369).
    ///
    /// # Errors
    ///
    /// Those of [`Store::start_call`].
    pub async fn start_call_with_outcome(
        &self,
        key: Key,
        parent: &str,
        among: Option<&[String]>,
    ) -> Result<(Room, Outcome), ActionError> {
        self.start_call_with_options_outcome(key, parent, &CallOptions::among(among))
            .await
    }

    /// [`Store::start_call`] taking its options as a struct.
    ///
    /// NOTHING IS ANNOUNCED: no message is posted into the parent chat.
    /// The only trace of a call outside its own room is the MLS invite
    /// into that room, which a client with no VTC surface cannot read
    /// as a call (bead mimid-1wgh.114.1, decision mimid-1wgh.128).
    ///
    /// # Errors
    ///
    /// Those of [`Store::start_call`].
    pub async fn start_call_with(
        &self,
        key: Key,
        parent: &str,
        options: &CallOptions,
    ) -> Result<Room, ActionError> {
        Ok(self
            .start_call_with_options_outcome(key, parent, options)
            .await?
            .0)
    }

    /// [`Store::start_call_with`] and the outcome of its invites
    /// (decision mimid-1wgh.369).
    ///
    /// # Errors
    ///
    /// Those of [`Store::start_call_with`].
    pub async fn start_call_with_options_outcome(
        &self,
        key: Key,
        parent: &str,
        options: &CallOptions,
    ) -> Result<(Room, Outcome), ActionError> {
        let among = options.among.as_deref();
        let parent_room = self
            .state()
            .rooms
            .get(parent)
            .cloned()
            .ok_or_else(|| ActionError::NoSuchRoom(parent.to_owned()))?;
        let in_parent = parent_room.others(&self.user);
        let invite: Vec<String> = match among {
            Some(users) => {
                for user in users {
                    if *user != self.user && !in_parent.contains(&user.as_str()) {
                        return Err(ActionError::NotInParent(user.clone()));
                    }
                }
                users
                    .iter()
                    .filter(|user| **user != self.user)
                    .cloned()
                    .collect()
            }
            None => in_parent.iter().map(|user| (*user).to_owned()).collect(),
        };
        let mut agent = self.agent.lock().await;
        self.host(
            &mut agent,
            key,
            &HostOptions::call_in(parent_room.uri.clone()),
            &invite,
        )
        .await
    }

    /// Sends one call signal in the call room `key`: an SDP offer or
    /// answer, or one ICE candidate as an SDP fragment
    /// (`mimid_agent_core::call_signal`; draft-atwood-jmap-chat-mimi-00
    /// §Calls). It reaches exactly that room's members, in the order its
    /// hub accepts them, from an authenticated MLS sender.
    ///
    /// No record is kept of a signal sent or received: signalling is not
    /// content. An arriving one is [`Change::CallSignal`].
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`] if the SDP
    /// is empty or too long, or sending fails.
    pub async fn send_call_signal(
        &self,
        key: &str,
        kind: mimid_agent_core::SignalKind,
        sdp: &str,
    ) -> Result<(), ActionError> {
        let uri = self.room_uri(key)?;
        let signal = mimid_agent_core::CallSignal {
            kind,
            sdp: sdp.to_owned(),
        };
        let mut agent = self.agent.lock().await;
        agent.send_call_signal(&uri, &signal).await?;
        Ok(())
    }

    /// The media secret of the call room `key` for the epoch its MLS
    /// group is in: `SafeExportSecret(media_keys)` (mls-extensions-11
    /// §4.4; draft-atwood-mimi-calls §4.2), which every member of that
    /// room derives for itself, so nothing is sent to key the media.
    ///
    /// Any room can be asked, not only one [`Store::start_call`] made:
    /// what keeps a call's media to the people in the call is which room
    /// it is in. A new epoch -- anyone joining or leaving -- gives a new
    /// secret, and the same epoch gives the same one however often it is
    /// asked for.
    ///
    /// Nothing is recorded and nothing is sent: this is a read of the
    /// room's own key schedule.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`] if the
    /// export fails: in a room the agent has been removed from, one
    /// whose group carries no Exporter Tree, or one whose secret for
    /// this epoch this agent already read and no longer holds, which is
    /// `AgentError::SecretConsumed` and is what a restart inside an
    /// epoch leaves behind. A caller that can act on the last one calls
    /// [`Store::rekey`] (bead mimid-1wgh.129); this method sends
    /// nothing.
    pub async fn media_secret(&self, key: &str) -> Result<MediaSecret, ActionError> {
        let uri = self.room_uri(key)?;
        let mut agent = self.agent.lock().await;
        Ok(agent.media_secret(&uri).await?)
    }

    /// Moves the room `key` to a new epoch with an empty Commit, so
    /// every member derives a fresh media secret
    /// (`Agent::rekey`; bead mimid-1wgh.129).
    ///
    /// This is the recovery from `AgentError::SecretConsumed`, and the
    /// only thing that recovers it: mls-extensions-11 §4.4's exporter
    /// gives a component's secret once per epoch, so the epoch has to
    /// move. Every member sees the Commit and rekeys, which is what a
    /// membership change already does.
    ///
    /// Not to be called on a timer. A failure means the call cannot
    /// continue, not that it should be tried again.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`] if the
    /// Commit is refused or races another.
    pub async fn rekey(&self, key: &str) -> Result<(), ActionError> {
        let uri = self.room_uri(key)?;
        let mut agent = self.agent.lock().await;
        agent.rekey(&uri).await?;
        Ok(())
    }

    /// The key of the active one-to-one room with `user`
    /// ([`Room::direct_peer`]), if there is one; the oldest, by key, if
    /// there are several ([`crate::State::direct_room`]).
    #[must_use]
    pub fn direct_room(&self, user: &str) -> Option<Key> {
        self.state().direct_room(user).cloned()
    }

    /// The one-to-one room with `user` (docs/design/client-survey.md §10
    /// S2; docs/design/agent-frontends.md §7.29): the one
    /// [`Store::direct_room`] finds, or else a new one under `key`. The
    /// second item is whether it is new.
    ///
    /// A new one is a room-policy-04 §5 `fixed_membership` room with
    /// `max_users` 2 (`HostOptions::direct`), hosted with no name, whose
    /// first Commit adds `user` and sends them a Welcome (`Agent::invite`,
    /// so their consent applies as to any invite). §5: "Only a single
    /// fixed-membership room can exist for any unique set of
    /// participants", so there is one per pair; the hub refuses a second
    /// one it would host, and this finds the existing one. If the add
    /// fails, the room is abandoned as [`Store::create_room`] does; an
    /// add the agent queued is not a failure, and until the sync has sent
    /// it, which is when the record gets `user`, a second call finds the
    /// room by the user its waiting Commit adds, read from the pending
    /// Commit in the group's store (bead mimid-hehk.65; bead
    /// mimid-hehk.257, which made this survive a restart).
    ///
    /// A one-to-one room with `user` that the agent is in and the
    /// records do not have is that room: it comes back as a new record,
    /// empty, and is not new. One hidden here ([`Store::hide_room`]) is
    /// one of those, one joined without a record yet is another
    /// ([`Store::accept_invite`], which leaves the record to the next
    /// [`Store::sync`]), and so is one the user deleted
    /// ([`Store::forget_room`]), whose tombstone goes here rather than
    /// at the next sync (bead mimid-6vsk): writing to someone whose
    /// conversation the user deleted reopens that conversation. See
    /// `reveal_direct`.
    ///
    /// The agent is taken once, before the look for the room, and held
    /// until a new one is hosted and recorded (bead mimid-604m.8). A
    /// [`Store::sync`] joins a room from its Welcome and records it under
    /// that same lock, so between a look that found nothing and the
    /// hosting there would otherwise be a window in which the other side
    /// opening the same one-to-one room arrives: §5 allows one
    /// fixed-membership room per set of participants, the hub refuses the
    /// second, and the user's first message fails with their room
    /// already there. The span opens before the agent is taken, as
    /// [`Store::sync`]'s does, so a room that waited for a sync shows the
    /// wait here.
    ///
    /// # Errors
    ///
    /// [`ActionError::NotDirect`] for the user themselves; those of
    /// [`Store::create_room`].
    #[tracing::instrument(
        level = "debug",
        name = "store_open_direct",
        skip_all,
        fields(
            user = %self.user,
            room_id = tracing::field::Empty,
            hosted = tracing::field::Empty
        )
    )]
    pub async fn open_direct(&self, key: Key, user: &str) -> Result<(Room, bool), ActionError> {
        let (room, made, _) = self.open_direct_with_outcome(key, user).await?;
        Ok((room, made))
    }

    /// [`Store::open_direct`] and the outcome of its invite (decision
    /// mimid-1wgh.369). A one-to-one room made while the invite's
    /// consent is pending is still returned, with the pending request in
    /// the outcome.
    ///
    /// # Errors
    ///
    /// Those of [`Store::open_direct`].
    pub async fn open_direct_with_outcome(
        &self,
        key: Key,
        user: &str,
    ) -> Result<(Room, bool, Outcome), ActionError> {
        if user == self.user {
            return Err(ActionError::NotDirect);
        }
        let mut agent = self.agent.lock().await;
        let span = tracing::Span::current();
        let found = self.direct_room(user);
        let found_room = found.and_then(|key| self.state().rooms.get(&key).cloned());
        if let Some(room) = found_room {
            span.record("room_id", room.uri.as_str());
            span.record("hosted", false);
            let (room, outcome) = self.retry_pending_direct(&mut agent, room, user).await?;
            return Ok((room, false, outcome));
        }
        if let Some(room) = self.reveal_direct(&agent, user) {
            span.record("room_id", room.uri.as_str());
            span.record("hosted", false);
            let (room, outcome) = self.retry_pending_direct(&mut agent, room, user).await?;
            return Ok((room, false, outcome));
        }
        let (room, outcome) = self
            .host(
                &mut agent,
                key,
                &HostOptions::direct(),
                std::slice::from_ref(&user.to_owned()),
            )
            .await?;
        span.record("room_id", room.uri.as_str());
        span.record("hosted", true);
        Ok((room, true, outcome))
    }

    /// A direct room found by [`Store::open_direct`], with the
    /// outcome of its pending invite. A room whose peer has not joined
    /// keeps its key, and the invite is tried again under the agent's
    /// lock: the request is not duplicated (the agent's step-5 dedup),
    /// and no second Room/create is made (decision mimid-1wgh.369). The
    /// pending peer is cleared once they are in the room.
    async fn retry_pending_direct(
        &self,
        agent: &mut mimid_agent_core::Agent,
        mut room: Room,
        user: &str,
    ) -> Result<(Room, Outcome), ActionError> {
        let pending = room.pending_direct_peer.as_deref() == Some(user)
            && !room.participants.iter().any(|p| p.user == user);
        if !pending {
            if room.pending_direct_peer.as_deref() == Some(user) {
                self.clear_pending_direct_peer(&room.key);
                room.pending_direct_peer = None;
            }
            return Ok((room, Outcome::Accepted));
        }
        // The Commit may have been sent while the record was not
        // refreshed: then there is nothing to retry.
        if agent
            .participants(&room.uri)
            .is_ok_and(|participants| participants.iter().any(|u| u == user))
        {
            self.clear_pending_direct_peer(&room.key);
            room.pending_direct_peer = None;
            return Ok((room, Outcome::Accepted));
        }
        let outcome = invite_outcome(Box::pin(agent.invite(&room.uri, user)).await)?;
        // The invite may have added them: refresh the participants and
        // let that clear the pending peer once they are in the room. If
        // it did not, the pending peer stays, so the next open_direct
        // finds this room rather than making another one.
        self.refresh_participants(agent, &room.key, &room.uri);
        if let Some(refreshed) = self.state().rooms.get(&room.key).cloned() {
            room = refreshed;
        }
        Ok((room, outcome))
    }

    /// Clears the pending direct peer of room `key`, if it has one.
    fn clear_pending_direct_peer(&self, key: &str) {
        if let Some(room) = self.state().rooms.get_mut(key) {
            room.pending_direct_peer = None;
        }
    }

    /// The one-to-one room with `user` the agent is in, for
    /// [`Store::open_direct`]: one the records do not have, brought back
    /// as a new record, or one whose record does not have `user` yet
    /// because the Commit adding them is still waiting in the outbox.
    /// `None` if there is neither.
    ///
    /// The first is one `agent` is active in, direct, with `user` among
    /// its participants, that has no record here.
    ///
    /// The agent is asked, not the `hiddenRoom` tombstones, because a
    /// room hidden here ([`Store::hide_room`]) is not the only room the
    /// agent is in that has no record: [`Store::accept_invite`] joins a
    /// room and leaves the record to the next [`Store::sync`], so until
    /// that sync nothing in the records says the agent is in it, and
    /// [`Store::open_direct`] would host a second room for the pair that
    /// the hub refuses (bead mimid-5km1).
    ///
    /// A room the user deleted ([`Store::forget_room`],
    /// [`crate::State::forgotten_rooms`]) is taken too, and its
    /// `Tombstone::Room` goes the way a hidden room's tombstone does
    /// (decision on bead mimid-6vsk). That undoes no promise
    /// [`Store::forget_room`] makes: it says "a room the agent is still
    /// in is not kept out", and [`Store::sync`]'s
    /// `settle_forgotten_rooms` clears the tombstone of a room the agent
    /// is active in while its `reconcile_rooms` makes the record through
    /// this same `room_for`, so adopting here leaves the state the next
    /// sync would have left, one sync interval earlier. A room the agent
    /// is leaving is left out here as it is there, by the `Active`
    /// filter.
    ///
    /// A room with a record that has `user` is left out whatever that
    /// record's status: a record that is leaving or left while the agent
    /// is active in the room is [`Store::sync`]'s `reconcile_rooms` to
    /// make active again. So is one whose record does not have `user`,
    /// except when that record is active and a pending Commit adds
    /// `user`: the room hosted here whose invite is still queued (bead
    /// mimid-hehk.65). The users a waiting Commit adds are read from
    /// its outbox entry, which is written before the Commit is sent, so
    /// this holds after a restart (bead mimid-hehk.257) even though the
    /// Commit itself need not survive one (decision mimid-1wgh.391).
    ///
    /// Takes the agent its caller holds, so that the look and the
    /// hosting that follows it are one critical section
    /// ([`Store::open_direct`]).
    fn reveal_direct(&self, agent: &mimid_agent_core::Agent, user: &str) -> Option<Room> {
        // One look at the records, since room_for takes the lock again.
        let (recorded, active): (BTreeSet<String>, BTreeSet<String>) = {
            let state = self.state();
            (
                state.rooms.values().map(|r| r.uri.clone()).collect(),
                state
                    .rooms
                    .values()
                    .filter(|room| room.status == Status::Active)
                    .map(|room| room.uri.clone())
                    .collect(),
            )
        };
        let wanted = mimid_agent_core::uri::normalized_uri(user);
        let uri = agent
            .rooms()
            .into_iter()
            .filter(|room| room.status == RoomStatus::Active)
            .map(|room| room.uri)
            .find(|uri| {
                if !agent.is_direct(uri).unwrap_or(false) {
                    return false;
                }
                // A user whose add is still in a pending Commit is not
                // in the participant list yet: read them from the
                // Commit's outbox entry, which outlives the Commit
                // itself, so a restart does not lose the room (bead
                // mimid-hehk.257; decision mimid-1wgh.391).
                let added = agent.pending_commit_users(uri).is_ok_and(|users| {
                    users.iter().any(|u| {
                        mimid_agent_core::uri::normalized_uri(u).as_ref() == wanted.as_ref()
                    })
                });
                if added {
                    // A record that is leaving or left while the agent is
                    // active in the room is sync's reconcile_rooms to make
                    // active again, as for the rooms below.
                    return !recorded.contains(uri) || active.contains(uri);
                }
                !recorded.contains(uri)
                    && agent
                        .participants(uri)
                        .is_ok_and(|p| p.iter().any(|u| u == user))
            })?;
        // The room's tombstone, hidden or deleted, which would make
        // room_for return None; nothing to clear for a room that has
        // never had a record.
        self.state()
            .clear_room_tombstones(std::slice::from_ref(&uri));
        let mut changes = Vec::new();
        let key = self.room_for(agent, &uri, &mut changes)?;
        self.record(changes);
        self.state().rooms.get(&key).cloned()
    }

    /// Makes `changes` in room `key` under one lock of the agent, in the
    /// order [`MemberChanges`] gives; the hub's room policy decides each.
    /// The room's participants are then read again from the agent.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], [`ActionError::OwnRole`] if a role
    /// change names the user, [`ActionError::NoSuchRole`],
    /// [`ActionError::FixedMembership`] for a leave [`Store::leave`]
    /// refuses, and [`ActionError::Agent`]. The changes before a failed
    /// one stay made. A change the agent queued is not an error: the
    /// result is then [`Outcome::Queued`], and the records change when
    /// the sync reads it back; a leave leaves the room's record active
    /// until then. A change after a queued one is not made, nor tried:
    /// the agent builds no Commit for a room while one waits in its outbox
    /// (bead mimid-hehk.90). The call then fails with
    /// [`ActionError::Agent`] holding [`AgentError::Invalid`], which says
    /// so, and the queued changes before it stand.
    pub async fn change_members(
        &self,
        key: &str,
        changes: &MemberChanges,
    ) -> Result<Outcome, ActionError> {
        let uri = self.room_uri(key)?;
        if changes.roles.iter().any(|(user, _)| *user == self.user) {
            return Err(ActionError::OwnRole);
        }
        let mut agent = self.agent.lock().await;
        let result = async {
            let mut outcome = Outcome::Accepted;
            for user in &changes.invite {
                after_queued(&outcome, &uri)?;
                // Boxed for the same reason as in [`Store::host`].
                outcome = outcome.and(invite_outcome(Box::pin(agent.invite(&uri, user)).await)?);
            }
            for user in &changes.remove {
                after_queued(&outcome, &uri)?;
                outcome = outcome.and(update_outcome(agent.remove(&uri, user).await)?);
            }
            for (user, role) in &changes.roles {
                after_queued(&outcome, &uri)?;
                let index = match (role, role.index_in(&RoomRoles::of(&agent, &uri))) {
                    (_, Ok(index)) => index,
                    // An open room's member role, or the agent's error.
                    (Role::Member, Err(NoRole::NoName)) => agent.member_role(&uri)?,
                    (role, Err(reason)) => {
                        return Err(ActionError::NoSuchRole {
                            role: *role,
                            reason,
                        });
                    }
                };
                outcome = outcome.and(update_outcome(agent.change_role(&uri, user, index).await)?);
            }
            if changes.leave {
                after_queued(&outcome, &uri)?;
                self.check_leave(&agent, &uri)?;
                let left = update_outcome(agent.leave(&uri).await)?;
                // A queued leave: the sync makes the record leaving once
                // the agent has sent it (reconcile_rooms).
                if left == Outcome::Accepted {
                    if let Some(room) = self.state().rooms.get_mut(key) {
                        room.status = Status::Leaving;
                    }
                    self.record([Change::RoomLeft(key.to_owned())]);
                }
                outcome = outcome.and(left);
            }
            Ok(outcome)
        }
        .await;
        self.refresh_participants(&agent, key, &uri);
        if !(changes.invite.is_empty() && changes.remove.is_empty() && changes.roles.is_empty()) {
            self.record([Change::RoomChanged(key.to_owned())]);
        }
        self.want_sync();
        result
    }

    /// Gives `user` role `role_index` of room `key`, any role the room's
    /// policy defines but 0 and 1 (`Agent::change_role`; room-policy-04
    /// §8.1.3 `canChangeUserRole`), where [`Store::change_members`] takes
    /// only a [`Role`]. The hub's room policy decides; the room's
    /// participants are then read again from the agent.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], [`ActionError::OwnRole`] if `user` is
    /// the user, and [`ActionError::Agent`]: role 0 or 1, a user who is no
    /// participant or holds the role already, or the hub's refusal. A
    /// change the agent queued is [`Outcome::Queued`].
    pub async fn change_role(
        &self,
        key: &str,
        user: &str,
        role_index: u32,
    ) -> Result<Outcome, ActionError> {
        let uri = self.room_uri(key)?;
        if user == self.user {
            return Err(ActionError::OwnRole);
        }
        let mut agent = self.agent.lock().await;
        let result = update_outcome(agent.change_role(&uri, user, role_index).await);
        self.refresh_participants(&agent, key, &uri);
        self.record([Change::RoomChanged(key.to_owned())]);
        self.want_sync();
        Ok(result?)
    }

    /// Sets the subject of room `key` (protocol-07 §7.6 `room_subject`)
    /// to `subject`, in a Commit the hub checks against room-policy-04
    /// §8.2 `canChangeRoomSubject` (`Agent::set_room_subject`). The record
    /// changes, with who set it and when, at the sync that reads the
    /// change back, as for a change by another member.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`]:
    /// `AgentError::NotPermitted` if the user's role lacks the
    /// capability, else the agent's or the hub's refusal. A change the
    /// agent queued is [`Outcome::Queued`].
    pub async fn set_subject(&self, key: &str, subject: &str) -> Result<Outcome, ActionError> {
        let uri = self.room_uri(key)?;
        let mut agent = self.agent.lock().await;
        let result = agent.set_room_subject(&uri, subject).await;
        self.want_sync();
        Ok(update_outcome(result)?)
    }

    /// Changes the access of room `key` (docs/design/room-catalogue.md
    /// §7.2): `discoverable`, if given, its room-policy-04 §5
    /// `base_room_policy.discoverable`; `open_join`, if given, whether
    /// role 0 holds §8.1.1 `canOpenJoin`. Both in one Commit, which the
    /// hub checks against §8.6 `canChangeRoomMembershipStyle` and
    /// `canChangeRoleDefinitions` (`Agent::set_room_access`; decisions
    /// mimid-1wgh.325, mimid-1wgh.326). Members who joined while the room
    /// was open stay (decision mimid-1wgh.327). The record's
    /// [`Room::discoverable`], [`Room::open_join`] and
    /// [`Room::access_set`] change at the sync that reads the change back,
    /// as for a change by another member (decision mimid-1wgh.328).
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`]:
    /// `AgentError::NotPermitted` naming the capability the user's role
    /// lacks, `AgentError::Invalid` for a change the room cannot take,
    /// else the agent's or the hub's refusal. A change the agent queued is
    /// [`Outcome::Queued`].
    pub async fn set_room_access(
        &self,
        key: &str,
        discoverable: Option<bool>,
        open_join: Option<bool>,
    ) -> Result<Outcome, ActionError> {
        let uri = self.room_uri(key)?;
        let mut agent = self.agent.lock().await;
        let result = agent.set_room_access(&uri, discoverable, open_join).await;
        self.want_sync();
        Ok(update_outcome(result)?)
    }

    /// Leaves room `key`, if the agent is in it: every device of the user
    /// leaves, and only a new invite brings them back
    /// (`Agent::leave`). The record stays, as leaving.
    ///
    /// A fixed-membership room, a one-to-one room among them, cannot be
    /// left (room-policy-04 §5: "Ordinary users cannot leave or be
    /// removed"; decision mimid-1wgh.136), except by a user who is its
    /// only participant. Nothing is sent then. [`Store::hide_room`] takes
    /// a one-to-one room out of the user's view instead.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], [`ActionError::FixedMembership`], and
    /// [`ActionError::Agent`] if leaving fails. A leave the agent queued
    /// is [`Outcome::Queued`], and the record stays active until the
    /// sync after the agent has sent it.
    pub async fn leave(&self, key: &str) -> Result<Outcome, ActionError> {
        let uri = self.room_uri(key)?;
        let mut agent = self.agent.lock().await;
        let active = agent
            .rooms()
            .iter()
            .any(|r| r.uri == uri && r.status == RoomStatus::Active);
        if !active {
            return Ok(Outcome::Accepted);
        }
        self.check_leave(&agent, &uri)?;
        let outcome = update_outcome(agent.leave(&uri).await)?;
        if outcome == Outcome::Accepted {
            if let Some(room) = self.state().rooms.get_mut(key) {
                room.status = Status::Leaving;
            }
            self.record([Change::RoomLeft(key.to_owned())]);
        }
        self.want_sync();
        Ok(outcome)
    }

    /// Removes every device of the user from room `key`, the user staying
    /// a participant (`Agent::remove_own_clients`): room-policy-04 §5, "a
    /// user can remove all its clients from the associated MLS group",
    /// the only way out of a fixed-membership room, a one-to-one room
    /// among them, and §8.1.2 `canRemoveOwnClient` in any room. The
    /// other members see a Commit that removes the user's devices and
    /// leaves the participant list as it was. As with [`Store::leave`],
    /// the record stays, as leaving, and becomes left at the sync that
    /// reads that Commit; no later sync brings the room back, only
    /// [`Store::rejoin_unplugged`] here.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`] if the
    /// room is not active at the agent, no client of another user is in
    /// it to commit the removal, or sending fails. A removal the agent
    /// queued is [`Outcome::Queued`], and the record stays active until
    /// the sync after the agent has sent it.
    pub async fn remove_own_clients(&self, key: &str) -> Result<Outcome, ActionError> {
        let uri = self.room_uri(key)?;
        let mut agent = self.agent.lock().await;
        let outcome = update_outcome(agent.remove_own_clients(&uri).await)?;
        if outcome == Outcome::Accepted {
            if let Some(room) = self.state().rooms.get_mut(key) {
                room.status = Status::Leaving;
            }
            self.record([Change::RoomLeft(key.to_owned())]);
        }
        self.want_sync();
        Ok(outcome)
    }

    /// Brings this device back into room `key` after
    /// [`Store::remove_own_clients`] on it (`Agent::rejoin_unplugged`;
    /// bead mimid-1wgh.138.17): an external Commit adding this device, the
    /// user still a participant (room-policy-04 §8.1.1
    /// `canAddOwnClient`), which the other members see. The record becomes
    /// active again at the sync after the hub accepts it, as for any room
    /// the agent is back in.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`] if the
    /// agent is in the room, did not unplug it, or the user is no longer
    /// a participant, or the hub refuses the Commit. A Commit the agent
    /// queued is [`Outcome::Queued`].
    pub async fn rejoin_unplugged(&self, key: &str) -> Result<Outcome, ActionError> {
        let uri = self.room_uri(key)?;
        let mut agent = self.agent.lock().await;
        let outcome = update_outcome(agent.rejoin_unplugged(&uri).await)?;
        drop(agent);
        self.want_sync();
        Ok(outcome)
    }

    /// Rejoins room `key` by external Commit now, where this device holds
    /// its group out of sync or the room is behind a gap
    /// (`Agent::resync`; bead mimid-1wgh.138.11): the Commit adds this
    /// device at the room's current epoch and removes its old leaf, and
    /// the other members see it. The record stays as it is; the next sync
    /// reads the room from the new epoch on.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`] if the
    /// agent is not in the room, its group is in sync and not behind a
    /// gap, the outbox holds entries for it, or the hub refuses the
    /// Commit; the room is then out of sync with no group, and this
    /// tries again (bead mimid-1wgh.138.23). A Commit the agent queued is
    /// [`Outcome::Queued`].
    pub async fn resync(&self, key: &str) -> Result<Outcome, ActionError> {
        let uri = self.room_uri(key)?;
        let mut agent = self.agent.lock().await;
        let outcome = update_outcome(agent.resync(&uri).await)?;
        drop(agent);
        self.want_sync();
        Ok(outcome)
    }

    /// What each sender's domain was seen doing, with its franking mode and
    /// pin (`Agent::peers`; docs/design/peer-posture.md §5.5, decision
    /// mimid-1wgh.371).
    ///
    /// # Errors
    ///
    /// [`AgentError`] if the agent's table cannot be read.
    pub async fn peers(&self) -> Result<Vec<mimid_agent_core::peers::PeerView>, AgentError> {
        self.agent.lock().await.peers()
    }

    /// Clears `domain`'s rows of `kind`, or all of them, a pin included
    /// (`Agent::forget_peer`); returns how many went.
    ///
    /// # Errors
    ///
    /// [`AgentError`] if the agent's table cannot be written.
    pub async fn forget_peer(&self, domain: &str, kind: Option<&str>) -> Result<u64, AgentError> {
        self.agent.lock().await.forget_peer(domain, kind).await
    }

    /// The MLS epoch of room `key` at this device and its epoch
    /// authenticator (RFC 9420 §8.7), for members to compare out of band
    /// (`Agent::epoch`, `Agent::epoch_authenticator`; bead
    /// mimid-1wgh.138.11).
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`] if the
    /// agent holds no group of the room.
    pub async fn epoch(&self, key: &str) -> Result<(u64, Vec<u8>), ActionError> {
        let uri = self.room_uri(key)?;
        let agent = self.agent.lock().await;
        Ok((agent.epoch(&uri)?, agent.epoch_authenticator(&uri)?))
    }

    /// Reads the configured did:webvh log file now and takes it, as the
    /// daemon's watch of the file does (`Agent::refresh_did_webvh_log`;
    /// bead mimid-1wgh.138.11); `None` when no log file is configured. A
    /// newer log is committed to every active room, and the sync loop is
    /// woken so front ends see the new epochs.
    ///
    /// # Errors
    ///
    /// The agent's refusal or a file that cannot be read; nothing changed
    /// then.
    pub async fn refresh_did_webvh(
        &self,
    ) -> Result<Option<mimid_agent_core::DidWebvhApplied>, AgentError> {
        let applied = self.agent.lock().await.refresh_did_webvh_log().await?;
        if applied.as_ref().is_some_and(|applied| !applied.unchanged) {
            self.want_sync();
        }
        Ok(applied)
    }

    /// Refuses a leave of `uri` if it is a fixed-membership room, read
    /// from its `base_room_policy` (`Agent::is_fixed_membership`), before
    /// the agent is asked to send anything: room-policy-04 §5, "Ordinary
    /// users cannot leave or be removed" (decision mimid-1wgh.136, which
    /// reopens decision mimid-1wgh.3.50 for this rule only).
    ///
    /// The hub makes one exception (`is_being_created_by`, decision
    /// mimid-1wgh.89) and this mirrors it: a room whose participant list
    /// is the user alone can be left. The agent reaches that state when
    /// the Commit naming the others fails after the room was hosted, the
    /// hub's refusal of a second one-to-one room for a pair being the
    /// usual case, and `Store::host` then leaves the half-made room
    /// through the agent. Refusing here would strand the user in a room the hub
    /// lets them abandon, and §5's list is the one "specified when they
    /// are created", which a room of its creator alone has not had yet.
    fn check_leave(&self, agent: &mimid_agent_core::Agent, uri: &str) -> Result<(), ActionError> {
        if !agent.is_fixed_membership(uri)? {
            return Ok(());
        }
        if agent.participants(uri)? == [self.user.as_str()] {
            Ok(())
        } else {
            Err(ActionError::FixedMembership)
        }
    }

    /// Deletes room `key` here with everything the store keeps of it
    /// (docs/design/agent-frontends.md §7.9; [`crate::State::remove_room`]):
    /// its record, messages, bans, read positions and attachments waiting
    /// for a retry. A tombstone keeps [`Store::sync`] from storing the
    /// room's events again while the agent can still deliver them. The
    /// agent is not told: [`Store::leave`] first to leave the room too. A
    /// room the agent is still in is not kept out: the next sync makes a
    /// new record for it.
    ///
    /// The deletion is a [`Change::RoomForgotten`]. The blobs of its
    /// attachments stay in the blob store until the next save that writes
    /// the records ([`Store::save`]), which then deletes those nothing
    /// names any more ([`Store::delete_blobs`]). Takes the agent lock, so
    /// it waits for a sync that is running. `None` if there is no such
    /// room.
    ///
    /// This device's queued changes of the room's messages go too, with
    /// the content a queued retraction kept for its undo (bead
    /// mimid-hehk.26), and the bans a queued unban of it lifted (bead
    /// mimid-hehk.297); the agent's outbox still sends them.
    pub async fn forget_room(&self, key: &str) -> Option<ForgottenRoom> {
        let _agent = self.agent.lock().await;
        let removed = self.state().remove_room(key)?;
        let forgotten = ForgottenRoom {
            removed,
            at: std::time::SystemTime::now(),
        };
        self.record([Change::RoomForgotten {
            key: key.to_owned(),
            messages: forgotten.removed.messages.clone(),
            bans: forgotten.removed.bans.clone(),
        }]);
        self.delete_blobs_after_save(forgotten.clone());
        Some(forgotten)
    }

    /// Hides one-to-one room `key` here without leaving it (bead
    /// mimid-2vcw, option B; docs/design/agent-frontends.md §7.29): what a
    /// JMAP Chat destroy of a direct Chat does. The record goes with
    /// everything in it, as [`Store::forget_room`] deletes them, but the
    /// agent stays in the room with every device, and nothing is sent. No
    /// sync makes a record for it again; its next new message does, at
    /// once, as a new record holding that message
    /// ([`crate::State::reveal_hidden_room`]), and so does
    /// [`Store::open_direct`] with the other user. Events of the room
    /// other than new messages are dropped while it is hidden.
    ///
    /// The deletion is a [`Change::RoomForgotten`], and the blobs go as
    /// [`Store::forget_room`] says. Takes the agent lock.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`] if there is no such room record, and
    /// [`ActionError::NotDirect`] if it is not an active one-to-one room.
    pub async fn hide_room(&self, key: &str) -> Result<ForgottenRoom, ActionError> {
        let _agent = self.agent.lock().await;
        let removed = {
            let mut state = self.state();
            let room = state
                .rooms
                .get(key)
                .ok_or_else(|| ActionError::NoSuchRoom(key.to_owned()))?;
            if !room.direct || room.status != Status::Active {
                return Err(ActionError::NotDirect);
            }
            state
                .hide_room(key)
                .ok_or_else(|| ActionError::NoSuchRoom(key.to_owned()))?
        };
        let forgotten = ForgottenRoom {
            removed,
            at: std::time::SystemTime::now(),
        };
        self.record([Change::RoomForgotten {
            key: key.to_owned(),
            messages: forgotten.removed.messages.clone(),
            bans: forgotten.removed.bans.clone(),
        }]);
        self.delete_blobs_after_save(forgotten.clone());
        tracing::debug!(room_id = %forgotten.removed.room.uri, "a one-to-one room was hidden here");
        Ok(forgotten)
    }

    /// Deletes from the blob store the blobs of the attachments of a room
    /// [`Store::forget_room`] deleted, except those in `referenced` (every
    /// blob id that a record or a front end still names, or that a sync
    /// fetched and has not saved yet, [`Store::blobs_in_use`]) and those stored
    /// again since. A blob of the user's own message is the user's upload:
    /// it is deleted only if it was last stored or sent at least
    /// [`crate::blobs::MIN_UNREFERENCED_AGE`] before the room was
    /// forgotten, since RFC 8620 §6 keeps an unreferenced upload that long;
    /// otherwise the blob store's quota deletes it later. Returns how many
    /// it deleted; 0 without a blob store. [`Store::save`] calls it for
    /// every room forgotten since the last save that wrote.
    ///
    /// # Errors
    ///
    /// [`ActionError::Blob`] for the first blob that cannot be deleted;
    /// the rest are then left.
    pub fn delete_blobs(
        &self,
        forgotten: &ForgottenRoom,
        referenced: &BTreeSet<String>,
    ) -> Result<usize, ActionError> {
        let Some(blobs) = self.blobs.get() else {
            return Ok(0);
        };
        let uploads_by = forgotten
            .at
            .checked_sub(MIN_UNREFERENCED_AGE)
            .unwrap_or(std::time::UNIX_EPOCH);
        let mut deleted = 0;
        for id in &forgotten.removed.blobs {
            let stored_by = if forgotten.removed.sent.contains(id) {
                uploads_by
            } else {
                forgotten.at
            };
            if blobs.delete_if_unreferenced(id, referenced, stored_by)? {
                deleted += 1;
            }
        }
        if deleted > 0 {
            // An index entry lives no longer than its blob (bead
            // mimid-1wgh.177.1.45).
            self.prune_reuse(crate::retry::now_secs());
        }
        Ok(deleted)
    }

    /// Sends `text` and the attachments `files` to room `key` as one
    /// `text/plain` MIMI message (`Agent::send_message`: each blob is read
    /// from the blob store, encrypted, uploaded and sent as an
    /// ExternalPart), and records it under `key` as the user's.
    ///
    /// A file sent before whose earlier upload's ExternalPart has not
    /// expired goes as that part, with no second `Upload` (bead
    /// mimid-1wgh.177.1.45): the same plaintext under the earlier random
    /// key and nonce gives the same ciphertext. The message's own file
    /// name and media type are kept.
    ///
    /// A message the agent could not hand to the provider, or whose
    /// answer was lost, is queued in the agent's outbox and sent again at
    /// a later sync: it is recorded as [`Delivery::Pending`], not
    /// refused, and that sync makes the same record
    /// [`Delivery::Delivered`] (or [`Delivery::Failed`] if the hub then
    /// refuses it), with [`Change::MessageChanged`] (bead mimid-7n7n.19).
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`]; [`ActionError::NoBlobStore`],
    /// [`ActionError::NoSuchBlob`] or [`ActionError::Blob`] for the
    /// attachments; [`ActionError::Agent`] if sending fails: the hub
    /// refused it, or it was not sent at all.
    pub async fn send(
        &self,
        key: Key,
        room: &str,
        text: &str,
        files: &[OutgoingFile],
    ) -> Result<Message, ActionError> {
        self.send_with(key, room, text, files, MessageExpiry::default())
            .await
    }

    /// [`Store::send`] of a message that disappears as `expiry` asks
    /// ([`crate::expiry`]; docs/design/agent-frontends.md §7.20, §7.22):
    /// its `senderExpiresAt`, cut to the whole second, goes as the MIMI
    /// `expires`, and its read rule as a relative `expires` or, beside a
    /// `senderExpiresAt`, in [`crate::expiry::READ_EXPIRY_KEY`]; the
    /// record keeps the expiry, so the user's own copy goes at the
    /// sender's time too.
    ///
    /// # Errors
    ///
    /// Those of [`Store::send`], and [`ActionError::Expiry`] for a
    /// `senderExpiresAt` not ahead of now or more than a year ahead, or an
    /// `expiresAfterReadSeconds` of more than a year; nothing is then
    /// sent.
    pub async fn send_with(
        &self,
        key: Key,
        room: &str,
        text: &str,
        files: &[OutgoingFile],
        expiry: MessageExpiry,
    ) -> Result<Message, ActionError> {
        let mut options = SendOptions::new();
        options.expiry = expiry;
        self.send_message(key, room, text, files, &options).await
    }

    /// [`Store::send`] with `options`: an expiry as for
    /// [`Store::send_with`], the message it replies to, sent as
    /// `inReplyTo` and kept in the record ([`Message::in_reply_to`],
    /// [`Message::in_reply_to_id`]), and its topic ([`Topic`]), sent as
    /// `topicId` and kept as [`Message::topic_id`]. Its
    /// [`SendOptions::body_type`] is the text part's media type, and that
    /// of the text part when attachments make the body a MultiPart, and
    /// is kept as [`Message::body_type`]; plain is the `text/plain` every
    /// message had before mentions.
    ///
    /// # Errors
    ///
    /// Those of [`Store::send_with`]; [`ActionError::NoSuchMessage`] for a
    /// reply to a message the store does not hold,
    /// [`ActionError::NotReferable`] for one to a notice or to a message
    /// of another room, and [`ActionError::Agent`] with
    /// `AgentError::Invalid` for a [`Topic::Id`] that
    /// [`crate::convert::is_sendable_topic_id`] refuses. Nothing is then sent.
    #[tracing::instrument(
        level = "debug",
        name = "store_send",
        skip_all,
        fields(
            user = %self.user,
            room_id = %room,
            files = files.len(),
            msgid = tracing::field::Empty
        )
    )]
    pub async fn send_message(
        &self,
        key: Key,
        room: &str,
        text: &str,
        files: &[OutgoingFile],
        options: &SendOptions,
    ) -> Result<Message, ActionError> {
        let expiry = crate::expiry::to_whole_seconds(options.expiry);
        crate::expiry::check_outgoing(&expiry, now_ms())?;
        let uri = self.room_uri(room)?;
        let reply = match &options.in_reply_to {
            Some(target) => {
                Some(self.reply_to(room, target, options.in_reply_to_version.as_ref())?)
            }
            None => None,
        };
        let topic = self.sent_topic(options)?;
        let (outgoing, attachments) = self.read_files(files).await?;
        // Uploaded before the agent is locked, through the connection for
        // attachments, so that an upload keeps no other send or sync
        // waiting (decision mimid-1wgh.184). Text too long to send
        // uploads nothing.
        if !outgoing.is_empty() && text.len() > mimid_agent_core::MAX_TEXT_LEN {
            return Err(AgentError::Invalid("message too long".to_owned()).into());
        }
        let mut uploaded = Vec::with_capacity(outgoing.len());
        let now = crate::retry::now_secs();
        for (file, attachment) in outgoing.iter().zip(&attachments) {
            // The same plaintext sent before its earlier upload expires
            // reuses that ExternalPart (bead mimid-1wgh.177.1.45): the
            // key and nonce are the earlier random ones, so the same
            // plaintext gives the same ciphertext and no second Upload.
            // The message's own file name and media type are kept.
            let reused = self
                .reuse_sent(&attachment.sha256, &file.content, now)
                .map(|mut part| {
                    part.content_type = file.content_type.clone();
                    part.filename = file.filename.clone();
                    part.description = String::new();
                    mimid_agent_core::UploadedAttachment::from(part)
                });
            match reused {
                Some(upload) => uploaded.push(upload),
                None => {
                    let upload = self.provider().upload_attachment(file).await?;
                    self.record_sent(&attachment.sha256, &attachment.blob_id, upload.part())
                        .await;
                    uploaded.push(upload);
                }
            }
        }
        // The agent stays locked until the record is in: the agent has
        // journaled the message as this user's own (docs/design/
        // agent-frontends.md §3 step 10), and a sync in between would
        // store that entry before this record exists, and this one
        // again.
        let mut agent = self.agent.lock().await;
        let mut content = crate::expiry::content_options(&expiry);
        content.text_content_type = wire_content_type(options.body_type);
        content.media_reaction = options.media_reaction;
        content.in_reply_to = reply.as_ref().map(|(_, id)| *id);
        content.topic_id = topic.clone().map(String::into_bytes).unwrap_or_default();
        content.extensions.extend(
            options
                .extensions
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
        let (extensions, _) = crate::content::kept_extensions(&mimi_content::Extensions {
            sender_uri: None,
            room_uri: None,
            other: content.extensions.clone(),
        });
        let sent = Sending::of(
            agent
                .send_uploaded_with(&uri, text, &uploaded, &content)
                .await,
        )?;
        // The id the agent computed, on the outermost span of this send:
        // every line written below it names the message (bead
        // mimid-604m).
        let span = tracing::Span::current();
        if !span.is_disabled() {
            span.record("msgid", crate::blobs::hex(&sent.message_id.0).as_str());
        }
        let mut state = self.state();
        let seq = state.take_seq();
        let message = Message {
            key,
            room: room.to_owned(),
            seq,
            sender: Sender::User(self.user.clone()),
            mimi_id: Some(Octets(sent.message_id.0)),
            aliases: Vec::new(),
            accepted_at: sent.accepted_at,
            // Its arrival is the hub's acceptance (record::Message).
            received_at: sent.accepted_at,
            sender_msg_id: sender_msg_id(sent.accepted_at, &sent.message_id),
            body: text.to_owned(),
            body_type: options.body_type,
            in_reply_to: reply.as_ref().map(|(r, _)| r.clone()),
            in_reply_to_id: reply.map(|(_, id)| Octets(id.0)),
            topic_id: topic,
            attachments,
            extensions,
            reactions: Vec::new(),
            calls: Vec::new(),
            edit_history: Vec::new(),
            edited_at: None,
            deleted: None,
            kept_frank: None,
            sender_client: None,
            sender_trust: None,
            notice: None,
            withheld: None,
            expiry,
            read_at: None,
            read_disposition: None,
            delivery: sent.delivery,
            delivery_receipts: BTreeMap::new(),
            ext: BTreeMap::new(),
        };
        state.insert_message(message.clone());
        drop(state);
        drop(agent);
        self.record([Change::MessageAdded(message.key.clone())]);
        if !expiry.is_none() {
            self.want_expiry();
        }
        self.want_sync();
        Ok(message)
    }

    /// Sends a call to join (mimi-content-10 §5.10;
    /// docs/design/agent-frontends.md §7.24) to room `key`, after `text`
    /// if it is not empty (`Agent::send_session_link`): the call's URL as
    /// an ExternalPart of disposition `session` with its description,
    /// nothing uploaded, and the call's `expires` as the part's. The
    /// message disappears as `expiry` asks, as for [`Store::send_with`],
    /// and is recorded under `key` as the user's, with the call.
    ///
    /// # Errors
    ///
    /// [`ActionError::InvalidCall`] for a URL that is no `https` or `wss`
    /// link or a description over
    /// [`crate::content::MAX_CALL_DESCRIPTION_CHARS`];
    /// [`ActionError::NoSuchRoom`]; [`ActionError::Expiry`] as for
    /// [`Store::send_with`]; [`ActionError::Agent`] if sending fails.
    /// Nothing is sent on any but the last. A send whose outcome is
    /// unknown is recorded as pending, as for [`Store::send`].
    pub async fn send_call(
        &self,
        key: Key,
        room: &str,
        text: &str,
        call: &Call,
        expiry: MessageExpiry,
    ) -> Result<Message, ActionError> {
        if !call.is_link() {
            return Err(ActionError::InvalidCall(
                "the URL is not an https or wss link",
            ));
        }
        if call.description.chars().count() > crate::content::MAX_CALL_DESCRIPTION_CHARS {
            return Err(ActionError::InvalidCall("the description is too long"));
        }
        let expiry = crate::expiry::to_whole_seconds(expiry);
        crate::expiry::check_outgoing(&expiry, now_ms())?;
        let uri = self.room_uri(room)?;
        // Held until the record is in, as in Store::send_with.
        let mut agent = self.agent.lock().await;
        let options = crate::expiry::content_options(&expiry);
        let sent = Sending::of(
            agent
                .send_session_link(
                    &uri,
                    text,
                    &call.url,
                    &call.description,
                    call.expires.unwrap_or(0),
                    &options,
                )
                .await,
        )?;
        let mut state = self.state();
        let seq = state.take_seq();
        let message = Message {
            key,
            room: room.to_owned(),
            seq,
            sender: Sender::User(self.user.clone()),
            mimi_id: Some(Octets(sent.message_id.0)),
            aliases: Vec::new(),
            accepted_at: sent.accepted_at,
            received_at: sent.accepted_at,
            sender_msg_id: sender_msg_id(sent.accepted_at, &sent.message_id),
            body: text.to_owned(),
            body_type: BodyType::Plain,
            in_reply_to: None,
            in_reply_to_id: None,
            topic_id: None,
            attachments: Vec::new(),
            extensions: Vec::new(),
            reactions: Vec::new(),
            calls: vec![Call {
                expires: call.expires.filter(|&at| at != 0),
                ..call.clone()
            }],
            edit_history: Vec::new(),
            edited_at: None,
            deleted: None,
            kept_frank: None,
            sender_client: None,
            sender_trust: None,
            notice: None,
            withheld: None,
            expiry,
            read_at: None,
            read_disposition: None,
            delivery: sent.delivery,
            delivery_receipts: BTreeMap::new(),
            ext: BTreeMap::new(),
        };
        state.insert_message(message.clone());
        drop(state);
        drop(agent);
        self.record([Change::MessageAdded(message.key.clone())]);
        if !expiry.is_none() {
            self.want_expiry();
        }
        self.want_sync();
        Ok(message)
    }

    /// The content of `files` from the blob store, as the agent sends
    /// them and as the message records them; a blob the user may not read
    /// ([`Store::may_read_blob`]) is [`ActionError::NoSuchBlob`]. Every
    /// blob is touched and read under one hold of the directory's lock
    /// ([`crate::blobs::BlobStore::touch_and_get_all`]), so another user's sweep,
    /// eviction or deletion cannot take one between the touch and the
    /// read, or between two attachments, before the message that names
    /// them is recorded (decision mimid-1wgh.68; bead mimid-hehk.317).
    /// The lock is let go before any network I/O.
    async fn read_files(
        &self,
        files: &[OutgoingFile],
    ) -> Result<(Vec<OutgoingAttachment>, Vec<Attachment>), ActionError> {
        if files.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let io = self.io_parts();
        let files = files.to_vec();
        offload(move || read_files_io(&io, &files)).await
    }

    /// The room URI and first MIMI message ID of message `key`, which the
    /// user may edit or retract.
    fn editable(&self, key: &str) -> Result<Editable, ActionError> {
        let state = self.state();
        let message = state
            .messages
            .get(key)
            .ok_or_else(|| ActionError::NoSuchMessage(key.to_owned()))?;
        let uri = state
            .rooms
            .get(&message.room)
            .map(|room| room.uri.clone())
            .ok_or_else(|| ActionError::NoSuchRoom(message.room.clone()))?;
        let first = message
            .mimi_id
            .ok_or_else(|| ActionError::NotEditable(key.to_owned()))?;
        if message.aliases.len() >= MAX_ALIASES {
            return Err(ActionError::TooManyVersions);
        }
        Ok(Editable {
            uri,
            first: mimi_content::MessageId(first.0),
            expiry: message.expiry,
            in_reply_to: message
                .in_reply_to_id
                .map(|id| mimi_content::MessageId(id.0)),
            topic_id: message.topic_id.clone(),
            extensions: crate::content::sent_extensions(&message.extensions),
        })
    }

    /// Edits the user's message `key` to `text` of `body_type`
    /// (decision mimid-1wgh.65): the edit goes to the room as MIMI content
    /// with `replaces` naming the first version and the text part's media
    /// type set from `body_type` (a GFM-MIMI Markdown mention edit is not
    /// flattened to plain text), then the record takes it,
    /// at the hub's acceptance time, with the old body kept as a revision
    /// ([`crate::State::edit_message`]) and the edit's ID as an alias. That
    /// the user sent the message is the caller's to check.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchMessage`], [`ActionError::NoSuchRoom`] for a
    /// message of a room the store does not hold,
    /// [`ActionError::NotEditable`], [`ActionError::TooManyVersions`], and
    /// [`ActionError::Agent`] if sending fails. An edit the agent queued
    /// is applied, at the time it was queued, and is
    /// [`Outcome::Queued`] (module documentation).
    pub async fn edit(
        &self,
        key: &str,
        text: &str,
        body_type: BodyType,
    ) -> Result<(Message, Outcome), ActionError> {
        let Editable {
            uri,
            first,
            expiry,
            in_reply_to,
            topic_id,
            extensions,
        } = self.editable(key)?;
        // The edit carries the message's expiry, inReplyTo, topicId and
        // extensions, which it cannot change (mimi-content-10 §9.3; docs/design/agent-frontends.md
        // §7.20).
        let mut options = crate::expiry::content_options(&expiry);
        options.text_content_type = wire_content_type(body_type);
        options.in_reply_to = in_reply_to;
        options.topic_id = topic_id.map(String::into_bytes).unwrap_or_default();
        options.extensions.extend(extensions);
        // Locked until the alias is in, as in Store::send.
        let mut agent = self.agent.lock().await;
        let sent = Sending::of(
            agent
                .send_edit_with(&uri, &first, text, &options, self.silent_edits())
                .await,
        )?;
        let edited = {
            let mut state = self.state();
            let edited_at = state.messages.get(key).and_then(|m| m.edited_at);
            state.edit_message(key, text.to_owned(), body_type, sent.accepted_at);
            state.add_alias(key, &sent.message_id);
            sent.keep(&mut state, key, || Undo::Edit { edited_at });
            state.messages.get(key).cloned()
        };
        drop(agent);
        Ok((self.changed_message(key, edited)?, sent.outcome()))
    }

    /// Retracts the user's message `key` for everyone (decision
    /// mimid-1wgh.65): the retraction goes to the room, then the record
    /// loses its content at the hub's acceptance time
    /// ([`crate::State::retract_message`]) and takes the retraction's ID as
    /// an alias. That the user sent the message is the caller's to check.
    /// Its attachments' blobs go after the next save that writes, if
    /// nothing names them then (`Store::drop_blobs`; bead
    /// mimid-hehk.291); a retraction the agent queued keeps them until
    /// it is sent, and the sweep takes them after ([`Store::sweep_blobs`]).
    /// If the message is deleted or expires before the hub answers, the
    /// queued change and the content it kept go with it
    /// ([`crate::State::delete_message`]); the agent's outbox still sends the
    /// retraction (bead mimid-hehk.26).
    ///
    /// # Errors
    ///
    /// As [`Store::edit`].
    pub async fn retract(&self, key: &str) -> Result<(Message, Outcome), ActionError> {
        let Editable { uri, first, .. } = self.editable(key)?;
        // Locked until the alias is in, as in Store::send.
        let mut agent = self.agent.lock().await;
        let sent = Sending::of(
            agent
                .send_retraction(&uri, &first, self.silent_edits())
                .await,
        )?;
        let (retracted, taken) = {
            let mut state = self.state();
            let before = state.messages.get(key).map(Content::of);
            // retract_message takes these with the content; keep them for
            // the undo if the hub refuses the retraction (bead
            // mimid-hehk.336).
            let pending_attachments: Vec<_> = state
                .pending_attachments
                .iter()
                .filter(|pending| pending.message == key)
                .cloned()
                .collect();
            let taken = before
                .as_ref()
                .map(|b| blobs_of(&b.attachments))
                .unwrap_or_default();
            state.retract_message(key, sent.accepted_at);
            if let Some(before) = before {
                sent.keep(&mut state, key, || Undo::Retraction {
                    before: Box::new(before),
                    pending_attachments,
                });
            }
            state.add_alias(key, &sent.message_id);
            (state.messages.get(key).cloned(), taken)
        };
        drop(agent);
        // Gone everywhere, as at an expiry: the user's uploads too. A
        // queued retraction still names them (`Store::blobs_in_use`), so
        // they stay until the sweep (bead mimid-hehk.291).
        self.drop_blobs(taken, std::time::SystemTime::now());
        Ok((self.changed_message(key, retracted)?, sent.outcome()))
    }

    /// Reacts with `reaction` to message `message` (mimi-content-10
    /// §5.3; `Agent::send_reaction`), naming the version of it whose
    /// reference octets are `version`, or its latest, as a reply does
    /// ([`SendOptions::in_reply_to_version`]), and keeps the reaction on
    /// the message under `key`, at the hub's acceptance time.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchMessage`], [`ActionError::NotReferable`] for
    /// a notice, [`ActionError::NoSuchRoom`], and [`ActionError::Agent`]:
    /// `AgentError::Invalid` for an empty reaction or one over
    /// `MAX_REACTION_LEN` octets, else the agent's or the hub's refusal.
    /// A reaction the agent queued is kept, and is [`Outcome::Queued`].
    pub async fn react(
        &self,
        key: Key,
        message: &str,
        version: Option<&crate::convert::MessageRef>,
        reaction: &str,
    ) -> Result<(Message, Outcome), ActionError> {
        let room = self
            .state()
            .messages
            .get(message)
            .map(|m| m.room.clone())
            .ok_or_else(|| ActionError::NoSuchMessage(message.to_owned()))?;
        let uri = self.room_uri(&room)?;
        let (_, target) = self.reply_to(&room, message, version)?;
        // Locked until the reaction is in, as in Store::send.
        let mut agent = self.agent.lock().await;
        let sent = Sending::of(agent.send_reaction(&uri, &target, reaction).await)?;
        let reacted = {
            let mut state = self.state();
            state.add_reaction(
                message,
                Reaction {
                    key,
                    sender: self.user.clone(),
                    reaction: reaction.to_owned(),
                    mimi_id: Octets(sent.message_id.0),
                    in_reply_to: Octets(target.0),
                    accepted_at: sent.accepted_at,
                    sender_client: None,
                    sender_trust: None,
                },
            );
            sent.keep(&mut state, message, || Undo::Reaction);
            state.messages.get(message).cloned()
        };
        drop(agent);
        Ok((self.changed_message(message, reacted)?, sent.outcome()))
    }

    /// Takes back the user's reaction `reaction` to message `message`
    /// (mimi-content-10 §5.7, "Unlike"; `Agent::send_unreaction`), with
    /// every other part of the same reaction message, and removes them
    /// from the message. The unlike names the version the reaction named
    /// (§9.3: a replacement changes only the NestedPart). Silent as edits are ([`Store::set_silent_edits`]).
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchMessage`], [`ActionError::NoSuchReaction`] if
    /// the message holds no reaction of that key that the user sent,
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`]. A take-back
    /// the agent queued is applied to the record at once, at the time it
    /// was queued, and is [`Outcome::Queued`] (module documentation).
    pub async fn unreact(
        &self,
        message: &str,
        reaction: &str,
    ) -> Result<(Message, Outcome), ActionError> {
        let (room, mimi_id, target) = {
            let state = self.state();
            let record = state
                .messages
                .get(message)
                .ok_or_else(|| ActionError::NoSuchMessage(message.to_owned()))?;
            let own = record
                .reactions
                .iter()
                .find(|r| r.key == reaction && r.sender == self.user)
                .ok_or_else(|| ActionError::NoSuchReaction(reaction.to_owned()))?;
            (record.room.clone(), own.mimi_id, own.in_reply_to)
        };
        let uri = self.room_uri(&room)?;
        let mut agent = self.agent.lock().await;
        let sent = Sending::of(
            agent
                .send_unreaction(
                    &uri,
                    &mimi_content::MessageId(mimi_id.0),
                    &mimi_content::MessageId(target.0),
                    self.silent_edits(),
                )
                .await,
        )?;
        let now = {
            let mut state = self.state();
            let reference = message_ref(&mimi_content::MessageId(mimi_id.0));
            let reactions = state.remove_reactions(message, &reference);
            sent.keep(&mut state, message, || Undo::Unreaction { reactions });
            state.messages.get(message).cloned()
        };
        drop(agent);
        Ok((self.changed_message(message, now)?, sent.outcome()))
    }

    /// Marks message `key` deleted here at `at`, in milliseconds, unless
    /// it is deleted already; nothing is sent. The record keeps its
    /// content (a front end hides it) and what it kept for reports. False
    /// if there is no such message.
    pub fn mark_deleted(&self, key: &str, at: u64) -> bool {
        let mut state = self.state();
        let Some(message) = state.messages.get_mut(key) else {
            return false;
        };
        if message.deleted.is_none() {
            message.deleted = Some(Deletion { at, for_all: false });
            drop(state);
            self.record([Change::MessageChanged(key.to_owned())]);
        }
        true
    }

    /// A [`Change::MessageChanged`] of `key`, after an edit or retraction
    /// was sent and recorded; the record as it is now.
    fn changed_message(&self, key: &str, now: Option<Message>) -> Result<Message, ActionError> {
        self.want_sync();
        let message = now.ok_or_else(|| ActionError::NoSuchMessage(key.to_owned()))?;
        self.record([Change::MessageChanged(key.to_owned())]);
        Ok(message)
    }

    /// Deletes message `key` here, in every front end, with a tombstone
    /// so the journal does not bring it back ([`crate::State::delete_message`]);
    /// nothing is sent. This device's queued changes of the message go
    /// too, with the content a queued retraction kept for its undo (bead
    /// mimid-hehk.26); the agent's outbox still sends them. Its
    /// attachments' blobs go after the next save
    /// that writes, if nothing names them then (`Store::drop_blobs`;
    /// bead mimid-hehk.291), except that the user's own message's are the
    /// user's uploads, which go only if last stored or sent at least
    /// [`MIN_UNREFERENCED_AGE`] ago, as [`Store::delete_blobs`] says; the
    /// sweep takes them later ([`Store::sweep_blobs`]).
    pub fn delete_message(&self, key: &str) -> Option<Message> {
        let message = self.state().delete_message(key)?;
        self.record([Change::MessageDeleted(key.to_owned())]);
        let now = std::time::SystemTime::now();
        let stored_by = if message.sender == Sender::User(self.user.clone()) {
            now.checked_sub(MIN_UNREFERENCED_AGE)
                .unwrap_or(std::time::UNIX_EPOCH)
        } else {
            now
        };
        self.drop_blobs(blobs_of(&message.attachments), stored_by);
        Some(message)
    }

    /// Bans `user` in room `key` (`Agent::ban`: one Commit that gives the
    /// user the room's "banned" role and removes all their clients), and
    /// records the ban under `ban_key`, with the user as banner, `reason`
    /// and `expires_at` (milliseconds), both local. The agent stays locked
    /// until the ban is recorded, so a sync cannot record the room's new
    /// ban first and twice.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`] if the ban
    /// fails. A ban the agent queued is recorded as one accepted, and is
    /// [`Outcome::Queued`].
    pub async fn ban(
        &self,
        ban_key: Key,
        key: &str,
        user: &str,
        reason: Option<String>,
        expires_at: Option<u64>,
    ) -> Result<(Ban, Outcome), ActionError> {
        let uri = self.room_uri(key)?;
        let mut agent = self.agent.lock().await;
        let outcome = update_outcome(agent.ban(&uri, user).await)?;
        let ban = Ban {
            key: ban_key,
            room: key.to_owned(),
            user: user.to_owned(),
            banned_by: self.user.clone(),
            reason,
            expires_at,
            ext: BTreeMap::new(),
        };
        self.state().bans.insert(ban.key.clone(), ban.clone());
        self.refresh_participants(&agent, key, &uri);
        self.record([
            Change::BanAdded(ban.key.clone()),
            Change::RoomChanged(key.to_owned()),
        ]);
        self.want_sync();
        Ok((ban, outcome))
    }

    /// Sets the local `reason` and `expires_at` (milliseconds) of ban
    /// `key`; false if there is no such ban.
    pub fn set_ban_terms(
        &self,
        key: &str,
        reason: Option<String>,
        expires_at: Option<u64>,
    ) -> bool {
        let mut state = self.state();
        let Some(ban) = state.bans.get_mut(key) else {
            return false;
        };
        ban.reason = reason;
        ban.expires_at = expires_at;
        drop(state);
        self.record([Change::BanChanged(key.to_owned())]);
        true
    }

    /// Lifts ban `key`: the user is unbanned in its room if the room still
    /// holds them banned (`Agent::unban`: the member role again, no client
    /// added), and the record goes. A ban the room no longer holds is only
    /// removed. None if there is no such ban.
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] if the unban fails; the record then stays.
    /// An unban the agent queued removes the record as one accepted, and
    /// is [`Outcome::Queued`].
    pub async fn unban(&self, key: &str) -> Result<Option<(Ban, Outcome)>, ActionError> {
        let mut agent = self.agent.lock().await;
        let Some(ban) = self.state().bans.get(key).cloned() else {
            return Ok(None);
        };
        let outcome = update_outcome(self.lift_ban(&mut agent, &ban).await)?;
        let uri = {
            let mut state = self.state();
            state.bans.remove(key);
            // Kept until the sync sees whether the hub took the unban
            // (crate::queued; bead mimid-7n7n.30).
            if outcome == Outcome::Queued {
                state
                    .lifted_bans
                    .retain(|b| !(b.room == ban.room && b.user == ban.user));
                state.lifted_bans.push(ban.clone());
            }
            state.rooms.get(&ban.room).map(|r| r.uri.clone())
        };
        self.record([Change::BanLifted(key.to_owned())]);
        if let Some(uri) = uri {
            self.refresh_participants(&agent, &ban.room, &uri);
            self.record([Change::RoomChanged(ban.room.clone())]);
        }
        self.want_sync();
        Ok(Some((ban, outcome)))
    }

    /// Kicks each of `users` from room `key` (`Agent::kick`): their
    /// clients leave the group and they stay participants. One Commit per
    /// user.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchRoom`], and [`ActionError::Agent`] for the
    /// first kick that fails; the kicks before it stay made. A kick the
    /// agent queued is [`Outcome::Queued`].
    pub async fn kick(&self, key: &str, users: &[String]) -> Result<Outcome, ActionError> {
        let uri = self.room_uri(key)?;
        let mut agent = self.agent.lock().await;
        let result = async {
            let mut outcome = Outcome::Accepted;
            for user in users {
                outcome = outcome.and(update_outcome(agent.kick(&uri, user).await)?);
            }
            Ok(outcome)
        }
        .await;
        // The records change with the agent's member change, at the sync.
        self.want_sync();
        result
    }

    /// Reports the received messages `keys`, all of one room, to the
    /// room's hub through the user's server (`Agent::report_abuse`), with
    /// what each kept for reports ([`crate::report::KeptFrank`]): franked
    /// ones as protocol-07 §5.9 `AbusiveMessage`s, unfranked ones
    /// unverified (decisions mimid-1wgh.59, mimid-1wgh.60). The messages
    /// are checked in order.
    ///
    /// # Errors
    ///
    /// [`ActionError::NotReportable`] for the first message that keeps
    /// nothing, [`ActionError::NotOneRoom`] at the first of another room,
    /// [`ActionError::Unreadable`] if what one kept does not decode, and
    /// [`ActionError::Agent`] if the report cannot be made. Nothing is then
    /// sent, except for the last.
    pub async fn report(
        &self,
        keys: &[Key],
        reason: AbuseType,
        note: &str,
    ) -> Result<Reported, ActionError> {
        let mut room: Option<String> = None;
        let mut messages = Vec::with_capacity(keys.len());
        for key in keys {
            let kept = self
                .state()
                .messages
                .get(key)
                .and_then(|m| m.kept_frank.clone())
                .ok_or_else(|| ActionError::NotReportable(key.clone()))?;
            match &room {
                None => room = Some(kept.room.clone()),
                Some(first) if *first == kept.room => {}
                Some(_) => return Err(ActionError::NotOneRoom),
            }
            let message = crate::blobs::unhex(&kept.message)
                .ok_or_else(|| AgentError::Invalid("not hex".to_owned()))
                .and_then(|bytes| {
                    if kept.unverified {
                        decode_unverified_message(&bytes).map(ReportedMessage::Unfranked)
                    } else {
                        decode_abusive_message(&bytes).map(ReportedMessage::Franked)
                    }
                })
                .map_err(ActionError::Unreadable)?;
            messages.push(message);
        }
        let Some(room) = room else {
            return Err(ActionError::Agent(AgentError::Invalid(
                "no messages to report".to_owned(),
            )));
        };
        let agent = self.agent.lock().await;
        let outcome = agent.report_abuse(&room, &messages, reason, note).await?;
        Ok(Reported { room, outcome })
    }

    /// Records a person for `user` under `key`, with `display_name`, the
    /// user's local name for them, as first seen now: blocked if the user
    /// blocked them and then forgot them, since a block outlives the
    /// forget (decision mimid-1wgh.251). With a self room
    /// (docs/design/self-room.md §5.3), the contact and its name go to the
    /// user's other devices ([`crate::self_state::queue`]).
    pub fn add_person(&self, key: Key, user: &str, display_name: Option<String>) -> Person {
        // The record and its op together, against a merge's application
        // (Store::self_state_turn).
        let _turn = self.self_state_turn();
        let person = self.add_person_here(key, user, display_name, false);
        self.queue_self_state(Op::Contact(Contact {
            user: person.user.clone(),
            present: true,
            name: person.display_name.clone(),
            base: None,
        }));
        person
    }

    /// [`Store::add_person`] on this device only, blocked or not: what a
    /// self-state op received applies ([`crate::self_state::apply`]).
    pub(crate) fn add_person_here(
        &self,
        key: Key,
        user: &str,
        display_name: Option<String>,
        blocked: bool,
    ) -> Person {
        let mut state = self.state();
        // A block that outlived a forget is the new record's (decision
        // mimid-1wgh.251).
        let blocked = state.take_forgotten_block(user) || blocked;
        let person = Person {
            key,
            user: user.to_owned(),
            display_name,
            did: None,
            did_keys: Vec::new(),
            did_changed_at: None,
            clients: None,
            first_seen: now_ms(),
            blocked,
            verified_scid: None,
            verified_at: None,
            ext: BTreeMap::new(),
        };
        state.insert_person(person.clone());
        drop(state);
        self.record([Change::PersonAdded(person.key.clone())]);
        person
    }

    /// Sets the user's name for person `key`; false if there is no such
    /// person. With a self room, a name that changed goes to the user's
    /// other devices (docs/design/self-room.md §5.3).
    pub fn rename_person(&self, key: &str, display_name: Option<String>) -> bool {
        // The record and its op together, against a merge's application
        // (Store::self_state_turn).
        let _turn = self.self_state_turn();
        let Some((user, changed)) = self.rename_person_here(key, display_name.clone()) else {
            return false;
        };
        if changed {
            self.queue_self_state(Op::Contact(Contact {
                user,
                present: true,
                name: display_name,
                base: None,
            }));
        }
        true
    }

    /// [`Store::rename_person`] on this device only: the person's user
    /// URI and whether the name changed, or `None` if there is no such
    /// person.
    pub(crate) fn rename_person_here(
        &self,
        key: &str,
        display_name: Option<String>,
    ) -> Option<(String, bool)> {
        let mut state = self.state();
        let person = state.people.get_mut(key)?;
        let changed = person.display_name != display_name;
        person.display_name = display_name;
        let user = person.user.clone();
        drop(state);
        self.record([Change::PersonChanged(key.to_owned())]);
        Some((user, changed))
    }

    /// Blocks or unblocks person `key`; false if there is no such
    /// person. While blocked, nothing that person sends becomes a record
    /// (`crate::sync`'s `store_message`).
    ///
    /// Forward-looking only: what already arrived stays, and unblocking
    /// brings nothing back, the dropped messages never having been
    /// written. The person is told nothing. With a self room, a change
    /// goes to the user's other devices, which drop what that person
    /// sends from when it reaches them (docs/design/self-room.md §5.3).
    pub fn block_person(&self, key: &str, blocked: bool) -> bool {
        // The record and its op together, against a merge's application
        // (Store::self_state_turn).
        let _turn = self.self_state_turn();
        let Some((user, changed)) = self.block_person_here(key, blocked) else {
            return false;
        };
        if changed {
            self.queue_self_state(Op::Block(Block {
                user,
                blocked,
                base: None,
            }));
        }
        true
    }

    /// [`Store::block_person`] on this device only: the person's user URI
    /// and whether it changed, or `None` if there is no such person.
    pub(crate) fn block_person_here(&self, key: &str, blocked: bool) -> Option<(String, bool)> {
        let mut state = self.state();
        let person = state.people.get_mut(key)?;
        let user = person.user.clone();
        if person.blocked == blocked {
            return Some((user, false));
        }
        person.blocked = blocked;
        drop(state);
        self.record([Change::PersonChanged(key.to_owned())]);
        Some((user, true))
    }

    /// Forgets person `key` and their devices' records, their name and
    /// verifications with them; the user gets a new record when next
    /// seen, and their devices are then first seen again. With a self
    /// room, the user's other devices forget the contact too
    /// (docs/design/self-room.md §5.2: the "absent" tombstone).
    ///
    /// A block is not forgotten (decision mimid-1wgh.251): a blocked
    /// person's messages are still dropped, with no record to show
    /// ([`crate::State::forgotten_blocks`]), and a record made for them
    /// again is blocked, until an explicit unblock. Only the contact goes
    /// to the other devices, which keep the block the same way; no Block
    /// op is sent.
    pub fn forget_person(&self, key: &str) -> Option<Person> {
        // The record and its op together, against a merge's application
        // (Store::self_state_turn).
        let _turn = self.self_state_turn();
        let person = self.forget_person_here(key)?;
        self.queue_self_state(Op::Contact(Contact {
            user: person.user.clone(),
            present: false,
            name: None,
            base: None,
        }));
        Some(person)
    }

    /// [`Store::forget_person`] on this device only, the block kept as
    /// there.
    pub(crate) fn forget_person_here(&self, key: &str) -> Option<Person> {
        let (person, clients) = {
            let mut state = self.state();
            let user =
                mimid_agent_core::uri::normalized_uri(&state.people.get(key)?.user).into_owned();
            let clients: Vec<Key> = state
                .clients
                .values()
                .filter(|c| c.user == user)
                .map(|c| c.key.clone())
                .collect();
            let person = state.remove_person(key)?;
            if person.blocked {
                state.forgotten_blocks.insert(user);
            }
            (person, clients)
        };
        self.record(
            std::iter::once(Change::PersonForgotten(key.to_owned()))
                .chain(clients.into_iter().map(Change::ClientForgotten)),
        );
        Some(person)
    }

    /// Sets read position `key` in room `room`: the last message read and
    /// when (milliseconds). The room need not be one the store holds.
    /// Every message of the room up to the one read, in history order, is
    /// read ([`Store::mark_read`]; docs/design/agent-frontends.md §7.22),
    /// which may delete some.
    ///
    /// With `[self_room] share_reads` ([`Store::set_share_reads`]), the
    /// read op for the user's other devices
    /// ([`crate::self_state::queue::read_op`]) is held and sent with the
    /// other reads after `READ_SYNC_DELAY`, or `READ_SYNC_MAX_DELAY`
    /// after the first held ([`crate::self_state::read_timer`]);
    /// without, nothing is sent (decision mimid-1wgh.226).
    pub fn set_read_position(
        &self,
        key: Key,
        room: Key,
        message: Option<Key>,
        at: Option<u64>,
    ) -> ReadPosition {
        let mut state = self.state();
        let position = state
            .read_positions
            .entry(key.clone())
            .or_insert_with(|| ReadPosition {
                key,
                room: room.clone(),
                message: None,
                at: None,
                ext: BTreeMap::new(),
            });
        position.room = room;
        position.message = message;
        position.at = at;
        let position = position.clone();
        // Every message up to the one read is read, for the read rules
        // (docs/design/agent-frontends.md §7.22) and for MIMI read
        // receipts (decision mimid-1wgh.11.11.4).
        let read: Vec<Key> = position
            .message
            .as_ref()
            .and_then(|last| state.messages.get(last))
            .map(|last| (last.accepted_at, last.seq))
            .map(|upto| {
                state
                    .messages
                    .values()
                    .filter(|m| m.room == position.room && (m.accepted_at, m.seq) <= upto)
                    .filter(|m| m.read_at.is_none())
                    .filter(|m| matches!(&m.sender, Sender::User(u) if *u != self.user))
                    .map(|m| m.key.clone())
                    .collect()
            })
            .unwrap_or_default();
        let when = position.at.unwrap_or_else(now_ms);
        let shared = crate::self_state::queue::read_op(&state, &position, when);
        drop(state);
        self.record([Change::ReadPositionMoved(position.key.clone())]);
        for key in read {
            self.mark_read(&key, when);
        }
        if let Some(read) = shared {
            self.queue_read(&read);
        }
        position
    }

    /// Forgets read position `key`.
    pub fn forget_read_position(&self, key: &str) -> Option<ReadPosition> {
        let position = self.state().read_positions.remove(key)?;
        self.record([Change::ReadPositionForgotten(key.to_owned())]);
        Some(position)
    }

    /// Allows `user` at every scope where they have an outstanding
    /// request, or for any room when there is none (`Agent::allow`, a
    /// Consent/set `grant`; decision mimid-1wgh.369). Their invites are
    /// joined from the next [`Store::sync`] under
    /// [`crate::InvitePolicy::FromAllowed`] for the scopes allowed.
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] if the server refuses or cannot be reached.
    pub async fn allow(&self, user: &str) -> Result<(), ActionError> {
        self.agent.lock().await.allow(user).await?;
        // A pending invite from them is joined at the sync.
        self.want_sync();
        Ok(())
    }

    /// Allows `user` for `room` only (`Agent::allow_in_room`, a
    /// Consent/set `grant`; decision mimid-1wgh.369). The any-room form
    /// is [`Store::allow`].
    ///
    /// # Errors
    ///
    /// As [`Store::allow`].
    pub async fn allow_in_room(&self, user: &str, room: &str) -> Result<(), ActionError> {
        self.agent.lock().await.allow_in_room(user, room).await?;
        // A pending invite from them for this room is joined at the sync.
        self.want_sync();
        Ok(())
    }

    /// Refuses `user` at every scope where they have an outstanding
    /// request, or for any room when there is none (`Agent::deny`, a
    /// Consent/set `revoke`; decision mimid-1wgh.369).
    ///
    /// # Errors
    ///
    /// As [`Store::allow`].
    pub async fn deny(&self, user: &str) -> Result<(), ActionError> {
        self.agent.lock().await.deny(user).await?;
        self.want_sync();
        Ok(())
    }

    /// Refuses `user` for `room` only (`Agent::deny_in_room`, a
    /// Consent/set `revoke`; decision mimid-1wgh.369). The any-room form
    /// is [`Store::deny`].
    ///
    /// # Errors
    ///
    /// As [`Store::allow`].
    pub async fn deny_in_room(&self, user: &str, room: &str) -> Result<(), ActionError> {
        self.agent.lock().await.deny_in_room(user, room).await?;
        self.want_sync();
        Ok(())
    }

    /// The account's Consent records as the server holds them, so a
    /// front end can show who has asked and what was decided (bead
    /// mimid-1wgh.93).
    ///
    /// The records are the server's: consent is kept by the provider.
    /// They are listed through the provider handle, without the agent's
    /// lock, when the provider's Consent notice is set (a `Changed`
    /// naming `Consent`, a new subscription, a list that failed, or a
    /// Consent record this agent wrote, as [`Store::allow`] and
    /// [`Store::deny`] do), and
    /// otherwise come from the last list (bead mimid-1wgh.177.1.40.7).
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] if the server cannot be reached.
    pub async fn consents(&self) -> Result<Vec<mimid_agent_core::ConsentRecord>, ActionError> {
        Ok(self.list_consents().await?)
    }

    /// [`Store::consents`] listed again now, whatever the provider has
    /// said since the last list: for a user who asks to see them (the
    /// service's `consents`; bead mimid-1wgh.138.10), who should not be
    /// shown a list the provider's `Changed` has not yet made stale.
    ///
    /// # Errors
    ///
    /// As [`Store::consents`].
    pub async fn consents_now(&self) -> Result<Vec<mimid_agent_core::ConsentRecord>, ActionError> {
        self.provider().mark_changed(Notice::Consent);
        Ok(self.list_consents().await?)
    }

    /// The account's keyMaterial consent policy, read from the provider
    /// now (`GetConsentPolicy`). The provider binds the operation to the
    /// authenticated account (decision mimid-1wgh.369).
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] if the server cannot be reached or refuses.
    pub async fn consent_policy(&self) -> Result<mimid_agent_core::ConsentMode, ActionError> {
        Ok(self.provider().consent_policy().await?)
    }

    /// Sets the account's keyMaterial consent policy
    /// (`SetConsentPolicy`) for this user only; the provider binds it to
    /// the authenticated account (decision mimid-1wgh.369).
    ///
    /// # Errors
    ///
    /// As [`Store::consent_policy`].
    pub async fn set_consent_policy(
        &self,
        mode: mimid_agent_core::ConsentMode,
    ) -> Result<(), ActionError> {
        self.provider().set_consent_policy(mode).await?;
        Ok(())
    }

    /// The automatic reciprocal grants this agent still owes, for a
    /// front end's `consents` listing (decision mimid-1wgh.369).
    pub async fn reciprocal_grants(&self) -> Vec<mimid_agent_core::ReciprocalGrantStatus> {
        self.agent.lock().await.reciprocal_grant_status()
    }

    /// Asks `user` for consent to fetch their KeyPackages for any room,
    /// which inviting them needs (`Agent::request_consent`: a Consent/set
    /// create or `requested` set again; the provider sends protocol-07
    /// §5.7 requestConsent to the user's provider).
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] if the server refuses or cannot be reached.
    pub async fn request_consent(&self, user: &str) -> Result<(), ActionError> {
        self.agent.lock().await.request_consent(user).await?;
        Ok(())
    }

    /// Withdraws the request [`Store::request_consent`] made to `user`
    /// (`Agent::cancel_consent`; protocol-07 §5.7 `cancel`). A decision
    /// the user already made stays.
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`]: `AgentError::Invalid` if this user never
    /// asked `user`, and the server's refusal.
    pub async fn cancel_consent(&self, user: &str) -> Result<(), ActionError> {
        self.agent.lock().await.cancel_consent(user).await?;
        Ok(())
    }

    /// The user's devices as the server lists them (`Agent::devices`;
    /// docs/design/binary-live-stream.md §10.1), asked through the
    /// provider handle without holding the agent across the request.
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] if the server cannot be reached.
    pub async fn devices(&self) -> Result<Vec<mimid_agent_core::Device>, ActionError> {
        let own = self.agent.lock().await.signature_public_key().to_vec();
        Ok(self.provider().devices(&own).await?)
    }

    /// [`Store::consents`] as the agent's error: the cached records, or a
    /// new list when the Consent notice is set or nothing was listed yet.
    /// A list that fails sets the notice again (invariant I4).
    pub(crate) async fn list_consents(
        &self,
    ) -> Result<Vec<mimid_agent_core::ConsentRecord>, AgentError> {
        let provider = self.provider();
        if !provider.take_changed(Notice::Consent)
            && let Some(cached) = self.cached_consents()
        {
            return Ok(cached);
        }
        let number = self
            .consent_lists
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match provider.consents().await {
            Ok(records) => {
                let mut cache = self
                    .consents
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if number > cache.0 {
                    *cache = (number, Some(records.clone()));
                }
                Ok(records)
            }
            Err(error) => {
                provider.mark_changed(Notice::Consent);
                Err(error)
            }
        }
    }

    /// The Consent records as last listed, if any list answered.
    pub(crate) fn cached_consents(&self) -> Option<Vec<mimid_agent_core::ConsentRecord>> {
        self.consents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .clone()
    }

    /// Forgets the user's device `id`, such as a lost one: its Client
    /// record is destroyed and its leaves removed from the rooms this
    /// device shares with it (`Agent::forget_device`). The membership
    /// changes reach the records at the next [`Store::sync`].
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] for this device, an unknown id, or a server
    /// that cannot be reached.
    pub async fn forget_device(
        &self,
        id: &str,
    ) -> Result<mimid_agent_core::ForgottenDevice, ActionError> {
        let forgotten = self.agent.lock().await.forget_device(id).await?;
        self.want_sync();
        Ok(forgotten)
    }

    /// Joins pending invite `number`, whatever the invite policy says
    /// (`Agent::join`), and returns the room's URI. The room's record and
    /// messages come with the next [`Store::sync`].
    ///
    /// A join that fails because the Welcome cannot be joined from
    /// leaves the invite pending and records the room in the catalogue
    /// as [`crate::record::SightingKind::Lapsed`] (docs/design/room-catalogue.md
    /// §3.3; decision mimid-1wgh.335). Nothing is sent. A Welcome the
    /// agent refuses because it names a room it cannot be for (bead
    /// mimid-hehk.114) is sighted the same way, but the agent drops its
    /// invite, so the next [`Store::sync`] removes the invite's record.
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] if there is no such invite or joining fails.
    pub async fn accept_invite(&self, number: u64) -> Result<String, ActionError> {
        let joined = self.agent.lock().await.join(number).await;
        let uri = match joined {
            Ok(uri) => uri,
            Err(e) => {
                if crate::catalogue::welcome_unusable(&e) {
                    self.sight_invite(number, crate::record::SightingKind::Lapsed);
                }
                return Err(e.into());
            }
        };
        self.state().invites.retain(|i| i.number != number);
        self.record([Change::InviteGone(number)]);
        // The room's record and messages come with the sync.
        self.want_sync();
        Ok(uri)
    }

    /// [`Store::accept_invite`], with `key` the key the room's record
    /// takes when the sync makes it ([`crate::State::invite_room_keys`]), so
    /// that a front end that showed the invite as an object keeps its
    /// id. The key must be one no record has; a room that already has a
    /// record keeps its own.
    ///
    /// # Errors
    ///
    /// As [`Store::accept_invite`]; the key is then not kept.
    pub async fn accept_invite_as(&self, number: u64, key: Key) -> Result<String, ActionError> {
        let room = self
            .state()
            .invites
            .iter()
            .find(|i| i.number == number)
            .and_then(|i| i.room.clone());
        // Kept before the join, so a sync that runs as soon as the agent
        // is free finds it.
        if let Some(room) = &room {
            self.state().invite_room_keys.insert(room.clone(), key);
        }
        let joined = self.accept_invite(number).await;
        if joined.is_err()
            && let Some(room) = &room
        {
            self.state().invite_room_keys.remove(room);
        }
        joined
    }

    /// Declines pending invite `number` (`Agent::decline_invite`; decision
    /// mimid-1wgh.358), whatever the invite policy says: it is no longer
    /// pending ([`Change::InviteGone`]), and the user leaves the room the
    /// inviter's Commit added them to, as draft-ietf-mimi-arch-03 §2 has
    /// it ("reject (leave)"). The other members see a leave
    /// ([`Declined::Leaving`]), or in a fixed-membership room the user
    /// cannot leave the removal of every device of theirs
    /// ([`Declined::Unplugging`]), or, when another device of the user
    /// accepted the room, the removal of this device alone
    /// ([`Declined::RemovingThisDevice`]; bead mimid-1wgh.138.25); no
    /// record of the room is made here.
    /// [`Declined::Kept`] says when nothing was sent, and why: this
    /// device's leaf then stays in the group. Declining a user's invites
    /// for good is [`Store::deny`].
    ///
    /// Before its record goes, the invite's room is recorded in the
    /// catalogue as [`crate::record::SightingKind::Declined`], with its
    /// inviter and the name its Welcome carried, unless the Welcome could
    /// not be read (docs/design/room-catalogue.md §3.3).
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] if there is no such invite, the provider has
    /// not been reached since an offline start (the invite stays
    /// pending), or the agent's state cannot be saved. Proposals the
    /// agent queued are [`Declined::Leaving`], [`Declined::Unplugging`]
    /// or [`Declined::RemovingThisDevice`] with `queued`, not an error.
    pub async fn decline_invite(&self, number: u64) -> Result<Declined, ActionError> {
        let declined = self.agent.lock().await.decline_invite(number).await?;
        self.sight_invite(number, crate::record::SightingKind::Declined);
        self.state().invites.retain(|i| i.number != number);
        self.record([Change::InviteGone(number)]);
        // The next save, the sync's, publishes the change.
        self.want_sync();
        Ok(declined)
    }
}

/// [`Store::read_files`] on the blocking pool: the blob reads, their
/// SHA-256 and the one hold of the directory's lock.
fn read_files_io(
    io: &StoreIo,
    files: &[OutgoingFile],
) -> Result<(Vec<OutgoingAttachment>, Vec<Attachment>), ActionError> {
    if files.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let blobs = io.blobs().ok_or(ActionError::NoBlobStore)?;
    let now = std::time::SystemTime::now();
    for file in files {
        // Another user's blob is no such blob (bead mimid-hehk.67).
        if !io.may_read_blob(&file.blob_id) {
            return Err(ActionError::NoSuchBlob(file.blob_id.clone()));
        }
    }
    // One hold of the directory's lock for every attachment: no other
    // user's sweep, eviction or deletion can take one between its touch
    // and its read, or between two of them (bead mimid-hehk.317). It is
    // let go before the upload's network I/O.
    let contents = blobs.touch_and_get_all(files.iter().map(|file| file.blob_id.as_str()), now)?;
    let mut outgoing = Vec::with_capacity(files.len());
    let mut attachments = Vec::with_capacity(files.len());
    for (file, content) in files.iter().zip(contents) {
        let content = content.ok_or_else(|| ActionError::NoSuchBlob(file.blob_id.clone()))?;
        attachments.push(Attachment {
            blob_id: file.blob_id.clone(),
            file_name: file.file_name.clone(),
            media_type: file.media_type.clone(),
            size: content.len() as u64,
            sha256: hex(&Sha256::digest(&content)),
            // Sent attachments carry no AV metadata: the sender's hints
            // are not read from a client and not sent (decision
            // mimid-1wgh.44.46).
            width: None,
            height: None,
            duration: None,
            alt: None,
        });
        outgoing.push(OutgoingAttachment {
            content,
            content_type: file.media_type.clone(),
            filename: file.file_name.clone(),
        });
    }
    Ok((outgoing, attachments))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::*;

    /// The text log `emit` writes through the format the binaries use
    /// when `[log] format` is text.
    fn text_log(emit: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                // A test's buffer: a panic mid-write leaves nothing to
                // keep consistent.
                self.0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, emit);
        let bytes = sink
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        String::from_utf8(bytes).unwrap()
    }

    /// Bead mimid-hehk.353: a provider's answer text in a queued send's
    /// cause is outside text. It is logged as one quoted, escaped value,
    /// so it cannot forge a log line or another field.
    #[test]
    fn queued_provider_errors_cannot_forge_log_lines() {
        let forged = "provider down\n2026-12-16T00:00:00Z  INFO forged=yes\u{1b}[2J\u{202e}";
        let sent = text_log(|| {
            let cause = AgentError::Method {
                method: "send".to_owned(),
                kind: "unavailable".to_owned(),
                description: forged.to_owned(),
                retry_after: None,
            };
            let queued = Sending::of(Err(AgentError::Queued {
                message_id: mimi_content::MessageId([7; 32]),
                cause: Box::new(cause),
            }));
            assert!(queued.is_ok(), "the send is queued");
        });
        assert_eq!(sent.lines().count(), 1, "{sent}");
        assert!(!sent.contains(forged), "{sent}");
        assert!(!sent.contains('\u{1b}'), "{sent}");
        assert!(!sent.contains('\u{202e}'), "{sent}");
        assert!(sent.contains(r"provider down\n2026"), "{sent}");

        let updated = text_log(|| {
            let cause = AgentError::Refused {
                what: "the request".to_owned(),
                // The hostile text is the hub's description, not a
                // code: a code is a protocol name (bead mimid-hehk.187).
                code: mimid_agent_core::code::REFUSED.to_owned(),
                description: Some(forged.to_owned()),
            };
            let outcome = update_outcome(Err(AgentError::UpdateQueued {
                what: format!("adding {forged}"),
                cause: Box::new(cause),
            }));
            assert!(matches!(outcome, Ok(Outcome::Queued)), "{outcome:?}");
        });
        assert_eq!(updated.lines().count(), 1, "{updated}");
        assert!(!updated.contains(forged), "{updated}");
        assert!(!updated.contains('\u{1b}'), "{updated}");
        assert!(!updated.contains('\u{202e}'), "{updated}");
        assert!(updated.contains(r"provider down\n2026"), "{updated}");
    }

    /// canBan 0x000a, canKick 0x000c, canSendMessage 0x0100,
    /// canReceiveMessage 0x0101 (room-policy-04 §10.2).
    fn roles(roles: &[(u32, &str, &[u16])]) -> RoomRoles {
        RoomRoles {
            participants: Vec::new(),
            names: roles
                .iter()
                .map(|(i, n, _)| (*i, (*n).to_owned()))
                .collect(),
            capabilities: roles.iter().map(|(i, _, c)| (*i, c.to_vec())).collect(),
        }
    }

    /// Oracle: decision mimid-1wgh.203 part 3 as Mark decided it
    /// (2026-12-02), by hand: a role qualifies by capability (admin: any
    /// moderation capability; member: canSendMessage and none), never
    /// role 0 or 1; among several, the one named "admin" or "member",
    /// then the lowest index. A room whose roles carry no capabilities
    /// goes by the names alone.
    #[test]
    fn roles_are_chosen_by_capability_then_by_name() {
        let named = roles(&[
            (1, "banned", &[]),
            (2, "member", &[256, 257]),
            (3, "admin", &[10, 256]),
            (4, "moderator", &[10, 12, 256]),
            (5, "participant", &[256]),
        ]);
        assert_eq!(Role::Admin.index_in(&named), Ok(3));
        assert_eq!(Role::Member.index_in(&named), Ok(2));

        // Bug mimid-7n7n.29: "admin" without powers, "member" without
        // canSendMessage; neither is chosen.
        let figurehead = roles(&[
            (1, "banned", &[10]),
            (2, "member", &[257]),
            (3, "moderator", &[10, 12, 256]),
            (4, "admin", &[256, 257]),
            (5, "participant", &[256, 257]),
        ]);
        assert_eq!(Role::Admin.index_in(&figurehead), Ok(3));
        assert_eq!(Role::Member.index_in(&figurehead), Ok(4));

        let unnamed = roles(&[
            (3, "moderator", &[10]),
            (4, "bouncer", &[12]),
            (5, "a", &[256]),
            (6, "b", &[256]),
        ]);
        assert_eq!(Role::Admin.index_in(&unnamed), Ok(3));
        assert_eq!(Role::Member.index_in(&unnamed), Ok(5));

        // Roles 0 and 1 are never chosen, whatever they hold.
        let none = roles(&[
            (0, "admin", &[10, 256]),
            (1, "member", &[256]),
            (2, "reader", &[257]),
            (3, "admin", &[256]),
        ]);
        assert_eq!(Role::Admin.index_in(&none), Err(NoRole::NoModeration));
        assert_eq!(Role::Member.index_in(&none), Ok(3));
        let silent = roles(&[(2, "member", &[257]), (3, "admin", &[10])]);
        assert_eq!(Role::Member.index_in(&silent), Err(NoRole::NoSender));

        // No capabilities known: the names alone.
        let names_only = RoomRoles {
            participants: Vec::new(),
            names: vec![(2, "member".to_owned()), (3, "admin".to_owned())],
            capabilities: Vec::new(),
        };
        assert_eq!(Role::Admin.index_in(&names_only), Ok(3));
        assert_eq!(Role::Member.index_in(&names_only), Ok(2));
        let unnamed_only = RoomRoles {
            names: vec![(3, "moderator".to_owned())],
            ..names_only
        };
        assert_eq!(Role::Admin.index_in(&unnamed_only), Err(NoRole::NoName));
        assert_eq!(Role::Member.index_in(&roles(&[])), Err(NoRole::NoName));
    }
}
