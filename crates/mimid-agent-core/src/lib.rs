//! The client engine of mimid-agent (bead mimid-1wgh.13.8): everything a
//! user's device does to take part in MIMI rooms, through the user's own
//! mimid server's live stream (crate `mimid_live`; decision
//! mimid-1wgh.177), the only protocol between agent and server. The
//! operations below are named by the draft-atwood-jmap-chat-mimi-00
//! methods they began as, which jmap-chat-spec ff79fbd removed from that
//! draft (docs/design/binary-live-stream.md Appendix C.6 maps each to its
//! stream message). The device does
//! the MLS work (mimi-mls) and keeps its keys; the server hosts rooms,
//! relays to other providers and stores what arrives.
//!
//! An [`Agent`] is one user on one device:
//!
//! - [`Agent::publish_key_packages`]: KeyPackages for others to add this
//!   user with (KeyPackage/set);
//! - [`Agent::host_room`]: a room hosted by the user's server
//!   (Room/create), with franking, the default room policy and, optionally,
//!   room metadata;
//! - [`Agent::invite`]: KeyMaterial/fetch for another user (any provider),
//!   then a Commit adding them (Room/update);
//! - [`Agent::join`]: accept a Welcome that [`Agent::poll`] reported;
//! - [`Agent::join_own_rooms`]: a new device of the user joins the user's
//!   rooms by external Commit (protocol-07 §3.6, §5.6; GroupInfo/fetch,
//!   then Room/update; decision mimid-1wgh.61);
//! - [`Agent::send_text`] / [`Agent::send_content`]: an application
//!   message (Room/send), with a `frank_aad` item when the room requires
//!   franking;
//! - [`Agent::leave`]: protocol-07 §3.5, proposals another member commits;
//! - [`Agent::kick`], [`Agent::remove`], [`Agent::ban`], [`Agent::unban`],
//!   [`Agent::change_role`]: moderation of another user by one Commit
//!   (room-policy-04 §8.1.2, §8.1.3; decision mimid-1wgh.62), which the
//!   hub allows to the room's admin role;
//! - [`Agent::allow`], [`Agent::deny`], [`Agent::request_consent`],
//!   [`Agent::cancel_consent`], [`Agent::consents`]: Consent/set and
//!   Consent/get;
//! - [`Agent::report_abuse`]: a protocol-07 §5.9 AbuseReport of received
//!   messages ([`ReceivedMessage::reported_message`]), sent to the room's
//!   hub through the server (`Room/reportAbuse`, INVENTED, NOT FROM SPEC;
//!   decision mimid-1wgh.59); unfranked messages go unverified in mimid's
//!   own `abuse_extensions` component (decision mimid-1wgh.60);
//! - [`Agent::poll`]: everything the server stored since the last poll
//!   (the stream's `Subscribe` and `Deliver`s), with each received message's frank checked
//!   ([`frank`], protocol-07 §5.4.1.3), as [`Event`]s for the caller to
//!   turn into its own objects;
//! - [`Agent::stream_wake`]: notified when the stream has received
//!   something, which tells the caller when to poll, and, while its
//!   connection is down, after each reconnection delay ([`RETRY_MIN`]
//!   doubling to [`RETRY_MAX`]), so that the next poll opens it again;
//!   it reads nothing itself.
//!
//! The crate has no UI, no HTTP server and no runtime of its own: its
//! async fns run on the caller's runtime, so a desktop daemon or a mobile
//! app can embed it (mimid-1wgh.39).
//!
//! # State
//!
//! The state directory (created mode 0700; an existing one is held to
//! [`file_mode::check`], as its files are) holds one SQLite database,
//! `mimid.sqlite` ([`DATABASE_FILE`], mode 0600): OpenMLS's store with the
//! identity's private keys and the groups, the agent's state (rooms,
//! pending invites, held messages, the stream's Message position, the digests of
//! sent messages, the device's `did_webvh` credential if it has one, the
//! SCIDs pinned for contacts, and what it read of the provider's last
//! hello, from which it opens when the provider is out of reach), and the
//! delivery journal. OpenMLS
//! writes through the agent's connection with no transaction of its own,
//! so [`Agent::receive`] handles each server Message in one transaction:
//! the secrets it consumes and its events in the journal commit together
//! (bead mimid-1vul.10). A caller may keep its own tables in the same
//! database ([`Agent::database_path`]) and acknowledge in the transaction
//! that stores the events ([`Agent::acknowledge_in`]). The schema version
//! is a row of the `schema_version` table ([`SCHEMA_VERSION`]); another
//! version is refused, and so is a directory of the layout before
//! (`state.json`, `mls.sqlite`): nothing is converted. The database runs
//! in a write-ahead log (decision mimid-1wgh.134), so SQLite's `-wal` and
//! `-shm` files sit beside it, taking its mode; a copy of the state means
//! all three, and a log left by a killed agent is recovered at the next
//! start.
//!
//! # Limitations
//!
//! - An agent opened with its provider out of reach (bead mimid-7n7n.18)
//!   is read-only until it reaches it: a message is queued, but every
//!   Commit, proposal, join, room, invite and KeyPackage is refused
//!   ([`AgentError::NotReached`]), and a did:webvh credential taken at
//! - [`ContentOptions::text_content_type`] types the text part of a
//!   send or edit; it does not make the body Markdown, check it, or
//!   apply to a call signal's or session's own parts. A caller that sets
//!   it is responsible for the media type it names and for escaping the
//!   text as that type requires.
//! - [`Agent::pending_commit_users`] names the users a waiting Commit
//!   adds from its outbox entry, which records them when the Commit is
//!   staged (decision mimid-1wgh.391). An entry written by a version
//!   before that decision has no such record and names nobody, so for
//!   the one sync that sends it, a direct room whose invite was queued
//!   across the upgrade can be hosted a second time (the case bead
//!   mimid-hehk.257 fixed). It is not backfilled at upgrade: a Commit
//!   that adds nobody, which every rekey is, records the same empty
//!   list, so nothing distinguishes the two to backfill from.
//! - A provider's retry budget, circuit breaker and slow-start window
//!   (module `recovery`; decision mimid-1wgh.6.98.1) are in memory, one
//!   per agent: a restart starts closed at the full window with a fresh
//!   budget. The attachment connection is outside them: it has its own
//!   open backoff (decision mimid-1wgh.184).
//! - With a BasicCredential the identity is the user URI, so the devices
//!   of one user present the same identity: mimid members accept that,
//!   but mls-rs refuses two leaves with the same identity (the
//!   multi-device limit H1), so such a room cannot have an mls-rs member.
//!   With a `did_webvh` credential ([`didwebvh`]) the leaves differ.
//! - A Welcome that comes with the RatchetTreeOption `distributionService`
//!   (a mimid hub sends one when the tree does not fit the Welcome's
//!   FanoutMessage, decision mimid-1wgh.81) becomes an invite only once
//!   [`Agent::receive`] has fetched the tree from the room's hub with
//!   GroupInfo/fetch. A fetch the provider did not answer, or answered
//!   `serverFail`, `serverUnavailable`, `rateLimited` or `unauthorized`,
//!   is made again at each later receive, with no limit on the tries; only
//!   another error, or a tree that cannot be used, drops the Welcome. The
//!   hub serves only its current epoch's tree, so a
//!   Welcome whose room has had another Commit before the fetch cannot be
//!   used: it becomes an [`Event::Problem`], and the user has to be
//!   invited again. Welcomes with `httpsUrl` or `outOfBand` become invites
//!   without a tree and fail to join.
//! - [`Agent::join_own_rooms`] joins only rooms a device of the user
//!   accepted, recorded in the Chat's `privateMetadata` on the user's
//!   server (draft-ietf-jmap-metadata-05; decision mimid-1wgh.63), and
//!   joins nothing on a server without it. A device records acceptance
//!   of the rooms it is in at its next [`Agent::join_own_rooms`], so a
//!   room accepted on a device that has not synced since is not joined
//!   yet. A device removed alone withdraws the record until another
//!   device of the user syncs and sets it again. It never joins a room
//!   this device knows, left ones included. Rooms hosted before the
//!   default roles held `canAddOwnClient` refuse new devices. Messages
//!   from before the join are not readable on the new device.
//! - [`Agent::host_room`] sends Room/create through the outbox, with
//!   the group and the creating record written in one transaction. A
//!   request whose answer is lost, or that the server answers
//!   `serverFail`, `serverUnavailable`, `rateLimited` or `unauthorized`,
//!   is sent again with the same bytes by [`Agent::receive`], and the
//!   server answers one it accepted from its 30-day accepted-request
//!   record (bead mimid-hehk.269; findings log F11), or recovers the
//!   stored room after that record aged out. The entry is authoritative:
//!   a retryable Room/create is never removed by the local timer. A
//!   legacy creating record whose entry is gone, which a Chat list fetched
//!   in the same pass does not list and that has no messages or other
//!   outbox entries, is given up after
//!   [`Agent::set_creating_expiry`] (24 hours by default; INVENTED, NOT
//!   FROM SPEC), so a request the hub never got does not keep its group
//!   forever. A room whose bound Chat appears is taken up by
//!   [`Agent::join_own_rooms`], not made again. A self room that
//!   cannot be made is tried again after a wait of a minute to an hour,
//!   kept in memory only, so each restart tries at once (bead
//!   mimid-hehk.107).
//! - [`Agent::receive`] records a Message handled by its Chat's last
//!   handled id, so a catch-up's state writes do not grow with the
//!   backlog (bead mimid-hehk.7). A Message whose provider names no Chat
//!   for it, which a provider keeping to docs/design/binary-live-stream.md
//!   §6.1 does not send, still adds an entry to a list kept until the
//!   receive ends, and each save writes the whole list.
//! - An accepted invite leaves a durable reciprocal grant at the
//!   invite's room scope (decision mimid-1wgh.369). Its obligation is
//!   written with the invite's Commit in the outbox transaction, marked
//!   ready on acceptance (including `merged_already` and an accepted
//!   entry that cannot be applied), and cleared only after the
//!   provider's Ack. A definite refusal removes it. An entry whose
//!   bytes were handed to the provider is ambiguous, so an answer lost,
//!   `wrongEpoch`, or its expiry keeps the obligation ready; an entry
//!   definitely never sent drops it. A pending grant retries with
//!   backoff until a week after it became ready, then warns and ends;
//!   at most [`MAX_RECIPROCAL_GRANTS`] are kept and a new automatic
//!   invitation at the cap is refused before it fetches key material
//!   or makes a consent request. A grant already made is an ordinary
//!   Consent record and is not revoked on leave or removal.
//! - A device keeps at most [`MAX_PENDING_INVITES`] Welcomes for
//!   [`Agent::join`], pending invites and Welcomes waiting for their tree
//!   together: past it a new Welcome evicts the oldest Welcome waiting
//!   for its tree, else the oldest pending invite whose inviter is not a
//!   contact, with an [`Event::Problem`]
//!   naming it, its held messages deleted with it (bead mimid-hehk.318).
//!   A Welcome waiting for its tree goes first because its inviter cannot
//!   be read yet, so a contact's can go that way. When every pending
//!   invite is a contact's, the new one is an [`Event::Problem`] and is
//!   not kept, until the user joins or declines some (bead
//!   mimid-hehk.8). A contact is anyone the user has ever shared a room
//!   with (bead mimid-hehk.324), but the agent knows only the rooms of
//!   now: someone who shared only a room since left is a contact only
//!   if the caller says so ([`Agent::set_contacts`]), as the store does
//!   from its person records. Choosing which invite to
//!   evict stages every pending Welcome once, kept for
//!   [`Agent::invite_details`]. An invite's Welcome and tree, a Welcome
//!   waiting for its tree and the digest of a used Welcome are each
//!   written to a row of their own once, not with every save, and the
//!   octets are not kept in memory once written: they are read back when
//!   the invite is staged or joined, when the tree is fetched, and, for
//!   every Welcome kept, when one is dropped, to tell whether another is
//!   for the same group (beads mimid-hehk.274, mimid-hehk.319). What is
//!   kept of each in memory is its number, room and SHA-256 digest; the
//!   digest is what tells a second copy, so opening the agent reads
//!   every kept Welcome once to compute it. The
//!   messages held for rooms not joined yet are bounded by octets, one
//!   live-stream message's size a room and one for each pending invite
//!   or Welcome waiting for its tree plus one in all, the oldest dropped
//!   first, and deleted with the invite or Welcome whose group they are
//!   for when it is dropped (bead mimid-hehk.284). Each pending
//!   invite's group and each Welcome waiting for its tree has its own
//!   share of that total, and messages for groups no kept Welcome names
//!   (strangers', and those that come before their Welcome) share the
//!   one left, so they push out only each other (bead mimid-hehk.325).
//!   A Welcome's group is read unverified, once when it comes; one this
//!   device cannot open names no group and gets no share, and a message
//!   held before its Welcome came may already have been pushed out of
//!   the shared one. Each is written to a row of its own
//!   once and read back only for its replay (bead mimid-hehk.274); what
//!   is kept of each in memory (its room, time and size) is not bounded
//!   by count, so many tiny messages cost some tens of octets each.
//! - [`Agent::invite_details`] keeps, in memory, what staging each
//!   pending invite's Welcome gave, and stages it again only when its
//!   tree arrives, after a rollback or a restart (bead mimid-hehk.9). A
//!   staging that fails for good discards the invite; one that fails in
//!   this device's storage is not kept, so that Welcome is staged again
//!   at every call, which is every sync, while the storage keeps failing
//!   (bead mimid-hehk.279). Which failures are for good is read from
//!   mimi-mls's error kinds: OpenMLS's own `LibraryError` counts as one,
//!   and an error kind staging is not documented to return does not. A
//!   KeyPackage key lost after its invite was staged is noticed at
//!   [`Agent::join`], which stages the Welcome afresh, and not in the
//!   details.
//! - A KeyPackage's private keys stay until a join consumes them or,
//!   once its lifetime has ended (84 days, mimi-mls's) and
//!   [`KEY_PACKAGE_EXPIRY_MARGIN`] more has passed,
//!   [`Agent::forget_expired_key_packages`] deletes them, which
//!   mimid-agent-store's runner asks for after each sync that succeeds
//!   (bead mimid-hehk.285). Until then the keys of KeyPackages handed out
//!   to peers that never sent a Welcome pile up, as many as are claimed
//!   in one lifetime. One a pending invite's Welcome names is kept while
//!   the invite is. Deleting trusts that a sync that succeeded received
//!   every Welcome the hub took before the sync began.
//! - Any KeyPackages whose publishes got no answer are kept in memory
//!   and sent again ([`Agent::key_package_not_published`]; bead
//!   mimid-hehk.176): a restart forgets them, and their keys then wait
//!   for their expiry, one set per restart at most. One the provider
//!   refuses when sent again keeps its keys likewise, as the first send
//!   may have been taken; and one taken that way is not counted as
//!   outstanding, so the next top-up publishes one more than it needs.
//! - A KeyPackage is renewed ahead of its expiry only by a caller that
//!   asks [`Agent::key_packages_expiring`] and destroys what it names
//!   before topping up, as mimid-agent-store's runner does each round
//!   (bead mimid-hehk.320); [`Agent::publish_key_packages`] alone does
//!   not, and while nothing runs, KeyPackages expire at the provider.
//! - Proposals a hub's operator dropped (decision mimid-1wgh.378) are
//!   discarded only after a Commit of this device's that includes them is
//!   refused: the agent then asks the hub for the epoch's pending
//!   proposals (protocol-07 §5.6) and discards the stored ones it does not
//!   list. The refused change is not made again; the user's next one is.
//!   A list with a proposal that is not a PublicMessage of the epoch
//!   discards nothing.
//! - A proposal this device sent that the hub refuses is discarded from
//!   the group when the refusal ends its outbox entry, so that no peer
//!   Commit could cover it and it must not stop the user's next message
//!   (bead mimid-hehk.167). A proposal another outbox entry still waits
//!   on is kept, and so is every proposal another member sent. While the
//!   refused entry waits for its answer, OpenMLS refuses to send in that
//!   room, as it does with any stored proposal.
//! - [`Agent::leave`] removes every device of the user (room-policy-04
//!   §8.1.2); there is no leaving on one device only. The Removes of the
//!   other devices are proposals of this device, so a room whose roles
//!   lack `canRemoveOwnClient` refuses the leave of a user with several
//!   devices there. A leave is committed by a client of another user; a
//!   room whose only other members are the user's own devices is left at
//!   once on this device and its other devices stay. The same rule makes
//!   another user's client commit a member's credential Update proposal.
//! - [`Agent::remove_own_clients`] (room-policy-04 §5, §8.1.2
//!   `canRemoveOwnClient`) is refused when no client of another user is
//!   in the group, since nobody could commit it. Its participant stays
//!   listed with no client. Nothing brings the user's devices back by
//!   itself: [`Agent::join_own_rooms`] skips the room, since the record
//!   of the user's acceptance is withdrawn, and a new invite cannot add a
//!   user who is still a participant. [`Agent::rejoin_unplugged`] on the
//!   device that removed them does, and so does [`Agent::join_open`],
//!   the user's request, on any device, as after a kick (decision
//!   mimid-1wgh.364). Once
//!   it has rejoined, a new device of the user joins by its next
//!   [`Agent::join_own_rooms`], but the user's other devices that the
//!   unplug took out stay out (bead mimid-1wgh.138.19).
//! - A device whose leave the hub accepted cannot follow the group into
//!   a later epoch (bead mimid-1wgh.198). If a Commit that keeps it is
//!   ever ordered (mimid's hub refuses one, decision mimid-1wgh.6.5; a hub
//!   that let an external Commit drop the Removes would not), the device
//!   cannot read it, and stays `Leaving` until another removal it cannot
//!   see either: it is out of the room in fact, not in name. If
//!   forgetting fails, the hub's acceptance is not recorded and the
//!   proposals go again at the next [`Agent::receive`].
//! - A leave or hub proposal waits for a member to commit it: the first
//!   eligible one at once, the next only after [`LEAVE_COMMIT_STAGGER`]
//!   per rank, counted from when this device first saw it in that epoch,
//!   in memory, and checked only at an [`Agent::receive`] (decision
//!   mimid-1wgh.214). A member back from away may try a Commit the hub
//!   refuses, because another committed first; that is logged, not an
//!   [`Event::Problem`].
//! - [`Event::RemovedWithoutAppDataUpdate`] names the removed client's
//!   user from the tree before the Commit; it is not tested end to end
//!   through a hub with a client lacking AppDataUpdate, only below the
//!   agent (mimi-mls) and at the event and notice level (bead
//!   mimid-4lp4.4).
//! - draft-atwood-mls-didwebvh-credential-01: see [`didwebvh`]. A
//!   BasicCredential agent supports `did_webvh` rooms by default (decision
//!   mimid-1wgh.4.81.23). Contacts are pinned by SCID per agent; a change
//!   is reported as [`Event::IdentityChanged`] for a room the agent is in,
//!   and refused when the agent itself adds the contact, until the user
//!   accepts it with [`Agent::accept_identity`]. The accept is not
//!   journaled: the caller has its answer, and no other consumer learns
//!   of it (decision mimid-1wgh.210).
//! - RFC 9420 §5.3 `x509`: see [`x509`]. Only with anchors
//!   ([`Agent::support_x509`]); another member's certificate that does not
//!   validate is reported as [`Event::CertificateUnverified`] for a room
//!   the agent is in, and refused when the agent itself adds the user. No
//!   revocation, and no `x509` credential of the agent's own.
//! - Every proposal from another member is taken as that member's
//!   protocol-07 §3.5 leave, and the remaining member of another user
//!   with the lowest leaf index commits it. This crate sends no proposals
//!   but the Removes of the user's own clients (a leave,
//!   [`Agent::remove_own_clients`], a declined invite's) and a credential
//!   Update.
//! - Policy edits are those of [`Agent::set_room_access`] (membership
//!   style, and role 0's open join) and the role changes of
//!   moderation; no other role definition edits, no preauthorization
//!   edits, and no room metadata edits but the subject
//!   ([`Agent::set_room_subject`]). External joins are those of
//!   [`Agent::join_own_rooms`], [`Agent::join_known_own_rooms`],
//!   [`Agent::join_open`], [`Agent::rejoin_unplugged`] and
//!   [`Agent::resync`]; no join links or codes.
//! - Moderation: [`Agent::ban`] takes only a current participant;
//!   [`Agent::unban`] gives back the room's role named "member" and adds
//!   no client, and the user's devices do not rejoin by themselves (an
//!   admin removes and invites the user again); a kicked user stays a
//!   participant whose devices do not come back by themselves either,
//!   only each on the user's request ([`Agent::join_open`]; room-policy-04
//!   §2.1, decision mimid-1wgh.364). Every operation is one Commit by
//!   this device; there are no moderation proposals.
//! - A room keeps the `roles_list` it was created with, but for the
//!   `canOpenJoin` capability and the entries of role 0 that
//!   [`Agent::set_room_access`] gives and takes away. Rooms hosted by an
//!   earlier version have no admin role, and in them every member holds
//!   `canChangeRoleDefinitions`, so any member can give itself any
//!   capability (bug mimid-y2hi), until someone changes the role list.
//! - The admin role has no minimum participant count, so if the creator
//!   leaves, the room has no admin (decision mimid-1wgh.56 item 5; bead
//!   mimid-f3bk).
//! - Every connection to the database sets `PRAGMA secure_delete`, so a
//!   deleted row's text is overwritten rather than left in a free page,
//!   but the write-ahead log makes that eventual: the zeroed page goes to
//!   `mimid.sqlite-wal` and `mimid.sqlite` keeps the page that carried the
//!   old text until a checkpoint copies the frame back. Nothing
//!   checkpoints on the delete path, so an embedder that must have a
//!   deletion reach the disk at once runs `PRAGMA wal_checkpoint(TRUNCATE)`
//!   itself (decision mimid-1wgh.134).
//! - One agent at a time per state directory: [`Agent::open`] takes the
//!   directory's lock ([`StateLock`]) and refuses with
//!   [`AgentError::Locked`] while another holds it. Asking the holder to
//!   let go is the embedder's job.
//! - Delivery to users of other providers is the server's job (fanout);
//!   this crate talks only to its own server.
//! - `uri` is a copy of mimid-server code, kept so this crate does not
//!   depend on the server's stack (its HTTP, SQLite and TLS stack has no
//!   place on a phone); the two must stay in step. Component application
//!   is shared through `mimi_protocol::components` (bead mimid-mxm5).
//! - Received messages are returned, not stored: keeping the plaintext is
//!   the caller's job (bead mimid-1wgh.13.12). So is keeping a message's
//!   frank and `application_data` until the user reports it. A text past
//!   [`MAX_RECEIVED_TEXT_LEN`] is the exception: its content is not kept
//!   at all, so it cannot be reported exactly (bead mimid-hehk.308).
//! - [`Agent::report_abuse`] reports messages of one sender, with this
//!   user as `reportingUser` (no anonymous reports, no report without
//!   messages). It does not check the franks again before sending.
//!   Unfranked messages travel in a component only a mimid hub reads
//!   (INVENTED, NOT FROM SPEC; decision mimid-1wgh.60): another hub sees a
//!   report without them, and a mimid hub records them as unverified. A
//!   message whose content has no `senderUri` and `roomUri` cannot be
//!   reported, franked or not (mimid's own messages always carry both). Whether the user may report is the
//!   hub's room policy (`canReportAbuse`), which the default member and
//!   admin roles hold (bead mimid-14bu); [`HostOptions::roles`] can
//!   replace them.

#![forbid(unsafe_code)]

#[cfg(test)]
extern crate self as mimid_agent_core;

mod agent;
pub mod asset;
pub mod backlog;
pub mod backoff;
pub mod binding;
pub mod call_signal;
pub mod didwebvh;
mod error;
pub mod file_mode;
pub mod fingerprint;
pub mod frank;
pub mod groups;
mod hello;
mod journal;
pub mod latency;
mod lock;
pub mod lookup;
pub mod media;
mod outbox;
pub mod peers;
mod provider;
mod recovery;
pub mod self_room;
mod server_tls;
mod state;
mod stream;
pub mod uri;
pub mod users;
pub mod write_gate;
pub mod x509;

#[cfg(feature = "fail-points")]
pub use agent::DeliveryHook;
#[cfg(feature = "fail-points")]
#[doc(hidden)]
pub use agent::FailPoint;
pub use agent::{
    Agent, AgentConfig, ContentOptions, DEFAULT_CREATING_EXPIRY, Declined, Device, DidWebvhApplied,
    Event, ForgottenDevice, HostOptions, IdentityAccepted, InviteDetails, InviteOutcome,
    KEY_PACKAGE_EXPIRY_MARGIN, LEAVE_COMMIT_STAGGER, MAX_NOTE_LEN, MAX_REACTION_LEN,
    MAX_RECEIVED_TEXT_LEN, MAX_REPORTED_MESSAGES, MAX_TEXT_LEN, NotSent, OutgoingAttachment,
    OwnRoomsJoined, PendingInvite, ReceivedMessage, ReportOutcome, ReportedMessage, RoomInfo, Sent,
    UploadedAttachment,
};
pub use binding::SenderBinding;
pub use call_signal::{CallSignal, SignalKind};
pub use didwebvh::{DidWebvhConfig, RoomClient};
pub use error::{AgentError, RequestOutcome, Source, with_causes};
pub use file_mode::WorldAccess;
pub use journal::Receipt;
pub use lock::{LOCK_FILE, REMOVAL_LOCK_FILE, StateLock};
pub use media::MediaSecret;
pub use mimi_content::{ExternalPart, MessageId, MimiContent};
pub use mimi_mls::mls_didwebvh;
pub use mimi_protocol::{AbuseType, AbusiveMessage, UnverifiedAbusiveMessage};
/// The live stream's response codes, as [`AgentError::Refused`]'s
/// `code` carries them.
///
/// Re-exported so that a caller comparing a refusal has the names
/// without depending on `mimid-live` for them (bead mimid-hehk.187).
pub use mimid_live::code;
pub use provider::{
    ACCEPTED_NAMESPACE, ChatList, ConsentMode, ConsentRecord, KeyPackageList, ProviderHandle,
    PublishedKeyPackage,
};
pub use server_tls::ServerTls;
pub use state::RoomStatus;
pub use state::{
    DATABASE_FILE, MAX_PENDING_INVITES, MAX_RECIPROCAL_GRANTS, ReciprocalGrantPhase,
    ReciprocalGrantStatus, SCHEMA_VERSION, StoredRooms, create_database_file, describe_state,
    mark_out_of_sync, rooms_at,
};
#[cfg(feature = "fail-points")]
#[doc(hidden)]
pub use stream::{HeldRequest, Reconnection};
pub use stream::{Notice, RETRY_MAX, RETRY_MIN};
pub use users::{OldSchema, Tenant, UserId};
