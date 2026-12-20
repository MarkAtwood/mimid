//! JMAP Chat (draft-atwood-jmap-chat-00) over a [`mimid_agent_core::Agent`]:
//! the inward face of mimid-agent (bead mimid-1wgh.13.9). The agent does
//! MLS on the user's device; this crate shows its rooms to the user's apps
//! as Chats and Messages, decrypted, the way draft-atwood-jmap-chat-mimi-00
//! §Message Identifiers through §Message Status describe a party that
//! converts MIMI messages.
//!
//! [`AgentChat`] is a crate-jmap `ChatBackend` over a
//! [`mimid_agent_store::Store`], the agent's plaintext records. Objects are
//! kept in crate-jmap's `MemoryBackend`, a projection of the records
//! under their keys; each client write is the store's method for it
//! ([`mimid_agent_store::action`]), which sends what has MIMI meaning
//! through the agent and writes the records, and [`AgentChat::sync`]
//! runs the store's sync, which writes what the agent received into the
//! records, then shows the changed records as JMAP objects and saves. It
//! has no transport and no runtime of its own: a daemon or an app builds a
//! `jmap_server::Dispatcher<()>`, calls [`AgentChat::register`], serves it,
//! and calls `sync` (decision mimid-1wgh.39).
//!
//! # Mapping
//!
//! - **Chat**: one per MIMI room, kind `"group"`, its id the key of the
//!   room's record, which is how this front end records which room a
//!   Chat is bound to (draft-atwood-jmap-chat-mimi-00 §Conventions and
//!   Definitions leaves that to the converting party; there is no
//!   `roomId`, which jmap-chat-spec ff79fbd cut; [`AgentChat::room_of_chat`]),
//!   and the room's `room_name` as `name`. `Chat/set` create of a group Chat hosts a room
//!   named by the Chat's `name` and invites the members of `memberIds`; if
//!   an invite fails the room is left and the create fails. `addMembers`
//!   invites, `removeMembers` of another member removes that user from
//!   the room, and `updateMemberRoles` changes its role in the room; the
//!   hub's room policy decides (decision mimid-1wgh.62). The owner's own
//!   removal, and destroying the Chat, leave the room. Destroying the Chat
//!   also deletes its Messages, ChatBans and attachments here
//!   (docs/design/agent-frontends.md §7.9); the other members keep their
//!   history. Rooms the agent joins become Chats at the next `sync`,
//!   including the user's rooms that a new device joins by external
//!   Commit at each `sync` (`Agent::join_own_rooms`; decision
//!   mimid-1wgh.61).
//! - **Direct Chats** (docs/design/agent-frontends.md §7.29): a
//!   one-to-one room (room-policy-04 §5 `fixed_membership` with
//!   `max_users` 2; the store's `direct` flag) is a Chat of kind
//!   `"direct"` whose `contactId` is the other participant's
//!   ChatContact. `Chat/set` create of a direct Chat hosts such a room
//!   and adds that user in its first Commit, or is `alreadyExists` with
//!   the Chat of the one-to-one room there is.
//! - **members**: the room's participant list, mirrored at each `sync`.
//!   The owner's entry is the accountId; every other participant is a
//!   ChatContact whose `identity` and `login` are its MIMI user URI, made
//!   when first seen (§Senders). A participant whose room role holds a
//!   moderation capability (canKick, canRemoveParticipant, canBan,
//!   canUnban or canChangeUserRole), whatever it is named, is `admin`,
//!   any other `member`, and a banned one (role 1, "banned") is not
//!   listed (decision mimid-1wgh.203).
//! - **Moderation** ([`moderate`]; draft-atwood-jmap-chat-mimi-00
//!   §Moderation, decision mimid-1wgh.62): `ChatBan/set` create and
//!   destroy ban and unban a member of a room-bound Chat through the
//!   agent, and the `Chat/set` patch key `kickMembers` kicks one. Each
//!   participant a room holds in its "banned" role has a ChatBan, made at
//!   `sync` when the ban was made elsewhere.
//! - **Message**: `Message/set` create sends `body` as one `text/plain`
//!   or `text/markdown;variant=GFM-MIMI` part, as `bodyType` asks; with
//!   `replyTo`, naming a Message of the same Chat, as a reply
//!   whose MIMI `inReplyTo` is that Message's current version, its latest
//!   (mimi-content-10 §4.1; [`mimid_agent_store::Store::send_message`]). Received messages with a `text/*` single part are stored with
//!   `bodyType` `text/markdown` for `text/markdown` and `text/plain`
//!   otherwise.
//! - **Edits and retractions** ([`edits`]; §Edits, decision
//!   mimid-1wgh.65): a received message with `replaces` from the original
//!   message's sender edits that Message (`body`, `bodyType`, `editedAt`,
//!   the old body kept in `editHistory`) or, with a NullPart body,
//!   retracts it (`deletedAt`, `deletedForAll`, `body` emptied), and its
//!   own ID becomes an alias, so a reply to any version resolves to the
//!   Message. One from anyone else is refused and reported in
//!   [`SyncReport::problems`]. The owner's `Message/set` update of `body`
//!   on their own Message sends an edit, and `deletedForAll: true` a
//!   retraction, each naming the first version; `deletedAt` alone is a
//!   local deletion.
//! - **Reactions** ([`reactions`]; mimi-content-10 §5.3, §5.7): every
//!   reaction the store keeps is in its Message's `reactions`, keyed by
//!   the reaction message's `senderMsgId`; the owner's patch
//!   `reactions/<senderReactionId>` sends one, and `null` takes it back.
//! - **On behalf of** (docs/design/marmot-bridge.md §3.2;
//!   docs/design/agent-frontends.md §7.28): a received message's
//!   `mimid-on-behalf-of` extension is the Message's vendor property
//!   `mimid.invalid:onBehalfOf`, `{"uri", "name", "src"}`, for a client
//!   to show as "name (via sender)". INVENTED, NOT FROM SPEC: the
//!   property.
//! - **Calls to join** (mimi-content-10 §5.10; docs/design/agent-frontends.md
//!   §7.24): a received part of disposition `session` is never fetched;
//!   an `https` or `wss` URL is a MessageAction of `type`
//!   `urn:ietf:params:jmap:chat:cap:vtc` in `actions` (the description as
//!   its `label`), any other a line of `body`. A `Message/set` create with
//!   one such action sends it as the §5.10 ExternalPart.
//! - **Attachments** (bead mimid-1wgh.14), with a blob store
//!   ([`AgentChat::with_blobs`], a [`BlobStore`] of plaintext files): a
//!   created Message's attachments are read from the store, and
//!   `Agent::send_message` encrypts each, uploads it to the user's mimid
//!   server and sends it as an ExternalPart (mimi-content-10 §4.5) beside
//!   the text; the stored Message keeps the client's Attachments. A
//!   received message's ExternalParts are fetched through the user's
//!   server and decrypted (`Agent::fetch_attachment`), stored, and listed
//!   in `attachments` with the part's file name and media type and the
//!   plaintext's `size` and `sha256`; an AV metadata entry
//!   (draft-mahy-mimi-av-metadata-02) for the part adds
//!   `mimid.invalid:avWidth`, `mimid.invalid:avHeight`,
//!   `mimid.invalid:avDuration` (milliseconds) and `mimid.invalid:avAlt`
//!   when it has them, omitted otherwise (decision mimid-1wgh.387). They
//!   are the sender's rendering claims, never sent over MIMI or used to
//!   allocate or fetch. A message with attachments and no text is stored
//!   with an empty `body`. The account allows
//!   [`MAX_ATTACHMENTS_PER_MESSAGE`] attachments of at most
//!   [`MAX_ATTACHMENT_LEN`] octets each, and none without a store. `senderMsgId` is the ULID of the hub's acceptance time and
//!   the message ID (§Message Identifiers), so sender and receivers agree;
//!   `sentAt` is the hub's acceptance time; `senderId` follows §Senders.
//!   `inReplyTo` resolves to `replyTo` within the Chat; `topicId` follows
//!   §Topics both ways, a created Message's sent exactly as given and a
//!   reply inheriting none (decision mimid-1wgh.212). Own Messages are `deliveryState` `"delivered"` with
//!   `deliveredAt` once the hub accepts them; received ones are
//!   `"delivered"`. One the provider could not be reached for is created
//!   `"pending"` and becomes `"delivered"` when the agent's outbox sends
//!   it, the same Message with the hub's `senderMsgId` and `sentAt`, or
//!   `"failed"` if the hub then refuses it (bead mimid-7n7n.19).
//! - **did:webvh contacts** (draft-atwood-mls-didwebvh-credential-01
//!   §Reference Identifiers; bead mimid-1wgh.4.81.27): a ChatContact whose
//!   user has `did_webvh` leaves in the agent's rooms carries that user's
//!   DID in `did` (draft-atwood-jmap-chat-did-00 §Optional `did` field:
//!   the `id` of the head DID document, not the bare SCID); a user seen
//!   only with BasicCredential leaves has none. It is set again whenever
//!   a room's epoch moves. When the agent reports that a contact's SCID
//!   changed (`Event::IdentityChanged`: another SCID, or a
//!   BasicCredential device for a contact pinned to an SCID), `sync`
//!   stores one plain-text notice Message in the system Chat naming the
//!   contact (its `displayName`, else its user URI), saying the identity
//!   changed and should be verified; `did` changes to the new DID at the
//!   same time, and `didChangedAt` is set (draft-atwood-jmap-chat-did-00
//!   §DID changes; a first binding does not set it, a DID bound again
//!   after it was cleared does; decision mimid-1wgh.289). The notice's `senderId` is the accountId (JMAP Chat has no
//!   system sender; the store keeps it as a notice of the agent's,
//!   `mimid_agent_store::record::Sender::Agent`), and it is stored
//!   once per change, however often and for however many rooms the
//!   agent reports it.
//!   INVENTED, NOT FROM SPEC: the notice and its text.
//! - **Identity trust** ([`trust`]; draft-atwood-jmap-chat-00 §Trust,
//!   §ChatContactDevice, §OwnIdentity, §Verifying a Contact; bead
//!   mimid-7n7n.10.9): each ChatContact carries the comparison code
//!   (`comparisonCode`, `comparisonCodeCovers`), the contact's trust
//!   summary (`trust`), whether the owner verified the code
//!   (`verified`), and the contact's devices now (`devices`), each with
//!   its fingerprint, trust and `verified`; each received Message
//!   carries the sending device and its trust as they were at arrival,
//!   or at an edit or retraction from another device
//!   (`senderDeviceId`, `senderTrust`); each Reaction carries its
//!   reacting device's own pair, independent of the Message's and of
//!   later verification (decision mimid-islt); the account capability
//!   carries the owner's own half and devices (`ownIdentity`, this
//!   device marked `isThisDevice`). `ChatContact/set` sets `verified`,
//!   or a device's
//!   `verified`, with the code or fingerprint the owner was shown,
//!   compared octet for octet under the agent's lock
//!   (`Store::apply_verification`); verifying a contact whose identity
//!   changed accepts the new one. The echoes are never stored.
//! - **Reachability** (draft-atwood-jmap-chat-00 §ChatContact; bead
//!   mimid-1wgh.148): a ChatContact's `reachable` is `true` when at least
//!   one of the user's clients is a leaf of the MLS group of a room this
//!   user shares with them, and `false` otherwise, including before the
//!   first sync has counted (`mimid_agent_store::record::Person::clients`,
//!   the count IRC's `MONITOR` reports as 730 and 731). It is set again
//!   whenever a room's epoch moves. The count itself is not shown.
//! - **Removed for lacking AppDataUpdate** (bead mimid-4lp4.4): when a
//!   Commit that changes the `did_webvh` record removes a client whose
//!   app lacks AppDataUpdate (`Event::RemovedWithoutAppDataUpdate`;
//!   decision mimid-1wgh.4.81.37), `sync` stores one plain-text notice in
//!   that room's Chat, sent by the accountId like the identity notice,
//!   saying the member's app could not take part in a security update
//!   and was removed, and that the member can rejoin. One per room, user
//!   and epoch, however often it is replayed. INVENTED, NOT FROM SPEC:
//!   the notice and its text.
//! - **Messages lost** (decision mimid-1wgh.83): when the agent missed
//!   Commits its server no longer had (deleted after `messageRetention`,
//!   or by the operator) and rejoined the room, or left it as needing a
//!   new invite (`Event::MessagesLost`), `sync` stores one plain-text
//!   notice in that room's Chat, sent by the accountId like the others,
//!   saying that messages from one time to another could not be
//!   delivered. One per gap. INVENTED, NOT FROM SPEC: the notice and its
//!   text.
//!
//!   Decision note (bead mimid-1wgh.4.81.27): the Session does not
//!   advertise `urn:ietf:params:jmap:chat:did`. draft-atwood-jmap-chat-did-00
//!   §Capability and §Mandatory DID Methods let a server advertise it only
//!   if it also advertises `urn:ietf:params:jmap:did` and can resolve
//!   `did:web`, `did:key` and `did:plc`; the agent resolves no DID (it
//!   verifies the did:webvh logs its peers carry in their MLS
//!   credentials). `did` is a property of ChatContact that the server sets
//!   and a client may ignore, so it is set without the capability.
//! - **Provider unreachable** (bead mimid-7n7n.20): when syncs start
//!   failing because the provider cannot be reached, the store's sync
//!   loop stores one plain-text notice in the system Chat, saying so and
//!   that messages sent will be queued (they are
//!   `pending`); when it is back, one more saying that. Nothing more
//!   while the state holds, and an unreachable notice no more often than
//!   `mimid_agent_store::reachability::REACHABILITY_NOTICE_INTERVAL`.
//!   INVENTED, NOT FROM SPEC: the notice and its text.
//! - **The system Chat** (draft-atwood-jmap-chat-00 §The System Chat;
//!   bead mimid-7n7n.28): that notice, and the notices about a person (a
//!   changed or accepted identity, a new device, a certificate that does
//!   not validate, a verification), are stored once, in the store's
//!   system Chat, not in every Chat they concern. It is a Chat of kind
//!   `direct`, made with the first such notice, whose id is the account
//!   capability's `systemChatId` ([`AgentChat::system_chat_id`]) and
//!   whose `contactId` is a ChatContact for the server, not a user:
//!   `identity` and `login` the provider's URI `mimi://<domain>`,
//!   `reachable` false, no `presence` (decision mimid-1wgh.216). Its
//!   notices are that contact's. It is never an MLS room and nothing in
//!   it is sent. Adding its contact to another Chat is `forbidden`; a
//!   direct Chat with it is `alreadyExists`, naming the system Chat; a
//!   Message the owner creates in it is a command, the IRC service's,
//!   kept as the owner's and answered by a notice after it, neither ever
//!   sent (`command`; bead mimid-7n7n.31); a Message in it takes only `readAt`
//!   (and `readDisposition`), `privateMetadata` and `deletedAt`; its contact cannot be destroyed
//!   while it exists (decision mimid-1wgh.218). The owner may destroy
//!   its notices and the Chat itself, with its contact; the next notice
//!   makes a new one under a new id. Room notices (a removal, lost
//!   messages, a refused change) stay in their room's Chat, sent by the
//!   accountId.
//! - **Identity trust** (docs/design/identity-trust.md §6.2; bead
//!   mimid-7n7n.10.8): the store's notices of a contact's new device (or
//!   one of the user's own), of an X.509 certificate that does not
//!   validate (with the certificate's hash and the device's
//!   fingerprint), and of the user accepting an identity or verifying a
//!   person or a device are notice Messages of the system Chat. An
//!   identity notice's `body` ends in a paragraph naming the line to
//!   write in the system Chat, whose commands do it (bead mimid-7n7n.33):
//!   `identity <user>`, and the `accept` or `devices` line where one
//!   applies, the user as `name@domain` where that stands for the URI.
//!   IRC names its `/msg *mimid` lines instead. INVENTED, NOT FROM SPEC:
//!   the paragraph.
//! - **Invites**: [`Options::invites`] decides which Welcomes `sync`
//!   joins; by default only those sent by a user this user allowed
//!   (`Agent::allow`). One it leaves pending is a group Chat in which
//!   the owner's ChatMember has `membership` `invited`
//!   (draft-atwood-jmap-chat-00 §Invitations; decision mimid-1wgh.333):
//!   `acceptInvitation` joins it, and the Chat becomes the room's under
//!   the same id; destroying it declines, which leaves the room the
//!   invite added the user to (decision mimid-1wgh.358), or, when
//!   another device of the user accepted it, removes this device alone
//!   (bead mimid-1wgh.138.25); the destroy says nothing of what the
//!   other members see, and the log does (`jmap_invite_declined`).
//! - **Abuse reports** ([`report`]; decisions mimid-1wgh.59,
//!   mimid-1wgh.60): each received Message keeps its content as received
//!   and its frank, if any, and `Message/reportAbuse`
//!   (draft-atwood-jmap-chat-00 §Message/reportAbuse, as
//!   draft-atwood-jmap-chat-mimi-00 §Reporting Abuse binds it) reports
//!   Messages to the room's hub through the agent, unfranked ones as
//!   unverified.
//! - **Disappearing messages** (docs/design/agent-frontends.md §7.20 to
//!   §7.23; [`mimid_agent_store::expiry`]): `Message/set` create takes
//!   `senderExpiresAt` (sent as the MIMI `expires`, absolute, in whole
//!   seconds; refused with `invalidProperties` when past or more than a
//!   year ahead), `burnOnRead` and `expiresAfterReadSeconds` (sent in
//!   mimid's own extension); a received message shows them. The store
//!   deletes each record at its time, and the Message is hard-deleted:
//!   `destroyed` in `Message/changes`. A read is the owner's `readAt`, or
//!   a `ReadPosition` at or past the Message. `messageExpirySeconds` on a
//!   Chat is the room's local policy, kept in the store.
//! - **Local objects**: ChatContact and ReadPosition writes, `readAt`
//!   (with a client's `readDisposition` beside it, any value, stored as
//!   given; draft-atwood-jmap-chat-00 §ReadDisposition) and
//!   `privateMetadata` on a Message, and destroying a Message change only
//!   this account.
//!
//! # Limitations
//!
//! - Space, SpaceInvite, SpaceBan, CustomEmoji and PresenceStatus writes
//!   are `forbidden`, and `supports_type` is false for them.
//! - The system Chat takes only the IRC service's commands that name no
//!   IRC object, and refuses `password add` (decisions mimid-1wgh.220,
//!   mimid-1wgh.221); `passwords` and `password revoke` need
//!   [`AgentChat::with_credentials`]. It is this device's: the user's other devices
//!   each keep their own. What a client sets on its contact
//!   (`displayName`, `blocked`) stays in the JMAP object and means
//!   nothing to the store.
//! - See [`moderate`] for the limits of bans and kicks; a ChatBan
//!   mirrored from a room whose banner is not known names the accountId
//!   as `bannedBy`.
//! - The store keeps [`CHANGE_LOG_LIMIT`] change-log entries per data
//!   type ([`Options::with_change_log_limit`]); a `/changes` from an older
//!   state is `cannotCalculateChanges` and the client resyncs (decision
//!   mimid-1wgh.66).
//!   Destroying a Chat writes one Message change per Message it held,
//!   so a long history can push a client's state out of the log.
//! - A destroyed Chat's attachments that are the user's own uploads from
//!   the last hour stay in the blob store until its quota deletes them
//!   (RFC 8620 §6); if the save after the destroy fails, all of them stay
//!   until a save succeeds, and a restart before that leaves them to the
//!   quota.
//! - room-policy-04 §5 lets no participant leave a fixed-membership room
//!   (decision mimid-1wgh.136). `Chat/set` destroy of a direct Chat
//!   hides it instead of leaving (docs/design/agent-frontends.md
//!   §7.29); destroy of any other fixed-membership Chat, and an update
//!   taking the owner out of one's members, is `forbidden`.
//! - On a Chat bound to a room, `name`, `description` and `avatarBlobId`
//!   are `forbidden`: they are MLS group state the agent does not change.
//!   Roles map only to "admin" and "member",
//!   the room's roles of those names (draft-atwood-jmap-chat-mimi-00
//!   §Moderation), or in a room without one so named its one moderating
//!   role, or its one other role that may send (decision mimid-1wgh.203
//!   item 6); other roles of a room show as `admin` or `member` by their
//!   capabilities, and the owner's own role cannot be changed.
//! - The account's limits are what the agent takes: `text/plain` and
//!   `text/markdown`, at most `MAX_TEXT_LEN` octets, no threads, and
//!   attachments only with a blob store. A `bodyType` other than those
//!   is `invalidProperties` and a longer body `tooLarge`, from
//!   crate-jmap's checks against those limits.
//! - `Message/set` create with `mentions`, `broadcastMentions`,
//!   `threadRootId` or `subject` is `forbidden`, naming the property, and
//!   so are `replyTo` and `topicId` beside a call to join. A `replyTo` to a
//!   notice, which has no MIMI message ID, is `invalidProperties`.
//! - `burnOnRead` and `expiresAfterReadSeconds` reach only mimid
//!   receivers (an INVENTED extension, decision mimid-1wgh.84); other
//!   implementations keep such a Message. The `Chat/set` update of
//!   `messageExpirySeconds` is honoured only on a room-bound Chat.
//! - A `Message/set` update that combines a reaction with an edit or a
//!   retraction sends the reaction first. If the edit or retraction is
//!   then refused, the reaction has reached the room although the
//!   update answers `notUpdated`; there is no rollback. The local
//!   `readAt`, and `deletedAt` when `deletedForAll` is not set (a local
//!   deletion), of the same update are recorded in the store whatever
//!   the content writes do; a failed retraction records no local
//!   deletion (bead mimid-hehk.163).
//! - Sending attachments needs a server that stores them, and receiving
//!   them one that fetches them, as its live stream hello says
//!   (`stores_assets`, `fetches_assets`; docs/design/binary-live-stream.md);
//!   otherwise a create with
//!   attachments is refused with the agent's error, and a received
//!   attachment is left out and reported.
//! - A received attachment whose fetch fails for a reason that may pass
//!   (the server or the peer's hub unreachable or failing) is kept and
//!   fetched again on later syncs, then added to its Message ([`retry`]).
//!   One that fails for good, or still fails after
//!   [`retry::MAX_ATTEMPTS`], is left out and reported in
//!   [`SyncReport::problems`], as are attachments past
//!   [`MAX_ATTACHMENTS_PER_MESSAGE`], and all of them without a blob
//!   store. A received attachment's media type is not
//!   checked against its content, and an invalid one becomes
//!   `application/octet-stream`.
//! - Unreferenced blobs are deleted when an upload needs room or by the
//!   store's sweep, each user's uploads are held to their own share, and
//!   referenced ones have no quota (see [`BlobStore`]; decision
//!   mimid-1wgh.68). Attachments are fetched one at a time, without the
//!   agent except for one the round's first phase did not foresee,
//!   fetched under the agent in the second phase (`mimid-agent-store`'s
//!   `sync::attachments`). Updating a
//!   Message's `mentions` or `broadcastMentions` is `forbidden`. See [`edits`] for the limits of edits
//!   and retractions.
//! - Received messages from rooms without franking are reported
//!   unverified, in a component only a mimid hub reads; see [`report`]
//!   for its limits.
//! - Received messages with neither text nor attachments, and edits and
//!   retractions of messages not stored here, are not stored;
//!   [`SyncReport::skipped`] lists them. Typing is not sent. MIMI message
//!   status reports (draft-mahy-mimi-message-status-02; §Message Status)
//!   are read: another member's reports fill a sent Message's
//!   `deliveryReceipts`, and another of the owner's clients sets the
//!   owner's `readAt`. A read of a received Message (`Message/set`
//!   `readAt` or a `ReadPosition` at or past it) sends a read report,
//!   unless the Chat's `receiptSharing` is false or the room's
//!   `status_notification_policy` forbids read receipts; the account-level
//!   `PresenceStatus.receiptSharing` preference is not implemented, so
//!   absent the Chat override it is the JMAP default true (decision
//!   mimid-1wgh.11.11.4). A malformed status report is a sync problem
//!   and is not stored as a Message.
//! - A client-settable property this front end does not implement is
//!   refused with `invalidProperties` rather than stored and given back
//!   (the crate's `writable` module; bead mimid-1wgh.156): a Chat's `description` and
//!   `avatarBlobId`, and a Message's `mentions`, `broadcastMentions`,
//!   `subject` and `metadata`. A property kept for
//!   the client is stored and nothing more: a Chat's `pinnedMessageIds`,
//!   `receiveTypingIndicators`, `receiptSharing`, `metadata` and
//!   `privateMetadata`, and a Message's `privateMetadata` and
//!   `readDisposition`.
//! - `ChatContact.blocked` drops every message from that user on
//!   receive, in every room, and is one-sided and silent: nothing of it
//!   reaches the wire, because MIMI has nowhere to put it (bead
//!   mimid-1wgh.155; docs/design/agent-frontends.md §7.42). The sender
//!   stays in the room and the count is [`SyncReport::blocked`].
//! - An invite to a sub-room is not shown as an invited Chat, and an
//!   invite accepted just before a restart may leave its invited Chat
//!   behind, with the room's Chat under a new id (decision
//!   mimid-1wgh.333).
//! - Without [`AgentChat::persisted`] the store is in memory: after a
//!   restart, `sync` makes new Chats (with new ids) for the rooms the
//!   agent is in, without earlier Messages. With it, objects come back
//!   under their ids (see `persist` for its limits), but state strings
//!   are the run's own: after a restart a client's `/changes` from before
//!   it is `cannotCalculateChanges` and the client resyncs.
//! - `/set` methods on Chats and Messages hold the agent while they send,
//!   so they wait for a running `sync` and for the hub.
//! - Accepting a contact's changed identity without verifying it, and
//!   the downgrade to BasicCredential, have no JMAP property
//!   (draft-atwood-jmap-chat-00 §Verifying a Contact): a JMAP user asks
//!   for them in the system Chat (`accept <user> <scid|basic>`).
//! - The identity notice is local to this account: it is not sent to the
//!   room, and a client may show it as the user's own message. A notice is
//!   kept until the client destroys it.
//! - A client may show `ChatContact.reachable` as "online" and a user
//!   read it as "here", as an IRC client does with 730. It is neither:
//!   mimid cannot say whether anyone is at the other end, only whether
//!   anything of theirs is in a shared group, and it is no fresher than
//!   the last sync. The draft forbids a client to present it as
//!   presence; nothing here can make one comply.
//! - `ChatContact/set` refuses `reachable` as it does any server-set
//!   property (RFC 8620 §5.3): an update that changes it fails with
//!   `invalidProperties`, `displayName` or `blocked` beside it included,
//!   but one that repeats the stored value passes as a no-op. Whether
//!   such an update is refused therefore turns on whether the value has
//!   changed since the client last read it.
//! - ChatContact `did` follows the rooms the agent is in; a user who
//!   leaves every room keeps the last DID seen. Per-member did_webvh
//!   status in a Chat (§Negotiation's SHOULD) waits for JMAP Chat
//!   properties (Mark's decision (3) on bead mimid-1wgh.4.81.27).

#![forbid(unsafe_code)]

mod backend;
mod command;
mod convert;
pub mod edits;
pub mod moderate;
mod persist;
mod project;
pub mod push;
mod push_deliver;
pub mod reactions;
mod render;
pub mod report;
pub mod retry;
mod sync;
pub mod trust;
pub mod vtc;
mod vtc_backend;
mod vtc_stream;
mod writable;

pub use backend::{
    AgentChat, CHANGE_LOG_LIMIT, InvitePolicy, MAX_ATTACHMENTS_PER_MESSAGE, Options,
};
pub use mimid_agent_store::blobs::{
    BlobError, BlobInfo, BlobLock, BlobQuota, BlobStore, MAX_ATTACHMENT_LEN,
    MAX_UNREFERENCED_BLOB_BYTES, MAX_UNREFERENCED_BLOBS, MIN_UNREFERENCED_AGE, is_media_type,
};
pub use persist::PersistError;
pub use sync::{SyncError, SyncReport};
pub use vtc::{VtcOptions, demo_ice_servers};
pub use vtc_stream::call_signal_stream;
