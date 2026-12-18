# Agent front ends: one plaintext store, JMAP and IRC over it

Design note for epic mimid-1vul. Written 2026-11-19 against main at
e4e91cd. Status: steps 1 to 8 of §3 are built (2026-11-20). Each step
notes the changes it made to this design.

Mark decided on 2026-11-19 that the IRC front end is native. It is built
into the agent and calls mimid-agent-core directly. It is not a JMAP
client of the agent. The plaintext layer that mimid-agent-jmap owns today
moves into a shared crate. JMAP and IRC become two thin front ends over
it, and one agent can serve both at once.

Line references are to e4e91cd. At that commit `cargo test -p
mimid-agent-jmap -p mimid-agent` passes: 29 unit and 15 integration tests
in mimid-agent-jmap, 18 unit and 8 integration tests in mimid-agent.

## 1. Today

### What mimid-agent-jmap does beyond JMAP translation

`AgentChat` (crates/mimid-agent-jmap/src/backend.rs:126-150) is a
crate-jmap `ChatBackend`. Most of its code is not JMAP translation. It is
the agent's whole plaintext layer, written in JMAP terms.

- **Journal consumer.** `AgentChat::sync`
  (crates/mimid-agent-jmap/src/sync.rs:128-201) is the only caller of
  `Agent::receive` and `Agent::acknowledge`
  (crates/mimid-agent-core/src/agent.rs:2471-2519). It stores every event,
  saves the store file, then acknowledges (sync.rs:187-192). It runs two
  rounds when it joined a room, because a join's held messages come with
  the next poll (sync.rs:132-134).
- **Invites and consent.** The invite policy (backend.rs:51-64) decides
  which Welcomes to join, reading consent records from the agent
  (sync.rs:204-253). Refused invites stay pending in the agent, with no
  JMAP object (crates/mimid-agent-jmap/src/lib.rs:177-178). The agent
  keeps at most `MAX_PENDING_INVITES` (32); past it a new invite evicts
  the oldest pending one from a non-contact, with an `Event::Problem`
  naming it, and is refused only when every pending invite is a
  contact's (beads mimid-hehk.8, mimid-hehk.318). A contact is anyone
  the user has ever shared a room with (Mark 2026-12-13, bead
  mimid-hehk.324): a user in a room the device is in now, or one with
  a person record that is not blocked, which a shared room makes and
  which stays after the room is left, until the user forgets them;
  each sync hands that set to the agent (`Agent::set_contacts`). Consent
  decisions have no JMAP method at all
  (crates/mimid-agent/src/lib.rs:97-100).
- **New devices.** `Agent::join_own_rooms` runs at each sync
  (sync.rs:141-154).
- **Rooms.** Every active room gets a Chat (sync.rs:256-295). Members and
  roles are mirrored from the room: "admin" or member, banned left out
  (sync.rs:303-343).
- **People.** A ChatContact per user URI, made when first seen
  (sync.rs:347-384). Each contact's did:webvh DID is refreshed when any
  room's epoch moves (sync.rs:169-186, sync.rs:563-626).
- **Message history.** Received messages are stored once, deduplicated by
  (Chat, the 10 reference octets of the MIMI message ID)
  (sync.rs:658-723; the `Links` map, backend.rs:110-118). The stable id is
  `senderMsgId`, a ULID of the hub's acceptance time and the reference
  octets (crates/mimid-agent-jmap/src/convert.rs:25-29). Replies resolve
  within the Chat (sync.rs:696-701).
- **Notices.** The identity-change notice and the
  removed-without-AppDataUpdate notice are stored as Messages from the
  accountId, once per key (sync.rs:460-545). Keys and texts are at
  sync.rs:942-1015.
- **Attachments.** Received ExternalParts are fetched, decrypted and put in
  the blob store (sync.rs:733-809). Fetches that may succeed later are
  kept and retried with backoff (crates/mimid-agent-jmap/src/retry.rs;
  sync.rs:846-916). Sent attachments are read from the blob store and
  passed to `Agent::send_message` (backend.rs:514-588).
- **Edits and retractions.** Received ones are checked against the
  original sender and applied (crates/mimid-agent-jmap/src/edits.rs:137-242).
  The owner's edits and retractions are sent first and then stored
  (edits.rs:253-317). Each Message keeps its first MIMI message ID and
  its aliases in a `MimiIds` side record (edits.rs:54-65).
- **Moderation.** Ban, unban, kick and expiry go to the agent
  (crates/mimid-agent-jmap/src/moderate.rs:137-356). Bans made elsewhere
  are mirrored at each sync, with `bannedBy` guessed from the sync's
  committers (moderate.rs:104-128, moderate.rs:270-326).
- **Abuse reports.** Each received Message keeps its frank or its
  unverified content (crates/mimid-agent-jmap/src/report.rs:72-85,
  report.rs:110). `Message/reportAbuse` sends them through the agent.
- **Outbound room changes.** Chat create hosts a room and invites
  (backend.rs:360-407). Member and role changes go to the room
  (backend.rs:416-507). Destroying a Chat leaves the room
  (backend.rs:837-858).
- **Read positions and local state.** ReadPosition and ChatContact writes,
  `readAt`, `privateMetadata` and Message destroy are local
  (backend.rs:716-718, backend.rs:859-867). Since the self room
  (docs/design/self-room.md; bead mimid-7n7n.23), a ChatContact's
  `blocked` and `displayName` and, with `[self_room] share_reads`, a
  read position go to the user's other devices: see §7.42.

The JMAP-only parts are small: the `ChatStore` hooks and their error
mapping (backend.rs:654-702, backend.rs:749-876), the restrictions
(backend.rs:886-949), limits (backend.rs:1021-1063), the report method's
argument parsing, UTCDate rendering (convert.rs:44) and the delegation to
`MemoryBackend` (backend.rs:1091-1123).

### Where the state lives

| State | Where | Persisted |
|---|---|---|
| Chats, Messages, ChatContacts, ChatBans, ReadPositions | crate-jmap `MemoryBackend` inside `AgentChat` (backend.rs:127) | `<state_dir>/chat.json`, the JMAP objects as JSON (crates/mimid-agent-jmap/src/persist.rs:69-98) |
| Room, contact and message links | `Links` (backend.rs:110-118) | No; rebuilt from the objects at start (persist.rs:178-219) |
| First MIMI IDs and aliases | `mimi_ids` (backend.rs:149) | In chat.json beside the objects (persist.rs:84-88) |
| Kept franks | `franks` (backend.rs:147) | In chat.json (persist.rs:79-83) |
| Attachments waiting for retry, with their keys | `pending` (backend.rs:140) | In chat.json (persist.rs:75-78) |
| Epochs at the last DID refresh | `did_epochs` (backend.rs:143) | No |
| Attachment plaintext | `<state_dir>/blobs`, content-addressed, 0700/0600 (crates/mimid-agent-jmap/src/blobs.rs:1-41) | Yes |
| MLS keys, groups, rooms, invites, the delivery journal | mimid-agent-core: `mls.sqlite`, `state.json` (crates/mimid-agent-core/src/lib.rs:45-51); since §3 step 9 one file, `mimid.sqlite`, with the store's records | Yes |
| The local token | `<state_dir>/agent-token`, 0600 (crates/mimid-agent/src/token.rs:1-7) | Yes |

chat.json is rewritten whole, 0600, through a temporary file and a rename
(persist.rs:319-336). JMAP state strings are `MemoryBackend` counters and
start again after a restart, so clients resync (persist.rs:19-20).
(Not so then: the counters started again but nothing told the runs'
states apart, so an old `sinceState` was answered with too few changes.
Since bead mimid-hehk.119 every state carries a run id; see §2, the
JMAP projection.)

Two couplings matter for the split:

1. The plaintext store's schema is JMAP objects. Store keys are JMAP ids
   minted by `MemoryBackend`. Message links are rebuilt from
   `senderMsgId` (persist.rs:192-216).
2. The blob quota's "referenced" set is found by scanning JMAP object JSON
   for `blobId` keys (backend.rs:203-230).

## 2. The shared layer

A new crate, `mimid-agent-store`. It depends on mimid-agent-core,
mimi-content, serde, sha2, ulid, tokio (sync) and tracing. It does not
depend on crate-jmap or any IRC code. Its root type is `Store`.

`Store` owns the `Arc<tokio::sync::Mutex<Agent>>`, the store file, the
blob store and the change feed. It is the only journal consumer. Front
ends never call `Agent::receive`.

### Data model

All keys are store keys: ULIDs minted by the store, the same form as
`MemoryBackend`'s ids, so they are valid RFC 8620 Ids. A record a JMAP
write made keeps its JMAP id as its key.

- **Room**: key; room URI; `room_name`; status (active, leaving, left);
  participants with role index; role names; `direct` (local flag, see
  question 2); bans (below). Rooms come from `Agent::rooms` as today.
- **Message**: key; room key; sender (a user URI, or `Agent` for a
  notice); the first version's MIMI message ID, all 32 octets; aliases
  (reference octets of later versions); `accepted_at` in ms; `received_at`, its arrival here, in ms (§7.18); the stable
  id `senderMsgId` (convert.rs:25-29); body and body type (plain or
  markdown); `in_reply_to` resolved to a message key, or kept as raw
  reference octets when not stored; `topic_id`; attachments; edit history
  (at most `MAX_EDIT_HISTORY`, edits.rs:47) and `edited_at`; retracted
  (`deleted_at`, `deleted_for_all`); locally deleted; the kept report
  record (`KeptFrank`); a notice kind with its key when it is a notice;
  for a received message, `sender_client`, the Client key of the device
  that sent it, and `sender_trust`, that device's trust when it arrived
  (`changed`, `certificateUnverified`, `verified`, `unverified`,
  `pinned`, `certified` or `provider`), a snapshot never rewritten
  (docs/design/identity-trust.md §2.3, §5.3; decision mimid-1wgh.208).
- **Order**: a store sequence number on every message, given when stored.
  History is ordered by (`accepted_at`, sequence). `senderMsgId` gives the
  same id to sender and receivers; the sequence is local only.
- **Person**: key; user URI; display name (local, set by the user);
  did:webvh DID and `did_changed_at`; first seen; `verified_scid` and
  `verified_at`, the did:webvh SCID the user verified by comparison code
  and when (identity-trust.md §2.2).
- **Client**: a device, one signature key seen as a leaf of a room this
  device is in, a contact's or the user's own. Key: the key's `clientId`
  (identity-trust.md §3.2), so one key is one record; user URI (as its
  leaf presents it, proven only by its binding); the key in hex; the
  30-digit device fingerprint (decision mimid-1wgh.206); its binding as
  of the last sync that found it a leaf (pinned or changed did:webvh,
  `x509` valid or not, basic); first and last seen; `verified_at`;
  `left_at`, set when a sync finds its key a leaf of no room this device
  is in and cleared when it comes back (decision mimid-1wgh.283).
  Kept after its leaf is gone, since whether a key was seen before is
  what the new-device notice turns on; forgotten with its person. The
  feed carries `ClientAdded`, `ClientChanged` and `ClientForgotten`
  (identity-trust.md §5.1, §5.5). JMAP shows a contact's devices without
  `left_at` in its ChatContact's `devices`, and the user's own in the
  account capability's `ownIdentity` (bead mimid-7n7n.10.9;
  identity-trust.md §6.2); IRC shows them through the service nick.
- **Identities** (not saved): the agent's identity facts a front end
  needs without the agent, read at every sync and after every identity
  action: the user's own SCID and Client key, and each person's pinned
  and presented SCIDs (mimid-agent-store `identity_view`). With the
  Client and Person records they give each contact's comparison code in
  display form, whose identity it covers, and their devices with their
  trust now, which the JMAP projection renders.
- **Attachment**: blob id (`s` + SHA-256 hex); file name (made safe,
  sync.rs:1017-1034); media type; size; SHA-256. Pending retries keep the
  ExternalPart, its attempt count and next try, as `PendingAttachment`
  does now (retry.rs:81-94).
- **Notice**: a Message with sender `Agent` and one of these kinds, each
  keyed by its own function of mimid-agent-store's `notice` module (or
  `reachability_notice_ref`), so a replay stores it once:
  `IdentityChanged {user, pinned, presented}`; `CertificateUnverified
  {user, certificate, expired, problem}`, whose text names the
  certificate's SHA-256 and the device's fingerprint;
  `RemovedWithoutAppDataUpdate {user, epoch}`; `MessagesLost {from,
  to}`; `ProviderUnreachable` and `ProviderReachable`; and, from
  identity-trust.md §5.2 and §5.4, `NewDevice {user, client,
  fingerprint}` (a contact's device not seen before, or any new one of
  the user's own; decision mimid-1wgh.209), `IdentityAccepted {user,
  previous, scid}` (`scid` none for the downgrade, whose text is a
  warning; decision mimid-1wgh.210) and `VerificationChanged {user,
  client, verified}`. The store keeps the kind and writes the text, so
  each front end renders it its own way: IRC as a NOTICE, an identity
  notice with a line naming the service command; JMAP as a Message, an
  identity notice with a paragraph naming the system Chat line, since
  JMAP Chat has no property for accepting without verifying and a
  client may show nothing of the identity properties (identity-trust.md
  §6.2). A notice about one room
  (`RemovedWithoutAppDataUpdate`, `MessagesLost`, `ChangeRefused`) is in
  that room, from the server on IRC and from the account on JMAP. Every
  other kind is account-level and is stored once, in the system Chat
  (bead mimid-7n7n.28; decision mimid-1wgh.202).
- **System Chat** (bead mimid-7n7n.28, step 2; draft-atwood-jmap-chat-00
  §The System Chat): one per store, made at the first account-level
  notice: its key, the key of its contact, when it was made, and an
  `ext` for each. It is never an MLS room and nothing in it is sent; its
  notices are Message records whose room is its key. The feed carries
  `SystemChatAdded` and `SystemChatForgotten`. JMAP shows it as a direct
  Chat named by the account capability's `systemChatId`, whose contact
  is the server (`identity` the provider URI `mimi://<domain>`,
  `reachable` false, no `presence`; decision mimid-1wgh.216) and sends
  its notices; adding that contact to another Chat is `forbidden`, a
  direct Chat with it `alreadyExists`, and a Message in it takes only
  local changes (decision mimid-1wgh.218). A Message the owner creates
  in it is a command to the agent (bead mimid-7n7n.31; the section's
  "MAY treat such a Message as a request to the server"): the service
  commands of §4, parsed and, where they mean the same on both front
  ends, run by mimid-agent-store's `service` module, which IRC's
  service nick uses too. The request stays as the owner's Message and
  the answer is one notice of kind `commandAnswer` after it (decision
  mimid-1wgh.222); both are local records, never sent. The commands
  that name an IRC channel, an IRC msgid or the IRC connection answer
  that they are IRC's (decision mimid-1wgh.220), and `password add` is
  refused, since an answer is a stored notice that every client reads,
  a push carries and IRC replays; AppPassword/set and the CLI make one
  (decision mimid-1wgh.221). IRC shows
  its notices as NOTICEs from the `*mimid` service nick to the user's
  nick, live and, at connect, those a login has not been shown, and as
  the `CHATHISTORY` and `TARGETS` target `*mimid` (decisions
  mimid-1wgh.217, mimid-1wgh.224); a request written over JMAP shows
  there as the user's PRIVMSG to `*mimid`. The JMAP system Chat's
  contact is unchanged. The user
  may destroy it over JMAP; the next notice makes a new one under new
  keys. Account-level notices stored in rooms before it existed stay
  there (Mark, 2026-12-03, 3A).
- **Invite**: pending invite number, inviter (`Agent::inviter`), whether
  the policy refused it. The policy moves with it (backend.rs:51-64).
- **Ban**: room, user, `banned_by` (person key or the owner), local
  `reason` and `expires_at`, as the ChatBan holds them now.
- **Read position**: per room, the last read message key and when.
- **Front-end extensions**: every Room, Message, Person, Client and Ban record has
  `ext: BTreeMap<String, serde_json::Value>`, keyed by front end
  (`"jmap"`, `"irc"`). The store keeps and saves it and never reads it.
  JMAP keeps `privateMetadata`, `readAt` and other JMAP-only properties
  there. IRC keeps assigned nicks and channel names, and its playback
  mark. One file, one writer, one atomic rename.

`MimiIds`, `franks`, `pending` and `Links` stop being side tables: they
are fields of the records, or indexes the store rebuilds at load.

A local delete (JMAP Message destroy) is a store delete, so it hides the
message in every front end. The store keeps a tombstone with the message's
reference octets, so a journal replay after a crash does not bring it
back. Today the link is dropped with the object (backend.rs:864), so that
replay would restore it.

### Storage

The store is an SQLite database (§7.10). The write order is: store, save,
then acknowledge. The blob store is unchanged (blobs.rs), and the
referenced set comes from the store's attachment records.

### The JMAP projection

The JMAP front end keeps a `MemoryBackend`, as a projection of the store.
At start it seeds every object from the store under its key
(`seed_object`, as persist.rs:170-171 does now). Then it applies each
change from the feed as an insert, update or destroy. `MemoryBackend`
bumps its own state counters and change log on each write, so `/changes`,
`CHANGE_LOG_LIMIT` (backend.rs:44) and `cannotCalculateChanges` behave as
now. State strings still start again after a restart, as now
(persist.rs:19-20). Because the counters do, each state string the
endpoint gives out is `<run>-<counter>`, with a run id made with the
`MemoryBackend`, and a state of another run is `cannotCalculateChanges`
for `/changes` and `/queryChanges` and `stateMismatch` for `ifInState`
(`AgentChat::issued`; bead mimid-hehk.119). Without the run id the
same counter value names different points in two runs, and a client's
`/changes` from before a restart silently misses changes.

Conversion is one pure function per type, record to JMAP object. A JMAP
write hook calls the store, builds the object from the returned record
with that function, and inserts it, so the `/set` response carries it.
When the same change then comes through the feed, the projector finds an
equal object and writes nothing.

Later, not in this work: a `JmapReads` implementation over the store, with
state strings from the store's sequence numbers. `/changes` would then
survive a restart, and the second in-memory copy would go. It still needs
a run id in its states, as now, or sequence numbers that persist across
starts: the feed's numbers start again at each start (§3 step 6), and
a bare number from one run would be read as a point in another
(bead mimid-hehk.119). `JmapReads` is
a trait, so this needs no write to crate-jmap.

### The change feed

```text
            Agent::receive / acknowledge
                       |
                 Store::sync  (the only journal consumer)
                       |
     records + change log (seq, Change) + save, then acknowledge
                       |
          broadcast<u64> "seq N committed"
              /                    \
   JMAP projector             IRC sessions (one per connection)
   MemoryBackend, EventSource  changes_since(last_seen)
```

- `Store::sync` does what `AgentChat::sync` did. It holds the agent
  lock for its rounds, each round's save included, and not where it
  asks the provider for records that change no MLS state (bead
  mimid-1wgh.177.1.40): those requests go through the provider handle
  (`Store::provider`), which needs no agent. The account's Chats and
  Consent records are listed before the agent is taken, and only when
  the stream's notice says they changed (§8); attachments due for a
  retry are fetched after the rounds, with the agent let go, and
  recorded under the state lock against the records as they are then.
  A round has two phases: the first, under the agent, reads the
  delivery and the tombstone generation; if the delivery has
  attachments to fetch, the sync lets go of the agent, fetches them
  through the handle into the blob store, and takes the agent again for
  the second, the rest of the round, which puts each in its message, so
  a message arrives in one `MessageAdded` with its attachments.
  Attachments, fetched or uploaded, travel on the live stream's second
  connection (decision mimid-1wgh.184), so a large one holds up no
  answer the agent waits for under its lock. What stays under the agent
  is what changes MLS state, the outbox or the journal: `Agent::receive`
  and the Commits, joins and sends a round makes. Message
  tombstones carry a generation, and a round clears only those at or
  below the one it read, since a message sent and deleted between the
  phases has its journal copy still to come (bead mimid-1wgh.177.1.40,
  invariant I6). Syncs are one at a time (`Store::sync_lock`).
- Every committed change gets a sequence number. The store keeps a bounded
  log of `(seq, Change)` in memory. `Change` names what moved: room
  added, changed or gone; message added or changed (edit, retraction,
  attachment added by a retry); members changed, with joined, left and
  role changes; person changed; ban added or lifted; invite pending or
  gone; read position moved.
- After a save the store sends the new sequence number on a
  `tokio::sync::broadcast`. The value only wakes consumers. Each consumer
  keeps the last sequence number it applied and calls
  `Store::changes_since(seq)`. A consumer that fell behind the log gets
  `TooOld` and reloads what it needs: the JMAP projector reseeds; an IRC
  session resends NAMES for its channels and plays back from its mark.
- A save or sync whose future is dropped part way (an HTTP handler
  hyper drops when its client goes away, a front-end connection that
  closes) loses no change: what the sync made is recorded in the feed
  as it unwinds, and what the save took is put back before anything
  recorded since, so the next save publishes it and hands it to the
  front ends again (bead mimid-hehk.21). A front end's `before_save`
  (in process only; out of process the client's `ChangeHook`,
  agent-frontend-protocol.md §4.6) must therefore come out the same when
  run twice on the same changes, as the JMAP projection, which writes
  only what differs, does.
- Any number of consumers can subscribe: the projector, each IRC
  connection, and later front ends. None of them acknowledges anything to
  the agent. The store acknowledges once, after its own save, so the
  journal's count-based `Receipt`
  (crates/mimid-agent-core/src/journal.rs:247-253) has one owner.
- Writes from a front end (send, edit, retract, ban, kick, invite, leave)
  are `Store` methods that take store keys and user URIs. Each locks the
  agent, sends, records the result, saves, and publishes a change; a
  message's attachments are uploaded through the provider handle before
  the agent is taken (bead mimid-1wgh.177.1.40.11). The
  caller gets the record back. Other front ends learn of it from the
  feed. The method also wakes the sync loop, as `sync_now` does now
  (crates/mimid-agent/src/http.rs:744-756). Changed by step 5: the
  method does not save; the caller shows the record, then calls
  `Store::save`, and every save runs each registered front end's
  `before_save` first (§3 step 5). Changed by step 6: the method records
  its changes and the save publishes them (§3 step 6).
- Lock order: the sync lock (`Store::sync_lock`, held through each
  `Store::sync`), then the agent lock, then the store's state lock, then
  the feed's lock. The state lock is a `std::sync::Mutex` and is never
  held across an await. The runner's KeyPackage top-up takes the agent
  only to apply a list, mint one KeyPackage and record its publication,
  and publishes between those without it (§8). How long a send waits
  behind each of these is measured by mimid-agent-store
  `tests/lock_latency.rs`; the numbers before and after this work are
  in bead mimid-1wgh.177.1.40.

## 3. The migration

The oracle is the existing test suite, unchanged:

- the 15 integration tests in crates/mimid-agent-jmap/tests:
  `two_accounts.rs` (6, including `a_restart_keeps_chats_and_messages`
  and `the_store_keeps_a_bounded_change_log_and_records_no_events`),
  `edits.rs`, `moderation.rs`, `didwebvh_contacts.rs`,
  `removal_notice.rs` (2), `report_abuse.rs` (2) and `blob_quota.rs` (2);
- the 8 integration tests in crates/mimid-agent/tests, among them
  `stock_rust_client.rs`, `two_daemons.rs`, `attachments.rs` and
  `no_token_in_logs.rs`;
- the 29 unit tests in crates/mimid-agent-jmap/src and 18 in
  crates/mimid-agent/src. Unit tests move with their code and keep their
  fixed values (for example `REMOVAL_KEY`, sync.rs:1048).

No integration test file changes in steps 1 to 6. They use
`AgentChat::new`, `persisted_at`, `with_blobs`, `sync`, `agent`,
`chat_of_room`, `room_of_chat`, `referenced_blobs`, `blobs`,
`account_id`, `register` and `drain_store_events_for_test`. Those stay as
a facade: `AgentChat::new` builds its own `Store` around the agent. Every
step runs the full check list in AGENTS.md before its commit.

1. **Move the pure pieces.** Create mimid-agent-store with `BlobStore`
   (blobs.rs), the retry policy and `PendingAttachment` (retry.rs),
   `MessageRef`, `message_ref`, `sender_msg_id` and `topic_id`
   (convert.rs:12-39), the date arithmetic behind `utc_date` returning a
   `String` (convert.rs:44-77), `safe_filename`, `body_type`, the notice
   keys and texts (sync.rs:919-1034) and `KeptFrank` (report.rs:72-85).
   `BlobInfo::id` becomes a `BlobId` (it is a `jmap_server::Id` at
   blobs.rs:124). mimid-agent-jmap re-exports the public names it exports
   now (lib.rs:205-213). Oracle: all of the above; no behaviour changes.

   Changed while doing it (2026-11-20): `BlobId` is a newtype over the
   id's `String` with `AsRef<str>`, `Display` and a transparent
   `Serialize`, not a bare `String`. The integration tests call
   `blob.id.as_ref()` and pass the result to `Path::join` and
   `BTreeSet<String>::contains`; with a `String` that call is ambiguous
   (`String` is `AsRef` of `str`, `[u8]`, `OsStr` and `Path`) and the
   tests would have to change. `body_type` returns the store's own
   `BodyType` (plain or markdown); mimid-agent-jmap maps it to JMAP's, and
   `sender_msg_id` and `utc_date` return `String`s that it wraps as `Id`
   and `UTCDate`.
2. **The model and the file, not wired.** Add the records, `Store`'s
   in-memory state, the format-2 file and the format-1 reader. Add a
   fixture: a chat.json written by the e4e91cd code (a test run of
   `a_restart_keeps_chats_and_messages` with edits, a ban, a kept frank
   and a pending attachment), committed with a PROVENANCE file. New
   tests: format 1 decodes to the expected records with the same keys;
   format 2 round-trips byte for byte. Oracle: the new tests; nothing
   else is touched.

   Changed while doing it (2026-11-20), against the data model above:

   - The fixture was written at eaebf92 (step 1), not e4e91cd. Step 1
     changed only an import path in persist.rs, so the writer is the
     same. Its generator is committed beside it
     (crates/mimid-agent-store/tests/fixtures/chat-v1). It also promotes
     bob to admin before the ban, because crate-jmap shows ChatBans only
     to a Chat's admins.
   - Room has no `direct` flag: §7.2 drops 1:1 rooms. Nothing keeps an
     IRC playback mark: §7.6 drops playback.
   - Users are named by user URI everywhere in the records: a
     participant, a sender, a banned user, and `banned_by` (the user's
     own URI for a ban made here). There are no person keys in other
     records, so a record never needs another record to say who it means.
   - A participant's role index is optional. Format 1 kept only JMAP's
     "admin" or "member", so rooms read from it have no index until the
     first sync sets them.
   - A notice keeps its text in `body` as well as its kind. A notice read
     from format 1 has no kind, because format 1 kept only the text. It is
     told apart from the user's own message by the three things a notice
     has: the accountId as sender, no kept MIMI ID, and a notice text.
   - "Locally deleted" and "retracted" are one field,
     `deleted: {at, for_all}`, as JMAP's `deletedAt` and `deletedForAll`
     are.
   - Invites are held in memory and not saved, because the agent holds
     them.
   - In the format-1 reader, every JMAP property that a record does not
     hold goes unchanged into that record's `ext["jmap"]`. The accountId
     goes into the state's own `ext["jmap"]`. Chat `members` is kept
     there in full, because its roles and times are JMAP's. Step 4 does
     not need to recover anything from elsewhere.
   - Format 2 is `{format: 2, user, ext, nextSeq, rooms, people, messages,
     bans, readPositions, pendingAttachments}`, records in key order,
     camelCase. Decoding is strict: unknown members are refused.
   - A ChatContact that a Message, member or ChatBan names but that is
     not in the file made the file malformed. Format 1 lets a client
     destroy a ChatContact (a local write), and the record would then
     name nobody. Mark decided this on 2026-11-20 (§7.7): the item is
     kept with the user unknown.
3. **Inbound through the store.** Move `sync`, `apply`, `store_message`,
   the notices, `refresh_contact_dids`, `apply_replacement`,
   `mirror_bans`, `expire_bans`, `accept_invites` and the retries into
   `Store::sync`, working on records. `AgentChat::sync` calls it, then
   projects the changes into `MemoryBackend`. On disk the file stays
   format 1 in this step: `save` writes the projection as today, and
   load uses step 2's reader. Oracle: every mimid-agent-jmap integration
   test; most of all `two_accounts_chat_through_jmap`,
   `a_failed_attachment_fetch_is_retried_until_it_arrives`,
   `edits_and_retractions_reach_jmap_and_only_from_the_sender`,
   `a_contact_s_did_is_shown_and_a_changed_scid_posts_one_notice`, both
   removal-notice tests and the moderation test (mirrored bans and
   `bannedBy`).

   Changed while doing it (2026-11-20):

   - The format-1 reader keeps a Message, ChatBan or ReadPosition that
     names a Chat not in the file, with its room key naming a room the
     state does not hold, and logs one warning per file with the count.
     crate-jmap's Chat/set destroy keeps the Chat's Messages and ChatBans
     (it destroys only its ReadPositions), and chat.json keeps them too.
     Step 2's reader refused such a file, so once load uses it the agent
     would not start after a client destroyed a Chat. This applies §7.7
     to Chats, which Mark confirmed on 2026-11-20 (§7.8). Format 2's
     reader still refuses a record naming a room it does not hold; step 4
     makes it keep them the same way.
   - The front end saves, so `Store::sync` takes a `Commit`: each round
     hands the front end its list of `Change`s (person, room, message
     and ban, added or changed; room left; ban lifted), the front end
     projects and saves, and only then does the store acknowledge. The
     change log and the broadcast are still step 6. The projection writes
     only the properties the store owns, and only where they differ, over
     the object the backend holds, so `unreadCount`, `readAt` and the
     other JMAP-only properties stay the backend's. A
     `MembersChanged` is always a `RoomChanged`, and the projection
     recomputes `members` against the backend's, exactly as before.
   - At load the `MemoryBackend` is seeded from the format-1 file's own
     objects, and the store's records are read from the same bytes. They
     are not rebuilt from the records: the records keep dates in
     milliseconds, and format 1 holds date texts that `utc_date` does
     not reproduce (crate-jmap's `now_utc_string` writes `.000Z`; a
     client's `deletedAt`, `expiresAt` or `lastReadAt` can carry any
     number of digits). Rebuilding would change what clients read after a
     restart. Step 4, which seeds from the records, must keep such a text
     in `ext["jmap"]` when `utc_date` would not write it, or accept the
     change.
   - The JMAP front end's own writes still go straight to the agent and
     the backend (step 5 moves them). After each one, it writes the
     object into the records (`file::merge_object`, built on the
     format-1 reader; `file::forget_object` for a destroy). For a record
     that exists it takes only what a client may change: a ChatContact's
     `displayName`, a ChatBan's `reason` and `expiresAt`, a Message's
     local deletion, or its content after an own edit or retraction, and
     every ReadPosition; the rest stays the store's. The indexes are
     rebuilt after a destroy, a whole pass, as `save` already is.
   - A ChatContact a client destroys loses its person record, so the
     user gets a new ChatContact when next seen. Before, the link to the
     destroyed id stayed until a restart: new Messages and members named
     the destroyed id, and for a user with did:webvh leaves the next DID
     refresh failed the sync.
   - A room record that lacks role indexes or role names (read from
     format 1, or made by a JMAP Chat/set create) gets them from the
     agent at the next sync, as no change: the members shown are the
     same.
   - Received replies to a message not stored keep its reference octets
     (`Reply::Reference`), and notices keep their kind. A notice is
     edited only by the user, as before, when it was the account's
     Message.
   - The unit test `kept_ids_read_back_and_damaged_ones_are_ignored`
     went with the code it tested: the MIMI IDs are read by step 2's
     reader, which refuses damaged ones as malformed.
4. **The store owns the file.** As rewritten by §7.10: the records live
   in the store's SQLite database, which starts empty; there is no
   conversion from `chat.json`. JMAP-only properties go into
   `ext["jmap"]`. The referenced blob set comes from the store. Add the
   tombstone and a regression test for a replayed message after a local
   delete (it fails before the change). Oracle:
   `a_restart_keeps_chats_and_messages`, both `blob_quota.rs` tests, both
   `report_abuse.rs` tests (franks across a restart).

   Built (2026-11-20):

   - `mimid-agent-store::db`: one table per record type (`meta`, `rooms`,
     `people`, `messages`, `bans`, `read_positions`,
     `pending_attachments`, `tombstones`), each row a record by key, the
     record as JSON in `record`, and beside it the column naming its room
     (or URI, or user). The store holds every record in memory with its
     own lookups, so the database is read whole at start and written by
     key: no index beyond the primary keys. `PRAGMA user_version` is the
     schema version (1); another version is refused. The file is created
     0600 before SQLite opens it. rusqlite =0.37.0, the version
     openmls_sqlite_storage brings for mimi-mls.
   - A save encodes every record, compares it with what was last read or
     written, and writes only the rows that differ, in one transaction.
     `Store::save` is called by the front end's `Commit::commit` after it
     has shown the changes, as before; the JMAP front end's own writes
     save the same way.
   - The JSON format 2, its fixture, the format-1 reader, its fixtures
     and their tests are gone. `AgentChat::persisted_at(path)` opens the
     database at `path`; the daemon passes `<state_dir>/chat.sqlite`.
   - `ext["jmap"]` is rebuilt from the backend's objects at each save,
     not kept current: the backend changes JMAP-only properties itself
     (`unreadCount`, `members`), and the save is the one place that sees
     every object. It holds every property of the object that the
     record's rendering as JMAP (`mimid-agent-jmap`'s `render`) does not
     give exactly, null for one the object lacks. At start the backend is
     seeded from the records: rendering plus `ext["jmap"]` gives each
     object back as it was. This keeps date texts too (`.000Z`, a
     client's six digits), so a restart changes no date a client reads;
     within one run dates never changed, since the backend keeps its own
     objects. A record without `ext["jmap"]` had no JMAP object; §7.11
     (bead mimid-1vul.12) makes one for it from the record.
   - The tombstone: `State::delete_message` (a JMAP Message destroy)
     keeps a `Tombstone::Message {room, reference}` per version, and
     `Store::sync` skips a received message or notice whose reference has
     one. Tombstones are saved, and message tombstones are dropped after
     each acknowledgement: `Agent::receive` returns every event not yet
     acknowledged, so after an acknowledgement no event that stored a
     deleted message comes again. `Tombstone::Room {key, uri}` is for
     a deleted chat (§7.9). A notice destroyed by a client is not made
     again by the same event either.
   - `merge_object` and `forget_object` (`mimid-agent-store::merge`) stay
     until step 5: they write the JMAP front end's own writes into the
     records. They keep one rule of §7.7 and §7.8 at run time: a JMAP
     object naming a ChatContact or Chat a client destroyed is written
     with the user unknown (`Sender::Unknown`, `None`) or the Chat's id as
     its room key, since crate-jmap keeps such objects.
   - The records and the MLS state are in two databases, so they do not
     commit together. openmls_sqlite_storage runs its statements on any
     `Borrow<rusqlite::Connection>` without transactions of its own, so
     one transaction is possible, but needs the agent to own one
     connection, the journal to move from `state.json` into it, and new
     APIs in mimi-mls and mimid-agent-core: bead mimid-1vul.10, built as
     step 9 (one file, `mimid.sqlite`; `persisted_at(path)` became
     `persisted()`; `schema_version` replaces `user_version`).
5. **Outbound through the store.** Move room create, member and role
   changes, leave, send with attachments, edit, retraction, ban, unban,
   kick and report into `Store` methods. The JMAP hooks translate JMAP
   ids to store keys and SetErrors from the results; the error mapping
   (backend.rs:685-702) stays in mimid-agent-jmap. Oracle:
   `two_accounts_chat_through_jmap`,
   `attachments_are_checked_against_the_blob_store_and_limits`,
   `attachments_travel_sealed_and_arrive_whole`, the edits, moderation
   and report tests.

   Built (2026-11-20):

   - `mimid-agent-store::action`: one `Store` method per action of the
     user's: `create_room`, `change_members` (invites, removals, role
     changes and leaving, in that order, under one agent lock), `leave`,
     `forget_room`, `send` (it reads the attachments from the blob store
     and touches them), `edit`, `retract`, `mark_deleted` (a local
     deletion), `delete_message` (with the tombstone), `ban`,
     `set_ban_terms`, `unban`, `kick`, `report`, `add_person`,
     `rename_person`, `forget_person`, `set_read_position`,
     `forget_read_position`, and for the IRC front end `allow`, `deny`
     and `accept_invite`. They take store keys and user URIs and fail
     with `ActionError`; mimid-agent-jmap maps that to SetErrors with the
     same types and texts as before. A method that makes a record takes
     its key (`Store::new_key`, or a JMAP id, which a JMAP write keeps).
     Reactions are no action: the agent sends none.
   - The JMAP hooks translate ids, call the method, then write the JMAP
     object as before (the client's object, with `senderMsgId`,
     `deliveredAt`, the edit or retraction patch), so what a client reads
     is unchanged. Local objects (ChatContact, ReadPosition, a Message's
     `deletedAt`) are written by crate-jmap first and then into the
     records from the object.
   - The methods do not save. The front end that called one shows the
     result and then calls `Store::save`, so the record and what that
     front end shows of it are saved together. `Store::save` runs every
     registered `Frontend`'s `before_save` before it copies the records:
     the JMAP front end registers one (`JmapExt`, holding a clone of the
     `MemoryBackend`, which shares its state) that rebuilds `ext["jmap"]`
     from the backend's objects. Every save, whoever asks for it, thus
     carries every front end's current `ext`. `Store::sync` saves after
     each round's `Commit`, which now only shows the changes; a failed
     save is `SyncError::Save` and the round is not acknowledged. Saves
     are one at a time (an async lock in the store).
   - `merge_object`, `forget_object` and `reflect` are gone. A JMAP
     object without a record is no longer made into one at save; it is
     not saved, and logged (`agent_chat_object_without_record`). The test
     suite makes none.
   - The run-time rule of §7.7 and §7.8 keeps only what is still
     reachable: a ReadPosition may name a Chat the store does not hold,
     and a Message or ChatBan of a destroyed Chat keeps its room key
     (until §7.9, which deletes them). Records name users by URI and no
     longer come from JMAP objects, so an unknown user
     (`Sender::Unknown`, `None` as a participant, banned user or banner)
     is no longer made. Bead mimid-1vul.11 then removed the forms: every
     participant, sender, banned user and banner is a URI, and the
     database's schema version is 2 (a version-1 database is refused,
     §7.10). A JMAP object naming a ChatContact a client destroyed
     renders the user as `UNKNOWN_ID`, and `ext["jmap"]` keeps the
     object's id, as in step 4.
   - A write makes no person record; the next sync makes one for each
     participant it sees, as before. A room `create_room` records gets
     its participants and roles from the agent at once, not at the next
     sync. `leave` marks the room record leaving; nothing reads that yet.
   - A local deletion (`deletedAt` alone) keeps the record's content and
     kept report record, as `merge_object` did; the JMAP object is
     emptied by crate-jmap and `ext["jmap"]` keeps that.
   - `Message/reportAbuse` reads only the records, not the backend, to
     find what each Message kept: a Message has a record exactly when it
     has an object, so the answers are the same.
   - The unit test `every_object_renders_back_exactly` built its records
     with `merge_object`; it now writes them out by hand, with the same
     objects, and M1's sender is a user without a person record instead
     of `Sender::Unknown`.
6. **The feed.** The store publishes changes. The projector applies them
   from the feed instead of inline. The daemon builds the `Store` first,
   then `AgentChat::over(store)`; its sync loop calls `Store::sync`
   (crates/mimid-agent/src/daemon.rs:273-301), the projector feeds the
   EventSource `changes` broadcast (http.rs:229), and KeyPackage top-up
   takes the store's agent. Oracle: every mimid-agent integration test,
   most of all `stock_rust_client_chats_through_two_daemons` and
   `two_daemons_chat_over_http` (EventSource state changes), and
   `the_store_keeps_a_bounded_change_log_and_records_no_events`.

   Built (2026-11-20):

   - `mimid-agent-store::feed`. A sync round and every write method
     record their `Change`s in the store; the next `Store::save`
     publishes them. In order, one save at a time: every registered
     `Frontend`'s `before_save(store, changes)` is handed the batch; the
     records are written; the batch gets sequence numbers in a bounded
     in-memory log (`MAX_LOGGED_CHANGES`, 4096, INVENTED) and the last
     number goes out on a `tokio::sync::broadcast<u64>`
     (`Store::subscribe`, `Store::changes_since(seq)`, `TooOld`,
     `Store::last_seq`). A batch is published whether or not the write
     succeeded: memory holds it, and the next save that succeeds writes
     it. Sequence numbers start again at each start. Nothing new is
     saved, so the schema version stays 2.
   - `Change` gains `PersonForgotten`, `RoomForgotten {key, messages,
     bans}`, `MessageDeleted`, `BanChanged`, `InvitePending(n)`,
     `InviteGone(n)`, `ReadPositionMoved` and `ReadPositionForgotten`.
     A local deletion (`mark_deleted`) is a `MessageChanged`; the record
     keeps `deleted`. Kick records nothing: the agent's member change
     comes with the next sync.
   - The JMAP projector takes the batch in `before_save`, not from the
     broadcast, and before `ext["jmap"]` is rebuilt. This closes the
     crash window: a record that a sync or another front end made is
     saved with its JMAP object, so step 4's load rule (no `ext["jmap"]`
     means no object) loses nothing. Rendering records without `ext` at
     load cannot give a Chat's `members` or other JMAP-only properties
     exactly, so it is not done here; §7.11 does it for records made
     while JMAP was off, with those properties made as a first sync makes
     them. The projector does not use the bounded log, so a large sync
     round never makes it `TooOld`. `Commit` is gone, and
     `Store::sync()` takes no argument.
   - JMAP's own writes reach the feed too, so other front ends learn of
     them. An added record whose object exists (made by a JMAP hook)
     writes nothing. A changed record writes only what differs. The
     exception is `RoomChanged` after a member change: it shows
     `members` again from the room's participants, as the sync that
     follows would. A locally deleted message is shown emptied, as
     crate-jmap empties it. A save may come between a store write and
     the hook's insert, and project the record first. The hooks therefore
     insert with `insert_shown`, which overwrites the projected object
     instead of failing with `alreadyExists`.
   - Deleting a chat: the hook leaves, destroys the Chat, calls
     `forget_room` and saves. The projector destroys the Messages and
     ChatBans of the `RoomForgotten`. `Store::save` deletes the blobs
     itself after the next save that writes (or with no database):
     `forget_room` queues the room, and `Store::blobs_in_use` adds each
     front end's `Frontend::named_blobs` (JMAP: blob ids in
     `ext["jmap"]`, not inside `metadata` or `privateMetadata`), and every blob a sync fetched that no saved
     record names yet (bead mimid-hehk.66). A failed save keeps the
     room queued for the next one; a restart loses the queue, and the
     quota cleans up later.
     Destroying a Chat still writes one Message change per Message. A
     long history can push a JMAP client's state out of
     `CHANGE_LOG_LIMIT`, and the client then resyncs. Not fixed.
   - Wake-ups: `Store::sync_wanted()` is a `Notify`. `create_room`,
     `change_members`, `leave`, `send`, `edit`, `retract`, `ban`, `unban`,
     `kick`, `allow`, `deny` and `accept_invite` notify it. The daemon
     uses it as its `sync_now`.
   - `AgentChat::over(Arc<Store>, account, options)` registers `JmapExt`
     with a clone of its own `MemoryBackend` and seeds from the records.
     `AgentChat::new` builds its own store and goes through the same
     path. `Store::open_database` and `Store::set_blobs` take `&self`
     (the blob store is a `OnceLock`). `AgentChat::store()` exposes the
     store.
   - The daemon opens the blob store, builds the `Store`, opens its
     database, then calls `AgentChat::over`. Its sync loop calls
     `Store::sync`, and KeyPackage top-up takes `Store::agent`. A task
     forwards the store's broadcast to the EventSource `changes`
     broadcast, replacing the sync loop's tick after each sync.
     `StartError::Records` carries a `FileError` from opening the
     database. Nothing but `Store::sync` calls `Agent::receive` or
     `Agent::acknowledge`; the tombstones depend on that, and
     `Store::agent` says so.
   - The unit test `the_sync_future_is_send` in mimid-agent-store lost
     its `Commit` argument. New tests: `feed`'s unit test of numbering,
     the bounded log and `TooOld`; mimid-agent-jmap `tests/feed.rs`
     (another front end's write reaches JMAP and the feed, and survives
     a crash right after its save; JMAP writes and a Chat deletion on the
     feed; writes wake the sync).
7. **Configuration.** Parse `[jmap]` and `[irc]` (section 5) with no IRC
   listener yet. Oracle: the config unit tests, plus new ones for the new
   keys. A non-loopback `[irc] listen` was refused here and is not any
   more (decision mimid-1wgh.92).

   Built (2026-11-20):

   - `Config` gains `jmap: JmapSetting {enabled}` (default true) and
     `irc: Option<IrcSetting {listen, server_name}>`, both
     `deny_unknown_fields`. `[irc].listen` defaults to `127.0.0.1:6667`
     (`DEFAULT_IRC_LISTEN`) and must be loopback
     (`ConfigError::IrcNotLoopback`); `server_name` defaults to
     `mimid.invalid` and must be 1 to 63 (RFC 2812 §1.1) letters, digits,
     `-` and `.` with a dot and no empty label
     (`ConfigError::IrcServerName`). JMAP off with no `[irc]` is
     `ConfigError::NothingServed`. There is no token key: the IRC client's
     PASS is the local token in `<state_dir>/agent-token`, as §4 says.
   - `listen` stays required. §5 lets it be left out when `[irc]` is set,
     but until step 8 a daemon without it would serve nothing; step 8
     makes it optional with the IRC listener (and `Daemon::local_addr`
     then becomes optional).
   - `[irc]` does not stop the daemon: `Daemon::start` logs
     `agent_irc_not_built` (WARN) and goes on without IRC. Refusing to
     start would leave no way to run with JMAP off, which needs `[irc]`.
   - `Daemon::start` runs the config checks again (`StartError::Config`),
     since `Config`'s fields are public and tests change them in code.
   - With JMAP off the daemon makes no `AgentChat`, so no `JmapExt` is
     registered on the store; the sync loop and KeyPackage top-up need
     only the store. `Endpoint` holds the store and `jmap:
     Option<Jmap {chat, dispatcher, session, session_state}>`; the
     did:webvh log is applied through `Store::agent`. Every JMAP route
     stays registered and answers `404` with an RFC 7807 body when `jmap`
     is `None`, after the Host check and the token, as an unknown path
     does. The store's broadcast is forwarded to the EventSource ticks
     only with JMAP on.
   - §5 said the HTTP listener still serves attachment links with JMAP
     off. The only attachment route is JMAP's download, and §7.4 drops
     IRC attachment links, so with JMAP off it serves the did:webvh log
     endpoint alone.
   - `Daemon::store()` exposes the `Arc<Store>`; the new test reads the
     records through it.
   - Records stored while JMAP is off carry no `ext["jmap"]`, so turning
     JMAP on again showed none of them (step 4's load rule). Mark chose
     to render them from the records (§7.11, bead mimid-1vul.12).
   - Tests: config unit tests for the defaults, every new key, refusing a
     non-loopback `[irc].listen`, bad server names, unknown keys in both
     tables and JMAP off without `[irc]`; `tests/jmap_off.rs`, a daemon
     with JMAP off that syncs alice's room and message into its store and
     answers 401 then 404 on each JMAP path and still serves the
     did:webvh log endpoint.
8. **The IRC front end** (section 4), off unless configured. New tests
   drive it over raw TCP. One of them runs a JMAP client and an IRC
   client on one daemon and checks that each sees the other's messages
   with the same `senderMsgId` and msgid.

   Built (2026-11-20), with §7's decisions:

   - `crates/mimid-agent-irc`: `IrcFrontEnd::bind(store, options,
     credentials, tls)` and `serve(stop)`. The crate cannot depend on
     mimid-agent, so the daemon hands it the credential table it checks
     against (§7.25); the check stays outside the front end. Modules as
     in §4, except that `names.rs` holds the casemapping and `conn.rs`
     the keepalive.
   - Names: in process the front end registers a `Frontend` whose
     `before_save` gives each person a nick and each active room a
     channel, kept in the name store (§4 "Names"; in process
     `ext["irc"]`, `{"nick"}`, `{"channel"}`). Out of process there is
     no `Frontend`; the client's `ChangeHook` names what its mirror
     brings, in `irc.sqlite` (agent-frontend-protocol.md §4.6). The
     user's own nick is reserved first, and one kept
     in their own person record is read back (decision mimid-1wgh.285). A
     user with no person record (an inviter, a user invited by URI) has a
     nick in memory until the record is made. A room no longer active
     gives its channel name up, so JOIN after PART of `#lobby` hosts a new
     room shown as `#lobby` (§7.1) rather than `#lobby-xxxx`.
   - `JOIN 0` leaves every room the connection shows, each as PART does
     (§7.1): a PART line per channel from the user's own mask, reason
     `left every room`, and each room's record leaving, then left
     (§7.12).
   - PRIVMSG to a nick is 404 naming the nick ("JOIN a new channel and
     INVITE them", §7.2); to an unknown nick 401.
   - The service has `help`, `allow`, `deny` and `invites`, and since
     bead mimid-e64f.23 `devices` and `forget-device <id>`
     (binary-live-stream.md §10: list the clients bound to
     the account, and forget a lost one, which removes its leaves from
     the rooms this device shares with it). JOIN and PART make and leave
     rooms (§7.1), and JOIN of a pending invite's name accepts it
     (§7.13), so `create`, `leave` and `join` are gone; `remove` and
     `report` are not in v1. `deny` revokes the consent record, so the
     inviter can no longer fetch the user's KeyPackages: their INVITE
     fails at their own agent (`NoConsent`), and no invite reaches the
     user at all.
   - Every line written is at most 512 octets with its tags, the stricter
     reading of irc-lessons.md. The topic is `subject | name | URI`, an
     empty subject or name left out (§7.14; `render::topic_of`). There is
     no 329 at all, and 333 comes only with the subject's setter and the
     hub's time of a change the agent saw (§7.15): the store keeps no
     room creation time, and its own record's key (when this store made
     the record) differs between members. 004 lists user mode `i`;
     `MODE <own nick>` answers 221 `+i`.
   - An edit's msgid is the ULID of its `edited_at` and its reference
     octets, the way `senderMsgId` is made. Edits and retractions of
     messages from before the connection are shown only if made after it
     registered.
   - `TooOld`: the connection tells the user with a NOTICE that messages
     in between are not shown, then brings every channel up to date from
     the records: JOIN for new rooms, PART for rooms gone, JOIN, PART and
     MODE for member changes. Channels still shown are not joined again.
   - KICK takes the user off the participant list and their devices out
     of the group, in one Commit, and tells the sender so in a NOTICE;
     the nick PARTs, and only a new invite brings them back. The MIMI
     kick, which leaves them a participant and the nick in the channel,
     is the service's `kick` (decision mimid-1wgh.182).
   - The daemon: `listen` is optional (`ConfigError::NoListen` with JMAP
     on), `Daemon::local_addr()` is an `Option`, `Daemon::irc_addr()` is
     new, the sync loop and the did:webvh log watch take the store, and
     one watch signal stops the HTTP server, the sync loop and every IRC
     connection (each gets `ERROR`). `agent_listening` gains `irc` and
     `irc_listen`. `agent_irc_not_built` is gone.
   - Tests: crates/mimid-agent/tests/irc.rs (registration burst, PASS,
     CAP, PING, 417, NOTICE, queries, two daemons over IRC and JMAP with
     the same msgid and `senderMsgId`, edits and retractions, MODE,
     invites and consent, `TooOld` and split 353), and an IRC connection
     in `no_token_in_logs.rs`; unit tests for the parser, tag escaping,
     casemapping, nicks, channels and CAP LS splitting. Not tested: the
     server's own PING and the ping timeout (the daemon has no knob for
     them).

9. **One database for the agent and the store** (bead mimid-1vul.10).
   The records, the agent's state, the delivery journal and OpenMLS's
   state share one SQLite file, so that receiving a message cannot lose
   it and storing it cannot repeat it.

   Built (2026-11-20):

   - One file, `<state_dir>/mimid.sqlite` (0600, in the 0700 state
     directory; `mimid_agent_core::DATABASE_FILE`; built as
     `agent.sqlite` and renamed by §7.17), replaces `mls.sqlite`,
     `state.json` and `chat.sqlite`. It holds OpenMLS's tables, the
     agent's state (`agent_state`, one row: what `state.json` held, as
     JSON), the journal (`journal`, one row per undelivered event, by
     sequence number) and the store's tables of step 4. A
     `schema_version (part, version)` table replaces `PRAGMA
     user_version`, which is one per file: the agent's tables are part
     `agent` version 1, the store's part `store` version 3 (2 was
     `chat.sqlite`). Another version is refused; nothing is converted. A
     state directory that holds `state.json`, `mls.sqlite` or
     `chat.sqlite` and no `mimid.sqlite` is refused with a message naming
     the file, rather than minting a second identity beside it; nothing
     runs in production, so there is no migration.
   - Connections. `mimi_mls::Store` owns its `rusqlite::Connection` by
     value and builds the OpenMLS provider for each call around
     `&Connection` (`SqliteStorageProvider<_, &Connection>`), and
     `Store::connection` lends it out. openmls_sqlite_storage opens no
     transaction of its own, so OpenMLS's writes join whatever
     transaction the agent has open on that connection. No `Rc`, `Arc`,
     `Mutex` or unsafe: the connection is `Send` and lives inside the
     `Agent`, which the store already keeps behind its async mutex; the
     borrowed provider is not `Send`, but never outlives the synchronous
     mimi-mls call that made it. The store reaches the same file through
     a second connection of its own (`Store::open_database`, which takes
     no path now: the agent names it, `Agent::database_path`). One shared
     connection would have made every save wait for the agent's lock,
     which a sync holds through network calls and attachment fetches;
     with two, SQLite keeps writers one at a time (both connections wait
     up to 10 s for the other's lock), and no transaction is ever open
     across an await, so the wait is short.
   - Two transactions per delivery. (a) `Agent::receive` handles each
     server Message in one transaction on the agent's connection: the
     secrets OpenMLS consumes, the group state, the agent state with the
     Message marked handled, and its events appended to the journal
     commit together, or none of them does and the Message is handled
     again. On an error the agent rolls back and rereads its state and
     groups, since what is in memory went past the database. `Agent::join`
     is one transaction too, since it decrypts held messages. (b)
     `Store::sync` writes the round's records and removes the delivered
     events from the journal in one transaction on the store's connection
     (`Agent::acknowledge_in`, which checks that the transaction is on the
     agent's database). A crash before (a) commits decrypts again; between
     (a) and (b) the journal delivers again; before (b) commits both roll
     back and the journal delivers again; after it nothing comes again.
     Receive, store and acknowledge are not one transaction: the store's
     part runs front ends' `before_save`, attachment fetches and joins,
     all async, and front ends save on their own, so one transaction
     would be held across awaits and would mix front-end saves into the
     agent's commit. The journal stays, as the hand-off between the two
     transactions.
   - A leave this agent commits from inside a Message (the lowest
     eligible leaf commits a member's or the hub's proposals at once;
     the next ones, in turn, at the end of a receive, decision
     mimid-1wgh.214) is sent between
     two transactions: the first ends with the Message's position
     (`in_progress`: the Message and how many of its FanoutMessages are
     handled), the Commit goes to the server and merges, and a restart
     goes on from the position. A crash after the merge and before the
     next transaction loses that Commit's own `MembersChanged` event; the
     membership the agent reports is still right (journal.rs
     Limitations).
   - API: `mimi_mls::Store::connection`, `Identity::store`;
     `Agent::database_path`, `Agent::acknowledge_in`,
     `AgentError::Database`, `mimid_agent_core::{DATABASE_FILE,
     SCHEMA_VERSION}`; `Receipt` names a journal sequence number, not a
     count. `Store::open_database()` (no path), `Store::database_path`,
     `Database::save_with`, `FileError::Acknowledge`;
     `AgentChat::persisted()` replaces `persisted_at(path)`;
     mimid-agent's `CHAT_STORE_FILE` is gone and it re-exports
     `DATABASE_FILE`. The feature `fail-points` (tests only) adds
     `Agent::fail_next`.
   - Tests: mimid-agent-store `tests/crash.rs` fails each boundary once
     (inside (a) after decrypting, between (a) and (b), inside (b) before
     the acknowledgement, after (b)), with a restart and in the same run,
     and checks every message is stored once and the journal holds what
     the failed step committed; replacing the rollback with a commit makes
     it fail. mimi-mls `store::tests` shows a caller's rollback undoes
     OpenMLS's writes; agent-core's state tests refuse another schema
     version and the older layout. Changed: mimid-agent-jmap
     `store_file.rs` and `chat_delete.rs` failed a save by making the
     store's directory unwritable, which would now stop the agent's
     writes too; a front end whose `before_save` fails does it instead.
     `chat_delete.rs` no longer requires the room URI to be absent from
     the whole file, since the agent's own state (formerly `state.json`)
     names the rooms it left; it checks the store's tables for it. The
     tests that passed `persisted_at(path)` or `open_database(path)` call
     `persisted()` and `open_database()`; mimid-agent-store
     `tests/database.rs` reads the version from `schema_version`, and
     mimid-agent `tests/jmap_off.rs` looks for `DATABASE_FILE`.

10. **Sending survives a crash** (bead mimid-e64f.16; Mark approved
    2026-11-20). Step 9 made receiving safe; sending was not. The agent
    encrypted a message (consuming a ratchet generation), sent it, and only
    on the answer did the store record it; the digest that marks the
    stored copy as the agent's own was saved after the network call too,
    and a Commit was merged only after the answer. A crash after the hub
    accepted lost the message for good, since MLS cannot decrypt the
    sender's own message, and left the group at the old epoch with its own
    Commit coming back as something it could not process.

    Built (2026-11-20):

    - The outbox (`outbox` table in `mimid.sqlite`, part `agent` version
      2; crates/mimid-agent-core/src/outbox.rs). `Agent::send_content`
      encrypts, saves the MLSMessage's digest and writes an outbox entry
      (room, the MLSMessage bytes, the mimi-content as encrypted) in one
      transaction with OpenMLS's writes, before anything leaves. A member
      Commit (`Agent::build_commit`: invite, moderation, a leave this
      device commits, a credential update) is made pending and written as
      an entry (the UpdateRequest bytes and the users it removes for lacking
      AppDataUpdate) in one transaction.
    - The answer, in one transaction. Accepted message: its plaintext goes
      to the journal as `Event::Sent` (this user's own message), the
      `messageIds` the provider named (findings log F18) are kept so the
      stored copies are skipped, and the entry is removed. Accepted
      Commit: merged, its events journaled, entry removed. Refused: the
      entry is removed (a Commit cleared, an external Commit's group
      deleted) and the refusal returned. A refusal is the hub's, or any
      method error of the provider's but `serverFail`,
      `serverUnavailable`, `rateLimited` and `unauthorized`: by RFC 8620
      §3.6.2 it left the server unchanged, and the same request would be
      refused again (decision mimid-1wgh.349; `AgentError::request_outcome`).
      No answer (an error reaching the server), `serverFail` (which "may
      have had an effect", binary-live-stream.md §5.4), or
      `serverUnavailable`, `rateLimited` or `unauthorized` (not applied,
      may pass later; `unauthorized` is the token failing, not the
      request, and a sync with a working credential sends the entry
      again; Mark 2026-12-06 on bead mimid-xqh1): the entry stays, and
      with it a Commit's pending state. A message
      is then `AgentError::Queued`,
      not a failure (bead mimid-7n7n.19): `Store::send_message` and
      `send_call` record it as `Delivery::Pending` under the caller's key,
      JMAP creates its Message `pending` and IRC says in a NOTICE that it
      is queued; the sync that sends it settles the same record
      (`Delivered`, with the hub's time and `senderMsgId`; IRC shows it
      then), or marks it `Failed` on the `Event::Unsent` a refusal at
      that point journals. The other writes are not failures then either
      (bead mimid-7n7n.26): an edit, reaction, take-back or retraction is
      `AgentError::Queued` too, and a Commit or proposals of this device
      (an invite, removal, role or subject change, kick, ban, unban or
      leave) `AgentError::UpdateQueued`; the store method returns
      `Outcome::Queued`, JMAP answers the change as made and IRC says in
      a NOTICE that it is queued. An edit, reaction, take-back or
      retraction is applied to the record at once, at the time it was
      queued, and not marked pending; the sync that sends it skips its
      `Event::Sent` as recorded. A Commit's change reaches the records
      when the sync reads it back (a leave's record stays active until
      then); a ban's record is made, and an unban's removed, at once. A
      refusal when the agent sends one again is the agent's notice
      (`Event::Problem`). An edit, reaction, take-back or retraction so
      refused (its `Event::Unsent`) is undone on the record, from what
      the store kept when it was queued, with a notice of the store's
      that names it (`NoticeKind::ChangeRefused`; mimid-agent-store
      `queued`; bead mimid-7n7n.30); an unban so refused brings its ban
      record back as it was, reason and all, when the sync finds the
      room still holds the user banned. Other refused Commits changed no
      record and change none. While a room's entry waits, the agent
      builds no other Commit for that room: the new one would go ahead
      of the waiting one, which may be a Commit the hub accepted and
      which is still pending in the group (bead mimid-hehk.90). Such a
      change fails until the sync has sent the waiting entry, and
      `Store::change_members` stops at its first queued change. A room
      made with an invite so queued (`Store::create_room`,
      `Store::start_call`, `Store::open_direct`) is made: it is recorded
      without the invitee, not left, and the invites after the queued
      one are not made, the call failing with an error that names the
      room and those not invited (bead mimid-hehk.65).
    - Restart, or a lost answer. `Agent::receive` first sends every entry
      again, oldest first, with the same bytes; it never encrypts again,
      which would use a ratchet generation twice or skip one. The provider
      answers a request its hub already accepted from its record, with the
      earlier answer and the stored copies' ids (findings log F11;
      mimid-server keeps the record 30 days, `ACCEPTED_RETENTION_MS`,
      INVENTED, NOT FROM SPEC), so the hub sees it once. The entry then
      ends as above; a Commit finished this way also journals a
      `MembersChanged`, since no caller is left to report it. A refusal
      now (the room moved on meanwhile, or the provider refuses it, as
      `invalidArguments` for a room whose Chat was unbound, bead
      mimid-xnj3) drops the entry with an `Event::Problem`. So does an
      acceptance the agent cannot end (the group refuses to merge the
      Commit because it is out of sync, the room was left meanwhile, the
      group of an external Commit does not load): the room's group, kept
      as it is, is marked out of sync if it is not already, and the rest
      of the sync goes on (bead mimid-hehk.130). An entry that
      cannot be sent now holds back only its own room (decision
      mimid-1wgh.349): that room's later entries, and its Chat's
      Messages, which may need the epoch its Commit makes, wait for a
      later sync, which reads them again from the position before them;
      the other rooms' entries, their Messages and the rest of the sync
      (invites, joins) go on. A message or proposals made while an entry
      of the room waits (a new message, an edit, reaction, take-back or
      retraction, a leave) count as later entries too: written behind it
      and not sent then, `AgentError::Queued` or `UpdateQueued` with
      `AgentError::HeldBehind` as cause, so the caller reports it queued
      as it does a failed send, and sent after it, so the room's peers
      see the user's actions in the order made; other rooms send at once
      (Mark 2026-12-13, decision mimid-1wgh.349 as amended; bead
      mimid-hehk.314; test mimid-agent-core `tests/outbox_order.rs`).
      Proposals are kept as built and sent with the same bytes. A message
      so queued is kept as plaintext and encrypted when its turn comes,
      after an accepted Commit among the earlier entries has made the
      epoch it must use, rather than in the epoch before it; its bytes
      are then kept and sent again only as themselves (bead
      mimid-hehk.185). The held entry is logged
      (`agent_outbox_held`) and sent again at each sync, except after a
      `rateLimited` whose `retryAfter` the stream did not wait out itself
      (over 30 s, or after its three waits): the agent then records a
      not-before for the room, now plus that `retryAfter` (at least the
      first wait of the stream's `rateLimited` schedule,
      `provider::held_wait` over `crate::backoff`), and skips the room's
      entries until it has passed, holding the room back meanwhile as
      above (binary-live-stream.md §5.6: "at least `retryAfter`
      seconds"; bead mimid-xqh1). The not-before is in memory only: the
      outbox is persisted but the provider's limit is not the agent's to
      remember, and after a restart a provider still limiting answers
      `rateLimited` again. Before, any
      error sending an entry again failed the whole sync, every sync, and
      a definite refusal of the provider's was taken for a lost answer
      (bead mimid-7n7n.26 made every error "outcome unknown"). Tests:
      mimid-agent-store `tests/outbox_answers.rs`.
    - The store. `Store::sync` stores an `Event::Sent` like a received
      message, and a message it already has (by MIMI message ID or
      alias) is not stored again. `Store::send`, `edit` and `retract`
      keep the agent locked until their record or alias is in, so a sync
      cannot store the journal's copy first.
    - Proposals and external Commits go in the outbox too (§7.19).
      Outside it their digests were saved before they left, and what the
      agent did next (a room marked as being left, a room joined) could
      be lost.
    - Receiving: a Message is skipped if its id is among the kept
      `messageIds`, if its digest is the agent's, or if its Chat's last
      handled Message (`State::last_handled`) has an id that does not sort
      before it (findings log F2). On `cannotCalculateChanges` (JMAP) the
      agent reads, per Chat, `Message/query` sorted by `id` with that
      Message as `anchor` and `anchorOffset` 1; on `cannotResume` (the
      stream) it subscribes again with `after`, the same per Chat (findings
      log F12).
    - Tests: mimid-agent-store `tests/send_crash.rs` fails a send after
      the outbox entry and before sending (`FailPoint::BeforeSend`), after
      the hub accepted and before the answer is handled
      (`FailPoint::AfterAccepted`), and after the answer and before the
      store saved its record (a restart without a save), with a restart and
      in the same run, and a Commit (an invite) at the first two; it
      checks each message is stored once by alice's store, received once
      by bob's agent with no Problem, and that the Commit ends merged at
      the next epoch with bob at the same one. mimid-server
      `jmap_room_create.rs` sends a message and a Commit twice and
      requires the same answer and no second stored copy; `store::accepted`
      tests the retention.

Steps 3 and 5 are the large ones. Step 3 cannot be cut much smaller: the
store has to be the only copy of inbound state before it can save it.
Format 1 on disk kept step 3 reversible; from step 4 on there is no way
back to it, since §7.10 leaves no format-1 reader and no `chat.json`
(crates/mimid-agent-store/src/db.rs:24).

## 4. The IRC front end

What is served today, with the document that authorises each piece and
its MIMI form, is `docs/design/irc-coverage.md`. This section is the
design; that one is the state of the world.

### Crate

`crates/mimid-agent-irc`, a library over `Arc<dyn StoreApi>` and
`Arc<dyn Authenticator>` (mimid-agent-store's `api`), with tokio (net,
io-util, sync, time), tracing and thiserror. In the agent's process the
daemon hands it its `Store` and `Credentials`; outside it,
`IrcFrontEnd::connect` makes them a `mimid-frontend-client` `Client` over
the agent's front-end socket (docs/design/agent-frontend-protocol.md §5
step 4, bead mimid-wmdj.1.6). It calls nothing of the store or the table
outside those traits, except, in process only, registering its
`Frontend` and handing the `*mimid` service's `Caller` the `Store`
itself; outside it those commands go to the agent as `Service`. What its
users see when the agent cannot do a request is decision
mimid-1wgh.301. `Frontend::before_save` is the in-process path only:
out of process no `Frontend` is registered, and the client's
`ChangeHook` runs when its mirror applies a batch (agent-frontend-protocol.md
§4.6). No IRC library: the parser is small, and
docs/irc-lessons.md lists exact behaviour that a library would hide.

```text
src/lib.rs       IrcOptions, PeerIdentity, IrcError; # Limitations
src/listen.rs    IrcFrontEnd::bind(store, options, credentials, tls),
                 connect(agent, options, tls, names) and serve(stop);
                 the plain and the TLS listener, the accept loop, the
                 front end's part of every save (in process) or of every
                 batch the client's mirror applies (outside it)
src/conn.rs      one task per connection: reader, writer queue, keepalive
src/line.rs      parse and write lines; tag escaping; 512-octet splitting
src/register.rs  CAP, PASS, NICK, USER, the burst
src/sasl.rs      AUTHENTICATE: SASL PLAIN and SCRAM-SHA-256 (§7.25)
src/names.rs     nick and channel assignment, ASCII casemapping
src/command.rs   the v1 commands
src/history.rs   draft/chathistory, served from the store (§7.33)
src/markread.rs  draft/read-marker over the read positions (§7.34)
src/render.rs    store records and changes to IRC lines
src/service.rs   the `*mimid` service nick
src/webpush.rs   soju.im/webpush (§7.35)
```

### Loopback and authentication

- The listen address is loopback by default and may be any address
  (decision mimid-1wgh.92, which amends S1 for IRC); off loopback the
  traffic is cleartext and keeping it off the wrong network is the
  operator's. A credential is required on every listener, and `listen_tls`
  serves IRC over TLS. §7.25 and docs/design/frontend-auth.md have the
  credential model.
- The default port is 6667. Browsers refuse to connect to it (it is on the
  Fetch standard's bad-port list), which shuts out the old HTTP-to-IRC
  cross-protocol trick from web pages.
- The client presents a credential -- the agent's local token or an app
  password -- by SASL PLAIN, SASL SCRAM-SHA-256 or `PASS`, before
  registration ends. The check is the credential table the daemon hands
  the front end (§7.25, docs/design/frontend-auth.md §4.1):
  `Credentials::check_plain` for SASL PLAIN and `PASS`, one PBKDF2
  derivation compared with every unrevoked credential's stored
  SCRAM-SHA-256 verifier in constant time
  (crates/mimid-agent-store/src/credentials.rs:868), and
  `Credentials::scram_start` and `scram_finish` for SASL SCRAM-SHA-256
  (credentials.rs:924, :944). A wrong or missing credential gets 464, then
  `ERROR :Closing Link`, and the connection closes. Before registration
  only CAP, AUTHENTICATE, PASS, NICK, USER, PING, PONG and QUIT are read
  (crates/mimid-agent-irc/src/register.rs:99-101). A first line that looks
  like HTTP (`GET `, `POST `) closes the connection. The last PASS is
  checked once, at the end of registration or at close if the client
  leaves before then, and a failure is counted under the name that PASS
  carried, not one a later SCRAM attempt named (bead mimid-hehk.162).
- The PASS line is never logged. The `no_token_in_logs.rs` canary gains an
  IRC connection.
- `PASS` is kept alongside SASL, because every client has a server
  password field: irssi `/connect -password`, WeeChat
  `irc.server.<name>.password`, HexChat's server password. The token is 43
  base64url characters with no spaces, so it fits one PASS parameter.
- After registration send 900 with the user's nick as the account name
  and the user URI in the text, and 330 in WHOIS, which gives the user
  URI as the account (§7.15).
- AGENTS.md's boundary table has the row for this boundary: Agent (IRC,
  any plain or TLS listener), a credential by SASL PLAIN, SASL
  SCRAM-SHA-256 or `PASS` against the stored SCRAM-SHA-256 verifiers
  before registration ends, with a test that a wrong credential is
  refused (mimid-agent `tests/front_end_auth.rs`
  `app_passwords_and_the_agent_token_log_in_everywhere`).

Several IRC connections at once are fine. Each is the same user, as with a
bouncer, and each sees every change.

### Names

All names are assigned once, kept in the front end's name store, and
never change, so logs and scripts keep working. The store is the
`NameStore` trait of `crates/mimid-agent-irc/src/name_store.rs` (bead
mimid-wmdj.1.5): in process (`ExtNames`, the default) it is the
record's `ext["irc"]`, the store's own `ext["irc"]["systemShown"]` and
the agent's push tables, as before the trait; out of process
(`names_db::DbNames`) it is the IRC process's own `irc.sqlite`, whose
records come from the agent without `ext`. Names belong to one instance
(decision mimid-1wgh.266): two instances name independently, each in
its own store.

- **Casemapping**: `CASEMAPPING=ascii`, folding exactly ASCII.
- **Nicks**: from the user URI `mimi://<domain>/u/<local>`, never from a
  display name, so a peer cannot pick its own nick or claim another
  user's. Characters are `[A-Za-z0-9_-]`, not starting with a digit or
  `-`; anything else becomes `_`. `NICKLEN=30`.
  - Every user, the user themself included, gets
    `<local>-<label>-<hash>` (question 3; decision mimid-1wgh.285). The
    label is the DNS label just left of the domain's public suffix under
    the Public Suffix List, private section included, in lowercase:
    `bob-example-zhft` for `mimi://foo.example.com/u/bob`,
    `jane-example-jspj` for `mimi://example.co.uk/u/jane`, and
    `bob-mark-t4qg` for `mimi://mark.github.io/u/bob`. Where no label is
    left of a suffix the label is the first one: a domain that is itself
    a public suffix (`co.uk` gives `co`), a single label, an IPv4
    literal (`192`) or a bracketed IPv6 literal (the whole bracket, its
    characters made `_`). A `:<port>` and a trailing `.` are not looked
    up. A top-level domain the list does not know is a one-label suffix
    by the list's default rule, so `a.example` gives `a`. The hash is
    `-` and 4 base32 characters of SHA-256 of the URI, always present.
    The list is the one the `psl` crate embeds, pinned exactly in the
    workspace (2.1.259); a later list changes only nicks given after
    the upgrade, since a nick already given is kept.
  - Past NICKLEN the local part is cut first, then the label, each to
    no fewer than one character, and never the hash. A `_` put in
    front of a local part starting with a digit or `-` counts as part of
    the local part.
  - The user's own nick is reserved first, so no remote user can take
    it (tailircd's shadowing, irc-lessons.md). A nick kept in the user's
    own person record replaces the one made at startup, so the user's
    nick, like everyone's, survives a change of the rule.
  - Two URIs whose nicks still collide, which takes their hashes
    colliding or a kept nick, are told apart by hashing the later URI
    again with `#1`, `#2` and so on.
  - The service nick is `*mimid` (decision mimid-1wgh.224), after ZNC's
    `*status`. RFC 2812 §2.3.1 allows no `*` in a nick and neither do
    the rules above, so no person's nick, made here or read back from a
    record, can equal it, and the name says it is the agent. `*mimid`
    is the one name with a `*` that a target may be (PRIVMSG, NOTICE,
    SQUERY, WHOIS, WHO, MONITOR, CHATHISTORY, TARGETS); any other is
    refused like an unknown nick. `mimid` is not reserved: it is an
    ordinary nick a person may hold, and while no one holds it a message
    to it is 401 ERR_NOSUCHNICK, as WHOIS and MONITOR treat it as any
    unknown nick. `WHO *mimid` is the exact nick, not a mask. `fold`
    leaves `*` alone, so the casemapping needs nothing more.
- **Hostmask**: `<nick>!<local>@<domain>`, the provider domain from the
  URI. The service's is `*mimid!mimid@<server>`, its user part without
  the `*`, as ZNC's is `*status!znc@znc.in`. It is stable, truthful and needs no cloak. WHOIS 311 carries the
  full URI as the real name, and 320 the did:webvh DID if there is one.
  The domain is shown with every character outside `[A-Za-z0-9.-]` as
  `_`: `mimi://<domain>/u/<local>` admits any non-empty domain, a user
  URI reaches the front end from a peer and from the client's own line,
  and Modern says 311's and 314's `<host>` cannot start with a `:`, which
  a client would read as the start of the trailing parameter. A space
  there would split the parameter after it. The user URI itself is shown
  as it is.
- **When a nick was given**: a nick is stamped with the time it was
  given, and WHOWAS answers with it. Within one run nothing is ever
  taken back: a nick is bound to a user in one function and never
  unbound, so there is at most one entry per nick and the time is a
  "known here since". The derivation is not injective — two URIs whose
  20-bit hashes collide want the same nick if their local parts and
  labels agree, and so does a URI whose nick a kept record already
  claims, and the second is hashed again — so which user holds the nick depends
  on who arrived first, and that order can differ between runs, since a
  kept nick is given again when it is malformed or was
  taken first. That reassignment happens only at startup, inside the
  load, before any connection exists. So the one case where a nick
  changes meaning is exactly the one an in-memory stamp cannot report:
  the client's scrollback outlives the only record. Decision
  mimid-1wgh.143 keeps the smaller claim, in memory for the life of the
  run and never in the store, where it would become a durable record of
  whom the user talked to; bead mimid-1wgh.140.8 holds the persisted
  version for Mark to decide on.
- **Server name**: `mimid.invalid` by default. It has a dot, so clients do
  not read the prefix as a nick.
- **Channels**: `#` and the room's `room_name`, with characters outside
  `[A-Za-z0-9_.-]` dropped, `CHANNELLEN=64`. A room with no usable name
  gets `#` and the id part of its room URI. A collision gets `-` and 4
  base32 characters of SHA-256 of the room URI. Non-Latin room names come
  out as ids; that is a known limit.
- **1:1 rooms** (question 2): a room flagged `direct` with exactly one
  other participant is a query with that user's nick, not a channel. If a
  third participant joins, it becomes a channel and the client gets a
  JOIN for it.

### The mapping

| Store | IRC |
|---|---|
| Active room | Channel. After 422 the server JOINs the client to every active room it has not hidden, then sends 332/333 and 353/366 for each. |
| Room subject and name | TOPIC: `subject \| name \| URI`, an empty part left out; 333 only when the subject's setter and time are known. `TOPIC #c :text` sets the room's subject; 482 only for a role without `canChangeRoomSubject` (§7.14). |
| Participants | 353 NAMES, WHO and WHOIS 319 list every participant, remote or not (irc-lessons.md "Virtual users"). Banned users are left out. |
| Members changed | JOIN and PART lines for others, a PART with "no longer in this room" (MIMI carries no reason, §7.16); MODE +o/-o for role changes. |
| This user left (`Event::Left`) | PART from the user's own nick, reason "no longer in this room", or the reason the user gave with PART on another IRC connection of the same daemon (§7.16). |
| Moderating role | `@` for a participant whose role holds any of canKick, canRemoveParticipant, canBan, canUnban or canChangeUserRole (room-policy-04 §8.1.2, §8.1.3), whatever it is named; a role named "admin" without them is not `@`. No voice. `PREFIX=(o)@`. `MODE #c +o nick` and `-o` are `Store::change_members` to a role that shows as asked: for `+o` one holding a moderation capability, for `-o` one holding canSendMessage and none; never role 0 or 1; among several, the one named "admin" or "member", then the lowest index. JMAP's `updateMemberRoles` chooses the same way. No such role: 696 ERR_INVALIDMODEPARAM saying what the room lacks, and nothing is sent. A room whose roles carry no capabilities goes by the names. Decision mimid-1wgh.203 part 3; bug mimid-7n7n.29. |
| Role without canSendMessage | A PRIVMSG or DCC SEND to the room is answered at once with 404 `Cannot send to channel: your role in this room may not send messages (canSendMessage)`, from the room record (`Room::may_send`), and nothing is queued (decision mimid-1wgh.203 item 4). |
| Bans | `MODE #c b` lists the room's banned users as 367 `nick!*@domain`, then 368. `MODE #c +b nick` (or `nick!*@*`) is `Store::ban`, `-b` is `unban`. Other masks are refused with a NOTICE and change nothing. |
| Kick | `KICK #c nick :reason` removes the user (`Store::change_members`, `Agent::remove`; room-policy-04 §8.1.2 `canRemoveParticipant`): off the participant list, their clients out, in one Commit, so only a new invite brings them back, as an IRC user expects of KICK. The reason is not sent; MIMI carries none (§7.16). `/msg *mimid remove #c nick` does the same, and `/msg *mimid kick #c nick` is the MIMI kick, `Store::kick` (`canKick`: the user's clients leave; they stay a participant). Decision mimid-1wgh.182. |
| Channel modes | `CHANMODES=b,,,inst`; 324 answers `+nt`, which is true: only members send, and the room policy says who sets the topic (§7.14), with `+s` when the room is not discoverable and `+i` when role 0 lacks `canOpenJoin`, in ASCII order (`+inst`). No 329 (§7.15). 004 lists the same modes with `o`. |
| Room access | `MODE #c ±s±i` is one `Store::set_room_access` Commit; 482 for a role without `canChangeRoomMembershipStyle` (`s`) or `canChangeRoleDefinitions` (`i`). A change by anyone reaches every member's clients as `:<nick> MODE #c <modes>` from the committer (`Room::access_set`). room-catalogue.md §6.1, §7.2; decisions mimid-1wgh.318, mimid-1wgh.343. |
| Catalogue room (not joined) | Holds a channel name as a pending invite does (`Held::Catalogue`, kept in the catalogue room's `ext["irc"]`). `LIST` shows it after the joined channels, from what is stored, marked `[not joined; <how> <date>]`; JOIN of its name is `Store::join_catalogue_room`, an external Commit at once, 473 when refused. room-catalogue.md §6.1; decisions mimid-1wgh.315 to mimid-1wgh.317. |
| Message | PRIVMSG from the sender's hostmask, with `time` (`accepted_at`) and `msgid` (`senderMsgId`). A body with newlines, or longer than one line, is split on line breaks and UTF-8 boundaries; only the first line carries `msgid`. At most 100 lines (`render::MAX_MESSAGE_LINES`), live, edited or from CHATHISTORY, then a NOTICE from the server, `the rest of this message is too long to show here (<n> octets)`: a received text is kept up to 256 KiB (`content::MAX_RECEIVED_TEXT_LEN`; decision mimid-1wgh.381); past it the store keeps the message without its text (`withheld`, its size) and the room gets one notice, which IRC shows as any agent notice. Where tags would leave a line under 200 octets of text (`render::MIN_PIECE_ROOM`), `account`, `+draft/reply`, the trust tag, `time` and `msgid` are left off in that order. Bead mimid-hehk.104. |
| Own message sent elsewhere (JMAP, another IRC connection) | PRIVMSG from the user's own hostmask. Whether every client shows those well without echo-message is *unverified*. |
| Reply | The text addressed `<nick>: ` to the replied-to sender, unless it starts so already, and `+draft/reply=<msgid of the target>` when message-tags is on (§7.26). |
| Edit | A new PRIVMSG from the original sender, text `(edited) <new text>`, with its own msgid and `+draft/reply` naming the first version. |
| Retraction | NOTICE to the channel from the server: `<nick> retracted a message`. With message-tags, `+draft/reply` names it. The text is not repeated. |
| Reactions | TAGMSG from the reacting user with `+draft/react` and `+draft/reply`, without message-tags an ACTION line; a client's `+draft/react` TAGMSG reacts (§7.27). |
| Notices | A notice about the room: NOTICE to the channel from the server name, with the store's notice text. IRC has a system sender, so the JMAP rule that the account sends them (sync.rs:446-452) does not apply. A notice of the system Chat (about the account, the agent or a person): NOTICE from `*mimid!mimid@<server>` to the user's nick, live, at connect for what this login has not been shown, and from `CHATHISTORY` target `*mimid` (bead mimid-7n7n.28; decisions mimid-1wgh.217, mimid-1wgh.224). |
| Attachments | One NOTICE line per attachment from the sender: file name, size, media type and an agent URL (question 4). Without the HTTP endpoint, no URL. |
| Pending invite | `:<inviter> INVITE <nick> #<channel>`, the channel name the room will have, read from the Welcome before joining (§7.13). JOIN of that name accepts it (`Agent::join` through the store); the client then gets JOIN of the same name. Only when the Welcome cannot be read is it `&invite-<number>`, whose JOIN is answered with JOIN and PART of it before the room's JOIN. The `&` channel never exists. |
| Invite someone | `INVITE <nick> #c` is `Store::invite`. A user URI or `user@domain` (for `mimi://domain/u/user`, §7.15) in place of the nick is also taken, since a user never seen has no nick. |

**Text from peers is data.** CR, LF and NUL in peer text are split or
replaced. A peer's `\x01` is replaced with U+2401, so a peer cannot send
CTCP (a DCC request, say) to the user's IRC client. irc-lessons.md says to
pass CTCP through, but that is for traffic between IRC clients; here the
far side is a MIMI peer. Other IRC formatting codes pass as they are:
rendering is the client's job (AGENTS.md).

**Superseded 2026-11-29: a peer's CTCP passes through** (Mark, asked for
an ACTION-only filter first and then "i do want to go for full passthru").
The paragraph above describes what this did until then. A peer's `\x01`
now reaches the user's client in a message body, delimiters and all, and
the client reads or refuses it as its own.

What still does not pass, and why each is different from CTCP:

- **CR and LF**, split or replaced by the callers. A peer that could send
  either would be writing lines into the client's stream rather than a
  message into its window: that is command injection, not CTCP.
- **NUL**, as U+2400.
- **`\x01` outside a message body** — a topic, a name — as U+2401
  (`render::no_ctcp`). CTCP framing is read only at the start of a body,
  so a delimiter elsewhere says nothing and would only confuse a
  renderer.

**What this exposes, and what it does not.** A peer can now put any CTCP
in front of the user's client. It cannot get an answer back: an outgoing
CTCP to a user is still not sent (**CTCP from the user**, below), so a
`VERSION` the client auto-answers goes no further than this agent and the
client's build does not reach a stranger. The query-and-reply loop is
broken on the way out, which is what makes the inbound direction
affordable.

What remained was **DCC**, and decision mimid-1wgh.169 closed it the same
day: a peer's `DCC` is the one CTCP that does not pass. Its delimiters are
shown as U+2401 (`render::no_dcc`), so the text is visible and the client
cannot read it as a CTCP. A peer cannot have meant one -- a MIMI peer
sending a file sends an attachment, which this front end offers the
client over DCC itself from loopback (§7.30) -- and acting on one had the
user's *client* open a TCP connection to an address the peer chose, with
this agent nowhere in it. The filter runs on every line of a body, not
only the first, because `text_lines` sends each piece as its own PRIVMSG
and a later piece begins a body of its own on the wire. Filtering CTCP is
ordinary: draft-oakley-irc-ctcp-02 §2 notes that "many servers implement
optional filtering so that only the ACTION CTCP message can be sent to
channels".

**CTCP from the user.** `ACTION` is sent as text starting `/me `, and text
from peers that starts with `/me ` is shown as ACTION; `DCC SEND` becomes
an attachment of the room (bead mimid-mfl7). Other CTCP to a nick is
answered by the server (`VERSION`) or not sent, so the client's version
is not sent to strangers.

Not sent is **said**, since decision mimid-cr4a: a NOTICE from the
service names the query and says that a MIMI room carries only those two.
`draft-oakley-irc-ctcp-02` §4's SHOULD is about a client that *receives*
an unexpected message, so the silence this replaced was this front end's
own choice rather than a SHOULD honoured -- and a service nick that
answers ERRMSG while a peer target swallows the same query was the harder
asymmetry to defend. It is a NOTICE and not an ERRMSG because an ERRMSG
is a CTCP reply and would purport to come from the peer, who sent
nothing. A CTCP in a NOTICE is never answered: it is a reply already, and
answering one would loop.

**Sending.** PRIVMSG to a channel or query is `Store::send` with
`text/plain`. One line is far under `MAX_TEXT_LEN`
(crates/mimid-agent-core/src/agent.rs:67), and each PRIVMSG is one MIMI
message. A `+draft/reply` tag on a PRIVMSG naming a message of the room
sends it as a reply (§7.26; before that it was dropped, since
`Agent::send_message` took no `inReplyTo`). IRC has no upload, so v1 sends no
attachments. Retractions are not sent from IRC in v1. An edit is sent
with the service's `edit <room> <msgid> <text>` (bead
mimid-1wgh.138.12), of the user's own messages only: IRCv3 has no
published form for an edit to take instead (its pull request #425 is a
draft marked "do not implement").

**Echo.** With echo-message the sender's connection gets the same PRIVMSG
as the others, with the same `msgid` and `time`, both from the stored
record (irc-lessons.md "echo-message").

**Playback.** No chathistory in v1 (question 6). After the autojoin, each
channel gets the messages stored since the IRC front end's mark for that
room, at most 200, each with `time` and `msgid`. The mark moves when a
message has been written to any IRC connection, and is kept in the room's
`ext["irc"]`.

### Capabilities in v1

Only caps that are wired up (irc-lessons.md):

- `message-tags` (and with it `msgid`; there is no separate cap);
- `server-time`;
- `echo-message`.

Not in v1: `sasl`, `labeled-response`, `batch`, `draft/chathistory`,
`draft/message-redaction`, `account-notify`, `invite-notify`, `chghost`,
`away-notify`, `multi-prefix`, `draft/read-marker`. Each needs
work the lessons list, and none is needed to chat. `setname` is not on
that list any more and never will be: the verb is answered with a
refusal, and a server that advertises the capability MUST support the
command (§7.39). The same goes for `extended-monitor`, which adds
notifications for four capabilities this front end does not have. (IRC v2 adds `sasl`, `batch`,
`draft/chathistory`, `draft/event-playback`, `draft/read-marker`,
`draft/message-redaction`, `multi-prefix` and `soju.im/webpush`: §7.25,
§7.33 to §7.36; then `account-tag`, `extended-join` and
`standard-replies`, with `account-notify`, `invite-notify`, `chghost`,
`away-notify` and `labeled-response` moving from "needs work" to cannot
be honoured at all, each for a reason in §7.40.)

ISUPPORT (005): `CASEMAPPING=ascii`, `CHANTYPES=#&`, `PREFIX=(o)@`,
`CHANMODES=b,,,nt` (`b,,,inst` since the room catalogue, room-catalogue.md §6.1), `NICKLEN=30`, `CHANNELLEN=64`, `TARGMAX=PRIVMSG:1,NOTICE:1,JOIN:,PART:,KICK:1,WHOIS:1`,
`LINELEN=512`, `UTF8ONLY`, `NETWORK=mimid`. Invalid UTF-8 from the client
is refused with a NOTICE saying the line was not sent; a client with
`standard-replies` gets `FAIL * INVALID_UTF8` instead (§7.40). This is
the v1 list and not what the front end sends today, which also carries
`CHATHISTORY`, `MSGREFTYPES`, `CLIENTTAGDENY`, `draft/ACCOUNTREQUIRED`
and `MONITOR=100`; `TARGMAX` gained `MONITOR:` with the verb (§7.39).

### Commands in v1

From docs/irc-lessons.md "Must do":

- **Registration**: `CAP` (LS 302 after the client's first line, REQ
  acked or refused as a whole, continuation lines for a long LS, the nick
  as target once registered), `PASS`, `NICK`, `USER`. The client's NICK is
  accepted, 001 targets the real nick, and a NICK change follows if they
  differ. A later NICK gets 432, never 462. Burst: 001 (`Welcome to the
  mimid IRC Network nick!user@host`), 002 to 004, 005, 900, then 422.
- **Keepalive**: `PING` and `PONG`. The server pings after 90 s idle and
  closes 90 s after an unanswered ping. It answers `:server PONG server
  :token`, and for a registered connection it writes that answer only
  once the agent is free, so a PONG says the user's next message could
  have been taken and not merely that the socket is open (decision
  mimid-1wgh.132). An unregistered connection is answered at once, so an
  unauthenticated peer queues nothing behind the agent. MIMI defines no
  keepalive of its own: protocol-07, content-10, arch-03 and
  room-policy-04 have no ping, pong, heartbeat or liveness in them, so
  what a PONG can carry is the agent's own evidence. INVENTED VALUES.
- **Lines**: read up to 8191 octets of tags plus 512 once message-tags is
  on; a longer line gets 417, not a disconnect. Write lines of at most 512
  octets with prefix and tags; split 353; unescape tags per the spec.
- **Channels**: `JOIN`, `PART` (question 1), `TOPIC` (read; set is the
  room's subject, §7.14), `NAMES`, `MODE` (queries answer 324, no 329
  (§7.15), then 367/368, 348/349 empty, 346/347 empty; never 482 for a
  query; `+o -o +b -b`; `+s -s +i -i` since the room catalogue,
  room-catalogue.md §7.2), `KICK`, `INVITE`, `LIST` (322 per room, then
  323; the catalogue's rooms after them, room-catalogue.md §6.1).
- **Users**: `WHO` (always ends 315), `WHOIS` (always ends 318, with 401
  first for an unknown nick), `WHOWAS` (class 1 below; always ends 369,
  with 406 first for a nick this run has not given), `ISON`, `USERHOST`,
  `AWAY` (305 and 306; no 301, since MIMI carries no presence),
  `MONITOR` (class 1 below; 730 and 731 report reachability and not
  presence, which is the same honesty the missing 301 is about, §7.39),
  `SETNAME` (class 2 below; refused, §7.39).
- **Messages**: `PRIVMSG` (412 for no text), `NOTICE` (never an error
  answer; to a peer it is sent as a plain message), `TAGMSG` (read and
  dropped).
- **Server queries** (class 1 below): `ADMIN` (256 to 259, and 402 for a
  target naming another server), `LUSERS` (251 to 255, 265, 266) and
  `LINKS` (one 364, then 365). Each answers from the agent's own facts
  and names no host, no path and no peer.
- **The daemon's own configuration** (class 3 below): `REHASH` reads the
  configuration file again (§7.38), and `RESTART` is 481.
- **Other**: `QUIT` (`ERROR :Closing Link` first). A verb mimid does not
  know gets 421; a verb it knows and cannot apply gets the numeric that
  says so, by class below.
- **Flood control**: none on loopback.
- **The `*mimid` service nick** (INVENTED, NOT FROM SPEC; `mimid` until
  decision mimid-1wgh.224, which made it `*mimid!mimid@<server>` with no
  alias; "Names" above says why): the system
  Chat's notices come from it (bead mimid-7n7n.28, Mark's 1A); and what
  IRC has no command for, among them `allow <nick|uri|user@domain>`,
  `deny <nick|uri|user@domain>` (§7.5), `invites`, `report #c <msgid>...
  [reason]` and `help`; the full list is the table in
  crates/mimid-agent-store/src/service.rs, which says which of them the
  JMAP system Chat takes as well (bead mimid-7n7n.31), and `/msg *mimid
  help`. The parser and the handlers of the commands both front ends
  take live there; IRC keeps the rest. The
  `join <number>`, `create <name>` and `leave #c` that this bullet listed
  before §7 were not built as listed then, since §7 gave each to an IRC
  verb (`leave` came later, beside `unplug`, below):
  JOIN of an unknown name hosts the room and PART leaves it (§7.1), and
  JOIN of `#<channel>` or `&invite-<number>` accepts an invite (§7.5,
  §7.13). The room catalogue added `join <room>`, of a room the user is
  not in, and `create #name [discoverable] [open] [public]`, for a room
  that may be found or joined from outside, with `catalogue`, `lookup`,
  `forget-room` and `access` (room-catalogue.md §6.1).
  `remove #c <nick> [reason]`, for taking someone off the participant
  list, is built and does what KICK does, and `kick #c <nick> [reason]`
  is the MIMI kick, which takes their clients out and leaves them a
  participant: KICK became a removal, so the kick needed a route of its
  own (decision mimid-1wgh.182). `MODE #c +b` bans (The mapping, above).
  `leave <room>` and `unplug <room>` (bead mimid-1wgh.138.2) are
  room-policy-04 §5's two ways out, which PART cannot tell apart:
  `leave` takes the user off the participant list with every device, as
  PART of a channel does, and is refused in a fixed-membership room,
  naming §5 and `unplug`; `unplug` takes every device of the user out of
  the group and leaves the user a participant (§8.1.2
  `canRemoveOwnClient`, `Store::remove_own_clients`), the one way out
  of a one-to-one room, which is named by its other user's nick since it
  has no channel. `plug <room>` (bead mimid-1wgh.138.17; Mark chose it
  2026-12-06) undoes `unplug` on the device that ran it: that device
  rejoins by external Commit, the user still a participant (§8.1.1
  `canAddOwnClient`, `Store::rejoin_unplugged`). The agent's own record
  of the unplug is what tells it from a kick, which leaves the user
  listed with no client too, so a kicked user is not let back by it and
  the user's other devices that the unplug took out cannot plug either
  (bead mimid-1wgh.138.19); a new device of the user joins once the
  room is accepted again. Each answer says what the other members see,
  a Commit in all three cases. The system Chat takes all three.
  A kicked user comes back by asking, never by itself (room-policy-04
  §2.1, "The user is allowed to re-enter the room at any time";
  decision mimid-1wgh.364; bead mimid-1wgh.138.26, Mark's choice B):
  `join <room>` (IRC's service and the system Chat), and JOIN of a
  channel name the catalogue holds for the room, reach
  `Agent::join_open`, which adds this device by
  external Commit as §8.1.1 `canAddOwnClient` lets a listed participant
  do, whether or not the group holds another client of the user's, and
  the answer says the members see the device come back. Each kicked
  device comes back only when it is asked on: the automatic paths
  (`join_own_rooms`, which skips a room the device holds as left and
  needs another leaf of the user's in the tree, and the rejoins of
  `recover_gaps` and `resync`, which need the device's own) still
  refuse, so `join` after an unplug also brings a device back, on any
  device. A removed user (off the list) and a banned one (role 1, no
  `canAddOwnClient`) are refused the GroupInfo by the hub, unless,
  removed, the room is open; the answer says so. JOIN of the channel
  name a left room had asks to go back into it the same way (bug
  mimid-1wgh.138.27; decision mimid-1wgh.367): a left room's name stays
  held for it (crates/mimid-agent-irc names.rs `Held::Left`, kept in the
  room's name slot) until it is active again or its record is
  forgotten, so a kicked user's JOIN brings the device back. Only if the
  hub or the room's policy refuses (removed, banned, or PART from a room
  that is not open) does JOIN give the name up and host a new room
  under it, after a NOTICE naming the old room's URI; any other failure
  is 403 with the name still held. A hosting JOIN that finds a left
  room of the same name with no hold says so in a NOTICE too.
  Every command reaches the service four ways, all one handler: `/msg
  *mimid <command>`, the raw verb `MIMID <command>` (`/quote MIMID
  ...`; Mark, 2026-11-22) and `SQUERY *mimid :<command>`, each answered
  in the same NOTICEs from the service nick, and a CTCP query to the nick
  (`/ctcp *mimid <command>`; bead mimid-1wgh.138.15), answered in CTCP
  replies a script can read, `\x01VERB i/n[+] text\x01`, one per line,
  counted, a line too long for IRC cut and marked `+` (decision
  mimid-1wgh.357; docs/design/irc-coverage.md §CTCP); none before
  registration.
  `msgid <id>` (bead mimid-1wgh.138.3) turns the msgid a client shows, or
  the hex message ID a trace carries, back into the message: both ids,
  its room, its sender and when the hub accepted it, from the records
  only; for a message expired or deleted here it says what the msgid
  itself holds (the acceptance time and octets 1 to 10 of the ID) and no
  more.
  `status` (bead mimid-1wgh.138.6) says what the records do not hold:
  the agent's outbox room by room (each kind of entry, how often this
  run sent the oldest again, how long a `retryAfter` holds the room;
  decision mimid-1wgh.349), each group marked out of sync with its epoch
  and reason, and each room behind a gap. It reads
  `mimid_agent_core::backlog` without the agent's lock, on a connection
  of its own, with what the agent keeps in memory alone published to it,
  so it answers while a sync runs. `STATS a` ends with the same lines,
  through `StoreApi::status`, which outside the agent's process is this
  command run at the agent. The system Chat takes it.
  `ban <room> <user> [<expiry>] [<reason>]`, `unban <room> <user>` and
  `role <room> [<user> [<role>]]` (bead mimid-1wgh.138.9) carry what
  `MODE +b` and `MODE ±o` cannot. A ban is room-policy-04 §8.1.3's: role
  1 "banned" and every client removed, in one Commit (`Store::ban`).
  The draft has no field for a reason or an expiry, so both are the ban
  record's alone (draft-atwood-jmap-chat-00 §ChatBan's `reason` and
  `expiresAt`), kept by this agent and seen by no
  other member; the agent lifts an expired ban at its next sync, while
  the user's role may unban. The expiry is a duration as `expire`
  takes one, with its unit required (`90s`, `30m`, `12h`, `7d`, `2w`, at
  most a year), so a reason may begin with a bare number; a ban of a user
  banned already changes only the terms given and sends nothing
  (`Store::set_ban_terms`, which only JMAP reached before). `unban`
  gives the room's "member" role and adds no client (§8.1.3 `canUnban`).
  `role <room>` lists the room's roles by index and name with who holds
  each; with a user and a role, by index or name, it gives any role but
  0 and 1 (`Store::change_role`, §8.1.3 `canChangeUserRole`), where `+o`
  and `-o` reach only the roles that show as admin and member (decision
  mimid-1wgh.203 part 3). What a role may do is mimid-1wgh.138.4's. None
  checks the user's own capabilities first: the hub decides each Commit
  by the room's policy, and its refusal is the answer. Each answer says
  what the other members see. A `<room>` is a channel, a room URI or a
  catalogue number, not a one-to-one room's other user; outside the
  agent's process the IRC front end sends the channel and the nick as
  URIs. The system Chat takes all three.
  `decline <invite>`, `delete-local <room>` and `forget-read <room>`
  (bead mimid-1wgh.138.8) reach what only a JMAP destroy reached
  before. `decline` answers a pending invite no
  (`Store::decline_invite`; decision mimid-1wgh.358, after bug
  mimid-1wgh.138.20): the invite's Commit already put the user in the
  participant list and the device in the group, so the user leaves the
  room as `leave` does (draft-ietf-mimi-arch-03 §2: invited users "can
  accept (join) or reject (leave)"), and in a fixed-membership room,
  which §5 of room-policy-04 does not let them leave, their devices
  leave it as `unplug` does. When another device of the user accepted
  the room already (the account's Chats say so; decision mimid-1wgh.63),
  the user stays in it there and only the declining device leaves the
  group, by a Remove of its own leaf (room-policy-04 §8.1.2
  `canRemoveOwnClient`) that a client of another user commits; the
  participant list and the user's other devices do not change, the
  record of the acceptance stands, and no unplug is recorded, so `plug`
  does not bring that device back (bead mimid-1wgh.138.25, Mark's
  revision of the decision's exception 1). The agent joins the group
  from the Welcome without showing it (no record, no event, no
  acceptance recorded) only to send those proposals, and the inviter's
  IRC client sees the user PART the channel its invite showed them JOIN,
  save after a single device's removal, which leaves the user in it.
  The join and the queueing of those proposals are one transaction of
  the agent's database, so a crash after the join cannot leave the
  device in a room the user declined with nothing queued to leave it:
  the next sync sends the queued proposals (bead mimid-hehk.157). The
  answer says what the other members see, and says the proposals are
  queued when the provider cannot be reached mid-send. Nothing is
  sent, and the answer says the device stays in the group, when the
  Welcome cannot be joined, or when the room refuses the leave or the
  removal (its roles lack `canRemoveSelf` or `canRemoveOwnClient`);
  with the provider not reached since an offline start the invite
  stays pending. The
  invite is named by the number `invites` printed, by
  `&invite-<number>`, by the channel its INVITE line named, or by its
  room's URI. `delete-local` deletes the room's record here with its
  messages, bans and read positions (`Store::forget_room`, §7.9); it is
  not `forget-room`, which deletes the catalogue's entry, and the name
  says where it acts so the two are not taken for each other. A room
  the agent is still in gets a new, empty record at the next sync, and
  the answer says so and names `leave` and `unplug`; a room it is out
  of stays gone. `forget-read` deletes the room's read positions
  (`Store::forget_read_position`); messages already read stay read.
  Neither of those two sends anything, so no other member and none of
  the user's other devices sees them; each answer says so, and says
  what it does not do. A `<room>` is named as for `leave`, a one-to-one room by its
  other user too; outside the agent's process the IRC front end sends a
  channel, an invite's channel among them, as its room's URI, and
  `&invite-<number>` as typed. The system Chat takes all three.
  `consent` and `contact` (bead mimid-1wgh.138.10) take a subcommand,
  as `password` does, because the bare verbs would mislead: `forget`
  beside `forget-device` and `forget-room`, `block` beside `deny`, and
  `request` or `cancel` naming nothing. `consents` (or `consent list`)
  lists the account's Consent records, asked of the provider again at
  each command (`Store::consents_now`), so the list is never one its
  `Changed` has not reached yet; each says who asked whom, and what was
  decided. `consent request <user>` asks the user for consent to fetch
  their KeyPackages for any room (`Store::request_consent`, the
  `Agent::request_consent` nothing called before): the provider records
  it and sends protocol-07 §5.7 requestConsent to the user's provider,
  which shows it to them, and they answer with `allow` or `deny`.
  `consent cancel <user>` withdraws it (§5.7 `cancel`); the target's
  record that held only the request goes, and a decision already made
  stays. `contacts` (or `contact list`) lists the Person records, with
  the user's names and blocks, and counts the blocks kept after a
  forget. `contact add <user> [<name>]`, `contact rename <user>
  [<name>]` (no name clears it), `contact block <user>`, `contact
  unblock <user>` and `contact forget <user>` are `Store::add_person`,
  `rename_person`, `block_person` and `forget_person`; `add` of a user
  met in a room already, who has a record, names them. All five are
  local: nothing reaches the provider, the contact or a room, and with
  a self room the user's other devices get the change (self-room.md
  §5.3). Each answer says what is local and what reaches the provider,
  so a block is not read as a deny: a block drops here what the person
  sends, and they can still fetch the user's KeyPackages and invite
  them, which only `deny` refuses, at the provider. A forget keeps a
  block (decision mimid-1wgh.251), and the answer says so. Outside the
  agent's process the IRC front end sends the user named after the
  subcommand as the user's URI and a name as typed. The system Chat
  takes both.
  `key-packages [publish <n>]`, `did-webvh refresh`, `epoch <room>` and
  `resync <room>` (bead mimid-1wgh.138.11) reach the agent's MLS state,
  which no front end reached before. `key-packages` lists the account's
  KeyPackages at the provider now, without the agent's lock, and says
  how many of this device's are left (`Store::count_key_packages`,
  `Agent::apply_key_package_list`); `key-packages publish <n>`
  publishes `n` more, 1 to 64, as the runner's top-up does
  (`Store::publish_key_packages`), whatever the stock. `status` ends
  with the stock as the agent last counted it (`Backlog::key_packages`),
  without asking the provider. `did-webvh refresh` is the watch of
  `[did_webvh] log_file` on demand: it reads the configured files and
  hands them to `Agent::use_did_webvh_credential`
  (`Agent::refresh_did_webvh_log`, `Store::refresh_did_webvh`), with
  the start's rule that a file older than the log held is refused.
  `epoch <room>` gives the room's epoch at this device and its epoch
  authenticator (RFC 9420 §8.7), in groups of eight hex digits, for
  members to compare out of band. `resync <room>` is decision
  mimid-1wgh.4.60's recovery for a group out of sync, "a fresh Member
  via join_external", which nothing ran before: an external Commit
  that replaces this device's leaf (RFC 9420 §12.4.3.2), as the
  automatic rejoin of a room behind a gap makes (decision
  mimid-1wgh.83), through the outbox (`Agent::resync`). It takes a group
  marked out of sync or a room behind a gap, and refuses one in sync or
  with outbox entries, which go first. The old group is replaced in the
  transaction that queues the Commit, as for the gap's rejoin; a
  failure before the Commit is made (no GroupInfo, pending proposals)
  leaves the group as it was, and unlike the gap's rejoin no failure
  leaves a room whose group it holds. A Commit the hub refuses, of
  `resync` or of the gap's rejoin, leaves the room marked out of sync
  with no group (bead mimid-1wgh.138.23; decision mimid-1wgh.368): a
  lost race for the epoch (`wrongEpoch`) of a room behind a gap is
  tried again by the next sync, any other refusal waits for `resync`,
  which rejoins from the room's GroupInfo as it is then. That rejoin
  leaves the room if the hub refuses the GroupInfo or the tree no
  longer holds this device's leaf (decision mimid-1wgh.364). Outside
  the agent's process the IRC front end sends a channel or a
  one-to-one room's nick as the room's URI, and the other three as
  typed. The system Chat takes all four.

#### Which class each Modern verb is in

Epic mimid-1wgh.140 splits the Modern IRC Client Protocol's verbs three
ways, and a verb's class decides its answer. 421 belongs to none of them:
Modern defines it as a command the server does not know, so it is the
answer for a verb outside Modern altogether.

1. **Answerable from the agent's own facts.** It is implemented and tells
   the truth about this agent.
2. **Cannot apply.** mimid parses it and refuses it with the numeric its
   own reply list in Modern gives, because a single-user agent with no
   server link behind it has nothing for the verb to act on.
3. **The daemon's own operation**, where IRC's verb happens to fit what
   the daemon can do.

Each verb gets a row here as it lands. Class 1 so far:

| Verb | Answer | What it may say, and may not |
|---|---|---|
| `ADMIN` | 256 RPL_ADMINME, 257 RPL_ADMINLOC1, 258 RPL_ADMINLOC2, 259 RPL_ADMINEMAIL; 402 ERR_NOSUCHSERVER for a target that names another server | The user whose agent this is (257, by user URI), their provider's domain and that the user runs the agent (258), and how to reach that administrator (259, the user's MIMI address, labelled as not an email). No path, no bind address, no version, no peer. The three texts are INVENTED, NOT FROM SPEC: Modern fixes none of them. A target is this server when it is absent, `*`, the server name, the user's own nick or `mimid`; any other name, another wildcard included, is 402, because a nick mimid knows otherwise belongs to a user at a provider who is connected to no server here. |
| `LUSERS` | 251 RPL_LUSERCLIENT, 252 RPL_LUSEROP, 253 RPL_LUSERUNKNOWN, 254 RPL_LUSERCHANNELS, 255 RPL_LUSERME, 265 RPL_LOCALUSERS, 266 RPL_GLOBALUSERS | One user, invisible (mimid answers `221 +i`), on zero *other* servers; zero operators, since OPER is 491; the connections admitted and not logged in; the channels this connection shows, a one-to-one room being a query and not a channel; and the user's clients, which is the multi-device fact IRC has nowhere else, with the most seen at one time since the daemon started. Not the user's MLS devices and not their JMAP clients: the plaintext layer knows the first not at all and counts the second nowhere. |
| `LINKS` | one 364 RPL_LINKS, then 365 RPL_ENDOFLINKS | This server alone: `<server1>` and `<server2>` both this server, hopcount 0, the server info WHOIS 312 sends. Modern lets a server omit any server on the network, itself included, so one self-entry is the true answer for a network of one and the way a client learns there is none. Not the provider and not a peer: they are not IRC servers, and listing them would describe mimid's topology to anything that asks. |

| `WHOWAS` | 314 RPL_WHOWASUSER, 312 RPL_WHOISSERVER, then 369 RPL_ENDOFWHOWAS; 406 ERR_WASNOSUCHNICK then 369 for a nick this run has not given; a single 431 ERR_NONICKNAMEGIVEN with no nick at all | Which MIMI user a nick stands for and since when this run has had it, in 314's parameters and 312's server info. 314 is what WHOIS 311 says of the same user, down to the user URI as the realname, so the two verbs cannot disagree. Not which user a nick used to stand for: see "When a nick was given" in §4 "Names". Modern calls WHOWAS a question about "a nickname which no longer exists", and a mimid nick never stops existing, so answering for a live nick is mimid's own deviation and the only version of the verb with something true to say. The `*mimid` service nick is 406, since it stands for no user and must not be shown as one. One nick is read, Modern's `<nick>`, not RFC 2812's comma list, and `<count>` is accepted and not read, there being at most one entry per nick. |

| `MONITOR` | 730 RPL_MONONLINE, 731 RPL_MONOFFLINE, 732 RPL_MONLIST, 733 RPL_ENDOFMONLIST, 734 ERR_MONLISTFULL; 461 for a missing or empty target list, `FAIL MONITOR INVALID_PARAMS` for a modifier the spec does not define, a parameter too many or a target that is no nick here | Whether a nick's user has a client in the MLS group of a room this user shares: reachability, which is a fact mimid holds, and not availability, which MIMI defines nowhere. 730 carries the hostmask, which the spec allows and its Errata says implementations send. Not presence, not reading, not being at the device; and no count, only the yes or no. A participant whose devices the service's `kick` removed is reported offline while `NAMES` still lists them, which is the two verbs answering two questions. Nothing is fresher than the last sync. The list is per connection, never persisted, and bounded by 100 (§7.39). |

Each of the first three answers while a sync holds the agent, touching
neither it nor the store, and each of the five runs only after
registration, so a connection that has shown no credential gets 451 and
learns none of this. `WHOWAS` reads the nicks held in memory and no
record, so it does not wait on the agent either; `MONITOR` reads the
nicks and the records and still not the agent. Modern
gives `LUSERS` and `LINKS` "Parameters: None", so a parameter is read as
nothing rather than answered 461 or 402; RFC 2812's `<mask>` and
`<server mask>` are not these commands. Decision mimid-1wgh.142 carries
the readings, including the unmet MUST in 259 and why only the literal
`*` is matched.

`LUSERS` is answered as a command and is not in the registration burst.
Modern's registration sequence does not include 251 to 255, and the
burst's shape is pinned by `registration_queries_and_refusals`; meshIRCd
sends LUSERS from inside `tryRegister` (main.go:1615) and mimid does not.

Class 2 so far:

| Verb | Answer | Why it cannot apply |
|---|---|---|
| `OPER` | 491 ERR_NOOPERHOST | One user, who already has everything there is to have; no operator block exists to match a host against. Never 381, and the password is not read, so no credential is compared outside IRC's one boundary (frontend-auth.md §4.1). |
| `CONNECT` | 481 ERR_NOPRIVILEGES | Acts on a server link, and the agent has none. As a connection's first line it is not answered at all: HTTP's `CONNECT` method is sniffed there and the connection closes in silence. |
| `SQUIT` | 481 ERR_NOPRIVILEGES | Breaks a server link, and the agent has none. |
| `KILL` | 481 ERR_NOPRIVILEGES | Closes another client's connection; every nick but this user's belongs to someone at another provider. The user's own other devices go through the service's `forget-device`, a MIMI operation. None of Modern's KILL behaviour happens: no `KILL` to the target, no `QUIT` to their channels, no `ERROR`, no close. |
| `WALLOPS` | 481 ERR_NOPRIVILEGES | Reaches every user who set mode `w`; there is one user, whose own notices already come from the service nick. Its SHOULD under Modern's "Optional Messages" is declined for that reason. |
| `SETNAME` | `FAIL SETNAME CANNOT_CHANGE_REALNAME` | Asks to change the realname, which here is the user URI itself: 352's last parameter and 311's both carry it. MIMI has no operation to carry a self-chosen display name, so the only other reading is a name this one connection shows itself, which no peer would ever see. The IRCv3 spec defines the refusal's code, so the answer is that FAIL and not 421 or a numeric; the `setname` capability and the `NAMELEN` token are never sent, which is what makes refusing the command conformant (§7.39). The epic lists this verb in class 1, where it belonged until the drafts were read: there is no mimid fact for it to report. |

The refusal comes before any parameter count, so a bare `OPER` or
`WALLOPS` is 491 or 481 and never 461: not reading a parameter is what
keeps a local token mistyped as OPER's password out of every variable.
Decision mimid-1wgh.141 carries the readings, including why 723
ERR_NOPRIVS fits none of the four and why OPER is not 464.

`RESTART` is class 2 as well, and the one whose refusal Modern itself
sanctions: "This message is optional since it may be viewed as a risk to
allow arbitrary people to connect to a server as an operator and execute
this command, causing (at least) a disruption to service". 481 is the
only numeric it lists.

| Verb | Answer | Why it cannot apply |
|---|---|---|
| `RESTART` | 481 ERR_NOPRIVILEGES | A daemon that restarts on a client's word fights whatever supervises it, and the operator who wants a restart has their service manager. Modern makes the command optional in the sentence above, which is the refusal's basis; REHASH carries no such sentence, which is where the two verbs part. |

Class 3 so far:

| Verb | Answer | The daemon's operation |
|---|---|---|
| `REHASH` | a NOTICE per setting that changed, then 382 RPL_REHASHING; a NOTICE and no 382 where nothing was read | Reads the configuration file the daemon was started from, puts in use the settings a running daemon can take, and names the rest. §7.38 holds the two lists, the rule that generates them, and why sending 382 at all is a deviation. |

## 5. The daemon

One daemon, one `Store`, any mix of front ends.

```toml
listen = "127.0.0.1:8484"     # HTTP: JMAP, attachment links, the did:webvh log
                              # endpoint. Loopback only. As today.

[jmap]                        # optional
enabled = true                # the default

[irc]                         # optional; absent means no IRC
listen = "127.0.0.1:6667"     # loopback only
server_name = "mimid.invalid" # optional
```

- With `[jmap] enabled = false` the HTTP listener still serves the
  did:webvh log endpoint, and answers 404 on the JMAP paths (step 7: with
  no IRC attachment links, §7.4, there are no attachment links outside
  JMAP).
- `listen` may be left out when `[irc]` is set. IRC then has no
  attachment links.
- With JMAP off and no `[irc]`, the daemon refuses to start: it would
  serve nothing.
- Every address is checked for loopback, and unknown keys are refused, as
  now (config.rs:60-63, config.rs:87-129).
- The sync loop (daemon.rs:273-301) calls `Store::sync`. A send from
  either front end wakes it, and so does the provider's live stream
  (§8); the interval is only a fallback.

The crate docs and AGENTS.md change with this: mimid-agent stops being
only "the JMAP Chat ↔ MIMI bridge" in the crate map, and the crate map
gains mimid-agent-store and mimid-agent-irc. That edit comes with the
code, not with this note.

## 6. Open questions for Mark

All answered in §7, which overrides the recommendations that were here.

## 7. Mark's decisions (2026-11-20)

These override anything in §4 that disagrees.

1. **PART and JOIN.** PART leaves the room for real: every device of the
   user leaves, and only a new invite brings them back. JOIN of a channel
   name that is not one of the user's rooms hosts a new room with that
   name. Closing a window in a client that sends PART has the same
   effect.
2. **No queries in v1.** v1 has channels only. A PRIVMSG to a nick
   answers with an error that tells the user to make a room and invite
   them. No `direct` flag. (Lifted for IRC v2 by S2, §7.25; the store's
   `direct` flag is §7.29; IRC v2's queries are §7.32.)
3. **Every nick carries its provider.** `<local>-<label>` for everyone,
   the user's own provider included. A nick never moves between people.
   (The label became the registrable one and a hash was added on
   2026-12-04: `<local>-<label>-<hash>`, decision mimid-1wgh.285, §4
   "Names".)
4. **No attachments in v1.** Neither links nor a placeholder line are
   required; no `/irc/blob` route and no new authorization at the agent
   boundary. A message's text is shown; its attachments are not. (For IRC v2 and the other front ends the store
   now makes attachment links, §7.30.)
5. **Invites and consent from IRC: yes.** A pending invite shows as an
   INVITE line and JOIN accepts it; `/msg *mimid allow <nick>` and
   `/msg *mimid deny <nick>` set consent. The service nick was `mimid`
   until decision mimid-1wgh.224.
6. **No history in v1.** No replay on connect and no chathistory; the IRC
   client sees what arrives while it is connected.

Added on 2026-11-20:

7. **A ChatContact or Chat that is gone.** Superseded by §7.10: there is
   no format-1 reader and no format-2 file. What remains is the run-time
   rule in §3 step 4: an item naming a user or room the store does not
   have is kept with that field marked unknown, not refused.

8. **A Chat that is gone.** The same rule as §7.7, which covers a
   ChatContact and a Chat alike. The item stays so that the numbers
   below match the `§7.N` citing them: §3 steps 3, 4 and 5 cite §7.8,
   and an ordered list renumbers from its first item, so a gap here
   moves every number after it.

9. **Deleting a chat deletes its local data (Mark, 2026-11-20).** When a
   front end deletes a chat, the store deletes everything it keeps of
   the room, not only the room record: its messages, bans and read
   positions, the attachments of its messages waiting for a retry, and
   the blobs of its attachments. draft-atwood-jmap-chat-00 "Destroying a
   Chat" removes the Chat from the caller's view and forbids deleting
   the other participants' history; it does not ask the caller's own
   copy to be kept, and crate-jmap kept a destroyed Chat's Messages and
   ChatBans, plaintext no client could reach. Bead mimid-1vul.9 built it:

   - `State::remove_room` (through `Store::forget_room`) takes every
     record of the room and leaves a `Tombstone::Room {key, uri}`. It
     returns what it took: the message and ban keys, and the blob ids no
     remaining message names, marking those of the user's own messages.
   - While the tombstone is kept, `Store::sync` makes no record for the
     room and drops its events, so the agent delivering them again (an
     unacknowledged round, a restart) brings nothing back. The tombstone
     is settled right after each `Agent::receive`: if the agent is out of
     the room, or does not know it, no event of it can come after this
     delivery, so the tombstone goes once the round is acknowledged; if
     the agent is in the room again (a new invite was joined, or a room
     was forgotten without leaving), it goes at once, and the room gets a
     new record with a new key; while the agent is still leaving it
     stays. Rejoining the same room URI thus starts an empty chat. For a
     one-to-one room the agent is active in, `Store::open_direct` clears
     the tombstone before that sync does and makes the record itself, so
     writing to the other user reopens the room (§7.29, bead
     mimid-6vsk).
   - The JMAP front end's `Chat/set` destroy leaves the room, destroys
     the Chat (crate-jmap destroys its ReadPositions), forgets the room,
     then destroys its Messages and ChatBans in the backend, each a
     change of its type, and saves. After a successful save it deletes
     the blobs that nothing names any more (`Store::delete_blobs`): at
     once for received attachments; for the user's own, which were
     uploads, only if stored or sent at least an hour before (RFC 8620
     §6 keeps an unreferenced upload for an hour), else the sweep takes
     them later (`Store::sweep_blobs`, bead mimid-hehk.291). A blob stored again after the deletion is kept.
   - The database sets `PRAGMA secure_delete`, so a deleted row's text is
     overwritten rather than left in a free page. Since §7.37 the
     database runs in a write-ahead log, which makes that overwrite
     eventual rather than immediate: the zeroed page goes to
     `mimid.sqlite-wal`, and `mimid.sqlite` keeps the page that carried
     the text until a checkpoint copies the frame back. So the text is
     gone from the database's files once the log is checkpointed and
     reset, and until then it is on disk. Nothing checkpoints on the
     delete path.
   - People are not the room's: a person first seen in a deleted room
     keeps their record (a ChatContact), as before.


10. **Store in SQLite, no migration from chat.json (Mark, 2026-11-20).**
    The store's on-disk form is an SQLite database in the agent's state
    directory (`chat.sqlite`, 0600), with a table per record type, a
    schema version, and saves that write only what changed, in one
    transaction. JSON rewrote the whole history on every save, could not
    shrink, had no index, and could not share a transaction with the MLS
    state. Nothing runs in production, so there are no old files: the
    store starts from an empty database, and the agent neither reads nor
    writes `chat.json`. There is no format-1 reader and no conversion; a
    later schema change refuses an older database rather than converting
    it. The SQLite crate is the one mimi-mls already uses.
    Whether the records can share `mls.sqlite` and one transaction with
    the MLS state was bead mimid-1vul.10. §3 step 9 puts them, the MLS
    state, the agent's state and the journal in one file,
    `mimid.sqlite`, which replaces `chat.sqlite`. Versions 13 to 15 were
    converted from the one before, adding empty tables; the multi-user
    schema (version 16, bead mimid-vc8m.3; docs/design/multi-user-agent.md
    §2.2) removed those conversions, and every older database is
    refused again.

11. **JMAP built from the store (Mark, 2026-11-20).** When the JMAP front
    end starts over a store, a record without `ext["jmap"]` (made while
    JMAP was off, for example in an IRC-only run) is shown as a JMAP
    object made new from the record alone, so a JMAP client sees every
    room, message, person and ban the store holds. Records with
    `ext["jmap"]` keep their exact rendering, apart from what the record
    owns and can change while JMAP is off (bead mimid-hehk.153, below).
    The store stays the only source of truth: nothing of JMAP's is kept
    while JMAP is off. Bead mimid-1vul.12 built it:

    - What the record owns is re-derived at the start (bead
      mimid-hehk.153). A group Chat's `members` is rebuilt from the
      room's participants and roles by `Render::members`: someone added
      or removed, or whose role changed, while JMAP was off is shown as
      the record has them. The owner's entry is there exactly when the
      record has the user, which is what crate-jmap's admin checks and
      its push membership (`owner_is_member`) read. The entry of a
      member the room still has keeps its `joinedAt` and any JMAP-only
      property; a new member's `joinedAt` is the start; a banned
      participant and a user with no ChatContact are not shown, as the
      projection makes them, and the user is left out of a room they are
      leaving or have left. A list the record confirms is left exactly as
      it was, order included; a room record that has no participants yet
      (a front end has just made it, and no sync has filled them) keeps
      the `ext["jmap"]` list rather than being shown as empty. A Message
      whose `deliveryState` differs from its record's gets the record's
      delivery fields (`deliveryState`, `deliveredAt`, `senderMsgId`,
      `sentAt`, `receivedAt`), so a send accepted while JMAP was off
      reads `delivered`; one whose delivery state is unchanged keeps its
      exact rendering. Everything else in `ext["jmap"]` is kept, so a
      JMAP-only property such as `muted` or `readAt` survives.

    - The new object is the one the projection makes when a sync brings
      the record, built by the same functions (`Render::new_chat`,
      `new_message`, `new_ban` in mimid-agent-jmap's `render`; a person
      and a read position as they render): a group Chat named by the
      room's name, `members` from the room's participants and roles (the
      user left out of a room they are leaving or have left; a banned
      participant and a user with no person are not members),
      `unreadCount` 0 (crate-jmap computes it from the Messages and
      ReadPositions at each `Chat/get`, so clients read the real count),
      no pins, not muted; a Message delivered, with its content as the
      projection shows it (one deleted here alone emptied); a ChatBan
      with the record's reason and expiry; a ChatContact's `firstSeenAt`
      and `lastSeenAt` the person's first sight.
    - The dates the record does not hold: a Chat's `createdAt`, its
      members' `joinedAt` and a ChatBan's `createdAt` are the start, as
      they are the time of the sync that makes them when JMAP is on. A
      Message's `receivedAt` is the record's `received_at`, its arrival
      here (§7.18), with JMAP on or off. Until §7.18 the store kept no
      time of receipt and `sentAt` (the hub's acceptance time) stood in
      for it, since the start would date every old Message alike.
    - The objects are seeded like the others, so they are no change: a
      client's `/changes` from the states read after the start names only
      what comes after. A state from before the start is
      `cannotCalculateChanges` anyway (bead mimid-hehk.119). The
      next save keeps the objects in `ext["jmap"]`, so a later start shows
      them exactly; a crash before that save makes them again, with the
      next start's dates. An INFO event,
      `agent_chat_objects_made_from_records`, counts them.
    - Nothing on disk changed for this: no migration, and the schema
      version stayed 2 (§7.18 later bumped it for `received_at`).
    - Test: mimid-agent `tests/jmap_seed.rs` runs one scenario (a room
      with bob an admin, two messages, an edit, a ban) twice, once with
      bob's JMAP on and once with it off and then on, and compares what
      bob's client reads property by property, ids and dates named
      alike. They agree. Ids are minted per run and dates are each run's
      own, so the test checks what the dates say: the ones above are not
      before the start, and `receivedAt` is the record's arrival time,
      before the restart (§7.18). A second start shows every object as the
      first did, and `/changes` names only a new Message. Two more tests
      cover records changed while bob's JMAP was off (bead
      mimid-hehk.153): alice removes carol and makes bob an admin, and a
      send queued with JMAP on is delivered by the outbox with it off;
      after the restart the Chat's members and roles and the Message's
      delivery fields are the record's, while `muted`, `createdAt` and
      existing members' `joinedAt` are as they were.

12. **JOIN 0 leaves every room (Mark, 2026-11-20).** `JOIN 0` is honoured
    as IRC defines it: the user leaves every room, for real, as §7.1 makes
    PART leave. Bead mimid-1vul.13 built it:

    - `JOIN 0` (the whole parameter; a `0` inside a list is a channel name
      and refused as one) leaves each room the connection shows through
      `Store::leave`, the same path as PART: every device of the user
      leaves, and only a new invite brings them back.
    - Each room gives a PART line from the user's own mask with the reason
      `left every room`; the record goes leaving at once and left when the
      hub has removed the user. With no channel shown it says nothing.
    - Test: mimid-agent `tests/irc.rs` `join_0_leaves_every_room`.

13. **A pending invite under its room's channel name (Mark,
    2026-11-21).** irssi 1.4.3 keeps a window for every JOIN it sends
    until the server answers it under the same name. Showing a pending
    invite as `INVITE <nick> &invite-<n>` and answering
    `JOIN &invite-<n>` with `JOIN #<room>` therefore leaves irssi with a
    dead `&invite-<n>` window active, and the user's next line goes to
    `PRIVMSG &invite-<n>`, which gets 403 (bead mimid-br6m). Mark chose
    to show the invite under the room's real channel name, with
    `&invite-<n>` only as a fallback:

    - The store reads each pending invite's Welcome at the sync by
      staging it without joining (`Agent::invite_details`, through
      mimi-mls `Member::welcome_details`): the inviter, and from the
      verified GroupContext the room URI and the RoomMetaData
      `room_name`. Staging stores nothing; OpenMLS consumes the
      KeyPackage only when a staged Welcome becomes a group
      (`StagedWelcome::into_group`), so the later join still has it.
      The inviter was already read this way for the invite policy; the
      same staging now gives all three. A Welcome whose staging fails
      for good (malformed, failing verification, or for none of this
      device's KeyPackages) discards its invite, with a problem notice,
      and the invite's INVITE is withdrawn as any gone invite's is; one
      that fails in this device's storage stays pending, shown without
      details, and is staged again at the next sync (bead
      mimid-hehk.279).
    - The invite is shown as `INVITE <nick> #<channel>`, the channel
      made from the name and URI by the §4 "Names" rules, against the
      channels already shown and the names other invites hold. The name
      is held from then on and the room takes it when it arrives.
    - JOIN of that name accepts the invite. §7.1 says JOIN of an unknown
      name hosts a new room; a name shown in a pending INVITE is not
      unknown. While the accepted room has not arrived, JOIN of its name
      does nothing; the room's JOIN, under that name, follows at the
      next sync.
    - Collisions: whichever comes first, a room shown or an invite,
      keeps the name, and the later one gets `-` and 4 base32
      characters of SHA-256 of its room URI, as two rooms do. A room the
      user hosts by another front end while the invite waits is shown
      as `#<name>-xxxx`, and JOIN `#<name>` still accepts the invite;
      from IRC the user cannot host that name meanwhile, since JOIN of
      it accepts. A second invite to the same room shares the name.
    - Fallback: when the Welcome cannot be read, the invite is
      `&invite-<n>`. JOIN of it accepts, and is answered with
      `:<me> JOIN &invite-<n>` and `:<me> PART &invite-<n> :accepted`
      before the room's `JOIN #<channel>`, so the client closes the
      window it opened. `JOIN &invite-<n>` also accepts an invite shown
      under a channel name, answered the same way.
    - `/msg *mimid invites` lists both forms: `JOIN #<channel> or JOIN
      &invite-<n> to accept`, or only `&invite-<n>` in the fallback.
    - Names held for an accepted invite are given up when the room
      arrives; if it never does, the name stays held until the daemon
      restarts.
    - Tests: mimid-agent `tests/irc.rs`
      `pending_invites_are_shown_under_their_rooms_channels` and
      `tests/irc_two_providers.rs`
      `pending_invites_across_providers_are_shown_under_their_rooms_channels`
      (both through tests/common/irc.rs `invite_names`: the name, a
      collision with a channel shown, a room hosted while the invite
      waits, and the fallback); mimid-agent-irc `names` unit tests;
      mimid-agent-core `two_agents`; mimi-mls `welcome_sender`.

14. **TOPIC is the room's subject (Mark, 2026-11-21; bead mimid-uxmf).**
    irssi showed an op's TOPIC answered with 482 "not channel operator".
    `TOPIC #c :text` now sets the MIMI room subject: the `room_subject`
    of RoomMetaData (protocol-07 §7.6), in a Commit carrying that one
    `room_metadata` update with every other field unchanged
    (`Agent::set_room_subject`, `Store::set_subject`). The hub checks
    room-policy-04 §8.2 `canChangeRoomSubject`; the default roles give
    it to "admin" (`@`) and not to "member".
    - The topic every IRC connection shows is `subject | name | URI`,
      an empty subject or name left out, cut to fit one IRC line.
    - 482 only for a rights problem: the agent checks the user's role
      against the room's own `roles_list` before it builds the Commit,
      since the hub's refusal (`notAllowed`) does not say which check
      failed. Any other failure (no room metadata, a subject that is no
      MIMI `Utf8String`, the hub's refusal) is a NOTICE saying why.
    - A change by any member, from any front end, is
      `Event::RoomMetadataChanged`, for a Commit received and for this
      device's own; the store reads the name and subject again and
      records the Commit's sender and the hub's acceptance time
      (`Room::subject_set`). Every IRC connection then gets
      `:<setter> TOPIC #c :<topic>`, from the server when the sender is
      not known.
    - `TOPIC #c` alone answers 332, and 333 only with what is honestly
      known: the setter and the hub's time of a change the agent saw.
      A subject the room had when the agent joined has neither, so no
      333; the server is never named as setter, and a per-device time
      (the room record's key) is never used.
    - JMAP shows no subject: draft-atwood-jmap-chat-00 `topic` is for
      channel Chats only, and a MIMI room is a group Chat.
    - Tests: mimid-agent `tests/irc.rs`
      `registration_queries_and_refusals` (set by the creator, 333, a
      NUL refused with a NOTICE) and
      `topic_sets_the_subject_for_every_member` (seen by the other
      member and the user's other connections, 482 for a member, TOPIC
      from another member once an op, 333 in a new connection's JOIN).
15. **No 329; 330 is the user URI; `user@domain` (Mark, 2026-11-21;
    bead mimid-4sg8).**
    - No 329 at all: the only creation time the agent had was its own
      room record's key, which differs between members. Showing
      nothing beats a per-device time. 333 had the same flaw and now
      follows §7.14.
    - WHOIS 330 gives the user URI as the account name.
    - INVITE and the service's `allow` and `deny` also take
      `user@domain`, mapped to `mimi://domain/u/user` (the domain in
      lowercase), for a user who has no nick here yet. The service's
      help says so.
    - Tests: mimid-agent `tests/irc.rs`
      `registration_queries_and_refusals` (no 329, 330, the help),
      `invites_and_consent_from_irc` (`allow alice@A.Example`, INVITE
      by `bob@a.example`), `topic_sets_the_subject_for_every_member`
      (INVITE of a user never seen); mimid-agent-irc `names` unit
      tests.
16. **PART reasons; the invitee's JOIN (Mark, 2026-11-21; bead
    mimid-zo20).**
    - A PART reason cannot reach other members: a MIMI leave is
      Remove proposals for all of the user's devices and an
      AppDataUpdate of the participant list (protocol-07 §3.5), and none
      carries text. Other members therefore see the honest
      fixed text `no longer in this room`. The reason is shown on the
      leaver's connection and on the user's other IRC connections of
      the same daemon (kept in memory until the room is joined again or
      the daemon stops).
    - Decided, no change: the invitee's JOIN is shown to the other
      members at once, when the Commit adds her to the MLS group. That
      is accurate to MLS, and MIMI has no "accepted" signal to wait for.
    - Tests: mimid-agent `tests/irc.rs`
      `topic_sets_the_subject_for_every_member` (the user's other
      connections see the reason, bob the fixed text),
      `two_daemons_chat_over_irc_and_jmap` (the fixed text).
17. **The database is `mimid.sqlite` (Mark, 2026-11-21).** The agent's
    one database (§3 step 9) is `<state_dir>/mimid.sqlite`
    (`mimid_agent_core::DATABASE_FILE`), not `agent.sqlite`. Nothing runs
    in production, so there is no migration and no rename on start: a
    state directory that has no `mimid.sqlite` and holds `agent.sqlite`
    is refused, as one holding `state.json`, `mls.sqlite` or
    `chat.sqlite` already was, with a message saying it is the database
    under its earlier name and that this agent does not convert or rename
    it. Test: mimid-agent-core `state::tests::the_older_layout_is_refused`.

18. **A message's real arrival time (Mark, 2026-11-21).** The store
    records when each message arrived, and JMAP's `receivedAt` is that
    time, for objects the projection makes as a sync brings the record
    and for those made from records without `ext["jmap"]` (§7.11, which
    used `sentAt` as a stand-in):

    - `record::Message::received_at` (milliseconds). A message received
      from the hub: when this store stored it (`Store::sync`). A message
      this device sent: the hub's acceptance time, `accepted_at`, whether
      `Store::send` stores it or the journal's `Event::Sent` does after a
      crash (§3 step 10). The acceptance time is when the provider got
      it, so it is the honest arrival time of one's own message, and it
      does not move when the outbox finishes a send hours later; the
      time of the store's write would. A message of this user sent from
      another device arrives from the hub like anyone's. A notice: when
      it was made.
    - mimid-agent-jmap renders `receivedAt` from it (`Render::message`,
      `Render::new_message`), so `ext["jmap"]` no longer keeps it unless
      a client's object differs.
    - The store's schema is part `store` version 4; a version 3 database
      is refused, not converted (nothing runs in production).
    - Test: mimid-agent `tests/jmap_seed.rs` receives the messages with
      bob's JMAP off, turns it on, and requires each Message's
      `receivedAt` to be the record's `received_at`, after the scenario
      began, before the restart and not before `sentAt`.

19. **Proposals and external Commits survive a crash (Mark,
    2026-11-21).** The send-side fix of §3 step 10 covers every
    Room/update of the agent, not only member Commits:

    - The outbox has two more kinds (`outbox` table, part `agent`
      version 3; nothing is converted): `proposals` (a leave: the Remove
      of this client, the Removes of the user's other clients and the
      participant-list update; or a credential Update proposal) and
      `external_commit` (a device joining one of its user's rooms,
      decision mimid-1wgh.61). Beside the UpdateRequest bytes an entry
      keeps what the agent records once the hub has them, `finish`: a
      leave and whether the user was the last participant, or the group
      ID of the room an external Commit joins.
    - Before anything leaves, one transaction holds OpenMLS's writes (the
      proposals it stores in the group; the group the external Commit
      makes, which OpenMLS has already merged), the digests, and the
      entry. An external join that fails its checks rolls back, so no
      group is left behind.
    - On the answer, one transaction ends the entry. Accepted: a leave
      marks the room `Leaving` (left at once if the user was alone) and
      withdraws the acceptance record; an external Commit loads the group,
      makes the room active from its epoch, replays the messages held for
      it and journals the membership. Refused: a Commit is cleared, an
      external Commit's group deleted, proposals leave nothing to undo.
      No answer: the entry stays, and the room stays as it was (active,
      or not joined).
    - On restart or a lost answer `Agent::receive` sends the same bytes
      first, and the provider answers one its hub already accepted from
      its record (findings log F11); nothing is built or encrypted again.
      A second external Commit would put a second leaf of this device in
      the group, and a second set of proposals would reach the other
      members twice. `Agent::join_own_rooms` skips a room whose external
      Commit waits in the outbox, and `Agent::leave` of a room whose
      leave waits sends that one again.
    - The store follows the agent: a room the agent is leaving is shown
      as leaving at the next sync even when `Store::leave` returned an
      error.
    - Tests: mimid-agent-store `tests/send_crash.rs`
      `a_crash_around_leaving_loses_and_repeats_nothing` and
      `a_crash_around_an_external_join_loses_and_repeats_nothing` fail a
      leave and an external join at `FailPoint::BeforeSend` and
      `FailPoint::AfterAccepted`, each with a restart and in the same run.
      They check that nothing is recorded before the answer; that the
      leaving room is leaving, then left after bob's Commit, in the agent
      and the store, with bob alone and no Problem; and that the joining
      device is in the room at the epoch and epoch authenticator of alice's
      other device and bob, with two leaves of alice and one of bob, and
      that messages pass both ways.

20. **Disappearing messages: the sender's time (Mark, 2026-11-21; bead
    mimid-tu1g).** A message can carry a time at which every copy is
    deleted, the sender's own included.

    - **Mapping.** JMAP Chat `senderExpiresAt` (draft-atwood-jmap-chat-00
      §Message) is mimi-content-10 §4.1 `expires` with `relative` false:
      seconds since the UNIX epoch, `uint .size 4`. A `Message/set` create
      sends the time cut to the whole second (the draft deletes "at or
      before this time"), and the sender's record keeps that second. A
      received absolute `expires` becomes the record's
      `expiry.senderExpiresAt`, shown as the Message's `senderExpiresAt`.
      A received `expires` with `relative` true is the read rule of §7.22,
      not a time.
    - **Refused.** A create whose `senderExpiresAt` is not after now is
      `invalidProperties` naming `senderExpiresAt`, as the draft requires;
      so is one more than a year ahead, which mimi-content-10 §9.1 tells
      receivers to discard. A received message whose `expires` is more
      than a year in the past or the future is discarded and reported
      (§9.1; decision mimid-1wgh.2.19 gives that check to the agent). A
      received message whose time has passed when it arrives is not
      stored ("Servers MUST reject a `senderExpiresAt` value that is
      already in the past at delivery time").
    - **The deletion** (`Store::expire_due`, `mimid_agent_store::expiry`)
      is the local delete's: the record goes, with a tombstone of its
      versions, so a delivery of it again (an acknowledgement that failed,
      the sender's own `Event::Sent` read back after a crash) stores
      nothing; its attachments waiting for a retry go; after the save that
      writes the deletion its blobs go unless another message names them,
      the sender's own upload included. Every front end is told
      (`Change::MessageExpired`): JMAP hard-deletes the Message
      (crate-jmap `expire_message`: `destroyed` in `Message/changes`, and
      unpinned); IRC has nothing to take back and never shows it again,
      since it plays nothing back (§7.6).
    - **Edits and retractions.** The expiry belongs to the message and an
      edit cannot change it (mimi-content-10 §9.3: the sender changes only
      the NestedPart). mimid sends an edit with the `expires` and
      extension of the message it edits, so a receiver that keeps versions
      deletes them alike; a received edit's own `expires` is ignored. A
      retraction carries none, and a retracted message keeps its expiry:
      its emptied record goes at the same time. An edit or retraction that
      arrives after the message is gone here is dropped as one of a
      message not stored.
    - **The room catalogue.** A room URI in the message was recorded as
      a sighting when the message was stored, and the deletion leaves it:
      the catalogue still says that the room was linked, by whom and
      when, though not the text (room-catalogue.md §3.2, "No
      withdrawal" and "The cost"; decision mimid-1wgh.312). The same
      holds for §7.21's and §7.22's deletions and for a retraction.
      Test: mimid-agent-store `tests/catalogue_sources.rs`
      `links_make_sightings_and_no_deletion_takes_them_back`.
    - Tests: mimid-agent-store `tests/expiry.rs`
      `the_senders_time_deletes_every_copy_and_its_blobs`,
      `edits_and_retractions_keep_the_expiry`,
      `a_message_past_its_time_is_not_stored_or_restored`;
      `expiry::tests`; mimid-agent `tests/disappearing.rs`
      `senders_time_read_rules_and_policy_over_jmap` and
      `across_two_providers`.

21. **A room's own expiry policy (Mark, 2026-11-21).** JMAP Chat
    `messageExpirySeconds` is local, as the draft says ("This is a local
    setting, not a bilateral negotiated commitment"): the room record
    keeps it (`Room::message_expiry_seconds`) and nothing is sent. A
    message older than that many seconds, counted from its arrival here
    (`receivedAt`, §7.18), is deleted by the same path as §7.20,
    notices included; the sender's time still applies, and whichever comes
    first wins, and a deleted message's room catalogue sightings stay,
    as §7.20 says. It is set by `Chat/set` create or update of a room-bound
    Chat (null or 0 clears it), and from IRC by `/msg *mimid expire #c
    <duration>` (`90s`, `30m`, `12h`, `7d`, `2w`, at most a year; `off`
    clears it; without a duration it is shown). A change made from one
    front end shows in the other (the Chat's `messageExpirySeconds`).
    Tests: mimid-agent-store `tests/expiry.rs`
    `a_rooms_policy_deletes_older_messages_here_only`; mimid-agent
    `tests/disappearing.rs`, `tests/irc.rs` `burn_and_expire_from_irc`.

22. **Burn on read and delete after read (Mark, 2026-11-21).**
    - **On the wire (Mark, 2026-11-21; decision mimid-1wgh.84).** A read
      rule goes in the standard field, so other implementations honour
      it: mimi-content-10 §4.1 `expires` with `relative` true ("a
      relative amount of time after the receiving client reads the
      message"). `expiresAfterReadSeconds` N is `[true, N]`;
      `burnOnRead` is `[true, 0]`, and with both set only `[true, 0]` is
      sent, since burn wins. Whether 0 means burn on read is mimid's
      reading; the WG has been asked
      (github.com/ietf-wg-mimi/draft-ietf-mimi-content/issues/93). Only a
      message that also has a `senderExpiresAt`, which then takes
      `expires`, carries its read rule in a mimiExtensions entry of
      mimid's own: text key `mimid-read-expiry`, value `[burnOnRead:
      bool, expiresAfterReadSeconds: null / uint .size 4]` in
      deterministic CBOR. INVENTED, NOT FROM SPEC. Only mimid receivers
      honour that entry; any other implementation keeps the unknown
      extension and the message, without the read rule.
    - **Received.** A relative `expires` `[true, 0]` is `burnOnRead`;
      `[true, N]` with N > 0 is `expiresAfterReadSeconds` N; more than a
      year is discarded (§9.1). The `mimid-read-expiry` entry is honoured
      too; with both, the earlier deadline wins. An entry of any other
      form is ignored, with a sync problem; the message is stored.
    - **Whose copy.** The receiver's only; the sender's copy, on any of
      the sender's devices, is not affected (draft-atwood-jmap-chat-00
      §Message). `burnOnRead` deletes at the read,
      `expiresAfterReadSeconds` so many seconds after it; burn wins. The
      message's room catalogue sightings stay, as §7.20 says.
    - **What a read is.** The store keeps the first read
      (`Message::read_at`, only for a received message with a read rule;
      `Store::mark_read`). On JMAP: the owner's `readAt` on the Message
      (a burn-on-read Message goes in the same `Message/set`, through
      crate-jmap's `read_and_burn_message`), or a `ReadPosition` whose
      `lastReadMessageId` is the Message or a later one in history order.
      On IRC: the message's lines were written to at least one connected
      IRC client of the user's and flushed to its transport, so over TLS
      none of them is still held in the rustls session
      (`Session::read_delivered`, after `conn::flush`; bead
      mimid-hehk.111). A message that
      arrived while no IRC client was connected is not read on IRC, since
      IRC plays nothing back (§7.6).
    - **Sending.** JMAP: `burnOnRead` and `expiresAfterReadSeconds` on
      `Message/set` create (an `expiresAfterReadSeconds` of more than a
      year, which receivers would discard, is `invalidProperties`). IRC: `/msg *mimid burn #c <text>` sends a
      burn-on-read message; IRC has no way to send delete-after-read or a
      sender's time.
    - Tests: mimid-agent-store `tests/expiry.rs`
      `read_rules_delete_the_receivers_copy_only`,
      `read_rules_go_in_the_standard_expires_on_the_wire`; `expiry::tests`;
      mimid-agent `tests/disappearing.rs`, `tests/irc.rs`
      `burn_and_expire_from_irc`, `tests/irc_two_providers.rs`
      `a_burn_on_read_line_across_providers`; mimid-agent-irc
      `conn::tests::a_tls_reply_reaches_a_client_that_sends_nothing_more`.

23. **Expiry across restarts and crashes (Mark, 2026-11-21).** The
    deadlines are fields of the records (`expiry`, `readAt`, the room's
    policy) and are saved with them; no timer state exists outside the
    database. The daemon's expiry loop (`expiry_loop`) runs
    `Store::expire_now` at start, so what fell due while the agent was
    stopped goes then, and again at each next deadline
    (`Store::next_expiry`), when one may have come nearer
    (`Store::expiry_wanted`: a message stored, a read, a policy set), and
    at least every minute. A deletion is a store write like any other: the
    record and its tombstone are written in one transaction by the next
    save; if that save fails or the agent crashes first, the record is
    still in the database at the next start, its deadline has passed, and
    it is deleted again. Blobs go only after the save that wrote the
    deletion; a crash between leaves them to the blob store's quota. The
    store's schema is part `store` version 5; a version 4 database is
    refused, not converted (nothing runs in production). Tests:
    mimid-agent-store `tests/expiry.rs`
    `deletions_survive_a_restart_and_a_failed_save`; mimid-agent
    `tests/disappearing.rs` `a_deletion_due_while_stopped_happens_at_start`.

24. **Calls to join (Mark, 2026-11-21; bead mimid-0p8s).** mimi-content-10
    §5.10 carries a conference join URL as a part of disposition
    `session` (7), the example an unencrypted ExternalPart with the URL
    and a description. Taking such a part for an attachment asks the
    provider to fetch the join URL (mimid's hub refuses a host that is no
    peer provider's; another provider might fetch it), stores the message
    with an empty body and shows nothing on IRC.
    - **Received.** A session part, external or inline, at the top level
      or in a top-level `processAll` MultiPart, is never fetched
      (`ReceivedMessage::attachments` leaves it out;
      `ReceivedMessage::session_parts`). It becomes a `Call` on the
      message record: `url`, `description`, and the ExternalPart's
      `expires` if not 0. An inline part is a call only if it is text,
      its first line that is not empty or a `#` comment the URL
      (`text/uri-list`, RFC 2483); SDP and other descriptions are left
      out with a sync problem. At most 4 calls a message, a URL cut to
      2048 octets, a description to 256 characters (INVENTED, NOT FROM
      SPEC). A message with only a call is stored, its body empty.
    - **Link or text.** Only a URL whose scheme is `https` or `wss`, with
      a host, in printable ASCII without spaces (`content::is_call_link`)
      is shown as a link. Anything else (`http`, `sip`, `tel`,
      `javascript`, non-ASCII hosts) is shown as text, and the agent never
      opens or fetches any call URL.
    - **JMAP Chat.** draft-atwood-jmap-chat-00 has the representation: a
      MessageAction (§MessageAction) of `type`
      `urn:ietf:params:jmap:chat:cap:vtc` (§Endpoint), `uri` the URL,
      `label` the description if any, `expiresAt` the part's `expires` if
      any, in the Message's `actions`. A call that is no link is not an
      action: it is a line of the `body`, after any text,
      `call: <description> (not a web link: <url>)`. A deleted or
      retracted Message has no actions. Sending: `Message/set` create
      with one such MessageAction (and optionally `body`) sends the
      §5.10 shape: the session ExternalPart alone, or after a
      `text/plain` part in a `processAll` MultiPart; `expiresAt` goes as
      the part's `expires`. Another action type, more than one action,
      `metadata` (MIMI has no place for it), attachments beside it, or a
      URL that is no link is `invalidProperties` on `actions`.
    - **IRC.** Each call is an ACTION from the sender after the text, the
      message's tags on its first line: `* alice-a call: Join the Foo
      118 conference <https://example.com/join/12345>` as a client shows
      it; a call that is no link reads `call: <description> (not a web
      link: <url>)`. Control characters in either become spaces. IRC
      clients make links of URLs themselves; the front end cannot stop
      that for the text form. Sending: `/msg *mimid call #channel <url>
      [<description>]`, the URL `https` or `wss`.
    - **Store.** `Store::send_call` sends one call with optional text and
      expiry (`Agent::send_session_link`), checks the URL and description
      first, and records the call. An edit does not change a message's
      calls; a retraction removes them.
    - Tests: mimid-agent `tests/calls.rs` `calls_on_one_provider`,
      `calls_across_two_providers` (the §5.10 example from raw content,
      JMAP and IRC, both ways; the body sent equals the example's);
      mimid-agent-core `tests/session_parts.rs`; mimid-agent-store
      `content::tests`.

25. **Front ends after v1 (Mark, 2026-11-21).** docs/design/client-survey.md
    §10, "Decisions (Mark, 2026-11-21)", S1 to S7. For this note: S2
    lifts §7.2 and §7.6 for IRC v2 (queries are one-to-one rooms with a
    store-level `direct` flag; chathistory comes from the store), and S3
    adds SASL for IRC v2. v1 stays as decided above until IRC v2 is
    built (epic mimid-i0id); the store groundwork for it is epic
    mimid-qqtk. The SASL part is built (epic mimid-e13m,
    docs/design/frontend-auth.md §4.1): SASL PLAIN and SCRAM-SHA-256
    (decision A3) and PASS, against app passwords and the agent token,
    on loopback and on the TLS listener. §4 is updated to match.

26. **Replies (epic mimid-qqtk, bead mimid-qqtk.1; marmot-bridge.md §5
    P1).** mimi-content-10 §5.2: a reply's `inReplyTo` is the message ID
    replied to.
    - **Store.** `Store::send_message` takes `SendOptions`, whose
      `in_reply_to` names a message of the same room by key; the agent
      sends it as `inReplyTo` (`ContentOptions::in_reply_to`). The record
      keeps the reply resolved (`in_reply_to`, as before) and the
      `inReplyTo` exactly (`in_reply_to_id`, all 32 octets), sent or
      received. A message not stored here stays a reference. An edit of a
      reply carries the same `inReplyTo` (§9.3: an edit changes only the
      NestedPart; the §5.5 example keeps it). A notice, which has no MIMI
      message ID, or a message of another room cannot be replied to
      (`ActionError::NotReferable`).
    - **Which version (Mark, 2026-11-21; bead mimid-y5or; decision
      mimid-1wgh.85 as revised).** mimi-content-10 §4.1: "Note that a
      inReplyTo always references a specific message ID. Even if the
      original message was edited several times, a reply always refers
      to a specific version of that message, and SHOULD refer to the
      most current version at the time the reply is sent." A reply
      names the latest version the user saw. The record keeps every
      version's whole message ID: the first in `mimi_id`, each later one
      (an edit, a retraction) in `aliases`, oldest first
      (`Message::latest_mimi_id`). `SendOptions::in_reply_to_version`
      names the version the user saw by its reference octets; without it,
      or if the octets name no version of the target, the reply names the
      latest. JMAP Chat: the Message's current version, that is the
      latest. IRC: the latest version this connection showed (the message
      line, or its last `(edited)` line), else the one the
      `+draft/reply` msgid names.
    - **Receiving.** Any version resolves: the first, a later one, or
      any by its reference octets (draft-atwood-jmap-chat-mimi-00
      §Message Identifiers), through the room's index of every version's
      reference octets. A receiver that missed the edit a reply names
      cannot know that version; it keeps the reply's `inReplyTo` exactly
      and its reference octets, as for any message not stored here.
      Schema version 10.
    - **JMAP Chat.** `replyTo` on `Message/set` create is sent; one that
      names no Message of the Chat, or a notice, is `invalidProperties`
      on `replyTo`. `replyTo` beside a call to join stays `forbidden`.
    - **IRC.** A received reply is shown `<nick>: <text>`, the usual way
      to address someone on IRC, unless the text already starts with
      `<nick>:` or `<nick>,`; with message-tags it carries
      `+draft/reply` too. A PRIVMSG with `+draft/reply` naming a message
      of the room is sent as a reply to it; one naming nothing stored
      here is sent as a plain message.
    - Tests: mimid-agent-store `tests/groundwork.rs`
      `replies_are_sent_kept_and_edited_with_their_target`,
      `replies_and_reactions_name_the_latest_version` (a reply and a
      reaction to an edited message, received by a store that missed the
      edit); mimid-agent `tests/groundwork.rs`
      `replies_through_jmap_and_irc`.

27. **Reactions (epic mimid-qqtk, bead mimid-qqtk.2; marmot-bridge.md
    §5 P2).** mimi-content-10 §5.3 (a reaction is a message of
    disposition `reaction`, `inReplyTo` the message reacted to), §5.7
    (an unlike replaces the reaction message with a NullPart of that
    disposition), Appendix B.2 (several in a `processAll` MultiPart).
    - **Agent.** `Agent::send_reaction` sends the §5.3 shape, one
      `text/plain;charset=utf-8` part; `Agent::send_unreaction` the §5.7
      shape. `ReceivedMessage::reactions` reads a received one: top
      disposition `reaction`, an `inReplyTo`, no `replaces`, and one
      `text/*` part or a `processAll` MultiPart of them, each of
      disposition `reaction` and at most `MAX_REACTION_LEN` (64,
      INVENTED) octets. Anything else, a media reaction included, stays
      a message (draft-atwood-jmap-chat-mimi-00 §Reactions carries those
      as replies). The B.2 example names no message in `inReplyTo`, so
      as written it is no reaction to anything; it is kept as a message.
    - **Store.** A reaction is not a message: it is kept on the message
      it names (`Message::reactions`), keyed by the reaction message's
      `senderMsgId` (`-<n>` after it for part `n` past the first), with
      the reacting user, the text, the reaction message's ID and the
      hub's time. `Message::reaction_counts` adds them up per reaction
      text, each user once. An unlike from the reaction's sender takes
      every part of that reaction message back; one from anyone else is
      refused (§9.3); an edit of a reaction is not applied. A reaction to
      a message not stored here is skipped. At most
      `MAX_REACTIONS_PER_MESSAGE` (1024, INVENTED) per message. A
      retracted message holds no reactions: the retraction drops them
      all, and a reaction read later that names a retracted message is
      skipped whenever the hub accepted it, so every device ends with
      none whatever order it reads the two in. While this device's own
      retraction of the message is queued, a reaction read is kept, so
      the undo of a refusal restores the message with it; a queued
      retraction the hub takes drops it then (decision mimid-1wgh.347,
      beads mimid-mvq7, mimid-yp75). `Store::react`
      sends one, naming the version the user saw or else the latest, as
      a reply does (§7.26); the kept reaction keeps the version it names
      (`Reaction::in_reply_to`), and `Store::unreact` takes back one of
      the user's naming that same version (§9.3: a replacement changes
      only the NestedPart), silent as edits are. Schema version 7;
      `Reaction::in_reply_to` version 10.
    - **JMAP Chat.** Each kept reaction is in the Message's `reactions`
      under its key: `emoji` the text, `senderId` the accountId or the
      reactor's ChatContact, `sentAt` the hub's time. The owner's patch
      `reactions/<senderReactionId>` with an object reacts, the
      `senderReactionId` kept as the store key, `sentAt` set to the hub's
      time; `null` takes it back; a changed `emoji` takes the old one back
      and sends the new. `customEmojiId` is `invalidProperties`. A patch
      that also edits or retracts the Message sends the reaction first;
      if the edit or retraction is then refused, the reaction has reached
      the room although the update answers `notUpdated` (bead
      mimid-hehk.163). The local `readAt`, and `deletedAt` when
      `deletedForAll` is not set (a local deletion), of the same patch
      are recorded in the store whatever the content writes do. A
      `deletedForAll` patch is a retraction: crate-jmap replaces its
      `deletedAt` with the server's time, so a failed retraction records
      no local deletion.
    - **IRC.** With message-tags: TAGMSG from the reacting user with
      `+draft/react=<text>` and `+draft/reply=<msgid>`; taken back,
      `+draft/unreact=<text>` (the unreact tag is *unverified* against
      the IRCv3 react draft, which was not read for this). Without:
      `ACTION reacted <text> to <nick>`, and `ACTION took back <text>
      from <nick>`. A client's TAGMSG with `+draft/react` (or
      `+draft/unreact`) and `+draft/reply` naming a message of the room
      reacts (or takes back the user's reaction of that text). A
      reaction made before the connection registered, to a message it
      has not shown, is not shown.
    - Tests: mimid-agent-core `agent::tests::reactions_are_read_from_the_wg_examples`
      (the WG examples); mimid-agent-store `tests/groundwork.rs`
      `reactions_are_sent_kept_added_up_and_taken_back`; mimid-agent
      `tests/groundwork.rs` `reactions_through_jmap_and_irc`.

28. **A received message's extensions (epic mimid-qqtk, bead
    mimid-qqtk.3; marmot-bridge.md §3.2, §5 P3, §6.3).** mimi-content-10
    §4.3: extensions other than `senderUri` (1) and `roomUri` (2).
    - **Store.** A message keeps its extensions as received or sent
      (`Message::extensions`: the key, int or text, and the value's CBOR
      as hex, in key order), at most `MAX_KEPT_EXTENSION_LEN` (4096,
      INVENTED) octets of values; past it the rest are left out with a
      sync problem. `SendOptions::extensions` sends more with a message,
      and the record keeps them; an edit sends the record's again (§9.3).
      `Message::on_behalf_of` reads the bridge's `mimid-on-behalf-of`
      (`ON_BEHALF_OF_KEY`, INVENTED, NOT FROM SPEC): a CBOR map whose
      text `uri` is required and text `name` and `src` are kept. It is
      what the sender says, never authenticated. Schema version 8.
    - **JMAP Chat.** The entry is the Message's vendor property
      `mimid.invalid:onBehalfOf` (RFC 8620 §1.8 names an extension's
      property with a domain and a colon), `{"uri", "name", "src"}`,
      for a client to show as "name (via sender)". INVENTED, NOT FROM
      SPEC: the property.
    - **IRC.** A message with the entry is shown `<name> (via <nick>):
      <text>`, the name the entry's name or else its URI, unless the
      text already starts with that name, as the bridge's own prefix
      does (marmot-bridge.md §3.2). The sender stays the MLS sender.
    - Tests: mimid-agent-store `content::tests::on_behalf_of_reads_the_bridge_map`,
      `tests/groundwork.rs` `extensions_are_kept_sent_and_edited`;
      mimid-agent `tests/groundwork.rs` `on_behalf_of_through_jmap_and_irc`.

29. **One-to-one rooms (epic mimid-qqtk, bead mimid-qqtk.4; Mark's
    S2, docs/design/client-survey.md §10; decision mimid-1wgh.87 as
    revised by Mark on 2026-11-21, bead mimid-qrbe; decision
    mimid-1wgh.89).** A one-to-one room is a room-policy-04 §5
    `fixed_membership` room with `max_users` 2. This replaces the
    ordinary unnamed room of two that c9d76e9f built.
    - **What §5 says.** room-policy-04 §5, quoted whole for the rules
      used here:

      > Rooms with fixed_membership set to true (fixed-membership rooms)
      > have the list of participants specified when they are created.
      > While clients of existing participants can be added, other users
      > cannot be added, so none of its non-zero, non-banned roles can
      > contain the canAddParticipant capability. Ordinary users cannot
      > leave or be removed, however a user can remove all its clients
      > from the associated MLS group. The most common case of a
      > fixed-membership room is a 1:1 conversation. This room membership
      > style is used to implement Direct Message (DM) and Group DM
      > features. Only a single fixed-membership room can exist for any
      > unique set of participants.

      > When max_clients has a value, the room's associated MLS group
      > MUST NOT have more clients than the provided value. Likewise when
      > max_users has a value, the room MUST NOT have more non-banned
      > entries in the participant list than that value.

      > If persistent_room is false, the room will be automatically
      > inaccsessible when the corresponding MLS group is destroyed (when
      > there are no clients in the group). If persistent_room is true,
      > the room policy will remain and a client whose user has
      > appropriate authorization can create a new MLS group for the same
      > room.

      §8.1.2 gives the client-level actions §5 leaves open:
      `canRemoveOwnClient` "can propose to remove its own client using an
      MLS Remove or SelfRemove proposal without changing the Participant
      list", which "cannot be committed by the leaving user"; and
      `canRemoveSelf`, leaving the participant list, which §5 rules out
      in a fixed room.
    - **The room.** `HostOptions::direct` (mimid-agent-core):
      `fixed_membership` true, `max_users` 2, `multi_device` true, no
      `max_clients`, `persistent_room` true (mimid never makes a new MLS
      group for a room, so a room whose last client leaves stays as it
      is), not discoverable, no name. Its roles (`direct_roles`): 1
      "banned"; 2 "member" for both users, creator included, holding
      `canAddOwnClient`, `canRemoveOwnClient`, send, receive, reply,
      react and report abuse, no `canAddParticipant`, no `canRemoveSelf`,
      no role changes and no metadata or policy capability.
    - **Creation.** binary-live-stream.md §8.4 (`CreateRoom`) makes a
      room whose group and participant list hold the creator alone
      (conditions 2 and 4), so "specified when they are created" is read as:
      `CreateRoom`, then the creator's first Commit, which adds the other
      user's clients and the participant-list entry and sends them a
      Welcome (`Agent::invite`, as for any invite). The KeyMaterial
      request of that Commit goes through the target's provider as
      always, so the other user's consent applies unchanged
      (`noConsent` refuses the room, which the creator then abandons).
      On the other side the Welcome is an invite like any other, joined
      or held by the invite policy (§7.5). A room whose add failed is
      abandoned: the creator leaves it, which the hub allows only while
      the creator is the only participant (decision mimid-1wgh.89,
      INVENTED).
    - **The hub's rules** (mimid-server `hub::policy`, decision
      mimid-1wgh.89, which replaces decision mimid-1wgh.3.50's "not
      enforced"):
      - "other users cannot be added": no participant-list addition, by
        add or by join (open join, preauthorization, external Commit of a
        new user), except in a Commit by the creator while it is the
        list's only entry, which may add users in a defined role other
        than 0 and 1 with no capability (no role can hold
        `canAddParticipant`). `max_users` 2 then caps it. KeyMaterial
        requests through the hub, and GroupInfo requests from users not
        listed, follow the same rule.
      - "Ordinary users cannot leave or be removed": "ordinary" is read
        as every user, since §5 defines no other kind. No entry leaves
        the participant list, by leave, removal or the hub operator's own
        removal, inline or by reference; a ban (a role change) is left to
        the roles, and `direct_roles` grants none.
      - "a user can remove all its clients": Remove and SelfRemove of the
        proposer's own clients stay allowed (`canRemoveOwnClient`), as do
        a participant's new clients (`canAddOwnClient`).
      - "Only a single fixed-membership room can exist for any unique set
        of participants": the Commit that specifies a fixed room's
        participants is refused if another fixed room this hub hosts has
        the same set. A hub cannot see rooms other hubs host; two users
        who open a room with each other at once on two providers can end
        up with two (the agent shows both, and `direct_room` picks the
        oldest).
    - **The agent and the store.** `Agent::is_fixed_membership` and
      `Agent::is_direct` read the room's policy; `Agent::leave` refuses a
      fixed room (§5) unless the user is its only participant.
      `Store::leave`, and `Store::change_members` with `leave`, refuse it
      first with that same exception, as `ActionError::FixedMembership`
      before the agent is asked, so a front end can tell §5's refusal
      from a failure (decision mimid-1wgh.136): IRC's PART of such a
      channel answers with a NOTICE naming it, and JMAP's `Chat/set`
      destroy of a fixed Chat that is not direct, or an update taking
      the owner out of its members, is `forbidden`.
      `Agent::remove_own_clients` and `Store::remove_own_clients` are
      §5's way out (bead mimid-1wgh.138.2): a Remove of each of the
      user's clients, as a leave sends them without the participant-list
      update, committed by another user's client; refused when no such
      client is in the group. From the hub's acceptance the room's
      record of the user's acceptance is withdrawn (decision
      mimid-1wgh.63 item 6), so no sync brings it back.
      `Agent::join_open`, the user's request, does, on any device, as
      after a kick (decision mimid-1wgh.364; bead mimid-1wgh.138.26).
      `Agent::rejoin_unplugged` and
      `Store::rejoin_unplugged` do, on the device that unplugged only
      (bead mimid-1wgh.138.17): from the hub's acceptance of the Removes
      that device keeps the room in its state's `unplugged` list, the
      external Commit adds its client with no change to the participant
      list, and the join's acceptance clears the entry. The service's
      `unplug`, `plug` and `leave` (§4, Commands in v1) are the front
      ends' words for them.
      `Room::direct` is set from the policy when a room is first seen
      (`Agent::is_direct`), no longer from a name and a count;
      `Store::set_direct` is gone. `Store::direct_room` finds the active
      one-to-one room with a user (the oldest by key if several);
      `Store::open_direct` returns it, or hosts a new one
      (`HostOptions::direct`) and adds the user in its first Commit. It
      holds the agent from the look for the room to the hosting of a new
      one (bead mimid-604m.8): `Store::sync` joins a room from its
      Welcome and records it under that same lock, so a window between
      the two would let the other side's room for the same pair arrive
      there unseen and this host a second one, which the hub refuses.
      The look is for a one-to-one room with the user that the agent is
      active in and the records do not have, not for a hidden one (bead
      mimid-5km1): `Store::accept_invite` joins a room and leaves the
      record to the next sync, so between the two the agent is in the
      room with nothing in the records saying so, and a look at the
      `hiddenRoom` tombstones alone misses it. A room the user deleted
      (§7.9) is one of those, and its `Tombstone::Room` goes here as a
      hidden room's does (decided 2026-11-27, bead mimid-6vsk): the
      sync's `settle_forgotten_rooms` clears that tombstone for a room
      the agent is active in and `reconcile_rooms` then makes the record
      through the same `room_for`, so adopting leaves the state the next
      sync would have left, one sync interval earlier, which is all
      `Store::forget_room` promises for a room the agent is still in.
      Writing to someone whose conversation the user deleted reopens
      that conversation, rather than failing with the hub's refusal of a
      second room for the pair. Whether such a delete should be durable
      was bead mimid-1wgh.136: it is, as a local hide the sync honours
      (Mark, 2026-11-28; `Store::hide_room`, next item). A room the agent
      is leaving keeps
      its tombstone in both places. A room hosted here whose add of the
      user the agent queued (bead mimid-hehk.65) has a record without
      them until the sync has sent the Commit; `Store::open_direct` finds
      it while the add waits from the users the pending Commit adds
      (`Agent::pending_commit_users`, read from the pending Commit
      mimi-mls keeps in the group's store), so a restart before the sync
      sends the add hosts no second room (bead mimid-hehk.257).
    - **PART and destroy on a fixed room.** §5 lets a user "remove all
      its clients from the associated MLS group" but not leave the
      participant list, so §7.1's "PART leaves the room for real" cannot
      hold for one: nobody can invite them back, and they can return on
      their own (`canAddOwnClient`). Decided 2026-11-22 (bead
      mimid-2vcw): option B. PART and JMAP Chat destroy on a direct room
      hide it locally, the devices stay, and the next message brings it
      back; option A (remove all the user's own devices, staying a
      participant) may come later as a separate explicit action. IRC's
      half is built (§7.32). JMAP Chat's half is built too: `Chat/set`
      destroy of a direct Chat whose room is active calls
      `Store::hide_room` instead of `Store::leave`. The record goes with
      its messages, as §7.9 deletes them, and a `hiddenRoom` tombstone
      keeps every sync from making it again, while the agent stays in the
      room with every device and sends nothing. The next new message in
      the room (not an edit, retraction or reaction) whose hub acceptance
      time is later than every message the record held brings it back at
      once, in the sync that stores it, as a new record (a new Chat)
      holding that message;
      `Store::open_direct` with the other user brings it back too, empty.
      Other events of the room are dropped while it is hidden.
    - **JMAP Chat.** A direct room is a Chat of kind `direct` whose
      `contactId` is the other participant's ChatContact, with no
      `name` and no `members` (draft-atwood-jmap-chat-00 §Chat: "Group
      chats only"). `Chat/set` create with `kind: "direct"` and
      `contactId` is `Store::open_direct`; with a one-to-one room already
      there it is `alreadyExists` with its `existingId`.
    - Schema version 9 (the `direct` flag); version 11 (`direct` read
      from the policy); version 12 (the `hiddenRoom` tombstone).
    - Tests: mimid-server `tests/hub_policy.rs` `fixed_membership_rooms`;
      mimid-agent-store `tests/groundwork.rs`
      `one_to_one_rooms_are_made_once_and_recognised`,
      `open_direct_does_not_host_a_second_room_over_a_sync`,
      `open_direct_finds_an_accepted_room_the_records_do_not_have` and
      `open_direct_adopts_a_one_to_one_room_deleted_here`; mimid-agent-store
      `tests/outbox_answers.rs` `a_direct_room_whose_invite_is_queued_is_made_once`
      and `a_queued_direct_room_is_found_after_a_restart`;
      mimid-agent `tests/groundwork.rs` `direct_chats_over_jmap` and
      `destroying_a_direct_chat_hides_it_until_the_next_message`;
      mimid-agent-store `tests/groundwork.rs`
      `a_hidden_direct_room_comes_back_with_its_next_message`; and
      `tests/direct_two_providers.rs` (a.example and b.example).

30. **Attachment links (epic mimid-qqtk, bead mimid-qqtk.5; decision
    mimid-1wgh.88).** For front ends whose clients cannot send the
    bearer header JMAP download needs (IRC v2, Matrix, XMPP): a per-blob
    URL on the agent's HTTP listener, with an expiry, that gives one
    attachment's plaintext. It adds the route and the second
    authorization at the agent boundary that §7.4 left out of IRC v1.
    IRC v1 still shows no attachments.
    - **Form.** `GET /attachment/<blobId>/<expires>/<mac>/<name>`:
      `expires` in seconds since the UNIX epoch; `mac` the first 16
      octets, in hex, of HMAC-SHA256 under the link key over
      `"mimid-attachment-link-v1" 0x00 blobId 0x00 expires`; `name`
      percent-encoded, outside the MAC (it only names the download). The
      link key is HMAC-SHA256 under the local token of
      `"mimid-attachment-link-key-v1"` (`LocalToken::link_key`), so a
      link shows nothing of the token, and a new token revokes every
      link. INVENTED, NOT FROM SPEC.
    - **Making one.** `Store::attachment_link(message, blob, lifetime)`,
      for an attachment of a message that is not deleted; the lifetime
      is at most `MAX_LINK_LIFETIME` (one day), `DEFAULT_LINK_LIFETIME`
      one hour (both INVENTED; Mark, 2026-11-21). The daemon sets the links
      (`Store::set_attachment_links`) once its HTTP listener is bound;
      without `listen` there are none.
    - **Serving.** The Host check first, as for every request. Then the
      link is its own authorization, on GET of this path only
      (AGENTS.md's table gains the row): `AttachmentLinks::check`, the
      one place, compares the MAC (the hmac crate's check) and the
      expiry. A message that is not deleted must still name the blob
      (`Store::live_attachment`). The answer is the octets, with the
      attachment's media type if valid, `Content-Disposition` from the
      name, `nosniff`, `sandbox` and `no-store`. Every failure is the
      same 404.
    - **What it gives away.** Whoever reads a link (a chat log, a
      client's link preview) can fetch the file from a loopback address
      until it expires; the log holds the plaintext of the message
      anyway. docs/agent.md says so.
    - Tests: mimid-agent-store `links::tests`; mimid-agent
      `tests/groundwork.rs` `attachment_links_give_one_file_until_they_expire`.

31. **History (epic mimid-qqtk, bead mimid-qqtk.6).** For IRCv3
    `draft/chathistory` (S2) and Matrix `/messages`: `Store::history(room,
    point, direction, limit)` returns a page of a room's messages, oldest
    first, and whether there are more beyond it.
    - **Order.** Hub order: the hub's acceptance time, then the store's
      sequence number for messages stored in the same millisecond. A
      notice is at the time it was made.
    - **Points.** `Point::Edge` (with `Before`, the newest messages; with
      `After`, the oldest), `Point::Message(key)` (the page leaves the
      message out), `Point::Time(ms)` (before: accepted strictly before
      it; after: at or after it). chathistory's `BEFORE`, `AFTER` and
      `LATEST` map onto these directly; `AROUND` and `BETWEEN` are two
      calls. At most `MAX_HISTORY_PAGE` (1000, INVENTED) a page.
    - **What a page holds.** What a front end may show: a message deleted
      here (record gone, or deleted for this user only) is left out, and
      so is one whose expiry has come (`expiry::deadline`) though the
      store has not deleted it yet. A retracted message stays, emptied,
      for the placeholder front ends show.
    - Tests: mimid-agent-store `tests/groundwork.rs`
      `history_pages_in_hub_order`. IRC v2's chathistory uses it
      (§7.33); the Matrix front end will.

32. **Private queries in IRC v2 (epic mimid-i0id; Mark's S2; bead
    mimid-2vcw option B).** A one-to-one room (§7.29) is a private
    query, not a channel.
    - **Showing.** It gets no channel name, and a name its invite held
      is given up when it arrives. A message from the other user is a
      PRIVMSG to the user's nick, one from the user (echo, or sent from
      another front end) a PRIVMSG to the other user's nick; edits,
      retractions and reactions go to the same target. A one-to-one room
      whose other user has not been added yet is not shown.
    - **Opening.** PRIVMSG (or NOTICE, TAGMSG, `/me`) to a nick, a user
      URI or `user@domain` writes into `Store::direct_room` with that
      user, or opens one with `Store::open_direct`, so consent and the
      invite policy apply as for any invite (§7.5). A user never seen
      has no nick yet (§4 "Names"), so a first message to them names
      them by URI or `user@domain`. PRIVMSG to oneself is 404.
    - **A pending invite to a one-to-one room** is shown as any pending
      invite (§7.13), under the channel name its room would have had.
      JOIN of that name accepts it; the room then arrives as a query, so
      the JOIN is answered with JOIN and PART of the name (reason "a
      private query with <nick>"), as for `&invite-<n>`, and the client
      keeps no dead window. INVENTED, NOT FROM SPEC.
    - **A second one-to-one room with the same user** (bead
      mimid-7n7n.22; decision mimid-1wgh.199). Two can exist: a hub
      refuses a second one for a pair only among the rooms it hosts
      (decision mimid-1wgh.89 reading 5), so two opens on two providers
      make two. The query with the nick is the room `Store::direct_room`
      answers, the first one recorded, which is also the room a PRIVMSG
      to the nick writes in. Every other one is a channel, named after
      the nick (`#bob-b`, with the collision suffix if taken) or, if it
      was joined by JOIN of its invite's name, that name; kept in the
      name store like any channel name, so a restart shows
      the same. Its JOIN is followed by a server NOTICE to the channel
      naming the hub of each room. PART of it tries to leave, which
      room-policy-04 §5 refuses. If the first room stops being active
      while the daemon runs, the second stays a channel until the next
      start. INVENTED, NOT FROM SPEC.
    - **Closing** (option B). `PART <nick>` hides the query: the room
      and the user's devices stay, nothing is sent, and the time is kept
      in the name store, in process the room's `ext["irc"]["hiddenAt"]`
      (INVENTED, NOT FROM SPEC).
      chathistory `TARGETS` (§7.33) leaves a hidden query out until a
      message newer than that; live messages are shown as always, which
      is what "the next message brings it back" means on IRC. Goguma's
      own "close" sends only `MONITOR -` and archives the buffer locally;
      its `/part` sends `PART <nick>` (goguma 5aa7baa5
      `page/buffer.dart:645-652`, `commands.dart:128-139`). Answered with
      a server NOTICE.
    - Tests: mimid-agent `tests/irc_v2.rs`
      `private_queries_are_one_to_one_rooms`,
      `a_query_from_a_stranger_waits_as_an_invite`,
      `private_queries_across_two_providers`,
      `two_one_to_one_rooms_with_one_peer_have_two_targets`.

33. **chathistory in IRC v2 (epic mimid-i0id; Mark's S2, which lifts
    §7.6).** IRCv3 `draft/chathistory` (work in progress, read from
    github.com/ircv3/ircv3-specifications `extensions/chathistory.md`)
    over `Store::history` (§7.31), with `batch` and
    `draft/event-playback`.
    - **Commands.** BEFORE, AFTER, LATEST, AROUND, BETWEEN and TARGETS,
      references by `timestamp=` and `msgid=` (`MSGREFTYPES=timestamp,msgid`),
      at most 1000 a page (`CHATHISTORY=1000`, the store's
      `MAX_HISTORY_PAGE`). A target is a channel the connection shows or
      the nick of a private query (§7.32); anything else is `FAIL
      CHATHISTORY INVALID_TARGET`. Goguma uses only TARGETS, BETWEEN,
      BEFORE and `LATEST *`, all by timestamp (goguma 5aa7baa5
      `lib/client.dart:881-920`).
    - **Choices the draft leaves open** (INVENTED, NOT FROM SPEC):
      a timestamp excludes every message of its millisecond on the side
      it bounds, the store's hub order (time, then sequence) breaking
      ties; AROUND takes half the limit before, the msgid's message
      itself, and the rest after; TARGETS lists oldest latest message
      first, the first `limit` from the first timestamp's side; a query
      closed with `PART <nick>` is not a target until a message newer
      than the close (§7.32). `draft/chathistory-end` is set when the
      store says there is no more in the page's direction.
    - **What a page shows.** The lines a live connection would show now,
      batch-tagged: an edited message once, with its latest text and its
      first msgid; a retracted one as the server's NOTICE "<nick>
      retracted a message" with its msgid; with event-playback, each
      reaction as a TAGMSG after its message. What the store leaves out
      of history (deleted here, expired) is not shown. A message shown
      from history counts as read, as a live one does (§7.22).
    - **No automatic playback.** Without chathistory nothing is replayed
      on connect, as in v1; the draft asks a server not to replay to a
      client that negotiated it, and the others keep §7.6's behaviour.
    - Tests: mimid-agent `tests/irc_v2.rs`
      `chathistory_pages_channels_and_queries`,
      `goguma_catches_up_after_a_reconnect` (Goguma's CAP set, SASL PLAIN,
      TARGETS then BETWEEN over the time it was away),
      `private_queries_across_two_providers`.

34. **Read markers in IRC v2 (epic mimid-i0id).** IRCv3
    `draft/read-marker` (work in progress, `extensions/read-marker.md`)
    over the store's read positions, which JMAP Chat shows as
    ReadPosition.
    - **The marker** of a room is the hub's time of the message its read
      position names (`ReadPosition::message`); with no position, or none
      naming a message, it is `*`. A room with several positions (JMAP
      allows that) takes the first by key. INVENTED, NOT FROM SPEC.
    - **Set.** `MARKREAD <target> timestamp=<t>` moves the position to
      the latest message of the room accepted at or before `t`, if that
      is past the current one (the marker "MUST only ever increase");
      the position's `at` is when it was set. `Store::set_read_position`
      then reads every message up to it, as a JMAP write does (§7.22).
      The new marker reaches every IRC connection with the capability
      from the change feed; an older or equal one is answered with the
      marker as it stands. A position IRC makes is a new record, which
      JMAP shows as a new ReadPosition: the JMAP projection now writes
      read positions other front ends move (made if absent, else
      `lastReadMessageId` and `lastReadAt`), and destroys one whose
      record is forgotten.
    - **Shown.** After each JOIN, before 353 and 366; whenever a position
      moves, from IRC or JMAP; for a private query by the other user's
      nick (§7.32), which Goguma asks for with `MARKREAD <nick>` and waits
      15 s for (goguma 5aa7baa5 `lib/client.dart:1025-1030`). A nick with
      no query is `*`.
    - **Errors.** `FAIL MARKREAD NEED_MORE_PARAMS`, `INVALID_PARAMS` for
      a bad timestamp or an unknown target.
    - Tests: mimid-agent `tests/irc_v2.rs`
      `read_markers_are_the_read_positions` (both ways with JMAP Chat),
      `private_queries_across_two_providers`.

35. **Web Push in IRC v2 (epic mimid-i0id; Mark's S4: push on by
    default, minimal payloads, a switch per front end, the docs say what
    the relay sees).** soju.im/webpush (codeberg.org/emersion/soju
    `doc/ext/webpush.md`), RFC 8291 encryption, RFC 8292 VAPID.
    - **Switch.** `[irc] webpush`, on by default. Off: no capability, no
      `VAPID`, `WEBPUSH` is 421.
    - **Crypto.** Written over the RustCrypto crates already in the
      build (p256 0.13.2, hkdf 0.13.0, aes-gcm 0.10.3), not a Web Push
      crate: `web-push` 0.11.0 (2025-02) takes `ece` with its default
      OpenSSL backend, `http` 0.2 and `jwt-simple`, and the code is one
      HKDF chain, one AES-GCM record and one ES256 JWT, checked byte for
      byte against RFC 8291 §5's example. One record, its size the body's
      length (Goguma refuses anything else, goguma 5aa7baa5
      `lib/webpush.dart:67-70`). RFC 8291 §5 prints `Content-Length: 145`
      for a 144-octet body; the test checks the body.
    - **Keys and subscriptions** live in the agent's database, in tables
      of their own (`push_subscriptions`, `push_keys`) with their own
      `schema_version` row, `push` version 1 (mimid-agent-store
      `push`; version 2 keys both by user, bead mimid-vc8m.3), as the
      credential table does; the store's records and
      schema version do not change. The VAPID key is a P-256 key made
      once. A subscription keeps the client's keys and whether its
      connection had message-tags and server-time, since a push "follows
      the same capabilities ... as when the client registered". At most
      64 per front end, endpoints at most 2048 octets (both INVENTED).
    - **Registration.** `WEBPUSH REGISTER <endpoint> <keys>`: the keys in
      the message-tag format, `p256dh` an uncompressed P-256 point and
      `auth` 16 octets, base64url padded or not (Goguma pads). The
      endpoint must be `https`, or `http` to a loopback address
      (INVENTED: the agent POSTs wherever the client says). Answered
      `WEBPUSH REGISTER <endpoint>`; the same endpoint again replaces
      the subscription. `UNREGISTER` is echoed, there or not.
    - **What is pushed** (INVENTED: soju.im/webpush leaves the set to the
      server; soju's choices were the model): a message from the other
      user of a private query; a channel message from another user that
      names the user's nick as a word or replies to the user's message;
      a pending invite (INVITE); a read position moved (MARKREAD, so the
      phone clears notifications read elsewhere). Goguma handles exactly
      PRIVMSG, INVITE and MARKREAD in a push and shows channel PRIVMSGs as
      highlights, so the server must filter (`lib/push.dart:33-128`).
      Each push is one line as the client's connection would show it,
      the message's first line cut to 400 octets, tags only `msgid` and
      `time`. At most 20 per subscription for one save's changes.
    - **Connected or not.** The agent pushes to every subscription
      whether a client is connected or not, as soju does, which is a
      choice about when inside S4's "on by default". Goguma shows no
      notification of its own for lines it reads live once it holds a
      push subscription (`lib/client_controller.dart:1137-1141`), so
      pushing only while the client is away, as the epic's brief and the
      survey ("while no client is attached") asked, would lose every
      notification while its connection lives in the background.
    - **Minimal payloads.** The plaintext is padded to 1024 octets, so
      every push is the same size; the relay sees the endpoint, the
      time, the urgency (`high` for a message or invite, `normal` for a
      marker), `TTL` 604800 (soju's 7 days) and the VAPID key. The VAPID
      JWT has `aud` and `exp` (12 hours) and no `sub`: RFC 8292 §2.1
      says SHOULD, but a contact would name the user to every push
      service. docs/agent.md "Push: what the push service sees" says
      this for users.
    - **Failures.** 404 or 410 drops the subscription (RFC 8030 §7.3);
      anything else is logged by host only (the endpoint's path is a
      capability) and not retried.
    - **Delivery.** Each subscription has one sending task, fed by a
      queue of at most one round (20 lines) waiting beside the round
      being sent, so a slow push service delays its later rounds in
      order instead of running them side by side or accumulating them;
      the loop waits for room in the queue. The loop owns the tasks and
      aborts and reaps them when it ends at the user's stop, so a push
      answered afterwards cannot unregister its subscription (bead
      mimid-hehk.131).
    - **Revocation.** A subscription keeps the credential the
      connection logged in with and ends with it: once that credential
      is no longer active it is dropped and nothing more is pushed to it
      (frontend-auth.md §3.7; bead mimid-hehk.118). Out of process the
      agent is asked about each subscription's credential at every
      connection (`CredentialActive`; decision mimid-1wgh.382; bead
      mimid-hehk.255).
    - **Listing and dropping** (INVENTED, NOT FROM SPEC; bead
      mimid-hehk.254, Mark 2026-12-12). The service's `push` numbers
      the user's subscriptions of every front end, oldest first, each
      with its front end, the name of the credential that registered
      it, when, and the push service's host only; `push drop <n>` drops
      one. IRC's `*mimid` and the system Chat take both (mimid-agent-store
      `service::push`); `mimid-irc` answers them from its own
      `irc.sqlite`, naming a credential by number, since it holds no
      credential table. This is the user's way to stop pushes to one
      device without revoking its password, which `WEBPUSH UNREGISTER`
      gives only to a client that knows the endpoint.
    - Tests: mimid-agent-store `push_crypto::tests` (RFC 8291 §5, padding,
      key checks, a VAPID token verified), `webpush::tests` (a slow
      subscription's rounds in order with bounded work, and shutdown
      aborting a send before it writes); mimid-agent-store `push::tests`;
      mimid-agent `tests/irc_v2.rs` `web_push_reaches_a_fake_push_service`
      (Goguma's registration, a query push and a mention decrypted by
      the test's own RFC 8291 code, VAPID verified under the ISUPPORT
      key, MARKREAD, UNREGISTER, a 410 dropping the subscription),
      `a_slow_push_service_gets_the_rounds_in_order_with_bounded_work`,
      `web_push_can_be_switched_off`, `web_push_across_two_providers`;
      `tests/users_live.rs`
      `a_user_stop_leaves_no_push_to_unregister` (a user stopped while
      its push is unanswered); `tests/no_token_in_logs.rs`
      (neither the endpoint's path nor the keys reach the log);
      `push` and `push drop`: mimid-agent-store `service::push::tests`,
      mimid-agent `tests/system_chat.rs`
      `push_lists_and_drops_subscriptions_on_irc_and_in_the_system_chat`
      and `tests/irc_program.rs` `web_push_lives_in_irc_sqlite`.

36. **What else Goguma uses (epic mimid-i0id).** From Goguma's source
    (codeberg.org/emersion/goguma at 5aa7baa5, 2026-11-19), only what it
    sends or reads and the agent can honour:
    - **`draft/message-redaction`.** Goguma's "Delete" sends `REDACT
      <target> <msgid>` (`widget/message_sheet.dart:83,174`). The user's
      own message is retracted (`Store::retract`); someone else's is
      `FAIL REDACT REDACT_FORBIDDEN` (mimi-content-10 §9.3: a replacement
      from anyone but the sender is refused), an unknown msgid
      `UNKNOWN_MSGID`, an unknown target `INVALID_TARGET`. MIMI carries
      no reason, so a reason goes nowhere. A retraction reaches clients
      with the capability as `REDACT <target> <msgid>` from the sender,
      the others as the NOTICE of §4; chathistory leaves a retracted
      message out for a client with the capability (the draft's first
      option).
    - **`CLIENTTAGDENY=*,-draft/reply,-reply,-draft/react,-draft/unreact`**:
      Goguma gates replies, reactions and `+typing` on it
      (`composer.dart:403-411`), so it stops sending typing notices that
      would go nowhere. `+reply`, which Goguma sends beside
      `+draft/reply`, is read when `+draft/reply` is absent.
    - **`multi-prefix`** is acknowledged: a member has one prefix at most
      (`@`), so NAMES and WHO already list them all.
    - **`draft/metadata-2`** is offered (bead mimid-i0id.12), and was
      in the list below until 2026-11-29 as one Goguma works without.
      `METADATA` was already answered for the `identity` key
      (mimid-i0id.11), but a client must negotiate the capability to
      receive a `METADATA` message at all, so the key was reachable
      only by a client typing the command by hand. The name carries
      `max-subs` and `max-keys=0`, which says what SET's refusal says;
      `before-connect` is not offered, so a client waits until it has
      registered. The keys served are `identity` and `display-name` for
      a user and `display-name` for a channel (mimid-i0id.15): a nick is
      the user URI's local part and a channel name is the room's name
      with every character IRC cannot carry filtered out, so in both
      cases the key carries the name itself, which is what the
      registry's own description of it is for. The oracle for the shapes
      is
      ~/PROJECT/IETF/specs/ircv3-metadata.md, and for the nine failure
      codes the registry beside it,
      ircv3-registry-standard-replies.yml. Goguma works without this
      too: what it buys is a key that a conforming client can find.
    - **Not offered, and why.** `away-notify`: MIMI carries no presence,
      and there is nothing to notify of. `MONITOR` is answered now, as
      reachability (§7.39): Goguma already sends `MONITOR -` when it
      closes a query (below), so it will send `MONITOR +` too and show
      an indicator, and the indicator means "has a client in the group".
      `labeled-response`: optional for Goguma, and docs/irc-lessons.md
      says to offer it only when every reply carries the label.
      `soju.im/bouncer-networks`: MIMI has one network
      (client-survey.md §2). `soju.im/FILEHOST`,
      `draft/pre-away`,
      `soju.im/no-implicit-names`: Goguma works without them (it keeps
      pins and mutes on the phone, has no upload, sends AWAY after
      registration, fills member lists from NAMES). `extended-join` is
      offered now, with `account-tag` and `standard-replies`: Goguma
      asks for all three, and the first two carry which MIMI user a nick
      stands for, which a nick alone does not say (§7.40). `setname` and
      `extended-monitor` are the two that must never be offered at all,
      and §7.39 says why. Goguma's WHO of a
      query's nick expects 0 or 1 replies (`client_controller.dart:287-312`),
      which WHO already gives.
    - Tests: mimid-agent `tests/irc_v2.rs`
      `redaction_and_the_tags_goguma_sends`,
      `private_queries_across_two_providers` (a REDACT across providers).

37. **The database runs in a write-ahead log (decision mimid-1wgh.134,
    bead mimid-604m.4).** Every connection the agent's process opens on
    `mimid.sqlite` sets `PRAGMA journal_mode = WAL`: the MLS and state
    connection (mimid-agent-core's `state::configure`), the store's
    `Database`, `Credentials`, and `PushSubscriptions` with webpush on.
    Four connections of the one process write the file, and with a
    rollback journal a writer excluded every reader for the length of its
    transaction, each commit fsynced the journal, the database file and
    the directory, and a connection that lost the race waited out
    `BUSY_TIMEOUT`, 10 seconds, and then failed. Measured on one first
    private message (bead mimid-604m.5): 48 write transactions and 192
    fsyncs across the two agent databases before, 49 after, with journal
    creates and directory fsyncs going to zero, and the client's echo
    35.8 s to 11.2 s under I/O pressure, 1.39 s to 0.65 s idle.

    The mode belongs to the database and not to the connection, so one of
    the four setting it would put the file in the log. Each of them sets
    it, so the file's mode does not depend on which opens first; the cost
    is a pragma that returns `wal` and changes nothing, and `busy_timeout`
    is set before it so the pragma waits for another connection rather
    than failing at once.

    What it costs, which is the half Mark decided rather than discovered.
    `secure_delete` zeroes a freed page, and with a log that zeroed page
    goes to `mimid.sqlite-wal` while `mimid.sqlite` keeps the page that
    carried the old text until a checkpoint copies the frame back. So
    §7.9's overwrite is prompt in the log and eventual in the database
    file, and between a delete and the next checkpoint a destroyed chat's
    text is readable in `mimid.sqlite` itself. This is not only about
    deletes: every overwrite is deferred the same way, so an edited
    message's old body lives in the file for a checkpoint too. SQLite
    checkpoints on its own schedule and when the last connection closes,
    so a daemon stopped cleanly leaves nothing; a daemon running, or
    killed, is what keeps the text. Nothing checkpoints on the delete
    path: `wal_checkpoint(TRUNCATE)` there, with `journal_size_limit = 0`
    so the file is truncated and not merely reset, would have held §7.9 as
    strictly as the rollback journal did at one checkpoint per destroy,
    and Mark took the fsyncs instead with the weaker guarantee stated.

    Two writers still serialize, so a save that loses the race still waits
    out `BUSY_TIMEOUT` and fails; what ends is the exclusion of readers.
    The log adds `mimid.sqlite-wal` and `mimid.sqlite-shm` beside the
    database, both taking its mode, and needs a file system that supports
    shared memory. A log left by a killed daemon is recovered by the next
    start, not refused: the old-layout check of `state::mls_store` names
    four files and the sidecars are not among them.

    Tests: mimid-agent-store `tests/journal_mode.rs` (the store's three
    connections), mimid-agent-core `state::tests::the_database_is_in_wal`
    (the MLS and state connection) and
    `state::tests::a_log_left_by_a_killed_daemon_is_recovered`,
    mimid-agent-jmap `tests/chat_delete.rs` (§7.9's property in its
    eventual form: the text is in none of the database's files once the
    log is checkpointed and truncated).

38. **`REHASH`: reading the configuration file again (bead
    mimid-1wgh.140.4, decision mimid-1wgh.145).** The epic's one class-3
    verb. The verb is the small half; the substance is which settings can
    change under a running daemon.

    **The rule that generates the two lists.** A setting can be taken by
    a running daemon exactly when its value lives behind shared
    mutability the reload path can reach: a lock, or a cell with a
    setter. Everything else was captured when the daemon started, into a
    bound socket, an open database, the MLS identity a group's leaves
    carry, a spawned loop's local variable, a built router, or the global
    `tracing` subscriber, which cannot be replaced at all. The rule, not
    a judgement per key, is what the next person adding a configuration
    key needs, and it is why the one reloadable setting needed a change
    of its own to become one: `invites` moved into a `Mutex` in `Store`
    with `Store::invite_policy` and `set_invite_policy`, and
    `Store::sync` reads it once per pass into a local, so no pass weighs
    one invite under the old policy and the next under the new.

    **Applied:** `invites`.

    **Needs a restart:** `server_url`, `user_uri`,
    `state_dir`, `full_tree_hubs` and `[did_webvh]`, all of which
    `Agent::open` read into the MLS identity and the open transport;
    `token_file`, which is the rotation an operator would want most and
    is here only because `mimid_agent_core::Agent` has no token setter;
    `listen`, `[jmap] listen_tls`, `[irc] listen`, `[irc] listen_tls` and
    `[tls.local-ca] bootstrap`, which are bound sockets; `[irc]
    server_name`, already sent in 001 to 005 and in the prefix of every
    numeric; `sync_interval_ms` and `key_packages`, copied into the sync
    loop's locals; `blob_quota_bytes` and `blob_quota_count`, plain
    fields of a `OnceLock`; `allowed_origins`, `[jmap] enabled`,
    `[jmap] webpush`, `[jmap] vtc` and `[irc] webpush`, which are routes,
    a Session and capabilities built once at start; `[tls]` entire;
    `[telemetry]` entire, since the exporter and the subscriber are
    installed before the daemon exists. The bead guessed that the expiry
    policy and the log level could reload: neither is a key of the file
    at all, the first being per-room and set from IRC and the second
    coming from `RUST_LOG`.

    A table is named as a whole, because no key in any of them is
    reloadable. A reload reports what differs, so a new key inside a
    table lands on the needs-restart side without anyone deciding, which
    is the answer that errs only towards caution; a new top-level key
    does not compile, because `Config::changes_against` destructures
    `Config` exhaustively. No test can enforce that, and that
    destructuring is the only thing between this and the silent
    half-reload the bead warns about.

    **What one `REHASH` does, in order.** Reads the file at the
    remembered path, at most `MAX_CONFIG_BYTES` of it, and parses and
    checks it. On any failure nothing is applied, the settings in use
    stay exactly as they were, a NOTICE says the file was refused, and
    there is no 382. On success it compares the file with the settings in
    use, applies the reloadable side, sends one NOTICE per setting that
    changed -- in use now, or needing a restart -- or one NOTICE saying
    the file has not changed, and sends 382 last, when the work is
    already done. So 382 is a report and never a promise.

    Only the settings that were applied are written back into the
    settings in use. The rest still differ from the file until the daemon
    is started again, so every `REHASH` until then names them again,
    rather than a second `REHASH` saying nothing changed while the daemon
    runs something else.

    **`REHASH` reads the configuration file and nothing else.** Not the
    certificate at a `[tls]` path, which Modern names as rehash material
    ("This may include other data, such as modules or TLS certificates")
    and which `Tls::reload_loop` re-reads on a poll; not the
    `[did_webvh]` log and witness files, which `LogWatch` re-reads when
    inotify says they changed (bead mimid-67e0.1). Both are re-read while the daemon runs, by something else,
    and bead mimid-1wgh.140.9 is where whether a client may make the
    daemon do it on demand is decided: `files` and `local-ca` stay on
    this machine, but `acme` can talk to a rate-limited authority, and a
    client can send `REHASH` in a loop.
    The consequence for the output is the reason it matters here: every
    setting `REHASH` puts in use is one it names, because the report is
    driven by what differs in the file. Adding an unconditional re-read
    would need a second line of output -- what was re-read whether or not
    the file mentions it -- or the user would be told nothing changed
    while a new certificate went into use.

    **The two lists are NOTICEs: INVENTED, NOT FROM SPEC.** Modern
    defines only 382 and 481 for this command and no order between
    replies, so the ordering is this daemon's and not the spec's.
    IRCv3's standard replies define `FAIL`/`WARN`/`NOTE <command> <code>
    [<context>] <description>` for exactly this and recommend them "when
    responding to a client which supports this capability"; the crate
    does not advertise `standard-replies`, so no client here has turned
    it on, and the capability is where that would start (bead
    mimid-1wgh.140.6). 382 and 481 stay as numerics either way, which
    the same document asks for.

    **Each NOTICE names the setting and never its value.** The one
    secret the configuration file carries inline is
    `[tls.acme.acme_dns] password`, whose type redacts its own `Debug`
    for that reason; a line built as `key = value` would carry it past
    that redaction onto a wire that may be cleartext (decision
    mimid-1wgh.92) and into the log. For the same reason a refused
    reload reports the `ConfigError` variant's own wording and never the
    error's source chain: `ConfigError::Parse` displays as "invalid
    config file", and the `toml` error it holds as its source quotes the
    line it stumbled on. The log event `agent_config_reload_refused` is
    rate limited and counted in `mimid.refusals` (bead mimid-sami),
    because a registered client decides how many there are.

    **The path on the wire.** 382 is `<client> <config file> :Rehashing`,
    so the path is a middle parameter and the client is told it. The
    connection is the owner's, but a plain IRC listener may be off
    loopback and in the clear, so this is the path shown to whoever
    that is. It is sent as given, not
    canonicalized: resolving symlinks would show the operator a path they
    did not write. A path that cannot be a middle parameter -- empty,
    holding a space, CR, LF or NUL, or starting with `:` -- and a path
    long enough to carry the whole line past 512 octets are sent as `*`,
    with the path in a NOTICE instead, where a space is allowed and CR
    and LF are taken out. The length is decided over the built line,
    since the server's name and the client's nick are in it.

    **Why this verb checks no credential, and why `REHASH` is not 481
    like the five class-2 verbs.** `Session::command` runs only after
    registration; until then `register` answers 451 for every verb it
    does not know, which is what keeps `REHASH` off an unauthenticated
    connection. What ended registration was the credential check, which is
    the daemon's rule, not this verb's. Asking a daemon one user runs to re-read its
    own file escalates nothing, which is why it is not refused. But mimid
    has no operator state anywhere -- no `OPER` that grants it, no user
    mode `o`, no 381 -- so sending 382 at all treats that one user as
    this server's operator, which Modern's "sent to an operator which has
    just successfully issued a REHASH command" does not describe.
    Decision mimid-1wgh.145 records the reading and what follows from it:
    having sent 382 to this client, mimid may not answer another `REHASH`
    with 481, whose condition is "the user is not an IRC operator" and
    whose text alone Modern lets vary. So a `REHASH` that read nothing is
    a NOTICE and no 382 -- no configuration file, a file that will not
    parse, a parameter naming another server -- the same shape as a
    reload that applied nothing. meshIRCd, as a server with
    many users must, keeps the operator concept mimid elides: its
    `handleOPER` compares an operator password in constant time, sets
    mode `o` and answers 381, and `handleKILL` answers 481 without it.

    Modern's "Servers MAY accept, as an optional argument, the name of a
    remote server that should be rehashed instead of the current one" is
    a MAY, and this daemon does not: `LINKS` lists this server alone. A
    parameter naming anything else is refused with a NOTICE and no 382
    rather than read as this server, which is the strict answer; 402, the
    numeric `ADMIN` sends the same target, is not among the two numerics
    Modern gives this command.

    Tests: mimid-agent-irc
    `line::tests::is_middle_param_rejects_what_a_middle_parameter_cannot_hold`,
    `command::tests::a_config_path_that_cannot_be_one_parameter_is_sent_as_a_star`;
    mimid-agent `config::tests::changes_against_names_each_setting_that_moved`,
    `config::tests::a_config_file_over_the_limit_is_refused`,
    `config::tests::a_parse_error_says_nothing_of_the_file_though_its_source_does`;
    mimid-agent `tests/rehash.rs` and
    `tests/rehash_no_password_in_logs.rs`, the second being the canary
    over the wire and the log, which fails when the error is logged as a
    `dyn Error` and its source chain written out.


39. **`MONITOR` and `SETNAME`: the two IRCv3 verbs, and what presence
    can honestly mean (bead mimid-1wgh.140.5, decision mimid-1wgh.146).**
    The specs are ~/PROJECT/IETF/specs/ircv3-monitor.md,
    ircv3-setname.md and ircv3-standard-replies.md; every number comes
    from ircdocs-modern-numerics.yml. Neither verb is in the Modern IRC
    Client Protocol, which only points at the Monitor spec and lists
    `ISON` among the commands it replaces.

    - **What a 730 means.** That the nick's user has at least one client
      that is a leaf of the MLS group of a room this user shares with
      them. MIMI defines no presence, so mimid reports the fact it has:
      a participant with no clients receives nothing, which is the state
      room-policy-04 §5 leaves a user in who removed their devices. That
      is reachability, not availability. A client will label it "online"
      and a user will read it as "here"; nothing in the protocol can
      stop that, and the cost of answering the verb at all is that the
      word on the screen says more than mimid knows. The crate docs, the
      numeric's own documentation and this item are the only defences.
    - **The sharp case, and the one the test pins.** The service's
      `kick` takes a user's devices out of the group and leaves them a
      participant (`Store::kick`; `KICK` itself removes the participant
      since decision mimid-1wgh.182). After it `NAMES` lists the nick
      and MONITOR reports it offline. The two verbs answer two
      questions, and the crate's `# Limitations` says so.
    - **Where the fact lives.** `Person.clients`, a count on the
      plaintext record, written by `sync::refresh_clients` under the
      same moved-epoch gate as the DIDs: both are projections of leaf
      state, and the plaintext layer holds nothing like either on its
      own, `Room.participants` coming from the PARTICIPANT_LIST
      component and not moving when a leaf does. The alternative, having
      the IRC front end take the agent lock on the MONITOR path, is
      cheaper to write and has no way to notify on a change, which is
      most of the verb. Two asymmetries with `refresh_dids` are
      deliberate: a user absent from every room is set to 0 rather than
      left as the record has it, because a contact who shares no group
      is unreachable; and this pass has no second call site on an event,
      because no event reports the membership change for this device's
      own Commit on its first attempt, which is exactly the `kick` above.
      `Change::PersonChanged` is published whenever the count moves. A
      client is counted once, by its leaf's signature key, however many
      shared groups it is in (bead mimid-1wgh.151). The JMAP projection
      shows it as `ChatContact.reachable`, the count above zero, which
      draft-atwood-jmap-chat-00 §ChatContact defines and forbids a
      client to present as presence (bead mimid-1wgh.148); and
      mimid-1wgh.149 holds the one gap the epoch gate has (a room
      forgotten here moves no epoch).
    - **The list.** Per connection, on `Session`, keyed by the folded
      nick and never persisted, so a reconnect starts empty. Bounded by
      `monitor::MAX_MONITOR` = 100, which 005 advertises as the spec's
      `MONITOR` token and `TARGMAX` names with no limit of its own. The
      value is taken from ~/PROJECT/meshIRCd (`monitorLimit = 100`),
      which is also the spec's example token; it is public and hard to
      lower.
    - **Strict decoding, because the spec leaves room.** A target must
      be a nick this daemon could have given (`names::is_nick`, now
      public), which is also what disallows the `nick!user@host`
      subscription the spec rules out so a user cannot be followed
      across nick changes; one that is not refuses the command with
      `FAIL MONITOR INVALID_PARAMS`. A modifier the spec does not define
      gets the same reply, as does a parameter too many, including the
      two modifiers in one command the spec forbids a client to send. A
      missing target parameter, and one that was supplied and holds no
      target, are both 461. `+` is all-or-nothing against the bound: a
      command that would pass 100 adds nothing and sends 734 naming
      every target it asked for, because the numeric is for a list that
      is "full, so the command failed". A target already in the list is
      not added and not reported, which is the one `+` that answers
      nothing; `MONITOR S` is how a client re-reads its state. `-` and
      `C` answer nothing, `L` always ends with 733, `S` never does.
    - **Lines.** 730, 731, 732 and 734 all carry comma-separated lists
      that a hundred entries push past 512 octets, so each is packed
      over as many lines as it needs (`line::pack`). 734's packing is
      INVENTED, NOT FROM SPEC: the spec shows one 734 and says nothing
      about a `<targets>` list that does not fit, so mimid repeats the
      numeric with the same `<limit>` and description, and a client that
      reads only the first still has a well-formed 734.
    - **Where mimid differs from meshIRCd**, the independent
      implementation the limit comes from (main.go:2444-2541): it checks
      no nick validity, so junk sits in the list; its `MONITOR L` echoes
      the folded keys rather than what the client sent; its 734 drops the
      full stop the spec's description has; `+` and `-` with no target
      and an unknown modifier all return in silence, which a client
      cannot tell from a dropped line; and it packs nothing, so a long
      list overruns the 512 octets.
    - **`SETNAME` is refused.** See class 2 in §4. The spec's own
      `CANNOT_CHANGE_REALNAME`, with a description naming the reason.
      This declines the one SHOULD that applies -- "the server SHOULD
      handle it silently (with no response), as historic implementations
      did" -- because a user who types `/setname` and gets silence
      cannot tell it from success. `INVALID_REALNAME` is not used: the
      refusal is not about the value, which is why the parameter is not
      read and a bare `SETNAME` is not 461 either.
    - **Both FAILs go out with no `standard-replies` capability
      advertised**, as `FAIL METADATA KEY_NO_PERMISSION` already does:
      standard replies recommends them to a client that supports the
      capability and forbids them to no one, and MONITOR defines no
      reply of its own for any of these cases. Bead mimid-1wgh.140.6
      owns the capability list and must add neither `setname` nor
      `extended-monitor`.
    - **No credential anywhere.** Both verbs are dispatched from
      `Session::command`, which a connection reaches only once
      registration ended; before that `register::unregistered` answers
      451. Adding a check would be a second authorization boundary for
      IRC, and there is one (frontend-auth.md §4.1).
    - Tests: mimid-agent-irc `monitor::tests` (the bound applied before
      insertion, a target that is no nick, a duplicate under another
      case), `line::tests::items_pack_into_comma_lists_within_the_room`,
      `register::tests::isupport_has_the_tokens_the_lessons_ask_for`;
      mimid-agent `tests/irc.rs`
      `monitor_answers_the_list_and_its_bound`,
      `monitor_refuses_a_list_past_its_bound`,
      `monitor_reports_reachability_not_participation` (two daemons: the
      service `kick`'s flip to 731 with the nick still in NAMES, and a
      second connection of the same user told nothing),
      `kick_takes_the_user_off_the_participant_list` and
      `service_remove_matches_kick_and_refusals` (decision
      mimid-1wgh.182: KICK and `remove` take the nick out of NAMES, a
      member is refused, an unknown channel or nick changes nothing),
      `setname_is_refused_and_never_advertised`,
      `monitor_and_setname_are_not_answered_before_registration`;
      mimid-agent-store `tests/groundwork.rs`
      `a_person_record_counts_the_clients_in_a_shared_group`. Every
      absence is bounded by a following PING and its PONG, never by a
      clock.

40. **The capabilities offered, and the five that cannot be (bead
    mimid-1wgh.140.6).** A capability is not a verb, so none of the
    three classes of §4 holds one; the test that decides a class is what
    decides a capability. Class 1 asks whether the agent has the fact
    the verb reports, and a capability is offered when the agent has the
    fact the capability promises and can send every line the
    specification requires of it. A capability advertised and not
    honoured is worse than one absent, because a client then changes its
    behaviour on a promise (docs/irc-lessons.md "CAP"; meshIRCd offers
    five it never sends).
    - **`extended-join`** (ircv3-extended-join.md): the JOIN becomes
      `:nick!user@host JOIN #c <account> :<realname>`, both the user URI
      -- the string 311 `RPL_WHOISUSER`, 330 `RPL_WHOISACCOUNT` and
      352 `RPL_WHOREPLY` already carry (§7.15), so a client reading any
      of the four gets one answer. Four lines carry it: the join burst,
      a member arriving, the JOIN that answers an accepted one-to-one
      invite, and the JOIN of `&invite-<n>`.
    - **`account-tag`** (ircv3-account-tag.md): `@account=<uri>` on
      every line whose source is a user's hostmask, which the
      specification writes as "all commands sent by a user". Each
      message line carries it and not only the first, because the tag is
      part of what the text is measured against when a long message is
      split. Not on a numeric: the specification's SHOULD for those was
      "relaxed to SHOULD after it was found to be widely not
      implemented" (its Errata), and every numeric here answers the
      client's own command. Not on the MODE of a role change, which the
      specification names among the commands that MUST carry it: the
      store's participant record holds a user and a role and no actor,
      so the line is the server's and there is no account to attach. Not
      on the service's NOTICE, which stands for no MIMI user, and not on
      a Web Push payload, which goes to a push service.
    - **The tag is not gated on `message-tags`.** `account-tag`
      "implicitly depend[s] on the tag format", and a client that
      negotiates it "MUST support the full tag format"
      (ircv3-message-tags.md "Capabilities"), so the tag goes to a
      client that asked for `account-tag` alone -- HexChat's shape
      (client-survey.md §2). The same section's "SHOULD NOT assume
      support for all tags when an individual tag capability is
      negotiated" is why that client gets `account` and `time` and not
      `msgid` or `+draft/reply`. Server tags are written before
      client-only ones, which that document makes a MUST and which
      `Out::to_wire` now settles for every line.
    - **`standard-replies`** (ircv3-standard-replies.md): the `FAIL`,
      `WARN` and `NOTE` format this front end already writes for
      `CHATHISTORY`, `METADATA`, `REDACT`, `MONITOR` and
      `ACCOUNT_REQUIRED`. Advertising it says out loud what those
      clients were already relied on to take. A line that is not UTF-8
      is answered `FAIL * INVALID_UTF8` to a client with the
      capability, the code ircv3-utf8-only.md defines, with `*` as the
      command because the line could not be parsed; the NOTICE of §4
      stays for every other client, which has no contract to show a FAIL
      it does not recognise. The capability's RECOMMENDED replacement of
      the remaining failure notices is not done: the same document
      requires an existing registry code where one is defined, and that
      registry is a web page and not a file in ~/PROJECT/IETF/specs, so
      a code invented here would be unverifiable and could collide.
    - **`utf8only` is not a capability**: ircv3-utf8-only.md defines an
      ISUPPORT token, which 005 has sent since v1. What the document
      gives this front end is the reply code above.
    - **The five that cannot be honoured**, each on a fact in the code
      and not on effort: `away-notify`, because no away state exists --
      AWAY answers 305 and 306 and stores nothing, WHO's flags are
      always `H` or `H@`, and §4 "Users" already says there is no 301
      because MIMI carries no presence; `account-notify`, because the
      account is the user URI and a nick is never moved to another
      person, so `ACCOUNT` could never be sent; `invite-notify`, because
      a third party's invite is invisible -- the participant record has
      no inviter, so a remote member's add cannot be told from a join;
      `chghost`, because the user and host are the URI's local part and
      domain and neither changes; and `labeled-response`, because the
      answers a label would ride on -- the echo of a PRIVMSG, the JOIN
      of a JOIN, the TOPIC of a TOPIC -- come back later from the change
      feed and not from the dispatch of the command, so the label would
      have to be carried through the outbox and the feed
      (docs/irc-lessons.md says to offer it only when every reply
      carries the label). `setname` and `extended-monitor` stay out for
      the reason §7.39 gives.
    - **A hostile user URI.** A URI reaches this front end from a peer's
      MLS credential and from the client's own line, and nothing between
      the credential and the wire bounds it or keeps IRC's forbidden
      characters out of it. The account parameter, the realname and the
      tag are written only for a URI that is a user URI, is at most
      `MAX_ACCOUNT` octets and can be written as a middle parameter;
      otherwise the parameters are `*` and the tag is left off, which
      are the two values the specifications define for a nick whose
      account is not known (decision mimid-1wgh.150). The length limit
      is what keeps the extended JOIN inside 512 octets, the tag
      included, since nothing cuts that line. The wider invariant, which
      330 and the hostmask need as much, is bead mimid-1wgh.140.11.
    - **No new authorization boundary.** The three flags are set by `CAP
      REQ`, which sets flags and nothing else, and every line above is
      written to a connection that is already registered
      (frontend-auth.md §4.1 holds IRC's one check). The
      `INVALID_UTF8` reply can reach an unregistered connection, as 417
      already does, and carries no identity.
    - Tests: mimid-agent-irc
      `register::tests::the_cap_list_holds_only_what_is_wired_up` (the
      whole offer, in order, and the eight names that must stay out),
      `register::tests::a_tag_capability_carries_its_own_tag_without_message_tags`,
      `names::tests::an_account_that_cannot_be_written_has_none`,
      `render::tests::an_extended_join_names_the_account_and_the_realname`,
      `render::tests::an_extended_join_of_a_hostile_uri_is_a_star_and_fits`,
      `line::tests::server_tags_are_written_before_client_only_tags`;
      mimid-agent `tests/irc_v2.rs`
      `extended_join_and_account_tag_carry_the_user_uri` (three
      connections of one user with three cap sets, and a split message
      whose every line carries the tag),
      `the_caps_mimid_cannot_honour_are_naked`,
      `a_line_that_is_not_utf8_fails_with_invalid_utf8` (the FAIL, the
      NOTICE without the capability, and a valid line after it as the
      proof nothing was relayed).


41. **The parameter grammar is enforced where a line becomes bytes, and
    an echoed name is bounded.** Modern §"Parameters" writes a middle
    parameter as `nospcrlfcl *( ":" / nospcrlfcl )` and a trailing one as
    `*( ":" / " " / nospcrlfcl )`, so NUL, CR and LF belong to no
    parameter at all, and a value that holds a space, is empty or begins
    with `:` may only be the last one. `Out::to_wire` wrote the `:` for
    the last parameter and nothing else, which left every caller holding
    the grammar on its own.

    - **The rule.** `Out::to_wire` writes a space for each CR, LF or NUL
      in a last parameter and `*` for any parameter that is not the last
      one and could not be one. A value that becomes a space then always
      takes the `:` it may not have needed before, which is why the
      replacement is made before the delimiter is chosen and not after.
      This is the one place a line becomes bytes, so no caller can
      reintroduce the hole, and `line::is_middle_param` stays the
      predicate both halves read.
    - **The bound.** A reply that says a name is not here echoes the name
      so a client can tell which request it answers, and the echo is a
      middle parameter, which `cut_to_room` cannot shorten without
      changing which parameter it is. So `line::echoed` answers `*` for a
      name longer than `line::MAX_ECHO`, which is `names::MAX_ACCOUNT`:
      the longest name this daemon could have issued, a const assertion
      tying it above `NICKLEN` and `CHANNELLEN`. The sites are 401, 402,
      406, the 369 after a 406, 421 and `FAIL MONITOR`. The cost is in
      the crate's `# Limitations`: two such replies read alike.
    - **What is not fixed.** A user URI is still written at its own
      length in 311, 312, 314, 330, 352 and every hostmask, so one past
      `names::MAX_ACCOUNT` can carry that reply past 512 octets. That is
      bead mimid-1wgh.140.11, and it is now a question of length alone.
    - **Reachable from the wire.** A leading colon is not: `line::parse`
      takes it as the marker of the last parameter, so a client cannot
      deliver a value that begins with one. A trailing parameter holding
      a space is reachable (`ADMIN :a b` asks about the one name `a b`),
      and so are CR and NUL, which the inbound path neither rejects nor
      strips from the middle of a token.
    - Tests: mimid-agent-irc
      `line::tests::no_parameter_goes_out_holding_what_the_grammar_refuses`
      (every class the grammar names, in both positions, and one CR-LF
      per line),
      `line::tests::a_name_too_long_to_echo_is_answered_with_a_star`;
      mimid-agent `tests/irc.rs`
      `an_echoed_name_cannot_break_the_reply_line` (ADMIN, WHOWAS and
      MONITOR each given a 480-octet name, a CR, a NUL and a space, with
      the harness's own 512-octet assertion on every line read, and a
      name that fits still echoed as sent).

42. **Blocking is local, and a property this front end does not
    implement is refused rather than kept (beads mimid-1wgh.155 and
    .156).** draft-atwood-jmap-chat-00 §ChatContact gives `blocked` the
    behaviour "messages from this ChatContact are silently dropped by
    this mailbox, including messages arriving in group chats". MIMI has
    nothing to carry it: the word "block" is in none of protocol-07,
    content-10, room-policy-04 or arch-03, `consent` is the
    cross-provider gate on receiving at all and `ban` is room-scoped and
    visible to the room. So it is enforced on receive and nothing of it
    reaches the wire.

    - **The drop.** `Person::blocked` is the record,
      `Store::block_person` the write, `State::is_blocked` the predicate
      over normalized user URIs, and `sync::store_message` returns
      before writing anything, counting the message in
      `SyncReport::blocked`. It is placed above the hidden-room reveal,
      so a blocked sender cannot bring a hidden room back, edit, react or
      ring. The message is still decrypted, applied to the group and
      acknowledged: MLS state is not the user's to skip, and refusing it
      there would wedge the group. Room membership is untouched, because
      blocking is not leaving and MIMI cannot say either.
    - **What the counter is for.** A drop publishes no change, so a front
      end cannot wait for one and a test cannot bound the absence on one.
      `SyncReport::blocked` is positive evidence from the sync that
      fetched the message. It counts and does not list: naming them would
      put the sender and their content in a report the user reads.
    - **Why the property had to be rendered.** `render::laid_over` lays a
      record's `ext["jmap"]` over the rendering, and
      `persist::keep_objects` rebuilds that map as what the object has
      beyond the rendering. A property this front end does not render is
      therefore stored, persisted and given back for ever with nothing
      behind it. That is correct for client state mimid is merely
      holding, and a lie for a property the specification gives
      behaviour to. `blocked` was the second: it read back `true` and
      dropped nothing.
    - **The rule for the next one.** `writable` divides each served
      type's `SetObject::CLIENT_SETTABLE` into implemented, kept for the
      client, and refused, and `AgentChat::update_object` and the Chat
      and Message creates refuse the third with `invalidProperties`
      naming the property. The lists partition `CLIENT_SETTABLE`
      exactly, so a property crate-jmap adds fails
      `writable::tests::every_property_is_classified` until someone
      classifies it. That test, not the lists, is the part that lasts.
    - **What crate-jmap already refuses, and what it derives.** A
      ChatContact's `presence`, `lastActiveAt`, `statusText`,
      `statusEmoji` and `endpoints` are server-set, so they never reach
      this crate from a client and mimid has no source for them;
      `ReadPosition` creates are refused outright. In the other
      direction, a patch that sets `readAt` arrives carrying the
      `readDisposition` the specification derives from it, so that
      property is kept rather than refused: the gate sees server-derived
      values and not only what a client wrote.
    - **The refused ones today.** A Chat's `description` and
      `avatarBlobId` are MLS group state the agent does not set, so
      accepting them would show this client what no other member of the
      room can see. A Message's `mentions`, `broadcastMentions`,
      `threadRootId` without a `replyTo`, `subject` and `metadata`
      have no MIMI form here. (`topicId` was refused too until bead
      mimid-7n7n.14: it is now sent as given, decision mimid-1wgh.212.) `actions` and `bodyType` are
      implemented for one value each, a call and `text/plain`, and
      refused away from it by a check on the value rather than by the
      sweep.
    - **Across the user's own devices (bead mimid-7n7n.23).** "Local"
      above means no peer learns of a block. The user's own devices do:
      with `[self_room] enabled`, `Store::block_person`,
      `rename_person`, `add_person` and `forget_person` each queue an
      operation for the self room, and every other device of the user's
      that has it on applies it through the same store methods, so a
      block or a name set on another device reaches both front ends as
      if it were set here: `PersonChanged` and the rest of the usual
      changes, a ChatContact's `blocked` and `displayName`, an IRC
      nick's `display-name` metadata (docs/design/self-room.md §5.3).
      Read positions follow only with `[self_room] share_reads`. The
      self room itself is hidden from both front ends: the store makes
      no Room record for it, so JMAP has no Chat and IRC no channel
      for it (self-room.md §4.1; mimid-agent `tests/self_room.rs`).
      Each device drops a blocked sender's messages from when the block
      reaches it; what it stored before stays.
    - Tests: mimid-agent-store `tests/groundwork.rs`
      `a_blocked_persons_message_is_dropped_on_receive` (the drop bounded
      on `SyncReport::blocked`, the room and the earlier message kept,
      unblocking bringing nothing back, a later message recorded again,
      and a failure rather than a wait if the message is recorded);
      mimid-agent `tests/blocked.rs`
      `a_block_is_a_record_that_survives_a_restart` (the set writes the
      record, the render reads it back, a restart keeps it, unblocking
      lets the next message through), `tests/unimplemented.rs`
      `an_unimplemented_property_is_refused_and_named` (each served type);
      mimid-agent-jmap `writable::tests`.

## 8. The sync trigger: the provider's live stream (beads mimid-ak29, mimid-1wgh.177.1.2)

Decision mimid-1wgh.177 (Mark, 2026-12-01) made the live stream
(docs/design/binary-live-stream.md) the only protocol between the agent
and mimid-server, so the agent's live delivery comes from the stream
itself: each `Deliver`, `Position` and `Changed` the server sends wakes
the sync loop, and while the connection is down so does each
reconnection delay as it runs out (Reconnection, below). The EventSource this
section described before (below, under History) is gone from both ends.

- **What wakes the sync.** `Store::sync_wanted()` stays the one trigger.
  `Agent::stream_wake()` is a `Notify` the stream's reader signals
  (crates/mimid-agent-core/src/stream.rs), and the runner
  (`mimid_agent_store::runner`, `RunnerOptions::with_stream_wake`) wakes
  the sync with it. The stream says only when; `Store::sync` alone
  reads what (`Agent::receive`, through a `Subscribe` from the saved
  position and the `Deliver`s up to the next `Position`), so it is still
  the only caller of `Agent::receive` and `Agent::acknowledge`. A
  `Changed` naming `KeyPackage` wakes it too, so a KeyPackage handed out
  leads to a top-up (findings log F17).
- **What a `Changed` makes the agent list** (bead mimid-1wgh.177.1.40,
  plan B). Each `Changed` sets a notice per kind it names; every
  `Subscribe` `Ack`, so every new connection, sets them all. A list
  takes its kind's notice first and sets it again if it fails. The sync
  lists the account's Chats only when the `Chat` notice is set, through
  the provider handle and before it takes the agent, and joins the
  user's rooms on other devices from the last list in each round. The
  runner's KeyPackage top-up (`Store::top_up_key_packages`) lists the
  KeyPackages only when the `KeyPackage` notice is set or its last
  top-up ended short, and publishes each one through the handle, taking
  the agent only to apply the list, mint one and record it. Before it,
  `Store::retire_expiring_key_packages` destroys through the handle the
  ones that would expire before the next round plus an adder's clock
  skew, so the top-up replaces them in time (bead mimid-hehk.320). The Consent
  records a pending invite is weighed against are cached by the store,
  listed before the sync takes the agent when the `Consent` notice is
  set, and `Store::consents` reads the same cache; each Consent record
  the agent writes sets the notice, so the next read lists the decision.
  `Store::devices` lists the clients through the handle. No
  timer lists again (Mark, 2026-12-02): the server sends every `Changed`
  binary-live-stream.md §7 asks for (bead mimid-1wgh.177.1.40.4).
- **Reconnection** (bead mimid-1wgh.177.1.13). A connection that fails
  is opened again by the next request that needs it, a sync included.
  So that this happens promptly and not only at the fallback poll, a
  task of the stream (`keep` in crates/mimid-agent-core/src/stream.rs)
  notifies `Agent::stream_wake()` once a delay has run out after the
  loss, and again after each further delay while no connection is
  open: 1 s doubling to 60 s (`RETRY_MIN`, `RETRY_MAX`, INVENTED, NOT
  FROM SPEC, the values of the EventSource follower below), each drawn
  from half to all of its value (equal jitter). The sync it wakes does
  the opening, so the sync's own failure reporting (`agent_sync_failed`,
  an embedder's `AfterSync` hook) sees every attempt. The delay goes
  back to 1 s when a connection is lost that the server sent anything
  on after its `ProviderHello`; one refused at the upgrade or at the
  hello, or closed at once, does not reset it. A revoked token closes
  the connection, and each later hello is refused (`unauthorized`), so
  the attempts settle at one a minute. The loss itself wakes nothing, so
  nothing reconnects ahead of the delay but a request the agent makes
  anyway (a sync after a front end's write, the fallback poll).
- **Fallback.** `sync_interval_ms` means "sync after this long without
  one" (default 30000, INVENTED, NOT FROM SPEC, documented in the config
  module). A message that arrived while the stream was down comes with
  the next sync's `Subscribe`, from the saved position.
- **Several devices.** Each device of a user is its own agent with its
  own token and its own connection; every connection of the account
  that has subscribed gets the account's `Deliver`s, and revoking one
  token closes only the connections it opened (mimid-agent-core
  `tests/live_stream.rs`
  `devices_of_one_user_with_their_own_tokens_are_on_the_stream_at_once`).
- Tests: mimid-agent-core `tests/live_stream.rs` (no gap and no
  duplicate across reconnects, a membership change while subscribed, a
  lost position); mimid-agent `tests/push.rs` (the daemon's sync woken
  by the stream, with an hour's poll interval).

### History

Mark decided on 2026-11-20 that JMAP (draft-atwood-jmap-chat-mimi) was
the standard client-provider protocol and the agent's default, so the
agent's live delivery came from JMAP push: the EventSource mimid-server
served, which a task of the daemon (crates/mimid-agent/src/push.rs)
followed, asking for `types=Message,Chat,Consent,KeyPackage` and waking
the sync for each StateChange naming one, with a delay doubling from
1 s to 60 s between reopenings. crate-jmap's `subscribe_events` was not
used, because it brought a second reqwest into the agent. Decision
mimid-1wgh.177 removed the JMAP binding between agent and server, and
with it the EventSource, its client in mimid-agent-core (`push`) and the
daemon's task.

## 9. A call is a room (bead mimid-1wgh.108)

A call has its own MIMI room, parent-dependent on the chat it belongs to
(room-policy-04 §5), and its media key is that room's own
`SafeExportSecret(media_keys)` (mls-extensions-11 §4.4;
draft-atwood-mimi-calls). Nothing is sent to key it: every member of the
call's group derives the same secret from the epoch it is already in. The
call needs a room of its own because §4.4's secret belongs to the entire
group and confines nothing to a subset of it. Decisions mimid-1wgh.110 to
mimid-1wgh.113.

- **The primitive.** `HostOptions::parent` (and `HostOptions::child_of`)
  asks for a parent-dependent room: `parent_dependant` with the parent's
  room ID in `parent_room`. The agent refuses a parent it is not in or
  that another provider hosts, because §5 keeps the two rooms on one hub
  and a hub that does not host the parent cannot check the subset rule.
  An open room cannot be one: it has no `base_room_policy` to say it in
  (decision mimid-1wgh.52).
- **The marker.** A parent-dependent room is not thereby a call: §5 names
  a call as one example, and a channel under a space or a private thread
  is another. A call's room also carries `call_room`, an empty
  GroupContext component under private-use id 0xF022 (INVENTED, NOT FROM
  SPEC; decision mimid-1wgh.205, open for Mark), set once at creation by
  `HostOptions::call` / `HostOptions::call_in`. Being a GroupContext
  component it is required of every member (mls-extensions-11 §5), so
  every mimid leaf lists it, and a client that does not cannot join a
  call room. A hub carries it unread. Only a room with the marker is a
  call: shown as a VTCCall and not a Chat, given no IRC channel, and
  joined from its parent past the invite policy. Any other
  parent-dependent room is an ordinary room (Mark 2026-12-02, bead
  mimid-7n7n.12).
- **The convenience.** `Store::start_call(key, parent, among)` hosts such
  a room, with the marker, under the chat `parent` and invites the
  others. `among` is
  `None` for everyone in the chat, which §5 allows as mimid reads it
  (decision mimid-1wgh.110: a subset, not a strict one), or a subset of
  the chat's participants. It is written over the primitive, not beside
  it: one code path to the room, so a client that knows what a
  parent-dependent room is gets the same room from `create_room`'s
  options (decision mimid-1wgh.113).
- **The call room is not `fixed_membership`,** though §5 offers that for
  "a room used for a multi-media call of clients in a Group DM": §5 also
  says "only a single fixed-membership room can exist for any unique set
  of participants", so a fixed-membership call room would be the only
  call that chat could ever have. Open for Mark.
- **The key.** `Store::media_secret(key)` and `Agent::media_secret(room)`
  give the room's secret for the epoch its group is in, as a
  `MediaSecret` that redacts its `Debug` and zeroizes on drop. §4.4's
  exporter can be read once per epoch (the Exporter Tree leaf is
  punctured), so the agent keeps what it read for as long as that epoch
  lasts and answers again from memory; a new epoch is a new secret, so a
  call's key rolls whenever its membership changes. Nothing is written to
  the database.
- **The record.** `Room::parent` holds the parent's URI, read from the
  room's policy when the record is made (`Agent::parent_room`), as
  `Room::direct` is. `Room::call` says the room carries the marker
  (`Agent::is_call_room`), and that is how a front end tells a call from
  a chat. A record made before the marker existed has `call` false, so
  a call room recorded then shows as an ordinary room.
- **At the hub.** A parent-dependent room is hosted only if its parent is
  a room of this hub and its participants are a subset of the parent's,
  and a Commit that would take them outside is refused. When a user
  leaves the parent, the hub proposes their removal from each
  parent-dependent room of it, through the operator-removal path; it
  cannot remove them, not being an MLS member, so they are in the call
  until a member of it next commits (decision mimid-1wgh.111).
- **Not built: the front-end surface.** No JMAP or IRC front end offers a
  call yet, so only an embedder reaches this. That is the step a stock
  client needs (bead mimid-1wgh.108 step 4).
- Tests: mimid-agent-core `tests/call_rooms.rs` (both sides of a call
  derive the same secret through a real hub; the refusals), mimid-agent-store
  `tests/calls.rs` (`start_call`'s defaults and its subset rule, the
  record's parent on both sides), mimid-server `tests/hub_parent_rooms.rs`
  (the hub's §5 rules and the cascade), mimi-mls `tests/safe_exporter.rs`
  (§4.4 itself).

## 10. The state directory's lock (decision PQ2)

Moved here on 2026-11-29 from `purple-mimi.md` §6.2, whose plugin was
dropped the same day. The lock is in `mimid-agent-core` and the daemon
takes it, so its reasoning belongs beside the agent's own design rather
than in a note about a program that will not be written. `lock.rs`
cites this section.

**One holder of a state directory at a time, in any process.** Two
agents on one directory would each hold the MLS groups in memory and
diverge: one advances a group and drops the old epoch's secrets while
the other still sends under it. SQLite's own locking keeps the file
whole; it does not keep the MLS state consistent, because the
divergence is in memory and both writes are valid SQLite.

What the lock is:

- An exclusive advisory lock on `<state_dir>/lock`, created 0600 if
  missing and never deleted, taken without waiting
  (`std::fs::File::try_lock`, which is `flock(2)` on Unix). A lock
  belongs to the open file description, so two agents in one process
  exclude each other too.
- After taking it, the holder checks that the path still names the file
  it locked, comparing device and inode. If the file was replaced
  between opening and locking, it locks the new one instead; a symbolic
  link at the path never names the file locked, so it is refused.
- The only way to build an `Agent` is through the `StateLock` that owns
  the locked file, and every database connection is dropped before the
  lock is.

What it does not cover, and these are the reasons someone reaches for
it and is disappointed:

- **It is advisory.** A program that opens `mimid.sqlite` without
  taking the lock is not stopped. `mimid-agent danger ...` does take
  it; `mimid-agent dump ...` reads without it, which a write-ahead log
  makes safe, since a reader sees the last committed state.
- **Not network file systems**, where `flock` may be emulated or
  missing, and where SQLite advises against living anyway.
- **No handshake.** A second agent is refused; it cannot ask the first
  to let go. A takeover protocol was designed for purple-mimi
  (`purple-mimi.md` §6.3) and is not built, because nothing that ships
  needs it: the daemon is one process per state directory, and an
  embedder that wants two decides for itself.
- **The holder is not named.** A refused agent is told the directory is
  in use and never by which process (Mark, 2026-11-22, decision
  mimid-1wgh.90).
