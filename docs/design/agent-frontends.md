# Agent front ends: one plaintext store, JMAP and IRC over it

Design note for epic mimid-1vul. The native IRC front end is built into
the agent and calls mimid-agent-core directly; it is not a JMAP client of
the agent. The plaintext layer that was `mimid-agent-jmap`'s is
`mimid-agent-store`, and JMAP and IRC are two front ends over it. One
agent can serve both at once, and a front end can also run out of
process over the front-end protocol (`agent-frontend-protocol.md`).

The migration plan and its test oracle were run to completion. Sections
1 and 3 keep the shape of that work, not its step-by-step log; section 2
is the end state. The line references below point at the code that remains.

## 1. What the split replaced

At the start `AgentChat` in `mimid-agent-jmap` was the agent's whole
plaintext layer in JMAP terms: the only journal consumer, invites and
consent, room and contact mirroring, message history, notices,
attachments, edits, retractions, moderation, abuse reports, read
positions and local state. Only the `ChatStore` hooks, their error
mapping, restrictions, limits and delegation to `MemoryBackend` were
JMAP-specific. Its objects, and side tables such as `MimiIds`, `franks`,
`pending` and `Links`, lived in a whole-file rewrite of `chat.json` beside
the agent's `mls.sqlite` and `state.json`. The split made those records
and that logic `mimid-agent-store`'s, made the store the only journal
consumer, and put the records, the agent's state, the delivery journal
and OpenMLS's state in one SQLite file. Section 2 describes the result;
§3 describes the database and crash rules that shape changed. The
original survey, with its per-file line references and test counts, is
in git history at the commit this note was written against.

## 2. The shared layer

`mimid-agent-store` is the shared crate. It depends on mimid-agent-core,
mimi-content, serde, sha2, ulid, rusqlite, tokio and tracing. It does not
depend on crate-jmap or any IRC code. Its root type is `Store`.

`Store` owns the `Arc<tokio::sync::Mutex<Agent>>`, the store file, the
blob store and the change feed. It is the only journal consumer. Front
ends never call `Agent::receive`.

### Data model

All keys are store keys: ULIDs minted by the store, the same form as
`MemoryBackend`'s ids, so they are valid RFC 8620 Ids. A record a JMAP
write made keeps its JMAP id as its key.

- **Room**: key; room URI; `room_name`; status (active, leaving, left);
  participants with role index; role names; `direct`, read from the
  room's policy (§7.29); bans (below). Rooms come from
  `Agent::rooms`.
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
  Each reaction on it keeps the reacting device's `sender_client` and
  `sender_trust`, its own snapshot, independent of the message's edits
  and retraction and of later verification (decision mimid-islt).
- **Order**: a store sequence number on every message, given when stored.
  History is ordered by (`accepted_at`, sequence). `senderMsgId` gives the
  same id to sender and receivers; the sequence is local only.
- **Person**: key; user URI; display name (local, set by the user);
  did:webvh DID and `did_changed_at`; the `did:key` names the same
  verified log's `alsoKnownAs` publishes, in its document order, which
  are display names only and carry no MLS authority (decision
  mimid-1wgh.97); first seen; `verified_scid` and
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
  the policy refused it. The policy moves with it. At most
  `MAX_PENDING_INVITES` (32); past it a new invite evicts the oldest
  pending one from a non-contact, with an `Event::Problem` naming it,
  and is refused only when every pending invite is a contact's (beads
  mimid-hehk.8, mimid-hehk.318). A contact is anyone the user has ever
  shared a room with (Mark 2026-12-13, bead mimid-hehk.324): a user in
  a room the device is in now, or one with a person record that is not
  blocked, which a shared room makes and which stays after the room is
  left, until the user forgets them. Each sync hands that set to the
  agent (`Agent::set_contacts`).
- **Ban**: room, user, `banned_by` (person key or the owner), local
  `reason` and `expires_at`, as the ChatBan holds them now.
- **Read position**: per room, the last read message key and when.
- **Front-end extensions**: every Room, Message, Person, Client and Ban record has
  `ext: BTreeMap<String, serde_json::Value>`, keyed by front end
  (`"jmap"`, `"irc"`). The store keeps and saves it and never reads it.
  JMAP keeps `privateMetadata`, `readAt` and other JMAP-only properties
  there. IRC keeps assigned nicks and channel names, nick history,
  query-hidden marks and per-login system-notice marks. One file, one writer, one atomic rename.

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

Each sync also joins the user's own rooms on other devices
(`Agent::join_own_rooms`), accepts invites under the policy, refreshes
contact DIDs and client trust when a room's epoch moves, mirrors bans
and expires them, retries attachment fetches that are due, and stores
the agent's notices. It is the only caller of `Agent::receive` and
`Agent::acknowledge`.

- `Store::sync` does what `AgentChat::sync` did. It holds the agent
  lock for its rounds, each batch's save included, and not where it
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
  agent, sends and records the result; a message's attachments are
  uploaded through the provider handle before the agent is taken (bead
  mimid-1wgh.177.1.40.11). The caller gets the record back, shows it,
  then calls `Store::save`. A method does not save or publish: it
  records its changes in the store, and the next save runs each
  registered front end's `before_save` and publishes the batch through
  the feed. Other front ends learn of it there. The method also wakes
  the sync loop (`Store::sync_wanted`).
- Lock order: the sync lock (`Store::sync_lock`, held through each
  `Store::sync`), then the agent lock, then the store's state lock, then
  the feed's lock. The state lock is a `std::sync::Mutex` and is never
  held across an await. The runner's KeyPackage top-up takes the agent
  only to apply a list, mint one KeyPackage and record its publication,
  and publishes between those without it (§8). How long a send waits
  behind each of these is measured by mimid-agent-store
  `tests/lock_latency.rs`, through `mimid_server::net::serve`, so the
  accepted sockets have `TCP_NODELAY` as in production. The numbers before
  and after this work are in bead mimid-1wgh.177.1.40. Those historical
  tables, and the S0 baseline in mimid-1wgh.177.1.40.1, were taken
  through a bare `axum::serve` listener without `TCP_NODELAY`: they include
  the Nagle/delayed-ACK mode (about 40 ms on Linux, scheduling-dependent)
  and are left unchanged. Bead mimid-5yke records the harness correction; do
  not compare those values with a run on the production accept path without
  that caveat.


## 3. The migration: end state

The ten steps of the split are built. Their per-step logs and test lists
are in git history and in the beads `mimid-1vul.*`; what matters now is
the structure they left:

- **Steps 1 to 3** moved the pure pieces, the record model and inbound
  sync into `mimid-agent-store`. `AgentChat` kept its API as a facade
  over a `Store` while the old integration suite stayed the oracle.
- **Step 4** made the store own the file: SQLite tables keyed by record
  key, each record as JSON, one transaction per save, and a tombstone
  per local deletion so a journal replay cannot restore a destroyed
  message. `chat.json` and its readers are gone, not migrated (§7.10).
- **Steps 5 and 6** moved every user action into `Store` methods and
  made the store publish changes. A write records its changes; the
  caller shows the record and calls `Store::save`; a save runs each
  registered front end's `before_save`, writes the records, then gives
  the batch sequence numbers and broadcasts the last one. The JMAP
  projector applies the batch in `before_save`, so a record made by a
  sync or another front end is saved with its JMAP object.
- **Steps 7 and 8** added `[jmap]` and `[irc]` configuration and the
  native IRC listener.
- **Step 9** put the records, the agent's state, the delivery journal
  and OpenMLS's tables in `<state_dir>/mimid.sqlite` (0600). The agent's
  connection and the store's are separate, so a save never waits on the
  agent's lock. Receiving is two transactions: `Agent::receive`
  commits the MLS state, the consumed secrets, the agent state and the
  journal together; `Store::sync` later commits the records and removes
  the delivered journal entries together. A crash between them
  delivers the journal again, and the store's dedupe by MIMI message ID
  and alias keeps one copy. The journal is the hand-off: one transaction
  across both would be held across front-end callbacks and attachment
  fetches.
- **Step 10** made sending crash-safe with the outbox, below.

A leave the agent commits from inside a Message is sent between those
transactions: the first ends with the Message's position
(`in_progress`: the Message and how many of its FanoutMessages are
handled), the Commit goes to the server and merges, and a restart
resumes from that position. A crash after the merge and before the
next transaction loses that Commit's own `MembersChanged` event; the
membership the agent reports is still right (`journal.rs`
Limitations). The write order throughout is store, save, then
acknowledge. No old state directory is converted: one holding
`state.json`, `mls.sqlite`, `chat.sqlite` or the earlier
`agent.sqlite` is refused with a message naming the file, rather than
minting a second identity (§7.10, §7.17).

### Step 10: the outbox (bead mimid-e64f.16)

`Agent::send_content` encrypts, saves the MLSMessage's digest and writes
an `outbox` entry (room, exact MLSMessage bytes, and the plaintext) in
one transaction with OpenMLS's writes, before anything leaves. A member
Commit is made pending and written the same way, with its
UpdateRequest bytes. Leaves' proposals and external Commits have their
own entry kinds (§7.19). A room has at most one Commit outstanding:
while its entry waits, later Commits for that room fail rather than
overtake one the hub may already have accepted (bead mimid-hehk.90).

The provider's answer is handled in one transaction:

- **Accepted message:** the plaintext goes to the journal as
  `Event::Sent`, the provider's `messageIds` are kept so its stored
  copies are skipped, and the entry goes. **Accepted Commit:** it is
  merged, its events are journaled and the entry goes. **Refused:** the
  entry goes (a Commit is cleared, an external Commit's group deleted)
  and the refusal is returned. A refusal is the hub's, or a method error
  other than `serverFail`, `serverUnavailable`, `rateLimited` and
  `unauthorized`, which left the server unchanged and may pass later
  (decision mimid-1wgh.349).
- **No answer, `serverFail`, `serverUnavailable`, `rateLimited` or
  `unauthorized`:** the entry stays. A message is `AgentError::Queued`,
  not a failure: the store records `Delivery::Pending` under the
  caller's key, JMAP creates its Message `pending`, and IRC says it is
  queued. The sync that sends it settles the same record, or marks it
  `Failed` from the `Event::Unsent` a later refusal journals. Edits,
  reactions, take-backs and retractions are `Queued`, and Commits and
  proposals are `UpdateQueued`, under the same rule; the store applies
  the content change at once and undoes it with a `ChangeRefused` notice
  if the eventual send is refused (beads mimid-7n7n.19, .26, .30). A
  Commit's record change arrives when the sync reads it back; a ban is
  made, and an unban removed, at once. An acceptance the agent cannot
  end (the group refuses to merge the Commit as out of sync, the room
  was left, an external Commit's group does not load) marks the room's
  group out of sync if it is not already and lets the rest of the sync
  go on (bead mimid-hehk.130). A Commit of this device's is then retried
  by an automatic resync, one minute after the mark and with a backoff
  that doubles to a day (bead mimid-hehk.272; Mark 2026-12-12). The
  user is told only if a resync try fails, once for the run of failures,
  not when the mark is made. The mark that the room is one of these is
  in the agent's state, so a restart starts the one-minute wait again;
  marks made by an earlier version, and marks for an external Commit's
  entry, keep the refusal path of decision mimid-1wgh.368 and wait for
  the user.
- **Restart or a lost answer:** `Agent::receive` sends every entry again,
  oldest first, with the same bytes; it never encrypts again. A
  provider answers a request its hub already accepted from its record
  (findings log F11), so the hub sees it once. The server keeps that
  record 30 days (`ACCEPTED_RETENTION_MS`, INVENTED, NOT FROM SPEC). A
  Commit finished this way also journals `MembersChanged`, since no
  caller is left to report it. An entry that cannot be sent holds back only its own room: that
  room's later entries and Messages wait, while other rooms, invites
  and joins go on (decision mimid-1wgh.349 as amended; bead
  mimid-hehk.314). A message written behind a waiting entry is
  `HeldBehind`, is encrypted when its turn comes in the new epoch, and
  is then kept as bytes and sent only as itself (bead
  mimid-hehk.185). After a `rateLimited` whose `retryAfter` the stream
  did not wait out itself (over 30 s, or after its three waits), the
  agent records a not-before for the room, now plus that `retryAfter`
  (at least the first wait of the stream's schedule), and holds the
  room's entries until it has passed. The not-before is in memory
  only: the outbox is persisted, but the provider's limit is not the
  agent's to remember (bead mimid-xqh1).

`Store::sync` stores an `Event::Sent` like a received message and does
not store a message it already has, by MIMI message ID or alias.
`Store::send`, `edit` and `retract` keep the agent locked until their
record or alias is in, so a sync cannot store the journal's copy first.
Receiving skips a Message whose id is among the kept `messageIds`, whose
digest is the agent's own, or that does not sort after the Chat's last
handled Message. The crash tests are `mimid-agent-store`
`tests/crash.rs`, `send_crash.rs` and `outbox_answers.rs`,
`mimid-agent-core` `tests/outbox_order.rs`, and the repeated-request
tests in `mimid-server`.

## 4. The IRC front end

`docs/design/irc-coverage.md` is the statement of the world: every
capability, ISUPPORT token, verb, tag and service command, with its
spec or decision. This section is the design behind it, and the rules
that are not obvious from a table. There is no separate "v1" behaviour
left to read past: where the first version's choices were lifted, the
current choice is below.

### Crate and processes

`crates/mimid-agent-irc` is a library over `Arc<dyn StoreApi>` and
`Arc<dyn Authenticator>` (mimid-agent-store's `api`), with tokio,
tracing and thiserror. In the agent's process the daemon hands it its
`Store` and credential table. Out of process, `IrcFrontEnd::connect`
makes them a `mimid-frontend-client` `Client` over the agent's
front-end socket (bead mimid-wmdj.1.6); the `mimid-irc` program runs
that form, keeps its names in its own `irc.sqlite`, and holds neither a
credential verifier nor agent state. There is no IRC library: the
parser is small, and `docs/irc-lessons.md` lists exact behaviour a
library would hide.

```text
src/lib.rs       IrcOptions, PeerIdentity, IrcError; # Limitations
src/listen.rs    IrcFrontEnd::bind and connect, serve; plain and TLS listeners
src/conn.rs      one task per connection: reader, writer queue, keepalive
src/line.rs      parse and write lines; tag escaping; 512-octet splitting
src/register.rs  CAP, PASS, NICK, USER, the burst, SASL mechanisms
src/sasl.rs      AUTHENTICATE: SASL PLAIN and SCRAM-SHA-256
src/names.rs     nick, channel and name-history assignment; casemapping
src/name_store.rs  NameStore: ext["irc"] in process, irc.sqlite outside
src/command.rs   the commands of a registered client
src/history.rs   draft/chathistory, served from the store
src/markread.rs  draft/read-marker over the read positions
src/render.rs    store records and changes to IRC lines
src/service.rs   the *mimid service nick
src/webpush.rs   soju.im/webpush
```

`Frontend::before_save` is the in-process path. Out of process the
client's `ChangeHook` does the equivalent work when its mirror applies
a batch (`agent-frontend-protocol.md` §4.6). A front end's users are
checked at the agent through the socket's `Login`, `ScramStart` and
`ScramFinish`; the IRC process holds no verifiers.

### Listeners and authentication

- `[irc] listen` defaults to `127.0.0.1:6667` and may be any address
  (decision mimid-1wgh.92, which amends S1 for IRC); off loopback the
  traffic is cleartext and keeping it off the wrong network is the
  operator's job. `listen_tls` serves IRC over TLS on any address.
  A credential is required on every listener. The default port is 6667,
  which browsers refuse to connect to (the Fetch standard's bad-port
  list), shutting out the old HTTP-to-IRC cross-protocol trick.
- The client presents the agent's local token or an app password
  `<name>.<secret>` by SASL PLAIN, SASL SCRAM-SHA-256, or `PASS`,
  before registration ends. The check is the credential table the daemon
  hands the front end (`Logins`, frontend-auth.md §4.1): SASL PLAIN and
  `PASS` derive once and compare against the named user's stored
  SCRAM-SHA-256 verifiers in constant time; SCRAM uses the exchange.
  With an app password the SASL username, and the nick sent with
  `PASS`, must be its user's name; an empty SASL authcid is allowed,
  and SASL PLAIN's authzid must be empty or equal to its authcid.
  A wrong SASL secret gets 904; with neither credential before
  registration ends the answer is 464, or `FAIL * ACCOUNT_REQUIRED`
  when the client enabled `sasl`, then `ERROR :Closing Link`.
- Before registration only CAP, AUTHENTICATE, PASS, NICK, USER, PING,
  PONG and QUIT are read. A first line that looks like HTTP (`GET `,
  `POST `) closes the connection. The last PASS is checked once, at the
  end of registration or at close if the client leaves first, and a
  failure is counted under the name that PASS carried, not one a later
  SCRAM attempt named (bead mimid-hehk.162). PASS is kept beside SASL
  because every desktop client has a server-password field; the token
  is 43 base64url characters with no spaces, so it fits one parameter.
- The PASS line is never logged. `no_token_in_logs.rs` includes an IRC
  connection. After registration the server sends 900 with the user's
  nick as account and the user URI in the text, and 330 in WHOIS gives
  the URI as the account. `AGENTS.md`'s boundary table holds the one
  authorization rule for this listener.
- Several IRC connections at once are fine. Each is the same user, as
  with a bouncer, and each sees every change.
- **Keepalive.** The server pings after 90 s idle and closes 90 s
  after an unanswered ping. It answers `:server PONG server :token`,
  and for a registered connection writes that answer only once the
  agent is free, so a PONG says the user's next message could have
  been taken and not merely that the socket is open (decision
  mimid-1wgh.132). An unregistered connection is answered at once, so
  an unauthenticated peer queues nothing behind the agent. MIMI
  defines no keepalive of its own, so what a PONG can carry is the
  agent's own evidence. INVENTED VALUES. The front end's own PING
  schedule and timeout are not exercised end to end: the daemon has
  no knob for them.
- **Line limits.** A registered connection is read up to 8191 octets
  of tags plus 512 once message-tags is on; a longer line gets 417,
  not a disconnect. Written lines are at most 512 octets with prefix
  and tags, 353 is split, and tags are unescaped per the spec. There
  is no flood control on loopback.

### Names

Names are assigned once, kept in the instance's name store, and never
move to another person or room while shown. `NameStore` is `ExtNames`
in process (the record's `ext["irc"]`, the store's own
`ext["irc"]`, and the agent's push tables) and `DbNames` out of process
(`irc.sqlite`, whose records arrive without `ext`). Names belong to one
IRC instance (decision mimid-1wgh.266): two instances name
independently. `CASEMAPPING=ascii` folds exactly ASCII.

- **Nicks** come from the user URI
  `mimi://<domain>/u/<local>`, never from a display name, so a peer
  cannot pick its own nick or claim another user's. Characters are
  `[A-Za-z0-9_-]`, not starting with a digit or `-`; anything else
  becomes `_`. `NICKLEN=30`.
  - Everyone, the user included, gets `<local>-<label>-<hash>`. The
    label is the DNS label just left of the domain's public suffix
    under the Public Suffix List, private section included, in
    lowercase: `bob-example-zhft` for `mimi://foo.example.com/u/bob`,
    `jane-example-jspj` for `mimi://example.co.uk/u/jane`, and
    `bob-mark-t4qg` for `mimi://mark.github.io/u/bob`. Where no label
    is left of a suffix the label is the first one: a domain that is
    itself a public suffix (`co.uk` gives `co`), a single label, an
    IPv4 literal (`192`) or a bracketed IPv6 literal (the whole
    bracket, its characters made `_`). A `:<port>` and a trailing `.`
    are not looked up. A top-level domain the list does not know is a
    one-label suffix by the list's default rule, so `a.example` gives
    `a`. The hash is `-` and 4 base32 characters of SHA-256 of the URI,
    always present. The list is the `psl` crate's, pinned exactly in the
    workspace (2.1.259); a later list changes only nicks given after
    the upgrade, since a nick already given is kept.
  - Past NICKLEN the local part is cut first, then the label, each to
    no fewer than one character, and never the hash. A `_` put in front
    of a local part starting with a digit or `-` counts as part of the
    local part.
  - The user's own nick is reserved first, then the service nick, so
    no remote user can take either. A nick kept in the user's own
    person record replaces the one made at startup, so every nick
    survives a change of the rule. Two URIs whose nicks still collide,
    which takes their hashes colliding or a kept nick, are told apart
    by hashing the later URI again with `#1`, `#2` and so on.
  - The service nick is `*mimid` (decision mimid-1wgh.224), after ZNC's
    `*status`. RFC 2812 §2.3.1 allows no `*` in a nick and neither do
    the rules above, so no person's nick can equal it. It is the one
    name with a `*` that a target may be (PRIVMSG, NOTICE, SQUERY,
    WHOIS, WHO, MONITOR, CHATHISTORY, TARGETS); any other is refused
    like an unknown nick. `mimid` is not reserved: it is an ordinary
    nick a person may hold. `WHO *mimid` is the exact nick, not a mask.
- **Hostmask**: `<nick>!<local>@<domain>`, the provider domain from the
  URI. The service's is `*mimid!mimid@<server>`, its user part without
  the `*`, as ZNC's is `*status!znc@znc.in`. WHOIS 311 carries the full
  URI as the real name, and 320 the did:webvh DID if there is one,
  that it was verified, and an `AKA did:key:...` line for each did:key
  name the same log's `alsoKnownAs` publishes, as meshIRCd's 320 does
  (decision mimid-1wgh.97; names only, no MLS authority). The
  domain is shown with every character outside `[A-Za-z0-9.-]` as `_`:
  a user URI reaches the front end from a peer and from the client's
  own line, and Modern says 311's and 314's `<host>` cannot start with
  a `:` or carry a space, which a client would read as the start of the
  trailing parameter. The user URI itself is shown as it is.
- **Nick history and WHOWAS.** A nick is stamped with when it was given,
  and the person record keeps that and the nicks they held before, at
  most `MAX_NICK_HISTORY` (16) of them (bead mimid-1wgh.140.8). WHOWAS
  answers the user who holds a nick now and every user who held it
  before, newest first, with 314/312 pairs and one 369; an unknown nick
  is 406 then 369, and no parameter is 431. A nick changes meaning only
  at a name-store load, when a kept nick is malformed or was taken
  first; the history is what lets an old scrollback line still name
  its user. The history goes with the person record when the user
  forgets them. The one limitation left is a record written before the
  history was kept: its old nick's `from` is absent, and the live
  entry's time is this run's if the record has no `since`.
- **Server name**: `mimid.invalid` by default. It has a dot, so clients
  do not read the prefix as a nick.
- **Channels**: `#` and the room's `room_name`, with characters outside
  `[A-Za-z0-9_.-]` dropped, `CHANNELLEN=64`. A room with no usable
  name gets `#` and the id part of its room URI. A collision gets `-`
  and 4 base32 characters of SHA-256 of the room URI. Non-Latin room
  names come out as ids; that is a known limit.
- **One-to-one rooms** are fixed-membership rooms with `max_users` 2
  (§7.29). The first one with a user is a private query with that
  user's nick, not a channel; a message to or from the other user is a
  PRIVMSG addressed to the other's nick, and PART of the query only
  hides it locally. A second one-to-one room with the same user is a
  channel, named after the nick or its invite's name, because the
  query name is already the first room's (decision mimid-1wgh.199).
  A room that is no longer shown gives its channel name up, except
  that a left room holds its name for a JOIN that asks to go back
  (decision mimid-1wgh.367), and a catalogue room holds one while the
  user is not in it (room-catalogue.md §6.1).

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
| Kick | `KICK #c nick :reason` removes the user (`Store::change_members`, `Agent::remove`; room-policy-04 §8.1.2 `canRemoveParticipant`): off the participant list and their clients out in one Commit, so the nick leaves the channel and only a new invite or the user's own `join` brings them back (decision mimid-1wgh.364). The reason is not sent; MIMI carries none (§7.16). `/msg *mimid remove #c nick` does the same, and `/msg *mimid kick #c nick` is the MIMI kick, `Store::kick` (`canKick`: the user's clients leave; they stay a participant). Decision mimid-1wgh.182. |
| Channel modes | `CHANMODES=b,,,inst`; 324 answers `+nt`, which is true: only members send, and the room policy says who sets the topic (§7.14), with `+s` when the room is not discoverable and `+i` when role 0 lacks `canOpenJoin`, in ASCII order (`+inst`). No 329 (§7.15). 004 lists the same modes with `o`. |
| Room access | `MODE #c ±s±i` is one `Store::set_room_access` Commit; 482 for a role without `canChangeRoomMembershipStyle` (`s`) or `canChangeRoleDefinitions` (`i`). A change by anyone reaches every member's clients as `:<nick> MODE #c <modes>` from the committer (`Room::access_set`). room-catalogue.md §6.1, §7.2; decisions mimid-1wgh.318, mimid-1wgh.343. |
| Catalogue room (not joined) | Holds a channel name as a pending invite does (`Held::Catalogue`, kept in the catalogue room's `ext["irc"]`). `LIST` shows it after the joined channels, from what is stored, marked `[not joined; <how> <date>]`; JOIN of its name is `Store::join_catalogue_room`, an external Commit at once, 473 when refused. room-catalogue.md §6.1; decisions mimid-1wgh.315 to mimid-1wgh.317. |
| Message | PRIVMSG from the sender's hostmask, with `time` (`accepted_at`) and `msgid` (`senderMsgId`). A body with newlines, or longer than one line, is split on line breaks and UTF-8 boundaries; only the first line carries `msgid`. At most 100 lines (`render::MAX_MESSAGE_LINES`), live, edited or from CHATHISTORY, then a NOTICE from the server, `the rest of this message is too long to show here (<n> octets)`: a received text is kept up to 256 KiB (`content::MAX_RECEIVED_TEXT_LEN`; decision mimid-1wgh.381); past it the store keeps the message without its text (`withheld`, its size) and the room gets one notice, which IRC shows as any agent notice. Where tags would leave a line under 200 octets of text (`render::MIN_PIECE_ROOM`), `account`, `+draft/reply`, the trust tag, `time` and `msgid` are left off in that order. Bead mimid-hehk.104. |
| Own message sent elsewhere (JMAP, another IRC connection) | PRIVMSG from the user's own hostmask. Whether every client shows those well without echo-message is *unverified*. |
| Reply | The text addressed `<nick>: ` to the replied-to sender, unless it starts so already, and `+draft/reply=<msgid of the target>` when message-tags is on (§7.26). |
| Edit | A new PRIVMSG from the original sender, text `(edited) <new text>`, with its own msgid and `+draft/reply` naming the first version. |
| Retraction | With `draft/message-redaction`, `REDACT <target> <msgid>` from the sender; anyone else's is `FAIL REDACT REDACT_FORBIDDEN` (mimi-content-10 §9.3). Without the capability, a NOTICE to the channel from the server: `<nick> retracted a message`. With message-tags, `+draft/reply` names it. The text is not repeated, and chathistory leaves a retracted message out for a client with the capability. |
| Reactions | TAGMSG from the reacting user with `+draft/react` and `+draft/reply`, without message-tags an ACTION line; a client's `+draft/react` TAGMSG reacts (§7.27). |
| Notices | A notice about the room: NOTICE to the channel from the server name, with the store's notice text. IRC has a system sender, so the JMAP rule that the account sends them does not apply. A notice of the system Chat (about the account, the agent or a person): NOTICE from `*mimid!mimid@<server>` to the user's nick, live, at connect for what this login has not been shown, and from `CHATHISTORY` target `*mimid` (bead mimid-7n7n.28; decisions mimid-1wgh.217, mimid-1wgh.224). |
| Attachments | Not inlined as files: `*mimid dcc <channel> <msgid> [<n>]` listens on loopback and offers one by DCC SEND, and `xdcc` numbers a room's packs; a client's `DCC SEND` to a channel or contact becomes an attachment, accepted only from this connection's own peer or loopback (bead mimid-hehk.131). `*mimid link <channel> <n>` mints an agent attachment URL, valid 15 minutes and authorized by its own MAC, when the HTTP listener is up (§7.30). |
| Pending invite | `:<inviter> INVITE <nick> #<channel>`, the channel name the room will have, read from the Welcome before joining (§7.13). JOIN of that name accepts it (`Agent::join` through the store); the client then gets JOIN of the same name. Only when the Welcome cannot be read is it `&invite-<number>`, whose JOIN is answered with JOIN and PART of it before the room's JOIN. The `&` channel never exists. |
| Invite someone | `INVITE <nick> #c` is `Store::invite`. A user URI or `user@domain` (for `mimi://domain/u/user`, §7.15) in place of the nick is also taken, since a user never seen has no nick. |

### Text, CTCP and sending

**Peer text is data, with one deliberate exception.** CR and LF are
split or replaced, and NUL is shown as U+2400, so a peer cannot write
lines into the client's stream. A peer's CTCP passes through in a
message body, delimiters and all (Mark, 2026-11-29); the client reads
or refuses it as its own. It cannot get an answer back: an outgoing
CTCP to a user is not sent, so a `VERSION` the client auto-answers
stops at this agent. `DCC` is the one CTCP that does not pass (decision
mimid-1wgh.169): its delimiters are shown as U+2401 on every line of a
body, because acting on one would have the user's client open a TCP
connection to an address the peer chose, with the agent nowhere in it.
A MIMI peer sends a file as an attachment, which this front end offers
over DCC itself from loopback (§7.30). Outside a message body, a
`\x01` in a topic or name is U+2401 (`render::no_ctcp`). Other IRC
formatting codes pass as they are: rendering is the client's job.

From the user, `ACTION` is sent as text starting `/me `, and text from
a peer that starts with `/me ` is shown as ACTION; `DCC SEND` becomes
an attachment of the room (bead mimid-mfl7). Other CTCP to a nick is
answered by the server (`VERSION`) or not sent, and not-sent is said in
a NOTICE from the service naming the query (decision mimid-cr4a), not
silently dropped. A CTCP in a NOTICE is never answered: it is a reply
already, and answering one would loop.

**Sending.** PRIVMSG to a channel or query is `Store::send` with one
`text/plain` part per line; each PRIVMSG is one MIMI message. A
`+draft/reply` tag naming a message of the room sends a reply to the
latest version this connection showed (§7.26). NOTICE to a peer is
sent as a plain message and never answered with an error. TAGMSG with
`+draft/react` or `+draft/unreact` reacts or takes the reaction back
(§7.27). Edits go as the service's `edit <room> <msgid> <text>` of the
user's own messages; REDACT retracts one with
`draft/message-redaction` (§7.36). Attachments go by DCC (§7.30 and
`irc-coverage.md` "DCC and XDCC"); `burn`, `expire` and `call` are
service commands. Invalid UTF-8 from the client is refused with a
NOTICE saying the line was not sent, or `FAIL * INVALID_UTF8` with
`standard-replies` (§7.40). With `echo-message` the sender's connection
gets the same PRIVMSG as the others, with the same `msgid` and `time`,
both from the stored record.

### History and read state

There is no automatic playback on connect (decision S2 kept v1's
choice). `draft/chathistory` serves `Store::history` in hub order, at
most 1000 a page, with `batch`, `draft/event-playback` and
`draft/chathistory-end`; TARGETS lists the rooms shown, leaving a
hidden query out until a message newer than its close (§7.33).
`draft/read-marker` maps MARKREAD to the room's read position and
shows the marker after JOIN and whenever it moves (§7.34). A message
whose lines were written and flushed to at least one connected IRC
client counts as read, which starts burn-on-read and
delete-after-read; a message that arrived while no IRC client was
connected is not read on IRC, since nothing is replayed (§7.22).
`TooOld` tells the user that messages in between are not shown, then
brings every channel up to date from the records.

### Capabilities and commands

The whole offer is the 17 capabilities in `register::CAPS`, listed in
`irc-coverage.md`: a capability is offered only when the agent has the
fact it promises and can send every line the specification requires.
The five that cannot be honoured are `away-notify`, `account-notify`,
`invite-notify`, `chghost` and `labeled-response`; `setname` and
`extended-monitor` stay out for the reason in §7.40, and so do
`soju.im/bouncer-networks`, `soju.im/FILEHOST`, `draft/pre-away` and
`soju.im/no-implicit-names`. ISUPPORT carries what the front end
actually supports, including `CASEMAPPING=ascii`, `CHANTYPES=#&`,
`PREFIX=(o)@`, `CHANMODES=b,,,inst`, `NICKLEN=30`, `CHANNELLEN=64`,
`LINELEN=512`, `UTF8ONLY`, `NETWORK=mimid`, `CHATHISTORY=1000`,
`MSGREFTYPES=timestamp,msgid`, `MONITOR=100`, `CLIENTTAGDENY` and
`draft/ACCOUNTREQUIRED`; `irc-coverage.md` has the full list.

Modern verbs are in three classes, and a verb's class decides its
answer (421 belongs to none: it is for a verb outside Modern
altogether):

1. **Answerable from the agent's own facts.** `ADMIN` answers the
   user's URI, the provider's domain and the user's MIMI address as
   the contact, and nothing about a path, bind address, version or
   peer (decision mimid-1wgh.142); `LUSERS` counts this front end's
   connections, the channels shown and the user's IRC clients, never
   their MLS devices; `LINKS` names this server alone; `WHOWAS`
   answers the nick history (above); `MONITOR` reports reachability,
   not presence: a nick's user has a client in a shared MLS group,
   per connection, at most 100, and nothing is fresher than the last
   sync (decision mimid-1wgh.146). `NAMES` may still list a kicked
   participant while `MONITOR` reports them offline: the two verbs
   answer two questions.
2. **Cannot apply.** `OPER` is 491, and `CONNECT`, `SQUIT`, `KILL`,
   `WALLOPS` and `RESTART` are 481: there is no operator and no server
   link to act on, and the password is not read. `SETNAME` is
   `FAIL SETNAME CANNOT_CHANGE_REALNAME`, because the realname is the
   user URI and MIMI has no operation for a self-chosen display name.
   Refusal comes before parameter counts, so a credential mistyped as
   OPER's password reaches no variable (decision mimid-1wgh.141).
3. **The daemon's own operation.** `REHASH` reads the configuration
   file again and re-reads a certificate from `files` or `local-ca`;
   §7.38 holds the rule for what a running daemon can take.

`REHASH` answers a NOTICE per setting that changed, then 382, or a
NOTICE and no 382 when nothing was read: having sent 382 treats the
one authenticated user as this server's operator, and mimid may not
answer another `REHASH` with 481 (decision mimid-1wgh.145). `RESTART`
stays 481, which Modern itself sanctions for that command.

What IRC has no verb for reaches `/msg *mimid <command>` (the
`*mimid!mimid@<server>` service nick), the raw verb
`MIMID <command>`, `SQUERY *mimid :<command>`, and a CTCP query to the
nick, which is answered in framed CTCP replies (decision
mimid-1wgh.357). The parser and the handlers that mean the same on
both front ends live in `mimid_agent_store::service`, whose table is
the full command list; IRC keeps the rest, and the system Chat takes
the shared ones. The important distinctions are:

- `PART` leaves a room for real; `unplug` removes every device and
  leaves the user a participant, and `leave` does the participant-list
  leave in so many words, because PART cannot tell room-policy-04 §5's
  two ways out apart. `plug` undoes `unplug` on this device only. A
  kicked user comes back by asking: `join <room>`, or JOIN of the
  channel name the catalogue or a left room holds (decision
  mimid-1wgh.364).
- `KICK` and `remove` take the user off the participant list, their
  clients out in one Commit; `kick` is the MIMI kick, which takes the
  clients out and leaves the user a participant (decision
  mimid-1wgh.182).
- `allow` and `deny` are consent; `block` is local. `consent` and
  `contact` take subcommands, because bare `forget`, `block`,
  `request` and `cancel` would mislead. `consent policy` shows the
  account's keyMaterial policy, and `consent policy
  explicit|implicit` sets it through `GetConsentPolicy` /
  `SetConsentPolicy`, which the provider binds to the authenticated
  account; neither names another user. `consents` shows the mode, the
  records with their scope and any pending automatic reciprocal grant,
  and a terminal grant failure is a warning. `contact forget` keeps a
  block (decision mimid-1wgh.251).
- Incoming consent requests, grants and refusals are pull-only: the
  front ends read them through `consents` (IRC and the system Chat) or
  the front-end socket's `Consents` request. There is no
  incoming-request change-feed event and no automatic invite replay
  (decision mimid-1wgh.369). The service command exists on IRC, in the
  JMAP system Chat and over the front-end socket; there is no JMAP
  `Consent/get`, `Consent/query` or `Consent/set` method.
- `decline` refuses a pending invite: the device leaves as `leave` or
  `unplug` does, or, when another device accepted already, only this
  device is removed (decision mimid-1wgh.358; bead mimid-1wgh.138.25).
  The join and the queued proposals are one transaction, so a crash
  cannot leave the device in a room the user refused (bead
  mimid-hehk.157).
- `ban`, `unban` and `role` reach what MODE cannot. A ban's reason
  and expiry are local records, not MIMI fields; `unban` gives the
  "member" role and adds no client. None checks the user's own
  capabilities first: the hub decides each Commit by the room's
  policy, and its refusal is the answer.
- `status` reads the agent's outbox, out-of-sync groups and gaps
  without the agent's lock; `epoch` gives an epoch authenticator for
  out-of-band comparison; `resync` replaces this device's leaf by
  external Commit. `key-packages`, `did-webvh refresh`, `devices` and
  `forget-device` reach the rest of the agent's MLS state.
- `delete-local` forgets this store's room record, while
  `forget-room` forgets the catalogue's entry and `forget-read`
  forgets read positions. `msgid` turns a shown msgid or a trace's
  hex message ID back into the message, or into what the msgid itself
  holds when the record is gone.
- `password add` is IRC's alone: the system Chat refuses it, because
  an answer is a stored notice every client reads, a push carries and
  IRC replays (decision mimid-1wgh.221). Its NOTICE warns that the
  client may log the new secret (decision A5).
- The real-time call verbs are `start-call`, `call-signal`, `rekey`
  and `media-secret` (bead mimid-1wgh.138.13). The first three are
  shared with the system Chat; `media-secret` is IRC's alone for the
  same reason as `password add`, and its NOTICE warns that the client
  may log the line. `start-call` answers with the call's own room URI,
  which the other three take: a call room has no channel and no Chat.
  `call <url>` remains the separate link kind of call.

The full command list, with the shape of every answer, is
`mimid_agent_store::service::VERBS` and `irc-coverage.md` "The service
nick". What a request the agent cannot do looks like to an
out-of-process front end is decision mimid-1wgh.301.

## 5. The daemon

One daemon, one `Store`, any mix of front ends.

```toml
listen = "127.0.0.1:8484"     # HTTP: JMAP, attachment links, the did:webvh
                              # log endpoint and the CA page. Loopback only.

[jmap]                        # optional
enabled = true                # the default

[irc]                         # optional; absent means no IRC
listen = "127.0.0.1:6667"     # any address (decision mimid-1wgh.92)
server_name = "mimid.invalid" # optional
listen_tls = "192.168.1.2:6697" # optional; needs [tls]
```

- With `[jmap] enabled = false` the HTTP listener answers `404` on the
  JMAP paths, after the Host check and the token as for an unknown
  path, and still serves the did:webvh log endpoint, the CA page and
  attachment links. The front-end protocol has its own listeners
  (`[frontend]`, `agent-frontend-protocol.md`).
- `listen` may be left out when JMAP is off and another front end is
  configured; with JMAP on it is required (`ConfigError::NoListen`).
  With JMAP off, no `[irc]` and no `[frontend]` transport the daemon
  refuses to start (`ConfigError::NothingServed`).
- Every listener's address is checked as its boundary requires, and
  unknown keys are refused. The plain JMAP listener is loopback only;
  the plain IRC listener is not.
- The sync loop calls `Store::sync`. A send from either front end wakes
  it, and so does the provider's live stream (§8); the interval is only
  a fallback. KeyPackage top-up, expiry and the store's other loops are
  `mimid_agent_store::runner`'s, shared with embedders.
- The crate map in AGENTS.md is the authority for what each crate may
  do. In particular `mimid-agent-store` holds no front-end types
  outside a record's `ext`, and `mimid-agent-irc` checks no password
  except through the credential table the daemon hands it.

## 6. Open questions for Mark

All the original questions were answered on 2026-11-20 and the body
now follows the answers. Section 7 is the index of those decisions; the
questions and the recommendations they replaced are not repeated here.

## 7. Decisions (index)

Each row is the current end state in one line, with the bead that
holds the reasoning, the alternatives and the test list. Rows 7.7 and
7.8 are kept as their own numbers because older beads cite them; they
are one rule. The few decisions that changed the architecture are
expanded after the table. Later decisions that amended a row are on
the same line.

| Item | Current rule | Bead or decision |
|---|---|---|
| 7.1 | PART leaves the room for real, every device, and only a new invite brings the user back; JOIN of an unknown channel name hosts a new room with that name. A one-to-one room is the exception: PART hides it (§7.29, §7.32). | Mark 2026-11-20; mimid-2vcw |
| 7.2 | IRC v1 had channels only. Lifted: a one-to-one room is a private query (S2, §7.29, §7.32). | client-survey.md S2; mimid-i0id |
| 7.3 | Every nick carries its provider and a hash: `<local>-<label>-<hash>` (§4 "Names"). | mimid-1wgh.285 (2026-12-04) |
| 7.4 | IRC v1 showed no attachments. Lifted: attachment links, DCC and XDCC exist (§7.30). | mimid-1wgh.88; mimid-i0id.9 |
| 7.5 | Invites and consent are IRC's: a pending invite is INVITE, JOIN accepts it, and `allow` / `deny` set consent. The service nick is `*mimid`. The real-time call verbs are `start-call`, `call-signal`, `rekey` and `media-secret` (bead mimid-1wgh.138.13); the first three are shared with the system Chat, and `media-secret` is IRC's alone because a stored answer may not carry a media secret (decision mimid-1wgh.221). | Mark 2026-11-20; mimid-1wgh.224; mimid-1wgh.138.13 |
| 7.6 | IRC v1 had no history or playback. Lifted: `draft/chathistory` serves the store, but there is still no automatic replay on connect (§7.33). | client-survey.md S2; mimid-i0id |
| 7.7 | The old format-1 reader is gone. What remains is that a JMAP object naming a ChatContact the client destroyed renders `UNKNOWN_ID`, with its id kept in `ext["jmap"]`; there is no unknown-user record form. | Mark 2026-11-20; mimid-1vul.11 |
| 7.8 | A ReadPosition may name a Chat the store does not hold, and a Message or ChatBan of a destroyed Chat keeps its room key until the room's local data is deleted (§7.9). Kept as a separate number because older beads cite it. | Mark 2026-11-20 |
| 7.9 | Deleting a Chat deletes its local messages, bans, read positions, pending attachments and blobs, and leaves a room tombstone; other members keep their history (expanded below). | mimid-1vul.9 |
| 7.10 | The store is SQLite, with no conversion from `chat.json` or an older schema; multi-user schema version 16 refuses every older database (expanded below). | Mark 2026-11-20; mimid-vc8m.3 |
| 7.11 | A record without `ext["jmap"]` is rendered into a JMAP object when JMAP starts, so an IRC-only run loses nothing when JMAP is turned on; record-owned fields are re-derived, JMAP-only properties are kept. | mimid-1vul.12; mimid-hehk.153 |
| 7.12 | `JOIN 0` leaves every room the connection shows, as PART does, with a PART line per channel and reason `left every room`. | mimid-1vul.13 |
| 7.13 | A pending invite is shown under the channel name its Welcome names and JOIN of that name accepts it; `&invite-<n>` is the fallback when the Welcome cannot be read, answered JOIN then PART so no dead window is left. | Mark 2026-11-21; mimid-hehk.279 |
| 7.14 | TOPIC is the room's `room_subject`, changed by a Commit the hub checks with `canChangeRoomSubject`; 482 only for a rights problem, and 333 only when the setter and hub time are honestly known. | mimid-uxmf |
| 7.15 | No 329; WHOIS 330 gives the user URI as account; INVITE, `allow` and `deny` also take `user@domain`. | mimid-4sg8 |
| 7.16 | A PART reason cannot cross MIMI, so other members see `no longer in this room`; the leaver's own connections see the reason. An invitee's JOIN is shown at once, when the Commit adds them to MLS. | mimid-zo20 |
| 7.17 | The one database is `<state_dir>/mimid.sqlite`; the earlier `agent.sqlite` name is refused, not renamed. | Mark 2026-11-21 |
| 7.18 | A Message's `received_at` is when this store stored a received message, the hub's acceptance time for this device's own, and when a notice was made; JMAP `receivedAt` renders it. | Mark 2026-11-21 |
| 7.19 | Leaves' proposals and external Commits go in the outbox too, with the exact bytes resent after a crash and no second leaf or duplicate proposals. | Mark 2026-11-21; mimid-1wgh.61 |
| 7.20 | `senderExpiresAt` maps to mimi-content `expires` with `relative` false; every copy is deleted at that time, including the sender's, with a tombstone and its blobs. A create more than a year ahead is refused; a received expiry more than a year past or future is discarded, and one already past at delivery is not stored. | mimid-tu1g |
| 7.21 | A room's `messageExpirySeconds` is local and counts from arrival here; it is set by JMAP or `expire` and is sent nowhere. IRC takes a duration with a required unit (`90s`, `30m`, `12h`, `7d`, `2w`), at most a year, or `off`. | Mark 2026-11-21 |
| 7.22 | Read rules use standard `expires` with `relative` true: `[true, 0]` is burn on read, `[true, N]` delete after read. The receiver's copy only; a `mimid-read-expiry` extension carries the rule only beside a `senderExpiresAt`. A relative expiry over a year is discarded, and a send with `expiresAfterReadSeconds` over a year is refused. Whether 0 means burn is asked of the WG (content issue 93). | mimid-1wgh.84 |
| 7.23 | Expiry deadlines are record fields, not timer state: the expiry loop runs at start, at the next deadline, when a message, read or policy may bring one nearer, and at least every minute; a failed save leaves the record to be deleted again. | Mark 2026-11-21 |
| 7.24 | A call to join is a `session` part, never fetched as an attachment; a safe `https` or `wss` URL becomes a JMAP MessageAction or an IRC ACTION and `call` sends one. Any other scheme is text and is never opened. At most 4 calls a
message, a URL cut to 2048 octets and a description to 256 characters
(INVENTED). | mimid-0p8s |
| 7.25 | IRC v1's limits were lifted by client-survey S2 to S4: one-to-one queries and chathistory, SASL and Web Push are all built. | mimid-i0id; mimid-e13m |
| 7.26 | A reply names a specific message version: the latest the sender saw. All versions' whole IDs are kept, any version resolves on receipt, and IRC uses the latest version this connection showed. | mimid-qqtk.1; mimid-y5or; mimid-1wgh.85 |
| 7.27 | An emoji reaction is kept on its target message, not as a message; an unlike replaces it, a retraction drops them, and a reaction to a message not stored is skipped. A MIMI media reaction is stored as a reply message with its media as attachments, never in the target's `reactions`; a JMAP reply with `replyTo` and at least one attachment is sent as a MIMI media reaction, with `reaction` on its root and every text/media part, while a text-only reply stays an ordinary reply (decision mimid-1wgh.388). IRC uses TAGMSG, or ACTION lines without message-tags; `+draft/unreact` is *unverified* against the IRCv3 react draft, which was not read. At most 64 octets an emoji reaction and 1024 reactions a message (INVENTED). | mimid-qqtk.2; mimid-1wgh.347, .388 |
| 7.28 | Message extensions are kept as received or sent, at most `MAX_KEPT_EXTENSION_LEN` (4096, INVENTED) octets of values and the rest left out with a sync problem; the bridge's `mimid-on-behalf-of` is shown as `name (via sender)` and is never authenticated. | mimid-qqtk.3 |
| 7.29 | A one-to-one room is `fixed_membership` with `max_users` 2; the creator's first Commit adds the other user, PART or Chat destroy hides it locally, and the next message reopens it (expanded below). | mimid-qqtk.4; mimid-1wgh.87, .89; mimid-2vcw |
| 7.30 | An attachment link is `GET /attachment/<blobId>/<expires>/<mac>/<name>` under an HMAC key derived from the local token; its MAC, expiry and a live message naming the blob are its one authorization, with no bearer asked for. Its lifetime is at most `MAX_LINK_LIFETIME` (one day), `DEFAULT_LINK_LIFETIME` one hour (both INVENTED); the IRC `link` command asks 15 minutes. IRC also offers files by DCC and XDCC from loopback. | mimid-qqtk.5; mimid-1wgh.88; mimid-i0id.9 |
| 7.31 | `Store::history` pages a room oldest first in hub order (acceptance time, then local sequence), with edge, message and time points; deleted and expired messages are left out, a retracted one stays emptied. At most `MAX_HISTORY_PAGE` (1000, INVENTED) a page. | mimid-qqtk.6 |
| 7.32 | A one-to-one room is a private query; PRIVMSG to a nick opens one, PART of it only hides it, and a second such room with the same user is a channel because the query name is taken. | mimid-i0id; mimid-2vcw; mimid-1wgh.199 |
| 7.33 | `draft/chathistory` serves BEFORE, AFTER, LATEST, AROUND, BETWEEN and TARGETS from the store, at most 1000 a page; no automatic playback. | mimid-i0id |
| 7.34 | `draft/read-marker` maps the room's read position to a marker and back, and only ever increases it. | mimid-i0id |
| 7.35 | soju.im/webpush is on by default with minimal payloads padded to 1024 octets; the relay sees endpoint, time, urgency, TTL and VAPID key, and a subscription ends with the credential that made it. At most 64 subscriptions a front end, endpoints of 2048 octets, 20 pushes a subscription for one save (INVENTED); `push` and `push drop` list and drop them by a short stable id derived from the stored endpoint, collisions refused as ambiguous. | mimid-i0id; mimid-hehk.118, .254, .255, .326; mimid-1wgh.382 |
| 7.36 | Goguma's `draft/message-redaction` retracts the user's own message; `CLIENTTAGDENY` says which tags are acted on, `multi-prefix` is acknowledged, and `draft/metadata-2` serves `identity` and `display-name`. | mimid-i0id |
| 7.37 | `mimid.sqlite` runs in WAL with `synchronous=FULL`; a writer no longer excludes readers, and `secure_delete`'s overwrite is prompt in the log but eventual in the database file until a checkpoint (expanded below). | mimid-1wgh.134; mimid-604m.4 |
| 7.38 | REHASH applies a setting only when its value lives behind shared mutability the reload can reach: among config keys today only `invites`; every other is reported as needing a restart. It also re-reads a `[tls]` certificate from `files` or `local-ca`, never `acme`. It names changed settings and never their values. | mimid-1wgh.140.4; mimid-1wgh.145; mimid-1wgh.140.9 |
| 7.39 | MONITOR 730/731 means the user has a client in a shared MLS group, not presence; the list is per connection and bounded by 100. SETNAME is refused because the realname is the user URI. | mimid-1wgh.140.5; mimid-1wgh.146 |
| 7.40 | `extended-join`, `account-tag` and `standard-replies` are offered only with every line they require; the five that cannot be honoured are never offered. A hostile user URI gets `*` as account and realname, or no account tag. | mimid-1wgh.140.6; mimid-1wgh.150 |
| 7.41 | `Out::to_wire` enforces the parameter grammar: CR, LF and NUL become spaces in a last parameter and `*` elsewhere, and an echoed name longer than `MAX_ECHO` (`MAX_ACCOUNT`, 96 octets) is `*`. The identity itself is writable by construction: user and host are bounded, 311/314/352 cut their last parameter, and 330 is left out when no safe account exists (bead mimid-1wgh.140.11). | mimid-1wgh.140.11 |
| 7.42 | `blocked` is enforced on receive and sent nowhere; a property this front end does not implement is refused, not stored and shown back as if it worked. The classification test fails when crate-jmap adds a property. | mimid-1wgh.155, .156; mimid-7n7n.23 |

### 7.9 Deleting a chat deletes its local data

A front-end delete is a store delete, so it hides the message or room
in every front end, but it does not touch other members' copies
(draft-atwood-jmap-chat-00 "Destroying a Chat"). `State::remove_room`
(through `Store::forget_room`) takes the room's messages, bans, read
positions and pending attachments, and leaves `Tombstone::Room {key,
uri}`. While the tombstone is kept, a sync makes no record for the
room and drops its events, so an unacknowledged round or a restart
brings nothing back. It is settled after each `Agent::receive`: it
goes once the agent is out of the room or does not know it, goes at
once when the agent is in the room again (a new invite, or a forget
without leave), and stays while the agent is leaving. A one-to-one
room the agent is active in clears it when `open_direct` reopens the
conversation. People first seen in the room are not the room's and
keep their records.

The JMAP destroy leaves the room, destroys the Chat, forgets the room,
destroys the backend's Messages and ChatBans, and saves; then the
store deletes blobs nothing names (`Store::delete_blobs`). Received
attachments go at once; the user's own uploads go only if stored or
sent at least an hour before (RFC 8620 §6), and otherwise wait for the
sweep. The database sets `PRAGMA secure_delete`, so a freed row's text
is overwritten; with WAL that overwrite is eventual in
`mimid.sqlite`, as §7.37 says.

### 7.10 The store in SQLite, with no migration

The store's tables and the agent's share `mimid.sqlite`, one
transaction per save, under a `schema_version (part, version)` table:
the agent's `agent` part, the store's `store` part, and the side
tables' own rows. `Store::save` encodes each record, compares it with
what was last read or written, and writes only the rows that differ.
The database is read whole at start and every record is then held in
memory with its own lookups, so the only indexes are the primary keys.

Nothing is converted. A later schema refuses an older database rather
than migrating it, because nothing runs in production; the multi-user
schema (version 16, `multi-user-agent.md` §2.2) removed the last
conversions. A state directory that holds `state.json`, `mls.sqlite`,
`chat.sqlite` or `agent.sqlite` but no `mimid.sqlite` is refused, not
started beside. `PRAGMA journal_mode = WAL` is set by every connection
(the MLS and state connection, the store, credentials, and push), so
the mode does not depend on which opens first; `busy_timeout` is set
before it. Two writers still serialize, so a save that loses the race
waits up to `BUSY_TIMEOUT` (10 s) and can still fail; what WAL ends is
the exclusion of readers.

### 7.29 One-to-one rooms

A one-to-one room is a room-policy-04 §5 `fixed_membership` room with
`max_users` 2. `HostOptions::direct` makes it `fixed_membership`,
`multi_device`, `persistent_room`, not discoverable and unnamed, with
role 2 "member" for both users holding client add and remove, send,
receive, reply, react and report, but no participant add or remove, no
`canRemoveSelf`, and no metadata or policy capability. Creation is
`CreateRoom` with the creator alone, then the creator's first Commit,
which adds the other user's clients and participant entry and sends
the Welcome; the KeyMaterial request goes through the other provider,
so consent applies. On the other side it is an invite like any other.
Once the first Commit is accepted, the inviter's agent also makes the
room-scoped reciprocal grant (decision mimid-1wgh.369): it is kept in
the outbox's durable obligation until the provider acknowledges the
Consent write, retried with backoff, and never written over an
explicit revoke. A warning is returned with the invite, or reported
as `Event::Problem` when the background flush does it, if the grant
remains pending or fails; `consents` lists the pending obligation and
its last error. Leaving or removing someone does not revoke a grant
already made.
A room whose add failed is abandoned.

The hub enforces §5 (decision mimid-1wgh.89): only the creator, while
alone in the participant list, may add the other users, in a role
with no capability, and `max_users` 2 caps it; no participant-list
entry leaves by leave, removal or operator removal; Remove and
SelfRemove of a user's own clients stay allowed; and the Commit that
specifies a fixed room's participants is refused if another fixed
room this hub hosts has the same set. A hub cannot see other hubs'
rooms, so two opens on two providers can make two; the agent shows
both and `Store::direct_room` picks the oldest.

`Agent::leave` refuses a fixed room unless the user is its only
participant; `Store::leave` maps that to `ActionError::FixedMembership`
so a front end can tell it from a failure. `Agent::remove_own_clients`
is §5's way out: it removes each of the user's clients as a leave
does, without the participant-list update, committed by another
user's client, and withdraws the user's acceptance record. `plug`
rejoins the device that unplugged; `join` is the kicked user's request
to come back by external Commit.

`Room::direct` is read from the policy, not guessed from a name and a
count. `Store::direct_room` finds the active one-to-one room with a
user, and `Store::open_direct` returns it or hosts one, holding the
agent from the look to the host so a concurrent sync cannot make a
second. It also finds a room whose add is queued, one the records do
not have yet, and one hidden by a delete. PART of a direct room and
JMAP Chat destroy hide it locally instead of leaving (option B, bead
mimid-2vcw): the record goes with its messages and a `hiddenRoom`
tombstone keeps sync from making it again, while every device stays
in the room. The next new message with a hub acceptance time later
than every message the record held brings it back as a new record
with that message; `open_direct` brings it back empty. A room the
agent is leaving keeps its tombstone in both places.

### 7.37 WAL and what it costs

With `synchronous=FULL`, every commit syncs the WAL. What it costs is
half of Mark's decision, not a discovery: `secure_delete` zeroes a
freed page, but the zeroed page goes to `mimid.sqlite-wal` while
`mimid.sqlite` keeps the page that carried the old text until a
checkpoint copies the frame back. Between a delete and the next
checkpoint a destroyed chat's text, and an edited message's old body,
is readable in the database file itself. SQLite checkpoints on its
own schedule and when the last connection closes, so a cleanly
stopped daemon leaves nothing; a running or killed one keeps the
text. Nothing checkpoints on the delete path: `wal_checkpoint(TRUNCATE)`
there, with `journal_size_limit = 0`, would hold §7.9 as strictly as
the rollback journal did, one checkpoint per destroy, and Mark took
the fsyncs instead with this weaker guarantee stated.
The log adds `mimid.sqlite-wal` and `mimid.sqlite-shm`, both taking
the database's mode; a log left by a killed daemon is recovered at
the next start, not refused.

### 7.42 Blocking is local, and unimplemented properties are refused

`Person::blocked` is enforced in `sync::store_message`, which returns
before writing anything and counts the message in
`SyncReport::blocked`. It is above the hidden-room reveal, so a
blocked sender cannot bring a hidden room back, edit, react or ring.
The message is still decrypted, applied to the group and
acknowledged: MLS state is not the user's to skip. Room membership
is untouched, because MIMI has no block operation; `consent` is the
cross-provider gate on receiving at all and `ban` is room-scoped and
visible.

A property the front end does not implement must be refused, not
kept and served back as if it worked: `writable` partitions each
served type's `CLIENT_SETTABLE` into implemented, kept for the
client, and refused, and the test fails when crate-jmap adds one
until it is classified. A block is local to this device until the
self room carries it to the user's other devices, where it is
applied by the same store methods; read positions follow only with
`[self_room] share_reads`, and what a device stored before the block
reached it stays.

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
  the agent only to apply the list, mint one and record it. A publish
  that fails settles the minted KeyPackage under the agent
  (`Agent::key_package_not_published`, bead mimid-hehk.176): a refusal
  or a "later" deletes its private keys, and an unanswered publish keeps
  them and its bytes, which the next top-up sends again rather than
  minting another. Before it,
  `Store::retire_expiring_key_packages` destroys through the handle the
  ones that would expire before the next round plus an adder's clock
  skew, so the top-up replaces them in time (bead mimid-hehk.320). The Consent
  records a pending invite is weighed against are cached by the store,
  listed before the sync takes the agent when the `Consent` notice is
  set, and `Store::consents` reads the same cache; each Consent record
  the agent writes sets the notice, so the next read lists the decision.
  An automatic reciprocal grant after an accepted invite is written the
  same way; its durable obligation lives in the agent's state and outbox
  until the Ack (decision mimid-1wgh.369). The service's `consents`
  also reads the account's policy through the handle
  (`GetConsentPolicy`) and lists the agent's pending reciprocal
  obligations. `consent policy [explicit|implicit]` sets the policy
  through the same handle, bound to the authenticated account.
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

Before decision mimid-1wgh.177 the agent followed the provider's JMAP
EventSource and woke the sync for each StateChange. The live stream
replaced that binding and the EventSource, its client and the daemon's
task are gone; §8 is the current mechanism.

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
- **The front-end surfaces.** JMAP VTC starts a call (`VTCCall/set` →
  `Store::start_call`), carries its SDP (`VTCCall/signal` →
  `Store::send_call_signal`), exports the current epoch's secret
  (`VTCCall/exportMediaSecret` → `Store::media_secret`) and rolls a
  consumed epoch (`Store::rekey`; beads mimid-1wgh.114.2, .129). IRC's
  service has explicit `start-call`, `call-signal`, `rekey` and
  `media-secret` verbs for a media stack the user runs elsewhere (bead
  mimid-1wgh.138.13), through `/msg *mimid`, `MIMID`, `SQUERY` and CTCP;
  the system Chat takes all but `media-secret`, whose answer would be a
  stored notice (decision mimid-1wgh.221). None of these is a second
  call path: each calls the `Store` methods above.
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
