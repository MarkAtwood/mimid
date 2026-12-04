# The self room: user-level state shared across a user's own devices

Design note, 2026-12-02, for bead mimid-7n7n.23. Nothing here is built.
Mark approved building phase 1 (§2.1) on 2026-12-03; phase 2 (§2.2)
needs its own approval. The numbered build plan is in the bead's design
field for Mark's approval, and no sub-issue is filed until he gives it.

Mark's direction (2026-12-02): a private "self room" whose only members
are the user's own devices, carrying user-level settings (blocks,
contact names, read positions) as application data, in the manner of
Matrix account data and XMPP PEP private storage.

Sources read:

| Source | Version, sections |
|---|---|
| mimid | main at `b58c7e6f` |
| draft-ietf-mimi-protocol | -07: §3.1, §3.6, §4.2, §4.3.1, §5.4, §6 |
| draft-ietf-mimi-room-policy | -04: §5, §6.6, §7.2, §8.1.1, §8.1.2 |
| draft-ietf-mimi-content | -10: §3.3, §3.4, §4.1, §4.3, §4.4, §5.8, §7.2, §8.2.2 |
| draft-ietf-mimi-arch | -03: §2 (Terminology) |
| draft-ietf-mls-extensions | -11: §4.6, §4.7, §4.8, §5, §6.2, §7.5 |
| docs/design/binary-live-stream.md | §6.3, §6.4, §6.6, §8.1 to §8.4, §8.7 |
| Beads | mimid-7n7n.8 (design), mimid-7n7n.23, mimid-4lp4 and children, mimid-d464, decisions mimid-1wgh.19, .61, .63, .89, .112 |

Matrix account data and XMPP PEP (XEP-0223) are described from memory.
Neither spec is in `~/PROJECT/IETF/specs/`, and this note does not
depend on any detail of them beyond what §9 says.

Values marked INVENTED come from this note, not from any spec.

## 1. Purpose

Each of a user's devices runs its own agent and its own store
(`mimid.sqlite`). Every choice the user makes in a front end lands in
that device's store and nowhere else. mimid-7n7n.8 §2(c) found what this
costs:

- A block set on the laptop does not stop the blocked person's messages
  reaching the phone's store. `Person::blocked` is "Local and one-sided"
  (crates/mimid-agent-store/src/record.rs:738-750), and the check that
  drops a blocked sender's message reads only this device's records
  (crates/mimid-agent-store/src/sync.rs:1295;
  crates/mimid-agent-store/src/state.rs:451-456).
- A contact's name is "set locally" (record.rs:701-703), so the phone and
  the laptop can know the same person by different names.
- Read positions are per device (`Store::set_read_position`,
  crates/mimid-agent-store/src/action.rs:1810-1856). A burn-on-read or
  read-relative message read on the phone stays on the laptop until it
  is read there too (crates/mimid-agent-store/src/expiry.rs:15-22,
  `Store::mark_read` at expiry.rs:421-439).

WhatsApp and Signal both sync this kind of state end to end encrypted
(mimid-7n7n.8 §1). MIMI defines no channel for it. The self room is
mimid's channel: one MLS group per user, holding only that user's
devices, over which each device tells the others what the user changed.

Non-goals: message history on new devices (decision mimid-1wgh.19 stands;
§4.5 explains why a snapshot is not history); key backup; sharing
anything with any other user.

## 2. Inventory: what moves and what stays

The inventory covers every record in record.rs, every user action in
action.rs, and the front-end state that sits next to them.

### 2.1 Shared (phase 1)

| State | Where it is now | Shared key | Merge (§5) |
|---|---|---|---|
| Block | `Person::blocked`, record.rs:738-750; `Store::block_person`, action.rs:1784-1797 | user URI, normalized | LWW register; unblock is the `false` value, kept as a tombstone |
| Contact and its name | `Person` existence and `Person::display_name`, record.rs:696-703; `add_person`, `rename_person`, `forget_person`, action.rs:1747-1803 | user URI, normalized | LWW register; forget is the "absent" value, kept as a tombstone |
| Read position | `ReadPosition`, record.rs:781-797; `set_read_position`, action.rs:1810-1856; `Message::read_at`, record.rs:590-594 | room URI | Maximum by the read message's position in its room; never moves back |

Front ends reach these through existing Store methods: JMAP
`ChatContact/set` calls `rename_person`, `block_person` and
`set_read_position` (crates/mimid-agent-jmap/src/backend.rs:768-780);
IRC's read marker calls `set_read_position`
(crates/mimid-agent-irc/src/markread.rs:128). So neither front end needs
to change to send: the Store methods are where an operation is queued.
Receiving needed one change: the JMAP front end wrote a ChatContact's
`displayName` and `blocked` only when it made the contact, and now
writes them from the record at every change, as it writes `did`
(crates/mimid-agent-jmap/src/project.rs, `CONTACT_PROJECTED`; decision
mimid-1wgh.248 item 10).

The two registers are independent: a block survives forgetting the
contact (decision mimid-1wgh.251). Forget removes the contact and its
name, sends the Contact op alone (`present` false) and never a Block op,
and leaves `block/<user>` as it was, here and on every device that
applies it. With no person record to carry it, the block is kept in
`State::forgotten_blocks` (state.rs; saved as the meta row
`forgottenBlocks`), which `State::is_blocked` reads, so what that user
sends is still dropped, and neither front end shows them as a contact.
A person record made for them again, when they are next seen or added,
is blocked; an explicit unblock, there or from another device, is what
lifts it (readings: decision mimid-1wgh.252). Decision mimid-1wgh.248
item 6, which let a forget clear the block, is overruled.

Read positions name the message by its MIMI MessageId
(mimi-content-10 §3.3; `Message::mimi_id`, record.rs:512-515) and its
hub `accepted_at` (§3.4), never by store key. Store keys are ULIDs that
each store mints for itself (record.rs:3-9), so they mean nothing on
another device. A notice has no MessageId; a read position that ends on
one is sent as the last message before it that has one.

### 2.2 Shared later (phase 2, its own approval)

| State | Where it is now | Why later |
|---|---|---|
| Delete for me | `mark_deleted`, `delete_message`, action.rs:1547-1576 | Keyed by MessageId; easy, but the tombstone set grows with every deleted message, so it needs the GC rule of §5.4 working first |
| Hide a one-to-one room | `hide_room`, action.rs:977; `Tombstone::HiddenRoom`, record.rs:836-845 | Keyed by room URI and `after`; same shape as delete-for-me |
| Pinned SCIDs | `pinned_scids`, crates/mimid-agent-core/src/state.rs:262-266 | Trust-on-first-use pins differ per device today: the phone can first see a contact after an identity change the laptop would flag. Sharing them closes that, but a pin arriving from the self room that disagrees with a local pin is an identity notice, not a merge, and that wants its own decision |
| Mute, pinned messages | JMAP `muted`, `muteUntil`, `pinnedMessageIds`, crates/mimid-agent-jmap/src/writable.rs:149-179, kept in the Chat's `ext["jmap"]` | The store never reads `ext` (record.rs:11-13). Sharing them first means making them store fields that both front ends see |

### 2.3 Per device, and why

| State | Where | Why it stays |
|---|---|---|
| MLS state, journal position, outbox, KeyPackages | mimi-mls store; agent-frontends.md §3 | Bound to this device's keys |
| Credentials: app passwords, the agent token | crates/mimid-agent-store/src/credentials.rs | Secrets of this device's local listeners. Sharing them would let one stolen device log in on every other |
| Room and Message records, notices, kept franks, blobs | record.rs | Each device projects them from MLS. History is not shared (decision mimid-1wgh.19) |
| `Person::did`, `did_changed_at`, `clients` | record.rs:704-735 | Projections of MLS state that each device computes |
| `Room::message_expiry_seconds` | record.rs:142-148 | A local retention policy, "Not sent to anyone". A phone may reasonably keep less than a desktop. Listed in §11 |
| Ban reason and expiry | record.rs:769-774 | The ban itself is room state, already shared through MLS. Its local note is low value. Listed in §11 |
| Invite policy | `InvitePolicy`, sync.rs:140-151; daemon config | Operator configuration of this daemon |
| Consent | `Store::allow`, `deny`, `consents`, action.rs:1872-1905 | Already user-level: the provider keeps it, and every device lists the same records |
| Room acceptance | `SetChatAccepted`, binary-live-stream.md §8.3; decision mimid-1wgh.63 | Already user-level, on the provider |
| Front-end `ext`: IRC nicks and channel names, JMAP ids | record.rs:11-13 | Each front end's projection on each device |

### 2.4 Read positions against burn-on-read

These two interact, and this is the one place where sharing changes a
behaviour the spec describes. mimi-content-10 §4.1 says a relative
`expires` counts from when "the receiving client reads the message", and
§5.8 says the message "is automatically deleted by the receiving
clients". The literal reading is per client, which is what mimid does
now (expiry.rs:15-22).

With read positions shared, a message read on the phone is read on the
laptop too: the laptop's store marks it read at the phone's read time
and the expiry rules delete it on the same deadline. That reads "the
receiving client" as "any client of the receiving user". It is what a
user expects of a view-once or disappearing message: once seen, gone
everywhere.

Decision mimid-1wgh.225 (Mark, 2026-12-03) takes this reading: read on
any of the user's devices starts the clock on all of them. It applies
only between devices that share reads. Read sharing is off by default
(§7.2; decision mimid-1wgh.226), and a device with it off keeps the
per-device reading: a view-once message read elsewhere stays on that
device until it is read there. The question goes to the WG as bead
mimid-1wgh.37.123 (§12).

A read high-water mark can arrive before the messages it covers. The
device keeps it per room, and a message that arrives at or below it is
read on arrival. A burn-on-read message is then deleted before any
front end sees it, which is the intended result.

## 3. The room

### 3.1 Can a room have exactly one user?

Yes. Nothing in room-policy-04 sets a lower bound on participants other
than a role's `minimum_participants_constraint`, which can be 0.
protocol-07 §3.1 shows a room created with its creator as its only
participant and says the creator "ensures via provider-local operations
that Alice's other clients are members of this MLS group". The live
stream's `CreateRoom` requires exactly that starting state: one leaf,
one participant (binary-live-stream.md §8.4 conditions 2 and 4).
`max_users` 1 then keeps it so: "the room MUST NOT have more non-banned
entries in the participant list than that value" (room-policy-04 §5).

### 3.2 `fixed_membership`: no

Decision mimid-1wgh.230 records §3.1 to §3.3.

room-policy-04 §5 says "Only a single fixed-membership room can exist
for any unique set of participants." A fixed-membership self room would
take the only fixed-membership room the set {user} may have. That room
belongs to a user-visible "note to self" chat, which mimid may want and
which another client of the same account may already have made. mimid's
hub enforces the rule only when a Commit gives a room its participants
(crates/mimid-server/src/hub/update.rs:460-490, 768-783; decision
mimid-1wgh.89). A one-user room never has such a Commit, so mimid's own
hub would not notice the conflict, but another hub might.

So the self room is not fixed-membership. Its membership stays fixed
anyway:

- `max_users` 1;
- no role holds `canAddParticipant`, `canOpenJoin`,
  `canJoinIfPreauthorized`, `canUseJoinCode`, `canRemoveSelf` or any
  role-change capability (room-policy-04 §8.1.3: `canChangeUserRole`,
  `canChangeOwnRole`, `canBan`, `canUnban`; decision mimid-1wgh.243).

### 3.3 Policy

`base_room_policy` (room-policy-04 §5):

| Field | Value | Why |
|---|---|---|
| `fixed_membership` | false | §3.2 |
| `parent_dependant` | false | |
| `multi_device` | true | The whole point |
| `max_clients` | none | The provider already limits devices |
| `max_users` | 1 | §3.1 |
| `pseudonyms_allowed` | false | |
| `persistent_room` | true | As every mimid room (crates/mimid-agent-core/src/agent.rs:6090-6100) |
| `discoverable` | false | |

`roles_list` (room-policy-04 §3): role 1 "banned" with no capabilities,
as every mimid room has; role 2 "self" with `canAddOwnClient`,
`canRemoveOwnClient`, `canSendMessage` and `canReceiveMessage`
(§8.1.1, §8.1.2, §8.3). The creator takes role 2.

No `room_metadata`: no name, subject or avatar for the hub to read. No
`franking_agent`: nothing in the room is ever reported. No history
policy component: §4.5 covers new devices.

The shape is close to the one-to-one room's (`direct_base_policy` and
`direct_roles`, agent.rs:6090-6140). It would be a new `HostOptions`
case beside `direct`.

### 3.4 Marker component

A one-user room is not necessarily a self room: a note-to-self chat has
the same shape. The self room carries a GroupContext component that says
what it is:

```
// INVENTED, NOT FROM SPEC: mimid's own component, provisional id in the
// private-use range of mls-extensions-11 §7.5 (decision mimid-1wgh.112
// practice).
struct {
    uint8 version;          // 1
} MimidSelfRoom;
```

Component id **0xF023**, `MIMID_SELF_ROOM`, in the private-use range
0x8000 to 0xFFFF (decision mimid-1wgh.229, which also records the four
conditions below). It is clear of mimid's other private-use ids: 0xF013
(`did_webvh_heads`, crates/mls-didwebvh/src/config.rs:44-51), 0xF020
(`unverified_abusive_messages`) and 0xF021 (`media_keys`)
(crates/mimi-protocol/src/lib.rs:252-270). Nothing outside mimid needs
it, so unlike `media_keys` no draft asks IANA for a value.

It is set once, by the creator, in the GroupContext
(mls-extensions-11 §4.6: "The creator of the group can set an
app_data_dictionary extension in the GroupContext unilaterally"), and
listed in the GroupContext's `app_components`. It never changes, so no
AppDataUpdate ever names it, and the hub, which refuses AppDataUpdates
for components it does not know (decision mimid-1wgh.6.53), never has
to know it.

Because it is in the GroupContext's `app_components`, every LeafNode in
the group must list 0xF023 in its own `app_components`
(mls-extensions-11 §5). Every device joins the self room by external
Commit, never by Welcome (§4.2), so its KeyPackages need not list it,
and peers in other rooms do not learn that the device supports a self
room. mimi-mls gives the creator's and an external joiner's leaf a
per-group list (`Member::create_with_leaf_components`,
`Member::join_external_with_leaf_components`), and OpenMLS keeps it
through later Commits and Update proposals (§11 item 1).

A device takes a room for its self room only if all of these hold:

1. the GroupContext has `MIMID_SELF_ROOM` with a version it knows;
2. the participant list is exactly one entry, its own user URI;
3. `max_users` is 1 and no role holds a capability of the list in §3.2;
4. every leaf's credential names its own user.

A room that fails any of these is an ordinary room, or no room at all.
An operation found anywhere other than the self room is ignored (§6.3).
Under did:webvh a leaf must also carry the device's own SCID to write,
but a leaf that does not leaves the room the self room (§8.1; decision
mimid-1wgh.249).

## 4. Lifecycle

### 4.1 Creating it

A device creates the self room when it has finished a pass of
`Agent::join_own_rooms` (crates/mimid-agent-core/src/agent.rs:2314) in
which no room failed, and it holds no self room afterwards. Requiring a
clean pass keeps a device whose join of the existing self room failed
for a transient reason (pending proposals, decision mimid-1wgh.61 item
4) from making a second one.

Creation is an ordinary `CreateRoom` (binary-live-stream.md §8.4) with a
random room ID (condition 5 requires one), then `SetChatAccepted` true
(§8.3), so that the user's other devices' `join_own_rooms` finds it
(decision mimid-1wgh.63; crates/mimid-agent-core/src/lib.rs:91-100).

The store makes no Room record for the self room. No front end shows it:
it is not a conversation.

Built (bead mimid-7n7n.23.6) in `Agent::join_known_own_rooms`, with
`[self_room] enabled`. The acceptance is recorded by the device's next
pass, as for every room it makes, not right after `CreateRoom`; what
counts as a clean pass, and the rest of the step's readings, are
decision mimid-1wgh.246. With the option off, no room is made or
joined, and a self room the device is already in stays hidden with its
messages dropped (decision mimid-1wgh.245).

### 4.2 Finding it on a new device

Almost nothing new to build. A new device's `join_own_rooms` already
joins every accepted Chat of the account by external Commit (decision
mimid-1wgh.61; protocol-07 §3.6, §5.6). The self room is one of them.
After the join, the device reads the GroupContext, applies §3.4, and
from then on routes that room's messages to the self-state code instead
of the record path.

The one new piece: the external join lists `mimid_self_room` in its
leaf when the GroupInfo's GroupContext requires it (§3.4), since the
device's KeyPackages do not (decision mimid-1wgh.246 item 3). The
routing is mimid-agent-store's `self_state::receive`.

### 4.3 Two self rooms

Two devices that start at the same time on a fresh account can each
create one. A device that finds two takes the one with the smaller room
URI, compared as octets. Every device that is in the other room sends a
full snapshot (§4.5) into the chosen one, then sends
`SetChatAccepted` false and `Unbind` (binary-live-stream.md §8.7) for
the other and deletes its group state. Merging is per entry and
idempotent (§5), and both rooms are on the same hub, so their
`accepted_at` values compare. Every device reaches the same state
whichever room it saw first.

Built (bead mimid-7n7n.23.8) in mimid-agent-store's
`self_state::snapshot` and `Agent::abandon_self_room`. No Commit is sent
to leave the other room: every device leaves it the same way. A device
only in the other room still joins the kept one, an accepted Chat, and
then does the same. The rest of the readings, among them that the
snapshot goes first and the room is left only once the agent's outbox
holds nothing for it, are decision mimid-1wgh.250 item 6.

Two races made the rooms not converge (bead mimid-7n7n.23.16; decision
mimid-1wgh.253). A device's op sent into the other room before it
joined the kept one comes back after the snapshot that folded the
rooms, and so is in no room the other devices read: an entry merged
from a self room that is not the kept one is sent on into the kept one
by a snapshot (`SnapshotWatch::forward`). And the device that folds by
joining the kept room is a new leaf there, yet its own snapshot arrived
first and cancelled the snapshot the others owed it: a snapshot now
cancels only if it holds everything the receiver holds (§4.5).

### 4.4 Losing a device

`Store::forget_device` (action.rs:1972-1986) removes the lost device's
leaves from every room this device shares with it. The self room is one
of them, so a lost phone stops receiving the user's settings as soon as
the Remove is committed. Until then it can still read and write them,
just as it can still read every other room.

### 4.5 A new device's state: snapshots

A device that joins by external Commit cannot read anything sent before
its join epoch. That is MLS's forward secrecy, and decision
mimid-1wgh.19 keeps it. So it needs the current state sent to it.

When a device sees a leaf of its own user added to the self room, it
waits a random delay up to `SNAPSHOT_JITTER` (INVENTED, 30 s; decision
mimid-1wgh.234), then sends a full snapshot unless a snapshot sent after
that join, holding everything this device holds, has already arrived
from another device. Two snapshots do no harm: merging is
idempotent.

A snapshot is not history. It carries the current value of each shared
key and the version that set it (§5), not the messages that set them.

If no other device is online, the new device starts with empty
user-level state and gets the snapshot when one comes online. Until
then it behaves as a device does today. This is the one place where
another device has to be online, and it is the same trade WhatsApp
makes for app-state keys. The alternative, a snapshot kept in the
GroupContext so that any joiner gets it, puts it in plaintext to the
hub (§6.1).

A device whose journal gap exceeds the provider's `messageRetention`
cannot follow the group and rejoins by external Commit
(binary-live-stream.md §6.6). It is then a new device for this purpose,
with one difference covered in §5.4.

Built (bead mimid-7n7n.23.8) in mimid-agent-store's
`self_state::snapshot`, with these readings (decision mimid-1wgh.250):

- A new leaf is an HPKE encryption key, among the self room's leaves
  other than this device's, that the last sync round did not see. That
  covers a join, a rejoin (which keeps the signature key), and any
  Commit by another device that replaces its leaf, the last costing one
  snapshot that changes nothing. The keys and the due time are kept with
  the records, so a device stopped when the leaf came sends when it runs
  again (the second test of §10).
- A snapshot is cut into messages of at most `MAX_OPS_PER_MESSAGE`
  entries and 64 KiB (less under a small `maxMlsObjectSize`); the
  watermark is in the last, and the receiver takes it after that
  message's entries (§5.4).
- Another device's snapshot cancels this device's own due snapshot
  only if it held every entry of this device's table, at the version
  held here, and a watermark at least this device's (decision
  mimid-1wgh.253). One that did not came from a device that lacks
  something, such as a device new in the kept room after two self rooms
  (§4.3).
- A snapshot of several messages is judged on what its messages carried
  together (bead mimid-7n7n.23.17; decision mimid-1wgh.257). Its series
  is one sending leaf's snapshot messages in one self room since the
  last Commit there; a message whose first key is not after the
  series' last starts a new one, since a sender writes in key order.
  The wire marks no last message: the watermark is there only when the
  sender holds one, and nothing says how many follow. So the series is
  judged after each message on what it has carried so far. That is
  enough: every message came after the join, so the new leaf has them
  all, and what is still to come holds only entries this device lacks,
  which its own snapshot would not carry either. An incomplete series
  (the sender stopped, a message was lost, a newer series began)
  cancels nothing unless what came already held the whole table. The
  series is kept in memory: after a restart in the middle of one, the
  rest of it cancels only if it alone holds the table, and otherwise the
  due snapshot, which is kept with the records, is sent.
- A device that rejoined after a gap, or was switched back on, sends no
  snapshot until it has had one: its partial table would stand in for
  the one the others owe it.
- A device switched back on after `[self_room] enabled` was false, that
  dropped self-state messages meanwhile (decision mimid-1wgh.245),
  sends an empty Commit into the self room, which replaces its leaf, so
  the others send it a snapshot.

## 5. Conflict resolution

### 5.1 The clock: the hub's accepted timestamp

Decision mimid-1wgh.232 records §5.1 to §5.3 and the choice of room in
§4.3.

Every operation travels as an application message in the self room. The
hub stamps each one with its `accepted_at` (mimi-content-10 §3.4: "The
accepted timestamp MUST be available to each receiving MIMI client").
The hub is the user's own provider. The version of an operation is the
pair:

```
version = (accepted_at, MessageId)    // compared lexicographically
```

with the MessageId of mimi-content-10 §3.3 (32 octets) breaking any
tie. One hub never stamps two events of a room alike (below), so within
a room a tie does not occur; the tie-break stays so that the order is
total whatever the stamps, for instance after a room moves hubs. Every
device sees the same pair for the same
message, so every device orders operations the same way, whatever order
they arrive in and whether they arrive as operations or inside a
snapshot.

No device clock is used for ordering. A laptop whose clock is an hour
off cannot make its old change win. The cost is that an operation made
offline and sent from the outbox later is dated when the hub accepted
it, not when the user made it. A rename made on a plane overrides one
made on the ground in the meantime. Signal and WhatsApp have the same
behaviour.

The provider orders the operations and could choose which of two
concurrent changes wins. It cannot forge or alter one, and it can
already drop any message. §8.2 covers what a dishonest provider can do.

That `accepted_at` strictly increases within a room is a property of
the hub, not of the merge: the merge compares versions as given. The
hub stamps each event with the later of its clock and one millisecond
after the room's last stamp (decision mimid-1wgh.244, reading B), so
the stamps keep hub order across a wall-clock step (bug mimid-7n7n.35)
and two events in the same millisecond still get different stamps. A
room taking more than one event a millisecond runs ahead of the wall
clock until it slows. The room's last stamp is stored with the room and
survives a restart and retention (§11 item 2).

### 5.2 Registers

| Key | Value | Rule |
|---|---|---|
| `block/<user URI>` | bool | Last writer wins. Unblocking writes `false`; the entry is not deleted |
| `contact/<user URI>` | absent, or present with optional display name | Last writer wins. Forgetting writes "absent"; the entry is not deleted |
| `read/<room URI>` | (message `accepted_at`, MessageId, read time) | Maximum by (`accepted_at`, MessageId) of the read message. The read time travels with it and is not compared |

User URIs are compared normalized, as `State::is_blocked` already does
(state.rs:451-456).

`false` and "absent" are the tombstones. They exist so that a snapshot
holding an older `true` cannot bring a block back. The read register
never moves back. A user who moves a read marker backwards on one device
moves it there only. Marking a message unread is not something the
store does today, and a burn-on-read message cannot be unread anyway.

### 5.3 Applying

- A user action (`block_person`, `rename_person`, `add_person`,
  `forget_person`, `set_read_position`) changes the local record at
  once, as now, and queues an operation in the outbox (agent-frontends.md
  §3 step 10). When the operation comes back from the hub, its version
  is recorded against the key.
- A received operation or snapshot entry is applied only if its version
  is newer than the one recorded for its key. Applying calls the same
  state changes as a user action but queues nothing, so nothing echoes
  back. The change feed gets the usual `PersonAdded`, `PersonChanged`,
  `PersonForgotten`, `ReadPositionMoved`, `MessageExpired`, so front
  ends update as if the user had acted here.
- A block or contact for a user with no Person record makes one, except
  a block for a user already blocked with the contact forgotten, which
  has nothing to make. An unblock for such a user lifts the kept block
  (§2.1; decision mimid-1wgh.251). A forget applied keeps the block, as
  a local one does.
- A block applies to messages processed after it. The provider delivers
  one stream for all the account's rooms, in the order it stored them
  (binary-live-stream.md §6.3). So every device processes a block op at
  the same point relative to other rooms' messages, and drops the same
  later messages. Messages it stored earlier stay, as `block_person`
  says now (action.rs:1776-1782).
- A read high-water mark moves every local `ReadPosition` of the room
  that is behind it forward and marks messages up to it read, at the
  carried read time. Messages not yet stored are read on arrival (§2.4).

Built in step 7 (bead mimid-7n7n.23.7): the queue is
crates/mimid-agent-store/src/self_state/queue.rs, the applying
self_state/apply.rs, and the read on arrival is in sync.rs's
`store_message`. Decision mimid-1wgh.248 records the readings this
section leaves open: an op only for a change that changed something,
the queue kept with the records and sent after each sync round's
delivery, and read ops neither sent nor merged until `share_reads`
(step 9). Its reading of a forgotten person's block (item 6) is
overruled by decision mimid-1wgh.251 (§2.1), built in bead
mimid-7n7n.23.13.

### 5.4 Tombstone retention

Tombstones are kept. Their number is bounded by the number of users the
user ever blocked or named, plus one read register per room, and each is
small. `MAX_SELF_STATE_ENTRIES` (INVENTED, 100 000; decision
mimid-1wgh.233) caps the total; past it, the oldest tombstones go
first. If every entry is live (blocks, contacts with names, read
registers, unknown entries), a new key is refused and the state kept;
changes to kept keys still apply (decision mimid-1wgh.242). The user is
told by one account-level notice in the system Chat, kept once however
many keys are refused (decision mimid-1wgh.247).

An evicted tombstone would let an older `true` for its key, from
another device's snapshot or a replayed op, apply again. So the device
keeps an eviction watermark: the highest version among the tombstones
it has evicted (decision mimid-1wgh.239). An incoming op or snapshot
entry for a block or contact key that has no entry, at or below the
watermark, is ignored. Read registers and unknown entries are never
evicted, so the watermark does not apply to them (decision
mimid-1wgh.242). The watermark is kept in the store's database beside
the registers, in the one-row `self_state_watermark` table
(crates/mimid-agent-store/src/db.rs), and can travel in a snapshot
(§6.2; decision mimid-1wgh.241). Taking it while the same snapshot's
other messages are still arriving would drop live entries at or below
it, so a snapshot carries it in its last message only, and the receiver
takes it, as the greater of its own and the sender's, once that
message's entries are merged (decision mimid-1wgh.250 item 4).

A device rejoining after a gap longer than `messageRetention` (§4.5)
may still hold entries whose tombstones were dropped elsewhere. It
discards its own entries older than `TOMBSTONE_HORIZON` (INVENTED,
`messageRetention` plus 7 days; decision mimid-1wgh.233) instead of
sending them, and takes the next snapshot. Without that rule, a forgotten contact could come back
from an old laptop. The discard also clears the watermark. The device
then takes the discarded live entries back from that snapshot, and a
watermark kept from before would make it ignore exactly those (decision
mimid-1wgh.242). Where the provider announces no `messageRetention`, it
keeps every message, no gap forces a rejoin, and nothing is discarded
(§11 item 7).

The merge and its table are crates/mimid-agent-store/src/self_state/merge.rs.
Each register keeps the maximum of a total order, so that one version
carrying two values, which only a faulty device sends, still converges:
for block and contact, the version, then the value; for a read
register, the read message's position, then the earliest read time,
then the version. Of several ops for one key in one Ops message, the
last is the one merged (decision mimid-1wgh.242).

### 5.5 Unknown entries

A snapshot entry or operation of a kind this version does not know is
kept, versioned like the rest, and sent again in this device's
snapshots, unchanged (AGENTS.md: unknown fields round-trip unchanged).
An older device therefore does not erase a newer device's phase-2
state. Its key is its exact bytes, and it keeps the newest version that
carried them (decision mimid-1wgh.242).

## 6. Encoding

### 6.1 Why not app data in the GroupContext

mls-extensions-11 §4.7 makes AppDataUpdate the way to keep shared
application state in an MLS group. It is the closest thing MLS has to
"account data", and a joiner gets GroupContext state for free. It does
not fit here:

- In MIMI, room-state changes are AppDataUpdate proposals "transmitted
  inside an MLS PublicMessage object" (protocol-07 §4.2), and the hub
  keeps the GroupContext so that it can authorize them (§4.3.1). A block
  list kept there is plaintext to the provider, which is what this
  design exists to avoid.
- "An AppDataUpdate proposal is invalid if its component_id references a
  component that is not known to the application" (§4.7). The hub is a
  party to every Commit, so it must know the component and its update
  logic. mimid's hub refuses components it does not know (decision
  mimid-1wgh.6.53).
- Every change becomes a Commit and an epoch, and the whole state rides
  in every GroupInfo. §4.7 itself warns against large data there.

Encrypting the value under an exporter secret does not rescue it: the
exporter changes every epoch, and a device joining by external Commit
has only the epochs from its join on.

The marker of §3.4 is in the GroupContext precisely because the hub may
see it: it says only what the room's shape already says.

### 6.2 Ordinary application messages

Operations and snapshots are ordinary application messages: an MLS
PrivateMessage, submitted with `Send` (binary-live-stream.md §8.6;
protocol-07 §5.4). The hub sees only that a message was sent, when, by
which leaf, and how large it is.

The content is a mimi-content-10 message (§3.5) whose body is a single
part (§4.4):

- disposition `unspecified` (0) (§8.2.2);
- language empty;
- `contentType` `application/vnd.mimid.self-state+cbor`, a proprietary
  media type, as §7.2 allows for same-vendor clients (INVENTED, NOT FROM
  SPEC; not registered; decision mimid-1wgh.231);
- `expires` null, `inReplyTo` null, no topic.

Using the mimi-content container gives each operation a MessageId
(§3.3), which §5.1 needs, and lets it go through the existing
`send_content` path (crates/mimid-agent-core/src/agent.rs:3383) and the
outbox unchanged.

The payload, in CDDL. All INVENTED, NOT FROM SPEC (decision
mimid-1wgh.231):

```cddl
SelfState = [
  version: 1,
  body: Ops / Snapshot,
]

Ops = [0, [+ Op]]                     ; versioned by the carrying message

Snapshot = [1, [+ VersionedEntry],    ; any subset is a valid snapshot
            ? watermark: Version]     ; decision mimid-1wgh.241

Version = [accepted_at: uint, message_id: bstr .size 32]

VersionedEntry = [
  accepted_at: uint,                  ; version of the op that set it
  message_id: bstr .size 32,
  entry: Op,
]

Op = Block / Contact / Read / UnknownOp

Block   = [0, user: tstr, blocked: bool]
Contact = [1, user: tstr, present: bool, name: tstr / null]
Read    = [2, room: tstr, accepted_at: uint,
           message_id: bstr .size 32, read_at: uint]
UnknownOp = [uint .gt 2, * any]       ; kept and sent back (§5.5)
```

Because a snapshot is a set of independent entries, a snapshot larger
than the live stream's `maxMlsObjectSize` (binary-live-stream.md §3.5)
goes in as many messages as it needs, and each one merges on its own.
Nothing on the wire marks a snapshot's last message or names its
series; a receiver that judges a series as a whole reads it from the
sender's leaf and the key order (§4.5; decision mimid-1wgh.257).

Decoding follows AGENTS.md: deterministic CBOR as mimi-content-10 §6.1
requires, no trailing bytes, user and room URIs parsed as URIs, and named
limits enforced at parse time. The limits below are all INVENTED
(decision mimid-1wgh.231):
`MAX_SELF_STATE_MESSAGE_BYTES` (256 KiB), `MAX_OPS_PER_MESSAGE` (1024),
`MAX_DISPLAY_NAME_BYTES` (256), and `MAX_SELF_STATE_ENTRIES` (§5.4). A message that
fails to decode is dropped whole, logged by kind and not by content, and
changes nothing.

The codec (crates/mimid-agent-store/src/self_state/codec.rs) settles
what the CDDL leaves open, in decision mimid-1wgh.240: URIs at most
`MAX_SELF_STATE_URI_BYTES` (8000, decision mimid-1wgh.206's user URI
limit) and RFC 3986 `URI`s, not normalized; an `UnknownOp` nested at
most `MAX_UNKNOWN_OP_DEPTH` (8) levels deep and deterministically
encoded throughout; `MAX_OPS_PER_MESSAGE` bounding a snapshot's entries
too; and a `Contact` with `present` false carrying a null name only.
The snapshot's optional `watermark` is the eviction watermark of
decision mimid-1wgh.239 (§5.4), placed by decision mimid-1wgh.241, and
sent in a snapshot's last message (decision mimid-1wgh.250 item 4).

### 6.3 Where operations are accepted

Only from the room §3.4 recognizes, only from a leaf that names the
user, and under did:webvh only from a leaf that carries this device's
SCID (§8.1). The same body in any other room is an ordinary message
whose body this device cannot render, and the store skips it as it
skips any message with neither text nor attachments
(crates/mimid-agent-jmap/src/lib.rs:255-259). A peer who sends one in a
shared room changes nothing.

## 7. What the hub and the provider learn

### 7.1 Who sees what

The hub is the user's own provider: `CreateRoom` hosts the room there
(binary-live-stream.md §8.4), and no other user is ever in it. No other
provider is involved at all.

The provider learns:

- that the user has a room of one user, with the 0xF023 marker, so that
  it is a mimid self room;
- which of the user's clients are leaves, which it knows already
  (binary-live-stream.md §10);
- the time, sending leaf and size of every operation and snapshot.

It does not learn what any operation says: whom the user blocked or
named, or which room was read.

For comparison: Matrix account data (`m.ignored_user_list`, `m.direct`,
`m.fully_read`) and XMPP private PEP nodes are stored in plaintext on
the user's server. WhatsApp's app-state patches and Signal's storage
service records are encrypted. The self room is in the second class.

### 7.2 Read positions leak when the user reads

Timing is the real exposure. Today the provider learns nothing about
when the user reads: mimid sends no read receipts
(crates/mimid-agent-jmap/src/lib.rs:255-259). With read sharing, each
read sends a message. A read that follows a message in a busy room by a
second tells the provider which room was read.

Decision mimid-1wgh.226 (Mark, 2026-12-03): read sharing is off by
default, so a user who does nothing keeps today's exposure. For a user
who turns it on, the build plan has these mitigations:

- **Coalesce.** Read operations wait `READ_SYNC_DELAY` (INVENTED, 120
  s; decision mimid-1wgh.235) after the last read and go as one
  message covering every room read. Blocks and names go at once: they are rare and the user expects
  them to take effect.
- **Pad.** Every self-state message is padded to a fixed size bucket,
  so a read of one room and of ten look alike. MLS PrivateMessage has a
  padding field (RFC 9420 §6.3.1). `SELF_STATE_PAD_BUCKET` is 2048
  octets (decision mimid-1wgh.236, Mark).
- **On only when asked.** A daemon option (INVENTED, `[self_room]
  share_reads`, default false; decision mimid-1wgh.226) makes this device
  send and apply read operations. Blocks and names sync whatever it
  says. The option's description and the docs say what the default
  costs: decision mimid-1wgh.225 does not apply, and a view-once message
  read on one device stays on the others until read there.

What is left with sharing on: the provider learns that the user read
something in roughly the last two minutes.

Built (bead mimid-7n7n.23.9), with the readings of decision
mimid-1wgh.254:

- **The option.** `[self_room] share_reads` in mimid-agent's
  configuration, handed to the store (`Store::set_share_reads`). Off,
  a read queues nothing; a read op or snapshot read entry received is
  left out before the merge; a read op handed to the store directly is
  merged but not applied; no snapshot carries a read entry; and a read
  mark merged while it was on reads no later arrival. Blocks and names
  are unaffected. A device with it off beside one with it on shares in
  neither direction for reads.
- **Coalescing** (mimid-agent-store `self_state::read_timer`). A read
  is held, the latest per room, with the records (meta row
  `pendingReads`), and every read moves the deadline to
  `READ_SYNC_DELAY` after it. The first sync round past the deadline
  puts every held read into the self-state queue as one Ops message,
  cut further only past `MAX_OPS_PER_MESSAGE` rooms or the snapshot
  budget. The runner's sync loop wakes at the deadline
  (`Store::read_sync_wait`). A read made while the device has no self
  room, or with `enabled` off, is dropped, as a block is.
- **Padding.** OpenMLS pads per group: its `padding_size` (the join
  config's, which `MlsGroup::set_configuration` changes on a group and
  stores with it) makes `PrivateMessageContent` plus the AEAD tag a
  multiple of that many octets with zero `padding`, the RFC's field.
  mimi-mls exposes it as `Member::set_padding`. The agent sets it to
  `SELF_STATE_PAD_BUCKET` on the self room's group before each
  encryption there, and to 0 on every other group (a no-op once set), so
  only the self room is padded. Commits and proposals go as
  PublicMessages under the groups' mixed wire format policy and are not
  padded; nothing here needs them to be. The bucket covers the
  encrypted content only: the clear header (group ID, epoch, sender data)
  is the same size for every message of a room. Measured in
  crates/mimid-agent-store/tests/self_state_reads.rs: a one-room read
  (106 octets of self state), a ten-room read (1015 octets) and a
  contact each reach the hub as a 2119-octet FanoutMessage, a
  2048-octet ciphertext.
- **Under `maxMlsObjectSize`** (RFC 9420 §15.1 SHOULD). The snapshot
  budget leaves `SNAPSHOT_FRAMING_ALLOWANCE` and `SELF_STATE_PAD_BUCKET`
  under the provider's limit, so a snapshot or read message that padding
  would take past it is cut into smaller ones instead. Only a provider
  limit under about 6 KiB, where the budget falls to its floor, can
  still be passed.

## 8. Credentials

### 8.1 did:webvh

Under did:webvh, each of the user's devices holds a credential whose
DID log authorizes its key (mimid-7n7n.8 §1; mls-didwebvh's group
rules). In the self room, a device requires every leaf to present a
did_webvh credential with its own SCID
(`Agent::did_webvh_scid`, crates/mimid-agent-core/src/agent.rs:1077-1079).
A leaf that does not (a BasicCredential leaf naming the user, or another
SCID) may not write: operations from it are ignored, and the device
raises the downgrade notice it already raises for a contact, naming the
user's own account.

Built (bead mimid-7n7n.23.10; decision mimid-1wgh.249, which reconciles
this section with decision mimid-1wgh.243 item 5). Such a leaf does not
make the room fail §3.4: the room stays the self room, hidden, and keeps
taking operations from the user's other leaves. Had it failed §3.4, the
room would have become an ordinary room while the leaf was there: the
store would have made a Room record of it, which front ends show and
which stays after the leaf leaves, and this device's next clean pass
would have made a second self room (§4.1), all at the provider's word.
`mimid_agent_core::self_room::leaf_may_write` is the rule, applied to
the sender's binding when the message was decrypted
(crates/mimid-agent-store/src/self_state/receive.rs). The notice is its
own kind, `NoticeKind::OwnIdentityChanged`, once per device and SCID, in
the system Chat (crates/mimid-agent-store/src/self_state/own_leaves.rs),
so that front ends do not offer to accept the user's own identity as
they do a contact's. Removing it is the user's, with `forget-device`,
which the notice names.

While such a leaf is in the room, the device also sends nothing there
(Mark 2026-12-03, decision mimid-1wgh.249 A; bead mimid-7n7n.23.14), so
the leaf reads none of the device's changes made meanwhile. The user's
changes stay queued in `State::self_state_queue` (§6.2), and a snapshot
that falls due (§4.5) stays due; both go at the first sync round after
the leaf has left or presents the device's SCID. One check,
`Store::self_room_paused`
(crates/mimid-agent-store/src/self_state/own_leaves.rs), is asked by
both sends, and a held snapshot does not wake the sync loop. The notice
says that syncing to the account's other devices is paused until the
device is removed. Receiving does not change: the other devices'
operations are still merged, the leaf's still ignored. Cost: while the
leaf stays, the user's devices drift apart, and the queue grows by one
message per change, with no bound but the user's own actions. What the
leaf read before it was noticed, and every other room the user is in,
it still reads.

The `did_webvh_heads` group rules (bead mimid-4lp4.3) apply to the self
room as to any room. A device whose key the user's DID log revokes is
removed by them, and with it its access to the settings.

### 8.2 BasicCredential

Under BasicCredential, the provider vouches for the user URI and can
mint a leaf for its own user and add it by external Commit
(`canAddOwnClient`; mimid-7n7n.8 §2(b); bead mimid-7yn7.4). A "ghost
device" in the self room could read the user's block list and contact
names and write to them: unblock someone, rename a contact to
impersonate another.

The capability is not new. A ghost device can join every room the user
is in and read everything. What is new is that it can change the user's
settings rather than only read. The mitigation is to make every new leaf
in the self room visible: each device raises a notice when a leaf of
its own user joins the self room, with the device count, which a
device the user did not add makes stand out. That notice serves both
credentials; under did:webvh it is informational.

Built (bead mimid-7n7n.23.10; decision mimid-1wgh.249) as the
identity-trust new-device notice (`NoticeKind::NewDevice`, decision
mimid-1wgh.209), which every new device of the user's own already
raises, once per device, in whichever of the user's rooms it is first
seen. For the user's own it now carries `devices`, how many devices of
the user's are leaves of the rooms this device is in, this one
included, and its text ends with the count.

### 8.3 Per-device BasicCredential identities

Bead mimid-4lp4.1 (open, deferred) would give each device a distinct
BasicCredential identity that still names its user. §3.4 item 4 then
compares the user a leaf names, not the raw identity, as every other
check will have to.

Built (bead mimid-7n7n.23.10): recognition compares the user a leaf's
credential names (`mimi_mls::member::Leaf::identity`, a did_webvh
leaf's user URI or a BasicCredential's identity), byte for byte
(decision mimid-1wgh.243 item 4). Until mimid-4lp4.1 says how a
per-device identity names its user, that is the identity itself.

## 9. Migration

Decision mimid-1wgh.238 records this section's rules, and decision
mimid-1wgh.237 the switch.

Existing devices each hold their own state. A device that joins or
creates its first self room sends a snapshot of what it holds, but only
the positive entries: blocks that are `true`, contacts that exist (with
their names), and read positions. "Never blocked" is not written as
`false`, so it cannot undo a block made on another device.

These first entries have no version from a hub, so they go as
operations (§6.2 `Ops`), not as a snapshot, and take the version of
their carrying message. The result:

- blocks: the union of every device's blocks;
- read positions: the furthest read on any device;
- contact names: where two devices named the same contact differently,
  the last device to migrate wins. The device whose name lost raises a
  notice saying which name replaced which, once.

Until the build is switched on (`[self_room] enabled`, INVENTED,
default false until the plan's last step), nothing changes for anyone.
Mark chose (decision mimid-1wgh.237, A) that it defaults to true once
step 12's acceptance passes; step 11 leaves it false.

**Built** (bead mimid-7n7n.23.11; `mimid-agent-store`'s
`self_state::migrate`). Decision mimid-1wgh.255 records the readings
below, mimid-1wgh.256 the notice; neither is reviewed by Mark.

- What goes: a `Block` true for every blocked person and for every user
  whose block outlived a forget (`State::forgotten_blocks`, decision
  mimid-1wgh.251), so a user blocked and then forgotten on one device is
  blocked on all; a `Contact` present for each person record that has a
  display name, with it; with `share_reads`, each room's furthest read.
  A person record without a name is not sent: records are made for
  every sender seen, and a nameless `Contact` from the last device would
  erase the name another device gave.
- When: at the first sync round with `[self_room] enabled` and a self
  room, made, joined, or switched on in, right after the own-rooms pass
  and before that round applies anything received. The ops are queued
  then and sent in the same round; the queue and the "done" mark are
  written by the round's one save, so a device migrates once.
- Against snapshots (§4.5): regardless of them. The ops are read from
  the records before anything from the self room is merged, so a
  snapshot's tombstones cannot remove a positive entry before it is
  sent, and their version is newer than any entry the snapshot holds,
  so they win whichever the hub orders first. Waiting for a snapshot
  first would lose exactly those entries, and wait for ever with no
  other device online. They are Ops and answer or cancel no snapshot.
  If the hub takes another device's snapshot first, its older entries
  show here until this device's own echo comes, except an unblock
  (next item).
- A block not yet echoed holds (bead mimid-7n7n.23.18, decision
  mimid-1wgh.258, not reviewed by Mark). While this device has a
  `Block` true for a user in its queue, or sent and not yet back from
  the self room, an entry from another device that would unblock that
  user (an `Ops` unblock or a snapshot's tombstone) is merged into the
  table but not applied: the record stays blocked and a message from
  that user is dropped. The hub took that entry before this device's
  block, so the block wins the register when its echo is merged, and
  record and register agree again. This covers every queued block, not
  only migration's: an ordinary block made just before another device's
  older unblock arrives has the same window. The wait ends at the echo,
  at the hub's refusal (`Event::Unsent`), or when the device itself
  sends an unblock; a block whose echo never comes (the device left the
  self room first) keeps holding that user's unblocks back until the
  user unblocks them here.
- The notice: account-level, in the system Chat (`NoticeKind::NameReplaced`).
  A device keeps each name it migrated and its migration messages'
  MessageIds until its own echo is merged; the first later contact
  entry for that user from another device then decides, and the name is
  dropped either way. A different name, while the record still shows the
  migrated one, raises the notice. A name that only arrived, with no
  name of this device's before it, raises none; a snapshot or a replay
  carrying the winner again is stale in the merge and raises none.

## 10. Test plan

All offline, as AGENTS.md requires.

**Codec** (fixture direction: decode, compare, re-encode, byte-identical):

- fixtures hand-written in CBOR diagnostic notation with the hex and
  byte-by-byte comments, and the same values encoded by Python `cbor2`
  as an independent encoder, committed with a `PROVENANCE` file;
- hostile input: each limit at and past its value, a non-deterministic
  encoding, trailing bytes, an unknown version, invalid UTF-8, null bytes
  and bidi or zero-width characters in names and URIs, nesting deep
  inside an `UnknownOp`;
- an unknown op kind survives decode, merge and re-encode unchanged.

**Merge** (property tests):

- any permutation and any duplication of a set of operations and
  snapshot chunks gives the same state;
- a `false` with a newer version beats a `true` in a snapshot;
- a read register never moves backwards;
- §4.3: two rooms' operations merged in either order agree.

**Agent and store, end to end through mimid-server** (as
crates/mimid-agent-core/tests/own_devices.rs and
crates/mimid-agent/tests/blocked.rs, disappearing.rs do):

- block on device A, then a message from the blocked person: B does not
  store it; unblock on A, B stores the next one;
- rename on A shows on B's JMAP `ChatContact` and IRC nick;
- with `share_reads` true on both: a burn-on-read message read on A is
  deleted on B; one read on A before B received it never reaches B's
  front ends;
- with `share_reads` at its default (false) on B: the same message read
  on A stays on B until read there, and A sends no read operation if its
  own `share_reads` is false;
- with `share_reads` true, reads within `READ_SYNC_DELAY` go as one
  message, and a read of one room and a read of ten are the same size
  on the wire (built: crates/mimid-agent-store/tests/self_state_reads.rs);
- a new device C joins while A is online and gets the snapshot; C joins
  while A is offline and gets it when A returns;
- two devices create self rooms at once and converge on one;
- `forget_device` takes a device out of the self room;
- did:webvh: a BasicCredential leaf naming the user in the self room has
  its operations ignored and raises the notice;
- BasicCredential: a new leaf in the self room raises the notice;
- an operation sent in an ordinary room changes nothing;
- a room of one user without the marker (note to self) is not taken for
  the self room, and one with the marker but a second participant is
  not either;
- migration: two devices with disjoint blocks end with the union;
- with `enabled` false, the existing per-device tests pass unchanged.

**Authorization**, one wrong-identity test per check: the hub refuses
adding another user to the self room (`max_users` 1); the agent ignores
an operation from a leaf §3.4 item 4 rejects.

**Logs**: a canary test that blocked URIs and display names from
self-state operations never reach `tracing` output (AGENTS.md: secrets
never reach logs; these are personal data of the same kind).

## 11. Uncertainties

1. **OpenMLS and per-group leaf capabilities.** Settled: possible
   without an OpenMLS change (bead mimid-7n7n.23.1). mimi-mls's
   `Member::create_with_leaf_components` and
   `Member::join_external_with_leaf_components` list extra components in
   that group's leaf only, beside the identity-wide
   `leaf_components()`. Later leaves keep the list because OpenMLS 0.9.2
   (the patched rev in Cargo.toml) builds a member's UpdatePath leaf and its Update
   proposal leaf from the current leaf's capabilities and extensions
   whenever `LeafNodeParameters` leaves them unset
   (`compute_path.rs`, `LeafNode::update`), and mimi-mls sets only the
   credential there. crates/mimi-mls/tests/member_group_leaf_components.rs
   shows creation, an external join, an empty Commit, an Update proposal
   another device commits, and a Commit carrying a newer `did_webvh`
   credential all keeping 0xF023, with neither kind of KeyPackage
   listing it; crates/mimid-server/tests/hub_unknown_component.rs shows
   the hub hosting such a room and accepting the external join. A device
   added by Welcome would still need 0xF023 in its KeyPackage, which is
   why §4.2 joins by external Commit only.
2. **The hub's clock.** Settled (bug mimid-7n7n.35; decision
   mimid-1wgh.244, Mark chose B): `accepted_at` strictly increases
   within a room. The hub stamps an event with the later of its clock
   and one millisecond after the room's last stamp, kept in
   `room.last_accepted_at`, so no two events of a room share a stamp.
   The MessageId tie-break stays for safety.
3. **Read sharing by default.** Settled: off by default (decision
   mimid-1wgh.226; §7.2).
4. **"Receiving client" in content-10 §4.1.** Settled: read on any of
   the user's devices counts for all of them that share reads (decision
   mimid-1wgh.225; §2.4). The WG question is bead mimid-1wgh.37.123.
5. **Another vendor's client on the same account** lists the self room
   among its Chats and cannot render it. mimid's own front ends hide
   it; another client may show an empty conversation.
6. **Retention policy, ban notes, mute, pinned messages** (§2.2, §2.3)
   could be user-level. Left per device or for phase 2 on purpose.
7. **Tombstone horizon** (§5.4) is tied to `messageRetention`, which a
   provider sets. A provider that never deletes makes the horizon
   unbounded.
8. **Snapshots need another device online** (§4.5). A user with one
   device that is replaced gets nothing on the new one. Fixing that
   needs a backup key the user holds, which is out of scope here.
9. **A note-to-self room** that mimid may build later must not be
   fixed-membership either, or it will take §5's slot from another
   client's note-to-self. §3.2's reasoning holds only if nobody else
   takes the slot first.

## 12. A WG question?

Most of this is not the WG's business. Syncing a user's settings among
that user's own clients is between one vendor's clients, the kind of
thing room-policy-04 §7.2 lists as "Not relevant to MIMI (between
client and its provider)", and content-10 §7.2 already allows the
proprietary media type it travels in.

One question is the WG's: mimi-content-10 §4.1 and §5.8 say relative
expiration counts from when "the receiving client" reads the message.
With several clients per user, is that each client, or the first of the
user's clients to read it? Implementations will differ, and a sender
cannot tell which one its peer follows. The question is short and
stands without any of mimid's design. It is drafted, not sent, as bead
mimid-1wgh.37.123, labelled `wg`.

Possibly a second: whether room-policy-04 §5's one-room-per-participant-set
rule is meant to apply to a set of one (§3.2). That is only worth asking
if note-to-self rooms are expected to be fixed-membership. Not
recommended on its own.
