# The room catalogue: every room the user has met, served without leaking

Design note, 2026-12-04, for bead mimid-7n7n.41. Not built. The build
plan in §9 is also in the bead's design field, for Mark's approval; no
sub-issue is filed until he gives it.

Code is cited by file and item name rather than by line. Where a line
number is given it is of main at `9d295a59`.

Mark's direction (bead mimid-7n7n.41, 2026-12-04): room-policy-04 gives
a room a `discoverable` flag and gives outsiders ways in (`canOpenJoin`,
join codes), but nothing in MIMI lets anyone find a room, and mimid sets
`discoverable` false and never reads it. Build an append-only local
catalogue of the rooms the user has met, serve it from IRC `LIST` and
JMAP, fetch a room's details only when the user asks, and let the user
make a discoverable room.

Sources read:

| Source | Version, sections |
|---|---|
| mimid | main at `9d295a59` |
| draft-ietf-mimi-room-policy | -04: §3, §5, §6.2, §6.3, §8.1.1, §8.7, §10.1.6, §10.1.7 |
| draft-ietf-mimi-protocol | -07: §1.1, §2.1, §4.3.1, §5.1, §5.6, §5.8, §7.5, §7.6 |
| draft-ietf-mimi-content | -10: §3.2, §4.4, §4.5, §7.1 |
| draft-ietf-mimi-arch | -03: searched for discovery; nothing (below) |
| draft-atwood-jmap-chat-00 | §Limits of This Model, §Space, §Space/get, §Space/query, §Space/join, §ChatInvite, §ChatInvite/redeem, §Chat/query (~/PROJECT/jmap-chat-spec, read only) |
| Modern IRC (ircdocs-modern.html) | LIST, RPL_LIST (322), RPL_CHANNELMODEIS (324), Secret Channel Mode |
| Beads | mimid-7n7n.41, mimid-1wgh.288 (and its design-direction note), mimid-1wgh.37.124, mimid-1wgh.37.119 (item E14), mimid-1wgh.6.13, mimid-1wgh.52, mimid-1wgh.81, mimid-1wgh.176; memories on caching immutable state and on the jmap-chat drafting rule |

Values marked INVENTED come from this note, not from any spec. §10 lists
each with the decision bead it needs.

## 1. Purpose and non-goals

### 1.1 Purpose

A user meets rooms all the time without joining them: a link pasted in
a chat, an invite they turned down, a public room they were in and
left. Today every one of those is forgotten the moment it scrolls away.
The catalogue keeps them, so that a front end can answer "what rooms do
I know of that I am not in?" and the user can look one up and join it.

Three things, in this order:

1. **Remember** every room met, with how and when and from whom, and
   whatever is known of it, in the agent's store (`mimid.sqlite`).
2. **Serve** the catalogue to every front end: IRC `LIST`, JMAP, the
   front-end protocol.
3. **Look up** a room's details (name, topic, member count, whether it
   can be joined) only when the user asks, from the room's GroupInfo;
   and join it when the user asks.

And one thing on the other side: let the user **make** a room that is
`discoverable` and that an outsider may join.

### 1.2 Non-goals

- **No automatic fetch, ever.** Not on receipt of a link, not on `LIST`,
  not to refresh a stale entry (§5).
- **No directory service.** The catalogue is one user's memory on one
  device. Publishing a provider's rooms and searching other providers'
  is the draft idea in mimid-1wgh.288; §3.4 says how its results would
  arrive here, and nothing in this note depends on it.
- **No join codes.** mimid's hub refuses every GroupInfo request that
  carries one (decision mimid-1wgh.6.13; `authorize_group_info` in
  crates/mimid-server/src/hub/policy.rs), and no MIMI draft defines what
  a join code looks like or how it travels in a link (§2.2). The
  catalogue is built so that a code could be added (§11), and no more.
- **No changing an existing room's discoverability.** Only at creation
  (§7). Changing it later is a `base_room_policy` AppDataUpdate, which
  the hub already applies; the front-end verbs for it are §11's.
- **No sharing across the user's devices.** Each device's catalogue is
  built from what that device received, which is the same messages and
  mostly the same invites, so the catalogues agree without being
  synchronized. Carrying it in the self room is self-room.md's phase 2
  question, not this one.

## 2. What MIMI gives and what it lacks

### 2.1 Gives

- **`discoverable`** in `BaseRoomPolicy` (room-policy-04 §5, lines
  579 and 597-600): "If discoverable is true, the room is searchable in
  some way. Presumably this means that if discoverable is false, the
  only way to join the room in a client user interface is to be added
  by an administrator or to use a joining link." The flag lives in the
  `base_room_policy` component of the GroupContext, so every member's
  client can read it.
- **Ways in from outside** (room-policy-04 §8.1.1, lines 1411-1437):
  `canOpenJoin` on role 0 lets "any user who is not already in the
  participant list ... add itself externally", into a target role named
  in role 0's `authorized_role_changes` entry; `canJoinIfPreauthorized`
  and `canUseJoinCode` are the other two. `canCreateJoinCode` and
  `canDeleteJoinCode` are reserved (§8.7).
- **Join links as room state** (room-policy-04 §6.2): `join_link_policy`
  and `join_links`, the latter a list of `opaque join_link<V>`. Opaque:
  the draft does not say what a join link is.
- **The external join itself** (protocol-07 §5.6): `POST
  /groupInfo/{roomId}` returns the GroupInfo, the ratchet tree and the
  pending proposals, encrypted to a key the requester supplies, to a
  requester who is a participant, who may join an open room, or who
  carries a joining code. Case (c) of §5.6's list is "joining an open
  room".
- **What a room says about itself** (protocol-07 §7.6): `RoomMetaData`
  with `room_uri`, `room_name`, `room_descriptions`, `room_avatar`,
  `room_subject`, `room_mood`, in the GroupContext; and the participant
  list (§7.5), also in the GroupContext. So a GroupInfo carries every
  detail a catalogue would show.
- **Room URIs** (protocol-07 §2.1, Table 1): `mimi://a.example/r/clubhouse`,
  first path segment `r`. mimi-content-10 §3.2 allows any IM scheme in
  its URIs, the `im:` scheme of RFC 3862 for one.

### 2.2 Lacks

- **Any way to find a room.** protocol-07 has user search
  (`identifierQuery`, §5.8: handle, nick, email, phone, name, profile,
  OIDC claim, vCard field) and nothing for rooms. Its directory
  document (§5.1) lists endpoints, none of them a room listing.
  draft-ietf-mimi-arch-03 has no occurrence of "discover", "directory"
  or "search" at all. As written, `discoverable` changes nothing on the
  wire. This is the WG note mimid-1wgh.37.124 (draft, not sent).
- **Invitations as a thing.** protocol-07 §1.1 lists "Knock and invite
  flows" as a known gap: it does not "include 'invitations', where a
  user offers information to another user about how to be added to a
  room".
- **A join link format.** room-policy-04 §6.2's `join_link` is opaque;
  no draft says whether it is a URI, what scheme, or where a join code
  goes in it. The only room reference with a defined form is the room
  URI itself.
- **Join code semantics.** protocol-07 §5.6 has a `*TODO*` for join
  code failure codes, and room-policy-04 reserves the capabilities that
  would make one.
- **Settled GroupInfo protection.** protocol-07 §5.6 ends with an
  `*ISSUE*`: "What security properties are needed to protect a
  GroupInfo object in the MIMI context are still under discussion."
  A catalogue that reads GroupInfo for display depends on the answer
  (§11).

What this note builds is therefore local: the catalogue is mimid's own
record, filled from things the user already received, and it uses
exactly one wire operation, §5.6's GroupInfo request, which mimid
already sends for its own rooms (`Agent::join_external` and
`Agent::fetch_tree` in crates/mimid-agent-core/src/agent.rs).

## 3. Sources

Each source makes a *sighting*: a fact that this room was met, at this
time, in this way. A room's catalogue entry is its sightings and
whatever details were fetched for it.

### 3.1 Discoverable rooms the user is in

When a sync finds a room the user is in whose `base_room_policy` has
`discoverable` true, the catalogue gets a sighting of kind `Member`, at
the time of the sync that first saw it so. It needs a new accessor on
the agent, `Agent::is_discoverable(room)`, beside
`Agent::is_fixed_membership` (agent.rs), reading the same component.

While the user is in the room the entry shows nothing new: the room is
shown as a joined room everywhere already. It matters after the user
leaves (the room stays known and joinable, where today a left room
gives up its IRC channel name and is forgotten by every front end), and
it is the input mimid-1wgh.288 would publish from (§3.4).

What else is known: name and subject from the room record, which the
sync keeps; whether role 0 holds `canOpenJoin`, from the roles list
(`Agent::role_capabilities`). These are copied into a details row
(§4.3) keyed by the epoch the sync saw, so a left room has details
without any fetch.

### 3.2 Room URIs in received messages

When the store stores a message, it scans the message's text for room
URIs and records a sighting of kind `Message` for each, with the
message's key, its sender (the authenticated MLS sender, never a field
of the content: AGENTS.md "Security invariants"), and its
`received_at`.

**Which parts.** The text the store keeps as the message's `body`
(record `Message::body`, crates/mimid-agent-store/src/record.rs): the
`text/plain` or `text/markdown` single part, which mimi-content-10 §7.1
requires every client to receive; and the text of every inline part
whose content type is `text/uri-list` (RFC 2483), the form
`call_of` already reads for calls (crates/mimid-agent-store/src/content.rs).
An edit's new text is scanned as a new message is. Not scanned:
`ExternalPart` URLs (mimi-content-10 §4.5: content to download, not a
room), attachments, reactions, and `text/html`, which mimid does not
render (it is plain text to the store, so a URI written literally in it
is found by the plain-text scan anyway).

**Which URI forms.** One, INVENTED as the reading of the gap in §2.2:
the MIMI room URI of protocol-07 §2.1, `mimi://<host>/r/<room-id>`.
Recognized when, and only when:

- the scheme is `mimi`, compared without case (RFC 3986 §3.1) and kept
  in lowercase;
- the authority is a host alone: no userinfo, no port, ASCII only (an
  IDN in A-label form), compared and kept in lowercase;
- the path is `/r/` and one non-empty segment of RFC 3986 `pchar`s,
  kept as written (room IDs are case-sensitive);
- the URI ends at whitespace, at one of `<>()[]{}"'` and backtick, or at
  the end of the text, and loses any trailing `.,;:!?` (so prose and
  Markdown links and autolinks both work);
- a query or fragment is dropped: the room is the URI without it. When
  join codes exist (§11) the query is where a code might be, and the
  record would gain a field for it then;
- the whole URI is at most `MAX_ROOM_URI_LEN` octets, and it passes
  `IdentifierUri::new` (crates/mimi-protocol).

At most `MAX_ROOM_URIS_PER_MESSAGE` distinct URIs are taken from one
message, in order of appearance. A URI that is the room the message was
sent in is not a sighting (a message naming its own room is a citation,
not a meeting). No other form is recognized: not `im:` (no draft gives
`im:` a room form), not an `https` page that might describe a room.

**Withdrawal.** A sighting lasts no longer than the message it came
from. When the message is deleted for any reason the store already
handles (a retraction by its sender, expiry under the room's or the
sender's expiry, burn-on-read, a local delete: crates/mimid-agent-store
`expiry.rs`, `sync` and `action`), its sightings are deleted in the same
transaction. A disappearing message that took its link with it but left
the link in the catalogue would break the promise the sender relied on.
This is the one exception to append-only besides the bound (§4.4), and
it is a decision (§10).

A blocked sender's messages are dropped before they are stored
(mimid-1wgh.155), so they make no sightings.

### 3.3 Invites declined or lapsed

- **Declined.** `Store::decline_invite` (crates/mimid-agent-store/src/action.rs)
  calls `Agent::decline_invite`, which drops the Welcome. Before the
  invite record goes, the catalogue gets a sighting of kind `Declined`
  with the inviter (record `Invite::inviter`), the room URI and the room
  name the Welcome carried (`Invite::room`, `Invite::room_name`). An
  invite whose Welcome could not be read has no room URI and makes no
  sighting.
- **Lapsed.** An invite that leaves the agent without being accepted or
  declined. Today nothing does that: the agent keeps a pending invite
  until one of the two (the `invites` vector in
  crates/mimid-agent-core/src/state.rs is removed from only by
  `decline_invite` and `join`). The one case that comes close is
  `Store::accept_invite` failing for good, when `Agent::join` cannot use
  the Welcome; that makes a sighting of kind `Lapsed` and the invite
  stays as it is. If invites ever expire, the expiry makes the same
  sighting.

A refused invite (the invite policy refused it, `Invite::refused`)
stays pending, so it is not yet a sighting; it becomes one when the user
declines it.

### 3.4 Later: provider directories

Once mimid-1wgh.288 exists, a provider publishes signed listings of its
discoverable rooms (signed by the hosting provider, the room URI's
domain equal to the signer's; each with an expiry, re-signed to stay
alive, withdrawn by a signed withdrawal), fetched by pull from providers
the user's provider already talks to. A listing the user fetched (on
their request: a search is interest, and leaks as §5 says) would make a
sighting of kind `Directory` with the signer and the listing's expiry,
and its name, topic and member band as a details row from that source.
An expired or withdrawn listing is a further sighting, not an edit,
which is the shape append-only already has. Nothing in §4 has to change
for it; the kind is reserved now so the table's values do not move.

## 4. The record

### 4.1 Shape

Three tables in `mimid.sqlite`, beside the store's others
(crates/mimid-agent-store/src/db.rs), so a sync's sightings commit with
the messages they came from and with the journal acknowledgement:

```text
catalogue_rooms     (uri TEXT PRIMARY KEY, first_met INTEGER, last_met INTEGER,
                     ext TEXT)                  -- one row per room met
catalogue_sightings (id INTEGER PRIMARY KEY, uri TEXT, kind INTEGER,
                     at INTEGER, by TEXT NULL, message TEXT NULL,
                     name TEXT NULL)            -- append-only
catalogue_details   (uri TEXT, epoch INTEGER, fetched_at INTEGER,
                     source INTEGER, record TEXT,
                     PRIMARY KEY (uri, epoch))  -- immutable per (uri, epoch)
```

- **Room** (`catalogue_rooms`): the room URI as §3.2 normalizes it;
  when first and last met, derived from the sightings and kept so the
  bound (§4.4) and `LIST` need no scan; `ext`, the per-front-end map
  every record has (agent-frontends.md §2 "Front-end extensions"), where
  IRC keeps the channel name it gave the room.
- **Sighting**: `kind` is `Member`, `Message`, `Declined`, `Lapsed` or
  (later) `Directory`; `at` the time in seconds; `by` the user URI who
  showed it to us (sender, inviter; none for `Member`); `message` the
  store key of the message, for `Message`; `name` the room name the
  source carried, for `Declined` (from the Welcome) and `Member`.
- **Details**: what one GroupInfo, or one sync of a room the user is
  in, said about the room at one epoch (`source`: `Fetched` or
  `Member`): `room_name`, `room_subject`, the first `room_descriptions`
  entry whose media type is empty or `text/plain` (protocol-07 §7.6),
  the number of users in the participant list (§7.5) and of leaves in
  the tree, `discoverable`, whether role 0 holds `canOpenJoin` and its
  target roles, and whether the room has room policy at all (an open
  room, decision mimid-1wgh.52). Not the participants themselves: the
  catalogue keeps a count, not a member list of a room the user is not
  in. A fetch the hub refused is a details row too, with the refusal
  (`notAuthorized`, `noSuchRoom`, too large) and no epoch (0), so the
  user is told "closed when looked up on <date>" and not asked again
  without cause.

Strings are capped as the store caps them elsewhere: a name at 255
octets (the cap `host_room` puts on `room_name`), a subject and a
description at `MAX_CATALOGUE_TEXT` octets, cut at a character boundary.
Bidi and zero-width characters stay; rendering them safely is the front
end's (AGENTS.md: "Rendering safety ... is the JMAP client's job").

### 4.2 Append-only, and why it suits

Mark's rule (memory, 2026-12-02): cache immutable and append-only
state, keyed by what makes it immutable, and invalidate exactly where
the key already changes.

- A sighting is a fact about the past ("bob showed me this link at
  14:02") and never changes. Rows are only ever inserted, except as §3.2
  (the message went) and §4.4 (the bound) delete them.
- A details row is keyed by (room URI, epoch). A GroupInfo at a given
  epoch never changes, so the row is immutable; a newer epoch is a new
  row. No TTL: an entry is "as of epoch N, fetched on <date>", and the
  front end says so. It is refreshed only when the user looks it up
  again.
- Only the latest details row per room is kept (`MAX_DETAILS_PER_ROOM`
  = 1): an older epoch's row is deleted when a newer one is written.
  Keeping history would keep a record of the room's membership over
  time, which the user did not ask for.

### 4.3 Joined rooms

A catalogue room that the user is in is shown as a joined room, from
the room record, not from the catalogue. The catalogue keeps its rows.
When the user leaves, the room falls back to its catalogue entry, with
the `Member` details as they were when the user was last in it.

### 4.4 The bound

The catalogue must not grow without limit, because a peer controls what
lands in it: anyone in any room with the user can paste room URIs.

- At most `MAX_ROOM_URIS_PER_MESSAGE` from one message (§3.2).
- At most `MAX_SIGHTINGS_PER_ROOM` sightings per room: the first is
  kept always (how the room was first met), and past the cap the oldest
  of the others is deleted.
- At most `MAX_CATALOGUE_ROOMS` rooms. Past it, the room with the
  oldest `last_met` that the user is not in is deleted, with its
  sightings and details. A room the user is in is never evicted.

Eviction deletes whole rooms, oldest first, and never rewrites a row,
so the table stays append-only in the sense that matters: nothing it
says is ever changed, only forgotten.

The user can forget a room too (`forget-room`, §6), which deletes it as
eviction would. The next sighting brings it back, as a new room.

## 5. Privacy

E14 of the client-behaviours draft idea (mimid-1wgh.37.119, design
field, section E item 14): "Do not fetch what a sender names without
being asked: attachments, link previews, avatars. Fetching tells the
sender the message was read and hands them an address; it is the email
tracking pixel, and chat clients keep rediscovering it." A room URI is
exactly such a thing. room-policy-04 §6.3 makes the same point for link
previews ("a desirable feature, but a potential privacy concern").

### 5.1 The rules

1. **Recording is free.** Making a sighting sends nothing: the URI is
   read from a message the agent already decrypted.
2. **Nothing is fetched automatically.** Not on receipt, not on any
   listing, not on a timer, not when a cached entry is old. The only
   triggers are a user's explicit look-up of one room (§6: IRC `LIST`
   naming exactly that one channel, `*mimid lookup`, the JMAP lookup)
   and a user's explicit join.
3. **Only for rooms that may be open.** A room whose last details row
   says it is not open (role 0 lacks `canOpenJoin` and the user is not
   a participant) or refused a look-up is not looked up again unless
   the user names it and confirms (IRC: `lookup <room> again`). A room
   whose openness is unknown, which is every room met only by a link,
   is looked up on request: the look-up is the only way to learn it.
   Join-code rooms cannot be looked up at all (§1.2).
4. **One at a time.** A look-up names one room. A `LIST` of many
   channels, or a bare `LIST`, never fetches.
5. **The user is told before the first look-up** what it reveals, once
   per front-end connection (IRC: a NOTICE; JMAP: the system Chat's
   answer).

### 5.2 What a look-up reveals, and to whom

A look-up is a protocol-07 §5.6 GroupInfo request, sent as the agent
sends one today (`group_info_request` in agent.rs): a BasicCredential
with the user's URI, a fresh signature key, a fresh HPKE key, no
joining code. It travels from the agent over the live stream to the
user's provider, which relays it to the room's hub.

| Party | Learns |
|---|---|
| The user's own provider | that this user asked about this room, and when. It checks the request's credential is the account's user (`fetch_core`, crates/mimid-server/src/stream/ops/group_info.rs), so it must see it. It cannot read the answer: the GroupInfo is encrypted to the requester's HPKE key (§5.6). |
| The room's hub (the hosting provider) | the same: the requesting credential names the user, and the request comes from the user's provider (`check` in crates/mimid-server/src/hub/group_info.rs compares the two domains). Whether the room is open or not, it learns the user asked. |
| The room's members | nothing from the protocol: the hub serves a GroupInfo without telling the group. But the hub's operator is often the room's owner, or the provider of whoever posted the link, which is the tracking-pixel case: the person who sent the link can learn that the user looked. |
| The sender of the link, if not the hub | nothing, unless they run or can read the hub. |
| Anyone on the path | nothing beyond TLS metadata; the request and answer are inside provider-to-provider TLS. |

What the user learns: the room's name, topic, description, size in
users and clients, whether it is discoverable and joinable, at one
epoch. The full participant list and ratchet tree arrive too (§5.6
sends them); the agent counts them and keeps only the count.

A pseudonymous look-up would hide the user from the hub. protocol-07
§5.6 allows it ("the requesting client's real or pseudonymous
identity"), but mimid's provider refuses a credential that is not the
account's user, and the hub binds the requester's domain to the
sending provider. It is §11's.

### 5.3 What a join reveals

Joining is an external Commit (§5.6 then §5.3 of protocol-07) that adds
the user to the participant list: every member sees the user arrive,
the hub records it, and the user's provider binds the room to the
account. That is what joining means; it is listed so the front end can
say it before the first join from the catalogue, as with a look-up.

### 5.4 What the catalogue itself reveals

It is in `mimid.sqlite`, with the messages it came from, under the same
protections. It holds who showed the user which room and when, which is
already in the messages, except where a message is deleted, and then
§3.2's withdrawal removes it too. It holds declined invites, which
today leave no trace once declined: that is new, and it is the point of
the bead. It reaches no server.

## 6. Serving it

### 6.1 IRC

**Names.** A catalogue room not joined gets a channel name by the same
rules a room gets one (crates/mimid-agent-irc/src/names.rs: `#` and the
room name's characters in `[A-Za-z0-9_.-]`, else the id part of the
URI, `-` and 4 base32 characters of SHA-256 of the URI on collision),
from the best name known: the latest details row's `room_name`, else
the latest sighting's `name`. The name is held as a pending invite's is
(`Held` in names.rs, docs/design/agent-frontends.md §7.13): no other
room or invite takes it, and if the user joins the room, the room keeps
it. Kept in the catalogue room's `ext["irc"]`.

**LIST.** Today `LIST` sends a 322 for each channel the connection
shows (`Session::list`, crates/mimid-agent-irc/src/command.rs).
Afterwards:

- `LIST` with no channel parameter: the joined channels as now, then
  one 322 per catalogue room not joined, newest `last_met` first, at
  most `MAX_LIST_CATALOGUE` of them. Fetches nothing.
- The 322 of a catalogue room: `<channel> <count> :<marker> <topic>`.
  `<count>` is the details row's user count, or 0 when there is none
  (RPL_LIST's `<client count>` is an integer; there is no "unknown").
  The marker is INVENTED, since 322 has no field for it:
  `[not joined; <how> <date>]`, where `<how>` is `link from <nick>`,
  `invite from <nick> declined`, `invite lapsed`, `was in it` or (later)
  `listed by <domain>`, from the latest sighting, and `<date>` is
  `YYYY-MM-DD`. Then the topic: the details' `room_subject`, else its
  description, else `(no details; /LIST <channel> to look it up)`. A
  room whose look-up was refused says `(closed as of <date>)`.
- `LIST <channel>` naming exactly one catalogue room not joined: looks
  it up (§5) and answers 322 with the new details, then 323; the first
  time on a connection a NOTICE says what the look-up reveals. Naming
  several channels, or a joined one, fetches nothing.
- ELIST conditions stay unadvertised and ignored, as now. 321 stays
  unsent.

Modern IRC: "If this parameter is not given, the information about all
visible channels (those not hidden by the secret channel mode rules) is
returned." A catalogue room the user was given a link to is listed even
when it is not discoverable: the list is this user's memory, not the
network's directory, and the link was the way in that room-policy-04 §5
names for a non-discoverable room.

**JOIN.** JOIN of a catalogue room's channel name joins the room: look
it up (if there is no details row of the current session, so the
external Commit has a fresh GroupInfo), then the external join (§9 step
7). The room's JOIN follows when the room arrives, as for an accepted
invite. JOIN of an unknown name still hosts a new room (§7.1 of
agent-frontends.md). This is IRC's own meaning of JOIN: a channel in the
list is joined, not created. A room that refuses gets 473
ERR_INVITEONLYCHAN, with the hub's reason.

**MODE.** `MODE #c` answers 324 with `+nt` today. Afterwards a room's
modes say what its policy says: `+s` when `discoverable` is false, and
`+i` when role 0 lacks `canOpenJoin`, which is what IRC users expect
the two to mean (Modern: Secret Channel Mode, Invite-Only Channel
Mode). `CHANMODES` gains `i` and `s` in its type-D group. Setting them
is §11's; `MODE #c +s` or `-s` is answered as setting `n` and `t` is
now.

**Service commands** (crates/mimid-agent-store/src/service.rs, so the
JMAP system Chat takes them too, §6.2):

| Command | Does |
|---|---|
| `catalogue [<text>]` | lists the catalogue, newest first, each with its channel name (IRC), URI, how met and details; `<text>` filters by name, topic or URI, locally |
| `lookup <#channel, room URI or n> [again]` | looks the room up (§5); `again` for a room that refused before |
| `join <#channel, room URI or n>` | joins it (§6.1 JOIN) |
| `forget-room <#channel, room URI or n>` | deletes it from the catalogue (§4.4) |
| `create <#name> [discoverable] [open]` | hosts a room (§7) |
| `rooms` | as now, plus a count of catalogue rooms and the `catalogue` hint |

`n` is the number `catalogue` printed, for JMAP, where there are no
channel names.

### 6.2 JMAP

**What jmap-chat has.** A Space has `isPublic` and
`isPubliclyPreviewable`; `Space/query` with an `isPublic: true` filter
returns Spaces the caller is not in, `Space/get` returns a restricted
view of them (id, name, description, iconBlobId, memberCount, createdAt,
isPublic, isPubliclyPreviewable, closedAt), and `Space/join` asks in
(draft-atwood-jmap-chat-00 §Space, §Space/get, §Space/query,
§Space/join). A group Chat has none of it: `Chat/query` filters only by
`kind` and `muted`, and the only way into a group Chat from outside is
`ChatInvite/redeem` with a code.

**Why Space does not fit.** mimid maps a MIMI room to a group Chat
(agent-frontends.md §1, "Every active room gets a Chat"), and the draft
says a room hosted elsewhere "is therefore not a federated Space in this
model ... Where the thing wanted is a conversation that members of many
servers join from a shared link, that is a group Chat" (§Limits of This
Model). Showing catalogue rooms as Spaces would
put remote rooms where the draft says they are not, and a Space's
`Space/join` is "a call on that server by a user of it".

**The gap**, so: JMAP Chat has no object for a group Chat the user has
heard of and is not in, and no way to look one up or to join one
without a code. It needs a jmap-chat bead. It is not filed: AGENTS.md
requires Mark's approval for each write to ~/PROJECT/jmap-chat-spec, and
its `.beads/` is part of it. The proposal, written to the jmap-chat
"Keep the Chat drafts general" rule (its AGENTS.md; memory of
2026-12-04), so that it makes sense for a JMAP Chat server with no
end-to-end encryption and for an end-to-end system that is not MIMI:

> **ChatListing**, behind its own capability (say
> `urn:ietf:params:jmap:chat:listing`), so a server that keeps no such
> list does not advertise it. A ChatListing is a group Chat the account
> knows of and is not a member of. A plain server fills it from its own
> public group Chats and from Chat links in Messages its users received;
> a bridge or an end-to-end client fills it from whatever it can read.
> Properties: `id`; `link` (String: what the server joins it by, opaque
> to the client); `name`, `description` (String|null); `memberCount`
> (UnsignedInt|null); `metVia` (`"directory"`, `"message"`, `"invite"`,
> `"former"`); `metAt` (UTCDate); `messageId` (Id|null, the Message it
> was met in); `detailsAt` (UTCDate|null); `joinable` (Boolean|null,
> null when unknown). Methods: `/get`, `/changes`, `/query` (filter:
> text, metVia, joinable), `/set` destroy only (forget it);
> `ChatListing/lookup` (refresh the details of one listing, now); and
> `ChatListing/join` (status as `ChatInvite/redeem`'s). The privacy
> text, also general: a server MUST NOT look up or refresh a listing the
> client did not ask for, because a look-up tells the Chat's host that
> the user looked (the tracking-pixel problem); a listing that came from
> a Message goes when the Message does. `Chat/set` create MAY take
> `isDiscoverable`, under the same capability. MIMI appears only in
> draft-atwood-jmap-chat-mimi-00, as the binding: `link` is the room
> URI, `lookup` is the §5.6 GroupInfo request, `join` the external
> Commit, `isDiscoverable` is `discoverable`.

**Until then**, the JMAP user has the catalogue through the system Chat
(bead mimid-7n7n.31), whose commands the shared service module already
runs for both front ends: `catalogue`, `lookup`, `join`, `forget-room`
and `create` (§6.1) are marked "yes" for the system Chat. No new JMAP
object, so no write to crate-jmap or jmap-chat-spec.

### 6.3 The front-end protocol

The catalogue is one more record kind in the agent-to-front-end protocol
(docs/design/agent-frontend-protocol.md §4; crates/mimid-frontend):
`Catalogue` records (room, sightings, details) in the snapshot and the
change feed, and actions `LookupRoom`, `JoinRoom`, `ForgetRoom`, and the
`discoverable` and `open_join` options on room creation. libmimidfe
(clients/c) follows in its own bead.

## 7. Creating a discoverable room

**HostOptions.** Two new fields in `HostOptions`
(crates/mimid-agent-core/src/agent.rs), both false in every constructor
as now:

- `discoverable: bool`: `base_room_policy.discoverable` true
  (room-policy-04 §5). Today `default_base_policy` sets it false.
- `open_join: bool`: role 0 holds `canOpenJoin`, with an
  `authorized_role_changes` entry from 0 to the member role (role 2,
  `ROLE` in `default_roles`), and nothing else, so anyone may add
  themselves as a member (room-policy-04 §8.1.1). Today `default_roles`
  defines no role 0 entry. The hub already enforces this case (tests
  `a1_open_join` in crates/mimid-server/tests/hub_policy.rs,
  `unlisted_user_needs_open_join_or_preauthorization` in
  hub_group_info.rs).

Kept apart because the spec keeps them apart: a discoverable room that
nobody can join from outside is a room that says it exists (and might
take knocks one day); an open-join room that is not discoverable is one
for whoever has the link. Refused together with `direct`, `self_room`,
`call` and `open` (an open room has no policy to put either in), as
`host_room` refuses other contradictions now.

`Store::create_room_with` passes them through.

**Front ends.** INVENTED:

- IRC: `/msg *mimid create #name discoverable open` (either word or
  both). Plain `JOIN #new` still hosts a room with neither. On IRC the
  result shows in `MODE`: `-s` for discoverable, `-i` for open.
- JMAP: the system Chat's `create` until the jmap-chat proposal's
  `isDiscoverable` exists; then `Chat/set` create.
- The front-end protocol: the two options on its create action.

A word "public" for both at once is tempting and wrong for a reference
implementation: it hides which of the two the user chose, and the WG
note (mimid-1wgh.37.124) is precisely that the two are unclear.

A room made discoverable gets its `Member` sighting at the next sync,
like any other (§3.1).

## 8. Tests

All offline, as every test here. Each limit is tested at and past its
value.

**Recognizer** (pure, mimid-agent-store):
- Fixtures from outside the code: the protocol-07 §2.1 Table 1 room URI
  `mimi://a.example/r/clubhouse` and the mimi-content-10 §5.1 room URI
  `mimi://example.com/r/engineering_team`, in plain text, in Markdown
  link and autolink form (`[x](...)`, `<...>`), followed by each of
  `.,;:!?` and `)`.
- Rejected: user, client and group URIs (`/u/`, `/d/`, `/g/`); a
  provider URI; userinfo; a port; `/r/` with an empty or second
  segment; non-ASCII host; invalid percent-encoding; NUL; bidi and
  zero-width characters inside the URI (they end it, and what is left
  must still be a valid URI or nothing).
- Normalized: `MIMI://A.Example/r/Club` is `mimi://a.example/r/Club`; a
  query and a fragment are dropped.
- `MAX_ROOM_URI_LEN` at and past; `MAX_ROOM_URIS_PER_MESSAGE` at and
  past; duplicates count once; the message's own room is skipped; a
  10 MiB body of `mimi://` repeated finishes in linear time.

**Store** (mimid-agent-store, SQLite):
- A message with a room URI makes one sighting with sender, key, time;
  its retraction, expiry, burn and local delete each remove it in the
  same transaction (the regression a bug here would need).
- A blocked sender's link makes nothing.
- Decline makes a `Declined` sighting with inviter and name; a failed
  accept makes `Lapsed`; an unreadable Welcome makes nothing.
- A sync of a room with `discoverable` true makes one `Member` sighting
  and a details row, and a second sync does not add another.
- Details are written once per (room, epoch); a newer epoch replaces
  the older row; a refusal is a row with epoch 0.
- The bounds: `MAX_SIGHTINGS_PER_ROOM` keeps the first; past
  `MAX_CATALOGUE_ROOMS` the oldest `last_met` room the user is not in
  goes, never a joined one.
- Property: any order of the same sightings gives the same rooms
  table.

**Agent and protocol** (mimid-agent-core tests and mimid-server
integration, as two_agents.rs and stream_two_providers.rs do):
- `HostOptions { discoverable, open_join }` encode as room-policy-04 §5
  and §3 say (hand-written hex of the `BaseRoomPolicy` and of the role 0
  entry, byte-commented, per AGENTS.md "Fixtures").
- A user of another provider looks up an open-join room: details match
  what the host set; the hub refused nothing.
- The same user looks up a room without `canOpenJoin`: `notAuthorized`,
  recorded as a refusal; no second request without `again`.
- The look-up's GroupInfo signature is verified against the tree before
  anything is shown; a response for another room, a bad signature, a
  tree whose hash is not the GroupContext's are each refused (hostile
  hub).
- The user joins from the catalogue: external Commit, participant list
  has them in the target role, a Chat is bound, the room record comes
  at sync, the catalogue entry becomes a joined room.
- No request leaves the agent when a message with a room URI is
  received, when `LIST` is sent with no or several channels, or when the
  catalogue is listed: a test provider that fails on any GroupInfo
  request.

**Front ends:**
- IRC: `LIST` shows joined channels then catalogue rooms with the
  marker; `LIST #c` of one catalogue room looks it up once and shows the
  details; `LIST #a,#b` does not; `JOIN` of a catalogue name joins and
  of an unknown name hosts; `MODE #c` shows `+s`/`+i` from policy;
  `CHANMODES` lists them; the service commands.
- JMAP: the system Chat answers `catalogue`, `lookup`, `join`,
  `forget-room`, `create`.
- Front-end protocol: the records and actions round-trip as the
  protocol's existing ones do (decode, compare, re-encode, byte-equal).

## 9. Build plan

For Mark's approval; no sub-issue filed until then. Two other agents
are working in crates/mimid-agent-irc and crates/mimid-agent-jmap now,
so the steps that touch those (9, 10) wait for them.

1. **GATE: joining an open room through the agent's own provider.**
   Scope: tests only, plus the smallest fix they prove needed. Show
   that a user of provider B, not in a room hosted at A whose role 0
   holds `canOpenJoin`, can fetch its GroupInfo over B's live stream
   (`FetchGroupInfo`; `fetch_core` relays any room, bead
   mimid-1wgh.12.46), join by external Commit that adds them to the
   participant list in the target role (`Member::join_external_with`,
   bead mimid-1wgh.4.80), and that B binds a Chat for the room on the
   hub's acceptance, as stream_two_providers.rs step 9 shows for a
   rejoin. Also show the hub serves a GroupInfo for a room with
   `discoverable` true and that nothing about `discoverable` changes
   what it serves.
   Files: crates/mimid-server/tests (new open_join.rs or in
   stream_two_providers.rs).
   Tests: as above, across two providers.
   Outcome can change the plan: if B does not bind a Chat for a room the
   account was never invited to, that is a server bead first.
   Depends on: nothing. Parallel with 2, 3.

2. **Decision beads for the INVENTED values (§10).** File before code;
   each step cites its bead. No code.
   Depends on: Mark's approval of this note.

3. **Recognizer (§3.2).**
   Scope: pure `room_uris(text, own_room) -> Vec<String>` and the
   `text/uri-list` reading, with `MAX_ROOM_URI_LEN` and
   `MAX_ROOM_URIS_PER_MESSAGE`; uses `mimi_protocol::IdentifierUri`.
   Files: new crates/mimid-agent-store/src/catalogue/scan.rs (+ mod.rs).
   Tests: §8 Recognizer.
   Depends on: 2. Parallel with 1, 4.

4. **Tables and record (§4).**
   Scope: the three tables (schema version bump, migration that only
   adds tables), record types, insert-sighting, write-details (latest
   per room), the bounds and eviction, forget; a `Change` variant
   `CatalogueChanged(uri)` on the feed; the dump shows the tables.
   Files: crates/mimid-agent-store/src/catalogue/mod.rs, db.rs,
   change.rs, record.rs (types), dump.rs.
   Tests: §8 Store, the bounds, the property test.
   Depends on: 2. Parallel with 3.

5. **Sources (§3.1-§3.3).**
   Scope: `Agent::is_discoverable(room)`; at sync, the `Member`
   sighting and details for discoverable rooms; at message store and
   edit, `Message` sightings; at every message deletion path,
   withdrawal in the same transaction; at `decline_invite` and a failed
   `accept_invite`, `Declined` and `Lapsed`.
   Files: crates/mimid-agent-core/src/agent.rs (accessor);
   crates/mimid-agent-store/src/sync.rs, sync/replace.rs (edits),
   expiry.rs, action.rs.
   Tests: §8 Store (sources and withdrawal); "nothing is sent on
   receipt" with a failing provider.
   Depends on: 3, 4.

6. **Look-up (§5).**
   Scope: factor the GroupInfo request, response check and decryption
   out of `join_external` and `fetch_tree` into one function; new
   `Agent::room_details(room) -> RoomDetails` that verifies the
   GroupInfo's signature against the tree and the tree hash against the
   GroupContext without joining (a new
   `mimi_mls::Member::inspect_group_info`, since only mimi-mls may use
   OpenMLS), then reads `room_metadata`, `base_room_policy`,
   `roles_list` and `participant_list` through mimi-protocol's codecs;
   `Store::lookup_room(uri, again)` that applies §5.1 rules 3 and 4 and
   writes the details row or the refusal.
   Files: crates/mimi-mls/src/member.rs; crates/mimid-agent-core/src/agent.rs;
   crates/mimid-agent-store/src/action.rs, catalogue/mod.rs.
   Tests: §8 Agent and protocol (look-up, refusal, hostile hub).
   Depends on: 1, 4.

7. **Join from the catalogue.**
   Scope: `Agent::join_open(room)`: GroupInfo by step 6's function, the
   target role from role 0's `(0 → targets)` entry (§10), external
   Commit with the participant-list add, through the outbox as
   `join_external` does; `Store::join_catalogue_room(uri)`.
   Files: crates/mimid-agent-core/src/agent.rs, outbox.rs;
   crates/mimid-agent-store/src/action.rs.
   Tests: the join end to end across two providers; a room that refuses.
   Depends on: 1, 6.

8. **Creating a discoverable or open-join room (§7).**
   Scope: `HostOptions::discoverable`, `HostOptions::open_join`, the
   policy and role 0 entry, the refusals; `Store::create_room_with`
   options.
   Files: crates/mimid-agent-core/src/agent.rs;
   crates/mimid-agent-store/src/action.rs.
   Tests: byte-commented encodings; hub accepts the room; a second user
   looks it up and joins (with steps 6, 7).
   Depends on: 2. Parallel with 3-7.

9. **IRC (§6.1).**
   Scope: `Held::Catalogue` names kept in `ext["irc"]`; `LIST` with the
   marker and the single-channel look-up; `JOIN` of a catalogue name;
   324 `+s`/`+i` and `CHANMODES`; the service commands in the shared
   module (`catalogue`, `lookup`, `join`, `forget-room`, `create`).
   Files: crates/mimid-agent-irc/src/names.rs, command.rs, register.rs,
   service.rs; crates/mimid-agent-store/src/service.rs.
   Tests: §8 Front ends, IRC.
   Depends on: 5, 6, 7, 8; and the IRC agent's current work landing.

10. **JMAP (§6.2).**
    Scope: the shared service commands marked for the system Chat; the
    jmap-chat proposal handed to Mark for a bead in jmap-chat-spec (not
    filed by this work).
    Files: crates/mimid-agent-store/src/service.rs, service/tests.rs;
    crates/mimid-agent-jmap only if the system Chat needs wiring for new
    commands.
    Tests: §8 Front ends, JMAP.
    Depends on: 9's service commands; and the JMAP agent's current work
    landing.

11. **Front-end protocol (§6.3).**
    Scope: `Catalogue` record, `LookupRoom`, `JoinRoom`, `ForgetRoom`,
    create options; mimid-frontend-client mirror.
    Files: crates/mimid-frontend, crates/mimid-frontend-client,
    docs/design/agent-frontend-protocol.md.
    Tests: CBOR round trip per AGENTS.md's fixture direction.
    Depends on: 4, 6, 7, 8.

12. **Docs.**
    Scope: this note's status line and §11 as each item is settled;
    agent-frontends.md mapping rows (LIST, JOIN, MODE, service);
    docs/design/irc-coverage.md's `LIST` row; the evidence line of
    mimid-1wgh.37.124 ("mimid now has a catalogue and open join, and
    still nothing to discover with").
    Depends on: 9, 10, 11.

## 10. INVENTED values, each needing a decision bead

| # | Value | Proposed |
|---|---|---|
| 1 | The only room reference recognized in text is the MIMI room URI (protocol-07 §2.1), since no draft defines a join link (room-policy-04 §6.2 `join_link` is opaque) | §3.2 grammar; query and fragment dropped |
| 2 | Which content is scanned | the stored body (`text/plain`, `text/markdown`) and inline `text/uri-list` parts; not ExternalPart URLs |
| 3 | `MAX_ROOM_URI_LEN` | 512 octets |
| 4 | `MAX_ROOM_URIS_PER_MESSAGE` | 4, as `MAX_CALLS_PER_MESSAGE` |
| 5 | `MAX_SIGHTINGS_PER_ROOM` | 16, the first always kept |
| 6 | `MAX_CATALOGUE_ROOMS` and the eviction order | 1024; oldest `last_met` not joined |
| 7 | `MAX_DETAILS_PER_ROOM` | 1 (latest epoch) |
| 8 | `MAX_CATALOGUE_TEXT` | 1024 octets for a subject or description |
| 9 | A message's deletion withdraws its sightings (exception to append-only) | yes, same transaction |
| 10 | What a details row keeps | counts, not the member list |
| 11 | The look-up rules (§5.1): only on explicit request of one room; `again` for a refused room | as §5.1 |
| 12 | IRC: `LIST <one catalogue channel>` triggers a look-up | yes; several or none never |
| 13 | IRC: the 322 marker text and the count 0 when unknown | `[not joined; <how> <date>]` |
| 14 | IRC: `MAX_LIST_CATALOGUE` | 200 per `LIST` |
| 15 | IRC: catalogue rooms hold channel names as invites do; JOIN of one joins | yes |
| 16 | IRC: 324 shows `+s` for not discoverable, `+i` for role 0 without `canOpenJoin`; `CHANMODES` type D gains `is` | yes |
| 17 | Service commands and their words | `catalogue`, `lookup`, `join`, `forget-room`, `create ... discoverable open` |
| 18 | `HostOptions::discoverable` and `HostOptions::open_join` as two flags | yes, no "public" |
| 19 | The open-join role 0 entry: `canOpenJoin` only, `(0 → [2])` | yes |
| 20 | The target role `join_open` asks for | the first index in role 0's `(0 → targets)` entry |
| 21 | The sighting kinds and their numbers, `Directory` reserved | `Member`=1, `Message`=2, `Declined`=3, `Lapsed`=4, `Directory`=5 |
| 22 | The jmap-chat `ChatListing` proposal (names, capability) | §6.2; a jmap-chat-spec bead, Mark's call |

## 11. Uncertainties

1. **Does the user's provider bind a Chat for a room the account was
   never in?** stream_two_providers.rs step 9 shows a rejoin of the
   user's own room. Plan step 1 answers it.
2. **Will an IRC client send `LIST #c` on its own?** The look-up rule
   assumes only a user types a single-channel `LIST`. irssi, WeeChat and
   HexChat send a bare `LIST` from their list windows; none is known to
   send a named one unprompted, but this is from memory. If one does,
   the look-up moves to `*mimid lookup` only.
3. **Name squatting.** Up to `MAX_CATALOGUE_ROOMS` held channel names,
   chosen by whoever pastes links, can take names the user would have
   used for a new room; a user who types `JOIN #rust` meaning to make
   one joins a stranger's room instead, and the join is visible to its
   members (§5.3). IRC has always worked this way; whether mimid should
   ask first is Mark's.
4. **Pseudonymous look-ups.** protocol-07 §5.6 permits a pseudonymous
   requesting credential, which would hide the user from the hub. mimid's
   provider forbids it (`fetch_core`) and its hub ties the credential's
   domain to the sender. Changing either is a server decision, and the
   hub's correlation of request and later external Commit (§5.6) would
   then need the real identity only at the join.
5. **GroupInfo protection** (protocol-07 §5.6 `*ISSUE*`): if the WG
   decides GroupInfo needs more protection, a look-up for display might
   not be something a hub will serve to a non-member at all.
6. **Large rooms.** mimid's hub serves GroupInfo and the full tree in
   one response or not at all (decision mimid-1wgh.81), so a large
   public room cannot be looked up or joined from mimid. A details-only
   answer would need a new request, which is mimid-1wgh.288's territory.
7. **Listing non-discoverable rooms.** §6.1 lists a room the user was
   given a link to even if `discoverable` is false, against IRC's `+s`
   reading. The alternative is to list it only on `*mimid catalogue`.
8. **Changing discoverability later.** The hub applies a
   `base_room_policy` update today (joint_mls_vectors.rs "changes
   base_room_policy (discoverable)"). Whether `MODE #c -s/-i` and a
   JMAP property should send one is a follow-up bead, not this one.
9. **Join codes.** Out of scope (§1.2). If a draft defines a join link
   with a code, §3.2 would keep the query, the sighting would carry the
   code (a secret, redacted in `Debug`), and the look-up would send it.
10. **`im:` URIs.** mimi-content-10 §3.2 allows them, but no draft
    gives `im:` a room form; if one does, the recognizer gains it.
11. **Per-device catalogues** agree only as far as the devices
    received the same things; a device added later has no history of
    declined invites. Carrying the catalogue in the self room would fix
    that, at the cost of telling the user's other devices (and nothing
    else: the self room's hub learns only sizes) what this one declined.
