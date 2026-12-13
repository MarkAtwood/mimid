# The room catalogue: every room the user has met, served without leaking

Design note, 2026-12-04, for bead mimid-7n7n.41. Built: plan steps 1
to 10 and 12 (§9): the recognizer (§3.2), the tables (§4), the sources
(§3.1 to §3.3), the `Requested` sighting (§3.5; beads mimid-7n7n.41.17,
mimid-7n7n.41.18), the look-up (§5.1), the join (§5.3), a room's access
at creation and after (§7; bead mimid-7n7n.41.19), IRC (§6.1), the JMAP
system Chat (§6.2) and the front-end protocol (§6.3); the user's guide
is docs/agent.md, "Rooms you are not in: the catalogue". Not built: step
11, the JMAP Chat property for the two access flags (§6.2), blocked on
mimid-1wgh.302. Mark
approved the plan on 2026-12-04 with his answers to eight questions
(the bead's notes, Q1 to Q8), which this revision applies: only an
explicit request looks a room up (Q2), JOIN of a catalogued channel
joins at once (Q3), the catalogue is strictly append-only (Q4), the
jmap-chat proposal is bead mimid-1wgh.302 (Q5), two flags with an
optional "public" shortcut (Q6), changing an existing room's access is
in this plan (Q7, §7.2), and a linked non-discoverable room is listed,
marked private (Q8). The build plan in §9 is also in the bead's design
field, and each of its steps is a sub-issue of mimid-7n7n.41.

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
| draft-ietf-mimi-room-policy | -04: §3, §5, §6.2, §6.3, §8, §8.1.1, §8.6, §8.7, §10.1.6, §10.1.7 |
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
`discoverable` and that an outsider may join, and **change** either of
the two on a room that exists (§7).

### 1.2 Non-goals

- **No automatic fetch, ever.** Not on receipt of a link, not on any
  `LIST` (`LIST #one-channel` included), not to refresh a stale entry
  (§5).
- **No directory service.** The catalogue is one user's memory on one
  device. Publishing a provider's rooms and searching other providers'
  is the draft idea in mimid-1wgh.288; §3.4 says how its results would
  arrive here, and nothing in this note depends on it.
- **No join codes.** mimid's hub refuses every GroupInfo request that
  carries one (decision mimid-1wgh.6.13; `authorize_group_info` in
  crates/mimid-server/src/hub/policy.rs), and no MIMI draft defines what
  a join code looks like or how it travels in a link (§2.2). The
  catalogue is built so that a code could be added (§11), and no more.
- **No forgetting a room because its message went.** The catalogue is
  strictly append-only (§4.2): deleting a message, for any reason, does
  not remove what it told the catalogue (Mark, Q4; §3.2 states the
  cost).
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
leaves (the room stays known and joinable, where when this was written
a left room gave up its IRC channel name and was forgotten by every
front end; since decision mimid-1wgh.367 IRC holds a left room's name
for it, catalogued or not, and JOIN of it asks to go back), and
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

**As built** (plan step 2, bead mimid-7n7n.41.2):
`catalogue::scan::room_uris(text, own_room)` and
`room_uris_of_message(body, nested_part, own_room)` in
crates/mimid-agent-store. Three readings this section left open are
decision mimid-1wgh.329. First, a URI also ends at Unicode whitespace,
at any control (NUL, DEL, C1), at any format control (Cf, the bidi and
zero-width characters, which RFC 3987 §4.1 says an IRI never contains),
and what is left before it is taken if it is a room URI by itself.
Non-ASCII punctuation (P*: closing curly quotes, guillemets, CJK full
stops) at the end of a candidate is stripped with the trailing
`.,;:!?`, in any mix; inside it, it stays. A candidate with non-ASCII
characters is an IRI and is mapped to its URI by RFC 3987 §3.1: NFC,
then each non-ASCII letter, digit, mark or punctuation mark (L*, N*,
M*, P*) as its UTF-8 octets percent-encoded, so
`mimi://a.example/r/clubé` is the room `mimi://a.example/r/club%C3%A9`,
as is the same text with `e` and U+0301 (RFC 3987 §5.3.2.2), and
`club·house` is `club%C2%B7house`, never `club`. A
non-ASCII symbol or private-use character in it makes it no room; it
is never cut to a prefix that names another room (Mark, 2026-12-04,
second review; bugs mimid-7n7n.41.14 and mimid-7n7n.41.15). Second,
the room is kept in the store's RFC 3986
normal form (`normalized_uri`, decision mimid-1wgh.52), so an encoded
unreserved character in the ID is decoded and the ID's case is kept.
Third, a `text/uri-list` part that is not UTF-8 is not scanned. The
host is ASCII letters, digits, `-` and `.`, and a non-ASCII host is no
room (no IDNA conversion); the length limit holds both as written and
as a URI, query included; `xmimi://` and the like are another
scheme's. The body is scanned before the `text/uri-list` parts, which
are taken depth first, and the limit counts across them all.

**No withdrawal** (Mark, 2026-12-04, Q4; decision mimid-1wgh.312). A
sighting outlives the message it came from. When the message is
deleted for any reason the store handles (a retraction by its sender,
expiry under the sender's time or the room's policy, burn-on-read,
delete after read, a local delete: crates/mimid-agent-store
`expiry.rs`, `sync` and `action`), its sightings stay, `message` key
and all. The note's first draft withdrew them in the same transaction;
that was reversed.

**The cost.** A retracted, expired or burned message leaves a lasting
trace: the catalogue still says that this room was linked, by whom and
when, after the message itself is gone, and the sender may have relied
on its disappearing. mimi-content-10 §4.1 calls `expires` a hint that
the message "should be locally deleted and disregarded"; mimid deletes
the message and does not disregard the link, which is the departure
decision mimid-1wgh.312 records. The trace is the room URI, the
sender, the time and the deleted message's key, never its text. Only
the bound (§4.4) and `forget-room` remove it. agent-frontends.md
§7.20 to §7.22, where disappearing messages are described, point here,
and docs/agent.md tells the user.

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
  declined. Only `Store::accept_invite` failing for good, when
  `Agent::join` cannot use the Welcome, makes a sighting of kind
  `Lapsed`, and the invite stays as it is. Two other ways an invite
  leaves the agent make no sighting today: a Welcome that fails staging
  for good is discarded (bead mimid-hehk.279), and the oldest invite
  from a non-contact is evicted to keep a new one when
  `MAX_PENDING_INVITES` are pending (bead mimid-hehk.318). If invites
  ever expire, the expiry makes a `Lapsed` sighting.

An invite past the agent's `MAX_PENDING_INVITES`
(crates/mimid-agent-core/src/state.rs; bead mimid-hehk.8) evicts the
oldest pending invite whose inviter has never shared a room with the
user, with a Problem naming it (beads mimid-hehk.318, mimid-hehk.324).
When every pending invite is from a contact, the new one is refused with a Problem before it is
kept, so it never becomes pending and makes no sighting.

A refused invite (the invite policy refused it, `Invite::refused`)
stays pending, so it is not yet a sighting; it becomes one when the user
declines it.

**As built** (plan step 4, bead mimid-7n7n.41.4): crates/mimid-agent-store
`catalogue::sources`, with `Agent::is_discoverable`,
`Agent::open_join_targets`, `Agent::room_description` and
`HostOptions::discoverable` (the `base_room_policy` flag alone; step 7
adds open join and the rest of §7.1). The readings §3.1 to §3.3 left
open are decision mimid-1wgh.335. A message is scanned whatever its
sender, the user's own included, so each of the user's devices records
the same links (§1.2): what a sync stores as a new record, at its
`received_at`, and this device's own message or edit when the hub's
acceptance comes back, at that time; an edit received is met when it
arrives. A room has one `Member` sighting for as long as the catalogue
holds one of it, however many syncs, restarts or rejoins see it
discoverable. Its details row is written at each epoch the sync sees
(the sync reads them when some room's epoch moved, as it reads leaves),
for each room the user is in that is discoverable or that the
catalogue holds already, so a room that stops being discoverable is
shown as it is now. `Lapsed` is `Store::accept_invite` failing because
the Welcome cannot be joined from (an MLS, decoding or no-room error),
once per room, inviter and name; the sync's own join of an invite the
policy allows only reports its failure, as before. Nothing in it is a
request: the tests (crates/mimid-agent-store/tests/catalogue_sources.rs)
count the agent's `FetchGroupInfo` requests, with the next one armed to
fail, and find none.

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

### 3.5 Rooms the user asks about

Mark, on decision mimid-1wgh.337 item 4 (2026-12-04): any room URI the
user names in a look-up can be looked up, not only one the catalogue
holds. A look-up (§5.1) of a room URI the catalogue does not hold that
returns the room's details records a sighting of kind `Requested`, met
now, with no `by`, `message` or `name` (the user asked, and no one
showed it), together with the details row. It is made only from
the user's explicit request of that one room (decision mimid-1wgh.314),
never from a listing or a sync, and is append-only as every sighting is
(decision mimid-1wgh.312). A room the catalogue holds already gets no
`Requested` sighting, so asking again about the same room adds nothing
and cannot push its `Message` sightings, which say who showed it, past
`MAX_SIGHTINGS_PER_ROOM`; only after `forget-room` or eviction does a
new request make one again. The request is sent with nothing recorded
(Mark, 2026-12-05, changing decision mimid-1wgh.338 item 3 to B): only
the room's details record it, and a refusal or a request that fails on
the way keeps nothing, neither sighting nor refusal row, so rule 3
(§5.1) does not hold back a retry of a URI never held, and a mistyped
URI leaves no trace in the catalogue. A refusal of a room the catalogue
holds is kept as its details row, as before (decision mimid-1wgh.337
item 1). A join (§5.3) of a room the catalogue does not hold records the
same sighting once the join succeeds, and nothing if it fails. A URI
that names no room is refused with nothing recorded or sent. These
readings, and the number 6, are decision mimid-1wgh.338.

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
- **Sighting**: `kind` is `Member`, `Message`, `Declined`, `Lapsed`,
  `Requested` or (later) `Directory`; `at` the time in seconds; `by` the
  user URI who showed it to us (sender, inviter; none for `Member` and
  `Requested`); `message` the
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

**As built** (plan step 3, bead mimid-7n7n.41.3): the three tables at
schema version 15 (`MIGRATE_FROM_14` only added them, empty; removed
with every conversion at version 16, where the tables are keyed by
user, docs/design/multi-user-agent.md §2.2), with
`NOT NULL` on every column but `by`, `message` and `name`; the records
`CatalogueRoom`, `Sighting` (`SightingKind`), `CatalogueDetails`
(`DetailsSource`, and a `record` that is either a `LookupRefusal` or
`RoomFacts`) in record.rs; the `Catalogue` in `State::catalogue`, with
`add_sighting`, `write_details`, `forget` and `set_ext`; on the
`Store`, `catalogue`, `catalogue_room`, `record_sighting`,
`record_catalogue_details` and `forget_catalogue_room`, each recording
`Change::CatalogueChanged(uri)`, which the front-end protocol carries
with the room's `Catalogue` record (§6.3). A save writes only the rooms that differ from the
last one read or written, and a sighting row is inserted or deleted,
never rewritten; a load refuses rows that break a bound, an unknown
kind or source, a URI not in normal form, or a `first_met` or
`last_met` that is not its sightings'. `dump` shows the tables. The
readings this section and §4.4 left open (which sighting is the first,
a full catalogue of joined rooms, which details row wins, the codes,
`MAX_CATALOGUE_TARGET_ROLES` = 16) are decision mimid-1wgh.331.

### 4.2 Append-only, and why it suits

Mark's rule (memory, 2026-12-02): cache immutable and append-only
state, keyed by what makes it immutable, and invalidate exactly where
the key already changes.

- A sighting is a fact about the past ("bob showed me this link at
  14:02") and never changes. Rows are only ever inserted, except as
  §4.4 (the bound, `forget-room`) deletes them. The message going does
  not delete them (§3.2).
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
2. **Nothing is fetched automatically** (Mark, Q2; decision
   mimid-1wgh.314). Not on receipt, not on any listing, not on a timer,
   not when a cached entry is old. The only triggers are a user's
   explicit look-up of one room (§6: `*mimid lookup`, the JMAP system
   Chat's `lookup`, the front-end protocol's `LookupRoom`) and a user's
   explicit join. IRC `LIST`, even `LIST` naming exactly one catalogue
   channel, is a listing and shows only what is stored.
3. **Only for rooms that may be open.** A room whose last details row
   says it is not open (role 0 lacks `canOpenJoin` and the user is not
   a participant) or refused a look-up is not looked up again unless
   the user names it and confirms (IRC: `lookup <room> again`). A room
   whose openness is unknown, which is every room met only by a link,
   is looked up on request: the look-up is the only way to learn it.
   Join-code rooms cannot be looked up at all (§1.2).
4. **One at a time.** A look-up names one room. No `LIST` fetches.
5. **The user is told before the first look-up** what it reveals, once
   per front-end connection (IRC: a NOTICE; JMAP: the system Chat's
   answer). The system Chat has no connection: there it is once per
   system Chat for each run of the agent (decision mimid-1wgh.344
   item 5).

**As built** (plan step 5, bead mimid-7n7n.41.5): `Store::lookup_room(uri,
again)` (mimid-agent-store `catalogue::lookup`) applies rules 3 and 4
and keeps the answer as the room's details row, source `Fetched`;
nothing else in the store calls it, and rule 5 is the front ends'.
`Agent::room_details` (agent.rs, with the checks in mimid-agent-core's
`lookup` module: `details_of`, `verified`, `refusal`) sends the request
with a fresh signature key and believes the answer only after the
response's signature and room, then the GroupInfo's signature against
its tree and the tree hash against the GroupContext
(`mimi_mls::Member::inspect_group_info`, which builds the group in a
throwaway store and joins nothing), the hub as one of the group's
external senders, and `room_metadata` naming the room. The four
components are read through mimi-protocol's and mimi-room-policy's
codecs, each capped at `MAX_LOOKUP_COMPONENT_LEN` (1 MiB); one too long
or malformed fails the look-up and keeps nothing. Which provider errors
count as refusals, and those readings, are decision mimid-1wgh.337.
Any room URI can be looked up (beads mimid-7n7n.41.17,
mimid-7n7n.41.18): one the catalogue does not hold is asked for with
nothing recorded, and when its details come back the `Requested`
sighting (§3.5) and the details row are recorded under one hold of the
store's state, which checks again that the room is not held (one a sync
sighted meanwhile gets the row and no sighting); a refusal of it answers
`LookupRefused` and a failure the agent's error, each keeping nothing,
so a retry is sent again. When the catalogue is full of rooms the user
is in, `NotCatalogued` answers and nothing is sent. The tests
(crates/mimid-agent-store/tests/catalogue_lookup.rs) count the
`FetchGroupInfo` requests: none for a URI that names no room, which
records nothing, one for each retry of a refused or failed URI never
held, and none for a listing or a sync after the sightings; the one
`Requested` row and its details row load as saved after a restart. The GroupInfo
request, its answer's checks and decryption are one function that
`join_external` and `fetch_tree` share with it.

Rule 5 as built (decisions mimid-1wgh.343 item 9, mimid-1wgh.344 item
5): the service command `lookup` (mimid-agent-store
`service::catalogue::lookup`) says `LOOKUP_WARNING` before the look-up
when `Caller::warn_before_lookup` says so: "a look-up asks the room's
hub about the room: your provider and the hub learn that you asked, and
whoever runs the hub can tell the room's owner, or whoever showed you
the room, that you looked". IRC in the agent's process says it once per
connection, the JMAP system Chat once per system Chat for each run of
the agent, and the front-end socket's `Service` request (how `mimid-irc`
runs the service commands) before every look-up, since it keeps nothing
per connection. The front-end protocol's `LookupRoom` request says
nothing: a front end that sends it tells its user itself.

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
account. That is what joining means. A join from the catalogue is not
confirmed first (Mark, Q3): IRC's JOIN joins at once, and the front end
says what it revealed after, in the answer to the join, not before it.

**As built** (plan step 6, bead mimid-7n7n.41.6):
`Store::join_catalogue_room(uri)` (mimid-agent-store
`catalogue::lookup`) calls `Agent::join_open(room)`, which asks for the
GroupInfo as a look-up does and verifies it the same way
(`lookup::verified`), then makes the external Commit through
`join_opened`, the path `join_external` shares, with an inline
participant-list add in `lookup::open_join_target`'s role (decision
mimid-1wgh.322), kept in the outbox and sent as every external Commit
is. A user already in the participant list joins as a client of its
own with no add; a user not in it, of a room whose role 0 does not hold
`canOpenJoin`, gets `NotPermitted` before any Commit; a URI the
catalogue does not hold is recorded `Requested` when the join succeeds,
and not at all when it fails (bead mimid-7n7n.41.18); and a join is
not a look-up, so rule 3 does not hold it back and no details row is
written (decision mimid-1wgh.339, accepted by Mark 2026-12-05 with item
3 adjusted). The sighting is recorded when `join_open` returns, not left
to the next sync: the room record that sync makes adds a catalogue
entry only for a discoverable room (§3.1), so a join of a room that is
not discoverable would otherwise leave it out. A join that ends in
`UpdateQueued` records nothing when it returns; its outbox entry's
`Join` finish carries `requested`, so whichever sync sees the hub accept
the Commit, after a restart too, gets `Event::JoinOpenAccepted` after
the join's `MembersChanged`, and the store then records the room
`Requested` if the catalogue does not hold it, under the same full
catalogue rule (bead mimid-7n7n.41.20). A queued Commit the hub refuses
when it is sent again is an `Event::Problem` and records nothing. A
refusal, by the hub's GroupInfo answer or of the Commit, leaves nothing
joined or recorded and the outbox empty. The tests are
crates/mimid-agent/tests/catalogue_join_two_providers.rs and, for a
join left queued, crates/mimid-agent-store/tests/catalogue_lookup.rs.

### 5.4 What the catalogue itself reveals

It is in `mimid.sqlite`, with the messages it came from, under the same
protections. It holds who showed the user which room and when, which is
already in the messages while they last, and stays after a message is
retracted, expires or is burned (§3.2, the cost of Q4): that is a trace
the disappearing message did not take with it. It holds declined
invites, which today leave no trace once declined: that is new, and it
is the point of the bead. It reaches no server.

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

**LIST.** `LIST` sends a 322 for each channel the connection
shows (`Session::list`, crates/mimid-agent-irc/src/command.rs), and
for the catalogue:

- `LIST` with no channel parameter: the joined channels as now, then
  one 322 per catalogue room not joined, newest `last_met` first, at
  most `MAX_LIST_CATALOGUE` of them. Fetches nothing.
- The 322 of a catalogue room: `<channel> <count> :<marker> <topic>`.
  `<count>` is the details row's user count, or 0 when there is none
  (RPL_LIST's `<client count>` is an integer; there is no "unknown").
  The marker is INVENTED (decision mimid-1wgh.315), since 322 has no
  field for it: `[not joined; <how> <date>]`, or
  `[not joined; <how> <date>; private]` when the latest details row
  says `discoverable` is false (Mark, Q8). `<how>` is
  `link from <nick>`, `invite from <nick> declined`, `invite lapsed`,
  `was in it` or (later) `listed by <domain>`, from the latest
  sighting, and `<date>` is `YYYY-MM-DD`. A room met only by a link has
  no details, so whether it is private is not known and it is not
  marked. Then the topic: the details' `room_subject`, else its
  description, else `(no details; /msg *mimid lookup <channel>)`. A
  room whose look-up was refused says `(closed as of <date>)`.
- `LIST <channel>` naming one or several catalogue rooms: their 322s
  from what is stored, then 323. It fetches nothing (Mark, Q2).
- ELIST conditions stay unadvertised and ignored, as now. 321 stays
  unsent.

Modern IRC: "If this parameter is not given, the information about all
visible channels (those not hidden by the secret channel mode rules) is
returned." A catalogue room the user was given a link to is listed even
when it is not discoverable, marked `private` (Mark, Q8; decision
mimid-1wgh.324): the list is this user's memory, not the network's
directory, and the link was the way in that room-policy-04 §5 names for
a non-discoverable room.

**JOIN.** JOIN of a catalogue room's channel name joins the room at
once, with no confirmation step (Mark, Q3; decision mimid-1wgh.317):
the external join (§9 step 6) fetches the GroupInfo it needs, which is
the join's own request and not a look-up. The room's JOIN follows when
the room arrives, as for an accepted invite, with a NOTICE saying what
the join revealed (§5.3). JOIN of an unknown name still hosts a new
room (§7.1 of agent-frontends.md). This is IRC's own meaning of JOIN: a
channel in the list is joined, not created. A room that refuses gets
473 ERR_INVITEONLYCHAN, with the hub's reason. The cost (§11 item 3):
whoever posts links can take channel names, and a mistaken join is
visible to the room.

**MODE.** `MODE #c` answers 324 with `+nt` and the modes that say
what the room's policy says: `+s` when `discoverable` is false, and
`+i` when role 0 lacks `canOpenJoin`, which is what IRC users expect
the two to mean (Modern: Secret Channel Mode, Invite-Only Channel
Mode). `CHANMODES` gains `i` and `s` in its type-D group (decision
mimid-1wgh.318). `MODE #c -s`, `+s`, `-i` and `+i` change them (§7.2):
one MODE line is one Commit; a user whose role lacks the capability
gets 482 ERR_CHANOPRIVSNEEDED. When anyone changes them, every member's
IRC clients see `:<nick> MODE #c <modes>` from the member who committed
the change.

**Service commands** (crates/mimid-agent-store/src/service.rs, so the
JMAP system Chat takes them too, §6.2):

| Command | Does |
|---|---|
| `catalogue [<text>]` | lists the catalogue, newest first, each with its channel name (IRC), URI, how met and details; `<text>` filters by name, topic or URI, locally |
| `lookup <#channel, room URI or n> [again]` | looks the room up (§5); `again` for a room that refused before |
| `join <#channel, room URI or n>` | joins it (§6.1 JOIN) |
| `forget-room <#channel, room URI or n>` | deletes it from the catalogue (§4.4) |
| `create <#name> [discoverable] [open] [public]` | hosts a room (§7.1); `public` is both |
| `access <#channel or n> [discoverable or private] [open or invite] [public]` | shows or changes a room's access (§7.2); `public` is both |
| `rooms` | as now, plus a count of catalogue rooms and the `catalogue` hint |

The words are decision mimid-1wgh.319, except `access`, which is
decision mimid-1wgh.328.

`n` is the number `catalogue` printed, for JMAP, where there are no
channel names.

**As built** (plan step 9, bead mimid-7n7n.41.9): a catalogue room the
user is not in holds its channel name in `Names` (crates/mimid-agent-irc
names.rs, `Held::Catalogue`), kept in the catalogue room's `ext["irc"]`
through the name store; the room takes it when it arrives and the
catalogue holds it again when the room is left. `LIST` (command.rs) adds
the 322s from the stored rows and asks nothing, which
crates/mimid-agent/tests/irc_catalogue.rs shows by counting the agent's
GroupInfo requests; a details row with neither subject nor description
gives the marker alone. JOIN of a held name calls
`Store::join_catalogue_room`, answering 473 for the hub's refusal or a
closed role 0 and 403 for any other failure. 324 is `+inst` for a room
neither discoverable nor open, `CHANMODES=b,,,inst`; `MODE ±s±i` is one
`Store::set_room_access` call, and the MODE line is the difference the
room record shows when the change is read back, from `access_set`'s
committer (render.rs). The service commands are
crates/mimid-agent-store/src/service/catalogue.rs, run by `service::run`
for every front end; a front end that keeps a listing (IRC, per
connection) resolves `n`, and one that names rooms (IRC channels)
resolves its names, through `Caller`. `StoreApi` gained
`set_room_access` and `join_catalogue_room`, which the front-end client
sends as requests (§6.3); out of process the service commands go to the
agent as `Service`, and refuse `n`, since the agent keeps no listing
per front end (decision mimid-1wgh.345 item 8). The readings the decisions left
open (what `n` is, what `catalogue` prints, the `Requested` marker, the
mode string, the JOIN numerics, the look-up warning once per connection)
are decision mimid-1wgh.343.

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
without a code. Mark filed it as bead mimid-1wgh.302 (Q5), in mimid's
tracker; nothing is to be written in ~/PROJECT/jmap-chat-spec yet, and
each write there needs his approval (AGENTS.md). The proposal, written to the jmap-chat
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
> the user looked (the tracking-pixel problem); a listing may outlive
> the Message it came from, and if it does, the privacy text says that
> it keeps a trace of a deleted Message. A group Chat MAY have
> `isDiscoverable` and `isOpenJoin` (Boolean), set by `Chat/set` create
> or update under the same capability by a member the server lets
> change them. MIMI appears only in draft-atwood-jmap-chat-mimi-00, as
> the binding: `link` is the room URI, `lookup` is the §5.6 GroupInfo
> request, `join` the external Commit, `isDiscoverable` is
> `discoverable`, `isOpenJoin` is role 0's `canOpenJoin`.

**Until then**, the JMAP user has the catalogue through the system Chat
(bead mimid-7n7n.31), whose commands the shared service module already
runs for both front ends: `catalogue`, `lookup`, `join`, `forget-room`,
`create` and `access` (§6.1) are marked "yes" for the system Chat. No
new JMAP object, so no write to crate-jmap or jmap-chat-spec.

**As built** (plan step 10, bead mimid-7n7n.41.10; decision
mimid-1wgh.344): each command is a Message the owner writes in the
system Chat, answered by one notice there and sent nowhere. A `<room>`
is a room URI, the id of the room's Chat (the room record's key), or
the number the last `catalogue` listing printed; a `#channel` names
nothing here. An answer names a room by its URI and, quoted as peer
text, what it is called: the room record's name for a room the user
has a Chat for, else the catalogue's best name (§6.1 "Names"). A line
to type back names it by URI. `create`'s name is free text: every word
before the trailing flag words, as typed. The numbers and whether the
look-up warning was said are kept in the JMAP front end's memory per
system Chat, shared by every client of the account, since the listing
is one notice they all read; a restart or a new system Chat starts
without them. The help lists the six commands, `create` in this form.

**The access property** (Mark, Q7, asked for "a JMAP property"). A
Chat property for `discoverable` and open join needs a name in a
jmap-chat draft and a field in crate-jmap's `Chat`. The name belongs to
mimid-1wgh.302's capability (the `isDiscoverable` and `isOpenJoin`
above), which is not to be written yet, and each crate-jmap write needs
Mark's approval. So it is its own step (§9 step 11), blocked on
mimid-1wgh.302; until it lands the system Chat's `access` command is the
JMAP user's way, and a change made from IRC is not visible on the Chat
object.

### 6.3 The front-end protocol

The catalogue is one more record kind in the agent-to-front-end protocol
(docs/design/agent-frontend-protocol.md §4.3, §4.4; crates/mimid-frontend;
bead mimid-7n7n.41.12). Built as follows; the readings are decision
mimid-1wgh.345.

- **The record.** `Catalogue`, one per catalogue room, keyed by its room
  URI in normal form: the JSON form of
  `mimid_agent_store::catalogue::CatalogueRecord` (`room`, without its
  `ext`; `sightings`, earliest first; `details`, if any), in `Load` and
  in `Changed`. `joined` is not sent: the front end derives it from the
  Room records it holds, as `State::catalogue_entries` does. The self
  room's entry is never sent (`HiddenRooms::has_catalogue`).
- **The change.** `CatalogueChanged` names the room by `uri` (a room URI
  may be 512 octets, past a key's 255), with the record as it now is,
  or none once it is forgotten or evicted.
- **The requests**, each named after its `Store` method, as every Store
  action is: `LookupRoom` (`uri`, `? again`), answered with the
  `Catalogue` record; `JoinCatalogueRoom` (`uri`), answered with the room
  URI; `ForgetCatalogueRoom` (`uri`), answered `changed`; `SetRoomAccess`
  (`room` key, `? discoverable`, `? openJoin`), answered `outcome`.
  `ForgetRoom` was `Store::forget_room`'s already, so the note's earlier
  `JoinRoom` and `ForgetRoom` are not the names.
- **Creation.** `CreateRoom` takes `? discoverable` and `? openJoin`
  (`Store::create_room_with`); absent is false.
- **The room's flags** (`discoverable`, `openJoin`, `accessSet`) were in
  the Room record's image already.
- **The Rust client** (mimid-frontend-client) puts each `Catalogue`
  record in its mirror's `State::catalogue` through `Catalogue::put`,
  which checks the rows as a load does, so IRC's LIST reads
  `catalogue_entries()` out of process as in process; `set_room_access`
  and `join_catalogue_room` are requests; `lookup_room`,
  `forget_catalogue_room` and `create_room_with` are `Client` methods,
  since `StoreApi` holds only what IRC calls.
- **IRC out of process** (`mimid-irc`) keeps the channel names it holds
  for catalogue rooms in `irc.sqlite`'s `catalogue_channels` table
  (schema version 2), and drops a row when its room leaves the
  catalogue. `*mimid` numbers are still refused there.
- **libmimidfe** (clients/c) knows the four requests, the change (its
  `key` is the URI) and the record type, and builds each request as the
  fixtures have it.

Not the same out of process: a refusal by room policy crosses the socket
as text with code `notAllowed` or `refused`, so IRC answers MODE and a
catalogue JOIN refused that way with a NOTICE and 403 rather than 482 and
473 (bead mimid-ltf0).

## 7. A room's access: discoverable and open join

Two flags, kept apart because the spec keeps them apart (Mark, Q6;
decision mimid-1wgh.320): `discoverable` is
`base_room_policy.discoverable` (room-policy-04 §5), and open join is
`canOpenJoin` on role 0 (§8.1.1), in `roles_list`. A discoverable room
that nobody can join from outside is a room that says it exists (and
might take knocks one day); an open-join room that is not discoverable
is one for whoever has the link. A front end may offer the word
`public` for both at once; the agent and the front-end protocol take
only the two flags, so the record says which the user chose.

### 7.1 At creation

**HostOptions.** Two new fields in `HostOptions`
(crates/mimid-agent-core/src/agent.rs), both false in every constructor
as now:

- `discoverable: bool`: `base_room_policy.discoverable` true
  (room-policy-04 §5). Today `default_base_policy` sets it false.
- `open_join: bool`: role 0 holds `canOpenJoin`, with an
  `authorized_role_changes` entry from 0 to the member role (role 2,
  `ROLE` in `default_roles`), and nothing else, so anyone may add
  themselves as a member (room-policy-04 §8.1.1; decision
  mimid-1wgh.321). Today `default_roles` defines no role 0 entry. The
  hub already enforces this case (tests `a1_open_join` in
  crates/mimid-server/tests/hub_policy.rs,
  `unlisted_user_needs_open_join_or_preauthorization` in
  hub_group_info.rs).

Refused together with `direct`, `self_room`, `call` and `open` (an open
room has no policy to put either in), as `host_room` refuses other
contradictions now.

`Store::create_room_with` passes them through.

**As built** (bead mimid-7n7n.41.7): role 0 is named `no_role`, as
room-policy-04 Appendix A names it, with no constraints, and comes
first in the roles list, before the default roles unchanged.
With the caller's own `roles`, `open_join` applies the rule §7.2
opens a room by, through the one function both call (`opened` in
agent.rs; decision mimid-1wgh.341, reading (c), Mark 2026-12-05; bead
mimid-7n7n.41.19): role 0 gains `canOpenJoin` when it has an
`authorized_role_changes` entry from 0 to a non-zero role, and an open
joiner takes that entry's role; otherwise the room is refused, naming
the missing entry, and nothing is hosted. No member role is guessed.
Only mimid's default roles carry the entry `(0 → [2])` built in, so
roles equal to them gain it as above. The store takes
the two flags as `RoomAccess` (`Store::create_room_with`). The encodings
are fixtures, hand-encoded, in
crates/mimid-agent-core/tests/fixtures/room_access, checked against the
hub's GroupContext by tests/room_access.rs.

**Front ends** (decision mimid-1wgh.319):

- IRC: `/msg *mimid create #name discoverable open`, either word, both,
  or `public` for both. Plain `JOIN #new` still hosts a room with
  neither. On IRC the result shows in `MODE`: `-s` for discoverable,
  `-i` for open.
- JMAP: the system Chat's `create` until mimid-1wgh.302's
  `isDiscoverable` and `isOpenJoin` exist; then `Chat/set` create.
- The front-end protocol: the two options on its create action.

A room made discoverable gets its `Member` sighting at the next sync,
like any other (§3.1).

### 7.2 Changing a room that exists

Mark, Q7: in this plan, not a follow-up.

**The update.** Changing `discoverable` is an AppDataUpdate of
`base_room_policy` carrying the room's current `BaseRoomPolicy` with
only `discoverable` changed (room-policy-04 §5: `BaseRoomUpdate` has the
`BaseRoomPolicy` format). Changing open join is an AppDataUpdate of
`roles_list` carrying the room's current `RoleData` with only role 0
changed (§3: "the value of the update field completely replaces the
value of the data field"). Opening adds `canOpenJoin` to role 0 and,
if role 0 has no entry from 0, the entry `(0 → [member role])` of
§7.1; closing removes `canOpenJoin` and role 0's entry from 0, so a
closed room's role 0 is `default_roles`' again. In a room whose
`roles_list` is not mimid's default and whose role 0 has no entry from
0 to a non-zero role, the agent refuses to open it rather than guess
a target role; the same rule decides `HostOptions::open_join` with the
caller's own roles (§7.1; decision mimid-1wgh.341).
Changing both is one Commit with both updates. §3 forbids a
`roles_list` update in the same Commit as any participant list change,
so the Commit carries nothing else. (Decision mimid-1wgh.326.) `Agent::set_room_access(room, discoverable: Option<bool>,
open_join: Option<bool>)`, built as `Agent::set_room_subject` is: the
room must be active, the role checked first, the Commit through
`commit`, `NotPermitted` naming the missing capability.

**Who may change it** (decision mimid-1wgh.325).
room-policy-04 §8.6: `canChangeRoomMembershipStyle` lets its holder
"modify the base room membership style", and `canChangeRoleDefinitions`
lets its holder "make changes to the definitions of the Roles
component". The hub already requires the first for any
`base_room_policy` update, whatever field changes (decision
mimid-1wgh.6.43), and the second for any `roles_list` update (decision
mimid-1wgh.6.2). So changing `discoverable` needs
`canChangeRoomMembershipStyle` and changing open join needs
`canChangeRoleDefinitions`, and the agent checks the user's role before
it builds the Commit. In mimid's default roles both belong to the admin
(role 3), whom the creator is; a member holds neither (bug mimid-y2hi
took `canChangeRoleDefinitions` away from members). In a room hosted by
another implementation, whatever its roles say.

**Members who joined while it was open** (decision mimid-1wgh.327).
They stay, in the role they joined with. Nothing in
room-policy-04 removes a participant when `roles_list` or
`base_room_policy` changes, and neither update touches the participant
list (protocol-07 §7.5). Closing stops new open joins only; removing
anyone is `canRemoveParticipant` or `canKick`, as for any member.
Making a room non-discoverable likewise withdraws nothing: other users'
catalogues keep their sightings and details (§4.2), and only their
next look-up shows the change.

**How other members' agents learn of it** (decision mimid-1wgh.328).
Every member's agent applies the Commit and reads
`base_room_policy.discoverable` and role 0's `canOpenJoin` from the new
GroupContext; a change, whoever made it, is a new journal event
`RoomAccessChanged { room, discoverable, open_join, by }`, `by` the
committer as MLS authenticated it. The store keeps both on the room
record (`Room::discoverable`, `Room::open_join`) at sync. A room that
becomes discoverable gets its `Member` sighting (§3.1), and any change
writes a `Member` details row at the new epoch (§4.1). IRC sends
`:<nick> MODE #c <modes>` to the channel (§6.1). JMAP shows it through
the system Chat's `access` until the property exists (§6.2). The
front-end protocol has the flags on the room record and the change in
the feed.

**What it reveals.** Nothing new: the update is in the room's
GroupContext, which every member and the hub already read.

**As built** (bead mimid-7n7n.41.8): `Agent::set_room_access` and
`Agent::is_open_join` in crates/mimid-agent-core/src/agent.rs, the
roles built by `opened` and `closed` there; `Event::RoomAccessChanged`
also carries the hub's acceptance time, and the store keeps it with
`by` as `Room::access_set`; `Store::set_room_access` in action.rs. A
self room, a one-to-one room and a call's room are refused as at
creation; a flag that already has the value asked for is not sent, and
a call that changes nothing sends no Commit; closing drops role 0 when
nothing but the bare `no_role` is left of it, so a mimid room closed
again has `default_roles` byte for byte; each sync whose epochs moved
also reads both flags of every active room again, so a record written
before they were kept is corrected. These readings are decision
mimid-1wgh.342 (open). The `Member` sighting and details row needed
no new code: §3.1's sync pass runs whenever an epoch moves, which the
access Commit does. The Commit's updates are fixtures in
crates/mimid-agent-core/tests/fixtures/room_access
(`base-room-policy-not-discoverable.hex`, `roles-list-open-join.hex`),
checked against the hub's GroupContext by tests/room_access_change.rs;
crates/mimid-agent/tests/room_access_two_providers.rs runs the change
across two providers through the stores.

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
  must still be a valid URI or nothing); a non-ASCII symbol inside or
  right after it (the whole URI is dropped).
- IRIs: a non-ASCII letter, digit, mark or punctuation mark in the room
  ID is percent-encoded after NFC (`clubé` and `clube` with U+0301 are
  both `club%C3%A9`; `club·house` is `club%C2%B7house`); non-ASCII
  punctuation at the end (closing curly quotes, guillemets, CJK full
  stops, with `.` in any mix) is stripped.
- Normalized: `MIMI://A.Example/r/Club` is `mimi://a.example/r/Club`; a
  query and a fragment are dropped.
- `MAX_ROOM_URI_LEN` at and past; `MAX_ROOM_URIS_PER_MESSAGE` at and
  past; duplicates count once; the message's own room is skipped; a
  10 MiB body of `mimi://` repeated finishes in linear time.

**Store** (mimid-agent-store, SQLite):
- A message with a room URI makes one sighting with sender, key, time;
  its retraction, expiry under the sender's time and the room's policy,
  burn-on-read, delete after read and local delete each leave the
  sighting exactly as it was (decision mimid-1wgh.312).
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
  received, when `LIST` is sent with no, one or several channels, or
  when the catalogue is listed: a test provider that fails on any
  GroupInfo request.
- Access (§7.2): the admin opens and closes a room and makes it
  discoverable and not, each as one Commit whose updates are
  byte-commented hex; a member gets `NotPermitted` naming the
  capability and nothing is sent; another member's agent sees
  `RoomAccessChanged` with the committer and its room record changes; a
  user who joined while the room was open is still a participant after
  it is closed, and a second outsider's open join is then refused by
  the hub; a room with non-default roles and no role 0 entry from 0 is
  refused when opened.

**Front ends:**
- IRC: `LIST` shows joined channels then catalogue rooms with the
  marker, `private` on a linked room whose details say not
  discoverable; `LIST #c` and `LIST #a,#b` of catalogue rooms show what
  is stored and fetch nothing; `JOIN` of a catalogue name joins at once
  and of an unknown name hosts; `MODE #c` shows `+s`/`+i` from policy;
  `MODE #c -s-i` by the admin changes both in one Commit and every
  member's client sees the MODE line; by a member it gets 482;
  `CHANMODES` lists them; the service commands, `create ... public`
  and `access` among them.
- JMAP: the system Chat answers `catalogue`, `lookup`, `join`,
  `forget-room`, `create`, `access`. The Chat property's tests are
  step 11's, with its draft text.
- Front-end protocol: the records and actions round-trip as the
  protocol's existing ones do (decode, compare, re-encode, byte-equal).

## 9. Build plan

Approved by Mark 2026-12-04 with his answers Q1 to Q8. Each step is a
sub-issue of mimid-7n7n.41, named after it. The decision beads for the
INVENTED values (§10) were filed with this revision, not as a step:
filing them first lets every step's bead cite its decisions by id. The
values Mark approved are closed decisions; the four this revision added
for §7.2 were decided by Mark on 2026-12-04, before step 8. Other
agents may still be working in crates/mimid-agent-irc and
crates/mimid-agent-jmap, so steps 9 and 10 wait for that work to land.

1. **GATE: joining an open room through the agent's own provider**
   (mimid-7n7n.41.1).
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
   Depends on: nothing.

2. **Recognizer (§3.2)** (mimid-7n7n.41.2).
   Scope: pure `room_uris(text, own_room) -> Vec<String>` and the
   `text/uri-list` reading, with `MAX_ROOM_URI_LEN` and
   `MAX_ROOM_URIS_PER_MESSAGE`; uses `mimi_protocol::IdentifierUri`.
   Files: new crates/mimid-agent-store/src/catalogue/scan.rs (+ mod.rs).
   Tests: §8 Recognizer.
   Depends on: nothing. Parallel with 1, 3, 7.

3. **Tables and record (§4)** (mimid-7n7n.41.3).
   Scope: the three tables (schema version bump, migration that only
   adds tables), record types, insert-sighting, write-details (latest
   per room), the bounds and eviction, forget; nothing else deletes a
   sighting; a `Change` variant `CatalogueChanged(uri)` on the feed;
   the dump shows the tables.
   Files: crates/mimid-agent-store/src/catalogue/mod.rs, db.rs,
   change.rs, record.rs (types), dump.rs.
   Tests: §8 Store, the bounds, the property test.
   Depends on: nothing. Parallel with 1, 2, 7.

4. **Sources (§3.1-§3.3)** (mimid-7n7n.41.4).
   Scope: `Agent::is_discoverable(room)`; at sync, the `Member`
   sighting and details for discoverable rooms; at message store and
   edit, `Message` sightings; at `decline_invite` and a failed
   `accept_invite`, `Declined` and `Lapsed`. No withdrawal: every
   message deletion path leaves the sightings, and a test shows it for
   each.
   Files: crates/mimid-agent-core/src/agent.rs (accessor);
   crates/mimid-agent-store/src/sync.rs, sync/replace.rs (edits),
   action.rs.
   Tests: §8 Store (sources; deletion leaves sightings); "nothing is
   sent on receipt" with a failing provider.
   Depends on: 2, 3.

5. **Look-up (§5)** (mimid-7n7n.41.5).
   Scope: factor the GroupInfo request, response check and decryption
   out of `join_external` and `fetch_tree` into one function; new
   `Agent::room_details(room) -> RoomDetails` that verifies the
   GroupInfo's signature against the tree and the tree hash against the
   GroupContext without joining (a new
   `mimi_mls::Member::inspect_group_info`, since only mimi-mls may use
   OpenMLS), then reads `room_metadata`, `base_room_policy`,
   `roles_list` and `participant_list` through mimi-protocol's codecs;
   `Store::lookup_room(uri, again)` that applies §5.1 rules 3 and 4 and
   writes the details row or the refusal. Called only from an explicit
   request.
   Files: crates/mimi-mls/src/member.rs; crates/mimid-agent-core/src/agent.rs;
   crates/mimid-agent-store/src/action.rs, catalogue/mod.rs.
   Tests: §8 Agent and protocol (look-up, refusal, hostile hub).
   Depends on: 1, 3.

6. **Join from the catalogue** (mimid-7n7n.41.6).
   Scope: `Agent::join_open(room)`: GroupInfo by step 5's function, the
   target role from role 0's `(0 → targets)` entry (§10), external
   Commit with the participant-list add, through the outbox as
   `join_external` does; `Store::join_catalogue_room(uri)`. No
   confirmation step.
   Files: crates/mimid-agent-core/src/agent.rs, outbox.rs;
   crates/mimid-agent-store/src/action.rs.
   Tests: the join end to end across two providers; a room that refuses.
   Depends on: 1, 5.

7. **Creating a discoverable or open-join room (§7.1)**
   (mimid-7n7n.41.7).
   Scope: `HostOptions::discoverable`, `HostOptions::open_join`, the
   policy and role 0 entry, the refusals; `Store::create_room_with`
   options.
   Files: crates/mimid-agent-core/src/agent.rs;
   crates/mimid-agent-store/src/action.rs.
   Tests: byte-commented encodings; hub accepts the room; a second user
   looks it up and joins (with steps 5, 6).
   Depends on: nothing. Parallel with 1-6.

8. **Changing an existing room's access (§7.2)** (mimid-7n7n.41.8).
   Scope: `Agent::set_room_access(room, discoverable, open_join)`: the
   `base_room_policy` and `roles_list` AppDataUpdates in one Commit with
   no participant list change, the role checked first; every member's
   agent emits `RoomAccessChanged` on any change; `Room::discoverable`
   and `Room::open_join` kept at sync; the catalogue's `Member` sighting
   and details row at the change; `Store::set_room_access`.
   Files: crates/mimid-agent-core/src/agent.rs, journal.rs;
   crates/mimid-agent-store/src/sync.rs, action.rs, record.rs,
   change.rs, catalogue/mod.rs.
   Tests: §8 Agent and protocol, Access.
   Depends on: 3, 7 (the role 0 entry), and the decisions
   mimid-1wgh.325 to mimid-1wgh.328.

9. **IRC (§6.1)** (mimid-7n7n.41.9).
   Scope: `Held::Catalogue` names kept in `ext["irc"]`; `LIST` with the
   marker and `private`, never a look-up; `JOIN` of a catalogue name
   joins at once; 324 `+s`/`+i` from the room record and `CHANMODES`;
   `MODE +s/-s/+i/-i` through step 8, 482 on `NotPermitted`, and the
   MODE line on `RoomAccessChanged`; the service commands in the shared
   module (`catalogue`, `lookup`, `join`, `forget-room`, `create` with
   `discoverable`, `open` and `public`, `access`).
   Files: crates/mimid-agent-irc/src/names.rs, command.rs, register.rs,
   service.rs; crates/mimid-agent-store/src/service.rs.
   Tests: §8 Front ends, IRC.
   Depends on: 4, 5, 6, 7, 8; and other agents' work in
   crates/mimid-agent-irc landing.

10. **JMAP system Chat (§6.2)** (mimid-7n7n.41.10).
    Scope: the shared service commands marked for the system Chat,
    `access` among them. No write to crate-jmap or jmap-chat-spec.
    Files: crates/mimid-agent-store/src/service.rs, service/tests.rs;
    crates/mimid-agent-jmap only if the system Chat needs wiring for new
    commands.
    Tests: §8 Front ends, JMAP.
    Depends on: 9's service commands; and other agents' work in
    crates/mimid-agent-jmap landing.

11. **JMAP Chat properties for the access flags (§6.2)**
    (mimid-7n7n.41.11).
    Scope: a Chat property for each flag, read from the room record and
    set by `Chat/set` update through `Store::set_room_access`, with
    `Chat/changes` after a change from any front end.
    Files: crates/mimid-agent-jmap; crate-jmap's `Chat`, with Mark's
    approval for that write.
    Tests: `Chat/get`; `Chat/set` update by the admin and refused for a
    member; `Chat/changes` after a change made from IRC.
    Depends on: 10; and mimid-1wgh.302, which names the properties and
    is not to be written yet.

12. **Front-end protocol (§6.3)** (mimid-7n7n.41.12).
    Scope: `Catalogue` record, `LookupRoom`, `JoinCatalogueRoom`,
    `ForgetCatalogueRoom`, `SetRoomAccess`, create options, the flags on
    the room record; mimid-frontend-client mirror. Built as §6.3 says.
    Files: crates/mimid-frontend, crates/mimid-frontend-client,
    docs/design/agent-frontend-protocol.md.
    Tests: CBOR round trip per AGENTS.md's fixture direction.
    Depends on: 3, 5, 6, 7, 8.

13. **Docs** (mimid-7n7n.41.13).
    Scope: this note's status line and §11 as each item is settled;
    agent-frontends.md mapping rows (LIST, JOIN, MODE, service), and in
    its §7.20 to §7.22, where disappearing messages are described, a
    pointer to §3.2's cost (a retracted, expired or burned message
    leaves its sightings); docs/design/irc-coverage.md's `LIST` and
    `MODE` rows; the evidence line of mimid-1wgh.37.124 ("mimid now has
    a catalogue and open join, and still nothing to discover with").
    Depends on: 9, 10, 12. Not on 11, which is blocked outside this
    plan and documents itself.

## 10. INVENTED values and their decision beads

Rows 1 to 21 were approved by Mark on 2026-12-04 with the plan and are
closed decisions. Rows 22 to 25 come from §7.2 and were decided by
Mark on 2026-12-04, and are closed. Rows 26 on are the readings the
steps needed while building; each says whether its decision is closed
or still open to Mark.

| # | Value | Chosen | Decision |
|---|---|---|---|
| 1 | The only room reference recognized in text is the MIMI room URI (protocol-07 §2.1), since no draft defines a join link (room-policy-04 §6.2 `join_link` is opaque) | §3.2 grammar; query and fragment dropped | mimid-1wgh.304 |
| 2 | Which content is scanned | the stored body (`text/plain`, `text/markdown`) and inline `text/uri-list` parts; not ExternalPart URLs | mimid-1wgh.305 |
| 3 | `MAX_ROOM_URI_LEN` | 512 octets | mimid-1wgh.306 |
| 4 | `MAX_ROOM_URIS_PER_MESSAGE` | 4, as `MAX_CALLS_PER_MESSAGE` | mimid-1wgh.307 |
| 5 | `MAX_SIGHTINGS_PER_ROOM` | 16, the first always kept | mimid-1wgh.308 |
| 6 | `MAX_CATALOGUE_ROOMS` and the eviction order | 1024; oldest `last_met` not joined | mimid-1wgh.309 |
| 7 | `MAX_DETAILS_PER_ROOM` | 1 (latest epoch) | mimid-1wgh.310 |
| 8 | `MAX_CATALOGUE_TEXT` | 1024 octets for a subject or description | mimid-1wgh.311 |
| 9 | Whether a message's deletion withdraws its sightings | **no**: strictly append-only (Mark, Q4, reversing the first draft's "yes"); the cost is in §3.2 | mimid-1wgh.312 |
| 10 | What a details row keeps | counts, not the member list | mimid-1wgh.313 |
| 11 | The look-up rules (§5.1): only on explicit request of one room, never on any `LIST`; `again` for a refused room | as §5.1 (Mark, Q2) | mimid-1wgh.314 |
| 12 | IRC: the 322 marker text, `private`, and the count 0 when unknown | `[not joined; <how> <date>]`, `; private` when not discoverable | mimid-1wgh.315 |
| 13 | IRC: `MAX_LIST_CATALOGUE` | 200 per `LIST` | mimid-1wgh.316 |
| 14 | IRC: catalogue rooms hold channel names as invites do; JOIN of one joins at once | yes, no confirmation (Mark, Q3) | mimid-1wgh.317 |
| 15 | IRC: 324 shows `+s` for not discoverable, `+i` for role 0 without `canOpenJoin`; `CHANMODES` type D gains `is`; `MODE` sets them, 482 when not permitted | yes | mimid-1wgh.318 |
| 16 | Service commands and their words | `catalogue`, `lookup`, `join`, `forget-room`, `create ... discoverable open public` | mimid-1wgh.319 |
| 17 | `discoverable` and `open_join` as two flags | yes; front ends may offer `public` for both (Mark, Q6) | mimid-1wgh.320 |
| 18 | The open-join role 0 entry: `canOpenJoin` only, `(0 → [2])` | yes | mimid-1wgh.321 |
| 19 | The target role `join_open` asks for | the first non-zero index in role 0's `(0 → targets)` entry | mimid-1wgh.322 |
| 20 | The sighting kinds and their numbers, `Directory` reserved | `Member`=1, `Message`=2, `Declined`=3, `Lapsed`=4, `Directory`=5; `Requested`=6 (row 28) | mimid-1wgh.323 |
| 21 | A non-discoverable room the user was given a link to is listed | yes, marked `private` (Mark, Q8) | mimid-1wgh.324 |
| 22 | Who may change each flag | `discoverable` `canChangeRoomMembershipStyle` (decision mimid-1wgh.6.43), open join `canChangeRoleDefinitions` (mimid-1wgh.6.2); checked by the agent first | mimid-1wgh.325 |
| 23 | How open join is opened and closed | role 0 only: add `canOpenJoin` and, if missing, `(0 → [member role])`; close removes both; one Commit, no participant list change; refuse to open non-default roles without an entry from 0 to a non-zero role (row 30) | mimid-1wgh.326 |
| 24 | Members who joined while the room was open | stay; closing is not retroactive | mimid-1wgh.327 |
| 25 | How the change reaches other agents and front ends; the `access` command | `RoomAccessChanged` event, room record flags, IRC MODE line, `access` service command; JMAP property waits for mimid-1wgh.302 | mimid-1wgh.328 |
| 26 | The recognizer as built (§3.2): whitespace, controls and format controls (Cf) end a URI; trailing non-ASCII punctuation (P*) is stripped like `.,;:!?`; an IRI is mapped to its URI by RFC 3987 §3.1 (NFC, non-ASCII L*/N*/M*/P* percent-encoded), and a non-ASCII symbol or host makes it no room; the room in the store's normal form; a non-UTF-8 `text/uri-list` part not scanned | as stated; Mark's second review replaced cutting, then dropping, with the IRI mapping | mimid-1wgh.329 (closed; bugs mimid-7n7n.41.14, mimid-7n7n.41.15) |
| 27 | The tables as built (§4): the first sighting is the earliest, ties broken by every other field; a new room is refused when every room held is joined; a later epoch or a refusal replaces the details held; `source` Member=1, Fetched=2; `MAX_CATALOGUE_TARGET_ROLES` 16 | as stated | mimid-1wgh.331 (closed, step 3) |
| 28 | The `Requested` sighting (§3.5): number 6; made only for a room the catalogue does not hold, and only when its look-up returns the room's details (recorded with the details row) or its join succeeds; a refusal or failure keeps nothing; no schema version change (the `kind` column has no constraint); a full catalogue of joined rooms answers `NotCatalogued` | as stated | mimid-1wgh.338 (closed, item 3 changed by Mark; beads mimid-7n7n.41.17, mimid-7n7n.41.18) |
| 29 | The join from the catalogue (§5.3): a participant joins as its own client; a closed role 0 is refused before the Commit; a URI the catalogue does not hold is recorded `Requested` and a full catalogue does not stop the join; a join is not a look-up | as stated | mimid-1wgh.339 (closed, item 3 adjusted: recorded only if the join succeeds, bead mimid-7n7n.41.18) |
| 30 | `HostOptions::open_join` with the caller's own `roles` (§7.1) | reading (c), as row 23 opens a room: `canOpenJoin` added to the caller's role 0 when it has an entry from 0 to a non-zero role, which is the joiner's role; otherwise refused naming the missing entry; mimid's default roles carry `(0 → [2])` built in | mimid-1wgh.341 (closed, Mark 2026-12-05; bead mimid-7n7n.41.19) |
| 31 | The catalogue's commands in the JMAP system Chat (§6.2): a `<room>` is a room URI, a Chat id or a number; rooms named by URI and quoted name; `create`'s name is free text before the trailing flags; numbers and the look-up warning kept per system Chat for the agent's run | as stated | mimid-1wgh.344 (open; bead mimid-7n7n.41.10) |
| 32 | The sources as built (§3.1 to §3.3): every stored message is scanned, the user's own included; one `Member` sighting while the catalogue holds one; `Member` details for every joined room the catalogue holds; only a failed accept whose Welcome cannot be joined from lapses | as stated | mimid-1wgh.335 (closed; bead mimid-7n7n.41.4) |
| 33 | The look-up as built (§5.1): which provider answers are refusals; what is checked before a GroupInfo is believed; a malformed or oversized component fails the look-up; which rooms may be looked up | as stated, except item 4: Mark chose any room URI, through the `Requested` sighting (row 28) | mimid-1wgh.337 (closed; bead mimid-7n7n.41.5) |
| 34 | `Agent::set_room_access` as built (§7.2): self, one-to-one and call rooms refused; a flag already as asked is not sent; closing drops a bare `no_role`; `RoomAccessChanged` carries the acceptance time, kept as `Room::access_set`; both flags re-read at each sync whose epochs moved | as stated | mimid-1wgh.342 (open; bead mimid-7n7n.41.8) |
| 35 | The IRC catalogue commands (§6.1): what `n` is, what `catalogue` prints, the `Requested` marker `asked about`, the mode string `+inst`, one MODE line one Commit, the MODE line from `access_set`, the JOIN numerics, `create`'s and `access`'s words, the look-up warning once per connection | as stated | mimid-1wgh.343 (open; bead mimid-7n7n.41.9) |
| 36 | The catalogue and room access in the front-end protocol (§6.3): request names after the `Store` methods, the `Catalogue` record, `CatalogueChanged` by `uri`, the stub, `v` stays 1, `n` refused out of process, `catalogue_channels` in `irc.sqlite` | as stated | mimid-1wgh.345 (open; bead mimid-7n7n.41.12) |

The jmap-chat `ChatListing` proposal (§6.2), a row of the first draft,
is no longer a decision here: it is bead mimid-1wgh.302 (Mark, Q5).

## 11. Uncertainties

1. ~~Does the user's provider bind a Chat for a room the account was
   never in?~~ Settled by plan step 1 (bead mimid-7n7n.41.1, test
   `a_stranger_joins_an_open_room_through_her_own_provider` in
   crates/mimid-server/tests/stream_two_providers.rs), with no code
   change: yes. A user of b.example who was never invited asks her own
   provider for the GroupInfo of a room hosted at a.example; b relays
   the request to a's hub (protocol-07 §5.6 case (c)), which serves it
   because role 0 holds `canOpenJoin`, and answers `notAuthorized` for
   a room whose role 0 does not. Her external Commit, which adds her to
   the participant list in role 0's target role, goes as an `Update` at
   b with no Chat bound; on the hub's acceptance b binds and lists a
   Chat for the room, and she and the room's host agree on the epoch,
   the tree and the participant list and read each other's messages.
   No Consent is asked: she adds only herself. `discoverable` changes
   nothing about whether or what the hub serves; the GroupInfo carries
   the `base_room_policy` as the creator set it. What the gate did not
   cover is the agent, which has no entry point for this yet: step 6's
   `Agent::join_open` has to pass the external Commit a participant-list
   add (today `join_external` passes none) and skip the check that
   another client of the user is already in the group
   (`check_external_join`, decision mimid-1wgh.61 item 3), which is what
   confines `join_external` to the user's own rooms. Step 6 does both
   (bead mimid-7n7n.41.6; §5.3 "As built"). Past the hub's
   acceptance, nothing is particular to an open join:
   `joined_externally` makes the room active, the store mints a room
   record for any room the agent is active in (`room_for`), so JMAP and
   IRC show it like any joined room, and `record_acceptance` marks the
   provider's Chat accepted so the user's other devices join it too.
2. ~~Will an IRC client send `LIST #c` on its own?~~ Settled by Mark,
   Q2: no `LIST` looks anything up, so it does not matter.
3. **Name squatting.** Up to `MAX_CATALOGUE_ROOMS` held channel names,
   chosen by whoever pastes links, can take names the user would have
   used for a new room; a user who types `JOIN #rust` meaning to make
   one joins a stranger's room instead, and the join is visible to its
   members (§5.3). Mark, Q3: JOIN joins at once, as IRC does, and this
   cost stands.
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
7. ~~Listing non-discoverable rooms.~~ Settled by Mark, Q8: listed,
   marked `private` (decision mimid-1wgh.324).
8. ~~Changing discoverability later.~~ Settled by Mark, Q7: in this
   plan (§7.2, step 8). Decisions mimid-1wgh.325 to mimid-1wgh.328
   were decided by Mark on 2026-12-04 and step 8 built them (bead
   mimid-7n7n.41.8); its further readings are decision mimid-1wgh.342.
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
12. **The JMAP access property** (§6.2; §9 step 11, bead
    mimid-7n7n.41.11) waits for mimid-1wgh.302's names and for Mark's
    approval of a crate-jmap write. Until then a
    change made from IRC or the system Chat is not visible on the JMAP
    Chat object, only through the system Chat's `access`.
13. **`discoverable` and "membership style".** room-policy-04 §8.6
    does not say that `discoverable` is part of the "base room
    membership style" `canChangeRoomMembershipStyle` covers. Decision
    mimid-1wgh.6.43 already reads any `base_room_policy` update as
    needing it, and §7.2 follows the reading the hub already enforces.
