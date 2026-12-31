# Peer posture: strictness that follows the peer, and a log of what peers do

Design note, 2026-12-09, from the interop day with another MIMI
implementation. Mark asked whether mimid's franking rule was too strict,
and then (same day): "can we make the strictness on our side depend on
how strict the other side is? and we definitely should log when someone
is surprising, or 'doing it wrong'". His choices: **learn by default**,
and **a generic log** from the start, with franking as its first user.
Bead mimid-dcha holds the interop stopgap this replaces; the decision
that this note supersedes is mimid-1wgh.6.3. Nothing is built yet.
Values marked INVENTED are open to change.

## 1. The problem

Decision mimid-1wgh.6.3 (2026-10-18) made franking mandatory in mimid
rooms: every room mimid creates lists `frank_aad` in its GroupContext
`safe_aad` and carries a `franking_agent` naming the hub, and

- the hub answers `notAllowed` to a submitMessage whose PrivateMessage
  has no `frank_aad` item (`mimid-server/src/hub/submit.rs`, `check`);
- an agent discards an unfranked message in a room whose `safe_aad`
  lists `frank_aad` (`mimid-agent-core/src/frank.rs`, `check`).

The reason was sound and still is. The hub cannot read a PrivateMessage,
so it applies room policy to the `sendingUri` the sending provider
claims. The frank is the hub's signature over that `sendingUri` and the
message's `franking_tag`, and every receiver checks it against the MLS
sender it authenticated. A provider that lies to the hub about who is
sending (a muted member's message submitted as an unmuted one's) is
caught by every receiver. An unfranked message leaves the hub's policy
decision resting on a claim nobody can check later, and an abuse report
of it unverifiable. The receiver still knows the real sender: that is
MLS's job, not the frank's.

What the drafts say is weaker than the rule:

- protocol-07 §5.4: "*If* a franking_tag was included in the frank_aad
  component … the server attempts to frank the message". §5.4.1.2: a
  hub with a `franking_agent` "*can* frank". Nothing says a client must
  include `frank_aad`, in any room.
- mls-extensions-11 §5: the GroupContext `safe_aad` list is "the list
  of required Safe AAD components (those that must be understood by the
  entire group)". §4.9: "If safe_aad is present, but none of the 'safe'
  AAD components have data to send in a particular message, the
  aad_items is a zero-length vector." A message with no items in a room
  that lists `frank_aad` is anticipated by the text.

The draft's text says "understood by every member", but the working
group's settled reading is mimid's. On mimi-protocol #166 a protocol-07
author wrote: "if your implementation requires franking, then include
0x0020 as a required component. Otherwise include it only as a
supported component", and "If your group requires franking then absent
0x0020 is an error. If not, it isn't." mimid's open pull request #169
writes the receiver's side into §5.4.1.3: a client MUST discard a
message with no frank, or only part of one, when the room requires
franking. Listing `frank_aad` as required is how a room says "franked
messages only", mimid's refusal is right, and a peer whose leaves claim
`frank_aad` (as the 2026-12-09 peer's did) but whose clients never send
it is the one out of line.

**This note's default is more lenient than that, on purpose.** Mark
chose `learn` by default on 2026-12-09 knowing the #166 reading and
#169: interoperating with a peer that has not built franking yet is
worth more to a reference implementation than refusing it, provided the
leniency is visible (every such message is logged as *wrong*, §6) and
cannot be used to step back from franking once a peer has done it
(§4.1). An operator who wants #169's rule sets `require`. When #169 or
its successor is merged, the default is reconsidered.

Even so, an implementation whose
clients do not frank cannot send into a mimid-hosted room, and is told
only `notAllowed`. On 2026-12-09 that was the other implementation's
first message into such a room (20:08:12Z), and its operator could not
tell why until told. The stopgap was two operator lists
(`unfranked_peers` in mimid-server, `unfranked_from` in mimid-agent;
bead mimid-dcha), set for that one peer.

The agent's half is the stricter one. mimid's own hub never delivers an
unfranked message in a franked room, so the agent's check only ever
bites on another implementation's hub, which the draft allows to
deliver unfranked.

## 2. The idea

No peer says whether it franks. Its users' leaves must list `frank_aad`
as supported to join a room that requires it (mls-extensions-11 §5), so
the other implementation's did: support is not use. mimid can only see
what a peer does. So it remembers what each peer has done, and that
memory does two jobs:

1. **Posture.** Strictness toward a peer follows what the peer has shown
   it can do. A peer that has never franked is let in, its messages
   marked unverified. A peer seen franking is pinned, and an unfranked
   message from it afterwards is a downgrade, refused. This is the shape
   of HTTP Strict Transport Security (RFC 6797): trust what was seen
   first, and refuse a step back.
2. **The deviation log.** Every time a peer does something surprising
   or wrong, it is logged once, counted, and kept, so an operator can
   ask "what does this peer do that others don't?" and so a report to
   the peer, or to the working group, has evidence behind it.

Both are one table: a posture pin is a row recording that a peer did
something.

## 3. Terms

- **Peer**: on the server, a provider authenticated by provider_auth,
  named by its domain. In the agent, the domain of a message's
  authenticated MLS sender (the credential identity's domain). The two
  are different observers of different things, and keep separate
  tables.
- **Observation**: a peer did a thing of some **kind**, at a time.
- **Class**: what an observation means.
  - *surprising*: the drafts allow it, other implementations seen so
    far do not do it, or mimid had assumed they would not. INFO.
  - *wrong*: it breaks a MUST of a draft mimid implements, or a wire
    rule (malformed, out of range). WARN.
  - *downgrade*: the peer stopped doing something it had been seen
    doing, where doing it is what the posture pins. WARN.
- **Pin**: an observation kind that, once seen from a peer, changes how
  mimid treats that peer afterwards. Franking is the first and, for
  now, the only one.

## 4. Franking posture

Each peer has a franking mode, set by the operator or left to the
default:

| Mode | An unfranked message in a franked room from this peer |
|---|---|
| `require` | refused (hub: `notAllowed`; agent: discarded), *wrong*, as decision mimid-1wgh.6.3 did for everyone |
| `learn` (default) | accepted and marked unverified, logged *wrong*, until the peer is pinned; then refused, *downgrade* |
| `allow` | accepted and marked unverified, logged *wrong*, pinned or not |

A message that carries a partial frank (a `franking_tag` with no frank
from the hub, or a frank with no tag, or one that does not verify) is
refused in every mode: that is not a peer that does not frank, it is a
frank that is wrong (mimi-protocol#159; `frank.rs` today).

### 4.1 What pins a peer

- **Hub.** A submitMessage from peer P whose PrivateMessage carries a
  `frank_aad` item that decodes (`submit::frank_aad` succeeds): P's
  clients frank. mimid's own domain is never observed; its agents always
  frank.
- **Agent.** A franked message, frank verified, whose authenticated
  sender's domain is D: D's clients frank.

Only the clients' behaviour is pinned. A peer hub that hosts franked
rooms and franks in them shows that its hub franks, which is a separate
fact and pins nothing here (§9).

### 4.2 What a pin costs

A pin is trust on first use, with its weakness: a peer that has never
franked is let in by `learn` exactly as by `allow`, so a provider that
lies about `sendingUri` and never franks is not caught. What `learn`
adds over `allow` is that a peer cannot stop. A provider that franks
and then sends one unfranked message, which is what a provider forging
one `sendingUri` would have to do, is refused and logged.

An operator who wants decision mimid-1wgh.6.3's guarantee against a peer
sets `require` for it. An operator who needs to send to and receive from
a peer whose clients franked once and stopped (an upgrade gone wrong)
sets `allow`, or clears the pin (§7).

Pins never expire on their own: one that did would turn a downgrade
into a wait.

### 4.3 What the receiver sees

An accepted unfranked message in a franked room is shown like any other
and kept for a report as unverified, as an unfranked room's messages
already are (`mimid-agent-store/src/report.rs`, `ReportedMessage::Unfranked`;
decision mimid-1wgh.60). Whether a front end says so is the front end's
business; nothing here adds a field.

## 5. The deviation log

### 5.1 The event

One event name in each binary, `peer_deviation`, with:

| Field | Meaning |
|---|---|
| `peer` | the peer's domain (§3) |
| `kind` | from the catalogue (§6), a constant, never peer text |
| `class` | `surprising`, `wrong` or `downgrade` |
| `spec` | the draft and section it concerns, a constant |
| `new` | true the first time this peer is seen doing this kind |
| `count` | how many times in all, from the table |
| `room_id` | where there is one |

Level by class: INFO for *surprising*, WARN for *wrong* and *downgrade*.
"Surprising" is kept apart because most of what the 2026-12-09 interop
showed was legal; logging it as a warning would teach an operator to
stop reading warnings.

### 5.2 How often

The first observation of a (peer, kind) is always logged, with `new =
true`: that moment is the interesting one. After it, at most one line
per (peer, kind) per window, carrying `suppressed` as
`mimid_telemetry::refusals` does. The window is mimid-telemetry's
`WINDOW` (60 s), but keyed per (peer, kind) rather than per kind, so
one noisy peer does not hide another; the key count is bounded by the
table's bound (§5.4).

### 5.3 The count

`mimid.peer_deviations`, a counter. On the server it is labelled by
`kind`, `class` and `peer`: a peer is authenticated and is one of the
configured peers, so the label's values are the operator's, not a
sender's, which is the rule mimid-telemetry's Limitations set. In the
agent it is labelled by `kind` and `class` only: a sender's domain is
chosen by whoever is in the room.

### 5.4 The table

Server, in its store (SQL stays in the store module):

```
peer_observation(
  peer TEXT, kind TEXT,
  class TEXT,
  first_seen_ms INTEGER, last_seen_ms INTEGER,
  count INTEGER,
  PRIMARY KEY (peer, kind))
```

Rows are written only for authenticated peers, but with DNS keys a peer
can be any domain owner, so their number is bounded by
`MAX_OBSERVED_PEERS` (INVENTED, 1024), not by the configured peers. One
slot per configured peer is kept from strangers, and a configured peer
is written even when the table is full: a stranger's rows go first, so
an honest configured peer's pin survives a restart. Agent: the same
shape in its own database, bounded by `MAX_OBSERVED_DOMAINS` (INVENTED,
1024); past it the least recently seen domain that has no pin goes,
with all its rows, since the bound counts domains. A pin is never
evicted (§4.2): with every domain pinned, a new domain's observation is
logged and counted but not written.

A pin is a row of its own, kind `franks` and class `pin` (INVENTED, NOT
FROM SPEC), so `forget <domain> franks` clears the pin alone.

The table is not a log of messages: it holds no content, no user, and
no time finer than the first and last sighting.

### 5.5 Reading it

- `mimid admin peers` lists each peer's rows: kind, class, first and
  last seen, count, and its franking mode and pin.
- `mimid admin peers forget <domain> [<kind>]` clears rows, a pin
  included.
- The agent's `do peers` and `do peers forget`, the same over its own
  table.

## 6. The catalogue

Each kind is a constant with its class and the section it concerns. The
first entries are what the 2026-12-09 interop showed, so every one has
a sighting behind it. The references were checked against the text in
`~/PROJECT/IETF/specs/` when the kinds were built (bead mimid-nako),
except the one marked ‡, whose text is not there.

| Kind | Class | Where seen | Concerns |
|---|---|---|---|
| `unfranked_in_franked_room` | wrong (#166), or downgrade if pinned; accepted under `learn` and `allow` all the same | hub submitMessage; agent receive | protocol-07 §5.4.1; mimi-protocol #166, #169 |
| `rate_limited_without_retry_after` | surprising | hub, a peer's 429 to keyMaterial | RFC 6585 §4 ‡ |
| `consent_granted_without_update` | surprising | follower: keyMaterial Success after a requestConsent with no updateConsent | protocol-07 §5.7, §8 |
| `commit_refused_before_welcome` | surprising | hub fanout: a peer refuses an Add Commit with 404 and then takes the Welcome | protocol-07 §5.5 |
| `problem_status_mismatch` | wrong | any peer answer: a problem body whose `status` is not the HTTP status | RFC 9457 §3.1.2 |
| `refused_malformed` | wrong | every existing refusal of a peer's malformed input | the refusal's own section |

`refused_malformed` records in the table what `mimid_telemetry::refusals`
already logs and counts; it logs nothing more, so a peer's malformed
input is one line, not two. Which refusals feed it is listed in the
plan.

Not in the catalogue: what a peer does not do of mimid's own extensions
(`mimi-fanout-sequence`, keepalive, catch-up). A peer that does not
implement draft-atwood-mimi-catchup is not deviating from anything.

A new kind needs a sighting or a draft's MUST behind it, and its class
says which.

## 7. Configuration

Server, replacing `unfranked_peers`:

```toml
[franking]
default = "learn"            # require | learn | allow

[franking.peers."peer.example"]
mode = "require"
```

Agent, replacing `unfranked_from`, the same shape under the agent's own
file. The stopgap lists keep working for one release as `mode =
"allow"` for each domain listed, with a WARN at start that names the
replacement, then go.

`learn` by default changes what an unconfigured mimid does: before, an
unfranked message in a franked room was refused from everyone; after,
it is accepted from a peer that has never franked. That is Mark's
choice of 2026-12-09, and it is a new decision superseding
mimid-1wgh.6.3, not an edit of it.

## 8. Tests

- Posture, both sides: in `learn`, a peer's unfranked message is
  accepted; after one franked message from it, its next unfranked one
  is refused and a `downgrade` line is logged; `require` refuses the
  first; `allow` accepts after a pin; a partial frank is refused in
  every mode.
- A pin survives a restart, and `forget` clears it.
- The log: the first (peer, kind) is logged with `new = true`; a second
  within the window is not, and the next after it carries `suppressed`;
  another peer's same kind is logged at once.
- The table's bound in the agent evicts the least recently seen domain
  and never a pin; on the server one slot per configured peer is kept
  from strangers, and a configured peer takes a stranger's slot when
  the table is full.
- Hostile: a peer that sends ten thousand unfranked messages writes one
  row, one `new` line, and a line per window.
- Fixtures: the unfranked message is a real one from the other
  implementation, captured with its PROVENANCE, beside mimid's own.
  **Still open 2026-12-30**: the repository holds none. The haven
  fixtures' `PrivateMessage` is hand-encoded by `gen/main.rs`, not a
  client's, so this one has to come from a peer.

The agent's half of the first bullet, learn then pin then downgrade
through `Agent::receive` across two providers, is
`crates/mimid-agent/tests/peer_posture_agent.rs` (2026-12-30, bead
mimid-nako). An unfranked message in a franked room needs two things
arranged before it exists at all, and both are this note's own rules
rather than scaffolding: the receiving hub's mode for the sender's
domain is `allow` (§4), so the hub passes the message on instead of
refusing it itself and the agent's posture is the thing under test;
and the sending agent leaves the `frank_aad` item out, which only the
test-only `FailPoint::NoFrankAad` makes it do, because nothing mimid
ships sends one.

## 9. What this leaves out

- **A hub's franking.** When mimid's agent is in a room another
  implementation hosts, whether that hub franks is the room's
  GroupContext's business (`franking_agent`), already checked by
  `frank.rs`. A peer hub that lists `frank_aad` and delivers unfranked
  falls under the agent's posture for the sender's domain, which is the
  only thing the agent can key on.
- **Other pins.** Retry-After, updateConsent and the rest are logged,
  not pinned: nothing about them makes a later absence a security
  question.
- **Telling the peer.** A refusal says `notAllowed` and no more, which is
  all protocol-07 §5.4's SubmitResult carries. Whether it should say
  more is a question for the working group (§10).

## 10. Uncertainties

- **Settled 2026-12-09: which reading of "required" holds.** Read
  mimi-protocol #166, #169, #213 and #216: listing `frank_aad` as
  required is how a room requires franking, and an unfranked message
  there is an error (#166) that receivers must discard (#169, open).
  §1 and §6 follow it; the default stays `learn` by Mark's choice made
  knowing this, reaffirmed 2026-12-17 with #169 still open (checked then). The 2026-12-09 peer's leaves listed `frank_aad` in both
  `app_components` and `safe_aad` (mimid's hub refuses an Add of a leaf
  that misses a required component, decisions mimid-krmn.6,
  mimid-krmn.7, and erin's Add into haven-c3 was accepted at epoch 2),
  so it claimed what it does not send.
- **Settled with bead mimid-nako: the references in §6.** Checked
  against `~/PROJECT/IETF/specs/`. protocol-07 §5.5 and §5.7 hold;
  consent's updateConsent is §8 as well as §5.7. RFC 9457's `status`
  rule ("MUST use the same status code in the actual HTTP response") is
  §3.1.2, not §3.1.4, which is `detail`; the kind stays *wrong*. RFC
  6585 is not in the directory, so its §4 is unchecked (‡); the kind
  stays *surprising*, which is all the absence of an optional header
  could be.
- **Settled with bead mimid-nako's plan: where the agent's table
  lives.** In mimid-agent-core (`peers`), in the agent's database under
  its own `schema_version` part, because the decision is made inside
  `Agent::receive` under the agent's lock and a pin commits in the
  transaction of the message that set it; mimid-agent-store reaches it
  through `Agent::peers` and `Agent::forget_peer`.
- Whether the agent enforces room policy on a sender itself. If it
  does, an unfranked message costs less than §1 says, because the
  receiver catches what the hub could not. Not checked.
- Whether `learn` should pin on the first franked message or on several.
  One is simplest and is what HSTS does; a peer whose clients frank
  inconsistently (some versions do, some do not) would be pinned and
  then refused. The 2026-12-09 peer franks never, so it does not tell.
- The working-group question that remains: #169 settles the
  receiver; nothing yet says the hub may refuse an unfranked message in
  a room that requires franking, or lets SubmitResult say why it did.
  Candidate for the hub-to-hub findings of 2026-12-09 (IETF repository
  bead IETF-zb1b); not sent.
