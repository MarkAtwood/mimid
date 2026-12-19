# Identity trust: comparison codes, device keys, and what a message says about its sender

Design note, 2026-12-02. Beads mimid-7n7n.9 (no way to accept a changed
did:webvh identity), mimid-7n7n.10 (no per-device trust state in the
store) and mimid-7n7n.11 (contacts' device keys are invisible), found by
the SILC and Signal/WhatsApp readings (design fields of mimid-7n7n.3 and
mimid-7n7n.8). Mark's direction, 2026-12-02, recorded in the notes of all
three beads:

1. a per-contact comparison code in Signal's fingerprint arithmetic,
   computed over each side's did:webvh SCID and user URI, stable across
   device changes;
2. per-device fingerprints for BasicCredential contacts, saying plainly
   that there is nothing per-user to verify;
3. an "accept" action, after out-of-band verification, that re-pins a
   changed did:webvh SCID;
4. each stored message marked when its sending device is unverified or
   changed, from a per-device trust state in the store keyed by
   signature key;
5. a notice when a contact gains a new device key (the BasicCredential
   ghost device).

The `x509` credential's `CertificateUnverified` (decisions mimid-1wgh.187
to .190) fits the same trust state. The build plan is in the design
field of mimid-7n7n.10, approved by Mark 2026-12-02 and filed as its
sub-issues. Built, as of 2026-12-03:

| Step | Bead | What |
|---|---|---|
| 0 | mimid-7n7n.10.1 | decisions mimid-1wgh.206 to .210 |
| 1 | mimid-7n7n.10.2 | §3: the fingerprint module, with its Python oracle |
| 2 | mimid-7n7n.10.3 | §4.1: the sender binding per message and per leaf |
| 3 | mimid-7n7n.10.4 | §4.3: accept |
| 4 | mimid-7n7n.10.5 | §5.1, §5.4: Client records, the new-device notice |
| 5 | mimid-7n7n.10.6 | §5.2, §5.3: verify, unverify, the trust snapshot, their notices |
| 6 | mimid-7n7n.10.7 | §6.1: IRC |
| 7 | mimid-7n7n.10.8 | §6.2, the part without spec changes: JMAP notices; the docs |
| 8 | mimid-7n7n.10.9 | §6.2: the JMAP properties of draft-atwood-jmap-chat-00 (jmap-chat-spec 026bcc0, crate-jmap 81464b8e); decisions mimid-1wgh.282, .283 |
| 9 | mimid-7n7n.10.10 | the "Comparing identities" section of draft-atwood-mls-didwebvh-credential, now its -01 §7 |

Every step is built (2026-12-04).
Values marked INVENTED, NOT FROM SPEC are mimid's own and open to change.
Sizes are estimates.

## Sources

- libsignal at commit b248c7c0 (read only, in /data/tmp/sigwa-read):
  `rust/protocol/src/fingerprint.rs` (SHA-256 of the file
  65341e810bd7736e26467d8b0479934484d04d78c19d02675057650310d07302),
  `get_fingerprint` at :163-194, the digit encoding at :42-66, the
  ordering of the two halves at :32-39, the version-1 test vector at
  :225-231 with 5200 iterations at :262-263; `NumericFingerprintGenerator.java`
  for the iteration counts' security levels (5200 > 112 bits).
- WhatsApp Encryption Overview #10, 2026-10-30, "Verifying Keys", as
  summarized in mimid-7n7n.8 §2a.
- draft-atwood-mls-didwebvh-credential-01 §Reference Identifiers (the
  pin, "MUST alert the user") and §Negotiation ("SHOULD indicate ...
  which members are authenticated by a did_webvh credential").
- RFC 9420 §5.3 (credentials, `x509`), §2.1.2 (variable-size vector
  length).
- draft-atwood-jmap-chat-did-00 §Optional `did` field, which "defines no
  client-visible indication that a server has verified a ChatContact's
  DID" (line 211 of the jmap-chat-spec checkout), and §DID changes.
- The code, at the commit this note was written on (main b58c7e6f).

## Summary

The agent already knows, per leaf, how the leaf's key is bound to a user
URI: by the provider's word (BasicCredential), by a did:webvh log whose
SCID is pinned per contact, or by an `x509` chain. It reports breakage of
the last two as room notices and then forgets. Nothing records what the
user has checked, nothing records which device sent a message, and a
changed SCID can never be accepted.

This note splits trust into two layers:

- **Binding** (facts, mimid-agent-core): for each leaf, the credential
  type and whether its binding holds now (SCID matches the pin; chain
  validates). Computed where the MLS state is, at the epoch the message
  was decrypted in, and carried on every received message with the
  sender's signature key.
- **Verification** (the user's decisions, mimid-agent-store): a contact
  verified by comparison code (did:webvh), a device verified by
  fingerprint (any credential), an SCID accepted after a change.

The store combines the two into one **sender trust** value, stored on
each received message as it arrived and on each device (Client) record as
it is now. Front ends map the value; they compute nothing.

## 1. Today

- **The pin.** `check_pin` (crates/mimid-agent-core/src/didwebvh.rs:126-143)
  pins an SCID on first sight and never replaces it; a mismatch, or a
  BasicCredential leaf for a pinned contact, is `Pin::Changed`
  (:131-136). Pins live in `State::pinned_scids`
  (crates/mimid-agent-core/src/state.rs:262-266), in the `agent_state`
  row of `mimid.sqlite` (state.rs:7-8). The only accessor is read-only,
  `Agent::pinned_scid` (crates/mimid-agent-core/src/agent.rs:1081-1088).
- **The alert.** `Agent::check_contacts` (agent.rs:1398-1426) runs on
  join and after each Commit (callers at agent.rs:2238, 2791, 5594) and
  emits `Event::IdentityChanged` (agent.rs:679-693) per mismatching leaf.
  The store turns it into one notice per room and change
  (crates/mimid-agent-store/src/sync.rs:835-851; key `notice_ref`,
  crates/mimid-agent-store/src/notice.rs:31-47; text `identity_notice`,
  notice.rs:164-180, which says "Verify the new identity ... by other
  means" and offers nothing to do once verified).
- **The refusal.** `Agent::invite` refuses a KeyPackage whose SCID does
  not match the pin (agent.rs:2039-2051), with no way out.
- **x509.** `certificate_events` (crates/mimid-agent-core/src/x509.rs:53-84)
  reports every `x509` leaf whose chain does not validate as
  `Event::CertificateUnverified` (agent.rs:694-713), at join, after each
  Commit and at most every `RECHECK_SECONDS` = 1 hour (x509.rs:47;
  agent.rs:1377-1392). The store's notice (sync.rs:852-868) keeps the
  end-entity hash in `NoticeKind::CertificateUnverified`
  (crates/mimid-agent-store/src/record.rs:466-476) but its text omits it
  (notice.rs:137-148).
- **The sending device is dropped.** mimi-mls returns the sender's leaf
  index with each application message (`Incoming::Application.sender`,
  crates/mimi-mls/src/member.rs:315-325); the agent ignores it
  (`..`, agent.rs:5512-5517) and `ReceivedMessage` carries only the user
  URI (agent.rs:295-319). The store records `Sender::User(uri)`
  (sync.rs:1450; record.rs:224-230). For an `x509` leaf that URI is the
  certificate's unverified SAN (`presented_identity`, member.rs:3020-3035).
- **Device keys are counted, then dropped.** `RoomClient` has the leaf's
  signature key (didwebvh.rs:97-101; built in `room_clients`,
  agent.rs:5890-5905), and `refresh_clients` collects them per user only
  to set `Person::clients` (sync.rs:1199-1244), skipping the user's own
  (sync.rs:1214-1220). A new key moves the count and emits
  `PersonChanged`; no notice.
- **What the front ends show.** IRC `identity` shows the DID or "their
  provider vouches for this name, nothing more"
  (crates/mimid-agent-irc/src/service.rs:257-322); `devices` lists only
  the user's own, by id (service.rs:524-540). Notices are server NOTICEs
  (crates/mimid-agent-irc/src/render.rs:856-868). JMAP shows `did` and
  `didChangedAt` on ChatContact (crates/mimid-agent-jmap/src/project.rs:183,
  :512-524) and notices as Messages from the account
  (crates/mimid-agent-jmap/src/render.rs:313-318; bead mimid-1wgh.4.81.27).

## 2. Trust model

### 2.1 Binding: what the agent knows of a leaf

INVENTED, NOT FROM SPEC: the enum and its names. One per leaf, computed by
mimid-agent-core:

| Binding | When | Source of truth |
|---|---|---|
| `basic` | BasicCredential leaf of a user with no pin | the provider's word only |
| `didWebvh {scid, did}` | did:webvh leaf whose SCID equals the pin (or was pinned now) | the verified log (mls-didwebvh), the pin |
| `didWebvhChanged {scid?, pinned}` | did:webvh leaf with another SCID, or a leaf of a pinned user with another credential, BasicCredential or `x509` (`scid` absent) | `Pin::Changed` |
| `x509 {certificate}` | `x509` leaf whose chain validates against the anchors now | the chain check of x509.rs |
| `x509Unverified {certificate, expired, problem}` | `x509` leaf whose chain does not validate | the same check, `problem` set |

`certificate` is the SHA-256 of the end-entity DER, lowercase hex, as
`Event::CertificateUnverified` already carries it (agent.rs:704-707).

### 2.2 Verification: what the user decided

Kept by the store:

- **Contact verified** (did:webvh only): `Person.verifiedScid`, the SCID
  whose comparison code (§3.1) the user compared and confirmed, and
  `verifiedAt`. Covers every device that SCID's log authorizes, now and
  later: that is the point of a stable code.
- **Device verified** (any credential): `Client.verifiedAt`, set when the
  user compared that device's fingerprint (§3.2). For a BasicCredential
  or `x509` contact this is the only kind of verification there is.
- **SCID accepted**: not a store fact. Accepting moves the pin in
  mimid-agent-core (§4.3); the store writes a notice so the decision is
  on the record in the room.

### 2.3 Sender trust: the one value front ends render

INVENTED, NOT FROM SPEC. Computed by the store from a binding and the
verification records, in this order (the first that applies wins):

| Trust | Rule | Front ends mark it |
|---|---|---|
| `changed` | binding `didWebvhChanged` | yes, always |
| `certificateUnverified` | binding `x509Unverified` | yes, always |
| `verified` | the device is verified, or binding `didWebvh` with `scid` = the person's `verifiedScid` | shown as verified where a client can |
| `unverified` | the user verified this person (`verifiedScid` set, or any of their devices verified) and this device is not covered | yes |
| `pinned` | binding `didWebvh`, nothing compared | no |
| `certified` | binding `x509`, nothing compared | no |
| `provider` | binding `basic`, nothing compared | no |

The marking rule is what keeps the default deployment quiet. Every
BasicCredential device is unverified in the plain sense, and marking all
of them would teach users to ignore the mark. A device becomes worth
marking when it contradicts something: a pin (`changed`), the anchors
(`certificateUnverified`), or the user's own earlier verification of the
person (`unverified`, the ghost device that appears after the user
compared fingerprints with the real ones; WhatsApp's and Signal's
"safety number changed" case).

The user's own messages (`Event::Sent`) and the agent's notices carry no
trust value.

### 2.4 Transitions

Per device (signature key) of a contact:

```
                 first seen ─────────────┐
                                         v
   provider / pinned / certified   (+ new-device notice if the person
          │        ^                 already had a stored device, §5.4)
 user     │        │ unverify
 verifies v        │
        verified ──┘
          │
          │ pin moves away (contact's other device presents another SCID
          │ and the user accepts it), or the chain stops validating
          v
   changed / certificateUnverified ──accept (did:webvh)──> pinned
                                   ──chain validates again──> certified
```

Per contact (did:webvh):

- first did:webvh leaf seen: pinned (today's behaviour, unchanged);
- user compares codes and confirms: `verifiedScid` = pin;
- a leaf presents another SCID: its devices are `changed`; the
  IdentityChanged notice goes out as today; `verifiedScid` is left alone
  (it names the old SCID, so nothing on the new one is `verified`);
- user accepts the new SCID (`accept`): pin moves; devices on the new
  SCID become `pinned`, devices still on the old SCID become `changed`;
  `verifiedScid` is cleared, because what was compared is no longer the
  pin;
- user accepts with verification (`verify` while changed, §4.3): as
  accept, then `verifiedScid` = the new pin;
- user accepts a downgrade (`accept ... basic`): pin removed; the
  contact's devices become `provider`.

Messages keep the trust they arrived with (§5.3): accepting or verifying
later does not rewrite history.

## 3. The comparison code and the device fingerprint

Both use Signal's arithmetic exactly (libsignal fingerprint.rs:42-66,
:163-194); what is INVENTED is the version values and the inputs.

### 3.1 The half

```
half(version, key, id):
    h = SHA-512(version || key || id || key)          # iteration 0
    repeat ITERATIONS - 1 times:
        h = SHA-512(h || key)
    for i in 0..6:
        n_i = big-endian integer of h[5i .. 5i+5]  mod 100000
    return the six n_i, each as 5 decimal digits with leading zeros
```

`ITERATIONS` = 5200, Signal's value (libsignal fingerprint.rs:262;
NumericFingerprintGenerator.java: "5200 > 112 bits"). `version` is two
octets. A half is 30 digits.

This was checked before writing: a 12-line Python `hashlib` version of
`half` with `version` = 0x0000 reproduces libsignal's version-1 vector
`300354477692869396892869876765458257569162576843440918079131` from its
Alice and Bob keys and phone numbers (fingerprint.rs:225-240). That
script is the oracle in §8.

### 3.2 Inputs

**Contact comparison code** (did:webvh), chosen here first and now draft-atwood-mls-didwebvh-credential-01 §7.2:

- `version` = 0x6D01 ("m", 1). Not Signal's 0x0000, so a mimid code and a
  Signal code over the same octets can never coincide, and a later
  construction can take 0x6D03 onward.
- `key` = the SCID, as the 46 ASCII octets of its base58btc form (the
  form in the DID and in the log; `MAX_SCID_LENGTH`,
  crates/mls-didwebvh/src/heads.rs:24-26). The computation refuses an
  SCID of any other length: Signal's layout has no length prefixes and is
  unambiguous only because `key` has a fixed length.
- `id` = the user URI in RFC 3986 normal form
  (`mimid_agent_core::uri::normalized_uri`), UTF-8.

Local half over (my SCID, my URI); remote half over (their SCID, their
URI). The code is the two halves in ascending string order, concatenated
(libsignal fingerprint.rs:32-39): 60 digits, the same on both sides.

It does not change when either side adds, loses or rotates a device, or
pre-rotates its update keys: the SCID is the hash of the log's first
entry and survives all of these. It changes when either side's SCID or
user URI changes, which is a change of identity.

**When only one side has did:webvh** the code has one half. The agent
shows the contact's 30-digit half alone, labelled as theirs, and the
contact reads the same 30 digits from their own agent (`identity` on
themselves, §6.1): a half depends only on its owner, so it is the same
for every viewer. Comparing it verifies the contact's SCID one way.

**Device fingerprint** (every credential), INVENTED, NOT FROM SPEC:

- `version` = 0x6D02;
- `key` = the leaf's `SignaturePublicKey` in its RFC 9420 TLS encoding,
  variable-size length prefix included, so the input is self-delimiting
  for any cipher suite (`RoomClient::signature_key` holds the octets
  without the prefix, didwebvh.rs:97-101);
- `id` = the normalized user URI the leaf presents.

One half: 30 digits. Both ends can show it: the contact's own agent
shows each of its own devices' fingerprints in `devices` (§6.1), from
`Device::signature_key` (agent.rs:757-763), so the two people read the
same digits to each other. Binding the user URI in means the same key
presented for another user has another fingerprint.

The store keys a device by `clientId` = the first 16 octets of
SHA-256("mimid client" || 0x00 || SignaturePublicKey octets), base32
lowercase without padding. INVENTED, NOT FROM SPEC. It is a record key,
not something people compare.

### 3.3 Rendering

- 60 digits: 12 groups of 5, separated by single spaces; on IRC as three
  lines of four groups, as Signal lays it out.
- 30 digits: 6 groups of 5.
- A device is named in commands by its fingerprint's first group (5
  digits), or more groups if the first is ambiguous among that person's
  devices.
- No QR or scannable form in this note (Signal's ScannableFingerprint
  protobuf, fingerprint.rs:77-154, has no counterpart in IRC or JMAP).

## 4. mimid-agent-core changes

### 4.1 The sender on a received message

`ReceivedMessage` (agent.rs:295-319) gains:

- `sender_key: Vec<u8>`: the sending leaf's signature key, looked up by
  `Incoming::Application.sender` (member.rs:317) in the epoch the
  message was decrypted in, before any later Commit can remove the leaf;
- `sender_binding: SenderBinding`: §2.1 for that leaf at that moment. For
  did:webvh, a read-only `check_pin` (the current one pins on first
  sight, didwebvh.rs:137-140; a message must not pin). For `x509`, the
  result of the last certificate check of that leaf, which the agent
  keeps per room and leaf when `certificate_events` runs (x509.rs:53-84)
  so a message costs no chain validation.

The journal entry (`Journaled::Message`,
crates/mimid-agent-core/src/journal.rs:58-70) gets both as
`#[serde(default)]` fields, as `committer` was added (journal.rs:75-78);
an entry written before reads as `sender_key` empty and binding unknown,
and the store records no trust for it.

`RoomClient` (didwebvh.rs:79-102) gains the same binding, so
`refresh_clients` and the front ends see one vocabulary.

### 4.2 Pins: where they stay

The pins stay in agent-core (state.rs:262-266): the invite check
(agent.rs:2039-2051) and `check_contacts` (agent.rs:1398-1426) need them
under the agent's lock, and they are draft-atwood-mls-didwebvh-credential-01
§Reference Identifiers state, not plaintext.

`State` gains `presented_scids`, the latest SCID that failed the pin
per contact, written by `check_contacts` and by the invite refusal. It
is a list, oldest first, of at most `MAX_PRESENTED_SCIDS` (256)
contacts, past which the oldest goes; a BasicCredential presents no
SCID, so a refused BasicCredential KeyPackage records nothing. INVENTED, NOT FROM SPEC. Without it a refused invite
(agent.rs:2047-2050) leaves nothing to compute the new code from, since
the contact has no leaf in any room this agent shares.

### 4.3 Accept

`Agent::accept_identity(user, presented: Option<&str>)`, INVENTED, NOT
FROM SPEC:

- `Some(scid)`: `scid` must equal `presented_scids[user]` or an SCID a
  current leaf of `user` presents; then `pinned_scids[user] = scid`,
  `presented_scids` loses the entry, `self.save()` as other state writes
  do (agent.rs:1052 and the like). Anything else is `AgentError::Invalid`,
  so a user cannot pin an SCID nobody presented.
- `None`: the downgrade. The pin is removed. Allowed only as its own
  explicit form (§6.1 `accept <user> basic`), because a BasicCredential
  leaf for a pinned user is exactly the provider attack the pin is for
  (decision mimid-1wgh.4.81.21).
- After it, the next `check_contacts` raises no IdentityChanged for that
  SCID, and `invite` of that user goes through.
- It returns `IdentityAccepted` (user, previous pin, accepted SCID or
  none, `is_downgrade`), which is what the front ends warn from. It
  emits no `Event` and writes nothing to the journal: step 5's store
  action calls it and writes the IdentityAccepted notice from the
  answer (bead mimid-7n7n.10.4).

Accept is the SILC "Yes" (mimid-7n7n.3 §2a) and Signal's and WhatsApp's
default path (mimid-7n7n.9 notes). It records that the user said yes,
not that they compared anything; `verify` (§5.2) records that.

## 5. mimid-agent-store changes

### 5.1 Records

INVENTED, NOT FROM SPEC, all of them.

**Client** (new record, new table `clients (key, user, record)`):

| Field | Meaning |
|---|---|
| `key` | `clientId` (§3.2) |
| `user` | normalized user URI the leaf presents; this user's own devices too |
| `signatureKey` | the key's octets, hex |
| `fingerprint` | the 30 digits of §3.2; absent for a key §3.2 refuses (empty, or over its length limit) |
| `binding` | §2.1, as of the last refresh |
| `firstSeen` | when the store first saw the key, ms |
| `lastSeen` | when a refresh last found it a leaf of a shared room, ms |
| `verifiedAt` | when the user verified it, or absent |
| `ext` | front-end extensions, as on every record |

Clients are kept after their leaf is gone: "never seen before" (§5.4)
needs the history. They go with `forget_person` (action.rs:1798-1799)
for that user. The user's own devices are Client records too:
`refresh_clients` skips the user (sync.rs:1214-1220), and a provider can
mint a leaf for its own user as easily as for anyone (mimid-7n7n.8 §2b).

Built (bead mimid-7n7n.10.5) without `verifiedAt`, which bead
mimid-7n7n.10.6 added with the verify actions; a Client is deleted with
its person by `State::remove_person`, and `forget_person` publishes a
`ClientForgotten` for each.

**Person** (record.rs:696-754) gains `verifiedScid` and `verifiedAt`.

**Message** (record.rs:502-598) gains, for a received message only,
`senderClient` (a Client key) and `senderTrust` (§2.3), both as it was
when stored, both `Option` with `skip_serializing_if`, as `kept_frank`
(record.rs:582-583).

**Reaction** (record.rs:429-467) gains `senderClient`, the reacting
device's Client key, beside the `senderTrust` it already kept: the
reacting device's own snapshot, taken when the reaction arrives, with
the same `Option`/`skip_serializing_if` shape (decision mimid-islt).

**NoticeKind** (record.rs:451-497) gains:

- `NewDevice {user, client, fingerprint}`: §5.4;
- `IdentityAccepted {user, scid}` (absent `scid`: downgrade accepted);
- `VerificationChanged {user, client?, verified}`: the user verified or
  unverified a person (no `client`) or a device.

### 5.2 Actions

On `Store` (crates/mimid-agent-store/src/action.rs), each recording its
changes and calling `want_sync` where the agent moved, as `allow` does
(action.rs:1872-1877):

- `comparison_code(person) -> Option<Code>`: §3.2, from the agent's own
  SCID (`Agent::did_webvh_scid`, agent.rs:1077-1079) and the pin, or
  the presented SCID when the contact is `changed`; one half when only
  the contact has did:webvh; `None` for a contact without did:webvh, with
  a reason the front end says out loud.
- `accept_identity(person, scid: Option<&str>)`: `Agent::accept_identity`,
  then the `IdentityAccepted` notice in each room that holds an
  IdentityChanged notice for that pin and SCID, and `verifiedScid`
  cleared.
- `verify_person(person)`: did:webvh only; sets `verifiedScid` to the
  pin. If the contact is `changed`, accepts the presented SCID first:
  comparing the new code and confirming it is accepting it.
  A BasicCredential or `x509` person is refused with the words of §6.1:
  there is no per-user identity to verify, verify their devices.
- `verify_client(client)`, `unverify_person(person)`,
  `unverify_client(client)`.

Verification notices go to the person's direct room if there is one,
else nowhere: the Client and Person records carry the state, and a
notice in every shared room for a decision the user just made is noise.

Superseded by bead mimid-7n7n.28, step 1 (decision mimid-1wgh.202,
Mark's B): every notice about a person (IdentityChanged,
CertificateUnverified, NewDevice, IdentityAccepted,
VerificationChanged), like the provider's reachability, is
account-level (`NoticeKind::is_account_level`). It is stored once,
keyed without a room, in the user's most recently active room
(`notice::notice_room`), and IRC shows it as one server NOTICE to the
user's nick, not in a channel. The per-room placement this section and
§5.4 describe is how it was built first.

Superseded again by step 2 of that bead (Mark, 2026-12-03, 1A to 4A):
these notices go into the store's system Chat (`record::SystemChat`),
a local Chat that is never an MLS room and from which nothing is sent,
made at the first such notice (draft-atwood-jmap-chat-00 §The System
Chat). JMAP shows it as the account's system Chat (`systemChatId`, a
direct Chat whose contact is the server, `identity` the provider URI,
decision mimid-1wgh.216); IRC as NOTICEs from the `*mimid` service
nick, replayed at connect for what a login has not been shown, and as
`CHATHISTORY` target `*mimid` (decisions mimid-1wgh.217, mimid-1wgh.224). Notices
already stored in rooms stay there (3A); the user may destroy the
Chat, and the next notice makes a new one (4A).

Built (bead mimid-7n7n.10.6, `mimid_agent_store::action::identity`),
with these differences from the list above:

- every person is named by user URI, a device by its Client key;
- `comparison_code(user)` answers a `Comparison`: the contact's SCID
  the digits are over, whether it is a presented one (`changed`), and
  the `Code`: both halves, the contact's half with
  `notice::one_sided_label`, or the user's own half when asked of the
  user. A contact without did:webvh is `ActionError::NoUserIdentity`,
  whose text is `notice::no_user_identity`;
- `verify_person(user, scid)` takes the SCID of the code the user
  compared, and refuses (`ActionError::ComparedOther`) when the code
  would now be over another, so the user cannot confirm digits they did
  not see;
- the `IdentityAccepted` notice also goes into the direct room, and
  names the previous pin; its text for a downgrade is the warning.

### 5.3 What a message stores

`store_message` (sync.rs:1264, the record built at :1446-1450) computes
`senderTrust` from `received.sender_binding` and the verification
records at that moment, and stores it with `senderClient`. It is a
snapshot, never rewritten: a message that arrived from a changed device
stays marked after the user accepts. Recomputing on every decision would
also put every message of the person in the change feed.

An edit or a retraction is new content from a device of its own, which
may not be the one that sent the message (bead mimid-hehk.126): another
device of the same account, such as one a dishonest provider added, can
edit a message that a verified device sent. `apply_replacement` takes
the edit's own snapshot, and the message takes its `senderClient` and
`senderTrust` unless the message's is marked worse
(`action::identity::changed_by`: marked over unmarked, then `changed`,
`certificateUnverified`, `unverified`). So the mark is never escaped by
editing, and never lost by a later edit from a verified device; the
cost is one pair per message, not one per revision, so the edit history
does not say which device wrote each version. A reaction keeps its own
device's `senderClient` and `senderTrust` (`Reaction`): the reacting
device's own snapshot, independent of the Message's sender, edits and
retraction, and never rewritten by a later verification (decision
mimid-islt). All three pairs are taken when the content arrives, as
above.

### 5.4 Refresh and the new-device notice

`refresh_clients` (sync.rs:1199-1244) already walks every leaf of every
shared room when an epoch moves. It also upserts each Client (binding,
`lastSeen`) and, for a key with no Client record:

- if the user already has a Client record, and the leaf's binding is
  `basic`, `x509` or `x509Unverified`, stores a `NewDevice` notice in
  each room where the key is a leaf, keyed like the others: the first 10
  octets of SHA-256 over "mimid new-device notice", the room, the user
  and the `clientId`, each followed by a NUL (notice.rs:26-47's
  pattern);
- for the user's own new device, the same notice, whatever its
  binding, did:webvh included (decision mimid-1wgh.209), worded "a new
  device was added to your identity; if this wasn't you, your identity
  key may be compromised", with the hint to `forget-device` it;
- a contact's did:webvh device that the pinned SCID's log authorizes
  gets no notice: the contact's own controller added it, and the
  comparison code already covers it. One that breaks the pin
  (`didWebvhChanged`) gets the identity notice, not this one;
- this device's own key never gets one;
- the first devices seen for a person (no Client record yet) get no
  notice: there is nothing to differ from.

Text (INVENTED, English only as the others): "Security notice from your
mimid agent, not from {name}: {name} has a device not seen before
(fingerprint {first group} ...). Their provider can add devices for
them. If {name} did not just add one, verify it: /msg *mimid identity
{name}." The x509 certificate notice text (notice.rs:137-148) gains the
device fingerprint and the certificate hash it already carries.

Built (bead mimid-7n7n.10.5): the notices go to each room where the key
is a leaf, through the store's existing notice path, until bead
mimid-7n7n.28 moves every account-level notice to the system Chat
(decision mimid-1wgh.202; built, step 2: see §5.2). A Client's binding
can change with no Commit, when a pin is accepted or an `x509` check
comes out otherwise;
`Agent::binding_generation` counts those, and the store's leaf cache and
its refresh gate are keyed by it as well as by the epochs.

Since bead mimid-7n7n.24 this walk reads again only the leaves of the
rooms whose epoch moved; the others come from a cache keyed by room and
epoch (mimid-agent-store's `sync::leaves`). The Client upsert should
read the same cached leaves, and could upsert only the moved rooms'.

### 5.5 Change feed and persistence

- `Change` (crates/mimid-agent-store/src/change.rs:18) gains
  `ClientAdded(Key)` and `ClientChanged(Key)`. A Person whose
  `verifiedScid` moves is `PersonChanged`, as today. Notices are
  `MessageAdded`, as today.
- Schema version 13 (crates/mimid-agent-store/src/db.rs:117): the
  `clients` table and the new fields. Built (bead mimid-7n7n.10.5) with
  a conversion from version 12, the first since version 3: it only adds
  the empty table, so existing agents keep their store, and their first
  sync records every device as first seen, with no notice. Any older
  version is still refused. The multi-user schema (version 16, bead
  mimid-vc8m.3) removed the conversion: every older database is refused.
- The verification records are local to this device, like blocks and
  display names (record.rs:742-748): verifying on the laptop does not
  verify on the phone. That is mimid-7n7n.23's question, not this one's.

## 6. Front ends

### 6.1 IRC

Service commands (crates/mimid-agent-irc/src/service.rs, the table at
:14-33 grows):

| Command | Does |
|---|---|
| `identity <user>` | as today (service.rs:257-322), plus: the trust summary; for did:webvh the comparison code (or the contact's half) and whether it was verified, when; for every other contact the line "no per-user identity to verify: each device below is vouched for only by {provider / its certificate}"; then each device: fingerprint, credential, trust, first seen |
| `identity <yourself>` | today it says "you" (service.rs:270-273); it also shows your own half when you have did:webvh, so a contact can compare it |
| `devices` | as today (service.rs:524-540), plus each device's 30-digit fingerprint |
| `verify <user> code <check>` | verify_person; answers with the code that was verified. `<check>` is the first group of the contact's own half, printed by `identity` in the line to type; the code is computed again and nothing is verified unless it matches, so only digits the user was shown can be confirmed (`verify <user>` alone says to compare first) |
| `verify <user> <digits>` | verify_client for the device whose fingerprint starts with `<digits>`, at least one group; an ambiguous prefix is refused |
| `unverify <user> [<digits>]` | the reverse |
| `accept <user> <scid>` | accept_identity; on IRC the IdentityChanged notice gains a line naming this exact command |
| `accept <user> basic` | the downgrade, spelled out: a warning only; `accept <user> basic confirm` does it |

Messages: a message whose `senderTrust` is `changed`,
`certificateUnverified` or `unverified` gets a text prefix,
`[unverified device] `, `[changed identity] ` or `[certificate
unverified] `, on its first line, the
way `via_text` already rewrites text it must flag (render.rs:239-246),
because a stock client shows nothing else. With message-tags, every
received message also carries the server tag `reviewcommit.com/trust`
with the trust value (Uncertainties 5). Notices stay server NOTICEs
(render.rs:856-868).

The same goes for every line that shows content from a device (bead
mimid-hehk.126): an edit's `(edited) ` line, after the prefix; the
retraction's REDACT (the tag) or server NOTICE (prefix and tag); a
reaction's TAGMSG (the tag) or ACTION line (the prefix), live and
replayed by chathistory; and a Web Push of a message (the prefix). The
trust is the record's after §5.3's rule for edits, and the reaction's
own. A take-back of a reaction carries none: its record is gone.

### 6.2 JMAP

Without spec changes (built by bead mimid-7n7n.10.8):

- the new notice kinds arrive as Messages, as notices do today
  (render.rs:313-318), with texts that name the IRC command's JMAP
  counterpart only once there is one; until then they say what to verify
  and that the user's mimid agent can do it from IRC. As built, the
  `body` is the store's text, shared with IRC, and then one paragraph
  of the JMAP front end's own (mimid-agent-jmap `project::notice_hint`).
  Since bead mimid-7n7n.31 the system Chat takes the service's commands,
  so the paragraph names the line to write there (bead mimid-7n7n.33),
  the contact as `name@domain` where that stands for the user URI:
  `identity <user>` for every identity notice, `accept <user> <scid>`
  or `accept <user> basic` for an identity change, and `devices <user>`
  for a new device, whose store text names the IRC line. The store's
  texts are unchanged, as IRC's `/msg *mimid` lines are added in IRC's
  renderer. Since step 8 the Client changes on the feed are changes of
  their person's ChatContact (below).

The properties (step 8, bead mimid-7n7n.10.9). Mark's decision B
(2026-12-02) put them in draft-atwood-jmap-chat-00, generic and not
MIMI-specific; his answers of 2026-12-04 on the bead settled the text,
which is in jmap-chat-spec 026bcc0 (§Trust, §ChatContactDevice,
§OwnIdentity, §ChatContact, §Verifying a Contact, §Message), with the
matching types and `ChatContact/set` handler in crate-jmap 81464b8e.
The proposal this section made before (`acceptedDid`, `clients`,
`credentialType`, `firstSeenAt`, in draft-atwood-jmap-chat-mimi-00)
was not taken: accepting without verifying stays a system Chat
request, and the vocabulary is the draft's five values.

As built:

- **The records a front end reads.** A projection may not take the
  agent (mimid-agent-store `Frontend::before_save`), so the agent's
  identity facts (the user's own SCID and Client key, each person's
  pinned and presented
  SCIDs) are copied into the store's `State` at every sync and after
  every identity action, not saved (mimid-agent-store
  `identity_view::Identities`); a person whose facts move is a
  `PersonChanged`. A Client gains `left_at`, so `devices` lists only the
  keys that are leaves now (decision mimid-1wgh.283).
- **ChatContact** (mimid-agent-jmap `trust`): `comparisonCode` in the
  display form of §3.3 (groups of five, single spaces), over the
  contact's presented SCID if there is one, else their pin, and the
  user's own; `comparisonCodeCovers` `both`, `contact` (only they have
  did:webvh) or `owner` (only the user has); `devices`, keyed by Client
  key, each with `fingerprint`, `trust` and `verified`; `verified`, the
  person's verified SCID still their pin; `trust`, the draft's summary
  (decision mimid-1wgh.282 for the empty cases). `devices` and `trust`
  are absent for a contact of whom no device and no SCID was ever seen.
- **The mapping** of §2.3's seven values onto the draft's five:

  | mimid | draft |
  |---|---|
  | `changed` | `changed` |
  | `certificateUnverified` | `invalid` |
  | `verified` | `verified` |
  | `unverified` | `unverified` |
  | `pinned` | `unverified` |
  | `certified` | `providerVouched` |
  | `provider` | `providerVouched` |

- **Message**: `senderDeviceId` the record's `senderClient`, and
  `senderTrust` its snapshot mapped, never rewritten by a verification
  (§5.3). An edit or retraction that moves the record's pair (§5.3,
  bead mimid-hehk.126) moves both properties with the content, in the
  same Message change (mimid-agent-jmap `project`'s `MESSAGE_CONTENT`;
  bead mimid-hehk.270), so a client that made the Message sees the
  edit's mark in `Message/changes`, as a fresh `Message/get` shows it.
  The draft calls both immutable (Uncertainties 10).
- **Reaction** (decision mimid-islt; bead mimid-o4h5): `senderDeviceId`
  is the reacting device's Client key and `senderTrust` its own snapshot
  mapped, taken when the reaction arrived. They are independent of the
  Message's sender, trust, edits and retraction, and no later
  verification rewrites them; a client may prefer the current trust of
  the device named by `senderDeviceId` while it is listed and fall back
  to `senderTrust` (§Reaction). The pinned crate-jmap `Reaction` has no
  typed fields for them, so the projection writes the approved
  properties into its flattened `extra` map, which preserves unknown
  properties through a strict decode/encode round trip (bead
  mimid-o4h5).
- **`ownIdentity`** in the account capability: the user's own half, and
  their devices now, this device `isThisDevice`. The Session's state
  moves with it.
- **Writes** (`ChatContact/set` update; mimid-agent-store
  `Store::apply_verification`): crate-jmap's handler refuses the shapes
  it can judge alone (a missing echo, an echo alone, any other `devices`
  path, `isThisDevice` among them). The rest is compared under the
  agent's lock against the view recomputed there: `verified: true`
  needs a code (else `invalidProperties` naming `verified`), the echo
  equal octet for octet (else naming `verifiedComparisonCode`), and a
  code covering the contact (else naming `verified`); a device must be
  one of theirs now (else naming its paths), have a fingerprint (else
  naming `devices/<id>/verified`), and its echo must equal it (else
  naming `devices/<id>/verifiedFingerprint`). A refusal refuses the
  whole update. Verifying a code over a presented SCID accepts it first
  (`verify_person`'s path) and binds the devices again before the
  answer, which carries the recomputed `trust` and `devices`. `false`
  unverifies, and needs no echo. The echoes are never stored.

## 7. Security notes

- Nothing here changes the AGENTS.md invariant that the sender is the
  authenticated MLS sender. MLS authenticates the key; what this note
  records is the key-to-user binding, which is what BasicCredential and
  a failed chain leave unproven.
- Under BasicCredential the new-device notice is the only defence the
  store has against a provider minting a device for its own user and
  adding it by external Commit (decision mimid-1wgh.61 gave members
  `canAddOwnClient`). It fires after the device is in the room: the
  agent cannot refuse a valid Commit (AGENTS.md: MLS validity alone
  picks the winning Commit).
- `accept` and `verify` while `changed` are the only ways a pin moves.
  Both require the SCID to have been presented; neither can be driven by
  a peer.
- A verification is only as good as the channel the digits were read
  over. The texts say "in person or by a call you trust", not "by other
  means".

## 8. Test plan

Fixtures follow AGENTS.md: outside the code, decode-compare-re-encode
where there is an encoding, a PROVENANCE file.

1. **The arithmetic** (mimid-agent-core): a Python script, committed
   beside its output with PROVENANCE, that (a) reproduces libsignal
   b248c7c0's version-1 vector with `version` 0x0000 (proves it is
   Signal's arithmetic), then (b) prints mimid vectors: two SCIDs and URIs
   with both halves and the 60 digits; a one-sided half; a device
   fingerprint over an Ed25519 and a P-256 SignaturePublicKey. The Rust
   must give the same digits. Plus: the code is the same from both sides;
   a 45- or 47-octet SCID is refused; URI normalization is applied
   (`MIMI://A.example/u/x` and `mimi://a.example/u/x` give one code).
2. **Binding on messages** (mimid-agent-core, two-agent tests beside
   tests/didwebvh_agents.rs and tests/credential_types.rs): a message
   from a pinned did:webvh leaf, a changed one, a Basic one, a valid and
   an expired `x509` leaf each carries the right binding and the sender's
   key; a message decrypted in an epoch before the sender's leaf was
   removed carries that leaf's key; a journal entry without the new
   fields still decodes.
3. **Accept** (mimid-agent-core): a contact rotates SCID, the invite is
   refused (regression: fails before the change, as today), `accept`
   with that SCID lets the invite through; `accept` with an SCID nobody
   presented is refused; `accept basic` removes the pin; the pin survives
   a restart.
4. **Store** (mimid-agent-store, tests/groundwork.rs style): Client
   records for others and the user's own; the new-device notice fires
   for a second Basic device and not for the first, not for a
   log-authorized did:webvh device, once per room across replays; trust
   precedence table of §2.3 row by row; a verified person's new Basic
   device yields `unverified` messages; the snapshot is not rewritten by
   a later verify; schema 12 is refused.
5. **IRC** (unit tests in service.rs and render.rs as existing ones):
   `identity` output for each kind of contact, the "nothing per-user to
   verify" line for Basic and `x509`, the prefix on marked messages only,
   `verify` by fingerprint prefix with an ambiguous prefix refused.
6. **Hostile input**: an SCID or URI with bidi or zero-width characters
   in `identity` output goes through the existing one-line data
   rendering; a peer cannot make a notice claim another user (the notice
   is the agent's, `Sender::Agent`).
7. **Canary**: no fingerprint input or code needs redacting (all public),
   but the `tracing` canary stays green: no new log line carries message
   text.

## Uncertainties

1. **Version values and the SCID's encoding.** Settled:
   draft-atwood-mls-didwebvh-credential-01 §7 (Comparing Identities)
   writes them down as built here, 0x6D01 and 0x6D02 and the SCID as
   its 46 base58btc ASCII octets, with test vectors (§7.4) equal to
   `tests/fixtures/fingerprint/fingerprint_gen.out`.
2. **One-sided codes.** Showing the contact's 30-digit half when the
   user has no did:webvh is weaker than a two-sided code: it verifies
   their SCID, not that they see yours. Settled (decision
   mimid-1wgh.207, Mark's Q2 A): shown, labelled "Verifies Bob only. Bob
   can't verify you until you set up did:webvh." Built by bead
   mimid-7n7n.10.6.
3. **New-device notice for did:webvh.** Settled (decision
   mimid-1wgh.209, Mark's Q3 C): suppressed for a contact's device the
   pinned log authorizes; the owner is always told of a new device of
   their own, did:webvh included. Built by bead mimid-7n7n.10.5.
4. **Notices per room.** A new device joins every room by external
   Commit (decision mimid-1wgh.61), so a contact in ten shared rooms
   gives ten notices. The alternative, one notice in the direct room, is
   invisible to a user who has no direct room with them. Settled by
   decision mimid-1wgh.202: agent notices go to a local-only mimid chat,
   built by bead mimid-7n7n.28 as the store's system Chat (step 2); the
   new-device notice is stored there once.
5. **The IRC tag's name.** Vendor tags are `<domain>/<name>`; mimid has no
   domain of its own to vendor under. Settled (Mark's Q5 on bead
   mimid-7n7n.10): `reviewcommit.com/trust`, a server tag (no `+`), its
   values the record's serialized names. Built by bead mimid-7n7n.10.7.
6. **Snapshot vs live trust on messages.** Settled (decision
   mimid-1wgh.208, Mark's Q4 A): snapshot, built by bead
   mimid-7n7n.10.6. A client that wants "this device is verified now"
   reads the Client record by `senderClient`.
7. **Downgrade accept.** `accept <user> basic` could be refused outright
   instead, leaving forget-person as the only way out. Settled: allowed
   with a warning (decision mimid-1wgh.210), built as
   `Agent::accept_identity(user, None)` (bead mimid-7n7n.10.4).
8. **purple-mimi.md §8.12** showed device fingerprints as "the first 8
   octets in hex, INVENTED". Settled: this note's fingerprint was
   accepted (decision mimid-1wgh.206), and §8.12 now shows it (bead
   mimid-7n7n.10.8).
9. **agent-frontends.md §2's record list** named Person and Notice
   fields only. Settled: it has the Client record, the new Person and
   Message fields and every notice kind (bead mimid-7n7n.10.8).
10. **The draft's `senderTrust` after an edit.** draft-atwood-jmap-chat-00
    §Message gives `senderDeviceId` and `senderTrust` as "immutable,
    server-set" and the trust as the device's "when the message
    arrived", "never rewritten". Its reason is verification (rewriting
    would put every message of a contact in `Message/changes`); an edit
    from another device is new content from that device, and keeping
    the first version's trust would show an unverified device's text
    under a verified mark. Settled: jmap-chat-spec 86e7d58 says an edit
    or retraction from another device sets both to that device's unless
    the message is already marked worse, as §5.3's rule, and 37b6cf2
    adds the Reaction's own `senderDeviceId` and `senderTrust`
    (decision mimid-islt). Built by bead mimid-o4h5.
