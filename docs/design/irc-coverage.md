# IRC coverage: every feature, where it comes from, and its MIMI form

What the IRC front end (`mimid-agent-irc`) serves, which document
authorises each piece, and what each piece is in MIMI terms. Written
2026-11-29 against main at `cefc3c7a`.

This is a statement of the state of the world, not a record of how it
came to be. Why one reading won is in the `decision` beads under epic
`mimid-1wgh`, cited where a line depends on one; the lessons behind the
shapes are in `docs/irc-lessons.md`; the design is
`docs/design/agent-frontends.md` §4 and §7.

## The authorities

Every provenance below is a file in `~/PROJECT/IETF/specs`, read from
disk and never from memory. The ones this front end is built against:

| File | What it settles here |
|---|---|
| `rfc1459.txt`, `rfc2812.txt` | the baseline grammar, and the numerics Modern no longer defines (445, 446, 342, 444) |
| `ircdocs-modern.html` | the de facto client protocol: every verb's parameters, its numeric replies, and the obsolete list |
| `ircdocs-modern-numerics.yml` | numeric to name, for every numeric sent |
| `ircdocs-numerics.yaml` | the fuller registry, rev 1.63: formats for 329 numerics and `conflict: true` on 260, consulted for anything Modern does not define |
| `ircv3-*.md` | one file per capability, named in each row below |
| `ircv3-registry.yml` | reserved capability, tag, batch and numeric names |
| `ircv3-registry-metadata-keys.yml` | the metadata keys |
| `ircv3-registry-standard-replies.yml` | the `FAIL`/`WARN` codes, by command |
| `draft-oakley-irc-ctcp-02.txt` | CTCP's framing, its three message types, and §4's silence rule |
| `ircdocs-ctcp.yaml` | the CTCP verb registry, eleven verbs with type and spread |
| `ircdocs-dcc.md` | DCC's query syntax and `DCC SEND` |
| `ircdocs-formatting.md` | colour and style codes, which are passed through as text |

MIMI's side: `draft-ietf-mimi-protocol-07`, `draft-ietf-mimi-content-10`,
`draft-ietf-mimi-room-policy-04`, and `draft-atwood-jmap-chat-mimi-00`
for the agent's own client-provider protocol.

## Registration and authentication

| Piece | Provenance | MIMI form |
|---|---|---|
| `PASS`, `NICK`, `USER`, `CAP END` | Modern "Connection Registration" | none: registration is local to the front end |
| `PASS <credential>` | `docs/design/frontend-auth.md` §4.1 | the local token or an app password, checked against SCRAM-SHA-256 verifiers in the store's credential table |
| SASL `PLAIN` | `ircv3-sasl-3.1.md`, `ircv3-sasl-3.2.md` | the same credentials, as the AUTHENTICATE payload |
| SASL `SCRAM-SHA-256` | `ircv3-sasl-3.2.md` | the stored verifier, so the credential never crosses the wire |
| `001`–`005`, `422` | Modern "Connection Registration", RFC 2812 §5.1 | the nick is the user URI's local part; `001`'s hostmask is `<local>!<local>@<domain>` of the user URI |
| the nick a user is given | `names::base_identity` | the user URI's local part and its domain's first label, cut to `NICKLEN` 30 with a 4-character hash suffix on collision; kept in the Person record's `ext["irc"]` |

A connection that has shown no credential gets `451` for everything but
registration, the four server queries included.

## Capabilities

All seventeen, as `register::CAPS` holds them. The list is the whole
offer: a capability absent from it is not negotiable, and
`docs/irc-lessons.md` holds that one advertised and not honoured is
worse than one absent.

| Capability | Provenance | What it changes here |
|---|---|---|
| `account-tag` | `ircv3-account-tag.md` | every user line carries `account=<user URI>`, where the URI can be written as one |
| `batch` | `ircv3-batch.md` | `chathistory`, `metadata` and `metadata-subs` batches are sent |
| `draft/chathistory` | `ircv3-chathistory.md`, `ircv3-batch-chathistory.md` | `CHATHISTORY` is answered from the store |
| `draft/event-playback` | `ircv3-chathistory.md` | history includes the events a replay carries |
| `draft/message-redaction` | `ircv3-message-redaction.md` | `REDACT` is accepted and a retraction is shown as `REDACT` |
| `draft/metadata-2` | `ircv3-metadata.md` | `METADATA` replies are batched, and subscribers are notified; the name carries `max-subs=20,max-keys=0` |
| `draft/read-marker` | `ircv3-read-marker.md` | `MARKREAD` is accepted and a moved marker is shown |
| `echo-message` | `ircv3-echo-message.md` | the sender's own message is echoed to them |
| `extended-join` | `ircv3-extended-join.md` | `JOIN` carries the account and the realname |
| `message-tags` | `ircv3-message-tags.md` | every well-formed tag is written |
| `multi-prefix` | `ircv3-multi-prefix.md` | acknowledged; a member has at most one prefix (`@`), so NAMES and WHO already list them all |
| `sasl` | `ircv3-sasl-3.2.md` | `AUTHENTICATE`, with `sasl=PLAIN,SCRAM-SHA-256` under CAP LS 302 |
| `server-time` | `ircv3-server-time.md` | every line carries `time=`, the hub's acceptance time for a message |
| `soju.im/account-required` | soju's own | always advertised |
| `soju.im/webpush` | soju's own | `WEBPUSH`, with the VAPID key in ISUPPORT |
| `standard-replies` | `ircv3-standard-replies.md` | `FAIL`/`WARN` lines; they are sent whether or not this was negotiated |
| `userhost-in-names` | `ircv3-userhost-in-names.md` | 353 carries each member's `nick!user@host` |

Never offered, because nothing behind them exists: `away-notify`,
`account-notify`, `invite-notify`, `chghost`, `labeled-response`,
`setname`, `extended-monitor`, `soju.im/bouncer-networks`,
`soju.im/FILEHOST`, `draft/pre-away`, `soju.im/no-implicit-names`.

## ISUPPORT (005)

| Token | Provenance | Value here |
|---|---|---|
| `CASEMAPPING` | `draft-hardy-irc-isupport-00.txt` | `ascii`: A–Z fold and nothing else, not the rfc1459 pairs |
| `CHANTYPES` | the same | `#&`; `&` names a pending invite (§7.13) |
| `PREFIX`, `CHANMODES` | the same | `(o)@` and `b,,,inst`: `i` and `s` are a room's access (room-catalogue.md §6.1; decision mimid-1wgh.318) |
| `NICKLEN`, `CHANNELLEN` | the same | 30 and 64 |
| `TARGMAX` | the same | one target per PRIVMSG, NOTICE, KICK and WHOIS; JOIN and PART unlimited |
| `LINELEN` | the same | 512 |
| `UTF8ONLY` | `ircv3-utf8-only.md` | every name and body is UTF-8; a line that is not gets `FAIL ... INVALID_UTF8` |
| `NETWORK` | `draft-hardy-irc-isupport-00.txt` | `mimid` |
| `BOT` | `ircv3-bot-mode.md` | the mode letter the service nick carries |
| `CHATHISTORY` | `ircv3-chathistory.md` | 1000, the store's `MAX_HISTORY_PAGE` |
| `MSGREFTYPES` | `ircv3-chathistory.md` | `timestamp,msgid` |
| `MONITOR` | `ircv3-monitor.md` | 100 |
| `CLIENTTAGDENY` | `ircv3-message-tags.md` | `*,-draft/reply,-reply,-draft/react,-draft/unreact`: the client tags this agent acts on, and no others |
| `draft/ACCOUNTREQUIRED` | `ircv3-account-registration.md` | always present |
| `VAPID` | soju's `webpush` | the push public key, with `[irc] webpush` |

## Verbs

Messaging and rooms, each with its MIMI form.

| Verb | Provenance | MIMI form |
|---|---|---|
| `PRIVMSG` to a channel | Modern "PRIVMSG message" | `Store::send_message` into that room, one `text/plain` part per line |
| `PRIVMSG` to a nick | Modern, `client-survey.md` §10 S2 | the one-to-one room with that user (`direct` in the store), opened if there is none |
| `NOTICE` | Modern "NOTICE message" | the same send; never answered with an error |
| `TAGMSG` | `ircv3-message-tags.md` | a reaction when it carries `+draft/react`, nothing otherwise |
| `JOIN #name` | Modern "JOIN message" | an existing room shown under that channel name; a pending invite's name, accepting it; a catalogue room's name, `Store::join_catalogue_room`: an external Commit at once, 473 when the hub or the room's policy refuses (room-catalogue.md §5.3, §6.1); otherwise a room hosted with that name |
| `JOIN &invite-<n>` | `agent-frontends.md` §7.13 | accepting that pending invite |
| `PART` | Modern | `Store::leave`: the hub removes the user |
| `INVITE` | Modern | `Store::invite` by user URI or `user@domain`; the hub's room policy decides |
| `KICK` | Modern | removing that participant from the room |
| `TOPIC` | Modern | the room's subject; the topic shown is `<subject> \| <room URI>` |
| `NAMES` | Modern | the room's participants, `@` for the admin role |
| `MODE +o`/`-o` | Modern "MODE message" | the participant's role: admin and member in room-policy-04 terms |
| `MODE +b`/`-b` | Modern | the banned role; `MODE #chan b` lists it |
| `MODE n`, `MODE t` | Modern | nothing to set: a notice says so, since MIMI has no such room flag |
| `MODE +s`/`-s`, `+i`/`-i` | Modern "Secret Channel Mode", "Invite-Only Channel Mode" | the room's access: `s` is `base_room_policy.discoverable` false, `i` role 0 without `canOpenJoin` (room-policy-04 §5, §8.1.1); one MODE line is one `Store::set_room_access` Commit, 482 for a role without the capability; 324 shows both (room-catalogue.md §7.2) |
| `MARKREAD` | `ircv3-read-marker.md` | `Store::set_read_position`, which may delete a burn-on-read message |
| `REDACT` | `ircv3-message-redaction.md` | `Store::retract`; only the sender may, per mimi-content-10 §9.3 |
| `CHATHISTORY` | `ircv3-chathistory.md` | `Store::history`, in hub order, ≤1000 per page; `TARGETS` lists the rooms shown |
| `METADATA` | `ircv3-metadata.md` | see below |
| `MONITOR` | `ircv3-monitor.md` | reachability, not presence: `Person::clients` counts the user's clients in shared groups |
| `WEBPUSH` | soju's `webpush` | an RFC 8291 subscription in the store; payloads are encrypted to the device |
| `AWAY` | Modern | nothing: MIMI carries no presence, so 305 and 306 are answered and nothing is stored |
| `SETNAME` | `ircv3-setname.md` | refused with `FAIL SETNAME CANNOT_CHANGE_REALNAME`: the realname is the user URI |
| `NICK` after registration | Modern | refused: a nick is derived from the user URI |

Questions about users and the server.

| Verb | Provenance | What it answers |
|---|---|---|
| `WHOIS` | Modern | 311 with the user URI as the realname, 312, 319 the channels shared, 320 the did:webvh DID and whether it was verified, 330 the account, 760 each metadata key that is set |
| `WHOWAS` | Modern, RFC 2812 §3.6.3 | one 314/312 pair per nick the person held, newest first, from the history in `ext["irc"]` |
| `WHO` | Modern "WHO message" | a channel's members, an exact nick, or a mask over the visible users (`names::mask_matches`), bounded |
| `USERHOST`, `ISON` | Modern | the nicks this run has given |
| `LIST` | Modern "LIST message" | the channels this connection shows, then up to 200 room catalogue rooms not joined, marked `[not joined; <how> <date>]` (room-catalogue.md §6.1); or only those its first parameter names. From what is stored: no `LIST` asks a hub anything |
| `NAMES` without a channel | Modern | every channel shown |
| `VERSION` | Modern | 351 and the ISUPPORT replies |
| `ADMIN` | Modern, decision `mimid-1wgh.142` | the user's URI, their provider's domain, and their MIMI address in 259 where Modern wants an email address |
| `LUSERS` | Modern | this front end's connections and the channels shown |
| `LINKS` | Modern | this agent alone; Modern gives LINKS no parameters |
| `STATS u` | RFC 2812 §5.2 | uptime |
| `STATS m` | RFC 2812 §5.2 | every verb this front end parsed, with counts and bytes |
| `STATS a` | `ircdocs-numerics.yaml` (249, Hybrid) | the agent's own state: rooms by status, channels shown, messages, people, nicks kept, invites pending, the change feed's position; then each latency instrument's count and p50/p95/p99 over 1, 5 and 15 minutes (bead mimid-604m.11) |
| `TIME` | Modern | the agent's clock as an ISO-8601 instant, the same form `server-time` uses |
| `MOTD`, `INFO`, `HELP` | Modern | 422, 371/374, and the service nick's own help |
| `TRACE`, `SERVLIST`, `SQUERY` | Modern | this connection and the service; there is no server link |
| `REHASH` | Modern "REHASH message" | re-reads the configuration file, and the TLS certificate where its source stays on this machine |
| `SUMMON` | RFC 2812 §4.5, decision `mimid-1wgh.167` | a nudge in the private room with a reachable user: 342, or 444 when no client of theirs is in a shared group |
| `USERS` | RFC 2812 §5.2 | 446: the host's user list is this one user |
| `OPER`, `KILL`, `WALLOPS`, `CONNECT`, `SQUIT`, `RESTART` | Modern | refused with 491 or 481: there is no operator and no server to act on |

## Message tags

| Tag | Provenance | MIMI form |
|---|---|---|
| `time` | `ircv3-server-time.md` | the hub's acceptance time |
| `msgid` | `ircv3-message-ids.md` | the message's `senderMsgId`, a ULID of the hub's acceptance time |
| `account` | `ircv3-account-tag.md` | the sender's user URI |
| `batch` | `ircv3-batch.md` | the batch a line belongs to |
| `+draft/reply`, `+reply` | `ircv3-client-tag-reply.md` | read on a PRIVMSG: `inReplyTo` naming that message's current version (mimi-content-10 §4.1) |
| `+draft/react`, `+draft/unreact` | `ircv3-client-tag-react.md` | read on a TAGMSG: a reaction or its withdrawal (mimi-content-10 §5.3, §5.7) |
| `+typing` | `ircv3-client-tag-typing.md` | not acted on, and `CLIENTTAGDENY` says so, so clients stop sending it |
| `reviewcommit.com/trust` | `ircv3-message-tags.md` "Vendor-Specific"; not in the registry; Mark's Q5 on bead `mimid-7n7n.10` | sent on a received message's first line: its sender trust as stamped when it arrived (`changed`, `certificateUnverified`, `verified`, `unverified`, `pinned`, `certified`, `provider`; identity-trust.md §2.3, decision `mimid-1wgh.208`). A server tag, no `+`: the agent sets it |

## CTCP

Framing is `draft-oakley-irc-ctcp-02` §2: a body beginning with `\x01`,
whose closing delimiter is optional on an incoming message.

**To the service nick**, answered: `CLIENTINFO`, `ERRMSG`, `FINGER`,
`PING`, `SOURCE`, `TIME`, `USERINFO`, `VERSION`, and every service
command (below) as a query of its own (`/ctcp *mimid status`, `/ctcp
*mimid msgid <id>`; bead `mimid-1wgh.138.15`). An unknown query is
`ERRMSG <query> :<why>`, which is a deviation from §4's "SHOULD ignore
them and produce no response" recorded in decision `mimid-cr4a`: the
flood §4 guards against needs a third party, and this nick answers only
the one authenticated local connection.

A service command as a CTCP query is decision `mimid-1wgh.357`, all of
it INVENTED, NOT FROM SPEC, since §2 defines one reply's body and
nothing about an answer of several lines:

- **Query.** `\x01VERB params\x01`, `VERB` in any case and any word of
  `mimid_agent_store::service::VERBS`; it runs as `/msg *mimid verb
  params` would, through the same parser and handlers, in the agent's
  process and in `mimid-irc` alike. The standard answers above come
  first, so `VERSION` is the one-line CTCP reply.
- **Reply.** One NOTICE per piece, `\x01VERB i/n[+] [text]\x01`: `VERB`
  the query's in upper case, `i` from 1 to `n`, the number of replies;
  `+` when the text goes on in the next reply with nothing between,
  where a line was cut to fit 512 octets; `text` the line `/msg` would
  show, `\x01` written U+2401, NUL U+2400, CR and LF a space. A command
  that says nothing answers `\x01VERB 0/0\x01`. A script joins the `+`
  pieces and stops at `i = n`. The answer is held until the command
  ends, since each reply carries `n`.
- **Errors.** What is no command is an `ERRMSG`, and nothing runs: an
  unknown or empty verb, a body holding `\x01` between its delimiters
  (a second CTCP packed after the first), and `DCC SEND`, a file offered
  to a service that takes none. A command that ran and failed answers
  in its own `VERB` replies, in the words `/msg` gives.
- **`CLIENTINFO`** lists the standard verbs, then every service verb,
  from the two lists; `CLIENTINFO <verb>` describes each.

**From a peer**, everything passes to the client with its delimiters
(decision `mimid-bg3e`) except `DCC`, whose delimiters are shown as
U+2401 (decision `mimid-1wgh.169`): a MIMI peer sending a file sends an
attachment, so a peer's `DCC` can only be confusion or bait, and acting
on one would have the user's client dial an address the peer chose. NUL
is shown as U+2400 and CR and LF become separate lines, so neither can
write a line into the client's stream.

**From the user to a peer**: `ACTION` becomes text starting `/me `,
which `ircv3-metadata.md`'s neighbour XEP-0245 standardises for XMPP
too; `DCC SEND` becomes an attachment of the room. Anything else is not
sent, and the user is told so in a NOTICE from the service naming the
query (decision `mimid-cr4a`), since §4 is about a client that receives
and says nothing about declining to relay.

## DCC and XDCC

| Piece | Provenance | How it works |
|---|---|---|
| the agent offers an attachment | `ircdocs-dcc.md` "DCC SEND" | `/msg *mimid dcc <channel> <msgid> [<n>]` listens on loopback and sends `DCC SEND <name> <host> <port>`; the bytes are read from the blob store only when the client accepts, the transfer must finish within `TRANSFER_TIMEOUT`, and it ends with its IRC connection, so a client that stops reading keeps neither the bytes nor the user's store. At most `MAX_DCC_TRANSFERS_PER_CONNECTION` offers are outstanding per connection; a further one is refused with a service notice before a listener is bound, and a finished transfer's entry is reaped for the next offer (bead mimid-hehk.131) |
| a client offers a file | the same | `DCC SEND` to a channel or contact becomes an attachment; the address must be this connection's own peer or loopback, so nothing dials an address a message named |
| the size bound | `blobs::MAX_ATTACHMENT_LEN` | the blob's size on disk is checked, not the sender's claim; an inbound transfer is read to `limit + 1` octets and refused past it |
| `XDCC LIST`/`INFO`/`SEND` | practice, in no registry | a room's attachments as a numbered pack list, per connection, newest first, bounded |
| `DCC CHAT` | `ircdocs-dcc.md` | not built: it carries no verbs, so no `msgid`, which is how every other feature here addresses a message (bead `mimid-fike`) |

The loopback address is why DCC works at all here: the client and its
agent are on one host, so the unsolved problem of knowing one's own
reachable address does not arise.

## METADATA keys

| Key | Provenance | Value |
|---|---|---|
| `identity` (user) | not in the registry; decision `mimid-1wgh.157` | `{"id":"<did>"}`, a minimal DID document of the user's did:webvh DID, from `Store::did_of`: a contact's comes from their Person record and the user's own from `State::own_did`, read from their own leaves at each sync |
| `display-name` (user) | `ircv3-registry-metadata-keys.yml` | `Person::display_name`, the name this user gave that contact |
| `display-name` (channel) | the same | `Room::name`, the room's own name before the channel grammar filtered it |

A subscriber is told when a value moves, for itself, the channels it
shows, their members and the users it monitors; a key that goes away is
notified as an empty value (decision `mimid-1wgh.171`).

## The service nick

What IRC has no verb for reaches `/msg *mimid` (epic `mimid-1wgh.138`):
`accept`, `allow`, `deny`, `burn`, `call`, `call-signal`, `dcc`, `devices`, `expire`,
`forget-device`, `help`, `identity`, `invites`, `link`, `media-secret`, `password`,
`passwords`, `report`, `rekey`, `rooms`, `start-call`, `sync`, `unverify`, `verify`,
`version`, `whoami`, `xdcc`. The same commands are reachable
as the raw verb `MIMID`, as `SQUERY *mimid`, and as a CTCP query to
the nick, answered in framed CTCP replies (§CTCP above).

The identity commands (`identity`, `devices`, `verify`, `unverify`,
`accept`) are docs/design/identity-trust.md §6.1, built in the
`identity` module, all of it INVENTED, NOT FROM SPEC:

| Command | MIMI form |
|---|---|
| `identity <user>` | `Store::comparison_code`: the 60-digit code in three rows of four groups, or the contact's 30-digit half with decision `mimid-1wgh.207`'s label, or "no per-user identity to verify" for a BasicCredential or `x509` contact; then each Client record of theirs with its fingerprint, credential and trust now |
| `devices [<user>]` | the user's own: `Store::devices`, with each key's device fingerprint; a contact's: their Client records |
| `verify <user> code <check>` | `Store::verify_person` with the SCID the code is computed over now, only if `<check>`, the first group of the contact's own half, matches it: the line `identity` printed, so no form verifies digits the user was not shown |
| `verify <user> <digits>` | `Store::verify_client` of the one device whose fingerprint starts with the digits, at least one group; an ambiguous prefix is refused |
| `unverify <user> [<digits>]` | `Store::unverify_person`, `Store::unverify_client` |
| `accept <user> <scid>` | `Store::accept_identity` to an SCID they presented; the identity-changed notice names this line |
| `accept <user> basic [confirm]` | the downgrade (decision `mimid-1wgh.210`): a warning without `confirm`, `Store::accept_identity(user, None)` with it |

A received message marked by its sender trust (`changed`,
`certificateUnverified`, `unverified`) starts `[changed identity] `,
`[certificate unverified] ` or `[unverified device] ` on its first line,
after `/me` for an ACTION, because a stock client shows no tag.

## The MIMI mapping, in one place

- **A user** is a MIMI user URI. Their nick is its local part and their
  hostmask is `<local>!<local>@<domain>`; the URI itself travels as the
  `account` tag, 311's realname, and 330's account.
- **A channel** is a MIMI room. Its name is the room's name with every
  character outside `a-z0-9_.-` removed, cut and hash-suffixed on
  collision, kept in the room record's `ext["irc"]`.
- **A query** is a one-to-one room, marked `direct` in the store.
- **A message** is one MIMI message with a `text/plain` part. Its
  `msgid` is the `senderMsgId`, a ULID of the hub's acceptance time, so
  sender and receivers agree on it.
- **A reply** is `inReplyTo` naming the current version of the message
  replied to. **A reaction** is a reaction message. **An edit** arrives
  as a replacement and is shown as `(edited)` text; the user sends one
  with the service's `edit <room> <msgid> <text>`, of their own messages
  only, since IRCv3 has no published edit. **A retraction** is `REDACT` to a client that negotiated it and a
  NOTICE to one that did not.
- **Membership** is room policy: the admin role is `@`, the banned role
  is `+b`, and the hub decides every change.
- **An invite** is a Welcome the agent joins, by policy or after
  `allow`; a pending one is held as `&invite-<n>` until JOIN accepts it.
- **An attachment** is an ExternalPart, fetched and decrypted by the
  agent, handed to the client as an expiring HMAC'd HTTP link or over
  DCC.
- **A read position** is the store's, and moving it may delete a
  burn-on-read message.
- **Identity** is the did:webvh DID on a user's MLS leaves, verified as
  a condition of membership. A contact's is kept on their Person record;
  the user's own is `State::own_did`, because a Person record is a
  contact and the user is not their own contact.
- **Push** is RFC 8291 Web Push to the client's own endpoint, encrypted
  so no relay can read it.

## What is not served

MIMI carries no presence, so `AWAY` stores nothing, `away-notify` is not
offered, and `MONITOR` answers reachability instead. There is no
operator, no server link, no channel mode beyond `o` and `b`, no
outbound CTCP but `ACTION` and `DCC SEND`, no upload verb (attachments
go out through DCC or a link), and no edit verb or tag (an edit goes
through the service's `edit`: IRCv3's pull request #425 for edits is a
draft marked "do not implement"). A change to
the user's own `identity` is not notified to a subscriber, since
`State::own_did` moves at a sync and no change names it; every other
key's is.

## Where each claim is exercised

`crates/mimid-agent/tests/irc.rs` holds the verb and capability tests,
`irc_v2.rs` the Goguma-shaped ones (redaction, read markers, web push,
CTCP, DCC, XDCC), `irc_two_providers.rs` the cross-provider ones
(invites, queries, burn-on-read, SUMMON, a peer's CTCP),
`irc_didwebvh.rs` the DID lines, `groundwork.rs` the store-level shapes,
and `no_token_in_logs.rs` the canary that no credential reaches the log.
Unit tests in `mimid-agent-irc` cover the line parser, casemapping,
nick and channel naming, the mask matcher, rendering and the numerics
whose text is pinned on the wire.
