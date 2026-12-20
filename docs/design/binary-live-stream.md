# The mimid Live Stream: an Agent-Provider Protocol for MIMI

mimid design note. First written 2026-11-20 (epic mimid-e64f) as a
second binding of draft-atwood-jmap-chat-mimi-00; rewritten 2026-12-01
as the specification of the only protocol between a mimid agent and its
provider (decision mimid-1wgh.177; bead mimid-1wgh.177.1.1). It is
mimid's own document and is not submitted anywhere. Version 2 of the
protocol.

## Abstract

This document specifies the live stream: the protocol with which an MLS
client (RFC 9420) uses a MIMI provider (draft-ietf-mimi-protocol-07) to
publish KeyPackages, create and join rooms, send messages and handshakes
to a room's hub, receive what the hub fans out, manage consent, and
store and fetch attachments. Messages are CBOR data items (RFC 8949)
carried over a WebSocket connection (RFC 6455), or over several. The
provider routes MLS messages and never decrypts them.

## 1. Introduction

MIMI defines how providers talk to each other: a room's hub and the
providers that follow it (draft-ietf-mimi-protocol-07). It leaves out how
a user's client talks to its own provider. This document fills that gap
for mimid: the client (the "agent") holds the MLS keys and the plaintext;
the provider holds the user's account, stores the ciphertext the hub
fans out, and speaks for the user to hubs.

### 1.1. Scope

In scope:

- the transport, framing and encoding (Section 3);
- the session: hello, version, authentication, closing, several
  connections (Section 4);
- requests and their answers (Section 5);
- receiving stored messages, positions and resuming (Section 6), and
  notices of other changes (Section 7);
- every operation, with the provider's required behaviour (Sections 8
  to 12);
- the keepalive (Section 13).

Out of scope:

- provider to provider: draft-ietf-mimi-protocol-07 governs it. This
  document says what a provider does there only where a client can
  observe it.
- how a client obtains its bearer token. mimid issues tokens with its
  administration tool.
- what a client does with plaintext. A mimid agent offers it to local
  applications over JMAP Chat and IRC; those interfaces are specified
  elsewhere (docs/design/agent-frontends.md).

### 1.2. Overview

1. The client opens a WebSocket to the provider's endpoint (Section 3.1)
   and sends `ClientHello` with its bearer token. The provider answers
   `ProviderHello`, which states the account's user URI, the provider's
   limits and its keepalive pair.
2. The client sends requests. Each has an `id` and gets one `Ack` or one
   `Error` with that `id`. Requests that go to a hub are answered when
   the hub answers, while other traffic continues.
3. The client sends `Subscribe` once. The provider replays the stored
   messages after the client's saved position as `Deliver`s, answers the
   `Subscribe`, and from then on sends each newly stored message as a
   `Deliver`, followed by a `Position` the client saves. `Changed` tells
   the client that its Chats, KeyPackages, Clients or Consent records
   changed. A `Barrier` is answered once every message stored before it
   has been sent.
4. Both ends probe a quiet connection with WebSocket Pings.

### 1.3. Status and History

The stream first served as a second binding of the operations of
draft-atwood-jmap-chat-mimi-00's provider capability, beside JMAP, so
that writing each operation without JMAP's conventions would expose
gaps in that draft. Decision mimid-1wgh.177 made it the only
agent-provider protocol. This rewrite states each operation in full,
taking over what that draft said normatively, so that the stream no
longer depends on it. Appendix C keeps the design history and the
reasoning of the earlier decisions.

The session and framing layer is adapted from Mark Atwood's Agora
specification (Appendix C.3), which is all rights reserved by Mark;
this document reuses it with his permission.

## 2. Conventions and Terminology

### 2.1. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in
BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all
capitals, as shown here.

### 2.2. Terms

Terms from RFC 9420 (MLS client, group, epoch, KeyPackage, Commit,
Welcome, GroupInfo, external Commit), draft-ietf-mimi-protocol-07 (hub,
follower, room, room ID, user URI, participant list, FanoutMessage,
UpdateRequest, KeyMaterialRequest, GroupInfoRequest, AbuseReport,
ConsentScope) and draft-ietf-mls-extensions-11 are used as defined
there. In addition:

client:
: The party that opens the connection: an MLS client acting for one
  user. In mimid, the agent.

provider:
: The MIMI provider that serves the endpoint: it holds the user's
  account, is the hub of the rooms created through it, and follows
  rooms hosted by other providers.

account:
: The provider's record of one user, which the bearer token names. Its
  user URI is `userUri` (Section 4.2).

Chat:
: The provider's record, per account, of one room the account's user
  is or was in (Section 8.1). Named by `chatId`.

stored message:
: One FanoutMessage the provider stored in a Chat (Section 6.1). Named
  by its Chat's `chatId` and its `messageId`, which is unique within
  that Chat only (Section 6.1 rule 7).

position:
: An opaque string the provider gives the client, naming how far the
  client has received the account's stored messages (Section 6.4).

Client record:
: The provider's record of one signature key bound to the account, that
  is, one of the user's MLS clients (Section 10).

exact octets:
: The bytes of an MLS or MIMI structure in the TLS presentation
  language encoding of RFC 9420 and draft-ietf-mimi-protocol-07, as
  their sender encoded them. For a structure that is a variable-size
  vector, such as a KeyPackageRef or a ProposalRef (`opaque
  HashReference<V>`, RFC 9420 §5.2), they begin with the vector's
  length prefix (RFC 9420 §2.1.2).

### 2.3. Notation

Messages are described in CDDL (RFC 8610); Section 14 collects it.
Examples use CBOR diagnostic notation (RFC 8949 §8) and, where given,
hexadecimal of the exact frame. Times are milliseconds since the UNIX
epoch, as draft-ietf-mimi-protocol-07 has them (`accepted_timestamp`,
FanoutMessage `timestamp`); durations are seconds.

Every name, value and path in this document that no RFC or MIMI draft
defines is mimid's own. The decision beads under epic mimid-1wgh that
chose them are cited as "decision mimid-1wgh.N", and a choice made
without any spec text behind it is marked INVENTED, NOT FROM SPEC.

## 3. Transport

### 3.1. Endpoint

The endpoint is a WebSocket (RFC 6455) at the path `/mimid/live` of the
provider's base URL (INVENTED, NOT FROM SPEC; decision mimid-1wgh.77).
A client configured with the provider's base URL forms the endpoint
URL by replacing the scheme `https` with `wss`, or `http` with `ws`,
and appending the path. For example, `https://a.example` gives
`wss://a.example/mimid/live`.

- A client SHOULD use `wss`. The bearer token travels in the first
  frame (Section 4.4), so a plain `ws` connection exposes it to anyone
  on the path.
- No WebSocket subprotocol is negotiated; the client sends no
  `Sec-WebSocket-Protocol`.
- The stream version (Section 3.4) is independent of the path: a later
  version uses the same endpoint.

### 3.2. Framing

- Each message is one binary WebSocket message, containing one CBOR
  data item and nothing else. There is no length prefix.
- A text WebSocket message is a protocol error. The provider answers it
  with a connection-level `Error` with code `badMessage` (Section 5.3)
  and closes the connection. A client that receives one closes the
  connection.
- WebSocket Ping and Pong frames carry no message. They are the
  keepalive (Section 13).

### 3.3. Encoding

Each message is a CBOR map whose keys are text strings. Both ends decode
strictly (decision mimid-1wgh.76). A receiver MUST reject a frame that:

- is not exactly one CBOR data item: truncated, or followed by further
  bytes;
- contains an indefinite-length item (RFC 8949 §3.2.2, §3.2.3);
- encodes an integer, a length or a count in a longer form than needed
  (RFC 8949 §4.2.1);
- contains a map with two keys whose encodings are equal;
- contains a map key that is not a text string, in any map of the
  frame, members the receiver does not know included (bead
  mimid-1wgh.177.1.25);
- contains a text string that is not valid UTF-8;
- contains a float, a tag, `undefined`, or any simple value other than
  `false`, `true` and `null`. These are refused even inside members the
  receiver does not know, so a later version cannot add one without a
  new version number;
- nests arrays and maps more than 16 deep (`MAX_DEPTH`).

A receiver MAY also reject a frame holding more data items, counting
every array element, map key and map value, than it is willing to
decode; it SHOULD count them as it reads, so it refuses such a frame
before building it. mimid's limit is in Appendix B.

Map keys may come in any order on input. A sender SHOULD write the core
deterministic encoding of RFC 8949 §4.2.1: shortest forms, and the keys
of each map sorted by their encoded bytes. mimid always does, so a value
has one encoding.

MLS and MIMI structures travel as byte strings holding their exact
octets (Section 2.2). Neither end re-encodes them, because clients sign
some of them and verify signatures over others.

### 3.4. Common Members

Every message has:

`v` (uint):
: The stream version. In version 2 it is 2 in every message except the
  two hellos, which are always 1 (Section 4).

`t` (tstr):
: The message type, for example `"Subscribe"` or `"Deliver"`.

Rules for receivers:

- A member the receiver does not know MUST be ignored. Members are never
  removed or reinterpreted within a version, so a sender may add a
  member that older receivers skip. mimid's codec keeps unknown members
  and writes them back unchanged, at every level of nesting.
- A message whose `v` the receiver does not speak is discarded. The
  provider answers such a message with a connection-level `Error`
  `badMessage` and keeps the connection; the client MAY close the
  connection, and mimid's agent does.
- A request whose `t` the provider does not know is answered with an
  `Error` `badMessage` carrying the request's `id`, and the connection
  stays open.
- A provider message whose `t` the client does not know is ignored.
  This lets a later version add notices.

### 3.5. Size Limits

The provider states three limits in its `ProviderHello` (Section 4.2;
decision mimid-1wgh.78):

`maxMessageBytes`:
: No frame, in either direction, is larger than this. A provider MUST
  choose it large enough for an `Upload` of the largest blob it stores
  and a `FetchAsset` answer of the largest asset it returns, and for
  the largest stored message in a `Deliver`.

`maxRequestBytes`:
: No client request other than `Upload` is larger than this.

`maxMlsObjectSize` (optional):
: The largest MLS or MIMI structure the provider accepts in any request
  field. A client that would send a larger one MAY choose a ratchet tree
  option (draft-ietf-mls-ratchet-tree-options-02) that keeps the tree
  out of the message.

The provider MUST answer a frame larger than `maxMessageBytes`, and a
request other than `Upload` larger than `maxRequestBytes`, with a
connection-level `Error` `tooLarge`, and close the connection. It MAY
refuse the same way, before decoding it, a `ClientHello` larger than it
is willing to decode before authentication, and may do so as soon as a
WebSocket frame header announces it, before reading its payload. A client SHOULD keep its
hello to a few KiB (bead mimid-hehk.277). A
structure over `maxMlsObjectSize` inside a request of acceptable size is
refused by that request alone: `invalidArguments` for a room operation,
and `tooLarge` naming `keyPackage` in `properties` for a KeyPackage
(Section 9.1).

mimid's values are in Appendix B.

## 4. Session

### 4.1. ClientHello

The first message of a connection is the client's `ClientHello`:

`v` (uint):
: 1.

`t` (tstr):
: `"ClientHello"`.

`versions` ([+ uint]):
: The stream versions the client speaks. MUST NOT be empty.

`token` (tstr):
: The bearer token that authenticates the client as an account
  (Section 4.4).

`minIntervalSeconds`, `maxIdleSeconds` (uint, optional):
: The keepalive pair the client answers as a responder (Section 13).
  Both or neither.

### 4.2. ProviderHello

The provider's answer to an acceptable `ClientHello`:

`v` (uint):
: 1.

`t` (tstr):
: `"ProviderHello"`.

`version` (uint):
: The negotiated version: the highest version both ends speak. Every
  later message of the connection uses it as `v`.

`userUri` (tstr):
: The account's MIMI user URI. The provider uses it as `requestingUser`
  and `sendingUri` on the account's behalf (draft-ietf-mimi-protocol-07
  §5.2, §5.4), and it is the credential identity every KeyPackage of the
  account carries (Section 9.1).

`roomIdPrefix` (tstr):
: The prefix of every room ID the provider accepts in `CreateRoom`
  (Section 8.4), for example `"mimi://a.example/r/"`.

`hubSender` (bstr):
: The exact octets of the ExternalSender (RFC 9420 §12.1.8.1) with which
  the provider signs as the hub of the rooms it hosts.

`cipherSuites` ([* uint]):
: The MLS cipher suites (RFC 9420 §17.1) the provider accepts in
  KeyPackages and new rooms. A provider MUST list at least one.

`credentialTypes` ([* uint16], optional):
: The MLS credential types (RFC 9420 §17.5) the provider accepts in a
  KeyPackage's leaf (Section 9.1). A client that holds a credential
  whose type is not listed knows not to offer it, rather than learning
  so from a refused `PublishKeyPackage`. When absent, a client learns
  which types the provider accepts only by offering one. The provider
  authorizes a KeyPackage by the credential's identity in either case
  (Section 9.1). A value above 65535 is not a credential type, and a
  hello that carries one is malformed.

`maxKeyPackages` (uint):
: The most KeyPackages, last-resort ones included, the provider stores
  for the account.

`maxKeyPackageLifetime` (uint, optional):
: The longest leaf node lifetime (RFC 9420 §7.2), from `not_before` to
  `not_after`, in seconds, the provider accepts in a KeyPackage. Absent
  if it states no limit.

`maxClients` (uint, optional):
: The most signature keys the provider binds to the account (Section
  10), that is, the number of the user's clients. Absent if it states no
  limit.

`maxMessageBytes`, `maxRequestBytes` (uint), `maxMlsObjectSize` (uint, optional):
: Section 3.5.

`storesAssets` (bool):
: Whether `Upload` works (Section 12.1).

`assetLifetime` (uint, optional):
: The number of seconds after its upload that a blob stays available at
  its URL. Present only when `storesAssets` is true; absent if the
  provider states no limit.

`messageRetention` (uint, optional):
: The number of seconds the provider keeps a stored message (Section
  6.6). Absent if it states no limit.

`fetchesAssets` (bool):
: Whether `FetchAsset` works (Section 12.2).

`acceptedRooms` (bool):
: Whether `SetChatAccepted` works (Section 8.3).

`minIntervalSeconds`, `maxIdleSeconds` (uint, optional):
: The keepalive pair the provider answers as a responder (Section 13).
  Both or neither.

### 4.3. The Hello Exchange

- Neither end sends any other message before the hello exchange ends.
- The hellos keep the form of version 1 in every version, `v` included,
  so that any two versions can negotiate. A member a later version adds
  to a hello is optional.
- The provider MUST close a connection whose `ClientHello` has not
  arrived within 10 seconds of the upgrade, after a connection-level
  `Error` `badMessage` (INVENTED, NOT FROM SPEC; decision
  mimid-1wgh.73). The deadline covers the whole exchange: Pings do not
  extend it.
- The provider refuses a `ClientHello` with a connection-level `Error`
  and closes the connection, checking in this order:
  1. larger than it accepts (Section 3.5): `tooLarge`;
  2. a `ClientHello` that is otherwise well formed but whose keepalive
     pair breaks the rules of Section 13.1: `badKeepalive`;
  3. anything else that is not a well-formed `ClientHello` of version
     1 (another message, a frame that does not decode, or a
     `ClientHello` with an empty `versions`): `badMessage`. An empty
     `versions` breaks Section 4.1, so the hello is not well formed and
     neither rule 2 nor rule 4 applies to it, whatever its keepalive
     pair (bead mimid-1wgh.177.1.25);
  4. no version in `versions` that the provider speaks:
     `unsupportedVersion`;
  5. a token that does not authenticate an account: `unauthorized`
     (Section 4.4); a failure of the provider's own while checking it:
     `serverFail`.
- A client that receives an `Error` instead of a `ProviderHello`, or a
  `ProviderHello` whose `version` is not one it listed, or whose
  keepalive pair breaks the rules of Section 13.1, fails the connection.
- A second `ClientHello` on a connection is answered with a
  connection-level `Error` `badMessage`, and the provider closes the
  connection. A client ignores a second `ProviderHello`.

### 4.4. Authentication

The `ClientHello` carries the bearer token (decision mimid-1wgh.73).
The provider checks it exactly as it checks the same token anywhere
else it accepts one, so that there is one check per boundary (AGENTS.md
"Security invariants"). The check names the account; the connection
then acts for that account only.

- Every refusal looks the same: `unauthorized`, with no detail that
  tells a missing account from a revoked or malformed token.
- The provider MUST check the token again before it handles each
  request and before each run of `Deliver`s (Section 6.3). If the check
  fails, or names another account, it sends a connection-level `Error`
  `unauthorized` and closes the connection.
- When the token is revoked, the provider MUST close every connection
  it authenticated in the same way at once, without waiting for the
  next request.

The token is sent once per connection, in the clear inside TLS. Binding
it to the TLS connection is left for later (Appendix D).

### 4.5. Closing

Either end may close the connection at any time with a WebSocket Close.

- A connection-level `Error` (Section 5.3) concerns the whole
  connection. The provider MAY close the connection after sending one.
  mimid's provider does, except after a `badMessage` for a frame that
  breaks Section 3.3, has no uint `id`, or has a `v` it does not speak
  (Sections 3.4, 5.1). A client that receives a connection-level
  `Error` closes the connection.
- Requests outstanding when a connection ends are not answered. Their
  effect at the provider, or at a hub, is unknown to the client; it may
  send the same request again on a new connection (Section 5.7).
- A provider that shuts down closes its connections without an
  `Error`.
- The provider keeps no subscription across connections: a client that
  reconnects sends `Subscribe` again (Section 6.5).

### 4.6. Several Connections

A client MAY open more than one connection for the same account at the
same time, with the same token. Each is a session of its own: it has
its own hello (Section 4.3), authentication (Section 4.4), request
`id`s and limit on outstanding requests (Section 5.1), and keepalive
(Section 13). A provider MUST accept such a connection and answer it
as it answers any other.

A provider MAY cap the number of connections one account holds at
once, so that one account (a stolen token used from many networks, a
client that leaks connections) cannot raise every other account's cost
or the provider's memory. A provider that does MUST take the new
connection and close the account's oldest one, never refuse the new
hello: a device that reconnects from a new network must not be locked
out by its own connection on the old one, which the keepalive (Section
13) has not yet found dead. It closes the oldest with a
connection-level `Error` `rateLimited`, with `retryAfter` and a
`detail` naming the connection cap. A client that receives it SHOULD
wait `retryAfter` before it opens a connection again (Section 5.6).
mimid's agent waits the longer of its usual jittered backoff and
`retryAfter`, with `retryAfter` capped at the maximum backoff, 60 s
(`RETRY_MAX`); after that wait its usual backoff continues. An absent
or zero `retryAfter` leaves the usual backoff unchanged (Appendix B).
mimid caps an account at two connections per client bound to its user
(the subscribed and the bulk connection below), plus one more device's
two, computed at each hello from the clients bound then (Appendix B;
bead mimid-hehk.299).

A connection need not subscribe. One that never sends `Subscribe`
receives no `Deliver`, `Position` or `Changed` (Sections 6.3, 7), and
its requests are answered as on a subscribed connection, except
`Barrier` (Section 6.8). A client may use such a connection for bulk
transfer: an `Ack` is one frame, and an `Upload` or a `FetchAsset`
carries up to `maxMessageBytes`, so on one shared connection a small
answer can wait behind a large one still on its way.

Limits that the provider sets per account (Section 5.6) are shared by
all of the account's connections; opening more does not raise them.

mimid's agent keeps one connection for everything but attachments, on
which it subscribes, and sends `Upload` and `FetchAsset` over a second
one, which it never subscribes (decision mimid-1wgh.184). It opens the
second at its first transfer, opens it again at the next transfer after
it was lost, and closes it once no transfer has used it for 30 seconds
(Appendix B). It keeps at most one such connection.

## 5. Requests and Answers

### 5.1. Requests

Every operation is one request, a map with `v`, `t` (the operation's
name), `id`, and the operation's fields. The operations are:

| `t` | Section | Goes to a hub |
|---|---|---|
| `Subscribe` | 6.2 | no |
| `Barrier` | 6.8 | no |
| `ListChats` | 8.2 | no |
| `SetChatAccepted` | 8.3 | no |
| `CreateRoom` | 8.4 | no (the provider becomes the hub) |
| `Update` | 8.5 | yes |
| `Send` | 8.6 | yes |
| `Unbind` | 8.7 | no |
| `ReportAbuse` | 8.8 | yes |
| `FetchGroupInfo` | 8.9 | yes |
| `PublishKeyPackage` | 9.1 | no |
| `ListKeyPackages` | 9.2 | no |
| `DestroyKeyPackage` | 9.3 | no |
| `FetchKeyMaterial` | 9.5 | yes |
| `ListClients` | 10.1 | no |
| `DestroyClient` | 10.2 | no |
| `ListConsent` | 11.2 | no |
| `GetConsentPolicy` | 11.8 | no |
| `SetConsentPolicy` | 11.8 | no |
| `CreateConsent` | 11.3 | to the other user's provider |
| `UpdateConsent` | 11.4 | to the other user's provider |
| `DestroyConsent` | 11.5 | to the other user's provider |
| `Upload` | 12.1 | no |
| `FetchAsset` | 12.2 | sometimes |

"Goes to a hub" means the provider may need another provider's answer
first. When the provider is itself the room's hub, it answers as hub
without a network round trip.

`id` (uint) names the request. A client MUST NOT reuse the `id` of a
request that is still outstanding, that is, sent and not yet answered.
mimid's agent numbers its requests from 1 on each connection.

A provider answers every request it decodes, `Subscribe` included, with
exactly one `Ack` or exactly one `Error` carrying the request's `id`.
A frame that does not decode is answered in one of two ways, by how far
it fails (bead mimid-1wgh.177.1.25):

- A frame that breaks Section 3.3 gets a connection-level `Error`
  `badMessage`, wherever its `id` is in the map. Such a frame is not one
  data item of the stream's CBOR, so no member of it, `id` included, is
  trusted.
- A frame that passes Section 3.3 but is not a well-formed request (an
  unknown `t`, a member missing or of the wrong type) gets an `Error`
  `badMessage` with its `id` when it has a uint `id`, and a
  connection-level one when it has none. A message whose `v` the
  provider does not speak is the exception: Section 3.4 answers it at
  the connection level, since its other members may mean something else
  in that version.

Either `Error` carries a `detail` saying what is wrong. mimid's provider
keeps the connection open after both (Section 4.5).

At most 16 requests may be outstanding on one connection (INVENTED, NOT
FROM SPEC; decision mimid-1wgh.78). `Subscribe` and `Barrier` do not
count. The
provider answers a request beyond the limit with `Error` `rateLimited`
without `retryAfter`, since the wait depends on the other requests.

Answers need not come in the order of the requests: each request runs
on its own, so a slow hub holds up nothing else (decision
mimid-1wgh.74). An answer may come before or after `Deliver`s, and a
`Deliver` of a message the client sent may come before or after the
`Ack` of its `Send` (Section 6.7).

### 5.2. Ack

`Ack` says the request was done, and carries what it returned:

`v`, `t` (`"Ack"`), `id`:
: As for every answer; `id` is the request's.

The other members depend on the request's type, given in each
operation's section. The `Ack` carries no member that names the
request's type: the client knows it from the `id`, and decodes the
`Ack` by it. An `Ack` whose `id` names no outstanding request is a
protocol error; the client MAY close the connection, and mimid's agent
does.

### 5.3. Error

`Error` says a request was not done, or concerns the whole connection:

`v`, `t` (`"Error"`):
: As for every message.

`id` (uint, optional):
: The request's `id`. Absent for an error about the connection.

`code` (tstr):
: Why (Section 5.4).

`detail` (tstr, optional):
: Diagnostic text for logs: which check failed. Not for display to a
  user.

`currentEpoch` (uint, optional):
: With `epochTooOld` and `wrongEpoch`: the hub's current epoch.

`invalidProposals` ([* bstr], optional):
: With `invalidProposal`: the exact octets of the ProposalRef of each
  invalid proposal.

`errorDescription` (tstr, optional):
: With a refused `Update`: the hub's `errorDescription`, when not empty.

`status` (uint, optional):
: With `refused`: the HTTP status of the hub's answer.

`properties` ([* tstr], optional):
: With `invalidProperties`: the fields at fault.

`existingId` (tstr, optional):
: With `alreadyExists`: the id of the record that already exists.

`retryAfter` (uint, optional):
: With `rateLimited`: the number of seconds after which the provider
  expects the request can succeed.

### 5.4. Error Codes

Codes are camelCase (decision mimid-1wgh.79). A code with the meaning
of a code of RFC 8620 has that code's name, and a hub's refusal has the
name draft-ietf-mimi-protocol-07 gives it. The list is not closed: a
client treats a code it does not know as a failure of the request, or,
without `id`, of the connection.

The stream's own codes (INVENTED, NOT FROM SPEC):

| Code | Meaning |
|---|---|
| `badMessage` | The frame is not a message of this version, or not one allowed here (Sections 3, 4.3, 6.2) |
| `badKeepalive` | The hello's keepalive pair breaks the rules of Section 13.1 |
| `unsupportedVersion` | The ends share no version |
| `unauthorized` | The token does not authenticate an account, or no longer does |
| `cannotResume` | The provider cannot resume from the position given (Section 6.5) |
| `tooLarge` | A frame over a limit of Section 3.5, without `id`; or, with `id`, a KeyPackage over `maxMlsObjectSize` (Section 9.1), a blob over the provider's limit (Section 12.1), or a room's GroupInfo and ratchet tree too large for the hub to send (Section 8.9) |
| `rateLimited` | Too many outstanding requests, or an account limit (Section 5.6); without `id`, the account's oldest connection closed for a newer one past the account's connection cap (Section 4.6) |
| `serverFail` | The provider failed. The request may have had an effect. |

Codes named after RFC 8620 and the provider's checks:

| Code | Meaning |
|---|---|
| `invalidArguments` | A field is malformed, or names something the account cannot use |
| `invalidProperties` | A record's field is invalid; `properties` names it |
| `forbidden` | The operation is not allowed for this account |
| `notFound` | The record or asset named does not exist |
| `overQuota` | A limit of the account is reached |
| `alreadyExists` | A record with this scope exists; `existingId` names it |
| `serverUnavailable` | Another provider, or the hub, could not be reached or failed |
| `consentNotSent` | The other user's provider did not take a consent entry (Section 11.6) |

A hub's refusal, by its draft-ietf-mimi-protocol-07 name:

| Code | Refuses | Extra members |
|---|---|---|
| `notAllowed` | `Send`, `Update`, `ReportAbuse` | `errorDescription` for `Update` |
| `epochTooOld` | `Send` | `currentEpoch` |
| `wrongEpoch` | `Update` | `currentEpoch`, `errorDescription` |
| `invalidProposal` | `Update` | `invalidProposals`, `errorDescription` |
| `unverifiedMessage` | `ReportAbuse` | none |
| `refused` | `ReportAbuse` | `status` |

### 5.5. Requests That Reach a Hub

A request that goes to a hub is answered once the hub answers (decision
mimid-1wgh.74). The provider holds the request meanwhile and goes on
serving the connection. A hub's refusal is an `Error` whose code names
the refusal (Section 5.4), not an `Ack` carrying a response code: an
`Ack` always means the hub accepted. Two exceptions carry the hub's
answer whole, because the client must verify or decrypt it:

- `FetchGroupInfo` (Section 8.9) answers with an `Ack` whose `status`
  may be a refusal;
- `FetchKeyMaterial` (Section 9.5) answers with an `Ack` holding the
  whole KeyMaterialResponse, whose `userStatus` may be a refusal.

A hub or other provider that cannot be reached, or answers with a
server error, makes the request `serverUnavailable`.

### 5.6. Rate Limits

A provider MAY limit how often an account makes a request. It answers a
request over its limit with `Error` `rateLimited`, and SHOULD include
`retryAfter`. A client that receives `rateLimited` waits before it sends
the request again: at least `retryAfter` seconds when present. mimid's
agent waits a delay drawn from `[c / 2, c]`, where `c` is 1 second
doubled with each `rateLimited` in a row, or `retryAfter` if that is
longer; it gives up at once if `retryAfter` is over 30, and gives up
after three waits. A request from its outbox that it gave up on so is
not sent again before `retryAfter` has passed: the agent holds back that
room's outbox entries until then, while other rooms go on (bead
mimid-xqh1; agent-frontends.md §3 step 10).

mimid limits `FetchKeyMaterial` per account, as Section 15 asks, and the
number of uploads one account runs at once (Appendix B). Both limits
are per account, not per connection: the devices of one user share
them, so one device's uploads can make another's wait, and a user does
not raise the limit by opening more connections (decision
mimid-1wgh.179). The limit on requests outstanding (Section 5.1) is
per connection.

### 5.7. Retrying

A client that sent a request and got no answer, because the connection
ended or the request timed out, may send it again on a new connection.

- `Send` and `Update`: the provider SHOULD answer a `message` or
  `request` byte-identical to one the hub already accepted for the
  same account and room with the earlier answer, without submitting it
  again (Sections 8.5, 8.6). mimid does, from a record of the requests
  the hub accepted.
- `FetchKeyMaterial` hands out KeyPackages each time it succeeds, so a
  client SHOULD fetch key material only when it is ready to commit, and
  reuse what it fetched when it retries the same Commit.
- The other requests are safe to repeat, or fail visibly
  (`alreadyExists`, `notFound`) when repeated.

mimid's agent times out an ordinary request, and the hello, after 30
seconds. An `Upload` gets 30 seconds plus one second per whole 64 KiB of
its request frame, so one under 64 KiB keeps the 30 seconds. A
`FetchAsset` gets the same for the largest answer frame, because its
request names no size for the answer. At `maxMessageBytes` either
deadline is 287 seconds (bead mimid-hehk.287). A `Subscribe` times out
after 30 seconds with no `Deliver`, since its `Ack` comes only after the
whole replay (Section 6.2). It drops a late `Ack` or `Error` of a
request whose frame it had written by the timeout without closing the
connection, and still takes a late `Subscribe` `Ack`'s position after
the replay it covers (bead mimid-hehk.138). A request whose frame the
writer had not written by the timeout ends the connection instead: the
write is stuck, and keeping the connection would fail one request after
another until the write's own deadline (bead mimid-hehk.147).

## 6. Receiving Messages

### 6.1. Storing FanoutMessages

The provider stores, for each account, the FanoutMessages
(draft-ietf-mimi-protocol-07 §5.5) of the rooms the account's user is
in. This section states what it stores and where; Sections 6.2 to 6.5
how the client receives it.

1. **Which Chats.** The provider stores each FanoutMessage it receives
   or originates for a room, in the order received, in every Chat of a
   local account bound to that room (Section 8.1).
2. **Welcomes.** A FanoutMessage carrying a Welcome is stored only for
   the account that owns a KeyPackageRef named in the Welcome (Section
   9.4). If that account has no Chat bound to the room, the provider
   first binds the account's unbound Chat for the room again or, if it
   has none, creates a Chat bound to the room. All of the account's
   clients receive the Welcome; each can open only the part encrypted to
   its own KeyPackage.
3. **Removals.** A FanoutMessage carrying a Commit that removes the
   account's clients is stored like any other, so that those clients
   learn of their removal.
4. **Own messages.** The hub does not forward a provider's own
   submission back to it (draft-ietf-mimi-protocol-07 §5.5). So when the
   hub accepts a `Send` or an `Update`, the provider MUST itself store,
   in every Chat of a local account bound to the room, the FanoutMessage
   the hub would have sent (Sections 8.5, 8.6; decision mimid-1wgh.7.30).
   This is how the user's other clients, and the room's other local
   users, receive it. Only the copy in the sending account's own Chat,
   which the `Ack`'s `messageIds` name, is stored by the time of the
   `Ack`. The copies for other local accounts, and a Welcome for a local
   invitee (rule 2), may be stored after it; they reach those accounts
   through their subscriptions like any other stored message (bead
   mimid-1wgh.177.1.26). Neither a client nor a test can rely on
   another account holding its copy when the `Ack` arrives.
5. **Only from the hub.** A room's hub is the provider named by the
   authority of its room ID. The provider MUST NOT store a FanoutMessage
   for a room unless the MIMI transport authenticated its sender as that
   room's hub. Without this check, another provider with participants in
   the room could inject Commits and Welcomes for a room it does not
   host.
6. **No duplicates.** The provider MUST NOT store a FanoutMessage
   byte-identical to one already stored for the room, so a repeated
   `/notify` yields one stored message. It MUST NOT store a
   FanoutMessage whose `message` is byte-identical to the `message` of
   one already stored for the room: a hub may return the provider's own
   message, for example after failover, and rule 4 already stored it.
   mimid applies both rules per room rather than per Chat, which is the
   same thing for the stream (decision mimid-1wgh.12.24).
7. **Order.** Within a Chat, the provider assigns `messageId`s so that
   comparing two of them as byte strings gives the order in which they
   were stored. A `messageId` is unique within its Chat only: two Chats
   may hold stored messages with the same `messageId`, so a client names
   a stored message by the pair of `chatId` and `messageId` (bead
   mimid-1wgh.177.1.26). mimid's `messageId`s are unique across the
   provider, which satisfies this. A client processes a room's handshake messages in that
   order. Stored messages are kept in arrival order, not reordered by
   the hub's `timestamp` (decision mimid-1wgh.7.17); a client copes with
   a Commit or message that arrives before an earlier epoch's Commit,
   which rule 4 can cause.

A Chat that is created or bound again holds the messages stored for its
room from then on. A provider MAY also place in it messages it stored
for the room earlier, for example those stored while the hub was still
answering the request that bound it. mimid does: a new membership makes
the room's messages since the membership began visible, and that can
include messages stored before the client's last position. This is why
a position is not a point in the sequence of stored messages (Section
6.4).

A stored message is never changed. It is removed only by the retention
of Section 6.6.

### 6.2. Subscribe

`Subscribe` starts the flow of stored messages on the connection.

Request fields:

`since` (tstr, optional):
: A position the provider gave the client earlier (Section 6.4). Absent
  for every stored message, or, with `fromNow`, for none.

`after` ({* tstr => tstr}, optional):
: Only without `since`. Per Chat, a `chatId` mapped to the `messageId`
  of the last stored message the client handled in that Chat. An empty
  map is the same as none.

`fromNow` (bool, optional, default false):
: Only without `since` and `after`. When true, nothing is replayed: the
  subscription starts at the account's current position. A client with
  no saved position uses it when no stored message of the account can be
  for it, as for a new client whose signature key nothing names yet,
  which would otherwise be replayed the account's whole store (bead
  mimid-1wgh.177.1.38, INVENTED, NOT FROM SPEC). mimid's agent sends it
  on its first receive when it has no saved position, has published no
  KeyPackage and is in no room.

The provider:

1. answers a second `Subscribe` on the same connection, one with both
   `since` and `after`, and one with `fromNow` true and `since` or
   `after` (an empty `after` included), with `Error` `badMessage`;
2. with `since`, sends a `Deliver` for each stored message that became
   visible to the account after that position, in the order it stored
   them, or answers `Error` `cannotResume` (Section 6.5);
3. with neither `since` nor `fromNow` true, sends a `Deliver` for each
   stored message of the account, in the order it stored them; in a
   Chat named in `after`, only those whose `messageId` sorts after the
   one given (Section 6.1 rule 7). A `chatId` in `after` that names no
   Chat of the account is ignored, and so is a `messageId` that names
   no stored message: the comparison is by value;
4. with `fromNow` true, sends no `Deliver`;
5. then answers the `Subscribe` with an `Ack` whose `state` is the
   position that covers every `Deliver` before it, and, with `fromNow`
   true, every message stored before the provider received the
   request. Every message stored after that position is delivered as
   Section 6.3 says.

From then on the connection is subscribed (Section 6.3). A
`Subscribe` answered with an `Error` leaves the connection
unsubscribed.

The provider sends nothing during the replay that says how far it has
got. A replay to a long-offline client, or of everything after
`cannotResume`, may take minutes, and a client that times the
`Subscribe` out in total, then subscribes again from the same position,
never catches up. mimid's agent times it out only once 30 seconds pass
with no `Deliver` (Appendix B; bead mimid-hehk.138).

`Ack` fields:

`state` (tstr):
: The position after the replay; with `fromNow`, the account's current
  position.

Errors: `badMessage`, `cannotResume`, `serverFail`.

### 6.3. Deliver

While subscribed, each time stored messages may have become visible to
the account, the provider computes, from the last position it sent on
the connection, the stored messages that became visible since, sends a
`Deliver` for each, in the order it stored them, and then sends a
`Position` (Section 6.4) if the position moved. It computes this from
the store, not from what it buffered, so nothing stored while the
connection was busy is lost.

`Deliver` fields:

`messageId` (tstr):
: The stored message's id (Section 6.1 rule 7).

`chatId` (tstr):
: The Chat it is stored in.

`fanout` (bstr):
: The exact octets of the FanoutMessage, as stored. Its last field
  depends on the MLSMessage's wire format and, for a PublicMessage, its
  content type: `frank` for a PrivateMessage, `ratchetTreeOption` for a
  Welcome, `moreProposals` for a proposal, and `externalProposals` for a
  Commit (draft-ietf-mimi-protocol-07 §5.5).

A `Deliver` has no `id`. It names no room: the Chat and the
FanoutMessage do. A Welcome arrives as a `Deliver` like any other
stored message.

A subscribed connection is not cut off when messages are deleted
(Section 6.6): its following passes over the deleted messages, which it
already delivered, and sends only new ones.

### 6.4. Position

`Position` fields:

`state` (tstr):
: The position that covers every `Deliver` sent before it on the
  connection.

A position is opaque to the client. The client stores it and gives it
back in `Subscribe` `since`; it compares positions only for equality.
The provider sends a `Position`, or the `Subscribe` `Ack`, only with a
position from which it can resume. A `Deliver` carries no position of
its own: because a new membership can reveal messages stored before an
earlier position (Section 6.1), there need not be a single position
after each `Deliver` (decision mimid-1wgh.75).

How a provider builds positions is its own affair. mimid's position is
the account's message state `s.m.g`: `s` the highest sequence number of
the provider's log the account may see, `m` the account's highest
membership number, and `g` the number of stored messages ever deleted
from the account's rooms, each in decimal. The changes from a position
are the messages visible above `s`, plus every visible message of a
membership above `m`. A position from before a deletion has another
`g` and cannot be resumed from.

### 6.5. Resuming

A client that reconnects sends `Subscribe` with `since` set to the last
position it saved. The provider answers `Error` `cannotResume` when it
cannot list the changes from that position:

- the position does not parse, or names a state the provider never
  gave (ahead of the account's current state);
- stored messages of the account's rooms were deleted since it was
  given (Section 6.6).

After `cannotResume` the client subscribes again, on the same
connection or a new one (mimid's agent opens a new one), without
`since` and with `after` naming, per Chat, the last stored
message it handled. The provider then replays every stored message of
the Chats not named, and in each named Chat only the later ones.

If, while a connection is subscribed, the provider finds it cannot
compute the changes from the last position it sent on it, which means
its store went back, it sends a connection-level `Error` `cannotResume`
and closes the connection.

### 6.6. Retention and Deletion

A provider MAY delete a stored message `messageRetention` seconds after
storing it (decision mimid-1wgh.82), and an operator may delete stored
messages by hand (decision mimid-1wgh.83). Every position given before a
deletion then gets `cannotResume` (Section 6.5).

A client that has not received a Chat's messages for longer than
`messageRetention` may have missed some, handshake messages among them,
and then cannot follow the room's MLS group. It MAY rejoin the room by
external Commit (`FetchGroupInfo`, then `Update`); the application
messages it missed are lost to it. mimid's agent finds such a gap by the
epoch of the next message it receives.

### 6.7. Client Processing

The client SHOULD keep, besides its last position, the `chatId` and
`messageId` of each `Deliver` it handled since that position, and clear
them when it saves a new position. It keeps the pair, not the
`messageId` alone, because a `messageId` is unique only within its Chat
(Section 6.1 rule 7). After a crash or reconnect it subscribes from the
saved position, receives again the `Deliver`s after it, and skips those
it already handled. Without that list it would handle them twice,
because positions are sparse.

The client's own messages come back as `Deliver`s (Section 6.1 rule
4). It recognises them by the `messageIds` of the `Send` or `Update`
`Ack`, paired with the Chat bound to the request's `room`. A client that lost the `Ack` recognises them by comparing the
MLSMessage octets in the FanoutMessage with the ones it sent. On an
accepted `Update` the client merges its own Commit and does not process
the stored copy.

A `Deliver` carrying a Welcome whose RatchetTreeOption is
`distributionService` (draft-ietf-mls-ratchet-tree-options-02) does not
carry the tree. The client gets it with `FetchGroupInfo`, which returns
the tree of the group's current epoch. A client that cannot get the
tree for the Welcome's epoch, because a later Commit was accepted, MAY
join by external Commit instead. A client joined by a Welcome takes the
room ID from its Chat (Section 8.1); if the group carries room metadata
(draft-ietf-mimi-protocol-07 §7.6), it MAY check that its `room_uri`
equals that room ID.

### 6.8. Barrier

`Barrier` lets a subscribed client learn that it has received every
message stored up to a point. Without it, only the `Ack` of a
`Subscribe` is such a point, and a connection takes one `Subscribe`
(decision mimid-1wgh.183, INVENTED, NOT FROM SPEC).

No request fields.

A provider MUST implement `Barrier`; a client MAY send it. On a
subscribed connection the provider:

1. runs its delivery step (Section 6.3) at once, so that every stored
   message that became visible to the account before the provider
   received the request is covered;
2. sends the `Deliver`s that step finds and, if the position moved, the
   `Position`, as Section 6.3 says, and any `Changed` of that pass
   (Section 7);
3. then answers the `Barrier` with its `Ack`.

So every `Deliver` of a message stored before the request, and the
`Position` that covers it, precede the `Ack` on the connection. A client
that has handled the frames before the `Ack` has handled every such
message. Messages stored after the request may come before the `Ack`
or after it.

A `Barrier` on a connection with no subscription is refused with
`invalidArguments`, and changes nothing. Like `Subscribe`, it does not
count toward the requests outstanding (Section 5.1).

`Ack`: no fields.

Errors: `invalidArguments`. A delivery step that fails concerns the
subscription, not the request: the provider answers it as it would
outside a `Barrier`, with a connection-level `Error` (`cannotResume` as
Section 6.5 says, or `serverFail`), and mimid's provider then closes the
connection.

## 7. Notices

`Changed` tells the client that some of its records other than stored
messages changed, so that it lists them again.

`Changed` fields:

`types` ([+ tstr]):
: The kinds of record whose state moved: `"Chat"` (Section 8.2),
  `"KeyPackage"` (Section 9.2), `"Client"` (Section 10.1), `"Consent"`
  (Section 11.2). A client ignores a name it does not know.

The provider sends `Changed` only on a subscribed connection. It takes
the states of the four kinds when it answers the `Subscribe`, and each
time it looks for new stored messages (Section 6.3) it compares them
again and names the kinds that moved, after any `Deliver`s and
`Position` of that pass. A `Changed` carries no records and no states:
the client lists the kinds named.

Among the changes that move a kind's state:

- Chat: a Chat created, bound or unbound; its accepted record set
  (Section 8.3); the room's name, for a room the provider hosts.
- KeyPackage: a KeyPackage published, destroyed, replaced, expired
  (Section 9.2), or handed out to a key material request (Section 9.4),
  so the client can replenish its KeyPackages.
- Client: a signature key bound or unbound.
- Consent: a record created, changed or destroyed, including by a
  request or decision from another provider (Section 11.7).

Stored messages need no notice: they arrive as `Deliver`s.

## 8. Rooms and Chats

### 8.1. Chats

The provider keeps one Chat per account and room the account's user is
or was in. A Chat has:

`chatId` (tstr):
: Its id, assigned by the provider, unique within the account and never
  reused.

`room` (tstr):
: The MIMI room ID.

`bound` (bool):
: Whether the Chat is bound to its room: whether the provider stores the
  room's FanoutMessages in it.

`accepted` (bool):
: Whether the user accepted the room (Section 8.3).

A Chat is created bound by `CreateRoom` (Section 8.4), by a Welcome for
the account (Section 6.1 rule 2), or when the hub accepts an external
Commit from an account with no Chat for the room (Section 8.5).

The account leaves the room's MLS group when a Commit removes every
leaf whose credential identity is `userUri`. A provider that is not a
member of the group cannot in general tell which clients a Commit
removes, so the client unbinds the Chat: a client that processes a
Commit removing the last of its account's clients SHOULD then send
`Unbind` (Section 8.7). A provider that can tell from a Commit it stored
that the Commit removed the last of the account's clients MAY unbind the
Chat itself. A user who leaves a room as its last participant has no
member left to commit the Remove, so no Commit ever removes the account;
its client SHOULD send `Unbind` once the hub has accepted its leave. A
client whose leave is proposed but not yet committed while other users
remain does not send `Unbind`: its account is still in the group.

An unbound Chat keeps its room ID and its stored messages. The provider
stores no further FanoutMessage in it, `FetchKeyMaterial` and `Send`
treat it as if the account had no Chat for the room, and `Update`
accepts only an external Commit for it. A later Welcome for the account
binds it again, and so does an external Commit the hub accepts.

The room's participant list, roles and metadata are MLS group state.
The provider does not mirror them into the Chat, and they change only
through `Update`.

### 8.2. ListChats

Lists the account's Chats. No request fields.

`Ack` fields:

`state` (tstr):
: The state of the account's Chats, opaque; it moves as Section 7 says.

`chats` ([* chat]):
: Each Chat, as in Section 8.1: `chatId`, `room`, `bound`, `accepted`.

Errors: `serverFail`.

### 8.3. SetChatAccepted

Records whether the user accepted a room, so that the user's other
clients see it. Works only when `ProviderHello` `acceptedRooms` is true.

Request fields:

`chatId` (tstr):
: The Chat.

`accepted` (bool):
: Whether the user accepted it.

The provider stores the value per Chat, visible only to the account,
and moves the Chat state. It does not interpret it. mimid keeps it as
the Chat's private metadata in the namespace `mimid.reviewcommit.com`
(INVENTED, NOT FROM SPEC; decision mimid-1wgh.63), as
`{"accepted": true}`, and removes the entry for `false`.

`Ack`: no fields.

Errors: `notFound` for a `chatId` the account does not have;
`overQuota` past the provider's limit on per-Chat data; `serverFail`.

### 8.4. CreateRoom

Creates a room with this provider as hub (draft-ietf-mimi-protocol-07
§3.1), and a Chat bound to it. The client first creates the MLS group
with no member other than its own client.

Request fields:

`room` (tstr):
: The room ID the client chose.

`groupInfo` (bstr):
: The exact octets of an MLSMessage (RFC 9420 §6) of wire format
  `mls_group_info` carrying the group's GroupInfo, which MUST NOT
  contain the `ratchet_tree` extension (draft-ietf-mimi-protocol-07
  §5.6).

`ratchetTree` (bstr):
: The exact octets of the group's ratchet tree, a `ratchet_tree` vector
  of `optional<Node>` (RFC 9420 §12.4.3.3).

The provider MUST refuse the request with `invalidArguments` unless all
of the following hold:

1. The GroupInfo signature verifies, and its cipher suite is in
   `cipherSuites`.
2. The ratchet tree matches the tree hash in the GroupInfo's
   GroupContext and contains exactly one leaf, whose credential identity
   is `userUri` and whose signature key is bound to the account (Section
   10).
3. The `external_senders` extension contains exactly one ExternalSender,
   equal to `hubSender`.
4. The participant list (draft-ietf-mimi-protocol-07 §7.5) contains
   exactly one participant, `userUri`.
5. `room` is `roomIdPrefix` followed by the unpadded lowercase base32
   encoding (RFC 4648 §6) of 16 octets, and no room this provider hosts
   has that room ID. If the group carries room metadata
   (draft-ietf-mimi-protocol-07 §7.6), its `room_uri` is `room`,
   byte for byte without normalization; so is the `room_uri` of every
   later `room_metadata` update (decision mimid-1wgh.351 as amended).
6. The group ID is 16 octets and no room this provider hosts uses it.
7. A `franking_agent` component (draft-ietf-mimi-protocol-07 §5.4.1) in
   the group's `app_data_dictionary` extension
   (draft-ietf-mls-extensions-11 §4.6), if present, names `hubSender`'s
   `franking_signature_key` and `credential`, and a `base_room_policy`
   component (draft-ietf-mimi-room-policy-04 §5), if present, parses.
   A provider MAY require either component. mimid requires
   `base_room_policy` unless its operator turns that off, and
   `franking_agent` only when its operator turns that on (decision
   mimid-1wgh.52, which makes both a SHOULD; bead mimid-jf20).
8. If `base_room_policy` has `parent_dependant` set, its `parent_room`
   is a room this provider hosts: draft-ietf-mimi-room-policy-04 §5
   requires a parent-dependent room to be "always hosted on the same Hub
   as the parent room".
9. If `base_room_policy` has `parent_dependant` set, `userUri` is a
   participant of the parent room. §5 keeps a parent-dependent room's
   participants within the parent's, and by condition 4 the creator is
   the room's only participant.

Client guidance:

- The client SHOULD generate the 16 octets of the room ID and of the
  group ID independently from a cryptographically secure random source,
  and SHOULD use a fresh group ID for every MLS group of a room.
- The GroupInfo SHOULD contain the `external_pub` extension (RFC 9420
  §12.4.3.2), so that the hub can answer `FetchGroupInfo`.
- The room SHOULD carry a `roles_list` component
  (draft-ietf-mimi-room-policy-04 §3) that gives the creator a role
  with `canAddParticipant`; without one the hub can authorize no later
  add, and the provider MAY refuse the room.
- The group's `app_components` component (draft-ietf-mls-extensions-11
  §5) names the components with state in the GroupContext, such as
  `franking_agent`, `participant_list`, `roles_list`,
  `base_room_policy`, and `room_metadata` when present. A room whose hub
  franks messages also lists `frank_aad` in both `safe_aad` and
  `app_components`.
- Room metadata is optional. A room that carries it requires every
  member's client to support the `room_metadata` component. A client
  creating a room it will share with users of other providers can leave
  the metadata out, or add it later once it knows every member supports
  it; some clients do not show an invitation to a room without room
  metadata.

The provider MUST refuse the request with `overQuota` if the account's
user is already the only member of as many rooms this provider hosts as
it may be: one for each hosted room it shares with some other user, plus
`SOLO_ROOM_SLACK` (16; INVENTED, NOT FROM SPEC; bead mimid-hehk.302).
Members are the users the group's leaves name; a room the user shares
with anyone never counts against the cap and raises it by one. The count
is taken when the request is handled, so the cap follows the account's
rooms as members join and leave. The slack covers the user's self room
(docs/design/self-room.md) and rooms made and not yet joined by anyone
else; nothing is written for a refused request.

A room the provider hosts is closed automatically (decision
mimid-1wgh.374 as amended 2026-12-12 and 2026-12-13; beads
mimid-hehk.302 and mimid-hehk.335) once it has had no event accepted for
the `messageRetention` interval (Section 4.2) and either its pending
proposals remove every member or its creator is its only member. A
user's self room (its GroupContext carries the self-room marker) is
kept. With no `messageRetention` (unlimited), nothing is closed
automatically. A closed room is answered as a room this provider does
not host. An operator's `close-room` keeps the room's rows, its Chat
included, for inspection; the automatic close instead deletes them (the
room's log, pending proposals, fanout, the users' Chats and stored
Messages, and the accepted-request replay rows) and keeps only a
tombstone for the room ID, so the ID cannot be created again.

On success the provider hosts the room and creates a Chat bound to it,
whatever kind of room it is: a Chat is a room's message container.

The user's other clients join the room by external Commit, as any new
client of a participant does.

`Ack` fields:

`chatId` (tstr):
: The new Chat.

Errors: `invalidArguments`; `overQuota`; `serverFail`.

### 8.5. Update

Submits a proposal or Commit for a room (draft-ietf-mimi-protocol-07
§5.3). Adding a user, removing one, leaving, changing room metadata or
policy, and the external Commit of an external join all use it.

Request fields:

`room` (tstr):
: The room ID. Unless `request` carries an external Commit, the room of
  a Chat of the account bound to it.

`request` (bstr):
: The exact octets of an UpdateRequest (draft-ietf-mimi-protocol-07
  §5.3): the HandshakeBundle with no Protocol octet before it. The
  Welcome and the GroupInfo in it are the bare structures (RFC 9420
  §12.4.3), not MLSMessages, unlike `groupInfo` of `CreateRoom`. A
  client SHOULD send the ratchet tree as `full`
  (draft-ietf-mls-ratchet-tree-options-02), unless `maxMlsObjectSize`
  forces another option.

An external Commit (draft-ietf-mimi-protocol-07 §3.5) joins the
account's user to a room whether or not the account is in it: this is
how a client joins an open room or by a join link, rejoins after
leaving, or adds another of the user's clients. Its signature key need
not be bound to the account, so the provider checks the credential
instead:

- When the hub accepts an external Commit whose UpdatePath leaf's
  signature key is not bound to the account, the provider binds it and
  creates a Client record for it (Section 10).
- When `maxClients` signature keys are already bound to the account,
  the provider refuses, with `forbidden` and without submitting it, an
  external Commit whose signature key is not one of them.
- The provider SHOULD refuse, with `invalidArguments`, an external
  Commit whose signature key is bound to another account.

The provider MUST refuse the request with `invalidArguments` if
`request` does not parse as an UpdateRequest, if it carries an external
Commit whose UpdatePath leaf's credential identity is not `userUri`, or
if it carries no external Commit and no Chat of the account is bound to
`room`. Otherwise it processes the request as hub, or submits it to the
hub. When the hub accepts an external Commit from an account with no
Chat bound to the room, the provider creates a Chat bound to it, or
binds the account's unbound Chat for the room again.

On success the provider MUST store, as Section 6.1 rule 4 says, a
FanoutMessage whose `timestamp` is the hub's `accepted_timestamp`,
whose `message` is the request's `proposalOrCommit`, and whose last
field is `moreProposals` copied from the request, or an empty
`externalProposals` for a Commit. Proposals the hub staples to the
account's own external Commit are not in the hub's answer, so the
user's other clients and the room's other local users do not receive
them. mimid's hub staples none.

A provider SHOULD answer a `request` byte-identical to one the hub
already accepted for the same account and room with the earlier answer,
without submitting it again (Section 5.7).

`Ack` fields (the hub accepted):

`acceptedAt` (uint):
: The hub's `accepted_timestamp`.

`errorDescription` (tstr, optional):
: The hub's `errorDescription`, when not empty.

`messageIds` ([* tstr], optional):
: The `messageId`s of the stored messages the provider stored for the
  accepted handshake in this account (Section 6.7), each in the account's
  Chat bound to `room`. mimid always sends it. These are stored by the
  time of the `Ack`; the copies for other local accounts, and the
  Welcome for a local invitee, may be stored after it (Section 6.1 rule
  4).

Errors: `invalidArguments`; `forbidden`; the hub's refusals
`wrongEpoch` (with `currentEpoch`), `notAllowed`, `invalidProposal`
(with `invalidProposals`), each with `errorDescription` when the hub
gave one, which a hub that refuses a Commit because it is not valid MLS,
rather than by policy, MAY use to say so; `serverUnavailable`;
`serverFail`.

### 8.6. Send

Submits an application message to a room's hub
(draft-ietf-mimi-protocol-07 §5.4).

Request fields:

`room` (tstr):
: The room of a Chat of the account bound to it.

`message` (bstr):
: The exact octets of an MLSMessage (RFC 9420 §6) of wire format
  PrivateMessage and content type application, whose plaintext is MIMI
  content (draft-ietf-mimi-content-10).

`silent` (bool, optional, default false):
: When true, the provider MAY skip push notifications for the messages
  it stores for this message in local accounts. A client MAY set it for
  a message that recipients need but need not be woken for, such as a
  message status report or an edit. It does not reach other providers:
  a SubmitMessageRequest carries no such flag. mimid has no push
  notifications to skip, so the flag has no effect there.

The provider MUST refuse the request with `invalidArguments` if
`message` does not parse as such an MLSMessage, or if no Chat of the
account is bound to `room`. Otherwise it submits the message to the hub
as a SubmitMessageRequest with `sendingUri` set to `userUri`, or
processes it as hub.

When the hub accepts the message, the provider MUST store, as Section
6.1 rule 4 says, a FanoutMessage whose `timestamp` is the hub's
`accepted_timestamp`, whose `message` is `message`, and whose `frank` is
the hub's Frank when there is one.

A provider SHOULD answer a `message` byte-identical to one the hub
already accepted for the same account and room with the earlier answer,
without submitting it again (Section 5.7).

`Ack` fields (the hub accepted):

`acceptedAt` (uint):
: The hub's `accepted_timestamp`.

`frank` (bstr, optional):
: The exact octets of the hub's Frank (draft-ietf-mimi-protocol-07
  §5.4), when the hub franked the message. A hub franks a message only
  if its PrivateMessage carries a `frank_aad` SafeAAD item
  (draft-ietf-mimi-protocol-07 §5.4.1).

`messageIds` ([* tstr], optional):
: The `messageId`s of the stored messages the provider stored for the
  accepted message in this account (Section 6.7), each in the account's
  Chat bound to `room`. mimid always sends it. These are stored by the
  time of the `Ack`; the copies for other local accounts may be stored
  after it (Section 6.1 rule 4).

Errors: `invalidArguments`; the hub's refusals `notAllowed` and
`epochTooOld` (with `currentEpoch`); `serverUnavailable`; `serverFail`.

### 8.7. Unbind

Tells the provider that the account has left a room's MLS group
(Section 8.1).

Request fields:

`room` (tstr):
: The room of a Chat of the account.

The provider MUST refuse the request with `invalidArguments` if no Chat
of the account has that room. Otherwise it unbinds the Chat, if it is
bound. The provider does not check the request against the MLS group
(Section 15).

`Ack`: no fields.

Errors: `invalidArguments`; `serverFail`.

### 8.8. ReportAbuse

Sends an abuse report (draft-ietf-mimi-protocol-07 §5.9) to a room's
hub. INVENTED, NOT FROM SPEC as an operation of the provider (decision
mimid-1wgh.58): protocol-07 defines the report and the hub's side, not
how a client hands one to its provider.

Request fields:

`room` (tstr):
: The room of a Chat of the account, bound or unbound, so that a user
  removed from a room can still report what it received.

`report` (bstr):
: The exact octets of an AbuseReport, which the client assembled from
  messages it decrypted. A reported message without a frank cannot be an
  AbusiveMessage; mimid's agent carries such messages in the report's
  `abuse_extensions` as the `unverified_abusive_messages` component
  that draft-atwood-jmap-chat-mimi-00 defines (private-use value
  0xF020).

The provider MUST refuse the request with `invalidArguments` if `report`
does not parse as an AbuseReport, if no Chat of the account has `room`,
or if the report's `reportingUser` is not `userUri`: a report sent
through the provider always names its reporter. Otherwise it sends the
report to the room's hub, or processes it as hub. It stores nothing.

`Ack`: no fields; the hub accepted the report.

Errors: `invalidArguments`; `notAllowed`, the hub refused the report
because the room's policy does not let the reporter report abuse
(`canReportAbuse`, draft-ietf-mimi-room-policy-04 §8.3);
`unverifiedMessage`, the frank of a reported message did not verify;
`refused`, any other refusal, with `status`, the hub's HTTP status,
when the hub is another provider; `serverUnavailable` when the hub
cannot be reached or answers with a server error; `serverFail`. A hub's
refusal that the provider cannot tell apart from others is `refused`.

### 8.9. FetchGroupInfo

Obtains the GroupInfo and ratchet tree of a room's MLS group for an
external join (draft-ietf-mimi-protocol-07 §5.6).

Request fields:

`room` (tstr):
: The room ID of the room to join. The account need not have a Chat for
  it: the hub decides by its room policy whether to answer.

`request` (bstr):
: The exact octets of a GroupInfoRequest the client signed.
  draft-ietf-mimi-protocol-07 §5.6 makes `joiningCode` optional in
  GroupInfoRequestTBS but a plain vector in GroupInfoRequest. A client
  without a joining code signs a GroupInfoRequestTBS in which
  `joiningCode` is absent and sends a zero-length `joiningCode` in the
  GroupInfoRequest.

The provider MUST refuse the request with `invalidArguments` if
`request` does not parse as a GroupInfoRequest, if `room` is not a MIMI
room ID, or if the hub hosts no such room. Otherwise it answers as hub,
or forwards the request to the hub, and passes the answer through
unchanged: the GroupInfo and tree in it are encrypted to the client's
`groupInfoPublicKey`. When the provider is the room's hub and its
response would be longer than it sends (decision mimid-1wgh.81), it
refuses the request with `tooLarge`; a remote hub's refusal of the same
reaches the client as that hub's other client errors do, as
`invalidArguments`.

`Ack` fields:

`status` (tstr):
: The GroupInfoResponse `status` by its name in
  draft-ietf-mimi-protocol-07 §5.6: `"success"`, `"notAuthorized"` or
  `"noSuchRoom"`. A refusal by the hub is reported here, in an `Ack`
  (Section 5.5).

`response` (bstr):
: The exact octets of the whole GroupInfoResponse.

The client SHOULD verify the response signature with the room's hub
sender, and SHOULD verify that the decrypted GroupInfo's
`external_senders` extension contains it, before it joins. The client
frames the external Commit's `authenticated_data` according to the
GroupContext in the fetched GroupInfo, as draft-ietf-mls-extensions-11
§4.9 requires: when that GroupContext has a `safe_aad` component,
`authenticated_data` is a SafeAAD, empty if the client adds no items.

A local user added to the participant list without being added to the
MLS group has no Chat for the room. This document does not define how
such a user learns of the room.

Errors: `invalidArguments`; `tooLarge`; `serverUnavailable`;
`serverFail`.

## 9. KeyPackages and Key Material

A KeyPackage record holds one MLS KeyPackage (RFC 9420 §10) that the
provider stores for one of the user's clients and hands out in answer
to MIMI key material requests (draft-ietf-mimi-protocol-07 §5.2). A
record is named by its KeyPackageRef (RFC 9420 §5.2) and never changes;
there is no update.

### 9.1. PublishKeyPackage

Request fields:

`keyPackage` (bstr):
: The exact octets of the KeyPackage.

`lastResort` (bool, optional):
: Whether the client marks it last-resort. The provider derives the
  value from the KeyPackage; this field only lets the client check that
  the two agree.

A KeyPackage is last-resort (RFC 9420 §16.8) when its
`app_data_dictionary` extension (draft-ietf-mls-extensions-11 §4.6)
holds a `last_resort_key_package` component
(draft-ietf-mls-extensions-11 §6.4).

The provider MUST refuse a KeyPackage larger than `maxMlsObjectSize`
with `tooLarge`, `properties` naming `keyPackage`. It MUST refuse the
KeyPackage with `invalidProperties` naming `keyPackage`, with a
`detail` naming the check, if:

- it does not parse as one KeyPackage;
- its signature does not verify;
- its cipher suite is not in `cipherSuites`;
- its leaf node lifetime has expired, or is longer than
  `maxKeyPackageLifetime`;
- its credential identity is not `userUri`.

and SHOULD refuse it the same way if:

- its KeyPackageRef equals that of a KeyPackage the provider stores or
  has handed out;
- its signature key is bound to another account.

It MUST refuse with `invalidProperties` naming `lastResort` a request
whose `lastResort` differs from the value it derived.

This document does not constrain the credential's type (RFC 9420
§5.3). What authorizes a KeyPackage for the account is that the
credential's identity is `userUri`, which holds for a Basic credential,
an X.509 credential, or any type registered later. A provider MAY
refuse, the same way, a credential whose type it cannot verify, and
SHOULD list the types it accepts in `credentialTypes` (Section 4.2).
A client SHOULD NOT publish a KeyPackage whose credential type a
`credentialTypes` it was given leaves out. mimid accepts Basic
credentials and did:webvh credentials, under its configured code
point, whose log names `userUri` (Appendix B).

The leaf node's signature key identifies the client: the first
KeyPackage the provider accepts with a given signature key binds that
key to the account and creates a Client record for it (Section 10).
When `maxClients` keys are already bound, the provider refuses with
`overQuota` a KeyPackage whose key is not one of them.

Each client has at most one last-resort KeyPackage: publishing one
destroys that client's previous last-resort KeyPackage. The provider
MUST refuse with `overQuota` a KeyPackage that would make the account
hold more than `maxKeyPackages`, counted after that replacement. An
expired KeyPackage (its lifetime, which includes its `not_after` second,
ended by the provider's clock; RFC 9420 §7.2) is not counted: mimid
destroys the account's expired ones in the same transaction (bead
mimid-hehk.312).

`Ack` fields:

`keyPackageRef` (bstr):
: The exact octets of the KeyPackageRef.

`lastResort` (bool):
: The value the provider derived.

Errors: `tooLarge` and `invalidProperties` (with `properties`);
`overQuota`; `serverFail`.

### 9.2. ListKeyPackages

Lists the account's KeyPackage records. No request fields.

`Ack` fields:

`state` (tstr):
: The state of the account's KeyPackages, opaque; it moves as Section 7
  says.

`keyPackages` ([* key-package]):
: Each record: `keyPackageRef` (bstr), `keyPackage` (bstr, the exact
  octets as published) and `lastResort` (bool).

A KeyPackage handed out (Section 9.4) is no longer listed, except a
last-resort one a provider keeps. Nor is an expired one, which can no
longer be handed out: the provider destroys it, which moves the state
(Section 7), so the client learns it is gone and replenishes (bead
mimid-hehk.312).

Errors: `serverFail`.

### 9.3. DestroyKeyPackage

Request fields:

`keyPackageRef` (bstr):
: The exact octets of the KeyPackageRef of a record of the account.

The provider destroys the record.

`Ack`: no fields.

Errors: `notFound` for a KeyPackageRef the account does not have;
`serverFail`.

mimid's agent destroys its own KeyPackages that would expire before its
next KeyPackage top-up plus an adder's clock skew, then publishes their
replacements, so a set published at once is renewed before it expires
and the replacements fit under `maxKeyPackages` (bead mimid-hehk.320).

### 9.4. Handing Out KeyPackages

This section governs what the provider does as the target user's
provider in draft-ietf-mimi-protocol-07 §5.2. A client observes it
through `ListKeyPackages`, `Changed` and the KeyMaterialResponses
others receive.

1. When the provider answers a key material request for the account
   and the requester has consent (Section 11.7), it returns at most one
   KeyPackage for each of the user's clients.
2. For each client it returns a KeyPackage compatible with the request
   that is not last-resort, and destroys that record in the same
   transaction, so that no KeyPackage is handed out twice. mimid prefers
   the one whose `not_after` is soonest.
3. When the client has no such KeyPackage, the provider returns the
   client's compatible last-resort KeyPackage, if any. A client's
   last-resort KeyPackage is compatible whenever its other KeyPackages
   would be.
4. draft-ietf-mimi-protocol-07 §5.2 forbids repeating key material
   across responses, while RFC 9420 §16.8 and
   draft-ietf-mls-extensions-11 §6.4 allow a last-resort KeyPackage to
   be used more than once. A provider that follows protocol-07 returns
   a last-resort KeyPackage once and not again; it MAY keep the record,
   so that the user sees it until the client replaces it. A provider
   MAY instead return it again, departing from protocol-07. mimid
   returns it once by default; its operator can turn reuse on.
5. When every client is listed with `clientStatus`
   `keyMaterialExhausted`, protocol-07 §5.2 gives no fitting user code:
   `partialSuccess` means at least one client got key material. The
   provider answers with `userStatus` `noCompatibleMaterial`, the one
   failure code with which the response may list the clients, and lists
   each client as `keyMaterialExhausted`.
6. The `clientUri` the provider returns for each client is
   implementation-defined, but MUST be stable and unique per signature
   key: the same in every response for a given key, and different for
   different keys.
7. The provider MUST keep the KeyPackageRef of every KeyPackage it hands
   out, with the account it belongs to, until a Welcome naming it has
   been stored or its leaf node lifetime has passed. Section 6.1 rule 2
   needs it.

A KeyPackage handed out moves the KeyPackage state (Section 7), so a
client that receives the `Changed` can publish more.

### 9.5. FetchKeyMaterial

Obtains KeyPackages for another user's clients so that the account's
user can add that user to a room (draft-ietf-mimi-protocol-07 §5.2).

Request fields:

`room` (tstr):
: The room of a Chat of the account bound to it, to which the target
  user is to be added.

`request` (bstr):
: The exact octets of a KeyMaterialRequest the client signed. A client
  SHOULD copy the room's `required_capabilities` extension (RFC 9420
  §11.1) into its `requiredCapabilities`. `requiredCapabilities` cannot
  name app components (draft-ietf-mls-extensions-11 §5), so a provider
  that knows the room MAY also skip KeyPackages whose leaf lacks a
  component named in the room's `app_components`, and report such a
  client as `nothingCompatible`.

The provider MUST refuse the request with `invalidArguments` if
`request` does not parse as a KeyMaterialRequest, if its
`requestingUser` is not `userUri`, if its `roomId` is not `room`, or if
no Chat of the account is bound to `room`. Otherwise it obtains a
KeyMaterialResponse:

- When this provider is the room's hub, it answers from its own
  KeyPackages (Section 9.4) if the target user is local, and asks the
  target's provider otherwise.
- When it is not the room's hub, it MUST send the request to the hub,
  even if the target user is local, because a hub that did not see the
  request cannot forward the Welcome to the target's provider
  (draft-ietf-mimi-protocol-07 §5.2).

A provider it asks that cannot be reached, or answers with a server
error, makes the request `serverUnavailable`; one that answers 429
makes it `rateLimited`, with the provider's `Retry-After` delay or
the default (bead mimid-1014); one that answers with another client
error makes it `invalidArguments` (mimid's choice, decision JM-6 of
the mimid-1wgh.12 plan).

`Ack` fields:

`response` (bstr):
: The exact octets of the whole KeyMaterialResponse, unchanged. The
  client decodes `userStatus`, `userUri` and each ClientKeyMaterial
  from it. A refusal by the target's provider (`noConsent`, ...) is
  reported here, in an `Ack` (Section 5.5).

Errors: `invalidArguments`; `rateLimited` (with `retryAfter`; Section
5.6); `serverUnavailable`; `serverFail`.

## 10. Clients

A Client record stands for one signature key bound to the account, that
is, one of the user's MLS clients. The provider creates it when it binds
a key: on a `PublishKeyPackage` (Section 9.1), or when the hub accepts
an external Commit (Section 8.5). Destroying it ends the binding, which
frees a place under `maxClients`.

A provider MAY unbind a signature key that has had no KeyPackage record
and has sent nothing through the provider for a period it chooses, and
destroy its Client record, as if the user had destroyed it.

### 10.1. ListClients

Lists the account's Client records. No request fields.

`Ack` fields:

`state` (tstr):
: The state of the account's Client records, opaque; it moves as
  Section 7 says.

`clients` ([* client]):
: Each record: `clientId` (tstr), its id, assigned by the provider and
  stable for the key; and `signatureKey` (bstr), the exact octets of the
  client's SignaturePublicKey (RFC 9420 §5.1.1). Being a variable-size
  vector, `signatureKey` begins with its length prefix (Section 2.2):
  33 octets for an Ed25519 key, `0x20` then the key. mimid's `clientId`
  is the lowercase unpadded base32 (RFC 4648 §6) of the SHA-256 of those
  same octets, length prefix included, and is the last segment of the
  `clientUri` it hands out for that client (Section 9.4; decision
  mimid-1wgh.7.8, amended by bead mimid-1wgh.177.1.26).

Errors: `serverFail`.

### 10.2. DestroyClient

Request fields:

`clientId` (tstr):
: A Client record of the account.

Destroying a Client record unbinds its signature key from the account.
The provider destroys the account's KeyPackage records with that key,
and the key no longer counts toward `maxClients` or passes the check of
`CreateRoom` (Section 8.4 condition 2). A later `PublishKeyPackage` or
external Commit with the same key binds it again, as for a new client.

Unbinding does not remove the client from any room. The provider is not
a member of the rooms' MLS groups and cannot remove its leaves; until a
Commit removes them the client can still decrypt those rooms' messages.
A client that destroys the record of another of the user's clients,
such as a lost device, removes that client's leaves with `Update` from
the rooms they share. Nor does unbinding end the removed client's access
to the account; that is a matter for the account's tokens.

`Ack`: no fields.

Errors: `notFound` for a `clientId` the account does not have;
`serverFail`.

## 11. Consent

A provider can refuse to hand out a user's KeyPackages to a user of
another provider unless the target user has consented
(draft-ietf-mimi-protocol-07 §8). A Consent record lets the user see
and change explicit consent (draft-ietf-mimi-protocol-07 §5.7):
requests the user sent or received, and decisions the user made or
received. How a provider decides consent implicitly, for example from
shared rooms, is its own policy. mimid's default is `explicit`: an
account's KeyPackages are handed out only after its consent, unless it
opts into `implicit` (decision mimid-1wgh.369). Migration 0040 gave
existing accounts `explicit`; the policy is the account's own and no
request names another user.

### 11.1. Consent Records

Each record has one ConsentScope: a requester, a target, and optionally
a room. The account's user is either the requester or the target of
every record, not both. An account holds at most one record per
ConsentScope. A record has:

`consentId` (tstr):
: Its id, assigned by the provider.

`requesterUri` (tstr):
: The user who would fetch the target's KeyPackages.

`targetUri` (tstr):
: The user whose KeyPackages would be fetched.

`room` (tstr / null):
: The room the scope is limited to, or `null` for any room.

`requested` (bool):
: True while a request for this scope is outstanding: one the user sent,
  when the user is the requester, or one the user received, when the
  user is the target. Set by the provider when the user is the target.

`decision` (`"grant"` / `"revoke"` / null):
: `null` when no decision is known. A revoke also covers a denial given
  before any request. When the user is the target, this is the user's
  decision. When the user is the requester, it is the decision the
  target's provider sent, set by the provider.

`updated` (uint):
: When the record last changed, in milliseconds.

mimid keeps and returns the URIs in RFC 3986 §6.2.2 normal form
(decision mimid-1wgh.52).

### 11.2. ListConsent

Lists the account's Consent records. No request fields.

`Ack` fields:

`state` (tstr):
: The state of the account's Consent records, opaque; it moves as
  Section 7 says.

`records` ([* consent]):
: Each record (Section 11.1).

A client filters the list itself; there is no query.

Errors: `serverFail`.

### 11.3. CreateConsent

Request fields:

`requesterUri`, `targetUri` (tstr):
: The scope's users. Exactly one of them MUST be `userUri`.

`room` (tstr, optional):
: The room the scope is limited to; absent for any room.

`requested` (bool, optional):
: When the user is the requester: true or absent.

`decision` (tstr, optional):
: When the user is the target: `"grant"` or `"revoke"`.

The provider refuses, with `invalidProperties`, a request in which
neither or both of `requesterUri` and `targetUri` is `userUri`, or that
sets a field the rules below do not let the user set. It refuses a
request whose ConsentScope matches an existing record with
`alreadyExists`, giving that record's id in `existingId`.

- When the user is the requester, the request asks the target for
  consent: `requested` is true or absent, `decision` absent. The
  provider sends a requestConsent with operation `request` for the
  ConsentScope.
- When the user is the target, the request records a decision that
  answers no request, such as a grant made in advance or a denial:
  `decision` is `"grant"` or `"revoke"`. The provider sends an
  updateConsent with that operation.

`Ack` fields:

`record` (consent):
: The new record.

Errors: `invalidProperties` (with `properties`); `alreadyExists` (with
`existingId`); `consentNotSent`; `serverFail`.

### 11.4. UpdateConsent

Request fields:

`consentId` (tstr):
: The record.

`requested` (bool, optional):
: When the user is the requester: a new value. False withdraws the
  request, and the provider sends a requestConsent with operation
  `cancel`; true sends a new request.

`decision` (`"grant"` / `"revoke"` / null, optional):
: When the user is the target: a new value. `"grant"` or `"revoke"`
  sends an updateConsent with that operation, and the provider sets
  `requested` to false. A provider MAY skip sending a revoke, because a
  revoke tells the requester that it was refused; mimid sends it, so a
  requester that is told can stop asking. `null` sends nothing, and the
  provider goes back to its own policy for the scope.

An absent field is unchanged. The provider refuses with
`invalidProperties` a field the user may not set for this record.

`Ack`: no fields.

Errors: `notFound`; `invalidProperties` (with `properties`);
`consentNotSent`; `serverFail`.

### 11.5. DestroyConsent

Request fields:

`consentId` (tstr):
: The record.

The provider removes the record. When the user is the requester and
`requested` is true, it first sends a `cancel`. When the user is the
target, it sends nothing.

`Ack`: no fields.

Errors: `notFound`; `consentNotSent`; `serverFail`.

### 11.6. Delivering Consent Entries

The provider sends each ConsentEntry (draft-ietf-mimi-protocol-07 §5.7)
to the other user's provider before it answers the request. When the
other user is an account of this provider, it changes that account's
record as if it had sent and received the entry.

- In a grant, the provider MAY include KeyPackages of the user's
  clients, chosen and destroyed as in Section 9.4; otherwise the list is
  empty.
- If the other provider answers 404, the provider refuses the request
  with `invalidProperties` naming the other user's URI.
- If the other provider cannot be reached or answers with another
  error, the provider refuses the request with `consentNotSent`, and
  the record does not change.

### 11.7. Consent From Other Providers

- When the provider accepts a requestConsent for the user as target, it
  creates or updates the record for its ConsentScope with `requested`
  true; a `cancel` sets it to false.
- When it accepts an updateConsent for the user as requester, it creates
  or updates the record for its ConsentScope with that `decision`, and
  sets `requested` to false.
- It MAY destroy a record whose `requested` is false and whose
  `decision` is null.
- A request ends. mimid sets `requested` to false on a record not
  changed for the message retention window (`messageRetention`, Section
  4.2), deleting the received request with it, and destroys the record
  if its `decision` is null. It holds at most a bound of open requests
  from one provider for one user: that provider's users who share a
  room mimid hosts with the user, plus a slack of 16 (INVENTED, NOT
  FROM SPEC, for first contact). A new request past it evicts that
  provider's oldest for the user as a `cancel` would; no other
  provider's are touched. mimid forgets a destroyed record the same
  window after destroying it, so a change set from a state before that
  is `cannotCalculateChanges`. With an unlimited retention nothing
  expires. (Bead mimid-hehk.301; decision mimid-1wgh.7.35.)
- It answers 404 only for a user it does not know: one with neither an
  account nor a client. A user who has an account but has not yet
  published a KeyPackage is known, because consent is asked before the
  user is added (bead mimid-1wgh.177.1.28).

When the provider answers a key material request for the user from a
user of another provider (Section 9.4), a record with the user as
target whose ConsentScope matches the request's requester and room
decides consent: a record for that room before a record for any room.
A `"grant"` allows the request; a `"revoke"` refuses it with
`noConsent` or `noConsentForThisRoom` as draft-ietf-mimi-protocol-07
§5.2 describes. With no matching decision, the provider applies its own
policy. In `explicit` mode a grant for another room only gives
`noConsentForThisRoom`; a revoke for another room only leaves the
ordinary `noConsent`. In `implicit` mode a matching revoke refuses and
anything else is allowed. `noConsentForThisRoom` says the target may
have allowed another room; a provider that does not want to reveal
that distinction may use the `noConsent` catch-all instead.

One further source of consent is dynamic, room-scoped contact
(INVENTED, NOT FROM SPEC; decision mimid-1wgh.369): a requester is a
contact of the target when the KeyMaterial request's own room is hosted
by the target's provider and both users are in that room's current
participant list. It writes no record and appears in no `consents`
answer; leaving the room ends it, and another room does not inherit it.
It works only where the target's provider hosts the request room, so a
request for a room hosted elsewhere still needs an explicit grant. A
room or any-room revoke wins over contact. Requests between accounts of
one provider are delivered locally, with the same Consent/set
semantics, not through the peer-only HTTP endpoint. The agent's
automatic request is room-scoped, while the manual `consent request`
command remains any-room. `allow` and `deny` answer each outstanding
request at its own scope; with an optional room URI they answer only
that room, and with no outstanding request and no room they keep the
any-room meaning. Thus accepting a room request never creates an
any-room grant (decision mimid-1wgh.369).

The agent asks before it invites (decision mimid-1wgh.369). For each
invite it reads the requester-side records for the invitee. A room
grant, or an any-room grant with no room revoke, needs no request; a
room revoke stops the invite with `noConsentForThisRoom`, and an
any-room revoke with no room grant stops it with `noConsent`, without a
KeyMaterial/fetch. Otherwise it ensures a request at the invite's room
scope: an already pending request is left alone, and an `alreadyExists`
is refreshed rather than duplicated. A request-delivery failure does
not stop the invite. KeyMaterial is then asked once. If it refuses for
consent and the request is pending, the agent returns
`ConsentRequested` without consuming a KeyPackage; an explicit revoke
returns the `NoKeyMaterial` code and sends nothing. The answer is
pull-only: incoming requests, grants and refusals are read with
`ListConsent` (the agent's `consents`), and a consent-requested invite
is retried by the user, not replayed automatically. There is no
incoming-request change-feed event. The agent's `consents` also shows
the policy mode and any automatic reciprocal grant still pending; a
terminal grant failure is a warning.

An accepted invite also leaves a durable reciprocal grant (decision
mimid-1wgh.369): the inviter's agent writes the `requester`-side grant
for the invitee at the invite's room scope, so the invitee may fetch the
inviter's KeyPackages for that room only. The grant's obligation is
written with the invite's Commit in the agent's outbox transaction, so
a crash cannot lose it, and it is flushed only after the Commit's
acceptance, outside the database transaction. The agent clears it only
after the provider's Ack, which follows its local write; an ambiguous
answer is retried with the same idempotent create or update. An
explicit revoke at the room scope, or at any scope with no room grant,
ends the automatic attempt with a warning and is never overwritten. A
grant already in place satisfies it. An invite is ambiguous once its
bytes have been handed to the provider: an answer lost then, a
`wrongEpoch`, an acceptance, or an accepted entry the agent cannot
apply keeps the obligation ready, while an entry definitely never sent
is dropped with it. Pending grants retry with backoff until a week
(INVENTED, NOT FROM SPEC) after they became ready has passed, then end
with a warning; at most `MAX_RECIPROCAL_GRANTS` (INVENTED, NOT FROM SPEC, the
pending-invite capacity) are kept, and a new automatic invitation at
the cap is refused rather than evicting one. The warning appears in
the invite's outcome when the immediate flush leaves it pending and
as an `Event::Problem`, with the room and user, from the background
flush. A successful grant is an ordinary Consent record: leaving or
being removed from the room does not revoke it, and it is confined to
the one room.

### 11.8. Consent Policy

The account's keyMaterial policy is one of two modes:
`"explicit"`, where only consent allows a fetch, and `"implicit"`,
where everything except a matching revoke is allowed. New accounts and
accounts migrated to the policy start `explicit` (decision
mimid-1wgh.369). The policy is not a Consent record: changing it
writes no grant or revoke and does not change `ListConsent`'s state.

`GetConsentPolicy` asks for the caller's own policy. It has no fields.
Its `Ack` is `( "consentMode": consent-mode )`. `SetConsentPolicy`
sets it with `"consentMode": consent-mode` and is answered `done-ack`.
Neither operation names a user: the provider binds both to the
authenticated account, so one account cannot read or change another's
policy through them. A policy change is announced as a `Consent`
notice so that a front end showing the mode refreshes it; it does not
move the Consent records' state. `mimid-admin` does not use these
operations: its operator command uses the local admin route, which
names the user the operator manages.

The agent's shared service command is `consent policy
[explicit|implicit]`, on IRC, in the JMAP system Chat and over the
front-end socket. It calls the same two operations. There is no JMAP
`Consent/get`, `Consent/query` or `Consent/set` method.

## 12. Attachments

MIMI content refers to an attachment by URL (an ExternalPart,
draft-ietf-mimi-content-10 §4.5). The client encrypts the attachment,
uploads the ciphertext to its provider, and puts the URL the provider
gives in the ExternalPart. Recipients fetch it through their own
provider, which goes through the room's hub (`proxyDownload`,
draft-ietf-mimi-protocol-07 §5.10.2), so that no client contacts
another provider.

### 12.1. Upload

Works only when `ProviderHello` `storesAssets` is true.

Request fields:

`data` (bstr):
: The blob: the encrypted attachment.

`type` (tstr, optional):
: Its media type; absent is `application/octet-stream`.

An `Upload` may be up to `maxMessageBytes` (Section 3.5). The provider
stores the blob and serves it, without authentication, at the URL it
returns, so that the URL can be the `url` of an ExternalPart that other
providers fetch. The URL is the only credential for the blob, so a
client uploads only encrypted content. The provider may delete the blob
`assetLifetime` seconds after the upload. A client MAY set the
ExternalPart's `expires` to the upload time plus `assetLifetime`, so
that recipients know when the URL stops working.

`Ack` fields:

`blobId` (tstr):
: The blob's id.

`url` (tstr):
: Where the blob is served. mimid serves it at `<base URL>/assets/<blobId>`.

`size` (uint):
: Its size in octets.

Errors: `tooLarge` (with `id`) for a blob over the provider's largest;
`overQuota` when the account's blob storage is full;
`invalidArguments` for a media type it will not store; `rateLimited`
when the account has too many uploads running; `serverFail`.

### 12.2. FetchAsset

Works only when `ProviderHello` `fetchesAssets` is true.

Request fields:

`room` (tstr):
: The room of the message that named the asset.

`url` (tstr):
: The asset's URL, from the ExternalPart.

The provider MUST refuse a `room` for which the account has no Chat,
or whose Chat is unbound, without contacting anyone: an account that
has left a room's group fetches nothing of that room through its
provider (decision mimid-1wgh.178). mimid refuses unless the account's
user is a current member of the room. For the provider's own asset it returns the
stored blob; for any other it asks the room's hub, which fetches it
from the asset's provider.

`Ack` fields:

`data` (bstr):
: The asset as stored: still encrypted.

Errors: `notFound` for a room refused as above or an asset that
cannot be found; `tooLarge` when the asset would not fit the answer's
frame within `maxMessageBytes` (Section 3.5), refused before the body is
read when its length is known; `forbidden` when the hub or the asset's
provider refuses; `serverUnavailable` when the asset's provider cannot
be reached or fails; `invalidArguments`; `serverFail`.

## 13. Keepalive

Each end probes the other with WebSocket Pings (RFC 6455 §5.5.2) when
the connection is quiet, and gives up on a connection that stops
answering (decision mimid-1wgh.133). The protocol's own messages carry
no ping. Each hello states the pair its sender answers as a responder,
and each end probes on the pair the other stated (decision
mimid-1wgh.137). The two values and the rules below are those of
draft-atwood-mimi-keepalive-00 §4.1 to §4.5, a draft mimid holds in
bead mimid-f9x4 (bead mimid-mm42); they are restated here in full.

A Ping says the carrier is there and the far end is reading: a far end
answers a Ping only while its read loop is turning. It does not say the
provider can serve a request, since a provider wedged behind its
database still answers Pings. MIMI defines no keepalive of its own
(bead mimid-f9x4 drafts what one would have to say).

### 13.1. The Pair

`minIntervalSeconds`:
: The shortest interval between probes the sender undertakes to answer.

`maxIdleSeconds`:
: The longest the sender leaves the connection open while it is idle.

A hello carries both or neither. A receiver MUST reject a hello whose
pair:

- has one value without the other;
- has a value of zero;
- has a value over 86 400 seconds, one day (INVENTED, NOT FROM SPEC: a
  parse-time cap that keeps the arithmetic in range);
- breaks the pacing floor: 15 × `minIntervalSeconds` MUST be less than
  4 × `maxIdleSeconds`.

The provider answers such a `ClientHello` with `badKeepalive` (Section
4.3); a client fails on such a `ProviderHello`.

The floor's ratio, 3.75, is derived rather than chosen. An idle period
must hold three base periods (Section 13.2): two probes paced at up to
1.2 of the period account for 2.4 of it, and the remaining 0.6 is the
budget for the second answer. The base period itself must be at least
1.25 minimum intervals, because the jitter takes each interval down to
0.8 of the period and the floor is on the jittered interval. A
narrower pair leaves no period a prober may legally choose (bead
mimid-f9x4.1).

### 13.2. Pacing

A prober picks a base period P with 4 × P ≥ 5 × `minIntervalSeconds`
and 3 × P < `maxIdleSeconds`, and draws each interval at random between
0.8 and 1.2 of P, so that probers do not synchronize. The interval
restarts whenever anything is received from the far end, and never
because something was sent: a carrier that is gone, or a far end that
has stopped reading, still takes frames into the kernel's buffers, so
an end that restarted the interval on sending would never probe a far
end it keeps busy, and never close the connection to it (Section 13.3;
bead mimid-1wgh.177.1.35).

mimid picks the largest legal P, in whole milliseconds: the largest P
with 3 × P below `maxIdleSeconds`. The largest rather than the
smallest, because at P = `minIntervalSeconds` the low end of the jitter
would put one interval in five sooner than the responder undertook to
answer, which a responder may refuse as too frequent. Whole
milliseconds, because a legal pair need not admit a legal whole second:
1 and 6 leaves P between 1.25 and 2 seconds.

### 13.3. Failure

Anything at all from the far end, a Pong included, answers the
outstanding probes. When two probes have gone unanswered and the
responder's idle tolerance has passed since the far end was last
heard, the prober declares the connection dead and closes it. One
unanswered probe is an ordinary event. The floor of Section 13.1 makes
the two conditions consistent: by the time the idle tolerance is spent,
two probes have gone unanswered. An end that probes continuously has
always heard from the other inside its idle tolerance before it sends,
or has closed the connection, so it needs no revalidation before
sending.

A far end that stops reading, while still holding the connection open,
leaves the provider's writes waiting rather than its probes unanswered.
mimid's provider therefore bounds each write by the same idle tolerance:
a write the client has not taken by then ends the connection, without
the frames still queued. Nothing a client leaves unread holds the
connection, and the rows it was being sent, longer than that. A
revocation (Section 4.4), a newer connection past the account's cap
(Section 4.6) and a shutdown do not wait behind such a write; a client
that is not keeping up then loses its queued frames and the last
`Error` (bead mimid-hehk.27). The bound is on one whole frame, so a
client whose link takes longer than the idle tolerance to carry one
frame of up to `maxMessageBytes` is closed too: at mimid's 120 seconds,
one below about 140 kB/s for the largest frame. mimid's agent bounds
its writes the same way, by the idle tolerance of the pair the provider
stated, or by the pair it offered when the provider stated none; a
caller waits at most its request's deadline for room in the writer's
queue (30 seconds, or the transfer deadline of Section 5.7), and its
request timeout ends the connection if its frame was never written
(bead mimid-hehk.147).

### 13.4. Who Probes on What

- The provider probes a client on the pair the client stated, or, if
  the client stated none, on the pair the provider stated in its own
  `ProviderHello`: a number that client has been told. So a client that
  states neither value still works.
- A client probes the provider on the pair the provider stated. A
  client told no pair does not probe, having no interval the provider
  undertook to answer; it then notices a dead connection when a write
  or a request times out (bead mimid-hehk.147).

mimid states `minIntervalSeconds` 30 and `maxIdleSeconds` 120 at both
ends (INVENTED, NOT FROM SPEC). 15 × 30 = 450 is under 4 × 120 = 480. P
is 39.999 seconds, so the longest interval is 48 seconds, under the 60
seconds after which deployed NATs and load balancers reap an idle TCP
connection. A dead connection is noticed between 120 and 168 seconds
after the far end was last heard, not within two minutes: the prober
closes at the end of the first quiet period by which two probes have
gone unanswered and 120 seconds have passed (Section 13.3). Each
interval is 32 to 48 seconds, so that is the third or the fourth. Three
take at most 144 seconds, and a fourth is waited only when three took
under 120, so it ends before 120 + 48 = 168; four take at least 128, so
there is never a fifth.

## 14. CDDL

The messages of version 2, in CDDL (RFC 8610). The rules of Section 3.3
apply on top of it: `any` covers only the CBOR the stream accepts. The
keepalive floor of Section 13.1 is not expressible in CDDL. Each map
may carry members not named here (`ext`), whose keys are text like
every other key (Section 3.3).

```cddl
frame          = client-frame / provider-frame
client-frame   = ClientHello / request
provider-frame = ProviderHello / Ack / Error / Deliver / Position / Changed

version    = 2
req-id     = uint
room-id    = tstr          ; a MIMI room ID
chat-id    = tstr
message-id = tstr          ; unique, and sorts in storage order, within a Chat
position   = tstr          ; opaque to the client
ms         = uint          ; milliseconds since the UNIX epoch
tls        = bstr          ; exact octets of an MLS or MIMI structure
uint16     = 0..65535
ext        = ( * tstr => any )

keepalive-seconds = 1..86400
keepalive = (
  "minIntervalSeconds": keepalive-seconds,
  "maxIdleSeconds": keepalive-seconds,  ; 15 x min < 4 x max
)

; ---- hellos: the form of version 1 in every version ----

ClientHello = {
  "v": 1, "t": "ClientHello",
  "versions": [+ uint],
  "token": tstr,
  ? keepalive,
  ext
}

ProviderHello = {
  "v": 1, "t": "ProviderHello",
  "version": uint,
  "userUri": tstr,
  "roomIdPrefix": tstr,
  "hubSender": tls,                 ; ExternalSender
  "cipherSuites": [* uint],
  ? "credentialTypes": [* uint16],  ; RFC 9420 §17.5
  "maxKeyPackages": uint,
  ? "maxKeyPackageLifetime": uint,  ; seconds
  ? "maxClients": uint,
  "maxMessageBytes": uint,
  "maxRequestBytes": uint,
  ? "maxMlsObjectSize": uint,
  "storesAssets": bool,
  ? "assetLifetime": uint,          ; seconds
  ? "messageRetention": uint,       ; seconds
  "fetchesAssets": bool,
  "acceptedRooms": bool,
  ? keepalive,
  ext
}

; ---- requests ----

rq = ( "v": version, "id": req-id )

request = Subscribe / Barrier / Send / Update / CreateRoom / Unbind
        / ReportAbuse / FetchGroupInfo / FetchKeyMaterial / PublishKeyPackage
        / ListKeyPackages / DestroyKeyPackage / ListClients
        / DestroyClient / ListConsent / GetConsentPolicy
        / SetConsentPolicy / CreateConsent / UpdateConsent
        / DestroyConsent / ListChats / SetChatAccepted / Upload
        / FetchAsset

Subscribe = { rq, "t": "Subscribe",
  ? "since": position,
  ? "after": { * chat-id => message-id },   ; only without since
  ? "fromNow": bool,                        ; only without both
  ext }
Barrier = { rq, "t": "Barrier", ext }       ; on a subscribed connection
Send = { rq, "t": "Send",
  "room": room-id, "message": tls,          ; MLSMessage
  ? "silent": bool, ext }
Update = { rq, "t": "Update",
  "room": room-id, "request": tls, ext }    ; UpdateRequest
CreateRoom = { rq, "t": "CreateRoom",
  "room": room-id,
  "groupInfo": tls,                         ; MLSMessage
  "ratchetTree": tls, ext }
Unbind = { rq, "t": "Unbind", "room": room-id, ext }
ReportAbuse = { rq, "t": "ReportAbuse",
  "room": room-id, "report": tls, ext }     ; AbuseReport
FetchGroupInfo = { rq, "t": "FetchGroupInfo",
  "room": room-id, "request": tls, ext }    ; GroupInfoRequest
FetchKeyMaterial = { rq, "t": "FetchKeyMaterial",
  "room": room-id, "request": tls, ext }    ; KeyMaterialRequest
PublishKeyPackage = { rq, "t": "PublishKeyPackage",
  "keyPackage": tls, ? "lastResort": bool, ext }
ListKeyPackages = { rq, "t": "ListKeyPackages", ext }
DestroyKeyPackage = { rq, "t": "DestroyKeyPackage",
  "keyPackageRef": tls, ext }
ListClients = { rq, "t": "ListClients", ext }
DestroyClient = { rq, "t": "DestroyClient", "clientId": tstr, ext }
ListConsent = { rq, "t": "ListConsent", ext }
GetConsentPolicy = { rq, "t": "GetConsentPolicy", ext }
SetConsentPolicy = { rq, "t": "SetConsentPolicy",
  "consentMode": consent-mode, ext }
CreateConsent = { rq, "t": "CreateConsent",
  "requesterUri": tstr, "targetUri": tstr,
  ? "room": room-id, ? "requested": bool, ? "decision": decision, ext }
UpdateConsent = { rq, "t": "UpdateConsent",
  "consentId": tstr,
  ? "requested": bool, ? "decision": decision / null, ext }
DestroyConsent = { rq, "t": "DestroyConsent", "consentId": tstr, ext }
ListChats = { rq, "t": "ListChats", ext }
SetChatAccepted = { rq, "t": "SetChatAccepted",
  "chatId": chat-id, "accepted": bool, ext }
Upload = { rq, "t": "Upload", "data": bstr, ? "type": tstr, ext }
FetchAsset = { rq, "t": "FetchAsset",
  "room": room-id, "url": tstr, ext }

decision = "grant" / "revoke"
consent-mode = "explicit" / "implicit"

; ---- answers: the shape of an Ack is that of its request's type ----

Ack = { "v": version, "t": "Ack", "id": req-id, ack-result, ext }

ack-result = subscribe-ack // send-ack // update-ack // create-room-ack
  // done-ack // fetch-group-info-ack // fetch-key-material-ack
  // publish-key-package-ack // list-key-packages-ack
  // list-clients-ack // list-consent-ack // get-consent-policy-ack
  // create-consent-ack // list-chats-ack // upload-ack // fetch-asset-ack

subscribe-ack = ( "state": position )
send-ack = ( "acceptedAt": ms, ? "frank": tls,
             ? "messageIds": [* message-id] )
update-ack = ( "acceptedAt": ms, ? "errorDescription": tstr,
               ? "messageIds": [* message-id] )
create-room-ack = ( "chatId": chat-id )
done-ack = ( )  ; Barrier, Unbind, ReportAbuse, DestroyKeyPackage,
                ; DestroyClient, SetConsentPolicy, UpdateConsent,
                ; DestroyConsent, SetChatAccepted
fetch-group-info-ack = ( "status": "success" / "notAuthorized"
                                   / "noSuchRoom",
                         "response": tls )      ; GroupInfoResponse
fetch-key-material-ack = ( "response": tls )    ; KeyMaterialResponse
publish-key-package-ack = ( "keyPackageRef": tls, "lastResort": bool )
list-key-packages-ack = ( "state": tstr, "keyPackages": [* key-package] )
list-clients-ack = ( "state": tstr, "clients": [* client] )
list-consent-ack = ( "state": tstr, "records": [* consent] )
get-consent-policy-ack = ( "consentMode": consent-mode )
create-consent-ack = ( "record": consent )
list-chats-ack = ( "state": tstr, "chats": [* chat] )
upload-ack = ( "blobId": tstr, "url": tstr, "size": uint )
fetch-asset-ack = ( "data": bstr )

key-package = { "keyPackageRef": tls, "keyPackage": tls,
                "lastResort": bool, ext }
client = { "clientId": tstr, "signatureKey": tls, ext }
consent = {
  "consentId": tstr, "requesterUri": tstr, "targetUri": tstr,
  "room": room-id / null, "requested": bool,
  "decision": decision / null, "updated": ms, ext
}
chat = { "chatId": chat-id, "room": room-id, "bound": bool,
         "accepted": bool, ext }

Error = {
  "v": version, "t": "Error",
  ? "id": req-id,                  ; absent: the connection
  "code": tstr,
  ? "detail": tstr,                ; diagnostic, not for display
  ? "currentEpoch": uint,          ; epochTooOld, wrongEpoch
  ? "invalidProposals": [* tls],   ; invalidProposal: ProposalRefs
  ? "errorDescription": tstr,      ; a refused Update
  ? "status": uint,                ; refused: the hub's HTTP status
  ? "properties": [* tstr],        ; invalidProperties
  ? "existingId": tstr,            ; alreadyExists
  ? "retryAfter": uint,            ; rateLimited: seconds
  ext
}

; ---- unsolicited, on a subscribed connection ----

Deliver  = { "v": version, "t": "Deliver",
             "messageId": message-id, "chatId": chat-id,
             "fanout": tls, ext }   ; FanoutMessage
Position = { "v": version, "t": "Position", "state": position, ext }
Changed  = { "v": version, "t": "Changed", "types": [+ notice-type], ext }
notice-type = "Chat" / "KeyPackage" / "Consent" / "Client" / tstr
```

## 15. Security Considerations

- **The provider sees no plaintext.** It is not a member of any MLS
  group and never holds message keys. It sees room metadata in GroupInfo
  and in handshake messages sent as PublicMessage, the participant list,
  message sizes and timing, as any MIMI hub or follower does.
- **The token is the account.** Anyone who holds it acts as the
  account. A client SHOULD connect over `wss` (Section 3.1). The
  provider checks the token again before each request and each run of
  `Deliver`s and closes a connection whose token was revoked (Section
  4.4), so revocation takes effect at once. Every refusal is the same
  `unauthorized`, so a connection attempt does not reveal whether an
  account exists.
- **One check per boundary.** The provider checks the token with the
  same code wherever it accepts one; the connection is bound to the
  account that check named, and every operation acts for that account
  only. Fields that name users (`requestingUser`, `reportingUser`,
  credential identities) are checked against `userUri` (Sections 8.4,
  8.5, 8.8, 9.1, 9.5), so a client cannot act for another user.
- **The hub's power.** As hub, a provider's `hubSender` is an external
  sender of every room it hosts and can propose removals. A client that
  creates a room through `CreateRoom` grants it that role.
- **Injection.** A provider stores a room's FanoutMessages only from
  the room's authenticated hub (Section 6.1 rule 5). The client still
  authenticates every MLS sender itself: the provider does not verify
  MLS signatures, and the sender of a message is always the
  authenticated MLS sender, never a field the provider or a peer
  supplied.
- **Last-resort KeyPackages.** Every key material request that succeeds
  brings the user's clients closer to their last-resort KeyPackages,
  whose reuse weakens the protection single-use KeyPackages give (RFC
  9420 §16.8). A provider SHOULD rate-limit key material requests per
  requester. A client SHOULD fetch key material only when it is ready to
  commit, and reuse a fetched KeyPackage when it retries the same
  Commit.
- **Unbind is not checked.** `Unbind` is not checked against the MLS
  group. A client that sends it while other clients of the account
  remain in the group cuts those clients off from the room: the provider
  stores no further FanoutMessage for them. They can rejoin by external
  Commit if the room's policy lets them.
- **Consent requests reach users.** Anyone on a peer provider can send
  the user a consent request, so requests are themselves a way to reach
  a user who has not agreed to be contacted. A provider SHOULD
  rate-limit requests per requester and per provider, and MAY drop
  requests without creating a record. A Consent record is visible only
  to its user, but a revoke tells the requester's provider that the user
  refused; a provider may withhold revokes (Section 11.4).
- **Welcomes are seen by all the user's clients.** A Welcome is stored
  for the account, so each of the user's clients receives it and can
  open only the part encrypted to its own KeyPackage. This exposes the
  Welcome's existence and size to the user's other clients only.
- **Uploaded blobs are public.** A blob's URL is its only credential
  (Section 12.1). A client uploads only ciphertext.
- **Hostile input.** Both ends decode strictly (Section 3.3) and check
  every limit before they decode or allocate: frame sizes (Section
  3.5), nesting depth, the items in a frame, the keepalive values
  (Section 13.1), and counts that cannot exceed the bytes left in the
  frame. A request that does not decode costs the sender its request,
  not the connection; a frame that is not a message of this version at
  all closes the connection.
- **Denial of service.** The provider bounds the requests outstanding
  per connection (Section 5.1), the time to the hello (Section 4.3),
  the uploads per account, the key material requests per account
  (Section 5.6), and may bound the connections per account (Section
  4.6). The keepalive (Section 13) closes connections whose
  far end is gone.
- **The keepalive asserts little.** A Pong proves the far end's read
  loop is turning, not that the provider can serve requests (Section
  13).

## 16. IANA Considerations

This document has no IANA actions. The stream is mimid's own and
registers nothing. The values it uses that a registry would otherwise
hold, the endpoint path, the message type names and the error codes,
are listed in Appendix B.

## 17. References

### 17.1. Normative References

- RFC 2119, RFC 8174: Key words for use in RFCs (BCP 14).
- RFC 4648: The Base16, Base32, and Base64 Data Encodings (§6, for room
  IDs).
- RFC 6455: The WebSocket Protocol.
- RFC 8610: Concise Data Definition Language (CDDL).
- RFC 8949: Concise Binary Object Representation (CBOR).
- RFC 9420: The Messaging Layer Security (MLS) Protocol.
- draft-ietf-mimi-protocol-07: More Instant Messaging Interoperability
  (MIMI) using HTTPS and MLS.
- draft-ietf-mimi-content-10: More Instant Messaging Interoperability
  (MIMI) message content.
- draft-ietf-mimi-room-policy-04: Room Policy for the More Instant
  Messaging Interoperability (MIMI) Protocol.
- draft-ietf-mls-extensions-11: The Messaging Layer Security (MLS)
  Extensions.
- draft-ietf-mls-ratchet-tree-options-02: Ways to convey the Ratchet
  Tree in MLS.

The drafts' texts are in `~/PROJECT/IETF/specs/`.

### 17.2. Informative References

- RFC 3986: Uniform Resource Identifier (URI): Generic Syntax.
- RFC 8620: The JSON Meta Application Protocol (JMAP): error code names.
- draft-atwood-jmap-chat-mimi-00: the JMAP draft whose provider
  capability this document replaced, and which defines the
  `unverified_abusive_messages` component (Section 8.8).
- draft-atwood-mimi-keepalive-00: the keepalive draft held in bead
  mimid-f9x4 (Section 13).
- Agora, `agora-spec/spec/11-transport.md` and `spec/13-encoding.md`:
  Mark Atwood's specification, source of the session and framing layer
  (Appendix C.3).
- docs/design/binary-live-stream-findings.md: the gaps in
  draft-atwood-jmap-chat-mimi-00 the stream found.

## Appendix A. Examples

Each example is one frame in CBOR diagnostic notation, then its exact
bytes in hexadecimal. The bytes are mimid-live's test fixtures
(crates/mimid-live/tests/fixtures), encoded by hand from the CDDL,
checked with Python cbor2 and decoded and re-encoded by the codec's
tests; their files carry a comment on every byte. Ids, positions, room
IDs and byte strings are illustrative: a position such as `"12.3"` is
opaque to the client.

### A.1. Hello

The client offers versions 1 and 2 and states its keepalive pair:

```
{"v": 1, "t": "ClientHello", "versions": [1, 2], "token": "tok",
 "minIntervalSeconds": 30, "maxIdleSeconds": 120}
```

```
a661746b436c69656e7448656c6c6f61760165746f6b656e63746f6b68766572
73696f6e738201026e6d617849646c655365636f6e64731878726d696e496e74
657276616c5365636f6e6473181e
```

The provider answers with version 2. The limits are example values,
which any hello may carry: this fixture's `maxRequestBytes` is
4 MiB + 64 KiB (4 259 840). mimid's own provider sends its constant,
2 × 4 MiB + 64 KiB (8 454 144; Appendix B):

```
{"v": 1, "t": "ProviderHello", "version": 2,
 "userUri": "mimi://a.example/u/alice",
 "roomIdPrefix": "mimi://a.example/r/",
 "hubSender": h'01', "cipherSuites": [1], "maxKeyPackages": 100,
 "maxMessageBytes": 16842752, "maxRequestBytes": 4259840,
 "storesAssets": true, "assetLifetime": 3600, "fetchesAssets": true,
 "acceptedRooms": true, "minIntervalSeconds": 30,
 "maxIdleSeconds": 120}
```

```
b061746d50726f766964657248656c6c6f617601677573657255726978186d69
6d693a2f2f612e6578616d706c652f752f616c6963656776657273696f6e0269
68756253656e64657241016c63697068657253756974657381016c726f6f6d49
64507265666978736d696d693a2f2f612e6578616d706c652f722f6c73746f72
6573417373657473f56d6163636570746564526f6f6d73f56d61737365744c69
666574696d65190e106d66657463686573417373657473f56e6d617849646c65
5365636f6e647318786e6d61784b65795061636b6167657318646f6d61784d65
737361676542797465731a010100006f6d61785265717565737442797465731a
00410000726d696e496e74657276616c5365636f6e6473181e
```

A version 1 hello that lists the credential types the provider
accepts, basic (1) and 61459 (0xF013):

```
{"v": 1, "t": "ProviderHello", "version": 1,
 "userUri": "mimi://a.example/u/alice",
 "roomIdPrefix": "mimi://a.example/r/",
 "hubSender": h'01', "cipherSuites": [1], "credentialTypes": [1, 61459],
 "maxKeyPackages": 100, "maxMessageBytes": 16842752,
 "maxRequestBytes": 4259840, "storesAssets": true,
 "assetLifetime": 3600, "fetchesAssets": true, "acceptedRooms": true}
```

```
af61746d50726f766964657248656c6c6f617601677573657255726978186d69
6d693a2f2f612e6578616d706c652f752f616c6963656776657273696f6e0169
68756253656e64657241016c63697068657253756974657381016c726f6f6d49
64507265666978736d696d693a2f2f612e6578616d706c652f722f6c73746f72
6573417373657473f56d6163636570746564526f6f6d73f56d61737365744c69
666574696d65190e106d66657463686573417373657473f56e6d61784b657950
61636b6167657318646f63726564656e7469616c5479706573820119f0136f6d
61784d65737361676542797465731a010100006f6d6178526571756573744279
7465731a00410000
```

### A.2. Subscribing

From a saved position:

```
{"v": 2, "t": "Subscribe", "id": 7, "since": "12.3"}
```

```
a4617469537562736372696265617602626964076573696e63656431322e33
```

After `cannotResume`, without `since`, naming the last stored message
handled in Chat `C1`:

```
{"v": 2, "t": "Subscribe", "id": 8, "after": {"C1": "M9"}}
```

```
a461746953756273637269626561760262696408656166746572a1624331624d
39
```

A new client, from the account's current position, with no replay:

```
{"v": 2, "t": "Subscribe", "id": 1, "fromNow": true}
```

```
a4617469537562736372696265617602626964016766726f6d4e6f77f5
```

A `Deliver`, and a `Position` carrying a member the CDDL does not name,
which a receiver ignores:

```
{"v": 2, "t": "Deliver", "messageId": "M1", "chatId": "C1",
 "fanout": h'0001'}
```

```
a561746744656c69766572617602666368617449646243316666616e6f757442
0001696d6573736167654964624d31
```

```
{"v": 2, "t": "Position", "state": "12.3", "zz": 0}
```

```
a4617468506f736974696f6e617602627a7a006573746174656431322e33
```

A `Barrier` on the subscribed connection (Section 6.8):

```
{"v": 2, "t": "Barrier", "id": 9}
```

```
a36174674261727269657261760262696409
```

A notice:

```
{"v": 2, "t": "Changed", "types": ["Consent", "KeyPackage"]}
```

```
a36174674368616e6765646176026574797065738267436f6e73656e746a4b65
795061636b616765
```

### A.3. Sending

```
{"v": 2, "t": "Send", "id": 300, "room": "mimi://a.example/r/x",
 "message": h'000102'}
```

```
a561746453656e6461760262696419012c64726f6f6d746d696d693a2f2f612e
6578616d706c652f722f78676d65737361676543000102
```

An `Ack` of a `Send` (`id` 301 here), and a refusal by the hub:

```
{"v": 2, "t": "Ack", "id": 301, "acceptedAt": 5, "messageIds": ["M1"]}
```

```
a561746341636b61760262696419012d6a61636365707465644174056a6d6573
7361676549647381624d31
```

```
{"v": 2, "t": "Error", "id": 9, "code": "epochTooOld", "currentEpoch": 4}
```

```
a56174654572726f726176026269640964636f64656b65706f6368546f6f4f6c
646c63757272656e7445706f636804
```

### A.4. Records and Limits

An `Ack` of a `ListChats`:

```
{"v": 2, "t": "Ack", "id": 5, "state": "s1",
 "chats": [{"chatId": "C1", "room": "mimi://a.example/r/x",
            "bound": true, "accepted": false}]}
```

```
a561746341636b6176026269640565636861747381a464726f6f6d746d696d69
3a2f2f612e6578616d706c652f722f7865626f756e64f5666368617449646243
31686163636570746564f4657374617465627331
```

An `UpdateConsent` that clears the decision, returning the scope to the
provider's policy:

```
{"v": 2, "t": "UpdateConsent", "id": 2, "consentId": "c1",
 "decision": null}
```

```
a561746d557064617465436f6e73656e7461760262696402686465636973696f
6ef669636f6e73656e744964626331
```

A rate-limited request:

```
{"v": 2, "t": "Error", "id": 7, "code": "rateLimited", "retryAfter": 2}
```

```
a56174654572726f726176026269640764636f64656b726174654c696d697465
646a7265747279416674657202
```

## Appendix B. mimid's Values

Every value here is INVENTED, NOT FROM SPEC unless it says otherwise.

| What | Value | Where decided |
|---|---|---|
| Endpoint path | `/mimid/live` | decision mimid-1wgh.77 |
| Version | 2; hellos 1 | bead mimid-mm42 |
| `maxMessageBytes` | 16 MiB + 64 KiB (16 842 752): mimid's largest blob, 16 MiB, plus room for the frame | decision mimid-1wgh.78 |
| Largest `FetchAsset` answer | `maxMessageBytes` − 32 octets (16 842 720): the answer is one frame, so the `data` limit is the frame limit less the largest `Ack` envelope (a four-member map, `v`, `t`, a `u64::MAX` `id`, and the `data` member's key and four-octet byte-string length). A larger asset is `tooLarge` before its body is read where the length is known; proxyDownload keeps its own 64 MiB | bead mimid-hehk.305 |
| `maxRequestBytes` | 2 × 4 MiB + 64 KiB (8 454 144): two MLS objects of 4 MiB, more than two of `maxMlsObjectSize`, the most one request carries (`CreateRoom`'s GroupInfo and ratchet tree) | decision mimid-1wgh.78, updated for findings log F10 |
| Largest `ClientHello` decoded (Section 3.5; `MAX_HELLO_BYTES`) | 8 KiB (8 192); a larger one is `tooLarge` before decoding, and before its payload is read once a frame header announces more (bead mimid-hehk.300). mimid's own hello is about 120 octets with its 43-character token; the rest is room for a provider's longer bearer token (a JWT) and for members a later version adds | beads mimid-hehk.11, mimid-hehk.277, mimid-hehk.300 |
| `maxMlsObjectSize` | 4 MiB − 64 KiB (4 128 768): the 4 MiB body cap of mimid's MIMI routes less room for the envelope an object travels in to and from the hub | findings log F10; bead mimid-e64f.18 |
| CBOR nesting depth | 16 | decision mimid-1wgh.76 |
| CBOR items in one frame (Section 3.3; `cbor::MAX_ITEMS`) | 2^20 (1 048 576), every array element, map key and map value counted, a frame past it refused as one that does not decode (Section 3.3): a decoded tree of at most about 32 MiB. The largest legitimate frames are far under it except a `ListChats` or `ListConsent` answer of more than about 70 000 entries | bead mimid-hehk.277 |
| Outstanding requests | 16 per connection | decision mimid-1wgh.78 |
| Connections per account (Section 4.6) | 2 per client bound to the account's user, plus 2 (`ACCOUNT_CONNECTION_SLACK`: a device not yet bound), counted at each hello; past it the oldest is closed with `rateLimited` and a `retryAfter` drawn from `[retry_after_s, 2 × retry_after_s)` of `[admission]`. An account's requests waiting for its places are capped at that number × 16 (the outstanding requests per connection) unless `[admission] account_waiting` sets a number | bead mimid-hehk.299 (Mark, 2026-12-12: option B) |
| Hello deadline | 10 s | decision mimid-1wgh.73 |
| Client request timeout | 30 s for an ordinary request and the hello (mimid's agent); an `Upload` gets 30 s plus one second per whole 64 KiB of its request frame, so one under 64 KiB keeps 30 s; a `FetchAsset` gets the same for the largest answer frame, because its request names no size; at `maxMessageBytes` either is 287 s (bead mimid-hehk.287); for `Subscribe`, 30 s with no `Deliver` (Section 6.2); a late answer to a request whose frame was written by then is dropped, the connection kept; one whose frame was not written ends the connection | beads mimid-hehk.138, mimid-hehk.147, mimid-hehk.287 |
| Bound on one agent write | the idle tolerance of the provider's keepalive pair, or the 120 s of the pair the agent offered when the provider stated none; a write that does not finish in it ends the connection; a caller waits at most its request's deadline for room in the writer's queue (30 s, or the transfer deadline) (mimid's agent) | bead mimid-hehk.147 |
| Idle period of the agent's connection for attachments | 30 s (mimid's agent; Section 4.6) | decision mimid-1wgh.184 |
| Reopening the agent's connection for attachments after a failed open | after a delay drawn from `[c / 2, c]`, `c` doubling from 1 s to 60 s with each failed open in a row; transfers meanwhile fail without opening (mimid's agent) | bead mimid-1wgh.177.1.40.8 |
| Reopening the agent's connection after it was lost | a sync woken after a delay drawn from `[c / 2, c]`, `c` doubling from 1 s to 60 s (`RETRY_MIN`, `RETRY_MAX`) while no connection is open, back to 1 s after losing a connection the provider spoke on after its hello; a request in between opens one at once, except during the `rateLimited` wait in the next row (mimid's agent) | bead mimid-1wgh.177.1.13 |
| Waiting to reopen the agent's connection after a connection-level `rateLimited` (Section 4.6) | the longer of the usual reconnection delay and `retryAfter`, with `retryAfter` capped at `RETRY_MAX` (60 s); an absent or zero `retryAfter` changes nothing, and the usual doubling continues afterwards (mimid's agent) | bead mimid-hehk.333 |
| Waiting after `rateLimited` (Section 5.6) | a delay drawn from `[c / 2, c]`, `c` doubling from 1 s, or `retryAfter` if longer; at most 3 waits; a `retryAfter` over 30 s is the caller's error at once (mimid's agent) | beads mimid-e64f.21, mimid-1wgh.177.1.40.8 |
| Holding an outbox entry after a `rateLimited` the stream gave up on (Section 5.6) | its room's entries are not sent again until `retryAfter` (at least the first wait above) has passed, by a not-before kept in memory; other rooms go on (mimid's agent) | bead mimid-xqh1 |
| Retrying a received attachment whose `FetchAsset` failed for a reason that may pass | at a later sync, after a delay drawn from `[c / 2, c]`, `c` doubling from 30 s to 1 hour, or `retryAfter` if longer; given up after 12 attempts; at most 256 kept and 8 tried per sync (mimid's agent). The 256 are shared fairly: each room has its share (`retry::per_room(rooms)`), and when full a new failure of another room replaces the newest entry of the room holding the most (bead mimid-hehk.296) | beads mimid-1wgh.14.5, mimid-1wgh.177.1.40.8, mimid-hehk.296 |
| When the agent lists each kind (Section 7) | `ListChats`, `ListKeyPackages` and `ListConsent` only after a `Changed` naming the kind or a `Subscribe` `Ack`, which marks every kind changed, and again after a list of the kind that failed; `ListConsent` also when none has answered yet; `ListKeyPackages` also after a top-up that ended short of its target; `ListClients` whenever a front end asks for the user's devices. No timer lists again. The lists go through the agent's connection without its MLS state locked (mimid's agent) | bead mimid-1wgh.177.1.40 (Mark, 2026-12-02: no relist timer) |
| `cipherSuites` | `[1]` | |
| `credentialTypes` | `[1, 61459]`: basic and the did:webvh credential type at draft-atwood-mls-didwebvh-credential-01's interim private-use code point 0xF013; the configured one in place of 61459 when `[did_webvh] credential_type` is set. Absent only from a server without KeyPackages. Not invented: the types are what the upload check accepts, the code points RFC 9420 §17.5's and the draft's | bead mimid-1wgh.177.1.6 |
| `maxKeyPackages` | 97 by default, configurable | |
| Destroying expired KeyPackages (Section 9.2) | by the sweep every hour (`client_idle::IDLE_SWEEP_INTERVAL`), 100 per transaction, each account that lost one told by `Changed`; also the account's own at each publish. Left out of the list and the count at once. No renewal before expiry | bead mimid-hehk.312 |
| Renewing KeyPackages before they expire (Section 9.3) | mimid's agent destroys, before each top-up, its own whose `not_after` is within its sync interval plus `KEY_PACKAGE_EXPIRY_MARGIN` (1 hour) of now, the lead capped at half the KeyPackage's lifetime, and the top-up replaces them | bead mimid-hehk.320 |
| `maxKeyPackageLifetime` | 365 days + 1 hour | decision mimid-1wgh.7.25 |
| `messageRetention` | 7 days by default, configurable, or unlimited | decision mimid-1wgh.82 |
| Key material limit | per account, a bucket of 30, refilled one per second; `retryAfter` the whole seconds until a token is back, at least 1 | bead mimid-e64f.21 |
| Concurrent uploads | 4 per account; over it, `rateLimited` with `retryAfter` 1 | bead mimid-1wgh.177.1.27 |
| Keepalive pair | 30 s and 120 s, both ends | decision mimid-1wgh.137 |
| Keepalive cap | 86 400 s per value | bead mimid-mm42 |
| Accepted record | private metadata namespace `mimid.reviewcommit.com`, `{"accepted": true}` | decision mimid-1wgh.63 |
| Asset URL | `<base URL>/assets/<blobId>` | |
| Largest FanoutMessage `timestamp` stored | 2^48 − 1 ms | decision mimid-1wgh.12.26 |
| Position | `s.m.g`, decimal (Section 6.4) | decision mimid-1wgh.75 |
| Message types | the `t` values of Section 14 | decision mimid-1wgh.77 |
| Error codes | Section 5.4 | decision mimid-1wgh.79 |

The implementation, at the time of writing: the codec and keepalive
arithmetic in crates/mimid-live; the provider's side in
crates/mimid-server (the `stream` module and the core functions it
calls); the agent's side in crates/mimid-agent-core (`stream.rs`, and
`provider.rs` for what each answer means).

## Appendix C. Design History and Rationale

This appendix keeps the reasoning behind the choices above, and the
parts of the first version of this note that no longer describe the
protocol. AGENTS.md asks that the only copy of a decision's reasoning
not be destroyed.

### C.1. The Stream's First Purpose, and Decision mimid-1wgh.177

As first written on 2026-11-20 (against main at eedc290 and 3d4676a;
decision mimid-1wgh.72), the agent talked to its provider through JMAP:
draft-atwood-jmap-chat-mimi-00 over HTTPS, with a bearer token. That
draft was Mark's proposal for the standard client-provider protocol of
MIMI, MIMI protocol-07 covering only provider to provider.

The live stream was a second binding of the same client-provider
operations, CBOR over one WebSocket, and its purpose was to find gaps in
draft-atwood-jmap-chat-mimi-00. Writing every operation again without
JMAP's conventions (Session, `/get` and `/changes`, state strings,
base64url in JSON, SetErrors) would show what the draft left to JMAP
and what it did not say at all. "It is a second binding, not a faster
one":

- JMAP stayed the standard and the agent's default; the stream sat
  behind a configuration switch on both ends (C.4).
- The stream covered the whole draft, not only receiving (C.6).
- Both bindings called the same server functions, so they could differ
  in shape but not in behaviour (C.5); integration tests ran the same
  scenarios over both and required the same results (C.8).
- The main output was the findings log,
  docs/design/binary-live-stream-findings.md: one entry per gap, with
  the draft's text, how each binding handled it, and proposed draft
  text.

How the agent heard of new messages then: `Agent::receive` called
`Message/changes` from its saved Message state, then `Message/get` of
the new ids with `properties: ["body"]`, each body one FanoutMessage in
base64url; the daemon called it on each StateChange of the server's
EventSource (bead mimid-ak29), at once after a local write, and every
`sync_interval_ms`, 30 s by default, as a fallback. The agent kept
`message_state` and `handled` (the Message ids after that state already
processed). Every other operation was one JMAP method call.

On 2026-12-01 Mark decided that the agent reaches mimid-server only over
the live stream, that the JMAP binding between them goes, and that
draft-atwood-jmap-chat-mimi-00 shrinks to its conversion rules
(decision mimid-1wgh.177, epic mimid-1wgh.177.1). That decision
superseded the purpose above and the configuration switch: with one
binding there is nothing to compare. Asked where the stream's operation
semantics would then be specified, Mark answered "stick with
binary-live-stream but make it as readable as an ID". This document is
that rewrite. The findings log stays as a record; its purpose ended
with the decision.

### C.2. Alternatives Considered

What else could have served the first purpose. CBOR over WebSocket was
the smallest binding that was not JMAP and the closest to MIMI's own
encodings (C.7 question 1).

- **JMAP + EventSource.** This existed on the server. The agent could
  follow `eventSourceUrl` and run `Message/changes` on each StateChange.
  That removes the poll delay with almost no new protocol (bead
  mimid-ak29 did this). It keeps two round trips per wake-up and
  base64url bodies, and it stays text.
- **COSE.** A signing and encryption format for CBOR (CBOR's JOSE), not
  a protocol. It adds nothing here: MLS gives end-to-end protection and
  TLS protects the connection.
- **Protobufs.** An encoding swap. It still needs a hello, request ids
  and an Ack/Error layer, and it brings codegen and a second schema
  language next to TLS-presentation and CDDL.
- **gRPC.** Bidirectional streams, request matching and status codes are
  built in. But it needs HTTP/2, codegen, and grpc-web for any browser
  client, and it does not fit MIMI's CBOR/CDDL world (mimi-content is
  CBOR). docs/design/air-api-comparison.md §6 sketches one anyway.
- **CBOR over WebSocket (chosen).** One framing rule, a few CDDL maps,
  and an existing design (Agora) to copy. CBOR carries the TLS-encoded
  MLS bytes as opaque byte strings. WebSocket runs over the same TLS
  listener and HTTP stack as the rest of the provider, so the token
  check can stay where it is.

### C.3. What Came From Agora

The session and framing layer comes from Mark's Agora spec,
`agora-spec/spec/11-transport.md` §11.2, §11.4 and §11.6, with the
split of §11.8.8 and the CBOR conventions of `spec/13-encoding.md`
§13.1 and §13.2. Agora is all rights reserved by Mark; this note reuses
it with his permission and cites it section by section.

Taken as is:

- **Messages.** Each message is one CBOR data item, a map with text
  keys; no JSON on the stream (Agora §11.4). Section 3.3.
- **`v` and `t`.** Every message has the negotiated version and its
  name; an unknown `v` is discarded, unknown keys ignored, an unknown
  `t` answered by the provider with `badMessage` and ignored by the
  client (Agora §11.4 "Common members", §13.2). Section 3.4.
- **Framing.** One message per binary WebSocket message, no prefix; a
  text message closes the connection (Agora §11.2, §11.4 "Framing").
  Section 3.2.
- **Hello.** `ClientHello` lists versions, the provider answers with the
  highest common one or `unsupportedVersion`; nothing else before the
  hello exchange ends; the hellos keep their v1 form in every later
  version (Agora §11.6 "Client Hello"). Section 4.
- **Request ids.** Unique among the client's outstanding requests; one
  `Ack` or one `Error` each (Agora §11.4 "Request IDs"). Section 5.1.
- **Errors.** One registry of codes; `detail` diagnostic, not for
  display; an `Error` without `id` concerns the connection (Agora
  §11.4, "Error"). Section 5.3.
- **Exact bytes.** Payloads travel as the exact bytes their sender
  encoded; no side re-encodes them (Agora §11.4 first paragraph,
  §13.1). Section 3.3.
- **Size cap.** A named limit, stated in the hello (Agora §11.4
  "Size"). Section 3.5.
- **Version surface.** The stream version is separate from any version
  in the endpoint path (Agora §11.6, §13.2 registry). Section 3.1.

Where the stream differs from Agora's conventions:

- Times are uint milliseconds since the UNIX epoch, as protocol-07 has
  them, not RFC 3339 text (Agora §13.1 "Common value encodings").
- Decoding is strict, as AGENTS.md asks and Mark chose (C.7 question
  5); key order stays free on input, as in Agora §13.1, and output uses
  the RFC 8949 §4.2.1 order.
- Welcomes travel on this stream, as `Deliver`s (compare Agora §11,
  opening).

Left out, because Agora's relay is blind (it never learns who a client
is; Agora §11.6, first paragraph) while a MIMI provider holds the
user's account, stores the user's FanoutMessages and speaks for the
user to hubs:

- the no-client-auth rule and the per-envelope `admissionSig`;
- channel tokens, `Subscribe` by token, `unknown-token`,
  `token-withdrawn`, `token-rotated`;
- proof-of-work admission (`AdmissionChallenge`, `AdmissionProof`); the
  bearer token is the admission;
- `PinInstruction` (retention is the provider's own policy);
- `PushRegister` and the push proxy (Agora §11.7); mimid's push is the
  agent's own Web Push to its IRC clients (agent-frontends.md §7.35),
  not a provider push proxy (decision mimid-1wgh.12.30);
- relay federation and gossip; providers federate with protocol-07;
- datagrams for loss-tolerant traffic (Agora §11.4 "Framing"), which
  need WebTransport (Appendix D).

### C.4. The Configuration Switch

Until decision mimid-1wgh.177 the stream was off by default on both
ends (decision mimid-1wgh.80):

- **Server:** `live_stream = true` in mimid-server's configuration
  served the route; it was `false` by default, and the route then did
  not exist (`404`).
- **Agent:** `binding = "stream"` in mimid-agent's configuration, or
  `Binding::Stream` in `AgentConfig`, made the agent use the stream for
  every operation; `"jmap"` was the default.

Nothing ran in production, so there was no fallback from one binding to
the other: an agent set to the stream failed if the server did not
serve it. Decision mimid-1wgh.177 supersedes the switch; its removal is
plan step 2 of epic mimid-1wgh.177.1. Both keys are now refused at
start as unknown, so a configuration that still sets one fails loudly.

### C.5. One Behaviour, Two Shapes

While both bindings existed, each JMAP method of the draft in
mimid-server became two layers:

- a core function in the method's file that took the decoded arguments
  (bytes, not base64url; typed values, not JSON) and the authenticated
  account, did every check and the work, and returned a typed result or
  a `JmapError` / SetError;
- the JMAP handler, which read the JSON arguments into that call and
  wrote the result as JSON.

The stream handler called the same core function and wrote the result
as CBOR; an error's `type` became the `Error` `code` of the same name
(decision mimid-1wgh.79). Where the JMAP layer itself refused something
(a body over `maxSizeRequest`, a bad `accountId`), the stream had its
own check (Sections 3.5, 4.4). That is why the stream's error codes
carry JMAP's names.

### C.6. The Mapping to draft-atwood-jmap-chat-mimi-00

Every method of the draft's provider capability, and the stream message
that took its place. Kept as a record and for readers who know the
draft.

| Draft | Stream |
|---|---|
| Session, mimi capability (§capability) | `ClientHello` / `ProviderHello` |
| Authentication (base draft §Authorization) | `token` in `ClientHello` |
| `KeyPackage/get` (§keypackage) | `ListKeyPackages` |
| `KeyPackage/set` create | `PublishKeyPackage` |
| `KeyPackage/set` update (always `forbidden`) | none: KeyPackages are immutable |
| `KeyPackage/set` destroy | `DestroyKeyPackage` |
| KeyPackage handed out (§keypackage-claim, StateChange) | `Changed` `KeyPackage` |
| `Client/get` (§client) | `ListClients` |
| `Client/changes` | `Changed` `Client`, then `ListClients` |
| `Client/set` destroy | `DestroyClient` |
| `KeyMaterial/fetch` (§keymaterial-fetch) | `FetchKeyMaterial` |
| `Consent/get` (§consent) | `ListConsent` |
| `Consent/changes` | `Changed` `Consent`, then `ListConsent` |
| `Consent/query` | none: the client filters `ListConsent` |
| `Consent/set` (§consent-set) | `CreateConsent`, `UpdateConsent`, `DestroyConsent` |
| Consent from other providers (§consent-received) | `Changed` `Consent` |
| `Chat/get`, `roomId` (§chat-roomid) | `ListChats` |
| `Chat/set` `privateMetadata` (metadata-05; decision mimid-1wgh.63) | `SetChatAccepted` |
| `Chat/set` of name, members (refused) | none |
| `Room/create` (§room-create) | `CreateRoom` |
| `Room/update` (§room-update) | `Update` |
| `Room/send` (§room-send) | `Send` |
| `Room/reportAbuse` (§room-report-abuse) | `ReportAbuse` |
| `Room/unbind` (§room-unbind) | `Unbind` |
| `GroupInfo/fetch` (§groupinfo-fetch) | `FetchGroupInfo` |
| `Message/changes` + `Message/get` (§fanout-messages) | `Subscribe`, `Deliver`, `Position` |
| `Message/get` of every Message, first sync | `Subscribe` without `since` |
| `Message/query` by `id` with `anchor` after `cannotCalculateChanges` (findings F12) | `Subscribe` with `after` |
| StateChange for `Message` (base draft §Push) | `Deliver` |
| `Message/set` (refused) | none |
| Blob upload (RFC 8620 §6.1) and `assetUrl` | `Upload` |
| `assetDownloadUrl` | `FetchAsset` |
| `Message/reportAbuse` (for a converting party) | none |

Shape differences a reader of the draft should know:

- A hub's refusal is an `Error`, not a successful method response with
  a `responseCode` (Section 5.5).
- `FetchKeyMaterial` returns only the whole KeyMaterialResponse; the
  draft also split it into `userStatus`, `userUri` and `clients`
  (findings log F5).
- `CreateRoom`'s `Ack` returns only `chatId`.
- Records are named by what MIMI and MLS already name them by where
  they can: a KeyPackage by its KeyPackageRef, a room by its room ID.
  A stored message, a Chat, a Consent record and a Client record are
  named by the provider's ids, because nothing in MIMI names them (a
  Client's signature key would do, but the record's id is what
  `ListClients` gives the client to pick from).
- The stream does not carry a Chat's `name` or `parentRoomId`, or
  `assetUrl` as a template (the `Upload` `Ack` gives the URL). It
  carried no `credentialTypes` either until bead mimid-1wgh.177.1.6
  added it to `ProviderHello`, with the draft's meaning.
- `Barrier` (Section 6.8; decision mimid-1wgh.183) has no counterpart
  in the draft: there each `Message/changes` call answered with every
  change up to its `newState`, so every call was such a point.
- `Subscribe` `fromNow` (Section 6.2; bead mimid-1wgh.177.1.38) has
  none either: a JMAP client read the current `Message` state from any
  `Message/get` without being sent the Messages.

### C.7. Questions Answered by Mark

All six answered by Mark on 2026-11-20, each a decision bead under
mimid-1wgh (C.8). On the same day Mark set the first purpose (C.1),
which put sends, room creation, KeyPackages, key material, consent and
notices in version 1.

1. **Build it now, or wait for a concrete need?** Build the stream now,
   not the EventSource step first. The alternative was to make the agent
   follow the server's EventSource and run `Message/changes` on each
   StateChange, a small change to code that existed, and to build the
   stream only once something showed the remaining costs mattered:
   measured round-trip latency, base64 cost on large Commits or
   Welcomes, a mobile client, or a second implementation that wanted it.
2. **Token in the hello, or on the upgrade header?** In the
   `ClientHello`, checked by the same code as the JMAP `Account`
   extractor (decision mimid-1wgh.73). The header form needs no new
   check code but shuts out browser clients, whose WebSocket API cannot
   set headers.
3. **Is the hub's answer on a later `Send` synchronous?** A `Send` is
   answered once the hub answers, with one `Ack` carrying `acceptedAt`
   and `frank`, or one `Error` carrying the refusal; other traffic flows
   meanwhile, so nothing blocks behind a slow hub (decision
   mimid-1wgh.74). Section 5.5 applies the same rule to every request
   that goes to a hub.
4. **Position as the JMAP Message state string?** Yes (decision
   mimid-1wgh.75); whether it held up is recorded in the findings log
   (F1). The agent kept no new kind of state, and JMAP and the stream
   met at one value. With JMAP gone between agent and provider, the
   position is described as an opaque string (Section 6.4).
5. **Strict CBOR decoding?** Strict: reject duplicate keys, indefinite
   lengths, non-shortest integers and trailing bytes; accept any key
   order (decision mimid-1wgh.76).
6. **Does this ever become an Internet-Draft?** Not now. Keep it
   mimid's own until a second implementation wants it. If one does, it
   would have been a companion to draft-atwood-jmap-chat-mimi, and Agora
   would be cited once it is CC-BY. Decision mimid-1wgh.177 kept the
   answer: this document reads like an Internet-Draft but stays mimid's
   own.

Two choices considered for authentication and not taken (C.7 question
2 took the first):

- `Authorization` header on the WebSocket upgrade. It reuses the
  extractor without change, but browsers cannot set it.
- A token bound to the TLS connection: the client sends HMAC(token, TLS
  exporter value, RFC 8446 §7.5) instead of the token, so a token copied
  off one connection would not work on another. It did not help while
  the same token travelled as a plain bearer on JMAP (Appendix D).

### C.8. The First Implementation Plan and Its Tests

Each step had its own commits and its own bead under mimid-e64f; every
gap found on the way went into the findings log.

1. The note; the decisions as beads under mimid-1wgh, one for each of
   Mark's answers and each INVENTED value (mimid-1wgh.72 purpose and
   scope, .73 token, .74 hub answers, .75 positions, .76 CBOR, .77
   endpoint, messages and identifiers, .78 limits, .79 error codes,
   .80 configuration switch); the findings log, seeded.
2. A pure crate, `mimid-live`, for the stream's types and strict CBOR
   codec: sync, no I/O, limits as named constants. Fixtures from outside
   the code: CBOR encoded by hand from the CDDL with byte comments,
   cross-checked with Python `cbor2`, with a PROVENANCE file. Decode,
   compare, re-encode, require identical bytes. Hostile-input tests.
3. mimid-server: split each draft method into core and JMAP layer
   (C.5); the WebSocket route behind `live_stream`; hello and token
   check through the `Account` extractor's code; every request of C.6.
4. mimid-agent-core and mimid-agent: the provider client became one
   interface with a JMAP and a stream implementation, chosen by
   configuration, JMAP by default. Only `Store::sync` calls
   `Agent::receive` and `Agent::acknowledge`, on either binding.
5. The side-by-side tests below.
6. The findings log, filled as the steps went.

The tests as planned:

- **Same scenarios, same results.** crates/mimid-agent-core/tests/bindings.rs
  ran the two-agent scenario of tests/two_agents.rs (publish, host,
  refused and allowed consent, invite, join, both send, restart, a
  message received but not acknowledged comes again, leave) three
  times against one server that served both bindings: both agents on
  JMAP, both on the stream, and one on each, and required the three
  records of what the agents reported to be equal. Plan step 4 of epic
  mimid-1wgh.177.1 ports or drops these.
- **The daemon.** crates/mimid-agent/tests/push.rs: two daemons on the
  stream with an hour's poll interval exchange a Welcome and messages,
  woken by the stream alone.
- **Stream only:** no gap and no duplicate across reconnects, including
  a crash after a `Deliver` was handled but before its position was
  saved; a membership change while subscribed, whose Welcome and newly
  visible messages arrive; a frame over each limit and one at it; a
  wrong, malformed or revoked token, also while connected; hostile
  frames (text frames, duplicate keys, a second hello, an unknown `t`
  answered with its `id`, unknown versions) and, in the codec,
  indefinite lengths, non-shortest integers, trailing bytes, deep
  nesting, items at and past the cap, invalid UTF-8 and every one-byte corruption of a frame; the
  keepalive pair at and past the rule's boundary, a zero, half a pair, a
  value past the cap and `u64::MAX`, the pacing, the jitter's bounds and
  the two unanswered probes, a `ClientHello` that breaks the rule, a
  client probed on the pair it stated, and one that states none probed
  on the provider's.

### C.9. The JMAP Session Capability

While the provider served a JMAP Session, a server with the stream on
also advertised it there, so that a JMAP client could find it (Mark
2026-11-21 on decision mimid-1wgh.77): the Session's `capabilities` had
the vendor capability `tag:reviewcommit.com,2026:mimid:live`
(INVENTED, NOT FROM SPEC; an RFC 4151 `tag:` URI under the same
authority as mimid's problem types, which RFC 8620 §2 allows for a
vendor capability), whose value is `{"url": "<the stream's ws or wss
URL>"}`, built from the server's base URL as the agent builds it. The
capability defines no methods. The stream never depended on it: a
client that knows the base URL opens the stream without reading JMAP,
and what the Session's mimi capability said, the `ProviderHello` says.

### C.10. Version 1

Version 1 was this stream with one compiled-in keepalive interval at
each end. Version 2 carries the keepalive's two intervals in the hello
instead (bead mimid-mm42), which changed the hello's shape, so `v` is 2
in every message but the hellos, which keep their version 1 form.
Version 1 is not spoken: nothing ran in production, so there is no
fallback.

### C.11. Changes Within Version 2

A clean-room client written from this document alone (findings S1 to
S16, 2026-12-02) found gaps and contradictions, which Mark settled on
2026-12-02 (beads mimid-1wgh.177.1.25, mimid-1wgh.177.1.26,
mimid-1wgh.177.1.38). They changed version 2 in place, without a new
version number, because nothing deployed speaks it yet:

- A map key that is not text is refused (Section 3.3), where Section 14
  had said such members were ignored.
- Section 5.1 says which malformed frames are answered with their `id`;
  Section 4.3 rule 3 names an empty `versions`.
- mimid's `clientId` hashes the SignaturePublicKey with its length
  prefix (Section 10.1; decision mimid-1wgh.7.8, amended).
- Only the sender's copy is promised stored at a `Send` or `Update`
  `Ack` (Section 6.1 rule 4).
- A `messageId` is unique within its Chat only (Section 6.1 rule 7).
- `Barrier` (Section 6.8; decision mimid-1wgh.183) and `Subscribe`
  `fromNow` (Section 6.2) were added. An older provider ignores
  `fromNow` and replays the whole store, and answers `Barrier`
  `badMessage` as an unknown `t` (Section 3.4).
- `GetConsentPolicy` and `SetConsentPolicy` (Section 11.8; decision
  mimid-1wgh.369) were added, still in version 2 because nothing
  deployed speaks it yet. Every request is version-checked before its
  type is read, so an older provider answers `badMessage` as an unknown
  `t`, and a client offering only version 1 shares no version with one
  that serves them.
- Section 4.6 states that a client MAY open several connections for one
  account and that a connection need not subscribe, which mimid's
  provider already allowed; mimid's agent moves attachments to a
  second, unsubscribed connection (decision mimid-1wgh.184, 2026-12-02).
  Nothing on the wire changed.

## Appendix D. Later, If Needed

Each would get a version bump or new `t` values negotiated in the
hello.

- **WebTransport.** One bidirectional stream carrying a CBOR sequence
  (RFC 8742), as Agora §11.1 and §11.4. Needs HTTP/3 in mimid-server.
- **Datagrams.** For typing and presence, as Agora §11.4 and §5.3: no
  `Ack` for a datagram, never a `Deliver` of a FanoutMessage. mimid has
  no typing or presence, and MIMI defines none.
- **Exporter-bound token** (C.7).
- **Several subscriptions or per-room filters.**
- **Chunked uploads**, if blobs grow past what one frame should hold.
- **A probe of service**, not only of the carrier: draft-atwood-mimi-keepalive-00's
  own `KeepAliveRequest`, which the serving component must answer, is
  not on this stream (Section 13).
