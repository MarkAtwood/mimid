# A protocol between the agent and its front ends

Design note of 2026-11-29, against main at 16bf77a8. Decision
mimid-1wgh.173. §4.1 to §4.4, the wire, were added on 2026-12-04 with
the crate `mimid-frontend` (bead mimid-wmdj.1.1), under the plan in bead
mimid-wmdj.1 and decisions mimid-1wgh.261 to mimid-1wgh.272.

## 1. Purpose

mimid-agent runs its front ends inside its own process. The daemon
builds one `mimid_agent_store::Store` and hands it to the JMAP Chat
bridge (`mimid-agent-jmap`) and the IRC front end
(`mimid-agent-irc`), which call its methods directly and subscribe to
its change feed by function call.

This note is the protocol that lets a front end be its own program
instead, speaking CBOR to the agent over a local transport. Mark asked
for it on 2026-11-29, having asked twice before and been argued at
rather than answered.

What it is for:

- **A front end can be written in any language.** The agent's plaintext
  boundary becomes a thing with a definition, rather than a Rust trait,
  so someone else can write a front end against mimid and show that the
  architecture holds. For a reference implementation that is the point,
  not a refinement of it.
- **A big front end does not grow the agent.** The XMPP front end
  (epic mimid-wmdj, decision mimid-1wgh.164) is the next one and is
  large. IRC is 22,634 lines and the JMAP bridge 10,912 inside the
  daemon already.
- **A libpurple plugin can be plain C.** purple-mimi returns as a
  client of this protocol (decision mimid-1wgh.200), so the wire needs a
  C-friendly CBOR profile: length-prefixed frames, definite lengths,
  text keys, no tags or floats. It is §4.2.
- **A front end that crashes does not take the MLS state with it.**
  This is a consequence and not the reason. The reason it is not the
  reason is in §2.

What it is **not**: it is not a binding of any draft, and nothing in it
goes to a working group. Compare mimid-live, the protocol between agent
and provider, whose operations began as a binding of
draft-atwood-jmap-chat-mimi-00's provider capability, written to find
gaps in that draft (decisions mimid-1wgh.72, mimid-1wgh.177): every
message of that stream answers to something someone proposed. Here
there is nothing to answer to. The whole protocol is INVENTED, NOT FROM
SPEC, and its only judge is whether a front end is pleasant to write
against.

## 2. Two arguments not to make again

Both were made against this split before, by Claude, and both were
wrong. They are written down so the next reader does not have to
rediscover it.

**"The front ends share the save's transaction."** There is no database
requirement here. What exists is `Frontend::before_save`, one of the
two methods of that trait, and it exists because the IRC front end
keeps its nicks and channel names inside each record's `ext["irc"]`: a
save therefore has to call back into the front end to bring that `ext`
up to date before it writes the records. That is a consequence of
storing one front end's state inside another component's records. Move
the front end out of the process and the `ext` map for it stops
existing -- its names live in its own database -- so there is no shared
write and nothing to commit jointly. No two-phase commit appears
anywhere in this note.

**"Plaintext in another process is a new exposure."** `mimid-agent-irc`
shares a process with the MLS private keys today. A front end holding
only plaintext, in a process that holds no key material, is less
exposed than what ships. The matter is degree and not kind, and the
degree goes the other way.

## 3. What the boundary is

Smaller than the code it serves.

| Piece | Size |
|---|---|
| The `Frontend` trait | 2 methods: `before_save`, `named_blobs` |
| `Change` variants to encode | 25 |
| `action.rs` public functions | 64, of which the user's own actions are about 40 |
| `ext["irc"]` call sites to move | none: every name access is behind `NameStore`; `ExtNames` keeps it in `ext["irc"]` in process, `DbNames` in `irc.sqlite` outside it |
| The front ends themselves | one source: they call `StoreApi` and `Authenticator`, implemented by `Store` and `Logins` in process and by a client over the socket |
| What `mimid-agent-irc` calls on its `StoreApi` | 40 methods, with `ping` and `blob_put`, `blob_get`, `blob_info` in place of `agent()` and `blobs()`; `too_large` has no `Store` counterpart |
| What it calls on its `Authenticator` | 8 methods: `api::Authenticator` (`check_plain`, `scram_start`, `scram_finish`, `changes`, `is_active`, `note_used`, `first_use`, `limiter`); `add` is the `*mimid` service's |

The two traits are in `mimid-agent-store`; in process `Store` implements
`StoreApi` and `Logins` implements `Authenticator`, and
`mimid_frontend_client::Client` implements both over the socket (bead
mimid-wmdj.1.2); a test reads `mimid-agent-irc`'s source and fails on a
call either trait lacks.
What a front end can answer from the records it holds stays a plain
method; what writes, needs the agent or needs a key only the agent
holds is a boxed future, because over the socket it is a request. A
record goes out as its serde JSON form without `ext` (and the system
Chat's `contactExt`), and nothing of the user's self room goes out at
all, even if a record of it existed (`mimid_agent_store::projection`;
decision mimid-1wgh.261). The `*mimid` commands a front end sends run
at the agent through `service::run_for_socket`, which names users by
URI or `name@domain` only (decision mimid-1wgh.265).

### 3.1 The change feed is already the subscription

This is the strongest sign the split is natural rather than forced.
`mimid-agent-store`'s `feed` already gives every change a sequence
number; a subscriber keeps the last number it applied and reads what
came after it with `Store::changes_since`; one that fell further behind
than the bounded log gets `TooOld` and reloads what it shows. An
out-of-process front end needs that and one thing more.

Sequence numbers start again at each start of the store, and `TooOld`
does not cover it: for a number from the last run, `Feed::since` answers
with the new run's changes, or with none, never `TooOld`, and the
subscriber is not told. So each start of the store makes a boot id, 16
random octets (`Store::boot`; decision mimid-1wgh.263), the agent's hello
carries it, and a front end keeps it with its number; one whose saved
boot is not the agent's loads again. `Store::resume(boot, seq)` is
`changes_since` with that check, answering `Stale::Restarted` or
`Stale::TooOld`.

So the subscription half of the protocol is: *load*, which ends with the
sequence number the records were read at; *subscribe from sequence N of
boot B*, a stream of changes, each with its record as it is now; and
*too old, reload* as its own message.

### 3.2 The request half

The user's actions become requests, and the answers come back. The
shape is `action.rs`: create a room, send a message, react, edit,
retract, invite, remove, ban, set a read position, start a call, send a
call signal, fetch an attachment, page through history. Each is already
one method with its own error type, so each is one request with its own
refusal.

The front end takes more than `Store` from the daemon today, and each
piece becomes a request too (§4.3): the `*mimid` commands, which the
agent runs and answers (`Service`; decision mimid-1wgh.265); blob
content for DCC and uploads, in chunks (`BlobPut`, `BlobGet`,
`BlobInfo`; decision mimid-1wgh.268; a blob the user may not read,
being neither named by a message of theirs nor uploaded by them within
the hour, is `notFound` as one not kept, bead mimid-hehk.67); the PING that waits for the agent's
lock (`Ping`; decision mimid-1wgh.270); a user's password or SCRAM
exchange, checked by the agent's credential table (`Login`,
`ScramStart`, `ScramFinish`), with revocations pushed back
(`CredentialRevoked`), from version 2 whether a credential is
still active (`CredentialActive`; decision mimid-1wgh.382), and from
version 3 an action's `consentRequested` outcome (decision
mimid-1wgh.369). The system
Chat comes as a `SystemChat` record with its messages, and as changes:
`SystemChatAdded` and `SystemChatForgotten`, the latter with its
contact and message keys. The `PeerIdentify` request and `PeerName`
result for Tailscale went before any release, with the tailnet
integration (decision mimid-1wgh.384).
Two things do not become requests: `REHASH`, which reads only the IRC
process's own file and puts only its own certificate in use, and Web
Push, whose subscriptions and VAPID key are in `irc.sqlite` (§5 step
4).

The user's self room is hidden by construction: the sync never makes a
`Room` record for one, and `projection` hides any room that
`Agent::is_self_room` or `Agent::left_self_room` names, with its
messages, bans, read positions, invites and catalogue entry, even if
such a record existed. A request that names the self room, or a record
of it, is `notFound` like an unknown key (§4.5; decision
mimid-1wgh.276).

### 3.3 The four pieces with real design content

1. **Name assignment.** Today `before_save` guarantees a record never
   exists without a nick or a channel name: the name is written in the
   same save that creates the record. Out of process the front end
   assigns lazily, so it must cope with a room it has not named yet,
   keep nicks unique, and survive its own restart. It gets its own
   SQLite database with its own tables; `ext["irc"]` stays with the
   in-process path, which remains the default. Built in bead
   mimid-wmdj.1.5: what IRC keeps is behind the trait `NameStore`
   (`crates/mimid-agent-irc/src/name_store.rs`), which covers nicks and
   their history, channel names, closed queries, the system Chat's
   `systemShown` marks, and the push subscriptions and VAPID key.
   `ExtNames`, in process and the default, keeps them where they always
   were: records' `ext["irc"]`, the store's `ext["irc"]` and the
   agent's push tables. `DbNames` (`names_db.rs`) keeps them in
   `irc.sqlite` in the IRC process's own state directory: part
   `irc-names` of its `schema_version` table at version 2 (tables
   `nicks`, `nick_history`, `channels`, `hidden`, `system_shown`, and
   `catalogue_channels`, the channel names held for catalogue rooms by
   room URI, which version 2 added; bead mimid-7n7n.41.12; older
   versions brought up by a list of migrations in one transaction, a
   newer one refused), and part `push`, the same push tables
   `PushSubscriptions` keeps in the agent's database, opened on this
   file. Its rows are by record key, read whole at open and written
   through. The rows of a person, room or catalogue room forgotten
   while the IRC process was away go after a load that ended with
   `Loaded`, against the keys that load sent
   (`ChangeHook::on_reload`'s `LoadedKeys`), in one transaction; a load
   cut short prunes nothing (bead mimid-wmdj.1.12). Both pass one test
   suite. Lazy assignment needs nothing new:
   a record not yet named is named when it is first noted, as in
   process.
2. **Blob roots.** `named_blobs` is how the blob store learns which
   blobs a front end's `ext` still names, so that collection does not
   take an attachment a front end is showing. Only the JMAP front end
   implements it, and JMAP stays in the daemon. IRC names no blobs, so
   a front end out of process has no roots to declare and there is no
   request for them: collection looks at the agent's own records. Blob
   content moves with `BlobPut`, `BlobGet` and `BlobInfo`, and clients
   are handed attachment links (`AttachmentLink`), which already carry
   their own HMAC (agent-frontends.md §7.30). Settled by decision
   mimid-1wgh.268 and built in bead mimid-wmdj.1.3 (§6 item 2).
3. **Credentials.** The front end stops holding verifiers and asks the
   agent to check a presented secret. AGENTS.md already says the IRC
   front end must check a password only through the credential table the
   daemon hands it; this is the same rule one step further out. What
   the front end asks is `api::Authenticator` (§3): the plain check,
   the two SCRAM steps with the exchange's state kept by whoever
   started it, the revocation watch and the per-source limits.
4. **Tests.** 43 of the test files under `crates/mimid-agent/tests`
   name `alice.store` directly. They are the bill for this work,
   and §5 is how it is paid in instalments.

## 4. Transport

**A Unix domain socket** (Mark, 2026-11-29), in the filesystem under the
state directory, mode 0600. The front end is a program the same user
started on the same machine; there is no network, so there is no Host
check and no CORS. The agent's file permissions and the peer's uid are
not the whole of its authorization, though: the front end's hello also
carries a credential, the agent token or an app password, which the
agent checks against its credential table as every other listener does
(decision mimid-1wgh.264, which revises mimid-1wgh.173's "no token").

The other candidate was loopback HTTP with the local token, which is
what the agent's client endpoint uses after Mark's decision of
2026-11-16 -- loopback HTTP and a token, not a socket. That decision was
about *clients*: a stock JMAP Chat client has to be able to reach the
endpoint, and a socket is not something a JMAP client can dial. A front
end is not a client, so the reasoning does not carry over, and the
simpler transport wins where it applies.

What the choice gave up: a socket cannot be reached from another host.
Mark has said he does not mind plaintext inside his own administrative
domain (2026-11-29), so a front end on another machine is a thing
someone may want, and on reviewing decision mimid-1wgh.273
(2026-12-04) he asked for it. The Unix socket stays the default; three
more transports carry the same frames, each off by default (bead
mimid-wmdj.1.10; decision mimid-1wgh.334 has the readings):

- **Plain TCP**, `[frontend] listen`, on a loopback address only:
  the frames and the hello's credential are plaintext, so it is no
  wider than the agent's plain HTTP listener.
- **TLS**, `[frontend] listen_tls`, on any address, with the
  certificate of the agent's `[tls]`, as its other TLS listeners. A
  front end on another machine, or on Windows, uses this one.
- **A WebSocket** at `/mimid/frontend`, over TLS only:
  `[frontend] websocket` names a TLS listener of its own, on any
  address, with the `[tls]` certificate, which it needs; it serves that
  path and nothing else (every other path is `404`), so it works with
  `[jmap]` off. With `[jmap] listen_tls` on, the path is served there
  too, by the same handler; never on the plain loopback HTTP listener
  (bead mimid-wmdj.1.15; decision mimid-1wgh.334 item 7 as Mark
  revised it; decision mimid-1wgh.340). One binary message holds one
  frame's body, without its length (§4.1). The upgrade passes the Host
  check of `[jmap] listen_tls` (a loopback name, a `[tls] names` entry
  or the listener's address, at its port), and must carry an `Origin`
  in `allowed_origins`, or it is `403` before the upgrade, one without
  an `Origin` too: a program front end sends a listed one (decision
  mimid-1wgh.334 item 5, as Mark decided it). The HTTP credential is
  not asked for on this path.

Over all three the hello's credential is the only gate: there is no
peer uid. The conversation, the limits and the checks after the
connection are the socket's (§4.1, §4.5). A tunnel (`ssh -L`, `socat`,
stunnel) still works and is still the operator's; for a C front end
with no TLS of its own it is the documented fallback (§4.2).

Two practical notes. A socket path fits in 108 octets on Linux and 104
on macOS (`sun_path`), so the path is the state directory's and short
(`<state_dir>/frontend.sock` rather than anything nested); the agent
refuses a path that will not fit, rather than truncating it. The path
may be configured (`[frontend] path`) into another directory,
which must then be 0700 and the agent user's own. Windows has no
socket of this kind to reach: a front end there uses TLS (above), or
plain TCP to an agent on the same machine. And
the socket is in the filesystem and not in the abstract namespace,
because the abstract namespace has no permissions and permissions are
part of the authorization.

Every name and value from here to the end of §4 is INVENTED, NOT FROM
SPEC (decisions mimid-1wgh.261 to mimid-1wgh.272). The crate is
`mimid-frontend`.

### 4.1 Frames and the conversation

A frame is a length, 4 octets big-endian, then that many octets holding
one CBOR map (decision mimid-1wgh.200). The length is at most
`MAX_FRAME_LEN`, 1 MiB, and not 0; a reader refuses a longer one on its
four octets, before it holds any of the body (decision
mimid-1wgh.272). Over the WebSocket (§4) a frame is one binary message
holding the body alone, with the same limits; a text, empty or longer
message is `badMessage` (decision mimid-1wgh.334 item 6).

1. The front end connects and sends `FrontEndHello`: the version, what
   kind of front end it is, which instance, and its credential. The
   agent answers `AgentHello` (version, `boot`, the user's URI) or an
   `Error` without `id` (`unsupportedVersion`, `unauthorized`, `busy`
   for an instance already connected; decision mimid-1wgh.266) and
   closes. The versions are 1 to 3 (`OLDEST_VERSION` to `VERSION`); the
   agent's `AgentHello` says the version the front end's hello said, and
   the connection speaks it. A front end that says 3 and is answered
   `unsupportedVersion` connects again saying each older version in
   turn, down to 1 (decision mimid-1wgh.382).
2. Every later frame from the front end is a request with an `id`,
   unique among its outstanding requests, of which it may have
   `MAX_OUTSTANDING` (16). Each is answered by an `Answer` or an
   `Error` with the same `id`, in any order.
3. `Load` is answered by `Records` frames with its `id`, as many as
   fit, then `Loaded` with the sequence number they were read at.
   `Subscribe` from that number is answered by an `Answer` and then a
   `Changed` frame for each change, or by `TooOld`, after which the
   front end loads again. A connection subscribes once.
4. The agent pushes `Changed` and `CredentialRevoked` with no `id`.

A frame that is no message of this version is answered `Error` with
code `badMessage` (with the request's `id` if it was read) and the
connection is dropped, since the stream may not be in step. A request
of version 2 (`CredentialActive`) on a connection of version 1 is one.
A `consentRequested` outcome is version 3's: on a connection of version
1 or 2 the agent answers `notAllowed` rather than send a value outside
the connection's closed `outcome` set.

Members that the CDDL below does not name may appear in any message
map: a reader keeps them and writes them back unchanged (mimid-live's
rule, AGENTS.md "Unknown extensions and fields round-trip"). A record
image is carried whole, its members included, and typed by the end
that reads it (§4.3). Values outside a closed set (a `t`, a `change`,
a `code`, a `direction`) are refused, so a version that adds one says
so with a new `v`.

### 4.2 The C profile

What a front end written in C must read and write, and what the C
library at `clients/c/` implements (decision mimid-1wgh.271). It is the
strict subset of RFC 8949 that `mimid_live::cbor` reads (decision
mimid-1wgh.262), with key order checked as well:

- **Core deterministic encoding** (RFC 8949 §4.2.1): every integer,
  length and count in its shortest form, and every map's keys sorted by
  their encoded bytes. For text keys that is shorter first, then
  bytewise; a C writer emits its fixed keys in that order. A frame
  whose keys are out of order is refused.
- **Definite lengths only**: no indefinite-length string, array or map.
- **Text keys only**, in every map, and no key twice.
- **Major types 0 to 5** and the simple values `false`, `true` and
  `null` only: no tag, no float of any width, no `undefined`, no other
  simple value, anywhere in a frame, unknown members included.
- **At most 16 arrays and maps deep**, the frame's own map counted;
  a record image at most 13 (`MAX_RECORD_DEPTH`), so that it fits in
  every frame that carries one.
- **UTF-8 in every text string.** Text is data: NUL, bidi controls and
  zero-width characters are carried as they are, never interpreted or
  removed. Showing them safely is the front end's job.

A C reader reads maps by key and ignores keys it does not know. It
needs no allocation past the named limits: every string a request
carries is bounded by the frame or by its own limit below.

**The C library** is `clients/c/` (libmimidfe, Apache-2.0, C99; bead
mimid-wmdj.1.8; its README). It has no threads and does no blocking
I/O: the caller owns the connection and feeds the library what it reads
and writes what the library queues (one `read(2)` or `send(2)` per call
if the library is asked to do it, on a POSIX descriptor), so a poll
loop, a `GIOChannel` or libpurple's `purple_input_add` drives it. The
connection is any of three transports (decision mimid-1wgh.336): the
Unix socket and plain TCP to a loopback `[frontend] listen` through
those two descriptor calls on POSIX, and TLS to `[frontend]
listen_tls` through the caller's own TLS (OpenSSL, libpurple's
`PurpleSslConnection`, Schannel), which reads into `mfe_conn_feed` and
writes what `mfe_conn_output` gives. The library has no TLS, opens no
connection, and has no WebSocket client; a front end with no TLS of its
own is given a local endpoint by a tunnel (stunnel, `socat`'s
`OPENSSL:`, `ssh -L`). On Windows only the feed and output calls apply:
the descriptor calls are built only where `MFE_HAVE_FD` is 1, on POSIX
(bead mimid-wmdj.1.16). The README
has the worked TLS example and the tunnels. It frames, says the hello
with a credential, gives each request the next free id and matches each
answer to its request, and hands record images to the caller as maps
read by key, a record's stub through `mfe_stub_entry`, and a
`History` answer's page through `mfe_history_page`, which checks it
as the Rust decoder does. Every frame it writes goes through vendored TinyCBOR v7.1
(MIT) in this profile, keys sorted, and is checked by its own decoder
before it is queued. It reads with a strict reader of its own rather
than TinyCBOR's parser, so that every refusal is the Rust decoder's, in
the Rust order (decision mimid-1wgh.287). Its limits are
`include/mimidfe_limits.h`, kept in step with this crate's constants by
hand and checked by a test. The crate `mimid-frontend-ctest` builds it
with `-Werror` under AddressSanitizer and UndefinedBehaviorSanitizer and
runs it as child processes: both decoders on every fixture and hostile
case of this protocol, and on sweeps of every message with each member
removed or replaced, must say the same; and a C front end runs against
a daemon.

### 4.3 Messages

```cddl
; Versions 1 to 3. A frame body is one map, as §4.1 and §4.2 have it.
; Version 2 added CredentialActive (decision mimid-1wgh.382); version 3
; added the consentRequested action outcome (decision mimid-1wgh.369).
front-end-message = FrontEndHello / Request
agent-message = AgentHello / Records / Loaded / Changed / TooOld /
                Answer / Error / CredentialRevoked

unknown = (* tstr => any)          ; kept and written back (§4.1)
req = (id: uint, unknown)          ; every request has an id
key = tstr .size (1..255)          ; a store key: MAX_KEY_LEN
uri = tstr                         ; a user's URI
list<T> = [0*1024 T]               ; MAX_LIST_LEN
signal-kind = "offer" / "answer" / "candidate"

version = 1 / 2 / 3                ; OLDEST_VERSION to VERSION
FrontEndHello = {
  t: "FrontEndHello", v: version,
  frontEnd: tstr .size (1..64),    ; "irc", "xmpp", "purple": MAX_FRONT_END_LEN
  instance: tstr .size (1..64),    ; one connection each: MAX_INSTANCE_LEN
  credential: bstr .size (1..256), ; agent token or app password: MAX_SECRET_LEN
  unknown
}
AgentHello = {
  t: "AgentHello", v: version,     ; the one the front end's hello said
  boot: bstr .size 16,             ; new at each start of the store
  user: uri,
  unknown
}

Request = Load / Subscribe / History / AttachmentLink / BlobPut /
          BlobGet / BlobInfo / Service / Login / ScramStart /
          ScramFinish / Ping / RecordCounts /
          CredentialActive / StoreAction

Load = {t: "Load", req}
Subscribe = {t: "Subscribe", from: uint, req}
History = {t: "History", room: key, ? (message: key // time: uint),
           direction: "before" / "after", limit: uint, req}
AttachmentLink = {t: "AttachmentLink", message: key, blobId: key,
                  lifetime: uint, req}             ; seconds
BlobPut = {t: "BlobPut", ? upload: uint,           ; absent on the first chunk
           ? size: uint,                            ; total octets, on the first chunk
           data: bstr .size (0..262144),           ; BLOB_CHUNK_LEN
           last: bool, req}
BlobGet = {t: "BlobGet", blobId: key, offset: uint, req}
BlobInfo = {t: "BlobInfo", blobId: key, req}
Service = {t: "Service", text: tstr, req}          ; a *mimid command line
Login = {t: "Login", secret: bstr .size (1..256), ? source: tstr, req}
ScramStart = {t: "ScramStart", clientFirst: bstr .size (1..1024),
              ? source: tstr, req}                 ; MAX_SCRAM_LEN
ScramFinish = {t: "ScramFinish", session: uint,
               clientFinal: bstr .size (1..1024), req}
Ping = {t: "Ping", req}
RecordCounts = {t: "RecordCounts", req}
; Version 2 only. Whether a credential, by the id Login's or ScramFinish's
; answer gave (the agent token's is negative), is still active: never a
; secret or a name (decision mimid-1wgh.382).
CredentialActive = {t: "CredentialActive", credential: int, req}

The request `PeerIdentify` and the result `PeerName` were removed before
any release (decision mimid-1wgh.384).

A `BlobPut` that starts an upload may declare its total `size`. The
agent uses it to set the upload's idle bound: `SCRAM_SESSION_LIFETIME`
plus the size at a 64 KiB/s floor rate, so a larger upload has longer
between chunks before it is abandoned (bead mimid-hehk.288). An upload
that declares no size is given the bound of the largest blob. The field
is optional so that a front end of either version may send it; an
agent that does not know it keeps the upload until the connection ends,
as before. A continuation may repeat it, and the agent ignores it.

; The user's actions, one per mimid_agent_store::Store method. A request
; that makes a record names its key, which the front end makes (a ULID,
; as Store::new_key does).
StoreAction = CreateRoom / OpenDirect / ChangeMembers / SetSubject /
  Leave / ForgetRoom / HideRoom / Send / Edit / Retract / React /
  Unreact / DeleteMessage / Ban / SetBanTerms / Unban / Kick / Report /
  AddPerson / RenamePerson / BlockPerson / ForgetPerson /
  SetReadPosition / ForgetReadPosition / SetMessageExpiry / MarkRead /
  Allow / Deny / Consents / Devices / ForgetDevice / AcceptInvite /
  DeclineInvite / StartCall / SendCallSignal / LookupRoom /
  JoinCatalogueRoom / ForgetCatalogueRoom / SetRoomAccess

; Store::create_room_with; an absent flag is false.
CreateRoom = {t: "CreateRoom", key: key, name: tstr, invite: list<uri>,
              ? discoverable: bool, ? openJoin: bool, req}
OpenDirect = {t: "OpenDirect", key: key, user: uri, req}
ChangeMembers = {t: "ChangeMembers", room: key, ? invite: list<uri>,
                 ? remove: list<uri>, ? roles: list<RoleChange>,
                 ? leave: bool, req}
RoleChange = {user: uri, role: "admin" / "member", unknown}
SetSubject = {t: "SetSubject", room: key, subject: tstr, req}
Leave = {t: "Leave", room: key, req}
ForgetRoom = {t: "ForgetRoom", room: key, req}
HideRoom = {t: "HideRoom", room: key, req}
Send = {t: "Send", key: key, room: key, text: tstr,
        ? bodyType: "text/plain" / "text/markdown",
                                   ; absent: "text/plain"
        ? files: list<OutgoingFile>, ? expiry: MessageExpiry,
        ? inReplyTo: key, ? inReplyToVersion: bstr,
        ? topic: tstr / null,      ; absent: the reply's; null: none
        req}
OutgoingFile = {blobId: key, mediaType: tstr, fileName: tstr, unknown}
MessageExpiry = {? senderExpiresAt: uint, ? burnOnRead: bool,
                 ? expiresAfterReadSeconds: uint .le 4294967295, unknown}
Edit = {t: "Edit", message: key, text: tstr,
        bodyType: "text/plain" / "text/markdown", req}
Retract = {t: "Retract", message: key, req}
React = {t: "React", key: key, message: key, ? version: bstr,
         reaction: tstr, req}
Unreact = {t: "Unreact", message: key, reaction: tstr, req}
DeleteMessage = {t: "DeleteMessage", message: key, req}
Ban = {t: "Ban", key: key, room: key, user: uri, ? reason: tstr,
       ? expiresAt: uint, req}
SetBanTerms = {t: "SetBanTerms", ban: key, ? reason: tstr,
               ? expiresAt: uint, req}
Unban = {t: "Unban", ban: key, req}
Kick = {t: "Kick", room: key, users: [1*1024 uri], req}
Report = {t: "Report", messages: [1*1024 key],
          reason: uint .le 255,    ; protocol-07 §5.9 AbuseType
          note: tstr, req}
AddPerson = {t: "AddPerson", key: key, user: uri, ? displayName: tstr, req}
RenamePerson = {t: "RenamePerson", person: key, ? displayName: tstr, req}
BlockPerson = {t: "BlockPerson", person: key, blocked: bool, req}
ForgetPerson = {t: "ForgetPerson", person: key, req}
SetReadPosition = {t: "SetReadPosition", key: key, room: key,
                   ? message: key, ? at: uint, req}
ForgetReadPosition = {t: "ForgetReadPosition", key: key, req}
SetMessageExpiry = {t: "SetMessageExpiry", room: key, ? seconds: uint, req}
MarkRead = {t: "MarkRead", message: key, at: uint, req}
Allow = {t: "Allow", user: uri, req}
Deny = {t: "Deny", user: uri, req}
Consents = {t: "Consents", req}
Devices = {t: "Devices", req}
ForgetDevice = {t: "ForgetDevice", device: tstr, req}
AcceptInvite = {t: "AcceptInvite", number: uint, req}
DeclineInvite = {t: "DeclineInvite", number: uint, req}
StartCall = {t: "StartCall", key: key, parent: key, ? among: list<uri>, req}
SendCallSignal = {t: "SendCallSignal", room: key, kind: signal-kind,
                  sdp: tstr, req}
; The room catalogue and a room's access (room-catalogue.md §5, §7.2;
; decision mimid-1wgh.345). A room URI, in any spelling, is a uri and not
; a key: the catalogue keeps one of up to 512 octets.
LookupRoom = {t: "LookupRoom", uri: uri, ? again: bool, req}
JoinCatalogueRoom = {t: "JoinCatalogueRoom", uri: uri, req}
ForgetCatalogueRoom = {t: "ForgetCatalogueRoom", uri: uri, req}
SetRoomAccess = {t: "SetRoomAccess", room: key, ? discoverable: bool,
                 ? openJoin: bool, req}         ; absent: unchanged

Records = {t: "Records", id: uint, records: [* (Record / RecordStub)],
           unknown}
Record = {type: record-type, record: record-image, unknown}
; In place of a record whose image does not fit in one frame: never left
; out (decision mimid-1wgh.275 item 4; decision mimid-1wgh.330). An
; entry with tooLarge is a stub; a stub with a record is refused. size is
; the octets of the image, encoded (of the JSON form, for a record that
; has no image); room is the record's room, for one that has one.
RecordStub = {type: record-type, key: key, tooLarge: true, size: uint,
              ? room: key, unknown}
record-type = "Account" / "Room" / "Message" / "Person" / "Client" /
              "Ban" / "SystemChat" / "ReadPosition" / "Invite" /
              "Catalogue"
; The agent sends no Account record: the user's URI is in AgentHello
; and its projection has none (frontend_socket's module docs).
; The CBOR image of the record's serde JSON form in mimid-agent-store,
; with no top-level "ext" (or "contactExt"), no byte string, at most 13
; levels deep
; (decision mimid-1wgh.261). A Catalogue record is one catalogue room,
; catalogue::CatalogueRecord {room, sightings, ? details}, its room's ext
; left out too, keyed by its room URI; whether the user is in it follows
; from the Room records (decision mimid-1wgh.345 item 2). Its rows are
; bounded, so it fits a frame; one that did not, with a URI longer than
; a key, would be left out and logged rather than stubbed (item 4).
record-image = {* tstr => json}
json = int / tstr / bool / null / [* json] / {* tstr => json}
Loaded = {t: "Loaded", id: uint, seq: uint, unknown}
TooOld = {t: "TooOld", id: uint, unknown}

; One per variant of mimid-agent-store's change::Change, with the
; record it names as it is now, or its stub if that does not fit in a
; frame; neither if it is gone. Both at once are refused.
Changed = {t: "Changed", seq: uint, change-body,
           ? (record: record-image // stub: RecordStub), unknown}
change-body = (change: keyed-change, key: key) //
  (change: "RoomForgotten", key: key, messages: [* key], bans: [* key]) //
  (change: "SystemChatForgotten", key: key, contact: key,
   messages: [* key]) //
  (change: "CallSignal", room: key, sender: uri, kind: signal-kind,
   sdp: tstr) //
  (change: "InvitePending" / "InviteGone", number: uint) //
  (change: "CatalogueChanged", uri: uri)  ; no record: forgotten or evicted
keyed-change = "PersonAdded" / "PersonChanged" / "PersonForgotten" /
  "ClientAdded" / "ClientChanged" / "ClientForgotten" / "RoomAdded" /
  "RoomChanged" / "RoomLeft" / "SystemChatAdded" / "MessageAdded" /
  "MessageChanged" / "MessageDeleted" / "MessageExpired" / "BanAdded" /
  "BanChanged" / "BanLifted" / "ReadPositionMoved" /
  "ReadPositionForgotten"

Answer = {t: "Answer", id: uint, ? result: any, unknown}  ; §4.4
; capability only with "notAllowed", hub only with "refused" and only
; true (decision mimid-1wgh.348).
Error = {t: "Error", ? id: uint, code: error-code, ? text: tstr,
         ? capability: tstr .size (1..64), ? hub: true, unknown}
error-code = "badMessage" / "unsupportedVersion" / "unauthorized" /
  "tooLarge" / "rateLimited" / "serverFail" / "invalidArguments" /
  "notFound" / "notAllowed" / "forbidden" / "refused" /
  "serverUnavailable" / "busy"
CredentialRevoked = {t: "CredentialRevoked", credential: int, unknown}
```

The error codes are mimid-live's where one fits (decision
mimid-1wgh.272); `busy` is this protocol's own. A room URI that is none
is `invalidArguments`; a room the catalogue cannot take, or one closed
when last looked up and asked again without `again`, is `forbidden`
(decision mimid-1wgh.345 item 6). A store action refused because the
user's role lacks a room-policy-04 capability (`AgentError::NotPermitted`)
is `notAllowed` with that capability's name as `capability`; one the
room's hub refused (`AgentError::Refused`) is `refused` with `hub: true`
(decision mimid-1wgh.348). They let a front end out of process tell
these from `FixedMembership` and from the server's other errors, which
share their codes, as IRC must for 482 and 473. They are optional
members, not values of a closed set, so they took no new `v`. The
catalogue's record, change and
requests were added on 2026-12-05 (bead mimid-7n7n.41.12) without a new
`v`, since no reader of the version before them was released (item 5);
the next addition to a closed set takes one. `CredentialActive` was that
addition, and took version 2 (decision mimid-1wgh.382; bead
mimid-hehk.255). The action outcome `consentRequested` was the next,
and took version 3 (decision mimid-1wgh.369). `Send` carries `bodyType` only when a front end sends
Markdown (bead mimid-1wgh.168): absent means `text/plain`, as every
front end sent before, so an older reader ignores the unknown member
and a plain send is byte-identical. `Send` carries no
mimi-content-10 §4.3 extensions of the front end's: no front end out of
process needs one yet.

### 4.4 Results

The `result` of an `Answer`, by request:

```cddl
; A message whose image does not fit in a frame is its stub, in its
; place; an entry with tooLarge is a stub (decision mimid-1wgh.346). A
; page holds only messages: a stub of any other type is refused, its
; type checked before its other members (decision mimid-1wgh.346 item 2).
HistoryPage = {messages: [* (record-image / HistoryStub)], more: bool,
               unknown}
HistoryStub = {type: "Message", key: key, tooLarge: true, size: uint,
               ? room: key, unknown}
Link = {url: tstr, unknown}                       ; AttachmentLink
BlobUpload = {upload: uint, unknown}              ; BlobPut, not last
BlobInfo = {blobId: key, size: uint, sha256: bstr .size 32,
            unknown}                              ; BlobPut last, BlobInfo
BlobChunk = {data: bstr .size (0..262144), size: uint, unknown}  ; BlobGet
ServiceReply = {lines: [* tstr], unknown}         ; Service
Credential = {id: int, name: tstr, unknown}       ; Login
ScramChallenge = {session: uint, serverFirst: bstr .size (1..1024),
                  unknown}                        ; ScramStart
ScramFinal = {credential: Credential,
              serverFinal: bstr .size (1..1024), unknown}  ; ScramFinish
CredentialActive = bool                           ; CredentialActive
RecordCounts = {roomsActive: uint, roomsLeaving: uint, roomsLeft: uint,
                messages: uint, people: uint, invitesPending: uint,
                changeFeedAt: uint, unknown}
PendingConsent = {user: tstr, room: tstr, alreadyPending: bool}
ActionResult = {? outcome: "accepted" / "queued" / "consentRequested",
                ? record: record-image, ? changed: bool, ? value: any,
                unknown}                          ; every other StoreAction
```

An action whose invite waits for consent has outcome
`"consentRequested"`, and its `value` is `PendingConsent`; for a batch
it is `{pendingConsents: [* PendingConsent]}` (decision mimid-1wgh.369).
That outcome and its `value` are version 3's, and a connection of an
older version is answered `notAllowed` instead.
The room a create or direct action made is still in `record`; no
membership changes for an existing-room invite. The user retries after
the target answers: the agent does not replay the invite.

A History page holds a message too large for one frame as its stub, a
`HistoryStub`: a `RecordStub` whose type is `Message` (key, size, room),
in its place among the others, and the page is cut to a frame counting
the stub's own octets (decision mimid-1wgh.346; bead mimid-wmdj.1.13).
A reader refuses a stub there of any other type, as `Invalid("type")`
(decision mimid-1wgh.346 item 2; bead mimid-wmdj.1.17). An `ActionResult`'s
`record` stays an image only: a record too large for a frame is left
out of it and logged, and the action's `Changed` carries its stub
(decision mimid-1wgh.346 item 3).

`CredentialActive` is answered `true` only for an active credential of
the connection's user (an unrevoked app password, the user enabled) or
the current agent token, and `false` for any other id, one never issued
or another user's included, so the answer says nothing of other users'
credentials; it has no error of its own (decision mimid-1wgh.382).

`Subscribe`, `Ping`, `HideRoom`, `Allow`, `Deny`, `DeclineInvite` and
`SendCallSignal` have no result. For the other Store actions,
`ActionResult` holds what the `Store` method returns. `changed` means
one thing, that the action changed something, with `MarkRead` the one
exception noted in the table and below:

| Request | Members |
|---|---|
| `CreateRoom`, `StartCall` | `record` (the Room), `outcome`, and `value` when it is `consentRequested` |
| `OpenDirect` | `record` (the Room), `changed` (a room was made), `outcome`, and `value` when it is `consentRequested` |
| `ChangeMembers`, `SetSubject`, `Leave`, `Kick`, `SetRoomAccess` | `outcome`, and `value` when it is `consentRequested` |
| `LookupRoom` | `record` (the Catalogue record as the look-up left it) |
| `JoinCatalogueRoom` | `value`: the room's URI in normal form |
| `ForgetCatalogueRoom` | `changed` (the catalogue held the room) |
| `Send`, `AddPerson`, `SetReadPosition` | `record` |
| `Edit`, `Retract`, `React`, `Unreact`, `Ban` | `record`, `outcome` |
| `Unban` | `record` and `outcome`, or neither for no such ban |
| `ForgetRoom`, `DeleteMessage`, `SetBanTerms`, `RenamePerson`, `BlockPerson`, `ForgetPerson`, `ForgetReadPosition`, `SetMessageExpiry` | `changed` |
| `MarkRead` | `changed`, narrower here: whether the read started the message's expiry, not whether it recorded a read (see below) |
| `Report` | `value`: `{room: uri, outcome: tstr}` |
| `Consents`, `Devices` | `value`: an array of maps |
| `ForgetDevice` | `value`: a map |
| `AcceptInvite` | `value`: the room's URI |

A `value` follows decision mimid-1wgh.261's rule: the CBOR image of the
serde JSON form of what the method returns. Its members are step 2's to
pin, with its own fixtures, as a record's are. Where mimid-agent-core
gives no serde form (`Consents`, `Devices`, `ForgetDevice`, `Report`'s
outcome), the members are those of decision mimid-1wgh.276, and a
device's signature key is lowercase hex, since an image holds no byte
string.

### 4.5 The agent's side

Built in mimid-agent's `frontend_socket` module (bead mimid-wmdj.1.3),
with every transport off by default (decision mimid-1wgh.277).

**Start.** After `Agent::open` has taken the state lock, the agent
takes the socket's path, `<state_dir>/frontend.sock` or
`[frontend] path`, and its temporary name beside it, the path's
file stem with `.tmp` (`frontend.tmp` for the default; a path whose
name ends in `.tmp` is refused). It refuses either of `sun_path`'s
size or more (108 octets on Linux, 104 on macOS and the BSDs, the NUL
counted) with an error that names the path and says to shorten it;
requires the socket's directory to be mode 0700; removes a socket at
either name that nothing answers on, and refuses one that something
answers on (another daemon's, at a configured path the state lock
does not cover) and any other kind of file; binds at the temporary
name, requires the directory's owner to be the socket's (the agent's
uid), makes it 0600 and renames it to the path, so the path never names
a socket of a wider mode, without touching the process's umask
(decisions mimid-1wgh.273, mimid-1wgh.334 item 2). The socket is
removed when the daemon stops, if the path still names it.

`[frontend] listen` binds plain TCP and is refused off loopback;
`listen_tls` binds TLS, its handshakes as the HTTPS listener's
(`crate::https`); `websocket` binds the WebSocket's own TLS listener,
its handshakes the same way, and adds `/mimid/frontend` to the `[jmap]
listen_tls` endpoint when there is one, and to no other
(`frontend_socket::websocket`). Every transport shares one set of
instance names (decision mimid-1wgh.334 item 4); TCP, TLS and the
WebSocket share one pool of connection places, and the Unix socket has
a pool of its own (decision mimid-1wgh.275 as amended by bead
mimid-hehk.295).

**Accept**, in this order, all in one place
(`frontend_socket::connection::admit`):

1. on the Unix socket, the peer's uid from the kernel (`SO_PEERCRED`)
   equals the agent's, which is the owner of the socket it made;
   otherwise the connection is closed unanswered. TCP, TLS and the
   WebSocket have no uid (a WebSocket has passed the Host and Origin
   checks before its upgrade);
2. over TCP, TLS and the WebSocket, the connection is counted by the
   credential limiter's unauthenticated caps (docs/design/frontend-auth.md
   §7.1), which the IRC listeners share, until its credential passes;
   one past them is answered `rateLimited` and closed. The Unix
   socket's connections are not counted there: their peer is the
   agent's own uid, and `HELLO_TIMEOUT` ends each;
3. the first frame is `FrontEndHello`, within `HELLO_TIMEOUT` (10 s),
   and no longer than `MAX_HELLO_LEN` (8 KiB); a longer one is
   answered `tooLarge` and closed before it is decoded, since off the
   Unix socket its sender is not yet known (beads mimid-hehk.11,
   mimid-hehk.277). The largest hello without unknown members is under
   500 octets;
4. its `credential` passes `Credentials::check_bearer` (as built since bead mimid-vc8m.5, `Logins::check_hello`); a wrong,
   empty or missing one is `unauthorized`, after the delay the
   per-source limiter gives, the Unix socket counting as the loopback
   source 127.0.0.1 (decision mimid-1wgh.274) and any other transport
   as its peer's address (decision mimid-1wgh.334 item 3);
5. the connection takes a place in its pool, `MAX_CONNECTIONS` (8)
   past their hello in each: the Unix socket's, or the one the network
   transports share. With its pool full it is answered `rateLimited`
   and closed. Taken only after the credential, a place cannot be held
   by a stranger, who before had all 8 for the hello's 10 s and the
   limiter's delay after a wrong one; and with a pool of its own, the
   uid-checked socket, where `mimid-irc` connects, cannot be locked out
   from the network (decision mimid-1wgh.275 as Mark amended it on
   2026-12-12, bead mimid-hehk.295);
6. its `instance` has no connection open, or it is `busy`.

**Serve.** A request past `MAX_OUTSTANDING` is answered `rateLimited`
and the connection stays; an id that is outstanding already closes it
(decision mimid-1wgh.275). A request whose task panics is logged as
`agent_task_panicked` and, unless it had answered already (a
`Subscribe` pushing changes), answered `serverFail` and its id taken
out of outstanding, so the connection stays usable (bead
mimid-hehk.140). The panic is a bug and not recovered from: what the
task did before it is not rolled back. `Load` reads the feed's number,
then the records through mimid-agent-store's `projection`; `Subscribe` resumes
with the hello's boot and answers `TooOld` for a number this run never
gave, and pushes `TooOld` to a subscriber that falls behind the log,
after which the front end may load and subscribe again on the same
connection. A record that does not fit in a frame is sent as its
`RecordStub`, in `Load`, in its `Changed` and in a `History` page, and
logged (decision mimid-1wgh.275 item 4, as Mark changed it on
2026-12-04; bead mimid-wmdj.1.11; decision mimid-1wgh.346, bead
mimid-wmdj.1.13); an answer's `record` holds an image only, so there it
is still left out, and its `Changed` carries the stub.
A request that names the user's self room, or a record of it,
is `notFound` like an unknown key (decision mimid-1wgh.276). An open
`BlobPut` is dropped by the request loop when its idle deadline passes,
and every upload still open is dropped when the connection ends, so an
abandoned upload holds its bytes for at most that deadline rather than
for the connection's life (bead mimid-hehk.288). `Login`
and the SCRAM steps are checked by the credential table with the
front end's `source` given to the limiter; the credentials a
connection was told of (the hello's, those `Login` and `ScramFinish`
answered, and those `CredentialActive` answered `true`) are pushed as
`CredentialRevoked` when revoked, and the revocation of the hello's own
closes the connection (decision mimid-1wgh.274). That set is bounded by
the user's active credentials, since a revoked one leaves it. A request
of a later version than the hello's is `badMessage` and the connection
closes (decision mimid-1wgh.382). Every Store action is followed by a save, as the
in-process front ends do, and so is every `Service` request, whose
commands (`create`, `forget-room`, `access`) change the store too.

A Store action (and a `Service` request) runs to its end once the store
has it, even after the connection closes: it is not cut short between
its steps, and a user's stop waits for it (bead mimid-hehk.241). The
stop is sent first, then the user's connections are closed and waited
for, including the guard of every store action still running, and only
then are the user's tasks joined: a request that ends at the stop signal
must not be waited for before that signal is sent. Every other request,
`Load` and `Subscribe` among them, ends with the connection. At most
`MAX_ACTIONS` store actions run at once, counting those whose connection
has closed; one past that is answered `rateLimited` and the connection
stays.

### 4.6 The front end's side

Built as the crate `mimid-frontend-client` (bead mimid-wmdj.1.4), for a
front end written in Rust; decisions mimid-1wgh.284 and mimid-1wgh.286
are its readings.

**The transport.** `Config::over` takes a `Transport`: the Unix socket,
plain TCP, TLS with the caller's rustls `ClientConfig` and the name the
agent's certificate must have, or a `wss:` URL with that TLS config and
an `Origin` in the agent's `allowed_origins` (bead
mimid-wmdj.1.10). `Config::new` is the Unix socket, as before.

**Timeouts and liveness.** An attempt to connect, including the TLS or
WebSocket handshake and the hello's answer, is bounded by
`OPEN_TIMEOUT` (30 s), so an agent that accepts and says nothing fails
the attempt; reconnects are raced against the client being dropped
(bead mimid-hehk.189). Each request is bounded by `REQUEST_TIMEOUT`
(5 min), which is long enough for the provider's own 30 s request
timeout behind a send with attachments. A connection that has carried
no frame from the agent for `IDLE_PING_AFTER` (30 s) is sent a `Ping`,
the request of §4.3, and if no frame at all arrives within
`IDLE_PONG_TIMEOUT` (60 s) the connection is ended and the status goes
`Down`. Any frame answers the probe, not only the `Ping`'s `Answer`, as
on the live stream (mimid-live's `keepalive`). A `Ping` is answered
only once the agent's lock is taken (decision mimid-1wgh.270), so the
60 s allows a send that holds that lock across the provider's 30 s
submit. An agent that vanished without a FIN, which TCP alone would not
report, is thus not left `Up` (bead mimid-hehk.189).

**The mirror.** `Client::connect` says the hello, loads the records and
subscribes from the number `Loaded` gave. Each image is typed back with
mimid-agent-store's own record types into a `State`, so a front end
reads `state()` as it does in process; an image that is not this
build's is left out and logged. Each `Changed` puts its record, or
takes it out if it carries none. A stub is kept apart from the `State`,
which the store's record types make no place for: a record held before
its stub came stays as it was, the stub table says it is now too large,
and `StoreApi::too_large` answers from it (decision mimid-1wgh.330).
The record whole again, or gone, ends the stub. On IRC a stub message
is a NOTICE, "a message too large to show here (N octets)", in its
channel. The changes are then published under
the client's own sequence numbers, through the same `subscribe` and
`changes_since` the `Store` has, after an on-changes hook has seen
them: the hook replaces `Frontend::before_save`, and is where a front
end names in its own database what it has not named yet.

**The traits.** The client implements `StoreApi` and `Authenticator`.
Reads (state, history, counts, the change feed) come from the mirror;
everything else is a request, matched by `id`, at most
`MAX_OUTSTANDING` outstanding, one more waiting for a place. A `Login`
the agent answered is made with `Login::from_agent`, which
`Credentials::mint_ticket` refuses, so a WebSocket ticket still follows
only a check of the agent's own table (decision mimid-1wgh.284).

**Revocations.** The client's `Authenticator::is_active` answers from
the `CredentialRevoked` frames it was pushed and from
`Client::credential_active`'s answers. A front end that keeps something
per credential across connections (mimid-irc's Web Push subscriptions)
asks `credential_active` for each such credential at every connection,
first and reconnection alike, since the agent pushes revocations only
for credentials that connection was told of. The client says version 3
and, refused `unsupportedVersion`, tries each older version down to 1,
logging once when it reaches 1 (`frontend_client_old_agent`); against
such an agent `credential_active` answers `None` and a revocation made
while the front end was away is not learned (decision mimid-1wgh.382;
bead mimid-hehk.255). An agent of version 2 answers it as before. An
action answer from before version 3 carries no `outcome` for
create/direct/call, and the client reads that as `accepted`, the only
meaning it had then (decision mimid-1wgh.369).

**Resuming.** On the agent's same run (`boot`) the client subscribes
from where its mirror stands; on a new run, or on `TooOld`, it loads
again, and leaves a gap in its own numbers so that every subscriber
reloads what it shows. A load whose connection ends after `Load` but
before its `Subscribe` is answered is not announced: `on_reload` does
not run and no tick is sent for it, and the next connection loads
again, even on the same run, so the state the subscribers are shown is
the one the hook saw (bead mimid-hehk.181). A reload whose hook has run
and whose tick has been sent is not replayed. What it does while the
agent is down is §6 item 5.

## 5. Order of work

Follow mimid-live's own pattern, which is the project's established
answer to "the same thing, two bindings": a crate of its own, strict
CBOR, synchronous and pure, behind a configuration switch, with the
existing path as the default (`binary-live-stream.md` Appendix C.4,
since superseded by decision mimid-1wgh.177).

1. **The protocol crate.** Messages and a strict CBOR codec, as
   `mimid-live` does it: deterministic encoding, unknown members of a
   message kept and written back, every limit a named constant. No
   I/O. By mimid-live's measure (2,596 lines) this is 1,500 to 2,500.
   Record images are carried whole, not typed: the Rust client types
   them with mimid-agent-store's records, which refuse a member they do
   not know, and a C client reads them by key (§4.1; decision
   mimid-1wgh.261). Built as `mimid-frontend` (bead mimid-wmdj.1.1).
2. **The agent's server side**, serving the protocol over the Unix
   socket against its own `Store`. About 800 lines. Built as
   `mimid-agent`'s `frontend_socket` module (bead mimid-wmdj.1.3), with
   plain TCP, TLS and WebSocket transports added by bead
   mimid-wmdj.1.10.
3. **The front end's client side**, a `Store`-shaped client so that a
   front end's own code barely changes. About 600 lines. Built as
   `mimid-frontend-client` (bead mimid-wmdj.1.4; §4.6): a mirror of
   the records and `StoreApi` and `Authenticator` over the socket. It
   came to about 2,450 lines and 1,000 of tests, which run it against the
   agent's real socket server.
4. **IRC moves out**, with its own name database: every `ext["irc"]`
   access, and a name store. IRC first because it had every one of
   those call sites -- a design that survives IRC survives anything.
   Built in three beads. The names went behind a trait, with
   `irc.sqlite` for an instance out of process (bead mimid-wmdj.1.5).
   Then IRC itself (bead mimid-wmdj.1.6): it holds `Arc<dyn StoreApi>`
   and `Arc<dyn Authenticator>`, the daemon's `Store` and `Logins` in
   process and a `mimid-frontend-client` `Client` outside it
   (`IrcFrontEnd::connect`), and calls nothing else of either. `PING`
   waits on `ping`, DCC and XDCC move bytes with `blob_put`,
   `blob_get` and `blob_info`, and the `*mimid` commands that mean the
   same on every front end are sent to the agent as `Service`, the nick
   they name turned into the user URI first (D5). Two things stay
   in-process only: the `Frontend` registration (out of process its
   part is the client's `ChangeHook`), and those service commands'
   `Caller`, which hands out the `Store` itself. What an IRC user sees
   when the agent cannot do a request, and how IRC answers what the
   protocol does not carry (the user's own DID), is decision
   mimid-1wgh.301; a test runs one scenario on both paths and requires
   the same lines. `*mimid call` has no request of its own either, but
   it goes to the agent as `Service`, the channel sent as the room's
   URI, as the other room commands do (bead
   mimid-1wgh.138.21, which supersedes .301's refusal of it). Then the program (bead mimid-wmdj.1.7; decision
   mimid-1wgh.303): `mimid-irc`, the crate `crates/mimid-irc` (a crate
   and not a bin of mimid-agent-irc, so the library the agent links
   gains none of a program's dependencies). It has its own TOML file
   (`state_dir`, `socket`, `credential_file`, `instance`, and `[irc]`
   with the agent's own `[irc]` keys, `[tls]` `cert` and `key`), its own
   state directory under its own state lock
   holding `irc.sqlite`, its own certificate files, and presents the
   agent token or an app password in its hello. `REHASH` and SIGHUP
   read its own file only and put in use only the certificate;
   Web Push is in `irc.sqlite`. A
   restart that reaches the agent before it has seen the old
   connection end is answered `busy`, so the program tries again three
   times over 7 s. The agent's in-process `[irc]` stays the default,
   and may run beside several `mimid-irc`s, up to the front-end
   connection limits (§4.5). The scenario test
   runs a third time through the program and requires the same lines
   again (`crates/mimid-agent/tests/irc_two_paths.rs`);
   `crates/mimid-agent/tests/irc_program.rs` and
   `crates/mimid-irc/tests/binary.rs` test the rest.
5. **XMPP is born out of process** and never has an in-process path.
6. **JMAP follows, or does not.** It is the one front end a user can
   replace with a stock client, so leaving it in the daemon costs
   little.

The in-process path stays for as long as the tests want it. That is the
instalment plan: nothing has to be rewritten on the day the protocol
lands.

## 6. Uncertainties

- ~~The transport is not chosen.~~ Settled on 2026-11-29: a Unix domain
  socket under the state directory (§4). ~~What the agent does when the
  socket's path is already there.~~ Settled in bead mimid-wmdj.1.3
  (§4.5): the state lock is taken first, so a daemon that is still
  running stops the second one before it looks at the path; a socket
  left there is a killed daemon's and is replaced; any other kind of
  file is the user's and the agent refuses to start. Bead
  mimid-wmdj.1.10 added a configured path, which the lock does not
  cover, so a socket something answers on is refused rather than
  replaced, and TCP, TLS and WebSocket transports beside the socket
  (decision mimid-1wgh.334). What a C front end uses to reach TLS is
  settled by decision mimid-1wgh.336: the caller's own TLS through
  `mfe_conn_feed` and `mfe_conn_output`, a tunnel as the fallback, no
  WebSocket in C, documented in `clients/c/README.md` (§4.2).
- ~~Whether blob roots need a request at all~~ (§3.3 item 2). Settled
  by decision mimid-1wgh.268 and built in bead mimid-wmdj.1.3: no
  request. The IRC front end names no blobs (only the JMAP front end
  implements `named_blobs`, and it stays in process), so collection
  looks at the agent's own records; a front end out of process moves
  blob content with `BlobPut`, `BlobGet` and `BlobInfo` and hands its
  clients attachment links (`AttachmentLink`).
- ~~Whether the JMAP bridge should move~~, or whether a front end a
  stock client can replace is better left in the daemon. Settled by
  decision mimid-1wgh.269: it stays in the daemon for this work, with
  no out-of-process path; §5 step 6 is where a later move would be
  decided.
- ~~Whether two front ends may assign names at once.~~ Settled by
  decision mimid-1wgh.266 (D6): names belong to one instance. The agent
  refuses a second connection with the same `instance` (§4.5); two
  instances, or the in-process IRC beside one out of process, name
  independently, each in its own name store (§3.3 item 1). Bead
  mimid-wmdj.1.5 built the stores and tests that what one keeps the
  other neither reads nor overwrites. Bead mimid-wmdj.1.7 built the
  IRC process's state lock, which keeps one `irc.sqlite` to one
  process, and tests the agent's `[irc]` and two `mimid-irc`s naming
  one room differently and keeping their own system notice marks,
  against one agent at once.
- ~~What a front end does while the agent is down.~~ Settled by
  decision mimid-1wgh.267 (D7) and built in bead mimid-wmdj.1.4
  (§4.6; the details are decision mimid-1wgh.286): it keeps its users
  connected and serves what it has cached. Reads come from the mirror
  as it was last. Every write is refused at once with one fixed text
  (`mimid_agent_store::api::AGENT_DOWN`), and nothing is queued: the
  agent's outbox stays the only queue. A write whose connection ends
  before its answer is told apart, since it may have been done. A
  keepalive is answered at once rather than held for the agent. The
  client connects again after 1 s, doubling the wait to 30 s, and on
  the agent's new run loads its mirror again. An agent that stops
  answering without closing the connection is found by the idle `Ping`
  of §4.6, not left `Up` until TCP notices (bead mimid-hehk.189). For IRC, what its users
  are shown (a NOTICE when the agent goes and comes back, each
  command's own failure reply carrying that text, a login that cannot
  be checked said to be so) is decision mimid-1wgh.301 (bead
  mimid-wmdj.1.6).
