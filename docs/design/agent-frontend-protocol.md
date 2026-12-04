# A protocol between the agent and its front ends

Design note of 2026-11-29, against main at 16bf77a8. Decision
mimid-1wgh.173.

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
  large. IRC is 13,090 lines and the JMAP bridge 7,742 inside the
  daemon already.
- **A libpurple plugin can be plain C.** purple-mimi returns as a
  client of this protocol (decision mimid-1wgh.200), so the wire needs a
  C-friendly CBOR profile: length-prefixed frames, definite lengths,
  text keys, no tags or floats. To be written into §4 with the build.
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
| `Change` variants to encode | 19 |
| `action.rs` public functions | 48, of which the user's own actions are about 30 |
| `ext["irc"]` call sites to move | 29, all inside `mimid-agent-irc` |
| The front ends themselves | unchanged: they call a client instead of a `Store` |
| What `mimid-agent-irc` calls on its `Store` | 32 methods, and `agent()` for `PING` and `blobs()` for DCC: `mimid_agent_store::api::StoreApi`, 36 methods with `ping`, `blob_put`, `blob_get`, `blob_info` in place of those two |
| What it calls on its `Credentials` | 7 methods: `api::Authenticator` (`check_plain`, `scram_start`, `scram_finish`, `changes`, `is_active`, `note_used`, `limiter`); `add` is the `*mimid` service's |

The two traits are in `mimid-agent-store` and `Store` and
`Credentials` implement them (bead mimid-wmdj.1.2); a test reads
`mimid-agent-irc`'s source and fails on a call either trait lacks.
What a front end can answer from the records it holds stays a plain
method; what writes, needs the agent or needs a key only the agent
holds is a boxed future, because over the socket it is a request. A
record goes out as its serde JSON form without `ext`, and nothing of
the user's self room goes out at all, even if a record of it existed
(`mimid_agent_store::projection`; decision mimid-1wgh.261). The
`*mimid` commands a front end sends run at the agent through
`service::run_for_socket`, which names users by URI or `name@domain`
only (decision mimid-1wgh.265).

### 3.1 The change feed is already the subscription

This is the strongest sign the split is natural rather than forced.
`mimid-agent-store`'s `feed` already gives every change a sequence
number; a subscriber keeps the last number it applied and reads what
came after it with `Store::changes_since`; one that fell further behind
than the bounded log gets `TooOld` and reloads what it shows. An
out-of-process front end needs that and one thing more.

Sequence numbers start again at each start of the store, and `TooOld`
does not cover that. A subscriber that saw up to N in the last run and asks for what
came after N gets this run's changes after N, or nothing if this run
has published N or fewer: either way it is wrong and is not told. So
each start of the store makes a boot id, 16 random octets
(`Store::boot`; decision mimid-1wgh.263), the hello answer carries it,
and a subscriber keeps it with its number; one whose saved boot is not
the agent's reloads. `Store::resume(boot, seq)` is `changes_since` with
that check, answering `Stale::Restarted` or `Stale::TooOld`.

So the subscription half of the protocol is: *subscribe from sequence
N of boot B*, a stream of changes, and *too old, reload* as its own
message.

### 3.2 The request half

The user's actions become requests, and the answers come back. The
shape is `action.rs`: create a room, send a message, react, edit,
retract, invite, remove, ban, set a read position, start a call, send a
call signal, fetch an attachment, page through history. Each is already
one method with its own error type, so each is one request with its own
refusal.

### 3.3 The four pieces with real design content

1. **Name assignment.** Today `before_save` guarantees a record never
   exists without a nick or a channel name: the name is written in the
   same save that creates the record. Out of process the front end
   assigns lazily, so it must cope with a room it has not named yet,
   keep nicks unique, and survive its own restart. It gets its own
   SQLite database with its own tables, and `ext["irc"]` is retired
   with the in-process path.
2. **Blob roots.** `named_blobs` is how the blob store learns which
   blobs a front end's `ext` still names, so that collection does not
   take an attachment a front end is showing. Out of process, either
   the front end declares its roots as a request, or collection looks
   only at the agent's own records and front ends use attachment links,
   which already exist and already hand any client a URL carrying its
   own HMAC (agent-frontends.md §7.30). The second is better if it
   holds: the front end then never names a blob at all.
3. **Credentials.** The front end stops holding verifiers and asks the
   agent to check a presented secret. AGENTS.md already says the IRC
   front end must check a password only through the credential table the
   daemon hands it; this is the same rule one step further out. What
   the front end asks is `api::Authenticator` (§3): the plain check,
   the two SCRAM steps with the exchange's state kept by whoever
   started it, the revocation watch and the per-source limits.
4. **Tests.** 15 of the test files under `crates/mimid-agent/tests`
   reach into `alice.store` directly. They are the bill for this work,
   and §5 is how it is paid in instalments.

## 4. Transport

**A Unix domain socket** (Mark, 2026-11-29), in the filesystem under the
state directory, mode 0600, with the agent's own file permissions as the
whole of its authorization. The front end is a program the same user
started on the same machine; there is no network, so there is no Host
check, no CORS, no bearer token and no second credential path to get
right.

The other candidate was loopback HTTP with the local token, which is
what the agent's client endpoint uses after Mark's decision of
2026-11-16 -- loopback HTTP and a token, not a socket. That decision was
about *clients*: a stock JMAP Chat client has to be able to reach the
endpoint, and a socket is not something a JMAP client can dial. A front
end is not a client, so the reasoning does not carry over, and the
simpler transport wins where it applies.

What the choice gives up, so that nobody is surprised by it later: a
socket cannot be reached from another host. Mark has said he does not
mind plaintext inside his own administrative domain (2026-11-29), so a
front end on another machine is a thing someone may want. It stays
possible -- `ssh -L`, `socat`, or any other tunnel presents the socket
where it is needed -- but it is the operator's to arrange, and nothing
in this protocol knows about it. If that becomes common, the answer is a
second binding over HTTP, as mimid-live is a WebSocket one for the
other boundary, and not a redesign of this one.

Two practical notes. A socket path on Linux fits in about 108 bytes, so
the path is the state directory's and short (`<state_dir>/frontend.sock`
rather than anything nested); the agent refuses a path that will not
fit, rather than truncating it. And the socket is in the filesystem and
not in the abstract namespace, because the abstract namespace has no
permissions and permissions are the authorization.

## 5. Order of work

Follow mimid-live's own pattern, which is the project's established
answer to "the same thing, two bindings": a crate of its own, strict
CBOR, synchronous and pure, behind a configuration switch, with the
existing path as the default (`binary-live-stream.md` Appendix C.4,
since superseded by decision mimid-1wgh.177).

1. **The protocol crate.** Messages and a strict CBOR codec, as
   `mimid-live` does it: deterministic encoding, unknown members kept
   and written back, every limit a named constant. No I/O. By
   mimid-live's measure (2,596 lines) this is 1,500 to 2,500.
2. **The agent's server side**, serving the protocol over the chosen
   transport against its own `Store`. About 800 lines.
3. **The front end's client side**, a `Store`-shaped client so that a
   front end's own code barely changes. About 600 lines.
4. **IRC moves out**, with its own name database: the 29 `ext` call
   sites, plus about 400 lines of name store. IRC first because it has
   every one of those call sites -- a design that survives IRC survives
   anything.
5. **XMPP is born out of process** and never has an in-process path.
6. **JMAP follows, or does not.** It is the one front end a user can
   replace with a stock client, so leaving it in the daemon costs
   little.

The in-process path stays for as long as the tests want it. That is the
instalment plan: nothing has to be rewritten on the day the protocol
lands.

## 6. Uncertainties

- ~~The transport is not chosen.~~ Settled on 2026-11-29: a Unix domain
  socket under the state directory (§4). What is still unsettled is what
  the agent does when the socket's path is already there -- a stale file
  from a killed daemon, or a daemon that is still running -- which is
  the state lock's question in another place, and the lock is the
  answer: take it first, then the socket is this daemon's to replace.
- **Whether blob roots need a request at all** (§3.3 item 2). If
  attachment links are enough, one message disappears from the
  protocol; this has not been checked against what the IRC front end
  does with `named_blobs` today.
- **Whether the JMAP bridge should move**, or whether a front end a
  stock client can replace is better left in the daemon.
- **Whether two front ends may assign names at once.** One IRC process
  owning its own names is simple; two processes serving the same user
  over the same account is not, and nothing here says whether that is
  allowed.
- **What a front end does while the agent is down.** In process the
  question could not arise. Out of process it can, and the answer is
  not written: refuse every command, or serve what it has cached and
  queue nothing.
