# purple-mimi: a libpurple protocol plugin for MIMI through mimid

> **Status, 2026-12-04 (decision mimid-1wgh.200).** purple-mimi returns
> as a plain-C client of a running mimid-agent over the front-end
> protocol, not as the embedded design below. Its work is step 7 of the
> plan in bead `mimid-wmdj.1` (`agent-frontend-protocol.md` §5), in
> `~/PROJECT/purple-mimi` under its own bead: libmimidfe (§5.8) and the
> libpurple glue of §8 and §9. The embedded plugin was dropped on
> 2026-11-29 (epic mimid-s4oy closed): Adium and Pidgin reach a mimid
> host over a protocol they already speak, IRC today, XMPP once
> mimid-wmdj exists, JMAP Chat through a client that speaks it, which
> is option (d) of §2 and costs nothing because Pidgin's built-in IRC
> already works with the agent's `PASS`.
>
> This note is kept and is still cited. It holds the libpurple survey
> the glue needs, the decision record, and four parts that outlived the
> embedded design:
>
> - **§5.1, why an embedder takes the store whole**, which is also the
>   shape of the mobile app of decision mimid-1wgh.39;
> - **§6.2 and decision PQ2, the state directory's lock**, whose
>   maintained reasoning moved to `agent-frontends.md` §10;
> - **§6.4, the stream's shutdown**, cited by `stream.rs`;
> - **§5.8, libmimidfe, the returning plugin's client library**, and
>   the glue design of §8 and §9.
>
> Sections that describe only the abandoned embedded process say so
> where they are kept. They are design records, not claims about what
> the returning plugin does. Nothing in this note is built by mimid
> itself except the parts those sections name.

Design note, 2026-11-21 and 2026-11-22, for epic mimid-s4oy; steps 1
and 2 (§1 and §2, decided in §3) and step 3 (the design, §5 to §13).
Mark answered the design's open questions on 2026-11-22 (§3, decisions
P1 to P7 and PQ1 to PQ12). Decision mimid-1wgh.200 replaced the
embedded design on 2026-12-02; §5.8 was added on 2026-12-04.

The embedded design had the plugin embed the agent's engine and be an
MLS client of the user, holding keys and plaintext in its own process.
The returning design does neither: the agent remains the MLS end, and
the plugin sees plaintext only over the agent's front-end socket or a
TLS connection to `[frontend] listen_tls`.

Values marked INVENTED are open to change. Line counts marked
*estimate* are guesses against mimid-agent-irc and the plugins in §1.
Nothing here was run against Pidgin, posted, starred, forked or
commented on.

## Sources

Read on 2026-11-21 and 2026-11-22. The full table is the provenance of
the survey in §1 and of the API shapes in §8 and §9.

| Source | Version read |
|---|---|
| Pidgin 3 | tarball `pidgin3-2.98.0.tar.xz` ("Alpha 4", 2026-10-30) from fastly.imfreedom.org/Pidgin3/; headers, meson files and `protocols/` read |
| libpurple 2 | `libpurple-dev` 2.14.12 (Debian 12), `prpl.h` and the other headers; 2.14.14 is the current release |
| keep.imfreedom.org (Mercurial) | **not read**: every request got HTTP 418, "site is in lockdown!". The hg HEAD hash is unknown; AUR `pidgin-hg` was at r43379 `30cf01b12439` on 2025-10-24 |
| github.com/pidgin/pidgin | `6cde379` (2026-09-27): a README pointing at keep.imfreedom.org; no code, no tags |
| IMF Discourse | announcements of 2.14.14 and each 2.9x release; "Pidgin 3 Development Phases" (#369, 2026-03-05); "Pidgin 3 MVP requirements" (#418, 2026-08-25); Alpha 4 notes (#445) |
| Repology, AUR, Flathub, Homebrew | 2026-11-21 |
| purple-discord | `d1a7f60`, 2026-11-19 |
| purple-gowhatsapp (branch `whatsmeow`) | `d655719`, 2026-11-21 |
| purple-signald | `aa48b7e`, 2024-07-21, archived |
| purple-presage | `eb332c1`, 2026-11-18 |
| purple-teams | `095fbe5`, 2026-11-19 |
| purple-googlechat | `e268cb3`, 2026-11-10 |
| purple-matrix | `2792d4d`, 2023-04-24 |
| slack-libpurple | `1115ec1`, 2025-07-26 |
| purple-mattermost | last commit 2022-06-27 |
| lurch (OMEMO); carbons | `f4a886c` 2024-10-27; `2fa542d` 2020-12-25 |
| bitlbee-discord | `607f988`, 2021-09-28 |
| Spectrum2 | `d07c06c`, pushed 2026-10-24 |
| mimid | main at `7b0d496a` (§1, §2); at `c060c22e` for §5 to §13 |
| libpurple 2 source | 2.14.12-1 `libpurple/account.c` and `libpurple/connection.c` from sources.debian.org, read 2026-11-22 |
| Debian 12 packages | `finch` 2.14.12-1, `libpurple0` 2.14.12-1 and `bitlbee-libpurple` 3.6-1.3, downloaded with `apt-get download` 2026-11-22, not installed |

Statements marked *from memory* were not checked against a source
that day.

## Summary

- **libpurple 2** is what everyone has: 2.14.14 (2025-01-23) in Debian
  13, Ubuntu 25.04 and later, Fedora, Homebrew, MSYS2 and Flathub;
  Windows Pidgin is a 32-bit GTK2 build. Its protocol API has no
  message ids, edits, reactions, replies or read receipts. No 2.x
  release in 22 months at the survey date.
- **libpurple 3** is not released. Pidgin 3 is at Alpha 4 (2.98.0,
  2026-10-30), monthly snapshots "not for end users", packaged only in
  AUR, Flathub Beta and a Gentoo overlay. Its `PurpleProtocol` GObject
  API has message ids, `edited`, `replying_to` and attachments, but no
  reactions or read receipts; it freezes only at 3.0.0.
- **The decision then (Mark, 2026-11-22, §3):** option (b), an embedded
  core. **The decision now (2026-12-02, mimid-1wgh.200):** a plain-C
  client of a running agent over the front-end protocol, reusing
  libmimidfe (§5.8) and the glue of §8 and §9. No keys or MLS state are
  in Pidgin, and the plugin is not a device of its own.
- **What remains of the embedded design:** the store-whole reasoning
  of §5.1, the state-lock reasoning of §6.2 and the stream-shutdown
  work of §6.4. The C ABI, the event queue, the per-account runtime,
  the takeover handshake and the embedded build are records of an
  abandoned design, not the returning plugin's architecture.

## 1. What the libpurple survey found

The survey was for a decision that is now closed. The facts below are
the ones the glue still has to live with; the release-by-release and
package-by-package tables, and the five-option comparison in full, are
in git history at the commits in Sources.

### 1.1 The two APIs

| | libpurple 2 (2.14.12 headers) | libpurple 3 (2.98.0 headers) |
|---|---|---|
| Shape | a `PurplePluginInfo` whose `extra_info` is a `PurplePluginProtocolInfo` struct of callbacks: `send_im`, `chat_send`, `join_chat`, `send_file`, status types and a buddy list | a GPlugin native plugin registering a `PurpleProtocol` GObject subclass; behaviour through async/finish interfaces such as `PurpleProtocolConversation`, `Contacts`, `Roster` and `FileTransfer` |
| Messages | HTML strings and `PurpleMessageFlags`; no id, so no edit, reaction, reply, retraction or read receipt, and no way to change a line once written; inline images through imgstore | `PurpleMessage` has `id`, `author`, `contents`, `timestamp`, `edited`, `edited_at`, `replying_to`, `attachments`, delivery and flags; no call to replace a message by id; no reactions or read receipts |
| Conversations | chats and IMs; chat messages only delivered to an open chat; `PurpleXfer` for files | typed `DM`, `GROUP_DM`, `CHANNEL`, `THREAD`, `COLLECTION`, `SPACE`; members, topic, title, description, badges, tags, archived and federated; stored through seagull |
| Accounts | option lists; status types required or Pidgin shows the account offline; password in `accounts.xml` unless a keyring plugin is used | `PurpleAccountSettings`; credential providers (libsecret, KWallet); the alpha adds `managed` properties |
| Stability | 2.14.14 (2025-01-23), no later release at the survey date and no end-of-life policy found | monthly alpha snapshots; protocol API meant to settle in alpha, beta settles the UI API, only 3.0.0 freezes ABI; no beta or 3.0 date |
| Where | Debian 12/13, Ubuntu 24.04/25.04+, Fedora, Arch AUR, Homebrew, MacPorts, FreeBSD, Gentoo, Alpine edge, openSUSE, Flathub, Windows i686 GTK2 | AUR `pidgin-hg`, Flathub Beta and a Gentoo overlay only; Pidgin 3 asks packagers not to package the alphas |

The Pidgin 3 UI shows an "(edited)" label and typing state, and has a
file transfer window; no UI use of `replying_to`, `attachments` or
`delivered` was found in 2.98.0. Zulip has `reactions` commented out,
and the MVP list calls reactions "not super high importance".

### 1.2 Plugins, languages and hosts

Every live third-party protocol plugin surveyed targets libpurple 2;
the `purple-3` build paths that exist use the removed
`PurpleProtocolIMIface` and will not build against 2.98.0. The live
ones each have one maintainer and CI publishing a daily or nightly
`.so` and `.dll`. Distro packages appear only when a Debian or Fedora
packager picks one up; Windows users copy a DLL into
`%APPDATA%\.purple\plugins`. Arch plugin packages carried malware in
2026-06, so a plugin of ours would go through AUR or our own releases.

- **C** is the native choice, with json-glib and libpurple's own
  connection and SSL calls; libpurple 2 has no general HTTP client.
- **Rust** has no maintained bindings. The pattern in use is
  purple-presage's: C over a Rust `staticlib` behind a hand-written C
  ABI. **Go** uses cgo `c-archive` and needs i686 MinGW on Windows.
  Both runtimes live on other threads and hand events to the GLib
  main thread with `purple_timeout_add(0, ...)`; libpurple is called
  from the main thread only.
- **Windows Pidgin 2 is 32-bit**, so a plugin is an i686 DLL:
  purple-gowhatsup with MinGW, purple-presage with MSVC 19.30 x86.
- **Hosts:** Pidgin 2 (Linux, Windows) and BitlBee are the audience;
  Finch is 2.x only and dropped from Pidgin 3 for now; Spectrum2 is an
  XMPP gateway; Adium's last release is 1.5.10.4 (2017); Instantbird
  is discontinued and Thunderbird dropped libpurple.

On libpurple 2 everything beyond rooms, plain text, files and invites
becomes text, which is what mimid's IRC front end already renders:
`(edited)` lines, reactions as ACTION lines, replies addressed
`nick: `.

## 2. The options, and what was decided

The plugin needs the room list and members; history on join; new
messages, edits, retractions and reactions as they happen; send,
reply, react, edit, retract; invites and consent; attachments up and
down; read positions; and the agent's notices. MIMI has no presence or
typing, so every option shows contacts as available and sends no
typing.

| Option | Shape | Cost and consequence |
|---|---|---|
| (a) JMAP to the agent | A C JMAP Chat client of mimid-agent, or (a2) a Rust backend over crate-jmapchat-client | no agent work; keys stay in the agent; HTTP/EventSource or a Rust staticlib; the C version needs an HTTP/1.1 and EventSource client |
| (b) embedded core | A Rust staticlib over mimid-agent-core and mimid-agent-store; the plugin is an MLS device | the only option without a daemon; keys and plaintext in Pidgin, a device per profile, the largest binary, an `unsafe` crate, and a plugin that moves with agent-core; crash recovery runs in the UI process and receives only while Pidgin runs |
| (c) a new local protocol | CBOR or JSON over a Unix socket or TCP, as a third front end | a resumable store feed and a simple plugin, but a new protocol with one client |
| (d) no plugin | Pidgin's built-in IRC or XMPP against the agent | about a documentation section; works today for IRC with `PASS`; no files or history until the front end has them |
| (e) IRC inside a purple protocol | An IRC client tuned to mimid's tags and `*mimid` commands | inherits IRC's limits and needs mimid-specific IRC tags; each new feature done twice |

The recommendation was **(a), in C, against libpurple 2.14, with (d)
documented now**: it needed no agent work, kept the agent the only MLS
end, let Pidgin share one store with every other client, and packaged
like the plugins distros already carry. Mark chose **(b)** instead
(P1, §3), accepting the costs above because the plugin then needed no
daemon and could reuse the mobile embedder shape. The recommendation
is not kept here as an alternative design: bead mimid-s4oy.2 holds the
weighing, and the decision is superseded anyway. On 2026-11-29 the
embedded plugin was dropped for option (d)'s reason, that an IRC or
XMPP client already reaches the agent without a MIMI-native plugin;
on 2026-12-02 decision mimid-1wgh.200 brought purple-mimi back in a
shape that has (a)'s property, an agent-side protocol and no keys in
Pidgin, over libmimidfe instead of JMAP.

For the returning design the operative trade-offs are: the agent's
crash safety and one store serve every client; the plugin is one more
front end and holds no MLS state; libpurple 2 still limits edits,
reactions and replies to text; and the libpurple 3 glue is rewritten
for GObject interfaces while the C library below the glue is shared.

## 3. Decisions (Mark, 2026-11-22; superseded in part 2026-12-02)

P1 to P7 are on bead mimid-s4oy.2 and PQ1 to PQ12 on mimid-s4oy.3.
Decision mimid-1wgh.200 replaced the embedded design with a plain-C
client of a running agent over the front-end protocol (Unix socket,
or TLS to `[frontend] listen_tls`, decision mimid-1wgh.336). P1
(embedded core), P3 (C glue over a Rust C ABI) and P6 (state lock and
takeover) no longer apply to purple-mimi; P2 (both libpurple versions),
P4 (separate GPL repository) and P7 (Linux and Homebrew macOS first)
are the platform record for the glue. §5.8 is the C library the
returning plugin links instead.

- **P1. Option (b), embedded core.** The plugin embedded
  mimid-agent-core through a C ABI and was the MLS client: each Pidgin
  profile a new device. Superseded by mimid-1wgh.200.
- **P2. Both libpurple 2.14 and libpurple 3, from the start.** Two
  glue layers over one core.
- **P3. Thin C glue over a Rust library with a C ABI.** Superseded:
  the returning glue is C over libmimidfe, with no Rust in Pidgin.
- **P4. A separate repository, MarkAtwood/purple-mimi, under
  GPL-3.0-or-later.** mimid stays Apache-2.0.
- **P5. The plugin talked to the provider over the binary live
  stream**, with the provider token in the password field. Superseded:
  it authenticates to the agent with the agent token or an app
  password, and the agent owns the provider connection.
- **P6. A state lock per profile, with takeover.** Superseded: the
  agent holds the one lock of its state directory, and the plugin has
  no state to lock.
- **P7. Linux and Homebrew macOS first.** The Windows i686 DLL is a
  step of its own, later; the TLS transport of §5.8 is what makes it
  possible without POSIX descriptor calls.

- **PQ1. Embed mimid-agent-core and mimid-agent-store** (§5.1). The
  embedding reasoning is still the mobile embedder's; it is not the
  plugin's.
- **PQ2. The state lock lives in mimid-agent-core's `StateDir`**
  (§6.2), so the daemon and every embedder take it. Built. The
  takeover handshake (§6.3) was purple-mimi's and is not built.
- **PQ3. The token was kept in `<state>/provider-token` (0600)** and
  libpurple's remembered password cleared (§12.3). The clearing rule
  still stands for the returning plugin's agent credential; the path
  was in the embedded state directory and does not apply to it.
- **PQ4. The account username is the handle `alice@a.example`**; a
  full `mimi://` URI is accepted too. The Provider URL defaults to
  `https://<domain>`, with an override (§8.1). For the returning
  plugin the provider URL is the agent endpoint's, not a MIMI
  provider's.
- **PQ5. `[n]` message numbers on libpurple 2**, on by default, with
  an account option to hide them (§8.7).
- **PQ6. Invites follow the daemon's default** (join invites from
  allowed users, ask for the rest), with an account option (§8.1,
  §8.11).
- **PQ7. Token listing and revocation were built in mimid-server
  before purple-mimi** (bead mimid-v9co; §12.5). They remain the
  provider-token operations, not the plugin's front-end login.
- **PQ8. CMake calling cargo directly** (§10.1), so a distro build
  needs no network. The returning C library has no cargo step; its
  build is the C library's README's.
- **PQ9. A taken-over Pidgin 3 refused its own automatic reconnect**
  (§6.6). Moot with no takeover.
- **PQ10. BasicCredential first**; a `did_webvh` log file as an
  account option later (§5.7, §8.13). The agent owns credentials now.
- **PQ11. Shared BitlBee hosts were allowed**, and the README says
  what that means for the keys (§12.1). For the returning plugin the
  host sees plaintext, not MLS keys.
- **PQ12. purple-mimi pinned mimid by git revision**, with vendored
  source tarballs; crates.io decided when a distro packager asks
  (§5.2). Moot for a C client of a released agent protocol.

## 4. Uncertainties

These are the open and unverified items, including those that belonged
to the embedded design and were never resolved. They are kept so that
a reader does not mistake a remembered or untested statement for a
checked one.

- keep.imfreedom.org refused every request (HTTP 418, lockdown), so
  Pidgin's hg HEAD is not recorded; the Pidgin 3 facts come from the
  2.98.0 tarball and the Discourse announcements.
- When Arch moved libpurple out of its official repositories; BitlBee
  3.6's release date; whether Pidgin 2.x has an end-of-life date.
- Which IRCv3 capabilities Pidgin 2's IRC and Pidgin 3's `ircv3` and
  `soju` protocols request. Pidgin 2 was not run against the agent's
  IRC front end.
- libpurple 2 keeps passwords in plain text in `accounts.xml` without
  a keyring plugin, checked on 2026-11-22 (§12.3). Where the returning
  plugin keeps the agent credential instead is not settled here.
- Every line count and binary size is an estimate. The ABI, the event
  set and the glue mappings are designs. The libpurple 3 findings hold
  for 2.98.0 and may change with each monthly alpha.
- *From memory*, not checked: std's file lock is `flock(2)` on Unix;
  `flock` over NFS on Linux; Pidgin 2's single-instance check and `-m`;
  Pidgin 2's reconnect delays; libpurple 2's user directory mode;
  `PURPLE_MESSAGE_SEND` on received lines; the `purple-3` pkg-config
  name; Homebrew's libpurple loading `.so` plugins on macOS; GLib
  versions in Debian 12 and 13; libpurple 2 on Windows watching only
  sockets; where libpurple 2 keeps the CA certificates its verifier
  trusts, and that its Windows build's TLS is NSS; libpurple 3 having
  dropped `PurpleSslConnection` for GIO's TLS (§5.8).
- Not checked in libpurple 3 (2.98.0): whether the conversation view
  redraws an edited `PurpleMessage`; whether closing a tab calls
  `leave_conversation_async`; where `purple_data_dir()` points; whether
  a message can be removed from a conversation's view.
- The mimid GitHub URL in §5.2 is a guess.
- Every size and timing marked INVENTED or *estimate* is a guess. The
  embedded design's takeover timings (1 s watch, 10 s grace, 30 s
  wait, 100 ms poll) are untested.
- The libmimidfe API, its limits and its test harness are the C
  library's, not designed here; `clients/c` and its README are their
  authority.

## 5. Architecture

Sections 5.1 to 5.7 are the embedded design's, kept because the
reasoning is still useful to an embedder. Section 5.8 is the returning
plugin's architecture and replaces them for purple-mimi.

### 5.1 What the library embeds

The Rust library embeds **mimid-agent-core and mimid-agent-store**, and
nothing above them.

- **mimid-agent-core** is the engine: MLS keys, groups, the journal, the
  outbox, the live stream to the provider. It was built to be
  embedded: "no UI, no HTTP server and no runtime of its own" (its
  `lib.rs`; decision mimid-1wgh.39).
- **mimid-agent-store** is the plaintext layer every mimid front end
  shares. It is taken whole:
  - **Crash safety.** `Store::sync` is the agent's only journal
    consumer, and a sync's records commit in the same SQLite transaction
    as the agent's acknowledgement (`db.rs`, `Agent::acknowledge_in`).
    A purple-side store would have to rebuild that rule, and getting it
    wrong loses or doubles messages after a crash. Inside Pidgin crashes
    are more likely than in the daemon (§2).
  - **What the user sees.** History pages (`history.rs`), edits with
    their revisions, retractions and tombstones, reactions, replies
    (`inReplyTo` and its id), attachments (the blob store, fetch retries,
    safe file names), the agent's notices, disappearing messages
    (`expiry.rs`), direct rooms (`direct`, `open_direct`), read
    positions, bans, the invite policy, and `join_own_rooms` at each
    sync, which a new device needs. That is 9,400 lines of Rust already
    tested against the daemon.
  - **One behaviour.** The JMAP and IRC front ends sit on the same
    store, so purple-mimi behaves as they do, and bugs are fixed once.
  - **Its cost.** None beyond agent-core: the store adds `ulid`, `hmac`
    and SQLite, which agent-core's MLS store already brings. It depends
    on neither crate-jmap nor IRC code (its `Cargo.toml`).
- **Not embedded:** mimid-agent-jmap, mimid-agent-irc and the mimid-agent
  daemon (axum, jmap-server, the loopback listeners, the attachment-link
  HTTP route). Pidgin serves nothing.

What the daemon does around the store (`sync_loop`, `expiry_loop`,
`top_up_key_packages`, `follow_stream`) the embedded library needed
too. Copying it would have been one more copy that "must stay in
step". Step 3a moved it into mimid-agent-store as `runner`, which the
daemon and every embedder now calls.

A thin purple-side store over agent-core alone would save no binary
size, since agent-core already brings SQLite and OpenMLS, and would
redo the crash rules above for one client.

### 5.2 Repositories and crates (embedded record)

The embedded design put the runtime, account handling, state lock,
takeover, event queue, front end and command parsing in a Rust
`purple-mimi-core` (`#![forbid(unsafe_code)]`), a separate
`purple-mimi-ffi` staticlib with the only `unsafe`, a cbindgen header,
and two C glues, all in the GPL-3.0-or-later purple-mimi repository.
mimid stayed Apache-2.0, `publish = false`, pinned by git revision
(the URL `https://github.com/MarkAtwood/mimid` is a guess), with
purple-mimi repeating mimid's `[patch.crates-io]` for the OpenMLS
fork and CI comparing the two. One CMake build made the libpurple 2
and 3 plugins from the same static library.

None of that is the returning plugin's shape: it is C over libmimidfe
(§5.8), with no Rust staticlib, MLS, SQLite or mimid crate in the
Pidgin process. The repository and licence decisions P4 and P7 are
the surviving record; the crate layout above is not.

### 5.3 Where state lived (embedded record)

The embedded plugin gave each account a state directory, per MIMI
account in a purple profile: `<purple_user_dir()>/mimi/<handle>/` on
libpurple 2, `<purple_data_dir()>/mimi/<handle>/` on libpurple 3, mode
0700. The library computed `<handle>` from the base directory and user
URI so both glues agreed. It held the agent's ordinary `mimid.sqlite`
(0600) and `blobs/`, plus purple-mimi's `lock`, a `takeover` request
while one was outstanding, and `provider-token`. A purple 2 profile
and a purple 3 profile were different directories, hence two devices;
two Pidgins on one profile were one device, which §6's lock and
takeover handled.

The returning plugin has no such state directory. The agent owns its
state and its lock, and the only names the plugin keeps are its own
(message numbers, what it has reported), described in §5.8 and §8.

### 5.4 Threads and the event queue (embedded record)

The embedded design ran one process-wide multi-threaded tokio runtime
on two worker threads. The main thread never waited on it: a C call
validated its arguments, queued the work and returned a request id,
and results came back as events. The main thread could read record
snapshots under the store's `std::sync::Mutex`, which is never held
across an await, but never the agent's async lock. One process-wide
event queue wrote a byte to a non-blocking pipe when it became
non-empty; the glue watched the read end with `purple_input_add` or
`g_unix_fd_add` and drained it with `mimi_next_event`. A descriptor
was chosen over `purple_timeout_add(0, ...)` from a foreign thread
because BitlBee's and other UIs' loops are not documented as callable
from another thread; on Windows a loopback socket pair was to take
the pipe's place. A `tracing` layer turned library logs into events
for `purple_debug_*`, and a canary test searched a session's output
for a token, a key and message text.

The returning plugin keeps the rule that libpurple is called only on
its main thread, but needs no runtime, pipe or queue: §5.8's
non-blocking `mfe_conn_*` calls run on that thread.

### 5.5 The C ABI's safety rules (embedded record)

The ABI was designed so that a panic could not cross it and C could
not hold a pointer into Rust: only the `mimi_init` thread could call;
every export ran inside `catch_unwind`; no C callback crossed; strings
were NUL-terminated UTF-8 copied for the call, U+0000 replaced by
U+FFFD on the way out and freed only by the library; records were
snapshots, not views; account handles were opaque and ended at
`mimi_account_close`; and every fallible call returned a `mimi_status`
with an optional error string. A panic poisoned the account, which
was closed by the release path and then answered `MIMI_ERR_POISONED`.
The status set distinguished wrong thread, invalid argument, not
connected, no such room/message/invite/device, policy refusal, hub
refusal, too large, network, unauthorized, no live stream, wrong
user, locked, taken over, lock lost, state, I/O, panic and internal.

The returning plugin's contract is libmimidfe's (`clients/c`), not
this ABI. What is worth carrying into its glue is the same shape:
validate at the boundary, keep peer text as data, and never let a
library error escape as a crash.

### 5.6 The purple front end over the store (embedded record)

The embedded front end registered a `Frontend` whose `before_save`
turned the store's `Change`s into events. Because a `Change` names a
record and not what moved in it, a `MessageChanged` was diffed against
what had last been reported: a new revision was `edited`, a new
`deleted` was `retracted`, a new reaction key was added, one gone was
removed, and an attachment that became available was `attachment
ready`. What had been reported, and each message's `[n]` number, lived
in the record's `ext["purple"]`, so it survived a restart and a
takeover. `mimi_message` carried the record plus two Rust-made
strings for libpurple 2: the escaped body as `html`, and the whole
line as `line_html`, with the text forms of §8.6 to §8.8. Escaping,
text forms and diffing were tested in Rust; the C glue placed lines.

The returning plugin gets whole records from libmimidfe and no `ext`
(§5.8): the glue diffs them and keeps its own numbers and
reported-state in its own storage. The mapping of records to lines is
§8 and §9, unchanged in intent.

### 5.7 What the library ran per account (embedded record)

An account task was to take the state lock, `Agent::open`, top up
KeyPackages, build the `Store` with its blob store, database and
front end, then run the sync, expiry and KeyPackage loops and the
takeover watch. Step 3a moved those loops out of the daemon into
`mimid_agent_store::runner`, which the daemon and every embedder now
shares; `Runner::join_within`, `Runner::join`, and the `AfterSync`
hook are the pieces the embedded design needed from it (beads
mimid-s4oy.9, mimid-2vxv). The returning plugin starts none of this:
the agent it connects to is already running it.

### 5.8 The client library of the returning plugin

Added 2026-12-04 with bead mimid-wmdj.1.8. §5.1 to §5.7 are the
embedded design; this section is what the plain-C plugin of decision
mimid-1wgh.200 links instead of the Rust library and C ABI of §5.5:
`clients/c/` in the mimid repository, libmimidfe (Apache-2.0, C99, with
TinyCBOR vendored; its README; agent-frontend-protocol.md §4.2). It is
a client of a running mimid-agent over the front-end protocol, so
everything §5.1 says the plugin would embed stays in the agent.

**The transport** (bead mimid-wmdj.1.10; decision mimid-1wgh.336). The
library opens no connection and has no TLS; the plugin makes the
connection and the library sees a descriptor or bytes. The agent's
`[frontend]` transports serve it:

- **The Unix socket**, `<state_dir>/frontend.sock` (or `[frontend]
  path`), when Pidgin runs as the agent's user on the agent's machine,
  on Linux or macOS. The library's descriptor calls do the I/O.
- **TLS**, `[frontend] listen_tls`, on any address, with the agent's
  `[tls]` certificate: a Pidgin on another machine, or on Windows. The
  TLS is libpurple's own. On libpurple 2, `purple_ssl_connect` gives a
  `PurpleSslConnection`, watched with `purple_ssl_input_add`; what
  `purple_ssl_read` returns goes to `mfe_conn_feed`, and what
  `mfe_conn_output` gives goes to `purple_ssl_write`, followed by
  `mfe_conn_consumed` with what it took. The certificate is checked by
  libpurple's verifier, so an agent whose `[tls] source` is
  `local-ca` needs its CA (from `/mimid/ca`) added to libpurple's
  certificate store; one with `acme` needs nothing
  (*from memory*, not checked: where libpurple 2 keeps CA certificates,
  and that its Windows build's TLS plugin is NSS). libpurple 3 dropped
  `PurpleSslConnection` for GIO (*from memory*): a `GSocketClient` with
  TLS on gives a `GIOStream` whose input and output streams move the
  same bytes. Plain TCP to a loopback `[frontend] listen` also works,
  with the descriptor calls on Linux and macOS; it adds nothing the
  socket does not give there.

The TLS path is what makes a Windows Pidgin possible (§10.3, §13 step
9): libpurple's TLS runs on a Winsock socket, and the plugin uses only
`mfe_conn_feed`, `mfe_conn_output` and `mfe_conn_consumed`. The
library leaves the two descriptor calls and their POSIX headers out
where `MFE_HAVE_FD` is 0, which it is with MSVC and MinGW (the
library's README; bead mimid-wmdj.1.16).
A plugin user with no TLS in reach can be given a local endpoint by a
tunnel (stunnel, `socat`'s `OPENSSL:`, `ssh -L`; the README); the
WebSocket is not for C.

What the glue of §8 and §9 gets from it:

- **No runtime and no threads** (replacing §5.4). The plugin connects
  itself, makes the socket non-blocking and watches it with
  `purple_input_add` (or `purple_ssl_input_add` over TLS) on libpurple 2
  or a `GIOChannel` on libpurple 3; on each wake-up it calls
  `mfe_conn_read_fd` (over TLS, reads and calls `mfe_conn_feed`) and
  then `mfe_conn_next` until there is no message, and
  `mfe_conn_write_fd` (over TLS, writes `mfe_conn_output`'s bytes)
  while `mfe_conn_want_write` is true. Every call returns at once on the
  main thread; there is no pipe of events to drain.
- **Connecting** (replacing §6 and §7). `mfe_conn_hello` with
  `frontEnd` "purple", an instance per account, and the agent token or
  an app password as the credential (§12.2 and §12.3 are then about
  that secret, not a provider token). The answer carries the user's URI
  and the store's boot: a plugin that saved another boot loads again.
  No state lock is the plugin's: the agent holds its own, and the
  agent answers `busy` to a second connection of the same instance.
- **The records** (replacing §5.6's `mimi_message`). `mfe_conn_load`
  gives `Records` frames and `Loaded`; `mfe_conn_subscribe` from its
  number gives a `Changed` per change, with the record as it is now.
  Records are maps read by key (`mfe_get(record, "body")`), the serde
  JSON names of mimid-agent-store's records. What §5.6 kept in
  `ext["purple"]` (what was last reported, the `[n]` message numbers of
  §8.7) the plugin keeps itself: `ext` does not cross the connection.
- **Actions** (replacing §5.5's calls). Each is a request built with
  `mfe_request_new` and `mfe_put_*` under the CDDL of
  agent-frontend-protocol.md §4.3 and sent with
  `mfe_conn_send`, which takes a pointer the answer comes back with;
  keys for new records come from `mfe_ulid`. A request the agent would
  refuse for its shape is refused before it is sent.
- **What it does not give**: the text forms, escaping and diffing §5.6
  wrote in Rust are the glue's, in C, and the plugin is no longer an MLS
  client or a device of its own (P1 does not apply).

## 6. The state lock and takeover

The lock is current and load-bearing; it lives in mimid-agent-core and
the daemon takes it, so its maintained design is
`agent-frontends.md` §10. The takeover protocol of §6.3 is purple-mimi's
abandoned design and is not built: the returning plugin has no state
directory and the agent already refuses a second holder. It is kept in
outline because the runner work it caused is in mimid.

### 6.1 What can go wrong without the lock

Two processes on one state directory each load the MLS groups into
memory and both write `mimid.sqlite`. SQLite's own locking keeps the
file consistent, one transaction at a time, but it does not stop the
two processes from disagreeing about MLS state. One advances a group
to epoch n+1 and deletes the secrets of epoch n; the other still holds
epoch n, decrypts with it, sends with it, or writes its view back.
Both send under one leaf with diverging epochs. The journal and outbox
then hold entries made under two different views. Some of this can be
recovered by rejoining (`recover_gaps`), and some cannot, such as a
used one-time KeyPackage private key or a Commit sent twice. The rule
is therefore: **only one process at a time has `mimid.sqlite` open,
through any connection**, and that process is the one holding the
lock.

### 6.2 The lock

The current lock is an exclusive advisory lock on `<state>/lock`
(created 0600 if missing, never deleted), taken without waiting
(`std::fs::File::try_lock`: `flock(2)` on Unix, `LockFileEx` on
Windows). A lock belongs to the open file description, so two agents
in one process exclude each other too. After taking it, the holder
checks that the path still names the file it locked, comparing device
and inode; if the file was replaced, it locks the new one instead,
and a symbolic link at the path is refused. `StateLock` owns the
locked file, and the only way to build an `Agent` is through it; every
database connection is dropped before the lock is. A caller can also
`release` it explicitly, and `StateLock::intact` says whether the file
was removed or replaced underneath it.

It is advisory: a program that opens `mimid.sqlite` without taking
the lock is not stopped. `mimid-agent danger ...` takes it; `mimid-agent
dump ...` reads without it, which WAL makes safe. Network file
systems, where `flock` may be emulated or missing and where SQLite
advises against living, are unsupported. A refused agent is told the
directory is in use and never by which process: the lock file holds
no pid (decision mimid-1wgh.90), because `flock` already releases a
crashed holder and a pid can be reused. An embedder that wants two
agents decides for itself; there is no handshake in the shipped lock.

### 6.3 Takeover (embedded design, not built)

The abandoned protocol let a second Pidgin take a profile over from
the first. It was designed as follows, with the item numbers the
beads and code comments cite.

- **B, connecting:** write `<state>/takeover` with its pid, time and a
  random 128-bit nonce, then poll `try_lock` every 100 ms for up to
  30 s (items 1 to 4). It never broke the lock, never deleted `lock`,
  and never opened the database before holding the lock. A request
  was fresh for the wait plus 5 s (35 s); an older one was ignored
  and deleted, so a dead instance could not make every later holder
  release at once (bead mimid-2vxv). With the lock, B checked the
  inode, deleted a request holding its own nonce, and opened the
  agent and store (item 5).
- **A, holding:** a watch looked at `takeover` every second and at the
  lock file's inode, and a fresh request with another nonce started
  the release (item 6).
- **A, releasing:** new requests failed at once (item 7); the loops
  were stopped and given 10 s (item 8); what was still running was
  then dropped, a crash of those operations at a transaction boundary
  (item 9). `Runner::join_within(10 s)` is the shipped result: it
  waits, aborts the loops still running, names them, and awaits each
  aborted task so every loop has dropped its store reference before
  it returns. `Runner::join`, the daemon's, waits for ever.
- **Item 10, the reference check:** one last `Store::save`, then drop
  the `Store`, the `Agent` and both database connections, and check
  that the last `Arc` references are gone before dropping the lock.
  If a task still held one, A kept the lock and B timed out, because
  a late release would be worse. `Store::close` is the shipped half:
  it saves once, closes the agent's provider connection and waits for
  its tasks; the database and the lock go when the store and every
  `Store::agent` clone are dropped. A `fsync` of the state directory
  and `blobs/` followed (item 11), then the lock was dropped (item
  12), and the glue was told `MIMI_ERR_TAKEN_OVER` (item 13). A
  request cut after it entered the outbox was sent by B with the same
  bytes; one cut before it was not sent.

### 6.4 Why this keeps MLS state whole

This section is load-bearing for the shipped close path, not only for
the takeover design. `stream.rs` and `Agent::close` cite it.

- **Mutual exclusion** comes from the lock alone: the newcomer opens
  no connection before it holds the lock, and the old holder closes
  every connection before it releases it.
- **No state lives only in the old holder's memory.** `Agent::open`
  rebuilds groups (`load_members`), sent digests (`restore_sent`),
  Message state and the journal from the database. What the agent
  keeps only in memory (`not_joinable`, `chat_rooms`, a deferred
  leaver) it also loses in a crash, which it is built to survive.
- **Every cut point is consistent.** Each received Message is handled
  in one transaction with its journal entries; a sync's records
  commit with the acknowledgement; an outgoing message, Commit or
  external Commit is in the outbox before it is sent and is resent
  with the same bytes. The crash tests (`mimid-agent-store`
  `tests/crash.rs` and `send_crash.rs`, with the `fail-points`
  feature) cover these cuts, so dropping a future needs no new
  recovery code.
- **The provider connection ends before the handoff.**
  `Agent::close` calls `Stream::close`, which closes the connection
  and waits for its reader and writer tasks to end, so nothing more
  arrives for the old agent and no task holds the state while the
  directory changes hands. Later calls that need the stream fail.
- **Durability.** Between two processes on one host, the newcomer
  sees committed writes through the shared page cache whether or not
  they reached the disk, so the handoff itself needs no `fsync`;
  `fsync` matters for power loss. The database is in WAL with
  `synchronous=FULL`, so each commit syncs the log. The blob store
  syncs each blob before renaming it into place, but not the
  directory after, so a release path syncs the state directory and
  `blobs/` once. The old text's caveat is `agent-frontends.md` §7.37:
  `secure_delete`'s overwrite is eventual in `mimid.sqlite` while WAL
  keeps the old page until a checkpoint.

### 6.5 When the lock is lost

`flock` is not taken away from a running process. A holder loses its
lock only if the lock file is deleted or replaced while it runs: a
newcomer would then lock a new file at the same path while the old
holder still locks the old one, and both would run. The shipped
`StateLock::intact` detects that by comparing the path's device and
inode with the locked file's. The embedded design watched it every
second and stopped at once, without the grace period, because every
extra write was a risk; the shipped state-directory open checks it
too. A second's overlap is possible in this case; it needs someone
deleting files under a running program, and the agent's error says
so.

### 6.6 Not taking it back (embedded design, not built)

A taken-over instance must not take the account back by itself, or
the two would alternate. On libpurple 2 the glue was to report
`MIMI_ERR_TAKEN_OVER` with
`purple_connection_error_reason(gc,
PURPLE_CONNECTION_ERROR_NAME_IN_USE, ...)`, which is fatal, so
libpurple would not reconnect and the user's next manual reconnect
took the account back. libpurple 3 schedules a reconnect one minute
after any disconnect of an enabled account
(`purple_account_manager_schedule_account_reconnect`), so the
library was to remember the takeover per state directory and per
process, refusing later opens with `MIMI_ERR_TAKEN_OVER` unless an
account action, "Use this account here", set `take_over`. It did not
disable the account: the two instances share the profile's account
store, and disabling it in one would disable it for the other.

The returning plugin has no takeover to lose: the agent refuses a
second holder of its state directory, and the plugin reconnects to
the agent under ordinary connection rules.

## 7. The live stream

The embedded plugin was to reach the provider itself (P5). The
returning plugin does not: it authenticates to the agent, and the
agent's own live stream is what these sections describe. The
`MIMI_ERR_*` names below are the embedded library's mapping and are
kept only where they explain an `AgentError` the agent still has.

### 7.1 The provider must serve it

Since decision mimid-1wgh.177 the live stream is the only protocol
between agent and provider, at `/mimid/live` on the provider's one
listener, with no switch. A provider that is not mimid, or a mimid
provider from before that decision, has no such route, and the
WebSocket upgrade gets `404`. Agent-core reports
`AgentError::StreamOff`; reconnecting cannot help. The embedded glue
mapped it to `MIMI_ERR_STREAM_OFF` with the text "The provider at
<url> does not serve mimid's live stream; purple-mimi needs a current
mimid provider." The stream does not depend on a JMAP Session
capability, so the library did not read the Session first, which
would have added a JMAP client to the plugin.

### 7.2 The hello, and whose token it is

`ClientHello` carries the provider token. `ProviderHello` answers
with `userUri`, `roomIdPrefix`, `hubSender`, the limits and the asset
flags (`binary-live-stream.md` §5.11). A bad token is `Error
unauthorized` and a close, which the agent surfaces as
`AgentError::Method` with method `live stream hello` and kind
`unauthorized`; the embedded glue mapped it to
`MIMI_ERR_UNAUTHORIZED`.

A token of another user would run that user's rooms under this
account's state, so `Agent::open` compares the hello's `userUri` with
the configured user before it writes anything to the state directory
and fails with `AgentError::WrongUser` (the embedded
`MIMI_ERR_WRONG_USER`, fatal). The same check applies on the JMAP
Session's `userUri`. An agent that opens from a saved hello while the
provider is unreachable is read-only until it has reached the
provider: local reads work, a send is queued in the outbox, and what
changes a group or needs an answer has the database open (bead
mimid-7n7n.18). The saved hello is not proof that the token still
belongs to the user; the next connection is.

### 7.3 Connecting (embedded record)

The embedded account dialog showed "Locking state", "Waiting for
another instance", "Opening state", "Connecting to the provider",
"Publishing keys" and "Catching up", and called the account connected
once the store was open and the first `Subscribe` was answered. That
sequence is what the agent and its runner do now. The returning
plugin's connection state is its front-end hello and subscribe, not
these steps.

### 7.4 Resume, reconnect and limits

- **Resume** is the stream's: the agent subscribes from its saved
  Message state, and falls back to `after` per Chat on `cannotResume`
  (`Stream::messages_since`). Nothing is purple-mimi's.
- **Loss of the connection.** Agent-core reopens the stream on the
  next call after it failed. The runner's sync is woken at once by the
  loss and by each reconnection delay running out; if reopening
  fails, the sync's own failure reporting sees it. The embedded
  library learned this through `RunnerHooks::after`, handed each
  pass's `Result<&SyncReport, &SyncError>` (the `AfterSync` hook,
  bead mimid-2vxv), and decided whether one failure or a run of them
  meant a disconnect. The runner itself only logs a failed sync. A
  single failure is not a lost connection: the sync retries at the
  next turn and nothing is lost either way. While the agent cannot
  send, a send waits in the outbox.
- **Rate limits** are the stream's: at most 16 requests outstanding
  per connection and 4 concurrent uploads per account, and
  `rateLimited` with or without `retryAfter`. The agent waits
  `retryAfter` (1 s when absent, at most 30 s, three times) and calls
  again. It adds no limit of its own.
- **Limits stated in the hello** (`maxMessageBytes`,
  `maxRequestBytes`) bound attachments: a file over the smaller of
  the store's `MAX_ATTACHMENT_LEN` and `maxRequestBytes` is refused
  before it is read. The embedded library reported this as
  `MIMI_ERR_TOO_LARGE`.

## 8. The libpurple 2 glue

C against libpurple 2.14 (`prpl.h`), protocol id `prpl-mimi`
(INVENTED), `PURPLE_INIT_PLUGIN`. This is the mapping to design, not a
claim that the returning glue is written: the calls below are
front-end protocol requests made through libmimidfe (§5.8), and the
libpurple side is the part that stays. About 2,500 to 3,000 lines
(*estimate*).

### 8.1 Accounts

- **Username** is the user's handle, `alice@a.example`, which the
  glue maps to `mimi://a.example/u/alice` (INVENTED form: the part
  after the last `@` is the domain). A full `mimi://` URI is accepted
  too (decision PQ4). The agent's front-end hello does not need a
  username for an agent-token login; an app password names its own
  user, and the front end presents it as frontend-auth.md §3.5 says.
- **Password** is the agent's local token or an app password, not the
  provider token of the embedded design (§12.2). After a connection
  succeeds, the glue must not leave it in libpurple's remembered
  password store (§12.3). `OPT_PROTO_PASSWORD_OPTIONAL` is set, so an
  account with a stored credential connects with an empty password
  field.
- **Account options** (`protocol_options`): "Agent" (the Unix socket
  when local, or the TLS address; decision PQ4's provider URL is now
  the agent endpoint), "Join invites" (from allowed users / always /
  never; default from allowed users, as the daemon), "Show message
  numbers" (default on, §8.7), "Open rooms when a message arrives"
  (default on, §8.3), "Add rooms to the buddy list" (default on).
- **Status types:** available and offline, both user-settable, as
  purple-presage does (`src/c/status.c`); Pidgin shows an account
  offline without them (§1.1). `set_status` does nothing: MIMI has no
  presence.
- **Account actions** (`actions` in the plugin info): "Devices..."
  (§8.12), "Pending invites...", "About this connection" (the agent's
  user URI and the agent endpoint). The embedded design's "About this
  device" showed the plugin's own Client id and state directory; the
  returning plugin has neither.

### 8.2 Connection state

`login` opens the account with a front-end hello and
`purple_connection_set_state(gc, PURPLE_CONNECTING)`; progress is
shown with `purple_connection_update_progress`; a successful hello
and subscribe sets `PURPLE_CONNECTED`. A failure becomes
`purple_connection_error_reason` with:

| Condition | `PurpleConnectionError` | Fatal in 2.14 |
|---|---|---|
| the agent cannot be reached, or the connection drops | `NETWORK_ERROR` | no |
| the agent refuses the credential | `AUTHENTICATION_FAILED` | yes |
| the agent speaks no usable front-end protocol | `INVALID_SETTINGS` | yes |
| the credential belongs to another user | `INVALID_USERNAME` | yes |
| the agent's state directory is held or the instance is busy | `OTHER_ERROR` | yes |

`close` closes the front-end connection; the glue then forgets every
map it keeps for it. The embedded design's fatal `NAME_IN_USE` for a
takeover, and `MIMI_ERR_LOCKED`, `_LOCK_LOST`, `_STATE` and `_PANIC`,
have no returning-plugin meaning: there is no plugin state to lose.

### 8.3 Rooms as chats

- A room that is not direct is a chat. `chat_info` has one field,
  "Room" (a room name or room URI). `join_chat` with a room the store
  has opens it; with a name the store does not have, it asks "Create a
  new room named <name>?" (`purple_request_action`) and on yes calls
  a create-room request.
- `serv_got_joined_chat` opens the conversation with an int id the glue
  hands out per connection and maps to the room key. The title is the
  room's name (`purple_conversation_set_title`), the topic its subject
  (`purple_conv_chat_set_topic`, with `OPT_PROTO_CHAT_TOPIC`), the users
  its participants, with `PURPLE_CBFLAGS_OP` for holders of the admin
  role.
- **History on open:** messages since the room's read position, and up
  to 20 before it (INVENTED), from a history request, written with
  `PURPLE_MESSAGE_DELAYED` and the message's time.
- **Rooms not open.** libpurple 2 delivers chat messages only to an open
  chat. With "Open rooms when a message arrives" on, a new message opens
  its room, which then plays back from the read position. With it off,
  messages wait in the store, and the buddy-list entry shows nothing (I
  found no unread mark for chat nodes).
- `roomlist_get_list` lists the user's rooms (MIMI has no public
  directory). With "Add rooms to the buddy list", each active room gets
  a `PurpleChat` node in a group "MIMI" (INVENTED), as purple-discord
  adds its channels.
- **Closing is not leaving.** Pidgin 2 calls `chat_leave` when a chat
  window closes. In MIMI, leaving removes every device of the user from
  the room (`Agent::leave` limitations), so `chat_leave` only closes.
  Leaving is the command `/leave` (§8.10), which asks for confirmation.
- `RoomLeft` and `RoomForgotten` write a system line and mark the chat
  left (`serv_got_chat_left`).

### 8.4 Direct rooms as IMs

A room with `direct` set is an IM with the other user: received
messages through `serv_got_im` with `who` the other user's handle,
`send_im` through an open-direct request, then a send-text request. The other
user is a buddy in the group "MIMI", alias their display name.
Buddies show as available (§8.1), since MIMI has no presence. A
one-to-one room is fixed-membership with `max_users` 2, so it cannot
gain a third member (agent-frontends.md §7.29). A second one-to-one
room with the same user is shown as a chat, not a second IM, matching
the IRC front end's rule (decision mimid-1wgh.199).

### 8.5 Messages

- Received: `serv_got_chat_in` or `serv_got_im` with the message's
  `line_html`, `PURPLE_MESSAGE_RECV`, and the hub's `acceptedAt` as the
  time.
- Own messages from another device of the user arrive as received
  messages from the user's own handle with `PURPLE_MESSAGE_SEND`, so
  Pidgin shows them as sent (*from memory*: `PURPLE_MESSAGE_SEND` on a
  received line is how purple-discord shows messages sent elsewhere).
- Sent: `chat_send` and `send_im` get HTML from the input box; the glue
  strips it to text (`purple_markup_strip_html`, then unescape), sends
  it as `text/plain`, and returns 0 so libpurple does not echo it; the
  store's `MessageAdded` for the own message writes it, so the line
  shown is the one stored.
- Each line shown sends the read-position update for the room's read position.
- A message over `MAX_TEXT_LEN` (16 KiB) is refused with a system line.

### 8.6 Edits and retractions (text)

libpurple 2 cannot change a line once written (§1.1). An edit is a new
line `(edited #12) <new text>` from the original sender; a retraction a
system line `#12 from bob was deleted.` Sending: `/edit 12 <text>` and
`/delete 12` (§8.10), allowed only on own messages (the store refuses
others').

### 8.7 Replies, and message numbers

To let the user name a message in a text-only window, each message gets
a number in its room, shown as a prefix `[12]` (INVENTED form) when
"Show message numbers" is on. Numbers start at 1 per room, follow
arrival order, and are kept in the plugin's own storage, so they hold across
restarts. `ext` does not cross the front-end connection (§5.8), and
there is no takeover. With numbers off, the commands still work and
`/history` shows them.

A received reply is shown `(reply to #12 bob: "first 60 characters...")
<text>` (INVENTED length). `/reply 12 <text>` sends one. This is the
IRC front end's idea with numbers instead of IRCv3 tags.

### 8.8 Reactions (text)

An added reaction becomes a system line `bob reacted 👍 to #12`, a
removed one `bob took back 👍 on #12`. `/react 12 👍` and `/unreact 12 👍`
send them (the store limits a reaction's length,
`MAX_REACTION_LEN`).

### 8.9 Attachments

- **Received:** when `attachment ready` arrives, a line `[file] #12
  report.pdf (120 KiB): /save 12` (INVENTED form). `/save 12 [n]` offers
  the file through a receiving `PurpleXfer` (`purple_xfer_request`):
  the user picks the destination, and the transfer's init function calls
  the attachment save to copy the blob there. purple-presage does
  the same with its own data (`src/c/receive_attachment.c`). The file
  name offered is the store's safe name (`content.rs`). Files are not
  offered automatically: a busy room would open a dialog per file.
- **Sent:** `send_file` (IMs) and `chat_send_file` (chats, in 2.14) make
  a sending `PurpleXfer`; its init function hands the chosen path to
  the file send and completes the transfer on the request's completion.
- Inline images (imgstore, `<img id>`) are left for later.

### 8.10 Commands

Registered with `purple_cmd_register` for `prpl-mimi` only
(`PURPLE_CMD_FLAG_PRPL_ONLY`), each forwarding its argument string to
the service-command request, which the agent parses:

| Command | Does |
|---|---|
| `/reply N text`, `/edit N text`, `/delete N` | §8.6, §8.7 |
| `/react N r`, `/unreact N r` | §8.8 |
| `/save N [i]` | §8.9 |
| `/history [count]` | writes older messages, with numbers |
| `/invite handle`, `/kick handle`, `/ban handle`, `/unban handle` | `change_members`, `kick`, `ban`, `unban`; `/invite` is also libpurple's own (`chat_invite`) |
| `/leave` | leaves the room for every device, after a confirmation |
| `/topic text` | libpurple's own; `set_chat_topic` sends the subject update |
| `/allow handle`, `/deny handle` | consent |
| `/burn text` | sends a burn-on-read message |
| `/expire duration` or `/expire off` | the room's local message expiry, as the IRC front end's `expire` |
| `/devices` | as the account action, as text |

### 8.11 Invites, consent, disappearing messages, notices

- **Invites.** An invite event pending becomes `serv_got_chat_invite`
  with the room's name, the inviter's handle and components holding the
  invite number. Accept calls `join_chat` with them, which accepts the
  invite. Decline calls `reject_chat`, which is
  `Store::decline_invite`. Invites the policy joins open no dialog;
  their rooms appear.
- **Consent.** Consent records are listed on request
  (`Store::consents_now`) and there is still no incoming consent
  request in the change feed (only invites, `Change::InvitePending`).
  The first version has `/allow` and `/deny` and buddy menu entries
  "Allow invites from" and "Deny" (`blist_node_menu`). Showing incoming
  requests as `purple_account_request_authorization` dialogs, which
  suit them, needs a feed change and is left for later. The policy
  mode and any pending reciprocal grant are shown with the same
  pull-only listing; a terminal reciprocal-grant failure is a warning
  (decision mimid-1wgh.369). There is no JMAP `Consent/*` method to
  mirror.
- **Disappearing messages.** A message with an expiry is written with
  `PURPLE_MESSAGE_NO_LOG`, so Pidgin's conversation log does not keep
  what the store deletes, and with a prefix `(disappears in 1 h)`.
  Writing it to an open window counts as reading it, as in the IRC front
  end: the read-position update lets the store delete a burn-on-read message
  and start a delete-after-read clock. libpurple 2 cannot remove the
  line; it stays in the open window until it closes.
- **Notices** (lost messages, removals, identity changes; the store's
  `notice` kinds) are system lines (`PURPLE_MESSAGE_SYSTEM`).

### 8.12 Devices

"Devices..." requests the device list and shows the list in a
`purple_request_fields` dialog: each Client record's id, its device
fingerprint (the store's `Client::fingerprint`: 30 digits in six groups
of five, over the key and the user URI, the same digits IRC's `devices`
and `identity` show; docs/design/identity-trust.md §3, decision
mimid-1wgh.206, which replaced this note's earlier "first 8 octets in
hex"), and marks which is the agent's own when the records say. The
fingerprint, not the hex Client id, is what a user reads aloud to
compare a device. "Forget" on another asks for confirmation, then
sends the forget-device request,
which destroys its Client record and removes its leaves from the
rooms this device shares with it (`Agent::forget_device`). The result
lists the rooms where removal failed. The plugin is not a device and
cannot be forgotten; the agent's own device cannot be forgotten from
itself.

### 8.13 What libpurple 2 does not get

Typing (MIMI has none; `send_typing` is NULL), presence, read receipts
(not adopted, mimid-1wgh.11.11), room renames (agent-core edits only the
subject), and abuse reports (a later command; the store already has
`report`). did:webvh credentials are not a returning-plugin account
option: they belong to the agent's configuration, not to a front-end
login (decision PQ10 was the embedded design's).

## 9. The libpurple 3 glue

C against libpurple 3 (2.98.0 headers today; it follows each monthly
alpha), as a GPlugin native plugin registering a `PurpleProtocol`
subclass, as `protocols/zulip` does. About 2,500 to 3,500 lines
(*estimate*), more than libpurple 2 for the GObject boilerplate. The
API may change in small ways each month until beta (§1.1); the glue
tracks the latest alpha only.

| Area | libpurple 3 |
|---|---|
| Account | `get_default_account_settings` with "Agent" and the options of §8.1; `validate_account` checks the handle; the credential is the agent token or an app password, requested through `purple_account_request_password_async` where the user keeps it in the credential manager (§12.3) |
| Connection | a `PurpleConnection` subclass whose connect opens the front-end connection; errors as §8.2 with `PURPLE_CONNECTION_ERROR_NETWORK_ERROR`, `INVALID_SETTINGS` or `CUSTOM_FATAL`; ordinary reconnect, there being no takeover |
| Rooms | `PurpleConversation` of type `CHANNEL`, title the room name, topic the subject with its author and time, members as `PurpleConversationMember`s, the admin role as a badge |
| Direct rooms | type `DM` |
| Create, join, leave | `create_conversation_async` (DM or room with members), `join_channel_async` (a room by name or URI), `leave_conversation_async` asks for confirmation before the leave request (whether Pidgin 3 calls it on closing a tab I did not check) |
| Messages | `PurpleMessage` with `id` the store key, author, contents (plain text), timestamp; written with `purple_conversation_write_message` |
| Edits | the glue keeps a map from message key to its `PurpleMessage` and sets `contents`, `edited` and `edited_at` on it; the UI shows "(edited)" (§1.1). Whether the view redraws the new contents I did not check |
| Retractions | contents replaced with "(deleted)" and `purple_history_remove_message_async` for the old text |
| Replies | `replying_to` set to the parent's key; Pidgin 3 does not show it yet (§1.1), so the contents also carry the text form of §8.7 until it does |
| Reactions | none in libpurple 3 (§1.1): event messages with the text form of §8.8 |
| Attachments | a `PurpleAttachment` on the message (name, type, size, local URI once saved), plus the text line of §8.9, since Pidgin 3 does not show attachments yet; sending through `PurpleProtocolFileTransfer` |
| Commands | the same commands as `PurpleCommand`s, sent as front-end service requests |
| Invites | libpurple 3 has no chat-invite request in 2.98.0 (I found none in its headers): a pending invite becomes a `PurpleNotification` and a DM-like conversation "Invitation to <room>" with `/accept` and `/decline`, until libpurple has one |
| Consent | later, as `PurpleAuthorizationRequest` notifications (accept is `allow`, deny is `deny`) once the store surfaces requests (§8.11) |
| Typing, presence | not implemented (`send_typing` left NULL); contacts' presence available |
| Disappearing messages | expiry removes the message from the history (`purple_history_remove_message_async`); whether a conversation can drop a message from its view I did not find (`PurpleMessages` has `add` only) |
| Devices | an entry in the connection's action menu (`purple_connection_get_action_menu`), and `/devices` |

## 10. Build and packaging

### 10.1 Build

The returning plugin is C. libmimidfe is C99 with vendored TinyCBOR
(`clients/c`), compiled from the sources its README names; it has no
I/O, threads, TLS or cargo step. The purple-mimi glue links it and
libpurple's GLib, and the plugin makes the connection itself, using
libpurple's TLS where the agent is remote (§5.8). There is no Rust
`staticlib`, no OpenMLS or SQLite in Pidgin, and no cbindgen step.

The build produces the libpurple 2 and libpurple 3 modules from one
libmimidfe and two glues. libpurple 2 is found with `pkg-config
purple`, libpurple 3 with `pkg-config purple-3` (*from memory* for
the name); either glue is optional. CMake, which Pidgin 3 does not
use, or Meson, which Pidgin 3 does use, is the glue's choice in
`~/PROJECT/purple-mimi`; the embedded design's PQ8 (CMake calling
cargo) is obsolete with the cargo step.

Symbol visibility still matters if a Pidgin loads two plugins, but
there are now no Rust standard-library symbols to hide: the plugin
exports only its libpurple or GPlugin entry point.

### 10.2 Licences

purple-mimi is GPL-3.0-or-later (P4), with `COPYING` and a notice in
each source file. libmimidfe is Apache-2.0, as mimid is, and the
vendored TinyCBOR is MIT (`clients/c/vendor/tinycbor/LICENSE`); both
may be linked into a GPL-3.0-or-later program. The embedded design's
inventory of statically linked Rust crates (OpenMLS, rusqlite,
aws-lc, hpke-rs and the rest) no longer applies, because none of them
is in the returning plugin. A `THIRD-PARTY-LICENSES` file for the C
dependencies is generated at each release, and CI checks the licence
of what is linked.

### 10.3 Packages

- **Linux:** release tarballs with the `.so` files for x86_64 and
  aarch64, as purple-discord ships, and a source tarball. A distro
  package is easier than the embedded design's because there is no
  Rust dependency tree, though the plugin itself still needs a
  packager.
- **Homebrew macOS:** a formula in a tap of Mark's (INVENTED:
  `markatwood/tap`), building from source against Homebrew's `pidgin`
  formula (libpurple 2.14.14, §1.1). Homebrew has no libpurple 3, so
  macOS gets the libpurple 2 plugin only.
- **libpurple 3:** built from source by its users on Pidgin 3 alphas
  (AUR `pidgin-hg`, Flathub Beta). A Flatpak extension is possible
  later; not AUR `pidgin-hg` after the AUR malware of 2026-06 (§1.2).
- **Windows:** the i686 DLL for Pidgin 2.14 is still a step of its
  own, later (P7). §5.8's TLS path is what makes it possible: the
  plugin uses `mfe_conn_feed`, `mfe_conn_output` and
  `mfe_conn_consumed`, and libmimidfe's two POSIX descriptor calls are
  left out where `MFE_HAVE_FD` is 0 (MSVC and MinGW).

## 11. Testing

Nothing here was run against Pidgin. The plan for the returning
plugin is:

- **C glue unit tests:** the text forms and HTML escaping (hostile
  input per AGENTS.md: `<script>`, `&`, NUL, invalid UTF-8, bidi and
  zero-width characters, 16 KiB lines), command parsing (every
  command, bad numbers, missing arguments), the handle mapping, the
  diffing of records into new/edited/retracted/reaction events, and
  the log canary: a token, a key and message text must not appear.
- **libmimidfe:** its own C tests and `mimid-frontend-ctest`, in
  mimid's workspace, cover strict decoding, hostile inputs, limits
  and a C front end against a daemon under ASan/UBSan/LSan. The glue
  does not re-test the codec.
- **Memory safety:** a C test program calls the glue's entry points
  with NULLs, invalid UTF-8 and closed connections under
  AddressSanitizer and UndefinedBehaviorSanitizer, and under
  valgrind with Pidgin's suppressions file.
- **An agent to test against:** two mimid providers from
  `acceptance_fixture --two-providers`, with the fixture's agent
  tokens for the front-end hello. Tests cover the Unix socket and TLS,
  load and subscribe, a boot change that forces a reload, `TooOld`,
  reconnect, and the same user's IRC or JMAP client seeing the same
  messages.
- **libpurple 2 end to end:** BitlBee (`bitlbee-libpurple`) driven by
  a scripted IRC client, no terminal needed: account add, rooms as
  channels, messages both ways across two providers, invites, edits
  and reactions as text, `/save`; Finch in tmux for the UI paths
  BitlBee does not use (invite dialog, file transfer, buddy list);
  Pidgin 2 under Xvfb by hand once per release. The packages are not
  installed on this host, so these run in a Debian podman container.
- **libpurple 3 end to end:** a headless test host over libpurple
  built with `-Dgtkui=false` and its test UI
  (`libpurple/tests/test_ui.c`), loading the plugin, adding accounts,
  connecting, creating and joining rooms, sending and receiving, and
  checking `PurpleMessage` (`id`, `edited`, `replying_to`,
  attachments). It needs GLib 2.82 and runs in a Debian 13 container;
  Pidgin 3 from Flathub Beta is checked by hand for what the UI
  shows. Not tried.
- **CI:** Linux x86_64 builds both glues and runs the C, BitlBee and
  headless libpurple 3 tests; macOS (Homebrew) builds the libpurple 2
  glue and runs the C tests.

The embedded design's lock-and-takeover tests across processes, its C
ABI tests and its `--providers-only` fixture are not part of this:
the state lock and provider tokens are the agent's, and
`mimid-agent-core` already tests the lock.

## 12. Security

### 12.1 Plaintext, not keys, in the Pidgin process

The embedded design's price, MLS private keys and every plaintext in
Pidgin's memory and profile, is gone. The returning plugin holds the
agent credential and the plaintext it renders, over a Unix socket
or TLS. It does not hold the MLS keys or the provider token, and a
second Pidgin is a second front-end connection to the same agent,
not a second MLS device.

What remains true is the rendering risk: every other plugin Pidgin
loads can read the plaintext in this plugin's memory, and on a shared
BitlBee or Spectrum2 host the operator can read every user's
plaintext. The README says that end-to-end encryption ends at the
agent, and on a shared host at that host. Core dumps hold plaintext
as they did before, and the library does not change the process's
`PR_SET_DUMPABLE`; that is the process owner's setting.

### 12.2 Credentials

The credential is the agent's local token or an app password
`<name>.<secret>` (frontend-auth.md §3), not a provider token. It goes
only in the front-end hello, over the Unix socket, loopback TCP or
TLS. The library opens no connection itself; the plugin must not
connect to a non-loopback plain-TCP endpoint, because the credential
would be in the clear, and the C library offers no plain remote
transport of its own. An app password can be revoked at the agent
without touching the others.

### 12.3 Where the credential is kept

libpurple 2 writes a remembered password into `accounts.xml` in
clear text: `<password>` holds `purple_account_get_password` when
"remember password" is set (`account.c` 2.14.12, near line 395); an
encrypted password is only carried through from libpurple 3's
format, never made (near lines 400 to 420 and 905 to 926). Keyring
plugins exist outside libpurple.

The embedded design's answer was `<state>/provider-token` (0600),
after which the glue cleared the remembered password. The returning
plugin has no agent state directory, but the requirement is the
same: after a successful login it must not leave the agent credential
in `accounts.xml`, and a non-empty password field that differs from
the stored credential replaces it. Where the returning glue keeps
the secret is **not settled in this note** (§4): an account-scoped
file of its own, mode 0600, is the design option, and a keyring
plugin is the user's alternative on libpurple 2. BitlBee keeps its
own copy of the password in its user files; that is BitlBee's, and
nothing here changes it. libpurple 3 has a credential manager with
libsecret and KWallet; whether to use it instead of a file is part
of the same open choice.

### 12.4 What peers send

The plugin is the client that renders, so the rendering rules that
AGENTS.md gives JMAP clients are purple-mimi's to keep:

- libpurple 2 renders messages as HTML. Every string from a peer
  (body, display name, room name, subject, file name, reaction) is
  escaped in the glue before it reaches libpurple; no peer string is
  passed unescaped. Received bodies are shown as plain text whether
  the sender's body type is `text/plain` or `text/markdown`.
- Names from peers are wrapped in Unicode isolates (U+2068, U+2069)
  so a right-to-left name cannot reorder the line around it.
- File names offered for saving are the store's safe names
  (`content.rs`); the destination is the user's choice in the
  transfer dialog, and the save creates the file new, without
  following a symlink at the last component.
- The sender shown is always the record's sender, which is the
  authenticated MLS sender (AGENTS.md). A peer-supplied on-behalf-of
  name is shown as "(via sender)", never as the sender.

### 12.5 Devices and file permissions

The agent's devices are the Client records it holds; the plugin is
not one. Its Devices dialog lists them and forgets a lost one
through the agent, which removes that device's leaves from the rooms
they share (agent-frontends.md §4's service commands `devices` and
`forget-device` are the IRC form of the same operations).

The provider token list and revoke that PQ7 made a prerequisite are
built (bead mimid-v9co): `mimid admin <cfg> tokens <userUri>` lists a
user's provider tokens with their ids, names and last use, and
`revoke-token <id>` revokes one at once and closes its connections.
They remain provider-token operations for the agent, not the
plugin's front-end login, and are not needed once per Pidgin.

Files: the agent's state directory is 0700 and every file in it
0600, enforced by agent-core's `StateDir` (it refuses a directory
others can reach). The plugin's own credential storage must be 0600
in a 0700 directory too (§12.3). libpurple 2 makes its user directory
0700 (*from memory*). Pidgin's own conversation logs (`~/.purple/logs`,
if logging is on) hold plaintext of what was shown; disappearing
messages are kept out with `PURPLE_MESSAGE_NO_LOG` (§8.11), and the
rest is the user's choice in Pidgin's preferences.

## 13. Step plan

The embedded design's plan is superseded and is not the work list.
Its steps were 3p (provider token list and revoke, bead
mimid-v9co), 3a (mimid groundwork, mimid-s4oy.9), 4 (skeleton,
mimid-s4oy.4), 5 (rooms and messages, mimid-s4oy.5), 5b (libpurple 3
glue, mimid-s4oy.10), 6 (edits, reactions, replies, attachments,
mimid-s4oy.6), 7 (end-to-end tests, mimid-s4oy.7), 8 (packaging and
release, mimid-s4oy.8) and 9 (Windows, mimid-s4oy.11), with effort
estimates of 13,000 to 19,000 lines in total. Those estimates were
for a Rust core, a C ABI and three test harnesses in Pidgin; they
buy nothing now and are not repeated here.

What survives from that plan as current work is:

- **Built in mimid:** the provider token list and revoke (3p);
  `AgentError::StreamOff` and `WrongUser`, the state lock in
  `StateDir`, `Runner::join_within`, the `AfterSync` hook, the
  runner, `Store::close`, and `acceptance_fixture
  --two-providers --providers-only` (3a; bead mimid-2vxv); the
  holder's pid was considered and refused (decision
  mimid-1wgh.90).
- **The returning plugin's plan:** step 7 of bead `mimid-wmdj.1`
  (`agent-frontend-protocol.md` §5) and its successors in
  `~/PROJECT/purple-mimi`: libmimidfe (`clients/c`, bead
  mimid-wmdj.1.8) and the libpurple glue of §8 and §9, over the
  transports of §5.8. Its order, estimates and tests belong to that
  bead and repository, not to this record.
