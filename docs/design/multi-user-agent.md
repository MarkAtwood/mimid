# One agent for many users

Design note, 2026-12-09. Mark asked for an agent that serves N people
instead of one, holding their MLS keys, with each user a row in a table
rather than a directory. His choices, the same day: users of this
provider only, enrolled by the operator, tens of users, IRC and JMAP
both, a mode of `mimid-agent` rather than a new binary, the OpenMLS
storage made multi-tenant by a patch to the openmls fork, and the
answers to the questions in §8. There are no existing accounts to
carry over. The plan is in bead mimid-vc8m; each section says what is
built as of which bead.
Values marked INVENTED are open to change.

## 1. What changes and what does not

Today `mimid-agent` is one user per process: one state directory, one
database (`mimid.sqlite`: OpenMLS's tables, the journal, the outbox,
the agent's state and the front ends' records), one live-stream
connection, one credential table. dokr runs eleven of them as
`mimid-agent-person@<name>` units.

The new mode runs one process for N users of this provider:

- **One database, one row per user.** A `users` table, and a `user_id`
  column in the key of every table whose rows belong to a user.
- **Per user, as today:** the live-stream connection with that user's
  bearer token, the sync, expiry and KeyPackage loops
  (`mimid-agent-store` `runner`), the MLS identity and groups. Two local
  users in one room are two leaves, exactly as two processes are now.
- **Shared once:** the IRC and JMAP listeners, TLS,
  telemetry, configuration, and the blob files.
- **A login picks the user** (§4). A connection is bound to that user
  for its life.

A single-user configuration is the case N = 1. There is nothing to
migrate: the schema starts with `user_id` everywhere, and today's
single-user databases are not carried over (Mark: no existing accounts
to save). dokr's person agents are enrolled again.

There is no reason in the drafts against this: an agent is a client,
and MIMI says nothing about how many users one client process serves.
Everything here is mimid's own (INVENTED, NOT FROM SPEC as a whole).

## 2. The database

### 2.1 OpenMLS's tables

They are not mimid's. `openmls_sqlite_storage` (from the openmls fork)
creates them and holds every query, and keys group state by
`(group_id, data_type)`. Two local users in one room have the same
group id and different state, so in one table they overwrite each
other.

The fix is in the fork (Mark, 2026-12-09; his approval covers this
change): `SqliteStorageProvider::with_owner(connection, owner)` builds
a provider for one **owner**, an opaque byte string, and every table
gains `owner BLOB NOT NULL DEFAULT x''`, first in its primary key,
written by every insert and in the `WHERE` of every read and delete.
`SqliteStorageProvider::new` is the empty owner, so code that does not
care is unchanged and an existing database keeps working as the empty
owner's. A column rather than a prefix on each key: the keys come from
OpenMLS and pass through its codec, so a prefix would touch every
method anyway, and a column can be queried and deleted by owner.

`mimi-mls::Store` passes the owner through; the agent's owner is the
user's `user_id` as 8 octets, big-endian (`UserId::mls_owner`; INVENTED,
NOT FROM SPEC; bead mimid-vc8m.3). The change is written to be offered to OpenMLS as
"several clients in one database"; the offer is drafted in a bead and
not sent (§8).

### 2.2 mimid's tables

Every table of mimid-agent-core (`agent_state`, `journal`, `outbox`,
`peer_observation`) and mimid-agent-store (rooms, messages, people,
clients, edits, tombstones, read positions, push subscriptions and
keys, catalogue tables, self state, bans, pending attachments,
credentials and their meta) has `user_id INTEGER NOT NULL` referencing
`users(id)`, first in its primary key or unique indexes.
`schema_version` stays global.

As built (bead mimid-vc8m.3), three differ from that list. `meta` is
per user, keyed `(user_id, key)`: its rows are one user's (the user
URI, `nextSeq`, `ext`), and `nextSeq` is the per-user feed sequence
below. `edits` stays global: it records the operator's `danger` edits
to the whole file, not a user's action. The push tables declare no
foreign key, because an out-of-process front end keeps the same tables
in its own file, which has no `users` table (§5), under the user `0`
(`push::FRONT_END_FILE_USER`). A table whose AUTOINCREMENT id stays
unique across users (`journal`, `outbox`, `credentials`) has the
unique index `(user_id, id)`. The test
`mimid-agent-store/tests/schema.rs` lists every table's keys from
SQLite's catalogue and fails one without `user_id` (`owner` in
OpenMLS's) first, unless its list of global tables says why.

The schema starts fresh: each part's version moved on (agent 5, store
16, peers, credentials and push 2), and a database of an older version
is refused with an error that names both versions and says a fresh
database is needed, before anything is written to it. Nothing is
converted. Until the users table and its rows can be managed (bead
mimid-vc8m.6) the daemon has one user, made from its configuration at
the first start; a database with another user or with more than one is
refused.

The change feed's sequence is per user: a front end follows one user's
feed, and one user's activity must not show in another's sequence
numbers.

```
users(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,        -- the <name> of mimi://<provider>/u/<name>
  user_uri TEXT NOT NULL UNIQUE,
  live_token TEXT NOT NULL,         -- the live-stream bearer token
  scram_salt BLOB NOT NULL,         -- 16 random octets, this user's (§4)
  created_ms INTEGER NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  operator INTEGER NOT NULL DEFAULT 0)  -- bead mimid-9pkw; CLI only
```

**The live-stream token is plaintext in the row** (Mark, 2026-12-09).
The same database holds every user's MLS private keys in plaintext
(OpenMLS's storage keeps signature keys, HPKE keys and epoch secrets
unencrypted), so encrypting one column would protect little: the
database file is the secret, mode 0600 in a 0700 directory of the
agent's user. Protecting it at rest is whole-file encryption, which
would cover the MLS keys too. The token still never reaches a log: it
is a secret-bearing type with a redacting `Debug`, under the canary
test.

### 2.3 Blobs

Blob files are content-addressed already, so they stay one shared
directory. Which user holds which blob is a table (`user_id`, `hash`);
a blob file is deleted when no user references it. As built,
`blob_refs(user_id, hash)` holds the hex SHA-256 without the blob id's
`s` prefix, written with each save of the user's records; a store that
cannot read the other users' rows deletes nothing. An attachment sent
to five local users is stored once. A received attachment is in the
directory before the save whose rows name it, so a sync holds each blob
it fetched as in use, for every user's store in the process, until a
save has written the records that name it (bead mimid-hehk.66);
`mimid-agent users remove`, in a process of its own, cannot see the
holds and spares any file younger than `MIN_UNREFERENCED_AGE` instead.
One lock per directory, in the process, serializes the file operations
of every store of it: the daemon gives each user's store the same one
(bead mimid-hehk.317), so a sweep, eviction, chat deletion, upload
admission or a send's touch and read cannot run in the middle of
another's. It is held for local file work only, never across the
network I/O of an attachment upload.

Every blob file ends (bead mimid-hehk.291). A message deleted here, at
its expiry or by a retraction, and a retry's fetch for a message deleted
meanwhile, leave its blobs to the save after it, which deletes those no
user's rows or holds name (`Store::drop_blobs`); the user's own upload
in a message deleted here keeps its hour, as in a deleted chat. A
queued retraction names what it took until it is sent, to give back on
a refusal. The rest (a crash between a save and its deletions, an
upload never sent, a sent retraction's files) the sweep deletes:
`Store::sweep_blobs`, in each running user's expiry loop when it starts
and every quarter hour, deletes every file nothing names that is older
than `MIN_UNREFERENCED_AGE`, and a write's temporary file as old. Every
upload, JMAP's, `BlobPut`, IRC's DCC and the drive's, goes through
`Store::put_blob`, under the uploader's share of the quota of
unreferenced blobs (§7).

The directory is shared, but reading a blob is not: a blob's id is the
SHA-256 of its content, so a read by id that only checked the file
would let one user fetch another's file whose id leaked, or learn
whether anyone here holds a file by hashing it. Every read by id
(JMAP's download and its attachment check, the front-end socket's
`BlobGet` and `BlobInfo`, a send naming a `blobId`) asks
`Store::may_read_blob`, and a blob the caller may not read is not found,
as one not kept (bead mimid-hehk.67). A user may read a blob a message of
theirs names, which a received attachment does once its record is in
memory, before the save; one a front end's `ext` names (a JMAP
attachment's thumbnail, a Chat's avatar); or one they uploaded within
`MIN_UNREFERENCED_AGE`, RFC 8620 §6's hour. Since `ext` grants a read,
the JMAP front end refuses with `invalidProperties` a create or update
naming a blob the user may not read, and a `blobId` inside the client's
free-form `metadata` or `privateMetadata` names nothing. Uploads are
recorded in the user's `uploads` rows (`user_id`, `blob_id`,
`uploaded_at`), one per blob, written as the upload is recorded and
loaded when the store opens (bead mimid-hehk.323): a restart keeps both
the user's share and their read of an upload nothing names yet, until
its hour is up. The table has its own `schema_version` row, `uploads`,
so a store database of version 16 gains it on its next open without a
conversion of the records. The attachment link carries its own MAC and
needs no login (agent-frontends.md §7.30).

## 3. Keeping users apart

A query that forgets its `user_id` leaks one user's messages to another.
That is closed by construction, not by care:

- **`Tenant`**, a handle carrying a `user_id`, lives in a submodule with
  a private field (AGENTS.md: a type only a checked constructor may
  build). It is made only by a successful credential check for that
  user, or by the daemon when it starts that user's own loops.
- Every `Store` method that touches per-user rows takes a `&Tenant`, and
  the connection is reachable only through methods that do. There is no
  path that gives a caller the bare connection with no user.
- `Agent` (mimid-agent-core) is built for one `Tenant` and keeps it; its
  `mimi_mls::Store` is opened with that user's owner.
- **The canary test**: two users, each with rooms, messages, attachments,
  credentials, push subscriptions and peer observations; every read path
  of every front end, logged in as one, returns nothing of the other's,
  a read of the other's blob by its id included, and every delete of one
  leaves the other's rows.
- **The schema test**: it lists every table and its key, and fails for
  a table without `user_id` that is not on the short list of global
  ones.

As built (bead mimid-vc8m.4):

- `Tenant` is `mimid_agent_core::users::tenant::Tenant`, in the lower of
  the two crates so both use it. Its constructor is private to
  `mimid_agent_core::users`, whose functions make one from the row they
  read or write: `single_user` and `single_user_at` (the daemon's one
  user, the CLI's), `add` and `ensure` (enrolment), `only_user` (the
  operator's tools). A credential check hands on the `Tenant` its table
  was opened for. A `UserId` has no public constructor and opens
  nothing.
- Each `Store` is one user's, so rather than a `&Tenant` on every
  method, the per-user handles are built for one: `Agent::open_for(config,
  &tenant)` (or `Agent::open`, the database's one user) keeps it,
  `Store::new` takes it from the agent, and `Database::open`,
  `Credentials::open` and `PushSubscriptions::open` take a `&Tenant`. No
  public method hands out a connection: `Database::save_with`, whose
  closure is given the transaction, and `write_self_state` are
  crate-private. Inside mimid-agent-core every per-user query takes a
  `Db`, a connection scoped by `Tenant::on`, in place of a connection and
  a user. The operator's tools that open the file by path (`dump`,
  `danger`, `describe_groups`) still read it with SQL of their own.
- A login carries the `Tenant` of the user whose credential matched
  (`Login::tenant`); one from the agent's answer over the front-end
  socket has none. The in-process JMAP and IRC front ends refuse a login
  of a user other than their store's.
- The canary is `crates/mimid-agent/tests/tenant_canary.rs`. The two
  users' rows are filled with their agents opened in turn; since bead
  mimid-vc8m.6 the reads go through one daemon running both, alice's
  credential used over HTTP (JMAP) and IRC, and the deletes through the
  store that daemon serves alice from, with bob disabled for that half
  so that every row of his that changes is one alice's deletes reached.
  Pointing either routing point (§5) at the wrong user fails it: the HTTP
  listener's shows bob's Session, the IRC front end's refuses alice's
  registration.

## 4. Logging in

Decisions of Mark's, 2026-12-09 (INVENTED, NOT FROM SPEC):

- **One SCRAM salt per user**, in the user's row. This replaces the one
  salt for every credential of docs/design/frontend-auth.md §3.3, which
  is edited to say so when this is built.
- **A token names its user**: an app password is `<name>.<secret>`, where
  `<secret>` is today's 16 random lowercase letters (about 2^75.2) and
  `<name>` the user's name. It is split at the **last** dot, so a name
  with dots parses; not `:`, which HTTP `Basic` uses between username
  and password. The name picks the user; the secret is checked against
  that user's verifiers only, one PBKDF2 derivation with that user's
  salt.
- **A username that arrives with a token must equal its name**: the SASL
  PLAIN authcid, the SCRAM username, the IRC nick with `PASS`, the HTTP
  `Basic` username. Otherwise the login is refused, so a valid password
  cannot be presented as another account.
- **An unknown name gets a fake salt**: SCRAM sends the salt before the
  client proves anything, so a user that does not exist gets
  HMAC-SHA-256(server secret, name) truncated to 16 octets, the same on
  every attempt, and the exchange fails at the proof as a wrong password
  would. The reply does not say whether the user exists. The server
  secret is 32 random octets in the `meta` table.

Per surface: IRC takes SASL PLAIN, SASL SCRAM-SHA-256, or `PASS`; JMAP
takes `Bearer <name>.<secret>` or HTTP `Basic`. The in-memory Bearer
cache of frontend-auth.md §3.3 keys on the SHA-256 of the whole token
and maps to the credential and its user. Failures stay slowed per
source (`credentials::limits`), and also per name, so one user's
password cannot be guessed faster by spreading the source.

The operator's agent token, used by the front-end socket, is no user's:
it stays as today and means the operator.

As built (bead mimid-vc8m.5):

- **Salt.** The salt is `users.scram_salt` only, made with the user's
  row; the per-user `credential_meta` row that held one before is gone,
  and the credential schema moved to version 3 (versions 1 and 2 are
  refused, not converted). Each verifier is of the whole token in its
  shown form, `<name>.<secret>`, so a SCRAM password is the whole token.
- **Server secret.** Not in `meta`, which became per user in bead
  mimid-vc8m.3: in a global table of its own, `credential_secrets`
  (row `fake_salt_key`, 32 octets), listed with its reason in the
  schema test's global tables.
- **The check across users** is `credentials::Logins`, one per
  database, opened by path and tied to no user; the daemon gets it from
  its `Credentials` (`Credentials::logins`), and bead mimid-vc8m.6 makes
  one `Logins` with a `Credentials` per user (`Logins::credentials`).
  `check_plain(token, username)`, `check_bearer(token, username)`,
  `check_hello(token)`, `scram_start(client_first)` and
  `scram_finish` answer a `Login` carrying the matched user's `Tenant`.
  `Credentials`, one user's, keeps the listing, adding and revoking.
  Every front end checks through `Logins`: the in-process JMAP endpoint
  and IRC front end, the front-end socket's hello, `Login`, `ScramStart`
  and `ScramFinish`; the binding of bead mimid-vc8m.4 stays (a login of
  a user other than the store's is none), and the front-end socket's
  hello, `Login` and SCRAM now keep it too.
- **Usernames.** A front end outside the agent's process checks the
  username itself before it sends `Login`, which carries none
  (`credentials::username_may_present`, against the app password's
  name): no change to the front-end protocol. The IRC nick sent with
  `PASS` is compared under the IRC casemapping.
- **Limits.** `users::MAX_NAME_LEN` is 64 octets (and no control
  characters), refused by `users::add` and read no further by a check;
  a presented token is at most `MAX_PRESENTED_LEN` (64 + 1 + 64)
  octets. Per name: `NAME_FAILURES_BEFORE_SLOWING` = 10 in the same
  10-minute window, the same doubling delay, at most `MAX_NAMES` = 4,096
  names; a success does not forget a name's count.
- **The operator's agent token** is no row of `credentials`: its
  SHA-256 is in the global table `operator_token`, written by the daemon
  at start and by `rotate-token`. At the front-end socket's hello it
  admits the front end as the operator's, with no `Tenant`. As a user's
  login on JMAP and IRC it is taken only while the database has exactly
  one user, enabled, and is then that user's (so N = 1 works as
  before); with several users it is refused as a wrong password is. It
  names no user, so a username that comes with it is not compared (the
  rule "a username must equal the token's name" is applied to app
  passwords, which have a name). It is not a SCRAM credential.

## 5. Running N users

The daemon reads `users` at start and runs, per enabled user: the
live-stream connection to this provider, the sync loop, expiry and
KeyPackage top-up, each a task holding that user's `Tenant`. Tens of
users is tens of task sets; nothing is put to sleep (Mark: tens, not
thousands). Their first syncs and first KeyPackage top-ups share one
`StartupGate`, whose permits bound how many run at once
(§5.2; bead mimid-vc8m.15).

One SQLite file has one writer. With WAL, tens of users' syncs, sends
and top-ups queue on it, in the order they came, at the write gate
(§5.1). §5.2 has the first measurements of how far that goes (bead
mimid-q13m).

The IRC front end gives each connection the `Store` view of its user;
its nicks and channel names (in `ext["irc"]`) are per user with the
records that hold them. The JMAP front end's session lists the one
account of the logged-in user (`account_id` is already derived from the
user URI). The `mimid` service nick and JMAP's system Chat speak for
the logged-in user only.

Out-of-process front ends (`mimid-irc` over the front-end protocol) stay
single-user in the first version, configured against one user. Serving
N users through them needs sessions in the front-end protocol, in the
agent, the Rust client and the C client: bead mimid-g7qi.

As built (bead mimid-vc8m.6):

- **Configuration.** `user_uri` and `token_file` go together: both name
  the one user the daemon runs, made or reused as before, so a
  configuration of one user is unchanged; neither (`Config::serves_table`)
  runs every enabled user of `users`, each with the live-stream token in
  its row. One without the other is refused, as is `[did_webvh]
  log_file` or `witness_file` without a user (they are one user's), and
  a table with no enabled user is refused at start
  (`StartError::NoUsers`). A disabled row (`users.disabled`) is not run
  and its credentials are no login. The users are read at start only.
- **A user who cannot be started** (bead mimid-hehk.101): an enabled
  user whose agent cannot be opened at start (the hub refuses their
  token, or names another user for it, or there is no saved hello with
  the hub out of reach, as after a `users add` that stopped after the
  row) or whose store cannot be built is logged at ERROR as
  `agent_user_not_started` with their URI and why, is not served (a
  login of theirs finds no routes, 401), and is named in the
  `agent_listening` line's `not_started` (`Daemon::not_started`); the
  others start. One person's broken account is not everyone's outage.
  The start fails only when no user starts, with the first one's error,
  as a configured user's failure ends it. A hub naming another user for
  a token at start was a failure of the whole start until Mark decided
  otherwise (2026-12-12, bead mimid-hehk.266): the agent is refused
  before any state of the user's is made, so nothing runs under the
  identity the hub named, and it is one user's failure like the others.
  Nothing retries the user on its own: `users enable <name>` on the
  running daemon starts an enabled user it does not run; if that start
  fails the row stays as it was, enabled, so the user is still one the
  daemon does not run. A `users enable` or `users add` on the running
  daemon whose start fails logs the same `agent_user_not_started`
  (bead mimid-hehk.266), and a user stopped because the hub named
  another user for its token logs `agent_user_stopping_wrong_user`
  (below), so every user the daemon does not run has a line in its log
  saying why. `users list`, with an address in `listen`, asks
  the running daemon (`GET /mimid/users/status`, the operator's
  endpoint below) and shows such a user as `not-running`; with no
  daemon answering it shows the rows.
- **One lock, N agents.** The daemon takes the state directory's lock
  once (`StateLock::take_dir`) and opens each user's agent under it
  (`Agent::open_for_held`). Each user has its own `Agent`, `Store`,
  live-stream connection and `Runner` (sync, expiry, KeyPackage top-up),
  its own `Credentials` over the one `Logins`, its own push
  subscriptions and its own JMAP `AgentChat`. A provider that names
  another user for one user's live-stream token while the daemon serves
  (an agent started from its saved hello learns it at its first
  connection) stops that user only (Mark, 2026-12-12; bead
  mimid-hehk.278), as `users disable` does: its routes serve nothing,
  its connections are closed, its loops end and its store is saved. Its
  row stays enabled, so `users list` and `GET /mimid/users/status` show
  it `not-running`, and the daemon logs `agent_user_stopping_wrong_user`
  at ERROR with the user and the provider's answer; the other users keep
  running, and `users enable <name>` tries again (which, with the token
  still wrong, fails as at the start, above). With a configured user,
  the daemon's only one, it stops the daemon, as it did, and
  `Daemon::serve` returns the error. The did:webvh log watch is the one
  user's, so it runs only with a configured user.
- **Routing, one place per front end.** The listeners are shared and a
  login picks the store: for HTTP, `http::Listener` holds one router per
  user behind one guard, which checks the credential through `Logins`
  and hands the request to the router of the login's `Tenant`
  (`Listener::route`); a login with no user (the operator token with
  several users) is 401. The Session therefore lists that user's one
  account, and a request naming another account is `accountNotFound`,
  since the dispatcher knows only its own. For IRC, a connection starts
  in the lobby (`lobby::Lobby`), which holds what registration needs
  and no user's store: the server name, the credential checks across
  users (behind `Authenticator`, which reads no record), the keepalive,
  whether Web Push is on with the process's VAPID key,
  and outside the agent's process whether the agent is up. The
  connection is a `register::Unregistered` until registration ends,
  and that type has no `Shared` to name until a login binds one
  (`lobby::Routes::route`, from PASS, SASL PLAIN or SCRAM; bead
  mimid-vc8m.11), so code that runs before a login cannot read a user's
  records. Registration hands the bound `Shared` to the `Session` that
  serves the connection for its life; the `mimid` service nick and the
  system Chat then speak for that user. A test sends every
  pre-registration command, and each registered command, to a daemon of
  two users and finds none of either user's markers in the answers
  (`crates/mimid-agent/tests/irc_lobby.rs`).
- **One store per user, however many connections.** Every connection of
  a user, IRC or JMAP, is served by that user's one `Store`: a message
  sent on one is seen on the others, as from a bouncer. The tests are in
  `crates/mimid-agent/tests/multi_user.rs`.
- **The front-end socket** stays one user's: with several users running
  it answers every hello with `Refused`, naming the count and bead
  mimid-g7qi, before the credential is read.
- **Writes.** Every connection to the one file is in WAL, and the
  agent's and store's write transactions begin `IMMEDIATE`. In front of
  them is the write gate below (§5.1); the cap on one user's connections
  is §7.
- **Web Push.** One VAPID key for the process (decision for Mark to
  confirm): the key is in the global table `push_server_keys`, made once
  and shared by every user, because a push service sees only the
  application server's key and every user's subscriptions are made by
  the one agent. The subscriptions stay per user. Separate keys per user
  would let a push service tell the users of one agent apart, which it
  can do anyway by endpoint, and would cost a key per user.
- **Operator tools.** `do`, `dump live`, `dump sync`, `dump` and
  `danger out-of-sync` take `--user <name>` (a `users.name`) and need it
  with several users; with one it may be left out. `dump <table> --user
  <name>` writes that user's rows of a table keyed by user. `dump users`
  is allowed to a terminal and never writes `live_token` or `scram_salt`
  (`dump::SECRET_COLUMNS`). The three runtime commands ask the daemon's
  operator endpoint on the loopback listener, which is the operator's
  and not a user route: `GET /mimid/users/state?user=<name>`,
  `POST /mimid/users/sync?user=<name>` and
  `POST /mimid/users/do?user=<name>` sit behind the same
  `http::operator_guard` as the `users` commands, accept the agent token
  only (an app password is refused), and select the running user whose
  store the command acts on (bead mimid-hehk.192). The user-facing
  `/mimid/state`, `/mimid/sync` and `/mimid/do` routes stay for a user's
  own credential. `app-password` needs a configured user; `rotate-token`
  works either way. Telemetry's `service.instance.id` is the state
  directory when no user is configured.

### 5.1 The write gate

As built (bead mimid-vc8m.9; `mimid_agent_core::write_gate`). SQLite's
busy handler makes a writer wait by polling with sleeps and serves no
one in order, so a user whose sync commits again the moment it commits
could keep another user's send waiting for a whole backlog. The gate
is one first-come, first-served queue per database file in the
process (`WriteGate::of`, by the file's canonical path): a writer takes
a `Turn`, waiting behind every turn taken before it, writes, and lets
it go.

- **Waiting for a turn does not block a thread** (bead mimid-vc8m.12).
  Async code awaits `WriteGate::turn()`, which joins the line and
  yields until the turn comes, so the runtime's threads keep serving
  IRC keepalives, HTTP and the live streams while a long transaction
  ahead runs; the caller then writes synchronously under the turn and
  drops it before its next await. The synchronous writes under it
  (`WriteGate::begin`, `Agent::save`, `Logins::writing` and the rest)
  take a turn within it without waiting. A blocking wait
  (`WriteGate::enter`) is left for code with no await to take the turn
  at, and must not run on a thread that drives async tasks: a build
  with debug assertions panics there (tokio's own test of such a
  thread decides), so a write path that missed its `turn().await`
  fails its tests. The paths that block are the CLI's (run on a
  thread of the blocking pool, or with no runtime) and synchronous
  tests; the rest await.

- **Where it is taken.** Where write transactions open, so a caller
  does not choose it: `WriteGate::begin` (an `IMMEDIATE` transaction
  under a turn) in the store's `Database` (`open`, `save_with`,
  `save_self_state`), the credential table's `Logins` (`open`,
  `set_operator_token`) and the push table's (`open`, `register`); a turn
  around the single-statement writes of `Logins::writing` (purging
  revoked rows, `last_used_at`, adding and revoking app passwords) and
  of the push table (`key`, `server_key`, `unregister`); and in the
  agent, `Agent::in_transaction`, `Agent::save` (a turn within the
  transaction's when inside one), `Agent::acknowledge`, the batches of
  `Agent::receive`, KeyPackage minting, the media-secret export (it
  punctures the secret tree), `Agent::forget_peer`, and at open the
  schema and user row, OpenMLS's migrations, a new identity and the
  peer table. `Agent::acknowledge_in` writes in the store's transaction,
  under the store's turn. `users::single_user_at` (start of a
  configured user, the CLI) takes a turn. Each of these is reached
  from async code through an await of the turn: the agent's async
  methods await it before each synchronous write (`Agent::turn`,
  `save_now`, `transaction`), and its writes that were synchronous and
  public (`join`, `acknowledge`, `accept_identity`, `forget_peer`,
  `media_secret`, `mint_key_packages`, `record_published`,
  `apply_key_package_list`) are async now; `Store::save` and
  `Store::open_database` await it before the file's lock; `Credentials`
  `add` and `revoke` and the push table's `key`, `server_key`,
  `register` and `unregister` are async; the daemon awaits it around
  the opens of `Logins`, the operator token, each user's credentials
  and push table. A credential's last use (`Logins::note_used`, called
  from synchronous login checks) is written at once if the turn is
  free, else by a task of its own that awaits it.
- **Why it cannot be skipped.** Every connection the daemon keeps on
  the file (each user's agent connection, store `Database`, `Logins`,
  `PushSubscriptions`) is watched (`WriteGate::watch`): SQLite's commit
  hook catches any write transaction that commits on it while the
  thread does not hold the turn, logs `agent_write_outside_gate` at
  ERROR and counts it; with debug assertions (every test and CI run)
  it rolls the write back, so a write path that forgets the gate fails
  its tests rather than racing. A release build lets the write commit
  (Mark, 2026-12-10): the gate is for fairness, and a path no test
  reached should cost fairness, not the user's write. A turn is reentrant on its thread, for the task that
  holds it. Lock order: the turn first, then a connection's own mutex
  (it was the other way round while every wait blocked; a wait that
  awaits cannot hold a mutex across it); nothing taken under a turn
  waits for anything a waiter at the gate holds.
- **No await but the database's under a turn.** `Turn` is neither
  `Send` nor `Sync`, so a spawned future cannot hold one across an
  `.await`; every turn is taken and dropped in synchronous code. The
  code already kept transactions out of awaits: `in_transaction`'s
  step is synchronous; the outbox writes its entry under one turn,
  lets it go, sends, and takes another to record the answer
  (agent-frontends.md §3 step 10, unchanged); the store's save awaits
  its front ends' `before_save` before it takes the file and the turn,
  and turns a copy of the records into rows and blob references before
  the turn too, work in proportion to the user's history that no other
  user's write waits for; a save with no row, self-state register or
  delivery to write takes no turn at all (bead mimid-hehk.6);
  the sync fetches attachments between its two phases with no
  transaction open. The one new holder across several steps, the
  receive batch, is a synchronous function that returns before every
  await (a leave Commit, `maybe_commit_waiting`).
- **Batching.** `Agent::receive` hands the Messages it fetched to
  `Agent::handle_fetched`, which applies them in batches: one turn, one
  transaction, each Message a whole delivery in a savepoint of its own.
  A batch commits at `MAX_BATCH_DELIVERIES` (64) deliveries or
  `MAX_BATCH_OCTETS` (1 MiB) of bodies, when another writer waits
  (`WriteGate::others_waiting`, read after each whole delivery, so only
  whole deliveries commit and the next batch queues behind the waiter),
  and before anything that awaits. Why these caps: a commit in WAL at
  `synchronous = NORMAL` costs no flush, so what batching saves is the
  per-transaction work around it (the agent's state row is written
  before and after each transaction), which is spent after a few dozen;
  the caps bound what a rollback or a crash redoes and how far the log
  grows before a checkpoint may copy it back, the octet cap because a
  count does not bound that for large deliveries. A delivery that fails
  rolls back to its savepoint alone and the ones before it commit, as
  when each was a transaction of its own. The store's save of a round
  was one transaction for the whole round; bead mimid-vc8m.14 split it.
  `Agent::receive_bounded` now hands the store one batch of the fetch at
  a time, at most the same `MAX_BATCH_DELIVERIES` (64) and
  `MAX_BATCH_OCTETS` (1 MiB) bounds, and `Store::sync` applies and saves
  each batch with its own `Receipt`. A delivery's records, self-state
  registers and acknowledgement still commit together, in the
  transaction of their batch; the next batch is not received until that
  save returns. Fetched Messages not handled yet stay in the agent's
  memory and the provider position stays before them, so a crash loses
  only what was not committed and the rest is fetched again; the
  MessageId index and tombstones make the replay harmless. The same
  per-batch save is what lets another user's queued write take a turn
  between batches instead of behind the whole backlog.
- **Crash safety, unchanged.** The journal entries of a batch's
  deliveries and their MLS state commit together or not at all, so a
  crash mid-batch leaves the position before the batch and every
  delivery of it is handled again from the same OpenMLS state; nothing
  is journaled twice, since what was journaled is committed with the
  `handled` marks that skip it. The store still acknowledges in the
  transaction that writes the records. The outbox still sends again the
  bytes it stored and never encrypts again.
- **busy_timeout.** Kept at 10 s (`write_gate::BUSY_TIMEOUT`, on watched
  connections through a busy handler that counts its waits,
  `write_gate::busy_waits`) as the backstop for what is outside the
  gate: `dump`, `danger`, `users remove` (§6.1) and any other process
  on the file. Two of this
  process's writers no longer meet in it.
- **Tests.** The gate itself (`write_gate` unit tests: order of
  service, reentrancy, a write outside a turn refused);
  `crates/mimid-agent-store/tests/write_gate.rs` (a backlog applied in
  fewer transactions than deliveries, counted by the commit hook;
  a catch-up round saved in bounded batches with its journal emptied;
  another user's write queued mid-backlog commits before the batching
  user applies another delivery; a crash mid-batch, a failed delivery
  mid-batch, a failed second-batch save and a failed second-batch
  acknowledgement after the first batch committed neither lose nor
  repeat a delivery); `mimid-agent-core`'s `bounded_take` test (the
  count and octet caps, an exact octet fit, an oversized first Message,
  and limits below one);
  `crates/mimid-agent/tests/write_gate.rs` (two users sending at once
  through the daemon with both sync loops running: no busy wait, no
  write refused).
- **Limitations.** A blocking wait (`WriteGate::enter`) reached on a
  runtime thread is a test failure with debug assertions and, in a
  release build, blocks that thread as every wait did before bead
  mimid-vc8m.12. A holder that awaited while holding the turn, which a
  spawned future cannot do (`Turn` is not `Send`) but `block_on`'s
  future or a `LocalSet` task could, would hold every writer behind it.
  The gate is per process. A catch-up batch is still one transaction of
  up to 64 deliveries or 1 MiB of bodies, so it can hold the turn for
  that write; the bound is the batch, not the whole round. §5.2 measures
  it under load (bead mimid-q13m), including the before/after of bead
  mimid-vc8m.14.

### 5.2 What the load test measured

Bead mimid-q13m, run 2026-12-18 on this checkout (`411bd286`), with the
tool in `tools/loadtest` (its README says how to repeat a run). The
machine had 18 logical CPUs and 32 GiB of RAM; state was on the local
NVMe filesystem. The binary was a release build. One process held the
real `mimid_agent::Daemon` (every enabled user of its `users` table)
and the real `mimid-server` stack over loopback, as
`crates/mimid-agent/tests/common/mod.rs` wires it. The hub used
`Store::open` (`synchronous = FULL`); the agent used its production
settings. Latency is from immediately before `Store::send` to the
recipient's store publishing the message on its change feed: no IRC or
JMAP transport, no client render, no network hop. Numbers below are
from the runs of these exact commands; `wall` is the whole run,
including setup and teardown, not the measured send phase.

**Listener caveat (bead mimid-5yke).** The runs in this section predate
the harness correction and used the tool's bare `axum::serve` listener,
which did not set `TCP_NODELAY`. Their latency/timing columns can include
the Nagle/delayed-ACK mode (about 40 ms on Linux, scheduling-dependent).
The write-gate counters are unaffected, and all historical values are
left as recorded. `tools/loadtest` now serves through
`mimid_server::net::serve`, as production does.

```sh
./tools/loadtest/run.sh one-room --users 10  --group-size 10  --messages 100 --rate 20 --senders 4
./tools/loadtest/run.sh one-room --users 30  --group-size 30  --messages 200 --rate 30 --senders 8
./tools/loadtest/run.sh one-room --users 100 --group-size 100 --messages 100 --rate 20 --senders 8
./tools/loadtest/run.sh one-room --users 100 --group-size 30  --messages 100 --rate 20 --senders 8
./tools/loadtest/run.sh one-room --users 300 --group-size 100 --messages 100 --rate 20 --senders 16
```

**One room, N local users, G in the room.** `wait` is the time to a
write-gate turn; `hold` is the outermost turn's time, the writer's
occupancy of the file (the transaction plus the work under the same
turn). `B/copy` is the agent database's file-plus-WAL growth divided by
the number of delivered recipient copies; it includes indexes, free
pages and WAL movement, not just message bodies. Peak RSS is the
process's high-water mark, setup included. CPU is the process's user
and system time over the measured phase, hub included.

| N | G | messages | offered R (senders) | achieved msg/s | send-to-visible p50 | p99 | gate wait mean / max | gate hold mean / max | SQLITE_BUSY | B/copy | CPU | peak RSS | wall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 10 | 10 | 100 | 20 (4) | 18.15 | 40 ms | 78 ms | 3.2 / 23.8 ms | 0.14 / 7.8 ms | 0 | 1,479 | 113% | 107 MiB | 8.2 s |
| 30 | 30 | 200 | 30 (8) | 9.63 | 224 ms | 401 ms | 23.8 / 117.9 ms | 0.27 / 19.5 ms | 0 | 1,436 | 150% | 265 MiB | 26.4 s |
| 100 | 30 | 100 | 20 (8) | 10.24 | 200 ms | 320 ms | 23.1 / 79.5 ms | 0.16 / 38.1 ms | 0 | 1,432 | 156% | 330 MiB | 23.9 s |
| 100 | 100 | 100 | 20 (8) | 2.46 | 962 ms | 1.75 s | 101.3 / 460.0 ms | 0.36 / 90.3 ms | 0 | 1,434 | 141% | 797 MiB | 123.5 s |
| 300 | 100 | 100 | 20 (16) | 1.63 | 1.36 s | 3.04 s | 163.1 / 868.5 ms | 0.29 / 486.5 ms | 0 | 1,472 | 120% | 821 MiB | 647.8 s |

The process's `/proc/self/io` `write_bytes` over the same measured
phases, which include the hub as well as every local agent, were
0.109 GB (N=10), 0.666 GB (N=30, G=30), 0.328 GB (N=100, G=30),
1.389 GB (N=100, G=100) and 1.670 GB (N=300, G=100). These are bytes
the process handed to the block layer, so they include WAL rewrites
and the hub's `synchronous = FULL` commits; they are not the
message-payload cost.

The last row is 300 local users with 100 in the room, not a
300-member room. A 300-member room was not run: the 100-member room at
300 users already spent 648 s in setup, joins and the measured phase
(61.3 s of the last figure is the send phase itself). The N=100 row
with G=30 is the group-size comparison: at the same 100 local users,
the smaller room achieved 10.24 msg/s against 2.46, and p50 200 ms
against 962 ms. At a fixed room size of 100, going from 100 to 300
local users still raised p50 (0.96 s to 1.36 s), so local users
outside the room are not free either: the room's membership drives
the per-copy work, while the daemon's other users add to the shared
writer's queue.

**Mixed rooms.** 30 local users in three rooms of ten (disjoint):
`mixed-rooms --users 30 --rooms 3 --room-size 10 --messages 200
--rate 30 --senders 4`. All 200 sends succeeded, 25.70 msg/s, 1,800
recipient deliveries, p50 51 ms, p99 139 ms (max 179 ms); gate wait
mean 6.0 ms, max 41.6 ms, hold max 16.6 ms, 0 SQLITE_BUSY; 1,381 B per
delivered copy, CPU 162%, peak RSS 162 MiB, wall 14.2 s. Three rooms
of ten cost less than one room of thirty at the same 30 users, which
is what the per-message per-local-member cost predicts.

**Commit storm.** `commit-storm --users 30 --group-size 30 --commits
30 --storm-users 10`: three rounds of ten concurrent self-updates,
then ten leaves and ten re-joins, 50 operations. 27 returned an error;
the recorded errors are `WrongEpoch` from updates built at the same
epoch, which is the expected result when the hub takes one Commit per
epoch. Operation p50 109 ms, p99 380 ms; gate wait mean 20.8 ms, max
124.5 ms, hold mean 0.66 ms, max 81.1 ms, 0 SQLITE_BUSY; CPU 88%, peak
RSS 170 MiB, wall 14.4 s. The final wait found every member active in
the room again.

**Cold start.** A separate load-generator agent sends the backlog to
the shared room while the N-user daemon is stopped; the time starts
before `Daemon::start` and ends when every user's store has the last
backlog message. `from serve` starts once the restarted daemon's
observers are ready, which is after `Daemon::start` returned and its
`serve` task had been spawned.

| N | backlog per user | `Daemon::start` | all caught up | from serve | gate wait mean / max | SQLITE_BUSY | wall |
|---|---|---|---|---|---|---|---|
| 10 | 100 | 54 ms | 624 ms | 570 ms | 3.9 / 54.4 ms | 0 | 9.9 s |
| 30 | 200 | 144 ms | 3.13 s | 2.99 s | 12.6 / 123.6 ms | 0 | 22.2 s |

Agent file+WAL growth over the same cold starts was 6.82 MB (6,824 B
per backlog copy) at N=10 and 16.85 MB (2,809 B per copy) at N=30.
Those figures also include the users' first KeyPackages and OpenMLS
state, so they are not a per-message cost like the one-room B/copy
column.

**Startup staggering (bead mimid-vc8m.15).**

`RunnerOptions::startup` gives every user's runner a clone of one
`StartupGate`. A runner's first round takes one permit before its
`BeforeSync` hook and holds it through `Store::sync`, the `AfterSync`
hook, the expiring-KeyPackage work and its first KeyPackage top-up.
`Store::sync` drains the provider's fetch in bounded batches before it
returns, so the permit's release is the event "this initial sync has
drained", not a timer. The permit is dropped after a failed sync too,
and a runner waiting for one also wakes at its stop signal. All users'
runners are still spawned at the start; only their first rounds are
admitted gradually. That preserves the existing failure isolation: a
user whose agent cannot open at all takes no permit, one whose sync
fails returns it, and one slow sync consumes only one of the bound's
places. The write gate (§5.1) is unchanged.

The daemon computes the bound from the host, once at start:

```
available_parallelism = std::thread::available_parallelism()
startup_syncs = max(2, available_parallelism)
```

Every user's agent and store is already open before any runner starts,
so this bound does not decide how many users are resident; it bounds
the sync work in flight against the one SQLite writer. One sync can do
MLS and provider I/O while another holds the writer, and a CPU can run
one such sync at a time. Admitting one per available logical CPU keeps
the writer fed without a queue of idle-but-started users; more than the
CPUs can run would only lengthen that queue. The hub, the live streams
and the front ends share those CPUs rather than having one reserved.
Two is the floor because with one permit a single stuck initial sync
would stop every other user's first sync; with two, one slow user
leaves a place for all the others. The constant is INVENTED, NOT FROM
SPEC; the write gate remains the place that orders writes.

The machine was the one above (18 logical CPUs, 32 GiB of RAM), so the
bound after the change was 18. **Before is the un-staggered code**, in
two forms: the original pre-change runs at commit `1824c89f` (after
bead mimid-vc8m.14's batching, before this bead), and a control binary
built from this same checkout with only the
`.with_startup(Some(Arc::clone(&self.startup)))` call in
`Roster::start_loops` removed. **After is this checkout with the
`StartupGate`**, bound 18. Both were built from the same sources apart
from that one call, so the control has no staggering and the other
does.

The host was shared with other workspaces' builds throughout these
runs; the load average was high and one after run was an outlier. To
keep the comparison honest, the control and gated binaries were run
back-to-back, alternating which went first, three times at each size.
The table gives the median of each metric over those three runs, not a
single lucky run. Absolute times are not comparable with the quieter
rows above. The binaries and the build environment were:

```sh
export RUSTC_WRAPPER=sccache
export SCCACHE_CACHE_SIZE=60G
export CARGO_INCREMENTAL=0
export SCCACHE_BASEDIRS=/data/cargo:/data/PROJECT/mimid:/home/mark/.local/share/opencode/worktree:/home/mark/Cache
export CARGO_TARGET_DIR=/home/mark/Cache/mimid-target-startup-stagger

# after: this checkout's gated source
cargo build --release --locked --manifest-path tools/loadtest/Cargo.toml
cp "$CARGO_TARGET_DIR/release/mimid-loadtest" /data/tmp/opencode/mimid-loadtest-staggered-k18
# before: the same source with the one .with_startup(...) call removed
cargo build --release --locked --manifest-path tools/loadtest/Cargo.toml
cp "$CARGO_TARGET_DIR/release/mimid-loadtest" /data/tmp/opencode/mimid-loadtest-ungated
```

The original pre-change single runs (not the control binary) were:

```sh
./tools/loadtest/run.sh cold-start --users 30 --backlog 200 \
  --out /data/tmp/opencode/startup-before-30.json --label startup-before-30
./tools/loadtest/run.sh cold-start --users 10 --backlog 100 \
  --out /data/tmp/opencode/startup-before-10.json --label startup-before-10 \
  > /data/tmp/opencode/startup-before-10.stdout.json
```

N=30 took 2,767.6 ms to all caught up (2,621.5 ms from serve), and
N=10 took 468.4 ms (423.1 ms). Those are the original before numbers;
the controlled comparison below is the like-for-like one on this
host.

The exact controlled runs were:

```sh
run() { binary="$1"; tag="$2"; "$binary" cold-start --users 30 --backlog 200 \
  --out "/data/tmp/opencode/$tag.json" --label "$tag" \
  > "/data/tmp/opencode/$tag.stdout.json"; }
run /data/tmp/opencode/mimid-loadtest-ungated before-controlled-30-1
run /data/tmp/opencode/mimid-loadtest-staggered-k18 after-controlled-30-1
run /data/tmp/opencode/mimid-loadtest-staggered-k18 after-controlled-30-2
run /data/tmp/opencode/mimid-loadtest-ungated before-controlled-30-2
run /data/tmp/opencode/mimid-loadtest-ungated before-controlled-30-3
run /data/tmp/opencode/mimid-loadtest-staggered-k18 after-controlled-30-3

run10() { binary="$1"; tag="$2"; "$binary" cold-start --users 10 --backlog 100 \
  --out "/data/tmp/opencode/$tag.json" --label "$tag" \
  > "/data/tmp/opencode/$tag.stdout.json"; }
run10 /data/tmp/opencode/mimid-loadtest-ungated before-controlled-10-1
run10 /data/tmp/opencode/mimid-loadtest-staggered-k18 after-controlled-10-1
run10 /data/tmp/opencode/mimid-loadtest-staggered-k18 after-controlled-10-2
run10 /data/tmp/opencode/mimid-loadtest-ungated before-controlled-10-2
run10 /data/tmp/opencode/mimid-loadtest-ungated before-controlled-10-3
run10 /data/tmp/opencode/mimid-loadtest-staggered-k18 after-controlled-10-3
```

| N | backlog per user | side | `Daemon::start` | all caught up | from serve | gate wait mean / max | gate hold mean / max | SQLITE_BUSY | wall |
|---|---|---|---|---|---|---|---|---|---|
| 30 | 200 | before: ungated control | 250.4 ms | 5,138.5 ms | 4,888.0 ms | 20.3 / 182.6 ms | 0.67 / 33.4 ms | 0 | 39.6 s |
| 30 | 200 | after: bound 18 | 210.3 ms | 6,024.1 ms | 5,892.1 ms | 14.4 / 158.2 ms | 0.55 / 64.3 ms | 0 | 28.7 s |
| 10 | 100 | before: ungated control | 116.7 ms | 1,380.5 ms | 1,253.2 ms | 8.3 / 66.3 ms | 0.97 / 37.1 ms | 0 | 10.5 s |
| 10 | 100 | after: bound 18 | 76.3 ms | 804.4 ms | 728.1 ms | 5.1 / 43.3 ms | 0.57 / 18.8 ms | 0 | 10.1 s |

Every user saw every backlog message in every run (200 of 200 at
N=30, 100 of 100 at N=10), with no send failure and no
`SQLITE_BUSY`. At N=30 the bound lowers the median writer wait (mean
20.3 to 14.4 ms; max 182.6 to 158.2 ms) but moves some catch-up later,
so the median all-caught-up time rises from 5.14 s to 6.02 s. That is
the trade a permit makes: a shorter queue, not a faster last user. One
after run took 27.6 s during a load spike; the median is over three
runs, so that one does not set the table. At N=10, ten initial syncs
fit under the bound of 18, so every user still starts at once; those
rows are a control, and their difference is host load, not the gate.

**One user's catch-up while others send.** Only user 0 is in the
load generator's backlog room, so only user 0 has the large backlog;
every other user sends in the shared room from the same serve start.
`catch-up --users N --backlog B --messages 100 --rate 20`.

| N | target backlog | senders | target all caught up | other-user deliveries before target finished | others' p50 / p99 during catch-up | achieved msg/s | gate wait mean / max | gate hold max | SQLITE_BUSY |
|---|---|---|---|---|---|---|---|---|---|
| 10 | 200 | 4 | 185 ms | 24 | 54 / 113 ms | 18.31 | 3.7 / 29.5 ms | 13.7 ms | 0 |
| 30 | 500 | 8 | 621 ms | 113 | 238 / 329 ms | 7.68 | 24.3 / 176.1 ms | 143.3 ms | 0 |

The target catches up quickly in these runs, so the "during" column
is a small prefix of the 100 other-user sends. Over the whole phase
the other users' p50/p99 were 46.5/115.9 ms at N=10 and 241.6/412.9 ms
at N=30. The write gate does its job (no SQLITE_BUSY in any run); it
does not make one file's writers parallel.

**Bounding the catch-up save (bead mimid-vc8m.14).** The same scenario
was run before and after the split, on the machine above, with no other
workspace build or test running. `--out` and `--label` only captured the
JSON; the measured commands were:

```sh
# before (checkout 9ccf5fbd)
./tools/loadtest/run.sh catch-up --users 30 --backlog 500 --messages 100 --rate 20 --senders 8 \
  --out /data/tmp/opencode/catchup-before.json --label catchup-before
# after (bead mimid-vc8m.14, commit 1824c89f)
./tools/loadtest/run.sh catch-up --users 30 --backlog 500 --messages 100 --rate 20 --senders 8 \
  --out /data/tmp/opencode/catchup-after-2.json --label catchup-after-2
```

| run | target caught up | other-user deliveries before target finished | others' p50 / p99 during catch-up | others' p50 / p99, whole phase | achieved msg/s | gate wait mean / max | gate hold max | SQLITE_BUSY |
|---|---|---|---|---|---|---|---|---|
| before | 1,112 ms | 206 | 203 / 297 ms | 251 / 729 ms | 6.18 | 25.0 / 508.9 ms | 264.7 ms | 0 |
| after | 1,686 ms | 672 | 116 / 285 ms | 200 / 362 ms | 10.79 | 20.1 / 111.3 ms | 47.6 ms | 0 |

Both runs delivered all 500 backlog messages to the target and all
2,800 other-user copies (100 sends to 29 recipients), with no send
failure, no duplicate and no lost delivery. The target takes longer
after the split because the other senders get their turns between its
batches; the other users' latency and the send rate improve, and the
longest write-gate hold falls from 265 ms to 48 ms (the wait from
509 ms to 111 ms). The after numbers are one run, as are the rows above;
treat the difference as the shape of the bound, not a benchmark with
confidence intervals.

**OpenMLS state per local member.** Group-scoped blobs (`LENGTH` of
`group_data`, epoch key pairs, own leaf nodes, proposals and VC
tables; key packages and signature keys are user-scoped and excluded)
were about 6.9 KB per user's self room. A shared room's group state
per local member grew with the room: median 30 KB at 10 members
(28.8-30.8 KB), 73.5 KB at 30 (71.0-75.7 KB), 217.7 KB at 100
(212.3-217.8 KB); at 300 local users with 100 in the room it was
221.1 KB. The mixed rooms' 10-member groups were 30.1 KB median. These
are logical blob bytes, not SQLite pages.

**What bites first, and the follow-ups.** The gate's wait grows with
N and room size even though SQLite never reports busy: one file, one
writer. The one-room runs show the throughput ceiling. The store's
round save was the largest transaction left to bound, and bead
mimid-vc8m.14 split it into the same bounded batches the agent applies
(see the before/after above). Startup is the next bound, bead
mimid-vc8m.15, measured below; the remaining follow-up is
mimid-vc8m.16 (shard users across database files), a measurement to act
on, not a change already made.

**Run-to-run variation.** This is one machine with other work on it,
and the numbers are from one recorded run per row, not a benchmark
with confidence intervals. An earlier catch-up run while another
workspace test suite was active showed multi-second waits; the later
reruns in the table did not, and a second N=30 rerun gave a 621 ms
target catch-up after an 877 ms one. Two N=10 rate attempts while
other builds saturated the machine (offered 5 and 50 msg/s) achieved
only 0.26 and 0.38 msg/s, with p50 4.9 s and 3.8 s; they are not in
the table, and there is no clean rate sweep. Treat the rows as
evidence of where the writer's time goes and of the shape of the
curve, not as a latency promise.

#### Sharding prototype (bead mimid-vc8m.16)

The design is in §5.3 below; the bead's design field has the longer
version. A full implementation was not made here: it changes the Agent's
path handling, user placement and mirroring, the roster, credentials and
push placement, blob-reference visibility, removal, dump/danger, and
migration, and a half-sharded daemon is worse than none. What was
measured is the write-scaling question, with a load-test-only prototype.

**Prototype.** `--shards K` in `tools/loadtest` starts K ordinary
multi-user `Daemon`s in the same process, each with a disjoint subset of
the users in its own state directory and its own `mimid.sqlite`. The
users keep their global ids, so OpenMLS `owner`s are the ones the design
would use. This gives each shard the production agent/store schema, WAL
and `WriteGate::of(path)` queue. It is not the designed daemon: each
shard also has its own `users`, credentials and global tables, its own
blob directory, and its own listener set; no cross-shard login, shared
credential, blob-reference or migration path is exercised. It is an
upper-bound measurement of the write path, not a half-built production
sharding mode.

The checkout was `d4aaacbe` plus the load-test-only prototype; the
machine was the 18-logical-CPU, 32 GiB host above, on local NVMe, with
the same release-build environment as the startup-staggering runs
(`sccache`, `CARGO_INCREMENTAL=0`,
`CARGO_TARGET_DIR=/home/mark/Cache/mimid-target-shard-users`). Each
one-room row is one run; the mixed rows are medians of three
alternating runs per shard count. The JSON files are under
`/data/tmp/opencode/`: `one-room-100-shards-K.json`,
`one-room-300x100-shards-K.json`, and
`mixed-30-shards-K-rep-R.json` (the mixed tables give the median of
`R = 1, 2, 3`). Commands:

```sh
./tools/loadtest/run.sh one-room --users 100 --group-size 100 \
  --messages 100 --rate 20 --senders 8 --shards K
./tools/loadtest/run.sh one-room --users 300 --group-size 100 \
  --messages 100 --rate 20 --senders 16 --shards K
./tools/loadtest/run.sh mixed-rooms --users 30 --rooms 3 --room-size 10 \
  --messages 200 --rate 30 --senders 4 --shards K
```

**One room.** `wait` and `hold` are aggregated over every shard's gate
(the global `gate-metrics` counters); `B/copy` is the sum of the shard
database files plus WALs, divided by delivered recipient copies. All
100 sends reached all 99 recipients (9,900 copies), with no send failure
and no `SQLITE_BUSY`, in every row.

| N local users | G in room | shards | achieved msg/s | send-to-visible p50 | p99 | gate wait mean / max | gate hold mean / max | B/copy | CPU | peak RSS | wall |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 100 | 100 | 1 | 2.21 | 1,100 ms | 1,432 ms | 106.3 / 351.2 ms | 0.45 / 71.2 ms | 1,432 | 129% | 828 MiB | 87.5 s |
| 100 | 100 | 4 | 5.49 | 322 ms | 542 ms | 34.3 / 202.2 ms | 0.57 / 119.9 ms | 1,412 | 444% | 557 MiB | 43.5 s |
| 100 | 100 | 8 | 9.17 | 198 ms | 322 ms | 18.7 / 86.1 ms | 0.55 / 24.4 ms | 1,416 | 982% | 483 MiB | 33.6 s |
| 100 | 100 | 16 | 4.90 | 279 ms | 457 ms | 4.0 / 87.6 ms | 0.57 / 66.4 ms | 1,395 | 1,272% | 449 MiB | 44.9 s |
| 100 | 100 | 100 | 4.20 | 334 ms | 553 ms | ~0 / 1.0 ms | 0.47 / 63.7 ms | 2,985 | 1,307% | 465 MiB | 55.6 s |
| 300 | 100 | 1 | 2.33 | 1,038 ms | 1,499 ms | 113.4 / 369.2 ms | 0.17 / 22.3 ms | 1,476 | 146% | 1,050 MiB | 108.0 s |
| 300 | 100 | 8 | 8.66 | 238 ms | 375 ms | 22.8 / 101.8 ms | 0.36 / 26.1 ms | 1,443 | 1,007% | 705 MiB | 56.4 s |
| 300 | 100 | 12 | 6.06 | 287 ms | 441 ms | 14.6 / 75.3 ms | 0.41 / 31.7 ms | 1,427 | 1,303% | 679 MiB | 61.9 s |
| 300 | 100 | 18 | 4.04 | 366 ms | 573 ms | 4.8 / 80.0 ms | 0.35 / 24.5 ms | 1,468 | 1,262% | 675 MiB | 73.7 s |

**Mixed rooms.** 30 local users, three disjoint rooms of ten, 200
sends at offered 30 msg/s, 1,800 recipient copies. Medians of the three
runs:

| shards | achieved msg/s | send-to-visible p50 | p99 | max | gate wait mean / max | gate hold mean / max | B/copy | CPU | peak RSS | wall |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 28.52 | 44.4 ms | 113.2 ms | 129.7 ms | 4.74 / 30.7 ms | 0.14 / 11.5 ms | 1,404 | 157% | 160 MiB | 12.6 s |
| 3 | 28.90 | 31.0 ms | 67.9 ms | 86.8 ms | 0.90 / 39.9 ms | 0.19 / 26.3 ms | 1,623 | 178% | 145 MiB | 13.0 s |
| 6 | 29.35 | 28.5 ms | 59.0 ms | 69.5 ms | 0.24 / 26.1 ms | 0.21 / 27.0 ms | 1,602 | 198% | 140 MiB | 14.4 s |
| 30 | 29.89 | 28.6 ms | 47.8 ms | 70.0 ms | ~0 / 0.04 ms | 0.23 / 27.3 ms | 50,422 | 218% | 144 MiB | 13.9 s |

What the numbers say:

- The one-file writer is a real bound. With 100 users in one room,
  eight shards raised achieved sends from 2.21 to 9.17 msg/s and cut
  send-to-visible p50 from 1.10 s to 198 ms; with 300 local users and
  100 in the room, eight shards raised 2.33 to 8.66 msg/s and cut
  1.04 s to 238 ms.
- More files than CPUs' worth of useful parallelism is not better.
  At 16 and 100 shards the N=100 case used 12.7 and 13.1 CPUs and lost
  throughput to scheduling, per-file WAL and per-daemon overhead; at
  18 shards the N=300 case did the same. The mixed case had less work
  per send and kept improving latency, but its B/copy figure shows
  the cost of 30 WALs and 30 full auth/state databases in the
  prototype: 50 KB per copy against about 1.4 KB at one or six
  shards. The designed daemon would have one shared auth database,
  not 30, but it would still pay per-shard WAL and page costs.
- The prototype's B/copy is the target design's worst case, because
  each simulated shard carries a complete second `users`,
  credentials and global schema in its own file and its own blob
  directory. Up to 18 shards it stayed at the single-file 1.4 KB per
  copy, so the WAL overhead is not the main one-room cost.
- The runs are single runs on a shared host (three for mixed), not
  confidence intervals. They are comparable with each other, not
  with the older absolute rows above; the N=300 single-file row is
  108 s wall here, not the 648 s of the earlier pre-startup-gate run.
  The startup gate and host load both moved since then.

The recommendation is that sharding is worth implementing, with the
shared catalog and per-shard hot tables of §5.3, but not as a partial
change. The first implementation should pick a conservative shard
count from the host (8 on this 18-CPU machine is a starting
measurement, not a constant) and must land the migration and
cross-shard tests before it is used.

### 5.3 Sharding users across database files

Status: design only (bead mimid-vc8m.16). The prototype above is the
measurement; nothing in the daemon reads this layout yet. The design
keeps one daemon, one login surface, one user directory and one blob
directory, while giving independent users' hot writes separate
writers.

**Layout and activation.** A top-level `shards = N` (INVENTED, NOT FROM
SPEC) defaults to 1, which is exactly today's `<state_dir>/mimid.sqlite`
and the only mode the existing tests use. It is meaningful only for
the users-table mode (no `user_uri`/`token_file`). For N>1:

```
<state_dir>/
  lock                       # the one ownership lock
  agent-token
  mimid.sqlite               # shared catalog: users, auth, global state
  blobs/                     # one content-addressed store
  shards/0000/mimid.sqlite
  shards/0001/mimid.sqlite
  ...
```

The root lock covers every shard; shard files have no second
ownership lock, and each has its own WAL and `WriteGate::of(path)`.
Shard files keep the current agent/store/OpenMLS schema versions
(5/16). The root has a `shard_layout` row and agent/store version
markers above what an old binary reads, so an old binary refuses it
rather than opening the shared catalog as user state. A
`users.shard INTEGER NOT NULL DEFAULT 0` records stable placement; a
new user goes to the least populated shard (ties lowest). Placement is
explicit, not hashed, so it can be inspected and packed later.

**Shared tables** (root): `users` (the authoritative live token,
SCRAM salt, disabled/operator flags and `shard`), `credentials`,
`operator_token`, `credential_secrets`, `push_subscriptions`,
`push_keys`, `push_server_keys`, `edits`, `schema_version`, and the
layout/migration bookkeeping. Keeping credentials whole leaves
`Logins` and its fake-salt behaviour unchanged; credential writes are
not on the sync/send path. Push stays with auth because it is
low-volume, tied to credential lifetime, and needs one process VAPID
key. `blob_refs` is not shared (§Blob refs below).

**Per-shard tables:** OpenMLS's owner-keyed tables; `agent_state`,
`journal`, `outbox`, `peer_observation`, `pending_invite`,
`awaiting_tree`, `consumed_welcome`, `held_message`; the store's
`meta`, `rooms`, `people`, `clients`, `messages`, `bans`,
`read_positions`, `pending_attachments`, `tombstones`, `self_state`,
`self_state_watermark`, `catalogue_*`; `blob_refs`; and the file's
`schema_version`. Each row keeps its global user id, so
`UserId::mls_owner` is unchanged. A local `users` mirror holds only the
users assigned to that shard, with their root ids, so the existing
foreign keys and `Agent::open_for` keep working; the root is
authoritative and the mirror is rebuilt from it, never used for a
login.

**Opening and routing.** `AgentConfig` gains an optional database
path; `StateDir` keeps the root directory for the lock and private-mode
checks but opens the shard file. `Daemon::start` reads `users` and
`shard` from the root and opens each user's agent at
`shards/<shard>/mimid.sqlite`; `Store::open_database` follows the
agent. A login still returns one `Login::tenant`, and the existing
per-user HTTP/IRC routers still select that user's one store. No store
transaction spans files.

**Cross-user operations.** Add writes the root row and its shard
choice first, mirrors the row into that shard, then opens the agent
and makes identity/KeyPackages/password, extending today's
non-transactional, resumable enrolment. Disable/enable/password/
operator write the root; enable refreshes the mirror before opening
the user, and a mirror is never an authorization source. Remove
leaves rooms through the user's shard, deletes the shard rows, then
the root credentials/push and user row; a crash between leaves a
disabled user that a rerun finishes. `dump`, `danger`, `users list`
and usage resolve a name through the root and read the named shard;
`danger sql` acts on the root unless `--user` selects a shard.

**Blob references and deletion.** `blob_refs` stays in the user's
shard and commits with the records that name it. The daemon adds a
shared in-memory `BlobRefIndex`, keyed by global user id and rebuilt
from every shard at start. Each save publishes `old ∪ new` before its
shard commit (so additions are visible), commits records and refs
together, then publishes `new` (so removals become visible only
after the commit); a failed save restores `old`. A delete reads its
own current refs, the index and the process-wide held blobs. The
existing `BlobLock`, upload records, `Held` and `stored_by`/mtime
checks remain. Offline tools (`users remove`, `users list`, `dump`)
enumerate `blob_refs` in every shard instead; removal keeps today's
conservative age rule while other users run. The required test is
that an attachment named on two shards survives deletion on one and
disappears only after the last reference goes.

**Migration and compatibility.** With `shards = 1`, an existing
single-file agent needs nothing. With `shards > 1` and a legacy
single-file database, start refuses and names an offline
`mimid-agent <config> shards migrate`; there is no silent split. The
command takes `StateLock::acquire` and uses a resumable manifest: assign
`users.shard`; create each shard's schema and users mirror; copy
per-user rows by `user_id`, OpenMLS rows by `owner`, and the user's
`blob_refs`; verify per-user/per-table counts; then, after every shard
is copied, cut over by removing the per-user rows from the root and
writing the old-binary-refusing markers. The root is authoritative
until cutover and the shards after it, so a failure before cutover can
be discarded and one after it resumed; no transaction spans files.
The operator backs up the state directory first. Changing N or moving
a user later uses the same offline copy/verify/cutover mechanism;
there is no online rebalance.

**Required before this is built:** the single-file suite unchanged,
a sharded tenant canary, a held gate on shard A not blocking a save on
shard B, cross-shard add/disable/enable/password/operator/removal and
credentials/push, the blob cases above, and a populated-single-file
migration test. The load-test prototype's numbers are the case for
doing that work, not evidence that it is done.
## 6. Enrolment

`mimid-agent <config> users add <name>`:

1. Creates the account on this provider's hub through the hub's
   loopback admin API (`POST /local/v1/users`, then
   `POST /local/v1/users/{user}/tokens`), configured as
   `[provider] admin = "127.0.0.1:<port>"`. The agent and hub share a
   host in this mode.
2. Writes the user's row with the live-stream token and a new salt.
3. Generates the user's MLS identity and first KeyPackages under its
   new `Tenant`.
4. Prints an app password `<name>.<secret>` for the user's IRC and JMAP
   logins, once.

Also `users list` (with each user's message count, blob bytes and room
count, §7), `users disable <name>` (stops its loops, refuses its
logins, keeps its rows), `users remove <name>` (§6.1), and
`users password <name>` (a new app password).

**A running daemon** (Mark, 2026-12-10). Each command takes effect at
once, without a restart. Logins alone would not need it: every check
reads the credential table again when another process wrote it
(`PRAGMA data_version`). But each enabled user has loops that run
with nobody logged in (the live stream, sync, KeyPackage top-up) and a
`Store` holding their MLS state that routes point at, and something
has to start and stop those. So the CLI does not write under a running
daemon. It asks the daemon, over the daemon's loopback HTTP endpoint,
with the operator's token (the agent token; an app password is
refused). The daemon's handler makes the change and tells the rest of
the daemon itself: it starts a new or re-enabled user's loops and
routes, or stops a disabled or removed user's and closes that user's
open IRC and JMAP connections, and it answers once that is done. Which
path to take is the state directory's lock: if the CLI can take it,
no daemon runs, and the CLI writes the database itself.

Built in three steps: `users add / list / disable / enable / password`
and `[provider] admin` (bead mimid-vc8m.7.1); the daemon's endpoint and
its starting and stopping a user (mimid-vc8m.7.2); `users remove`,
whose first step is that disable, so the daemon has let go of the user
before the CLI writes any of their MLS rows (mimid-vc8m.7.3; §6.1).

As built (bead mimid-vc8m.7.1; mimid-agent's `users` module):

- **`[provider]`.** `admin` is the hub's `local_listen`, refused unless
  loopback (the API is plain HTTP and may carry the hub's token);
  `admin_token_file` holds the hub's `local_token`, sent as a bearer
  token. The daemon's users endpoint reads neither; the inline operator
  commands do, in the daemon, for `users add` and `users remove` from a
  session (bead mimid-9pkw). `users add` without `admin` is
  refused.
- **The user URI** is `mimi://<domain>/u/<name>`, the domain read from
  the hub (`GET /local/v1/hub-sender`, its identity `mimi://<domain>`),
  so the operator types the name only and the agent's configuration
  says no domain. A name is what `users::is_user_name` takes and has no
  `/`.
- **The order of `add`**: the name checked against the table first
  (an existing one refused before the hub is asked); then the hub's
  account (`409 account-exists` refused) and a token named
  `mimid-agent`; then the row (`users::add_at`); then the user's agent
  opened once under the lock (`Agent::open_for_held`), which makes the
  MLS identity, with `[x509]` as the daemon applies it, and
  `key_packages` KeyPackages published; then an app password named
  `enrolment`. Not one transaction: a failure before the row leaves the
  hub's account, and the error names it and the `mimid admin
  delete-user` that removes it; a failure after the row leaves the user
  enrolled, and the daemon makes the identity and KeyPackages at its
  start.
- **disable, enable** set `users.disabled` (`users::set_disabled_at`);
  every credential check sees it at its next read of the table.
- **password** replaces the user's `enrolment` app password, or makes
  it, in one transaction of the credential table
  (`Credentials::replace`), so the user is never left without one; the
  user's own app passwords are kept.
- **list** reads without the lock, beside a running daemon, as `dump`
  does (`mimid_agent_store::dump::usage`): per user, the rows of
  `messages`, the rows of `rooms` not `left`, and the octets of the blob
  files the user's `blob_refs` name. A blob several users name counts
  for each. An upload no record names yet is in the user's `uploads`
  rows, but this list counts only `blob_refs`, so it is in no user's
  figure here.
- **A running daemon.** Every command but `list` takes the state
  directory's lock; while a daemon holds it, see bead mimid-vc8m.7.2
  below. The commands are refused for a configuration with `user_uri`.
- **Tests**: `crates/mimid-agent/tests/users_cli.rs`, against a hub's
  admin API on loopback.

As built (bead mimid-vc8m.7.2; the daemon's `Roster`, mimid-agent's
`users::operator_router`):

- **The endpoint.** `POST /mimid/users/{add,disable,enable,password}`,
  `GET /mimid/users/status` (the enabled users the daemon does not
  run, for `users list`; bead mimid-hehk.266), and the operator's
  `GET /mimid/users/state`, `POST /mimid/users/sync` and
  `POST /mimid/users/do`, each with `?user=<name>` for the running user
  the operation is on (bead mimid-hehk.192), on the plain loopback
  listener (`listen`) only, merged beside the per-user routes and not
  behind `guard`, since it is no user's. Its one check is
  `http::operator_guard`: the Host check, then the agent token as a
  bearer, `Logins::check_hello` answering the operator's login; an app
  password (it has a dot) is refused unchecked, even its user's; failures
  slowed per source. The CLI asks it when it cannot
  take the lock, at the configuration's `listen` with the token from
  `agent-token`; `listen` absent or on port 0 is refused
  (`UsersError::DaemonRunning`). `add` still makes the hub's account in
  the CLI, which alone reads `[provider]`, and sends the live token to
  the daemon, which writes the row, opens the agent under its lock
  (identity, `[x509]`, KeyPackages topped up as at start) and makes the
  app password. A daemon of a configured user answers 409.
- **Users changeable at runtime.** Every place that serves a user holds
  a list behind a lock that changes with it: each HTTP `Listener`'s
  endpoints and routers (`std::sync::RwLock`), the IRC front end's
  `Routes` (`IrcFrontEnd::roster`, `IrcRoster::add`/`remove`), the
  front-end socket's users (`Shared::add_user`/`remove_user`; it serves
  only while exactly one runs, and a connection keeps the user it was
  admitted with), and one shared list of every store (attachment links,
  the reload). `Roster` is the one place that adds a user to all of
  them or takes one out of all, under an async mutex held for the whole
  command, so commands apply one at a time. The endpoint runs each
  command on a task of its own (`users::to_the_end`), so a client that
  goes away mid-command (Ctrl-C of the CLI, which makes hyper drop the
  handler) loses only the answer: a change cut short would have left a
  user out of the list with its loops still running, or served but not
  in the list (bead mimid-hehk.96). Each user has a stop of its
  own, raised by the daemon's, which ends its runner, change feed,
  chatPush and IRC Web Push tasks; a user started later is built as at
  start, with the invite setting a reload may have changed.
- **Letting a user go.** The user's `Connections` (§7) are the
  mechanism: besides the counted places of IRC, the JMAP WebSocket and
  EventSource, every HTTP request routed to the user and every
  front-end socket connection bound to them hold an uncounted guard
  (`Connections::hold`). A stop detaches the user from every list, then
  `Connections::close` tells each guard's holder to end (each kind
  selects on `ConnectionGuard::closed`: IRC answers `ERROR` "the
  operator stopped this user"), refuses new guards (an IRC connection
  bound but not yet registered is refused at registration), and waits
  for the last guard. A guard's count is taken before `closing` is read,
  so a caller cannot be handed a guard after close has returned, and
  close sees the count of one that was taken before it (bead
  mimid-hehk.70). An HTTP request still reading its body has that
  read fail, answered 400 (`http::cut_at_close`), so a client sending
  an upload slowly or not at all cannot hold the stop, and the
  operator's commands behind it, for as long as it chooses (bead
  mimid-hehk.102); a request whose body has all arrived, which may be
  writing, is waited for. Then the user's stop, their tasks joined, the
  store's last save and its live stream closed (`Store::close`), and a
  turn of the write gate as a barrier, so a write queued before (a
  credential's last use) has committed. Each holder drops its guard
  after the rest of what it held of the user's. The handler answers
  after that: from then on no task of the daemon's holds the user's
  store, which `users remove` (bead mimid-vc8m.7.3) relies on.
- **Not built:** the credential checks were already enough for logins
  (a disabled user's credentials match nothing); the daemon refreshes
  them at once after a change rather than at its next recheck. Disabling
  the last user leaves a daemon of none, which serves no login; it
  refuses to start that way.
- **Tests**: `crates/mimid-agent/tests/users_live.rs`.

As built (bead mimid-9pkw; the inline operator commands):

- **Who is an operator.** `users.operator`, off by default and written
  only by `mimid-agent <config> users operator <name> [on|off]`. The
  command writes the row beside a running daemon, under the file's write
  gate; every inline check reads the flag for its own user at the time
  it runs, so no reload or restart is needed. A database made before the
  column gains it, default 0, when opened for writing; the multi-user
  schema stays version 5.
- **The commands.** `users list`, `users add <name>`, `users disable
  <name>`, `users enable <name>`, `users password <name>` and `users
  remove <name> [--abandon]` are parsed by mimid-agent-store's `service`
  and run by one handler, `service::users_command`, on both front ends:
  IRC's `*mimid`, `MIMID` (QUOTE) and `SQUERY`, and a message the owner
  writes in JMAP's system Chat. The handler in mimid-agent's `users`
  module calls the same functions the CLI's commands do: the CLI's
  `hub_account` and `Roster::add_user` for add, `Roster::set_disabled`,
  `Roster::password`, `list_with`, and `remove_with` for remove. No
  second protocol and no copy of the CLI's logic.
- **One authorization check.** Every operator command goes through the
  one `authorized_operator` check of `Operator::is_operator` in
  mimid-agent-store's `service`, which reads the calling user's row. A
  non-operator is refused there, and the refusal is audited. The front
  end never decides.
- **Service-only answers.** IRC answers are NOTICEs from `*mimid` to the
  asking nick; JMAP's answer is a notice in the system Chat. Neither is a
  room's message. A command that makes an app password (`users add`,
  `users password`) is refused in the system Chat, whose answer is a
  stored notice for every client of the account (decision
  mimid-1wgh.221); from IRC it is shown once, as the CLI shows it. No
  answer of an operator command is a room message.
- **Audit.** One `agent_operator_command` event per command names the
  user, the command, its target and the outcome (`ok`, `failed`,
  `refused`, `secret-refused`, `unavailable`). No password or live-stream
  token is in it; a canary test holds the daemon's whole log.
- **Not OPER, and no fresh re-authentication.** Decision mimid-oqje: the
  login is the authority, per user, on both front ends. OPER has no
  O-line or per-connection operator state to fit.
- **Not from one's own session.** `users disable` and `users remove` of
  the user whose session runs the command are refused: stopping that
  user would stop the command itself. The CLI, or another operator's
  session, does it.
- **The hub's own admin commands are exposed through the same boundary**
  (bead mimid-49fe.4, below), after the shared `mimid-admin` crate gave
  the agent the hub's one implementation.

As built (bead mimid-49fe.4; the shared hub admin commands):

- **The commands.** `admin <command> [argument ...]` on IRC's `*mimid`,
  `MIMID` (QUOTE) and `SQUERY`, and in JMAP's system Chat. The word after
  `admin` is parsed by `mimid_admin::Command::parse`, exactly as
  `mimid admin <config.toml>` parses it: `admin rooms`,
  `admin token mimi://a.example/u/bob`, `admin provider-key --private`,
  `admin dump token --to <file>`, and every other shared command. The
  prefix is needed because `rooms`, `users`, `remove`, `ban` and
  `consent` already name something local in the service. There is no
  second parser or second request path.
- **One authorization check.** `admin` goes through the same
  `authorized_operator` as `users`, before `[provider] admin` is read.
  A non-operator is refused on both front ends; the refusal is audited
  as `agent_operator_command` with `command="admin.<name>"`.
- **Execution.** The service calls the daemon's `Operator::run_admin`,
  which runs `mimid_admin::handle` over the loopback `AdminClient` from
  `[provider] admin`, with the agent's timeout. The answer is the CLI's
  JSON, or `written to <path>` for a dump to a file. A long answer is
  split into as many IRC NOTICEs as the 512-octet line needs.
- **Secrets and execution safety.** `mimid_admin::Command::output_is_secret`
  is checked before the handler: `token`, `provider-key --private` and
  a `dump` of a key-material table are refused in the system Chat
  before any request, so no token is issued, no private key read and no
  dump written. `danger sql` is not secret output: its answer carries
  only `rows`, `rooms` and `warnings`. The system Chat still refuses it
  before any request, because its arbitrary SQL can change or destroy
  the hub's database with no undo, through the INVENTED
  `Command::allowed_in_system_chat` (decision mimid-1wgh.386), which is
  false for secret output too. On IRC, and over the front-end socket,
  secret answers are shown once to the operator's connection and
  `danger sql` runs with the operator warning. The handler's
  `mimid_admin::CommandOutput::is_secret` is then checked again and
  fails closed: an answer the handler marks secret is not shown or
  stored where a secret may not go, even if the command's own flag
  missed it. No shared handler logs an answer, and the audit event
  carries only the command name and outcome, never a `danger sql`
  statement.
- **Tests**: `crates/mimid-agent/tests/admin_front_ends.rs` (the
  boundary, pre-execution refusal, one-time IRC answers and stored
  notices), `crates/mimid-agent/tests/admin_front_ends_no_secrets_in_logs.rs`
  (the log canary), and the parser test in
  `crates/mimid-agent-store/src/service/tests.rs`.

### 6.1 Removing a user

A user's rows cannot simply be deleted: their leaves would stay in every
group they were in, a member that never updates its keys, to which the
others keep encrypting, and which weakens forward secrecy for everyone
left. So `users remove <name>` takes the user out of each room first
(Mark, 2026-12-09):

1. **Disable** the user: logins refused, loops stopped except the ones
   doing the leaving.
2. For each room the user is in:
   - **with other members**: leave (`Agent::leave`: Remove proposals for
     the user's own leaves, which another member commits);
   - **fixed-membership** (room-policy-04 §5: a participant cannot
     leave, but "a user can remove all its clients from the associated
     MLS group"): remove the user's own clients, the user staying on the
     participant list;
   - **the user is the last member**: leave, which leaves a self-Remove
     no member can commit, then close the room through the hub's
     loopback admin API (`POST /local/v1/rooms/{room}/close`, the check
     of `mimid admin close-room`; bead mimid-2pwx), so no abandoned room
     is left on the hub.
   Each step waits until the hub has accepted it.
3. If a step cannot finish (the hub is down, a policy refuses), stop
   and say which room and why. The user stays disabled with every row
   kept; running `users remove` again resumes where it stopped.
4. Only after every room: revoke the user's hub tokens and delete the
   hub account through the admin API, then delete the user's rows and
   blob references.

`users remove --abandon` skips step 2 and deletes outright, for when
the hub is gone or the state is past leaving. It prints what it left
behind: rooms with a member that will never update, and rooms the hub
still holds.

As built (bead mimid-vc8m.7.3; mimid-agent's `users::remove`):

- **One owner of the user's MLS state.** The command's process does the
  leaving (Mark, 2026-12-10), beside a daemon that keeps the state
  directory's `lock` and its other users. A second lock file,
  `<state_dir>/lock.remove` (`StateLock::take_removal`, the same
  `flock`), is what keeps a second owner away:
  - `users remove` takes it before it disables the user and holds it
    until the rows are gone, so a second `users remove` is refused;
  - an enable, by the daemon's handler or by the CLI, holds it from
    before the row is changed until the user runs, so an enable during a
    removal is refused (`409`) and the row is not changed. An enable
    under way makes the removal refuse instead; one that has ended is
    undone by the removal's disable;
  - the daemon runs enabled users only, so it may be stopped and started
    during a removal; what takes the directory as one owner of every
    row (`danger`, an agent with `user_uri` set) is refused;
  - an agent opened under this lock opens a disabled user only.
  Cost: one removal or enable at a time in a state directory.
- **Two processes on one database file.** SQLite's locks keep them
  apart: the log is a WAL, every write is one statement or a `BEGIN
  IMMEDIATE` transaction, so none reads first and then fails to
  upgrade, and each waits up to `BUSY_TIMEOUT`. The write gate (§5.1)
  orders one process's writers and is not needed for this. The daemon's
  caches are each one user's, and the user's are gone when the disable
  is answered; `Logins` reads the table again when `PRAGMA data_version`
  moves.
- **No one may open the database file but SQLite.** Closing any
  descriptor of a file drops all of the process's POSIX locks on it,
  SQLite's too. The agent used to open the file to make it 0600 and
  close it, so a second process that wrote and ended found the database
  unused and deleted the log under the daemon, which corrupted it (bead
  mimid-vn77; `app-password add` did the same).
  `mimid_agent_core::create_database_file` never opens an existing file.
- **Which kind a room is** is read from the group after the agent has
  applied everything that has arrived, before each room
  (`Agent::depart`). A fixed-membership room with another participant
  gets Removes of the user's clients even when no other user's client is
  left to commit them; so does the user's self room, whose role lacks
  `canRemoveSelf` (self-room.md §3.3).
- **An invite not joined** (decision mimid-1wgh.375; Mark, 2026-12-11):
  the user's leaf is in that group since the inviter's Commit, so it is
  joined and left like any room.
- **Closing** comes after the rooms are left: every room of this
  provider's hub that the user is out of is offered to `close-room`,
  whose own check refuses one that somebody is left in. So the case of
  two last members leaving at once, and a run stopped between the leave
  and the close, need no record.
- **The last member of a room of another provider's hub** (decision
  mimid-1wgh.375; Mark, 2026-12-11). The admin API is our hub's only, and
  neither protocol-07 nor room-policy-04 has a way to ask another hub to
  close a room. The user leaves it; the
  command then stops once, naming the room and the hub whose operator
  can close it. The next run finds the room left and goes on.
- **Resuming** reads no record of its own: a room is `Leaving` in the
  transaction that handles the hub's acceptance, and Removes sent
  without an answer are in the outbox and go again as the same bytes,
  which the hub answers as before. The first room that fails stops the
  command; the ones after it are not tried.
- **The end.** `DELETE /local/v1/users/{user}` deletes the account and
  its tokens in one transaction, so the tokens are not revoked one by
  one first. An account gone already is passed over, unless rooms are
  left to leave: without it there is no signing in, and the command says
  to use `--abandon`. Then the blob files only this user's records name,
  then every row in one transaction, the tables found in the schema by
  their `user_id` or `owner` column. Beside a daemon a blob file stored
  in the last hour is kept, since another user's store may be about to
  name it; the quota deletes it when an upload needs the room.
- `--abandon` needs neither the hub nor `[provider] admin`. It still
  deletes the hub's account if the admin API answers, and lists it as
  left behind if not.
- **Not covered:** rooms only another device of the user's is in; a room
  or an invite that arrives between the last look and the account's
  deletion.

## 7. Limits

Three limits are enforced per user: the long-lived connections (Mark,
2026-12-10), the blob downloads (bead mimid-hehk.311) and the
unreferenced uploads (Mark, 2026-12-12; bead mimid-hehk.292).
Otherwise none in the first version (Mark, 2026-12-09): the users are
tens, enrolled by the operator. What is shared is made
visible instead: `users list` reports each user's usage, and the
existing retention settings apply to every user. Sends, room creation
and key fetches already go through the hub, which limits them per
account (`[admission]`).

**Connections** (bead mimid-vc8m.10). A user has at most
`connections_per_user` long-lived connections open at once, across
front ends. The setting is the agent's, the same for every user, and
needs a restart; left out it is `MAX_CONNECTIONS_PER_USER` (16,
INVENTED: a few devices, each with an IRC and a JMAP client, plus tabs
and reconnects that overlap, with room to spare), and 0 is refused
(Mark, 2026-12-10; bead mimid-vc8m.13):

- **Counted:** an IRC connection of the in-process front end, from the
  end of its registration until it ends; a JMAP WebSocket (`/jmap/ws`),
  from before the upgrade is answered; a JMAP EventSource stream
  (`/jmap/eventsource`), from before its response is sent.
- **Not counted:** a JMAP request and its response, uploads and
  downloads, which end on their own. API requests and uploads are
  bounded by the user's own `maxConcurrentRequests` and
  `maxConcurrentUpload` permits, one pair per user across both HTTP
  listeners, made when the user starts and dropped when they stop, so
  one user's slow requests never refuse another's (RFC 8620 §2 states
  both in the user's Session; bead mimid-hehk.283). The agent-wide
  total is those limits times the users running, which the operator
  bounds by the users they add; there is no separate ceiling. Downloads
  have a per-user limit of their own (below); a connection that has not
  logged in, which the credential limiter caps; the front-end socket's
  connections, which are a front end's, the operator's, not a user's
  client, and which that socket's own connection limit bounds; and the
  IRC clients of `mimid-irc`, which the agent does not see (that front
  end serves one user and is the operator's to size).
- **One check.** The count is the user's `Store`'s
  (`mimid_agent_store::connections`), since every connection of the
  user is served by that one store; `Connections::admit` is the only
  check, called where each front end's login has bound the connection
  to its user and before anything is served: IRC at the end of
  registration (`register::Unregistered::registered`), JMAP in the
  WebSocket and EventSource handlers behind the router the login chose.
  The place is a guard held by the connection's task, so it is given
  back however the connection ends, a dropped socket included.
- **Refused:** IRC gets `ERROR :Closing Link: <ip> (Too many user
  connections (16))` and the connection closes, with no numeric (none
  in RFC 2812 or Modern means a per-account limit; the wording is
  charybdis's and hybrid's for theirs). JMAP gets `429 Too Many
  Requests` (RFC 6585 §4, as the listener's other per-client limits)
  with `Retry-After: 30` and an RFC 7807 body. Each refusal is a WARN
  `agent_connection_cap_reached` naming the front end and the user URI,
  rate limited as the other refusals (`mimid.refusals` counts every
  one). The test is `crates/mimid-agent/tests/connection_cap.rs`.

**Downloads** (bead mimid-hehk.311). A blob download is the one request
whose response the agent holds whole in memory, and nothing bounded how
many a user could start. Each user has at most
`MAX_CONCURRENT_DOWNLOADS` in flight, computed from
`maxConcurrentRequests`: the same number (4, INVENTED, NOT FROM SPEC).
RFC 8620 defines no download limit, so the Session does not state it.
The permit is the user's store's, one per user across both HTTP
listeners, like the connection count; the daemon sets the limit when it
builds the store, and it goes with the user.

- **Counted:** a JMAP download (`GET /jmap/download/...`), from before
  the blob is read until the transport drops the response body; and an
  attachment link's download (`GET /attachment/...`), from the same
  point. The body is handed to the transport in chunks of
  `DOWNLOAD_CHUNK` octets, and the permit stays with it until the
  transport lets it go, so a client that stops reading holds its
  permit, and one that goes away drops the body and its permit: the
  memory of the responses stays bounded.
- **Whose permit:** a JMAP download takes its authenticated user's.
  An attachment link names no user: when exactly one user's store has
  a live attachment naming the blob, it takes that user's permit; when
  several do, it takes one from the agent's anonymous share, one
  `MAX_CONCURRENT_DOWNLOADS` for all such links, made with the
  listeners. No link can spend another user's share, and one user's
  downloads cannot take another's.
- **Refused:** `429` with an RFC 7807 body of type
  `urn:ietf:params:jmap:error:limit` naming `maxConcurrentDownloads`.
- **The total:** the limit times the users running, computed while
  running, with no separate ceiling, as for API requests and uploads;
  one user can hold at most their share, so the total cannot be
  monopolized. The tests are in
  `crates/mimid-agent/tests/download_limit.rs`.

**Unreferenced uploads** (bead mimid-hehk.292; Mark, 2026-12-12, option
A). The blob directory is shared (§2.3), and its quota of unreferenced
blobs (RFC 8620 §6; decision mimid-1wgh.68) was one for all: one user's
256 small or 16 large uploads within the hour refused every other
user's upload for up to that hour. Now:

- **Each user's share** is `blob_quota_bytes` and `blob_quota_count`,
  by default twice one Message's worth (`MAX_UNREFERENCED_BLOB_BYTES`,
  256 MiB, and `MAX_UNREFERENCED_BLOBS`, 256; decision mimid-1wgh.68's
  reasoning). It counts the user's own uploads that nothing names and
  whose hour is not up, from the uploads the user's store records
  (`Store::record_upload`), kept in the user's `uploads` rows and loaded
  when the store opens, so a restart counts them again (bead
  mimid-hehk.323). An upload that would take them past either
  is refused, and deletes nothing.
- **The total** is the share times the users running, computed while
  running: the stores alive in the process that hold the blob directory
  (`BlobStore::share`, taken by `Store::set_blobs`, given back when the
  store is dropped). An upload that would take the directory's
  unreferenced blobs past it deletes the oldest older than the hour, as
  before, or is refused. It bounds what no running user's share counts:
  the uploads of a user since stopped, and those from before a restart
  whose user is not running.
- **One check.** `BlobStore::put_upload`, reached only through
  `Store::put_blob`, which every front end's upload takes (JMAP's upload
  too). A user's uploads take their turn there, so two at once cannot
  both pass a share with room for one. Every user's store in the agent
  holds the one lock of the shared blob directory (bead
  mimid-hehk.317), so two users at once cannot both pass the total with
  room for one either; the same lock covers sweeps, evictions, chat
  deletions and the touch and read of a blob a send references. It is
  held for local file work only, never across an attachment upload's
  network I/O.
- **Refused:** as before, JMAP's upload is `403` with type
  `urn:ietf:params:jmap:error:overQuota`, and the front-end socket's
  `BlobPut` `forbidden`. The test is
  `crates/mimid-agent-store/tests/expiry.rs`
  (`one_users_uploads_leave_the_others_room`,
  `an_upload_counts_against_its_users_share_once_after_a_restart`).
- **Costs:** an upload's row is written when it is recorded; if that
  write fails it is logged and the upload counts in the running store
  only, so a restart forgets it. The directory's lock is one per process,
  by its path as given: another process (such as `mimid-agent users
  remove`), or a store that names the directory by another path, has a
  lock of its own, and the total is only as exact as the stores that
  share it. Referenced blobs (received attachments, those of kept
  Messages) still have no bound but what the users keep.

## 8. Settled and open

Settled with Mark, 2026-12-09:

- The live-stream token: plaintext in the user's row (§2.2).
- App passwords and salts: one salt per user, `<name>.<secret>` tokens,
  a username must match, a fake salt for an unknown name (§4; built in
  bead mimid-vc8m.5, the server secret in a global table rather than
  `meta`).
- OpenMLS: `with_owner` and a defaulted `owner` column in the fork
  (§2.1); the upstream offer is drafted in a bead, not sent.
- Limits: none enforced at first but the connection cap (Mark,
  2026-12-10), usage shown, a blob quota next (§7); built as each
  user's share of the unreferenced uploads (Mark, 2026-12-12; bead
  mimid-hehk.292) and, for downloads, a per-user limit computed from
  `maxConcurrentRequests` (bead mimid-hehk.311).
- Out-of-process front ends: single-user at first; bead mimid-g7qi.
- Running N users (§5, bead mimid-vc8m.6): one VAPID key per process,
  subscriptions per user, flagged for Mark to confirm; the write gate
  and the connection cap split off as beads mimid-vc8m.9 and
  mimid-vc8m.10. The write gate is built (§5.1), and the cap (§7).

- Removing a user: leave every room properly, remove own clients from
  fixed-membership rooms, close rooms the user is last in, resumable;
  `--abandon` as the forced path (§6.1).

Open:

- Whether OpenMLS would take the owner change upstream, and in this
  shape.
